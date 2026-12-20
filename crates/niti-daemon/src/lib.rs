pub mod agent;
pub mod api;
pub mod audit;
pub mod authorization;
pub mod connection;
pub mod events;
pub mod network;
pub mod other;
pub mod profile;
pub mod sfera;
pub mod wifi;

use std::{env, error::Error, sync::Arc};

use authorization::Authorizer;
use connection::ConnectionApi;
use events::EventPublisher;
use niti_core::{AgentClientConfig, DaemonApi, StateManager};
use other::{
    secrets::{Broker, Operations},
    trust::TrustCoordinator,
    CredentialApi, DiagnosticsApi, PolicyApi, SecretApi,
};
use profile::ProfileApi;
use zbus::{connection::Builder, object_server::SignalEmitter};

pub const WELL_KNOWN_NAME: &str = "org.niti.v1";
pub const OBJECT_PATH: &str = "/org/niti/v1";

pub async fn run() -> Result<(), Box<dyn Error>> {
    let state_dir = env::var("NITI_STATE_DIR").ok();
    let state = Arc::new(StateManager::new(state_dir).await?);
    let api = Arc::new(DaemonApi::new(state));
    let connection = Builder::system().name(WELL_KNOWN_NAME).build().await?;
    let _builtin_providers = network::register_builtin_providers(&api)?;
    let ownership = network::EthernetOwnership::new(
        api.clone(),
        connection.clone(),
        network::NetworkProviderConfig::system(),
    );
    let authorizer = Authorizer::system(&connection).await?;
    let proxy = Arc::new(agent::SystemAgentProxy::new(&connection).await?);
    let agent: Arc<dyn niti_core::AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));
    let daemon_uid = rustix::process::geteuid().as_raw();
    let sessions = Arc::new(wifi::SessionBrokers::new());
    let user: Arc<dyn Broker> = sessions.clone();
    let machine: Arc<dyn Broker> = Arc::new(wifi::UnavailableMachine);
    let operations = Some(Operations::new(user, machine));
    let provider = Arc::new(wifi::nm::NetworkManager::new(connection.clone()));
    network::register_ethernet(
        &connection,
        ownership.clone(),
        agent.clone(),
        authorizer.clone(),
    )
    .await?;
    register_interfaces_with_wifi(
        connection,
        api,
        agent,
        authorizer,
        "M1".to_string(),
        operations,
        Some(wifi::WifiConfig {
            sessions,
            daemon_uid,
            provider,
        }),
    )
    .await?;
    let mut monitor = ownership.start_monitor().await?;
    tokio::select! {
        stopped = &mut monitor => stopped?,
        result = ownership.reload_config() => {
            if let Err(error) = result {
                eprintln!("Ethernet ownership configuration unavailable: {error}");
            }
            monitor.await?;
        }
    }
    Err("Ethernet ownership monitor stopped".into())
}

pub async fn serve(
    connection: zbus::Connection,
    api: Arc<DaemonApi>,
    agent: Arc<dyn niti_core::AgentClient>,
    authorizer: Authorizer,
    milestone: String,
) -> Result<(), Box<dyn Error>> {
    register_interfaces(connection.clone(), api, agent, authorizer, milestone, None).await?;
    std::future::pending::<()>().await;
    Ok(())
}

pub async fn register_interfaces(
    connection: zbus::Connection,
    api: Arc<DaemonApi>,
    agent: Arc<dyn niti_core::AgentClient>,
    authorizer: Authorizer,
    milestone: String,
    operations: Option<other::secrets::Operations>,
) -> Result<(), Box<dyn Error>> {
    register_interfaces_with_wifi(
        connection, api, agent, authorizer, milestone, operations, None,
    )
    .await
}

pub async fn register_interfaces_with_wifi(
    connection: zbus::Connection,
    api: Arc<DaemonApi>,
    agent: Arc<dyn niti_core::AgentClient>,
    authorizer: Authorizer,
    milestone: String,
    operations: Option<other::secrets::Operations>,
    wifi: Option<wifi::WifiConfig>,
) -> Result<(), Box<dyn Error>> {
    // MED-130: start the object-server dispatch task before startup
    // recovery/scan so incoming method calls are already dispatched when
    // reconciliation publishes authoritative state. This only initializes
    // the dispatch task: no interface is exposed and no name is requested
    // yet; both still happen below, after the scan.
    let _ = connection.object_server();

    let emitter = SignalEmitter::new(&connection, OBJECT_PATH)?;

    // Initialize EventPublisher - single shared publisher, no polling
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await?;

    // B3: Agent cleanup after crash - call vpn disconnect for each recovered profile
    let recovered = api.recover_running_operations().await.unwrap_or_default();
    for (_link_name, profile_id) in recovered {
        if let Some(profile_id) = profile_id {
            let _ = agent
                .execute(
                    "vpn",
                    "disconnect",
                    serde_json::json!({"id": profile_id.as_str()}),
                )
                .await;
        }
    }

    let cancellation_registry = connection::Registry::new(operations.clone());
    let loss_observer = if let (Some(operations), Some(config)) = (operations.clone(), wifi) {
        let wifi = wifi::WifiApi {
            api: api.clone(),
            authorizer: authorizer.clone(),
            provider: config.provider,
            operations,
            sessions: config.sessions,
            registry: cancellation_registry.clone(),
            publisher: publisher.clone(),
            connection: connection.clone(),
            daemon_uid: config.daemon_uid,
            loss_notifications: Arc::new(tokio::sync::Notify::new()),
        };
        wifi.recover_pending().await?;
        let scan = wifi.initial_loss_scan().await;
        Some((wifi, scan))
    } else {
        None
    };

    let profile = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: authorizer.clone(),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: cancellation_registry.clone(),
    };
    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: authorizer.clone(),
        milestone,
        publisher: publisher.clone(),
        cancellation_registry: cancellation_registry.clone(),
    };
    connection
        .object_server()
        .at(OBJECT_PATH, connection_api)
        .await?;
    connection.object_server().at(OBJECT_PATH, profile).await?;
    #[cfg(feature = "trust-arch")]
    let trust = TrustCoordinator::startup_arch(api.clone(), publisher.clone(), &connection).await?;
    #[cfg(not(feature = "trust-arch"))]
    let trust = TrustCoordinator::new(api.clone(), publisher.clone(), None);
    connection
        .object_server()
        .at(
            OBJECT_PATH,
            CredentialApi {
                agent,
                authorizer: authorizer.clone(),
                trust: Arc::new(trust),
            },
        )
        .await?;
    connection
        .object_server()
        .at(
            OBJECT_PATH,
            SecretApi {
                authorizer: authorizer.clone(),
                operations: operations.clone(),
            },
        )
        .await?;
    if let Some((wifi, _)) = &loss_observer {
        connection
            .object_server()
            .at(OBJECT_PATH, wifi.clone())
            .await?;
    }
    connection
        .object_server()
        .at(OBJECT_PATH, PolicyApi { authorizer: authorizer.clone() })
        .await?;
    connection
        .object_server()
        .at(OBJECT_PATH, DiagnosticsApi { api, authorizer })
        .await?;

    // Start only after every interface admission succeeded: a failed startup
    // must not leave an observer detached from a daemon that never went live.
    if let Some((_, scan)) = loss_observer {
        scan.spawn();
    }

    Ok(())
}
