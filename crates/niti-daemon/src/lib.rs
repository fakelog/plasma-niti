pub mod agent;
pub mod api;
pub mod audit;
pub mod authorization;
pub mod connection;
pub mod events;
pub mod network;
pub mod other;
pub mod policy;
pub mod profile;
pub mod sfera;
pub mod wifi;

use std::{env, error::Error, sync::Arc};

use futures::StreamExt;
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
    let dbus = zbus::fdo::DBusProxy::new(&connection).await?;
    let mut agent_changes = dbus
        .receive_name_owner_changed_with_args(&[(0, niti_core::SYSTEM_AGENT_SERVICE)])
        .await?;
    let mut monitor = ownership.start_monitor().await?;
    let recover = || async {
        match ownership.recover_transfer(agent.as_ref()).await {
            Ok(()) => false,
            Err(error) => {
                eprintln!("Ethernet transfer recovery unavailable: {error}");
                matches!(error, niti_core::ApiError::ServiceUnavailable)
            }
        }
    };
    let mut retry = recover().await;
    network::register_system_ethernet(
        &connection,
        ownership.clone(),
        agent.clone(),
        authorizer.clone(),
    )
    .await?;
    register_interfaces_with_config(
        connection.clone(),
        api,
        agent.clone(),
        authorizer,
        "M1".to_string(),
        operations,
        Some(wifi::WifiConfig {
            sessions,
            daemon_uid,
            provider,
        }),
        Some(ownership.clone()),
    )
    .await?;
    tokio::select! {
        stopped = &mut monitor => stopped?,
        _ = async {
            let mut needs_config = true;
            let mut delay = 1;
            loop {
                if needs_config {
                    match ownership.reload_config().await {
                        Ok(_) => needs_config = false,
                        Err(error) => eprintln!("Ethernet ownership configuration unavailable: {error}"),
                    }
                }
                tokio::select! {
                    change = agent_changes.next() => {
                        if change.is_none() {
                            break;
                        }
                        delay = 1;
                    }
                    _ = ownership.transfer_recovery_requested() => delay = 1,
                    // A lost Finish reply need not cause a name-owner change.
                    _ = tokio::time::sleep(std::time::Duration::from_secs(delay)), if retry => {
                        delay = (delay * 2).min(60);
                    }
                }
                retry = recover().await;
            }
        } => return Err("Ethernet agent monitor stopped".into()),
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
    register_interfaces_with_config(
        connection, api, agent, authorizer, milestone, operations, None, None,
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
    register_interfaces_with_config(
        connection, api, agent, authorizer, milestone, operations, wifi, None,
    )
    .await
}

pub async fn register_interfaces_with_ethernet(
    connection: zbus::Connection,
    api: Arc<DaemonApi>,
    agent: Arc<dyn niti_core::AgentClient>,
    authorizer: Authorizer,
    milestone: String,
    operations: Option<other::secrets::Operations>,
    ownership: network::EthernetOwnership,
) -> Result<(), Box<dyn Error>> {
    register_interfaces_with_config(
        connection,
        api,
        agent,
        authorizer,
        milestone,
        operations,
        None,
        Some(ownership),
    )
    .await
}

async fn register_interfaces_with_config(
    connection: zbus::Connection,
    api: Arc<DaemonApi>,
    agent: Arc<dyn niti_core::AgentClient>,
    authorizer: Authorizer,
    milestone: String,
    operations: Option<other::secrets::Operations>,
    wifi: Option<wifi::WifiConfig>,
    ownership: Option<network::EthernetOwnership>,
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
    let policy_ownership = ownership.clone();
    connection
        .object_server()
        .at(
            OBJECT_PATH,
            PolicyApi {
                api: api.clone(),
                authorizer: authorizer.clone(),
                publisher: publisher.clone(),
                ownership: policy_ownership,
            },
        )
        .await?;
    connection
        .object_server()
        .at(OBJECT_PATH, DiagnosticsApi { api, authorizer })
        .await?;

    if let Some(ownership) = ownership {
        ownership.start_policies().await?;
    }

    // Start only after every interface admission succeeded: a failed startup
    // must not leave an observer detached from a daemon that never went live.
    if let Some((_, scan)) = loss_observer {
        scan.spawn();
    }

    Ok(())
}
