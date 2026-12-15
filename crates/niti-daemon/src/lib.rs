pub mod agent;
pub mod api;
pub mod audit;
pub mod authorization;
pub mod connection;
pub mod events;
pub mod other;
pub mod profile;
pub mod sfera;
pub mod wifi;

use std::{env, error::Error, sync::Arc};

use authorization::Authorizer;
use connection::ConnectionApi;
use events::EventPublisher;
use niti_core::{AgentClientConfig, DaemonApi, StateManager};
use other::{trust::TrustCoordinator, CredentialApi, DiagnosticsApi, PolicyApi, SecretApi};
use profile::ProfileApi;
use zbus::{connection::Builder, object_server::SignalEmitter};

pub const WELL_KNOWN_NAME: &str = "org.niti.v1";
pub const OBJECT_PATH: &str = "/org/niti/v1";

pub async fn run() -> Result<(), Box<dyn Error>> {
    let state_dir = env::var("NITI_STATE_DIR").ok();
    let state = Arc::new(StateManager::new(state_dir).await?);
    let api = Arc::new(DaemonApi::new(state));
    let connection = Builder::system().name(WELL_KNOWN_NAME).build().await?;
    let authorizer = Authorizer::system(&connection).await?;
    let proxy = Arc::new(agent::SystemAgentProxy::new(&connection).await?);
    let agent: Arc<dyn niti_core::AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));
    serve(connection, api, agent, authorizer, "M1".to_string()).await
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
        cancellation_registry,
    };
    connection
        .object_server()
        .at(OBJECT_PATH, connection_api)
        .await?;
    connection.object_server().at(OBJECT_PATH, profile).await?;
    #[cfg(feature = "trust-arch")]
    let trust = TrustCoordinator::startup_arch(api, publisher, &connection).await?;
    #[cfg(not(feature = "trust-arch"))]
    let trust = TrustCoordinator::new(api, publisher, None);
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
    let _ = wifi::wire(&connection, None);
    connection
        .object_server()
        .at(OBJECT_PATH, PolicyApi { authorizer })
        .await?;
    connection
        .object_server()
        .at(OBJECT_PATH, DiagnosticsApi)
        .await?;

    Ok(())
}
