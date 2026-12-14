use std::sync::Arc;

use niti_core::{
    trust_store::{OBJECT_PATH as STORE_PATH, SERVICE as STORE_NAME, TrustCandidateRow},
    AgentClient, DaemonApi, StateManager,
};
use niti_daemon::{
    api::Dictionary,
    authorization::Authorizer,
    events::EventPublisher,
    other::{
        trust::{TrustCoordinator, TrustExecutor},
        CredentialApi,
    },
    OBJECT_PATH,
};
use zbus::{connection::Builder, interface, object_server::SignalEmitter, Connection, Proxy};

const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";

#[path = "managed_trust_bus/executor.rs"]
mod executor;
#[path = "managed_trust_bus/scenarios.rs"]
mod scenarios;
#[path = "managed_trust_bus/dispatch.rs"]
mod dispatch;
#[path = "managed_trust_bus/audit.rs"]
mod audit;

#[path = "common/private_bus.rs"]
mod private_bus;
use private_bus::{PrivateBus, NoAgent};

#[derive(Clone, Default)]
struct StoreDouble(Arc<std::sync::Mutex<Vec<TrustCandidateRow>>>);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.error")]
enum BackendError {
    ServiceUnavailable(String),
}

#[interface(name = "org.niti.TrustStore1")]
impl StoreDouble {
    fn list_managed_trust_candidates(&self) -> Vec<TrustCandidateRow> {
        self.0.lock().unwrap().clone()
    }
}

struct UnavailableStoreDouble;

#[interface(name = "org.niti.TrustStore1")]
impl UnavailableStoreDouble {
    fn list_managed_trust_candidates(&self) -> Result<Vec<TrustCandidateRow>, BackendError> {
        Err(BackendError::ServiceUnavailable("fixture detail".into()))
    }
}

struct BadStoreDouble;

#[interface(name = "org.niti.TrustStore1")]
impl BadStoreDouble {
    fn is_ready(&self) -> bool {
        true
    }

    fn list_managed_trust_candidates(&self) -> String {
        "invalid reply type".into()
    }
}

async fn connect(address: &str) -> Connection {
    Builder::address(address).build().await.unwrap()
}

async fn register(
    daemon: &Connection,
    path: &'static str,
    trust: Arc<TrustCoordinator>,
    authorized: bool,
) {
    daemon
        .object_server()
        .at(
            path,
            CredentialApi {
                agent: Arc::new(NoAgent),
                authorizer: Authorizer::mock(authorized),
                trust,
            },
        )
        .await
        .unwrap();
}

async fn install(
    daemon: &Connection,
    dir: &tempfile::TempDir,
    authorized: bool,
    executor: Option<Arc<dyn TrustExecutor>>,
) -> (Arc<StateManager>, Arc<TrustCoordinator>) {
    install_with_dispatch(daemon, dir, authorized, executor, None).await
}

async fn install_with_dispatch(
    daemon: &Connection,
    dir: &tempfile::TempDir,
    authorized: bool,
    executor: Option<Arc<dyn TrustExecutor>>,
    dispatch: Option<niti_daemon::other::trust::dispatch::TrustDispatch>,
) -> (Arc<StateManager>, Arc<TrustCoordinator>) {
    let state = Arc::new(
        StateManager::new(Some(dir.path().to_str().unwrap().to_owned()))
            .await
            .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state.clone()));
    let emitter = SignalEmitter::new(daemon, OBJECT_PATH).unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter));
    publisher.initialize().await.unwrap();
    let mut trust = TrustCoordinator::startup(api, publisher, executor).await;
    if let Some(dispatch) = dispatch {
        trust = trust.with_session_launcher(daemon.clone(), dispatch);
    }
    let trust = Arc::new(trust);
    register(daemon, OBJECT_PATH, trust.clone(), authorized).await;
    daemon.request_name("org.niti.v1").await.unwrap();
    (state, trust)
}

#[tokio::test]
async fn exports_metadata_and_distinguishes_missing_from_invalid_provider() {
    let bus = PrivateBus::start();
    let address = bus.address();
    let daemon = connect(&address).await;
    install(&daemon, &bus.dir(), false, None).await;
    let client = connect(&address).await;
    let proxy = Proxy::new(&client, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Credential")
        .await
        .unwrap();
    let absent = proxy
        .call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &())
        .await
        .unwrap_err();
    assert!(matches!(
        absent,
        zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.ServiceUnavailable"
    ));

    let provider = connect(&address).await;
    let store = StoreDouble::default();
    provider.object_server().at(STORE_PATH, store.clone()).await.unwrap();
    provider.request_name(STORE_NAME).await.unwrap();
    let rows: Vec<Dictionary> = proxy.call("ListManagedTrustCandidates", &()).await.unwrap();
    assert!(rows.is_empty());
    for (source, anchor) in [(true, false), (true, true), (false, true)] {
        *store.0.lock().unwrap() = vec![(
            ID.into(),
            "Fixture CA".into(),
            "Fixture Issuer".into(),
            source,
            anchor,
        )];
        let rows: Vec<Dictionary> = proxy.call("ListManagedTrustCandidates", &()).await.unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.len(), 5);
        assert_eq!(row["credential_id"].downcast_ref::<&str>().unwrap(), ID);
        assert_eq!(row["subject"].downcast_ref::<&str>().unwrap(), "Fixture CA");
        assert_eq!(row["issuer"].downcast_ref::<&str>().unwrap(), "Fixture Issuer");
        assert_eq!(row["source_available"].downcast_ref::<bool>().unwrap(), source);
        assert_eq!(row["managed_anchor"].downcast_ref::<bool>().unwrap(), anchor);
    }

    provider.release_name(STORE_NAME).await.unwrap();
    let unavailable = connect(&address).await;
    unavailable
        .object_server()
        .at(STORE_PATH, UnavailableStoreDouble)
        .await
        .unwrap();
    unavailable.request_name(STORE_NAME).await.unwrap();
    let failed = proxy
        .call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &())
        .await
        .unwrap_err();
    assert!(matches!(
        failed,
        zbus::Error::MethodError(name, detail, _) if name.as_str() == "org.niti.error.ServiceUnavailable"
            && !detail.as_deref().unwrap_or_default().contains("fixture detail")
    ));
    unavailable.release_name(STORE_NAME).await.unwrap();
    let invalid = connect(&address).await;
    invalid.object_server().at(STORE_PATH, BadStoreDouble).await.unwrap();
    invalid.request_name(STORE_NAME).await.unwrap();
    let malformed = proxy
        .call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &())
        .await
        .unwrap_err();
    assert!(matches!(
        malformed,
        zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.Failed"
    ));
}

async fn expect_set_trust_errors(
    bus: &PrivateBus,
    authorized: bool,
    cases: &[(&str, bool, &str, &str)],
) {
    let daemon = connect(&bus.address()).await;
    let (state, _) = install(&daemon, &bus.dir(), authorized, None).await;
    let client = connect(&bus.address()).await;
    let proxy = Proxy::new(&client, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Credential")
        .await
        .unwrap();
    for &(credential_id, trusted, operation_id, expected) in cases {
        let err = proxy
            .call::<_, _, Dictionary>("SetTrust", &(credential_id, trusted, operation_id.to_string()))
            .await
            .unwrap_err();
        match err {
            zbus::Error::MethodError(name, _, _) => assert_eq!(name.as_str(), expected),
            other => panic!("expected {expected}, got {other:?}"),
        }
    }
    assert!(state.pending_trust().await.unwrap().is_none());
    assert!(state.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn set_trust_without_authorization_is_auth_required() {
    let bus = PrivateBus::start();
    expect_set_trust_errors(
        &bus,
        false,
        &[
            (ID, true, "fixture-trust-add", "org.niti.error.AuthRequired"),
            ("", false, "fixture-trust-empty-id", "org.niti.error.AuthRequired"),
            ("SHA256:00", true, "fixture-trust-noncanonical", "org.niti.error.AuthRequired"),
        ],
    )
    .await;
}

#[tokio::test]
async fn set_trust_authorized_valid_request_is_not_installed() {
    let bus = PrivateBus::start();
    expect_set_trust_errors(
        &bus,
        true,
        &[
            (ID, true, "fixture-trust-add", "org.niti.error.NotInstalled"),
            (ID, false, "fixture-trust-remove", "org.niti.error.NotInstalled"),
        ],
    )
    .await;
}

#[cfg(feature = "trust-arch")]
#[tokio::test]
async fn trust_arch_wiring_registers_dispatch_and_wires_bus_executor() {
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;

    let state = Arc::new(
        StateManager::new(Some(bus.dir().path().to_str().unwrap().to_owned()))
            .await
            .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state.clone()));
    let emitter = SignalEmitter::new(&daemon, OBJECT_PATH).unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter));
    publisher.initialize().await.unwrap();

    let trust = TrustCoordinator::startup_arch(api.clone(), publisher.clone(), &daemon).await.unwrap();
    assert!(TrustCoordinator::startup_arch(api, publisher, &daemon).await.is_err());
    register(&daemon, OBJECT_PATH, Arc::new(trust), true).await;
    daemon.request_name("org.niti.v1").await.unwrap();

    let client = connect(&bus.address()).await;
    let dispatch = Proxy::new(&client, "org.niti.v1", "/org/niti/TrustDispatch1", "org.niti.TrustDispatch1")
        .await.unwrap();
    dispatch::denied(dispatch.call::<_, _, ()>("Arm", &("unreserved",)).await);

    // Wiring reaches the bus executor instead of the default NotInstalled:
    // the TrustStore1 service is absent, so readiness fails closed.
    let proxy = Proxy::new(&client, "org.niti.v1", OBJECT_PATH, "org.niti.v1.Credential")
        .await
        .unwrap();
    let err = proxy
        .call::<_, _, Dictionary>("SetTrust", &(ID, true, "fixture-trust-add"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.ServiceUnavailable"),
        "expected ServiceUnavailable from the wired executor, got {err:?}",
    );
    let invalid = connect(&bus.address()).await;
    invalid.object_server().at(STORE_PATH, BadStoreDouble).await.unwrap();
    invalid.request_name(STORE_NAME).await.unwrap();
    let malformed = proxy.call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &()).await.unwrap_err();
    assert!(matches!(malformed, zbus::Error::MethodError(name, _, _)
        if name.as_str() == "org.niti.error.Failed"));
    assert!(state.pending_trust().await.unwrap().is_none());
    assert!(state.drain_events(0).await.unwrap().is_empty());
}
