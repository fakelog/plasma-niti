use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use niti_core::{AgentClient, DaemonApi, OperationId, Profile, ProfileId, StateManager};
use niti_daemon::{
    api::{dictionary, text, Dictionary},
    authorization::Authorizer,
    connection::ConnectionApi,
    events::EventPublisher,
    network::{register_ethernet, EthernetOwnership, NetworkProviderConfig},
    other::{
        trust::{TrustCoordinator, TrustExecutor},
        CredentialApi, DiagnosticsApi, PolicyApi, SecretApi,
    },
    profile::ProfileApi,
    OBJECT_PATH,
};
use zbus::{object_server::SignalEmitter, Connection, Proxy};
use async_trait::async_trait;

use super::{executor::FixtureStore, *};

#[path = "authority.rs"]
mod authority;

enum AuthorizerSource {
    Mock(bool),
    System,
}

const AUTH_REQUIRED: &str = "org.niti.error.AuthRequired";
const NOT_INSTALLED: &str = "org.niti.error.NotInstalled";
const INVALID_ARG: &str = "org.niti.error.InvalidArg";
const TRUST_ACTION: &str = "org.niti.v1.credential.trust";

const PROFILE_ID: &str = "fixture-profile";

const ABSENT_PROFILE_ID: &str = "fixture-profile-sentinel";
const ABSENT_LINK: &str = "fixture-link-sentinel";
const OPERATION: &str = "fixture-operation-sentinel";
const PURPOSE: &str = "fixture-purpose-sentinel";
const PAYLOAD: &str = "fixture-payload-sentinel";
const POLICY: &str = "fixture-policy-sentinel";
const SCOPE: &str = "fixture-scope-sentinel";
const PATH: &str = "/fixture/path/sentinel";

const FIELDS: [&str; 6] = ["action", "object_id", "result", "sender", "trusted", "uid"];

fn absent_credential_id() -> String {
    format!("sha256:{}", "d".repeat(64))
}

#[derive(serde::Deserialize)]
struct SharedActions {
    v1: Vec<String>,
}

fn v1_actions() -> Vec<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/polkit-actions.json");
    let shared: SharedActions =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    shared.v1
}

fn sentinels() -> Vec<String> {
    vec![
        ABSENT_PROFILE_ID.into(),
        ABSENT_LINK.into(),
        OPERATION.into(),
        PURPOSE.into(),
        PAYLOAD.into(),
        POLICY.into(),
        SCOPE.into(),
        PATH.into(),
        absent_credential_id(),
    ]
}

struct CancellationStub;

/// Stub agent for the accepted-cancellation fixture only: the accepted cancel
/// path asks the agent to stop the vpn it admitted, and nothing else may
/// reach the agent while that deterministic flow runs.
#[async_trait]
impl AgentClient for CancellationStub {
    async fn execute(
        &self,
        group: &str,
        action: &str,
        _payload: serde_json::Value,
    ) -> niti_core::Result<serde_json::Value> {
        match (group, action) {
            ("vpn", "disconnect") => Ok(serde_json::json!({})),
            _ => panic!("audit stub agent rejected unexpected work"),
        }
    }
}

struct AuditFixture {
    api: Arc<DaemonApi>,
    state: Arc<StateManager>,
    store: Option<Arc<FixtureStore>>,
    records: Arc<Mutex<Vec<String>>>,
    client: Connection,
    _daemon: Connection,
    _bus: PrivateBus,
    _authority: Option<Connection>,
    daemon_name: String,
    _dir: tempfile::TempDir,
}

impl AuditFixture {
    async fn start(authorized: bool, store: Option<Arc<FixtureStore>>) -> Self {
        Self::assemble(PrivateBus::start(), store, Arc::new(NoAgent), AuthorizerSource::Mock(authorized), None)
            .await
    }

    async fn start_with_agent(
        authorized: bool,
        store: Option<Arc<FixtureStore>>,
        agent: Arc<dyn AgentClient>,
    ) -> Self {
        Self::assemble(PrivateBus::start(), store, agent, AuthorizerSource::Mock(authorized), None).await
    }

    /// Runs the fixture against the real `Authorizer::system` proxy bound to a private,
    /// non-activating `org.freedesktop.PolicyKit1` authority served on the same bus.
    async fn start_with_authority(store: Option<Arc<FixtureStore>>) -> (Self, authority::FakeAuthority) {
        let bus = PrivateBus::start();
        let (authority_connection, authority) = authority::spawn_fake_authority(&bus).await;
        let fixture = Self::assemble(bus, store, Arc::new(NoAgent), AuthorizerSource::System, Some(authority_connection))
            .await;
        (fixture, authority)
    }

    async fn assemble(
        bus: PrivateBus,
        store: Option<Arc<FixtureStore>>,
        agent: Arc<dyn AgentClient>,
        authorizer_source: AuthorizerSource,
        authority_connection: Option<Connection>,
    ) -> Self {
        let daemon = connect(&bus.address()).await;
        let daemon_name = daemon.unique_name().unwrap().to_string();
        let dir = super::private_bus::isolated_temp_dir().unwrap();
        let state = Arc::new(
            StateManager::new(Some(dir.path().to_str().unwrap().to_owned()))
                .await
                .unwrap(),
        );
        let api = Arc::new(DaemonApi::new(state.clone()));
        let emitter = SignalEmitter::new(&daemon, OBJECT_PATH).unwrap();
        let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
        publisher.initialize().await.unwrap();

        let records = Arc::new(Mutex::new(Vec::new()));
        let sink: Arc<dyn Fn(&str) + Send + Sync> = {
            let records = records.clone();
            Arc::new(move |record: &str| records.lock().unwrap().push(record.to_owned()))
        };
        let authorizer = match authorizer_source {
            AuthorizerSource::Mock(authorized) => Authorizer::mock(authorized),
            AuthorizerSource::System => Authorizer::system(&daemon).await.unwrap(),
        }
        .with_audit_sink(sink);

        let executor: Option<Arc<dyn TrustExecutor>> = store
            .clone()
            .map(|store| -> Arc<dyn TrustExecutor> { store });
        let registry = niti_daemon::connection::Registry::default();

        register_ethernet(
            &daemon,
            EthernetOwnership::fixture(
                api.clone(),
                daemon.clone(),
                NetworkProviderConfig::fixture(dir.path().join("providers"), 0),
                dir.path().join("net"),
            ),
            agent.clone(),
            authorizer.clone(),
        )
        .await
        .unwrap();
        daemon
            .object_server()
            .at(
                OBJECT_PATH,
                ConnectionApi {
                    api: api.clone(),
                    agent: agent.clone(),
                    authorizer: authorizer.clone(),
                    milestone: "M1".to_string(),
                    publisher: publisher.clone(),
                    cancellation_registry: registry.clone(),
                },
            )
            .await
            .unwrap();
        daemon
            .object_server()
            .at(
                OBJECT_PATH,
                ProfileApi {
                    api: api.clone(),
                    agent: agent.clone(),
                    authorizer: authorizer.clone(),
                    emitter,
                    publisher: publisher.clone(),
                    cancellation_registry: registry,
                },
            )
            .await
            .unwrap();
        let trust = Arc::new(TrustCoordinator::startup(api.clone(), publisher.clone(), executor).await);
        daemon
            .object_server()
            .at(
                OBJECT_PATH,
                CredentialApi {
                    agent: agent.clone(),
                    authorizer: authorizer.clone(),
                    trust,
                },
            )
            .await
            .unwrap();
        daemon
            .object_server()
            .at(OBJECT_PATH, SecretApi { authorizer: authorizer.clone(), operations: None })
            .await
            .unwrap();
        daemon
            .object_server()
            .at(OBJECT_PATH, DiagnosticsApi { api: api.clone(), authorizer: authorizer.clone() })
            .await
            .unwrap();
        daemon
            .object_server()
            .at(
                OBJECT_PATH,
                PolicyApi {
                    api: api.clone(),
                    authorizer: authorizer.clone(),
                    publisher,
                    ownership: None,
                },
            )
            .await
            .unwrap();
        daemon.request_name("org.niti.v1").await.unwrap();

        Self {
            api,
            state,
            store,
            records,
            client: connect(&bus.address()).await,
            _daemon: daemon,
            _bus: bus,
            _authority: authority_connection,
            daemon_name,
            _dir: dir,
        }
    }

    async fn start_with_cancellation_stub(authorized: bool, store: Option<Arc<FixtureStore>>) -> Self {
        Self::start_with_agent(authorized, store, Arc::new(CancellationStub)).await
    }

    async fn proxy(&self, interface: &'static str) -> Proxy<'_> {
        Proxy::new(&self.client, "org.niti.v1", OBJECT_PATH, interface)
            .await
            .unwrap()
    }

    async fn identity(&self) -> (String, u32) {
        let bus = zbus::fdo::DBusProxy::new(&self.client).await.unwrap();
        let sender = self.client.unique_name().unwrap().to_owned();
        let uid = bus
            .get_connection_unix_user(sender.clone().into())
            .await
            .unwrap();
        (sender.to_string(), uid)
    }

    fn expect_one(
        &self,
        identity: &(String, u32),
        action: &str,
        object_id: Option<&str>,
        trusted: Option<bool>,
        result: &str,
    ) {
        let mut records = self.records.lock().unwrap();
        assert_eq!(
            records.len(),
            1,
            "one attempt must leave exactly one audit record"
        );
        let raw = records.pop().unwrap();
        expect_record(&raw, identity, action, object_id, trusted, result);
    }

    fn expect_none(&self) {
        let records = self.records.lock().unwrap();
        assert!(records.is_empty(), "unexpected audit records");
    }
}

fn expect_record(
    raw: &str,
    identity: &(String, u32),
    action: &str,
    object_id: Option<&str>,
    trusted: Option<bool>,
    result: &str,
) {
    assert!(
        !raw.contains('\n'),
        "one attempt must produce one single-line record"
    );
    let value: serde_json::Value =
        serde_json::from_str(raw).unwrap_or_else(|_error| panic!("record is not JSON"));
    let record = value
        .as_object()
        .unwrap_or_else(|| panic!("record is not an object"));
    let mut keys: Vec<&str> = record.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, FIELDS, "record must carry exactly the contract fields");

    assert_eq!(record["sender"].as_str(), Some(identity.0.as_str()));
    assert_eq!(record["uid"].as_u64(), Some(u64::from(identity.1)));
    assert_eq!(record["action"].as_str(), Some(action));
    assert_eq!(record["result"].as_str(), Some(result));
    match object_id {
        Some(expected) => assert_eq!(record["object_id"].as_str(), Some(expected)),
        None => assert!(record["object_id"].is_null(), "object_id must stay null"),
    }
    match trusted {
        Some(expected) => assert_eq!(record["trusted"].as_bool(), Some(expected)),
        None => assert!(record["trusted"].is_null(), "trusted must stay null"),
    }
    for sentinel in sentinels() {
        assert!(
            !raw.contains(sentinel.as_str()),
            "audit record leaked {sentinel}"
        );
    }
}

fn error_name(error: zbus::Error) -> String {
    match error {
        zbus::Error::MethodError(name, detail, _) => {
            let detail = detail.as_deref().unwrap_or_default();
            for sentinel in sentinels() {
                assert!(
                    !detail.contains(sentinel.as_str()),
                    "error reply leaked {sentinel}"
                );
            }
            name.as_str().to_owned()
        }
        other => panic!("unexpected transport error"),
    }
}

async fn denied<B>(proxy: &Proxy<'_>, method: &str, body: &B)
where
    B: serde::ser::Serialize + zbus::DynamicType,
{
    match proxy.call_method(method, body).await {
        Ok(_) => panic!("{method} must be denied"),
        Err(error) => assert_eq!(error_name(error), AUTH_REQUIRED, "{method}"),
    }
}

async fn failure<B>(proxy: &Proxy<'_>, method: &str, body: &B) -> String
where
    B: serde::ser::Serialize + zbus::DynamicType,
{
    match proxy.call_method(method, body).await {
        Ok(_) => panic!("{method} must fail"),
        Err(error) => error_name(error),
    }
}

#[tokio::test]
async fn denied_protected_methods_answer_auth_required_and_audit_one_denial_each() {
    let (fixture, authority) = AuditFixture::start_with_authority(Some(Arc::new(FixtureStore::default()))).await;
    let identity = fixture.identity().await;
    let connection = fixture.proxy("org.niti.v1.Connection").await;
    let profile = fixture.proxy("org.niti.v1.Profile").await;
    let credential = fixture.proxy("org.niti.v1.Credential").await;
    let secret = fixture.proxy("org.niti.v1.Secret").await;
    let policy = fixture.proxy("org.niti.v1.Policy").await;
    let absent_id = absent_credential_id();
    let import_payload = format!("{PAYLOAD} {PATH}");

    denied(&connection, "ConnectLink", &(ABSENT_LINK, OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.connection.connect", None, None, "Denied");
    denied(&connection, "DisconnectLink", &(ABSENT_LINK, OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.connection.disconnect", None, None, "Denied");
    denied(&connection, "CancelOperation", &(OPERATION,)).await;
    fixture.expect_one(&identity, "org.niti.v1.connection.cancel", None, None, "Denied");
    let ethernet = fixture.proxy("org.niti.v1.Ethernet").await;
    denied(&ethernet, "Reconfigure", &(ABSENT_LINK, "networkd")).await;
    fixture.expect_one(
        &identity,
        "org.niti.v1.connection.reconfigure",
        None,
        None,
        "Denied",
    );
    denied(
        &ethernet,
        "TransferOwnership",
        &(ABSENT_LINK, "networkd", "networkmanager"),
    )
    .await;
    fixture.expect_one(
        &identity,
        "org.niti.v1.connection.transfer-ownership",
        None,
        None,
        "Denied",
    );

    let saved = dictionary([
        ("profile_id", text(ABSENT_PROFILE_ID)),
        ("name", text(PAYLOAD)),
        ("payload", text(PAYLOAD)),
        ("path", text(PATH)),
    ]);
    denied(&profile, "SaveProfile", &(saved, OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.profile.save", None, None, "Denied");
    denied(&profile, "DeleteProfile", &(ABSENT_PROFILE_ID, OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.profile.delete", None, None, "Denied");
    denied(&profile, "ConnectProfile", &(ABSENT_PROFILE_ID, OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.profile.connect", None, None, "Denied");
    denied(&profile, "DisconnectProfile", &(ABSENT_PROFILE_ID, OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.profile.disconnect", None, None, "Denied");

    denied(&credential, "ImportCredential", &(import_payload.as_str(), OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.credential.import", None, None, "Denied");
    denied(&credential, "DeleteCredential", &(absent_id.as_str(), OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.credential.delete", None, None, "Denied");
    denied(&credential, "SetTrust", &(absent_id.as_str(), true, OPERATION.to_string())).await;
    fixture.expect_one(&identity, TRUST_ACTION, None, Some(true), "Denied");
    denied(&credential, "SetTrust", &("SHA256:00", false, OPERATION.to_string())).await;
    fixture.expect_one(&identity, TRUST_ACTION, None, Some(false), "Denied");

    denied(&secret, "AuthorizeSecret", &(OPERATION, PURPOSE)).await;
    fixture.expect_one(&identity, "org.niti.v1.secret.authorize", None, None, "Denied");
    let diagnostics = fixture.proxy("org.niti.v1.Diagnostics").await;
    let token = format!("{OPERATION} \n");
    denied(&diagnostics, "GetEntries", &(token.as_str(), 1_u32)).await;
    fixture.expect_one(&identity, "org.niti.v1.diagnostics.read", None, None, "Denied");
    assert_eq!(
        authority.details.lock().unwrap().last(),
        Some(&HashMap::from([("operation_id".to_owned(), token)]))
    );
    denied(&policy, "SetPolicy", &(SCOPE, POLICY, OPERATION.to_string())).await;
    fixture.expect_one(&identity, "org.niti.v1.policy.set", None, None, "Denied");
    fixture.expect_none();

    let store = fixture.store.as_ref().unwrap();
    assert_eq!(
        (store.writes(), store.lookups(), store.resolutions()),
        (0, 0, 0),
        "denied attempts must not reach the executor"
    );
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
    assert!(fixture.state.list_links().await.unwrap().is_empty());
    assert!(fixture.state.list_profiles().await.unwrap().is_empty());

    let authority_calls = authority.calls();
    for call in &authority_calls {
        assert_eq!(call.0.as_str(), fixture.daemon_name.as_str(), "every authority query must name the original bus sender");
        assert_eq!(call.2.as_str(), "system-bus-name", "every authority query must carry the system-bus-name subject kind");
        assert_eq!(call.3.as_str(), identity.0.as_str(), "every authority query must carry the original client bus name as the subject name");
    }

    let shared = v1_actions();
    let observed: Vec<&str> = authority_calls.iter().map(|call| call.1.as_str()).collect();
    let mut expected: Vec<&str> = Vec::new();
    for action in &shared {
        expected.push(action.as_str());
        if action == TRUST_ACTION {
            expected.push(action.as_str());
        }
    }
    assert_eq!(
        observed, expected,
        "each denied call must ask the authority for its own shared v1 action, in call order, with both SetTrust directions"
    );
}

#[tokio::test]
async fn trust_authorization_only_discloses_canonical_fingerprint_and_direction() {
    let (fixture, authority) = AuditFixture::start_with_authority(None).await;
    let credential = fixture.proxy("org.niti.v1.Credential").await;
    let upper = format!("sha256:{}", ID[7..].to_ascii_uppercase());
    for trusted in [true, false] {
        denied(&credential, "SetTrust", &(upper.as_str(), trusted, OPERATION)).await;
    }
    denied(&credential, "SetTrust", &(PATH, true, OPERATION)).await;
    denied(&credential, "DeleteCredential", &(ID, OPERATION)).await;
    let expected = |direction: &str| HashMap::from([
        ("credential_id".to_owned(), ID.to_owned()),
        ("trusted".to_owned(), direction.to_owned()),
    ]);
    assert_eq!(
        *authority.details.lock().unwrap(),
        [expected("true"), expected("false"), HashMap::new(), HashMap::new()]
    );
}

#[tokio::test]
async fn authority_service_error_answers_auth_required_with_authorization_failed_audit() {
    let (fixture, authority) = AuditFixture::start_with_authority(Some(Arc::new(FixtureStore::default()))).await;
    let identity = fixture.identity().await;
    let profile = fixture.proxy("org.niti.v1.Profile").await;

    authority.fail_next();
    let error_name = failure(&profile, "ConnectProfile", &(PROFILE_ID, OPERATION.to_string())).await;
    assert_eq!(
        error_name, AUTH_REQUIRED,
        "an authority service failure must still answer the public AuthRequired"
    );
    fixture.expect_one(&identity, "org.niti.v1.profile.connect", None, None, "AuthorizationFailed");
    fixture.expect_none();
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    assert!(fixture.state.list_links().await.unwrap().is_empty());

    let authority_calls = authority.calls();
    assert_eq!(authority_calls.len(), 1, "exactly one same-bus authority query for the injected failure");
    let authority_call = &authority_calls[0];
    assert_eq!(authority_call.0.as_str(), fixture.daemon_name.as_str(), "the failed query must still name the original bus sender");
    assert_eq!(authority_call.1.as_str(), "org.niti.v1.profile.connect", "the failed query must name the action actually asked for");
    assert_eq!(authority_call.2.as_str(), "system-bus-name", "the failed query must carry the system-bus-name subject kind");
    assert_eq!(authority_call.3.as_str(), identity.0.as_str(), "the failed query must carry the original client bus name as the subject name");
    assert!(fixture.state.list_profiles().await.unwrap().is_empty());
}

#[tokio::test]
async fn authorized_set_trust_audits_normalized_id_direction_and_success() {
    let fixture = AuditFixture::start(true, Some(Arc::new(FixtureStore::default()))).await;
    let identity = fixture.identity().await;
    let credential = fixture.proxy("org.niti.v1.Credential").await;
    let upper = format!("sha256:{}", ID[7..].to_ascii_uppercase());

    credential
        .call_method("SetTrust", &(upper.as_str(), true, OPERATION.to_string()))
        .await
        .unwrap();
    fixture.expect_one(&identity, TRUST_ACTION, Some(ID), Some(true), "Success");

    credential
        .call_method("SetTrust", &(upper.as_str(), true, OPERATION.to_string()))
        .await
        .unwrap();
    fixture.expect_one(&identity, TRUST_ACTION, Some(ID), Some(true), "Success");
    fixture.expect_none();
}

#[tokio::test]
async fn authorized_store_failures_audit_the_short_error_name() {
    let store = Arc::new(FixtureStore::default());
    let fixture = AuditFixture::start(true, Some(store.clone())).await;
    let identity = fixture.identity().await;
    let credential = fixture.proxy("org.niti.v1.Credential").await;

    store.set_ready(false);
    assert_eq!(
        failure(&credential, "SetTrust", &(ID, true, "fixture-unready".to_string())).await,
        "org.niti.error.ServiceUnavailable"
    );
    fixture.expect_one(&identity, TRUST_ACTION, Some(ID), Some(true), "ServiceUnavailable");

    store.set_ready(true);
    store.rollback();
    assert_eq!(
        failure(&credential, "SetTrust", &(ID, true, "fixture-rolled-back".to_string())).await,
        "org.niti.error.Failed"
    );
    fixture.expect_one(&identity, TRUST_ACTION, Some(ID), Some(true), "Failed");

    store.remove_source();
    assert_eq!(
        failure(&credential, "SetTrust", &(ID, true, "fixture-absent-source".to_string())).await,
        "org.niti.error.NotFound"
    );
    fixture.expect_one(&identity, TRUST_ACTION, Some(ID), Some(true), "NotFound");

    store.lose_reply();
    assert_eq!(
        failure(&credential, "SetTrust", &(ID, true, "fixture-lost-reply".to_string())).await,
        "org.niti.error.ServiceUnavailable"
    );
    fixture.expect_one(&identity, TRUST_ACTION, Some(ID), Some(true), "ServiceUnavailable");
    fixture.expect_none();
}

#[tokio::test]
async fn authorized_terminal_errors_expose_only_validated_ids() {
    let fixture = AuditFixture::start(true, None).await;
    let identity = fixture.identity().await;
    let credential = fixture.proxy("org.niti.v1.Credential").await;
    let secret = fixture.proxy("org.niti.v1.Secret").await;
    let policy = fixture.proxy("org.niti.v1.Policy").await;
    let import_payload = format!("{PAYLOAD} {PATH}");

    assert_eq!(
        failure(&credential, "SetTrust", &(ID, false, OPERATION.to_string())).await,
        NOT_INSTALLED
    );
    fixture.expect_one(&identity, TRUST_ACTION, Some(ID), Some(false), "NotInstalled");

    assert_eq!(
        failure(&credential, "ImportCredential", &(import_payload.as_str(), OPERATION.to_string())).await,
        NOT_INSTALLED
    );
    fixture.expect_one(&identity, "org.niti.v1.credential.import", None, None, "NotInstalled");
    // NoAgent panics on any consult: reaching the reply already proves no agent write.
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    assert!(fixture.state.list_links().await.unwrap().is_empty());
    assert!(fixture.state.list_profiles().await.unwrap().is_empty());

    assert_eq!(
        failure(&credential, "DeleteCredential", &(ID, OPERATION.to_string())).await,
        NOT_INSTALLED
    );
    fixture.expect_one(&identity, "org.niti.v1.credential.delete", Some(ID), None, "NotInstalled");

    assert_eq!(
        failure(&secret, "AuthorizeSecret", &(OPERATION, PURPOSE)).await,
        NOT_INSTALLED
    );
    fixture.expect_one(&identity, "org.niti.v1.secret.authorize", None, None, "NotInstalled");

    assert_eq!(
        failure(&policy, "SetPolicy", &(SCOPE, POLICY, OPERATION.to_string())).await,
        NOT_INSTALLED
    );
    fixture.expect_one(&identity, "org.niti.v1.policy.set", None, None, "NotInstalled");
    fixture.expect_none();
}

#[tokio::test]
async fn authorized_invalid_operation_audits_no_object_id() {
    let fixture = AuditFixture::start(true, Some(Arc::new(FixtureStore::default()))).await;
    let identity = fixture.identity().await;
    let credential = fixture.proxy("org.niti.v1.Credential").await;

    for raw in ["", "SHA256:00", "not-a-credential-id"] {
        assert_eq!(
            failure(&credential, "SetTrust", &(raw, true, OPERATION.to_string())).await,
            INVALID_ARG
        );
        fixture.expect_one(&identity, TRUST_ACTION, None, Some(true), "InvalidArg");
    }
    fixture.expect_none();
}

#[tokio::test]
async fn unknown_cancellation_token_is_not_accepted_and_carries_no_token_data() {
    let fixture = AuditFixture::start(true, None).await;
    let identity = fixture.identity().await;
    let connection = fixture.proxy("org.niti.v1.Connection").await;

    let reply = connection.call_method("CancelOperation", &(OPERATION,)).await.unwrap();
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert!(!result["accepted"].downcast_ref::<bool>().unwrap());
    fixture.expect_one(&identity, "org.niti.v1.connection.cancel", None, None, "NotAccepted");
    fixture.expect_none();
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn authorized_connect_admission_is_audited_as_accepted() {
    let fixture = AuditFixture::start_with_cancellation_stub(true, None).await;
    let identity = fixture.identity().await;
    let profile: Profile = serde_json::from_value(serde_json::json!({
        "id": PROFILE_ID,
        "name": "Fixture profile",
        "gateway": "vpn.fixture.example",
        "server_id": "vpn.fixture.example",
        "cert_id": ID,
        "ca_id": ID,
    }))
    .unwrap();
    fixture
        .api
        .save_profile(profile, Some(OperationId::from_string("fixture-seed".to_string())))
        .await
        .unwrap();

    // Pre-admit a running connect directly through the API: the operation is
    // recorded as running with no detached lifecycle and no agent work.
    let operation = OperationId::from_string(OPERATION.to_string());
    let profile_id = ProfileId::new(PROFILE_ID.to_string()).unwrap();
    let admitted = fixture
        .api
        .start_connect(PROFILE_ID, &profile_id, Some(operation.clone()))
        .await
        .unwrap();
    assert!(admitted.changed, "pre-admitted connect must be a new operation");

    // Replaying the very same token at the public ConnectProfile registers the
    // cancellation target but starts no second lifecycle.
    let profile_proxy = fixture.proxy("org.niti.v1.Profile").await;
    profile_proxy
        .call_method("ConnectProfile", &(PROFILE_ID, OPERATION.to_string()))
        .await
        .unwrap();
    fixture.expect_one(
        &identity,
        "org.niti.v1.profile.connect",
        Some(PROFILE_ID),
        None,
        "Accepted",
    );
    fixture.expect_none();

    // Cancelling the pre-admitted connect on the same bus token is accepted,
    // and the audit record carries the typed profile id, never the token.
    let connection = fixture.proxy("org.niti.v1.Connection").await;
    let reply = connection.call_method("CancelOperation", &(OPERATION,)).await.unwrap();
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert!(result["accepted"].downcast_ref::<bool>().unwrap());
    fixture.expect_one(
        &identity,
        "org.niti.v1.connection.cancel",
        Some(PROFILE_ID),
        None,
        "Accepted",
    );
    fixture.expect_none();
}
