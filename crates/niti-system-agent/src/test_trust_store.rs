//! Isolated `org.niti.TrustStore1` fixture on a private bus (MED-7). The
//! synthetic backend keys on the fixture credential id, helper transactions
//! run under the fixture's sole writer lock, and terminal receipts are read
//! back from the persisted record, so `NotFound`, `RolledBack` and
//! `NotApplied` survive verbatim.

use std::{collections::BTreeMap, sync::{Arc, Mutex}};
use std::fs::{self, File};
use niti_helper::managed_trust::filesystem::{read_receipt, FixtureBackend};
use niti_core::trust_store::dispatch::{LaunchRequest, SessionRunner, TrustLauncher};

use niti_core::{
    trust_store::{TrustCandidateRow, TrustReceipt, TrustReceiptWire, OBJECT_PATH, SERVICE},
    ApiError, DaemonApi, StateManager, TrustAdmission, TrustRequest,
};
use niti_daemon::{
    api::Dictionary,
    authorization::Authorizer,
    events::EventPublisher,
    other::{
        trust::{dispatch::TrustDispatch, BusTrustExecutor, TrustCoordinator},
        CredentialApi,
    },
    OBJECT_PATH as DAEMON_PATH,
};
use niti_helper::{
    errors::Error as HelperError,
    managed_trust::{ManagedCandidate, transaction::{Backend, Change, Finished, Outcome, Pending, resolve, set_trust}},
};
use zbus::{connection::Builder, fdo::DBusProxy, interface, message::Header, Connection, Proxy};

use super::{rows, sender_uid, unavailable, test_bus::{NoAgent, PrivateBus}, TrustStoreError, TrustStoreService};

const CA_PEM: &[u8] = include_bytes!("../../../helper/tests/fixtures/ca.pem");
const CA_ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
const CA_SUBJECT: &str = "CN=Plasma Niti Test CA, O=Test";
const CA_ISSUER: &str = "CN=Plasma Niti Test CA, O=Test";
const MISSING_ID: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const UNAVAILABLE: &str = "org.niti.error.ServiceUnavailable";
const DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// In-memory backend keyed by fixture credential id.
#[derive(Clone, Default)]
struct SyntheticBackend {
    entries: BTreeMap<String, TrustEntry>,
    pending: Option<Pending>,
    finished: BTreeMap<String, Finished>,
    reject_finish: bool,
    lose_reply: bool,
    writes: usize,
    apply_trust_calls: usize,
    outcome_reads: usize,
    resolve_calls: usize,
}

#[derive(Clone, Default)]
struct TrustEntry {
    source: Option<Vec<u8>>,
    anchor: Option<Vec<u8>>,
    effective: Option<Vec<u8>>,
    subject: String,
    issuer: String,
}

impl SyntheticBackend {
    fn new() -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(
            CA_ID.to_owned(),
            TrustEntry {
                source: Some(CA_PEM.to_vec()),
                subject: CA_SUBJECT.to_owned(),
                issuer: CA_ISSUER.to_owned(),
                ..Default::default()
            },
        );
        Self { entries, ..Default::default() }
    }

    fn entry(&self, credential_id: &str) -> Option<&TrustEntry> {
        self.entries.get(credential_id)
    }

    fn persisted_receipt(&self, change: &Change) -> Result<TrustReceiptWire, TrustStoreError> {
        let finished = self.finished.get(&change.operation_id)
            .filter(|record| record.change == *change)
            .ok_or_else(unavailable)?;
        Ok(TrustReceipt::try_from(finished.clone()).map_err(|_| unavailable())?.into())
    }
}

impl Backend for SyntheticBackend {
    fn pending(&mut self) -> Result<Option<Pending>, HelperError> {
        Ok(self.pending.clone())
    }

    fn finished(&mut self, operation_id: &str) -> Result<Option<Finished>, HelperError> {
        if self.finished.contains_key(operation_id) && std::mem::take(&mut self.lose_reply) {
            return Err(HelperError::ServiceUnavailable);
        }
        Ok(self.finished.get(operation_id).cloned())
    }

    fn anchor(&mut self, credential_id: &str) -> Result<Option<Vec<u8>>, HelperError> {
        Ok(self.entry(credential_id).and_then(|entry| entry.anchor.clone()))
    }

    fn source(&mut self, credential_id: &str) -> Result<Option<Vec<u8>>, HelperError> {
        Ok(self.entry(credential_id).and_then(|entry| entry.source.clone()))
    }

    fn prepare(&mut self, pending: &Pending) -> Result<(), HelperError> {
        assert!(self.pending.is_none(), "a pending change is already reserved");
        self.pending = Some(pending.clone());
        Ok(())
    }

    fn replace_anchor(&mut self, credential_id: &str, pem: Option<&[u8]>) -> Result<(), HelperError> {
        assert!(self.pending.is_some(), "an anchor is only replaced inside a reservation");
        self.entries.entry(credential_id.to_owned()).or_default().anchor = pem.map(<[u8]>::to_vec);
        Ok(())
    }

    fn refresh_trust(&mut self) -> Result<(), HelperError> {
        if let Some(pending) = &self.pending {
            if let Some(entry) = self.entries.get_mut(&pending.change.credential_id) {
                entry.effective = entry.anchor.clone();
            }
        }
        Ok(())
    }

    fn finish(&mut self, finished: &Finished) -> Result<(), HelperError> {
        if std::mem::take(&mut self.reject_finish) {
            return Err(HelperError::Failed);
        }
        self.finished.insert(finished.change.operation_id.clone(), finished.clone());
        self.pending = None;
        self.writes += 1;
        Ok(())
    }
}

struct TestTrustStore {
    service: TrustStoreService,
    backend: Arc<Mutex<SyntheticBackend>>,
}

impl TestTrustStore {
    fn new(daemon_uid: u32, backend: Arc<Mutex<SyntheticBackend>>) -> Self {
        Self { service: TrustStoreService::new(daemon_uid), backend }
    }

    fn authorize(&self, sender_uid: Option<u32>) -> Result<(), TrustStoreError> {
        self.service.authorize(sender_uid)
    }

    fn ready_backend(&self) -> Result<std::sync::MutexGuard<'_, SyntheticBackend>, TrustStoreError> {
        let backend = self.backend.lock().map_err(|_| unavailable())?;
        if backend.pending.is_some() {
            return Err(unavailable());
        }
        Ok(backend)
    }
}

#[interface(name = "org.niti.TrustStore1")]
impl TestTrustStore {
    async fn is_ready(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<bool, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        Ok(self.ready_backend().is_ok())
    }

    async fn list_managed_trust_candidates(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<TrustCandidateRow>, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        let backend = self.ready_backend()?;
        let candidates: Vec<ManagedCandidate> = backend
            .entries
            .iter()
            .map(|(credential_id, entry)| ManagedCandidate {
                credential_id: credential_id.clone(),
                subject: entry.subject.clone(),
                issuer: entry.issuer.clone(),
                source_available: entry.source.is_some(),
                managed_anchor: entry.anchor.is_some(),
            })
            .collect();
        Ok(rows(candidates))
    }

    async fn apply_trust(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<TrustReceiptWire, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        let change = Change {
            operation_id: operation_id.to_owned(),
            credential_id: credential_id.to_owned(),
            trusted,
        };
        let mut backend = self.ready_backend()?;
        backend.apply_trust_calls += 1;
        // A terminal error can also have a durable receipt.
        let _ = set_trust(&mut *backend, &change);
        let receipt = backend.persisted_receipt(&change)?;
        if std::mem::take(&mut backend.lose_reply) {
            return Err(unavailable());
        }
        Ok(receipt)
    }

    async fn get_trust_outcome(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<TrustReceiptWire, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        let mut backend = self.backend.lock().expect("the backend lock is not poisoned");
        backend.outcome_reads += 1;
        backend.persisted_receipt(&Change {
            operation_id: operation_id.to_owned(),
            credential_id: credential_id.to_owned(),
            trusted,
        })
    }

    async fn resolve_trust(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<TrustReceiptWire, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        let change = Change {
            operation_id: operation_id.to_owned(),
            credential_id: credential_id.to_owned(),
            trusted,
        };
        let mut backend = self.backend.lock().expect("the backend lock is not poisoned");
        backend.resolve_calls += 1;
        match resolve(&mut *backend, &change) {
            Ok(finished) => Ok(TrustReceipt::try_from(finished).map_err(|_| unavailable())?.into()),
            Err(_) => Err(unavailable()),
        }
    }
}

struct FileStore {
    service: TrustStoreService,
    root: Arc<File>,
}

#[interface(name = "org.niti.TrustStore1")]
impl FileStore {
    async fn is_ready(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<bool, TrustStoreError> {
        self.service.authorize(sender_uid(connection, &header).await)?;
        Ok(matches!(FixtureBackend::open(&self.root, false).and_then(|mut b| b.pending()), Ok(None)))
    }

    async fn get_trust_outcome(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<TrustReceiptWire, TrustStoreError> {
        self.service.authorize(sender_uid(connection, &header).await)?;
        let record = read_receipt(&self.root, &Change {
            operation_id: operation_id.into(),
            credential_id: credential_id.into(),
            trusted,
        }).map_err(|_| unavailable())?
            .ok_or_else(|| TrustStoreError::TrustUnresolved("Нет подтверждённого результата.".into()))?;
        Ok(TrustReceipt::try_from(record).map_err(|_| unavailable())?.into())
    }
}

struct TrustLauncherFixture {
    files: Option<Arc<File>>,
    daemon_uid: u32,
    execute_daemon_uid: u32,
    backend: Arc<Mutex<SyntheticBackend>>,
    arm: Connection,
    worker: Connection,
}

#[async_trait::async_trait]
impl SessionRunner for TrustLauncherFixture {
    async fn run(&self, request: LaunchRequest) -> niti_core::Result<()> {
        let launch_id = request.arm(&self.arm).await?;
        if let Some(root) = &self.files {
            return niti_helper::managed_trust::dispatch::execute(
                &self.worker, self.execute_daemon_uid, self.daemon_uid, &launch_id,
                |_, _| {
                    let mut controls = self.backend.lock().unwrap();
                    controls.apply_trust_calls += 1;
                    let mut writer = FixtureBackend::open(root, false)?;
                    writer.fail_receipt_read = std::mem::take(&mut controls.lose_reply);
                    Ok(Box::new(writer))
                },
            ).await.map_err(ApiError::from_helper_error);
        }
        niti_helper::managed_trust::dispatch::execute(
            &self.worker, self.execute_daemon_uid, self.daemon_uid, &launch_id,
            |_, _| {
                let mut backend = self.backend.lock().unwrap();
                backend.apply_trust_calls += 1;
                Ok(backend)
            },
        ).await.map_err(ApiError::from_helper_error)
    }
}

struct TestEnv {
    _store_conn: Connection,
    _launcher_conn: Connection,
    _arm_conn: Connection,
    _worker_conn: Connection,
    daemon_conn: Connection,
    client_conn: Connection,
    daemon_uid: u32,
    state: Arc<StateManager>,
    trust: Arc<TrustCoordinator>,
    backend: Arc<Mutex<SyntheticBackend>>,
    bus: PrivateBus,
}

impl TestEnv {
    async fn start() -> Self {
        Self::with_dispatch(None).await
    }

    async fn with_dispatch(mismatch_uid: Option<bool>) -> Self {
        Self::configured(mismatch_uid, None).await
    }

    async fn configured(mismatch_uid: Option<bool>, files: Option<Arc<File>>) -> Self {
        let bus = PrivateBus::start();
        let address = bus.address();
        let store_conn = connect(&address).await;
        let daemon_conn = connect(&address).await;
        let executor_conn = connect(&address).await;
        let client_conn = connect(&address).await;

        let state_dir = bus.dir().path().join("state");
        std::fs::create_dir_all(&state_dir).expect("the state directory is writable");
        let state = Arc::new(
            StateManager::new(Some(state_dir.to_str().expect("the state path is UTF-8").to_owned()))
                .await
                .expect("the state journal opens"),
        );

        let bus_proxy = DBusProxy::new(&daemon_conn).await.expect("the bus proxy binds");
        let sender = daemon_conn.unique_name().expect("the daemon connection is named").to_owned();
        let daemon_uid = bus_proxy
            .get_connection_unix_user(sender.into())
            .await
            .expect("the daemon uid resolves");

        let backend = Arc::new(Mutex::new(SyntheticBackend::new()));
        if let Some(root) = &files {
            let store = FileStore { service: TrustStoreService::new(daemon_uid), root: root.clone() };
            store_conn.object_server().at(OBJECT_PATH, store).await.unwrap();
        } else {
            let store = TestTrustStore::new(daemon_uid, backend.clone());
            store_conn.object_server().at(OBJECT_PATH, store).await.unwrap();
        }
        store_conn.request_name(SERVICE).await.expect("the store name is owned");

        let api = Arc::new(DaemonApi::new(state.clone()));
        let emitter = zbus::object_server::SignalEmitter::new(&daemon_conn, DAEMON_PATH).expect("the signal emitter binds");
        let publisher = Arc::new(EventPublisher::new(api.clone(), emitter));
        publisher.initialize().await.expect("the event publisher initializes");
        let store = BusTrustExecutor::new(executor_conn);
        let launcher_conn = connect(&address).await;
        let arm_conn = connect(&address).await;
        let worker_conn = connect(&address).await;
        let trust = if let Some(mismatch) = mismatch_uid {
            super::login_fixture::serve(&store_conn, daemon_uid).await;
            let dispatch = TrustDispatch::new(daemon_uid);
            daemon_conn.object_server().at("/org/niti/TrustDispatch1", dispatch.clone()).await.unwrap();
            let launcher = TrustLauncherFixture {
                files,
                daemon_uid,
                execute_daemon_uid: daemon_uid ^ u32::from(mismatch),
                backend: backend.clone(),
                arm: arm_conn.clone(),
                worker: worker_conn.clone(),
            };
            launcher_conn.object_server().at("/org/niti/TrustLauncher1", TrustLauncher::new(daemon_uid, launcher)).await.unwrap();
            launcher_conn
                .request_name(format!("org.niti.TrustLauncher1.u{daemon_uid}").as_str())
                .await
                .expect("the launcher name is owned");
            Arc::new(
                TrustCoordinator::startup(api, publisher, Some(Arc::new(store))).await
                    .with_session_launcher(daemon_conn.clone(), dispatch),
            )
        } else {
            Arc::new(TrustCoordinator::startup(api, publisher, Some(Arc::new(store))).await)
        };
        daemon_conn
            .object_server()
            .at(
                DAEMON_PATH,
                CredentialApi {
                    agent: Arc::new(NoAgent),
                    authorizer: Authorizer::mock(true),
                    trust: trust.clone(),
                },
            )
            .await
            .expect("the daemon object registers");
        daemon_conn.request_name("org.niti.v1").await.expect("the daemon name is owned");

        Self {
            _store_conn: store_conn,
            _launcher_conn: launcher_conn,
            _arm_conn: arm_conn,
            _worker_conn: worker_conn,
            daemon_conn,
            client_conn,
            daemon_uid,
            state,
            trust,
            backend,
            bus,
        }
    }

    async fn store_proxy(&self) -> Proxy<'_> {
        Proxy::new(&self.client_conn, SERVICE, OBJECT_PATH, "org.niti.TrustStore1")
            .await
            .expect("the store proxy binds")
    }

    async fn daemon_proxy(&self) -> Proxy<'_> {
        Proxy::new(&self.client_conn, "org.niti.v1", DAEMON_PATH, "org.niti.v1.Credential")
            .await
            .expect("the daemon proxy binds")
    }

    async fn set_trust(&self, credential_id: &str, trusted: bool, operation_id: &str) -> Result<String, zbus::Error> {
        let result: Dictionary = self
            .daemon_proxy()
            .await
            .call::<_, _, Dictionary>("SetTrust", &(credential_id, trusted, operation_id))
            .await?;
        let operation: &str = result["operation_id"]
            .downcast_ref::<&str>()
            .expect("the daemon names the operation");
        Ok(operation.to_owned())
    }
}

async fn connect(address: &str) -> Connection {
    Builder::address(address).build().await.expect("the private bus accepts the connection")
}

fn error_name(error: zbus::Error) -> String {
    match error {
        zbus::Error::MethodError(name, _, _) => name.as_str().to_owned(),
        other => panic!("unexpected bus error: {other:?}"),
    }
}

fn assert_denied<T: std::fmt::Debug>(result: Result<T, zbus::Error>) {
    match result {
        Ok(value) => panic!("a denied method answered with {value:?}"),
        Err(zbus::Error::MethodError(name, _, _)) => assert_eq!(name.as_str(), DENIED),
        Err(zbus::Error::FDO(error)) => assert_eq!(zbus::DBusError::name(error.as_ref()).as_str(), DENIED),
        Err(other) => panic!("expected AccessDenied, got {other:?}"),
    }
}

/// Every method checks the parent gate first: the store is configured with the
/// caller's UID flipped by one, so all five calls on the private bus answer
/// exactly `org.freedesktop.DBus.Error.AccessDenied` and the backend is never
/// written.
#[tokio::test]
async fn every_store_method_denies_a_mismatched_uid_on_the_private_bus() {
    let uid = nix::unistd::Uid::current().as_raw();
    check_store_access(PrivateBus::start(), uid ^ 1, false).await;
}

#[tokio::test]
async fn user_secret_policy_limits_methods_on_the_unique_session_owner() {
    struct Writer;
    #[interface(name = "org.niti.UserSecret1")]
    impl Writer {
        fn open(&self) {}
        fn run(&self) {}
    }
    struct Wifi;
    #[interface(name = "org.niti.UserWifi1")]
    impl Wifi {
        fn prepare(&self) {}
        fn run(&self) {}
        fn save(&self) {}
        fn cancel(&self) {}
        fn revoke_input(&self) {}
        fn open(&self) {}
    }

    let uid = nix::unistd::Uid::current().as_raw();
    let name = format!("org.niti.UserSecret1.u{uid}");
    for authorized in [true, false] {
        let role = if authorized { uid.to_string() } else if uid == 0 { "nobody".into() } else { "root".into() };
        let policy = include_str!("../../../dbus/org.niti.UserSecret1.conf")
            .replace("user=\"niti\"", &format!("user=\"{role}\""))
            .replace("<busconfig>", r#"<busconfig><policy context="default">
                <deny own="*"/>
                <deny send_type="method_call"/>
                <allow send_destination="org.freedesktop.DBus"/>
                </policy>"#);
        let bus = PrivateBus::start_with_policy(Some(&policy));
        let server = connect(&bus.address()).await;
        let client = connect(&bus.address()).await;
        server.object_server().at("/org/niti/UserSecret1", Writer).await.unwrap();
        server.object_server().at("/org/niti/UserWifi1", Wifi).await.unwrap();
        server.request_name(name.as_str()).await.unwrap();
        let owner = server.unique_name().unwrap().as_str();
        let writer = Proxy::new(&client, owner, "/org/niti/UserSecret1", "org.niti.UserSecret1").await.unwrap();
        let wifi = Proxy::new(&client, owner, "/org/niti/UserWifi1", "org.niti.UserWifi1").await.unwrap();
        for (proxy, method) in [(&writer, "Open"), (&wifi, "Prepare"), (&wifi, "Run"), (&wifi, "Save"), (&wifi, "Cancel"), (&wifi, "RevokeInput")] {
            let reply = proxy.call::<_, _, ()>(method, &()).await;
            if authorized { reply.unwrap(); } else { assert_denied(reply); }
        }
        assert_denied(writer.call::<_, _, ()>("Save", &()).await);
        assert_denied(writer.call::<_, _, ()>("Run", &()).await);
        assert_denied(wifi.call::<_, _, ()>("Open", &()).await);
        // RevokeInput is scoped to the UserWifi1 path and interface: a proxy
        // using the secret path or the wrong interface is denied by policy.
        let wrong_path = Proxy::new(&client, owner, "/org/niti/UserSecret1", "org.niti.UserWifi1").await.unwrap();
        let wrong_interface = Proxy::new(&client, owner, "/org/niti/UserWifi1", "org.niti.UserSecret1").await.unwrap();
        assert_denied(wrong_path.call::<_, _, ()>("RevokeInput", &()).await);
        assert_denied(wrong_interface.call::<_, _, ()>("RevokeInput", &()).await);
    }
}

#[tokio::test]
async fn launcher_policy_routes_only_daemon_calls_to_the_unique_owner() {
    struct Receiver;
    #[interface(name = "org.niti.TrustLauncher1")]
    impl Receiver {
        fn ready(&self) -> bool { true }
        fn launch(&self, id: &str) -> String { id.to_owned() }
        fn unrelated(&self) {}
    }

    let uid = nix::unistd::Uid::current().as_raw();
    let name = format!("org.niti.TrustLauncher1.u{uid}");
    let path = "/org/niti/TrustLauncher1";
    for authorized in [true, false] {
        let role = if authorized { uid.to_string() } else if uid == 0 { "nobody".into() } else { "root".into() };
        let policy = include_str!("../../../dbus/org.niti.TrustLauncher1.conf")
            .replace("user=\"niti\"", &format!("user=\"{role}\""))
            .replace("<busconfig>", r#"<busconfig><policy context="default">
                <deny own="*"/>
                <deny send_type="method_call"/>
                <allow send_destination="org.freedesktop.DBus"/>
                </policy>"#);
        let bus = PrivateBus::start_with_policy(Some(&policy));
        let server = connect(&bus.address()).await;
        let client = connect(&bus.address()).await;
        server.object_server().at(path, Receiver).await.unwrap();
        server.request_name(name.as_str()).await.unwrap();
        assert_denied(server.request_name("org.niti.TrustStore1").await);
        let proxy = Proxy::new(&client, server.unique_name().unwrap().as_str(), path,
            "org.niti.TrustLauncher1").await.unwrap();
        let ready = proxy.call::<_, _, bool>("Ready", &()).await;
        let launch = proxy.call::<_, _, String>("Launch", &("fixture",)).await;
        if authorized {
            assert!(ready.unwrap());
            assert_eq!(launch.unwrap(), "fixture");
        } else {
            assert_denied(ready);
            assert_denied(launch);
        }
        assert_denied(proxy.call::<_, _, ()>("Unrelated", &()).await);
    }
}

#[tokio::test]
async fn packaged_bus_policy_limits_the_daemon_to_read_methods() {
    let uid = nix::unistd::Uid::current().as_raw();
    // dbus-daemon drops policy blocks for unknown UIDs, even on a private bus.
    let other = if uid == 0 { "nobody" } else { "root" };
    let caller = uid.to_string();
    for can_list in [true, false] {
        let daemon = if can_list { caller.as_str() } else { other };
        let policy = include_str!("../../../dbus/org.niti.TrustStore1.conf")
            .replace("user=\"niti\"", &format!("user=\"{daemon}\""))
            .replace("user=\"niti-trust\"", &format!("user=\"{other}\""));
        // The backend accepts the caller so only the bus can deny these calls.
        check_store_access(PrivateBus::start_with_policy(Some(&policy)), uid, can_list).await;
    }
}

#[tokio::test]
async fn production_store_distinguishes_missing_receipts_from_failed_reads() {
    let uid = nix::unistd::Uid::current().as_raw();
    for daemon_uid in [uid, uid ^ 1] {
        let bus = PrivateBus::start();
        let server = connect(&bus.address()).await;
        let client = connect(&bus.address()).await;
        let store = super::TrustStoreService {
            daemon_uid,
            inventory: || Ok(Vec::new()),
            read_outcome: |change| match change.operation_id.as_str() {
                "saved" => Ok(Some(Finished { change: change.clone(), outcome: Ok(Outcome::Applied) })),
                "missing" => Ok(None),
                _ => Err(HelperError::ServiceUnavailable),
            },
        };
        server.object_server().at(OBJECT_PATH, store).await.unwrap();
        server.request_name(SERVICE).await.unwrap();
        let proxy = niti_core::trust_store::TrustStoreProxy::new(&client).await.unwrap();
        let outcome = proxy.get_trust_outcome("saved", CA_ID, true).await;
        if daemon_uid != uid {
            assert_denied(outcome);
            assert_denied(proxy.is_ready().await);
            continue;
        }
        assert_eq!(proxy.is_ready().await.unwrap(), cfg!(feature = "trust-arch"));
        assert_eq!(outcome.unwrap(), ("saved".into(), CA_ID.into(), true, "Applied".into()));
        for (op, expected) in [("missing", "org.niti.error.TrustUnresolved"), ("failed", UNAVAILABLE)] {
            assert_eq!(error_name(proxy.get_trust_outcome(op, CA_ID, true).await.unwrap_err()), expected);
        }
    }
}

async fn check_store_access(bus: PrivateBus, accepted_uid: u32, can_list: bool) {
    let address = bus.address();
    let store_conn = connect(&address).await;
    let client_conn = connect(&address).await;

    let backend = Arc::new(Mutex::new(SyntheticBackend::new()));
    let store = TestTrustStore::new(accepted_uid, backend.clone());
    store_conn
        .object_server()
        .at(OBJECT_PATH, store)
        .await
        .expect("the store object registers");
    store_conn.request_name(SERVICE).await.expect("the store name is owned");

    let store_proxy = Proxy::new(&client_conn, SERVICE, OBJECT_PATH, "org.niti.TrustStore1")
        .await
        .expect("the store proxy binds");

    let ready = store_proxy.call::<_, _, bool>("IsReady", &()).await;
    if can_list {
        assert!(ready.unwrap());
    } else {
        assert_denied(ready);
    }
    let candidates = store_proxy
        .call::<_, _, Vec<TrustCandidateRow>>("ListManagedTrustCandidates", &())
        .await;
    if can_list {
        let rows = candidates.expect("the daemon can read the snapshot");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, CA_ID);
    } else {
        assert_denied(candidates);
    }
    assert_denied(
        store_proxy
            .call::<_, _, TrustReceiptWire>("ApplyTrust", &("denied-op", CA_ID, true))
            .await,
    );
    let outcome = store_proxy
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("denied-op", CA_ID, true))
        .await;
    if can_list {
        assert_eq!(error_name(outcome.expect_err("no receipt exists yet")), UNAVAILABLE);
    } else {
        assert_denied(outcome);
    }
    assert_denied(
        store_proxy
            .call::<_, _, TrustReceiptWire>("ResolveTrust", &("denied-op", CA_ID, true))
            .await,
    );
    let backend = backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 0);
    assert_eq!(backend.apply_trust_calls, 0);
    assert_eq!(backend.outcome_reads, usize::from(can_list));
    assert_eq!(backend.resolve_calls, 0);
}

#[tokio::test]
async fn executor_pending_alone_blocks_snapshots_and_new_tokens_until_resolved() {
    let env = TestEnv::start().await;
    let store = env.store_proxy().await;
    let daemon = env.daemon_proxy().await;
    let interrupted = Change {
        operation_id: "interrupted".into(),
        credential_id: CA_ID.into(),
        trusted: true,
    };
    {
        let mut backend = env.backend.lock().unwrap();
        backend.prepare(&Pending {
            change: interrupted.clone(),
            previous_anchor: None,
        }).unwrap();
        backend.replace_anchor(CA_ID, Some(CA_PEM)).unwrap();
    }
    assert!(env.state.pending_trust().await.unwrap().is_none());
    assert!(!store.call::<_, _, bool>("IsReady", &()).await.unwrap());
    let rows = store.call::<_, _, Vec<TrustCandidateRow>>("ListManagedTrustCandidates", &()).await;
    assert_eq!(error_name(rows.unwrap_err()), UNAVAILABLE);
    let snapshot = daemon.call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &()).await;
    assert_eq!(error_name(snapshot.unwrap_err()), UNAVAILABLE);
    assert_eq!(error_name(env.set_trust(CA_ID, true, "next").await.unwrap_err()), UNAVAILABLE);
    assert!(env.state.pending_trust().await.unwrap().is_none());
    assert!(env.state.drain_events(0).await.unwrap().is_empty());
    assert_eq!(env.backend.lock().unwrap().apply_trust_calls, 0);
    let late = store.call::<_, _, TrustReceiptWire>("ApplyTrust", &("late", CA_ID, true)).await;
    assert_eq!(error_name(late.unwrap_err()), UNAVAILABLE);
    {
        let backend = env.backend.lock().unwrap();
        assert_eq!(backend.pending.as_ref().unwrap().change, interrupted);
        assert!(backend.finished.is_empty());
    }
    let receipt: TrustReceiptWire = store
        .call("ResolveTrust", &("interrupted", CA_ID, true))
        .await
        .unwrap();
    assert_eq!(receipt.3, "RolledBack");
    assert!(store.call::<_, _, bool>("IsReady", &()).await.unwrap());
    let rows: Vec<TrustCandidateRow> = store.call("ListManagedTrustCandidates", &()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, CA_ID);
    assert!(!rows[0].4);
    assert_eq!(env.set_trust(CA_ID, true, "next").await.unwrap(), "next");
}

#[tokio::test]
async fn one_shot_launcher_checks_the_current_owner_and_daemon_uid_before_running() {
    struct Dispatch(tokio::sync::mpsc::UnboundedSender<String>);
    #[interface(name = "org.niti.TrustDispatch1")]
    impl Dispatch {
        async fn arm(&self, launch_id: String, #[zbus(connection)] connection: &Connection) {
            if launch_id == "reacquire" {
                connection.release_name("org.niti.v1").await.unwrap();
                connection.request_name("org.niti.v1").await.unwrap();
            }
            self.0.send(launch_id).unwrap();
        }
    }

    struct Capture(tokio::sync::mpsc::UnboundedSender<LaunchRequest>);
    #[async_trait::async_trait]
    impl SessionRunner for Capture {
        async fn run(&self, request: LaunchRequest) -> niti_core::Result<()> {
            self.0.send(request).map_err(|_| ApiError::ServiceUnavailable)
        }
    }

    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let peer = connect(&bus.address()).await;
    let receiver = connect(&bus.address()).await;
    let uid = DBusProxy::new(&daemon).await.unwrap()
        .get_connection_unix_user(daemon.unique_name().unwrap().to_owned().into()).await.unwrap();
    daemon.request_name("org.niti.v1").await.unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let destination = receiver.unique_name().unwrap().as_str();
    let interface = "org.niti.TrustLauncher1";
    for (path, expected) in [("/launcher", uid), ("/wrong", uid ^ 1)] {
        receiver.object_server().at(path, TrustLauncher::new(expected, Capture(tx.clone()))).await.unwrap();
    }
    let old = Proxy::new(&daemon, destination, "/launcher", interface).await.unwrap();
    let other = Proxy::new(&peer, destination, "/launcher", interface).await.unwrap();
    let wrong = Proxy::new(&daemon, destination, "/wrong", interface).await.unwrap();
    for caller in [&other, &wrong] {
        assert_denied(caller.call::<_, _, bool>("Ready", &()).await);
        assert_denied(caller.call::<_, _, ()>("Launch", &("invalid",)).await);
    }
    assert!(rx.try_recv().is_err());
    assert!(old.call::<_, _, bool>("Ready", &()).await.unwrap());
    old.call::<_, _, ()>("Launch", &("pending",)).await.unwrap();
    let pending = rx.try_recv().unwrap();
    let (arms, mut armed) = tokio::sync::mpsc::unbounded_channel();
    for connection in [&daemon, &peer] {
        connection.object_server().at("/org/niti/TrustDispatch1", Dispatch(arms.clone())).await.unwrap();
    }
    daemon.release_name("org.niti.v1").await.unwrap();
    peer.request_name("org.niti.v1").await.unwrap();
    assert_denied(old.call::<_, _, ()>("Launch", &("stale",)).await);
    assert!(rx.try_recv().is_err());
    assert!(other.call::<_, _, bool>("Ready", &()).await.unwrap());
    assert!(pending.arm(&receiver).await.is_err());
    assert!(armed.try_recv().is_err());
    other.call::<_, _, ()>("Launch", &("current",)).await.unwrap();
    assert_eq!(rx.try_recv().unwrap().arm(&receiver).await.unwrap(), "current");
    assert_eq!(armed.try_recv().unwrap(), "current");
    other.call::<_, _, ()>("Launch", &("reacquire",)).await.unwrap();
    assert!(rx.try_recv().unwrap().arm(&receiver).await.is_err());
    assert_eq!(armed.try_recv().unwrap(), "reacquire");
}

#[tokio::test]
async fn one_shot_wrong_daemon_uid_never_opens_the_writer() {
    let env = TestEnv::with_dispatch(Some(true)).await;
    assert_eq!(error_name(env.set_trust(CA_ID, true, "bad-owner").await.unwrap_err()), UNAVAILABLE);
    assert!(env.state.pending_trust().await.unwrap().is_some());
    assert!(env.state.drain_events(0).await.unwrap().is_empty());
    let backend = env.backend.lock().unwrap();
    assert_eq!((backend.apply_trust_calls, backend.writes), (0, 0));
}

#[tokio::test]
async fn one_shot_recovers_a_lost_file_receipt_without_republishing() {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    let tree = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir()).unwrap();
    let name = format!("niti-{}.pem", CA_ID.strip_prefix("sha256:").unwrap());
    let path = |dir: &str| tree.path().join(dir).join(&name);
    for dir in ["source", "anchors", "effective", "secondary", "state"] {
        fs::DirBuilder::new().mode(0o700).create(tree.path().join(dir)).unwrap();
    }
    File::options().write(true).create_new(true).mode(0o600)
        .open(path("source")).unwrap().write_all(CA_PEM).unwrap();
    let root = Arc::new(File::open(tree.path()).unwrap());
    drop(FixtureBackend::open(&root, true).unwrap());
    let env = TestEnv::configured(Some(false), Some(root.clone())).await;
    env.backend.lock().unwrap().lose_reply = true;
    assert_eq!(error_name(env.set_trust(CA_ID, true, "file-add").await.unwrap_err()), UNAVAILABLE);
    assert!(env.state.pending_trust().await.unwrap().is_some());
    assert!(env.state.drain_events(0).await.unwrap().is_empty());
    for dir in ["anchors", "effective", "secondary"] {
        assert_eq!(fs::read(path(dir)).unwrap(), CA_PEM);
    }
    assert_eq!(error_name(env.set_trust(CA_ID, false, "file-remove").await.unwrap_err()), UNAVAILABLE);
    let store = env.store_proxy().await;
    let journal = tree.path().join("state/journal.json");
    let committed = fs::read(&journal).unwrap();
    let missing = store.call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("unknown", CA_ID, true)).await.unwrap_err();
    assert_eq!(error_name(missing), "org.niti.error.TrustUnresolved");
    for wrong in [("file-add", CA_ID, false), ("file-add", MISSING_ID, true)] {
        let error = store.call::<_, _, TrustReceiptWire>("GetTrustOutcome", &wrong).await.unwrap_err();
        assert_eq!(error_name(error), UNAVAILABLE);
    }
    let source = tree.path().join("source");
    let offline = tree.path().join("offline");
    fs::rename(&source, &offline).unwrap();
    assert!(!store.call::<_, _, bool>("IsReady", &()).await.unwrap());
    env.trust.recover_pending().await.unwrap();
    assert_eq!(fs::read(&journal).unwrap(), committed);
    fs::rename(offline, source).unwrap();
    assert!(env.state.pending_trust().await.unwrap().is_none());
    assert_eq!(env.set_trust(CA_ID, true, "file-add").await.unwrap(), "file-add");
    assert_eq!(env.state.drain_events(0).await.unwrap().len(), 1);
    assert_eq!(env.backend.lock().unwrap().apply_trust_calls, 1);
    assert_eq!(env.set_trust(CA_ID, false, "file-remove").await.unwrap(), "file-remove");
    for dir in ["anchors", "effective", "secondary"] {
        assert!(!path(dir).try_exists().unwrap());
    }
    assert_eq!(fs::read(path("source")).unwrap(), CA_PEM);
    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    assert!(reopened.pending().unwrap().is_none());
    for (token, trusted) in [("file-add", true), ("file-remove", false)] {
        let record = reopened.finished(token).unwrap().unwrap();
        let receipt: TrustReceiptWire = TrustReceipt::try_from(record).unwrap().into();
        assert_eq!(receipt, (token.into(), CA_ID.into(), trusted, "Applied".into()));
    }
    assert_eq!(env.backend.lock().unwrap().apply_trust_calls, 2);
}

#[tokio::test]
async fn one_shot_file_resolution_requires_a_readable_journal_and_never_reapplies() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    for (interrupted, server_token) in [(false, false), (true, false), (false, true)] {
        let tree = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir()).unwrap();
        for dir in ["source", "anchors", "effective", "secondary", "state"] {
            fs::DirBuilder::new().mode(0o700).create(tree.path().join(dir)).unwrap();
        }
        let root = Arc::new(File::open(tree.path()).unwrap());
        let change = Change { operation_id: "resolve-file".into(), credential_id: CA_ID.into(), trusted: true };
        let mut writer = FixtureBackend::open(&root, true).unwrap();
        if interrupted {
            writer.prepare(&Pending { change: change.clone(), previous_anchor: None }).unwrap();
            writer.replace_anchor(CA_ID, Some(CA_PEM)).unwrap();
            writer.refresh_trust().unwrap();
        }
        drop(writer);
        let env = TestEnv::configured(Some(false), Some(root.clone())).await;
        let token = if server_token { "" } else { "resolve-file" };
        let request = TrustRequest::new(env.daemon_uid, CA_ID, true, token.into()).unwrap();
        let change = Change { operation_id: request.operation_id().as_str().to_owned(), ..change };
        assert_eq!(env.state.begin_trust(&request, true).await.unwrap(), TrustAdmission::Reserved);
        assert_eq!(env.trust.recover_pending().await, Err(ApiError::ServiceUnavailable));
        let journal = tree.path().join("state/journal.json");
        let original = fs::read(&journal).unwrap();
        fs::write(&journal, b"{").unwrap();
        assert_eq!(error_name(env.set_trust(CA_ID, true, token).await.unwrap_err()), UNAVAILABLE);
        assert_eq!(env.backend.lock().unwrap().apply_trust_calls, 0);
        assert_eq!(fs::read(&journal).unwrap(), b"{");
        assert_eq!(env.state.pending_trust().await.unwrap(), Some(request));
        fs::write(&journal, original).unwrap();
        if server_token {
            assert_eq!(error_name(env.set_trust(CA_ID, false, "").await.unwrap_err()), UNAVAILABLE);
            assert_eq!(env.backend.lock().unwrap().apply_trust_calls, 0);
        }
        assert_eq!(error_name(env.set_trust(CA_ID, true, token).await.unwrap_err()), "org.niti.error.Failed");
        assert!(env.state.pending_trust().await.unwrap().is_none());
        let record = read_receipt(&root, &change).unwrap().unwrap();
        let receipt: TrustReceiptWire = TrustReceipt::try_from(record).unwrap().into();
        assert_eq!(receipt.3, if interrupted { "RolledBack" } else { "NotApplied" });
        for dir in ["anchors", "effective", "secondary"] {
            assert_eq!(fs::read_dir(tree.path().join(dir)).unwrap().count(), 0);
        }
        assert!(env.state.drain_events(0).await.unwrap().is_empty());
        assert_eq!(env.backend.lock().unwrap().apply_trust_calls, 1);
    }
}

#[tokio::test]
async fn one_shot_add_and_remove_persist_applied_receipts() {
    check_add_and_remove(TestEnv::with_dispatch(Some(false)).await).await;
}

#[tokio::test]
async fn public_add_and_remove_persist_applied_receipts() {
    check_add_and_remove(TestEnv::start().await).await;
}

async fn check_add_and_remove(env: TestEnv) {
    let store = env.store_proxy().await;

    assert_eq!(env.set_trust(CA_ID, true, "add-op").await.expect("the add dispatches").as_str(), "add-op");
    let receipt: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("add-op", CA_ID, true))
        .await
        .expect("the add receipt persists");
    assert_eq!(receipt, ("add-op".to_string(), CA_ID.to_string(), true, "Applied".to_string()));

    let rows: Vec<TrustCandidateRow> = store
        .call::<_, _, Vec<TrustCandidateRow>>("ListManagedTrustCandidates", &())
        .await
        .expect("the list reads the backend");
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].3, rows[0].4), (true, true));

    assert_eq!(
        env.set_trust(CA_ID, false, "remove-op").await.expect("the remove dispatches").as_str(),
        "remove-op"
    );
    let receipt: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("remove-op", CA_ID, false))
        .await
        .expect("the remove receipt persists");
    assert_eq!(receipt.3, "Applied");

    let rows: Vec<TrustCandidateRow> = store
        .call::<_, _, Vec<TrustCandidateRow>>("ListManagedTrustCandidates", &())
        .await
        .expect("the list reads the backend");
    assert_eq!(rows[0].4, false);

    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 2);
    assert_eq!(backend.apply_trust_calls, 2);
    let entry = backend.entry(CA_ID).expect("the fixture entry exists");
    assert!(entry.anchor.is_none());
    assert!(entry.effective.is_none());
}

/// A committed operation replays its exact persisted outcome; a new operation
/// on an already-trusted anchor is `Unchanged` and persists its own receipt.
#[tokio::test]
async fn exact_replay_returns_the_persisted_outcome_new_change_is_unchanged() {
    let env = TestEnv::start().await;
    let store = env.store_proxy().await;

    assert_eq!(env.set_trust(CA_ID, true, "add-op").await.expect("the add dispatches").as_str(), "add-op");
    let replay: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("ApplyTrust", &("add-op", CA_ID, true))
        .await
        .expect("the exact replay answers");
    assert_eq!(replay.3, "Applied");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 1);
    assert_eq!(backend.apply_trust_calls, 2);
    assert_eq!(backend.outcome_reads, 0);
    drop(backend);

    let new_op: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("ApplyTrust", &("add-op-2", CA_ID, true))
        .await
        .expect("the new change answers");
    assert_eq!(new_op.3, "Unchanged");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 2);
    assert_eq!(backend.apply_trust_calls, 3);
    drop(backend);

    assert_eq!(env.set_trust(CA_ID, true, "add-op").await.expect("the daemon replays without dispatching").as_str(), "add-op");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 2);
    assert_eq!(backend.apply_trust_calls, 3);
    drop(backend);
    assert_eq!(env.state.pending_trust().await.expect("the state journal reads"), None);

    let lookup: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("add-op-2", CA_ID, true))
        .await
        .expect("the unchanged receipt persists");
    assert_eq!(lookup.3, "Unchanged");
    let exact: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("add-op", CA_ID, true))
        .await
        .expect("the applied receipt persists");
    assert_eq!(exact.3, "Applied");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.outcome_reads, 2);
    assert_eq!(backend.apply_trust_calls, 3);
}

/// A credential id with no persisted source yields a persisted `NotFound`
/// receipt, and a journal-rejected terminal record compensates with a
/// persisted `RolledBack` fence that blocks redispatch.
#[tokio::test]
async fn missing_ca_persists_not_found_and_compensation_records_the_rollback_fence() {
    let env = TestEnv::start().await;
    let store = env.store_proxy().await;

    let missing = env.set_trust(MISSING_ID, true, "missing-op").await;
    assert_eq!(error_name(missing.unwrap_err()), "org.niti.error.NotFound");

    let receipt: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("missing-op", MISSING_ID, true))
        .await
        .expect("the not-found receipt persists");
    assert_eq!(receipt.3, "NotFound");

    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 1);
    assert_eq!(backend.apply_trust_calls, 1);
    assert_eq!(backend.outcome_reads, 1);
    drop(backend);

    {
        let mut backend = env.backend.lock().expect("the backend lock is not poisoned");
        backend.reject_finish = true;
    }
    let compensation = env.set_trust(CA_ID, true, "comp-op").await;
    assert_eq!(error_name(compensation.unwrap_err()), "org.niti.error.Failed");

    let receipt: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("comp-op", CA_ID, true))
        .await
        .expect("the compensation receipt persists");
    assert_eq!(receipt.3, "RolledBack");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 2);
    assert_eq!(backend.apply_trust_calls, 2);
    assert_eq!(backend.resolve_calls, 0);
    drop(backend);

    let fenced: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("ApplyTrust", &("comp-op", CA_ID, true))
        .await
        .expect("the fence answers from the persisted record");
    assert_eq!(fenced.3, "RolledBack");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 2);
    assert_eq!(backend.apply_trust_calls, 3);
    let entry = backend.entry(CA_ID).expect("the fixture entry exists");
    assert!(entry.anchor.is_none());
    assert!(entry.effective.is_none());
    drop(backend);

    assert_eq!(
        error_name(env.set_trust(CA_ID, true, "comp-op").await.unwrap_err()),
        "org.niti.error.Failed"
    );
    assert_eq!(env.backend.lock().expect("the backend lock is not poisoned").apply_trust_calls, 3);

    let events = env.state.drain_events(0).await.expect("the event journal drains");
    assert!(events.is_empty());
}

/// The commit persists before the reply is lost, so the exact receipt is
/// recovered by a read-only lookup with no redispatch, and the open
/// reservation closes on the replayed answer.
#[tokio::test]
async fn lost_commit_reply_recovers_by_lookup_without_redispatch() {
    check_lost_reply(TestEnv::start().await).await;
}

#[tokio::test]
async fn one_shot_cannot_confirm_from_memory_when_receipt_read_fails() {
    check_lost_reply(TestEnv::with_dispatch(Some(false)).await).await;
}

async fn check_lost_reply(env: TestEnv) {
    let store = env.store_proxy().await;

    {
        let mut backend = env.backend.lock().expect("the backend lock is not poisoned");
        backend.lose_reply = true;
    }
    let lost = env.set_trust(CA_ID, true, "lost-op").await;
    assert_eq!(error_name(lost.unwrap_err()), UNAVAILABLE);
    let request = TrustRequest::new(env.daemon_uid, CA_ID, true, "lost-op".to_owned())
        .expect("the lost request is well formed");
    assert_eq!(env.state.pending_trust().await.expect("the state journal reads"), Some(request));

    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 1);
    assert_eq!(backend.apply_trust_calls, 1);
    assert_eq!(backend.outcome_reads, 0);
    let entry = backend.entry(CA_ID).expect("the fixture entry exists");
    assert!(entry.anchor.is_some());
    assert!(entry.anchor == entry.effective);
    drop(backend);

    let events = env.state.drain_events(0).await.expect("the event journal drains");
    assert!(events.is_empty());

    let receipt: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("lost-op", CA_ID, true))
        .await
        .expect("the persisted receipt recovers by lookup");
    assert_eq!(receipt.3, "Applied");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 1);
    assert_eq!(backend.apply_trust_calls, 1);
    assert_eq!(backend.outcome_reads, 1);
    drop(backend);

    assert_eq!(
        env.set_trust(CA_ID, true, "lost-op")
            .await
            .expect("the replayed reservation names the operation")
            .as_str(),
        "lost-op"
    );
    assert!(env.state.pending_trust().await.expect("the state journal reads").is_none());
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 1);
    assert_eq!(backend.apply_trust_calls, 1);
    assert_eq!(backend.outcome_reads, 2);
    drop(backend);

    let events = env.state.drain_events(0).await.expect("the event journal drains");
    assert_eq!(events.len(), 1);
    let recovered = &events[0];
    assert_eq!(recovered.event_type, "CredentialChanged");
    assert_eq!(recovered.operation_id.as_deref(), Some("lost-op"));
    assert_eq!(recovered.payload["credential_id"], serde_json::json!(CA_ID));
    assert_eq!(recovered.payload["change"], serde_json::json!("trust_added"));
}

/// A pre-dispatch reservation leaves no store record, so the read-only lookup
/// answers nothing and writes nothing; the explicit resolve fences the delayed
/// apply with a persisted `NotApplied` record that blocks any later dispatch.
#[tokio::test]
async fn pre_dispatch_reservation_read_only_lookup_and_resolve_fence() {
    let env = TestEnv::start().await;
    let store = env.store_proxy().await;

    let request = TrustRequest::new(env.daemon_uid, CA_ID, true, "reserved-op".to_owned())
        .expect("the reservation request is well formed");
    assert_eq!(
        env.state.begin_trust(&request, true).await.expect("the reservation opens"),
        TrustAdmission::Reserved
    );
    assert!(env.state.pending_trust().await.expect("the state journal reads").as_ref() == Some(&request));
    let events = env.state.drain_events(0).await.expect("the event journal drains");
    assert!(events.is_empty());

    let lookup = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("reserved-op", CA_ID, true))
        .await;
    assert_eq!(error_name(lookup.unwrap_err()), UNAVAILABLE);
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 0);
    assert_eq!(backend.apply_trust_calls, 0);
    assert_eq!(backend.outcome_reads, 1);
    assert_eq!(backend.resolve_calls, 0);
    drop(backend);
    assert!(env.state.pending_trust().await.expect("the state journal reads").is_some());
    assert!(env.state.drain_events(0).await.expect("the event journal drains").is_empty());

    assert_eq!(env.trust.recover_pending().await.unwrap_err(), ApiError::ServiceUnavailable);
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.outcome_reads, 2);
    assert_eq!(backend.writes, 0);
    assert_eq!(backend.resolve_calls, 0);
    drop(backend);
    assert!(env.state.pending_trust().await.expect("the state journal reads").is_some());

    assert_eq!(env.trust.resolve_pending().await.unwrap_err(), ApiError::Failed);
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.resolve_calls, 1);
    assert_eq!(backend.writes, 1);
    assert_eq!(backend.apply_trust_calls, 0);
    let entry = backend.entry(CA_ID).expect("the fixture entry exists");
    assert!(entry.anchor.is_none());
    assert!(entry.effective.is_none());
    drop(backend);
    assert!(env.state.pending_trust().await.expect("the state journal reads").is_none());
    let events = env.state.drain_events(0).await.expect("the event journal drains");
    assert!(events.is_empty(), "the not-applied fence publishes no event");

    let receipt: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("GetTrustOutcome", &("reserved-op", CA_ID, true))
        .await
        .expect("the not-applied fence persists");
    assert_eq!(receipt.3, "NotApplied");
    assert_eq!(env.backend.lock().expect("the backend lock is not poisoned").outcome_reads, 3);

    let fenced: TrustReceiptWire = store
        .call::<_, _, TrustReceiptWire>("ApplyTrust", &("reserved-op", CA_ID, true))
        .await
        .expect("the fenced apply answers from the persisted record");
    assert_eq!(fenced.3, "NotApplied");
    let backend = env.backend.lock().expect("the backend lock is not poisoned");
    assert_eq!(backend.writes, 1);
    assert_eq!(backend.apply_trust_calls, 1);
    drop(backend);

    assert_eq!(
        error_name(env.set_trust(CA_ID, true, "reserved-op").await.unwrap_err()),
        "org.niti.error.Failed"
    );
    assert_eq!(env.backend.lock().expect("the backend lock is not poisoned").apply_trust_calls, 1);
    assert!(env.state.drain_events(0).await.expect("the event journal drains").is_empty());
}