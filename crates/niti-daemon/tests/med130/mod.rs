use std::{
    collections::HashMap,
    env, fs,
    future::Future,
    io::{Read, Write},
    os::fd::OwnedFd,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use futures::StreamExt;
use niti_core::{AgentClientConfig, ApiError, DaemonApi, StateManager, SystemAgentClient};
use niti_daemon::{
    agent::SystemAgentProxy,
    authorization::Authorizer,
    other::secrets::{Broker, Channel, Operations, Request},
    wifi::{
        nm::NetworkManager,
        provider::{DisconnectFailure, LinkState, NetworkProvider, WifiTarget},
        SessionBrokers, WifiConfig,
    },
};
use serde::Deserialize;
use serde_json::{json, Value};
use zbus::{connection::Builder, Connection, OwnedObjectPath, OwnedVariant, Proxy};

use crate::login_fixture;

pub const ACTIVE: &str = "/org/freedesktop/NetworkManager/ActiveConnection/7";
pub const REPLACEMENT: &str = "/org/freedesktop/NetworkManager/ActiveConnection/17";
pub const UNAVAILABLE: &str = "org.niti.error.ServiceUnavailable";
pub const INVALID: &str = "org.niti.error.InvalidArg";
pub const CONFLICT: &str = "org.niti.error.Conflict";
pub const DENIED: &str = "org.niti.UserWifi1.Error.Denied";
const CONTROL: &str = "org.niti.test.Wifi";
const DAEMON: &str = "org.niti.v1";
const ROOT: &str = "/org/niti/v1";
const WIFI: &str = "org.niti.v1.Wifi";
const STATE: &str = "org.niti.v1.Connection";
const USER: &str = "org.niti.UserWifi1";
const USER_PATH: &str = "/org/niti/UserWifi1";
type Dictionary = HashMap<String, OwnedVariant>;

#[derive(Default)]
pub struct MachineProbe {
    calls: AtomicUsize,
}

impl MachineProbe {
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Broker for MachineProbe {
    fn open(&self, _: &Request) -> niti_core::Result<Channel> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::ServiceUnavailable)
    }

    async fn open_async(&self, _: &Request) -> niti_core::Result<Channel> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::ServiceUnavailable)
    }

    fn revoke(&self, _: &Request) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

struct LoseOwnershipAfterCommit(NetworkManager);

#[async_trait]
impl NetworkProvider for LoseOwnershipAfterCommit {
    async fn psk_profile(&self, link: &str, ssid: &str) -> Result<WifiTarget, ApiError> {
        self.0.psk_profile(link, ssid).await
    }

    async fn confirm_active(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError> {
        let active = self.0.confirm_active(target, receipt).await?;
        if active && target.interface == "wlan0" {
            let db = rusqlite::Connection::open_with_flags(
                "state.sqlite3",
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            target.ownership.watch(futures::stream::poll_fn(move |_| {
                let committed: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM connection_states c
                     JOIN operations o ON o.id = c.operation_id
                     WHERE c.link_name = 'wlan0' AND c.operation_id = 'connect'
                     AND c.state = 'Connected' AND o.status = 'completed')",
                    [],
                    |row| row.get(0),
                ).unwrap();
                if committed {
                    std::task::Poll::Ready(Some(()))
                } else {
                    std::task::Poll::Pending
                }
            }).boxed());
        }
        Ok(active)
    }

    async fn confirm_cleanup(&self, target: &WifiTarget, receipt: &OwnedObjectPath) -> Result<(), ApiError> {
        self.0.confirm_cleanup(target, receipt).await
    }

    async fn settled_cleanup(&self, target: &WifiTarget, receipt: Option<&OwnedObjectPath>) -> Result<(), ApiError> {
        self.0.settled_cleanup(target, receipt).await
    }

    async fn confirm_disconnected(&self, target: &WifiTarget, receipt: &OwnedObjectPath) -> Result<bool, ApiError> {
        self.0.confirm_disconnected(target, receipt).await
    }

    async fn disconnect(&self, target: &WifiTarget, receipt: &OwnedObjectPath) -> Result<(), DisconnectFailure> {
        self.0.disconnect(target, receipt).await
    }

    async fn link_state(&self, link: &str, ssid: &str) -> Result<(WifiTarget, LinkState), ApiError> {
        self.0.link_state(link, ssid).await
    }

    async fn recovery_changes(&self) -> Result<futures::stream::BoxStream<'static, ()>, ApiError> {
        self.0.recovery_changes().await
    }
}

pub fn isolated<F: Future<Output = ()>>(test: impl FnOnce(Arc<Rig>) -> F) {
    let name = std::thread::current().name().unwrap().to_owned();
    if env::var("NITI_PRIVATE_WIFI_CASE").as_deref() != Ok(name.as_str()) {
        let dir = tempfile::tempdir_in(env::temp_dir()).unwrap();
        let status = Command::new("python3")
            .env_clear()
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .arg("-B")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/med130/runner.py"))
            .arg(env::current_exe().unwrap())
            .arg(name)
            .current_dir(dir.path())
            .status()
            .unwrap();
        assert!(status.success(), "private Wi-Fi case failed");
        return;
    }
    let root = env::current_dir().unwrap();
    for kind in ["system", "session"] {
        let var = format!("DBUS_{}_BUS_ADDRESS", kind.to_uppercase());
        let address = env::var(var).unwrap();
        let path = address.strip_prefix("unix:path=").unwrap_or(address.as_str());
        assert!(
            !path.contains(['&', ',', ';', ':', '<', '>', '"', '\'', ' ']),
            "unsafe private bus address characters"
        );
        assert_eq!(address, format!("unix:path={}/{kind}", root.display()));
    }
    let mut marker = Vec::new();
    std::io::stdin().read_to_end(&mut marker).unwrap();
    assert!(!marker.is_empty());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let rig = Arc::new(Rig::new(marker).await);
            test(rig.clone()).await;
            rig.assert_machine_untouched();
            let trace = rig.snapshot().await;
            let journal = rig.api.drain_events(0).await.unwrap();
            rig.clean(format!("{journal:?}").as_bytes());
            assert_eq!(trace.events.len(), journal.len(), "signal/journal count");
            for (event, committed) in trace.events.iter().zip(journal) {
                assert_eq!(committed.event_type, "ConnectionStateChanged");
                assert_eq!(event["state"], committed.payload["state"]);
                assert_eq!(event["operation_id"], committed.payload["operation_id"]);
            }
            rig.clean(&fs::read("state.sqlite3").unwrap());
            for arg in env::args_os() {
                rig.clean(arg.as_encoded_bytes());
            }
            for (key, value) in env::vars_os() {
                rig.clean(key.as_encoded_bytes());
                rig.clean(value.as_encoded_bytes());
            }
            if !trace.events.is_empty() {
                rig.clean(&fs::read("state.sqlite3-wal").unwrap());
            }
            println!("wifi-check-complete");
        });
}

async fn bus() -> Connection {
    let address = env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap();
    Builder::address(address.as_str()).build().await.unwrap()
}

pub struct Rig {
    pub marker: Vec<u8>,
    pub session: login_fixture::Session,
    _login: Connection,
    daemon: Connection,
    broker: Connection,
    client: Connection,
    api: Arc<DaemonApi>,
    fixture: Proxy<'static>,
    owner: String,
    machine: Arc<MachineProbe>,
}

#[derive(Deserialize, Debug)]
pub struct Trace {
    pub entries: Vec<String>,
    pub events: Vec<Value>,
    pub current: String,
    pub slot: u64,
    violations: Vec<String>,
}

impl Trace {
    pub fn count(&self, label: &str) -> usize {
        self.entries.iter().filter(|entry| *entry == label).count()
    }

    pub fn ordered(&self, labels: &[&str]) {
        let mut entries = self.entries.iter();
        for label in labels {
            assert!(entries.any(|e| e == label), "missing {label} in order: {self:?}");
        }
    }

    pub fn no_write(&self) {
        assert_eq!(self.count("write"), 0);
        assert_eq!(self.count("persisted"), 0);
    }

    pub fn no_disconnect(&self) {
        assert!(!self.entries.iter().any(|e| e.starts_with("device-disconnect:")));
    }

    pub fn rollback(&self) {
        self.no_write();
        self.no_disconnect();
        assert_eq!(self.count(&format!("deactivate:{ACTIVE}")), 1);
        assert_eq!(self.count("Connected"), 0);
    }

    pub fn lifecycle(&self, prefix: usize, failure: Option<&str>) {
        let mut expected: Vec<Value> = [
            "Validating",
            "PreparingCredentials",
            "StartingProvider",
            "Connecting",
            "ApplyingNetworkPolicy",
            "Connected",
        ]
        .iter()
        .take(prefix)
        .map(|state| json!({"state": state, "link_name": "wlan0", "operation_id": "connect"}))
        .collect();
        if let Some(error) = failure {
            let mut terminal = json!({"state": "Disconnected", "link_name": "wlan0",
                                      "operation_id": "connect", "reason": "cancelled"});
            if error != "cancelled" {
                terminal["reason"] = json!("failed");
                terminal["error"] = json!(error);
            }
            expected.push(terminal);
        }
        assert_eq!(self.events, expected);
    }
}

pub fn rejected<T>(result: zbus::Result<T>, name: &str, id: Option<&str>) {
    let Err(zbus::Error::MethodError(error, detail, _)) = result else {
        panic!("expected D-Bus rejection {name}");
    };
    assert_eq!(error.as_str(), name);
    if name == CONFLICT || name.starts_with("org.niti.UserWifi1.Error.") {
        assert_eq!(detail.as_deref().filter(|s| !s.is_empty()), id);
    }
}

impl Rig {
    async fn new(marker: Vec<u8>) -> Self {
        let uid = rustix::process::getuid().as_raw();
        assert_ne!(uid, 0);
        let login = bus().await;
        let session = login_fixture::serve(&login, uid).await;
        let daemon = bus().await;
        daemon.request_name(DAEMON).await.unwrap();
        let broker = bus().await;
        let address = env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap();
        niti_secrets::user::wifi_session::register(&broker, uid, uid, move || {
            let addr = address.clone();
            async move { Builder::address(addr.as_str()).build().await }
        })
        .await
        .unwrap();
        broker.request_name(format!("org.niti.UserSecret1.u{uid}")).await.unwrap();
        let client = bus().await;
        let fixture = Proxy::new_owned(client.clone(), CONTROL, "/fixture", CONTROL).await.unwrap();
        let owner = fixture
            .call("Observe", &(daemon.unique_name().unwrap().as_str(),
                               broker.unique_name().unwrap().as_str(),
                               client.unique_name().unwrap().as_str()))
            .await
            .unwrap();
        let state = StateManager::new(Some(env::var("NITI_STATE_DIR").unwrap())).await.unwrap();
        let api = Arc::new(DaemonApi::new(Arc::new(state)));
        let sessions = Arc::new(SessionBrokers::new());
        let machine = Arc::new(MachineProbe::default());
        let agent = SystemAgentProxy::new(&daemon).await.unwrap();
        niti_daemon::register_interfaces_with_wifi(
            daemon.clone(),
            api.clone(),
            Arc::new(SystemAgentClient::new(AgentClientConfig::default(), Arc::new(agent))),
            Authorizer::system(&daemon).await.unwrap(),
            "M4".to_owned(),
            Some(Operations::new(sessions.clone(), machine.clone())),
            Some(WifiConfig {
                sessions,
                daemon_uid: uid,
                provider: if env::var("NITI_PRIVATE_WIFI_CASE").as_deref()
                    == Ok("ownership_lost_after_commit_discards_without_save")
                {
                    Arc::new(LoseOwnershipAfterCommit(NetworkManager::new(daemon.clone())))
                } else {
                    Arc::new(NetworkManager::new(daemon.clone()))
                },
            }),
        )
        .await
        .unwrap();
        Self { marker, session, _login: login, daemon, broker, client, api, fixture, owner, machine }
    }

    pub fn assert_machine_untouched(&self) {
        assert_eq!(self.machine.calls(), 0, "machine broker called on user Wi-Fi path");
    }

    fn clean(&self, bytes: &[u8]) {
        assert!(!bytes.windows(self.marker.len()).any(|b| b == self.marker), "marker escaped");
    }

    fn checked_reply(&self, result: zbus::Result<zbus::Message>) -> zbus::Result<zbus::Message> {
        match &result {
            Ok(reply) => self.clean(reply.data().bytes()),
            Err(zbus::Error::MethodError(name, detail, reply)) => {
                assert!(reply.data().fds().is_empty(), "error carried a descriptor");
                self.clean(name.as_str().as_bytes());
                self.clean(detail.as_deref().unwrap_or_default().as_bytes());
                self.clean(reply.data().bytes());
            }
            Err(_) => {}
        }
        result
    }

    pub async fn snapshot(&self) -> Trace {
        let json: String = self.fixture.call("Snapshot", &()).await.unwrap();
        self.clean(json.as_bytes());
        let snapshot: Trace = serde_json::from_str(&json).unwrap();
        assert!(snapshot.violations.is_empty(), "{snapshot:?}");
        snapshot
    }

    pub async fn wait_n(&self, entry: &str, count: u32) {
        let args = (entry, count);
        let wait = self.fixture.call::<_, _, ()>("Wait", &args);
        if !matches!(tokio::time::timeout(Duration::from_secs(10), wait).await, Ok(Ok(()))) {
            panic!("missing {entry} #{count}: {:?}", self.snapshot().await);
        }
    }

    pub async fn wait(&self, entry: &str) {
        self.wait_n(entry, 1).await;
    }

    pub async fn wait_unresolved_activation(&self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let rows = self.api.state().pending_wifi_cleanups(deadline).await.unwrap();
            if !rows.is_empty() {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].operation_id.as_str(), "connect");
                assert_eq!(rows[0].link_name, "wlan0");
                assert_eq!(rows[0].dispatch.as_deref(), Some("possibly_dispatched"));
                assert_eq!(rows[0].receipt, None);
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    pub async fn mode(&self, mode: &str) {
        self.fixture.call::<_, _, ()>("Mode", &(mode,)).await.unwrap();
    }

    pub async fn release(&self, gate: &str) {
        self.fixture.call::<_, _, ()>("Release", &(gate,)).await.unwrap();
    }

    pub async fn change(&self, change: &str) {
        self.fixture.call::<_, _, ()>("Change", &(change,)).await.unwrap();
    }

    pub async fn close_broker(&self) {
        self.release_broker_name().await;
        self.broker.clone().close().await.unwrap();
    }

    /// Release the broker's well-known name from its *owning* connection so the
    /// binding invalidation is unambiguous: the name owner (the broker bus,
    /// not the rig's client bus) must actually lose the name.
    pub async fn release_broker_name(&self) {
        let bus = zbus::fdo::DBusProxy::new(&self.broker).await.unwrap();
        let name = format!("org.niti.UserSecret1.u{}", rustix::process::getuid().as_raw());
        bus.release_name(name.try_into().unwrap()).await.unwrap();
        self.assert_broker_name_released().await;
    }

    async fn public(
        &self,
        interface: &str,
        method: &str,
        args: &(impl serde::Serialize + zbus::zvariant::DynamicType),
    ) -> zbus::Result<Dictionary> {
        let msg = self.checked_reply(
            self.client.call_method(Some(DAEMON), ROOT, Some(interface), method, args).await,
        )?;
        Ok(msg.body().deserialize().unwrap())
    }

    pub async fn connect(&self, ssid: &str, link: &str, id: &str) -> zbus::Result<()> {
        let dict = self.public(WIFI, "ConnectWifi", &(ssid, link, id)).await?;
        assert_eq!(dict.len(), 1);
        assert_eq!(dict["operation_id"].downcast_ref::<&str>().unwrap(), id);
        Ok(())
    }

    pub async fn disconnect(&self, link: &str, id: &str) -> zbus::Result<()> {
        let dict = self.public(WIFI, "DisconnectWifi", &(link, id)).await?;
        assert_eq!(dict.len(), 1);
        assert_eq!(dict["operation_id"].downcast_ref::<&str>().unwrap(), id);
        Ok(())
    }

    pub async fn state(&self, link: &str, expected: &str) {
        let msg = self.checked_reply(
            self.client.call_method(Some(DAEMON), ROOT, Some(STATE), "GetConnectionState", &(link,)).await,
        ).unwrap();
        assert_eq!(msg.body().deserialize::<String>().unwrap(), expected);
    }

    pub async fn cancel(&self, id: &str) -> bool {
        let dict = self.public(STATE, "CancelOperation", &(id,)).await.unwrap();
        dict["accepted"].downcast_ref::<bool>().unwrap()
    }

    pub async fn authorize(&self, id: &str, foreign: bool) -> zbus::Result<(fs::File, u64)> {
        self.authorize_for(id, foreign, "wifi_psk").await
    }

    pub async fn authorize_for(
        &self,
        id: &str,
        foreign: bool,
        purpose: &str,
    ) -> zbus::Result<(fs::File, u64)> {
        let caller = if foreign { bus().await } else { self.client.clone() };
        let reply = self.checked_reply(
            caller.call_method(Some(DAEMON), ROOT, Some("org.niti.v1.Secret"),
                               "AuthorizeSecret", &(id, purpose)).await,
        )?;
        let (fd, token, ttl): (zbus::OwnedFd, String, u64) = reply.body().deserialize().unwrap();
        assert!(ttl > 0);
        let token_matches = token.as_str() == id;
        assert!(token_matches, "AuthorizeSecret token mismatched requested operation id");
        Ok((fs::File::from(OwnedFd::from(fd)), ttl))
    }

    pub async fn begin(&self) -> (fs::File, u64) {
        self.connect("Lab", "wlan0", "connect").await.unwrap();
        self.wait("PreparingCredentials").await;
        self.authorize("connect", false).await.unwrap()
    }

    pub async fn submit(&self) -> u64 {
        let (mut writer, ttl) = self.begin().await;
        writer.write_all(&self.marker).unwrap();
        ttl
    }

    pub async fn connected(&self, link: &str, id: &str, count: u32) {
        self.connect(if link == "wlan0" { "Lab" } else { "Lab2" }, link, id).await.unwrap();
        self.authorize(id, false).await.unwrap().0.write_all(&self.marker).unwrap();
        self.wait_n("Save:ok", count).await;
        self.wait_n("Connected", count).await;
        self.state(link, "Connected").await;
    }

    async fn user(&self, foreign: bool) -> Proxy<'static> {
        let sender = if foreign { self.client.clone() } else { self.daemon.clone() };
        Proxy::new_owned(sender, self.broker.unique_name().unwrap().clone(), USER_PATH, USER)
            .await.unwrap()
    }

    pub async fn monotonic(&self) -> u64 {
        self.fixture.call("Monotonic", &()).await.unwrap()
    }

    pub async fn prepare(&self, deadline_ms: u64) -> zbus::Result<u64> {
        let device: OwnedObjectPath = "/org/freedesktop/NetworkManager/Devices/2".try_into().unwrap();
        let profile: OwnedObjectPath = "/org/freedesktop/NetworkManager/Settings/4".try_into().unwrap();
        let reply = self.checked_reply(self.user(false).await.call_method("Prepare", &(
            "probe", self.client.unique_name().unwrap().as_str(),
            "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c60", "Lab", device, self.owner.as_str(),
            profile, "wlan0", deadline_ms,
        )).await)?;
        Ok(reply.body().deserialize().unwrap())
    }

    pub async fn cancel_slot(&self, slot: u64, id: &str) -> zbus::Result<()> {
        let reply = self.checked_reply(
            self.user(false).await.call_method("Cancel", &(slot, id)).await,
        )?;
        Ok(reply.body().deserialize().unwrap())
    }

    pub async fn save(&self, foreign: bool, slot: u64, id: &str, path: &str) -> zbus::Result<()> {
        let receipt: OwnedObjectPath = path.try_into().unwrap();
        let reply = self.checked_reply(
            self.user(foreign).await.call_method("Save", &(slot, id, receipt)).await,
        )?;
        Ok(reply.body().deserialize().unwrap())
    }

    /// Current owner of the broker's well-known name on the daemon's bus
    /// connection (None when no owner answers: the name is actually released).
    pub async fn broker_name_owner(&self) -> Option<String> {
        let bus = zbus::fdo::DBusProxy::new(&self.daemon).await.unwrap();
        let name = format!("org.niti.UserSecret1.u{}", rustix::process::getuid().as_raw());
        bus.get_name_owner(name.as_str().try_into().unwrap()).await.ok().map(|owner| owner.as_str().to_owned())
    }

    /// The broker's unique name on its owning connection, for assertions that
    /// must compare the well-known name's live owner with the connection the
    /// rig released the name from (the field stays private to this module).
    pub fn broker_unique_name(&self) -> String {
        self.broker.unique_name().unwrap().as_str().to_owned()
    }

    /// The broker's unique connection is still live (the name release was not
    /// a connection close): the unique name remains in `ListNames`.
    pub async fn assert_broker_unique_connection_live(&self) {
        let bus = zbus::fdo::DBusProxy::new(&self.daemon).await.unwrap();
        let names: Vec<String> = bus.list_names().await.unwrap().into_iter().map(|n| n.as_str().to_owned()).collect();
        let unique = self.broker.unique_name().unwrap();
        assert!(
            names.iter().any(|n| n == unique.as_str()),
            "broker unique connection no longer live: {names:?}"
        );
        assert!(self.broker.unique_name().is_some());
    }

    pub async fn assert_broker_name_released(&self) {
        assert!(
            self.broker_name_owner().await.is_none(),
            "broker well-known name still owned after release"
        );
    }

    /// Wait until the broker's well-known name is confirmed released from the
    /// broker's owning connection, driven only by NameOwnerChanged signals and
    /// a single owner query (no polling sleeps).
    pub async fn wait_broker_name_released(&self) {
        let bus = zbus::fdo::DBusProxy::new(&self.daemon).await.unwrap();
        let name = format!("org.niti.UserSecret1.u{}", rustix::process::getuid().as_raw());
        let mut changes = bus
            .receive_name_owner_changed_with_args(&[(0, name.as_str())])
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            match bus.get_name_owner(name.as_str().try_into().unwrap()).await.ok() {
                Some(owner) => {
                    assert_ne!(
                        owner.as_str(),
                        self.broker.unique_name().unwrap().as_str(),
                        "broker well-known name still owned by the broker connection"
                    );
                }
                None => return,
            }
            if tokio::time::timeout_at(deadline, changes.next()).await.is_err() {
                panic!("broker well-known name was not released: {:?}", self.broker_name_owner().await);
            }
        }
    }
}
