//! MED-130 daemon-level Wi-Fi operation over a private bus.
//!
//! The provider is replaced by a recording stub (`NetworkProvider` boundary);
//! the per-user session broker is a real `SessionBrokers` client talking to a
//! minimal in-process session server on the same private bus. The secret is
//! verified to travel only through `Secret.AuthorizeSecret`'s write end.

use std::{
    collections::HashMap,
    io::{BufRead, Read},
    os::fd::OwnedFd,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use futures::StreamExt;
use niti_core::{ApiError, DaemonApi, StateManager};
use niti_daemon::{
    authorization::Authorizer,
    other::secrets::{Broker, Operations},
    wifi::{
        provider::{DisconnectFailure, LinkState, NetworkProvider, Ownership, WifiTarget},
        SessionBrokers, UnavailableMachine, WifiConfig,
    },
};
use zbus::{
    connection::Builder, interface, Connection, OwnedFd as ZOwnedFd, OwnedObjectPath, Proxy,
};

#[path = "common/login_fixture.rs"]
mod login_fixture;

#[path = "common/leaks.rs"]
mod leaks;

const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";
const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/2";
const PATH_PROFILE: &str = "/org/freedesktop/NetworkManager/Settings/4";
const ACTIVE: &str = "/org/freedesktop/NetworkManager/ActiveConnection/9";

type Gate = (tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>);

async fn wait_gate(gate: &Mutex<Option<Gate>>) {
    let gate = gate.lock().unwrap().take();
    if let Some((entered, resume)) = gate {
        let _ = entered.send(());
        let _ = resume.await;
    }
}

async fn wait<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(5), future).await.expect("fixture event timeout")
}

/// No system agent is consulted by a Wi-Fi PSK operation.
struct NoAgent;

#[async_trait]
impl niti_core::AgentClient for NoAgent {
    async fn execute(
        &self,
        _: &str,
        _: &str,
        _: serde_json::Value,
    ) -> niti_core::Result<serde_json::Value> {
        panic!("Wi-Fi PSK must not consult the legacy VPN agent");
    }
}

struct Provider {
    bus_id: String,
    owner: zbus::names::OwnedUniqueName,
    device: Mutex<&'static str>,
    ssid: Mutex<Option<String>>,
    disconnected: Mutex<Vec<String>>,
    active: Mutex<bool>,
    confirm_error: Mutex<Option<ApiError>>,
    confirmed: Mutex<Vec<String>>,
    confirm_gate: Mutex<Option<Gate>>,
    disconnect_gate: Mutex<Option<Gate>>,
    refusal: Mutex<Option<DisconnectFailure>>,
    recovery: Mutex<Result<LinkState, ApiError>>,
    cleanup_active: Mutex<bool>,
    cleanup_receipts: Mutex<Vec<Option<String>>>,
    cleanup_observed: tokio::sync::Notify,
    observed: tokio::sync::Notify,
    changed: Arc<tokio::sync::Notify>,
    invalidation: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

impl Provider {
    fn new(bus: &Connection) -> Arc<Self> {
        Arc::new(Self {
            bus_id: bus.server_guid().to_string(),
            owner: bus.unique_name().unwrap().clone().into(),
            device: Mutex::new(DEVICE),
            ssid: Mutex::new(None),
            disconnected: Mutex::new(Vec::new()),
            active: Mutex::new(true),
            confirm_error: Mutex::new(None),
            confirmed: Mutex::new(Vec::new()),
            confirm_gate: Mutex::new(None),
            disconnect_gate: Mutex::new(None),
            refusal: Mutex::new(None),
            recovery: Mutex::new(Err(ApiError::ServiceUnavailable)),
            cleanup_active: Mutex::new(false),
            cleanup_receipts: Mutex::new(Vec::new()),
            cleanup_observed: tokio::sync::Notify::new(),
            observed: tokio::sync::Notify::new(),
            changed: Arc::new(tokio::sync::Notify::new()),
            invalidation: Mutex::new(None),
        })
    }
}

#[async_trait]
impl NetworkProvider for Provider {
    async fn psk_profile(&self, link: &str, ssid: &str) -> Result<WifiTarget, ApiError> {
        *self.ssid.lock().unwrap() = Some(ssid.to_owned());
        let ownership = Ownership::default();
        if let Some(rx) = self.invalidation.lock().unwrap().take() {
            ownership.watch(futures::stream::once(async move { let _ = rx.await; }).boxed());
        }
        Ok(WifiTarget {
            bus_id: self.bus_id.clone(),
            nm_owner: self.owner.clone(),
            interface: link.to_owned(),
            ssid: ssid.to_owned(),
            ownership,
            uuid: UUID.to_owned(),
            profile: PATH_PROFILE.try_into().unwrap(),
            device: (*self.device.lock().unwrap()).try_into().unwrap(),
        })
    }

    async fn confirm_active(&self, target: &WifiTarget, receipt: &OwnedObjectPath) -> Result<bool, ApiError> {
        self.confirmed.lock().unwrap().push(target.interface.clone());
        wait_gate(&self.confirm_gate).await;
        if let Some(error) = *self.confirm_error.lock().unwrap() {
            return Err(error);
        }
        Ok(*self.active.lock().unwrap() && receipt.as_str() == ACTIVE
            && target.device.as_str() == DEVICE && target.uuid == UUID
            && target.nm_owner == self.owner && target.profile.as_str() == PATH_PROFILE)
    }

    async fn confirm_cleanup(
        &self,
        target: &WifiTarget,
        receipt: Option<&OwnedObjectPath>,
        _observed: &mut Option<OwnedObjectPath>,
    ) -> Result<(), ApiError> {
        assert_eq!(target.nm_owner, self.owner);
        assert_eq!(target.device.as_str(), DEVICE);
        let value = receipt.map(|path| path.to_string());
        let mut receipts = self.cleanup_receipts.lock().unwrap();
        if receipts.last() != Some(&value) {
            receipts.push(value);
        }
        drop(receipts);
        self.cleanup_observed.notify_waiters();
        if *self.cleanup_active.lock().unwrap() {
            return match receipt {
                // Missing receipt never proves that no activation happened.
                None => Err(ApiError::ServiceUnavailable),
                Some(path) if path.as_str() == ACTIVE => Err(ApiError::ServiceUnavailable),
                Some(_) => Ok(()),
            };
        }
        Ok(())
    }

    async fn settled_cleanup(
        &self,
        target: &WifiTarget,
        receipt: Option<&OwnedObjectPath>,
    ) -> Result<(), ApiError> {
        assert_eq!(target.nm_owner, self.owner);
        assert_eq!(target.device.as_str(), DEVICE);
        let value = receipt.map(|path| path.to_string());
        let mut receipts = self.cleanup_receipts.lock().unwrap();
        if receipts.last() != Some(&value) {
            receipts.push(value);
        }
        drop(receipts);
        self.cleanup_observed.notify_waiters();
        if *self.cleanup_active.lock().unwrap() {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(())
    }

    async fn disconnect(&self, link: &str) -> Result<(), DisconnectFailure> {
        self.disconnected.lock().unwrap().push(link.to_owned());
        wait_gate(&self.disconnect_gate).await;
        if let Some(failure) = self.refusal.lock().unwrap().take() {
            return Err(failure);
        }
        *self.active.lock().unwrap() = false;
        Ok(())
    }

    async fn link_state(&self, link: &str, ssid: &str) -> Result<(WifiTarget, LinkState), ApiError> {
        assert_eq!((link, ssid), ("wlan0", "Lab"));
        let target = self.psk_profile(link, ssid).await?;
        let result = *self.recovery.lock().unwrap();
        self.observed.notify_one();
        Ok((target, result?))
    }

    async fn recovery_changes(&self) -> Result<futures::stream::BoxStream<'static, ()>, ApiError> {
        Ok(futures::stream::unfold(self.changed.clone(), |changed| async move {
            changed.notified().await;
            Some(((), changed))
        }).boxed())
    }
}

#[derive(Default)]
struct SessionState {
    inner: Mutex<SessionInner>,
    reading: tokio::sync::Notify,
    saved: tokio::sync::Notify,
    activated: tokio::sync::Notify,
    activation_gate: Mutex<Option<Gate>>,
    save_gate: Mutex<Option<Gate>>,
    pending_cleanup: tokio::sync::Notify,
}

#[derive(Default)]
struct SessionInner {
    next_slot: u64,
    prepared: Option<(u64, String)>,
    openers: HashMap<(u64, String), tokio::sync::oneshot::Sender<std::os::unix::net::UnixStream>>,
    pending: Option<(
        u64,
        String,
        tokio::sync::oneshot::Receiver<std::os::unix::net::UnixStream>,
    )>,
    staged: bool,
    activating: bool,
    active: Option<String>,
    deactivated: Vec<String>,
    refuse_cleanup: bool,
    cancel_denied: bool,
    save_failure: bool,
    run_failure: bool,
    saves: Vec<String>,
    wrong_receipt: bool,
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.UserWifi1.Error")]
enum WifiError {
    Denied(String),
    Busy(String),
    Cancelled(String),
    Unavailable(String),
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.UserSecret1.Error")]
enum SecretError {
    Denied(String),
    Unavailable(String),
}

struct SessionServer {
    state: Arc<SessionState>,
}

#[interface(name = "org.niti.UserWifi1")]
impl SessionServer {
    async fn prepare(
        &self,
        operation_id: &str,
        initiator: &str,
        uuid: &str,
        ssid: &str,
        device: OwnedObjectPath,
        nm_owner: &str,
        profile: OwnedObjectPath,
        interface: &str,
        deadline_ms: u64,
        #[zbus(connection)] bus: &Connection,
    ) -> Result<u64, WifiError> {
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) }, 0);
        let now_ms = Duration::new(now.tv_sec as u64, now.tv_nsec as u32).as_millis() as u64;
        if uuid != UUID
            || ssid != "Lab"
            || device.as_str() != DEVICE
            || profile.as_str() != PATH_PROFILE
            || interface != "wlan0"
            || nm_owner != bus.unique_name().unwrap().as_str()
            || !(1..=60_000).contains(&deadline_ms.saturating_sub(now_ms))
            || initiator.is_empty()
        {
            return Err(WifiError::Denied(String::new()));
        }
        let mut inner = self.state.inner.lock().unwrap();
        if inner.prepared.is_some() {
            return Err(WifiError::Busy(String::new()));
        }
        inner.next_slot += 1;
        let slot = inner.next_slot;
        let (open_tx, open_rx) = tokio::sync::oneshot::channel();
        inner
            .openers
            .insert((slot, operation_id.to_owned()), open_tx);
        inner.pending = Some((slot, operation_id.to_owned(), open_rx));
        inner.prepared = Some((slot, operation_id.to_owned()));
        Ok(slot)
    }

    async fn run(&self, slot: u64, operation_id: &str) -> Result<OwnedObjectPath, WifiError> {
        let pending = {
            let mut inner = self.state.inner.lock().unwrap();
            if inner.prepared.as_ref() != Some(&(slot, operation_id.to_owned())) {
                return Err(WifiError::Denied(String::new()));
            }
            inner
                .pending
                .take()
                .filter(|(s, id, _)| *s == slot && id == operation_id)
        };
        let Some((_, _, reader)) = pending else {
            return Err(WifiError::Denied(String::new()));
        };
        let reader = reader
            .await
            .map_err(|_| WifiError::Cancelled(String::new()))?;
        self.state.reading.notify_one();
        let bytes = tokio::task::spawn_blocking(move || tokserver(reader))
            .await
            .map_err(|_| WifiError::Unavailable(String::new()))??;
        if !(8..=63).contains(&bytes.len()) {
            return Err(WifiError::Denied(String::new()));
        }
        {
            let mut inner = self.state.inner.lock().unwrap();
            if inner.prepared.as_ref() != Some(&(slot, operation_id.to_owned())) {
                return Err(WifiError::Cancelled(String::new()));
            }
            inner.activating = true;
        }
        wait_gate(&self.state.activation_gate).await;
        let mut inner = self.state.inner.lock().unwrap();
        inner.activating = false;
        inner.staged = true;
        let path = if inner.wrong_receipt { "/different" } else { ACTIVE };
        inner.active = Some(path.to_owned());
        self.state.activated.notify_one();
        if inner.run_failure {
            return Err(WifiError::Unavailable(String::new()));
        }
        Ok(path.try_into().unwrap())
    }

    async fn save(
        &self,
        slot: u64,
        operation_id: &str,
        active: OwnedObjectPath,
        #[zbus(connection)] bus: &Connection,
    ) -> Result<(), WifiError> {
        let state: String = Proxy::new(bus, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Connection")
            .await.unwrap().call("GetConnectionState", &("wlan0",)).await.unwrap();
        let failure = {
            let mut inner = self.state.inner.lock().unwrap();
            if inner.prepared.as_ref() != Some(&(slot, operation_id.to_owned()))
                || !inner.staged || active.as_str() != ACTIVE {
                return Err(WifiError::Denied(String::new()));
            }
            inner.staged = false;
            inner.saves.push(state);
            inner.save_failure
        };
        wait_gate(&self.state.save_gate).await;
        self.state.inner.lock().unwrap().prepared = None;
        self.state.saved.notify_one();
        if failure {
            return Err(WifiError::Unavailable("private provider detail".to_owned()));
        }
        Ok(())
    }

    fn cancel(&self, slot: u64, operation_id: &str) -> Result<(), WifiError> {
        let mut inner = self.state.inner.lock().unwrap();
        if inner.cancel_denied {
            return Err(WifiError::Denied(String::new()));
        }
        if inner.prepared.as_ref() == Some(&(slot, operation_id.to_owned())) {
            if inner.activating || inner.refuse_cleanup {
                self.state.pending_cleanup.notify_one();
                return Err(WifiError::Unavailable(String::new()));
            }
            inner.openers.remove(&(slot, operation_id.to_owned()));
            inner.pending.take();
            if let Some(active) = inner.active.take() {
                inner.deactivated.push(active);
            }
            inner.staged = false;
            inner.prepared = None;
            return Ok(());
        }
        Err(WifiError::Denied(String::new()))
    }
}

fn tokserver(mut reader: std::os::unix::net::UnixStream) -> Result<Vec<u8>, WifiError> {
    // Read until EOF; the client writes the PSK then closes the write end.
    let mut buf = Vec::new();
    reader
        .set_nonblocking(false)
        .map_err(|_| WifiError::Unavailable(String::new()))?;
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(1) => buf.push(byte[0]),
            Ok(_) => unreachable!(),
            Err(_) => return Err(WifiError::Unavailable(String::new())),
        }
    }
    Ok(buf)
}

struct SecretServer {
    state: Arc<SessionState>,
}

#[interface(name = "org.niti.UserSecret1")]
impl SecretServer {
    async fn open(&self, slot: u64, operation_id: &str) -> Result<ZOwnedFd, SecretError> {
        let opener = {
            let mut inner = self.state.inner.lock().unwrap();
            if inner.prepared.as_ref() != Some(&(slot, operation_id.to_owned())) {
                return Err(SecretError::Denied(String::new()));
            }
            inner.openers.remove(&(slot, operation_id.to_owned()))
        };
        let opener = opener.ok_or_else(|| SecretError::Denied(String::new()))?;
        let (reader, writer) = std::os::unix::net::UnixStream::pair()
            .map_err(|_| SecretError::Unavailable(String::new()))?;
        opener
            .send(reader)
            .map_err(|_| SecretError::Unavailable(String::new()))?;
        Ok(ZOwnedFd::from(OwnedFd::from(writer)))
    }
}

async fn connect(address: &str) -> Connection {
    Builder::address(address).build().await.unwrap()
}

struct Harness {
    _dir: tempfile::TempDir,
    _child: std::process::Child,
    _login: Connection,
    _broker: Connection,
    daemon: Connection,
    client: Connection,
    state: Arc<SessionState>,
    provider: Arc<Provider>,
    api: Arc<DaemonApi>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self._child.kill();
        let _ = self._child.wait();
    }
}

impl Harness {
    /// Release the broker's well-known name without closing its unique
    /// connection and session: the binding is invalidated, not the link.
    async fn release_broker_name(&self) {
        let bus = zbus::fdo::DBusProxy::new(&self._broker).await.unwrap();
        let name = format!("org.niti.UserSecret1.u{}", rustix::process::getuid().as_raw());
        bus.release_name(name.try_into().unwrap()).await.unwrap();
    }
}

async fn setup() -> Harness {
    let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let address = format!("unix:path={}/bus", dir.path().display());
    std::fs::write(
        dir.path().join("bus.conf"),
        format!(
            "<busconfig><type>session</type><listen>{address}</listen><auth>EXTERNAL</auth>\
             <policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/>\
             <allow send_destination=\"*\"/><allow receive_sender=\"*\"/></policy></busconfig>"
        ),
    )
    .unwrap();
    let mut child = std::process::Command::new("dbus-daemon")
        .args(["--config-file=bus.conf", "--nofork", "--print-address"])
        .current_dir(dir.path())
        .stdout(std::process::Stdio::piped())
        .env_clear()
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.starts_with(&address), "fixture did not become ready");

    let uid = rustix::process::getuid().as_raw();
    let login = connect(&address).await;
    let _session = login_fixture::serve(&login, uid).await;
    let broker = connect(&address).await;
    broker
        .request_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();
    let state = Arc::new(SessionState::default());
    broker
        .object_server()
        .at(
            "/org/niti/UserWifi1",
            SessionServer {
                state: state.clone(),
            },
        )
        .await
        .unwrap();
    broker
        .object_server()
        .at(
            "/org/niti/UserSecret1",
            SecretServer {
                state: state.clone(),
            },
        )
        .await
        .unwrap();
    let provider = Provider::new(&broker);
    let (daemon, api) = start_daemon(&dir, &provider).await;
    let client = connect(&address).await;
    Harness {
        _dir: dir,
        _child: child,
        _login: login,
        _broker: broker,
        daemon,
        client,
        state,
        provider,
        api,
    }
}

async fn start_daemon(dir: &tempfile::TempDir, provider: &Arc<Provider>) -> (Connection, Arc<DaemonApi>) {
    let daemon = connect(&format!("unix:path={}/bus", dir.path().display())).await;
    daemon.request_name("org.niti.v1").await.unwrap();
    let sessions = Arc::new(SessionBrokers::new());
    let user: Arc<dyn Broker> = sessions.clone();
    let operations = Operations::new(user, Arc::new(UnavailableMachine));
    let api = Arc::new(DaemonApi::new(Arc::new(
        StateManager::new(Some(dir.path().to_str().unwrap().to_owned()))
            .await
            .unwrap(),
    )));
    niti_daemon::register_interfaces_with_wifi(
        daemon.clone(),
        api.clone(),
        Arc::new(NoAgent),
        Authorizer::mock(true),
        "M4".to_owned(),
        Some(operations),
        Some(WifiConfig {
            sessions,
            daemon_uid: rustix::process::getuid().as_raw(),
            provider: provider.clone(),
        }),
    )
    .await
    .unwrap();
    (daemon, api)
}

async fn restart(h: &mut Harness) {
    h.daemon.clone().close().await.unwrap();
    (h.daemon, h.api) = start_daemon(&h._dir, &h.provider).await;
}

async fn call_dict(
    client: &Connection,
    method: &str,
    args: &(impl serde::Serialize + zbus::zvariant::DynamicType),
) -> zbus::Result<HashMap<String, zbus::OwnedVariant>> {
    let reply = client
        .call_method(
            Some("org.niti.v1"),
            "/org/niti/v1",
            Some("org.niti.v1.Wifi"),
            method,
            args,
        )
        .await?;
    reply
        .body()
        .deserialize()
        .map_err(|_| zbus::Error::Failure(String::from("invalid reply")))
}

async fn next_state(
    events: &mut (impl futures::Stream<Item = zbus::Message> + Unpin),
) -> HashMap<String, zbus::OwnedVariant> {
    let message = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("state event timeout")
        .expect("state event stream ended");
    message.body().deserialize().unwrap()
}

async fn applying(events: &mut (impl futures::Stream<Item = zbus::Message> + Unpin)) {
    for state in ["StartingProvider", "Connecting", "ApplyingNetworkPolicy"] {
        let event = next_state(events).await;
        assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), state);
    }
}

async fn open_channel(harness: &Harness, operation: &str) -> std::fs::File {
    call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", operation)).await.unwrap();
    let secret = Proxy::new(
        &harness.client, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Secret",
    ).await.unwrap();
    let (fd, _, ttl): (zbus::OwnedFd, String, u64) =
        secret.call("AuthorizeSecret", &(operation, "wifi_psk")).await.unwrap();
    assert!((1..=60_000).contains(&ttl));
    std::fs::File::from(OwnedFd::from(fd))
}

async fn connect_with_channel(harness: &Harness, operation: &str) {
    use std::io::Write;
    let mut writer = open_channel(harness, operation).await;
    writer.write_all(b"synthetic-psk").unwrap();
}

async fn connection(harness: &Harness) -> Proxy<'_> {
    Proxy::new(
        &harness.client, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Connection",
    ).await.unwrap()
}

async fn cancel(connection: &Proxy<'_>, operation: &str) -> bool {
    let result: HashMap<String, zbus::OwnedVariant> =
        connection.call("CancelOperation", &(operation,)).await.unwrap();
    result["accepted"].downcast_ref::<bool>().unwrap()
}

fn gate(place: &Mutex<Option<Gate>>) -> (tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (resume, waiting) = tokio::sync::oneshot::channel();
    *place.lock().unwrap() = Some((entered, waiting));
    (ready, resume)
}

#[tokio::test]
async fn restart_keeps_activation_exclusive_until_exact_link_is_disconnected() {
    let mut h = setup().await;
    let operation = niti_core::OperationId::from_string("interrupted".to_owned());
    let target = niti_core::WifiTargetIdentity {
        bus_id: h.daemon.server_guid().to_string(),
        nm_owner: h.provider.owner.to_string(),
        device: DEVICE.to_owned(),
        interface: "wlan0".to_owned(),
        profile: PATH_PROFILE.to_owned(),
        uuid: UUID.to_owned(),
    };
    h.api.start_wifi_connect_targeted_until(
        "wlan0", "Lab", &operation, tokio::time::Instant::now() + Duration::from_secs(60),
        &target,
    ).await.unwrap();
    h.api.state().advance_state("wlan0", niti_core::ConnectionState::PreparingCredentials, &operation)
        .await.unwrap();
    *h.provider.recovery.lock().unwrap() = Ok(LinkState::Connected);
    restart(&mut h).await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    wait(h.provider.observed.notified()).await;
    *h.provider.recovery.lock().unwrap() = Err(ApiError::ServiceUnavailable);
    h.provider.changed.notify_one();
    wait(h.provider.observed.notified()).await;
    *h.provider.device.lock().unwrap() = "/replacement";
    *h.provider.recovery.lock().unwrap() = Ok(LinkState::Disconnected);
    h.provider.changed.notify_one();
    wait(h.provider.observed.notified()).await;
    let err = call_dict(&h.client, "ConnectWifi", &("Lab", "wlan0", "new")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("interrupted")));
    assert_eq!(h.api.get_connection_state("wlan0").await.unwrap(), niti_core::ConnectionState::PreparingCredentials);
    *h.provider.device.lock().unwrap() = DEVICE;
    h.provider.changed.notify_one();
    let event = next_state(&mut events).await;
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "lost");
    assert_eq!(event["operation_id"].downcast_ref::<&str>().unwrap(), "interrupted");
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
    assert_eq!(h.api.get_connection_state("wlan0").await.unwrap(), niti_core::ConnectionState::Disconnected);
}

#[tokio::test]
async fn restart_during_held_disconnect_keeps_reservation_until_provider_finishes() {
    let mut h = setup().await;
    connect_with_channel(&h, "seed").await;
    wait(h.state.saved.notified()).await;
    let operation = niti_core::OperationId::from_string("held".to_owned());
    assert!(matches!(
        h.api.state().reserve_wifi_disconnect("wlan0", &operation).await.unwrap(),
        niti_core::WifiDisconnect::Reserved(_)
    ));
    let (entered, resume) = gate(&h.provider.disconnect_gate);
    let provider = h.provider.clone();
    let pending = tokio::spawn(async move {
        assert!(provider.disconnect("wlan0").await.is_ok());
        *provider.recovery.lock().unwrap() = Ok(LinkState::Disconnected);
        provider.changed.notify_one();
    });
    wait(entered).await.unwrap();
    *h.provider.recovery.lock().unwrap() = Ok(LinkState::Connected);
    restart(&mut h).await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    wait(h.provider.observed.notified()).await;
    let err = call_dict(&h.client, "DisconnectWifi", &("wlan0", "new")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("held")));
    assert_eq!(h.api.get_connection_state("wlan0").await.unwrap(), niti_core::ConnectionState::Connected);
    resume.send(()).unwrap();
    wait(pending).await.unwrap();
    let event = next_state(&mut events).await;
    assert_eq!(event["operation_id"].downcast_ref::<&str>().unwrap(), "held");
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "requested");
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
}

#[tokio::test]
async fn broker_name_release_after_run_forbids_connected_and_exact_cleanup() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );
    let (ready, resume) = gate(&h.state.activation_gate);
    connect_with_channel(&h, "release-name").await;
    wait(h.state.reading.notified()).await;
    next_state(&mut events).await;
    next_state(&mut events).await;
    // Lose the well-known name while the broker connection and session live on.
    h.release_broker_name().await;
    wait(ready).await.unwrap();
    resume.send(()).unwrap();
    let mut seen = Vec::new();
    let mut terminal_reason = None;
    let mut terminal_error = None;
    while let Some(event) = tokio::time::timeout(Duration::from_secs(5), next_state_or_none(&mut events)).await.unwrap() {
        let state = event.get("state").and_then(|v| v.downcast_ref::<&str>().ok()).map(|s| s.to_owned());
        let reason = event.get("reason").and_then(|v| v.downcast_ref::<&str>().ok()).map(|s| s.to_owned());
        let error = event.get("error").and_then(|v| v.downcast_ref::<&str>().ok()).map(|s| s.to_owned());
        if let Some(state) = state.clone() {
            seen.push(state);
        }
        if state.as_deref() == Some("Disconnected") {
            terminal_reason = reason;
            terminal_error = error;
            break;
        }
    }
    assert!(!seen.iter().any(|s| s == "Connected"), "no Connected may be published after well-known loss");
    assert_eq!(terminal_reason.as_deref(), Some("failed"));
    assert_eq!(terminal_error.as_deref(), Some("org.niti.error.AuthRequired"));
    assert_eq!(h.state.inner.lock().unwrap().saves.len(), 0);
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
    assert!(!cancel(&connection, "release-name").await);
    assert_eq!(
        h.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
    call_dict(&h.client, "DisconnectWifi", &("wlan0", "new")).await.unwrap();
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn disconnect_rollback_transaction_failure_retains_exclusion_without_repeating_disconnect() {
    let mut h = setup().await;
    connect_with_channel(&h, "seed").await;
    wait(h.state.saved.notified()).await;
    let connection = connection(&h).await;
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );
    let db = rusqlite::Connection::open(h._dir.path().join("state.sqlite3")).unwrap();
    db.execute(
        "CREATE TRIGGER abort_disconnect_finish BEFORE UPDATE ON operations
         WHEN NEW.operation_kind = 'disconnect' AND NEW.status = 'completed' AND NEW.id = 'winner'
         BEGIN SELECT RAISE(ABORT, 'fixture rollback failure'); END;",
        [],
    )
    .unwrap();
    let err = call_dict(&h.client, "DisconnectWifi", &("wlan0", "winner")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, _, _)
        if name.as_str() == "org.niti.error.ServiceUnavailable"));
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
    let err = call_dict(&h.client, "DisconnectWifi", &("wlan0", "competitor")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("winner")));
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"],
        "recovery retries must not repeat the provider disconnect");
    *h.provider.recovery.lock().unwrap() = Ok(LinkState::Disconnected);
    db.execute("DROP TRIGGER abort_disconnect_finish", []).unwrap();
    h.provider.changed.notify_one();
    let terminal = loop {
        let event = next_state(&mut events).await;
        if event["state"].downcast_ref::<&str>().ok() == Some("Disconnected") {
            break event;
        }
    };
    assert_eq!(terminal["operation_id"].downcast_ref::<&str>().unwrap(), "winner");
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
    assert_eq!(
        h.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
    assert!(next_state_or_none(&mut events).await.is_none());
    restart(&mut h).await;
}

#[tokio::test]
async fn receipt_journal_failure_retries_after_exact_cleanup_without_repeating_cancel() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let db = rusqlite::Connection::open(h._dir.path().join("state.sqlite3")).unwrap();
    db.execute(
        "CREATE TRIGGER abort_receipt BEFORE UPDATE OF payload ON operations
         WHEN NEW.id = 'receipt-failure' AND json_extract(NEW.payload, '$.dispatch') = 'exact'
         BEGIN SELECT RAISE(ABORT, 'fixture receipt failure'); END;",
        [],
    ).unwrap();
    connect_with_channel(&h, "receipt-failure").await;
    next_state(&mut events).await;
    next_state(&mut events).await;
    wait(async {
        while h.state.inner.lock().unwrap().deactivated.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await;
    assert!(next_state_or_none(&mut events).await.is_none());
    assert!(call_dict(&h.client, "ConnectWifi", &("Lab", "wlan0", "other")).await.is_err());
    db.execute("DROP TRIGGER abort_receipt", []).unwrap();
    let terminal = next_state(&mut events).await;
    assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(terminal["error"].downcast_ref::<&str>().unwrap(), "org.niti.error.Failed");
    assert_eq!(h.state.inner.lock().unwrap().deactivated, [ACTIVE]);
    assert!(h.state.inner.lock().unwrap().saves.is_empty());
    assert!(next_state_or_none(&mut events).await.is_none());
}

#[tokio::test]
async fn connect_rollback_transaction_failure_retries_without_repeating_provider_action() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );
    *h.provider.confirm_error.lock().unwrap() = Some(ApiError::Conflict);
    let db = rusqlite::Connection::open(h._dir.path().join("state.sqlite3")).unwrap();
    db.execute(
        "CREATE TRIGGER abort_connect_rollback BEFORE UPDATE ON operations
         WHEN NEW.operation_kind = 'connect' AND NEW.status = 'completed' AND NEW.error = 'failed' AND NEW.id = 'rollback-trigger'
         BEGIN SELECT RAISE(ABORT, 'fixture rollback failure'); END;",
        [],
    )
    .unwrap();
    connect_with_channel(&h, "rollback-trigger").await;
    next_state(&mut events).await;
    next_state(&mut events).await;
    let err = call_dict(&h.client, "ConnectWifi", &("Lab", "wlan0", "other")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("rollback-trigger")));
    assert!(h.provider.disconnected.lock().unwrap().is_empty(),
        "provider disconnect must not be repeated during connect rollback");
    db.execute("DROP TRIGGER abort_connect_rollback", []).unwrap();
    h.provider.changed.notify_one();
    let terminal = loop {
        let event = next_state(&mut events).await;
        if event["state"].downcast_ref::<&str>().ok() == Some("Disconnected") {
            break event;
        }
    };
    assert_eq!(terminal["operation_id"].downcast_ref::<&str>().unwrap(), "rollback-trigger");
    assert_eq!(
        terminal["error"].downcast_ref::<&str>().unwrap(),
        "org.niti.error.Conflict"
    );
    assert!(next_state_or_none(&mut events).await.is_none());
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
    assert_eq!(
        h.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
    let retry = call_dict(&h.client, "ConnectWifi", &("Lab", "wlan0", "retry")).await.unwrap();
    assert_eq!(retry["operation_id"].downcast_ref::<&str>().unwrap(), "retry");
    assert!(h.state.inner.lock().unwrap().saves.is_empty());
}

#[tokio::test]
async fn broker_loss_before_eof_releases_admission_without_provider_action() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let writer = open_channel(&h, "waiting").await;
    wait(h.state.reading.notified()).await;
    next_state(&mut events).await;
    next_state(&mut events).await;
    h._broker.clone().close().await.unwrap();
    let terminal = next_state(&mut events).await;
    drop(writer);
    assert_eq!(terminal["operation_id"].downcast_ref::<&str>().unwrap(), "waiting");
    assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(terminal["reason"].downcast_ref::<&str>().unwrap(), "failed");
    assert!(!cancel(&connection, "waiting").await);
    call_dict(&h.client, "DisconnectWifi", &("wlan0", "new")).await.unwrap();
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancel_without_wifi_worker_does_not_invent_a_rollback() {
    let h = setup().await;
    let connection = connection(&h).await;
    let id = niti_core::OperationId::from_string("orphan".to_owned());
    h.api.start_wifi_connect("wlan0", "Lab", Some(id)).await.unwrap();
    assert!(!cancel(&connection, "orphan").await);
    assert_eq!(
        h.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Validating,
    );
}

#[tokio::test]
async fn late_activation_after_cancel_blocks_the_link_until_exact_cleanup() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let (ready, resume) = gate(&h.state.activation_gate);
    connect_with_channel(&h, "late").await;
    wait(ready).await.unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;
    assert!(cancel(&connection, "late").await);
    wait(h.state.pending_cleanup.notified()).await;
    assert!(!cancel(&connection, "late").await);
    let err = call_dict(&h.client, "ConnectWifi", &("Lab", "wlan0", "new")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("late")));
    assert_eq!(h.api.get_connection_state("wlan0").await.unwrap(), niti_core::ConnectionState::PreparingCredentials);
    resume.send(()).unwrap();
    wait(h.state.activated.notified()).await;
    h.state.inner.lock().unwrap().refuse_cleanup = true;
    notify_provider(&h).await;
    wait(h.state.pending_cleanup.notified()).await;
    assert_eq!(h.api.get_connection_state("wlan0").await.unwrap(), niti_core::ConnectionState::PreparingCredentials);
    h.state.inner.lock().unwrap().refuse_cleanup = false;
    notify_provider(&h).await;
    let terminal = next_state(&mut events).await;
    assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(terminal["reason"].downcast_ref::<&str>().unwrap(), "cancelled");
    assert!(!cancel(&connection, "late").await);
    assert_eq!(h.state.inner.lock().unwrap().deactivated, [ACTIVE]);
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
    assert!(*h.provider.active.lock().unwrap(), "replacement was disconnected");
    assert!(h.state.inner.lock().unwrap().saves.is_empty());
}

async fn notify_provider(h: &Harness) {
    h._broker.emit_signal(
        None::<&str>, ACTIVE, "org.freedesktop.NetworkManager.Connection.Active",
        "StateChanged", &(2u32, 0u32),
    ).await.unwrap();
}

#[tokio::test]
async fn disconnect_reservation_admits_one_provider_action_and_cannot_be_cancelled() {
    let h = setup().await;
    connect_with_channel(&h, "seed").await;
    wait(h.state.saved.notified()).await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let (ready, resume) = gate(&h.provider.disconnect_gate);
    let client = h.client.clone();
    let winner = tokio::spawn(async move {
        call_dict(&client, "DisconnectWifi", &("wlan0", "winner")).await
    });
    wait(ready).await.unwrap();
    assert!(!cancel(&connection, "winner").await);
    let repeated = call_dict(&h.client, "DisconnectWifi", &("wlan0", "winner")).await.unwrap();
    assert_eq!(repeated["operation_id"].downcast_ref::<&str>().unwrap(), "winner");
    for (other, expected) in [("", None), ("competitor", Some("winner"))] {
        let err = call_dict(&h.client, "DisconnectWifi", &("wlan0", other)).await.unwrap_err();
        assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
            if name.as_str() == "org.niti.error.Conflict"
                && detail.as_deref().filter(|s| !s.is_empty()) == expected));
    }
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
    resume.send(()).unwrap();
    wait(winner).await.unwrap().unwrap();
    let event = next_state(&mut events).await;
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "requested");
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert!(next_state_or_none(&mut events).await.is_none());
}

#[tokio::test]
async fn refusal_releases_reservation_but_lost_reply_keeps_it() {
    let h = setup().await;
    connect_with_channel(&h, "seed").await;
    wait(h.state.saved.notified()).await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    for (id, failure) in [
        ("refused", DisconnectFailure::Refused(ApiError::ServiceUnavailable)),
        ("lost", DisconnectFailure::Indeterminate),
    ] {
        *h.provider.refusal.lock().unwrap() = Some(failure);
        let err = call_dict(&h.client, "DisconnectWifi", &("wlan0", id)).await.unwrap_err();
        assert!(matches!(err, zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.niti.error.ServiceUnavailable"));
        assert_eq!(h.api.get_connection_state("wlan0").await.unwrap(), niti_core::ConnectionState::Connected);
    }
    let err = call_dict(&h.client, "DisconnectWifi", &("wlan0", "new")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("lost")));
    assert_eq!(h.provider.disconnected.lock().unwrap().len(), 2);
    wait(h.provider.observed.notified()).await;
    *h.provider.recovery.lock().unwrap() = Ok(LinkState::Disconnected);
    h.provider.changed.notify_one();
    let event = next_state(&mut events).await;
    assert_eq!(event["operation_id"].downcast_ref::<&str>().unwrap(), "lost");
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "requested");
    assert_eq!(h.provider.disconnected.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn lost_activation_reply_with_active_connection_never_fabricates_disconnected() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    *h.provider.cleanup_active.lock().unwrap() = true;
    h.state.inner.lock().unwrap().run_failure = true;
    h.state.inner.lock().unwrap().cancel_denied = true;
    let (ready, resume) = gate(&h.state.activation_gate);
    connect_with_channel(&h, "lost-receipt").await;
    wait(ready).await.unwrap();
    resume.send(()).unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;
    wait(h.state.activated.notified()).await;
    // The Run reply is lost after activation: no receipt exists, the provider
    // still reports an active connection. Cleanup must remain pending, never
    // release the link with a false Disconnected.
    assert!(tokio::time::timeout(Duration::from_millis(200), next_state_or_none(&mut events)).await.unwrap().is_none());
    assert_eq!(
        h.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::PreparingCredentials
    );
    assert!(h.state.inner.lock().unwrap().saves.is_empty());
    wait(async {
        loop {
            if !h.provider.cleanup_receipts.lock().unwrap().is_empty() { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await;
    assert_eq!(h.provider.cleanup_receipts.lock().unwrap().as_slice(), &[None]);
    *h.provider.cleanup_active.lock().unwrap() = false;
    for _ in 0..20 {
        h._broker.emit_signal(
            None::<&str>, DEVICE, "org.freedesktop.DBus.Properties", "PropertiesChanged",
            &("org.freedesktop.NetworkManager.Device",
              std::collections::HashMap::<String, zbus::OwnedVariant>::new(),
              vec!["State".to_owned()]),
        ).await.unwrap();
        if let Ok(Some(message)) = tokio::time::timeout(Duration::from_millis(50), events.next()).await {
            let terminal: HashMap<String, zbus::OwnedVariant> = message.body().deserialize().unwrap();
            assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
            assert_eq!(terminal["operation_id"].downcast_ref::<&str>().unwrap(), "lost-receipt");
            assert!(h.state.inner.lock().unwrap().deactivated.is_empty());
            if h.provider.cleanup_receipts.lock().unwrap().iter().all(Option::is_some) {
                panic!("cleanup skipped the absent-receipt observation");
            }
            return;
        }
    }
    panic!("pending cleanup never settled after provider reconciliation");
}

#[tokio::test]
async fn wrong_active_receipt_is_not_an_activation_of_this_operation() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    h.state.inner.lock().unwrap().wrong_receipt = true;
    connect_with_channel(&h, "receipt").await;
    next_state(&mut events).await;
    next_state(&mut events).await;
    applying(&mut events).await;
    let terminal = next_state(&mut events).await;
    assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(terminal["reason"].downcast_ref::<&str>().unwrap(), "failed");
    assert!(h.state.inner.lock().unwrap().saves.is_empty());
}

#[tokio::test]
async fn ownership_loss_while_confirming_revokes_the_generation() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let (tx, rx) = tokio::sync::oneshot::channel();
    *h.provider.invalidation.lock().unwrap() = Some(rx);
    let (ready, _resume) = gate(&h.provider.confirm_gate);
    connect_with_channel(&h, "owner").await;
    wait(ready).await.unwrap();
    tx.send(()).unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;
    applying(&mut events).await;
    let terminal = next_state(&mut events).await;
    assert_eq!(terminal["error"].downcast_ref::<&str>().unwrap(), "org.niti.error.Conflict");
    assert!(h.state.inner.lock().unwrap().saves.is_empty());
}

#[tokio::test]
async fn expiry_during_confirmation_prevents_connected_and_save() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let (ready, _resume) = gate(&h.provider.confirm_gate);
    connect_with_channel(&h, "expiry").await;
    wait(ready).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::time::resume();
    next_state(&mut events).await;
    next_state(&mut events).await;
    applying(&mut events).await;
    let terminal = next_state(&mut events).await;
    assert_eq!(terminal["error"].downcast_ref::<&str>().unwrap(), "org.niti.error.ServiceUnavailable");
    assert_eq!(h.state.inner.lock().unwrap().deactivated, [ACTIVE]);
    assert!(h.state.inner.lock().unwrap().saves.is_empty());
}

#[tokio::test]
async fn save_failure_or_expiry_never_rolls_back_connected() {
    for expiry in [false, true] {
        let h = setup().await;
        let connection = connection(&h).await;
        let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
        h.state.inner.lock().unwrap().save_failure = !expiry;
        let (ready, resume) = gate(&h.state.save_gate);
        connect_with_channel(&h, "save").await;
        wait(ready).await.unwrap();
        assert!(!cancel(&connection, "save").await);
        if expiry {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(60)).await;
            tokio::time::resume();
        }
        resume.send(()).unwrap();
        wait(h.state.saved.notified()).await;
        next_state(&mut events).await;
        next_state(&mut events).await;
        applying(&mut events).await;
        let terminal = next_state(&mut events).await;
        assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Connected");
        assert!(next_state_or_none(&mut events).await.is_none());
        assert_eq!(h.api.get_connection_state("wlan0").await.unwrap(), niti_core::ConnectionState::Connected);
        let inner = h.state.inner.lock().unwrap();
        assert_eq!(inner.saves, ["Connected"]);
        assert!(inner.deactivated.is_empty());
        assert!(h.provider.disconnected.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn connect_wifi_forwards_secret_once_and_reaches_connected() {
    let harness = setup().await;
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let secret = Proxy::new(
        &harness.client,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Secret",
    )
    .await
    .unwrap();
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    let reply = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "op-1"))
        .await
        .unwrap();
    assert_eq!(
        reply["operation_id"].downcast_ref::<&str>().unwrap(),
        "op-1"
    );
    assert_eq!(
        *harness.provider.ssid.lock().unwrap(),
        Some("Lab".to_owned())
    );

    let first = next_state(&mut events).await;
    assert_eq!(first["state"].downcast_ref::<&str>().unwrap(), "Validating");
    assert!(!first.contains_key("profile_id"));
    let second = next_state(&mut events).await;
    assert_eq!(
        second["state"].downcast_ref::<&str>().unwrap(),
        "PreparingCredentials"
    );
    assert!(!second.contains_key("profile_id"));

    let (fd, _token, _expires): (zbus::OwnedFd, String, u64) = secret
        .call("AuthorizeSecret", &("op-1", "wifi_psk"))
        .await
        .unwrap();
    use std::io::Write;
    let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    writer.write_all(b"synthetic-psk").unwrap();
    drop(writer);

    let mut final_state = None;
    for _ in 0..4 {
        let event = next_state(&mut events).await;
        assert!(!event.contains_key("profile_id"));
        final_state = Some(event["state"].downcast_ref::<&str>().unwrap().to_owned());
    }
    assert_eq!(final_state.as_deref(), Some("Connected"));
    wait(harness.state.saved.notified()).await;
    assert_eq!(harness.state.inner.lock().unwrap().saves, ["Connected"]);
    let current: String = connection
        .call("GetConnectionState", &("wlan0",))
        .await
        .unwrap();
    assert_eq!(current, "Connected");

    // A new token for the same connected SSID is idempotent success.
    let replay = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "op-2"))
        .await
        .unwrap();
    assert_eq!(
        replay["operation_id"].downcast_ref::<&str>().unwrap(),
        "op-2"
    );

    // Disconnect calls the owning provider and transitions to Disconnected.
    let _ = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc-1"))
        .await
        .unwrap();
    assert_eq!(
        *harness.provider.disconnected.lock().unwrap(),
        vec!["wlan0".to_owned()]
    );
    let disconnected = next_state(&mut events).await;
    assert_eq!(
        disconnected["state"].downcast_ref::<&str>().unwrap(),
        "Disconnected"
    );
    assert_eq!(
        disconnected["reason"].downcast_ref::<&str>().unwrap(),
        "requested"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
    assert!(harness.api.get_link("wlan0").await.is_ok());
}

#[tokio::test]
async fn connect_wifi_rejects_invalid_args_and_conflicting_tokens() {
    let harness = setup().await;
    let err = call_dict(&harness.client, "ConnectWifi", &("", "wlan0", "a"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.InvalidArg")
    );
    let err = call_dict(&harness.client, "ConnectWifi", &("Lab", "../wlan0", "b"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.InvalidArg")
    );

    // First operation stays waiting for Open; a second token on the same
    // interface conflicts and carries the live token, never state or a secret.
    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "first"))
        .await
        .unwrap();
    let err = call_dict(&harness.client, "ConnectWifi", &("Home", "wlan0", "")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref().unwrap_or_default().is_empty()));
    let err = call_dict(&harness.client, "ConnectWifi", &("Home", "wlan0", "second"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, detail, _)
            if name.as_str() == "org.niti.error.Conflict"
                && detail.as_deref() == Some("first"))
    );
    // Same token with a different request conflicts as well.
    let err = call_dict(&harness.client, "ConnectWifi", &("Home", "wlan0", "first"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, detail, _)
            if name.as_str() == "org.niti.error.Conflict"
                && detail.as_deref() == Some("first"))
    );

    // Disconnect while the connect is still in transition conflicts without
    // calling the provider, and names the live token.
    let err = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc-early"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, detail, _)
            if name.as_str() == "org.niti.error.Conflict"
                && detail.as_deref() == Some("first"))
    );
    assert!(
        harness.provider.disconnected.lock().unwrap().is_empty(),
        "a conflicting disconnect must not touch the provider"
    );
}

#[tokio::test]
async fn connect_wifi_does_not_report_connected_without_confirmation() {
    let harness = setup().await;
    *harness.provider.active.lock().unwrap() = false;
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let secret = Proxy::new(
        &harness.client,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Secret",
    )
    .await
    .unwrap();
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "no-confirm"))
        .await
        .unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;

    // No connection is reported while the secret channel is still open.
    let current: String = connection
        .call("GetConnectionState", &("wlan0",))
        .await
        .unwrap();
    assert_eq!(current, "PreparingCredentials");
    assert!(harness.provider.confirmed.lock().unwrap().is_empty());

    let (fd, _token, _expires): (zbus::OwnedFd, String, u64) = secret
        .call("AuthorizeSecret", &("no-confirm", "wifi_psk"))
        .await
        .unwrap();
    use std::io::Write;
    let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    writer.write_all(b"synthetic-psk").unwrap();
    drop(writer);

    applying(&mut events).await;
    let event = next_state(&mut events).await;
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "failed");
    assert_eq!(
        event["error"].downcast_ref::<&str>().unwrap(),
        "org.niti.error.ServiceUnavailable"
    );
    assert!(!event.contains_key("profile_id"));
    assert_eq!(
        harness.provider.confirmed.lock().unwrap().as_slice(),
        &["wlan0".to_owned()]
    );
    assert!(
        harness.provider.disconnected.lock().unwrap().is_empty(),
        "unconfirmed activation must not call provider disconnect"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
    assert!(
        connection
            .call::<_, _, String>("GetConnectionState", &("wlan0",))
            .await
            .unwrap()
            != "Connected"
    );
}

#[tokio::test]
async fn disconnect_wifi_validates_tokens_before_provider_action() {
    let harness = setup().await;
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();

    let connect = niti_core::OperationId::from_string("seed-connect".to_owned());
    harness
        .api
        .start_wifi_connect("wlan0", "Lab", Some(connect.clone()))
        .await
        .unwrap();
    for state in [
        niti_core::ConnectionState::PreparingCredentials,
        niti_core::ConnectionState::StartingProvider,
        niti_core::ConnectionState::Connecting,
        niti_core::ConnectionState::ApplyingNetworkPolicy,
        niti_core::ConnectionState::Connected,
    ] {
        harness
            .api
            .advance_state("wlan0", state, Some(connect.clone()))
            .await
            .unwrap();
    }
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );
    // Reusing the completed connect token for a disconnect conflicts and
    // leaves the provider untouched.
    let err = call_dict(
        &harness.client,
        "DisconnectWifi",
        &("wlan0", connect.as_str()),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, detail, _) if name.as_str() == "org.niti.error.Conflict"
            && detail.as_deref() == Some("seed-connect"))
    );
    assert!(harness.provider.disconnected.lock().unwrap().is_empty());
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Connected
    );

    let _ = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc-1"))
        .await
        .unwrap();
    assert_eq!(
        harness.provider.disconnected.lock().unwrap().as_slice(),
        &["wlan0".to_owned()]
    );
    let event = loop {
        let event = next_state(&mut events).await;
        if event["state"].downcast_ref::<&str>().ok() == Some("Disconnected") {
            break event;
        }
    };
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "requested");

    // Replaying the same token and issuing a new token on Disconnected are both
    // no-ops: no second provider call and no second event.
    let _ = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc-1"))
        .await
        .unwrap();
    let _ = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc-2"))
        .await
        .unwrap();
    assert_eq!(
        harness.provider.disconnected.lock().unwrap().as_slice(),
        &["wlan0".to_owned()]
    );
    assert!(next_state_or_none(&mut events).await.is_none());
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
}

async fn next_state_or_none(
    events: &mut (impl futures::Stream<Item = zbus::Message> + Unpin),
) -> Option<HashMap<String, zbus::OwnedVariant>> {
    match tokio::time::timeout(Duration::from_millis(200), events.next()).await {
        Ok(Some(message)) => Some(message.body().deserialize().unwrap()),
        Ok(None) => panic!("state event stream ended"),
        Err(_) => None,
    }
}

#[tokio::test]
async fn cancel_before_activation_rolls_back_without_provider_disconnect() {
    let harness = setup().await;
    *harness.provider.active.lock().unwrap() = false;
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "cancel-me"))
        .await
        .unwrap();
    let first = next_state(&mut events).await;
    assert_eq!(first["state"].downcast_ref::<&str>().unwrap(), "Validating");
    let second = next_state(&mut events).await;
    assert_eq!(
        second["state"].downcast_ref::<&str>().unwrap(),
        "PreparingCredentials"
    );

    let accepted: HashMap<String, zbus::OwnedVariant> = connection
        .call("CancelOperation", &("cancel-me",))
        .await
        .unwrap();
    assert!(accepted["accepted"].downcast_ref::<bool>().unwrap());
    let event = next_state(&mut events).await;
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "cancelled");
    assert!(!event.contains_key("profile_id"));
    assert!(harness.provider.confirmed.lock().unwrap().is_empty());
    assert!(harness.state.inner.lock().unwrap().deactivated.is_empty());
    assert!(!cancel(&connection, "cancel-me").await);
    assert!(harness.provider.disconnected.lock().unwrap().is_empty());
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
    assert!(next_state_or_none(&mut events).await.is_none());
}

#[tokio::test]
async fn cancel_after_activation_rolls_back_the_provider_connection() {
    let harness = setup().await;
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let secret = Proxy::new(
        &harness.client,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Secret",
    )
    .await
    .unwrap();
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );
    let (entered, gate) = tokio::sync::oneshot::channel();
    let (resume, waiting) = tokio::sync::oneshot::channel();
    *harness.provider.confirm_gate.lock().unwrap() = Some((entered, waiting));

    let _ = call_dict(
        &harness.client,
        "ConnectWifi",
        &("Lab", "wlan0", "after-confirm"),
    )
    .await
    .unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;

    let (fd, _token, _expires): (zbus::OwnedFd, String, u64) = secret
        .call("AuthorizeSecret", &("after-confirm", "wifi_psk"))
        .await
        .unwrap();
    use std::io::Write;
    let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    writer.write_all(b"synthetic-psk").unwrap();
    drop(writer);

    tokio::time::timeout(Duration::from_secs(5), gate)
        .await
        .expect("confirmation was not reached")
        .unwrap();
    let accepted: HashMap<String, zbus::OwnedVariant> = connection
        .call("CancelOperation", &("after-confirm",))
        .await
        .unwrap();
    assert!(accepted["accepted"].downcast_ref::<bool>().unwrap());
    let _ = resume.send(());
    applying(&mut events).await;
    let event = next_state(&mut events).await;
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "cancelled");
    assert_eq!(harness.state.inner.lock().unwrap().deactivated, [ACTIVE]);
    assert!(harness.provider.disconnected.lock().unwrap().is_empty());
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
}

#[tokio::test]
async fn storage_failure_after_activation_rolls_back_and_reports_failed() {
    let harness = setup().await;
    let db = rusqlite::Connection::open(harness._dir.path().join("state.sqlite3")).unwrap();
    db.execute(
        "CREATE TRIGGER fail_wifi_advance BEFORE UPDATE ON connection_states
         WHEN NEW.state = 'StartingProvider'
         BEGIN SELECT RAISE(ABORT, 'fixture storage failure'); END;",
        [],
    )
    .unwrap();
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let secret = Proxy::new(
        &harness.client,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Secret",
    )
    .await
    .unwrap();
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "storage"))
        .await
        .unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;

    let (fd, _token, _expires): (zbus::OwnedFd, String, u64) = secret
        .call("AuthorizeSecret", &("storage", "wifi_psk"))
        .await
        .unwrap();
    use std::io::Write;
    let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    writer.write_all(b"synthetic-psk").unwrap();
    drop(writer);

    let event = next_state(&mut events).await;
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "failed");
    assert_eq!(
        event["error"].downcast_ref::<&str>().unwrap(),
        "org.niti.error.Failed"
    );
    assert_eq!(harness.state.inner.lock().unwrap().deactivated, [ACTIVE]);
    assert!(harness.provider.disconnected.lock().unwrap().is_empty());
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
}

#[tokio::test]
async fn disconnect_replay_after_reconnect_keeps_the_new_connection() {
    let harness = setup().await;
    let first = niti_core::OperationId::from_string("first".to_owned());
    harness
        .api
        .start_wifi_connect("wlan0", "Lab", Some(first.clone()))
        .await
        .unwrap();
    for state in [
        niti_core::ConnectionState::PreparingCredentials,
        niti_core::ConnectionState::StartingProvider,
        niti_core::ConnectionState::Connecting,
        niti_core::ConnectionState::ApplyingNetworkPolicy,
        niti_core::ConnectionState::Connected,
    ] {
        harness
            .api
            .advance_state("wlan0", state, Some(first.clone()))
            .await
            .unwrap();
    }
    let _ = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc"))
        .await
        .unwrap();
    call_dict(&harness.client, "DisconnectWifi", &("wlan0", "noop"))
        .await
        .unwrap();
    let second = niti_core::OperationId::from_string("second".to_owned());
    harness
        .api
        .start_wifi_connect("wlan0", "Lab", Some(second.clone()))
        .await
        .unwrap();
    for state in [
        niti_core::ConnectionState::PreparingCredentials,
        niti_core::ConnectionState::StartingProvider,
        niti_core::ConnectionState::Connecting,
        niti_core::ConnectionState::ApplyingNetworkPolicy,
        niti_core::ConnectionState::Connected,
    ] {
        harness
            .api
            .advance_state("wlan0", state, Some(second.clone()))
            .await
            .unwrap();
    }
    let before = harness.provider.disconnected.lock().unwrap().len();

    for token in ["disc", "noop"] {
        call_dict(&harness.client, "DisconnectWifi", &("wlan0", token))
            .await
            .unwrap();
    }
    assert_eq!(
        harness.provider.disconnected.lock().unwrap().len(),
        before,
        "a stale disconnect replay must not touch the provider"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Connected,
        "a stale disconnect token must not disconnect the new connection"
    );
}

#[tokio::test]
async fn wifi_secret_never_appears_in_events_journal_sqlite_or_argv() {
    let Some(marker) = leaks::Marker::isolated() else { return };
    let harness = setup().await;
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let secret = Proxy::new(
        &harness.client,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Secret",
    )
    .await
    .unwrap();
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    harness.state.inner.lock().unwrap().save_failure = true;
    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "leak-op"))
        .await
        .unwrap();
    let mut seen = vec![next_state(&mut events).await, next_state(&mut events).await];
    let (fd, _token, _expires): (zbus::OwnedFd, String, u64) = secret
        .call("AuthorizeSecret", &("leak-op", "wifi_psk"))
        .await
        .unwrap();
    use std::io::Write;
    let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    writer.write_all(marker.bytes()).unwrap();
    drop(writer);

    for _ in 0..4 {
        seen.push(next_state(&mut events).await);
    }
    wait(harness.state.saved.notified()).await;
    assert_eq!(
        seen.last().unwrap()["state"].downcast_ref::<&str>().ok(),
        Some("Connected")
    );
    marker.check("events", format!("{seen:?}").as_bytes());

    let conflict = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "leak-op"))
        .await
        .unwrap_err();
    if let zbus::Error::MethodError(name, detail, message) = &conflict {
        marker.check("error name", name.as_str().as_bytes());
        marker.check(
            "error detail",
            detail.as_deref().unwrap_or_default().as_bytes(),
        );
        marker.check("error message", message.data().bytes());
    } else {
        panic!("expected a conflict error reply");
    }
    let journal = harness.api.drain_events(0).await.unwrap();
    marker.check("journal", format!("{journal:?}").as_bytes());
    marker.check(
        "SQLite",
        &std::fs::read(harness._dir.path().join("state.sqlite3")).unwrap(),
    );
    marker.process();
    marker.tree(harness._dir.path());
    marker.complete();
}

#[tokio::test]
async fn confirmation_error_rolls_back_with_typed_failure() {
    let harness = setup().await;
    *harness.provider.active.lock().unwrap() = false;
    *harness.provider.confirm_error.lock().unwrap() = Some(ApiError::AuthRequired);
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let secret = Proxy::new(
        &harness.client,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Secret",
    )
    .await
    .unwrap();
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "typed"))
        .await
        .unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;

    let (fd, _token, _expires): (zbus::OwnedFd, String, u64) = secret
        .call("AuthorizeSecret", &("typed", "wifi_psk"))
        .await
        .unwrap();
    use std::io::Write;
    let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    writer.write_all(b"synthetic-psk").unwrap();
    drop(writer);

    applying(&mut events).await;
    let event = next_state(&mut events).await;
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "failed");
    assert_eq!(
        event["error"].downcast_ref::<&str>().unwrap(),
        "org.niti.error.AuthRequired"
    );
    assert!(!event.contains_key("profile_id"));
    assert!(harness.provider.disconnected.lock().unwrap().is_empty());
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );
}

mod nm_provider {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use zbus::names::OwnedUniqueName;

    const NM_NAME: &str = "org.freedesktop.NetworkManager";
    const NM_ROOT: &str = "/org/freedesktop/NetworkManager";
    const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
    const DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/2";
    const PROFILE_PATH: &str = "/org/freedesktop/NetworkManager/Settings/4";
    const ACTIVE_PATH: &str = "/org/freedesktop/NetworkManager/ActiveConnection/9";
    const REPLACEMENT_PATH: &str = "/org/freedesktop/NetworkManager/ActiveConnection/17";

    struct Bus {
        _dir: tempfile::TempDir,
        child: std::process::Child,
        address: String,
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Bus {
        async fn start() -> Self {
            let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
            let address = format!("unix:path={}/bus", dir.path().display());
            std::fs::write(
                dir.path().join("bus.conf"),
                format!(
                    "<busconfig><type>session</type><listen>{address}</listen><auth>EXTERNAL</auth>\
                     <policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/>\
                     <allow send_destination=\"*\"/><allow receive_sender=\"*\"/></policy></busconfig>"
                ),
            )
            .unwrap();
            let mut child = std::process::Command::new("dbus-daemon")
                .args(["--config-file=bus.conf", "--nofork", "--print-address"])
                .current_dir(dir.path())
                .stdout(std::process::Stdio::piped())
                .env_clear()
                .env("HOME", dir.path())
                .env("TMPDIR", dir.path())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert!(line.starts_with(&address), "fixture did not become ready");
            Self {
                _dir: dir,
                child,
                address,
            }
        }

        async fn connect(&self) -> Connection {
            Builder::address(self.address.as_str()).build().await.unwrap()
        }
    }

    struct Manager;

    #[interface(name = "org.freedesktop.NetworkManager")]
    impl Manager {
        fn get_devices(&self) -> Vec<OwnedObjectPath> {
            vec![DEVICE_PATH.try_into().unwrap()]
        }
    }

    struct Settings;

    #[interface(name = "org.freedesktop.NetworkManager.Settings")]
    impl Settings {
        fn list_connections(&self) -> Vec<OwnedObjectPath> {
            vec![PROFILE_PATH.try_into().unwrap()]
        }
    }

    struct Profile;

    #[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
    impl Profile {
        fn get_settings(&self) -> HashMap<String, HashMap<String, zbus::OwnedVariant>> {
            let text = |s: &'static str| zbus::OwnedVariant::from(zbus::Str::from(s));
            let mut ssid = zbus::Array::new(&zbus::Signature::from_bytes(b"y").unwrap());
            for byte in b"Lab" {
                ssid.append(zbus::Variant::from(*byte)).unwrap();
            }
            HashMap::from([
                (
                    "connection".into(),
                    HashMap::from([
                        ("uuid".into(), text(UUID)),
                        ("type".into(), text("802-11-wireless")),
                        ("interface-name".into(), text("wlan0")),
                    ]),
                ),
                (
                    "802-11-wireless".into(),
                    HashMap::from([("ssid".into(), zbus::OwnedVariant::try_from(ssid).unwrap())]),
                ),
                (
                    "802-11-wireless-security".into(),
                    HashMap::from([
                        ("key-mgmt".into(), text("wpa-psk")),
                        ("psk-flags".into(), zbus::OwnedVariant::from(1u32)),
                    ]),
                ),
            ])
        }
    }

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.NetworkManager.Device")]
    enum DeviceError {
        NotActive(String),
        #[zbus(error)]
        ZBus(zbus::Error),
    }

    struct Device {
        state: Arc<AtomicU32>,
        active: Arc<Mutex<OwnedObjectPath>>,
        disconnect_mode: Arc<AtomicU32>,
    }

    #[interface(name = "org.freedesktop.NetworkManager.Device")]
    impl Device {
        #[zbus(property)]
        fn interface(&self) -> &str {
            "wlan0"
        }

        #[zbus(property)]
        fn device_type(&self) -> u32 {
            2
        }

        #[zbus(property)]
        fn managed(&self) -> bool {
            true
        }

        #[zbus(property)]
        fn state(&self) -> u32 {
            self.state.load(Ordering::SeqCst)
        }

        #[zbus(property)]
        fn active_connection(&self) -> OwnedObjectPath {
            self.active.lock().unwrap().clone()
        }

        #[zbus(property)]
        fn available_connections(&self) -> Vec<OwnedObjectPath> {
            vec![PROFILE_PATH.try_into().unwrap()]
        }

        async fn disconnect(&self) -> Result<(), DeviceError> {
            match self.disconnect_mode.load(Ordering::SeqCst) {
                0 => Ok(()),
                1 => Err(DeviceError::NotActive("fixture refusal".into())),
                2 => Err(DeviceError::ZBus(zbus::Error::FDO(Box::new(
                    zbus::fdo::Error::Failed("fixture ambiguous".into()),
                )))),
                _ => Err(DeviceError::ZBus(zbus::Error::FDO(Box::new(
                    zbus::fdo::Error::UnknownMethod("fixture dispatch".into()),
                )))),
            }
        }
    }

    struct Active {
        state: Arc<AtomicU32>,
    }

    #[interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
    impl Active {
        #[zbus(property)]
        fn state(&self) -> u32 {
            self.state.load(Ordering::SeqCst)
        }

        #[zbus(property)]
        fn connection(&self) -> OwnedObjectPath {
            PROFILE_PATH.try_into().unwrap()
        }

        #[zbus(property)]
        fn uuid(&self) -> &str {
            UUID
        }

        #[zbus(property)]
        fn devices(&self) -> Vec<OwnedObjectPath> {
            vec![DEVICE_PATH.try_into().unwrap()]
        }
    }

    struct Fixture {
        _bus: Bus,
        _server: Connection,
        client: Connection,
        owner: OwnedUniqueName,
        device_state: Arc<AtomicU32>,
        device_active: Arc<Mutex<OwnedObjectPath>>,
        active_state: Arc<AtomicU32>,
        disconnect_mode: Arc<AtomicU32>,
    }

    impl Fixture {
        async fn start() -> Self {
            let bus = Bus::start().await;
            let server = bus.connect().await;
            let client = bus.connect().await;
            let device_state = Arc::new(AtomicU32::new(30));
            let device_active: Arc<Mutex<OwnedObjectPath>> =
                Arc::new(Mutex::new("/".try_into().unwrap()));
            let active_state = Arc::new(AtomicU32::new(1));
            let disconnect_mode = Arc::new(AtomicU32::new(0));
            server
                .object_server()
                .at(NM_ROOT, Manager)
                .await
                .unwrap();
            server
                .object_server()
                .at(SETTINGS_PATH, Settings)
                .await
                .unwrap();
            server
                .object_server()
                .at(PROFILE_PATH, Profile)
                .await
                .unwrap();
            server
                .object_server()
                .at(
                    DEVICE_PATH,
                    Device {
                        state: device_state.clone(),
                        active: device_active.clone(),
                        disconnect_mode: disconnect_mode.clone(),
                    },
                )
                .await
                .unwrap();
            server
                .object_server()
                .at(
                    ACTIVE_PATH,
                    Active {
                        state: active_state.clone(),
                    },
                )
                .await
                .unwrap();
            server.request_name(NM_NAME).await.unwrap();
            let owner = server.unique_name().unwrap().clone().into();
            Self {
                _bus: bus,
                _server: server,
                client,
                owner,
                device_state,
                device_active,
                active_state,
                disconnect_mode,
            }
        }

        fn target(&self) -> WifiTarget {
            WifiTarget {
                bus_id: self.client.server_guid().to_string(),
                nm_owner: self.owner.clone(),
                uuid: UUID.to_owned(),
                profile: PROFILE_PATH.try_into().unwrap(),
                device: DEVICE_PATH.try_into().unwrap(),
                interface: "wlan0".to_owned(),
                ssid: "Lab".to_owned(),
                ownership: Ownership::default(),
            }
        }

        fn set_device(&self, state: u32, active: &str) {
            self.device_state.store(state, Ordering::SeqCst);
            *self.device_active.lock().unwrap() = active.try_into().unwrap();
        }

        fn set_active_state(&self, state: u32) {
            self.active_state.store(state, Ordering::SeqCst);
        }

        fn set_disconnect_mode(&self, mode: u32) {
            self.disconnect_mode.store(mode, Ordering::SeqCst);
        }
    }

    fn receipt() -> OwnedObjectPath {
        ACTIVE.try_into().unwrap()
    }

    #[tokio::test]
    async fn nm_receipt_terminal_uses_concrete_terminal_state_evidence() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        let target = fixture.target();
        let active = receipt();

        fixture.set_device(100, ACTIVE_PATH);
        for state in [1u32, 2, 3] {
            fixture.set_active_state(state);
            assert!(
                matches!(
                    provider.confirm_cleanup(&target, Some(&active), &mut None).await,
                    Err(ApiError::ServiceUnavailable)
                ),
                "active state {state} must retain cleanup-pending"
            );
        }

        fixture.set_active_state(4);
        assert!(provider.confirm_cleanup(&target, Some(&active), &mut None).await.is_err());
        fixture.set_device(30, "/");
        assert!(provider.confirm_cleanup(&target, Some(&active), &mut None).await.is_ok());

        let gone: OwnedObjectPath = "/org/freedesktop/NetworkManager/ActiveConnection/404"
            .try_into()
            .unwrap();
        assert!(provider.confirm_cleanup(&target, Some(&gone), &mut None).await.is_ok());

        fixture.set_device(100, REPLACEMENT_PATH);
        fixture.set_active_state(4);
        assert!(provider.confirm_cleanup(&target, Some(&active), &mut None).await.is_ok());

        fixture.set_device(30, "/");
        fixture.set_active_state(1);
        assert!(matches!(
            provider.settled_cleanup(&target, Some(&active)).await,
            Err(ApiError::ServiceUnavailable)
        ));
        fixture.set_active_state(4);
        assert!(provider.settled_cleanup(&target, Some(&active)).await.is_ok());

        fixture.set_device(100, REPLACEMENT_PATH);
        assert!(provider.settled_cleanup(&target, Some(&active)).await.is_ok());
    }

    #[tokio::test]
    async fn nm_confirm_cleanup_without_receipt_stays_pending_for_initially_disconnected_and_late_activation(
    ) {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        let target = fixture.target();
        let mut observed = None;

        assert!(matches!(
            provider.confirm_cleanup(&target, None, &mut observed).await,
            Err(ApiError::ServiceUnavailable)
        ));

        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(1);
        assert!(matches!(
            provider.confirm_cleanup(&target, None, &mut observed).await,
            Err(ApiError::ServiceUnavailable)
        ));

        fixture.set_device(30, "/");
        assert!(matches!(
            provider.confirm_cleanup(&target, None, &mut observed).await,
            Err(ApiError::ServiceUnavailable)
        ));
        assert!(observed.is_none());
        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(2);
        assert!(provider.confirm_cleanup(&target, None, &mut observed).await.is_err());
        assert_eq!(observed, Some(receipt()));
        fixture.set_device(30, "/");
        assert!(provider.confirm_cleanup(&target, None, &mut observed).await.is_err());
        fixture.set_active_state(4);
        provider.confirm_cleanup(&target, None, &mut observed).await.unwrap();
    }

    #[tokio::test]
    async fn nm_disconnect_classifies_only_definitive_nm_verdicts_as_refused() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());

        fixture.set_disconnect_mode(1);
        assert!(matches!(
            provider.disconnect("wlan0").await,
            Err(DisconnectFailure::Refused(ApiError::ServiceUnavailable))
        ));

        for mode in [2u32, 3] {
            fixture.set_disconnect_mode(mode);
            assert!(
                matches!(
                    provider.disconnect("wlan0").await,
                    Err(DisconnectFailure::Indeterminate)
                ),
                "mode {mode} must stay indeterminate"
            );
        }

        fixture.set_disconnect_mode(0);
        assert!(provider.disconnect("wlan0").await.is_ok());
    }
}
