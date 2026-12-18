//! MED-130 daemon-level Wi-Fi operation over a private bus.
//!
//! The provider is replaced by a recording stub (`NetworkProvider` boundary);
//! the per-user session broker is a real `SessionBrokers` client talking to a
//! minimal in-process session server on the same private bus. The secret is
//! verified to travel only through `Secret.AuthorizeSecret`'s write end.

use std::{
    collections::HashMap,
    io::Read,
    os::fd::OwnedFd,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use futures::{FutureExt, StreamExt};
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

#[path = "common/private_bus.rs"]
mod private_bus;

use private_bus::PrivateBus;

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
    disconnected_receipts: Mutex<Vec<String>>,
    active: Mutex<bool>,
    confirm_error: Mutex<Option<ApiError>>,
    confirmed: Mutex<Vec<String>>,
    confirm_gate: Mutex<Option<Gate>>,
    disconnect_gate: Mutex<Option<Gate>>,
    refusal: Mutex<Option<DisconnectFailure>>,
    recovery: Mutex<Result<LinkState, ApiError>>,
    terminal_receipt: Mutex<Option<String>>,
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
            disconnected_receipts: Mutex::new(Vec::new()),
            active: Mutex::new(true),
            confirm_error: Mutex::new(None),
            confirmed: Mutex::new(Vec::new()),
            confirm_gate: Mutex::new(None),
            disconnect_gate: Mutex::new(None),
            refusal: Mutex::new(None),
            recovery: Mutex::new(Err(ApiError::ServiceUnavailable)),
            terminal_receipt: Mutex::new(None),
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
        receipt: &OwnedObjectPath,
    ) -> Result<(), ApiError> {
        assert_eq!(target.nm_owner, self.owner);
        assert_eq!(target.device.as_str(), DEVICE);
        let value = Some(receipt.to_string());
        let mut receipts = self.cleanup_receipts.lock().unwrap();
        if receipts.last() != Some(&value) {
            receipts.push(value);
        }
        drop(receipts);
        self.cleanup_observed.notify_waiters();
        if *self.cleanup_active.lock().unwrap() {
            return if receipt.as_str() == ACTIVE {
                Err(ApiError::ServiceUnavailable)
            } else {
                Ok(())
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

    async fn disconnect(&self, target: &WifiTarget, receipt: &OwnedObjectPath) -> Result<(), DisconnectFailure> {
        self.disconnected.lock().unwrap().push(target.interface.clone());
        self.disconnected_receipts.lock().unwrap().push(receipt.to_string());
        wait_gate(&self.disconnect_gate).await;
        if target.nm_owner != self.owner {
            return Err(DisconnectFailure::Indeterminate);
        }
        if let Some(failure) = self.refusal.lock().unwrap().take() {
            return Err(failure);
        }
        *self.active.lock().unwrap() = false;
        Ok(())
    }

    async fn confirm_disconnected(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError> {
        Ok(target.device.as_str() == DEVICE
            && self.terminal_receipt.lock().unwrap().as_deref() == Some(receipt.as_str()))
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
    input_ready: tokio::sync::Notify,
    input_reply_gate: Mutex<Option<Gate>>,
    saved: tokio::sync::Notify,
    activated: tokio::sync::Notify,
    activation_gate: Mutex<Option<Gate>>,
    save_gate: Mutex<Option<Gate>>,
    pending_cleanup: tokio::sync::Notify,
    open_gate: Mutex<Option<Gate>>,
    /// Holds the broker's `RevokeInput` reply alone behind a bounded gate so
    /// tests can park the revoke on the still-live unique connection after
    /// the revoke already removed any still-registered opener and recorded
    /// the ack (a matching prepared slot is revoked unconditionally; only a
    /// wrong binding is denied). The gate delays only the reply, never the
    /// removal or the record.
    revoke_gate: Mutex<Option<Gate>>,
}

impl SessionState {
    /// Exact (slot, operation) acks recorded by RevokeInput, in order. Each
    /// entry proves the revoke ran for a matching prepared slot and recorded
    /// the ack after the opener removal, before its reply — which the
    /// regression test checks synchronously the moment the cancel reply
    /// lands. The record claims nothing about physical closure of an fd
    /// already handed off at Open, mirroring the production broker.
    fn revoked_input_records(&self) -> Vec<(u64, String)> {
        self.inner.lock().unwrap().revoked_inputs.clone()
    }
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
    run_calls: usize,
    saves: Vec<String>,
    wrong_receipt: bool,
    revoked_inputs: Vec<(u64, String)>,
    ready: Option<(u64, String)>,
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

    async fn await_input(
        &self,
        slot: u64,
        operation_id: &str,
    ) -> Result<(), WifiError> {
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
            if inner.ready.is_some() {
                return Err(WifiError::Cancelled(String::new()));
            }
            // Record the ready point for the exact prepared slot; `run`
            // consumes it exactly once before the activating path.
            inner.ready = Some((slot, operation_id.to_owned()));
        }
        self.state.input_ready.notify_one();
        wait_gate(&self.state.input_reply_gate).await;
        Ok(())
    }

    async fn run(&self, slot: u64, operation_id: &str) -> Result<OwnedObjectPath, WifiError> {
        let ready = {
            let mut inner = self.state.inner.lock().unwrap();
            inner.run_calls += 1;
            if inner.prepared.as_ref() != Some(&(slot, operation_id.to_owned())) {
                return Err(WifiError::Denied(String::new()));
            }
            inner.ready.take().filter(|(s, id)| *s == slot && id == operation_id)
        };
        let Some(_) = ready else {
            return Err(WifiError::Denied(String::new()));
        };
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

    /// Internal authenticated revoke: records the revoke for the exact slot and
    /// operation without touching the provider and without blocking on it.
    /// Independent of a later Cancel, which must still succeed.
    ///
    /// Only a wrong binding is denied (the slot is not prepared for this
    /// operation). A matching prepared slot is revoked unconditionally: the
    /// pending opener is removed when one is still registered (Open may
    /// already have handed it off at EOF — this revoke is still owed, as in
    /// production) and the ack is recorded after that removal, inside the
    /// single lock scope below. The record therefore never precedes the
    /// removal; it makes no claim about physical closure of an fd that was
    /// already handed off. The reply alone is held behind the file's bounded
    /// gate; no lock guard is carried across the await (the lock scope ends
    /// before the gate).
    async fn revoke_input(&self, slot: u64, operation_id: &str) -> Result<(), WifiError> {
        // One lexical lock scope: deny only a wrong binding; for a matching
        // prepared slot remove any still-registered opener and record the
        // revoke ack after the removal. The scope ends before the await
        // below, so no guard survives across the gate.
        {
            let mut inner = self.state.inner.lock().unwrap();
            if inner.prepared.as_ref() != Some(&(slot, operation_id.to_owned())) {
                return Err(WifiError::Denied(String::new()));
            }
            inner.openers.remove(&(slot, operation_id.to_owned()));
            inner.revoked_inputs.push((slot, operation_id.to_owned()));
        }
        // Hold only the reply behind the file's bounded gate so tests can
        // lose the well-known broker name while the revoke is parked on the
        // still-live unique connection, after the removal and record above
        // are already durable. The gate is taken and released inside
        // `wait_gate`; the lock scope above is closed before this await, so
        // nothing is held across it.
        wait_gate(&self.state.revoke_gate).await;
        Ok(())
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
        // Hold the reply behind a bounded gate so tests can exercise an open
        // cancellation while the authorization is still outstanding; the
        // gate fires before the opener is consumed or any fd is created.
        wait_gate(&self.state.open_gate).await;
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
    bus: PrivateBus,
    _login: Connection,
    _broker: Connection,
    daemon: Connection,
    client: Connection,
    state: Arc<SessionState>,
    provider: Arc<Provider>,
    api: Arc<DaemonApi>,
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
    let bus = PrivateBus::start();
    let address = bus.address();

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
    let (daemon, api) = start_daemon(&bus, &provider).await;
    let client = connect(&address).await;
    Harness {
        bus,
        _login: login,
        _broker: broker,
        daemon,
        client,
        state,
        provider,
        api,
    }
}

async fn start_daemon(bus: &PrivateBus, provider: &Arc<Provider>) -> (Connection, Arc<DaemonApi>) {
    let daemon = connect(&bus.address()).await;
    daemon.request_name("org.niti.v1").await.unwrap();
    let sessions = Arc::new(SessionBrokers::new());
    let user: Arc<dyn Broker> = sessions.clone();
    let operations = Operations::new(user, Arc::new(UnavailableMachine));
    let api = Arc::new(DaemonApi::new(Arc::new(
        StateManager::new(Some(bus.dir().path().to_str().unwrap().to_owned()))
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
    (h.daemon, h.api) = start_daemon(&h.bus, &h.provider).await;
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

#[test]
fn private_bus_rejects_unsafe_socket_paths_before_spawn() {
    let root = std::env::temp_dir();
    for suffix in [
        "a&b", "a%20b", "a,b", "a;b", "a:b", "a=b", "a<b", "a>b", "a\"b", "a'b", "a b",
    ] {
        let path = root.join(format!("niti-{suffix}")).join("bus");
        assert!(
            private_bus::validate_socket_path(&path).is_err(),
            "unsafe socket path was accepted: {}",
            path.display()
        );
    }
    let safe = root.join("niti-safe").join("bus");
    assert!(private_bus::validate_socket_path(&safe).is_ok());
    let good = format!("unix:path={}", safe.display());
    private_bus::assert_private_bus_address(&good);
    for bad in [
        format!("{good},guid={}", "0".repeat(32)),
        format!("{good},guid=zz"),
        format!("{good},extra"),
    ] {
        assert!(
            std::panic::catch_unwind(|| private_bus::assert_private_bus_address(&bad)).is_err(),
            "trailing or invalid address data was accepted: {bad}"
        );
    }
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
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt: OwnedObjectPath = ACTIVE.try_into().unwrap();
        assert!(provider.disconnect(&target, &receipt).await.is_ok());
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
    assert_eq!(
        h.provider.disconnected_receipts.lock().unwrap().as_slice(),
        &[ACTIVE.to_owned()],
        "the disconnect must carry the exact original activation receipt"
    );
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
    wait(ready).await.unwrap();
    // AwaitInput can finish before Run starts; lose the name inside Run.
    h.release_broker_name().await;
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
    let db = rusqlite::Connection::open(h.bus.dir().path().join("state.sqlite3")).unwrap();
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
    assert_eq!(
        h.provider.disconnected_receipts.lock().unwrap().as_slice(),
        &[ACTIVE.to_owned()],
        "the provider disconnect must carry the exact original activation receipt"
    );
    let err = call_dict(&h.client, "DisconnectWifi", &("wlan0", "competitor")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("winner")));
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"],
        "recovery retries must not repeat the provider disconnect");
    assert_eq!(
        h.provider.disconnected_receipts.lock().unwrap().as_slice(),
        &[ACTIVE.to_owned()],
        "recovery retries must not repeat the provider disconnect with a different receipt"
    );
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
    assert_eq!(h.provider.disconnected_receipts.lock().unwrap().as_slice(), &[ACTIVE.to_owned()]);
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
    let db = rusqlite::Connection::open(h.bus.dir().path().join("state.sqlite3")).unwrap();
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
    let db = rusqlite::Connection::open(h.bus.dir().path().join("state.sqlite3")).unwrap();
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
async fn broker_loss_at_input_reply_releases_undispatched_admission() {
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let (ready, reply) = gate(&h.state.input_reply_gate);
    connect_with_channel(&h, "preflight").await;
    wait(ready).await.unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;
    h.release_broker_name().await;
    reply.send(()).unwrap();
    let terminal = next_state(&mut events).await;
    assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(h.state.inner.lock().unwrap().run_calls, 0);
    assert_eq!(*h.provider.cleanup_receipts.lock().unwrap(), vec![None]);
    call_dict(&h.client, "DisconnectWifi", &("wlan0", "released")).await.unwrap();
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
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
    assert_eq!(
        h.provider.disconnected_receipts.lock().unwrap().as_slice(),
        &[ACTIVE.to_owned()]
    );
    resume.send(()).unwrap();
    wait(winner).await.unwrap().unwrap();
    let event = next_state(&mut events).await;
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "requested");
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(
        h.provider.disconnected_receipts.lock().unwrap().as_slice(),
        &[ACTIVE.to_owned()],
        "a replayed disconnect must not dispatch the provider again"
    );
    assert!(next_state_or_none(&mut events).await.is_none());
}

#[tokio::test]
async fn disconnect_wifi_pins_the_original_activation_receipt_and_requires_device_down_evidence() {
    let h = setup().await;
    connect_with_channel(&h, "seed").await;
    wait(h.state.saved.notified()).await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let (ready, resume) = gate(&h.provider.disconnect_gate);
    let client = h.client.clone();
    let winner = tokio::spawn(async move {
        call_dict(&client, "DisconnectWifi", &("wlan0", "pin")).await
    });
    wait(ready).await.unwrap();
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
    assert_eq!(
        h.provider.disconnected_receipts.lock().unwrap().as_slice(),
        &[ACTIVE.to_owned()],
        "the provider must be dispatched with the exact original receipt, never a device path"
    );
    resume.send(()).unwrap();
    wait(winner).await.unwrap().unwrap();
    let event = next_state(&mut events).await;
    assert_eq!(event["operation_id"].downcast_ref::<&str>().unwrap(), "pin");
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "requested");
    assert_eq!(h.provider.disconnected_receipts.lock().unwrap().as_slice(), &[ACTIVE.to_owned()]);
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
    assert!(next_state_or_none(&mut events).await.is_none());

    // A replayed token must not re-dispatch the provider with any receipt.
    let replay = call_dict(&h.client, "DisconnectWifi", &("wlan0", "pin")).await.unwrap();
    assert_eq!(replay["operation_id"].downcast_ref::<&str>().unwrap(), "pin");
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
    assert_eq!(h.provider.disconnected_receipts.lock().unwrap().as_slice(), &[ACTIVE.to_owned()]);

    // A fresh token on the settled link is a no-op: never another provider dispatch.
    let noop = call_dict(&h.client, "DisconnectWifi", &("wlan0", "new")).await.unwrap();
    assert_eq!(noop["operation_id"].downcast_ref::<&str>().unwrap(), "new");
    assert_eq!(h.provider.disconnected.lock().unwrap().as_slice(), ["wlan0"]);
    assert_eq!(h.provider.disconnected_receipts.lock().unwrap().as_slice(), &[ACTIVE.to_owned()]);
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
    assert_eq!(h.provider.disconnected_receipts.lock().unwrap().as_slice(), &[ACTIVE.to_owned(), ACTIVE.to_owned()]);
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
    // The Run reply is lost after activation: no receipt exists and the
    // provider still reports an active connection. The worker commits the
    // exclusion first: the activation is durable cleanup_pending and a device
    // snapshot alone must never retire a possibly-dispatched cleanup.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    wait(async {
        loop {
            let pending = h.api.state().pending_wifi_cleanups(deadline).await.unwrap();
            if let Some(cleanup) = pending.into_iter().find(|c| c.operation_id.as_str() == "lost-receipt") {
                if matches!(cleanup.evidence(), niti_core::WifiDispatch::PossiblyDispatched) {
                    break;
                }
            }
            tokio::task::yield_now().await;
        }
    }).await;
    assert_eq!(
        h.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::PreparingCredentials
    );
    assert!(h.state.inner.lock().unwrap().saves.is_empty());

    // The foreign activation going away must not fabricate a Disconnected
    // event: a possibly-dispatched cleanup stays durable for exact evidence.
    *h.provider.cleanup_active.lock().unwrap() = false;
    h._broker.emit_signal(
        None::<&str>, DEVICE, "org.freedesktop.DBus.Properties", "PropertiesChanged",
        &("org.freedesktop.NetworkManager.Device",
          std::collections::HashMap::<String, zbus::OwnedVariant>::new(),
          vec!["State".to_owned()]),
    ).await.unwrap();
    assert!(
        futures::FutureExt::now_or_never(events.next()).is_none(),
        "provider signal fabricated a Disconnected event for a possibly-dispatched cleanup"
    );
    let durable = h.api.state().pending_wifi_cleanups(deadline).await.unwrap();
    assert!(
        durable.into_iter().any(|c| c.operation_id.as_str() == "lost-receipt"
            && matches!(c.evidence(), niti_core::WifiDispatch::PossiblyDispatched)),
        "durable cleanup_pending row disappeared after the provider signal"
    );

    // No exact evidence exists, so the admission is still held: another
    // connect operation on the link must conflict, and nothing was saved,
    // deactivated or disconnected.
    let err = call_dict(&h.client, "ConnectWifi", &("Lab", "wlan0", "other")).await.unwrap_err();
    assert!(matches!(err, zbus::Error::MethodError(name, detail, _)
        if name.as_str() == "org.niti.error.Conflict" && detail.as_deref() == Some("lost-receipt")));
    assert_eq!(
        h.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::PreparingCredentials
    );
    let inner = h.state.inner.lock().unwrap();
    assert!(inner.saves.is_empty());
    assert!(inner.deactivated.is_empty());
    drop(inner);
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
    assert!(h.provider.cleanup_receipts.lock().unwrap().is_empty());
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
    assert_eq!(
        *harness.provider.disconnected_receipts.lock().unwrap(),
        vec![ACTIVE.to_owned()],
        "the daemon must pass the exact original activation receipt to the provider"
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

    // Real successful activation: the exact persisted target and receipt the
    // disconnect must pin exist, so the provider dispatch is evidence-backed.
    connect_with_channel(&harness, "seed-connect").await;
    wait(harness.state.saved.notified()).await;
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
        &("wlan0", "seed-connect"),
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

#[tokio::test]
async fn disconnect_wifi_without_persisted_evidence_refuses_without_dispatching() {
    let harness = setup().await;
    let connection = Proxy::new(
        &harness.daemon,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();

    // A hand-seeded Connected state with no broker activation: no exact
    // persisted target/receipt exists, so disconnect evidence is missing.
    let operation = niti_core::OperationId::from_string("manual-connect".to_owned());
    harness
        .api
        .start_wifi_connect("wlan0", "Lab", Some(operation.clone()))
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
            .advance_state("wlan0", state, Some(operation.clone()))
            .await
            .unwrap();
    }
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Connected
    );

    let err = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "new"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.niti.error.ServiceUnavailable"),
        "missing persisted evidence must refuse the disconnect"
    );
    assert!(
        harness.provider.disconnected.lock().unwrap().is_empty(),
        "a refused disconnect must not dispatch the provider"
    );
    assert!(
        harness.provider.disconnected_receipts.lock().unwrap().is_empty(),
        "a refused disconnect must not dispatch the provider with any receipt"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Connected,
        "the connection must survive an evidence-less disconnect"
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
async fn eof_while_revoke_reply_is_held_cannot_dispatch_run() {
    use std::io::Write;
    let h = setup().await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    let mut writer = open_channel(&h, "cancel-eof").await;
    wait(h.state.reading.notified()).await;
    next_state(&mut events).await;
    next_state(&mut events).await;
    let (revoked, reply) = gate(&h.state.revoke_gate);
    let (accepted, ()) = wait(async {
        tokio::join!(cancel(&connection, "cancel-eof"), async {
            revoked.await.unwrap();
            writer.write_all(b"synthetic-psk").unwrap();
            drop(writer);
            h.state.input_ready.notified().await;
            assert!(!cancel(&connection, "cancel-eof").await);
            assert!(h.state.inner.lock().unwrap().prepared.is_some());
            reply.send(()).unwrap();
        })
    }).await;
    assert!(accepted);
    let terminal = next_state(&mut events).await;
    assert_eq!(terminal["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(terminal["reason"].downcast_ref::<&str>().unwrap(), "cancelled");
    let inner = h.state.inner.lock().unwrap();
    assert_eq!(inner.run_calls, 0);
    assert!(inner.deactivated.is_empty());
    assert!(inner.prepared.is_none());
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
async fn open_cancellation_invalidates_outstanding_authorization_before_reply() {
    let harness = setup().await;
    let connection = connection(&harness).await;
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    // Hold the broker's Open reply behind the file's bounded gate so the
    // secret authorization stays outstanding with no fd delivered.
    let (entered, resume) = gate(&harness.state.open_gate);

    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "open-cancel"))
        .await
        .unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;

    let client = harness.client.clone();
    let authorization = tokio::spawn(async move {
        let secret = Proxy::new(&client, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Secret")
            .await
            .unwrap();
        let authorized: Result<(zbus::OwnedFd, String, u64), zbus::Error> =
            secret.call("AuthorizeSecret", &("open-cancel", "wifi_psk")).await;
        authorized
    });
    wait(entered).await.unwrap();

    // Cancel accepted while the authorization is still pending: the
    // outstanding authorization is invalidated before the cancel reply.
    assert!(
        cancel(&connection, "open-cancel").await,
        "cancel must be accepted while the secret authorization is pending"
    );

    // Immediate, synchronous evidence that the revoke ran to completion
    // before the cancel reply: the mock recorded the exact (slot, id) ack
    // before returning. No await may occur between the accepted reply and
    // this observation, so a late revoke cannot hide behind the later waits.
    let revoked_records = harness.state.revoked_input_records();
    assert_eq!(
        revoked_records.len(),
        1,
        "exactly one RevokeInput ack must be recorded before any further await"
    );
    assert_eq!(
        revoked_records[0].1, "open-cancel",
        "the recorded RevokeInput ack must name the exact slot and operation"
    );

    // While the broker Open reply is still held, the public authorization
    // must resolve with the exact InvalidArg verdict (invalidation visible
    // before any fd or broker reply, no quiet-timeout guesswork). The
    // assertion only records the verdict classification, never the value.
    let public_result = wait(authorization).await.unwrap();
    let public_denied_with_exact_invalid_arg = matches!(
        public_result,
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.niti.error.InvalidArg"
    );
    assert!(
        public_denied_with_exact_invalid_arg,
        "the public authorization must be denied with exact InvalidArg while the broker Open is held"
    );

    // Release the held open after the verdict. No fd may escape: the mock
    // creates no channel pair on the invalidated path.
    resume.send(()).unwrap();

    // A duplicate cancel after the accepted one must report not accepted.
    assert!(
        !cancel(&connection, "open-cancel").await,
        "a duplicate cancel must report not accepted"
    );

    // Wait for the explicit terminal via next_state, then check duplicates
    // instead of relying on the short quiet timeout for the first terminal.
    let mut connected_seen = false;
    let terminal = loop {
        let event = next_state(&mut events).await;
        if event["state"].downcast_ref::<&str>().ok() == Some("Connected") {
            connected_seen = true;
        }
        if event["state"].downcast_ref::<&str>().ok() == Some("Disconnected")
            && event["operation_id"].downcast_ref::<&str>().ok() == Some("open-cancel")
            && event["reason"].downcast_ref::<&str>().ok() == Some("cancelled")
        {
            break event;
        }
    };
    assert_eq!(terminal["operation_id"].downcast_ref::<&str>().unwrap(), "open-cancel");
    assert_eq!(terminal["reason"].downcast_ref::<&str>().unwrap(), "cancelled");
    assert!(!connected_seen, "no activation may complete after the open cancellation");
    assert!(
        next_state_or_none(&mut events).await.is_none(),
        "the terminal cancelled event must arrive exactly once"
    );
    assert!(
        harness.provider.confirmed.lock().unwrap().is_empty(),
        "the provider must not confirm any activation"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );

    // Reauthorization is denied with the exact same verdict.
    let secret = Proxy::new(
        &harness.client,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Secret",
    )
    .await
    .unwrap();
    let reauthorized: Result<(zbus::OwnedFd, String, u64), zbus::Error> =
        secret.call("AuthorizeSecret", &("open-cancel", "wifi_psk")).await;
    let reauth_denied_with_exact_invalid_arg = matches!(
        reauthorized,
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.niti.error.InvalidArg"
    );
    assert!(
        reauth_denied_with_exact_invalid_arg,
        "reauthorization after the open cancellation must be denied with exact InvalidArg"
    );
}

#[tokio::test]
async fn broker_name_loss_while_revoke_is_gated_fails_closed_without_accepted_cleanup() {
    let harness = setup().await;
    let connection = connection(&harness).await;
    let mut events = Box::pin(
        connection
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    // Hold the broker's Open reply behind the file's bounded gate so the
    // secret authorization stays outstanding with no fd delivered and the
    // admitted operation stays live on the broker's unique connection.
    let (open_entered, open_resume) = gate(&harness.state.open_gate);

    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "gated-revoke"))
        .await
        .unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;

    let client = harness.client.clone();
    let authorization = tokio::spawn(async move {
        let secret = Proxy::new(&client, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Secret")
            .await
            .unwrap();
        let authorized: Result<(zbus::OwnedFd, String, u64), zbus::Error> =
            secret.call("AuthorizeSecret", &("gated-revoke", "wifi_psk")).await;
        authorized
    });
    wait(open_entered).await.unwrap();

    // Gate the broker's RevokeInput while the broker's unique connection and
    // session are still live: the daemon's Cancel is parked at the revoke's
    // reply gate. Delivery of the call already ran the whole revoke to
    // completion on the live unique connection — a matching prepared slot
    // removed any still-registered opener and recorded the ack under one
    // lock scope at delivery (no claim about an fd already handed off at
    // Open), so only the reply itself waits on the gate.
    let (revoke_entered, revoke_resume) = gate(&harness.state.revoke_gate);

    let client_for_cancel = harness.client.clone();
    let cancel_outcome = tokio::spawn(async move {
        let proxy = Proxy::new(&client_for_cancel, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Connection")
            .await
            .unwrap();
        let outcome: Result<HashMap<String, zbus::OwnedVariant>, zbus::Error> =
            proxy.call("CancelOperation", &("gated-revoke",)).await;
        outcome
    });
    wait(revoke_entered).await.unwrap();

    // Lose the well-known broker name while the revoke reply is still gated on
    // the still-live unique connection: the binding is invalidated, not the
    // link. The opener close and its recorded ack are already durable, so
    // the name loss can only affect the reply and the daemon's owner check.
    harness.release_broker_name().await;

    // Release the gated revoke reply. The completed-close ack was already
    // recorded synchronously on the live unique connection at delivery; the
    // daemon's owner check then fails closed.
    revoke_resume.send(()).unwrap();

    // The cancel reply must never report accepted=true. The binding is lost
    // while the revoke is gated, so once the revoke ack lands the daemon's
    // `check_owner` observes the absent well-known name (`get_name_owner`
    // resolves NameHasNoOwner to AuthRequired through the same `fdo_failure`
    // map `check_owner` falls back to) and `cancel_operation_inner` returns
    // the error verdict before the unconditional `cancel.send(())` cleanup —
    // the reply is an error, never an acceptance.
    let cancel_reply = wait(cancel_outcome).await.unwrap();
    let denied_with_exact_auth_required = matches!(cancel_reply, Err(zbus::Error::MethodError(name, _, _))
        if name.as_str() == "org.niti.error.AuthRequired");
    assert!(
        denied_with_exact_auth_required,
        "the gated revoke must fail closed with exact AuthRequired once the well-known name is lost"
    );

    // The revoke ack was recorded exactly once at delivery — after the opener
    // removal, with no await between the cancel reply and the observation —
    // so a late revoke cannot hide behind the later waits: the revoke
    // removed the pending opener and recorded the ack on the still-live
    // unique connection, independently of the failed owner check and the
    // rejected cancel reply.
    let revoked_records = harness.state.revoked_input_records();
    assert_eq!(
        revoked_records.len(),
        1,
        "exactly one RevokeInput ack must be recorded before any further await"
    );
    assert_eq!(
        revoked_records[0].1, "gated-revoke",
        "the recorded RevokeInput ack must name the exact slot and operation"
    );

    // Release the held open: no fd may escape — after the revoke removed any
    // still-registered opener the broker's Open finds none for this slot and
    // denies (an opener already handed off at Open was never reusable); the
    // public authorization is denied with the exact InvalidArg verdict.
    open_resume.send(()).unwrap();
    let public_result = wait(authorization).await.unwrap();
    let public_denied_with_exact_invalid_arg = matches!(public_result, Err(zbus::Error::MethodError(name, _, _))
        if name.as_str() == "org.niti.error.InvalidArg");
    assert!(
        public_denied_with_exact_invalid_arg,
        "the public authorization must be denied with exact InvalidArg once the revoke has completed"
    );

    // The cleanup ran independently of the rejected cancel reply: the
    // terminal cancelled event arrives exactly once, no Connected is
    // published, no save is persisted, the provider cleanup runs exactly
    // once, the provider is never asked to disconnect, and the link is
    // Disconnected.
    let mut connected_seen = false;
    let terminal = loop {
        let event = next_state(&mut events).await;
        if event["state"].downcast_ref::<&str>().ok() == Some("Connected") {
            connected_seen = true;
        }
        if event["state"].downcast_ref::<&str>().ok() == Some("Disconnected")
            && event["operation_id"].downcast_ref::<&str>().ok() == Some("gated-revoke")
            && matches!(
                event["reason"].downcast_ref::<&str>().ok(),
                Some("cancelled") | Some("failed")
            )
        {
            break event;
        }
    };
    assert_eq!(terminal["operation_id"].downcast_ref::<&str>().unwrap(), "gated-revoke");
    let terminal_reason = terminal["reason"].downcast_ref::<&str>().unwrap();
    assert!(
        matches!(terminal_reason, "cancelled" | "failed"),
        "the terminal event must report the cancelled or failed reason observed at cleanup"
    );
    assert!(!connected_seen, "no activation may complete after the gated revoke is cancelled");
    assert!(
        next_state_or_none(&mut events).await.is_none(),
        "the terminal cancelled event must arrive exactly once"
    );
    assert!(
        harness.state.inner.lock().unwrap().saves.is_empty(),
        "no activation may be persisted after the rejected cancel"
    );
    assert_eq!(
        harness.provider.cleanup_receipts.lock().unwrap().as_slice(),
        &[None],
        "the provider cleanup must run exactly once, independently of the rejected cancel reply"
    );
    assert!(
        harness.provider.disconnected.lock().unwrap().is_empty(),
        "the provider must not disconnect the link for the rejected cancel"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        niti_core::ConnectionState::Disconnected
    );

    // A later cancel on the settled operation must report not accepted: the
    // rejected gated revoke still left the link exactly cleaned up.
    let later: HashMap<String, zbus::OwnedVariant> = connection
        .call("CancelOperation", &("gated-revoke",))
        .await
        .unwrap();
    assert!(
        !later["accepted"].downcast_ref::<bool>().unwrap(),
        "a later cancel after the gated revoke must report not accepted"
    );
    call_dict(&harness.client, "DisconnectWifi", &("wlan0", "new")).await.unwrap();
    assert!(harness.provider.disconnected.lock().unwrap().is_empty());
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
    let db = rusqlite::Connection::open(harness.bus.dir().path().join("state.sqlite3")).unwrap();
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
async fn final_loss_notification_retries_a_failed_link_read_without_another_signal() {
    let h = setup().await;
    *h.provider.recovery.lock().unwrap() = Ok(LinkState::Connected);
    connect_with_channel(&h, "before-loss").await;
    wait(h.state.saved.notified()).await;
    wait(h.provider.observed.notified()).await;
    let connection = connection(&h).await;
    let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
    *h.provider.recovery.lock().unwrap() = Err(ApiError::ServiceUnavailable);
    h.provider.changed.notify_one();
    wait(h.provider.observed.notified()).await;
    *h.provider.terminal_receipt.lock().unwrap() = Some(ACTIVE.to_owned());
    *h.provider.recovery.lock().unwrap() = Ok(LinkState::Disconnected);
    let lost = next_state(&mut events).await;
    assert_eq!(lost["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(lost["reason"].downcast_ref::<&str>().unwrap(), "lost");
    assert!(!lost.contains_key("operation_id"));
    assert!(h.provider.disconnected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn disconnect_replay_after_reconnect_keeps_the_new_connection() {
    let harness = setup().await;
    // The first connection is a real successful activation so its exact
    // persisted target/receipt backs the disconnect evidence.
    connect_with_channel(&harness, "first").await;
    wait(harness.state.saved.notified()).await;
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
        &std::fs::read(harness.bus.dir().path().join("state.sqlite3")).unwrap(),
    );
    marker.process();
    marker.tree(harness.bus.dir().path());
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

    const DEVICE_DISCONNECTED: u32 = 30;
    const ACTIVE_DEACTIVATED: u32 = 4;

    struct Manager {
        device_state: Arc<AtomicU32>,
        active: Arc<Mutex<OwnedObjectPath>>,
        active_state: Arc<AtomicU32>,
        disconnect_mode: Arc<AtomicU32>,
        deactivated: Arc<Mutex<Vec<OwnedObjectPath>>>,
    }

    #[interface(name = "org.freedesktop.NetworkManager")]
    impl Manager {
        fn get_devices(&self) -> Vec<OwnedObjectPath> {
            vec![DEVICE_PATH.try_into().unwrap()]
        }

        async fn deactivate_connection(&self, active: OwnedObjectPath) -> Result<(), DeviceError> {
            // Record every dispatch attempt exactly once, before any guard,
            // so erroneous dispatches rejected by NM stay visible.
            self.deactivated.lock().unwrap().push(active.clone());
            if *self.active.lock().unwrap() != active {
                return Err(DeviceError::NotActive("fixture refusal".into()));
            }
            match self.disconnect_mode.load(Ordering::SeqCst) {
                // Acknowledged dispatch that leaves the activation live is not
                // evidence: the provider's settled_cleanup must still fail.
                4 => Ok(()),
                0 => {
                    // Exact terminal and device-down evidence for success.
                    self.device_state.store(DEVICE_DISCONNECTED, Ordering::SeqCst);
                    *self.active.lock().unwrap() = "/".try_into().unwrap();
                    self.active_state.store(ACTIVE_DEACTIVATED, Ordering::SeqCst);
                    Ok(())
                }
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
        disconnect_calls: Arc<AtomicU32>,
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
            self.disconnect_calls.fetch_add(1, Ordering::SeqCst);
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
        _bus: PrivateBus,
        _server: Connection,
        client: Connection,
        owner: OwnedUniqueName,
        device_state: Arc<AtomicU32>,
        device_active: Arc<Mutex<OwnedObjectPath>>,
        active_state: Arc<AtomicU32>,
        replacement_active_state: Arc<AtomicU32>,
        disconnect_mode: Arc<AtomicU32>,
        deactivated: Arc<Mutex<Vec<OwnedObjectPath>>>,
        device_disconnect_calls: Arc<AtomicU32>,
    }

    impl Fixture {
        async fn start() -> Self {
            let bus = PrivateBus::start();
            let server = connect(&bus.address()).await;
            let client = connect(&bus.address()).await;
            let device_state = Arc::new(AtomicU32::new(30));
            let device_active: Arc<Mutex<OwnedObjectPath>> =
                Arc::new(Mutex::new("/".try_into().unwrap()));
            let active_state = Arc::new(AtomicU32::new(1));
            let replacement_active_state = Arc::new(AtomicU32::new(1));
            let disconnect_mode = Arc::new(AtomicU32::new(0));
            let deactivated: Arc<Mutex<Vec<OwnedObjectPath>>> = Arc::new(Mutex::new(Vec::new()));
            let device_disconnect_calls = Arc::new(AtomicU32::new(0));
            server
                .object_server()
                .at(
                    NM_ROOT,
                    Manager {
                        device_state: device_state.clone(),
                        active: device_active.clone(),
                        active_state: active_state.clone(),
                        disconnect_mode: disconnect_mode.clone(),
                        deactivated: deactivated.clone(),
                    },
                )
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
                .at(DEVICE_PATH, Device { state: device_state.clone(), active: device_active.clone(), disconnect_mode: disconnect_mode.clone(), disconnect_calls: device_disconnect_calls.clone() })
                .await
                .unwrap();
            server
                .object_server()
                .at(ACTIVE_PATH, Active { state: active_state.clone() })
                .await
                .unwrap();
            server
                .object_server()
                .at(REPLACEMENT_PATH, Active { state: replacement_active_state.clone() })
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
                replacement_active_state,
                disconnect_mode,
                deactivated,
                device_disconnect_calls,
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

        fn set_replacement_active_state(&self, state: u32) {
            self.replacement_active_state.store(state, Ordering::SeqCst);
        }

        fn set_disconnect_mode(&self, mode: u32) {
            self.disconnect_mode.store(mode, Ordering::SeqCst);
        }

        fn deactivated(&self) -> Vec<String> {
            self.deactivated
                .lock()
                .unwrap()
                .iter()
                .map(|path| path.to_string())
                .collect()
        }

        fn device_disconnect_calls(&self) -> u32 {
            self.device_disconnect_calls.load(Ordering::SeqCst)
        }

        /// Transfer NM_NAME to another live server serving the same paths with
        /// the same shared counters, without touching the original target.
        async fn mirror_nm_owner(&self) -> Connection {
            let mirror = connect(&self._bus.address()).await;
            mirror
                .object_server()
                .at(
                    NM_ROOT,
                    Manager {
                        device_state: self.device_state.clone(),
                        active: self.device_active.clone(),
                        active_state: self.active_state.clone(),
                        disconnect_mode: self.disconnect_mode.clone(),
                        deactivated: self.deactivated.clone(),
                    },
                )
                .await
                .unwrap();
            mirror
                .object_server()
                .at(SETTINGS_PATH, Settings)
                .await
                .unwrap();
            mirror
                .object_server()
                .at(PROFILE_PATH, Profile)
                .await
                .unwrap();
            mirror
                .object_server()
                .at(DEVICE_PATH, Device { state: self.device_state.clone(), active: self.device_active.clone(), disconnect_mode: self.disconnect_mode.clone(), disconnect_calls: self.device_disconnect_calls.clone() })
                .await
                .unwrap();
            mirror
                .object_server()
                .at(ACTIVE_PATH, Active { state: self.active_state.clone() })
                .await
                .unwrap();
            mirror
                .object_server()
                .at(REPLACEMENT_PATH, Active { state: self.replacement_active_state.clone() })
                .await
                .unwrap();
            // Transfer NM_NAME to the mirror while keeping both connections live.
            self._server.release_name(NM_NAME).await.unwrap();
            mirror.request_name(NM_NAME).await.unwrap();
            // Verify the bus owner now matches the mirror's unique name before
            // any refusal is exercised against the stale original owner.
            let owner = zbus::fdo::DBusProxy::new(&self.client)
                .await
                .unwrap()
                .get_name_owner(NM_NAME.try_into().unwrap())
                .await
                .unwrap();
            assert_eq!(
                owner.as_str(),
                mirror.unique_name().unwrap().as_str(),
                "NM_NAME must be owned by the mirror before exercising the refusal"
            );
            mirror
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
                    provider.confirm_cleanup(&target, &active).await,
                    Err(ApiError::ServiceUnavailable)
                ),
                "active state {state} must retain cleanup-pending"
            );
        }

        fixture.set_active_state(4);
        assert!(provider.confirm_cleanup(&target, &active).await.is_err());
        fixture.set_device(30, "/");
        assert!(provider.confirm_cleanup(&target, &active).await.is_ok());

        let gone: OwnedObjectPath = "/org/freedesktop/NetworkManager/ActiveConnection/404"
            .try_into()
            .unwrap();
        assert!(provider.confirm_cleanup(&target, &gone).await.is_ok());

        fixture.set_device(100, REPLACEMENT_PATH);
        fixture.set_active_state(4);
        assert!(provider.confirm_cleanup(&target, &active).await.is_ok());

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
    async fn nm_disconnect_pins_the_original_receipt_and_never_disconnects_the_device() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt = receipt();

        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(2);
        assert!(provider.disconnect(&target, &receipt).await.is_ok());
        assert_eq!(
            fixture.deactivated(),
            vec![ACTIVE.to_owned()],
            "DeactivateConnection must carry the exact original activation receipt"
        );
        assert!(
            !fixture.deactivated().iter().any(|path| path.as_str() == REPLACEMENT_PATH),
            "a replacement activation must never be deactivated"
        );
        assert_eq!(
            fixture.device_disconnect_calls(),
            0,
            "the device Disconnect call must never be dispatched"
        );
    }

    #[tokio::test]
    async fn nm_disconnect_rejects_a_replacement_without_deactivating_it_or_touching_the_device() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt = receipt();
        let replacement: OwnedObjectPath = REPLACEMENT_PATH.try_into().unwrap();

        fixture.set_device(100, REPLACEMENT_PATH);
        fixture.set_active_state(2);
        fixture.set_replacement_active_state(2);
        assert!(
            provider.confirm_active(&target, &replacement).await.unwrap(),
            "the replacement activation must be live before the refused disconnect"
        );
        let result = provider.disconnect(&target, &receipt).await;
        assert!(
            matches!(result, Err(DisconnectFailure::Refused(_))),
            "a disconnect whose receipt is not the live activation must be definitively refused"
        );
        assert!(
            fixture.deactivated().is_empty(),
            "rejection on a replacement must dispatch no DeactivateConnection attempt at all"
        );
        assert!(
            !fixture.deactivated().iter().any(|path| path.as_str() == REPLACEMENT_PATH),
            "the replacement activation must never be deactivated"
        );
        assert_eq!(
            fixture.device_disconnect_calls(),
            0,
            "rejection must not fall back to the device Disconnect"
        );
        assert!(
            provider.confirm_active(&target, &replacement).await.unwrap(),
            "the replacement activation must remain live after the refused disconnect"
        );
    }

    #[tokio::test]
    async fn nm_disconnect_rejects_an_invalidated_retained_ownership_without_dispatching() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt = receipt();

        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(2);

        // The retained observation is invalidated through its public watch with
        // a controlled ready stream appended to the original psk_profile
        // ownership (its live snapshot stays intact): the gate fires before
        // any disconnect call.
        let (fire, ready) = tokio::sync::oneshot::channel::<()>();
        target.ownership.watch(
            futures::stream::once(async move {
                let _ = ready.await;
            })
            .boxed(),
        );
        fire.send(()).unwrap();

        // The provider instance itself is unchanged; only the retained
        // ownership evidence went stale, so the refusal must preempt dispatch.
        let result = provider.disconnect(&target, &receipt).await;
        assert!(
            matches!(result, Err(DisconnectFailure::Refused(_))),
            "a disconnect with invalidated retained ownership must be refused before dispatch"
        );
        assert!(
            fixture.deactivated().is_empty(),
            "no DeactivateConnection attempt may be dispatched on invalidated ownership"
        );
        assert_eq!(
            fixture.device_disconnect_calls(),
            0,
            "invalidated ownership must not fall back to the device Disconnect"
        );
    }

    #[tokio::test]
    async fn nm_disconnect_retained_ownership_observes_live_device_activation_changes() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        use std::collections::HashMap;
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());

        // First the successful disconnect on a valid target: the existing
        // success path must remain intact before the replacement evidence.
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt = receipt();
        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(2);
        fixture.set_disconnect_mode(0);
        assert!(
            provider.disconnect(&target, &receipt).await.is_ok(),
            "the original success target must be valid before any replacement"
        );
        assert_eq!(fixture.deactivated(), vec![ACTIVE.to_owned()]);
        // The retained observation from psk_profile stays healthy afterward.
        assert!(
            target.ownership.check().is_ok(),
            "the retained ownership must still check out after the successful disconnect"
        );

        // Swap in the replacement device ActiveConnection through the fixture
        // server (its own state slot, not the original activation's) and prove
        // the retained observation — the production target's own subscription,
        // no test-installed watcher, task or oneshot here — catches the new
        // live device state from a real private-bus PropertiesChanged emission
        // that names the ActiveConnection key in the invalidated keys.
        fixture.set_device(100, REPLACEMENT_PATH);
        fixture.set_replacement_active_state(2);
        fixture
            ._server
            .emit_signal(
                None::<&str>,
                DEVICE_PATH,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &(
                    "org.freedesktop.NetworkManager.Device",
                    HashMap::<String, zbus::OwnedVariant>::new(),
                    vec!["ActiveConnection".to_owned()],
                ),
            )
            .await
            .unwrap();
        wait(target.ownership.invalidated()).await;
    }

    #[tokio::test]
    async fn nm_disconnect_acknowledged_but_live_state_stays_indeterminate() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt = receipt();

        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(2);
        fixture.set_disconnect_mode(4);
        let result = provider.disconnect(&target, &receipt).await;
        assert!(
            matches!(result, Err(DisconnectFailure::Indeterminate)),
            "an acknowledged dispatch without terminal and device-down evidence must stay indeterminate"
        );
        assert_eq!(
            fixture.deactivated(),
            vec![ACTIVE.to_owned()],
            "the dispatch must still carry the exact original receipt"
        );
        assert_eq!(
            fixture.device_disconnect_calls(),
            0,
            "the acknowledged-but-live case must not fall back to the device Disconnect"
        );
        assert_eq!(
            fixture.device_state.load(Ordering::SeqCst),
            100,
            "the live device state must survive an acknowledged dispatch"
        );
        assert_eq!(
            fixture.active_state.load(Ordering::SeqCst),
            2,
            "the live activation state must survive an acknowledged dispatch"
        );
    }

    #[tokio::test]
    async fn recovery_watches_late_and_restarted_nm_owners() {
        use niti_daemon::wifi::nm::NetworkManager;
        let bus = PrivateBus::start();
        let provider = NetworkManager::new(connect(&bus.address()).await);
        let mut changes = provider.recovery_changes().await.unwrap();
        for _ in 0..2 {
            let server = connect(&bus.address()).await;
            server.request_name(NM_NAME).await.unwrap();
            wait(changes.next()).await.unwrap();
            server.emit_signal(
                None::<&str>, ACTIVE_PATH, "org.freedesktop.NetworkManager.Connection.Active",
                "StateChanged", &(ACTIVE_DEACTIVATED, 0u32),
            ).await.unwrap();
            wait(changes.next()).await.unwrap();
            server.release_name(NM_NAME).await.unwrap();
            wait(changes.next()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn nm_disconnect_rejects_an_owner_change_without_dispatching() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        // The exact target stays bound to the original server's live owner.
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt = receipt();

        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(2);
        // NM_NAME moves to a second live server serving the same paths with
        // the same shared counters; the target still names the first owner.
        let _mirror = fixture.mirror_nm_owner().await;
        let result = provider.disconnect(&target, &receipt).await;
        assert!(result.is_err(), "an owner change must reject the provider dispatch");
        assert!(fixture.deactivated().is_empty(), "no DeactivateConnection may be dispatched after an owner change");
        assert_eq!(
            fixture.device_disconnect_calls(),
            0,
            "an owner change must not fall back to the device Disconnect"
        );
    }

    #[tokio::test]
    async fn nm_disconnect_classifies_only_definitive_nm_verdicts_as_refused() {
        use niti_daemon::wifi::{nm::NetworkManager, provider::NetworkProvider};
        let fixture = Fixture::start().await;
        let provider = NetworkManager::new(fixture.client.clone());
        let target = provider.psk_profile("wlan0", "Lab").await.unwrap();
        let receipt = receipt();

        fixture.set_device(100, ACTIVE_PATH);
        fixture.set_active_state(2);
        fixture.set_disconnect_mode(1);
        let attempts_before = fixture.deactivated().len();
        assert!(matches!(
            provider.disconnect(&target, &receipt).await,
            Err(DisconnectFailure::Refused(ApiError::ServiceUnavailable))
        ));
        assert_eq!(
            fixture.deactivated(),
            vec![ACTIVE.to_owned()],
            "one exact DeactivateConnection attempt per invocation, including refusals"
        );
        assert_eq!(fixture.deactivated().len(), attempts_before + 1, "mode 1 must add exactly one attempt");
        assert_eq!(fixture.device_disconnect_calls(), 0);

        for mode in [2u32, 3] {
            fixture.set_disconnect_mode(mode);
            let attempts_before = fixture.deactivated().len();
            assert!(
                matches!(
                    provider.disconnect(&target, &receipt).await,
                    Err(DisconnectFailure::Indeterminate)
                ),
                "mode {mode} must stay indeterminate"
            );
            assert_eq!(
                fixture.deactivated().len(),
                attempts_before + 1,
                "mode {mode} must record exactly one DeactivateConnection attempt"
            );
            assert_eq!(fixture.device_disconnect_calls(), 0);
        }

        fixture.set_disconnect_mode(0);
        let attempts_before = fixture.deactivated().len();
        assert!(provider.disconnect(&target, &receipt).await.is_ok());
        assert_eq!(fixture.deactivated().len(), attempts_before + 1, "mode 0 must add exactly one attempt");
        assert_eq!(fixture.device_disconnect_calls(), 0);
        assert_eq!(
            fixture.deactivated(),
            vec![ACTIVE.to_owned(); 4],
            "every invocation, refusal or success, must dispatch exactly one DeactivateConnection attempt carrying the original receipt"
        );
    }
}
