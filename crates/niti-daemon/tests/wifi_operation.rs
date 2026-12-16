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
        provider::{NetworkProvider, WifiTarget},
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
    ssid: Mutex<Option<String>>,
    disconnected: Mutex<Vec<String>>,
    active: Mutex<bool>,
    confirm_error: Mutex<Option<ApiError>>,
    confirmed: Mutex<Vec<String>>,
    confirm_gate: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    disconnect_signal: tokio::sync::Notify,
}

impl Provider {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ssid: Mutex::new(None),
            disconnected: Mutex::new(Vec::new()),
            active: Mutex::new(true),
            confirm_error: Mutex::new(None),
            confirmed: Mutex::new(Vec::new()),
            confirm_gate: Mutex::new(None),
            disconnect_signal: tokio::sync::Notify::new(),
        })
    }
}

#[async_trait]
impl NetworkProvider for Provider {
    async fn psk_profile(&self, _link: &str, ssid: &str) -> Result<WifiTarget, ApiError> {
        *self.ssid.lock().unwrap() = Some(ssid.to_owned());
        Ok(WifiTarget {
            uuid: UUID.to_owned(),
            profile: PATH_PROFILE.try_into().unwrap(),
            device: DEVICE.try_into().unwrap(),
        })
    }

    async fn confirm_active(&self, link: &str, _target: &WifiTarget) -> Result<bool, ApiError> {
        self.confirmed.lock().unwrap().push(link.to_owned());
        let gate = self.confirm_gate.lock().unwrap().take();
        if let Some((entered, resume)) = gate {
            let _ = entered.send(());
            let _ = resume.await;
        }
        if let Some(error) = *self.confirm_error.lock().unwrap() {
            return Err(error);
        }
        Ok(*self.active.lock().unwrap())
    }

    async fn disconnect(&self, link: &str) -> Result<(), ApiError> {
        self.disconnected.lock().unwrap().push(link.to_owned());
        *self.active.lock().unwrap() = false;
        self.disconnect_signal.notify_one();
        Ok(())
    }
}

#[derive(Default)]
struct SessionState {
    inner: Mutex<SessionInner>,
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
    secret: Option<Vec<u8>>,
    cancelled: bool,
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
        ttl_ms: u64,
    ) -> Result<u64, WifiError> {
        if uuid != UUID
            || ssid.is_empty()
            || device.as_str() != DEVICE
            || ttl_ms == 0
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

    async fn run(&self, slot: u64, operation_id: &str) -> Result<(), WifiError> {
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
        let bytes = tokio::task::spawn_blocking(move || tokserver(reader))
            .await
            .map_err(|_| WifiError::Unavailable(String::new()))??;
        let mut inner = self.state.inner.lock().unwrap();
        if inner.prepared.as_ref() == Some(&(slot, operation_id.to_owned())) {
            inner.prepared = None;
        }
        inner.secret = Some(bytes);
        Ok(())
    }

    fn cancel(&self, slot: u64, operation_id: &str) -> Result<(), WifiError> {
        let mut inner = self.state.inner.lock().unwrap();
        if inner.prepared.as_ref() == Some(&(slot, operation_id.to_owned())) {
            inner.prepared = None;
            inner.cancelled = true;
            return Ok(());
        }
        if inner.cancelled {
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
    let daemon = connect(&address).await;
    daemon.request_name("org.niti.v1").await.unwrap();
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
    let provider = Provider::new();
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
            daemon_uid: uid,
            provider: provider.clone(),
        }),
    )
    .await
    .unwrap();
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
    assert_eq!(
        harness.state.inner.lock().unwrap().secret.as_deref(),
        Some(b"synthetic-psk".as_slice())
    );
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
        matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.Conflict")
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
    assert!(
        harness.provider.confirmed.lock().unwrap().is_empty()
            || harness.provider.disconnected.lock().unwrap().is_empty(),
        "cancelled unactivated operation must not disconnect the provider"
    );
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
    resume.send(()).unwrap();

    let event = next_state(&mut events).await;
    assert_eq!(event["state"].downcast_ref::<&str>().unwrap(), "Disconnected");
    assert_eq!(event["reason"].downcast_ref::<&str>().unwrap(), "cancelled");
    tokio::time::timeout(Duration::from_secs(5), harness.provider.disconnect_signal.notified())
        .await
        .expect("cancellation after activation must roll back the provider");
    assert!(
        harness
            .provider
            .disconnected
            .lock()
            .unwrap()
            .contains(&"wlan0".to_owned()),
        "cancellation after activation must roll back the provider"
    );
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
    assert_eq!(
        harness.provider.disconnected.lock().unwrap().as_slice(),
        &["wlan0".to_owned()],
        "storage failure after activation must disconnect the provider"
    );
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

    let _ = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc"))
        .await
        .unwrap();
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

    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "leak-op"))
        .await
        .unwrap();
    next_state(&mut events).await;
    next_state(&mut events).await;
    let (fd, _token, _expires): (zbus::OwnedFd, String, u64) = secret
        .call("AuthorizeSecret", &("leak-op", "wifi_psk"))
        .await
        .unwrap();
    use std::io::Write;
    let mut writer = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    writer.write_all(marker.bytes()).unwrap();
    drop(writer);

    let mut seen = Vec::new();
    while let Some(event) = next_state_or_none(&mut events).await {
        seen.push(event);
        if seen.last().unwrap()["state"].downcast_ref::<&str>().ok() == Some("Connected") {
            break;
        }
    }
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
