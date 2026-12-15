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
}

impl Provider {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ssid: Mutex::new(None),
            disconnected: Mutex::new(Vec::new()),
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

    async fn disconnect(&self, link: &str) -> Result<(), ApiError> {
        self.disconnected.lock().unwrap().push(link.to_owned());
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
        tokio::task::spawn_blocking(move || tokserver(reader))
            .await
            .map_err(|_| WifiError::Unavailable(String::new()))?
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

fn tokserver(mut reader: std::os::unix::net::UnixStream) -> Result<(), WifiError> {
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
    SESSION_SECRET.lock().unwrap().replace(buf);
    Ok(())
}

static SESSION_SECRET: Mutex<Option<Vec<u8>>> = Mutex::new(None);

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
    #[allow(dead_code)]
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
        *SESSION_SECRET.lock().unwrap(),
        Some(b"synthetic-psk".to_vec())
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
    // interface conflicts.
    let _ = call_dict(&harness.client, "ConnectWifi", &("Lab", "wlan0", "first"))
        .await
        .unwrap();
    let err = call_dict(&harness.client, "ConnectWifi", &("Home", "wlan0", "second"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.Conflict")
    );
    // Same token with a different request conflicts as well.
    let err = call_dict(&harness.client, "ConnectWifi", &("Home", "wlan0", "first"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.Conflict")
    );

    // Disconnect while the connect is still in transition conflicts.
    let err = call_dict(&harness.client, "DisconnectWifi", &("wlan0", "disc-early"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.Conflict")
    );
}
