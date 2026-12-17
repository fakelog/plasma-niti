//! Daemon-side session broker client (MED-127/130) exercised on a private bus.
//!
//! The fake `org.freedesktop.login1` broker is reused from the daemon tests via
//! a path include, and the per-user `org.niti.UserWifi1`/`org.niti.UserSecret1`
//! server is the crate's own `wifi_session::register`. The daemon connection
//! owns `org.niti.v1`; the session process connection owns
//! `org.niti.UserSecret1.u<uid>`.

use futures::stream::{FuturesUnordered, StreamExt};
use niti_secrets::user::{client, wifi_session};
use niti_secrets::Failure;
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use tokio::sync::mpsc;
use zbus::connection::Builder;

#[path = "../../niti-daemon/tests/common/login_fixture.rs"]
mod login_fixture;
#[path = "common/network_manager.rs"]
mod network_manager;
#[path = "common/startup.rs"]
mod startup;

use network_manager::{DEVICE, NAME, PATH, SECURITY, UUID};

fn deadline_after(ms: u64) -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_millis(ms)
}

struct Bus {
    address: String,
    dir: std::path::PathBuf,
    _temp: Option<tempfile::TempDir>,
    child: Option<startup::ChildGuard>,
    service: Option<startup::ChildGuard>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

static ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const CHILD_STAGE: &str = "NITI_SESSION_CLIENT_CHILD";
const ISOLATED_CASE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

impl Bus {
    async fn start() -> Self {
        let guard = ENV.lock().await;
        if std::env::var_os(CHILD_STAGE).is_some() {
            let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .expect("isolated session-client bus address missing");
            let dir = std::path::PathBuf::from(
                std::env::var_os("TMPDIR").expect("isolated session-client directory missing"),
            );
            assert_eq!(address, format!("unix:path={}/bus", dir.display()));
            return Self {
                address,
                dir,
                _temp: None,
                child: None,
                service: None,
                _guard: guard,
            };
        }
        let temp = startup::isolated_tempdir().unwrap();
        let dir = temp.path().to_owned();
        let address = format!("unix:path={}/bus", dir.display());
        let double = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../sfera/tests/e2e/harness/secret_service_double.py"
        );
        let mut service_command = Command::new("python3");
        service_command
            .args(["-B", double])
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &dir)
            .env("TMPDIR", &dir)
            .env("DBUS_SESSION_BUS_ADDRESS", &address);
        let (child, child_stdout) = startup::spawn_private_bus(&dir, &address)
            .expect("private bus fixture failed to start");
        let line = startup::read_ready_line(child_stdout.unwrap(), startup::STARTUP_READY_DEADLINE)
            .expect("private bus fixture did not become ready");
        assert!(line.starts_with(&address), "fixture did not become ready");
        let (service, service_stdout) = startup::ChildGuard::spawn(&mut service_command)
            .expect("secret service fixture failed to start");
        let ready =
            startup::read_ready_line(service_stdout.unwrap(), startup::STARTUP_READY_DEADLINE)
                .expect("secret service fixture did not become ready");
        assert!(
            ready.starts_with("secret-service double owning org.freedesktop.secrets"),
            "secret service fixture did not become ready"
        );
        Self {
            address,
            dir,
            _temp: Some(temp),
            child: Some(child),
            service: Some(service),
            _guard: guard,
        }
    }

    fn address(&self) -> &str {
        &self.address
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        if let Some(service) = self.service.as_mut() {
            let _ = service.reap();
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.reap();
        }
    }
}

async fn connect(address: &str) -> zbus::Connection {
    Builder::address(address).build().await.unwrap()
}

/// libsecret opens the process-global GLib default session bus, so the Save
/// path cannot run in the shared multi-test runner: re-execute the exact test
/// in a private child whose cleared environment pins GLib to a private bus.
struct Isolated {
    child: startup::ChildGuard,
    _bus: startup::ChildGuard,
    _service: startup::ChildGuard,
}

fn isolate_command(dir: &std::path::Path, address: &str, name: &str) -> Isolated {
    let double = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../sfera/tests/e2e/harness/secret_service_double.py"
    );
    let mut service_command = Command::new("python3");
    service_command
        .args(["-B", double])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("DBUS_SESSION_BUS_ADDRESS", address);
    let (mut bus, bus_stdout) = startup::spawn_private_bus(dir, address)
        .expect("private bus fixture failed to start");
    let guard = |bus: &mut startup::ChildGuard, error: std::io::Error| -> ! {
        let _ = bus.reap();
        panic!("private bus fixture did not become ready: {error}")
    };
    let bus_line = match startup::read_ready_line(bus_stdout.unwrap(), startup::STARTUP_READY_DEADLINE) {
        Ok(line) => line,
        Err(error) => guard(&mut bus, error),
    };
    assert!(
        bus_line.starts_with(address),
        "private bus fixture did not become ready"
    );
    let (mut service, service_stdout) = startup::ChildGuard::spawn(&mut service_command)
        .expect("secret service fixture failed to start");
    let guard = |service: &mut startup::ChildGuard, bus: &mut startup::ChildGuard, error: std::io::Error| -> ! {
        let _ = service.reap();
        let _ = bus.reap();
        panic!("secret service fixture did not become ready: {error}")
    };
    let ready = match startup::read_ready_line(service_stdout.unwrap(), startup::STARTUP_READY_DEADLINE) {
        Ok(line) => line,
        Err(error) => guard(&mut service, &mut bus, error),
    };
    assert!(
        ready.starts_with("secret-service double owning org.freedesktop.secrets"),
        "secret service fixture did not become ready"
    );
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", name, "--nocapture"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env(CHILD_STAGE, "1")
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("XDG_CONFIG_HOME", dir)
        .env("XDG_CACHE_HOME", dir)
        .env("XDG_DATA_HOME", dir)
        .env("DBUS_SESSION_BUS_ADDRESS", address)
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            format!("unix:path={}/absent", dir.display()),
        );
    if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
        child.env("LD_LIBRARY_PATH", path);
    }
    let (child, _) = startup::ChildGuard::spawn(&mut child)
        .expect("isolated session-client case failed to spawn");
    Isolated { child, _bus: bus, _service: service }
}

async fn isolate(expect_persisted: bool) -> bool {
    if std::env::var_os(CHILD_STAGE).is_some() {
        return true;
    }
    let dir = startup::isolated_tempdir().unwrap();
    let address = format!("unix:path={}/bus", dir.path().display());
    let name = std::thread::current().name().unwrap().to_owned();
    let mut isolated = isolate_command(dir.path(), &address, &name);
    let status = isolated
        .child
        .wait_timeout(ISOLATED_CASE_DEADLINE)
        .expect("isolated session-client case failed to wait");
    assert!(status.success(), "isolated session-client case failed");
    let connection = connect(&address).await;
    let control = zbus::Proxy::new(
        &connection,
        "org.freedesktop.secrets",
        "/org/niti/sfera/test",
        "org.niti.sfera.test.Store",
    ).await.unwrap();
    let calls: String = control.call("Calls", &()).await.unwrap();
    assert_eq!(
        calls.contains("create_item"),
        expect_persisted,
        "isolated session-client persistence did not match the double: {calls}"
    );
    false
}

#[derive(Clone)]
struct Active {
    case: &'static str,
    state: std::sync::Arc<std::sync::atomic::AtomicU32>,
    observed: std::sync::Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
}

#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl Active {
    #[zbus(property)]
    fn state(&self) -> u32 {
        let state = self.state.load(std::sync::atomic::Ordering::SeqCst);
        if let Some(sender) = self.observed.lock().unwrap().take() {
            let _ = sender.send(());
        }
        state
    }
    #[zbus(property)]
    fn connection(&self) -> zbus::OwnedObjectPath {
        (if self.case == "profile" {
            "/other"
        } else {
            PATH
        })
        .try_into()
        .unwrap()
    }
    #[zbus(property)]
    fn uuid(&self) -> &str {
        if self.case == "uuid" {
            "other"
        } else {
            UUID
        }
    }
    #[zbus(property)]
    fn devices(&self) -> Vec<zbus::OwnedObjectPath> {
        vec![(if self.case == "device" {
            "/other"
        } else {
            DEVICE
        })
        .try_into()
        .unwrap()]
    }
}

#[derive(Clone)]
struct NetworkManager {
    calls: mpsc::UnboundedSender<(
        String,
        tokio::sync::oneshot::Sender<zbus::fdo::Result<zbus::OwnedObjectPath>>,
    )>,
    active: std::sync::Arc<std::sync::Mutex<Option<&'static str>>>,
    deactivations: mpsc::UnboundedSender<String>,
    refuse_deactivate: std::sync::Arc<std::sync::atomic::AtomicBool>,
    definitive_deactivate_error: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Real event gate: when armed, the first deactivate_connection call signals
    /// `gate_entered` and then blocks on `gate_proceed` so a test can hold the
    /// provider cleanup outstanding after it has demonstrably started.
    gate_entered: mpsc::UnboundedSender<()>,
    gate_proceed: std::sync::Arc<tokio::sync::Notify>,
    gate_armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    gate_used: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl NetworkManager {
    async fn activate_connection(
        &self,
        profile: zbus::OwnedObjectPath,
        device: zbus::OwnedObjectPath,
        specific: zbus::OwnedObjectPath,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] _bus: &zbus::Connection,
    ) -> zbus::fdo::Result<zbus::OwnedObjectPath> {
        assert_eq!(profile.as_str(), PATH);
        assert_eq!(device.as_str(), DEVICE);
        assert_eq!(specific.as_str(), "/");
        let (send, reply) = tokio::sync::oneshot::channel();
        self.calls
            .send((header.sender().unwrap().to_string(), send))
            .unwrap();
        reply
            .await
            .unwrap_or_else(|_| Err(zbus::fdo::Error::Failed(String::new())))
    }

    async fn deactivate_connection(
        &self,
        active: zbus::OwnedObjectPath,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] bus: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        assert_eq!(header.destination().unwrap().as_str(), bus.unique_name().unwrap().as_str());
        self.deactivations.send(active.to_string()).unwrap();
        if self.gate_armed.load(std::sync::atomic::Ordering::SeqCst)
            && !self.gate_used.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            // Signal that this cleanup has entered, then hold it outstanding.
            let _ = self.gate_entered.send(());
            self.gate_proceed.notified().await;
        }
        if self.refuse_deactivate.swap(false, std::sync::atomic::Ordering::SeqCst) {
            // A transient/permission verdict: the call may not have reached the
            // provider; leave the receipt live so the retry is allowed to act.
            return Err(zbus::fdo::Error::Failed(String::new()));
        }
        // Settle the receipt for the retry's observation even when the provider
        // answers with a definitive verdict about this exact receipt.
        if active.as_str() == "/a10" {
            {
                let mut current = self.active.lock().unwrap();
                if *current == Some("/replacement") {
                    // Deactivation accepted, but not yet reflected by the old
                    // receipt. Leave the replacement alone.
                    return Ok(());
                }
                *current = None;
            }
            let _ = bus.object_server().remove::<Active, _>("/a10").await;
        }
        if self.definitive_deactivate_error.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let name: zbus::names::OwnedErrorName =
                format!("{}.Device.NotActive", network_manager::NAME).try_into().unwrap();
            return Err(zbus::Error::MethodError(
                    name,
                    None,
                    zbus::message::Message::method_call("/", "ActivateConnection").build(&()).unwrap(),
                )
                .into());
        }
        Ok(())
    }
}

struct Provider {
    connection: zbus::Connection,
    device: network_manager::Device,
    activations: mpsc::UnboundedReceiver<(
        String,
        tokio::sync::oneshot::Sender<zbus::fdo::Result<zbus::OwnedObjectPath>>,
    )>,
    registrations: mpsc::UnboundedReceiver<String>,
    deactivations: mpsc::UnboundedReceiver<String>,
    refuse_deactivate: std::sync::Arc<std::sync::atomic::AtomicBool>,
    definitive_deactivate_error: std::sync::Arc<std::sync::atomic::AtomicBool>,
    gate_entered: mpsc::UnboundedReceiver<()>,
    gate_proceed: std::sync::Arc<tokio::sync::Notify>,
    gate_armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Provider {
    fn owner(&self) -> &str {
        self.connection.unique_name().unwrap().as_str()
    }

    async fn new(bus: &Bus) -> Self {
        let connection = connect(bus.address()).await;
        let device = network_manager::Device::default();
        let (calls, activations) = mpsc::unbounded_channel();
        let (registered, registrations) = mpsc::unbounded_channel();
        let (deactivated, deactivations) = mpsc::unbounded_channel();
        let refuse_deactivate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let definitive_deactivate_error = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (gate_entered_tx, gate_entered_rx) = mpsc::unbounded_channel();
        let gate_proceed = std::sync::Arc::new(tokio::sync::Notify::new());
        let gate_armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = connection.object_server();
        server
            .at(
                "/org/freedesktop/NetworkManager",
                NetworkManager {
                    calls,
                    active: device.active.clone(),
                    deactivations: deactivated,
                    refuse_deactivate: refuse_deactivate.clone(),
                    definitive_deactivate_error: definitive_deactivate_error.clone(),
                    gate_entered: gate_entered_tx,
                    gate_proceed: gate_proceed.clone(),
                    gate_armed: gate_armed.clone(),
                    gate_used: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                },
            ).await.unwrap();
        server
            .at(
                "/org/freedesktop/NetworkManager/AgentManager",
                network_manager::Registry(registered),
            ).await.unwrap();
        server
            .at(
                "/org/freedesktop/NetworkManager/Settings",
                network_manager::Manager,
            ).await.unwrap();
        server.at(PATH, network_manager::Saved).await.unwrap();
        server.at(DEVICE, device.clone()).await.unwrap();
        connection.request_name(NAME).await.unwrap();
        Self {
            connection,
            device,
            activations,
            registrations,
            deactivations,
            refuse_deactivate,
            definitive_deactivate_error,
            gate_entered: gate_entered_rx,
            gate_proceed,
            gate_armed,
        }
    }
}

fn assert_denied<T>(reply: zbus::Result<T>) {
    match reply {
        Ok(_) => panic!("expected the user broker to refuse the call"),
        Err(zbus::Error::MethodError(name, _, _)) => {
            assert_eq!(name.as_str(), "org.niti.UserWifi1.Error.Denied");
        }
        Err(other) => panic!("expected a typed Denied reply, got {other:?}"),
    }
}

async fn setup(
    uid: u32,
) -> (
    Bus,
    zbus::Connection,
    zbus::Connection,
    zbus::Connection,
    Provider,
) {
    let bus = Bus::start().await;
    let login = connect(bus.address()).await;
    let _session = login_fixture::serve(&login, uid).await;
    let broker = connect(bus.address()).await;
    let daemon = connect(bus.address()).await;
    daemon.request_name("org.niti.v1").await.unwrap();
    let provider = Provider::new(&bus).await;
    (bus, broker, daemon, login, provider)
}

async fn register_broker(broker: &zbus::Connection, uid: u32, address: String) {
    broker
        .request_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();
    wifi_session::register(broker, uid, uid, move || {
        let address = address.clone();
        async move { Ok(connect(&address).await) }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_resolves_unique_owner_and_rejects_wrong_daemon_identity() {
    let uid = rustix::process::getuid().as_raw();
    let bus = Bus::start().await;
    let broker_owner = connect(bus.address()).await;
    broker_owner
        .request_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();

    let daemon = connect(bus.address()).await;
    daemon.request_name("org.niti.v1").await.unwrap();
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    assert_eq!(client.owner(), broker_owner.unique_name().unwrap().as_str());

    // A connection that does not own org.niti.v1 cannot masquerade as the daemon.
    let stranger = connect(bus.address()).await;
    assert_eq!(
        client::SessionBroker::bind(&stranger, uid, uid).await,
        Err(Failure::AuthRequired)
    );

    // A well-known name with no owner (wrong uid) never resolves.
    assert_eq!(
        client::SessionBroker::bind(&daemon, uid, uid.wrapping_add(2)).await,
        Err(Failure::AuthRequired)
    );

    // A live connection owning another expected UID's broker name is denied by
    // the owner UID mismatch, not by a missing name.
    let foreign_uid = uid.wrapping_add(1);
    let foreign_named = connect(bus.address()).await;
    foreign_named
        .request_name(format!("org.niti.UserSecret1.u{foreign_uid}"))
        .await
        .unwrap();
    assert_eq!(
        client::SessionBroker::bind(&daemon, uid, foreign_uid).await,
        Err(Failure::AuthRequired)
    );

    // The daemon connection's actual UID must match the expected daemon UID.
    assert_eq!(
        client::SessionBroker::bind(&daemon, foreign_uid, uid).await,
        Err(Failure::AuthRequired)
    );

    // Releasing the session name makes a fresh bind fail.
    broker_owner
        .release_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();
    assert_eq!(
        client::SessionBroker::bind(&daemon, uid, uid).await,
        Err(Failure::AuthRequired)
    );
}

struct LegacyRun(u64);

#[zbus::interface(name = "org.niti.UserWifi1")]
impl LegacyRun {
    fn prepare(&self, _operation: &str, _initiator: &str, _uuid: &str, _ssid: &str,
        _device: zbus::OwnedObjectPath, _nm_owner: &str, _profile: zbus::OwnedObjectPath,
        _interface: &str, deadline_ms: u64) -> u64 {
        assert!(deadline_ms > network_manager::deadline_after(0) && deadline_ms <= self.0);
        1
    }

    fn run(&self, _slot: u64, _operation: &str) {}
}

#[tokio::test]
async fn legacy_run_acknowledgement_is_not_an_activation_receipt() {
    let uid = rustix::process::getuid().as_raw();
    let (_bus, broker, daemon, _login, provider) = setup(uid).await;
    let deadline = deadline_after(10000);
    broker.object_server().at(client::WIFI_PATH, LegacyRun(network_manager::deadline_after(10000))).await.unwrap();
    broker.request_name(format!("org.niti.UserSecret1.u{uid}")).await.unwrap();
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let slot = client.prepare("legacy", broker.unique_name().unwrap().as_str(), UUID, "Lab",
        DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline).await.unwrap();
    assert_eq!(client.run(slot, "legacy").await, Err(Failure::ServiceUnavailable));
}

#[tokio::test]
async fn prepare_reports_busy_for_a_second_operation() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let slot = client.prepare("busy-one", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();

    // One operation at a time: a second Prepare is refused as Busy.
    assert_eq!(
        client.prepare("busy-two", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000))
            .await,
        Err(Failure::ServiceUnavailable)
    );

    // The client refuses malformed arguments before touching the bus.
    assert_eq!(
        client.prepare("", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000))
            .await,
        Err(Failure::InvalidArg)
    );
    assert_eq!(
        client
            .prepare(
                "busy-three",
                &initiator,
                UUID,
                "Lab",
                zbus::OwnedObjectPath::try_from("/").unwrap(),
                _provider.owner(), PATH.try_into().unwrap(), "wlan0",
                deadline_after(10000)
            )
            .await,
        Err(Failure::InvalidArg)
    );
    assert_eq!(
        client.prepare("busy-four", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(0))
            .await,
        Err(Failure::ServiceUnavailable)
    );

    // Cancel clears the admission once the run task settles.
    client.cancel(slot, "busy-one").await.unwrap();
    let next = client.prepare("busy-five", &initiator, UUID, "Lab", device,
        _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    assert_ne!(next, slot);
}

#[tokio::test]
async fn mismatched_initiator_is_denied() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();

    // A well-known name is not a unique initiator: rejected by shape before the
    // bus is touched, without consuming an admission.
    assert_eq!(
        client.prepare("mismatch", "org.niti.SomeName", UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000))
            .await,
        Err(Failure::InvalidArg)
    );
    // A unique name that no connection owns fails the UID lookup.
    assert_eq!(
        client.prepare("mismatch", ":1.999", UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000))
            .await,
        Err(Failure::AuthRequired)
    );

    // A unique name owned by a same-UID connection is accepted (our own broker
    // tests the broker-side initiator check separately with the no-login fixture).
    assert!(client.prepare("ok", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000))
        .await
        .is_ok());
    assert_eq!(
        client.prepare("ok-too", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000))
            .await,
        Err(Failure::ServiceUnavailable)
    );
}

#[tokio::test]
async fn wrong_sender_is_denied_by_the_broker_on_the_unique_owner() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let owner = broker.unique_name().unwrap().to_string();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();

    // A stranger connection calling Prepare directly on the resolved unique name
    // is Denied by the broker regardless of the name it targeted.
    let stranger = connect(bus.address()).await;
    let proxy = zbus::Proxy::new(
        &stranger,
        owner.as_str(),
        client::WIFI_PATH,
        client::WIFI_INTERFACE,
    ).await.unwrap();
    assert_denied(
        proxy
            .call::<_, _, u64>(
                "Prepare",
                &(
                    "id",
                    stranger.unique_name().unwrap().as_str(),
                    UUID,
                    "Lab",
                    device.clone(),
                    _provider.owner(), zbus::OwnedObjectPath::try_from(PATH).unwrap(), "wlan0",
                    network_manager::deadline_after(10000),
                ),
            )
            .await,
    );

    // The daemon's own connection (owner of org.niti.v1) is accepted as sender.
    let daemon_proxy = zbus::Proxy::new(
        &daemon,
        owner.as_str(),
        client::WIFI_PATH,
        client::WIFI_INTERFACE,
    ).await.unwrap();
    assert!(daemon_proxy
        .call::<_, _, u64>(
            "Prepare",
            &(
                "id",
                stranger.unique_name().unwrap().as_str(),
                UUID,
                "Lab",
                device.clone(),
                _provider.owner(), zbus::OwnedObjectPath::try_from(PATH).unwrap(), "wlan0",
                network_manager::deadline_after(10000)
            ),
        )
        .await
        .is_ok());
}

#[tokio::test]
async fn invalid_input_fails_run_without_registration_or_activation() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let initiator = broker.unique_name().unwrap().as_str();
    for (id, input) in [
        ("oversize", &[b'x'; 4097][..]),
        ("empty", &[][..]),
        ("malformed", &b"synthetic-invalid\n"[..]),
        ("control", &b"invalid\tinput"[..]),
        ("encoding", &[0xff][..]),
        ("short", &b"short"[..]),
        ("not_hex", &[b'z'; 64][..]),
        ("long", &[b'a'; 65][..]),
    ] {
        let slot = client.prepare(id, initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
        let fd = client.open(slot, id).await.unwrap().fd;
        let mut writer = fs::File::from(std::os::fd::OwnedFd::from(fd));
        writer.write_all(input).unwrap();
        if id != "oversize" {
            drop(writer);
        }
        tokio::select! {
            result = client.run(slot, id) => assert_eq!(result, Err(Failure::InvalidArg), "{id}"),
            _ = provider.registrations.recv() => panic!("registered before valid commit"),
            _ = provider.activations.recv() => panic!("activated before valid commit"),
        }
        assert_eq!(client.open(slot, id).await, Err(Failure::AuthRequired));
        client.cancel(slot, id).await.unwrap();
        assert_eq!(client.cancel(slot, id).await, Err(Failure::AuthRequired));
    }
}

#[tokio::test]
async fn prepare_run_open_happy_path_forwards_a_write_only_fd_without_reading_it() {
    if !isolate(true).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let bus = Bus::start().await;
    let login = connect(bus.address()).await;
    let _session = login_fixture::serve(&login, uid).await;
    let broker = connect(bus.address()).await;
    let daemon = connect(bus.address()).await;
    daemon.request_name("org.niti.v1").await.unwrap();
    let initiator = connect(bus.address()).await;
    let mut provider = Provider::new(&bus).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator_name = initiator.unique_name().unwrap().as_str().to_owned();

    // Prepare via the daemon-side client.
    let deadline = deadline_after(10000);
    let slot = client
        .prepare(
            "connected",
            &initiator_name,
            UUID,
            "Lab",
            device.clone(),
            provider.owner(), PATH.try_into().unwrap(), "wlan0",
            deadline,
        ).await.unwrap();

    // Open via the client against the resolved unique name: the returned fd is
    // the write end, and transport cannot extend the daemon's deadline.
    let secret = client.open(slot, "connected").await.unwrap();
    assert_eq!(secret.deadline(), deadline.into_std());

    // The daemon's fcntl reports the write end; O_RDONLY is the zero-value mode
    // bit in rustix, so a write-only descriptor reports WRONLY and no RDONLY bit.
    let flags = rustix::fs::fcntl_getfl(&secret.fd).unwrap();
    assert!(flags.contains(rustix::fs::OFlags::WRONLY));

    // Only the initiator writes to the forwarded descriptor.
    let mut writer = fs::File::from(std::os::fd::OwnedFd::from(secret.fd));
    writer.write_all(b"hands-off-write-end").unwrap();
    drop(writer);

    // Run through the client: the broker read the secret from the channel's read
    // end: GetSecrets on the registered agent returns exactly those bytes. The
    // run future borrows `client` until it completes; keep the whole sequence
    // in a block so the borrow ends before the next client call.
    {
        let run = client.run(slot, "connected");
        tokio::pin!(run);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("activation missing: {outcome:?}"),
            call = provider.activations.recv() => call.unwrap(),
        };
        assert_eq!(name, provider.registrations.try_recv().unwrap());

        let agent = zbus::Proxy::new(
            &provider.connection,
            name.as_str(),
            "/org/freedesktop/NetworkManager/SecretAgent",
            "org.freedesktop.NetworkManager.SecretAgent",
        ).await.unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let saved = network_manager::Saved;
        let active_state = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        provider.connection.object_server().at("/a10", Active {
            case: "ok",
            state: active_state.clone(),
            observed: Default::default(),
        }).await.unwrap();
        *provider.device.active.lock().unwrap() = Some("/a10");
        response.send(Ok("/a10".try_into().unwrap())).unwrap();
        let receipt = zbus::OwnedObjectPath::try_from("/a10").unwrap();
        assert_eq!(
            client.save(slot, "connected", &receipt).await,
            Err(Failure::AuthRequired)
        );
        let data: network_manager::Reply = agent.call("GetSecrets", &(saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
        assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "hands-off-write-end");

        active_state.store(2, std::sync::atomic::Ordering::SeqCst);
        provider.connection.emit_signal(None::<&str>, "/a10", "org.freedesktop.NetworkManager.Connection.Active", "StateChanged", &(2u32, 0u32)).await.unwrap();
        assert_eq!(run.await.unwrap(), receipt);
        let other = zbus::OwnedObjectPath::try_from("/other").unwrap();
        assert_eq!(
            client.save(slot, "connected", &other).await,
            Err(Failure::AuthRequired)
        );
        assert_eq!(
            client.save(slot + 1, "connected", &receipt).await,
            Err(Failure::AuthRequired)
        );
        client.save(slot, "connected", &receipt).await.unwrap();
        assert_eq!(
            client.save(slot, "connected", &receipt).await,
            Err(Failure::AuthRequired)
        );
        assert_eq!(
            client.cancel(slot, "connected").await,
            Err(Failure::AuthRequired)
        );
        assert!(provider.deactivations.try_recv().is_err());
        assert_eq!(*provider.device.active.lock().unwrap(), Some("/a10"));
    };
    // Run is one-shot: a repeat is refused.
    assert!(client.run(slot, "connected").await.is_err());

    // client.open after the one-shot channel was consumed: the slot is gone,
    // so the broker replies Denied (AuthRequired).
    assert_eq!(
        client.open(slot, "connected").await,
        Err(Failure::AuthRequired)
    );
    network_manager::no_leak(&bus.dir, b"hands-off-write-end");
}

#[tokio::test]
async fn cancel_after_run_receipt_before_save_rolls_back_and_concludes() {
    if !isolate(false).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let id = "cancel-before-save";
    let slot = client.prepare("cancel-before-save", &initiator, UUID, "Lab", device, provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let secret = client.open(slot, id).await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(secret.fd)).write_all(b"cancel-before-save").unwrap();
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    let run = client.run(slot, id);
    tokio::pin!(run);
    let (name, response) = tokio::select! {
        outcome = &mut run => panic!("activation missing: {outcome:?}"),
        call = provider.activations.recv() => call.unwrap(),
    };
    assert_eq!(name, provider.registrations.try_recv().unwrap());
    provider.connection.object_server().at("/a10", Active {
        case: "ok",
        state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
        observed: Default::default(),
    }).await.unwrap();
    *provider.device.active.lock().unwrap() = Some("/a10");
    response.send(Ok(receipt.clone())).unwrap();
    let agent = zbus::Proxy::new(
        &provider.connection,
        name.as_str(),
        "/org/freedesktop/NetworkManager/SecretAgent",
        "org.freedesktop.NetworkManager.SecretAgent",
    ).await.unwrap();
    let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
    let saved = network_manager::Saved;
    let data: network_manager::Reply = agent.call("GetSecrets", &(saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
    assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "cancel-before-save");
    assert_eq!(run.await.unwrap(), receipt);
    let cancel = tokio::time::timeout(std::time::Duration::from_secs(2), client.cancel(slot, id)).await;
    assert_eq!(cancel.expect("cancel deadlocked before Save"), Ok(()));
    assert_eq!(client.cancel(slot, id).await, Err(Failure::AuthRequired));
    assert_eq!(
        client.save(slot, id, &receipt).await,
        Err(Failure::AuthRequired)
    );
    network_manager::no_leak(&bus.dir, b"cancel-before-save");
}

#[tokio::test]
async fn expiry_fails_run_and_open_after_the_deadline() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();

    // Expiry while Run waits for Open: the broker answers Unavailable.
    let slot = client.prepare("expired", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(300)).await.unwrap();
    assert_eq!(client.run(slot, "expired").await, Err(Failure::ServiceUnavailable));
    assert_eq!(client.open(slot, "expired").await, Err(Failure::AuthRequired));
    assert_eq!(client.run(slot, "expired").await, Err(Failure::AuthRequired));

    // Expiry before any Run: the admission is dropped and calls are denied.
    let expired = client.prepare("expired-2", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    tokio::time::resume();
    assert_eq!(client.run(expired, "expired-2").await, Err(Failure::AuthRequired));
    assert_eq!(client.open(expired, "expired-2").await, Err(Failure::AuthRequired));

    // A fresh slot is unaffected by the previous expiry.
    let _fresh = client.prepare("fresh", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
}

#[tokio::test]
async fn cancel_after_receipt_deactivates_exact_active_and_completes() {
    if !isolate(false).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let id = "cleanup-recovery";
    let slot = client.prepare("cleanup-recovery", &initiator, UUID, "Lab", device, provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let secret = client.open(slot, id).await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(secret.fd)).write_all(b"cleanup-recovery").unwrap();
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    let run = client.run(slot, id);
    tokio::pin!(run);
    let (name, response) = tokio::select! {
        outcome = &mut run => panic!("activation missing: {outcome:?}"),
        call = provider.activations.recv() => call.unwrap(),
    };
    assert_eq!(name, provider.registrations.try_recv().unwrap());
    provider.connection.object_server().at("/a10", Active {
        case: "ok",
        state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
        observed: Default::default(),
    }).await.unwrap();
    *provider.device.active.lock().unwrap() = Some("/a10");
    response.send(Ok(receipt.clone())).unwrap();
    let agent = zbus::Proxy::new(
        &provider.connection,
        name.as_str(),
        "/org/freedesktop/NetworkManager/SecretAgent",
        "org.freedesktop.NetworkManager.SecretAgent",
    ).await.unwrap();
    let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
    let saved = network_manager::Saved;
    let data: network_manager::Reply = agent.call("GetSecrets", &(saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
    assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "cleanup-recovery");
    assert_eq!(run.await.unwrap(), receipt);
    provider.refuse_deactivate.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), client.cancel(slot, id)).await.expect("first cancel deadlocked");
    assert_eq!(first, Err(Failure::ServiceUnavailable));
    let refused = tokio::time::timeout(std::time::Duration::from_secs(2), provider.deactivations.recv()).await.expect("cancelled deactivation receipt must not hang after Cancel");
    assert_eq!(refused, Some("/a10".to_owned()));
    assert_eq!(*provider.device.active.lock().unwrap(), Some("/a10"));
    assert_eq!(
        client
            .prepare(
                "busy",
                &initiator,
                UUID,
                "Lab",
                DEVICE.try_into().unwrap(),
                provider.owner(),
                PATH.try_into().unwrap(),
                "wlan0",
                deadline_after(10000)
            )
            .await,
        Err(Failure::ServiceUnavailable)
    );
    provider.refuse_deactivate.store(false, std::sync::atomic::Ordering::SeqCst);
    provider.connection.emit_signal(
        None::<&str>,
        DEVICE,
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
        &(NAME, std::collections::HashMap::<String, zbus::OwnedVariant>::new(),
          vec!["State".to_owned()]),
    ).await.unwrap();
    let retried = tokio::time::timeout(std::time::Duration::from_secs(2), provider.deactivations.recv()).await.unwrap();
    assert_eq!(retried, Some("/a10".to_owned()));
    assert_eq!(*provider.device.active.lock().unwrap(), None);
    let second = tokio::time::timeout(std::time::Duration::from_secs(2), client.cancel(slot, id)).await.expect("cleanup did not settle");
    assert_eq!(second, Ok(()));
    assert_eq!(client.cancel(slot, id).await, Err(Failure::AuthRequired));
    assert_eq!(
        client.save(slot, id, &receipt).await,
        Err(Failure::AuthRequired)
    );
    assert!(provider.deactivations.try_recv().is_err());
}

#[tokio::test]
async fn concurrent_cancels_during_stalled_cleanup_bound_waiters_and_release_once() {
    if !isolate(false).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let id = "med130-concurrent-cancel";
    let slot = client.prepare(id, &initiator, UUID, "Lab", device, provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let secret = client.open(slot, id).await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(secret.fd)).write_all(b"med130-concurrent-cancel").unwrap();
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    let run = client.run(slot, id);
    tokio::pin!(run);
    let (name, response) = tokio::select! {
        outcome = &mut run => panic!("activation missing: {outcome:?}"),
        call = provider.activations.recv() => call.unwrap(),
    };
    assert_eq!(name, provider.registrations.try_recv().unwrap());
    provider.connection.object_server().at("/a10", Active {
        case: "ok",
        state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
        observed: Default::default(),
    }).await.unwrap();
    *provider.device.active.lock().unwrap() = Some("/a10");
    response.send(Ok(receipt.clone())).unwrap();
    let agent = zbus::Proxy::new(
        &provider.connection,
        name.as_str(),
        "/org/freedesktop/NetworkManager/SecretAgent",
        "org.freedesktop.NetworkManager.SecretAgent",
    ).await.unwrap();
    let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
    let saved = network_manager::Saved;
    let data: network_manager::Reply = agent.call("GetSecrets", &(saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
    assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "med130-concurrent-cancel");
    assert_eq!(run.await.unwrap(), receipt);
    // Hold the provider cleanup outstanding with a real event gate: the first
    // deactivate_connection signals `gate_entered` and then blocks on
    // `gate_proceed`. The receipt stays live and the slot stays excluded while
    // the gate is held, and the in-flight Cancel stays outstanding.
    provider.gate_armed.store(true, std::sync::atomic::Ordering::SeqCst);
    // Drive the single in-flight authenticated Cancel until its cleanup has
    // demonstrably entered the provider (gate_entered) and is held there. The
    // in-flight Cancel itself stays outstanding and must not complete early.
    let in_flight = client.cancel(slot, id);
    tokio::pin!(in_flight);
    let entered = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::select! {
            biased;
            resolved = &mut in_flight => panic!("in-flight Cancel settled before the provider gate: {resolved:?}"),
            event = provider.gate_entered.recv() => event,
        }
    }).await.expect("in-flight Cancel cleanup must reach the provider");
    assert_eq!(entered, Some(()));
    // The provider recorded exactly one deactivation when the in-flight
    // cleanup entered the gate.
    let mut deactivations = Vec::new();
    while let Ok(deactivation) = provider.deactivations.try_recv() {
        deactivations.push(deactivation);
    }
    assert_eq!(deactivations, vec!["/a10".to_owned()]);
    // Retain all four extra Cancel futures in one FuturesUnordered while the
    // provider is held. The bounded per-slot drain admits exactly one waiter;
    // the other three must answer ServiceUnavailable promptly. A failure-only
    // outer watchdog bounds only the whole held phase (it never replaces
    // polling any individual future) and is biased toward premature
    // completions of the pinned active Cancel and the retained extras.
    let mut extras: FuturesUnordered<_> =
        (0u8..4).map(|_| client.cancel(slot, id)).collect();
    let mut refused = 0usize;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while refused < 3 {
            tokio::select! {
                biased;
                resolved = &mut in_flight => panic!("in-flight Cancel completed early while provider held: {resolved:?}"),
                outcome = extras.next() => match outcome.expect("retained Cancel future unexpectedly exhausted") {
                    Err(Failure::ServiceUnavailable) => refused += 1,
                    other => panic!("unexpected outcome for retained Cancel while provider held: {other:?}"),
                },
            }
        }
    }).await.expect("held provider did not refuse three excess Cancel calls");
    // The remaining call is the one queued waiter and must stay outstanding;
    // no deactivation may happen again while the provider is still held.
    assert!(provider.deactivations.try_recv().is_err(), "held cleanup must not deactivate the receipt again");
    assert_eq!(*provider.device.active.lock().unwrap(), Some("/a10"));
    // The unresolved exclusion holds: the slot is still busy and the receipt
    // is still live, so a fresh Prepare is refused. Keep selecting against both
    // remaining calls (the pinned active Cancel and the queued waiter) during
    // that await, biased toward catching either completing early.
    let prepared = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let prepare = client.prepare(
            "busy",
            &initiator,
            UUID,
            "Lab",
            DEVICE.try_into().unwrap(),
            provider.owner(),
            PATH.try_into().unwrap(),
            "wlan0",
            deadline_after(10000),
        );
        tokio::pin!(prepare);
        tokio::select! {
            biased;
            resolved = &mut in_flight => panic!("in-flight Cancel completed early during busy Prepare: {resolved:?}"),
            waiter = extras.next() => panic!("queued Cancel completed early during busy Prepare: {waiter:?}"),
            outcome = &mut prepare => outcome,
        }
    }).await.expect("busy Prepare must not hang while the provider is held");
    assert_eq!(prepared, Err(Failure::ServiceUnavailable));
    // Release the gate deterministically. Graph both remaining calls under a
    // failure-only watchdog: the in-flight Cancel and the single queued waiter
    // must BOTH resolve Ok only after release, with no assumed order.
    provider.gate_proceed.notify_one();
    let (active_outcome, queued_outcome) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut active_outcome = None;
        let mut queued_outcome = None;
        while active_outcome.is_none() || queued_outcome.is_none() {
            tokio::select! {
                biased;
                resolved = &mut in_flight, if active_outcome.is_none() => active_outcome = Some(resolved),
                waiter = extras.next(), if queued_outcome.is_none() => queued_outcome = Some(waiter),
            }
        }
        (active_outcome, queued_outcome)
    }).await.expect("both remaining Cancels must settle after release");
    assert_eq!(active_outcome.unwrap(), Ok(()));
    assert_eq!(queued_outcome.unwrap().expect("queued Cancel future missing"), Ok(()));
    // Settlement must not deactivate again, and the slot is gone: replay is
    // denied and adds no provider action.
    assert!(provider.deactivations.try_recv().is_err(), "release must not deactivate the receipt again");
    assert_eq!(*provider.device.active.lock().unwrap(), None);
    assert_eq!(client.cancel(slot, id).await, Err(Failure::AuthRequired));
    assert_eq!(client.save(slot, id, &receipt).await, Err(Failure::AuthRequired));
    assert!(provider.deactivations.try_recv().is_err(), "replay must not deactivate the receipt");
}

#[tokio::test]
async fn many_operations_keep_slot_table_bounded_and_refuse_pruned_replays() {
    if !isolate(false).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let mut first = None;
    let mut last = None;
    for index in 0..80 {
        let id = format!("bounded-{index}");
        let slot = client.prepare(&id, &initiator, UUID, "Lab", device.clone(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
        if first.is_none() {
            first = Some((slot, id.clone()));
        }
        client.cancel(slot, &id).await.unwrap();
        assert_eq!(client.cancel(slot, &id).await, Err(Failure::AuthRequired));
        last = Some((slot, id));
    }
    let (first_slot, first_id) = first.unwrap();
    let (last_slot, last_id) = last.unwrap();
    let proxy = zbus::Proxy::new(
        &daemon,
        broker.unique_name().unwrap().as_str(),
        client::WIFI_PATH,
        client::WIFI_INTERFACE,
    ).await.unwrap();
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    for (slot, id) in [(last_slot, last_id), (first_slot, first_id)] {
        assert_denied(proxy.call::<_, _, ()>("Cancel", &(slot, id.as_str())).await);
        assert_denied(proxy.call::<_, _, ()>("Cancel", &(slot, id.as_str())).await);
        assert_denied(proxy.call::<_, _, ()>("RevokeInput", &(slot, id.as_str())).await);
        assert_denied(proxy.call::<_, _, ()>("Save", &(slot, id.as_str(), &receipt)).await);
    }
    let next = client.prepare("after-pruning", &initiator, UUID, "Lab", device, provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    client.cancel(next, "after-pruning").await.unwrap();
    assert_eq!(client.cancel(next, "after-pruning").await, Err(Failure::AuthRequired));
    assert!(provider.activations.try_recv().is_err() && provider.registrations.try_recv().is_err());
}

#[tokio::test]
async fn retired_operations_keep_reconciliation_and_old_receipts_refused() {
    if !isolate(false).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    let mut first = None;
    let mut last = None;
    for index in 0..70 {
        let id = format!("retired-{index}");
        *provider.device.active.lock().unwrap() = None;
        let _ = provider.connection.object_server().remove::<Active, _>("/a10").await;
        let slot = client.prepare(&id, &initiator, UUID, "Lab", device.clone(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
        if first.is_none() {
            first = Some((slot, id.clone()));
        }
        let secret = client.open(slot, &id).await.unwrap();
        fs::File::from(std::os::fd::OwnedFd::from(secret.fd)).write_all(&[b'x'; 16]).unwrap();
        let run = client.run(slot, &id);
        tokio::pin!(run);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("activation missing: {outcome:?}"),
            call = provider.activations.recv() => call.unwrap(),
        };
        assert_eq!(name, provider.registrations.try_recv().unwrap());
        provider.connection.object_server().at("/a10", Active {
            case: "ok",
            state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
            observed: Default::default(),
        }).await.unwrap();
        *provider.device.active.lock().unwrap() = Some("/a10");
        response.send(Ok(receipt.clone())).unwrap();
        let agent = zbus::Proxy::new(
            &provider.connection,
            name.as_str(),
            "/org/freedesktop/NetworkManager/SecretAgent",
            "org.freedesktop.NetworkManager.SecretAgent",
        ).await.unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let data: network_manager::Reply = agent.call("GetSecrets", &(network_manager::Saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
        assert!(!data[SECURITY].is_empty());
        assert_eq!(run.await.unwrap(), receipt);
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(20)).await;
        tokio::time::resume();
        last = Some((slot, id.clone()));
    }
    let (first_slot, first_id) = first.unwrap();
    let (last_slot, last_id) = last.unwrap();
    let proxy = zbus::Proxy::new(
        &daemon,
        broker.unique_name().unwrap().as_str(),
        client::WIFI_PATH,
        client::WIFI_INTERFACE,
    ).await.unwrap();
    // Each new admission followed confirmed disappearance of the previous
    // receipt. Its resolved tombstone may now be pruned. No old operation
    // can deactivate the newest object, even though the path was reused.
    assert_denied(
        proxy
            .call::<_, _, ()>("Cancel", &(first_slot, first_id.as_str()))
            .await,
    );
    assert_denied(proxy.call::<_, _, ()>("Save", &(first_slot, first_id.as_str(), &receipt)).await);
    assert!(provider.deactivations.try_recv().is_err());
    assert_eq!(*provider.device.active.lock().unwrap(), Some("/a10"));
    assert_eq!(client.cancel(last_slot, last_id.as_str()).await, Ok(()));
    assert_eq!(provider.deactivations.try_recv().unwrap(), "/a10");
    assert_eq!(*provider.device.active.lock().unwrap(), None);
    *provider.device.active.lock().unwrap() = None;
    let _ = provider.connection.object_server().remove::<Active, _>("/a10").await;
    let next = client.prepare("after-retired-reconciliation", &initiator, UUID, "Lab", device, provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    client.cancel(next, "after-retired-reconciliation").await.unwrap();
    assert_eq!(client.cancel(next, "after-retired-reconciliation").await, Err(Failure::AuthRequired));
    assert!(provider.activations.try_recv().is_err() && provider.registrations.try_recv().is_err());
}

#[tokio::test]
async fn broker_loss_never_concludes_an_unknown_slot() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    let initiator = connect(bus.address()).await;
    let sender = initiator.unique_name().unwrap().as_str();
    let (started, mut running) = mpsc::unbounded_channel();
    let address = bus.address().to_owned();
    broker
        .request_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();
    wifi_session::register(&broker, uid, uid, move || {
        let address = address.clone();
        started.send(()).unwrap();
        async move { Ok(connect(&address).await) }
    })
    .await
    .unwrap();
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let slot = client.prepare("waiting", sender, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let writer = client.open(slot, "waiting").await.unwrap();
    let run = client.run(slot, "waiting");
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => panic!("Run finished before EOF: {result:?}"),
        ready = running.recv() => ready.unwrap(),
    }
    broker.close().await.unwrap();
    assert!(run.await.is_err());
    let replacement = connect(bus.address()).await;
    register_broker(&replacement, uid, bus.address().to_owned()).await;
    // A replaced broker cannot prove that a missing slot was never dispatched;
    // not even an unknown slot above its watermark may be concluded as such.
    assert_eq!(
        client.cancel(slot + 1, "waiting").await,
        Err(Failure::AuthRequired)
    );
    assert_eq!(
        client.cancel(slot, "other").await,
        Err(Failure::AuthRequired)
    );
    assert_eq!(
        client.cancel(slot, "waiting").await,
        Err(Failure::AuthRequired)
    );
    drop(writer);
    assert!(provider.activations.try_recv().is_err() && provider.registrations.try_recv().is_err());

    let next = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let slot = next.prepare("dispatched", sender, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let writer = next.open(slot, "dispatched").await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(writer.fd)).write_all(&[b'x'; 16]).unwrap();
    let run = next.run(slot, "dispatched");
    tokio::pin!(run);
    let (_, response) = tokio::select! {
        result = &mut run => panic!("activation missing: {result:?}"),
        call = provider.activations.recv() => call.unwrap(),
    };
    replacement.close().await.unwrap();
    assert!(run.await.is_err());
    assert!(next.cancel(slot, "dispatched").await.is_err());
    response
        .send(Err(zbus::fdo::Error::AccessDenied(String::new())))
        .unwrap();
}

#[tokio::test]
async fn uncertain_activation_reply_recovers_only_by_provider_observation() {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let uid = rustix::process::getuid().as_raw();
        let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
        register_broker(&broker, uid, bus.address().to_owned()).await;
        let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
        let initiator = broker.unique_name().unwrap().as_str().to_owned();
        let id = "uncertain-reply";
        let slot = client.prepare("uncertain-reply", &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
        let secret = client.open(slot, id).await.unwrap();
        fs::File::from(std::os::fd::OwnedFd::from(secret.fd)).write_all(b"uncertain-reply").unwrap();
        let run = client.run(slot, id);
        tokio::pin!(run);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("activation missing: {outcome:?}"),
            call = provider.activations.recv() => call.unwrap(),
        };
        assert_eq!(name, provider.registrations.try_recv().unwrap());
        response
            .send(Err(zbus::fdo::Error::NoReply(String::new())))
            .unwrap();
        assert!(run.await.is_err());
        // The initial disconnected snapshot may predate activation. Even
        // a StateChanged on this device cannot identify the activation.
        assert_eq!(client.cancel(slot, id).await, Err(Failure::ServiceUnavailable));
        for device in ["/other", DEVICE] {
            provider.connection.emit_signal(None::<&str>, device, "org.freedesktop.NetworkManager.Device", "StateChanged", &(30u32, 100u32, 0u32)).await.unwrap();
            assert_eq!(
                client.cancel(slot, id).await,
                Err(Failure::ServiceUnavailable)
            );
        }
        // Unrelated activations on the device resolve nothing, even if
        // they have already disappeared by the next observation.
        for case in ["profile", "uuid", "device"] {
        provider.connection.object_server().at("/foreign", Active { case, state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)), observed: Default::default() }).await.unwrap();
            *provider.device.active.lock().unwrap() = Some("/foreign");
            assert_eq!(
                client.cancel(slot, id).await,
                Err(Failure::ServiceUnavailable)
            );
            *provider.device.active.lock().unwrap() = None;
            provider.connection.object_server().remove::<Active, _>("/foreign").await.unwrap();
            assert_eq!(
                client.cancel(slot, id).await,
                Err(Failure::ServiceUnavailable)
            );
            assert!(provider.deactivations.try_recv().is_err());
        }
        provider.connection.object_server().at("/a10", Active {
            case: "ok",
            state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
            observed: Default::default(),
        }).await.unwrap();
        *provider.device.active.lock().unwrap() = Some("/a10");
        // Force an observation while the bound device is active.
        assert_eq!(client.cancel(slot, id).await, Err(Failure::ServiceUnavailable));
        // The reply is uncertain and the device is still active: no blind retry or
        // disconnect, and the admission stays exclusive.
        tokio::time::timeout(std::time::Duration::from_millis(200), provider.deactivations.recv()).await.expect_err("uncertain activation was disconnected by guesswork");
        assert_eq!(
            client.prepare("busy-uncertain", &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await,
            Err(Failure::ServiceUnavailable)
        );
        assert!(provider.activations.try_recv().is_err());
        // Device disconnection is insufficient while the exact matching
        // candidate is still active. It is never an authority to deactivate.
        *provider.device.active.lock().unwrap() = None;
        assert_eq!(client.cancel(slot, id).await, Err(Failure::ServiceUnavailable));
        assert_eq!(
            client.prepare("busy-live-object", &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await,
            Err(Failure::ServiceUnavailable)
        );
        assert!(provider.deactivations.try_recv().is_err());
        provider.connection.object_server().remove::<Active, _>("/a10").await.unwrap();
        let next = loop {
            // Do not emit another signal. Recovery must also poll for missed updates.
            match client.prepare("after-uncertain", &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await
            {
                Ok(slot) => break slot,
                Err(Failure::ServiceUnavailable) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await
                }
                Err(error) => panic!("unexpected recovery error: {error:?}"),
            }
        };
        client.cancel(next, "after-uncertain").await.unwrap();
        assert!(provider.deactivations.try_recv().is_err());
        assert!(provider.activations.try_recv().is_err());
    })
    .await
    .expect("uncertain activation remained stuck despite provider recovery");
}

#[tokio::test]
async fn cancel_refuses_late_calls_and_owner_loss_is_detected() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let slot = client.prepare("cancelled", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();

    client.cancel(slot, "cancelled").await.unwrap();

    // After the permit is removed, calls with its number are Denied.
    assert_eq!(client.run(slot, "cancelled").await, Err(Failure::AuthRequired));
    assert_eq!(client.open(slot, "cancelled").await, Err(Failure::AuthRequired));
    assert_eq!(client.open(slot, "cancelled").await, Err(Failure::AuthRequired));
    assert_eq!(client.cancel(slot, "cancelled").await, Err(Failure::AuthRequired));
    assert_eq!(client.revoke_input(slot, "cancelled").await, Err(Failure::AuthRequired));

    // Reacquisition by the same connection is still a different ownership epoch.
    broker
        .release_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();
    broker
        .request_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();
    assert_eq!(client.prepare("after-loss", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await, Err(Failure::AuthRequired));
    // The cancelled old slot and a different operation id are also denied, so
    // they do not prove the latched ownership epoch itself. Fresh live slot
    // prepared through a freshly bound client on the same daemon connection:
    // the stale client's epoch fails closed on it, the fresh one succeeds.
    let fresh = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let live_slot = fresh.prepare("live-epoch", &initiator, UUID, "Lab", device.clone(), _provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    assert_eq!(client.revoke_input(live_slot, "live-epoch").await, Err(Failure::AuthRequired));
    assert_eq!(fresh.revoke_input(live_slot, "live-epoch").await, Ok(()));
    assert_eq!(fresh.cancel(live_slot, "live-epoch").await, Ok(()));
}

#[tokio::test]
async fn revoke_input_closes_secret_input_and_keeps_cancel_cleanup_separate() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let id = "revoke-input";
    let slot = client.prepare(id, &initiator, UUID, "Lab", device, provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();

    // A foreign sender cannot revoke the live input, even with the exact slot
    // and operation id; the broker's unique owner denies it.
    let stranger = connect(bus.address()).await;
    let direct = zbus::Proxy::new(
        &stranger,
        broker.unique_name().unwrap().as_str(),
        client::WIFI_PATH,
        client::WIFI_INTERFACE,
    ).await.unwrap();
    assert_denied(direct.call::<_, _, ()>("RevokeInput", &(slot, id)).await);

    // The authorized daemon with a wrong operation id is denied and leaves
    // the live admission intact.
    assert_eq!(client.revoke_input(slot, "wrong-operation").await, Err(Failure::AuthRequired));

    // The exact authorized RevokeInput closes the secret input before Open.
    assert_eq!(client.revoke_input(slot, id).await, Ok(()));
    assert_eq!(client.open(slot, id).await, Err(Failure::AuthRequired));

    // RevokeInput does not replace Cancel: the separate cleanup still succeeds.
    assert_eq!(client.cancel(slot, id).await, Ok(()));

    // Nothing was activated or registered with the provider.
    assert!(provider.activations.try_recv().is_err());
    assert!(provider.registrations.try_recv().is_err());
}

#[tokio::test]
async fn transient_evidence_is_never_accepted_as_receipt_disappearance() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let id = "transient-evidence";
    let slot = client.prepare(id, &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let secret = client.open(slot, id).await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(secret.fd)).write_all(b"transient-evidence").unwrap();
    let run = client.run(slot, id);
    tokio::pin!(run);
    let (name, response) = tokio::select! {
        outcome = &mut run => panic!("activation missing: {outcome:?}"),
        call = provider.activations.recv() => call.unwrap(),
    };
    assert_eq!(name, provider.registrations.try_recv().unwrap());
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    provider.connection.object_server().at("/a10", Active {
        case: "ok",
        state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
        observed: Default::default(),
    }).await.unwrap();
    *provider.device.active.lock().unwrap() = Some("/a10");
    response.send(Ok(receipt.clone())).unwrap();
    let agent = zbus::Proxy::new(
        &provider.connection,
        name.as_str(),
        "/org/freedesktop/NetworkManager/SecretAgent",
        "org.freedesktop.NetworkManager.SecretAgent",
    ).await.unwrap();
    let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
    let data: network_manager::Reply = agent.call("GetSecrets", &(network_manager::Saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
    assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "transient-evidence");
    assert_eq!(run.await.unwrap(), receipt);
    // The receipt still resolves even though the device now points elsewhere.
    // A successful reply to DeactivateConnection is not cleanup evidence.
    *provider.device.active.lock().unwrap() = Some("/replacement");
    let pending = tokio::time::timeout(std::time::Duration::from_secs(2), client.cancel(slot, id)).await.expect("pending cleanup must not hang");
    assert_eq!(pending, Err(Failure::ServiceUnavailable));
    assert_eq!(provider.deactivations.try_recv().unwrap(), "/a10");
    assert_eq!(client.cancel(slot, id).await, Err(Failure::ServiceUnavailable));
    assert_eq!(
        *provider.device.active.lock().unwrap(),
        Some("/replacement")
    );
    assert!(provider.deactivations.try_recv().is_err());

    // With the old receipt gone, a repeat observes success without a
    // second action or a device-wide disconnect of the replacement.
    provider.connection.object_server().remove::<Active, _>("/a10").await.unwrap();
    let settled = tokio::time::timeout(std::time::Duration::from_secs(2), client.cancel(slot, id))
        .await
        .expect("receipt disappearance must resolve cleanup");
    assert_eq!(settled, Ok(()));
    assert_eq!(
        *provider.device.active.lock().unwrap(),
        Some("/replacement")
    );
    assert!(provider.deactivations.try_recv().is_err());
    assert_eq!(client.cancel(slot, id).await, Err(Failure::AuthRequired));
}

#[tokio::test]
async fn definitive_deactivate_verdict_never_repeats_provider_action() {
    if !isolate(false).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let id = "definitive-verdict";
    let slot = client.prepare(id, &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let secret = client.open(slot, id).await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(secret.fd)).write_all(b"definitive-verdict").unwrap();
    let run = client.run(slot, id);
    tokio::pin!(run);
    let (name, response) = tokio::select! {
        outcome = &mut run => panic!("activation missing: {outcome:?}"),
        call = provider.activations.recv() => call.unwrap(),
    };
    assert_eq!(name, provider.registrations.try_recv().unwrap());
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    provider.connection.object_server().at("/a10", Active {
        case: "ok",
        state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
        observed: Default::default(),
    }).await.unwrap();
    *provider.device.active.lock().unwrap() = Some("/a10");
    response.send(Ok(receipt.clone())).unwrap();
    let agent = zbus::Proxy::new(
        &provider.connection,
        name.as_str(),
        "/org/freedesktop/NetworkManager/SecretAgent",
        "org.freedesktop.NetworkManager.SecretAgent",
    ).await.unwrap();
    let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
    let data: network_manager::Reply = agent.call("GetSecrets", &(network_manager::Saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
    assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "definitive-verdict");
    assert_eq!(run.await.unwrap(), receipt);
    *provider.device.active.lock().unwrap() = Some("/a10");
    // A definitive provider verdict about this exact receipt (NetworkManager
    // error name) must never be re-sent: one deactivate, then evidence is tied.
    provider.definitive_deactivate_error.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), client.cancel(slot, id)).await.expect("definitive-verdict cancel must not hang");
    assert_eq!(first, Ok(()));
    let mut deactivations = Vec::new();
    while let Ok(deactivation) = provider.deactivations.try_recv() {
        deactivations.push(deactivation);
    }
    assert_eq!(
        deactivations,
        vec!["/a10"],
        "definitive verdict must not repeat the provider action"
    );
    assert_eq!(client.cancel(slot, id).await, Err(Failure::AuthRequired));
    assert_eq!(
        client.save(slot, id, &receipt).await,
        Err(Failure::AuthRequired)
    );
    let _ = receipt;
}

#[tokio::test]
async fn newest_activation_survives_a_late_cancel_on_an_older_slot() {
    if !isolate(false).await {
        return;
    }
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, mut provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;
    let client = client::SessionBroker::bind(&daemon, uid, uid).await.unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let receipt: zbus::OwnedObjectPath = "/a10".try_into().unwrap();
    let first_slot = client.prepare("late-cancel-first", &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let first_secret = client.open(first_slot, "late-cancel-first").await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(first_secret.fd)).write_all(&[b'p'; 16]).unwrap();
    let first_receipt = {
        let run = client.run(first_slot, "late-cancel-first");
        tokio::pin!(run);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("first activation missing: {outcome:?}"),
            call = provider.activations.recv() => call.unwrap(),
        };
        assert_eq!(name, provider.registrations.try_recv().unwrap());
        provider.connection.object_server().at("/a10", Active {
            case: "ok",
            state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
            observed: Default::default(),
        }).await.unwrap();
        *provider.device.active.lock().unwrap() = Some("/a10");
        response.send(Ok(receipt.clone())).unwrap();
        let agent = zbus::Proxy::new(
            &provider.connection,
            name.as_str(),
            "/org/freedesktop/NetworkManager/SecretAgent",
            "org.freedesktop.NetworkManager.SecretAgent",
        ).await.unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let data: network_manager::Reply = agent.call("GetSecrets", &(network_manager::Saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
        assert!(!data[SECURITY].is_empty());
        run.await.unwrap()
    };
    assert_eq!(first_receipt, receipt);
    // Let the first slot's worker lapse past its own deadline so the admission
    // retires (Phase::Retired) without a Save; otherwise Entry::busy still
    // rejects the second admission on the same owner.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(20)).await;
    tokio::time::resume();
    // NM must be disconnected before a fresh Prepare can succeed. Retire
    // the exact object and let the next request reuse the identical path.
    *provider.device.active.lock().unwrap() = None;
    provider.connection.object_server().remove::<Active, _>("/a10").await.unwrap();
    let second_slot = client.prepare("late-cancel-second", &initiator, UUID, "Lab", DEVICE.try_into().unwrap(), provider.owner(), PATH.try_into().unwrap(), "wlan0", deadline_after(10000)).await.unwrap();
    let second_secret = client.open(second_slot, "late-cancel-second").await.unwrap();
    fs::File::from(std::os::fd::OwnedFd::from(second_secret.fd)).write_all(&[b'p'; 16]).unwrap();
    let second_receipt = {
        let run = client.run(second_slot, "late-cancel-second");
        tokio::pin!(run);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("second activation missing: {outcome:?}"),
            call = provider.activations.recv() => call.unwrap(),
        };
        assert_eq!(name, provider.registrations.try_recv().unwrap());
        provider.connection.object_server().at("/a10", Active {
            case: "ok",
            state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
            observed: Default::default(),
        }).await.unwrap();
        *provider.device.active.lock().unwrap() = Some("/a10");
        response.send(Ok(receipt.clone())).unwrap();
        let agent = zbus::Proxy::new(
            &provider.connection,
            name.as_str(),
            "/org/freedesktop/NetworkManager/SecretAgent",
            "org.freedesktop.NetworkManager.SecretAgent",
        ).await.unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let data: network_manager::Reply = agent.call("GetSecrets", &(network_manager::Saved.get_settings(), path, SECURITY, Vec::<String>::new(), 1u32)).await.unwrap();
        assert!(!data[SECURITY].is_empty());
        run.await.unwrap()
    };
    assert_eq!(second_receipt, receipt);
    assert!(provider.deactivations.try_recv().is_err());
    // The older slot retired without a Save; a late Cancel must drain without
    // deactivating the receipt the newer admission now owns.
    assert_eq!(client.cancel(first_slot, "late-cancel-first").await, Ok(()));
    assert!(
        provider.deactivations.try_recv().is_err(),
        "older cancel must not deactivate the newer receipt"
    );
    assert_eq!(*provider.device.active.lock().unwrap(), Some("/a10"));
    // The newer slot's own cancel still deactivates the exact receipt once.
    assert_eq!(
        client.cancel(second_slot, "late-cancel-second").await,
        Ok(())
    );
    let mut deactivations = Vec::new();
    while let Ok(deactivation) = provider.deactivations.try_recv() {
        deactivations.push(deactivation);
    }
    assert_eq!(deactivations, vec!["/a10"]);
    assert_eq!(client.save(first_slot, "late-cancel-first", &receipt).await, Err(Failure::AuthRequired));
    assert_eq!(client.cancel(first_slot, "late-cancel-first").await, Err(Failure::AuthRequired));
    assert_eq!(client.cancel(second_slot, "late-cancel-second").await, Err(Failure::AuthRequired));
}
