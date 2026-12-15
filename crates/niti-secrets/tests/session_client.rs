//! Daemon-side session broker client (MED-127/130) exercised on a private bus.
//!
//! The fake `org.freedesktop.login1` broker is reused from the daemon tests via
//! a path include, and the per-user `org.niti.UserWifi1`/`org.niti.UserSecret1`
//! server is the crate's own `wifi_session::register`. The daemon connection
//! owns `org.niti.v1`; the session process connection owns
//! `org.niti.UserSecret1.u<uid>`.

use niti_secrets::user::{client, wifi_session};
use niti_secrets::Failure;
use std::{
    fs,
    io::{BufRead, Write},
    process::{Child, Command, Stdio},
};
use tokio::sync::mpsc;
use zbus::connection::Builder;

#[path = "../../niti-daemon/tests/common/login_fixture.rs"]
mod login_fixture;
#[path = "common/network_manager.rs"]
mod network_manager;

use network_manager::{DEVICE, NAME, PATH, SECURITY, UUID};

struct Bus {
    address: String,
    dir: tempfile::TempDir,
    child: Child,
    service: Child,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

static ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Bus {
    async fn start() -> Self {
        let guard = ENV.lock().await;
        let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        let address = format!("unix:path={}/bus", dir.path().display());
        fs::write(
            dir.path().join("bus.conf"),
            format!(
                "<busconfig><type>session</type><listen>{address}</listen><auth>EXTERNAL</auth>\
                 <policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/>\
                 <allow send_destination=\"*\"/><allow receive_sender=\"*\"/></policy></busconfig>"
            ),
        )
        .unwrap();
        for key in [
            "HOME",
            "TMPDIR",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
        ] {
            std::env::set_var(key, dir.path());
        }
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &address);
        std::env::set_var(
            "DBUS_SYSTEM_BUS_ADDRESS",
            format!("unix:path={}/absent", dir.path().display()),
        );
        let mut child = Command::new("dbus-daemon")
            .args(["--config-file=bus.conf", "--nofork", "--print-address"])
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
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
        let double = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../sfera/tests/e2e/harness/secret_service_double.py"
        );
        let mut service = Command::new("python3")
            .args(["-B", double])
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .env_clear()
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .env("DBUS_SESSION_BUS_ADDRESS", &address)
            .spawn()
            .unwrap();
        let mut ready = String::new();
        std::io::BufReader::new(service.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert!(
            ready.starts_with("secret-service double owning org.freedesktop.secrets"),
            "secret service fixture did not become ready"
        );
        Self {
            address,
            dir,
            child,
            service,
            _guard: guard,
        }
    }

    fn address(&self) -> &str {
        &self.address
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.service.kill();
        let _ = self.service.wait();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn connect(address: &str) -> zbus::Connection {
    Builder::address(address).build().await.unwrap()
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

struct NetworkManager(
    mpsc::UnboundedSender<(
        String,
        tokio::sync::oneshot::Sender<zbus::fdo::Result<zbus::OwnedObjectPath>>,
    )>,
);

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
        self.0
            .send((header.sender().unwrap().to_string(), send))
            .unwrap();
        reply
            .await
            .unwrap_or_else(|_| Err(zbus::fdo::Error::Failed(String::new())))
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
}

impl Provider {
    async fn new(bus: &Bus) -> Self {
        let connection = connect(bus.address()).await;
        let device = network_manager::Device::default();
        let (calls, activations) = mpsc::unbounded_channel();
        let (registered, registrations) = mpsc::unbounded_channel();
        let server = connection.object_server();
        server
            .at("/org/freedesktop/NetworkManager", NetworkManager(calls))
            .await
            .unwrap();
        server
            .at(
                "/org/freedesktop/NetworkManager/AgentManager",
                network_manager::Registry(registered),
            )
            .await
            .unwrap();
        server
            .at(
                "/org/freedesktop/NetworkManager/Settings",
                network_manager::Manager,
            )
            .await
            .unwrap();
        server.at(PATH, network_manager::Saved).await.unwrap();
        server.at(DEVICE, device.clone()).await.unwrap();
        connection.request_name(NAME).await.unwrap();
        Self {
            connection,
            device,
            activations,
            registrations,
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
    let client = client::SessionBroker::bind(&daemon, uid, uid)
        .await
        .unwrap();
    assert_eq!(client.owner(), broker_owner.unique_name().unwrap().as_str());

    // A connection that does not own org.niti.v1 cannot masquerade as the daemon.
    let stranger = connect(bus.address()).await;
    assert_eq!(
        client::SessionBroker::bind(&stranger, uid, uid).await,
        Err(Failure::AuthRequired)
    );

    // A well-known name with no owner (wrong uid) never resolves.
    assert_eq!(
        client::SessionBroker::bind(&daemon, uid, uid.wrapping_add(1)).await,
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

#[tokio::test]
async fn prepare_reports_busy_for_a_second_operation() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let mut client = client::SessionBroker::bind(&daemon, uid, uid)
        .await
        .unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let slot = client
        .prepare("busy-one", &initiator, UUID, "Lab", device.clone(), 10000)
        .await
        .unwrap();

    // One operation at a time: a second Prepare is refused as Busy.
    assert_eq!(
        client
            .prepare("busy-two", &initiator, UUID, "Lab", device.clone(), 10000)
            .await,
        Err(Failure::ServiceUnavailable)
    );

    // The client refuses malformed arguments before touching the bus.
    assert_eq!(
        client
            .prepare("", &initiator, UUID, "Lab", device.clone(), 10000)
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
                10000
            )
            .await,
        Err(Failure::InvalidArg)
    );
    assert_eq!(
        client
            .prepare("busy-four", &initiator, UUID, "Lab", device.clone(), 0)
            .await,
        Err(Failure::InvalidArg)
    );

    // Cancel clears the admission once the run task settles.
    client.cancel(slot, "busy-one").await.unwrap();
    let mut slot2: Option<u64> = None;
    for _ in 0..20 {
        match client
            .prepare("busy-five", &initiator, UUID, "Lab", device.clone(), 10000)
            .await
        {
            Ok(slot) => {
                slot2 = Some(slot);
                break;
            }
            Err(Failure::ServiceUnavailable) => {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await
            }
            Err(other) => panic!("unexpected prepare result after cancel: {other:?}"),
        }
    }
    let _slot2 = slot2.unwrap();
}

#[tokio::test]
async fn mismatched_initiator_is_denied() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let mut client = client::SessionBroker::bind(&daemon, uid, uid)
        .await
        .unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();

    // A well-known name is not a unique initiator: rejected by shape before the
    // bus is touched, without consuming an admission.
    assert_eq!(
        client
            .prepare(
                "mismatch",
                "org.niti.SomeName",
                UUID,
                "Lab",
                device.clone(),
                10000
            )
            .await,
        Err(Failure::InvalidArg)
    );
    // A unique name that no connection owns fails the UID lookup.
    assert_eq!(
        client
            .prepare("mismatch", ":1.999", UUID, "Lab", device.clone(), 10000)
            .await,
        Err(Failure::AuthRequired)
    );

    // A unique name owned by a same-UID connection is accepted (our own broker
    // tests the broker-side initiator check separately with the no-login fixture).
    assert!(client
        .prepare("ok", &initiator, UUID, "Lab", device.clone(), 10000)
        .await
        .is_ok());
    assert_eq!(
        client
            .prepare("ok-too", &initiator, UUID, "Lab", device.clone(), 10000)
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
    )
    .await
    .unwrap();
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
                    10000u64,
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
    )
    .await
    .unwrap();
    assert!(daemon_proxy
        .call::<_, _, u64>(
            "Prepare",
            &(
                "id",
                stranger.unique_name().unwrap().as_str(),
                UUID,
                "Lab",
                device.clone(),
                10000u64
            ),
        )
        .await
        .is_ok());
}

#[tokio::test]
async fn prepare_run_open_happy_path_forwards_a_write_only_fd_without_reading_it() {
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

    let mut client = client::SessionBroker::bind(&daemon, uid, uid)
        .await
        .unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator_name = initiator.unique_name().unwrap().as_str().to_owned();

    // Prepare via the daemon-side client.
    let prepared_at = std::time::Instant::now();
    let slot = client
        .prepare(
            "connected",
            &initiator_name,
            UUID,
            "Lab",
            device.clone(),
            10000,
        )
        .await
        .unwrap();

    // Open via the client against the resolved unique name: the returned fd is
    // the write end, and the deadline is the prepare ttl windowed from prepare.
    let secret = client.open(slot, "connected").await.unwrap();
    assert!(
        secret.deadline() >= prepared_at + std::time::Duration::from_millis(10000)
            && secret.deadline() <= prepared_at + std::time::Duration::from_secs(11),
        "deadline must be prepare + ttl"
    );

    // The daemon's fcntl reports the write end; O_RDONLY is the zero-value mode
    // bit in rustix, so a write-only descriptor reports WRONLY and no RDONLY bit.
    let flags = rustix::fs::fcntl_getfl(&secret.fd).unwrap();
    assert!(flags.contains(rustix::fs::OFlags::WRONLY));

    // The daemon writes the secret and forwards the descriptor; it never reads it.
    let mut writer = fs::File::from(std::os::fd::OwnedFd::from(secret.fd));
    writer.write_all(b"hands-off-write-end").unwrap();
    drop(writer);

    // Run through the client: the broker read the secret from the channel's read
    // end: GetSecrets on the registered agent returns exactly those bytes. The
    // run future borrows `client` until it completes; keep the whole sequence
    // in a block so the borrow ends before the next client call.
    {
        let mut run = client.run(slot, "connected");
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
        )
        .await
        .unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let saved = network_manager::Saved;
        let data: network_manager::Reply = agent
            .call(
                "GetSecrets",
                &(
                    saved.get_settings(),
                    path,
                    SECURITY,
                    Vec::<String>::new(),
                    1u32,
                ),
            )
            .await
            .unwrap();
        assert_eq!(
            data[SECURITY]["psk"].downcast_ref::<&str>().unwrap(),
            "hands-off-write-end"
        );

        // The selected connection reaches ACTIVATED once the device is active.
        let active_state = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2));
        provider
            .connection
            .object_server()
            .at(
                "/a10",
                Active {
                    case: "ok",
                    state: active_state.clone(),
                    observed: std::sync::Arc::new(std::sync::Mutex::new(None)),
                },
            )
            .await
            .unwrap();
        *provider.device.active.lock().unwrap() = Some("/a10");
        response.send(Ok("/a10".try_into().unwrap())).unwrap();

        run.await.unwrap();
    };
    // Run is one-shot: a repeat is refused.
    assert!(client.run(slot, "connected").await.is_err());

    // client.open after the one-shot channel was consumed: the slot is gone,
    // so the broker replies Denied (AuthRequired).
    assert_eq!(
        client.open(slot, "connected").await,
        Err(Failure::AuthRequired)
    );
    // An owner-observation race cannot resurrect a consumed slot: open fails.
}

#[tokio::test]
async fn expiry_fails_run_and_open_after_the_deadline() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let mut client = client::SessionBroker::bind(&daemon, uid, uid)
        .await
        .unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();

    // Expiry while Run waits for Open: the broker answers Unavailable.
    let slot = client
        .prepare("expired", &initiator, UUID, "Lab", device.clone(), 300)
        .await
        .unwrap();
    assert_eq!(
        client.run(slot, "expired").await,
        Err(Failure::ServiceUnavailable)
    );
    // The admission is gone: Open and a repeated Run are denied.
    assert_eq!(
        client.open(slot, "expired").await,
        Err(Failure::AuthRequired)
    );
    assert_eq!(
        client.run(slot, "expired").await,
        Err(Failure::AuthRequired)
    );

    // Expiry before any Run: the admission is dropped and calls are denied.
    let expired = client
        .prepare("expired-2", &initiator, UUID, "Lab", device.clone(), 300)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        client.run(expired, "expired-2").await,
        Err(Failure::AuthRequired)
    );
    assert_eq!(
        client.open(expired, "expired-2").await,
        Err(Failure::AuthRequired)
    );

    // A fresh slot is unaffected by the previous expiry.
    let _fresh = client
        .prepare("fresh", &initiator, UUID, "Lab", device.clone(), 10000)
        .await
        .unwrap();
}

#[tokio::test]
async fn cancel_refuses_late_calls_and_owner_loss_is_detected() {
    let uid = rustix::process::getuid().as_raw();
    let (bus, broker, daemon, _login, _provider) = setup(uid).await;
    register_broker(&broker, uid, bus.address().to_owned()).await;

    let mut client = client::SessionBroker::bind(&daemon, uid, uid)
        .await
        .unwrap();
    let device: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
    let initiator = broker.unique_name().unwrap().as_str().to_owned();
    let slot = client
        .prepare("cancelled", &initiator, UUID, "Lab", device.clone(), 10000)
        .await
        .unwrap();

    client.cancel(slot, "cancelled").await.unwrap();
    tokio::task::yield_now().await;

    // After the permit is removed, calls with its number are Denied.
    assert_eq!(
        client.run(slot, "cancelled").await,
        Err(Failure::AuthRequired)
    );
    // The first Open after cancellation finds the slot still present but the
    // admission cancelled, so the broker denies it and the slot is taken.
    assert_eq!(
        client.open(slot, "cancelled").await,
        Err(Failure::AuthRequired)
    );
    assert_eq!(
        client.open(slot, "cancelled").await,
        Err(Failure::AuthRequired)
    );
    assert_eq!(
        client.cancel(slot, "cancelled").await,
        Err(Failure::AuthRequired)
    );

    // Owner loss of the session well-known name is observed before the next call.
    broker
        .release_name(format!("org.niti.UserSecret1.u{uid}"))
        .await
        .unwrap();
    assert_eq!(
        client
            .prepare("after-loss", &initiator, UUID, "Lab", device.clone(), 10000)
            .await,
        Err(Failure::AuthRequired)
    );
}
