use futures::future::BoxFuture;
use niti_secrets::{
    machine::{Bindings, Broker, Recipient, Store, WifiTarget, WIFI_INTERFACE, WIFI_PATH},
    Failure,
};
use std::{
    collections::HashMap,
    fs::{self, File, Permissions},
    mem::MaybeUninit,
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
    time::Duration,
};
use rustix::{
    fd::OwnedFd,
    fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags},
    io::Errno,
};
use tokio::sync::Notify;
use zbus::{connection::Builder, interface, Connection, OwnedObjectPath, Proxy};

const NM: &str = "org.freedesktop.NetworkManager";
const PROFILE: &str = "/org/freedesktop/NetworkManager/Settings/4";
const PROFILE_OTHER: &str = "/org/freedesktop/NetworkManager/Settings/5";
const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";
const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/2";
const DAEMON: &str = "org.niti.v1";
const DENIED: &str = "org.niti.MachineSecret1.Error.Denied";
const UNAVAILABLE: &str = "org.niti.MachineSecret1.Error.Unavailable";
const WIFI_DENIED: &str = "org.niti.MachineWifi1.Error.Denied";
const WIFI_UNAVAILABLE: &str = "org.niti.MachineWifi1.Error.Unavailable";
const BUSY: &str = "org.niti.MachineWifi1.Error.Busy";
const TTL: u64 = 60_000;
const MARKER: [u8; 16] = [7; 16];

struct Access {
    path: PathBuf,
    fd: Mutex<OwnedFd>,
}

impl Access {
    fn new(path: &Path) -> Self {
        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .expect("inotify_init1 failed");
        inotify::add_watch(&fd, path, WatchFlags::ACCESS).expect("inotify_add_watch failed");
        Self { path: path.to_owned(), fd: Mutex::new(fd) }
    }

    fn reset(&self) {
        let mut fd = self.fd.lock().unwrap();
        *fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .expect("inotify_init1 failed");
        inotify::add_watch(&*fd, &self.path, WatchFlags::ACCESS)
            .expect("inotify_add_watch failed");
    }

    fn read(&self) -> bool {
        let fd = self.fd.lock().unwrap();
        let mut buffer = [MaybeUninit::uninit(); 1024];
        let mut reader = inotify::Reader::new(&*fd, &mut buffer);
        let mut read = false;
        loop {
            match reader.next() {
                Ok(event) => {
                    assert!(
                        !event.events().contains(ReadFlags::QUEUE_OVERFLOW),
                        "inotify queue overflow while observing {}",
                        self.path.display()
                    );
                    assert!(
                        !event.events().contains(ReadFlags::IGNORED),
                        "inotify watch unexpectedly removed for {}",
                        self.path.display()
                    );
                    read |= event.events().contains(ReadFlags::ACCESS);
                }
                Err(Errno::AGAIN) => return read,
                Err(error) => panic!(
                    "inotify read failed while observing {}: {error}",
                    self.path.display()
                ),
            }
        }
    }
}

struct Bus {
    _dir: tempfile::TempDir,
    child: Child,
    address: String,
}

impl Bus {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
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
        let child = Command::new("dbus-daemon")
            .args(["--config-file=bus.conf", "--nofork", "--print-address"])
            .current_dir(dir.path())
            .env_clear()
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut bus = Self {
            _dir: dir,
            child,
            address,
        };
        let mut line = String::new();
        BufReader::new(bus.child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.starts_with(&bus.address));
        bus
    }

    async fn connect(&self) -> Connection {
        Builder::address(self.address.as_str())
            .build()
            .await
            .unwrap()
    }

    async fn broker_connection(&self) -> Connection {
        // Start dispatch before the first Prepare can race a newly registered object server.
        Builder::address(self.address.as_str())
            .serve_at("/", zbus::fdo::ObjectManager)
            .build()
            .await
            .unwrap()
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.child.wait().unwrap();
    }
}

#[derive(Default)]
struct Gate {
    hold: AtomicBool,
    entered: Notify,
    resume: Notify,
    eap: AtomicBool,
    vpn: AtomicBool,
    changed: AtomicBool,
    settings: AtomicUsize,
    lookups: AtomicUsize,
}

struct Manager(Arc<Gate>);

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl Manager {
    fn get_connection_by_uuid(&self, uuid: &str) -> OwnedObjectPath {
        assert_eq!(uuid, UUID);
        self.0.lookups.fetch_add(1, SeqCst);
        PROFILE.try_into().unwrap()
    }
}

struct Profile(Arc<Gate>);

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Profile {
    async fn get_settings(&self) -> HashMap<String, HashMap<String, zbus::OwnedVariant>> {
        self.0.settings.fetch_add(1, SeqCst);
        if self.0.hold.swap(false, SeqCst) {
            self.0.entered.notify_one();
            self.0.resume.notified().await;
        }
        let key = if self.0.eap.load(SeqCst) {
            "wpa-eap"
        } else {
            "wpa-psk"
        };
        let text = |s: &'static str| zbus::OwnedVariant::from(zbus::Str::from(s));
        let kind = if self.0.vpn.load(SeqCst) {
            "vpn"
        } else {
            "802-11-wireless"
        };
        let uuid = if self.0.changed.load(SeqCst) {
            "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c65"
        } else {
            UUID
        };
        let mut ssid = zbus::Array::new(&zbus::Signature::from_bytes(b"y").unwrap());
        for byte in b"Lab" {
            ssid.append(zbus::Variant::from(*byte)).unwrap();
        }
        HashMap::from([
            (
                "connection".into(),
                HashMap::from([
                    ("uuid".into(), text(uuid)),
                    ("type".into(), text(kind)),
                ]),
            ),
            (
                "802-11-wireless".into(),
                HashMap::from([("ssid".into(), zbus::OwnedVariant::try_from(ssid).unwrap())]),
            ),
            (
                "802-11-wireless-security".into(),
                HashMap::from([("key-mgmt".into(), text(key))]),
            ),
        ])
    }
}

struct Device;

#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl Device {
    #[zbus(property)]
    fn interface(&self) -> &str {
        "wlan0"
    }
}

struct Client<'a> {
    wifi: Proxy<'a>,
    secret: Proxy<'a>,
}

impl<'a> Client<'a> {
    async fn new(bus: &'a Connection, broker: &'a Connection) -> Self {
        let owner = broker.unique_name().unwrap().as_str();
        let wifi = Proxy::new(
            bus,
            owner,
            "/org/niti/MachineWifi1",
            "org.niti.MachineWifi1",
        )
        .await
        .unwrap();
        let secret = Proxy::new(
            bus,
            owner,
            "/org/niti/MachineSecret1",
            "org.niti.MachineSecret1",
        )
        .await
        .unwrap();
        Self { wifi, secret }
    }

    async fn prepare(&self, ssid: &[u8]) -> zbus::Result<u64> {
        let initiator = self.wifi.connection().unique_name().unwrap().as_str();
        self.prepare_for(initiator, ssid).await
    }

    async fn prepare_for(&self, initiator: &str, ssid: &[u8]) -> zbus::Result<u64> {
        let device = OwnedObjectPath::try_from(DEVICE).unwrap();
        let message = self
            .wifi
            .call_method("Prepare", &("connect", initiator, UUID, ssid, device, TTL))
            .await?;
        check_reply(&message);
        message.body().deserialize()
    }

    async fn cancel(&self, slot: u64, id: &str) -> zbus::Result<()> {
        let message = self.wifi.call_method("Cancel", &(slot, id)).await?;
        check_reply(&message);
        message.body().deserialize()
    }

    async fn apply(&self, slot: u64, id: &str) -> zbus::Result<()> {
        let message = self.secret.call_method("Apply", &(slot, id)).await?;
        check_reply(&message);
        message.body().deserialize()
    }
}

fn check_reply(message: &zbus::Message) {
    assert!(message.data().fds().is_empty());
    assert!(!message.data().bytes().windows(MARKER.len()).any(|w| w == MARKER));
}

fn expect_error<T>(reply: zbus::Result<T>, expected: &str) {
    let Err(zbus::Error::MethodError(name, _, message)) = reply else {
        panic!("expected {expected}");
    };
    assert_eq!(name.as_str(), expected);
    check_reply(&message);
    assert!(message.body().deserialize::<String>().unwrap().is_empty());
}

struct Fixture {
    bus: Bus,
    daemon: Connection,
    other: Connection,
    broker: Connection,
    _nm: Connection,
    gate: Arc<Gate>,
    dir: tempfile::TempDir,
    path: PathBuf,
    access: Access,
    count: Arc<AtomicUsize>,
    service: Option<Arc<Broker>>,
}

fn bindings() -> Bindings {
    Bindings::parse(format!("{UUID}\t4c6162\twlan0\t{}\n", "ab".repeat(32)).as_bytes()).unwrap()
}

async fn setup() -> Fixture {
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    setup_with(count, move |_, _| {
        if calls.fetch_add(1, SeqCst) == 0 {
            Ok(())
        } else {
            Err(Failure::Cancelled)
        }
    })
    .await
}

async fn setup_with_async(
    count: Arc<AtomicUsize>,
    recipient: impl Recipient + Send + Sync + 'static,
) -> Fixture {
    let bus = Bus::start();
    let daemon = bus.connect().await;
    let other = bus.connect().await;
    let broker_connection = bus.broker_connection().await;
    let nm = bus.connect().await;
    let gate = Arc::new(Gate::default());
    daemon.request_name(DAEMON).await.unwrap();
    nm.request_name(NM).await.unwrap();
    nm.object_server()
        .at("/org/freedesktop/NetworkManager/Settings", Manager(gate.clone()))
        .await
        .unwrap();
    nm.object_server()
        .at(PROFILE, Profile(gate.clone()))
        .await
        .unwrap();
    nm.object_server().at(DEVICE, Device).await.unwrap();
    let provider_uid = rustix::process::geteuid().as_raw();
    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let reference = "ab".repeat(32);
    let path = dir.path().join(format!("niti.wifi-psk.{reference}"));
    fs::write(&path, MARKER).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
    let access = Access::new(&path);
    let service = Broker::register_wifi_async(
        &broker_connection,
        provider_uid,
        Store::new(File::open(dir.path()).unwrap()).unwrap(),
        bindings(),
        provider_uid,
        recipient,
    )
    .await
    .unwrap();
    Fixture {
        bus,
        daemon,
        other,
        broker: broker_connection,
        _nm: nm,
        gate,
        dir,
        path,
        access,
        count,
        service: Some(service),
    }
}

async fn setup_with(
    count: Arc<AtomicUsize>,
    recipient: impl Fn(&WifiTarget, &[u8]) -> Result<(), Failure> + Send + Sync + 'static,
) -> Fixture {
    let bus = Bus::start();
    let daemon = bus.connect().await;
    let other = bus.connect().await;
    let broker = bus.broker_connection().await;
    let nm = bus.connect().await;
    let gate = Arc::new(Gate::default());
    daemon.request_name(DAEMON).await.unwrap();
    nm.request_name(NM).await.unwrap();
    nm.object_server()
        .at("/org/freedesktop/NetworkManager/Settings", Manager(gate.clone()))
        .await
        .unwrap();
    nm.object_server()
        .at(PROFILE, Profile(gate.clone()))
        .await
        .unwrap();
    nm.object_server().at(DEVICE, Device).await.unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let reference = "ab".repeat(32);
    let path = dir.path().join(format!("niti.wifi-psk.{reference}"));
    fs::write(&path, MARKER).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
    let access = Access::new(&path);
    let service = Broker::register_wifi(
        &broker,
        uid,
        Store::new(File::open(dir.path()).unwrap()).unwrap(),
        bindings(),
        uid,
        move |target, value| {
            assert_eq!(target.profile.as_str(), PROFILE);
            assert_eq!(target.device.as_str(), DEVICE);
            assert_eq!(target.interface, "wlan0");
            assert_eq!(target.uuid, UUID);
            assert_eq!(target.ssid, b"Lab");
            assert!(value == MARKER);
            recipient(target, value)
        },
    )
    .await
    .unwrap();
    Fixture {
        bus,
        daemon,
        other,
        broker,
        _nm: nm,
        gate,
        dir,
        path,
        access,
        count,
        service: Some(service),
    }
}

#[tokio::test]
async fn invalid_identities_and_profiles_do_not_read_credentials() {
    let f = setup().await;
    let uid = rustix::process::geteuid().as_raw();
    let wrong = uid.wrapping_add(1);
    for (daemon, provider, expected) in [(wrong, uid, WIFI_DENIED), (uid, wrong, WIFI_UNAVAILABLE)] {
        let broker = f.bus.broker_connection().await;
        let _service = Broker::register_wifi(
            &broker,
            daemon,
            Store::new(File::open(f.dir.path()).unwrap()).unwrap(),
            bindings(),
            provider,
            |_, _| panic!("invalid UID"),
        )
        .await
        .unwrap();
        let client = Client::new(&f.daemon, &broker).await;
        let reply = tokio::time::timeout(Duration::from_secs(5), client.prepare(b"Lab"))
            .await
            .expect("broker did not answer the initial Prepare");
        expect_error(reply, expected);
    }
    let owner = Client::new(&f.daemon, &f.broker).await;
    expect_error(owner.prepare(b"L\0b").await, WIFI_UNAVAILABLE);
    assert_eq!(f.gate.lookups.load(SeqCst), 0);
    for mode in [&f.gate.eap, &f.gate.vpn] {
        mode.store(true, SeqCst);
        expect_error(owner.prepare(b"Lab").await, WIFI_UNAVAILABLE);
        mode.store(false, SeqCst);
    }
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.gate.changed.store(true, SeqCst);
    expect_error(owner.apply(slot, "connect").await, UNAVAILABLE);
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert!(!f.access.read());
    assert_eq!(f.count.load(SeqCst), 0);
}

#[tokio::test]
async fn directory_exposed_after_registration_blocks_both_preflight_and_read() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let mode = |bits| fs::set_permissions(f.dir.path(), Permissions::from_mode(bits)).unwrap();
    mode(0o750);
    expect_error(owner.prepare(b"Lab").await, WIFI_UNAVAILABLE);
    mode(0o700);
    let slot = owner.prepare(b"Lab").await.unwrap();
    mode(0o750);
    expect_error(owner.apply(slot, "connect").await, UNAVAILABLE);
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert!(!f.access.read());
    assert_eq!(f.count.load(SeqCst), 0);
}

#[tokio::test]
async fn only_the_continuous_daemon_owner_can_apply_the_bound_psk_once() {
    let mut f = setup().await;
    let Fixture { daemon, broker, other, path, access, gate, count, service, .. } = &mut f;
    let owner = Client::new(daemon, broker).await;
    let stranger = Client::new(other, broker).await;
    expect_error(stranger.prepare(b"Lab").await, WIFI_DENIED);
    fs::remove_file(&path).unwrap();
    expect_error(owner.prepare(b"Lab").await, WIFI_UNAVAILABLE);
    fs::write(&path, MARKER).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
    access.reset();
    expect_error(owner.prepare(b"lab").await, WIFI_UNAVAILABLE);

    let slot = owner.prepare(b"Lab").await.unwrap();
    assert_eq!(count.load(SeqCst), 0);
    expect_error(owner.prepare(b"Lab").await, BUSY);
    expect_error(stranger.apply(slot, "connect").await, DENIED);
    expect_error(owner.apply(slot, "other").await, DENIED);
    expect_error(stranger.cancel(slot, "connect").await, WIFI_DENIED);
    expect_error(owner.cancel(slot, "other").await, WIFI_DENIED);
    assert!(!access.read());
    owner.apply(slot, "connect").await.unwrap();
    assert!(access.read());
    assert_eq!(count.load(SeqCst), 1);
    expect_error(owner.apply(slot, "connect").await, DENIED);
    let next = owner.prepare(b"Lab").await.unwrap();
    assert_ne!(next, slot);
    expect_error(owner.apply(next, "connect").await, UNAVAILABLE);
    expect_error(owner.apply(next, "connect").await, DENIED);
    access.reset();

    let slot = owner.prepare(b"Lab").await.unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    expect_error(owner.apply(slot, "connect").await, UNAVAILABLE);
    fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
    let slot = owner.prepare(b"Lab").await.unwrap();
    owner.cancel(slot, "connect").await.unwrap();
    expect_error(owner.cancel(slot, "connect").await, WIFI_DENIED);
    expect_error(owner.apply(slot, "connect").await, DENIED);

    let slot = owner.prepare(b"Lab").await.unwrap();
    daemon.release_name(DAEMON).await.unwrap();
    daemon.request_name(DAEMON).await.unwrap();
    expect_error(owner.apply(slot, "connect").await, DENIED);
    for cause in ["cancel", "expire", "owner", "drop"] {
        let slot = owner.prepare(b"Lab").await.unwrap();
        gate.hold.store(true, SeqCst);
        let apply = owner.apply(slot, "connect");
        tokio::pin!(apply);
        tokio::select! {
            _ = gate.entered.notified() => (),
            _ = &mut apply => panic!("Apply did not wait for provider validation"),
        }
        match cause {
            "cancel" => owner.cancel(slot, "connect").await.unwrap(),
            "expire" => {
                tokio::time::pause();
                tokio::time::advance(Duration::from_millis(TTL)).await;
                tokio::time::resume();
            }
            "owner" => {
                daemon.release_name(DAEMON).await.unwrap();
                daemon.request_name(DAEMON).await.unwrap();
            }
            _ => drop(service.take()),
        }
        let reply = tokio::time::timeout(Duration::from_secs(5), apply)
            .await
            .unwrap();
        gate.resume.notify_one();
        expect_error(reply, DENIED);
        expect_error(owner.apply(slot, "connect").await, DENIED);
        assert!(!access.read());
    }
    assert_eq!(count.load(SeqCst), 2);
}

#[tokio::test]
async fn only_live_unique_names_can_be_initiators() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    for name in [DAEMON, "org.freedesktop.DBus", ":1.999999"] {
        expect_error(owner.prepare_for(name, b"Lab").await, WIFI_DENIED);
    }
    assert_eq!(f.gate.lookups.load(SeqCst), 0);
}

#[tokio::test]
async fn preparing_reserves_only_the_requesting_initiator() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let first = f.other.unique_name().unwrap().as_str();
    let another = f.bus.connect().await;
    let second = another.unique_name().unwrap().as_str();
    f.gate.hold.store(true, SeqCst);
    let prepare = owner.prepare_for(first, b"Lab");
    tokio::pin!(prepare);
    tokio::select! {
        _ = f.gate.entered.notified() => (),
        _ = &mut prepare => panic!("Prepare did not wait for validation"),
    }
    expect_error(owner.prepare_for(first, b"Lab").await, BUSY);
    assert_eq!(f.gate.settings.load(SeqCst), 1);
    let independent = owner.prepare_for(second, b"Lab").await.unwrap();
    f.gate.resume.notify_one();
    let original = prepare.await.unwrap();
    assert_ne!(original, independent);
    owner.cancel(independent, "connect").await.unwrap();
    expect_error(owner.prepare_for(first, b"Lab").await, BUSY);
    let replacement = owner.prepare_for(second, b"Lab").await.unwrap();
    expect_error(owner.apply(independent, "connect").await, DENIED);
    owner.apply(original, "connect").await.unwrap();
    expect_error(owner.prepare_for(second, b"Lab").await, BUSY);
    owner.cancel(replacement, "connect").await.unwrap();
}

#[tokio::test]
async fn pending_prepare_cannot_publish_after_expiry_owner_loss_or_drop() {
    let mut f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    for cause in ["expire", "owner", "client", "drop"] {
        let client = f.bus.connect().await;
        let name = client.unique_name().unwrap().as_str().to_owned();
        f.gate.hold.store(true, SeqCst);
        let prepare = owner.prepare_for(&name, b"Lab");
        tokio::pin!(prepare);
        tokio::select! {
            _ = f.gate.entered.notified() => (),
            _ = &mut prepare => panic!("Prepare did not wait for validation"),
        }
        match cause {
            "expire" => {
                tokio::time::pause();
                tokio::time::advance(Duration::from_millis(TTL)).await;
                tokio::time::resume();
            }
            "owner" => {
                f.daemon.release_name(DAEMON).await.unwrap();
                f.daemon.request_name(DAEMON).await.unwrap();
            }
            "client" => client.close().await.unwrap(),
            _ => drop(f.service.take()),
        }
        let reply = tokio::time::timeout(Duration::from_secs(5), prepare)
            .await
            .unwrap();
        f.gate.resume.notify_one();
        expect_error(reply, WIFI_DENIED);
        if f.service.is_some() && cause != "client" {
            let slot = owner.prepare_for(&name, b"Lab").await.unwrap();
            owner.cancel(slot, "connect").await.unwrap();
        }
        assert!(!f.access.read());
    }
}

#[test]
fn cancellation_reaches_the_already_queued_read_worker() {
    let queued = Arc::new(Notify::new());
    let entered = queued.clone();
    let armed = Arc::new(AtomicBool::new(false));
    let hold = armed.clone();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .on_thread_start(move || {
            if hold.load(SeqCst) {
                entered.notify_one();
                let _ = wait.lock().unwrap().recv();
            }
        })
        .build()
        .unwrap();
    let (_dir, _path, access, count) = runtime.block_on(async move {
        let f = setup().await;
        let owner = Client::new(&f.daemon, &f.broker).await;
        let slot = owner.prepare(b"Lab").await.unwrap();
        // Occupy the preflight worker so Apply must start a second worker.
        let (started, ready) = tokio::sync::oneshot::channel();
        let (free, blocked) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = blocked.blocking_recv();
        });
        ready.await.unwrap();
        armed.store(true, SeqCst);
        let apply = owner.apply(slot, "connect");
        tokio::pin!(apply);
        tokio::select! {
            _ = &mut apply => panic!("Apply did not queue a read"),
            result = tokio::time::timeout(Duration::from_secs(5), queued.notified()) => result.unwrap(),
        }
        assert_eq!(f.gate.settings.load(SeqCst), 2);
        owner.cancel(slot, "connect").await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), apply)
            .await
            .unwrap();
        expect_error(reply, DENIED);
        expect_error(owner.apply(slot, "connect").await, DENIED);
        drop(release);
        drop(free);
        (f.dir, f.path, f.access, f.count)
    });
    drop(runtime);
    assert!(!access.read());
    assert_eq!(count.load(SeqCst), 0);
}

fn blocked_recipient(
    count: Arc<AtomicUsize>,
) -> (BlockedRecipient, Arc<Notify>, Arc<Notify>, Arc<AtomicUsize>) {
    let entered = Arc::new(Notify::new());
    let block = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicUsize::new(0));
    let recipient = BlockedRecipient {
        entered: entered.clone(),
        block: block.clone(),
        count: count.clone(),
        dropped: dropped.clone(),
    };
    (recipient, entered, block, dropped)
}

/// A recipient whose disclosure future resolves immediately with a
/// provider error, so the handoff failure is the Apply outcome.
struct FailingRecipient {
    count: Arc<AtomicUsize>,
}

fn failing_recipient(count: Arc<AtomicUsize>) -> FailingRecipient {
    FailingRecipient { count }
}

/// Acknowledges the disposal of one disclosure future. Incremented exactly
/// once when the future returned by `disclose` is dropped — whether it
/// completed or was cancelled — so it is deterministic, response-time
/// evidence that a pending recipient future stopped existing, instead of a
/// settled window that merely failed to observe a completion.
struct DropAck(Arc<AtomicUsize>);

impl Drop for DropAck {
    fn drop(&mut self) {
        self.0.fetch_add(1, SeqCst);
    }
}

struct BlockedRecipient {
    entered: Arc<Notify>,
    block: Arc<Notify>,
    count: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

impl Recipient for BlockedRecipient {
    fn disclose<'a>(&self, target: &'a WifiTarget, value: &'a [u8]) -> BoxFuture<'a, Result<(), Failure>> {
        assert_eq!(target.profile.as_str(), PROFILE);
        assert_eq!(target.device.as_str(), DEVICE);
        assert_eq!(target.interface, "wlan0");
        assert_eq!(target.uuid, UUID);
        assert_eq!(target.ssid, b"Lab");
        let entered = Arc::clone(&self.entered);
        let block = Arc::clone(&self.block);
        let count = Arc::clone(&self.count);
        let dropped = Arc::clone(&self.dropped);
        Box::pin(async move {
            entered.notify_one();
            // Arm the drop acknowledgement only once the recipient future is
            // genuinely pending: a disclosure that never reached the gate
            // produces none, so a response-time observation cannot be
            // satisfied by an unentered future. The armed guard fires exactly
            // once, on completion or cancellation alike, and carries no
            // marker bytes.
            let ack = DropAck(dropped);
            block.notified().await;
            // The marker is read on the far side of a real suspension: the
            // future genuinely borrows the prepared value across the await,
            // which is the lifetime bound the disclosure contract relies on,
            // and the marker itself never leaves this future.
            assert!(value == MARKER);
            count.fetch_add(1, SeqCst);
            drop(ack);
            Ok(())
        })
    }
}

impl Recipient for FailingRecipient {
    fn disclose<'a>(&self, target: &'a WifiTarget, value: &'a [u8]) -> BoxFuture<'a, Result<(), Failure>> {
        assert_eq!(target.profile.as_str(), PROFILE);
        assert_eq!(target.device.as_str(), DEVICE);
        assert_eq!(target.interface, "wlan0");
        assert_eq!(target.uuid, UUID);
        assert_eq!(target.ssid, b"Lab");
        assert!(value == MARKER);
        let count = Arc::clone(&self.count);
        Box::pin(async move {
            count.fetch_add(1, SeqCst);
            Err(Failure::ServiceUnavailable)
        })
    }
}

/// Apply must not answer until the recipient future has actually completed:
/// a pending recipient future holds Apply, and while the gate holds it the
/// drop acknowledgement stays unarmed — the response-time observation proves
/// the future was still alive, not a settled window. Releasing the blocker
/// is the causal gate; the recipient future borrows the prepared value.
#[tokio::test]
async fn apply_awaits_the_actual_recipient_future() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    // While the gate holds the recipient pending, the disclosure future is
    // still alive and Apply has not answered: neither the drop
    // acknowledgement nor the completion evidence has fired, and the
    // observation is taken at the gate rather than across a settled window.
    assert_eq!(dropped.load(SeqCst), 0, "the pending recipient future was dropped before the gate was released");
    assert_eq!(f.count.load(SeqCst), 0);
    block.notify_one();
    let reply = tokio::time::timeout(Duration::from_secs(5), apply).await.unwrap().unwrap();
    assert_eq!(reply, ());
    assert_eq!(dropped.load(SeqCst), 1, "the recipient future was not dropped when Apply answered");
    assert_eq!(f.count.load(SeqCst), 1);
    assert!(f.access.read());
}

/// The recipient future's own failure is the Apply outcome: Unavailable, and
/// the one-shot slot stays consumed so the replay is Denied. The value was
/// read (disclosure was attempted) but never returned to the caller.
#[tokio::test]
async fn recipient_future_failure_is_observed_and_consumes_the_slot() {
    let count = Arc::new(AtomicUsize::new(0));
    let recipient = failing_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    expect_error(owner.apply(slot, "connect").await, UNAVAILABLE);
    assert_eq!(f.count.load(SeqCst), 1);
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert!(f.access.read());
}

/// Revocation decided while the recipient future is pending wins before
/// disclosure and no detached task may complete it later: dropping the
/// disclosure future is the only cancellation, the drop acknowledgement is
/// observable together with the Denied response, and releasing the blocker
/// afterwards must not deliver a late completion; the slot still refuses
/// replay.
#[tokio::test]
async fn cancellation_drops_the_pending_recipient_future_without_late_completion() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    owner.cancel(slot, "connect").await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), &mut apply).await.unwrap();
    expect_error(reply, DENIED);
    assert_eq!(dropped.load(SeqCst), 1, "the pending recipient future was not dropped before Apply answered");
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a dropped recipient future completed after the gate was released");
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 0);
}

/// The original Prepare deadline, observed while the recipient future is
/// pending, denies success; the drop acknowledgement is observable together
/// with the Denied response, the dropped recipient future completes nothing
/// after release, and the consumed slot still refuses replay.
#[tokio::test]
async fn expiry_drops_the_pending_recipient_future_without_late_completion() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(TTL)).await;
    tokio::time::resume();
    let reply = tokio::time::timeout(Duration::from_secs(5), &mut apply).await.unwrap();
    expect_error(reply, DENIED);
    assert_eq!(dropped.load(SeqCst), 1, "the pending recipient future was not dropped before Apply answered");
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a dropped recipient future completed after the gate was released");
    expect_error(owner.apply(slot, "connect").await, DENIED);
}

/// Daemon owner loss while the recipient future is pending denies success;
/// the drop acknowledgement is observable together with the Denied response,
/// no late completion after release; replay is Denied.
#[tokio::test]
async fn daemon_owner_loss_drops_the_pending_recipient_future() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    f.daemon.release_name(DAEMON).await.unwrap();
    f.daemon.request_name(DAEMON).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), &mut apply).await.unwrap();
    expect_error(reply, DENIED);
    assert_eq!(dropped.load(SeqCst), 1, "the pending recipient future was not dropped before Apply answered");
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a dropped recipient future completed after the gate was released");
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 0);
}

/// NM well-known owner loss and reacquire by the same unique name while the
/// recipient future is pending: the continuous NM ownership watch armed
/// before resolution resolves the admission immediately, the drop
/// acknowledgement is observable together with the Denied response, the
/// recipient future is dropped with no late completion, and replay is Denied.
#[tokio::test]
async fn nm_owner_loss_and_same_name_reacquire_drops_the_pending_recipient_future() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    f._nm.release_name(NM).await.unwrap();
    f._nm.request_name(NM).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), &mut apply).await.unwrap();
    expect_error(reply, DENIED);
    assert_eq!(dropped.load(SeqCst), 1, "the pending recipient future was not dropped before Apply answered");
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a dropped recipient future completed after the gate was released");
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 0);
}

/// Initiator loss (unique-name disconnect) while the recipient future is
/// pending denies success; the drop acknowledgement is observable together
/// with the Denied response, no late completion after release, replay Denied.
#[tokio::test]
async fn initiator_loss_drops_the_pending_recipient_future() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let initiator = f.bus.connect().await;
    let initiator_name = initiator.unique_name().unwrap().as_str().to_owned();
    let slot = owner.prepare_for(&initiator_name, b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    initiator.close().await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), &mut apply).await.unwrap();
    expect_error(reply, DENIED);
    assert_eq!(dropped.load(SeqCst), 1, "the pending recipient future was not dropped before Apply answered");
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a dropped recipient future completed after the gate was released");
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 0);
}

/// An `org.freedesktop.NetworkManager.Settings.Connection.Updated` event for
/// the admitted profile between the Prepare snapshot and the Apply snapshot
/// invalidates the grant before credential disclosure: the Apply-time verify
/// reads the changed settings and answers Unavailable, the disclosure future
/// is never created (drop acknowledgement and completion evidence stay at
/// zero), the credential is never read, and the consumed slot still refuses
/// replay.
#[tokio::test]
async fn settings_update_between_snapshots_invalidates_grant_before_disclosure() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, _entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    // From now on the settings object reports different content: the profile
    // was Updated between the two snapshots.
    f.gate.changed.store(true, SeqCst);
    let apply = owner.apply(slot, "connect");
    let reply = tokio::time::timeout(Duration::from_secs(5), apply).await.unwrap();
    expect_error(reply, UNAVAILABLE);
    assert_eq!(f.gate.settings.load(SeqCst), 2, "both snapshots read the settings object");
    assert_eq!(dropped.load(SeqCst), 0, "the disclosure future was never created");
    assert_eq!(f.count.load(SeqCst), 0, "the recipient never ran");
    assert!(!f.access.read(), "no credential was read before the grant was invalidated");
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "the unreleased disclosure future stays uncompleted");
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 0);
}

async fn emit_settings_signal(bus: &Connection, path: &str, member: &str) {
    bus.emit_signal(
        None::<&str>,
        path,
        "org.freedesktop.NetworkManager.Settings.Connection",
        member,
        &(),
    )
    .await
    .unwrap();
}

/// Harmless, side-effect-free success round trip to the broker's actual
/// unique name: the zbus object server answers `org.freedesktop.DBus.Peer.Ping`
/// on any path (D-Bus spec), so the reply proves the broker's read loop
/// finished processing everything this connection sent before the call —
/// the causal delivery proof for the signal emitted just before it.
async fn broker_ping_roundtrip(bus: &Connection, broker: &Connection) {
    let unique = broker.unique_name().unwrap();
    let ping = Proxy::new(bus, unique.as_str(), "/", "org.freedesktop.DBus.Peer")
        .await
        .unwrap();
    ping.call_method("Ping", &()).await.unwrap();
}

/// An `Updated` signal for the admitted profile, queued while Apply's
/// GetSettings verification is held at the fixture gate (after Prepare,
/// before disclosure) and followed by a broker round trip while the gate
/// still holds: only the signal can revoke (the settings content is restored
/// and the TTL is 60s), so Apply must answer Denied *before* the gate is
/// released — no credential read, no recipient, no replay.
#[tokio::test]
async fn profile_updated_signal_queued_during_verification_revokes_grant_even_with_restored_settings() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    // Apply-time verification starts but cannot finish: its GetSettings is
    // held at the fixture gate. Pin does not poll — drive `apply` against the
    // gate's enter notifier, failing on any premature response, and bound the
    // gate wait by the 5s failure deadline.
    f.gate.hold.store(true, SeqCst);
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    let reached_gate = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = f.gate.entered.notified() => true,
            _ = &mut apply => false,
        }
    })
    .await
    .expect("Apply never reached the gated GetSettings");
    assert!(reached_gate, "Apply answered before verification reached the gated GetSettings");
    // The select runs with the gate held; restore the settings content and
    // queue the profile's `Updated` signal on the connection that owns NM —
    // the only sender the admission's signal watch is bound to.
    f.gate.changed.store(true, SeqCst);
    emit_settings_signal(&f._nm, PROFILE, "Updated").await;
    f.gate.changed.store(false, SeqCst);
    broker_ping_roundtrip(&f._nm, &f.broker).await;
    // Causal, no sleeps: the gate still holds GetSettings through the Denied
    // arrival (resume happens only after), the 5s timeout is far below the
    // 60s TTL, and no owner loss/disconnect/expiry happens, so a Denied reply
    // here is only possible through the signal's invalidation being consumed
    // by Apply's select before disclosure could proceed.
    let reply = tokio::time::timeout(Duration::from_secs(5), &mut apply).await.unwrap();
    expect_error(reply, DENIED);
    // Releasing the gate afterwards must change nothing: the slot was
    // already consumed by the Denied reply.
    f.gate.resume.notify_one();
    assert!(!f.access.read(), "no credential was read before the grant was revoked by the signal");
    assert_eq!(f.count.load(SeqCst), 0, "the recipient never ran");
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 0);
}

/// A `Removed` signal for the admitted profile while the recipient future is
/// pending: the Denied reply is the causal proof — with the recipient held
/// at its gate and the 5s timeout far below the 60s TTL, no arm can resolve
/// other than the signal's invalidation. The drop acknowledgement must be
/// observable at the response; releasing the blocker afterwards delivers no
/// late completion, and the consumed slot refuses replay.
#[tokio::test]
async fn profile_removed_signal_drops_pending_recipient_before_response() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    // The selected profile is Removed on the owning fixture connection while
    // the recipient future is held pending; the broker round trip after the
    // emit proves delivery before the reply is awaited.
    emit_settings_signal(&f._nm, PROFILE, "Removed").await;
    broker_ping_roundtrip(&f._nm, &f.broker).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), &mut apply).await.unwrap();
    expect_error(reply, DENIED);
    assert_eq!(dropped.load(SeqCst), 1, "the pending recipient future was not dropped before Apply answered");
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a dropped recipient future completed after the gate was released");
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 0);
}

/// `Updated`/`Removed` on an unrelated path, and on the admitted path from a
/// foreign sender, must not revoke a pending admission: delivery of each
/// emit is proven by a successful harmless round trip to the broker's actual
/// unique name on the emitting connection before the recipient is released —
/// the live Apply still resolves Ok on release with one completion and the
/// drop acknowledgement at the response, and the consumed slot refuses replay.
#[tokio::test]
async fn unrelated_path_and_foreign_sender_signals_do_not_revoke_pending_admission() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    let apply = owner.apply(slot, "connect");
    tokio::pin!(apply);
    tokio::select! {
        _ = entered.notified() => (),
        _ = &mut apply => panic!("Apply answered before the recipient future was reached"),
    }
    // The rightful NM owner emits both members on the unrelated path; the
    // broker round trip after the emits proves they were delivered.
    emit_settings_signal(&f._nm, PROFILE_OTHER, "Updated").await;
    emit_settings_signal(&f._nm, PROFILE_OTHER, "Removed").await;
    broker_ping_roundtrip(&f._nm, &f.broker).await;
    // A different sender emits both members on the admitted path; its own
    // broker round trip proves delivery before the recipient is released.
    emit_settings_signal(&f.other, PROFILE, "Updated").await;
    emit_settings_signal(&f.other, PROFILE, "Removed").await;
    broker_ping_roundtrip(&f.other, &f.broker).await;
    // The live admission survived every signal: release its gate. The reply
    // is the causal barrier — no sleeps.
    block.notify_one();
    let reply = tokio::time::timeout(Duration::from_secs(5), apply).await.unwrap().unwrap();
    assert_eq!(reply, ());
    assert_eq!(dropped.load(SeqCst), 1, "the pending recipient future was not dropped when Apply answered");
    assert_eq!(f.count.load(SeqCst), 1);
    assert!(f.access.read());
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert_eq!(f.count.load(SeqCst), 1);
}
