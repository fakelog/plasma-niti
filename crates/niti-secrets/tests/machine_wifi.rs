use futures::{future::BoxFuture, StreamExt};
use niti_secrets::{
    machine::{Bindings, Broker, Recipient, Store, WifiTarget, WIFI_INTERFACE, WIFI_PATH},
    Failure,
};
use rustix::{
    fd::OwnedFd,
    fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags},
    io::Errno,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    fs::{self, File, Permissions},
    io::{Read, Write},
    mem::MaybeUninit,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::Notify;
use zbus::{connection::Builder, interface, Connection, OwnedObjectPath, Proxy};

// Per-run canary harness for the MED-126 leak regression below. It mirrors
// `crates/niti-daemon/tests/common/leaks.rs` lines 11-75 (re-exec the current
// test binary as a single isolated child, feed the canary on stdin — never
// argv/env — capture stdout/stderr, scan them plus a fixture tree), with one
// addition this contour needs: the only legitimate holder of the canary is
// the designated private credential file. The isolated child scans the actual
// live `Fixture.dir` and private bus directory directly while they still
// exist here, skipping exactly the designated credential path (known in the
// child as `Fixture.path`); it never walks an ambient TMPDIR or /tmp. The
// parent scans the child's captured output plus the artifacts the child left
// behind under its own isolated root. No child-written skip file is involved.
const LEAK_COMPLETE: &str = "isolated secret checks completed";
const LEAK_CHILD: &str = "NITI_TEST_LEAK_CHILD";

struct Marker(Vec<u8>);

impl Marker {
    fn isolated() -> Option<Self> {
        if std::env::var_os(LEAK_CHILD).is_some() {
            let mut bytes = Vec::new();
            std::io::stdin().read_to_end(&mut bytes).unwrap();
            assert!(!bytes.is_empty());
            assert_eq!(bytes.len(), 16, "the leak canary is exactly 16 bytes");
            // The isolated child's replies must be scanned for the actual
            // per-run canary, not the compile-time `MARKER`.
            set_reply_marker(&bytes);
            return Some(Self(bytes));
        }

        let marker = Self::random();
        let root = tempfile::tempdir().unwrap();
        let name = std::thread::current().name().unwrap().to_owned();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .current_dir(root.path())
            .env_clear()
            .env(LEAK_CHILD, "1")
            .env("HOME", root.path())
            .env("TMPDIR", root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(marker.bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "isolated secret check failed");
        assert!(
            output.stdout.windows(LEAK_COMPLETE.len()).any(|s| s == LEAK_COMPLETE.as_bytes()),
            "isolated secret check did not complete"
        );
        marker.check("stdout", &output.stdout);
        marker.check("stderr", &output.stderr);
        // The fixture and bus directories were live inside the isolated
        // child, where the test's own tree walk scanned them (skipping only
        // the designated credential); this parent pass covers the artifacts
        // the child left under the root. No child-written skip file needed.
        marker.tree(root.path(), &[]);
        None
    }

    fn random() -> Self {
        let mut bytes = [0u8; 16];
        let mut source = std::fs::File::open("/dev/urandom")
            .expect("the leak canary needs /dev/urandom");
        source.read_exact(&mut bytes).expect("the leak canary needs /dev/urandom");
        Self(bytes.to_vec())
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn check(&self, sink: &str, data: &[u8]) {
        assert!(
            !data.windows(self.0.len()).any(|chunk| chunk == self.bytes()),
            "synthetic marker in {sink}"
        );
    }

    fn complete(&self) {
        println!("{LEAK_COMPLETE}");
    }

    fn process(&self) {
        self.check("argv", &std::fs::read("/proc/self/cmdline").unwrap());
        self.check("initial environment", &std::fs::read("/proc/self/environ").unwrap());
        for (key, value) in std::env::vars_os() {
            self.check("environment name", key.as_encoded_bytes());
            self.check("environment value", value.as_encoded_bytes());
        }
    }

    fn tree(&self, root: &Path, skip: &[u8]) {
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            self.check("artifact name", entry.file_name().as_encoded_bytes());
            if path.as_os_str().as_encoded_bytes() == skip {
                continue;
            }
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                self.tree(&path, skip);
            } else if kind.is_file() {
                self.check("artifact", &std::fs::read(&path).unwrap());
            } else if kind.is_symlink() {
                self.check(
                    "link",
                    std::fs::read_link(&path).unwrap().as_os_str().as_encoded_bytes(),
                );
            }
        }
    }

}

#[path = "common/startup.rs"]
mod startup;

#[allow(dead_code)]
#[path = "../src/machine_main.rs"]
mod machine_main;

const NM: &str = "org.freedesktop.NetworkManager";
const PROFILE: &str = "/org/freedesktop/NetworkManager/Settings/4";
const PROFILE_OTHER: &str = "/org/freedesktop/NetworkManager/Settings/5";
const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";
const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/2";
const DAEMON: &str = "org.niti.v1";
const DENIED: &str = "org.niti.MachineSecret1.Error.Denied";
const UNAVAILABLE: &str = "org.niti.MachineSecret1.Error.Unavailable";
const UNSUPPORTED_PROFILE: &str = "org.niti.MachineSecret1.Error.UnsupportedProfile";
const WIFI_DENIED: &str = "org.niti.MachineWifi1.Error.Denied";
const WIFI_UNAVAILABLE: &str = "org.niti.MachineWifi1.Error.Unavailable";
const WIFI_UNSUPPORTED_PROFILE: &str = "org.niti.MachineWifi1.Error.UnsupportedProfile";
const BUSY: &str = "org.niti.MachineWifi1.Error.Busy";
const TTL: u64 = 60_000;
const MARKER: [u8; 16] = [7; 16];

thread_local! {
    /// The credential bytes every D-Bus reply — success and failure alike —
    /// is scanned for, on top of the FD rejection below. The compile-time
    /// `MARKER` is the default, so older tests keep their exact behaviour;
    /// the isolated canary run installs its own per-run canary here before
    /// any reply is produced, so its replies are checked against the real
    /// secret rather than a fixed constant.
    static REPLY_MARKER: RefCell<[u8; 16]> = const { RefCell::new(MARKER) };
}

fn reply_marker() -> [u8; 16] {
    REPLY_MARKER.with(|marker| *marker.borrow())
}

fn set_reply_marker(bytes: &[u8]) {
    assert_eq!(bytes.len(), 16, "the reply marker is exactly 16 bytes");
    let mut marker = [0u8; 16];
    marker.copy_from_slice(bytes);
    REPLY_MARKER.with(|slot| *slot.borrow_mut() = marker);
}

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
    child: startup::ChildGuard,
    address: String,
}

impl Bus {
    fn start() -> Self {
        let dir = startup::isolated_tempdir().unwrap();
        let address = format!("unix:path={}/bus", dir.path().display());
        let (child, child_stdout) = startup::spawn_private_bus(dir.path(), &address).unwrap();
        let line = startup::read_ready_line(child_stdout.unwrap(), startup::STARTUP_READY_DEADLINE)
            .expect("private bus fixture did not become ready");
        assert!(line.starts_with(&address), "fixture did not become ready");
        Self {
            _dir: dir,
            child,
            address,
        }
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
        // The owned guard reaps (kill + wait) the daemon, including on unwind.
        let _ = self.child.reap();
    }
}

#[derive(Clone, Copy, Default)]
enum Flags {
    #[default]
    NotSaved,
    Missing,
    WrongType,
    Unknown,
    Value(u32),
}

#[derive(Default)]
struct Gate {
    hold: AtomicBool,
    entered: Notify,
    resume: Notify,
    eap: AtomicBool,
    vpn: AtomicBool,
    changed: AtomicBool,
    flags: Mutex<Flags>,
    settings: AtomicUsize,
    lookups: AtomicUsize,
    remap: AtomicBool,
    lookup_fail: AtomicBool,
    connection: Mutex<HashMap<String, zbus::OwnedVariant>>,
    section_from_snapshot: Mutex<Option<(&'static str, usize)>>,
}

struct Manager(Arc<Gate>);

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl Manager {
    async fn get_connection_by_uuid(&self, uuid: &str) -> Result<OwnedObjectPath, zbus::fdo::Error> {
        assert_eq!(uuid, UUID);
        self.0.lookups.fetch_add(1, SeqCst);
        if self.0.lookup_fail.load(SeqCst) {
            return Err(zbus::fdo::Error::Failed(String::new()));
        }
        let path = if self.0.remap.load(SeqCst) { PROFILE_OTHER } else { PROFILE };
        Ok(path.try_into().unwrap())
    }
}

struct Profile(Arc<Gate>);

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Profile {
    async fn get_settings(&self) -> HashMap<String, HashMap<String, zbus::OwnedVariant>> {
        let snapshot = self.0.settings.fetch_add(1, SeqCst) + 1;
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
        let mut security: HashMap<String, zbus::OwnedVariant> =
            HashMap::from([("key-mgmt".into(), text(key))]);
        match *self.0.flags.lock().unwrap() {
            Flags::NotSaved => {
                security.insert("psk-flags".into(), zbus::OwnedVariant::from(2u32));
            }
            Flags::Missing => {}
            Flags::WrongType => {
                security.insert(
                    "psk-flags".into(),
                    zbus::OwnedVariant::from(zbus::Str::from("2")),
                );
            }
            Flags::Value(value) => {
                security.insert("psk-flags".into(), zbus::OwnedVariant::from(value));
            }
            Flags::Unknown => {
                let mut array =
                    zbus::Array::new(&zbus::Signature::from_bytes(b"u").unwrap());
                array.append(zbus::Variant::from(2u32)).unwrap();
                security.insert(
                    "psk-flags".into(),
                    zbus::OwnedVariant::try_from(array).unwrap(),
                );
            }
        }
        let mut connection: HashMap<String, zbus::OwnedVariant> =
            HashMap::from([("uuid".into(), text(uuid)), ("type".into(), text(kind))]);
        connection.extend(self.0.connection.lock().unwrap().clone());
        let mut settings = HashMap::from([
            ("connection".into(), connection),
            (
                "802-11-wireless".into(),
                HashMap::from([("ssid".into(), zbus::OwnedVariant::try_from(ssid).unwrap())]),
            ),
            ("802-11-wireless-security".into(), security),
        ]);
        if let Some((section, first)) = *self.0.section_from_snapshot.lock().unwrap() {
            if snapshot >= first {
                settings.insert(section.into(), HashMap::new());
            }
        }
        settings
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
    let marker = reply_marker();
    assert!(message.data().fds().is_empty(), "reply carried a file descriptor");
    assert!(
        !message.data().bytes().windows(marker.len()).any(|w| w == marker),
        "synthetic marker in reply bytes"
    );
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
    nm.object_server()
        .at(PROFILE_OTHER, Profile(gate.clone()))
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
    nm.object_server()
        .at(PROFILE_OTHER, Profile(gate.clone()))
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
async fn shipped_broker_denies_wifi_before_read_even_with_a_valid_binding() {
    let f = setup().await;
    let uid = rustix::process::geteuid().as_raw();
    let control = Client::new(&f.daemon, &f.broker).await;
    let slot = control.prepare(b"Lab").await.unwrap();
    control.apply(slot, "connect").await.unwrap();
    expect_error(control.apply(slot, "connect").await, DENIED);
    assert!(f.access.read());
    assert_eq!(f.count.load(SeqCst), 1);

    let broker = f.bus.broker_connection().await;
    let store = Store::new(File::open(f.dir.path()).unwrap()).unwrap();
    let _service = machine_main::register(&broker, uid, store).await.unwrap();
    let owner = Client::new(&f.daemon, &broker).await;
    f._nm.request_name(format!("org.niti.UserSecret1.u{uid}")).await.unwrap();
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::MethodCall)
        .build()
        .unwrap();
    let mut calls = zbus::MessageStream::for_match_rule(rule, &f._nm, None).await.unwrap();
    let errors = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Error)
        .sender(broker.unique_name().unwrap().clone())
        .build()
        .unwrap();
    let mut replies = zbus::MessageStream::for_match_rule(errors, &f.daemon, None).await.unwrap();
    let prepared = owner.prepare(b"Lab").await;
    let applied = owner.apply(prepared.as_ref().copied().unwrap_or(slot), "connect").await;
    assert!(!f.access.read(), "shipped broker read the Wi-Fi credential");
    assert!(prepared.is_err(), "shipped broker issued a Wi-Fi slot");
    let message = tokio::time::timeout(Duration::from_secs(5), replies.next())
        .await
        .expect("no Prepare error on the wire")
        .unwrap()
        .unwrap();
    check_reply(&message);
    assert_eq!(message.header().error_name().unwrap().as_str(), "org.freedesktop.DBus.Error.UnknownObject");
    expect_error(applied, DENIED);
    assert_eq!(f.count.load(SeqCst), 1);

    // Both provider and user broker names belong to this peer. Ping fences their call stream.
    broker_ping_roundtrip(&broker, &f._nm).await;
    let first = tokio::time::timeout(Duration::from_secs(5), calls.next())
        .await
        .expect("peer did not observe the Ping")
        .unwrap()
        .unwrap();
    assert_eq!(first.header().member().unwrap().as_str(), "Ping");
    assert_eq!(first.header().sender().unwrap().as_str(), broker.unique_name().unwrap().as_str());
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
async fn prepare_rejects_dependent_or_ambiguous_wifi_profiles_without_a_slot() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let empty = zbus::OwnedVariant::from(zbus::Str::from(""));
    let mut secondaries = zbus::Array::new(&zbus::Signature::from_bytes(b"s").unwrap());
    secondaries.append(zbus::Variant::from(zbus::Str::from(UUID))).unwrap();
    for (key, value) in [
        ("controller", empty.clone()),
        ("master", empty.clone()),
        ("port-type", empty.clone()),
        ("slave-type", empty.clone()),
        ("secondaries", empty),
        ("secondaries", zbus::OwnedVariant::try_from(secondaries).unwrap()),
        ("secondaries", empty_array(b"o")),
        ("secondaries", empty_array(b"y")),
        ("autoconnect-ports", 1i32.into()),
        ("autoconnect-slaves", 1i32.into()),
        ("autoconnect-ports", (-2i32).into()),
        ("autoconnect-slaves", 0u32.into()),
        ("autoconnect-ports", false.into()),
    ] {
        *f.gate.connection.lock().unwrap() = HashMap::from([(key.into(), value)]);
        expect_error(owner.prepare(b"Lab").await, WIFI_UNSUPPORTED_PROFILE);
    }
    *f.gate.connection.lock().unwrap() = HashMap::from([
        ("autoconnect-ports".into(), (-1i32).into()),
        ("autoconnect-slaves".into(), 0i32.into()),
    ]);
    expect_error(owner.prepare(b"Lab").await, WIFI_UNSUPPORTED_PROFILE);
    f.gate.connection.lock().unwrap().clear();
    for section in [
        "bridge", "bond", "team", "vrf", "ovs-bridge", "bridge-port",
        "bond-port", "team-port", "ovs-port", "ovs-interface",
    ] {
        *f.gate.section_from_snapshot.lock().unwrap() = Some((section, 1));
        expect_error(owner.prepare(b"Lab").await, WIFI_UNSUPPORTED_PROFILE);
    }
    *f.gate.section_from_snapshot.lock().unwrap() = None;
    let slot = owner.prepare(b"Lab").await.unwrap();
    owner.cancel(slot, "connect").await.unwrap();
    assert!(!f.access.read());
    assert_eq!(f.count.load(SeqCst), 0);
}

fn empty_array(element: &[u8]) -> zbus::OwnedVariant {
    let array = zbus::Array::new(&zbus::Signature::from_bytes(element).unwrap());
    zbus::OwnedVariant::try_from(array).unwrap()
}

#[tokio::test]
async fn standalone_wifi_allows_empty_secondaries_and_consistent_port_defaults() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    for mode in [-1i32, 0] {
        *f.gate.connection.lock().unwrap() = HashMap::from([
            ("autoconnect".into(), true.into()),
            ("secondaries".into(), empty_array(b"s")),
            ("autoconnect-ports".into(), mode.into()),
            ("autoconnect-slaves".into(), mode.into()),
        ]);
        let slot = owner.prepare(b"Lab").await.unwrap();
        owner.cancel(slot, "connect").await.unwrap();
    }
    f.gate.connection.lock().unwrap().remove("autoconnect-ports");
    let slot = owner.prepare(b"Lab").await.unwrap();
    assert!(!f.access.read());
    owner.apply(slot, "connect").await.unwrap();
    expect_error(owner.apply(slot, "connect").await, DENIED);
    assert!(f.access.read());
    assert_eq!(f.count.load(SeqCst), 1);
}

#[tokio::test]
async fn apply_rejects_topology_drift_at_each_snapshot_and_consumes_the_slot() {
    // GetSettings: Prepare, then Apply before read, before disclosure and after handoff.
    for (snapshot, read, calls) in [(2, false, 0), (3, true, 0), (4, true, 1)] {
        let f = setup().await;
        let owner = Client::new(&f.daemon, &f.broker).await;
        *f.gate.section_from_snapshot.lock().unwrap() = Some(("bridge-port", snapshot));
        let slot = owner.prepare(b"Lab").await.unwrap();
        expect_error(owner.apply(slot, "connect").await, UNSUPPORTED_PROFILE);
        *f.gate.section_from_snapshot.lock().unwrap() = None;
        expect_error(owner.apply(slot, "connect").await, DENIED);
        assert_eq!(f.access.read(), read);
        assert_eq!(f.count.load(SeqCst), calls);
    }
}

#[tokio::test]
async fn interface_mismatch_is_unavailable_not_unsupported_topology() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.gate.connection.lock().unwrap().insert(
        "interface-name".into(),
        zbus::OwnedVariant::from(zbus::Str::from("wlan1")),
    );
    expect_error(owner.apply(slot, "connect").await, UNAVAILABLE);
    expect_error(owner.prepare(b"Lab").await, WIFI_UNAVAILABLE);
    assert!(!f.access.read());
    assert_eq!(f.count.load(SeqCst), 0);
}

#[tokio::test]
async fn strict_not_saved_psk_flags_are_required_for_prepare() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    for flags in [
        Flags::Missing,
        Flags::WrongType,
        Flags::Unknown,
        Flags::Value(0),
        Flags::Value(1),
        Flags::Value(3),
        Flags::Value(4),
        Flags::Value(5),
        Flags::Value(6),
        Flags::Value(u32::MAX),
    ] {
        *f.gate.flags.lock().unwrap() = flags;
        expect_error(owner.prepare(b"Lab").await, WIFI_UNAVAILABLE);
        assert!(!f.access.read());
    }
    assert_eq!(f.count.load(SeqCst), 0);
    *f.gate.flags.lock().unwrap() = Flags::NotSaved;
    let slot = owner.prepare(b"Lab").await.unwrap();
    owner.cancel(slot, "connect").await.unwrap();
}

#[tokio::test]
async fn psk_flags_change_after_prepare_blocks_disclosure() {
    let f = setup().await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    f.access.reset();
    *f.gate.flags.lock().unwrap() = Flags::Value(1);
    expect_error(owner.apply(slot, "connect").await, UNAVAILABLE);
    assert!(!f.access.read());
    assert_eq!(f.count.load(SeqCst), 0);
    expect_error(owner.apply(slot, "connect").await, DENIED);
    *f.gate.flags.lock().unwrap() = Flags::NotSaved;
    let slot = owner.prepare(b"Lab").await.unwrap();
    owner.apply(slot, "connect").await.unwrap();
    assert!(f.access.read());
    assert_eq!(f.count.load(SeqCst), 1);
}

/// After Prepare the UUID must remain bound to the exact profile path
/// captured at resolve: remapping the UUID to another path on the pinned NM
/// owner refuses Apply as Unavailable. The original profile stays readable
/// with its settings content unchanged, so the refusal comes from the
/// immutable binding check, before the settings are read again. No
/// credential is read, no recipient runs, the slot is consumed so the replay
/// is Denied, and restoring the mapping permits a fresh operation.
#[tokio::test]
async fn uuid_rebound_to_another_path_after_prepare_refuses_disclosure_without_retarget() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, _entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    assert_eq!(f.gate.lookups.load(SeqCst), 2);
    assert_eq!(f.gate.settings.load(SeqCst), 1);
    f.access.reset();
    // The original profile stays readable and its settings content unchanged:
    // only the UUID -> path binding is remapped to another path.
    f.gate.remap.store(true, SeqCst);
    let reply =
        tokio::time::timeout(Duration::from_secs(5), owner.apply(slot, "connect")).await.unwrap();
    expect_error(reply, UNAVAILABLE);
    assert_eq!(
        f.gate.lookups.load(SeqCst),
        3,
        "verify did not re-resolve the UUID through the pinned owner"
    );
    assert_eq!(
        f.gate.settings.load(SeqCst),
        1,
        "the remap refusal did not happen before the settings read"
    );
    assert!(!f.access.read(), "rebinding the UUID read the credential");
    assert_eq!(f.count.load(SeqCst), 0, "the recipient was called");
    assert_eq!(dropped.load(SeqCst), 0, "a disclosure future was created");
    // The rebound path is never retargeted: the slot is consumed, replay is Denied.
    expect_error(owner.apply(slot, "connect").await, DENIED);
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a late disclosure followed the refusal");
    // Restoring the mapping permits a fresh operation.
    f.gate.remap.store(false, SeqCst);
    f.access.reset();
    let slot = owner.prepare(b"Lab").await.unwrap();
    owner.apply(slot, "connect").await.unwrap();
    assert_eq!(f.count.load(SeqCst), 1, "the restored binding did not disclose the credential");
    assert!(f.access.read(), "the restored binding did not read the credential");
    expect_error(owner.apply(slot, "connect").await, DENIED);
}

/// After Prepare the UUID lookup itself failing on the pinned NM owner refuses
/// Apply as Unavailable: the immutable binding cannot be re-verified. No
/// credential is read, no recipient runs, the slot is consumed so the replay
/// is Denied, and a restored lookup permits a fresh operation.
#[tokio::test]
async fn uuid_lookup_failure_after_prepare_refuses_disclosure_without_retarget() {
    let count = Arc::new(AtomicUsize::new(0));
    let (recipient, _entered, block, dropped) = blocked_recipient(count.clone());
    let f = setup_with_async(count, recipient).await;
    let owner = Client::new(&f.daemon, &f.broker).await;
    let slot = owner.prepare(b"Lab").await.unwrap();
    assert_eq!(f.gate.lookups.load(SeqCst), 2);
    f.access.reset();
    // The UUID lookup itself fails on the pinned owner: the binding cannot be
    // re-verified after Prepare.
    f.gate.lookup_fail.store(true, SeqCst);
    let reply =
        tokio::time::timeout(Duration::from_secs(5), owner.apply(slot, "connect")).await.unwrap();
    expect_error(reply, UNAVAILABLE);
    assert_eq!(
        f.gate.lookups.load(SeqCst),
        3,
        "verify did not attempt the UUID lookup through the pinned owner"
    );
    assert!(!f.access.read(), "the failed lookup read the credential");
    assert_eq!(f.count.load(SeqCst), 0, "the recipient was called");
    assert_eq!(dropped.load(SeqCst), 0, "a disclosure future was created");
    // The failed lookup consumes the slot: replay is Denied, not Unavailable.
    expect_error(owner.apply(slot, "connect").await, DENIED);
    block.notify_one();
    assert_eq!(f.count.load(SeqCst), 0, "a late disclosure followed the refusal");
    // A restored lookup permits a fresh operation.
    f.gate.lookup_fail.store(false, SeqCst);
    f.access.reset();
    let slot = owner.prepare(b"Lab").await.unwrap();
    owner.apply(slot, "connect").await.unwrap();
    assert_eq!(f.count.load(SeqCst), 1, "the restored lookup did not disclose the credential");
    assert!(f.access.read(), "the restored lookup did not read the credential");
    expect_error(owner.apply(slot, "connect").await, DENIED);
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

/// `setup_with` variant whose fixture credential holds the leak canary
/// instead of the compile-time `MARKER`: the recipient asserts the disclosed
/// value equals the canary, every reply (bytes and FDs) is scanned through
/// `check_reply` against the per-run canary, and the canary file path is the
/// designated credential the child's live tree walk must skip.
async fn setup_with_credential(
    count: Arc<AtomicUsize>,
    credential: Vec<u8>,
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
    nm.object_server()
        .at(PROFILE_OTHER, Profile(gate.clone()))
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
    fs::write(&path, &credential).unwrap();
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
            assert!(value == credential.as_slice());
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

/// MED-126 isolated leak regression for the existing private-bus
/// `MachineWifi1.Prepare` -> `MachineSecret1.Apply` contour: for every
/// outcome TESTING.md §2.10 names (success, `Denied`, `Unavailable`,
/// cancellation, expiry, daemon-owner loss) the canary must be absent from
/// the running process argv and initial environment, from the isolated
/// child's captured stdout/stderr, from every reply's bytes and FDs, and
/// from every fixture file except the single designated private credential
/// — which is the one place the canary legitimately lives (the value never
/// passes through the daemon, which receives only the result; no `login1`,
/// session check, user stash or client fd exists in this contour).
///
/// Gaps, reported rather than fabricated: this library fixture has no SQLite
/// store (no WAL is ever created), no audit log and no event journal; those
/// sinks belong to the daemon contour acceptance runs and are asserted by
/// `crates/niti-daemon/tests/common/leaks.rs` there. Nothing here asserts
/// on them.
#[tokio::test]
async fn machine_wifi_prepare_apply_leaves_canary_only_in_designated_credential() {
    let Some(marker) = Marker::isolated() else { return };
    let credential = marker.bytes().to_vec();
    let count = Arc::new(AtomicUsize::new(0));
    let count_for_closure = count.clone();
    let f = setup_with_credential(count.clone(), credential.clone(), move |_target, value| {
        assert!(value == credential.as_slice());
        count_for_closure.fetch_add(1, SeqCst);
        Ok(())
    })
    .await;

    let owner = Client::new(&f.daemon, &f.broker).await;
    let stranger = Client::new(&f.other, &f.broker).await;

    // Success: the credential is read and disclosed to the recipient; the
    // reply carries neither the canary bytes nor an FD. A replay of the
    // consumed grant is Denied.
    let slot = owner.prepare(b"Lab").await.unwrap();
    owner.apply(slot, "connect").await.unwrap();
    assert_eq!(count.load(SeqCst), 1);
    assert!(f.access.read(), "success disclosure did not read the credential");
    expect_error(owner.apply(slot, "connect").await, DENIED);

    // Denied: a foreign sender's Apply grants nothing and reads nothing.
    f.access.reset();
    let slot = owner.prepare(b"Lab").await.unwrap();
    expect_error(stranger.apply(slot, "connect").await, DENIED);
    assert!(!f.access.read(), "denied disclosure read the credential");
    owner.cancel(slot, "connect").await.unwrap();
    expect_error(owner.apply(slot, "connect").await, DENIED);

    // Unavailable: unreadable credential refused before any read.
    f.access.reset();
    let slot = owner.prepare(b"Lab").await.unwrap();
    fs::set_permissions(&f.path, Permissions::from_mode(0o644)).unwrap();
    expect_error(owner.apply(slot, "connect").await, UNAVAILABLE);
    fs::set_permissions(&f.path, Permissions::from_mode(0o400)).unwrap();
    assert!(!f.access.read(), "unavailable disclosure read the credential");

    // Cancellation, expiry and daemon-owner loss while Apply waits at the
    // verification gate: each resolves Denied with no credential read.
    f.access.reset();
    for cause in ["cancel", "expire", "owner"] {
        let slot = owner.prepare(b"Lab").await.unwrap();
        f.gate.hold.store(true, SeqCst);
        let apply = owner.apply(slot, "connect");
        tokio::pin!(apply);
        tokio::select! {
            _ = f.gate.entered.notified() => (),
            _ = &mut apply => panic!("Apply answered before provider validation was reached"),
        }
        match cause {
            "cancel" => owner.cancel(slot, "connect").await.unwrap(),
            "expire" => {
                tokio::time::pause();
                tokio::time::advance(Duration::from_millis(TTL)).await;
                tokio::time::resume();
            }
            _ => {
                f.daemon.release_name(DAEMON).await.unwrap();
                f.daemon.request_name(DAEMON).await.unwrap();
            }
        }
        let reply = tokio::time::timeout(Duration::from_secs(5), apply).await.unwrap();
        expect_error(reply, DENIED);
        f.gate.resume.notify_one();
        expect_error(owner.apply(slot, "connect").await, DENIED);
        assert!(!f.access.read(), "{cause} disclosure read the credential");
    }
    assert_eq!(count.load(SeqCst), 1, "only the success disclosure read the credential");

    marker.process();
    // Live scan: the two actual fixture directories (the store directory and
    // the private bus directory) are still live here, so both are walked
    // directly; only the designated private credential (the one place the
    // canary legitimately lives) is skipped inside the store directory.
    marker.tree(f.dir.path(), f.path.as_os_str().as_encoded_bytes());
    marker.tree(f.bus._dir.path(), &[]);
    marker.complete();
}
