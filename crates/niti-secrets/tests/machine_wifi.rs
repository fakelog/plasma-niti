use niti_secrets::{
    machine::{Bindings, Broker, Store},
    Failure,
};
use std::{
    collections::HashMap,
    fs::{self, File, Permissions},
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};
use tokio::sync::Notify;
use zbus::{connection::Builder, interface, Connection, OwnedObjectPath, Proxy};

const NM: &str = "org.freedesktop.NetworkManager";
const PROFILE: &str = "/org/freedesktop/NetworkManager/Settings/4";
const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";
const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/2";
const DAEMON: &str = "org.niti.v1";
const DENIED: &str = "org.niti.MachineSecret1.Error.Denied";
const UNAVAILABLE: &str = "org.niti.MachineSecret1.Error.Unavailable";
const WIFI_DENIED: &str = "org.niti.MachineWifi1.Error.Denied";
const WIFI_UNAVAILABLE: &str = "org.niti.MachineWifi1.Error.Unavailable";
const TTL: u64 = 60_000;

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
}

struct Manager;

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl Manager {
    fn get_connection_by_uuid(&self, uuid: &str) -> OwnedObjectPath {
        assert_eq!(uuid, UUID);
        PROFILE.try_into().unwrap()
    }
}

struct Profile(Arc<Gate>);

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Profile {
    async fn get_settings(&self) -> HashMap<String, HashMap<String, zbus::OwnedVariant>> {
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
        let device = OwnedObjectPath::try_from(DEVICE).unwrap();
        self.wifi
            .call("Prepare", &("connect", initiator, UUID, ssid, device, TTL))
            .await
    }

    async fn cancel(&self, slot: u64, id: &str) -> zbus::Result<()> {
        self.wifi.call("Cancel", &(slot, id)).await
    }

    async fn apply(&self, slot: u64, id: &str) -> zbus::Result<()> {
        self.secret.call("Apply", &(slot, id)).await
    }
}

fn expect_error<T>(reply: zbus::Result<T>, expected: &str) {
    let Err(zbus::Error::MethodError(name, _, message)) = reply else {
        panic!("expected {expected}");
    };
    assert_eq!(name.as_str(), expected);
    assert!(message.data().fds().is_empty());
}

#[tokio::test]
async fn only_the_continuous_daemon_owner_can_apply_the_bound_psk_once() {
    let bus = Bus::start();
    let daemon = bus.connect().await;
    let other = bus.connect().await;
    let broker = bus.connect().await;
    let nm = bus.connect().await;
    let gate = Arc::new(Gate::default());
    daemon.request_name(DAEMON).await.unwrap();
    nm.request_name(NM).await.unwrap();
    nm.object_server()
        .at("/org/freedesktop/NetworkManager/Settings", Manager)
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
    let bindings =
        || Bindings::parse(format!("{UUID}\t4c6162\twlan0\t{reference}\n").as_bytes()).unwrap();
    let store = || Store::new(File::open(dir.path()).unwrap()).unwrap();
    let wrong = bus.connect().await;
    let _wrong = Broker::register_wifi(
        &wrong,
        uid.wrapping_add(1),
        store(),
        bindings(),
        uid,
        |_, _| panic!("wrong daemon UID"),
    )
    .await
    .unwrap();
    expect_error(
        Client::new(&daemon, &wrong).await.prepare(b"Lab").await,
        WIFI_DENIED,
    );

    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let service = Broker::register_wifi(
        &broker,
        uid,
        store(),
        bindings(),
        uid,
        move |target, value| {
            assert_eq!(target.profile.as_str(), PROFILE);
            assert_eq!(target.device.as_str(), DEVICE);
            assert_eq!(target.interface, "wlan0");
            assert!(value == [7; 16]);
            if calls.fetch_add(1, SeqCst) == 0 {
                Ok(())
            } else {
                Err(Failure::Cancelled)
            }
        },
    )
    .await
    .unwrap();
    let owner = Client::new(&daemon, &broker).await;
    let stranger = Client::new(&other, &broker).await;
    expect_error(stranger.prepare(b"Lab").await, WIFI_DENIED);
    expect_error(owner.prepare(b"Lab").await, WIFI_UNAVAILABLE);
    fs::write(&path, [7; 16]).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
    expect_error(owner.prepare(b"lab").await, WIFI_UNAVAILABLE);
    gate.eap.store(true, SeqCst);
    expect_error(owner.prepare(b"Lab").await, WIFI_UNAVAILABLE);
    gate.eap.store(false, SeqCst);

    let slot = owner.prepare(b"Lab").await.unwrap();
    assert_eq!(count.load(SeqCst), 0);
    expect_error(
        owner.prepare(b"Lab").await,
        "org.niti.MachineWifi1.Error.Busy",
    );
    expect_error(stranger.apply(slot, "connect").await, DENIED);
    expect_error(owner.apply(slot, "other").await, DENIED);
    expect_error(stranger.cancel(slot, "connect").await, WIFI_DENIED);
    expect_error(owner.cancel(slot, "other").await, WIFI_DENIED);
    owner.apply(slot, "connect").await.unwrap();
    assert_eq!(count.load(SeqCst), 1);
    expect_error(owner.apply(slot, "connect").await, DENIED);
    let next = owner.prepare(b"Lab").await.unwrap();
    assert_ne!(next, slot);
    expect_error(owner.apply(next, "connect").await, UNAVAILABLE);
    expect_error(owner.apply(next, "connect").await, DENIED);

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
    let mut service = Some(service);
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
    }
    assert_eq!(count.load(SeqCst), 2);
}
