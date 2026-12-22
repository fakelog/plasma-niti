use niti_secrets::{user::store::WifiPsk, Failure};
use niti_secrets::{user::UserChannel, Authorization};
use std::{io::Write, sync::atomic::Ordering::SeqCst};
use tokio::sync::oneshot;
use zbus::connection::Builder;

#[path = "../../niti-daemon/tests/common/login_fixture.rs"]
mod login_fixture;
#[path = "common/network_manager.rs"]
mod network_manager;
#[path = "common/startup.rs"]
mod startup;
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};

fn main() {
    let root = startup::isolated_tempdir().unwrap();
    let address = format!("unix:path={}/bus", root.path().display());
    // Standalone, single-threaded harness: pin GLib to the private bus before initialization.
    for key in ["HOME", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"] {
        std::env::set_var(key, root.path());
    }
    std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &address);
    std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", format!("unix:path={}/absent", root.path().display()));
    let double = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/pause_secret_service.py");
    let mut service_command = Command::new("python3");
    service_command
        .args(["-B", double])
        .current_dir(root.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.path())
        .env("TMPDIR", root.path())
        .env("DBUS_SESSION_BUS_ADDRESS", &address);
    let (bus, bus_stdout) =
        startup::spawn_private_bus(root.path(), &address).expect("fixture failed to start");
    let bus_line = startup::read_ready_line(bus_stdout.unwrap(), startup::STARTUP_READY_DEADLINE)
        .expect("fixture did not become ready");
    assert!(bus_line.starts_with(&address), "fixture did not become ready");
    let (service, service_stdout) = startup::ChildGuard::spawn(&mut service_command)
        .expect("fixture failed to start");
    let line = startup::read_ready_line(service_stdout.unwrap(), startup::STARTUP_READY_DEADLINE)
        .expect("fixture did not become ready");
    assert!(
        line.starts_with("secret-service double owning org.freedesktop.secrets"),
        "fixture did not become ready"
    );
    let _children = (bus, service);
    let store = WifiPsk::new("Lab").unwrap();
    let reject = |_: &[u8]| panic!("unexpected secret dispatch");
    assert_eq!(store.apply(reject), Err(Failure::ServiceUnavailable));
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let connection = Builder::address(address.as_str()).build().await.unwrap();
        let user = Builder::address(address.as_str()).build().await.unwrap();
        let login = Builder::address(address.as_str()).build().await.unwrap();
        let uid = rustix::process::getuid().as_raw();
        let session = login_fixture::serve(&login, uid).await;
        let run = |value: &'static [u8], case: &'static str| {
            let session = session.clone();
            let broker = connection.clone();
            let sender = user.unique_name().unwrap().clone();
            async move {
                let grant = Authorization::granted();
                let (fd, lease, channel) = UserChannel::open(&broker, sender, uid, &grant, 10000).await.unwrap();
                let mut lease = Some(lease);
                fs::File::from(fd).write_all(value).unwrap();
                let result = WifiPsk::new("Lab").unwrap().connect(channel, |received| {
                    assert!(received == value && case != "invalid");
                    let (tx, rx) = oneshot::channel();
                    match case {
                        "cancel" => drop(lease.take()),
                        "inactive" => session.active.store(false, SeqCst),
                        _ => {}
                    }
                    tx.send(if case == "failed" { Err(Failure::ServiceUnavailable) } else { Ok(()) }).unwrap();
                    Ok(rx)
                }).await;
                session.active.store(true, SeqCst);
                result
            }
        };
        for value in ["synthetic-initial", "synthetic-замена"] {
            run(value.as_bytes(), "ok").await.unwrap();
            let mut applied = false;
            store.apply(|bytes| {
                assert!(bytes == value.as_bytes());
                applied = true;
                Ok(())
            }).unwrap();
            assert!(applied);
        }
        assert_eq!(WifiPsk::new("Other").unwrap().apply(reject), Err(Failure::ServiceUnavailable));
        assert_eq!(run(b"invalid\nvalue", "invalid").await, Err(Failure::InvalidArg));
        assert_eq!(run(b"synthetic-failed", "failed").await, Err(Failure::ServiceUnavailable));
        assert_eq!(run(b"synthetic-cancel", "cancel").await, Err(Failure::Cancelled));
        assert_eq!(run(b"synthetic-inactive", "inactive").await, Err(Failure::AuthRequired));
        check_activation(&address, &connection, &user, &session, &store, root.path()).await;
        store.apply(|bytes| {
            assert!(bytes == b"synthetic-confirmed");
            Ok(())
        }).unwrap();
        let control = zbus::Proxy::new(&connection, "org.freedesktop.secrets",
            "/org/niti/sfera/test", "org.niti.sfera.test.Store").await.unwrap();
        let algorithms: Vec<String> = control.call("SessionAlgorithms", &()).await.unwrap();
        assert!(!algorithms.is_empty());
        assert!(algorithms.iter().all(|a| a == "dh-ietf1024-sha256-aes128-cbc-pkcs7"));
        control.call_method("ClearCalls", &()).await.unwrap();
        control.call_method("SetMode", &("plain-only",)).await.unwrap();
        assert_eq!(run(b"synthetic-refusal", "ok").await, Err(Failure::ServiceUnavailable));
        let calls: String = control.call("Calls", &()).await.unwrap();
        assert!(calls.contains("open_session") && !calls.contains("create_item"));
        control.call_method("SetMode", &("unavailable",)).await.unwrap();
        assert_eq!(run(b"synthetic-rejected", "ok").await, Err(Failure::ServiceUnavailable));
    });
    assert_eq!(store.apply(reject), Err(Failure::ServiceUnavailable));
    network_manager::no_leak(root.path(), b"synthetic-confirmed");
}

struct Bound;

#[zbus::interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Bound {
    fn get_settings(&self) -> network_manager::Reply {
        let mut settings = network_manager::Saved.get_settings();
        settings.get_mut("connection").unwrap().insert(
            "interface-name".into(), zbus::Str::from("wlan0").into(),
        );
        settings
    }
}

struct Active {
    case: &'static str,
    state: std::sync::Arc<std::sync::atomic::AtomicU32>,
    observed: std::sync::Mutex<Option<oneshot::Sender<()>>>,
}

#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl Active {
    #[zbus(property)]
    fn state(&self) -> u32 {
        let state = self.state.load(SeqCst);
        if let Some(sender) = self.observed.lock().unwrap().take() {
            let _ = sender.send(());
        }
        state
    }
    #[zbus(property)]
    fn connection(&self) -> zbus::OwnedObjectPath {
        (if self.case == "profile" { "/other" } else { network_manager::PATH }).try_into().unwrap()
    }
    #[zbus(property)]
    fn uuid(&self) -> &str { if self.case == "uuid" { "other" } else { network_manager::UUID } }
    #[zbus(property)]
    fn devices(&self) -> Vec<zbus::OwnedObjectPath> {
        vec![(if self.case == "device" { "/other" } else { network_manager::DEVICE }).try_into().unwrap()]
    }
}

#[derive(Clone, Default)]
struct Links(std::sync::Arc<std::sync::atomic::AtomicU32>);

#[zbus::interface(name = "org.freedesktop.network1.Manager")]
impl Links {
    fn list_links(&self) -> Vec<(i32, String, zbus::OwnedObjectPath)> {
        let mut links = vec![(3, "eth0".into(), "/link3".try_into().unwrap())];
        for index in 0..self.0.load(SeqCst) {
            links.push((index as i32 + 2, "wlan0".into(), "/link2".try_into().unwrap()));
        }
        links
    }
}

#[derive(Clone, Default)]
struct Link(std::sync::Arc<std::sync::atomic::AtomicBool>);

#[zbus::interface(name = "org.freedesktop.network1.Link")]
impl Link {
    #[zbus(property)]
    fn administrative_state(&self) -> &str {
        if self.0.load(SeqCst) { "configured" } else { "unmanaged" }
    }
}

struct Station;

#[zbus::interface(name = "net.connman.iwd.Device")]
impl Station {
    #[zbus(property)]
    fn name(&self) -> &str { "wlan0" }
}

struct Supplicant(&'static str);

#[zbus::interface(name = "fi.w1.wpa_supplicant1.Interface")]
impl Supplicant {
    #[zbus(property)]
    fn ifname(&self) -> &str { self.0 }
}

struct Modem(&'static str, &'static str, Vec<(&'static str, u32)>);

#[zbus::interface(name = "org.freedesktop.ModemManager1.Modem")]
impl Modem {
    #[zbus(property)]
    fn device(&self) -> &str { self.0 }
    #[zbus(property)]
    fn primary_port(&self) -> &str { self.1 }
    #[zbus(property)]
    fn ports(&self) -> Vec<(&str, u32)> { self.2.clone() }
}

struct IncompleteModem;

#[zbus::interface(name = "org.freedesktop.ModemManager1.Modem")]
impl IncompleteModem {
    #[zbus(property)]
    fn device(&self) -> &str { "/device" }
}

struct NetworkManager(tokio::sync::mpsc::UnboundedSender<(
    String, oneshot::Sender<zbus::fdo::Result<zbus::OwnedObjectPath>>,
)>, network_manager::Device, tokio::sync::mpsc::UnboundedSender<zbus::OwnedObjectPath>,
    std::sync::Arc<std::sync::atomic::AtomicBool>, std::sync::Arc<std::sync::atomic::AtomicU32>,
    std::sync::Arc<std::sync::atomic::AtomicBool>);

#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl NetworkManager {
    async fn activate_connection(
        &self,
        profile: zbus::OwnedObjectPath,
        device: zbus::OwnedObjectPath,
        specific: zbus::OwnedObjectPath,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] bus: &zbus::Connection,
    ) -> zbus::fdo::Result<zbus::OwnedObjectPath> {
        assert_eq!(profile.as_str(), network_manager::PATH);
        assert_eq!(device.as_str(), network_manager::DEVICE);
        assert_eq!(specific.as_str(), "/");
        assert_eq!(header.destination().unwrap().as_str(), bus.unique_name().unwrap().as_str());
        let (send, reply) = oneshot::channel();
        self.0.send((header.sender().unwrap().to_string(), send)).unwrap();
        reply.await.unwrap_or_else(|_| Err(zbus::fdo::Error::Failed(String::new())))
    }

    async fn deactivate_connection(&self, active: zbus::OwnedObjectPath,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] bus: &zbus::Connection) -> zbus::fdo::Result<()> {
        assert_eq!(header.destination().unwrap().as_str(), bus.unique_name().unwrap().as_str());
        assert_eq!(active.as_str(), "/a10");
        self.2.send(active).unwrap();
        if self.3.load(SeqCst) {
            return Err(zbus::fdo::Error::Failed(String::new()));
        }
        {
            let mut current = self.1.active.lock().unwrap();
            if *current == Some("/a10") { *current = None; }
        }
        if self.5.swap(false, SeqCst) {
            bus.object_server().remove::<Active, _>("/a10").await.unwrap();
        } else {
            self.4.store(4, SeqCst);
        }
        Ok(())
    }
}

async fn check_activation(address: &str, broker: &zbus::Connection, user: &zbus::Connection,
                          session: &login_fixture::Session, store: &WifiPsk, root: &Path) {
    use network_manager::*;
    use niti_secrets::user::network_manager::Agent;
    let provider = Builder::address(address).build().await.unwrap();
    let device = Device::default();
    let (registered, mut registrations) = tokio::sync::mpsc::unbounded_channel();
    let server = provider.object_server();
    let (calls, mut activations) = tokio::sync::mpsc::unbounded_channel();
    let (cleanup, mut deactivations) = tokio::sync::mpsc::unbounded_channel();
    let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let phase = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2));
    let remove = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    server.at("/org/freedesktop/NetworkManager", NetworkManager(calls, device.clone(), cleanup, refuse.clone(), phase.clone(), remove.clone())).await.unwrap();
    server.at("/org/freedesktop/NetworkManager/AgentManager", Registry(registered)).await.unwrap();
    server.at("/org/freedesktop/NetworkManager/Settings", Manager).await.unwrap();
    server.at(PATH, Bound).await.unwrap();
    server.at(DEVICE, device.clone()).await.unwrap();
    provider.request_name(NAME).await.unwrap();
    let uid = rustix::process::getuid().as_raw();
    for (path, invalid) in [
        ("/other_interface", Device { iface: "wlan1", ..Device::default() }),
        ("/wired", Device { kind: 1, ..Device::default() }),
        ("/unmanaged", Device { managed: false, ..Device::default() }),
        ("/busy", Device { active: std::sync::Mutex::new(Some("/existing")).into(), ..Device::default() }),
    ] {
        server.at(path, invalid).await.unwrap();
        let grant = Authorization::granted();
        let (_fd, _lease, channel) = UserChannel::open(
            broker, user.unique_name().unwrap().clone(), uid, &grant, 10000,
        ).await.unwrap();
        let dedicated = Builder::address(address).build().await.unwrap();
        let result = Agent::register(dedicated, uid, UUID, "Lab", path.try_into().unwrap(),
            channel, oneshot::channel().1).await;
        assert!(matches!(result, Err(Failure::AuthRequired)), "{path}");
        assert!(registrations.try_recv().is_err());
    }
    for (case, active) in [("deactivated", "/a1"), ("profile", "/a2"), ("uuid", "/a3"),
                           ("device", "/a4"), ("replaced", "/a5"), ("lost", "/a6"),
                           ("invalidated", "/a7"), ("cancel", "/a8"), ("delayed", "/a9")] {
        let pending = matches!(case, "delayed" | "deactivated" | "cancel");
        let (observed, read) = oneshot::channel();
        let state = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(if pending { 1 } else { 2 }));
        server.at(active, Active {
            case, state: state.clone(), observed: std::sync::Mutex::new(Some(observed)),
        }).await.unwrap();
        *device.active.lock().unwrap() = None;
        let grant = Authorization::granted();
        let (writer, _lease, channel) = UserChannel::open(
            broker, user.unique_name().unwrap().clone(), uid, &grant, 10000,
        ).await.unwrap();
        let (confirm, confirmation) = oneshot::channel();
        let dedicated = Builder::address(address).build().await.unwrap();
        let (agent, result) = Agent::register(dedicated, uid, UUID, "Lab", DEVICE.try_into().unwrap(),
            channel, confirmation).await.unwrap();
        let name = registrations.try_recv().unwrap();
        let proxy = zbus::Proxy::new(&provider, name.as_str(), "/org/freedesktop/NetworkManager/SecretAgent",
            "org.freedesktop.NetworkManager.SecretAgent").await.unwrap();
        let value = if case == "delayed" { "synthetic-delayed" } else { "synthetic-rejected" };
        fs::File::from(writer).write_all(value.as_bytes()).unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let data: Reply = proxy.call("GetSecrets", &(Bound.get_settings(), path, SECURITY,
            Vec::<String>::new(), 1u32)).await.unwrap();
        assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == value);
        *device.active.lock().unwrap() = Some(if case == "replaced" { "/other" } else { active });
        let (entered, paused) = oneshot::channel();
        let (resume, waiting) = oneshot::channel();
        let pause = matches!(case, "lost" | "invalidated");
        if pause {
            *session.pause.lock().unwrap() = Some((entered, waiting));
        }
        confirm.send(Ok(active.try_into().unwrap())).unwrap();
        if pending {
            tokio::time::timeout(std::time::Duration::from_secs(10), read).await.unwrap().unwrap();
            if case == "cancel" {
                proxy.call::<_, _, ()>("CancelGetSecrets", &(zbus::ObjectPath::try_from(PATH).unwrap(), SECURITY))
                    .await.unwrap();
            } else {
                let next = if case == "delayed" { 2u32 } else { 4u32 };
                state.store(next, SeqCst);
                provider.emit_signal(None::<&str>, active, "org.freedesktop.NetworkManager.Connection.Active",
                    "StateChanged", &(next, 0u32)).await.unwrap();
            }
        }
        if pause {
            tokio::time::timeout(std::time::Duration::from_secs(10), paused).await.unwrap().unwrap();
            if case == "lost" {
                *device.active.lock().unwrap() = None;
            } else {
                let changed = std::collections::HashMap::<String, zbus::OwnedVariant>::new();
                provider.emit_signal(None::<&str>, active, "org.freedesktop.DBus.Properties",
                    "PropertiesChanged", &("org.freedesktop.NetworkManager.Connection.Active",
                    changed, vec!["State"])).await.unwrap();
            }
            let _ = resume.send(());
        }
        let expected = match case {
            "delayed" => Ok(()),
            "cancel" => Err(Failure::Cancelled),
            _ => Err(Failure::AuthRequired),
        };
        assert_eq!(result.await.unwrap(), expected, "{case}");
        agent.close().await;
        store.apply(|bytes| {
            assert!(bytes == "synthetic-замена".as_bytes());
            Ok(())
        }).unwrap();
    }

    use niti_secrets::user::{self, network_manager::Target};
    let local = Builder::address(address).build().await.unwrap();
    let service = user::Broker::register(&local, uid).await.unwrap();
    let networkd = Builder::address(address).build().await.unwrap();
    let link = Link::default();
    let ethernet = Link::default();
    ethernet.0.store(true, SeqCst);
    let links = Links::default();
    networkd.object_server().at("/org/freedesktop/network1", links.clone()).await.unwrap();
    networkd.object_server().at("/link2", link.clone()).await.unwrap();
    networkd.object_server().at("/link3", ethernet).await.unwrap();
    networkd.request_name("org.freedesktop.network1").await.unwrap();
    use user::network_manager::ownership;
    for count in [0, 2] {
        links.0.store(count, SeqCst);
        assert!(matches!(ownership::observe(broker, "wlan0").await, Err(Failure::AuthRequired)));
    }
    links.0.store(1, SeqCst);
    for name in ["fi.w1.wpa_supplicant1", "org.freedesktop.ModemManager1"] {
        let service = Builder::address(address).build().await.unwrap();
        let object = service.object_server();
        object.at("/", zbus::fdo::ObjectManager).await.unwrap();
        service.request_name(name).await.unwrap();
        let wpa = name.starts_with("fi.");
        if wpa {
            object.at("/occupied", Supplicant("wlan0")).await.unwrap();
        } else {
            object.at("/missing", IncompleteModem).await.unwrap();
            assert!(matches!(ownership::observe(broker, "wlan0").await, Err(Failure::ServiceUnavailable)));
            object.remove::<IncompleteModem, _>("/missing").await.unwrap();
            for (primary, ports) in [
                ("", vec![("ttyUSB0", 3)]),
                ("ttyUSB0", vec![]),
                ("ttyUSB0", vec![("other", 3)]),
                ("ttyUSB0", vec![("ttyUSB0", 3), ("", 2)]),
            ] {
                object.at("/invalid", Modem("/device", primary, ports)).await.unwrap();
                assert!(matches!(ownership::observe(broker, "wlan0").await, Err(Failure::ServiceUnavailable)));
                object.remove::<Modem, _>("/invalid").await.unwrap();
            }
            object.at("/occupied", Modem("/device", "ttyUSB0", vec![("ttyUSB0", 3), ("wlan0", 2)])).await.unwrap();
        }
        assert!(matches!(ownership::observe(broker, "wlan0").await, Err(Failure::AuthRequired)));
        if wpa {
            object.remove::<Supplicant, _>("/occupied").await.unwrap();
            object.at("/other", Supplicant("eth0")).await.unwrap();
        } else {
            object.remove::<Modem, _>("/occupied").await.unwrap();
            object.at("/other", Modem("/device", "ttyUSB0", vec![("ttyUSB0", 3)])).await.unwrap();
        }
        let (_, mut changes) = ownership::observe(broker, "wlan0").await.unwrap();
        let emitter = zbus::object_server::SignalEmitter::new(&service, "/other").unwrap();
        if wpa {
            Supplicant("wlan0").ifname_changed(&emitter).await.unwrap();
        } else {
            Modem("/device", "ttyUSB0", vec![("ttyUSB0", 3), ("wlan0", 2)])
                .ports_changed(&emitter)
                .await
                .unwrap();
        }
        use futures::{FutureExt, StreamExt};
        tokio::time::timeout(std::time::Duration::from_secs(10), changes.next())
            .await
            .unwrap()
            .unwrap();
        assert!(changes.next().now_or_never().is_some());
        service.release_name(name).await.unwrap();
    }
    let iwd = Builder::address(address).build().await.unwrap();
    iwd.object_server().at("/", zbus::fdo::ObjectManager).await.unwrap();
    iwd.object_server().at("/station", Station).await.unwrap();
    let daemon = Builder::address(address).build().await.unwrap();
    daemon.request_name("org.niti.v1").await.unwrap();
    let api = zbus::Proxy::new(&daemon, local.unique_name().unwrap(), user::PATH, user::INTERFACE)
        .await.unwrap();
    server.at("/a10", Active {
        case: "ok", state: phase.clone(),
        observed: std::sync::Mutex::new(None),
    }).await.unwrap();
    for id in ["revoked", "expiry", "after-open", "conflict", "networkd", "iwd", "takeover",
               "pending", "active-expiry", "failed"] {
        *device.active.lock().unwrap() = None;
        let grant = Authorization::granted();
        let operation = service.admit_wifi(id, user.unique_name().unwrap().clone(), &grant, 10000,
            Target { provider_uid: uid, uuid: UUID.into(), ssid: "Lab".into(),
                     device: DEVICE.try_into().unwrap() }).await.unwrap();
        let request = (operation.slot(), id);
        let dedicated = Builder::address(address).build().await.unwrap();
        if id == "revoked" {
            drop(grant);
            assert!(api.call::<_, _, zbus::OwnedFd>("Open", &request).await.is_err());
            assert_eq!(operation.run(dedicated, |_, _, _| async {
                panic!("activation after revocation")
            }).await, Err(Failure::AuthRequired));
            continue;
        }
        if id == "expiry" {
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(10)).await;
            let expired = operation.run(dedicated, |_, _, _| async {
                panic!("activation after expiry")
            }).await;
            tokio::time::resume();
            assert_eq!(expired, Err(Failure::ServiceUnavailable));
            assert!(api.call::<_, _, zbus::OwnedFd>("Open", &request).await.is_err());
            continue;
        }
        let writer: zbus::OwnedFd = api.call("Open", &request).await.unwrap();
        fs::File::from(std::os::fd::OwnedFd::from(writer)).write_all(b"synthetic-confirmed").unwrap();
        if id == "after-open" {
            drop(grant);
            assert_eq!(operation.run(dedicated, |_, _, _| async {
                panic!("activation after channel revocation")
            }).await, Err(Failure::AuthRequired));
            continue;
        }
        if id == "conflict" {
            let result = operation.run(dedicated, |_, _, _| async { Err(Failure::AuthRequired) }).await;
            assert_eq!(result, Err(Failure::AuthRequired));
            assert!(registrations.try_recv().is_err());
            assert!(activations.try_recv().is_err());
            continue;
        }
        if id == "networkd" || id == "iwd" {
            if id == "networkd" {
                link.0.store(true, SeqCst);
            } else {
                iwd.request_name("net.connman.iwd").await.unwrap();
            }
            let result = operation.run(dedicated, |_, _, _| async { Ok(()) }).await;
            assert_eq!(result, Err(Failure::AuthRequired), "{id}");
            assert!(registrations.try_recv().is_err());
            assert!(activations.try_recv().is_err());
            if id == "networkd" {
                link.0.store(false, SeqCst);
            } else {
                iwd.release_name("net.connman.iwd").await.unwrap();
            }
            continue;
        }
        let mut before = Vec::new();
        store
            .apply(|bytes| {
                assert!(bytes != b"synthetic-confirmed");
                before.extend_from_slice(bytes);
                Ok(())
            })
            .unwrap();
        let expected_owner = provider.unique_name().unwrap().clone();
        let run = operation.run(dedicated, |owner, path, selected| async move {
            assert_eq!(owner, expected_owner);
            assert_eq!(path.as_str(), PATH);
            assert_eq!(selected.as_str(), DEVICE);
            Ok(())
        });
        tokio::pin!(run);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("activation missing: {outcome:?}"),
            call = activations.recv() => call.unwrap(),
        };
        assert_eq!(name, registrations.try_recv().unwrap());
        if id == "takeover" {
            link.0.store(true, SeqCst);
            let emitter = zbus::object_server::SignalEmitter::new(&networkd, "/link2").unwrap();
            link.administrative_state_changed(&emitter).await.unwrap();
            assert_eq!(run.await, Err(Failure::AuthRequired));
            link.0.store(false, SeqCst);
            continue;
        }
        if id == "pending" {
            drop(grant);
            assert_eq!(run.await, Err(Failure::AuthRequired));
            continue;
        }
        if id == "active-expiry" {
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(10)).await;
            tokio::time::resume();
            assert_eq!(run.await, Err(Failure::ServiceUnavailable));
            continue;
        }
        response
            .send(Err(zbus::fdo::Error::AccessDenied(String::new())))
            .unwrap();
        assert_eq!(run.await, Err(Failure::ServiceUnavailable));
        store
            .apply(|bytes| {
                assert!(bytes == before);
                Ok(())
            })
            .unwrap();
    }

    use user::wifi_session;
    broker.request_name(format!("org.niti.UserSecret1.u{uid}")).await.unwrap();
    let endpoint = address.to_owned();
    let (opened, mut connections) = tokio::sync::mpsc::unbounded_channel();
    wifi_session::register(broker, uid, uid, move || {
        let endpoint = endpoint.clone();
        let opened = opened.clone();
        async move {
            let dedicated = Builder::address(endpoint.as_str()).build().await?;
            opened.send(()).unwrap();
            Ok(dedicated)
        }
    }).await.unwrap();
    let destination = broker.unique_name().unwrap();
    let control = zbus::Proxy::new(&daemon, destination, wifi_session::PATH, wifi_session::INTERFACE)
        .await.unwrap();
    let foreign = zbus::Proxy::new(user, destination, wifi_session::PATH, wifi_session::INTERFACE)
        .await.unwrap();
    let api = zbus::Proxy::new(&daemon, destination, user::PATH, user::INTERFACE).await.unwrap();
    let storage = zbus::Proxy::new(&daemon, "org.freedesktop.secrets",
        "/org/niti/sfera/test", "org.niti.sfera.test.Store").await.unwrap();
    let owner = provider.unique_name().unwrap().as_str();
    let initiator = user.unique_name().unwrap().as_str();
    let profile = zbus::OwnedObjectPath::try_from(PATH).unwrap();
    let active = zbus::OwnedObjectPath::try_from("/a10").unwrap();
    let selected = zbus::OwnedObjectPath::try_from(DEVICE).unwrap();
    assert!(control.call::<_, _, u64>("Prepare", &("old", initiator, UUID, "Lab", &selected, 10000u64)).await.is_err());
    let expired = ("expired-at-send", initiator, UUID, "Lab", &selected, owner, &profile, "wlan0", deadline_after(0));
    assert!(matches!(control.call::<_, _, u64>("Prepare", &expired).await,
        Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Unavailable"));
    for (uuid, ssid, device, nm, profile, iface) in [
        ("wrong", "Lab", DEVICE, owner, PATH, "wlan0"),
        (UUID, "Lab ", DEVICE, owner, PATH, "wlan0"),
        (UUID, "Lab", "/other_interface", owner, PATH, "wlan1"),
        (UUID, "Lab", DEVICE, initiator, PATH, "wlan0"),
        (UUID, "Lab", DEVICE, owner, "/other", "wlan0"),
        (UUID, "Lab", DEVICE, owner, PATH, "wlan1"),
    ] {
        let device = zbus::OwnedObjectPath::try_from(device).unwrap();
        let profile = zbus::OwnedObjectPath::try_from(profile).unwrap();
        let args = ("mismatch", initiator, uuid, ssid, device, nm, profile, iface, deadline_after(10000));
        assert!(matches!(control.call::<_, _, u64>("Prepare", &args).await,
            Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Denied"));
    }
    for id in [
        "early",
        "lost",
        "expired",
        "before-cancel",
        "before-expiry",
        "before-revoke",
        "invalid",
        "cancel",
        "replacement",
        "broker-lost",
        "provider-denied",
        "ownership-lost",
        "cleanup-pending",
        "late-refusal",
        "run-first",
        "session-lost",
        "cancel-inactive",
        "removed",
        "skipped-save",
        "discard",
        "expired-save",
        "updated",
        "daemon-lost",
        "save-failed",
        "deadline-search",
        "deadline-write",
        "connected",
        "reused",
    ] {
        *device.active.lock().unwrap() = None;
        phase.store(2, SeqCst);
        let prepare = (id, initiator, UUID, "Lab", &selected, owner, &profile, "wlan0", deadline_after(10000));
        assert!(foreign.call::<_, _, u64>("Prepare", &prepare).await.is_err());
        let slot: u64 = control.call("Prepare", &prepare).await.unwrap_or_else(|e| panic!("Prepare {id}: {e}"));
        let request = (slot, id);
        assert!(control.call::<_, _, u64>("Prepare", &prepare).await.is_err());
        assert!(foreign.call::<_, _, ()>("Cancel", &request).await.is_err());
        assert!(foreign.call::<_, _, zbus::OwnedObjectPath>("Run", &request).await.is_err());
        assert!(control.call::<_, _, zbus::OwnedObjectPath>("Run", &(slot, "different")).await.is_err());
        let save = (slot, id, &active);
        assert!(control.call::<_, _, ()>("Save", &save).await.is_err());
        if id == "early" {
            control.call::<_, _, ()>("Cancel", &request).await.unwrap();
            assert!(api.call::<_, _, zbus::OwnedFd>("Open", &request).await.is_err());
            assert!(control.call::<_, _, zbus::OwnedObjectPath>("Run", &request).await.is_err());
            continue;
        }
        if id == "lost" || id == "expired" {
            let run = control.call::<_, _, zbus::OwnedObjectPath>("Run", &request);
            tokio::pin!(run);
            tokio::select! {
                outcome = &mut run => panic!("Run completed before Open: {outcome:?}"),
                ready = connections.recv() => ready.unwrap(),
            }
            let expected = if id == "lost" {
                daemon.release_name("org.niti.v1").await.unwrap();
                daemon.request_name("org.niti.v1").await.unwrap();
                "org.niti.UserWifi1.Error.Denied"
            } else {
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(10)).await;
                tokio::time::resume();
                "org.niti.UserWifi1.Error.Unavailable"
            };
            assert!(matches!(run.await, Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == expected), "{id}");
            assert!(api.call::<_, _, zbus::OwnedFd>("Open", &request).await.is_err());
            continue;
        }
        let run = control.call::<_, _, zbus::OwnedObjectPath>("Run", &request);
        tokio::pin!(run);
        if id == "run-first" {
            tokio::select! {
                _ = &mut run => panic!("Run before Open"),
                ready = connections.recv() => ready.unwrap(),
            }
        }
        let writer: zbus::OwnedFd = api.call("Open", &request).await.unwrap();
        let mut writer = fs::File::from(std::os::fd::OwnedFd::from(writer));
        writer.write_all(b"synthetic-confirmed").unwrap();
        if id.starts_with("before-") {
            tokio::select! {
                _ = &mut run => panic!("Run completed before EOF"),
                ready = connections.recv() => ready.unwrap(),
            }
            let expected = match id {
                "before-cancel" => {
                    control.call::<_, _, ()>("Cancel", &request).await.unwrap();
                    "org.niti.UserWifi1.Error.Cancelled"
                }
                "before-expiry" => {
                    tokio::time::pause();
                    tokio::time::advance(std::time::Duration::from_secs(10)).await;
                    tokio::time::resume();
                    "org.niti.UserWifi1.Error.Unavailable"
                }
                _ => {
                    daemon.release_name("org.niti.v1").await.unwrap();
                    daemon.request_name("org.niti.v1").await.unwrap();
                    "org.niti.UserWifi1.Error.Denied"
                }
            };
            assert!(
                matches!(run.await, Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == expected),
                "{id}"
            );
            assert!(registrations.try_recv().is_err() && activations.try_recv().is_err());
            assert!(writer.write_all(b"x").is_err());
            continue;
        }
        if id == "invalid" {
            writer.write_all(b"\n").unwrap();
            drop(writer);
            assert!(
                matches!(run.await, Err(zbus::Error::MethodError(name, detail, _))
                if name.as_str() == "org.niti.UserWifi1.Error.InvalidArg"
                    && detail.as_deref().unwrap_or_default().is_empty())
            );
            assert!(registrations.try_recv().is_err() && activations.try_recv().is_err());
            connections.try_recv().unwrap();
            continue;
        }
        drop(writer);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("activation missing: {outcome:?}"),
            call = activations.recv() => call.unwrap(),
        };
        assert_eq!(name, registrations.try_recv().unwrap());
        if id != "run-first" {
            connections.try_recv().unwrap();
        }
        assert!(control
            .call::<_, _, zbus::OwnedObjectPath>("Run", &request)
            .await
            .is_err());
        if matches!(id, "cancel" | "replacement" | "reused" | "late-refusal") {
            let cancel = control.call::<_, _, ()>("Cancel", &request);
            tokio::pin!(cancel);
            tokio::select! {
                result = &mut cancel => panic!("Cancel returned before the activation reply: {result:?}"),
                result = &mut run => assert!(matches!(result, Err(zbus::Error::MethodError(name, _, _))
                    if name.as_str() == "org.niti.UserWifi1.Error.Cancelled")),
            }
            assert!(control
                .call::<_, _, u64>("Prepare", &prepare)
                .await
                .is_err());
            if id == "late-refusal" {
                response
                    .send(Err(zbus::fdo::Error::AccessDenied(String::new())))
                    .unwrap();
                cancel.await.unwrap();
                assert!(deactivations.try_recv().is_err());
                continue;
            }
            let dbus = zbus::fdo::DBusProxy::new(&provider).await.unwrap();
            let mut closed = dbus
                .receive_name_owner_changed_with_args(&[(0, name.as_str())])
                .await
                .unwrap();
            phase.store(1, SeqCst);
            *device.active.lock().unwrap() = Some(if id == "replacement" {
                "/replacement"
            } else {
                "/a10"
            });
            if id == "reused" {
                for member in ["DeviceRemoved", "DeviceAdded"] {
                    provider
                        .emit_signal(
                            None::<&str>,
                            "/org/freedesktop/NetworkManager",
                            NAME,
                            member,
                            &(&selected,),
                        )
                        .await
                        .unwrap();
                }
            }
            response.send(Ok(active.clone())).unwrap();
            use futures::StreamExt;
            tokio::time::timeout(std::time::Duration::from_secs(10), closed.next())
                .await
                .unwrap()
                .unwrap();
            if id == "reused" {
                assert!(matches!(cancel.await,
                    Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Unavailable"));
                assert_eq!(*device.active.lock().unwrap(), Some("/a10"));
            } else {
                cancel.await.unwrap();
                assert_eq!(deactivations.try_recv().unwrap(), active);
                assert_eq!(phase.load(SeqCst), 4);
                let expected = (id == "replacement").then_some("/replacement");
                assert_eq!(*device.active.lock().unwrap(), expected);
            }
            assert!(deactivations.try_recv().is_err());
            continue;
        }
        if id == "broker-lost" {
            let dbus = zbus::fdo::DBusProxy::new(&provider).await.unwrap();
            let mut closed = dbus
                .receive_name_owner_changed_with_args(&[(0, name.as_str())])
                .await
                .unwrap();
            broker
                .release_name(format!("org.niti.UserSecret1.u{uid}"))
                .await
                .unwrap();
            broker
                .request_name(format!("org.niti.UserSecret1.u{uid}"))
                .await
                .unwrap();
            assert!(
                matches!(run.await, Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.niti.UserWifi1.Error.Denied")
            );
            *device.active.lock().unwrap() = Some("/a10");
            response.send(Ok(active.clone())).unwrap();
            use futures::StreamExt;
            tokio::time::timeout(std::time::Duration::from_secs(10), closed.next())
                .await
                .unwrap()
                .unwrap();
            control.call::<_, _, ()>("Cancel", &request).await.unwrap();
            assert_eq!(deactivations.try_recv().unwrap(), active);
            continue;
        }
        if id == "provider-denied" {
            response
                .send(Err(zbus::fdo::Error::AccessDenied(String::new())))
                .unwrap();
            assert!(
                matches!(run.await, Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.niti.UserWifi1.Error.Unavailable")
            );
            control.call::<_, _, ()>("Cancel", &request).await.unwrap();
            assert!(deactivations.try_recv().is_err());
            continue;
        }
        storage.call_method("ClearCalls", &()).await.unwrap();
        *device.active.lock().unwrap() = Some("/a10");
        response.send(Ok(active.clone())).unwrap();
        let agent = zbus::Proxy::new(
            &provider,
            name.as_str(),
            "/org/freedesktop/NetworkManager/SecretAgent",
            "org.freedesktop.NetworkManager.SecretAgent",
        )
        .await
        .unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let data: Reply = agent
            .call(
                "GetSecrets",
                &(
                    Bound.get_settings(),
                    path,
                    SECURITY,
                    Vec::<String>::new(),
                    1u32,
                ),
            )
            .await
            .unwrap();
        assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "synthetic-confirmed");
        assert_eq!(run.await.unwrap(), active);
        assert!(agent
            .call::<_, _, Reply>(
                "GetSecrets",
                &(
                    Bound.get_settings(),
                    &profile,
                    SECURITY,
                    Vec::<String>::new(),
                    1u32
                )
            )
            .await
            .is_err());
        assert!(foreign.call::<_, _, ()>("Save", &save).await.is_err());
        assert!(control
            .call::<_, _, ()>("Save", &(slot, id, &profile))
            .await
            .is_err());
        let calls: String = storage.call("Calls", &()).await.unwrap();
        assert!(!calls.contains("open_session") && !calls.contains("create_item"));
        if id == "discard" {
            let denied = |result: zbus::Result<()>| {
                assert!(matches!(result, Err(zbus::Error::MethodError(name, _, _))
                    if name.as_str() == "org.niti.UserWifi1.Error.Denied"));
            };
            denied(foreign.call("Discard", &save).await);
            denied(control.call("Discard", &(slot ^ 1, id, &active)).await);
            denied(control.call("Discard", &(slot, "different", &active)).await);
            denied(control.call("Discard", &(slot, id, &profile)).await);
            control.call::<_, _, ()>("Discard", &save).await.unwrap();
            denied(control.call("Discard", &save).await);
            assert!(control.call::<_, _, ()>("Save", &save).await.is_err());
            assert!(control.call::<_, _, ()>("Cancel", &request).await.is_err());
            assert_eq!(*device.active.lock().unwrap(), Some("/a10"));
            let after: String = storage.call("Calls", &()).await.unwrap();
            assert_eq!(calls, after);
            continue;
        }
        if matches!(
            id,
            "skipped-save" | "expired-save" | "updated" | "daemon-lost"
        ) {
            if id == "updated" {
                let emitter = zbus::object_server::SignalEmitter::new(&provider, PATH).unwrap();
                Saved::updated(&emitter).await.unwrap();
            } else if id == "daemon-lost" {
                daemon.release_name("org.niti.v1").await.unwrap();
                daemon.request_name("org.niti.v1").await.unwrap();
            } else {
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(10)).await;
                tokio::time::resume();
            }
            let next = (
                "next",
                initiator,
                UUID,
                "Lab",
                &selected,
                owner,
                &profile,
                "wlan0",
                deadline_after(10000),
            );
            assert!(matches!(control.call::<_, _, u64>("Prepare", &next).await,
                Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Busy"));
            if id == "skipped-save" {
                control.call::<_, _, ()>("Cancel", &request).await.unwrap();
                assert_eq!(deactivations.try_recv().unwrap(), active);
                assert!(device.active.lock().unwrap().is_none());
                assert!(control.call::<_, _, ()>("Cancel", &request).await.is_err());
                continue;
            }
            if id == "daemon-lost" {
                // Even the same sender, after reacquiring org.niti.v1, cannot
                // take over either decision on the previous daemon's receipt.
                assert!(control.call::<_, _, ()>("Cancel", &request).await.is_err());
                assert!(control.call::<_, _, ()>("Cancel", &request).await.is_err());
                assert!(control.call::<_, _, ()>("Save", &save).await.is_err());
                assert_eq!(*device.active.lock().unwrap(), Some("/a10"));
            }
            if id == "expired-save" {
                assert!(control.call::<_, _, ()>("Save", &save).await.is_err());
                assert!(control.call::<_, _, ()>("Cancel", &request).await.is_err());
                assert_eq!(*device.active.lock().unwrap(), Some("/a10"));
            }
            *device.active.lock().unwrap() = None;
            server.remove::<Active, _>("/a10").await.unwrap();
            let next_slot: u64 = control.call("Prepare", &next).await.unwrap();
            assert!(deactivations.try_recv().is_err());
            server
                .at(
                    "/a10",
                    Active {
                        case: "ok",
                        state: phase.clone(),
                        observed: Default::default(),
                    },
                )
                .await
                .unwrap();
            *device.active.lock().unwrap() = Some("/a10");
            assert!(foreign.call::<_, _, ()>("Cancel", &request).await.is_err());
            assert!(control
                .call::<_, _, ()>("Cancel", &(slot, "other"))
                .await
                .is_err());
            assert!(
                matches!(control.call::<_, _, ()>("Cancel", &(next_slot, id)).await,
                Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Denied")
            );
            if id == "updated" {
                control.call::<_, _, ()>("Cancel", &request).await.unwrap();
                assert_eq!(*device.active.lock().unwrap(), Some("/a10"));
                assert!(deactivations.try_recv().is_err());
            } else {
                assert!(matches!(control.call::<_, _, ()>("Save", &save).await,
                    Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Denied"));
                assert!(matches!(control.call::<_, _, ()>("Cancel", &request).await,
                    Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Denied"));
                assert_eq!(*device.active.lock().unwrap(), Some("/a10"));
                assert!(deactivations.try_recv().is_err());
            }
            control
                .call::<_, _, ()>("Cancel", &(next_slot, "next"))
                .await
                .unwrap();
            let calls: String = storage.call("Calls", &()).await.unwrap();
            assert!(!calls.contains("create_item"));
            continue;
        }
        if matches!(
            id,
            "cleanup-pending" | "run-first" | "cancel-inactive" | "removed"
        ) {
            if id == "cleanup-pending" {
                refuse.store(true, SeqCst);
                assert!(matches!(control.call::<_, _, ()>("Cancel", &request).await,
                    Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Unavailable"));
                assert_eq!(deactivations.try_recv().unwrap(), active);
                assert!(control
                    .call::<_, _, u64>("Prepare", &prepare)
                    .await
                    .is_err());
                refuse.store(false, SeqCst);
            }
            if id == "cancel-inactive" {
                session.active.store(false, SeqCst);
            }
            if id == "removed" {
                remove.store(true, SeqCst);
            }
            control.call::<_, _, ()>("Cancel", &request).await.unwrap();
            session.active.store(true, SeqCst);
            assert_eq!(deactivations.try_recv().unwrap(), active);
            assert!(device.active.lock().unwrap().is_none());
            if id == "removed" {
                let next = (
                    "after-removal",
                    initiator,
                    UUID,
                    "Lab",
                    &selected,
                    owner,
                    &profile,
                    "wlan0",
                    deadline_after(10000),
                );
                let next_slot: u64 = control.call("Prepare", &next).await.unwrap();
                control
                    .call::<_, _, ()>("Cancel", &(next_slot, "after-removal"))
                    .await
                    .unwrap();
                server
                    .at(
                        "/a10",
                        Active {
                            case: "ok",
                            state: phase.clone(),
                            observed: Default::default(),
                        },
                    )
                    .await
                    .unwrap();
            }
            continue;
        }
        if id.starts_with("deadline-") {
            use tokio::io::AsyncWriteExt;
            let barrier = root.join(id.strip_prefix("deadline-").unwrap());
            let listener = tokio::net::UnixListener::bind(&barrier).unwrap();
            let waiting = control.call::<_, _, ()>("Save", &save);
            tokio::pin!(waiting);
            let mut blocked = tokio::select! {
                _ = &mut waiting => panic!("save did not wait for storage"),
                stream = listener.accept() => stream.unwrap().0,
            };
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(10)).await;
            tokio::time::resume();
            assert!(
                matches!(waiting.await, Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.niti.UserWifi1.Error.Unavailable")
            );
            assert!(
                matches!(control.call::<_, _, u64>("Prepare", &prepare).await,
                Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.UserWifi1.Error.Busy")
            );
            fs::remove_file(&barrier).unwrap();
            blocked.write_all(b"1").await.unwrap();
            let calls: String = storage.call("Calls", &()).await.unwrap();
            assert_eq!(calls.contains("create_item"), id == "deadline-write");
            match control.call::<_, _, ()>("Cancel", &request).await {
                Ok(()) => (),
                Err(zbus::Error::MethodError(name, _, _))
                    if name.as_str() == "org.niti.UserWifi1.Error.Denied" =>
                {
                    ()
                }
                _ => panic!("storage worker did not drain"),
            }
            let calls: String = storage.call("Calls", &()).await.unwrap();
            assert_eq!(calls.contains("create_item"), id == "deadline-write");
            assert!(deactivations.try_recv().is_err());
            continue;
        }
        if id == "save-failed" {
            storage.call_method("ClearCalls", &()).await.unwrap();
            storage
                .call_method("SetMode", &("unavailable",))
                .await
                .unwrap();
        } else if id == "ownership-lost" {
            link.0.store(true, SeqCst);
        } else if id == "session-lost" {
            session.active.store(false, SeqCst);
        }
        if matches!(id, "save-failed" | "ownership-lost" | "session-lost") {
            let expected = if id == "save-failed" {
                "org.niti.UserWifi1.Error.Unavailable"
            } else {
                "org.niti.UserWifi1.Error.Denied"
            };
            assert!(
                matches!(control.call::<_, _, ()>("Save", &save).await, Err(zbus::Error::MethodError(name, detail, _))
                if name.as_str() == expected && detail.as_deref().unwrap_or_default().is_empty()),
                "{id}"
            );
            if id == "save-failed" {
                let calls: String = storage.call("Calls", &()).await.unwrap();
                assert!(calls.contains("open_session"));
                storage.call_method("SetMode", &("ok",)).await.unwrap();
            }
            link.0.store(false, SeqCst);
            session.active.store(true, SeqCst);
            assert!(control.call::<_, _, ()>("Save", &save).await.is_err());
            assert!(control.call::<_, _, ()>("Cancel", &request).await.is_err());
            let calls: String = storage.call("Calls", &()).await.unwrap();
            assert!(!calls.contains("create_item"));
            assert!(deactivations.try_recv().is_err());
            assert_eq!(*device.active.lock().unwrap(), Some("/a10"));
            store
                .apply(|bytes| {
                    assert!(bytes == "synthetic-замена".as_bytes());
                    Ok(())
                })
                .unwrap();
            continue;
        }
        control.call::<_, _, ()>("Save", &save).await.unwrap();
        assert!(control.call::<_, _, ()>("Save", &save).await.is_err());
        assert!(control
            .call::<_, _, zbus::OwnedObjectPath>("Run", &request)
            .await
            .is_err());
    }
}
