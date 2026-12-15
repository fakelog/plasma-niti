use niti_secrets::{user::store::WifiPsk, Failure};
use niti_secrets::{user::UserChannel, Authorization};
use std::{io::Write, sync::atomic::Ordering::SeqCst};
use tokio::sync::oneshot;
use zbus::connection::Builder;

#[path = "../../niti-daemon/tests/common/login_fixture.rs"]
mod login_fixture;
#[path = "common/network_manager.rs"]
mod network_manager;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}

fn start(command: &mut Command, root: &Path, ready: &str) -> Process {
    let mut child = Process(command.current_dir(root).stdin(Stdio::null())
        .stdout(Stdio::piped()).spawn().unwrap());
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert!(line.starts_with(ready), "fixture did not become ready");
    child
}

fn main() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let address = format!("unix:path={}/bus", root.path().display());
    fs::write(root.path().join("bus.conf"), format!(
        "<busconfig><type>session</type><listen>{address}</listen><auth>EXTERNAL</auth>\
         <policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/>\
         <allow send_destination=\"*\"/><allow receive_sender=\"*\"/></policy></busconfig>"
    )).unwrap();
    // Standalone, single-threaded harness: pin GLib to the private bus before initialization.
    for key in ["HOME", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"] {
        std::env::set_var(key, root.path());
    }
    std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &address);
    std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", format!("unix:path={}/absent", root.path().display()));
    let _bus = start(Command::new("dbus-daemon").args([
        "--config-file=bus.conf", "--nofork", "--print-address",
    ]), root.path(), &address);
    let double = concat!(env!("CARGO_MANIFEST_DIR"), "/../../sfera/tests/e2e/harness/secret_service_double.py");
    let _service = start(Command::new("python3").args(["-B", double]), root.path(),
                         "secret-service double owning org.freedesktop.secrets");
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
        check_activation(&address, &connection, &user, &session, &store).await;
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

struct Links;

#[zbus::interface(name = "org.freedesktop.network1.Manager")]
impl Links {
    fn list_links(&self) -> Vec<(i32, String, zbus::OwnedObjectPath)> {
        vec![(2, "wlan0".into(), "/link2".try_into().unwrap()),
             (3, "eth0".into(), "/link3".try_into().unwrap())]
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

struct NetworkManager(tokio::sync::mpsc::UnboundedSender<(
    String, oneshot::Sender<zbus::fdo::Result<zbus::OwnedObjectPath>>,
)>);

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
}

async fn check_activation(address: &str, broker: &zbus::Connection, user: &zbus::Connection,
                          session: &login_fixture::Session, store: &WifiPsk) {
    use network_manager::*;
    use niti_secrets::user::network_manager::Agent;
    let provider = Builder::address(address).build().await.unwrap();
    let device = Device::default();
    let (registered, mut registrations) = tokio::sync::mpsc::unbounded_channel();
    let server = provider.object_server();
    let (calls, mut activations) = tokio::sync::mpsc::unbounded_channel();
    server.at("/org/freedesktop/NetworkManager", NetworkManager(calls)).await.unwrap();
    server.at("/org/freedesktop/NetworkManager/AgentManager", Registry(registered)).await.unwrap();
    server.at("/org/freedesktop/NetworkManager/Settings", Manager).await.unwrap();
    server.at(PATH, Saved).await.unwrap();
    server.at(DEVICE, device.clone()).await.unwrap();
    provider.request_name(NAME).await.unwrap();
    let uid = rustix::process::getuid().as_raw();
    for (path, invalid) in [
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
        let data: Reply = proxy.call("GetSecrets", &(Saved.get_settings(), path, SECURITY,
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
            let saved = if expected.is_ok() { value } else { "synthetic-замена" };
            assert!(bytes == saved.as_bytes());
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
    networkd.object_server().at("/org/freedesktop/network1", Links).await.unwrap();
    networkd.object_server().at("/link2", link.clone()).await.unwrap();
    networkd.object_server().at("/link3", ethernet).await.unwrap();
    networkd.request_name("org.freedesktop.network1").await.unwrap();
    let iwd = Builder::address(address).build().await.unwrap();
    iwd.object_server().at("/", zbus::fdo::ObjectManager).await.unwrap();
    iwd.object_server().at("/station", Station).await.unwrap();
    let daemon = Builder::address(address).build().await.unwrap();
    daemon.request_name("org.niti.v1").await.unwrap();
    let api = zbus::Proxy::new(&daemon, local.unique_name().unwrap(), user::PATH, user::INTERFACE)
        .await.unwrap();
    server.at("/a10", Active {
        case: "ok", state: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2)),
        observed: std::sync::Mutex::new(None),
    }).await.unwrap();
    for id in ["revoked", "expiry", "after-open", "conflict", "networkd", "iwd", "takeover",
               "pending", "failed"] {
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
        store.apply(|bytes| {
            assert!(bytes != b"synthetic-confirmed");
            before.extend_from_slice(bytes);
            Ok(())
        }).unwrap();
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
        response.send(Err(zbus::fdo::Error::AccessDenied(String::new()))).unwrap();
        assert_eq!(run.await, Err(Failure::ServiceUnavailable));
        store.apply(|bytes| {
            assert!(bytes == before);
            Ok(())
        }).unwrap();
    }

    use user::wifi_session;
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
    for id in ["early", "lost", "expired", "cancel", "connected"] {
        let selected: zbus::OwnedObjectPath = DEVICE.try_into().unwrap();
        let prepare = (id, user.unique_name().unwrap().as_str(), UUID, "Lab", selected, 10000u64);
        assert!(foreign.call::<_, _, u64>("Prepare", &prepare).await.is_err());
        let slot: u64 = control.call("Prepare", &prepare).await.unwrap();
        let request = (slot, id);
        assert!(control.call::<_, _, u64>("Prepare", &prepare).await.is_err());
        assert!(foreign.call::<_, _, ()>("Cancel", &request).await.is_err());
        assert!(control.call::<_, _, ()>("Run", &(slot, "different")).await.is_err());
        if id == "early" {
            control.call::<_, _, ()>("Cancel", &request).await.unwrap();
            assert!(api.call::<_, _, zbus::OwnedFd>("Open", &request).await.is_err());
            assert!(control.call::<_, _, ()>("Run", &request).await.is_err());
            continue;
        }
        if id == "lost" || id == "expired" {
            let run = control.call::<_, _, ()>("Run", &request);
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
        let writer: zbus::OwnedFd = api.call("Open", &request).await.unwrap();
        fs::File::from(std::os::fd::OwnedFd::from(writer)).write_all(b"synthetic-confirmed").unwrap();
        let run = control.call::<_, _, ()>("Run", &request);
        tokio::pin!(run);
        let (name, response) = tokio::select! {
            outcome = &mut run => panic!("activation missing: {outcome:?}"),
            call = activations.recv() => call.unwrap(),
        };
        assert_eq!(name, registrations.try_recv().unwrap());
        assert!(control.call::<_, _, ()>("Run", &request).await.is_err());
        if id == "cancel" {
            control.call::<_, _, ()>("Cancel", &request).await.unwrap();
            assert!(matches!(run.await, Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.niti.UserWifi1.Error.Cancelled"));
            continue;
        }
        let agent = zbus::Proxy::new(&provider, name.as_str(), "/org/freedesktop/NetworkManager/SecretAgent",
            "org.freedesktop.NetworkManager.SecretAgent").await.unwrap();
        let path: zbus::OwnedObjectPath = PATH.try_into().unwrap();
        let data: Reply = agent.call("GetSecrets", &(Saved.get_settings(), path, SECURITY,
            Vec::<String>::new(), 1u32)).await.unwrap();
        assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "synthetic-confirmed");
        *device.active.lock().unwrap() = Some("/a10");
        response.send(Ok("/a10".try_into().unwrap())).unwrap();
        run.await.unwrap();
        assert!(control.call::<_, _, ()>("Run", &request).await.is_err());
    }
}
