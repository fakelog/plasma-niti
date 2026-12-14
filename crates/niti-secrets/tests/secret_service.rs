use niti_secrets::{user::store::WifiPsk, Failure};
use niti_secrets::{user::UserChannel, Authorization};
use std::{io::Write, sync::atomic::Ordering::SeqCst};
use tokio::sync::oneshot;
use zbus::connection::Builder;

#[path = "../../niti-daemon/tests/common/login_fixture.rs"]
mod login_fixture;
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
        store.apply(|bytes| {
            assert!(bytes == "synthetic-замена".as_bytes());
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
