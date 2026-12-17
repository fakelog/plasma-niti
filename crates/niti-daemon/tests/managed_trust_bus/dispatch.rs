use super::*;
use super::private_bus::assert_private_bus_address;
use niti_core::TrustRequest;
use niti_core::trust_store::dispatch::{LaunchRequest, SessionRunner, TrustLauncher};
use niti_helper::managed_trust::dispatch::{execute, read_helper_input};
use niti_daemon::other::trust::dispatch::TrustDispatch;
use tokio::sync::{mpsc, oneshot};

#[path = "../common/login_fixture.rs"]
mod login_fixture;

const PATH: &str = "/org/niti/TrustDispatch1";
const INTERFACE: &str = "org.niti.TrustDispatch1";

struct Launcher {
    available: Arc<std::sync::atomic::AtomicBool>,
    probes: Arc<std::sync::atomic::AtomicUsize>,
    launches: mpsc::UnboundedSender<(String, oneshot::Sender<()>)>,
}

#[interface(name = "org.niti.TrustLauncher1")]
impl Launcher {
    fn ready(&self) -> bool {
        self.probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.available.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn launch(&self, id: String) {
        let (exit, wait) = oneshot::channel();
        self.launches.send((id, exit)).unwrap();
        wait.await.unwrap();
    }
}

pub(super) fn denied<T: std::fmt::Debug>(result: zbus::Result<T>) {
    const DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
    match result.unwrap_err() {
        zbus::Error::MethodError(name, _, _) => assert_eq!(name.as_str(), DENIED),
        zbus::Error::FDO(error) => assert_eq!(zbus::DBusError::name(error.as_ref()).as_str(), DENIED),
        other => panic!("expected AccessDenied, got {other:?}"),
    }
}

type Claim = (bool, String, String, bool);

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_for_exit(mut child: ChildGuard) -> std::process::ExitStatus {
    tokio::task::spawn_blocking(move || {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        use rustix::process::{pidfd_open, Pid, PidfdFlags};
        let pid = child.0.id();
        let fd = pidfd_open(Pid::from_raw(pid as i32).unwrap(), PidfdFlags::empty()).unwrap();
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        let timeout = Timespec { tv_sec: 10, tv_nsec: 0 };
        assert_eq!(poll(&mut fds, Some(&timeout)).unwrap(), 1);
        assert!(fds[0].revents().contains(PollFlags::IN));
        child.0.wait().unwrap()
    }).await.unwrap()
}

#[test]
fn launch_input_rejects_extra_authority_and_noncanonical_identifiers() {
    let id = "d8f6767a-bb99-4fcf-9a6b-810c4329ca78";
    for input in [
        serde_json::json!(["org.niti.v1", id]),
        serde_json::json!([":1.5", id, 0]),
        serde_json::json!([":1.5", id.to_uppercase()]),
        serde_json::json!([":1.5", "user-token"]),
        serde_json::json!([":1.5", "00000000-0000-0000-0000-000000000000"]),
    ] {
        assert!(LaunchRequest::receive(input.to_string().as_bytes(), 1000).is_err());
    }
}

#[tokio::test]
async fn session_launcher_reports_registration_loss_on_bus_shutdown() {
    let bus = PrivateBus::start();
    let receiver = connect(&bus.address()).await;
    let name = format!("org.niti.TrustLauncher1.u{}", rustix::process::getuid().as_raw());
    receiver.request_name(name.as_str()).await.unwrap();
    let watch = TrustLauncher::watch_registration(&receiver, &name).await.unwrap();
    drop(bus);
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), watch).await.unwrap();
    assert!(matches!(result, Err(niti_core::ApiError::ServiceUnavailable)));
}

#[tokio::test]
async fn session_launch_replaces_stdin_before_exec_and_claims_once() {
    use niti_helper::managed_trust::{filesystem::{read_receipt, FixtureBackend}, transaction::{Change, Outcome}};
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::process::{Command, Stdio};
    const STAGE: &str = "NITI_TEST_SESSION_STAGE";
    const ADDRESS: &str = "NITI_TEST_PRIVATE_ADDRESS";

    let name = std::thread::current().name().unwrap().to_owned();
    if let Ok(stage) = std::env::var(STAGE) {
        let address = std::env::var(ADDRESS).unwrap();
        assert_private_bus_address(&address);
        let connection = connect(&address).await;
        let uid = rustix::process::getuid().as_raw();
        if stage == "arm" {
            let request = LaunchRequest::receive(std::io::stdin().lock(), uid).unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", &name, "--nocapture"]).env(STAGE, "helper");
            return request.exec(connection, &mut command).await.unwrap();
        }
        assert_eq!(stage, "helper");
        let id = read_helper_input(std::io::stdin().lock()).unwrap();
        let tree = std::env::current_dir().unwrap();
        assert_eq!(format!("unix:path={}/bus", tree.parent().unwrap().display()), address);
        assert_eq!(tree.file_name().unwrap(), "writer");
        execute(&connection, uid, uid, &id, |_, _| {
            let root = File::open(&tree).unwrap();
            Ok(Box::new(FixtureBackend::open(&root, false).unwrap()))
        }).await.unwrap();
        let proxy = Proxy::new(&connection, "org.niti.v1", PATH, INTERFACE).await.unwrap();
        denied(proxy.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        return;
    }

    struct Runner {
        tree: std::path::PathBuf,
        address: String,
        name: String,
        session: login_fixture::Session,
        status: mpsc::UnboundedSender<std::process::ExitStatus>,
        cancel: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl SessionRunner for Runner {
        async fn run(&self, request: LaunchRequest) -> niti_core::Result<()> {
            if self.cancel.swap(false, std::sync::atomic::Ordering::SeqCst) {
                request.arm(&connect(&self.address).await).await?;
                return Err(niti_core::ApiError::AuthRequired);
            }
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.current_dir(&self.tree).args(["--exact", &self.name, "--nocapture"]).env_clear()
                .env(STAGE, "arm").env(ADDRESS, &self.address).env("TMPDIR", std::env::temp_dir()).stdin(Stdio::piped());
            if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
                command.env("LD_LIBRARY_PATH", path);
            }
            let mut child = ChildGuard(command.spawn().unwrap());
            self.session.worker.store(child.0.id(), std::sync::atomic::Ordering::SeqCst);
            request.send(child.0.stdin.take().unwrap())?;
            self.status.send(wait_for_exit(child).await).unwrap();
            Ok(())
        }
    }

    let bus = PrivateBus::start();
    let address = bus.address();
    let daemon = connect(&address).await;
    let client = connect(&address).await;
    let receiver = connect(&address).await;
    let uid = rustix::process::getuid().as_raw();
    let session = login_fixture::serve(&daemon, uid).await;
    let dispatch = TrustDispatch::new(uid);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let (status, mut exits) = mpsc::unbounded_channel();
    let tree = bus.dir().path().join("writer");
    let ca = include_bytes!("../../../../helper/tests/fixtures/ca.pem");
    let file = format!("niti-{}.pem", ID.strip_prefix("sha256:").unwrap());
    let path = |dir: &str| tree.join(dir).join(&file);
    fs::DirBuilder::new().mode(0o700).create(&tree).unwrap();
    for dir in ["source", "anchors", "effective", "secondary", "state"] {
        fs::DirBuilder::new().mode(0o700).create(tree.join(dir)).unwrap();
    }
    File::options().write(true).create_new(true).mode(0o600)
        .open(path("source")).unwrap().write_all(ca).unwrap();
    let root = File::open(&tree).unwrap();
    drop(FixtureBackend::open(&root, true).unwrap());
    let launcher = TrustLauncher::new(uid, Runner {
        tree: tree.clone(), address, name, session, status, cancel: true.into(),
    });
    receiver.object_server().at("/org/niti/TrustLauncher1", launcher).await.unwrap();
    receiver.request_name(format!("org.niti.TrustLauncher1.u{uid}").as_str()).await.unwrap();
    let store = Arc::new(executor::FixtureStore::default());
    let (state, _) = install_with_dispatch(&daemon, bus.dir(), true, Some(store.clone()), Some(dispatch)).await;
    let api = Proxy::new(&client, "org.niti.v1", OBJECT_PATH, "org.niti.v1.Credential").await.unwrap();
    let canceled = (ID, true, "session-cancel");
    let rejected = async |args: (&str, bool, &str)| {
        let result = api.call::<_, _, Dictionary>("SetTrust", &args).await;
        match result {
            Err(zbus::Error::MethodError(name, _, _)) => name.to_string(),
            other => panic!("expected rejection: {other:?}"),
        }
    };
    assert_eq!(rejected(canceled).await, "org.niti.error.ServiceUnavailable");
    assert!(state.pending_trust().await.unwrap().is_some());
    assert_eq!(rejected((ID, false, "session-cancel")).await, "org.niti.error.Conflict");
    store.fail_query();
    assert_eq!(rejected(canceled).await, "org.niti.error.ServiceUnavailable");
    assert!(exits.try_recv().is_err());
    assert_eq!(rejected(canceled).await, "org.niti.error.Failed");
    assert!(exits.try_recv().unwrap().success());
    assert!(state.pending_trust().await.unwrap().is_none());
    assert!(state.drain_events(0).await.unwrap().is_empty());
    let fenced = Change { operation_id: canceled.2.into(), credential_id: ID.into(), trusted: true };
    assert_eq!(read_receipt(&root, &fenced).unwrap().unwrap().outcome, Ok(Outcome::NotApplied));
    assert_eq!(rejected(canceled).await, "org.niti.error.Failed");
    assert!(exits.try_recv().is_err());
    assert!(!path("anchors").try_exists().unwrap());
    for (token, trusted) in [("session-exec", true), ("session-remove", false)] {
        let args = (ID, trusted, token);
        let reply: Dictionary = api.call("SetTrust", &args).await.unwrap();
        assert_eq!(reply["operation_id"].downcast_ref::<&str>().unwrap(), token);
        assert!(exits.try_recv().unwrap().success());
        assert!(state.pending_trust().await.unwrap().is_none());
        let change = Change { operation_id: token.into(), credential_id: ID.into(), trusted };
        assert_eq!(read_receipt(&root, &change).unwrap().unwrap().outcome, Ok(Outcome::Applied));
        for dir in ["anchors", "effective", "secondary"] {
            if trusted {
                assert_eq!(fs::read(path(dir)).unwrap(), ca);
            } else {
                assert!(!path(dir).try_exists().unwrap());
            }
        }
        let _: Dictionary = api.call("SetTrust", &args).await.unwrap();
        assert!(exits.try_recv().is_err());
    }
    assert_eq!(fs::read(path("source")).unwrap(), ca);
}

#[test]
fn helper_dispatch_rejects_duplicate_or_injected_arguments() {
    let id = "d8f6767a-bb99-4fcf-9a6b-810c4329ca78";
    let valid = format!(r#"{{"action":"trust_dispatch","payload":{{"launch_id":"{id}"}}}}"#);
    assert_eq!(read_helper_input(valid.as_bytes()).unwrap(), id);
    for bad in [
        valid.replace("trust_dispatch", "add"),
        valid.replace(id, "public-token"),
        valid.replace("\"payload\"", "\"uid\":0,\"payload\""),
        valid.replace("\"launch_id\"", "\"trusted\":true,\"launch_id\""),
        valid.replace("\"launch_id\"", &format!("\"launch_id\":\"{id}\",\"launch_id\"")),
        valid.replace("\"action\"", "\"action\":\"trust_dispatch\",\"action\""),
        format!(r#"{{"action":"trust_dispatch","payload":["{id}"]}}"#),
        format!(r#"["trust_dispatch",{{"launch_id":"{id}"}}]"#),
        format!("{valid}{valid}"),
    ] {
        assert!(read_helper_input(bad.as_bytes()).is_err());
    }
}

#[tokio::test]
async fn only_the_process_armed_before_exec_can_claim() {
    use std::io::{BufRead, Read, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let stage = "NITI_TEST_DISPATCH_STAGE";
    let exe = std::env::current_exe().unwrap();
    let name = std::thread::current().name().unwrap().to_owned();
    if let Ok(phase) = std::env::var(stage) {
        let mut input = String::new();
        std::io::stdin().lock().read_line(&mut input).unwrap();
        let (address, id, uid): (String, String, u32) = serde_json::from_str(&input).unwrap();
        assert_private_bus_address(&address);
        let connection = connect(&address).await;
        let proxy = Proxy::new(&connection, "org.niti.v1", PATH, INTERFACE).await.unwrap();
        if phase == "arm" {
            proxy.call::<_, _, ()>("Arm", &(&id,)).await.unwrap();
            drop(proxy);
            connection.close().await.unwrap();
            let mut control = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
            control.write_all(&[1]).unwrap();
            panic!("exec failed: {}", Command::new(exe).args(["--exact", &name, "--nocapture"])
                .env(stage, "claim").exec());
        }
        assert_eq!(phase, "claim");
        let claim: Claim = proxy.call("Claim", &(&id, uid)).await.unwrap();
        assert_eq!(claim, (false, "exec".to_owned(), ID.to_owned(), true));
        proxy.call::<_, _, ()>("Complete", &(&id, ("exec", ID, true, "Applied"))).await.unwrap();
        return;
    }

    let bus = PrivateBus::start();
    let address = bus.address();
    let daemon = connect(&address).await;
    let client = connect(&address).await;
    let uid = zbus::fdo::DBusProxy::new(&client).await.unwrap()
        .get_connection_unix_user(client.unique_name().unwrap().to_owned().into()).await.unwrap();
    let session = login_fixture::serve(&daemon, uid).await;
    let dispatch = TrustDispatch::new(uid);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    daemon.request_name("org.niti.v1").await.unwrap();
    let request = TrustRequest::new(uid, ID, true, "exec".into()).unwrap();
    let sender = client.unique_name().unwrap().to_string();
    let receipt = dispatch.run((&request).into(), &sender, |_, id| async move {
        let (mut pipe, child_pipe) = UnixStream::pair().unwrap();
        let mut child = Command::new(exe);
        child.args(["--exact", &name, "--nocapture"]).env_clear().env(stage, "arm")
            .env("TMPDIR", std::env::temp_dir()).stdin(Stdio::from(OwnedFd::from(child_pipe)));
        if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
            child.env("LD_LIBRARY_PATH", path);
        }
        let child = ChildGuard(child.spawn().unwrap());
        let pid = child.0.id();
        session.worker.store(pid, std::sync::atomic::Ordering::SeqCst);
        let input = serde_json::to_string(&(&address, &id, uid)).unwrap();
        writeln!(pipe, "{input}").unwrap();
        let mut pipe = tokio::task::spawn_blocking(move || {
            pipe.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut armed = [0];
            pipe.read_exact(&mut armed).unwrap();
            assert_eq!(armed, [1]);
            pipe
        }).await.unwrap();
        let impostor = Proxy::new(&client, "org.niti.v1", PATH, INTERFACE).await.unwrap();
        denied(impostor.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        writeln!(pipe, "{input}").unwrap();
        drop(pipe);
        let status = wait_for_exit(child).await;
        assert!(status.success());
    }).await.unwrap();
    assert_eq!(receipt.operation_id, "exec");
    assert_eq!(receipt.outcome, niti_core::TrustOutcome::Applied);
}

#[tokio::test]
async fn executor_uid_is_checked_independently_of_the_claimed_initiator() {
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let client = connect(&bus.address()).await;
    let uid = zbus::fdo::DBusProxy::new(&client).await.unwrap()
        .get_connection_unix_user(client.unique_name().unwrap().to_owned().into()).await.unwrap();
    let dispatch = TrustDispatch::new(uid ^ 1);
    login_fixture::serve(&daemon, uid).await;
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let proxy = Proxy::new(&client, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    let request = TrustRequest::new(uid, ID, true, "add".into()).unwrap();
    let launcher = connect(&bus.address()).await;
    let arm = Proxy::new(&launcher, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    let receipt = dispatch.run((&request).into(), client.unique_name().unwrap().as_str(), |_, id| async {
        arm.call::<_, _, ()>("Arm", &(&id,)).await.unwrap();
        denied(proxy.call::<_, _, Claim>("Claim", &(id, uid)).await);
    }).await;
    assert!(receipt.is_none());
}

#[tokio::test]
async fn cancellation_revokes_claim_without_resolving_the_initiators_reservation() {
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let worker = connect(&bus.address()).await;
    let uid = zbus::fdo::DBusProxy::new(&worker).await.unwrap()
        .get_connection_unix_user(worker.unique_name().unwrap().to_owned().into()).await.unwrap();
    let dispatch = TrustDispatch::new(uid);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let proxy = Proxy::new(&worker, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    let state = StateManager::new(Some(bus.dir().path().to_str().unwrap().into())).await.unwrap();
    let initiator = uid;
    login_fixture::serve(&daemon, uid).await;
    let request = TrustRequest::new(initiator, ID, true, "add".into()).unwrap();
    assert_eq!(state.begin_trust(&request, true).await.unwrap(), niti_core::TrustAdmission::Reserved);
    let (offer, offered) = oneshot::channel();
    let mut run = Box::pin(dispatch.run((&request).into(), daemon.unique_name().unwrap().as_str(), |owner, id| {
        offer.send((owner, id)).unwrap();
        std::future::pending()
    }));
    assert!(futures::poll!(&mut run).is_pending());
    let (owner, id) = offered.await.unwrap();
    assert_eq!(owner, initiator);
    let launcher = connect(&bus.address()).await;
    let arm = Proxy::new(&launcher, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    arm.call::<_, _, ()>("Arm", &(&id,)).await.unwrap();
    denied(proxy.call::<_, _, Claim>("Claim", &(&id, uid ^ 1)).await);
    let claimed: Claim = proxy.call("Claim", &(&id, initiator)).await.unwrap();
    assert_eq!(claimed, (false, "add".to_string(), ID.to_string(), true));
    drop(run);
    denied(proxy.call::<_, _, ()>("Complete", &(&id, ("add", ID, true, "Applied"))).await);
    assert_eq!(state.pending_trust().await.unwrap(), Some(request));
    assert!(state.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn claim_requires_a_live_caller_in_the_same_active_local_session() {
    use std::sync::atomic::Ordering::SeqCst;
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let worker = connect(&bus.address()).await;
    let client = connect(&bus.address()).await;
    let uid = zbus::fdo::DBusProxy::new(&worker).await.unwrap()
        .get_connection_unix_user(worker.unique_name().unwrap().to_owned().into()).await.unwrap();
    let dispatch = TrustDispatch::new(uid);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let proxy = Proxy::new(&worker, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    let request = TrustRequest::new(uid, ID, true, "add".into()).unwrap();
    let sender = client.unique_name().unwrap().to_string();
    let login = connect(&bus.address()).await;
    let launcher = connect(&bus.address()).await;
    let arm = Proxy::new(&launcher, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    let receipt = dispatch.run((&request).into(), &sender, |_, id| async move {
        arm.call::<_, _, ()>("Arm", &(&id,)).await.unwrap();
        denied(proxy.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        let session = login_fixture::serve(&login, uid).await;
        session.active.store(false, SeqCst);
        denied(proxy.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        session.active.store(true, SeqCst);
        session.remote.store(true, SeqCst);
        denied(proxy.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        session.remote.store(false, SeqCst);
        session.other_session.store(true, SeqCst);
        denied(proxy.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        for disconnect in [false, true] {
            let (entered, during) = oneshot::channel();
            let (resume, wait) = oneshot::channel();
            *session.pause.lock().unwrap() = Some((entered, wait));
            let interrupt = async {
                during.await.unwrap();
                if disconnect {
                    client.clone().close().await.unwrap();
                } else {
                    login.release_name("org.freedesktop.login1").await.unwrap();
                    login.request_name("org.freedesktop.login1").await.unwrap();
                }
                resume.send(()).unwrap();
            };
            let args = (&id, uid);
            let (reply, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::join!(proxy.call::<_, _, Claim>("Claim", &args), interrupt)
            }).await.unwrap();
            denied(reply);
        }
    }).await;
    assert!(receipt.is_none());
}

#[tokio::test]
async fn only_the_claiming_connection_can_confirm_a_reserved_operation() {
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let client = connect(&bus.address()).await;
    let worker = connect(&bus.address()).await;
    let uid = zbus::fdo::DBusProxy::new(&client).await.unwrap()
        .get_connection_unix_user(client.unique_name().unwrap().to_owned().into()).await.unwrap();
    let dispatch = TrustDispatch::new(uid);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let (launches, mut requests) = mpsc::unbounded_channel();
    let session = login_fixture::serve(&daemon, uid).await;
    let store = Arc::new(executor::FixtureStore::default());
    let (state, _) = install_with_dispatch(&daemon, bus.dir(), true, Some(store), Some(dispatch)).await;
    let api = Proxy::new(&client, "org.niti.v1", OBJECT_PATH, "org.niti.v1.Credential").await.unwrap();
    let owner = daemon.unique_name().unwrap().as_str();
    let helper = Proxy::new(&worker, owner, PATH, INTERFACE).await.unwrap();
    let other = Proxy::new(&client, owner, PATH, INTERFACE).await.unwrap();
    let args = (ID, true, "add");
    let reject = || async {
        let result = api.call::<_, _, Dictionary>("SetTrust", &args).await;
        assert!(matches!(result, Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.error.ServiceUnavailable"));
        assert!(state.pending_trust().await.unwrap().is_none());
        assert!(state.drain_events(0).await.unwrap().is_empty());
    };
    let registration = format!("org.niti.TrustLauncher1.u{uid}");
    let receiver = connect(&bus.address()).await;
    let available = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let launcher = Launcher { available: available.clone(), probes: probes.clone(), launches };
    receiver.object_server().at("/org/niti/TrustLauncher1", launcher).await.unwrap();
    reject().await;
    receiver.request_name(registration.as_str()).await.unwrap();
    reject().await;
    available.store(true, std::sync::atomic::Ordering::SeqCst);
    session.other_session.store(true, std::sync::atomic::Ordering::SeqCst);
    reject().await;
    let (entered, during) = oneshot::channel();
    let (resume, wait) = oneshot::channel();
    *session.pause.lock().unwrap() = Some((entered, wait));
    let replace = async {
        during.await.unwrap();
        receiver.release_name(registration.as_str()).await.unwrap();
        receiver.request_name(registration.as_str()).await.unwrap();
        resume.send(()).unwrap();
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(reject(), replace)
    }).await.unwrap();
    let submit = api.call::<_, _, Dictionary>("SetTrust", &args);
    let execute = async {
        let (id, exit) = requests.recv().await.unwrap();
        assert_ne!(id, "add");
        assert_eq!(state.pending_trust().await.unwrap(), Some(TrustRequest::new(uid, ID, true, "add".into()).unwrap()));
        let receipt = ("add", ID, true, "Applied");
        denied(helper.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        denied(other.call::<_, _, ()>("Arm", &("add",)).await);
        other.call::<_, _, ()>("Arm", &(&id,)).await.unwrap();
        let callback = Proxy::new(&receiver, owner, PATH, INTERFACE).await.unwrap();
        denied(callback.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        denied(helper.call::<_, _, ()>("Arm", &(&id,)).await);
        denied(other.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        denied(helper.call::<_, _, ()>("Complete", &(&id, receipt)).await);
        denied(helper.call::<_, _, Claim>("Claim", &("add", uid)).await);
        denied(helper.call::<_, _, Claim>("Claim", &(&id, uid ^ 1)).await);
        let claimed: Claim = helper.call("Claim", &(&id, uid)).await.unwrap();
        assert_eq!(claimed, (false, "add".to_string(), ID.to_string(), true));
        denied(helper.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        denied(other.call::<_, _, ()>("Complete", &(&id, receipt)).await);
        for wrong in [
            ("other", ID, true, "Applied"),
            ("add", ID, false, "Applied"),
            ("add", ID, true, "Unknown"),
            ("add", "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true, "Applied"),
        ] {
            denied(helper.call::<_, _, ()>("Complete", &(&id, wrong)).await);
        }
        helper.call::<_, _, ()>("Complete", &(&id, receipt)).await.unwrap();
        denied(helper.call::<_, _, ()>("Complete", &(&id, receipt)).await);
        exit.send(()).unwrap();
        id
    };
    let (reply, first) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(submit, execute)
    }).await.unwrap();
    assert_eq!(reply.unwrap()["operation_id"].downcast_ref::<&str>().unwrap(), "add");
    assert!(state.pending_trust().await.unwrap().is_none());
    assert_eq!(state.drain_events(0).await.unwrap().len(), 1);

    let before = probes.load(std::sync::atomic::Ordering::SeqCst);
    api.call::<_, _, Dictionary>("SetTrust", &args).await.unwrap();
    let conflict = api.call::<_, _, Dictionary>("SetTrust", &(ID, false, "add")).await;
    assert!(matches!(conflict, Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.error.Conflict"));
    assert_eq!(probes.load(std::sync::atomic::Ordering::SeqCst), before);

    let remove = (ID, false, "remove");
    let submit = api.call::<_, _, Dictionary>("SetTrust", &remove);
    let lose = async {
        let (id, exit) = requests.recv().await.unwrap();
        assert_ne!(id, first);
        other.call::<_, _, ()>("Arm", &(&id,)).await.unwrap();
        denied(helper.call::<_, _, Claim>("Claim", &(&first, uid)).await);
        let _: Claim = helper.call("Claim", &(&id, uid)).await.unwrap();
        exit.send(()).unwrap();
        id
    };
    let (reply, second) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(submit, lose)
    }).await.unwrap();
    assert!(matches!(reply, Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.error.ServiceUnavailable"));
    denied(helper.call::<_, _, ()>("Complete", &(&second, ("remove", ID, false, "Applied"))).await);
    assert_eq!(state.pending_trust().await.unwrap(), Some(TrustRequest::new(uid, ID, false, "remove".into()).unwrap()));
    assert_eq!(state.drain_events(0).await.unwrap().len(), 1);
}
