use std::{
    io::{pipe, Write},
    os::fd::OwnedFd,
    sync::{Arc, Mutex},
};

use niti_core::{ApiError, DaemonApi, OperationId, StateManager};
use niti_daemon::{
    authorization::Authorizer,
    other::secrets::{Broker, Channel, Operations, Request, Scope, Use},
    OBJECT_PATH, WELL_KNOWN_NAME,
};
use zbus::{connection::Builder, Connection, Proxy};

#[path = "common/private_bus.rs"]
mod private_bus;
#[path = "common/leaks.rs"]
mod leaks;
#[path = "common/login_fixture.rs"]
mod login_fixture;
#[path = "secret_dispatch/network_manager.rs"]
mod network_manager;

struct Endpoint {
    scope: Scope,
    grant: Mutex<Option<niti_secrets::Authorization>>,
    reader: Mutex<Option<(niti_secrets::Lease, Option<niti_secrets::Pending>)>>,
}

impl Endpoint {
    fn new(scope: Scope) -> Arc<Self> {
        Arc::new(Self {
            scope,
            grant: Mutex::new(Some(niti_secrets::Authorization::granted())),
            reader: Mutex::default(),
        })
    }
}

impl Broker for Endpoint {
    fn open(&self, request: &Request) -> niti_core::Result<Channel> {
        if self.scope != request.scope {
            return Err(ApiError::AuthRequired);
        }
        let grant = self.grant.lock().unwrap();
        let (writer, lease, pending) = niti_secrets::channel(
            grant.as_ref().ok_or(ApiError::AuthRequired)?, 30000,
        ).map_err(|_| ApiError::ServiceUnavailable)?;
        *self.reader.lock().unwrap() = Some((lease, Some(pending)));
        Ok((writer.into(), OperationId::new().to_string(), 30000))
    }

    fn revoke(&self, _: &Request) {
        self.reader.lock().unwrap().take();
    }
}

async fn client(bus: &private_bus::PrivateBus) -> Connection {
    Builder::address(bus.address().as_str()).build().await.unwrap()
}

#[tokio::test]
async fn user_broker_hands_only_the_writer_to_the_bound_daemon_once() {
    use niti_secrets::{user::{Broker, INTERFACE, PATH}, Authorization, Failure};
    let Some(marker) = leaks::Marker::isolated() else { return };
    let bus = private_bus::PrivateBus::start();
    let daemon = client(&bus).await;
    let broker = client(&bus).await;
    let user = client(&bus).await;
    let login = client(&bus).await;
    let uid = rustix::process::getuid().as_raw();
    login_fixture::serve(&login, uid).await;
    daemon.request_name(WELL_KNOWN_NAME).await.unwrap();
    let grant = Authorization::granted();
    let sender = user.unique_name().unwrap();
    let wrong = Broker::register(&client(&bus).await, uid.wrapping_add(1)).await.unwrap();
    assert!(matches!(wrong.admit("wifi", sender.clone(), &grant, 10000).await,
                     Err(Failure::AuthRequired)));
    let service = Broker::register(&broker, uid).await.unwrap();
    let destination = broker.unique_name().unwrap().as_str();
    let owner = Proxy::new(&daemon, destination, PATH, INTERFACE).await.unwrap();
    let stranger = Proxy::new(&user, destination, PATH, INTERFACE).await.unwrap();
    let denied = |reply: zbus::Result<zbus::OwnedFd>| {
        let Err(zbus::Error::MethodError(name, _, message)) = reply else {
            panic!("expected user broker refusal");
        };
        assert!(name.as_str() == "org.niti.UserSecret1.Error.Denied");
        assert!(message.data().fds().is_empty());
        marker.check("user broker refusal", message.data().bytes());
    };
    for case in ["revoked", "commit", "restart"] {
        let (registration, receiver) = service.admit("wifi", sender.clone(), &grant, 10000).await.unwrap();
        let request = (registration.slot(), "wifi");
        denied(stranger.call("Open", &request).await);
        denied(owner.call("Open", &(registration.slot(), "other")).await);
        if case == "revoked" {
            drop(registration);
            denied(owner.call("Open", &request).await);
            assert!(receiver.await.is_err());
            continue;
        }
        let fd: zbus::OwnedFd = owner.call("Open", &request).await.unwrap();
        denied(owner.call("Open", &request).await);
        let channel = receiver.await.unwrap();
        let mut writer = std::fs::File::from(OwnedFd::from(fd));
        writer.write_all(marker.bytes()).unwrap();
        if case == "restart" {
            daemon.release_name(WELL_KNOWN_NAME).await.unwrap();
            daemon.request_name(WELL_KNOWN_NAME).await.unwrap();
        }
        drop(writer);
        let mut received = false;
        let result = channel.receive(|bytes| {
            assert!(bytes == marker.bytes());
            received = true;
            Ok(())
        }).await;
        assert_eq!(received, case == "commit");
        assert_eq!(result, if received { Ok(()) } else { Err(Failure::AuthRequired) });
    }
    marker.tree(bus.dir().path());
    marker.process();
    marker.complete();
}

#[tokio::test]
async fn user_channel_requires_the_same_active_local_session_through_commit() {
    use niti_secrets::{user::UserChannel, Authorization, Failure};
    use std::sync::atomic::Ordering::SeqCst;
    let Some(marker) = leaks::Marker::isolated() else { return };
    let bus = private_bus::PrivateBus::start();
    let login = client(&bus).await;
    let broker = client(&bus).await;
    let user = client(&bus).await;
    let sender = user.unique_name().unwrap().clone();
    let uid = rustix::process::getuid().as_raw();
    let grant = Authorization::granted();
    let open = |uid| UserChannel::open(&broker, sender.clone(), uid, &grant, 10000);
    assert!(matches!(open(uid).await, Err(Failure::AuthRequired)));
    let session = login_fixture::serve(&login, uid).await;
    assert!(matches!(open(uid.wrapping_add(1)).await, Err(Failure::AuthRequired)));
    session.active.store(false, SeqCst);
    assert!(matches!(open(uid).await, Err(Failure::AuthRequired)));
    session.active.store(true, SeqCst);
    session.remote.store(true, SeqCst);
    assert!(matches!(open(uid).await, Err(Failure::AuthRequired)));
    session.remote.store(false, SeqCst);
    for case in ["commit", "inactive", "reactivated", "moved", "restart", "disconnect"] {
        let (fd, _lease, pending) = open(uid).await.unwrap();
        let mut writer = std::fs::File::from(fd);
        writer.write_all(marker.bytes()).unwrap();
        match case {
            "inactive" => session.active.store(false, SeqCst),
            "reactivated" => {
                let emitter = zbus::object_server::SignalEmitter::new(
                    &login, "/org/freedesktop/login1/session/fixture",
                ).unwrap();
                session.active.store(false, SeqCst);
                session.active_changed(&emitter).await.unwrap();
                session.active.store(true, SeqCst);
                session.active_changed(&emitter).await.unwrap();
            }
            "moved" => session.other_session.store(true, SeqCst),
            "restart" => {
                login.release_name("org.freedesktop.login1").await.unwrap();
                login.request_name("org.freedesktop.login1").await.unwrap();
            }
            "disconnect" => user.clone().close().await.unwrap(),
            _ => {}
        }
        drop(writer);
        let mut delivered = false;
        let outcome = pending.receive(|value| {
            assert!(value == marker.bytes());
            delivered = true;
            Ok(())
        }).await;
        assert_eq!(delivered, case == "commit", "{case}");
        assert_eq!(outcome, if delivered { Ok(()) } else { Err(Failure::AuthRequired) }, "{case}");
        session.active.store(true, SeqCst);
    }
    marker.process();
    marker.tree(bus.dir().path());
    marker.complete();
}

#[tokio::test]
async fn machine_credential_requires_the_authorized_operation_and_continuous_daemon_ownership() {
    use niti_secrets::{machine::{Broker as MachineBroker, Purpose, Store, INTERFACE, PATH}, Failure};
    use std::{fs, os::unix::fs::PermissionsExt};

    let Some(marker) = leaks::Marker::isolated() else { return };
    let bus = private_bus::PrivateBus::start();
    let daemon = client(&bus).await;
    let broker = client(&bus).await;
    let other = client(&bus).await;
    daemon.request_name(WELL_KNOWN_NAME).await.unwrap();
    let uid = rustix::process::getuid().as_raw();
    let directory = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700))
        .tempdir().unwrap();
    let path = directory.path().join(format!("niti.wifi-psk.{}", "ab".repeat(32)));
    fs::write(&path, marker.bytes()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
    let store = || Store::new(fs::File::open(directory.path()).unwrap()).unwrap();
    let refuse = |_: &[u8]| Err(Failure::ServiceUnavailable);
    let wrong = MachineBroker::register(&client(&bus).await, uid.wrapping_add(1), store()).await.unwrap();
    assert!(matches!(wrong.admit("connect", Purpose::WifiPsk, [0xab; 32], refuse).await,
                     Err(Failure::AuthRequired)));
    let service = MachineBroker::register(&broker, uid, store()).await.unwrap();
    let destination = broker.unique_name().unwrap().as_str();
    let owner = Proxy::new(&daemon, destination, PATH, INTERFACE).await.unwrap();
    let stranger = Proxy::new(&other, destination, PATH, INTERFACE).await.unwrap();
    let check_error = |reply: zbus::Result<zbus::Message>, expected: &str| {
        let Err(zbus::Error::MethodError(name, _, message)) = reply else {
            panic!("expected machine broker refusal");
        };
        assert!(name.as_str() == expected);
        marker.check("machine refusal", message.data().bytes());
        assert!(message.data().fds().is_empty());
    };
    let denied = "org.niti.MachineSecret1.Error.Denied";
    let expected = marker.bytes().to_vec();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let operation = service.admit("connect", Purpose::WifiPsk, [0xab; 32], move |value| {
        tx.send(value == expected).map_err(|_| Failure::ServiceUnavailable)
    }).await.unwrap();
    let request = (operation.slot(), "connect");
    check_error(stranger.call_method("Apply", &request).await, denied);
    check_error(owner.call_method("Apply", &(operation.slot(), "other")).await, denied);
    let success = owner.call_method("Apply", &request).await.unwrap();
    marker.check("machine success", success.data().bytes());
    assert!(success.data().fds().is_empty());
    let (): () = success.body().deserialize().unwrap();
    assert!(rx.await.unwrap());
    check_error(owner.call_method("Apply", &request).await, denied);
    let admit = || service.admit("connect", Purpose::WifiPsk, [0xab; 32], refuse);
    let revoked = admit().await.unwrap();
    let stale_slot = revoked.slot();
    drop(revoked);
    let unavailable = admit().await.unwrap();
    check_error(owner.call_method("Apply", &(stale_slot, "connect")).await, denied);
    check_error(owner.call_method("Apply", &(unavailable.slot(), "connect")).await,
                "org.niti.MachineSecret1.Error.Unavailable");
    let stale = admit().await.unwrap();
    daemon.release_name(WELL_KNOWN_NAME).await.unwrap();
    daemon.request_name(WELL_KNOWN_NAME).await.unwrap();
    check_error(owner.call_method("Apply", &(stale.slot(), "connect")).await, denied);
    let replaced = admit().await.unwrap();
    daemon.release_name(WELL_KNOWN_NAME).await.unwrap();
    other.request_name(WELL_KNOWN_NAME).await.unwrap();
    check_error(stranger.call_method("Apply", &(replaced.slot(), "connect")).await, denied);
    check_error(owner.call_method("Apply", &(replaced.slot(), "connect")).await, denied);
    marker.tree(bus.dir().path());
    marker.process();
    marker.complete();
}

async fn authorize(client: &Connection, operation: &OperationId, purpose: &str) -> zbus::Result<Channel> {
    Proxy::new(client, WELL_KNOWN_NAME, OBJECT_PATH, "org.niti.v1.Secret")
        .await?
        .call("AuthorizeSecret", &(operation.as_str(), purpose))
        .await
}

#[test]
fn registration_does_not_block_another_scope_during_revocation() {
    struct Paused {
        entered: std::sync::mpsc::Sender<()>,
        resume: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Broker for Paused {
        fn open(&self, _: &Request) -> niti_core::Result<Channel> {
            let (_, writer) = pipe().unwrap();
            Ok((OwnedFd::from(writer).into(), OperationId::new().to_string(), 30000))
        }

        fn revoke(&self, _: &Request) {
            self.entered.send(()).unwrap();
            let _ = self.resume.lock().unwrap().recv();
        }
    }

    let (entered, ready) = std::sync::mpsc::channel();
    let (resume, wait) = std::sync::mpsc::channel();
    let operations = Operations::new(
        Arc::new(Paused { entered, resume: Mutex::new(wait) }),
        Endpoint::new(Scope::Machine),
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let bus = private_bus::PrivateBus::start();
        let owner = client(&bus).await;
        let daemon = client(&bus).await;
        daemon.object_server().at(OBJECT_PATH, niti_daemon::other::SecretApi {
            authorizer: Authorizer::mock(true),
            operations: Some(operations.clone()),
        }).await.unwrap();
        daemon.request_name(WELL_KNOWN_NAME).await.unwrap();
        let uid = rustix::process::getuid().as_raw();
        let request = |scope| Request {
            operation: OperationId::new(),
            sender: owner.unique_name().unwrap().clone(),
            uid,
            scope,
            usage: Use::WifiPsk,
        };
        let user = request(Scope::User { uid, session: "active".into() });
        let id = user.operation.clone();
        let registration = operations.register(user).unwrap();
        let _channel = authorize(&owner, &id, "wifi_psk").await.unwrap();
        let revoke = std::thread::spawn(move || drop(registration));
        let bound = std::time::Duration::from_secs(2);
        ready.recv_timeout(bound).unwrap();
        let machine = request(Scope::Machine);
        let (done, result) = std::sync::mpsc::channel();
        let register = std::thread::spawn(move || {
            done.send(operations.register(machine)).unwrap();
        });
        let outcome = result.recv_timeout(bound);
        resume.send(()).unwrap();
        revoke.join().unwrap();
        register.join().unwrap();
        assert!(matches!(outcome, Ok(Ok(_))));
    });
}

#[tokio::test]
async fn only_the_initiating_connection_can_open_the_selected_broker_once() {
    use niti_secrets::Failure::{Cancelled, ServiceUnavailable};
    let Some(marker) = leaks::Marker::isolated() else { return };
    let refused = |result: zbus::Result<Channel>, expected: ApiError| {
        let Err(zbus::Error::MethodError(name, _, reply)) = result else {
            panic!("expected a D-Bus refusal");
        };
        assert!(name.as_str() == expected.code());
        assert!(reply.data().fds().is_empty(), "unexpected fd in refusal");
        marker.check("D-Bus refusal", reply.data().bytes());
    };
    let bus = private_bus::PrivateBus::start();
    let uid = rustix::process::getuid().as_raw();
    let session = Scope::User { uid, session: "session-a".into() };
    let user = Endpoint::new(session.clone());
    let machine = Endpoint::new(Scope::Machine);
    let operations = Operations::new(user.clone(), machine.clone());
    let daemon = client(&bus).await;
    let root = bus.dir().path().join("state");
    let state = Arc::new(StateManager::new(Some(root.to_str().unwrap().to_owned())).await.unwrap());
    let audit = Arc::new(Mutex::new(Vec::new()));
    let sink = audit.clone();
    niti_daemon::register_interfaces(
        daemon.clone(),
        Arc::new(DaemonApi::new(state.clone())),
        Arc::new(private_bus::NoAgent),
        Authorizer::mock(true).with_audit_sink(Arc::new(move |line| {
            sink.lock().unwrap().push(line.to_owned());
        })),
        "M4".into(),
        Some(operations.clone()),
    ).await.unwrap();
    daemon.request_name(WELL_KNOWN_NAME).await.unwrap();
    let owner = client(&bus).await;
    let other = client(&bus).await;
    let request = |scope, usage| Request {
        operation: OperationId::new(),
        sender: owner.unique_name().unwrap().clone(),
        uid,
        scope,
        usage,
    };
    for (usage, purpose) in [
        (Use::WifiPsk, "wifi_psk"),
        (Use::WifiEap, "eap_secret"),
        (Use::VpnEap, "eap_secret"),
    ] {
        let brokers = [
            (session.clone(), &user, &machine),
            (Scope::Machine, &machine, &user),
        ];
        for ((scope, selected, excluded), expected) in brokers.into_iter().flat_map(|broker| {
            [Ok(()), Err(ServiceUnavailable), Err(Cancelled)]
                .into_iter().map(move |result| (broker.clone(), result))
        }) {
            let pending = request(scope, usage);
            let id = pending.operation.clone();
            let registration = operations.register(pending).unwrap();
            refused(authorize(&other, &id, purpose).await, ApiError::InvalidArg);
            refused(authorize(&owner, &id, std::str::from_utf8(marker.bytes()).unwrap()).await, ApiError::InvalidArg);
            assert!(selected.reader.lock().unwrap().is_none());
            let (fd, _, _) = authorize(&owner, &id, purpose).await.unwrap();
            assert!(selected.reader.lock().unwrap().is_some());
            assert!(excluded.reader.lock().unwrap().is_none());
            refused(authorize(&owner, &id, purpose).await, ApiError::Conflict);
            let mut writer = std::fs::File::from(OwnedFd::from(fd));
            let bytes = marker.bytes();
            writer.write_all(bytes).unwrap();
            marker.process();
            let pending = selected.reader.lock().unwrap().as_mut().unwrap().1.take().unwrap();
            let mut called = false;
            let receive = pending.receive(|received| {
                called = true;
                assert!(received == bytes);
                match expected {
                    Ok(()) => Ok(()),
                    Err(ServiceUnavailable) => Err(ServiceUnavailable),
                    _ => panic!("provider called after cancellation"),
                }
            });
            let mut receive = Box::pin(receive);
            assert!(futures::poll!(&mut receive).is_pending());
            if expected == Err(Cancelled) {
                drop(registration);
                assert_eq!(receive.await, expected);
                assert_eq!(writer.write(&[0]).unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
            } else {
                drop(writer);
                assert_eq!(receive.await, expected);
                drop(registration);
            }
            assert_eq!(called, expected != Err(Cancelled));
            refused(authorize(&owner, &id, purpose).await, ApiError::InvalidArg);
            assert!(root.join("state.sqlite3").is_file());
            marker.tree(&root);
        }
    }

    let stale = request(Scope::User { uid, session: "session-b".into() }, Use::VpnEap);
    let id = stale.operation.clone();
    let _registration = operations.register(stale).unwrap();
    refused(authorize(&owner, &id, "eap_secret").await, ApiError::AuthRequired);
    assert!(machine.reader.lock().unwrap().is_none());

    let mut foreign = request(Scope::Machine, Use::WifiPsk);
    foreign.uid = uid.wrapping_add(1);
    let id = foreign.operation.clone();
    let _foreign = operations.register(foreign).unwrap();
    refused(authorize(&owner, &id, "wifi_psk").await, ApiError::InvalidArg);
    assert!(machine.reader.lock().unwrap().is_none());

    for (scope, selected, other_scope) in [
        (session, &user, &machine),
        (Scope::Machine, &machine, &user),
    ] {
        let request = request(scope, Use::VpnEap);
        let id = request.operation.clone();
        let registration = operations.register(request).unwrap();
        let (fd, _, _) = authorize(&owner, &id, "eap_secret").await.unwrap();
        let mut writer = std::fs::File::from(OwnedFd::from(fd));
        writer.write_all(marker.bytes()).unwrap();
        let pending = selected.reader.lock().unwrap().as_mut().unwrap().1.take().unwrap();
        let receive = pending.receive(|_| panic!("provider called after revocation"));
        tokio::pin!(receive);
        assert!(futures::poll!(&mut receive).is_pending());
        selected.grant.lock().unwrap().take();
        selected.grant.lock().unwrap().replace(niti_secrets::Authorization::granted());
        drop(writer);
        assert_eq!(receive.await, Err(niti_secrets::Failure::AuthRequired));
        assert!(other_scope.reader.lock().unwrap().is_none());
        drop(registration);
    }

    let records = audit.lock().unwrap().clone();
    assert!(!records.is_empty());
    marker.check("audit", records.join("\n").as_bytes());
    let events = state.drain_events(0).await.unwrap();
    marker.check("events", &serde_json::to_vec(&events).unwrap());
    marker.check("SQLite", &std::fs::read(root.join("state.sqlite3")).unwrap());
    marker.tree(bus.dir().path());
    marker.process();
    marker.complete();
}
