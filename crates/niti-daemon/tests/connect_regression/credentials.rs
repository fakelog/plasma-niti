use super::*;
use niti_core::ApiError;
use niti_daemon::other::secrets::{Admission, Broker, Channel, Operations, Policy, Request, Scope, Use};
use std::{fs::File, io::Write, os::fd::OwnedFd, sync::Mutex};
use tokio::sync::oneshot;

#[tokio::test]
async fn certificate_connects_reject_eap_secret_without_contacting_brokers() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Probe(AtomicBool);
    impl Broker for Probe {
        fn open(&self, _: &Request) -> niti_core::Result<Channel> {
            self.0.store(true, Ordering::SeqCst);
            Err(ApiError::ServiceUnavailable)
        }

        fn revoke(&self, _: &Request) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    for auth in ["cert", "eap-tls"] {
        for method in ["ConnectProfile", "ConnectLink"] {
            let probe = Arc::new(Probe(AtomicBool::new(false)));
            let operations = Operations::new(probe.clone(), probe.clone());
            let (agent, started, release) = RecordingAgent::gated();
            let harness = Harness::with_secrets(agent, Some(operations)).await;
            let mut profile = make_test_profile("corp-vpn");
            profile.auth = auth.to_string();
            if auth == "eap-tls" {
                profile.eap_id = "eap@example.com".to_string();
            }
            let id = profile.id.clone();
            harness.api.save_profile(profile, None).await.unwrap();
            let connection = harness.connection_proxy().await;
            let (proxy, target) = if method == "ConnectLink" {
                harness.bind_link(&id).await;
                (connection.clone(), "wlan0")
            } else {
                (harness.profile_proxy().await, id.as_str())
            };
            let mut events = Box::pin(connection.receive_signal("ConnectionStateChanged").await.unwrap());
            let secret = zbus::Proxy::new(
                &harness.connection, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Secret",
            ).await.unwrap();
            proxy.call_method(method, &(target, "connect")).await.unwrap();
            tokio::time::timeout(EVENT_TIMEOUT, started.notified())
                .await
                .unwrap_or_else(|_| panic!("{method} {auth} did not reach the agent"));
            let denial = secret.call_method("AuthorizeSecret", &("connect", "eap_secret")).await;
            let Err(zbus::Error::MethodError(name, _, reply)) = denial else {
                panic!("{method} {auth} must reject eap_secret");
            };
            assert_eq!(name.as_str(), "org.niti.error.InvalidArg");
            assert!(reply.data().fds().is_empty());
            release.notify_one();
            for state in [
                "Validating", "PreparingCredentials", "StartingProvider", "Connecting",
                "ApplyingNetworkPolicy", "Connected",
            ] {
                let event = next_state_event(&mut events).await;
                assert_eq!(dict_text(&event, "state"), state, "{method} {auth}");
            }
            assert!(!probe.0.load(Ordering::SeqCst), "{method} {auth}");
            assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 1);
        }
    }
}

struct Gate {
    machine: bool,
    grant: niti_secrets::Authorization,
    result: Mutex<Option<oneshot::Sender<niti_core::Result<()>>>>,
    lease: Mutex<Option<niti_secrets::Lease>>,
}

impl Policy for Gate {
    fn prepare(
        &self,
        _: &Profile,
        _: &OperationId,
        _: &zbus::names::UniqueName<'_>,
        uid: u32,
    ) -> niti_core::Result<Option<Admission>> {
        let (tx, outcome) = oneshot::channel();
        assert!(self.result.lock().unwrap().replace(tx).is_none());
        Ok(Some(Admission {
            scope: if self.machine { Scope::Machine } else {
                Scope::User { uid, session: "fixture".into() }
            },
            usage: Use::VpnEap,
            deadline: tokio::time::Instant::now() + EVENT_TIMEOUT,
            outcome,
        }))
    }
}

impl Broker for Gate {
    fn open(&self, _: &Request) -> niti_core::Result<Channel> {
        if self.machine {
            return Err(ApiError::InvalidArg);
        }
        let tx = self.result.lock().unwrap().take().ok_or(ApiError::Conflict)?;
        let (writer, lease, pending) = niti_secrets::channel(&self.grant, 10000).unwrap();
        self.lease.lock().unwrap().replace(lease);
        tokio::spawn(async move {
            let result = pending.receive(|_| Ok(())).await.map_err(|failure| match failure {
                niti_secrets::Failure::InvalidArg => ApiError::InvalidArg,
                niti_secrets::Failure::Cancelled => ApiError::Cancelled,
                _ => ApiError::ServiceUnavailable,
            });
            let _ = tx.send(result);
        });
        Ok((writer.into(), OperationId::new().to_string(), 10000))
    }

    fn revoke(&self, _: &Request) {
        self.lease.lock().unwrap().take();
    }
}

async fn check_connect_sinks(harness: &Harness, marker: &leaks::Marker, id: &str) {
    let journal = harness.api.drain_events(0).await.unwrap();
    assert!(journal.iter().any(|event| event.operation_id.as_deref() == Some(id)));
    marker.check("event journal", &serde_json::to_vec(&journal).unwrap());
    let calls = harness.agent.calls.lock().unwrap();
    marker.check("agent requests", &serde_json::to_vec(&*calls).unwrap());
    let root = harness.state_dir.path();
    assert!(root.join("state.sqlite3").is_file());
    marker.tree(root);
    marker.tree(harness._bus._dir.path());
}

#[tokio::test]
async fn only_committed_credentials_advance_to_provider() {
    let Some(marker) = leaks::Marker::isolated() else { return };
    for case in ["cancel", "oversize", "commit"] {
        let gate = Arc::new(Gate {
            machine: false,
            grant: niti_secrets::Authorization::granted(),
            result: Mutex::default(),
            lease: Mutex::default(),
        });
        let operations = Operations::new(gate.clone(), gate.clone()).with_policy(gate.clone());
        let harness = Harness::with_secrets(RecordingAgent::plain(), Some(operations)).await;
        harness.save_profile("pending").await;
        let connection = harness.connection_proxy().await;
        let signals = connection.receive_signal("ConnectionStateChanged").await.unwrap();
        let mut events = Box::pin(signals.inspect(|message| {
            marker.check("ConnectionStateChanged", message.data().bytes());
        }));
        let profile = harness.profile_proxy().await;
        let secret = zbus::Proxy::new(
            &harness.connection, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Secret",
        ).await.unwrap();
        profile.call_method("ConnectProfile", &("pending", case)).await.unwrap();
        for state in ["Validating", "PreparingCredentials"] {
            assert_eq!(dict_text(&next_state_event(&mut events).await, "state"), state);
        }
        let (fd, _, _): Channel = secret.call("AuthorizeSecret", &(case, "eap_secret")).await.unwrap();
        let mut writer = File::from(OwnedFd::from(fd));
        writer.write_all(marker.bytes()).unwrap();
        marker.process();
        profile.call_method("ConnectProfile", &("pending", case)).await.unwrap();
        assert!(harness.agent.calls_of("vpn", "connect").is_empty());
        match case {
            "cancel" => {
                let reply: Dictionary = connection.call("CancelOperation", &(case,)).await.unwrap();
                assert!(dict_bool(&reply, "accepted"));
                assert!(gate.lease.lock().unwrap().is_none());
            }
            "oversize" => {
                let padding = vec![2; 4097 - marker.bytes().len()];
                tokio::task::spawn_blocking(move || writer.write_all(&padding)).await.unwrap().unwrap();
            }
            _ => drop(writer),
        }
        if case == "commit" {
            for state in ["StartingProvider", "Connecting", "ApplyingNetworkPolicy", "Connected"] {
                assert_eq!(dict_text(&next_state_event(&mut events).await, "state"), state);
            }
            assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 1);
        } else {
            let event = next_state_event(&mut events).await;
            assert_eq!(dict_text(&event, "state"), "Disconnected");
            if case == "cancel" {
                assert_eq!(dict_text(&event, "reason"), "cancelled");
            } else {
                assert_eq!(dict_text(&event, "error"), ApiError::InvalidArg.code());
            }
            assert!(harness.agent.calls_of("vpn", "connect").is_empty());
            assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
        }
        if case == "cancel" {
            profile.call_method("ConnectProfile", &("pending", case)).await.unwrap();
            assert!(
                gate.result.lock().unwrap().is_none(),
                "a cancelled replay must not prepare another credential grant"
            );
            assert!(harness.agent.calls_of("vpn", "connect").is_empty());
        }
        assert!(secret.call::<_, _, Channel>("AuthorizeSecret", &(case, "eap_secret")).await.is_err());
        check_connect_sinks(&harness, &marker, case).await;
    }
    marker.complete();
}

#[tokio::test]
async fn machine_apply_keeps_credentials_out_of_connect_events_and_storage() {
    use niti_secrets::machine::{Broker as MachineBroker, Purpose, Store, INTERFACE, PATH};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let Some(marker) = leaks::Marker::isolated() else { return };
    let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir().unwrap();
    let path = directory.path().join(format!("niti.vpn-eap.{}", "ab".repeat(32)));
    File::options().write(true).create_new(true).mode(0o400).open(path).unwrap()
        .write_all(marker.bytes()).unwrap();
    let gate = Arc::new(Gate {
        machine: true,
        grant: niti_secrets::Authorization::granted(),
        result: Mutex::default(),
        lease: Mutex::default(),
    });
    struct NoSession;
    impl Broker for NoSession {
        fn open(&self, _: &Request) -> niti_core::Result<Channel> {
            panic!("machine operation requested a user channel")
        }
        fn revoke(&self, _: &Request) {
            panic!("machine operation revoked a user channel")
        }
    }
    let operations = Operations::new(Arc::new(NoSession), gate.clone()).with_policy(gate.clone());
    let harness = Harness::with_secrets(RecordingAgent::plain(), Some(operations)).await;
    let address = format!("unix:path={}/bus", harness._bus._dir.path().display());
    let worker = Builder::address(address.as_str()).build().await.unwrap();
    let store = Store::new(File::open(directory.path()).unwrap()).unwrap();
    let broker = MachineBroker::register(&worker, rustix::process::getuid().as_raw(), store).await.unwrap();
    let machine = zbus::Proxy::new(&harness.connection, worker.unique_name().unwrap(), PATH, INTERFACE)
        .await.unwrap();
    harness.save_profile("machine").await;
    let connection = harness.connection_proxy().await;
    let signals = connection.receive_signal("ConnectionStateChanged").await.unwrap();
    let mut events = Box::pin(signals.inspect(|message| {
        marker.check("machine state signal", message.data().bytes());
    }));
    let profile = harness.profile_proxy().await;
    let id = "machine-connect";
    profile.call_method("ConnectProfile", &("machine", id)).await.unwrap();
    for state in ["Validating", "PreparingCredentials"] {
        assert_eq!(dict_text(&next_state_event(&mut events).await, "state"), state);
    }
    let secret = zbus::Proxy::new(&harness.connection, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Secret")
        .await.unwrap();
    assert!(secret.call::<_, _, Channel>("AuthorizeSecret", &(id, "eap_secret")).await.is_err());
    let expected = marker.bytes().to_vec();
    assert!(harness.agent.calls_of("vpn", "connect").is_empty());
    let outcome = gate.result.lock().unwrap().take().unwrap();
    let registration = broker.admit(id, Purpose::VpnEap, [0xab; 32], move |bytes| {
        assert!(bytes == expected);
        outcome.send(Ok(())).map_err(|_| niti_secrets::Failure::Cancelled)
    }).await.unwrap();
    let reply = machine.call_method("Apply", &(registration.slot(), id)).await.unwrap();
    marker.check("machine reply", reply.data().bytes());
    assert!(reply.data().fds().is_empty());
    let (): () = reply.body().deserialize().unwrap();
    for state in ["StartingProvider", "Connecting", "ApplyingNetworkPolicy", "Connected"] {
        assert_eq!(dict_text(&next_state_event(&mut events).await, "state"), state);
    }
    assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 1);
    check_connect_sinks(&harness, &marker, id).await;
    marker.process();
    marker.complete();
}
