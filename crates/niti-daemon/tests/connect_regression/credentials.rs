use super::*;
use niti_core::ApiError;
use niti_daemon::other::secrets::{Admission, Broker, Channel, Operations, Policy, Request, Scope, Use};
use std::{fs::File, io::Write, os::fd::OwnedFd, sync::Mutex};
use tokio::sync::oneshot;

struct Gate {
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
            scope: Scope::User { uid, session: "fixture".into() },
            usage: Use::VpnEap,
            deadline: tokio::time::Instant::now() + EVENT_TIMEOUT,
            outcome,
        }))
    }
}

impl Broker for Gate {
    fn open(&self, _: &Request) -> niti_core::Result<Channel> {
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

#[tokio::test]
async fn only_committed_credentials_advance_to_provider() {
    let Some(marker) = leaks::Marker::isolated() else { return };
    for case in ["cancel", "oversize", "commit"] {
        let gate = Arc::new(Gate {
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
        assert!(secret.call::<_, _, Channel>("AuthorizeSecret", &(case, "eap_secret")).await.is_err());
        let journal = harness.api.drain_events(0).await.unwrap();
        assert!(journal.iter().any(|event| event.operation_id.as_deref() == Some(case)));
        marker.check("event journal", &serde_json::to_vec(&journal).unwrap());
        let calls = harness.agent.calls.lock().unwrap();
        marker.check("agent requests", &serde_json::to_vec(&*calls).unwrap());
        let root = harness._state_dir.path();
        assert!(root.join("state.sqlite3").is_file());
        marker.tree(root);
    }
    marker.complete();
}
