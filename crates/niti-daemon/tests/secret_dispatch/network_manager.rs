use super::{client, login_fixture, private_bus::PrivateBus};
use niti_daemon::api::text;
use niti_secrets::{user::{network_manager::Profile, UserChannel}, Authorization, Failure};
use std::io::Write;
#[path = "../../../niti-secrets/tests/common/network_manager.rs"]
mod fixture;
use fixture::*;

struct UpdatingProfile(std::sync::atomic::AtomicBool);

#[zbus::interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl UpdatingProfile {
    async fn get_settings(
        &self,
        #[zbus(signal_emitter)] emitter: zbus::object_server::SignalEmitter<'_>,
    ) -> fixture::Reply {
        if self.0.swap(false, std::sync::atomic::Ordering::Relaxed) {
            Saved::updated(&emitter).await.unwrap();
        }
        Saved.get_settings()
    }
}

#[tokio::test]
async fn update_during_settings_read_rejects_only_the_inflight_binding() {
    let bus = PrivateBus::start();
    let broker = client(&bus).await;
    let provider = client(&bus).await;
    let uid = rustix::process::getuid().as_raw();
    let server = provider.object_server();
    server.at("/org/freedesktop/NetworkManager/Settings", Manager).await.unwrap();
    server.at(PATH, UpdatingProfile(true.into())).await.unwrap();
    provider.request_name(NAME).await.unwrap();

    assert!(matches!(
        Profile::bind(&broker, uid, UUID, "Lab").await,
        Err(Failure::AuthRequired)
    ));
    Profile::bind(&broker, uid, UUID, "Lab").await.unwrap();
}

#[tokio::test]
async fn wifi_secret_is_bound_to_the_selected_profile_and_provider_epoch() {
    let bus = PrivateBus::start();
    let broker = client(&bus).await;
    let provider = client(&bus).await;
    let user = client(&bus).await;
    let uid = rustix::process::getuid().as_raw();
    login_fixture::serve(&broker, uid).await;
    provider.object_server().at("/org/freedesktop/NetworkManager/Settings", Manager).await.unwrap();
    provider.object_server().at(PATH, Saved).await.unwrap();
    provider.request_name(NAME).await.unwrap();
    for (expected_uid, uuid, ssid) in [(uid.wrapping_add(1), UUID, "Lab"), (uid, "other", "Lab"), (uid, UUID, "lab")] {
        assert!(matches!(Profile::bind(&broker, expected_uid, uuid, ssid).await, Err(Failure::AuthRequired)));
    }
    let grant = Authorization::granted();
    let restart_broker = client(&bus).await;
    for case in ["foreign", "path", "system", "not-saved", "both", "security", "updated", "removed", "restart", "recovered", "success"] {
        let broker = match case {
            "restart" | "recovered" => restart_broker.clone(),
            _ => client(&bus).await,
        };
        let bound = Profile::bind(&broker, uid, UUID, "Lab").await
            .unwrap_or_else(|error| panic!("{case}: binding failed: {error:?}"));
        let (fd, _lease, channel) = UserChannel::open(
            &broker, user.unique_name().unwrap().clone(), uid, &grant, 10000,
        ).await.unwrap();
        let mut data = Saved.get_settings();
        let mut path = PATH;
        let mut sender = provider.unique_name().unwrap();
        match case {
            "foreign" => sender = user.unique_name().unwrap(),
            "path" => path = "/other",
            "system" | "not-saved" | "both" => {
                let flags = match case { "system" => 0u32, "not-saved" => 2, _ => 3 };
                data.get_mut(SECURITY).unwrap().insert("psk-flags".into(), flags.into());
            }
            "security" => { data.get_mut(SECURITY).unwrap().insert("key-mgmt".into(), text("none")); }
            _ => {}
        }
        let authorized = bound.authorize(sender, &path.try_into().unwrap(), &data, channel);
        if matches!(case, "foreign" | "path" | "system" | "not-saved" | "both" | "security") {
            assert!(matches!(authorized, Err(Failure::AuthRequired)), "{case}");
            continue;
        }
        let channel = authorized.unwrap();
        if case == "restart" {
            provider.release_name(NAME).await.unwrap();
            provider.request_name(NAME).await.unwrap();
        } else if matches!(case, "updated" | "removed") {
            let emitter = zbus::object_server::SignalEmitter::new(&provider, PATH).unwrap();
            if case == "updated" {
                Saved::updated(&emitter).await.unwrap();
            } else {
                Saved::removed(&emitter).await.unwrap();
            }
        }
        let mut writer = std::fs::File::from(fd);
        writer.write_all(b"fixture").unwrap();
        // Revocation must close the reader even while the writer withholds EOF.
        let expected_delivery = matches!(case, "recovered" | "success");
        if expected_delivery {
            drop(writer);
        }
        let mut delivered = false;
        let result = channel.receive(|_| { delivered = true; Ok(()) }).await;
        assert_eq!(delivered, expected_delivery, "{case}");
        assert_eq!(result, if delivered { Ok(()) } else { Err(Failure::AuthRequired) });
    }
}

#[cfg(feature = "secret-service")]
#[tokio::test]
async fn only_network_manager_can_claim_or_cancel_a_single_interactive_request() {
    use niti_secrets::user::network_manager::Agent;
    use tokio::sync::oneshot;
    use zbus::{OwnedObjectPath, Proxy};
    const OBJECT: &str = "/org/freedesktop/NetworkManager/SecretAgent";
    const INTERFACE: &str = "org.freedesktop.NetworkManager.SecretAgent";
    let bus = PrivateBus::start();
    let broker = client(&bus).await;
    let provider = client(&bus).await;
    let user = client(&bus).await;
    let uid = rustix::process::getuid().as_raw();
    let login = login_fixture::serve(&broker, uid).await;
    let (registered, mut registrations) = tokio::sync::mpsc::unbounded_channel();
    provider.object_server().at("/org/freedesktop/NetworkManager/AgentManager", Registry(registered)).await.unwrap();
    provider.object_server().at(DEVICE, Device::default()).await.unwrap();
    provider.object_server().at("/org/freedesktop/NetworkManager/Settings", Manager).await.unwrap();
    provider.object_server().at(PATH, Saved).await.unwrap();
    provider.request_name(NAME).await.unwrap();
    let path: OwnedObjectPath = PATH.try_into().unwrap();
    let args = |flags: u32| (Saved.get_settings(), path.clone(), SECURITY, Vec::<String>::new(), flags);
    for case in ["lease", "grant", "expiry", "early", "updated", "cancel", "drop", "deliver"] {
        let grant = Authorization::granted();
        let (fd, lease, channel) = UserChannel::open(
            &broker, user.unique_name().unwrap().clone(), uid, &grant, 10000,
        ).await.unwrap();
        let (confirm, confirmation) = oneshot::channel();
        let (agent, result) = Agent::register(client(&bus).await, uid, UUID, "Lab",
            DEVICE.try_into().unwrap(), channel, confirmation).await.unwrap();
        let name = registrations.try_recv().unwrap();
        let nm = Proxy::new(&provider, name.as_str(), OBJECT, INTERFACE).await.unwrap();
        let other = Proxy::new(&user, name.as_str(), OBJECT, INTERFACE).await.unwrap();
        if matches!(case, "lease" | "grant" | "expiry") {
            tokio::time::pause();
            let expected = match case {
                "lease" => { drop(lease); Failure::Cancelled }
                "grant" => { drop(grant); Failure::AuthRequired }
                _ => {
                    tokio::time::advance(std::time::Duration::from_secs(10)).await;
                    Failure::ServiceUnavailable
                }
            };
            let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), result).await;
            tokio::time::resume();
            assert_eq!(outcome.expect("agent still waiting for GetSecrets").unwrap(), Err(expected));
            assert!(nm.call::<_, _, Reply>("GetSecrets", &args(1)).await.is_err());
            agent.close().await;
            continue;
        }
        std::fs::File::from(fd).write_all(b"synthetic-fixture").unwrap();
        assert!(other.call::<_, _, Reply>("GetSecrets", &args(1)).await.is_err());
        assert!(nm.call::<_, _, Reply>("GetSecrets", &args(0)).await.is_err());
        for method in ["SaveSecrets", "DeleteSecrets"] {
            assert!(nm.call::<_, _, ()>(method, &(Saved.get_settings(), &path)).await.is_err());
        }
        let cancel = (&path, SECURITY);
        if case == "early" || case == "updated" {
            let expected = if case == "early" {
                nm.call::<_, _, ()>("CancelGetSecrets", &cancel).await.unwrap();
                Failure::Cancelled
            } else {
                let emitter = zbus::object_server::SignalEmitter::new(&provider, PATH).unwrap();
                Saved::updated(&emitter).await.unwrap();
                Failure::AuthRequired
            };
            assert!(nm.call::<_, _, Reply>("GetSecrets", &args(3)).await.is_err(), "{case}");
            assert_eq!(result.await.unwrap(), Err(expected));
            agent.close().await;
            continue;
        }
        let (entered, paused) = oneshot::channel();
        let (resume, waiting) = oneshot::channel();
        *login.pause.lock().unwrap() = Some((entered, waiting));
        let request = args(3);
        let reply = nm.call::<_, _, Reply>("GetSecrets", &request);
        tokio::pin!(reply);
        tokio::select! {
            _ = &mut reply => panic!("request completed before session validation"),
            ready = paused => ready.unwrap(),
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => panic!("session check missing"),
        }
        assert!(other.call::<_, _, ()>("CancelGetSecrets", &cancel).await.is_err());
        if case == "deliver" {
            resume.send(()).unwrap();
            let data = reply.await.unwrap();
            assert!(data[SECURITY]["psk"].downcast_ref::<&str>().unwrap() == "synthetic-fixture");
            assert!(nm.call::<_, _, Reply>("GetSecrets", &args(1)).await.is_err());
            confirm.send(Err(Failure::ServiceUnavailable)).unwrap();
            assert_eq!(result.await.unwrap(), Err(Failure::ServiceUnavailable));
            agent.close().await;
        } else {
            if case == "drop" {
                drop(agent);
            } else {
                nm.call::<_, _, ()>("CancelGetSecrets", &cancel).await.unwrap();
                assert!(reply.await.is_err());
                agent.close().await;
            }
            assert_eq!(result.await.unwrap(), Err(Failure::Cancelled));
            let _ = resume.send(());
        }
    }
}
