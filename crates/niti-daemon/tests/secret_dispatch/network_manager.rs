use super::{client, login_fixture, private_bus::PrivateBus};
use niti_daemon::api::{text, Dictionary};
use niti_secrets::{user::{network_manager::Profile, UserChannel}, Authorization, Failure};
use std::{collections::HashMap, io::Write};
use zbus::{interface, Array, OwnedObjectPath, OwnedVariant, Signature, Variant};

const NAME: &str = "org.freedesktop.NetworkManager";
const PATH: &str = "/org/freedesktop/NetworkManager/Settings/4";
const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";
const SECURITY: &str = "802-11-wireless-security";

struct Manager;

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl Manager {
    fn get_connection_by_uuid(&self, _uuid: &str) -> OwnedObjectPath {
        PATH.try_into().unwrap()
    }
}

struct Saved;

#[cfg(feature = "secret-service")]
struct Registry(tokio::sync::mpsc::UnboundedSender<String>);

#[cfg(feature = "secret-service")]
#[interface(name = "org.freedesktop.NetworkManager.AgentManager")]
impl Registry {
    fn register_with_capabilities(&self, identifier: &str, capabilities: u32,
                                  #[zbus(header)] header: zbus::message::Header<'_>) {
        assert!(!identifier.is_empty());
        assert_eq!(capabilities, 0);
        self.0.send(header.sender().unwrap().to_string()).unwrap();
    }
}

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Saved {
    fn get_settings(&self) -> HashMap<String, Dictionary> {
        let mut ssid = Array::new(&Signature::from_bytes(b"y").unwrap());
        for byte in b"Lab" {
            ssid.append(Variant::from(*byte)).unwrap();
        }
        HashMap::from([
            ("connection".into(), Dictionary::from([
                ("uuid".into(), text(UUID)), ("type".into(), text("802-11-wireless")),
            ])),
            ("802-11-wireless".into(), Dictionary::from([
                ("ssid".into(), OwnedVariant::try_from(ssid).unwrap()),
            ])),
            (SECURITY.into(), Dictionary::from([
                ("key-mgmt".into(), text("wpa-psk")), ("psk-flags".into(), 1u32.into()),
            ])),
        ])
    }

    #[zbus(signal)]
    async fn updated(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn removed(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;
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
    for case in ["foreign", "path", "system", "not-saved", "both", "security", "updated", "removed", "restart", "success"] {
        let bound = Profile::bind(&broker, uid, UUID, "Lab").await.unwrap();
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
        if case == "success" {
            drop(writer);
        }
        let mut delivered = false;
        let result = channel.receive(|_| { delivered = true; Ok(()) }).await;
        assert_eq!(delivered, case == "success", "{case}");
        assert_eq!(result, if delivered { Ok(()) } else { Err(Failure::AuthRequired) });
    }
}

#[cfg(feature = "secret-service")]
#[tokio::test]
async fn only_network_manager_can_claim_or_cancel_a_single_interactive_request() {
    use niti_secrets::user::network_manager::Agent;
    use tokio::sync::oneshot;
    use zbus::Proxy;
    const OBJECT: &str = "/org/freedesktop/NetworkManager/SecretAgent";
    const INTERFACE: &str = "org.freedesktop.NetworkManager.SecretAgent";
    type Reply = HashMap<String, Dictionary>;
    let bus = PrivateBus::start();
    let broker = client(&bus).await;
    let provider = client(&bus).await;
    let user = client(&bus).await;
    let uid = rustix::process::getuid().as_raw();
    let login = login_fixture::serve(&broker, uid).await;
    let (registered, mut registrations) = tokio::sync::mpsc::unbounded_channel();
    provider.object_server().at("/org/freedesktop/NetworkManager/AgentManager", Registry(registered)).await.unwrap();
    provider.object_server().at("/org/freedesktop/NetworkManager/Settings", Manager).await.unwrap();
    provider.object_server().at(PATH, Saved).await.unwrap();
    provider.request_name(NAME).await.unwrap();
    let path: OwnedObjectPath = PATH.try_into().unwrap();
    let args = |flags: u32| (Saved.get_settings(), path.clone(), SECURITY, Vec::<String>::new(), flags);
    for case in ["early", "updated", "cancel", "drop", "deliver"] {
        let grant = Authorization::granted();
        let (fd, _lease, channel) = UserChannel::open(
            &broker, user.unique_name().unwrap().clone(), uid, &grant, 10000,
        ).await.unwrap();
        let (confirm, confirmation) = oneshot::channel();
        let (agent, result) = Agent::register(client(&bus).await, uid, UUID, "Lab", channel, confirmation).await.unwrap();
        let name = registrations.try_recv().unwrap();
        let nm = Proxy::new(&provider, name.as_str(), OBJECT, INTERFACE).await.unwrap();
        let other = Proxy::new(&user, name.as_str(), OBJECT, INTERFACE).await.unwrap();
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
