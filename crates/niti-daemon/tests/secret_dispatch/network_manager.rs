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
