use super::*;
use crate::private_bus::PrivateBus;
use zbus::{connection::Builder, interface, object_server::SignalEmitter};

struct Wifi;
#[interface(name = "org.niti.v1.Wifi")]
impl Wifi {
    fn connect_wifi(&self, ssid: &str, link: &str, operation: &str) -> Props {
        assert_eq!((ssid, link), ("Lab", "wlan9"));
        Props::from([(
            "operation_id".into(),
            zbus::Str::from(operation.to_owned()).into(),
        )])
    }
}

struct Secret;
#[interface(name = "org.niti.v1.Secret")]
impl Secret {
    async fn authorize_secret(
        &self,
        operation: &str,
        purpose: &str,
        #[zbus(connection)] bus: &Connection,
    ) -> (zbus::OwnedFd, String, u64) {
        assert_eq!(purpose, "wifi_psk");
        let (mut reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let op = operation.to_owned();
        let bus = bus.clone();
        tokio::spawn(async move {
            let ok = tokio::task::spawn_blocking(move || {
                let mut received = Vec::new();
                reader.read_to_end(&mut received).unwrap();
                received == "я".repeat(32).as_bytes()
            })
            .await
            .unwrap();
            let change = Props::from([
                ("link_name".into(), zbus::Str::from("wlan9").into()),
                ("operation_id".into(), zbus::Str::from(op).into()),
                (
                    "state".into(),
                    zbus::Str::from(if ok { "Connected" } else { "Disconnected" }).into(),
                ),
            ]);
            let emitter = SignalEmitter::new(&bus, NITI_PATH).unwrap();
            State::connection_state_changed(&emitter, change)
                .await
                .unwrap();
        });
        (
            std::os::fd::OwnedFd::from(writer).into(),
            operation.into(),
            30000,
        )
    }
}

struct SavedWifi(bool);
#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl SavedWifi {
    fn get_settings(&self) -> Settings {
        let mut settings = open_settings("Lab").unwrap();
        if self.0 {
            settings.insert("802-11-wireless-security".into(), Props::new());
        }
        settings
    }
}

#[tokio::test]
async fn saved_open_profile_must_match_device_ssid_and_security() {
    let private = PrivateBus::start();
    let address = private.address();
    let provider = Builder::address(address.as_str()).build().await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let owner = provider.unique_name().unwrap().as_str();
    for (path, secured) in [("/open", false), ("/psk", true)] {
        provider
            .object_server()
            .at(path, SavedWifi(secured))
            .await
            .unwrap();
        let profile = OwnedObjectPath::try_from(path).unwrap();
        let mut node = Node::default();
        node.props.insert(
            "AvailableConnections".into(),
            OwnedVariant::try_from(zbus::Variant::from(vec![profile.clone()])).unwrap(),
        );
        assert_eq!(
            saved_open(&bus, owner, &node, "wlan9", "Other").await,
            Ok(None)
        );
        assert_eq!(
            saved_open(&bus, owner, &node, "wlan9", "Lab").await,
            if secured {
                Err("network_not_unique")
            } else {
                Ok(Some(profile))
            }
        );
    }
}

struct State;
#[interface(name = "org.niti.v1.Connection")]
impl State {
    fn get_connection_state(&self, link: &str) -> &str {
        assert_eq!(link, "wlan9");
        "Connected"
    }
    #[zbus(signal)]
    async fn connection_state_changed(
        emitter: &SignalEmitter<'_>,
        change: Props,
    ) -> zbus::Result<()>;
}

#[tokio::test]
async fn user_psk_is_delivered_by_fd_and_confirmed_by_operation() {
    use crate::tests::{Device, Manager, DEVICE};
    let private = PrivateBus::start();
    let address = private.address();
    let provider = Builder::address(address.as_str()).build().await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let server = provider.object_server();
    server.at(NM_MANAGER_PATH, Manager).await.unwrap();
    server.at(DEVICE, Device(Default::default())).await.unwrap();
    server.at(NITI_PATH, Wifi).await.unwrap();
    server.at(NITI_PATH, Secret).await.unwrap();
    server.at(NITI_PATH, State).await.unwrap();
    provider.request_name(NM).await.unwrap();
    provider.request_name(NITI_DAEMON).await.unwrap();
    let view = Snapshot::read(&bus).await.unwrap();
    let result = connect(&bus, &view, "wlan9", "Lab", &"я".repeat(32)).await;
    assert_eq!(result, Ok(json!({"success": true})));
}
