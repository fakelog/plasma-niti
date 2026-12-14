use std::collections::HashMap;
use zbus::{interface, Array, OwnedObjectPath, OwnedVariant, Signature, Variant};

pub const NAME: &str = "org.freedesktop.NetworkManager";
pub const PATH: &str = "/org/freedesktop/NetworkManager/Settings/4";
pub const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";
pub const SECURITY: &str = "802-11-wireless-security";
pub type Reply = HashMap<String, HashMap<String, OwnedVariant>>;

pub struct Manager;

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl Manager {
    fn get_connection_by_uuid(&self, _uuid: &str) -> OwnedObjectPath {
        PATH.try_into().unwrap()
    }
}

pub struct Saved;

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Saved {
    pub fn get_settings(&self) -> Reply {
        let text = |s: &'static str| OwnedVariant::from(zbus::Str::from(s));
        let mut ssid = Array::new(&Signature::from_bytes(b"y").unwrap());
        for byte in b"Lab" {
            ssid.append(Variant::from(*byte)).unwrap();
        }
        HashMap::from([
            ("connection".into(), HashMap::from([
                ("uuid".into(), text(UUID)), ("type".into(), text("802-11-wireless")),
            ])),
            ("802-11-wireless".into(), HashMap::from([
                ("ssid".into(), OwnedVariant::try_from(ssid).unwrap()),
            ])),
            (SECURITY.into(), HashMap::from([
                ("key-mgmt".into(), text("wpa-psk")), ("psk-flags".into(), 1u32.into()),
            ])),
        ])
    }

    #[zbus(signal)]
    pub async fn updated(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn removed(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;
}

#[cfg(feature = "secret-service")]
pub const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/2";

#[cfg(feature = "secret-service")]
pub struct Registry(pub tokio::sync::mpsc::UnboundedSender<String>);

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

#[cfg(feature = "secret-service")]
#[derive(Clone)]
pub struct Device {
    pub active: std::sync::Arc<std::sync::Mutex<Option<&'static str>>>,
    pub managed: bool,
    pub kind: u32,
}

#[cfg(feature = "secret-service")]
impl Default for Device {
    fn default() -> Self {
        Self { active: Default::default(), managed: true, kind: 2 }
    }
}

#[cfg(feature = "secret-service")]
#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl Device {
    #[zbus(property)]
    fn interface(&self) -> &str { "wlan0" }
    #[zbus(property)]
    fn device_type(&self) -> u32 { self.kind }
    #[zbus(property)]
    fn managed(&self) -> bool { self.managed }
    #[zbus(property)]
    fn state(&self) -> u32 { if self.active.lock().unwrap().is_some() { 100 } else { 30 } }
    #[zbus(property)]
    fn active_connection(&self) -> OwnedObjectPath {
        self.active.lock().unwrap().unwrap_or("/").try_into().unwrap()
    }
}
