use std::collections::HashMap;
use zbus::{interface, Array, OwnedObjectPath, OwnedVariant, Signature, Variant};

pub const NAME: &str = "org.freedesktop.NetworkManager";
pub const PATH: &str = "/org/freedesktop/NetworkManager/Settings/4";
pub const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";
pub const SECURITY: &str = "802-11-wireless-security";

#[cfg(feature = "secret-service")]
pub fn deadline_after(ms: u64) -> u64 {
    #[repr(C)]
    struct Timespec { tv_sec: i64, tv_nsec: i64 }
    const CLOCK_MONOTONIC: i32 = 1;
    extern "C" {
        fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    }
    let mut time = Timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { clock_gettime(CLOCK_MONOTONIC, &mut time) }, 0);
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000 + ms
}

#[cfg(feature = "secret-service")]
pub fn no_leak(root: &std::path::Path, marker: &[u8]) {
    let clean = |bytes: &[u8]| !bytes.windows(marker.len()).any(|v| v == marker);
    assert!(std::env::args_os().all(|v| clean(v.as_encoded_bytes())));
    assert!(std::env::vars_os().all(|(k, v)| clean(k.as_encoded_bytes()) && clean(v.as_encoded_bytes())));
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_file() {
            assert!(clean(&std::fs::read(entry.path()).unwrap()));
        } else if kind.is_dir() {
            no_leak(&entry.path(), marker);
        }
    }
}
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
    pub iface: &'static str,
    pub managed: bool,
    pub kind: u32,
}

#[cfg(feature = "secret-service")]
impl Default for Device {
    fn default() -> Self {
        Self { active: Default::default(), iface: "wlan0", managed: true, kind: 2 }
    }
}

#[cfg(feature = "secret-service")]
#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl Device {
    #[zbus(property)]
    fn interface(&self) -> &str { self.iface }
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
