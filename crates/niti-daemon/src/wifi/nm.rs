//! NetworkManager adapter for the Wi-Fi provider boundary. Read-only except for
//! the explicit disconnect; no secret ever crosses this module.

use super::provider::{NetworkProvider, WifiTarget};
use async_trait::async_trait;
use niti_core::ApiError;
use std::collections::HashMap;
use zbus::{
    fdo::DBusProxy, names::OwnedUniqueName, Connection, OwnedObjectPath, OwnedVariant, Proxy,
};

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";
const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const NETWORKD: &str = "org.freedesktop.network1";
const LINK: &str = "org.freedesktop.network1.Link";
const IWD: &str = "net.connman.iwd";
const WPA: &str = "fi.w1.wpa_supplicant1";
const MODEM_MANAGER: &str = "org.freedesktop.ModemManager1";
const WIFI_DEVICE: u32 = 2;
const DEVICE_ACTIVATED: u32 = 100;
const ACTIVE_CONNECTION_ACTIVATED: u32 = 2;
const ACTIVE_CONNECTION: &str = "org.freedesktop.NetworkManager.Connection.Active";
const SECURITY: &str = "802-11-wireless-security";
type Settings = HashMap<String, HashMap<String, OwnedVariant>>;

pub struct NetworkManager {
    bus: Connection,
}

async fn owner(
    bus: &DBusProxy<'_>,
    name: &'static str,
) -> Result<Option<OwnedUniqueName>, ApiError> {
    if !bus
        .name_has_owner(name.try_into().unwrap())
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?
    {
        return Ok(None);
    }
    bus.get_name_owner(name.try_into().unwrap())
        .await
        .map(Some)
        .map_err(|_| ApiError::ServiceUnavailable)
}

impl NetworkManager {
    pub fn new(bus: Connection) -> Self {
        Self { bus }
    }

    /// ADR 0008: NetworkManager exclusively owns the interface right now.
    async fn exclusive_owner(&self, link: &str) -> Result<OwnedUniqueName, ApiError> {
        let bus = DBusProxy::new(&self.bus)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let nm = owner(&bus, NM).await?.ok_or(ApiError::ServiceUnavailable)?;
        if let Some(networkd) = owner(&bus, NETWORKD).await? {
            let manager = Proxy::new_owned(
                self.bus.clone(),
                networkd.clone(),
                "/org/freedesktop/network1",
                "org.freedesktop.network1.Manager",
            )
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
            let links: Vec<(i32, String, OwnedObjectPath)> =
                manager
                    .call("ListLinks", &())
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?;
            let matching: Vec<OwnedObjectPath> = links
                .into_iter()
                .filter(|(_, name, _)| name == link)
                .map(|(_, _, path)| path)
                .collect();
            if matching.len() > 1 {
                return Err(ApiError::Conflict);
            }
            for path in matching {
                let props = Proxy::new_owned(self.bus.clone(), networkd.clone(), path, PROPERTIES)
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                let state: OwnedVariant = props
                    .call("Get", &(LINK, "AdministrativeState"))
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                if state.downcast_ref::<&str>().ok() != Some("unmanaged") {
                    return Err(ApiError::Conflict);
                }
            }
        }
        if let Some(iwd) = owner(&bus, IWD).await? {
            let objects: HashMap<OwnedObjectPath, Settings> = self
                .bus
                .call_method(
                    Some(iwd.as_str()),
                    "/",
                    Some("org.freedesktop.DBus.ObjectManager"),
                    "GetManagedObjects",
                    &(),
                )
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?
                .body()
                .deserialize()
                .map_err(|_| ApiError::ServiceUnavailable)?;
            for interfaces in objects.values() {
                if let Some(device) = interfaces.get("net.connman.iwd.Device") {
                    let name = device
                        .get("Name")
                        .and_then(|value| value.downcast_ref::<&str>().ok())
                        .filter(|name| !name.is_empty())
                        .ok_or(ApiError::ServiceUnavailable)?;
                    if name == link {
                        return Err(ApiError::Conflict);
                    }
                }
            }
        }
        for (name, interface, property) in [
            (WPA, "fi.w1.wpa_supplicant1.Interface", "Ifname"),
            (MODEM_MANAGER, "org.freedesktop.ModemManager1.Modem", "Device"),
        ] {
            if let Some(service) = owner(&bus, name).await? {
                let objects: HashMap<OwnedObjectPath, Settings> = self
                    .bus
                    .call_method(
                        Some(service.as_str()),
                        "/",
                        Some("org.freedesktop.DBus.ObjectManager"),
                        "GetManagedObjects",
                        &(),
                    )
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?
                    .body()
                    .deserialize()
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                for interfaces in objects.values() {
                    if let Some(object) = interfaces.get(interface) {
                        if let Some(value) = object.get(property) {
                            let value = value
                                .downcast_ref::<&str>()
                                .ok()
                                .filter(|value| !value.is_empty())
                                .ok_or(ApiError::ServiceUnavailable)?;
                            if value == link {
                                return Err(ApiError::Conflict);
                            }
                        }
                    }
                }
            }
        }
        Ok(nm)
    }

    async fn property(
        &self,
        nm: &OwnedUniqueName,
        path: &OwnedObjectPath,
        interface: &'static str,
        name: &str,
    ) -> Result<OwnedVariant, ApiError> {
        let props = Proxy::new_owned(self.bus.clone(), nm.clone(), path.clone(), PROPERTIES)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        props
            .call("Get", &(interface, name))
            .await
            .map_err(|_| ApiError::ServiceUnavailable)
    }

    async fn device(&self, nm: &OwnedUniqueName, link: &str) -> Result<OwnedObjectPath, ApiError> {
        let manager = Proxy::new_owned(self.bus.clone(), nm.clone(), NM_PATH, NM)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let devices: Vec<OwnedObjectPath> = manager
            .call("GetDevices", &())
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        for path in devices {
            let props = Proxy::new_owned(self.bus.clone(), nm.clone(), path.clone(), PROPERTIES)
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            let iface: OwnedVariant = props
                .call("Get", &(DEVICE, "Interface"))
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            if iface.downcast_ref::<&str>().ok() == Some(link) {
                let kind: OwnedVariant = props
                    .call("Get", &(DEVICE, "DeviceType"))
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                let managed: OwnedVariant = props
                    .call("Get", &(DEVICE, "Managed"))
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                if kind.downcast_ref::<u32>().ok() != Some(WIFI_DEVICE)
                    || managed.downcast_ref::<bool>().ok() != Some(true)
                {
                    return Err(ApiError::Conflict);
                }
                return Ok(path);
            }
        }
        Err(ApiError::NotFound)
    }
}

#[async_trait]
impl NetworkProvider for NetworkManager {
    async fn psk_profile(&self, link: &str, ssid: &str) -> Result<WifiTarget, ApiError> {
        let nm = self.exclusive_owner(link).await?;
        let device = self.device(&nm, link).await?;
        let settings = Proxy::new_owned(self.bus.clone(), nm.clone(), SETTINGS, SETTINGS_IFACE)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let paths: Vec<OwnedObjectPath> = settings
            .call("ListConnections", &())
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let mut matches = Vec::new();
        for path in paths {
            let proxy = Proxy::new_owned(self.bus.clone(), nm.clone(), path.clone(), CONNECTION)
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            let data: Settings = proxy
                .call("GetSettings", &())
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            if let Some(uuid) = is_psk_profile(&data, ssid, link) {
                matches.push((uuid, path));
            }
        }
        match matches.len() {
            0 => Err(ApiError::NotFound),
            1 => {
                let (uuid, profile) = matches.remove(0);
                Ok(WifiTarget {
                    uuid,
                    profile,
                    device,
                })
            }
            _ => Err(ApiError::Conflict),
        }
    }

    async fn confirm_active(&self, link: &str, target: &WifiTarget) -> Result<bool, ApiError> {
        let nm = self.exclusive_owner(link).await?;
        match self.device(&nm, link).await {
            Ok(path) if path == target.device => {}
            Ok(_) | Err(ApiError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        }
        let state = self
            .property(&nm, &target.device, DEVICE, "State")
            .await?;
        if state.downcast_ref::<u32>().ok() != Some(DEVICE_ACTIVATED) {
            return Ok(false);
        }
        let active = self
            .property(&nm, &target.device, DEVICE, "ActiveConnection")
            .await?;
        let Ok(active) = OwnedObjectPath::try_from(active) else {
            return Ok(false);
        };
        if active.as_str() == "/" {
            return Ok(false);
        }
        let connection = self
            .property(&nm, &active, ACTIVE_CONNECTION, "Connection")
            .await?;
        let uuid = self
            .property(&nm, &active, ACTIVE_CONNECTION, "Uuid")
            .await?;
        let devices = self
            .property(&nm, &active, ACTIVE_CONNECTION, "Devices")
            .await?;
        let state = self
            .property(&nm, &active, ACTIVE_CONNECTION, "State")
            .await?;
        let connection = OwnedObjectPath::try_from(connection).ok();
        let devices = Vec::<OwnedObjectPath>::try_from(devices).ok();
        Ok(state.downcast_ref::<u32>().ok() == Some(ACTIVE_CONNECTION_ACTIVATED)
            && connection.as_ref() == Some(&target.profile)
            && uuid.downcast_ref::<&str>().ok() == Some(target.uuid.as_str())
            && devices.as_deref() == Some(std::slice::from_ref(&target.device)))
    }

    async fn disconnect(&self, link: &str) -> Result<(), ApiError> {
        let nm = self.exclusive_owner(link).await?;
        let device = self.device(&nm, link).await?;
        let proxy = Proxy::new_owned(self.bus.clone(), nm, device, DEVICE)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        proxy
            .call::<_, _, ()>("Disconnect", &())
            .await
            .map_err(|_| ApiError::ServiceUnavailable)
    }
}

/// Returns the profile UUID when the settings are one `wpa-psk`, `agent-owned`
/// Wi-Fi profile whose exact SSID bytes equal `ssid` and whose interface
/// binding is this link (or absent, i.e. unbound).
fn is_psk_profile(data: &Settings, ssid: &str, link: &str) -> Option<String> {
    let field = |group: &str, key: &str| data.get(group).and_then(|values| values.get(key));
    let text = |group: &str, key: &str| {
        field(group, key).and_then(|value| value.downcast_ref::<&str>().ok())
    };
    if let Some(binding) = field("connection", "interface-name") {
        let Some(bound) = binding.downcast_ref::<&str>().ok() else {
            return None;
        };
        if !bound.is_empty() && bound != link {
            return None;
        }
    }
    if text("connection", "type") != Some("802-11-wireless")
        || field("802-11-wireless", "ssid")
            .and_then(|value| Vec::<u8>::try_from(value.clone()).ok())
            .as_deref()
            != Some(ssid.as_bytes())
        || text(SECURITY, "key-mgmt") != Some("wpa-psk")
        || field(SECURITY, "psk-flags").and_then(|value| value.downcast_ref::<u32>().ok())
            != Some(1)
    {
        return None;
    }
    text("connection", "uuid")
        .filter(|uuid| !uuid.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::{Array, Signature, Str, Variant};

    fn profile(interface: Option<&str>) -> Settings {
        let mut wifi = HashMap::new();
        let mut ssid = Array::new(&Signature::from_bytes(b"y").unwrap());
        for byte in b"Lab" {
            ssid.append(Variant::from(*byte)).unwrap();
        }
        wifi.insert("ssid".to_string(), OwnedVariant::try_from(ssid).unwrap());
        let mut connection = HashMap::new();
        connection.insert("uuid".to_string(), OwnedVariant::from(Str::from("uuid-1")));
        connection.insert(
            "type".to_string(),
            OwnedVariant::from(Str::from("802-11-wireless")),
        );
        if let Some(interface) = interface {
            connection.insert(
                "interface-name".to_string(),
                OwnedVariant::from(Str::from(interface)),
            );
        }
        let mut security = HashMap::new();
        security.insert("key-mgmt".to_string(), OwnedVariant::from(Str::from("wpa-psk")));
        security.insert("psk-flags".to_string(), OwnedVariant::from(1u32));
        HashMap::from([
            ("connection".to_string(), connection),
            ("802-11-wireless".to_string(), wifi),
            (SECURITY.to_string(), security),
        ])
    }

    #[test]
    fn psk_profile_is_bound_to_the_requested_interface_and_exact_ssid() {
        assert_eq!(
            is_psk_profile(&profile(None), "Lab", "wlan0").as_deref(),
            Some("uuid-1")
        );
        assert_eq!(
            is_psk_profile(&profile(Some("")), "Lab", "wlan0").as_deref(),
            Some("uuid-1")
        );
        assert_eq!(
            is_psk_profile(&profile(Some("wlan0")), "Lab", "wlan0").as_deref(),
            Some("uuid-1")
        );
        assert_eq!(is_psk_profile(&profile(Some("wlan1")), "Lab", "wlan0"), None);
        assert_eq!(is_psk_profile(&profile(Some("wlan0")), "lab", "wlan0"), None);
    }

    #[test]
    fn psk_profile_rejects_non_agent_owned_and_non_psk_profiles() {
        for (group, key, value) in [
            (SECURITY, "psk-flags", OwnedVariant::from(0u32)),
            (SECURITY, "psk-flags", OwnedVariant::from(2u32)),
            (SECURITY, "key-mgmt", OwnedVariant::from(Str::from("wpa-eap"))),
            ("connection", "type", OwnedVariant::from(Str::from("802-3-ethernet"))),
        ] {
            let mut data = profile(Some("wlan0"));
            data.get_mut(group).unwrap().insert(key.to_string(), value);
            assert_eq!(is_psk_profile(&data, "Lab", "wlan0"), None, "{group}/{key}");
        }
        let mut data = profile(None);
        data.get_mut("connection")
            .unwrap()
            .insert("interface-name".to_string(), OwnedVariant::from(5u32));
        assert_eq!(is_psk_profile(&data, "Lab", "wlan0"), None);
    }
}
