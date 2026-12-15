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
const WIFI_DEVICE: u32 = 2;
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
            for (_, _, path) in links.into_iter().filter(|(_, name, _)| name == link) {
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
                    if device
                        .get("Name")
                        .and_then(|v| v.downcast_ref::<&str>().ok())
                        == Some(link)
                    {
                        return Err(ApiError::Conflict);
                    }
                }
            }
        }
        Ok(nm)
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
            if let Some(uuid) = is_psk_profile(&data, ssid) {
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
/// Wi-Fi profile whose exact SSID bytes equal `ssid`.
fn is_psk_profile(data: &Settings, ssid: &str) -> Option<String> {
    let field = |group: &str, key: &str| data.get(group).and_then(|values| values.get(key));
    let text = |group: &str, key: &str| {
        field(group, key).and_then(|value| value.downcast_ref::<&str>().ok())
    };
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
