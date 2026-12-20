use std::collections::{BTreeSet, HashMap};

use async_trait::async_trait;
use niti_core::ApiError;
use zbus::{
    fdo, names::OwnedUniqueName, proxy::CacheProperties, Connection, OwnedObjectPath,
    OwnedVariant, Proxy,
};

const NM_NAME: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_MANAGER_IFACE: &str = "org.freedesktop.NetworkManager";
const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const NM_ACTIVE_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

const DEVICE_TYPE_ETHERNET: u32 = 1;
const STATE_UNMANAGED: u32 = 10;
const STATE_UNAVAILABLE: u32 = 20;
const STATE_DISCONNECTED: u32 = 30;
const REASON_NONE: u32 = 0;
const REASON_NOW_MANAGED: u32 = 2;
const REASON_USER_REQUESTED: u32 = 39;
const REASON_CARRIER: u32 = 40;
const REASON_CONNECTION_ASSUMED: u32 = 41;
const REASON_UNMANAGED_USER_CONF: u32 = 74;

const SET_MANAGED_YES: u32 = 1;
const SET_MANAGED_RESET: u32 = 2;
const SET_MANAGED_FLAGS_RUNTIME: u32 = 1;

pub(super) struct NetworkManager;

#[async_trait]
impl super::Adapter for NetworkManager {
    async fn observe(
        &self,
        bus: &Connection,
        endpoint: &super::Endpoint,
        link: &super::kernel::Link,
    ) -> Result<bool, ApiError> {
        inspect_device(bus, endpoint, link).await
    }

    async fn set(
        &self,
        bus: &Connection,
        endpoint: &super::Endpoint,
        link: &super::kernel::Link,
        managed: bool,
    ) -> Result<(), ApiError> {
        if link.selected {
            return Err(ApiError::Conflict);
        }
        let owner = parse_owner(endpoint)?;
        let path = parse_device_path(endpoint)?;
        validate_interface(&endpoint.interface)?;
        validate_link(link)?;
        let current = inspect_device(bus, endpoint, link)
            .await
            .map_err(pre_dispatch_error)?;
        if current == managed {
            return Err(ApiError::Conflict);
        }
        check_owner(bus, &owner).await.map_err(|_| ApiError::Conflict)?;
        let proxy = zbus::proxy::Builder::<Proxy<'static>>::new(bus)
            .destination(owner)
            .path(path)
            .interface(NM_DEVICE_IFACE)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(|_| ApiError::Failed)?;
        let managed_value = if managed {
            SET_MANAGED_YES
        } else {
            SET_MANAGED_RESET
        };
        let result: zbus::Result<()> = proxy
            .call(
                "SetManaged",
                &(managed_value, SET_MANAGED_FLAGS_RUNTIME),
            )
            .await;
        result.map_err(dispatch_error)
    }
}

async fn inspect_device(
    bus: &Connection,
    endpoint: &super::Endpoint,
    link: &super::kernel::Link,
) -> Result<bool, ApiError> {
    let owner = parse_owner(endpoint)?;
    let path = parse_device_path(endpoint)?;
    validate_interface(&endpoint.interface)?;
    validate_link(link)?;
    // RESET can take a previously fully managed device down; Managed does not expose that history.
    if link.up {
        return Err(ApiError::Conflict);
    }
    check_owner(bus, &owner).await?;

    let manager = zbus::proxy::Builder::<Proxy<'static>>::new(bus)
        .destination(owner.clone())
        .path(NM_PATH)
        .interface(NM_MANAGER_IFACE)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(read_error)?;
    let devices: Vec<OwnedObjectPath> = manager
        .call("GetDevices", &())
        .await
        .map_err(read_error)?;
    if devices.is_empty() {
        return Err(ApiError::Conflict);
    }
    let mut seen = BTreeSet::new();
    let mut endpoint_present = false;
    for device in &devices {
        if device.as_str() == "/" || !seen.insert(device.as_str().to_owned()) {
            return Err(ApiError::Conflict);
        }
        if device.as_str() == path.as_str() {
            endpoint_present = true;
        }
    }
    if !endpoint_present {
        return Err(ApiError::Conflict);
    }

    let mut endpoint_props = None;
    for device in &devices {
        let props = get_all(bus, &owner, device, NM_DEVICE_IFACE).await?;
        if device.as_str() == path.as_str() {
            endpoint_props = Some(props);
            continue;
        }
        let interface = props
            .get("Interface")
            .and_then(text)
            .ok_or(ApiError::Conflict)?;
        if interface == endpoint.interface {
            return Err(ApiError::Conflict);
        }
        let kind = props
            .get("DeviceType")
            .and_then(u32_value)
            .ok_or(ApiError::Conflict)?;
        if kind == DEVICE_TYPE_ETHERNET {
            let address = props
                .get("HwAddress")
                .and_then(text)
                .and_then(normalize_hwaddr)
                .ok_or(ApiError::Conflict)?;
            if address == link.mac {
                return Err(ApiError::Conflict);
            }
        }
        if let Some(ports) = props.get("Ports") {
            let ports = paths(ports).ok_or(ApiError::Conflict)?;
            if ports.iter().any(|port| port.as_str() == path.as_str()) {
                return Err(ApiError::Conflict);
            }
        }
    }
    let endpoint_props = endpoint_props.ok_or(ApiError::Conflict)?;
    let managed = classify_device(
        &endpoint_props,
        &endpoint.interface,
        &link.mac,
        link.selected,
    )?;

    for (key, iface) in [
        ("Ip4Config", "org.freedesktop.NetworkManager.IP4Config"),
        ("Ip6Config", "org.freedesktop.NetworkManager.IP6Config"),
    ] {
        let config = endpoint_props.get(key).and_then(path_value).ok_or(ApiError::Conflict)?;
        if config.as_str() != "/" {
            let props = get_all(bus, &owner, &config, iface).await?;
            check_ip_config(&props, key == "Ip4Config")?;
        }
    }
    let manager_props = get_all(bus, &owner, &nm_path(), NM_MANAGER_IFACE).await?;
    let active = manager_props
        .get("ActiveConnections")
        .and_then(paths)
        .ok_or(ApiError::Conflict)?;
    for active_path in active {
        if active_path.as_str() == "/" {
            return Err(ApiError::Conflict);
        }
        check_active(bus, &owner, &active_path, &path).await?;
    }
    if let Some(staging) = manager_props.get("ActivatingConnection") {
        let staging = path_value(staging).ok_or(ApiError::Conflict)?;
        if staging.as_str() != "/" {
            check_active(bus, &owner, &staging, &path).await?;
        }
    }

    check_owner(bus, &owner).await?;
    Ok(managed)
}

fn check_ip_config(props: &HashMap<String, OwnedVariant>, ipv4: bool) -> Result<(), ApiError> {
    if props.get("Gateway").and_then(text) != Some("") {
        return Err(ApiError::Conflict);
    }
    let common = ["AddressData", "RouteData", "Nameservers", "Domains", "Searches", "DnsOptions"];
    let v4 = ["NameserverData", "WinsServerData"];
    for key in common.into_iter().chain(v4.into_iter().filter(|_| ipv4)) {
        let array = props.get(key)
            .and_then(|value| value.downcast_ref::<zbus::Array<'_>>().ok())
            .ok_or(ApiError::Conflict)?;
        if !array.is_empty() {
            return Err(ApiError::Conflict);
        }
    }
    Ok(())
}

async fn check_active(
    bus: &Connection,
    owner: &OwnedUniqueName,
    active: &OwnedObjectPath,
    device: &OwnedObjectPath,
) -> Result<(), ApiError> {
    let props = get_all(bus, owner, active, NM_ACTIVE_IFACE).await?;
    let devices = props
        .get("Devices")
        .and_then(paths)
        .ok_or(ApiError::Conflict)?;
    let vpn = props
        .get("Vpn")
        .and_then(boolean)
        .ok_or(ApiError::Conflict)?;
    if vpn || devices.iter().any(|candidate| candidate.as_str() == device.as_str()) {
        return Err(ApiError::Conflict);
    }
    Ok(())
}

fn classify_device(
    props: &HashMap<String, OwnedVariant>,
    interface: &str,
    mac: &str,
    selected: bool,
) -> Result<bool, ApiError> {
    let actual_interface = props
        .get("Interface")
        .and_then(text)
        .ok_or(ApiError::Conflict)?;
    if actual_interface != interface {
        return Err(ApiError::Conflict);
    }
    if props.get("DeviceType").and_then(u32_value) != Some(DEVICE_TYPE_ETHERNET) {
        return Err(ApiError::Conflict);
    }
    if props.get("Real").and_then(boolean) != Some(true) {
        return Err(ApiError::Conflict);
    }
    let address = props
        .get("HwAddress")
        .and_then(text)
        .and_then(normalize_hwaddr)
        .ok_or(ApiError::Conflict)?;
    if address != mac {
        return Err(ApiError::Conflict);
    }
    if props.get("Autoconnect").and_then(boolean) != Some(false) {
        return Err(ApiError::Conflict);
    }
    for key in [
        "ActiveConnection",
        "Dhcp4Config",
        "Dhcp6Config",
    ] {
        let path = props
            .get(key)
            .and_then(path_value)
            .ok_or(ApiError::Conflict)?;
        if path.as_str() != "/" {
            return Err(ApiError::Conflict);
        }
    }
    let ports = props
        .get("Ports")
        .and_then(paths)
        .ok_or(ApiError::Conflict)?;
    if !ports.is_empty() {
        return Err(ApiError::Conflict);
    }
    let available = props
        .get("AvailableConnections")
        .and_then(paths)
        .ok_or(ApiError::Conflict)?;
    if !available.is_empty() {
        return Err(ApiError::Conflict);
    }
    for key in ["FirmwareMissing", "NmPluginMissing"] {
        if let Some(value) = props.get(key) {
            if boolean(value) != Some(false) {
                return Err(ApiError::Conflict);
            }
        }
    }

    let managed = props
        .get("Managed")
        .and_then(boolean)
        .ok_or(ApiError::Conflict)?;
    let state = props
        .get("State")
        .and_then(u32_value)
        .ok_or(ApiError::Conflict)?;
    let (reason_state, reason) = props
        .get("StateReason")
        .and_then(state_reason)
        .ok_or(ApiError::Conflict)?;
    if reason_state != state {
        return Err(ApiError::Conflict);
    }
    let managed = match (state, managed, reason) {
        (STATE_UNMANAGED, false, REASON_UNMANAGED_USER_CONF) => false,
        (
            STATE_UNAVAILABLE | STATE_DISCONNECTED,
            true,
            REASON_NONE | REASON_NOW_MANAGED | REASON_USER_REQUESTED | REASON_CARRIER
            | REASON_CONNECTION_ASSUMED,
        ) => true,
        _ => return Err(ApiError::Conflict),
    };
    if let Some(ip_interface) = props.get("IpInterface") {
        let ip_interface = text(ip_interface).ok_or(ApiError::Conflict)?;
        if managed {
            if !ip_interface.is_empty() {
                return Err(ApiError::Conflict);
            }
        } else if !ip_interface.is_empty() && ip_interface != interface {
            return Err(ApiError::Conflict);
        }
    }
    if managed && selected {
        return Err(ApiError::Conflict);
    }
    Ok(managed)
}

async fn get_all(
    bus: &Connection,
    owner: &OwnedUniqueName,
    path: &OwnedObjectPath,
    interface: &'static str,
) -> Result<HashMap<String, OwnedVariant>, ApiError> {
    let proxy = zbus::proxy::Builder::<Proxy<'static>>::new(bus)
        .destination(owner.clone())
        .path(path.clone())
        .interface(PROPERTIES_IFACE)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(read_error)?;
    proxy
        .call("GetAll", &(interface,))
        .await
        .map_err(read_error)
}

async fn check_owner(bus: &Connection, expected: &OwnedUniqueName) -> Result<(), ApiError> {
    let dbus = fdo::DBusProxy::new(bus).await.map_err(read_error)?;
    let name = zbus::names::BusName::try_from(NM_NAME).map_err(|_| ApiError::ServiceUnavailable)?;
    match dbus.get_name_owner(name).await {
        Ok(current) if current.as_str() == expected.as_str() => Ok(()),
        Ok(_) => Err(ApiError::Conflict),
        Err(fdo::Error::NameHasNoOwner(_)) => Err(ApiError::ServiceUnavailable),
        Err(error) => Err(fdo_read_error(error)),
    }
}

fn parse_owner(endpoint: &super::Endpoint) -> Result<OwnedUniqueName, ApiError> {
    OwnedUniqueName::try_from(endpoint.service.as_str()).map_err(|_| ApiError::InvalidArg)
}

fn parse_device_path(endpoint: &super::Endpoint) -> Result<OwnedObjectPath, ApiError> {
    if endpoint.path.is_empty() || endpoint.path == "/" {
        return Err(ApiError::InvalidArg);
    }
    OwnedObjectPath::try_from(endpoint.path.as_str()).map_err(|_| ApiError::InvalidArg)
}

fn validate_interface(interface: &str) -> Result<(), ApiError> {
    if niti_core::valid_interface_name(interface) {
        Ok(())
    } else {
        Err(ApiError::InvalidArg)
    }
}

fn validate_link(link: &super::kernel::Link) -> Result<(), ApiError> {
    if link.index == 0 || !valid_mac(&link.mac) {
        return Err(ApiError::InvalidArg);
    }
    Ok(())
}

fn valid_mac(value: &str) -> bool {
    value.len() == 12
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn normalize_hwaddr(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if bytes.len() != 17 {
        return None;
    }
    let mut normalized = String::with_capacity(12);
    for (index, &byte) in bytes.iter().enumerate() {
        if index % 3 == 2 {
            if byte != b':' {
                return None;
            }
        } else if byte.is_ascii_hexdigit() {
            normalized.push((byte as char).to_ascii_lowercase());
        } else {
            return None;
        }
    }
    Some(normalized)
}

fn nm_path() -> OwnedObjectPath {
    OwnedObjectPath::try_from(NM_PATH).expect("constant NetworkManager path")
}

fn text(value: &OwnedVariant) -> Option<&str> {
    value.downcast_ref::<&str>().ok()
}

fn boolean(value: &OwnedVariant) -> Option<bool> {
    value.downcast_ref::<bool>().ok()
}

fn u32_value(value: &OwnedVariant) -> Option<u32> {
    value.downcast_ref::<u32>().ok()
}

fn path_value(value: &OwnedVariant) -> Option<OwnedObjectPath> {
    OwnedObjectPath::try_from(value.clone()).ok()
}

fn paths(value: &OwnedVariant) -> Option<Vec<OwnedObjectPath>> {
    Vec::<OwnedObjectPath>::try_from(value.clone()).ok()
}

fn state_reason(value: &OwnedVariant) -> Option<(u32, u32)> {
    value.downcast_ref::<(u32, u32)>().ok()
}

fn pre_dispatch_error(error: ApiError) -> ApiError {
    match error {
        ApiError::InvalidArg => ApiError::InvalidArg,
        ApiError::Conflict => ApiError::Conflict,
        _ => ApiError::Failed,
    }
}

fn transport_error_name(name: &str) -> bool {
    matches!(
        name,
        "org.freedesktop.DBus.Error.NoReply"
            | "org.freedesktop.DBus.Error.Timeout"
            | "org.freedesktop.DBus.Error.TimedOut"
            | "org.freedesktop.DBus.Error.Disconnected"
            | "org.freedesktop.DBus.Error.IOError"
            | "org.freedesktop.DBus.Error.NoServer"
            | "org.freedesktop.DBus.Error.NoNetwork"
    )
}

fn read_error(error: zbus::Error) -> ApiError {
    match error {
        zbus::Error::FDO(error) => fdo_read_error(*error),
        zbus::Error::MethodError(name, _, _) => {
            if transport_error_name(name.as_str()) {
                ApiError::ServiceUnavailable
            } else {
                ApiError::Conflict
            }
        }
        _ => ApiError::ServiceUnavailable,
    }
}

fn fdo_read_error(error: fdo::Error) -> ApiError {
    match error {
        fdo::Error::ZBus(error) => read_error(error),
        fdo::Error::ServiceUnknown(_)
        | fdo::Error::NameHasNoOwner(_)
        | fdo::Error::NoReply(_)
        | fdo::Error::Timeout(_)
        | fdo::Error::TimedOut(_)
        | fdo::Error::Disconnected(_)
        | fdo::Error::NoServer(_)
        | fdo::Error::IOError(_)
        | fdo::Error::NoNetwork(_) => ApiError::ServiceUnavailable,
        _ => ApiError::Conflict,
    }
}

fn dispatch_error(error: zbus::Error) -> ApiError {
    match error {
        zbus::Error::FDO(error) => match *error {
            fdo::Error::ZBus(error) => dispatch_error(error),
            fdo::Error::NoReply(_)
            | fdo::Error::Timeout(_)
            | fdo::Error::TimedOut(_)
            | fdo::Error::Disconnected(_)
            | fdo::Error::NoServer(_)
            | fdo::Error::IOError(_)
            | fdo::Error::NoNetwork(_) => ApiError::ServiceUnavailable,
            _ => ApiError::Failed,
        },
        zbus::Error::MethodError(name, _, _) => {
            if transport_error_name(name.as_str()) {
                ApiError::ServiceUnavailable
            } else {
                ApiError::Failed
            }
        }
        _ => ApiError::ServiceUnavailable,
    }
}

#[cfg(test)]
mod tests;
