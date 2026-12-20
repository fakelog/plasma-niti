use std::collections::BTreeSet;

use async_trait::async_trait;
use niti_core::ApiError;
use serde_json::{Map, Value};
use zbus::{
    fdo, names::OwnedUniqueName, proxy::CacheProperties, Connection, OwnedObjectPath, Proxy,
};

use super::{kernel, Adapter};

const NETD_NAME: &str = "org.freedesktop.network1";
const NETD_MANAGER_PATH: &str = "/org/freedesktop/network1";
const NETD_MANAGER_IFACE: &str = "org.freedesktop.network1.Manager";
const NETD_LINK_IFACE: &str = "org.freedesktop.network1.Link";
const LINK_PATH_PREFIX: &str = "/org/freedesktop/network1/link/";

const FORBIDDEN_DESCRIBE_FIELDS: &[&str] = &[
    "Addresses",
    "Routes",
    "NextHops",
    "RoutingPolicyRules",
    "DNS",
    "DNSSettings",
    "Neighbors",
    "DNR",
    "NTP",
    "SIP",
    "SearchDomains",
    "RouteDomains",
    "DNSSECNegativeTrustAnchors",
    "CaptivePortal",
    "NDisc",
    "DHCPServer",
    "DHCPv4Client",
    "DHCPv6Client",
    "IPv6LinkLocalAddress",
    "IPv6LinkLocalAddressString",
    "MasterInterfaceIndex",
    "Kind",
    "WirelessLanInterfaceType",
    "WirelessLanInterfaceTypeString",
    "SSID",
    "BSSID",
    "NetDevFile",
    "NetDevFileDropins",
];

pub(super) struct Networkd;

pub(super) async fn prepare_reconfigure(
    bus: &Connection,
    endpoint: &super::Endpoint,
    link: &kernel::Link,
) -> Result<Proxy<'static>, ApiError> {
    let owner = parse_owner(endpoint)?;
    let proxy = zbus::proxy::Builder::<Proxy<'static>>::new(bus)
        .destination(owner.clone())
        .path(parse_link_path(endpoint)?)
        .interface(NETD_LINK_IFACE)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(read_error)?;
    check_owner(bus, &owner).await?;
    if kernel::inspect(&endpoint.interface).await? != *link {
        return Err(ApiError::Conflict);
    }
    Ok(proxy)
}

#[async_trait]
impl super::Adapter for Networkd {
    async fn observe(
        &self,
        bus: &Connection,
        endpoint: &super::Endpoint,
        link: &kernel::Link,
    ) -> Result<bool, ApiError> {
        let owner = parse_owner(endpoint)?;
        let path = parse_link_path(endpoint)?;
        validate_interface(&endpoint.interface)?;
        validate_link(link)?;
        check_owner(bus, &owner).await?;

        let first = links_snapshot(list_links(bus, &owner).await?, endpoint, link)?;

        let proxy = zbus::proxy::Builder::<Proxy<'static>>::new(bus)
            .destination(owner.clone())
            .path(path)
            .interface(NETD_LINK_IFACE)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(read_error)?;

        let administrative_state: String = proxy
            .get_property("AdministrativeState")
            .await
            .map_err(read_error)?;
        let describe: String = proxy
            .call("Describe", &())
            .await
            .map_err(read_error)?;
        let managed =
            validate_describe(&describe, &endpoint.interface, link, &administrative_state)?;
        let administrative_after: String = proxy
            .get_property("AdministrativeState")
            .await
            .map_err(read_error)?;
        if administrative_after != administrative_state {
            return Err(ApiError::Conflict);
        }
        let second = links_snapshot(list_links(bus, &owner).await?, endpoint, link)?;
        if second != first {
            return Err(ApiError::Conflict);
        }
        check_owner(bus, &owner).await?;
        Ok(managed)
    }

    async fn set(
        &self,
        bus: &Connection,
        endpoint: &super::Endpoint,
        link: &kernel::Link,
        managed: bool,
    ) -> Result<(), ApiError> {
        self.preflight(bus, endpoint, link, managed).await?;
        kernel::select(link, managed).await
    }
}

impl Networkd {
    async fn preflight(
        &self,
        bus: &Connection,
        endpoint: &super::Endpoint,
        link: &kernel::Link,
        managed: bool,
    ) -> Result<(), ApiError> {
        let current = self.observe(bus, endpoint, link).await?;
        if current == managed {
            return Err(ApiError::Conflict);
        }
        let owner = parse_owner(endpoint)?;
        check_owner(bus, &owner).await?;
        Ok(())
    }
}

fn validate_describe(
    describe: &str,
    interface: &str,
    link: &kernel::Link,
    administrative_state: &str,
) -> Result<bool, ApiError> {
    let value: Value = serde_json::from_str(describe).map_err(|_| ApiError::Conflict)?;
    let object = value.as_object().ok_or(ApiError::Conflict)?;
    if object.get("Index").and_then(Value::as_u64) != Some(u64::from(link.index)) {
        return Err(ApiError::Conflict);
    }
    if object.get("Name").and_then(Value::as_str) != Some(interface) {
        return Err(ApiError::Conflict);
    }
    if object.get("Type").and_then(Value::as_str) != Some("ether") {
        return Err(ApiError::Conflict);
    }
    if mac_field(object, "HardwareAddress")? != link.mac
        || mac_field(object, "PermanentHardwareAddress")? != link.mac
    {
        return Err(ApiError::Conflict);
    }

    let names = object
        .get("AlternativeNames")
        .and_then(Value::as_array)
        .ok_or(ApiError::Conflict)?;
    let mut seen = BTreeSet::new();
    for name in names {
        let name = name.as_str().ok_or(ApiError::Conflict)?;
        if name.is_empty() || !seen.insert(name) {
            return Err(ApiError::Conflict);
        }
    }
    let ready = format!("niti-ready-{}", link.mac);
    let marker = format!("niti-networkd-{}", link.mac);
    if !seen.contains(ready.as_str()) || seen.remove(marker.as_str()) != link.selected
        || !seen.iter().copied().eq(link.names.iter().map(String::as_str))
    {
        return Err(ApiError::Conflict);
    }
    for name in seen {
        if (name.starts_with("niti-ready-") || name.starts_with("niti-networkd-"))
            && name != ready
            && name != marker
        {
            return Err(ApiError::Conflict);
        }
    }

    let admin = object
        .get("AdministrativeState")
        .and_then(Value::as_str)
        .ok_or(ApiError::Conflict)?;
    if admin != administrative_state {
        return Err(ApiError::Conflict);
    }
    let managed = match (link.selected, admin) {
        (true, "configured") => true,
        (false, "unmanaged") => false,
        _ => return Err(ApiError::Conflict),
    };

    for key in FORBIDDEN_DESCRIBE_FIELDS {
        if object.contains_key(*key) {
            return Err(ApiError::Conflict);
        }
    }
    if let Some(dropins) = object.get("NetworkFileDropins") {
        match dropins {
            Value::Array(items) if items.is_empty() => {}
            _ => return Err(ApiError::Conflict),
        }
    }

    if managed {
        let passive = format!("/etc/systemd/network/10-niti-{}.network", link.mac);
        if object.get("NetworkFile").and_then(Value::as_str) != Some(passive.as_str())
            || object.get("ActivationPolicy").and_then(Value::as_str) != Some("manual")
            || object.get("RequiredForOnline").and_then(Value::as_bool) != Some(false)
        {
            return Err(ApiError::Conflict);
        }
    } else if ["NetworkFile", "ActivationPolicy", "RequiredForOnline"]
        .iter().any(|key| object.contains_key(*key))
    {
        return Err(ApiError::Conflict);
    }
    Ok(managed)
}

fn mac_field(object: &Map<String, Value>, key: &str) -> Result<String, ApiError> {
    let values = object
        .get(key)
        .and_then(Value::as_array)
        .ok_or(ApiError::Conflict)?;
    if values.len() != 6 {
        return Err(ApiError::Conflict);
    }
    let mut mac = String::with_capacity(12);
    for value in values {
        let byte = value
            .as_u64()
            .filter(|byte| *byte <= 0xff)
            .ok_or(ApiError::Conflict)? as u8;
        mac.push_str(&format!("{byte:02x}"));
    }
    if !valid_mac(&mac) {
        return Err(ApiError::Conflict);
    }
    Ok(mac)
}

async fn list_links(
    bus: &Connection,
    owner: &OwnedUniqueName,
) -> Result<Vec<(i32, String, OwnedObjectPath)>, ApiError> {
    let proxy = zbus::proxy::Builder::<Proxy<'static>>::new(bus)
        .destination(owner.clone())
        .path(manager_path())
        .interface(NETD_MANAGER_IFACE)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(read_error)?;
    proxy.call("ListLinks", &()).await.map_err(read_error)
}

fn links_snapshot(
    links: Vec<(i32, String, OwnedObjectPath)>,
    endpoint: &super::Endpoint,
    link: &kernel::Link,
) -> Result<Vec<(i32, String, String)>, ApiError> {
    let mut indexes = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut matched = false;
    let mut snapshot = Vec::with_capacity(links.len());
    for (index, name, path) in links {
        if index <= 0 || path.as_str() == "/" || !niti_core::valid_interface_name(&name) {
            return Err(ApiError::Conflict);
        }
        let path = path.as_str();
        if !indexes.insert(index) || !names.insert(name.clone()) || !paths.insert(path.to_owned())
        {
            return Err(ApiError::Conflict);
        }
        if index as u32 == link.index || name == endpoint.interface || path == endpoint.path {
            if index as u32 != link.index
                || name != endpoint.interface
                || path != endpoint.path
                || matched
            {
                return Err(ApiError::Conflict);
            }
            matched = true;
        }
        snapshot.push((index, name, path.to_owned()));
    }
    if !matched {
        return Err(ApiError::Conflict);
    }
    snapshot.sort_by_key(|(index, _, _)| *index);
    Ok(snapshot)
}

async fn check_owner(bus: &Connection, expected: &OwnedUniqueName) -> Result<(), ApiError> {
    let dbus = fdo::DBusProxy::new(bus)
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?;
    let name = zbus::names::BusName::try_from(NETD_NAME).map_err(|_| ApiError::ServiceUnavailable)?;
    match dbus.get_name_owner(name).await {
        Ok(current) if current.as_str() == expected.as_str() => Ok(()),
        Ok(_) => Err(ApiError::Conflict),
        Err(error) => Err(fdo_read_error(error)),
    }
}

fn parse_owner(endpoint: &super::Endpoint) -> Result<OwnedUniqueName, ApiError> {
    OwnedUniqueName::try_from(endpoint.service.as_str()).map_err(|_| ApiError::InvalidArg)
}

fn parse_link_path(endpoint: &super::Endpoint) -> Result<OwnedObjectPath, ApiError> {
    if endpoint.path.is_empty() || endpoint.path == "/" {
        return Err(ApiError::InvalidArg);
    }
    let path =
        OwnedObjectPath::try_from(endpoint.path.as_str()).map_err(|_| ApiError::InvalidArg)?;
    if !path.as_str().starts_with(LINK_PATH_PREFIX) {
        return Err(ApiError::InvalidArg);
    }
    Ok(path)
}

fn validate_interface(interface: &str) -> Result<(), ApiError> {
    if niti_core::valid_interface_name(interface) {
        Ok(())
    } else {
        Err(ApiError::InvalidArg)
    }
}

fn validate_link(link: &kernel::Link) -> Result<(), ApiError> {
    if link.index == 0 || link.index > i32::MAX as u32 || !valid_mac(&link.mac) {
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

fn manager_path() -> OwnedObjectPath {
    OwnedObjectPath::try_from(NETD_MANAGER_PATH).expect("constant networkd manager path")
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
        zbus::Error::MethodError(name, ..) => {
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

#[cfg(test)]
mod tests;
