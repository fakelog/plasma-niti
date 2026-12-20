use super::{
    boolean, number, props as get_all, text, Link, Props, Res, Snapshot, IWD, NETD, NM, WPA,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use zbus::{Connection, OwnedObjectPath, OwnedVariant};

const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_STATISTICS: &str = "org.freedesktop.NetworkManager.Device.Statistics";
const NM_WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP: &str = "org.freedesktop.NetworkManager.AccessPoint";
const NM_IP4: &str = "org.freedesktop.NetworkManager.IP4Config";
const NM_IP6: &str = "org.freedesktop.NetworkManager.IP6Config";
const NM_ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const NETD_IFACE: &str = "org.freedesktop.network1.Link";
const RESOLVE1: &str = "org.freedesktop.resolve1";
const RESOLVE_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVE_MANAGER: &str = "org.freedesktop.resolve1.Manager";
const IWD_STATION: &str = "net.connman.iwd.Station";
const WPA_IFACE: &str = "fi.w1.wpa_supplicant1.Interface";
const WPA_BSS: &str = "fi.w1.wpa_supplicant1.BSS";

#[derive(Clone, Debug)]
pub(super) struct Detail {
    pub(super) link_type: String,
    pub(super) up: bool,
    pub(super) carrier: bool,
    pub(super) state: String,
    pub(super) connection_name: Option<String>,
    pub(super) mac: String,
    pub(super) mtu: u64,
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
    pub(super) ipv4: Vec<String>,
    pub(super) ipv6: Vec<String>,
    pub(super) gateway: String,
    pub(super) dns: Vec<String>,
    pub(super) ssid: Option<String>,
    pub(super) signal: Option<u64>,
    pub(super) security: Option<String>,
}

impl Default for Detail {
    fn default() -> Self {
        Self {
            link_type: "ether".into(),
            up: false,
            carrier: false,
            state: String::new(),
            connection_name: None,
            mac: String::new(),
            mtu: 1500,
            rx_bytes: 0,
            tx_bytes: 0,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            gateway: String::new(),
            dns: Vec::new(),
            ssid: None,
            signal: None,
            security: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct WpaInfo {
    pub(super) ssid: String,
    pub(super) completed: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Details {
    pub(super) nm: BTreeMap<String, Detail>,
    pub(super) netd: BTreeMap<String, Detail>,
    pub(super) nm_wifi_available: Option<bool>,
    pub(super) iwd_signal: BTreeMap<String, u64>,
    pub(super) wpa: BTreeMap<String, WpaInfo>,
}

impl Details {
    async fn read(bus: &Connection, view: &Snapshot) -> Self {
        let mut details = Self::default();
        read_nm(bus, view, &mut details).await;
        read_netd(bus, view, &mut details).await;
        read_iwd(bus, view, &mut details).await;
        read_wpa(bus, view, &mut details).await;
        details
    }
}

pub async fn status(bus: &Connection, view: &Snapshot) -> Res<Value> {
    Ok(project(view, &Details::read(bus, view).await))
}

#[cfg(test)]
pub(super) fn status_injected(view: &Snapshot, details: &Details) -> Value {
    project(view, details)
}

fn project(view: &Snapshot, details: &Details) -> Value {
    let netd_active = view.links.values().any(|link| link.netd.is_some());
    let nm_active = view.links.values().any(|link| link.nm.is_some());
    let mut links = Vec::new();
    let mut wpa_seen = BTreeSet::new();

    for (name, link) in &view.links {
        if name == "lo" || !(link.nm.is_some() || link.netd.is_some() || link.iwd.is_some()) {
            continue;
        }
        let mut map = Map::new();
        map.insert("name".into(), json!(name));
        map.insert("type".into(), json!("ether"));

        let nm_base = if nm_active
            && link
                .nm
                .as_ref()
                .and_then(|node| boolean(&node.props, "Managed"))
                == Some(true)
        {
            details.nm.get(name)
        } else {
            None
        };
        let netd_base = if netd_active {
            details.netd.get(name)
        } else {
            None
        };
        if let Some(detail) = nm_base.or(netd_base) {
            apply_detail(&mut map, detail);
        }
        if link.wifi() {
            map.insert("type".into(), json!("wlan"));
        }

        let base_state = map
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let provider_state = link
            .netd
            .as_ref()
            .and_then(|node| text(&node.props, "OperationalState"))
            .unwrap_or(&base_state)
            .to_owned();
        map.insert("provider_state".into(), json!(provider_state));

        let resolved = (|| -> Res<(&'static str, String, &'static str)> {
            let owner = view.owner(name)?;
            let binding = view.binding(name)?;
            let state = project_state(link, owner);
            Ok((owner, binding, state))
        })();

        match resolved {
            Ok((owner, binding, state)) => {
                map.insert("provider_id".into(), json!(owner));
                map.insert("state".into(), json!(state));
                map.insert("binding".into(), json!(binding));
                if owner == NM {
                    let provider_state = link
                        .nm
                        .as_ref()
                        .and_then(|node| number(&node.props, "State"))
                        .map(|state| state.to_string())
                        .unwrap_or_default();
                    map.insert("provider_state".into(), json!(provider_state));
                } else if link.iwd.is_some() {
                    let current = link
                        .station
                        .as_ref()
                        .and_then(|station| object_path_of(station.get("ConnectedNetwork")))
                        .and_then(|path| view.networks.get(&path));
                    let ssid = current.and_then(|props| text(props, "Name")).unwrap_or("");
                    let security = current.and_then(|props| text(props, "Type")).unwrap_or("");
                    map.insert("ssid".into(), json!(ssid));
                    map.insert("security".into(), json!(security));
                    if current.is_some_and(|props| !props.is_empty()) {
                        let signal = details.iwd_signal.get(name).copied().unwrap_or(0);
                        map.insert("signal".into(), json!(signal));
                    }
                } else if map.get("type").and_then(Value::as_str) == Some("wlan")
                    && link.wpa.is_some()
                {
                    if let Some(info) = details.wpa.get(name) {
                        wpa_seen.insert(name.clone());
                        map.insert("ssid".into(), json!(info.ssid));
                        if !info.completed {
                            map.insert("state".into(), json!("Disconnected"));
                        }
                    }
                }
            }
            Err(error) => {
                map.insert("provider_id".into(), json!(""));
                map.insert("state".into(), json!("Disconnected"));
                map.insert("error".into(), json!(error));
                map.insert("binding".into(), json!(""));
            }
        }

        let final_state = map
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let connected = final_state == "Connected";
        map.insert("connected".into(), json!(connected));
        if !connected {
            map.insert("ipv4".into(), json!([]));
            map.insert("ipv6".into(), json!([]));
            map.insert("dns".into(), json!([]));
            map.insert("gateway".into(), json!(""));
            if final_state == "Disconnected" {
                map.insert("ssid".into(), json!(""));
            }
        }
        links.push(Value::Object(map));
    }

    let online: Vec<&Value> = links
        .iter()
        .filter(|link| link.get("connected").and_then(Value::as_bool) == Some(true))
        .collect();
    let active = online
        .iter()
        .copied()
        .find(|link| {
            link.get("gateway")
                .and_then(Value::as_str)
                .is_some_and(|gateway| !gateway.is_empty())
        })
        .or_else(|| online.first().copied())
        .and_then(|link| link.get("name").and_then(Value::as_str))
        .unwrap_or("")
        .to_owned();
    let wireless: Vec<&Value> = links
        .iter()
        .filter(|link| link.get("type").and_then(Value::as_str) == Some("wlan"))
        .collect();
    let interfaces: Vec<&str> = wireless
        .iter()
        .filter_map(|link| link.get("name").and_then(Value::as_str))
        .collect();
    let mut wifi = Map::new();
    wifi.insert("interfaces".into(), json!(interfaces));
    wifi.insert("available".into(), json!(false));
    if !wireless.is_empty() {
        let primary = wireless
            .iter()
            .find(|link| link.get("connected").and_then(Value::as_bool) == Some(true))
            .or_else(|| {
                wireless.iter().find(|link| {
                    link.get("provider_id")
                        .and_then(Value::as_str)
                        .is_some_and(|provider| !provider.is_empty())
                })
            })
            .unwrap_or(&wireless[0]);
        let iface = primary.get("name").and_then(Value::as_str).unwrap_or("");
        let provider = primary
            .get("provider_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        wifi.insert("interface".into(), json!(iface));
        wifi.insert("primary_interface".into(), json!(iface));
        let available = if provider == NM {
            details.nm_wifi_available.unwrap_or(false)
        } else if let Some(link) = view.links.get(iface).filter(|link| link.iwd.is_some()) {
            link.iwd
                .as_ref()
                .and_then(|node| boolean(&node.props, "Powered"))
                .unwrap_or(false)
        } else if wpa_seen.contains(iface) {
            true
        } else {
            false
        };
        wifi.insert("available".into(), json!(available));
        if primary.get("connected").and_then(Value::as_bool) == Some(true) {
            let ssid = primary.get("ssid").and_then(Value::as_str).unwrap_or("");
            let signal = primary.get("signal").and_then(Value::as_u64).unwrap_or(0);
            wifi.insert(
                "connected".into(),
                json!({"interface": iface, "ssid": ssid, "signal": signal}),
            );
        }
    }

    let online = !active.is_empty();
    let mut root = Map::new();
    root.insert("online".into(), json!(online));
    root.insert("active_link".into(), json!(active));
    root.insert("wifi".into(), Value::Object(wifi));
    root.insert("links".into(), Value::Array(links));
    root.insert("systemd_networkd".into(), json!({"active": netd_active}));
    Value::Object(root)
}

fn apply_detail(map: &mut Map<String, Value>, detail: &Detail) {
    let link_type = if detail.link_type.is_empty() {
        "ether"
    } else {
        detail.link_type.as_str()
    };
    map.insert("type".into(), json!(link_type));
    map.insert("up".into(), json!(detail.up));
    map.insert("carrier".into(), json!(detail.carrier));
    map.insert("state".into(), json!(detail.state));
    if let Some(connection_name) = &detail.connection_name {
        map.insert("connection_name".into(), json!(connection_name));
    }
    map.insert("mac".into(), json!(detail.mac));
    map.insert("mtu".into(), json!(detail.mtu));
    map.insert("rx_bytes".into(), json!(detail.rx_bytes));
    map.insert("tx_bytes".into(), json!(detail.tx_bytes));
    map.insert("ipv4".into(), json!(detail.ipv4));
    map.insert("ipv6".into(), json!(detail.ipv6));
    map.insert("gateway".into(), json!(detail.gateway));
    map.insert("dns".into(), json!(detail.dns));
    if let Some(ssid) = &detail.ssid {
        map.insert("ssid".into(), json!(ssid));
    }
    if let Some(signal) = detail.signal {
        map.insert("signal".into(), json!(signal));
    }
    if let Some(security) = &detail.security {
        map.insert("security".into(), json!(security));
    }
}

fn project_state(link: &Link, owner: &str) -> &'static str {
    if owner == NM {
        return match link
            .nm
            .as_ref()
            .and_then(|node| number(&node.props, "State"))
        {
            Some(100) => "Connected",
            Some(40..=99) => "Connecting",
            _ => "Disconnected",
        };
    }
    let Some(netd) = &link.netd else {
        return "Disconnected";
    };
    if text(&netd.props, "AdministrativeState") == Some("failed") {
        return "Disconnected";
    }
    if link.iwd.is_some() {
        let state = link
            .station
            .as_ref()
            .and_then(|station| text(station, "State"));
        let connected = link
            .station
            .as_ref()
            .and_then(|station| object_path_of(station.get("ConnectedNetwork")))
            .is_some_and(|path| !path.is_empty());
        if state != Some("connected") || !connected {
            return if matches!(state, Some("connecting" | "roaming")) {
                "Connecting"
            } else {
                "Disconnected"
            };
        }
    }
    if link.ready() {
        return "Connected";
    }
    if link.iwd.is_some()
        || link.wpa.as_ref().is_some_and(crate::wpa::positive_wifi)
        || text(&netd.props, "AdministrativeState") == Some("configuring")
    {
        return "Connecting";
    }
    "Disconnected"
}

async fn read_nm(bus: &Connection, view: &Snapshot, details: &mut Details) {
    let dest = match view.dest(NM) {
        Ok(dest) => dest.to_owned(),
        Err(_) => return,
    };
    let has_wifi = view.links.values().any(|link| {
        link.nm
            .as_ref()
            .and_then(|node| number(&node.props, "DeviceType"))
            == Some(2)
    });
    let manager = get_all(bus, &dest, NM_PATH, NM).await.ok();
    let enabled = manager
        .as_ref()
        .and_then(|props| boolean(props, "WirelessEnabled"))
        .unwrap_or(true);
    let hardware = manager
        .as_ref()
        .and_then(|props| boolean(props, "WirelessHardwareEnabled"))
        .unwrap_or(true);
    details.nm_wifi_available = Some(has_wifi && enabled && hardware);
    for (name, link) in &view.links {
        let Some(node) = &link.nm else {
            continue;
        };
        if boolean(&node.props, "Managed") != Some(true) {
            continue;
        }
        let detail = read_nm_detail(bus, &dest, &node.path, &node.props).await;
        details.nm.insert(name.clone(), detail);
    }
}

async fn read_nm_detail(bus: &Connection, dest: &str, path: &str, props: &Props) -> Detail {
    let device_type = number(props, "DeviceType").unwrap_or(0);
    let device_state = number(props, "State").unwrap_or(0);
    let link_type = match device_type {
        2 => "wlan",
        29 => "wireguard",
        13 | 16 => "bridge",
        _ => "ether",
    };
    let state_label = nm_state_label(device_state);
    let is_connected = state_label == "connected" || state_label.starts_with("connected ");
    let up = is_connected
        || state_label == "connecting"
        || state_label == "using"
        || state_label.starts_with("connecting");
    let carrier = is_connected;
    let link_state = if is_connected {
        "routable".to_owned()
    } else if matches!(state_label, "disconnected" | "unavailable") {
        "down".to_owned()
    } else {
        state_label.to_owned()
    };

    let mut ipv4 = Vec::new();
    let mut gateway = String::new();
    let mut dns = Vec::new();
    if let Some(config_path) = object_path_of(props.get("Ip4Config")) {
        if !config_path.is_empty() && config_path != "/" {
            if let Ok(config) = get_all(bus, dest, &config_path, NM_IP4).await {
                ipv4 = nm_addresses(&config, "AddressData");
                gateway = text(&config, "Gateway").unwrap_or("").to_owned();
                dns = nm_nameservers(&config);
            }
        }
    }
    let mut ipv6 = Vec::new();
    if let Some(config_path) = object_path_of(props.get("Ip6Config")) {
        if !config_path.is_empty() && config_path != "/" {
            if let Ok(config) = get_all(bus, dest, &config_path, NM_IP6).await {
                ipv6 = nm_addresses(&config, "AddressData")
                    .into_iter()
                    .filter(|address| !address.to_ascii_lowercase().starts_with("fe80"))
                    .collect();
            }
        }
    }

    let mut connection_name = String::new();
    if let Some(active_path) = object_path_of(props.get("ActiveConnection")) {
        if !active_path.is_empty() && active_path != "/" {
            if let Ok(active) = get_all(bus, dest, &active_path, NM_ACTIVE).await {
                connection_name = text(&active, "Id").unwrap_or("").to_owned();
            }
        }
    }

    let mut rx_bytes = 0;
    let mut tx_bytes = 0;
    if let Ok(statistics) = get_all(bus, dest, path, NM_STATISTICS).await {
        rx_bytes = prop_u64(statistics.get("RxBytes")).unwrap_or(0);
        tx_bytes = prop_u64(statistics.get("TxBytes")).unwrap_or(0);
    }

    let mut ssid = None;
    let mut signal = None;
    let mut security = None;
    if device_type == 2 {
        if is_connected {
            let mut ap_ssid = String::new();
            let mut ap_signal = None;
            let mut ap_security = String::new();
            if let Ok(wireless) = get_all(bus, dest, path, NM_WIRELESS).await {
                if let Some(ap_path) = object_path_of(wireless.get("ActiveAccessPoint")) {
                    if !ap_path.is_empty() && ap_path != "/" {
                        if let Ok(ap) = get_all(bus, dest, &ap_path, NM_AP).await {
                            ap_ssid = prop_bytes(ap.get("Ssid"))
                                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                                .unwrap_or_default();
                            ap_signal = prop_u64(ap.get("Strength"));
                            ap_security = nm_security(&ap);
                        }
                    }
                }
            }
            if ap_ssid.is_empty() && !connection_name.is_empty() {
                ap_ssid = connection_name.clone();
            }
            if !ap_ssid.is_empty() {
                if ap_signal.is_none() {
                    ap_signal = Some(75);
                }
            } else if ap_signal.is_none() {
                ap_signal = Some(0);
            }
            ssid = Some(ap_ssid);
            signal = ap_signal;
            security = Some(ap_security);
        } else {
            ssid = Some(String::new());
            signal = Some(0);
            security = Some(String::new());
        }
    }

    Detail {
        link_type: link_type.to_owned(),
        up,
        carrier,
        state: link_state,
        connection_name: Some(connection_name),
        mac: text(props, "HwAddress").unwrap_or("").to_owned(),
        mtu: number(props, "Mtu").map(u64::from).unwrap_or(1500),
        rx_bytes,
        tx_bytes,
        ipv4,
        ipv6,
        gateway,
        dns,
        ssid,
        signal,
        security,
    }
}

fn nm_state_label(state: u32) -> &'static str {
    match state {
        10 => "unmanaged",
        20 => "unavailable",
        30 => "disconnected",
        40 => "connecting (prepare)",
        50 => "connecting (configuring)",
        60 => "connecting (need authentication)",
        70 => "connecting (getting IP configuration)",
        80 => "connecting (checking IP connectivity)",
        90 => "connecting (starting secondary connections)",
        100 => "connected",
        110 => "deactivating",
        120 => "failed",
        _ => "unknown",
    }
}

fn nm_addresses(config: &Props, key: &str) -> Vec<String> {
    let Some(value) = config.get(key) else {
        return Vec::new();
    };
    let Ok(entries) =
        Vec::<std::collections::HashMap<String, OwnedVariant>>::try_from(value.clone())
    else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter_map(|mut entry| {
            let address = entry
                .remove("address")
                .and_then(|value| prop_string(&value))?;
            let prefix = entry
                .remove("prefix")
                .and_then(|value| prop_u64(Some(&value)));
            Some(match prefix {
                Some(prefix) => format!("{address}/{prefix}"),
                None => address,
            })
        })
        .collect()
}

fn nm_nameservers(config: &Props) -> Vec<String> {
    let Some(value) = config.get("NameserverData") else {
        return Vec::new();
    };
    let Ok(entries) =
        Vec::<std::collections::HashMap<String, OwnedVariant>>::try_from(value.clone())
    else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter_map(|mut entry| {
            entry
                .remove("address")
                .and_then(|value| prop_string(&value))
        })
        .collect()
}

fn nm_security(ap: &Props) -> String {
    let flags = prop_u64(ap.get("Flags")).unwrap_or(0) as u32;
    let wpa = prop_u64(ap.get("WpaFlags")).unwrap_or(0) as u32;
    let rsn = prop_u64(ap.get("RsnFlags")).unwrap_or(0) as u32;
    let psk = ((wpa | rsn) & 0x100) != 0;
    let eap = ((wpa | rsn) & 0x200) != 0;
    let sae = (rsn & 0x400) != 0;
    let owe = (rsn & 0x800) != 0;
    let mut parts: Vec<&str> = Vec::new();
    if wpa != 0 {
        parts.push("WPA1");
    }
    if rsn != 0 {
        if psk && sae {
            parts.push("WPA2");
            parts.push("WPA3");
        } else if sae {
            parts.push("WPA3");
        } else if owe && !psk && !eap {
            parts.push("OWE");
        } else if psk || eap || rsn != 0 {
            parts.push("WPA2");
        }
    }
    if eap {
        parts.push("802.1X");
    }
    if parts.is_empty() {
        if flags & 1 != 0 {
            "wep".into()
        } else {
            String::new()
        }
    } else {
        parts.join(" ").to_ascii_lowercase()
    }
}

async fn read_netd(bus: &Connection, view: &Snapshot, details: &mut Details) {
    if !view.links.values().any(|link| link.netd.is_some()) {
        return;
    }
    let dest = match view.dest(NETD) {
        Ok(dest) => dest.to_owned(),
        Err(_) => return,
    };
    let mut entries: Vec<(String, Option<i32>, Detail)> = Vec::new();
    for (name, link) in &view.links {
        let Some(node) = &link.netd else {
            continue;
        };
        let Some(json_text) = describe_link(bus, &dest, &node.path).await else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&json_text) else {
            continue;
        };
        let detail = netd_detail(name, &value);
        let index = link.index.or_else(|| {
            value
                .get("Index")
                .and_then(Value::as_i64)
                .and_then(|index| i32::try_from(index).ok())
        });
        entries.push((name.clone(), index, detail));
    }
    if entries.is_empty() {
        return;
    }
    if let Some(resolve) = read_resolve_dns(bus).await {
        for (_, index, detail) in &mut entries {
            detail.dns = index
                .and_then(|index| resolve.get(&index).cloned())
                .unwrap_or_default();
        }
    }
    for (name, _, detail) in entries {
        details.netd.insert(name, detail);
    }
}

pub(super) async fn describe_link(bus: &Connection, dest: &str, path: &str) -> Option<String> {
    let proxy = zbus::Proxy::new(bus, dest, path, NETD_IFACE).await.ok()?;
    proxy.call("Describe", &()).await.ok()
}

async fn resolve_owner(bus: &Connection) -> Option<String> {
    let dbus = zbus::fdo::DBusProxy::new(bus).await.ok()?;
    let name: zbus::names::BusName<'_> = RESOLVE1.try_into().ok()?;
    if !dbus.name_has_owner(name.clone()).await.ok()? {
        return None;
    }
    dbus.get_name_owner(name)
        .await
        .ok()
        .map(|owner| owner.to_string())
}

async fn read_resolve_dns(bus: &Connection) -> Option<BTreeMap<i32, Vec<String>>> {
    let owner = resolve_owner(bus).await?;
    let props = get_all(bus, &owner, RESOLVE_PATH, RESOLVE_MANAGER)
        .await
        .ok()?;
    let value = props.get("DNS")?;
    let entries = Vec::<(i32, i32, Vec<u8>)>::try_from(value.clone()).ok()?;
    let mut dns: BTreeMap<i32, Vec<String>> = BTreeMap::new();
    for (index, family, bytes) in entries {
        if let Some(address) = ip_from_bytes(family, &bytes) {
            dns.entry(index).or_default().push(address);
        }
    }
    Some(dns)
}

fn ip_from_bytes(family: i32, bytes: &[u8]) -> Option<String> {
    if family == 2 && bytes.len() == 4 {
        Some(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
    } else if family == 10 && bytes.len() == 16 {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(bytes);
        Some(std::net::Ipv6Addr::from(raw).to_string())
    } else {
        None
    }
}

fn netd_detail(name: &str, value: &Value) -> Detail {
    let flags = value.get("Flags").and_then(Value::as_u64);
    let up = flags
        .map(|flags| flags & 1 != 0)
        .unwrap_or_else(|| flags_has(value, "up"));
    let carrier = flags
        .map(|flags| flags & 0x10000 != 0)
        .unwrap_or_else(|| flags_has(value, "lower-up"));
    let kernel_oper = field_str(value, "KernelOperationalStateString")
        .unwrap_or("unknown")
        .to_ascii_lowercase();
    let state = if !up {
        "down".to_owned()
    } else if !carrier {
        "no-carrier".to_owned()
    } else {
        kernel_oper
    };
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    if let Some(addresses) = value.get("Addresses").and_then(Value::as_array) {
        for address in addresses {
            let Some(text) = json_address(address, "Address", "AddressString") else {
                continue;
            };
            let family = address.get("Family").and_then(Value::as_u64);
            let prefix = address.get("PrefixLength").and_then(Value::as_u64);
            let formatted = match prefix {
                Some(prefix) => format!("{text}/{prefix}"),
                None => text.clone(),
            };
            let is_v4 = family == Some(2) || (!text.contains(':') && text.contains('.'));
            if is_v4 {
                ipv4.push(formatted);
            } else if family == Some(10) || text.contains(':') {
                if !text.to_ascii_lowercase().starts_with("fe80") {
                    ipv6.push(formatted);
                }
            }
        }
    }
    let (rx_bytes, tx_bytes) = traffic(name);
    Detail {
        link_type: netd_link_type(name, value),
        up,
        carrier,
        state,
        connection_name: None,
        mac: hardware_address(value.get("HardwareAddress")).unwrap_or_default(),
        mtu: value.get("MTU").and_then(Value::as_u64).unwrap_or(1500),
        rx_bytes,
        tx_bytes,
        ipv4,
        ipv6,
        gateway: netd_gateway(value),
        dns: json_dns(value),
        ssid: None,
        signal: None,
        security: None,
    }
}

fn flags_has(value: &Value, token: &str) -> bool {
    field_str(value, "FlagsString")
        .map(|flags| flags.split(',').any(|flag| flag.trim() == token))
        .unwrap_or(false)
}

fn netd_link_type(name: &str, value: &Value) -> String {
    let kind = field_str(value, "Kind").unwrap_or("");
    let link_type = field_str(value, "Type").unwrap_or("");
    let wireless = link_type == "wlan"
        || link_type == "wifi"
        || value
            .get("WirelessLanInterfaceTypeString")
            .and_then(Value::as_str)
            .is_some_and(|kind| !kind.is_empty())
        || value
            .get("SSID")
            .and_then(Value::as_str)
            .is_some_and(|ssid| !ssid.is_empty())
        || sysfs_wireless(name);
    if wireless {
        return "wlan".into();
    }
    if name.starts_with("wg") || link_type == "wireguard" || kind == "wireguard" {
        return "wireguard".into();
    }
    if name.starts_with("virbr")
        || name.starts_with("br")
        || name.starts_with("docker")
        || link_type == "bridge"
        || kind == "bridge"
    {
        return "bridge".into();
    }
    "ether".into()
}

fn hardware_address(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Array(bytes) => {
            let bytes: Option<Vec<u8>> = bytes
                .iter()
                .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect();
            let bytes = bytes?;
            if bytes.is_empty() {
                return None;
            }
            Some(
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            )
        }
        _ => None,
    }
}

fn json_address(entry: &Value, key: &str, string_key: &str) -> Option<String> {
    if let Some(text) = entry.get(string_key).and_then(Value::as_str) {
        return Some(text.to_owned());
    }
    match entry.get(key)? {
        Value::String(text) => Some(text.clone()),
        Value::Array(bytes) => {
            let bytes: Option<Vec<u8>> = bytes
                .iter()
                .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect();
            let bytes = bytes?;
            match bytes.len() {
                4 => Some(
                    std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
                ),
                16 => {
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(&bytes);
                    Some(std::net::Ipv6Addr::from(raw).to_string())
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn netd_gateway(value: &Value) -> String {
    let mut gateway = String::new();
    if let Some(routes) = value.get("Routes").and_then(Value::as_array) {
        for route in routes {
            if route.get("DestinationPrefixLength").and_then(Value::as_u64) != Some(0) {
                continue;
            }
            if route.get("Family").and_then(Value::as_u64) == Some(10) {
                continue;
            }
            gateway = json_address(route, "Gateway", "GatewayString").unwrap_or_default();
        }
    }
    gateway
}

fn json_dns(value: &Value) -> Vec<String> {
    let mut dns = Vec::new();
    if let Some(servers) = value.get("DNS").and_then(Value::as_array) {
        for server in servers {
            if let Some(address) = json_address(server, "Address", "AddressString") {
                dns.push(address);
            }
        }
    }
    dns
}

fn field_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

async fn read_iwd(bus: &Connection, view: &Snapshot, details: &mut Details) {
    if !view
        .links
        .values()
        .any(|link| link.iwd.is_some() && link.station.is_some())
    {
        return;
    }
    let dest = match view.dest(IWD) {
        Ok(dest) => dest.to_owned(),
        Err(_) => return,
    };
    for (name, link) in &view.links {
        let Some(device) = &link.iwd else {
            continue;
        };
        let Some(station) = &link.station else {
            continue;
        };
        let Some(current) =
            object_path_of(station.get("ConnectedNetwork")).filter(|path| !path.is_empty())
        else {
            continue;
        };
        let Some(network) = view.networks.get(&current) else {
            continue;
        };
        if network.is_empty() {
            continue;
        }
        let mut signal = 0u64;
        if let Ok(proxy) =
            zbus::Proxy::new(bus, dest.as_str(), device.path.as_str(), IWD_STATION).await
        {
            let ordered: Vec<(OwnedObjectPath, i16)> = proxy
                .call("GetOrderedNetworks", &())
                .await
                .unwrap_or_default();
            for (path, strength) in ordered {
                if path.as_str() == current.as_str() {
                    signal = ((i32::from(strength) + 10000) / 50).clamp(0, 100) as u64;
                    break;
                }
            }
        }
        details.iwd_signal.insert(name.clone(), signal);
    }
}

async fn read_wpa(bus: &Connection, view: &Snapshot, details: &mut Details) {
    if !view.links.values().any(|link| link.wpa.is_some()) {
        return;
    }
    let dest = match view.dest(WPA) {
        Ok(dest) => dest.to_owned(),
        Err(_) => String::new(),
    };
    for (name, link) in &view.links {
        let Some(node) = &link.wpa else {
            continue;
        };
        if crate::wpa::is_control(node) {
            if let Some((ssid, completed)) = crate::wpa::status(name) {
                details
                    .wpa
                    .insert(name.clone(), WpaInfo { ssid, completed });
            }
            continue;
        }
        if !crate::wpa::positive_wifi(node) {
            continue;
        }
        if dest.is_empty() {
            continue;
        }
        let Ok(props) = get_all(bus, &dest, &node.path, WPA_IFACE).await else {
            continue;
        };
        if props.is_empty() {
            continue;
        }
        let state = text(&props, "State").unwrap_or("");
        let mut ssid = String::new();
        if let Some(bss_path) = object_path_of(props.get("CurrentBSS")) {
            if !bss_path.is_empty() && bss_path != "/" {
                if let Ok(bss) = get_all(bus, &dest, &bss_path, WPA_BSS).await {
                    if let Some(bytes) = prop_bytes(bss.get("SSID")) {
                        ssid = String::from_utf8_lossy(&bytes).into_owned();
                    }
                }
            }
        }
        details.wpa.insert(
            name.clone(),
            WpaInfo {
                ssid,
                completed: state.eq_ignore_ascii_case("completed"),
            },
        );
    }
}

fn prop_string(value: &OwnedVariant) -> Option<String> {
    value
        .downcast_ref::<&str>()
        .ok()
        .map(str::to_owned)
        .or_else(|| String::try_from(value.clone()).ok())
}

fn prop_u64(value: Option<&OwnedVariant>) -> Option<u64> {
    let value = value?;
    value
        .downcast_ref::<u64>()
        .ok()
        .or_else(|| value.downcast_ref::<u32>().ok().map(u64::from))
        .or_else(|| value.downcast_ref::<u8>().ok().map(u64::from))
}

fn prop_bytes(value: Option<&OwnedVariant>) -> Option<Vec<u8>> {
    Vec::<u8>::try_from(value?.clone()).ok()
}

fn object_path_of(value: Option<&OwnedVariant>) -> Option<String> {
    let value = value?;
    OwnedObjectPath::try_from(value.clone())
        .ok()
        .map(|path| path.to_string())
        .or_else(|| prop_string(value))
}

#[cfg(not(test))]
fn traffic(name: &str) -> (u64, u64) {
    fn read(name: &str, suffix: &str) -> u64 {
        std::fs::read_to_string(format!("/sys/class/net/{name}/statistics/{suffix}"))
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }
    if !valid_interface(name) {
        return (0, 0);
    }
    (read(name, "rx_bytes"), read(name, "tx_bytes"))
}

#[cfg(test)]
fn traffic(_name: &str) -> (u64, u64) {
    (0, 0)
}

#[cfg(not(test))]
fn sysfs_wireless(name: &str) -> bool {
    if !valid_interface(name) {
        return false;
    }
    let root = std::path::Path::new("/sys/class/net").join(name);
    root.join("wireless").exists() || root.join("phy80211").exists()
}

#[cfg(test)]
fn sysfs_wireless(_name: &str) -> bool {
    false
}

#[cfg(not(test))]
fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

#[cfg(test)]
#[path = "status/tests.rs"]
mod tests;
