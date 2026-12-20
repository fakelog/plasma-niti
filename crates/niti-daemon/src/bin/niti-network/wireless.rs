use super::*;

use futures::StreamExt;
use std::time::Duration;
use zbus::{fdo::DBusProxy, OwnedObjectPath, OwnedVariant, Proxy};

const PROPS: &str = "org.freedesktop.DBus.Properties";
const NM_DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const NM_WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP: &str = "org.freedesktop.NetworkManager.AccessPoint";
const NM_MANAGER: &str = "/org/freedesktop/NetworkManager";
const WPA_INTERFACE: &str = "fi.w1.wpa_supplicant1.Interface";
const WPA_BSS: &str = "fi.w1.wpa_supplicant1.BSS";
const WPA_NOT_CONNECTED: &str = "fi.w1.wpa_supplicant1.NotConnected";
const SCAN_TIMEOUT: Duration = Duration::from_secs(12);
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

fn path_text(value: &OwnedVariant) -> Option<String> {
    value
        .downcast_ref::<&zbus::ObjectPath>()
        .ok()
        .map(|path| path.as_str().to_owned())
        .or_else(|| value.downcast_ref::<&str>().ok().map(str::to_owned))
}

fn u8_value(props: &Props, key: &str) -> Option<u8> {
    props.get(key)?.downcast_ref::<u8>().ok()
}

fn i16_value(props: &Props, key: &str) -> Option<i16> {
    props.get(key)?.downcast_ref::<i16>().ok()
}

fn i64_value(props: &Props, key: &str) -> Option<i64> {
    props.get(key)?.downcast_ref::<i64>().ok()
}

fn bytes(value: &OwnedVariant) -> Option<Vec<u8>> {
    Vec::<u8>::try_from(value.clone()).ok()
}

fn ssid_text(value: &OwnedVariant) -> Option<String> {
    let raw = bytes(value)?;
    if raw.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&raw).into_owned())
}

fn nm_security(flags: u32, wpa: u32, rsn: u32) -> &'static str {
    const PRIVACY: u32 = 0x0000_0001;
    const KEY_MGMT_PSK: u32 = 0x0000_0100;
    const KEY_MGMT_802_1X: u32 = 0x0000_0200;
    const KEY_MGMT_SAE: u32 = 0x0000_0400;
    const KEY_MGMT_OWE: u32 = 0x0000_0800;
    const KEY_MGMT_OWE_TM: u32 = 0x0000_1000;
    const KEY_MGMT_EAP_SUITE_B_192: u32 = 0x0000_2000;
    if rsn & (KEY_MGMT_SAE | KEY_MGMT_OWE | KEY_MGMT_OWE_TM | KEY_MGMT_EAP_SUITE_B_192) != 0 {
        return "wpa3";
    }
    if rsn != 0 {
        return "wpa2";
    }
    if wpa & (KEY_MGMT_PSK | KEY_MGMT_802_1X) != 0 || wpa != 0 {
        return "wpa";
    }
    if flags & PRIVACY != 0 {
        return "wep";
    }
    "open"
}

fn wpa_security(
    privacy: bool,
    wpa: Option<&OwnedVariant>,
    rsn: Option<&OwnedVariant>,
) -> &'static str {
    let key_mgmt = |dict: &OwnedVariant| -> Vec<String> {
        HashMap::<String, OwnedVariant>::try_from(dict.clone())
            .ok()
            .and_then(|fields| {
                fields
                    .get("KeyMgmt")
                    .and_then(|v| Vec::<String>::try_from(v.clone()).ok())
            })
            .unwrap_or_default()
    };
    let rsn_keys = rsn.map(key_mgmt).unwrap_or_default();
    if rsn_keys.iter().any(|key| key.contains("sae")) {
        return "wpa3";
    }
    if !rsn_keys.is_empty() {
        return "wpa2";
    }
    let wpa_keys = wpa.map(key_mgmt).unwrap_or_default();
    if !wpa_keys.is_empty() {
        return "wpa";
    }
    if privacy {
        "wep"
    } else {
        "open"
    }
}

fn scan_reply(mut networks: Vec<Value>) -> Value {
    let mut seen = HashSet::new();
    sort_networks(&mut networks, true);
    networks.retain(|network| {
        network["ssid"]
            .as_str()
            .is_some_and(|ssid| seen.insert(ssid.to_owned()))
    });
    json!({"success":true, "networks":networks})
}

fn sort_networks(networks: &mut [Value], by_connected: bool) {
    networks.sort_by(|left, right| {
        let left_connected = by_connected && left["connected"].as_bool().unwrap_or(false);
        let right_connected = by_connected && right["connected"].as_bool().unwrap_or(false);
        right_connected.cmp(&left_connected).then_with(|| {
            right["signal"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&left["signal"].as_u64().unwrap_or(0))
        })
    });
}

async fn get_all(bus: &Connection, dest: &str, path: &str, interface: &str) -> Res<Props> {
    let proxy = Proxy::new(bus, dest, path, PROPS)
        .await
        .map_err(|_| "provider_unavailable")?;
    proxy
        .call("GetAll", &(interface,))
        .await
        .map_err(|_| "provider_unavailable")
}

async fn call_unit(
    bus: &Connection,
    dest: &str,
    path: &str,
    interface: &str,
    method: &str,
) -> Res<()> {
    let proxy = Proxy::new(bus, dest, path, interface)
        .await
        .map_err(|_| "provider_unavailable")?;
    tokio::time::timeout(CALL_TIMEOUT, proxy.call::<_, _, ()>(method, &()))
        .await
        .map_err(|_| "provider_unavailable")?
        .map_err(|_| "provider_unavailable")
}

async fn nm_scan(bus: &Connection, view: &Snapshot, name: &str, timeout: Duration) -> Res<Value> {
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    let device = link.nm.as_ref().ok_or("station_unavailable")?.path.clone();
    let owner = fresh.dest(NM)?.to_owned();
    if pin(bus, NM).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    let properties = Proxy::new(bus, owner.as_str(), device.as_str(), PROPS)
        .await
        .map_err(|_| "provider_unavailable")?;
    let mut changes = properties
        .receive_signal("PropertiesChanged")
        .await
        .map_err(|_| "provider_unavailable")?;
    let dbus = DBusProxy::new(bus)
        .await
        .map_err(|_| "provider_unavailable")?;
    let mut released = dbus
        .receive_name_owner_changed_with_args(&[(0, NM)])
        .await
        .map_err(|_| "provider_unavailable")?;
    let baseline = get_all(bus, &owner, &device, NM_WIRELESS).await?;
    let Some(before) = i64_value(&baseline, "LastScan") else {
        return Err("scan_unconfirmed");
    };
    if pin(bus, NM).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    view.recheck(bus, name).await?;
    let wireless = Proxy::new(bus, owner.as_str(), device.as_str(), NM_WIRELESS)
        .await
        .map_err(|_| "provider_unavailable")?;
    let options: Props = Props::new();
    tokio::time::timeout(
        CALL_TIMEOUT,
        wireless.call::<_, _, ()>("RequestScan", &(options,)),
    )
    .await
    .map_err(|_| "provider_unavailable")?
    .map_err(|_| "scan_unavailable")?;
    let mut completed = get_all(bus, &owner, &device, NM_WIRELESS)
        .await
        .ok()
        .and_then(|props| i64_value(&props, "LastScan"))
        .is_some_and(|last| last != before);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut changes_open = true;
    let mut owners_open = true;
    while !completed {
        if pin(bus, NM).await?.as_deref() != Some(owner.as_str()) {
            return Err("owner_changed");
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("scan_timeout");
        }
        let mut probe = false;
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return Err("scan_timeout"),
            message = changes.next(), if changes_open => {
                match message {
                    Some(message) => {
                        probe = message
                            .body()
                            .deserialize::<(String, Props, Vec<String>)>()
                            .is_ok_and(|(interface, values, invalid)| {
                                interface == NM_WIRELESS
                                    && (values.contains_key("LastScan")
                                        || invalid.iter().any(|key| key == "LastScan"))
                            });
                    }
                    None => changes_open = false,
                }
            }
            message = released.next(), if owners_open => {
                match message {
                    Some(_) => return Err("owner_changed"),
                    None => owners_open = false,
                }
            }
        }
        if probe {
            completed = get_all(bus, &owner, &device, NM_WIRELESS)
                .await
                .ok()
                .and_then(|props| i64_value(&props, "LastScan"))
                .is_some_and(|last| last != before);
        }
    }
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    let device = link.nm.as_ref().ok_or("station_unavailable")?.path.clone();
    let owner = fresh.dest(NM)?.to_owned();
    let active = get_all(bus, &owner, &device, NM_WIRELESS)
        .await
        .ok()
        .and_then(|props| props.get("ActiveAccessPoint").and_then(path_text));
    let wireless = Proxy::new(bus, owner.as_str(), device.as_str(), NM_WIRELESS)
        .await
        .map_err(|_| "provider_unavailable")?;
    let aps: Vec<OwnedObjectPath> =
        tokio::time::timeout(CALL_TIMEOUT, wireless.call("GetAllAccessPoints", &()))
            .await
            .map_err(|_| "provider_unavailable")?
            .map_err(|_| "provider_unavailable")?;
    let mut found = Vec::new();
    for path in aps {
        let Ok(props) = get_all(bus, &owner, path.as_str(), NM_AP).await else {
            continue;
        };
        let Some(ssid) = props.get("Ssid").and_then(ssid_text) else {
            continue;
        };
        let flags = number(&props, "Flags").unwrap_or(0);
        let wpa = number(&props, "WpaFlags").unwrap_or(0);
        let rsn = number(&props, "RsnFlags").unwrap_or(0);
        let signal = u8_value(&props, "Strength").unwrap_or(0).min(100);
        found.push(json!({
            "ssid": ssid,
            "security": nm_security(flags, wpa, rsn),
            "signal": signal,
            "connected": active.as_deref() == Some(path.as_str()),
            "interface": name,
        }));
    }
    Ok(scan_reply(found))
}

async fn wpa_scan(bus: &Connection, view: &Snapshot, name: &str, timeout: Duration) -> Res<Value> {
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    if !link.wifi() {
        return Err("station_unavailable");
    }
    let node = link.wpa.as_ref().ok_or("station_unavailable")?;
    if crate::wpa::is_control(node) {
        let results = crate::wpa::scan(name, timeout).await?;
        let networks: Vec<Value> = results
            .into_iter()
            .map(|network| {
                json!({
                    "ssid": network.ssid,
                    "security": network.security,
                    "signal": network.signal,
                    "connected": network.connected,
                    "interface": name,
                })
            })
            .collect();
        return Ok(json!({"success": true, "networks": networks}));
    }
    let path = node.path.clone();
    let owner = fresh.dest(WPA)?.to_owned();
    if pin(bus, WPA).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    let proxy = Proxy::new(bus, owner.as_str(), path.as_str(), WPA_INTERFACE)
        .await
        .map_err(|_| "provider_unavailable")?;
    let mut done = proxy
        .receive_signal("ScanDone")
        .await
        .map_err(|_| "provider_unavailable")?;
    let dbus = DBusProxy::new(bus)
        .await
        .map_err(|_| "provider_unavailable")?;
    let mut released = dbus
        .receive_name_owner_changed_with_args(&[(0, WPA)])
        .await
        .map_err(|_| "provider_unavailable")?;
    view.recheck(bus, name).await?;
    let mut args = Props::new();
    args.insert(
        "Type".to_owned(),
        OwnedVariant::from(zbus::Str::from("active")),
    );
    tokio::time::timeout(CALL_TIMEOUT, proxy.call::<_, _, ()>("Scan", &(args,)))
        .await
        .map_err(|_| "provider_unavailable")?
        .map_err(|_| "scan_unavailable")?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut done_open = true;
    let mut owners_open = true;
    let mut finished: Option<bool> = None;
    while finished.is_none() {
        if pin(bus, WPA).await?.as_deref() != Some(owner.as_str()) {
            return Err("owner_changed");
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("scan_timeout");
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return Err("scan_timeout"),
            message = done.next(), if done_open => {
                match message {
                    Some(message) => {
                        finished = Some(message.body().deserialize::<bool>().unwrap_or(false));
                    }
                    None => done_open = false,
                }
            }
            message = released.next(), if owners_open => {
                match message {
                    Some(_) => return Err("owner_changed"),
                    None => owners_open = false,
                }
            }
        }
    }
    if finished == Some(true) {
        wpa_results(bus, view, name).await
    } else {
        Err("scan_unavailable")
    }
}

async fn wpa_results(bus: &Connection, view: &Snapshot, name: &str) -> Res<Value> {
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    if !link.wifi() {
        return Err("station_unavailable");
    }
    let node = link.wpa.as_ref().ok_or("station_unavailable")?;
    let path = node.path.clone();
    let owner = fresh.dest(WPA)?.to_owned();
    let props = get_all(bus, &owner, path.as_str(), WPA_INTERFACE).await?;
    let bss_paths: Vec<OwnedObjectPath> = props
        .get("BSSs")
        .and_then(|value| Vec::<OwnedObjectPath>::try_from(value.clone()).ok())
        .unwrap_or_default();
    let current = props.get("CurrentBSS").and_then(path_text);
    let mut found = Vec::new();
    for bss in bss_paths {
        let Ok(props) = get_all(bus, &owner, bss.as_str(), WPA_BSS).await else {
            continue;
        };
        let Some(ssid) = props.get("SSID").and_then(ssid_text) else {
            continue;
        };
        let rssi = i32::from(i16_value(&props, "Signal").unwrap_or(-100));
        let signal = (2 * (rssi + 100)).clamp(0, 100);
        let privacy = props
            .get("Privacy")
            .and_then(|value| value.downcast_ref::<bool>().ok())
            .unwrap_or(false);
        found.push(json!({
            "ssid": ssid,
            "security": wpa_security(privacy, props.get("WPA"), props.get("RSN")),
            "signal": signal,
            "connected": current.as_deref() == Some(bss.as_str()),
            "interface": name,
        }));
    }
    Ok(scan_reply(found))
}

pub async fn scan(bus: &Connection, view: &Snapshot, name: &str) -> Res<Value> {
    scan_for(bus, view, name, SCAN_TIMEOUT).await
}

async fn scan_for(bus: &Connection, view: &Snapshot, name: &str, timeout: Duration) -> Res<Value> {
    if view.owner(name)? == NM {
        nm_scan(bus, view, name, timeout).await
    } else {
        wpa_scan(bus, view, name, timeout).await
    }
}

pub async fn disconnect(bus: &Connection, view: &Snapshot, name: &str) -> Res<Value> {
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    if fresh.owner(name)? == NM {
        let path = link.nm.as_ref().ok_or("station_unavailable")?.path.clone();
        let owner = fresh.dest(NM)?.to_owned();
        if pin(bus, NM).await?.as_deref() != Some(owner.as_str()) {
            return Err("owner_changed");
        }
        call_unit(bus, &owner, &path, NM_DEVICE, "Disconnect").await?;
        actions::wait_nm(bus, &fresh, name, None).await?;
        return Ok(json!({"success": true}));
    }
    if !link.wifi() {
        return Err("station_unavailable");
    }
    let node = link.wpa.as_ref().ok_or("station_unavailable")?;
    if crate::wpa::is_control(node) {
        crate::wpa::disconnect(name)?;
        return Ok(json!({"success": true}));
    }
    let path = node.path.clone();
    let owner = fresh.dest(WPA)?.to_owned();
    if pin(bus, WPA).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    let proxy = Proxy::new(bus, owner.as_str(), path.as_str(), WPA_INTERFACE)
        .await
        .map_err(|_| "provider_unavailable")?;
    match tokio::time::timeout(CALL_TIMEOUT, proxy.call::<_, _, ()>("Disconnect", &())).await {
        Ok(Ok(())) => Ok(json!({"success": true})),
        Ok(Err(error)) if is_not_connected(&error) => Ok(json!({"success": true})),
        _ => Err("provider_unavailable"),
    }
}

fn is_not_connected(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::MethodError(name, _, _) => name.as_str() == WPA_NOT_CONNECTED,
        _ => false,
    }
}

pub async fn radio(bus: &Connection, view: &Snapshot, name: &str, on: bool) -> Res<Value> {
    if view.owner(name)? != NM {
        return Err("radio_unavailable");
    }
    let fresh = view.recheck(bus, name).await?;
    for (link_name, _) in fresh.links.iter().filter(|(_, link)| link.wifi()) {
        if fresh.owner(link_name)? != NM {
            return Err("owner_conflict");
        }
    }
    for (link_name, link) in &fresh.links {
        if link.wifi() || link_name == "lo" || link.netd.is_none() {
            continue;
        }
        if link.wpa.is_some() {
            return Err("owner_conflict");
        }
        let known = link
            .nm
            .as_ref()
            .and_then(|node| number(&node.props, "DeviceType"))
            .is_some_and(|kind| kind != 0);
        if !known {
            return Err("owner_unknown");
        }
    }
    let owner = fresh.dest(NM)?.to_owned();
    if pin(bus, NM).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    let proxy = Proxy::new(bus, owner.as_str(), NM_MANAGER, PROPS)
        .await
        .map_err(|_| "provider_unavailable")?;
    tokio::time::timeout(
        CALL_TIMEOUT,
        proxy.call::<_, _, ()>("Set", &(NM, "WirelessEnabled", OwnedVariant::from(on))),
    )
    .await
    .map_err(|_| "provider_unavailable")?
    .map_err(|_| "provider_unavailable")?;
    Ok(json!({"success": true, "radio": if on { "on" } else { "off" }}))
}

#[cfg(test)]
mod tests;
