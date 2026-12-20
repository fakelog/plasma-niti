use super::*;
use futures::StreamExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zbus::{fdo, message::Header, MatchRule, MessageStream, OwnedObjectPath};

const PROPS: &str = "org.freedesktop.DBus.Properties";
#[cfg(test)]
const DEVICE: &str = "net.connman.iwd.Device";
const STATION: &str = "net.connman.iwd.Station";
const NETWORK: &str = "net.connman.iwd.Network";
const AGENT_MANAGER: &str = "net.connman.iwd.AgentManager";
#[cfg(test)]
const AGENT: &str = "net.connman.iwd.Agent";
const IWD_MANAGER_PATH: &str = "/net/connman/iwd";
const DHCPV4_CLIENT: &str = "org.freedesktop.network1.DHCPv4Client";
const SCAN_TIMEOUT: Duration = Duration::from_secs(12);
const CONNECT_POLL: Duration = Duration::from_millis(500);
const CONNECT_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Default)]
struct ScanState {
    running: bool,
    finished: bool,
    lost: bool,
}

impl ScanState {
    fn changed(&mut self, interface: &str, changed: &Props) {
        if interface != STATION {
            return;
        }
        let Some(value) = boolean(changed, "Scanning") else {
            return;
        };
        if value {
            self.running = true;
        } else if self.running {
            self.finished = true;
        }
    }

    fn released(&mut self, name: &str, before: &str) {
        if name == IWD && !before.is_empty() {
            self.lost = true;
        }
    }
}

fn path_text(value: &zbus::OwnedVariant) -> Option<String> {
    value
        .downcast_ref::<&zbus::ObjectPath>()
        .ok()
        .map(|path| path.as_str().to_owned())
        .or_else(|| value.downcast_ref::<&str>().ok().map(str::to_owned))
}

fn station<'a>(link: &'a Link) -> Res<(&'a str, &'a Props)> {
    let device = link.iwd.as_ref().ok_or("station_unavailable")?;
    let props = link.station.as_ref().ok_or("station_unavailable")?;
    Ok((device.path.as_str(), props))
}

fn property_changed_rule(owner: &str, path: &str) -> Res<MatchRule<'static>> {
    MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(owner.to_owned())
        .path(path.to_owned())
        .interface(PROPS)
        .member("PropertiesChanged")
        .build()
        .map_err(|_| "scan_unavailable")
}

fn owner_changed_rule() -> Res<MatchRule<'static>> {
    MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.freedesktop.DBus")
        .path("/org/freedesktop/DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .arg(0, IWD)
        .build()
        .map_err(|_| "scan_unavailable")
}

pub async fn scan(bus: &Connection, view: &Snapshot, name: &str) -> Res<Value> {
    scan_for(bus, view, name, SCAN_TIMEOUT).await
}

async fn scan_for(bus: &Connection, view: &Snapshot, name: &str, timeout: Duration) -> Res<Value> {
    let owner = view.dest(IWD)?.to_owned();
    let link = view.link(name)?;
    let (path, _) = station(link)?;
    let path = path.to_owned();
    if pin(bus, IWD).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    let mut property_stream =
        MessageStream::for_match_rule(property_changed_rule(&owner, &path)?, bus, None)
            .await
            .map_err(|_| "scan_unavailable")?;
    let mut owner_stream = MessageStream::for_match_rule(owner_changed_rule()?, bus, None)
        .await
        .map_err(|_| "scan_unavailable")?;
    let baseline = fetch_props(bus, &owner, &path, STATION).await?;
    let Some(scanning) = boolean(&baseline, "Scanning") else {
        return Err("scan_unconfirmed");
    };
    let mut state = ScanState {
        running: scanning,
        ..Default::default()
    };
    if !state.running {
        view.recheck(bus, name).await?;
        call_station(bus, &owner, &path, "Scan", Duration::from_secs(5)).await?;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut properties_open = true;
    let mut owners_open = true;
    loop {
        if state.finished || state.lost {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            message = property_stream.next(), if properties_open => {
                match message {
                    Some(Ok(message)) => {
                        if let Ok((interface, changed, _)) =
                            message.body().deserialize::<(String, Props, Vec<String>)>()
                        {
                            state.changed(&interface, &changed);
                        }
                    }
                    _ => properties_open = false,
                }
            }
            message = owner_stream.next(), if owners_open => {
                match message {
                    Some(Ok(message)) => {
                        if let Ok((name, before, _)) =
                            message.body().deserialize::<(String, String, String)>()
                        {
                            state.released(&name, &before);
                        }
                    }
                    _ => owners_open = false,
                }
            }
        }
    }
    drop(property_stream);
    drop(owner_stream);
    if !state.finished {
        return Err(if state.lost {
            "owner_changed"
        } else {
            "scan_timeout"
        });
    }
    let station_proxy = zbus::Proxy::new(bus, owner.as_str(), path.as_str(), STATION)
        .await
        .map_err(|_| "provider_unavailable")?;
    let ordered: Vec<(OwnedObjectPath, i16)> = tokio::time::timeout(
        Duration::from_secs(5),
        station_proxy.call("GetOrderedNetworks", &()),
    )
    .await
    .map_err(|_| "provider_unavailable")?
    .map_err(|_| "provider_unavailable")?;
    let fresh = view.recheck(bus, name).await?;
    let current = fresh
        .link(name)?
        .station
        .as_ref()
        .and_then(|props| props.get("ConnectedNetwork"))
        .and_then(path_text);
    let mut networks = Vec::new();
    for (object, strength) in ordered {
        let key = object.to_string();
        let Some(props) = fresh.networks.get(&key) else {
            continue;
        };
        let Some(ssid) = text(props, "Name").filter(|value| !value.is_empty()) else {
            continue;
        };
        let signal = ((i32::from(strength) + 10000) / 50).clamp(0, 100);
        networks.push(json!({
            "ssid": ssid,
            "security": text(props, "Type").unwrap_or("unknown"),
            "signal": signal,
            "connected": current.as_deref() == Some(key.as_str()),
            "known": props.contains_key("KnownNetwork"),
            "interface": name,
        }));
    }
    Ok(json!({"success": true, "networks": networks}))
}

async fn fetch_props(bus: &Connection, dest: &str, path: &str, interface: &str) -> Res<Props> {
    let proxy = zbus::Proxy::new(bus, dest, path, PROPS)
        .await
        .map_err(|_| "provider_unavailable")?;
    proxy
        .call("GetAll", &(interface,))
        .await
        .map_err(|_| "provider_unavailable")
}

async fn call_station(
    bus: &Connection,
    owner: &str,
    path: &str,
    method: &str,
    timeout: Duration,
) -> Res<()> {
    let proxy = zbus::Proxy::new(bus, owner, path, STATION)
        .await
        .map_err(|_| "provider_unavailable")?;
    tokio::time::timeout(timeout, proxy.call::<_, _, ()>(method, &()))
        .await
        .map_err(|_| "provider_unavailable")?
        .map_err(|_| "provider_unavailable")
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.connman.iwd.Agent.Error")]
enum AgentError {
    Canceled(String),
}

struct PassphraseAgent {
    owner: String,
    network: String,
    password: String,
}

#[zbus::interface(name = "net.connman.iwd.Agent")]
impl PassphraseAgent {
    fn request_passphrase(
        &self,
        network: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, AgentError> {
        if header.sender().map(|sender| sender.as_str()) != Some(self.owner.as_str())
            || network.as_str() != self.network
        {
            return Err(AgentError::Canceled(String::new()));
        }
        Ok(self.password.clone())
    }

    fn release(&self) {}

    fn cancel(&self, _reason: &str) {}
}

static AGENT_SEQ: AtomicU64 = AtomicU64::new(0);

async fn connect_network(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    owner: &str,
    network: &str,
    password: &str,
) -> Res<()> {
    if password.is_empty() {
        return call_connect(bus, owner, network).await;
    }
    let path = format!(
        "/org/niti/network/iwd/Agent{}",
        AGENT_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let object_path = OwnedObjectPath::try_from(path.as_str()).map_err(|_| "association_failed")?;
    let agent = PassphraseAgent {
        owner: owner.to_owned(),
        network: network.to_owned(),
        password: password.to_owned(),
    };
    if bus
        .object_server()
        .at(path.as_str(), agent)
        .await
        .map_err(|_| "association_failed")?
        .is_some()
    {
        return Err("association_failed");
    }
    let result = async {
        let manager = zbus::Proxy::new(bus, owner, IWD_MANAGER_PATH, AGENT_MANAGER)
            .await
            .map_err(|_| "association_failed")?;
        tokio::time::timeout(
            Duration::from_secs(5),
            manager.call::<_, _, ()>("RegisterAgent", &(object_path.clone(),)),
        )
        .await
        .map_err(|_| "association_failed")?
        .map_err(|_| "association_failed")?;
        view.recheck(bus, name).await?;
        call_connect(bus, owner, network).await
    }
    .await;
    if let Ok(manager) = zbus::Proxy::new(bus, owner, IWD_MANAGER_PATH, AGENT_MANAGER).await {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            manager.call::<_, _, ()>("UnregisterAgent", &(object_path.clone(),)),
        )
        .await;
    }
    let _ = bus
        .object_server()
        .remove::<PassphraseAgent, _>(path.as_str())
        .await;
    result
}

async fn call_connect(bus: &Connection, owner: &str, network: &str) -> Res<()> {
    let proxy = zbus::Proxy::new(bus, owner, network, NETWORK)
        .await
        .map_err(|_| "association_failed")?;
    tokio::time::timeout(
        Duration::from_secs(35),
        proxy.call::<_, _, ()>("Connect", &()),
    )
    .await
    .map_err(|_| "association_failed")?
    .map_err(|_| "association_failed")
}

pub async fn connect(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    ssid: &str,
    password: &str,
) -> Res<Value> {
    connect_for(
        bus,
        view,
        name,
        ssid,
        password,
        CONNECT_DEADLINE,
        CONNECT_POLL,
    )
    .await
}

async fn connect_for(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    ssid: &str,
    password: &str,
    total: Duration,
    poll: Duration,
) -> Res<Value> {
    if ssid.is_empty() || password.contains(['\r', '\n', '\0']) {
        return Err("invalid_arg");
    }
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    let (path, _) = station(link)?;
    let path = path.to_owned();
    let matches: Vec<String> = fresh
        .networks
        .iter()
        .filter(|(_, props)| {
            props.get("Device").and_then(path_text).as_deref() == Some(path.as_str())
                && text(props, "Name") == Some(ssid)
        })
        .map(|(object, _)| object.clone())
        .collect();
    let network = match matches.len() {
        0 => return Err("network_not_found"),
        1 => matches[0].clone(),
        _ => return Err("network_not_unique"),
    };
    let owner = fresh.dest(IWD)?.to_owned();
    connect_network(bus, view, name, &owner, &network, password).await?;
    let deadline = tokio::time::Instant::now() + total;
    loop {
        if ipv4_ready(bus, view, name, &network).await? {
            let link = view.link(name)?;
            let netd = link.netd.as_ref().ok_or("owner_unknown")?;
            let state = dhcpv4_state(bus, view.dest(NETD)?, &netd.path).await?;
            if ipv4_ready(bus, view, name, &network).await? {
                return Err(if state.as_deref().is_some_and(|value| !value.is_empty()) {
                    "dhcp_unconfirmed"
                } else {
                    "dhcp_status_unavailable"
                });
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("ip_configuration_timeout");
        }
        tokio::time::sleep(poll).await;
    }
}

async fn ipv4_ready(bus: &Connection, view: &Snapshot, name: &str, network: &str) -> Res<bool> {
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    let (_, station) = station(link)?;
    let connected = station.get("ConnectedNetwork").and_then(path_text);
    if connected.as_deref() != Some(network) || text(station, "State") != Some("connected") {
        return Err("association_lost");
    }
    let netd = link.netd.as_ref().ok_or("owner_unknown")?;
    if text(&netd.props, "AdministrativeState") == Some("failed") {
        return Err("ip_configuration_failed");
    }
    Ok(link.ready() && text(&netd.props, "IPv4AddressState") == Some("routable"))
}

fn unknown_property(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::MethodError(name, _, _) => matches!(
            name.as_str(),
            "org.freedesktop.DBus.Error.UnknownInterface"
                | "org.freedesktop.DBus.Error.UnknownProperty"
        ),
        zbus::Error::FDO(error) => matches!(
            **error,
            fdo::Error::UnknownInterface(_) | fdo::Error::UnknownProperty(_)
        ),
        _ => false,
    }
}

async fn dhcpv4_state(bus: &Connection, dest: &str, path: &str) -> Res<Option<String>> {
    let proxy = zbus::Proxy::new(bus, dest, path, PROPS)
        .await
        .map_err(|_| "provider_unavailable")?;
    let result: Result<zbus::OwnedVariant, zbus::Error> =
        proxy.call("Get", &(DHCPV4_CLIENT, "State")).await;
    match result {
        Ok(value) => Ok(value.downcast_ref::<&str>().ok().map(str::to_owned)),
        Err(error) if unknown_property(&error) => Ok(None),
        Err(_) => Err("provider_unavailable"),
    }
}

pub async fn disconnect(bus: &Connection, view: &Snapshot, name: &str) -> Res<Value> {
    let fresh = view.recheck(bus, name).await?;
    let link = fresh.link(name)?;
    let (path, station_props) = station(link)?;
    if text(station_props, "State") != Some("disconnected") {
        let path = path.to_owned();
        call_station(
            bus,
            fresh.dest(IWD)?,
            &path,
            "Disconnect",
            Duration::from_secs(15),
        )
        .await?;
    }
    Ok(json!({"success": true}))
}

#[cfg(test)]
mod tests;
