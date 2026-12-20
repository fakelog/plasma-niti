use super::*;

use std::collections::BTreeSet;
use zbus::OwnedObjectPath;

const UNKNOWN: &str = "\0";
const OBJECT_MANAGER: &str = "org.freedesktop.DBus.ObjectManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NETD_PATH: &str = "/org/freedesktop/network1";
const IWD_DEVICE: &str = "net.connman.iwd.Device";
const IWD_STATION: &str = "net.connman.iwd.Station";
const IWD_NETWORK: &str = "net.connman.iwd.Network";
const IWD_DAEMON: &str = "net.connman.iwd.Daemon";
const IWD_PATH: &str = "/net/connman/iwd";
const WPA_INTERFACE: &str = "fi.w1.wpa_supplicant1.Interface";

enum Owner {
    Absent,
    Pinned(String),
    Invalid,
}

fn unique_name(value: &str) -> bool {
    if value.len() <= 1 || value.len() > 255 || !value.starts_with(':') {
        return false;
    }
    let mut segments = value[1..].split('.');
    let mut count = 0;
    for segment in &mut segments {
        count += 1;
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return false;
        }
    }
    count >= 2
}

async fn service_owner(bus: &Connection, name: &str) -> Res<Owner> {
    let dbus = zbus::fdo::DBusProxy::new(bus)
        .await
        .map_err(|_| "owner_unknown")?;
    let has = dbus
        .name_has_owner(name.try_into().map_err(|_| "owner_unknown")?)
        .await
        .map_err(|_| "owner_unknown")?;
    if !has {
        return Ok(Owner::Absent);
    }
    match dbus
        .get_name_owner(name.try_into().map_err(|_| "owner_unknown")?)
        .await
    {
        Ok(owner) if unique_name(&owner.to_string()) => Ok(Owner::Pinned(owner.to_string())),
        _ => Ok(Owner::Invalid),
    }
}

async fn same_owner(bus: &Connection, name: &str, owner: &str) -> bool {
    matches!(service_owner(bus, name).await, Ok(Owner::Pinned(current)) if current == owner)
}

async fn managed_objects(bus: &Connection, owner: &str) -> Option<zbus::fdo::ManagedObjects> {
    let proxy = zbus::Proxy::new(bus, owner, "/", OBJECT_MANAGER)
        .await
        .ok()?;
    let objects: zbus::fdo::ManagedObjects = proxy.call("GetManagedObjects", &()).await.ok()?;
    Some(objects)
}

impl Snapshot {
    fn unknown(&self) -> bool {
        self.ambiguous.contains(UNKNOWN)
    }

    fn mark_unknown(&mut self) {
        self.ambiguous.insert(UNKNOWN.to_string());
    }

    pub async fn read(bus: &Connection) -> Res<Self> {
        let mut view = Self::default();
        let mut unknown = false;

        match service_owner(bus, NM).await? {
            Owner::Absent => {}
            Owner::Invalid => unknown = true,
            Owner::Pinned(owner) => {
                view.owners.insert(NM.to_string(), owner.clone());
                let manager = zbus::Proxy::new(bus, owner.as_str(), NM_PATH, NM)
                    .await
                    .map_err(|_| "owner_unknown")?;
                let paths: Vec<OwnedObjectPath> = manager
                    .call("GetDevices", &())
                    .await
                    .map_err(|_| "owner_unknown")?;
                let device_interface = format!("{NM}.Device");
                let mut seen_paths: HashMap<String, String> = HashMap::new();
                for raw_path in paths {
                    let path = raw_path.as_str().to_string();
                    if path.is_empty() {
                        unknown = true;
                        continue;
                    }
                    if let Some(existing) = seen_paths.get(&path) {
                        view.ambiguous.insert(existing.clone());
                        continue;
                    }
                    seen_paths.insert(path.clone(), String::new());
                    let props = props(bus, owner.as_str(), &path, &device_interface).await?;
                    let Some(iface) = text(&props, "Interface")
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned)
                    else {
                        unknown = true;
                        continue;
                    };
                    if view.links.get(&iface).is_some_and(|link| link.nm.is_some()) {
                        view.ambiguous.insert(iface);
                        continue;
                    }
                    view.links.entry(iface.clone()).or_default().nm = Some(Node {
                        path: path.clone(),
                        props,
                    });
                    seen_paths.insert(path, iface);
                }
                if !same_owner(bus, NM, &owner).await {
                    unknown = true;
                }
            }
        }

        match service_owner(bus, NETD).await? {
            Owner::Absent => {}
            Owner::Invalid => unknown = true,
            Owner::Pinned(owner) => {
                view.owners.insert(NETD.to_string(), owner.clone());
                let manager = zbus::Proxy::new(
                    bus,
                    owner.as_str(),
                    NETD_PATH,
                    "org.freedesktop.network1.Manager",
                )
                .await
                .map_err(|_| "owner_unknown")?;
                let links: Vec<(i32, String, OwnedObjectPath)> = manager
                    .call("ListLinks", &())
                    .await
                    .map_err(|_| "owner_unknown")?;
                let link_interface = format!("{NETD}.Link");
                let mut seen_names = HashSet::new();
                let mut seen_paths: HashMap<String, String> = HashMap::new();
                let mut seen_indexes: HashMap<i32, String> = HashMap::new();
                for (index, iface, raw_path) in links {
                    let path = raw_path.as_str().to_string();
                    if index < 0 || iface.is_empty() || path.is_empty() {
                        unknown = true;
                        continue;
                    }
                    let duplicate = seen_names.contains(&iface)
                        || seen_paths.contains_key(&path)
                        || seen_indexes.contains_key(&index);
                    if duplicate {
                        if seen_names.contains(&iface) {
                            view.ambiguous.insert(iface.clone());
                        }
                        if let Some(previous) = seen_paths.get(&path) {
                            view.ambiguous.insert(previous.clone());
                            view.ambiguous.insert(iface.clone());
                        }
                        if let Some(previous) = seen_indexes.get(&index) {
                            view.ambiguous.insert(previous.clone());
                            view.ambiguous.insert(iface.clone());
                        }
                        continue;
                    }
                    seen_names.insert(iface.clone());
                    seen_paths.insert(path.clone(), iface.clone());
                    seen_indexes.insert(index, iface.clone());
                    let props = props(bus, owner.as_str(), &path, &link_interface).await?;
                    let link = view.links.entry(iface).or_default();
                    link.netd = Some(Node { path, props });
                    link.index = Some(index);
                }
                if !same_owner(bus, NETD, &owner).await {
                    unknown = true;
                }
            }
        }

        match service_owner(bus, IWD).await? {
            Owner::Absent => {}
            Owner::Invalid => unknown = true,
            Owner::Pinned(owner) => {
                view.owners.insert(IWD.to_string(), owner.clone());
                let objects = match managed_objects(bus, &owner).await {
                    Some(objects) => objects,
                    None => {
                        unknown = true;
                        Default::default()
                    }
                };
                let mut seen_devices = BTreeSet::new();
                for (raw_path, interfaces) in objects {
                    let path = raw_path.as_str().to_string();
                    let mut device = None;
                    let mut station = None;
                    let mut network = None;
                    for (interface, props) in interfaces {
                        match interface.as_str() {
                            IWD_DEVICE => device = Some(props),
                            IWD_STATION => station = Some(props),
                            IWD_NETWORK => network = Some(props),
                            _ => {}
                        }
                    }
                    if let Some(network) = network {
                        view.networks.insert(path.clone(), network);
                    }
                    let Some(device_props) = device else {
                        continue;
                    };
                    let name = text(&device_props, "Name")
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned);
                    let Some(name) = name.filter(|_| !path.is_empty()) else {
                        unknown = true;
                        continue;
                    };
                    if !seen_devices.insert(name.clone()) {
                        view.ambiguous.insert(name);
                        continue;
                    }
                    let link = view.links.entry(name).or_default();
                    link.iwd = Some(Node {
                        path,
                        props: device_props,
                    });
                    link.station = station;
                }
                if let Ok(proxy) = zbus::Proxy::new(bus, owner.as_str(), IWD_PATH, IWD_DAEMON).await
                {
                    let info: zbus::Result<Props> = proxy.call("GetInfo", &()).await;
                    if let Ok(info) = info {
                        if let Some(enabled) = boolean(&info, "NetworkConfigurationEnabled") {
                            view.iwd_ip = Some(enabled);
                        }
                    }
                }
                if !same_owner(bus, IWD, &owner).await {
                    unknown = true;
                }
            }
        }

        let check_sockets = match service_owner(bus, WPA).await? {
            Owner::Absent => true,
            Owner::Invalid => false,
            Owner::Pinned(owner) => {
                let mut listed = false;
                if let Ok(root) =
                    zbus::Proxy::new(bus, owner.as_str(), "/fi/w1/wpa_supplicant1", WPA).await
                {
                    if let Ok(interfaces) = root
                        .get_property::<Vec<OwnedObjectPath>>("Interfaces")
                        .await
                    {
                        listed = true;
                        for raw_path in interfaces {
                            let path = raw_path.as_str().to_string();
                            if path.is_empty() {
                                continue;
                            }
                            let supplicant = match props(bus, &owner, &path, WPA_INTERFACE).await {
                                Ok(supplicant) => supplicant,
                                Err(_) => continue,
                            };
                            let Some(name) = text(&supplicant, "Ifname")
                                .filter(|name| !name.is_empty())
                                .map(str::to_owned)
                            else {
                                continue;
                            };
                            let mut node = Node {
                                path,
                                props: supplicant,
                            };
                            if !crate::wpa::wifi_node(&node, Some(&name)) {
                                continue;
                            }
                            crate::wpa::mark_wifi(&mut node);
                            if view.links.get(&name).is_some_and(|link| link.wpa.is_some()) {
                                view.ambiguous.insert(name);
                                continue;
                            }
                            view.links.entry(name).or_default().wpa = Some(node);
                        }
                    }
                }
                if same_owner(bus, WPA, &owner).await {
                    view.owners.insert(WPA.to_string(), owner);
                    listed
                } else {
                    false
                }
            }
        };
        if check_sockets {
            for (name, link) in &mut view.links {
                if link.wpa.is_none() && link.netd.is_some() && link.iwd.is_none() {
                    link.wpa = crate::wpa::standalone(name).map(crate::wpa::control_node);
                }
            }
        }
        if unknown {
            view.mark_unknown();
        }
        Ok(view)
    }

    pub fn owner(&self, name: &str) -> Res<&'static str> {
        if self.unknown() || self.ambiguous.contains(name) {
            return Err("owner_unknown");
        }
        let link = self.link(name)?;
        let admin = match &link.netd {
            Some(node) => text(&node.props, "AdministrativeState").ok_or("owner_unknown")?,
            None => "unmanaged",
        };
        let managed = match &link.nm {
            Some(node) => boolean(&node.props, "Managed").ok_or("owner_unknown")?,
            None => false,
        };
        if managed && admin != "unmanaged" {
            return Err("owner_conflict");
        }
        if !managed && !matches!(admin, "configured" | "configuring" | "failed") {
            return Err("owner_unknown");
        }
        if link.iwd.is_some() {
            match self.iwd_ip {
                Some(true) => return Err("iwd_ip_conflict"),
                None => return Err("iwd_ip_unknown"),
                Some(false) => {}
            }
        }
        Ok(if managed { NM } else { NETD })
    }

    fn identity(&self, name: &str) -> Res<BTreeMap<String, serde_json::Value>> {
        if self.unknown() || self.ambiguous.contains(name) {
            return Err("owner_unknown");
        }
        let owner = self.owner(name)?;
        let service = self
            .owners
            .get(owner)
            .filter(|value| unique_name(value))
            .ok_or("owner_unknown")?
            .clone();
        let link = self.links.get(name);
        let (device, ifindex) = if owner == NM {
            let path = link
                .and_then(|link| link.nm.as_ref())
                .map(|node| node.path.clone())
                .filter(|path| !path.is_empty())
                .ok_or("owner_unknown")?;
            (path, String::new())
        } else {
            let path = link
                .and_then(|link| link.netd.as_ref())
                .map(|node| node.path.clone())
                .filter(|path| !path.is_empty())
                .ok_or("owner_unknown")?;
            let index = link
                .and_then(|link| link.index)
                .filter(|index| *index >= 0)
                .ok_or("owner_unknown")?;
            (path, index.to_string())
        };
        let (iwd_service, iwd_device) = match link.and_then(|link| link.iwd.as_ref()) {
            Some(node) => {
                let service = self
                    .owners
                    .get(IWD)
                    .filter(|value| unique_name(value))
                    .ok_or("owner_unknown")?
                    .clone();
                if node.path.is_empty() {
                    return Err("owner_unknown");
                }
                (service, node.path.clone())
            }
            None => (String::new(), String::new()),
        };
        let mut observed = BTreeMap::new();
        for (service_name, unique) in &self.owners {
            if service_name == WPA {
                continue;
            }
            if service_name.is_empty() || !unique_name(unique) {
                return Err("owner_unknown");
            }
            observed.insert(service_name.clone(), unique.clone());
        }
        let mut identity = BTreeMap::new();
        identity.insert("v".to_string(), serde_json::Value::from(1));
        identity.insert("iface".to_string(), serde_json::Value::from(name));
        identity.insert("owner".to_string(), serde_json::Value::from(owner));
        identity.insert("service".to_string(), serde_json::Value::from(service));
        identity.insert("device".to_string(), serde_json::Value::from(device));
        identity.insert("ifindex".to_string(), serde_json::Value::from(ifindex));
        identity.insert(
            "iwd_service".to_string(),
            serde_json::Value::from(iwd_service),
        );
        identity.insert(
            "iwd_device".to_string(),
            serde_json::Value::from(iwd_device),
        );
        identity.insert(
            "owners".to_string(),
            serde_json::to_value(observed).map_err(|_| "owner_unknown")?,
        );
        Ok(identity)
    }

    pub fn binding(&self, name: &str) -> Res<String> {
        let identity = self.identity(name)?;
        serde_json::to_string(&identity).map_err(|_| "owner_unknown")
    }

    pub fn target(&self, iface: &str) -> Res<String> {
        if self.unknown() {
            return Err("owner_unknown");
        }
        let choices: Vec<&String> = self
            .links
            .iter()
            .filter(|(_, link)| link.wifi())
            .map(|(name, _)| name)
            .collect();
        if !iface.is_empty() {
            if choices.iter().any(|name| name.as_str() == iface) {
                return Ok(iface.to_string());
            }
            return Err("station_unavailable");
        }
        if choices.len() == 1 {
            return Ok(choices[0].to_string());
        }
        if choices.is_empty() {
            Err("station_unavailable")
        } else {
            Err("select_wifi_interface")
        }
    }

    pub async fn recheck(&self, bus: &Connection, name: &str) -> Res<Self> {
        let fresh = Self::read(bus).await?;
        if fresh.unknown() {
            return Err("owner_unknown");
        }
        if [NM, NETD, IWD]
            .iter()
            .any(|key| fresh.owners.get(*key) != self.owners.get(*key))
        {
            return Err("owner_changed");
        }
        let old = self.links.get(name);
        let new = fresh.links.get(name);
        let old_wpa = old.and_then(|link| link.wpa.as_ref());
        let new_wpa = new.and_then(|link| link.wpa.as_ref());
        let wpa_owner_changed = old_wpa.is_some_and(|node| !crate::wpa::is_control(node))
            && self.owners.get(WPA) != fresh.owners.get(WPA);
        let unchanged = old_wpa.map(|node| node.path.as_str())
            == new_wpa.map(|node| node.path.as_str())
            && !wpa_owner_changed
            && old
                .and_then(|link| link.iwd.as_ref())
                .map(|node| node.path.as_str())
                == new
                    .and_then(|link| link.iwd.as_ref())
                    .map(|node| node.path.as_str())
            && old
                .and_then(|link| link.nm.as_ref())
                .map(|node| node.path.as_str())
                == new
                    .and_then(|link| link.nm.as_ref())
                    .map(|node| node.path.as_str())
            && old
                .and_then(|link| link.netd.as_ref())
                .map(|node| node.path.as_str())
                == new
                    .and_then(|link| link.netd.as_ref())
                    .map(|node| node.path.as_str())
            && old.and_then(|link| link.index) == new.and_then(|link| link.index);
        if !unchanged {
            return Err("owner_changed");
        }
        let expected_owner = self.owner(name)?;
        if fresh.owner(name)? != expected_owner {
            return Err("owner_changed");
        }
        let expected = self.identity(name)?;
        let current = fresh.identity(name).map_err(|_| "owner_unknown")?;
        if current != expected {
            return Err("owner_changed");
        }
        Ok(fresh)
    }
}

impl Link {
    pub fn wifi(&self) -> bool {
        self.iwd.is_some()
            || self
                .nm
                .as_ref()
                .is_some_and(|node| number(&node.props, "DeviceType") == Some(2))
            || self.wpa.as_ref().is_some_and(crate::wpa::positive_wifi)
    }

    pub fn ready(&self) -> bool {
        self.netd.as_ref().is_some_and(|node| {
            text(&node.props, "AdministrativeState") == Some("configured")
                && text(&node.props, "OperationalState") == Some("routable")
                && text(&node.props, "AddressState") == Some("routable")
        })
    }
}

#[cfg(test)]
mod tests;
