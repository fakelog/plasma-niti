use super::Failure;
use futures::{stream::BoxStream, FutureExt, StreamExt};
use std::collections::{BTreeMap, HashMap};
use zbus::{fdo::DBusProxy, names::OwnedUniqueName, Connection, MatchRule, MessageStream, OwnedObjectPath, OwnedVariant, Proxy};

const NETWORKD: &str = "org.freedesktop.network1";
const IWD: &str = "net.connman.iwd";
const WPA: &str = "fi.w1.wpa_supplicant1";
const MM: &str = "org.freedesktop.ModemManager1";
const LINK: &str = "org.freedesktop.network1.Link";
const MODEM: &str = "org.freedesktop.ModemManager1.Modem";
pub type Changes = BoxStream<'static, ()>;
type Objects = HashMap<OwnedObjectPath, super::Settings>;

fn unavailable(_: zbus::Error) -> Failure {
    Failure::ServiceUnavailable
}

async fn owner(bus: &DBusProxy<'_>, name: &'static str) -> Result<Option<OwnedUniqueName>, Failure> {
    if !bus.name_has_owner(name.try_into().unwrap()).await.map_err(|_| Failure::ServiceUnavailable)? {
        return Ok(None);
    }
    bus.get_name_owner(name.try_into().unwrap()).await.map(Some).map_err(|_| Failure::AuthRequired)
}

#[derive(PartialEq, Eq)]
pub struct Snapshot {
    iface: String,
    networkd: Option<(OwnedUniqueName, i32, OwnedObjectPath)>,
    devices: BTreeMap<&'static str, (OwnedUniqueName, BTreeMap<String, Vec<String>>)>,
}

async fn watch(connection: &Connection, owner: &OwnedUniqueName, interface: &'static str,
               keys: &'static [&'static str]) -> Result<Changes, Failure> {
    let rule = MatchRule::builder().msg_type(zbus::message::Type::Signal)
        .sender(owner.clone()).build().map_err(unavailable)?;
    let signals = MessageStream::for_match_rule(rule, connection, None).await.map_err(unavailable)?;
    Ok(signals.filter_map(move |signal| {
        let invalid = signal.map_or(true, |signal| {
            let header = signal.header();
            match header.member().map(|v| v.as_str()) {
                Some("InterfacesAdded" | "InterfacesRemoved" | "InterfaceAdded" | "InterfaceRemoved"
                    | "LinkNew" | "LinkRemoved") => true,
                Some("PropertiesChanged") => {
                    type Update = (String, HashMap<String, OwnedVariant>, Vec<String>);
                    signal.body().deserialize::<Update>().map_or(true, |(name, fields, removed)| {
                        (name == interface && fields.keys().chain(&removed).any(|k| keys.contains(&k.as_str())))
                            || (name == WPA && (fields.contains_key("Interfaces") || removed.iter().any(|k| k == "Interfaces")))
                    })
                }
                _ => false,
            }
        });
        std::future::ready(invalid.then_some(()))
    }).boxed())
}

fn text(value: &OwnedVariant) -> Result<String, Failure> {
    value.downcast_ref::<&str>().ok().filter(|s| !s.is_empty())
        .map(str::to_owned).ok_or(Failure::ServiceUnavailable)
}

/// Keep `changes` for the lifetime of `snapshot`. Any item or EOF permanently revokes it.
pub async fn observe(connection: &Connection, iface: &str) -> Result<(Snapshot, Changes), Failure> {
    if !super::valid_interface(iface) {
        return Err(Failure::InvalidArg);
    }
    let bus = DBusProxy::new(connection).await.map_err(unavailable)?;
    let mut changes = futures::stream::select_all(Vec::<Changes>::new());
    for service in [NETWORKD, IWD, WPA, MM] {
        let signals = bus.receive_name_owner_changed_with_args(&[(0, service)]).await.map_err(unavailable)?;
        changes.push(signals.map(|_| ()).boxed());
    }
    let mut snapshot = Snapshot { iface: iface.into(), networkd: None, devices: BTreeMap::new() };
    if let Some(name) = owner(&bus, NETWORKD).await? {
        changes.push(watch(connection, &name, LINK, &["AdministrativeState", "Name", "IfIndex"]).await?);
        let manager = Proxy::new_owned(connection.clone(), name.clone(), "/org/freedesktop/network1",
            "org.freedesktop.network1.Manager").await.map_err(unavailable)?;
        let links: Vec<(i32, String, OwnedObjectPath)> = manager.call("ListLinks", &()).await.map_err(unavailable)?;
        let (index, _, path) = links.iter().find(|(_, link, _)| link == iface).ok_or(Failure::AuthRequired)?;
        if *index <= 0 || path.as_str() == "/" || links.iter()
            .filter(|(i, n, p)| i == index || n == iface || p == path).count() != 1 {
            return Err(Failure::AuthRequired);
        }
        snapshot.networkd = Some((name.clone(), *index, path.clone()));
        let props = Proxy::new_owned(connection.clone(), name, path.clone(), "org.freedesktop.DBus.Properties")
            .await.map_err(unavailable)?;
        let state: OwnedVariant = props.call("Get", &(LINK, "AdministrativeState")).await.map_err(unavailable)?;
        if state.downcast_ref::<&str>().ok() != Some("unmanaged") {
            return Err(Failure::AuthRequired);
        }
    }
    for (service, interface, keys) in [
        (IWD, "net.connman.iwd.Device", &["Name"][..]),
        (WPA, "fi.w1.wpa_supplicant1.Interface", &["Ifname"][..]),
        (MM, MODEM, &["Device", "PrimaryPort", "Ports"][..]),
    ] {
        let Some(name) = owner(&bus, service).await? else { continue };
        changes.push(watch(connection, &name, interface, keys).await?);
        let manager = Proxy::new_owned(connection.clone(), name.clone(), "/", "org.freedesktop.DBus.ObjectManager")
            .await.map_err(unavailable)?;
        let objects: Objects = manager.call("GetManagedObjects", &()).await.map_err(unavailable)?;
        let mut devices = BTreeMap::new();
        for (path, interfaces) in objects {
            let Some(device) = interfaces.get(interface) else { continue };
            let mut names = vec![text(device.get(keys[0]).ok_or(Failure::ServiceUnavailable)?)?];
            if interface == MODEM {
                let primary = text(device.get("PrimaryPort").ok_or(Failure::ServiceUnavailable)?)?;
                let ports: Vec<(String, u32)> = device.get("Ports").ok_or(Failure::ServiceUnavailable)?
                    .clone().try_into().map_err(|_| Failure::ServiceUnavailable)?;
                let mut identified = BTreeMap::new();
                for (port, kind) in ports {
                    if !super::valid_interface(&port) || identified.insert(port, kind).is_some() {
                        return Err(Failure::ServiceUnavailable);
                    }
                }
                if !identified.contains_key(&primary) {
                    return Err(Failure::ServiceUnavailable);
                }
                names.push(primary);
                names.extend(identified.into_keys());
            }
            if names.iter().any(|name| name == iface) {
                return Err(Failure::AuthRequired);
            }
            devices.insert(path.to_string(), names);
        }
        snapshot.devices.insert(service, (name, devices));
    }
    if changes.next().now_or_never().is_some() {
        return Err(Failure::AuthRequired);
    }
    let latch = changes.take(1).chain(futures::stream::repeat(())).boxed();
    Ok((snapshot, latch))
}
