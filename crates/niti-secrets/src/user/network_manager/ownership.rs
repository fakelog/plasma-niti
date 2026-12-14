use super::Failure;
use futures::{stream::{select, BoxStream}, FutureExt, StreamExt};
use std::collections::HashMap;
use zbus::{fdo::DBusProxy, names::OwnedUniqueName, Connection, OwnedObjectPath, OwnedVariant, Proxy};

const NETWORKD: &str = "org.freedesktop.network1";
const IWD: &str = "net.connman.iwd";
const LINK: &str = "org.freedesktop.network1.Link";
type Changes = BoxStream<'static, ()>;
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

#[derive(PartialEq)]
pub(super) struct Snapshot {
    iface: String,
    networkd: Option<(OwnedUniqueName, OwnedObjectPath)>,
    iwd: Option<OwnedUniqueName>,
}

pub(super) async fn observe(connection: &Connection, iface: &str) -> Result<(Snapshot, Changes), Failure> {
    let bus = DBusProxy::new(connection).await.map_err(unavailable)?;
    let networkd = bus.receive_name_owner_changed_with_args(&[(0, NETWORKD)]).await.map_err(unavailable)?;
    let iwd = bus.receive_name_owner_changed_with_args(&[(0, IWD)]).await.map_err(unavailable)?;
    let mut changes = select(networkd.map(|_| ()), iwd.map(|_| ())).boxed();
    let mut snapshot = Snapshot { iface: iface.into(), networkd: None, iwd: None };
    if let Some(name) = owner(&bus, NETWORKD).await? {
        let manager = Proxy::new_owned(connection.clone(), name.clone(), "/org/freedesktop/network1",
            "org.freedesktop.network1.Manager").await.map_err(unavailable)?;
        let links: Vec<(i32, String, OwnedObjectPath)> = manager.call("ListLinks", &()).await.map_err(unavailable)?;
        let mut matches = links.into_iter().filter(|(_, link, _)| link == iface);
        let (_, _, path) = matches.next().ok_or(Failure::AuthRequired)?;
        if matches.next().is_some() {
            return Err(Failure::AuthRequired);
        }
        snapshot.networkd = Some((name.clone(), path.clone()));
        let props = Proxy::new_owned(connection.clone(), name, path, "org.freedesktop.DBus.Properties")
            .await.map_err(unavailable)?;
        let updates = props.receive_signal("PropertiesChanged").await.map_err(unavailable)?
            .filter_map(|signal| {
                type Update = (String, HashMap<String, OwnedVariant>, Vec<String>);
                let changed = match signal.body().deserialize::<Update>() {
                    Ok((interface, values, removed)) => interface == LINK
                        && values.keys().chain(&removed).any(|key| key == "AdministrativeState"),
                    Err(_) => true,
                };
                std::future::ready(changed.then_some(()))
            });
        changes = select(changes, updates).boxed();
        let state: OwnedVariant = props.call("Get", &(LINK, "AdministrativeState")).await.map_err(unavailable)?;
        if state.downcast_ref::<&str>().ok() != Some("unmanaged") {
            return Err(Failure::AuthRequired);
        }
    }
    if let Some(name) = owner(&bus, IWD).await? {
        snapshot.iwd = Some(name.clone());
        let manager = Proxy::new_owned(connection.clone(), name, "/", "org.freedesktop.DBus.ObjectManager")
            .await.map_err(unavailable)?;
        let added = manager.receive_signal("InterfacesAdded").await.map_err(unavailable)?;
        let removed = manager.receive_signal("InterfacesRemoved").await.map_err(unavailable)?;
        let added = added.filter_map(|signal| {
            let device = signal.body().deserialize::<(OwnedObjectPath, super::Settings)>()
                .map(|(_, interfaces)| interfaces.contains_key("net.connman.iwd.Device")).unwrap_or(true);
            std::future::ready(device.then_some(()))
        });
        let removed = removed.filter_map(|signal| {
            let device = signal.body().deserialize::<(OwnedObjectPath, Vec<String>)>()
                .map(|(_, names)| names.iter().any(|name| name == "net.connman.iwd.Device")).unwrap_or(true);
            std::future::ready(device.then_some(()))
        });
        changes = select(changes, select(added, removed)).boxed();
        let objects: Objects = manager.call("GetManagedObjects", &()).await.map_err(unavailable)?;
        for device in objects.values().filter_map(|interfaces| interfaces.get("net.connman.iwd.Device")) {
            let name = device.get("Name").and_then(|v| v.downcast_ref::<&str>().ok())
                .filter(|name| !name.is_empty()).ok_or(Failure::AuthRequired)?;
            if name == iface {
                return Err(Failure::AuthRequired);
            }
        }
    }
    if changes.next().now_or_never().is_some() {
        return Err(Failure::AuthRequired);
    }
    Ok((snapshot, changes))
}
