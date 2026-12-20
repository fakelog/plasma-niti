use super::*;
use niti_core::ethernet::{NETWORKD_PROVIDER_ID, NETWORKMANAGER_PROVIDER_ID};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zbus::{OwnedObjectPath, Proxy};

const UNIT: &str = "systemd-networkd.service";
const UNAVAILABLE: &str = "provider_unavailable";
const NETWORKD_SOCKET: &str = "/run/systemd/netif/io.systemd.Network";
#[cfg(not(test))]
const OWNERSHIP_DIR: &str = "/etc/niti/providers.d/ownership";
const OWNERSHIP_MANAGED: &str = "ownership_managed";

#[cfg(not(test))]
fn ownership_dir() -> Option<PathBuf> {
    Some(PathBuf::from(OWNERSHIP_DIR))
}

#[cfg(test)]
fn ownership_dir() -> Option<PathBuf> {
    None
}

fn has_ownership_marker(root: &Path, interface: &str) -> bool {
    !niti_core::valid_interface_name(interface)
        || !matches!(
            fs::symlink_metadata(root.join(interface)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
}

async fn manager<'a>(
    bus: &'a Connection,
    service: &'static str,
    path: &'static str,
    interface: &'static str,
) -> Res<Proxy<'a>> {
    let dest = pin(bus, service).await?.ok_or(UNAVAILABLE)?;
    Proxy::new(bus, dest, path, interface)
        .await
        .map_err(|_| UNAVAILABLE)
}

pub async fn flush_dns(bus: &Connection) -> Res<Value> {
    manager(
        bus,
        "org.freedesktop.resolve1",
        "/org/freedesktop/resolve1",
        "org.freedesktop.resolve1.Manager",
    )
    .await?
    .call::<_, _, ()>("FlushCaches", &())
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(json!({"success":true,"output":""}))
}

pub async fn service(bus: &Connection, action: &str) -> Res<Value> {
    if action == "reload" {
        manager(
            bus,
            NETD,
            "/org/freedesktop/network1",
            "org.freedesktop.network1.Manager",
        )
        .await?
        .call::<_, _, ()>("Reload", &())
        .await
        .map_err(|_| UNAVAILABLE)?;
    } else {
        let manager = manager(
            bus,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .await?;
        type Changes = Vec<(String, String, String)>;
        let interactive = zbus::proxy::MethodFlags::ALLOW_INTERACTIVE_AUTH;
        if matches!(action, "enable" | "disable") {
            if action == "enable" {
                manager
                    .call_with_flags::<_, _, (bool, Changes)>(
                        "EnableUnitFiles",
                        interactive.into(),
                        &(vec![UNIT], false, false),
                    )
                    .await
                    .map_err(|_| UNAVAILABLE)?;
            } else {
                manager
                    .call_with_flags::<_, _, Changes>(
                        "DisableUnitFiles",
                        interactive.into(),
                        &(vec![UNIT], false),
                    )
                    .await
                    .map_err(|_| UNAVAILABLE)?;
            }
            manager
                .call_with_flags::<_, _, ()>("Reload", interactive.into(), &())
                .await
                .map_err(|_| UNAVAILABLE)?;
        } else {
            let method = match action {
                "start" => "StartUnit",
                "stop" => "StopUnit",
                "restart" => "RestartUnit",
                _ => return Err("invalid_arg"),
            };
            use futures::StreamExt;
            let mut jobs = manager
                .receive_signal("JobRemoved")
                .await
                .map_err(|_| UNAVAILABLE)?;
            manager
                .call::<_, _, ()>("Subscribe", &())
                .await
                .map_err(|_| UNAVAILABLE)?;
            let result = tokio::time::timeout(Duration::from_secs(120), async {
                let job: OwnedObjectPath = manager
                    .call(method, &(UNIT, "replace"))
                    .await
                    .map_err(|_| UNAVAILABLE)?;
                while let Some(message) = jobs.next().await {
                    let (_, path, unit, result): (u32, OwnedObjectPath, String, String) =
                        message.body().deserialize().map_err(|_| UNAVAILABLE)?;
                    if job == path && unit == UNIT {
                        return if result == "done" {
                            Ok(())
                        } else {
                            Err("service_failed")
                        };
                    }
                }
                Err(UNAVAILABLE)
            })
            .await;
            let _ = manager.call::<_, _, ()>("Unsubscribe", &()).await;
            result.map_err(|_| UNAVAILABLE)??;
        }
    }
    Ok(json!({"success":true,"action":action,"output":""}))
}

fn change_admin_state(mut socket: UnixStream, name: &str, index: i32, up: bool) -> Res<()> {
    let method = if up {
        "io.systemd.Network.Link.Up"
    } else {
        "io.systemd.Network.Link.Down"
    };
    let data = json!({"method":method,"parameters":{"InterfaceName":name,"InterfaceIndex":index}});
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| UNAVAILABLE)?;
    socket
        .write_all(data.to_string().as_bytes())
        .and_then(|_| socket.write_all(&[0]))
        .map_err(|_| UNAVAILABLE)?;
    let mut reply = Vec::new();
    BufReader::new(socket)
        .read_until(0, &mut reply)
        .map_err(|_| UNAVAILABLE)?;
    if reply.pop() != Some(0) {
        return Err(UNAVAILABLE);
    }
    let result: Value = serde_json::from_slice(&reply).map_err(|_| UNAVAILABLE)?;
    if result != json!({"parameters":{}}) && result != json!({}) {
        return Err("link_failed");
    }
    Ok(())
}

async fn nm_up(bus: &Connection, view: &Snapshot, name: &str, node: &Node) -> Res<OwnedObjectPath> {
    let manager = Proxy::new(bus, view.dest(NM)?, "/org/freedesktop/NetworkManager", NM)
        .await
        .map_err(|_| UNAVAILABLE)?;
    let root = zbus::ObjectPath::try_from("/").unwrap();
    let device = zbus::ObjectPath::try_from(node.path.as_str()).map_err(|_| "owner_unknown")?;
    view.recheck(bus, name).await?;
    match manager
        .call("ActivateConnection", &(&root, &device, &root))
        .await
    {
        Ok(active) => Ok(active),
        Err(zbus::Error::MethodError(error, _, _))
            if error.as_str() == "org.freedesktop.NetworkManager.UnknownConnection"
                && number(&node.props, "DeviceType") == Some(1) =>
        {
            let settings = HashMap::from([(
                "connection",
                Props::from([(
                    "interface-name".into(),
                    zbus::Str::from(name.to_owned()).into(),
                )]),
            )]);
            view.recheck(bus, name).await?;
            let (_, active): (OwnedObjectPath, OwnedObjectPath) = manager
                .call("AddAndActivateConnection", &(settings, &device, &root))
                .await
                .map_err(|_| "link_failed")?;
            Ok(active)
        }
        _ => Err("link_failed"),
    }
}

pub(super) async fn wait_nm(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    active: Option<OwnedObjectPath>,
) -> Res<()> {
    let owner = view.dest(NM)?;
    let deadline = if active.is_some() { 90 } else { 10 };
    tokio::time::timeout(Duration::from_secs(deadline), async {
        loop {
            let fresh = view.recheck(bus, name).await?;
            let device = &fresh.link(name)?.nm.as_ref().ok_or("owner_changed")?.props;
            let state = number(device, "State").ok_or("link_failed")?;
            if let Some(path) = &active {
                let properties = props(
                    bus,
                    owner,
                    path.as_str(),
                    "org.freedesktop.NetworkManager.Connection.Active",
                )
                .await
                .map_err(|_| "link_failed")?;
                match number(&properties, "State") {
                    Some(2)
                        if state == 100
                            && device
                                .get("ActiveConnection")
                                .and_then(|p| OwnedObjectPath::try_from(p.clone()).ok())
                                .as_ref()
                                == Some(path) =>
                    {
                        return Ok(())
                    }
                    Some(1 | 2) if state != 120 => (),
                    _ => return Err("link_failed"),
                }
            } else if matches!(state, 20 | 30) {
                return Ok(());
            } else if state == 120 {
                return Err("link_failed");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "link_failed")?
}

pub async fn link(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    action: &str,
    binding: &str,
) -> Res<Value> {
    link_with(bus, view, name, action, binding, |name, index, up| {
        let socket = UnixStream::connect(NETWORKD_SOCKET).map_err(|_| UNAVAILABLE)?;
        change_admin_state(socket, name, index, up)
    })
    .await
}

pub(super) async fn link_with(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    action: &str,
    binding: &str,
    admin: impl FnOnce(&str, i32, bool) -> Res<()>,
) -> Res<Value> {
    let ownership = ownership_dir();
    link_with_markers(bus, view, name, action, binding, ownership.as_deref(), admin).await
}

async fn link_with_markers(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    action: &str,
    binding: &str,
    ownership: Option<&Path>,
    admin: impl FnOnce(&str, i32, bool) -> Res<()>,
) -> Res<Value> {
    let owner = view.owner(name)?;
    if binding.is_empty() {
        return Err("invalid_arg");
    }
    if view.binding(name)? != binding {
        return Err("owner_changed");
    }
    let link = view.link(name)?;
    let verb = match action {
        "connect" if owner == NETD && link.iwd.is_some() => return Err("select_wifi_network"),
        "disconnect" if owner == NETD && link.iwd.is_some() => "iwd_disconnect",
        "up" | "connect" => "up",
        "down" | "disconnect" => "down",
        "renew" | "reconfigure" => action,
        _ => return Err("invalid_arg"),
    };
    let dest = view.dest(owner)?;
    let ethernet = if owner == NM {
        link.nm
            .as_ref()
            .and_then(|node| number(&node.props, "DeviceType"))
            == Some(1)
    } else if verb != "reconfigure" || link.wifi() || link.wpa.is_some() {
        false
    } else {
        let path = &link.netd.as_ref().ok_or("owner_unknown")?.path;
        let details = status::describe_link(bus, dest, path)
            .await
            .ok_or("owner_unknown")?;
        let info: Value = serde_json::from_str(&details).map_err(|_| "owner_unknown")?;
        let kind = info.get("Kind").and_then(Value::as_str).unwrap_or_default();
        kind.is_empty()
            && matches!(
                info.get("Type").and_then(Value::as_str),
                Some("ether" | "ethernet") | None
            )
    };
    let daemon_reconfigure = verb == "reconfigure" && ethernet;
    if !daemon_reconfigure && ownership.is_some_and(|root| has_ownership_marker(root, name)) {
        return Err(OWNERSHIP_MANAGED);
    }
    if verb == "renew" && owner == NM {
        return Err("renew_unsupported");
    }
    if daemon_reconfigure {
        let provider = if owner == NM {
            NETWORKMANAGER_PROVIDER_ID
        } else {
            NETWORKD_PROVIDER_ID
        };
        let daemon = Proxy::new(
            bus,
            daemon_owner(bus).await?,
            "/org/niti/v1",
            "org.niti.v1.Ethernet",
        )
        .await
        .map_err(|_| UNAVAILABLE)?;
        view.recheck(bus, name).await?;
        daemon
            .call::<_, _, ()>("Reconfigure", &(name, provider))
            .await
            .map_err(|_| "reconfigure_failed")?;
    } else if verb == "iwd_disconnect" {
        iwd::disconnect(bus, view, name).await?;
    } else if owner == NM {
        let node = link.nm.as_ref().ok_or("owner_unknown")?;
        if verb == "up" {
            let active = nm_up(bus, view, name, node).await?;
            wait_nm(bus, view, name, Some(active)).await?;
        } else {
            let device = Proxy::new(
                bus,
                dest,
                node.path.as_str(),
                "org.freedesktop.NetworkManager.Device",
            )
            .await
            .map_err(|_| UNAVAILABLE)?;
            view.recheck(bus, name).await?;
            if verb == "down" {
                device
                    .call::<_, _, ()>("Disconnect", &())
                    .await
                    .map_err(|_| "link_failed")?;
                wait_nm(bus, view, name, None).await?;
            } else {
                device
                    .call::<_, _, ()>("Reapply", &(HashMap::<String, Props>::new(), 0u64, 0u32))
                    .await
                    .map_err(|_| "link_failed")?;
            }
        }
    } else {
        if matches!(verb, "up" | "down") {
            let index = link.index.filter(|i| *i > 0).ok_or("owner_unknown")?;
            view.recheck(bus, name).await?;
            admin(name, index, verb == "up")?;
        }
        if verb != "down" {
            let path = link.netd.as_ref().ok_or("owner_unknown")?.path.as_str();
            let netd = Proxy::new(bus, dest, path, "org.freedesktop.network1.Link")
                .await
                .map_err(|_| UNAVAILABLE)?;
            view.recheck(bus, name).await?;
            let method = if verb == "renew" {
                "Renew"
            } else {
                "Reconfigure"
            };
            netd.call::<_, _, ()>(method, &())
                .await
                .map_err(|_| "link_failed")?;
        }
    }
    Ok(json!({"success":true,"action":action,"link":name,"output":""}))
}

#[cfg(test)]
mod tests;
