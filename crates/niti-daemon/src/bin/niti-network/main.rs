use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use zbus::Connection;

mod actions;
mod iwd;
mod nm_connect;
mod snapshot;
mod status;
mod wireless;
mod wpa;

use niti_core::ethernet::{NETD, NM};
const IWD: &str = "net.connman.iwd";
const WPA: &str = "fi.w1.wpa_supplicant1";
type Res<T> = Result<T, &'static str>;
type Props = HashMap<String, zbus::OwnedVariant>;

#[derive(Default)]
struct Node {
    path: String,
    props: Props,
}

#[derive(Default)]
struct Link {
    nm: Option<Node>,
    netd: Option<Node>,
    iwd: Option<Node>,
    station: Option<Props>,
    wpa: Option<Node>,
    index: Option<i32>,
}

#[derive(Default)]
struct Snapshot {
    owners: HashMap<String, String>,
    links: BTreeMap<String, Link>,
    networks: BTreeMap<String, Props>,
    iwd_ip: Option<bool>,
    ambiguous: HashSet<String>,
}

impl Snapshot {
    fn dest(&self, service: &str) -> Res<&str> {
        self.owners
            .get(service)
            .map(String::as_str)
            .ok_or("owner_unknown")
    }

    fn link(&self, name: &str) -> Res<&Link> {
        self.links.get(name).ok_or("owner_unknown")
    }
}

fn text<'a>(props: &'a Props, key: &str) -> Option<&'a str> {
    props.get(key)?.downcast_ref::<&str>().ok()
}

fn number(props: &Props, key: &str) -> Option<u32> {
    props.get(key)?.downcast_ref::<u32>().ok()
}

fn boolean(props: &Props, key: &str) -> Option<bool> {
    props.get(key)?.downcast_ref::<bool>().ok()
}

async fn props(bus: &Connection, dest: &str, path: &str, interface: &str) -> Res<Props> {
    zbus::Proxy::new(bus, dest, path, "org.freedesktop.DBus.Properties")
        .await
        .map_err(|_| "owner_unknown")?
        .call("GetAll", &(interface,))
        .await
        .map_err(|_| "owner_unknown")
}

async fn pin(bus: &Connection, name: &str) -> Res<Option<String>> {
    let dbus = zbus::fdo::DBusProxy::new(bus)
        .await
        .map_err(|_| "owner_unknown")?;
    match dbus
        .get_name_owner(name.try_into().map_err(|_| "owner_unknown")?)
        .await
    {
        Ok(owner) => Ok(Some(owner.to_string())),
        Err(zbus::fdo::Error::NameHasNoOwner(_)) => Ok(None),
        Err(_) => Err("owner_unknown"),
    }
}

async fn daemon_owner(bus: &Connection) -> Res<String> {
    const SERVICE: &str = "org.niti.v1";
    if let Some(owner) = pin(bus, SERVICE).await? {
        return Ok(owner);
    }
    let dbus = zbus::fdo::DBusProxy::new(bus)
        .await
        .map_err(|_| "service_unavailable")?;
    dbus.start_service_by_name(zbus::names::WellKnownName::try_from(SERVICE).unwrap(), 0)
        .await
        .map_err(|_| "service_unavailable")?;
    pin(bus, SERVICE).await?.ok_or("service_unavailable")
}

fn password(input: impl Read) -> Res<String> {
    let mut value = String::new();
    input
        .take(4097)
        .read_to_string(&mut value)
        .map_err(|_| "invalid_arg")?;
    if value.len() > 4096 || value.contains(['\r', '\n', '\0']) {
        return Err("invalid_arg");
    }
    Ok(value)
}

fn send_psk(fd: std::os::fd::OwnedFd, password: &str) -> Res<()> {
    use std::io::Write;
    let input = if password.is_empty() {
        b"\0".as_slice()
    } else {
        password.as_bytes()
    };
    std::fs::File::from(fd)
        .write_all(input)
        .map_err(|_| "secret_unavailable")
}

async fn dispatch(bus: &Connection, args: &[String], secret: &str) -> Res<Value> {
    let arg = |i| args.get(i).map(String::as_str).unwrap_or("");
    let cmd = arg(0);
    match cmd {
        "flush_dns" => return actions::flush_dns(bus).await,
        "service_action" => return actions::service(bus, arg(1)).await,
        "wifi_connect" if arg(1).is_empty() || arg(1).len() > 32 => return Err("invalid_arg"),
        "wifi_radio" if !matches!(arg(1), "on" | "off") => return Err("invalid_arg"),
        "network_status" | "link_action" | "wifi_scan" | "wifi_connect" | "wifi_disconnect"
        | "wifi_radio" => {}
        _ => return Err("invalid_arg"),
    }
    let view = Snapshot::read(bus).await?;
    let iface = match cmd {
        "network_status" => return status::status(bus, &view).await,
        "link_action" => return actions::link(bus, &view, arg(2), arg(1), arg(3)).await,
        "wifi_scan" | "wifi_disconnect" => arg(1),
        _ => arg(2),
    };
    let name = view.target(iface)?;
    let owner = view.owner(&name)?;
    let link = view.link(&name)?;
    let iwd = owner == NETD && link.iwd.is_some();
    match cmd {
        "wifi_radio" => wireless::radio(bus, &view, &name, arg(1) == "on").await,
        "wifi_scan" if iwd => iwd::scan(bus, &view, &name).await,
        "wifi_disconnect" if iwd => iwd::disconnect(bus, &view, &name).await,
        "wifi_connect" if iwd => iwd::connect(bus, &view, &name, arg(1), secret).await,
        "wifi_connect" if owner == NM => {
            nm_connect::connect(bus, &view, &name, arg(1), secret).await
        }
        "wifi_connect" => Err("connect_unsupported"),
        _ if owner != NM && link.wpa.is_none() => Err("station_unavailable"),
        "wifi_scan" => wireless::scan(bus, &view, &name).await,
        "wifi_disconnect" => wireless::disconnect(bus, &view, &name).await,
        _ => Err("invalid_arg"),
    }
}

async fn run() -> Res<Value> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let secret = if args.first().is_some_and(|cmd| cmd == "wifi_connect") {
        if std::env::var_os("NITI_SECRET_B64").is_some() {
            return Err("invalid_arg");
        }
        match args.get(3).map(String::as_str) {
            Some("--stdin") if args.len() == 4 => password(std::io::stdin().lock())?,
            None => String::new(),
            _ => return Err("invalid_arg"),
        }
    } else {
        String::new()
    };
    let bus = Connection::system()
        .await
        .map_err(|_| "service_unavailable")?;
    dispatch(&bus, &args, &secret).await
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let response = run()
        .await
        .unwrap_or_else(|error| json!({"success":false,"error":error}));
    println!("{response}");
}

#[cfg(test)]
#[path = "../../../tests/common/private_bus.rs"]
mod private_bus;
#[cfg(test)]
mod tests;
