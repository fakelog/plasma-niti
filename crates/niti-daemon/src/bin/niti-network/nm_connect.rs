use super::*;
use futures::StreamExt;
use std::collections::HashMap;
use std::time::Duration;
use zbus::{OwnedObjectPath, OwnedVariant, Proxy};

const NM_MANAGER_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const NM_WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP: &str = "org.freedesktop.NetworkManager.AccessPoint";
const NM_ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const NM_CONNECTION: &str = "connection";
const NM_WIFI: &str = "802-11-wireless";
const NM_PRIVACY: u32 = 0x1;
const NM_DEVICE_ACTIVATED: u32 = 100;
const NM_ACTIVE_ACTIVATED: u32 = 2;
const NITI_DAEMON: &str = "org.niti.v1";
const NITI_PATH: &str = "/org/niti/v1";
const WIFI_IFACE: &str = "org.niti.v1.Wifi";
const SECRET_IFACE: &str = "org.niti.v1.Secret";
const CONNECTION_IFACE: &str = "org.niti.v1.Connection";
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(65);
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(100);

type Settings = HashMap<String, HashMap<String, OwnedVariant>>;

enum Target {
    Open,
    Secured,
}

fn checked_link<'a>(view: &'a Snapshot, name: &str) -> Res<&'a Link> {
    if view.owner(name)? != NM {
        return Err("owner_changed");
    }
    let link = view.link(name)?;
    let nm = link.nm.as_ref().ok_or("owner_changed")?;
    if number(&nm.props, "DeviceType") != Some(2) || boolean(&nm.props, "Managed") != Some(true) {
        return Err("owner_changed");
    }
    Ok(link)
}

async fn bind_checked(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    expected: &str,
) -> Res<Snapshot> {
    let fresh = view.recheck(bus, name).await?;
    checked_link(&fresh, name)?;
    if fresh.binding(name)? != expected {
        return Err("owner_changed");
    }
    Ok(fresh)
}

async fn get_all(bus: &Connection, dest: &str, path: &str, interface: &str) -> Res<Props> {
    let proxy = Proxy::new(bus, dest, path, "org.freedesktop.DBus.Properties")
        .await
        .map_err(|_| "provider_unavailable")?;
    let result = tokio::time::timeout(
        CALL_TIMEOUT,
        proxy.call::<_, _, Props>("GetAll", &(interface,)),
    )
    .await
    .map_err(|_| "provider_unavailable")?;
    result.map_err(|_| "provider_unavailable")
}

fn bytes_variant(value: &OwnedVariant) -> Option<Vec<u8>> {
    Vec::<u8>::try_from(value.clone()).ok()
}

fn path_variant(value: &OwnedVariant) -> Option<OwnedObjectPath> {
    OwnedObjectPath::try_from(value.clone()).ok()
}

fn ssid_variant(ssid: &str) -> Res<OwnedVariant> {
    let signature = zbus::Signature::from_bytes(b"y").map_err(|_| "provider_unavailable")?;
    let mut array = zbus::Array::new(&signature);
    for byte in ssid.as_bytes() {
        array
            .append(zbus::Variant::from(*byte))
            .map_err(|_| "provider_unavailable")?;
    }
    OwnedVariant::try_from(array).map_err(|_| "provider_unavailable")
}

fn open_settings(ssid: &str) -> Res<Settings> {
    let mut connection = HashMap::new();
    connection.insert(
        "type".to_owned(),
        OwnedVariant::from(zbus::Str::from("802-11-wireless")),
    );
    let id = format!("niti-{ssid}");
    connection.insert("id".to_owned(), OwnedVariant::from(zbus::Str::from(&id)));
    let mut wireless = HashMap::new();
    wireless.insert("ssid".to_owned(), ssid_variant(ssid)?);
    wireless.insert(
        "mode".to_owned(),
        OwnedVariant::from(zbus::Str::from("infrastructure")),
    );
    let mut settings = Settings::new();
    settings.insert(NM_CONNECTION.to_owned(), connection);
    settings.insert(NM_WIFI.to_owned(), wireless);
    Ok(settings)
}

fn route_error(name: &str) -> &'static str {
    match name {
        "org.niti.error.AuthRequired" | "org.freedesktop.DBus.Error.AccessDenied" => {
            "auth_required"
        }
        "org.niti.error.InvalidArg" => "invalid_arg",
        "org.niti.error.NotFound" => "not_found",
        "org.niti.error.Conflict" => "conflict",
        "org.niti.error.NotInstalled" | "org.freedesktop.DBus.Error.UnknownMethod" => {
            "not_installed"
        }
        "org.niti.error.InvalidRequest" => "invalid_request",
        "org.niti.error.ServiceUnavailable" => "service_unavailable",
        "org.niti.error.Failed" => "failed",
        "org.niti.UserWifi1.Error.Denied" => "auth_required",
        "org.niti.UserWifi1.Error.Unavailable" | "org.niti.UserWifi1.Error.Busy" => {
            "service_unavailable"
        }
        "org.niti.UserWifi1.Error.Cancelled" => "cancelled",
        "org.niti.UserWifi1.Error.InvalidArg" => "invalid_arg",
        _ => "service_unavailable",
    }
}

fn map_niti_error(error: &zbus::Error) -> &'static str {
    match error {
        zbus::Error::MethodError(name, _, _) => route_error(name.as_str()),
        zbus::Error::FDO(inner) => match &**inner {
            zbus::fdo::Error::AccessDenied(_) => "auth_required",
            zbus::fdo::Error::UnknownMethod(_) => "not_installed",
            _ => "service_unavailable",
        },
        _ => "service_unavailable",
    }
}

fn map_nm_error(error: &zbus::Error) -> &'static str {
    match error {
        zbus::Error::MethodError(name, _, _) => match name.as_str() {
            "org.freedesktop.NetworkManager.PermissionDenied"
            | "org.freedesktop.DBus.Error.AccessDenied" => "auth_required",
            _ => "association_failed",
        },
        _ => "association_failed",
    }
}

async fn get_connection_state(proxy: &Proxy<'_>, name: &str) -> Res<String> {
    let result = tokio::time::timeout(
        CALL_TIMEOUT,
        proxy.call::<_, _, String>("GetConnectionState", &(name,)),
    )
    .await
    .map_err(|_| "service_unavailable")?;
    result.map_err(|error| map_niti_error(&error))
}

async fn cancel_operation(proxy: &Proxy<'_>, operation: &str) -> Res<()> {
    let result = tokio::time::timeout(
        CALL_TIMEOUT,
        proxy.call::<_, _, Props>("CancelOperation", &(operation,)),
    )
    .await
    .map_err(|_| "service_unavailable")?;
    result.map(|_| ()).map_err(|error| map_niti_error(&error))
}

async fn proved_open(bus: &Connection, view: &Snapshot, name: &str, ssid: &str) -> Res<bool> {
    let link = checked_link(view, name)?;
    let nm = link.nm.as_ref().ok_or("owner_changed")?;
    let owner = view.dest(NM)?.to_owned();
    if pin(bus, NM).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    let wireless = Proxy::new(bus, owner.as_str(), nm.path.as_str(), NM_WIRELESS)
        .await
        .map_err(|_| "provider_unavailable")?;
    let result = tokio::time::timeout(
        CALL_TIMEOUT,
        wireless.call::<_, _, Vec<OwnedObjectPath>>("GetAllAccessPoints", &()),
    )
    .await
    .map_err(|_| "provider_unavailable")?;
    let aps = result.map_err(|_| "provider_unavailable")?;
    let mut found = false;
    for ap in aps {
        let props = match get_all(bus, &owner, ap.as_str(), NM_AP).await {
            Ok(props) => props,
            Err(_) => return Err("provider_unavailable"),
        };
        let Some(raw) = props.get("Ssid").and_then(bytes_variant) else {
            continue;
        };
        if raw != ssid.as_bytes() {
            continue;
        }
        found = true;
        let open = number(&props, "Flags").is_some_and(|flags| flags & NM_PRIVACY == 0)
            && number(&props, "WpaFlags") == Some(0)
            && number(&props, "RsnFlags") == Some(0);
        if !open {
            return Ok(false);
        }
    }
    Ok(found)
}

async fn target_kind(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    ssid: &str,
    password: &str,
) -> Res<Target> {
    if !password.is_empty() {
        return Ok(Target::Secured);
    }
    Ok(if proved_open(bus, view, name, ssid).await? {
        Target::Open
    } else {
        Target::Secured
    })
}

async fn confirm_active(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    expected: &str,
    owner: &str,
    device: &OwnedObjectPath,
    profile: &OwnedObjectPath,
    active: &OwnedObjectPath,
) -> Res<bool> {
    if pin(bus, NM).await?.as_deref() != Some(owner) {
        return Err("owner_changed");
    }
    let active_props = get_all(bus, owner, active.as_str(), NM_ACTIVE).await?;
    if number(&active_props, "State") != Some(NM_ACTIVE_ACTIVATED) {
        return Ok(false);
    }
    if active_props
        .get("Connection")
        .and_then(path_variant)
        .as_ref()
        != Some(profile)
    {
        return Ok(false);
    }
    let devices = active_props
        .get("Devices")
        .and_then(|value| Vec::<OwnedObjectPath>::try_from(value.clone()).ok());
    if devices.as_deref() != Some(std::slice::from_ref(device)) {
        return Ok(false);
    }
    let device_props = get_all(bus, owner, device.as_str(), NM_DEVICE).await?;
    if number(&device_props, "State") != Some(NM_DEVICE_ACTIVATED)
        || text(&device_props, "Interface") != Some(name)
        || device_props
            .get("ActiveConnection")
            .and_then(path_variant)
            .as_ref()
            != Some(active)
    {
        return Ok(false);
    }
    bind_checked(bus, view, name, expected).await?;
    Ok(true)
}

async fn saved_open(
    bus: &Connection,
    owner: &str,
    device: &Node,
    name: &str,
    ssid: &str,
) -> Res<Option<OwnedObjectPath>> {
    let paths = device
        .props
        .get("AvailableConnections")
        .and_then(|v| Vec::<OwnedObjectPath>::try_from(v.clone()).ok())
        .ok_or("provider_unavailable")?;
    let mut found = None;
    for path in paths {
        let profile = Proxy::new(
            bus,
            owner,
            path.as_str(),
            "org.freedesktop.NetworkManager.Settings.Connection",
        )
        .await
        .map_err(|_| "provider_unavailable")?;
        let settings: Settings = profile
            .call("GetSettings", &())
            .await
            .map_err(|_| "provider_unavailable")?;
        let (Some(connection), Some(wifi)) = (settings.get(NM_CONNECTION), settings.get(NM_WIFI))
        else {
            continue;
        };
        if text(connection, "type") != Some(NM_WIFI)
            || text(connection, "interface-name")
                .is_some_and(|iface| !iface.is_empty() && iface != name)
            || text(wifi, "mode").is_some_and(|mode| mode != "infrastructure")
            || wifi.get("ssid").and_then(bytes_variant).as_deref() != Some(ssid.as_bytes())
        {
            continue;
        }
        if settings.contains_key("802-11-wireless-security")
            || settings.contains_key("802-1x")
            || wifi.contains_key("security")
            || found.is_some()
        {
            return Err("network_not_unique");
        }
        found = Some(path);
    }
    Ok(found)
}

async fn connect_open(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    ssid: &str,
    expected: &str,
) -> Res<Value> {
    let fresh = bind_checked(bus, view, name, expected).await?;
    let owner = fresh.dest(NM)?.to_owned();
    if pin(bus, NM).await?.as_deref() != Some(owner.as_str()) {
        return Err("owner_changed");
    }
    let node = fresh.link(name)?.nm.as_ref().ok_or("owner_changed")?;
    let saved = saved_open(bus, &owner, node, name, ssid).await?;
    let device =
        OwnedObjectPath::try_from(node.path.as_str()).map_err(|_| "provider_unavailable")?;
    let specific = OwnedObjectPath::try_from("/").unwrap();
    let manager = Proxy::new(bus, owner.as_str(), NM_MANAGER_PATH, NM)
        .await
        .map_err(|_| "association_failed")?;
    bind_checked(bus, view, name, expected).await?;
    let (profile, active) = if let Some(profile) = saved {
        let active = tokio::time::timeout(
            CALL_TIMEOUT,
            manager.call("ActivateConnection", &(&profile, &device, &specific)),
        )
        .await
        .map_err(|_| "association_failed")?
        .map_err(|error| map_nm_error(&error))?;
        (profile, active)
    } else {
        let mut settings = open_settings(ssid)?;
        settings.get_mut(NM_CONNECTION).unwrap().insert(
            "interface-name".into(),
            zbus::Str::from(name.to_owned()).into(),
        );
        let options = Props::from([("persist".into(), zbus::Str::from("volatile").into())]);
        let (profile, active, _): (OwnedObjectPath, OwnedObjectPath, Props) = tokio::time::timeout(
            CALL_TIMEOUT,
            manager.call(
                "AddAndActivateConnection2",
                &(settings, &device, &specific, options),
            ),
        )
        .await
        .map_err(|_| "association_failed")?
        .map_err(|error| map_nm_error(&error))?;
        (profile, active)
    };
    let deadline = tokio::time::Instant::now() + ACTIVATION_TIMEOUT;
    loop {
        match confirm_active(
            bus, view, name, expected, &owner, &device, &profile, &active,
        )
        .await
        {
            Ok(true) => return Ok(json!({"success": true})),
            Ok(false) => {}
            Err(error) => return Err(error),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("association_failed");
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn wait_connected(
    events: &mut zbus::proxy::SignalStream<'_>,
    connection_proxy: &Proxy<'_>,
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    operation: &str,
    expected: &str,
) -> Res<Value> {
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    loop {
        let message = match tokio::time::timeout_at(deadline, events.next()).await {
            Ok(Some(message)) => message,
            Ok(None) => {
                let _ = cancel_operation(&connection_proxy, operation).await;
                return Err("service_unavailable");
            }
            Err(_) => {
                let _ = cancel_operation(&connection_proxy, operation).await;
                return Err("service_unavailable");
            }
        };
        let event: Props = match message.body().deserialize() {
            Ok(event) => event,
            Err(_) => continue,
        };
        if text(&event, "operation_id") != Some(operation) {
            continue;
        }
        if let Err(error) = bind_checked(bus, view, name, expected).await {
            let _ = cancel_operation(&connection_proxy, operation).await;
            return Err(error);
        }
        if text(&event, "link_name") != Some(name) {
            continue;
        }
        match text(&event, "state") {
            Some("Connected") => {
                let state = match get_connection_state(&connection_proxy, name).await {
                    Ok(state) => state,
                    Err(error) => {
                        let _ = cancel_operation(&connection_proxy, operation).await;
                        return Err(error);
                    }
                };
                if state != "Connected" {
                    let _ = cancel_operation(&connection_proxy, operation).await;
                    return Err("service_unavailable");
                }
                if let Err(error) = bind_checked(bus, view, name, expected).await {
                    let _ = cancel_operation(&connection_proxy, operation).await;
                    return Err(error);
                }
                return Ok(json!({"success": true}));
            }
            Some("Disconnected") => {
                let error = text(&event, "error").map(route_error).unwrap_or_else(|| {
                    match text(&event, "reason") {
                        Some("cancelled") => "cancelled",
                        Some("lost") => "service_unavailable",
                        _ => "association_failed",
                    }
                });
                return Err(error);
            }
            _ => {}
        }
    }
}

async fn connect_psk(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    ssid: &str,
    password: &str,
    expected: &str,
) -> Res<Value> {
    let daemon = daemon_owner(bus).await?;
    let connection_proxy = Proxy::new(bus, daemon.as_str(), NITI_PATH, CONNECTION_IFACE)
        .await
        .map_err(|_| "service_unavailable")?;
    let mut events = connection_proxy
        .receive_signal("ConnectionStateChanged")
        .await
        .map_err(|_| "service_unavailable")?;
    bind_checked(bus, view, name, expected).await?;
    let wifi = Proxy::new(bus, daemon.as_str(), NITI_PATH, WIFI_IFACE)
        .await
        .map_err(|_| "service_unavailable")?;
    let sent = niti_core::OperationId::new().to_string();
    let result = tokio::time::timeout(
        CALL_TIMEOUT,
        wifi.call::<_, _, Props>("ConnectWifi", &(ssid, name, sent.as_str())),
    )
    .await
    .map_err(|_| "service_unavailable")?;
    let reply = result.map_err(|error| map_niti_error(&error))?;
    let operation = match text(&reply, "operation_id") {
        Some(id) if id == sent => id.to_owned(),
        _ => {
            let _ = cancel_operation(&connection_proxy, &sent).await;
            return Err("service_unavailable");
        }
    };
    let secret = Proxy::new(bus, daemon.as_str(), NITI_PATH, SECRET_IFACE)
        .await
        .map_err(|_| "service_unavailable")?;
    let authorized = tokio::time::timeout(
        CALL_TIMEOUT,
        secret.call::<_, _, (zbus::OwnedFd, String, u64)>(
            "AuthorizeSecret",
            &(operation.as_str(), "wifi_psk"),
        ),
    )
    .await;
    let fd = match authorized {
        Ok(Ok((fd, _token, _expires))) => std::os::fd::OwnedFd::from(fd),
        Ok(Err(error)) => {
            let _ = cancel_operation(&connection_proxy, &operation).await;
            return Err(map_niti_error(&error));
        }
        Err(_) => {
            let _ = cancel_operation(&connection_proxy, &operation).await;
            return Err("service_unavailable");
        }
    };
    if pin(bus, NITI_DAEMON).await?.as_deref() != Some(daemon.as_str()) {
        return Err("owner_changed");
    }
    if let Err(error) = send_psk(fd, password) {
        let _ = cancel_operation(&connection_proxy, &operation).await;
        return Err(error);
    }
    wait_connected(
        &mut events,
        &connection_proxy,
        bus,
        view,
        name,
        &operation,
        expected,
    )
    .await
}

pub async fn connect(
    bus: &Connection,
    view: &Snapshot,
    name: &str,
    ssid: &str,
    password: &str,
) -> Res<Value> {
    if ssid.is_empty()
        || ssid.len() > 32
        || ssid.as_bytes().contains(&0)
        || password.len() > 4096
        || password.contains(['\r', '\n', '\0'])
    {
        return Err("invalid_arg");
    }
    checked_link(view, name)?;
    let expected = view.binding(name)?;
    let fresh = bind_checked(bus, view, name, &expected).await?;
    match target_kind(bus, &fresh, name, ssid, password).await? {
        Target::Open => connect_open(bus, &fresh, name, ssid, &expected).await,
        Target::Secured => connect_psk(bus, &fresh, name, ssid, password, &expected).await,
    }
}

#[cfg(test)]
mod tests;
