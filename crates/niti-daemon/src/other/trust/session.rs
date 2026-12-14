use futures::{FutureExt, StreamExt};
use zbus::{fdo::DBusProxy, names::BusName, Connection, Proxy};

pub(super) use niti_secrets::session::{live, verify};

pub(super) async fn launcher(
    connection: &Connection,
    sender: &str,
    uid: u32,
) -> Option<Proxy<'static>> {
    let bus = DBusProxy::new(connection).await.ok()?;
    let name = format!("org.niti.TrustLauncher1.u{uid}");
    let mut changes = bus.receive_name_owner_changed_with_args(&[(0, name.as_str())]).await.ok()?;
    let service = BusName::try_from(name.as_str()).ok()?;
    let owner = bus.get_name_owner(service.clone()).await.ok()?;
    if bus.get_connection_unix_user(owner.clone().into()).await.ok()? != uid {
        return None;
    }
    let proxy = Proxy::new_owned(connection.clone(), owner.clone(), "/org/niti/TrustLauncher1",
        "org.niti.TrustLauncher1").await.ok()?;
    if !proxy.call::<_, _, bool>("Ready", &()).await.ok()? {
        return None;
    }
    verify(connection, sender, owner.as_str(), uid, None).await.ok()?;
    if bus.get_name_owner(service).await.ok()? != owner || changes.next().now_or_never().is_some() {
        return None;
    }
    Some(proxy)
}
