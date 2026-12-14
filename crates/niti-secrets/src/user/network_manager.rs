use super::{Failure, UserChannel};
use futures::{FutureExt, Stream, StreamExt};
use std::{collections::HashMap, pin::Pin};
use zbus::{fdo::DBusProxy, names::OwnedUniqueName, Connection, OwnedObjectPath, OwnedVariant, Proxy};

const NM: &str = "org.freedesktop.NetworkManager";
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const WIFI: &str = "802-11-wireless";
const SECURITY: &str = "802-11-wireless-security";
const AGENT_OWNED: u32 = 1;
type Settings = HashMap<String, HashMap<String, OwnedVariant>>;

#[cfg(feature = "secret-service")]
mod agent;
#[cfg(feature = "secret-service")]
pub(super) mod activation;
#[cfg(feature = "secret-service")]
pub use agent::Agent;
#[cfg(feature = "secret-service")]
mod operation;
#[cfg(feature = "secret-service")]
mod ownership;
#[cfg(feature = "secret-service")]
pub use operation::{Target, WifiOperation};

pub struct Profile {
    owner: OwnedUniqueName,
    uuid: String,
    path: OwnedObjectPath,
    ssid: String,
    changes: Pin<Box<dyn Stream<Item = ()> + Send>>,
}

impl Profile {
    /// The UUID and SSID must come from the admitted operation, not the agent request.
    pub async fn bind(
        bus: &Connection,
        provider_uid: u32,
        uuid: &str,
        ssid: &str,
    ) -> Result<Self, Failure> {
        if uuid.is_empty() || ssid.is_empty() {
            return Err(Failure::InvalidArg);
        }
        let unavailable = |_| Failure::ServiceUnavailable;
        let dbus = DBusProxy::new(bus).await.map_err(unavailable)?;
        let owners = dbus.receive_name_owner_changed_with_args(&[(0, NM)]).await.map_err(unavailable)?;
        let owner = dbus.get_name_owner(NM.try_into().unwrap()).await.map_err(|_| Failure::ServiceUnavailable)?;
        if dbus.get_connection_unix_user(owner.clone().into()).await.ok() != Some(provider_uid) {
            return Err(Failure::AuthRequired);
        }
        let settings = Proxy::new(bus, owner.as_str(), SETTINGS, "org.freedesktop.NetworkManager.Settings")
            .await.map_err(unavailable)?;
        let path: OwnedObjectPath = settings.call("GetConnectionByUuid", &(uuid,)).await.map_err(unavailable)?;
        if path.as_str() == "/" {
            return Err(Failure::AuthRequired);
        }
        let profile = Proxy::new_owned(bus.clone(), owner.clone(), path.clone(),
            "org.freedesktop.NetworkManager.Settings.Connection").await.map_err(unavailable)?;
        let updated = profile.receive_signal("Updated").await.map_err(unavailable)?;
        let removed = profile.receive_signal("Removed").await.map_err(unavailable)?;
        let changes = futures::stream::select(owners.map(|_| ()),
            futures::stream::select(updated, removed).map(|_| ()));
        let mut bound = Self {
            owner, uuid: uuid.into(), path, ssid: ssid.into(), changes: Box::pin(changes),
        };
        let data: Settings = profile.call("GetSettings", &()).await.map_err(unavailable)?;
        bound.validate(&data)?;
        if dbus.get_name_owner(NM.try_into().unwrap()).await.ok().as_ref() != Some(&bound.owner) {
            return Err(Failure::AuthRequired);
        }
        bound.unchanged()?;
        Ok(bound)
    }

    fn validate(&self, data: &Settings) -> Result<(), Failure> {
        let field = |group: &str, key: &str| data.get(group)?.get(key);
        let text = |group: &str, key: &str| field(group, key)?.downcast_ref::<&str>().ok();
        if text("connection", "uuid") != Some(self.uuid.as_str())
            || text("connection", "type") != Some(WIFI)
            || field(WIFI, "ssid").and_then(|v| Vec::<u8>::try_from(v.clone()).ok()).as_deref()
                != Some(self.ssid.as_bytes())
            || text(SECURITY, "key-mgmt") != Some("wpa-psk")
            || field(SECURITY, "psk-flags").and_then(|v| v.downcast_ref::<u32>().ok()) != Some(AGENT_OWNED)
        {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }

    fn unchanged(&mut self) -> Result<(), Failure> {
        if self.changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }

    pub fn authorize(
        mut self,
        sender: &zbus::names::UniqueName<'_>,
        path: &zbus::ObjectPath<'_>,
        settings: &Settings,
        mut channel: UserChannel,
    ) -> Result<UserChannel, Failure> {
        if sender.as_str() != self.owner.as_str() || path.as_str() != self.path.as_str() {
            return Err(Failure::AuthRequired);
        }
        self.validate(settings)?;
        self.unchanged()?;
        channel.changes = Box::pin(futures::stream::select(channel.changes, self.changes));
        Ok(channel)
    }
}
