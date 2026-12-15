use super::{Failure, Profile};
use futures::{stream::BoxStream, FutureExt, StreamExt};
use std::collections::HashMap;
use zbus::{names::OwnedUniqueName, Connection, OwnedObjectPath, OwnedVariant, Proxy};

const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const WIFI: u32 = 2;
const DISCONNECTED: u32 = 30;
const DEVICE_ACTIVATED: u32 = 100;
const CONNECTION_ACTIVATING: u32 = 1;
const CONNECTION_ACTIVATED: u32 = 2;
type Fields = HashMap<String, OwnedVariant>;
type Changes = BoxStream<'static, ()>;

pub(in crate::user) struct Verified {
    activation: Activation,
    active: OwnedObjectPath,
    changes: Changes,
}

impl Verified {
    pub(in crate::user) async fn recheck(self) -> Result<Changes, Failure> {
        let updates = self.activation.check(&self.active).await?;
        Ok(futures::stream::select(self.changes, updates).boxed())
    }
}

pub(super) struct Activation {
    bus: Connection,
    owner: OwnedUniqueName,
    device: OwnedObjectPath,
    profile: OwnedObjectPath,
    uuid: String,
}

fn number(fields: &Fields, name: &str) -> Option<u32> {
    fields.get(name)?.downcast_ref::<u32>().ok()
}

fn path(fields: &Fields, name: &str) -> Option<OwnedObjectPath> {
    fields.get(name)?.clone().try_into().ok()
}

impl Activation {
    pub async fn bind(bus: &Connection, profile: &mut Profile, device: OwnedObjectPath)
        -> Result<(Self, super::ownership::Snapshot, Changes), Failure>
    {
        let activation = Self {
            bus: bus.clone(),
            owner: profile.owner.clone(),
            device,
            profile: profile.path.clone(),
            uuid: profile.uuid.clone(),
        };
        let (snapshot, changes) = activation.ownership(true).await?;
        Ok((activation, snapshot, changes))
    }

    pub async fn ownership(&self, before_registration: bool) -> Result<(super::ownership::Snapshot, Changes), Failure> {
        let keys: &'static [&str] = if before_registration {
            &["Interface", "DeviceType", "Managed", "State", "ActiveConnection"]
        } else {
            &["Interface", "DeviceType", "Managed"]
        };
        let (fields, mut changes) = self.device_state(keys).await?;
        if number(&fields, "State") != Some(DISCONNECTED)
            || path(&fields, "ActiveConnection").as_deref().map(|p| p.as_str()) != Some("/")
            || changes.next().now_or_never().is_some()
        {
            return Err(Failure::AuthRequired);
        }
        let iface = fields.get("Interface").and_then(|v| v.downcast_ref::<&str>().ok())
            .filter(|name| !name.is_empty()).ok_or(Failure::AuthRequired)?;
        let (snapshot, ownership) = super::ownership::observe(&self.bus, iface).await?;
        if changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok((snapshot, futures::stream::select(ownership, changes).boxed()))
    }

    async fn snapshot(
        &self,
        path: &OwnedObjectPath,
        interface: &'static str,
        keys: &'static [&'static str],
    ) -> Result<(Fields, Changes), Failure> {
        let unavailable = |_| Failure::ServiceUnavailable;
        let proxy = Proxy::new_owned(self.bus.clone(), self.owner.clone(), path.clone(),
            "org.freedesktop.DBus.Properties").await.map_err(unavailable)?;
        let changes = proxy.receive_signal("PropertiesChanged").await.map_err(unavailable)?
            .filter_map(move |signal| {
                let invalidate = match signal.body().deserialize::<(String, Fields, Vec<String>)>() {
                    Ok((name, changed, removed)) => name == interface
                        && changed.keys().chain(&removed).any(|key| keys.contains(&key.as_str())),
                    Err(_) => true,
                };
                std::future::ready(invalidate.then_some(()))
            }).boxed();
        let fields = proxy.call("GetAll", &(interface,)).await.map_err(unavailable)?;
        Ok((fields, changes))
    }

    async fn device_state(&self, keys: &'static [&'static str]) -> Result<(Fields, Changes), Failure> {
        let (fields, changes) = self.snapshot(&self.device, DEVICE, keys).await?;
        if number(&fields, "DeviceType") != Some(WIFI)
            || fields.get("Managed").and_then(|v| v.downcast_ref::<bool>().ok()) != Some(true)
        {
            return Err(Failure::AuthRequired);
        }
        Ok((fields, changes))
    }

    pub async fn verify(self, active: OwnedObjectPath) -> Result<Verified, Failure> {
        if active.as_str() == "/" {
            return Err(Failure::AuthRequired);
        }
        let unavailable = |_| Failure::ServiceUnavailable;
        let proxy = Proxy::new_owned(self.bus.clone(), self.owner.clone(), active.clone(), ACTIVE)
            .await.map_err(unavailable)?;
        let mut states = proxy.receive_signal("StateChanged").await.map_err(unavailable)?;
        let properties = Proxy::new_owned(self.bus.clone(), self.owner.clone(), active.clone(),
            "org.freedesktop.DBus.Properties").await.map_err(unavailable)?;
        let state: OwnedVariant = properties.call("Get", &(ACTIVE, "State")).await.map_err(unavailable)?;
        let mut state = state.downcast_ref::<u32>().map_err(|_| Failure::AuthRequired)?;
        while state == CONNECTION_ACTIVATING {
            let signal = states.next().await.ok_or(Failure::ServiceUnavailable)?;
            let (next, _) = signal.body().deserialize::<(u32, u32)>().map_err(|_| Failure::AuthRequired)?;
            state = next;
        }
        if state != CONNECTION_ACTIVATED {
            return Err(Failure::AuthRequired);
        }
        let changes = self.check(&active).await?;
        Ok(Verified { activation: self, active, changes })
    }

    async fn check(&self, active: &OwnedObjectPath) -> Result<Changes, Failure> {
        let (connection, updates) = self.snapshot(active, ACTIVE,
            &["Connection", "Uuid", "Devices", "State"]).await?;
        let devices = connection.get("Devices").and_then(|v| Vec::<OwnedObjectPath>::try_from(v.clone()).ok());
        if number(&connection, "State") != Some(CONNECTION_ACTIVATED)
            || path(&connection, "Connection").as_ref() != Some(&self.profile)
            || connection.get("Uuid").and_then(|v| v.downcast_ref::<&str>().ok()) != Some(self.uuid.as_str())
            || devices.as_deref() != Some(std::slice::from_ref(&self.device))
        {
            return Err(Failure::AuthRequired);
        }
        let (device, changes) = self.device_state(
            &["Interface", "DeviceType", "Managed", "State", "ActiveConnection"]).await?;
        if number(&device, "State") != Some(DEVICE_ACTIVATED)
            || path(&device, "ActiveConnection").as_ref() != Some(active)
        {
            return Err(Failure::AuthRequired);
        }
        Ok(futures::stream::select(updates, changes).boxed())
    }
}
