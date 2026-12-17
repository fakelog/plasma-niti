use super::{Failure, Profile};
use futures::{stream::BoxStream, FutureExt, StreamExt};
use std::{collections::HashMap, sync::{Arc, Mutex}};
use zbus::{fdo::DBusProxy, names::OwnedUniqueName, Connection, OwnedObjectPath, OwnedVariant, Proxy};

const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const WIFI: u32 = 2;
const DISCONNECTED: u32 = 30;
const DEVICE_ACTIVATED: u32 = 100;
const CONNECTION_ACTIVATING: u32 = 1;
const CONNECTION_ACTIVATED: u32 = 2;
/// Terminal state of an exact activation receipt: the object exists and is
/// deactivated (Deactivated == 4), which is unambiguous evidence it is gone.
const CONNECTION_DEACTIVATED: u32 = 4;
type Fields = HashMap<String, OwnedVariant>;
type Changes = BoxStream<'static, ()>;

pub(in crate::user) struct Verified {
    activation: Activation,
    profile: Profile,
    ownership: super::ownership::Snapshot,
    active: OwnedObjectPath,
    changes: Changes,
}

impl Verified {
    pub(in crate::user) async fn invalidated(&mut self) {
        self.changes.next().await;
    }

    pub(in crate::user) async fn recheck(&mut self) -> Result<(), Failure> {
        self.activation.epoch().await?;
        self.profile.revalidate(&self.activation.bus).await?;
        let (ownership, mut changes) = super::ownership::observe(&self.activation.bus, &self.activation.iface).await?;
        if ownership != self.ownership {
            return Err(Failure::AuthRequired);
        }
        let mut updates = self.activation.check(&self.active, false).await?;
        if self.changes.next().now_or_never().is_some()
            || changes.next().now_or_never().is_some() || updates.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct Activation {
    bus: Connection,
    owner: OwnedUniqueName,
    pub(super) device: OwnedObjectPath,
    profile: OwnedObjectPath,
    uuid: String,
    iface: String,
    owner_changes: Arc<Mutex<Changes>>,
    selected: Arc<Mutex<Option<OwnedObjectPath>>>,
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
        let iface = profile.iface.clone().ok_or(Failure::AuthRequired)?;
        let dbus = DBusProxy::new(bus).await.map_err(|_| Failure::ServiceUnavailable)?;
        let owners = dbus.receive_name_owner_changed_with_args(&[(0, super::NM)]).await
            .map_err(|_| Failure::ServiceUnavailable)?;
        let manager = Proxy::new_owned(bus.clone(), profile.owner.clone(),
            "/org/freedesktop/NetworkManager", super::NM).await.map_err(|_| Failure::ServiceUnavailable)?;
        let generation = |selected: OwnedObjectPath| {
            let manager = manager.clone();
            async move {
                let signals = manager.receive_all_signals().await.map_err(|_| Failure::ServiceUnavailable)?;
                Ok::<_, Failure>(signals.filter_map(move |signal| {
                    let lost = matches!(signal.header().member().map(|m| m.as_str()), Some("DeviceRemoved" | "DeviceAdded"))
                        && signal.body().deserialize::<OwnedObjectPath>().map_or(true, |path| path == selected);
                    std::future::ready(lost.then_some(()))
                }))
            }
        };
        // Cleanup outlives both the grant and the stream consumed by the agent.
        let epoch = futures::stream::select(owners.map(|_| ()), generation(device.clone()).await?);
        let watched = std::mem::replace(&mut profile.changes, futures::stream::empty().boxed());
        profile.changes = futures::stream::select(watched, generation(device.clone()).await?).boxed();
        let activation = Self {
            bus: bus.clone(),
            owner: profile.owner.clone(),
            device,
            profile: profile.path.clone(),
            uuid: profile.uuid.clone(),
            iface,
            owner_changes: Arc::new(Mutex::new(epoch.boxed())),
            selected: Arc::new(Mutex::new(None)),
        };
        let (snapshot, changes) = activation.ownership(true).await?;
        Ok((activation, snapshot, changes))
    }

    async fn epoch(&self) -> Result<(), Failure> {
        let bus = DBusProxy::new(&self.bus).await.map_err(|_| Failure::ServiceUnavailable)?;
        let name = bus.get_name_owner(super::NM.try_into().unwrap()).await
            .map_err(|_| Failure::ServiceUnavailable)?;
        if name != self.owner {
            *self.owner_changes.lock().unwrap() = futures::stream::empty().boxed();
            return Err(Failure::AuthRequired);
        }
        self.epoch_stable()
    }

    /// The ownership epoch must be stable across an observation: any queued
    /// owner or device-path change event that arrived during the snapshot
    /// voids the evidence (a settled device or a reused path cannot be
    /// mistaken for the resolved receipt).
    fn epoch_stable(&self) -> Result<(), Failure> {
        let mut changes = self.owner_changes.lock().unwrap();
        if changes.next().now_or_never().is_some() {
            *changes = futures::stream::empty().boxed();
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }

    /// Read the exact receipt's fields, distinguishing authoritative absence
    /// (the object path no longer resolves) from a transient GetAll failure
    /// (no evidence) and a terminal Deactivated receipt (unambiguous).
    async fn receipt_snapshot(&self, active: &OwnedObjectPath) -> Result<Option<Fields>, Failure> {
        let unavailable = |_| Failure::ServiceUnavailable;
        let proxy = Proxy::new_owned(self.bus.clone(), self.owner.clone(), active.clone(),
            "org.freedesktop.DBus.Properties").await.map_err(unavailable)?;
        match proxy.call("GetAll", &(ACTIVE,)).await {
            Ok(fields) => Ok(Some(fields)),
            Err(zbus::Error::FDO(fdo)) if matches!(*fdo, zbus::fdo::Error::UnknownObject(_)) => Ok(None),
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.DBus.Error.UnknownObject" => Ok(None),
            Err(_) => Err(Failure::ServiceUnavailable),
        }
    }

    pub(super) async fn same_bus(&self, other: &Connection) -> Result<(), Failure> {
        if self.bus.server_guid() != other.server_guid() || self.bus.unique_name() == other.unique_name() {
            return Err(Failure::AuthRequired);
        }
        self.epoch().await
    }

    pub(super) async fn transition(&self) -> Result<Changes, Failure> {
        let proxy = Proxy::new_owned(self.bus.clone(), self.owner.clone(), self.device.clone(),
            "org.freedesktop.DBus.Properties").await.map_err(|_| Failure::ServiceUnavailable)?;
        let selected = self.selected.clone();
        let updates = proxy.receive_signal("PropertiesChanged").await.map_err(|_| Failure::ServiceUnavailable)?
            .filter_map(move |signal| {
                let invalid = signal.body().deserialize::<(String, Fields, Vec<String>)>()
                    .map_or(true, |(iface, changed, removed)| {
                        if iface != DEVICE { return false; }
                        if removed.iter().any(|name| matches!(name.as_str(), "State" | "ActiveConnection"))
                            || (changed.contains_key("State") && !matches!(number(&changed, "State"), Some(40 | 50 | 60 | 70 | 80 | 90 | 100))) {
                            return true;
                        }
                        if !changed.contains_key("ActiveConnection") { return false; }
                        let Some(active) = path(&changed, "ActiveConnection") else { return true };
                        active.as_str() == "/" || *selected.lock().unwrap().get_or_insert_with(|| active.clone()) != active
                    });
                std::future::ready(invalid.then_some(()))
            });
        let device = Proxy::new_owned(self.bus.clone(), self.owner.clone(), self.device.clone(), DEVICE)
            .await.map_err(|_| Failure::ServiceUnavailable)?;
        let states = device.receive_signal("StateChanged").await.map_err(|_| Failure::ServiceUnavailable)?
            .filter_map(|signal| {
                let invalid = !matches!(signal.body().deserialize::<(u32, u32, u32)>(), Ok((40 | 50 | 60 | 70 | 80 | 90 | 100, _, _)));
                std::future::ready(invalid.then_some(()))
            });
        Ok(futures::stream::select(updates, states).boxed())
    }

    pub async fn ownership(&self, before_registration: bool) -> Result<(super::ownership::Snapshot, Changes), Failure> {
        let state_changes = if before_registration {
            let device = Proxy::new_owned(self.bus.clone(), self.owner.clone(), self.device.clone(), DEVICE)
                .await.map_err(|_| Failure::ServiceUnavailable)?;
            device.receive_signal("StateChanged").await.map_err(|_| Failure::ServiceUnavailable)?.map(|_| ()).boxed()
        } else {
            futures::stream::pending().boxed()
        };
        let keys: &'static [&str] = if before_registration {
            &["Interface", "DeviceType", "Managed", "State", "ActiveConnection"]
        } else {
            &["Interface", "DeviceType", "Managed"]
        };
        let (fields, changes) = self.device_state(keys).await?;
        let mut changes = futures::stream::select(state_changes, changes);
        if number(&fields, "State") != Some(DISCONNECTED)
            || path(&fields, "ActiveConnection").as_deref().map(|p| p.as_str()) != Some("/")
            || changes.next().now_or_never().is_some()
        {
            return Err(Failure::AuthRequired);
        }
        let iface = fields.get("Interface").and_then(|v| v.downcast_ref::<&str>().ok())
            .filter(|name| !name.is_empty()).ok_or(Failure::AuthRequired)?;
        if iface != self.iface {
            return Err(Failure::AuthRequired);
        }
        let (snapshot, ownership) = super::ownership::observe(&self.bus, &self.iface).await?;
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

    pub async fn verify(self, active: OwnedObjectPath, profile: Profile, ownership: super::ownership::Snapshot)
        -> Result<Verified, Failure>
    {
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
        let states = states.filter_map(|signal| {
            let invalid = !matches!(signal.body().deserialize::<(u32, u32)>(), Ok((CONNECTION_ACTIVATED, _)));
            std::future::ready(invalid.then_some(()))
        });
        let changes = futures::stream::select(states, self.check(&active, false).await?).boxed();
        Ok(Verified { activation: self, profile, ownership, active, changes })
    }

    fn original(&self, connection: &Fields) -> bool {
        let devices = connection.get("Devices").and_then(|v| Vec::<OwnedObjectPath>::try_from(v.clone()).ok());
        path(connection, "Connection").as_ref() == Some(&self.profile)
            && connection.get("Uuid").and_then(|v| v.downcast_ref::<&str>().ok()) == Some(self.uuid.as_str())
            && devices.as_deref() == Some(std::slice::from_ref(&self.device))
    }

    pub(super) async fn receipt(&self, active: &OwnedObjectPath,
                                 initial: &super::ownership::Snapshot) -> Result<Changes, Failure> {
        if active.as_str() == "/" || self.selected.lock().unwrap().get_or_insert_with(|| active.clone()) != active {
            return Err(Failure::AuthRequired);
        }
        let proxy = Proxy::new_owned(self.bus.clone(), self.owner.clone(), active.clone(), ACTIVE)
            .await.map_err(|_| Failure::ServiceUnavailable)?;
        let states = proxy.receive_signal("StateChanged").await.map_err(|_| Failure::ServiceUnavailable)?
            .filter_map(|signal| {
                let invalid = !matches!(signal.body().deserialize::<(u32, u32)>(), Ok((1 | 2, _)));
                std::future::ready(invalid.then_some(()))
            });
        let mut identity = futures::stream::select(states, self.check(active, true).await?).boxed();
        self.epoch().await?;
        let (snapshot, mut changes) = super::ownership::observe(&self.bus, &self.iface).await?;
        if snapshot != *initial || changes.next().now_or_never().is_some()
            || identity.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok(futures::stream::select(identity, changes).boxed())
    }

    pub(super) async fn revalidate(&self, profile: &mut Profile, active: &OwnedObjectPath) -> Result<(), Failure> {
        profile.revalidate(&self.bus).await?;
        let mut changes = self.check(active, true).await?;
        self.epoch().await?;
        if changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }

    async fn check(&self, active: &OwnedObjectPath, activating: bool) -> Result<Changes, Failure> {
        let fields: &'static [&str] = if activating { &["Connection", "Uuid", "Devices"] }
            else { &["Connection", "Uuid", "Devices", "State"] };
        let (connection, updates) = self.snapshot(active, ACTIVE,
            fields).await?;
        let state = number(&connection, "State");
        if !self.original(&connection) || !(state == Some(CONNECTION_ACTIVATED)
            || (activating && state == Some(CONNECTION_ACTIVATING)))
        {
            return Err(Failure::AuthRequired);
        }
        let keys: &'static [&str] = if activating { &["Interface", "DeviceType", "Managed", "ActiveConnection"] }
            else { &["Interface", "DeviceType", "Managed", "State", "ActiveConnection"] };
        let (device, changes) = self.device_state(keys).await?;
        if device.get("Interface").and_then(|v| v.downcast_ref::<&str>().ok()) != Some(self.iface.as_str())
            || !(number(&device, "State") == Some(DEVICE_ACTIVATED)
                || (activating && matches!(number(&device, "State"), Some(40 | 50 | 60 | 70 | 80 | 90))))
            || path(&device, "ActiveConnection").as_ref() != Some(active)
        {
            return Err(Failure::AuthRequired);
        }
        Ok(futures::stream::select(updates, changes).boxed())
    }

    /// Reconcile an unknown reply without turning an observed path into a
    /// deactivation capability. Pin the first matching activation until both
    /// that object is terminal and this same device is disconnected.
    pub(super) async fn settled_disconnected(
        &self,
        observed: &mut Option<OwnedObjectPath>,
    ) -> Result<bool, Failure> {
        self.epoch().await?;
        let (fields, mut changes) = self.device_state(
            &["Interface", "DeviceType", "Managed", "State", "ActiveConnection"],
        ).await?;
        if fields.get("Interface").and_then(|v| v.downcast_ref::<&str>().ok()) != Some(self.iface.as_str()) {
            return Err(Failure::ServiceUnavailable);
        }
        let active = path(&fields, "ActiveConnection").ok_or(Failure::ServiceUnavailable)?;
        let state = number(&fields, "State");
        if let Some(candidate) = observed.as_ref() {
            if state != Some(DISCONNECTED) || active.as_str() != "/" {
                return Ok(false);
            }
            let terminal = match self.receipt_snapshot(candidate).await? {
                None => true,
                Some(connection) => self.original(&connection)
                    && number(&connection, "State") == Some(CONNECTION_DEACTIVATED),
            };
            self.epoch().await?;
            return Ok(terminal && changes.next().now_or_never().is_none());
        }
        if active.as_str() == "/"
            || !matches!(state, Some(40 | 50 | 60 | 70 | 80 | 90 | DEVICE_ACTIVATED))
        {
            return Ok(false);
        }
        let (connection, mut updated) = self.snapshot(
            &active, ACTIVE, &["Connection", "Uuid", "Devices", "State"],
        ).await?;
        self.epoch().await?;
        if self.original(&connection)
            && matches!(number(&connection, "State"), Some(CONNECTION_ACTIVATING | CONNECTION_ACTIVATED))
            && changes.next().now_or_never().is_none()
            && updated.next().now_or_never().is_none()
        {
            *observed = Some(active);
        }
        Ok(false)
    }

    pub(super) async fn cleanup_events(
        &self,
        receipt: Option<OwnedObjectPath>,
    ) -> Result<Changes, Failure> {
        let rule = zbus::MatchRule::builder().msg_type(zbus::message::Type::Signal)
            .sender(self.owner.clone()).build().map_err(|_| Failure::ServiceUnavailable)?;
        let events = zbus::MessageStream::for_match_rule(rule, &self.bus, None).await
            .map_err(|_| Failure::ServiceUnavailable)?;
        let device = self.device.clone();
        let owner = self.owner.clone();
        Ok(events.filter_map(move |event| {
            std::future::ready(event.ok().and_then(|signal| {
                let header = signal.header();
                if header.sender().map(|s| s.as_str()) != Some(owner.as_str()) {
                    return None;
                }
                let path = header.path()?.as_str();
                if receipt.as_ref().is_some_and(|active| active.as_str() == path)
                    && header.interface()?.as_str() == ACTIVE && header.member()?.as_str() == "StateChanged"
                {
                    return Some(());
                }
                if path != device.as_str() {
                    return None;
                }
                match (header.interface()?.as_str(), header.member()?.as_str()) {
                    (DEVICE, "StateChanged")
                    | ("org.freedesktop.DBus.Properties", "PropertiesChanged") => Some(()),
                    _ => None,
                }
            }))
        }).boxed())
    }

    /// Both the bound device and the exact receipt must agree. A replacement
    /// on the device does not prove disappearance of the original receipt.
    pub(super) async fn receipt_absent(&self, active: &OwnedObjectPath) -> Result<bool, Failure> {
        self.epoch().await?;
        let (device, mut changed) = self.device_state(
            &["Interface", "DeviceType", "Managed", "ActiveConnection"],
        ).await?;
        if device.get("Interface").and_then(|v| v.downcast_ref::<&str>().ok()) != Some(self.iface.as_str()) {
            return Err(Failure::ServiceUnavailable);
        }
        let selected = path(&device, "ActiveConnection").ok_or(Failure::ServiceUnavailable)?;
        if selected == *active {
            return Ok(false);
        }
        let absent = match self.receipt_snapshot(active).await? {
            None => true,
            Some(fields) => number(&fields, "State") == Some(CONNECTION_DEACTIVATED),
        };
        self.epoch().await?;
        if changed.next().now_or_never().is_some() {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(absent)
    }

    pub(super) async fn cleanup(&self, active: &OwnedObjectPath, sent: &mut bool) -> Result<(), Failure> {
        if self.receipt_absent(active).await? {
            return Ok(());
        }
        if *sent {
            return Err(Failure::ServiceUnavailable);
        }
        let (device, mut changed) = self.device_state(&["Interface", "DeviceType", "Managed"]).await?;
        let (connection, mut updated) = self.snapshot(
            active, ACTIVE, &["Connection", "Uuid", "Devices", "State"],
        ).await?;
        if device.get("Interface").and_then(|v| v.downcast_ref::<&str>().ok()) != Some(self.iface.as_str())
            || !self.original(&connection)
            || !matches!(number(&connection, "State"), Some(CONNECTION_ACTIVATING | CONNECTION_ACTIVATED))
        {
            return Err(Failure::ServiceUnavailable);
        }
        let nm = Proxy::new(&self.bus, self.owner.as_str(), "/org/freedesktop/NetworkManager", super::NM)
            .await.map_err(|_| Failure::ServiceUnavailable)?;
        self.epoch().await?;
        if changed.next().now_or_never().is_some() || updated.next().now_or_never().is_some() {
            return Err(Failure::ServiceUnavailable);
        }
        // Address only the original receipt. Even a definitive reply suppresses
        // retries without proving that the provider has finished deactivation.
        *sent = true;
        match nm.call::<_, _, ()>("DeactivateConnection", &(active,)).await {
            Ok(()) => (),
            Err(zbus::Error::MethodError(name, _, _)) if matches!(name.as_str(),
                "org.freedesktop.NetworkManager.Device.NotActive"
                | "org.freedesktop.NetworkManager.Error.NotActive"
                | "org.freedesktop.NetworkManager.Error.InvalidConnection"
            ) => (),
            Err(_) => *sent = false,
        }
        if self.receipt_absent(active).await? {
            Ok(())
        } else {
            Err(Failure::ServiceUnavailable)
        }
    }
}
