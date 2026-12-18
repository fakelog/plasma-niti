//! NetworkManager adapter for the Wi-Fi provider boundary. Read-only except for
//! the explicit disconnect; no secret ever crosses this module.

use super::provider::{DisconnectFailure, LinkState, NetworkProvider, Ownership, WifiTarget};
use async_trait::async_trait;
use futures::StreamExt;
use niti_core::ApiError;
use std::collections::HashMap;
use zbus::{
    fdo::DBusProxy, names::OwnedUniqueName, Connection, OwnedObjectPath, OwnedVariant, Proxy,
};

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";
const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const WIFI_DEVICE: u32 = 2;
const DEVICE_DISCONNECTED: u32 = 30;
const DEVICE_ACTIVATED: u32 = 100;
const ACTIVE_CONNECTION_ACTIVATED: u32 = 2;
const ACTIVE_CONNECTION: &str = "org.freedesktop.NetworkManager.Connection.Active";
const SECURITY: &str = "802-11-wireless-security";
// Activation object life cycle states. Only a gone or fully deactivated
// activation object is terminal proof; a settled device observation is not.
const ACTIVE_CONNECTION_DEACTIVATED: u32 = 4;
type Settings = HashMap<String, HashMap<String, OwnedVariant>>;

fn unavailable(_: zbus::Error) -> ApiError {
    ApiError::ServiceUnavailable
}

fn object_gone(err: &zbus::Error) -> bool {
    match err {
        zbus::Error::MethodError(name, _, _) => matches!(
            name.as_str(),
            "org.freedesktop.DBus.Error.UnknownObject"
        ),
        zbus::Error::FDO(err) => matches!(
            &**err,
            zbus::fdo::Error::UnknownObject(_)
        ),
        _ => false,
    }
}

async fn provider_updates(
    connection: &Connection,
    owner: &OwnedUniqueName,
) -> Result<futures::stream::BoxStream<'static, ()>, ApiError> {
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(owner.clone())
        .build()
        .map_err(unavailable)?;
    let signals = zbus::MessageStream::for_match_rule(rule, connection, None)
        .await
        .map_err(unavailable)?;
    let updates = signals.filter_map(|event| {
        let relevant = event.is_ok_and(|message| {
            matches!(
                message.header().member().map(|m| m.as_str()),
                Some(
                    "PropertiesChanged"
                        | "StateChanged"
                        | "InterfacesAdded"
                        | "InterfacesRemoved"
                        | "InterfaceAdded"
                        | "InterfaceRemoved"
                        | "LinkNew"
                        | "LinkRemoved"
                        | "DeviceAdded"
                        | "DeviceRemoved"
                        | "NewConnection"
                        | "Updated"
                        | "Removed"
                )
            )
        });
        std::future::ready(relevant.then_some(()))
    });
    Ok(updates.boxed())
}

async fn watch_properties(
    watch: &Ownership,
    proxy: &Proxy<'static>,
    interface: &'static str,
    keys: &'static [&'static str],
) -> Result<(), ApiError> {
    let updates = proxy
        .receive_signal("PropertiesChanged")
        .await
        .map_err(unavailable)?;
    watch.watch(
        updates
            .filter_map(move |message| {
                type Update = (String, HashMap<String, OwnedVariant>, Vec<String>);
                let invalid = match message.body().deserialize::<Update>() {
                    Ok((name, values, removed)) => {
                        name == interface
                            && values
                                .keys()
                                .chain(&removed)
                                .any(|k| keys.contains(&k.as_str()))
                    }
                    Err(_) => true,
                };
                std::future::ready(invalid.then_some(()))
            })
            .boxed(),
    );
    Ok(())
}

async fn watch_signals(
    watch: &Ownership,
    proxy: &Proxy<'static>,
    signals: &[&'static str],
) -> Result<(), ApiError> {
    for &signal in signals {
        watch.watch(
            proxy
                .receive_signal(signal)
                .await
                .map_err(unavailable)?
                .map(|_| ())
                .boxed(),
        );
    }
    Ok(())
}

pub struct NetworkManager {
    bus: Connection,
}

async fn owner(
    bus: &DBusProxy<'_>,
    name: &'static str,
) -> Result<Option<OwnedUniqueName>, ApiError> {
    if !bus
        .name_has_owner(name.try_into().unwrap())
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?
    {
        return Ok(None);
    }
    bus.get_name_owner(name.try_into().unwrap())
        .await
        .map(Some)
        .map_err(|_| ApiError::ServiceUnavailable)
}

impl NetworkManager {
    pub fn new(bus: Connection) -> Self {
        Self { bus }
    }

    /// ADR 0008: NetworkManager exclusively owns the interface right now.
    async fn exclusive_owner(&self, link: &str) -> Result<(OwnedUniqueName, Ownership), ApiError> {
        let (nm, mut watch) = self.watch_owner().await?;
        let (snapshot, changes) =
            niti_secrets::user::network_manager::ownership::observe(&self.bus, link)
                .await
                .map_err(|failure| match failure {
                    niti_secrets::Failure::AuthRequired => ApiError::Conflict,
                    other => super::failure_error(other),
                })?;
        watch.snapshot = Some(snapshot);
        watch.watch(changes);
        watch.check()?;
        Ok((nm, watch))
    }

    async fn watch_owner(&self) -> Result<(OwnedUniqueName, Ownership), ApiError> {
        let bus = DBusProxy::new(&self.bus)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let watch = Ownership::default();
        let changes = bus
            .receive_name_owner_changed_with_args(&[(0, NM)])
            .await
            .map_err(unavailable)?;
        watch.watch(changes.map(|_| ()).boxed());
        let nm = owner(&bus, NM).await?.ok_or(ApiError::ServiceUnavailable)?;
        watch.check()?;
        Ok((nm, watch))
    }

    /// Exact pre-dispatch binding for one persisted activation, observed on a
    /// temporary watch so a normal deactivation cannot invalidate the stable
    /// ownership held through the commit.
    ///
    /// Re-validates bus/unique owner, exclusive device, the profile binding
    /// (exact SSID bytes/interface/UUID) and the live exact receipt. Mismatch
    /// fails closed as `Conflict` without dispatch; provider errors keep their
    /// public classification (`NotFound`, `Conflict`, `ServiceUnavailable`).
    async fn disconnect_binding(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<(), DisconnectFailure> {
        let (nm, watch) = self.exclusive_owner(&target.interface).await?;
        if nm != target.nm_owner || watch.snapshot != target.ownership.snapshot {
            return Err(DisconnectFailure::Refused(ApiError::Conflict));
        }
        if self.device(&nm, &target.interface, &watch).await? != target.device {
            return Err(DisconnectFailure::Refused(ApiError::Conflict));
        }
        let profile = Proxy::new_owned(self.bus.clone(), nm.clone(), target.profile.clone(), CONNECTION)
            .await
            .map_err(unavailable)?;
        watch_signals(&watch, &profile, &["Updated", "Removed"]).await?;
        let data: Settings = match profile.call("GetSettings", &()).await {
            Ok(data) => data,
            Err(error) if object_gone(&error) => {
                return Err(DisconnectFailure::Refused(ApiError::NotFound));
            }
            Err(_) => return Err(DisconnectFailure::Refused(ApiError::ServiceUnavailable)),
        };
        if is_psk_profile(&data, &target.ssid, &target.interface).as_deref() != Some(target.uuid.as_str()) {
            return Err(DisconnectFailure::Refused(ApiError::Conflict));
        }
        if self.settled_active(&nm, &target.device, &watch).await? != Some(receipt.clone()) {
            return Err(DisconnectFailure::Refused(ApiError::Conflict));
        }
        if !self.receipt_active(&nm, &watch, target, receipt).await? {
            return Err(DisconnectFailure::Refused(ApiError::Conflict));
        }
        watch.check()?;
        Ok(())
    }

    /// Fresh down evidence for the persisted receipt: the exclusive device
    /// settled down and the exact receipt is terminal or gone. The watches are
    /// installed on the retained `target.ownership`, so a device or receipt
    /// change during the caller's journal wait invalidates the commit;
    /// `Ok(true)` only confirms the state and never dispatches.
    async fn settled_disconnect(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError> {
        let (nm, watch) = self.exclusive_owner(&target.interface).await?;
        if nm != target.nm_owner
            || watch.snapshot != target.ownership.snapshot
            || self.device(&nm, &target.interface, &watch).await? != target.device
        {
            return Ok(false);
        }
        // The device must have settled down (State 30, no active connection).
        if self.settled_active(&nm, &target.device, &target.ownership).await?.is_some() {
            return Ok(false);
        }
        // The exact receipt must be terminal or gone, never a live activation.
        if self.receipt_active(&nm, &target.ownership, target, receipt).await? {
            return Ok(false);
        }
        if watch.snapshot != target.ownership.snapshot {
            return Ok(false);
        }
        watch.check()?;
        target.ownership.check()?;
        Ok(true)
    }

    async fn property(
        &self,
        nm: &OwnedUniqueName,
        path: &OwnedObjectPath,
        interface: &'static str,
        name: &str,
    ) -> Result<OwnedVariant, ApiError> {
        let props = Proxy::new_owned(self.bus.clone(), nm.clone(), path.clone(), PROPERTIES)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        props
            .call("Get", &(interface, name))
            .await
            .map_err(|_| ApiError::ServiceUnavailable)
    }

    async fn device(
        &self,
        nm: &OwnedUniqueName,
        link: &str,
        watch: &Ownership,
    ) -> Result<OwnedObjectPath, ApiError> {
        let manager = Proxy::new_owned(self.bus.clone(), nm.clone(), NM_PATH, NM)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        watch_signals(watch, &manager, &["DeviceAdded", "DeviceRemoved"]).await?;
        let devices: Vec<OwnedObjectPath> = manager
            .call("GetDevices", &())
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let mut matching = None;
        for path in devices {
            let props = Proxy::new_owned(self.bus.clone(), nm.clone(), path.clone(), PROPERTIES)
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            watch_properties(
                watch,
                &props,
                DEVICE,
                &["Interface", "DeviceType", "Managed"],
            )
            .await?;
            let iface: OwnedVariant = props
                .call("Get", &(DEVICE, "Interface"))
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            if iface
                .downcast_ref::<&str>()
                .map_err(|_| ApiError::ServiceUnavailable)?
                == link
            {
                let kind: OwnedVariant = props
                    .call("Get", &(DEVICE, "DeviceType"))
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                let managed: OwnedVariant = props
                    .call("Get", &(DEVICE, "Managed"))
                    .await
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                if kind.downcast_ref::<u32>().ok() != Some(WIFI_DEVICE)
                    || managed.downcast_ref::<bool>().ok() != Some(true)
                {
                    return Err(ApiError::Conflict);
                }
                if path.as_str() == "/" || matching.replace(path).is_some() {
                    return Err(ApiError::Conflict);
                }
            }
        }
        watch.check()?;
        matching.ok_or(ApiError::NotFound)
    }

    async fn settled_active(
        &self,
        nm: &OwnedUniqueName,
        device: &OwnedObjectPath,
        watch: &Ownership,
    ) -> Result<Option<OwnedObjectPath>, ApiError> {
        let props = Proxy::new_owned(self.bus.clone(), nm.clone(), device.clone(), PROPERTIES)
            .await
            .map_err(unavailable)?;
        watch_properties(watch, &props, DEVICE, &["State", "ActiveConnection"]).await?;
        let state = self.property(nm, device, DEVICE, "State").await?;
        let active = self
            .property(nm, device, DEVICE, "ActiveConnection")
            .await?;
        let active = OwnedObjectPath::try_from(active).map_err(|_| ApiError::ServiceUnavailable)?;
        watch.check()?;
        match state.downcast_ref::<u32>().ok() {
            Some(DEVICE_DISCONNECTED) if active.as_str() == "/" => Ok(None),
            Some(DEVICE_ACTIVATED) if active.as_str() != "/" => Ok(Some(active)),
            _ => Err(ApiError::ServiceUnavailable),
        }
    }

    /// Return true only for a live, activated object matching this target.
    /// False requires a terminal state or an absent object.
    async fn receipt_active(
        &self,
        nm: &OwnedUniqueName,
        watch: &Ownership,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError> {
        if receipt.as_str() == "/" {
            return Err(ApiError::ServiceUnavailable);
        }
        // The Properties interface is the only one that answers Get; the
        // ACTIVE_CONNECTION proxy has no Get and answering UnknownMethod
        // must not be misread as an absent object (object_gone is
        // UnknownObject-only).
        let active = match Proxy::new_owned(
            self.bus.clone(),
            nm.clone(),
            receipt.clone(),
            ACTIVE_CONNECTION,
        )
        .await
        {
            Ok(proxy) => proxy,
            Err(error) if object_gone(&error) => {
                watch.check()?;
                return Ok(false);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        };
        if let Err(error) = watch_signals(&watch, &active, &["StateChanged"]).await {
            return Err(error);
        }
        let props = match Proxy::new_owned(
            self.bus.clone(),
            nm.clone(),
            receipt.clone(),
            PROPERTIES,
        )
        .await
        {
            Ok(props) => props,
            Err(error) if object_gone(&error) => {
                watch.check()?;
                return Ok(false);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        };
        if let Err(error) = watch_properties(
            &watch,
            &props,
            ACTIVE_CONNECTION,
            &["State", "Connection", "Uuid", "Devices"],
        )
        .await
        {
            return Err(error);
        }
        let state: Result<OwnedVariant, zbus::Error> =
            props.call("Get", &(ACTIVE_CONNECTION, "State")).await;
        match &state {
            Ok(value) => match value.downcast_ref::<u32>().ok() {
                Some(ACTIVE_CONNECTION_DEACTIVATED) => {
                    watch.check()?;
                    return Ok(false);
                }
                Some(ACTIVE_CONNECTION_ACTIVATED) => {}
                _ => return Err(ApiError::ServiceUnavailable),
            },
            Err(error) if object_gone(error) => {
                watch.check()?;
                return Ok(false);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        }
        let connection: Result<OwnedVariant, zbus::Error> =
            props.call("Get", &(ACTIVE_CONNECTION, "Connection")).await;
        let uuid: Result<OwnedVariant, zbus::Error> =
            props.call("Get", &(ACTIVE_CONNECTION, "Uuid")).await;
        let devices: Result<OwnedVariant, zbus::Error> =
            props.call("Get", &(ACTIVE_CONNECTION, "Devices")).await;
        let connection = match connection {
            Ok(value) => OwnedObjectPath::try_from(value).ok(),
            Err(error) if object_gone(&error) => {
                watch.check()?;
                return Ok(false);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        };
        let uuid = match uuid {
            Ok(value) => value.downcast_ref::<&str>().map(str::to_owned).ok(),
            Err(error) if object_gone(&error) => {
                watch.check()?;
                return Ok(false);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        };
        let devices = match devices {
            Ok(value) => Vec::<OwnedObjectPath>::try_from(value).ok(),
            Err(error) if object_gone(&error) => {
                watch.check()?;
                return Ok(false);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        };
        watch.check()?;
        if connection.as_ref() != Some(&target.profile)
            || uuid.as_deref() != Some(target.uuid.as_str())
            || devices.as_deref() != Some(std::slice::from_ref(&target.device))
        {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(true)
    }
}

#[async_trait]
impl NetworkProvider for NetworkManager {
    async fn psk_profile(&self, link: &str, ssid: &str) -> Result<WifiTarget, ApiError> {
        let (nm, ownership) = self.exclusive_owner(link).await?;
        let device = self.device(&nm, link, &ownership).await?;
        let props = Proxy::new_owned(self.bus.clone(), nm.clone(), device.clone(), PROPERTIES)
            .await
            .map_err(unavailable)?;
        watch_properties(&ownership, &props, DEVICE, &["AvailableConnections"]).await?;
        let available = self
            .property(&nm, &device, DEVICE, "AvailableConnections")
            .await?;
        let available = Vec::<OwnedObjectPath>::try_from(available)
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let settings = Proxy::new_owned(self.bus.clone(), nm.clone(), SETTINGS, SETTINGS_IFACE)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        watch_signals(
            &ownership,
            &settings,
            &["NewConnection", "ConnectionRemoved"],
        )
        .await?;
        let paths: Vec<OwnedObjectPath> = settings
            .call("ListConnections", &())
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let mut matches = Vec::new();
        for path in paths.into_iter().filter(|path| available.contains(path)) {
            let proxy = Proxy::new_owned(self.bus.clone(), nm.clone(), path.clone(), CONNECTION)
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            watch_signals(&ownership, &proxy, &["Updated", "Removed"]).await?;
            let data: Settings = proxy
                .call("GetSettings", &())
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            if let Some(uuid) = is_psk_profile(&data, ssid, link) {
                matches.push((uuid, path));
            }
        }
        ownership.check()?;
        match matches.len() {
            0 => Err(ApiError::NotFound),
            1 => {
                let (uuid, profile) = matches.remove(0);
                if profile.as_str() == "/" {
                    return Err(ApiError::ServiceUnavailable);
                }
                Ok(WifiTarget {
                    bus_id: self.bus.server_guid().to_string(),
                    nm_owner: nm,
                    uuid,
                    profile,
                    device,
                    interface: link.to_owned(),
                    ssid: ssid.to_owned(),
                    ownership,
                })
            }
            _ => Err(ApiError::Conflict),
        }
    }

    async fn confirm_active(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError> {
        target.ownership.check()?;
        if receipt.as_str() == "/" {
            return Ok(false);
        }
        let nm = &target.nm_owner;
        let active_proxy = Proxy::new_owned(
            self.bus.clone(),
            nm.clone(),
            receipt.clone(),
            ACTIVE_CONNECTION,
        )
        .await
        .map_err(unavailable)?;
        watch_signals(&target.ownership, &active_proxy, &["StateChanged"]).await?;
        for (path, interface, keys) in [
            (&target.device, DEVICE, &["State", "ActiveConnection"][..]),
            (
                receipt,
                ACTIVE_CONNECTION,
                &["State", "Connection", "Uuid", "Devices"][..],
            ),
        ] {
            let props = Proxy::new_owned(self.bus.clone(), nm.clone(), path.clone(), PROPERTIES)
                .await
                .map_err(unavailable)?;
            watch_properties(&target.ownership, &props, interface, keys).await?;
        }
        let current = self.psk_profile(&target.interface, &target.ssid).await?;
        if current.nm_owner != *nm
            || current.device != target.device
            || current.profile != target.profile
            || current.uuid != target.uuid
            || current.ownership.snapshot != target.ownership.snapshot
        {
            return Ok(false);
        }
        let state = self.property(nm, &target.device, DEVICE, "State").await?;
        if state.downcast_ref::<u32>().ok() != Some(DEVICE_ACTIVATED) {
            return Ok(false);
        }
        let active = self
            .property(nm, &target.device, DEVICE, "ActiveConnection")
            .await?;
        let Ok(active) = OwnedObjectPath::try_from(active) else {
            return Ok(false);
        };
        if &active != receipt {
            return Ok(false);
        }
        let connection = self
            .property(nm, receipt, ACTIVE_CONNECTION, "Connection")
            .await?;
        let uuid = self
            .property(nm, receipt, ACTIVE_CONNECTION, "Uuid")
            .await?;
        let devices = self
            .property(nm, receipt, ACTIVE_CONNECTION, "Devices")
            .await?;
        let state = self
            .property(nm, receipt, ACTIVE_CONNECTION, "State")
            .await?;
        let connection = OwnedObjectPath::try_from(connection).ok();
        let devices = Vec::<OwnedObjectPath>::try_from(devices).ok();
        target.ownership.check()?;
        Ok(
            state.downcast_ref::<u32>().ok() == Some(ACTIVE_CONNECTION_ACTIVATED)
                && connection.as_ref() == Some(&target.profile)
                && uuid.downcast_ref::<&str>().ok() == Some(target.uuid.as_str())
                && devices.as_deref() == Some(std::slice::from_ref(&target.device)),
        )
    }

    async fn confirm_cleanup(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<(), ApiError> {
        let (nm, watch) = self.watch_owner().await?;
        if nm != target.nm_owner
            || self.device(&nm, &target.interface, &watch).await? != target.device
        {
            return Err(ApiError::ServiceUnavailable);
        }
        let current = self.settled_active(&nm, &target.device, &watch).await?;
        if current.as_ref() == Some(receipt)
            || self.receipt_active(&nm, &watch, target, receipt).await?
        {
            return Err(ApiError::ServiceUnavailable);
        }
        watch.check()
    }

    async fn settled_cleanup(
        &self,
        target: &WifiTarget,
        receipt: Option<&OwnedObjectPath>,
    ) -> Result<(), ApiError> {
        if let Some(receipt) = receipt {
            return self.confirm_cleanup(target, receipt).await;
        }
        let (nm, watch) = self.watch_owner().await?;
        if nm != target.nm_owner
            || self.device(&nm, &target.interface, &watch).await? != target.device
        {
            return Err(ApiError::ServiceUnavailable);
        }
        self.settled_active(&nm, &target.device, &watch)
            .await
            .map(|_| ())
    }

    async fn confirm_disconnected(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError> {
        self.settled_disconnect(target, receipt).await
    }

    async fn disconnect(&self, target: &WifiTarget, receipt: &OwnedObjectPath) -> Result<(), DisconnectFailure> {
        if receipt.as_str() == "/" {
            return Err(DisconnectFailure::Refused(ApiError::Conflict));
        }
        // Dispatch exactly DeactivateConnection(receipt) on the pinned owner.
        // Device.Disconnect would drop a replacement activation that is not ours.
        let manager = Proxy::new_owned(self.bus.clone(), target.nm_owner.clone(), NM_PATH, NM)
            .await
            .map_err(unavailable)?;
        // Check the actual watched binding immediately before dispatch, after
        // proxy creation: bus/unique owner, exclusive device, profile binding
        // and the live exact receipt must all still hold, and the temporary
        // watch must not have observed a change since observation.
        self.disconnect_binding(target, receipt).await?;
        // The retained ownership generation must also still hold: a transient
        // profile-uniqueness change invalidates it even if it returned.
        target.ownership.check().map_err(DisconnectFailure::from)?;
        manager.call::<_, _, ()>("DeactivateConnection", receipt).await.map_err(|err| {
            // Only documented definitive NetworkManager verdicts about this
            // exact activation are a refusal. UnknownMethod and a generic
            // Failed are ambiguous (the call may not have reached the
            // provider, or its outcome is unclassified); transport and
            // name-owner outcomes stay indeterminate. The dispatch is never
            // retried.
            let definitive = matches!(&err, zbus::Error::MethodError(name, _, _)
                if matches!(name.as_str(),
                    "org.freedesktop.NetworkManager.PermissionDenied"
                        | "org.freedesktop.NetworkManager.ConnectionNotAvailable"
                        | "org.freedesktop.NetworkManager.UnknownDevice"
                        | "org.freedesktop.NetworkManager.Device.NotActive"
                        | "org.freedesktop.NetworkManager.Device.NotAllowed"
                        | "org.freedesktop.NetworkManager.Device.InvalidConnection"
                ));
            if definitive {
                DisconnectFailure::Refused(ApiError::ServiceUnavailable)
            } else {
                DisconnectFailure::Indeterminate
            }
        })?;
        // Only return confirmed Disconnected after exact terminal and
        // device-down evidence; leave the reservation exclusive otherwise.
        match self.settled_disconnect(target, receipt).await {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(DisconnectFailure::Indeterminate),
        }
    }

    async fn link_state(
        &self,
        link: &str,
        ssid: &str,
    ) -> Result<(WifiTarget, LinkState), ApiError> {
        let target = self.psk_profile(link, ssid).await?;
        let active = self
            .settled_active(&target.nm_owner, &target.device, &target.ownership)
            .await?;
        let state = match active {
            None => LinkState::Disconnected,
            Some(active) if self.confirm_active(&target, &active).await? => LinkState::Connected,
            Some(_) => return Err(ApiError::ServiceUnavailable),
        };
        Ok((target, state))
    }

    async fn recovery_changes(&self) -> Result<futures::stream::BoxStream<'static, ()>, ApiError> {
        let initial = self.recovery_subscriptions().await?;
        let watcher = NetworkManager::new(self.bus.clone());
        Ok(futures::stream::unfold(
            (watcher, initial),
            |(watcher, mut changes)| async move {
                if changes.next().await? {
                    // Subscribe to the replacement before triggering the state scan.
                    changes = watcher.recovery_subscriptions().await.ok()?;
                }
                Some(((), (watcher, changes)))
            },
        ).boxed())
    }
}

impl NetworkManager {
    async fn recovery_subscriptions(&self) -> Result<futures::stream::BoxStream<'static, bool>, ApiError> {
        let bus = DBusProxy::new(&self.bus).await.map_err(unavailable)?;
        let mut changes = futures::stream::SelectAll::new();
        for name in [
            NM,
            "org.freedesktop.network1",
            "net.connman.iwd",
            "fi.w1.wpa_supplicant1",
            "org.freedesktop.ModemManager1",
        ] {
            let names = bus
                .receive_name_owner_changed_with_args(&[(0, name)])
                .await
                .map_err(unavailable)?;
            changes.push(names.map(|_| true).boxed());
            if let Some(name) = owner(&bus, name).await? {
                changes.push(provider_updates(&self.bus, &name).await?.map(|_| false).boxed());
            }
        }
        Ok(changes.boxed())
    }
}

/// Returns the profile UUID when the settings are one `wpa-psk`, `agent-owned`
/// Wi-Fi profile whose exact SSID bytes equal `ssid` and whose interface
/// binding is this link (or absent, i.e. unbound).
fn is_psk_profile(data: &Settings, ssid: &str, link: &str) -> Option<String> {
    let field = |group: &str, key: &str| data.get(group).and_then(|values| values.get(key));
    let text = |group: &str, key: &str| {
        field(group, key).and_then(|value| value.downcast_ref::<&str>().ok())
    };
    if let Some(binding) = field("connection", "interface-name") {
        let Some(bound) = binding.downcast_ref::<&str>().ok() else {
            return None;
        };
        if !bound.is_empty() && bound != link {
            return None;
        }
    }
    if text("connection", "type") != Some("802-11-wireless")
        || field("802-11-wireless", "ssid")
            .and_then(|value| Vec::<u8>::try_from(value.clone()).ok())
            .as_deref()
            != Some(ssid.as_bytes())
        || text(SECURITY, "key-mgmt") != Some("wpa-psk")
        || field(SECURITY, "psk-flags").and_then(|value| value.downcast_ref::<u32>().ok())
            != Some(1)
    {
        return None;
    }
    text("connection", "uuid")
        .filter(|uuid| !uuid.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::{Array, Signature, Str, Variant};

    fn profile(interface: Option<&str>) -> Settings {
        let mut wifi = HashMap::new();
        let mut ssid = Array::new(&Signature::from_bytes(b"y").unwrap());
        for byte in b"Lab" {
            ssid.append(Variant::from(*byte)).unwrap();
        }
        wifi.insert("ssid".to_string(), OwnedVariant::try_from(ssid).unwrap());
        let mut connection = HashMap::new();
        connection.insert("uuid".to_string(), OwnedVariant::from(Str::from("uuid-1")));
        connection.insert(
            "type".to_string(),
            OwnedVariant::from(Str::from("802-11-wireless")),
        );
        if let Some(interface) = interface {
            connection.insert(
                "interface-name".to_string(),
                OwnedVariant::from(Str::from(interface)),
            );
        }
        let mut security = HashMap::new();
        security.insert(
            "key-mgmt".to_string(),
            OwnedVariant::from(Str::from("wpa-psk")),
        );
        security.insert("psk-flags".to_string(), OwnedVariant::from(1u32));
        HashMap::from([
            ("connection".to_string(), connection),
            ("802-11-wireless".to_string(), wifi),
            (SECURITY.to_string(), security),
        ])
    }

    #[test]
    fn psk_profile_is_bound_to_the_requested_interface_and_exact_ssid() {
        assert_eq!(
            is_psk_profile(&profile(None), "Lab", "wlan0").as_deref(),
            Some("uuid-1")
        );
        assert_eq!(
            is_psk_profile(&profile(Some("")), "Lab", "wlan0").as_deref(),
            Some("uuid-1")
        );
        assert_eq!(
            is_psk_profile(&profile(Some("wlan0")), "Lab", "wlan0").as_deref(),
            Some("uuid-1")
        );
        assert_eq!(
            is_psk_profile(&profile(Some("wlan1")), "Lab", "wlan0"),
            None
        );
        assert_eq!(
            is_psk_profile(&profile(Some("wlan0")), "lab", "wlan0"),
            None
        );
    }

    #[test]
    fn psk_profile_rejects_non_agent_owned_and_non_psk_profiles() {
        for (group, key, value) in [
            (SECURITY, "psk-flags", OwnedVariant::from(0u32)),
            (SECURITY, "psk-flags", OwnedVariant::from(2u32)),
            (
                SECURITY,
                "key-mgmt",
                OwnedVariant::from(Str::from("wpa-eap")),
            ),
            (
                "connection",
                "type",
                OwnedVariant::from(Str::from("802-3-ethernet")),
            ),
        ] {
            let mut data = profile(Some("wlan0"));
            data.get_mut(group).unwrap().insert(key.to_string(), value);
            assert_eq!(is_psk_profile(&data, "Lab", "wlan0"), None, "{group}/{key}");
        }
        let mut data = profile(None);
        data.get_mut("connection")
            .unwrap()
            .insert("interface-name".to_string(), OwnedVariant::from(5u32));
        assert_eq!(is_psk_profile(&data, "Lab", "wlan0"), None);
    }
}
