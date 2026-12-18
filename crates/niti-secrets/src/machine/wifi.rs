use super::{Bindings, Broker, Failure, Grant, Operation, Purpose, Registration, Store};
use futures::{
    future::{BoxFuture, Shared},
    FutureExt, StreamExt,
};
use rustix::fs::OFlags;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::oneshot,
    time::{sleep_until, Instant},
};
use zbus::{
    fdo::DBusProxy,
    interface,
    message::Header,
    names::{OwnedUniqueName, UniqueName},
    Connection, OwnedObjectPath, OwnedVariant, Proxy,
};

pub const WIFI_PATH: &str = "/org/niti/MachineWifi1";
pub const WIFI_INTERFACE: &str = "org.niti.MachineWifi1";
const NM: &str = "org.freedesktop.NetworkManager";
const WIFI: &str = "802-11-wireless";
const SECURITY: &str = "802-11-wireless-security";
const NOT_SAVED: u32 = 2;

type Settings = HashMap<String, HashMap<String, OwnedVariant>>;

pub(super) enum ProfileError {
    UnsupportedProfile,
    Unavailable,
}

fn standalone(data: &Settings) -> bool {
    let field = |key: &str| data.get("connection")?.get(key);
    if ["controller", "master", "port-type", "slave-type"]
        .iter()
        .any(|key| field(key).is_some())
        || [
            "bridge", "bond", "team", "vrf", "ovs-bridge", "bridge-port",
            "bond-port", "team-port", "ovs-port", "ovs-interface",
        ]
        .iter()
        .any(|&group| data.contains_key(group))
    {
        return false;
    }
    if let Some(value) = field("secondaries") {
        // Empty arrays have no elements from which to infer the wire type.
        if value.value_signature().to_string() != "as"
            || !Vec::<String>::try_from(value.clone()).is_ok_and(|items| items.is_empty())
        {
            return false;
        }
    }
    let mut policy = None;
    for key in ["autoconnect-ports", "autoconnect-slaves"] {
        if let Some(value) = field(key) {
            let Ok(mode @ (-1 | 0)) = value.downcast_ref::<i32>() else {
                return false;
            };
            if value.value_signature().to_string() != "i" || policy.is_some_and(|old| old != mode) {
                return false;
            }
            policy = Some(mode);
        }
    }
    true
}

/// A machine Wi-Fi recipient. The handoff future is lifetime-bound to the
/// prepared value and the target reference it observes, so neither borrow
/// outlives the disclosure future that runs inside Apply's biased select.
pub trait Recipient: Send + Sync {
    fn disclose<'a>(&self, target: &'a WifiTarget, value: &'a [u8]) -> BoxFuture<'a, Result<(), Failure>>;
}

impl<F> Recipient for F
where
    F: for<'a> Fn(&'a WifiTarget, &'a [u8]) -> BoxFuture<'a, Result<(), Failure>> + Send + Sync + 'static,
{
    fn disclose<'a>(&self, target: &'a WifiTarget, value: &'a [u8]) -> BoxFuture<'a, Result<(), Failure>> {
        self(target, value)
    }
}

impl<R> Recipient for Arc<R>
where
    R: Recipient + ?Sized,
{
    fn disclose<'a>(&self, target: &'a WifiTarget, value: &'a [u8]) -> BoxFuture<'a, Result<(), Failure>> {
        (**self).disclose(target, value)
    }
}

/// Sync adapter kept by `register_wifi`: an immediate closure is a recipient
/// whose handoff future resolves the moment it is polled. No `WifiTarget`
/// clone is needed: the target reference is lifetime-bound to `'a` like the
/// value. Handoff errors normalize to `Unavailable` at the single service
/// call site, for sync and async recipients alike.
struct SyncRecipient<F>(Arc<F>);

impl<F> Recipient for SyncRecipient<F>
where
    F: Fn(&WifiTarget, &[u8]) -> Result<(), Failure> + Send + Sync + 'static,
{
    fn disclose<'a>(&self, target: &'a WifiTarget, value: &'a [u8]) -> BoxFuture<'a, Result<(), Failure>> {
        let closure = Arc::clone(&self.0);
        Box::pin(async move { closure(target, value) })
    }
}

pub(super) type Current = Mutex<Operations>;

/// One in-flight `Prepare` guard: holding `_cancel` keeps the attempt's
/// `revoked` arm pending until the entry is reclaimed (dropping it resolves
/// the arm), `deadline` lets `reserve` expire the entry, and `generation` keeps
/// a stale `Reservation` drop from removing a replacement.
struct Preparing {
    generation: u64,
    _cancel: oneshot::Sender<()>,
    deadline: Instant,
}

#[derive(Default)]
pub(super) struct Operations {
    preparing: HashMap<OwnedUniqueName, Preparing>,
    pub admissions: HashMap<u64, Admission>,
    generations: u64,
}

impl Operations {
    /// Drop elapsed admissions and preparing reservations whose deadline passed
    /// while their attempt was suspended (a suspended provider check must not
    /// hold the initiator busy past its deadline). Reclaiming a preparing entry
    /// drops its cancel sender, which resolves that attempt's `revoked` arm.
    fn reclaim(&mut self) {
        self.admissions.retain(|_, a| !a.expired());
        self.preparing.retain(|_, entry| entry.deadline > Instant::now());
    }

    /// Insert a preparing reservation for `initiator` unless one is already
    /// live or an admission of the same initiator exists. Returns the guard's
    /// generation for identity checks on drop.
    fn reserve_preparing(
        &mut self,
        initiator: OwnedUniqueName,
        deadline: Instant,
    ) -> Result<(u64, oneshot::Receiver<()>), Error> {
        self.reclaim();
        if self.preparing.contains_key(&initiator)
            || self.admissions.values().any(|a| a.initiator == initiator)
        {
            return Err(Error::Busy(String::new()));
        }
        let generation = self
            .generations
            .checked_add(1)
            .ok_or_else(|| Error::Unavailable(String::new()))?;
        let (cancel, revoked) = oneshot::channel();
        self.preparing.insert(
            initiator.clone(),
            Preparing { generation, _cancel: cancel, deadline },
        );
        self.generations = generation;
        Ok((generation, revoked))
    }
}

struct Reservation {
    current: Weak<Current>,
    initiator: OwnedUniqueName,
    generation: u64,
}

impl Reservation {
    fn new(current: Weak<Current>, initiator: OwnedUniqueName, generation: u64) -> Self {
        Self { current, initiator, generation }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(current) = self.current.upgrade() {
            let mut guard = current.lock().unwrap();
            if let Some(entry) = guard.preparing.get(&self.initiator) {
                if entry.generation == self.generation {
                    guard.preparing.remove(&self.initiator);
                }
            }
        }
    }
}

struct Wifi {
    broker: Weak<Broker>,
    bindings: Bindings,
    provider_uid: u32,
    recipient: Arc<dyn Recipient>,
}

pub struct WifiTarget {
    bus: Connection,
    pub owner: OwnedUniqueName,
    pub profile: OwnedObjectPath,
    pub device: OwnedObjectPath,
    pub interface: String,
    pub uuid: String,
    pub ssid: Vec<u8>,
}

impl WifiTarget {
    async fn resolve(
        bus: &Connection,
        provider_uid: u32,
        uuid: &str,
        ssid: &[u8],
        device: OwnedObjectPath,
    ) -> Result<Self, Failure> {
        let unavailable = |_| Failure::ServiceUnavailable;
        let dbus = DBusProxy::new(bus).await.map_err(unavailable)?;
        let owner = dbus
            .get_name_owner(NM.try_into().unwrap())
            .await
            .map_err(|_| Failure::ServiceUnavailable)?;
        if dbus
            .get_connection_unix_user(owner.clone().into())
            .await
            .ok()
            != Some(provider_uid)
        {
            return Err(Failure::ServiceUnavailable);
        }
        let profile = Self::connection_by_uuid(bus, &owner, uuid)
            .await
            .map_err(unavailable)?;
        let interface = Self::interface(bus, &owner, &device)
            .await
            .map_err(unavailable)?;
        Ok(Self {
            bus: bus.clone(),
            owner,
            profile,
            device,
            interface,
            uuid: uuid.into(),
            ssid: ssid.into(),
        })
    }

    async fn interface(
        bus: &Connection,
        owner: &OwnedUniqueName,
        device: &OwnedObjectPath,
    ) -> zbus::Result<String> {
        let props = Proxy::new(
            bus,
            owner.as_str(),
            device.as_str(),
            "org.freedesktop.DBus.Properties",
        )
        .await?;
        let value: OwnedVariant = props
            .call(
                "Get",
                &("org.freedesktop.NetworkManager.Device", "Interface"),
            )
            .await?;
        Ok(value.downcast_ref::<&str>()?.to_owned())
    }

    /// Resolve `uuid` through the pinned NM owner's Settings object. The
    /// returned path is the profile the UUID is currently bound to; callers
    /// compare it against the path captured at Prepare and never retarget.
    async fn connection_by_uuid(
        bus: &Connection,
        owner: &OwnedUniqueName,
        uuid: &str,
    ) -> zbus::Result<OwnedObjectPath> {
        let settings = Proxy::new(
            bus,
            owner.as_str(),
            "/org/freedesktop/NetworkManager/Settings",
            "org.freedesktop.NetworkManager.Settings",
        )
        .await?;
        settings.call("GetConnectionByUuid", &(uuid,)).await
    }

    pub(super) async fn verify(&self) -> Result<(), ProfileError> {
        let unavailable = |_| ProfileError::Unavailable;
        let bound = Self::connection_by_uuid(&self.bus, &self.owner, &self.uuid)
            .await
            .map_err(unavailable)?;
        if bound != self.profile {
            return Err(ProfileError::Unavailable);
        }
        let profile = Proxy::new(
            &self.bus,
            self.owner.as_str(),
            self.profile.as_str(),
            "org.freedesktop.NetworkManager.Settings.Connection",
        )
        .await
        .map_err(unavailable)?;
        let data: Settings = profile.call("GetSettings", &()).await.map_err(unavailable)?;
        if !standalone(&data) {
            return Err(ProfileError::UnsupportedProfile);
        }
        let field = |group: &str, key: &str| data.get(group)?.get(key);
        let text = |group: &str, key: &str| field(group, key)?.downcast_ref::<&str>().ok();
        if let Some(value) = field("connection", "interface-name") {
            match value.downcast_ref::<&str>() {
                Ok("") => {}
                Ok(name) if name == self.interface => {}
                _ => return Err(ProfileError::Unavailable),
            }
        }
        let dbus = DBusProxy::new(&self.bus).await.map_err(unavailable)?;
        if self.profile.as_str() == "/"
            || text("connection", "uuid") != Some(self.uuid.as_str())
            || text("connection", "type") != Some(WIFI)
            || field(WIFI, "ssid")
                .and_then(|v| Vec::<u8>::try_from(v.clone()).ok())
                .as_deref()
                != Some(self.ssid.as_slice())
            || text(SECURITY, "key-mgmt") != Some("wpa-psk")
            || field(SECURITY, "psk-flags").and_then(|v| v.downcast_ref::<u32>().ok()) != Some(NOT_SAVED)
            || Self::interface(&self.bus, &self.owner, &self.device)
                .await
                .map_err(unavailable)?
                != self.interface
            || dbus
                .get_name_owner(NM.try_into().unwrap())
                .await
                .ok()
                .as_ref()
                != Some(&self.owner)
        {
            return Err(ProfileError::Unavailable);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct Pending {
    pub target: Arc<WifiTarget>,
    pub deadline: Instant,
    pub end: Shared<BoxFuture<'static, ()>>,
    pub(super) recipient: Arc<dyn Recipient>,
}

pub(super) struct Admission {
    _registration: Registration,
    initiator: OwnedUniqueName,
    owner: OwnedUniqueName,
    id: String,
    pub pending: Pending,
}

impl Pending {
    /// Shared validity probe reused by `Admission::expired` and the service
    /// disclosure probes: the admission deadline plus the raced expiry,
    /// daemon, initiator, NM and profile arms (`end`). An already-observed
    /// event is refused here; a later external signal is only observed at the
    /// next probe.
    pub(super) fn expired(&self) -> bool {
        Instant::now() >= self.deadline || self.end.clone().now_or_never().is_some()
    }
}

impl Admission {
    fn expired(&self) -> bool {
        self.pending.expired()
    }
}

pub(super) fn finish(current: &Weak<Current>, slot: u64) {
    if let Some(current) = current.upgrade() {
        current.lock().unwrap().admissions.remove(&slot);
    }
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.MachineWifi1.Error")]
enum Error {
    Denied(String),
    Busy(String),
    Unavailable(String),
    UnsupportedProfile(String),
}

fn denied() -> Error {
    Error::Denied(String::new())
}

fn unavailable() -> Error {
    Error::Unavailable(String::new())
}

impl From<ProfileError> for Error {
    fn from(error: ProfileError) -> Self {
        match error {
            ProfileError::UnsupportedProfile => Self::UnsupportedProfile(String::new()),
            ProfileError::Unavailable => unavailable(),
        }
    }
}

impl Broker {
    /// The trusted supervisor fixes one recipient at registration.
    pub async fn register_wifi(
        connection: &Connection,
        daemon_uid: u32,
        store: Store,
        bindings: Bindings,
        provider_uid: u32,
        recipient: impl Fn(&WifiTarget, &[u8]) -> Result<(), Failure> + Send + Sync + 'static,
    ) -> Result<Arc<Self>, Failure> {
        Self::register_wifi_inner(connection, daemon_uid, store, bindings, provider_uid, SyncRecipient(Arc::new(recipient)))
            .await
    }

    /// The general registration path kept for genuinely async recipients: the
    /// recipient carries the prepared value's lifetime and is run directly
    /// inside Apply's biased select rather than dispatched to a worker.
    pub async fn register_wifi_async(
        connection: &Connection,
        daemon_uid: u32,
        store: Store,
        bindings: Bindings,
        provider_uid: u32,
        recipient: impl Recipient + Send + Sync + 'static,
    ) -> Result<Arc<Self>, Failure> {
        Self::register_wifi_inner(connection, daemon_uid, store, bindings, provider_uid, recipient).await
    }

    async fn register_wifi_inner(
        connection: &Connection,
        daemon_uid: u32,
        store: Store,
        bindings: Bindings,
        provider_uid: u32,
        recipient: impl Recipient + Send + Sync + 'static,
    ) -> Result<Arc<Self>, Failure> {
        let broker = Arc::new(Self::register(connection, daemon_uid, store).await?);
        let recipient: Arc<dyn Recipient> = Arc::new(recipient);
        let wifi = Wifi {
            broker: Arc::downgrade(&broker),
            bindings,
            provider_uid,
            recipient,
        };
        if connection
            .object_server()
            .at(WIFI_PATH, wifi)
            .await
            .map_err(|_| Failure::ServiceUnavailable)?
            .is_some()
        {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(broker)
    }
}

impl Wifi {
    async fn authorize(
        &self,
        header: &Header<'_>,
        id: &str,
    ) -> Result<(Connection, Operation), Error> {
        let sender = header.sender().ok_or_else(denied)?;
        let (bus, uid) = {
            let broker = self.broker.upgrade().ok_or_else(denied)?;
            (broker.connection.clone(), broker.daemon_uid)
        };
        let identity = Operation::bind(&bus, uid, id)
            .await
            .map_err(|_| denied())?;
        if !identity.matches(sender, id) {
            return Err(denied());
        }
        Ok((bus, identity))
    }

    fn reserve(
        &self,
        initiator: OwnedUniqueName,
        deadline: Instant,
    ) -> Result<(Reservation, oneshot::Receiver<()>, Arc<Store>), Error> {
        let broker = self.broker.upgrade().ok_or_else(denied)?;
        let (generation, revoked) = broker
            .current
            .lock()
            .unwrap()
            .reserve_preparing(initiator.clone(), deadline)?;
        let reservation = Reservation::new(Arc::downgrade(&broker.current), initiator, generation);
        Ok((reservation, revoked, broker.store.clone()))
    }
}

#[interface(name = "org.niti.MachineWifi1")]
impl Wifi {
    #[allow(clippy::too_many_arguments)]
    async fn prepare(
        &self,
        operation_id: &str,
        initiator: &str,
        uuid: &str,
        ssid: &[u8],
        device: OwnedObjectPath,
        ttl_ms: u64,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<u64, Error> {
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(ttl_ms))
            .filter(|_| ttl_ms != 0)
            .ok_or_else(denied)?;
        let (bus, identity) = self.authorize(&header, operation_id).await?;
        let name = UniqueName::try_from(initiator).map_err(|_| denied())?;
        if !initiator.starts_with(':') || device.as_str() == "/" {
            return Err(denied());
        }
        if uuid.len() != 36 || !(1..=32).contains(&ssid.len()) || ssid.contains(&0) {
            return Err(unavailable());
        }
        let dbus = DBusProxy::new(&bus).await.map_err(|_| denied())?;
        let mut disconnect = dbus
            .receive_name_owner_changed_with_args(&[(0, initiator)])
            .await
            .map_err(|_| denied())?;
        let mut nm_owner = dbus
            .receive_name_owner_changed_with_args(&[(0, NM)])
            .await
            .map_err(|_| denied())?;
        let client = dbus.get_name_owner(name.into()).await.map_err(|_| denied())?;
        if client.as_str() != initiator || Instant::now() >= deadline {
            return Err(denied());
        }
        // The expiry/daemon/disconnect/NM-owner arms. The slot is taken below,
        // before any provider work, so racing initiators keep seeing Busy.
        let base = async move {
            let mut changes = Box::pin(identity.changes());
            tokio::select! {
                _ = sleep_until(deadline) => (),
                _ = changes.next() => (),
                _ = disconnect.next() => (),
                _ = nm_owner.next() => (),
            }
        }
        .boxed()
        .shared();
        let (reservation, revoked, store) = self.reserve(client, deadline)?;
        let race_base = base.clone();
        // The slot is already taken before any provider work, so racing
        // initiators keep seeing Busy; the extended watch below is armed as
        // soon as the profile subscriptions exist and carries into Apply and
        // slot reclaim.
        let prepare = async {
            let target = Arc::new(
                WifiTarget::resolve(&bus, self.provider_uid, uuid, ssid, device)
                    .await
                    .map_err(|_| unavailable())?,
            );
            let reference = self
                .bindings
                .resolve(uuid, ssid, &target.interface)
                .ok_or_else(unavailable)?;
            // One owned proxy, bound to the validated unique NM owner and the
            // selected profile path/interface; both signal subscriptions are
            // awaited separately and kept alive through Apply.
            let profile_proxy = Proxy::new_owned(
                bus.clone(),
                target.owner.clone(),
                target.profile.clone(),
                "org.freedesktop.NetworkManager.Settings.Connection",
            )
            .await
            .map_err(|_| denied())?;
            let mut updated = profile_proxy
                .receive_signal("Updated")
                .await
                .map_err(|_| denied())?;
            let mut removed = profile_proxy
                .receive_signal("Removed")
                .await
                .map_err(|_| denied())?;
            // Single extended watch, armed at subscription readiness: base
            // expiry/daemon/initiator/NM arms plus profile `Updated`/`Removed`
            // on exactly this owner/path. It is raced against the whole
            // remaining validation (settings verification through
            // reauthorization and preflight) and reused unchanged at
            // publication, Apply and reclaim.
            let end = async move {
                let _guard = profile_proxy;
                tokio::select! {
                    _ = base => (),
                    _ = updated.next() => (),
                    _ = removed.next() => (),
                }
            }
            .boxed()
            .shared();
            let end_race = end.clone();
            let validate = async {
                target.verify().await?;
                let (_, operation) = self.authorize(&header, operation_id).await?;
                tokio::task::spawn_blocking(move || {
                    store
                        .credential(&Grant::name(Purpose::WifiPsk, reference), OFlags::PATH)
                        .map(drop)
                })
                .await
                .map_err(|_| unavailable())?
                .map_err(|_| unavailable())?;
                Ok((target, reference, operation, end_race))
            };
            tokio::select! {
                biased;
                _ = end => Err(denied()),
                result = validate => result,
            }
        };
        let (target, reference, operation, end) = tokio::select! {
            biased;
            _ = revoked => return Err(denied()),
            _ = race_base.clone() => return Err(denied()),
            result = prepare => result?,
        };

        // Serialize publication with Table::take: a guessed slot must never bypass its deadline.
        let broker = self.broker.upgrade().ok_or_else(denied)?;
        let mut current = broker.current.lock().unwrap();
        if Instant::now() >= deadline || end.clone().now_or_never().is_some() {
            return Err(denied());
        }
        let registration = broker
            .admit_bound(operation, Purpose::WifiPsk, reference, |_| Err(Failure::ServiceUnavailable))
            .map_err(|_| denied())?;
        let slot = registration.slot();
        let weak = Arc::downgrade(&broker.current);
        let mut revoked = registration.grant.0.subscribe();
        let pending = Pending {
            target,
            deadline,
            end: end.clone(),
            recipient: self.recipient.clone(),
        };
        current.admissions.insert(slot, Admission {
            _registration: registration,
            initiator: reservation.initiator.clone(),
            owner: header.sender().ok_or_else(denied)?.to_owned().into(),
            id: operation_id.into(),
            pending,
        });
        tokio::spawn(async move {
            tokio::select! {
                _ = end => finish(&weak, slot),
                _ = revoked.changed() => (),
            }
        });
        Ok(slot)
    }

    async fn cancel(
        &self,
        slot: u64,
        operation_id: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let (_, _identity) = self.authorize(&header, operation_id).await?;
        let broker = self.broker.upgrade().ok_or_else(denied)?;
        let mut current = broker.current.lock().unwrap();
        let admission = current.admissions.get(&slot).ok_or_else(denied)?;
        if admission.id != operation_id
            || admission.owner.as_str() != header.sender().ok_or_else(denied)?.as_str()
            || admission.expired()
        {
            return Err(denied());
        }
        current.admissions.remove(&slot);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Instant, Operations, Reservation};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::oneshot::error::TryRecvError;
    use zbus::names::OwnedUniqueName;

    fn initiator() -> OwnedUniqueName {
        OwnedUniqueName::try_from(":1.1").unwrap()
    }

    #[test]
    fn elapsed_inflight_reservation_is_reclaimed_and_stale_guard_keeps_replacement() {
        let current = Arc::new(Mutex::new(Operations::default()));
        let initiator = initiator();
        // The in-flight attempt's reservation guard is held exactly as when a
        // provider check stays suspended past its ttl. Its deadline is already
        // in the past, but no reclaim has run yet.
        let stale_deadline = Instant::now() - Duration::from_secs(1);
        let (stale_generation, mut stale_revoked) = current
            .lock()
            .unwrap()
            .reserve_preparing(initiator.clone(), stale_deadline)
            .expect("first reservation");
        let stale_guard =
            Reservation::new(Arc::downgrade(&current), initiator.clone(), stale_generation);
        // Nothing resolved before reclaim: the cancel sender is still held.
        match stale_revoked.try_recv() {
            Err(TryRecvError::Empty) => (),
            outcome => panic!("expected pending revoked arm, got {outcome:?}"),
        }
        // The retry itself reclaims the elapsed entry: the old attempt's cancel
        // sender is dropped so its revoked arm resolves, and the retry gets a
        // live reservation instead of Busy although the stale guard exists.
        let replacement_deadline = Instant::now() + Duration::from_secs(60);
        let (replacement_generation, _replacement_revoked) = current
            .lock()
            .unwrap()
            .reserve_preparing(initiator.clone(), replacement_deadline)
            .expect("retry after elapsed ttl");
        assert_ne!(replacement_generation, stale_generation);
        match stale_revoked.try_recv() {
            Err(TryRecvError::Closed) => (),
            outcome => panic!("expected reclaimed revoked arm, got {outcome:?}"),
        }
        let replacement_guard =
            Reservation::new(Arc::downgrade(&current), initiator.clone(), replacement_generation);
        // While the replacement is live the same initiator is Busy.
        assert!(matches!(
            current
                .lock()
                .unwrap()
                .reserve_preparing(initiator.clone(), replacement_deadline),
            Err(super::Error::Busy(_))
        ));
        // Dropping the stale guard must not remove the replacement entry.
        drop(stale_guard);
        assert_eq!(
            current.lock().unwrap().preparing.get(&initiator).map(|e| e.generation),
            Some(replacement_generation),
            "stale Reservation drop removed the replacement entry"
        );
        // Dropping the replacement guard clears only its own entry.
        drop(replacement_guard);
        assert!(!current.lock().unwrap().preparing.contains_key(&initiator));
        // A live entry is still not reclaimed and blocks with Busy; dropping
        // its guard releases it, with a fresh generation.
        let (live_generation, _live_revoked) = current
            .lock()
            .unwrap()
            .reserve_preparing(initiator.clone(), replacement_deadline)
            .expect("live reservation");
        assert_ne!(live_generation, replacement_generation);
        assert!(matches!(
            current
                .lock()
                .unwrap()
                .reserve_preparing(initiator.clone(), replacement_deadline),
            Err(super::Error::Busy(_))
        ));
        let live_guard =
            Reservation::new(Arc::downgrade(&current), initiator.clone(), live_generation);
        drop(live_guard);
        assert!(!current.lock().unwrap().preparing.contains_key(&initiator));
    }
}
