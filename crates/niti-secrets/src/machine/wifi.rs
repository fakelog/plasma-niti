use super::{Bindings, Broker, Failure, Grant, Operation, Purpose, Registration, Store};
use futures::{
    future::{BoxFuture, Shared},
    FutureExt, StreamExt,
};
use rustix::fs::OFlags;
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    sync::Mutex,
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

type Recipient = dyn Fn(&WifiTarget, &[u8]) -> Result<(), Failure> + Send + Sync;
pub(super) type Current = Mutex<Option<Admission>>;

struct Wifi {
    broker: Weak<Broker>,
    bindings: Bindings,
    provider_uid: u32,
    recipient: Arc<Recipient>,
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
        let settings = Proxy::new(
            bus,
            owner.as_str(),
            "/org/freedesktop/NetworkManager/Settings",
            "org.freedesktop.NetworkManager.Settings",
        )
        .await
        .map_err(unavailable)?;
        let profile: OwnedObjectPath = settings
            .call("GetConnectionByUuid", &(uuid,))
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

    pub(super) async fn verify(&self) -> Result<(), Failure> {
        let unavailable = |_| Failure::ServiceUnavailable;
        let profile = Proxy::new(
            &self.bus,
            self.owner.as_str(),
            self.profile.as_str(),
            "org.freedesktop.NetworkManager.Settings.Connection",
        )
        .await
        .map_err(unavailable)?;
        let data: HashMap<String, HashMap<String, OwnedVariant>> = profile
            .call("GetSettings", &())
            .await
            .map_err(unavailable)?;
        let field = |group: &str, key: &str| data.get(group)?.get(key);
        let text = |group: &str, key: &str| field(group, key)?.downcast_ref::<&str>().ok();
        if let Some(value) = field("connection", "interface-name") {
            match value.downcast_ref::<&str>() {
                Ok("") => {}
                Ok(name) if name == self.interface => {}
                _ => return Err(Failure::ServiceUnavailable),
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
            return Err(Failure::ServiceUnavailable);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct Pending {
    pub target: Arc<WifiTarget>,
    pub deadline: Instant,
    pub end: Shared<BoxFuture<'static, ()>>,
}

pub(super) struct Admission {
    registration: Registration,
    owner: OwnedUniqueName,
    id: String,
    pub pending: Pending,
}

impl Admission {
    pub(super) fn slot(&self) -> u64 {
        self.registration.slot()
    }

    fn expired(&self) -> bool {
        Instant::now() >= self.pending.deadline || self.pending.end.clone().now_or_never().is_some()
    }
}

pub(super) async fn finish(current: &Weak<Current>, slot: u64) {
    if let Some(current) = current.upgrade() {
        current.lock().await.take_if(|a| a.slot() == slot);
    }
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.MachineWifi1.Error")]
enum Error {
    Denied(String),
    Busy(String),
    Cancelled(String),
    Unavailable(String),
}

fn denied() -> Error {
    Error::Denied(String::new())
}

fn unavailable() -> Error {
    Error::Unavailable(String::new())
}

impl Broker {
    /// The trusted supervisor fixes one nonblocking NetworkManager handoff at registration.
    pub async fn register_wifi(
        connection: &Connection,
        daemon_uid: u32,
        store: Store,
        bindings: Bindings,
        provider_uid: u32,
        recipient: impl Fn(&WifiTarget, &[u8]) -> Result<(), Failure> + Send + Sync + 'static,
    ) -> Result<Arc<Self>, Failure> {
        let broker = Arc::new(Self::register(connection, daemon_uid, store).await?);
        let wifi = Wifi {
            broker: Arc::downgrade(&broker),
            bindings,
            provider_uid,
            recipient: Arc::new(recipient),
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
    ) -> Result<(Arc<Broker>, Operation), Error> {
        let sender = header.sender().ok_or_else(denied)?;
        let broker = self.broker.upgrade().ok_or_else(denied)?;
        let identity = Operation::bind(&broker.connection, broker.daemon_uid, id)
            .await
            .map_err(|_| denied())?;
        if !identity.matches(sender, id) {
            return Err(denied());
        }
        Ok((broker, identity))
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
        let (broker, mut identity) = self.authorize(&header, operation_id).await?;
        if UniqueName::try_from(initiator).is_err() || device.as_str() == "/" {
            return Err(denied());
        }
        if uuid.len() != 36 || !(1..=32).contains(&ssid.len()) {
            return Err(unavailable());
        }
        {
            let mut active = broker.current.lock().await;
            active.take_if(|a| a.expired());
            if active.is_some() {
                return Err(Error::Busy(String::new()));
            }
        }
        let target = Arc::new(
            WifiTarget::resolve(&broker.connection, self.provider_uid, uuid, ssid, device)
                .await
                .map_err(|_| unavailable())?,
        );
        let reference = self
            .bindings
            .resolve(uuid, ssid, &target.interface)
            .ok_or_else(unavailable)?;
        target.verify().await.map_err(|_| unavailable())?;
        let store = broker.store.clone();
        tokio::task::spawn_blocking(move || {
            store
                .credential(&Grant::name(Purpose::WifiPsk, reference), OFlags::PATH)
                .map(drop)
        })
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;

        // Serialize publication with Table::take: a guessed slot must never bypass its deadline.
        let mut active = broker.current.lock().await;
        active.take_if(|a| a.expired());
        if active.is_some() {
            return Err(Error::Busy(String::new()));
        }
        let recipient = self.recipient.clone();
        let bound = target.clone();
        let registration = broker
            .admit(operation_id, Purpose::WifiPsk, reference, move |bytes| {
                recipient(&bound, bytes).map_err(|_| Failure::ServiceUnavailable)
            })
            .await
            .map_err(|_| denied())?;
        identity.verify().await.map_err(|_| denied())?;
        if Instant::now() >= deadline {
            return Err(Error::Cancelled(String::new()));
        }
        let slot = registration.slot();
        let end = async move {
            let mut changes = Box::pin(identity.changes());
            tokio::select! {
                _ = sleep_until(deadline) => (),
                _ = changes.next() => (),
            }
        }
        .boxed()
        .shared();
        let current = Arc::downgrade(&broker.current);
        let mut revoked = registration.grant.0.subscribe();
        let pending = Pending {
            target,
            deadline,
            end: end.clone(),
        };
        *active = Some(Admission {
            registration,
            owner: header.sender().ok_or_else(denied)?.to_owned().into(),
            id: operation_id.into(),
            pending,
        });
        tokio::spawn(async move {
            tokio::select! {
                _ = end => finish(&current, slot).await,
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
        let (broker, _) = self.authorize(&header, operation_id).await?;
        let mut active = broker.current.lock().await;
        let admission = active.as_ref().ok_or_else(denied)?;
        if admission.slot() != slot
            || admission.id != operation_id
            || admission.owner.as_str() != header.sender().ok_or_else(denied)?.as_str()
            || admission.expired()
        {
            return Err(denied());
        }
        active.take();
        Ok(())
    }
}
