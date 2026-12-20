use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::ownership::{Binding, TransferCoordinator, Transfers};
use niti_core::ethernet::{NetworkObserver, NetworkProviderConfig};
use niti_core::{ApiError, EthernetBackend};
use zbus::names::OwnedUniqueName;
use zbus::{fdo, OwnedObjectPath, OwnedVariant, Proxy};

const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const NETD_LINK_IFACE: &str = "org.freedesktop.network1.Link";

enum DispatchFailure {
    Refused,
    Missing,
    Uncertain,
}

#[cfg(test)]
mod tests;

#[derive(Clone)]
pub(crate) struct Ethernet {
    config: NetworkProviderConfig,
    sysfs_net: Option<PathBuf>,
    dispatch: Arc<Mutex<DispatchState>>,
    transfers: Option<Arc<TransferCoordinatorLock>>,
}

struct TransferCoordinatorLock {
    lease: Arc<tokio::sync::Mutex<()>>,
    coordinator: Arc<dyn TransferCoordinator>,
}

#[derive(Default)]
struct DispatchState {
    in_flight: HashSet<String>,
    quarantined: HashSet<String>,
}

struct DispatchGuard {
    state: Arc<Mutex<DispatchState>>,
    interface: String,
    uncertain: bool,
    resolved: bool,
}

impl DispatchGuard {
    fn resolve(&mut self) {
        self.resolved = true;
    }

    fn uncertain(&mut self) {
        self.uncertain = true;
    }
}

impl Drop for DispatchGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            if self.uncertain || !self.resolved {
                state.quarantined.insert(self.interface.clone());
            }
            state.in_flight.remove(&self.interface);
        }
    }
}

impl Ethernet {
    pub(crate) fn system() -> Self {
        Self {
            config: NetworkProviderConfig::system(),
            sysfs_net: None,
            dispatch: Arc::new(Mutex::new(DispatchState::default())),
            transfers: None,
        }
    }

    pub(crate) fn privileged() -> Self {
        let coordinator: Arc<dyn TransferCoordinator> = Arc::new(Transfers::system());
        Self {
            transfers: Some(Arc::new(TransferCoordinatorLock {
                lease: Arc::new(tokio::sync::Mutex::new(())),
                coordinator,
            })),
            ..Self::system()
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture(config: NetworkProviderConfig, sysfs_net: PathBuf) -> Self {
        Self {
            config,
            sysfs_net: Some(sysfs_net),
            dispatch: Arc::new(Mutex::new(DispatchState::default())),
            transfers: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture_with_transfers(
        config: NetworkProviderConfig,
        sysfs_net: PathBuf,
        coordinator: Arc<dyn TransferCoordinator>,
    ) -> Self {
        Self {
            transfers: Some(Arc::new(TransferCoordinatorLock {
                lease: Arc::new(tokio::sync::Mutex::new(())),
                coordinator,
            })),
            ..Self::fixture(config, sysfs_net)
        }
    }

    fn reserve(&self, interface: &str) -> Result<DispatchGuard, ApiError> {
        let mut state = self
            .dispatch
            .lock()
            .map_err(|_| ApiError::ServiceUnavailable)?;
        if state.quarantined.contains(interface) || !state.in_flight.insert(interface.to_owned()) {
            return Err(ApiError::Conflict);
        }
        Ok(DispatchGuard {
            state: Arc::clone(&self.dispatch),
            interface: interface.to_owned(),
            uncertain: false,
            resolved: false,
        })
    }

    pub(crate) async fn stage_transfer(
        &self,
        bus: &zbus::Connection,
        serial: u64,
        token: &str,
        interface: &str,
        source_backend: &str,
        source_owner: &str,
        source_identity: &str,
        target_owner: &str,
        target_identity: &str,
    ) -> Result<(), ApiError> {
        let lock = self.transfers.clone().ok_or(ApiError::NotInstalled)?;
        let lease = Arc::clone(&lock.lease)
            .try_lock_owned()
            .map_err(|_| ApiError::Conflict)?;
        let coordinator = Arc::clone(&lock.coordinator);
        let mut guard = self.reserve(interface)?;
        let binding = Binding {
            interface: interface.to_owned(),
            source_backend: source_backend.to_owned(),
            source_owner: source_owner.to_owned(),
            source_identity: source_identity.to_owned(),
            target_owner: target_owner.to_owned(),
            target_identity: target_identity.to_owned(),
        };
        let bus = bus.clone();
        let token = token.to_owned();
        let config = self.config.clone();
        tokio::spawn(async move {
            let _lease = lease;
            let result = coordinator
                .stage(&bus, &config, serial, &token, binding)
                .await;
            guard.resolve();
            result
        })
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?
    }

    pub(crate) async fn finish_transfer(
        &self,
        bus: &zbus::Connection,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> Result<(), ApiError> {
        let lock = self.transfers.clone().ok_or(ApiError::NotInstalled)?;
        let bus = bus.clone();
        let token = token.to_owned();
        let config = self.config.clone();
        tokio::spawn(async move {
            let _lease = Arc::clone(&lock.lease).lock_owned().await;
            lock.coordinator
                .finish(&bus, &config, serial, &token, committed)
                .await
        })
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?
    }

    pub(crate) async fn reconfigure(
        &self,
        bus: &zbus::Connection,
        interface: &str,
        backend: &str,
        service_owner: &str,
        link_identity: &str,
    ) -> Result<(), ApiError> {
        if !niti_core::valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let backend = EthernetBackend::parse(backend).ok_or(ApiError::InvalidArg)?;
        let owner = OwnedUniqueName::try_from(service_owner).map_err(|_| ApiError::InvalidArg)?;
        let path = backend
            .link_path(link_identity)
            .and_then(|path| OwnedObjectPath::try_from(path).ok())
            .ok_or(ApiError::InvalidArg)?;
        let interface_name = match backend {
            EthernetBackend::NetworkManager => NM_DEVICE_IFACE,
            EthernetBackend::Networkd => NETD_LINK_IFACE,
        };
        let proxy = Proxy::new_owned(bus.clone(), owner, path, interface_name)
            .await
            .map_err(|_| ApiError::NotInstalled)?;
        let mut guard = self.reserve(interface)?;
        let this = self.clone();
        let bus = bus.clone();
        let interface = interface.to_owned();
        let service_owner = service_owner.to_owned();
        let link_identity = link_identity.to_owned();
        tokio::spawn(async move {
            let result = this
                .dispatch(
                    &bus,
                    &mut guard,
                    &proxy,
                    &interface,
                    backend,
                    &service_owner,
                    &link_identity,
                )
                .await;
            guard.resolve();
            result
        })
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?
    }

    fn desired(&self, interface: &str, backend: EthernetBackend) -> Result<(), ApiError> {
        match self.config.desired(interface) {
            Ok(desired) if desired == backend => Ok(()),
            Ok(_) => Err(ApiError::Conflict),
            Err(ApiError::InvalidArg | ApiError::ServiceUnavailable) => {
                Err(ApiError::InvalidRequest)
            }
            Err(error) => Err(error),
        }
    }

    async fn dispatch(
        &self,
        bus: &zbus::Connection,
        guard: &mut DispatchGuard,
        proxy: &Proxy<'_>,
        interface: &str,
        backend: EthernetBackend,
        service_owner: &str,
        link_identity: &str,
    ) -> Result<(), ApiError> {
        if let Some(lock) = &self.transfers {
            lock.coordinator
                .idle_for(bus, &self.config, interface, link_identity)?;
        }
        self.desired(interface, backend)?;
        let observer = match &self.sysfs_net {
            Some(sysfs_net) => NetworkObserver::fixture(bus.clone(), sysfs_net.clone()),
            None => NetworkObserver::new(bus.clone()),
        };
        let (identity, mut watch) = observer.observe_for_write(interface).await?;
        if identity.backend != backend
            || identity.service_owner.as_str() != service_owner
            || identity.link_identity.as_str() != link_identity
        {
            return Err(ApiError::Conflict);
        }
        self.desired(interface, backend)?;
        watch.confirm(&observer, interface, &identity).await?;
        drop(watch);
        self.dispatch_pinned(backend, proxy, guard).await
    }

    async fn dispatch_pinned(
        &self,
        backend: EthernetBackend,
        proxy: &Proxy<'_>,
        guard: &mut DispatchGuard,
    ) -> Result<(), ApiError> {
        let result: zbus::Result<()> = match backend {
            EthernetBackend::NetworkManager => {
                let settings: HashMap<String, HashMap<String, OwnedVariant>> = HashMap::new();
                proxy.call("Reapply", &(settings, 0u64, 0u32)).await
            }
            EthernetBackend::Networkd => proxy.call("Reconfigure", &()).await,
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => match classify_failure(&error) {
                DispatchFailure::Refused => Err(ApiError::Failed),
                DispatchFailure::Missing => Err(ApiError::NotInstalled),
                DispatchFailure::Uncertain => {
                    guard.uncertain();
                    Err(ApiError::ServiceUnavailable)
                }
            },
        }
    }
}

fn classify_failure(error: &zbus::Error) -> DispatchFailure {
    match error {
        zbus::Error::MethodError(name, ..) => match name.as_str() {
            "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.DBus.Error.NameHasNoOwner" => DispatchFailure::Missing,
            "org.freedesktop.DBus.Error.NoReply"
            | "org.freedesktop.DBus.Error.Timeout"
            | "org.freedesktop.DBus.Error.TimedOut"
            | "org.freedesktop.DBus.Error.Disconnected" => DispatchFailure::Uncertain,
            _ => DispatchFailure::Refused,
        },
        zbus::Error::FDO(inner) => match inner.as_ref() {
            fdo::Error::ServiceUnknown(_) | fdo::Error::NameHasNoOwner(_) => {
                DispatchFailure::Missing
            }
            fdo::Error::NoReply(_)
            | fdo::Error::Timeout(_)
            | fdo::Error::TimedOut(_)
            | fdo::Error::Disconnected(_) => DispatchFailure::Uncertain,
            fdo::Error::Failed(_)
            | fdo::Error::UnknownMethod(_)
            | fdo::Error::UnknownObject(_)
            | fdo::Error::UnknownInterface(_)
            | fdo::Error::InvalidArgs(_)
            | fdo::Error::AccessDenied(_)
            | fdo::Error::AuthFailed(_)
            | fdo::Error::NotSupported(_)
            | fdo::Error::LimitsExceeded(_)
            | fdo::Error::PropertyReadOnly(_)
            | fdo::Error::InteractiveAuthorizationRequired(_) => DispatchFailure::Refused,
            _ => DispatchFailure::Uncertain,
        },
        _ => DispatchFailure::Uncertain,
    }
}
