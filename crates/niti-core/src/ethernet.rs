//! Ethernet policy, ownership, and observation shared with the system agent.
//!
//! Provider identity is pinned to the unique D-Bus owner observed for the
//! provider. Link identity is a fixed object path plus backend identity
//! (`nm:<device path>` or `netd:<ifindex>:<link path>`). Loss, replacement,
//! daemon restart and stale observation replies invalidate only the affected
//! configured interface generation.

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    future::Future,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::{
    providers::{Instance, LinkCapabilities, Manifest, ProviderVerification, PROVIDER_CONTRACT},
    ApiError, ConfiguredInterface, DaemonApi, EthernetBackend, InterfaceClaim, InterfaceOwnership,
    NetworkObservationOutcome, OwnershipState,
};
use futures::{stream::FuturesUnordered, StreamExt};
use serde::Deserialize;
use zbus::{
    fdo::DBusProxy, message::Type, names::OwnedUniqueName, MatchRule, MessageStream,
    OwnedObjectPath, OwnedVariant, Proxy,
};

mod execution;
mod policy;
pub use execution::{EthernetDriver, EthernetWriter, OwnershipWatch, Pair};
pub use policy::{OwnershipChange, OwnershipPolicy};

pub const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_MANAGER: &str = "org.freedesktop.NetworkManager";
const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const NM_ETHERNET: u32 = 1;
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const DBUS_DAEMON: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const PROPERTIES_CHANGED: &str = "PropertiesChanged";

pub const NETD: &str = "org.freedesktop.network1";
const NETD_PATH: &str = "/org/freedesktop/network1";
const NETD_MANAGER: &str = "org.freedesktop.network1.Manager";
const NETD_LINK: &str = "org.freedesktop.network1.Link";

const DEFAULT_PROVIDERS_D: &str = "/etc/niti/providers.d";
const NETWORK_CONFIG_FILE: &str = "network.json";
const ETHER_LINK_KIND: &str = "ether";
const DEFAULT_SYSFS_NET: &str = "/sys/class/net";
const ARPHRD_ETHER: u32 = 1;

/// Built-in NetworkManager provider id. Configuration is administrator-supplied,
/// but the registry identity and backend are fixed by this code.
pub const NETWORKMANAGER_PROVIDER_ID: &str = "networkmanager";
/// Built-in systemd-networkd provider id.
pub const NETWORKD_PROVIDER_ID: &str = "networkd";

/// Trusted backend identity used for registry verification. Other providers,
/// even available ones with `ether` operations, cannot impersonate a backend.
pub fn builtin_provider_identity(backend: EthernetBackend) -> &'static str {
    backend.builtin_identity()
}

pub fn builtin_provider_id(backend: EthernetBackend) -> &'static str {
    match backend {
        EthernetBackend::NetworkManager => NETWORKMANAGER_PROVIDER_ID,
        EthernetBackend::Networkd => NETWORKD_PROVIDER_ID,
    }
}

pub struct BuiltinProviders {
    _instances: [Instance; 2],
}

pub fn register_builtin_providers(api: &DaemonApi) -> Result<BuiltinProviders, ApiError> {
    let register = |backend| -> Result<Instance, ApiError> {
        let id = builtin_provider_id(backend);
        let identity = builtin_provider_identity(backend);
        let capabilities = LinkCapabilities {
            operations: ["reconfigure".to_owned(), "transfer".to_owned()].into(),
            lifecycle: Default::default(),
        };
        let routes = [(ETHER_LINK_KIND.to_owned(), capabilities)];
        api.providers().register(Manifest {
            id: id.to_owned(),
            identity: identity.to_owned(),
            contract: PROVIDER_CONTRACT.to_owned(),
            minors: [0].into(),
            declared: routes.clone().into(),
            routes: routes.clone().into(),
        })?;
        let instance = api.providers().bind(id, identity)?;
        api.providers().update(&instance, 0, 1, routes.into())?;
        Ok(instance)
    };
    Ok(BuiltinProviders {
        _instances: [
            register(EthernetBackend::NetworkManager)?,
            register(EthernetBackend::Networkd)?,
        ],
    })
}

fn observer_instance(
    api: &DaemonApi,
    backend: EthernetBackend,
) -> Result<ProviderVerification, ApiError> {
    let id = builtin_provider_id(backend);
    let registry = api.providers();
    let instance = registry.verify_ready(id, builtin_provider_identity(backend))?;
    if !registry
        .snapshot()?
        .get(id)
        .is_some_and(|provider| provider.declared.contains_key(ETHER_LINK_KIND))
        || !registry.is_current(&instance)
    {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(instance)
}

fn valid_provider_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && !value.chars().any(char::is_control)
}

fn property_text(value: &OwnedVariant) -> Option<String> {
    value
        .downcast_ref::<&str>()
        .ok()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn property_u32(value: &OwnedVariant) -> Option<u32> {
    value.downcast_ref::<u32>().ok()
}

fn property_bool(value: &OwnedVariant) -> Option<bool> {
    value.downcast_ref::<bool>().ok()
}

/// A device-backed guest NIC can qualify. ARPHRD_ETHER alone also covers
/// software links and Wi-Fi interfaces.
fn ethernet_ifindex(sysfs_net: &Path, interface: &str) -> Option<i32> {
    if !crate::valid_interface_name(interface) {
        return None;
    }
    let root = sysfs_net.join(interface);
    if !fs::metadata(root.join("device")).ok()?.is_dir() {
        return None;
    }
    for marker in ["wireless", "phy80211"] {
        match fs::symlink_metadata(root.join(marker)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    let kind = fs::read_to_string(root.join("type")).ok()?;
    if kind.trim().parse::<u32>().ok()? != ARPHRD_ETHER {
        return None;
    }
    let index = fs::read_to_string(root.join("ifindex")).ok()?;
    index.trim().parse::<i32>().ok().filter(|index| *index > 0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigEntry {
    interface: String,
    provider_id: String,
    backend: String,
}

/// Trusted per-interface configuration under `/etc/niti/providers.d/network.json`.
///
/// The directory and file must be regular, non-symlink, owned by the configured
/// owner and not writable by group/other. The file is a strict JSON array of
/// `{"interface": "...", "provider_id": "...", "backend": "networkmanager"|"networkd"}`
/// objects with unique interfaces. A missing directory/file is an empty
/// configuration; a malformed or unprotected configuration rejects as a whole
/// (no partial application, no default provider chosen from a service name).
#[derive(Clone, Debug)]
pub struct NetworkProviderConfig {
    root: PathBuf,
    owner: u32,
}

impl NetworkProviderConfig {
    pub fn system() -> Self {
        Self {
            root: PathBuf::from(DEFAULT_PROVIDERS_D),
            owner: 0,
        }
    }

    pub fn fixture(root: PathBuf, owner: u32) -> Self {
        Self { root, owner }
    }

    fn protected(&self, path: &Path) -> Result<fs::Metadata, ApiError> {
        let metadata = fs::symlink_metadata(path).map_err(|_| ApiError::ServiceUnavailable)?;
        if metadata.uid() != self.owner || metadata.mode() & 0o022 != 0 {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(metadata)
    }

    pub fn desired(&self, interface: &str) -> Result<EthernetBackend, ApiError> {
        Self::assignment(self.load()?, interface)
    }

    fn assignment(
        entries: Vec<ConfiguredInterface>,
        interface: &str,
    ) -> Result<EthernetBackend, ApiError> {
        entries
            .into_iter()
            .find(|entry| entry.interface == interface)
            .map(|entry| entry.backend)
            .ok_or(ApiError::Conflict)
    }

    pub fn load(&self) -> Result<Vec<ConfiguredInterface>, ApiError> {
        match fs::symlink_metadata(&self.root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(ApiError::ServiceUnavailable),
            Ok(_) => {}
        }
        if !self.protected(&self.root)?.is_dir() {
            return Err(ApiError::ServiceUnavailable);
        }
        let path = self.root.join(NETWORK_CONFIG_FILE);
        let expected = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(ApiError::ServiceUnavailable),
            Ok(metadata) => metadata,
        };
        if !expected.is_file() || expected.nlink() != 1 {
            return Err(ApiError::ServiceUnavailable);
        }
        const MAX_CONFIG_BYTES: usize = 64 * 1024;
        if expected.len() > MAX_CONFIG_BYTES as u64 {
            return Err(ApiError::InvalidArg);
        }
        let mut options = fs::OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = options
            .open(&path)
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let metadata = file.metadata().map_err(|_| ApiError::ServiceUnavailable)?;
        if metadata.dev() != expected.dev()
            || metadata.ino() != expected.ino()
            || metadata.uid() != self.owner
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
            || !metadata.is_file()
        {
            return Err(ApiError::ServiceUnavailable);
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| ApiError::ServiceUnavailable)?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ApiError::InvalidArg);
        }
        let entries: Vec<ConfigEntry> =
            serde_json::from_slice(&bytes).map_err(|_| ApiError::InvalidArg)?;
        let mut seen = BTreeSet::new();
        let mut configured = Vec::with_capacity(entries.len());
        for entry in entries {
            let backend = EthernetBackend::parse(&entry.backend).ok_or(ApiError::InvalidArg)?;
            if !crate::valid_interface_name(&entry.interface)
                || !valid_provider_id(&entry.provider_id)
                || entry.provider_id != builtin_provider_id(backend)
                || !seen.insert(entry.interface.clone())
            {
                return Err(ApiError::InvalidArg);
            }
            configured.push(ConfiguredInterface {
                interface: entry.interface,
                provider_id: entry.provider_id,
                backend,
            });
        }
        Ok(configured)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedIdentity {
    pub backend: EthernetBackend,
    pub service_owner: String,
    pub link_identity: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    Owner(ObservedIdentity),
    Unresolved,
    Conflict,
    Mismatch,
}

enum BackendProbe {
    Owner(ObservedIdentity),
    NotOwner(Option<ObservedIdentity>),
    Conflict,
    Unavailable,
}

type Objects = BTreeSet<(EthernetBackend, String)>;

async fn pin_owner(
    dbus: &DBusProxy<'_>,
    service: &'static str,
) -> Result<Option<OwnedUniqueName>, ApiError> {
    let name = service
        .try_into()
        .map_err(|_| ApiError::ServiceUnavailable)?;
    match dbus.get_name_owner(name).await {
        Ok(owner) => Ok(Some(owner)),
        Err(zbus::fdo::Error::NameHasNoOwner(_)) => Ok(None),
        Err(_) => Err(ApiError::ServiceUnavailable),
    }
}

async fn get_all(
    bus: &zbus::Connection,
    owner: &OwnedUniqueName,
    path: &OwnedObjectPath,
    interface: &'static str,
) -> Result<HashMap<String, OwnedVariant>, zbus::Error> {
    let proxy = Proxy::new_owned(bus.clone(), owner.clone(), path.clone(), PROPERTIES).await?;
    proxy.call("GetAll", &(interface,)).await
}

async fn probe_nm(
    bus: &zbus::Connection,
    owner: &OwnedUniqueName,
    interface: &str,
    mut unrelated: Option<&mut Objects>,
) -> BackendProbe {
    let manager = match Proxy::new_owned(bus.clone(), owner.clone(), NM_PATH, NM_MANAGER).await {
        Ok(manager) => manager,
        Err(_) => return BackendProbe::Unavailable,
    };
    let devices: Vec<OwnedObjectPath> = match manager.call("GetDevices", &()).await {
        Ok(devices) => devices,
        Err(_) => return BackendProbe::Unavailable,
    };
    let mut matches = Vec::new();
    for path in devices {
        if path.as_str() == "/" {
            return BackendProbe::Unavailable;
        }
        let props = match get_all(bus, owner, &path, NM_DEVICE_IFACE).await {
            Ok(props) => props,
            Err(_) => return BackendProbe::Unavailable,
        };
        let Some(device_interface) = props.get("Interface").and_then(property_text) else {
            return BackendProbe::Unavailable;
        };
        if device_interface != interface {
            if let Some(objects) = &mut unrelated {
                objects.insert((EthernetBackend::NetworkManager, path.to_string()));
            }
            continue;
        }
        let Some(kind) = props.get("DeviceType").and_then(property_u32) else {
            return BackendProbe::Unavailable;
        };
        let Some(managed) = props.get("Managed").and_then(property_bool) else {
            return BackendProbe::Unavailable;
        };
        if kind != NM_ETHERNET {
            return BackendProbe::Conflict;
        }
        matches.push((path, managed));
    }
    if matches.len() > 1 {
        return BackendProbe::Conflict;
    }
    match matches.pop() {
        None => BackendProbe::NotOwner(None),
        Some((device, managed)) => {
            let identity = ObservedIdentity {
                backend: EthernetBackend::NetworkManager,
                service_owner: owner.to_string(),
                link_identity: format!("nm:{}", device.as_str()),
            };
            if managed {
                BackendProbe::Owner(identity)
            } else {
                BackendProbe::NotOwner(Some(identity))
            }
        }
    }
}

async fn probe_netd(
    bus: &zbus::Connection,
    owner: &OwnedUniqueName,
    interface: &str,
    ifindex: i32,
    mut unrelated: Option<&mut Objects>,
) -> BackendProbe {
    let manager = match Proxy::new_owned(bus.clone(), owner.clone(), NETD_PATH, NETD_MANAGER).await
    {
        Ok(manager) => manager,
        Err(_) => return BackendProbe::Unavailable,
    };
    let links: Vec<(i32, String, OwnedObjectPath)> = match manager.call("ListLinks", &()).await {
        Ok(links) => links,
        Err(_) => return BackendProbe::Unavailable,
    };
    let mut matching = Vec::new();
    for (index, name, path) in &links {
        if *index <= 0 || path.as_str() == "/" {
            return BackendProbe::Unavailable;
        }
        if (name == interface) != (*index == ifindex) {
            return BackendProbe::Conflict;
        }
        if name == interface {
            matching.push((*index, path.clone()));
        } else if let Some(objects) = &mut unrelated {
            objects.insert((EthernetBackend::Networkd, path.to_string()));
        }
    }
    if matching.len() > 1 {
        return BackendProbe::Conflict;
    }
    let Some((index, path)) = matching.pop() else {
        return BackendProbe::NotOwner(None);
    };
    let duplicates = links
        .iter()
        .filter(|(other_index, other_name, other_path)| {
            *other_index == index || other_name == interface || other_path == &path
        })
        .count();
    if duplicates != 1 {
        return BackendProbe::Conflict;
    }
    let props = match get_all(bus, owner, &path, NETD_LINK).await {
        Ok(props) => props,
        Err(_) => return BackendProbe::Unavailable,
    };
    let Some(admin) = props.get("AdministrativeState").and_then(property_text) else {
        return BackendProbe::Unavailable;
    };
    let identity = ObservedIdentity {
        backend: EthernetBackend::Networkd,
        service_owner: owner.to_string(),
        link_identity: format!("netd:{index}:{}", path.as_str()),
    };
    match admin.as_str() {
        "configured" | "configuring" | "failed" => BackendProbe::Owner(identity),
        "unmanaged" => BackendProbe::NotOwner(Some(identity)),
        _ => BackendProbe::Unavailable,
    }
}

fn combine_probes(nm: BackendProbe, netd: BackendProbe) -> Observation {
    match (nm, netd) {
        (BackendProbe::Conflict, _) | (_, BackendProbe::Conflict) => Observation::Conflict,
        (BackendProbe::Owner(_), BackendProbe::Owner(_)) => Observation::Conflict,
        (BackendProbe::Owner(identity), BackendProbe::NotOwner(_))
        | (BackendProbe::NotOwner(_), BackendProbe::Owner(identity)) => {
            Observation::Owner(identity)
        }
        _ => Observation::Unresolved,
    }
}

fn matches_row(identity: &ObservedIdentity, row: &InterfaceOwnership) -> bool {
    row.verified_backend == Some(identity.backend)
        && row.service_owner.as_ref() == Some(&identity.service_owner)
        && row.link_identity.as_ref() == Some(&identity.link_identity)
}

/// Read-only native observer. It never activates services (checks name owners
/// first) and pins each request to the unique owner and to the link's exact
/// backend identity. The same owners are checked again after the reads.
#[derive(Clone)]
pub struct NetworkObserver {
    bus: zbus::Connection,
    sysfs_net: PathBuf,
}

impl NetworkObserver {
    pub fn new(bus: zbus::Connection) -> Self {
        Self {
            bus,
            sysfs_net: PathBuf::from(DEFAULT_SYSFS_NET),
        }
    }

    pub fn fixture(bus: zbus::Connection, sysfs_net: PathBuf) -> Self {
        Self { bus, sysfs_net }
    }

    pub fn bus(&self) -> &zbus::Connection {
        &self.bus
    }

    pub async fn subscribe_signals(&self) -> Result<(MessageStream, Owners), ApiError> {
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .build()
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let mut stream = MessageStream::for_match_rule(rule, &self.bus, None)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let owners = Owners::initial(&mut stream, Owners::pin(&self.bus)).await?;
        Ok((stream, owners))
    }

    pub async fn observe(&self, interface: &str) -> Observation {
        if !crate::valid_interface_name(interface) {
            return Observation::Mismatch;
        }
        let Ok((mut stream, owners)) = self.subscribe_signals().await else {
            return Observation::Unresolved;
        };
        self.observe_with_signals(interface, &mut stream, &owners, &mut Objects::new())
            .await
            .ok()
            .flatten()
            .unwrap_or(Observation::Unresolved)
    }

    async fn probes(
        &self,
        interface: &str,
        owners: &Owners,
        unrelated: &mut Objects,
    ) -> Result<(BackendProbe, BackendProbe), ApiError> {
        let index = ethernet_ifindex(&self.sysfs_net, interface).ok_or(ApiError::Conflict)?;
        let nm = match &owners.nm {
            Some(owner) => probe_nm(&self.bus, owner, interface, Some(unrelated)).await,
            None => BackendProbe::NotOwner(None),
        };
        let netd = match &owners.netd {
            Some(owner) => probe_netd(&self.bus, owner, interface, index, Some(unrelated)).await,
            None => BackendProbe::NotOwner(None),
        };
        if Owners::pin(&self.bus).await.as_ref() != Ok(owners)
            || ethernet_ifindex(&self.sysfs_net, interface) != Some(index)
        {
            return Err(ApiError::Conflict);
        }
        Ok((nm, netd))
    }

    async fn observe_with_signals(
        &self,
        interface: &str,
        stream: &mut MessageStream,
        owners: &Owners,
        unrelated: &mut Objects,
    ) -> Result<Option<Observation>, ApiError> {
        let read = async {
            match self.probes(interface, owners, unrelated).await {
                Ok((nm, netd)) => combine_probes(nm, netd),
                Err(_) => Observation::Unresolved,
            }
        };
        let (observation, changed) = while_stable(stream, owners, read).await?;
        // Only a stable enumeration can prove a property belongs to another
        // interface. Identity and membership changes never qualify.
        Ok(changed.is_subset(unrelated).then_some(observation))
    }

    pub async fn refresh(
        &self,
        api: &DaemonApi,
        interface: &str,
    ) -> Result<InterfaceOwnership, ApiError> {
        let state = api.state();
        let mut generation = state.begin_network_observation(interface).await?;
        loop {
            if let Some(row) = self.refresh_generation(api, interface, generation).await? {
                return Ok(row);
            }
            generation = state
                .restart_network_observation(interface, generation)
                .await?;
        }
    }

    // Only a change to the enumerated objects calls for a fresh snapshot.
    async fn refresh_generation(
        &self,
        api: &DaemonApi,
        interface: &str,
        generation: u64,
    ) -> Result<Option<InterfaceOwnership>, ApiError> {
        let state = api.state();
        let configured = state.interface_ownership(interface).await?;
        if configured.revoked_by_link_change(generation) {
            return Ok(None);
        }
        if configured.generation != generation {
            return Err(ApiError::Conflict);
        }
        let provider_id = configured
            .configured_provider_id
            .ok_or(ApiError::Conflict)?;
        let backend = configured.configured_backend.ok_or(ApiError::Conflict)?;
        let unresolved = state.commit_network_observation(
            interface,
            generation,
            NetworkObservationOutcome::Unresolved,
        );
        let Ok(instance) = observer_instance(api, backend) else {
            return unresolved.await.map(Some);
        };
        if instance.provider_id != provider_id {
            return unresolved.await.map(Some);
        }
        let Ok((mut stream, owners)) = self.subscribe_signals().await else {
            return unresolved.await.map(Some);
        };
        let mut unrelated = Objects::new();
        let observation = self
            .observe_with_signals(interface, &mut stream, &owners, &mut unrelated)
            .await
            .map(|snapshot| snapshot.unwrap_or(Observation::Unresolved));
        if !api.providers().is_current(&instance) {
            return unresolved.await.map(Some);
        }
        let outcome = match observation {
            Ok(Observation::Owner(identity)) if identity.backend == backend => {
                NetworkObservationOutcome::Verified {
                    provider_id,
                    backend,
                    provider_epoch: instance.epoch,
                    service_owner: identity.service_owner,
                    link_identity: identity.link_identity,
                }
            }
            Ok(Observation::Owner(_) | Observation::Mismatch) => {
                NetworkObservationOutcome::Mismatch
            }
            Ok(Observation::Conflict) => NetworkObservationOutcome::Conflict,
            Err(ApiError::Conflict) => return Ok(None),
            Ok(Observation::Unresolved) | Err(_) => return unresolved.await.map(Some),
        };
        let commit = state.commit_network_observation(interface, generation, outcome);
        tokio::select! {
            biased;
            change = async {
                loop {
                    match next_change(&mut stream, &owners).await {
                        Ok(Change::Property(object)) if unrelated.contains(&object) => continue,
                        change => break change,
                    }
                }
            } => {
                if matches!(change, Ok(Change::Object { .. })) {
                    return Ok(None);
                }
            }
            result = commit => {
                // The monitor is already subscribed while this probe pins its owners.
                if matches!(result, Err(ApiError::Conflict))
                    && state.interface_ownership(interface).await?.revoked_by_link_change(generation)
                {
                    return Ok(None);
                }
                let row = result?;
                if api.providers().is_current(&instance) {
                    return Ok(Some(row));
                }
            }
        }
        state
            .invalidate_network_observation_token(interface, generation, backend, "stale")
            .await?;
        Err(ApiError::Conflict)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteCandidate {
    owner: InterfaceOwnership,
    last_write: Option<i64>,
}

/// Configured interface ownership, observation and signal-driven invalidation.
#[derive(Clone)]
pub struct EthernetOwnership {
    api: std::sync::Arc<DaemonApi>,
    observer: NetworkObserver,
    config: NetworkProviderConfig,
    policy: std::sync::Arc<tokio::sync::RwLock<()>>,
    recovery: std::sync::Arc<tokio::sync::Notify>,
    policy_runtime: std::sync::Arc<policy::PolicyRuntime>,
}

impl EthernetOwnership {
    pub fn new(
        api: std::sync::Arc<DaemonApi>,
        bus: zbus::Connection,
        config: NetworkProviderConfig,
    ) -> Self {
        Self {
            api,
            observer: NetworkObserver::new(bus),
            config,
            policy: Default::default(),
            recovery: Default::default(),
            policy_runtime: Default::default(),
        }
    }

    pub fn fixture(
        api: std::sync::Arc<DaemonApi>,
        bus: zbus::Connection,
        config: NetworkProviderConfig,
        sysfs_net: PathBuf,
    ) -> Self {
        Self {
            api,
            observer: NetworkObserver::fixture(bus, sysfs_net),
            config,
            policy: Default::default(),
            recovery: Default::default(),
            policy_runtime: Default::default(),
        }
    }

    async fn load_policy(&self) -> Result<Vec<ConfiguredInterface>, ApiError> {
        match self.config.load() {
            Ok(entries) => Ok(entries),
            Err(error) => {
                self.api
                    .state()
                    .invalidate_network_configuration("config")
                    .await?;
                Err(error)
            }
        }
    }

    async fn resolve_effective_policy(
        &self,
        state: &crate::StateManager,
        mut entries: Vec<ConfiguredInterface>,
        confirmed: Option<(&str, &ObservedIdentity)>,
        map_error: impl Fn(ApiError) -> ApiError + Send,
    ) -> Result<(Vec<ConfiguredInterface>, bool), ApiError> {
        let pending = state
            .pending_ethernet_transfer()
            .await
            .map_err(|error| map_error(error))?;
        if let Some((_, _, interface, _)) = &pending {
            let row = state
                .interface_ownership(interface)
                .await
                .map_err(|error| map_error(error))?;
            entries.retain(|entry| entry.interface != *interface);
            entries.push(ConfiguredInterface {
                interface: interface.clone(),
                provider_id: row.configured_provider_id.ok_or(ApiError::Conflict)?,
                backend: row.configured_backend.ok_or(ApiError::Conflict)?,
            });
        }
        for policy in state
            .ethernet_policies()
            .await
            .map_err(|error| map_error(error))?
        {
            if pending
                .as_ref()
                .is_some_and(|(_, _, interface, _)| interface == &policy.interface)
            {
                continue;
            }
            let Some(index) = entries.iter().position(|entry| {
                entry.interface == policy.interface && entry.backend == policy.backend
            }) else {
                continue;
            };
            let row = match state.interface_ownership(&policy.interface).await {
                Ok(row) => row,
                Err(ApiError::NotFound) => continue,
                Err(error) => return Err(map_error(error)),
            };
            let Some(previous) = row.configured_backend else {
                continue;
            };
            let target = entries[index].backend;
            if previous == target {
                continue;
            }
            let observation = match confirmed {
                Some((interface, identity)) if interface == policy.interface.as_str() => {
                    Observation::Owner(identity.clone())
                }
                _ => self.observer.observe(&policy.interface).await,
            };
            if matches!(
                &observation,
                Observation::Owner(identity) if identity.backend == target
            ) {
                continue;
            }
            entries[index].provider_id = row
                .configured_provider_id
                .clone()
                .ok_or(ApiError::Conflict)?;
            entries[index].backend = previous;
            if row.state == OwnershipState::Verified
                && !matches!(
                    &observation,
                    Observation::Owner(identity)
                        if identity.backend == previous && matches_row(identity, &row)
                )
            {
                state
                    .invalidate_network_observation_token(
                        &policy.interface,
                        row.generation,
                        previous,
                        "config",
                    )
                    .await
                    .map_err(|error| map_error(error))?;
            }
        }
        Ok((entries, pending.is_some()))
    }

    /// Load the trusted configuration and observe every added, changed or
    /// unverified entry. An invalid configuration clears all configured
    /// ownership rows and blocks refreshes until valid input is loaded.
    pub async fn reload_config(&self) -> Result<Vec<InterfaceOwnership>, ApiError> {
        let _exclusive = self.policy.write().await;
        let entries = self.load_policy().await?;
        let state = self.api.state();
        let (entries, pending) = self
            .resolve_effective_policy(state, entries, None, |error| error)
            .await?;
        let (rows, mut observe) = self
            .api
            .state()
            .replace_configured_interfaces_tracking(&entries)
            .await?;
        for row in rows {
            if let (OwnershipState::Verified, Some(backend)) = (row.state, row.configured_backend) {
                let current = observer_instance(&self.api, backend);
                if !current.is_ok_and(|v| Some(v.epoch) == row.verified_provider_epoch) {
                    observe.push(row.interface);
                }
            }
        }
        for interface in observe {
            match self.observer.refresh(&self.api, &interface).await {
                Ok(_) | Err(ApiError::Conflict) => {}
                Err(error) => return Err(error),
            }
        }
        self.refresh_policy_proposals().await?;
        // Other interfaces are ready, but the quarantined assignment still needs a reload.
        if pending {
            return Err(ApiError::Conflict);
        }
        state.network_ownership_snapshot().await
    }

    pub async fn refresh(&self, interface: &str) -> Result<InterfaceOwnership, ApiError> {
        self.observer.refresh(&self.api, interface).await
    }

    pub fn config(&self) -> &NetworkProviderConfig {
        &self.config
    }

    pub async fn current(&self, interface: &str) -> Result<WriteCandidate, ApiError> {
        let (owner, last_write) = self.api.state().network_write_candidate(interface).await?;
        Ok(WriteCandidate { owner, last_write })
    }

    /// Establish the read-only signal stream synchronously, then spawn the
    /// monitor task. Callers invoke this before the initial configuration
    /// snapshot so no startup gap exists. It never writes provider state or
    /// contacts the legacy agent.
    pub async fn start_monitor(&self) -> Result<tokio::task::JoinHandle<()>, ApiError> {
        let (stream, owners) = self.observer.subscribe_signals().await?;
        let ownership = self.clone();
        Ok(tokio::spawn(async move {
            if ownership.monitor(stream, owners).await.is_err() {
                let _ = ownership
                    .api
                    .state()
                    .invalidate_network_ownership(None, None, "monitor_lost")
                    .await;
            }
        }))
    }

    async fn monitor(&self, mut stream: MessageStream, mut owners: Owners) -> Result<(), ApiError> {
        let state = self.api.state();
        let mut checks = FuturesUnordered::new();
        loop {
            let change = tokio::select! {
                biased;
                change = next_change(&mut stream, &owners) => change?,
                Some((check, confirmed)) = checks.next(), if !checks.is_empty() => {
                    state.finish_network_recheck(check, confirmed).await?;
                    continue;
                }
            };
            let (backend, pending) = match change {
                Change::Owner(backend, owner) => {
                    let present = owner.is_some();
                    match backend {
                        EthernetBackend::NetworkManager => owners.nm = owner,
                        EthernetBackend::Networkd => owners.netd = owner,
                    }
                    (
                        backend,
                        state.begin_network_rechecks(backend, None, present).await?,
                    )
                }
                Change::Object {
                    backend,
                    path,
                    removed,
                } => (
                    backend,
                    state
                        .begin_network_rechecks(backend, Some(&path), !removed)
                        .await?,
                ),
                Change::Property((backend, _)) => {
                    (backend, state.recheck_network_status(backend).await?)
                }
            };
            let owner = match backend {
                EthernetBackend::NetworkManager => &owners.nm,
                EthernetBackend::Networkd => &owners.netd,
            };
            if let Some(owner) = owner {
                for (row, check) in pending {
                    checks.push(self.recheck(row, backend, owner.clone(), check));
                }
            }
        }
    }

    async fn recheck(
        &self,
        row: InterfaceOwnership,
        backend: EthernetBackend,
        owner: OwnedUniqueName,
        check: i64,
    ) -> (i64, bool) {
        let bus = &self.observer.bus;
        let Some(index) = ethernet_ifindex(&self.observer.sysfs_net, &row.interface) else {
            return (check, false);
        };
        let probe = match backend {
            EthernetBackend::NetworkManager => probe_nm(bus, &owner, &row.interface, None).await,
            EthernetBackend::Networkd => probe_netd(bus, &owner, &row.interface, index, None).await,
        };
        let confirmed = match probe {
            BackendProbe::NotOwner(_) => row.verified_backend != Some(backend),
            BackendProbe::Owner(identity) => {
                row.verified_backend == Some(backend)
                    && row.service_owner.as_ref() == Some(&identity.service_owner)
                    && row.link_identity.as_ref() == Some(&identity.link_identity)
            }
            _ => false,
        };
        (
            check,
            confirmed && ethernet_ifindex(&self.observer.sysfs_net, &row.interface) == Some(index),
        )
    }
}

#[derive(Default, PartialEq)]
pub struct Owners {
    pub nm: Option<OwnedUniqueName>,
    pub netd: Option<OwnedUniqueName>,
}

enum Change {
    Owner(EthernetBackend, Option<OwnedUniqueName>),
    Property((EthernetBackend, String)),
    Object {
        backend: EthernetBackend,
        path: String,
        removed: bool,
    },
}

impl Owners {
    pub async fn initial(
        stream: &mut MessageStream,
        snapshot: impl Future<Output = Result<Self, ApiError>>,
    ) -> Result<Self, ApiError> {
        tokio::pin!(snapshot);
        let unknown = Self::default();
        let mut nm = None;
        let mut netd = None;
        // The last bus transition for a name supersedes a racing snapshot,
        // including a transition to no owner. No provider reads have begun.
        loop {
            tokio::select! {
                change = next_change(stream, &unknown) => match change? {
                    Change::Owner(EthernetBackend::NetworkManager, owner) => nm = Some(owner),
                    Change::Owner(EthernetBackend::Networkd, owner) => netd = Some(owner),
                    Change::Object { .. } | Change::Property(_) => {}
                },
                result = &mut snapshot => {
                    let pinned = result?;
                    return Ok(Self {
                        nm: nm.unwrap_or(pinned.nm),
                        netd: netd.unwrap_or(pinned.netd),
                    });
                }
            }
        }
    }

    async fn pin(bus: &zbus::Connection) -> Result<Self, ApiError> {
        let dbus = DBusProxy::new(bus)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let (nm, netd) = tokio::try_join!(pin_owner(&dbus, NM), pin_owner(&dbus, NETD))?;
        Ok(Self { nm, netd })
    }

    fn change(&self, message: &zbus::Message) -> Result<Option<Change>, ApiError> {
        let header = message.header();
        if header.message_type() != Type::Signal {
            return Ok(None);
        }
        let (Some(sender), Some(interface), Some(member), Some(path)) = (
            header.sender(),
            header.interface(),
            header.member(),
            header.path(),
        ) else {
            return Ok(None);
        };
        let from_nm = self
            .nm
            .as_ref()
            .is_some_and(|owner| owner.as_str() == sender.as_str());
        let from_netd = self
            .netd
            .as_ref()
            .is_some_and(|owner| owner.as_str() == sender.as_str());
        let member = member.as_str();
        let (backend, path) = match (interface.as_str(), member) {
            (DBUS_DAEMON, "NameOwnerChanged")
                if sender.as_str() == DBUS_DAEMON && path.as_str() == DBUS_PATH =>
            {
                let (name, old, new) = message
                    .body()
                    .deserialize::<(String, String, String)>()
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                let backend = match name.as_str() {
                    NM => EthernetBackend::NetworkManager,
                    NETD => EthernetBackend::Networkd,
                    _ => return Ok(None),
                };
                if old == new {
                    return Ok(None);
                }
                let owner = if new.is_empty() {
                    None
                } else {
                    Some(OwnedUniqueName::try_from(new).map_err(|_| ApiError::ServiceUnavailable)?)
                };
                return Ok(Some(Change::Owner(backend, owner)));
            }
            (PROPERTIES, PROPERTIES_CHANGED) if from_nm || from_netd => {
                type Update = (String, HashMap<String, OwnedVariant>, Vec<String>);
                let (iface, changed, invalidated) = message
                    .body()
                    .deserialize::<Update>()
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                let (backend, identity, status): (_, &[&str], &[&str]) = match iface.as_str() {
                    NM_DEVICE_IFACE if from_nm => (
                        EthernetBackend::NetworkManager,
                        &["Interface"],
                        &["DeviceType", "Managed"],
                    ),
                    NETD_LINK if from_netd => (
                        EthernetBackend::Networkd,
                        &["Name", "IfIndex"],
                        &["AdministrativeState"],
                    ),
                    _ => return Ok(None),
                };
                let touches = |keys: &[&str]| {
                    changed
                        .keys()
                        .chain(&invalidated)
                        .any(|key| keys.contains(&key.as_str()))
                };
                if !touches(identity) {
                    return Ok(
                        touches(status).then(|| Change::Property((backend, path.to_string())))
                    );
                }
                (backend, path.to_string())
            }
            (NM_MANAGER, "DeviceAdded" | "DeviceRemoved")
                if from_nm && path.as_str() == NM_PATH =>
            {
                let path = message
                    .body()
                    .deserialize::<OwnedObjectPath>()
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                (EthernetBackend::NetworkManager, path.to_string())
            }
            (NETD_MANAGER, "LinkNew" | "LinkRemoved")
                if from_netd && path.as_str() == NETD_PATH =>
            {
                let path = message
                    .body()
                    .deserialize::<(i32, OwnedObjectPath)>()
                    .map(|(_, path)| path)
                    .or_else(|_| message.body().deserialize::<OwnedObjectPath>())
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                (EthernetBackend::Networkd, path.to_string())
            }
            _ => return Ok(None),
        };
        Ok(Some(Change::Object {
            backend,
            path,
            removed: matches!(member, "DeviceRemoved" | "LinkRemoved"),
        }))
    }
}

async fn next_change(stream: &mut MessageStream, owners: &Owners) -> Result<Change, ApiError> {
    while let Some(Ok(message)) = stream.next().await {
        if let Some(change) = owners.change(&message)? {
            return Ok(change);
        }
    }
    Err(ApiError::ServiceUnavailable)
}

async fn while_stable(
    stream: &mut MessageStream,
    owners: &Owners,
    read: impl Future<Output = Observation>,
) -> Result<(Observation, Objects), ApiError> {
    tokio::pin!(read);
    let mut changed = Objects::new();
    let mut removed = Objects::new();
    let mut topology_changed = false;
    loop {
        tokio::select! {
            biased;
            change = next_change(stream, owners) => match change? {
                Change::Property(object) => {
                    changed.insert(object);
                }
                Change::Owner(..) => return Err(ApiError::ServiceUnavailable),
                Change::Object { backend, path, removed: lost } => {
                    topology_changed = true;
                    if lost {
                        removed.insert((backend, path));
                    }
                }
            },
            result = &mut read => {
                if !topology_changed {
                    return Ok((result, changed));
                }
                if let Observation::Owner(identity) = &result {
                    let backend = identity.backend;
                    if backend.link_path(&identity.link_identity)
                        .is_some_and(|path| removed.contains(&(backend, path.to_owned())))
                    {
                        return Ok((Observation::Unresolved, changed));
                    }
                }
                return Err(ApiError::Conflict);
            }
        }
    }
}

/// Admission input supplied by the caller after its own D-Bus authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionAuthorization {
    Authorized,
    Denied,
}

impl DaemonApi {
    pub async fn admit_ethernet(
        &self,
        interface: &str,
        provider_id: &str,
        backend: EthernetBackend,
        operation: &str,
        authorization: AdmissionAuthorization,
        token: &str,
    ) -> Result<InterfaceClaim, ApiError> {
        if authorization != AdmissionAuthorization::Authorized {
            return Err(ApiError::AuthRequired);
        }
        if !crate::valid_interface_name(interface)
            || !valid_provider_id(provider_id)
            || !matches!(
                operation,
                "connect" | "disconnect" | "reconfigure" | "renew" | "transfer"
            )
            || token.is_empty()
            || token.len() > 128
            || token.chars().any(char::is_control)
        {
            return Err(ApiError::InvalidArg);
        }
        let current = self.state().interface_ownership(interface).await?;
        if provider_id != builtin_provider_id(backend) {
            return Err(ApiError::Conflict);
        }
        if current.state != OwnershipState::Verified
            || current.configured_provider_id.as_deref() != Some(provider_id)
            || current.configured_backend != Some(backend)
            || current.verified_provider_id.as_deref() != Some(provider_id)
            || current.verified_backend != Some(backend)
            || current.service_owner.is_none()
            || current.link_identity.is_none()
        {
            return Err(ApiError::Conflict);
        }
        let verification = self.providers().verify_operation(
            provider_id,
            builtin_provider_identity(backend),
            ETHER_LINK_KIND,
            operation,
        )?;
        if current.verified_provider_epoch != Some(verification.epoch) {
            return Err(ApiError::Conflict);
        }
        let claim = self
            .state()
            .claim_network_execution(
                interface,
                token,
                provider_id,
                backend,
                current.generation,
                operation,
                verification.epoch,
            )
            .await?;
        if !self.providers().is_current(&verification) {
            self.state()
                .invalidate_network_observation_token(
                    interface,
                    current.generation,
                    backend,
                    "provider_changed",
                )
                .await?;
            return Err(ApiError::Conflict);
        }
        Ok(claim)
    }
}
