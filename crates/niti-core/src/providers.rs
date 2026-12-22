use crate::{ApiError, ConnectionState, InterfaceOwnership, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tokio::sync::mpsc;

pub const PROVIDER_CONTRACT: &str = "org.niti.provider.v1";
const MINOR: u32 = 0;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkCapabilities {
    pub operations: BTreeSet<String>,
    pub lifecycle: BTreeSet<String>,
}

pub type Capabilities = BTreeMap<String, LinkCapabilities>;

pub struct Manifest {
    pub id: String,
    pub identity: String,
    pub contract: String,
    pub minors: BTreeSet<u32>,
    pub declared: Capabilities,
    pub routes: Capabilities,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderSnapshot {
    pub minor: u32,
    pub available: bool,
    pub declared: Capabilities,
    pub implemented: Capabilities,
}

#[derive(Clone, Debug)]
pub struct Instance {
    id: String,
    token: Arc<()>,
}

/// Snapshot of a verified provider binding. It is invalidated by any registry
/// mutation for that provider, including revocation and same-ID re-registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderVerification {
    pub provider_id: String,
    pub epoch: u64,
    pub identity: String,
    pub kind: String,
    pub operation: String,
}

struct Entry {
    identity: String,
    routes: Capabilities,
    token: Option<Arc<()>>,
    revision: Option<u64>,
    epoch: u64,
    snapshot: ProviderSnapshot,
}

impl Entry {
    fn check_instance(&self, instance: &Instance) -> Result<()> {
        if self.token.as_ref().is_some_and(|t| Arc::ptr_eq(t, &instance.token)) {
            Ok(())
        } else {
            Err(ApiError::Conflict)
        }
    }
}

pub enum ProviderChange {
    Registered(ProviderSnapshot),
    Updated(ProviderSnapshot),
    Lost(ProviderSnapshot),
    Removed,
}

pub struct NetworkCapabilities {
    pub providers: BTreeMap<String, ProviderSnapshot>,
    pub ethernet_ownership: BTreeMap<String, String>,
}

#[derive(Default)]
struct RegistryState {
    entries: BTreeMap<String, Entry>,
    owners: BTreeMap<String, String>,
    policy: BTreeMap<String, mpsc::Sender<()>>,
}

impl RegistryState {
    fn snapshot(&self) -> BTreeMap<String, ProviderSnapshot> {
        self.entries
            .iter()
            .map(|(id, e)| (id.clone(), e.snapshot.clone()))
            .collect()
    }

    fn visible(&self, rows: Vec<InterfaceOwnership>) -> BTreeMap<String, String> {
        rows.into_iter()
            .filter_map(|row| {
                let id = row.verified_provider_id?;
                let backend = row.verified_backend?;
                let entry = self.entries.get(&id)?;
                (id == backend.as_str()
                    && entry.identity == backend.builtin_identity()
                    && entry.token.is_some()
                    && entry.snapshot.available
                    && entry.snapshot.declared.contains_key("ether")
                    && Some(entry.epoch) == row.verified_provider_epoch)
                    .then_some((row.interface, id))
            })
            .collect()
    }
}

#[derive(Default)]
pub struct ProviderRegistry {
    state: Mutex<RegistryState>,
    publisher: OnceLock<mpsc::UnboundedSender<(String, ProviderChange)>>,
    ownership: OnceLock<mpsc::UnboundedSender<(String, Option<String>)>>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('\0')
}

impl ProviderRegistry {
    fn lock(&self) -> Result<MutexGuard<'_, RegistryState>> {
        self.state.lock().map_err(|_| ApiError::ServiceUnavailable)
    }

    pub(crate) fn network_capabilities(
        &self,
        rows: Vec<InterfaceOwnership>,
    ) -> Result<NetworkCapabilities> {
        let state = self.lock()?;
        Ok(NetworkCapabilities {
            providers: state.snapshot(),
            ethernet_ownership: state.visible(rows),
        })
    }

    pub fn subscribe_ownership(&self) -> Result<mpsc::UnboundedReceiver<(String, Option<String>)>> {
        let _state = self.lock()?;
        let (tx, rx) = mpsc::unbounded_channel();
        self.ownership.set(tx).map_err(|_| ApiError::Conflict)?;
        Ok(rx)
    }

    pub(crate) fn watch_policy(&self, interface: &str) -> Result<mpsc::Receiver<()>> {
        let mut state = self.lock()?;
        state.policy.retain(|_, tx| !tx.is_closed());
        if state.policy.contains_key(interface) {
            return Err(ApiError::Conflict);
        }
        let (tx, rx) = mpsc::channel(1);
        state.policy.insert(interface.to_owned(), tx);
        Ok(rx)
    }

    pub(crate) fn policy_wakeup(&self, interface: &str) -> Result<Option<mpsc::Sender<()>>> {
        Ok(self.lock()?.policy.get(interface).cloned())
    }

    fn notify_owner(
        &self,
        interface: &str,
        owner: Option<String>,
        policy: Option<&mpsc::Sender<()>>,
    ) {
        if let Some(tx) = policy {
            // One wakeup covers all changes until the next authoritative snapshot.
            let _ = tx.try_send(());
        }
        if let Some(tx) = self.ownership.get() {
            let _ = tx.send((interface.to_owned(), owner));
        }
    }

    fn revoke_epoch(&self, state: &mut RegistryState, id: &str) {
        state.owners.retain(|name, owner| {
            if owner == id {
                self.notify_owner(name, None, state.policy.get(name));
            }
            owner != id
        });
    }

    fn finish_ownership_commit(&self, state: &mut RegistryState, next: BTreeMap<String, String>) {
        for name in state.owners.keys() {
            if !next.contains_key(name) {
                self.notify_owner(name, None, state.policy.get(name));
            }
        }
        for (name, owner) in &next {
            if state.owners.get(name) != Some(owner) {
                self.notify_owner(name, Some(owner.clone()), state.policy.get(name));
            }
        }
        state.owners = next;
    }

    pub(crate) fn commit_ownership(
        &self,
        rows: Vec<InterfaceOwnership>,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // Serialize the SQLite commit and its delta with provider epoch changes.
        let mut state = self.lock()?;
        let next = state.visible(rows);
        commit()?;
        self.finish_ownership_commit(&mut state, next);
        Ok(())
    }

    pub(crate) fn commit_ownership_verified(
        &self,
        verification: &ProviderVerification,
        rows: Vec<InterfaceOwnership>,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // Re-check the exact target epoch while holding the registry lock
        // through the SQLite commit and its ordered ownership notification.
        let mut state = self.lock()?;
        if !Self::entry_is_current(&state, verification) {
            return Err(ApiError::Conflict);
        }
        let next = state.visible(rows);
        commit()?;
        self.finish_ownership_commit(&mut state, next);
        Ok(())
    }

    fn next_epoch() -> Result<u64> {
        // A replacement registry can share the same StateManager. Its SQLite
        // epochs must not alias earlier bindings before restart invalidation.
        static LAST_EPOCH: Mutex<i64> = Mutex::new(0);
        let mut epoch = LAST_EPOCH
            .lock()
            .map_err(|_| ApiError::ServiceUnavailable)?;
        *epoch = epoch.checked_add(1).ok_or(ApiError::Failed)?;
        Ok(*epoch as u64)
    }

    pub fn subscribe(&self) -> Result<mpsc::UnboundedReceiver<(String, ProviderChange)>> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.publisher.set(tx).map_err(|_| ApiError::Conflict)?;
        Ok(rx)
    }

    // Queue under the registry lock so notifications follow commit order.
    fn notify(&self, id: &str, change: ProviderChange) {
        if let Some(tx) = self.publisher.get() {
            let _ = tx.send((id.to_owned(), change));
        }
    }

    pub fn snapshot(&self) -> Result<BTreeMap<String, ProviderSnapshot>> {
        Ok(self.lock()?.snapshot())
    }

    /// Verify that the provider is registered with its trusted backend
    /// identity, has a bound instance and is ready for observation.
    pub fn verify_ready(&self, id: &str, expected_identity: &str) -> Result<ProviderVerification> {
        let state = self.lock()?;
        let entry = state.entries.get(id).ok_or(ApiError::NotFound)?;
        if entry.identity != expected_identity {
            return Err(ApiError::AuthRequired);
        }
        if entry.token.is_none() || !entry.snapshot.available {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(ProviderVerification {
            provider_id: id.to_owned(),
            epoch: entry.epoch,
            identity: entry.identity.clone(),
            kind: String::new(),
            operation: String::new(),
        })
    }

    /// Verify a bound provider's specifically implemented route and operation.
    pub fn verify_operation(
        &self,
        id: &str,
        expected_identity: &str,
        kind: &str,
        operation: &str,
    ) -> Result<ProviderVerification> {
        let state = self.lock()?;
        let entry = state.entries.get(id).ok_or(ApiError::NotFound)?;
        if entry.identity != expected_identity {
            return Err(ApiError::AuthRequired);
        }
        if entry.token.is_none() || !entry.snapshot.available {
            return Err(ApiError::ServiceUnavailable);
        }
        let implemented = entry
            .snapshot
            .implemented
            .get(kind)
            .ok_or(ApiError::ServiceUnavailable)?;
        if !implemented.operations.contains(operation) {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(ProviderVerification {
            provider_id: id.to_owned(),
            epoch: entry.epoch,
            identity: entry.identity.clone(),
            kind: kind.to_owned(),
            operation: operation.to_owned(),
        })
    }

    fn entry_is_current(state: &RegistryState, verification: &ProviderVerification) -> bool {
        let Some(entry) = state.entries.get(&verification.provider_id) else {
            return false;
        };
        if entry.epoch != verification.epoch
            || entry.identity != verification.identity
            || entry.token.is_none()
            || !entry.snapshot.available
        {
            return false;
        }
        if verification.kind.is_empty() && verification.operation.is_empty() {
            return true;
        }
        entry
            .snapshot
            .implemented
            .get(&verification.kind)
            .is_some_and(|caps| caps.operations.contains(&verification.operation))
    }

    /// True only while the exact verified provider epoch and route remain live.
    pub fn is_current(&self, verification: &ProviderVerification) -> bool {
        self.lock()
            .map(|state| Self::entry_is_current(&state, verification))
            .unwrap_or(false)
    }

    pub fn register(&self, manifest: Manifest) -> Result<()> {
        if !valid_name(&manifest.id)
            || !valid_name(&manifest.identity)
            || manifest.contract != PROVIDER_CONTRACT
            || !manifest.minors.contains(&MINOR)
            || manifest.declared.iter().any(|(kind, caps)| {
                !valid_name(kind)
                    || caps.operations.iter().any(|op| {
                        !matches!(op.as_str(), "connect" | "disconnect" | "reconfigure" | "renew")
                            && !(kind == "ether" && op == "transfer")
                    })
                    || caps.lifecycle.iter().any(|s| s.parse::<ConnectionState>().is_err())
            })
        {
            return Err(ApiError::InvalidArg);
        }
        let mut state = self.lock()?;
        if state.entries.contains_key(&manifest.id) {
            return Err(ApiError::Conflict);
        }
        let snapshot = ProviderSnapshot {
            minor: MINOR,
            available: false,
            declared: manifest.declared,
            implemented: Capabilities::new(),
        };
        state.entries.insert(
            manifest.id.clone(),
            Entry {
                identity: manifest.identity,
                routes: manifest.routes,
                token: None,
                revision: None,
                epoch: 0,
                snapshot: snapshot.clone(),
            },
        );
        self.notify(&manifest.id, ProviderChange::Registered(snapshot));
        Ok(())
    }

    pub fn bind(&self, id: &str, verified_identity: &str) -> Result<Instance> {
        let mut state = self.lock()?;
        let entry = state.entries.get_mut(id).ok_or(ApiError::NotFound)?;
        if entry.identity != verified_identity {
            return Err(ApiError::AuthRequired);
        }
        if entry.token.is_some() {
            return Err(ApiError::Conflict);
        }
        let token = Arc::new(());
        entry.token = Some(token.clone());
        Ok(Instance { id: id.into(), token })
    }

    pub fn update(
        &self,
        instance: &Instance,
        minor: u32,
        revision: u64,
        confirmed: Capabilities,
    ) -> Result<()> {
        let mut state = self.lock()?;
        let entry = state
            .entries
            .get_mut(&instance.id)
            .ok_or(ApiError::NotFound)?;
        entry.check_instance(instance)?;
        if minor != entry.snapshot.minor {
            return Err(ApiError::InvalidArg);
        }
        if entry.revision.is_some_and(|old| revision <= old) {
            return Err(ApiError::Conflict);
        }
        let mut implemented = Capabilities::new();
        for (kind, mut caps) in confirmed {
            let declared = entry.snapshot.declared.get(&kind).ok_or(ApiError::InvalidArg)?;
            if !caps.operations.is_subset(&declared.operations)
                || !caps.lifecycle.is_subset(&declared.lifecycle)
            {
                return Err(ApiError::InvalidArg);
            }
            if let Some(routes) = entry.routes.get(&kind) {
                caps.operations.retain(|op| routes.operations.contains(op));
                caps.lifecycle.retain(|state| routes.lifecycle.contains(state));
                implemented.insert(kind, caps);
            }
        }
        entry.epoch = Self::next_epoch()?;
        entry.revision = Some(revision);
        if !entry.snapshot.available || entry.snapshot.implemented != implemented {
            entry.snapshot.available = true;
            entry.snapshot.implemented = implemented;
            self.notify(&instance.id, ProviderChange::Updated(entry.snapshot.clone()));
        }
        self.revoke_epoch(&mut state, &instance.id);
        Ok(())
    }

    pub fn lost(&self, instance: &Instance) -> Result<()> {
        let mut state = self.lock()?;
        let entry = state
            .entries
            .get_mut(&instance.id)
            .ok_or(ApiError::NotFound)?;
        entry.check_instance(instance)?;
        entry.token = None;
        entry.epoch = 0;
        if entry.snapshot.available {
            entry.snapshot.available = false;
            entry.snapshot.implemented.clear();
            self.notify(&instance.id, ProviderChange::Lost(entry.snapshot.clone()));
        }
        self.revoke_epoch(&mut state, &instance.id);
        Ok(())
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let mut state = self.lock()?;
        state.entries.remove(id).ok_or(ApiError::NotFound)?;
        self.revoke_epoch(&mut state, id);
        self.notify(id, ProviderChange::Removed);
        Ok(())
    }
}
