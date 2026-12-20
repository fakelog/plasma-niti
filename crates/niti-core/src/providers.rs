use crate::{ApiError, ConnectionState, Result};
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
    Removed,
}

#[derive(Default)]
pub struct ProviderRegistry {
    entries: Mutex<BTreeMap<String, Entry>>,
    publisher: OnceLock<mpsc::UnboundedSender<(String, ProviderChange)>>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('\0')
}

impl ProviderRegistry {
    fn entries(&self) -> Result<MutexGuard<'_, BTreeMap<String, Entry>>> {
        self.entries.lock().map_err(|_| ApiError::ServiceUnavailable)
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
        Ok(self.entries()?.iter().map(|(id, e)| (id.clone(), e.snapshot.clone())).collect())
    }

    /// Verify that the provider is registered with its trusted backend
    /// identity, has a bound instance and is ready for observation.
    pub fn verify_ready(&self, id: &str, expected_identity: &str) -> Result<ProviderVerification> {
        let entries = self.entries()?;
        let entry = entries.get(id).ok_or(ApiError::NotFound)?;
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
        let entries = self.entries()?;
        let entry = entries.get(id).ok_or(ApiError::NotFound)?;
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

    /// True only while the exact verified provider epoch and route remain live.
    pub fn is_current(&self, verification: &ProviderVerification) -> bool {
        let Ok(entries) = self.entries() else {
            return false;
        };
        let Some(entry) = entries.get(&verification.provider_id) else {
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

    pub fn register(&self, manifest: Manifest) -> Result<()> {
        if !valid_name(&manifest.id)
            || !valid_name(&manifest.identity)
            || manifest.contract != PROVIDER_CONTRACT
            || !manifest.minors.contains(&MINOR)
            || manifest.declared.iter().any(|(kind, caps)| {
                !valid_name(kind)
                    || caps.operations.iter().any(|op| {
                        !matches!(op.as_str(), "connect" | "disconnect" | "reconfigure" | "renew")
                    })
                    || caps.lifecycle.iter().any(|s| s.parse::<ConnectionState>().is_err())
            })
        {
            return Err(ApiError::InvalidArg);
        }
        let mut entries = self.entries()?;
        if entries.contains_key(&manifest.id) {
            return Err(ApiError::Conflict);
        }
        let snapshot = ProviderSnapshot {
            minor: MINOR,
            available: false,
            declared: manifest.declared,
            implemented: Capabilities::new(),
        };
        entries.insert(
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
        let mut entries = self.entries()?;
        let entry = entries.get_mut(id).ok_or(ApiError::NotFound)?;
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
        let mut entries = self.entries()?;
        let entry = entries.get_mut(&instance.id).ok_or(ApiError::NotFound)?;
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
        Ok(())
    }

    pub fn lost(&self, instance: &Instance) -> Result<()> {
        let mut entries = self.entries()?;
        let entry = entries.get_mut(&instance.id).ok_or(ApiError::NotFound)?;
        entry.check_instance(instance)?;
        entry.token = None;
        entry.epoch = 0;
        if entry.snapshot.available {
            entry.snapshot.available = false;
            entry.snapshot.implemented.clear();
            self.notify(&instance.id, ProviderChange::Updated(entry.snapshot.clone()));
        }
        Ok(())
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let mut entries = self.entries()?;
        entries.remove(id).ok_or(ApiError::NotFound)?;
        self.notify(id, ProviderChange::Removed);
        Ok(())
    }
}
