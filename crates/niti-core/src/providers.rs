use crate::{ApiError, ConnectionState, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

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

struct Entry {
    identity: String,
    routes: Capabilities,
    token: Option<Arc<()>>,
    revision: Option<u64>,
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

#[derive(Default)]
pub struct ProviderRegistry(Mutex<BTreeMap<String, Entry>>);

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('\0')
}

impl ProviderRegistry {
    fn entries(&self) -> Result<MutexGuard<'_, BTreeMap<String, Entry>>> {
        self.0.lock().map_err(|_| ApiError::ServiceUnavailable)
    }

    pub fn snapshot(&self) -> Result<BTreeMap<String, ProviderSnapshot>> {
        Ok(self.entries()?.iter().map(|(id, e)| (id.clone(), e.snapshot.clone())).collect())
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
        entries.insert(manifest.id, Entry {
            identity: manifest.identity,
            routes: manifest.routes,
            token: None,
            revision: None,
            snapshot: ProviderSnapshot {
                minor: MINOR,
                available: false,
                declared: manifest.declared,
                implemented: Capabilities::new(),
            },
        });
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
        entry.revision = Some(revision);
        entry.snapshot.available = true;
        entry.snapshot.implemented = implemented;
        Ok(())
    }

    pub fn lost(&self, instance: &Instance) -> Result<()> {
        let mut entries = self.entries()?;
        let entry = entries.get_mut(&instance.id).ok_or(ApiError::NotFound)?;
        entry.check_instance(instance)?;
        entry.token = None;
        entry.snapshot.available = false;
        entry.snapshot.implemented.clear();
        Ok(())
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        self.entries()?.remove(id).ok_or(ApiError::NotFound)?;
        Ok(())
    }
}
