use super::*;
use crate::{OperationId, PolicySetError, PolicySetResult};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, Weak},
};
use tokio::sync::{mpsc, RwLock};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Proposal {
    expected: WriteCandidate,
    source: EthernetBackend,
    target: EthernetBackend,
}

#[derive(Default)]
pub(super) struct PolicyRuntime {
    proposals: Mutex<BTreeMap<String, Proposal>>,
    subscriptions: Mutex<BTreeMap<String, tokio::task::JoinHandle<()>>>,
    listeners: Mutex<BTreeMap<String, Vec<mpsc::Sender<()>>>>,
}

impl Drop for PolicyRuntime {
    fn drop(&mut self) {
        let subscriptions = match self.subscriptions.get_mut() {
            Ok(subscriptions) => subscriptions,
            Err(poisoned) => poisoned.into_inner(),
        };
        for handle in subscriptions.values() {
            handle.abort();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, ApiError> {
    mutex.lock().map_err(|_| ApiError::ServiceUnavailable)
}

impl PolicyRuntime {
    fn store_proposal(&self, interface: &str, proposal: Proposal) {
        if let Ok(mut proposals) = lock(&self.proposals) {
            proposals.insert(interface.to_owned(), proposal);
        }
    }

    fn clear_proposal(&self, interface: &str) {
        if let Ok(mut proposals) = lock(&self.proposals) {
            proposals.remove(interface);
        }
    }

    fn proposal(&self, interface: &str) -> Result<Option<Proposal>, ApiError> {
        Ok(lock(&self.proposals)?.get(interface).cloned())
    }

    fn watcher_interfaces(&self) -> Result<Vec<String>, ApiError> {
        Ok(lock(&self.subscriptions)?
            .iter()
            .filter(|(_, handle)| !handle.is_finished())
            .map(|(interface, _)| interface.clone())
            .collect())
    }

    fn add_listener(&self, interface: &str) -> Result<mpsc::Receiver<()>, ApiError> {
        let (tx, rx) = mpsc::channel(1);
        let mut listeners = lock(&self.listeners)?;
        let list = listeners.entry(interface.to_owned()).or_default();
        list.retain(|tx| !tx.is_closed());
        list.push(tx);
        Ok(rx)
    }

    fn notify_listeners(&self, interface: &str) {
        let Ok(mut listeners) = lock(&self.listeners) else {
            return;
        };
        let empty = if let Some(list) = listeners.get_mut(interface) {
            list.retain(|tx| !tx.is_closed());
            for tx in list.iter() {
                let _ = tx.try_send(());
            }
            list.is_empty()
        } else {
            false
        };
        if empty {
            listeners.remove(interface);
        }
    }
}

async fn compare_proposal(
    api: &DaemonApi,
    config: &NetworkProviderConfig,
    interface: &str,
) -> Result<(Option<Proposal>, bool), ApiError> {
    let persisted = match api.state().ethernet_policy(interface).await {
        Ok(target) => Some(target),
        Err(ApiError::NotFound) => None,
        Err(error) => return Err(error),
    };
    let snapshot = api.state().network_capabilities().await?;
    let Some(id) = snapshot.ethernet_ownership.get(interface) else {
        return Ok((None, persisted.is_some()));
    };
    let target = match persisted {
        Some(target) => {
            if config.desired(interface)? != target {
                return Ok((None, true));
            }
            target
        }
        None => config.desired(interface)?,
    };
    let source = EthernetBackend::parse(id).ok_or(ApiError::Conflict)?;
    if source == target {
        return Ok((None, persisted.is_some()));
    }
    let (owner, last_write) = api.state().network_write_candidate(interface).await?;
    if owner.verified_backend != Some(source) {
        return Err(ApiError::Conflict);
    }
    Ok((
        Some(Proposal {
            expected: WriteCandidate { owner, last_write },
            source,
            target,
        }),
        persisted.is_some(),
    ))
}

fn record_result(
    runtime: &PolicyRuntime,
    interface: &str,
    result: &Result<(Option<Proposal>, bool), ApiError>,
) {
    match result {
        Ok((Some(proposal), true)) => runtime.store_proposal(interface, proposal.clone()),
        _ => runtime.clear_proposal(interface),
    }
}

async fn watch_scope(
    runtime: Weak<PolicyRuntime>,
    api: Arc<DaemonApi>,
    config: NetworkProviderConfig,
    policy: Arc<RwLock<()>>,
    interface: String,
    mut changes: mpsc::Receiver<()>,
) {
    while changes.recv().await.is_some() {
        let Some(runtime) = runtime.upgrade() else {
            return;
        };
        let result = {
            let _read = policy.read().await;
            compare_proposal(&api, &config, &interface).await
        };
        record_result(&runtime, &interface, &result);
        runtime.notify_listeners(&interface);
    }
}

pub struct OwnershipPolicy {
    ownership: EthernetOwnership,
    interface: String,
    changes: mpsc::Receiver<()>,
    dirty: bool,
}

pub struct OwnershipChange {
    ownership: EthernetOwnership,
    expected: WriteCandidate,
    source: EthernetBackend,
    target: EthernetBackend,
}

impl EthernetOwnership {
    fn ensure_policy_watcher(&self, interface: &str) -> Result<bool, ApiError> {
        let mut subscriptions = lock(&self.policy_runtime.subscriptions)?;
        if subscriptions
            .get(interface)
            .is_some_and(|handle| !handle.is_finished())
        {
            return Ok(true);
        }
        if subscriptions.remove(interface).is_some() {
            self.policy_runtime.clear_proposal(interface);
        }
        let changes = match self.api.providers().watch_policy(interface) {
            Ok(changes) => changes,
            Err(ApiError::Conflict) => {
                if self.api.providers().policy_wakeup(interface)?.is_some() {
                    return Ok(false);
                }
                return Err(ApiError::Conflict);
            }
            Err(error) => return Err(error),
        };
        let handle = tokio::spawn(watch_scope(
            Arc::downgrade(&self.policy_runtime),
            self.api.clone(),
            self.config.clone(),
            self.policy.clone(),
            interface.to_owned(),
            changes,
        ));
        subscriptions.insert(interface.to_owned(), handle);
        Ok(true)
    }

    fn wake_policy(&self, interface: &str) -> Result<(), ApiError> {
        if let Some(tx) = self.api.providers().policy_wakeup(interface)? {
            let _ = tx.try_send(());
        }
        Ok(())
    }

    async fn refresh_proposal(&self, interface: &str) {
        let result = compare_proposal(&self.api, &self.config, interface).await;
        record_result(&self.policy_runtime, interface, &result);
    }

    pub(super) async fn refresh_policy_proposals(&self) -> Result<(), ApiError> {
        for interface in self.policy_runtime.watcher_interfaces()? {
            self.refresh_proposal(&interface).await;
            self.wake_policy(&interface)?;
        }
        Ok(())
    }

    pub async fn start_policies(&self) -> Result<(), ApiError> {
        let policies = self.api.state().ethernet_policies().await?;
        let _guard = self.policy.write().await;
        for policy in policies {
            let background = self.ensure_policy_watcher(&policy.interface)?;
            self.refresh_proposal(&policy.interface).await;
            if background {
                self.wake_policy(&policy.interface)?;
            }
        }
        Ok(())
    }

    pub async fn set_policy(
        &self,
        interface: &str,
        target: EthernetBackend,
        id: &OperationId,
    ) -> Result<(), ApiError> {
        self.set_policy_checked(interface, target, id, true)
            .await
            .map_err(|failure| match failure {
                PolicySetError::Conflict(_) => ApiError::Conflict,
                PolicySetError::Api(error) => error,
            })
    }

    pub async fn set_policy_checked(
        &self,
        interface: &str,
        target: EthernetBackend,
        id: &OperationId,
        caller_token: bool,
    ) -> PolicySetResult<()> {
        let changed = self
            .api
            .state()
            .set_ethernet_policy_checked(interface, target, id, &self.config, caller_token)
            .await?;
        if changed {
            let _read = self.policy.read().await;
            let background = self.ensure_policy_watcher(interface)?;
            self.refresh_proposal(interface).await;
            if background {
                self.wake_policy(interface)?;
            }
        }
        Ok(())
    }

    pub async fn transfer_candidate(
        &self,
        interface: &str,
        source: EthernetBackend,
        target: EthernetBackend,
    ) -> Result<WriteCandidate, ApiError> {
        if !crate::valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let _read = self.policy.read().await;
        let intent = match self.api.state().ethernet_policy(interface).await {
            Ok(intent) => intent,
            Err(ApiError::NotFound) => return self.current(interface).await,
            Err(error) => {
                self.policy_runtime.clear_proposal(interface);
                return Err(error);
            }
        };
        let staged = match self.config.desired(interface) {
            Ok(staged) => staged,
            Err(error) => {
                self.policy_runtime.clear_proposal(interface);
                return Err(error);
            }
        };
        if staged != intent {
            self.policy_runtime.clear_proposal(interface);
            return self.current(interface).await;
        }
        if intent != target {
            return Err(ApiError::Conflict);
        }
        if let Some(cached) = self.policy_runtime.proposal(interface)? {
            if cached.source == source && cached.target == target {
                match self.current(interface).await {
                    Ok(fresh) if fresh == cached.expected => return Ok(fresh),
                    Ok(_) => self.policy_runtime.clear_proposal(interface),
                    Err(error) => {
                        self.policy_runtime.clear_proposal(interface);
                        return Err(error);
                    }
                }
            }
        }
        let result = compare_proposal(&self.api, &self.config, interface).await;
        record_result(&self.policy_runtime, interface, &result);
        let (proposal, persisted) = result?;
        let proposal = proposal.ok_or(ApiError::Conflict)?;
        if !persisted || proposal.source != source || proposal.target != target {
            return Err(ApiError::Conflict);
        }
        let fresh = self.current(interface).await?;
        if fresh != proposal.expected {
            self.policy_runtime.clear_proposal(interface);
            return Err(ApiError::Conflict);
        }
        Ok(fresh)
    }

    pub fn watch_policy(&self, interface: &str) -> Result<OwnershipPolicy, ApiError> {
        if !crate::valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        if !self.ensure_policy_watcher(interface)? {
            return Err(ApiError::Conflict);
        }
        let changes = self.policy_runtime.add_listener(interface)?;
        Ok(OwnershipPolicy {
            ownership: self.clone(),
            interface: interface.to_owned(),
            changes,
            dirty: true,
        })
    }
}

impl OwnershipPolicy {
    pub fn configuration_changed(&mut self) {
        self.dirty = true;
    }

    pub async fn next(&mut self) -> Result<Option<OwnershipChange>, ApiError> {
        if self.dirty {
            let _ = self.changes.try_recv();
        } else {
            self.changes
                .recv()
                .await
                .ok_or(ApiError::ServiceUnavailable)?;
            self.dirty = true;
        }
        // Keep the wakeup pending if the caller cancels during the read.
        let result = self.compare().await;
        self.dirty = false;
        result
    }

    async fn compare(&self) -> Result<Option<OwnershipChange>, ApiError> {
        let ownership = &self.ownership;
        let _policy = ownership.policy.read().await;
        let result = compare_proposal(&ownership.api, &ownership.config, &self.interface).await;
        record_result(&ownership.policy_runtime, &self.interface, &result);
        let (proposal, _) = result?;
        Ok(proposal.map(|proposal| OwnershipChange {
            ownership: ownership.clone(),
            expected: proposal.expected,
            source: proposal.source,
            target: proposal.target,
        }))
    }
}

impl OwnershipChange {
    pub async fn apply(
        self,
        authorization: AdmissionAuthorization,
        token: &str,
        driver: impl EthernetDriver,
    ) -> Result<InterfaceOwnership, ApiError> {
        if authorization != AdmissionAuthorization::Authorized {
            return Err(ApiError::AuthRequired);
        }
        let interface = self.expected.owner.interface.clone();
        match self.ownership.api.state().ethernet_policy(&interface).await {
            Ok(intent) if intent != self.target => return Err(ApiError::Conflict),
            Ok(_) | Err(ApiError::NotFound) => {}
            Err(error) => return Err(error),
        }
        self.ownership
            .transfer_checked(
                &interface,
                &self.expected,
                self.source,
                self.target,
                authorization,
                token,
                driver,
            )
            .await
    }
}
