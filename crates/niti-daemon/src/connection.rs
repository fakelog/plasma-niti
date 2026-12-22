use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Weak};

use niti_core::{
    providers::{Capabilities, ProviderSnapshot, PROVIDER_CONTRACT},
    AgentClient, ApiError, ConnectionState, DaemonApi, DisconnectReason, Link, OperationId,
    ProfileId,
};
use niti_secrets::{user::client::SessionBroker, Failure};
use zbus::{
    interface, message::Header, object_server::SignalEmitter, Array, OwnedVariant, Signature, Str,
    Variant,
};
use crate::{
    api::{dictionary, parse_operation_id, text, Dictionary},
    authorization::{error, Authorizer, NitiResult as Result},
    events::EventPublisher,
    other::secrets::{Admission, Operations, Registration, Request},
};

#[derive(Clone, Default)]
pub struct Registry {
    targets: Arc<tokio::sync::Mutex<HashMap<String, Target>>>,
    lifecycles: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
    link_locks: Arc<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
    profile_locks: Arc<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
    token_locks: Arc<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
    secrets: Option<Operations>,
}

#[derive(Clone, Copy)]
enum LockKind {
    Link,
    Profile,
    Token,
}

pub(crate) struct LifecycleCompletion {
    registry: Registry,
    operation: OperationId,
}

impl Drop for LifecycleCompletion {
    fn drop(&mut self) {
        let sender = {
            let mut lifecycles = self.registry.lifecycles.lock().unwrap();
            lifecycles.remove(self.operation.as_str())
        };
        if let Some(sender) = sender {
            sender.send_replace(true);
        }
    }
}

pub(crate) struct LinkLock {
    registry: Registry,
    key: String,
    kind: LockKind,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    mutex: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl LinkLock {
    fn acquire(
        registry: Registry,
        key: String,
        kind: LockKind,
        mutex: Arc<tokio::sync::Mutex<()>>,
    ) -> impl std::future::Future<Output = LinkLock> {
        async move {
            let mut link_lock = LinkLock {
                registry,
                key,
                kind,
                guard: None,
                mutex: Some(mutex),
            };
            let waiter = link_lock.mutex.as_ref().unwrap().clone();
            link_lock.guard = Some(waiter.lock_owned().await);
            link_lock
        }
    }
}

impl Drop for LinkLock {
    fn drop(&mut self) {
        drop(self.guard.take());
        drop(self.mutex.take());
        let map = match self.kind {
            LockKind::Link => &self.registry.link_locks,
            LockKind::Profile => &self.registry.profile_locks,
            LockKind::Token => &self.registry.token_locks,
        };
        let mut locks = map.lock().unwrap();
        if locks
            .get(&self.key)
            .is_some_and(|weak| weak.strong_count() == 0)
        {
            locks.remove(&self.key);
        }
    }
}

struct WifiCancel {
    client: Arc<SessionBroker>,
    slot: u64,
    deadline: tokio::time::Instant,
}

struct Target {
    link: String,
    profile: Option<ProfileId>,
    registration: Option<Registration>,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    wifi: Option<WifiCancel>,
    wifi_settle: Option<tokio::sync::oneshot::Receiver<()>>,
}

pub(crate) struct Preparation {
    admission: niti_core::Result<Option<Admission>>,
    cancelled: tokio::sync::oneshot::Receiver<()>,
}

impl Preparation {
    pub(crate) async fn wait(self) -> niti_core::Result<()> {
        let Some(grant) = self.admission? else { return Ok(()) };
        tokio::select! {
            biased;
            _ = self.cancelled => Err(ApiError::Cancelled),
            _ = tokio::time::sleep_until(grant.deadline) => Err(ApiError::ServiceUnavailable),
            result = grant.outcome => result.unwrap_or(Err(ApiError::ServiceUnavailable)),
        }
    }
}

impl Registry {
    pub fn new(secrets: Option<Operations>) -> Self {
        Self { secrets, ..Self::default() }
    }

    pub(crate) fn begin_lifecycle(&self, operation: &OperationId) -> LifecycleCompletion {
        let (sender, _receiver) = tokio::sync::watch::channel(false);
        self.lifecycles
            .lock()
            .unwrap()
            .insert(operation.to_string(), sender);
        LifecycleCompletion {
            registry: self.clone(),
            operation: operation.clone(),
        }
    }

    pub async fn wait_lifecycle_complete(&self, operation: &OperationId) {
        let Some(sender) = self.lifecycles.lock().unwrap().get(operation.as_str()).cloned() else {
            return;
        };
        let mut receiver = sender.subscribe();
        let _ = receiver.wait_for(|done| *done).await;
    }

    pub(crate) async fn lock_link(&self, link: &str) -> LinkLock {
        self.lock_named(&self.link_locks, link, LockKind::Link).await
    }

    pub(crate) async fn lock_profile(&self, profile: &str) -> LinkLock {
        self.lock_named(&self.profile_locks, profile, LockKind::Profile).await
    }

    pub(crate) async fn lock_mutation_token(&self, token: &str) -> Option<LinkLock> {
        if token.is_empty() {
            return None;
        }
        Some(
            self.lock_named(&self.token_locks, token, LockKind::Token)
                .await,
        )
    }

    async fn lock_named(
        &self,
        locks: &std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
        key: &str,
        kind: LockKind,
    ) -> LinkLock {
        let mutex = {
            let mut locks = locks.lock().unwrap();
            if let Some(mutex) = locks.get(key).and_then(|weak| weak.upgrade()) {
                mutex
            } else {
                let mutex = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(key.to_owned(), Arc::downgrade(&mutex));
                mutex
            }
        };
        LinkLock::acquire(self.clone(), key.to_owned(), kind, mutex).await
    }

    pub(crate) async fn replay_vpn_disconnect(
        &self,
        api: &DaemonApi,
        link_name: &str,
        profile_id: &ProfileId,
        operation: &OperationId,
        attempt: &crate::audit::Attempt,
    ) -> Result<Option<niti_core::ConnectResult>> {
        let Some((kind, target)) = api.operation_record(operation).await.map_err(error)? else {
            return Ok(None);
        };
        if kind != "disconnect" || target != link_name {
            return Err(error(ApiError::Conflict));
        }
        api.state()
            .disconnect_vpn(link_name, profile_id, operation, attempt.vpn_initiator())
            .await
            .map_err(error)
            .map(Some)
    }

    pub(crate) async fn finish_vpn_target(&self, operation: &OperationId) {
        self.targets.lock().await.remove(operation.as_str());
    }

    pub(crate) async fn vpn_targets_for_link(&self, link: &str) -> Vec<String> {
        let targets = self.targets.lock().await;
        targets
            .iter()
            .filter(|(_, target)| target.link == link && target.profile.is_some())
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub(crate) async fn remove_stale_vpn_targets(
        &self,
        link: &str,
        stale: &[String],
        changed: bool,
    ) {
        if !changed {
            return;
        }
        let mut registry = self.targets.lock().await;
        for operation in stale {
            if registry
                .get(operation)
                .is_some_and(|target| target.link == link && target.profile.is_some())
            {
                registry.remove(operation);
            }
        }
    }

    pub(crate) async fn start(
        &self,
        api: &DaemonApi,
        link: &str,
        profile: &niti_core::Profile,
        operation: &OperationId,
        header: &Header<'_>,
        attempt: &crate::audit::Attempt,
    ) -> Result<Option<Preparation>> {
        let mut targets = self.targets.lock().await;
        let started = api.state()
            .start_vpn_connect_checked(link, profile, operation, attempt.vpn_initiator())
            .await.map_err(error)?;
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let mut target = Target {
            link: link.to_owned(),
            profile: Some(profile.id.clone()),
            registration: None,
            cancel: Some(cancel),
            wifi: None,
            wifi_settle: None,
        };
        if !started.changed {
            // A replay may recover a cancellation target, never a credential grant.
            if !matches!(started.state, ConnectionState::Connected | ConnectionState::Disconnected) {
                targets.entry(operation.to_string()).or_insert(target);
            }
            return Ok(None);
        }
        let admission = (|| {
            let Some(ops) = &self.secrets else { return Ok(None) };
            let Some(policy) = &ops.policy else { return Ok(None) };
            let sender = header.sender().ok_or(ApiError::AuthRequired)?;
            let uid = attempt.uid().ok_or(ApiError::AuthRequired)?;
            let Some(grant) = policy.prepare(profile, operation, sender, uid)? else {
                return Ok(None);
            };
            target.registration = Some(ops.register_until(Request {
                operation: operation.clone(),
                sender: sender.to_owned().into(),
                uid,
                scope: grant.scope.clone(),
                usage: grant.usage,
            }, Some(grant.deadline))?);
            Ok(Some(grant))
        })();
        targets.insert(operation.to_string(), target);
        Ok(Some(Preparation { admission, cancelled }))
    }

    pub(crate) async fn start_wifi(
        &self,
        api: &DaemonApi,
        target: &crate::wifi::provider::WifiTarget,
        operation: &OperationId,
        deadline: tokio::time::Instant,
        client: Arc<SessionBroker>,
        slot: u64,
    ) -> niti_core::WifiResult<Option<tokio::sync::oneshot::Receiver<()>>> {
        let mut targets = self.targets.lock().await;
        target.ownership.check()?;
        let started = api.start_wifi_connect_targeted_until(
            &target.interface, &target.ssid, operation, deadline, &target.identity(),
        ).await?;
        if !started.changed {
            return Ok(None);
        }
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        targets.insert(operation.to_string(), Target {
            link: target.interface.clone(),
            profile: None,
            registration: None,
            cancel: Some(cancel),
            wifi: Some(WifiCancel { client, slot, deadline }),
            wifi_settle: None,
        });
        Ok(Some(cancelled))
    }

    pub(crate) async fn admit_wifi(
        &self,
        operations: &Operations,
        request: &Request,
        deadline: tokio::time::Instant,
    ) -> niti_core::Result<()> {
        let mut targets = self.targets.lock().await;
        let target = targets.get_mut(request.operation.as_str()).ok_or(ApiError::Cancelled)?;
        if target.profile.is_some() || target.cancel.is_none() || target.wifi.is_none() {
            return Err(ApiError::Cancelled);
        }
        target.registration = Some(operations.register_until(request.clone(), Some(deadline))?);
        Ok(())
    }

    pub(crate) async fn claim_wifi_dispatch(
        &self,
        api: &DaemonApi,
        operation: &OperationId,
    ) -> niti_core::Result<()> {
        let targets = self.targets.lock().await;
        let entry = targets.get(operation.as_str()).ok_or(ApiError::Cancelled)?;
        if entry.cancel.is_none() || entry.wifi.is_none() {
            return Err(ApiError::Cancelled);
        }
        // Serialize the durable dispatch boundary with CancelOperation's claim.
        api.mark_wifi_connect_dispatched(operation).await
    }

    pub(crate) async fn claim_vpn_dispatch(
        &self,
        api: &DaemonApi,
        operation: &OperationId,
    ) -> niti_core::Result<()> {
        let targets = self.targets.lock().await;
        let entry = targets.get(operation.as_str()).ok_or(ApiError::Cancelled)?;
        if entry.cancel.is_none() || entry.profile.is_none() {
            return Err(ApiError::Cancelled);
        }
        // The same registry lock orders CancelOperation with the durable boundary.
        api.state().mark_vpn_connect_dispatched(operation).await
    }

    pub(crate) async fn begin_wifi_cleanup(
        &self,
        operation: &OperationId,
    ) -> (Option<tokio::sync::oneshot::Receiver<()>>, Option<Registration>) {
        let mut targets = self.targets.lock().await;
        let Some(target) = targets.get_mut(operation.as_str()) else {
            return (None, None);
        };
        target.wifi = None;
        let settle = target.wifi_settle.take();
        let registration = target.registration.take();
        (settle, registration)
    }

    pub(crate) async fn advance_wifi(
        &self,
        api: &DaemonApi,
        target: &crate::wifi::provider::WifiTarget,
        operation: &OperationId,
        state: ConnectionState,
    ) -> niti_core::Result<()> {
        let mut targets = self.targets.lock().await;
        let entry = targets.get(operation.as_str()).ok_or(ApiError::Cancelled)?;
        if entry.cancel.is_none() {
            return Err(ApiError::Cancelled);
        }
        let advanced = tokio::select! {
            biased;
            _ = target.ownership.invalidated() => return Err(ApiError::Conflict),
            result = api.state().advance_state(&target.interface, state, operation) => result?,
        };
        if !advanced.changed || advanced.state != state {
            return Err(ApiError::ServiceUnavailable);
        }
        if state == ConnectionState::Connected {
            targets.remove(operation.as_str());
        }
        Ok(())
    }

    pub(crate) async fn rollback_wifi(
        &self,
        api: &DaemonApi,
        operation: &OperationId,
        target: &crate::wifi::provider::WifiTarget,
        receipt: Option<&zbus::OwnedObjectPath>,
        failure: ApiError,
    ) -> niti_core::Result<()> {
        let mut targets = self.targets.lock().await;
        let entry = targets.get(operation.as_str()).ok_or(ApiError::ServiceUnavailable)?;
        let outcome = if entry.cancel.is_none() { ApiError::Cancelled } else { failure };
        // Cancellation or a transient write failure may have interrupted
        // journaling immediately after Run returned its exact receipt.
        if let Some(path) = receipt {
            api.note_wifi_connect_receipt(operation, path.as_str()).await?;
        }
        api.state().finish_wifi_rollback(
            operation, &target.identity(), receipt.map(|path| path.as_str()), outcome,
        ).await?;
        targets.remove(operation.as_str());
        Ok(())
    }

    pub(crate) async fn finish_credentials(&self, id: &OperationId) -> bool {
        let mut targets = self.targets.lock().await;
        let Some(target) = targets.get_mut(id.as_str()) else { return false };
        target.registration.take();
        true
    }
}

fn broker_failure(failure: Failure) -> ApiError {
    match failure {
        Failure::InvalidArg => ApiError::InvalidArg,
        Failure::AuthRequired => ApiError::AuthRequired,
        Failure::ServiceUnavailable => ApiError::ServiceUnavailable,
        Failure::Cancelled => ApiError::Failed,
    }
}

fn string_array<'a>(values: impl Iterator<Item = &'a String>) -> OwnedVariant {
    let str_sig = Signature::from_bytes(b"s").unwrap();
    let mut array = Array::new(&str_sig);
    for value in values {
        array
            .append(Variant::from(Str::from(value.as_str())))
            .unwrap();
    }
    OwnedVariant::try_from(array).unwrap()
}

pub(crate) fn capabilities_dict(capabilities: &Capabilities) -> Result<OwnedVariant> {
    let mut links = HashMap::new();
    for (link_type, link) in capabilities {
        links.insert(
            link_type.clone(),
            dictionary([
                ("operations", string_array(link.operations.iter())),
                ("lifecycle", string_array(link.lifecycle.iter())),
            ]),
        );
    }
    OwnedVariant::try_from(links).map_err(|_| error(ApiError::ServiceUnavailable))
}

fn providers_dict(snapshot: BTreeMap<String, ProviderSnapshot>) -> Result<OwnedVariant> {
    let mut providers = HashMap::new();
    for (provider_id, provider) in snapshot {
        providers.insert(
            provider_id,
            dictionary([
                ("provider_contract", text(PROVIDER_CONTRACT)),
                ("minor", OwnedVariant::from(provider.minor)),
                ("available", crate::api::boolean(provider.available)),
                ("declared", capabilities_dict(&provider.declared)?),
                ("implemented", capabilities_dict(&provider.implemented)?),
            ]),
        );
    }
    OwnedVariant::try_from(providers).map_err(|_| error(ApiError::ServiceUnavailable))
}

#[derive(Clone)]
pub struct ConnectionApi {
    pub api: Arc<DaemonApi>,
    pub agent: Arc<dyn AgentClient>,
    pub authorizer: Authorizer,
    pub milestone: String,
    pub publisher: Arc<EventPublisher>,
    pub cancellation_registry: Registry,
}

#[interface(name = "org.niti.v1.Connection")]
impl ConnectionApi {
    async fn get_version(&self) -> Dictionary {
        dictionary([
            ("api", text("org.niti.v1")),
            ("milestone", text(self.milestone.clone())),
            ("provider_contract", text(PROVIDER_CONTRACT)),
        ])
    }

    async fn list_links(&self) -> Result<Vec<Dictionary>> {
        // Query connection_states for all links
        let links = self.api.state().list_links().await.map_err(error)?;
        Ok(links
            .into_iter()
            .map(|link: Link| {
                dictionary([
                    ("link_name", text(link.name)),
                    ("type", text(link.link_type)),
                    ("state", text(link.state.to_string())),
                    ("carrier", crate::api::boolean(link.carrier)),
                    (
                        "profile_id",
                        text(
                            link.profile_id
                                .map(|p| p.as_str().to_string())
                                .unwrap_or_default(),
                        ),
                    ),
                    ("provider_id", text(link.provider_id.unwrap_or_default())),
                ])
            })
            .collect())
    }

    async fn get_link(&self, link_name: &str) -> Result<Dictionary> {
        if link_name.is_empty() {
            return Err(error(ApiError::InvalidArg));
        }
        let link = self.api.state().get_link(link_name).await.map_err(error)?;
        Ok(dictionary([
            ("link_name", text(link.name)),
            ("type", text(link.link_type)),
            ("state", text(link.state.to_string())),
            ("carrier", crate::api::boolean(link.carrier)),
            (
                "profile_id",
                text(
                    link.profile_id
                        .map(|p| p.as_str().to_string())
                        .unwrap_or_default(),
                ),
            ),
            ("provider_id", text(link.provider_id.unwrap_or_default())),
        ]))
    }

    async fn get_capabilities(&self) -> Result<Dictionary> {
        // Capabilities from provider registry - distinguish declared vs implemented
        // Return proper a{sv} dicts, not JSON strings
        let str_sig = Signature::from_bytes(b"s").unwrap();

        // Declared: profile-backed links; no physical network provider is claimed.
        let mut declared_links_arr = Array::new(&str_sig);
        declared_links_arr
            .append(Variant::from(Str::from("vpn-profile")))
            .unwrap();
        let declared_links_owned = OwnedVariant::try_from(declared_links_arr).unwrap();

        let mut declared_profiles_vec = Array::new(&str_sig);
        declared_profiles_vec
            .append(Variant::from(Str::from("connect")))
            .unwrap();
        declared_profiles_vec
            .append(Variant::from(Str::from("disconnect")))
            .unwrap();
        declared_profiles_vec
            .append(Variant::from(Str::from("save")))
            .unwrap();
        declared_profiles_vec
            .append(Variant::from(Str::from("delete")))
            .unwrap();
        declared_profiles_vec
            .append(Variant::from(Str::from("list")))
            .unwrap();
        declared_profiles_vec
            .append(Variant::from(Str::from("get")))
            .unwrap();
        let declared_profiles_owned = OwnedVariant::try_from(declared_profiles_vec).unwrap();

        let mut declared_lifecycle_vec = Array::new(&str_sig);
        declared_lifecycle_vec
            .append(Variant::from(Str::from("Validating")))
            .unwrap();
        declared_lifecycle_vec
            .append(Variant::from(Str::from("PreparingCredentials")))
            .unwrap();
        declared_lifecycle_vec
            .append(Variant::from(Str::from("StartingProvider")))
            .unwrap();
        declared_lifecycle_vec
            .append(Variant::from(Str::from("Connecting")))
            .unwrap();
        declared_lifecycle_vec
            .append(Variant::from(Str::from("ApplyingNetworkPolicy")))
            .unwrap();
        declared_lifecycle_vec
            .append(Variant::from(Str::from("Connected")))
            .unwrap();
        declared_lifecycle_vec
            .append(Variant::from(Str::from("Disconnected")))
            .unwrap();
        let declared_lifecycle_owned = OwnedVariant::try_from(declared_lifecycle_vec).unwrap();

        // Implemented: only link types present in the State Manager.
        let links = self.api.state().list_links().await.map_err(error)?;
        let link_types: std::collections::BTreeSet<String> =
            links.into_iter().map(|link| link.link_type).collect();
        let mut implemented_links_arr = Array::new(&str_sig);
        for link_type in link_types {
            implemented_links_arr
                .append(Variant::from(Str::from(link_type)))
                .unwrap();
        }
        let implemented_links_owned = OwnedVariant::try_from(implemented_links_arr).unwrap();

        let mut implemented_profiles_vec = Array::new(&str_sig);
        implemented_profiles_vec
            .append(Variant::from(Str::from("connect")))
            .unwrap();
        implemented_profiles_vec
            .append(Variant::from(Str::from("disconnect")))
            .unwrap();
        implemented_profiles_vec
            .append(Variant::from(Str::from("save")))
            .unwrap();
        implemented_profiles_vec
            .append(Variant::from(Str::from("delete")))
            .unwrap();
        implemented_profiles_vec
            .append(Variant::from(Str::from("list")))
            .unwrap();
        implemented_profiles_vec
            .append(Variant::from(Str::from("get")))
            .unwrap();
        let implemented_profiles_owned = OwnedVariant::try_from(implemented_profiles_vec).unwrap();

        let mut implemented_lifecycle_vec = Array::new(&str_sig);
        implemented_lifecycle_vec
            .append(Variant::from(Str::from("Validating")))
            .unwrap();
        implemented_lifecycle_vec
            .append(Variant::from(Str::from("PreparingCredentials")))
            .unwrap();
        implemented_lifecycle_vec
            .append(Variant::from(Str::from("StartingProvider")))
            .unwrap();
        implemented_lifecycle_vec
            .append(Variant::from(Str::from("Connecting")))
            .unwrap();
        implemented_lifecycle_vec
            .append(Variant::from(Str::from("ApplyingNetworkPolicy")))
            .unwrap();
        implemented_lifecycle_vec
            .append(Variant::from(Str::from("Connected")))
            .unwrap();
        implemented_lifecycle_vec
            .append(Variant::from(Str::from("Disconnected")))
            .unwrap();
        let implemented_lifecycle_owned =
            OwnedVariant::try_from(implemented_lifecycle_vec).unwrap();

        let declared = dictionary([
            ("links", declared_links_owned),
            ("profiles", declared_profiles_owned),
            ("lifecycle", declared_lifecycle_owned),
        ]);
        let implemented = dictionary([
            ("links", implemented_links_owned),
            ("profiles", implemented_profiles_owned),
            ("lifecycle", implemented_lifecycle_owned),
        ]);
        let network = self
            .api
            .state()
            .network_capabilities()
            .await
            .map_err(|_| error(ApiError::ServiceUnavailable))?;
        let ownership: HashMap<_, _> = network.ethernet_ownership.into_iter().collect();

        Ok(dictionary([
            ("declared", OwnedVariant::try_from(declared).unwrap()),
            ("implemented", OwnedVariant::try_from(implemented).unwrap()),
            ("providers", providers_dict(network.providers)?),
            (
                "ethernet_ownership",
                OwnedVariant::try_from(ownership)
                    .map_err(|_| error(ApiError::ServiceUnavailable))?,
            ),
            ("vpn_observation", crate::api::boolean(true)),
        ]))
    }

    async fn connect_link(
        &self,
        link_name: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.connection.connect", None)
            .await?;
        let result = self
            .connect_link_inner(link_name, operation_id, &mut attempt, &header)
            .await;
        attempt.finish(result, "Accepted")
    }

    async fn disconnect_link(
        &self,
        link_name: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.connection.disconnect", None)
            .await?;
        let result = self
            .disconnect_link_inner(link_name, operation_id, &mut attempt)
            .await;
        attempt.finish(result, "Success")
    }

    async fn cancel_operation(
        &self,
        operation_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.connection.cancel", None)
            .await?;
        let outcome = self.cancel_operation_inner(operation_id).await;
        let (result, accepted, profile_id) = match outcome {
            Ok((dictionary, accepted, profile_id)) => (Ok(dictionary), accepted, profile_id),
            Err(error) => (Err(error), false, None),
        };
        if let Some(id) = profile_id {
            attempt.profile(&id);
        }
        attempt.finish(result, if accepted { "Accepted" } else { "NotAccepted" })
    }

    async fn get_connection_state(&self, link_name: &str) -> Result<String> {
        if link_name.is_empty() {
            return Err(error(ApiError::InvalidArg));
        }
        self.api
            .get_connection_state(link_name)
            .await
            .map(|state| state.to_string())
            .map_err(error)
    }

    #[zbus(signal)]
    pub async fn connection_state_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn profile_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn credential_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn policy_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn capabilities_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn ownership_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn provider_health_lost(
        emitter: &SignalEmitter<'_>,
        provider_id: &str,
    ) -> zbus::Result<()>;
}

impl ConnectionApi {
    async fn connect_link_inner(
        &self,
        link_name: &str,
        operation_id: String,
        attempt: &mut crate::audit::Attempt,
        header: &Header<'_>,
    ) -> Result<Dictionary> {
        let op_id = parse_operation_id(operation_id).unwrap_or_default();
        let profile_id = loop {
            let link = self.api.state().get_link(link_name).await.map_err(error)?;
            let profile_id = link.profile_id.ok_or_else(|| error(ApiError::NotFound))?;
            let _profile_guard = self
                .cancellation_registry
                .lock_profile(profile_id.as_str())
                .await;
            let current = self.api.state().get_link(link_name).await.map_err(error)?;
            if current.profile_id.as_ref() == Some(&profile_id) {
                break (profile_id, _profile_guard);
            }
        };
        let (profile_id, _profile_guard) = profile_id;
        let _link_guard = self.cancellation_registry.lock_link(link_name).await;
        let link = self.api.state().get_link(link_name).await.map_err(error)?;
        if link.profile_id.as_ref() != Some(&profile_id) {
            return Err(error(ApiError::Conflict));
        }
        let profile = self.api.get_profile(&profile_id).await.map_err(error)?;
        attempt.profile(&profile_id);

        // Start connect using the profile - all state ops by link_name
        let started = self.cancellation_registry
            .start(&self.api, link_name, &profile, &op_id, header, attempt).await?;

        // Publish initial Validating state (already recorded by StateManager)
        let _ = self.publisher.publish_new().await;

        // Only spawn lifecycle if this is a new operation (changed=true)
        if let Some(admission) = started {
            let registry = self.cancellation_registry.clone();
            let api_clone = self.api.clone();
            let agent_clone = self.agent.clone();
            let publisher_clone = self.publisher.clone();
            let op_for_lifecycle = op_id.clone();
            let link_for_lifecycle = link_name.to_string();
            let profile_id_for_lifecycle = profile_id.clone();
            let completion = registry.begin_lifecycle(&op_id);
            tokio::spawn(async move {
                let _completion = completion;
                crate::profile::run_connection_lifecycle(
                    api_clone,
                    agent_clone,
                    publisher_clone,
                    link_for_lifecycle,
                    profile_id_for_lifecycle,
                    op_for_lifecycle,
                    registry,
                    admission,
                )
                .await;
            });
        }

        Ok(dictionary([("operation_id", text(op_id.as_str()))]))
    }

    async fn disconnect_link_inner(
        &self,
        link_name: &str,
        operation_id: String,
        attempt: &mut crate::audit::Attempt,
    ) -> Result<Dictionary> {
        let op_id = parse_operation_id(operation_id).unwrap_or_default();
        let _link_guard = self.cancellation_registry.lock_link(link_name).await;

        // Get the link to check if it exists and has a profile
        let link = self.api.state().get_link(link_name).await.map_err(error)?;

        // If no profile associated, can't disconnect via agent
        let profile_id = link.profile_id.ok_or_else(|| error(ApiError::NotFound))?;
        attempt.profile(&profile_id);

        // Replays of a completed disconnect must not call the agent or remove a
        // newer connect target for the same link.
        if let Some(result) = self
            .cancellation_registry
            .replay_vpn_disconnect(&self.api, link_name, &profile_id, &op_id, attempt)
            .await?
        {
            if result.changed {
                let _ = self.publisher.publish_new().await;
            }
            return Ok(dictionary([(
                "operation_id",
                text(result.operation_id.as_str()),
            )]));
        }

        // PREVALIDATION: check for running connect conflict BEFORE agent call
        let current_state = self
            .api
            .get_connection_state(link_name)
            .await
            .map_err(error)?;
        if matches!(
            current_state,
            ConnectionState::Validating
                | ConnectionState::PreparingCredentials
                | ConnectionState::StartingProvider
                | ConnectionState::Connecting
                | ConnectionState::ApplyingNetworkPolicy
        ) {
            // Running connect - conflict without agent call
            return Err(error(ApiError::Conflict));
        }

        // Already Disconnected: idempotent no-op, nothing for the agent to stop
        if current_state == ConnectionState::Disconnected {
            let result = self
                .api
                .disconnect(link_name, DisconnectReason::Requested, Some(op_id.clone()))
                .await
                .map_err(error)?;
            let _ = self.publisher.publish_new().await;
            return Ok(dictionary([(
                "operation_id",
                text(result.operation_id.as_str()),
            )]));
        }

        let was_connected = matches!(current_state, ConnectionState::Connected);
        let existing_targets = self
            .cancellation_registry
            .vpn_targets_for_link(link_name)
            .await;

        // Call agent first to disconnect
        let agent_result = self
            .agent
            .execute(
                "vpn",
                "disconnect",
                serde_json::json!({"id": profile_id.as_str()}),
            )
            .await;

        if let Err(e) = agent_result {
            // Agent failed - return error, don't transition state, no false disconnected
            return Err(error(e));
        }

        // Agent succeeded - now transition state via disconnect
        let result = self
            .api
            .state()
            .disconnect_vpn(link_name, &profile_id, &op_id, attempt.vpn_initiator())
            .await;

        if let Err(e) = result {
            // Compensation: if state disconnect fails but agent succeeded, reconnect agent ONLY if was Connected
            if was_connected {
                let agent = self.agent.clone();
                let _ = agent
                    .execute(
                        "vpn",
                        "connect",
                        serde_json::json!({"id": profile_id.as_str()}),
                    )
                    .await;
            }
            return Err(error(e));
        }
        let result = result.unwrap();

        self.cancellation_registry
            .remove_stale_vpn_targets(link_name, &existing_targets, result.changed)
            .await;

        // Publish the disconnect event
        let _ = self.publisher.publish_new().await;

        Ok(dictionary([(
            "operation_id",
            text(result.operation_id.as_str()),
        )]))
    }

    async fn cancel_operation_inner(
        &self,
        operation_id: &str,
    ) -> Result<(Dictionary, bool, Option<niti_core::ProfileId>)> {
        let mut targets = self.cancellation_registry.targets.lock().await;
        let operation = OperationId::from_string(operation_id.to_owned());
        let wifi = match targets.get_mut(operation_id) {
            Some(target) if target.profile.is_none() => {
                if target.cancel.is_some() && target.wifi.is_some() {
                    let (settle, settle_wait) = tokio::sync::oneshot::channel();
                    target.wifi_settle = Some(settle_wait);
                    Some(Some((
                        target.cancel.take().unwrap(),
                        target.wifi.take().unwrap(),
                        target.registration.take(),
                        settle,
                    )))
                } else {
                    Some(None)
                }
            }
            Some(_) => None,
            None => {
                // A persisted Wi-Fi operation without its worker has no proof of cleanup.
                match self.api.operation_record(&operation).await.map_err(error)? {
                    Some((kind, link)) if kind == "connect" => match self.api.get_link(&link).await {
                        Ok(link) if link.link_type == "wifi" => Some(None),
                        Ok(_) | Err(ApiError::NotFound) => None,
                        Err(failure) => return Err(error(failure)),
                    },
                    _ => Some(None),
                }
            }
        };
        if let Some(claim) = wifi {
            let Some((cancel, wifi, registration, settle)) = claim else {
                return Ok((
                    dictionary([("accepted", crate::api::boolean(false))]),
                    false,
                    None,
                ));
            };
            let _ = cancel.send(());
            drop(targets);
            let revoked = tokio::time::timeout_at(
                wifi.deadline,
                async {
                    wifi.client.revoke_input(wifi.slot, operation_id).await?;
                    wifi.client.check_owner().await
                },
            )
            .await;
            drop(registration);
            drop(settle);
            let revoked = match revoked {
                Ok(result) => result,
                Err(_) => return Err(error(ApiError::ServiceUnavailable)),
            };
            if let Err(failure) = revoked {
                return Err(error(broker_failure(failure)));
            }
            return Ok((
                dictionary([("accepted", crate::api::boolean(true))]),
                true,
                None,
            ));
        }
        let accepted = self.api.cancel_operation(&operation).await.map_err(error)?;

        let target = if accepted { targets.remove(operation_id) } else { None };
        drop(targets);
        let typed_profile_id = target.and_then(|target| {
            if let Some(cancel) = target.cancel {
                let _ = cancel.send(());
            }
            target.profile
        });
        if accepted {
            let _ = self.publisher.publish_new().await;
        }

        Ok((
            dictionary([("accepted", crate::api::boolean(accepted))]),
            accepted,
            typed_profile_id,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vpn_target(link: &str, profile: &str) -> Target {
        let (cancel, _) = tokio::sync::oneshot::channel();
        Target {
            link: link.to_owned(),
            profile: Some(ProfileId::new(profile.to_owned()).unwrap()),
            registration: None,
            cancel: Some(cancel),
            wifi: None,
            wifi_settle: None,
        }
    }

    #[tokio::test]
    async fn disconnect_cleanup_keeps_a_fresh_target_for_the_same_link() {
        let registry = Registry::default();
        registry
            .targets
            .lock()
            .await
            .insert("old".to_owned(), vpn_target("tun0", "old-profile"));
        let stale = registry.vpn_targets_for_link("tun0").await;
        registry
            .targets
            .lock()
            .await
            .insert("fresh".to_owned(), vpn_target("tun0", "fresh-profile"));
        registry
            .remove_stale_vpn_targets("tun0", &stale, true)
            .await;
        let targets = registry.targets.lock().await;
        assert!(!targets.contains_key("old"));
        assert!(targets.contains_key("fresh"));
    }

    #[tokio::test]
    async fn delayed_same_token_disconnect_keeps_fresh_target_after_changed_false() {
        let registry = Registry::default();
        registry
            .targets
            .lock()
            .await
            .insert("old".to_owned(), vpn_target("tun0", "old-profile"));
        let old = registry.vpn_targets_for_link("tun0").await;
        registry.remove_stale_vpn_targets("tun0", &old, true).await;

        // Another disconnect completed and a fresh connect registered a new target
        // for the same link before the delayed same-token disconnect snapshotted.
        registry
            .targets
            .lock()
            .await
            .insert("fresh".to_owned(), vpn_target("tun0", "fresh-profile"));
        let delayed = registry.vpn_targets_for_link("tun0").await;
        assert_eq!(delayed, vec!["fresh".to_owned()]);
        registry
            .remove_stale_vpn_targets("tun0", &delayed, false)
            .await;
        let targets = registry.targets.lock().await;
        assert!(targets.contains_key("fresh"));
    }

    #[tokio::test]
    async fn shared_profile_lock_serializes_identity_and_releases_after_waiter() {
        let registry = Registry::default();
        let guard = registry.lock_profile("profile-a").await;
        {
            let mut pending = Box::pin(registry.lock_profile("profile-a"));
            assert!(
                futures::poll!(&mut pending).is_pending(),
                "a second holder must wait for the same profile"
            );
        }
        let other = registry.lock_profile("profile-b").await;
        assert_eq!(registry.profile_locks.lock().unwrap().len(), 2);
        assert!(
            registry.link_locks.lock().unwrap().is_empty(),
            "profile waits must not hold the link lock"
        );
        drop(other);
        let remaining = registry.profile_locks.lock().unwrap();
        assert_eq!(remaining.len(), 1);
        assert!(remaining.get("profile-a").is_some());
        assert!(!remaining.contains_key("profile-b"));
        drop(remaining);
        drop(guard);
        let second = registry.lock_profile("profile-a").await;
        assert_eq!(registry.profile_locks.lock().unwrap().len(), 1);
        drop(second);
        assert!(
            registry.profile_locks.lock().unwrap().is_empty(),
            "profile lock entries are removed after the last waiter"
        );
    }

    #[tokio::test]
    async fn mutation_token_lock_serializes_same_token_without_blocking_distinct_tokens() {
        let registry = Registry::default();
        assert!(registry.lock_mutation_token("").await.is_none());
        let first = registry.lock_mutation_token("shared-token").await.unwrap();
        {
            let mut pending = Box::pin(registry.lock_mutation_token("shared-token"));
            assert!(
                futures::poll!(&mut pending).is_pending(),
                "a second holder must wait for the same mutation token"
            );
        }
        let other = registry.lock_mutation_token("distinct-token").await.unwrap();
        assert_eq!(registry.token_locks.lock().unwrap().len(), 2);
        assert!(registry.profile_locks.lock().unwrap().is_empty());
        assert!(registry.link_locks.lock().unwrap().is_empty());
        drop(other);
        assert_eq!(registry.token_locks.lock().unwrap().len(), 1);
        drop(first);
        let second = registry.lock_mutation_token("shared-token").await.unwrap();
        assert_eq!(registry.token_locks.lock().unwrap().len(), 1);
        drop(second);
        assert!(
            registry.token_locks.lock().unwrap().is_empty(),
            "shared mutation token entries are removed after the last waiter"
        );
    }

    #[tokio::test]
    async fn per_link_lock_is_released_when_idle() {
        let registry = Registry::default();
        for link in ["ghost0", "ghost1"] {
            let guard = registry.lock_link(link).await;
            assert_eq!(registry.link_locks.lock().unwrap().len(), 1);
            drop(guard);
            assert!(
                registry.link_locks.lock().unwrap().is_empty(),
                "released unknown link lock must not be retained"
            );
        }
    }

    #[tokio::test]
    async fn shared_link_lock_serializes_users_and_cleans_up_after_waiter() {
        let registry = Registry::default();
        let guard = registry.lock_link("tun0").await;
        {
            let mut pending = Box::pin(registry.lock_link("tun0"));
            assert!(
                futures::poll!(&mut pending).is_pending(),
                "a second holder must wait for the same link"
            );
        }
        drop(guard);
        let second = registry.lock_link("tun0").await;
        assert_eq!(registry.link_locks.lock().unwrap().len(), 1);
        drop(second);
        assert!(
            registry.link_locks.lock().unwrap().is_empty(),
            "the shared link entry is removed after the last waiter"
        );
    }
}
