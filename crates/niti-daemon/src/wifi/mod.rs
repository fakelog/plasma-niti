//! `org.niti.v1.Wifi` (MED-130): Wi-Fi PSK connect/disconnect on `/org/niti/v1`.
//!
//! The daemon never owns a secret. It resolves the single `wpa-psk` profile in
//! NetworkManager, chooses one circuit by policy (user session broker today,
//! machine broker when configured), registers the operation for
//! `Secret.AuthorizeSecret(op, "wifi_psk")` and lets only the selected broker
//! apply the secret. A missing session or an unavailable machine store fails
//! explicitly; there is no fallback between circuits.

pub mod nm;
pub mod provider;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use async_trait::async_trait;
use niti_core::{ApiError, ConnectionState, DaemonApi, DisconnectReason};
use niti_secrets::user::client::SessionBroker;
use niti_secrets::{session, Failure};
use zbus::{interface, message::Header, Connection};

use crate::api::{dictionary, parse_operation_id, text, Dictionary};
use crate::authorization::{error, Authorizer, NitiError, NitiResult as Result};
use crate::connection::Registry;
use crate::events::EventPublisher;
use crate::other::secrets::{Broker, Channel, Operations, Request, Scope, Use};
use provider::NetworkProvider;

const TTL_MS: u64 = 60_000;
const CONNECT_ACTION: &str = "org.niti.v1.connection.connect";
const DISCONNECT_ACTION: &str = "org.niti.v1.connection.disconnect";

struct Entry {
    client: Arc<SessionBroker>,
    slot: u64,
}

/// Per-user session broker slots for `Secret.AuthorizeSecret` dispatch. Each
/// entry exists only while its Wi-Fi operation is live.
pub struct SessionBrokers {
    entries: StdMutex<HashMap<String, Entry>>,
}

/// The machine circuit has no configured secret store yet (MED-126): it fails
/// explicitly and never falls back to the user circuit.
pub struct UnavailableMachine;

impl Default for SessionBrokers {
    fn default() -> Self {
        Self {
            entries: StdMutex::new(HashMap::new()),
        }
    }
}

impl SessionBrokers {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&self, operation: &str, client: Arc<SessionBroker>, slot: u64) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(operation.to_owned(), Entry { client, slot });
    }

    fn remove(&self, operation: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(operation);
    }
}

#[async_trait]
impl Broker for SessionBrokers {
    fn open(&self, _: &Request) -> niti_core::Result<Channel> {
        // Only the asynchronous open_async path may wait on the session broker.
        Err(ApiError::ServiceUnavailable)
    }

    async fn open_async(&self, request: &Request) -> niti_core::Result<Channel> {
        let (client, slot) = {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let entry = entries
                .get(request.operation.as_str())
                .ok_or(ApiError::InvalidArg)?;
            (entry.client.clone(), entry.slot)
        };
        let secret = client
            .open(slot, request.operation.as_str())
            .await
            .map_err(failure_error)?;
        let ttl_ms = secret
            .deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis() as u64;
        if ttl_ms == 0 {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok((secret.fd, request.operation.as_str().to_owned(), ttl_ms))
    }

    fn revoke(&self, request: &Request) {
        let entry = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(request.operation.as_str());
        if let Some(entry) = entry {
            let operation = request.operation.as_str().to_owned();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = entry.client.cancel(entry.slot, &operation).await;
                });
            }
        }
    }
}

#[async_trait]
impl Broker for UnavailableMachine {
    fn open(&self, _: &Request) -> niti_core::Result<Channel> {
        Err(ApiError::ServiceUnavailable)
    }

    fn revoke(&self, _: &Request) {}
}

fn failure_error(failure: Failure) -> ApiError {
    match failure {
        Failure::InvalidArg => ApiError::InvalidArg,
        Failure::AuthRequired => ApiError::AuthRequired,
        Failure::ServiceUnavailable => ApiError::ServiceUnavailable,
        Failure::Cancelled => ApiError::Failed,
    }
}

fn rollback_error(error: ApiError) -> ApiError {
    match error {
        ApiError::InvalidArg
        | ApiError::AuthRequired
        | ApiError::ServiceUnavailable
        | ApiError::Conflict
        | ApiError::Failed => error,
        _ => ApiError::Failed,
    }
}

fn operation_conflict(operation_id: &niti_core::OperationId) -> NitiError {
    NitiError::Conflict(operation_id.as_str().to_owned())
}

/// Configuration passed by the daemon entry point: the session broker table
/// shared with `Operations` (through its user broker), the daemon UID and the
/// provider adapter.
pub struct WifiConfig {
    pub sessions: Arc<SessionBrokers>,
    pub daemon_uid: u32,
    pub provider: Arc<dyn NetworkProvider>,
}

#[derive(Clone)]
pub struct WifiApi {
    pub api: Arc<DaemonApi>,
    pub authorizer: Authorizer,
    pub provider: Arc<dyn NetworkProvider>,
    pub operations: Operations,
    pub sessions: Arc<SessionBrokers>,
    pub registry: Registry,
    pub publisher: Arc<EventPublisher>,
    pub connection: Connection,
    pub daemon_uid: u32,
}

fn valid_args(link_name: &str, ssid: &str) -> bool {
    niti_core::valid_interface_name(link_name)
        && !ssid.is_empty()
        && !ssid.bytes().any(|byte| byte == 0)
}

async fn rollback_provider(
    provider: &Arc<dyn NetworkProvider>,
    link: &str,
    target: &provider::WifiTarget,
) {
    if provider.confirm_active(link, target).await == Ok(true) {
        let _ = provider.disconnect(link).await;
    }
}

#[interface(name = "org.niti.v1.Wifi")]
impl WifiApi {
    async fn connect_wifi(
        &self,
        ssid: &str,
        link_name: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, CONNECT_ACTION, None)
            .await?;
        let result = self
            .connect_wifi_inner(ssid, link_name, operation_id, &header, &mut attempt)
            .await;
        attempt.finish(result, "Accepted")
    }

    async fn disconnect_wifi(
        &self,
        link_name: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let attempt = self
            .authorizer
            .begin(connection, &header, DISCONNECT_ACTION, None)
            .await?;
        let result = self.disconnect_wifi_inner(link_name, operation_id).await;
        attempt.finish(result, "Success")
    }
}

impl WifiApi {
    async fn connect_wifi_inner(
        &self,
        ssid: &str,
        link_name: &str,
        operation_id: String,
        header: &Header<'_>,
        attempt: &mut crate::audit::Attempt,
    ) -> Result<Dictionary> {
        if !valid_args(link_name, ssid) {
            return Err(error(ApiError::InvalidArg));
        }
        let op_id = parse_operation_id(operation_id).unwrap_or_default();
        let sender = header
            .sender()
            .ok_or_else(|| error(ApiError::AuthRequired))?;
        let uid = attempt.uid().ok_or_else(|| error(ApiError::AuthRequired))?;

        // Replays and token conflicts are resolved by the single state authority
        // before any provider or broker step; a replay never allocates a grant.
        if self
            .api
            .operation_record(&op_id)
            .await
            .map_err(error)?
            .is_some()
        {
            if let Err(failure) = self
                .api
                .start_wifi_connect(link_name, ssid, Some(op_id.clone()))
                .await
            {
                return Err(if failure == ApiError::Conflict {
                    operation_conflict(&op_id)
                } else {
                    error(failure)
                });
            }
            return Ok(dictionary([("operation_id", text(op_id.as_str()))]));
        }
        match self.api.get_link(link_name).await {
            Ok(link) => {
                if link.link_type != "wifi" {
                    return Err(error(ApiError::Conflict));
                }
                if link.state == ConnectionState::Connected {
                    if link.ssid.as_deref() == Some(ssid) {
                        return Ok(dictionary([("operation_id", text(op_id.as_str()))]));
                    }
                    return Err(error(ApiError::Conflict));
                }
                if link.state != ConnectionState::Disconnected {
                    return Err(self.link_conflict(link_name, &op_id).await);
                }
            }
            Err(ApiError::NotFound) => {}
            Err(failure) => return Err(error(failure)),
        }

        // Validate the provider target and the single circuit before the
        // operation exists, so method-level refusals leave no state behind.
        let target = self
            .provider
            .psk_profile(link_name, ssid)
            .await
            .map_err(error)?;
        let client = Arc::new(
            SessionBroker::bind(&self.connection, self.daemon_uid, uid)
                .await
                .map_err(|failure| error(failure_error(failure)))?,
        );
        session::verify(&self.connection, sender.as_str(), client.owner(), uid, None)
            .await
            .map_err(|_| error(ApiError::AuthRequired))?;
        let slot = client
            .prepare(
                op_id.as_str(),
                sender.as_str(),
                &target.uuid,
                ssid,
                target.device.clone(),
                TTL_MS,
            )
            .await
            .map_err(|failure| error(failure_error(failure)))?;

        let started = match self
            .api
            .start_wifi_connect(link_name, ssid, Some(op_id.clone()))
            .await
        {
            Ok(started) => started,
            Err(ApiError::Conflict) => {
                let _ = client.cancel(slot, op_id.as_str()).await;
                return Err(self.link_conflict(link_name, &op_id).await);
            }
            Err(failure) => {
                let _ = client.cancel(slot, op_id.as_str()).await;
                return Err(error(failure));
            }
        };
        if !started.changed {
            let _ = client.cancel(slot, op_id.as_str()).await;
            return Ok(dictionary([("operation_id", text(op_id.as_str()))]));
        }
        let mut cancelled = self.registry.hold_wifi(link_name, &op_id).await;
        match self
            .api
            .advance_state(
                link_name,
                ConnectionState::PreparingCredentials,
                Some(op_id.clone()),
            )
            .await
        {
            Ok(advanced) if advanced.state == ConnectionState::PreparingCredentials => {}
            Ok(advanced) => {
                let _ = client.cancel(slot, op_id.as_str()).await;
                self.registry.release(&op_id).await;
                if advanced.state != ConnectionState::Disconnected {
                    let _ = self
                        .api
                        .state()
                        .fail_connect(link_name, &op_id, ApiError::ServiceUnavailable)
                        .await;
                }
                let _ = self.publisher.publish_new().await;
                return Ok(dictionary([("operation_id", text(op_id.as_str()))]));
            }
            Err(failure) => {
                let _ = client.cancel(slot, op_id.as_str()).await;
                self.registry.release(&op_id).await;
                let _ = self
                    .api
                    .state()
                    .fail_connect(link_name, &op_id, rollback_error(failure))
                    .await;
                let _ = self.publisher.publish_new().await;
                return Err(error(failure));
            }
        }
        if matches!(cancelled.try_recv(), Ok(())) {
            let _ = client.cancel(slot, op_id.as_str()).await;
            self.registry.release(&op_id).await;
            return Ok(dictionary([("operation_id", text(op_id.as_str()))]));
        }
        let registration = match self.operations.register_until(
            Request {
                operation: op_id.clone(),
                sender: sender.to_owned().into(),
                uid,
                scope: Scope::User {
                    uid,
                    session: "local".to_owned(),
                },
                usage: Use::WifiPsk,
            },
            Some(tokio::time::Instant::now() + Duration::from_millis(TTL_MS)),
        ) {
            Ok(registration) => registration,
            Err(failure) => {
                let _ = client.cancel(slot, op_id.as_str()).await;
                self.registry.release(&op_id).await;
                let _ = self
                    .api
                    .state()
                    .fail_connect(link_name, &op_id, rollback_error(failure))
                    .await;
                let _ = self.publisher.publish_new().await;
                return Err(error(failure));
            }
        };
        if matches!(cancelled.try_recv(), Ok(())) {
            let _ = client.cancel(slot, op_id.as_str()).await;
            drop(registration);
            self.registry.release(&op_id).await;
            return Ok(dictionary([("operation_id", text(op_id.as_str()))]));
        }
        self.sessions.insert(op_id.as_str(), client.clone(), slot);
        let _ = self.publisher.publish_new().await;

        let api = self.api.clone();
        let provider = self.provider.clone();
        let publisher = self.publisher.clone();
        let registry = self.registry.clone();
        let sessions = Arc::clone(&self.sessions);
        let link = link_name.to_owned();
        let op = op_id.clone();
        let target = target.clone();
        tokio::spawn(async move {
            let _registration = registration;
            let mut cancelled = cancelled;
            let run = client.run(slot, op.as_str());
            tokio::pin!(run);
            let outcome = tokio::select! {
                biased;
                _ = &mut cancelled => {
                    let _ = client.cancel(slot, op.as_str()).await;
                    None
                }
                outcome = &mut run => Some(outcome),
            };
            sessions.remove(op.as_str());
            match outcome {
                None => {
                    rollback_provider(&provider, &link, &target).await;
                }
                Some(Ok(())) => match provider.confirm_active(&link, &target).await {
                    Ok(true) => {
                        let mut rollback_provider_needed = false;
                        let mut failure = None;
                        if matches!(cancelled.try_recv(), Ok(())) {
                            rollback_provider_needed = true;
                        }
                        if !rollback_provider_needed {
                            for state in [
                                ConnectionState::StartingProvider,
                                ConnectionState::Connecting,
                                ConnectionState::ApplyingNetworkPolicy,
                                ConnectionState::Connected,
                            ] {
                                if matches!(cancelled.try_recv(), Ok(())) {
                                    rollback_provider_needed = true;
                                    break;
                                }
                                match api.advance_state(&link, state, Some(op.clone())).await {
                                    Ok(advanced) if advanced.changed => {
                                        let _ = publisher.publish_new().await;
                                    }
                                    Ok(advanced) if advanced.state == state => {}
                                    Ok(_) => {
                                        rollback_provider_needed = true;
                                        break;
                                    }
                                    Err(error) => {
                                        rollback_provider_needed = true;
                                        failure = Some(rollback_error(error));
                                        break;
                                    }
                                }
                            }
                        }
                        if rollback_provider_needed {
                            rollback_provider(&provider, &link, &target).await;
                        }
                        if let Some(error) = failure {
                            let _ = api.state().fail_connect(&link, &op, error).await;
                            let _ = publisher.publish_new().await;
                        }
                    }
                    Ok(false) => {
                        let _ = api
                            .state()
                            .fail_connect(&link, &op, ApiError::ServiceUnavailable)
                            .await;
                        let _ = publisher.publish_new().await;
                    }
                    Err(error) => {
                        rollback_provider(&provider, &link, &target).await;
                        let _ = api
                            .state()
                            .fail_connect(&link, &op, rollback_error(error))
                            .await;
                        let _ = publisher.publish_new().await;
                    }
                },
                Some(Err(failure)) => {
                    rollback_provider(&provider, &link, &target).await;
                    let _ = api
                        .state()
                        .fail_connect(&link, &op, failure_error(failure))
                        .await;
                    let _ = publisher.publish_new().await;
                }
            }
            registry.release(&op).await;
        });
        Ok(dictionary([("operation_id", text(op_id.as_str()))]))
    }

    async fn link_conflict(&self, link_name: &str, token: &niti_core::OperationId) -> NitiError {
        match self
            .api
            .state()
            .active_operation_for_link(link_name)
            .await
        {
            Ok(Some(active)) => operation_conflict(&active),
            _ => operation_conflict(token),
        }
    }

    async fn disconnect_wifi_inner(
        &self,
        link_name: &str,
        operation_id: String,
    ) -> Result<Dictionary> {
        if !niti_core::valid_interface_name(link_name) {
            return Err(error(ApiError::InvalidArg));
        }
        let op_id = parse_operation_id(operation_id).unwrap_or_default();
        let link = self.api.get_link(link_name).await.map_err(error)?;
        if link.link_type != "wifi" {
            return Err(error(ApiError::NotFound));
        }
        let disconnect_provider = match self
            .api
            .state()
            .wifi_disconnect_preflight(link_name, &op_id)
            .await
        {
            Ok(action) => action,
            Err(ApiError::Conflict) => return Err(self.link_conflict(link_name, &op_id).await),
            Err(failure) => return Err(error(failure)),
        };
        if disconnect_provider {
            self.provider.disconnect(link_name).await.map_err(error)?;
        }
        let result = self
            .api
            .disconnect(link_name, DisconnectReason::Requested, Some(op_id.clone()))
            .await
            .map_err(error)?;
        let _ = self.publisher.publish_new().await;
        Ok(dictionary([(
            "operation_id",
            text(result.operation_id.as_str()),
        )]))
    }
}
