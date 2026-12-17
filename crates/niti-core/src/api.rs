use crate::error::{ApiError, Result};
use crate::providers::ProviderRegistry;
use crate::state::{StateManager, WifiCleanup, WifiResult, WifiTargetIdentity};
use crate::types::{
    AdvanceResult, CommittedEvent, ConnectResult, ConnectionState, CredentialId,
    CredentialMetadata, DeleteProfileResult, DisconnectReason, Link, OperationId, Profile,
    ProfileId, SaveProfileResult, StateChange,
};
use serde_json::Value;
use std::sync::Arc;

/// Daemon API for state operations
/// This is the internal API used by niti-daemon (not the public D-Bus API)
pub struct DaemonApi {
    state: Arc<StateManager>,
    providers: ProviderRegistry,
}

impl DaemonApi {
    pub fn new(state: Arc<StateManager>) -> Self {
        Self {
            state,
            providers: ProviderRegistry::default(),
        }
    }

    /// Get reference to StateManager for direct access
    pub fn state(&self) -> &Arc<StateManager> {
        &self.state
    }

    /// Get reference to ProviderRegistry
    pub fn providers(&self) -> &ProviderRegistry {
        &self.providers
    }

    /// List all profiles
    pub async fn list_profiles(&self) -> Result<Vec<Profile>> {
        self.state.list_profiles().await
    }

    /// Get a profile by ID
    pub async fn get_profile(&self, id: &ProfileId) -> Result<Profile> {
        self.state.get_profile(id).await
    }

    /// Save a profile (create or update)
    pub async fn save_profile(
        &self,
        profile: Profile,
        operation_id: Option<OperationId>,
    ) -> Result<SaveProfileResult> {
        let op_id = operation_id.unwrap_or_default();
        self.state.save_profile(&profile, &op_id).await
    }

    /// Delete a profile
    pub async fn delete_profile(
        &self,
        id: &ProfileId,
        operation_id: Option<OperationId>,
    ) -> Result<DeleteProfileResult> {
        let op_id = operation_id.unwrap_or_default();
        self.state.delete_profile(id, &op_id).await
    }

    /// List all links/interfaces
    pub async fn list_links(&self) -> Result<Vec<Link>> {
        self.state.list_links().await
    }

    /// Get a link/interface by name
    pub async fn get_link(&self, name: &str) -> Result<Link> {
        self.state.get_link(name).await
    }

    /// Register a connection transition (connect) - LEGACY
    /// Deprecated: use start_connect + advance_state instead
    pub async fn register_connect(
        &self,
        link_name: &str,
        profile_id: &ProfileId,
        operation_id: Option<OperationId>,
    ) -> Result<(OperationId, ConnectionState)> {
        let op_id = operation_id.unwrap_or_default();
        let result = self
            .state
            .start_connect(link_name, profile_id, &op_id)
            .await?;
        Ok((result.operation_id, result.state))
    }

    /// Register a disconnect transition - LEGACY
    /// Deprecated: use disconnect instead
    pub async fn register_disconnect(
        &self,
        link_name: &str,
        operation_id: Option<OperationId>,
    ) -> Result<(OperationId, ConnectionState)> {
        let op_id = operation_id.unwrap_or_default();
        let result = self
            .state
            .disconnect(link_name, DisconnectReason::Requested, &op_id)
            .await?;
        Ok((result.operation_id, result.state))
    }

    /// Start a new connect operation (idempotent by operation_id)
    /// Creates a single 'connect' operation spanning multiple intermediate states
    pub async fn start_connect(
        &self,
        link_name: &str,
        profile_id: &ProfileId,
        operation_id: Option<OperationId>,
    ) -> Result<ConnectResult> {
        let op_id = operation_id.unwrap_or_default();
        self.state
            .start_connect(link_name, profile_id, &op_id)
            .await
    }

    /// Start a Wi-Fi connect operation (MED-130). Idempotent by operation_id; the link carries
    /// the SSID instead of a Niti profile (runtime-only state, profile_id stays NULL).
    pub async fn start_wifi_connect(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: Option<OperationId>,
    ) -> Result<ConnectResult> {
        let op_id = operation_id.unwrap_or_default();
        self.state
            .start_wifi_connect(link_name, ssid, &op_id)
            .await
    }

    pub async fn start_wifi_connect_until(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: tokio::time::Instant,
    ) -> WifiResult<ConnectResult> {
        self.state
            .start_wifi_connect_until(link_name, ssid, operation_id, deadline)
            .await
    }

    pub async fn start_wifi_connect_targeted_until(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: tokio::time::Instant,
        target: &WifiTargetIdentity,
    ) -> WifiResult<ConnectResult> {
        self.state
            .start_wifi_connect_targeted_until(link_name, ssid, operation_id, deadline, target)
            .await
    }

    /// Read-only lookup of an existing operation token: (kind, target_id).
    pub async fn operation_record(&self, operation_id: &OperationId) -> Result<Option<(String, String)>> {
        self.state.operation_record(operation_id).await
    }

    /// Persist that a provider activation may have been dispatched for this
    /// Wi-Fi connect without an exact receipt (MED-130). A disconnection
    /// snapshot can no longer retire its cleanup after a restart.
    pub async fn mark_wifi_connect_dispatched(&self, operation_id: &OperationId) -> Result<()> {
        self.state.mark_wifi_connect_dispatched(operation_id).await
    }

    /// Persist the exact activation receipt path for this Wi-Fi connect
    /// (MED-130). This receipt is the only evidence that may retire a
    /// possibly-dispatched cleanup after a restart. `mark_wifi_connect_receipt`
    /// is the canonical name for daemon workers; `note_wifi_connect_receipt`
    /// remains as an alias.
    pub async fn mark_wifi_connect_receipt(
        &self,
        operation_id: &OperationId,
        receipt: &str,
    ) -> Result<()> {
        self.state.mark_wifi_connect_receipt(operation_id, receipt).await
    }

    /// Alias for `mark_wifi_connect_receipt` (MED-130).
    pub async fn note_wifi_connect_receipt(
        &self,
        operation_id: &OperationId,
        receipt: &str,
    ) -> Result<()> {
        self.state.mark_wifi_connect_receipt(operation_id, receipt).await
    }

    /// Retire an interrupted Wi-Fi activation once the dispatch boundary is
    /// resolved (MED-130). `confirmed_receipt` is the provider-confirmed
    /// terminal activation path the caller observed (the daemon recovery
    /// worker passes the persisted receipt after its provider snapshot).
    /// Returns `Ok` when the row was already retired by an earlier attempt so
    /// a retry after a failed SQLite commit does not loop.
    pub async fn finish_wifi_cleanup(
        &self,
        cleanup: &WifiCleanup,
        confirmed_receipt: Option<&str>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.state.finish_wifi_cleanup(cleanup, confirmed_receipt, deadline).await
    }

    /// Advance a connect operation to the next state
    /// Only valid for a running 'connect' operation on the same link
    pub async fn advance_state(
        &self,
        link_name: &str,
        target_state: ConnectionState,
        operation_id: Option<OperationId>,
    ) -> Result<AdvanceResult> {
        let op_id = operation_id.unwrap_or_default();
        self.state
            .advance_state(link_name, target_state, &op_id)
            .await
    }

    /// Start a disconnect operation (idempotent by operation_id)
    pub async fn disconnect(
        &self,
        link_name: &str,
        reason: crate::types::DisconnectReason,
        operation_id: Option<OperationId>,
    ) -> Result<ConnectResult> {
        let op_id = operation_id.unwrap_or_default();
        self.state.disconnect(link_name, reason, &op_id).await
    }

    /// Cancel a running connect operation
    /// Returns true if operation was cancelled, false if already completed/unknown
    pub async fn cancel_operation(&self, operation_id: &OperationId) -> Result<bool> {
        self.state.cancel_operation(operation_id).await
    }

    /// Get connection state
    pub async fn get_connection_state(&self, link_name: &str) -> Result<ConnectionState> {
        self.state.get_connection_state(link_name).await
    }

    /// Drain committed events from the event journal since a given event ID
    /// Returns events in order for daemon to publish on D-Bus
    pub async fn drain_events(&self, since_id: i64) -> Result<Vec<CommittedEvent>> {
        self.state.drain_events(since_id).await
    }

    /// Get the latest event ID from the journal
    pub async fn latest_event_id(&self) -> Result<i64> {
        self.state.latest_event_id().await
    }

    /// Recover running operations after process loss (B3 reconciliation)
    /// Returns list of (link_name, profile_id) pairs that were recovered
    pub async fn recover_running_operations(&self) -> Result<Vec<(String, Option<ProfileId>)>> {
        self.state.take_recovery_events().await
    }

    /// Save credential metadata
    pub async fn save_credential(
        &self,
        cred: CredentialMetadata,
        operation_id: Option<OperationId>,
    ) -> Result<OperationId> {
        let op_id = operation_id.unwrap_or_default();
        self.state.save_credential(&cred, &op_id).await?;
        Ok(op_id)
    }

    /// Delete credential
    pub async fn delete_credential(
        &self,
        id: &CredentialId,
        operation_id: Option<OperationId>,
    ) -> Result<OperationId> {
        let op_id = operation_id.unwrap_or_default();
        self.state.delete_credential(id, &op_id).await?;
        Ok(op_id)
    }

    /// The legacy call has neither an authorized UID nor an executor receipt.
    pub async fn set_trust(
        &self,
        id: &CredentialId,
        trusted: bool,
        operation_id: Option<OperationId>,
    ) -> Result<OperationId> {
        let op_id = operation_id.unwrap_or_default();
        self.state.set_trust(id, trusted, &op_id).await?;
        Ok(op_id)
    }

    /// Execute a state transition through the full lifecycle - LEGACY
    /// This is used by the daemon to drive connection state machine
    /// Deprecated: use start_connect + advance_state instead
    /// Maintained for backward compatibility
    pub async fn transition_connection(
        &self,
        link_name: &str,
        profile_id: Option<&ProfileId>,
        target_state: ConnectionState,
        operation_id: Option<OperationId>,
    ) -> Result<(OperationId, ConnectionState)> {
        let op_id = operation_id.unwrap_or_default();

        match target_state {
            ConnectionState::Validating => {
                // Starting a connect operation - requires profile_id
                let pid = profile_id.ok_or(ApiError::InvalidArg)?;
                let result = self.state.start_connect(link_name, pid, &op_id).await?;
                Ok((result.operation_id, result.state))
            }
            ConnectionState::Disconnected => {
                // Disconnect operation
                let reason = match profile_id {
                    Some(_) => DisconnectReason::Requested,
                    None => DisconnectReason::Requested,
                };
                let result = self.state.disconnect(link_name, reason, &op_id).await?;
                Ok((result.operation_id, result.state))
            }
            // Intermediate states - advance from current state
            ConnectionState::PreparingCredentials
            | ConnectionState::StartingProvider
            | ConnectionState::Connecting
            | ConnectionState::ApplyingNetworkPolicy
            | ConnectionState::Connected => {
                let result = self
                    .state
                    .advance_state(link_name, target_state, &op_id)
                    .await?;
                Ok((result.operation_id, result.state))
            }
        }
    }
}

/// Convert a StateChange to a D-Bus signal payload
pub fn state_change_to_signal(change: &StateChange) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "link_name".to_string(),
        Value::String(change.link_name.clone()),
    );
    if let Some(pid) = &change.profile_id {
        obj.insert(
            "profile_id".to_string(),
            Value::String(pid.as_str().to_string()),
        );
    }
    obj.insert("state".to_string(), Value::String(change.state.to_string()));
    if let Some(oid) = &change.operation_id {
        obj.insert(
            "operation_id".to_string(),
            Value::String(oid.as_str().to_string()),
        );
    }
    if let Some(reason) = &change.reason {
        obj.insert("reason".to_string(), Value::String(reason.to_string()));
    }
    if let Some(error) = &change.error {
        obj.insert("error".to_string(), Value::String(error.code().to_string()));
    }
    Value::Object(obj)
}
