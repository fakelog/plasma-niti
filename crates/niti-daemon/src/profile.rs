use std::sync::Arc;

use niti_core::{
    AgentClient, ApiError, ConnectionState, CredentialId, DaemonApi, DisconnectReason, OperationId,
    Profile, ProfileId, ProfileMutationPreflight,
};
use zbus::{interface, message::Header, object_server::SignalEmitter};

use crate::{
    api::{
        operation_result, parse_operation_id, profile_id as parse_profile_id, profile_to_dict,
        Dictionary,
    },
    authorization::{error, Authorizer, NitiError, NitiResult as Result},
    events::EventPublisher,
};

fn mutation_conflict(conflict: Option<OperationId>) -> NitiError {
    match conflict {
        Some(operation) => NitiError::Conflict(operation.as_str().to_owned()),
        None => error(ApiError::Conflict),
    }
}

#[derive(Clone)]
pub struct ProfileApi {
    pub api: Arc<DaemonApi>,
    pub agent: Arc<dyn AgentClient>,
    pub authorizer: Authorizer,
    pub emitter: SignalEmitter<'static>,
    pub publisher: Arc<EventPublisher>,
    pub cancellation_registry: crate::connection::Registry,
}

#[interface(name = "org.niti.v1.Profile")]
impl ProfileApi {
    async fn list_profiles(&self) -> Result<Vec<Dictionary>> {
        let profiles = self.api.list_profiles().await.map_err(error)?;
        Ok(profiles.into_iter().map(profile_to_dict).collect())
    }

    async fn get_profile(&self, profile_id: &str) -> Result<Dictionary> {
        let profile = self
            .api
            .get_profile(&parse_profile_id(profile_id).map_err(error)?)
            .await
            .map_err(error)?;
        Ok(profile_to_dict(profile))
    }

    async fn observe_vpn(
        &self,
        profile_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<String> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.profile.observe", None)
            .await?;
        let result = async {
            let uid = attempt.uid().ok_or_else(|| error(ApiError::AuthRequired))?;
            let id = parse_profile_id(profile_id).map_err(error)?;
            attempt.profile(&id);
            let state = self.agent.observe_vpn(&id, uid).await.map_err(error)?;
            Ok(state.as_str().to_owned())
        }
        .await;
        attempt.finish(result, "Observed")
    }

    async fn save_profile(
        &self,
        profile: Dictionary,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.profile.save", None)
            .await?;
        let result = self
            .save_profile_inner(profile, operation_id, &mut attempt)
            .await;
        attempt.finish(result, "Success")
    }

    async fn delete_profile(
        &self,
        profile_id: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.profile.delete", None)
            .await?;
        let result = self
            .delete_profile_inner(profile_id, operation_id, &mut attempt)
            .await;
        attempt.finish(result, "Success")
    }

    async fn connect_profile(
        &self,
        profile_id: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.profile.connect", None)
            .await?;
        let result = self
            .connect_profile_inner(profile_id, operation_id, &mut attempt, &header)
            .await;
        attempt.finish(result, "Accepted")
    }

    async fn disconnect_profile(
        &self,
        profile_id: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.profile.disconnect", None)
            .await?;
        let result = self
            .disconnect_profile_inner(profile_id, operation_id, &mut attempt)
            .await;
        attempt.finish(result, "Success")
    }
}

impl ProfileApi {
    async fn save_profile_inner(
        &self,
        profile: Dictionary,
        operation_id: String,
        attempt: &mut crate::audit::Attempt,
    ) -> Result<Dictionary> {
        // Extract fields from Dictionary manually since OwnedVariant doesn't serialize to JSON directly
        let get_string = |dict: &Dictionary, key: &str| -> Result<String> {
            dict.get(key)
                .and_then(|v| {
                    let variant: zbus::Result<zbus::Variant<'_>> = v.try_into();
                    variant
                        .ok()?
                        .try_into()
                        .ok()
                        .map(|s: zbus::Str| s.to_string())
                })
                .ok_or_else(|| error(ApiError::InvalidArg))
        };
        let get_bool = |dict: &Dictionary, key: &str, default: bool| -> bool {
            dict.get(key)
                .and_then(|v| v.try_into().ok())
                .unwrap_or(default)
        };

        // Support both profile_id (contract) and id (fallback)
        let id_str = get_string(&profile, "profile_id").or_else(|_| get_string(&profile, "id"))?;
        let id = ProfileId::new(id_str).map_err(|_| error(ApiError::InvalidArg))?;
        attempt.profile(&id);

        let name = get_string(&profile, "name")?;
        let enabled = get_bool(&profile, "enabled", true); // default true
        let gateway = get_string(&profile, "gateway")?;
        let server_id = get_string(&profile, "server_id")?;
        let auth = get_string(&profile, "auth")?;
        let local_id = get_string(&profile, "local_id").unwrap_or_default();
        let cert_id = CredentialId::new(get_string(&profile, "cert_id")?)
            .map_err(|_| error(ApiError::InvalidArg))?;
        let ca_id = CredentialId::new(get_string(&profile, "ca_id")?)
            .map_err(|_| error(ApiError::InvalidArg))?;
        let eap_id = get_string(&profile, "eap_id").unwrap_or_default();
        let proposals_ike = get_string(&profile, "proposals_ike")
            .unwrap_or_else(|_| "aes256-sha256-modp2048".to_string());
        let proposals_esp =
            get_string(&profile, "proposals_esp").unwrap_or_else(|_| "aes256-sha256".to_string());
        let mode = get_string(&profile, "mode").unwrap_or_else(|_| "full".to_string());

        // Handle Vec<String> fields (remote_ts, dns)
        let remote_ts: Vec<String> = profile
            .get("remote_ts")
            .and_then(|v| {
                let variant: zbus::Result<zbus::Variant<'_>> = v.try_into();
                let arr: zbus::Result<zbus::Array<'_>> = variant.ok()?.try_into();
                arr.ok()?
                    .iter()
                    .map(|item| {
                        let item_variant: zbus::Result<zbus::Variant<'_>> = item.try_into();
                        item_variant.ok()?.try_into().ok()
                    })
                    .collect::<Option<Vec<String>>>()
            })
            .unwrap_or_default();

        let dns: Vec<String> = profile
            .get("dns")
            .and_then(|v| {
                let variant: zbus::Result<zbus::Variant<'_>> = v.try_into();
                let arr: zbus::Result<zbus::Array<'_>> = variant.ok()?.try_into();
                arr.ok()?
                    .iter()
                    .map(|item| {
                        let item_variant: zbus::Result<zbus::Variant<'_>> = item.try_into();
                        item_variant.ok()?.try_into().ok()
                    })
                    .collect::<Option<Vec<String>>>()
            })
            .unwrap_or_default();

        let dpd_delay = get_string(&profile, "dpd_delay").unwrap_or_else(|_| "30s".to_string());
        let always_on = get_bool(&profile, "always_on", false);

        let profile = Profile {
            id: id.clone(),
            name,
            enabled,
            gateway,
            server_id,
            auth,
            local_id,
            cert_id,
            ca_id,
            eap_id,
            proposals_ike,
            proposals_esp,
            mode,
            remote_ts,
            dns,
            dpd_delay,
            always_on,
        };

        // Prevalidation: validate profile before any agent call
        profile.validate().map_err(error)?;

        let caller_token = !operation_id.is_empty();
        let operation = parse_operation_id(operation_id).unwrap_or_default();
        let _profile_guard = self.cancellation_registry.lock_profile(id.as_str()).await;
        let _token_guard = if caller_token {
            self.cancellation_registry
                .lock_mutation_token(operation.as_str())
                .await
        } else {
            None
        };
        match self
            .api
            .state()
            .check_save_profile(&profile, &operation, caller_token)
            .await
            .map_err(error)?
        {
            ProfileMutationPreflight::Replay(replay) => {
                return crate::api::operation_result_save(&replay).map_err(error);
            }
            ProfileMutationPreflight::Conflict(conflict) => {
                return Err(mutation_conflict(conflict));
            }
            ProfileMutationPreflight::Proceed => {}
        }

        // Get previous profile for potential compensation
        let previous = match self.api.get_profile(&id).await {
            Ok(profile) => Some(profile),
            Err(ApiError::NotFound) => None,
            Err(e) => return Err(error(e)),
        };
        let data = serde_json::to_value(&profile).map_err(|_| error(ApiError::Failed))?;

        // Call agent first - agent saves config files
        let agent_result = self.agent.execute("vpn", "save", data).await;

        if let Err(e) = agent_result {
            // Agent failed - no state change, no event
            return Err(error(e));
        }

        // Agent succeeded - now commit to state (emits ProfileChanged via record_event)
        let saved = match self
            .api
            .save_profile(profile.clone(), Some(operation.clone()))
            .await
        {
            Ok(saved) => saved,
            Err(e) => {
                if let Some(previous) = previous {
                    let data =
                        serde_json::to_value(&previous).map_err(|_| error(ApiError::Failed))?;
                    let _ = self.agent.execute("vpn", "save", data).await;
                } else {
                    let _ = self
                        .agent
                        .execute(
                            "vpn",
                            "delete",
                            serde_json::json!({"id": profile.id.as_str()}),
                        )
                        .await;
                }
                return Err(error(e));
            }
        };

        // Publish the event immediately after successful state mutation
        let _ = self.publisher.publish_new().await;

        crate::api::operation_result_save(&saved).map_err(error)
    }

    async fn delete_profile_inner(
        &self,
        profile_id: &str,
        operation_id: String,
        attempt: &mut crate::audit::Attempt,
    ) -> Result<Dictionary> {
        let id = parse_profile_id(profile_id).map_err(error)?;
        attempt.profile(&id);
        let caller_token = !operation_id.is_empty();
        let operation = parse_operation_id(operation_id).unwrap_or_default();
        let _profile_guard = self.cancellation_registry.lock_profile(id.as_str()).await;
        let _token_guard = if caller_token {
            self.cancellation_registry
                .lock_mutation_token(operation.as_str())
                .await
        } else {
            None
        };
        match self
            .api
            .state()
            .check_delete_profile(&id, &operation, caller_token)
            .await
            .map_err(error)?
        {
            ProfileMutationPreflight::Replay(replay) => {
                return crate::api::operation_result_delete(&replay).map_err(error);
            }
            ProfileMutationPreflight::Conflict(conflict) => {
                return Err(mutation_conflict(conflict));
            }
            ProfileMutationPreflight::Proceed => {}
        }

        // Prevalidation: check profile exists and capture it for compensation
        let previous = self.api.get_profile(&id).await.map_err(error)?;

        // Call agent first to remove config files
        let agent_result = self
            .agent
            .execute("vpn", "delete", serde_json::json!({"id": id.as_str()}))
            .await;

        if let Err(e) = agent_result {
            // Agent failed - no state change, no event
            return Err(error(e));
        }

        // Agent succeeded - now delete from state (emits ProfileChanged via record_event)
        let deleted = match self.api.delete_profile(&id, Some(operation.clone())).await {
            Ok(deleted) => deleted,
            Err(e) => {
                let data = serde_json::to_value(&previous).map_err(|_| error(ApiError::Failed))?;
                let _ = self.agent.execute("vpn", "save", data).await;
                return Err(error(e));
            }
        };

        // Publish the event immediately after successful state mutation
        let _ = self.publisher.publish_new().await;

        crate::api::operation_result_delete(&deleted).map_err(error)
    }

    async fn connect_profile_inner(
        &self,
        profile_id: &str,
        operation_id: String,
        attempt: &mut crate::audit::Attempt,
        header: &Header<'_>,
    ) -> Result<Dictionary> {
        let id = parse_profile_id(profile_id).map_err(error)?;
        attempt.profile(&id);
        let link_name = id.as_str();
        let _profile_guard = self.cancellation_registry.lock_profile(link_name).await;
        let _link_guard = self.cancellation_registry.lock_link(link_name).await;
        let profile = self.api.get_profile(&id).await.map_err(error)?;
        let operation = parse_operation_id(operation_id).unwrap_or_default();
        let started = self.cancellation_registry
            .start(&self.api, link_name, &profile, &operation, header, attempt).await?;

        // Initial Validating state is already recorded by StateManager via record_event
        // Publish it immediately for D-Bus
        let _ = self.publisher.publish_new().await;

        // Spawn the connection lifecycle that calls the system agent at StartingProvider
        let op_for_lifecycle = operation.clone();
        let api_clone = self.api.clone();
        let agent_clone = self.agent.clone();
        let publisher_clone = self.publisher.clone();
        let link_name_for_lifecycle = link_name.to_string();
        let profile_id_for_lifecycle = id.clone();
        // Only spawn lifecycle if this is a new operation (changed=true)
        if let Some(admission) = started {
            let registry = self.cancellation_registry.clone();
            let completion = registry.begin_lifecycle(&op_for_lifecycle);
            tokio::spawn(async move {
                let _completion = completion;
                run_connection_lifecycle(
                    api_clone,
                    agent_clone,
                    publisher_clone,
                    link_name_for_lifecycle,
                    profile_id_for_lifecycle,
                    op_for_lifecycle,
                    registry,
                    admission,
                )
                .await;
            });
        }

        operation_result(&operation).map_err(error)
    }

    async fn disconnect_profile_inner(
        &self,
        profile_id: &str,
        operation_id: String,
        attempt: &mut crate::audit::Attempt,
    ) -> Result<Dictionary> {
        let id = parse_profile_id(profile_id).map_err(error)?;
        attempt.profile(&id);
        let link_name = id.as_str();
        let operation = parse_operation_id(operation_id).unwrap_or_default();
        let _link_guard = self.cancellation_registry.lock_link(link_name).await;

        // Replays of a completed disconnect must not call the agent after reconnect.
        if let Some(result) = self
            .cancellation_registry
            .replay_vpn_disconnect(&self.api, link_name, &id, &operation, attempt)
            .await?
        {
            if result.changed {
                let _ = self.publisher.publish_new().await;
            }
            return operation_result(&result.operation_id).map_err(error);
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
                .disconnect(
                    link_name,
                    DisconnectReason::Requested,
                    Some(operation.clone()),
                )
                .await
                .map_err(error)?;
            let _ = self.publisher.publish_new().await;
            return operation_result(&result.operation_id).map_err(error);
        }

        let was_connected = matches!(current_state, ConnectionState::Connected);

        // Call agent first to disconnect
        let agent_result = self
            .agent
            .execute("vpn", "disconnect", serde_json::json!({"id": link_name}))
            .await;

        if let Err(e) = agent_result {
            // Agent failed - return error, don't transition state, no false disconnected
            return Err(error(e));
        }

        // Agent succeeded - now transition state via disconnect
        let result = self
            .api
            .state()
            .disconnect_vpn(link_name, &id, &operation, attempt.vpn_initiator())
            .await;

        if let Err(e) = result {
            // Compensation: if state disconnect fails but agent succeeded, reconnect agent ONLY if was Connected
            if was_connected {
                let agent = self.agent.clone();
                let ln = link_name.to_string();
                let _ = agent
                    .execute("vpn", "connect", serde_json::json!({"id": ln}))
                    .await;
            }
            return Err(error(e));
        }
        let result = result.unwrap();

        // Disconnect event is recorded by StateManager, publish it immediately
        let _ = self.publisher.publish_new().await;

        operation_result(&result.operation_id).map_err(error)
    }
}

pub(crate) async fn run_connection_lifecycle(
    api: Arc<DaemonApi>,
    agent: Arc<dyn AgentClient>,
    publisher: Arc<EventPublisher>,
    link_name: String,
    profile_id: niti_core::ProfileId,
    operation: OperationId,
    registry: crate::connection::Registry,
    admission: crate::connection::Preparation,
) {
    run_connection_lifecycle_inner(
        api.clone(),
        agent,
        publisher,
        link_name.clone(),
        profile_id,
        operation.clone(),
        registry.clone(),
        admission,
    )
    .await;
    if matches!(
        api.get_connection_state(&link_name).await,
        Ok(ConnectionState::Connected | ConnectionState::Disconnected)
    ) {
        registry.finish_vpn_target(&operation).await;
    }
}

async fn run_connection_lifecycle_inner(
    api: Arc<DaemonApi>,
    agent: Arc<dyn AgentClient>,
    publisher: Arc<EventPublisher>,
    link_name: String,
    profile_id: niti_core::ProfileId,
    operation: OperationId,
    registry: crate::connection::Registry,
    admission: crate::connection::Preparation,
) {
    let mut admission = Some(admission);
    // Define lifecycle states in order (Validating is already set by start_connect)
    let lifecycle_states = [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
        ConnectionState::Connecting,
        ConnectionState::ApplyingNetworkPolicy,
        ConnectionState::Connected,
    ];

    for state in lifecycle_states {
        // Check if operation was cancelled by checking current connection state
        if let Ok(current_state) = api.get_connection_state(&link_name).await {
            if current_state == ConnectionState::Disconnected {
                // Operation was cancelled - StateManager already emitted cancelled event
                return;
            }
        }

        // Transition to next state using advance_state (by link_name)
        let result = api
            .advance_state(&link_name, state, Some(operation.clone()))
            .await;

        match result {
            Ok(progress) if !progress.changed => return,
            Ok(_) => {
                if state == ConnectionState::PreparingCredentials {
                    let _ = publisher.publish_new().await;
                    let outcome = admission.take().unwrap().wait().await;
                    if !registry.finish_credentials(&operation).await {
                        return;
                    }
                    if let Err(error) = outcome {
                        let error = match error {
                            ApiError::InvalidArg | ApiError::AuthRequired | ApiError::ServiceUnavailable => error,
                            _ => ApiError::Failed,
                        };
                        let _ = api.state().fail_credentials(&link_name, &operation, error).await;
                        let _ = publisher.publish_new().await;
                        return;
                    }
                    continue;
                }
                // Check if we just transitioned to Disconnected (cancelled)
                if let Ok(current_state) = api.get_connection_state(&link_name).await {
                    if current_state == ConnectionState::Disconnected {
                        return; // StateManager already emitted cancelled event
                    }
                }

                // At StartingProvider, call agent to initiate connection with profile_id
                if state == ConnectionState::StartingProvider {
                    if let Err(failure) = registry.claim_vpn_dispatch(&api, &operation).await {
                        if !matches!(
                            failure,
                            ApiError::Cancelled | ApiError::Conflict | ApiError::ServiceUnavailable
                        ) {
                            let _ = api
                                .disconnect(
                                    &link_name,
                                    DisconnectReason::Failed,
                                    Some(operation.clone()),
                                )
                                .await;
                            let _ = publisher.publish_new().await;
                        }
                        return;
                    }
                    let payload = serde_json::json!({"id": profile_id.as_str()});
                    if let Err(failure) = agent.execute("vpn", "connect", payload).await {
                        if proven_pre_initiation_refusal(failure) {
                            // The helper refused before swanctl ran: NotFound/NotInstalled
                            // are local preflight checks, and Conflict is the legacy-sidecar
                            // refusal emitted by check_legacy_files before initiation.
                            let _ = api
                                .state()
                                .fail_vpn_connect_uninitiated(&link_name, &operation, failure)
                                .await;
                        } else {
                            // A transport or general reply cannot prove that a same-named
                            // foreign SA is ours; preserve the exclusion without cleanup.
                            let _ = api
                                .disconnect(
                                    &link_name,
                                    DisconnectReason::Failed,
                                    Some(operation.clone()),
                                )
                                .await;
                        }
                        let _ = publisher.publish_new().await;
                        return;
                    }
                    // Agent connect succeeded - continue to next state (Connecting)
                    // State will be advanced by the loop
                }

                // Publish state change event after successful advance_state
                let _ = publisher.publish_new().await;
            }
            Err(_e) => {
                // Transition failed (e.g. invalid transition, conflict)
                // Only emit failed if not already disconnected
                if let Ok(current_state) = api.get_connection_state(&link_name).await {
                    if current_state != ConnectionState::Disconnected {
                        let _ = api
                            .disconnect(
                                &link_name,
                                DisconnectReason::Failed,
                                Some(operation.clone()),
                            )
                            .await;
                        // StateManager records the event, publish it
                        let _ = publisher.publish_new().await;
                    }
                }
                return;
            }
        }
    }
}

fn proven_pre_initiation_refusal(failure: ApiError) -> bool {
    matches!(
        failure,
        ApiError::NotFound | ApiError::NotInstalled | ApiError::Conflict
    )
}
