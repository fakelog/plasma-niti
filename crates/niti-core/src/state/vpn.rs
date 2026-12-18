use super::*;

pub(super) fn connect_payload(payload: &str) -> Result<Option<serde_json::Value>> {
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|_| ApiError::Failed)?;
    if value.get("ssid").is_some()
        || value.get("profile_id").and_then(serde_json::Value::as_str).is_none()
    {
        return Ok(None);
    }
    Ok(Some(value))
}

pub(super) fn possibly_dispatched(request: &serde_json::Value) -> bool {
    // A fresh preclaim is explicitly marked not dispatched; missing legacy markers
    // stay distinguishable at restart, and any unknown marker is unresolved.
    match request.get("dispatch") {
        None => false,
        Some(serde_json::Value::String(marker)) if marker == "not_dispatched" => false,
        Some(_) => true,
    }
}

pub(super) fn profile_has_running_connect(
    tx: &Transaction<'_>,
    profile_id: &str,
    operation: &str,
) -> Result<bool> {
    let mut stmt = tx
        .prepare(
            "SELECT payload FROM operations
             WHERE target_type = 'link' AND operation_kind = 'connect' AND status = 'running'
               AND id != ?",
        )
        .map_err(|_| ApiError::Failed)?;
    let rows = stmt
        .query_map(params![operation], |row| row.get::<_, String>(0))
        .map_err(|_| ApiError::Failed)?;
    for row in rows {
        let payload = row.map_err(|_| ApiError::Failed)?;
        let Ok(request) = serde_json::from_str::<serde_json::Value>(&payload) else {
            continue;
        };
        if request.get("ssid").is_some()
            || request.get("profile_id").and_then(serde_json::Value::as_str) != Some(profile_id)
        {
            continue;
        }
        // A still-running connect of the same profile blocks any fresh link,
        // including a fresh preclaim that was not dispatched yet.
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn record_cancellation(
    tx: &Transaction<'_>,
    operation: &OperationId,
) -> Result<Option<bool>> {
    let existing: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT payload, error FROM operations
             WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
               AND status = 'running'",
            params![operation.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    let Some((payload, error)) = existing else {
        return Ok(None);
    };
    let Some(mut request) = connect_payload(&payload)? else {
        return Ok(None);
    };
    let deferred = possibly_dispatched(&request) || error.as_deref() == Some("cleanup_pending");
    request["cancellation"] = serde_json::Value::String("requested".to_owned());
    let updated = if deferred {
        tx.execute(
            "UPDATE operations SET payload = ?, error = 'cleanup_pending'
             WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
               AND status = 'running'",
            params![request.to_string(), operation.as_str()],
        )
    } else {
        tx.execute(
            "UPDATE operations SET payload = ?
             WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
               AND status = 'running'",
            params![request.to_string(), operation.as_str()],
        )
    };
    updated.map_err(|_| ApiError::Failed)?;
    Ok(Some(deferred))
}

pub(super) fn defer_cleanup(tx: &Transaction<'_>, operation: &OperationId) -> Result<bool> {
    let payload: Option<String> = tx
        .query_row(
            "SELECT payload FROM operations
             WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
               AND status = 'running'",
            params![operation.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    let Some(payload) = payload else {
        return Ok(false);
    };
    let Some(request) = connect_payload(&payload)? else {
        return Ok(false);
    };
    if !possibly_dispatched(&request) {
        return Ok(false);
    }
    tx.execute(
        "UPDATE operations SET error = 'cleanup_pending'
         WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
           AND status = 'running'",
        params![operation.as_str()],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(true)
}

pub(super) fn retain_after_restart(
    tx: &Transaction<'_>,
    operation: &str,
    request: &serde_json::Value,
    state: Option<&str>,
    error: Option<&str>,
) -> Result<bool> {
    // Fresh preclaim rows are explicitly marked not dispatched. Legacy rows
    // without any marker cannot be distinguished once they reached the provider
    // lifecycle on an upgraded database, so they stay unresolved.
    let fresh_predispatch = matches!(
        request.get("dispatch").and_then(serde_json::Value::as_str),
        Some("not_dispatched")
    );
    let past_predispatch = matches!(
        state,
        Some("Connecting" | "ApplyingNetworkPolicy" | "Connected")
    );
    if fresh_predispatch {
        if error != Some("cleanup_pending") && !past_predispatch {
            return Ok(false);
        }
    } else {
        let lifecycle_may_have_dispatched = matches!(
            state,
            Some("StartingProvider" | "Connecting" | "ApplyingNetworkPolicy" | "Connected")
        );
        if !possibly_dispatched(request)
            && error != Some("cleanup_pending")
            && !lifecycle_may_have_dispatched
        {
            return Ok(false);
        }
    }
    tx.execute(
        "UPDATE operations SET error = 'cleanup_pending'
         WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
           AND status = 'running'",
        params![operation],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(true)
}

impl StateManager {
    /// Persist the last point at which cancellation can still prevent provider dispatch.
    pub async fn mark_vpn_connect_dispatched(&self, operation_id: &OperationId) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let existing: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT payload, error FROM operations
                 WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
                   AND status = 'running'",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((payload, error)) = existing else {
            return Err(ApiError::Conflict);
        };
        if error.as_deref() == Some("cleanup_pending") {
            return Err(ApiError::ServiceUnavailable);
        }
        if error.is_some() {
            return Err(ApiError::Conflict);
        }
        let Some(mut request) = connect_payload(&payload)? else {
            return Err(ApiError::Conflict);
        };
        let already_unresolved = match request.get("dispatch") {
            None => false,
            Some(serde_json::Value::String(marker)) if marker == "not_dispatched" => false,
            Some(_) => true,
        };
        if already_unresolved {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(());
        }
        request["dispatch"] = serde_json::Value::String("possibly_dispatched".to_owned());
        let changed = tx.execute(
            "UPDATE operations SET payload = ?
             WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
               AND status = 'running' AND error IS NULL",
            params![request.to_string(), operation_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            return Err(ApiError::Conflict);
        }
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// Terminate the exact claimed running VPN connect after a proven
    /// pre-initiation refusal from the `vpn connect` helper: NotFound,
    /// NotInstalled, or the legacy-sidecar Conflict returned before swanctl
    /// starts. Other errors remain ambiguous and are refused.
    pub async fn fail_vpn_connect_uninitiated(
        &self,
        link_name: &str,
        operation_id: &OperationId,
        failure: ApiError,
    ) -> Result<ConnectResult> {
        if !matches!(
            failure,
            ApiError::NotFound | ApiError::NotInstalled | ApiError::Conflict
        ) {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        let link_exists: bool = tx
            .query_row(
                "SELECT 1 FROM links WHERE name = ?",
                params![link_name],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .is_some();
        if !link_exists {
            return Err(ApiError::NotFound);
        }

        let current: (ConnectionState, Option<String>, Option<String>) = tx
            .query_row(
                "SELECT state, operation_id, profile_id FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| {
                    let state: String = row.get(0)?;
                    Ok((
                        state.parse().map_err(|_| rusqlite::Error::InvalidQuery)?,
                        row.get(1)?,
                        row.get(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .unwrap_or((ConnectionState::Disconnected, None, None));
        let (current_state, current_operation_id, profile) = current;
        let event_profile_id = profile.map(ProfileId::new).transpose().map_err(|_| ApiError::Failed)?;

        let existing: Option<(String, String, String, String, String, Option<String>)> = tx
            .query_row(
                "SELECT status, operation_kind, target_type, target_id, payload, error FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((status, kind, target_type, target_id, payload, operation_error)) = existing else {
            return Err(ApiError::NotFound);
        };
        if kind != "connect" || target_type != "link" || target_id != link_name {
            return Err(ApiError::Conflict);
        }
        if status == "pruned" {
            return Err(ApiError::Conflict);
        }
        let Some(request) = connect_payload(&payload)? else {
            return Err(ApiError::Conflict);
        };
        if request.get("link_name").and_then(serde_json::Value::as_str) != Some(link_name) {
            return Err(ApiError::Conflict);
        }
        let exact_current = current_operation_id.as_deref() == Some(operation_id.as_str());
        if status == "cancelled"
            && exact_current
            && current_state == ConnectionState::Disconnected
        {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(ConnectResult {
                operation_id: operation_id.clone(),
                state: current_state,
                changed: false,
            });
        }
        let active = status == "running"
            && exact_current
            && current_state == ConnectionState::StartingProvider;
        if !active {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(ConnectResult {
                operation_id: operation_id.clone(),
                state: current_state,
                changed: false,
            });
        }
        if request.get("dispatch").and_then(serde_json::Value::as_str)
            != Some("possibly_dispatched")
        {
            return Err(ApiError::Conflict);
        }
        let cancellation_requested = request
            .get("cancellation")
            .and_then(serde_json::Value::as_str)
            == Some("requested");
        if cancellation_requested {
            if operation_error.as_deref() != Some("cleanup_pending") {
                return Err(ApiError::Conflict);
            }
            self.retire_interrupted_connect(
                &tx,
                operation_id.as_str(),
                link_name,
                event_profile_id,
                Some(ApiError::Cancelled),
            )?;
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(ConnectResult {
                operation_id: operation_id.clone(),
                state: ConnectionState::Disconnected,
                changed: true,
            });
        }
        if operation_error.is_some() {
            return Err(ApiError::Conflict);
        }
        let result = self.rollback_connect_failed(
            &tx,
            link_name,
            operation_id,
            failure,
            event_profile_id,
        )?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(result)
    }
}
