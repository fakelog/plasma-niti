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

pub(super) fn reserve_domain(
    tx: &Transaction<'_>,
    profile_id: &ProfileId,
    operation_id: &OperationId,
    link_name: &str,
    domain: Option<&str>,
) -> Result<()> {
    let prior_owner: Option<String> = tx
        .query_row(
            "SELECT owner_operation_id FROM vpn_domain_claims
             WHERE owner_profile_id = ? LIMIT 1",
            params![profile_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    if prior_owner.is_some() {
        return Err(ApiError::Conflict);
    }
    let Some(domain) = domain else {
        return Ok(());
    };
    let inserted = tx
        .execute(
            "INSERT OR IGNORE INTO vpn_domain_claims
             (domain, owner_profile_id, owner_operation_id, owner_link_name)
             VALUES (?, ?, ?, ?)",
            params![domain, profile_id.as_str(), operation_id.as_str(), link_name],
        )
        .map_err(|_| ApiError::Failed)?;
    if inserted != 1 {
        return Err(ApiError::Conflict);
    }
    Ok(())
}

pub(super) fn replay_domain_claim(
    tx: &Transaction<'_>,
    profile_id: &ProfileId,
    operation_id: &OperationId,
    link_name: &str,
    domain: Option<&str>,
) -> Result<()> {
    let own: Option<(String, String, String)> = tx
        .query_row(
            "SELECT domain, owner_profile_id, owner_link_name
             FROM vpn_domain_claims WHERE owner_operation_id = ?",
            params![operation_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    if let Some((claimed_domain, owner_profile, owner_link)) = own {
        if owner_profile != profile_id.as_str()
            || owner_link != link_name
            || domain != Some(claimed_domain.as_str())
        {
            return Err(ApiError::Conflict);
        }
        return Ok(());
    }
    // A released claim is not reacquired on exact token replay; the current owner is untouched.
    Ok(())
}

fn claimed_operation(
    tx: &Transaction<'_>,
    operation: &str,
    link: &str,
) -> Result<Option<(Option<String>, serde_json::Value)>> {
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    )> = tx
        .query_row(
            "SELECT c.owner_profile_id, c.owner_link_name,
                    o.operation_kind, o.target_type, o.target_id, o.payload, o.error
             FROM vpn_domain_claims c
             JOIN operations o ON o.id = c.owner_operation_id
             WHERE c.owner_operation_id = ?",
            params![operation],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    let Some((
        owner_profile,
        owner_link,
        kind,
        target_type,
        target_id,
        payload,
        error,
    )) = row
    else {
        return Ok(None);
    };
    if owner_link != link
        || kind != "connect"
        || target_type != "link"
        || target_id != link
    {
        return Ok(None);
    }
    let Some(request) = connect_payload(&payload)? else {
        return Ok(None);
    };
    if request.get("link_name").and_then(serde_json::Value::as_str) != Some(link)
        || request.get("profile_id").and_then(serde_json::Value::as_str)
            != Some(owner_profile.as_str())
    {
        return Ok(None);
    }
    Ok(Some((error, request)))
}

pub(super) fn release_uninitiated_claim(
    tx: &Transaction<'_>,
    operation: &str,
    link: &str,
) -> Result<()> {
    let Some((error, request)) = claimed_operation(tx, operation, link)? else {
        return Ok(());
    };
    if error.is_some() {
        return Ok(());
    }
    let uninitiated = matches!(
        request.get("dispatch").and_then(serde_json::Value::as_str),
        Some("not_dispatched")
    );
    if uninitiated {
        tx.execute(
            "DELETE FROM vpn_domain_claims WHERE owner_operation_id = ?",
            params![operation],
        )
        .map_err(|_| ApiError::Failed)?;
    }
    Ok(())
}

pub(super) fn release_refused_claim(
    tx: &Transaction<'_>,
    operation: &str,
    link: &str,
) -> Result<()> {
    if claimed_operation(tx, operation, link)?.is_none() {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM vpn_domain_claims WHERE owner_operation_id = ?",
        params![operation],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(())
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

pub(super) fn running_connect_for_profile(
    tx: &Connection,
    profile_id: &str,
    operation: &str,
) -> Result<Option<OperationId>> {
    let mut stmt = tx
        .prepare(
            "SELECT id, payload FROM operations
             WHERE target_type = 'link' AND operation_kind = 'connect' AND status = 'running'
               AND id != ?
             ORDER BY rowid ASC",
        )
        .map_err(|_| ApiError::Failed)?;
    let rows = stmt
        .query_map(params![operation], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|_| ApiError::Failed)?;
    for row in rows {
        let (id, payload) = row.map_err(|_| ApiError::Failed)?;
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
        return Ok(Some(OperationId::from_string(id)));
    }
    Ok(None)
}

pub(super) fn profile_has_running_connect(
    tx: &Connection,
    profile_id: &str,
    operation: &str,
) -> Result<bool> {
    Ok(running_connect_for_profile(tx, profile_id, operation)?.is_some())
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
    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    if super::vpn_resume::fixture_resume_ready(tx)? {
        let domain: Option<String> = tx
            .query_row(
                "SELECT domain FROM vpn_domain_claims WHERE owner_operation_id = ?",
                params![operation.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if let Some(domain) = domain {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT operation_id FROM vpn_domain_intents WHERE domain = ?",
                    params![domain.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ApiError::Failed)?;
            if existing.as_deref() != Some(operation.as_str()) {
                let generation = super::vpn_resume::next_suppression_generation(&tx, &domain)?;
                tx.execute(
                    "INSERT INTO vpn_domain_intents
                        (domain, generation, operation_id, desired, source, phase)
                     VALUES (?, ?, ?, 'disconnected', 'manual_cancel', ?)
                     ON CONFLICT(domain) DO UPDATE SET
                        generation = excluded.generation, operation_id = excluded.operation_id,
                        desired = excluded.desired, source = excluded.source, phase = excluded.phase
                     WHERE vpn_domain_intents.operation_id <> excluded.operation_id",
                    params![
                        domain,
                        generation,
                        operation.as_str(),
                        if deferred { "cleanup_pending" } else { "cancelled" },
                    ],
                )
                .map_err(|_| ApiError::Failed)?;
            }
        }
        return Ok(Some(deferred));
    }
    tx.execute(
        "INSERT INTO vpn_domain_intents
            (domain, generation, operation_id, desired, source, phase)
         SELECT domain, 1, owner_operation_id, 'disconnected', 'manual_cancel', ?
         FROM vpn_domain_claims WHERE owner_operation_id = ?
         ON CONFLICT(domain) DO UPDATE SET
            generation = generation + 1, operation_id = excluded.operation_id,
            desired = excluded.desired, source = excluded.source, phase = excluded.phase
         WHERE vpn_domain_intents.operation_id <> excluded.operation_id",
        params![
            if deferred { "cleanup_pending" } else { "cancelled" },
            operation.as_str()
        ],
    )
    .map_err(|_| ApiError::Failed)?;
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
    /// Persist a confirmed external stop for the currently active claimed
    /// activation. This only records domain suppression; it does not cancel,
    /// dispatch, release the claim, or synthesize a lifecycle event.
    pub(super) async fn record_confirmed_external_vpn_stop(
        &self,
        link_name: &str,
        operation_id: &OperationId,
    ) -> Result<bool> {
        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        let mut observations = self.vpn_observations.lock().await;
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let evidence: Option<(
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            String,
            String,
            Option<String>,
        )> = tx
            .query_row(
                "SELECT c.domain, c.owner_profile_id, c.owner_link_name,
                        o.operation_kind, o.target_type, o.target_id, o.payload,
                        o.error, o.status, cs.state, cs.operation_id
                 FROM vpn_domain_claims c
                 JOIN operations o ON o.id = c.owner_operation_id
                 JOIN connection_states cs ON cs.link_name = c.owner_link_name
                 JOIN links l ON l.name = c.owner_link_name AND l.link_type = 'vpn-profile'
                 WHERE c.owner_operation_id = ? AND c.owner_link_name = ?
                   AND cs.profile_id = c.owner_profile_id
                   AND cs.operation_id = c.owner_operation_id",
                params![operation_id.as_str(), link_name],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                        row.get(10)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((
            domain,
            owner_profile,
            owner_link,
            kind,
            target_type,
            target_id,
            payload,
            operation_error,
            status,
            state,
            current_operation,
        )) = evidence
        else {
            return Err(ApiError::Conflict);
        };
        if self.vpn_domains.get(owner_profile.as_str()) != Some(&domain)
            || owner_link != link_name
            || kind != "connect"
            || target_type != "link"
            || target_id != link_name
            || operation_error.is_some()
            || status != "completed"
        {
            return Err(ApiError::Conflict);
        }
        let request = connect_payload(&payload)
            .map_err(|_| ApiError::Conflict)?
            .ok_or(ApiError::Conflict)?;
        if request.get("link_name").and_then(serde_json::Value::as_str) != Some(link_name)
            || request.get("profile_id").and_then(serde_json::Value::as_str)
                != Some(owner_profile.as_str())
            || request.get("dispatch").and_then(serde_json::Value::as_str)
                != Some("possibly_dispatched")
        {
            return Err(ApiError::Conflict);
        }
        let current_state: ConnectionState = state.parse().map_err(|_| ApiError::Conflict)?;
        if current_state != ConnectionState::Connected
            || current_operation.as_deref() != Some(operation_id.as_str())
        {
            return Err(ApiError::Conflict);
        }

        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT operation_id, source, phase FROM vpn_domain_intents WHERE domain = ?",
                params![domain.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if let Some((stored_operation, source, phase)) = existing {
            if stored_operation == operation_id.as_str() {
                if source == "external_stop" && phase == "stopped" {
                    #[cfg(any(test, feature = "vpn-domain-fixture"))]
                    if !Self::fixture_stop_proof_matches(&tx, &domain, operation_id)? {
                        observations.fail_confirmed_stop(&domain);
                        return Err(ApiError::ServiceUnavailable);
                    }
                    tx.commit().map_err(|_| ApiError::Failed)?;
                    return Ok(false);
                }
                return Err(ApiError::Conflict);
            }
        }

        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        let stop_proof = observations.confirmed_stop_proof(&domain);

        let write_result: Result<usize> = (|| {
            #[cfg(any(test, feature = "vpn-domain-fixture"))]
            if stop_proof.is_none() {
                return Err(ApiError::ServiceUnavailable);
            }
            #[cfg(any(test, feature = "vpn-domain-fixture"))]
            let fixture_changed = if super::vpn_resume::fixture_resume_ready(&tx)? {
                let generation = super::vpn_resume::next_suppression_generation(&tx, &domain)?;
                Some(
                    tx.execute(
                        "INSERT INTO vpn_domain_intents
                            (domain, generation, operation_id, desired, source, phase)
                         VALUES (?, ?, ?, 'disconnected', 'external_stop', 'stopped')
                         ON CONFLICT(domain) DO UPDATE SET
                            generation = excluded.generation,
                            operation_id = excluded.operation_id,
                            desired = excluded.desired,
                            source = excluded.source,
                            phase = excluded.phase
                         WHERE vpn_domain_intents.operation_id <> excluded.operation_id",
                        params![domain.as_str(), generation, operation_id.as_str()],
                    )
                    .map_err(|_| ApiError::Failed)?,
                )
            } else {
                None
            };
            #[cfg(not(any(test, feature = "vpn-domain-fixture")))]
            let fixture_changed: Option<usize> = None;
            let changed = match fixture_changed {
                Some(changed) => changed,
                None => tx
                    .execute(
                        "INSERT INTO vpn_domain_intents
                            (domain, generation, operation_id, desired, source, phase)
                         VALUES (?, 1, ?, 'disconnected', 'external_stop', 'stopped')
                         ON CONFLICT(domain) DO UPDATE SET
                            generation = vpn_domain_intents.generation + 1,
                            operation_id = excluded.operation_id,
                            desired = excluded.desired,
                            source = excluded.source,
                            phase = excluded.phase
                         WHERE vpn_domain_intents.operation_id <> excluded.operation_id",
                        params![domain.as_str(), operation_id.as_str()],
                    )
                    .map_err(|_| ApiError::Failed)?,
            };
            if changed != 1 {
                return Err(ApiError::Conflict);
            }
            #[cfg(any(test, feature = "vpn-domain-fixture"))]
            if let Some(proof) = &stop_proof {
                Self::fixture_record_stop_in_tx(&tx, &domain, operation_id, proof)?;
            }
            Ok(changed)
        })()
        .and_then(|changed| {
            tx.commit().map_err(|_| ApiError::Failed)?;
            Ok(changed)
        });
        if write_result.is_err() {
            #[cfg(any(test, feature = "vpn-domain-fixture"))]
            observations.fail_confirmed_stop(&domain);
            return write_result.map(|_| true);
        }
        drop(conn);
        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        if stop_proof.is_some() {
            observations.confirmed_external_stop(&domain);
        } else {
            observations.fail_confirmed_stop(&domain);
        }
        Ok(true)
    }

    /// Persist the last point at which cancellation can still prevent provider dispatch.
    pub async fn mark_vpn_connect_dispatched(&self, operation_id: &OperationId) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let existing: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT payload, error, target_id FROM operations
                 WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
                   AND status = 'running'",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((payload, error, target_id)) = existing else {
            return Err(ApiError::Conflict);
        };
        #[cfg(not(any(test, feature = "vpn-domain-fixture")))]
        let _ = &target_id;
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
        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        if let Some(grant_value) = request.get("fixture_grant") {
            let link_name = request
                .get("link_name")
                .and_then(serde_json::Value::as_str);
            let profile_id = request
                .get("profile_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|raw| ProfileId::new(raw.to_owned()).ok());
            let grant_valid = match (grant_value.as_str(), link_name, profile_id.as_ref()) {
                (Some(grant_ref), Some(link_name), Some(profile_id))
                    if link_name == target_id.as_str() =>
                {
                    self.check_fixture_device_tunnel_dispatched(
                        &tx,
                        grant_ref,
                        profile_id,
                        link_name,
                    )?
                }
                _ => false,
            };
            if !grant_valid {
                if request.get("dispatch").and_then(serde_json::Value::as_str)
                    != Some("not_dispatched")
                {
                    return Err(ApiError::Conflict);
                }
                release_uninitiated_claim(&tx, operation_id.as_str(), target_id.as_str())?;
                self.rollback_connect_failed(
                    &tx,
                    target_id.as_str(),
                    operation_id,
                    ApiError::Conflict,
                    profile_id,
                )?;
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Err(ApiError::Conflict);
            }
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
            release_refused_claim(&tx, operation_id.as_str(), link_name)?;
            tx.execute(
                "UPDATE vpn_domain_intents SET phase = 'cancelled'
                 WHERE operation_id = ? AND source = 'manual_cancel' AND phase = 'cleanup_pending'",
                params![operation_id.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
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
        release_refused_claim(&tx, operation_id.as_str(), link_name)?;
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
