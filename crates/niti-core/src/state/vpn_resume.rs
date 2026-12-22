use super::vpn_observation::{VpnObservationSnapshot, VpnObservedState};
use super::*;

const METHOD: &str = "ResumeAutoConnectIfCurrent";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnResumeCall {
    pub sender: String,
    pub uid: u32,
    pub domain: String,
    pub profile_id: ProfileId,
    pub expected_binding_id: String,
    pub expected_intent_generation: u64,
    pub operation_id: OperationId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnResumeAttempt {
    pub attempt_id: String,
    pub call: VpnResumeCall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnResumeConfirmation {
    attempt: VpnResumeAttempt,
}

impl VpnResumeConfirmation {
    pub(super) fn for_attempt(attempt: &VpnResumeAttempt) -> Self {
        Self {
            attempt: attempt.clone(),
        }
    }
}

#[async_trait::async_trait]
pub(super) trait VpnResumeAuthorizer: Send + Sync {
    async fn authorize_resume(&self, call: &VpnResumeCall) -> Result<()>;
}

#[async_trait::async_trait]
pub(super) trait VpnResumeConfirmer: Send + Sync {
    async fn confirm_resume(
        &self,
        attempt: &VpnResumeAttempt,
    ) -> Result<VpnResumeConfirmation>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredResume {
    method: String,
    domain: String,
    profile_id: String,
    expected_binding_id: String,
    expected_intent_generation: u64,
}

impl StoredResume {
    fn matches(&self, call: &VpnResumeCall) -> bool {
        self.method == METHOD
            && self.domain == call.domain
            && self.profile_id == call.profile_id.as_str()
            && self.expected_binding_id == call.expected_binding_id
            && self.expected_intent_generation == call.expected_intent_generation
    }
}

fn read_receipt(
    conn: &Connection,
    operation_id: &OperationId,
) -> Result<Option<StoredResume>> {
    let row: Option<(String, String, String, String, i64)> = conn
        .query_row(
            "SELECT method, domain, profile_id, expected_binding_id, expected_intent_generation
             FROM vpn_fixture_resume_receipts WHERE operation_id = ?",
            params![operation_id.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    row.map(|(method, domain, profile_id, expected_binding_id, generation)| {
        Ok(StoredResume {
            method,
            domain,
            profile_id,
            expected_binding_id,
            expected_intent_generation: u64::try_from(generation)
                .map_err(|_| ApiError::Failed)?,
        })
    })
    .transpose()
}

fn token_occupied(conn: &Connection, operation_id: &OperationId) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM operations WHERE id = ?)",
        params![operation_id.as_str()],
        |row| row.get::<_, i64>(0),
    )
    .map(|exists| exists != 0)
    .map_err(|_| ApiError::Failed)
}

pub(super) fn fixture_resume_ready(conn: &Connection) -> Result<bool> {
    for table in [
        "vpn_fixture_resume_generations",
        "vpn_fixture_resume_receipts",
    ] {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)",
                params![table],
                |row| row.get::<_, i64>(0),
            )
            .map(|exists| exists != 0)
            .map_err(|_| ApiError::Failed)?;
        if !exists {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn next_suppression_generation(tx: &Transaction<'_>, domain: &str) -> Result<i64> {
    let fixture: Option<i64> = tx
        .query_row(
            "SELECT generation FROM vpn_fixture_resume_generations WHERE domain = ?",
            params![domain],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    let intent: Option<i64> = tx
        .query_row(
            "SELECT generation FROM vpn_domain_intents WHERE domain = ?",
            params![domain],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    let current = fixture.unwrap_or(0).max(intent.unwrap_or(0));
    let next = current.checked_add(1).ok_or(ApiError::Failed)?;
    tx.execute(
        "INSERT INTO vpn_fixture_resume_generations (domain, generation)
         VALUES (?, ?)
         ON CONFLICT(domain) DO UPDATE SET generation = excluded.generation",
        params![domain, next],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(next)
}

impl StateManager {
    pub(super) async fn initialize_fixture_vpn_resume(&self) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS vpn_fixture_resume_generations (
                 domain TEXT PRIMARY KEY NOT NULL,
                 generation INTEGER NOT NULL CHECK(generation > 0)
             );
             CREATE TABLE IF NOT EXISTS vpn_fixture_resume_receipts (
                 operation_id TEXT PRIMARY KEY NOT NULL,
                 method TEXT NOT NULL CHECK(method = 'ResumeAutoConnectIfCurrent'),
                 domain TEXT NOT NULL,
                 profile_id TEXT NOT NULL,
                 expected_binding_id TEXT NOT NULL,
                 expected_intent_generation INTEGER NOT NULL CHECK(expected_intent_generation > 0)
             );",
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    pub(super) async fn resume_auto_connect_if_current(
        &self,
        caller: VpnInitiator<'_>,
        profile_id: &ProfileId,
        expected_binding_id: &str,
        expected_intent_generation: u64,
        operation_id: &OperationId,
        authorizer: &dyn VpnResumeAuthorizer,
        confirmer: &dyn VpnResumeConfirmer,
    ) -> Result<OperationId> {
        if !ProfileId::is_valid(profile_id.as_str())
            || expected_binding_id.is_empty()
            || operation_id.as_str().is_empty()
        {
            return Err(ApiError::InvalidArg);
        }
        let expected_generation =
            i64::try_from(expected_intent_generation).map_err(|_| ApiError::InvalidArg)?;
        if expected_generation <= 0 {
            return Err(ApiError::InvalidArg);
        }

        let receipt = {
            let conn = self.conn.lock().await;
            read_receipt(&conn, operation_id)?
        };
        let domain = match &receipt {
            Some(stored) => stored.domain.clone(),
            None => self
                .vpn_domains
                .get(profile_id.as_str())
                .cloned()
                .ok_or(ApiError::AuthRequired)?,
        };
        let call = VpnResumeCall {
            sender: caller.sender.to_owned(),
            uid: caller.uid,
            domain,
            profile_id: profile_id.clone(),
            expected_binding_id: expected_binding_id.to_owned(),
            expected_intent_generation,
            operation_id: operation_id.clone(),
        };
        authorizer.authorize_resume(&call).await?;
        if let Some(stored) = receipt {
            if stored.matches(&call) {
                return Ok(operation_id.clone());
            }
            return Err(ApiError::Conflict);
        }

        if let Some(replayed) = self.precheck_resume(&call).await? {
            return Ok(replayed);
        }

        let attempt = VpnResumeAttempt {
            attempt_id: uuid::Uuid::new_v4().to_string(),
            call: call.clone(),
        };
        let confirmation = confirmer.confirm_resume(&attempt).await?;
        if confirmation.attempt != attempt {
            return Err(ApiError::AuthRequired);
        }
        authorizer.authorize_resume(&call).await?;
        self.commit_resume(&call, expected_generation).await
    }

    async fn precheck_resume(&self, call: &VpnResumeCall) -> Result<Option<OperationId>> {
        let observations = self.vpn_observations.lock().await;
        let conn = self.conn.lock().await;
        let snapshot = observations.snapshot(&call.domain);
        if let Some(stored) = read_receipt(&conn, &call.operation_id)? {
            if !stored.matches(call) {
                return Err(ApiError::Conflict);
            }
            return Ok(Some(call.operation_id.clone()));
        }
        if token_occupied(&conn, &call.operation_id)? {
            return Err(ApiError::Conflict);
        }
        self.check_resume_conditions(&conn, call, snapshot.as_ref())?;
        Ok(None)
    }

    async fn commit_resume(&self, call: &VpnResumeCall, expected_generation: i64) -> Result<OperationId> {
        let observations = self.vpn_observations.lock().await;
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let snapshot = observations.snapshot(&call.domain);
        if let Some(stored) = read_receipt(&tx, &call.operation_id)? {
            if !stored.matches(call) {
                return Err(ApiError::Conflict);
            }
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(call.operation_id.clone());
        }
        if token_occupied(&tx, &call.operation_id)? {
            return Err(ApiError::Conflict);
        }
        self.check_resume_conditions(&tx, call, snapshot.as_ref())?;
        let fixture: Option<i64> = tx
            .query_row(
                "SELECT generation FROM vpn_fixture_resume_generations WHERE domain = ?",
                params![call.domain.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if fixture.is_some_and(|generation| generation > expected_generation) {
            return Err(ApiError::Conflict);
        }
        let next = expected_generation
            .checked_add(1)
            .ok_or(ApiError::Failed)?;
        tx.execute(
            "INSERT INTO vpn_fixture_resume_generations (domain, generation)
             VALUES (?, ?)
             ON CONFLICT(domain) DO UPDATE SET generation = excluded.generation",
            params![call.domain.as_str(), next],
        )
        .map_err(|_| ApiError::Failed)?;
        let removed = tx
            .execute(
                "DELETE FROM vpn_domain_intents WHERE domain = ? AND generation = ?",
                params![call.domain.as_str(), expected_generation],
            )
            .map_err(|_| ApiError::Failed)?;
        if removed != 1 {
            return Err(ApiError::Conflict);
        }
        tx.execute(
            "INSERT INTO vpn_fixture_resume_receipts
                (operation_id, method, domain, profile_id, expected_binding_id,
                 expected_intent_generation)
             VALUES (?, ?, ?, ?, ?, ?)",
            params![
                call.operation_id.as_str(),
                METHOD,
                call.domain.as_str(),
                call.profile_id.as_str(),
                call.expected_binding_id.as_str(),
                expected_generation,
            ],
        )
        .map_err(|_| ApiError::Failed)?;
        let payload = serde_json::json!({
            "method": METHOD,
            "domain": call.domain,
            "profile_id": call.profile_id.as_str(),
            "expected_binding_id": call.expected_binding_id,
            "expected_intent_generation": expected_generation,
        });
        tx.execute(
            "INSERT INTO operations
                 (id, operation_kind, target_type, target_id, payload, status, completed_at)
             VALUES (?, 'vpn_resume', 'profile', ?, ?, 'completed', datetime('now'))",
            params![
                call.operation_id.as_str(),
                call.profile_id.as_str(),
                payload.to_string(),
            ],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(call.operation_id.clone())
    }

    fn check_resume_conditions(
        &self,
        conn: &Connection,
        call: &VpnResumeCall,
        observation: Option<&VpnObservationSnapshot>,
    ) -> Result<()> {
        let profile_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE id = ?)",
                params![call.profile_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .map(|exists| exists != 0)
            .map_err(|_| ApiError::Failed)?;
        if !profile_exists {
            return Err(ApiError::NotFound);
        }
        if self.vpn_domains.get(call.profile_id.as_str()).map(String::as_str)
            != Some(call.domain.as_str())
        {
            return Err(ApiError::Conflict);
        }
        let pinned = self
            .fixture_vpn_bindings
            .lock()
            .map_err(|_| ApiError::Failed)?
            .get(call.profile_id.as_str())
            .cloned();
        if pinned.as_deref() != Some(call.expected_binding_id.as_str()) {
            return Err(ApiError::Conflict);
        }
        if !Self::fixture_binding_table_exists(conn)? {
            return Err(ApiError::ServiceUnavailable);
        }
        let binding_current: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM vpn_fixture_bindings
                     WHERE profile_id = ? AND domain = ? AND binding_id = ? AND active = 1
                 )",
                params![
                    call.profile_id.as_str(),
                    call.domain.as_str(),
                    call.expected_binding_id.as_str(),
                ],
                |row| row.get::<_, i64>(0),
            )
            .map(|exists| exists != 0)
            .map_err(|_| ApiError::Failed)?;
        if !binding_current {
            return Err(ApiError::Conflict);
        }

        let intent: Option<(i64, String)> = conn
            .query_row(
                "SELECT generation, phase FROM vpn_domain_intents WHERE domain = ?",
                params![call.domain.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((generation, phase)) = intent else {
            return Err(ApiError::Conflict);
        };
        if u64::try_from(generation).map_err(|_| ApiError::Failed)?
            != call.expected_intent_generation
            || phase == "cleanup_pending"
        {
            return Err(ApiError::Conflict);
        }

        let Some(observation) = observation else {
            return Err(ApiError::ServiceUnavailable);
        };
        match observation.state {
            VpnObservedState::Inactive => {}
            VpnObservedState::Active => return Err(ApiError::Conflict),
            VpnObservedState::Unknown => return Err(ApiError::ServiceUnavailable),
        }
        if self.domain_has_pending_work(conn, &call.domain)? {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    fn domain_has_pending_work(&self, conn: &Connection, domain: &str) -> Result<bool> {
        let claimed: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM vpn_domain_claims WHERE domain = ?)",
                params![domain],
                |row| row.get::<_, i64>(0),
            )
            .map(|exists| exists != 0)
            .map_err(|_| ApiError::Failed)?;
        if claimed {
            return Ok(true);
        }
        let profiles: Vec<&str> = self
            .vpn_domains
            .iter()
            .filter_map(|(profile, mapped)| (mapped == domain).then_some(profile.as_str()))
            .collect();
        if profiles.is_empty() {
            return Ok(false);
        }
        let mut stmt = conn
            .prepare(
                "SELECT COALESCE(cs.profile_id, ''), o.payload
                 FROM operations o
                 LEFT JOIN connection_states cs ON cs.link_name = o.target_id
                 WHERE (o.status = 'running' OR o.error = 'cleanup_pending')
                   AND o.operation_kind IN ('connect', 'disconnect')",
            )
            .map_err(|_| ApiError::Failed)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| ApiError::Failed)?;
        for row in rows {
            let (state_profile, payload) = row.map_err(|_| ApiError::Failed)?;
            let payload_profile = serde_json::from_str::<serde_json::Value>(&payload)
                .ok()
                .and_then(|value| value.get("profile_id")?.as_str().map(str::to_owned));
            let belongs = (!state_profile.is_empty()
                && profiles.contains(&state_profile.as_str()))
                || payload_profile
                    .as_deref()
                    .is_some_and(|profile| profiles.contains(&profile));
            if belongs {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
