use super::vpn::connect_payload;
use super::vpn_observation::{VpnObservationContinuity, VpnObservedState};
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VpnRollbackPhase {
    VerifyBeforeStart,
    VerifyAfterStop,
    VerifyRecovery,
}

impl VpnRollbackPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::VerifyBeforeStart => "before_start",
            Self::VerifyAfterStop => "after_stop",
            Self::VerifyRecovery => "recovery",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "before_start" => Some(Self::VerifyBeforeStart),
            "after_stop" => Some(Self::VerifyAfterStop),
            "recovery" => Some(Self::VerifyRecovery),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VpnRollbackOutcome {
    Verified,
    Unverified,
    Residual,
    Retired,
}

impl VpnRollbackOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::Residual => "residual",
            Self::Retired => "retired",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "verified" => Some(Self::Verified),
            "unverified" => Some(Self::Unverified),
            "residual" => Some(Self::Residual),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnRollbackRequest {
    pub(super) attempt_id: String,
    pub(super) domain: String,
    pub(super) phase: VpnRollbackPhase,
    pub(super) activation_id: String,
    pub(super) operation_id: OperationId,
    pub(super) owner_profile_id: String,
    pub(super) owner_link_name: String,
    pub(super) configuration: String,
    pub(super) namespace_generation: i64,
    pub(super) unit_invocation: u64,
    pub(super) cgroup: String,
    pub(super) vici_binding: String,
    pub(super) domain_token: u64,
    pub(super) observation_session: String,
    pub(super) observation_instance: u64,
    pub(super) observation_revision: u64,
    pub(super) observation_subscription: u64,
    pub(super) protection_generation: i64,
    pub(super) network_baseline: String,
    pub(super) dns_baseline: String,
}

/// Fixture-only externally observed evidence for one current attempt. Every
/// field is supplied by an independent fixture check, not derived from the
/// attempt being verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnRollbackEvidence {
    pub(super) attempt_id: String,
    pub(super) phase: VpnRollbackPhase,
    pub(super) activation_id: String,
    pub(super) operation_id: OperationId,
    pub(super) configuration: String,
    pub(super) namespace_generation: i64,
    pub(super) unit_invocation: u64,
    pub(super) cgroup: String,
    pub(super) vici_binding: String,
    pub(super) continuous_observation: Option<VpnObservationContinuity>,
    pub(super) protection_continuous: bool,
    pub(super) protection_generation: i64,
    pub(super) process_terminated: bool,
    pub(super) socket_closed: bool,
    pub(super) external_socket_holder: bool,
    /// `None` means the XFRM reply was incomplete; it never means zero.
    pub(super) xfrm_sa_count: Option<i64>,
    /// `None` means any of the six policy counters was missing or unreadable.
    pub(super) xfrm_policy_counters: Option<[i64; 6]>,
    pub(super) network_state: String,
    pub(super) dns_state: String,
    pub(super) protection_held: bool,
    pub(super) protection_bypass: bool,
}

impl VpnRollbackEvidence {
    pub(super) fn matching(
        request: &VpnRollbackRequest,
        continuous_observation: Option<VpnObservationContinuity>,
    ) -> Self {
        Self {
            attempt_id: request.attempt_id.clone(),
            phase: request.phase,
            activation_id: request.activation_id.clone(),
            operation_id: request.operation_id.clone(),
            configuration: request.configuration.clone(),
            namespace_generation: request.namespace_generation,
            unit_invocation: request.unit_invocation,
            cgroup: request.cgroup.clone(),
            vici_binding: request.vici_binding.clone(),
            continuous_observation,
            protection_continuous: true,
            protection_generation: request.protection_generation,
            process_terminated: true,
            socket_closed: true,
            external_socket_holder: false,
            xfrm_sa_count: Some(0),
            xfrm_policy_counters: Some([0; 6]),
            network_state: request.network_baseline.clone(),
            dns_state: request.dns_baseline.clone(),
            protection_held: true,
            protection_bypass: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnRollbackResult {
    pub(super) attempt_id: String,
    pub(super) outcome: VpnRollbackOutcome,
    pub(super) claim_released: bool,
}

struct StoredAttempt {
    request: VpnRollbackRequest,
    attempt_current: bool,
    outcome: Option<VpnRollbackOutcome>,
    closed: bool,
}

struct StoredStop {
    operation_id: String,
    activation_id: String,
    session: String,
    instance: u64,
    domain_token: u64,
    revision: u64,
    unit_invocation: u64,
    subscription: u64,
}

fn read_stop(conn: &Connection, domain: &str) -> Result<Option<StoredStop>> {
    let row: Option<(String, String, String, i64, i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT operation_id, activation_id, session, instance, domain_token,
                    revision, unit_invocation, subscription
             FROM vpn_fixture_rollback_stops WHERE domain = ?",
            params![domain],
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
                ))
            },
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    let Some((
        operation_id,
        activation_id,
        session,
        instance,
        domain_token,
        revision,
        unit_invocation,
        subscription,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(StoredStop {
        operation_id,
        activation_id,
        session,
        instance: u64::try_from(instance).map_err(|_| ApiError::Failed)?,
        domain_token: u64::try_from(domain_token).map_err(|_| ApiError::Failed)?,
        revision: u64::try_from(revision).map_err(|_| ApiError::Failed)?,
        unit_invocation: u64::try_from(unit_invocation).map_err(|_| ApiError::Failed)?,
        subscription: u64::try_from(subscription).map_err(|_| ApiError::Failed)?,
    }))
}

fn evaluate(
    stored: &VpnRollbackRequest,
    attempt_current: bool,
    evidence: &VpnRollbackEvidence,
    current_continuity: Option<&VpnObservationContinuity>,
) -> VpnRollbackOutcome {
    let identity_matches = attempt_current
        && evidence.attempt_id == stored.attempt_id
        && evidence.phase == stored.phase
        && evidence.activation_id == stored.activation_id
        && evidence.operation_id == stored.operation_id
        && evidence.configuration == stored.configuration
        && evidence.namespace_generation == stored.namespace_generation
        && evidence.unit_invocation == stored.unit_invocation
        && evidence.cgroup == stored.cgroup
        && evidence.vici_binding == stored.vici_binding;
    let observation_matches = evidence.continuous_observation.as_ref().is_some_and(|observed| {
        current_continuity == Some(observed)
            && observed.domain_token == stored.domain_token
            && observed.session == stored.observation_session
            && observed.instance == stored.observation_instance
            && observed.unit_invocation == stored.unit_invocation
            && observed.revision == stored.observation_revision
            && observed.subscription == stored.observation_subscription
            && observed.stopped_activation_id.as_deref()
                == Some(stored.activation_id.as_str())
            && observed.activation_id.is_none()
            && observed.state == VpnObservedState::Inactive
            && observed.activation_intact
            && !observed.recovery_required
    });
    if !identity_matches || !observation_matches {
        return VpnRollbackOutcome::Unverified;
    }
    let residual = evidence.external_socket_holder
        || evidence.protection_bypass
        || evidence.xfrm_sa_count.is_some_and(|count| count != 0)
        || evidence
            .xfrm_policy_counters
            .is_some_and(|counters| counters.iter().any(|count| *count != 0));
    if residual {
        return VpnRollbackOutcome::Residual;
    }
    if stored.phase != VpnRollbackPhase::VerifyAfterStop {
        return VpnRollbackOutcome::Unverified;
    }
    let complete = evidence.protection_continuous
        && evidence.protection_generation == stored.protection_generation
        && evidence.process_terminated
        && evidence.socket_closed
        && evidence.xfrm_sa_count == Some(0)
        && evidence.xfrm_policy_counters == Some([0; 6])
        && evidence.network_state == stored.network_baseline
        && evidence.dns_state == stored.dns_baseline
        && evidence.protection_held;
    if complete {
        VpnRollbackOutcome::Verified
    } else {
        VpnRollbackOutcome::Unverified
    }
}

fn attempt_row(conn: &Connection, attempt_id: &str) -> Result<Option<StoredAttempt>> {
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
        String,
        String,
        i64,
        String,
        i64,
        i64,
        i64,
        i64,
        String,
        String,
        Option<String>,
        i64,
        i64,
    )> = conn
        .query_row(
            "SELECT attempt_id, domain, phase, activation_id, operation_id,
                    owner_profile_id, owner_link_name, configuration, namespace_generation,
                    unit_invocation, cgroup, vici_binding, domain_token, observation_session,
                    observation_instance, observation_revision, observation_subscription,
                    protection_generation, network_baseline, dns_baseline, outcome,
                    attempt_current, closed
             FROM vpn_fixture_rollback_attempts WHERE attempt_id = ?",
            params![attempt_id],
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
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                    row.get(14)?,
                    row.get(15)?,
                    row.get(16)?,
                    row.get(17)?,
                    row.get(18)?,
                    row.get(19)?,
                    row.get(20)?,
                    row.get(21)?,
                    row.get(22)?,
                ))
            },
        )
        .optional()
        .map_err(|_| ApiError::Failed)?;
    let Some((
        attempt_id,
        domain,
        phase,
        activation_id,
        operation_id,
        owner_profile_id,
        owner_link_name,
        configuration,
        namespace_generation,
        unit_invocation,
        cgroup,
        vici_binding,
        domain_token,
        observation_session,
        observation_instance,
        observation_revision,
        observation_subscription,
        protection_generation,
        network_baseline,
        dns_baseline,
        outcome,
        attempt_current,
        closed,
    )) = row
    else {
        return Ok(None);
    };
    let outcome = match outcome.as_deref() {
        Some(raw) => Some(VpnRollbackOutcome::parse(raw).ok_or(ApiError::Failed)?),
        None => None,
    };
    Ok(Some(StoredAttempt {
        request: VpnRollbackRequest {
            attempt_id,
            domain,
            phase: VpnRollbackPhase::parse(&phase).ok_or(ApiError::Failed)?,
            activation_id,
            operation_id: OperationId::from_string(operation_id),
            owner_profile_id,
            owner_link_name,
            configuration,
            namespace_generation,
            unit_invocation: u64::try_from(unit_invocation).map_err(|_| ApiError::Failed)?,
            cgroup,
            vici_binding,
            domain_token: u64::try_from(domain_token).map_err(|_| ApiError::Failed)?,
            observation_session,
            observation_instance: u64::try_from(observation_instance)
                .map_err(|_| ApiError::Failed)?,
            observation_revision: u64::try_from(observation_revision)
                .map_err(|_| ApiError::Failed)?,
            observation_subscription: u64::try_from(observation_subscription)
                .map_err(|_| ApiError::Failed)?,
            protection_generation,
            network_baseline,
            dns_baseline,
        },
        attempt_current: attempt_current != 0,
        outcome,
        closed: closed != 0,
    }))
}

impl StateManager {
    pub(super) async fn initialize_fixture_vpn_rollback(&self) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS vpn_fixture_rollback_domains (
                 domain TEXT PRIMARY KEY NOT NULL,
                 protection_generation INTEGER NOT NULL CHECK(protection_generation > 0)
             );
             CREATE TABLE IF NOT EXISTS vpn_fixture_rollback_bindings (
                 profile_id TEXT NOT NULL,
                 domain TEXT NOT NULL,
                 binding_id TEXT NOT NULL,
                 configuration TEXT NOT NULL,
                 namespace_generation INTEGER NOT NULL CHECK(namespace_generation > 0),
                 network_baseline TEXT NOT NULL,
                 dns_baseline TEXT NOT NULL,
                 active INTEGER NOT NULL CHECK(active IN (0, 1)),
                 PRIMARY KEY (profile_id, domain, binding_id)
             );
             CREATE TABLE IF NOT EXISTS vpn_fixture_rollback_attempts (
                 attempt_id TEXT PRIMARY KEY NOT NULL,
                 domain TEXT NOT NULL,
                 phase TEXT NOT NULL CHECK(phase IN ('before_start', 'after_stop', 'recovery')),
                 activation_id TEXT NOT NULL,
                 operation_id TEXT NOT NULL,
                 owner_profile_id TEXT NOT NULL,
                 owner_link_name TEXT NOT NULL,
                 configuration TEXT NOT NULL,
                 namespace_generation INTEGER NOT NULL,
                 unit_invocation INTEGER NOT NULL,
                 cgroup TEXT NOT NULL,
                 vici_binding TEXT NOT NULL,
                 domain_token INTEGER NOT NULL,
                 observation_session TEXT NOT NULL,
                 observation_instance INTEGER NOT NULL,
                 observation_revision INTEGER NOT NULL,
                 observation_subscription INTEGER NOT NULL,
                 protection_generation INTEGER NOT NULL,
                 network_baseline TEXT NOT NULL,
                 dns_baseline TEXT NOT NULL,
                 attempt_current INTEGER NOT NULL CHECK(attempt_current IN (0, 1)),
                 outcome TEXT CHECK(outcome IS NULL OR
                     outcome IN ('verified', 'unverified', 'residual', 'retired')),
                 claim_released INTEGER NOT NULL DEFAULT 0 CHECK(claim_released IN (0, 1)),
                 closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0, 1))
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_vpn_fixture_rollback_current
                 ON vpn_fixture_rollback_attempts(domain) WHERE closed = 0;
             CREATE TABLE IF NOT EXISTS vpn_fixture_rollback_stops (
                 domain TEXT PRIMARY KEY NOT NULL,
                 operation_id TEXT NOT NULL,
                 activation_id TEXT NOT NULL,
                 session TEXT NOT NULL,
                 instance INTEGER NOT NULL,
                 domain_token INTEGER NOT NULL,
                 revision INTEGER NOT NULL,
                 unit_invocation INTEGER NOT NULL,
                 subscription INTEGER NOT NULL
             );",
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// Verify the durable stop proof for an already recorded fixture stop.
    pub(super) fn fixture_stop_proof_matches(
        tx: &Transaction<'_>,
        domain: &str,
        operation_id: &OperationId,
    ) -> Result<bool> {
        Ok(read_stop(tx, domain)?
            .is_some_and(|stop| stop.operation_id == operation_id.as_str()))
    }

    /// Bind the original activation's stop continuity inside the caller's
    /// transaction, so intent and proof commit or roll back together.
    pub(super) fn fixture_record_stop_in_tx(
        tx: &Transaction<'_>,
        domain: &str,
        operation_id: &OperationId,
        continuity: &VpnObservationContinuity,
    ) -> Result<()> {
        let Some(activation_id) = continuity
            .stopped_activation_id
            .clone()
            .or_else(|| continuity.activation_id.clone())
        else {
            return Err(ApiError::Conflict);
        };
        let existing = read_stop(tx, domain)?;
        if let Some(stop) = existing {
            if stop.operation_id == operation_id.as_str() {
                if stop.activation_id != activation_id
                    || stop.session != continuity.session
                    || stop.instance != continuity.instance
                    || stop.domain_token != continuity.domain_token
                    || stop.revision != continuity.revision
                    || stop.unit_invocation != continuity.unit_invocation
                    || stop.subscription != continuity.subscription
                {
                    return Err(ApiError::Conflict);
                }
                return Ok(());
            }
            tx.execute(
                "UPDATE vpn_fixture_rollback_stops
                 SET operation_id = ?, activation_id = ?, session = ?, instance = ?,
                     domain_token = ?, revision = ?, unit_invocation = ?, subscription = ?
                 WHERE domain = ?",
                params![
                    operation_id.as_str(),
                    activation_id.as_str(),
                    continuity.session.as_str(),
                    i64::try_from(continuity.instance).map_err(|_| ApiError::Failed)?,
                    i64::try_from(continuity.domain_token).map_err(|_| ApiError::Failed)?,
                    i64::try_from(continuity.revision).map_err(|_| ApiError::Failed)?,
                    i64::try_from(continuity.unit_invocation).map_err(|_| ApiError::Failed)?,
                    i64::try_from(continuity.subscription).map_err(|_| ApiError::Failed)?,
                    domain,
                ],
            )
            .map_err(|_| ApiError::Failed)?;
            return Ok(());
        }
        tx.execute(
            "INSERT INTO vpn_fixture_rollback_stops
                (domain, operation_id, activation_id, session, instance, domain_token,
                 revision, unit_invocation, subscription)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                domain,
                operation_id.as_str(),
                activation_id.as_str(),
                continuity.session.as_str(),
                i64::try_from(continuity.instance).map_err(|_| ApiError::Failed)?,
                i64::try_from(continuity.domain_token).map_err(|_| ApiError::Failed)?,
                i64::try_from(continuity.revision).map_err(|_| ApiError::Failed)?,
                i64::try_from(continuity.unit_invocation).map_err(|_| ApiError::Failed)?,
                i64::try_from(continuity.subscription).map_err(|_| ApiError::Failed)?,
            ],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    /// Fixture-only independent protection baseline for one domain.
    pub(super) async fn fixture_vpn_rollback_bind_domain(&self, domain: &str) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "INSERT INTO vpn_fixture_rollback_domains (domain, protection_generation)
             VALUES (?, 1) ON CONFLICT(domain) DO NOTHING",
            params![domain],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// Fixture-only pinned profile configuration, namespace generation and
    /// network/DNS baselines, validated against the current pinned binding.
    pub(super) async fn fixture_vpn_rollback_bind_profile(
        &self,
        profile_id: &ProfileId,
        configuration: &str,
        namespace_generation: i64,
        network_baseline: &str,
        dns_baseline: &str,
    ) -> Result<()> {
        if namespace_generation <= 0
            || configuration.is_empty()
            || network_baseline.is_empty()
            || dns_baseline.is_empty()
        {
            return Err(ApiError::InvalidArg);
        }
        let domain = self
            .vpn_domains
            .get(profile_id.as_str())
            .cloned()
            .ok_or(ApiError::Conflict)?;
        let binding_id = self
            .vpn_binding_id(profile_id)
            .await?
            .ok_or(ApiError::Conflict)?;
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let profile = Self::read_profile(&tx, profile_id)?;
        let current_configuration =
            serde_json::to_string(&profile).map_err(|_| ApiError::Failed)?;
        if current_configuration != configuration {
            return Err(ApiError::Conflict);
        }
        let domain_known: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM vpn_fixture_rollback_domains WHERE domain = ?",
                params![domain.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        if domain_known != 1 {
            return Err(ApiError::Conflict);
        }
        let pinned_binding: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM vpn_fixture_bindings
                 WHERE profile_id = ? AND domain = ? AND binding_id = ? AND active = 1",
                params![profile_id.as_str(), domain.as_str(), binding_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        if pinned_binding != 1 {
            return Err(ApiError::Conflict);
        }
        let existing: Option<(String, i64, String, String)> = tx
            .query_row(
                "SELECT configuration, namespace_generation, network_baseline, dns_baseline
                 FROM vpn_fixture_rollback_bindings
                 WHERE profile_id = ? AND domain = ? AND binding_id = ? AND active = 1",
                params![profile_id.as_str(), domain.as_str(), binding_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if let Some((stored_config, generation, network, dns)) = existing {
            if stored_config != configuration
                || generation != namespace_generation
                || network != network_baseline
                || dns != dns_baseline
            {
                return Err(ApiError::Conflict);
            }
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(());
        }
        tx.execute(
            "INSERT INTO vpn_fixture_rollback_bindings
                (profile_id, domain, binding_id, configuration, namespace_generation,
                 network_baseline, dns_baseline, active)
             VALUES (?, ?, ?, ?, ?, ?, ?, 1)
             ON CONFLICT(profile_id, domain, binding_id) DO UPDATE SET
                configuration = excluded.configuration,
                namespace_generation = excluded.namespace_generation,
                network_baseline = excluded.network_baseline,
                dns_baseline = excluded.dns_baseline,
                active = 1",
            params![
                profile_id.as_str(),
                domain.as_str(),
                binding_id.as_str(),
                configuration,
                namespace_generation,
                network_baseline,
                dns_baseline,
            ],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    pub(super) async fn fixture_vpn_rollback_set_current(
        &self,
        attempt_id: &str,
        current: bool,
    ) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let changed = tx
            .execute(
                "UPDATE vpn_fixture_rollback_attempts SET attempt_current = ?
                 WHERE attempt_id = ? AND closed = 0",
                params![if current { 1_i64 } else { 0_i64 }, attempt_id],
            )
            .map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            return Err(ApiError::Conflict);
        }
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// Start the single current fixture verification attempt for the stopped
    /// claimed activation in one domain. Provenance is read from the stored
    /// claim, pinned binding, resolved configuration and live observation.
    pub(super) async fn fixture_vpn_rollback_begin_attempt(
        &self,
        link_name: &str,
        operation_id: &OperationId,
        phase: VpnRollbackPhase,
    ) -> Result<VpnRollbackRequest> {
        let observations = self.vpn_observations.lock().await;
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            String,
            String,
            i64,
            String,
        )> = tx
            .query_row(
                "SELECT c.domain, c.owner_profile_id, c.owner_link_name, o.payload, o.status,
                        b.configuration, b.namespace_generation, b.network_baseline,
                        b.dns_baseline, d.protection_generation, b.binding_id
                 FROM vpn_domain_claims c
                 JOIN operations o ON o.id = c.owner_operation_id
                 JOIN connection_states cs ON cs.link_name = c.owner_link_name
                 JOIN links l ON l.name = c.owner_link_name AND l.link_type = 'vpn-profile'
                 JOIN vpn_fixture_rollback_bindings b
                   ON b.profile_id = c.owner_profile_id AND b.domain = c.domain AND b.active = 1
                 JOIN vpn_fixture_rollback_domains d ON d.domain = c.domain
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
            payload,
            status,
            configuration,
            namespace_generation,
            network_baseline,
            dns_baseline,
            protection_generation,
            binding_id,
        )) = row
        else {
            return Err(ApiError::Conflict);
        };
        if self.vpn_domains.get(owner_profile.as_str()) != Some(&domain)
            || owner_link != link_name
            || status != "completed"
        {
            return Err(ApiError::Conflict);
        }
        let request_payload = connect_payload(&payload)
            .map_err(|_| ApiError::Conflict)?
            .ok_or(ApiError::Conflict)?;
        if request_payload
            .get("link_name")
            .and_then(serde_json::Value::as_str)
            != Some(link_name)
            || request_payload
                .get("profile_id")
                .and_then(serde_json::Value::as_str)
                != Some(owner_profile.as_str())
            || request_payload
                .get("dispatch")
                .and_then(serde_json::Value::as_str)
                != Some("possibly_dispatched")
        {
            return Err(ApiError::Conflict);
        }
        let connection_state: String = tx
            .query_row(
                "SELECT state FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .ok_or(ApiError::Conflict)?;
        let current_state: ConnectionState =
            connection_state.parse().map_err(|_| ApiError::Conflict)?;
        if !matches!(
            current_state,
            ConnectionState::Connected | ConnectionState::Disconnected
        ) {
            return Err(ApiError::Conflict);
        }
        let profile = ProfileId::new(owner_profile.clone()).map_err(|_| ApiError::Conflict)?;
        let current_profile = Self::read_profile(&tx, &profile)?;
        if serde_json::to_string(&current_profile).map_err(|_| ApiError::Failed)?
            != configuration
        {
            return Err(ApiError::Conflict);
        }
        let binding_pinned: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM vpn_fixture_bindings
                 WHERE profile_id = ? AND domain = ? AND binding_id = ? AND active = 1",
                params![owner_profile.as_str(), domain.as_str(), binding_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        if binding_pinned != 1 {
            return Err(ApiError::Conflict);
        }
        let pinned_rollback: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM vpn_fixture_rollback_bindings
                 WHERE profile_id = ? AND domain = ? AND binding_id = ? AND active = 1",
                params![owner_profile.as_str(), domain.as_str(), binding_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        if pinned_rollback != 1 {
            return Err(ApiError::Conflict);
        }
        let intent: Option<(i64, String)> = tx
            .query_row(
                "SELECT generation, phase FROM vpn_domain_intents WHERE domain = ?",
                params![domain.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((intent_generation, intent_phase)) = intent else {
            return Err(ApiError::Conflict);
        };
        if intent_phase != "stopped" {
            return Err(ApiError::Conflict);
        }
        let Some(stop) = read_stop(&tx, &domain)? else {
            return Err(ApiError::ServiceUnavailable);
        };
        if stop.operation_id != operation_id.as_str() {
            return Err(ApiError::Conflict);
        }
        let Some(continuity) = observations.continuity_token(&domain) else {
            return Err(ApiError::ServiceUnavailable);
        };
        let continuous = continuity.session == stop.session
            && continuity.instance == stop.instance
            && continuity.domain_token == stop.domain_token
            && continuity.revision == stop.revision
            && continuity.unit_invocation == stop.unit_invocation
            && continuity.subscription == stop.subscription
            && continuity.state == VpnObservedState::Inactive
            && continuity.activation_id.is_none()
            && continuity.stopped_activation_id.as_deref() == Some(stop.activation_id.as_str())
            && continuity.activation_intact
            && !continuity.recovery_required;
        if !continuous {
            return Err(ApiError::ServiceUnavailable);
        }
        let activation_id = stop.activation_id;
        let open: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM vpn_fixture_rollback_attempts
                 WHERE domain = ? AND closed = 0",
                params![domain.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        if open != 0 {
            return Err(ApiError::Conflict);
        }
        let request = VpnRollbackRequest {
            attempt_id: uuid::Uuid::new_v4().to_string(),
            phase,
            activation_id,
            operation_id: operation_id.clone(),
            owner_profile_id: owner_profile.clone(),
            owner_link_name: owner_link.clone(),
            cgroup: format!("binding:{binding_id}"),
            vici_binding: format!("profile={owner_profile},link={owner_link},intent={intent_generation}"),
            domain,
            configuration,
            namespace_generation,
            unit_invocation: stop.unit_invocation,
            domain_token: stop.domain_token,
            observation_session: stop.session,
            observation_instance: stop.instance,
            observation_revision: stop.revision,
            observation_subscription: stop.subscription,
            protection_generation,
            network_baseline,
            dns_baseline,
        };
        tx.execute(
            "INSERT INTO vpn_fixture_rollback_attempts
                (attempt_id, domain, phase, activation_id, operation_id, owner_profile_id,
                 owner_link_name, configuration, namespace_generation, unit_invocation,
                 cgroup, vici_binding, domain_token, observation_session,
                 observation_instance, observation_revision, observation_subscription,
                 protection_generation, network_baseline, dns_baseline, attempt_current)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
            params![
                request.attempt_id.as_str(),
                request.domain.as_str(),
                request.phase.as_str(),
                request.activation_id.as_str(),
                request.operation_id.as_str(),
                request.owner_profile_id.as_str(),
                request.owner_link_name.as_str(),
                request.configuration.as_str(),
                request.namespace_generation,
                i64::try_from(request.unit_invocation).map_err(|_| ApiError::Failed)?,
                request.cgroup.as_str(),
                request.vici_binding.as_str(),
                i64::try_from(request.domain_token).map_err(|_| ApiError::Failed)?,
                request.observation_session.as_str(),
                i64::try_from(request.observation_instance).map_err(|_| ApiError::Failed)?,
                i64::try_from(request.observation_revision).map_err(|_| ApiError::Failed)?,
                i64::try_from(request.observation_subscription).map_err(|_| ApiError::Failed)?,
                request.protection_generation,
                request.network_baseline.as_str(),
                request.dns_baseline.as_str(),
            ],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(request)
    }

    /// Bind fixture evidence to the single current attempt. Only a fully proven
    /// `VerifyAfterStop` releases the exact matching claim atomically; anything
    /// incomplete, stale, residual, disconnected or restarted fails closed.
    pub(super) async fn fixture_vpn_rollback_verify(
        &self,
        evidence: &VpnRollbackEvidence,
    ) -> Result<VpnRollbackResult> {
        if evidence.attempt_id.is_empty() {
            return Err(ApiError::InvalidArg);
        }
        let observations = self.vpn_observations.lock().await;
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let Some(stored) = attempt_row(&tx, &evidence.attempt_id)? else {
            return Ok(VpnRollbackResult {
                attempt_id: evidence.attempt_id.clone(),
                outcome: VpnRollbackOutcome::Unverified,
                claim_released: false,
            });
        };
        if stored.closed || stored.outcome.is_some() {
            return Ok(VpnRollbackResult {
                attempt_id: stored.request.attempt_id,
                outcome: VpnRollbackOutcome::Unverified,
                claim_released: false,
            });
        }
        let current_continuity = observations.continuity_token(&stored.request.domain);
        let outcome = evaluate(
            &stored.request,
            stored.attempt_current,
            evidence,
            current_continuity.as_ref(),
        );
        if outcome != VpnRollbackOutcome::Verified {
            tx.execute(
                "UPDATE vpn_fixture_rollback_attempts
                 SET outcome = ?, closed = 1
                 WHERE attempt_id = ? AND closed = 0",
                params![outcome.as_str(), stored.request.attempt_id.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(VpnRollbackResult {
                attempt_id: stored.request.attempt_id,
                outcome,
                claim_released: false,
            });
        }
        let changed = tx
            .execute(
                "DELETE FROM vpn_domain_claims
                 WHERE domain = ? AND owner_profile_id = ? AND owner_operation_id = ?
                   AND owner_link_name = ?",
                params![
                    stored.request.domain.as_str(),
                    stored.request.owner_profile_id.as_str(),
                    stored.request.operation_id.as_str(),
                    stored.request.owner_link_name.as_str(),
                ],
            )
            .map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            tx.execute(
                "UPDATE vpn_fixture_rollback_attempts
                 SET outcome = 'unverified', closed = 1
                 WHERE attempt_id = ? AND closed = 0",
                params![stored.request.attempt_id.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(VpnRollbackResult {
                attempt_id: stored.request.attempt_id,
                outcome: VpnRollbackOutcome::Unverified,
                claim_released: false,
            });
        }
        tx.execute(
            "UPDATE vpn_fixture_rollback_attempts
             SET outcome = 'verified', claim_released = 1, closed = 1
             WHERE attempt_id = ? AND closed = 0",
            params![stored.request.attempt_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(VpnRollbackResult {
            attempt_id: stored.request.attempt_id,
            outcome: VpnRollbackOutcome::Verified,
            claim_released: true,
        })
    }
}
