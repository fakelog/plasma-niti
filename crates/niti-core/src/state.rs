use crate::error::{ApiError, Result};
use crate::types::{
    AdvanceResult, CommittedEvent, ConnectResult, ConnectionState, CredentialChange,
    CredentialChangeType, CredentialId, DeleteProfileResult, DisconnectReason, Link, OperationId,
    PolicyChange, Profile, ProfileChange, ProfileChangeType, ProfileId, SaveProfileResult,
    StateChange,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::time::Instant;

mod diagnostics;
pub use diagnostics::{DiagnosticEntry, VpnInitiator};
mod network;
pub use network::{
    ConfiguredInterface, EthernetBackend, InterfaceClaim, InterfaceOwnership,
    NetworkObservationOutcome, NetworkWriteFence, OwnershipState,
};
mod policy;
mod trust;
pub use trust::{TrustAdmission, TrustOutcome, TrustRequest};
mod vpn;
#[cfg(any(test, feature = "vpn-domain-fixture"))]
mod vpn_observation;
#[cfg(any(test, feature = "vpn-domain-fixture"))]
mod vpn_resume;
#[cfg(any(test, feature = "vpn-domain-fixture"))]
mod vpn_rollback;
#[cfg(any(test, feature = "vpn-domain-fixture"))]
mod vpn_user_session;

/// Helper to validate control characters in swanctl fields
fn has_control_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() && c != '\t' && c != '\n' && c != '\r')
}

/// Linux interface name rule (dev_valid_name): non-empty, shorter than
/// IFNAMSIZ, not "." or "..", no '/', ':', NUL or whitespace.
pub fn valid_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() < 16
        && name != "."
        && name != ".."
        && !bytes.iter().any(|byte| {
            matches!(*byte, b'/' | b':' | 0) || byte.is_ascii_whitespace()
        })
}

/// Default state directory
const DEFAULT_STATE_DIR: &str = "/var/lib/niti/state";
const DEFAULT_DB_NAME: &str = "state.sqlite3";

/// Current schema version
const SCHEMA_VERSION: i32 = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum WifiRequestError {
    Conflict(Option<OperationId>),
    Api(ApiError),
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProfileMutationPreflight<T> {
    Proceed,
    Replay(T),
    Conflict(Option<OperationId>),
}

pub type SaveProfilePreflight = ProfileMutationPreflight<SaveProfileResult>;
pub type DeleteProfilePreflight = ProfileMutationPreflight<DeleteProfileResult>;

impl From<ApiError> for WifiRequestError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Conflict => Self::Conflict(None),
            error => Self::Api(error),
        }
    }
}

pub type WifiResult<T> = std::result::Result<T, WifiRequestError>;

#[derive(Debug, PartialEq, Eq)]
pub enum PolicySetError {
    Conflict(Option<OperationId>),
    Api(ApiError),
}

impl From<ApiError> for PolicySetError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Conflict => Self::Conflict(None),
            error => Self::Api(error),
        }
    }
}

pub type PolicySetResult<T> = std::result::Result<T, PolicySetError>;

#[derive(Debug, PartialEq, Eq)]
pub enum WifiDisconnect {
    Replay(OperationId),
    Noop(OperationId),
    Reserved(WifiDisconnectReservation),
}

#[derive(Debug, PartialEq, Eq)]
pub struct WifiDisconnectReservation {
    pub operation_id: OperationId,
    pub link_name: String,
    pub target: Option<WifiTargetIdentity>,
    /// Exact activation receipt persisted for the original connect generation
    /// (MED-130). `None` when no exact receipt was recorded; a missing receipt
    /// is never evidence that may authorize provider dispatch. Carried
    /// verbatim through pending recovery and checked transactionally at
    /// completion against the original generation.
    pub receipt: Option<String>,
    generation: OperationId,
}

/// An eligible completed Wi-Fi connect generation (MED-130). It carries the
/// persisted link, SSID, connect operation (the generation), the structurally
/// validated target identity and the exact activation receipt. Only a current
/// `Connected` row owned by an admissible completed generation is exposed:
/// malformed, missing or inexact evidence never authorizes a loss commit. The
/// target and receipt are `None`-free by construction — a generation that
/// cannot prove both is never emitted and cannot even be handed to commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedWifiGeneration {
    pub link_name: String,
    pub ssid: String,
    pub operation_id: OperationId,
    pub target: WifiTargetIdentity,
    pub receipt: String,
}

/// A unique NetworkManager name and object paths are scoped to one bus instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiTargetIdentity {
    pub bus_id: String,
    pub nm_owner: String,
    pub device: String,
    pub interface: String,
    pub profile: String,
    pub uuid: String,
}

#[derive(Deserialize)]
struct WifiConnectPayload {
    link_name: String,
    ssid: String,
    target: Option<WifiTargetIdentity>,
    #[serde(default)]
    dispatch: Option<String>,
    #[serde(default)]
    receipt: Option<String>,
}

fn wifi_connect_payload(payload: &str) -> rusqlite::Result<WifiConnectPayload> {
    serde_json::from_str(payload).map_err(|_| rusqlite::Error::InvalidQuery)
}

/// Interrupted activation. Only the original broker can confirm exact cleanup;
/// this snapshot is not permission to disconnect the current device.
#[derive(Debug, PartialEq, Eq)]
pub struct WifiCleanup {
    pub operation_id: OperationId,
    pub link_name: String,
    pub ssid: String,
    pub state: ConnectionState,
    pub target: Option<WifiTargetIdentity>,
    /// Persisted dispatch boundary (MED-130). `None` is a legacy row that never
    /// recorded a dispatch decision and is conservatively treated as
    /// possibly-dispatched.
    pub dispatch: Option<String>,
    /// Exact activation receipt path persisted when the provider confirmed the
    /// dispatch; `None` when no activation object is known.
    pub receipt: Option<String>,
}

/// Persisted dispatch evidence for an interrupted Wi-Fi activation (MED-130).
/// `NotDispatched` proves no provider activation was sent; `Exact` carries
/// the provider activation object that may retire a possibly-dispatched op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WifiDispatch {
    NotDispatched,
    PossiblyDispatched,
    Exact(String),
}

impl WifiCleanup {
    /// Resolve the persisted dispatch boundary into evidence. A legacy row
    /// (no dispatch marker) is conservatively possibly-dispatched.
    pub fn evidence(&self) -> WifiDispatch {
        dispatch_evidence(self.dispatch.as_deref(), self.receipt.as_deref())
    }

    /// A possibly-dispatched activation with no exact receipt can never be
    /// retired from a device snapshot alone.
    pub fn evidence_resolves(&self) -> bool {
        matches!(
            self.evidence(),
            WifiDispatch::NotDispatched | WifiDispatch::Exact(_)
        )
    }
}

fn dispatch_evidence(dispatch: Option<&str>, receipt: Option<&str>) -> WifiDispatch {
    if let Some(receipt) = receipt.filter(|receipt| !receipt.is_empty()) {
        return WifiDispatch::Exact(receipt.to_owned());
    }
    match dispatch {
        Some("not_dispatched") => WifiDispatch::NotDispatched,
        _ => WifiDispatch::PossiblyDispatched,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct WifiReconciliationRequired;

struct WifiLink {
    state: ConnectionState,
    ssid: Option<String>,
    generation: Option<String>,
}

fn check_deadline(deadline: Option<Instant>, now: Instant) -> Result<()> {
    if deadline.is_some_and(|end| now >= end) {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(())
}

/// State Manager - single source of truth for Niti state
#[derive(Clone)]
pub struct StateManager {
    conn: Arc<Mutex<Connection>>,
    pub(crate) providers: Arc<crate::providers::ProviderRegistry>,
    state_dir: String,
    // Interrupted connects can only be retired, never resumed against a new epoch.
    epoch: Instant,
    // Trusted profile-to-domain bindings; empty in production until an authoritative mapping exists.
    vpn_domains: Arc<HashMap<String, String>>,
    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    vpn_observations: Arc<tokio::sync::Mutex<vpn_observation::VpnObservationModel>>,
    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    fixture_vpn_bindings: Arc<std::sync::Mutex<HashMap<String, String>>>,
    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    fixture_device_tunnel_grants: Arc<
        std::sync::Mutex<vpn_user_session::FixtureDeviceTunnelGrants>,
    >,
    network_write_fences: Arc<std::sync::Mutex<network::NetworkWriteFenceState>>,
}

impl StateManager {
    /// Create a new StateManager with default paths (can be overridden by config)
    pub async fn new(state_dir: Option<String>) -> Result<Self> {
        Self::open(state_dir, HashMap::new()).await
    }

    /// Fixture-only trusted profile-to-domain bindings. Mappings are copied once and
    /// immutable; the explicit state directory must be an isolated test location.
    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    pub async fn new_with_vpn_domains(
        state_dir: String,
        bindings: &[(&str, &str)],
    ) -> Result<Self> {
        let path = Path::new(&state_dir);
        if path.as_os_str().is_empty() || path == Path::new(DEFAULT_STATE_DIR) {
            return Err(ApiError::InvalidArg);
        }
        let mut vpn_domains: HashMap<String, String> = HashMap::new();
        for (profile_id, domain) in bindings {
            if !ProfileId::is_valid(profile_id) || domain.is_empty() {
                return Err(ApiError::InvalidArg);
            }
            if vpn_domains
                .insert((*profile_id).to_owned(), (*domain).to_owned())
                .is_some()
            {
                return Err(ApiError::InvalidArg);
            }
        }
        Self::open_fixture(Some(state_dir), vpn_domains).await
    }

    async fn open(
        state_dir: Option<String>,
        vpn_domains: HashMap<String, String>,
    ) -> Result<Self> {
        Self::open_inner(state_dir, vpn_domains, false).await
    }

    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    async fn open_fixture(
        state_dir: Option<String>,
        vpn_domains: HashMap<String, String>,
    ) -> Result<Self> {
        Self::open_inner(state_dir, vpn_domains, true).await
    }

    async fn open_inner(
        state_dir: Option<String>,
        vpn_domains: HashMap<String, String>,
        fixture: bool,
    ) -> Result<Self> {
        let state_dir = state_dir.unwrap_or_else(|| DEFAULT_STATE_DIR.to_string());
        std::fs::create_dir_all(&state_dir).map_err(|_| ApiError::Failed)?;

        let db_path = Path::new(&state_dir).join(DEFAULT_DB_NAME);
        let conn = Connection::open(&db_path).map_err(|_| ApiError::Failed)?;

        // Enable WAL mode for better concurrency (optional - may not be supported on all platforms)
        let _ = conn.execute("PRAGMA journal_mode = WAL", []);
        conn.execute("PRAGMA foreign_keys = ON", [])
            .map_err(|_| ApiError::Failed)?;
        diagnostics::initialize(&conn)?;

        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        let observed_domains: Vec<String> = vpn_domains.values().cloned().collect();
        let manager = Self {
            conn: Arc::new(Mutex::new(conn)),
            providers: Arc::default(),
            state_dir,
            epoch: Instant::now(),
            vpn_domains: Arc::new(vpn_domains),
            #[cfg(any(test, feature = "vpn-domain-fixture"))]
            vpn_observations: Arc::new(tokio::sync::Mutex::new(
                vpn_observation::VpnObservationModel::new(observed_domains),
            )),
            #[cfg(any(test, feature = "vpn-domain-fixture"))]
            fixture_vpn_bindings: Arc::default(),
            #[cfg(any(test, feature = "vpn-domain-fixture"))]
            fixture_device_tunnel_grants: Arc::default(),
            network_write_fences: Arc::default(),
        };

        manager.run_migrations().await?;
        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        if fixture {
            manager.initialize_fixture_vpn_bindings().await?;
            manager.initialize_fixture_vpn_resume().await?;
            manager.initialize_fixture_vpn_rollback().await?;
        }
        #[cfg(not(any(test, feature = "vpn-domain-fixture")))]
        let _ = fixture;
        manager.network_invalidate_after_restart().await?;
        // B3: Reconciliation - handle running operations after process loss
        let _interrupted = manager.reconcile_running_operations().await?;
        Ok(manager)
    }

    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    async fn initialize_fixture_vpn_bindings(&self) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS vpn_fixture_bindings (
                 revision INTEGER PRIMARY KEY AUTOINCREMENT,
                 profile_id TEXT NOT NULL,
                 domain TEXT NOT NULL,
                 binding_id TEXT NOT NULL UNIQUE,
                 active INTEGER NOT NULL CHECK (active IN (0, 1))
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_vpn_fixture_bindings_active_profile
                 ON vpn_fixture_bindings(profile_id) WHERE active = 1;",
        )
        .map_err(|_| ApiError::Failed)?;

        let active = {
            let mut stmt = tx
                .prepare(
                    "SELECT profile_id, domain, binding_id
                     FROM vpn_fixture_bindings WHERE active = 1",
                )
                .map_err(|_| ApiError::Failed)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(|_| ApiError::Failed)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|_| ApiError::Failed)?
        };
        let mut retained = HashMap::new();
        let mut selected = HashMap::new();
        for (profile_id, domain, binding_id) in active {
            if self.vpn_domains.get(&profile_id) == Some(&domain) {
                retained.insert(profile_id.clone(), domain);
                selected.insert(profile_id, binding_id);
                continue;
            }
            let deactivated = tx
                .execute(
                    "UPDATE vpn_fixture_bindings SET active = 0
                     WHERE profile_id = ? AND binding_id = ? AND active = 1",
                    params![profile_id.as_str(), binding_id.as_str()],
                )
                .map_err(|_| ApiError::Failed)?;
            if deactivated != 1 {
                return Err(ApiError::Failed);
            }
        }
        for (profile_id, domain) in self.vpn_domains.iter() {
            if retained.get(profile_id) == Some(domain) {
                continue;
            }
            let binding_id = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO vpn_fixture_bindings (profile_id, domain, binding_id, active)
                 VALUES (?, ?, ?, 1)",
                params![profile_id.as_str(), domain.as_str(), binding_id],
            )
            .map_err(|_| ApiError::Failed)?;
            selected.insert(profile_id.clone(), binding_id);
        }
        tx.commit().map_err(|_| ApiError::Failed)?;
        *self
            .fixture_vpn_bindings
            .lock()
            .map_err(|_| ApiError::Failed)? = selected;
        Ok(())
    }

    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    async fn lookup_vpn_binding(&self, profile_id: &ProfileId) -> Result<Option<String>> {
        let Some(expected_domain) = self.vpn_domains.get(profile_id.as_str()) else {
            return Ok(None);
        };
        let pinned = self
            .fixture_vpn_bindings
            .lock()
            .map_err(|_| ApiError::Failed)?
            .get(profile_id.as_str())
            .cloned();
        let Some(pinned) = pinned else {
            return Ok(None);
        };
        let conn = self.conn.lock().await;
        if !Self::fixture_binding_table_exists(&conn)? {
            return Ok(None);
        }
        conn.query_row(
            "SELECT binding_id FROM vpn_fixture_bindings
             WHERE profile_id = ? AND domain = ? AND binding_id = ? AND active = 1",
            params![profile_id.as_str(), expected_domain.as_str(), pinned.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ApiError::Failed)
    }

    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    async fn vpn_binding_id(&self, profile_id: &ProfileId) -> Result<Option<String>> {
        self.lookup_vpn_binding(profile_id).await
    }

    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    async fn validate_vpn_binding(
        &self,
        profile_id: &ProfileId,
        binding_id: &str,
    ) -> Result<bool> {
        if binding_id.is_empty() {
            return Ok(false);
        }
        Ok(self
            .lookup_vpn_binding(profile_id)
            .await?
            .is_some_and(|current| current == binding_id))
    }

    #[cfg(any(test, feature = "vpn-domain-fixture"))]
    fn fixture_binding_table_exists(conn: &Connection) -> Result<bool> {
        conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM sqlite_master
                 WHERE type = 'table' AND name = 'vpn_fixture_bindings'
             )",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|exists| exists != 0)
        .map_err(|_| ApiError::Failed)
    }

    /// Return interrupted operations with a supported provider cleanup route.
    /// VPN runtime identifiers are cleared without synthesizing name-only cleanup.
    pub async fn take_recovery_events(&self) -> Result<Vec<(String, Option<ProfileId>)>> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction().map_err(|_| ApiError::Failed)?;

        let mut interrupted = Vec::new();
        let mut clear = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT cs.link_name, cs.profile_id, COALESCE(l.link_type, ''), o.payload
                     FROM connection_states cs
                     LEFT JOIN links l ON cs.link_name = l.name
                     LEFT JOIN operations o ON o.id = cs.operation_id
                     WHERE cs.state = 'Disconnected' AND cs.reason = 'lost'
                     AND cs.profile_id IS NOT NULL
                     AND (l.profile_id IS NULL OR l.profile_id = '')",
                )
                .map_err(|_| ApiError::Failed)?;

            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                })
                .map_err(|_| ApiError::Failed)?;

            for row in rows {
                let (link_name, profile_id, link_type, payload) = row.map_err(|_| ApiError::Failed)?;
                clear.push(link_name.clone());
                let vpn_payload = match payload {
                    Some(payload) => vpn::connect_payload(&payload)?.is_some(),
                    None => false,
                };
                if link_type != "vpn-profile" && !vpn_payload {
                    interrupted.push((
                        link_name,
                        profile_id.and_then(|p| ProfileId::new(p).ok()),
                    ));
                }
            }
        }

        // Clear stale VPN runtime identifiers too, but never turn them into a
        // name-only provider cleanup request without ownership evidence.
        if !clear.is_empty() {
            let placeholders = clear.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let sql = format!(
                "UPDATE connection_states SET profile_id = NULL, operation_id = NULL WHERE link_name IN ({}) AND state = 'Disconnected' AND reason = 'lost'",
                placeholders
            );
            let params: Vec<&dyn rusqlite::ToSql> = clear
                .iter()
                .map(|s| s as &dyn rusqlite::ToSql)
                .collect();
            tx.execute(&sql, params.as_slice())
                .map_err(|_| ApiError::Failed)?;
        }

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(interrupted)
    }

    /// Retire interrupted connects except where an external effect remains unresolved.
    pub async fn reconcile_running_operations(&self) -> Result<Vec<(String, Option<ProfileId>)>> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        // A crash can lose the reply even when the provider is still processing
        // the request. A subsequent Connected snapshot cannot prove refusal.
        tx.execute(
            "UPDATE operations SET error = 'indeterminate'
             WHERE operation_kind = 'disconnect' AND target_type = 'link'
               AND status = 'running' AND result IS NOT NULL AND error IS NULL",
            [],
        ).map_err(|_| ApiError::Failed)?;

        let mut running_ops = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT o.id, o.target_id, o.payload, l.link_type, o.error, cs.state
                     FROM operations o
                     LEFT JOIN links l ON l.name = o.target_id
                     LEFT JOIN connection_states cs ON cs.link_name = o.target_id
                     WHERE o.status = 'running' AND o.operation_kind = 'connect'",
                )
                .map_err(|_| ApiError::Failed)?;

            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                    ))
                })
                .map_err(|_| ApiError::Failed)?;

            for row in rows {
                running_ops.push(row.map_err(|_| ApiError::Failed)?);
            }
        }

        let mut recovered = Vec::new();

        for (op_id, target_id, payload, kind, error, state) in running_ops {
            if kind.as_deref() == Some("wifi") {
                let request: serde_json::Value =
                    serde_json::from_str(&payload).map_err(|_| ApiError::Failed)?;
                // Only staged admission writes deadline_ns. Both protocols can
                // reach PreparingCredentials; the legacy daemon has no cleanup worker.
                // A staged activation is never retired by a restart: its persisted
                // dispatch boundary (MED-130) decides whether exact cleanup evidence
                // can resolve it, so cleanup_pending stays durable until then.
                if request.get("deadline_ns").is_some() {
                    tx.execute(
                        "UPDATE operations SET error = 'cleanup_pending'
                         WHERE id = ? AND error IS NOT 'cleanup_pending'",
                        params![op_id],
                    ).map_err(|_| ApiError::Failed)?;
                    continue;
                }
            }
            if let Some(request) = vpn::connect_payload(&payload)? {
                if vpn::retain_after_restart(
                    &tx,
                    &op_id,
                    &request,
                    state.as_deref(),
                    error.as_deref(),
                )? {
                    continue;
                }
            }
            let profile_id_str: Option<String> = tx
                .query_row(
                    "SELECT COALESCE(profile_id, '') FROM connection_states WHERE link_name = ?",
                    params![target_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ApiError::Failed)?;

            let profile_id = profile_id_str.map(|p| ProfileId::new(p).ok()).flatten();
            vpn::release_uninitiated_claim(&tx, &op_id, &target_id)?;
            self.retire_interrupted_connect(&tx, &op_id, &target_id, profile_id.clone(), None)?;
            recovered.push((target_id, profile_id));
        }

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(recovered)
    }

    fn retire_interrupted_connect(
        &self,
        tx: &Transaction<'_>,
        operation: &str,
        link: &str,
        profile_id: Option<ProfileId>,
        failure: Option<ApiError>,
    ) -> Result<()> {
        let (status, outcome, reason, error) = match failure {
            None => ("cancelled", "process_lost", DisconnectReason::Lost, None),
            Some(ApiError::Cancelled) => ("cancelled", "cancelled", DisconnectReason::Cancelled, None),
            Some(error) => ("completed", "failed", DisconnectReason::Failed, Some(error)),
        };
        let changed = tx.execute(
            "UPDATE operations SET status = ?, completed_at = datetime('now'),
                    error = ?
             WHERE id = ? AND operation_kind = 'connect' AND target_id = ? AND status = 'running'",
            params![status, outcome, operation, link],
        ).map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            return Err(ApiError::Conflict);
        }
        let changed = tx.execute(
            "UPDATE connection_states SET state = 'Disconnected', reason = ?,
                    error = ?, updated_at = datetime('now')
             WHERE link_name = ? AND operation_id = ?",
            params![reason.to_string(), error.map(|e| e.code()), link, operation],
        ).map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            return Err(ApiError::Conflict);
        }
        tx.execute(
            "UPDATE links SET state = 'Disconnected', profile_id = NULL,
                    updated_at = datetime('now') WHERE name = ?",
            params![link],
        ).map_err(|_| ApiError::Failed)?;
        self.record_event(
            tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: link.to_owned(),
                profile_id,
                state: ConnectionState::Disconnected,
                operation_id: Some(OperationId::from_string(operation.to_owned())),
                reason: Some(reason),
                error,
            },
        )?;
        Ok(())
    }

    /// The deadline bounds reconciliation, never extends the expired activation.
    pub async fn pending_wifi_cleanups(&self, deadline: Instant) -> Result<Vec<WifiCleanup>> {
        let conn = self.conn.lock().await;
        check_deadline(Some(deadline), Instant::now())?;
        let mut stmt = conn.prepare(
            "SELECT o.id, o.target_id, c.ssid, c.state, o.payload
             FROM operations o JOIN links l ON l.name = o.target_id
             JOIN connection_states c ON c.link_name = l.name AND c.operation_id = o.id
             WHERE o.target_type = 'link' AND l.link_type = 'wifi'
               AND o.operation_kind = 'connect' AND o.status = 'running'
               AND o.error = 'cleanup_pending'",
        ).map_err(|_| ApiError::Failed)?;
        let rows = stmt.query_map([], |row| {
            let state: String = row.get(3)?;
            let payload: String = row.get(4)?;
            let parsed = wifi_connect_payload(&payload).map_err(|_| rusqlite::Error::InvalidQuery)?;
            Ok(WifiCleanup {
                operation_id: OperationId::from_string(row.get(0)?),
                link_name: row.get(1)?,
                ssid: row.get(2)?,
                state: state.parse().map_err(|_| rusqlite::Error::InvalidQuery)?,
                target: parsed.target,
                dispatch: parsed.dispatch,
                receipt: parsed.receipt,
            })
        }).map_err(|_| ApiError::Failed)?;
        let pending = rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|_| ApiError::Failed)?;
        check_deadline(Some(deadline), Instant::now())?;
        Ok(pending)
    }

    /// Persisted dispatch boundary for an interrupted Wi-Fi activation (MED-130).
    /// A legacy row (no dispatch marker) is conservatively possibly-dispatched.
    fn wifi_dispatch_state(payload: &str) -> (Option<String>, Option<String>) {
        let dispatch = serde_json::from_str::<serde_json::Value>(payload)
            .ok()
            .and_then(|v| v.get("dispatch").and_then(|d| d.as_str().map(str::to_owned)));
        let receipt = serde_json::from_str::<serde_json::Value>(payload)
            .ok()
            .and_then(|v| v.get("receipt").and_then(|r| r.as_str().map(str::to_owned)));
        (dispatch, receipt)
    }

    /// Record that the provider activation for this operation was reached and
    /// carries the exact activation object path (the only receipt that may
    /// retire a possibly-dispatched cleanup after a restart). Idempotent: the
    /// same receipt re-recorded after a failed terminal commit is a no-op,
    /// and a different receipt for an already-exact row is refused so a
    /// replayed activation path can never overwrite the real one.
    pub async fn mark_wifi_connect_receipt(
        &self,
        operation_id: &OperationId,
        receipt: &str,
    ) -> Result<()> {
        self.note_wifi_connect_receipt(operation_id, receipt).await
    }

    /// Record that the provider activation for this operation was reached and
    /// carries the exact activation object path (the only receipt that may
    /// retire a possibly-dispatched cleanup after a restart). Idempotent: the
    /// same receipt re-recorded after a failed terminal commit is a no-op,
    /// and a different receipt for an already-exact row is refused so a
    /// replayed activation path can never overwrite the real one.
    pub async fn note_wifi_connect_receipt(
        &self,
        operation_id: &OperationId,
        receipt: &str,
    ) -> Result<()> {
        if receipt.is_empty() || receipt == "/" {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let stored: Option<(String, String)> = tx
            .query_row(
                "SELECT payload, status FROM operations
                 WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((payload, status)) = stored else {
            return Err(ApiError::Conflict);
        };
        if status != "running" {
            return Err(ApiError::Conflict);
        }
        let mut value: serde_json::Value =
            serde_json::from_str(&payload).map_err(|_| ApiError::Failed)?;
        let (dispatch, known) = Self::wifi_dispatch_state(&payload);
        if dispatch.as_deref() == Some("exact") && known.as_deref() == Some(receipt) {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(());
        }
        if dispatch.as_deref() == Some("exact") {
            return Err(ApiError::Conflict);
        }
        value["dispatch"] = serde_json::Value::String("exact".to_owned());
        value["receipt"] = serde_json::Value::String(receipt.to_owned());
        tx.execute(
            "UPDATE operations SET payload = ?
             WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link' AND status = 'running'",
            params![value.to_string(), operation_id.as_str()],
        ).map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// Record that a provider activation may have been dispatched without an
    /// exact receipt; a device snapshot can no longer retire this cleanup.
    pub async fn mark_wifi_connect_dispatched(&self, operation_id: &OperationId) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload FROM operations
                 WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link' AND status = 'running'",
                params![operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some(payload) = payload else {
            return Err(ApiError::Conflict);
        };
        let (dispatch, _) = Self::wifi_dispatch_state(&payload);
        match dispatch.as_deref() {
            Some("possibly_dispatched") | Some("exact") => {
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(());
            }
            _ => {}
        }
        let mut value: serde_json::Value =
            serde_json::from_str(&payload).map_err(|_| ApiError::Failed)?;
        value["dispatch"] = serde_json::Value::String("possibly_dispatched".to_owned());
        tx.execute(
            "UPDATE operations SET payload = ?
             WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link' AND status = 'running'",
            params![value.to_string(), operation_id.as_str()],
        ).map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// The live worker has drained its broker or independently verified provider
    /// cleanup. Match the same operation, target and receipt inside the commit.
    pub async fn finish_wifi_rollback(
        &self,
        operation: &OperationId,
        target: &WifiTargetIdentity,
        receipt: Option<&str>,
        failure: ApiError,
    ) -> Result<()> {
        if failure != ApiError::Cancelled && !Self::valid_connect_rollback(failure, true) {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let (payload, state): (String, String) = tx.query_row(
            "SELECT o.payload, c.state FROM operations o
             JOIN connection_states c ON c.operation_id = o.id AND c.link_name = o.target_id
             WHERE o.id = ? AND o.status = 'running' AND o.operation_kind = 'connect'
               AND o.target_type = 'link' AND o.target_id = ?",
            params![operation.as_str(), target.interface],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(|_| ApiError::Failed)?.ok_or(ApiError::Conflict)?;
        let request = wifi_connect_payload(&payload).map_err(|_| ApiError::Failed)?;
        if !Self::is_intermediate_state(state.parse().map_err(|_| ApiError::Failed)?)
            || request.target.as_ref() != Some(target)
            || request.receipt.as_deref() != receipt
        {
            return Err(ApiError::Conflict);
        }
        self.retire_interrupted_connect(
            &tx, operation.as_str(), &target.interface, None, Some(failure),
        )?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// Retire an interrupted Wi-Fi activation whose dispatch boundary is
    /// resolved (MED-130). `confirmed_receipt` is the provider-confirmed exact
    /// activation object path for an exact boundary.
    ///  - `NotDispatched`: retires only with `None`; a claimed receipt means an
    ///    activation was sent, so it must be recorded through
    ///    `note_wifi_connect_receipt` first (that upgrades the marker).
    ///  - `Exact(receipt)`: retires only when `confirmed_receipt == Some(receipt)`.
    ///  - `PossiblyDispatched`: never retires here. A matching active path or
    ///    its ending cannot prove delayed identical activation B ended.
    /// The evidence is read from the persisted row inside the transaction, not
    /// from the caller snapshot. The terminal commit is idempotent: a row
    /// already retired by an earlier attempt returns `Ok` so a retry after a
    /// failed SQLite commit never repeats the provider observation and never
    /// loops the recovery worker.
    pub async fn finish_wifi_cleanup(
        &self,
        cleanup: &WifiCleanup,
        confirmed_receipt: Option<&str>,
        deadline: Instant,
    ) -> Result<()> {
        self.commit_wifi_cleanup(cleanup, confirmed_receipt, deadline).await
    }

    async fn commit_wifi_cleanup(
        &self,
        cleanup: &WifiCleanup,
        confirmed_receipt: Option<&str>,
        deadline: Instant,
    ) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        check_deadline(Some(deadline), Instant::now())?;
        let target = cleanup.target.as_ref().ok_or(ApiError::Conflict)?;
        let row: Option<(String, String, Option<String>)> = tx.query_row(
            "SELECT o.payload, o.status, o.error
             FROM operations o JOIN links l ON l.name = o.target_id
             JOIN connection_states c ON c.link_name = l.name AND c.operation_id = o.id
             WHERE o.target_type = 'link' AND l.link_type = 'wifi'
               AND o.operation_kind = 'connect' AND o.id = ? AND o.target_id = ?
               AND c.ssid = ? AND c.state = ?",
            params![cleanup.operation_id.as_str(), cleanup.link_name, cleanup.ssid, cleanup.state.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional().map_err(|_| ApiError::Failed)?;
        let Some((payload, status, error)) = row else {
            // Only a retry of the same retired generation is idempotent.
            let retired = tx.query_row(
                "SELECT 1 FROM operations o JOIN connection_states c ON c.operation_id = o.id
                 WHERE o.id = ? AND o.status = 'cancelled' AND o.error = 'process_lost'
                   AND c.link_name = ? AND c.state = 'Disconnected' AND c.ssid = ?",
                params![cleanup.operation_id.as_str(), cleanup.link_name, cleanup.ssid],
                |_| Ok(()),
            ).optional().map_err(|_| ApiError::Failed)?;
            return retired.ok_or(ApiError::Conflict);
        };
        if status != "running" || error.as_deref() != Some("cleanup_pending") {
            return Err(ApiError::Conflict);
        }
        let request = wifi_connect_payload(&payload).map_err(|_| ApiError::Failed)?;
        if !Self::is_intermediate_state(cleanup.state)
            || request.link_name != cleanup.link_name
            || request.ssid != cleanup.ssid
            || target.interface != cleanup.link_name
            || request.target.as_ref() != Some(target)
        {
            return Err(ApiError::Conflict);
        }
        // Gate on the persisted dispatch boundary (re-read inside the
        // transaction) and the caller's provider-confirmed terminal receipt.
        let evidence = dispatch_evidence(request.dispatch.as_deref(), request.receipt.as_deref());
        match &evidence {
            WifiDispatch::NotDispatched => {
                if confirmed_receipt.is_some() {
                    return Err(ApiError::Conflict);
                }
            }
            WifiDispatch::Exact(receipt) => {
                if confirmed_receipt != Some(receipt.as_str()) {
                    return Err(ApiError::Conflict);
                }
            }
            WifiDispatch::PossiblyDispatched => return Err(ApiError::Conflict),
        }
        check_deadline(Some(deadline), Instant::now())?;
        self.retire_interrupted_connect(&tx, cleanup.operation_id.as_str(), &cleanup.link_name, None, None)?;
        check_deadline(Some(deadline), Instant::now())?;
        tx.commit().map_err(|_| ApiError::Failed)
    }

    /// Run versioned migrations
    async fn run_migrations(&self) -> Result<()> {
        let mut conn = self.conn.lock().await;

        // Check if schema_migrations table exists first
        let table_exists: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
                [],
                |row| Ok(row.get::<_, i64>(0).map(|v| v > 0).unwrap_or(false)),
            )
            .unwrap_or(false);

        let version: i32 = if table_exists {
            conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0)
        } else {
            0
        };

        if version >= SCHEMA_VERSION {
            // Future schema rejection - don't read newer schemas
            if version > SCHEMA_VERSION {
                return Err(ApiError::Failed);
            }
            return Ok(());
        }

        // Run migrations in transaction
        let tx = conn.transaction().map_err(|_| ApiError::Failed)?;

        if version < 1 {
            Self::migration_001_initial(&tx)?;
        }
        if version < 2 {
            Self::migration_002_wifi(&tx)?;
        }
        if version < 3 {
            Self::migration_003_vpn_domain_claims(&tx)?;
        }
        if version < 4 {
            Self::migration_004_network_ownership(&tx)?;
        }
        if version < 5 {
            Self::migration_005_ethernet_transfer_decisions(&tx)?;
        }
        if version < 6 {
            Self::migration_006_ethernet_policies(&tx)?;
        }
        if version < 7 {
            Self::migration_007_vpn_intents(&tx)?;
        }
        if version < 8 {
            Self::migration_008_vpn_external_stop(&tx)?;
        }

        // Record migration
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, datetime('now'))",
            params![SCHEMA_VERSION],
        )
        .map_err(|_| ApiError::Failed)?;

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    /// Migration 001: Initial schema
    fn migration_001_initial(tx: &Transaction) -> Result<()> {
        // Schema migrations table
        tx.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Profiles table - no secrets stored
        tx.execute(
            "CREATE TABLE IF NOT EXISTS profiles (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                gateway TEXT NOT NULL,
                server_id TEXT NOT NULL,
                auth TEXT NOT NULL,
                local_id TEXT NOT NULL DEFAULT '',
                cert_id TEXT NOT NULL,
                ca_id TEXT NOT NULL,
                eap_id TEXT NOT NULL DEFAULT '',
                proposals_ike TEXT NOT NULL,
                proposals_esp TEXT NOT NULL,
                mode TEXT NOT NULL,
                remote_ts TEXT NOT NULL DEFAULT '[]',
                dns TEXT NOT NULL DEFAULT '[]',
                dpd_delay TEXT NOT NULL,
                always_on INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Links/interfaces table
        tx.execute(
            "CREATE TABLE IF NOT EXISTS links (
                name TEXT PRIMARY KEY,
                link_type TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'Disconnected',
                carrier INTEGER NOT NULL DEFAULT 0,
                profile_id TEXT,
                provider_id TEXT,
                ssid TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE SET NULL
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Connection states (lifecycle)
        tx.execute(
            "CREATE TABLE IF NOT EXISTS connection_states (
                link_name TEXT PRIMARY KEY,
                state TEXT NOT NULL DEFAULT 'Disconnected',
                profile_id TEXT,
                operation_id TEXT,
                reason TEXT,
                error TEXT,
                ssid TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (link_name) REFERENCES links(name) ON DELETE CASCADE,
                FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE SET NULL
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Operations table for idempotency and replay
        // operation_kind: connect, disconnect, save_profile, delete_profile, import_credential, delete_credential, trust, policy
        tx.execute(
            "CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY,
                operation_kind TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                result TEXT,
                error TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                completed_at TEXT
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Unique index for locking: prevent concurrent 'running' operations on same target
        // Only for connect/disconnect kinds which are long-running
        tx.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_operations_lock
             ON operations(target_type, target_id)
             WHERE status = 'running' AND operation_kind IN ('connect', 'disconnect')",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Event journal for replay/reconciliation (no secrets)
        tx.execute(
            "CREATE TABLE IF NOT EXISTS event_journal (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                payload TEXT NOT NULL,
                operation_id TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Credentials metadata (no secrets)
        tx.execute(
            "CREATE TABLE IF NOT EXISTS credentials (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                subject TEXT NOT NULL,
                issuer TEXT NOT NULL,
                serial TEXT NOT NULL,
                not_before TEXT NOT NULL,
                not_after TEXT NOT NULL,
                expired INTEGER NOT NULL DEFAULT 0,
                san TEXT NOT NULL DEFAULT '[]',
                eku TEXT NOT NULL DEFAULT '[]',
                has_private_key INTEGER NOT NULL DEFAULT 0,
                is_ca INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        // Trust anchors
        tx.execute(
            "CREATE TABLE IF NOT EXISTS trust_anchors (
                credential_id TEXT PRIMARY KEY,
                added_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (credential_id) REFERENCES credentials(id) ON DELETE CASCADE
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;

        Ok(())
    }

    /// Pruned terminal rows remain in `operations` as tombstones with
    /// `status = 'pruned'`; replay paths refuse them before treating a missing
    /// active row as a fresh request (MED-130). Rows referenced by current
    /// connection state stay intact so disconnecting the active link still
    /// resolves its generation.
    fn operation_is_pruned(conn: &Connection, operation_id: &OperationId) -> Result<bool> {
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        Ok(status.as_deref() == Some("pruned"))
    }

    /// Prune terminal operation rows older than `before_completed_at` into
    /// non-replayable tombstones without a schema change. Returns rows pruned.
    /// Housekeeping owns calling this; replays only read tombstones.
    pub async fn prune_terminal_operations(&self, before_completed_at: &str) -> Result<u64> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let pruned = tx
            .execute(
                "UPDATE operations
                 SET status = 'pruned', payload = '{}', result = NULL,
                     error = 'pruned', target_id = ''
                 WHERE status NOT IN ('running', 'pending', 'pruned')
                   AND operation_kind <> 'trust'
                   AND completed_at IS NOT NULL AND completed_at < ?
                   AND id NOT IN (
                       SELECT operation_id FROM connection_states
                       WHERE operation_id IS NOT NULL AND operation_id <> ''
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM operations r
                       WHERE r.operation_kind = 'disconnect' AND r.status = 'running'
                         AND r.result = operations.id
                   )",
                params![before_completed_at],
            )
            .map_err(|_| ApiError::Failed)?;
        diagnostics::prune(&tx)?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(pruned as u64)
    }


    /// Migration 002: Wi-Fi link runtime state (MED-130). Wi-Fi links carry an SSID and no
    /// Niti profile; the column is advisory (never rendered, never indexed, never secret).
    fn migration_002_wifi(tx: &Transaction) -> Result<()> {
        for table in ["links", "connection_states"] {
            let columns: Vec<String> = tx
                .prepare(&format!("PRAGMA table_info({table})"))
                .map_err(|_| ApiError::Failed)?
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|_| ApiError::Failed)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| ApiError::Failed)?;
            let has_ssid = columns.iter().any(|name| name == "ssid");
            if !has_ssid {
                tx.execute(&format!("ALTER TABLE {table} ADD COLUMN ssid TEXT"), [])
                    .map_err(|_| ApiError::Failed)?;
            }
        }
        Ok(())
    }

    /// Migration 003: durable exclusive VPN domain claims (MED-33). Claims are
    /// owned by the exact connect operation and are not tied to its status.
    fn migration_003_vpn_domain_claims(tx: &Transaction) -> Result<()> {
        tx.execute(
            "CREATE TABLE IF NOT EXISTS vpn_domain_claims (
                domain TEXT PRIMARY KEY,
                owner_profile_id TEXT NOT NULL,
                owner_operation_id TEXT NOT NULL UNIQUE,
                owner_link_name TEXT NOT NULL,
                claimed_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    /// Migration 004: durable per-interface network ownership (MED-23). The
    /// configured and verified identities are distinct; the verified identity is
    /// cleared on restart and each change advances the observation generation.
    fn migration_004_network_ownership(tx: &Transaction) -> Result<()> {
        tx.execute(
            "CREATE TABLE IF NOT EXISTS network_interface_ownership (
                interface TEXT PRIMARY KEY,
                generation INTEGER NOT NULL DEFAULT 0,
                configured_provider_id TEXT,
                configured_backend TEXT,
                verified_provider_id TEXT,
                verified_backend TEXT,
                verified_provider_epoch INTEGER,
                service_owner TEXT,
                link_identity TEXT,
                state TEXT NOT NULL,
                reason TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS network_execution_claims (
                reservation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                interface TEXT NOT NULL UNIQUE,
                claim_id TEXT NOT NULL UNIQUE,
                provider_id TEXT NOT NULL,
                backend TEXT NOT NULL,
                observation_generation INTEGER NOT NULL,
                provider_epoch INTEGER NOT NULL,
                operation TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    /// Migration 005: durable single Ethernet transfer decision (ADR 0023).
    /// `serial` is never reused because AUTOINCREMENT keeps sqlite_sequence;
    /// the singleton constraint keeps at most one unresolved decision globally.
    fn migration_005_ethernet_transfer_decisions(tx: &Transaction) -> Result<()> {
        tx.execute(
            "CREATE TABLE IF NOT EXISTS network_transfer_decisions (
                serial INTEGER PRIMARY KEY AUTOINCREMENT,
                singleton INTEGER NOT NULL UNIQUE DEFAULT 1 CHECK (singleton = 1),
                claim_id TEXT NOT NULL,
                interface TEXT NOT NULL,
                committed INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    fn migration_007_vpn_intents(tx: &Transaction) -> Result<()> {
        tx.execute(
            "CREATE TABLE vpn_domain_intents (
                domain TEXT PRIMARY KEY NOT NULL,
                generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation > 0),
                operation_id TEXT NOT NULL UNIQUE,
                desired TEXT NOT NULL CHECK(desired = 'disconnected'),
                source TEXT NOT NULL CHECK(source = 'manual_cancel'),
                phase TEXT NOT NULL CHECK(phase IN ('cancelled', 'cleanup_pending'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    fn migration_008_vpn_external_stop(tx: &Transaction) -> Result<()> {
        tx.execute(
            "CREATE TABLE vpn_domain_intents_v8 (
                domain TEXT PRIMARY KEY NOT NULL,
                generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation > 0),
                operation_id TEXT NOT NULL UNIQUE,
                desired TEXT NOT NULL CHECK(desired = 'disconnected'),
                source TEXT NOT NULL CHECK(source IN ('manual_cancel', 'external_stop')),
                phase TEXT NOT NULL CHECK(phase IN ('cancelled', 'cleanup_pending', 'stopped'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "INSERT INTO vpn_domain_intents_v8
                (domain, generation, operation_id, desired, source, phase)
             SELECT domain, generation, operation_id, desired, source, phase
             FROM vpn_domain_intents",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.execute("DROP TABLE vpn_domain_intents", [])
            .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "ALTER TABLE vpn_domain_intents_v8 RENAME TO vpn_domain_intents",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    /// Migration 006: durable per-interface Ethernet desired policy
    /// (MED-25). The desired backend is keyed by the interface, not by the
    /// caller-visible scope. Receipts are stored in `operations` with the
    /// global `policy` kind; target_id is the interface or an empty tombstone
    /// after pruning.
    fn migration_006_ethernet_policies(tx: &Transaction) -> Result<()> {
        tx.execute(
            "CREATE TABLE IF NOT EXISTS ethernet_policies (
                interface TEXT PRIMARY KEY,
                backend TEXT NOT NULL CHECK (backend IN ('networkmanager', 'networkd')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    /// Get a profile by ID (without secrets)
    pub async fn get_profile(&self, id: &ProfileId) -> Result<Profile> {
        let conn = self.conn.lock().await;
        Self::read_profile(&conn, id)
    }

    fn read_profile(conn: &rusqlite::Connection, id: &ProfileId) -> Result<Profile> {
        let row = conn
            .query_row(
                "SELECT id, name, enabled, gateway, server_id, auth, local_id, cert_id, ca_id,
                        eap_id, proposals_ike, proposals_esp, mode, remote_ts, dns, dpd_delay, always_on
                 FROM profiles WHERE id = ?",
                params![id.as_str()],
                |row| {
                    Ok(Profile {
                        id: ProfileId::new(row.get(0)?).map_err(|_| rusqlite::Error::InvalidColumnType(0, "id".into(), rusqlite::types::Type::Text))?,
                        name: row.get(1)?,
                        enabled: row.get::<_, i64>(2)? != 0,
                        gateway: row.get(3)?,
                        server_id: row.get(4)?,
                        auth: row.get(5)?,
                        local_id: row.get(6)?,
                        cert_id: CredentialId::new(row.get(7)?).map_err(|_| rusqlite::Error::InvalidColumnType(7, "cert_id".into(), rusqlite::types::Type::Text))?,
                        ca_id: CredentialId::new(row.get(8)?).map_err(|_| rusqlite::Error::InvalidColumnType(8, "ca_id".into(), rusqlite::types::Type::Text))?,
                        eap_id: row.get(9)?,
                        proposals_ike: row.get(10)?,
                        proposals_esp: row.get(11)?,
                        mode: row.get(12)?,
                        remote_ts: serde_json::from_str(&row.get::<_, String>(13)?).unwrap_or_default(),
                        dns: serde_json::from_str(&row.get::<_, String>(14)?).unwrap_or_default(),
                        dpd_delay: row.get(15)?,
                        always_on: row.get::<_, i64>(16)? != 0,
                    })
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .ok_or(ApiError::NotFound)?;
        Ok(row)
    }

    /// List all profiles
    pub async fn list_profiles(&self) -> Result<Vec<Profile>> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, enabled, gateway, server_id, auth, local_id, cert_id, ca_id,
                        eap_id, proposals_ike, proposals_esp, mode, remote_ts, dns, dpd_delay, always_on
                 FROM profiles ORDER BY id",
            )
            .map_err(|_| ApiError::Failed)?;

        let profiles = stmt
            .query_map([], |row| {
                Ok(Profile {
                    id: ProfileId::new(row.get(0)?).map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            0,
                            "id".into(),
                            rusqlite::types::Type::Text,
                        )
                    })?,
                    name: row.get(1)?,
                    enabled: row.get::<_, i64>(2)? != 0,
                    gateway: row.get(3)?,
                    server_id: row.get(4)?,
                    auth: row.get(5)?,
                    local_id: row.get(6)?,
                    cert_id: CredentialId::new(row.get(7)?).map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            7,
                            "cert_id".into(),
                            rusqlite::types::Type::Text,
                        )
                    })?,
                    ca_id: CredentialId::new(row.get(8)?).map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            8,
                            "ca_id".into(),
                            rusqlite::types::Type::Text,
                        )
                    })?,
                    eap_id: row.get(9)?,
                    proposals_ike: row.get(10)?,
                    proposals_esp: row.get(11)?,
                    mode: row.get(12)?,
                    remote_ts: serde_json::from_str(&row.get::<_, String>(13)?).unwrap_or_default(),
                    dns: serde_json::from_str(&row.get::<_, String>(14)?).unwrap_or_default(),
                    dpd_delay: row.get(15)?,
                    always_on: row.get::<_, i64>(16)? != 0,
                })
            })
            .map_err(|_| ApiError::Failed)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| ApiError::Failed)?;

        Ok(profiles)
    }

    /// Get a link/interface by name
    /// H3: JOIN connection_states for current state/profile_id (not stale links snapshot)
    pub async fn get_link(&self, name: &str) -> Result<Link> {
        let conn = self.conn.lock().await;
        let row = conn
            .query_row(
                "SELECT l.name, l.link_type, COALESCE(cs.state, l.state) as state, l.carrier,
                        COALESCE(cs.profile_id, l.profile_id) as profile_id, l.provider_id,
                        COALESCE(cs.ssid, l.ssid) as ssid
                 FROM links l
                 LEFT JOIN connection_states cs ON l.name = cs.link_name
                 WHERE l.name = ?",
                params![name],
                |row| {
                    let state_str: String = row.get(2)?;
                    let profile_id_str: Option<String> = row.get(4)?;
                    Ok(Link {
                        name: row.get(0)?,
                        link_type: row.get(1)?,
                        state: state_str.parse().unwrap_or(ConnectionState::Disconnected),
                        carrier: row.get::<_, i64>(3)? != 0,
                        profile_id: profile_id_str.map(ProfileId::new).transpose().map_err(
                            |_| {
                                rusqlite::Error::InvalidColumnType(
                                    4,
                                    "profile_id".into(),
                                    rusqlite::types::Type::Text,
                                )
                            },
                        )?,
                        provider_id: row.get(5)?,
                        ssid: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .ok_or(ApiError::NotFound)?;
        Ok(row)
    }

    /// List all links/interfaces
    /// H3: JOIN connection_states for current state/profile_id (not stale links snapshot)
    pub async fn list_links(&self) -> Result<Vec<Link>> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT l.name, l.link_type, COALESCE(cs.state, l.state) as state, l.carrier,
                        COALESCE(cs.profile_id, l.profile_id) as profile_id, l.provider_id,
                        COALESCE(cs.ssid, l.ssid) as ssid
                 FROM links l
                 LEFT JOIN connection_states cs ON l.name = cs.link_name
                 ORDER BY l.name",
            )
            .map_err(|_| ApiError::Failed)?;

        let links = stmt
            .query_map([], |row| {
                let state_str: String = row.get(2)?;
                let profile_id_str: Option<String> = row.get(4)?;
                Ok(Link {
                    name: row.get(0)?,
                    link_type: row.get(1)?,
                    state: state_str.parse().unwrap_or(ConnectionState::Disconnected),
                    carrier: row.get::<_, i64>(3)? != 0,
                    profile_id: profile_id_str
                        .map(ProfileId::new)
                        .transpose()
                        .map_err(|_| {
                            rusqlite::Error::InvalidColumnType(
                                4,
                                "profile_id".into(),
                                rusqlite::types::Type::Text,
                            )
                        })?,
                    provider_id: row.get(5)?,
                    ssid: row.get(6)?,
                })
            })
            .map_err(|_| ApiError::Failed)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| ApiError::Failed)?;

        Ok(links)
    }

    fn save_profile_replay(
        tx: &Connection,
        profile: &Profile,
        operation_id: &OperationId,
        caller_token: bool,
    ) -> Result<SaveProfilePreflight> {
        let new_payload = serde_json::to_string(profile).map_err(|_| ApiError::Failed)?;
        let existing: Option<(String, String, String, String)> = tx
            .query_row(
                "SELECT id, operation_kind, target_id, payload FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        if let Some((existing_id, existing_kind, existing_target, existing_payload)) = existing {
            if existing_kind != "save_profile"
                || existing_target != profile.id.as_str()
                || existing_payload != new_payload
            {
                return Ok(ProfileMutationPreflight::Conflict(
                    caller_token.then(|| OperationId::from_string(existing_id)),
                ));
            }
            return Ok(ProfileMutationPreflight::Replay(SaveProfileResult {
                operation_id: operation_id.clone(),
                changed: false,
            }));
        }
        if let Some(running) =
            vpn::running_connect_for_profile(tx, profile.id.as_str(), operation_id.as_str())?
        {
            return Ok(ProfileMutationPreflight::Conflict(
                caller_token.then_some(running),
            ));
        }
        Ok(ProfileMutationPreflight::Proceed)
    }

    pub async fn check_save_profile(
        &self,
        profile: &Profile,
        operation_id: &OperationId,
        caller_token: bool,
    ) -> Result<SaveProfilePreflight> {
        profile.validate()?;
        let conn = self.conn.lock().await;
        Self::save_profile_replay(&conn, profile, operation_id, caller_token)
    }

    /// Save a profile (insert or update)
    pub async fn save_profile(
        &self,
        profile: &Profile,
        operation_id: &OperationId,
    ) -> Result<SaveProfileResult> {
        profile.validate()?;

        let mut conn = self.conn.lock().await;
        let tx = conn.transaction().map_err(|_| ApiError::Failed)?;

        match Self::save_profile_replay(&tx, profile, operation_id, true)? {
            ProfileMutationPreflight::Replay(replay) => {
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(replay);
            }
            ProfileMutationPreflight::Conflict(_) => return Err(ApiError::Conflict),
            ProfileMutationPreflight::Proceed => {}
        }

        // Use a mutex-like approach: try to update a "lock" record for this profile
        // Insert a lock record with a unique constraint on (target_type, target_id, status='running')
        // If we can insert it, we have the lock. If not, someone else has it.
        let lock_id = format!("lock-{}", operation_id.as_str());
        let claim_result = tx.execute(
            "INSERT OR IGNORE INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'lock', 'profile', ?, '{}', 'running')",
            params![lock_id, profile.id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;

        // Check if our lock was inserted
        if claim_result == 0 {
            return Err(ApiError::Conflict);
        }

        // Record operation
        let payload = serde_json::to_string(profile).map_err(|_| ApiError::Failed)?;
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'save_profile', 'profile', ?, ?, 'pending')",
            params![operation_id.as_str(), profile.id.as_str(), payload],
        )
        .map_err(|_| ApiError::Failed)?;

        // Upsert profile
        tx.execute(
            "INSERT INTO profiles (id, name, enabled, gateway, server_id, auth, local_id, cert_id, ca_id,
                                  eap_id, proposals_ike, proposals_esp, mode, remote_ts, dns, dpd_delay, always_on,
                                  created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                     datetime('now'), datetime('now'))
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 enabled = excluded.enabled,
                 gateway = excluded.gateway,
                 server_id = excluded.server_id,
                 auth = excluded.auth,
                 local_id = excluded.local_id,
                 cert_id = excluded.cert_id,
                 ca_id = excluded.ca_id,
                 eap_id = excluded.eap_id,
                 proposals_ike = excluded.proposals_ike,
                 proposals_esp = excluded.proposals_esp,
                 mode = excluded.mode,
                 remote_ts = excluded.remote_ts,
                 dns = excluded.dns,
                 dpd_delay = excluded.dpd_delay,
                 always_on = excluded.always_on,
                 updated_at = datetime('now')",
            params![
                profile.id.as_str(),
                profile.name,
                profile.enabled as i64,
                profile.gateway,
                profile.server_id,
                profile.auth,
                profile.local_id,
                profile.cert_id.as_str(),
                profile.ca_id.as_str(),
                profile.eap_id,
                profile.proposals_ike,
                profile.proposals_esp,
                profile.mode,
                serde_json::to_string(&profile.remote_ts).unwrap(),
                serde_json::to_string(&profile.dns).unwrap(),
                profile.dpd_delay,
                profile.always_on as i64,
            ],
        )
        .map_err(|_| ApiError::Failed)?;

        // Mark operation complete
        tx.execute(
            "UPDATE operations SET status = 'completed', completed_at = datetime('now') WHERE id = ?",
            params![operation_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;

        // Release the lock
        tx.execute(
            "DELETE FROM operations WHERE id = ? AND operation_kind = 'lock'",
            params![lock_id],
        )
        .map_err(|_| ApiError::Failed)?;

        // Record event
        self.record_event(
            &tx,
            "ProfileChanged",
            &ProfileChange {
                profile_id: profile.id.clone(),
                change: ProfileChangeType::Saved,
                operation_id: operation_id.clone(),
            },
        )?;

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(SaveProfileResult {
            operation_id: operation_id.clone(),
            changed: true, // For now, always true on first save; idempotent replay would return early
        })
    }

    fn delete_profile_replay(
        tx: &Connection,
        id: &ProfileId,
        operation_id: &OperationId,
        caller_token: bool,
    ) -> Result<DeleteProfilePreflight> {
        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT id, operation_kind, target_id FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        if let Some((existing_id, existing_kind, existing_target)) = existing {
            if existing_kind != "delete_profile" || existing_target != id.as_str() {
                return Ok(ProfileMutationPreflight::Conflict(
                    caller_token.then(|| OperationId::from_string(existing_id)),
                ));
            }
            return Ok(ProfileMutationPreflight::Replay(DeleteProfileResult {
                operation_id: operation_id.clone(),
                changed: false,
            }));
        }
        if let Some(running) =
            vpn::running_connect_for_profile(tx, id.as_str(), operation_id.as_str())?
        {
            return Ok(ProfileMutationPreflight::Conflict(
                caller_token.then_some(running),
            ));
        }
        Ok(ProfileMutationPreflight::Proceed)
    }

    pub async fn check_delete_profile(
        &self,
        id: &ProfileId,
        operation_id: &OperationId,
        caller_token: bool,
    ) -> Result<DeleteProfilePreflight> {
        let conn = self.conn.lock().await;
        Self::delete_profile_replay(&conn, id, operation_id, caller_token)
    }

    /// Delete a profile
    pub async fn delete_profile(
        &self,
        id: &ProfileId,
        operation_id: &OperationId,
    ) -> Result<DeleteProfileResult> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction().map_err(|_| ApiError::Failed)?;

        match Self::delete_profile_replay(&tx, id, operation_id, true)? {
            ProfileMutationPreflight::Replay(replay) => {
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(replay);
            }
            ProfileMutationPreflight::Conflict(_) => return Err(ApiError::Conflict),
            ProfileMutationPreflight::Proceed => {}
        }

        // Check for concurrent operation
        let concurrent: Option<String> = tx
            .query_row(
                "SELECT id FROM operations
                 WHERE target_type = 'profile' AND target_id = ? AND status = 'pending'
                 AND id != ?",
                params![id.as_str(), operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        if concurrent.is_some() {
            return Err(ApiError::Conflict);
        }

        // Verify profile exists
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?",
                params![id.as_str()],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .is_some();

        if !exists {
            return Err(ApiError::NotFound);
        }

        // Record operation
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'delete_profile', 'profile', ?, '{}', 'pending')",
            params![operation_id.as_str(), id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;

        // Delete profile (cascades to connection_states)
        tx.execute("DELETE FROM profiles WHERE id = ?", params![id.as_str()])
            .map_err(|_| ApiError::Failed)?;

        // Mark operation complete
        tx.execute(
            "UPDATE operations SET status = 'completed', completed_at = datetime('now') WHERE id = ?",
            params![operation_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;

        // Record event
        self.record_event(
            &tx,
            "ProfileChanged",
            &ProfileChange {
                profile_id: id.clone(),
                change: ProfileChangeType::Deleted,
                operation_id: operation_id.clone(),
            },
        )?;

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(DeleteProfileResult {
            operation_id: operation_id.clone(),
            changed: true,
        })
    }

    /// Check if a state is an intermediate (cancellable) state
    fn is_intermediate_state(state: ConnectionState) -> bool {
        matches!(
            state,
            ConnectionState::Validating
                | ConnectionState::PreparingCredentials
                | ConnectionState::StartingProvider
                | ConnectionState::Connecting
                | ConnectionState::ApplyingNetworkPolicy
        )
    }

    /// Start a new connect operation (idempotent by operation_id)
    /// Creates a single 'connect' operation spanning multiple intermediate states
    /// Idempotent: same token+same target => current state, changed:false (regardless of running status)
    pub async fn start_connect(
        &self,
        link_name: &str,
        profile_id: &ProfileId,
        operation_id: &OperationId,
    ) -> Result<ConnectResult> {
        self.start_vpn_connect(link_name, profile_id, operation_id, None).await
    }

    pub(crate) async fn allows_always_on_start(
        &self,
        profile: &Profile,
        input: &crate::vpn_policy::PolicyInput,
    ) -> Result<bool> {
        let conn = self.conn.lock().await;
        self.check_always_on_start(&conn, profile, input)
    }

    fn check_always_on_start(
        &self,
        conn: &rusqlite::Connection,
        profile: &Profile,
        input: &crate::vpn_policy::PolicyInput,
    ) -> Result<bool> {
        use crate::vpn_policy::{always_on_proposal, Proposal};

        let Some(domain) = self.vpn_domains.get(profile.id.as_str()) else {
            return Ok(false);
        };
        if always_on_proposal(profile, input) != Some(Proposal::Start) {
            return Ok(false);
        }
        conn.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM vpn_domain_intents WHERE domain = ?1)
                AND NOT EXISTS (SELECT 1 FROM vpn_domain_claims WHERE domain = ?1)",
            params![domain],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::Failed)
    }

    pub async fn start_vpn_connect(
        &self,
        link_name: &str,
        profile_id: &ProfileId,
        operation_id: &OperationId,
        initiator: Option<VpnInitiator<'_>>,
    ) -> Result<ConnectResult> {
        self.admit_vpn_connect(link_name, profile_id, operation_id, initiator, None, None)
            .await
    }

    pub async fn start_vpn_connect_checked(
        &self,
        link_name: &str,
        profile: &Profile,
        operation_id: &OperationId,
        initiator: Option<VpnInitiator<'_>>,
    ) -> Result<ConnectResult> {
        self.admit_vpn_connect(
            link_name,
            &profile.id,
            operation_id,
            initiator,
            Some((profile, None)),
            None,
        )
        .await
    }

    pub(crate) async fn reserve_always_on_start(
        &self,
        link_name: &str,
        profile: &Profile,
        input: &crate::vpn_policy::PolicyInput,
        operation_id: &OperationId,
    ) -> Result<ConnectResult> {
        self.admit_vpn_connect(
            link_name,
            &profile.id,
            operation_id,
            None,
            Some((profile, Some(input))),
            None,
        )
        .await
    }

    async fn admit_vpn_connect(
        &self,
        link_name: &str,
        profile_id: &ProfileId,
        operation_id: &OperationId,
        initiator: Option<VpnInitiator<'_>>,
        checked_profile: Option<(&Profile, Option<&crate::vpn_policy::PolicyInput>)>,
        fixture_device: Option<(&str, &crate::vpn_policy::PolicyInput)>,
    ) -> Result<ConnectResult> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        // A pruned terminal token is a tombstone: it must never replay as a
        // fresh request after housekeeping pruned it (MED-130).
        if Self::operation_is_pruned(&tx, operation_id)? {
            return Err(ApiError::Conflict);
        }
        let domain = self.vpn_domains.get(profile_id.as_str()).map(String::as_str);

        // Check idempotency - same operation_id with operation_kind + target + payload
        let existing: Option<(String, String, String, String)> = tx
            .query_row(
                "SELECT id, status, operation_kind, COALESCE(error, '') FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        if let Some((profile, policy)) = checked_profile {
            if existing.is_none() && Self::read_profile(&tx, profile_id)? != *profile {
                return Err(ApiError::Conflict);
            }
            if let Some(input) = policy {
                if existing.is_some() || !self.check_always_on_start(&tx, profile, input)? {
                    return Err(ApiError::Conflict);
                }
            }
        }

        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        let fixture_grant_ref = if let Some((authorization, input)) = fixture_device {
            if checked_profile.is_some() || existing.is_some() {
                return Err(ApiError::Conflict);
            }
            let Some(grant_ref) = self.fixture_device_tunnel_grant_ref(
                &tx,
                authorization,
                profile_id,
                link_name,
                input,
            )? else {
                return Err(ApiError::Conflict);
            };
            Some(grant_ref)
        } else {
            None
        };
        #[cfg(not(any(test, feature = "vpn-domain-fixture")))]
        let _ = fixture_device;

        if let Some((_existing_id, _existing_status, existing_kind, _existing_error)) = existing {
            let existing_target: Option<String> = tx
                .query_row(
                    "SELECT target_id FROM operations WHERE id = ?",
                    params![operation_id.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ApiError::Failed)?;
            let existing_payload: String = tx
                .query_row(
                    "SELECT payload FROM operations WHERE id = ?",
                    params![operation_id.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ApiError::Failed)?
                .unwrap_or_default();

            if existing_kind != "connect"
                || existing_target.as_deref() != Some(link_name)
                || serde_json::from_str::<serde_json::Value>(&existing_payload)
                    .ok()
                    .and_then(|payload| payload.get("profile_id")?.as_str().map(str::to_string))
                    .as_deref()
                    != Some(profile_id.as_str())
            {
                return Err(ApiError::Conflict);
            }

            let current: ConnectionState = tx
                .query_row(
                    "SELECT state FROM connection_states WHERE link_name = ?",
                    params![link_name],
                    |row| {
                        let state: String = row.get(0)?;
                        Ok(state.parse().map_err(|_| rusqlite::Error::InvalidQuery)?)
                    },
                )
                .optional()
                .map_err(|_| ApiError::Failed)?
                .unwrap_or(ConnectionState::Disconnected);
            vpn::replay_domain_claim(&tx, profile_id, operation_id, link_name, domain)?;
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(ConnectResult {
                operation_id: operation_id.clone(),
                state: current,
                changed: false,
            });
        }

        // Check for concurrent connect/disconnect on same link (running operation)
        let concurrent: Option<String> = tx
            .query_row(
                "SELECT id FROM operations
                 WHERE target_type = 'link' AND target_id = ? AND status = 'running'
                 AND operation_kind IN ('connect', 'disconnect')
                 AND id != ?",
                params![link_name, operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        if concurrent.is_some() {
            return Err(ApiError::Conflict);
        }
        if vpn::profile_has_running_connect(&tx, profile_id.as_str(), operation_id.as_str())?
            || network::has_pending_transfer(&tx)?
        {
            return Err(ApiError::Conflict);
        }

        let profile_exists: bool = tx
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?",
                params![profile_id.as_str()],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .is_some();
        if !profile_exists {
            return Err(ApiError::NotFound);
        }

        // Get current state and profile_id from connection_states
        let current_state: ConnectionState = tx
            .query_row(
                "SELECT state FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| {
                    let s: String = row.get(0)?;
                    Ok(s.parse().unwrap_or(ConnectionState::Disconnected))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .unwrap_or(ConnectionState::Disconnected);

        // A link that belongs to a Wi-Fi connection is never a VPN target (ERRORS §2 (в)).
        let existing_kind: Option<String> = tx
            .query_row(
                "SELECT link_type FROM links WHERE name = ?",
                params![link_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if existing_kind.as_deref() == Some("wifi")
            || self.has_active_write_fence(link_name)?
            || network::has_execution_claim(&tx, link_name)?
            || network::pending_transfer_blocks_interface(&tx, link_name)?
        {
            return Err(ApiError::Conflict);
        }

        let current_profile_id: Option<String> = tx
            .query_row(
                "SELECT COALESCE(profile_id, '') FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .filter(|s| !s.is_empty());

        // If Connected with same profile -> idempotent success
        if current_state == ConnectionState::Connected
            && current_profile_id.as_deref() == Some(profile_id.as_str())
        {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(ConnectResult {
                operation_id: operation_id.clone(),
                state: current_state,
                changed: false, // Semantically identical connect - success without new operation
            });
        }

        // Different profile on same link -> Conflict
        if current_profile_id.is_some()
            && current_profile_id.as_deref() != Some(profile_id.as_str())
        {
            return Err(ApiError::Conflict);
        }

        // Validate: must be in Disconnected state to start connect (for other states)
        if current_state != ConnectionState::Disconnected {
            return Err(ApiError::InvalidArg);
        }

        vpn::reserve_domain(&tx, profile_id, operation_id, link_name, domain)?;

        // Ensure link exists
        tx.execute(
            "INSERT OR IGNORE INTO links (name, link_type, state, carrier, profile_id, provider_id, updated_at)
             VALUES (?, 'vpn-profile', ?, 0, ?, '', datetime('now'))",
            params![link_name, ConnectionState::Validating.to_string(), profile_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;

        // Record connect operation as running
        let payload = serde_json::json!({
            "link_name": link_name,
            "profile_id": profile_id.as_str(),
            "dispatch": "not_dispatched",
        });
        #[cfg(any(test, feature = "vpn-domain-fixture"))]
        let payload = {
            let mut payload = payload;
            if let Some(grant_ref) = fixture_grant_ref {
                payload["fixture_grant"] = serde_json::Value::String(grant_ref);
            }
            payload
        };
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'connect', 'link', ?, ?, 'running')",
            params![operation_id.as_str(), link_name, payload.to_string()],
        )
        .map_err(|_| ApiError::Failed)?;

        // Update connection state to Validating (first intermediate state)
        tx.execute(
            "INSERT INTO connection_states (link_name, state, profile_id, operation_id, reason, error, updated_at)
             VALUES (?, ?, ?, ?, NULL, NULL, datetime('now'))
             ON CONFLICT(link_name) DO UPDATE SET
                 state = excluded.state,
                 profile_id = excluded.profile_id,
                 operation_id = excluded.operation_id,
                 reason = excluded.reason,
                 error = excluded.error,
                 updated_at = datetime('now')",
            params![
                link_name,
                ConnectionState::Validating.to_string(),
                profile_id.as_str(),
                operation_id.as_str(),
            ],
        )
        .map_err(|_| ApiError::Failed)?;

        // Record event
        self.record_event(
            &tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: link_name.to_string(),
                profile_id: Some(profile_id.clone()),
                state: ConnectionState::Validating,
                operation_id: Some(operation_id.clone()),
                reason: None,
                error: None,
            },
        )?;

        if let Some(initiator) = initiator {
            diagnostics::bind(&tx, operation_id, link_name, profile_id, initiator)?;
        }
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(ConnectResult {
            operation_id: operation_id.clone(),
            state: ConnectionState::Validating,
            changed: true,
        })
    }

    /// Start a Wi-Fi connect operation (MED-130). Mirrors `start_connect` but the link carries
    /// the SSID instead of a Niti profile: `links`/`connection_states` keep `profile_id = NULL`
    /// and `ssid` holds the exact bytes the caller supplied. Wi-Fi profiles live in the external
    /// NetworkManager owner, so no `profiles` row is consulted or created.
    pub async fn start_wifi_connect(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
    ) -> Result<ConnectResult> {
        self.begin_wifi_connect(link_name, ssid, operation_id, None, None)
            .await
            .map_err(|error| match error {
                WifiRequestError::Conflict(_) => ApiError::Conflict,
                WifiRequestError::Api(error) => error,
            })
    }

    /// Some resolves a replay/no-op before provider discovery. None is not a reservation.
    pub async fn check_wifi_connect(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: Instant,
    ) -> WifiResult<Option<ConnectResult>> {
        self.check_wifi_connect_with_clock(link_name, ssid, operation_id, deadline, Instant::now).await
    }

    async fn check_wifi_connect_with_clock(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: Instant,
        now: impl Fn() -> Instant,
    ) -> WifiResult<Option<ConnectResult>> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let result =
            self.wifi_connect_admission(&tx, link_name, ssid, operation_id, Some(deadline), &now)?;
        check_deadline(Some(deadline), now())?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(result)
    }

    fn wifi_connect_admission(
        &self,
        tx: &Transaction<'_>,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: Option<Instant>,
        now: impl Fn() -> Instant,
    ) -> WifiResult<Option<ConnectResult>> {
        check_deadline(deadline, now())?;
        if !valid_interface_name(link_name) || ssid.is_empty() || ssid.contains('\0') {
            return Err(ApiError::InvalidArg.into());
        }
        let replay = Self::wifi_replay(tx, link_name, operation_id, Some(ssid))?;
        let link = Self::wifi_link(tx, link_name, true)?;
        if !replay {
            if self.has_active_write_fence(link_name)?
                || network::has_execution_claim(tx, link_name)?
                || network::pending_transfer_blocks_interface(tx, link_name)?
            {
                return Err(WifiRequestError::Conflict(None));
            }
            Self::check_wifi_idle(tx, link_name, link.state)?;
            if link.state == ConnectionState::Disconnected {
                return Ok(None);
            }
            if link.ssid.as_deref() != Some(ssid) {
                return Err(WifiRequestError::Conflict(None));
            }
            check_deadline(deadline, now())?;
            Self::record_wifi_noop(tx, link_name, operation_id, Some(ssid))?;
        }
        Ok(Some(ConnectResult {
            operation_id: operation_id.clone(),
            state: link.state,
            changed: false,
        }))
    }

    pub async fn start_wifi_connect_until(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: Instant,
    ) -> WifiResult<ConnectResult> {
        self.begin_wifi_connect(link_name, ssid, operation_id, Some(deadline), None).await
    }

    pub async fn start_wifi_connect_targeted_until(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: Instant,
        target: &WifiTargetIdentity,
    ) -> WifiResult<ConnectResult> {
        self.begin_wifi_connect(link_name, ssid, operation_id, Some(deadline), Some(target)).await
    }

    async fn begin_wifi_connect(
        &self,
        link_name: &str,
        ssid: &str,
        operation_id: &OperationId,
        deadline: Option<Instant>,
        target: Option<&WifiTargetIdentity>,
    ) -> WifiResult<ConnectResult> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        // A pruned terminal token is a tombstone: it must never replay as a
        // fresh activation after housekeeping pruned it (MED-130).
        if Self::operation_is_pruned(&tx, operation_id)? {
            return Err(WifiRequestError::Conflict(Some(operation_id.clone())));
        }
        if let Some(result) =
            self.wifi_connect_admission(&tx, link_name, ssid, operation_id, deadline, Instant::now)?
        {
            check_deadline(deadline, Instant::now())?;
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(result);
        }
        check_deadline(deadline, Instant::now())?;
        let mut payload = serde_json::json!({
            "link_name": link_name,
            "ssid": ssid,
            "dispatch": "not_dispatched",
            "receipt": null,
        });
        if let Some(end) = deadline {
            let nanos = u64::try_from(end.duration_since(self.epoch).as_nanos())
                .map_err(|_| ApiError::InvalidArg)?;
            payload["deadline_ns"] = nanos.into();
        }
        if let Some(target) = target {
            if target.interface != link_name
                || target.bus_id.is_empty()
                || target.nm_owner.is_empty()
                || target.device.is_empty()
                || target.profile.is_empty()
                || target.uuid.is_empty()
            {
                return Err(ApiError::InvalidArg.into());
            }
            payload["target"] = serde_json::to_value(target).map_err(|_| ApiError::Failed)?;
        }

        // Ensure the link row exists as a Wi-Fi link carrying the SSID.
        tx.execute(
            "INSERT INTO links (name, link_type, state, carrier, profile_id, provider_id, ssid, updated_at)
             VALUES (?, 'wifi', ?, 0, NULL, NULL, ?, datetime('now'))
             ON CONFLICT(name) DO UPDATE SET ssid = excluded.ssid, updated_at = datetime('now')",
            params![link_name, ConnectionState::Validating.to_string(), ssid],
        )
        .map_err(|_| ApiError::Failed)?;

        // Record the connect operation as running.
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'connect', 'link', ?, ?, 'running')",
            params![operation_id.as_str(), link_name, payload.to_string()],
        )
        .map_err(|_| ApiError::Failed)?;

        // Update connection state to Validating (first intermediate state); profile_id stays NULL.
        tx.execute(
            "INSERT INTO connection_states (link_name, state, profile_id, operation_id, reason, error, ssid, updated_at)
             VALUES (?, ?, NULL, ?, NULL, NULL, ?, datetime('now'))
             ON CONFLICT(link_name) DO UPDATE SET
                 state = excluded.state,
                 profile_id = NULL,
                 operation_id = excluded.operation_id,
                 reason = excluded.reason,
                 error = excluded.error,
                 ssid = excluded.ssid,
                 updated_at = datetime('now')",
            params![
                link_name,
                ConnectionState::Validating.to_string(),
                operation_id.as_str(),
                ssid,
            ],
        )
        .map_err(|_| ApiError::Failed)?;

        // Record exactly one event; Wi-Fi events carry no profile_id.
        self.record_event(
            &tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: link_name.to_string(),
                profile_id: None,
                state: ConnectionState::Validating,
                operation_id: Some(operation_id.clone()),
                reason: None,
                error: None,
            },
        )?;

        check_deadline(deadline, Instant::now())?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(ConnectResult {
            operation_id: operation_id.clone(),
            state: ConnectionState::Validating,
            changed: true,
        })
    }

    /// Advance a connect operation to the next state
    /// Only valid for a running 'connect' operation on the same link
    pub async fn advance_state(
        &self,
        link_name: &str,
        target_state: ConnectionState,
        operation_id: &OperationId,
    ) -> Result<AdvanceResult> {
        self.advance_with_clock(link_name, target_state, operation_id, Instant::now).await
    }

    async fn advance_with_clock(
        &self,
        link_name: &str,
        target_state: ConnectionState,
        operation_id: &OperationId,
        now: impl Fn() -> Instant,
    ) -> Result<AdvanceResult> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        // Verify operation exists and is the running connect operation for this link
        let op: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT payload, status, error FROM operations
                 WHERE id = ? AND target_type = 'link' AND target_id = ?
                 AND operation_kind = 'connect'",
                params![operation_id.as_str(), link_name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        let (payload, op_status, error) = match op {
            Some(v) => v,
            None => return Err(ApiError::NotFound),
        };
        if op_status == "pruned" {
            return Err(ApiError::Conflict);
        }
        if error.as_deref() == Some("cleanup_pending") {
            return Err(ApiError::ServiceUnavailable);
        }

        // If operation is already completed/cancelled, it's not a running connect
        if op_status != "running" {
            // Idempotent: if already completed, return current state
            let current: ConnectionState = tx
                .query_row(
                    "SELECT state FROM connection_states WHERE link_name = ?",
                    params![link_name],
                    |row| {
                        let s: String = row.get(0)?;
                        Ok(s.parse().unwrap_or(ConnectionState::Disconnected))
                    },
                )
                .optional()
                .map_err(|_| ApiError::Failed)?
                .unwrap_or(ConnectionState::Disconnected);
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(AdvanceResult {
                operation_id: operation_id.clone(),
                state: current,
                is_terminal: !Self::is_intermediate_state(current),
                changed: false, // Idempotent replay - no change
            });
        }

        let payload: serde_json::Value = serde_json::from_str(&payload).map_err(|_| ApiError::Failed)?;
        let deadline = payload.get("deadline_ns").map(|value| {
            let nanos = value.as_u64().ok_or(ApiError::Failed)?;
            self.epoch.checked_add(std::time::Duration::from_nanos(nanos)).ok_or(ApiError::Failed)
        }).transpose()?;
        check_deadline(deadline, now())?;

        // Validate state transition from current state
        let current_state: ConnectionState = tx
            .query_row(
                "SELECT state FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| {
                    let s: String = row.get(0)?;
                    Ok(s.parse().unwrap_or(ConnectionState::Disconnected))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .unwrap_or(ConnectionState::Disconnected);

        // Idempotent: if already at target state, return current state with changed=false
        if current_state == target_state {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(AdvanceResult {
                operation_id: operation_id.clone(),
                state: current_state,
                is_terminal: !Self::is_intermediate_state(current_state),
                changed: false,
            });
        }

        if !Self::valid_transition(current_state, target_state) {
            return Err(ApiError::InvalidArg);
        }

        // Cannot advance from Disconnected in a connect operation
        if current_state == ConnectionState::Disconnected {
            return Err(ApiError::InvalidArg);
        }

        // Reaching StartingProvider means the provider activation was sent.
        // Persist that boundary before any later restart can see a device
        // snapshot, unless an exact receipt is already recorded (MED-130).
        if target_state == ConnectionState::StartingProvider && payload.get("ssid").is_some() {
            let has_receipt = payload
                .get("receipt")
                .and_then(|value| value.as_str())
                .is_some_and(|receipt| !receipt.is_empty());
            if !has_receipt
                && payload.get("dispatch").and_then(|value| value.as_str())
                    != Some("possibly_dispatched")
            {
                let mut value = payload.clone();
                value["dispatch"] = serde_json::Value::String("possibly_dispatched".to_owned());
                tx.execute(
                    "UPDATE operations SET payload = ?
                     WHERE id = ? AND operation_kind = 'connect' AND target_type = 'link'
                       AND status = 'running'",
                    params![value.to_string(), operation_id.as_str()],
                )
                .map_err(|_| ApiError::Failed)?;
            }
        }

        // Update connection state
        let is_terminal = target_state == ConnectionState::Connected;

        tx.execute(
            "UPDATE connection_states SET state = ?, operation_id = ?, updated_at = datetime('now') WHERE link_name = ?",
            params![target_state.to_string(), operation_id.as_str(), link_name],
        )
        .map_err(|_| ApiError::Failed)?;

        // Update operation status if terminal
        if is_terminal {
            tx.execute(
                "UPDATE operations SET status = 'completed', completed_at = datetime('now') WHERE id = ?",
                params![operation_id.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
        }

        // Get current profile_id from connection_states before update
        let current_profile_id: Option<String> = tx
            .query_row(
                "SELECT COALESCE(profile_id, '') FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .filter(|s| !s.is_empty());

        // Record event
        self.record_event(
            &tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: link_name.to_string(),
                profile_id: current_profile_id.map(|p| ProfileId::new(p).ok()).flatten(),
                state: target_state,
                operation_id: Some(operation_id.clone()),
                reason: None,
                error: None,
            },
        )?;

        check_deadline(deadline, now())?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(AdvanceResult {
            operation_id: operation_id.clone(),
            state: target_state,
            is_terminal,
            changed: true,
        })
    }

    // Generic cancellation and failure do not carry provider evidence.
    // Commit the exclusion before returning an error to their callers.
    fn defer_wifi_cleanup(tx: &Transaction<'_>, operation: &OperationId) -> Result<bool> {
        let payload: String = tx.query_row(
            "SELECT payload FROM operations WHERE id = ?",
            params![operation.as_str()], |row| row.get(0),
        ).map_err(|_| ApiError::Failed)?;
        let Ok(request) = wifi_connect_payload(&payload) else {
            return Ok(false);
        };
        if matches!(dispatch_evidence(request.dispatch.as_deref(), request.receipt.as_deref()),
                    WifiDispatch::NotDispatched) {
            return Ok(false);
        }
        tx.execute(
            "UPDATE operations SET error = 'cleanup_pending' WHERE id = ? AND status = 'running'",
            params![operation.as_str()],
        ).map_err(|_| ApiError::Failed)?;
        Ok(true)
    }

    // Caller verifies the active connect within this transaction.
    fn rollback_connect_failed(
        &self,
        tx: &Transaction,
        link_name: &str,
        operation_id: &OperationId,
        error: ApiError,
        profile_id: Option<ProfileId>,
    ) -> Result<ConnectResult> {
        let changed = tx.execute(
            "UPDATE operations SET status = 'completed', completed_at = datetime('now'), error = 'failed'
             WHERE id = ? AND status = 'running' AND error IS NOT 'cleanup_pending'",
            params![operation_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            return Err(ApiError::ServiceUnavailable);
        }
        tx.execute(
            "UPDATE connection_states SET state = 'Disconnected', operation_id = ?, reason = 'failed', error = ?, updated_at = datetime('now') WHERE link_name = ?",
            params![operation_id.as_str(), error.code(), link_name],
        )
        .map_err(|_| ApiError::Failed)?;
        self.record_event(
            tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: link_name.to_string(),
                profile_id,
                state: ConnectionState::Disconnected,
                operation_id: Some(operation_id.clone()),
                reason: Some(DisconnectReason::Failed),
                error: Some(error),
            },
        )?;
        Ok(ConnectResult {
            operation_id: operation_id.clone(),
            state: ConnectionState::Disconnected,
            changed: true,
        })
    }

    /// Start a disconnect operation (idempotent by operation_id)
    /// If token belongs to running connect on same link, rolls back that connect to Disconnected
    /// with the given reason, marks connect operation completed, records one event.
    pub async fn disconnect(
        &self,
        link_name: &str,
        reason: DisconnectReason,
        operation_id: &OperationId,
    ) -> Result<ConnectResult> {
        self.disconnect_inner(link_name, reason, operation_id, None).await
    }

    pub async fn disconnect_vpn(
        &self,
        link_name: &str,
        profile_id: &ProfileId,
        operation_id: &OperationId,
        initiator: Option<VpnInitiator<'_>>,
    ) -> Result<ConnectResult> {
        self.disconnect_inner(
            link_name,
            DisconnectReason::Requested,
            operation_id,
            initiator.map(|caller| (profile_id, caller)),
        ).await
    }

    async fn disconnect_inner(
        &self,
        link_name: &str,
        reason: DisconnectReason,
        operation_id: &OperationId,
        diagnostics: Option<(&ProfileId, VpnInitiator<'_>)>,
    ) -> Result<ConnectResult> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        // A pruned terminal token is a tombstone: it must never replay as a
        // fresh request after housekeeping pruned it (MED-130).
        if Self::operation_is_pruned(&tx, operation_id)? {
            return Err(ApiError::Conflict);
        }

        let link_type: String = tx
            .query_row(
                "SELECT link_type FROM links WHERE name = ?",
                params![link_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .ok_or(ApiError::NotFound)?;

        let current_state: ConnectionState = tx
            .query_row(
                "SELECT state FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| {
                    let state: String = row.get(0)?;
                    Ok(state.parse().map_err(|_| rusqlite::Error::InvalidQuery)?)
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .unwrap_or(ConnectionState::Disconnected);
        let current_profile_id: Option<String> = tx
            .query_row(
                "SELECT COALESCE(profile_id, '') FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .filter(|s| !s.is_empty());
        let event_profile_id = current_profile_id
            .as_deref()
            .and_then(|id| ProfileId::new(id.to_string()).ok());

        let existing: Option<(String, String, String, String)> = tx
            .query_row(
                "SELECT id, status, operation_kind, COALESCE(error, '') FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        if let Some((_id, status, kind, operation_error)) = existing {
            let target: Option<String> = tx
                .query_row(
                    "SELECT target_id FROM operations WHERE id = ?",
                    params![operation_id.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ApiError::Failed)?;
            if target.as_deref() != Some(link_name) {
                return Err(ApiError::Conflict);
            }

            if kind == "connect" && status == "running" {
                if reason != DisconnectReason::Failed {
                    return Err(ApiError::Conflict);
                }
                if Self::defer_wifi_cleanup(&tx, operation_id)? {
                    tx.commit().map_err(|_| ApiError::Failed)?;
                    return Err(ApiError::ServiceUnavailable);
                }
                if vpn::defer_cleanup(&tx, operation_id)? {
                    tx.commit().map_err(|_| ApiError::Failed)?;
                    return Err(ApiError::ServiceUnavailable);
                }
                vpn::release_uninitiated_claim(&tx, operation_id.as_str(), link_name)?;
                let result = self.rollback_connect_failed(
                    &tx,
                    link_name,
                    operation_id,
                    ApiError::Failed,
                    event_profile_id,
                )?;
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(result);
            }

            if kind == "connect"
                && status == "completed"
                && operation_error == "failed"
                && reason == DisconnectReason::Failed
            {
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(ConnectResult {
                    operation_id: operation_id.clone(),
                    state: current_state,
                    changed: false,
                });
            }

            if kind == "disconnect" {
                let payload: String = tx
                    .query_row(
                        "SELECT payload FROM operations WHERE id = ?",
                        params![operation_id.as_str()],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|_| ApiError::Failed)?
                    .unwrap_or_default();
                let stored_reason = serde_json::from_str::<serde_json::Value>(&payload)
                    .ok()
                    .and_then(|value| value.get("reason")?.as_str().map(str::to_string));
                if stored_reason.as_deref() != Some(reason.to_string().as_str()) {
                    return Err(ApiError::Conflict);
                }
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(ConnectResult {
                    operation_id: operation_id.clone(),
                    state: current_state,
                    changed: false,
                });
            }

            return Err(ApiError::Conflict);
        }

        if current_state == ConnectionState::Disconnected {
            if link_type == "wifi" && reason == DisconnectReason::Requested {
                Self::record_wifi_noop(&tx, link_name, operation_id, None)?;
            }
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(ConnectResult {
                operation_id: operation_id.clone(),
                state: ConnectionState::Disconnected,
                changed: false,
            });
        }

        if network::pending_transfer_blocks_interface(&tx, link_name)? {
            return Err(ApiError::Conflict);
        }

        let concurrent: Option<String> = tx
            .query_row(
                "SELECT id FROM operations
                 WHERE target_type = 'link' AND target_id = ? AND status = 'running'
                 AND operation_kind IN ('connect', 'disconnect') AND id != ?",
                params![link_name, operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if concurrent.is_some() {
            return Err(ApiError::Conflict);
        }

        let payload = serde_json::json!({
            "link_name": link_name,
            "reason": reason.to_string(),
        });
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'disconnect', 'link', ?, ?, 'running')",
            params![operation_id.as_str(), link_name, payload.to_string()],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "UPDATE connection_states SET state = 'Disconnected', operation_id = ?, reason = ?, error = NULL, updated_at = datetime('now') WHERE link_name = ?",
            params![operation_id.as_str(), reason.to_string(), link_name],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "UPDATE operations SET status = 'completed', completed_at = datetime('now') WHERE id = ?",
            params![operation_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;
        self.record_event(
            &tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: link_name.to_string(),
                profile_id: event_profile_id,
                state: ConnectionState::Disconnected,
                operation_id: Some(operation_id.clone()),
                reason: Some(reason),
                error: None,
            },
        )?;
        if let Some((profile_id, initiator)) = diagnostics {
            diagnostics::bind(&tx, operation_id, link_name, profile_id, initiator)?;
        }
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(ConnectResult {
            operation_id: operation_id.clone(),
            state: ConnectionState::Disconnected,
            changed: true,
        })
    }

    /// Read-only lookup of an existing operation token: (kind, target_id).
    pub async fn operation_record(&self, operation_id: &OperationId) -> Result<Option<(String, String)>> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT operation_kind, target_id FROM operations WHERE id = ?",
            params![operation_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| ApiError::Failed)
    }

    /// The running connect/disconnect token for a link, if any (for Conflict detail).
    pub async fn active_operation_for_link(&self, link_name: &str) -> Result<Option<OperationId>> {
        let conn = self.conn.lock().await;
        Self::running_link_operation(&conn, link_name)
    }

    fn running_link_operation(conn: &Connection, link_name: &str) -> Result<Option<OperationId>> {
        let id: Option<String> = conn
            .query_row(
                "SELECT id FROM operations
                 WHERE target_type = 'link' AND target_id = ? AND status = 'running'
                 AND operation_kind IN ('connect', 'disconnect')
                 ORDER BY rowid DESC LIMIT 1",
                params![link_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        Ok(id.map(OperationId::from_string))
    }

    /// Legacy read-only provider hint; it neither consumes the token nor reserves the link.
    pub async fn wifi_disconnect_preflight(
        &self,
        link_name: &str,
        operation_id: &OperationId,
    ) -> Result<bool> {
        let conn = self.conn.lock().await;
        let state: String = conn
            .query_row(
                "SELECT COALESCE(c.state, 'Disconnected') FROM links l
                 LEFT JOIN connection_states c ON c.link_name = l.name WHERE l.name = ?",
                params![link_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .ok_or(ApiError::NotFound)?;
        let state: ConnectionState = state.parse().map_err(|_| ApiError::Failed)?;
        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT target_id, operation_kind, payload FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if let Some((target, kind, payload)) = existing {
            if target == link_name
                && kind == "disconnect"
                && serde_json::from_str::<serde_json::Value>(&payload)
                    .is_ok_and(|request| request["reason"] == "requested")
            {
                return Ok(false);
            }
            return Err(ApiError::Conflict);
        }
        if state == ConnectionState::Disconnected {
            return Ok(false);
        }
        if Self::is_intermediate_state(state)
            || Self::running_link_operation(&conn, link_name)?.is_some()
        {
            return Err(ApiError::Conflict);
        }
        Ok(state == ConnectionState::Connected)
    }

    fn wifi_replay(
        tx: &Transaction<'_>,
        link_name: &str,
        operation_id: &OperationId,
        ssid: Option<&str>,
    ) -> WifiResult<bool> {
        // A pruned terminal token must never replay as a fresh operation (MED-130).
        if Self::operation_is_pruned(tx, operation_id)? {
            return Err(WifiRequestError::Conflict(Some(operation_id.clone())));
        }
        let existing = tx
            .query_row(
                "SELECT operation_kind, target_type, target_id, payload, status, error,
                        EXISTS (SELECT 1 FROM links WHERE name = operations.target_id AND link_type = 'wifi')
                 FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((
                    row.get::<_, String>(0)?, row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?, row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?, row.get::<_, Option<String>>(5)?,
                    row.get::<_, bool>(6)?,
                )),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((kind, target_type, target, payload, status, error, wifi)) = existing else {
            return Ok(false);
        };
        let request = serde_json::from_str::<serde_json::Value>(&payload).ok();
        let matches = match ssid {
            Some(ssid) => kind == "connect"
                && request.as_ref().and_then(|v| v["ssid"].as_str()) == Some(ssid),
            None => kind == "disconnect" && wifi
                && request.as_ref().and_then(|v| v["reason"].as_str()) == Some("requested"),
        };
        if target_type != "link" || target != link_name || !matches {
            return Err(WifiRequestError::Conflict(Some(operation_id.clone())));
        }
        if kind == "disconnect" && status == "failed" {
            let failure: ApiError = serde_json::from_str(error.as_deref().ok_or(ApiError::Failed)?)
                .map_err(|_| ApiError::Failed)?;
            return Err(failure.into());
        }
        Ok(true)
    }

    fn wifi_link(tx: &Transaction<'_>, link_name: &str, connect: bool) -> WifiResult<WifiLink> {
        let row = tx
            .query_row(
                "SELECT l.link_type, COALESCE(c.state, l.state), c.ssid, c.operation_id
                 FROM links l LEFT JOIN connection_states c ON c.link_name = l.name
                 WHERE l.name = ?",
                params![link_name],
                |row| {
                    let state: String = row.get(1)?;
                    Ok((row.get::<_, String>(0)?, WifiLink {
                        state: state.parse().map_err(|_| rusqlite::Error::InvalidQuery)?,
                        ssid: row.get(2)?,
                        generation: row.get(3)?,
                    }))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        match row {
            Some((kind, link)) if kind == "wifi" => Ok(link),
            Some(_) if connect => Err(WifiRequestError::Conflict(None)),
            None if connect => Ok(WifiLink {
                state: ConnectionState::Disconnected,
                ssid: None,
                generation: None,
            }),
            _ => Err(ApiError::NotFound.into()),
        }
    }

    fn check_wifi_idle(
        tx: &Transaction<'_>,
        link_name: &str,
        state: ConnectionState,
    ) -> WifiResult<()> {
        let running = Self::running_link_operation(tx, link_name)?;
        if running.is_some() || Self::is_intermediate_state(state) {
            return Err(WifiRequestError::Conflict(running));
        }
        Ok(())
    }

    fn record_wifi_noop(
        tx: &Transaction<'_>,
        link_name: &str,
        operation_id: &OperationId,
        ssid: Option<&str>,
    ) -> Result<()> {
        let (kind, payload) = match ssid {
            Some(ssid) => ("connect", serde_json::json!({"link_name": link_name, "ssid": ssid})),
            None => ("disconnect", serde_json::json!({"link_name": link_name, "reason": "requested"})),
        };
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status, completed_at)
             VALUES (?, ?, 'link', ?, ?, 'completed', datetime('now'))",
            params![operation_id.as_str(), kind, link_name, payload.to_string()],
        ).map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    fn disconnect_target(
        conn: &Connection,
        generation: &str,
        link_name: &str,
    ) -> Result<WifiConnectPayload> {
        conn.query_row(
            "SELECT payload FROM operations WHERE id = ? AND operation_kind = 'connect'
             AND target_type = 'link' AND target_id = ? AND status = 'completed'",
            params![generation, link_name],
            |row| Ok(wifi_connect_payload(&row.get::<_, String>(0)?)?),
        ).map_err(|_| ApiError::Failed)
    }

    fn valid_wifi_path(path: &str) -> bool {
        !path.is_empty() && path != "/" && zbus::OwnedObjectPath::try_from(path).is_ok()
    }

    /// A receipt is only exact evidence when it is a non-root object path the
    /// provider could have produced; empty, root and malformed values are
    /// never evidence (MED-130).
    fn valid_wifi_receipt(receipt: &str) -> bool {
        Self::valid_wifi_path(receipt)
    }

    /// A persisted connect generation may authorize an exact disconnect only
    /// when its target is a structurally unique bus identity: non-empty bus
    /// and UUID, a unique NM owner, paths that parse as object paths and are
    /// not root, and an interface matching the link (MED-130).
    fn valid_wifi_target(link_name: &str, target: &WifiTargetIdentity) -> bool {
        let WifiTargetIdentity {
            bus_id,
            nm_owner,
            device,
            interface,
            profile,
            uuid,
        } = target;
        !bus_id.is_empty()
            && !uuid.is_empty()
            && zbus::names::UniqueName::try_from(nm_owner.as_str()).is_ok()
            && interface == link_name
            && Self::valid_wifi_path(device.as_str())
            && Self::valid_wifi_path(profile.as_str())
    }

    fn refuse_wifi_disconnect(
        tx: &Transaction<'_>,
        link_name: &str,
        operation_id: &OperationId,
    ) -> WifiResult<()> {
        let payload = serde_json::json!({"link_name": link_name, "reason": "requested"});
        let error = serde_json::to_string(&ApiError::ServiceUnavailable)
            .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status, error, completed_at)
             VALUES (?, 'disconnect', 'link', ?, ?, 'failed', ?, datetime('now'))",
            params![operation_id.as_str(), link_name, payload.to_string(), error],
        ).map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    async fn reserve_wifi_disconnect_inner(
        &self,
        link_name: &str,
        operation_id: &OperationId,
        exact: bool,
    ) -> WifiResult<WifiDisconnect> {
        if !valid_interface_name(link_name) {
            return Err(ApiError::InvalidArg.into());
        }
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        if Self::wifi_replay(&tx, link_name, operation_id, None)? {
            return Ok(WifiDisconnect::Replay(operation_id.clone()));
        }
        let link = Self::wifi_link(&tx, link_name, false)?;
        Self::check_wifi_idle(&tx, link_name, link.state)?;
        let action = if link.state == ConnectionState::Disconnected {
            Self::record_wifi_noop(&tx, link_name, operation_id, None)?;
            WifiDisconnect::Noop(operation_id.clone())
        } else {
            let generation = link.generation.ok_or(ApiError::Failed)?;
            // DB and payload failures propagate; they are never cached as a
            // refusal. Only a live generation lacking exact evidence refuses.
            let connect = Self::disconnect_target(&tx, &generation, link_name)?;
            let target_ok =
                connect.target.as_ref().map_or(false, |target| Self::valid_wifi_target(link_name, target));
            let receipt_ok =
                matches!(&connect.receipt, Some(receipt) if Self::valid_wifi_receipt(receipt));
            if exact && (!target_ok || !receipt_ok) {
                Self::refuse_wifi_disconnect(&tx, link_name, operation_id)?;
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Err(WifiRequestError::Api(ApiError::ServiceUnavailable));
            }
            let target = connect.target;
            let receipt = connect.receipt;
            let payload = serde_json::json!({"link_name": link_name, "reason": "requested"});
            // While running, result pins the unique connect token that owns Connected.
            tx.execute(
                "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status, result)
                 VALUES (?, 'disconnect', 'link', ?, ?, 'running', ?)",
                params![operation_id.as_str(), link_name, payload.to_string(), generation],
            ).map_err(|_| ApiError::Failed)?;
            WifiDisconnect::Reserved(WifiDisconnectReservation {
                operation_id: operation_id.clone(),
                link_name: link_name.to_owned(),
                target,
                receipt,
                generation: OperationId::from_string(generation),
            })
        };
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(action)
    }

    pub async fn reserve_wifi_disconnect(
        &self,
        link_name: &str,
        operation_id: &OperationId,
    ) -> WifiResult<WifiDisconnect> {
        self.reserve_wifi_disconnect_inner(link_name, operation_id, false).await
    }

    /// Daemon-facing exact disconnect reservation (MED-130).
    ///
    /// Same signature as [`Self::reserve_wifi_disconnect`], sharing its
    /// transaction, replay and no-op logic. When the persisted connect
    /// generation lacks a target or an exact receipt, the refusal is persisted
    /// as a replayable `ServiceUnavailable` disconnect row: never `running`,
    /// with no event journal entry and no link-state mutation, so a crash
    /// before the daemon observes the refusal cannot strand the token. Legacy
    /// recovery and the old `reserve_wifi_disconnect` API are unchanged and
    /// imply nothing about the safety of pre-existing `running` reservations.
    pub async fn reserve_exact_wifi_disconnect(
        &self,
        link_name: &str,
        operation_id: &OperationId,
    ) -> WifiResult<WifiDisconnect> {
        self.reserve_wifi_disconnect_inner(link_name, operation_id, true).await
    }

    /// For provider reconciliation only, never permission to issue another disconnect.
    pub async fn pending_wifi_disconnects(&self) -> Result<Vec<WifiDisconnectReservation>> {
        let conn = self.conn.lock().await;
        let mut stmt = conn.prepare(
            "SELECT d.id, d.target_id, d.result, c.payload FROM operations d
             JOIN operations c ON c.id = d.result AND c.operation_kind = 'connect'
               AND c.target_type = 'link' AND c.target_id = d.target_id AND c.status = 'completed'
             WHERE d.target_type = 'link' AND d.operation_kind = 'disconnect' AND d.status = 'running'",
        ).map_err(|_| ApiError::Failed)?;
        let rows = stmt.query_map([], |row| {
            let connect = wifi_connect_payload(&row.get::<_, String>(3)?).map_err(|_| rusqlite::Error::InvalidQuery)?;
            Ok(WifiDisconnectReservation {
                operation_id: OperationId::from_string(row.get(0)?),
                link_name: row.get(1)?,
                generation: OperationId::from_string(row.get(2)?),
                target: connect.target,
                receipt: connect.receipt,
            })
        }).map_err(|_| ApiError::Failed)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|_| ApiError::Failed)
    }

    /// A lost reply leaves the reservation exclusive. Only confirmation of
    /// disconnection, not continued connectivity, can settle it afterward.
    pub async fn mark_wifi_disconnect_indeterminate(
        &self,
        reservation: &WifiDisconnectReservation,
    ) -> Result<()> {
        let conn = self.conn.lock().await;
        let changed = conn.execute(
            "UPDATE operations SET error = 'indeterminate'
             WHERE id = ? AND operation_kind = 'disconnect' AND target_type = 'link'
               AND target_id = ? AND status = 'running' AND result = ?",
            params![reservation.operation_id.as_str(), reservation.link_name, reservation.generation.as_str()],
        ).map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    /// Only a definitive response to the original provider call can establish refusal.
    pub async fn finish_wifi_disconnect(
        &self,
        reservation: &WifiDisconnectReservation,
        outcome: Result<()>,
    ) -> std::result::Result<(), WifiReconciliationRequired> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| WifiReconciliationRequired)?;
        let WifiDisconnectReservation { operation_id, link_name, generation, target, receipt } = reservation;
        let stored = Self::disconnect_target(&tx, generation.as_str(), link_name)
            .map_err(|_| WifiReconciliationRequired)?;
        if stored.target.as_ref() != target.as_ref() || stored.receipt.as_deref() != receipt.as_deref() {
            return Err(WifiReconciliationRequired);
        }
        let (status, error) = match outcome {
            Ok(()) => ("completed", None),
            Err(failure) => ("failed", Some(serde_json::to_string(&failure)
                .map_err(|_| WifiReconciliationRequired)?)),
        };
        let changed = tx.execute(
            "UPDATE operations SET status = ?, error = ?, result = NULL, completed_at = datetime('now')
             WHERE id = ? AND operation_kind = 'disconnect' AND target_type = 'link'
               AND target_id = ? AND status = 'running' AND result = ?
               AND (? OR error IS NULL)
               AND EXISTS (SELECT 1 FROM connection_states c JOIN links l ON l.name = c.link_name
                           WHERE c.link_name = operations.target_id AND l.link_type = 'wifi'
                             AND c.state = 'Connected' AND c.operation_id = operations.result)",
            params![status, error, operation_id.as_str(), link_name, generation.as_str(), outcome.is_ok()],
        ).map_err(|_| WifiReconciliationRequired)?;
        if changed != 1 {
            return Err(WifiReconciliationRequired);
        }
        if outcome.is_ok() {
            let changed = tx.execute(
                "UPDATE connection_states SET state = 'Disconnected', operation_id = ?,
                 reason = 'requested', error = NULL, updated_at = datetime('now')
                 WHERE link_name = ? AND state = 'Connected' AND operation_id = ?",
                params![operation_id.as_str(), link_name, generation.as_str()],
            ).map_err(|_| WifiReconciliationRequired)?;
            if changed != 1 {
                return Err(WifiReconciliationRequired);
            }
            self.record_event(
                &tx,
                "ConnectionStateChanged",
                &StateChange {
                    link_name: link_name.to_owned(),
                    profile_id: None,
                    state: ConnectionState::Disconnected,
                    operation_id: Some(operation_id.clone()),
                    reason: Some(DisconnectReason::Requested),
                    error: None,
                },
            ).map_err(|_| WifiReconciliationRequired)?;
        }
        tx.commit().map_err(|_| WifiReconciliationRequired)
    }

    /// Eligible completed Wi-Fi connect generations (MED-130). A generation is
    /// reported only when it is the current `Connected` owner of a Wi-Fi link,
    /// its connect operation is still `completed`, and the persisted target and
    /// exact receipt are structurally admissible. Malformed rows are skipped,
    /// never aborting the walk (one corrupt payload must not suppress unrelated
    /// eligible links). Read-only: it neither consumes a token nor reserves the
    /// link.
    pub async fn connected_wifi_generations(&self) -> Result<Vec<ConnectedWifiGeneration>> {
        let conn = self.conn.lock().await;
        let mut stmt = conn.prepare(
            "SELECT o.id, o.target_id, c.ssid, o.payload
             FROM operations o
             JOIN links l ON l.name = o.target_id
             JOIN connection_states c ON c.link_name = l.name AND c.operation_id = o.id
             WHERE o.operation_kind = 'connect' AND o.target_type = 'link'
               AND o.status = 'completed'
               AND l.link_type = 'wifi'
               AND c.state = 'Connected'",
        ).map_err(|_| ApiError::Failed)?;
        let rows = stmt
            .query_map([], |row| {
                let operation_id: String = row.get(0)?;
                let link_name: String = row.get(1)?;
                let ssid: String = row.get(2)?;
                let payload: String = row.get(3)?;
                Ok((operation_id, link_name, ssid, payload))
            })
            .map_err(|_| ApiError::Failed)?;
        let mut generations = Vec::new();
        for row in rows {
            let (operation_id, link_name, ssid, payload) = match row {
                Ok(row) => row,
                Err(_) => continue, // one corrupt row never aborts unrelated links
            };
            let Some((target, receipt)) = Self::wifi_generation_evidence(&link_name, &ssid, &payload) else {
                continue; // malformed or cross-checking inadmissible evidence: this row only
            };
            generations.push(ConnectedWifiGeneration {
                link_name,
                ssid,
                operation_id: OperationId::from_string(operation_id),
                target,
                receipt,
            });
        }
        Ok(generations)
    }

    /// Decode and validate the persisted evidence for one connect generation
    /// (MED-130). This is the single validated decoder shared by the listing
    /// and the loss commit: the parsed `WifiConnectPayload.link_name` and
    /// `ssid` must equal the joined link name and SSID, and the persisted
    /// target and exact receipt must be present and structurally admissible.
    /// A malformed payload or any mismatch is `None` (inadmissible evidence),
    /// never a hard error.
    fn wifi_generation_evidence(
        link_name: &str,
        ssid: &str,
        payload: &str,
    ) -> Option<(WifiTargetIdentity, String)> {
        let parsed = wifi_connect_payload(payload).ok()?;
        if parsed.link_name != link_name || parsed.ssid != ssid {
            return None; // payload disagrees with the joined link/SSID
        }
        let target = parsed.target?;
        if !Self::valid_wifi_target(link_name, &target) {
            return None;
        }
        let receipt = parsed.receipt?;
        if !Self::valid_wifi_receipt(&receipt) {
            return None;
        }
        Some((target, receipt))
    }

    /// Read the persisted current generation snapshot for a connect operation id
    /// (MED-130). Returns the joined link name, SSID and the decoded, validated
    /// target and receipt, or `None` when the id is unknown, pruned, no longer
    /// the `Connected` Wi-Fi owner, or its persisted evidence is inadmissible
    /// (including a `link_name`/`ssid` payload mismatch). Never aborts the
    /// caller on malformed evidence.
    fn current_wifi_generation(
        conn: &Connection,
        generation: &OperationId,
    ) -> Result<Option<(String, String, WifiTargetIdentity, String)>> {
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT o.target_id, c.ssid, o.payload
                 FROM operations o
                 JOIN links l ON l.name = o.target_id
                 JOIN connection_states c ON c.link_name = l.name AND c.operation_id = o.id
                 WHERE o.id = ? AND o.operation_kind = 'connect' AND o.target_type = 'link'
                   AND o.status = 'completed'
                   AND l.link_type = 'wifi' AND c.state = 'Connected'",
                params![generation.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((link_name, ssid, payload)) = row else {
            return Ok(None);
        };
        match Self::wifi_generation_evidence(&link_name, &ssid, &payload) {
            Some((target, receipt)) => Ok(Some((link_name, ssid, target, receipt))),
            None => Ok(None),
        }
    }

    /// Commit a proven spontaneous Wi-Fi loss for a completed connect
    /// generation (MED-130). The daemon calls this only after provider proof;
    /// this is never permission to dispatch another disconnect.
    ///
    /// The `ConnectedWifiGeneration` argument carries non-optional validated
    /// target and receipt. One immediate transaction re-reads the entire
    /// current persisted snapshot for that generation through the shared
    /// decoder — the completed connect row owning a `Connected` Wi-Fi row, the
    /// payload `link_name`/`ssid` matching the joined link/SSID, and a
    /// structurally admissible target and exact receipt — compares it in full
    /// (SSID and exact target/receipt included) against the argument, confirms
    /// there is no running link operation, then transitions the link to
    /// `Disconnected` with no `operation_id` and no `error`, journals exactly
    /// one tokenless `lost` event (EVENTS.md §§3, 4.2, 5.0) and leaves the
    /// historical connect row untouched. A structurally valid but different
    /// target, receipt or SSID under the same token is stale evidence and
    /// changes nothing. Duplicate, reserved, stale or malformed evidence cannot
    /// change state or write an event. `Ok(true)` means the transition was
    /// committed; `Ok(false)` means the evidence was inadmissible and nothing
    /// changed; `Err` rolls the transaction back atomically.
    pub async fn commit_wifi_loss(&self, generation: &ConnectedWifiGeneration) -> Result<bool> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        let Some((link_name, ssid, target, receipt)) =
            Self::current_wifi_generation(&tx, &generation.operation_id)?
        else {
            // Unknown, pruned, already lost or superseded/inadmissible
            // generation: no change.
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(false);
        };
        if link_name != generation.link_name
            || ssid != generation.ssid
            || target != generation.target
            || receipt != generation.receipt
        {
            // Structurally valid but different link/SSID/target/receipt: stale
            // evidence that must not displace a (possibly different) current
            // generation.
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(false);
        }

        // A running disconnect reservation (or any link operation) keeps
        // ownership of the link; loss evidence must not clobber it.
        if Self::running_link_operation(&tx, &link_name)?.is_some() {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(false);
        }

        let changed = tx
            .execute(
                "UPDATE connection_states SET state = 'Disconnected', operation_id = NULL,
                 reason = 'lost', error = NULL, updated_at = datetime('now')
                 WHERE link_name = ? AND state = 'Connected' AND operation_id = ?",
                params![link_name, generation.operation_id.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(false);
        }

        self.record_event(
            &tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: link_name.clone(),
                profile_id: None,
                state: ConnectionState::Disconnected,
                operation_id: None,
                reason: Some(DisconnectReason::Lost),
                error: None,
            },
        )?;

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(true)
    }

    fn valid_connect_rollback(error: ApiError, allow_conflict: bool) -> bool {
        matches!(
            error,
            ApiError::InvalidArg
                | ApiError::ServiceUnavailable
                | ApiError::AuthRequired
                | ApiError::Failed
        ) || (allow_conflict && error == ApiError::Conflict)
    }

    /// A late broker failure cannot roll back a different or completed operation.
    pub async fn fail_credentials(
        &self,
        link_name: &str,
        operation_id: &OperationId,
        error: ApiError,
    ) -> Result<ConnectResult> {
        if !Self::valid_connect_rollback(error, false) {
            return Err(ApiError::InvalidArg);
        }
        self.fail_connect_in_state(link_name, operation_id, error, true).await
    }

    /// Roll back a running Wi-Fi connect from any intermediate lifecycle state
    /// with a typed error, so post-activation failure cannot stay non-terminal.
    pub async fn fail_connect(
        &self,
        link_name: &str,
        operation_id: &OperationId,
        error: ApiError,
    ) -> Result<ConnectResult> {
        if !Self::valid_connect_rollback(error, true) {
            return Err(ApiError::InvalidArg);
        }
        self.fail_connect_in_state(link_name, operation_id, error, false).await
    }

    async fn fail_connect_in_state(
        &self,
        link_name: &str,
        operation_id: &OperationId,
        error: ApiError,
        preparing_only: bool,
    ) -> Result<ConnectResult> {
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

        let (current_state, current_operation_id, profile): (ConnectionState, Option<String>, Option<String>) = tx
            .query_row(
                "SELECT state, operation_id, profile_id FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| {
                    let state: String = row.get(0)?;
                    Ok((state.parse().map_err(|_| rusqlite::Error::InvalidQuery)?, row.get(1)?, row.get(2)?))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .unwrap_or((ConnectionState::Disconnected, None, None));
        let event_profile_id = profile.map(ProfileId::new).transpose().map_err(|_| ApiError::Failed)?;

        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT status, operation_kind, target_id FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        let (status, kind, target_id) = match existing {
            Some(v) => v,
            None => return Err(ApiError::NotFound),
        };

        // Token belongs to a different target or a non-connect operation.
        if kind != "connect" || target_id != link_name {
            return Err(ApiError::Conflict);
        }

        let state_matches = if preparing_only {
            current_state == ConnectionState::PreparingCredentials
        } else {
            Self::is_intermediate_state(current_state)
        };
        let active = status == "running"
            && current_operation_id.as_deref() == Some(operation_id.as_str())
            && state_matches;
        if !active {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(ConnectResult {
                operation_id: operation_id.clone(),
                state: current_state,
                changed: false,
            });
        }

        if Self::defer_wifi_cleanup(&tx, operation_id)? {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Err(ApiError::ServiceUnavailable);
        }
        if vpn::defer_cleanup(&tx, operation_id)? {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Err(ApiError::ServiceUnavailable);
        }
        vpn::release_uninitiated_claim(&tx, operation_id.as_str(), link_name)?;
        let result =
            self.rollback_connect_failed(&tx, link_name, operation_id, error, event_profile_id)?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(result)
    }

    /// Cancel a live connect, retaining unresolved VPN dispatch for reconciliation.
    pub async fn cancel_operation(&self, operation_id: &OperationId) -> Result<bool> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        let op: Option<(String, String, String, String, Option<String>)> = tx
            .query_row(
                "SELECT id, status, operation_kind, target_id, error FROM operations
                 WHERE id = ?",
                params![operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        let (_op_id, op_status, op_kind, target_id, operation_error) = match op {
            Some(v) => v,
            None => {
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(false);
            }
        };

        if op_status != "running" || op_kind != "connect" {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(false);
        }

        if operation_error.as_deref() == Some("cleanup_pending") {
            let accepted = vpn::record_cancellation(&tx, operation_id)?.is_some();
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(accepted);
        }

        if Self::defer_wifi_cleanup(&tx, operation_id)? {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(false);
        }

        if vpn::record_cancellation(&tx, operation_id)? == Some(true) {
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(true);
        }

        let current_profile_id: Option<String> = tx
            .query_row(
                "SELECT COALESCE(profile_id, '') FROM connection_states WHERE link_name = ?",
                params![target_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .filter(|s| !s.is_empty());

        vpn::release_uninitiated_claim(&tx, operation_id.as_str(), &target_id)?;
        tx.execute(
            "UPDATE operations SET status = 'cancelled', completed_at = datetime('now'), error = 'cancelled' WHERE id = ?",
            params![operation_id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;

        tx.execute(
            "UPDATE connection_states SET state = 'Disconnected', reason = 'cancelled', error = NULL, updated_at = datetime('now') WHERE link_name = ?",
            params![target_id],
        )
        .map_err(|_| ApiError::Failed)?;

        self.record_event(
            &tx,
            "ConnectionStateChanged",
            &StateChange {
                link_name: target_id,
                profile_id: current_profile_id.map(|p| ProfileId::new(p).ok()).flatten(),
                state: ConnectionState::Disconnected,
                operation_id: Some(operation_id.clone()),
                reason: Some(DisconnectReason::Cancelled),
                error: None,
            },
        )?;

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(true)
    }

    /// Drain committed events from the event journal since a given event ID
    /// Returns events in order for daemon to publish on D-Bus
    pub async fn drain_events(&self, since_id: i64) -> Result<Vec<CommittedEvent>> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT id, event_type, payload, operation_id, created_at
                 FROM event_journal
                 WHERE id > ?
                 ORDER BY id ASC",
            )
            .map_err(|_| ApiError::Failed)?;

        let events = stmt
            .query_map(params![since_id], |row| {
                let payload_str: String = row.get(2)?;
                let payload: serde_json::Value =
                    serde_json::from_str(&payload_str).unwrap_or(serde_json::Value::Null);
                Ok(CommittedEvent {
                    id: row.get(0)?,
                    event_type: row.get(1)?,
                    payload,
                    operation_id: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .map_err(|_| ApiError::Failed)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| ApiError::Failed)?;

        Ok(events)
    }

    /// Get the latest event ID from the journal
    pub async fn latest_event_id(&self) -> Result<i64> {
        let conn = self.conn.lock().await;
        let id: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(id), 0) FROM event_journal",
                [],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        Ok(id)
    }

    /// Get current connection state for a link
    /// Returns NotFound if link doesn't exist in connection_states
    /// Returns Failed if state value is corrupt (invalid parse)
    pub async fn get_connection_state(&self, link_name: &str) -> Result<ConnectionState> {
        let conn = self.conn.lock().await;
        let state: Option<String> = conn
            .query_row(
                "SELECT state FROM connection_states WHERE link_name = ?",
                params![link_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;

        let state_str = state.ok_or(ApiError::NotFound)?; // NotFound if link doesn't exist
        state_str.parse().map_err(|_| ApiError::Failed) // Failed if corrupt state value
    }

    /// Record an event in the journal
    fn record_event<T: Serialize + HasOperationId>(
        &self,
        tx: &Transaction,
        event_type: &str,
        payload: &T,
    ) -> Result<()> {
        let payload_str = serde_json::to_string(payload).map_err(|_| ApiError::Failed)?;
        tx.execute(
            "INSERT INTO event_journal (event_type, payload, operation_id)
             VALUES (?, ?, ?)",
            params![event_type, payload_str, payload.get_operation_id()],
        )
        .map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    fn credential_replay(
        tx: &Transaction<'_>,
        operation_id: &OperationId,
        kind: &str,
        id: &CredentialId,
    ) -> Result<bool> {
        if Self::operation_is_pruned(tx, operation_id)? {
            return Err(ApiError::Conflict);
        }
        match tx
            .query_row(
                "SELECT operation_kind = ? AND target_id = ? FROM operations WHERE id = ?",
                params![kind, id.as_str(), operation_id.as_str()],
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
        {
            None => Ok(false),
            Some(true) => Ok(true),
            Some(false) => Err(ApiError::Conflict),
        }
    }

    /// Credential operations
    pub async fn save_credential(
        &self,
        cred: &crate::types::CredentialMetadata,
        operation_id: &OperationId,
    ) -> Result<()> {
        // H7: Validate CredentialId format
        CredentialId::is_valid(cred.id.as_str())
            .then(|| ())
            .ok_or(ApiError::InvalidArg)?;

        let mut conn = self.conn.lock().await;
        let tx = conn.transaction().map_err(|_| ApiError::Failed)?;

        if Self::credential_replay(&tx, operation_id, "import_credential", &cred.id)? {
            return Ok(());
        }

        tx.execute(
            "INSERT INTO credentials (id, kind, subject, issuer, serial, not_before, not_after,
                                     expired, san, eku, has_private_key, is_ca, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
             ON CONFLICT(id) DO UPDATE SET
                 kind = excluded.kind,
                 subject = excluded.subject,
                 issuer = excluded.issuer,
                 serial = excluded.serial,
                 not_before = excluded.not_before,
                 not_after = excluded.not_after,
                 expired = excluded.expired,
                 san = excluded.san,
                 eku = excluded.eku,
                 has_private_key = excluded.has_private_key,
                 is_ca = excluded.is_ca,
                 updated_at = datetime('now')",
            params![
                cred.id.as_str(),
                cred.kind,
                cred.subject,
                cred.issuer,
                cred.serial,
                cred.not_before,
                cred.not_after,
                cred.expired as i64,
                serde_json::to_string(&cred.san).unwrap(),
                serde_json::to_string(&cred.eku).unwrap(),
                cred.has_private_key as i64,
                cred.is_ca as i64,
            ],
        )
        .map_err(|_| ApiError::Failed)?;

        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'import_credential', 'credential', ?, ?, 'completed')",
            params![
                operation_id.as_str(),
                cred.id.as_str(),
                serde_json::to_string(cred).unwrap()
            ],
        )
        .map_err(|_| ApiError::Failed)?;

        self.record_event(
            &tx,
            "CredentialChanged",
            &CredentialChange {
                credential_id: cred.id.clone(),
                change: CredentialChangeType::Imported,
                operation_id: operation_id.clone(),
            },
        )?;

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    pub async fn delete_credential(
        &self,
        id: &CredentialId,
        operation_id: &OperationId,
    ) -> Result<()> {
        // H7: Validate CredentialId format
        CredentialId::is_valid(id.as_str())
            .then(|| ())
            .ok_or(ApiError::InvalidArg)?;

        let mut conn = self.conn.lock().await;
        let tx = conn.transaction().map_err(|_| ApiError::Failed)?;

        if Self::credential_replay(&tx, operation_id, "delete_credential", id)? {
            return Ok(());
        }

        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM credentials WHERE id = ?",
                params![id.as_str()],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .is_some();

        if !exists {
            return Err(ApiError::NotFound);
        }

        tx.execute("DELETE FROM credentials WHERE id = ?", params![id.as_str()])
            .map_err(|_| ApiError::Failed)?;

        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES (?, 'delete_credential', 'credential', ?, '{}', 'completed')",
            params![operation_id.as_str(), id.as_str()],
        )
        .map_err(|_| ApiError::Failed)?;

        self.record_event(
            &tx,
            "CredentialChanged",
            &CredentialChange {
                credential_id: id.clone(),
                change: CredentialChangeType::Deleted,
                operation_id: operation_id.clone(),
            },
        )?;

        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(())
    }

    pub async fn set_trust(
        &self,
        _id: &CredentialId,
        _trusted: bool,
        _operation_id: &OperationId,
    ) -> Result<()> {
        Err(ApiError::NotInstalled)
    }

    fn valid_transition(from: ConnectionState, to: ConnectionState) -> bool {
        use ConnectionState::*;
        match (from, to) {
            (Disconnected, Validating) => true,
            (Validating, PreparingCredentials) => true,
            (Validating, Disconnected) => true,
            (PreparingCredentials, StartingProvider) => true,
            (PreparingCredentials, Disconnected) => true,
            (StartingProvider, Connecting) => true,
            (StartingProvider, Disconnected) => true,
            (Connecting, ApplyingNetworkPolicy) => true,
            (Connecting, Disconnected) => true,
            (ApplyingNetworkPolicy, Connected) => true,
            (ApplyingNetworkPolicy, Disconnected) => true,
            (Connected, Disconnected) => true,
            (Validating, Validating)
            | (PreparingCredentials, PreparingCredentials)
            | (StartingProvider, StartingProvider)
            | (Connecting, Connecting)
            | (ApplyingNetworkPolicy, ApplyingNetworkPolicy)
            | (Connected, Connected) => true,
            (Disconnected, Disconnected) => true, // Idempotent disconnect
            _ => false,
        }
    }
}

/// Trait to extract operation_id from event payloads
trait HasOperationId {
    fn get_operation_id(&self) -> Option<String>;
}

impl HasOperationId for ProfileChange {
    fn get_operation_id(&self) -> Option<String> {
        Some(self.operation_id.as_str().to_string())
    }
}

impl HasOperationId for CredentialChange {
    fn get_operation_id(&self) -> Option<String> {
        Some(self.operation_id.as_str().to_string())
    }
}

impl HasOperationId for PolicyChange {
    fn get_operation_id(&self) -> Option<String> {
        Some(self.operation_id.as_str().to_string())
    }
}

impl HasOperationId for StateChange {
    fn get_operation_id(&self) -> Option<String> {
        self.operation_id.as_ref().map(|o| o.as_str().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    mod network_ownership;
    mod policy;
    mod profile_admission;
    mod trust_journal;
    mod vpn_cancellation;
    mod vpn_diagnostics;
    mod vpn_domain_claims;
    mod vpn_reauthentication;
    mod vpn_resume;
    mod vpn_rollback;
    mod vpn_user_session;

    async fn create_test_manager() -> (StateManager, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap().to_string();
        let manager = StateManager::new(Some(path.clone())).await.unwrap();
        // Keep the tempdir alive - it will be dropped when the tuple is dropped
        (manager, dir)
    }

    fn get_temp_path(dir: &tempfile::TempDir) -> String {
        dir.path().to_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn state_survives_reopen() {
        let (manager, dir) = create_test_manager().await;
        let path = get_temp_path(&dir);

        let profile = Profile {
            id: ProfileId::new("test-vpn".to_string()).unwrap(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let op_id = OperationId::new();

        // First check the profile validation
        if let Err(e) = profile.validate() {
            eprintln!("Profile validation failed: {:?}", e);
        }

        let result = manager.save_profile(&profile, &op_id).await;
        if let Err(e) = &result {
            eprintln!("Error: {:?}", e);
        }
        result.unwrap();

        // Reopen and verify
        drop(manager); // Explicitly drop to close the connection
        let manager2 = StateManager::new(Some(path)).await.unwrap();
        let profile = manager2
            .get_profile(&ProfileId::new("test-vpn".to_string()).unwrap())
            .await
            .unwrap();
        assert_eq!(profile.name, "Test VPN");
        assert_eq!(profile.gateway, "vpn.example.com");
        // No secrets in stored profile
    }

    #[tokio::test]
    async fn valid_credential_id_format() {
        // Test that 64-char hex is valid
        let id = "sha256:".to_string() + &"a".repeat(64);
        assert!(CredentialId::is_valid(&id));

        // Test that 32-char hex is invalid
        let id = "sha256:".to_string() + &"a".repeat(32);
        assert!(!CredentialId::is_valid(&id));
    }

    #[tokio::test]
    async fn operations_are_transactional() {
        let (manager, _dir) = create_test_manager().await;
        let profile = Profile {
            id: ProfileId::new("test-vpn".to_string()).unwrap(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };

        let op_id = OperationId::new();
        manager.save_profile(&profile, &op_id).await.unwrap();

        // Second save with same operation_id is idempotent
        manager.save_profile(&profile, &op_id).await.unwrap();

        // Same operation_id with different profile fails
        let profile2 = Profile {
            id: ProfileId::new("other-vpn".to_string()).unwrap(),
            ..profile.clone()
        };
        let result = manager.save_profile(&profile2, &op_id).await;
        assert!(matches!(result, Err(ApiError::Conflict)));
    }

    #[tokio::test]
    async fn connect_start_and_advance_idempotency() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile since start_connect needs it
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect - Validating
        let result = manager.start_connect("wlan0", &profile_id, &op_id).await;
        if let Err(e) = &result {
            eprintln!("start_connect error: {:?}", e);
        }
        let result = result.unwrap();
        assert_eq!(result.state, ConnectionState::Validating);
        assert_eq!(result.operation_id, op_id);
        assert!(result.changed);

        // Complete the connect operation
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // Now operation is completed - idempotent replay should return changed=false
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(!result.changed);
        assert_eq!(result.state, ConnectionState::Connected);
    }

    #[tokio::test]
    async fn connect_advance_through_lifecycle() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Validating);

        // Advance through each intermediate state
        let states = [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ];

        for state in states {
            let result = manager.advance_state("wlan0", state, &op_id).await.unwrap();
            assert_eq!(result.state, state);
            assert_eq!(result.operation_id, op_id);
            assert_eq!(result.is_terminal, state == ConnectionState::Connected);
        }

        // After Connected, advancing to same state is idempotent
        let result = manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Connected);
        assert_eq!(result.is_terminal, true);
    }

    #[tokio::test]
    async fn concurrent_connect_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        let op1 = OperationId::new();
        let op2 = OperationId::new();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start first connect
        let r1 = manager.start_connect("wlan0", &profile_id, &op1).await;
        assert!(r1.is_ok(), "First connect should succeed");

        // Second connect with different operation_id on same link should conflict
        let r2 = manager.start_connect("wlan0", &profile_id, &op2).await;
        assert!(
            matches!(r2, Err(ApiError::Conflict)),
            "Second connect should conflict, got {:?}",
            r2
        );
    }

    #[tokio::test]
    async fn disconnect_idempotency() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile and link, and connect it
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        manager
            .save_profile(&profile, &OperationId::new())
            .await
            .unwrap();

        // Complete a full connect to Connected state, so link exists and is not running
        let connect_op = OperationId::new();
        manager
            .start_connect("wlan0", &profile_id, &connect_op)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &connect_op)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &connect_op)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &connect_op)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &connect_op)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &connect_op)
            .await
            .unwrap();

        // Now disconnect with a new operation_id - should work since connect is completed
        let result = manager
            .disconnect("wlan0", DisconnectReason::Requested, &op_id)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Disconnected);

        // Replay same operation_id - idempotent
        let result = manager
            .disconnect("wlan0", DisconnectReason::Requested, &op_id)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Disconnected);
    }

    #[tokio::test]
    async fn disconnect_conflict_with_running_connect() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        let op1 = OperationId::new();
        let op2 = OperationId::new();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect
        manager
            .start_connect("wlan0", &profile_id, &op1)
            .await
            .unwrap();

        // Try to disconnect with different operation_id - should conflict
        let result = manager
            .disconnect("wlan0", DisconnectReason::Requested, &op2)
            .await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "Disconnect should conflict with running connect, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn cancel_running_connect() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect (intermediate state)
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();

        // Cancel it
        let accepted = manager.cancel_operation(&op_id).await.unwrap();
        assert!(accepted);

        // State should be Disconnected with cancelled reason
        let state = manager.get_connection_state("wlan0").await.unwrap();
        assert_eq!(state, ConnectionState::Disconnected);

        // Cancel again - idempotent, accepted=false
        let accepted = manager.cancel_operation(&op_id).await.unwrap();
        assert!(!accepted);

        // Cancel unknown operation - accepted=false
        let unknown = OperationId::new();
        let accepted = manager.cancel_operation(&unknown).await.unwrap();
        assert!(!accepted);
    }

    #[tokio::test]
    async fn cancel_completed_operation_returns_false() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Complete a full connect
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // Try to cancel completed operation - should return false, no event
        let accepted = manager.cancel_operation(&op_id).await.unwrap();
        assert!(!accepted);

        // State should remain Connected
        let state = manager.get_connection_state("wlan0").await.unwrap();
        assert_eq!(state, ConnectionState::Connected);
    }

    #[tokio::test]
    async fn cancel_disconnect_operation() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Complete a full connect first
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // Start disconnect with new token
        let disconnect_op = OperationId::new();
        manager
            .disconnect("wlan0", DisconnectReason::Requested, &disconnect_op)
            .await
            .unwrap();

        // Disconnect is terminal, cannot cancel (already completed)
        let accepted = manager.cancel_operation(&disconnect_op).await.unwrap();
        assert!(!accepted);
    }

    #[tokio::test]
    async fn same_operation_id_reused_on_different_object_conflicts() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id1 = ProfileId::new("test-vpn".to_string()).unwrap();
        let profile_id2 = ProfileId::new("other-vpn".to_string()).unwrap();

        // First create profiles
        let profile1 = Profile {
            id: profile_id1.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let profile2 = Profile {
            id: profile_id2.clone(),
            ..profile1.clone()
        };
        let save_op1 = OperationId::new();
        let save_op2 = OperationId::new();
        manager.save_profile(&profile1, &save_op1).await.unwrap();
        manager.save_profile(&profile2, &save_op2).await.unwrap();

        // Use op_id for first profile
        manager
            .start_connect("wlan0", &profile_id1, &op_id)
            .await
            .unwrap();

        // Try to use same op_id for different profile on different link - Conflict
        let result = manager.start_connect("eth0", &profile_id2, &op_id).await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "Same operation_id on different object should conflict, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn duplicate_connected_event_only_once() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Complete a full connect
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // Advance to Connected again (idempotent) - should not create duplicate event
        let result = manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Connected);

        // Drain events - should have exactly one Connected event for this operation
        let events = manager.drain_events(0).await.unwrap();
        let connected_events: Vec<_> = events
            .iter()
            .filter(|e| e.event_type == "ConnectionStateChanged")
            .filter(|e| e.payload.get("state").and_then(|v| v.as_str()) == Some("Connected"))
            .filter(|e| {
                e.payload.get("operation_id").and_then(|v| v.as_str()) == Some(op_id.as_str())
            })
            .collect();
        assert_eq!(
            connected_events.len(),
            1,
            "Should have exactly one Connected event, got {:?}",
            connected_events
        );
    }

    #[tokio::test]
    async fn duplicate_disconnected_event_only_once() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Complete a full connect
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // Disconnect with a NEW operation_id
        let disconnect_op = OperationId::new();
        manager
            .disconnect("wlan0", DisconnectReason::Requested, &disconnect_op)
            .await
            .unwrap();

        // Disconnect again (idempotent) with SAME disconnect operation_id
        manager
            .disconnect("wlan0", DisconnectReason::Requested, &disconnect_op)
            .await
            .unwrap();

        // Drain events - should have exactly one Disconnected event
        let events = manager.drain_events(0).await.unwrap();
        let disconnected_events: Vec<_> = events
            .iter()
            .filter(|e| e.event_type == "ConnectionStateChanged")
            .filter(|e| e.payload.get("state").and_then(|v| v.as_str()) == Some("Disconnected"))
            .filter(|e| {
                e.payload.get("operation_id").and_then(|v| v.as_str())
                    == Some(disconnect_op.as_str())
            })
            .collect();
        assert_eq!(
            disconnected_events.len(),
            1,
            "Should have exactly one Disconnected event, got {:?}",
            disconnected_events
        );
    }

    #[tokio::test]
    async fn event_drain_since_id() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Get initial event ID
        let initial_id = manager.latest_event_id().await.unwrap();

        // Start connect - generates Validating event
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();

        // Drain events since initial
        let events = manager.drain_events(initial_id).await.unwrap();
        assert!(!events.is_empty());
        assert_eq!(events[0].event_type, "ConnectionStateChanged");
        assert_eq!(events[0].payload["state"], "Validating");

        // Advance to next state
        let mid_id = manager.latest_event_id().await.unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();

        // Drain events since mid_id
        let events = manager.drain_events(mid_id).await.unwrap();
        assert!(!events.is_empty());
        assert_eq!(events[0].payload["state"], "PreparingCredentials");
    }

    #[tokio::test]
    async fn profile_without_secrets() {
        let (manager, _dir) = create_test_manager().await;
        let profile = Profile {
            id: ProfileId::new("test-vpn".to_string()).unwrap(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "eap-tls".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: "eap@example.com".to_string(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };

        let op_id = OperationId::new();
        manager.save_profile(&profile, &op_id).await.unwrap();

        let stored = manager.get_profile(&profile.id).await.unwrap();
        // Verify no secret fields exist in stored profile
        let json = serde_json::to_value(&stored).unwrap();
        assert!(json.get("eap_secret").is_none());
        assert!(json.get("password").is_none());
        assert!(json.get("content_b64").is_none());
        // Private key paths not stored
    }

    #[tokio::test]
    async fn link_get_and_list() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect - creates link
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(result.changed);

        // get_link should return the link
        let link = manager.get_link("wlan0").await.unwrap();
        assert_eq!(link.name, "wlan0");
        assert_eq!(link.link_type, "vpn-profile");
        assert_eq!(link.state, ConnectionState::Validating);
        assert!(!link.carrier);
        assert_eq!(link.profile_id, Some(profile_id.clone()));
        assert_eq!(link.provider_id, Some("".to_string()));

        // list_links should contain it
        let links = manager.list_links().await.unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "wlan0");
    }

    #[tokio::test]
    async fn link_unknown_not_found() {
        let (manager, _dir) = create_test_manager().await;
        let result = manager.get_link("nonexistent").await;
        assert!(matches!(result, Err(ApiError::NotFound)));
    }

    #[tokio::test]
    async fn connect_result_changed_detection() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // First start_connect - changed=true
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::Validating);

        // Complete the connect operation
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // Now operation is completed - idempotent replay should return changed=false
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(!result.changed);
        assert_eq!(result.state, ConnectionState::Connected);
    }

    #[tokio::test]
    async fn advance_result_changed_detection() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();

        // First advance - changed=true
        let result = manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::PreparingCredentials);

        // Idempotent replay - changed=false
        let result = manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        assert!(!result.changed);
        assert_eq!(result.state, ConnectionState::PreparingCredentials);
    }

    #[tokio::test]
    async fn save_profile_changed_detection() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };

        // First save - changed=true
        let result = manager.save_profile(&profile, &op_id).await.unwrap();
        assert!(result.changed);

        // Idempotent replay - changed=false
        let result = manager.save_profile(&profile, &op_id).await.unwrap();
        assert!(!result.changed);
    }

    #[tokio::test]
    async fn delete_profile_changed_detection() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // First delete - changed=true
        let result = manager.delete_profile(&profile_id, &op_id).await.unwrap();
        assert!(result.changed);

        // Idempotent replay - changed=false
        let result = manager.delete_profile(&profile_id, &op_id).await.unwrap();
        assert!(!result.changed);
    }

    // B2: start_connect with same token = idempotent; disconnect with same token rolls back only with reason=Failed
    #[tokio::test]
    async fn b2_start_connect_idempotent_disconnect_rolls_back() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect - Validating
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::Validating);

        // Advance to PreparingCredentials
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();

        // start_connect again with SAME token - B2: idempotent replay, NO rollback
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(!result.changed); // Idempotent - no change
        assert_eq!(result.state, ConnectionState::PreparingCredentials);

        // disconnect with SAME token - B2: rolls back running connect to Disconnected(reason=Failed)
        let result = manager
            .disconnect("wlan0", DisconnectReason::Failed, &op_id)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::Disconnected);

        // Verify event has error=Failed for rollback
        let events = manager.drain_events(0).await.unwrap();
        let rollback_event = events.iter().find(|e| {
            e.event_type == "ConnectionStateChanged"
                && e.payload["state"] == "Disconnected"
                && e.payload["operation_id"] == op_id.as_str()
                && e.payload["reason"] == "failed"
        });
        assert!(rollback_event.is_some(), "Should have rollback event");
        let event = rollback_event.unwrap();
        assert_eq!(
            event.payload["error"], "Failed",
            "Rollback event should have error=Failed"
        );
        assert_eq!(
            event.payload["profile_id"],
            profile_id.as_str(),
            "Rollback event should have profile_id"
        );

        // After rollback, new connect with NEW token should work
        let new_op_id = OperationId::new();
        let result = manager
            .start_connect("wlan0", &profile_id, &new_op_id)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::Validating);
    }

    // B2: disconnect with connect token but reason=Requested = Conflict
    #[tokio::test]
    async fn b2_disconnect_connect_token_requested_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();

        // disconnect with connect token but reason=Requested = Conflict
        let result = manager
            .disconnect("wlan0", DisconnectReason::Requested, &op_id)
            .await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "Requested with connect token should Conflict, got {:?}",
            result
        );
    }

    // B2: disconnect with same disconnect token same reason = idempotent
    #[tokio::test]
    async fn b2_disconnect_idempotent_same_token_same_reason() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();

        // First disconnect with Failed
        let result = manager
            .disconnect("wlan0", DisconnectReason::Failed, &op_id)
            .await
            .unwrap();
        assert!(result.changed);

        // Second disconnect with SAME token and SAME reason = idempotent
        let result = manager
            .disconnect("wlan0", DisconnectReason::Failed, &op_id)
            .await
            .unwrap();
        assert!(!result.changed);
        assert_eq!(result.state, ConnectionState::Disconnected);

        // Event should be exactly one
        let events = manager.drain_events(0).await.unwrap();
        let failed_events: Vec<_> = events
            .iter()
            .filter(|e| {
                e.event_type == "ConnectionStateChanged"
                    && e.payload["state"] == "Disconnected"
                    && e.payload["operation_id"] == op_id.as_str()
                    && e.payload["reason"] == "failed"
            })
            .collect();
        assert_eq!(
            failed_events.len(),
            1,
            "Should have exactly one Failed event"
        );
    }

    // B2: disconnect with same disconnect token but different reason = Conflict
    #[tokio::test]
    async fn b2_disconnect_same_token_different_reason_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();

        // First disconnect with Failed
        manager
            .disconnect("wlan0", DisconnectReason::Failed, &op_id)
            .await
            .unwrap();

        // Second disconnect with SAME token but different reason = Conflict
        let result = manager
            .disconnect("wlan0", DisconnectReason::Requested, &op_id)
            .await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "Same token different reason should Conflict, got {:?}",
            result
        );
    }

    // B2: disconnect with completed connect token = Conflict (different method)
    #[tokio::test]
    async fn b2_disconnect_completed_connect_token_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Complete a full connect
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // disconnect with completed connect token = Conflict (different method)
        let result = manager
            .disconnect("wlan0", DisconnectReason::Requested, &op_id)
            .await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "Completed connect token disconnect should Conflict, got {:?}",
            result
        );
    }

    // B3: Reconciliation after reopen - running operations become cancelled
    #[tokio::test]
    async fn reopen_reconciles_running_operations() {
        let (manager, dir) = create_test_manager().await;
        let path = get_temp_path(&dir);
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect - creates running operation
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();

        // Verify running state
        let state = manager.get_connection_state("wlan0").await.unwrap();
        assert_eq!(state, ConnectionState::Validating);

        // Drop manager and reopen - should reconcile
        drop(manager);
        let manager2 = StateManager::new(Some(path)).await.unwrap();

        // Link should be Disconnected with lost reason
        let state = manager2.get_connection_state("wlan0").await.unwrap();
        assert_eq!(state, ConnectionState::Disconnected);

        // Old token should replay and return current state (idempotent)
        let result = manager2
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        assert!(!result.changed); // Old token replay returns current state without change
        assert_eq!(result.state, ConnectionState::Disconnected);

        // New connect with new token should work
        let new_op_id = OperationId::new();
        let result = manager2
            .start_connect("wlan0", &profile_id, &new_op_id)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::Validating);
    }

    // B3: take_recovery_events - one-shot, clears cs.profile_id/operation_id
    #[tokio::test]
    async fn take_recovery_events_one_shot() {
        let (manager, dir) = create_test_manager().await;
        let path = get_temp_path(&dir);
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect - creates running operation
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();

        // Drop manager and reopen - should reconcile and create lost event
        drop(manager);
        let manager2 = StateManager::new(Some(path)).await.unwrap();

        // Verify link is Disconnected with lost reason
        let state = manager2.get_connection_state("wlan0").await.unwrap();
        assert_eq!(state, ConnectionState::Disconnected);

        // VPN recovery must not become a name-only provider disconnect.
        let recovery = manager2.take_recovery_events().await.unwrap();
        assert!(recovery.is_empty());

        // After one-shot, cs.profile_id and cs.operation_id should be cleared
        // GetLink should NOT show the stale profile_id
        let link = manager2.get_link("wlan0").await.unwrap();
        assert_eq!(
            link.profile_id, None,
            "GetLink should not show stale profile_id after recovery"
        );

        // Second call to take_recovery_events should return empty (one-shot)
        let recovery2 = manager2.take_recovery_events().await.unwrap();
        assert_eq!(recovery2.len(), 0, "Second take should be empty (one-shot)");
    }

    // H1: save->delete with same token = Conflict
    #[tokio::test]
    async fn save_delete_same_token_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };

        // Save with token
        manager.save_profile(&profile, &op_id).await.unwrap();

        // Delete with SAME token - H1: should Conflict
        let result = manager.delete_profile(&profile_id, &op_id).await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "save->delete same token should Conflict, got {:?}",
            result
        );
    }

    // H1: Identical save with same token = changed:false
    #[tokio::test]
    async fn identical_save_same_token_changed_false() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };

        // First save - changed=true
        let result = manager.save_profile(&profile, &op_id).await.unwrap();
        assert!(result.changed);

        // Identical save with SAME token - changed:false
        let result = manager.save_profile(&profile, &op_id).await.unwrap();
        assert!(!result.changed);
    }

    // H1: Save with same token, different payload = Conflict
    #[tokio::test]
    async fn save_same_token_different_payload_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile1 = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };

        let mut profile2 = profile1.clone();
        profile2.name = "Test VPN 2".to_string(); // Different payload

        // First save
        manager.save_profile(&profile1, &op_id).await.unwrap();

        // Save different payload with SAME token - Conflict
        let result = manager.save_profile(&profile2, &op_id).await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "save same token different payload should Conflict, got {:?}",
            result
        );
    }

    // M1: Unknown get_connection_state = NotFound without event
    #[tokio::test]
    async fn unknown_get_connection_state_not_found() {
        let (manager, _dir) = create_test_manager().await;
        let result = manager.get_connection_state("nonexistent").await;
        // M1: Returns NotFound for unknown link
        assert!(
            matches!(result, Err(ApiError::NotFound)),
            "Unknown link should return NotFound, got {:?}",
            result
        );
    }

    // M1: Unknown disconnect = NotFound without event
    #[tokio::test]
    async fn unknown_disconnect_not_found() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let result = manager
            .disconnect("nonexistent", DisconnectReason::Requested, &op_id)
            .await;
        // M1: NotFound without event (should not emit event)
        // We can't easily test event emission here, but NotFound is expected
        assert!(
            matches!(result, Err(ApiError::NotFound)),
            "Unknown disconnect should NotFound, got {:?}",
            result
        );
    }

    // M2: start_connect with non-existent profile = NotFound
    #[tokio::test]
    async fn start_connect_nonexistent_profile_not_found() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("nonexistent".to_string()).unwrap();

        let result = manager.start_connect("wlan0", &profile_id, &op_id).await;
        assert!(
            matches!(result, Err(ApiError::NotFound)),
            "start_connect with nonexistent profile should NotFound, got {:?}",
            result
        );
    }

    // H8: Profile::validate rejects control chars in swanctl fields
    #[tokio::test]
    async fn profile_validate_rejects_control_chars() {
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        let valid_ca_id = CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap();
        let valid_cert_id = CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap();

        // Test control char in name
        let mut profile = Profile {
            id: profile_id.clone(),
            name: "Test\nVPN".to_string(), // \n control char
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: valid_cert_id.clone(),
            ca_id: valid_ca_id.clone(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        assert!(profile.validate().is_err());

        // Test control char in gateway
        profile.name = "Test VPN".to_string();
        profile.gateway = "vpn\texample.com".to_string(); // \t is allowed, but \r is not
        profile.gateway = "vpn\r.example.com".to_string(); // \r control char
        assert!(profile.validate().is_err());

        // Test control char in server_id
        profile.gateway = "vpn.example.com".to_string();
        profile.server_id = "server\nid".to_string();
        assert!(profile.validate().is_err());

        // Test control char in auth
        profile.server_id = "vpn.example.com".to_string();
        profile.auth = "cert\n".to_string();
        assert!(profile.validate().is_err());

        // Test control char in local_id
        profile.auth = "cert".to_string();
        profile.local_id = "user\n@example.com".to_string();
        assert!(profile.validate().is_err());

        // Test control char in eap_id
        profile.local_id = "user@example.com".to_string();
        profile.eap_id = "eap\n@example.com".to_string();
        assert!(profile.validate().is_err());

        // Test control char in proposals_ike
        profile.eap_id = String::new();
        profile.proposals_ike = "aes256\n-sha256".to_string();
        assert!(profile.validate().is_err());

        // Test control char in proposals_esp
        profile.proposals_ike = "aes256-sha256-modp2048".to_string();
        profile.proposals_esp = "aes256\n-sha256".to_string();
        assert!(profile.validate().is_err());

        // Test control char in mode
        profile.proposals_esp = "aes256-sha256".to_string();
        profile.mode = "full\n".to_string();
        assert!(profile.validate().is_err());

        // Test control char in dpd_delay
        profile.mode = "full".to_string();
        profile.dpd_delay = "30\ns".to_string();
        assert!(profile.validate().is_err());

        // Test control char in remote_ts
        profile.dpd_delay = "30s".to_string();
        profile.remote_ts = vec!["10.0\n.0.0/8".to_string()];
        assert!(profile.validate().is_err());

        // Test control char in dns
        profile.remote_ts = vec![];
        profile.dns = vec!["8.8\n.8.8".to_string()];
        assert!(profile.validate().is_err());

        // Valid profile should pass
        profile.dns = vec!["8.8.8.8".to_string()];
        assert!(profile.validate().is_ok());
    }

    // H8: Profile::validate rejects invalid ProfileId format
    #[tokio::test]
    async fn profile_validate_rejects_invalid_profile_id() {
        let _invalid_id = ProfileId::new("-invalid".to_string()).unwrap_err(); // starts with -
        let valid_id = ProfileId::new("valid-vpn".to_string()).unwrap();

        // Profile with valid ProfileId should pass (if other fields valid)
        let profile = Profile {
            id: valid_id,
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        assert!(profile.validate().is_ok());
    }

    fn fixture_credential() -> crate::types::CredentialMetadata {
        crate::types::CredentialMetadata {
            id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            kind: "x509".to_string(),
            subject: "CN=test".to_string(),
            issuer: "CN=ca".to_string(),
            serial: "1".to_string(),
            not_before: "2024-01-01".to_string(),
            not_after: "2025-01-01".to_string(),
            expired: false,
            san: vec![],
            eku: vec![],
            has_private_key: false,
            is_ca: false,
        }
    }

    #[tokio::test]
    async fn save_credential_validates_credential_id() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let cred = fixture_credential();
        let result = manager.save_credential(&cred, &op_id).await;
        assert!(result.is_ok());
    }

    // start_connect: after rollback disconnect with same token, start_connect is idempotent (not Conflict)
    // The rollback marks connect as completed with error='failed', not as a disconnect operation
    #[tokio::test]
    async fn start_connect_after_rollback_idempotent() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        // First create a profile
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Start connect first to create the link
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();

        // Now disconnect with same token rolls back the connect
        manager
            .disconnect("wlan0", DisconnectReason::Failed, &op_id)
            .await
            .unwrap();

        // Now start_connect with same token - should be idempotent (not Conflict)
        // The token is still associated with a "connect" operation (completed with error='failed')
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(!result.changed); // Idempotent replay
        assert_eq!(result.state, ConnectionState::Disconnected);
    }

    // start_connect: token connect with different profile_id = Conflict
    #[tokio::test]
    async fn start_connect_token_different_profile_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id1 = ProfileId::new("test-vpn".to_string()).unwrap();
        let profile_id2 = ProfileId::new("other-vpn".to_string()).unwrap();

        // Create two profiles
        let profile1 = Profile {
            id: profile_id1.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let profile2 = Profile {
            id: profile_id2.clone(),
            ..profile1.clone()
        };
        let save_op1 = OperationId::new();
        let save_op2 = OperationId::new();
        manager.save_profile(&profile1, &save_op1).await.unwrap();
        manager.save_profile(&profile2, &save_op2).await.unwrap();

        // Start connect with profile1
        manager
            .start_connect("wlan0", &profile_id1, &op_id)
            .await
            .unwrap();

        // Try start_connect with SAME token but DIFFERENT profile - Conflict
        let result = manager.start_connect("wlan0", &profile_id2, &op_id).await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "Token connect with different profile_id should Conflict, got {:?}",
            result
        );
    }

    // start_connect: Connected state with same profile = success changed:false
    #[tokio::test]
    async fn start_connect_connected_same_profile_idempotent() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();

        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let save_op = OperationId::new();
        manager.save_profile(&profile, &save_op).await.unwrap();

        // Complete full connect
        manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::StartingProvider, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connecting, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::ApplyingNetworkPolicy, &op_id)
            .await
            .unwrap();
        manager
            .advance_state("wlan0", ConnectionState::Connected, &op_id)
            .await
            .unwrap();

        // start_connect with SAME token and SAME profile on Connected = success changed:false
        let result = manager
            .start_connect("wlan0", &profile_id, &op_id)
            .await
            .unwrap();
        assert!(!result.changed); // Semantically identical connect - success without new operation
        assert_eq!(result.state, ConnectionState::Connected);

        // Verify no new event was created
        let events = manager.drain_events(0).await.unwrap();
        let connected_events: Vec<_> = events
            .iter()
            .filter(|e| e.event_type == "ConnectionStateChanged")
            .filter(|e| e.payload["state"] == "Connected")
            .filter(|e| e.payload["operation_id"] == op_id.as_str())
            .collect();
        assert_eq!(
            connected_events.len(),
            1,
            "Should have exactly one Connected event"
        );
    }

    // start_connect: different profile on busy link = Conflict
    #[tokio::test]
    async fn start_connect_different_profile_on_busy_link_conflict() {
        let (manager, _dir) = create_test_manager().await;
        let op_id = OperationId::new();
        let profile_id1 = ProfileId::new("test-vpn".to_string()).unwrap();
        let profile_id2 = ProfileId::new("other-vpn".to_string()).unwrap();

        // Create two profiles
        let profile1 = Profile {
            id: profile_id1.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        let profile2 = Profile {
            id: profile_id2.clone(),
            ..profile1.clone()
        };
        let save_op1 = OperationId::new();
        let save_op2 = OperationId::new();
        manager.save_profile(&profile1, &save_op1).await.unwrap();
        manager.save_profile(&profile2, &save_op2).await.unwrap();

        // Start connect with profile1
        manager
            .start_connect("wlan0", &profile_id1, &op_id)
            .await
            .unwrap();

        // Advance to intermediate state
        manager
            .advance_state("wlan0", ConnectionState::PreparingCredentials, &op_id)
            .await
            .unwrap();

        // Try start_connect with DIFFERENT profile on same busy link = Conflict
        let result = manager.start_connect("wlan0", &profile_id2, &op_id).await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "Different profile on busy link should Conflict, got {:?}",
            result
        );
    }

    async fn wifi_event_count(manager: &StateManager) -> i64 {
        manager.latest_event_id().await.unwrap()
    }

    async fn wifi_connection_events(manager: &StateManager, since_id: i64) -> Vec<CommittedEvent> {
        connection_state_events_since(manager, since_id).await
    }

    async fn wifi_link_row(manager: &StateManager, link_name: &str) -> (String, Option<String>, Option<String>) {
        let conn = manager.conn.lock().await;
        conn.query_row(
            "SELECT link_type, profile_id, ssid FROM links WHERE name = ?",
            params![link_name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
    }

    async fn wifi_connection_row(
        manager: &StateManager,
        link_name: &str,
    ) -> (String, Option<String>, Option<String>, Option<String>) {
        let conn = manager.conn.lock().await;
        conn.query_row(
            "SELECT state, profile_id, operation_id, ssid FROM connection_states WHERE link_name = ?",
            params![link_name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
    }

    fn wifi_event_payload(event: &CommittedEvent) -> serde_json::Map<String, serde_json::Value> {
        event.payload.as_object().unwrap().clone()
    }

    #[tokio::test]
    async fn wifi_connect_start_records_runtime_state_and_single_event() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let ssid = "CafeNetwork";
        let operation_id = OperationId::new();

        let before = wifi_event_count(&manager).await;
        let result = manager.start_wifi_connect(link_name, ssid, &operation_id).await.unwrap();
        assert_eq!(result.operation_id.as_str(), operation_id.as_str());
        assert_eq!(result.state, ConnectionState::Validating);
        assert!(result.changed);

        let (link_type, profile_id, stored_ssid) = wifi_link_row(&manager, link_name).await;
        assert_eq!(link_type, "wifi");
        assert_eq!(profile_id, None);
        assert_eq!(stored_ssid, Some(ssid.to_string()));

        let (state, cs_profile, cs_op, cs_ssid) = wifi_connection_row(&manager, link_name).await;
        assert_eq!(state, "Validating");
        assert_eq!(cs_profile, None);
        assert_eq!(cs_op, Some(operation_id.as_str().to_string()));
        assert_eq!(cs_ssid, Some(ssid.to_string()));

        let profile_count: i64 = {
            let conn = manager.conn.lock().await;
            conn.query_row("SELECT COUNT(*) FROM profiles", [], |row| row.get(0)).unwrap()
        };
        assert_eq!(profile_count, 0);

        let events = wifi_connection_events(&manager, before).await;
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.event_type, "ConnectionStateChanged");
        assert_eq!(event.operation_id.as_deref(), Some(operation_id.as_str()));
        let payload = wifi_event_payload(event);
        assert_eq!(payload.get("link_name").unwrap(), &serde_json::json!(link_name));
        assert_eq!(payload.get("state").unwrap(), &serde_json::json!("Validating"));
        assert_eq!(
            payload.get("operation_id").unwrap(),
            &serde_json::json!(operation_id.as_str())
        );
        assert!(
            !payload.contains_key("profile_id"),
            "Wi-Fi events must not carry a profile_id key"
        );
        assert_eq!(wifi_event_count(&manager).await, before + 1);

        assert_eq!(
            manager.get_connection_state(link_name).await.unwrap(),
            ConnectionState::Validating
        );
        let link = manager.get_link(link_name).await.unwrap();
        assert_eq!(link.link_type, "wifi");
        assert_eq!(link.state, ConnectionState::Validating);
        assert_eq!(link.ssid, Some(ssid.to_string()));
        assert!(link.profile_id.is_none());
        assert!(!link.carrier);
        let listed = manager.list_links().await.unwrap();
        assert!(listed.iter().any(|l| l.name == link_name
            && l.link_type == "wifi"
            && l.state == ConnectionState::Validating
            && l.ssid == Some(ssid.to_string())
            && l.profile_id.is_none()));
    }

    #[tokio::test]
    async fn wifi_connect_same_operation_replay_is_noop() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let ssid = "CafeNetwork";
        let operation_id = OperationId::new();

        manager.start_wifi_connect(link_name, ssid, &operation_id).await.unwrap();
        let events_before = wifi_event_count(&manager).await;

        let replay = manager.start_wifi_connect(link_name, ssid, &operation_id).await.unwrap();
        assert_eq!(replay.operation_id.as_str(), operation_id.as_str());
        assert_eq!(replay.state, ConnectionState::Validating);
        assert!(!replay.changed);

        let operation_count: i64 = {
            let conn = manager.conn.lock().await;
            conn.query_row(
                "SELECT COUNT(*) FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(operation_count, 1);
        assert_eq!(wifi_event_count(&manager).await, events_before);
        let events = wifi_connection_events(&manager, 0).await;
        assert_eq!(events.len(), 1);
    }

    #[tokio::test]
    async fn wifi_connect_same_operation_different_request_conflicts() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let operation_id = OperationId::new();

        manager.start_wifi_connect(link_name, "CafeNetwork", &operation_id).await.unwrap();

        let same_token_different_ssid =
            manager.start_wifi_connect(link_name, "OtherNetwork", &operation_id).await;
        assert!(matches!(same_token_different_ssid, Err(ApiError::Conflict)));

        let same_token_different_link =
            manager.start_wifi_connect("wlan1", "CafeNetwork", &operation_id).await;
        assert!(matches!(same_token_different_link, Err(ApiError::Conflict)));
    }

    #[tokio::test]
    async fn wifi_connect_different_operation_in_transition_conflicts() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let ssid = "CafeNetwork";

        let first = OperationId::new();
        manager.start_wifi_connect(link_name, ssid, &first).await.unwrap();

        let second = OperationId::new();
        assert!(matches!(
            manager.start_wifi_connect(link_name, ssid, &second).await,
            Err(ApiError::Conflict)
        ));
        assert!(matches!(
            manager.start_wifi_connect(link_name, "OtherNetwork", &second).await,
            Err(ApiError::Conflict)
        ));

        manager.advance_state(link_name, ConnectionState::PreparingCredentials, &first).await.unwrap();
        let third = OperationId::new();
        assert!(matches!(
            manager.start_wifi_connect(link_name, ssid, &third).await,
            Err(ApiError::Conflict)
        ));

        assert!(manager.cancel_operation(&first).await.unwrap());
        let fourth = OperationId::new();
        let result = manager.start_wifi_connect(link_name, ssid, &fourth).await.unwrap();
        assert_eq!(result.state, ConnectionState::Validating);
        assert!(result.changed);
    }

    #[tokio::test]
    async fn wifi_connect_another_niti_type_link_conflicts() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";

        {
            let conn = manager.conn.lock().await;
            conn.execute(
                "INSERT INTO links (name, link_type, state, carrier, updated_at) VALUES (?, 'vpn-profile', 'Disconnected', 0, datetime('now'))",
                params![link_name],
            )
            .unwrap();
        }

        assert!(matches!(
            manager.start_wifi_connect(link_name, "CafeNetwork", &OperationId::new()).await,
            Err(ApiError::Conflict)
        ));
        let token = OperationId::new();
        assert_eq!(
            manager.check_wifi_connect(link_name, "CafeNetwork", &token, wifi_deadline()).await.unwrap_err(),
            WifiRequestError::Conflict(None)
        );
        assert_eq!(
            manager.reserve_wifi_disconnect(link_name, &token).await,
            Err(WifiRequestError::Api(ApiError::NotFound))
        );
        assert!(manager.operation_record(&token).await.unwrap().is_none());
    }

    fn wifi_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(60)
    }

    fn wifi_target() -> WifiTargetIdentity {
        WifiTargetIdentity {
            bus_id: "fixture-bus".into(),
            nm_owner: ":1.4".into(),
            device: "/org/freedesktop/NetworkManager/Devices/4".into(),
            interface: "wlan0".into(),
            profile: "/org/freedesktop/NetworkManager/Settings/5".into(),
            uuid: uuid::Uuid::new_v4().to_string(),
        }
    }

    /// A target whose interface matches the passed link, so `valid_wifi_target`
    /// accepts it when connecting that link.
    fn wifi_target_for(link: &str) -> WifiTargetIdentity {
        WifiTargetIdentity {
            interface: link.to_string(),
            ..wifi_target()
        }
    }

    async fn connected_wifi(manager: &StateManager, link: &str) -> OperationId {
        let connect = OperationId::new();
        manager.start_wifi_connect(link, "CafeNetwork", &connect).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state(link, state, &connect).await.unwrap();
        }
        connect
    }

    /// Complete a Wi-Fi connect that recorded an exact activation receipt while
    /// the operation was still running, so the persisted generation carries it.
    /// Targeted so the persisted generation carries a target.
    async fn connected_wifi_with_receipt(manager: &StateManager, link: &str, receipt: &str) -> OperationId {
        targeted_wifi_connect(manager, link, Some(receipt)).await
    }

    async fn targeted_wifi_connect(manager: &StateManager, link: &str, receipt: Option<&str>) -> OperationId {
        let connect = OperationId::new();
        manager.start_wifi_connect_targeted_until(link, "CafeNetwork", &connect, wifi_deadline(), &wifi_target_for(link)).await.unwrap();
        manager.advance_state(link, ConnectionState::PreparingCredentials, &connect).await.unwrap();
        if let Some(receipt) = receipt {
            manager.mark_wifi_connect_receipt(&connect, receipt).await.unwrap();
        }
        for state in [
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state(link, state, &connect).await.unwrap();
        }
        connect
    }

    async fn reserve(manager: &StateManager, token: &OperationId) -> WifiDisconnectReservation {
        let WifiDisconnect::Reserved(reservation) =
            manager.reserve_wifi_disconnect("wlan0", token).await.unwrap()
        else {
            panic!("expected exclusive provider action");
        };
        reservation
    }

    #[tokio::test]
    async fn legacy_wifi_disconnect_preflight_is_read_only_and_replays_requested_tokens() {
        let (manager, _dir) = create_test_manager().await;
        let connect = connected_wifi(&manager, "wlan0").await;
        let token = OperationId::new();
        let before = wifi_event_count(&manager).await;
        assert_eq!(manager.wifi_disconnect_preflight("missing", &connect).await, Err(ApiError::NotFound));
        assert_eq!(manager.wifi_disconnect_preflight("wlan0", &connect).await, Err(ApiError::Conflict));
        assert_eq!(manager.wifi_disconnect_preflight("wlan0", &token).await, Ok(true));
        assert!(manager.operation_record(&token).await.unwrap().is_none());
        let reserved = OperationId::new();
        let reservation = reserve(&manager, &reserved).await;
        assert_eq!(manager.wifi_disconnect_preflight("wlan0", &reserved).await, Ok(false));
        assert_eq!(manager.wifi_disconnect_preflight("wlan0", &token).await, Err(ApiError::Conflict));
        manager.finish_wifi_disconnect(&reservation, Err(ApiError::Failed)).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before);

        manager.disconnect("wlan0", DisconnectReason::Requested, &token).await.unwrap();
        let fresh = OperationId::new();
        assert_eq!(manager.wifi_disconnect_preflight("wlan0", &fresh).await, Ok(false));
        assert!(manager.operation_record(&fresh).await.unwrap().is_none());
        manager.start_wifi_connect("wlan0", "Other", &fresh).await.unwrap();
        assert_eq!(manager.wifi_disconnect_preflight("wlan0", &token).await, Ok(false));
        let other = OperationId::new();
        assert_eq!(manager.wifi_disconnect_preflight("wlan0", &other).await, Err(ApiError::Conflict));
        connected_wifi(&manager, "wlan1").await;
        assert_eq!(manager.wifi_disconnect_preflight("wlan1", &token).await, Err(ApiError::Conflict));
        manager.disconnect("wlan1", DisconnectReason::Lost, &other).await.unwrap();
        assert_eq!(manager.wifi_disconnect_preflight("wlan1", &other).await, Err(ApiError::Conflict));
    }

    #[tokio::test]
    async fn identical_disconnects_only_authorize_one_provider_action_and_event() {
        let (manager, _dir) = create_test_manager().await;
        connected_wifi(&manager, "wlan0").await;
        let before = wifi_event_count(&manager).await;
        let token = OperationId::new();
        let lock = manager.conn.lock().await;
        let first = manager.reserve_wifi_disconnect("wlan0", &token);
        let second = manager.reserve_wifi_disconnect("wlan0", &token);
        tokio::pin!(first, second);
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        drop(lock);
        let (first, second) = tokio::join!(first, second);
        let (WifiDisconnect::Reserved(reservation), WifiDisconnect::Replay(id)) =
            (first.unwrap(), second.unwrap())
        else {
            panic!("expected a single reservation and a replay");
        };
        assert_eq!(id, token);
        assert!(!manager.cancel_operation(&token).await.unwrap());
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before);

        manager.finish_wifi_disconnect(&reservation, Ok(())).await.unwrap();
        assert_eq!(
            manager.finish_wifi_disconnect(&reservation, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Disconnected);
        let events = wifi_connection_events(&manager, before).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation_id.as_deref(), Some(token.as_str()));
        let payload = wifi_event_payload(&events[0]);
        assert_eq!(payload["state"], "Disconnected");
        assert_eq!(payload["reason"], "requested");
        assert!(!payload.contains_key("profile_id"));
    }

    #[tokio::test]
    async fn wifi_conflict_reports_original_token_before_competing_operation() {
        let (manager, _dir) = create_test_manager().await;
        let completed = connected_wifi(&manager, "wlan0").await;
        connected_wifi(&manager, "wlan1").await;
        let token = OperationId::new();
        let reservation = reserve(&manager, &token).await;
        for link in ["wlan1", "missing"] {
            assert_eq!(
                manager.reserve_wifi_disconnect(link, &token).await,
                Err(WifiRequestError::Conflict(Some(token.clone())))
            );
        }
        let other = OperationId::new();
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &other).await,
            Err(WifiRequestError::Conflict(Some(token.clone())))
        );
        assert_eq!(
            manager.check_wifi_connect("wlan0", "CafeNetwork", &other, wifi_deadline()).await.unwrap_err(),
            WifiRequestError::Conflict(Some(token.clone()))
        );
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &completed).await,
            Err(WifiRequestError::Conflict(Some(completed.clone())))
        );
        assert_eq!(
            manager.check_wifi_connect("wlan0", "Other", &completed, wifi_deadline()).await.unwrap_err(),
            WifiRequestError::Conflict(Some(completed.clone()))
        );
        assert!(!manager.check_wifi_connect("wlan0", "CafeNetwork", &completed, wifi_deadline())
            .await.unwrap().unwrap().changed);
        manager.finish_wifi_disconnect(&reservation, Ok(())).await.unwrap();
        manager.start_wifi_connect("wlan0", "Other", &other).await.unwrap();
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &token).await,
            Ok(WifiDisconnect::Replay(token.clone()))
        );
        assert_eq!(
            manager.check_wifi_connect("wlan0", "Other", &token, wifi_deadline()).await.unwrap_err(),
            WifiRequestError::Conflict(Some(token))
        );
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &OperationId::new()).await,
            Err(WifiRequestError::Conflict(Some(other)))
        );
        assert_eq!(manager.get_connection_state("wlan1").await.unwrap(), ConnectionState::Connected);
    }

    #[tokio::test]
    async fn wifi_noop_tokens_survive_reopen_and_do_not_affect_new_connection() {
        let (manager, dir) = create_test_manager().await;
        connected_wifi(&manager, "wlan0").await;
        let noop_connect = OperationId::new();
        assert!(!manager.check_wifi_connect("wlan0", "CafeNetwork", &noop_connect, wifi_deadline())
            .await.unwrap().unwrap().changed);
        let lost = OperationId::new();
        manager.disconnect("wlan0", DisconnectReason::Lost, &lost).await.unwrap();
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &lost).await,
            Err(WifiRequestError::Conflict(Some(lost)))
        );
        let noop = OperationId::new();
        let before = wifi_event_count(&manager).await;
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &noop).await,
            Ok(WifiDisconnect::Noop(noop.clone()))
        );
        assert_eq!(wifi_event_count(&manager).await, before);
        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let replay = manager.start_wifi_connect("wlan0", "CafeNetwork", &noop_connect).await.unwrap();
        assert!(!replay.changed);
        assert_eq!(replay.state, ConnectionState::Disconnected);
        connected_wifi(&manager, "wlan0").await;
        let before = wifi_event_count(&manager).await;
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &noop).await,
            Ok(WifiDisconnect::Replay(noop.clone()))
        );
        assert_eq!(
            manager.check_wifi_connect("wlan0", "CafeNetwork", &noop, wifi_deadline()).await.unwrap_err(),
            WifiRequestError::Conflict(Some(noop))
        );
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before);
    }

    #[tokio::test]
    async fn wifi_disconnect_refusal_replays_error_and_releases_link_without_event() {
        let (manager, _dir) = create_test_manager().await;
        connected_wifi(&manager, "wlan0").await;
        let token = OperationId::new();
        let before = wifi_event_count(&manager).await;
        let reservation = reserve(&manager, &token).await;
        manager.finish_wifi_disconnect(&reservation, Err(ApiError::Conflict)).await.unwrap();
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &token).await,
            Err(WifiRequestError::Conflict(None))
        );
        let _next = reserve(&manager, &OperationId::new()).await;
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before);
    }

    #[tokio::test]
    async fn recovered_inflight_disconnect_cannot_be_failed_by_connected_observation() {
        let (manager, dir) = create_test_manager().await;
        connected_wifi(&manager, "wlan0").await;
        let token = OperationId::new();
        let before = wifi_event_count(&manager).await;
        let _sent = reserve(&manager, &token).await;
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let pending = manager.pending_wifi_disconnects().await.unwrap().pop().unwrap();
        assert_eq!(
            manager.finish_wifi_disconnect(&pending, Err(ApiError::ServiceUnavailable)).await,
            Err(WifiReconciliationRequired)
        );
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &token).await,
            Ok(WifiDisconnect::Replay(token.clone()))
        );
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &OperationId::new()).await,
            Err(WifiRequestError::Conflict(Some(token)))
        );
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before);
        manager.finish_wifi_disconnect(&pending, Ok(())).await.unwrap();
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Disconnected);
        assert_eq!(wifi_event_count(&manager).await, before + 1);
    }

    #[tokio::test]
    async fn wifi_cleanup_without_saved_target_cannot_retire_by_name() {
        let (manager, dir) = create_test_manager().await;
        let token = OperationId::new();
        manager.start_wifi_connect_until("wlan0", "CafeNetwork", &token, wifi_deadline()).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &token).await.unwrap();
        let before = wifi_event_count(&manager).await;
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let cleanup = manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().pop().unwrap();
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        assert_eq!(wifi_event_count(&manager).await, before);
    }

    #[tokio::test]
    async fn wifi_cleanup_cannot_retire_original_device_by_replacement_name() {
        let (manager, dir) = create_test_manager().await;
        let token = OperationId::new();
        let original = wifi_target();
        manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &token, wifi_deadline(), &original,
        ).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &token).await.unwrap();
        let before = wifi_event_count(&manager).await;
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let mut cleanup = manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().pop().unwrap();
        assert_eq!(cleanup.target.as_ref(), Some(&original));
        let replacement = WifiTargetIdentity {
            device: "/org/freedesktop/NetworkManager/Devices/9".into(),
            ..original.clone()
        };
        let renamed = WifiTargetIdentity { interface: "wlan1".into(), ..original.clone() };
        let restarted = WifiTargetIdentity { bus_id: "new-bus".into(), ..original.clone() };
        for observed in [replacement, renamed, restarted] {
            cleanup.target = Some(observed);
            assert_eq!(
                manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await,
                Err(ApiError::Conflict)
            );
        }
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &OperationId::new()).await,
            Err(WifiRequestError::Conflict(Some(token)))
        );
        cleanup.target = Some(original);
        manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before + 1);
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Disconnected);
    }

    #[tokio::test]
    async fn lost_disconnect_reply_keeps_exact_target_exclusive_until_confirmed() {
        let (manager, dir) = create_test_manager().await;
        let connect = OperationId::new();
        let target = wifi_target();
        manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &connect, wifi_deadline(), &target,
        ).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state("wlan0", state, &connect).await.unwrap();
        }
        let before = wifi_event_count(&manager).await;
        let reservation = reserve(&manager, &OperationId::new()).await;
        assert_eq!(reservation.target.as_ref(), Some(&target));
        manager.mark_wifi_disconnect_indeterminate(&reservation).await.unwrap();
        assert_eq!(
            manager.finish_wifi_disconnect(&reservation, Err(ApiError::ServiceUnavailable)).await,
            Err(WifiReconciliationRequired)
        );
        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let mut pending = manager.pending_wifi_disconnects().await.unwrap().pop().unwrap();
        assert_eq!(pending, reservation);
        pending.target.as_mut().unwrap().nm_owner = ":1.8".into();
        assert_eq!(
            manager.finish_wifi_disconnect(&pending, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
        assert_eq!(wifi_event_count(&manager).await, before);
        manager.finish_wifi_disconnect(&reservation, Ok(())).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before + 1);
        assert_eq!(
            manager.mark_wifi_disconnect_indeterminate(&reservation).await,
            Err(ApiError::Conflict)
        );
    }

    #[tokio::test]
    async fn disconnect_reservation_binds_exact_connect_receipt_and_recovery_preserves_it() {
        let (manager, dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/1";
        connected_wifi_with_receipt(&manager, "wlan0", receipt).await;
        let token = OperationId::new();
        let reservation = reserve(&manager, &token).await;
        assert_eq!(reservation.receipt.as_deref(), Some(receipt));

        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let before = wifi_event_count(&manager).await;

        let recovered = manager.pending_wifi_disconnects().await.unwrap().pop().unwrap();
        assert_eq!(recovered.receipt.as_deref(), Some(receipt));
        assert_eq!(recovered, reservation);

        // A completion claiming different evidence than the original generation
        // is stale and must never settle the disconnect.
        let mut wrong_receipt = manager.pending_wifi_disconnects().await.unwrap().pop().unwrap();
        wrong_receipt.receipt = Some("/org/freedesktop/NetworkManager/ActiveConnection/9".to_owned());
        assert_eq!(
            manager.finish_wifi_disconnect(&wrong_receipt, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
        assert_eq!(wifi_event_count(&manager).await, before);

        // Dropping the evidence against an exact original is stale too: missing
        // evidence never authorizes the provider-facing completion.
        let mut missing_receipt = manager.pending_wifi_disconnects().await.unwrap().pop().unwrap();
        missing_receipt.receipt = None;
        assert_eq!(
            manager.finish_wifi_disconnect(&missing_receipt, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
        assert_eq!(wifi_event_count(&manager).await, before);

        // The exact original evidence still completes exactly once.
        manager.finish_wifi_disconnect(&reservation, Ok(())).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before + 1);
        assert_eq!(
            manager.finish_wifi_disconnect(&reservation, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
    }

    #[tokio::test]
    async fn disconnect_completion_rejects_receipt_recorded_after_reservation() {
        let (manager, _dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/1";
        connected_wifi_with_receipt(&manager, "wlan0", receipt).await;
        let reservation = reserve(&manager, &OperationId::new()).await;
        assert_eq!(reservation.receipt.as_deref(), Some(receipt));

        // The persisted generation's evidence changes after the reservation
        // was cut (a different activation object was recorded).
        let conn = manager.conn.lock().await;
        let generation = conn
            .query_row(
                "SELECT result FROM operations WHERE operation_kind = 'disconnect' AND target_id = 'wlan0'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE operations SET payload = json_set(payload, '$.receipt', ?)
             WHERE id = ? AND operation_kind = 'connect'",
            params!["/org/freedesktop/NetworkManager/ActiveConnection/2", generation],
        )
        .unwrap();
        drop(conn);

        assert_eq!(
            manager.finish_wifi_disconnect(&reservation, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
    }

    #[tokio::test]
    async fn legacy_connect_reservation_carries_no_receipt_and_still_completes() {
        let (manager, dir) = create_test_manager().await;
        let connect = connected_wifi(&manager, "wlan0").await;
        let token = OperationId::new();
        // A modern connect persists dispatch and receipt:null; strip both so
        // the reservation binds a genuinely historical generation.
        let removed = manager.conn.lock().await.execute(
            "UPDATE operations SET payload = json_remove(payload, '$.receipt', '$.dispatch')
             WHERE id = ? AND operation_kind = 'connect'",
            params![connect.as_str()],
        ).unwrap();
        assert_eq!(removed, 1);
        let reservation = reserve(&manager, &token).await;
        assert_eq!(reservation.receipt, None);

        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let before = wifi_event_count(&manager).await;

        let recovered = manager.pending_wifi_disconnects().await.unwrap().pop().unwrap();
        assert_eq!(recovered.receipt, None);
        assert_eq!(recovered, reservation);

        // A forged receipt against a legacy generation is stale completion.
        let mut forged = manager.pending_wifi_disconnects().await.unwrap().pop().unwrap();
        forged.receipt = Some("/org/freedesktop/NetworkManager/ActiveConnection/1".to_owned());
        assert_eq!(
            manager.finish_wifi_disconnect(&forged, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
        assert_eq!(wifi_event_count(&manager).await, before);

        // The exact legacy evidence (none) still completes.
        manager.finish_wifi_disconnect(&recovered, Ok(())).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before + 1);
        assert!(manager.pending_wifi_disconnects().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn dispatched_connect_without_receipt_yields_reservation_without_evidence() {
        let (manager, _dir) = create_test_manager().await;
        let connect = OperationId::new();
        manager.start_wifi_connect("wlan0", "CafeNetwork", &connect).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &connect).await.unwrap();
        manager.mark_wifi_connect_dispatched(&connect).await.unwrap();
        for state in [
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state("wlan0", state, &connect).await.unwrap();
        }

        let reservation = reserve(&manager, &OperationId::new()).await;
        assert_eq!(reservation.receipt, None);
        assert_eq!(reservation.target, None);
        manager.finish_wifi_disconnect(&reservation, Ok(())).await.unwrap();
    }

    #[tokio::test]
    async fn exact_disconnect_reserve_refuses_missing_receipt_with_target_and_replays_after_restart() {
        let (manager, dir) = create_test_manager().await;
        // Target present, receipt absent: the exact reservation refuses.
        let connect = targeted_wifi_connect(&manager, "wlan0", None).await;
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        let before = wifi_event_count(&manager).await;

        let token = OperationId::new();
        assert_eq!(
            manager.reserve_exact_wifi_disconnect("wlan0", &token).await,
            Err(WifiRequestError::Api(ApiError::ServiceUnavailable))
        );
        // No running reservation, no event, no link mutation: the refusal is a
        // terminal failed row and the link never becomes busy.
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before);
        assert!(manager.pending_wifi_disconnects().await.unwrap().is_empty());

        // A fresh token on the same link observes the durable refusal through
        // public operation behavior, not a Conflict/ busy signal.
        let fresh = OperationId::new();
        assert_eq!(
            manager.reserve_exact_wifi_disconnect("wlan0", &fresh).await,
            Err(WifiRequestError::Api(ApiError::ServiceUnavailable))
        );
        assert!(manager.pending_wifi_disconnects().await.unwrap().is_empty());
        // The legacy reservation API replays the same persisted refusal.
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &token).await,
            Err(WifiRequestError::Api(ApiError::ServiceUnavailable))
        );
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);

        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let before_restart = wifi_event_count(&manager).await;
        // The same token replays the persisted refusal after restart.
        assert_eq!(
            manager.reserve_exact_wifi_disconnect("wlan0", &token).await,
            Err(WifiRequestError::Api(ApiError::ServiceUnavailable))
        );
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before_restart);
        assert!(manager.pending_wifi_disconnects().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn exact_disconnect_reserve_rejects_malformed_empty_and_root_receipts() {
        // note_wifi_connect_receipt rejects empty and root at write, so the
        // malformed legacy rows are seeded through test-only SQL keyed by the
        // connect id, like the post-reservation receipt drift test. Each case
        // gets a fresh manager so the link is not already Connected.
        for receipt in ["", "/", "/1/", "not-an-object-path", "org.niti.Bad"] {
            let (manager, _dir) = create_test_manager().await;
            let connect = targeted_wifi_connect(&manager, "wlan0", None).await;
            let updated = manager.conn.lock().await.execute(
                "UPDATE operations SET payload = json_set(payload, '$.receipt', ?)
                 WHERE id = ? AND operation_kind = 'connect'",
                params![receipt, connect.as_str()],
            ).unwrap();
            assert_eq!(updated, 1, "receipt {receipt:?} did not seed a legacy row");
            let before = wifi_event_count(&manager).await;
            let token = OperationId::new();
            assert_eq!(
                manager.reserve_exact_wifi_disconnect("wlan0", &token).await,
                Err(WifiRequestError::Api(ApiError::ServiceUnavailable)),
                "receipt {receipt:?} was accepted as exact evidence"
            );
            assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
            assert_eq!(wifi_event_count(&manager).await, before);
            assert!(manager.pending_wifi_disconnects().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn exact_disconnect_reserve_rejects_malformed_persisted_target_identity() {
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/1";
        // Each case perturbs a single persisted target field through test-only
        // SQL keyed by the connect id, like the post-reservation receipt drift
        // test, so the target stays a JSON object (never a JSON string). Each
        // case runs on a fresh manager so the link is not already Connected.
        let cases: &[(&str, &str)] = &[
            ("$.target.bus_id", ""),
            ("$.target.uuid", ""),
            ("$.target.nm_owner", "org.niti.v1"),
            ("$.target.nm_owner", ":bad name"),
            ("$.target.device", "/"),
            ("$.target.profile", "/1/"),
            ("$.target.interface", "wlan1"),
        ];
        for (case, (path, invalid)) in cases.iter().enumerate() {
            let (path, invalid) = (*path, *invalid);
            let (manager, _dir) = create_test_manager().await;
            let connect = targeted_wifi_connect(&manager, "wlan0", Some(receipt)).await;
            let updated = manager
                .conn
                .lock()
                .await
                .execute(
                    "UPDATE operations SET payload = json_set(payload, ?, ?)
                     WHERE id = ? AND operation_kind = 'connect'",
                    params![path, invalid, connect.as_str()],
                )
                .unwrap();
            assert_eq!(updated, 1, "case {case} did not perturb the persisted target field");
            let before = wifi_event_count(&manager).await;
            let token = OperationId::new();
            assert_eq!(
                manager.reserve_exact_wifi_disconnect("wlan0", &token).await,
                Err(WifiRequestError::Api(ApiError::ServiceUnavailable)),
                "case {case} ({path:?} = {invalid:?}) accepted a perturbed persisted target"
            );
            assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
            assert_eq!(wifi_event_count(&manager).await, before);
            assert!(manager.pending_wifi_disconnects().await.unwrap().is_empty());
        }

        // A syntactically valid path such as "/1/trailing" for the device
        // remains evidence and authorizes an exact reservation.
        let (manager, _dir) = create_test_manager().await;
        let connect = targeted_wifi_connect(&manager, "wlan0", Some(receipt)).await;
        let updated = manager
            .conn
            .lock()
            .await
            .execute(
                "UPDATE operations SET payload = json_set(payload, '$.target.device', ?)
                 WHERE id = ? AND operation_kind = 'connect'",
                params!["/1/trailing", connect.as_str()],
            )
            .unwrap();
        assert_eq!(updated, 1);
        let token = OperationId::new();
        assert!(
            manager.reserve_exact_wifi_disconnect("wlan0", &token).await.is_ok(),
            "a syntactically valid target device path was refused"
        );
    }

    #[tokio::test]
    async fn exact_disconnect_reserve_accepts_exact_receipt() {
        let (manager, _dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/1";
        connected_wifi_with_receipt(&manager, "wlan0", receipt).await;
        let token = OperationId::new();
        let before = wifi_event_count(&manager).await;

        let WifiDisconnect::Reserved(reservation) =
            manager.reserve_exact_wifi_disconnect("wlan0", &token).await.unwrap()
        else {
            panic!("expected an exact reservation")
        };
        assert_eq!(reservation.receipt.as_deref(), Some(receipt));
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before);
    }

    #[tokio::test]
    async fn failed_wifi_finish_preserves_exclusion_until_reconciled_after_restart() {
        let (manager, dir) = create_test_manager().await;
        connected_wifi(&manager, "wlan0").await;
        let before = wifi_event_count(&manager).await;
        let token = OperationId::new();
        let reservation = reserve(&manager, &token).await;
        manager.conn.lock().await.execute_batch(
            "CREATE TEMP TRIGGER fail_event BEFORE INSERT ON event_journal
             BEGIN SELECT RAISE(ABORT, 'journal unavailable'); END;",
        ).unwrap();
        assert_eq!(
            manager.finish_wifi_disconnect(&reservation, Ok(())).await,
            Err(WifiReconciliationRequired)
        );
        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &OperationId::new()).await,
            Err(WifiRequestError::Conflict(Some(token)))
        );
        let pending = manager.pending_wifi_disconnects().await.unwrap();
        assert_eq!(pending, vec![reservation]);
        manager.finish_wifi_disconnect(&pending[0], Ok(())).await.unwrap();
        assert!(manager.pending_wifi_disconnects().await.unwrap().is_empty());
        assert_eq!(wifi_event_count(&manager).await, before + 1);
    }

    #[tokio::test]
    async fn wifi_noop_waiting_for_state_lock_cannot_consume_expired_token() {
        let (manager, _dir) = create_test_manager().await;
        connected_wifi(&manager, "wlan0").await;
        let token = OperationId::new();
        let before = wifi_event_count(&manager).await;
        let clock = std::cell::Cell::new(Instant::now());
        let deadline = wifi_deadline();
        let lock = manager.conn.lock().await;
        let queued = manager.check_wifi_connect_with_clock(
            "wlan0", "CafeNetwork", &token, deadline, || clock.get(),
        );
        tokio::pin!(queued);
        assert!(futures::poll!(&mut queued).is_pending());
        clock.set(deadline);
        drop(lock);
        assert_eq!(queued.await.unwrap_err(), WifiRequestError::Api(ApiError::ServiceUnavailable));
        let expired = manager.check_wifi_connect("wlan0", "CafeNetwork", &token, Instant::now()).await;
        assert_eq!(expired.unwrap_err(), WifiRequestError::Api(ApiError::ServiceUnavailable));
        assert!(manager.operation_record(&token).await.unwrap().is_none());
        assert_eq!(wifi_event_count(&manager).await, before);
        assert!(!manager.check_wifi_connect("wlan0", "CafeNetwork", &token, wifi_deadline())
            .await.unwrap().unwrap().changed);
    }

    #[tokio::test]
    async fn wifi_unresolved_activation_survives_restart_until_exact_cleanup() {
        let (manager, dir) = create_test_manager().await;
        let token = OperationId::new();
        manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &token, wifi_deadline(), &wifi_target(),
        ).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &token).await.unwrap();
        let before = wifi_event_count(&manager).await;
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::PreparingCredentials);
        assert_eq!(
            manager.reserve_wifi_disconnect("wlan0", &OperationId::new()).await,
            Err(WifiRequestError::Conflict(Some(token.clone())))
        );
        assert!(!manager.cancel_operation(&token).await.unwrap());
        assert!(matches!(
            manager.advance_state("wlan0", ConnectionState::StartingProvider, &token).await,
            Err(ApiError::ServiceUnavailable)
        ));
        assert!(matches!(
            manager.fail_connect("wlan0", &token, ApiError::Failed).await,
            Err(ApiError::ServiceUnavailable)
        ));
        assert!(matches!(
            manager.disconnect("wlan0", DisconnectReason::Failed, &token).await,
            Err(ApiError::ServiceUnavailable)
        ));
        assert_eq!(
            manager.pending_wifi_cleanups(Instant::now()).await,
            Err(ApiError::ServiceUnavailable)
        );
        let mut pending = manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap();
        assert_eq!(pending.len(), 1);
        let cleanup = pending.pop().unwrap();
        assert_eq!(cleanup.operation_id, token);
        assert_eq!(cleanup.link_name, "wlan0");
        assert_eq!(cleanup.ssid, "CafeNetwork");
        assert_eq!(cleanup.state, ConnectionState::PreparingCredentials);
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, None, Instant::now()).await,
            Err(ApiError::ServiceUnavailable)
        );
        assert_eq!(wifi_event_count(&manager).await, before);
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before);
        manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await.unwrap();
        assert!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().is_empty());
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Disconnected);
        let events = wifi_connection_events(&manager, before).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation_id.as_deref(), Some(token.as_str()));
        assert_eq!(wifi_event_payload(&events[0])["reason"], "lost");
        connected_wifi(&manager, "wlan0").await;
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Connected);
    }

    #[tokio::test]
    async fn wifi_cleanup_exact_receipt_gate_retires_only_on_caller_confirmed_evidence() {
        let (manager, dir) = create_test_manager().await;
        let token = OperationId::new();
        manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &token, wifi_deadline(), &wifi_target(),
        ).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &token).await.unwrap();
        // Reaching StartingProvider persists the dispatch boundary (possibly_dispatched).
        manager.advance_state("wlan0", ConnectionState::StartingProvider, &token).await.unwrap();
        let before = wifi_event_count(&manager).await;
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let mut pending = manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap();
        assert_eq!(pending.len(), 1);
        let cleanup = pending.pop().unwrap();
        assert!(matches!(cleanup.evidence(), WifiDispatch::PossiblyDispatched));
        assert!(!cleanup.evidence_resolves());

        // A possibly-dispatched activation is never retired from passive
        // observation or a caller receipt claim.
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, Some("/org/freedesktop/NetworkManager/ActiveConnection/9"), wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().len(), 1);

        // The pending row survives another restart without an event or release.
        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(
            manager.get_connection_state("wlan0").await.unwrap(),
            ConnectionState::StartingProvider
        );
        assert_eq!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().len(), 1);
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().len(), 1);

        // A foreign identical activation A ending cannot prove delayed B ended.
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, Some("/org/freedesktop/NetworkManager/ActiveConnection/7"), wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().len(), 1);

        // The broker Run returned the exact activation path: persist it. This
        // upgrades the persisted boundary to Exact.
        manager.mark_wifi_connect_receipt(&token, "/org/freedesktop/NetworkManager/ActiveConnection/1").await.unwrap();
        let (dispatch, receipt) = StateManager::wifi_dispatch_state(
            &manager.conn.lock().await.query_row(
                "SELECT payload FROM operations WHERE id = ?",
                params![token.as_str()],
                |row| row.get::<_, String>(0),
            ).unwrap(),
        );
        assert_eq!(dispatch.as_deref(), Some("exact"));
        assert_eq!(receipt.as_deref(), Some("/org/freedesktop/NetworkManager/ActiveConnection/1"));

        // Wrong caller-confirmed evidence still refuses.
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, Some("/org/freedesktop/NetworkManager/ActiveConnection/9"), wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        assert_eq!(wifi_event_count(&manager).await, before);

        // Caller-confirmed exact receipt (provider terminal observation) retires.
        manager.finish_wifi_cleanup(&cleanup, Some("/org/freedesktop/NetworkManager/ActiveConnection/1"), wifi_deadline()).await.unwrap();
        assert!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().is_empty());
        assert_eq!(wifi_event_count(&manager).await, before + 1);
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Disconnected);

        // Idempotent terminal commit: a retry after a failed SQLite commit
        // returns Ok without repeating anything or looping the recovery worker.
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, Some("/org/freedesktop/NetworkManager/ActiveConnection/1"), wifi_deadline()).await,
            Ok(())
        );
        assert_eq!(wifi_event_count(&manager).await, before + 1);
    }

    #[tokio::test]
    async fn wifi_cleanup_not_dispatched_refuses_receipt_claim_and_retries() {
        let (manager, dir) = create_test_manager().await;
        let token = OperationId::new();
        manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &token, wifi_deadline(), &wifi_target(),
        ).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &token).await.unwrap();
        let before = wifi_event_count(&manager).await;
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        let cleanup = manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().pop().unwrap();
        assert!(matches!(cleanup.evidence(), WifiDispatch::NotDispatched));
        assert!(cleanup.evidence_resolves());
        // A receipt claim contradicts the not-dispatched marker: record the
        // receipt through mark_wifi_connect_receipt first (upgrades marker).
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, Some("/org/freedesktop/NetworkManager/ActiveConnection/1"), wifi_deadline()).await,
            Err(ApiError::Conflict)
        );
        manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await.unwrap();
        assert!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().is_empty());
        // Retry after the terminal commit is a no-op.
        assert_eq!(
            manager.finish_wifi_cleanup(&cleanup, None, wifi_deadline()).await,
            Ok(())
        );
        assert_eq!(wifi_event_count(&manager).await, before + 1);
    }

    #[tokio::test]
    async fn pruned_terminal_tokens_refuse_replay_in_connect_and_disconnect() {
        let (manager, _dir) = create_test_manager().await;
        let token = connected_wifi(&manager, "wlan0").await;
        let other = OperationId::new();
        assert_eq!(manager.prune_terminal_operations("9999-01-01T00:00:00Z").await.unwrap(), 0);
        // Disconnect retires the link's generation so pruning may tombstone it.
        manager.disconnect("wlan0", DisconnectReason::Requested, &OperationId::new()).await.unwrap();
        assert_eq!(manager.prune_terminal_operations("9999-01-01T00:00:00Z").await.unwrap(), 1);
        let pruned: bool = manager.conn.lock().await.query_row(
            "SELECT status = 'pruned' FROM operations WHERE id = ?",
            params![token.as_str()],
            |row| row.get(0),
        ).unwrap();
        assert!(pruned);

        // Replaying the pruned connect token as a fresh connect is refused.
        let replay = manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &token, wifi_deadline(), &wifi_target(),
        ).await;
        assert!(matches!(replay, Err(WifiRequestError::Conflict(Some(t))) if t == token));
        let connect = manager.start_connect(
            "wlan0", &ProfileId::new("pruned-profile".to_string()).unwrap(), &token,
        ).await;
        assert!(matches!(connect, Err(ApiError::Conflict)));
        // Replaying the pruned token as a disconnect is refused.
        let disconnect_result = manager.disconnect("wlan0", DisconnectReason::Requested, &token).await;
        assert!(matches!(disconnect_result, Err(ApiError::Conflict)));

        // A genuinely fresh token still works on its own.
        manager.start_wifi_connect("wlan0", "CafeNetwork", &other).await.unwrap();
    }

    #[tokio::test]
    async fn wifi_fail_connect_keeps_unresolved_activation_durable() {
        let (manager, _dir) = create_test_manager().await;
        let token = OperationId::new();
        manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &token, wifi_deadline(), &wifi_target(),
        ).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &token).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::StartingProvider, &token).await.unwrap();
        // Activation may have reached the provider: a broker failure must not
        // retire the row as clean; it stays durable as cleanup_pending.
        assert!(matches!(
            manager.fail_connect("wlan0", &token, ApiError::Failed).await,
            Err(ApiError::ServiceUnavailable)
        ));
        let row = manager.conn.lock().await.query_row(
            "SELECT status, error FROM operations WHERE id = ?",
            params![token.as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        ).unwrap();
        assert_eq!(row.0, "running");
        assert_eq!(row.1.as_deref(), Some("cleanup_pending"));
        assert_eq!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().len(), 1);
        // Not-dispatched activations may still be retired as failures.
        let clean = OperationId::new();
        manager.start_wifi_connect_targeted_until(
            "wlan1", "CafeNetwork", &clean, wifi_deadline(),
            &WifiTargetIdentity { interface: "wlan1".into(), ..wifi_target() },
        ).await.unwrap();
        manager.fail_connect("wlan1", &clean, ApiError::Failed).await.unwrap();
        let error: String = manager.conn.lock().await.query_row(
            "SELECT error FROM operations WHERE id = ?",
            params![clean.as_str()],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(error, "failed");
    }

    #[tokio::test]
    async fn cancel_refuses_to_retire_possibly_dispatched_wifi_activation() {
        let (manager, _dir) = create_test_manager().await;
        let token = OperationId::new();
        manager.start_wifi_connect_targeted_until(
            "wlan0", "CafeNetwork", &token, wifi_deadline(), &wifi_target(),
        ).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &token).await.unwrap();
        manager.advance_state("wlan0", ConnectionState::StartingProvider, &token).await.unwrap();
        // Cancellation cannot clear a possibly-dispatched activation: the row
        // stays durable as cleanup_pending for exact-evidence recovery.
        assert!(!manager.cancel_operation(&token).await.unwrap());
        let row = manager.conn.lock().await.query_row(
            "SELECT status, error FROM operations WHERE id = ?",
            params![token.as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        ).unwrap();
        assert_eq!(row.0, "running");
        assert_eq!(row.1.as_deref(), Some("cleanup_pending"));
        assert_eq!(manager.pending_wifi_cleanups(wifi_deadline()).await.unwrap().len(), 1);

        // Not-dispatched activations are still cancellable.
        let clean = OperationId::new();
        manager.start_wifi_connect_targeted_until(
            "wlan1", "CafeNetwork", &clean, wifi_deadline(),
            &WifiTargetIdentity { interface: "wlan1".into(), ..wifi_target() },
        ).await.unwrap();
        assert!(manager.cancel_operation(&clean).await.unwrap());
    }

    #[tokio::test]
    async fn wifi_expiry_in_state_queue_or_before_commit_rolls_back_connected_and_event() {
        use std::cell::Cell;
        let (manager, _dir) = create_test_manager().await;
        let token = OperationId::new();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let target = wifi_target();
        manager.start_wifi_connect_targeted_until("wlan0", "CafeNetwork", &token, deadline, &target)
            .await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
        ] {
            manager.advance_state("wlan0", state, &token).await.unwrap();
        }
        let before = wifi_event_count(&manager).await;
        let lock = manager.conn.lock().await;
        let clock = Cell::new(Instant::now());
        let queued = manager.advance_with_clock("wlan0", ConnectionState::Connected, &token, || clock.get());
        tokio::pin!(queued);
        assert!(futures::poll!(&mut queued).is_pending());
        clock.set(deadline);
        drop(lock);
        assert!(matches!(queued.await, Err(ApiError::ServiceUnavailable)));
        clock.set(deadline - std::time::Duration::from_nanos(1));
        let commit = manager.advance_with_clock("wlan0", ConnectionState::Connected, &token,
            || clock.replace(deadline)).await;
        assert!(matches!(commit, Err(ApiError::ServiceUnavailable)));
        assert_eq!(wifi_event_count(&manager).await, before);
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::ApplyingNetworkPolicy);
        assert!(!manager.cancel_operation(&token).await.unwrap());
        manager.finish_wifi_rollback(&token, &target, None, ApiError::Cancelled).await.unwrap();
        assert!(!manager.advance_state("wlan0", ConnectionState::Connected, &token).await.unwrap().changed);
        assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::Disconnected);
    }

    #[tokio::test]
    async fn wifi_connect_completed_same_ssid_is_success_without_new_operation() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let ssid = "CafeNetwork";

        let connect = OperationId::new();
        manager.start_wifi_connect(link_name, ssid, &connect).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state(link_name, state, &connect).await.unwrap();
        }

        let events_before = wifi_event_count(&manager).await;
        let replay_operation = OperationId::new();
        let result = manager
            .start_wifi_connect(link_name, ssid, &replay_operation)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Connected);
        assert!(!result.changed);

        assert!(matches!(
            manager.start_wifi_connect("wlan1", ssid, &replay_operation).await,
            Err(ApiError::Conflict)
        ));
        assert!(!manager.cancel_operation(&replay_operation).await.unwrap());
        assert_eq!(wifi_event_count(&manager).await, events_before);

        let replay = manager.start_wifi_connect(link_name, ssid, &connect).await.unwrap();
        assert_eq!(replay.operation_id.as_str(), connect.as_str());
        assert_eq!(replay.state, ConnectionState::Connected);
        assert!(!replay.changed);
    }

    #[tokio::test]
    async fn wifi_connect_completed_different_ssid_conflicts() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";

        let connect = OperationId::new();
        manager.start_wifi_connect(link_name, "CafeNetwork", &connect).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state(link_name, state, &connect).await.unwrap();
        }

        assert!(matches!(
            manager.start_wifi_connect(link_name, "OtherNetwork", &OperationId::new()).await,
            Err(ApiError::Conflict)
        ));
    }

    #[tokio::test]
    async fn wifi_connect_after_disconnect_can_switch_ssid() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";

        let first = OperationId::new();
        manager.start_wifi_connect(link_name, "CafeNetwork", &first).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state(link_name, state, &first).await.unwrap();
        }
        let disconnect = OperationId::new();
        manager
            .disconnect(link_name, DisconnectReason::Requested, &disconnect)
            .await
            .unwrap();

        // A typo can be corrected and another SSID is a fresh operation on the free interface.
        let second = OperationId::new();
        let result = manager.start_wifi_connect(link_name, "HomeNetwork", &second).await.unwrap();
        assert_eq!(result.state, ConnectionState::Validating);
        assert!(result.changed);
        let (_, _, stored_ssid) = wifi_link_row(&manager, link_name).await;
        assert_eq!(stored_ssid, Some("HomeNetwork".to_string()));
        let (state, cs_profile, cs_op, cs_ssid) = wifi_connection_row(&manager, link_name).await;
        assert_eq!(state, "Validating");
        assert_eq!(cs_profile, None);
        assert_eq!(cs_op, Some(second.as_str().to_string()));
        assert_eq!(cs_ssid, Some("HomeNetwork".to_string()));
    }

    #[tokio::test]
    async fn wifi_connect_rejects_invalid_interface_names() {
        let (manager, _dir) = create_test_manager().await;
        for link_name in ["../x", "a/b", "a:b", "a b", ".", "..", "a\0b", &"i".repeat(16)] {
            assert!(
                matches!(
                    manager.start_wifi_connect(link_name, "CafeNetwork", &OperationId::new()).await,
                    Err(ApiError::InvalidArg)
                ),
                "interface name {link_name:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn vpn_connect_rejects_a_wifi_link() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let wifi = OperationId::new();
        manager.start_wifi_connect("wlan0", "CafeNetwork", &wifi).await.unwrap();
        assert!(manager.cancel_operation(&wifi).await.unwrap());

        let vpn = OperationId::new();
        assert!(matches!(
            manager.start_connect("wlan0", &profile_id, &vpn).await,
            Err(ApiError::Conflict)
        ));
        let link = manager.get_link("wlan0").await.unwrap();
        assert_eq!(link.link_type, "wifi");
        assert!(link.profile_id.is_none());
    }

    #[tokio::test]
    async fn migration_002_adds_ssid_to_an_existing_v1_database() {
        let dir = tempdir().unwrap();
        let path = dir.path();
        let db_path = path.join(DEFAULT_DB_NAME);
        {
            let mut conn = Connection::open(&db_path).unwrap();
            conn.execute("PRAGMA foreign_keys = ON", []).unwrap();
            let tx = conn.transaction().unwrap();
            StateManager::migration_001_initial(&tx).unwrap();
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (1, datetime('now'))",
                [],
            )
            .unwrap();
            for table in ["links", "connection_states"] {
                tx.execute(&format!("ALTER TABLE {table} DROP COLUMN ssid"), [])
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        let manager = StateManager::new(Some(path.to_str().unwrap().to_string())).await.unwrap();
        let version: i32 = {
            let conn = manager.conn.lock().await;
            conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(version, SCHEMA_VERSION);
        manager.start_wifi_connect("wlan0", "CafeNetwork", &OperationId::new()).await.unwrap();
        let (_, _, ssid) = wifi_link_row(&manager, "wlan0").await;
        assert_eq!(ssid, Some("CafeNetwork".to_string()));
    }

    #[tokio::test]
    async fn wifi_running_operation_reconciles_as_lost_on_reopen() {
        assert_legacy_wifi_recovery(false).await;
    }

    #[tokio::test]
    async fn legacy_wifi_preparing_credentials_does_not_require_staged_cleanup_on_restart() {
        assert_legacy_wifi_recovery(true).await;
    }

    async fn assert_legacy_wifi_recovery(preparing: bool) {
        let (manager, dir) = create_test_manager().await;
        let path = get_temp_path(&dir);
        let op = OperationId::new();
        manager.start_wifi_connect("wlan0", "CafeNetwork", &op).await.unwrap();
        if preparing {
            manager.advance_state("wlan0", ConnectionState::PreparingCredentials, &op).await.unwrap();
        }
        let events_before = wifi_event_count(&manager).await;
        drop(manager);
        let manager2 = StateManager::new(Some(path)).await.unwrap();

        assert!(manager2.pending_wifi_cleanups(wifi_deadline()).await.unwrap().is_empty());
        assert_eq!(
            manager2.get_connection_state("wlan0").await.unwrap(),
            ConnectionState::Disconnected
        );
        let events = connection_state_events_since(&manager2, events_before).await;
        assert_eq!(events.len(), 1);
        let payload = wifi_event_payload(&events[0]);
        assert_eq!(payload.get("reason").unwrap(), &serde_json::json!("lost"));
        assert!(!payload.contains_key("profile_id"));
        assert_eq!(payload.get("operation_id").unwrap(), &serde_json::json!(op.as_str()));

        // The interface is free after recovery: a new SSID connects.
        let next = OperationId::new();
        let result = manager2.start_wifi_connect("wlan0", "OtherNetwork", &next).await.unwrap();
        assert_eq!(result.state, ConnectionState::Validating);
        assert!(result.changed);
    }

    #[tokio::test]
    async fn wifi_connect_rejects_invalid_args_accepts_long_ssid() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let operation_id = OperationId::new();

        assert!(matches!(
            manager.start_wifi_connect(link_name, "", &operation_id).await,
            Err(ApiError::InvalidArg)
        ));
        assert!(matches!(
            manager.start_wifi_connect(link_name, "Cafe\0Network", &operation_id).await,
            Err(ApiError::InvalidArg)
        ));
        assert!(matches!(
            manager.start_wifi_connect("", "CafeNetwork", &operation_id).await,
            Err(ApiError::InvalidArg)
        ));

        let long_ssid = "a".repeat(33);
        let result = manager.start_wifi_connect(link_name, &long_ssid, &OperationId::new()).await;
        assert!(result.is_ok(), "unexpected error: {:?}", result.err());

        let empty_link_row: i64 = {
            let conn = manager.conn.lock().await;
            conn.query_row("SELECT COUNT(*) FROM links WHERE name = ''", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(empty_link_row, 0);
    }

    #[tokio::test]
    async fn wifi_connect_transition_advances_single_event_no_profile_id() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let ssid = "CafeNetwork";
        let operation_id = OperationId::new();

        let mut last_event_id = wifi_event_count(&manager).await;
        manager.start_wifi_connect(link_name, ssid, &operation_id).await.unwrap();

        let events = wifi_connection_events(&manager, last_event_id).await;
        assert_eq!(events.len(), 1);
        let payload = wifi_event_payload(&events[0]);
        assert_eq!(payload.get("state").unwrap(), &serde_json::json!("Validating"));
        assert!(!payload.contains_key("profile_id"));
        assert_eq!(events[0].operation_id.as_deref(), Some(operation_id.as_str()));
        last_event_id = wifi_event_count(&manager).await;

        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            let result = manager.advance_state(link_name, state, &operation_id).await.unwrap();
            assert_eq!(result.state, state);
            assert!(result.changed);
            let step_events = wifi_connection_events(&manager, last_event_id).await;
            assert_eq!(step_events.len(), 1, "expected exactly one event for {state:?}");
            let step_payload = wifi_event_payload(&step_events[0]);
            assert_eq!(step_payload.get("state").unwrap(), &serde_json::json!(state.to_string()));
            assert!(
                !step_payload.contains_key("profile_id"),
                "Wi-Fi events must not carry a profile_id key"
            );
            assert_eq!(
                step_events[0].operation_id.as_deref(),
                Some(operation_id.as_str())
            );
            last_event_id = wifi_event_count(&manager).await;
        }

        assert_eq!(
            manager.get_connection_state(link_name).await.unwrap(),
            ConnectionState::Connected
        );
    }

    #[tokio::test]
    async fn wifi_disconnect_noop_cancel_single_events_no_profile_id() {
        let (manager, _dir) = create_test_manager().await;
        let link_name = "wlan0";
        let ssid = "CafeNetwork";

        let connect = OperationId::new();
        manager.start_wifi_connect(link_name, ssid, &connect).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state(link_name, state, &connect).await.unwrap();
        }
        assert_eq!(
            manager.get_connection_state(link_name).await.unwrap(),
            ConnectionState::Connected
        );

        // Disconnect works for a Wi-Fi link (profile_id NULL): one event, no profile_id key.
        let events_before = wifi_event_count(&manager).await;
        let disconnect = OperationId::new();
        let result = manager
            .disconnect(link_name, DisconnectReason::Requested, &disconnect)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Disconnected);
        assert!(result.changed);
        let events = wifi_connection_events(&manager, events_before).await;
        assert_eq!(events.len(), 1);
        let payload = wifi_event_payload(&events[0]);
        assert_eq!(payload.get("state").unwrap(), &serde_json::json!("Disconnected"));
        assert_eq!(payload.get("reason").unwrap(), &serde_json::json!("requested"));
        assert!(!payload.contains_key("profile_id"));
        assert_eq!(events[0].operation_id.as_deref(), Some(disconnect.as_str()));
        assert_eq!(
            manager.get_connection_state(link_name).await.unwrap(),
            ConnectionState::Disconnected
        );
        let events_before = wifi_event_count(&manager).await;

        // Repeated disconnect on Disconnected is an idempotent no-op: success, no new event.
        let second_disconnect = OperationId::new();
        let result = manager
            .disconnect(link_name, DisconnectReason::Requested, &second_disconnect)
            .await
            .unwrap();
        assert_eq!(result.state, ConnectionState::Disconnected);
        assert!(!result.changed);
        assert_eq!(wifi_event_count(&manager).await, events_before);
        assert!(wifi_connection_events(&manager, events_before).await.is_empty());

        // Cancel of the completed connect token: accepted=false, no event.
        assert!(!manager.cancel_operation(&connect).await.unwrap());
        assert_eq!(wifi_event_count(&manager).await, events_before);

        // Cancel of a running Wi-Fi connect: accepted=true, exactly one cancelled event.
        let running = OperationId::new();
        manager.start_wifi_connect(link_name, ssid, &running).await.unwrap();
        assert_eq!(
            manager.get_connection_state(link_name).await.unwrap(),
            ConnectionState::Validating
        );
        let cancel_events_before = wifi_event_count(&manager).await;
        assert!(manager.cancel_operation(&running).await.unwrap());
        let cancel_events = wifi_connection_events(&manager, cancel_events_before).await;
        assert_eq!(cancel_events.len(), 1);
        let cancel_payload = wifi_event_payload(&cancel_events[0]);
        assert_eq!(cancel_payload.get("state").unwrap(), &serde_json::json!("Disconnected"));
        assert_eq!(cancel_payload.get("reason").unwrap(), &serde_json::json!("cancelled"));
        assert!(!cancel_payload.contains_key("profile_id"));
        assert_eq!(cancel_events[0].operation_id.as_deref(), Some(running.as_str()));
        assert_eq!(
            manager.get_connection_state(link_name).await.unwrap(),
            ConnectionState::Disconnected
        );
        // Idempotent cancel: no second event; {accepted:false} is not an error (EVENTS §5.2).
        assert!(!manager.cancel_operation(&running).await.unwrap());
        assert_eq!(wifi_event_count(&manager).await - cancel_events_before, 1);
    }

    async fn save_test_profile(manager: &StateManager, profile_id: &ProfileId) {
        save_test_profile_with_op(manager, profile_id, &OperationId::new()).await;
    }

    async fn save_test_profile_with_op(
        manager: &StateManager,
        profile_id: &ProfileId,
        operation_id: &OperationId,
    ) {
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test VPN".to_string(),
            enabled: true,
            gateway: "vpn.example.com".to_string(),
            server_id: "vpn.example.com".to_string(),
            auth: "cert".to_string(),
            local_id: "user@example.com".to_string(),
            cert_id: CredentialId::new("sha256:".to_string() + &"a".repeat(64)).unwrap(),
            ca_id: CredentialId::new("sha256:".to_string() + &"c".repeat(64)).unwrap(),
            eap_id: String::new(),
            proposals_ike: "aes256-sha256-modp2048".to_string(),
            proposals_esp: "aes256-sha256".to_string(),
            mode: "full".to_string(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: "30s".to_string(),
            always_on: false,
        };
        manager.save_profile(&profile, operation_id).await.unwrap();
    }

    async fn start_connect_preparing_credentials(
        manager: &StateManager,
        link_name: &str,
        profile_id: &ProfileId,
        operation_id: &OperationId,
    ) {
        manager
            .start_connect(link_name, profile_id, operation_id)
            .await
            .unwrap();
        manager
            .advance_state(link_name, ConnectionState::PreparingCredentials, operation_id)
            .await
            .unwrap();
    }

    async fn operation_status(manager: &StateManager, operation_id: &OperationId) -> Option<String> {
        let conn = manager.conn.lock().await;
        conn.query_row(
            "SELECT status FROM operations WHERE id = ?",
            params![operation_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .ok()
        .flatten()
    }

    async fn link_state(manager: &StateManager, link_name: &str) -> (String, String, String) {
        let conn = manager.conn.lock().await;
        conn.query_row(
            "SELECT state, COALESCE(reason, ''), COALESCE(error, '')
             FROM connection_states WHERE link_name = ?",
            params![link_name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
    }

    async fn connection_state_events_since(
        manager: &StateManager,
        since_id: i64,
    ) -> Vec<CommittedEvent> {
        manager
            .drain_events(since_id)
            .await
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type == "ConnectionStateChanged")
            .collect()
    }

    #[tokio::test]
    async fn fail_credentials_typed_errors_roll_back_preparing_credentials() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let typed_errors = [
            ApiError::InvalidArg,
            ApiError::ServiceUnavailable,
            ApiError::AuthRequired,
            ApiError::Failed,
        ];
        let expected_names = ["InvalidArg", "ServiceUnavailable", "AuthRequired", "Failed"];

        for (error, expected_name) in typed_errors.iter().zip(expected_names.iter()) {
            let link_name = "wlan0";
            let operation_id = OperationId::new();
            start_connect_preparing_credentials(&manager, link_name, &profile_id, &operation_id)
                .await;

            let before_id = manager.latest_event_id().await.unwrap();
            let result = manager
                .fail_credentials(link_name, &operation_id, *error)
                .await
                .unwrap();
            assert_eq!(result.state, ConnectionState::Disconnected);
            assert!(result.changed, "typed rollback must report changed:true");

            let (state, reason, error_code) = link_state(&manager, link_name).await;
            assert_eq!(state, "Disconnected", "link must roll back to Disconnected");
            assert_eq!(reason, "failed", "rollback reason must be failed");
            assert_eq!(
                error_code,
                error.code(),
                "connection_states.error must carry the typed name"
            );
            assert_eq!(
                operation_status(&manager, &operation_id).await,
                Some("completed".to_string()),
                "connect operation must be marked completed"
            );

            let events =
                connection_state_events_since(&manager, before_id).await;
            assert_eq!(
                events.len(),
                1,
                "exactly one terminal event for typed error {:?}",
                error
            );
            assert_eq!(events[0].payload["state"], "Disconnected");
            assert_eq!(events[0].payload["reason"], "failed");
            assert_eq!(
                events[0].payload["error"].as_str().unwrap(),
                *expected_name,
                "event error must be the exact typed name"
            );
            assert_eq!(
                events[0].operation_id.as_deref(),
                Some(operation_id.as_str()),
                "terminal event must carry the rolled-back operation_id"
            );
        }
    }

    #[tokio::test]
    async fn fail_credentials_idempotent_replay_no_second_event() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let link_name = "wlan0";
        let operation_id = OperationId::new();
        start_connect_preparing_credentials(&manager, link_name, &profile_id, &operation_id)
            .await;

        let first = manager
            .fail_credentials(link_name, &operation_id, ApiError::InvalidArg)
            .await
            .unwrap();
        assert!(first.changed);

        // Replay with a different allowed typed name must still be a no-op:
        // the first error sticks and no second event is published.
        let before_id = manager.latest_event_id().await.unwrap();
        let second = manager
            .fail_credentials(link_name, &operation_id, ApiError::ServiceUnavailable)
            .await
            .unwrap();
        assert!(!second.changed, "idempotent replay must report changed:false");
        assert_eq!(second.state, ConnectionState::Disconnected);

        let (state, reason, error_code) = link_state(&manager, link_name).await;
        assert_eq!(state, "Disconnected");
        assert_eq!(reason, "failed");
        assert_eq!(error_code, ApiError::InvalidArg.code(), "first typed error must stick");

        let events = connection_state_events_since(&manager, before_id).await;
        assert_eq!(
            events.len(),
            0,
            "idempotent replay must not publish another terminal event"
        );
    }

    #[tokio::test]
    async fn fail_credentials_no_effect_on_cancelled_operation() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let link_name = "wlan0";
        let operation_id = OperationId::new();
        start_connect_preparing_credentials(&manager, link_name, &profile_id, &operation_id)
            .await;
        assert!(manager.cancel_operation(&operation_id).await.unwrap());

        let before_id = manager.latest_event_id().await.unwrap();
        let result = manager
            .fail_credentials(link_name, &operation_id, ApiError::AuthRequired)
            .await
            .unwrap();
        assert!(!result.changed, "cancelled operation must have no effect");
        assert_eq!(result.state, ConnectionState::Disconnected);

        assert_eq!(
            operation_status(&manager, &operation_id).await,
            Some("cancelled".to_string()),
            "cancelled operation must stay cancelled"
        );
        let after_id = manager.latest_event_id().await.unwrap();
        assert_eq!(
            after_id, before_id,
            "cancelled operation must not publish an event"
        );
    }

    #[tokio::test]
    async fn fail_credentials_no_effect_on_superseding_operation() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let link_name = "wlan0";
        let superseded_op = OperationId::new();
        let superseding_op = OperationId::new();
        start_connect_preparing_credentials(&manager, link_name, &profile_id, &superseded_op)
            .await;
        manager.cancel_operation(&superseded_op).await.unwrap();
        // A newer connect now owns the link in PreparingCredentials.
        start_connect_preparing_credentials(&manager, link_name, &profile_id, &superseding_op)
            .await;

        let before_id = manager.latest_event_id().await.unwrap();
        let result = manager
            .fail_credentials(link_name, &superseded_op, ApiError::ServiceUnavailable)
            .await
            .unwrap();
        assert!(!result.changed, "superseded operation must have no effect");
        assert_eq!(result.state, ConnectionState::PreparingCredentials);

        let (state, reason, _error_code) = link_state(&manager, link_name).await;
        assert_eq!(
            state, "PreparingCredentials",
            "superseding connect must keep its link state"
        );
        assert_ne!(reason, "failed", "no failed rollback on the superseding connect");
        assert_eq!(
            operation_status(&manager, &superseding_op).await,
            Some("running".to_string()),
            "superseding connect operation must stay running"
        );
        let after_id = manager.latest_event_id().await.unwrap();
        assert_eq!(
            after_id, before_id,
            "superseded operation must not publish an event"
        );
    }

    #[tokio::test]
    async fn fail_credentials_no_effect_outside_preparing_credentials() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let link_name = "wlan0";
        let operation_id = OperationId::new();
        manager
            .start_connect(link_name, &profile_id, &operation_id)
            .await
            .unwrap();
        // start_connect leaves the link in Validating, not PreparingCredentials.

        let before_id = manager.latest_event_id().await.unwrap();
        let result = manager
            .fail_credentials(link_name, &operation_id, ApiError::ServiceUnavailable)
            .await
            .unwrap();
        assert!(!result.changed, "non-matching state must have no effect");
        assert_eq!(result.state, ConnectionState::Validating);

        let (state, reason, _error_code) = link_state(&manager, link_name).await;
        assert_eq!(state, "Validating", "link state must not be rolled back");
        assert_ne!(reason, "failed");
        assert_eq!(
            operation_status(&manager, &operation_id).await,
            Some("running".to_string()),
            "connect operation must stay running"
        );
        let after_id = manager.latest_event_id().await.unwrap();
        assert_eq!(after_id, before_id, "no-effect call must not publish an event");
    }

    #[tokio::test]
    async fn fail_credentials_rejects_untyped_error_name() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let link_name = "wlan0";
        let operation_id = OperationId::new();
        start_connect_preparing_credentials(&manager, link_name, &profile_id, &operation_id)
            .await;

        let before_id = manager.latest_event_id().await.unwrap();
        let result = manager
            .fail_credentials(link_name, &operation_id, ApiError::NotFound)
            .await;
        assert!(
            matches!(result, Err(ApiError::InvalidArg)),
            "untyped error name must be rejected as InvalidArg, got {:?}",
            result
        );

        let (state, reason, _error_code) = link_state(&manager, link_name).await;
        assert_eq!(
            state, "PreparingCredentials",
            "rejected call must not roll back the link"
        );
        assert_ne!(reason, "failed");
        assert_eq!(
            operation_status(&manager, &operation_id).await,
            Some("running".to_string()),
            "rejected call must leave the operation running"
        );
        let after_id = manager.latest_event_id().await.unwrap();
        assert_eq!(after_id, before_id, "rejected call must not publish an event");
    }

    #[tokio::test]
    async fn fail_credentials_unknown_operation_and_missing_link_return_not_found() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let unknown = OperationId::new();
        let result = manager
            .fail_credentials("wlan0", &unknown, ApiError::InvalidArg)
            .await;
        assert!(
            matches!(result, Err(ApiError::NotFound)),
            "unknown operation must be NotFound, got {:?}",
            result
        );

        let link_only_op = OperationId::new();
        manager
            .start_connect("wlan0", &profile_id, &link_only_op)
            .await
            .unwrap();
        let result = manager
            .fail_credentials("wlan1", &link_only_op, ApiError::Failed)
            .await;
        assert!(
            matches!(result, Err(ApiError::NotFound)),
            "missing link must be NotFound, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn fail_credentials_wrong_target_or_kind_conflicts() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        // Connect operation owned by wlan0; wlan1 exists via a different-profile connect.
        let wlan0_op = OperationId::new();
        let wlan1_op = OperationId::new();
        let wlan1_profile = ProfileId::new("wlan1-vpn".to_string()).unwrap();
        save_test_profile(&manager, &wlan1_profile).await;
        manager
            .start_connect("wlan0", &profile_id, &wlan0_op)
            .await
            .unwrap();
        manager
            .start_connect("wlan1", &wlan1_profile, &wlan1_op)
            .await
            .unwrap();

        let result = manager
            .fail_credentials("wlan1", &wlan0_op, ApiError::InvalidArg)
            .await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "wrong target link must Conflict, got {:?}",
            result
        );

        // A non-connect operation (save_profile) token must Conflict too.
        let save_op = OperationId::new();
        let other_profile_id = ProfileId::new("other-vpn".to_string()).unwrap();
        save_test_profile_with_op(&manager, &other_profile_id, &save_op).await;
        let result = manager
            .fail_credentials("wlan0", &save_op, ApiError::Failed)
            .await;
        assert!(
            matches!(result, Err(ApiError::Conflict)),
            "non-connect operation must Conflict, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn disconnect_running_connect_failed_still_hardcodes_failed() {
        let (manager, _dir) = create_test_manager().await;
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;

        let link_name = "wlan0";
        let operation_id = OperationId::new();
        start_connect_preparing_credentials(&manager, link_name, &profile_id, &operation_id)
            .await;

        let before_id = manager.latest_event_id().await.unwrap();
        let result = manager
            .disconnect(link_name, DisconnectReason::Failed, &operation_id)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::Disconnected);

        let (state, reason, error_code) = link_state(&manager, link_name).await;
        assert_eq!(state, "Disconnected");
        assert_eq!(reason, "failed");
        assert_eq!(
            error_code,
            ApiError::Failed.code(),
            "shared rollback must keep the hardcoded Failed behaviour"
        );

        let events = connection_state_events_since(&manager, before_id).await;
        assert_eq!(events.len(), 1, "disconnect rollback must record one event");
        assert_eq!(events[0].payload["error"].as_str().unwrap(), "Failed");
    }

    async fn wifi_loss_link_row(
        manager: &StateManager,
        link_name: &str,
    ) -> (String, Option<String>, Option<String>, Option<String>) {
        let conn = manager.conn.lock().await;
        conn.query_row(
            "SELECT state, operation_id, reason, error FROM connection_states WHERE link_name = ?",
            params![link_name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
    }

    async fn corrupt_wifi_receipt(manager: &StateManager, operation_id: &OperationId, receipt: &str) {
        let conn = manager.conn.lock().await;
        let stored: String = conn
            .query_row(
                "SELECT payload FROM operations WHERE id = ?",
                params![operation_id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&stored).unwrap();
        value["receipt"] = serde_json::json!(receipt);
        conn.execute(
            "UPDATE operations SET payload = ? WHERE id = ?",
            params![value.to_string(), operation_id.as_str()],
        )
        .unwrap();
    }

    async fn force_wifi_loss_journal_failure(manager: &StateManager) {
        // Test-only trigger on this fixture's own connection: an actual
        // event_journal INSERT fails with ABORT, so the loss transaction rolls
        // back for real (no global mutable flag, no parallel-test race, no
        // journal bypass).
        let conn = manager.conn.lock().await;
        conn.execute(
            "CREATE TRIGGER wifi_loss_journal_abort BEFORE INSERT ON event_journal
             BEGIN SELECT RAISE(ABORT, 'forced wifi-loss journal failure'); END",
            [],
        )
        .unwrap();
    }

    #[tokio::test]
    async fn connected_wifi_generations_lists_only_admissible_current_generations() {
        let (manager, dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/5";
        let connect = targeted_wifi_connect(&manager, "wlan0", Some(receipt)).await;

        // A completed connect that still owns a Connected Wi-Fi row with a
        // structurally valid target and an exact receipt is eligible.
        let listed = manager.connected_wifi_generations().await.unwrap();
        assert_eq!(listed.len(), 1);
        let generation = &listed[0];
        assert_eq!(generation.link_name, "wlan0");
        assert_eq!(generation.ssid, "CafeNetwork");
        assert_eq!(generation.operation_id, connect);
        assert_eq!(generation.target.interface, "wlan0");
        assert!(StateManager::valid_wifi_target("wlan0", &generation.target));
        assert_eq!(generation.receipt, receipt);

        // A completed connect that carries a structural target but recorded no
        // receipt is not admissible evidence.
        targeted_wifi_connect(&manager, "wlan1", None).await;
        let listed = manager.connected_wifi_generations().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed.iter().any(|g| g.link_name == "wlan1"));

        // A non-Wi-Fi completed connect owning a Connected row is excluded.
        let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
        save_test_profile(&manager, &profile_id).await;
        let vpn_connect = OperationId::new();
        manager.start_connect("wlan2", &profile_id, &vpn_connect).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state("wlan2", state, &vpn_connect).await.unwrap();
        }
        let listed = manager.connected_wifi_generations().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed.iter().any(|g| g.link_name == "wlan2"));

        // A corrupt payload on one link must not suppress an unrelated
        // eligible link.
        let connect3 = targeted_wifi_connect(&manager, "wlan3", Some(receipt)).await;
        corrupt_wifi_receipt(&manager, &connect3, "/").await;
        let listed = manager.connected_wifi_generations().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].link_name, "wlan0");
        assert!(!listed.iter().any(|g| g.link_name == "wlan3"));

        // After a committed loss the generation is no longer current.
        let generation = listed[0].clone();
        assert_eq!(manager.commit_wifi_loss(&generation).await.unwrap(), true);
        assert!(manager.connected_wifi_generations().await.unwrap().is_empty());

        drop(manager);
        let _ = dir;
    }

    #[tokio::test]
    async fn commit_wifi_loss_transitions_tokenless_and_unblocks_fresh_connect() {
        let (manager, dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/5";
        let connect = targeted_wifi_connect(&manager, "wlan0", Some(receipt)).await;
        let generation = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let before = wifi_event_count(&manager).await;

        // While the completed Connected row persists, a fresh connect is a no-op.
        let blocked = OperationId::new();
        assert!(
            !manager
                .start_wifi_connect("wlan0", "CafeNetwork", &blocked)
                .await
                .unwrap()
                .changed
        );

        let result = manager.commit_wifi_loss(&generation).await.unwrap();
        assert_eq!(result, true);

        assert_eq!(
            manager.get_connection_state("wlan0").await.unwrap(),
            ConnectionState::Disconnected
        );
        let row = wifi_loss_link_row(&manager, "wlan0").await;
        assert_eq!(row.0, "Disconnected");
        assert_eq!(row.1, None, "loss must leave no operation_id on the link row");
        assert_eq!(row.2, Some("lost".to_string()));
        assert_eq!(row.3, None, "loss must leave no error on the link row");

        // Exactly one tokenless lost event (EVENTS.md §§3, 4.2, 5.0).
        let events = wifi_connection_events(&manager, before).await;
        let event_count = wifi_event_count(&manager).await;
        assert_eq!(event_count, before + 1);
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.event_type, "ConnectionStateChanged");
        assert_eq!(event.operation_id, None, "the lost event must be tokenless");
        let payload = wifi_event_payload(event);
        assert_eq!(payload["link_name"], "wlan0");
        assert_eq!(payload["state"], "Disconnected");
        assert_eq!(payload["reason"], "lost");
        assert_eq!(payload["operation_id"], serde_json::Value::Null);
        assert_eq!(payload["error"], serde_json::Value::Null);
        assert!(!payload.contains_key("profile_id"));

        // The historical connect row is untouched.
        assert_eq!(
            manager.operation_record(&connect).await.unwrap(),
            Some(("connect".to_string(), "wlan0".to_string()))
        );
        let connect_payload: serde_json::Value = {
            let conn = manager.conn.lock().await;
            let stored: String = conn
                .query_row(
                    "SELECT payload FROM operations WHERE id = ?",
                    params![connect.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            serde_json::from_str(&stored).unwrap()
        };
        assert_eq!(connect_payload["receipt"].as_str(), Some(receipt));
        assert!(connect_payload["target"].is_object());

        // The link now admits a fresh connect (the persisted Connected row no
        // longer blocks activation at :1723).
        let fresh = OperationId::new();
        let fresh_result = manager.start_wifi_connect("wlan0", "CafeNetwork", &fresh).await.unwrap();
        assert!(fresh_result.changed);
        assert_eq!(fresh_result.state, ConnectionState::Validating);

        drop(manager);
        let _ = dir;
    }

    #[tokio::test]
    async fn commit_wifi_loss_duplicate_stale_and_malformed_evidence_changes_nothing() {
        let (manager, dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/5";
        let other_receipt = "/org/freedesktop/NetworkManager/ActiveConnection/9";
        // wlan5 stays connected and admissible: an unrelated eligible link
        // must survive later malformed evidence on another link.
        let _keep_connected = targeted_wifi_connect(&manager, "wlan5", Some(receipt)).await;
        let connect = targeted_wifi_connect(&manager, "wlan0", Some(receipt)).await;
        let generation = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.operation_id == connect)
            .unwrap();
        let before = wifi_event_count(&manager).await;

        assert_eq!(manager.commit_wifi_loss(&generation).await.unwrap(), true);
        assert_eq!(wifi_event_count(&manager).await, before + 1);

        // Duplicate commit of the same (now stale) generation changes nothing.
        assert_eq!(manager.commit_wifi_loss(&generation).await.unwrap(), false);
        assert_eq!(wifi_event_count(&manager).await, before + 1);
        assert_eq!(
            manager.get_connection_state("wlan0").await.unwrap(),
            ConnectionState::Disconnected
        );

        // An unknown generation changes nothing.
        let unknown = ConnectedWifiGeneration {
            link_name: "wlan0".to_string(),
            ssid: "CafeNetwork".to_string(),
            operation_id: OperationId::new(),
            target: wifi_target(),
            receipt: receipt.to_string(),
        };
        assert_eq!(manager.commit_wifi_loss(&unknown).await.unwrap(), false);
        assert_eq!(wifi_event_count(&manager).await, before + 1);

        // A structurally valid but changed receipt is stale evidence.
        let connect2 = targeted_wifi_connect(&manager, "wlan1", Some(receipt)).await;
        let mut generation2 = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.link_name == "wlan1")
            .unwrap();
        assert!(StateManager::valid_wifi_receipt(&generation2.receipt));
        generation2.receipt = other_receipt.to_string();
        assert!(StateManager::valid_wifi_receipt(&generation2.receipt));
        let before2 = wifi_event_count(&manager).await;
        assert_eq!(manager.commit_wifi_loss(&generation2).await.unwrap(), false);
        assert_eq!(
            manager.get_connection_state("wlan1").await.unwrap(),
            ConnectionState::Connected
        );
        assert_eq!(wifi_event_count(&manager).await, before2);

        // A structurally valid but changed target is stale evidence.
        let connect3 = targeted_wifi_connect(&manager, "wlan2", Some(receipt)).await;
        let mut generation3 = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.link_name == "wlan2")
            .unwrap();
        let different_target = WifiTargetIdentity {
            device: "/org/freedesktop/NetworkManager/Devices/9".to_string(),
            ..wifi_target_for("wlan2")
        };
        assert!(StateManager::valid_wifi_target("wlan2", &different_target));
        assert_ne!(generation3.target, different_target);
        generation3.target = different_target;
        let before3 = wifi_event_count(&manager).await;
        assert_eq!(manager.commit_wifi_loss(&generation3).await.unwrap(), false);
        assert_eq!(
            manager.get_connection_state("wlan2").await.unwrap(),
            ConnectionState::Connected
        );
        assert_eq!(wifi_event_count(&manager).await, before3);

        // A changed SSID under the same token is stale evidence.
        let connect4 = targeted_wifi_connect(&manager, "wlan3", Some(receipt)).await;
        let mut generation4 = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.link_name == "wlan3")
            .unwrap();
        generation4.ssid = "OtherNetwork".to_string();
        let before4 = wifi_event_count(&manager).await;
        assert_eq!(manager.commit_wifi_loss(&generation4).await.unwrap(), false);
        assert_eq!(
            manager.get_connection_state("wlan3").await.unwrap(),
            ConnectionState::Connected
        );
        assert_eq!(wifi_event_count(&manager).await, before4);

        // Malformed persisted evidence (a root receipt) for one link must not
        // suppress an unrelated eligible link, and must change nothing.
        let connect5 = targeted_wifi_connect(&manager, "wlan4", Some(receipt)).await;
        let generation5 = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.link_name == "wlan4")
            .unwrap();
        corrupt_wifi_receipt(&manager, &connect5, "/").await;
        assert!(manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .iter()
            .any(|g| g.link_name == "wlan5"));
        assert!(!manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .iter()
            .any(|g| g.link_name == "wlan4"));
        let before5 = wifi_event_count(&manager).await;
        assert_eq!(manager.commit_wifi_loss(&generation5).await.unwrap(), false);
        assert_eq!(
            manager.get_connection_state("wlan4").await.unwrap(),
            ConnectionState::Connected
        );
        assert_eq!(wifi_event_count(&manager).await, before5);

        drop(manager);
        let _ = dir;
    }

    #[tokio::test]
    async fn commit_wifi_loss_respects_running_disconnect_reservation() {
        let (manager, dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/5";
        let connect = targeted_wifi_connect(&manager, "wlan0", Some(receipt)).await;
        let generation = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let token = OperationId::new();
        let reservation = reserve(&manager, &token).await;
        let before = wifi_event_count(&manager).await;

        // A reserved (running) disconnect keeps ownership; loss evidence is
        // inadmissible while it exists.
        assert_eq!(manager.commit_wifi_loss(&generation).await.unwrap(), false);
        assert_eq!(
            manager.get_connection_state("wlan0").await.unwrap(),
            ConnectionState::Connected
        );
        assert_eq!(wifi_event_count(&manager).await, before);

        let pending = manager.pending_wifi_disconnects().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].operation_id, token);
        assert_eq!(pending[0].generation, connect);

        // The intact reservation still settles normally.
        manager.finish_wifi_disconnect(&reservation, Ok(())).await.unwrap();
        assert_eq!(
            manager.get_connection_state("wlan0").await.unwrap(),
            ConnectionState::Disconnected
        );

        drop(manager);
        let _ = dir;
    }

    #[tokio::test]
    async fn commit_wifi_loss_journal_failure_rolls_back_atomically() {
        let (manager, dir) = create_test_manager().await;
        let receipt = "/org/freedesktop/NetworkManager/ActiveConnection/5";
        let connect = targeted_wifi_connect(&manager, "wlan0", Some(receipt)).await;
        let generation = manager
            .connected_wifi_generations()
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let before = wifi_event_count(&manager).await;

        // Install a trigger on this fixture's own connection so the actual
        // event_journal INSERT inside the loss transaction fails (ABORT),
        // exercising the real journal path rather than a bypassed flag.
        force_wifi_loss_journal_failure(&manager).await;
        let result = manager.commit_wifi_loss(&generation).await;
        assert!(result.is_err(), "journal failure must surface, not silently no-op");

        // Reopen to prove the state update and any partial event rolled back.
        drop(manager);
        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        assert_eq!(
            manager.get_connection_state("wlan0").await.unwrap(),
            ConnectionState::Connected,
            "failed journal write must not tear the link state"
        );
        assert_eq!(
            manager.latest_event_id().await.unwrap(),
            before,
            "no partial event may survive a rolled-back loss commit"
        );
        assert_eq!(
            manager.connected_wifi_generations().await.unwrap().len(),
            1,
            "the admissible generation must survive the rolled-back commit"
        );
        let row = wifi_loss_link_row(&manager, "wlan0").await;
        assert_eq!(
            row.1,
            Some(connect.as_str().to_string()),
            "operation_id must survive the rollback"
        );
        assert_eq!(row.2, None);
    }
}
