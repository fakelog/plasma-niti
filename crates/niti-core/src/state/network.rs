use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const NM_BACKEND: &str = "networkmanager";
const NETD_BACKEND: &str = "networkd";

const OWNERSHIP_COLUMNS: &str = "interface, generation, configured_provider_id, configured_backend, \
     verified_provider_id, verified_backend, verified_provider_epoch, service_owner, link_identity, state, reason";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EthernetBackend {
    NetworkManager,
    Networkd,
}

impl EthernetBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetworkManager => NM_BACKEND,
            Self::Networkd => NETD_BACKEND,
        }
    }

    pub fn builtin_identity(self) -> &'static str {
        match self {
            Self::NetworkManager => "builtin:networkmanager",
            Self::Networkd => "builtin:networkd",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            NM_BACKEND => Some(Self::NetworkManager),
            NETD_BACKEND => Some(Self::Networkd),
            _ => None,
        }
    }

    pub fn link_path(self, identity: &str) -> Option<&str> {
        if !valid_text(identity, 512) {
            return None;
        }
        let path = match self {
            Self::NetworkManager => identity.strip_prefix("nm:")?,
            Self::Networkd => {
                let (index, path) = identity.strip_prefix("netd:")?.split_once(':')?;
                if index.parse::<i32>().ok()? <= 0 {
                    return None;
                }
                path
            }
        };
        StateManager::valid_wifi_path(path).then_some(path)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipState {
    Unconfigured,
    Unresolved,
    Observing,
    Verified,
    Conflict,
    Mismatch,
    Invalidated,
}

impl OwnershipState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Unresolved => "unresolved",
            Self::Observing => "observing",
            Self::Verified => "verified",
            Self::Conflict => "conflict",
            Self::Mismatch => "mismatch",
            Self::Invalidated => "invalidated",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "unconfigured" => Some(Self::Unconfigured),
            "unresolved" => Some(Self::Unresolved),
            "observing" => Some(Self::Observing),
            "verified" => Some(Self::Verified),
            "conflict" => Some(Self::Conflict),
            "mismatch" => Some(Self::Mismatch),
            "invalidated" => Some(Self::Invalidated),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredInterface {
    pub interface: String,
    pub provider_id: String,
    pub backend: EthernetBackend,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceOwnership {
    pub interface: String,
    pub generation: u64,
    pub configured_provider_id: Option<String>,
    pub configured_backend: Option<EthernetBackend>,
    pub verified_provider_id: Option<String>,
    pub verified_backend: Option<EthernetBackend>,
    pub verified_provider_epoch: Option<u64>,
    pub service_owner: Option<String>,
    pub link_identity: Option<String>,
    pub state: OwnershipState,
    pub reason: Option<String>,
}

impl InterfaceOwnership {
    pub fn revoked_by_link_change(&self, generation: u64) -> bool {
        self.state == OwnershipState::Invalidated
            && self.reason.as_deref() == Some("link_changed")
            && generation.checked_add(1) == Some(self.generation)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkObservationOutcome {
    Verified {
        provider_id: String,
        backend: EthernetBackend,
        provider_epoch: u64,
        service_owner: String,
        link_identity: String,
    },
    Unresolved,
    Conflict,
    Mismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceClaim {
    reservation_id: i64,
    pub claim_id: String,
    pub interface: String,
    pub provider_id: String,
    pub backend: EthernetBackend,
    pub observation_generation: u64,
    pub provider_epoch: u64,
    pub operation: String,
}

impl InterfaceClaim {
    fn is_reserved(&self, tx: &Transaction<'_>) -> Result<bool> {
        if !valid_interface_name(&self.interface) || !valid_claim_id(&self.claim_id) {
            return Err(ApiError::InvalidArg);
        }
        tx.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM network_execution_claims
                WHERE reservation_id = ? AND interface = ? AND claim_id = ?
                  AND provider_id = ? AND backend = ? AND observation_generation = ?
                  AND provider_epoch = ? AND operation = ?
             )",
            params![
                self.reservation_id,
                self.interface,
                self.claim_id,
                self.provider_id,
                self.backend.as_str(),
                self.observation_generation as i64,
                self.provider_epoch as i64,
                self.operation,
            ],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::Failed)
    }
}

#[derive(Debug, Default)]
pub(super) struct NetworkWriteFenceState {
    active: BTreeSet<String>,
    last_write: BTreeMap<String, i64>,
    waiting_policy: BTreeMap<String, tokio::sync::mpsc::Sender<()>>,
}

impl NetworkWriteFenceState {
    fn wake_policy(&mut self, interface: &str) {
        if let Some(tx) = self.waiting_policy.remove(interface) {
            let _ = tx.try_send(());
        }
    }
}

/// Exclusive in-flight write ownership for one Ethernet interface. It is
/// released only by dropping this guard, never by SQL claim deletion or
/// ownership invalidation. A stale guard cannot release a newer fence.
#[derive(Debug)]
pub struct NetworkWriteFence {
    fences: Arc<std::sync::Mutex<NetworkWriteFenceState>>,
    claim: InterfaceClaim,
    quarantined: bool,
}

impl NetworkWriteFence {
    /// An uncertain write or rollback requires reconciliation on daemon restart.
    pub fn quarantine(mut self) {
        self.quarantined = true;
    }

    pub fn interface(&self) -> &str {
        &self.claim.interface
    }

    pub fn observation_generation(&self) -> u64 {
        self.claim.observation_generation
    }
}

impl Drop for NetworkWriteFence {
    fn drop(&mut self) {
        if self.quarantined {
            return;
        }
        if let Ok(mut fences) = self.fences.lock() {
            fences.active.remove(self.interface());
            fences.wake_policy(self.interface());
        }
    }
}

fn valid_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn valid_provider_id(value: &str) -> bool {
    valid_text(value, 255)
}

fn valid_claim_id(value: &str) -> bool {
    valid_text(value, 128)
}

fn valid_unique_owner(value: &str) -> bool {
    value.starts_with(':') && zbus::names::UniqueName::try_from(value).is_ok()
}

fn valid_operation(value: &str) -> bool {
    matches!(value, "connect" | "disconnect" | "reconfigure" | "renew" | "transfer")
}

fn valid_reason(value: &str) -> bool {
    valid_text(value, 64)
}

fn parse_backend_column(
    value: Option<String>,
    index: usize,
) -> rusqlite::Result<Option<EthernetBackend>> {
    value
        .map(|text| {
            EthernetBackend::parse(&text).ok_or_else(|| {
                rusqlite::Error::InvalidColumnType(
                    index,
                    "backend".into(),
                    rusqlite::types::Type::Text,
                )
            })
        })
        .transpose()
}

fn ownership_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<InterfaceOwnership> {
    let generation: i64 = row.get(1)?;
    let verified_provider_epoch: Option<i64> = row.get(6)?;
    let state_text: String = row.get(9)?;
    let state = OwnershipState::parse(&state_text).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(9, "state".into(), rusqlite::types::Type::Text)
    })?;
    Ok(InterfaceOwnership {
        interface: row.get(0)?,
        generation: u64::try_from(generation).map_err(|_| {
            rusqlite::Error::InvalidColumnType(
                1,
                "generation".into(),
                rusqlite::types::Type::Integer,
            )
        })?,
        configured_provider_id: row.get(2)?,
        configured_backend: parse_backend_column(row.get(3)?, 3)?,
        verified_provider_id: row.get(4)?,
        verified_backend: parse_backend_column(row.get(5)?, 5)?,
        verified_provider_epoch: verified_provider_epoch
            .map(|value| {
                u64::try_from(value).map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        6,
                        "verified_provider_epoch".into(),
                        rusqlite::types::Type::Integer,
                    )
                })
            })
            .transpose()?,
        service_owner: row.get(7)?,
        link_identity: row.get(8)?,
        state,
        reason: row.get(10)?,
    })
}

fn load_ownership(tx: &Connection, interface: &str) -> Result<Option<InterfaceOwnership>> {
    let sql =
        format!("SELECT {OWNERSHIP_COLUMNS} FROM network_interface_ownership WHERE interface = ?");
    tx.query_row(&sql, params![interface], ownership_row)
        .optional()
        .map_err(|_| ApiError::Failed)
}

fn load_all_ownership(tx: &Connection) -> Result<Vec<InterfaceOwnership>> {
    let sql =
        format!("SELECT {OWNERSHIP_COLUMNS} FROM network_interface_ownership ORDER BY interface");
    let mut stmt = tx.prepare(&sql).map_err(|_| ApiError::Failed)?;
    let rows = stmt
        .query_map([], ownership_row)
        .map_err(|_| ApiError::Failed)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| ApiError::Failed)?;
    Ok(rows)
}

fn require_verified_owner(
    tx: &Transaction<'_>,
    interface: &str,
    provider_id: &str,
    backend: EthernetBackend,
    observation_generation: u64,
    provider_epoch: u64,
) -> Result<()> {
    let row = load_ownership(tx, interface)?.ok_or(ApiError::NotFound)?;
    if row.generation != observation_generation
        || row.verified_provider_id.as_deref() != Some(provider_id)
        || row.verified_backend != Some(backend)
        || row.verified_provider_epoch != Some(provider_epoch)
        || !confirmed(tx, &row)?
    {
        return Err(ApiError::Conflict);
    }
    Ok(())
}

fn confirmed(conn: &Connection, row: &InterfaceOwnership) -> Result<bool> {
    if row.state != OwnershipState::Verified
        || row.configured_provider_id.is_none()
        || row.configured_provider_id != row.verified_provider_id
        || row.configured_backend.is_none()
        || row.configured_backend != row.verified_backend
        || row.verified_provider_epoch.unwrap_or_default() == 0
        || row.service_owner.is_none()
        || row.link_identity.is_none()
    {
        return Ok(false);
    }
    conn.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM network_rechecks
                            WHERE interface = ? AND generation = ?)",
        params![row.interface, row.generation as i64],
        |row| row.get(0),
    )
    .map_err(|_| ApiError::Failed)
}

fn confirmed_interfaces(conn: &Connection) -> Result<Vec<InterfaceOwnership>> {
    let mut rows = Vec::new();
    for row in load_all_ownership(conn)? {
        if confirmed(conn, &row)? {
            rows.push(row);
        }
    }
    Ok(rows)
}

pub(super) fn has_execution_claim(tx: &Connection, interface: &str) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM network_execution_claims WHERE interface = ?)",
        params![interface],
        |row| row.get(0),
    )
    .map_err(|_| ApiError::Failed)
}

pub(super) fn pending_transfer_blocks_interface(tx: &Connection, interface: &str) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM network_transfer_decisions WHERE interface = ?)",
        params![interface],
        |row| row.get(0),
    )
    .map_err(|_| ApiError::Failed)
}

fn uncommitted_transfer_blocks_interface(tx: &Connection, interface: &str) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM network_transfer_decisions
            WHERE interface = ? AND committed = 0
         )",
        params![interface],
        |row| row.get(0),
    )
    .map_err(|_| ApiError::Failed)
}

pub(super) fn has_pending_transfer(tx: &Connection) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM network_transfer_decisions)",
        [],
        |row| row.get(0),
    )
    .map_err(|_| ApiError::Failed)
}

fn load_pending_transfer(conn: &Connection) -> Result<Option<(u64, String, String, bool)>> {
    conn.query_row(
        "SELECT serial, claim_id, interface, committed
         FROM network_transfer_decisions ORDER BY serial LIMIT 1",
        [],
        |row| {
            let serial: i64 = row.get(0)?;
            let serial = u64::try_from(serial).map_err(|_| {
                rusqlite::Error::InvalidColumnType(
                    0,
                    "serial".into(),
                    rusqlite::types::Type::Integer,
                )
            })?;
            let committed: i64 = row.get(3)?;
            Ok((serial, row.get(1)?, row.get(2)?, committed != 0))
        },
    )
    .optional()
    .map_err(|_| ApiError::Failed)
}

/// Refuse a durable transfer while a VPN is active, starting or unresolved in
/// daemon state. The agent still verifies the host snapshot; this closes the
/// gap for Niti-owned VPN work that can be seen in SQLite.
fn vpn_transfer_blocked(tx: &Connection) -> Result<bool> {
    let active: bool = tx
        .query_row(
            "SELECT EXISTS (
                SELECT 1 FROM links l
                LEFT JOIN connection_states c ON c.link_name = l.name
                WHERE l.link_type = 'vpn-profile'
                  AND COALESCE(c.state, l.state) <> 'Disconnected'
             ) OR EXISTS (
                SELECT 1 FROM vpn_domain_claims c
                JOIN operations o ON o.id = c.owner_operation_id
                WHERE o.status = 'running'
             )",
            [],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::Failed)?;
    if active {
        return Ok(true);
    }
    let mut stmt = tx
        .prepare(
            "SELECT o.operation_kind, o.payload, COALESCE(l.link_type, '')
             FROM operations o
             LEFT JOIN links l ON l.name = o.target_id
             WHERE o.target_type = 'link' AND o.status = 'running'",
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
    for row in rows {
        let (kind, payload, link_type) = row.map_err(|_| ApiError::Failed)?;
        if link_type == "vpn-profile" {
            return Ok(true);
        }
        if kind == "connect" {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&payload) {
                if value.get("ssid").is_none()
                    && value
                        .get("profile_id")
                        .and_then(serde_json::Value::as_str)
                        .is_some()
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

impl StateManager {
    pub(super) fn has_active_write_fence(&self, interface: &str) -> Result<bool> {
        Ok(self
            .network_write_fences
            .lock()
            .map_err(|_| ApiError::ServiceUnavailable)?
            .active
            .contains(interface))
    }

    pub(crate) fn last_network_write(&self, interface: &str) -> Result<Option<i64>> {
        Ok(self
            .network_write_fences
            .lock()
            .map_err(|_| ApiError::ServiceUnavailable)?
            .last_write
            .get(interface)
            .copied())
    }

    /// Take the single exclusive in-flight write fence for the exact claim
    /// reservation. The fence lives in memory until its guard drops: SQL claim
    /// deletions and ownership invalidation cannot release or replace it.
    pub async fn begin_network_execution(
        &self,
        claim: &InterfaceClaim,
    ) -> Result<NetworkWriteFence> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        if !claim.is_reserved(&tx)? {
            return Err(ApiError::NotFound);
        }
        require_verified_owner(
            &tx,
            &claim.interface,
            &claim.provider_id,
            claim.backend,
            claim.observation_generation,
            claim.provider_epoch,
        )?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        let mut fences = self
            .network_write_fences
            .lock()
            .map_err(|_| ApiError::ServiceUnavailable)?;
        if !fences.active.insert(claim.interface.clone()) {
            return Err(ApiError::Conflict);
        }
        fences
            .last_write
            .insert(claim.interface.clone(), claim.reservation_id);
        Ok(NetworkWriteFence {
            fences: Arc::clone(&self.network_write_fences),
            claim: claim.clone(),
            quarantined: false,
        })
    }

    /// Persist the single pending Ethernet transfer decision before the
    /// privileged stage (ADR 0023). The fence must still own the exact
    /// interface; the SQL execution claim is already gone because the caller
    /// invalidated the verified generation under that fence.
    pub async fn begin_ethernet_transfer(&self, fence: &NetworkWriteFence) -> Result<u64> {
        let claim = &fence.claim;
        if fence.quarantined
            || !Arc::ptr_eq(&self.network_write_fences, &fence.fences)
            || claim.operation != "transfer"
            || !valid_interface_name(&claim.interface)
            || !valid_claim_id(&claim.claim_id)
            || !valid_provider_id(&claim.provider_id)
        {
            return Err(ApiError::Conflict);
        }
        {
            let fences = self
                .network_write_fences
                .lock()
                .map_err(|_| ApiError::ServiceUnavailable)?;
            if !fences.active.contains(&claim.interface)
                || fences.last_write.get(&claim.interface) != Some(&claim.reservation_id)
            {
                return Err(ApiError::Conflict);
            }
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let row = load_ownership(&tx, &claim.interface)?.ok_or(ApiError::NotFound)?;
        let expected_generation = claim
            .observation_generation
            .checked_add(1)
            .ok_or(ApiError::Conflict)?;
        if row.generation != expected_generation
            || row.state != OwnershipState::Invalidated
            || row.reason.as_deref() != Some("transfer")
            || row.configured_provider_id.as_deref() != Some(claim.provider_id.as_str())
            || row.configured_backend != Some(claim.backend)
            || row.verified_provider_id.is_some()
            || row.verified_backend.is_some()
            || row.verified_provider_epoch.is_some()
            || row.service_owner.is_some()
            || row.link_identity.is_some()
        {
            return Err(ApiError::Conflict);
        }
        let running: bool = tx
            .query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM operations
                    WHERE target_type = 'link' AND target_id = ? AND status = 'running'
                 )",
                params![claim.interface.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        if running || vpn_transfer_blocked(&tx)? || has_pending_transfer(&tx)? {
            return Err(ApiError::Conflict);
        }
        let inserted = tx
            .execute(
                "INSERT INTO network_transfer_decisions (claim_id, interface, committed)
                 VALUES (?, ?, 0)",
                params![claim.claim_id.as_str(), claim.interface.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
        if inserted != 1 {
            return Err(ApiError::Conflict);
        }
        let serial = u64::try_from(tx.last_insert_rowid()).map_err(|_| ApiError::Failed)?;
        if serial == 0 {
            return Err(ApiError::Failed);
        }
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(serial)
    }

    pub async fn pending_ethernet_transfer(&self) -> Result<Option<(u64, String, String, bool)>> {
        let conn = self.conn.lock().await;
        load_pending_transfer(&conn)
    }

    /// Remove the exactly matching durable decision only after the agent
    /// confirmed its side of the resolution.
    pub async fn acknowledge_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> Result<()> {
        if serial == 0 || !valid_claim_id(token) {
            return Err(ApiError::InvalidArg);
        }
        let serial = i64::try_from(serial).map_err(|_| ApiError::InvalidArg)?;
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let stored: Option<(String, i64, String)> = tx
            .query_row(
                "SELECT claim_id, committed, interface FROM network_transfer_decisions WHERE serial = ?",
                params![serial],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let interface = match stored {
            Some((claim_id, stored_committed, interface)) => {
                if claim_id != token || (stored_committed != 0) != committed {
                    return Err(ApiError::Conflict);
                }
                let committed_flag = if committed { 1_i64 } else { 0_i64 };
                let changed = tx
                    .execute(
                        "DELETE FROM network_transfer_decisions
                         WHERE serial = ? AND claim_id = ? AND committed = ?",
                        params![serial, token, committed_flag],
                    )
                    .map_err(|_| ApiError::Failed)?;
                if changed != 1 {
                    return Err(ApiError::Conflict);
                }
                interface
            }
            None => return Err(ApiError::Conflict),
        };
        tx.commit().map_err(|_| ApiError::Failed)?;
        self.wake_policy(&interface);
        Ok(())
    }

    /// Atomically record a successful ownership transfer under the exact live
    /// write fence. Only this interface's configured and verified assignment
    /// changes, and only if the old configured assignment is still present and
    /// the row generation equals the supplied post-invalidation generation.
    /// The target provider epoch is re-checked under the registry lock through
    /// the SQLite commit and ordered ownership notification.
    pub async fn commit_network_transfer(
        &self,
        fence: &NetworkWriteFence,
        generation: u64,
        outcome: NetworkObservationOutcome,
    ) -> Result<InterfaceOwnership> {
        let NetworkObservationOutcome::Verified {
            provider_id,
            backend,
            provider_epoch,
            service_owner,
            link_identity,
        } = outcome
        else {
            return Err(ApiError::InvalidArg);
        };
        let provider_epoch = i64::try_from(provider_epoch).map_err(|_| ApiError::Conflict)?;
        if provider_epoch == 0
            || !valid_provider_id(&provider_id)
            || !valid_unique_owner(&service_owner)
            || backend.link_path(&link_identity).is_none()
        {
            return Err(ApiError::Conflict);
        }
        let is_transfer = fence.claim.operation == "transfer";
        if !Arc::ptr_eq(&self.network_write_fences, &fence.fences)
            || backend == fence.claim.backend
            || provider_id != backend.as_str()
            || !(fence.claim.operation == "disconnect" || is_transfer)
            || fence.observation_generation().checked_add(1) != Some(generation)
        {
            return Err(ApiError::Conflict);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let transfer_serial = if is_transfer {
            let serial: i64 = tx
                .query_row(
                    "SELECT serial FROM network_transfer_decisions
                     WHERE claim_id = ? AND interface = ? AND committed = 0",
                    params![fence.claim.claim_id.as_str(), fence.interface()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ApiError::Failed)?
                .ok_or(ApiError::Conflict)?;
            if vpn_transfer_blocked(&tx)? {
                return Err(ApiError::Conflict);
            }
            Some(serial)
        } else {
            if pending_transfer_blocks_interface(&tx, fence.interface())? {
                return Err(ApiError::Conflict);
            }
            None
        };
        let row = load_ownership(&tx, fence.interface())?.ok_or(ApiError::NotFound)?;
        if row.generation != generation
            || row.state != OwnershipState::Invalidated
            || row.reason.as_deref() != Some("transfer")
            || row.configured_provider_id.as_ref() != Some(&fence.claim.provider_id)
            || row.configured_backend != Some(fence.claim.backend)
        {
            return Err(ApiError::Conflict);
        }
        let changed = tx
            .execute(
                "UPDATE network_interface_ownership
                 SET configured_provider_id = ?, configured_backend = ?,
                     verified_provider_id = ?, verified_backend = ?,
                     verified_provider_epoch = ?, service_owner = ?,
                     link_identity = ?, state = 'verified',
                     reason = NULL, updated_at = datetime('now')
                 WHERE interface = ? AND generation = ?",
                params![
                    provider_id,
                    backend.as_str(),
                    provider_id,
                    backend.as_str(),
                    provider_epoch,
                    service_owner,
                    link_identity,
                    fence.interface(),
                    generation as i64,
                ],
            )
            .map_err(|_| ApiError::Failed)?;
        if changed != 1 {
            return Err(ApiError::Conflict);
        }
        if let Some(serial) = transfer_serial {
            let flipped = tx
                .execute(
                    "UPDATE network_transfer_decisions
                     SET committed = 1, updated_at = datetime('now')
                     WHERE serial = ? AND claim_id = ? AND interface = ? AND committed = 0",
                    params![serial, fence.claim.claim_id.as_str(), fence.interface()],
                )
                .map_err(|_| ApiError::Failed)?;
            if flipped != 1 {
                return Err(ApiError::Conflict);
            }
        }
        let committed = load_ownership(&tx, fence.interface())?.ok_or(ApiError::Failed)?;
        let rows = confirmed_interfaces(&tx)?;
        let verification = crate::providers::ProviderVerification {
            provider_id,
            epoch: provider_epoch as u64,
            identity: backend.builtin_identity().to_owned(),
            kind: "ether".to_owned(),
            operation: if is_transfer {
                "transfer".to_owned()
            } else {
                "connect".to_owned()
            },
        };
        self.providers
            .commit_ownership_verified(&verification, rows, || {
                tx.commit().map_err(|_| ApiError::Failed)
            })?;
        Ok(committed)
    }
}

fn delete_claims(tx: &Transaction<'_>, interface: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM network_rechecks WHERE interface = ?",
        params![interface],
    )
    .map_err(|_| ApiError::Failed)?;
    tx.execute(
        "DELETE FROM network_execution_claims WHERE interface = ?",
        params![interface],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(())
}

fn update_invalidated(
    tx: &Transaction<'_>,
    interface: &str,
    generation: u64,
    state: OwnershipState,
    reason: Option<&str>,
) -> Result<()> {
    tx.execute(
        "UPDATE network_interface_ownership
         SET generation = ?, verified_provider_id = NULL, verified_backend = NULL,
             verified_provider_epoch = NULL, service_owner = NULL, link_identity = NULL,
             state = ?, reason = ?,
             updated_at = datetime('now')
         WHERE interface = ?",
        params![generation as i64, state.as_str(), reason, interface],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(())
}

impl StateManager {
    pub async fn network_capabilities(&self) -> Result<crate::providers::NetworkCapabilities> {
        let conn = self.conn.lock().await;
        self.providers
            .network_capabilities(confirmed_interfaces(&conn)?)
    }

    fn commit_ownership(&self, tx: Transaction<'_>) -> Result<()> {
        let rows = confirmed_interfaces(&tx)?;
        self.providers
            .commit_ownership(rows, || tx.commit().map_err(|_| ApiError::Failed))
    }

    /// Atomically apply the trusted configured-owner snapshot. An unchanged entry
    /// keeps its verified state, generation and claims; added/changed entries and
    /// unchanged non-verified entries are reported for observation. Removed
    /// entries are invalidated without re-observation.
    pub async fn replace_configured_interfaces(
        &self,
        configured: &[ConfiguredInterface],
    ) -> Result<Vec<InterfaceOwnership>> {
        Ok(self
            .replace_configured_interfaces_tracking(configured)
            .await?
            .0)
    }

    pub async fn replace_configured_interfaces_tracking(
        &self,
        configured: &[ConfiguredInterface],
    ) -> Result<(Vec<InterfaceOwnership>, Vec<String>)> {
        let mut desired: BTreeMap<&str, &ConfiguredInterface> = BTreeMap::new();
        for entry in configured {
            if !valid_interface_name(&entry.interface)
                || !valid_provider_id(&entry.provider_id)
                || desired.insert(entry.interface.as_str(), entry).is_some()
            {
                self.invalidate_network_configuration("config").await?;
                return Err(ApiError::InvalidArg);
            }
        }

        let mut observe = Vec::new();
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let existing = load_all_ownership(&tx)?;
        let existing_names: BTreeSet<String> =
            existing.iter().map(|row| row.interface.clone()).collect();

        for row in &existing {
            if pending_transfer_blocks_interface(&tx, &row.interface)? {
                let unchanged = desired.get(row.interface.as_str()).is_some_and(|entry| {
                    row.configured_provider_id.as_deref() == Some(entry.provider_id.as_str())
                        && row.configured_backend == Some(entry.backend)
                });
                if unchanged {
                    continue;
                }
                return Err(ApiError::Conflict);
            }
            match desired.get(row.interface.as_str()) {
                None => {
                    if row.configured_provider_id.is_some() {
                        let generation = row.generation.checked_add(1).ok_or(ApiError::Failed)?;
                        tx.execute(
                            "UPDATE network_interface_ownership
                             SET generation = ?, configured_provider_id = NULL,
                                 configured_backend = NULL, verified_provider_id = NULL,
                                 verified_backend = NULL, verified_provider_epoch = NULL,
                                 service_owner = NULL, link_identity = NULL, state = 'unconfigured',
                                 reason = 'unconfigured', updated_at = datetime('now')
                             WHERE interface = ?",
                            params![generation as i64, row.interface],
                        )
                        .map_err(|_| ApiError::Failed)?;
                        delete_claims(&tx, &row.interface)?;
                    }
                }
                Some(entry) => {
                    let unchanged = row.configured_provider_id.as_deref()
                        == Some(entry.provider_id.as_str())
                        && row.configured_backend == Some(entry.backend);
                    if !unchanged {
                        let generation = row.generation.checked_add(1).ok_or(ApiError::Failed)?;
                        tx.execute(
                            "UPDATE network_interface_ownership
                             SET generation = ?, configured_provider_id = ?,
                                 configured_backend = ?, verified_provider_id = NULL,
                                 verified_backend = NULL, verified_provider_epoch = NULL,
                                 service_owner = NULL, link_identity = NULL, state = 'unresolved',
                                 reason = 'config_changed', updated_at = datetime('now')
                             WHERE interface = ?",
                            params![
                                generation as i64,
                                entry.provider_id,
                                entry.backend.as_str(),
                                row.interface,
                            ],
                        )
                        .map_err(|_| ApiError::Failed)?;
                        delete_claims(&tx, &row.interface)?;
                        observe.push(row.interface.clone());
                    } else if row.state != OwnershipState::Verified {
                        observe.push(row.interface.clone());
                    }
                }
            }
        }

        for entry in desired.values() {
            if existing_names.contains(&entry.interface) {
                continue;
            }
            tx.execute(
                "INSERT INTO network_interface_ownership
                 (interface, generation, configured_provider_id, configured_backend,
                  state, reason)
                 VALUES (?, 0, ?, ?, 'unresolved', 'configured')",
                params![entry.interface, entry.provider_id, entry.backend.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
            observe.push(entry.interface.clone());
        }

        let rows = load_all_ownership(&tx)?;
        self.commit_ownership(tx)?;
        Ok((rows, observe))
    }

    pub async fn begin_network_observation(&self, interface: &str) -> Result<u64> {
        self.start_network_observation(interface, None).await
    }

    pub async fn restart_network_observation(
        &self,
        interface: &str,
        interrupted: u64,
    ) -> Result<u64> {
        self.start_network_observation(interface, Some(interrupted))
            .await
    }

    async fn start_network_observation(
        &self,
        interface: &str,
        interrupted: Option<u64>,
    ) -> Result<u64> {
        if !valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let row = load_ownership(&tx, interface)?.ok_or(ApiError::NotFound)?;
        if row.configured_provider_id.is_none() || row.configured_backend.is_none() {
            return Err(ApiError::Conflict);
        }
        if self.has_active_write_fence(interface)?
            || pending_transfer_blocks_interface(&tx, interface)?
        {
            return Err(ApiError::Conflict);
        }
        if let Some(previous) = interrupted {
            // The monitor may already have revoked this exact in-flight generation.
            let active = row.state == OwnershipState::Observing && row.generation == previous;
            if !active && !row.revoked_by_link_change(previous) {
                return Err(ApiError::Conflict);
            }
        }
        let generation = row.generation.checked_add(1).ok_or(ApiError::Failed)?;
        delete_claims(&tx, interface)?;
        tx.execute(
            "UPDATE network_interface_ownership
             SET generation = ?, verified_provider_id = NULL, verified_backend = NULL,
                 verified_provider_epoch = NULL, service_owner = NULL, link_identity = NULL,
                 state = 'observing', reason = NULL, updated_at = datetime('now')
             WHERE interface = ? AND generation = ?",
            params![generation as i64, interface, row.generation as i64],
        )
        .map_err(|_| ApiError::Failed)?;
        self.commit_ownership(tx)?;
        Ok(generation)
    }

    pub async fn commit_network_observation(
        &self,
        interface: &str,
        generation: u64,
        outcome: NetworkObservationOutcome,
    ) -> Result<InterfaceOwnership> {
        if !valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let row = load_ownership(&tx, interface)?.ok_or(ApiError::NotFound)?;
        if row.generation != generation || row.state != OwnershipState::Observing {
            return Err(ApiError::Conflict);
        }
        if pending_transfer_blocks_interface(&tx, interface)? {
            return Err(ApiError::Conflict);
        }
        let configured_id = row
            .configured_provider_id
            .as_deref()
            .ok_or(ApiError::Conflict)?;
        let configured_backend = row.configured_backend.ok_or(ApiError::Conflict)?;
        match outcome {
            NetworkObservationOutcome::Verified {
                provider_id,
                backend,
                provider_epoch,
                service_owner,
                link_identity,
            } => {
                let provider_epoch =
                    i64::try_from(provider_epoch).map_err(|_| ApiError::Conflict)?;
                if provider_id != configured_id
                    || backend != configured_backend
                    || provider_epoch == 0
                    || !valid_provider_id(&provider_id)
                    || !valid_unique_owner(&service_owner)
                    || backend.link_path(&link_identity).is_none()
                {
                    return Err(ApiError::Conflict);
                }
                tx.execute(
                    "UPDATE network_interface_ownership
                     SET verified_provider_id = ?, verified_backend = ?,
                         verified_provider_epoch = ?, service_owner = ?,
                         link_identity = ?, state = 'verified',
                         reason = NULL, updated_at = datetime('now')
                     WHERE interface = ? AND generation = ?",
                    params![
                        provider_id,
                        backend.as_str(),
                        provider_epoch,
                        service_owner,
                        link_identity,
                        interface,
                        generation as i64,
                    ],
                )
                .map_err(|_| ApiError::Failed)?;
            }
            NetworkObservationOutcome::Unresolved => {
                update_invalidated(
                    &tx,
                    interface,
                    generation,
                    OwnershipState::Unresolved,
                    Some("unresolved"),
                )?;
                delete_claims(&tx, interface)?;
            }
            NetworkObservationOutcome::Conflict => {
                update_invalidated(
                    &tx,
                    interface,
                    generation,
                    OwnershipState::Conflict,
                    Some("conflict"),
                )?;
                delete_claims(&tx, interface)?;
            }
            NetworkObservationOutcome::Mismatch => {
                update_invalidated(
                    &tx,
                    interface,
                    generation,
                    OwnershipState::Mismatch,
                    Some("mismatch"),
                )?;
                delete_claims(&tx, interface)?;
            }
        }
        let committed = load_ownership(&tx, interface)?.ok_or(ApiError::Failed)?;
        self.commit_ownership(tx)?;
        Ok(committed)
    }

    pub async fn invalidate_network_ownership(
        &self,
        interface: Option<&str>,
        backend: Option<EthernetBackend>,
        reason: &str,
    ) -> Result<Vec<String>> {
        if !valid_reason(reason) {
            return Err(ApiError::InvalidArg);
        }
        if let Some(interface) = interface {
            if !valid_interface_name(interface) {
                return Err(ApiError::InvalidArg);
            }
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let rows = load_all_ownership(&tx)?;
        let mut affected = Vec::new();
        for row in rows {
            if row.configured_provider_id.is_none()
                || pending_transfer_blocks_interface(&tx, &row.interface)?
            {
                continue;
            }
            if interface.is_some_and(|name| name != row.interface) {
                continue;
            }
            if backend.is_some_and(|backend| {
                row.configured_backend != Some(backend) && row.verified_backend != Some(backend)
            }) {
                continue;
            }
            let generation = row.generation.checked_add(1).ok_or(ApiError::Failed)?;
            update_invalidated(
                &tx,
                &row.interface,
                generation,
                OwnershipState::Invalidated,
                Some(reason),
            )?;
            delete_claims(&tx, &row.interface)?;
            affected.push(row.interface);
        }
        self.commit_ownership(tx)?;
        Ok(affected)
    }

    /// A rejected trusted configuration snapshot removes the configured owner
    /// from every affected row and blocks later refreshes until valid input is
    /// loaded again.
    pub async fn invalidate_network_configuration(&self, reason: &str) -> Result<Vec<String>> {
        self.revoke_unmatched_assignments(&[], reason).await
    }

    pub(crate) async fn revoke_unmatched_assignments(
        &self,
        policy: &[ConfiguredInterface],
        reason: &str,
    ) -> Result<Vec<String>> {
        if !valid_reason(reason) {
            return Err(ApiError::InvalidArg);
        }
        let desired: BTreeMap<_, _> = policy
            .iter()
            .map(|entry| (entry.interface.as_str(), entry.backend))
            .collect();
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let rows = load_all_ownership(&tx)?;
        let mut affected = Vec::new();
        for row in rows {
            if row.configured_provider_id.is_none()
                || desired.get(row.interface.as_str()).copied() == row.configured_backend
                || pending_transfer_blocks_interface(&tx, &row.interface)?
            {
                continue;
            }
            let generation = row.generation.checked_add(1).ok_or(ApiError::Failed)?;
            tx.execute(
                "UPDATE network_interface_ownership
                 SET generation = ?, configured_provider_id = NULL,
                     configured_backend = NULL, verified_provider_id = NULL,
                     verified_backend = NULL, verified_provider_epoch = NULL,
                     service_owner = NULL, link_identity = NULL, state = 'invalidated',
                     reason = ?, updated_at = datetime('now')
                 WHERE interface = ?",
                params![generation as i64, reason, row.interface],
            )
            .map_err(|_| ApiError::Failed)?;
            delete_claims(&tx, &row.interface)?;
            affected.push(row.interface);
        }
        self.commit_ownership(tx)?;
        Ok(affected)
    }

    /// Invalidate only the caller's own observation generation. A stale reply
    /// cannot wipe state committed by a newer generation.
    pub async fn invalidate_network_observation_token(
        &self,
        interface: &str,
        generation: u64,
        backend: EthernetBackend,
        reason: &str,
    ) -> Result<()> {
        if !valid_interface_name(interface) || !valid_reason(reason) {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let row = load_ownership(&tx, interface)?.ok_or(ApiError::NotFound)?;
        if row.generation != generation
            || row.configured_backend != Some(backend)
            || pending_transfer_blocks_interface(&tx, interface)?
        {
            return Err(ApiError::Conflict);
        }
        update_invalidated(
            &tx,
            interface,
            generation.checked_add(1).ok_or(ApiError::Failed)?,
            OwnershipState::Invalidated,
            Some(reason),
        )?;
        delete_claims(&tx, interface)?;
        self.commit_ownership(tx)
    }

    pub async fn invalidate_network_object(
        &self,
        backend: EthernetBackend,
        path: &str,
        reason: &str,
    ) -> Result<Vec<String>> {
        let (affected, _) = self
            .apply_network_change(backend, Some(path), false, Some(reason))
            .await?;
        Ok(affected)
    }

    /// Revoke known bindings and suspend every other possibly affected claim
    /// in one transaction, before the monitor starts any provider reads.
    pub async fn begin_network_rechecks(
        &self,
        backend: EthernetBackend,
        path: Option<&str>,
        present: bool,
    ) -> Result<Vec<(InterfaceOwnership, i64)>> {
        let reason = if path.is_some() {
            "link_changed"
        } else {
            "owner_changed"
        };
        let (_, checks) = self
            .apply_network_change(backend, path, present, Some(reason))
            .await?;
        Ok(checks)
    }

    pub(crate) async fn recheck_network_status(
        &self,
        backend: EthernetBackend,
    ) -> Result<Vec<(InterfaceOwnership, i64)>> {
        // A status transition may leave the device and its owner unchanged.
        let (_, checks) = self.apply_network_change(backend, None, true, None).await?;
        Ok(checks)
    }

    async fn apply_network_change(
        &self,
        backend: EthernetBackend,
        path: Option<&str>,
        present: bool,
        reason: Option<&str>,
    ) -> Result<(Vec<String>, Vec<(InterfaceOwnership, i64)>)> {
        if reason.is_some_and(|value| !valid_reason(value))
            || path.is_some_and(|path| {
                !path.starts_with('/') || path.len() > 512 || path.chars().any(char::is_control)
            })
        {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let mut affected = Vec::new();
        let mut checks = Vec::new();
        if path.is_none() || present {
            // A new complete probe supersedes only this backend's checks.
            // Losing its bus name also establishes absence of competition.
            tx.execute(
                "DELETE FROM network_rechecks WHERE backend = ?",
                params![backend.as_str()],
            )
            .map_err(|_| ApiError::Failed)?;
        }
        for row in load_all_ownership(&tx)? {
            if uncommitted_transfer_blocks_interface(&tx, &row.interface)? {
                continue;
            }
            let matches = row.configured_backend == Some(backend)
                && (path.is_none()
                    || (row.state == OwnershipState::Observing && !present)
                    || (row.verified_backend == Some(backend)
                        && row
                            .link_identity
                            .as_deref()
                            .and_then(|id| backend.link_path(id))
                            == path));
            if let Some(reason) = reason.filter(|_| matches) {
                let generation = row.generation.checked_add(1).ok_or(ApiError::Failed)?;
                update_invalidated(
                    &tx,
                    &row.interface,
                    generation,
                    OwnershipState::Invalidated,
                    Some(reason),
                )?;
                delete_claims(&tx, &row.interface)?;
                affected.push(row.interface);
            } else if present && row.state == OwnershipState::Verified {
                tx.execute(
                    "INSERT INTO network_rechecks (interface, generation, backend)
                     VALUES (?, ?, ?)",
                    params![row.interface, row.generation as i64, backend.as_str()],
                )
                .map_err(|_| ApiError::Failed)?;
                checks.push((row, tx.last_insert_rowid()));
            }
        }
        self.commit_ownership(tx)?;
        Ok((affected, checks))
    }

    pub async fn finish_network_recheck(&self, check: i64, confirmed: bool) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        let pending: Option<(String, i64)> = tx
            .query_row(
                "SELECT interface, generation FROM network_rechecks
                 JOIN network_interface_ownership USING (interface, generation)
                 WHERE check_id = ? AND state = 'verified'",
                params![check],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let Some((interface, generation)) = pending else {
            return Ok(());
        };
        if uncommitted_transfer_blocks_interface(&tx, &interface)? {
            tx.execute(
                "DELETE FROM network_rechecks WHERE check_id = ?",
                params![check],
            )
            .map_err(|_| ApiError::Failed)?;
            tx.commit().map_err(|_| ApiError::Failed)?;
            return Ok(());
        }
        if confirmed {
            tx.execute(
                "DELETE FROM network_rechecks WHERE check_id = ?",
                params![check],
            )
            .map_err(|_| ApiError::Failed)?;
        } else {
            let generation = u64::try_from(generation).map_err(|_| ApiError::Failed)?;
            update_invalidated(
                &tx,
                &interface,
                generation.checked_add(1).ok_or(ApiError::Failed)?,
                OwnershipState::Invalidated,
                Some("competing_backend"),
            )?;
            delete_claims(&tx, &interface)?;
        }
        self.commit_ownership(tx)
    }

    pub async fn claim_network_execution(
        &self,
        interface: &str,
        claim_id: &str,
        provider_id: &str,
        backend: EthernetBackend,
        observation_generation: u64,
        operation: &str,
        provider_epoch: u64,
    ) -> Result<InterfaceClaim> {
        if !valid_interface_name(interface)
            || !valid_claim_id(claim_id)
            || !valid_provider_id(provider_id)
            || !valid_operation(operation)
        {
            return Err(ApiError::InvalidArg);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        self.require_idle_interface(&tx, interface)?;
        require_verified_owner(
            &tx,
            interface,
            provider_id,
            backend,
            observation_generation,
            provider_epoch,
        )?;
        let non_ethernet_row: bool = tx
            .query_row(
                "SELECT 1 FROM links WHERE name = ? AND link_type IN ('wifi', 'vpn-profile')",
                params![interface],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?
            .unwrap_or(false);
        if non_ethernet_row {
            return Err(ApiError::Conflict);
        }
        let inserted = tx
            .execute(
                "INSERT INTO network_execution_claims
             (interface, claim_id, provider_id, backend, observation_generation,
              provider_epoch, operation)
             VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                params![
                    interface,
                    claim_id,
                    provider_id,
                    backend.as_str(),
                    observation_generation as i64,
                    provider_epoch as i64,
                    operation,
                ],
            )
            .map_err(|_| ApiError::Failed)?;
        if inserted != 1 {
            return Err(ApiError::Conflict);
        }
        let reservation_id = tx.last_insert_rowid();
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(InterfaceClaim {
            reservation_id,
            claim_id: claim_id.to_owned(),
            interface: interface.to_owned(),
            provider_id: provider_id.to_owned(),
            backend,
            observation_generation,
            provider_epoch,
            operation: operation.to_owned(),
        })
    }

    pub async fn validate_network_claim(&self, claim: &InterfaceClaim) -> Result<InterfaceClaim> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction().map_err(|_| ApiError::Failed)?;
        if !claim.is_reserved(&tx)? {
            return Err(ApiError::NotFound);
        }
        if pending_transfer_blocks_interface(&tx, &claim.interface)? {
            return Err(ApiError::Conflict);
        }
        require_verified_owner(
            &tx,
            &claim.interface,
            &claim.provider_id,
            claim.backend,
            claim.observation_generation,
            claim.provider_epoch,
        )?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(claim.clone())
    }

    pub async fn release_network_claim(&self, claim: &InterfaceClaim) -> Result<bool> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        if !claim.is_reserved(&tx)? {
            return Ok(false);
        }
        let changed = tx
            .execute(
                "DELETE FROM network_execution_claims WHERE reservation_id = ?",
                params![claim.reservation_id],
            )
            .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)?;
        self.wake_policy(&claim.interface);
        Ok(changed == 1)
    }

    fn wake_policy(&self, interface: &str) {
        if let Ok(mut fences) = self.network_write_fences.lock() {
            fences.wake_policy(interface);
        }
    }

    pub(super) fn require_idle_interface(&self, conn: &Connection, interface: &str) -> Result<()> {
        let wake = self.providers.policy_wakeup(interface)?;
        let mut fences = self
            .network_write_fences
            .lock()
            .map_err(|_| ApiError::ServiceUnavailable)?;
        if fences.active.contains(interface)
            || has_execution_claim(conn, interface)?
            || pending_transfer_blocks_interface(conn, interface)?
        {
            // Register under both locks so release cannot race the busy check.
            if let Some(tx) = wake {
                fences.waiting_policy.insert(interface.to_owned(), tx);
            }
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    pub(crate) async fn network_write_candidate(
        &self,
        interface: &str,
    ) -> Result<(InterfaceOwnership, Option<i64>)> {
        if !valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let conn = self.conn.lock().await;
        let row = load_ownership(&conn, interface)?.ok_or(ApiError::NotFound)?;
        self.require_idle_interface(&conn, interface)?;
        if !confirmed(&conn, &row)? {
            return Err(ApiError::Conflict);
        }
        Ok((row, self.last_network_write(interface)?))
    }

    pub async fn interface_ownership(&self, interface: &str) -> Result<InterfaceOwnership> {
        if !valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let conn = self.conn.lock().await;
        let sql = format!(
            "SELECT {OWNERSHIP_COLUMNS} FROM network_interface_ownership WHERE interface = ?"
        );
        conn.query_row(&sql, params![interface], ownership_row)
            .optional()
            .map_err(|_| ApiError::Failed)?
            .ok_or(ApiError::NotFound)
    }

    pub async fn network_ownership_snapshot(&self) -> Result<Vec<InterfaceOwnership>> {
        let conn = self.conn.lock().await;
        load_all_ownership(&conn)
    }

    pub(super) async fn network_invalidate_after_restart(&self) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "CREATE TEMP TABLE network_rechecks (
                 check_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 interface TEXT NOT NULL,
                 generation INTEGER NOT NULL,
                 backend TEXT NOT NULL,
                 UNIQUE(interface, backend)
             )",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.execute("DELETE FROM network_execution_claims", [])
            .map_err(|_| ApiError::Failed)?;
        tx.execute(
            "UPDATE network_interface_ownership
             SET generation = generation + 1, verified_provider_id = NULL,
                 verified_backend = NULL, verified_provider_epoch = NULL,
                 service_owner = NULL, link_identity = NULL,
                 state = CASE WHEN configured_provider_id IS NULL THEN 'unconfigured' ELSE 'unresolved' END,
                 reason = CASE WHEN configured_provider_id IS NULL THEN NULL ELSE 'restart' END,
                 updated_at = datetime('now')",
            [],
        )
        .map_err(|_| ApiError::Failed)?;
        tx.commit().map_err(|_| ApiError::Failed)
    }
}
