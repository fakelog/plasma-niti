use super::{ApiError, ConnectionState, DisconnectReason, OperationId, ProfileId, Result, StateManager};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Deserialize;

#[derive(Clone, Copy)]
pub struct VpnInitiator<'a> {
    pub sender: &'a str,
    pub uid: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DiagnosticEntry {
    pub ts: u64,
    pub level: &'static str,
    pub message: &'static str,
}

#[derive(Deserialize)]
struct DiagnosticEvent {
    state: ConnectionState,
    reason: Option<DisconnectReason>,
}

impl DiagnosticEvent {
    fn entry(self, ts: u64) -> Result<DiagnosticEntry> {
        use ConnectionState::*;
        let (level, message) = match (self.state, self.reason) {
            (Validating, None) => ("info", "Validating"),
            (PreparingCredentials, None) => ("info", "PreparingCredentials"),
            (StartingProvider, None) => ("info", "StartingProvider"),
            (Connecting, None) => ("info", "Connecting"),
            (ApplyingNetworkPolicy, None) => ("info", "ApplyingNetworkPolicy"),
            (Connected, None) => ("info", "Connected"),
            (Disconnected, Some(DisconnectReason::Requested)) => ("info", "Disconnected"),
            (Disconnected, Some(DisconnectReason::Cancelled)) => ("info", "Cancelled"),
            (Disconnected, Some(DisconnectReason::Failed)) => ("error", "Failed"),
            (Disconnected, Some(DisconnectReason::Lost)) => ("warning", "Lost"),
            _ => return Err(ApiError::ServiceUnavailable),
        };
        Ok(DiagnosticEntry { ts, level, message })
    }
}

pub(super) fn initialize(conn: &Connection) -> Result<()> {
    // Unique bus names can be reused after a restart. Never restore a grant from disk.
    conn.execute(
        "CREATE TEMP TABLE vpn_diagnostics (
             operation_id TEXT PRIMARY KEY,
             sender TEXT NOT NULL, uid INTEGER NOT NULL,
             link_name TEXT NOT NULL, profile_id TEXT NOT NULL,
             first_event INTEGER NOT NULL
         )",
        [],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(())
}

pub(super) fn bind(
    tx: &Transaction<'_>,
    operation: &OperationId,
    link: &str,
    profile: &ProfileId,
    initiator: VpnInitiator<'_>,
) -> Result<()> {
    tx.execute(
        "INSERT INTO temp.vpn_diagnostics
         SELECT c.operation_id, ?, ?, c.link_name, c.profile_id, ?
         FROM connection_states c JOIN links l ON l.name = c.link_name
         WHERE c.operation_id = ? AND c.link_name = ? AND c.profile_id = ?
           AND l.link_type = 'vpn-profile'",
        params![
            initiator.sender,
            initiator.uid,
            tx.last_insert_rowid(),
            operation.as_str(),
            link,
            profile.as_str(),
        ],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(())
}

pub(super) fn prune(tx: &Transaction<'_>) -> Result<()> {
    tx.execute(
        "DELETE FROM temp.vpn_diagnostics
         WHERE operation_id IN (SELECT id FROM operations WHERE status = 'pruned')",
        [],
    )
    .map_err(|_| ApiError::Failed)?;
    Ok(())
}

impl StateManager {
    pub async fn vpn_diagnostics(
        &self,
        operation: &str,
        initiator: VpnInitiator<'_>,
        lines: u32,
    ) -> Result<Vec<DiagnosticEntry>> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction().map_err(|_| ApiError::ServiceUnavailable)?;
        let (link, profile, first): (String, String, i64) = tx
            .query_row(
                "SELECT d.link_name, d.profile_id, d.first_event
                 FROM temp.vpn_diagnostics d JOIN operations o ON o.id = d.operation_id
                 WHERE d.operation_id = ? AND d.sender = ? AND d.uid = ?
                   AND o.target_type = 'link' AND o.target_id = d.link_name
                   AND o.operation_kind IN ('connect', 'disconnect')
                   AND o.status IN ('running', 'completed', 'cancelled')",
                params![operation, initiator.sender, initiator.uid],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ApiError::ServiceUnavailable)?
            .ok_or(ApiError::NotFound)?;
        let mut stmt = tx
            .prepare(
                "SELECT unixepoch(created_at) * 1000000, payload
                 FROM event_journal
                 WHERE operation_id = ?1 AND event_type = 'ConnectionStateChanged' AND id >= ?2
                   AND json_extract(payload, '$.operation_id') = ?1
                   AND json_extract(payload, '$.link_name') = ?3
                   AND json_extract(payload, '$.profile_id') = ?4
                 ORDER BY id DESC LIMIT ?5",
            )
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let rows = stmt
            .query_map(params![operation, first, link, profile, lines], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let mut entries = Vec::new();
        for row in rows {
            let (ts, payload) = row.map_err(|_| ApiError::ServiceUnavailable)?;
            let ts = u64::try_from(ts).map_err(|_| ApiError::ServiceUnavailable)?;
            let event: DiagnosticEvent =
                serde_json::from_str(&payload).map_err(|_| ApiError::ServiceUnavailable)?;
            entries.push(event.entry(ts)?);
        }
        entries.reverse();
        Ok(entries)
    }
}
