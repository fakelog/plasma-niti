//! Daemon journal only (MED-7, ADR 0009 §5). No anchor or CA data lives here.

use super::{
    ApiError, CredentialChange, CredentialChangeType, CredentialId, OperationId, Result, StateManager,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Parameters {
    uid: u32,
    trusted: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TrustRequest {
    operation_id: OperationId,
    credential_id: CredentialId,
    parameters: Parameters,
}

impl TrustRequest {
    /// The daemon supplies the original bus sender's UID after polkit approval.
    pub fn new(uid: u32, id: &str, trusted: bool, token: String) -> Result<Self> {
        if !CredentialId::is_valid(id) {
            return Err(ApiError::InvalidArg);
        }
        Ok(Self {
            operation_id: if token.is_empty() {
                OperationId::new()
            } else {
                OperationId::from_string(token)
            },
            credential_id: CredentialId::new(id.to_ascii_lowercase())
                .map_err(|_| ApiError::InvalidArg)?,
            parameters: Parameters { uid, trusted },
        })
    }

    pub fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }

    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    pub fn trusted(&self) -> bool {
        self.parameters.trusted
    }

    pub fn initiator_uid(&self) -> u32 {
        self.parameters.uid
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum TrustAdmission {
    Reserved,
    Replay,
}

/// Only definitive executor answers. Transport loss leaves the reservation open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub enum TrustOutcome {
    Applied,
    Unchanged,
    NotFound,
    RolledBack,
    /// Negative durable fence from a persisted executor answer (`Ok(NotApplied)`),
    /// distinct from the stored `Err(Failed)` rollback replay.
    NotApplied,
}

impl TryFrom<String> for TrustOutcome {
    type Error = ApiError;

    fn try_from(name: String) -> Result<Self> {
        match name.as_str() {
            "Applied" => Ok(Self::Applied),
            "Unchanged" => Ok(Self::Unchanged),
            "NotFound" => Ok(Self::NotFound),
            "RolledBack" => Ok(Self::RolledBack),
            "NotApplied" => Ok(Self::NotApplied),
            _ => Err(ApiError::ServiceUnavailable),
        }
    }
}

impl TrustOutcome {
    fn reply(self) -> Result<()> {
        match self {
            Self::Applied | Self::Unchanged => Ok(()),
            Self::NotFound => Err(ApiError::NotFound),
            Self::RolledBack | Self::NotApplied => Err(ApiError::Failed),
        }
    }
}

enum Record {
    Vacant,
    Running,
    Completed(TrustOutcome),
}

fn lookup(tx: &Connection, request: &TrustRequest) -> Result<Record> {
    let row = tx
        .query_row(
            "SELECT operation_kind, target_id, payload, status, result
             FROM operations WHERE id = ?",
            [request.operation_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|_| ApiError::ServiceUnavailable)?;
    let Some((kind, id, payload, status, result)) = row else {
        return Ok(Record::Vacant);
    };
    // Legacy local-only records have no UID and cannot authorize a replay.
    if kind != "trust"
        || id != request.credential_id.as_str()
        || serde_json::from_str::<Parameters>(&payload).ok().as_ref() != Some(&request.parameters)
    {
        return Err(ApiError::Conflict);
    }
    match (status.as_str(), result) {
        ("running", None) => Ok(Record::Running),
        ("completed", Some(value)) => serde_json::from_str(&value)
            .map(Record::Completed)
            .map_err(|_| ApiError::ServiceUnavailable),
        _ => Err(ApiError::ServiceUnavailable),
    }
}

fn open_reservation(conn: &Connection) -> Result<Option<TrustRequest>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, target_id, payload,
                    status = 'running' AND target_type = 'credential'
                    AND result IS NULL AND error IS NULL AND completed_at IS NULL
             FROM operations WHERE operation_kind = 'trust' AND status <> 'completed'",
        )
        .map_err(|_| ApiError::ServiceUnavailable)?;
    let mut rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })
        .map_err(|_| ApiError::ServiceUnavailable)?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    let (token, id, payload, valid) = row.map_err(|_| ApiError::ServiceUnavailable)?;
    if !valid || rows.next().is_some() || token.is_empty() || id.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(Some(TrustRequest {
        operation_id: OperationId::from_string(token),
        credential_id: CredentialId::new(id).map_err(|_| ApiError::ServiceUnavailable)?,
        parameters: serde_json::from_str(&payload).map_err(|_| ApiError::ServiceUnavailable)?,
    }))
}

impl StateManager {
    /// Authorized preflight only. Admission still rechecks the token in its transaction.
    pub async fn replay_trust(&self, request: &TrustRequest) -> Result<bool> {
        let conn = self.conn.lock().await;
        match lookup(&conn, request)? {
            Record::Completed(outcome) => outcome.reply().map(|()| true),
            Record::Running => Err(ApiError::ServiceUnavailable),
            Record::Vacant => Ok(false),
        }
    }

    /// Call only after authorization, including on retries. Only Reserved permits dispatch.
    pub async fn begin_trust(
        &self,
        request: &TrustRequest,
        store_ready: bool,
    ) -> Result<TrustAdmission> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::ServiceUnavailable)?;
        match lookup(&tx, request)? {
            Record::Completed(outcome) => return outcome.reply().map(|()| TrustAdmission::Replay),
            Record::Running => return Err(ApiError::ServiceUnavailable),
            Record::Vacant => {}
        }
        if !store_ready {
            return Err(ApiError::ServiceUnavailable);
        }
        let payload = serde_json::to_string(&request.parameters).map_err(|_| ApiError::Failed)?;
        let inserted = tx
            .execute(
                "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
                 SELECT ?, 'trust', 'credential', ?, ?, 'running'
                 WHERE NOT EXISTS (
                     SELECT 1 FROM operations WHERE operation_kind = 'trust' AND status <> 'completed'
                 )",
                params![
                    request.operation_id.as_str(),
                    request.credential_id.as_str(),
                    payload
                ],
            )
            .map_err(|_| ApiError::ServiceUnavailable)?;
        if inserted == 0 {
            return Err(ApiError::ServiceUnavailable);
        }
        tx.commit().map_err(|_| ApiError::ServiceUnavailable)?;
        Ok(TrustAdmission::Reserved)
    }

    /// Recover the identity to reconcile with the executor, never permission to reapply.
    pub async fn pending_trust(&self) -> Result<Option<TrustRequest>> {
        let conn = self.conn.lock().await;
        open_reservation(&conn)
    }

    /// Persist the terminal answer and any event atomically before returning the public result.
    pub async fn finish_trust(&self, request: &TrustRequest, outcome: TrustOutcome) -> Result<()> {
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::ServiceUnavailable)?;
        match lookup(&tx, request)? {
            Record::Running if open_reservation(&tx)?.as_ref() == Some(request) => {}
            Record::Completed(saved) if saved == outcome => return saved.reply(),
            _ => return Err(ApiError::Conflict),
        }
        let result = serde_json::to_string(&outcome).map_err(|_| ApiError::ServiceUnavailable)?;
        tx.execute(
            "UPDATE operations SET status = 'completed', result = ?, completed_at = datetime('now')
             WHERE id = ?",
            params![result, request.operation_id.as_str()],
        )
        .map_err(|_| ApiError::ServiceUnavailable)?;
        if outcome == TrustOutcome::Applied {
            self.record_event(
                &tx,
                "CredentialChanged",
                &CredentialChange {
                    credential_id: request.credential_id.clone(),
                    change: if request.trusted() {
                        CredentialChangeType::TrustAdded
                    } else {
                        CredentialChangeType::TrustRemoved
                    },
                    operation_id: request.operation_id.clone(),
                },
            )
            .map_err(|_| ApiError::ServiceUnavailable)?;
        }
        tx.commit().map_err(|_| ApiError::ServiceUnavailable)?;
        outcome.reply()
    }
}
