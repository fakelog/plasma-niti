use std::sync::{Mutex, MutexGuard};

use niti_core::trust_store::{TrustCandidateRow, TrustReceipt};
use niti_core::{ApiError, TrustOutcome};
use crate::ID;
use niti_daemon::other::trust::{TrustCommand, TrustExecutor};

const SUBJECT: &str = "Fixture CA";
const ISSUER: &str = "Fixture Issuer";

#[derive(Default)]
struct State {
    ready: bool,
    source: Option<String>,
    anchor: bool,
    lose_reply: bool,
    rollback: bool,
    fail_query: bool,
    mismatch: bool,
    resolution: Option<TrustReceipt>,
    last_resolution: Option<(String, String, bool)>,
    hidden: Option<TrustReceipt>,
    receipts: Vec<TrustReceipt>,
    writes: usize,
    lookups: usize,
    resolves: usize,
}

pub(super) struct FixtureStore {
    state: Mutex<State>,
}

impl Default for FixtureStore {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                ready: true,
                source: Some(ID.to_string()),
                ..State::default()
            }),
        }
    }
}

impl FixtureStore {
    pub(super) fn set_ready(&self, ready: bool) {
        self.lock().ready = ready;
    }

    pub(super) fn remove_source(&self) {
        self.lock().source = None;
    }

    pub(super) fn lose_reply(&self) {
        self.lock().lose_reply = true;
    }

    pub(super) fn rollback(&self) {
        self.lock().rollback = true;
    }

    pub(super) fn fail_query(&self) {
        self.lock().fail_query = true;
    }

    pub(super) fn mismatch(&self) {
        self.lock().mismatch = true;
    }

    /// Script the answer of the next explicit resolution, without dispatching.
    pub(super) fn script_resolution(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
        outcome: TrustOutcome,
    ) {
        self.lock().resolution = Some(TrustReceipt {
            operation_id: operation_id.to_string(),
            credential_id: credential_id.to_string(),
            trusted,
            outcome,
        });
    }

    pub(super) fn resolutions(&self) -> usize {
        self.lock().resolves
    }

    /// The exact three original fields of the last explicit resolution command.
    pub(super) fn last_resolution(&self) -> Option<(String, String, bool)> {
        self.lock().last_resolution.clone()
    }

    pub(super) fn confirm(&self) {
        let mut state = self.lock();
        if let Some(receipt) = state.hidden.take() {
            state.receipts.push(receipt);
        }
        state.ready = true;
    }

    pub(super) fn writes(&self) -> usize {
        self.lock().writes
    }

    pub(super) fn lookups(&self) -> usize {
        self.lock().lookups
    }

    pub(super) fn anchored(&self) -> bool {
        self.lock().anchor
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

#[async_trait::async_trait]
impl TrustExecutor for FixtureStore {
    async fn ready(&self) -> bool {
        self.lock().ready
    }

    async fn candidates(&self) -> zbus::Result<Vec<TrustCandidateRow>> {
        let state = self.lock();
        if !state.ready {
            return Err(zbus::fdo::Error::ServiceUnknown("fixture unavailable".into()).into());
        }
        let available = state.source.is_some();
        if !available && !state.anchor {
            return Ok(Vec::new());
        }
        Ok(vec![(
            ID.to_string(),
            SUBJECT.to_string(),
            ISSUER.to_string(),
            available,
            state.anchor,
        )])
    }

    async fn apply(&self, command: TrustCommand<'_>, _sender: &str) -> Option<TrustReceipt> {
        let mut state = self.lock();
        state.writes += 1;
        if !state.ready {
            return None;
        }
        let rollback = std::mem::take(&mut state.rollback);
        let lose_reply = std::mem::take(&mut state.lose_reply);
        let outcome = if command.credential_id != ID || (state.source.is_none() && !state.anchor) {
            TrustOutcome::NotFound
        } else if rollback {
            TrustOutcome::RolledBack
        } else if state.anchor == command.trusted {
            TrustOutcome::Unchanged
        } else {
            state.anchor = command.trusted;
            TrustOutcome::Applied
        };
        let receipt = TrustReceipt {
            operation_id: command.operation_id.to_owned(),
            credential_id: command.credential_id.to_owned(),
            trusted: command.trusted,
            outcome,
        };
        if lose_reply {
            state.hidden = Some(receipt);
            state.ready = false;
            return None;
        }
        state.receipts.push(receipt.clone());
        Some(receipt)
    }

    /// Status lookup only: never writes and never synthesizes a receipt, so an
    /// ordinary retry can neither dispatch again nor create a negative; it may
    /// only echo an already-persisted `NotApplied`. `apply` never records one.
    async fn outcome(&self, command: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>> {
        let mut state = self.lock();
        state.lookups += 1;
        if std::mem::take(&mut state.fail_query) {
            return Err(ApiError::Failed);
        }
        let saved = state
            .receipts
            .iter()
            .find(|receipt| receipt.operation_id == command.operation_id)
            .cloned();
        if std::mem::take(&mut state.mismatch) {
            return Ok(saved.map(|mut receipt| {
                receipt.trusted = !receipt.trusted;
                receipt
            }));
        }
        Ok(saved.filter(|receipt| {
            receipt.credential_id == command.credential_id && receipt.trusted == command.trusted
        }))
    }

    /// Explicit resolution only: creates the scripted `NotApplied` answer and
    /// dispatches nothing; the captured command is what the scenario observes.
    async fn resolve(&self, command: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>> {
        let mut state = self.lock();
        state.resolves += 1;
        state.last_resolution = Some((
            command.operation_id.to_owned(),
            command.credential_id.to_owned(),
            command.trusted,
        ));
        Ok(state.resolution.take())
    }
}
