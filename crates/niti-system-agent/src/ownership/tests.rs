//! Regression coverage for ADR 0023 Ethernet ownership transactions.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use niti_core::ApiError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::journal::{tests::state_dir, Journal};
use super::transaction::{OwnershipManager, Platform, Position};

const TOKEN_A: &str = "00000000-0000-0000-0000-000000000001";
const TOKEN_B: &str = "00000000-0000-0000-0000-000000000002";
const TOKEN_C: &str = "00000000-0000-0000-0000-000000000003";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TestSnapshot {
    interface: String,
    source: String,
    target: String,
    config: u64,
}

fn snapshot(source: &str, target: &str, config: u64) -> TestSnapshot {
    TestSnapshot {
        interface: "test-if0".to_owned(),
        source: source.to_owned(),
        target: target.to_owned(),
        config,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    None,
    Applied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fault {
    from: Position,
    to: Position,
    error: ApiError,
    effect: Effect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChangeLog {
    from: Position,
    to: Position,
    applied: bool,
}

struct FakeState {
    interface: String,
    config: u64,
    owner: Option<String>,
    faults: Vec<Fault>,
    log: Vec<ChangeLog>,
    overlap_attempted: bool,
    pending_selector: bool,
}

fn state_for(before: &TestSnapshot, owner: Option<&str>) -> Arc<Mutex<FakeState>> {
    Arc::new(Mutex::new(FakeState {
        interface: before.interface.clone(),
        config: before.config,
        owner: owner.map(str::to_owned),
        faults: Vec::new(),
        log: Vec::new(),
        overlap_attempted: false,
        pending_selector: false,
    }))
}

fn fault(
    state: &Arc<Mutex<FakeState>>,
    from: Position,
    to: Position,
    error: ApiError,
    effect: Effect,
) {
    state.lock().unwrap().faults.push(Fault {
        from,
        to,
        error,
        effect,
    });
}

fn owner(state: &Arc<Mutex<FakeState>>) -> Option<String> {
    state.lock().unwrap().owner.clone()
}

fn assert_owner(state: &Arc<Mutex<FakeState>>, expected: Option<&str>) {
    assert_eq!(owner(state).as_deref(), expected);
}

fn set_owner(state: &Arc<Mutex<FakeState>>, value: Option<&str>) {
    state.lock().unwrap().owner = value.map(str::to_owned);
}

fn set_config(state: &Arc<Mutex<FakeState>>, value: u64) {
    state.lock().unwrap().config = value;
}

fn applied(state: &Arc<Mutex<FakeState>>) -> Vec<(Position, Position)> {
    state
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|entry| entry.applied)
        .map(|entry| (entry.from, entry.to))
        .collect()
}

fn overlap_attempted(state: &Arc<Mutex<FakeState>>) -> bool {
    state.lock().unwrap().overlap_attempted
}

fn position_of(state: &FakeState, before: &TestSnapshot) -> Result<Position, ApiError> {
    if state.interface != before.interface || state.config != before.config {
        return Err(ApiError::Conflict);
    }
    match state.owner.as_deref() {
        None => Ok(Position::Free),
        Some(owner) if owner == before.source.as_str() => Ok(Position::Source),
        Some(owner) if owner == before.target.as_str() => Ok(Position::Target),
        Some(_) => Err(ApiError::Conflict),
    }
}

fn apply_transition(
    state: &mut FakeState,
    before: &TestSnapshot,
    from: Position,
    to: Position,
) -> Result<(), ApiError> {
    let actual = match state.owner.as_deref() {
        None => Position::Free,
        Some(owner) if owner == before.source.as_str() => Position::Source,
        Some(owner) if owner == before.target.as_str() => Position::Target,
        Some(_) => return Err(ApiError::Conflict),
    };
    if actual != from {
        if (to == Position::Target && actual == Position::Source)
            || (to == Position::Source && actual == Position::Target)
        {
            state.overlap_attempted = true;
        }
        return Err(ApiError::Conflict);
    }
    match (from, to) {
        (Position::Source, Position::Free) => state.owner = None,
        (Position::Free, Position::Target) => state.owner = Some(before.target.clone()),
        (Position::Target, Position::Free) => state.owner = None,
        (Position::Free, Position::Source) => state.owner = Some(before.source.clone()),
        _ => return Err(ApiError::InvalidArg),
    }
    Ok(())
}

#[derive(Clone)]
struct TestPlatform {
    state: Arc<Mutex<FakeState>>,
    exit_after: Option<(Position, Position)>,
}

impl TestPlatform {
    fn new(state: Arc<Mutex<FakeState>>) -> Self {
        Self {
            state,
            exit_after: None,
        }
    }
}

fn manager<'a>(
    journal: &'a Journal,
    state: &Arc<Mutex<FakeState>>,
) -> OwnershipManager<'a, TestPlatform> {
    OwnershipManager {
        journal,
        platform: TestPlatform::new(state.clone()),
    }
}

#[async_trait]
impl Platform for TestPlatform {
    type Snapshot = TestSnapshot;

    async fn position(&self, before: &TestSnapshot) -> Result<Position, ApiError> {
        let state = self.state.lock().unwrap();
        if state.pending_selector {
            return Err(ApiError::Conflict);
        }
        position_of(&state, before)
    }

    async fn selector_lag(
        &self,
        before: &TestSnapshot,
        acquiring: bool,
    ) -> Result<bool, ApiError> {
        let state = self.state.lock().unwrap();
        Ok(state.pending_selector && acquiring && position_of(&state, before)? == Position::Free)
    }

    async fn restore_selector(
        &self,
        before: &TestSnapshot,
        selected: bool,
        reversing: bool,
    ) -> Result<(), ApiError> {
        let mut state = self.state.lock().unwrap();
        if state.pending_selector {
            assert!(reversing);
            assert!(!selected);
            assert_eq!(position_of(&state, before)?, Position::Free);
            state.pending_selector = false;
        }
        Ok(())
    }

    async fn change(
        &self,
        before: &TestSnapshot,
        from: Position,
        to: Position,
    ) -> Result<(), ApiError> {
        let actual = self.position(before).await?;
        let mut state = self.state.lock().unwrap();
        if actual != from {
            if (to == Position::Target && actual == Position::Source)
                || (to == Position::Source && actual == Position::Target)
            {
                state.overlap_attempted = true;
            }
            state.log.push(ChangeLog {
                from,
                to,
                applied: false,
            });
            return Err(ApiError::Conflict);
        }
        if let Some(index) = state
            .faults
            .iter()
            .position(|fault| fault.from == from && fault.to == to)
        {
            let fault = state.faults.remove(index);
            if fault.effect == Effect::Applied {
                apply_transition(&mut state, before, from, to)?;
            }
            state.log.push(ChangeLog {
                from,
                to,
                applied: fault.effect == Effect::Applied,
            });
            return Err(fault.error);
        }
        apply_transition(&mut state, before, from, to)?;
        state.log.push(ChangeLog {
            from,
            to,
            applied: true,
        });
        if self.exit_after == Some((from, to)) {
            std::process::exit(0);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DispatchRequest {
    interface: String,
    change: Option<(Position, Position)>,
}

#[derive(Clone)]
struct DispatchPlatform {
    platforms: HashMap<String, TestPlatform>,
    requests: Arc<Mutex<Vec<DispatchRequest>>>,
}

impl DispatchPlatform {
    fn new(platforms: impl IntoIterator<Item = (String, TestPlatform)>) -> Self {
        Self {
            platforms: platforms.into_iter().collect(),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn route(
        &self,
        before: &TestSnapshot,
        change: Option<(Position, Position)>,
    ) -> Result<TestPlatform, ApiError> {
        self.requests.lock().unwrap().push(DispatchRequest {
            interface: before.interface.clone(),
            change,
        });
        self.platforms
            .get(&before.interface)
            .cloned()
            .ok_or(ApiError::Conflict)
    }
}

#[async_trait]
impl Platform for DispatchPlatform {
    type Snapshot = TestSnapshot;

    async fn position(&self, before: &TestSnapshot) -> Result<Position, ApiError> {
        let platform = self.route(before, None)?;
        platform.position(before).await
    }

    async fn selector_lag(
        &self,
        before: &TestSnapshot,
        acquiring: bool,
    ) -> Result<bool, ApiError> {
        let platform = self.route(before, None)?;
        platform.selector_lag(before, acquiring).await
    }

    async fn restore_selector(
        &self,
        before: &TestSnapshot,
        selected: bool,
        reversing: bool,
    ) -> Result<(), ApiError> {
        let platform = self.route(before, None)?;
        platform.restore_selector(before, selected, reversing).await
    }

    async fn change(
        &self,
        before: &TestSnapshot,
        from: Position,
        to: Position,
    ) -> Result<(), ApiError> {
        let platform = self.route(before, Some((from, to)))?;
        platform.change(before, from, to).await
    }
}

fn dispatch_manager<'a>(
    journal: &'a Journal,
    platform: &DispatchPlatform,
) -> OwnershipManager<'a, DispatchPlatform> {
    OwnershipManager {
        journal,
        platform: platform.clone(),
    }
}

fn record(journal: &Journal) -> Option<Value> {
    journal.load::<Value>().unwrap()
}

fn assert_pending(journal: &Journal, serial: u64, token: &str, phase: &str) -> Value {
    let record = record(journal).expect("pending record");
    assert_eq!(record["version"].as_u64(), Some(1));
    assert_eq!(record["serial"].as_u64(), Some(serial));
    assert_eq!(record["token"].as_str(), Some(token));
    assert_eq!(record["status"]["Pending"]["phase"].as_str(), Some(phase));
    assert_eq!(record["status"]["Pending"].as_object().unwrap().len(), 2);
    record
}

fn assert_settled(journal: &Journal, serial: u64, token: &str, committed: bool) {
    let record = record(journal).expect("settled record");
    assert_eq!(record["version"].as_u64(), Some(1));
    assert_eq!(record["serial"].as_u64(), Some(serial));
    assert_eq!(record["token"].as_str(), Some(token));
    assert_eq!(
        record["status"]["Settled"]["committed"].as_bool(),
        Some(committed)
    );
    assert_eq!(record["status"]["Settled"].as_object().unwrap().len(), 1);
}

#[tokio::test]
async fn stage_and_finish_commit_in_both_directions() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let first = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&first, Some(&first.source));
    manager(&journal, &state)
        .stage(1, TOKEN_A, &first)
        .await
        .unwrap();
    assert_pending(&journal, 1, TOKEN_A, "Acquired");
    assert_owner(&state, Some("networkd"));
    assert_eq!(
        applied(&state),
        vec![
            (Position::Source, Position::Free),
            (Position::Free, Position::Target),
        ]
    );
    assert!(!overlap_attempted(&state));
    manager(&journal, &state)
        .finish(1, TOKEN_A, true)
        .await
        .unwrap();
    assert_settled(&journal, 1, TOKEN_A, true);
    assert_owner(&state, Some("networkd"));

    let second = snapshot("networkd", "networkmanager", 1);
    manager(&journal, &state)
        .stage(2, TOKEN_B, &second)
        .await
        .unwrap();
    let pending = assert_pending(&journal, 2, TOKEN_B, "Acquired");
    assert_eq!(
        pending["status"]["Pending"]["before"]["source"].as_str(),
        Some("networkd")
    );
    assert_eq!(
        pending["status"]["Pending"]["before"]["target"].as_str(),
        Some("networkmanager")
    );
    assert_owner(&state, Some("networkmanager"));
    assert_eq!(
        applied(&state),
        vec![
            (Position::Source, Position::Free),
            (Position::Free, Position::Target),
            (Position::Source, Position::Free),
            (Position::Free, Position::Target),
        ]
    );
    assert!(!overlap_attempted(&state));
    manager(&journal, &state)
        .finish(2, TOKEN_B, true)
        .await
        .unwrap();
    assert_settled(&journal, 2, TOKEN_B, true);
    assert_owner(&state, Some("networkmanager"));
}

#[tokio::test]
async fn stage_and_rollback_never_overlap_providers() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    manager(&journal, &state)
        .stage(1, TOKEN_A, &before)
        .await
        .unwrap();
    assert_eq!(
        applied(&state),
        vec![
            (Position::Source, Position::Free),
            (Position::Free, Position::Target),
        ]
    );
    assert!(!overlap_attempted(&state));

    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert_eq!(
        applied(&state),
        vec![
            (Position::Source, Position::Free),
            (Position::Free, Position::Target),
            (Position::Target, Position::Free),
            (Position::Free, Position::Source),
        ]
    );
    assert!(!overlap_attempted(&state));
    assert_settled(&journal, 1, TOKEN_A, false);
}

#[tokio::test]
async fn stage_requires_confirmed_source_state() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    for initial in [None, Some("networkd")] {
        let state = state_for(&before, initial);
        assert_eq!(
            manager(&journal, &state)
                .stage(1, TOKEN_A, &before)
                .await,
            Err(ApiError::Conflict)
        );
        assert!(record(&journal).is_none());
        assert_owner(&state, initial);
        assert!(applied(&state).is_empty());
        assert!(!overlap_attempted(&state));
    }
}

#[tokio::test]
async fn stage_and_finish_validate_serial_and_token() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    let invalid = "00000000-0000-0000-0000-00000000000x";
    for (serial, token) in [(0, TOKEN_A), (1, invalid)] {
        assert_eq!(
            manager(&journal, &state)
                .stage(serial, token, &before)
                .await,
            Err(ApiError::InvalidArg)
        );
        assert_eq!(
            manager(&journal, &state)
                .finish(serial, token, false)
                .await,
            Err(ApiError::InvalidArg)
        );
    }
    assert!(record(&journal).is_none());
    assert!(applied(&state).is_empty());
}

#[tokio::test]
async fn lost_release_reply_quarantines_and_rolls_back_after_reopen() {
    let dir = state_dir();
    let before = snapshot("networkmanager", "networkd", 1);
    {
        let journal = Journal::fixture(dir.path()).unwrap();
        let state = state_for(&before, Some(&before.source));
        fault(
            &state,
            Position::Source,
            Position::Free,
            ApiError::ServiceUnavailable,
            Effect::Applied,
        );
        assert_eq!(
            manager(&journal, &state)
                .stage(1, TOKEN_A, &before)
                .await,
            Err(ApiError::ServiceUnavailable)
        );
        assert_pending(&journal, 1, TOKEN_A, "Releasing");
        assert_owner(&state, None);
        assert_eq!(manager(&journal, &state).idle(), Err(ApiError::Conflict));
        assert_eq!(
            manager(&journal, &state)
                .stage(2, TOKEN_B, &before)
                .await,
            Err(ApiError::Conflict)
        );
        assert_eq!(
            manager(&journal, &state)
                .finish(1, TOKEN_A, true)
                .await,
            Err(ApiError::Conflict)
        );
        assert_eq!(
            applied(&state),
            vec![(Position::Source, Position::Free)]
        );
    }
    let journal = Journal::fixture(dir.path()).unwrap();
    let state = state_for(&before, None);
    assert_eq!(manager(&journal, &state).idle(), Err(ApiError::Conflict));
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, true)
            .await,
        Err(ApiError::Conflict)
    );
    assert!(applied(&state).is_empty());
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert_eq!(
        applied(&state),
        vec![(Position::Free, Position::Source)]
    );
    assert_settled(&journal, 1, TOKEN_A, false);
    assert_eq!(manager(&journal, &state).idle(), Ok(()));
}

#[tokio::test]
async fn recovery_after_selector_write_requires_networkd_confirmation() {
    let dir = state_dir();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    let neighbor_before = TestSnapshot {
        interface: "test-if1".to_owned(),
        ..before.clone()
    };
    let neighbor = state_for(&neighbor_before, Some(&neighbor_before.source));
    let platform = DispatchPlatform::new([
        (before.interface.clone(), TestPlatform::new(state.clone())),
        (neighbor_before.interface.clone(), TestPlatform::new(neighbor.clone())),
    ]);
    {
        let journal = Journal::fixture(dir.path()).unwrap();
        fault(&state, Position::Free, Position::Target, ApiError::ServiceUnavailable, Effect::Applied);
        assert_eq!(
            dispatch_manager(&journal, &platform)
                .stage(1, TOKEN_A, &before)
                .await,
            Err(ApiError::ServiceUnavailable)
        );
        assert_pending(&journal, 1, TOKEN_A, "Acquiring");
        assert_owner(&neighbor, Some(&neighbor_before.source));
        assert!(applied(&neighbor).is_empty());
        let requests = platform.requests.lock().unwrap();
        assert!(requests.contains(&DispatchRequest {
            interface: before.interface.clone(),
            change: Some((Position::Free, Position::Target)),
        }));
        assert!(requests
            .iter()
            .all(|request| request.interface == before.interface));
    }
    set_owner(&state, None);
    state.lock().unwrap().pending_selector = true;
    let journal = Journal::fixture(dir.path()).unwrap();
    set_config(&state, 2);
    assert_eq!(
        dispatch_manager(&journal, &platform)
            .finish(1, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_pending(&journal, 1, TOKEN_A, "Acquiring");
    assert_owner(&neighbor, Some(&neighbor_before.source));
    assert!(applied(&neighbor).is_empty());
    set_config(&state, 1);
    dispatch_manager(&journal, &platform)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert_settled(&journal, 1, TOKEN_A, false);
    assert!(!overlap_attempted(&state));
    assert_owner(&neighbor, Some(&neighbor_before.source));
    assert!(applied(&neighbor).is_empty());
    let requests = platform.requests.lock().unwrap();
    assert!(requests
        .iter()
        .all(|request| request.interface == before.interface));
}

#[tokio::test]
async fn lost_acquire_reply_rolls_back_after_reopen() {
    let dir = state_dir();
    let before = snapshot("networkmanager", "networkd", 1);
    {
        let journal = Journal::fixture(dir.path()).unwrap();
        let state = state_for(&before, Some(&before.source));
        fault(
            &state,
            Position::Free,
            Position::Target,
            ApiError::ServiceUnavailable,
            Effect::Applied,
        );
        assert_eq!(
            manager(&journal, &state)
                .stage(1, TOKEN_A, &before)
                .await,
            Err(ApiError::ServiceUnavailable)
        );
        assert_pending(&journal, 1, TOKEN_A, "Acquiring");
        assert_owner(&state, Some("networkd"));
        assert_eq!(manager(&journal, &state).idle(), Err(ApiError::Conflict));
        assert_eq!(
            manager(&journal, &state)
                .finish(1, TOKEN_A, true)
                .await,
            Err(ApiError::Conflict)
        );
    }
    let journal = Journal::fixture(dir.path()).unwrap();
    let state = state_for(&before, Some(&before.target));
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert_eq!(
        applied(&state),
        vec![
            (Position::Target, Position::Free),
            (Position::Free, Position::Source),
        ]
    );
    assert_settled(&journal, 1, TOKEN_A, false);
    assert_eq!(manager(&journal, &state).idle(), Ok(()));
}

#[tokio::test]
async fn final_commit_reply_replays_idempotently_after_reopen() {
    let dir = state_dir();
    let before = snapshot("networkmanager", "networkd", 1);
    {
        let journal = Journal::fixture(dir.path()).unwrap();
        let state = state_for(&before, Some(&before.source));
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await
            .unwrap();
        manager(&journal, &state)
            .finish(1, TOKEN_A, true)
            .await
            .unwrap();
        assert_settled(&journal, 1, TOKEN_A, true);
    }
    let journal = Journal::fixture(dir.path()).unwrap();
    let state = state_for(&before, Some(&before.target));
    manager(&journal, &state)
        .finish(1, TOKEN_A, true)
        .await
        .unwrap();
    assert!(applied(&state).is_empty());
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert!(applied(&state).is_empty());
    assert_settled(&journal, 1, TOKEN_A, true);
}

#[tokio::test]
async fn rollback_reply_replays_without_second_rollback() {
    let dir = state_dir();
    let before = snapshot("networkmanager", "networkd", 1);
    {
        let journal = Journal::fixture(dir.path()).unwrap();
        let state = state_for(&before, Some(&before.source));
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await
            .unwrap();
        manager(&journal, &state)
            .finish(1, TOKEN_A, false)
            .await
            .unwrap();
        assert_settled(&journal, 1, TOKEN_A, false);
    }
    let journal = Journal::fixture(dir.path()).unwrap();
    let state = state_for(&before, Some(&before.source));
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert!(applied(&state).is_empty());
    assert_settled(&journal, 1, TOKEN_A, false);
}

#[tokio::test]
async fn definitive_refusal_at_release_keeps_source_and_settles_rollback() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    fault(
        &state,
        Position::Source,
        Position::Free,
        ApiError::Conflict,
        Effect::None,
    );
    assert_eq!(
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await,
        Err(ApiError::Conflict)
    );
    assert_pending(&journal, 1, TOKEN_A, "Prepared");
    assert_owner(&state, Some("networkmanager"));
    assert!(applied(&state).is_empty());
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert!(applied(&state).is_empty());
    assert_settled(&journal, 1, TOKEN_A, false);
}

#[tokio::test]
async fn definitive_refusal_at_acquire_uses_released_phase_and_restores_source() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    fault(
        &state,
        Position::Free,
        Position::Target,
        ApiError::Conflict,
        Effect::None,
    );
    assert_eq!(
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await,
        Err(ApiError::Conflict)
    );
    assert_pending(&journal, 1, TOKEN_A, "Released");
    assert_owner(&state, None);
    assert_eq!(
        applied(&state),
        vec![(Position::Source, Position::Free)]
    );
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert_eq!(
        applied(&state),
        vec![
            (Position::Source, Position::Free),
            (Position::Free, Position::Source),
        ]
    );
    assert_settled(&journal, 1, TOKEN_A, false);
}

#[tokio::test]
async fn finish_before_stage_fences_delayed_stage() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, true)
            .await,
        Err(ApiError::Conflict)
    );
    assert!(record(&journal).is_none());
    manager(&journal, &state)
        .finish(7, TOKEN_A, false)
        .await
        .unwrap();
    assert_settled(&journal, 7, TOKEN_A, false);
    assert!(applied(&state).is_empty());
    assert_eq!(
        manager(&journal, &state)
            .stage(7, TOKEN_A, &before)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager(&journal, &state)
            .stage(6, TOKEN_B, &before)
            .await,
        Err(ApiError::Conflict)
    );
    assert_settled(&journal, 7, TOKEN_A, false);
    manager(&journal, &state)
        .stage(8, TOKEN_B, &before)
        .await
        .unwrap();
    assert_pending(&journal, 8, TOKEN_B, "Acquired");
    manager(&journal, &state)
        .finish(8, TOKEN_B, true)
        .await
        .unwrap();
    assert_settled(&journal, 8, TOKEN_B, true);
}

#[tokio::test]
async fn finish_without_stage_after_settled_advances_fence() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    manager(&journal, &state)
        .stage(1, TOKEN_A, &before)
        .await
        .unwrap();
    manager(&journal, &state)
        .finish(1, TOKEN_A, true)
        .await
        .unwrap();
    manager(&journal, &state)
        .finish(2, TOKEN_B, false)
        .await
        .unwrap();
    assert_settled(&journal, 2, TOKEN_B, false);
    let fresh = state_for(&before, Some(&before.source));
    assert_eq!(
        manager(&journal, &fresh)
            .stage(2, TOKEN_B, &before)
            .await,
        Err(ApiError::Conflict)
    );
    assert!(applied(&fresh).is_empty());
}

#[tokio::test]
async fn stale_serial_token_and_decision_are_rejected() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    manager(&journal, &state)
        .stage(5, TOKEN_A, &before)
        .await
        .unwrap();
    manager(&journal, &state)
        .finish(5, TOKEN_A, true)
        .await
        .unwrap();
    assert_settled(&journal, 5, TOKEN_A, true);
    let applied_before = applied(&state);
    for (serial, token) in [(5, TOKEN_A), (5, TOKEN_B), (4, TOKEN_A)] {
        assert_eq!(
            manager(&journal, &state)
                .stage(serial, token, &before)
                .await,
            Err(ApiError::Conflict)
        );
    }
    assert_eq!(
        manager(&journal, &state)
            .finish(4, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager(&journal, &state)
            .finish(5, TOKEN_B, true)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager(&journal, &state)
            .finish(5, TOKEN_B, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager(&journal, &state)
            .finish(5, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager(&journal, &state)
            .finish(5, TOKEN_A, true)
            .await,
        Ok(())
    );
    assert_eq!(applied(&state), applied_before);
    assert_settled(&journal, 5, TOKEN_A, true);

    let after = snapshot("networkd", "networkmanager", 1);
    manager(&journal, &state)
        .stage(6, TOKEN_C, &after)
        .await
        .unwrap();
    assert_pending(&journal, 6, TOKEN_C, "Acquired");
    assert_owner(&state, Some("networkmanager"));
}

#[tokio::test]
async fn pending_quarantine_blocks_until_matching_finish() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    manager(&journal, &state)
        .stage(1, TOKEN_A, &before)
        .await
        .unwrap();
    assert_pending(&journal, 1, TOKEN_A, "Acquired");
    assert_eq!(manager(&journal, &state).idle(), Err(ApiError::Conflict));
    assert_eq!(
        manager(&journal, &state)
            .stage(2, TOKEN_B, &before)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager(&journal, &state)
            .finish(2, TOKEN_B, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_B, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_owner(&state, Some("networkd"));
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_settled(&journal, 1, TOKEN_A, false);
    assert_eq!(manager(&journal, &state).idle(), Ok(()));
    manager(&journal, &state)
        .stage(2, TOKEN_B, &before)
        .await
        .unwrap();
    assert_pending(&journal, 2, TOKEN_B, "Acquired");
}

#[tokio::test]
async fn configuration_change_blocks_stage_and_pending_recovery() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    set_config(&state, 2);
    assert_eq!(
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await,
        Err(ApiError::Conflict)
    );
    assert!(record(&journal).is_none());
    assert!(applied(&state).is_empty());
    assert_owner(&state, Some("networkmanager"));

    let changed = snapshot("networkmanager", "networkd", 2);
    manager(&journal, &state)
        .stage(1, TOKEN_A, &changed)
        .await
        .unwrap();
    assert_pending(&journal, 1, TOKEN_A, "Acquired");
    set_config(&state, 3);
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_pending(&journal, 1, TOKEN_A, "Acquired");
    assert_owner(&state, Some("networkd"));
    assert_eq!(manager(&journal, &state).idle(), Err(ApiError::Conflict));
    drop(journal);
    let journal = Journal::fixture(dir.path()).unwrap();
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_pending(&journal, 1, TOKEN_A, "Acquired");
}

#[tokio::test]
async fn recovery_during_undo_after_lost_untarget_reply() {
    let dir = state_dir();
    let before = snapshot("networkmanager", "networkd", 1);
    {
        let journal = Journal::fixture(dir.path()).unwrap();
        let state = state_for(&before, Some(&before.source));
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await
            .unwrap();
        fault(
            &state,
            Position::Target,
            Position::Free,
            ApiError::ServiceUnavailable,
            Effect::Applied,
        );
        assert_eq!(
            manager(&journal, &state)
                .finish(1, TOKEN_A, false)
                .await,
            Err(ApiError::ServiceUnavailable)
        );
        assert_pending(&journal, 1, TOKEN_A, "UndoTarget");
        assert_owner(&state, None);
    }
    let journal = Journal::fixture(dir.path()).unwrap();
    let recovered = state_for(&before, None);
    manager(&journal, &recovered)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&recovered, Some("networkmanager"));
    assert_eq!(
        applied(&recovered),
        vec![(Position::Free, Position::Source)]
    );
    assert_settled(&journal, 1, TOKEN_A, false);
}

#[tokio::test]
async fn recovery_during_undo_after_lost_source_restore_reply() {
    let dir = state_dir();
    let before = snapshot("networkmanager", "networkd", 1);
    {
        let journal = Journal::fixture(dir.path()).unwrap();
        let state = state_for(&before, Some(&before.source));
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await
            .unwrap();
        fault(
            &state,
            Position::Free,
            Position::Source,
            ApiError::ServiceUnavailable,
            Effect::Applied,
        );
        assert_eq!(
            manager(&journal, &state)
                .finish(1, TOKEN_A, false)
                .await,
            Err(ApiError::ServiceUnavailable)
        );
        assert_pending(&journal, 1, TOKEN_A, "UndoSource");
        assert_owner(&state, Some("networkmanager"));
    }
    let journal = Journal::fixture(dir.path()).unwrap();
    let recovered = state_for(&before, Some(&before.source));
    manager(&journal, &recovered)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&recovered, Some("networkmanager"));
    assert!(applied(&recovered).is_empty());
    assert_settled(&journal, 1, TOKEN_A, false);
}

#[tokio::test]
async fn unknown_undo_reply_retains_quarantine_until_delayed_effect() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    manager(&journal, &state)
        .stage(1, TOKEN_A, &before)
        .await
        .unwrap();
    fault(
        &state,
        Position::Free,
        Position::Source,
        ApiError::ServiceUnavailable,
        Effect::None,
    );
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, false)
            .await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_pending(&journal, 1, TOKEN_A, "UndoSource");
    assert_owner(&state, None);
    drop(journal);
    let journal = Journal::fixture(dir.path()).unwrap();
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_pending(&journal, 1, TOKEN_A, "UndoSource");
    assert_owner(&state, None);
    set_owner(&state, Some("networkmanager"));
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert_settled(&journal, 1, TOKEN_A, false);
}

#[tokio::test]
async fn unknown_acquire_reply_quarantines_until_effect_is_visible() {
    let dir = state_dir();
    let journal = Journal::fixture(dir.path()).unwrap();
    let before = snapshot("networkmanager", "networkd", 1);
    let state = state_for(&before, Some(&before.source));
    fault(
        &state,
        Position::Free,
        Position::Target,
        ApiError::ServiceUnavailable,
        Effect::None,
    );
    assert_eq!(
        manager(&journal, &state)
            .stage(1, TOKEN_A, &before)
            .await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_pending(&journal, 1, TOKEN_A, "Acquiring");
    assert_owner(&state, None);
    assert_eq!(
        manager(&journal, &state)
            .finish(1, TOKEN_A, false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_pending(&journal, 1, TOKEN_A, "Acquiring");
    assert_owner(&state, None);
    set_owner(&state, Some("networkd"));
    manager(&journal, &state)
        .finish(1, TOKEN_A, false)
        .await
        .unwrap();
    assert_owner(&state, Some("networkmanager"));
    assert_settled(&journal, 1, TOKEN_A, false);
    assert_eq!(
        applied(&state),
        vec![
            (Position::Source, Position::Free),
            (Position::Target, Position::Free),
            (Position::Free, Position::Source),
        ]
    );
}

#[tokio::test]
async fn invalid_journal_records_fail_closed() {
    let before = snapshot("networkmanager", "networkd", 1);
    for (version, serial, token) in [
        (2, 1, TOKEN_A),
        (1, 0, TOKEN_A),
        (1, 1, "not-a-token"),
    ] {
        let dir = state_dir();
        let journal = Journal::fixture(dir.path()).unwrap();
        journal
            .store(&json!({
                "version": version,
                "serial": serial,
                "token": token,
                "status": {"Settled": {"committed": false}}
            }))
            .unwrap();
        let state = state_for(&before, Some(&before.source));
        assert_eq!(manager(&journal, &state).idle(), Err(ApiError::Failed));
        assert_eq!(
            manager(&journal, &state)
                .stage(1, TOKEN_A, &before)
                .await,
            Err(ApiError::Failed)
        );
        assert_eq!(
            manager(&journal, &state)
                .finish(1, TOKEN_A, false)
                .await,
            Err(ApiError::Failed)
        );
        assert!(applied(&state).is_empty());
    }
}

#[tokio::test]
async fn subprocess_exit_without_drop_recovers_on_a_new_journal_handle() {
    check_crash_recovery("networkmanager", "networkd").await;
    check_crash_recovery("networkd", "networkmanager").await;
}

async fn check_crash_recovery(source: &str, target: &str) {
    let before = snapshot(source, target, 1);
    for (mode, initial_owner, pending_phase) in [
        ("release", None, "Releasing"),
        ("acquire", Some(target), "Acquiring"),
        ("undo", None, "UndoTarget"),
        ("restore", Some(source), "UndoSource"),
    ] {
        let dir = state_dir();
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("ownership::tests::subprocess_crash_helper")
            .arg("--exact")
            .arg("--ignored")
            .arg("--nocapture")
            .env("NITI_OWNERSHIP_CHILD_CRASH", mode)
            .env("NITI_OWNERSHIP_CHILD_DIR", dir.path())
            .env(
                "NITI_OWNERSHIP_CHILD_SNAPSHOT",
                serde_json::to_string(&before).unwrap(),
            )
            .env("NITI_OWNERSHIP_CHILD_SERIAL", "9")
            .env("NITI_OWNERSHIP_CHILD_TOKEN", TOKEN_A)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{source} to {target}, {mode}: child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let journal = Journal::fixture(dir.path()).unwrap();
        assert_pending(&journal, 9, TOKEN_A, pending_phase);
        let state = state_for(&before, initial_owner);
        assert_eq!(manager(&journal, &state).idle(), Err(ApiError::Conflict));
        manager(&journal, &state)
            .finish(9, TOKEN_A, false)
            .await
            .unwrap();
        assert_owner(&state, Some(source));
        assert!(!overlap_attempted(&state));
        assert_settled(&journal, 9, TOKEN_A, false);
    }
}

#[tokio::test]
#[ignore = "invoked only by subprocess_exit_without_drop_recovers_on_a_new_journal_handle"]
async fn subprocess_crash_helper() {
    let mode = std::env::var("NITI_OWNERSHIP_CHILD_CRASH").unwrap();
    let dir = PathBuf::from(std::env::var("NITI_OWNERSHIP_CHILD_DIR").unwrap());
    let before: TestSnapshot =
        serde_json::from_str(&std::env::var("NITI_OWNERSHIP_CHILD_SNAPSHOT").unwrap()).unwrap();
    let serial: u64 = std::env::var("NITI_OWNERSHIP_CHILD_SERIAL")
        .unwrap()
        .parse()
        .unwrap();
    let token = std::env::var("NITI_OWNERSHIP_CHILD_TOKEN").unwrap();
    let journal = Journal::fixture(&dir).unwrap();
    let exit_after = match mode.as_str() {
        "release" => (Position::Source, Position::Free),
        "acquire" => (Position::Free, Position::Target),
        "undo" => (Position::Target, Position::Free),
        "restore" => (Position::Free, Position::Source),
        _ => panic!("unknown child mode"),
    };
    let state = state_for(&before, Some(&before.source));
    let platform = TestPlatform {
        state,
        exit_after: Some(exit_after),
    };
    let manager = OwnershipManager {
        journal: &journal,
        platform,
    };
    match mode.as_str() {
        "release" | "acquire" => {
            let _ = manager.stage(serial, &token, &before).await;
        }
        "undo" | "restore" => {
            manager.stage(serial, &token, &before).await.unwrap();
            let _ = manager.finish(serial, &token, false).await;
        }
        _ => unreachable!(),
    }
    panic!("child did not exit at the configured crash point");
}
