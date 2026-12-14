use super::*;
use crate::trust_store::TrustReceipt;
use niti_helper::errors::Error as HelperError;
use niti_helper::managed_trust::transaction::{Change, Finished, Outcome};
use rusqlite::params;

const ID: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn request(token: &str, trusted: bool) -> TrustRequest {
    TrustRequest::new(7, ID, trusted, token.into()).unwrap()
}

async fn reserve(manager: &StateManager, change: &TrustRequest) {
    assert_eq!(
        manager.begin_trust(change, true).await,
        Ok(TrustAdmission::Reserved)
    );
}

#[tokio::test]
async fn local_metadata_cannot_confirm_trust_or_consume_a_trust_token() {
    let (manager, _dir) = create_test_manager().await;
    let cred = fixture_credential();
    let import = OperationId::from_string("import".into());
    manager.save_credential(&cred, &import).await.unwrap();
    let before = manager.latest_event_id().await.unwrap();
    let add = request("add", true);
    assert_eq!(
        manager.set_trust(&cred.id, true, add.operation_id()).await,
        Err(ApiError::NotInstalled)
    );
    assert_eq!(
        manager.begin_trust(&request("import", true), true).await,
        Err(ApiError::Conflict)
    );
    reserve(&manager, &add).await;
    assert_eq!(
        manager.save_credential(&cred, add.operation_id()).await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager.delete_credential(&cred.id, add.operation_id()).await,
        Err(ApiError::Conflict)
    );
    assert!(manager.drain_events(before).await.unwrap().is_empty());
}

#[test]
fn only_fingerprint_hex_is_case_insensitive_and_empty_tokens_are_assigned() {
    let wrong_prefix = ID.to_ascii_uppercase();
    for invalid in ["sha256:", "Fixture CA", "niti-ca.pem", &wrong_prefix] {
        assert_eq!(
            TrustRequest::new(7, invalid, true, String::new()),
            Err(ApiError::InvalidArg)
        );
    }
    let add = request("", true);
    assert!(!add.operation_id().as_str().is_empty());
    assert_ne!(add.operation_id(), request("", true).operation_id());
}

#[tokio::test]
async fn recovery_rejects_ambiguous_or_inconsistent_open_reservations() {
    for corrupt in [
        "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
         SELECT 'other', operation_kind, target_type, target_id, payload, status
         FROM operations WHERE id = 'add'",
        "UPDATE operations SET status = 'pending' WHERE id = 'add'",
        "UPDATE operations SET result = '\"Applied\"' WHERE id = 'add'",
        "UPDATE operations SET completed_at = datetime('now') WHERE id = 'add'",
        "UPDATE operations SET error = 'failed' WHERE id = 'add'",
        "UPDATE operations SET target_type = 'profile' WHERE id = 'add'",
    ] {
        let (manager, dir) = create_test_manager().await;
        let completed = request("completed", false);
        reserve(&manager, &completed).await;
        manager.finish_trust(&completed, TrustOutcome::Unchanged).await.unwrap();
        let add = request("add", true);
        reserve(&manager, &add).await;
        manager.conn.lock().await.execute(corrupt, []).unwrap();
        drop(manager);

        let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
        assert_eq!(manager.pending_trust().await, Err(ApiError::ServiceUnavailable), "{corrupt}");
        assert_eq!(
            manager.begin_trust(&completed, false).await,
            Ok(TrustAdmission::Replay)
        );
        assert_eq!(
            manager.finish_trust(&add, TrustOutcome::Applied).await,
            Err(ApiError::ServiceUnavailable),
            "{corrupt}"
        );
        assert_eq!(
            manager.begin_trust(&request("new", false), true).await,
            Err(ApiError::ServiceUnavailable)
        );
        assert!(manager.drain_events(0).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn unresolved_write_survives_restart_and_blocks_only_new_reservations() {
    let (manager, dir) = create_test_manager().await;
    let add = request("add", true);
    let remove = request("remove", false);
    assert_eq!(
        manager.begin_trust(&add, false).await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_eq!(manager.pending_trust().await.unwrap(), None);
    reserve(&manager, &add).await;
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    let pending = manager.pending_trust().await.unwrap().unwrap();
    assert_eq!(pending, add);
    assert!(!manager.cancel_operation(add.operation_id()).await.unwrap());
    for change in [&add, &remove] {
        assert_eq!(
            manager.begin_trust(change, true).await,
            Err(ApiError::ServiceUnavailable)
        );
    }
    assert!(manager.drain_events(0).await.unwrap().is_empty());
    manager
        .finish_trust(&pending, TrustOutcome::Applied)
        .await
        .unwrap();
    assert_eq!(manager.pending_trust().await.unwrap(), None);
    reserve(&manager, &remove).await;
    for _ in 0..2 {
        manager
            .finish_trust(&remove, TrustOutcome::Applied)
            .await
            .unwrap();
    }
    assert_eq!(
        manager.begin_trust(&remove, false).await,
        Ok(TrustAdmission::Replay)
    );

    let events = manager.drain_events(0).await.unwrap();
    assert_eq!(events.len(), 2);
    for (event, token, expected) in [
        (&events[0], "add", "trust_added"),
        (&events[1], "remove", "trust_removed"),
    ] {
        assert_eq!(event.event_type, "CredentialChanged");
        assert_eq!(event.operation_id.as_deref(), Some(token));
        assert_eq!(
            event.payload,
            serde_json::json!({"credential_id": ID, "operation_id": token, "change": expected})
        );
    }
}

#[test]
fn publisher_can_still_decode_legacy_trust_events() {
    for (value, expected) in [
        ("trustadded", CredentialChangeType::TrustAdded),
        ("trustremoved", CredentialChangeType::TrustRemoved),
    ] {
        let event: CredentialChange = serde_json::from_value(serde_json::json!({
            "credential_id": ID, "operation_id": "legacy", "change": value
        }))
        .unwrap();
        assert_eq!(event.change, expected);
    }
}

#[tokio::test]
async fn replay_is_bound_to_uid_normalized_fingerprint_and_direction() {
    let (manager, _dir) = create_test_manager().await;
    let upper = format!("sha256:{}", "A".repeat(64));
    let other_id = format!("sha256:{}", "b".repeat(64));
    let add = TrustRequest::new(7, &upper, true, "key".into()).unwrap();
    assert_eq!(add.credential_id().as_str(), ID);
    reserve(&manager, &add).await;
    let conflicts = [
        TrustRequest::new(8, ID, true, "key".into()).unwrap(),
        TrustRequest::new(7, &other_id, true, "key".into()).unwrap(),
        request("key", false),
    ];
    for other in &conflicts {
        assert_eq!(manager.begin_trust(other, true).await, Err(ApiError::Conflict));
        assert_eq!(
            manager.finish_trust(other, TrustOutcome::Applied).await,
            Err(ApiError::Conflict)
        );
    }
    assert_eq!(
        manager.finish_trust(&add, TrustOutcome::NotFound).await,
        Err(ApiError::NotFound)
    );
    assert_eq!(
        manager.begin_trust(&request("key", true), true).await,
        Err(ApiError::NotFound)
    );
    for other in &conflicts {
        assert_eq!(manager.begin_trust(other, false).await, Err(ApiError::Conflict));
    }
    assert!(manager.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn no_op_and_confirmed_rollback_replay_without_events_after_restart() {
    let (manager, dir) = create_test_manager().await;
    let unchanged = request("no-op", false);
    let rollback = request("rollback", true);
    reserve(&manager, &unchanged).await;
    manager
        .finish_trust(&unchanged, TrustOutcome::Unchanged)
        .await
        .unwrap();
    reserve(&manager, &rollback).await;
    assert_eq!(
        manager.finish_trust(&rollback, TrustOutcome::RolledBack).await,
        Err(ApiError::Failed)
    );
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(
        manager.begin_trust(&unchanged, false).await,
        Ok(TrustAdmission::Replay)
    );
    assert_eq!(
        manager.begin_trust(&rollback, false).await,
        Err(ApiError::Failed)
    );
    assert_eq!(
        manager.finish_trust(&rollback, TrustOutcome::Applied).await,
        Err(ApiError::Conflict)
    );
    assert!(manager.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn event_failure_keeps_the_reservation_for_reconciliation() {
    let (manager, dir) = create_test_manager().await;
    let add = request("add", true);
    reserve(&manager, &add).await;
    manager
        .conn
        .lock()
        .await
        .execute_batch(
            "CREATE TEMP TRIGGER reject_event BEFORE INSERT ON event_journal
             BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
    assert_eq!(
        manager.finish_trust(&add, TrustOutcome::Applied).await,
        Err(ApiError::ServiceUnavailable)
    );
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(manager.pending_trust().await.unwrap().as_ref(), Some(&add));
    assert!(manager.drain_events(0).await.unwrap().is_empty());
    manager.finish_trust(&add, TrustOutcome::Applied).await.unwrap();
    assert_eq!(manager.drain_events(0).await.unwrap().len(), 1);
}

fn finished(
    operation_id: &str,
    trusted: bool,
    outcome: std::result::Result<Outcome, HelperError>,
) -> Finished {
    Finished {
        change: Change {
            operation_id: operation_id.to_string(),
            credential_id: ID.to_string(),
            trusted,
        },
        outcome,
    }
}

#[test]
fn receipt_conversion_preserves_identity_and_admits_only_terminal_results() {
    let applied = finished("add", true, Ok(Outcome::Applied));
    let receipt = TrustReceipt::try_from(applied).unwrap();
    assert_eq!(receipt.operation_id, "add");
    assert_eq!(receipt.credential_id, ID);
    assert!(receipt.trusted);
    assert_eq!(receipt.outcome, TrustOutcome::Applied);

    let negative = finished("negative", false, Ok(Outcome::NotApplied));
    let receipt = TrustReceipt::try_from(negative).unwrap();
    assert_eq!(receipt.operation_id, "negative");
    assert_eq!(receipt.credential_id, ID);
    assert!(!receipt.trusted);
    assert_eq!(receipt.outcome, TrustOutcome::NotApplied);

    for (outcome, expected) in [
        (Ok(Outcome::Unchanged), TrustOutcome::Unchanged),
        (Err(HelperError::Failed), TrustOutcome::RolledBack),
        (Err(HelperError::NotFound), TrustOutcome::NotFound),
    ] {
        let receipt = TrustReceipt::try_from(finished("token", true, outcome)).unwrap();
        assert_eq!(receipt.outcome, expected);
        assert_eq!(receipt.operation_id, "token");
        assert_eq!(receipt.credential_id, ID);
        assert!(receipt.trusted);
    }

    for error in [
        HelperError::ServiceUnavailable,
        HelperError::Conflict,
        HelperError::InvalidArg,
        HelperError::InvalidRequest,
        HelperError::NotInstalled,
    ] {
        assert!(TrustReceipt::try_from(finished("token", true, Err(error))).is_err());
    }
}

#[tokio::test]
async fn not_applied_is_persisted_distinct_from_rollback_across_reopen() {
    let (manager, dir) = create_test_manager().await;
    let negative = request("negative", true);
    let rollback = request("rollback", true);
    reserve(&manager, &negative).await;
    assert_eq!(
        manager.finish_trust(&negative, TrustOutcome::NotApplied).await,
        Err(ApiError::Failed)
    );
    reserve(&manager, &rollback).await;
    assert_eq!(
        manager.finish_trust(&rollback, TrustOutcome::RolledBack).await,
        Err(ApiError::Failed)
    );
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    for change in [&negative, &rollback] {
        assert_eq!(
            manager.begin_trust(change, false).await,
            Err(ApiError::Failed)
        );
    }
    assert_eq!(
        manager.finish_trust(&negative, TrustOutcome::RolledBack).await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager.finish_trust(&negative, TrustOutcome::NotApplied).await,
        Err(ApiError::Failed)
    );
    assert_eq!(
        manager.finish_trust(&rollback, TrustOutcome::NotApplied).await,
        Err(ApiError::Conflict)
    );
    assert!(manager.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn corrupted_completed_result_object_is_rejected_after_reopen() {
    let (manager, dir) = create_test_manager().await;
    let noop = request("no-op", false);
    reserve(&manager, &noop).await;
    manager
        .finish_trust(&noop, TrustOutcome::Unchanged)
        .await
        .unwrap();
    manager
        .conn
        .lock()
        .await
        .execute(
            "UPDATE operations SET result = ? WHERE id = ?",
            params![r#"{"Applied":null}"#, noop.operation_id().as_str()],
        )
        .unwrap();
    let before = manager.latest_event_id().await.unwrap();
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(
        manager.begin_trust(&noop, false).await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_eq!(
        manager.finish_trust(&noop, TrustOutcome::Unchanged).await,
        Err(ApiError::ServiceUnavailable)
    );

    let (status, result): (String, String) = manager
        .conn
        .lock()
        .await
        .query_row(
            "SELECT status, result FROM operations WHERE id = ?",
            [noop.operation_id().as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "completed");
    assert_eq!(result, r#"{"Applied":null}"#);
    assert!(manager.drain_events(before).await.unwrap().is_empty());
}
