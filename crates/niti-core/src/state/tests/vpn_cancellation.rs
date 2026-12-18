use super::*;

async fn start_provider(
    manager: &StateManager,
    link: &str,
    profile: &ProfileId,
    operation: &OperationId,
) {
    manager.start_connect(link, profile, operation).await.unwrap();
    for state in [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
    ] {
        manager.advance_state(link, state, operation).await.unwrap();
    }
}

async fn operation_row(
    manager: &StateManager,
    operation: &OperationId,
) -> (String, Option<String>, serde_json::Value) {
    let (status, error, payload) = manager.conn.lock().await
        .query_row(
            "SELECT status, error, payload FROM operations WHERE id = ?",
            params![operation.as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, String>(2)?)),
        )
        .unwrap();
    (status, error, serde_json::from_str(&payload).unwrap())
}

#[tokio::test]
async fn vpn_predispatch_cancel_blocks_stale_dispatch_and_replay() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("vpn-predispatch".to_owned()).unwrap();
    let operation = OperationId::from_string("vpn-predispatch-op".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "vpn-predispatch-link", &profile, &operation).await;

    assert!(manager.cancel_operation(&operation).await.unwrap());
    assert_eq!(
        manager.get_connection_state("vpn-predispatch-link").await.unwrap(),
        ConnectionState::Disconnected
    );
    let after_cancel = manager.latest_event_id().await.unwrap();
    let (status, error, payload) = operation_row(&manager, &operation).await;
    assert_eq!(status, "cancelled");
    assert_eq!(error.as_deref(), Some("cancelled"));
    assert_eq!(payload["cancellation"], "requested");

    assert!(matches!(
        manager.mark_vpn_connect_dispatched(&operation).await,
        Err(ApiError::Conflict)
    ));
    let replay = manager
        .start_connect("vpn-predispatch-link", &profile, &operation)
        .await
        .unwrap();
    assert!(!replay.changed);
    assert_eq!(replay.state, ConnectionState::Disconnected);
    let late = manager
        .advance_state("vpn-predispatch-link", ConnectionState::Connecting, &operation)
        .await
        .unwrap();
    assert!(!late.changed);
    assert_eq!(manager.latest_event_id().await.unwrap(), after_cancel);

    let fresh = OperationId::from_string("vpn-predispatch-fresh".to_owned());
    assert!(
        manager
            .start_connect("vpn-predispatch-link", &profile, &fresh)
            .await
            .unwrap()
            .changed
    );
}

#[tokio::test]
async fn vpn_postdispatch_cancel_survives_late_outcomes_restart_and_replay() {
    let (manager, dir) = create_test_manager().await;
    let profile = ProfileId::new("vpn-postdispatch".to_owned()).unwrap();
    let operation = OperationId::from_string("vpn-postdispatch-op".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "vpn-postdispatch-link", &profile, &operation).await;
    manager.mark_vpn_connect_dispatched(&operation).await.unwrap();
    let before_cancel = manager.latest_event_id().await.unwrap();

    assert!(manager.cancel_operation(&operation).await.unwrap());
    assert!(manager.cancel_operation(&operation).await.unwrap());
    assert_eq!(manager.latest_event_id().await.unwrap(), before_cancel);
    assert_eq!(
        manager.get_connection_state("vpn-postdispatch-link").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, payload) = operation_row(&manager, &operation).await;
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(payload["cancellation"], "requested");

    assert!(matches!(
        manager.advance_state("vpn-postdispatch-link", ConnectionState::Connecting, &operation).await,
        Err(ApiError::ServiceUnavailable)
    ));
    assert!(matches!(
        manager.disconnect("vpn-postdispatch-link", DisconnectReason::Failed, &operation).await,
        Err(ApiError::ServiceUnavailable)
    ));
    assert!(matches!(
        manager.fail_connect("vpn-postdispatch-link", &operation, ApiError::Failed).await,
        Err(ApiError::ServiceUnavailable)
    ));
    let replay = manager
        .start_connect("vpn-postdispatch-link", &profile, &operation)
        .await
        .unwrap();
    assert!(!replay.changed);
    assert_eq!(replay.state, ConnectionState::StartingProvider);
    let fresh = OperationId::from_string("vpn-postdispatch-fresh".to_owned());
    assert!(matches!(
        manager.start_connect("vpn-postdispatch-link", &profile, &fresh).await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.latest_event_id().await.unwrap(), before_cancel);

    drop(manager);
    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(manager.latest_event_id().await.unwrap(), before_cancel);
    assert_eq!(
        manager.get_connection_state("vpn-postdispatch-link").await.unwrap(),
        ConnectionState::StartingProvider
    );
    assert!(manager.take_recovery_events().await.unwrap().is_empty());
    let (status, error, payload) = operation_row(&manager, &operation).await;
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["cancellation"], "requested");
    assert!(matches!(
        manager.start_connect("vpn-postdispatch-link", &profile, &fresh).await,
        Err(ApiError::Conflict)
    ));
    let replay = manager
        .start_connect("vpn-postdispatch-link", &profile, &operation)
        .await
        .unwrap();
    assert!(!replay.changed);
    assert!(matches!(
        manager.advance_state("vpn-postdispatch-link", ConnectionState::Connected, &operation).await,
        Err(ApiError::ServiceUnavailable)
    ));
    assert!(matches!(
        manager.fail_connect("vpn-postdispatch-link", &operation, ApiError::Failed).await,
        Err(ApiError::ServiceUnavailable)
    ));
    assert_eq!(manager.latest_event_id().await.unwrap(), before_cancel);
}

#[tokio::test]
async fn vpn_postdispatch_failure_retains_exclusion_and_accepts_cancellation() {
    let (manager, dir) = create_test_manager().await;
    let profile = ProfileId::new("vpn-failed-dispatch".to_owned()).unwrap();
    let operation = OperationId::from_string("vpn-failed-dispatch-op".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "vpn-failed-dispatch-link", &profile, &operation).await;
    manager.mark_vpn_connect_dispatched(&operation).await.unwrap();
    let before_failure = manager.latest_event_id().await.unwrap();

    assert!(matches!(
        manager.disconnect("vpn-failed-dispatch-link", DisconnectReason::Failed, &operation).await,
        Err(ApiError::ServiceUnavailable)
    ));
    assert_eq!(manager.latest_event_id().await.unwrap(), before_failure);
    assert_eq!(
        manager.get_connection_state("vpn-failed-dispatch-link").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, payload) = operation_row(&manager, &operation).await;
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert!(payload.get("cancellation").is_none());

    assert!(manager.cancel_operation(&operation).await.unwrap());
    let (_, _, payload) = operation_row(&manager, &operation).await;
    assert_eq!(payload["cancellation"], "requested");
    drop(manager);
    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert!(matches!(
        manager.start_connect(
            "vpn-failed-dispatch-link",
            &profile,
            &OperationId::from_string("vpn-failed-dispatch-fresh".to_owned()),
        ).await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.latest_event_id().await.unwrap(), before_failure);
}

#[tokio::test]
async fn unresolved_vpn_cancellation_excludes_same_profile_across_links_and_restart() {
    let (manager, dir) = create_test_manager().await;
    let profile = ProfileId::new("corp-cross-link".to_owned()).unwrap();
    let operation = OperationId::from_string("corp-cross-link-op".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "wlan0", &profile, &operation).await;
    manager.mark_vpn_connect_dispatched(&operation).await.unwrap();
    assert!(manager.cancel_operation(&operation).await.unwrap());

    let fresh = OperationId::from_string("corp-cross-link-fresh".to_owned());
    assert!(matches!(
        manager.start_connect(profile.as_str(), &profile, &fresh).await,
        Err(ApiError::Conflict)
    ));

    drop(manager);
    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(
        manager.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    assert!(matches!(
        manager.start_connect(profile.as_str(), &profile, &fresh).await,
        Err(ApiError::Conflict)
    ));
}

#[tokio::test]
async fn fresh_predispatch_provider_state_retires_but_legacy_unknown_stays_unresolved() {
    let (manager, dir) = create_test_manager().await;
    let profile = ProfileId::new("fresh-preclaim".to_owned()).unwrap();
    let operation = OperationId::from_string("fresh-preclaim-op".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "fresh-preclaim-link", &profile, &operation).await;
    let (_, _, payload) = operation_row(&manager, &operation).await;
    assert_eq!(payload["dispatch"], "not_dispatched");
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(
        manager.get_connection_state("fresh-preclaim-link").await.unwrap(),
        ConnectionState::Disconnected
    );
    let (status, error, _) = operation_row(&manager, &operation).await;
    assert_eq!(status, "cancelled");
    assert_eq!(error.as_deref(), Some("process_lost"));
    let fresh = OperationId::from_string("fresh-preclaim-next".to_owned());
    assert!(
        manager
            .start_connect("fresh-preclaim-link", &profile, &fresh)
            .await
            .unwrap()
            .changed
    );

    let (manager, legacy_dir) = create_test_manager().await;
    let legacy_profile = ProfileId::new("legacy-preclaim".to_owned()).unwrap();
    let legacy = OperationId::from_string("legacy-preclaim-op".to_owned());
    save_test_profile(&manager, &legacy_profile).await;
    start_provider(&manager, "legacy-preclaim-link", &legacy_profile, &legacy).await;
    manager.conn.lock().await
        .execute(
            "UPDATE operations SET payload = json_remove(payload, '$.dispatch') WHERE id = ?",
            params![legacy.as_str()],
        )
        .unwrap();
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&legacy_dir))).await.unwrap();
    assert_eq!(
        manager.get_connection_state("legacy-preclaim-link").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, payload) = operation_row(&manager, &legacy).await;
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert!(payload.get("dispatch").is_none());
    let next = OperationId::from_string("legacy-preclaim-next".to_owned());
    assert!(matches!(
        manager
            .start_connect("legacy-other-link", &legacy_profile, &next)
            .await,
        Err(ApiError::Conflict)
    ));
}

#[tokio::test]
async fn concurrent_same_profile_preclaim_is_excluded_after_dispatch_cancel() {
    let (manager, dir) = create_test_manager().await;
    let profile = ProfileId::new("corp".to_owned()).unwrap();
    let a = OperationId::from_string("corp-a".to_owned());
    let b = OperationId::from_string("corp-b".to_owned());
    save_test_profile(&manager, &profile).await;

    start_provider(&manager, "wlan0", &profile, &a).await;
    assert!(matches!(
        manager.start_connect(profile.as_str(), &profile, &b).await,
        Err(ApiError::Conflict)
    ));
    assert!(!manager.start_connect("wlan0", &profile, &a).await.unwrap().changed);

    manager.mark_vpn_connect_dispatched(&a).await.unwrap();
    assert!(manager.cancel_operation(&a).await.unwrap());
    assert!(matches!(
        manager.start_connect(profile.as_str(), &profile, &b).await,
        Err(ApiError::Conflict)
    ));
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(
        manager.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    assert!(!manager.start_connect("wlan0", &profile, &a).await.unwrap().changed);
    assert!(matches!(
        manager.start_connect(profile.as_str(), &profile, &b).await,
        Err(ApiError::Conflict)
    ));
}

#[tokio::test]
async fn proven_pre_initiation_failure_retires_exact_claimed_vpn() {
    for (failure, expected) in [
        (ApiError::NotFound, "NotFound"),
        (ApiError::NotInstalled, "NotInstalled"),
        (ApiError::Conflict, "Conflict"),
    ] {
        let (manager, _dir) = create_test_manager().await;
        let profile = ProfileId::new("corp-preinit".to_owned()).unwrap();
        let operation = OperationId::from_string(format!("preinit-{expected}"));
        save_test_profile(&manager, &profile).await;
        start_provider(&manager, "wlan0", &profile, &operation).await;
        manager.mark_vpn_connect_dispatched(&operation).await.unwrap();
        let before = manager.latest_event_id().await.unwrap();

        let result = manager
            .fail_vpn_connect_uninitiated("wlan0", &operation, failure)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.operation_id.as_str(), operation.as_str());
        assert_eq!(result.state, ConnectionState::Disconnected);
        let (status, error, payload) = operation_row(&manager, &operation).await;
        assert_eq!(status, "completed");
        assert_eq!(error.as_deref(), Some("failed"));
        assert_eq!(payload["profile_id"], "corp-preinit");
        let (state, reason, error_code) = link_state(&manager, "wlan0").await;
        assert_eq!(state, "Disconnected");
        assert_eq!(reason, "failed");
        assert_eq!(error_code, failure.code());
        let events = connection_state_events_since(&manager, before).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation_id.as_deref(), Some(operation.as_str()));
        assert_eq!(events[0].payload["state"], "Disconnected");
        assert_eq!(events[0].payload["reason"], "failed");
        assert_eq!(events[0].payload["error"].as_str(), Some(expected));

        let replay = manager
            .fail_vpn_connect_uninitiated("wlan0", &operation, failure)
            .await
            .unwrap();
        assert!(!replay.changed);
        assert_eq!(replay.state, ConnectionState::Disconnected);
        assert_eq!(manager.latest_event_id().await.unwrap(), events[0].id);
        let next = OperationId::from_string(format!("preinit-next-{expected}"));
        assert!(
            manager
                .start_connect("wlan0", &profile, &next)
                .await
                .unwrap()
                .changed
        );
    }
}

#[tokio::test]
async fn uninitiated_failure_rejects_ambiguous_errors_and_wrong_identity() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("corp-identity".to_owned()).unwrap();
    let other_profile = ProfileId::new("other-identity".to_owned()).unwrap();
    let operation = OperationId::from_string("identity-op".to_owned());
    let other_operation = OperationId::from_string("identity-other-op".to_owned());
    let save_operation = OperationId::from_string("identity-save-op".to_owned());
    save_test_profile(&manager, &profile).await;
    save_test_profile_with_op(&manager, &other_profile, &save_operation).await;
    start_provider(&manager, "wlan0", &profile, &operation).await;
    manager.mark_vpn_connect_dispatched(&operation).await.unwrap();
    start_provider(&manager, "wlan1", &other_profile, &other_operation).await;
    manager.mark_vpn_connect_dispatched(&other_operation).await.unwrap();
    let before = manager.latest_event_id().await.unwrap();

    for failure in [
        ApiError::InvalidArg,
        ApiError::ServiceUnavailable,
        ApiError::AuthRequired,
        ApiError::Failed,
        ApiError::Cancelled,
    ] {
        assert!(
            matches!(
                manager
                    .fail_vpn_connect_uninitiated("wlan0", &operation, failure)
                    .await,
                Err(ApiError::InvalidArg)
            ),
            "{failure:?}"
        );
    }
    let missing = OperationId::from_string("identity-missing".to_owned());
    assert!(matches!(
        manager
            .fail_vpn_connect_uninitiated("wlan0", &missing, ApiError::NotFound)
            .await,
        Err(ApiError::NotFound)
    ));
    assert!(matches!(
        manager
            .fail_vpn_connect_uninitiated("wlan0", &other_operation, ApiError::NotFound)
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager
            .fail_vpn_connect_uninitiated("wlan0", &save_operation, ApiError::NotFound)
            .await,
        Err(ApiError::Conflict)
    ));
    manager
        .conn
        .lock()
        .await
        .execute(
            "UPDATE operations SET payload = json_set(payload, '$.link_name', 'wlan1') WHERE id = ?",
            params![operation.as_str()],
        )
        .unwrap();
    assert!(matches!(
        manager
            .fail_vpn_connect_uninitiated("wlan0", &operation, ApiError::NotFound)
            .await,
        Err(ApiError::Conflict)
    ));

    assert_eq!(manager.latest_event_id().await.unwrap(), before);
    assert_eq!(
        manager.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    assert_eq!(
        manager.get_connection_state("wlan1").await.unwrap(),
        ConnectionState::StartingProvider
    );
    for id in [&operation, &other_operation] {
        let (status, error, payload) = operation_row(&manager, id).await;
        assert_eq!(status, "running");
        assert_eq!(error, None);
        assert!(payload.get("cancellation").is_none());
    }
}

#[tokio::test]
async fn uninitiated_failure_preserves_accepted_cancellation() {
    for (failure, expected) in [
        (ApiError::NotFound, "NotFound"),
        (ApiError::NotInstalled, "NotInstalled"),
        (ApiError::Conflict, "Conflict"),
    ] {
        let (manager, _dir) = create_test_manager().await;
        let profile = ProfileId::new("corp-cancel".to_owned()).unwrap();
        let operation = OperationId::from_string(format!("cancel-{expected}"));
        save_test_profile(&manager, &profile).await;
        start_provider(&manager, "wlan0", &profile, &operation).await;
        manager.mark_vpn_connect_dispatched(&operation).await.unwrap();
        assert!(manager.cancel_operation(&operation).await.unwrap());
        let before = manager.latest_event_id().await.unwrap();

        let result = manager
            .fail_vpn_connect_uninitiated("wlan0", &operation, failure)
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.state, ConnectionState::Disconnected);
        let (status, error, payload) = operation_row(&manager, &operation).await;
        assert_eq!(status, "cancelled");
        assert_eq!(error.as_deref(), Some("cancelled"));
        assert_eq!(payload["cancellation"], "requested");
        let (state, reason, error_code) = link_state(&manager, "wlan0").await;
        assert_eq!(state, "Disconnected");
        assert_eq!(reason, "cancelled");
        assert_eq!(error_code, "");
        let events = connection_state_events_since(&manager, before).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation_id.as_deref(), Some(operation.as_str()));
        assert_eq!(events[0].payload["reason"], "cancelled");
        assert_eq!(events[0].payload["error"], serde_json::Value::Null);
        assert!(!manager.cancel_operation(&operation).await.unwrap());
        let replay = manager
            .fail_vpn_connect_uninitiated("wlan0", &operation, failure)
            .await
            .unwrap();
        assert!(!replay.changed);
        assert_eq!(manager.latest_event_id().await.unwrap(), events[0].id);
    }
}

#[tokio::test]
async fn stale_generation_cannot_retire_newer_claimed_vpn() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("corp-stale".to_owned()).unwrap();
    let old = OperationId::from_string("stale-old".to_owned());
    let new = OperationId::from_string("stale-new".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "wlan0", &profile, &old).await;
    manager.mark_vpn_connect_dispatched(&old).await.unwrap();
    manager
        .fail_vpn_connect_uninitiated("wlan0", &old, ApiError::NotFound)
        .await
        .unwrap();
    start_provider(&manager, "wlan0", &profile, &new).await;
    manager.mark_vpn_connect_dispatched(&new).await.unwrap();
    let before = manager.latest_event_id().await.unwrap();

    let stale = manager
        .fail_vpn_connect_uninitiated("wlan0", &old, ApiError::NotFound)
        .await
        .unwrap();
    assert!(!stale.changed);
    assert_eq!(stale.state, ConnectionState::StartingProvider);
    assert_eq!(manager.latest_event_id().await.unwrap(), before);
    assert_eq!(
        manager.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, _) = operation_row(&manager, &new).await;
    assert_eq!(status, "running");
    assert_eq!(error, None);
    let retired = manager
        .fail_vpn_connect_uninitiated("wlan0", &new, ApiError::NotInstalled)
        .await
        .unwrap();
    assert!(retired.changed);
}

#[tokio::test]
async fn uninitiated_failure_refuses_unclaimed_and_pending_cleanup_operations() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("corp-unclaimed".to_owned()).unwrap();
    let operation = OperationId::from_string("unclaimed-op".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "wlan0", &profile, &operation).await;
    let before = manager.latest_event_id().await.unwrap();
    assert!(matches!(
        manager
            .fail_vpn_connect_uninitiated("wlan0", &operation, ApiError::NotFound)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.latest_event_id().await.unwrap(), before);

    manager.mark_vpn_connect_dispatched(&operation).await.unwrap();
    assert!(matches!(
        manager
            .disconnect("wlan0", DisconnectReason::Failed, &operation)
            .await,
        Err(ApiError::ServiceUnavailable)
    ));
    assert!(matches!(
        manager
            .fail_vpn_connect_uninitiated("wlan0", &operation, ApiError::NotInstalled)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.latest_event_id().await.unwrap(), before);
    assert_eq!(
        manager.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, payload) = operation_row(&manager, &operation).await;
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert!(payload.get("cancellation").is_none());
}
