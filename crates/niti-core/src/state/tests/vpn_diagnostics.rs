use super::*;

const OWNER: VpnInitiator<'_> = VpnInitiator {
    sender: ":1.42",
    uid: 1000,
};

#[tokio::test]
async fn replay_cannot_acquire_or_replace_a_binding_including_after_restart() {
    let (manager, dir) = create_test_manager().await;
    let profile = ProfileId::new("selected".into()).unwrap();
    save_test_profile(&manager, &profile).await;
    let legacy = OperationId::new();
    manager.start_connect("tun0", &profile, &legacy).await.unwrap();
    let replay = manager.start_vpn_connect("tun0", &profile, &legacy, Some(OWNER)).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(manager.vpn_diagnostics(legacy.as_str(), OWNER, 1).await, Err(ApiError::NotFound));
    manager.cancel_operation(&legacy).await.unwrap();

    let fresh = OperationId::new();
    manager.start_vpn_connect("tun0", &profile, &fresh, Some(OWNER)).await.unwrap();
    for caller in [
        VpnInitiator { uid: 1001, ..OWNER },
        VpnInitiator { sender: ":1.43", ..OWNER },
    ] {
        let replay = manager.start_vpn_connect("tun0", &profile, &fresh, Some(caller)).await.unwrap();
        assert!(!replay.changed);
        assert_eq!(manager.vpn_diagnostics(fresh.as_str(), caller, 1).await, Err(ApiError::NotFound));
    }
    assert!(manager.cancel_operation(&fresh).await.unwrap());
    let tail = manager.vpn_diagnostics(fresh.as_str(), OWNER, 1).await.unwrap();
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].message, "Cancelled");
    drop(manager);

    let reopened = StateManager::new(Some(dir.path().to_str().unwrap().into())).await.unwrap();
    let replay = reopened.start_vpn_connect("tun0", &profile, &fresh, Some(OWNER)).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(reopened.vpn_diagnostics(fresh.as_str(), OWNER, 1).await, Err(ApiError::NotFound));
}

#[tokio::test]
async fn tail_excludes_other_generations_profiles_and_provider_text_before_limiting() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("selected".into()).unwrap();
    save_test_profile(&manager, &profile).await;
    let operation = OperationId::new();
    let token = operation.as_str();
    let past = serde_json::json!({
        "operation_id": token, "link_name": "tun0", "profile_id": "selected", "state": "Connected",
    });
    let insert = "INSERT INTO event_journal (event_type, operation_id, payload)
                  VALUES ('ConnectionStateChanged', ?, ?)";
    manager.conn.lock().await.execute(insert, params![token, past.to_string()]).unwrap();
    manager.start_vpn_connect("tun0", &profile, &operation, Some(OWNER)).await.unwrap();
    manager.advance_state("tun0", ConnectionState::PreparingCredentials, &operation).await.unwrap();
    manager.fail_credentials("tun0", &operation, ApiError::AuthRequired).await.unwrap();
    {
        let conn = manager.conn.lock().await;
        conn.execute(
            "UPDATE event_journal SET created_at = '2025-01-01 00:00:00',
                 payload = json_set(payload, '$.message', 'fixture-provider-text', '$.error', 'fixture-error')
             WHERE operation_id = ?",
            [token],
        ).unwrap();
        for field in ["profile_id", "link_name", "operation_id"] {
            let mut other = past.clone();
            other[field] = "another".into();
            conn.execute(insert, params![token, other.to_string()]).unwrap();
        }
    }
    let all = manager.vpn_diagnostics(token, OWNER, u32::MAX).await.unwrap();
    assert_eq!(all.len(), 3);
    let tail = manager.vpn_diagnostics(token, OWNER, 2).await.unwrap();
    assert_eq!(tail, [
        DiagnosticEntry { ts: 1_735_689_600_000_000, level: "info", message: "PreparingCredentials" },
        DiagnosticEntry { ts: 1_735_689_600_000_000, level: "error", message: "Failed" },
    ]);
    let next = OperationId::new();
    manager.start_connect("tun0", &profile, &next).await.unwrap();
    manager.prune_terminal_operations("2999-01-01").await.unwrap();
    assert_eq!(manager.vpn_diagnostics(token, OWNER, 1).await, Err(ApiError::NotFound));
    assert!(matches!(
        manager.start_vpn_connect("tun0", &profile, &operation, Some(OWNER)).await,
        Err(ApiError::Conflict)
    ));
}

#[tokio::test]
async fn wifi_or_mismatched_disconnect_cannot_grant_profile_diagnostics() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("selected".into()).unwrap();
    save_test_profile(&manager, &profile).await;
    let wifi = connected_wifi(&manager, "wlan0").await;
    assert_eq!(manager.vpn_diagnostics(wifi.as_str(), OWNER, 1).await, Err(ApiError::NotFound));
    let wifi_stop = OperationId::new();
    manager.disconnect_vpn("wlan0", &profile, &wifi_stop, Some(OWNER)).await.unwrap();
    assert_eq!(manager.vpn_diagnostics(wifi_stop.as_str(), OWNER, 1).await, Err(ApiError::NotFound));

    let operation = OperationId::new();
    manager.start_connect("tun0", &profile, &operation).await.unwrap();
    for state in [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
        ConnectionState::Connecting,
        ConnectionState::ApplyingNetworkPolicy,
        ConnectionState::Connected,
    ] {
        manager.advance_state("tun0", state, &operation).await.unwrap();
    }
    let other = ProfileId::new("other".into()).unwrap();
    let stop = OperationId::new();
    manager.disconnect_vpn("tun0", &other, &stop, Some(OWNER)).await.unwrap();
    let replay = manager.disconnect_vpn("tun0", &profile, &stop, Some(OWNER)).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(manager.vpn_diagnostics(stop.as_str(), OWNER, 1).await, Err(ApiError::NotFound));
}
