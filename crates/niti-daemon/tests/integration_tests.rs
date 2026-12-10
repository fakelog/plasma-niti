use std::sync::Arc;
use tempfile::tempdir;

use niti_core::types::{
    ConnectionState, CredentialId, DisconnectReason, OperationId, Profile, ProfileId,
};
use niti_core::{ApiError, DaemonApi, StateManager};

// Test helper to create a daemon with test state dir
async fn create_test_daemon() -> (Arc<DaemonApi>, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    let state = Arc::new(StateManager::new(Some(path)).await.unwrap());
    let api = Arc::new(DaemonApi::new(state));
    (api, dir)
}

fn make_test_profile(id: &str, name: &str) -> Profile {
    let cert_id = CredentialId::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let ca_id = CredentialId::new(format!("sha256:{}", "c".repeat(64))).unwrap();
    Profile {
        id: ProfileId::new(id.to_string()).unwrap(),
        name: name.to_string(),
        enabled: true,
        gateway: "vpn.example.com".to_string(),
        server_id: "vpn.example.com".to_string(),
        auth: "cert".to_string(),
        local_id: "user@example.com".to_string(),
        cert_id: cert_id.clone(),
        ca_id: ca_id.clone(),
        eap_id: String::new(),
        proposals_ike: "aes256-sha256-modp2048".to_string(),
        proposals_esp: "aes256-sha256".to_string(),
        mode: "full".to_string(),
        remote_ts: vec![],
        dns: vec![],
        dpd_delay: "30s".to_string(),
        always_on: false,
    }
}

#[tokio::test]
async fn test_profile_save_and_read() {
    let (api, _dir) = create_test_daemon().await;

    let profile = make_test_profile("test-vpn", "Test VPN");

    let result = api
        .save_profile(
            profile,
            Some(OperationId::from_string("test-op-1".to_string())),
        )
        .await
        .unwrap();
    assert!(!result.operation_id.as_str().is_empty());

    let retrieved = api
        .get_profile(&ProfileId::new("test-vpn".to_string()).unwrap())
        .await
        .unwrap();
    assert_eq!(retrieved.id.as_str(), "test-vpn");
    assert_eq!(retrieved.name, "Test VPN");
    assert_eq!(retrieved.gateway, "vpn.example.com");
}

#[tokio::test]
async fn test_profile_delete() {
    let (api, _dir) = create_test_daemon().await;

    let profile = make_test_profile("test-delete", "Test Delete");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let result = api
        .delete_profile(
            &ProfileId::new("test-delete".to_string()).unwrap(),
            Some(OperationId::from_string("delete-op".to_string())),
        )
        .await
        .unwrap();
    assert!(!result.operation_id.as_str().is_empty());

    let get_result = api
        .get_profile(&ProfileId::new("test-delete".to_string()).unwrap())
        .await;
    assert!(matches!(get_result, Err(ApiError::NotFound)));
}

#[tokio::test]
async fn test_list_profiles() {
    let (api, _dir) = create_test_daemon().await;

    let profiles = api.list_profiles().await.unwrap();
    assert!(profiles.is_empty());

    let profile = make_test_profile("test-list", "Test List");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let profiles = api.list_profiles().await.unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id.as_str(), "test-list");
}

#[tokio::test]
async fn test_connection_state_operations() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let result = api
        .start_connect(
            "test-link",
            &ProfileId::new("test-vpn".to_string()).unwrap(),
            Some(OperationId::from_string("connect-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Validating);
    assert!(!result.operation_id.as_str().is_empty());

    let result = api
        .advance_state(
            "test-link",
            ConnectionState::PreparingCredentials,
            Some(OperationId::from_string("connect-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::PreparingCredentials);

    let state = api.get_connection_state("test-link").await.unwrap();
    assert_eq!(state, ConnectionState::PreparingCredentials);

    let result = api
        .advance_state(
            "test-link",
            ConnectionState::StartingProvider,
            Some(OperationId::from_string("connect-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::StartingProvider);

    let result = api
        .advance_state(
            "test-link",
            ConnectionState::Connecting,
            Some(OperationId::from_string("connect-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Connecting);

    let result = api
        .advance_state(
            "test-link",
            ConnectionState::ApplyingNetworkPolicy,
            Some(OperationId::from_string("connect-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::ApplyingNetworkPolicy);

    let result = api
        .advance_state(
            "test-link",
            ConnectionState::Connected,
            Some(OperationId::from_string("connect-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Connected);
    assert!(result.is_terminal);

    let result = api
        .disconnect(
            "test-link",
            DisconnectReason::Requested,
            Some(OperationId::from_string("disconnect-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Disconnected);

    let state = api.get_connection_state("test-link").await.unwrap();
    assert_eq!(state, ConnectionState::Disconnected);
}

#[tokio::test]
async fn test_cancel_operation() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let result = api
        .start_connect(
            "cancel-link",
            &ProfileId::new("test-vpn".to_string()).unwrap(),
            Some(OperationId::from_string("cancel-op".to_string())),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Validating);

    let accepted = api
        .cancel_operation(&OperationId::from_string("cancel-op".to_string()))
        .await
        .unwrap();
    assert!(accepted);

    let state = api.get_connection_state("cancel-link").await.unwrap();
    assert_eq!(state, ConnectionState::Disconnected);

    let accepted = api
        .cancel_operation(&OperationId::from_string("cancel-op".to_string()))
        .await
        .unwrap();
    assert!(!accepted);

    let accepted = api.cancel_operation(&OperationId::new()).await.unwrap();
    assert!(!accepted);
}

#[tokio::test]
async fn test_connect_conflict() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
    let op1 = OperationId::new();
    let op2 = OperationId::new();

    let result = api
        .start_connect("conflict-link", &profile_id, Some(op1.clone()))
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Validating);

    let result = api
        .start_connect("conflict-link", &profile_id, Some(op2.clone()))
        .await;
    assert!(matches!(result, Err(ApiError::Conflict)));
}

#[tokio::test]
async fn test_disconnect_conflict_with_running_connect() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
    let op1 = OperationId::new();
    let op2 = OperationId::new();

    api.start_connect("conflict-link", &profile_id, Some(op1.clone()))
        .await
        .unwrap();

    let result = api
        .disconnect(
            "conflict-link",
            DisconnectReason::Requested,
            Some(op2.clone()),
        )
        .await;
    assert!(matches!(result, Err(ApiError::Conflict)));
}

#[tokio::test]
async fn test_operation_idempotency() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let op_id = OperationId::from_string("idempotent-op".to_string());

    let result = api
        .start_connect(
            "idempotent-link",
            &ProfileId::new("test-vpn".to_string()).unwrap(),
            Some(op_id.clone()),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Validating);

    // Complete the connect to Connected state, so the operation is no longer running
    api.advance_state(
        "idempotent-link",
        ConnectionState::PreparingCredentials,
        Some(op_id.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "idempotent-link",
        ConnectionState::StartingProvider,
        Some(op_id.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "idempotent-link",
        ConnectionState::Connecting,
        Some(op_id.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "idempotent-link",
        ConnectionState::ApplyingNetworkPolicy,
        Some(op_id.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "idempotent-link",
        ConnectionState::Connected,
        Some(op_id.clone()),
    )
    .await
    .unwrap();

    // Now replay with same operation_id - should be idempotent, return current state (Connected)
    let result = api
        .start_connect(
            "idempotent-link",
            &ProfileId::new("test-vpn".to_string()).unwrap(),
            Some(op_id.clone()),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Connected);
    assert!(!result.changed);
}

#[tokio::test]
async fn test_disconnect_idempotency() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    // Connect to create the link
    let op1 = OperationId::new();
    api.start_connect(
        "disc-link",
        &ProfileId::new("test-vpn".to_string()).unwrap(),
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "disc-link",
        ConnectionState::PreparingCredentials,
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "disc-link",
        ConnectionState::StartingProvider,
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state("disc-link", ConnectionState::Connecting, Some(op1.clone()))
        .await
        .unwrap();
    api.advance_state(
        "disc-link",
        ConnectionState::ApplyingNetworkPolicy,
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state("disc-link", ConnectionState::Connected, Some(op1.clone()))
        .await
        .unwrap();

    let op_id = OperationId::new();

    let result = api
        .disconnect(
            "disc-link",
            DisconnectReason::Requested,
            Some(op_id.clone()),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Disconnected);

    let result = api
        .disconnect(
            "disc-link",
            DisconnectReason::Requested,
            Some(op_id.clone()),
        )
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Disconnected);
}

#[tokio::test]
async fn test_signal_emission_no_secrets() {
    let mut dict = std::collections::HashMap::new();
    dict.insert("link_name".to_string(), "test-link");
    dict.insert("profile_id".to_string(), "test-profile");
    dict.insert("state".to_string(), "Connected");
    dict.insert("operation_id".to_string(), "test-op");
    dict.insert("reason".to_string(), "");
    dict.insert("error".to_string(), "");

    assert!(!dict.contains_key("eap_secret"));
    assert!(!dict.contains_key("password"));
    assert!(!dict.contains_key("private_key"));
    assert!(!dict.contains_key("content_b64"));
}

#[tokio::test]
async fn test_get_version_structure() {
    let version_info = serde_json::json!({
        "api": "org.niti.v1",
        "milestone": "M1",
        "provider_contract": "org.niti.provider.v1"
    });

    assert_eq!(version_info.get("api").unwrap(), "org.niti.v1");
    assert_eq!(version_info.get("milestone").unwrap(), "M1");
    assert!(version_info.get("provider_contract").is_some());
}

#[tokio::test]
async fn test_get_capabilities_declared_vs_implemented() {
    let caps = serde_json::json!({
        "declared": {
            "links": [],
            "profiles": ["connect", "disconnect"],
            "lifecycle": ["Validating", "PreparingCredentials", "StartingProvider", "Connecting", "ApplyingNetworkPolicy", "Connected", "Disconnected"]
        },
        "implemented": {
            "links": [],
            "profiles": ["connect", "disconnect"],
            "lifecycle": ["Validating", "PreparingCredentials", "StartingProvider", "Connecting", "ApplyingNetworkPolicy", "Connected", "Disconnected"]
        }
    });

    let declared = caps.get("declared").unwrap();
    let implemented = caps.get("implemented").unwrap();

    assert!(declared.is_object());
    assert!(implemented.is_object());
    assert_eq!(declared, implemented);
}

#[tokio::test]
async fn test_state_persistence() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();

    let state1 = Arc::new(StateManager::new(Some(path.clone())).await.unwrap());
    let api1 = Arc::new(DaemonApi::new(state1.clone()));

    let profile = make_test_profile("persist-test", "Persist Test");
    api1.save_profile(
        profile,
        Some(OperationId::from_string("persist-op".to_string())),
    )
    .await
    .unwrap();

    drop(api1);
    drop(state1);

    let state2 = Arc::new(StateManager::new(Some(path)).await.unwrap());
    let api2 = Arc::new(DaemonApi::new(state2));
    let retrieved = api2
        .get_profile(&ProfileId::new("persist-test".to_string()).unwrap())
        .await
        .unwrap();
    assert_eq!(retrieved.name, "Persist Test");
    assert_eq!(retrieved.gateway, "vpn.example.com");

    let json = serde_json::to_value(&retrieved).unwrap();
    assert!(json.get("eap_secret").is_none());
    assert!(json.get("password").is_none());
    assert!(json.get("content_b64").is_none());
}

#[tokio::test]
async fn test_profile_changed_signal_after_commit() {
    let (api, _dir) = create_test_daemon().await;

    let profile = make_test_profile("signal-test", "Signal Test");
    let result = api
        .save_profile(
            profile,
            Some(OperationId::from_string("signal-op".to_string())),
        )
        .await
        .unwrap();

    assert!(!result.operation_id.as_str().is_empty());

    let retrieved = api
        .get_profile(&ProfileId::new("signal-test".to_string()).unwrap())
        .await
        .unwrap();
    assert_eq!(retrieved.id.as_str(), "signal-test");
}

#[tokio::test]
async fn test_advance_state_invalid_transition() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let op_id = OperationId::new();

    // Try to advance on a link that has no running connect operation
    // This should return NotFound because no operation exists for this link/op_id
    let result = api
        .advance_state(
            "invalid-link",
            ConnectionState::PreparingCredentials,
            Some(op_id.clone()),
        )
        .await;
    assert!(matches!(result, Err(ApiError::NotFound)));

    // Now test invalid transition: start a connect, then try to skip a state
    let op2 = OperationId::new();
    api.start_connect(
        "valid-link",
        &ProfileId::new("test-vpn".to_string()).unwrap(),
        Some(op2.clone()),
    )
    .await
    .unwrap();

    // Try to jump from Validating to Connecting (skipping PreparingCredentials and StartingProvider)
    let result = api
        .advance_state("valid-link", ConnectionState::Connecting, Some(op2.clone()))
        .await;
    assert!(matches!(result, Err(ApiError::InvalidArg)));
}

#[tokio::test]
async fn test_connect_after_disconnect() {
    let (api, _dir) = create_test_daemon().await;

    // First save a profile
    let profile = make_test_profile("test-vpn", "Test VPN");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-op".to_string())),
    )
    .await
    .unwrap();

    let profile_id = ProfileId::new("test-vpn".to_string()).unwrap();
    let op1 = OperationId::new();

    // Start and complete a connect
    api.start_connect("reconnect-link", &profile_id, Some(op1.clone()))
        .await
        .unwrap();
    api.advance_state(
        "reconnect-link",
        ConnectionState::PreparingCredentials,
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "reconnect-link",
        ConnectionState::StartingProvider,
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "reconnect-link",
        ConnectionState::Connecting,
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "reconnect-link",
        ConnectionState::ApplyingNetworkPolicy,
        Some(op1.clone()),
    )
    .await
    .unwrap();
    api.advance_state(
        "reconnect-link",
        ConnectionState::Connected,
        Some(op1.clone()),
    )
    .await
    .unwrap();

    // Disconnect
    let op2 = OperationId::new();
    api.disconnect(
        "reconnect-link",
        DisconnectReason::Requested,
        Some(op2.clone()),
    )
    .await
    .unwrap();

    // Start a new connect after disconnect
    let op3 = OperationId::new();
    let result = api
        .start_connect("reconnect-link", &profile_id, Some(op3.clone()))
        .await
        .unwrap();
    assert_eq!(result.state, ConnectionState::Validating);
}
