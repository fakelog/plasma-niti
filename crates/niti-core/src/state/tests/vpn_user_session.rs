use super::super::vpn_user_session::{
    DeviceTunnelAuthorization, FixtureOwnedActivation, FixtureTunnelOwner,
    UserTunnelLogoutDecision, UserTunnelOwnershipDecision, UserTunnelSession,
};
use super::*;

async fn fixture_manager(bindings: &[(&str, &str)]) -> (StateManager, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let manager = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        bindings,
    )
    .await
    .unwrap();
    (manager, dir)
}

async fn save_profile(manager: &StateManager, id: &ProfileId) {
    save_test_profile(manager, id).await;
    let mut profile = manager.get_profile(id).await.unwrap();
    profile.always_on = true;
    manager
        .save_profile(&profile, &OperationId::new())
        .await
        .unwrap();
}

async fn reserve(
    manager: &StateManager,
    link: &str,
    profile: &ProfileId,
    operation: &OperationId,
) {
    save_profile(manager, profile).await;
    manager.start_connect(link, profile, operation).await.unwrap();
    for state in [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
    ] {
        manager.advance_state(link, state, operation).await.unwrap();
    }
    manager
        .mark_vpn_connect_dispatched(operation)
        .await
        .unwrap();
    for state in [
        ConnectionState::Connecting,
        ConnectionState::ApplyingNetworkPolicy,
        ConnectionState::Connected,
    ] {
        manager.advance_state(link, state, operation).await.unwrap();
    }
}

fn owned_activation(
    interface: &str,
    operation: &OperationId,
    owner: FixtureTunnelOwner,
    confirmed: bool,
    active: bool,
) -> FixtureOwnedActivation {
    FixtureOwnedActivation {
        interface: interface.to_owned(),
        operation_id: operation.clone(),
        owner,
        confirmed,
        active,
    }
}

async fn claims(manager: &StateManager) -> Vec<(String, String, String, String)> {
    let conn = manager.conn.lock().await;
    let mut stmt = conn
        .prepare(
            "SELECT domain, owner_profile_id, owner_operation_id, owner_link_name
             FROM vpn_domain_claims ORDER BY domain",
        )
        .unwrap();
    stmt.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

async fn operation_row(
    manager: &StateManager,
    operation: &OperationId,
) -> (String, Option<String>, String) {
    let conn = manager.conn.lock().await;
    conn.query_row(
        "SELECT status, error, payload FROM operations WHERE id = ?",
        params![operation.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .unwrap()
}

#[tokio::test]
async fn same_uid_sessions_conflict_for_one_interface_but_device_interface_is_independent() {
    let bindings = [
        ("user-one", "netns-user-one"),
        ("device-one", "netns-device"),
    ];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let user_session = UserTunnelSession::new(1000, "user-incarnation-a").unwrap();
    let competing = UserTunnelSession::new(1000, "user-incarnation-b").unwrap();
    let device_auth = DeviceTunnelAuthorization::new("device-authorization").unwrap();
    let user_profile = ProfileId::new("user-one".to_owned()).unwrap();
    let device_profile = ProfileId::new("device-one".to_owned()).unwrap();
    let user_op = OperationId::from_string("user-session-op".to_owned());
    let device_op = OperationId::from_string("device-tunnel-op".to_owned());

    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user_session, "tun-user", &[])
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Admit
    );
    reserve(&manager, "tun-user", &user_profile, &user_op).await;
    reserve(&manager, "tun-device", &device_profile, &device_op).await;
    let activations = vec![
        owned_activation(
            "tun-user",
            &user_op,
            FixtureTunnelOwner::UserSession(user_session.clone()),
            true,
            true,
        ),
        owned_activation(
            "tun-device",
            &device_op,
            FixtureTunnelOwner::DeviceTunnel(device_auth),
            true,
            true,
        ),
    ];
    let before = claims(&manager).await;
    assert_eq!(before.len(), 2);

    let active_device_without_reservation = vec![owned_activation(
        "tun-unreserved",
        &device_op,
        FixtureTunnelOwner::DeviceTunnel(DeviceTunnelAuthorization::new("device-authorization").unwrap()),
        true,
        true,
    )];
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user_session, "tun-unreserved", &active_device_without_reservation)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    let active_unknown_without_reservation = vec![owned_activation(
        "tun-unreserved",
        &user_op,
        FixtureTunnelOwner::Unknown,
        true,
        true,
    )];
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user_session, "tun-unreserved", &active_unknown_without_reservation)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    let second_active_on_interface = vec![
        owned_activation(
            "tun-user",
            &user_op,
            FixtureTunnelOwner::UserSession(user_session.clone()),
            true,
            true,
        ),
        owned_activation(
            "tun-user",
            &device_op,
            FixtureTunnelOwner::DeviceTunnel(DeviceTunnelAuthorization::new("device-authorization").unwrap()),
            true,
            true,
        ),
    ];
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user_session, "tun-user", &second_active_on_interface)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&user_session, "tun-user", &second_active_on_interface)
            .await
            .unwrap(),
        UserTunnelLogoutDecision::UnknownOwnership
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&user_session, "tun-unreserved", &active_device_without_reservation)
            .await
            .unwrap(),
        UserTunnelLogoutDecision::UnknownOwnership
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&user_session, "tun-user", &activations)
            .await
            .unwrap(),
        UserTunnelLogoutDecision::StopOwnedActivation {
            operation_id: user_op.clone()
        }
    );

    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user_session, "tun-user", &activations)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Admit
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&competing, "tun-user", &activations)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user_session, "tun-device", &activations)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    assert_eq!(claims(&manager).await, before);
}

#[tokio::test]
async fn logout_stops_only_matching_confirmed_owned_activation() {
    let bindings = [
        ("user-one", "netns-user-one"),
        ("device-one", "netns-device"),
    ];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let user_session = UserTunnelSession::new(1000, "user-incarnation-a").unwrap();
    let stale_same_uid = UserTunnelSession::new(1000, "user-incarnation-b").unwrap();
    let device_auth = DeviceTunnelAuthorization::new("device-authorization").unwrap();
    let user_profile = ProfileId::new("user-one".to_owned()).unwrap();
    let device_profile = ProfileId::new("device-one".to_owned()).unwrap();
    let user_op = OperationId::from_string("user-session-op".to_owned());
    let device_op = OperationId::from_string("device-tunnel-op".to_owned());

    reserve(&manager, "tun-user", &user_profile, &user_op).await;
    reserve(&manager, "tun-device", &device_profile, &device_op).await;
    let user_activation = owned_activation(
        "tun-user",
        &user_op,
        FixtureTunnelOwner::UserSession(user_session.clone()),
        true,
        true,
    );
    let device_activation = owned_activation(
        "tun-device",
        &device_op,
        FixtureTunnelOwner::DeviceTunnel(device_auth),
        true,
        true,
    );
    let activations = vec![user_activation.clone(), device_activation.clone()];
    let before = claims(&manager).await;

    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&user_session, "tun-user", &activations)
            .await
            .unwrap(),
        UserTunnelLogoutDecision::StopOwnedActivation {
            operation_id: user_op.clone()
        }
    );
    assert_eq!(claims(&manager).await, before);

    for unconfirmed in [
        owned_activation(
            "tun-user",
            &user_op,
            FixtureTunnelOwner::UserSession(user_session.clone()),
            false,
            true,
        ),
        owned_activation(
            "tun-user",
            &user_op,
            FixtureTunnelOwner::UserSession(user_session.clone()),
            true,
            false,
        ),
    ] {
        let activations = vec![unconfirmed, device_activation.clone()];
        assert_eq!(
            manager
                .fixture_user_tunnel_logout(&user_session, "tun-user", &activations)
                .await
                .unwrap(),
            UserTunnelLogoutDecision::IgnoreStale
        );
        assert_eq!(claims(&manager).await, before);
    }

    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&stale_same_uid, "tun-user", &activations)
            .await
            .unwrap(),
        UserTunnelLogoutDecision::IgnoreStale
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&user_session, "tun-device", &activations)
            .await
            .unwrap(),
        UserTunnelLogoutDecision::IgnoreStale
    );
    assert_eq!(claims(&manager).await, before);
}

#[tokio::test]
async fn stale_logout_and_unknown_ownership_cannot_mutate_or_release_claim() {
    let bindings = [("user-one", "netns-user-one")];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let session = UserTunnelSession::new(1000, "user-incarnation-a").unwrap();
    let stale_session = UserTunnelSession::new(1000, "user-incarnation-b").unwrap();
    let profile = ProfileId::new("user-one".to_owned()).unwrap();
    let operation = OperationId::from_string("user-session-op".to_owned());

    reserve(&manager, "tun-user", &profile, &operation).await;
    let before_claims = claims(&manager).await;
    let before_operation = operation_row(&manager, &operation).await;
    let before_state = manager.get_connection_state("tun-user").await.unwrap();
    let owned = owned_activation(
        "tun-user",
        &operation,
        FixtureTunnelOwner::UserSession(session.clone()),
        true,
        true,
    );
    let unknown = owned_activation(
        "tun-user",
        &operation,
        FixtureTunnelOwner::Unknown,
        true,
        true,
    );

    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&session, "tun-user", &[])
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&session, "tun-user", &[unknown.clone()])
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&session, "tun-empty", &[owned.clone()])
            .await
            .unwrap(),
        UserTunnelLogoutDecision::IgnoreStale
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&stale_session, "tun-user", &[owned.clone()])
            .await
            .unwrap(),
        UserTunnelLogoutDecision::IgnoreStale
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&session, "tun-user", &[unknown])
            .await
            .unwrap(),
        UserTunnelLogoutDecision::UnknownOwnership
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&session, "tun-user", &[])
            .await
            .unwrap(),
        UserTunnelLogoutDecision::UnknownOwnership
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_logout(&session, "tun-user", &[owned.clone(), owned])
            .await
            .unwrap(),
        UserTunnelLogoutDecision::UnknownOwnership
    );
    assert_eq!(claims(&manager).await, before_claims);
    assert_eq!(operation_row(&manager, &operation).await, before_operation);
    assert_eq!(
        manager.get_connection_state("tun-user").await.unwrap(),
        before_state
    );
}

#[tokio::test]
async fn competing_sessions_after_shared_preflight_admit_leave_one_claim_and_winner() {
    let bindings = [
        ("user-one", "netns-user-one"),
        ("user-two", "netns-user-two"),
    ];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let first = UserTunnelSession::new(1000, "user-incarnation-a").unwrap();
    let second = UserTunnelSession::new(1000, "user-incarnation-b").unwrap();
    let first_profile = ProfileId::new("user-one".to_owned()).unwrap();
    let second_profile = ProfileId::new("user-two".to_owned()).unwrap();
    let first_op = OperationId::from_string("session-a-op".to_owned());
    let second_op = OperationId::from_string("session-b-op".to_owned());
    save_profile(&manager, &first_profile).await;
    save_profile(&manager, &second_profile).await;

    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&first, "tun-shared", &[])
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Admit
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&second, "tun-shared", &[])
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Admit
    );
    let conn = manager.conn.lock().await;
    let request_a = manager.start_connect("tun-shared", &first_profile, &first_op);
    let request_b = manager.start_connect("tun-shared", &second_profile, &second_op);
    tokio::pin!(request_a, request_b);
    assert!(futures::poll!(&mut request_a).is_pending());
    assert!(futures::poll!(&mut request_b).is_pending());
    drop(conn);
    let (first_result, second_result) = tokio::join!(request_a, request_b);
    let (winner_session, loser_session, winner_profile, winner_op, loser_op) =
        match (first_result, second_result) {
            (Ok(_), Err(ApiError::Conflict)) => (
                &first,
                &second,
                &first_profile,
                &first_op,
                &second_op,
            ),
            (Err(ApiError::Conflict), Ok(_)) => (
                &second,
                &first,
                &second_profile,
                &second_op,
                &first_op,
            ),
            (first_result, second_result) => panic!(
                "expected one winner and one conflict: {:?}, {:?}",
                first_result, second_result
            ),
        };
    let expected_claims = vec![(
        winner_profile.as_str().to_owned(),
        winner_op.as_str().to_owned(),
        "tun-shared".to_owned(),
    )];
    let stored_claims = {
        let conn = manager.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT owner_profile_id, owner_operation_id, owner_link_name
                 FROM vpn_domain_claims ORDER BY domain",
            )
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    };
    assert_eq!(stored_claims, expected_claims);
    {
        let conn = manager.conn.lock().await;
        let current: (String, String) = conn
            .query_row(
                "SELECT profile_id, operation_id FROM connection_states WHERE link_name = 'tun-shared'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(current.0, winner_profile.as_str());
        assert_eq!(current.1, winner_op.as_str());
        let loser_operations: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE id = ?",
                params![loser_op.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(loser_operations, 0);
        let loser_claims: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM vpn_domain_claims WHERE owner_operation_id = ?",
                params![loser_op.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(loser_claims, 0);
    }
    let activations = vec![owned_activation(
        "tun-shared",
        winner_op,
        FixtureTunnelOwner::UserSession(winner_session.clone()),
        true,
        true,
    )];
    let claimed_before = claims(&manager).await;
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(winner_session, "tun-shared", &activations)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Admit
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(loser_session, "tun-shared", &activations)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    assert_eq!(claims(&manager).await, claimed_before);
}

fn device_input() -> crate::vpn_policy::PolicyInput {
    crate::vpn_policy::PolicyInput {
        snapshot: crate::vpn_policy::TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: crate::vpn_policy::NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: crate::vpn_policy::AutoConnect::Allowed,
    }
}

async fn reserve_device_tunnel(
    manager: &StateManager,
    link: &str,
    profile: &ProfileId,
    authorization: &DeviceTunnelAuthorization,
    operation: &OperationId,
) {
    manager
        .fixture_device_tunnel_start(
            link,
            profile,
            authorization,
            &device_input(),
            operation,
        )
        .await
        .unwrap();
    for state in [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
    ] {
        manager.advance_state(link, state, operation).await.unwrap();
    }
}

async fn manual_cancel_intent_count(manager: &StateManager, domain: &str) -> i64 {
    let conn = manager.conn.lock().await;
    conn.query_row(
        "SELECT COUNT(*) FROM vpn_domain_intents
         WHERE domain = ? AND source = 'manual_cancel'",
        params![domain],
        |row| row.get(0),
    )
    .unwrap()
}

#[tokio::test]
async fn fixture_device_tunnel_allows_prelogin_and_rejects_duplicate_and_foreign_authority() {
    let bindings = [("device-one", "netns-device")];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let profile = ProfileId::new("device-one".to_owned()).unwrap();
    save_profile(&manager, &profile).await;
    let authorization = DeviceTunnelAuthorization::new("device-admin-grant").unwrap();
    let wrong_profile_auth = DeviceTunnelAuthorization::new("wrong-profile").unwrap();
    let wrong_interface_auth = DeviceTunnelAuthorization::new("wrong-interface").unwrap();
    let unbound_auth = DeviceTunnelAuthorization::new("ungranted").unwrap();
    let input = device_input();

    assert_eq!(
        manager
            .fixture_device_tunnel_start("tun-device", &profile, &unbound_auth, &input, &OperationId::from_string("no-grant".to_owned()))
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    manager
        .fixture_grant_device_tunnel(&authorization, &profile, "tun-device")
        .await
        .unwrap();
    manager
        .fixture_grant_device_tunnel(&wrong_interface_auth, &profile, "tun-device")
        .await
        .unwrap();
    assert_eq!(
        manager
            .fixture_device_tunnel_start(
                "tun-other",
                &profile,
                &wrong_interface_auth,
                &input,
                &OperationId::from_string("wrong-interface-op".to_owned()),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(
        manager
            .fixture_grant_device_tunnel(&authorization, &profile, "tun-device")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    let other_profile = ProfileId::new("user-one".to_owned()).unwrap();
    assert_eq!(
        manager
            .fixture_grant_device_tunnel(&wrong_profile_auth, &other_profile, "tun-device")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    let expected_claim = vec![(
        "netns-device".to_owned(),
        "device-one".to_owned(),
        "device-prelogin-op".to_owned(),
        "tun-device".to_owned(),
    )];
    let op = OperationId::from_string("device-prelogin-op".to_owned());
    manager
        .fixture_device_tunnel_start("tun-device", &profile, &authorization, &input, &op)
        .await
        .unwrap();
    assert_eq!(claims(&manager).await, expected_claim);
    let user = UserTunnelSession::new(1000, "user-incarnation").unwrap();
    let device_ownership = vec![owned_activation(
        "tun-device",
        &op,
        FixtureTunnelOwner::DeviceTunnel(authorization.clone()),
        true,
        true,
    )];
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user, "tun-device", &device_ownership)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Conflict
    );
    assert_eq!(
        manager
            .fixture_user_tunnel_admit(&user, "tun-user", &device_ownership)
            .await
            .unwrap(),
        UserTunnelOwnershipDecision::Admit
    );
    assert_eq!(claims(&manager).await, expected_claim);
    assert_eq!(
        manager
            .fixture_device_tunnel_start(
                "tun-device",
                &profile,
                &authorization,
                &input,
                &OperationId::from_string("device-after-login-op".to_owned()),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(claims(&manager).await, expected_claim);
}

#[tokio::test]
async fn fixture_device_tunnel_rejects_stale_binding_restart_and_policy_evidence() {
    let bindings = [("device-one", "netns-device")];
    let (manager, dir) = fixture_manager(&bindings).await;
    let profile = ProfileId::new("device-one".to_owned()).unwrap();
    save_profile(&manager, &profile).await;
    let authorization = DeviceTunnelAuthorization::new("device-admin-grant").unwrap();
    let input = device_input();
    manager
        .fixture_grant_device_tunnel(&authorization, &profile, "tun-device")
        .await
        .unwrap();
    let mut bad = device_input();
    bad.network = crate::vpn_policy::NetworkAccess::Unknown;
    assert!(manager
        .fixture_device_tunnel_start(
            "tun-device",
            &profile,
            &authorization,
            &bad,
            &OperationId::from_string("bad-network".to_owned()),
        )
        .await
        .is_err());
    let mut bad = device_input();
    bad.pre_start_verified = false;
    assert!(manager
        .fixture_device_tunnel_start(
            "tun-device",
            &profile,
            &authorization,
            &bad,
            &OperationId::from_string("bad-readiness".to_owned()),
        )
        .await
        .is_err());
    let mut bad = device_input();
    bad.credentials_current = false;
    assert!(manager
        .fixture_device_tunnel_start(
            "tun-device",
            &profile,
            &authorization,
            &bad,
            &OperationId::from_string("bad-credentials".to_owned()),
        )
        .await
        .is_err());
    let original_binding = manager.vpn_binding_id(&profile).await.unwrap().unwrap();
    let reopened = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        &bindings,
    )
    .await
    .unwrap();
    save_profile(&reopened, &profile).await;
    assert_eq!(
        reopened
            .fixture_device_tunnel_start(
                "tun-device",
                &profile,
                &authorization,
                &input,
                &OperationId::from_string("reopened-op".to_owned()),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    let changed = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        &[("device-one", "netns-device-changed")],
    )
    .await
    .unwrap();
    save_profile(&changed, &profile).await;
    let changed_binding = changed.vpn_binding_id(&profile).await.unwrap().unwrap();
    assert_ne!(changed_binding, original_binding);
    assert_eq!(
        manager
            .fixture_device_tunnel_start(
                "tun-device",
                &profile,
                &authorization,
                &input,
                &OperationId::from_string("stale-binding-op".to_owned()),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(claims(&manager).await, Vec::new());
}

#[tokio::test]
async fn revoked_device_tunnel_grant_cannot_reserve_and_control_grant_remains_valid() {
    let bindings = [("device-one", "netns-device")];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let profile = ProfileId::new("device-one".to_owned()).unwrap();
    save_profile(&manager, &profile).await;
    let revoked = DeviceTunnelAuthorization::new("revoked-grant").unwrap();
    let control = DeviceTunnelAuthorization::new("valid-control-grant").unwrap();
    let input = device_input();
    manager
        .fixture_grant_device_tunnel(&revoked, &profile, "tun-device")
        .await
        .unwrap();
    manager
        .fixture_grant_device_tunnel(&control, &profile, "tun-device")
        .await
        .unwrap();
    let denied_op = OperationId::from_string("revoked-op".to_owned());
    let guard = manager.conn.lock().await;
    let revoke = manager.fixture_revoke_device_tunnel(&revoked);
    let start = manager.fixture_device_tunnel_start("tun-device", &profile, &revoked, &input, &denied_op);
    tokio::pin!(revoke, start);
    assert!(futures::poll!(&mut revoke).is_pending());
    assert!(futures::poll!(&mut start).is_pending());
    drop(guard);
    let (revocation, denied) = tokio::join!(revoke, start);
    revocation.unwrap();
    assert_eq!(denied.unwrap_err(), ApiError::Conflict);
    manager
        .fixture_revoke_device_tunnel(&revoked)
        .await
        .unwrap();
    assert_eq!(
        manager
            .fixture_grant_device_tunnel(&revoked, &profile, "tun-device")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(claims(&manager).await, Vec::new());
    {
        let conn = manager.conn.lock().await;
        let operations: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE id = ?",
                params![denied_op.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(operations, 0);
    }
    let valid_op = OperationId::from_string("control-op".to_owned());
    let guard = manager.conn.lock().await;
    let start = manager.fixture_device_tunnel_start("tun-device", &profile, &control, &input, &valid_op);
    let revoke = manager.fixture_revoke_device_tunnel(&control);
    tokio::pin!(start, revoke);
    assert!(futures::poll!(&mut start).is_pending());
    assert!(futures::poll!(&mut revoke).is_pending());
    drop(guard);
    let (accepted, revocation) = tokio::join!(start, revoke);
    accepted.unwrap();
    revocation.unwrap();
    assert_eq!(
        claims(&manager).await,
        vec![(
            "netns-device".to_owned(),
            "device-one".to_owned(),
            "control-op".to_owned(),
            "tun-device".to_owned(),
        )]
    );
}

#[tokio::test]
async fn revoked_grant_after_reservation_blocks_dispatch_and_retires_only_its_claim_without_manual_suppression() {
    let bindings = [
        ("device-one", "netns-device"),
        ("other-one", "netns-other"),
    ];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let profile = ProfileId::new("device-one".to_owned()).unwrap();
    let other_profile = ProfileId::new("other-one".to_owned()).unwrap();
    save_profile(&manager, &profile).await;
    save_profile(&manager, &other_profile).await;
    let revoked = DeviceTunnelAuthorization::new("revoked-grant").unwrap();
    let control = DeviceTunnelAuthorization::new("valid-control-grant").unwrap();
    let other_grant = DeviceTunnelAuthorization::new("other-grant").unwrap();
    manager
        .fixture_grant_device_tunnel(&revoked, &profile, "tun-device")
        .await
        .unwrap();
    manager
        .fixture_grant_device_tunnel(&control, &profile, "tun-device")
        .await
        .unwrap();
    manager
        .fixture_grant_device_tunnel(&other_grant, &other_profile, "tun-other")
        .await
        .unwrap();

    let revoked_op = OperationId::from_string("revoked-dispatch-op".to_owned());
    reserve_device_tunnel(&manager, "tun-device", &profile, &revoked, &revoked_op).await;
    let other_op = OperationId::from_string("other-dispatched-op".to_owned());
    reserve_device_tunnel(&manager, "tun-other", &other_profile, &other_grant, &other_op).await;
    manager.mark_vpn_connect_dispatched(&other_op).await.unwrap();
    let before = claims(&manager).await;
    assert_eq!(before.len(), 2);

    manager.fixture_revoke_device_tunnel(&revoked).await.unwrap();
    assert_eq!(claims(&manager).await, before);
    assert_eq!(
        manager
            .mark_vpn_connect_dispatched(&revoked_op)
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    let (status, error, payload) = operation_row(&manager, &revoked_op).await;
    assert_eq!(status, "completed");
    assert_eq!(error.as_deref(), Some("failed"));
    let payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(payload["dispatch"], "not_dispatched");
    assert_eq!(
        claims(&manager).await,
        vec![(
            "netns-other".to_owned(),
            "other-one".to_owned(),
            "other-dispatched-op".to_owned(),
            "tun-other".to_owned(),
        )]
    );
    assert_eq!(operation_row(&manager, &other_op).await.0, "running");
    assert_eq!(manual_cancel_intent_count(&manager, "netns-device").await, 0);

    let control_op = OperationId::from_string("control-op".to_owned());
    reserve_device_tunnel(&manager, "tun-device", &profile, &control, &control_op).await;
    manager.mark_vpn_connect_dispatched(&control_op).await.unwrap();
    assert_eq!(
        claims(&manager).await,
        vec![
            (
                "netns-device".to_owned(),
                "device-one".to_owned(),
                "control-op".to_owned(),
                "tun-device".to_owned(),
            ),
            (
                "netns-other".to_owned(),
                "other-one".to_owned(),
                "other-dispatched-op".to_owned(),
                "tun-other".to_owned(),
            ),
        ]
    );
}

#[tokio::test]
async fn revoked_grant_after_dispatch_keeps_repeated_mark_idempotent_with_uncertainty_and_exclusion() {
    let bindings = [("device-one", "netns-device")];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let profile = ProfileId::new("device-one".to_owned()).unwrap();
    save_profile(&manager, &profile).await;
    let revoked = DeviceTunnelAuthorization::new("revoked-after-dispatch").unwrap();
    manager
        .fixture_grant_device_tunnel(&revoked, &profile, "tun-device")
        .await
        .unwrap();
    let op = OperationId::from_string("dispatched-before-revoke".to_owned());
    reserve_device_tunnel(&manager, "tun-device", &profile, &revoked, &op).await;
    manager.mark_vpn_connect_dispatched(&op).await.unwrap();
    let before_revoke = claims(&manager).await;
    let before_revoke_row = operation_row(&manager, &op).await;

    manager.fixture_revoke_device_tunnel(&revoked).await.unwrap();
    manager.mark_vpn_connect_dispatched(&op).await.unwrap();
    manager.mark_vpn_connect_dispatched(&op).await.unwrap();
    assert_eq!(operation_row(&manager, &op).await, before_revoke_row);
    assert_eq!(claims(&manager).await, before_revoke);

    assert!(manager.reconcile_running_operations().await.unwrap().is_empty());
    let (status, error, payload) = operation_row(&manager, &op).await;
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    let payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert!(payload.get("cancellation").is_none());
    assert_eq!(claims(&manager).await, before_revoke);
    assert_eq!(manual_cancel_intent_count(&manager, "netns-device").await, 0);
    let fresh = OperationId::from_string("fresh-after-revoke".to_owned());
    assert_eq!(
        manager.start_connect("tun-device", &profile, &fresh).await.unwrap_err(),
        ApiError::Conflict
    );
}

#[tokio::test]
async fn manual_untagged_dispatch_succeeds_despite_revoked_device_grant() {
    let bindings = [("device-one", "netns-device")];
    let (manager, _dir) = fixture_manager(&bindings).await;
    let profile = ProfileId::new("device-one".to_owned()).unwrap();
    save_profile(&manager, &profile).await;
    let revoked = DeviceTunnelAuthorization::new("revoked-manual-grant").unwrap();
    manager
        .fixture_grant_device_tunnel(&revoked, &profile, "tun-device")
        .await
        .unwrap();
    manager.fixture_revoke_device_tunnel(&revoked).await.unwrap();
    let manual_op = OperationId::from_string("manual-untagged-op".to_owned());
    manager.start_connect("tun-device", &profile, &manual_op).await.unwrap();
    for state in [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
    ] {
        manager.advance_state("tun-device", state, &manual_op).await.unwrap();
    }
    manager.mark_vpn_connect_dispatched(&manual_op).await.unwrap();
    let (status, error, payload) = operation_row(&manager, &manual_op).await;
    assert_eq!(status, "running");
    assert_eq!(error, None);
    let payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(
        claims(&manager).await,
        vec![(
            "netns-device".to_owned(),
            "device-one".to_owned(),
            "manual-untagged-op".to_owned(),
            "tun-device".to_owned(),
        )]
    );
}

#[test]
fn session_identity_requires_uid_and_unique_incarnation() {
    assert!(UserTunnelSession::new(1000, "").is_err());
    assert!(UserTunnelSession::new(1000, "incarnation\0").is_err());
    assert!(DeviceTunnelAuthorization::new("").is_err());
    assert!(DeviceTunnelAuthorization::new("authorization\0").is_err());
    assert_ne!(
        UserTunnelSession::new(1000, "incarnation-a").unwrap(),
        UserTunnelSession::new(1000, "incarnation-b").unwrap()
    );
    assert_ne!(
        UserTunnelSession::new(1000, "incarnation-a").unwrap(),
        UserTunnelSession::new(1001, "incarnation-a").unwrap()
    );
}