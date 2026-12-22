use super::*;
use crate::vpn_policy::{
    always_on_proposal, AutoConnect, NetworkAccess, PolicyInput, Proposal, TunnelSnapshot,
};

#[test]
fn always_on_reconciles_fresh_observations_without_duplicate_commands() {
    let mut profile = test_profile("always-on");
    let mut input = PolicyInput {
        snapshot: TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::Allowed,
    };
    assert_eq!(always_on_proposal(&profile, &input), None);
    profile.always_on = true;
    profile.enabled = false;
    assert_eq!(always_on_proposal(&profile, &input), None);
    profile.enabled = true;

    input.snapshot = TunnelSnapshot::Unknown;
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.snapshot = TunnelSnapshot::Absent;
    input.executor_verified = false;
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.executor_verified = true;
    input.network = NetworkAccess::Unknown;
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.network = NetworkAccess::Granted;
    input.credentials_current = false;
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.credentials_current = true;
    input.auto_connect = AutoConnect::UserDisconnected;
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.auto_connect = AutoConnect::Allowed;

    let mut commands = Vec::new();
    let mut reconcile = |input: &mut PolicyInput| {
        if let Some(command) = always_on_proposal(&profile, input) {
            input.snapshot = match command {
                Proposal::Start => TunnelSnapshot::Starting,
                Proposal::StopOwned => TunnelSnapshot::Stopping,
            };
            commands.push(command);
        }
    };
    reconcile(&mut input);
    reconcile(&mut input);
    assert_eq!(input.snapshot, TunnelSnapshot::Starting);
    let owned = TunnelSnapshot::ConfirmedOwnedAlwaysOn { grant_matches: true };
    input.snapshot = owned;
    reconcile(&mut input);
    input.network = NetworkAccess::Unknown;
    reconcile(&mut input);
    assert_eq!(input.snapshot, owned);
    input.network = NetworkAccess::Revoked;
    reconcile(&mut input);
    reconcile(&mut input);
    assert_eq!(input.snapshot, TunnelSnapshot::Stopping);
    input.snapshot = TunnelSnapshot::Foreign;
    input.auto_connect = AutoConnect::UserDisconnected;
    reconcile(&mut input);
    assert_eq!(input.snapshot, TunnelSnapshot::Foreign);
    assert_eq!(commands, [Proposal::Start, Proposal::StopOwned]);
}

#[test]
fn revocation_follows_the_automatic_activation_not_the_current_profile_flag() {
    let mut profile = test_profile("always-on");
    profile.always_on = false;
    let mut input = PolicyInput {
        snapshot: TunnelSnapshot::ConfirmedOwnedAlwaysOn { grant_matches: true },
        pre_start_verified: false,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::Allowed,
    };
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.network = NetworkAccess::Revoked;
    assert_eq!(always_on_proposal(&profile, &input), Some(Proposal::StopOwned));
    profile.always_on = true;
    input.snapshot = TunnelSnapshot::ConfirmedOwnedAlwaysOn { grant_matches: false };
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.snapshot = TunnelSnapshot::ConfirmedOwnedManual;
    assert_eq!(always_on_proposal(&profile, &input), None);
}

#[test]
fn user_disconnect_during_always_on_start_wins_after_ownership_confirmation() {
    let mut profile = test_profile("always-on");
    profile.always_on = true;
    let mut input = PolicyInput {
        snapshot: TunnelSnapshot::Starting,
        pre_start_verified: false,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::UserDisconnected,
    };
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.snapshot = TunnelSnapshot::ConfirmedOwnedAlwaysOn { grant_matches: true };
    assert_eq!(
        always_on_proposal(&profile, &input),
        Some(Proposal::StopOwned)
    );
    input.snapshot = TunnelSnapshot::Absent;
    input.pre_start_verified = true;
    assert_eq!(always_on_proposal(&profile, &input), None);
}

#[test]
fn external_stop_suppresses_restart_without_requesting_another_stop() {
    let mut profile = test_profile("always-on");
    profile.always_on = true;
    let mut input = PolicyInput {
        snapshot: TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::ExternallyStopped,
    };
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.snapshot = TunnelSnapshot::ConfirmedOwnedAlwaysOn { grant_matches: true };
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.snapshot = TunnelSnapshot::Absent;
    input.auto_connect = AutoConnect::Allowed;
    input.pre_start_verified = false;
    assert_eq!(always_on_proposal(&profile, &input), None);
    input.pre_start_verified = true;
    assert_eq!(always_on_proposal(&profile, &input), Some(Proposal::Start));
}

#[tokio::test]
async fn repeated_always_on_proposal_cannot_reserve_the_same_domain_twice() {
    let dir = tempdir().unwrap();
    let manager = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        &[
            ("always-on", "netns-a"),
            ("alias", "netns-a"),
            ("independent", "netns-b"),
        ],
    )
    .await
    .unwrap();
    let mut primary = test_profile("always-on");
    let mut alias = test_profile("alias");
    let mut independent = test_profile("independent");
    for profile in [&mut primary, &mut alias, &mut independent] {
        profile.always_on = true;
        manager
            .save_profile(profile, &OperationId::new())
            .await
            .unwrap();
    }
    let input = PolicyInput {
        snapshot: TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::Allowed,
    };
    for (id, link, expected) in [
        (&primary.id, "tun0", Ok(())),
        (&primary.id, "tun0", Err(ApiError::Conflict)),
        (&alias.id, "tun1", Err(ApiError::Conflict)),
        (&independent.id, "tun1", Ok(())),
    ] {
        let profile = manager.get_profile(id).await.unwrap();
        assert_eq!(always_on_proposal(&profile, &input), Some(Proposal::Start));
        let before = manager.latest_event_id().await.unwrap();
        let result = manager.start_connect(link, id, &OperationId::new()).await;
        assert_eq!(result.map(|_| ()), expected);
        if expected.is_err() {
            assert_eq!(manager.latest_event_id().await.unwrap(), before);
        }
    }
}

#[tokio::test]
async fn cancelled_domain_suppresses_alias_after_pruning_and_restart() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_owned();
    let bindings = [
        ("primary", "netns-a"),
        ("alias", "netns-a"),
        ("independent", "netns-b"),
    ];
    let manager = StateManager::new_with_vpn_domains(path.clone(), &bindings)
        .await
        .unwrap();
    let mut primary = test_profile("primary");
    let mut alias = test_profile("alias");
    let mut independent = test_profile("independent");
    for profile in [&mut primary, &mut alias, &mut independent] {
        profile.always_on = true;
        manager
            .save_profile(profile, &OperationId::new())
            .await
            .unwrap();
    }
    let input = PolicyInput {
        snapshot: TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::Allowed,
    };
    assert!(manager.allows_always_on_start(&alias, &input).await.unwrap());
    let op = OperationId::new();
    manager.start_connect("tun0", &primary.id, &op).await.unwrap();
    assert!(!manager.allows_always_on_start(&alias, &input).await.unwrap());
    assert!(manager.cancel_operation(&op).await.unwrap());
    let stale = OperationId::new();
    assert!(matches!(
        manager.reserve_always_on_start("tun1", &alias, &input, &stale).await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(operation_status(&manager, &stale).await, None);
    // Replace the operation reference without dispatching or changing the link's profile.
    manager
        .start_connect("tun0", &primary.id, &OperationId::new())
        .await
        .unwrap();
    manager
        .prune_terminal_operations("9999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert_eq!(operation_status(&manager, &op).await.as_deref(), Some("pruned"));
    drop(manager);

    let manager = StateManager::new_with_vpn_domains(path, &bindings).await.unwrap();
    let claims: i64 = manager
        .conn
        .lock()
        .await
        .query_row("SELECT COUNT(*) FROM vpn_domain_claims", [], |row| row.get(0))
        .unwrap();
    assert_eq!(claims, 0);
    let alias = manager.get_profile(&alias.id).await.unwrap();
    let independent = manager.get_profile(&independent.id).await.unwrap();
    assert_eq!(always_on_proposal(&alias, &input), Some(Proposal::Start));
    assert!(!manager.allows_always_on_start(&alias, &input).await.unwrap());
    assert!(manager.allows_always_on_start(&independent, &input).await.unwrap());
    let mut updated = independent.clone();
    updated.always_on = false;
    manager.save_profile(&updated, &OperationId::new()).await.unwrap();
    let next = OperationId::new();
    assert!(matches!(
        manager.reserve_always_on_start("tun2", &independent, &input, &next).await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(operation_status(&manager, &next).await, None);
    manager.save_profile(&independent, &OperationId::new()).await.unwrap();
    manager.reserve_always_on_start("tun2", &independent, &input, &next).await.unwrap();
    assert!(!manager.allows_always_on_start(&independent, &input).await.unwrap());
}

fn test_profile(id: &str) -> Profile {
    Profile {
        id: ProfileId::new(id.to_owned()).unwrap(),
        name: "Admission VPN".to_owned(),
        enabled: true,
        gateway: "vpn.example.com".to_owned(),
        server_id: "vpn.example.com".to_owned(),
        auth: "cert".to_owned(),
        local_id: "user@example.com".to_owned(),
        cert_id: CredentialId::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        ca_id: CredentialId::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        eap_id: String::new(),
        proposals_ike: "aes256-sha256-modp2048".to_owned(),
        proposals_esp: "aes256-sha256".to_owned(),
        mode: "full".to_owned(),
        remote_ts: vec![],
        dns: vec![],
        dpd_delay: "30s".to_owned(),
        always_on: false,
    }
}

async fn operation_row(
    manager: &StateManager,
    operation: &OperationId,
) -> (String, Option<String>, serde_json::Value) {
    let conn = manager.conn.lock().await;
    let (status, error, payload) = conn
        .query_row(
            "SELECT status, error, payload FROM operations WHERE id = ?",
            params![operation.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .unwrap();
    (status, error, serde_json::from_str(&payload).unwrap())
}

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

#[tokio::test]
async fn running_connect_refuses_fresh_save_and_delete_without_state_or_events() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("running-target".to_owned()).unwrap();
    let unrelated = ProfileId::new("unrelated-target".to_owned()).unwrap();
    let connect = OperationId::from_string("running-op".to_owned());
    save_test_profile(&manager, &profile).await;
    save_test_profile(&manager, &unrelated).await;
    start_provider(&manager, "wlan0", &profile, &connect).await;
    manager.mark_vpn_connect_dispatched(&connect).await.unwrap();
    let before_events = manager.latest_event_id().await.unwrap();
    let before_state = manager.get_connection_state("wlan0").await.unwrap();
    let before_operation = operation_row(&manager, &connect).await;
    let stored_name = manager.get_profile(&profile).await.unwrap().name;

    let edited = Profile {
        name: "Edited During Connect".to_owned(),
        ..test_profile(profile.as_str())
    };
    assert!(matches!(
        manager
            .save_profile(&edited, &OperationId::from_string("save-fresh".to_owned()))
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager
            .delete_profile(&profile, &OperationId::from_string("delete-fresh".to_owned()))
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.get_profile(&profile).await.unwrap().name, stored_name);
    assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), before_state);
    assert_eq!(operation_row(&manager, &connect).await, before_operation);
    assert_eq!(manager.latest_event_id().await.unwrap(), before_events);

    manager
        .save_profile(&test_profile(unrelated.as_str()), &OperationId::from_string("unrelated-save".to_owned()))
        .await
        .unwrap_or_else(|_| panic!("unrelated SaveProfile"));
    // A fresh token may not rewrite the active profile, even with identical content;
    // exact-token replay is covered separately.
    assert!(matches!(
        manager
            .save_profile(&test_profile(profile.as_str()), &OperationId::from_string("save-identical".to_owned()))
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.get_profile(&profile).await.unwrap().name, stored_name);
    assert_eq!(operation_row(&manager, &connect).await, before_operation);
}

#[tokio::test]
async fn cancelled_uncertain_and_restarted_connect_keep_profile_excluded() {
    let (manager, dir) = create_test_manager().await;
    let profile = ProfileId::new("uncertain-target".to_owned()).unwrap();
    let connect = OperationId::from_string("uncertain-op".to_owned());
    save_test_profile(&manager, &profile).await;
    start_provider(&manager, "wlan0", &profile, &connect).await;
    manager.mark_vpn_connect_dispatched(&connect).await.unwrap();
    assert!(manager.cancel_operation(&connect).await.unwrap());
    assert!(matches!(
        manager
            .save_profile(&test_profile(profile.as_str()), &OperationId::from_string("save-cancelled".to_owned()))
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager
            .delete_profile(&profile, &OperationId::from_string("delete-cancelled".to_owned()))
            .await,
        Err(ApiError::Conflict)
    ));
    drop(manager);

    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(manager.get_connection_state("wlan0").await.unwrap(), ConnectionState::StartingProvider);
    assert!(matches!(
        manager
            .save_profile(&test_profile(profile.as_str()), &OperationId::from_string("save-restart".to_owned()))
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager
            .delete_profile(&profile, &OperationId::from_string("delete-restart".to_owned()))
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(manager.get_profile(&profile).await.is_ok());
}

#[tokio::test]
async fn completed_save_and_delete_replay_do_not_redispatch_and_mismatch_conflicts_first() {
    let (manager, _dir) = create_test_manager().await;
    let profile = test_profile("replay-target");
    let save = OperationId::from_string("save-replay".to_owned());
    manager.save_profile(&profile, &save).await.unwrap();
    let after_save = manager.latest_event_id().await.unwrap();
    let replay = manager.save_profile(&profile, &save).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(manager.latest_event_id().await.unwrap(), after_save);
    assert!(matches!(
        manager
            .save_profile(&test_profile("other-target"), &save)
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager
            .save_profile(&Profile { name: "Changed".to_owned(), ..profile.clone() }, &save)
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager
            .delete_profile(&profile.id, &save)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.get_profile(&profile.id).await.unwrap(), profile);
    assert_eq!(manager.latest_event_id().await.unwrap(), after_save);

    let delete = OperationId::from_string("delete-replay".to_owned());
    manager.delete_profile(&profile.id, &delete).await.unwrap();
    let after_delete = manager.latest_event_id().await.unwrap();
    let replay = manager.delete_profile(&profile.id, &delete).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(manager.latest_event_id().await.unwrap(), after_delete);
    assert!(matches!(
        manager
            .delete_profile(&ProfileId::new("unrelated".to_owned()).unwrap(), &delete)
            .await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager
            .save_profile(&test_profile("replay-target"), &delete)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(manager.latest_event_id().await.unwrap(), after_delete);
}

#[tokio::test]
async fn check_mutations_reports_only_the_live_connect_for_explicit_tokens() {
    let (manager, _dir) = create_test_manager().await;
    let profile = ProfileId::new("conflict-target".to_owned()).unwrap();
    let unrelated = ProfileId::new("unrelated-target".to_owned()).unwrap();
    let connect = OperationId::from_string("live-connect-op".to_owned());
    let explicit = OperationId::from_string("fresh-explicit".to_owned());
    let generated = OperationId::from_string("server-generated".to_owned());
    save_test_profile(&manager, &profile).await;
    save_test_profile(&manager, &unrelated).await;
    start_provider(&manager, "wlan0", &profile, &connect).await;
    let before_events = manager.latest_event_id().await.unwrap();
    let before_operation = operation_row(&manager, &connect).await;
    let saved = test_profile(profile.as_str());

    assert!(matches!(
        manager
            .check_save_profile(&saved, &explicit, true)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(Some(id)) if id == connect
    ));
    assert!(matches!(
        manager
            .check_save_profile(&saved, &connect, true)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(Some(id)) if id == connect
    ));
    assert!(matches!(
        manager
            .check_save_profile(&saved, &connect, false)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(None)
    ));
    assert!(matches!(
        manager
            .check_save_profile(&saved, &generated, false)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(None)
    ));
    assert!(matches!(
        manager
            .check_delete_profile(&profile, &explicit, true)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(Some(id)) if id == connect
    ));
    assert!(matches!(
        manager
            .check_delete_profile(&profile, &connect, true)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(Some(id)) if id == connect
    ));
    assert!(matches!(
        manager
            .check_delete_profile(&profile, &connect, false)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(None)
    ));
    assert!(matches!(
        manager
            .check_delete_profile(&profile, &generated, false)
            .await
            .unwrap(),
        ProfileMutationPreflight::Conflict(None)
    ));
    assert!(matches!(
        manager
            .check_save_profile(&test_profile(unrelated.as_str()), &explicit, true)
            .await
            .unwrap(),
        ProfileMutationPreflight::Proceed
    ));
    assert!(matches!(
        manager
            .check_delete_profile(&unrelated, &explicit, true)
            .await
            .unwrap(),
        ProfileMutationPreflight::Proceed
    ));
    assert_eq!(
        manager.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    assert_eq!(operation_row(&manager, &connect).await, before_operation);
    assert_eq!(manager.latest_event_id().await.unwrap(), before_events);
}
