use super::*;
use super::super::vpn_observation::{VpnObservationOutcome, VpnObservedState};
use super::super::vpn_rollback::{
    VpnRollbackEvidence, VpnRollbackOutcome, VpnRollbackPhase,
};
use crate::vpn_policy::{AutoConnect, NetworkAccess, PolicyInput, TunnelSnapshot};

async fn domain_manager(
    bindings: &[(&str, &str)],
) -> (StateManager, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    let manager = StateManager::new_with_vpn_domains(path, bindings)
        .await
        .unwrap();
    (manager, dir)
}

async fn reopen_domain_manager(
    dir: &tempfile::TempDir,
    bindings: &[(&str, &str)],
) -> StateManager {
    StateManager::new_with_vpn_domains(get_temp_path(dir), bindings)
        .await
        .unwrap()
}

async fn assert_cancel_intent(manager: &StateManager, operation: &OperationId, phase: &str) {
    let conn = manager.conn.lock().await;
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM vpn_domain_intents
             WHERE domain = 'netns-corp' AND generation = 1 AND operation_id = ?
               AND desired = 'disconnected' AND source = 'manual_cancel' AND phase = ?",
            params![operation.as_str(), phase],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

pub(super) async fn domain_claims(manager: &StateManager) -> Vec<(String, String, String)> {
    let conn = manager.conn.lock().await;
    let mut stmt = conn
        .prepare(
            "SELECT domain, owner_profile_id, owner_operation_id
             FROM vpn_domain_claims ORDER BY domain",
        )
        .unwrap();
    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

async fn advance_to_provider(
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
async fn fixture_constructor_rejects_invalid_bindings_and_default_dir() {
    assert!(matches!(
        StateManager::new_with_vpn_domains(String::new(), &[]).await,
        Err(ApiError::InvalidArg)
    ));
    assert!(matches!(
        StateManager::new_with_vpn_domains(
            "/var/lib/niti/state".to_owned(),
            &[]
        )
        .await,
        Err(ApiError::InvalidArg)
    ));
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    for bad in [
        vec![("../bad", "domain")],
        vec![("good", "")],
        vec![("dup", "a"), ("dup", "b")],
    ] {
        assert!(matches!(
            StateManager::new_with_vpn_domains(path.clone(), &bad).await,
            Err(ApiError::InvalidArg)
        ));
    }
}

#[tokio::test]
async fn fixture_binding_revisions_are_stable_and_never_reused() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    let profile = ProfileId::new("corp".to_owned()).unwrap();
    let initial = StateManager::new_with_vpn_domains(path.clone(), &[("corp", "netns-a")])
        .await
        .unwrap();
    let first = initial.vpn_binding_id(&profile).await.unwrap().unwrap();
    assert!(!first.is_empty());
    assert!(initial.validate_vpn_binding(&profile, &first).await.unwrap());
    assert!(!initial.validate_vpn_binding(&profile, "").await.unwrap());

    let unchanged = StateManager::new_with_vpn_domains(path.clone(), &[("corp", "netns-a")])
        .await
        .unwrap();
    assert_eq!(
        unchanged.vpn_binding_id(&profile).await.unwrap(),
        Some(first.clone())
    );
    assert!(unchanged.validate_vpn_binding(&profile, &first).await.unwrap());

    let changed = StateManager::new_with_vpn_domains(path.clone(), &[("corp", "netns-b")])
        .await
        .unwrap();
    let second = changed.vpn_binding_id(&profile).await.unwrap().unwrap();
    assert_ne!(second, first);
    assert_eq!(initial.vpn_binding_id(&profile).await.unwrap(), None);
    assert!(changed.validate_vpn_binding(&profile, &second).await.unwrap());
    assert!(!changed.validate_vpn_binding(&profile, &first).await.unwrap());
    assert!(!initial.validate_vpn_binding(&profile, &first).await.unwrap());
    assert!(!initial.validate_vpn_binding(&profile, &second).await.unwrap());
    let ordinary = StateManager::new(Some(path.clone())).await.unwrap();
    assert_eq!(ordinary.vpn_binding_id(&profile).await.unwrap(), None);
    assert!(!ordinary.validate_vpn_binding(&profile, &second).await.unwrap());

    let aba = StateManager::new_with_vpn_domains(path.clone(), &[("corp", "netns-a")])
        .await
        .unwrap();
    let third = aba.vpn_binding_id(&profile).await.unwrap().unwrap();
    assert_ne!(third, first);
    assert_ne!(third, second);
    assert_eq!(initial.vpn_binding_id(&profile).await.unwrap(), None);
    assert!(!initial.validate_vpn_binding(&profile, &third).await.unwrap());
    assert!(aba.validate_vpn_binding(&profile, &third).await.unwrap());

    let removed = StateManager::new_with_vpn_domains(path.clone(), &[])
        .await
        .unwrap();
    assert_eq!(removed.vpn_binding_id(&profile).await.unwrap(), None);
    assert!(!removed.validate_vpn_binding(&profile, &third).await.unwrap());

    let recreated = StateManager::new_with_vpn_domains(path, &[("corp", "netns-a")])
        .await
        .unwrap();
    let fourth = recreated.vpn_binding_id(&profile).await.unwrap().unwrap();
    assert_ne!(fourth, first);
    assert_ne!(fourth, second);
    assert_ne!(fourth, third);
    assert!(recreated.validate_vpn_binding(&profile, &fourth).await.unwrap());
    assert!(!recreated.validate_vpn_binding(&profile, &first).await.unwrap());
    assert!(!recreated.validate_vpn_binding(&profile, &second).await.unwrap());
    assert_eq!(initial.vpn_binding_id(&profile).await.unwrap(), None);
    assert!(!initial.validate_vpn_binding(&profile, &fourth).await.unwrap());
    assert_eq!(aba.vpn_binding_id(&profile).await.unwrap(), None);
    assert!(!aba.validate_vpn_binding(&profile, &fourth).await.unwrap());
}

#[tokio::test]
async fn fixture_binding_revision_update_rolls_back_atomically() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    let first = ProfileId::new("first".to_owned()).unwrap();
    let second = ProfileId::new("second".to_owned()).unwrap();
    let manager = StateManager::new_with_vpn_domains(
        path.clone(),
        &[("first", "netns-a"), ("second", "netns-a")],
    )
    .await
    .unwrap();
    let first_id = manager.vpn_binding_id(&first).await.unwrap().unwrap();
    let second_id = manager.vpn_binding_id(&second).await.unwrap().unwrap();
    manager
        .conn
        .lock()
        .await
        .execute_batch(
            "CREATE TRIGGER reject_fixture_binding
             BEFORE INSERT ON vpn_fixture_bindings
             WHEN NEW.profile_id = 'second'
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    drop(manager);

    let failed = StateManager::new_with_vpn_domains(
        path.clone(),
        &[("first", "netns-b"), ("second", "netns-b")],
    )
    .await;
    assert!(matches!(failed, Err(ApiError::Failed)));
    let reopened = StateManager::new_with_vpn_domains(
        path,
        &[("first", "netns-a"), ("second", "netns-a")],
    )
    .await
    .unwrap();
    assert_eq!(
        reopened.vpn_binding_id(&first).await.unwrap(),
        Some(first_id.clone())
    );
    assert_eq!(
        reopened.vpn_binding_id(&second).await.unwrap(),
        Some(second_id.clone())
    );
    assert!(reopened.validate_vpn_binding(&first, &first_id).await.unwrap());
    assert!(reopened.validate_vpn_binding(&second, &second_id).await.unwrap());
}

#[tokio::test]
async fn exclusive_domain_reservation_is_atomic_across_aliases_and_links() {
    let (manager, _dir) = domain_manager(&[("primary", "netns-a"), ("alias", "netns-a")]).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    save_test_profile(&manager, &primary).await;
    save_test_profile(&manager, &alias).await;
    let first = OperationId::from_string("first".to_owned());
    manager.start_connect("tun0", &primary, &first).await.unwrap();
    assert_eq!(
        domain_claims(&manager).await,
        vec![("netns-a".to_owned(), "primary".to_owned(), "first".to_owned())]
    );

    let before_events = manager.latest_event_id().await.unwrap();
    let before_links = manager.list_links().await.unwrap().len();
    for (link, profile, token, expected) in [
        ("tun1", &alias, "second-alias", ApiError::Conflict),
        ("tun0", &primary, "second-primary", ApiError::Conflict),
        ("tun1", &primary, "second-cross-link", ApiError::Conflict),
        ("tun0", &alias, "first", ApiError::Conflict),
    ] {
        assert_eq!(
            manager
                .start_connect(link, profile, &OperationId::from_string(token.to_owned()))
                .await
                .unwrap_err(),
            expected,
            "{link}/{token}"
        );
    }
    assert_eq!(manager.latest_event_id().await.unwrap(), before_events);
    assert_eq!(manager.list_links().await.unwrap().len(), before_links);
    assert_eq!(
        domain_claims(&manager).await,
        vec![("netns-a".to_owned(), "primary".to_owned(), "first".to_owned())]
    );

    let replay = manager.start_connect("tun0", &alias, &first).await;
    assert_eq!(replay.unwrap_err(), ApiError::Conflict);
    let replay = manager.start_connect("tun0", &primary, &first).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(replay.state, ConnectionState::Validating);
}

#[tokio::test]
async fn predispatch_cancel_and_restart_release_only_their_claim() {
    let bindings = [("corp", "netns-corp"), ("other", "netns-other")];
    let (manager, dir) = domain_manager(&bindings).await;
    let corp = ProfileId::new("corp".to_owned()).unwrap();
    let other = ProfileId::new("other".to_owned()).unwrap();
    save_test_profile(&manager, &corp).await;
    save_test_profile(&manager, &other).await;
    let other_op = OperationId::from_string("other-op".to_owned());
    manager.start_connect("tun-other", &other, &other_op).await.unwrap();
    manager.mark_vpn_connect_dispatched(&other_op).await.unwrap();

    let cancelled = OperationId::from_string("cancel-predispatch".to_owned());
    manager.start_connect("tun-corp", &corp, &cancelled).await.unwrap();
    assert!(manager.cancel_operation(&cancelled).await.unwrap());
    assert_cancel_intent(&manager, &cancelled, "cancelled").await;
    manager.prune_terminal_operations("9999-01-01T00:00:00Z").await.unwrap();
    assert_eq!(operation_status(&manager, &cancelled).await.as_deref(), Some("cancelled"));
    assert_eq!(
        domain_claims(&manager).await,
        vec![("netns-other".to_owned(), "other".to_owned(), "other-op".to_owned())]
    );
    let undispatched = OperationId::from_string("undispatched-replacement".to_owned());
    manager
        .start_connect("tun-corp", &corp, &undispatched)
        .await
        .unwrap();
    manager.prune_terminal_operations("9999-01-01T00:00:00Z").await.unwrap();
    assert_eq!(operation_status(&manager, &cancelled).await.as_deref(), Some("pruned"));
    assert_eq!(
        domain_claims(&manager).await,
        vec![
            ("netns-corp".to_owned(), "corp".to_owned(), "undispatched-replacement".to_owned()),
            ("netns-other".to_owned(), "other".to_owned(), "other-op".to_owned()),
        ]
    );
    drop(manager);

    // An undispatched replacement is released by restart; the other domain persists.
    let manager = reopen_domain_manager(&dir, &bindings).await;
    assert_cancel_intent(&manager, &cancelled, "cancelled").await;
    assert_eq!(
        domain_claims(&manager).await,
        vec![("netns-other".to_owned(), "other".to_owned(), "other-op".to_owned())]
    );
    assert_eq!(
        manager.get_connection_state("tun-corp").await.unwrap(),
        ConnectionState::Disconnected
    );
    let dispatched = OperationId::from_string("dispatched-replacement".to_owned());
    manager
        .start_connect("tun-corp", &corp, &dispatched)
        .await
        .unwrap();
    manager.mark_vpn_connect_dispatched(&dispatched).await.unwrap();
    drop(manager);

    // A dispatched replacement survives restart and keeps excluding the domain.
    let manager = reopen_domain_manager(&dir, &bindings).await;
    assert_eq!(
        domain_claims(&manager).await,
        vec![
            ("netns-corp".to_owned(), "corp".to_owned(), "dispatched-replacement".to_owned()),
            ("netns-other".to_owned(), "other".to_owned(), "other-op".to_owned()),
        ]
    );
    let blocked = manager
        .start_connect(
            "tun-again",
            &corp,
            &OperationId::from_string("blocked".to_owned()),
        )
        .await;
    assert_eq!(blocked.unwrap_err(), ApiError::Conflict);
}

#[tokio::test]
async fn postdispatch_and_completed_claims_survive_restart_cancel_and_pruning() {
    let (manager, dir) = domain_manager(&[("corp", "netns-corp"), ("alias", "netns-corp")]).await;
    let corp = ProfileId::new("corp".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    save_test_profile(&manager, &corp).await;
    save_test_profile(&manager, &alias).await;
    let op = OperationId::from_string("postdispatch".to_owned());
    advance_to_provider(&manager, "tun0", &corp, &op).await;
    manager.mark_vpn_connect_dispatched(&op).await.unwrap();
    assert!(manager.cancel_operation(&op).await.unwrap());
    assert!(manager.cancel_operation(&op).await.unwrap());
    assert_cancel_intent(&manager, &op, "cleanup_pending").await;
    drop(manager);
    let manager = reopen_domain_manager(&dir, &[("corp", "netns-corp"), ("alias", "netns-corp")]).await;
    assert_cancel_intent(&manager, &op, "cleanup_pending").await;
    assert_eq!(
        domain_claims(&manager).await,
        vec![("netns-corp".to_owned(), "corp".to_owned(), "postdispatch".to_owned())]
    );
    assert_eq!(
        manager
            .start_connect(
                "tun1",
                &alias,
                &OperationId::from_string("alias-blocked".to_owned()),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );

    // Completion and terminal pruning do not release the domain.
    let completed_dir = tempdir().unwrap();
    let completed_path = completed_dir.path().to_str().unwrap().to_string();
    let completed = StateManager::new_with_vpn_domains(
        completed_path,
        &[("done", "netns-done"), ("other", "netns-done")],
    )
    .await
    .unwrap();
    let done = ProfileId::new("done".to_owned()).unwrap();
    let other = ProfileId::new("other".to_owned()).unwrap();
    save_test_profile(&completed, &done).await;
    save_test_profile(&completed, &other).await;
    let connect = OperationId::from_string("done-connect".to_owned());
    completed.start_connect("tun-done", &done, &connect).await.unwrap();
    completed.mark_vpn_connect_dispatched(&connect).await.unwrap();
    for state in [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
        ConnectionState::Connecting,
        ConnectionState::ApplyingNetworkPolicy,
        ConnectionState::Connected,
    ] {
        completed.advance_state("tun-done", state, &connect).await.unwrap();
    }
    let disconnect = OperationId::from_string("done-disconnect".to_owned());
    completed
        .disconnect("tun-done", DisconnectReason::Requested, &disconnect)
        .await
        .unwrap();
    assert!(completed
        .prune_terminal_operations("9999-01-01T00:00:00Z")
        .await
        .unwrap()
        > 0);
    assert_eq!(operation_status(&completed, &connect).await.as_deref(), Some("pruned"));
    assert_eq!(
        domain_claims(&completed).await,
        vec![("netns-done".to_owned(), "done".to_owned(), "done-connect".to_owned())]
    );
    assert_eq!(
        completed
            .start_connect(
                "tun-done-again",
                &other,
                &OperationId::from_string("done-blocked".to_owned()),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
}

#[tokio::test]
async fn trusted_refusal_releases_claim_and_stale_owner_cannot_release_replacement() {
    let (manager, _dir) = domain_manager(&[("corp", "netns-corp"), ("alias", "netns-corp")]).await;
    let corp = ProfileId::new("corp".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    save_test_profile(&manager, &corp).await;
    save_test_profile(&manager, &alias).await;
    let first = OperationId::from_string("refused".to_owned());
    advance_to_provider(&manager, "tun0", &corp, &first).await;
    manager.mark_vpn_connect_dispatched(&first).await.unwrap();
    manager
        .fail_vpn_connect_uninitiated("tun0", &first, ApiError::NotFound)
        .await
        .unwrap();
    assert!(domain_claims(&manager).await.is_empty());

    let replacement = OperationId::from_string("replacement".to_owned());
    advance_to_provider(&manager, "tun1", &corp, &replacement).await;
    manager
        .fail_credentials("tun0", &first, ApiError::Failed)
        .await
        .unwrap();
    assert_eq!(
        domain_claims(&manager).await,
        vec![(
            "netns-corp".to_owned(),
            "corp".to_owned(),
            "replacement".to_owned()
        )]
    );
    assert_eq!(
        manager
            .start_connect(
                "tun2",
                &alias,
                &OperationId::from_string("alias".to_owned()),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
}

#[tokio::test]
async fn exact_token_replay_after_claim_release_is_noop_while_alias_owns_domain() {
    for release in ["refusal", "predispatch_cancel"] {
        let (manager, _dir) = domain_manager(&[
            ("first", "netns-shared"),
            ("alias", "netns-shared"),
        ])
        .await;
        let first = ProfileId::new("first".to_owned()).unwrap();
        let alias = ProfileId::new("alias".to_owned()).unwrap();
        save_test_profile(&manager, &first).await;
        save_test_profile(&manager, &alias).await;

        let released = OperationId::from_string(format!("released-{release}"));
        manager
            .start_connect("tun-first", &first, &released)
            .await
            .unwrap();
        if release == "refusal" {
            for state in [
                ConnectionState::PreparingCredentials,
                ConnectionState::StartingProvider,
            ] {
                manager
                    .advance_state("tun-first", state, &released)
                    .await
                    .unwrap();
            }
            manager.mark_vpn_connect_dispatched(&released).await.unwrap();
            manager
                .fail_vpn_connect_uninitiated("tun-first", &released, ApiError::NotFound)
                .await
                .unwrap();
        } else {
            assert!(manager.cancel_operation(&released).await.unwrap());
        }
        assert!(domain_claims(&manager).await.is_empty(), "{release}");

        let alias_op = OperationId::from_string(format!("alias-{release}"));
        manager
            .start_connect("tun-alias", &alias, &alias_op)
            .await
            .unwrap();
        let before_events = manager.latest_event_id().await.unwrap();
        let replay = manager
            .start_connect("tun-first", &first, &released)
            .await
            .unwrap_or_else(|error| panic!("{release}: exact replay failed: {error:?}"));
        assert_eq!(replay.operation_id, released);
        assert_eq!(replay.state, ConnectionState::Disconnected);
        assert!(!replay.changed);
        assert_eq!(manager.latest_event_id().await.unwrap(), before_events);
        assert_eq!(
            manager.get_connection_state("tun-alias").await.unwrap(),
            ConnectionState::Validating
        );
        assert_eq!(
            domain_claims(&manager).await,
            vec![(
                "netns-shared".to_owned(),
                "alias".to_owned(),
                alias_op.as_str().to_owned()
            )]
        );
        let alias_replay = manager
            .start_connect("tun-alias", &alias, &alias_op)
            .await
            .unwrap();
        assert!(!alias_replay.changed);
    }
}

#[tokio::test]
async fn unbound_legacy_wifi_and_other_domains_are_undisturbed() {
    let (manager, _dir) = domain_manager(&[("bound", "netns-bound")]).await;
    let bound = ProfileId::new("bound".to_owned()).unwrap();
    let unbound = ProfileId::new("unbound".to_owned()).unwrap();
    save_test_profile(&manager, &bound).await;
    save_test_profile(&manager, &unbound).await;

    let wifi = OperationId::from_string("wifi".to_owned());
    manager
        .start_wifi_connect("wlan0", "CafeNetwork", &wifi)
        .await
        .unwrap();
    let unbound_op = OperationId::from_string("unbound".to_owned());
    manager
        .start_connect("tun-unbound", &unbound, &unbound_op)
        .await
        .unwrap();
    let bound_op = OperationId::from_string("bound".to_owned());
    manager
        .start_connect("tun-bound", &bound, &bound_op)
        .await
        .unwrap();
    assert_eq!(
        domain_claims(&manager).await,
        vec![("netns-bound".to_owned(), "bound".to_owned(), "bound".to_owned())]
    );
    assert_eq!(
        manager.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::Validating
    );
    assert_eq!(
        manager.get_connection_state("tun-unbound").await.unwrap(),
        ConnectionState::Validating
    );
    assert!(manager.cancel_operation(&wifi).await.unwrap());
    assert!(manager.cancel_operation(&unbound_op).await.unwrap());
    assert_eq!(domain_claims(&manager).await.len(), 1);
}

#[tokio::test]
async fn production_constructor_has_no_domain_mapping() {
    let (manager, _dir) = create_test_manager().await;
    assert!(manager.vpn_domains.is_empty());
    let a = ProfileId::new("a".to_owned()).unwrap();
    let b = ProfileId::new("b".to_owned()).unwrap();
    assert_eq!(manager.vpn_binding_id(&a).await.unwrap(), None);
    assert!(!manager.validate_vpn_binding(&a, "stale").await.unwrap());
    {
        let conn = manager.conn.lock().await;
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'vpn_fixture_bindings'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 0);
    }
    save_test_profile(&manager, &a).await;
    save_test_profile(&manager, &b).await;
    let a_op = OperationId::from_string("a".to_owned());
    manager.start_connect("tun-a", &a, &a_op).await.unwrap();
    assert!(domain_claims(&manager).await.is_empty());
    let b_op = OperationId::from_string("b".to_owned());
    manager.start_connect("tun-b", &b, &b_op).await.unwrap();
    assert!(domain_claims(&manager).await.is_empty());
    assert!(manager.cancel_operation(&a_op).await.unwrap());
    let conn = manager.conn.lock().await;
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM vpn_domain_intents", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn migration_003_preserves_populated_v2_database_and_reopens() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    let db_path = dir.path().join(DEFAULT_DB_NAME);
    {
        let mut conn = Connection::open(&db_path).unwrap();
        conn.execute("PRAGMA foreign_keys = ON", []).unwrap();
        let tx = conn.transaction().unwrap();
        StateManager::migration_001_initial(&tx).unwrap();
        StateManager::migration_002_wifi(&tx).unwrap();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, datetime('now'))",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (2, datetime('now'))",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO profiles (id, name, enabled, gateway, server_id, auth, cert_id, ca_id, proposals_ike, proposals_esp, mode, dpd_delay)
             VALUES ('legacy-profile', 'Legacy VPN', 1, 'vpn.example.com', 'vpn.example.com', 'cert', ?, ?, 'aes256-sha256-modp2048', 'aes256-sha256', 'full', '30s')",
            params![
                format!("sha256:{}", "a".repeat(64)),
                format!("sha256:{}", "c".repeat(64)),
            ],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO links (name, link_type, state, carrier, profile_id, provider_id, ssid, updated_at)
             VALUES ('tun0', 'vpn-profile', 'Disconnected', 0, 'legacy-profile', '', NULL, datetime('now'))",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO connection_states (link_name, state, profile_id, operation_id, reason, error, ssid, updated_at)
             VALUES ('tun0', 'Disconnected', 'legacy-profile', NULL, NULL, NULL, NULL, datetime('now'))",
            [],
        )
        .unwrap();
        let payload = serde_json::json!({"link_name":"tun0","profile_id":"legacy-profile","dispatch":"not_dispatched"}).to_string();
        tx.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status, result, error, completed_at)
             VALUES ('legacy-op', 'connect', 'link', 'tun0', ?, 'completed', NULL, NULL, datetime('now'))",
            params![payload],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO event_journal (event_type, payload, operation_id)
             VALUES ('ConnectionStateChanged', '{\"link_name\":\"tun0\"}', 'legacy-op')",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        let max: i32 = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(max, 2);
        let claims_table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'vpn_domain_claims'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(claims_table, 0);
    }

    let manager = StateManager::new(Some(path.clone())).await.unwrap();
    assert_migrated_v2_preserved(&manager).await;
    drop(manager);

    let reopened = StateManager::new(Some(path)).await.unwrap();
    assert_migrated_v2_preserved(&reopened).await;
}

async fn assert_migrated_v2_preserved(manager: &StateManager) {
    let conn = manager.conn.lock().await;
    let versions: Vec<i32> = conn
        .prepare("SELECT version FROM schema_migrations ORDER BY version")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(versions, vec![1, 2, SCHEMA_VERSION]);
    for table in ["profiles", "links", "connection_states", "operations", "event_journal"] {
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1, "{table} rows must survive migration and reopen");
    }
    let claims: i64 = conn
        .query_row("SELECT COUNT(*) FROM vpn_domain_claims", [], |row| row.get(0))
        .unwrap();
    assert_eq!(claims, 0);
    let profile: (String, String, String) = conn
        .query_row(
            "SELECT name, gateway, server_id FROM profiles WHERE id = 'legacy-profile'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        profile,
        (
            "Legacy VPN".to_owned(),
            "vpn.example.com".to_owned(),
            "vpn.example.com".to_owned(),
        )
    );
    let link: (String, Option<String>) = conn
        .query_row(
            "SELECT link_type, profile_id FROM links WHERE name = 'tun0'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(link, ("vpn-profile".to_owned(), Some("legacy-profile".to_owned())));
    let operation: (String, String, String) = conn
        .query_row(
            "SELECT operation_kind, status, target_id FROM operations WHERE id = 'legacy-op'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        operation,
        (
            "connect".to_owned(),
            "completed".to_owned(),
            "tun0".to_owned(),
        )
    );
}

async fn save_always_on_profile(manager: &StateManager, id: &ProfileId) {
    save_test_profile(manager, id).await;
    let mut profile = manager.get_profile(id).await.unwrap();
    profile.always_on = true;
    manager
        .save_profile(&profile, &OperationId::new())
        .await
        .unwrap();
}

fn always_on_input() -> PolicyInput {
    PolicyInput {
        snapshot: TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::Allowed,
    }
}

async fn external_stop_intent(
    manager: &StateManager,
) -> Option<(String, i64, String, String, String, String)> {
    let conn = manager.conn.lock().await;
    conn.query_row(
        "SELECT domain, generation, operation_id, desired, source, phase
         FROM vpn_domain_intents WHERE domain = 'netns-corp'",
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        },
    )
    .optional()
    .unwrap()
}

async fn complete_claimed_connect(
    manager: &StateManager,
    link: &str,
    profile: &ProfileId,
    operation: &OperationId,
) {
    advance_to_provider(manager, link, profile, operation).await;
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

#[tokio::test]
async fn confirmed_external_stop_persists_and_suppresses_alias_independent_of_claim() {
    let bindings = [
        ("primary", "netns-corp"),
        ("alias", "netns-corp"),
        ("independent", "netns-other"),
    ];
    let (manager, dir) = domain_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    let independent = ProfileId::new("independent".to_owned()).unwrap();
    for id in [&primary, &alias, &independent] {
        save_always_on_profile(&manager, id).await;
    }
    let operation = OperationId::from_string("active-op".to_owned());
    complete_claimed_connect(&manager, "tun0", &primary, &operation).await;
    manager
        .vpn_observation_set_activation("netns-corp", "corp-activation")
        .await;
    let active = manager
        .vpn_observation_begin_check("netns-corp")
        .await
        .unwrap()
        .result(VpnObservedState::Active, true);
    assert_eq!(
        manager.vpn_observation_apply(active).await,
        VpnObservationOutcome::Applied
    );
    manager
        .vpn_observation_set_activation("netns-other", "other-activation")
        .await;
    let other_active = manager
        .vpn_observation_begin_check("netns-other")
        .await
        .unwrap()
        .result(VpnObservedState::Active, true);
    assert_eq!(
        manager.vpn_observation_apply(other_active).await,
        VpnObservationOutcome::Applied
    );
    let pending_before_stop = manager
        .vpn_observation_begin_check("netns-corp")
        .await
        .unwrap();
    let before_events = manager.latest_event_id().await.unwrap();
    let before_claim = domain_claims(&manager).await;

    assert!(manager
        .record_confirmed_external_vpn_stop("tun0", &operation)
        .await
        .unwrap());
    let stopped = manager.vpn_observation_snapshot("netns-corp").await.unwrap();
    assert_eq!(stopped.state, VpnObservedState::Inactive);
    assert_eq!(
        manager
            .vpn_observation_apply(pending_before_stop.result(VpnObservedState::Active, true))
            .await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap(),
        stopped
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-other").await.unwrap().state,
        VpnObservedState::Active
    );
    assert!(!manager
        .record_confirmed_external_vpn_stop("tun0", &operation)
        .await
        .unwrap());
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap(),
        stopped
    );
    assert_eq!(manager.latest_event_id().await.unwrap(), before_events);
    assert_eq!(
        manager.get_connection_state("tun0").await.unwrap(),
        ConnectionState::Connected
    );
    assert_eq!(domain_claims(&manager).await, before_claim);
    assert_eq!(operation_status(&manager, &operation).await.as_deref(), Some("completed"));
    {
        let conn = manager.conn.lock().await;
        let (error, payload): (Option<String>, String) = conn
            .query_row(
                "SELECT error, payload FROM operations WHERE id = ?",
                params![operation.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(error, None);
        let payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert!(payload.get("cancellation").is_none());
        assert_eq!(payload["dispatch"], "possibly_dispatched");
    }
    assert_eq!(
        external_stop_intent(&manager).await,
        Some((
            "netns-corp".to_owned(),
            1,
            operation.as_str().to_owned(),
            "disconnected".to_owned(),
            "external_stop".to_owned(),
            "stopped".to_owned(),
        ))
    );

    assert!(matches!(
        manager
            .record_confirmed_external_vpn_stop(
                "tun0",
                &OperationId::from_string("stale-op".to_owned()),
            )
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(
        external_stop_intent(&manager).await,
        Some((
            "netns-corp".to_owned(),
            1,
            operation.as_str().to_owned(),
            "disconnected".to_owned(),
            "external_stop".to_owned(),
            "stopped".to_owned(),
        ))
    );
    manager
        .fixture_vpn_rollback_bind_domain("netns-corp")
        .await
        .unwrap();
    let primary_profile = manager.get_profile(&primary).await.unwrap();
    let configuration = serde_json::to_string(&primary_profile).unwrap();
    manager
        .fixture_vpn_rollback_bind_profile(
            &primary,
            &configuration,
            9,
            "corp-network-baseline",
            "corp-dns-baseline",
        )
        .await
        .unwrap();
    let attempt = manager
        .fixture_vpn_rollback_begin_attempt(
            "tun0",
            &operation,
            VpnRollbackPhase::VerifyAfterStop,
        )
        .await
        .unwrap();
    let continuity = manager
        .vpn_observation_continuity("netns-corp")
        .await
        .unwrap();
    let verified = manager
        .fixture_vpn_rollback_verify(&VpnRollbackEvidence::matching(
            &attempt,
            Some(continuity),
        ))
        .await
        .unwrap();
    assert_eq!(verified.outcome, VpnRollbackOutcome::Verified);
    assert!(verified.claim_released);
    assert!(domain_claims(&manager).await.is_empty());
    drop(manager);

    let manager = reopen_domain_manager(&dir, &bindings).await;
    assert_eq!(
        external_stop_intent(&manager).await,
        Some((
            "netns-corp".to_owned(),
            1,
            operation.as_str().to_owned(),
            "disconnected".to_owned(),
            "external_stop".to_owned(),
            "stopped".to_owned(),
        ))
    );
    let input = always_on_input();
    let alias_profile = manager.get_profile(&alias).await.unwrap();
    assert!(!manager.allows_always_on_start(&alias_profile, &input).await.unwrap());
    drop(manager);

    let manager = reopen_domain_manager(&dir, &bindings).await;
    assert!(domain_claims(&manager).await.is_empty());
    let alias_profile = manager.get_profile(&alias).await.unwrap();
    assert_eq!(
        crate::vpn_policy::always_on_proposal(&alias_profile, &input),
        Some(crate::vpn_policy::Proposal::Start)
    );
    assert!(!manager.allows_always_on_start(&alias_profile, &input).await.unwrap());
    let stale = OperationId::from_string("stale-alias-op".to_owned());
    assert!(matches!(
        manager
            .reserve_always_on_start("tun1", &alias_profile, &input, &stale)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(operation_status(&manager, &stale).await, None);
    let independent = manager.get_profile(&independent).await.unwrap();
    assert!(manager.allows_always_on_start(&independent, &input).await.unwrap());
}

#[tokio::test]
async fn observation_model_rejects_delayed_results_and_preserves_domain_independence() {
    let bindings = [
        ("primary", "netns-corp"),
        ("alias", "netns-corp"),
        ("independent", "netns-other"),
    ];
    let (manager, dir) = domain_manager(&bindings).await;
    let corp = manager.vpn_observation_snapshot("netns-corp").await.unwrap();
    let other = manager.vpn_observation_snapshot("netns-other").await.unwrap();
    assert_eq!(corp.state, VpnObservedState::Unknown);
    assert_eq!(other.state, VpnObservedState::Unknown);
    assert!(manager.vpn_observation_snapshot("unknown").await.is_none());

    manager
        .vpn_observation_set_activation("netns-corp", "corp-activation")
        .await;
    let ready = manager
        .vpn_observation_begin_check("netns-corp")
        .await
        .unwrap()
        .result(VpnObservedState::Active, true);
    assert_eq!(
        manager.vpn_observation_apply(ready.clone()).await,
        VpnObservationOutcome::Applied
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap().state,
        VpnObservedState::Active
    );
    assert_eq!(
        manager.vpn_observation_apply(ready).await,
        VpnObservationOutcome::Rejected
    );

    let current = manager
        .vpn_observation_begin_check("netns-corp")
        .await
        .unwrap()
        .result(VpnObservedState::Active, true);
    let mut wrong_revision = current.clone();
    wrong_revision.revision += 1;
    let mut wrong_unit = current.clone();
    wrong_unit.unit_invocation += 1;
    let mut wrong_subscription = current.clone();
    wrong_subscription.subscription += 1;
    let mut wrong_activation = current.clone();
    wrong_activation.activation_id = Some("stale-activation".to_owned());
    for stale in [wrong_revision, wrong_unit, wrong_subscription, wrong_activation] {
        assert_eq!(
            manager.vpn_observation_apply(stale).await,
            VpnObservationOutcome::Rejected
        );
    }
    assert_eq!(
        manager.vpn_observation_apply(current.clone().with_domain("netns-other")).await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(manager.vpn_observation_apply(current).await, VpnObservationOutcome::Applied);
    let before = manager.vpn_observation_snapshot("netns-corp").await.unwrap();
    assert_eq!(before.state, VpnObservedState::Active);

    let mut other_check = manager.vpn_observation_begin_check("netns-other").await.unwrap();
    assert_eq!(
        manager.vpn_observation_apply(other_check.result(VpnObservedState::Active, true)).await,
        VpnObservationOutcome::Rejected
    );
    manager.vpn_observation_set_activation("netns-other", "other-activation").await;
    other_check = manager.vpn_observation_begin_check("netns-other").await.unwrap();
    assert_eq!(
        manager
            .vpn_observation_apply(other_check.result(VpnObservedState::Inactive, false))
            .await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-other").await.unwrap().state,
        VpnObservedState::Unknown
    );
    assert_eq!(manager.vpn_observation_event("netns-other").await, true);
    let lost_other_check = manager.vpn_observation_begin_check("netns-other").await.unwrap();
    assert_eq!(manager.vpn_observation_loss("netns-other").await, true);
    assert_eq!(manager.vpn_observation_snapshot("netns-other").await.unwrap().state, VpnObservedState::Unknown);
    assert!(manager.vpn_observation_begin_check("netns-other").await.is_none());
    assert_eq!(
        manager.vpn_observation_apply(lost_other_check.result(VpnObservedState::Active, true)).await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-other").await.unwrap().state,
        VpnObservedState::Unknown
    );
    assert_eq!(manager.vpn_observation_resubscribe("netns-other").await, true);
    let check = manager.vpn_observation_begin_check("netns-other").await.unwrap();
    let unknown = check.result(VpnObservedState::Unknown, false);
    assert_eq!(manager.vpn_observation_apply(unknown).await, VpnObservationOutcome::Applied);
    assert_eq!(
        manager.vpn_observation_snapshot("netns-other").await.unwrap().state,
        VpnObservedState::Unknown
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap(),
        before
    );

    let lost_active = manager.vpn_observation_snapshot("netns-corp").await.unwrap();
    assert_eq!(lost_active.state, VpnObservedState::Active);
    let before_loss = manager.vpn_observation_begin_check("netns-corp").await.unwrap();
    let active_before_loss = before_loss.result(VpnObservedState::Active, true);
    assert_eq!(manager.vpn_observation_apply(active_before_loss.clone()).await, VpnObservationOutcome::Applied);
    assert_eq!(manager.vpn_observation_loss("netns-corp").await, true);
    let lost = manager.vpn_observation_snapshot("netns-corp").await.unwrap();
    assert_eq!(lost.state, VpnObservedState::Unknown);
    assert_eq!(lost.activation_id, lost_active.activation_id);
    assert_eq!(external_stop_intent(&manager).await, None);
    assert!(manager.vpn_observation_begin_check("netns-corp").await.is_none());
    assert_eq!(
        manager.vpn_observation_apply(active_before_loss.clone()).await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(manager.vpn_observation_snapshot("netns-corp").await.unwrap().state, VpnObservedState::Unknown);
    assert_eq!(manager.vpn_observation_resubscribe("netns-corp").await, true);
    assert_eq!(manager.vpn_observation_snapshot("netns-corp").await.unwrap().state, VpnObservedState::Unknown);
    assert_eq!(
        manager.vpn_observation_apply(active_before_loss).await,
        VpnObservationOutcome::Rejected
    );
    let recovered_check = manager.vpn_observation_begin_check("netns-corp").await.unwrap();
    assert_eq!(
        manager.vpn_observation_apply(recovered_check.result(VpnObservedState::Active, true)).await,
        VpnObservationOutcome::Applied
    );

    let pending = manager.vpn_observation_begin_check("netns-corp").await.unwrap();
    let active = pending.result(VpnObservedState::Active, true);
    assert_eq!(manager.vpn_observation_apply(active.clone()).await, VpnObservationOutcome::Applied);
    assert_eq!(manager.vpn_observation_event("netns-corp").await, true);
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap().state,
        VpnObservedState::Unknown
    );
    assert_eq!(
        manager.vpn_observation_apply(active).await,
        VpnObservationOutcome::Rejected
    );
    let pending = manager.vpn_observation_begin_check("netns-corp").await.unwrap();
    let active = pending.result(VpnObservedState::Active, true);
    assert_eq!(manager.vpn_observation_apply(active.clone()).await, VpnObservationOutcome::Applied);
    manager.vpn_observation_unit_restarted("netns-corp").await;
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap().unit_invocation,
        before.unit_invocation + 1
    );
    assert_eq!(
        manager.vpn_observation_apply(active).await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(manager.vpn_observation_resubscribe("netns-corp").await, true);
    let pending = manager.vpn_observation_begin_check("netns-corp").await.unwrap();
    let active = pending.result(VpnObservedState::Active, true);
    assert_eq!(manager.vpn_observation_apply(active.clone()).await, VpnObservationOutcome::Applied);
    manager.vpn_observation_resubscribe("netns-corp").await;
    assert_eq!(
        manager.vpn_observation_apply(active).await,
        VpnObservationOutcome::Rejected
    );
    let pending = manager.vpn_observation_begin_check("netns-corp").await.unwrap();
    let active = pending.result(VpnObservedState::Active, true);
    assert_eq!(manager.vpn_observation_apply(active.clone()).await, VpnObservationOutcome::Applied);
    manager.vpn_observation_set_activation("netns-corp", "new-activation").await;
    assert_eq!(
        manager.vpn_observation_apply(active).await,
        VpnObservationOutcome::Rejected
    );
    let cross = manager.vpn_observation_begin_check("netns-other").await.unwrap();
    let cross_result = cross.result(VpnObservedState::Active, true);
    drop(manager);

    let manager = reopen_domain_manager(&dir, &bindings).await;
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap().state,
        VpnObservedState::Unknown
    );
    assert_eq!(
        manager.vpn_observation_apply(cross_result).await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-corp").await.unwrap().state,
        VpnObservedState::Unknown
    );
}

#[tokio::test]
async fn external_stop_requires_current_trusted_activation_and_rejects_stale_evidence() {
    let bindings = [("corp", "netns-corp"), ("other", "netns-other")];
    let (manager, _dir) = domain_manager(&bindings).await;
    let corp = ProfileId::new("corp".to_owned()).unwrap();
    save_always_on_profile(&manager, &corp).await;
    let operation = OperationId::from_string("corp-op".to_owned());
    advance_to_provider(&manager, "tun0", &corp, &operation).await;
    manager
        .vpn_observation_set_activation("netns-corp", "corp-activation")
        .await;

    assert!(matches!(
        manager
            .record_confirmed_external_vpn_stop("tun0", &operation)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(external_stop_intent(&manager).await, None);

    for state in [
        ConnectionState::Connecting,
        ConnectionState::ApplyingNetworkPolicy,
        ConnectionState::Connected,
    ] {
        manager
            .advance_state("tun0", state, &operation)
            .await
            .unwrap();
    }
    manager
        .conn
        .lock()
        .await
        .execute(
            "UPDATE operations SET payload = json_set(payload, '$.dispatch', 'not_dispatched')
             WHERE id = ?",
            params![operation.as_str()],
        )
        .unwrap();
    assert!(matches!(
        manager
            .record_confirmed_external_vpn_stop("tun0", &operation)
            .await,
        Err(ApiError::Conflict)
    ));
    let conn = manager.conn.lock().await;
    conn.execute(
        "UPDATE operations SET payload = json_set(payload, '$.dispatch', 'possibly_dispatched')
         WHERE id = ?",
        params![operation.as_str()],
    )
    .unwrap();
    conn.execute(
        "UPDATE connection_states SET state = 'Disconnected' WHERE link_name = 'tun0'",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(matches!(
        manager
            .record_confirmed_external_vpn_stop("tun0", &operation)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(external_stop_intent(&manager).await, None);

    {
        let conn = manager.conn.lock().await;
        conn.execute(
            "UPDATE connection_states SET state = 'Connected', operation_id = 'replacement-op'
             WHERE link_name = 'tun0'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        manager
            .record_confirmed_external_vpn_stop("tun0", &operation)
            .await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(external_stop_intent(&manager).await, None);
    {
        let conn = manager.conn.lock().await;
        conn.execute(
            "UPDATE connection_states SET operation_id = ? WHERE link_name = 'tun0'",
            params![operation.as_str()],
        )
        .unwrap();
    }
    assert!(manager
        .record_confirmed_external_vpn_stop("tun0", &operation)
        .await
        .unwrap());
    assert_eq!(
        external_stop_intent(&manager).await,
        Some((
            "netns-corp".to_owned(),
            1,
            operation.as_str().to_owned(),
            "disconnected".to_owned(),
            "external_stop".to_owned(),
            "stopped".to_owned(),
        ))
    );
}

#[tokio::test]
async fn migration_eight_preserves_v7_db_and_manual_decision() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_owned();
    {
        let mut conn = Connection::open(dir.path().join(DEFAULT_DB_NAME)).unwrap();
        let tx = conn.transaction().unwrap();
        StateManager::migration_001_initial(&tx).unwrap();
        StateManager::migration_002_wifi(&tx).unwrap();
        StateManager::migration_003_vpn_domain_claims(&tx).unwrap();
        StateManager::migration_004_network_ownership(&tx).unwrap();
        StateManager::migration_005_ethernet_transfer_decisions(&tx).unwrap();
        StateManager::migration_006_ethernet_policies(&tx).unwrap();
        StateManager::migration_007_vpn_intents(&tx).unwrap();
        tx.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (7, datetime('now'));
             INSERT INTO vpn_domain_intents
                 (domain, generation, operation_id, desired, source, phase)
             VALUES ('netns-manual', 3, 'manual-op', 'disconnected', 'manual_cancel', 'cleanup_pending');",
        )
        .unwrap();
        tx.commit().unwrap();
    }

    let manager = StateManager::new_with_vpn_domains(
        path.clone(),
        &[("manual", "netns-manual")],
    )
    .await
    .unwrap();
    let manual = ProfileId::new("manual".to_owned()).unwrap();
    save_always_on_profile(&manager, &manual).await;
    {
        let conn = manager.conn.lock().await;
        let version: i32 = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(version, 8);
        let row: (String, i64, String, String, String, String) = conn
            .query_row(
                "SELECT domain, generation, operation_id, desired, source, phase
                 FROM vpn_domain_intents WHERE domain = 'netns-manual'",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            row,
            (
                "netns-manual".to_owned(),
                3,
                "manual-op".to_owned(),
                "disconnected".to_owned(),
                "manual_cancel".to_owned(),
                "cleanup_pending".to_owned(),
            )
        );
    }
    let input = always_on_input();
    let manual_profile = manager.get_profile(&manual).await.unwrap();
    assert!(!manager.allows_always_on_start(&manual_profile, &input).await.unwrap());
    drop(manager);

    let reopened = StateManager::new_with_vpn_domains(
        path,
        &[("manual", "netns-manual")],
    )
    .await
    .unwrap();
    let manual_profile = reopened.get_profile(&manual).await.unwrap();
    assert!(!reopened.allows_always_on_start(&manual_profile, &input).await.unwrap());
}
