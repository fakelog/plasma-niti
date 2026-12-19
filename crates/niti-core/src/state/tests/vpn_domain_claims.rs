use super::*;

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

async fn domain_claims(manager: &StateManager) -> Vec<(String, String, String)> {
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
    assert_eq!(
        domain_claims(&manager).await,
        vec![("netns-other".to_owned(), "other".to_owned(), "other-op".to_owned())]
    );
    let undispatched = OperationId::from_string("undispatched-replacement".to_owned());
    manager
        .start_connect("tun-corp", &corp, &undispatched)
        .await
        .unwrap();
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
    manager.cancel_operation(&op).await.unwrap();
    drop(manager);
    let manager = reopen_domain_manager(&dir, &[("corp", "netns-corp"), ("alias", "netns-corp")]).await;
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
    save_test_profile(&manager, &a).await;
    save_test_profile(&manager, &b).await;
    let a_op = OperationId::from_string("a".to_owned());
    manager.start_connect("tun-a", &a, &a_op).await.unwrap();
    assert!(domain_claims(&manager).await.is_empty());
    let b_op = OperationId::from_string("b".to_owned());
    manager.start_connect("tun-b", &b, &b_op).await.unwrap();
    assert!(domain_claims(&manager).await.is_empty());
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
