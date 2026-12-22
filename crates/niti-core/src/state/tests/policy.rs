use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

fn write_config(root: &Path, entries: &[(&str, &str, EthernetBackend)]) {
    let entries: Vec<_> = entries
        .iter()
        .map(|(interface, provider_id, backend)| {
            serde_json::json!({
                "interface": interface,
                "provider_id": provider_id,
                "backend": backend.as_str(),
            })
        })
        .collect();
    let path = root.join("network.json");
    fs::write(&path, serde_json::to_vec(&entries).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
}

fn write_corrupt_config(root: &Path) {
    let path = root.join("network.json");
    fs::write(&path, b"{not-json").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
}

struct PolicyFixture {
    manager_dir: tempfile::TempDir,
    config_dir: tempfile::TempDir,
    manager: StateManager,
    config: crate::ethernet::NetworkProviderConfig,
}

impl PolicyFixture {
    async fn new(entries: &[(&str, &str, EthernetBackend)]) -> Self {
        let (manager, manager_dir) = create_test_manager().await;
        let config_dir = tempdir().unwrap();
        let owner = fs::metadata(config_dir.path()).unwrap().uid();
        fs::set_permissions(config_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        write_config(config_dir.path(), entries);
        let config =
            crate::ethernet::NetworkProviderConfig::fixture(config_dir.path().to_path_buf(), owner);
        Self {
            manager_dir,
            config_dir,
            manager,
            config,
        }
    }

    async fn reopen(&self) -> StateManager {
        StateManager::new(Some(self.manager_dir.path().to_str().unwrap().to_owned()))
            .await
            .unwrap()
    }
}

fn id(value: &str) -> OperationId {
    OperationId::from_string(value.to_owned())
}

async fn verify_owner(
    manager: &StateManager,
    interface: &str,
    backend: EthernetBackend,
) -> InterfaceOwnership {
    manager
        .replace_configured_interfaces(&[ConfiguredInterface {
            interface: interface.to_owned(),
            provider_id: backend.as_str().to_owned(),
            backend,
        }])
        .await
        .unwrap();
    let generation = manager.begin_network_observation(interface).await.unwrap();
    manager
        .commit_network_observation(
            interface,
            generation,
            NetworkObservationOutcome::Verified {
                provider_id: backend.as_str().to_owned(),
                backend,
                provider_epoch: 1,
                service_owner: ":1.10".to_owned(),
                link_identity: match backend {
                    EthernetBackend::NetworkManager => "nm:/Devices/1".to_owned(),
                    EthernetBackend::Networkd => "netd:2:/link/_32".to_owned(),
                },
            },
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn missing_invalid_scope_and_list_contract() {
    let fixture =
        PolicyFixture::new(&[("eth0", "networkmanager", EthernetBackend::NetworkManager)]).await;
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await,
        Err(ApiError::NotFound)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth1").await,
        Err(ApiError::NotFound)
    );
    for invalid in ["", ".", "..", "a/b", "a:b", "a b", "1234567890123456"] {
        assert_eq!(
            fixture.manager.ethernet_policy(invalid).await,
            Err(ApiError::InvalidArg),
            "{invalid}"
        );
    }
    let token = id("invalid-interface");
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "a/b",
                EthernetBackend::NetworkManager,
                &token,
                &fixture.config,
            )
            .await,
        Err(ApiError::InvalidArg)
    );
    assert!(fixture
        .manager
        .operation_record(&token)
        .await
        .unwrap()
        .is_none());
    assert!(fixture
        .manager
        .ethernet_policies()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn policy_change_is_durable_and_emits_event_for_matching_or_unknown_owner() {
    let fixture = PolicyFixture::new(&[
        ("eth0", "networkmanager", EthernetBackend::NetworkManager),
        ("eth1", "networkd", EthernetBackend::Networkd),
    ])
    .await;

    let unknown_owner = id("unknown-owner");
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &unknown_owner,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );
    let events = fixture.manager.drain_events(0).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "PolicyChanged");
    assert_eq!(events[0].operation_id.as_deref(), Some("unknown-owner"));
    assert_eq!(
        events[0].payload,
        serde_json::json!({
            "scope": "ethernet:eth0",
            "operation_id": "unknown-owner",
        })
    );

    let owner = verify_owner(&fixture.manager, "eth1", EthernetBackend::Networkd).await;
    assert_eq!(owner.verified_backend, Some(EthernetBackend::Networkd));
    let matching_owner = id("matching-owner");
    let before = fixture.manager.latest_event_id().await.unwrap();
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth1",
            EthernetBackend::Networkd,
            &matching_owner,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before + 1);
    let events = fixture.manager.drain_events(before).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].payload,
        serde_json::json!({
            "scope": "ethernet:eth1",
            "operation_id": "matching-owner",
        })
    );
    assert_eq!(
        fixture.manager.ethernet_policies().await.unwrap(),
        vec![
            ConfiguredInterface {
                interface: "eth0".to_owned(),
                provider_id: "networkmanager".to_owned(),
                backend: EthernetBackend::NetworkManager,
            },
            ConfiguredInterface {
                interface: "eth1".to_owned(),
                provider_id: "networkd".to_owned(),
                backend: EthernetBackend::Networkd,
            },
        ]
    );

    let reopened = fixture.reopen().await;
    assert_eq!(
        reopened.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );
    assert_eq!(
        reopened.ethernet_policy("eth1").await.unwrap(),
        EthernetBackend::Networkd
    );
}

#[tokio::test]
async fn exact_receipt_replay_skips_config_and_changed_or_foreign_tokens_conflict() {
    let fixture = PolicyFixture::new(&[
        ("eth0", "networkmanager", EthernetBackend::NetworkManager),
        ("eth1", "networkd", EthernetBackend::Networkd),
    ])
    .await;
    let token = id("receipt");
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &token,
            &fixture.config,
        )
        .await
        .unwrap());
    let before = fixture.manager.latest_event_id().await.unwrap();

    write_corrupt_config(fixture.config_dir.path());
    assert!(!fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &token,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );

    let fresh = id("fresh-with-bad-config");
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::NetworkManager,
                &fresh,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy("eth0", EthernetBackend::Networkd, &token, &fixture.config,)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth1",
                EthernetBackend::NetworkManager,
                &token,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );

    let foreign = id("foreign-token");
    fixture
        .manager
        .start_wifi_connect("wlan0", "CafeNetwork", &foreign)
        .await
        .unwrap();
    let before_foreign = fixture.manager.latest_event_id().await.unwrap();
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy("eth1", EthernetBackend::Networkd, &foreign, &fixture.config,)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture.manager.latest_event_id().await.unwrap(),
        before_foreign
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth1").await,
        Err(ApiError::NotFound)
    );
    assert_eq!(
        fixture.manager.operation_record(&foreign).await.unwrap(),
        Some(("connect".to_owned(), "wlan0".to_owned()))
    );
    assert_eq!(ApiError::Conflict.to_string(), "org.niti.error.Conflict");
}

#[tokio::test]
async fn noop_with_new_token_records_receipt_without_event_and_replays() {
    let fixture =
        PolicyFixture::new(&[("eth0", "networkmanager", EthernetBackend::NetworkManager)]).await;
    let first = id("first");
    let noop = id("noop");
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &first,
            &fixture.config,
        )
        .await
        .unwrap());
    let before = fixture.manager.latest_event_id().await.unwrap();
    assert!(!fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &noop,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    assert_eq!(
        fixture.manager.operation_record(&noop).await.unwrap(),
        Some(("policy".to_owned(), "eth0".to_owned()))
    );

    write_corrupt_config(fixture.config_dir.path());
    assert!(!fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &noop,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy("eth0", EthernetBackend::Networkd, &noop, &fixture.config,)
            .await,
        Err(ApiError::Conflict)
    );
}

#[tokio::test]
async fn superseded_policy_replays_do_not_restore_old_desired_or_read_config() {
    let fixture =
        PolicyFixture::new(&[("eth0", "networkmanager", EthernetBackend::NetworkManager)]).await;
    let old = id("old");
    let new = id("new");
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &old,
            &fixture.config,
        )
        .await
        .unwrap());
    write_config(
        fixture.config_dir.path(),
        &[("eth0", "networkd", EthernetBackend::Networkd)],
    );
    assert!(fixture
        .manager
        .set_ethernet_policy("eth0", EthernetBackend::Networkd, &new, &fixture.config,)
        .await
        .unwrap());
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::Networkd
    );
    let events = fixture.manager.drain_events(0).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].payload["operation_id"], "old");
    assert_eq!(events[1].payload["operation_id"], "new");

    write_corrupt_config(fixture.config_dir.path());
    assert!(!fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &old,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::Networkd
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), 2);
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy("eth0", EthernetBackend::Networkd, &old, &fixture.config,)
            .await,
        Err(ApiError::Conflict)
    );
}

#[tokio::test]
async fn pruned_policy_receipt_is_tombstoned_and_conflicts() {
    let fixture =
        PolicyFixture::new(&[("eth0", "networkmanager", EthernetBackend::NetworkManager)]).await;
    let token = id("prune-me");
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &token,
            &fixture.config,
        )
        .await
        .unwrap());
    let manager = fixture.reopen().await;
    assert_eq!(
        manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );
    assert!(
        manager
            .prune_terminal_operations("9999-01-01T00:00:00Z")
            .await
            .unwrap()
            >= 1
    );
    let (status, target_id, error): (String, String, Option<String>) = {
        let conn = manager.conn.lock().await;
        conn.query_row(
            "SELECT status, target_id, error FROM operations WHERE id = ?",
            params![token.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
    };
    assert_eq!(status, "pruned");
    assert_eq!(target_id, "");
    assert_eq!(error.as_deref(), Some("pruned"));
    let before = manager.latest_event_id().await.unwrap();
    assert_eq!(
        manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::NetworkManager,
                &token,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(manager.latest_event_id().await.unwrap(), before);
    assert_eq!(
        manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );
}

#[tokio::test]
async fn busy_claim_or_fence_conflicts_while_live_policy_watcher_is_not_busy() {
    let fixture =
        PolicyFixture::new(&[("eth0", "networkmanager", EthernetBackend::NetworkManager)]).await;
    let owner = verify_owner(&fixture.manager, "eth0", EthernetBackend::NetworkManager).await;
    let claim = fixture
        .manager
        .claim_network_execution(
            "eth0",
            "claim-1",
            "networkmanager",
            EthernetBackend::NetworkManager,
            owner.generation,
            "connect",
            1,
        )
        .await
        .unwrap();
    let busy_token = id("busy-claim");
    let before = fixture.manager.latest_event_id().await.unwrap();
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::NetworkManager,
                &busy_token,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await,
        Err(ApiError::NotFound)
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    assert!(fixture
        .manager
        .operation_record(&busy_token)
        .await
        .unwrap()
        .is_none());

    let fence = fixture
        .manager
        .begin_network_execution(&claim)
        .await
        .unwrap();
    assert!(fixture.manager.release_network_claim(&claim).await.unwrap());
    let fenced_token = id("busy-fence");
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::NetworkManager,
                &fenced_token,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await,
        Err(ApiError::NotFound)
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    drop(fence);

    let _watch = fixture.manager.providers.watch_policy("eth0").unwrap();
    let accepted_token = id("with-watcher");
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &accepted_token,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before + 1);
}

#[tokio::test]
async fn untrusted_or_mismatched_desired_config_conflicts_without_mutation() {
    let fixture = PolicyFixture::new(&[("eth0", "networkd", EthernetBackend::Networkd)]).await;
    let token = id("mismatch");
    let before = fixture.manager.latest_event_id().await.unwrap();
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::NetworkManager,
                &token,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await,
        Err(ApiError::NotFound)
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    assert!(fixture
        .manager
        .operation_record(&token)
        .await
        .unwrap()
        .is_none());

    let missing = id("missing-interface");
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth1",
                EthernetBackend::NetworkManager,
                &missing,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert!(fixture
        .manager
        .operation_record(&missing)
        .await
        .unwrap()
        .is_none());

    write_corrupt_config(fixture.config_dir.path());
    let malformed = id("malformed-config");
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::Networkd,
                &malformed,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await,
        Err(ApiError::NotFound)
    );
    assert!(fixture
        .manager
        .operation_record(&malformed)
        .await
        .unwrap()
        .is_none());

    fs::set_permissions(fixture.config_dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let unavailable = id("unavailable-config");
    let before = fixture.manager.latest_event_id().await.unwrap();
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::Networkd,
                &unavailable,
                &fixture.config,
            )
            .await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await,
        Err(ApiError::NotFound)
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    assert!(fixture
        .manager
        .operation_record(&unavailable)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn running_link_operation_conflicts_fresh_policy_but_not_exact_replay() {
    let fixture =
        PolicyFixture::new(&[("eth0", "networkmanager", EthernetBackend::NetworkManager)]).await;
    let original = id("policy-before-connect");
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &original,
            &fixture.config,
        )
        .await
        .unwrap());
    let policy_event = fixture.manager.latest_event_id().await.unwrap();
    fixture
        .manager
        .start_wifi_connect("eth0", "CafeNetwork", &id("running-connect"))
        .await
        .unwrap();
    assert_eq!(
        fixture.manager.latest_event_id().await.unwrap(),
        policy_event + 1
    );
    let before = fixture.manager.latest_event_id().await.unwrap();
    {
        let conn = fixture.manager.conn.lock().await;
        let claims: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM network_execution_claims WHERE interface = ?",
                params!["eth0"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(claims, 0);
    }

    let fresh = id("fresh-while-running");
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::NetworkManager,
                &fresh,
                &fixture.config,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
    assert!(fixture
        .manager
        .operation_record(&fresh)
        .await
        .unwrap()
        .is_none());

    assert!(!fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &original,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await.unwrap(),
        EthernetBackend::NetworkManager
    );
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), before);
}

#[tokio::test]
async fn event_journal_failure_rolls_back_policy_and_receipt_atomically() {
    let fixture =
        PolicyFixture::new(&[("eth0", "networkmanager", EthernetBackend::NetworkManager)]).await;
    {
        let conn = fixture.manager.conn.lock().await;
        conn.execute(
            "CREATE TRIGGER policy_event_abort BEFORE INSERT ON event_journal
             WHEN NEW.event_type = 'PolicyChanged'
             BEGIN SELECT RAISE(ABORT, 'injected'); END",
            [],
        )
        .unwrap();
    }
    let token = id("atomic");
    assert_eq!(
        fixture
            .manager
            .set_ethernet_policy(
                "eth0",
                EthernetBackend::NetworkManager,
                &token,
                &fixture.config,
            )
            .await,
        Err(ApiError::Failed)
    );
    assert_eq!(
        fixture.manager.ethernet_policy("eth0").await,
        Err(ApiError::NotFound)
    );
    assert!(fixture
        .manager
        .operation_record(&token)
        .await
        .unwrap()
        .is_none());
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), 0);
    {
        let conn = fixture.manager.conn.lock().await;
        conn.execute("DROP TRIGGER policy_event_abort", []).unwrap();
    }
    assert!(fixture
        .manager
        .set_ethernet_policy(
            "eth0",
            EthernetBackend::NetworkManager,
            &token,
            &fixture.config,
        )
        .await
        .unwrap());
    assert_eq!(fixture.manager.latest_event_id().await.unwrap(), 1);
}

#[tokio::test]
async fn migration_eight_preserves_v6_policy_without_inventing_vpn_intents() {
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
        tx.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (6, datetime('now'));
             INSERT INTO ethernet_policies (interface, backend) VALUES ('eth0', 'networkd');",
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let manager = StateManager::new(Some(path)).await.unwrap();
    let conn = manager.conn.lock().await;
    let state: (i32, String, i64) = conn
        .query_row(
            "SELECT (SELECT MAX(version) FROM schema_migrations), backend,
                    (SELECT COUNT(*) FROM vpn_domain_intents)
             FROM ethernet_policies WHERE interface = 'eth0'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(state, (8, "networkd".to_owned(), 0));
}

#[tokio::test]
async fn migration_six_preserves_v5_state_and_creates_interface_keyed_policy_table() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_owned();
    let db_path = dir.path().join(DEFAULT_DB_NAME);
    {
        let mut conn = Connection::open(&db_path).unwrap();
        conn.execute("PRAGMA foreign_keys = ON", []).unwrap();
        let tx = conn.transaction().unwrap();
        StateManager::migration_001_initial(&tx).unwrap();
        StateManager::migration_002_wifi(&tx).unwrap();
        StateManager::migration_003_vpn_domain_claims(&tx).unwrap();
        StateManager::migration_004_network_ownership(&tx).unwrap();
        StateManager::migration_005_ethernet_transfer_decisions(&tx).unwrap();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (5, datetime('now'))",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO profiles (id, name, enabled, gateway, server_id, auth, cert_id, ca_id, proposals_ike, proposals_esp, mode, dpd_delay)
             VALUES ('legacy', 'Legacy', 1, 'vpn.example.com', 'vpn.example.com', 'cert', ?, ?, 'aes256-sha256-modp2048', 'aes256-sha256', 'full', '30s')",
            params![
                format!("sha256:{}", "a".repeat(64)),
                format!("sha256:{}", "c".repeat(64)),
            ],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let manager = StateManager::new(Some(path)).await.unwrap();
    assert_eq!(
        manager
            .get_profile(&ProfileId::new("legacy".to_owned()).unwrap())
            .await
            .unwrap()
            .name,
        "Legacy"
    );
    assert!(manager.ethernet_policies().await.unwrap().is_empty());
    {
        let conn = manager.conn.lock().await;
        let version: i32 = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(version, 8);
        let table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'ethernet_policies'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(table, 1);
    }
}
