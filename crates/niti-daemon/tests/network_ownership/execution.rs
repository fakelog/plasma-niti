use super::*;
use niti_daemon::network::{EthernetDriver, EthernetWriter};
use AdmissionAuthorization::{Authorized, Denied};
use EthernetBackend::{NetworkManager, Networkd};

#[derive(Clone)]
struct Driver {
    nm: Arc<NmFixture>,
    netd: Arc<NetdFixture>,
    configs: Arc<Mutex<[(bool, u32); 2]>>,
    writes: Arc<Mutex<Vec<String>>>,
    fail_acquire: bool,
    fail_restore: bool,
}

impl Driver {
    async fn new(fixture: &Fixture) -> Self {
        fixture
            .netd
            .serve_link(&fixture.netd_conn, OTHER_LINK)
            .await;
        fixture.netd.add(11, "eth0", OTHER_LINK, "unmanaged");
        Self {
            nm: fixture.nm.clone(),
            netd: fixture.netd.clone(),
            configs: Arc::new(Mutex::new([(true, 10), (false, 20)])),
            writes: Arc::new(Mutex::new(Vec::new())),
            fail_acquire: false,
            fail_restore: false,
        }
    }

    fn set(&self, owner: EthernetBackend, config: (bool, u32)) {
        let mut configs = self.configs.lock().unwrap();
        configs[usize::from(owner == Networkd)] = config;
        assert!(!configs[0].0 || !configs[1].0);
        match owner {
            NetworkManager => self.nm.replace(NM_DEVICE, "eth0", 1, config.0),
            Networkd => self.netd.replace(
                11,
                "eth0",
                OTHER_LINK,
                if config.0 { "configured" } else { "unmanaged" },
            ),
        }
    }

    fn config(&self) -> [(bool, u32); 2] {
        *self.configs.lock().unwrap()
    }

    fn force(&self, owner: EthernetBackend, config: (bool, u32)) {
        let mut configs = self.configs.lock().unwrap();
        configs[usize::from(owner == Networkd)] = config;
        drop(configs);
        match owner {
            NetworkManager => self.nm.replace(NM_DEVICE, "eth0", 1, config.0),
            Networkd => self.netd.replace(
                11,
                "eth0",
                OTHER_LINK,
                if config.0 { "configured" } else { "unmanaged" },
            ),
        }
    }
}

impl EthernetWriter for Driver {
    async fn apply(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
        operation: &str,
    ) -> Result<(), ApiError> {
        assert_eq!(interface, "eth0");
        self.writes.lock().unwrap().push(operation.to_owned());
        match operation {
            "release" => self.set(owner.backend, (false, 0)),
            "acquire" => {
                self.set(owner.backend, (true, 30));
                if self.fail_acquire {
                    return Err(ApiError::ServiceUnavailable);
                }
            }
            "connect" => self.set(owner.backend, (true, 40)),
            _ => panic!("unexpected operation"),
        }
        Ok(())
    }
}

impl EthernetDriver for Driver {
    type Snapshot = (bool, u32);

    async fn snapshot(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
    ) -> Result<Self::Snapshot, ApiError> {
        assert_eq!(interface, "eth0");
        Ok(self.configs.lock().unwrap()[usize::from(owner.backend == Networkd)])
    }

    async fn restore(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
        snapshot: &Self::Snapshot,
    ) -> Result<(), ApiError> {
        assert_eq!(interface, "eth0");
        self.writes.lock().unwrap().push("restore".to_owned());
        if self.fail_restore {
            return Err(ApiError::Failed);
        }
        self.set(owner.backend, *snapshot);
        Ok(())
    }
}

fn stage(fixture: &Fixture, backend: EthernetBackend) {
    let id = builtin_provider_id(backend);
    fixture.configure(serde_json::json!([
        {"interface": "eth0", "provider_id": id, "backend": id},
        {"interface": "eth1", "provider_id": "networkd", "backend": "networkd"}
    ]));
}

#[tokio::test]
async fn a_new_generation_cannot_inherit_authorization_for_the_old_device() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    let before = f.ownership.current("eth0").await.unwrap();
    let original = f.row("eth0").await;
    let current = f.ownership.refresh("eth0").await.unwrap();
    assert_ne!(original.generation, current.generation);
    let execute = |row| {
        f.ownership.execute(
            row,
            NetworkManager,
            "connect",
            Authorized,
            "stale",
            driver.clone(),
        )
    };
    assert_eq!(execute(&before).await, Err(ApiError::Conflict));
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
    assert_eq!(f.row("eth0").await, current);
    execute(&f.ownership.current("eth0").await.unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn invalid_policy_at_dispatch_revokes_every_assignment_and_reservation() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    let proxy = f.public_api().await;
    f.ownership.reload_config().await.unwrap();
    let before = f.ownership.current("eth0").await.unwrap();
    let other = f.admit("eth1", Networkd, "other").await.unwrap();
    fs::write(&f.root, b"{").unwrap();
    let result = f
        .ownership
        .execute(
            &before,
            NetworkManager,
            "connect",
            Authorized,
            "rejected",
            driver.clone(),
        )
        .await;
    assert_eq!(result, Err(ApiError::Conflict));
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
    assert!(public_owners(&proxy).await.is_empty());
    assert_eq!(f.claim(&other).await, Err(ApiError::NotFound));
    for interface in ["eth0", "eth1"] {
        assert!(f.row(interface).await.configured_provider_id.is_none());
        assert_eq!(
            f.ownership.refresh(interface).await,
            Err(ApiError::Conflict)
        );
    }
}

#[tokio::test]
async fn competing_claim_after_observation_stops_dispatch_at_the_write_boundary() {
    let f = Fixture::pair().await;
    f.netd.serve_link(&f.netd_conn, OTHER_LINK).await;
    f.netd.add(11, "eth0", OTHER_LINK, "unmanaged");
    let observer = f.observer();
    let (owner, mut watch) = observer.observe_for_write("eth0").await.unwrap();
    assert_eq!(owner.backend, NetworkManager);
    let (_, mut silent) = observer.observe_for_write("eth0").await.unwrap();
    f.netd.replace(11, "eth0", OTHER_LINK, "configured");
    let delayed = silent.confirm(&observer, "eth0", &owner).await;
    property_changed(
        &f.netd_conn,
        OTHER_LINK,
        "org.freedesktop.network1.Link",
        "AdministrativeState",
    )
    .await;
    assert_eq!(
        watch.confirm(&observer, "eth0", &owner).await,
        Err(ApiError::Conflict)
    );
    assert_eq!(delayed, Err(ApiError::Conflict));
}

#[tokio::test]
async fn invalid_policy_seen_only_by_agent_revokes_all_owners_without_quarantine() {
    struct RejectedPolicy;

    #[interface(name = "org.niti.SystemAgent1")]
    impl RejectedPolicy {
        fn reconfigure_ethernet(
            &self,
            _interface: &str,
            _backend: &str,
            _owner: &str,
            _identity: &str,
        ) -> String {
            ApiError::InvalidRequest.code().to_owned()
        }
    }

    let f = Fixture::pair().await;
    let _providers = register_builtin_providers(&f.api).unwrap();
    let agent = connect(&f.bus.address()).await;
    agent
        .object_server()
        .at(SYSTEM_AGENT_PATH, RejectedPolicy)
        .await
        .unwrap();
    agent.request_name(SYSTEM_AGENT_SERVICE).await.unwrap();
    let bus_proxy = niti_core::SystemAgentBusProxy::new(&f.observer_conn)
        .await
        .unwrap();
    niti_daemon::network::register_ethernet(
        &f.observer_conn,
        f.ownership.clone(),
        Arc::new(niti_core::SystemAgentClient::new(
            Default::default(),
            Arc::new(bus_proxy),
        )),
        Authorizer::mock(true),
    )
    .await
    .unwrap();
    let connection = f.public_api().await;
    let ethernet = zbus::Proxy::new(
        connection.connection(),
        f.observer_conn.unique_name().unwrap(),
        niti_daemon::OBJECT_PATH,
        "org.niti.v1.Ethernet",
    )
    .await
    .unwrap();
    f.ownership.reload_config().await.unwrap();
    assert_eq!(public_owners(&connection).await.len(), 2);
    let unavailable: zbus::Result<()> = ethernet
        .call("TransferOwnership", &("eth0", "networkmanager", "networkd"))
        .await;
    assert!(
        matches!(unavailable, Err(zbus::Error::MethodError(name, ..))
        if name.as_str() == "org.niti.error.ServiceUnavailable")
    );
    let result: zbus::Result<()> = ethernet
        .call("Reconfigure", &("eth0", "networkmanager"))
        .await;
    let Err(zbus::Error::MethodError(name, ..)) = result else {
        panic!("expected a D-Bus rejection");
    };
    assert_eq!(name.as_str(), "org.niti.error.Conflict");
    assert!(public_owners(&connection).await.is_empty());
    f.ownership.reload_config().await.unwrap();
    assert_eq!(public_owners(&connection).await.len(), 2);
}

#[tokio::test]
async fn status_during_dispatch_rejects_the_write_without_losing_the_same_owner() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.configure(serde_json::json!([
        {"interface": "eth1", "provider_id": "networkd", "backend": "networkd"}
    ]));
    f.register_routes();
    let proxy = f.public_api().await;
    let mut events = proxy.receive_signal("OwnershipChanged").await.unwrap();
    let monitor = f.ownership.start_monitor().await.unwrap();
    f.ownership.reload_config().await.unwrap();
    expect_owner(&mut events, "eth1", Some("networkd")).await;
    let before = f.row("eth1").await;
    let candidate = f.ownership.current("eth1").await.unwrap();
    let (entered, release) = f.netd.hold_list_links();
    let (result, ()) = tokio::join!(
        f.ownership.execute(
            &candidate,
            Networkd,
            "connect",
            Authorized,
            "status",
            driver.clone()
        ),
        async {
            timeout(WAIT, entered).await.unwrap().unwrap();
            f.netd.replace(22, "eth1", NETD_LINK, "configuring");
            property_changed(
                &f.netd_conn,
                NETD_LINK,
                "org.freedesktop.network1.Link",
                "AdministrativeState",
            )
            .await;
            expect_owner(&mut events, "eth1", None).await;
            release.send(()).unwrap();
        }
    );
    assert_eq!(result, Err(ApiError::Conflict));
    expect_owner(&mut events, "eth1", Some("networkd")).await;
    assert_eq!(public_owners(&proxy).await["eth1"], "networkd");
    assert_eq!(f.row("eth1").await, before);
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn delayed_authorization_cannot_outlive_an_overlapping_write() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    let idle = f.ownership.current("eth0").await.unwrap();
    let first = f.admit("eth0", NetworkManager, "first").await.unwrap();
    let state = f.api.state();
    let fence = state.begin_network_execution(&first).await.unwrap();
    let pending = f.ownership.current("eth0").await;
    assert!(f.ownership.current("eth1").await.is_ok());
    drop(fence);
    state.release_network_claim(&first).await.unwrap();
    assert_eq!(pending, Err(ApiError::Conflict));
    assert!(f.ownership.current("eth0").await.is_ok());
    assert_eq!(
        f.ownership
            .execute(
                &idle,
                NetworkManager,
                "connect",
                Authorized,
                "delayed",
                driver.clone(),
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
}

#[tokio::test]
async fn dispatch_revokes_removed_assignments_without_disturbing_the_writer() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    let proxy = f.public_api().await;
    f.ownership.reload_config().await.unwrap();
    let before = f.row("eth0").await;
    let candidate = f.ownership.current("eth0").await.unwrap();
    let other = f.admit("eth1", Networkd, "other").await.unwrap();
    f.configure(serde_json::json!([
        {"interface":"eth0","provider_id":"networkmanager","backend":"networkmanager"}
    ]));
    f.ownership
        .execute(
            &candidate,
            NetworkManager,
            "connect",
            Authorized,
            "kept",
            driver.clone(),
        )
        .await
        .unwrap();
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 40), (false, 20)]);
    assert_eq!(f.row("eth0").await, before);
    assert_eq!(
        public_owners(&proxy).await,
        HashMap::from([("eth0".into(), "networkmanager".into())])
    );
    assert_eq!(f.claim(&other).await, Err(ApiError::NotFound));
}

#[tokio::test]
async fn revoking_a_claim_during_observation_is_a_conflict_not_a_missing_link() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    let before = f.ownership.current("eth0").await.unwrap();
    let (entered, release) = f.netd.hold_list_links();
    let revoke = async {
        timeout(WAIT, entered).await.unwrap().unwrap();
        f.api
            .state()
            .invalidate_network_configuration("config")
            .await
            .unwrap();
        release.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(
        f.ownership.execute(
            &before,
            NetworkManager,
            "connect",
            Authorized,
            "revoked",
            driver.clone(),
        ),
        revoke
    );
    assert_eq!(result, Err(ApiError::Conflict));
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
}

#[tokio::test]
async fn changed_policy_withdraws_stale_owner_before_dispatch() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    let before = f.ownership.current("eth0").await.unwrap();
    stage(&f, Networkd);
    let result = f
        .ownership
        .execute(
            &before,
            NetworkManager,
            "connect",
            Authorized,
            "changed",
            driver.clone(),
        )
        .await;
    assert_eq!(result, Err(ApiError::Conflict));
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
    assert_eq!(f.row("eth0").await.state, OwnershipState::Invalidated);
}

#[tokio::test]
async fn unknown_write_outcome_blocks_only_the_dispatched_interface() {
    struct LostReply;
    impl EthernetWriter for LostReply {
        async fn apply(
            &mut self,
            interface: &str,
            owner: &ObservedIdentity,
            operation: &str,
        ) -> Result<(), ApiError> {
            assert_eq!(
                (interface, owner.backend, operation),
                ("eth0", NetworkManager, "reconfigure")
            );
            Err(ApiError::ServiceUnavailable)
        }
    }

    let f = Fixture::pair().await;
    let _providers = register_builtin_providers(&f.api).unwrap();
    f.ownership.reload_config().await.unwrap();
    let before = f.ownership.current("eth0").await.unwrap();
    let other = f.row("eth1").await;
    let result = f
        .ownership
        .execute(
            &before,
            NetworkManager,
            "reconfigure",
            Authorized,
            "lost",
            LostReply,
        )
        .await;
    assert_eq!(result, Err(ApiError::ServiceUnavailable));
    assert_eq!(f.row("eth0").await.state, OwnershipState::Invalidated);
    f.ownership.reload_config().await.unwrap();
    assert_eq!(f.ownership.refresh("eth0").await, Err(ApiError::Conflict));
    assert_eq!(f.row("eth1").await, other);
}

#[tokio::test]
async fn writes_require_the_exclusive_live_owner() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    let write = async |backend| {
        let candidate = f.ownership.current("eth0").await?;
        f.ownership
            .execute(
                &candidate,
                backend,
                "connect",
                Authorized,
                "write",
                driver.clone(),
            )
            .await
    };
    assert_eq!(write(Networkd).await, Err(ApiError::Conflict));
    write(NetworkManager).await.unwrap();
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 40), (false, 20)]);
    f.netd.replace(11, "eth0", OTHER_LINK, "configured");
    assert_eq!(write(NetworkManager).await, Err(ApiError::Conflict));
    assert_eq!(write(Networkd).await, Err(ApiError::Conflict));
}

#[tokio::test]
async fn ownership_policy_reconciles_on_event_without_consuming_public_notifications() {
    use futures::FutureExt;

    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    let mut events = f.api.providers().subscribe_ownership().unwrap();
    let mut policy = f.ownership.watch_policy("eth0").unwrap();
    assert!(policy.next().await.unwrap().is_none());
    assert!(policy.next().now_or_never().is_none());

    f.ownership.reload_config().await.unwrap();
    stage(&f, Networkd);
    let change = timeout(std::time::Duration::from_secs(5), policy.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let owner = change.apply(Authorized, "move", driver).await.unwrap();
    assert_eq!(owner.verified_backend, Some(Networkd));
    let mut visible = Vec::new();
    while let Ok((name, owner)) = events.try_recv() {
        if name == "eth0" {
            visible.push(owner);
        }
    }
    assert_eq!(
        visible,
        [
            Some("networkmanager".to_owned()),
            None,
            Some("networkd".to_owned()),
        ]
    );
    assert!(timeout(std::time::Duration::from_secs(5), policy.next())
        .await
        .unwrap()
        .unwrap()
        .is_none());
    assert!(policy.next().now_or_never().is_none());
}

#[tokio::test]
async fn ownership_policy_requires_authorization_and_rechecks_staged_target() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    let mut policy = f.ownership.watch_policy("eth0").unwrap();
    assert!(policy.next().await.unwrap().is_none());
    stage(&f, Networkd);
    policy.configuration_changed();
    let change = policy.next().await.unwrap().unwrap();
    assert_eq!(
        change.apply(Denied, "denied", driver.clone()).await,
        Err(ApiError::AuthRequired)
    );
    assert!(driver.writes.lock().unwrap().is_empty());
    policy.configuration_changed();
    let change = policy.next().await.unwrap().unwrap();
    stage(&f, NetworkManager);
    assert_eq!(
        change.apply(Authorized, "stale", driver.clone()).await,
        Err(ApiError::Conflict)
    );
    assert!(driver.writes.lock().unwrap().is_empty());
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
}

async fn persist_staged_networkd(fixture: &Fixture) {
    stage(fixture, Networkd);
    fixture
        .ownership
        .set_policy(
            "eth0",
            Networkd,
            &niti_core::OperationId::from_string("staged-networkd".to_owned()),
        )
        .await
        .unwrap();
}

async fn ambiguous_eth0_observation(fixture: &Fixture, conflict: bool) {
    if conflict {
        fixture
            .netd
            .serve_link(&fixture.netd_conn, OTHER_LINK)
            .await;
        fixture.netd.add(11, "eth0", OTHER_LINK, "configured");
    } else {
        fixture.nm.replace(NM_DEVICE, "eth0", 1, false);
    }
}

async fn converge_eth0_to_networkd(fixture: &Fixture) {
    fixture.nm.replace(NM_DEVICE, "eth0", 1, false);
    fixture
        .netd
        .serve_link(&fixture.netd_conn, OTHER_LINK)
        .await;
    fixture.netd.add(11, "eth0", OTHER_LINK, "configured");
}

fn interface_row<'a>(rows: &'a [InterfaceOwnership], interface: &str) -> &'a InterfaceOwnership {
    rows.iter().find(|row| row.interface == interface).unwrap()
}

struct Eth1Writer;

impl EthernetWriter for Eth1Writer {
    async fn apply(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
        operation: &str,
    ) -> Result<(), ApiError> {
        assert_eq!(
            (interface, owner.backend, operation),
            ("eth1", Networkd, "connect")
        );
        Ok(())
    }
}

async fn dispatch_eth1(fixture: &Fixture, token: &str) -> Result<(), ApiError> {
    let expected = fixture.ownership.current("eth1").await?;
    fixture
        .ownership
        .execute(
            &expected, Networkd, "connect", Authorized, token, Eth1Writer,
        )
        .await
}

#[tokio::test]
async fn staged_policy_reload_preserves_confirmed_source() {
    let f = Fixture::pair().await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    persist_staged_networkd(&f).await;

    let rows = f.ownership.reload_config().await.unwrap();
    let eth0 = interface_row(&rows, "eth0");
    assert_eq!(eth0.state, OwnershipState::Verified);
    assert_eq!(eth0.configured_backend, Some(NetworkManager));
    assert_eq!(eth0.verified_backend, Some(NetworkManager));
    let capabilities = f.api.state().network_capabilities().await.unwrap();
    assert_eq!(
        capabilities
            .ethernet_ownership
            .get("eth0")
            .map(String::as_str),
        Some("networkmanager")
    );
}

#[tokio::test]
async fn staged_policy_external_convergence_verifies_target_on_reload_and_restart() {
    let state_dir = {
        let f = Fixture::pair().await;
        f.register_routes();
        f.ownership.reload_config().await.unwrap();
        persist_staged_networkd(&f).await;
        converge_eth0_to_networkd(&f).await;

        for _ in 0..2 {
            let rows = f.ownership.reload_config().await.unwrap();
            let eth0 = interface_row(&rows, "eth0");
            assert_eq!(eth0.state, OwnershipState::Verified);
            assert_eq!(eth0.configured_backend, Some(Networkd));
            assert_eq!(eth0.verified_backend, Some(Networkd));
            let capabilities = f.api.state().network_capabilities().await.unwrap();
            assert_eq!(
                capabilities
                    .ethernet_ownership
                    .get("eth0")
                    .map(String::as_str),
                Some("networkd")
            );
        }
        f.state_dir
    };

    let restarted = Fixture::with_state(state_dir).await;
    verify_converged_restart(&restarted).await;
}

async fn verify_converged_restart(restarted: &Fixture) {
    restarted.register_routes();
    restarted.configure(serde_json::json!([
        {"interface": "eth0", "provider_id": "networkd", "backend": "networkd"}
    ]));
    restarted
        .netd
        .serve_link(&restarted.netd_conn, OTHER_LINK)
        .await;
    restarted.netd.add(11, "eth0", OTHER_LINK, "configured");

    let rows = restarted.ownership.reload_config().await.unwrap();
    let eth0 = interface_row(&rows, "eth0");
    assert_eq!(eth0.state, OwnershipState::Verified);
    assert_eq!(eth0.configured_backend, Some(Networkd));
    assert_eq!(eth0.verified_backend, Some(Networkd));
    let capabilities = restarted.api.state().network_capabilities().await.unwrap();
    assert_eq!(
        capabilities
            .ethernet_ownership
            .get("eth0")
            .map(String::as_str),
        Some("networkd")
    );
}

#[tokio::test]
async fn ambiguous_observation_reload_revokes_stale_verified_source() {
    for (conflict, expected) in [
        (false, OwnershipState::Unresolved),
        (true, OwnershipState::Conflict),
    ] {
        let f = Fixture::pair().await;
        f.register_routes();
        f.ownership.reload_config().await.unwrap();
        persist_staged_networkd(&f).await;
        ambiguous_eth0_observation(&f, conflict).await;

        let rows = f.ownership.reload_config().await.unwrap();
        let eth0 = interface_row(&rows, "eth0");
        assert_eq!(eth0.state, expected);
        assert_eq!(eth0.verified_provider_id, None);
        assert_eq!(eth0.verified_backend, None);
        assert_eq!(eth0.configured_backend, Some(NetworkManager));
        let capabilities = f.api.state().network_capabilities().await.unwrap();
        assert!(!capabilities.ethernet_ownership.contains_key("eth0"));
    }
}

#[tokio::test]
async fn unrelated_dispatch_preserves_confirmed_source_with_staged_target() {
    let f = Fixture::pair().await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    persist_staged_networkd(&f).await;
    let before = f.ownership.current("eth0").await.unwrap();
    let eth0_before = f.row("eth0").await;
    assert_eq!(eth0_before.state, OwnershipState::Verified);
    assert_eq!(
        eth0_before.configured_provider_id.as_deref(),
        Some("networkmanager")
    );
    assert_eq!(eth0_before.configured_backend, Some(NetworkManager));
    assert_eq!(eth0_before.verified_backend, Some(NetworkManager));

    dispatch_eth1(&f, "confirmed-source").await.unwrap();

    assert_eq!(f.row("eth0").await, eth0_before);
    assert_eq!(
        f.ownership
            .transfer_candidate("eth0", NetworkManager, Networkd)
            .await
            .unwrap(),
        before
    );
    let capabilities = f.api.state().network_capabilities().await.unwrap();
    assert_eq!(
        capabilities
            .ethernet_ownership
            .get("eth0")
            .map(String::as_str),
        Some("networkmanager")
    );
}

#[tokio::test]
async fn restart_before_reload_preserves_configured_source_after_external_convergence() {
    let state_dir = {
        let f = Fixture::pair().await;
        f.register_routes();
        f.ownership.reload_config().await.unwrap();
        persist_staged_networkd(&f).await;
        converge_eth0_to_networkd(&f).await;
        f.state_dir
    };

    let restarted = Fixture::with_state(state_dir).await;
    let eth0 = restarted.row("eth0").await;
    assert_eq!(
        eth0.configured_provider_id.as_deref(),
        Some("networkmanager")
    );
    assert_eq!(eth0.configured_backend, Some(NetworkManager));
    assert_eq!(eth0.verified_provider_id, None);
    assert_eq!(eth0.verified_backend, None);
    assert_eq!(eth0.reason.as_deref(), Some("restart"));
    assert_eq!(
        restarted.api.state().ethernet_policy("eth0").await.unwrap(),
        Networkd
    );
    verify_converged_restart(&restarted).await;
}

#[tokio::test]
async fn ambiguous_observation_unrelated_dispatch_revokes_stale_verified_source() {
    for conflict in [false, true] {
        let f = Fixture::pair().await;
        f.register_routes();
        f.ownership.reload_config().await.unwrap();
        persist_staged_networkd(&f).await;
        ambiguous_eth0_observation(&f, conflict).await;

        dispatch_eth1(&f, "unrelated-eth1").await.unwrap();

        let eth0 = f.row("eth0").await;
        assert_eq!(eth0.state, OwnershipState::Invalidated);
        assert_eq!(eth0.verified_provider_id, None);
        assert_eq!(eth0.verified_backend, None);
        assert_eq!(eth0.configured_backend, Some(NetworkManager));
        let capabilities = f.api.state().network_capabilities().await.unwrap();
        assert!(!capabilities.ethernet_ownership.contains_key("eth0"));
        assert_eq!(
            capabilities
                .ethernet_ownership
                .get("eth1")
                .map(String::as_str),
            Some("networkd")
        );
    }
}

#[tokio::test]
async fn transfer_checks_authorization_and_target_capabilities_before_release() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_route("networkmanager", "builtin:networkmanager", "ether");
    f.ownership.reload_config().await.unwrap();
    stage(&f, Networkd);
    for (authorization, error) in [
        (Denied, ApiError::AuthRequired),
        (Authorized, ApiError::NotFound),
    ] {
        assert_eq!(
            f.ownership
                .transfer("eth0", authorization, "move", driver.clone())
                .await,
            Err(error)
        );
    }
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
}

#[tokio::test]
async fn failed_acquisition_restores_both_configs_before_successful_round_trip() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    let injected = Arc::new(Mutex::new(driver.clone()));
    let factory = injected.clone();
    let bus_proxy = niti_core::SystemAgentBusProxy::new(&f.observer_conn)
        .await
        .unwrap();
    niti_daemon::network::register_ethernet_with_driver(
        &f.observer_conn,
        f.ownership.clone(),
        Arc::new(niti_core::SystemAgentClient::new(
            Default::default(),
            Arc::new(bus_proxy),
        )),
        Authorizer::mock(true),
        move || factory.lock().unwrap().clone(),
    )
    .await
    .unwrap();
    f.register_routes();
    let proxy = f.public_api().await;
    let ethernet = zbus::Proxy::new(
        proxy.connection(),
        f.observer_conn.unique_name().unwrap(),
        niti_daemon::OBJECT_PATH,
        "org.niti.v1.Ethernet",
    )
    .await
    .unwrap();
    let mut events = proxy.receive_signal("OwnershipChanged").await.unwrap();
    f.ownership.reload_config().await.unwrap();
    expect_owner(&mut events, "eth0", Some("networkmanager")).await;
    expect_owner(&mut events, "eth1", Some("networkd")).await;

    let request = ("eth0", "networkmanager", "networkd");
    let mismatch: zbus::Result<()> = ethernet.call("TransferOwnership", &request).await;
    assert!(matches!(mismatch, Err(zbus::Error::MethodError(name, ..))
        if name.as_str() == "org.niti.error.Conflict"));
    stage(&f, Networkd);
    injected.lock().unwrap().fail_acquire = true;
    let failed: zbus::Result<()> = ethernet.call("TransferOwnership", &request).await;
    assert!(matches!(failed, Err(zbus::Error::MethodError(name, ..))
        if name.as_str() == "org.niti.error.ServiceUnavailable"));
    expect_owner(&mut events, "eth0", None).await;
    expect_owner(&mut events, "eth0", Some("networkmanager")).await;
    assert_eq!(*driver.configs.lock().unwrap(), [(true, 10), (false, 20)]);
    assert_eq!(public_owners(&proxy).await["eth0"], "networkmanager");

    injected.lock().unwrap().fail_acquire = false;
    for (source, target) in [(NetworkManager, Networkd), (Networkd, NetworkManager)] {
        stage(&f, target);
        let _: () = ethernet
            .call(
                "TransferOwnership",
                &(
                    "eth0",
                    builtin_provider_id(source),
                    builtin_provider_id(target),
                ),
            )
            .await
            .unwrap();
        let row = f.row("eth0").await;
        assert_eq!(row.verified_backend, Some(target));
        assert_eq!(row.configured_backend, Some(target));
        expect_owner(&mut events, "eth0", None).await;
        expect_owner(&mut events, "eth0", Some(builtin_provider_id(target))).await;
        assert_eq!(
            public_owners(&proxy).await["eth0"],
            builtin_provider_id(target)
        );
    }
}

#[tokio::test]
async fn failed_restore_cannot_be_promoted_by_reload() {
    let f = Fixture::pair().await;
    let mut driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    stage(&f, Networkd);
    driver.fail_acquire = true;
    driver.fail_restore = true;
    assert_eq!(
        f.ownership
            .transfer("eth0", Authorized, "move", driver)
            .await,
        Err(ApiError::Failed)
    );
    f.ownership.reload_config().await.unwrap();
    assert_eq!(f.row("eth0").await.verified_backend, None);
    assert_eq!(f.row("eth1").await.verified_backend, Some(Networkd));
    assert_eq!(f.ownership.refresh("eth0").await, Err(ApiError::Conflict));
}

#[tokio::test]
async fn unrelated_property_during_transfer_does_not_block_handoff() {
    let f = Fixture::pair().await;
    let driver = Driver::new(&f).await;
    f.register_routes();
    f.ownership.reload_config().await.unwrap();
    stage(&f, Networkd);
    let (entered, release) = f.netd.hold_list_links();
    let change = async {
        timeout(WAIT, entered).await.unwrap().unwrap();
        property_changed(
            &f.netd_conn,
            NETD_LINK,
            "org.freedesktop.network1.Link",
            "AdministrativeState",
        )
        .await;
        release.send(()).unwrap();
    };
    let transfer = f.ownership.transfer("eth0", Authorized, "move", driver);
    let (result, ()) = tokio::join!(transfer, change);
    assert_eq!(result.unwrap().verified_backend, Some(Networkd));
}

#[tokio::test]
async fn lost_finish_reply_after_commit_recovers_same_decision_without_restaging_or_duplicate_event() {
    check_transfer_recovery(true).await;
}

#[tokio::test]
async fn lost_stage_and_rollback_replies_restore_source_without_restaging() {
    check_transfer_recovery(false).await;
}

async fn check_transfer_recovery(expect_commit: bool) {
    struct Agent {
        nm: Arc<NmFixture>,
        netd: Arc<NetdFixture>,
        lose_stage_reply: bool,
        stages: Mutex<Vec<(u64, String)>>,
        finishes: Mutex<Vec<(u64, String, bool)>>,
    }

    #[async_trait::async_trait]
    impl niti_core::AgentClient for Agent {
        async fn stage_ethernet_transfer(
            &self,
            serial: u64,
            token: &str,
            interface: &str,
            source: &ObservedIdentity,
            target: &ObservedIdentity,
        ) -> niti_core::Result<()> {
            assert!(serial > 0);
            assert!(!token.is_empty());
            assert_eq!(interface, "eth0");
            assert_eq!(source.backend, NetworkManager);
            assert_eq!(target.backend, Networkd);
            self.stages.lock().unwrap().push((serial, token.to_owned()));
            self.nm.replace(NM_DEVICE, "eth0", 1, false);
            if self.lose_stage_reply {
                return Err(ApiError::ServiceUnavailable);
            }
            self.netd.replace(11, "eth0", OTHER_LINK, "configured");
            Ok(())
        }

        async fn finish_ethernet_transfer(
            &self,
            serial: u64,
            token: &str,
            committed: bool,
        ) -> niti_core::Result<()> {
            let mut finishes = self.finishes.lock().unwrap();
            finishes.push((serial, token.to_owned(), committed));
            if finishes.len() == 1 {
                return Err(ApiError::ServiceUnavailable);
            }
            assert_eq!(finishes.len(), 2);
            assert_eq!(finishes[0], finishes[1]);
            if !committed {
                self.nm.replace(NM_DEVICE, "eth0", 1, true);
            }
            Ok(())
        }

        async fn execute(
            &self,
            _: &str,
            _: &str,
            _: serde_json::Value,
        ) -> niti_core::Result<serde_json::Value> {
            panic!("Ethernet transfer called the generic agent route");
        }
    }

    let f = Fixture::pair().await;
    let _builtins = register_builtin_providers(&f.api).unwrap();
    f.netd.serve_link(&f.netd_conn, OTHER_LINK).await;
    f.netd.add(11, "eth0", OTHER_LINK, "unmanaged");
    let agent = Arc::new(Agent {
        nm: f.nm.clone(),
        netd: f.netd.clone(),
        lose_stage_reply: !expect_commit,
        stages: Mutex::new(Vec::new()),
        finishes: Mutex::new(Vec::new()),
    });
    let client: Arc<dyn niti_core::AgentClient> = agent.clone();
    let proxy = f.public_api().await;
    let mut events = proxy.receive_signal("OwnershipChanged").await.unwrap();
    f.ownership.reload_config().await.unwrap();
    expect_owner(&mut events, "eth0", Some("networkmanager")).await;
    expect_owner(&mut events, "eth1", Some("networkd")).await;
    let expected = f.ownership.current("eth0").await.unwrap();
    stage(&f, Networkd);

    let result = f
        .ownership
        .transfer_via_agent(
            "eth0",
            &expected,
            NetworkManager,
            Networkd,
            Authorized,
            client.clone(),
        )
        .await;
    expect_owner(&mut events, "eth0", None).await;
    let committed_row = if expect_commit {
        let row = result.unwrap();
        assert_eq!(row.verified_backend, Some(Networkd));
        assert_eq!(row.configured_backend, Some(Networkd));
        expect_owner(&mut events, "eth0", Some("networkd")).await;
        Some(row)
    } else {
        assert!(matches!(result, Err(ApiError::Failed)));
        assert!(!public_owners(&proxy).await.contains_key("eth0"));
        None
    };

    let (serial, token, interface, committed) = f
        .api
        .state()
        .pending_ethernet_transfer()
        .await
        .unwrap()
        .expect("lost finish reply must keep the decision pending");
    assert_eq!(interface, "eth0");
    assert_eq!(committed, expect_commit);
    assert_eq!(
        agent.stages.lock().unwrap().as_slice(),
        &[(serial, token.clone())]
    );
    assert_eq!(
        agent.finishes.lock().unwrap().as_slice(),
        &[(serial, token.clone(), expect_commit)]
    );

    timeout(WAIT, f.ownership.transfer_recovery_requested())
        .await
        .expect("transfer recovery notification must survive an unobserved loss");
    f.ownership.recover_transfer(client.as_ref()).await.unwrap();
    assert_eq!(f.api.state().pending_ethernet_transfer().await.unwrap(), None);
    assert_eq!(
        agent.stages.lock().unwrap().as_slice(),
        &[(serial, token.clone())]
    );
    assert_eq!(
        agent.finishes.lock().unwrap().as_slice(),
        &[
            (serial, token.clone(), expect_commit),
            (serial, token, expect_commit)
        ]
    );
    if let Some(row) = committed_row {
        assert_eq!(f.row("eth0").await, row);
        assert_eq!(public_owners(&proxy).await["eth0"], "networkd");
    } else {
        expect_owner(&mut events, "eth0", Some("networkmanager")).await;
        let restored = f.row("eth0").await;
        assert_eq!(restored.verified_backend, Some(NetworkManager));
        assert_eq!(restored.configured_backend, Some(NetworkManager));
        assert_eq!(public_owners(&proxy).await["eth0"], "networkmanager");
    }
    assert!(
        timeout(Duration::from_millis(200), events.next())
            .await
            .is_err(),
        "recovery emitted a duplicate ownership event"
    );
}
