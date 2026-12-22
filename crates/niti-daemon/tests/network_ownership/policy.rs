use super::*;
use futures::FutureExt;
use std::os::unix::fs::PermissionsExt;

async fn api(fixture: &Fixture) -> (Connection, zbus::Proxy<'static>, zbus::Proxy<'static>) {
    let client = connect(&fixture.bus.address()).await;
    let destination = fixture.observer_conn.unique_name().unwrap().clone();
    let connection = zbus::Proxy::new_owned(
        client.clone(),
        destination.clone(),
        niti_daemon::OBJECT_PATH,
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let policy = zbus::Proxy::new_owned(
        client.clone(),
        destination,
        niti_daemon::OBJECT_PATH,
        "org.niti.v1.Policy",
    )
    .await
    .unwrap();
    (client, connection, policy)
}

async fn proxy(
    client: &Connection,
    fixture: &Fixture,
    interface: &str,
) -> zbus::Proxy<'static> {
    zbus::Proxy::new_owned(
        client.clone(),
        fixture.observer_conn.unique_name().unwrap().clone(),
        niti_daemon::OBJECT_PATH,
        interface.to_owned(),
    )
    .await
    .unwrap()
}

async fn set_policy(
    proxy: &zbus::Proxy<'_>,
    scope: &str,
    policy: &str,
    operation_id: &str,
) -> zbus::Result<Dictionary> {
    proxy
        .call("SetPolicy", &(scope, policy, operation_id.to_string()))
        .await
}

async fn get_policy(proxy: &zbus::Proxy<'_>, scope: &str) -> zbus::Result<String> {
    proxy.call("GetPolicy", &(scope,)).await
}

fn policy_json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

fn text(dict: &Dictionary, key: &str) -> String {
    let value = zbus::Str::try_from(dict[key].clone()).unwrap();
    value.as_str().to_owned()
}

fn operation_id(reply: Dictionary) -> String {
    assert_eq!(reply.len(), 1);
    assert_eq!(reply["operation_id"].value_signature().to_string(), "s");
    text(&reply, "operation_id")
}

fn expect_error<T: std::fmt::Debug>(result: zbus::Result<T>, expected: &str) -> String {
    match result {
        Err(zbus::Error::MethodError(name, detail, _)) => {
            assert_eq!(name.as_str(), expected);
            detail.unwrap_or_default()
        }
        Err(other) => panic!("expected {expected}, got {other:?}"),
        Ok(reply) => panic!("expected {expected}, got {reply:?}"),
    }
}

async fn policy_journal(fixture: &Fixture, since: i64) -> Vec<(String, String)> {
    fixture
        .api
        .drain_events(since)
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.event_type == "PolicyChanged")
        .map(|event| {
            (
                event.payload["scope"].as_str().unwrap().to_owned(),
                event.payload["operation_id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

async fn expect_policy_changed(
    fixture: &Fixture,
    events: &mut (impl futures::Stream<Item = zbus::Message> + Unpin),
    scope: &str,
    operation_id: &str,
    since: i64,
) {
    let signal = timeout(WAIT, events.next())
        .await
        .expect("PolicyChanged was not emitted")
        .expect("PolicyChanged stream ended");
    assert_eq!(signal.header().member().unwrap().as_str(), "PolicyChanged");
    assert_eq!(
        signal.header().interface().unwrap().as_str(),
        "org.niti.v1.Connection"
    );
    let body: Dictionary = signal.body().deserialize().unwrap();
    assert_eq!(body.len(), 2);
    assert_eq!(text(&body, "scope"), scope);
    assert_eq!(text(&body, "operation_id"), operation_id);
    assert_eq!(
        policy_journal(fixture, since).await,
        vec![(scope.to_owned(), operation_id.to_owned())]
    );
}

async fn assert_no_policy_event(fixture: &Fixture, since: i64, context: &str) {
    assert!(
        policy_journal(fixture, since).await.is_empty(),
        "{context}: unexpected PolicyChanged event"
    );
}

#[tokio::test]
async fn denied_policy_set_is_rejected_before_input_validation_and_policy_get_skips_polkit() {
    let fixture = Fixture::start().await;
    fixture
        .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(false))
        .await;
    let (_client, _connection, policy) = api(&fixture).await;
    let before = fixture.api.latest_event_id().await.unwrap();

    for (scope, value) in [
        ("not-a-scope", "not-json"),
        ("ethernet:", "[]"),
        (
            "ethernet:eth0",
            "{\"provider\":\"networkd\",\"provider\":\"networkmanager\"}",
        ),
    ] {
        expect_error(
            set_policy(&policy, scope, value, "denied-token").await,
            "org.niti.error.AuthRequired",
        );
    }
    expect_error(
        set_policy(
            &policy,
            "ethernet:eth0",
            "{\"provider\":\"networkmanager\"}",
            "denied-valid",
        )
        .await,
        "org.niti.error.AuthRequired",
    );
    assert_no_policy_event(&fixture, before, "denied SetPolicy").await;

    expect_error(
        get_policy(&policy, "not-a-scope").await,
        "org.niti.error.InvalidArg",
    );
    expect_error(
        get_policy(&policy, "ethernet:eth0").await,
        "org.niti.error.NotFound",
    );
}

#[tokio::test]
async fn invalid_policy_scopes_and_non_strict_policy_json_are_rejected_without_persistence() {
    let fixture = Fixture::start().await;
    fixture
        .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(true))
        .await;
    let (_client, _connection, policy) = api(&fixture).await;
    let before = fixture.api.latest_event_id().await.unwrap();

    for scope in [
        "",
        "ethernet:",
        "ethernet:.",
        "ethernet:..",
        "eth0",
        "networkmanager:eth0",
        "ethernet:eth0:extra",
        "ethernet:eth0/extra",
        "ethernet:eth0 ",
        "ethernet:eth0\n",
        "ethernet:0123456789abcdef",
    ] {
        expect_error(
            set_policy(&policy, scope, "{\"provider\":\"networkd\"}", "bad-scope").await,
            "org.niti.error.InvalidArg",
        );
        expect_error(
            get_policy(&policy, scope).await,
            "org.niti.error.InvalidArg",
        );
    }

    for value in [
        "",
        "not-json",
        "[]",
        "[{\"provider\":\"networkd\"}]",
        "{\"provider\":\"networkmanager\",\"provider\":\"networkd\"}",
        "{\"provider\":\"networkd\",\"provider\":\"networkmanager\"}",
        "{\"provider\":\"networkd\",\"extra\":true}",
        "{}",
        "\"networkd\"",
        "true",
        "42",
        "{\"provider\":\"other\"}",
        "{\"provider\":\"Networkd\"}",
        "{\"provider\":[\"networkd\"]}",
        "{\"provider\":\"networkd\"} trailing",
    ] {
        expect_error(
            set_policy(&policy, "ethernet:eth0", value, "bad-policy").await,
            "org.niti.error.InvalidArg",
        );
    }
    expect_error(
        get_policy(&policy, "ethernet:eth0").await,
        "org.niti.error.NotFound",
    );
    assert_no_policy_event(&fixture, before, "invalid SetPolicy").await;
}

#[tokio::test]
async fn policy_persists_desired_state_and_emits_only_on_change_while_replay_skips_config() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    fixture.ownership.reload_config().await.unwrap();
    fixture
        .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(true))
        .await;
    let (_client, connection, policy) = api(&fixture).await;
    let mut policy_events = connection.receive_signal("PolicyChanged").await.unwrap();
    let owners = public_owners(&connection).await;

    let scope = "ethernet:eth0";
    let desired = "{\"provider\":\"networkmanager\"}";
    let staged = fs::read(&fixture.root).unwrap();
    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(&policy, scope, desired, "policy-change")
        .await
        .unwrap();
    assert_eq!(operation_id(reply), "policy-change");
    expect_policy_changed(
        &fixture,
        &mut policy_events,
        scope,
        "policy-change",
        before,
    )
    .await;
    assert_eq!(fs::read(&fixture.root).unwrap(), staged);
    assert_eq!(public_owners(&connection).await, owners);
    assert_eq!(
        policy_json(&get_policy(&policy, scope).await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );

    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(&policy, scope, desired, "policy-noop")
        .await
        .unwrap();
    assert_eq!(operation_id(reply), "policy-noop");
    assert_no_policy_event(&fixture, before, "no-op SetPolicy").await;
    assert_eq!(fs::read(&fixture.root).unwrap(), staged);
    assert_eq!(
        policy_json(&get_policy(&policy, scope).await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );

    let before = fixture.api.latest_event_id().await.unwrap();
    let generated = operation_id(set_policy(&policy, scope, desired, "").await.unwrap());
    assert!(!generated.is_empty());
    assert_ne!(generated, "policy-noop");
    assert_no_policy_event(&fixture, before, "omitted-token no-op").await;
    assert_eq!(
        policy_json(&get_policy(&policy, scope).await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );

    fixture.configure(serde_json::json!([
        {"interface":"eth0","provider_id":"networkd","backend":"networkd"},
        {"interface":"eth1","provider_id":"networkd","backend":"networkd"}
    ]));
    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(&policy, scope, desired, "policy-change")
        .await
        .unwrap();
    assert_eq!(operation_id(reply), "policy-change");
    assert_no_policy_event(&fixture, before, "exact replay with changed config").await;
    assert_eq!(
        policy_json(&get_policy(&policy, scope).await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );

    fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o666)).unwrap();
    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(&policy, scope, desired, "policy-change")
        .await
        .unwrap();
    assert_eq!(operation_id(reply), "policy-change");
    assert_no_policy_event(&fixture, before, "exact replay with unavailable config").await;
    assert_eq!(
        policy_json(&get_policy(&policy, scope).await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );

    let before = fixture.api.latest_event_id().await.unwrap();
    expect_error(
        set_policy(&policy, scope, desired, "policy-unavailable").await,
        "org.niti.error.ServiceUnavailable",
    );
    assert_no_policy_event(&fixture, before, "unavailable config SetPolicy").await;
    assert_eq!(
        policy_json(&get_policy(&policy, scope).await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );
    assert_eq!(public_owners(&connection).await, owners);
}

#[tokio::test]
async fn stored_policy_survives_restart_without_synthetic_event() {
    let dir = {
        let fixture = Fixture::pair().await;
        let _builtins = register_builtin_providers(&fixture.api).unwrap();
        fixture.ownership.reload_config().await.unwrap();
        fixture
            .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(true))
            .await;
        let (_client, connection, policy) = api(&fixture).await;
        let mut events = connection.receive_signal("PolicyChanged").await.unwrap();
        let before = fixture.api.latest_event_id().await.unwrap();
        let reply = set_policy(
            &policy,
            "ethernet:eth0",
            "{\"provider\":\"networkmanager\"}",
            "policy-restart",
        )
        .await
        .unwrap();
        assert_eq!(operation_id(reply), "policy-restart");
        expect_policy_changed(
            &fixture,
            &mut events,
            "ethernet:eth0",
            "policy-restart",
            before,
        )
        .await;
        fixture.state_dir
    };

    let dir = {
        let restarted = Fixture::with_state(dir).await;
        let (client, connection, policy) = api(&restarted).await;
        let mut events = connection.receive_signal("PolicyChanged").await.unwrap();
        let before = restarted.api.latest_event_id().await.unwrap();
        restarted
            .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(false))
            .await;
        ping(&client, &restarted.observer_conn).await;
        assert!(
            events.next().now_or_never().is_none(),
            "restart emitted a synthetic PolicyChanged signal"
        );
        assert_eq!(
            policy_json(&get_policy(&policy, "ethernet:eth0").await.unwrap()),
            serde_json::json!({"provider": "networkmanager"})
        );
        assert_no_policy_event(&restarted, before, "restart").await;
        restarted.state_dir
    };

    let legacy = Fixture::with_state(dir).await;
    let (client, connection, policy) = api(&legacy).await;
    let mut events = connection.receive_signal("PolicyChanged").await.unwrap();
    let before = legacy.api.latest_event_id().await.unwrap();
    let _ = legacy.public_api().await;
    ping(&client, &legacy.observer_conn).await;
    assert!(
        events.next().now_or_never().is_none(),
        "legacy registration emitted a synthetic PolicyChanged signal"
    );
    assert_eq!(
        policy_json(&get_policy(&policy, "ethernet:eth0").await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );
    assert_no_policy_event(&legacy, before, "legacy registration").await;
}

#[tokio::test]
async fn changed_policy_intent_emits_policy_changed_for_matching_and_unknown_owners() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    fixture.ownership.reload_config().await.unwrap();
    fixture.configure(serde_json::json!([
        {"interface":"eth0","provider_id":"networkmanager","backend":"networkmanager"},
        {"interface":"eth1","provider_id":"networkd","backend":"networkd"},
        {"interface":"eth2","provider_id":"networkd","backend":"networkd"}
    ]));
    fixture
        .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(true))
        .await;
    let (_client, connection, policy) = api(&fixture).await;
    let mut policy_events = connection.receive_signal("PolicyChanged").await.unwrap();
    let owners = public_owners(&connection).await;

    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(
        &policy,
        "ethernet:eth0",
        "{\"provider\":\"networkmanager\"}",
        "policy-matching-owner",
    )
    .await
    .unwrap();
    assert_eq!(operation_id(reply), "policy-matching-owner");
    expect_policy_changed(
        &fixture,
        &mut policy_events,
        "ethernet:eth0",
        "policy-matching-owner",
        before,
    )
    .await;

    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(
        &policy,
        "ethernet:eth2",
        "{\"provider\":\"networkd\"}",
        "policy-unknown-owner",
    )
    .await
    .unwrap();
    assert_eq!(operation_id(reply), "policy-unknown-owner");
    expect_policy_changed(
        &fixture,
        &mut policy_events,
        "ethernet:eth2",
        "policy-unknown-owner",
        before,
    )
    .await;
    assert_eq!(
        policy_json(&get_policy(&policy, "ethernet:eth2").await.unwrap()),
        serde_json::json!({"provider": "networkd"})
    );
    assert_eq!(public_owners(&connection).await, owners);
    assert_eq!(owners.len(), 2);
    assert_eq!(owners["eth0"], "networkmanager");
    assert_eq!(owners["eth1"], "networkd");
}

#[tokio::test]
async fn policy_conflicts_preserve_desired_state_without_policy_changed() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    fixture.ownership.reload_config().await.unwrap();
    fixture
        .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(true))
        .await;
    let (_client, connection, policy) = api(&fixture).await;
    let mut policy_events = connection.receive_signal("PolicyChanged").await.unwrap();

    let before = fixture.api.latest_event_id().await.unwrap();
    let detail = expect_error(
        set_policy(
            &policy,
            "ethernet:eth0",
            "{\"provider\":\"networkd\"}",
            "policy-staged-mismatch",
        )
        .await,
        "org.niti.error.Conflict",
    );
    assert!(!detail.contains("networkmanager") && !detail.contains("networkd"));
    expect_error(
        get_policy(&policy, "ethernet:eth0").await,
        "org.niti.error.NotFound",
    );
    assert_no_policy_event(&fixture, before, "staged mismatch").await;

    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(
        &policy,
        "ethernet:eth0",
        "{\"provider\":\"networkmanager\"}",
        "policy-base",
    )
    .await
    .unwrap();
    assert_eq!(operation_id(reply), "policy-base");
    expect_policy_changed(
        &fixture,
        &mut policy_events,
        "ethernet:eth0",
        "policy-base",
        before,
    )
    .await;

    fixture.configure(serde_json::json!([
        {"interface":"eth0","provider_id":"networkd","backend":"networkd"},
        {"interface":"eth1","provider_id":"networkd","backend":"networkd"}
    ]));
    let before = fixture.api.latest_event_id().await.unwrap();
    let detail = expect_error(
        set_policy(
            &policy,
            "ethernet:eth0",
            "{\"provider\":\"networkd\"}",
            "policy-base",
        )
        .await,
        "org.niti.error.Conflict",
    );
    assert!(!detail.contains("networkmanager") && !detail.contains("networkd"));
    assert_eq!(
        policy_json(&get_policy(&policy, "ethernet:eth0").await.unwrap()),
        serde_json::json!({"provider": "networkmanager"})
    );
    assert_no_policy_event(&fixture, before, "changed request with same token").await;

    let before = fixture.api.latest_event_id().await.unwrap();
    let detail = expect_error(
        set_policy(
            &policy,
            "ethernet:eth1",
            "{\"provider\":\"networkd\"}",
            "policy-base",
        )
        .await,
        "org.niti.error.Conflict",
    );
    assert!(!detail.contains("networkmanager") && !detail.contains("networkd"));
    expect_error(
        get_policy(&policy, "ethernet:eth1").await,
        "org.niti.error.NotFound",
    );
    assert_no_policy_event(&fixture, before, "changed scope with same token").await;

    let claim = fixture
        .admit("eth1", EthernetBackend::Networkd, "reserved")
        .await
        .unwrap();
    let before = fixture.api.latest_event_id().await.unwrap();
    let detail = expect_error(
        set_policy(
            &policy,
            "ethernet:eth1",
            "{\"provider\":\"networkd\"}",
            "policy-reserved",
        )
        .await,
        "org.niti.error.Conflict",
    );
    assert!(!detail.contains("networkmanager") && !detail.contains("networkd"));
    expect_error(
        get_policy(&policy, "ethernet:eth1").await,
        "org.niti.error.NotFound",
    );
    assert_no_policy_event(&fixture, before, "reserved interface").await;
    assert!(fixture
        .api
        .state()
        .release_network_claim(&claim)
        .await
        .unwrap());

    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(
        &policy,
        "ethernet:eth1",
        "{\"provider\":\"networkd\"}",
        "policy-allowed",
    )
    .await
    .unwrap();
    assert_eq!(operation_id(reply), "policy-allowed");
    expect_policy_changed(
        &fixture,
        &mut policy_events,
        "ethernet:eth1",
        "policy-allowed",
        before,
    )
    .await;
    assert_eq!(
        policy_json(&get_policy(&policy, "ethernet:eth1").await.unwrap()),
        serde_json::json!({"provider": "networkd"})
    );
}

struct TransferAgent {
    nm: Arc<NmFixture>,
    netd: Arc<NetdFixture>,
    stages: Mutex<Vec<(u64, String)>>,
    finishes: Mutex<Vec<(u64, String, bool)>>,
}

#[async_trait::async_trait]
impl niti_core::AgentClient for TransferAgent {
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
        assert_eq!(source.backend, EthernetBackend::NetworkManager);
        assert_eq!(target.backend, EthernetBackend::Networkd);
        self.stages
            .lock()
            .unwrap()
            .push((serial, token.to_owned()));
        self.nm.replace(NM_DEVICE, "eth0", 1, false);
        self.netd.replace(11, "eth0", OTHER_LINK, "configured");
        Ok(())
    }

    async fn finish_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> niti_core::Result<()> {
        self.finishes
            .lock()
            .unwrap()
            .push((serial, token.to_owned(), committed));
        Ok(())
    }

    async fn execute(
        &self,
        _: &str,
        _: &str,
        _: serde_json::Value,
    ) -> niti_core::Result<serde_json::Value> {
        panic!("policy and transfer must not use the generic agent route");
    }
}

#[tokio::test]
async fn policy_change_and_transfer_events_are_independent() {
    let fixture = Fixture::pair().await;
    fixture
        .netd
        .serve_link(&fixture.netd_conn, OTHER_LINK)
        .await;
    fixture.netd.add(11, "eth0", OTHER_LINK, "unmanaged");
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    let agent = Arc::new(TransferAgent {
        nm: fixture.nm.clone(),
        netd: fixture.netd.clone(),
        stages: Mutex::new(Vec::new()),
        finishes: Mutex::new(Vec::new()),
    });
    let client_agent: Arc<dyn niti_core::AgentClient> = agent.clone();
    fixture.ownership.reload_config().await.unwrap();
    fixture
        .register_with_ethernet(client_agent.clone(), Authorizer::mock(true))
        .await;
    niti_daemon::network::register_system_ethernet(
        &fixture.observer_conn,
        fixture.ownership.clone(),
        client_agent.clone(),
        Authorizer::mock(false),
    )
    .await
    .unwrap();
    let allowed = connect(&fixture.bus.address()).await;
    niti_daemon::network::register_system_ethernet(
        &allowed,
        fixture.ownership.clone(),
        client_agent,
        Authorizer::mock(true),
    )
    .await
    .unwrap();

    let (client, connection, policy) = api(&fixture).await;
    let ethernet = proxy(&client, &fixture, "org.niti.v1.Ethernet").await;
    let allowed_ethernet = zbus::Proxy::new_owned(
        allowed.clone(),
        allowed.unique_name().unwrap().clone(),
        niti_daemon::OBJECT_PATH,
        "org.niti.v1.Ethernet",
    )
    .await
    .unwrap();
    let mut policy_events = connection.receive_signal("PolicyChanged").await.unwrap();
    let mut ownership_events = connection.receive_signal("OwnershipChanged").await.unwrap();

    let scope = "ethernet:eth0";
    let staged = fs::read(&fixture.root).unwrap();
    let owners = public_owners(&connection).await;
    let mut reconciliation = fixture.ownership.watch_policy("eth0").unwrap();
    assert!(reconciliation.next().await.unwrap().is_none());
    assert!(reconciliation.next().now_or_never().is_none());
    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(
        &policy,
        scope,
        "{\"provider\":\"networkmanager\"}",
        "policy-transfer-separation-1",
    )
    .await
    .unwrap();
    assert_eq!(operation_id(reply), "policy-transfer-separation-1");
    expect_policy_changed(
        &fixture,
        &mut policy_events,
        scope,
        "policy-transfer-separation-1",
        before,
    )
    .await;
    assert_eq!(fs::read(&fixture.root).unwrap(), staged);
    assert!(agent.stages.lock().unwrap().is_empty());
    assert!(agent.finishes.lock().unwrap().is_empty());
    assert_eq!(public_owners(&connection).await, owners);

    assert!(timeout(WAIT, reconciliation.next())
        .await
        .expect("matching policy must wake reconciliation")
        .unwrap()
        .is_none());
    assert!(reconciliation.next().now_or_never().is_none());
    fixture.configure(serde_json::json!([
        {"interface":"eth0","provider_id":"networkd","backend":"networkd"},
        {"interface":"eth1","provider_id":"networkd","backend":"networkd"}
    ]));
    let staged = fs::read(&fixture.root).unwrap();
    let before = fixture.api.latest_event_id().await.unwrap();
    let reply = set_policy(
        &policy,
        scope,
        "{\"provider\":\"networkd\"}",
        "policy-transfer-separation-2",
    )
    .await
    .unwrap();
    assert_eq!(operation_id(reply), "policy-transfer-separation-2");
    expect_policy_changed(
        &fixture,
        &mut policy_events,
        scope,
        "policy-transfer-separation-2",
        before,
    )
    .await;
    assert_eq!(fs::read(&fixture.root).unwrap(), staged);
    assert!(agent.stages.lock().unwrap().is_empty());
    assert!(agent.finishes.lock().unwrap().is_empty());
    assert_eq!(public_owners(&connection).await, owners);

    timeout(WAIT, reconciliation.next())
        .await
        .expect("changed policy must wake reconciliation before transfer")
        .unwrap()
        .expect("ownership mismatch must produce a proposal");
    let before = fixture.api.latest_event_id().await.unwrap();
    expect_error(
        ethernet
            .call_method(
                "TransferOwnership",
                &("eth0", "networkmanager", "networkd"),
            )
            .await,
        "org.niti.error.AuthRequired",
    );
    assert_eq!(public_owners(&connection).await, owners);
    assert!(agent.stages.lock().unwrap().is_empty());
    assert!(agent.finishes.lock().unwrap().is_empty());
    assert_no_policy_event(&fixture, before, "denied TransferOwnership").await;

    allowed_ethernet
        .call_method(
            "TransferOwnership",
            &("eth0", "networkmanager", "networkd"),
        )
        .await
        .unwrap();
    expect_owner(&mut ownership_events, "eth0", None).await;
    expect_owner(&mut ownership_events, "eth0", Some("networkd")).await;
    assert_eq!(public_owners(&connection).await["eth0"], "networkd");
    assert!(timeout(WAIT, reconciliation.next())
        .await
        .expect("ownership change must wake reconciliation")
        .unwrap()
        .is_none());
    assert_eq!(fs::read(&fixture.root).unwrap(), staged);
    assert_eq!(agent.stages.lock().unwrap().len(), 1);
    let finishes = agent.finishes.lock().unwrap();
    assert_eq!(finishes.len(), 1);
    assert!(finishes[0].2);
    drop(finishes);
    assert_no_policy_event(&fixture, before, "TransferOwnership").await;
    assert_eq!(
        policy_json(&get_policy(&policy, scope).await.unwrap()),
        serde_json::json!({"provider": "networkd"})
    );
}

#[tokio::test]
async fn set_policy_conflict_detail_echoes_explicit_running_token_and_hides_foreign_or_finished_ids() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    fixture.ownership.reload_config().await.unwrap();
    fixture
        .register_with_ethernet(Arc::new(private_bus::NoAgent), Authorizer::mock(true))
        .await;
    let (_client, _connection, policy) = api(&fixture).await;

    let finished = "finished-policy";
    let reply = set_policy(
        &policy,
        "ethernet:eth1",
        "{\"provider\":\"networkd\"}",
        finished,
    )
    .await
    .unwrap();
    assert_eq!(operation_id(reply), finished);

    let running = "running-policy-owner";
    fixture
        .api
        .state()
        .start_wifi_connect(
            "eth0",
            "CafeNetwork",
            &niti_core::OperationId::from_string(running.to_owned()),
        )
        .await
        .unwrap();

    let detail = expect_error(
        set_policy(
            &policy,
            "ethernet:eth0",
            "{\"provider\":\"networkmanager\"}",
            running,
        )
        .await,
        "org.niti.error.Conflict",
    );
    assert_eq!(detail, running);

    let detail = expect_error(
        set_policy(
            &policy,
            "ethernet:eth0",
            "{\"provider\":\"networkmanager\"}",
            "nonmatching-policy",
        )
        .await,
        "org.niti.error.Conflict",
    );
    assert!(
        !detail.contains(running),
        "fresh token conflict must not reveal foreign operation id: {detail:?}"
    );

    let detail = expect_error(
        set_policy(
            &policy,
            "ethernet:eth1",
            "{\"provider\":\"networkmanager\"}",
            finished,
        )
        .await,
        "org.niti.error.Conflict",
    );
    assert!(
        !detail.contains(finished),
        "finished token conflict must not reveal operation id: {detail:?}"
    );
}
