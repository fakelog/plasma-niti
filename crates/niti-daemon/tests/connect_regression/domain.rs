use super::*;

const DOMAINS: [(&str, &str); 3] = [
    ("corp-vpn-a", "opaque-suite-a"),
    ("corp-vpn-b", "opaque-suite-a"),
    ("corp-vpn-c", "opaque-suite-b"),
];

async fn dbus_connection_state(proxy: &zbus::Proxy<'_>, target: &str) -> zbus::Result<String> {
    proxy
        .call("GetConnectionState", &(target.to_string(),))
        .await
}

async fn expect_connection_state(proxy: &zbus::Proxy<'_>, target: &str, expected: &str) {
    assert_eq!(
        dbus_connection_state(proxy, target)
            .await
            .expect("GetConnectionState succeeds"),
        expected
    );
}

async fn expect_absent_connection_state(proxy: &zbus::Proxy<'_>, target: &str) {
    let Err(zbus::Error::MethodError(name, _, _)) = dbus_connection_state(proxy, target).await
    else {
        panic!("GetConnectionState({target}) must report NotFound");
    };
    assert_eq!(name.as_str(), "org.niti.error.NotFound");
}

async fn expect_connect_conflict(proxy: &zbus::Proxy<'_>, profile: &str, operation: &str) {
    let Err(zbus::Error::MethodError(name, detail, _)) = proxy
        .call_method(
            "ConnectProfile",
            &(profile.to_string(), operation.to_string()),
        )
        .await
    else {
        panic!("ConnectProfile({profile}, {operation}) must be rejected with Conflict");
    };
    assert_eq!(name.as_str(), "org.niti.error.Conflict");
    assert!(
        detail.as_deref().unwrap_or("").is_empty(),
        "Conflict must not disclose state: {detail:?}"
    );
}

fn connect_ids(harness: &Harness) -> Vec<String> {
    harness
        .agent
        .calls_of("vpn", "connect")
        .into_iter()
        .map(|call| agent_payload_id(&call.2))
        .collect()
}

async fn accept_connect_replay(proxy: &zbus::Proxy<'_>, profile: &str, operation: &str) {
    let reply = proxy
        .call_method(
            "ConnectProfile",
            &(profile.to_string(), operation.to_string()),
        )
        .await
        .expect("same-token ConnectProfile replay stays idempotent");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert_eq!(dict_text(&result, "operation_id"), operation);
}

async fn expect_cancel_accepted(proxy: &zbus::Proxy<'_>, operation: &str) {
    let reply = proxy
        .call_method("CancelOperation", &(operation.to_string(),))
        .await
        .expect("CancelOperation succeeds");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert!(dict_bool(&result, "accepted"));
}

#[tokio::test]
async fn same_domain_alias_is_refused_before_helper_while_inflight_owner_and_other_domain_progress() {
    let (agent, connect_started, release_connect) = RecordingAgent::gated_profile("corp-vpn-a");
    let harness = Harness::start_with_domains(agent.clone(), &DOMAINS).await;
    harness.save_profile("corp-vpn-a").await;
    harness.save_profile("corp-vpn-b").await;
    harness.save_profile("corp-vpn-c").await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-a".to_string(), "a-op".to_string()),
        )
        .await
        .expect("profile A starts");
    tokio::time::timeout(EVENT_TIMEOUT, connect_started.notified())
        .await
        .expect("profile A reached the gated agent connect");
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a"]);
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());

    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-alias-blocked").await;
    assert_eq!(
        connect_ids(&harness),
        vec!["corp-vpn-a"],
        "same-domain alias B must be rejected before any helper dispatch"
    );
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
    expect_absent_connection_state(&connection_proxy, "corp-vpn-b").await;

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-c".to_string(), "c-op".to_string()),
        )
        .await
        .expect("independent-domain profile C still starts");
    wait_lifecycle_complete(&harness, "c-op").await;
    expect_connection_state(&connection_proxy, "corp-vpn-c", "Connected").await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a", "corp-vpn-c"]);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());

    release_connect.notify_one();
    wait_lifecycle_complete(&harness, "a-op").await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "Connected").await;
    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-after-completion").await;
    assert_eq!(
        connect_ids(&harness),
        vec!["corp-vpn-a", "corp-vpn-c"],
        "alias B must remain excluded after the owning connect completes"
    );
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());

    drop(profile_proxy);
    drop(connection_proxy);
    let harness = harness.restart_with(agent, &DOMAINS).await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "Connected").await;
    expect_connection_state(&connection_proxy, "corp-vpn-c", "Connected").await;
    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-after-restart").await;
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a", "corp-vpn-c"]);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
}

#[tokio::test]
async fn cancel_across_restart_and_replay_keeps_same_domain_exclusion_without_false_disconnect() {
    let (agent, connect_started, release_connect) = RecordingAgent::gated_profile("corp-vpn-a");
    let harness = Harness::start_with_domains(agent.clone(), &DOMAINS).await;
    harness.save_profile("corp-vpn-a").await;
    harness.save_profile("corp-vpn-b").await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-a".to_string(), "a-cancel".to_string()),
        )
        .await
        .expect("profile A starts");
    tokio::time::timeout(EVENT_TIMEOUT, connect_started.notified())
        .await
        .expect("profile A reached the gated agent connect");
    expect_cancel_accepted(&connection_proxy, "a-cancel").await;

    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-while-cancelling").await;
    accept_connect_replay(&profile_proxy, "corp-vpn-a", "a-cancel").await;
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a"]);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());

    release_connect.notify_one();
    wait_lifecycle_complete(&harness, "a-cancel").await;
    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let state = dict_text(&event, "state");
        assert_ne!(state, "Disconnected", "late success must not emit a false terminal event");
        assert!(dict_text_opt(&event, "reason").is_none());
        collected.push(state);
        if dict_text(&event, "state") == "StartingProvider" {
            break;
        }
    }
    assert_eq!(
        collected.first().map(String::as_str),
        Some("Validating"),
        "cancelled A lifecycle events remain observable without a false terminal"
    );
    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-a").await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    let (status, error, payload) = operation_row(&harness, "a-cancel");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(payload["cancellation"], "requested");
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a"]);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-after-release").await;

    drop(events);
    drop(profile_proxy);
    drop(connection_proxy);
    let harness = harness.restart_with(agent, &DOMAINS).await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    let (status, error, payload) = operation_row(&harness, "a-cancel");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(payload["cancellation"], "requested");
    assert_eq!(
        connect_ids(&harness),
        vec!["corp-vpn-a"],
        "restart must not execute the unresolved connect again"
    );
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());

    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-after-restart").await;
    expect_connect_conflict(&profile_proxy, "corp-vpn-a", "a-fresh-after-restart").await;
    expect_cancel_accepted(&connection_proxy, "a-cancel").await;
    accept_connect_replay(&profile_proxy, "corp-vpn-a", "a-cancel").await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    let dispatches = connect_ids(&harness);
    assert_eq!(dispatches, vec!["corp-vpn-a"]);
    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-fresh-after-replay").await;
    assert_eq!(connect_ids(&harness), dispatches);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
}

#[tokio::test]
async fn uncertain_reply_across_restart_and_replay_keeps_same_domain_exclusion() {
    let agent = RecordingAgent::transport_failing_connect();
    let domains = [DOMAINS[0], DOMAINS[1]];
    let harness = Harness::start_with_domains(agent.clone(), &domains).await;
    harness.save_profile("corp-vpn-a").await;
    harness.save_profile("corp-vpn-b").await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-a".to_string(), "a-uncertain".to_string()),
        )
        .await
        .expect("profile A starts");
    wait_lifecycle_complete(&harness, "a-uncertain").await;
    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let state = dict_text(&event, "state");
        assert_ne!(state, "Disconnected", "uncertain reply must not emit a false terminal");
        assert!(dict_text_opt(&event, "reason").is_none());
        collected.push(state);
        if dict_text(&event, "state") == "StartingProvider" {
            break;
        }
    }
    assert_eq!(
        collected.first().map(String::as_str),
        Some("Validating"),
        "uncertain lifecycle events remain observable without a false terminal"
    );
    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-a").await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    let (status, error, payload) = operation_row(&harness, "a-uncertain");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a"]);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-uncertain").await;

    drop(events);
    drop(profile_proxy);
    drop(connection_proxy);
    let harness = harness.restart_with(agent, &domains).await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    let (status, error, payload) = operation_row(&harness, "a-uncertain");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-after-restart").await;
    expect_connect_conflict(&profile_proxy, "corp-vpn-a", "a-fresh-after-restart").await;
    accept_connect_replay(&profile_proxy, "corp-vpn-a", "a-uncertain").await;
    expect_connection_state(&connection_proxy, "corp-vpn-a", "StartingProvider").await;
    let dispatches = connect_ids(&harness);
    assert_eq!(
        dispatches,
        vec!["corp-vpn-a"],
        "restart and replay must not execute the uncertain connect again"
    );
    expect_connect_conflict(&profile_proxy, "corp-vpn-b", "b-fresh-after-replay").await;
    assert_eq!(connect_ids(&harness), dispatches);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
}

#[tokio::test]
async fn proven_pre_initiation_refusal_allows_same_domain_alias_to_recover() {
    let agent = RecordingAgent::failing_connect_code("not_found");
    let domains = [DOMAINS[0], DOMAINS[1]];
    let harness = Harness::start_with_domains(agent.clone(), &domains).await;
    harness.save_profile("corp-vpn-a").await;
    harness.save_profile("corp-vpn-b").await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-a".to_string(), "a-refusal".to_string()),
        )
        .await
        .expect("profile A starts");
    wait_lifecycle_complete(&harness, "a-refusal").await;
    let terminal = loop {
        let event = next_state_event(&mut events).await;
        if dict_text(&event, "state") == "Disconnected" {
            break event;
        }
    };
    assert_eq!(dict_text_opt(&terminal, "reason").as_deref(), Some("failed"));
    assert_eq!(
        dict_text_opt(&terminal, "error").as_deref(),
        Some("org.niti.error.NotFound")
    );
    expect_connection_state(&connection_proxy, "corp-vpn-a", "Disconnected").await;
    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-a").await;
    let (status, error, payload) = operation_row(&harness, "a-refusal");
    assert_eq!(status, "completed");
    assert_eq!(error.as_deref(), Some("failed"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a"]);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());

    agent.clear_connect_reply();
    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-b".to_string(), "b-recovered".to_string()),
        )
        .await
        .expect("same-domain alias can connect after proven pre-initiation refusal");
    wait_lifecycle_complete(&harness, "b-recovered").await;
    expect_connection_state(&connection_proxy, "corp-vpn-b", "Connected").await;
    assert_eq!(connect_ids(&harness), vec!["corp-vpn-a", "corp-vpn-b"]);
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
}
