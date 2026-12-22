use super::*;

fn named_profile_dict(id: &str, name: &str) -> Dictionary {
    let mut profile = make_test_profile(id);
    profile.name = name.to_string();
    niti_daemon::api::profile_to_dict(profile)
}

async fn save_call(
    proxy: &zbus::Proxy<'_>,
    profile: Dictionary,
    operation: &str,
) -> zbus::Result<zbus::Message> {
    proxy
        .call_method("SaveProfile", &(profile, operation.to_string()))
        .await
}

async fn delete_call(
    proxy: &zbus::Proxy<'_>,
    profile_id: &str,
    operation: &str,
) -> zbus::Result<zbus::Message> {
    proxy
        .call_method(
            "DeleteProfile",
            &(profile_id.to_string(), operation.to_string()),
        )
        .await
}

fn expect_conflict(
    result: zbus::Result<zbus::Message>,
    expected_detail: Option<&str>,
    context: &str,
) {
    match result {
        Err(zbus::Error::MethodError(name, detail, _)) => {
            assert_eq!(name.as_str(), "org.niti.error.Conflict", "{context}");
            assert_eq!(
                detail.as_deref().unwrap_or(""),
                expected_detail.unwrap_or(""),
                "{context}: Conflict detail must carry only the expected live token or be empty"
            );
        }
        Err(other) => panic!("{context}: unexpected error {other:?}"),
        Ok(_) => panic!("{context}: must be refused"),
    }
}

fn expect_operation(result: zbus::Result<zbus::Message>, operation: &str, context: &str) {
    let message = result.unwrap_or_else(|error| panic!("{context}: {error:?}"));
    let reply: Dictionary = message.body().deserialize().unwrap();
    assert_eq!(dict_text(&reply, "operation_id"), operation, "{context}");
}

#[tokio::test]
async fn save_rejects_unreadable_previous_profile_before_agent_call() {
    let harness = Harness::start(RecordingAgent::plain()).await;
    harness.save_profile("corp-vpn").await;
    let db = rusqlite::Connection::open(harness.state_dir.path().join("state.sqlite3")).unwrap();
    assert_eq!(
        db.execute("UPDATE profiles SET cert_id = 'invalid' WHERE id = 'corp-vpn'", [])
            .unwrap(),
        1
    );
    let before = harness.agent.calls_of("vpn", "save").len();
    let proxy = harness.profile_proxy().await;
    let result = save_call(&proxy, named_profile_dict("corp-vpn", "New"), "replace").await;
    assert_eq!(harness.agent.calls_of("vpn", "save").len(), before);
    assert!(harness.agent.calls_of("vpn", "delete").is_empty());
    assert!(matches!(result, Err(zbus::Error::MethodError(name, _, _))
        if name.as_str() == "org.niti.error.Failed"));
}

#[tokio::test]
async fn fresh_profile_mutations_conflict_during_running_connect_and_unrelated_edits_work() {
    let (agent, connect_started, release_connect) = RecordingAgent::gated_profile("corp-vpn-run");
    let harness = Harness::start(agent.clone()).await;
    harness.save_profile("corp-vpn-run").await;
    harness.save_profile("unrelated-vpn").await;
    let profile_proxy = harness.profile_proxy().await;

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-run".to_string(), "run-op".to_string()),
        )
        .await
        .expect("running connect starts");
    tokio::time::timeout(EVENT_TIMEOUT, connect_started.notified())
        .await
        .expect("connect reached the gated agent");

    let before_event = harness.api.latest_event_id().await.unwrap();
    let before_connection = connection_row(&harness, "corp-vpn-run");
    let before_operation = operation_row(&harness, "run-op");
    let saves_before = agent.calls_of("vpn", "save").len();
    let deletes_before = agent.calls_of("vpn", "delete").len();
    assert_eq!(saves_before, 0);
    assert_eq!(deletes_before, 0);

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("corp-vpn-run", "Refused Save"),
            "save-during-run",
        )
        .await,
        Some("run-op"),
        "SaveProfile during running connect",
    );
    assert_eq!(agent.calls_of("vpn", "save").len(), saves_before);
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event);
    assert_eq!(
        harness
            .api
            .get_profile(&ProfileId::new("corp-vpn-run".to_string()).unwrap())
            .await
            .unwrap()
            .name,
        "corp-vpn-run"
    );
    assert_eq!(connection_row(&harness, "corp-vpn-run"), before_connection);
    assert_eq!(operation_row(&harness, "run-op"), before_operation);

    expect_conflict(
        delete_call(&profile_proxy, "corp-vpn-run", "delete-during-run").await,
        Some("run-op"),
        "DeleteProfile during running connect",
    );
    assert_eq!(agent.calls_of("vpn", "delete").len(), deletes_before);
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event);
    assert!(harness
        .api
        .get_profile(&ProfileId::new("corp-vpn-run".to_string()).unwrap())
        .await
        .is_ok());
    assert_eq!(connection_row(&harness, "corp-vpn-run"), before_connection);
    assert_eq!(operation_row(&harness, "run-op"), before_operation);

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("corp-vpn-run", "Live Token Save"),
            "run-op",
        )
        .await,
        Some("run-op"),
        "SaveProfile reusing the live connect token",
    );
    expect_conflict(
        delete_call(&profile_proxy, "corp-vpn-run", "run-op").await,
        Some("run-op"),
        "DeleteProfile reusing the live connect token",
    );
    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("corp-vpn-run", "Absent Token Save"),
            "",
        )
        .await,
        None,
        "SaveProfile without a caller token",
    );
    expect_conflict(
        delete_call(&profile_proxy, "corp-vpn-run", "").await,
        None,
        "DeleteProfile without a caller token",
    );
    assert_eq!(agent.calls_of("vpn", "save").len(), saves_before);
    assert_eq!(agent.calls_of("vpn", "delete").len(), deletes_before);
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event);
    assert_eq!(connection_row(&harness, "corp-vpn-run"), before_connection);
    assert_eq!(operation_row(&harness, "run-op"), before_operation);

    expect_operation(
        save_call(
            &profile_proxy,
            named_profile_dict("unrelated-vpn", "Updated Unrelated"),
            "save-unrelated",
        )
        .await,
        "save-unrelated",
        "unrelated SaveProfile during running connect",
    );
    assert_eq!(agent.calls_of("vpn", "save").len(), saves_before + 1);
    assert_eq!(
        harness
            .api
            .get_profile(&ProfileId::new("unrelated-vpn".to_string()).unwrap())
            .await
            .unwrap()
            .name,
        "Updated Unrelated"
    );
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event + 1);

    expect_operation(
        delete_call(&profile_proxy, "unrelated-vpn", "delete-unrelated").await,
        "delete-unrelated",
        "unrelated DeleteProfile during running connect",
    );
    assert_eq!(agent.calls_of("vpn", "delete").len(), deletes_before + 1);
    assert!(matches!(
        harness
            .api
            .get_profile(&ProfileId::new("unrelated-vpn".to_string()).unwrap())
            .await,
        Err(niti_core::ApiError::NotFound)
    ));
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event + 2);

    release_connect.notify_one();
    wait_lifecycle_complete(&harness, "run-op").await;
    assert_eq!(
        harness.api.get_connection_state("corp-vpn-run").await.unwrap(),
        ConnectionState::Connected
    );
    let after_connect_event = harness.api.latest_event_id().await.unwrap();

    expect_operation(
        save_call(
            &profile_proxy,
            named_profile_dict("corp-vpn-run", "Post Refusal Edit"),
            "save-after-run",
        )
        .await,
        "save-after-run",
        "fresh SaveProfile after the connect completed",
    );
    assert_eq!(agent.calls_of("vpn", "save").len(), saves_before + 2);
    assert_eq!(
        harness
            .api
            .get_profile(&ProfileId::new("corp-vpn-run".to_string()).unwrap())
            .await
            .unwrap()
            .name,
        "Post Refusal Edit"
    );
    assert_eq!(
        harness.api.latest_event_id().await.unwrap(),
        after_connect_event + 1
    );
}

#[tokio::test]
async fn alias_connect_cancellation_and_restart_block_fresh_profile_mutations() {
    let (agent, connect_started, release_connect) = RecordingAgent::gated();
    let harness = Harness::start(agent.clone()).await;
    harness.save_profile("alias-profile").await;
    harness
        .bind_link(&ProfileId::new("alias-profile".to_string()).unwrap())
        .await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;

    connection_proxy
        .call_method("ConnectLink", &("wlan0".to_string(), "alias-op".to_string()))
        .await
        .expect("alias ConnectLink starts");
    tokio::time::timeout(EVENT_TIMEOUT, connect_started.notified())
        .await
        .expect("alias connect reached the gated agent");

    let before_event = harness.api.latest_event_id().await.unwrap();
    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("alias-profile", "Running Alias Save"),
            "save-alias-running",
        )
        .await,
        Some("alias-op"),
        "SaveProfile during running alias connect",
    );
    expect_conflict(
        delete_call(&profile_proxy, "alias-profile", "delete-alias-running").await,
        Some("alias-op"),
        "DeleteProfile during running alias connect",
    );
    assert!(agent.calls_of("vpn", "save").is_empty());
    assert!(agent.calls_of("vpn", "delete").is_empty());
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event);
    assert_eq!(
        harness
            .api
            .get_profile(&ProfileId::new("alias-profile".to_string()).unwrap())
            .await
            .unwrap()
            .name,
        "alias-profile"
    );

    // Exact completed SaveProfile replay is a no-op even while the connect runs.
    expect_operation(
        save_call(
            &profile_proxy,
            named_profile_dict("alias-profile", "alias-profile"),
            "save-alias-profile",
        )
        .await,
        "save-alias-profile",
        "completed SaveProfile replay while alias connect runs",
    );
    assert!(agent.calls_of("vpn", "save").is_empty());
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event);

    let cancel: Dictionary = connection_proxy
        .call_method("CancelOperation", &("alias-op".to_string(),))
        .await
        .expect("cancel accepted")
        .body()
        .deserialize()
        .unwrap();
    assert!(dict_bool(&cancel, "accepted"));
    let (status, error, payload) = operation_row(&harness, "alias-op");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(payload["cancellation"], "requested");
    let after_cancel_event = harness.api.latest_event_id().await.unwrap();
    let after_cancel_connection = connection_row(&harness, "wlan0");
    assert_eq!(after_cancel_connection.0, "StartingProvider");

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("alias-profile", "After Cancel Save"),
            "save-after-cancel",
        )
        .await,
        Some("alias-op"),
        "SaveProfile after cancelled dispatch",
    );
    expect_conflict(
        delete_call(&profile_proxy, "alias-profile", "delete-after-cancel").await,
        Some("alias-op"),
        "DeleteProfile after cancelled dispatch",
    );
    assert!(agent.calls_of("vpn", "save").is_empty());
    assert!(agent.calls_of("vpn", "delete").is_empty());
    assert_eq!(harness.api.latest_event_id().await.unwrap(), after_cancel_event);
    assert_eq!(connection_row(&harness, "wlan0"), after_cancel_connection);
    assert_eq!(operation_row(&harness, "alias-op").1.as_deref(), Some("cleanup_pending"));

    release_connect.notify_one();
    wait_lifecycle_complete(&harness, "alias-op").await;
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    assert!(agent.calls_of("vpn", "disconnect").is_empty());

    drop(profile_proxy);
    drop(connection_proxy);
    let harness = harness.restart_with(agent.clone(), &[]).await;
    let profile_proxy = harness.profile_proxy().await;
    let before_restart_event = harness.api.latest_event_id().await.unwrap();
    let before_restart_connection = connection_row(&harness, "wlan0");
    let before_restart_operation = operation_row(&harness, "alias-op");

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("alias-profile", "After Restart Save"),
            "save-after-restart",
        )
        .await,
        Some("alias-op"),
        "SaveProfile after restart with unresolved connect",
    );
    expect_conflict(
        delete_call(&profile_proxy, "alias-profile", "delete-after-restart").await,
        Some("alias-op"),
        "DeleteProfile after restart with unresolved connect",
    );
    assert!(agent.calls_of("vpn", "save").is_empty());
    assert!(agent.calls_of("vpn", "delete").is_empty());
    assert_eq!(
        harness.api.latest_event_id().await.unwrap(),
        before_restart_event
    );
    assert_eq!(connection_row(&harness, "wlan0"), before_restart_connection);
    assert_eq!(
        operation_row(&harness, "alias-op"),
        before_restart_operation
    );
    assert!(harness
        .api
        .get_profile(&ProfileId::new("alias-profile".to_string()).unwrap())
        .await
        .is_ok());
}

#[tokio::test]
async fn uncertain_alias_connect_and_restart_block_fresh_profile_mutations() {
    let agent = RecordingAgent::transport_failing_connect();
    let harness = Harness::start(agent.clone()).await;
    harness.save_profile("uncertain-profile").await;
    harness
        .bind_link(&ProfileId::new("uncertain-profile".to_string()).unwrap())
        .await;
    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;

    connection_proxy
        .call_method(
            "ConnectLink",
            &("wlan0".to_string(), "uncertain-op".to_string()),
        )
        .await
        .expect("uncertain ConnectLink starts");
    wait_lifecycle_complete(&harness, "uncertain-op").await;
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let before_event = harness.api.latest_event_id().await.unwrap();
    let before_connection = connection_row(&harness, "wlan0");
    let before_operation = operation_row(&harness, "uncertain-op");
    assert_eq!(before_operation.0, "running");
    assert_eq!(before_operation.1.as_deref(), Some("cleanup_pending"));
    assert!(agent.calls_of("vpn", "disconnect").is_empty());

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("uncertain-profile", "Uncertain Save"),
            "save-uncertain",
        )
        .await,
        Some("uncertain-op"),
        "SaveProfile during uncertain reply",
    );
    expect_conflict(
        delete_call(&profile_proxy, "uncertain-profile", "delete-uncertain").await,
        Some("uncertain-op"),
        "DeleteProfile during uncertain reply",
    );
    assert!(agent.calls_of("vpn", "save").is_empty());
    assert!(agent.calls_of("vpn", "delete").is_empty());
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event);
    assert_eq!(connection_row(&harness, "wlan0"), before_connection);
    assert_eq!(operation_row(&harness, "uncertain-op"), before_operation);

    drop(profile_proxy);
    drop(connection_proxy);
    let harness = harness.restart_with(agent.clone(), &[]).await;
    let profile_proxy = harness.profile_proxy().await;
    let before_restart_event = harness.api.latest_event_id().await.unwrap();
    let before_restart_connection = connection_row(&harness, "wlan0");
    let before_restart_operation = operation_row(&harness, "uncertain-op");
    assert_eq!(before_restart_connection.0, "StartingProvider");
    assert_eq!(before_restart_operation.0, "running");
    assert_eq!(
        before_restart_operation.1.as_deref(),
        Some("cleanup_pending")
    );

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("uncertain-profile", "Restart Save"),
            "save-uncertain-restart",
        )
        .await,
        Some("uncertain-op"),
        "SaveProfile after restarted uncertain reply",
    );
    expect_conflict(
        delete_call(&profile_proxy, "uncertain-profile", "delete-uncertain-restart").await,
        Some("uncertain-op"),
        "DeleteProfile after restarted uncertain reply",
    );
    assert!(agent.calls_of("vpn", "save").is_empty());
    assert!(agent.calls_of("vpn", "delete").is_empty());
    assert_eq!(
        harness.api.latest_event_id().await.unwrap(),
        before_restart_event
    );
    assert_eq!(
        connection_row(&harness, "wlan0"),
        before_restart_connection
    );
    assert_eq!(
        operation_row(&harness, "uncertain-op"),
        before_restart_operation
    );
    assert!(harness
        .api
        .get_profile(&ProfileId::new("uncertain-profile".to_string()).unwrap())
        .await
        .is_ok());
}

#[tokio::test]
async fn completed_profile_mutation_replay_skips_agent_and_mismatches_conflict_first() {
    let harness = Harness::start(RecordingAgent::plain()).await;
    harness.save_profile("other-profile").await;
    let profile_proxy = harness.profile_proxy().await;
    let original = named_profile_dict("replay-profile", "Replay Profile");
    expect_operation(
        save_call(&profile_proxy, original.clone(), "save-once").await,
        "save-once",
        "initial SaveProfile",
    );
    assert_eq!(harness.agent.calls_of("vpn", "save").len(), 1);
    let after_save_event = harness.api.latest_event_id().await.unwrap();

    expect_operation(
        save_call(&profile_proxy, original.clone(), "save-once").await,
        "save-once",
        "exact completed SaveProfile replay",
    );
    assert_eq!(
        harness.agent.calls_of("vpn", "save").len(),
        1,
        "completed replay must not redispatch vpn save"
    );
    assert_eq!(harness.api.latest_event_id().await.unwrap(), after_save_event);

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("replay-profile", "Changed Payload"),
            "save-once",
        )
        .await,
        Some("save-once"),
        "same SaveProfile token with changed payload",
    );
    assert_eq!(harness.agent.calls_of("vpn", "save").len(), 1);
    assert_eq!(harness.api.latest_event_id().await.unwrap(), after_save_event);
    assert_eq!(
        harness
            .api
            .get_profile(&ProfileId::new("replay-profile".to_string()).unwrap())
            .await
            .unwrap()
            .name,
        "Replay Profile"
    );

    expect_conflict(
        delete_call(&profile_proxy, "replay-profile", "save-once").await,
        Some("save-once"),
        "DeleteProfile with a SaveProfile token",
    );
    assert!(harness.agent.calls_of("vpn", "delete").is_empty());
    assert_eq!(harness.api.latest_event_id().await.unwrap(), after_save_event);

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("different-profile", "Different Target"),
            "save-once",
        )
        .await,
        Some("save-once"),
        "SaveProfile with a token owned by another target",
    );
    assert_eq!(harness.agent.calls_of("vpn", "save").len(), 1);
    assert!(matches!(
        harness
            .api
            .get_profile(&ProfileId::new("different-profile".to_string()).unwrap())
            .await,
        Err(niti_core::ApiError::NotFound)
    ));

    expect_operation(
        delete_call(&profile_proxy, "replay-profile", "delete-once").await,
        "delete-once",
        "initial DeleteProfile",
    );
    assert_eq!(harness.agent.calls_of("vpn", "delete").len(), 1);
    let after_delete_event = harness.api.latest_event_id().await.unwrap();
    assert_eq!(after_delete_event, after_save_event + 1);

    expect_operation(
        delete_call(&profile_proxy, "replay-profile", "delete-once").await,
        "delete-once",
        "exact completed DeleteProfile replay",
    );
    assert_eq!(
        harness.agent.calls_of("vpn", "delete").len(),
        1,
        "completed replay must not redispatch vpn delete"
    );
    assert_eq!(harness.api.latest_event_id().await.unwrap(), after_delete_event);

    expect_conflict(
        delete_call(&profile_proxy, "other-profile", "delete-once").await,
        Some("delete-once"),
        "DeleteProfile with a token owned by another target",
    );
    assert_eq!(harness.agent.calls_of("vpn", "delete").len(), 1);
    assert!(harness
        .api
        .get_profile(&ProfileId::new("other-profile".to_string()).unwrap())
        .await
        .is_ok());
    assert_eq!(harness.api.latest_event_id().await.unwrap(), after_delete_event);

    expect_conflict(
        save_call(
            &profile_proxy,
            named_profile_dict("replay-profile", "Saved With Delete Token"),
            "delete-once",
        )
        .await,
        Some("delete-once"),
        "SaveProfile with a DeleteProfile token",
    );
    assert_eq!(harness.agent.calls_of("vpn", "save").len(), 1);
    assert_eq!(harness.api.latest_event_id().await.unwrap(), after_delete_event);
}

#[tokio::test]
async fn concurrent_same_token_mutations_across_profiles_conflict_without_second_dispatch() {
    let (agent, save_started, release_save) = RecordingAgent::gated_save("primary-profile");
    let harness = Harness::start(agent.clone()).await;
    harness.save_profile("primary-profile").await;
    harness.save_profile("secondary-profile").await;
    let profile_proxy = harness.profile_proxy().await;
    let before_event = harness.api.latest_event_id().await.unwrap();

    let first_proxy = profile_proxy.clone();
    let first = tokio::spawn(async move {
        save_call(
            &first_proxy,
            named_profile_dict("primary-profile", "Primary Concurrent Save"),
            "shared-mutation",
        )
        .await
    });
    tokio::time::timeout(EVENT_TIMEOUT, save_started.notified())
        .await
        .expect("first same-token SaveProfile reached the gated agent");

    let mut second = Box::pin(save_call(
        &profile_proxy,
        named_profile_dict("secondary-profile", "Secondary Blocked Save"),
        "shared-mutation",
    ));
    let mut third = Box::pin(delete_call(
        &profile_proxy,
        "secondary-profile",
        "shared-mutation",
    ));
    assert!(
        futures::poll!(&mut second).is_pending(),
        "second same-token SaveProfile must wait while the first holds the token"
    );
    assert!(
        futures::poll!(&mut third).is_pending(),
        "same-token DeleteProfile must wait while the first holds the token"
    );
    assert_eq!(agent.calls_of("vpn", "save").len(), 1);
    assert!(agent.calls_of("vpn", "delete").is_empty());

    release_save.notify_one();
    expect_operation(
        first.await.unwrap(),
        "shared-mutation",
        "first same-token SaveProfile",
    );
    expect_conflict(
        second.await,
        Some("shared-mutation"),
        "concurrent same-token SaveProfile on another profile",
    );
    expect_conflict(
        third.await,
        Some("shared-mutation"),
        "concurrent same-token DeleteProfile on another profile",
    );

    assert_eq!(
        agent.calls_of("vpn", "save").len(),
        1,
        "same-token concurrent mutations must not dispatch a second agent save"
    );
    assert!(
        agent.calls_of("vpn", "delete").is_empty(),
        "same-token concurrent mutations must not dispatch an agent delete"
    );
    assert_eq!(
        harness
            .api
            .get_profile(&ProfileId::new("primary-profile".to_string()).unwrap())
            .await
            .unwrap()
            .name,
        "Primary Concurrent Save"
    );
    assert_eq!(
        harness
            .api
            .get_profile(&ProfileId::new("secondary-profile".to_string()).unwrap())
            .await
            .unwrap()
            .name,
        "secondary-profile"
    );
    assert_eq!(harness.api.latest_event_id().await.unwrap(), before_event + 1);
}
