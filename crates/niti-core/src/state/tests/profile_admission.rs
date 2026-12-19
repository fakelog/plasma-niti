use super::*;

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
