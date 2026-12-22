use super::super::vpn_observation::{VpnObservationOutcome, VpnObservedState};
use super::super::vpn_rollback::{
    VpnRollbackEvidence, VpnRollbackOutcome, VpnRollbackPhase, VpnRollbackRequest,
};
use super::*;

async fn rollback_manager(bindings: &[(&str, &str)]) -> (StateManager, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let manager = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        bindings,
    )
    .await
    .unwrap();
    (manager, dir)
}

async fn reopen_rollback_manager(
    dir: &tempfile::TempDir,
    bindings: &[(&str, &str)],
) -> StateManager {
    StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        bindings,
    )
    .await
    .unwrap()
}

async fn save_always_on(manager: &StateManager, id: &ProfileId) {
    save_test_profile(manager, id).await;
    let mut profile = manager.get_profile(id).await.unwrap();
    profile.always_on = true;
    manager
        .save_profile(&profile, &OperationId::new())
        .await
        .unwrap();
}

async fn claims(manager: &StateManager) -> Vec<(String, String, String)> {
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

async fn stopped_claim(
    manager: &StateManager,
    link: &str,
    profile: &ProfileId,
    domain: &str,
    operation: &OperationId,
) {
    save_always_on(manager, profile).await;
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
    manager
        .vpn_observation_set_activation(domain, "corp-activation")
        .await;
    let active = manager
        .vpn_observation_begin_check(domain)
        .await
        .unwrap()
        .result(VpnObservedState::Active, true);
    assert_eq!(
        manager.vpn_observation_apply(active).await,
        VpnObservationOutcome::Applied
    );
    assert!(manager
        .record_confirmed_external_vpn_stop(link, operation)
        .await
        .unwrap());
    manager
        .fixture_vpn_rollback_bind_domain(domain)
        .await
        .unwrap();
}

async fn ready_attempt(
    manager: &StateManager,
    link: &str,
    profile: &ProfileId,
    operation: &OperationId,
    phase: VpnRollbackPhase,
) -> VpnRollbackRequest {
    let saved = manager.get_profile(profile).await.unwrap();
    let configuration = serde_json::to_string(&saved).unwrap();
    manager
        .fixture_vpn_rollback_bind_profile(
            profile,
            &configuration,
            7,
            "network-baseline",
            "dns-baseline",
        )
        .await
        .unwrap();
    manager
        .fixture_vpn_rollback_begin_attempt(link, operation, phase)
        .await
        .unwrap()
}

async fn matching_evidence(
    manager: &StateManager,
    attempt: &VpnRollbackRequest,
    domain: &str,
) -> VpnRollbackEvidence {
    let continuity = manager.vpn_observation_continuity(domain).await.unwrap();
    VpnRollbackEvidence::matching(attempt, Some(continuity))
}

#[tokio::test]
async fn verified_after_stop_releases_only_matching_claim_and_preserves_suppression() {
    let bindings = [
        ("primary", "netns-corp"),
        ("alias", "netns-corp"),
        ("independent", "netns-other"),
    ];
    let (manager, dir) = rollback_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    let other = ProfileId::new("independent".to_owned()).unwrap();
    let operation = OperationId::from_string("corp-op".to_owned());
    stopped_claim(&manager, "tun0", &primary, "netns-corp", &operation).await;
    save_always_on(&manager, &other).await;
    let other_op = OperationId::from_string("other-op".to_owned());
    manager
        .start_connect("tun-other", &other, &other_op)
        .await
        .unwrap();
    manager
        .mark_vpn_connect_dispatched(&other_op)
        .await
        .unwrap();
    save_always_on(&manager, &alias).await;

    let attempt = ready_attempt(
        &manager,
        "tun0",
        &primary,
        &operation,
        VpnRollbackPhase::VerifyAfterStop,
    )
    .await;
    let verified = manager
        .fixture_vpn_rollback_verify(&matching_evidence(&manager, &attempt, "netns-corp").await)
        .await
        .unwrap();
    assert_eq!(verified.outcome, VpnRollbackOutcome::Verified);
    assert!(verified.claim_released);
    assert_eq!(
        claims(&manager).await,
        vec![(
            "netns-other".to_owned(),
            "independent".to_owned(),
            "other-op".to_owned()
        )]
    );
    let intent: (String, i64, String, String) = {
        let conn = manager.conn.lock().await;
        conn.query_row(
            "SELECT domain, generation, source, phase FROM vpn_domain_intents
             WHERE domain = 'netns-corp'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
    };
    assert_eq!(
        intent,
        (
            "netns-corp".to_owned(),
            1,
            "external_stop".to_owned(),
            "stopped".to_owned(),
        )
    );
    let replay = manager
        .fixture_vpn_rollback_verify(&matching_evidence(&manager, &attempt, "netns-corp").await)
        .await
        .unwrap();
    assert_eq!(replay.outcome, VpnRollbackOutcome::Unverified);
    assert!(!replay.claim_released);
    let input = crate::vpn_policy::PolicyInput {
        snapshot: crate::vpn_policy::TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: crate::vpn_policy::NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: crate::vpn_policy::AutoConnect::Allowed,
    };
    let alias_profile = manager.get_profile(&alias).await.unwrap();
    assert!(!manager
        .allows_always_on_start(&alias_profile, &input)
        .await
        .unwrap());
    drop(manager);

    let reopened = reopen_rollback_manager(&dir, &bindings).await;
    assert_eq!(
        claims(&reopened).await,
        vec![(
            "netns-other".to_owned(),
            "independent".to_owned(),
            "other-op".to_owned()
        )]
    );
    let alias_profile = reopened.get_profile(&alias).await.unwrap();
    assert!(!reopened
        .allows_always_on_start(&alias_profile, &input)
        .await
        .unwrap());
    super::vpn_resume::resume_after_verified_stop(&reopened, &primary, intent.1 as u64).await;
    let next = OperationId::from_string("after-external-stop".to_owned());
    let mut input = input;
    input.pre_start_verified = false;
    assert!(matches!(
        reopened.reserve_always_on_start("tun1", &alias_profile, &input, &next).await,
        Err(ApiError::Conflict)
    ));
    input.pre_start_verified = true;
    reopened.reserve_always_on_start("tun1", &alias_profile, &input, &next).await.unwrap();
    assert!(!reopened.allows_always_on_start(&alias_profile, &input).await.unwrap());
}

#[tokio::test]
async fn incomplete_or_stale_evidence_fails_closed_without_release() {
    let bindings = [("primary", "netns-corp")];
    let (manager, _dir) = rollback_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let operation = OperationId::from_string("corp-op".to_owned());
    stopped_claim(&manager, "tun0", &primary, "netns-corp", &operation).await;
    let expected_claim = vec![(
        "netns-corp".to_owned(),
        "primary".to_owned(),
        "corp-op".to_owned(),
    )];

    for mutation in [
        |evidence: &mut VpnRollbackEvidence| evidence.continuous_observation = None,
        |evidence: &mut VpnRollbackEvidence| evidence.unit_invocation += 1,
        |evidence: &mut VpnRollbackEvidence| evidence.cgroup.push_str("-stale"),
        |evidence: &mut VpnRollbackEvidence| evidence.vici_binding.push_str("-stale"),
        |evidence: &mut VpnRollbackEvidence| evidence.configuration.push_str("-stale"),
        |evidence: &mut VpnRollbackEvidence| evidence.namespace_generation += 1,
        |evidence: &mut VpnRollbackEvidence| evidence.process_terminated = false,
        |evidence: &mut VpnRollbackEvidence| evidence.socket_closed = false,
        |evidence: &mut VpnRollbackEvidence| evidence.xfrm_sa_count = None,
        |evidence: &mut VpnRollbackEvidence| evidence.xfrm_policy_counters = None,
        |evidence: &mut VpnRollbackEvidence| evidence.network_state.push_str("-drift"),
        |evidence: &mut VpnRollbackEvidence| evidence.dns_state.push_str("-drift"),
        |evidence: &mut VpnRollbackEvidence| evidence.protection_continuous = false,
        |evidence: &mut VpnRollbackEvidence| evidence.protection_generation += 1,
        |evidence: &mut VpnRollbackEvidence| evidence.protection_held = false,
        |evidence: &mut VpnRollbackEvidence| {
            evidence.activation_id = "other-activation".to_owned()
        },
        |evidence: &mut VpnRollbackEvidence| {
            evidence.operation_id = OperationId::from_string("stale-op".to_owned())
        },
    ] {
        let attempt = ready_attempt(
            &manager,
            "tun0",
            &primary,
            &operation,
            VpnRollbackPhase::VerifyAfterStop,
        )
        .await;
        let mut evidence = matching_evidence(&manager, &attempt, "netns-corp").await;
        mutation(&mut evidence);
        let result = manager.fixture_vpn_rollback_verify(&evidence).await.unwrap();
        assert_eq!(result.outcome, VpnRollbackOutcome::Unverified);
        assert!(!result.claim_released);
        assert_eq!(claims(&manager).await, expected_claim);
    }

    let attempt = ready_attempt(
        &manager,
        "tun0",
        &primary,
        &operation,
        VpnRollbackPhase::VerifyBeforeStart,
    )
    .await;
    let result = manager
        .fixture_vpn_rollback_verify(&matching_evidence(&manager, &attempt, "netns-corp").await)
        .await
        .unwrap();
    assert_eq!(result.outcome, VpnRollbackOutcome::Unverified);
    assert_eq!(claims(&manager).await, expected_claim);

    let attempt = ready_attempt(
        &manager,
        "tun0",
        &primary,
        &operation,
        VpnRollbackPhase::VerifyAfterStop,
    )
    .await;
    let mut stale_attempt = matching_evidence(&manager, &attempt, "netns-corp").await;
    stale_attempt.attempt_id = "stale-attempt".to_owned();
    let result = manager.fixture_vpn_rollback_verify(&stale_attempt).await.unwrap();
    assert_eq!(result.outcome, VpnRollbackOutcome::Unverified);
    assert!(!result.claim_released);
    assert_eq!(claims(&manager).await, expected_claim);
}

#[tokio::test]
async fn residual_evidence_reports_residual_and_keeps_claim() {
    let bindings = [("primary", "netns-corp")];
    let (manager, _dir) = rollback_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let operation = OperationId::from_string("corp-op".to_owned());
    stopped_claim(&manager, "tun0", &primary, "netns-corp", &operation).await;
    let expected_claim = vec![(
        "netns-corp".to_owned(),
        "primary".to_owned(),
        "corp-op".to_owned(),
    )];

    for mutation in [
        |evidence: &mut VpnRollbackEvidence| evidence.xfrm_sa_count = Some(1),
        |evidence: &mut VpnRollbackEvidence| {
            let mut counters = [0; 6];
            counters[3] = 1;
            evidence.xfrm_policy_counters = Some(counters);
        },
        |evidence: &mut VpnRollbackEvidence| evidence.external_socket_holder = true,
        |evidence: &mut VpnRollbackEvidence| evidence.protection_bypass = true,
    ] {
        let attempt = ready_attempt(
            &manager,
            "tun0",
            &primary,
            &operation,
            VpnRollbackPhase::VerifyAfterStop,
        )
        .await;
        let mut evidence = matching_evidence(&manager, &attempt, "netns-corp").await;
        mutation(&mut evidence);
        let result = manager.fixture_vpn_rollback_verify(&evidence).await.unwrap();
        assert_eq!(result.outcome, VpnRollbackOutcome::Residual);
        assert!(!result.claim_released);
        assert_eq!(claims(&manager).await, expected_claim);
    }
}

#[tokio::test]
async fn observation_loss_resubscribe_and_reopen_cannot_reconstitute_stop_continuity() {
    let bindings = [("primary", "netns-corp")];
    let (manager, dir) = rollback_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let operation = OperationId::from_string("corp-op".to_owned());
    stopped_claim(&manager, "tun0", &primary, "netns-corp", &operation).await;
    let expected_claim = vec![(
        "netns-corp".to_owned(),
        "primary".to_owned(),
        "corp-op".to_owned(),
    )];

    let attempt = ready_attempt(
        &manager,
        "tun0",
        &primary,
        &operation,
        VpnRollbackPhase::VerifyAfterStop,
    )
    .await;
    assert!(manager.vpn_observation_loss("netns-corp").await);
    let result = manager
        .fixture_vpn_rollback_verify(&matching_evidence(&manager, &attempt, "netns-corp").await)
        .await
        .unwrap();
    assert_eq!(result.outcome, VpnRollbackOutcome::Unverified);
    assert!(!result.claim_released);
    assert_eq!(claims(&manager).await, expected_claim);
    assert!(manager
        .fixture_vpn_rollback_begin_attempt(
            "tun0",
            &operation,
            VpnRollbackPhase::VerifyAfterStop,
        )
        .await
        .is_err());

    assert!(manager.vpn_observation_resubscribe("netns-corp").await);
    manager
        .vpn_observation_set_activation("netns-corp", "corp-activation")
        .await;
    let observed = manager
        .vpn_observation_begin_check("netns-corp")
        .await
        .unwrap()
        .result(VpnObservedState::Inactive, true);
    assert_eq!(
        manager.vpn_observation_apply(observed).await,
        VpnObservationOutcome::Applied
    );
    assert!(manager
        .fixture_vpn_rollback_begin_attempt(
            "tun0",
            &operation,
            VpnRollbackPhase::VerifyAfterStop,
        )
        .await
        .is_err());
    assert_eq!(claims(&manager).await, expected_claim);
    drop(manager);

    let manager = reopen_rollback_manager(&dir, &bindings).await;
    manager
        .vpn_observation_set_activation("netns-corp", "corp-activation")
        .await;
    let observed = manager
        .vpn_observation_begin_check("netns-corp")
        .await
        .unwrap()
        .result(VpnObservedState::Inactive, true);
    assert_eq!(
        manager.vpn_observation_apply(observed).await,
        VpnObservationOutcome::Applied
    );
    assert!(manager
        .fixture_vpn_rollback_begin_attempt(
            "tun0",
            &operation,
            VpnRollbackPhase::VerifyAfterStop,
        )
        .await
        .is_err());
    let continuity = manager
        .vpn_observation_continuity("netns-corp")
        .await
        .unwrap();
    let forged = manager
        .fixture_vpn_rollback_verify(&VpnRollbackEvidence::matching(&attempt, Some(continuity)))
        .await
        .unwrap();
    assert_eq!(forged.outcome, VpnRollbackOutcome::Unverified);
    assert!(!forged.claim_released);
    assert_eq!(claims(&manager).await, expected_claim);
}

#[tokio::test]
async fn noncurrent_attempt_cannot_release_claim() {
    let bindings = [("primary", "netns-corp")];
    let (manager, _dir) = rollback_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let operation = OperationId::from_string("corp-op".to_owned());
    stopped_claim(&manager, "tun0", &primary, "netns-corp", &operation).await;
    let expected_claim = vec![(
        "netns-corp".to_owned(),
        "primary".to_owned(),
        "corp-op".to_owned(),
    )];

    let attempt = ready_attempt(
        &manager,
        "tun0",
        &primary,
        &operation,
        VpnRollbackPhase::VerifyAfterStop,
    )
    .await;
    manager
        .fixture_vpn_rollback_set_current(&attempt.attempt_id, false)
        .await
        .unwrap();
    let stale = manager
        .fixture_vpn_rollback_verify(&matching_evidence(&manager, &attempt, "netns-corp").await)
        .await
        .unwrap();
    assert_eq!(stale.outcome, VpnRollbackOutcome::Unverified);
    assert!(!stale.claim_released);
    assert_eq!(claims(&manager).await, expected_claim);
}

#[tokio::test]
async fn fixture_stop_proof_and_intent_commit_atomically() {
    for (case, trigger) in [
        (
            "proof",
            "CREATE TRIGGER reject_rollback_stop
             BEFORE INSERT ON vpn_fixture_rollback_stops
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        ),
        (
            "intent",
            "CREATE TRIGGER reject_rollback_stop
             BEFORE INSERT ON vpn_domain_intents
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        ),
    ] {
        let bindings = [("primary", "netns-corp")];
        let (manager, _dir) = rollback_manager(&bindings).await;
        let primary = ProfileId::new("primary".to_owned()).unwrap();
        save_always_on(&manager, &primary).await;
        let operation = OperationId::from_string("corp-op".to_owned());
        manager.start_connect("tun0", &primary, &operation).await.unwrap();
        for state in [
            ConnectionState::PreparingCredentials,
            ConnectionState::StartingProvider,
        ] {
            manager.advance_state("tun0", state, &operation).await.unwrap();
        }
        manager
            .mark_vpn_connect_dispatched(&operation)
            .await
            .unwrap();
        for state in [
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
            ConnectionState::Connected,
        ] {
            manager.advance_state("tun0", state, &operation).await.unwrap();
        }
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
            .fixture_vpn_rollback_bind_domain("netns-corp")
            .await
            .unwrap();
        let saved = manager.get_profile(&primary).await.unwrap();
        let configuration = serde_json::to_string(&saved).unwrap();
        manager
            .fixture_vpn_rollback_bind_profile(
                &primary,
                &configuration,
                7,
                "network-baseline",
                "dns-baseline",
            )
            .await
            .unwrap();

        manager
            .conn
            .lock()
            .await
            .execute_batch(trigger)
            .unwrap();
        assert_eq!(
            manager
                .record_confirmed_external_vpn_stop("tun0", &operation)
                .await
                .unwrap_err(),
            ApiError::Failed,
            "{case}"
        );
        {
            let conn = manager.conn.lock().await;
            let intents: i64 = conn
                .query_row("SELECT COUNT(*) FROM vpn_domain_intents", [], |row| row.get(0))
                .unwrap();
            let stops: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM vpn_fixture_rollback_stops",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!((intents, stops), (0, 0), "{case}");
        }
        assert_ne!(
            manager
                .vpn_observation_snapshot("netns-corp")
                .await
                .unwrap()
                .state,
            VpnObservedState::Active,
            "{case}"
        );
        manager
            .conn
            .lock()
            .await
            .execute("DROP TRIGGER reject_rollback_stop", [])
            .unwrap();
        assert_eq!(
            manager
                .record_confirmed_external_vpn_stop("tun0", &operation)
                .await
                .unwrap_err(),
            ApiError::ServiceUnavailable,
            "{case}: retry without a durable stop proof must fail closed"
        );
        {
            let conn = manager.conn.lock().await;
            let stops: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM vpn_fixture_rollback_stops",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(stops, 0, "{case}");
        }
        assert!(manager
            .fixture_vpn_rollback_begin_attempt(
                "tun0",
                &operation,
                VpnRollbackPhase::VerifyAfterStop,
            )
            .await
            .is_err());
    }
}
