use super::super::vpn_observation::{
    VpnNetworkEligibility, VpnNetworkRevocationDecision, VpnObservationModel,
    VpnObservationOutcome, VpnObservedState, VpnSaEvidence,
};
use super::super::vpn_user_session::DeviceTunnelAuthorization;
use super::*;
use crate::vpn_policy::NetworkAccess;

async fn reauth_manager(bindings: &[(&str, &str)]) -> (StateManager, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let manager = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        bindings,
    )
    .await
    .unwrap();
    (manager, dir)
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

fn sa(
    engine: &str,
    configuration: &str,
    activation: &str,
    name: &str,
    unique_id: u64,
    replaces: Option<u64>,
) -> VpnSaEvidence {
    VpnSaEvidence {
        engine_instance: engine.to_owned(),
        configuration: configuration.to_owned(),
        activation_id: activation.to_owned(),
        sa_name: name.to_owned(),
        unique_id,
        replaces_unique_id: replaces,
    }
}

async fn fresh_network(manager: &StateManager, domain: &str) -> VpnNetworkEligibility {
    fresh_network_for_grant(manager, domain, "grant-a").await
}

async fn fresh_network_for_grant(
    manager: &StateManager,
    domain: &str,
    grant_id: &str,
) -> VpnNetworkEligibility {
    let continuity = manager.vpn_observation_continuity(domain).await.unwrap();
    VpnNetworkEligibility {
        domain: domain.to_owned(),
        grant_id: grant_id.to_owned(),
        session: continuity.session,
        instance: continuity.instance,
        unit_invocation: continuity.unit_invocation,
        access: NetworkAccess::Granted,
    }
}

async fn verify_current(
    manager: &StateManager,
    domain: &str,
    predecessor: &VpnSaEvidence,
    successors: &[VpnSaEvidence],
) -> VpnObservationOutcome {
    let check = manager.vpn_observation_begin_check(domain).await.unwrap();
    let network = fresh_network(manager, domain).await;
    manager
        .fixture_vpn_engine_reauth_verify(domain, &check, predecessor, successors, &network)
        .await
}

#[tokio::test]
async fn always_on_reauth_requires_independent_successor_and_rejects_stale_or_ambiguous_evidence() {
    let (manager, _dir) = reauth_manager(&[("always-on", "netns-a")]).await;
    let profile = ProfileId::new("always-on".to_owned()).unwrap();
    save_always_on_profile(&manager, &profile).await;
    manager
        .vpn_observation_set_activation("netns-a", "activation-a")
        .await;

    let predecessor = sa("engine-a", "always-on-config", "activation-a", "lane", 10, None);
    let successor = sa(
        "engine-a",
        "always-on-config",
        "activation-a",
        "lane",
        20,
        Some(10),
    );
    let stale_check = manager.vpn_observation_begin_check("netns-a").await.unwrap();
    let stale_result = stale_check.result(VpnObservedState::Active, true);
    let network = fresh_network(&manager, "netns-a").await;
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-a",
                &stale_check,
                &predecessor,
                std::slice::from_ref(&successor),
                &network,
            )
            .await,
        VpnObservationOutcome::Applied
    );
    let replay = verify_current(&manager, "netns-a", &predecessor, std::slice::from_ref(&successor)).await;
    assert_eq!(replay, VpnObservationOutcome::Rejected);
    let check = manager.vpn_observation_begin_check("netns-a").await.unwrap();
    assert_eq!(
        manager
            .vpn_observation_apply(check.result(VpnObservedState::Active, true))
            .await,
        VpnObservationOutcome::Applied
    );
    let established = manager.vpn_observation_snapshot("netns-a").await.unwrap();
    assert_eq!(established.state, VpnObservedState::Active);
    let late_network = fresh_network(&manager, "netns-a").await;
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-a",
                &stale_check,
                &predecessor,
                std::slice::from_ref(&successor),
                &late_network,
            )
            .await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-a").await.unwrap(),
        established,
        "obsolete check must not clear newer ownership, Active or revision"
    );
    assert_eq!(
        manager
            .vpn_observation_apply(stale_result)
            .await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-a").await.unwrap(),
        established,
        "stale result must not change newer ownership state"
    );
    let old_fork = sa(
        "engine-a",
        "always-on-config",
        "activation-a",
        "lane",
        30,
        Some(10),
    );
    let fork_check = manager.vpn_observation_begin_check("netns-a").await.unwrap();
    let fork_network = fresh_network(&manager, "netns-a").await;
    let before_fork = manager.vpn_observation_snapshot("netns-a").await.unwrap();
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-a",
                &fork_check,
                &predecessor,
                std::slice::from_ref(&old_fork),
                &fork_network,
            )
            .await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-a").await.unwrap(),
        before_fork,
        "obsolete predecessor must not clear current check"
    );
    let next_predecessor = sa(
        "engine-a",
        "always-on-config",
        "activation-a",
        "lane",
        20,
        Some(10),
    );
    let legitimate = sa(
        "engine-a",
        "always-on-config",
        "activation-a",
        "lane",
        30,
        Some(20),
    );
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-a",
                &fork_check,
                &next_predecessor,
                std::slice::from_ref(&legitimate),
                &fork_network,
            )
            .await,
        VpnObservationOutcome::Applied
    );

    manager
        .vpn_observation_set_activation("netns-a", "activation-b")
        .await;
    let ambiguous_predecessor =
        sa("engine-a", "always-on-config", "activation-b", "lane", 30, None);
    let first = sa(
        "engine-a",
        "always-on-config",
        "activation-b",
        "lane",
        40,
        Some(30),
    );
    let second = sa(
        "engine-a",
        "always-on-config",
        "activation-b",
        "lane",
        41,
        Some(30),
    );
    assert_eq!(
        verify_current(&manager, "netns-a", &ambiguous_predecessor, &[first, second]).await,
        VpnObservationOutcome::Rejected
    );
    let check = manager.vpn_observation_begin_check("netns-a").await.unwrap();
    assert_eq!(
        manager
            .vpn_observation_apply(check.result(VpnObservedState::Active, true))
            .await,
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        manager.vpn_observation_snapshot("netns-a").await.unwrap().state,
        VpnObservedState::Unknown
    );
}

#[tokio::test]
async fn device_tunnel_reauth_rejects_foreign_same_name_and_changed_engine_or_configuration() {
    let (manager, _dir) = reauth_manager(&[("device-one", "netns-device")]).await;
    let profile = ProfileId::new("device-one".to_owned()).unwrap();
    save_always_on_profile(&manager, &profile).await;
    let authorization = DeviceTunnelAuthorization::new("device-admin-grant").unwrap();
    manager
        .fixture_grant_device_tunnel(&authorization, &profile, "tun-device")
        .await
        .unwrap();
    manager
        .vpn_observation_set_activation("netns-device", "activation-device")
        .await;

    let predecessor = sa(
        "engine-device",
        "device-config",
        "activation-device",
        "lane",
        100,
        None,
    );
    for invalid in [
        sa(
            "foreign-engine",
            "device-config",
            "activation-device",
            "lane",
            200,
            Some(100),
        ),
        sa(
            "engine-device",
            "changed-config",
            "activation-device",
            "lane",
            201,
            Some(100),
        ),
        sa(
            "engine-device",
            "device-config",
            "other-activation",
            "lane",
            202,
            Some(100),
        ),
        sa(
            "engine-device",
            "device-config",
            "activation-device",
            "lane",
            100,
            Some(99),
        ),
    ] {
        assert_eq!(
            verify_current(
                &manager,
                "netns-device",
                &predecessor,
                std::slice::from_ref(&invalid),
            )
            .await,
            VpnObservationOutcome::Rejected
        );
        assert_eq!(
            manager
                .vpn_observation_snapshot("netns-device")
                .await
                .unwrap()
                .state,
            VpnObservedState::Unknown
        );
    }

    let successor = sa(
        "engine-device",
        "device-config",
        "activation-device",
        "lane",
        203,
        Some(100),
    );
    let old_network = fresh_network(&manager, "netns-device").await;
    assert!(manager.vpn_observation_unit_restarted("netns-device").await);
    assert!(manager.vpn_observation_resubscribe("netns-device").await);
    let restarted_check = manager
        .vpn_observation_begin_check("netns-device")
        .await
        .unwrap();
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-device",
                &restarted_check,
                &predecessor,
                std::slice::from_ref(&successor),
                &old_network,
            )
            .await,
        VpnObservationOutcome::Rejected
    );
    let fresh = fresh_network(&manager, "netns-device").await;
    let mut wrong_domain = fresh.clone();
    wrong_domain.domain = "netns-other".to_owned();
    let domain_check = manager
        .vpn_observation_begin_check("netns-device")
        .await
        .unwrap();
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-device",
                &domain_check,
                &predecessor,
                std::slice::from_ref(&successor),
                &wrong_domain,
            )
            .await,
        VpnObservationOutcome::Rejected
    );
    let current = manager
        .vpn_observation_begin_check("netns-device")
        .await
        .unwrap();
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-device",
                &current,
                &predecessor,
                std::slice::from_ref(&successor),
                &fresh,
            )
            .await,
        VpnObservationOutcome::Applied
    );
}

#[tokio::test]
async fn always_on_rejects_foreign_domain_grant_and_stale_network_after_restart() {
    let (manager, _dir) = reauth_manager(&[("always-on", "netns-a"), ("other", "netns-b")]).await;
    manager
        .vpn_observation_set_activation("netns-a", "activation-a")
        .await;
    manager
        .vpn_observation_set_activation("netns-b", "activation-b")
        .await;
    let predecessor = sa("engine-a", "always-on-config", "activation-a", "lane", 10, None);
    let successor = sa(
        "engine-a",
        "always-on-config",
        "activation-a",
        "lane",
        20,
        Some(10),
    );
    let old_network = fresh_network(&manager, "netns-a").await;
    assert!(manager.vpn_observation_unit_restarted("netns-a").await);
    assert!(manager.vpn_observation_resubscribe("netns-a").await);
    let restarted_check = manager.vpn_observation_begin_check("netns-a").await.unwrap();
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-a",
                &restarted_check,
                &predecessor,
                std::slice::from_ref(&successor),
                &old_network,
            )
            .await,
        VpnObservationOutcome::Rejected
    );
    assert!(manager.vpn_observation_unit_restarted("netns-b").await);
    assert!(manager.vpn_observation_resubscribe("netns-b").await);
    let foreign = fresh_network(&manager, "netns-b").await;
    let fresh = fresh_network(&manager, "netns-a").await;
    assert_eq!(foreign.unit_invocation, fresh.unit_invocation);
    let domain_check = manager.vpn_observation_begin_check("netns-a").await.unwrap();
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-a",
                &domain_check,
                &predecessor,
                std::slice::from_ref(&successor),
                &foreign,
            )
            .await,
        VpnObservationOutcome::Rejected
    );
    let current = manager.vpn_observation_begin_check("netns-a").await.unwrap();
    assert_eq!(
        manager
            .fixture_vpn_engine_reauth_verify(
                "netns-a",
                &current,
                &predecessor,
                std::slice::from_ref(&successor),
                &fresh,
            )
            .await,
        VpnObservationOutcome::Applied
    );
}

#[test]
fn unknown_engine_ownership_blocks_active_and_stop_proof() {
    let mut model = VpnObservationModel::new(["netns-a".to_owned()]);
    assert!(model.set_activation("netns-a", "activation-a"));
    let check = model.begin_check("netns-a").unwrap();
    let unit_invocation = model.snapshot("netns-a").unwrap().unit_invocation;
    let network = VpnNetworkEligibility {
        domain: "netns-a".to_owned(),
        grant_id: "grant-a".to_owned(),
        session: String::new(),
        instance: 0,
        unit_invocation,
        access: NetworkAccess::Granted,
    };
    let predecessor = sa("engine-a", "config", "activation-a", "lane", 1, None);
    let successor = sa("engine-a", "config", "activation-a", "lane", 2, Some(1));
    assert_eq!(
        model.verify_engine_reauth(
            "netns-a",
            &check,
            &predecessor,
            std::slice::from_ref(&successor),
            &network,
        ),
        VpnObservationOutcome::Rejected
    );
    assert!(model.confirmed_stop_proof("netns-a").is_none());
    let check = model.begin_check("netns-a").unwrap();
    assert_eq!(
        model.apply(check.result(VpnObservedState::Active, true)),
        VpnObservationOutcome::Rejected
    );
    assert_eq!(
        model.snapshot("netns-a").unwrap().state,
        VpnObservedState::Unknown
    );
}

#[tokio::test]
async fn revocation_after_two_reauths_targets_only_current_successor_for_both_policies() {
    for (profile_id, domain, label) in [
        ("always-on", "netns-a", "always-on-config"),
        ("device-one", "netns-device", "device-config"),
    ] {
        let (manager, _dir) = reauth_manager(&[(profile_id, domain)]).await;
        let profile = ProfileId::new(profile_id.to_owned()).unwrap();
        save_always_on_profile(&manager, &profile).await;
        if profile_id == "device-one" {
            let authorization =
                DeviceTunnelAuthorization::new("device-admin-grant").unwrap();
            manager
                .fixture_grant_device_tunnel(&authorization, &profile, "tun-device")
                .await
                .unwrap();
        }
        manager
            .vpn_observation_set_activation(domain, "activation-a")
            .await;
        let predecessor_10 = sa("engine-a", label, "activation-a", "lane", 10, None);
        let successor_20 = sa(
            "engine-a",
            label,
            "activation-a",
            "lane",
            20,
            Some(10),
        );
        let grant_10_to_20 = fresh_network_for_grant(&manager, domain, "grant-10-20").await;
        let check = manager.vpn_observation_begin_check(domain).await.unwrap();
        assert_eq!(
            manager
                .fixture_vpn_engine_reauth_verify(
                    domain,
                    &check,
                    &predecessor_10,
                    std::slice::from_ref(&successor_20),
                    &grant_10_to_20,
                )
                .await,
            VpnObservationOutcome::Applied
        );
        let stale_check = manager.vpn_observation_begin_check(domain).await.unwrap();
        let stale_result = stale_check.result(VpnObservedState::Active, true);
        let predecessor_20 = sa(
            "engine-a",
            label,
            "activation-a",
            "lane",
            20,
            Some(10),
        );
        let successor_30 = sa(
            "engine-a",
            label,
            "activation-a",
            "lane",
            30,
            Some(20),
        );
        let grant_20_to_30 = fresh_network_for_grant(&manager, domain, "grant-20-30").await;
        let successor_31 = sa("engine-a", label, "activation-a", "lane", 31, Some(20));
        let ambiguous = manager.vpn_observation_begin_check(domain).await.unwrap();
        assert_eq!(
            manager
                .fixture_vpn_engine_reauth_verify(
                    domain,
                    &ambiguous,
                    &predecessor_20,
                    &[successor_30.clone(), successor_31],
                    &grant_20_to_30,
                )
                .await,
            VpnObservationOutcome::Rejected
        );
        let unresolved = manager.vpn_observation_begin_check(domain).await.unwrap();
        assert_eq!(
            manager
                .vpn_observation_apply(unresolved.result(VpnObservedState::Active, true))
                .await,
            VpnObservationOutcome::Rejected
        );
        let mut revoked_20 = grant_10_to_20.clone();
        revoked_20.access = NetworkAccess::Revoked;
        assert_eq!(
            manager.fixture_vpn_network_revocation_decision(domain, &revoked_20).await,
            VpnNetworkRevocationDecision::NoStop
        );
        let check = manager.vpn_observation_begin_check(domain).await.unwrap();
        assert_eq!(
            manager
                .fixture_vpn_engine_reauth_verify(
                    domain,
                    &check,
                    &predecessor_20,
                    std::slice::from_ref(&successor_30),
                    &grant_20_to_30,
                )
                .await,
            VpnObservationOutcome::Applied
        );
        let check = manager.vpn_observation_begin_check(domain).await.unwrap();
        assert_eq!(
            manager
                .vpn_observation_apply(check.result(VpnObservedState::Active, true))
                .await,
            VpnObservationOutcome::Applied
        );
        let established = manager.vpn_observation_snapshot(domain).await.unwrap();
        assert_eq!(established.state, VpnObservedState::Active);
        let current_check = manager.vpn_observation_begin_check(domain).await.unwrap();
        let mut rejected_predecessor = fresh_network_for_grant(&manager, domain, "grant-20-30")
            .await;
        rejected_predecessor.access = NetworkAccess::Granted;
        let old_predecessor = sa(
            "engine-a",
            label,
            "activation-a",
            "lane",
            20,
            Some(10),
        );
        assert_eq!(
            manager
                .fixture_vpn_engine_reauth_verify(
                    domain,
                    &current_check,
                    &old_predecessor,
                    std::slice::from_ref(&successor_30),
                    &rejected_predecessor,
                )
                .await,
            VpnObservationOutcome::Rejected
        );
        let unknown_check = manager.vpn_observation_begin_check(domain).await.unwrap();
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &{
                    let mut revoked = grant_20_to_30.clone();
                    revoked.access = NetworkAccess::Revoked;
                    revoked
                })
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
        assert_eq!(
            manager
                .vpn_observation_apply(unknown_check.result(VpnObservedState::Active, true))
                .await,
            VpnObservationOutcome::Applied
        );
        let established = manager.vpn_observation_snapshot(domain).await.unwrap();
        assert_eq!(established.state, VpnObservedState::Active);
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &revoked_20)
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
        let mut revoked_30 = grant_20_to_30.clone();
        revoked_30.access = NetworkAccess::Revoked;
        let expected = VpnNetworkRevocationDecision::StopConfirmedSuccessor {
            successor_unique_id: 30,
        };
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &revoked_30)
                .await,
            expected
        );
        let mut unknown_access = grant_20_to_30.clone();
        unknown_access.access = NetworkAccess::Unknown;
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &unknown_access)
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
        let mut foreign_grant = grant_20_to_30.clone();
        foreign_grant.grant_id = "foreign-grant".to_owned();
        foreign_grant.access = NetworkAccess::Revoked;
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &foreign_grant)
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
        let mut foreign_domain = grant_20_to_30.clone();
        foreign_domain.domain = "netns-other".to_owned();
        foreign_domain.access = NetworkAccess::Revoked;
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &foreign_domain)
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
        let mut foreign_instance = grant_20_to_30.clone();
        foreign_instance.instance += 1;
        foreign_instance.access = NetworkAccess::Revoked;
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &foreign_instance)
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
        let mut obsolete_restart = grant_20_to_30.clone();
        obsolete_restart.unit_invocation += 1;
        obsolete_restart.access = NetworkAccess::Revoked;
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &obsolete_restart)
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
        if profile_id == "always-on" {
            let profile = manager.get_profile(&profile).await.unwrap();
            let input = crate::vpn_policy::PolicyInput {
                snapshot: crate::vpn_policy::TunnelSnapshot::ConfirmedOwnedAlwaysOn {
                    grant_matches: false,
                },
                pre_start_verified: false,
                executor_verified: true,
                network: NetworkAccess::Revoked,
                credentials_current: true,
                auto_connect: crate::vpn_policy::AutoConnect::Allowed,
            };
            assert_eq!(
                crate::vpn_policy::always_on_proposal(&profile, &input),
                None
            );
        }

        let obsolete_network = fresh_network_for_grant(&manager, domain, "grant-obsolete").await;
        assert_eq!(
            manager
                .fixture_vpn_engine_reauth_verify(
                    domain,
                    &stale_check,
                    &predecessor_20,
                    std::slice::from_ref(&successor_30),
                    &obsolete_network,
                )
                .await,
            VpnObservationOutcome::Rejected
        );
        assert_eq!(
            manager.vpn_observation_snapshot(domain).await.unwrap(),
            established
        );
        assert_eq!(
            manager.vpn_observation_apply(stale_result).await,
            VpnObservationOutcome::Rejected
        );
        assert_eq!(
            manager.vpn_observation_snapshot(domain).await.unwrap(),
            established
        );
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &revoked_30)
                .await,
            expected
        );

        manager
            .vpn_observation_set_activation(domain, "activation-b")
            .await;
        assert_eq!(
            manager
                .fixture_vpn_network_revocation_decision(domain, &revoked_30)
                .await,
            VpnNetworkRevocationDecision::NoStop
        );
    }
}
