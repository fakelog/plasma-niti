use super::*;

fn config(interface: &str, provider_id: &str, backend: EthernetBackend) -> ConfiguredInterface {
    ConfiguredInterface {
        interface: interface.to_owned(),
        provider_id: provider_id.to_owned(),
        backend,
    }
}

async fn manager_with_config(entries: &[ConfiguredInterface]) -> (StateManager, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let manager = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    manager
        .replace_configured_interfaces(entries)
        .await
        .unwrap();
    (manager, dir)
}

fn verified_outcome(
    provider_id: &str,
    backend: EthernetBackend,
    provider_epoch: u64,
    service_owner: &str,
    link_identity: &str,
) -> NetworkObservationOutcome {
    NetworkObservationOutcome::Verified {
        provider_id: provider_id.to_owned(),
        backend,
        provider_epoch,
        service_owner: service_owner.to_owned(),
        link_identity: link_identity.to_owned(),
    }
}

async fn verify(
    manager: &StateManager,
    interface: &str,
    provider_id: &str,
    backend: EthernetBackend,
    service_owner: &str,
    link_identity: &str,
) -> InterfaceOwnership {
    verify_epoch(
        manager,
        interface,
        provider_id,
        backend,
        1,
        service_owner,
        link_identity,
    )
    .await
}

async fn verify_epoch(
    manager: &StateManager,
    interface: &str,
    provider_id: &str,
    backend: EthernetBackend,
    provider_epoch: u64,
    service_owner: &str,
    link_identity: &str,
) -> InterfaceOwnership {
    let generation = manager.begin_network_observation(interface).await.unwrap();
    manager
        .commit_network_observation(
            interface,
            generation,
            verified_outcome(
                provider_id,
                backend,
                provider_epoch,
                service_owner,
                link_identity,
            ),
        )
        .await
        .unwrap()
}

async fn claim(
    manager: &StateManager,
    owner: &InterfaceOwnership,
    claim_id: &str,
) -> Result<InterfaceClaim> {
    manager
        .claim_network_execution(
            &owner.interface,
            claim_id,
            owner.verified_provider_id.as_deref().unwrap(),
            owner.verified_backend.unwrap(),
            owner.generation,
            "connect",
            owner.verified_provider_epoch.unwrap(),
        )
        .await
}

fn transfer_caps() -> crate::providers::Capabilities {
    let mut caps = crate::providers::LinkCapabilities::default();
    caps.operations.insert("connect".into());
    caps.operations.insert("transfer".into());
    [("ether".to_owned(), caps)].into()
}

fn register_transfer_provider(
    manager: &StateManager,
    backend: EthernetBackend,
) -> (crate::providers::Instance, u64) {
    use crate::providers::{Manifest, PROVIDER_CONTRACT};

    let id = backend.as_str();
    let identity = backend.builtin_identity();
    let caps = transfer_caps();
    let registry = manager.providers.as_ref();
    registry
        .register(Manifest {
            id: id.to_owned(),
            identity: identity.to_owned(),
            contract: PROVIDER_CONTRACT.to_owned(),
            minors: [0].into(),
            declared: caps.clone(),
            routes: caps.clone(),
        })
        .unwrap();
    let instance = registry.bind(id, identity).unwrap();
    registry.update(&instance, 0, 1, caps).unwrap();
    let epoch = registry.verify_ready(id, identity).unwrap().epoch;
    (instance, epoch)
}

#[tokio::test]
async fn configured_replacement_is_atomic_and_invalidates_only_changed_interfaces() {
    let (manager, _dir) = manager_with_config(&[
        config("eth0", "provider-nm", EthernetBackend::NetworkManager),
        config("eth1", "provider-netd", EthernetBackend::Networkd),
    ])
    .await;
    let eth0 = verify(
        &manager,
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
        ":1.10",
        "nm:/org/freedesktop/NetworkManager/Devices/1",
    )
    .await;
    let eth1 = verify(
        &manager,
        "eth1",
        "provider-netd",
        EthernetBackend::Networkd,
        ":1.20",
        "netd:2:/org/freedesktop/network1/link/_32",
    )
    .await;
    assert_eq!(eth0.state, OwnershipState::Verified);
    assert_eq!(eth1.state, OwnershipState::Verified);
    assert_eq!(eth0.generation, 1);
    assert_eq!(eth1.generation, 1);
    let live = claim(&manager, &eth0, "stable").await.unwrap();
    let revoked = claim(&manager, &eth1, "changed").await.unwrap();

    let (same, to_observe) = manager
        .replace_configured_interfaces_tracking(&[
            config("eth1", "provider-netd", EthernetBackend::Networkd),
            config("eth0", "provider-nm", EthernetBackend::NetworkManager),
        ])
        .await
        .unwrap();
    assert!(to_observe.is_empty());
    assert_eq!(same, vec![eth0.clone(), eth1]);

    let (updated, to_observe) = manager
        .replace_configured_interfaces_tracking(&[
            config("eth0", "provider-nm", EthernetBackend::NetworkManager),
            config("eth1", "other-netd", EthernetBackend::Networkd),
        ])
        .await
        .unwrap();
    assert_eq!(to_observe, ["eth1"]);
    let unchanged = updated.iter().find(|row| row.interface == "eth0").unwrap();
    let changed = updated.iter().find(|row| row.interface == "eth1").unwrap();
    assert_eq!(unchanged, &eth0);
    assert_eq!(manager.validate_network_claim(&live).await.unwrap(), live);
    assert_eq!(
        manager.validate_network_claim(&revoked).await.unwrap_err(),
        ApiError::NotFound
    );
    assert_eq!(changed.state, OwnershipState::Unresolved);
    assert_eq!(changed.generation, 2);
    assert_eq!(changed.verified_provider_id, None);
    assert_eq!(changed.verified_provider_epoch, None);
    assert_eq!(changed.service_owner, None);
    assert_eq!(changed.reason.as_deref(), Some("config_changed"));

    let (unresolved, to_observe) = manager
        .replace_configured_interfaces_tracking(&[
            config("eth0", "provider-nm", EthernetBackend::NetworkManager),
            config("eth1", "other-netd", EthernetBackend::Networkd),
        ])
        .await
        .unwrap();
    assert_eq!(to_observe, ["eth1"]);
    assert_eq!(unresolved, updated);

    let removed = manager
        .replace_configured_interfaces(&[config(
            "eth0",
            "provider-nm",
            EthernetBackend::NetworkManager,
        )])
        .await
        .unwrap();
    let eth1 = removed.iter().find(|row| row.interface == "eth1").unwrap();
    assert_eq!(eth1.state, OwnershipState::Unconfigured);
    assert_eq!(eth1.configured_provider_id, None);
    assert_eq!(eth1.generation, 3);
    assert_eq!(manager.validate_network_claim(&live).await.unwrap(), live);
}

#[tokio::test]
async fn only_an_active_observation_can_commit_once_per_generation() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "nm", backend)]).await;
    let reply = verified_outcome("nm", backend, 7, ":1.10", "nm:/Devices/1");
    for outcome in [
        NetworkObservationOutcome::Unresolved,
        NetworkObservationOutcome::Mismatch,
        NetworkObservationOutcome::Conflict,
    ] {
        let generation = manager.begin_network_observation("eth0").await.unwrap();
        let terminal = manager
            .commit_network_observation("eth0", generation, outcome)
            .await
            .unwrap();
        assert_eq!(
            manager
                .commit_network_observation("eth0", generation, reply.clone())
                .await,
            Err(ApiError::Conflict)
        );
        assert_eq!(manager.interface_ownership("eth0").await.unwrap(), terminal);
    }

    let generation = manager.begin_network_observation("eth0").await.unwrap();
    let verified = manager
        .commit_network_observation("eth0", generation, reply)
        .await
        .unwrap();
    let live = claim(&manager, &verified, "live").await.unwrap();
    for replay in [
        verified_outcome("nm", backend, 7, ":1.11", "nm:/Devices/2"),
        NetworkObservationOutcome::Unresolved,
    ] {
        assert_eq!(
            manager
                .commit_network_observation("eth0", generation, replay)
                .await,
            Err(ApiError::Conflict)
        );
        assert_eq!(manager.interface_ownership("eth0").await.unwrap(), verified);
        assert_eq!(manager.validate_network_claim(&live).await.unwrap(), live);
    }
}

#[tokio::test]
async fn stale_observation_replies_cannot_commit_or_wipe_a_newer_generation() {
    let (manager, _dir) = manager_with_config(&[config(
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
    )])
    .await;
    let first = manager.begin_network_observation("eth0").await.unwrap();
    let second = manager.begin_network_observation("eth0").await.unwrap();
    assert_eq!((first, second), (1, 2));
    assert_eq!(
        manager.restart_network_observation("eth0", first).await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager
            .commit_network_observation(
                "eth0",
                first,
                verified_outcome(
                    "provider-nm",
                    EthernetBackend::NetworkManager,
                    1,
                    ":1.1",
                    "nm:/org/freedesktop/NetworkManager/Devices/1",
                ),
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(
        manager.interface_ownership("eth0").await.unwrap().state,
        OwnershipState::Observing
    );
    let verified = manager
        .commit_network_observation(
            "eth0",
            second,
            verified_outcome(
                "provider-nm",
                EthernetBackend::NetworkManager,
                2,
                ":1.2",
                "nm:/org/freedesktop/NetworkManager/Devices/1",
            ),
        )
        .await
        .unwrap();
    assert_eq!(verified.generation, 2);
    assert_eq!(verified.state, OwnershipState::Verified);
    assert_eq!(
        manager.restart_network_observation("eth0", second).await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager
            .invalidate_network_observation_token(
                "eth0",
                first,
                EthernetBackend::NetworkManager,
                "late_reply",
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    let after = manager.interface_ownership("eth0").await.unwrap();
    assert_eq!(after.generation, 2);
    assert_eq!(after.state, OwnershipState::Verified);
    assert_eq!(after.service_owner.as_deref(), Some(":1.2"));
}

#[tokio::test]
async fn malformed_binding_cannot_become_verified_or_poison_the_snapshot() {
    let backend = EthernetBackend::Networkd;
    let (manager, _dir) = manager_with_config(&[config("eth0", "netd", backend)]).await;
    let generation = manager.begin_network_observation("eth0").await.unwrap();
    for (epoch, owner, identity) in [
        (u64::MAX, ":1.1", "netd:2:/link/_32"),
        (1, ":bad:owner", "netd:2:/link/_32"),
        (1, ":1.1", "nm:/Devices/1"),
        (1, ":1.1", "netd:0:/link/_32"),
        (1, ":1.1", "netd:2:/"),
        (1, ":1.1", "netd:2:/link//2"),
    ] {
        assert_eq!(
            manager
                .commit_network_observation(
                    "eth0",
                    generation,
                    verified_outcome("netd", backend, epoch, owner, identity),
                )
                .await,
            Err(ApiError::Conflict)
        );
    }
    assert_eq!(
        manager.interface_ownership("eth0").await.unwrap().state,
        OwnershipState::Observing
    );
}

#[tokio::test]
async fn provider_verification_binds_the_live_instance_and_implemented_route() {
    use crate::providers::{
        Capabilities, LinkCapabilities, Manifest, ProviderRegistry, PROVIDER_CONTRACT,
    };

    let ether = |operations| -> Capabilities {
        [(
            "ether".to_owned(),
            LinkCapabilities {
                operations,
                ..Default::default()
            },
        )]
        .into()
    };
    let declared = ether(["connect".to_owned(), "renew".to_owned()].into());
    let register = |registry: &ProviderRegistry| {
        registry
            .register(Manifest {
                id: "nm".to_owned(),
                identity: "builtin:nm".to_owned(),
                contract: PROVIDER_CONTRACT.to_owned(),
                minors: [0].into(),
                declared: declared.clone(),
                routes: ether(["connect".to_owned()].into()),
            })
            .unwrap();
        let instance = registry.bind("nm", "builtin:nm").unwrap();
        registry.update(&instance, 0, 1, declared.clone()).unwrap();
        instance
    };
    let registry = ProviderRegistry::default();
    let first = register(&registry);
    let ready = registry.verify_ready("nm", "builtin:nm").unwrap();
    let route = registry
        .verify_operation("nm", "builtin:nm", "ether", "connect")
        .unwrap();
    assert_eq!(ready.epoch, route.epoch);
    assert!(registry.is_current(&route));
    assert_eq!(
        registry.verify_ready("nm", "builtin:netd"),
        Err(ApiError::AuthRequired)
    );
    for (kind, op) in [("wifi", "connect"), ("ether", "renew")] {
        assert_eq!(
            registry.verify_operation("nm", "builtin:nm", kind, op),
            Err(ApiError::ServiceUnavailable)
        );
    }

    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "nm", backend)]).await;
    let owner = verify_epoch(
        &manager,
        "eth0",
        "nm",
        backend,
        ready.epoch,
        ":1.2",
        "nm:/d/1",
    )
    .await;
    let replacement = ProviderRegistry::default();
    register(&replacement);
    let other = replacement
        .verify_operation("nm", "builtin:nm", "ether", "connect")
        .unwrap();
    assert!(!replacement.is_current(&route));
    assert_eq!(
        manager
            .claim_network_execution(
                "eth0",
                "wrong-instance",
                "nm",
                backend,
                owner.generation,
                "connect",
                other.epoch,
            )
            .await,
        Err(ApiError::Conflict)
    );
    let live = claim(&manager, &owner, "live").await.unwrap();
    assert_eq!(live.provider_epoch, route.epoch);

    registry.update(&first, 0, 2, Capabilities::new()).unwrap();
    assert!(!registry.is_current(&route));
    manager
        .invalidate_network_observation_token("eth0", owner.generation, backend, "route_lost")
        .await
        .unwrap();
    assert_eq!(
        manager.validate_network_claim(&live).await,
        Err(ApiError::NotFound)
    );
    assert!(registry
        .verify_operation("nm", "builtin:nm", "ether", "connect")
        .is_err());
    registry.update(&first, 0, 3, declared.clone()).unwrap();
    assert!(!registry.is_current(&route));
    let restored = registry.verify_ready("nm", "builtin:nm").unwrap();
    registry.lost(&first).unwrap();
    assert!(!registry.is_current(&restored));
    assert_eq!(
        registry.verify_ready("nm", "builtin:nm"),
        Err(ApiError::ServiceUnavailable)
    );
    let next = registry.bind("nm", "builtin:nm").unwrap();
    registry.update(&next, 0, 4, declared.clone()).unwrap();
    assert!(!registry.is_current(&restored));
    let rebound = registry
        .verify_operation("nm", "builtin:nm", "ether", "connect")
        .unwrap();
    registry.remove("nm").unwrap();
    register(&registry);
    assert!(!registry.is_current(&rebound));
    assert!(!registry.is_current(&ready));
}

#[tokio::test]
async fn loss_replacement_and_restart_revoke_claims_and_concurrent_claims_conflict() {
    let (manager, dir) = manager_with_config(&[
        config("eth0", "provider-nm", EthernetBackend::NetworkManager),
        config("eth1", "provider-netd", EthernetBackend::Networkd),
    ])
    .await;
    let eth0 = verify(
        &manager,
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
        ":1.10",
        "nm:/org/freedesktop/NetworkManager/Devices/1",
    )
    .await;
    let eth1 = verify(
        &manager,
        "eth1",
        "provider-netd",
        EthernetBackend::Networkd,
        ":1.20",
        "netd:2:/org/freedesktop/network1/link/_32",
    )
    .await;
    let (claim0, claim1) = tokio::join!(
        claim(&manager, &eth0, "claim-eth0"),
        claim(&manager, &eth1, "claim-eth1")
    );
    let claim0 = claim0.unwrap();
    let claim1 = claim1.unwrap();
    assert_eq!(claim0.interface, "eth0");
    assert_eq!(claim1.interface, "eth1");
    assert_eq!(
        claim(&manager, &eth0, "claim-other").await,
        Err(ApiError::Conflict)
    );
    let mut wrong_interface = claim0.clone();
    wrong_interface.interface = "eth1".to_owned();
    assert!(!manager
        .release_network_claim(&wrong_interface)
        .await
        .unwrap());
    assert_eq!(
        manager.validate_network_claim(&claim1).await.unwrap(),
        claim1
    );
    assert!(manager.release_network_claim(&claim1).await.unwrap());
    assert_eq!(
        claim(&manager, &eth1, "claim-eth0").await,
        Err(ApiError::Conflict)
    );
    let claim1 = claim(&manager, &eth1, "claim-eth1").await.unwrap();

    // Loss of one backend object invalidates only its own interface.
    assert_eq!(
        manager
            .invalidate_network_object(
                EthernetBackend::Networkd,
                "/org/freedesktop/network1/link/_32",
                "owner_lost",
            )
            .await
            .unwrap(),
        vec!["eth1".to_owned()]
    );
    let eth0_after = manager.interface_ownership("eth0").await.unwrap();
    let eth1_after = manager.interface_ownership("eth1").await.unwrap();
    assert_eq!(eth0_after.state, OwnershipState::Verified);
    assert_eq!(eth0_after.generation, 1);
    assert_eq!(eth1_after.state, OwnershipState::Invalidated);
    assert_eq!(eth1_after.generation, 2);
    assert_eq!(eth1_after.reason.as_deref(), Some("owner_lost"));
    assert_eq!(
        manager.validate_network_claim(&claim1).await.unwrap_err(),
        ApiError::NotFound
    );
    assert_eq!(
        manager
            .validate_network_claim(&claim0)
            .await
            .unwrap()
            .observation_generation,
        1
    );

    // Re-verification requires a new generation; old claims never revive.
    let re_eth1 = verify(
        &manager,
        "eth1",
        "provider-netd",
        EthernetBackend::Networkd,
        ":1.21",
        "netd:2:/org/freedesktop/network1/link/_32",
    )
    .await;
    assert_eq!(re_eth1.generation, 3);
    let fresh = manager
        .claim_network_execution(
            "eth1",
            "claim-eth1-fresh",
            "provider-netd",
            EthernetBackend::Networkd,
            re_eth1.generation,
            "renew",
            1,
        )
        .await
        .unwrap();
    assert_eq!(fresh.observation_generation, 3);
    assert_eq!(
        manager.validate_network_claim(&claim1).await.unwrap_err(),
        ApiError::NotFound
    );

    drop(manager);
    let reopened = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    let eth0_restart = reopened.interface_ownership("eth0").await.unwrap();
    assert_eq!(eth0_restart.state, OwnershipState::Unresolved);
    assert_eq!(eth0_restart.generation, 2);
    assert_eq!(eth0_restart.verified_provider_id, None);
    assert_eq!(eth0_restart.reason.as_deref(), Some("restart"));
    assert_eq!(
        reopened.validate_network_claim(&claim0).await.unwrap_err(),
        ApiError::NotFound
    );
    assert_eq!(
        reopened.validate_network_claim(&fresh).await.unwrap_err(),
        ApiError::NotFound
    );
}

#[tokio::test]
async fn stale_claim_cannot_validate_or_release_a_reused_token() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "nm", backend)]).await;
    let owner = verify(&manager, "eth0", "nm", backend, ":1.10", "nm:/Devices/1").await;
    let first = claim(&manager, &owner, "reused").await.unwrap();
    assert!(manager.release_network_claim(&first).await.unwrap());
    let second = claim(&manager, &owner, "reused").await.unwrap();
    assert_eq!(
        manager.validate_network_claim(&first).await,
        Err(ApiError::NotFound)
    );
    assert!(!manager.release_network_claim(&first).await.unwrap());
    assert_eq!(
        manager.validate_network_claim(&second).await.unwrap(),
        second
    );

    let refreshed = verify(&manager, "eth0", "nm", backend, ":1.10", "nm:/Devices/1").await;
    assert!(refreshed.generation > owner.generation);
    let third = claim(&manager, &refreshed, "reused").await.unwrap();
    assert_eq!(
        manager.validate_network_claim(&second).await,
        Err(ApiError::NotFound)
    );
    assert!(!manager.release_network_claim(&second).await.unwrap());
    assert_eq!(manager.validate_network_claim(&third).await.unwrap(), third);
    assert!(manager.release_network_claim(&third).await.unwrap());
}

#[tokio::test]
async fn claim_validation_and_release_require_the_original_binding() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "nm", backend)]).await;
    let owner = verify(&manager, "eth0", "nm", backend, ":1.10", "nm:/Devices/1").await;
    let live = claim(&manager, &owner, "original").await.unwrap();
    let mut altered = live.clone();
    altered.operation = "renew".to_owned();
    assert_eq!(
        manager.validate_network_claim(&altered).await,
        Err(ApiError::NotFound)
    );
    assert!(!manager.release_network_claim(&altered).await.unwrap());
    assert_eq!(manager.validate_network_claim(&live).await.unwrap(), live);
}

#[tokio::test]
async fn simultaneous_claims_leave_at_most_one_owner() {
    let (manager, _dir) = manager_with_config(&[config(
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
    )])
    .await;
    let row = verify(
        &manager,
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
        ":1.40",
        "nm:/org/freedesktop/NetworkManager/Devices/5",
    )
    .await;
    let (a, b) = tokio::join!(
        manager.claim_network_execution(
            "eth0",
            "simultaneous-a",
            "provider-nm",
            EthernetBackend::NetworkManager,
            row.generation,
            "connect",
            1,
        ),
        manager.claim_network_execution(
            "eth0",
            "simultaneous-b",
            "provider-nm",
            EthernetBackend::NetworkManager,
            row.generation,
            "connect",
            1,
        )
    );
    let winner = match (a, b) {
        (Ok(winner), Err(ApiError::Conflict)) | (Err(ApiError::Conflict), Ok(winner)) => winner,
        _ => panic!("expected one reservation and one conflict"),
    };
    assert_eq!(
        manager.validate_network_claim(&winner).await.unwrap(),
        winner
    );
}

#[tokio::test]
async fn wifi_and_vpn_link_rows_cannot_be_claimed_as_ethernet() {
    let (manager, _dir) = manager_with_config(&[
        config("wlan0", "provider-nm", EthernetBackend::NetworkManager),
        config("tun0", "provider-netd", EthernetBackend::Networkd),
    ])
    .await;
    let wifi = OperationId::new();
    manager
        .start_wifi_connect("wlan0", "Cafe", &wifi)
        .await
        .unwrap();
    let vpn = OperationId::new();
    let profile = ProfileId::new("test-vpn".to_string()).unwrap();
    save_test_profile(&manager, &profile).await;
    manager.start_connect("tun0", &profile, &vpn).await.unwrap();
    for (interface, provider, backend, identity) in [
        (
            "wlan0",
            "provider-nm",
            EthernetBackend::NetworkManager,
            "nm:/Devices/9",
        ),
        (
            "tun0",
            "provider-netd",
            EthernetBackend::Networkd,
            "netd:2:/link/_32",
        ),
    ] {
        let row = verify(&manager, interface, provider, backend, ":1.30", identity).await;
        assert_eq!(row.state, OwnershipState::Verified);
        assert_eq!(
            claim(&manager, &row, "active").await,
            Err(ApiError::Conflict)
        );
        let operation = if interface == "wlan0" { &wifi } else { &vpn };
        assert!(manager.cancel_operation(operation).await.unwrap());
        assert_eq!(claim(&manager, &row, "idle").await, Err(ApiError::Conflict));
    }
}

#[tokio::test]
async fn ethernet_claim_blocks_competing_link_admission_only_until_release() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) =
        manager_with_config(&[config("eth0", "nm", backend), config("eth1", "nm", backend)]).await;
    let eth0 = verify(&manager, "eth0", "nm", backend, ":1.10", "nm:/Devices/1").await;
    let eth1 = verify(&manager, "eth1", "nm", backend, ":1.10", "nm:/Devices/2").await;
    let first = claim(&manager, &eth0, "first").await.unwrap();
    let live = claim(&manager, &eth1, "second").await.unwrap();
    let profile = ProfileId::new("test-vpn".to_string()).unwrap();
    save_test_profile(&manager, &profile).await;
    let wifi = OperationId::new();
    let vpn = OperationId::new();
    assert!(matches!(
        manager.start_wifi_connect("eth0", "Cafe", &wifi).await,
        Err(ApiError::Conflict)
    ));
    assert!(matches!(
        manager.start_connect("eth1", &profile, &vpn).await,
        Err(ApiError::Conflict)
    ));
    assert!(manager.operation_record(&wifi).await.unwrap().is_none());
    assert!(manager.operation_record(&vpn).await.unwrap().is_none());
    let first_write = manager.begin_network_execution(&first).await.unwrap();
    let second_write = manager.begin_network_execution(&live).await.unwrap();
    assert!(manager.release_network_claim(&first).await.unwrap());
    assert!(matches!(
        manager.start_wifi_connect("eth0", "Cafe", &wifi).await,
        Err(ApiError::Conflict)
    ));
    drop(first_write);
    manager
        .start_wifi_connect("eth0", "Cafe", &wifi)
        .await
        .unwrap();
    assert_eq!(manager.validate_network_claim(&live).await.unwrap(), live);
    assert!(manager.release_network_claim(&live).await.unwrap());
    assert!(matches!(
        manager.start_connect("eth1", &profile, &vpn).await,
        Err(ApiError::Conflict)
    ));
    drop(second_write);
    manager.start_connect("eth1", &profile, &vpn).await.unwrap();
}

#[tokio::test]
async fn invalid_configuration_clears_configured_rows_and_blocks_refresh() {
    let (manager, _dir) = manager_with_config(&[config(
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
    )])
    .await;
    let owner = verify(
        &manager,
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
        ":1.50",
        "nm:/org/freedesktop/NetworkManager/Devices/1",
    )
    .await;
    let live = claim(&manager, &owner, "claim-before-invalid")
        .await
        .unwrap();

    assert_eq!(
        manager
            .invalidate_network_configuration("config")
            .await
            .unwrap(),
        vec!["eth0".to_owned()]
    );
    let row = manager.interface_ownership("eth0").await.unwrap();
    assert_eq!(row.state, OwnershipState::Invalidated);
    assert_eq!(row.configured_provider_id, None);
    assert_eq!(row.verified_provider_id, None);
    assert_eq!(row.generation, 2);
    assert_eq!(
        manager.begin_network_observation("eth0").await.unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(
        manager.validate_network_claim(&live).await.unwrap_err(),
        ApiError::NotFound
    );
    let valid = [config(
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
    )];
    let (_, observe) = manager
        .replace_configured_interfaces_tracking(&valid)
        .await
        .unwrap();
    assert_eq!(observe, ["eth0"]);
    let recovered = manager.begin_network_observation("eth0").await.unwrap();
    assert!(recovered > row.generation);
}

#[tokio::test]
async fn rejected_snapshot_blocks_fresh_and_in_flight_observations() {
    let backend = EthernetBackend::NetworkManager;
    let valid = [config("eth0", "nm", backend), config("eth1", "nm", backend)];
    let (manager, _dir) = manager_with_config(&valid).await;
    for bad in [
        vec![
            config("eth2", "nm", backend),
            config("eth2", "duplicate", backend),
        ],
        vec![config("bad/name", "nm", backend)],
        vec![config("eth0", "", backend)],
    ] {
        manager.replace_configured_interfaces(&valid).await.unwrap();
        let owner = verify(&manager, "eth0", "nm", backend, ":1.1", "nm:/Devices/1").await;
        let live = claim(&manager, &owner, "before-invalid").await.unwrap();
        let pending = manager.begin_network_observation("eth1").await.unwrap();
        assert_eq!(
            manager.replace_configured_interfaces(&bad).await,
            Err(ApiError::InvalidArg)
        );
        assert_eq!(
            manager.validate_network_claim(&live).await,
            Err(ApiError::NotFound)
        );
        assert_eq!(
            manager.begin_network_observation("eth0").await,
            Err(ApiError::Conflict)
        );
        assert_eq!(
            manager
                .commit_network_observation(
                    "eth1",
                    pending,
                    verified_outcome("nm", backend, 1, ":1.1", "nm:/Devices/2"),
                )
                .await,
            Err(ApiError::Conflict)
        );
        let rows = manager.network_ownership_snapshot().await.unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| {
            row.configured_provider_id.is_none()
                && row.configured_backend.is_none()
                && row.verified_provider_epoch.is_none()
        }));
    }
}

#[tokio::test]
async fn claim_requires_exact_provider_epoch_and_pending_observation_keeps_other_backend() {
    let (manager, _dir) = manager_with_config(&[
        config("eth0", "provider-nm", EthernetBackend::NetworkManager),
        config("eth1", "provider-netd", EthernetBackend::Networkd),
    ])
    .await;
    let eth0 = verify_epoch(
        &manager,
        "eth0",
        "provider-nm",
        EthernetBackend::NetworkManager,
        7,
        ":1.60",
        "nm:/org/freedesktop/NetworkManager/Devices/1",
    )
    .await;
    assert_eq!(
        manager
            .claim_network_execution(
                "eth0",
                "wrong-epoch",
                "provider-nm",
                EthernetBackend::NetworkManager,
                eth0.generation,
                "connect",
                8,
            )
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    let claim = manager
        .claim_network_execution(
            "eth0",
            "exact-epoch",
            "provider-nm",
            EthernetBackend::NetworkManager,
            eth0.generation,
            "connect",
            7,
        )
        .await
        .unwrap();
    assert_eq!(claim.provider_epoch, 7);

    // A pending observation of eth1 is not revoked by an unrelated NM object
    // change, but is revoked by a networkd change.
    let eth1 = manager.begin_network_observation("eth1").await.unwrap();
    assert!(manager
        .invalidate_network_object(
            EthernetBackend::NetworkManager,
            "/org/freedesktop/NetworkManager/Devices/2",
            "unrelated",
        )
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        manager.interface_ownership("eth1").await.unwrap().state,
        OwnershipState::Observing
    );
    assert_eq!(
        manager
            .interface_ownership("eth1")
            .await
            .unwrap()
            .generation,
        eth1
    );
    assert_eq!(
        manager
            .invalidate_network_object(
                EthernetBackend::Networkd,
                "/org/freedesktop/network1/link/_32",
                "link_changed",
            )
            .await
            .unwrap(),
        vec!["eth1".to_owned()]
    );
    assert_eq!(
        manager
            .commit_network_observation("eth1", eth1, NetworkObservationOutcome::Unresolved)
            .await
            .unwrap_err(),
        ApiError::Conflict
    );

    // An identical config reload keeps verified rows and live claims.
    let rows = manager
        .replace_configured_interfaces(&[
            config("eth0", "provider-nm", EthernetBackend::NetworkManager),
            config("eth1", "provider-netd", EthernetBackend::Networkd),
        ])
        .await
        .unwrap();
    assert_eq!(
        rows.iter().find(|row| row.interface == "eth0").unwrap(),
        &eth0
    );
    assert_eq!(
        manager
            .validate_network_claim(&claim)
            .await
            .unwrap()
            .claim_id,
        "exact-epoch"
    );
    assert_eq!(
        manager
            .invalidate_network_object(
                EthernetBackend::NetworkManager,
                "/org/freedesktop/NetworkManager/Devices/1",
                "device_removed",
            )
            .await
            .unwrap(),
        ["eth0"]
    );
    assert_eq!(
        manager.validate_network_claim(&claim).await,
        Err(ApiError::NotFound)
    );
}

#[tokio::test]
async fn blocked_policy_wakes_when_a_competing_claim_is_released() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "nm", backend)]).await;
    let owner = verify(&manager, "eth0", "nm", backend, ":1.10", "nm:/Devices/1").await;
    let first = claim(&manager, &owner, "inflight").await.unwrap();
    let mut changes = manager.providers.watch_policy("eth0").unwrap();
    assert_eq!(
        manager.network_write_candidate("eth0").await,
        Err(ApiError::Conflict)
    );
    assert!(manager.release_network_claim(&first).await.unwrap());
    assert_eq!(changes.try_recv(), Ok(()));
    let (candidate, _) = manager.network_write_candidate("eth0").await.unwrap();
    let competing = claim(&manager, &candidate, "second").await.unwrap();
    assert_eq!(
        claim(&manager, &candidate, "policy").await,
        Err(ApiError::Conflict)
    );
    assert!(manager.release_network_claim(&competing).await.unwrap());
    assert_eq!(changes.try_recv(), Ok(()));
}

#[tokio::test]
async fn exclusive_write_fence_survives_sql_deletion_until_guard_drops() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "nm", backend)]).await;
    let owner = verify(&manager, "eth0", "nm", backend, ":1.10", "nm:/Devices/1").await;
    let claim = claim(&manager, &owner, "inflight").await.unwrap();

    let (left, right) = tokio::join!(
        manager.begin_network_execution(&claim),
        manager.begin_network_execution(&claim)
    );
    let fence = match (left, right) {
        (Ok(fence), Err(ApiError::Conflict)) | (Err(ApiError::Conflict), Ok(fence)) => fence,
        _ => panic!("expected exactly one live write fence"),
    };
    assert_eq!(fence.interface(), "eth0");
    assert_eq!(fence.observation_generation(), owner.generation);
    assert_eq!(
        manager.begin_network_execution(&claim).await.unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(
        manager.begin_network_observation("eth0").await,
        Err(ApiError::Conflict)
    );

    {
        let conn = manager.conn.lock().await;
        conn.execute("DELETE FROM network_execution_claims", [])
            .unwrap();
    }
    assert_eq!(
        manager.validate_network_claim(&claim).await,
        Err(ApiError::NotFound)
    );
    assert!(!manager.release_network_claim(&claim).await.unwrap());
    assert_eq!(
        manager.begin_network_execution(&claim).await.unwrap_err(),
        ApiError::NotFound
    );
    assert_eq!(
        self::claim(&manager, &owner, "replacement").await,
        Err(ApiError::Conflict)
    );

    drop(fence);
    let replacement = self::claim(&manager, &owner, "replacement").await.unwrap();
    assert_eq!(
        manager.validate_network_claim(&replacement).await.unwrap(),
        replacement
    );
    assert!(!manager.release_network_claim(&claim).await.unwrap());
    assert_eq!(
        manager.validate_network_claim(&replacement).await.unwrap(),
        replacement
    );
    let next_fence = manager.begin_network_execution(&replacement).await.unwrap();
    assert_eq!(next_fence.interface(), "eth0");
}

#[tokio::test]
async fn invalidation_during_execution_keeps_write_fence_held() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "nm", backend)]).await;
    let owner = verify(&manager, "eth0", "nm", backend, ":1.10", "nm:/Devices/1").await;
    let claim = claim(&manager, &owner, "inflight").await.unwrap();
    let fence = manager.begin_network_execution(&claim).await.unwrap();

    manager
        .invalidate_network_observation_token("eth0", owner.generation, backend, "transfer")
        .await
        .unwrap();
    let invalidated = manager.interface_ownership("eth0").await.unwrap();
    assert_eq!(invalidated.state, OwnershipState::Invalidated);
    assert_eq!(invalidated.generation, owner.generation + 1);
    assert_eq!(
        invalidated.configured_provider_id,
        owner.configured_provider_id
    );
    assert_eq!(invalidated.verified_provider_id, None);
    assert_eq!(
        manager.validate_network_claim(&claim).await,
        Err(ApiError::NotFound)
    );
    assert!(!manager.release_network_claim(&claim).await.unwrap());
    assert_eq!(
        manager.begin_network_execution(&claim).await.unwrap_err(),
        ApiError::NotFound
    );
    assert_eq!(
        manager.begin_network_observation("eth0").await,
        Err(ApiError::Conflict)
    );

    drop(fence);
    let refreshed = verify(&manager, "eth0", "nm", backend, ":1.11", "nm:/Devices/1").await;
    assert_eq!(refreshed.generation, invalidated.generation + 1);
    let next_claim = self::claim(&manager, &refreshed, "after").await.unwrap();
    let next_fence = manager.begin_network_execution(&next_claim).await.unwrap();
    assert_eq!(next_fence.interface(), "eth0");
}

#[tokio::test]
async fn transfer_commit_is_atomic_under_fence_and_requires_current_epoch() {
    let source_backend = EthernetBackend::NetworkManager;
    let target_backend = EthernetBackend::Networkd;
    let target_id = target_backend.as_str();
    let (manager, _dir) = manager_with_config(&[
        config("eth0", "provider-nm", source_backend),
        config("eth1", "provider-nm", source_backend),
    ])
    .await;
    let (target_instance, first_target_epoch) =
        register_transfer_provider(&manager, target_backend);
    let eth0 = verify(
        &manager,
        "eth0",
        "provider-nm",
        source_backend,
        ":1.10",
        "nm:/Devices/1",
    )
    .await;
    let eth1 = verify(
        &manager,
        "eth1",
        "provider-nm",
        source_backend,
        ":1.11",
        "nm:/Devices/2",
    )
    .await;
    let source_claim = manager
        .claim_network_execution(
            "eth0",
            "transfer-source",
            "provider-nm",
            source_backend,
            eth0.generation,
            "disconnect",
            eth0.verified_provider_epoch.unwrap(),
        )
        .await
        .unwrap();
    let peer_claim = claim(&manager, &eth1, "peer").await.unwrap();
    let fence = manager
        .begin_network_execution(&source_claim)
        .await
        .unwrap();
    let peer_fence = manager.begin_network_execution(&peer_claim).await.unwrap();

    manager
        .invalidate_network_observation_token("eth0", eth0.generation, source_backend, "transfer")
        .await
        .unwrap();
    let post = manager.interface_ownership("eth0").await.unwrap();
    assert_eq!(post.generation, eth0.generation + 1);
    assert_eq!(post.state, OwnershipState::Invalidated);

    assert_eq!(
        manager
            .commit_network_transfer(
                &fence,
                eth0.generation,
                verified_outcome(
                    target_id,
                    target_backend,
                    first_target_epoch,
                    ":1.20",
                    "netd:2:/link/_32",
                ),
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(manager.interface_ownership("eth0").await.unwrap(), post);

    manager
        .providers
        .update(&target_instance, 0, 2, transfer_caps())
        .unwrap();
    assert_eq!(
        manager
            .commit_network_transfer(
                &fence,
                post.generation,
                verified_outcome(
                    target_id,
                    target_backend,
                    first_target_epoch,
                    ":1.20",
                    "netd:2:/link/_32",
                ),
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(manager.interface_ownership("eth0").await.unwrap(), post);

    let current_epoch = manager
        .providers
        .verify_ready(target_id, target_backend.builtin_identity())
        .unwrap()
        .epoch;
    assert_ne!(current_epoch, first_target_epoch);
    let updated = manager
        .commit_network_transfer(
            &fence,
            post.generation,
            verified_outcome(
                target_id,
                target_backend,
                current_epoch,
                ":1.20",
                "netd:2:/link/_32",
            ),
        )
        .await
        .unwrap();
    assert_eq!(updated.generation, post.generation);
    assert_eq!(updated.configured_provider_id.as_deref(), Some(target_id));
    assert_eq!(updated.configured_backend, Some(target_backend));
    assert_eq!(updated.verified_provider_id.as_deref(), Some(target_id));
    assert_eq!(updated.verified_backend, Some(target_backend));
    assert_eq!(updated.verified_provider_epoch, Some(current_epoch));
    assert_eq!(updated.service_owner.as_deref(), Some(":1.20"));
    assert_eq!(updated.link_identity.as_deref(), Some("netd:2:/link/_32"));
    assert_eq!(updated.state, OwnershipState::Verified);
    assert_eq!(updated.reason, None);

    assert_eq!(manager.interface_ownership("eth1").await.unwrap(), eth1);
    assert_eq!(
        manager.validate_network_claim(&peer_claim).await.unwrap(),
        peer_claim
    );
    assert_eq!(
        manager.validate_network_claim(&source_claim).await,
        Err(ApiError::NotFound)
    );
    assert!(!manager.release_network_claim(&source_claim).await.unwrap());
    assert_eq!(
        manager
            .claim_network_execution(
                "eth0",
                "while-fenced",
                target_id,
                target_backend,
                updated.generation,
                "connect",
                current_epoch,
            )
            .await,
        Err(ApiError::Conflict)
    );

    drop(fence);
    assert_eq!(
        manager.begin_network_observation("eth1").await,
        Err(ApiError::Conflict)
    );
    drop(peer_fence);
    let next_claim = manager
        .claim_network_execution(
            "eth0",
            "after-transfer",
            target_id,
            target_backend,
            updated.generation,
            "connect",
            current_epoch,
        )
        .await
        .unwrap();
    assert_eq!(
        manager.validate_network_claim(&next_claim).await.unwrap(),
        next_claim
    );
    let next_fence = manager.begin_network_execution(&next_claim).await.unwrap();
    assert_eq!(next_fence.interface(), "eth0");
}

#[tokio::test]
async fn transfer_commit_requires_unchanged_configured_assignment_and_verified_outcome() {
    let source_backend = EthernetBackend::NetworkManager;
    let target_backend = EthernetBackend::Networkd;
    let target_id = target_backend.as_str();
    let (manager, _dir) =
        manager_with_config(&[config("eth0", "provider-nm", source_backend)]).await;
    let (_, target_epoch) = register_transfer_provider(&manager, target_backend);
    let owner = verify(
        &manager,
        "eth0",
        "provider-nm",
        source_backend,
        ":1.10",
        "nm:/Devices/1",
    )
    .await;
    let claim = claim(&manager, &owner, "inflight").await.unwrap();
    let fence = manager.begin_network_execution(&claim).await.unwrap();

    assert_eq!(
        manager
            .commit_network_transfer(
                &fence,
                owner.generation,
                NetworkObservationOutcome::Unresolved,
            )
            .await,
        Err(ApiError::InvalidArg)
    );
    let (rows, observe) = manager
        .replace_configured_interfaces_tracking(&[config("eth0", target_id, target_backend)])
        .await
        .unwrap();
    assert_eq!(observe, ["eth0"]);
    let changed = rows.iter().find(|row| row.interface == "eth0").unwrap();
    assert_eq!(changed.generation, owner.generation + 1);
    assert_eq!(changed.configured_provider_id.as_deref(), Some(target_id));
    assert_eq!(
        manager
            .commit_network_transfer(
                &fence,
                changed.generation,
                verified_outcome(
                    target_id,
                    target_backend,
                    target_epoch,
                    ":1.20",
                    "netd:2:/link/_32",
                ),
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager
            .interface_ownership("eth0")
            .await
            .unwrap()
            .configured_provider_id
            .as_deref(),
        Some(target_id)
    );
}

async fn transfer_ready_fence(
    manager: &StateManager,
    source_backend: EthernetBackend,
    claim_id: &str,
) -> (InterfaceClaim, NetworkWriteFence) {
    let owner = verify(
        manager,
        "eth0",
        source_backend.as_str(),
        source_backend,
        ":1.10",
        "nm:/Devices/1",
    )
    .await;
    let claim = manager
        .claim_network_execution(
            "eth0",
            claim_id,
            owner.verified_provider_id.as_deref().unwrap(),
            source_backend,
            owner.generation,
            "transfer",
            owner.verified_provider_epoch.unwrap(),
        )
        .await
        .unwrap();
    let fence = manager.begin_network_execution(&claim).await.unwrap();
    manager
        .invalidate_network_observation_token("eth0", owner.generation, source_backend, "transfer")
        .await
        .unwrap();
    (claim, fence)
}

#[tokio::test]
async fn transfer_decision_survives_restart_blocks_observation_and_rejects_stale_acks() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, dir) = manager_with_config(&[config("eth0", "networkmanager", backend)]).await;
    register_transfer_provider(&manager, backend);
    let (claim, fence) = transfer_ready_fence(&manager, backend, "durable-transfer").await;
    let invalidated = manager.interface_ownership("eth0").await.unwrap();
    assert_eq!(invalidated.state, OwnershipState::Invalidated);
    assert_eq!(invalidated.reason.as_deref(), Some("transfer"));
    assert_eq!(
        manager.validate_network_claim(&claim).await,
        Err(ApiError::NotFound)
    );

    let serial = manager.begin_ethernet_transfer(&fence).await.unwrap();
    assert!(serial > 0);
    assert_eq!(
        manager.pending_ethernet_transfer().await.unwrap(),
        Some((serial, "durable-transfer".to_owned(), "eth0".to_owned(), false))
    );
    assert_eq!(manager.begin_network_observation("eth0").await, Err(ApiError::Conflict));
    assert_eq!(
        manager
            .replace_configured_interfaces(&[config("eth0", "networkd", EthernetBackend::Networkd)])
            .await,
        Err(ApiError::Conflict)
    );

    drop(fence);
    drop(manager);
    let reopened = StateManager::new(Some(get_temp_path(&dir))).await.unwrap();
    assert_eq!(
        reopened.pending_ethernet_transfer().await.unwrap(),
        Some((serial, "durable-transfer".to_owned(), "eth0".to_owned(), false))
    );
    assert_eq!(
        reopened.begin_network_observation("eth0").await,
        Err(ApiError::Conflict)
    );
    let unchanged = reopened
        .replace_configured_interfaces(&[config("eth0", "networkmanager", backend)])
        .await
        .unwrap();
    assert_eq!(unchanged[0].state, OwnershipState::Unresolved);
    assert_eq!(
        reopened
            .replace_configured_interfaces(&[config("eth0", "networkd", EthernetBackend::Networkd)])
            .await,
        Err(ApiError::Conflict)
    );
    let wifi = OperationId::new();
    assert!(matches!(
        reopened.start_wifi_connect("eth0", "Cafe", &wifi).await,
        Err(ApiError::Conflict)
    ));
    assert!(reopened.operation_record(&wifi).await.unwrap().is_none());

    for (serial, token, committed) in [
        (serial + 1, "durable-transfer", false),
        (serial, "other-transfer", false),
        (serial, "durable-transfer", true),
    ] {
        assert_eq!(
            reopened
                .acknowledge_ethernet_transfer(serial, token, committed)
                .await,
            Err(ApiError::Conflict)
        );
        assert!(reopened.pending_ethernet_transfer().await.unwrap().is_some());
    }
    reopened
        .acknowledge_ethernet_transfer(serial, "durable-transfer", false)
        .await
        .unwrap();
    assert_eq!(reopened.pending_ethernet_transfer().await.unwrap(), None);
    assert_eq!(
        reopened
            .acknowledge_ethernet_transfer(serial, "durable-transfer", false)
            .await,
        Err(ApiError::Conflict)
    );
    assert!(reopened.begin_network_observation("eth0").await.unwrap() > invalidated.generation);
}

#[tokio::test]
async fn transfer_commit_flips_pending_decisions_and_serial_stays_monotonic() {
    let source_backend = EthernetBackend::NetworkManager;
    let target_backend = EthernetBackend::Networkd;
    let target_id = target_backend.as_str();
    let (manager, _dir) = manager_with_config(&[config("eth0", "networkmanager", source_backend)])
        .await;
    let (_, _) = register_transfer_provider(&manager, source_backend);
    let (_, target_epoch) = register_transfer_provider(&manager, target_backend);
    let (_claim, fence) =
        transfer_ready_fence(&manager, source_backend, "committed-transfer").await;
    let serial = manager.begin_ethernet_transfer(&fence).await.unwrap();
    let invalidated = manager.interface_ownership("eth0").await.unwrap();
    let updated = manager
        .commit_network_transfer(
            &fence,
            invalidated.generation,
            verified_outcome(
                target_id,
                target_backend,
                target_epoch,
                ":1.20",
                "netd:2:/link/_32",
            ),
        )
        .await
        .unwrap();
    assert_eq!(updated.verified_backend, Some(target_backend));
    assert_eq!(
        manager.pending_ethernet_transfer().await.unwrap(),
        Some((serial, "committed-transfer".to_owned(), "eth0".to_owned(), true))
    );
    assert_eq!(
        manager
            .acknowledge_ethernet_transfer(serial, "committed-transfer", false)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager
            .acknowledge_ethernet_transfer(serial, "other-token", true)
            .await,
        Err(ApiError::Conflict)
    );
    assert!(manager.pending_ethernet_transfer().await.unwrap().is_some());
    manager
        .acknowledge_ethernet_transfer(serial, "committed-transfer", true)
        .await
        .unwrap();
    assert_eq!(manager.pending_ethernet_transfer().await.unwrap(), None);
    drop(fence);

    // A later decision gets a strictly larger AUTOINCREMENT serial.
    let next_claim = manager
        .claim_network_execution(
            "eth0",
            "second-transfer",
            target_id,
            target_backend,
            updated.generation,
            "transfer",
            target_epoch,
        )
        .await
        .unwrap();
    assert_eq!(next_claim.interface, "eth0");
    let next_fence = manager.begin_network_execution(&next_claim).await.unwrap();
    manager
        .invalidate_network_observation_token(
            "eth0",
            updated.generation,
            target_backend,
            "transfer",
        )
        .await
        .unwrap();
    let next_serial = manager.begin_ethernet_transfer(&next_fence).await.unwrap();
    assert!(next_serial > serial);
    assert_eq!(
        manager
            .acknowledge_ethernet_transfer(serial, "committed-transfer", true)
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(
        manager.pending_ethernet_transfer().await.unwrap(),
        Some((next_serial, "second-transfer".to_owned(), "eth0".to_owned(), false))
    );
    manager
        .acknowledge_ethernet_transfer(next_serial, "second-transfer", false)
        .await
        .unwrap();
    assert_eq!(manager.pending_ethernet_transfer().await.unwrap(), None);
}

#[tokio::test]
async fn active_vpn_state_prevents_starting_a_durable_transfer() {
    let backend = EthernetBackend::NetworkManager;
    let (manager, _dir) = manager_with_config(&[config("eth0", "networkmanager", backend)]).await;
    register_transfer_provider(&manager, backend);
    let profile = ProfileId::new("test-vpn".to_string()).unwrap();
    save_test_profile(&manager, &profile).await;
    let vpn = OperationId::new();
    manager.start_connect("tun0", &profile, &vpn).await.unwrap();
    let (_, fence) = transfer_ready_fence(&manager, backend, "vpn-blocked").await;
    assert_eq!(manager.begin_ethernet_transfer(&fence).await, Err(ApiError::Conflict));
    assert_eq!(manager.pending_ethernet_transfer().await.unwrap(), None);
}

#[tokio::test]
async fn committed_transfer_still_records_monitor_withdrawal_before_ack() {
    let source_backend = EthernetBackend::NetworkManager;
    let target_backend = EthernetBackend::Networkd;
    let target_id = target_backend.as_str();
    let (manager, _dir) = manager_with_config(&[config("eth0", "networkmanager", source_backend)])
        .await;
    let (_, _) = register_transfer_provider(&manager, source_backend);
    let (_, target_epoch) = register_transfer_provider(&manager, target_backend);
    let (claim, fence) =
        transfer_ready_fence(&manager, source_backend, "withdrawn-transfer").await;
    let serial = manager.begin_ethernet_transfer(&fence).await.unwrap();
    let invalidated = manager.interface_ownership("eth0").await.unwrap();

    assert!(manager
        .begin_network_rechecks(source_backend, None, false)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        manager.interface_ownership("eth0").await.unwrap(),
        invalidated
    );

    let updated = manager
        .commit_network_transfer(
            &fence,
            invalidated.generation,
            verified_outcome(
                target_id,
                target_backend,
                target_epoch,
                ":1.20",
                "netd:2:/link/_32",
            ),
        )
        .await
        .unwrap();
    assert_eq!(updated.state, OwnershipState::Verified);
    assert_eq!(
        manager.pending_ethernet_transfer().await.unwrap(),
        Some((serial, "withdrawn-transfer".to_owned(), "eth0".to_owned(), true))
    );

    assert!(manager
        .begin_network_rechecks(target_backend, None, false)
        .await
        .unwrap()
        .is_empty());
    let withdrawn = manager.interface_ownership("eth0").await.unwrap();
    assert_eq!(withdrawn.generation, updated.generation + 1);
    assert_eq!(withdrawn.state, OwnershipState::Invalidated);
    assert_eq!(withdrawn.reason.as_deref(), Some("owner_changed"));
    assert_eq!(withdrawn.configured_provider_id.as_deref(), Some(target_id));
    assert_eq!(withdrawn.verified_provider_id, None);
    assert_eq!(
        manager.pending_ethernet_transfer().await.unwrap(),
        Some((serial, "withdrawn-transfer".to_owned(), "eth0".to_owned(), true))
    );
    manager
        .acknowledge_ethernet_transfer(serial, "withdrawn-transfer", true)
        .await
        .unwrap();
    assert_eq!(manager.pending_ethernet_transfer().await.unwrap(), None);
    drop(fence);
    let _ = claim;
}
