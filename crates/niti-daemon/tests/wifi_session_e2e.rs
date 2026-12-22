//! MED-130: the production daemon and broker libraries share one unprivileged test
//! process and UID, with separate connections to private buses. No installed services.
#![cfg(feature = "secret-service")]

#[path = "common/login_fixture.rs"]
mod login_fixture;
mod med130;

use std::{io::Write, sync::atomic::Ordering::SeqCst, time::Duration};

use med130::*;

macro_rules! scenario {
    ($name:ident, $rig:ident, $body:block) => {
        #[test]
        fn $name() {
            isolated(|$rig| async move $body)
        }
    };
}

scenario!(receipt_is_confirmed_before_connected_and_only_then_persisted, rig, {
    rig.mode("hold-confirm").await;
    let (mut writer, _) = rig.begin().await;
    writer.write_all(&rig.marker).unwrap();
    rig.wait("AwaitInput").await;
    rig.state("wlan0", "PreparingCredentials").await;
    let before = rig.snapshot().await;
    before.lifecycle(2, None);
    before.no_write();
    assert_eq!(before.count("AwaitInput"), 1);
    assert_eq!(before.count("AwaitInput:ok"), 0);
    assert_eq!(before.count("Run"), 0);
    assert_eq!(before.count("activate"), 0);
    drop(writer);
    rig.wait("confirm-pending").await;
    rig.state("wlan0", "ApplyingNetworkPolicy").await;
    let confirming = rig.snapshot().await;
    confirming.lifecycle(5, None);
    confirming.no_write();
    assert_eq!(confirming.count("Save"), 0);
    rig.mode("").await;
    rig.release("confirm-pending").await;
    rig.wait("Save:ok").await;
    rig.wait("Connected").await;
    rig.state("wlan0", "Connected").await;
    rejected(rig.authorize("connect", false).await, INVALID, None);
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.ordered(&[
        "org.niti.v1.connection.connect",
        "Prepare",
        "Prepare:ok",
        "Validating",
        "PreparingCredentials",
        "org.niti.v1.secret.authorize",
        "registered",
        "activate",
        "supplied",
        &format!("receipt:{ACTIVE}"),
        "Run:ok",
        "ApplyingNetworkPolicy",
        &format!("confirm:{ACTIVE}:State"),
        "Connected",
        "save-state:Connected",
        "Save",
        "write",
        "persisted",
        "Save:ok",
    ]);
    for field in ["State", "Connection", "Uuid", "Devices"] {
        result.ordered(&["Run:ok", &format!("confirm:{ACTIVE}:{field}"), "Connected"]);
    }
    for field in ["Interface", "State", "ActiveConnection"] {
        result.ordered(&[
            "Run:ok",
            &format!("confirm:/org/freedesktop/NetworkManager/Devices/2:{field}"),
            "Connected",
        ]);
    }
    for check in [
        "confirm:/org/freedesktop/NetworkManager/Settings/4:GetSettings",
        "confirm:/link2:AdministrativeState",
        "confirm:/:GetManagedObjects",
    ] {
        result.ordered(&["Run:ok", check, "Connected"]);
    }
    for label in ["Prepare", "Run", "AwaitInput", "registered", "activate", "supplied", "Save", "write", "persisted"] {
        assert_eq!(result.count(label), 1, "{label}");
    }
    assert_eq!(result.count("Cancel"), 0);
    rejected(rig.save(false, result.slot, "connect", ACTIVE).await, DENIED, None);
    assert_eq!(rig.snapshot().await.count("write"), 1);
});

macro_rules! confirmation_failure {
    ($name:ident, $mode:literal) => {
        scenario!($name, rig, {
            rig.mode($mode).await;
            rig.submit().await;
            rig.wait("disconnect-pending").await;
            rig.state("wlan0", "ApplyingNetworkPolicy").await;
            let pending = rig.snapshot().await;
            pending.lifecycle(5, None);
            pending.ordered(&["Run:ok", "daemon-active", "Cancel", "disconnect-pending"]);
            pending.no_write();
            rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
            rig.release("disconnect-pending").await;
            rig.wait("Disconnected").await;
            rig.state("wlan0", "Disconnected").await;
            let result = rig.snapshot().await;
            result.rollback();
            result.lifecycle(5, Some(UNAVAILABLE));
            assert_eq!(result.count("Save"), 0);
            assert_eq!(result.count("Connected"), 0);
            assert_eq!(result.count("write"), 0);
            assert_eq!(result.count("persisted"), 0);
            assert_eq!(result.current, "/");
        });
    };
}

confirmation_failure!(inactive_for_daemon_waits_for_exact_cleanup, "confirm-false");
confirmation_failure!(daemon_property_error_never_commits_connected, "confirm-error");

scenario!(failed_cleanup_stays_exclusive_until_provider_changes, rig, {
    rig.mode("hold-confirm").await;
    rig.submit().await;
    rig.wait("confirm-pending").await;
    rig.mode("disconnect-failure").await;
    assert!(rig.cancel("connect").await);
    rig.release("confirm-pending").await;
    rig.wait("Cancel:Unavailable").await;
    let pending = rig.snapshot().await;
    pending.lifecycle(5, None);
    pending.no_write();
    pending.no_disconnect();
    assert_eq!(pending.current, ACTIVE);
    rig.state("wlan0", "ApplyingNetworkPolicy").await;
    rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
    rig.mode("").await;
    rig.change("cleanup-ready").await;
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    result.lifecycle(5, Some("cancelled"));
    result.no_write();
    result.no_disconnect();
    let exact = format!("deactivate:{ACTIVE}");
    result.ordered(&[&exact, "Cancel:Unavailable", &exact, "Cancel:ok", "Disconnected"]);
    assert_eq!(result.current, "/");
});

macro_rules! invalid_channel {
    ($name:ident, $extra:expr) => {
        scenario!($name, rig, {
            let (mut writer, _) = rig.begin().await;
            writer.write_all(&rig.marker).unwrap();
            writer.write_all(&$extra).unwrap();
            drop(writer);
            rig.wait("Disconnected").await;
            rig.state("wlan0", "Disconnected").await;
            let result = rig.snapshot().await;
            result.lifecycle(2, Some(INVALID));
            result.no_write();
            assert_eq!(result.count("activate"), 0);
        });
    };
}

invalid_channel!(control_character_rejects_entire_psk, [b'\n']);
invalid_channel!(over_four_kib_rejects_entire_psk, [b'x'; 4096]);

scenario!(wrong_sender_slot_and_premature_save_do_not_consume_grant, rig, {
    rejected(rig.prepare(0).await, "org.niti.UserWifi1.Error.InvalidArg", None);
    let elapsed = rig.monotonic().await;
    rejected(rig.prepare(elapsed).await, "org.niti.UserWifi1.Error.Unavailable", None);
    rig.connect("Lab", "wlan0", "connect").await.unwrap();
    rig.wait("AwaitInput").await;
    let pre = rig.snapshot().await;
    assert_eq!(pre.count("AwaitInput"), 1);
    assert_eq!(pre.count("AwaitInput:ok"), 0);
    assert_eq!(pre.count("Run"), 0);
    assert_eq!(pre.count("activate"), 0);
    let slot = pre.slot;
    rejected(rig.prepare(rig.monotonic().await + 5000).await, "org.niti.UserWifi1.Error.Busy", None);
    rejected(rig.authorize("connect", true).await, INVALID, None);
    rejected(rig.save(true, slot, "connect", ACTIVE).await, DENIED, None);
    rejected(rig.save(false, slot + 1, "connect", ACTIVE).await, DENIED, None);
    rejected(rig.save(false, slot, "connect", ACTIVE).await, DENIED, None);
    rig.wait_n("Save:Denied", 2).await;
    let saves_before = rig.snapshot().await.count("Save");
    let denial = rig.authorize_for("connect", false, "eap_secret").await;
    let Err(zbus::Error::MethodError(name, _, reply)) = denial else {
        panic!("expected rejection of eap_secret for Wi-Fi PSK");
    };
    assert_eq!(name.as_str(), INVALID);
    assert!(reply.data().fds().is_empty());
    let (mut writer, _ttl) = rig.authorize("connect", false).await.unwrap();
    writer.write_all(&rig.marker).unwrap();
    rejected(rig.authorize("connect", false).await, CONFLICT, None);
    assert!(rig.cancel("connect").await);
    let broken = writer.write_all(&[0u8]).unwrap_err();
    assert_eq!(broken.kind(), std::io::ErrorKind::BrokenPipe);
    drop(writer);
    rejected(rig.authorize("connect", false).await, INVALID, None);
    assert!(!rig.cancel("connect").await);
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    result.no_write();
    assert_eq!(result.count("Save"), saves_before);
    assert_eq!(result.count("Save:ok"), 0);
    result.lifecycle(2, Some("cancelled"));
    assert_eq!(result.count("activate"), 0);
    assert_eq!(result.count("Disconnected"), 1);
});

scenario!(wrong_receipt_or_operation_cannot_save_staged_secret, rig, {
    rig.mode("hold-confirm").await;
    rig.submit().await;
    rig.wait("confirm-pending").await;
    let slot = rig.snapshot().await.slot;
    rejected(rig.save(false, slot, "other", ACTIVE).await, DENIED, None);
    rejected(rig.save(false, slot, "connect", REPLACEMENT).await, DENIED, None);
    rig.snapshot().await.no_write();
    assert!(rig.cancel("connect").await);
    rig.release("confirm-pending").await;
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    result.lifecycle(5, Some("cancelled"));
    result.rollback();
});

scenario!(lost_login_session_does_not_fall_back_to_machine, rig, {
    rig.mode("hold-search").await;
    rig.submit().await;
    rig.wait("before-storage").await;
    rig.session.active.store(false, SeqCst);
    rig.release("before-storage").await;
    rig.wait("Save:Denied").await;
    rig.state("wlan0", "Connected").await;
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.no_write();
    result.no_disconnect();
    rig.session.active.store(true, SeqCst);
    rig.mode("").await;
    rig.connected("wlan1", "next", 1).await;
    rig.wait_n("Connected", 2).await;
});

scenario!(absent_user_broker_fails_without_machine_fallback, rig, {
    rig.close_broker().await;
    rig.wait_broker_name_released().await;
    rejected(rig.connect("Lab", "wlan0", "connect").await, "org.niti.error.AuthRequired", None);
    rig.assert_machine_untouched();
    let result = rig.snapshot().await;
    assert!(result.events.is_empty());
    assert_eq!(result.count("Prepare"), 0);
    assert_eq!(result.count("activate"), 0);
    assert_eq!(result.current, "/");
    result.no_write();
    result.no_disconnect();
});

scenario!(polkit_denies_only_secret_authorize_for_live_psk_operation, rig, {
    rig.mode("deny-authorize").await;
    // The connect admission itself uses org.niti.v1.connection.connect, which
    // the fixture policy still allows. The operation is live and waiting for
    // its PSK.
    rig.connect("Lab", "wlan0", "connect").await.unwrap();
    rig.wait("PreparingCredentials").await;
    // Policy refuses only org.niti.v1.secret.authorize. The same initiator on
    // the same live operation is denied a secret channel, and the refusal is a
    // MethodError that carries no file descriptor.
    let Err(denial) = rig.authorize("connect", false).await else {
        panic!("expected policy denial of org.niti.v1.secret.authorize");
    };
    let zbus::Error::MethodError(name, _, reply) = denial else {
        panic!("expected MethodError denial");
    };
    assert_eq!(name.as_str(), "org.niti.error.AuthRequired");
    assert!(reply.data().fds().is_empty(), "denial must not deliver a file descriptor");
    // A second refusal on the same operation is forwarded to policy again.
    rejected(rig.authorize("connect", false).await, "org.niti.error.AuthRequired", None);
    // Re-enabling the policy action proves the grant outlived the refusals:
    // the same initiator authorizes the same operation and keeps its writer.
    rig.mode("").await;
    let (mut writer, _ttl) = rig.authorize("connect", false).await.unwrap();
    // The writer stays open through the cancellation; only after it completes
    // is the secret input revoked and the descriptor closed.
    assert!(rig.cancel("connect").await);
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let broken = writer.write_all(&[0u8]).unwrap_err();
    assert_eq!(broken.kind(), std::io::ErrorKind::BrokenPipe);
    drop(writer);
    let result = rig.snapshot().await;
    result.lifecycle(2, Some("cancelled"));
    // No activation, no persistence and no machine-broker call happened for
    // the refused-then-granted PSK; the two refusals and the successful grant
    // each reached policy exactly once.
    assert_eq!(result.count("activate"), 0);
    assert_eq!(result.count("Save"), 0);
    assert_eq!(result.count("org.niti.v1.secret.authorize"), 3);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.current, "/");
    rig.assert_machine_untouched();
});

scenario!(unavailable_secret_service_fails_save_without_rollback_or_write, rig, {
    rig.mode("store-unavailable").await;
    rig.submit().await;
    rig.wait("Save:Unavailable").await;
    rig.state("wlan0", "Connected").await;
    let slot = rig.snapshot().await.slot;
    rejected(rig.save(false, slot, "connect", ACTIVE).await, DENIED, None);
    rig.assert_machine_untouched();
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.current, ACTIVE);
    result.ordered(&["Connected", "save-state:Connected", "Save", "Save:Unavailable"]);
    assert_eq!(result.count("Cancel"), 0);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    assert!(!rig.cancel("connect").await);
    rig.mode("").await;
    rig.connected("wlan1", "next", 1).await;
    rig.wait_n("Connected", 2).await;
    rig.state("wlan0", "Connected").await;
    let next = rig.snapshot().await;
    assert_eq!(next.count("write"), 1);
    assert_eq!(next.count("persisted"), 1);
});

scenario!(session_loss_during_confirmation_rolls_back_before_reporting_failure, rig, {
    rig.mode("hold-confirm").await;
    rig.submit().await;
    rig.wait("confirm-pending").await;
    rig.session.active.store(false, SeqCst);
    rig.release("confirm-pending").await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let result = rig.snapshot().await;
    result.rollback();
    result.lifecycle(5, Some("org.niti.error.AuthRequired"));
    result.ordered(&["Run:ok", "Cancel", "Cancel:ok", "Disconnected"]);
    assert_eq!(result.count("Save"), 0);
    assert_eq!(result.current, "/");
});

scenario!(session_loss_after_activation_does_not_deny_worker_cleanup, rig, {
    rig.mode("hold-confirm").await;
    rig.submit().await;
    rig.wait("confirm-pending").await;
    rig.session.active.store(false, SeqCst);
    assert!(rig.cancel("connect").await);
    rig.release("confirm-pending").await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let result = rig.snapshot().await;
    result.rollback();
    result.lifecycle(5, Some("cancelled"));
    result.ordered(&["Run:ok", "Cancel", &format!("deactivate:{ACTIVE}"), "Cancel:ok", "Disconnected"]);
    assert_eq!(result.current, "/");
});

scenario!(cancel_activating_deactivates_receipt_not_current_device, rig, {
    rig.mode("activating").await;
    rig.submit().await;
    rig.wait("activating").await;
    assert!(rig.cancel("connect").await);
    rig.wait("disconnect-pending").await;
    rig.change("replacement").await;
    rig.release("disconnect-pending").await;
    rig.wait("Disconnected").await;
    assert!(!rig.cancel("connect").await);
    let result = rig.snapshot().await;
    result.rollback();
    result.lifecycle(2, Some("cancelled"));
    assert_eq!(result.current, REPLACEMENT);
});

scenario!(cancel_drains_late_activation_before_terminal_event, rig, {
    rig.mode("late").await;
    rig.submit().await;
    rig.wait("activation-pending").await;
    assert!(rig.cancel("connect").await);
    rig.wait("Run:Cancelled").await;
    assert_eq!(rig.snapshot().await.count("cleanup-result"), 0);
    rig.state("wlan0", "PreparingCredentials").await;
    rig.snapshot().await.lifecycle(2, None);
    rig.release("activation-pending").await;
    rig.wait("disconnect-pending").await;
    rig.change("replacement").await;
    rig.release("disconnect-pending").await;
    rig.wait("Disconnected").await;
    assert!(!rig.cancel("connect").await);
    let result = rig.snapshot().await;
    result.lifecycle(2, Some("cancelled"));
    result.rollback();
    result.ordered(&["Cancel", &format!("deactivate:{ACTIVE}"), "Disconnected"]);
    assert_eq!(result.current, REPLACEMENT);
});

scenario!(late_reply_after_replacement_cannot_drop_an_existing_activation, rig, {
    rig.mode("late").await;
    rig.submit().await;
    rig.wait("activation-pending").await;
    assert!(rig.cancel("connect").await);
    rig.wait("Run:Cancelled").await;
    assert_eq!(rig.snapshot().await.count("cleanup-result"), 0);
    rig.change("replacement").await;
    rig.mode("").await;
    rig.release("activation-pending").await;
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    result.lifecycle(2, Some("cancelled"));
    result.rollback();
    assert_eq!(result.current, REPLACEMENT);
});

scenario!(definitive_late_refusal_resolves_cancel_without_nm_state_signal, rig, {
    rig.mode("late-refusal").await;
    rig.submit().await;
    rig.wait("activation-pending").await;
    assert!(rig.cancel("connect").await);
    rig.wait("Run:Cancelled").await;
    assert_eq!(rig.snapshot().await.count("cleanup-result"), 0);
    rig.snapshot().await.lifecycle(2, None);
    rig.release("activation-pending").await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let result = rig.snapshot().await;
    result.lifecycle(2, Some("cancelled"));
    result.ordered(&["Cancel", "activation-refused", "Cancel:ok", "Disconnected"]);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    assert_eq!(result.current, "/");
});

scenario!(restart_cannot_fabricate_disconnected_while_cleanup_is_pending, rig, {
    if std::env::var_os("NITI_PRIVATE_WIFI_RESTART").is_none() {
        rig.mode("hold-confirm").await;
        rig.submit().await;
        rig.wait("confirm-pending").await;
        rig.mode("disconnect-failure").await;
        assert!(rig.cancel("connect").await);
        rig.release("confirm-pending").await;
        rig.wait("Cancel:Unavailable").await;
    }
    rig.state("wlan0", "ApplyingNetworkPolicy").await;
    rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
    let result = rig.snapshot().await;
    result.lifecycle(5, None);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.current, ACTIVE);
    assert_eq!(result.count("activate"), 1);
});

scenario!(broker_name_release_after_run_forbids_connected_and_persistence, rig, {
    rig.mode("hold-confirm").await;
    rig.submit().await;
    rig.wait("confirm-pending").await;
    // The well-known name is released; the broker connection and session live on.
    rig.release_broker_name().await;
    // Deterministic barrier: wait for the broker's well-known name to be
    // confirmed released from the broker's owning connection.
    rig.wait_broker_name_released().await;
    rig.release("confirm-pending").await;
    rig.state("wlan0", "ApplyingNetworkPolicy").await;
    rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
    rig.change("settled").await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let result = rig.snapshot().await;
    result.lifecycle(5, Some("org.niti.error.AuthRequired"));
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.count("Connected"), 0);
    assert_eq!(result.count("Save"), 0);
    assert_eq!(result.count("write"), 0);
    assert_eq!(result.count("persisted"), 0);
    assert_eq!(result.current, "/");
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
});

scenario!(broker_name_release_after_connected_refuses_persistence, rig, {
    // Hold the reversible search, not CreateItem: releasing the name after
    // the irreversible write has started cannot reliably prevent that write.
    rig.mode("hold-search").await;
    rig.submit().await;
    rig.wait("before-storage").await;
    rig.state("wlan0", "Connected").await;
    rig.snapshot().await.no_write();
    rig.release_broker_name().await;
    rig.assert_broker_unique_connection_live().await;
    rig.release("before-storage").await;
    rig.wait("Save:Denied").await;
    assert!(!rig.cancel("connect").await);
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.ordered(&["Connected", "save-state:Connected", "Save", "Save:Denied"]);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.count("Save"), 1);
    assert_eq!(result.count("Cancel"), 0);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    assert_eq!(result.current, ACTIVE);
    rig.state("wlan0", "Connected").await;
});

scenario!(broker_name_kept_after_connected_permits_persistence_through_save_gate, rig, {
    // With the broker still bound, stop after CreateItem is dispatched
    // and before its reply. The write must follow the Connected commit.
    rig.mode("hold-save").await;
    rig.connect("Lab", "wlan0", "connect").await.unwrap();
    rig.wait("AwaitInput").await;
    rig.state("wlan0", "PreparingCredentials").await;
    rig.authorize("connect", false).await.unwrap().0.write_all(&rig.marker).unwrap();
    rig.wait_n("Connected", 1).await;
    // The well-known name is still owned by the live broker connection.
    assert_eq!(
        rig.broker_name_owner().await.as_deref(),
        Some(rig.broker_unique_name().as_str())
    );
    rig.assert_broker_unique_connection_live().await;
    // The broker Save handling reached storage and is held at the gate:
    // write is recorded, persisted is deterministically not.
    rig.wait("Save").await;
    rig.wait("save-pending").await;
    let gated = rig.snapshot().await;
    gated.lifecycle(6, None);
    assert_eq!(gated.count("Connected"), 1);
    assert_eq!(gated.count("AwaitInput"), 1);
    assert_eq!(gated.count("Save"), 1);
    assert_eq!(gated.count("save-state:Connected"), 1);
    assert_eq!(gated.count("write"), 1);
    assert_eq!(gated.count("persisted"), 0);
    assert_eq!(gated.count("Cancel"), 0);
    assert_eq!(gated.count(&format!("deactivate:{ACTIVE}")), 0);
    gated.no_disconnect();
    assert_eq!(gated.current, ACTIVE);
    // Releasing the same barrier lets persistence complete through it.
    rig.release("save-pending").await;
    rig.wait("Save:ok").await;
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.ordered(&["Connected", "Save", "write", "save-pending", "persisted", "Save:ok"]);
    assert_eq!(result.count("Connected"), 1);
    assert_eq!(result.count("Save"), 1);
    assert_eq!(result.count("save-state:Connected"), 1);
    assert_eq!(result.count("write"), 1);
    assert_eq!(result.count("persisted"), 1);
    assert_eq!(result.count("Cancel"), 0);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    result.no_disconnect();
    assert_eq!(result.current, ACTIVE);
});
scenario!(broker_loss_during_activation_stays_pending_across_provider_transition, rig, {
    rig.mode("lost-broker").await;
    rig.submit().await;
    rig.wait("activation-pending").await;
    rig.close_broker().await;
    rig.release("activation-pending").await;
    rig.wait_unresolved_activation().await;
    rig.state("wlan0", "PreparingCredentials").await;
    // The admission is still held: a competing connect on the link conflicts.
    rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
    let pending = rig.snapshot().await;
    pending.lifecycle(2, None);
    pending.no_write();
    assert_eq!(pending.current, ACTIVE);
    assert_eq!(pending.count("AwaitInput"), 1);
    pending.ordered(&["AwaitInput:ok", "Run", "activate", "activation-pending"]);
    assert_eq!(pending.count("Run"), 1);
    assert_eq!(pending.count("Run:ok"), 0);
    // After the provider settles and the replacement becomes the live
    // activation, the unresolved original stays busy: no terminal event and
    // no deactivation of either receipt.
    rig.change("settled").await;
    rig.change("replacement").await;
    rig.wait_unresolved_activation().await;
    rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
    let result = rig.snapshot().await;
    result.lifecycle(2, None);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.count("activate"), 1);
    assert_eq!(result.count("Cancel"), 0);
    assert_eq!(result.count("Save"), 0);
    assert_eq!(result.count("Disconnected"), 0);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.current, REPLACEMENT);
});

scenario!(broker_loss_after_activation_never_fabricates_connected_or_writes, rig, {
    rig.mode("hold-confirm").await;
    rig.submit().await;
    rig.wait("confirm-pending").await;
    rig.close_broker().await;
    rig.release("confirm-pending").await;
    rig.wait_n("confirm:/org/freedesktop/NetworkManager/Devices/2:State", 2).await;
    // NM already shows the replacement on the device. The activation from
    // Run still exists independently and must be observed until terminal.
    rig.change("replacement").await;
    rig.wait("old-receipt-still-active").await;
    rig.state("wlan0", "ApplyingNetworkPolicy").await;
    rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
    let pending = rig.snapshot().await;
    pending.lifecycle(5, None);
    pending.no_write();
    assert_eq!(pending.current, REPLACEMENT);
    assert_eq!(pending.count("Cancel"), 0);
    rig.change("receipt-ended").await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let result = rig.snapshot().await;
    result.lifecycle(5, Some("org.niti.error.AuthRequired"));
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.count("Connected"), 0);
    assert_eq!(result.count("Save"), 0);
    assert_eq!(result.count("write"), 0);
    assert_eq!(result.count("persisted"), 0);
    result.ordered(&["old-receipt-still-active", "old-receipt-ended", "Disconnected"]);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    assert_eq!(result.current, REPLACEMENT);
});

scenario!(connect_wifi_rejects_ineligible_or_ambiguous_psk_before_admission, rig, {
    for (mode, error) in [
        ("psk-0", "org.niti.error.NotFound"),
        ("psk-2", "org.niti.error.NotFound"),
        ("psk-1-1", CONFLICT),
    ] {
        rig.mode(mode).await;
        rejected(rig.connect("Lab", "wlan0", mode).await, error, None);
        rejected(rig.authorize(mode, false).await, INVALID, None);
    }
    rejected(rig.authorize("invented", false).await, INVALID, None);
    let result = rig.snapshot().await;
    assert!(result.events.is_empty());
    assert_eq!(result.slot, 0);
    assert_eq!(result.current, "/");
    for label in ["user-broker", "registered", "activate", "supplied"] {
        assert_eq!(result.count(label), 0, "{label}");
    }
    result.no_write();
});

scenario!(connect_wifi_uses_only_agent_owned_uuid_for_same_ssid, rig, {
    rig.mode("psk-1-2").await;
    rig.connected("wlan0", "connect", 1).await;
    let result = rig.snapshot().await;
    for settings in [
        "settings:ba90ad7e-3c6d-472d-b4cb-8d6bb0218c61",
        "settings:ba90ad7e-3c6d-472d-b4cb-8d6bb0218c60",
    ] {
        result.ordered(&[settings, "Prepare"]);
    }
    for label in ["Prepare", "activate", "supplied"] {
        assert_eq!(result.count(label), 1, "{label}");
    }
});

scenario!(ownership_and_profile_mismatch_reject_before_prepare, rig, {
    for mode in ["networkd", "multiple", "missing-link", "iwd", "wpa", "modem",
                 "modem-primary", "modem-port"] {
        rig.mode(mode).await;
        rejected(rig.connect("Lab", "wlan0", "").await, CONFLICT, None);
    }
    for mode in ["missing-iwd", "missing-wpa", "missing-modem"] {
        rig.mode(mode).await;
        rejected(rig.connect("Lab", "wlan0", "").await, UNAVAILABLE, None);
    }
    rig.mode("other-interface").await;
    rejected(rig.connect("Lab", "wlan0", "connect").await, "org.niti.error.NotFound", None);
    let result = rig.snapshot().await;
    assert_eq!(result.count("Prepare"), 0);
    assert!(result.events.is_empty());
    result.no_write();
});

scenario!(incomplete_or_malformed_modem_port_identity_blocks_admission, rig, {
    for mode in ["missing-primary", "missing-ports", "malformed-primary",
                 "malformed-ports", "empty-port-name"] {
        rig.mode(mode).await;
        rejected(rig.connect("Lab", "wlan0", "").await, UNAVAILABLE, None);
        let result = rig.snapshot().await;
        assert_eq!(result.count("Prepare"), 0, "{mode}");
        assert!(result.events.is_empty(), "{mode}");
        result.no_write();
    }
});

macro_rules! invalidated {
    ($name:ident, $change:literal) => {
        scenario!($name, rig, {
            rig.mode("hold-confirm").await;
            rig.submit().await;
            rig.wait("confirm-pending").await;
            rig.change($change).await;
            rig.release("confirm-pending").await;
            rig.wait("Disconnected").await;
            rig.state("wlan0", "Disconnected").await;
            let result = rig.snapshot().await;
            result.no_write();
            result.no_disconnect();
            result.lifecycle(5, Some(CONFLICT));
        });
    };
}

invalidated!(transient_networkd_takeover_is_latched, "networkd");
invalidated!(transient_iwd_takeover_is_latched, "iwd");
invalidated!(transient_supplicant_takeover_is_latched, "wpa");
invalidated!(transient_modem_takeover_is_latched, "modem");
invalidated!(interface_rename_and_restore_invalidates_snapshot, "rename");
invalidated!(profile_path_reuse_invalidates_receipt, "profile-reused");

macro_rules! replaced_epoch {
    ($name:ident, $change:literal) => {
        scenario!($name, rig, {
            rig.mode("hold-confirm").await;
            rig.submit().await;
            rig.wait("confirm-pending").await;
            rig.change($change).await;
            rig.release("confirm-pending").await;
            rig.wait("cleanup-result").await;
            let result = rig.snapshot().await;
            result.no_write();
            result.no_disconnect();
            assert_eq!(result.current, ACTIVE);
            assert_eq!(result.count("Connected"), 0);
            assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
            if result.count("Cancel:ok") == 0 {
                assert!(result.count("Cancel:Unavailable") > 0);
                result.lifecycle(5, None);
                rig.state("wlan0", "ApplyingNetworkPolicy").await;
                rejected(rig.connect("Lab", "wlan0", "other").await, CONFLICT, Some("connect"));
            } else {
                rig.wait("Disconnected").await;
                rig.snapshot().await.lifecycle(5, Some(CONFLICT));
            }
        });
    };
}

replaced_epoch!(nm_restart_with_same_paths_never_detaches_new_owner, "restart");
replaced_epoch!(device_path_reuse_never_detaches_replacement, "device-reused");

scenario!(ownership_lost_after_commit_discards_without_save, rig, {
    rig.submit().await;
    rig.wait("Discard:ok").await;
    rig.state("wlan0", "Connected").await;
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.no_write();
    result.no_disconnect();
    result.ordered(&["Connected", "Discard", "Discard:ok"]);
    assert_eq!(result.current, ACTIVE);
    assert_eq!(result.count("Discard"), 1);
    assert_eq!(result.count("Save"), 0);
    assert_eq!(result.count("Cancel"), 0);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    rejected(rig.save(false, result.slot, "connect", ACTIVE).await, DENIED, None);
    rig.connected("wlan1", "next", 1).await;
    rig.wait_n("Connected", 2).await;
    rig.state("wlan0", "Connected").await;
    let next = rig.snapshot().await;
    assert_eq!(next.count("write"), 1);
    assert_eq!(next.count("persisted"), 1);
    assert_eq!(next.count(&format!("deactivate:{ACTIVE}")), 0);
    next.no_disconnect();
});

scenario!(storage_failure_consumes_stage_without_rollback_or_restore, rig, {
    rig.mode("store-failure").await;
    rig.submit().await;
    rig.wait("Save:Unavailable").await;
    rig.state("wlan0", "Connected").await;
    let slot = rig.snapshot().await.slot;
    rejected(rig.save(false, slot, "connect", ACTIVE).await, DENIED, None);
    rig.assert_machine_untouched();
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.no_disconnect();
    assert_eq!(result.current, ACTIVE);
    result.ordered(&["Connected", "save-state:Connected", "Save", "write", "Save:Unavailable"]);
    assert_eq!(result.count("persisted"), 0);
    assert_eq!(result.count("write"), 1);
    assert_eq!(result.count("Cancel"), 0);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    assert!(!rig.cancel("connect").await);
    rig.mode("").await;
    rig.connected("wlan1", "next", 1).await;
    rig.wait_n("Connected", 2).await;
    rig.state("wlan0", "Connected").await;
    let next = rig.snapshot().await;
    assert_eq!(next.count("write"), 2);
    assert_eq!(next.count("persisted"), 1);
    assert_eq!(next.count("Disconnected"), 0);
    assert_eq!(next.events.iter().filter(|e| e["operation_id"] == "connect").count(), 6);
});

async fn expire(ttl: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(ttl + 1)).await;
    tokio::time::resume();
}

scenario!(deadline_before_psk_eof_revokes_writer_without_activation_or_save, rig, {
    let (mut writer, ttl) = rig.begin().await;
    writer.write_all(&rig.marker).unwrap();
    rig.wait("AwaitInput").await;
    expire(ttl).await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let broken = writer.write_all(&[0u8]).unwrap_err();
    assert_eq!(broken.kind(), std::io::ErrorKind::BrokenPipe);
    drop(writer);
    let result = rig.snapshot().await;
    result.lifecycle(2, Some(UNAVAILABLE));
    assert_eq!(result.count("Disconnected"), 1);
    assert_eq!(result.count("Run"), 0);
    assert_eq!(result.count("activate"), 0);
    assert_eq!(result.count("Save"), 0);
    result.no_write();
});

scenario!(late_storage_reply_cannot_report_success_or_release_writer_early, rig, {
    rig.mode("store-timeout").await;
    let ttl = rig.submit().await;
    rig.wait("writing").await;
    expire(ttl).await;
    rig.wait("Save:Unavailable").await;
    rig.state("wlan0", "Connected").await;
    rejected(rig.prepare(rig.monotonic().await + 5000).await, "org.niti.UserWifi1.Error.Busy", None);
    rig.release("writing").await;
    rig.wait("persisted").await;
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    assert_eq!(result.count("Save:ok"), 0);
    assert_eq!(result.count("write"), 1);
    result.no_disconnect();
});

scenario!(deadline_during_confirmation_forbids_late_state_commit, rig, {
    rig.mode("hold-confirm").await;
    let ttl = rig.submit().await;
    rig.wait("confirm-pending").await;
    expire(ttl).await;
    rig.release("confirm-pending").await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let result = rig.snapshot().await;
    result.lifecycle(5, Some(UNAVAILABLE));
    result.rollback();
    assert_eq!(result.count("Save"), 0);
});

scenario!(deadline_before_irreversible_storage_forbids_late_write, rig, {
    rig.mode("hold-search").await;
    let ttl = rig.submit().await;
    rig.wait("before-storage").await;
    rig.state("wlan0", "Connected").await;
    expire(ttl).await;
    rig.release("before-storage").await;
    rig.wait("Save:Unavailable").await;
    rig.state("wlan0", "Connected").await;
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.count("Save:ok"), 0);
});

scenario!(ownership_lost_before_storage_releases_admission_without_rollback, rig, {
    rig.mode("hold-search").await;
    rig.submit().await;
    rig.wait("before-storage").await;
    rig.state("wlan0", "Connected").await;
    rig.change("networkd").await;
    rig.release("before-storage").await;
    rig.wait("Save:Denied").await;
    rig.state("wlan0", "Connected").await;
    let result = rig.snapshot().await;
    result.lifecycle(6, None);
    result.no_write();
    result.no_disconnect();
    assert_eq!(result.current, ACTIVE);
    rig.mode("").await;
    rig.connected("wlan1", "next", 1).await;
    rig.wait_n("Connected", 2).await;
    assert_eq!(rig.snapshot().await.count("write"), 1);
});

scenario!(expired_connect_noop_cannot_consume_a_fresh_token, rig, {
    rig.connected("wlan0", "connect", 1).await;
    rig.mode("hold-authorization").await;
    let caller = rig.clone();
    let noop = tokio::spawn(async move { caller.connect("Lab", "wlan0", "fresh").await });
    rig.wait("authorizing").await;
    expire(60_000).await;
    rig.release("authorizing").await;
    rejected(noop.await.unwrap(), UNAVAILABLE, None);
    rig.snapshot().await.lifecycle(6, None);
    rig.mode("").await;
    rig.disconnect("wlan0", "fresh").await.unwrap();
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    result.no_disconnect();
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.count("Disconnected"), 1);
});

scenario!(empty_eof_never_requests_a_saved_psk, rig, {
    let (writer, _) = rig.begin().await;
    drop(writer);
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    assert_eq!(result.count("activate"), 0);
    result.no_write();
});

scenario!(authorized_reconnect_uses_the_confirmed_user_psk, rig, {
    rig.connected("wlan0", "connect", 1).await;
    rig.disconnect("wlan0", "disconnect").await.unwrap();
    rig.wait("Disconnected").await;
    rig.connect("Lab", "wlan0", "reconnect").await.unwrap();
    rig.wait_n("PreparingCredentials", 2).await;
    rejected(rig.authorize("reconnect", true).await, INVALID, None);
    rig.snapshot().await;
    rig.mode("saved-lookup").await;
    rig.authorize("reconnect", false).await.unwrap().0.write_all(&[0]).unwrap();
    rig.wait_n("Connected", 2).await;
    rig.wait_n("Save:ok", 2).await;
    rig.state("wlan0", "Connected").await;
    let result = rig.snapshot().await;
    assert_eq!(result.count("supplied"), 2);
    assert_eq!(result.count("persisted"), 2);
});

scenario!(disconnect_tokens_cannot_be_reused_after_reconnect, rig, {
    rig.connected("wlan0", "connect", 1).await;
    let old_slot = rig.snapshot().await.slot;
    rejected(rig.disconnect("wlan0", "connect").await, CONFLICT, Some("connect"));
    rig.disconnect("wlan0", "disconnect").await.unwrap();
    rig.wait("Disconnected").await;
    rig.disconnect("wlan0", "noop").await.unwrap();
    rig.connected("wlan0", "reconnect", 2).await;
    // The fixture reuses the NM path. Neither the old public operation nor
    // its broker slot may touch the replacement or write its PSK again.
    assert_ne!(old_slot, rig.snapshot().await.slot);
    assert!(!rig.cancel("connect").await);
    rejected(rig.cancel_slot(old_slot, "connect").await, DENIED, None);
    rejected(rig.save(false, old_slot, "connect", ACTIVE).await, DENIED, None);
    for token in ["disconnect", "noop"] {
        rig.disconnect("wlan0", token).await.unwrap();
        rejected(rig.connect("Lab", "wlan0", token).await, CONFLICT, Some(token));
    }
    rig.state("wlan0", "Connected").await;
    let result = rig.snapshot().await;
    result.no_disconnect();
    assert_eq!(result.count("Disconnected"), 1);
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.current, ACTIVE);
    assert_eq!(result.count("write"), 2);
    assert_eq!(result.count("persisted"), 2);
    assert_eq!(result.events[6], serde_json::json!({"link_name":"wlan0", "state":"Disconnected",
                                                  "reason":"requested", "operation_id":"disconnect"}));
});

scenario!(disconnect_reservation_excludes_other_links_and_competing_tokens, rig, {
    rig.connected("wlan0", "connect", 1).await;
    rig.connected("wlan1", "other", 2).await;
    rig.mode("hold-disconnect").await;
    let first = rig.clone();
    let winner = tokio::spawn(async move { first.disconnect("wlan0", "owner").await });
    rig.wait("disconnect-pending").await;
    assert!(!rig.cancel("owner").await);
    rig.disconnect("wlan0", "owner").await.unwrap();
    rejected(rig.disconnect("wlan1", "owner").await, CONFLICT, Some("owner"));
    rejected(rig.disconnect("wlan0", "competitor").await, CONFLICT, Some("owner"));
    rig.release("disconnect-pending").await;
    winner.await.unwrap().unwrap();
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    rig.state("wlan1", "Connected").await;
    const OTHER_ACTIVE: &str = "/org/freedesktop/NetworkManager/ActiveConnection/8";
    let result = rig.snapshot().await;
    result.no_disconnect();
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(result.count(&format!("deactivate:{OTHER_ACTIVE}")), 0);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.count("Disconnected"), 1);
});

scenario!(refused_disconnect_preserves_connected_and_releases_reservation, rig, {
    rig.connected("wlan0", "connect", 1).await;
    rig.mode("disconnect-failure").await;
    rejected(rig.disconnect("wlan0", "failed").await, UNAVAILABLE, None);
    rig.state("wlan0", "Connected").await;
    let refused = rig.snapshot().await;
    refused.lifecycle(6, None);
    refused.no_disconnect();
    // The refusal dispatched exactly DeactivateConnection(ACTIVE) once on the
    // exact receipt path; no device-wide call and no false Disconnected.
    assert_eq!(refused.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(refused.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(refused.count("Disconnected"), 0);
    assert_eq!(refused.current, ACTIVE);
    rig.mode("").await;
    // A definitive refusal is recorded: replaying the same token returns the
    // stored refusal without a second provider call.
    rejected(rig.disconnect("wlan0", "failed").await, UNAVAILABLE, None);
    let replayed = rig.snapshot().await;
    replayed.no_disconnect();
    assert_eq!(replayed.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(replayed.count("Disconnected"), 0);
    // The recorded refusal released the reservation: a different token is
    // admitted, dispatches the exact receipt path once, and settles.
    rig.disconnect("wlan0", "again").await.unwrap();
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    result.no_disconnect();
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 2);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.count("Disconnected"), 1);
    assert_eq!(result.current, "/");
    rig.state("wlan0", "Disconnected").await;
});

scenario!(ambiguous_disconnect_failure_preserves_connected_and_keeps_reservation_exclusive, rig, {
    rig.connected("wlan0", "connect", 1).await;
    rig.mode("disconnect-ambiguous").await;
    rejected(rig.disconnect("wlan0", "failed").await, UNAVAILABLE, None);
    rig.state("wlan0", "Connected").await;
    let refused = rig.snapshot().await;
    refused.lifecycle(6, None);
    refused.no_disconnect();
    assert_eq!(refused.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(refused.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(refused.count("Disconnected"), 0);
    assert_eq!(refused.current, ACTIVE);
    rig.mode("").await;
    // The dispatch is never retried: the recorded token replays without a
    // second provider call and without settling anything.
    rig.disconnect("wlan0", "failed").await.unwrap();
    let replayed = rig.snapshot().await;
    replayed.no_disconnect();
    assert_eq!(replayed.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(replayed.count("Disconnected"), 0);
    // The unresolved reservation keeps the link exclusive for recovery: a
    // different token is refused instead of being admitted.
    rejected(rig.disconnect("wlan0", "again").await, CONFLICT, Some("failed"));
    let result = rig.snapshot().await;
    result.no_disconnect();
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.count("Disconnected"), 0);
    assert_eq!(result.current, ACTIVE);
    rig.state("wlan0", "Connected").await;
});

scenario!(held_deactivation_survives_live_replacement_without_retry, rig, {
    rig.connected("wlan0", "connect", 1).await;
    rig.mode("hold-disconnect").await;
    let first = rig.clone();
    let winner = tokio::spawn(async move { first.disconnect("wlan0", "owner").await });
    rig.wait("disconnect-pending").await;
    // While the exact-receipt deactivation is held, the replacement becomes
    // the live activation on the same device and owner.
    rig.change("replacement").await;
    rig.release("disconnect-pending").await;
    // The delivered dispatch cannot settle: the receipt is no longer the live
    // activation, so the call fails closed instead of reporting Disconnected.
    rejected(winner.await.unwrap(), UNAVAILABLE, None);
    let result = rig.snapshot().await;
    // Exactly one DeactivateConnection(ACTIVE) reached the pinned owner.
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    result.no_disconnect();
    // No false Disconnected while the replacement is the live activation, and
    // the replacement survives as the current activation.
    assert_eq!(result.count("Disconnected"), 0);
    assert_eq!(result.current, REPLACEMENT);
    rig.state("wlan0", "Connected").await;
    // No retry: the recorded row replays without another provider call and the
    // exact-path count stays one.
    rig.disconnect("wlan0", "owner").await.unwrap();
    let replayed = rig.snapshot().await;
    assert_eq!(replayed.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(replayed.count(&format!("deactivate:{REPLACEMENT}")), 0);
    replayed.no_disconnect();
    assert_eq!(replayed.count("Disconnected"), 0);
    assert_eq!(replayed.current, REPLACEMENT);
});

scenario!(lost_disconnect_reply_reconciles_without_repeating_provider_action, rig, {
    rig.connected("wlan0", "connect", 1).await;
    rig.mode("disconnect-no-reply").await;
    rejected(rig.disconnect("wlan0", "lost").await, UNAVAILABLE, None);
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    rig.disconnect("wlan0", "lost").await.unwrap();
    let result = rig.snapshot().await;
    result.no_disconnect();
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 1);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.count("Disconnected"), 1);
    assert_eq!(result.current, "/");
    assert_eq!(result.events[6], serde_json::json!({"link_name":"wlan0", "state":"Disconnected",
                                                   "reason":"requested", "operation_id":"lost"}));
});

scenario!(completed_connect_spontaneous_loss_commits_tokenless_lost_without_deactivation, rig, {
    rig.connected("wlan0", "connect", 1).await;
    let connected = rig.snapshot().await;
    connected.lifecycle(6, None);
    assert_eq!(connected.events.len(), 6);
    assert_eq!(connected.count("Disconnected"), 0);
    assert_eq!(connected.current, ACTIVE);
    rig.change("settled").await;
    rig.wait("Disconnected").await;
    rig.state("wlan0", "Disconnected").await;
    let result = rig.snapshot().await;
    result.ordered(&["Connected", "provider-settled", "Disconnected"]);
    assert_eq!(result.count("Disconnected"), 1);
    assert_eq!(result.events.len(), 7);
    assert_eq!(&result.events[..6], &connected.events[..]);
    let lost = &result.events[6];
    assert_eq!(lost, &serde_json::json!({
        "link_name": "wlan0",
        "state": "Disconnected",
        "reason": "lost",
    }));
    assert!(!lost.as_object().unwrap().contains_key("operation_id"));
    assert!(!lost.as_object().unwrap().contains_key("error"));
    assert_eq!(result.current, "/");
    result.no_disconnect();
    assert!(!result.entries.iter().any(|entry| entry.starts_with("deactivate:")));
    assert_eq!(result.count("Save:ok"), 1);
    assert_eq!(result.count("write"), 1);
    assert_eq!(result.count("persisted"), 1);

    rig.connected("wlan0", "fresh", 2).await;
    rig.state("wlan0", "Connected").await;
    let fresh = rig.snapshot().await;
    fresh.ordered(&["provider-settled", "Disconnected", "Connected"]);
    assert_eq!(fresh.events.len(), 13);
    assert_eq!(&fresh.events[..7], &result.events[..]);
    for (event, state) in fresh.events[7..].iter().zip([
        "Validating", "PreparingCredentials", "StartingProvider",
        "Connecting", "ApplyingNetworkPolicy", "Connected",
    ]) {
        assert_eq!(event, &serde_json::json!({
            "link_name": "wlan0",
            "state": state,
            "operation_id": "fresh",
        }));
    }
    assert_eq!(fresh.count("Disconnected"), 1);
    assert_eq!(fresh.count("Connected"), 2);
    assert_eq!(fresh.count("Save:ok"), 2);
    assert_eq!(fresh.count("write"), 2);
    assert_eq!(fresh.count("persisted"), 2);
    assert_eq!(fresh.current, ACTIVE);
    assert_ne!(fresh.slot, result.slot);
    assert!(!fresh.entries.iter().any(|entry| entry.starts_with("deactivate:")));
});

scenario!(completed_connect_spontaneous_loss_reconciles_after_restart, rig, {
    if std::env::var_os("NITI_PRIVATE_WIFI_RESTART").is_none() {
        rig.connected("wlan0", "connect", 1).await;
        let connected = rig.snapshot().await;
        connected.lifecycle(6, None);
        assert_eq!(connected.events.len(), 6);
        assert_eq!(connected.count("Disconnected"), 0);
        assert_eq!(connected.current, ACTIVE);
        return;
    }
    // Startup must already expose authoritative Disconnected before any signal wait.
    rig.state("wlan0", "Disconnected").await;
    rig.wait("Disconnected").await;
    let result = rig.snapshot().await;
    // The fixture trace spans both component processes. The six connect events
    // came from the first process; the lost event is the only new event.
    for (event, state) in result.events[..6].iter().zip([
        "Validating", "PreparingCredentials", "StartingProvider",
        "Connecting", "ApplyingNetworkPolicy", "Connected",
    ]) {
        assert_eq!(event, &serde_json::json!({
            "link_name": "wlan0",
            "state": state,
            "operation_id": "connect",
        }));
    }
    assert_eq!(result.events.len(), 7);
    let lost = &result.events[6];
    assert_eq!(lost, &serde_json::json!({
        "link_name": "wlan0",
        "state": "Disconnected",
        "reason": "lost",
    }));
    assert!(!lost.as_object().unwrap().contains_key("operation_id"));
    assert!(!lost.as_object().unwrap().contains_key("error"));
    assert_eq!(result.count("Disconnected"), 1);
    result.ordered(&["Connected", "provider-settled", "Disconnected"]);
    assert_eq!(result.current, "/");
    result.no_disconnect();
    assert!(!result.entries.iter().any(|entry| entry.starts_with("deactivate:")));
    assert_eq!(result.count("Prepare"), 1);
    assert_eq!(result.count("activate"), 1);
    assert_eq!(result.count("Save"), 1);
    assert_eq!(result.count("Save:ok"), 1);
    assert_eq!(result.count("write"), 1);
    assert_eq!(result.count("persisted"), 1);
    assert_eq!(result.count("provider-settled"), 1);

    rig.connected("wlan0", "fresh", 2).await;
    rig.state("wlan0", "Connected").await;
    let fresh = rig.snapshot().await;
    fresh.ordered(&["provider-settled", "Disconnected", "Connected"]);
    assert_eq!(fresh.events.len(), 13);
    assert_eq!(&fresh.events[..7], &result.events[..]);
    for (event, state) in fresh.events[7..].iter().zip([
        "Validating", "PreparingCredentials", "StartingProvider",
        "Connecting", "ApplyingNetworkPolicy", "Connected",
    ]) {
        assert_eq!(event, &serde_json::json!({
            "link_name": "wlan0",
            "state": state,
            "operation_id": "fresh",
        }));
    }
    assert_eq!(fresh.count("Disconnected"), 1);
    assert_eq!(fresh.count("Connected"), 2);
    assert_eq!(fresh.count("Prepare"), 2);
    assert_eq!(fresh.count("activate"), 2);
    assert_eq!(fresh.count("Save:ok"), 2);
    assert_eq!(fresh.count("write"), 2);
    assert_eq!(fresh.count("persisted"), 2);
    assert_eq!(fresh.current, ACTIVE);
    assert!(!fresh.entries.iter().any(|entry| entry.starts_with("deactivate:")));
});

scenario!(disconnect_refuses_pre_dispatch_replacement_without_deactivating, rig, {
    rig.connected("wlan0", "connect", 1).await;
    // A replacement activation is live on the same device and owner before
    // any disconnect dispatch: the persisted receipt is no longer the live
    // activation, so the disconnect must fail closed without dispatching.
    rig.change("replacement").await;
    let before = rig.snapshot().await;
    rejected(rig.disconnect("wlan0", "owner").await, CONFLICT, None);
    let result = rig.snapshot().await;
    result.no_disconnect();
    assert_eq!(result.count(&format!("deactivate:{ACTIVE}")), 0);
    assert_eq!(result.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(result.count("Disconnected"), 0);
    assert_eq!(result.current, REPLACEMENT);
    rig.state("wlan0", "Connected").await;
    assert_eq!(result.count("write"), before.count("write"));
    // The refused reservation is settled, not stranded: replaying the same
    // token returns the recorded refusal...
    rejected(rig.disconnect("wlan0", "owner").await, CONFLICT, None);
    // ...and the link still admits a fresh reservation for another token
    // (nothing held the link hostage), refused for the same exact reason.
    rejected(rig.disconnect("wlan0", "second").await, CONFLICT, None);
    let settled = rig.snapshot().await;
    settled.no_disconnect();
    assert_eq!(settled.count(&format!("deactivate:{ACTIVE}")), 0);
    assert_eq!(settled.count(&format!("deactivate:{REPLACEMENT}")), 0);
    assert_eq!(settled.count("Disconnected"), 0);
    assert_eq!(settled.current, REPLACEMENT);
    assert_eq!(settled.count("write"), before.count("write"));
    rig.state("wlan0", "Connected").await;
});
