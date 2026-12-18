//! Provider-independent Wi-Fi operation boundary (MED-130). NetworkManager is the
//! first adapter; iwd/wpa_supplicant implement the same trait behind the daemon.

use async_trait::async_trait;
use futures::{stream::BoxStream, FutureExt, StreamExt};
use niti_core::{ApiError, WifiTargetIdentity};
use std::{future::poll_fn, sync::Mutex, task::Poll};
use zbus::{names::OwnedUniqueName, OwnedObjectPath};

#[derive(Default)]
pub struct Ownership {
    changes: Mutex<Vec<BoxStream<'static, ()>>>,
    pub(super) snapshot: Option<niti_secrets::user::network_manager::ownership::Snapshot>,
}

impl Ownership {
    pub fn watch(&self, changes: BoxStream<'static, ()>) {
        self.changes.lock().unwrap().push(changes);
    }

    pub fn check(&self) -> Result<(), ApiError> {
        if self.invalidated().now_or_never().is_some() {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    pub async fn invalidated(&self) {
        poll_fn(|cx| {
            let mut changes = self.changes.lock().unwrap();
            for stream in changes.iter_mut() {
                if stream.as_mut().poll_next(cx).is_ready() {
                    // A return to the old snapshot does not restore this generation.
                    *stream = futures::stream::empty().boxed();
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        })
        .await
    }
}

/// A NetworkManager PSK profile bound to one Wi-Fi interface and exact SSID.
pub struct WifiTarget {
    pub bus_id: String,
    pub nm_owner: OwnedUniqueName,
    pub uuid: String,
    pub profile: OwnedObjectPath,
    pub device: OwnedObjectPath,
    pub interface: String,
    pub ssid: String,
    pub ownership: Ownership,
}

impl WifiTarget {
    pub(crate) fn identity(&self) -> WifiTargetIdentity {
        WifiTargetIdentity {
            bus_id: self.bus_id.clone(),
            nm_owner: self.nm_owner.to_string(),
            device: self.device.to_string(),
            interface: self.interface.clone(),
            profile: self.profile.to_string(),
            uuid: self.uuid.clone(),
        }
    }
}

pub enum DisconnectFailure {
    Refused(ApiError),
    Indeterminate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Disconnected,
    Connected,
}

impl From<ApiError> for DisconnectFailure {
    fn from(error: ApiError) -> Self {
        Self::Refused(error)
    }
}

#[async_trait]
pub trait NetworkProvider: Send + Sync {
    /// Verify exclusive ownership (ADR 0008) and resolve the single `wpa-psk`,
    /// `agent-owned` profile whose SSID bytes equal `ssid` on `link`.
    async fn psk_profile(&self, link: &str, ssid: &str) -> Result<WifiTarget, ApiError>;
    /// Independently confirm the selected profile is the active connection on
    /// the selected device while ownership is still exclusive.
    async fn confirm_active(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError>;
    /// Passive recovery after broker loss for the exact activation receipt.
    /// This observation never authorizes deactivation.
    async fn confirm_cleanup(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<(), ApiError>;
    /// Exact cleanup was already proven by the broker (`Cancel` succeeded for the
    /// operation). The provider verifies the device has settled and, when a
    /// receipt survives, that the exact activation object is terminal or gone.
    /// A replacement activation is not ours to disconnect.
    async fn settled_cleanup(
        &self,
        target: &WifiTarget,
        receipt: Option<&OwnedObjectPath>,
    ) -> Result<(), ApiError>;
    /// Passively confirm that this exact activation is terminal or gone and
    /// the retained device is disconnected. Providers without loss evidence
    /// must not infer it from a replacement or owner change.
    async fn confirm_disconnected(
        &self,
        target: &WifiTarget,
        receipt: &OwnedObjectPath,
    ) -> Result<bool, ApiError> {
        let _ = (target, receipt);
        Ok(false)
    }

    /// Disconnect the exact activation identified by `receipt` on `target`.
    ///
    /// The persisted generation target (`target`) is re-validated before any
    /// dispatch: the bus/unique owner must still pin this interface, the
    /// exclusive device, profile UUID and SSID must still resolve to this
    /// target, and `receipt` must still be the exact live activation. A
    /// missing or mismatched receipt or target fails closed without dispatch.
    /// Only `DeactivateConnection(receipt)` is dispatched on the pinned owner;
    /// `Device.Disconnect` would drop a replacement activation that is not
    /// ours. The single dispatch is never retried, and `Ok` is returned only
    /// once the exact terminal and device-down evidence is confirmed; an
    /// unconfirmed outcome is left exclusive for recovery.
    async fn disconnect(&self, target: &WifiTarget, receipt: &OwnedObjectPath) -> Result<(), DisconnectFailure>;

    /// Keep the observed generation watched through the journal commit.
    async fn link_state(&self, link: &str, ssid: &str)
        -> Result<(WifiTarget, LinkState), ApiError>;

    async fn recovery_changes(&self) -> Result<BoxStream<'static, ()>, ApiError>;
}
