//! Provider-independent Wi-Fi operation boundary (MED-130). NetworkManager is the
//! first adapter; iwd/wpa_supplicant implement the same trait behind the daemon.

use async_trait::async_trait;
use niti_core::ApiError;
use zbus::OwnedObjectPath;

/// A NetworkManager PSK profile bound to one Wi-Fi interface and exact SSID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiTarget {
    pub uuid: String,
    pub profile: OwnedObjectPath,
    pub device: OwnedObjectPath,
}

#[async_trait]
pub trait NetworkProvider: Send + Sync {
    /// Verify exclusive ownership (ADR 0008) and resolve the single `wpa-psk`,
    /// `agent-owned` profile whose SSID bytes equal `ssid` on `link`.
    async fn psk_profile(&self, link: &str, ssid: &str) -> Result<WifiTarget, ApiError>;
    /// Independently confirm the selected profile is the active connection on
    /// the selected device while ownership is still exclusive.
    async fn confirm_active(&self, link: &str, target: &WifiTarget) -> Result<bool, ApiError>;
    /// Disconnect the active connection on `link` through the owning provider.
    async fn disconnect(&self, link: &str) -> Result<(), ApiError>;
}
