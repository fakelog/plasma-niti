use crate::error::ApiError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Profile identifier: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProfileId(String);

impl ProfileId {
    pub fn new(id: String) -> Result<Self, ProfileIdError> {
        if Self::is_valid(&id) {
            Ok(ProfileId(id))
        } else {
            Err(ProfileIdError::InvalidFormat)
        }
    }

    pub fn is_valid(id: &str) -> bool {
        let bytes = id.as_bytes();
        let valid_len = !bytes.is_empty() && bytes.len() <= 64;
        let valid_head = bytes.first().is_some_and(|b| b.is_ascii_alphanumeric());
        let valid_rest = bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        valid_len && valid_head && valid_rest
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for ProfileId {
    type Err = ProfileIdError;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::new(s.to_string())
    }
}

impl AsRef<str> for ProfileId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Default for ProfileId {
    fn default() -> Self {
        ProfileId(String::new())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProfileIdError {
    #[error("invalid profile id format")]
    InvalidFormat,
}

/// Credential identifier: `^sha256:[0-9a-fA-F]{64}$`
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CredentialId(String);

impl CredentialId {
    pub fn new(id: String) -> Result<Self, CredentialIdError> {
        if Self::is_valid(&id) {
            Ok(CredentialId(id))
        } else {
            Err(CredentialIdError::InvalidFormat)
        }
    }

    pub fn is_valid(id: &str) -> bool {
        let hex = id.strip_prefix("sha256:");
        match hex {
            Some(h) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => true,
            _ => false,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for CredentialId {
    type Err = CredentialIdError;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::new(s.to_string())
    }
}

impl AsRef<str> for CredentialId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Default for CredentialId {
    fn default() -> Self {
        CredentialId(String::new())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CredentialIdError {
    #[error("invalid credential id format")]
    InvalidFormat,
}

/// Operation identifier for idempotency and cancellation
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OperationId(String);

impl OperationId {
    pub fn new() -> Self {
        OperationId(uuid::Uuid::new_v4().to_string())
    }

    pub fn from_string(id: String) -> Self {
        OperationId(id)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for OperationId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for OperationId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Profile without secrets (eap_secret, password, content_b64, private key)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub id: ProfileId,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub gateway: String,
    pub server_id: String,
    #[serde(default = "default_auth")]
    pub auth: String,
    #[serde(default)]
    pub local_id: String,
    #[serde(default)]
    pub cert_id: CredentialId,
    #[serde(default)]
    pub ca_id: CredentialId,
    #[serde(default)]
    pub eap_id: String,
    #[serde(default = "default_ike")]
    pub proposals_ike: String,
    #[serde(default = "default_esp")]
    pub proposals_esp: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub remote_ts: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default = "default_dpd")]
    pub dpd_delay: String,
    #[serde(default)]
    pub always_on: bool,
}

fn default_true() -> bool {
    true
}

fn default_auth() -> String {
    "cert".to_string()
}

fn default_ike() -> String {
    "aes256-sha256-modp2048".to_string()
}

fn default_esp() -> String {
    "aes256-sha256".to_string()
}

fn default_mode() -> String {
    "full".to_string()
}

fn default_dpd() -> String {
    "30s".to_string()
}

impl Profile {
    pub fn validate(&self) -> Result<(), ApiError> {
        // H7: Validate ProfileId format (serde transparent bypasses constructor)
        ProfileId::is_valid(self.id.as_str())
            .then(|| ())
            .ok_or(ApiError::InvalidArg)?;

        // H8: Check for control characters in swanctl fields (reject ALL control chars)
        let swanctl_fields = [
            ("name", &self.name),
            ("gateway", &self.gateway),
            ("server_id", &self.server_id),
            ("auth", &self.auth),
            ("local_id", &self.local_id),
            ("eap_id", &self.eap_id),
            ("proposals_ike", &self.proposals_ike),
            ("proposals_esp", &self.proposals_esp),
            ("mode", &self.mode),
            ("dpd_delay", &self.dpd_delay),
        ];
        for (_field_name, field_value) in swanctl_fields {
            if field_value.chars().any(|c| c.is_control()) {
                return Err(ApiError::InvalidArg);
            }
        }
        // Also check list fields
        for subnet in &self.remote_ts {
            if subnet.chars().any(|c| c.is_control()) {
                return Err(ApiError::InvalidArg);
            }
        }
        for dns in &self.dns {
            if dns.chars().any(|c| c.is_control()) {
                return Err(ApiError::InvalidArg);
            }
        }

        if self.gateway.is_empty() {
            return Err(ApiError::InvalidArg);
        }
        if self.server_id.is_empty() {
            return Err(ApiError::InvalidArg);
        }
        if self.ca_id.as_str().is_empty() {
            return Err(ApiError::InvalidArg);
        }
        if !CredentialId::is_valid(self.ca_id.as_str()) {
            return Err(ApiError::InvalidArg);
        }
        // H7: Validate ProfileId format (serde transparent bypasses constructor)
        ProfileId::is_valid(self.id.as_str())
            .then(|| ())
            .ok_or(ApiError::InvalidArg)?;
        match self.auth.as_str() {
            "cert" | "eap-tls" => {}
            _ => return Err(ApiError::InvalidArg),
        }
        if self.cert_id.as_str().is_empty() {
            return Err(ApiError::InvalidArg);
        }
        if !CredentialId::is_valid(self.cert_id.as_str()) {
            return Err(ApiError::InvalidArg);
        }
        match self.mode.as_str() {
            "full" => {}
            "split" => {
                if self.remote_ts.is_empty() {
                    return Err(ApiError::InvalidArg);
                }
            }
            _ => return Err(ApiError::InvalidArg),
        }
        Ok(())
    }
}

/// Connection lifecycle states (matching EVENTS.md §2)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum ConnectionState {
    Disconnected,
    Validating,
    PreparingCredentials,
    StartingProvider,
    Connecting,
    ApplyingNetworkPolicy,
    Connected,
}

/// Operation kind for the operations table
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperationKind {
    /// Connect operation spanning multiple intermediate states
    Connect,
    /// Disconnect operation
    Disconnect,
    /// Profile save
    SaveProfile,
    /// Profile delete
    DeleteProfile,
    /// Credential import
    ImportCredential,
    /// Credential delete
    DeleteCredential,
    /// Trust add/remove
    Trust,
    /// Policy set
    Policy,
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectionState::Disconnected => write!(f, "Disconnected"),
            ConnectionState::Validating => write!(f, "Validating"),
            ConnectionState::PreparingCredentials => write!(f, "PreparingCredentials"),
            ConnectionState::StartingProvider => write!(f, "StartingProvider"),
            ConnectionState::Connecting => write!(f, "Connecting"),
            ConnectionState::ApplyingNetworkPolicy => write!(f, "ApplyingNetworkPolicy"),
            ConnectionState::Connected => write!(f, "Connected"),
        }
    }
}

impl std::str::FromStr for ConnectionState {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "Disconnected" => Ok(ConnectionState::Disconnected),
            "Validating" => Ok(ConnectionState::Validating),
            "PreparingCredentials" => Ok(ConnectionState::PreparingCredentials),
            "StartingProvider" => Ok(ConnectionState::StartingProvider),
            "Connecting" => Ok(ConnectionState::Connecting),
            "ApplyingNetworkPolicy" => Ok(ConnectionState::ApplyingNetworkPolicy),
            "Connected" => Ok(ConnectionState::Connected),
            _ => Err(format!("Invalid ConnectionState: {}", s)),
        }
    }
}

/// Reason for disconnection
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DisconnectReason {
    Requested,
    Cancelled,
    Failed,
    Lost,
}

impl fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DisconnectReason::Requested => write!(f, "requested"),
            DisconnectReason::Cancelled => write!(f, "cancelled"),
            DisconnectReason::Failed => write!(f, "failed"),
            DisconnectReason::Lost => write!(f, "lost"),
        }
    }
}

/// State change event payload for signals
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateChange {
    pub link_name: String,
    /// Absent for Wi-Fi links (no Niti profile); omitted from the serialized payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<ProfileId>,
    pub state: ConnectionState,
    pub operation_id: Option<OperationId>,
    pub reason: Option<DisconnectReason>,
    pub error: Option<ApiError>,
}

/// Profile change event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileChange {
    pub profile_id: ProfileId,
    pub change: ProfileChangeType,
    pub operation_id: OperationId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileChangeType {
    Saved,
    Deleted,
}

/// Credential change event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialChange {
    pub credential_id: CredentialId,
    pub change: CredentialChangeType,
    pub operation_id: OperationId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialChangeType {
    Imported,
    Deleted,
    #[serde(rename = "trust_added", alias = "trustadded")]
    TrustAdded,
    #[serde(rename = "trust_removed", alias = "trustremoved")]
    TrustRemoved,
}

/// Policy change event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyChange {
    pub scope: String,
    pub operation_id: OperationId,
}

/// Capabilities change event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesChange {
    pub provider_id: String,
    pub declared: serde_json::Value,
    pub implemented: serde_json::Value,
}

/// Credential metadata (without secrets)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialMetadata {
    pub id: CredentialId,
    pub kind: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub san: Vec<String>,
    pub eku: Vec<String>,
    pub has_private_key: bool,
    pub is_ca: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnObservation {
    Absent,
    Installed,
}

impl VpnObservation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "Absent",
            Self::Installed => "Installed",
        }
    }
}

/// AgentClient trait for daemon-to-agent async calls
#[async_trait::async_trait]
pub trait AgentClient: Send + Sync + 'static {
    async fn reconfigure_ethernet(
        &self,
        _interface: &str,
        _owner: &crate::ethernet::ObservedIdentity,
    ) -> crate::error::Result<()> {
        Err(ApiError::NotInstalled)
    }

    async fn stage_ethernet_transfer(
        &self,
        _serial: u64,
        _token: &str,
        _interface: &str,
        _source: &crate::ethernet::ObservedIdentity,
        _target: &crate::ethernet::ObservedIdentity,
    ) -> crate::error::Result<()> {
        Err(ApiError::NotInstalled)
    }

    async fn finish_ethernet_transfer(
        &self,
        _serial: u64,
        _token: &str,
        _committed: bool,
    ) -> crate::error::Result<()> {
        Err(ApiError::NotInstalled)
    }

    async fn observe_vpn(
        &self,
        _profile_id: &ProfileId,
        _observer_uid: u32,
    ) -> crate::error::Result<VpnObservation> {
        Err(ApiError::NotInstalled)
    }

    /// Execute a structured command without secrets
    /// Returns the helper Reply (ok/data or error)
    async fn execute(
        &self,
        group: &str,
        action: &str,
        payload: serde_json::Value,
    ) -> crate::error::Result<serde_json::Value>;
}

/// Committed event from the event journal, for daemon to drain and publish
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommittedEvent {
    pub id: i64,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub operation_id: Option<String>,
    pub created_at: String,
}

/// Result of advancing a connection state
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvanceResult {
    pub operation_id: OperationId,
    pub state: ConnectionState,
    pub is_terminal: bool,
    pub changed: bool,
}

/// Result of a connect operation start
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectResult {
    pub operation_id: OperationId,
    pub state: ConnectionState,
    pub changed: bool,
}

/// Link/interface metadata (no secrets)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Link {
    pub name: String,
    pub link_type: String,
    pub state: ConnectionState,
    pub carrier: bool,
    pub profile_id: Option<ProfileId>,
    pub provider_id: Option<String>,
    /// Runtime SSID for Wi-Fi links (no Niti profile). Not part of any public listing.
    pub ssid: Option<String>,
}

/// Result of a profile save operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveProfileResult {
    pub operation_id: OperationId,
    pub changed: bool,
}

/// Result of a profile delete operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteProfileResult {
    pub operation_id: OperationId,
    pub changed: bool,
}
