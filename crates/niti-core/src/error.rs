use serde::{Deserialize, Serialize};
use std::fmt;

/// Niti public API error space: `org.niti.error.*`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum ApiError {
    /// `org.niti.error.AuthRequired` — polkit denied a sensitive operation
    AuthRequired,
    /// `org.niti.error.InvalidRequest` — request body is not a valid call
    InvalidRequest,
    /// `org.niti.error.InvalidArg` — argument failed contractual validation
    InvalidArg,
    /// `org.niti.error.NotFound` — profile_id / credential_id / link_name does not exist
    NotFound,
    /// `org.niti.error.Conflict` — concurrent operation with new operation_id on same object,
    /// or same operation_id with different request (token belongs to live first operation)
    Conflict,
    /// `org.niti.error.NotInstalled` — required component/provider not installed
    NotInstalled,
    /// `org.niti.error.ServiceUnavailable` — service/provider not running/unavailable
    ServiceUnavailable,
    /// `org.niti.error.Failed` — general failure without classifiable reason
    Failed,
    /// `org.niti.error.Cancelled` — reason=cancelled on ConnectionStateChanged for cancelled live operation;
    /// not a method error, mapped from CancelOperation accepted
    Cancelled,
}

impl ApiError {
    pub fn code(self) -> &'static str {
        match self {
            ApiError::AuthRequired => "org.niti.error.AuthRequired",
            ApiError::InvalidRequest => "org.niti.error.InvalidRequest",
            ApiError::InvalidArg => "org.niti.error.InvalidArg",
            ApiError::NotFound => "org.niti.error.NotFound",
            ApiError::Conflict => "org.niti.error.Conflict",
            ApiError::NotInstalled => "org.niti.error.NotInstalled",
            ApiError::ServiceUnavailable => "org.niti.error.ServiceUnavailable",
            ApiError::Failed => "org.niti.error.Failed",
            ApiError::Cancelled => "org.niti.error.Cancelled",
        }
    }

    pub fn from_helper_error(err: niti_helper::errors::Error) -> Self {
        use niti_helper::errors::Error as HE;
        match err {
            HE::InvalidRequest => ApiError::InvalidRequest,
            HE::InvalidArg => ApiError::InvalidArg,
            HE::NotFound => ApiError::NotFound,
            HE::Conflict => ApiError::Conflict,
            HE::NotInstalled => ApiError::NotInstalled,
            HE::ServiceUnavailable => ApiError::ServiceUnavailable,
            HE::Failed => ApiError::Failed,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for ApiError {}

/// Result type for niti-core operations
pub type Result<T> = std::result::Result<T, ApiError>;
