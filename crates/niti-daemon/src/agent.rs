//! The daemon talks to the privileged agent through one generated zbus proxy
//! (`niti_core::SystemAgentBusProxy`) wrapped by `SystemAgentClient`. Nothing
//! here mocks the agent: a missing interface surfaces as
//! `ApiError::ServiceUnavailable`.

pub use niti_core::SystemAgentBusProxy as SystemAgentProxy;
