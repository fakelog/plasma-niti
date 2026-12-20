//! Privileged half of the M1 privilege boundary (ADR 0004).
//!
//! The agent performs the network/system operations the unprivileged daemon
//! cannot. `org.niti.SystemAgent1.Execute` (helper handlers), `ObserveVpn`
//! (admin-mapped VPN observation), and `ReconfigureEthernet` require the
//! daemon: the caller's UID, read from the bus with
//! `org.freedesktop.DBus.GetConnectionUnixUser`, must equal the configured
//! daemon UID. Everything else is denied by default.
//!
//! M2 reuses the M1 agent boundary (vpn, vpn-read, cert-read and trust-read).
//! Physical links remain with the existing unprivileged provider adapters.
//! The agent rejects secret fields before dispatch (ADR 0005).

use std::error::Error;

use nix::unistd::User;

pub use niti_core::secret_field;
pub use service::{
    denied, reply_json, run, SystemAgentService, INTERFACE_NAME, OBJECT_PATH, WELL_KNOWN_NAME,
};

mod ethernet;
mod ownership;
pub mod service;
mod vici;

#[cfg(test)]
#[path = "../../niti-daemon/tests/common/private_bus.rs"]
mod test_bus;

/// Startup configuration. The agent has no default identity: an unset or
/// unresolvable daemon identity is a startup failure, never "whoever runs me".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// UID of the one user allowed to call `Execute`.
    pub daemon_uid: u32,
    pub use_session_bus: bool,
}

impl Config {
    /// `NITI_DAEMON_USER` is the preferred setting: the unit names the daemon
    /// user and the UID is resolved once, here, at startup. `NITI_DAEMON_UID`
    /// stays for tests and callers that already hold a numeric id. When both are
    /// set the user name wins.
    pub fn from_env() -> Result<Self, Box<dyn Error>> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(env: impl Fn(&str) -> Option<String>) -> Result<Self, Box<dyn Error>> {
        let non_empty = |name: &str| env(name).filter(|value| !value.is_empty());
        let daemon_uid =
            match non_empty("NITI_DAEMON_USER") {
                Some(name) => daemon_uid_of(&name)?,
                None => match non_empty("NITI_DAEMON_UID") {
                    Some(raw) => raw
                        .parse()
                        .map_err(|_| format!("NITI_DAEMON_UID is not a numeric uid: {raw}"))?,
                    None => return Err(
                        "set NITI_DAEMON_USER (preferred) or NITI_DAEMON_UID to the daemon user \
                         the agent accepts commands from"
                            .into(),
                    ),
                },
            };
        let use_session_bus = env("NITI_SESSION_BUS")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Ok(Self {
            daemon_uid,
            use_session_bus,
        })
    }
}

pub fn daemon_uid_of(name: &str) -> Result<u32, Box<dyn Error>> {
    let user = User::from_name(name)
        .map_err(|error| format!("NITI_DAEMON_USER={name}: cannot resolve user: {error}"))?
        .ok_or_else(|| format!("NITI_DAEMON_USER={name}: no such user"))?;
    Ok(user.uid.as_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_from(pairs: &[(&str, &str)]) -> Result<Config, Box<dyn Error>> {
        Config::from_lookup(|name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    #[ignore = "queries the host user database"]
    fn daemon_user_is_resolved_through_the_user_database() {
        let config = config_from(&[("NITI_DAEMON_USER", "root")]).expect("root resolves");
        let user = User::from_name("root").expect("lookup").expect("root user");
        assert_eq!(config.daemon_uid, user.uid.as_raw());
        assert!(!config.use_session_bus);
    }

    #[test]
    #[ignore = "queries the host user database"]
    fn daemon_user_wins_over_a_numeric_uid() {
        let config = config_from(&[("NITI_DAEMON_USER", "root"), ("NITI_DAEMON_UID", "4242")])
            .expect("root resolves");
        assert_eq!(config.daemon_uid, 0);
    }

    #[test]
    #[ignore = "queries the host user database"]
    fn unknown_daemon_user_fails_closed() {
        let error = config_from(&[("NITI_DAEMON_USER", "niti-user-that-does-not-exist")])
            .err()
            .map(|error| error.to_string())
            .expect("an unknown user must not start the agent");
        assert!(
            error.contains("niti-user-that-does-not-exist"),
            "detail: {error}"
        );
    }

    #[test]
    fn numeric_uid_still_configures_the_agent() {
        assert_eq!(
            config_from(&[("NITI_DAEMON_UID", "1000")])
                .unwrap()
                .daemon_uid,
            1000
        );
    }

    #[test]
    fn missing_or_malformed_identity_fails_closed() {
        assert!(config_from(&[]).is_err());
        assert!(config_from(&[("NITI_DAEMON_UID", "not-a-uid")]).is_err());
        assert!(config_from(&[("NITI_DAEMON_USER", "")]).is_err());
    }

    #[test]
    fn session_bus_flag_is_opt_in() {
        assert!(
            config_from(&[("NITI_DAEMON_UID", "1"), ("NITI_SESSION_BUS", "true")])
                .unwrap()
                .use_session_bus
        );
        assert!(
            !config_from(&[("NITI_DAEMON_UID", "1"), ("NITI_SESSION_BUS", "0")])
                .unwrap()
                .use_session_bus
        );
    }
}
