use serde_json::Value;
use zbus::{interface, message::Header};

/// The wire contract lives next to the client that speaks it, so the daemon and
/// the agent cannot drift apart.
pub use niti_core::{
    secret_field, SYSTEM_AGENT_INTERFACE as INTERFACE_NAME, SYSTEM_AGENT_PATH as OBJECT_PATH,
    SYSTEM_AGENT_SERVICE as WELL_KNOWN_NAME,
};

/// D-Bus service implementing `org.niti.SystemAgent1`.
///
/// The agent is the privileged half of the M1 boundary: the unprivileged daemon
/// asks, this process performs. The daemon UID is verified on the bus.
pub struct SystemAgentService {
    daemon_uid: u32,
    pub(crate) observer: crate::vici::Observer,
    pub(crate) ethernet: crate::ethernet::Ethernet,
}

impl SystemAgentService {
    pub fn new(daemon_uid: u32) -> Self {
        Self {
            daemon_uid,
            observer: crate::vici::Observer::system(),
            ethernet: crate::ethernet::Ethernet::system(),
        }
    }

    pub fn daemon_uid(&self) -> u32 {
        self.daemon_uid
    }

    /// Ask the bus daemon for the calling connection's UID. A message without a
    /// sender, or a failed lookup, yields `None`.
    async fn sender_uid(connection: &zbus::Connection, header: &Header<'_>) -> Option<u32> {
        let sender = header.sender()?.to_owned();
        let proxy = zbus::fdo::DBusProxy::new(connection).await.ok()?;
        proxy.get_connection_unix_user(sender.into()).await.ok()
    }

    /// Deny by default: only the configured daemon UID may execute anything.
    pub async fn is_authorized(&self, connection: &zbus::Connection, header: &Header<'_>) -> bool {
        Self::sender_uid(connection, header).await == Some(self.daemon_uid)
    }
}

pub fn reply_json(reply: niti_helper::errors::Reply) -> String {
    serde_json::to_string(&reply)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"failed","detail":"Failed"}"#.to_string())
}

/// Handler table for the groups the M1 agent exposes. Credential and trust
/// writes belong to the Credential Framework (M3) and have no entry here, so
/// they are refused even for the authorized daemon UID.
type Handler = fn(niti_helper::errors::Request) -> niti_helper::errors::Reply;

fn handler_for(group: &str) -> Option<Handler> {
    match group {
        "vpn" => Some(niti_helper::vpn::handle),
        "vpn-read" => Some(niti_helper::vpn::handle_read),
        "cert-read" => Some(niti_helper::cert::handle_read),
        "trust-read" => Some(niti_helper::trust::handle_read),
        _ => None,
    }
}

/// Turn the three wire fields into a helper request and run the existing helper
/// handler. Group selects the handler; action and payload pass through
/// unchanged, so the read-only groups stay read-only by the helper's own rule.
pub fn run(group: &str, action: &str, payload: &str) -> niti_helper::errors::Reply {
    use niti_helper::errors::{parse_request, Error, Reply};

    let Some(handler) = handler_for(group) else {
        return Reply::err(Error::InvalidRequest, "Unknown group");
    };

    let payload: Value = match serde_json::from_str(payload) {
        Ok(payload) => payload,
        Err(_) => return Reply::err(Error::InvalidRequest, "Invalid request format"),
    };
    if let Some(field) = secret_field(&payload) {
        return Reply::err(
            Error::InvalidArg,
            &format!("Field {field} is not accepted on the system agent interface"),
        );
    }
    let raw = serde_json::json!({ "action": action, "payload": payload }).to_string();
    match parse_request(&raw) {
        Ok(request) => handler(request),
        Err(error) => Reply::err(error, "Invalid request format"),
    }
}

#[interface(name = "org.niti.SystemAgent1")]
impl SystemAgentService {
    async fn observe_vpn(
        &self,
        profile_id: &str,
        observer_uid: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> String {
        if !self.is_authorized(connection, &header).await {
            return niti_core::ApiError::AuthRequired.to_string();
        }
        match self.observer.observe(profile_id, observer_uid).await {
            Ok(state) => state.as_str().to_owned(),
            Err(error) => error.to_string(),
        }
    }

    async fn reconfigure_ethernet(
        &self,
        interface: &str,
        backend: &str,
        service_owner: &str,
        link_identity: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> String {
        if !self.is_authorized(connection, &header).await {
            return niti_core::ApiError::AuthRequired.code().to_owned();
        }
        match self
            .ethernet
            .reconfigure(connection, interface, backend, service_owner, link_identity)
            .await
        {
            Ok(()) => "Ok".to_owned(),
            Err(error) => error.code().to_owned(),
        }
    }

    /// Execute a structured, secret-free command from the daemon.
    async fn execute(
        &self,
        group: String,
        action: String,
        payload: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> String {
        if !self.is_authorized(connection, &header).await {
            return denied();
        }
        reply_json(run(&group, &action, &payload))
    }
}

/// Deny reply for a caller that is not the configured daemon UID. It carries no
/// detail about the caller, the payload, or the authorization rule.
pub fn denied() -> String {
    reply_json(niti_helper::errors::Reply::err(
        niti_helper::errors::Error::Failed,
        "Unauthorized",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(reply: &str) -> (bool, String) {
        let value: Value = serde_json::from_str(reply).expect("reply is JSON");
        let ok = value.get("ok").and_then(Value::as_bool).expect("ok field");
        let error = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        (ok, error)
    }

    #[test]
    fn invalid_json_payload_is_invalid_request() {
        let reply = reply_json(run("vpn-read", "list", "not json"));
        assert_eq!(outcome(&reply), (false, "invalid_request".to_string()));
        assert!(!reply.contains("not json"), "payload echoed back: {reply}");
    }

    #[test]
    fn unknown_group_is_invalid_request() {
        assert_eq!(
            outcome(&reply_json(run("secrets", "list", "{}"))),
            (false, "invalid_request".to_string())
        );
    }

    #[test]
    fn read_only_group_refuses_write_action() {
        assert_eq!(
            outcome(&reply_json(run("vpn-read", "delete", r#"{"id":"corp"}"#))),
            (false, "invalid_request".to_string())
        );
    }

    #[test]
    fn action_and_payload_reach_the_helper_handler() {
        let reply = reply_json(run("vpn", "save", r#"{"id":"corp"}"#));
        assert_eq!(
            outcome(&reply),
            (false, "invalid_arg".to_string()),
            "helper validation must reject an incomplete profile: {reply}"
        );
    }

    #[test]
    #[ignore = "reads the host certificate directories and runs the host trust provider"]
    fn allowed_read_groups_reach_the_helper_handler() {
        let cert = read_reply("cert-read");
        assert_eq!(cert["ok"], true, "cert-read list reply: {cert}");
        assert!(cert["data"]["personal"].is_array(), "reply: {cert}");
        assert!(cert["data"]["ca"].is_array(), "reply: {cert}");

        let trust = read_reply("trust-read");
        assert_ne!(
            trust["error"], "invalid_request",
            "trust-read must be routed to the helper: {trust}"
        );
    }

    fn read_reply(group: &str) -> Value {
        serde_json::from_str(&reply_json(run(group, "list", "{}"))).expect("reply is JSON")
    }

    #[test]
    fn credential_and_trust_writes_are_refused_even_for_the_daemon() {
        for group in ["cert", "trust"] {
            let reply = reply_json(run(group, "list", "{}"));
            assert_eq!(
                outcome(&reply),
                (false, "invalid_request".to_string()),
                "{group} belongs to M3 and must not be routed: {reply}"
            );
        }
        let reply = reply_json(run("cert", "import", r#"{"filename":"c.p12"}"#));
        assert_eq!(outcome(&reply), (false, "invalid_request".to_string()));
    }

    #[test]
    fn every_documented_secret_field_is_refused_before_the_handler() {
        let marker = "synthetic-marker-7f3a-4c2e-9b1d";
        let documented: &[&str] = &["eap_secret", "password", "content_b64", "private_key", "key_pem"];
        for field in documented {
            let mixed = field
                .chars()
                .next()
                .map(|c| c.to_uppercase().collect::<String>() + &field[1..])
                .unwrap_or_else(|| field.to_string());
            let payload = format!(r#"{{"id":"corp","profile":{{"{mixed}":"{marker}"}}}}"#);
            let reply = reply_json(run("vpn", "save", &payload));
            let value: Value = serde_json::from_str(&reply).expect("reply is JSON");
            let detail = format!("Field {field} is not accepted on the system agent interface");
            let refused = value.get("ok").and_then(Value::as_bool) == Some(false)
                && value.get("error").and_then(Value::as_str) == Some("invalid_arg")
                && value.get("detail").and_then(Value::as_str) == Some(detail.as_str());
            assert!(refused);
            assert!(!reply.contains(marker));
        }
    }

    #[test]
    fn error_codes_round_trip_to_helper_codes() {
        let reply = reply_json(niti_helper::errors::Reply::err(
            niti_helper::errors::Error::NotFound,
            "missing",
        ));
        assert_eq!(outcome(&reply), (false, "not_found".to_string()));
    }
}
