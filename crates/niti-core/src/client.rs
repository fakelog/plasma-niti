use crate::error::{ApiError, Result};
use crate::types::{AgentClient, ProfileId, VpnObservation};
use async_trait::async_trait;
use serde_json::Value;
use std::sync::Arc;
use zbus::proxy;

pub const SYSTEM_AGENT_SERVICE: &str = "org.niti.SystemAgent";
pub const SYSTEM_AGENT_PATH: &str = "/org/niti/SystemAgent";
pub const SYSTEM_AGENT_INTERFACE: &str = "org.niti.SystemAgent1";

pub use niti_helper::{secret_field, SECRET_FIELDS};

/// Client-side view of the agent. Implemented in production
/// by the generated zbus proxy below; tests implement it with a stub.
#[async_trait]
pub trait SystemAgentProxy: Send + Sync + 'static {
    async fn reconfigure_ethernet(
        &self,
        _interface: &str,
        _owner: &crate::ethernet::ObservedIdentity,
    ) -> Result<String> {
        Err(ApiError::NotInstalled)
    }

    async fn stage_ethernet_transfer(
        &self,
        _serial: u64,
        _token: &str,
        _interface: &str,
        _source: &crate::ethernet::ObservedIdentity,
        _target: &crate::ethernet::ObservedIdentity,
    ) -> Result<String> {
        Err(ApiError::NotInstalled)
    }

    async fn finish_ethernet_transfer(
        &self,
        _serial: u64,
        _token: &str,
        _committed: bool,
    ) -> Result<String> {
        Err(ApiError::NotInstalled)
    }

    async fn observe_vpn(&self, _profile_id: &str, _observer_uid: u32) -> Result<String> {
        Err(ApiError::NotInstalled)
    }

    async fn execute(&self, group: &str, action: &str, payload: &str) -> Result<String>;
}

#[proxy(
    interface = "org.niti.SystemAgent1",
    default_service = "org.niti.SystemAgent",
    default_path = "/org/niti/SystemAgent"
)]
pub trait SystemAgentBus {
    fn reconfigure_ethernet(
        &self,
        interface: &str,
        backend: &str,
        service_owner: &str,
        link_identity: &str,
    ) -> zbus::Result<String>;
    fn stage_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        interface: &str,
        source_backend: &str,
        source_owner: &str,
        source_identity: &str,
        target_owner: &str,
        target_identity: &str,
    ) -> zbus::Result<String>;
    fn finish_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> zbus::Result<String>;
    fn observe_vpn(&self, profile_id: &str, observer_uid: u32) -> zbus::Result<String>;
    fn execute(&self, group: &str, action: &str, payload: &str) -> zbus::Result<String>;
}

#[async_trait]
impl SystemAgentProxy for SystemAgentBusProxy<'static> {
    async fn reconfigure_ethernet(
        &self,
        interface: &str,
        owner: &crate::ethernet::ObservedIdentity,
    ) -> Result<String> {
        SystemAgentBusProxy::reconfigure_ethernet(
            self,
            interface,
            owner.backend.as_str(),
            &owner.service_owner,
            &owner.link_identity,
        )
        .await
        .map_err(bus_error)
    }

    async fn stage_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        interface: &str,
        source: &crate::ethernet::ObservedIdentity,
        target: &crate::ethernet::ObservedIdentity,
    ) -> Result<String> {
        SystemAgentBusProxy::stage_ethernet_transfer(
            self,
            serial,
            token,
            interface,
            source.backend.as_str(),
            &source.service_owner,
            &source.link_identity,
            &target.service_owner,
            &target.link_identity,
        )
        .await
        .map_err(bus_error)
    }

    async fn finish_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> Result<String> {
        SystemAgentBusProxy::finish_ethernet_transfer(self, serial, token, committed)
            .await
            .map_err(bus_error)
    }

    async fn observe_vpn(&self, profile_id: &str, observer_uid: u32) -> Result<String> {
        SystemAgentBusProxy::observe_vpn(self, profile_id, observer_uid)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)
    }

    async fn execute(&self, group: &str, action: &str, payload: &str) -> Result<String> {
        SystemAgentBusProxy::execute(self, group, action, payload)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)
    }
}

fn bus_error(error: zbus::Error) -> ApiError {
    match error {
        zbus::Error::MethodError(name, _, _)
            if matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.ServiceUnknown"
                    | "org.freedesktop.DBus.Error.NameHasNoOwner"
                    | "org.freedesktop.DBus.Error.UnknownMethod"
            ) =>
        {
            ApiError::NotInstalled
        }
        _ => ApiError::ServiceUnavailable,
    }
}

/// Agent client settings. Authorization is enforced by the agent from the
/// caller's bus UID, so the client has nothing to configure — and nothing it
/// could widen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentClientConfig {}

pub struct SystemAgentClient<P: SystemAgentProxy> {
    proxy: Arc<P>,
}

impl<P: SystemAgentProxy> SystemAgentClient<P> {
    pub fn new(_config: AgentClientConfig, proxy: Arc<P>) -> Self {
        Self { proxy }
    }
}

#[async_trait]
impl<P: SystemAgentProxy> AgentClient for SystemAgentClient<P> {
    async fn reconfigure_ethernet(
        &self,
        interface: &str,
        owner: &crate::ethernet::ObservedIdentity,
    ) -> Result<()> {
        let reply = self.proxy.reconfigure_ethernet(interface, owner).await?;
        reply_status(&reply)
    }

    async fn stage_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        interface: &str,
        source: &crate::ethernet::ObservedIdentity,
        target: &crate::ethernet::ObservedIdentity,
    ) -> Result<()> {
        let reply = self
            .proxy
            .stage_ethernet_transfer(serial, token, interface, source, target)
            .await?;
        reply_status(&reply)
    }

    async fn finish_ethernet_transfer(
        &self,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> Result<()> {
        let reply = self
            .proxy
            .finish_ethernet_transfer(serial, token, committed)
            .await?;
        reply_status(&reply)
    }

    async fn observe_vpn(&self, profile_id: &ProfileId, observer_uid: u32) -> Result<VpnObservation> {
        let reply = self.proxy.observe_vpn(profile_id.as_str(), observer_uid).await?;
        match reply.as_str() {
            "Absent" => Ok(VpnObservation::Absent),
            "Installed" => Ok(VpnObservation::Installed),
            code if code == ApiError::AuthRequired.code() => Err(ApiError::AuthRequired),
            code if code == ApiError::InvalidArg.code() => Err(ApiError::InvalidArg),
            code if code == ApiError::ServiceUnavailable.code() => Err(ApiError::ServiceUnavailable),
            _ => Err(ApiError::Failed),
        }
    }

    async fn execute(&self, group: &str, action: &str, payload: Value) -> Result<Value> {
        if secret_field(&payload).is_some() {
            return Err(ApiError::InvalidArg);
        }

        let payload = serde_json::to_string(&payload).map_err(|_| ApiError::Failed)?;
        let reply = self.proxy.execute(group, action, &payload).await?;
        let reply: Value = serde_json::from_str(&reply).map_err(|_| ApiError::Failed)?;

        if reply.get("ok").and_then(Value::as_bool) == Some(true) {
            return Ok(reply.get("data").cloned().unwrap_or(Value::Null));
        }

        let code = reply
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("failed");
        Err(api_error_from_helper_code(code))
    }
}

/// Map the sanitized `Ok`/error-code reply shared by the Ethernet methods.
fn reply_status(reply: &str) -> Result<()> {
    match reply {
        "Ok" => Ok(()),
        code if code == ApiError::AuthRequired.code() => Err(ApiError::AuthRequired),
        code if code == ApiError::NotInstalled.code() => Err(ApiError::NotInstalled),
        code if code == ApiError::InvalidArg.code() => Err(ApiError::InvalidArg),
        code if code == ApiError::InvalidRequest.code() => Err(ApiError::InvalidRequest),
        code if code == ApiError::Conflict.code() => Err(ApiError::Conflict),
        code if code == ApiError::Failed.code() => Err(ApiError::Failed),
        _ => Err(ApiError::ServiceUnavailable),
    }
}

/// Helper reply codes (`niti_helper::errors::Error::code`) to the public API
/// error space. An unknown code is a plain failure.
fn api_error_from_helper_code(code: &str) -> ApiError {
    match code {
        "invalid_request" => ApiError::InvalidRequest,
        "invalid_arg" => ApiError::InvalidArg,
        "not_found" => ApiError::NotFound,
        "conflict" => ApiError::Conflict,
        "not_installed" => ApiError::NotInstalled,
        "service_unavailable" => ApiError::ServiceUnavailable,
        _ => ApiError::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethernet::ObservedIdentity;
    use crate::EthernetBackend;
    use serde_json::json;
    use std::sync::Mutex;

    #[derive(Default)]
    struct StubProxy {
        reply: Mutex<Option<Result<String>>>,
        calls: Mutex<Vec<(String, String, String)>>,
    }

    impl StubProxy {
        fn answering(reply: Result<String>) -> Arc<Self> {
            Arc::new(Self {
                reply: Mutex::new(Some(reply)),
                calls: Mutex::new(Vec::new()),
            })
        }

        fn calls(&self) -> Vec<(String, String, String)> {
            self.calls.lock().unwrap().clone()
        }

        fn take_reply(&self) -> Result<String> {
            self.reply
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Err(ApiError::ServiceUnavailable))
        }
    }

    #[async_trait]
    impl SystemAgentProxy for StubProxy {
        async fn observe_vpn(&self, profile_id: &str, observer_uid: u32) -> Result<String> {
            assert_eq!((profile_id, observer_uid), ("profile-7", 1234));
            self.take_reply()
        }

        async fn execute(&self, group: &str, action: &str, payload: &str) -> Result<String> {
            self.calls.lock().unwrap().push((
                group.to_string(),
                action.to_string(),
                payload.to_string(),
            ));
            self.take_reply()
        }
    }

    fn client(reply: &str) -> (SystemAgentClient<StubProxy>, Arc<StubProxy>) {
        let proxy = StubProxy::answering(Ok(reply.to_string()));
        (
            SystemAgentClient::new(AgentClientConfig {}, proxy.clone()),
            proxy,
        )
    }

    #[tokio::test]
    async fn observe_vpn_rejects_unknown_and_legacy_replies_without_execute() {
        let id = ProfileId::new("profile-7".to_owned()).unwrap();
        for (reply, expected) in [
            ("Absent", Ok(VpnObservation::Absent)),
            ("Connected", Err(ApiError::Failed)),
            ("Installed\nextra", Err(ApiError::Failed)),
            (r#"{"ok":true,"data":"Installed"}"#, Err(ApiError::Failed)),
            ("org.niti.error.ServiceUnavailable", Err(ApiError::ServiceUnavailable)),
        ] {
            let (agent, proxy) = client(reply);
            assert_eq!(agent.observe_vpn(&id, 1234).await, expected);
            assert!(proxy.calls().is_empty());
        }
    }

    #[tokio::test]
    async fn ok_reply_yields_its_data() {
        let (client, proxy) = client(r#"{"ok":true,"data":{"profiles":[]}}"#);
        let data = client.execute("vpn-read", "list", json!({})).await.unwrap();
        assert_eq!(data, json!({"profiles": []}));
        assert_eq!(
            proxy.calls(),
            vec![("vpn-read".to_string(), "list".to_string(), "{}".to_string())]
        );
    }

    #[tokio::test]
    async fn ok_reply_without_data_is_null() {
        let (client, _) = client(r#"{"ok":true}"#);
        assert_eq!(
            client
                .execute("vpn", "connect", json!({"id":"x"}))
                .await
                .unwrap(),
            Value::Null
        );
    }

    #[tokio::test]
    async fn helper_error_codes_map_to_api_errors() {
        let cases = [
            ("invalid_request", ApiError::InvalidRequest),
            ("invalid_arg", ApiError::InvalidArg),
            ("not_found", ApiError::NotFound),
            ("conflict", ApiError::Conflict),
            ("not_installed", ApiError::NotInstalled),
            ("service_unavailable", ApiError::ServiceUnavailable),
            ("failed", ApiError::Failed),
            ("something_new", ApiError::Failed),
        ];
        for (code, expected) in cases {
            let (client, _) = client(&format!(r#"{{"ok":false,"error":"{code}"}}"#));
            let error = client
                .execute("vpn", "status", json!({}))
                .await
                .unwrap_err();
            assert_eq!(error, expected, "code {code}");
        }
    }

    #[tokio::test]
    async fn malformed_reply_is_failed() {
        let (client, _) = client("not json");
        assert_eq!(
            client
                .execute("vpn-read", "list", json!({}))
                .await
                .unwrap_err(),
            ApiError::Failed
        );
    }

    #[tokio::test]
    async fn transport_error_is_service_unavailable() {
        let proxy = StubProxy::answering(Err(ApiError::ServiceUnavailable));
        let client = SystemAgentClient::new(AgentClientConfig {}, proxy);
        assert_eq!(
            client
                .execute("vpn-read", "list", json!({}))
                .await
                .unwrap_err(),
            ApiError::ServiceUnavailable
        );
    }

    #[tokio::test]
    async fn secret_payload_is_refused_without_calling_the_agent() {
        let (client, proxy) = client(r#"{"ok":true,"data":null}"#);
        for payload in [
            json!({"eap_secret": "x"}),
            json!({"nested": {"password": "x"}}),
            json!({"items": [{"content_b64": "x"}]}),
            json!({"private_key": "x"}),
            json!({"key_pem": "x"}),
        ] {
            assert_eq!(
                client.execute("vpn", "save", payload).await.unwrap_err(),
                ApiError::InvalidArg
            );
        }
        assert!(proxy.calls().is_empty(), "nothing may reach the agent");
    }

    #[test]
    fn secret_field_finds_nested_keys_case_insensitively() {
        assert_eq!(secret_field(&json!({"Password": "x"})), Some("password"));
        assert_eq!(
            secret_field(&json!({"a": {"b": [{"content_b64": "x"}]}})),
            Some("content_b64")
        );
        assert_eq!(secret_field(&json!({"id": "corp", "gateway": "g"})), None);
    }

    #[test]
    fn transfer_reply_mapping_is_sanitized_like_reconfigure() {
        assert_eq!(reply_status("Ok"), Ok(()));
        for error in [
            ApiError::AuthRequired,
            ApiError::NotInstalled,
            ApiError::InvalidArg,
            ApiError::InvalidRequest,
            ApiError::Conflict,
            ApiError::Failed,
        ] {
            assert_eq!(reply_status(error.code()), Err(error));
        }
        for reply in [
            "",
            "Ok\nextra",
            r#"{"ok":true,"data":null}"#,
            "org.freedesktop.DBus.Error.Failed",
            "something-new",
        ] {
            assert_eq!(
                reply_status(reply),
                Err(ApiError::ServiceUnavailable),
                "{reply}"
            );
        }
    }

    #[tokio::test]
    async fn default_transfer_methods_are_not_installed() {
        let (client, proxy) = client("Ok");
        let source = ObservedIdentity {
            backend: EthernetBackend::NetworkManager,
            service_owner: ":1.1".into(),
            link_identity: "nm:/org/freedesktop/NetworkManager/Devices/1".into(),
        };
        let target = ObservedIdentity {
            backend: EthernetBackend::Networkd,
            service_owner: ":1.2".into(),
            link_identity: "netd:11:/org/freedesktop/network1/link/_11".into(),
        };
        assert_eq!(
            client
                .stage_ethernet_transfer(7, "token-7", "eth0", &source, &target)
                .await,
            Err(ApiError::NotInstalled)
        );
        assert_eq!(
            client
                .finish_ethernet_transfer(7, "token-7", true)
                .await,
            Err(ApiError::NotInstalled)
        );
        assert!(proxy.calls().is_empty(), "no generic Execute fallback");
    }
}
