//! Regression tests for the M1 connect scenarios against a private D-Bus bus.
//!
//! Each test drives the real `org.niti.v1` objects over D-Bus with a controllable
//! agent and asserts on the signals a client observes.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::time::Duration;

use futures::{Stream, StreamExt};
use niti_core::{
    AgentClient, AgentClientConfig, ConnectionState, CredentialId, DaemonApi, OperationId, Profile,
    ProfileId, StateManager, SystemAgentProxy,
};
use niti_daemon::{
    authorization::Authorizer, connection::ConnectionApi, events::EventPublisher,
    profile::ProfileApi,
};
use zbus::{connection::Builder, object_server::SignalEmitter, zvariant::OwnedVariant};

const EVENT_TIMEOUT: Duration = Duration::from_secs(10);
const QUIET_TIMEOUT: Duration = Duration::from_millis(500);

type Dictionary = HashMap<String, OwnedVariant>;

struct BusGuard {
    child: std::process::Child,
    _dir: tempfile::TempDir,
}

impl Drop for BusGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start_private_bus() -> (zbus::Connection, BusGuard) {
    let dir = tempfile::tempdir().expect("create temp dir");
    let socket = dir.path().join("bus");
    let address = format!("unix:path={}", socket.display());

    let mut child = std::process::Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address", "--address"])
        .arg(&address)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("dbus-daemon starts");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read address from dbus-daemon");
    let bus_address = line.trim().to_string();

    let connection = Builder::address(bus_address.as_str())
        .build()
        .await
        .expect("connect to private bus");
    (connection, BusGuard { child, _dir: dir })
}

fn make_test_profile(id: &str) -> Profile {
    Profile {
        id: ProfileId::new(id.to_string()).unwrap(),
        name: id.to_string(),
        enabled: true,
        gateway: "vpn.example.com".to_string(),
        server_id: "vpn.example.com".to_string(),
        auth: "cert".to_string(),
        local_id: "user@example.com".to_string(),
        cert_id: CredentialId::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        ca_id: CredentialId::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        eap_id: String::new(),
        proposals_ike: "aes256-sha256-modp2048".to_string(),
        proposals_esp: "aes256-sha256".to_string(),
        mode: "full".to_string(),
        remote_ts: vec![],
        dns: vec![],
        dpd_delay: "30s".to_string(),
        always_on: false,
    }
}

struct AgentGate {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

/// Agent stub that records every call and can hold `vpn connect` open.
struct RecordingAgent {
    calls: std::sync::Mutex<Vec<(String, String, String)>>,
    gate: Option<AgentGate>,
    unavailable: bool,
}

impl RecordingAgent {
    fn plain() -> Arc<Self> {
        Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: None,
            unavailable: false,
        })
    }

    /// Agent whose every call fails with `service_unavailable`.
    fn unavailable() -> Arc<Self> {
        Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: None,
            unavailable: true,
        })
    }

    fn gated() -> (
        Arc<Self>,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
    ) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let agent = Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: Some(AgentGate {
                started: started.clone(),
                release: release.clone(),
            }),
            unavailable: false,
        });
        (agent, started, release)
    }

    fn calls_of(&self, group: &str, action: &str) -> Vec<(String, String, String)> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(g, a, _)| g == group && a == action)
            .cloned()
            .collect()
    }
}

#[async_trait::async_trait]
impl SystemAgentProxy for RecordingAgent {
    async fn execute(&self, group: &str, action: &str, payload: &str) -> niti_core::Result<String> {
        self.calls.lock().unwrap().push((
            group.to_string(),
            action.to_string(),
            payload.to_string(),
        ));

        if self.unavailable {
            return Err(niti_core::ApiError::ServiceUnavailable);
        }

        if let Some(gate) = &self.gate {
            if group == "vpn" && action == "connect" {
                gate.started.notify_one();
                gate.release.notified().await;
            }
        }

        Ok(r#"{"ok":true,"data":null}"#.to_string())
    }
}

struct Harness {
    connection: zbus::Connection,
    api: Arc<DaemonApi>,
    publisher: Arc<EventPublisher>,
    agent: Arc<RecordingAgent>,
    _state_dir: tempfile::TempDir,
    _bus: BusGuard,
}

impl Harness {
    async fn start(agent: Arc<RecordingAgent>) -> Self {
        Self::with_secrets(agent, None).await
    }

    async fn with_secrets(
        agent: Arc<RecordingAgent>,
        operations: Option<niti_daemon::other::secrets::Operations>,
    ) -> Self {
        let (connection, bus) = start_private_bus().await;
        let state_dir = tempfile::tempdir().unwrap();
        let state = Arc::new(
            StateManager::new(Some(state_dir.path().to_str().unwrap().to_string()))
                .await
                .unwrap(),
        );
        let api = Arc::new(DaemonApi::new(state));

        let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
        let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
        publisher.initialize().await.unwrap();

        let registry = niti_daemon::connection::Registry::new(operations.clone());
        connection.object_server().at(
            "/org/niti/v1",
            niti_daemon::other::SecretApi { authorizer: Authorizer::mock(true), operations },
        ).await.unwrap();
        let agent_client: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
            AgentClientConfig::default(),
            agent.clone(),
        ));

        connection
            .object_server()
            .at(
                "/org/niti/v1",
                ConnectionApi {
                    api: api.clone(),
                    agent: agent_client.clone(),
                    authorizer: Authorizer::mock(true),
                    milestone: "M1".to_string(),
                    publisher: publisher.clone(),
                    cancellation_registry: registry.clone(),
                },
            )
            .await
            .unwrap();
        connection
            .object_server()
            .at(
                "/org/niti/v1",
                ProfileApi {
                    api: api.clone(),
                    agent: agent_client,
                    authorizer: Authorizer::mock(true),
                    emitter,
                    publisher: publisher.clone(),
                    cancellation_registry: registry,
                },
            )
            .await
            .unwrap();
        connection.request_name("org.niti.v1").await.unwrap();

        Self {
            connection,
            api,
            publisher,
            agent,
            _state_dir: state_dir,
            _bus: bus,
        }
    }

    async fn connection_proxy(&self) -> zbus::Proxy<'static> {
        zbus::Proxy::new(
            &self.connection,
            "org.niti.v1",
            "/org/niti/v1",
            "org.niti.v1.Connection",
        )
        .await
        .unwrap()
    }

    async fn profile_proxy(&self) -> zbus::Proxy<'static> {
        zbus::Proxy::new(
            &self.connection,
            "org.niti.v1",
            "/org/niti/v1",
            "org.niti.v1.Profile",
        )
        .await
        .unwrap()
    }

    async fn save_profile(&self, id: &str) {
        self.api
            .save_profile(
                make_test_profile(id),
                Some(OperationId::from_string(format!("save-{id}"))),
            )
            .await
            .unwrap();
    }
}

fn dict_text(dict: &Dictionary, key: &str) -> String {
    let value: zbus::Str = dict
        .get(key)
        .unwrap_or_else(|| panic!("missing key {key}"))
        .clone()
        .try_into()
        .unwrap();
    value.to_string()
}

fn dict_text_opt(dict: &Dictionary, key: &str) -> Option<String> {
    dict.get(key).map(|_| dict_text(dict, key))
}

fn dict_bool(dict: &Dictionary, key: &str) -> bool {
    let value: bool = dict
        .get(key)
        .unwrap_or_else(|| panic!("missing key {key}"))
        .clone()
        .try_into()
        .unwrap();
    value
}

async fn next_state_event<S>(events: &mut S) -> Dictionary
where
    S: Stream<Item = zbus::Message> + Unpin,
{
    let message = tokio::time::timeout(EVENT_TIMEOUT, events.next())
        .await
        .expect("ConnectionStateChanged arrived within timeout")
        .expect("signal stream ended");
    message.body().deserialize().unwrap()
}

async fn expect_no_more_events<S>(events: &mut S)
where
    S: Stream<Item = zbus::Message> + Unpin,
{
    match tokio::time::timeout(QUIET_TIMEOUT, events.next()).await {
        Err(_) => {}
        Ok(Some(message)) => {
            let dict: Dictionary = message.body().deserialize().unwrap();
            panic!(
                "unexpected extra ConnectionStateChanged: state={:?} reason={:?}",
                dict_text_opt(&dict, "state"),
                dict_text_opt(&dict, "reason")
            );
        }
        Ok(None) => {}
    }
}

fn agent_payload_id(payload: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(payload).unwrap();
    value["id"].as_str().unwrap_or_default().to_string()
}

#[path = "connect_regression/credentials.rs"]
mod credentials;
#[path = "common/leaks.rs"]
mod leaks;

#[tokio::test]
async fn connect_link_reports_link_name_and_calls_agent_with_profile_id() {
    let harness = Harness::start(RecordingAgent::plain()).await;

    // Seed the link wlan0 bound to profile corp-vpn: start a connect, then take it
    // back to Disconnected so the link keeps its profile binding.
    harness.save_profile("corp-vpn").await;
    let seed_op = OperationId::from_string("seed-connect".to_string());
    harness
        .api
        .start_connect(
            "wlan0",
            &ProfileId::new("corp-vpn".to_string()).unwrap(),
            Some(seed_op.clone()),
        )
        .await
        .unwrap();
    assert!(harness.api.cancel_operation(&seed_op).await.unwrap());

    let link = harness.api.get_link("wlan0").await.unwrap();
    assert_eq!(link.state, ConnectionState::Disconnected);
    assert_eq!(link.profile_id.unwrap().as_str(), "corp-vpn");
    // Discard the seed events so only the ConnectLink lifecycle is observed.
    harness.publisher.publish_new().await.unwrap();

    let proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    let reply = proxy
        .call_method(
            "ConnectLink",
            &("wlan0".to_string(), "connect-link-op".to_string()),
        )
        .await
        .expect("ConnectLink succeeds");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert_eq!(dict_text(&result, "operation_id"), "connect-link-op");

    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let state = dict_text(&event, "state");
        collected.push(event);
        if state == "Connected" {
            break;
        }
    }

    for event in &collected {
        assert_eq!(
            dict_text(event, "link_name"),
            "wlan0",
            "every ConnectionStateChanged for a link connect must carry the link name"
        );
        assert_eq!(
            dict_text_opt(event, "profile_id").as_deref(),
            Some("corp-vpn")
        );
    }

    let states: Vec<String> = collected.iter().map(|e| dict_text(e, "state")).collect();
    assert_eq!(
        states,
        vec![
            "Validating",
            "PreparingCredentials",
            "StartingProvider",
            "Connecting",
            "ApplyingNetworkPolicy",
            "Connected",
        ]
    );

    let connects = harness.agent.calls_of("vpn", "connect");
    assert_eq!(connects.len(), 1, "agent connect must run exactly once");
    assert_eq!(
        agent_payload_id(&connects[0].2),
        "corp-vpn",
        "agent connect must receive the profile id, not the link name"
    );
}

#[tokio::test]
async fn repeated_connect_profile_with_same_operation_id_runs_one_lifecycle() {
    let harness = Harness::start(RecordingAgent::plain()).await;
    harness.save_profile("corp-vpn-dup").await;

    let proxy = harness.profile_proxy().await;
    let mut events = Box::pin(
        harness
            .connection_proxy()
            .await
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-dup".to_string(), "dup-op".to_string()),
        )
        .await
        .expect("first ConnectProfile succeeds");

    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let state = dict_text(&event, "state");
        collected.push(event);
        if state == "Connecting" {
            break;
        }
    }

    // Replay of the same operation while the first lifecycle is still running.
    let reply = proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-dup".to_string(), "dup-op".to_string()),
        )
        .await
        .expect("replayed ConnectProfile is idempotent");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert_eq!(dict_text(&result, "operation_id"), "dup-op");

    assert_eq!(
        harness.agent.calls_of("vpn", "connect").len(),
        1,
        "replay must not start a second connect"
    );

    loop {
        let event = next_state_event(&mut events).await;
        let state = dict_text(&event, "state");
        collected.push(event);
        if state == "Connected" {
            break;
        }
    }

    expect_no_more_events(&mut events).await;

    let states: Vec<String> = collected.iter().map(|e| dict_text(e, "state")).collect();
    assert_eq!(
        states,
        vec![
            "Validating",
            "PreparingCredentials",
            "StartingProvider",
            "Connecting",
            "ApplyingNetworkPolicy",
            "Connected",
        ],
        "the replay must not emit a second lifecycle"
    );
    assert!(
        collected
            .iter()
            .all(|e| dict_text_opt(e, "reason").is_none()),
        "the replay must not fail the running operation"
    );
    assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 1);
}

#[tokio::test]
async fn cancel_during_blocked_agent_connect_disconnects_by_profile_id_once() {
    let (agent, connect_started, release_connect) = RecordingAgent::gated();
    let harness = Harness::start(agent).await;
    harness.save_profile("corp-vpn-cancel").await;

    let profile_proxy = harness.profile_proxy().await;
    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-cancel".to_string(), "blocked-op".to_string()),
        )
        .await
        .expect("ConnectProfile starts the lifecycle");

    tokio::time::timeout(EVENT_TIMEOUT, connect_started.notified())
        .await
        .expect("agent connect was reached");

    let reply = connection_proxy
        .call_method("CancelOperation", &("blocked-op".to_string(),))
        .await
        .expect("CancelOperation succeeds");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert!(dict_bool(&result, "accepted"));

    release_connect.notify_one();

    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let finished = dict_text(&event, "state") == "Disconnected";
        collected.push(event);
        if finished {
            break;
        }
    }
    expect_no_more_events(&mut events).await;

    let cancelled: Vec<_> = collected
        .iter()
        .filter(|e| {
            dict_text(e, "state") == "Disconnected"
                && dict_text_opt(e, "reason").as_deref() == Some("cancelled")
        })
        .collect();
    assert_eq!(cancelled.len(), 1, "exactly one cancelled event expected");
    assert_eq!(dict_text(cancelled[0], "profile_id"), "corp-vpn-cancel");

    let disconnects = harness.agent.calls_of("vpn", "disconnect");
    assert_eq!(
        disconnects.len(),
        1,
        "agent disconnect must run exactly once"
    );
    assert_eq!(
        agent_payload_id(&disconnects[0].2),
        "corp-vpn-cancel",
        "cancel must disconnect by profile id"
    );

    assert_eq!(
        harness.agent.calls_of("vpn", "connect").len(),
        1,
        "the released connect must not start another connect"
    );
    assert!(
        collected
            .iter()
            .all(|e| dict_text_opt(e, "reason").as_deref() != Some("failed")),
        "cancelling a blocked connect must not report failure"
    );
}

/// Same cancellation contract through `ConnectLink`, where the link name (`wlan0`)
/// differs from the profile id (`corp-vpn-cancel-link`) the agent must receive.
#[tokio::test]
async fn cancel_link_during_blocked_agent_connect_disconnects_by_profile_id_once() {
    let (agent, connect_started, release_connect) = RecordingAgent::gated();
    let harness = Harness::start(agent).await;
    harness.save_profile("corp-vpn-cancel-link").await;

    let seed_op = OperationId::from_string("seed-cancel-link".to_string());
    harness
        .api
        .start_connect(
            "wlan0",
            &ProfileId::new("corp-vpn-cancel-link".to_string()).unwrap(),
            Some(seed_op.clone()),
        )
        .await
        .unwrap();
    assert!(harness.api.cancel_operation(&seed_op).await.unwrap());
    harness.publisher.publish_new().await.unwrap();

    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    connection_proxy
        .call_method(
            "ConnectLink",
            &("wlan0".to_string(), "blocked-link-op".to_string()),
        )
        .await
        .expect("ConnectLink starts the lifecycle");

    tokio::time::timeout(EVENT_TIMEOUT, connect_started.notified())
        .await
        .expect("agent connect was reached");

    let reply = connection_proxy
        .call_method("CancelOperation", &("blocked-link-op".to_string(),))
        .await
        .expect("CancelOperation succeeds");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert!(dict_bool(&result, "accepted"));

    release_connect.notify_one();

    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let finished = dict_text(&event, "state") == "Disconnected";
        collected.push(event);
        if finished {
            break;
        }
    }
    expect_no_more_events(&mut events).await;

    let cancelled: Vec<_> = collected
        .iter()
        .filter(|e| {
            dict_text(e, "state") == "Disconnected"
                && dict_text_opt(e, "reason").as_deref() == Some("cancelled")
        })
        .collect();
    assert_eq!(cancelled.len(), 1, "exactly one cancelled event expected");
    assert_eq!(dict_text(cancelled[0], "link_name"), "wlan0");
    assert_eq!(
        dict_text(cancelled[0], "profile_id"),
        "corp-vpn-cancel-link"
    );

    let disconnects = harness.agent.calls_of("vpn", "disconnect");
    assert_eq!(
        disconnects.len(),
        1,
        "agent disconnect must run exactly once"
    );
    assert_eq!(
        agent_payload_id(&disconnects[0].2),
        "corp-vpn-cancel-link",
        "cancel must disconnect by profile id, not by link name"
    );

    assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 1);
    assert!(
        collected
            .iter()
            .all(|e| dict_text_opt(e, "reason").as_deref() != Some("failed")),
        "cancelling a blocked connect must not report failure"
    );
}

/// PUBLIC_API §7.1: `Disconnect*` on an already `Disconnected` target is `ok`
/// without an operation and without touching the agent, so an unavailable
/// agent must not turn the no-op into `ServiceUnavailable`.
#[tokio::test]
async fn disconnect_on_disconnected_is_ok_without_agent_call() {
    let harness = Harness::start(RecordingAgent::unavailable()).await;
    harness.save_profile("corp-vpn-noop").await;
    harness.save_profile("corp-vpn-noop-target").await;

    // Link route: `wlan0` bound to `corp-vpn-noop`, already Disconnected.
    let seed_op = OperationId::from_string("seed-noop".to_string());
    harness
        .api
        .start_connect(
            "wlan0",
            &ProfileId::new("corp-vpn-noop".to_string()).unwrap(),
            Some(seed_op.clone()),
        )
        .await
        .unwrap();
    assert!(harness.api.cancel_operation(&seed_op).await.unwrap());

    // Profile route resolves the link by profile id, so its target link carries that name.
    let seed_op = OperationId::from_string("seed-noop-target".to_string());
    harness
        .api
        .start_connect(
            "corp-vpn-noop-target",
            &ProfileId::new("corp-vpn-noop-target".to_string()).unwrap(),
            Some(seed_op.clone()),
        )
        .await
        .unwrap();
    assert!(harness.api.cancel_operation(&seed_op).await.unwrap());

    harness.publisher.publish_new().await.unwrap();

    let link = harness.api.get_link("wlan0").await.unwrap();
    assert_eq!(link.state, ConnectionState::Disconnected);
    assert_eq!(link.profile_id.unwrap().as_str(), "corp-vpn-noop");
    let link = harness.api.get_link("corp-vpn-noop-target").await.unwrap();
    assert_eq!(link.state, ConnectionState::Disconnected);
    assert_eq!(link.profile_id.unwrap().as_str(), "corp-vpn-noop-target");

    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );

    let reply = connection_proxy
        .call_method(
            "DisconnectLink",
            &("wlan0".to_string(), "noop-link-op".to_string()),
        )
        .await
        .expect("DisconnectLink on Disconnected is ok");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert_eq!(dict_text(&result, "operation_id"), "noop-link-op");

    let profile_proxy = harness.profile_proxy().await;
    let reply = profile_proxy
        .call_method(
            "DisconnectProfile",
            &(
                "corp-vpn-noop-target".to_string(),
                "noop-profile-op".to_string(),
            ),
        )
        .await
        .expect("DisconnectProfile on Disconnected is ok");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert_eq!(dict_text(&result, "operation_id"), "noop-profile-op");

    expect_no_more_events(&mut events).await;

    assert!(
        harness.agent.calls_of("vpn", "disconnect").is_empty(),
        "a no-op disconnect must not call the agent"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::Disconnected
    );
}
