//! Regression tests for the M1 connect scenarios against a private D-Bus bus.
//!
//! Each test drives the real `org.niti.v1` objects over D-Bus with a controllable
//! agent and asserts on the signals a client observes.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::time::Duration;

use futures::{FutureExt, Stream, StreamExt};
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
    action: &'static str,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    skip_first: bool,
    only_profile: Option<String>,
}

/// Agent stub that records every call and can hold `vpn connect` open.
struct RecordingAgent {
    calls: std::sync::Mutex<Vec<(String, String, String)>>,
    gate: Option<AgentGate>,
    unavailable: bool,
    connect_reply: std::sync::Mutex<Option<String>>,
    connect_transport_error: bool,
}

fn helper_error_reply(code: &str) -> String {
    serde_json::json!({"ok": false, "error": code, "detail": "fixture"}).to_string()
}

impl RecordingAgent {
    fn plain() -> Arc<Self> {
        Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: None,
            unavailable: false,
            connect_reply: std::sync::Mutex::new(None),
            connect_transport_error: false,
        })
    }

    /// Agent whose replies are the serialized helper error `service_unavailable`.
    fn unavailable() -> Arc<Self> {
        Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: None,
            unavailable: true,
            connect_reply: std::sync::Mutex::new(None),
            connect_transport_error: false,
        })
    }

    /// Agent whose `vpn connect` fails at the transport boundary after the call is recorded.
    fn transport_failing_connect() -> Arc<Self> {
        Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: None,
            unavailable: false,
            connect_reply: std::sync::Mutex::new(None),
            connect_transport_error: true,
        })
    }

    fn failing_connect_code(code: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: None,
            unavailable: false,
            connect_reply: std::sync::Mutex::new(Some(helper_error_reply(code))),
            connect_transport_error: false,
        })
    }

    fn clear_connect_reply(&self) {
        *self.connect_reply.lock().unwrap() = None;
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
                action: "connect",
                started: started.clone(),
                release: release.clone(),
                skip_first: false,
                only_profile: None,
            }),
            unavailable: false,
            connect_reply: std::sync::Mutex::new(None),
            connect_transport_error: false,
        });
        (agent, started, release)
    }

    fn gated_profile(profile_id: &str) -> (
        Arc<Self>,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
    ) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let agent = Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: Some(AgentGate {
                action: "connect",
                started: started.clone(),
                release: release.clone(),
                skip_first: false,
                only_profile: Some(profile_id.to_string()),
            }),
            unavailable: false,
            connect_reply: std::sync::Mutex::new(None),
            connect_transport_error: false,
        });
        (agent, started, release)
    }

    fn gated_after_first_connect() -> (
        Arc<Self>,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
    ) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let agent = Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: Some(AgentGate {
                action: "connect",
                started: started.clone(),
                release: release.clone(),
                skip_first: true,
                only_profile: None,
            }),
            unavailable: false,
            connect_reply: std::sync::Mutex::new(None),
            connect_transport_error: false,
        });
        (agent, started, release)
    }

    fn gated_save(profile_id: &str) -> (
        Arc<Self>,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
    ) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let agent = Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            gate: Some(AgentGate {
                action: "save",
                started: started.clone(),
                release: release.clone(),
                skip_first: false,
                only_profile: Some(profile_id.to_string()),
            }),
            unavailable: false,
            connect_reply: std::sync::Mutex::new(None),
            connect_transport_error: false,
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

        if self.connect_transport_error && group == "vpn" && action == "connect" {
            return Err(niti_core::ApiError::ServiceUnavailable);
        }

        if self.unavailable {
            return Ok(helper_error_reply("service_unavailable"));
        }

        if group == "vpn" && action == "connect" {
            if let Some(reply) = self.connect_reply.lock().unwrap().clone() {
                return Ok(reply);
            }
        }

        if let Some(gate) = &self.gate {
            if group == "vpn" && action == gate.action {
                let matched = gate
                    .only_profile
                    .as_deref()
                    .map_or(true, |id| agent_payload_id(payload) == id);
                let seen = self
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(g, a, _)| g == "vpn" && a.as_str() == gate.action)
                    .count();
                if matched && (!gate.skip_first || seen > 1) {
                    gate.started.notify_one();
                    gate.release.notified().await;
                }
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
    registry: niti_daemon::connection::Registry,
    state_dir: tempfile::TempDir,
    _bus: BusGuard,
}

impl Harness {
    async fn start(agent: Arc<RecordingAgent>) -> Self {
        Self::with_secrets(agent, None).await
    }

    async fn start_with_domains(
        agent: Arc<RecordingAgent>,
        domains: &[(&str, &str)],
    ) -> Self {
        Self::start_with(agent, None, tempfile::tempdir().unwrap(), domains).await
    }

    async fn with_secrets(
        agent: Arc<RecordingAgent>,
        operations: Option<niti_daemon::other::secrets::Operations>,
    ) -> Self {
        Self::start_with(agent, operations, tempfile::tempdir().unwrap(), &[]).await
    }

    async fn start_with(
        agent: Arc<RecordingAgent>,
        operations: Option<niti_daemon::other::secrets::Operations>,
        state_dir: tempfile::TempDir,
        domains: &[(&str, &str)],
    ) -> Self {
        let (connection, bus) = start_private_bus().await;
        let state = Arc::new(
            if domains.is_empty() {
                StateManager::new(Some(state_dir.path().to_str().unwrap().to_string()))
                    .await
                    .unwrap()
            } else {
                StateManager::new_with_vpn_domains(
                    state_dir.path().to_str().unwrap().to_string(),
                    domains,
                )
                .await
                .unwrap()
            },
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
                    cancellation_registry: registry.clone(),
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
            registry,
            state_dir,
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

    async fn bind_link(&self, id: &ProfileId) {
        let seed = OperationId::from_string("seed-connect".to_string());
        self.api
            .start_connect("wlan0", id, Some(seed.clone()))
            .await
            .unwrap();
        assert!(self.api.cancel_operation(&seed).await.unwrap());
        self.publisher.publish_new().await.unwrap();
    }

    async fn restart_with(self, agent: Arc<RecordingAgent>, domains: &[(&str, &str)]) -> Self {
        let Harness {
            connection,
            api,
            publisher,
            agent: old_agent,
            registry,
            state_dir,
            _bus,
        } = self;
        connection.close().await.unwrap();
        drop(registry);
        drop(publisher);
        drop(api);
        drop(old_agent);
        drop(_bus);
        Self::start_with(agent, None, state_dir, domains).await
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

async fn wait_lifecycle_complete(harness: &Harness, operation: &str) {
    let operation = OperationId::from_string(operation.to_string());
    tokio::time::timeout(
        EVENT_TIMEOUT,
        harness.registry.wait_lifecycle_complete(&operation),
    )
    .await
    .expect("connection lifecycle reached completion");
}

fn operation_row(harness: &Harness, operation: &str) -> (String, Option<String>, serde_json::Value) {
    let db = rusqlite::Connection::open(harness.state_dir.path().join("state.sqlite3")).unwrap();
    let (status, error, payload): (String, Option<String>, String) = db
        .query_row(
            "SELECT status, error, payload FROM operations WHERE id = ?",
            [operation],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    (status, error, serde_json::from_str(&payload).unwrap())
}

fn connection_row(harness: &Harness, link: &str) -> (String, Option<String>, Option<String>) {
    let db = rusqlite::Connection::open(harness.state_dir.path().join("state.sqlite3")).unwrap();
    db.query_row(
        "SELECT state, reason, error FROM connection_states WHERE link_name = ?",
        [link],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .unwrap()
}

async fn expect_no_more_events_after_barrier<S>(
    events: &mut S,
    connection: &zbus::Proxy<'_>,
    link: &str,
) where
    S: Stream<Item = zbus::Message> + Unpin,
{
    let _: String = connection
        .call("GetConnectionState", &(link.to_string(),))
        .await
        .unwrap();
    if let Some(Some(message)) = events.next().now_or_never() {
        let dict: Dictionary = message.body().deserialize().unwrap();
        panic!(
            "unexpected extra ConnectionStateChanged: state={:?} reason={:?}",
            dict_text_opt(&dict, "state"),
            dict_text_opt(&dict, "reason")
        );
    }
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

fn agent_payload_id(payload: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(payload).unwrap();
    value["id"].as_str().unwrap_or_default().to_string()
}

#[path = "connect_regression/credentials.rs"]
mod credentials;
#[path = "connect_regression/domain.rs"]
mod domain;
#[path = "connect_regression/profile_mutation.rs"]
mod profile_mutation;
#[path = "common/leaks.rs"]
mod leaks;

#[tokio::test]
async fn connect_link_reports_link_name_and_calls_agent_with_profile_id() {
    let harness = Harness::start(RecordingAgent::plain()).await;

    // Seed the link wlan0 bound to profile corp-vpn: start a connect, then take it
    // back to Disconnected so the link keeps its profile binding.
    harness.save_profile("corp-vpn").await;
    harness
        .bind_link(&ProfileId::new("corp-vpn".to_string()).unwrap())
        .await;

    let link = harness.api.get_link("wlan0").await.unwrap();
    assert_eq!(link.state, ConnectionState::Disconnected);
    assert_eq!(link.profile_id.unwrap().as_str(), "corp-vpn");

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
    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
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

    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-dup").await;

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
async fn cancel_during_blocked_agent_connect_retains_unresolved_vpn() {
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

    profile_proxy
        .call_method(
            "ConnectProfile",
            &("corp-vpn-cancel".to_string(), "blocked-op".to_string()),
        )
        .await
        .expect("same-token replay remains idempotent");
    assert!(
        profile_proxy
            .call_method(
                "ConnectProfile",
                &("corp-vpn-cancel".to_string(), "blocked-op-fresh".to_string()),
            )
            .await
            .is_err(),
        "unresolved cleanup must exclude a fresh connect"
    );

    release_connect.notify_one();
    wait_lifecycle_complete(&harness, "blocked-op").await;
    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let finished = dict_text(&event, "state") == "StartingProvider";
        collected.push(event);
        if finished {
            break;
        }
    }
    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-cancel").await;

    assert!(
        collected.iter().all(|event| {
            dict_text(event, "state") != "Disconnected"
                && dict_text_opt(event, "reason").is_none()
        }),
        "late success must not publish a false terminal event"
    );
    assert!(
        harness.agent.calls_of("vpn", "disconnect").is_empty(),
        "cancellation has no ownership proof for name-only disconnect"
    );
    assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 1);
    assert_eq!(
        harness.api.get_connection_state("corp-vpn-cancel").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, payload) = operation_row(&harness, "blocked-op");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(payload["cancellation"], "requested");
}

#[tokio::test]
async fn failed_agent_connect_retains_vpn_exclusion_without_name_cleanup() {
    let harness = Harness::start(RecordingAgent::unavailable()).await;
    harness.save_profile("corp-vpn-failed-connect").await;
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
            &(
                "corp-vpn-failed-connect".to_string(),
                "failed-connect-op".to_string(),
            ),
        )
        .await
        .expect("ConnectProfile starts the lifecycle");
    wait_lifecycle_complete(&harness, "failed-connect-op").await;
    loop {
        let event = next_state_event(&mut events).await;
        assert_ne!(dict_text(&event, "state"), "Disconnected");
        if dict_text(&event, "state") == "StartingProvider" {
            break;
        }
    }
    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-failed-connect").await;

    assert_eq!(
        harness
            .api
            .get_connection_state("corp-vpn-failed-connect")
            .await
            .unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, payload) = operation_row(&harness, "failed-connect-op");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(
        connection_row(&harness, "corp-vpn-failed-connect").0,
        "StartingProvider"
    );
    assert!(harness.agent.calls_of("vpn", "disconnect").is_empty());
    assert!(
        profile_proxy
            .call_method(
                "ConnectProfile",
                &(
                    "corp-vpn-failed-connect".to_string(),
                    "failed-connect-fresh".to_string(),
                ),
            )
            .await
            .is_err(),
        "a failed dispatch reply must not release the operation"
    );
    let reply = connection_proxy
        .call_method("CancelOperation", &("failed-connect-op".to_string(),))
        .await
        .expect("the unresolved operation remains cancellable");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert!(dict_bool(&result, "accepted"));
    let (status, error, payload) = operation_row(&harness, "failed-connect-op");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["cancellation"], "requested");
    expect_no_more_events_after_barrier(
        &mut events,
        &connection_proxy,
        "corp-vpn-failed-connect",
    )
    .await;
}

#[tokio::test]
async fn proven_pre_initiation_agent_failure_terminates_without_cleanup() {
    for (helper_code, code) in [
        ("not_found", "org.niti.error.NotFound"),
        ("not_installed", "org.niti.error.NotInstalled"),
        ("conflict", "org.niti.error.Conflict"),
    ] {
        let harness = Harness::start(RecordingAgent::failing_connect_code(helper_code)).await;
        harness.save_profile("corp-vpn-preinit").await;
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
                &("corp-vpn-preinit".to_string(), "preinit-op".to_string()),
            )
            .await
            .expect("ConnectProfile starts the lifecycle");
        wait_lifecycle_complete(&harness, "preinit-op").await;

        let mut terminal = None;
        for _ in 0..4 {
            let event = next_state_event(&mut events).await;
            if dict_text(&event, "state") == "Disconnected" {
                terminal = Some(event);
                break;
            }
        }
        let terminal = terminal.expect("proven pre-initiation failure must terminate");
        assert_eq!(dict_text_opt(&terminal, "reason").as_deref(), Some("failed"));
        assert_eq!(dict_text_opt(&terminal, "error").as_deref(), Some(code));
        assert!(
            harness.agent.calls_of("vpn", "disconnect").is_empty(),
            "proven non-initiation must not issue name-only cleanup"
        );
        assert_eq!(
            harness.api.get_connection_state("corp-vpn-preinit").await.unwrap(),
            ConnectionState::Disconnected
        );
        expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-preinit").await;
        let (status, error, _) = operation_row(&harness, "preinit-op");
        assert_eq!(status, "completed");
        assert_eq!(error.as_deref(), Some("failed"));
        let (state, reason, error) = connection_row(&harness, "corp-vpn-preinit");
        assert_eq!(state, "Disconnected");
        assert_eq!(reason.as_deref(), Some("failed"));
        assert_eq!(error.as_deref(), Some(code));

        harness.agent.clear_connect_reply();
        profile_proxy
            .call_method(
                "ConnectProfile",
                &("corp-vpn-preinit".to_string(), "preinit-retry".to_string()),
            )
            .await
            .expect("proven terminal failure allows a fresh connect");
        wait_lifecycle_complete(&harness, "preinit-retry").await;
        assert_eq!(
            harness.api.get_connection_state("corp-vpn-preinit").await.unwrap(),
            ConnectionState::Connected
        );
    }
}

#[tokio::test]
async fn cancel_link_during_blocked_agent_connect_retains_unresolved_vpn() {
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

    connection_proxy
        .call_method(
            "ConnectLink",
            &("wlan0".to_string(), "blocked-link-op".to_string()),
        )
        .await
        .expect("same-token replay remains idempotent");
    assert!(
        connection_proxy
            .call_method(
                "ConnectLink",
                &("wlan0".to_string(), "blocked-link-op-fresh".to_string()),
            )
            .await
            .is_err(),
        "unresolved cleanup must exclude a fresh connect"
    );

    release_connect.notify_one();
    wait_lifecycle_complete(&harness, "blocked-link-op").await;
    let mut collected = Vec::new();
    loop {
        let event = next_state_event(&mut events).await;
        let finished = dict_text(&event, "state") == "StartingProvider";
        collected.push(event);
        if finished {
            break;
        }
    }
    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "wlan0").await;
    assert!(
        collected.iter().all(|event| {
            dict_text(event, "state") != "Disconnected"
                && dict_text_opt(event, "reason").is_none()
        }),
        "late success must not publish a false terminal event"
    );
    assert!(
        collected.iter().all(|event| dict_text(event, "link_name") == "wlan0"),
        "link cancellation must retain the link identity"
    );
    assert!(
        harness.agent.calls_of("vpn", "disconnect").is_empty(),
        "link cancellation must not disconnect by profile or link name"
    );
    assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 1);
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );
    let (status, error, payload) = operation_row(&harness, "blocked-link-op");
    assert_eq!(status, "running");
    assert_eq!(error.as_deref(), Some("cleanup_pending"));
    assert_eq!(payload["dispatch"], "possibly_dispatched");
    assert_eq!(payload["cancellation"], "requested");
}

#[tokio::test]
async fn replayed_disconnect_token_does_not_drop_fresh_connect_target() {
    let (agent, connect_started, release_connect) = RecordingAgent::gated_after_first_connect();
    let harness = Harness::start(agent).await;
    harness.save_profile("corp-vpn-order").await;
    harness
        .bind_link(&ProfileId::new("corp-vpn-order".to_string()).unwrap())
        .await;
    let connection_proxy = harness.connection_proxy().await;

    connection_proxy
        .call_method("ConnectLink", &("wlan0".to_string(), "old-connect".to_string()))
        .await
        .expect("first connect starts");
    wait_lifecycle_complete(&harness, "old-connect").await;
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::Connected
    );

    connection_proxy
        .call_method("DisconnectLink", &("wlan0".to_string(), "replayed-disconnect".to_string()))
        .await
        .expect("disconnect completes");
    assert_eq!(harness.agent.calls_of("vpn", "disconnect").len(), 1);

    connection_proxy
        .call_method("ConnectLink", &("wlan0".to_string(), "fresh-connect".to_string()))
        .await
        .expect("fresh connect starts");
    tokio::time::timeout(EVENT_TIMEOUT, connect_started.notified())
        .await
        .expect("fresh connect reached the gated agent");
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::StartingProvider
    );

    let reply = connection_proxy
        .call_method(
            "DisconnectLink",
            &("wlan0".to_string(), "replayed-disconnect".to_string()),
        )
        .await
        .expect("old disconnect token is an idempotent replay");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert_eq!(dict_text(&result, "operation_id"), "replayed-disconnect");
    assert_eq!(
        harness.agent.calls_of("vpn", "disconnect").len(),
        1,
        "replayed disconnect must not call the agent again"
    );

    release_connect.notify_one();
    wait_lifecycle_complete(&harness, "fresh-connect").await;
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::Connected,
        "a delayed same-token disconnect must not remove the fresh target"
    );
    assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 2);
}

#[tokio::test]
async fn replayed_profile_disconnect_after_reconnect_skips_agent_and_keeps_connect() {
    let harness = Harness::start(RecordingAgent::plain()).await;
    harness.save_profile("corp-vpn-profile-order").await;
    let profile_proxy = harness.profile_proxy().await;

    profile_proxy
        .call_method(
            "ConnectProfile",
            &(
                "corp-vpn-profile-order".to_string(),
                "profile-connect-one".to_string(),
            ),
        )
        .await
        .expect("first profile connect starts");
    wait_lifecycle_complete(&harness, "profile-connect-one").await;
    assert_eq!(
        harness.api.get_connection_state("corp-vpn-profile-order").await.unwrap(),
        ConnectionState::Connected
    );

    profile_proxy
        .call_method(
            "DisconnectProfile",
            &(
                "corp-vpn-profile-order".to_string(),
                "profile-disconnect".to_string(),
            ),
        )
        .await
        .expect("profile disconnect completes");
    assert_eq!(harness.agent.calls_of("vpn", "disconnect").len(), 1);

    profile_proxy
        .call_method(
            "ConnectProfile",
            &(
                "corp-vpn-profile-order".to_string(),
                "profile-connect-two".to_string(),
            ),
        )
        .await
        .expect("reconnect starts");
    wait_lifecycle_complete(&harness, "profile-connect-two").await;
    assert_eq!(
        harness.api.get_connection_state("corp-vpn-profile-order").await.unwrap(),
        ConnectionState::Connected
    );

    let reply = profile_proxy
        .call_method(
            "DisconnectProfile",
            &(
                "corp-vpn-profile-order".to_string(),
                "profile-disconnect".to_string(),
            ),
        )
        .await
        .expect("completed disconnect token replays idempotently after reconnect");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert_eq!(dict_text(&result, "operation_id"), "profile-disconnect");
    assert_eq!(
        harness.agent.calls_of("vpn", "disconnect").len(),
        1,
        "replayed profile disconnect must not call the agent again"
    );
    assert_eq!(
        harness.api.get_connection_state("corp-vpn-profile-order").await.unwrap(),
        ConnectionState::Connected,
        "replayed disconnect must not disturb the successful reconnect"
    );

    let connection_proxy = harness.connection_proxy().await;
    let mut events = Box::pin(
        connection_proxy
            .receive_signal("ConnectionStateChanged")
            .await
            .unwrap(),
    );
    let reply = connection_proxy
        .call_method("CancelOperation", &("profile-connect-one".to_string(),))
        .await
        .expect("late cancellation of the first connect returns a decision");
    let result: Dictionary = reply.body().deserialize().unwrap();
    assert!(!dict_bool(&result, "accepted"));
    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "corp-vpn-profile-order").await;
    assert_eq!(
        harness.api.get_connection_state("corp-vpn-profile-order").await.unwrap(),
        ConnectionState::Connected
    );
    assert_eq!(harness.agent.calls_of("vpn", "disconnect").len(), 1);
    assert_eq!(harness.agent.calls_of("vpn", "connect").len(), 2);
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

    expect_no_more_events_after_barrier(&mut events, &connection_proxy, "wlan0").await;
    assert!(
        harness.agent.calls_of("vpn", "disconnect").is_empty(),
        "a no-op disconnect must not call the agent"
    );
    assert_eq!(
        harness.api.get_connection_state("wlan0").await.unwrap(),
        ConnectionState::Disconnected
    );
}
