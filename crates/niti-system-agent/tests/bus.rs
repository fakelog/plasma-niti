//! End-to-end tests over a private bus. Cases that use host files or run
//! the host trust provider are outside the standard test run.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use niti_core::{
    AgentClient, AgentClientConfig, ApiError, SystemAgentBusProxy, SystemAgentClient,
    SystemAgentProxy,
};

struct PrivateBus {
    child: Child,
    address: String,
    dir: PathBuf,
}

impl PrivateBus {
    fn start(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "niti-agent-test-{tag}-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let socket = dir.join("bus");
        let address = format!("unix:path={}", socket.display());
        let child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address", "--address"])
            .arg(&address)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon starts");

        let started = Instant::now();
        while !socket.exists() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "dbus-daemon did not create {}",
                socket.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Self {
            child,
            address,
            dir,
        }
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn connect(address: &str) -> zbus::Connection {
    zbus::connection::Builder::address(address)
        .build()
        .await
        .expect("connect")
}

/// Serve the agent in-process on `connection` for `daemon_uid`.
async fn serve(connection: &zbus::Connection, daemon_uid: u32) {
    connection
        .request_name(niti_system_agent::WELL_KNOWN_NAME)
        .await
        .expect("name");
    connection
        .object_server()
        .at(
            niti_system_agent::OBJECT_PATH,
            niti_system_agent::SystemAgentService::new(daemon_uid),
        )
        .await
        .expect("serve");
}

async fn execute_raw(
    connection: &zbus::Connection,
    group: &str,
    action: &str,
    payload: &str,
) -> Value {
    let proxy = SystemAgentBusProxy::new(connection).await.expect("proxy");
    let reply = SystemAgentProxy::execute(&proxy, group, action, payload)
        .await
        .expect("reply");
    serde_json::from_str(&reply).expect("reply is JSON")
}

fn current_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// A UID nobody in this test runs as.
fn other_uid() -> u32 {
    current_uid().wrapping_add(1)
}

#[tokio::test]
async fn mismatched_uid_is_denied_on_a_read_only_request() {
    let bus = PrivateBus::start("mismatch");
    let server = connect(&bus.address).await;
    serve(&server, other_uid()).await;

    let client = connect(&bus.address).await;
    let reply = execute_raw(&client, "vpn-read", "list", "{}").await;

    assert_eq!(reply["ok"], Value::Bool(false));
    assert!(
        reply.get("data").is_none(),
        "denied reply leaks data: {reply}"
    );
    assert_eq!(reply["detail"], "Unauthorized");
}

#[tokio::test]
#[ignore = "reads the host swanctl profile directory"]
async fn matching_uid_can_run_a_read_only_request() {
    let bus = PrivateBus::start("match");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let client = connect(&bus.address).await;
    let reply = execute_raw(&client, "vpn-read", "list", "{}").await;

    assert_eq!(reply["ok"], Value::Bool(true), "reply: {reply}");
    assert!(
        reply["data"]["profiles"].is_array(),
        "helper list reply expected: {reply}"
    );
}

#[tokio::test]
async fn matching_uid_cannot_use_a_write_action_through_the_read_group() {
    let bus = PrivateBus::start("readonly");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let client = connect(&bus.address).await;
    let reply = execute_raw(&client, "vpn-read", "delete", r#"{"id":"corp"}"#).await;

    assert_eq!(reply["ok"], Value::Bool(false));
    assert_eq!(reply["error"], "invalid_request");
}

#[tokio::test]
async fn invalid_json_payload_is_reported_as_invalid_request() {
    let bus = PrivateBus::start("json");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let client = connect(&bus.address).await;
    let reply = execute_raw(&client, "vpn-read", "list", "{not json").await;

    assert_eq!(reply["ok"], Value::Bool(false));
    assert_eq!(reply["error"], "invalid_request");
    assert!(
        !reply.to_string().contains("not json"),
        "payload echoed back: {reply}"
    );
}

#[tokio::test]
async fn secret_fields_are_refused_before_any_handler_runs() {
    let bus = PrivateBus::start("secret");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let client = connect(&bus.address).await;
    let reply = execute_raw(
        &client,
        "vpn",
        "save",
        r#"{"id":"corp","eap_secret":"hunter2"}"#,
    )
    .await;

    assert_eq!(reply["ok"], Value::Bool(false));
    assert_eq!(reply["error"], "invalid_arg");
    assert!(!reply.to_string().contains("hunter2"), "reply: {reply}");
}

#[tokio::test]
#[ignore = "reads the host certificate directories and runs the host trust provider"]
async fn matching_uid_can_read_certificates_and_trust() {
    let bus = PrivateBus::start("reads");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let client = connect(&bus.address).await;

    let cert = execute_raw(&client, "cert-read", "list", "{}").await;
    assert_eq!(cert["ok"], Value::Bool(true), "cert-read reply: {cert}");
    assert!(cert["data"]["personal"].is_array(), "reply: {cert}");
    assert!(cert["data"]["ca"].is_array(), "reply: {cert}");

    let trust = execute_raw(&client, "trust-read", "list", "{}").await;
    assert_ne!(
        trust["error"], "invalid_request",
        "trust-read must reach the helper handler: {trust}"
    );
}

#[tokio::test]
async fn credential_and_trust_writes_are_refused_for_the_daemon_uid() {
    let bus = PrivateBus::start("writes");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let client = connect(&bus.address).await;

    for (group, action, payload) in [
        ("cert", "list", "{}"),
        ("cert", "import", r#"{"filename":"c.p12"}"#),
        ("trust", "list", "{}"),
        ("trust", "add", r#"{"id":"anchor"}"#),
        ("trust-dispatch", "trust_dispatch", "{}"),
        ("trust-read", "add", "{}"),
        ("cert-read", "import", "{}"),
    ] {
        let reply = execute_raw(&client, group, action, payload).await;
        assert_eq!(reply["ok"], Value::Bool(false), "{group}: {reply}");
        assert_eq!(
            reply["error"], "invalid_request",
            "{group} belongs to M3 and must not be routed: {reply}"
        );
    }
}

#[tokio::test]
async fn client_maps_a_denied_agent_reply_to_an_api_error() {
    let bus = PrivateBus::start("client-denied");
    let server = connect(&bus.address).await;
    serve(&server, other_uid()).await;

    let connection = std::sync::Arc::new(connect(&bus.address).await);
    let proxy = std::sync::Arc::new(SystemAgentBusProxy::new(&connection).await.expect("proxy"));
    let client = SystemAgentClient::new(AgentClientConfig {}, proxy);

    let error = client
        .execute("vpn-read", "list", serde_json::json!({}))
        .await
        .unwrap_err();
    assert_eq!(error, ApiError::Failed);
}

#[tokio::test]
#[ignore = "reads the host swanctl profile directory"]
async fn client_returns_helper_data_from_a_live_agent() {
    let bus = PrivateBus::start("client-ok");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let connection = std::sync::Arc::new(connect(&bus.address).await);
    let proxy = std::sync::Arc::new(SystemAgentBusProxy::new(&connection).await.expect("proxy"));
    let client = SystemAgentClient::new(AgentClientConfig {}, proxy);

    let data = client
        .execute("vpn-read", "list", serde_json::json!({}))
        .await
        .expect("data");
    assert!(data["profiles"].is_array(), "data: {data}");
}

#[tokio::test]
async fn client_without_an_agent_reports_service_unavailable() {
    let bus = PrivateBus::start("no-agent");
    let connection = std::sync::Arc::new(connect(&bus.address).await);
    let proxy = std::sync::Arc::new(SystemAgentBusProxy::new(&connection).await.expect("proxy"));
    let client = SystemAgentClient::new(AgentClientConfig {}, proxy);

    let error = client
        .execute("vpn-read", "list", serde_json::json!({}))
        .await
        .unwrap_err();
    assert_eq!(error, ApiError::ServiceUnavailable);
}

#[tokio::test]
async fn served_interface_matches_the_client_contract() {
    let bus = PrivateBus::start("introspect");
    let server = connect(&bus.address).await;
    serve(&server, current_uid()).await;

    let client = connect(&bus.address).await;
    let reply = client
        .call_method(
            Some(niti_core::SYSTEM_AGENT_SERVICE),
            niti_core::SYSTEM_AGENT_PATH,
            Some("org.freedesktop.DBus.Introspectable"),
            "Introspect",
            &(),
        )
        .await
        .expect("introspect");
    let xml: String = reply.body().deserialize().expect("introspection xml");

    let interface = format!("<interface name=\"{}\">", niti_core::SYSTEM_AGENT_INTERFACE);
    assert!(xml.contains(&interface), "xml: {xml}");
    let method = xml
        .split("<method name=\"Execute\">")
        .nth(1)
        .expect("Execute method");
    let method = &method[..method.find("</method>").expect("method end")];
    let group = method.find("group").expect("group arg");
    let action = method.find("action").expect("action arg");
    let payload = method.find("payload").expect("payload arg");
    assert!(group < action && action < payload, "arg order: {method}");
}

#[test]
fn binary_refuses_to_start_without_a_daemon_identity() {
    let output = Command::new(env!("CARGO_BIN_EXE_niti-system-agent"))
        .env_remove("NITI_DAEMON_UID")
        .env_remove("NITI_DAEMON_USER")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("binary runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("NITI_DAEMON_USER"), "stderr: {stderr}");
}

#[test]
#[ignore = "queries the host user database"]
fn binary_refuses_to_start_for_an_unknown_daemon_user() {
    let output = Command::new(env!("CARGO_BIN_EXE_niti-system-agent"))
        .env("NITI_DAEMON_USER", "niti-user-that-does-not-exist")
        .env("NITI_SESSION_BUS", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("binary runs");
    assert!(!output.status.success(), "an unknown user must not start");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("niti-user-that-does-not-exist"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("1000"), "no UID is invented: {stderr}");
}

#[test]
#[ignore = "queries the host user database and reads the host swanctl profile directory"]
fn binary_accepts_the_daemon_by_user_name() {
    let bus = PrivateBus::start("user-name");
    let name = nix::unistd::User::from_uid(nix::unistd::getuid())
        .expect("lookup")
        .expect("current user")
        .name;
    let mut child = Command::new(env!("CARGO_BIN_EXE_niti-system-agent"))
        .env("NITI_DAEMON_USER", &name)
        .env_remove("NITI_DAEMON_UID")
        .env("NITI_SESSION_BUS", "1")
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("agent starts");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("startup line");
    assert!(line.contains("niti-system-agent started"), "line: {line}");
    assert!(
        line.contains(&format!("uid {}", current_uid())),
        "user name must resolve to its UID: {line}"
    );

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let reply = runtime.block_on(async {
        let client = connect(&bus.address).await;
        execute_raw(&client, "vpn-read", "list", "{}").await
    });

    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(reply["ok"], Value::Bool(true), "reply: {reply}");
}

#[test]
#[ignore = "queries the host user database"]
fn binary_denies_a_caller_that_is_not_the_configured_user() {
    let Some((name, uid)) = other_user() else {
        eprintln!("no second user on this host; mismatch is covered by the UID test");
        return;
    };
    let bus = PrivateBus::start("user-mismatch");
    let mut child = Command::new(env!("CARGO_BIN_EXE_niti-system-agent"))
        .env("NITI_DAEMON_USER", &name)
        .env_remove("NITI_DAEMON_UID")
        .env("NITI_SESSION_BUS", "1")
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("agent starts");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("startup line");
    assert!(
        line.contains(&format!("uid {uid}")),
        "the user name must resolve to its UID: {line}"
    );

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let reply = runtime.block_on(async {
        let client = connect(&bus.address).await;
        execute_raw(&client, "vpn-read", "list", "{}").await
    });

    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(
        reply["ok"],
        Value::Bool(false),
        "uid {} must be denied when the daemon user {name} has uid {uid}: {reply}",
        current_uid()
    );
    assert_eq!(reply["detail"], "Unauthorized");
}

/// A user that is not the one running the tests, as the host defines it.
fn other_user() -> Option<(String, u32)> {
    ["nobody", "daemon", "bin", "root"]
        .iter()
        .filter_map(|name| {
            let user = nix::unistd::User::from_name(name).ok().flatten()?;
            Some((user.name, user.uid.as_raw()))
        })
        .find(|(_, uid)| *uid != current_uid())
}

#[test]
#[ignore = "reads the host swanctl profile directory"]
fn binary_serves_on_a_private_session_bus() {
    let bus = PrivateBus::start("spawn");
    let mut child = Command::new(env!("CARGO_BIN_EXE_niti-system-agent"))
        .env("NITI_DAEMON_UID", current_uid().to_string())
        .env("NITI_SESSION_BUS", "1")
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("agent starts");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("startup line");
    assert!(line.contains("niti-system-agent started"), "line: {line}");

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let reply = runtime.block_on(async {
        let client = connect(&bus.address).await;
        execute_raw(&client, "vpn-read", "list", "{}").await
    });

    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(reply["ok"], Value::Bool(true), "reply: {reply}");
}
