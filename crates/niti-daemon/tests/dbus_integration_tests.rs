//! Real D-Bus integration tests for niti-daemon
//! Uses private session bus, subscribes to signals, tests exact contract

use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use niti_core::{
    AgentClient, AgentClientConfig, ApiError, CredentialId, DaemonApi, OperationId, Profile,
    ProfileId, StateManager,
};
use niti_daemon::{
    authorization::Authorizer, connection::ConnectionApi, events::EventPublisher,
    profile::ProfileApi,
};
use zbus::{connection::Builder, object_server::SignalEmitter, zvariant::OwnedVariant};

// Mock agent proxy for controllable test behavior
struct MockAgentProxy {
    save_result: std::sync::Mutex<niti_core::Result<String>>,
    delete_result: std::sync::Mutex<niti_core::Result<String>>,
    connect_result: std::sync::Mutex<niti_core::Result<String>>,
    disconnect_result: std::sync::Mutex<niti_core::Result<String>>,
    calls: std::sync::Mutex<Vec<(String, String, String)>>,
}

impl MockAgentProxy {
    fn new() -> Self {
        Self {
            save_result: std::sync::Mutex::new(Ok(r#"{"ok":true,"data":null}"#.to_string())),
            delete_result: std::sync::Mutex::new(Ok(r#"{"ok":true,"data":null}"#.to_string())),
            connect_result: std::sync::Mutex::new(Ok(r#"{"ok":true,"data":null}"#.to_string())),
            disconnect_result: std::sync::Mutex::new(Ok(r#"{"ok":true,"data":null}"#.to_string())),
            calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn set_save_result(&self, result: niti_core::Result<String>) {
        *self.save_result.lock().unwrap() = result;
    }

    fn set_delete_result(&self, result: niti_core::Result<String>) {
        *self.delete_result.lock().unwrap() = result;
    }

    fn set_connect_result(&self, result: niti_core::Result<String>) {
        *self.connect_result.lock().unwrap() = result;
    }

    fn set_disconnect_result(&self, result: niti_core::Result<String>) {
        *self.disconnect_result.lock().unwrap() = result;
    }

    fn get_calls(&self) -> Vec<(String, String, String)> {
        self.calls.lock().unwrap().clone()
    }

    fn clear_calls(&self) {
        self.calls.lock().unwrap().clear();
    }
}

#[async_trait::async_trait]
impl niti_core::SystemAgentProxy for MockAgentProxy {
    async fn execute(&self, group: &str, action: &str, payload: &str) -> niti_core::Result<String> {
        self.calls.lock().unwrap().push((
            group.to_string(),
            action.to_string(),
            payload.to_string(),
        ));

        match (group, action) {
            ("vpn", "save") => self.save_result.lock().unwrap().clone(),
            ("vpn", "delete") => self.delete_result.lock().unwrap().clone(),
            ("vpn", "connect") => self.connect_result.lock().unwrap().clone(),
            ("vpn", "disconnect") => self.disconnect_result.lock().unwrap().clone(),
            _ => Err(ApiError::NotInstalled),
        }
    }
}

// Private bus helper - starts dbus-daemon and reads address from stdout
struct BusGuard {
    child: std::process::Child,
    dir: tempfile::TempDir,
}

impl Drop for BusGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // TempDir automatically cleans up on drop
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

    // Read address from stdout (printed by --print-address)
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read address from dbus-daemon");
    let actual_address = line.trim();

    // Wait for socket to appear
    let started = std::time::Instant::now();
    while !socket.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "dbus-daemon did not create {}",
            socket.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let connection = Builder::address(actual_address)
        .build()
        .await
        .expect("connect");

    let guard = BusGuard { child, dir };
    (connection, guard)
}

fn make_test_profile(id: &str, name: &str) -> Profile {
    let cert_id = CredentialId::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let ca_id = CredentialId::new(format!("sha256:{}", "c".repeat(64))).unwrap();
    Profile {
        id: ProfileId::new(id.to_string()).unwrap(),
        name: name.to_string(),
        enabled: true,
        gateway: "vpn.example.com".to_string(),
        server_id: "vpn.example.com".to_string(),
        auth: "cert".to_string(),
        local_id: "user@example.com".to_string(),
        cert_id: cert_id.clone(),
        ca_id: ca_id.clone(),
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

// Signal collector for D-Bus signals
struct SignalCollector {
    profile_changed: std::sync::Mutex<Vec<std::collections::HashMap<String, OwnedVariant>>>,
    connection_state_changed:
        std::sync::Mutex<Vec<std::collections::HashMap<String, OwnedVariant>>>,
}

impl SignalCollector {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            profile_changed: std::sync::Mutex::new(Vec::new()),
            connection_state_changed: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn profile_changed(&self) -> Vec<std::collections::HashMap<String, OwnedVariant>> {
        self.profile_changed.lock().unwrap().clone()
    }

    fn connection_state_changed(&self) -> Vec<std::collections::HashMap<String, OwnedVariant>> {
        self.connection_state_changed.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn test_save_profile_a_sv_dictionary() {
    let (connection, _guard) = start_private_bus().await;

    let temp_dir = tempfile::tempdir().unwrap();
    let state = Arc::new(
        StateManager::new(Some(temp_dir.path().to_str().unwrap().to_string()))
            .await
            .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    // Create a test profile as a{sv} Dictionary
    let mut profile_dict: std::collections::HashMap<String, OwnedVariant> =
        std::collections::HashMap::new();
    profile_dict.insert(
        "profile_id".to_string(),
        OwnedVariant::from(zbus::Str::from("test-vpn")),
    );
    profile_dict.insert(
        "name".to_string(),
        OwnedVariant::from(zbus::Str::from("Test VPN")),
    );
    profile_dict.insert("enabled".to_string(), OwnedVariant::from(true));
    profile_dict.insert(
        "gateway".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "server_id".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "auth".to_string(),
        OwnedVariant::from(zbus::Str::from("cert")),
    );
    profile_dict.insert(
        "local_id".to_string(),
        OwnedVariant::from(zbus::Str::from("user@example.com")),
    );
    profile_dict.insert(
        "cert_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "a".repeat(64)))),
    );
    profile_dict.insert(
        "ca_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "c".repeat(64)))),
    );
    profile_dict.insert(
        "eap_id".to_string(),
        OwnedVariant::from(zbus::Str::from("")),
    );
    profile_dict.insert(
        "proposals_ike".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256-modp2048")),
    );
    profile_dict.insert(
        "proposals_esp".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256")),
    );
    profile_dict.insert(
        "mode".to_string(),
        OwnedVariant::from(zbus::Str::from("full")),
    );

    let sig = zbus::Signature::from_bytes(b"s").unwrap();
    let remote_ts_arr = zbus::Array::new(&sig);
    profile_dict.insert(
        "remote_ts".to_string(),
        OwnedVariant::try_from(remote_ts_arr).unwrap(),
    );

    let dns_arr = zbus::Array::new(&sig);
    profile_dict.insert("dns".to_string(), OwnedVariant::try_from(dns_arr).unwrap());

    profile_dict.insert(
        "dpd_delay".to_string(),
        OwnedVariant::from(zbus::Str::from("30s")),
    );
    profile_dict.insert("always_on".to_string(), OwnedVariant::from(false));

    // Call SaveProfile via D-Bus
    let proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Profile",
    )
    .await
    .unwrap();

    let reply = proxy
        .call_method(
            "SaveProfile",
            &(profile_dict.clone(), "test-op-1".to_string()),
        )
        .await
        .unwrap();

    let result_dict: std::collections::HashMap<String, OwnedVariant> =
        reply.body().deserialize().unwrap();
    assert!(result_dict.contains_key("operation_id"));
    assert!(!result_dict["operation_id"].to_string().is_empty());

    // Publish events
    publisher.publish_new().await.unwrap();

    // Get profile via D-Bus
    let reply = proxy
        .call_method("GetProfile", &("test-vpn".to_string(),))
        .await
        .unwrap();

    let profile: std::collections::HashMap<String, OwnedVariant> =
        reply.body().deserialize().unwrap();
    let get_str = |s: &std::collections::HashMap<String, OwnedVariant>, key: &str| -> String {
        let v: zbus::Str = s[key].clone().try_into().unwrap();
        v.to_string()
    };
    assert_eq!(get_str(&profile, "profile_id"), "test-vpn");
    assert_eq!(get_str(&profile, "name"), "Test VPN");
    assert_eq!(get_str(&profile, "gateway"), "vpn.example.com");
}

#[tokio::test]
async fn test_profile_changed_signal_exactly_once() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    // Subscribe to ProfileChanged signal via proxy
    let signal_proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let mut stream = signal_proxy.receive_signal("ProfileChanged").await.unwrap();

    let collector = SignalCollector::new();
    let collector_clone = collector.clone();
    let listen_task = tokio::spawn(async move {
        while let Some(signal) = stream.next().await {
            let dict: std::collections::HashMap<String, OwnedVariant> =
                signal.body().deserialize().unwrap();
            collector_clone.profile_changed.lock().unwrap().push(dict);
        }
    });

    // Create profile dict
    let mut profile_dict = std::collections::HashMap::new();
    profile_dict.insert(
        "profile_id".to_string(),
        OwnedVariant::from(zbus::Str::from("signal-test")),
    );
    profile_dict.insert(
        "name".to_string(),
        OwnedVariant::from(zbus::Str::from("Signal Test")),
    );
    profile_dict.insert("enabled".to_string(), OwnedVariant::from(true));
    profile_dict.insert(
        "gateway".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "server_id".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "auth".to_string(),
        OwnedVariant::from(zbus::Str::from("cert")),
    );
    profile_dict.insert(
        "local_id".to_string(),
        OwnedVariant::from(zbus::Str::from("user@example.com")),
    );
    profile_dict.insert(
        "cert_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "a".repeat(64)))),
    );
    profile_dict.insert(
        "ca_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "c".repeat(64)))),
    );
    profile_dict.insert(
        "eap_id".to_string(),
        OwnedVariant::from(zbus::Str::from("")),
    );
    profile_dict.insert(
        "proposals_ike".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256-modp2048")),
    );
    profile_dict.insert(
        "proposals_esp".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256")),
    );
    profile_dict.insert(
        "mode".to_string(),
        OwnedVariant::from(zbus::Str::from("full")),
    );

    let sig = zbus::Signature::from_bytes(b"s").unwrap();
    let remote_ts_arr = zbus::Array::new(&sig);
    profile_dict.insert(
        "remote_ts".to_string(),
        OwnedVariant::try_from(remote_ts_arr).unwrap(),
    );
    let dns_arr = zbus::Array::new(&sig);
    profile_dict.insert("dns".to_string(), OwnedVariant::try_from(dns_arr).unwrap());
    profile_dict.insert(
        "dpd_delay".to_string(),
        OwnedVariant::from(zbus::Str::from("30s")),
    );
    profile_dict.insert("always_on".to_string(), OwnedVariant::from(false));

    // Call SaveProfile
    let proxy_obj = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Profile",
    )
    .await
    .unwrap();

    proxy_obj
        .call_method(
            "SaveProfile",
            &(profile_dict.clone(), "signal-op".to_string()),
        )
        .await
        .unwrap();

    // Publish events
    publisher.publish_new().await.unwrap();

    // Wait for signal (with timeout)
    let mut got_signal = false;
    for _ in 0..20 {
        let signals = collector.profile_changed.lock().unwrap().clone();
        if !signals.is_empty() {
            got_signal = true;
            break;
        }
    }
    assert!(got_signal, "Expected ProfileChanged signal");

    let signals = collector.profile_changed.lock().unwrap().clone();
    assert_eq!(
        signals.len(),
        1,
        "Expected exactly one ProfileChanged signal, got {}",
        signals.len()
    );

    let signal = &signals[0];
    let get_str = |s: &std::collections::HashMap<String, OwnedVariant>, key: &str| -> String {
        let v: zbus::Str = s[key].clone().try_into().unwrap();
        v.to_string()
    };
    assert_eq!(get_str(signal, "profile_id"), "signal-test");
    assert_eq!(get_str(signal, "change"), "saved");
    assert!(signal.contains_key("operation_id"));

    listen_task.abort();
}

#[tokio::test]
async fn test_delete_profile_signal() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    // Subscribe to ProfileChanged signal via proxy
    let signal_proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let mut stream = signal_proxy.receive_signal("ProfileChanged").await.unwrap();

    let collector = SignalCollector::new();
    let collector_clone = collector.clone();
    let listen_task = tokio::spawn(async move {
        while let Some(signal) = stream.next().await {
            let dict: std::collections::HashMap<String, OwnedVariant> =
                signal.body().deserialize().unwrap();
            collector_clone.profile_changed.lock().unwrap().push(dict);
        }
    });

    // First save a profile
    let mut profile_dict = std::collections::HashMap::new();
    profile_dict.insert(
        "profile_id".to_string(),
        OwnedVariant::from(zbus::Str::from("delete-test")),
    );
    profile_dict.insert(
        "name".to_string(),
        OwnedVariant::from(zbus::Str::from("Delete Test")),
    );
    profile_dict.insert("enabled".to_string(), OwnedVariant::from(true));
    profile_dict.insert(
        "gateway".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "server_id".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "auth".to_string(),
        OwnedVariant::from(zbus::Str::from("cert")),
    );
    profile_dict.insert(
        "local_id".to_string(),
        OwnedVariant::from(zbus::Str::from("user@example.com")),
    );
    profile_dict.insert(
        "cert_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "a".repeat(64)))),
    );
    profile_dict.insert(
        "ca_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "c".repeat(64)))),
    );
    profile_dict.insert(
        "eap_id".to_string(),
        OwnedVariant::from(zbus::Str::from("")),
    );
    profile_dict.insert(
        "proposals_ike".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256-modp2048")),
    );
    profile_dict.insert(
        "proposals_esp".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256")),
    );
    profile_dict.insert(
        "mode".to_string(),
        OwnedVariant::from(zbus::Str::from("full")),
    );

    let sig = zbus::Signature::from_bytes(b"s").unwrap();
    let remote_ts_arr = zbus::Array::new(&sig);
    profile_dict.insert(
        "remote_ts".to_string(),
        OwnedVariant::try_from(remote_ts_arr).unwrap(),
    );
    let dns_arr = zbus::Array::new(&sig);
    profile_dict.insert("dns".to_string(), OwnedVariant::try_from(dns_arr).unwrap());
    profile_dict.insert(
        "dpd_delay".to_string(),
        OwnedVariant::from(zbus::Str::from("30s")),
    );
    profile_dict.insert("always_on".to_string(), OwnedVariant::from(false));

    let proxy_obj = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Profile",
    )
    .await
    .unwrap();

    // Save first
    proxy_obj
        .call_method(
            "SaveProfile",
            &(profile_dict.clone(), "save-delete-op".to_string()),
        )
        .await
        .unwrap();
    publisher.publish_new().await.unwrap();

    // Clear signals
    collector.profile_changed.lock().unwrap().clear();

    // Delete profile
    proxy_obj
        .call_method(
            "DeleteProfile",
            &("delete-test".to_string(), "delete-op".to_string()),
        )
        .await
        .unwrap();
    publisher.publish_new().await.unwrap();

    // Wait for signal (with timeout)
    let mut got_signal = false;
    for _ in 0..20 {
        let signals = collector.profile_changed.lock().unwrap().clone();
        if !signals.is_empty() {
            got_signal = true;
            break;
        }
    }
    assert!(got_signal, "Expected ProfileChanged signal");

    let signals = collector.profile_changed.lock().unwrap().clone();
    assert_eq!(
        signals.len(),
        1,
        "Expected exactly one ProfileChanged signal for delete, got {}",
        signals.len()
    );

    let signal = &signals[0];
    let get_str = |s: &std::collections::HashMap<String, OwnedVariant>, key: &str| -> String {
        let v: zbus::Str = s[key].clone().try_into().unwrap();
        v.to_string()
    };
    assert_eq!(get_str(signal, "profile_id"), "delete-test");
    assert_eq!(get_str(signal, "change"), "deleted");

    listen_task.abort();
}

#[tokio::test]
async fn test_cancel_exactly_one_disconnected_reason_cancelled() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer,
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    // Subscribe to ConnectionStateChanged signal via proxy
    let signal_proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let mut stream = signal_proxy
        .receive_signal("ConnectionStateChanged")
        .await
        .unwrap();

    let collector = SignalCollector::new();
    let collector_clone = collector.clone();
    let listen_task = tokio::spawn(async move {
        while let Some(signal) = stream.next().await {
            let dict: std::collections::HashMap<String, OwnedVariant> =
                signal.body().deserialize().unwrap();
            collector_clone
                .connection_state_changed
                .lock()
                .unwrap()
                .push(dict);
        }
    });

    // First save a profile via core API
    let profile = make_test_profile("cancel-test", "Cancel Test");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-cancel".to_string())),
    )
    .await
    .unwrap();

    // Start connect via core API
    let op_id = OperationId::from_string("cancel-connect-op".to_string());
    api.start_connect(
        "cancel-link",
        &ProfileId::new("cancel-test".to_string()).unwrap(),
        Some(op_id.clone()),
    )
    .await
    .unwrap();
    publisher.publish_new().await.unwrap();

    collector.connection_state_changed.lock().unwrap().clear();

    // Cancel the operation
    let conn_proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();

    let reply = conn_proxy
        .call_method("CancelOperation", &("cancel-connect-op".to_string(),))
        .await
        .unwrap();

    let result_dict: std::collections::HashMap<String, OwnedVariant> =
        reply.body().deserialize().unwrap();
    assert_eq!(result_dict["accepted"].to_string(), "true");

    publisher.publish_new().await.unwrap();

    // Wait for Disconnected signal with reason=cancelled
    let mut got_cancelled = false;
    for _ in 0..20 {
        let signals = collector.connection_state_changed.lock().unwrap().clone();
        if signals.iter().any(|s| {
            let v: zbus::Str = s["state"].clone().try_into().unwrap();
            v.to_string() == "Disconnected"
        }) {
            got_cancelled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_cancelled, "Expected Disconnected signal for cancel");

    // Check signals - exactly one Disconnected with reason=cancelled
    let signals = collector.connection_state_changed.lock().unwrap().clone();
    let get_str = |s: &std::collections::HashMap<String, OwnedVariant>, key: &str| -> String {
        let v: zbus::Str = s[key].clone().try_into().unwrap();
        v.to_string()
    };
    let disconnected_signals: Vec<_> = signals
        .iter()
        .filter(|s| get_str(s, "state") == "Disconnected")
        .collect();

    assert_eq!(
        disconnected_signals.len(),
        1,
        "Expected exactly one Disconnected signal for cancel, got {}",
        disconnected_signals.len()
    );
    assert_eq!(get_str(disconnected_signals[0], "reason"), "cancelled");

    listen_task.abort();
}

#[tokio::test]
async fn test_failed_agent_does_not_commit_profile_no_false_disconnected() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy.clone(),
    ));

    // Make agent fail on connect
    proxy.set_connect_result(Err(ApiError::ServiceUnavailable));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    // Subscribe to ConnectionStateChanged signal via proxy
    let signal_proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let mut stream = signal_proxy
        .receive_signal("ConnectionStateChanged")
        .await
        .unwrap();

    let collector = SignalCollector::new();
    let collector_clone = collector.clone();
    let listen_task = tokio::spawn(async move {
        while let Some(signal) = stream.next().await {
            let dict: std::collections::HashMap<String, OwnedVariant> =
                signal.body().deserialize().unwrap();
            collector_clone
                .connection_state_changed
                .lock()
                .unwrap()
                .push(dict);
        }
    });

    // First save a profile via core API
    let profile = make_test_profile("fail-agent-test", "Fail Agent Test");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-fail-agent".to_string())),
    )
    .await
    .unwrap();

    // Connect via Profile API (which uses agent)
    let proxy_obj = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Profile",
    )
    .await
    .unwrap();

    // ConnectProfile returns immediately - agent.connect happens in background lifecycle
    let reply = proxy_obj
        .call_method(
            "ConnectProfile",
            &("fail-agent-test".to_string(), "fail-agent-op".to_string()),
        )
        .await
        .unwrap();
    let _result: std::collections::HashMap<String, OwnedVariant> =
        reply.body().deserialize().unwrap();

    // Wait for the lifecycle to fail and emit Disconnected signal
    let mut got_disconnected = false;
    for _ in 0..20 {
        let signals = collector.connection_state_changed.lock().unwrap().clone();
        if signals.iter().any(|s| {
            let v: zbus::Str = s["state"].clone().try_into().unwrap();
            v.to_string() == "Disconnected"
        }) {
            got_disconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        got_disconnected,
        "Expected Disconnected signal when agent fails"
    );

    publisher.publish_new().await.unwrap();

    // Check: Disconnected should have reason=failed (not cancelled)
    let signals = collector.connection_state_changed.lock().unwrap().clone();
    let disconnected_signals: Vec<_> = signals
        .iter()
        .filter(|s| {
            let v: zbus::Str = s["state"].clone().try_into().unwrap();
            v.to_string() == "Disconnected"
        })
        .collect();

    assert_eq!(
        disconnected_signals.len(),
        1,
        "Should have exactly one Disconnected signal"
    );
    let get_str = |s: &std::collections::HashMap<String, OwnedVariant>, key: &str| -> String {
        let v: zbus::Str = s[key].clone().try_into().unwrap();
        v.to_string()
    };
    assert_eq!(get_str(disconnected_signals[0], "reason"), "failed");

    listen_task.abort();
}

#[tokio::test]
async fn test_full_lifecycle_each_transition_exactly_once() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    // Subscribe to ConnectionStateChanged signal via proxy
    let signal_proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Connection",
    )
    .await
    .unwrap();
    let mut stream = signal_proxy
        .receive_signal("ConnectionStateChanged")
        .await
        .unwrap();

    let collector = SignalCollector::new();
    let collector_clone = collector.clone();
    let listen_task = tokio::spawn(async move {
        while let Some(signal) = stream.next().await {
            let dict: std::collections::HashMap<String, OwnedVariant> =
                signal.body().deserialize().unwrap();
            collector_clone
                .connection_state_changed
                .lock()
                .unwrap()
                .push(dict);
        }
    });

    // First save a profile via core API
    let profile = make_test_profile("lifecycle-test", "Lifecycle Test");
    api.save_profile(
        profile,
        Some(OperationId::from_string("save-lifecycle".to_string())),
    )
    .await
    .unwrap();

    // Connect via Profile API
    let proxy_obj = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Profile",
    )
    .await
    .unwrap();

    let reply = proxy_obj
        .call_method(
            "ConnectProfile",
            &("lifecycle-test".to_string(), "lifecycle-op".to_string()),
        )
        .await
        .unwrap();

    let _result: std::collections::HashMap<String, OwnedVariant> =
        reply.body().deserialize().unwrap();

    // Wait for lifecycle to complete - wait for Connected state signal
    let mut got_connected = false;
    for _ in 0..100 {
        let signals = collector.connection_state_changed.lock().unwrap().clone();
        if signals.iter().any(|s| {
            let v: zbus::Str = s["state"].clone().try_into().unwrap();
            v.to_string() == "Connected"
        }) {
            got_connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_connected, "Expected Connected state signal");

    publisher.publish_new().await.unwrap();

    // Check signals - each transition exactly once
    let signals = collector.connection_state_changed.lock().unwrap().clone();

    let get_str = |s: &std::collections::HashMap<String, OwnedVariant>, key: &str| -> String {
        let v: zbus::Str = s[key].clone().try_into().unwrap();
        v.to_string()
    };
    let states: Vec<String> = signals.iter().map(|s| get_str(s, "state")).collect();

    // Should have Validating, PreparingCredentials, StartingProvider, Connecting, ApplyingNetworkPolicy, Connected
    let expected = vec![
        "Validating",
        "PreparingCredentials",
        "StartingProvider",
        "Connecting",
        "ApplyingNetworkPolicy",
        "Connected",
    ];

    for expected_state in expected {
        let count = states.iter().filter(|s| *s == expected_state).count();
        assert_eq!(
            count, 1,
            "State {} should appear exactly once, appeared {} times",
            expected_state, count
        );
    }

    listen_task.abort();
}

#[tokio::test]
async fn test_authorization_denied_org_niti_error_authrequired() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(false); // Always deny
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(false), // Always deny
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    let proxy_obj = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Profile",
    )
    .await
    .unwrap();

    let mut profile_dict = std::collections::HashMap::new();
    profile_dict.insert(
        "profile_id".to_string(),
        OwnedVariant::from(zbus::Str::from("auth-test")),
    );
    profile_dict.insert(
        "name".to_string(),
        OwnedVariant::from(zbus::Str::from("Auth Test")),
    );
    profile_dict.insert("enabled".to_string(), OwnedVariant::from(true));
    profile_dict.insert(
        "gateway".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "server_id".to_string(),
        OwnedVariant::from(zbus::Str::from("vpn.example.com")),
    );
    profile_dict.insert(
        "auth".to_string(),
        OwnedVariant::from(zbus::Str::from("cert")),
    );
    profile_dict.insert(
        "local_id".to_string(),
        OwnedVariant::from(zbus::Str::from("user@example.com")),
    );
    profile_dict.insert(
        "cert_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "a".repeat(64)))),
    );
    profile_dict.insert(
        "ca_id".to_string(),
        OwnedVariant::from(zbus::Str::from(format!("sha256:{}", "c".repeat(64)))),
    );
    profile_dict.insert(
        "eap_id".to_string(),
        OwnedVariant::from(zbus::Str::from("")),
    );
    profile_dict.insert(
        "proposals_ike".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256-modp2048")),
    );
    profile_dict.insert(
        "proposals_esp".to_string(),
        OwnedVariant::from(zbus::Str::from("aes256-sha256")),
    );
    profile_dict.insert(
        "mode".to_string(),
        OwnedVariant::from(zbus::Str::from("full")),
    );

    let sig = zbus::Signature::from_bytes(b"s").unwrap();
    let remote_ts_arr = zbus::Array::new(&sig);
    profile_dict.insert(
        "remote_ts".to_string(),
        OwnedVariant::try_from(remote_ts_arr).unwrap(),
    );
    let dns_arr = zbus::Array::new(&sig);
    profile_dict.insert("dns".to_string(), OwnedVariant::try_from(dns_arr).unwrap());
    profile_dict.insert(
        "dpd_delay".to_string(),
        OwnedVariant::from(zbus::Str::from("30s")),
    );
    profile_dict.insert("always_on".to_string(), OwnedVariant::from(false));

    // Call SaveProfile - should be denied
    let result = proxy_obj
        .call_method(
            "SaveProfile",
            &(profile_dict.clone(), "auth-op".to_string()),
        )
        .await;

    assert!(
        result.is_err(),
        "SaveProfile should fail with authorization denied"
    );
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("AuthRequired")
            || err.to_string().contains("org.niti.error.AuthRequired"),
        "Error should be AuthRequired, got: {}",
        err
    );
}

#[tokio::test]
async fn test_unknown_method_org_freedesktop_dbus_error_unknownmethod() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    let proxy_obj = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.niti.v1.Profile",
    )
    .await
    .unwrap();

    // Call unknown method
    let result = proxy_obj.call_method("UnknownMethod", &()).await;

    assert!(result.is_err(), "Unknown method should fail");
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("UnknownMethod")
            || err
                .to_string()
                .contains("org.freedesktop.DBus.Error.UnknownMethod"),
        "Error should be UnknownMethod, got: {}",
        err
    );
}

#[tokio::test]
async fn test_introspection_signatures() {
    let (connection, _guard) = start_private_bus().await;

    let state = Arc::new(
        StateManager::new(Some(
            tempfile::tempdir()
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_string(),
        ))
        .await
        .unwrap(),
    );
    let api = Arc::new(DaemonApi::new(state));
    let authorizer = Authorizer::mock(true);
    let proxy = Arc::new(MockAgentProxy::new());
    let agent: Arc<dyn AgentClient> = Arc::new(niti_core::SystemAgentClient::new(
        AgentClientConfig::default(),
        proxy,
    ));

    let emitter = SignalEmitter::new(&connection, "/org/niti/v1").unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
    publisher.initialize().await.unwrap();

    let profile_api = ProfileApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        emitter: emitter.clone(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let connection_api = ConnectionApi {
        api: api.clone(),
        agent: agent.clone(),
        authorizer: Authorizer::mock(true),
        milestone: "M1".to_string(),
        publisher: publisher.clone(),
        cancellation_registry: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    };

    connection
        .object_server()
        .at("/org/niti/v1", connection_api)
        .await
        .unwrap();
    connection
        .object_server()
        .at("/org/niti/v1", profile_api)
        .await
        .unwrap();

    // Request the well-known name
    connection.request_name("org.niti.v1").await.unwrap();

    let introspection_proxy = zbus::Proxy::new(
        &connection,
        "org.niti.v1",
        "/org/niti/v1",
        "org.freedesktop.DBus.Introspectable",
    )
    .await
    .unwrap();

    let reply = introspection_proxy
        .call_method("Introspect", &())
        .await
        .unwrap();
    let xml: String = reply.body().deserialize().unwrap();

    // Check that Profile interface exists
    assert!(
        xml.contains("<interface name=\"org.niti.v1.Profile\">"),
        "Profile interface missing from introspection"
    );

    // Check method signatures
    assert!(
        xml.contains("<method name=\"SaveProfile\">"),
        "SaveProfile method missing"
    );
    assert!(
        xml.contains("<method name=\"DeleteProfile\">"),
        "DeleteProfile method missing"
    );
    assert!(
        xml.contains("<method name=\"GetProfile\">"),
        "GetProfile method missing"
    );
    assert!(
        xml.contains("<method name=\"ListProfiles\">"),
        "ListProfiles method missing"
    );
    assert!(
        xml.contains("<method name=\"ConnectProfile\">"),
        "ConnectProfile method missing"
    );
    assert!(
        xml.contains("<method name=\"DisconnectProfile\">"),
        "DisconnectProfile method missing"
    );

    // Check signal signatures
    assert!(
        xml.contains("<signal name=\"ProfileChanged\">"),
        "ProfileChanged signal missing"
    );
    assert!(
        xml.contains("<signal name=\"ConnectionStateChanged\">"),
        "ConnectionStateChanged signal missing"
    );

    // Check SaveProfile takes a{sv} dictionary
    let save_method = xml.split("<method name=\"SaveProfile\">").nth(1).unwrap();
    let save_method = &save_method[..save_method.find("</method>").unwrap()];
    assert!(
        save_method.contains("type=\"a{sv}\""),
        "SaveProfile should take a{{sv}} dictionary, got: {}",
        save_method
    );

    // Check GetProfile returns a{sv} dictionary
    let get_method = xml.split("<method name=\"GetProfile\">").nth(1).unwrap();
    let get_method = &get_method[..get_method.find("</method>").unwrap()];
    assert!(
        get_method.contains("type=\"a{sv}\""),
        "GetProfile should return a{{sv}} dictionary"
    );
}
