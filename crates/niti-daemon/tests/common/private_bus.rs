//! Shared test-only PrivateBus helper extracted from managed_trust_bus.rs
//! Provides an isolated private D-Bus for testing without host/global env changes.

use std::{
    fs,
    io::{self, BufRead, BufReader},
    process::{Child, ChildStdout, Command, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    time::Duration,
};

use tempfile::TempDir;
use niti_core::AgentClient;
use async_trait::async_trait;
use serde_json::Value;

const STARTUP_READY_DEADLINE: Duration = Duration::from_secs(30);

/// An isolated private D-Bus instance for testing.
/// Spawns a dbus-daemon with a custom config on a unix socket in a temp directory.
pub(crate) struct PrivateBus {
    child: Child,
    dir: TempDir,
}

/// Resolve the temp root for isolated per-test state: explicit short `TMPDIR`
/// when set, otherwise the default temp root. Each fixture creates a unique
/// private `TempDir` beneath it.
pub(crate) fn require_isolated_tmpdir() -> std::path::PathBuf {
    let root = std::env::temp_dir();
    assert!(!root.as_os_str().is_empty(), "TMPDIR must not be empty");
    root
}

fn socket_path_byte_is_unsafe(byte: u8) -> bool {
    byte.is_ascii_control()
        || byte == b' '
        || matches!(
            byte,
            b'%' | b'&' | b',' | b';' | b':' | b'=' | b'<' | b'>' | b'\'' | b'"'
        )
}

/// Reject paths that cannot be interpolated verbatim into the private bus XML
/// config and D-Bus `unix:path=` address.
pub(crate) fn validate_socket_path(path: &std::path::Path) -> Result<(), String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("private bus socket path is not valid UTF-8: {}", path.display()))?;
    if text.bytes().any(socket_path_byte_is_unsafe) {
        return Err(format!(
            "private bus socket path contains a byte unsafe in a D-Bus address or XML: {text}"
        ));
    }
    Ok(())
}

/// Isolated per-bus state directory under the resolved temp root.
///
/// The dbus-daemon socket binds at `{dir}/bus`, which must fit `sockaddr_un.sun_path`
/// (108 bytes incl. NUL, 107 usable). A long explicit `TMPDIR` cannot host the socket.
fn isolated_bus_dir() -> std::io::Result<TempDir> {
    const MAX_SOCKET_PATH: usize = 107;
    let root = require_isolated_tmpdir();
    let dir = TempDir::new_in(root)?;
    let socket = dir.path().join("bus");
    assert!(
        socket.as_os_str().len() <= MAX_SOCKET_PATH,
        "private bus socket path exceeds the unix socket limit (set a short TMPDIR): {}",
        socket.display()
    );
    Ok(dir)
}

/// Isolated test-state directory under the resolved temp root.
pub(crate) fn isolated_temp_dir() -> std::io::Result<TempDir> {
    TempDir::new_in(require_isolated_tmpdir())
}

fn read_ready_line(stdout: ChildStdout, deadline: Duration) -> io::Result<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout)
            .read_line(&mut line)
            .map(|_| line);
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(deadline) {
        Ok(Ok(line)) => Ok(line),
        Ok(Err(error)) => Err(error),
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "private bus did not become ready before the startup deadline",
        )),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::new(
            io::ErrorKind::Other,
            "private bus readiness reader terminated without a line",
        )),
    }
}

fn daemon_ready_socket_path(address: &str) -> &str {
    match address.split_once(",guid=") {
        Some((path, guid)) if guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            path
        }
        _ => address,
    }
}

fn assert_ready_socket_path(line: &str, expected: &str) {
    assert_eq!(
        daemon_ready_socket_path(line.trim_end()),
        expected,
        "fixture did not become ready"
    );
}

impl PrivateBus {
    /// Start a new private D-Bus daemon.
    pub(crate) fn start() -> Self {
        Self::start_with_policy(None)
    }

    pub(crate) fn start_with_policy(policy: Option<&str>) -> Self {
        let dir = isolated_bus_dir().unwrap();
        let socket = dir.path().join("bus");
        validate_socket_path(&socket).unwrap_or_else(|error| panic!("{error}"));
        let config = dir.path().join("bus.conf");
        let include = if let Some(xml) = policy {
            fs::write(dir.path().join("policy.conf"), xml).unwrap();
            "<include>policy.conf</include>"
        } else {
            ""
        };
        fs::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>unix:path={}</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\">\
                 <allow user=\"*\"/><allow own=\"*\"/><allow send_destination=\"*\"/>\
                 <allow receive_sender=\"*\"/></policy>{include}</busconfig>",
                socket.display()
            ),
        )
        .unwrap();

        let absent = format!("unix:path={}/absent", dir.path().display());
        let child = Command::new("dbus-daemon")
            .arg("--config-file")
            .arg(config)
            .args(["--nofork", "--print-address"])
            .env_clear()
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .env("DBUS_SYSTEM_BUS_ADDRESS", &absent)
            .env("DBUS_SESSION_BUS_ADDRESS", &absent)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut bus = Self { child, dir };
        let stdout = bus.child.stdout.take().unwrap();
        let address = read_ready_line(stdout, STARTUP_READY_DEADLINE)
            .unwrap_or_else(|error| panic!("fixture did not become ready: {error}"));
        assert_ready_socket_path(&address, &bus.address());
        bus
    }

    /// Get the D-Bus address for connecting to this private bus.
    pub(crate) fn address(&self) -> String {
        format!("unix:path={}/bus", self.dir.path().display())
    }

    /// Get the temp directory path for creating additional resources.
    pub(crate) fn dir(&self) -> &TempDir {
        &self.dir
    }
}

/// Strict check that `address` points at this fixture's unix socket.
///
/// Called from the re-executed test children (whose environment was wiped by
/// `env_clear`, so no host bus address can leak in) before they connect; validating
/// it here keeps them from connecting to an arbitrary endpoint. The socket path must
/// end in `/bus`, fit the `sockaddr_un.sun_path` limit (108 bytes incl. NUL, 107 usable)
/// and live under the resolved temp root (explicit `TMPDIR` or default temp root).
pub(crate) fn assert_private_bus_address(address: &str) {
    const MAX_SOCKET_PATH: usize = 107;
    assert!(address.starts_with("unix:path="), "private bus address must be a unix path: {address}");
    let path = address.strip_prefix("unix:path=").unwrap();
    validate_socket_path(std::path::Path::new(path))
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(path.ends_with("/bus"), "private bus socket must end with /bus: {address}");
    assert!(
        path.len() <= MAX_SOCKET_PATH,
        "private bus socket path exceeds the unix socket limit: {address}"
    );
    let root = require_isolated_tmpdir();
    assert!(
        path.starts_with(root.as_os_str().to_str().unwrap_or_default()),
        "private bus socket must respect TMPDIR ({}): {address}",
        root.display()
    );
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A no-op agent client for tests that must not consult the legacy agent.
pub(crate) struct NoAgent;

#[async_trait]
impl AgentClient for NoAgent {
    async fn execute(&self, _: &str, _: &str, _: Value) -> niti_core::Result<Value> {
        panic!("managed trust may not consult the legacy agent");
    }
}