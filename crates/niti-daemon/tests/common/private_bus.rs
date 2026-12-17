//! Shared test-only PrivateBus helper extracted from managed_trust_bus.rs
//! Provides an isolated private D-Bus for testing without host/global env changes.

use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};

use tempfile::TempDir;
use niti_core::AgentClient;
use async_trait::async_trait;
use serde_json::Value;

/// An isolated private D-Bus instance for testing.
/// Spawns a dbus-daemon with a custom config on a unix socket in a temp directory.
pub(crate) struct PrivateBus {
    child: Child,
    dir: TempDir,
}

/// Refuse the shared `/tmp` fallback: test state must land on the
/// harness-isolated filesystem (`TMPDIR` set to a short directory).
pub(crate) fn require_isolated_tmpdir() -> std::path::PathBuf {
    let root = std::env::temp_dir();
    let root_str = root.as_os_str().to_str().unwrap_or_default();
    assert!(
        !root_str.is_empty() && root_str != "/tmp",
        "TMPDIR must isolate test state; refusing the bare /tmp fallback"
    );
    root
}

/// Isolated per-bus state directory under the harness `TMPDIR` (no `/tmp` fallback).
///
/// The dbus-daemon socket binds at `{dir}/bus`, which must fit `sockaddr_un.sun_path`
/// (108 bytes incl. NUL, 107 usable). A long `TMPDIR` cannot host the socket, and the old
/// silent `/tmp` fallback wrote bus config and `StateManager` state to the shared
/// `/tmp`, exhausting its quota (`EDQUOT`) under the KVM fixture. Refuse both.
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

/// Isolated test-state directory under the harness `TMPDIR` (no `/tmp` fallback).
pub(crate) fn isolated_temp_dir() -> std::io::Result<TempDir> {
    TempDir::new_in(require_isolated_tmpdir())
}

impl PrivateBus {
    /// Start a new private D-Bus daemon.
    pub(crate) fn start() -> Self {
        Self::start_with_policy(None)
    }

    pub(crate) fn start_with_policy(policy: Option<&str>) -> Self {
        let dir = isolated_bus_dir().unwrap();
        let socket = dir.path().join("bus");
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
        let mut address = String::new();
        BufReader::new(bus.child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        assert!(address.starts_with(&bus.address()));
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

/// Strict check that `address` is exactly this fixture's unix socket.
///
/// Called from the re-executed test children (whose environment was wiped by
/// `env_clear`, so no host bus address can leak in) before they connect; validating
/// it here keeps them from connecting to an arbitrary endpoint. The socket must end
/// in `/bus`, fit the `sockaddr_un.sun_path` limit (108 bytes incl. NUL, 107 usable)
/// and live under the isolated `TMPDIR`.
pub(crate) fn assert_private_bus_address(address: &str) {
    const MAX_SOCKET_PATH: usize = 107;
    assert!(address.starts_with("unix:path="), "private bus address must be a unix path: {address}");
    let path = address.strip_prefix("unix:path=").unwrap();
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