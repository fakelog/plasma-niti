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

impl PrivateBus {
    /// Start a new private D-Bus daemon.
    pub(crate) fn start() -> Self {
        Self::start_with_policy(None)
    }

    pub(crate) fn start_with_policy(policy: Option<&str>) -> Self {
        let dir = TempDir::new_in("/tmp").unwrap();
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
                "<busconfig><type>session</type><listen>unix:path={}/bus</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\">\
                 <allow user=\"*\"/><allow own=\"*\"/><allow send_destination=\"*\"/>\
                 <allow receive_sender=\"*\"/></policy>{include}</busconfig>",
                dir.path().display()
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