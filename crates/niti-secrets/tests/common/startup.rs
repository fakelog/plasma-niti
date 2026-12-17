//! Shared startup harness for the niti-secrets integration tests.
//!
//! Every private bus fixture keeps the same contract as the daemon's
//! `private_bus` helper: the per-test state directory is a private temp
//! directory under the harness `TMPDIR` (or `/tmp` when unset), the spawned
//! child is owned from the moment of `spawn` and reaped (killed and waited) on
//! drop — including on unwind from a failed readiness read or assertion — and
//! the readiness read is bounded so a fixture that never becomes ready fails
//! fast instead of hanging the suite and leaving its dbus-daemon orphaned.

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    io::Errno,
    process::{pidfd_open, Pid, PidfdFlags},
};
use std::{
    fs,
    io::{self, BufRead, BufReader},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    time::{Duration, Instant},
};

/// Hard bound for any fixture readiness read. A fixture that has not printed
/// its ready line within this window fails the startup read immediately.
pub const STARTUP_READY_DEADLINE: Duration = Duration::from_secs(30);

const MAX_SOCKET_PATH: usize = 107;
const SOCKET_ENDPOINTS: [&str; 3] = ["bus", "search", "write"];

fn validate_dir(dir: &Path) {
    let text = dir
        .to_str()
        .unwrap_or_else(|| panic!("private fixture path is not valid UTF-8: {}", dir.display()));
    assert!(
        !text.bytes().any(|byte| byte <= b' '
            || matches!(
                byte,
                b'%' | b'&' | b',' | b':' | b';' | b'<' | b'>' | b'\'' | b'"'
            )),
        "private fixture path contains a byte unsafe in a D-Bus address or XML: {text}"
    );
    for endpoint in SOCKET_ENDPOINTS {
        let socket = dir.join(endpoint);
        assert!(
            socket.as_os_str().len() <= MAX_SOCKET_PATH,
            "private fixture socket path exceeds the unix socket limit (set a short TMPDIR): {}",
            socket.display()
        );
    }
}

/// Isolated per-test state directory under the harness `TMPDIR` (or `/tmp`
/// when `TMPDIR` is unset). Its path must stay safe in a D-Bus `unix:path=`
/// address and the daemon's XML config; the bus and secret-service barrier
/// sockets (`bus`, `search`, `write`) must fit `sockaddr_un.sun_path`
/// (108 bytes incl. NUL, 107 usable). A long or unsafe `TMPDIR` is rejected.
pub fn isolated_tempdir() -> io::Result<tempfile::TempDir> {
    let root = std::env::var_os("TMPDIR")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
    let dir = tempfile::TempDir::new_in(root)?;
    validate_dir(dir.path());
    Ok(dir)
}

/// Owns a spawned child from the instant of `spawn` and reaps it on drop,
/// including when a startup read/assertion unwinds. Without this the child
/// (for example the test's dbus-daemon) is merely dropped on panic and left
/// orphaned on the host.
pub struct ChildGuard(Option<Child>);

impl ChildGuard {
    /// Spawn `command`, taking ownership of the child immediately so no
    /// failure between spawn and struct construction can orphan it.
    pub fn spawn(command: &mut Command) -> io::Result<(Self, Option<ChildStdout>)> {
        let mut child = command.spawn()?;
        let stdout = child.stdout.take();
        Ok((Self(Some(child)), stdout))
    }

    pub fn id(&self) -> Option<u32> {
        self.0.as_ref().map(|child| child.id())
    }

    /// Wait for the child to exit, keeping the guard responsible for cleanup
    /// if the wait fails or the caller unwinds.
    pub fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "child already reaped"))?
            .wait()
    }

    /// Wait for the child to exit up to `timeout`. On expiry the child is
    /// terminated and reaped before returning `TimedOut`; on exit its real
    /// status is preserved.
    pub fn wait_timeout(&mut self, timeout: Duration) -> io::Result<std::process::ExitStatus> {
        let pid = self
            .0
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "child already reaped"))?
            .id();
        let pid = Pid::from_raw(pid as i32)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "child pid is invalid"))?;
        let fd = pidfd_open(pid, PidfdFlags::empty())?;
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let poll_timeout = Timespec::try_from(remaining).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "child timeout is out of range")
            })?;
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            match poll(&mut fds, Some(&poll_timeout)) {
                Ok(0) => {
                    let _ = self.reap();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "child did not exit before the deadline",
                    ));
                }
                Ok(_) => return self.wait(),
                Err(Errno::INTR) => continue,
                Err(error) => return Err(io::Error::from(error)),
            }
        }
    }

    /// Kill and wait the child exactly once; idempotent.
    pub fn reap(&mut self) -> io::Result<std::process::ExitStatus> {
        match self.0.take() {
            Some(mut child) => {
                let _ = child.kill();
                child.wait()
            }
            None => Err(io::Error::new(io::ErrorKind::Other, "child already reaped")),
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.reap();
    }
}

/// Read the fixture's ready line with a hard deadline. The read happens on a
/// detached thread so the bound is real even when the caller blocks: if the
/// fixture never prints, `TimedOut` is returned instead of hanging.
pub fn read_ready_line(stdout: ChildStdout, deadline: Duration) -> io::Result<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout)
            .read_line(&mut line)
            .map(|_count| line);
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(deadline) {
        Ok(Ok(line)) => Ok(line),
        Ok(Err(error)) => Err(error),
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "fixture did not become ready before the startup deadline",
        )),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::new(
            io::ErrorKind::Other,
            "readiness reader thread terminated without a line",
        )),
    }
}

/// Spawn the private dbus-daemon exactly as the three test fixtures do,
/// owning it from spawn and returning its piped stdout for the bounded
/// readiness read. The daemon config (`bus.conf`) is written into `dir`
/// and the daemon runs with an isolated `HOME`/`TMPDIR` and no host bus
/// addresses in its environment.
pub fn spawn_private_bus(
    dir: &Path,
    address: &str,
) -> io::Result<(ChildGuard, Option<ChildStdout>)> {
    validate_dir(dir);
    let expected = format!("unix:path={}", dir.join("bus").display());
    assert_eq!(
        address, expected,
        "private bus address must target the fixture's safe bus socket"
    );
    let config = dir.join("bus.conf");
    fs::write(
        &config,
        format!(
            "<busconfig><type>session</type><listen>{address}</listen><auth>EXTERNAL</auth>\
             <policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/>\
             <allow send_destination=\"*\"/><allow receive_sender=\"*\"/></policy></busconfig>"
        ),
    )?;
    ChildGuard::spawn(
        Command::new("dbus-daemon")
            .args(["--config-file=bus.conf", "--nofork", "--print-address"])
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir)
            .env("TMPDIR", dir),
    )
}

/// True when the process id no longer exists (reaped, not merely killed).
/// Used by the startup-failure regression to prove no orphan survives.
pub fn process_reaped(pid: u32) -> bool {
    std::fs::metadata(format!("/proc/{pid}")).is_err()
}
