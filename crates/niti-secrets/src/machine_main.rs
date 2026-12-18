//! Machine secret broker entrypoint: `niti-machine-secret`.
//!
//! Exposes only `MachineSecret1.Apply` on the system bus. Without a machine
//! Wi-Fi recipient there must be no admission that could read a PSK (ADR 0017).
//!
//! Hardening and contract notes:
//! - accepts no arguments; refuses to run as root or with a mismatched euid
//!   (mirrors `user_session_main.rs`);
//! - the daemon account `niti` must exist and be a distinct non-root account:
//!   its UID is the `daemon_uid` the broker verifies callers against — the
//!   value comes from the system account database, never from D-Bus/env;
//! - the credentials directory is taken only from the `CREDENTIALS_DIRECTORY`
//!   variable the supervisor (systemd) supplies; the path must be absolute and
//!   a directory, is opened symlink-free (`O_NOFOLLOW`/`RESOLVE_NO_SYMLINKS`),
//!   and is handed to `Store::new` as a descriptor — no path from arguments or
//!   D-Bus is ever used, and the process never falls back to a root-owned path;
//! - no `login1`, no user-session contour, no `secret-service` feature, and no
//!   secret values are logged;
//! - shutdown waits for `SIGINT`/`SIGTERM` (tokio `ctrl_c` and unix `SIGTERM`)
//!   and only then returns, releasing the broker.

use niti_secrets::machine::{Broker, Store};
use nix::unistd::User;
use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
use rustix::process::{geteuid, getuid};
use std::env;
use std::fs::File;
use std::path::Path;
use zbus::Connection;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().len() != 1 {
        return Err("niti-machine-secret accepts no arguments".into());
    }
    let uid = getuid();
    let euid = geteuid();
    if uid.is_root() || uid != euid {
        return Err("unprivileged machine broker required".into());
    }
    // The daemon account the broker verifies callers against. It must exist
    // and differ from this process; the UID is read from the account database,
    // not from any request.
    let daemon = User::from_name("niti")?.ok_or("daemon account missing")?.uid;
    if daemon.is_root() || daemon.as_raw() == uid.as_raw() {
        return Err("distinct daemon account required".into());
    }

    // Credentials directory: descriptor from the supervisor only.
    let credentials = env::var("CREDENTIALS_DIRECTORY").map_err(|_| "credentials directory not supplied")?;
    let credentials_path = Path::new(&credentials);
    if !credentials_path.is_absolute() {
        return Err("credentials directory must be absolute".into());
    }
    let credentials_dir = openat2(
        CWD,
        credentials_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| "credentials directory not openable")?;
    let store = Store::new(File::from(credentials_dir)).map_err(|_| "credentials directory not usable")?;

    let bus = Connection::system().await?;
    let _broker = register(&bus, daemon.as_raw(), store).await?;

    shutdown_signal().await;
    Ok(())
}

pub(crate) async fn register(
    bus: &Connection,
    daemon_uid: u32,
    store: Store,
) -> Result<Broker, Box<dyn std::error::Error>> {
    let broker = Broker::register(bus, daemon_uid, store)
        .await
        .map_err(|_| "machine broker unavailable")?;
    bus.request_name("org.niti.MachineSecret1").await?;
    Ok(broker)
}

/// Waits for `SIGINT` (ctrl_c) or, on Unix, `SIGTERM` from the supervisor.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                tokio::signal::ctrl_c().await.ok();
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok();
    }
}
