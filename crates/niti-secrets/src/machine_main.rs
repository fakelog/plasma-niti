//! Machine secret broker entrypoint: `niti-machine-secret`.
//!
//! Runs the `org.niti.MachineSecret1` broker on the system bus for the machine
//! Wi-Fi contour (api/CURRENT.md §5.1): registers `/org/niti/MachineWifi1`
//! (`Prepare`/`Cancel`) and `/org/niti/MachineSecret1` (`Apply`) on the owned
//! well-known name `org.niti.MachineSecret1`.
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
//! - machine-wifi bindings are loaded from the fixed `/etc/niti` directory
//!   (openat2, `RESOLVE_NO_SYMLINKS`); a missing file is an empty table and the
//!   broker starts (Prepare then refuses with Unavailable); any other
//!   `Bindings::load` error is fail-closed and the service refuses to start;
//! - the Wi-Fi provider handoff is fixed and unavailable in Phase 1:
//!   `provider_uid` is the constant 0 (NetworkManager runs as root) and the
//!   recipient is a fixed stub that refuses with `Failure::ServiceUnavailable`
//!   without reading or logging the value. Phase 1 has no NetworkManager
//!   activation, so Apply is an explicit refusal and never leaks the secret;
//! - no `login1`, no user-session contour, no `secret-service` feature, and no
//!   secret values are logged;
//! - the `Arc<Broker>` returned by `Broker::register_wifi` is held for the
//!   whole service lifetime (the registered D-Bus objects keep only weak
//!   references to it); dropping it would revoke the broker state immediately
//!   after registration and turn every `Prepare` into `Denied`;
//! - shutdown waits for `SIGINT`/`SIGTERM` (tokio `ctrl_c` and unix `SIGTERM`)
//!   and only then returns, releasing the broker.

use niti_secrets::machine::{Bindings, Broker, Store};
use niti_secrets::Failure;
use nix::unistd::User;
use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
use rustix::process::{geteuid, getuid};
use std::env;
use std::fs::File;
use std::path::Path;
use zbus::Connection;

/// NetworkManager runs as root; the fixed recipient UID is 0 and is never
/// taken from D-Bus, the environment or arguments.
const PROVIDER_UID: u32 = 0;

/// The single machine-wifi binding table location, fixed by the contract
/// (api/CURRENT.md §5.1.6); never supplied by a caller.
const BINDINGS_DIRECTORY: &str = "/etc/niti";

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

    // Machine-wifi bindings: fail-closed on an invalid table, empty on absence.
    // The strict production loader is the only path: it returns an empty table
    // when `/etc/niti` or `machine-wifi.conf` is absent (the broker then starts
    // and `Prepare` refuses with `Unavailable`) and fails closed on any other
    // error (unreadable directory, wrong type or ownership — root:root only —
    // or malformed contents). No fallback, no owner substitution, no test-only
    // API is used here.
    let bindings = Bindings::load(Path::new(BINDINGS_DIRECTORY)).map_err(|_| "bindings table invalid")?;

    let bus = Connection::system().await?;
    // Phase 1: fixed NetworkManager provider UID and a fixed recipient stub.
    // The handoff inside Apply refuses without reading the value; no NetworkManager
    // activation exists yet, so a successful Apply is not offered to callers.
    let recipient = |_: &niti_secrets::machine::WifiTarget, _: &[u8]| Err(Failure::ServiceUnavailable);
    // The broker is kept alive for the whole service run: the D-Bus objects
    // registered above hold only weak references to it.
    let _broker = Broker::register_wifi(&bus, daemon.as_raw(), store, bindings, PROVIDER_UID, recipient)
        .await
        .map_err(|_| "machine broker unavailable")?;
    bus.request_name("org.niti.MachineSecret1").await?;

    shutdown_signal().await;
    Ok(())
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
