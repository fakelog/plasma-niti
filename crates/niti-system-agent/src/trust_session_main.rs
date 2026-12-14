use std::process::{Command, Stdio};

use niti_core::trust_store::dispatch::{LaunchRequest, SessionRunner, TrustLauncher};
use niti_core::ApiError;
use nix::unistd::{geteuid, getuid};
use zbus::{connection::Builder, Connection};

struct Session;

#[async_trait::async_trait]
impl SessionRunner for Session {
    async fn run(&self, request: LaunchRequest) -> niti_core::Result<()> {
        tokio::task::spawn_blocking(move || {
            let mut child = Command::new("/usr/lib/niti/niti-trust-session")
                .arg("arm")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| ApiError::ServiceUnavailable)?;
            let sent = request.send(child.stdin.take().expect("piped stdin"));
            let status = child.wait().map_err(|_| ApiError::ServiceUnavailable)?;
            sent?;
            status.success().then_some(()).ok_or(ApiError::ServiceUnavailable)
        })
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let uid = getuid();
    if uid.is_root() || uid != geteuid() {
        return Err("unprivileged session required".into());
    }
    let daemon_uid = niti_system_agent::daemon_uid_of("niti")?;
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => {
            let name = format!("org.niti.TrustLauncher1.u{uid}");
            let connection = Builder::system()
                .serve_at("/org/niti/TrustLauncher1", TrustLauncher::new(daemon_uid, Session))
                .name(name.as_str())
                .build()
                .await?;
            let registration = TrustLauncher::watch_registration(&connection, &name).await?;
            tokio::select! {
                result = registration => result?,
                result = tokio::signal::ctrl_c() => result?,
            }
        }
        (Some(mode), None) if mode == "arm" => {
            let request = LaunchRequest::receive(std::io::stdin().lock(), daemon_uid)?;
            let mut command = Command::new("/usr/bin/pkexec");
            command.env_clear().args(["--disable-internal-agent", "/usr/lib/niti/niti-helper", "trust-dispatch"]);
            request.exec(Connection::system().await?, &mut command).await?;
        }
        _ => return Err("invalid session arguments".into()),
    }
    Ok(())
}
