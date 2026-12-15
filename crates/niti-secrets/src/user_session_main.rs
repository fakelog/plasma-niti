use niti_secrets::user::wifi_session;
use nix::unistd::{geteuid, getuid, User};
use zbus::Connection;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let uid = getuid();
    if uid.is_root() || uid != geteuid() || std::env::args_os().len() != 1 {
        return Err("unprivileged user session required".into());
    }
    let daemon = User::from_name("niti")?.ok_or("daemon account missing")?.uid;
    if daemon.is_root() || daemon == uid {
        return Err("distinct daemon account required".into());
    }
    let bus = Connection::system().await?;
    wifi_session::register(&bus, daemon.as_raw(), 0, Connection::system).await
        .map_err(|_| "session broker unavailable")?;
    bus.request_name(format!("org.niti.UserSecret1.u{uid}").as_str()).await?;
    tokio::signal::ctrl_c().await?;
    Ok(())
}
