use std::error::Error;

use niti_system_agent::{Config, SystemAgentService, OBJECT_PATH, WELL_KNOWN_NAME};
use tokio::signal::ctrl_c;
use zbus::{connection::Builder, Connection};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = Config::from_env()?;

    let connection = if config.use_session_bus {
        Builder::session().build().await?
    } else {
        Connection::system().await?
    };

    let service = if config.use_session_bus {
        SystemAgentService::new(config.daemon_uid)
    } else {
        SystemAgentService::new_system(config.daemon_uid)
    };
    let _object_server = connection.object_server().at(OBJECT_PATH, service).await?;
    connection.request_name(WELL_KNOWN_NAME).await?;

    println!(
        "niti-system-agent started on {} for daemon uid {}",
        if config.use_session_bus {
            "session bus"
        } else {
            "system bus"
        },
        config.daemon_uid
    );

    ctrl_c().await?;
    println!("Shutting down...");

    Ok(())
}
