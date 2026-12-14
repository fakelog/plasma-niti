use crate::{ApiError, Result};
use futures::{FutureExt, StreamExt};
use niti_helper::managed_trust::dispatch::{daemon, validate_launch_id, write_helper_input, DAEMON, INTERFACE, PATH};
use zbus::{fdo::{self, DBusProxy}, interface, message::Header, names::{BusName, OwnedUniqueName}, Connection, Proxy};

fn unavailable<T>(_: T) -> ApiError {
    ApiError::ServiceUnavailable
}

pub struct LaunchRequest {
    owner: OwnedUniqueName,
    daemon_uid: u32,
    id: String,
}

impl LaunchRequest {
    pub fn send(self, input: impl std::io::Write) -> Result<()> {
        serde_json::to_writer(input, &(self.owner.as_str(), self.id)).map_err(unavailable)
    }

    pub fn receive(input: impl std::io::Read, daemon_uid: u32) -> Result<Self> {
        let (owner, id): (OwnedUniqueName, String) =
            serde_json::from_reader(input).map_err(|_| ApiError::InvalidArg)?;
        validate_launch_id(&id).map_err(ApiError::from_helper_error)?;
        Ok(Self { owner, daemon_uid, id })
    }

    pub async fn exec(self, connection: Connection, command: &mut std::process::Command) -> Result<()> {
        use std::os::unix::process::CommandExt;

        let input = self.helper_input(&connection).await?;
        connection.close().await.map_err(unavailable)?;
        Err(unavailable(command.stdin(input).exec()))
    }

    async fn helper_input(self, connection: &Connection) -> Result<std::process::Stdio> {
        let id = self.arm(connection).await?;
        let (reader, writer) = std::io::pipe().map_err(unavailable)?;
        write_helper_input(writer, id).map_err(ApiError::from_helper_error)?;
        Ok(reader.into())
    }

    pub async fn arm(self, connection: &Connection) -> Result<String> {
        let bus = DBusProxy::new(connection).await.map_err(unavailable)?;
        let mut changes = bus.receive_name_owner_changed_with_args(&[(0, DAEMON)]).await.map_err(unavailable)?;
        if daemon(&bus, self.daemon_uid).await.map_err(unavailable)? != self.owner || changes.next().now_or_never().is_some() {
            return Err(ApiError::ServiceUnavailable);
        }
        let proxy = Proxy::new(connection, self.owner.as_str(), PATH, INTERFACE).await.map_err(unavailable)?;
        proxy.call::<_, _, ()>("Arm", &(&self.id,)).await.map_err(unavailable)?;
        if daemon(&bus, self.daemon_uid).await.map_err(unavailable)? != self.owner || changes.next().now_or_never().is_some() {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(self.id)
    }
}

#[async_trait::async_trait]
pub trait SessionRunner: Send + Sync {
    async fn run(&self, request: LaunchRequest) -> Result<()>;
}

pub struct TrustLauncher {
    daemon_uid: u32,
    runner: Box<dyn SessionRunner>,
}

impl TrustLauncher {
    pub async fn watch_registration<'a>(
        connection: &'a Connection, name: &'a str,
    ) -> Result<impl std::future::Future<Output = Result<()>> + 'a> {
        let bus = DBusProxy::new(connection).await.map_err(unavailable)?;
        let mut changes = bus.receive_name_owner_changed_with_args(&[(0, name)]).await.map_err(unavailable)?;
        let owner = bus.get_name_owner(BusName::try_from(name).map_err(unavailable)?).await.map_err(unavailable)?;
        if connection.unique_name() != Some(&owner) {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(async move {
            changes.next().await;
            Err(ApiError::ServiceUnavailable)
        })
    }

    pub fn new(daemon_uid: u32, runner: impl SessionRunner + 'static) -> Self {
        Self { daemon_uid, runner: Box::new(runner) }
    }

    async fn authorize(&self, connection: &Connection, header: &Header<'_>) -> fdo::Result<OwnedUniqueName> {
        let denied = || fdo::Error::AccessDenied("Trust launch denied".into());
        let sender = header.sender().ok_or_else(denied)?;
        let bus = DBusProxy::new(connection).await.map_err(|_| denied())?;
        let mut changes = bus.receive_name_owner_changed_with_args(&[(0, DAEMON)]).await.map_err(|_| denied())?;
        let owner = daemon(&bus, self.daemon_uid).await.map_err(|_| denied())?;
        if owner.as_str() != sender.as_str() || changes.next().now_or_never().is_some() {
            return Err(denied());
        }
        Ok(owner)
    }
}

#[interface(name = "org.niti.TrustLauncher1")]
impl TrustLauncher {
    async fn ready(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<bool> {
        self.authorize(connection, &header).await?;
        Ok(true)
    }

    async fn launch(
        &self,
        launch_id: String,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        let owner = self.authorize(connection, &header).await?;
        self.runner.run(LaunchRequest { owner, daemon_uid: self.daemon_uid, id: launch_id }).await
            .map_err(|_| fdo::Error::Failed("Trust launch failed".into()))
    }
}
