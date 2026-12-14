use super::{TrustReceipt, TrustReceiptWire};
use crate::{ApiError, Result};
use futures::{FutureExt, StreamExt};
use niti_helper::managed_trust::transaction::{set_trust, Backend, Change};
use zbus::{fdo::{self, DBusProxy}, interface, message::Header, names::{BusName, OwnedUniqueName}, Connection, Proxy};

const DAEMON: &str = "org.niti.v1";
const PATH: &str = "/org/niti/TrustDispatch1";
const INTERFACE: &str = "org.niti.TrustDispatch1";

fn unavailable<T>(_: T) -> ApiError {
    ApiError::ServiceUnavailable
}

async fn daemon(bus: &DBusProxy<'_>, uid: u32) -> Result<OwnedUniqueName> {
    let name = BusName::try_from(DAEMON).map_err(unavailable)?;
    let owner = bus.get_name_owner(name).await.map_err(unavailable)?;
    if bus.get_connection_unix_user(owner.clone().into()).await.map_err(unavailable)? != uid
        || bus.get_name_owner(BusName::try_from(DAEMON).map_err(unavailable)?).await.map_err(unavailable)? != owner
    {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(owner)
}

pub struct LaunchRequest {
    owner: OwnedUniqueName,
    daemon_uid: u32,
    id: String,
}

fn validate_launch_id(id: &str) -> Result<()> {
    let uuid = uuid::Uuid::parse_str(id).map_err(|_| ApiError::InvalidArg)?;
    if uuid.get_version_num() != 4 || uuid.get_variant() != uuid::Variant::RFC4122 || uuid.to_string() != id {
        return Err(ApiError::InvalidArg);
    }
    Ok(())
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(tag = "action", deny_unknown_fields)]
enum HelperRequest {
    #[serde(rename = "trust_dispatch")]
    Dispatch { payload: LaunchPayload },
}

#[derive(serde::Deserialize, serde::Serialize)]
enum LaunchPayload {
    #[serde(rename = "launch_id")]
    LaunchId(String),
}

pub fn read_helper_input(input: impl std::io::Read) -> Result<String> {
    use serde::{de::{MapAccess, Visitor, value::MapAccessDeserializer}, Deserialize, Deserializer};

    struct Envelope;
    impl<'de> Visitor<'de> for Envelope {
        type Value = HelperRequest;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a trust dispatch object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> std::result::Result<Self::Value, M::Error> {
            HelperRequest::deserialize(MapAccessDeserializer::new(map))
        }
    }

    let mut json = serde_json::Deserializer::from_reader(input);
    let HelperRequest::Dispatch { payload: LaunchPayload::LaunchId(id) } =
        (&mut json).deserialize_map(Envelope).map_err(|_| ApiError::InvalidArg)?;
    json.end().map_err(|_| ApiError::InvalidArg)?;
    validate_launch_id(&id)?;
    Ok(id)
}

impl LaunchRequest {
    pub fn send(self, input: impl std::io::Write) -> Result<()> {
        serde_json::to_writer(input, &(self.owner.as_str(), self.id)).map_err(unavailable)
    }

    pub fn receive(input: impl std::io::Read, daemon_uid: u32) -> Result<Self> {
        let (owner, id): (OwnedUniqueName, String) =
            serde_json::from_reader(input).map_err(|_| ApiError::InvalidArg)?;
        validate_launch_id(&id)?;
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
        let payload = LaunchPayload::LaunchId(id);
        serde_json::to_writer(writer, &HelperRequest::Dispatch { payload }).map_err(unavailable)?;
        Ok(reader.into())
    }

    pub async fn arm(self, connection: &Connection) -> Result<String> {
        let bus = DBusProxy::new(connection).await.map_err(unavailable)?;
        let mut changes = bus.receive_name_owner_changed_with_args(&[(0, DAEMON)]).await.map_err(unavailable)?;
        if daemon(&bus, self.daemon_uid).await? != self.owner || changes.next().now_or_never().is_some() {
            return Err(ApiError::ServiceUnavailable);
        }
        let proxy = Proxy::new(connection, self.owner.as_str(), PATH, INTERFACE).await.map_err(unavailable)?;
        proxy.call::<_, _, ()>("Arm", &(&self.id,)).await.map_err(unavailable)?;
        if daemon(&bus, self.daemon_uid).await? != self.owner || changes.next().now_or_never().is_some() {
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

/// The caller supplies the installed daemon UID and the initiator of elevation,
/// not identities from a request payload. Open the writer only after Claim.
pub async fn execute<B: Backend, G: std::ops::DerefMut<Target = B>>(
    connection: &Connection,
    daemon_uid: u32,
    initiator_uid: u32,
    launch_id: &str,
    open: impl FnOnce() -> Result<G>,
) -> Result<()> {
    let bus = DBusProxy::new(connection).await.map_err(unavailable)?;
    let name = BusName::try_from(DAEMON).map_err(unavailable)?;
    let owner = daemon(&bus, daemon_uid).await?;
    let proxy = Proxy::new(connection, owner.as_str(), PATH, INTERFACE).await.map_err(unavailable)?;
    let (operation_id, credential_id, trusted): (String, String, bool) = proxy
        .call("Claim", &(launch_id, initiator_uid))
        .await
        .map_err(unavailable)?;
    if bus.get_name_owner(name).await.map_err(unavailable)? != owner {
        return Err(ApiError::ServiceUnavailable);
    }
    let change = Change { operation_id, credential_id, trusted };
    let receipt = apply(&mut *open()?, &change)?;
    proxy.call("Complete", &(launch_id, receipt)).await.map_err(unavailable)
}

fn apply(backend: &mut impl Backend, change: &Change) -> Result<TrustReceiptWire> {
    if backend.pending().map_err(unavailable)?.is_some() {
        return Err(ApiError::ServiceUnavailable);
    }
    // A rollback or a missing CA can also have a definitive journal entry.
    let _ = set_trust(backend, change);
    let finished = backend.finished(&change.operation_id).map_err(unavailable)?
        .filter(|entry| entry.change == *change)
        .ok_or(ApiError::ServiceUnavailable)?;
    if backend.pending().map_err(unavailable)?.is_some() {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(TrustReceipt::try_from(finished).map_err(unavailable)?.into())
}
