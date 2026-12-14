use super::transaction::{resolve, set_trust, Backend, Change, Finished, Outcome};
use crate::errors::Error;
use zbus::{fdo::DBusProxy, names::{BusName, OwnedUniqueName}, Connection, Proxy};

pub const DAEMON: &str = "org.niti.v1";
pub const PATH: &str = "/org/niti/TrustDispatch1";
pub const INTERFACE: &str = "org.niti.TrustDispatch1";

pub type TrustReceiptWire = (String, String, bool, String);

fn unavailable<T>(_: T) -> Error {
    Error::ServiceUnavailable
}

pub async fn daemon(bus: &DBusProxy<'_>, uid: u32) -> Result<OwnedUniqueName, Error> {
    let name = BusName::try_from(DAEMON).map_err(unavailable)?;
    let owner = bus.get_name_owner(name).await.map_err(unavailable)?;
    if bus.get_connection_unix_user(owner.clone().into()).await.map_err(unavailable)? != uid
        || bus.get_name_owner(BusName::try_from(DAEMON).map_err(unavailable)?).await.map_err(unavailable)? != owner
    {
        return Err(Error::ServiceUnavailable);
    }
    Ok(owner)
}

pub fn validate_launch_id(id: &str) -> Result<(), Error> {
    let uuid = uuid::Uuid::parse_str(id).map_err(|_| Error::InvalidArg)?;
    if uuid.get_version_num() != 4 || uuid.get_variant() != uuid::Variant::RFC4122 || uuid.to_string() != id {
        return Err(Error::InvalidArg);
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

pub fn write_helper_input(output: impl std::io::Write, id: String) -> Result<(), Error> {
    validate_launch_id(&id)?;
    let payload = LaunchPayload::LaunchId(id);
    serde_json::to_writer(output, &HelperRequest::Dispatch { payload }).map_err(unavailable)
}

pub fn read_helper_input(input: impl std::io::Read) -> Result<String, Error> {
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
        (&mut json).deserialize_map(Envelope).map_err(|_| Error::InvalidArg)?;
    json.end().map_err(|_| Error::InvalidArg)?;
    validate_launch_id(&id)?;
    Ok(id)
}

/// The caller supplies the installed daemon UID and the initiator of elevation,
/// not identities from a request payload. Open the writer only after Claim.
pub async fn execute<B: Backend, G: std::ops::DerefMut<Target = B>>(
    connection: &Connection,
    daemon_uid: u32,
    initiator_uid: u32,
    launch_id: &str,
    open: impl FnOnce(&Change, bool) -> Result<G, Error>,
) -> Result<(), Error> {
    let bus = DBusProxy::new(connection).await.map_err(unavailable)?;
    let name = BusName::try_from(DAEMON).map_err(unavailable)?;
    let owner = daemon(&bus, daemon_uid).await?;
    let proxy = Proxy::new(connection, owner.as_str(), PATH, INTERFACE).await.map_err(unavailable)?;
    let (resolve_only, operation_id, credential_id, trusted): (bool, String, String, bool) = proxy
        .call("Claim", &(launch_id, initiator_uid))
        .await
        .map_err(unavailable)?;
    if bus.get_name_owner(name).await.map_err(unavailable)? != owner {
        return Err(Error::ServiceUnavailable);
    }
    let change = Change { operation_id, credential_id, trusted };
    let receipt = execute_change(&mut *open(&change, resolve_only)?, &change, resolve_only)?;
    proxy.call("Complete", &(launch_id, receipt)).await.map_err(unavailable)
}

fn execute_change(backend: &mut impl Backend, change: &Change, resolve_only: bool) -> Result<TrustReceiptWire, Error> {
    if resolve_only {
        resolve(backend, change).map_err(unavailable)?;
    } else {
        if backend.pending().map_err(unavailable)?.is_some() {
            return Err(Error::ServiceUnavailable);
        }
        // A rollback or a missing CA can also have a definitive journal entry.
        let _ = set_trust(backend, change);
    }
    let finished = backend.finished(&change.operation_id).map_err(unavailable)?
        .filter(|entry| entry.change == *change)
        .ok_or(Error::ServiceUnavailable)?;
    if backend.pending().map_err(unavailable)?.is_some() {
        return Err(Error::ServiceUnavailable);
    }
    receipt(finished).map_err(unavailable)
}

pub fn receipt(finished: Finished) -> Result<TrustReceiptWire, Error> {
    let outcome = match finished.outcome {
        Ok(Outcome::Applied) => "Applied",
        Ok(Outcome::Unchanged) => "Unchanged",
        Ok(Outcome::NotApplied) => "NotApplied",
        Err(Error::Failed) => "RolledBack",
        Err(Error::NotFound) => "NotFound",
        Err(err) => return Err(err),
    };
    let change = finished.change;
    Ok((change.operation_id, change.credential_id, change.trusted, outcome.into()))
}
