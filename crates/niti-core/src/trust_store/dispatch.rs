use super::{TrustReceipt, TrustReceiptWire};
use crate::{ApiError, Result};
use niti_helper::managed_trust::transaction::{set_trust, Backend, Change};
use zbus::{fdo::DBusProxy, names::BusName, Connection, Proxy};

const DAEMON: &str = "org.niti.v1";
const PATH: &str = "/org/niti/TrustDispatch1";
const INTERFACE: &str = "org.niti.TrustDispatch1";

fn unavailable<T>(_: T) -> ApiError {
    ApiError::ServiceUnavailable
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
    let owner = bus.get_name_owner(name.clone()).await.map_err(unavailable)?;
    let uid = bus.get_connection_unix_user(owner.clone().into()).await.map_err(unavailable)?;
    if uid != daemon_uid {
        return Err(ApiError::ServiceUnavailable);
    }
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
