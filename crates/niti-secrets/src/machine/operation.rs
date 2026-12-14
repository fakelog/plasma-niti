use super::{Failure, Permit, Store};
use futures::{FutureExt, Stream, StreamExt};
use std::{pin::Pin, sync::Arc};
use zbus::{fdo::DBusProxy, names::{OwnedUniqueName, UniqueName}, Connection};

const DAEMON: &str = "org.niti.v1";

/// A machine policy decision is valid for one operation and one daemon ownership epoch.
pub struct Operation {
    id: String,
    owner: OwnedUniqueName,
    changes: Pin<Box<dyn Stream<Item = ()> + Send>>,
    connection: Connection,
    permit: Option<Permit>,
    store: Arc<Store>,
}

impl Operation {
    pub async fn bind(
        connection: &Connection,
        daemon_uid: u32,
        operation: &str,
        store: Arc<Store>,
        permit: Permit,
    ) -> Result<Self, Failure> {
        if operation.is_empty() {
            return Err(Failure::InvalidArg);
        }
        let bus = DBusProxy::new(connection).await.map_err(|_| Failure::ServiceUnavailable)?;
        let mut changes = Box::pin(bus.receive_name_owner_changed_with_args(&[(0, DAEMON)]).await
            .map_err(|_| Failure::ServiceUnavailable)?.map(|_| ()));
        let owner = bus.get_name_owner(DAEMON.try_into().unwrap()).await
            .map_err(|_| Failure::AuthRequired)?;
        let uid = bus.get_connection_unix_user(owner.clone().into()).await
            .map_err(|_| Failure::AuthRequired)?;
        if uid != daemon_uid || changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok(Self {
            id: operation.to_owned(),
            owner,
            changes,
            connection: connection.clone(),
            permit: Some(permit),
            store,
        })
    }

    /// `sender` comes from the header on the bound bus. The provider handoff
    /// must be nonblocking; only file I/O runs on the blocking worker.
    pub async fn apply(
        &mut self,
        sender: &UniqueName<'_>,
        operation: &str,
        provider: impl FnOnce(&[u8]) -> Result<(), Failure> + Send,
    ) -> Result<(), Failure> {
        if sender.as_str() != self.owner.as_str() || operation != self.id {
            return Err(Failure::AuthRequired);
        }
        let permit = self.permit.take().ok_or(Failure::AuthRequired)?;
        let store = self.store.clone();
        let prepared = tokio::task::spawn_blocking(move || store.prepare(permit)).await
            .map_err(|_| Failure::ServiceUnavailable)?;
        let bus = DBusProxy::new(&self.connection).await.map_err(|_| Failure::ServiceUnavailable)?;
        if bus.get_name_owner(DAEMON.try_into().unwrap()).await.ok().as_ref() != Some(&self.owner)
            || self.changes.next().now_or_never().is_some()
        {
            return Err(Failure::AuthRequired);
        }
        prepared?.dispatch(provider)
    }
}
