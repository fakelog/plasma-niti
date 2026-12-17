use crate::{channel, session::{verify, LOGIN}, Authorization, Failure, Lease, Pending};
use futures::{FutureExt, Stream, StreamExt};
use std::{os::fd::OwnedFd, pin::Pin};
use zbus::{fdo::DBusProxy, names::OwnedUniqueName, Connection, OwnedObjectPath, Proxy};

#[cfg(feature = "secret-service")]
pub mod store;
mod service;
pub use service::{Broker, Registration, INTERFACE, PATH};
pub mod network_manager;
#[cfg(feature = "secret-service")]
pub mod wifi_session;
pub mod client;

pub struct UserChannel {
    pending: Pending,
    connection: Connection,
    sender: OwnedUniqueName,
    uid: u32,
    session: (OwnedUniqueName, OwnedObjectPath),
    changes: Pin<Box<dyn Stream<Item = ()> + Send>>,
}

impl UserChannel {
    /// The trusted admission supplies the initiator's unique name on the system bus.
    pub async fn open(
        connection: &Connection,
        sender: OwnedUniqueName,
        uid: u32,
        authorization: &Authorization,
        ttl_ms: u64,
    ) -> Result<(OwnedFd, Lease, Self), Failure> {
        let denied = |_| Failure::AuthRequired;
        if uid != rustix::process::geteuid().as_raw() {
            return Err(Failure::AuthRequired);
        }
        let broker = connection.unique_name().ok_or(Failure::AuthRequired)?;
        let bus = DBusProxy::new(connection).await.map_err(denied)?;
        let owners = bus.receive_name_owner_changed_with_args(&[(0, LOGIN)]).await.map_err(denied)?;
        let session = verify(connection, sender.as_str(), broker.as_str(), uid, None)
            .await.map_err(|_| Failure::AuthRequired)?;
        let properties = Proxy::new_owned(connection.clone(), session.0.clone(), session.1.clone(),
            "org.freedesktop.DBus.Properties").await.map_err(denied)?;
        let updates = properties.receive_signal("PropertiesChanged").await.map_err(denied)?
            .filter(|signal| {
                type Update = (String, std::collections::HashMap<String, zbus::OwnedVariant>, Vec<String>);
                let invalid = match signal.body().deserialize::<Update>() {
                    Ok((interface, changed, removed)) => interface == "org.freedesktop.login1.Session"
                        && changed.keys().chain(&removed).any(|key| matches!(key.as_str(), "Active" | "Remote" | "User")),
                    Err(_) => true,
                };
                std::future::ready(invalid)
            });
        let disconnect = bus.receive_name_owner_changed_with_args(&[(0, sender.as_str())]).await
            .map_err(denied)?;
        let changes = futures::stream::select(owners.map(|_| ()), updates.map(|_| ()));
        let changes = futures::stream::select(changes, disconnect.map(|_| ()));
        let (fd, lease, pending) = channel(authorization, ttl_ms)?;
        let mut bound = Self {
            pending, connection: connection.clone(), sender, uid, session, changes: Box::pin(changes),
        };
        Self::revalidate(connection, &bound.sender, uid, &bound.session).await?;
        if bound.changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok((fd, lease, bound))
    }

    async fn revalidate(
        connection: &Connection,
        sender: &OwnedUniqueName,
        uid: u32,
        expected: &(OwnedUniqueName, OwnedObjectPath),
    ) -> Result<(), Failure> {
        let broker = connection.unique_name().ok_or(Failure::AuthRequired)?;
        let session = verify(connection, sender.as_str(), broker.as_str(), uid, None)
            .await.map_err(|_| Failure::AuthRequired)?;
        if expected != &session {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }

    pub(in crate::user) async fn read(&mut self) -> Result<(Box<crate::Buffer>, usize), Failure> {
        let check = Self::revalidate(&self.connection, &self.sender, self.uid, &self.session);
        self.pending.receive_checked(async { self.changes.next().await; }, check).await
    }

    pub(crate) fn reader(&self) -> crate::Reader {
        self.pending.reader()
    }

    pub async fn receive(
        mut self,
        commit: impl FnOnce(&[u8]) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let (buffer, size) = self.read().await?;
        commit(&buffer.0[..size])
    }
}
