use super::{Authorization, Failure, Lease, UserChannel};
use crate::operation::Operation;
use futures::StreamExt;
use std::sync::{Arc, Weak};
use tokio::sync::oneshot;
use zbus::{interface, message::Header, names::OwnedUniqueName, Connection, OwnedFd};

pub const INTERFACE: &str = "org.niti.UserSecret1";
pub const PATH: &str = "/org/niti/UserSecret1";

struct Entry {
    writer: OwnedFd,
    channel: UserChannel,
    send: oneshot::Sender<UserChannel>,
}

type Table = crate::operation::Table<Entry>;

pub struct Broker {
    connection: Connection,
    daemon_uid: u32,
    table: Arc<Table>,
}

#[must_use = "dropping the registration revokes the user channel"]
pub struct Registration {
    table: Weak<Table>,
    slot: u64,
    _lease: Lease,
    pub(crate) reader: crate::Reader,
    #[cfg(feature = "secret-service")]
    pub(super) deadline: tokio::time::Instant,
}

impl Registration {
    pub fn slot(&self) -> u64 {
        self.slot
    }

    pub(crate) fn reader(&self) -> crate::Reader {
        self.reader.clone()
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(table) = self.table.upgrade() {
            table.revoke(self.slot);
        }
    }
}

impl Broker {
    pub async fn register(connection: &Connection, daemon_uid: u32) -> Result<Self, Failure> {
        let table = Arc::new(Table::new());
        if connection.object_server().at(PATH, Service(Arc::downgrade(&table))).await
            .map_err(|_| Failure::ServiceUnavailable)?.is_some()
        {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(Self { connection: connection.clone(), daemon_uid, table })
    }

    pub(crate) fn revoke_slot(&self, slot: u64) {
        self.table.revoke(slot);
    }

    pub async fn admit(
        &self,
        id: &str,
        initiator: OwnedUniqueName,
        authorization: &Authorization,
        ttl_ms: u64,
    ) -> Result<(Registration, oneshot::Receiver<UserChannel>), Failure> {
        let mut operation = Operation::bind(&self.connection, self.daemon_uid, id).await?;
        let uid = rustix::process::geteuid().as_raw();
        let (writer, lease, channel) = UserChannel::open(
            &self.connection, initiator, uid, authorization, ttl_ms,
        ).await?;
        operation.verify().await?;
        #[cfg(feature = "secret-service")]
        let deadline = channel.pending.deadline;
        let (send, receive) = oneshot::channel();
        let reader = channel.reader();
        let slot = self.table.insert(operation, Entry { writer: writer.into(), channel, send })?;
        Ok((Registration {
            table: Arc::downgrade(&self.table), slot, _lease: lease, reader,
            #[cfg(feature = "secret-service")]
            deadline,
        }, receive))
    }
}

struct Service(Weak<Table>);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.UserSecret1.Error")]
enum Error {
    Denied(String),
    Unavailable(String),
}

#[interface(name = "org.niti.UserSecret1")]
impl Service {
    async fn open(&self, slot: u64, operation_id: &str, #[zbus(header)] header: Header<'_>)
        -> Result<OwnedFd, Error>
    {
        let denied = || Error::Denied(String::new());
        let sender = header.sender().ok_or_else(denied)?;
        let (mut operation, Entry { writer, mut channel, send }) = self.0.upgrade()
            .and_then(|table| table.take(slot, sender, operation_id)).ok_or_else(denied)?;
        UserChannel::revalidate(&channel.connection, &channel.sender, channel.uid, &channel.session)
            .await.map_err(|_| denied())?;
        operation.verify().await.map_err(|_| denied())?;
        channel.pending.check_live().map_err(|_| denied())?;
        if channel.reader().is_closed() { return Err(denied()); }
        use futures::FutureExt;
        if channel.changes.next().now_or_never().is_some() {
            return Err(denied());
        }
        channel.changes = Box::pin(futures::stream::select(channel.changes, operation.changes()));
        send.send(channel).map_err(|_| Error::Unavailable(String::new()))?;
        Ok(writer)
    }
}
