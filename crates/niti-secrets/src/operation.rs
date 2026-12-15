use crate::Failure;
use futures::{FutureExt, Stream, StreamExt};
use std::{collections::HashMap, pin::Pin, sync::{atomic::{AtomicU64, Ordering}, Mutex}};
use zbus::{fdo::DBusProxy, names::{OwnedUniqueName, UniqueName}, Connection};

const DAEMON: &str = "org.niti.v1";

pub(crate) struct Table<T>(Mutex<HashMap<u64, (Operation, T)>>);

impl<T> Table<T> {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    pub fn insert(&self, operation: Operation, entry: T) -> Result<u64, Failure> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let slot = NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Failure::ServiceUnavailable)?;
        self.0.lock().unwrap().insert(slot, (operation, entry));
        Ok(slot)
    }

    pub fn take(&self, slot: u64, sender: &UniqueName<'_>, id: &str) -> Option<(Operation, T)> {
        let mut entries = self.0.lock().unwrap();
        if !entries.get(&slot)?.0.matches(sender, id) {
            return None;
        }
        entries.remove(&slot)
    }

    pub fn revoke(&self, slot: u64) {
        let entry = self.0.lock().unwrap().remove(&slot);
        drop(entry);
    }
}

pub(crate) struct Operation {
    id: String,
    owner: OwnedUniqueName,
    changes: Pin<Box<dyn Stream<Item = ()> + Send>>,
    connection: Connection,
}

impl Operation {
    pub async fn bind(
        connection: &Connection,
        daemon_uid: u32,
        operation: &str,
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
        })
    }

    pub(super) fn matches(&self, sender: &UniqueName<'_>, operation: &str) -> bool {
        sender.as_str() == self.owner.as_str() && operation == self.id
    }

    pub(crate) async fn verify(&mut self) -> Result<(), Failure> {
        let bus = DBusProxy::new(&self.connection).await.map_err(|_| Failure::ServiceUnavailable)?;
        if bus.get_name_owner(DAEMON.try_into().unwrap()).await.ok().as_ref() != Some(&self.owner)
            || self.changes.next().now_or_never().is_some()
        {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }

    #[cfg(feature = "secret-service")]
    pub(crate) async fn invalidated(&mut self) {
        self.changes.next().await;
    }

    pub(crate) fn changes(self) -> impl Stream<Item = ()> + Send {
        self.changes
    }
}
