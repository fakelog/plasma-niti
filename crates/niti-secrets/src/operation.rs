use crate::Failure;
use futures::{FutureExt, Stream, StreamExt};
use std::{collections::HashMap, io::Read, pin::Pin, sync::{atomic::{AtomicU64, Ordering}, Mutex}, time::{SystemTime, UNIX_EPOCH}};
use zbus::{fdo::DBusProxy, names::{OwnedUniqueName, UniqueName}, Connection};

const DAEMON: &str = "org.niti.v1";

struct Slots<T> {
    entries: HashMap<u64, (Operation, T)>,
    next: u32,
}

pub(crate) struct Table<T> {
    slots: Mutex<Slots<T>>,
    generation: u32,
}

fn generation() -> u32 {
    static INSTANCE: AtomicU64 = AtomicU64::new(0);
    let instance = INSTANCE.fetch_add(1, Ordering::Relaxed) as u32;
    let mut bytes = [0u8; 4];
    let random = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map(|_| u32::from_ne_bytes(bytes))
        .unwrap_or_else(|_| {
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|value| value.as_nanos() as u32)
                .unwrap_or(0);
            time ^ std::process::id().wrapping_mul(0x9e37_79b9)
        });
    random ^ instance.rotate_left(16)
}

impl<T> Table<T> {
    pub fn new() -> Self {
        Self {
            slots: Mutex::new(Slots { entries: HashMap::new(), next: 1 }),
            generation: generation(),
        }
    }

    pub fn insert(&self, operation: Operation, entry: T) -> Result<u64, Failure> {
        let mut slots = self.slots.lock().unwrap();
        let counter = slots.next;
        slots.next = counter.checked_add(1).ok_or(Failure::ServiceUnavailable)?;
        let slot = (u64::from(self.generation) << 32) | u64::from(counter);
        slots.entries.insert(slot, (operation, entry));
        Ok(slot)
    }

    pub fn take(&self, slot: u64, sender: &UniqueName<'_>, id: &str) -> Option<(Operation, T)> {
        let mut slots = self.slots.lock().unwrap();
        if !slots.entries.get(&slot)?.0.matches(sender, id) {
            return None;
        }
        slots.entries.remove(&slot)
    }

    pub fn revoke(&self, slot: u64) {
        let entry = self.slots.lock().unwrap().entries.remove(&slot);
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
