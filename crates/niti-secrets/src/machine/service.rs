use super::{Failure, Grant, Operation, Purpose, Store};
use std::{
    collections::HashMap,
    sync::{atomic::{AtomicU64, Ordering}, Arc, Mutex, Weak},
};
use zbus::{interface, message::Header, Connection};

pub const INTERFACE: &str = "org.niti.MachineSecret1";
pub const PATH: &str = "/org/niti/MachineSecret1";

type Provider = Box<dyn FnOnce(&[u8]) -> Result<(), Failure> + Send>;
type Table = Mutex<HashMap<u64, (Operation, Provider)>>;

pub struct Broker {
    connection: Connection,
    daemon_uid: u32,
    store: Arc<Store>,
    table: Arc<Table>,
}

#[must_use = "dropping the registration revokes the machine operation"]
pub struct Registration {
    table: Weak<Table>,
    slot: u64,
    _grant: Grant,
}

impl Registration {
    pub fn slot(&self) -> u64 {
        self.slot
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(table) = self.table.upgrade() {
            let entry = table.lock().unwrap().remove(&self.slot);
            drop(entry);
        }
    }
}

impl Broker {
    pub async fn register(
        connection: &Connection,
        daemon_uid: u32,
        store: Store,
    ) -> Result<Self, Failure> {
        let table = Arc::new(Table::default());
        let service = Service(Arc::downgrade(&table));
        if connection.object_server().at(PATH, service).await
            .map_err(|_| Failure::ServiceUnavailable)?.is_some()
        {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(Self { connection: connection.clone(), daemon_uid, store: Arc::new(store), table })
    }

    /// Called only by trusted machine policy. No wire method creates a registration.
    /// The provider handoff must be nonblocking.
    pub async fn admit(
        &self,
        id: &str,
        purpose: Purpose,
        reference: [u8; 32],
        provider: impl FnOnce(&[u8]) -> Result<(), Failure> + Send + 'static,
    ) -> Result<Registration, Failure> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let (grant, permit) = Grant::issue(purpose, reference);
        let operation = Operation::bind(
            &self.connection, self.daemon_uid, id, self.store.clone(), permit,
        ).await?;
        let slot = NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Failure::ServiceUnavailable)?;
        self.table.lock().unwrap().insert(slot, (operation, Box::new(provider)));
        Ok(Registration { table: Arc::downgrade(&self.table), slot, _grant: grant })
    }
}

struct Service(Weak<Table>);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.MachineSecret1.Error")]
enum Error {
    Denied(String),
    Unavailable(String),
}

#[interface(name = "org.niti.MachineSecret1")]
impl Service {
    async fn apply(
        &self,
        slot: u64,
        operation_id: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let denied = || Error::Denied(String::new());
        let sender = header.sender().ok_or_else(denied)?;
        let (operation, provider) = {
            let table = self.0.upgrade().ok_or_else(denied)?;
            let mut entries = table.lock().unwrap();
            let (operation, _) = entries.get(&slot).ok_or_else(denied)?;
            if !operation.matches(sender, operation_id) {
                return Err(denied());
            }
            entries.remove(&slot).unwrap()
        };
        operation.apply(provider).await.map_err(|failure| match failure {
            Failure::AuthRequired | Failure::Cancelled => denied(),
            _ => Error::Unavailable(String::new()),
        })
    }
}
