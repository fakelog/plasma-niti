use super::{Failure, Grant, Operation, Permit, Purpose, Store};
use std::sync::{Arc, Weak};
use zbus::{interface, message::Header, Connection};

pub const INTERFACE: &str = "org.niti.MachineSecret1";
pub const PATH: &str = "/org/niti/MachineSecret1";

type Provider = Box<dyn FnOnce(&[u8]) -> Result<(), Failure> + Send>;
type Table = crate::operation::Table<(Permit, Arc<Store>, Provider)>;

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
            table.revoke(self.slot);
        }
    }
}

impl Broker {
    pub async fn register(
        connection: &Connection,
        daemon_uid: u32,
        store: Store,
    ) -> Result<Self, Failure> {
        let table = Arc::new(Table::new());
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
        let (grant, permit) = Grant::issue(purpose, reference);
        let operation = Operation::bind(&self.connection, self.daemon_uid, id).await?;
        let slot = self.table.insert(operation, (permit, self.store.clone(), Box::new(provider)))?;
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
        let (operation, (permit, store, provider)) = self.0.upgrade()
            .and_then(|table| table.take(slot, sender, operation_id)).ok_or_else(denied)?;
        operation.apply(store, permit, provider).await.map_err(|failure| match failure {
            Failure::AuthRequired | Failure::Cancelled => denied(),
            _ => Error::Unavailable(String::new()),
        })
    }
}
