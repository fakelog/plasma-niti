use super::{wifi, Failure, Grant, Operation, Permit, Purpose, Recipient, Store};
use std::sync::{Arc, Weak};
use zbus::{interface, message::Header, Connection};

pub const INTERFACE: &str = "org.niti.MachineSecret1";
pub const PATH: &str = "/org/niti/MachineSecret1";

type Provider = Box<dyn FnOnce(&[u8]) -> Result<(), Failure> + Send>;
type Table = crate::operation::Table<(Permit, Arc<Store>, Provider)>;

pub struct Broker {
    pub(super) connection: Connection,
    pub(super) daemon_uid: u32,
    pub(super) store: Arc<Store>,
    table: Arc<Table>,
    pub(super) current: Arc<wifi::Current>,
}

#[must_use = "dropping the registration revokes the machine operation"]
pub struct Registration {
    table: Weak<Table>,
    slot: u64,
    pub(super) grant: Grant,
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
        let current = Arc::new(wifi::Current::default());
        let service = Service(Arc::downgrade(&table), Arc::downgrade(&current));
        if connection.object_server().at(PATH, service).await
            .map_err(|_| Failure::ServiceUnavailable)?.is_some()
        {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(Self { connection: connection.clone(), daemon_uid, store: Arc::new(store), table, current })
    }

    /// Called only by trusted machine policy, including the fixed Wi-Fi binding.
    /// The provider handoff must be nonblocking.
    pub async fn admit(
        &self,
        id: &str,
        purpose: Purpose,
        reference: [u8; 32],
        provider: impl FnOnce(&[u8]) -> Result<(), Failure> + Send + 'static,
    ) -> Result<Registration, Failure> {
        let operation = Operation::bind(&self.connection, self.daemon_uid, id).await?;
        self.admit_bound(operation, purpose, reference, provider)
    }

    pub(super) fn admit_bound(
        &self,
        operation: Operation,
        purpose: Purpose,
        reference: [u8; 32],
        provider: impl FnOnce(&[u8]) -> Result<(), Failure> + Send + 'static,
    ) -> Result<Registration, Failure> {
        let (grant, permit) = Grant::issue(purpose, reference);
        let slot = self.table.insert(operation, (permit, self.store.clone(), Box::new(provider)))?;
        Ok(Registration { table: Arc::downgrade(&self.table), slot, grant })
    }
}

struct Service(Weak<Table>, Weak<wifi::Current>);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.MachineSecret1.Error")]
enum Error {
    Denied(String),
    Unavailable(String),
    UnsupportedProfile(String),
}

fn denied() -> Error {
    Error::Denied(String::new())
}

fn unavailable() -> Error {
    Error::Unavailable(String::new())
}

impl From<wifi::ProfileError> for Error {
    fn from(error: wifi::ProfileError) -> Self {
        match error {
            wifi::ProfileError::UnsupportedProfile => Self::UnsupportedProfile(String::new()),
            wifi::ProfileError::Unavailable => unavailable(),
        }
    }
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::AuthRequired | Failure::Cancelled => denied(),
            _ => unavailable(),
        }
    }
}

#[interface(name = "org.niti.MachineSecret1")]
impl Service {
    async fn apply(
        &self,
        slot: u64,
        operation_id: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let sender = header.sender().ok_or_else(denied)?;
        let ((mut operation, (mut permit, store, provider)), wifi) = {
            let current = self.1.upgrade().ok_or_else(denied)?;
            let active = current.lock().unwrap();
            let entry = self.0.upgrade()
                .and_then(|table| table.take(slot, sender, operation_id)).ok_or_else(denied)?;
            let wifi = active.admissions.get(&slot).map(|a| a.pending.clone());
            (entry, wifi)
        };
        if let Some(pending) = wifi {
            permit.deadline = Some(pending.deadline);
            let mut revoked = permit.revoked.clone();
            let end = pending.end.clone();
            let recipient = pending.recipient.clone();
            let revoked_probe = permit.revoked.clone();
            let outcome = tokio::select! {
                biased;
                _ = revoked.changed() => Err(denied()),
                _ = end => Err(denied()),
                result = async move {
                    // NM ownership before the credential read.
                    pending.target.verify().await?;
                    // Validity probe immediately after the NM ownership verify,
                    // before the blocking credential read is queued.
                    if pending.expired() || revoked_probe.has_changed().unwrap_or(true) {
                        return Err(denied());
                    }
                    let prepared = operation.prepare_read(store, permit).await?;
                    // Daemon ownership recheck after the credential read.
                    operation.verify().await?;
                    // Validity probe after the daemon recheck.
                    if pending.expired() || revoked_probe.has_changed().unwrap_or(true) {
                        return Err(denied());
                    }
                    prepared.check()?;
                    // Ownership (initiator + NM) unchanged immediately before
                    // disclosing the value to the recipient future: no await
                    // between this recheck, the probes and the disclosure.
                    pending.target.verify().await?;
                    if pending.expired() || revoked_probe.has_changed().unwrap_or(true) {
                        return Err(denied());
                    }
                    prepared.check()?;
                    let result = recipient.disclose(&pending.target, prepared.value()).await;
                    // Recipient failure normalizes to Unavailable — sync and
                    // async recipients alike, including a Cancelled provider
                    // result; the handoff finding never becomes Denied.
                    let result = result.map_err(|_| unavailable());
                    // Post-handoff ownership rechecks.
                    pending.target.verify().await?;
                    operation.verify().await?;
                    // Validity probe after all final verification awaits,
                    // ahead of the final permit check and the success return.
                    if pending.expired() || revoked_probe.has_changed().unwrap_or(true) {
                        return Err(denied());
                    }
                    prepared.check()?;
                    result
                } => result,
            };
            wifi::finish(&self.1, slot);
            outcome
        } else {
            operation.apply(store, permit, provider).await.map_err(Error::from)
        }
    }
}
