use super::{network_manager::{Target, WifiOperation}, Broker};
use crate::{operation::Operation, Authorization, Failure};
use futures::{future::BoxFuture, FutureExt};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;
use zbus::{interface, message::Header, names::OwnedUniqueName, Connection, OwnedObjectPath};

pub const PATH: &str = "/org/niti/UserWifi1";
pub const INTERFACE: &str = "org.niti.UserWifi1";
type Connect = dyn Fn() -> BoxFuture<'static, zbus::Result<Connection>> + Send + Sync;
type Current = Arc<Mutex<Option<Admission>>>;

struct Admission {
    slot: u64,
    id: String,
    owner: OwnedUniqueName,
    start: Option<oneshot::Sender<()>>,
    outcome: Option<oneshot::Receiver<Result<(), Failure>>>,
    grant: Option<Authorization>,
}

struct Session {
    broker: Broker,
    daemon_uid: u32,
    provider_uid: u32,
    connect: Arc<Connect>,
    current: Current,
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.UserWifi1.Error")]
enum Error {
    Denied(String),
    Busy(String),
    Cancelled(String),
    Unavailable(String),
}

fn denied() -> Error {
    Error::Denied(String::new())
}

fn error(failure: Failure) -> Error {
    match failure {
        Failure::AuthRequired | Failure::InvalidArg => denied(),
        Failure::Cancelled => Error::Cancelled(String::new()),
        Failure::ServiceUnavailable => Error::Unavailable(String::new()),
    }
}

pub async fn register<F, Fut>(
    bus: &Connection,
    daemon_uid: u32,
    provider_uid: u32,
    connect: F,
) -> Result<(), Failure>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = zbus::Result<Connection>> + Send + 'static,
{
    let session = Session {
        broker: Broker::register(bus, daemon_uid).await?,
        daemon_uid,
        provider_uid,
        connect: Arc::new(move || connect().boxed()),
        current: Arc::new(Mutex::new(None)),
    };
    if bus.object_server().at(PATH, session).await.map_err(|_| Failure::ServiceUnavailable)?.is_some() {
        return Err(Failure::ServiceUnavailable);
    }
    Ok(())
}

impl Admission {
    fn matches(&self, header: &Header<'_>, slot: u64, id: &str) -> bool {
        self.slot == slot && self.id == id
            && header.sender().map(|s| s.as_str()) == Some(self.owner.as_str())
    }
}

async fn execute(
    operation: WifiOperation,
    mut identity: Operation,
    start: oneshot::Receiver<()>,
    connect: Arc<Connect>,
) -> Result<(), Failure> {
    let deadline = operation.deadline();
    let prepare = async {
        start.await.map_err(|_| Failure::Cancelled)?;
        connect().await.map_err(|_| Failure::ServiceUnavailable)
    };
    let dedicated = tokio::select! {
        biased;
        _ = operation.revoked() => return Err(Failure::Cancelled),
        _ = identity.invalidated() => return Err(Failure::AuthRequired),
        _ = tokio::time::sleep_until(deadline) => return Err(Failure::ServiceUnavailable),
        ready = prepare => ready?,
    };
    operation.run_bound(dedicated, identity).await
}

#[interface(name = "org.niti.UserWifi1")]
impl Session {
    async fn prepare(
        &self,
        operation_id: &str,
        initiator: &str,
        uuid: &str,
        ssid: &str,
        device: OwnedObjectPath,
        ttl_ms: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] bus: &Connection,
    ) -> Result<u64, Error> {
        let sender = header.sender().ok_or_else(denied)?;
        let mut identity = Operation::bind(bus, self.daemon_uid, operation_id).await.map_err(error)?;
        if !identity.matches(sender, operation_id) || uuid.is_empty() || ssid.is_empty()
            || device.as_str() == "/" || ttl_ms == 0
        {
            return Err(denied());
        }
        let target = Target { provider_uid: self.provider_uid, uuid: uuid.into(), ssid: ssid.into(), device };
        let grant = Authorization::granted();
        let operation = self.broker.admit_wifi(operation_id, initiator.try_into().map_err(|_| denied())?,
            &grant, ttl_ms, target).await.map_err(error)?;
        identity.verify().await.map_err(error)?;
        let slot = operation.slot();
        let (start, started) = oneshot::channel();
        let (done, outcome) = oneshot::channel();
        let mut current = self.current.lock().unwrap();
        if current.is_some() {
            return Err(Error::Busy(String::new()));
        }
        *current = Some(Admission {
            slot, id: operation_id.into(), owner: sender.to_owned().into(), start: Some(start),
            outcome: Some(outcome), grant: Some(grant),
        });
        let state = self.current.clone();
        let connect = self.connect.clone();
        tokio::spawn(async move {
            let mut result = execute(operation, identity, started, connect).await;
            let mut guard = state.lock().unwrap();
            if let Some(entry) = guard.take() {
                if entry.grant.is_none() && result.is_err() {
                    result = Err(Failure::Cancelled);
                }
            }
            let _ = done.send(result);
        });
        Ok(slot)
    }

    async fn run(&self, slot: u64, operation_id: &str, #[zbus(header)] header: Header<'_>)
        -> Result<(), Error>
    {
        let outcome = {
            let mut current = self.current.lock().unwrap();
            let entry = current.as_mut().filter(|e| e.matches(&header, slot, operation_id)).ok_or_else(denied)?;
            entry.start.take().ok_or_else(denied)?.send(()).map_err(|_| denied())?;
            entry.outcome.take().ok_or_else(denied)?
        };
        outcome.await.map_err(|_| Error::Unavailable(String::new()))?.map_err(error)
    }

    fn cancel(&self, slot: u64, operation_id: &str, #[zbus(header)] header: Header<'_>)
        -> Result<(), Error>
    {
        let mut current = self.current.lock().unwrap();
        let entry = current.as_mut().filter(|e| e.matches(&header, slot, operation_id)).ok_or_else(denied)?;
        entry.grant.take().ok_or_else(denied)?;
        entry.start.take();
        Ok(())
    }
}
