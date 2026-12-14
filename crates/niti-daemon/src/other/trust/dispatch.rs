use std::{future::Future, sync::{Arc, Mutex}};

use niti_core::{trust_store::TrustReceiptWire, OperationId};
use zbus::{fdo, interface, message::Header, Connection};

use super::{session, TrustCommand, TrustReceipt};

struct Process {
    connection: String,
    pid: u32,
    fd: zbus::OwnedFd,
}

struct Launch {
    id: String,
    resolve_only: bool,
    sender: String,
    receiver: Option<String>,
    process: Option<Process>,
    initiator_uid: u32,
    operation_id: String,
    credential_id: String,
    trusted: bool,
    peer: Option<String>,
    receipt: Option<TrustReceipt>,
}

#[derive(Clone)]
pub struct TrustDispatch {
    executor_uid: u32,
    active: Arc<Mutex<Option<Launch>>>,
}

struct Armed<'a>(&'a TrustDispatch, &'a str);

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.0.active.lock() {
            if active.as_ref().is_some_and(|entry| entry.id == self.1) {
                *active = None;
            }
        }
    }
}

impl TrustDispatch {
    pub fn new(executor_uid: u32) -> Self {
        Self { executor_uid, active: Arc::default() }
    }

    pub(super) async fn launch(
        &self,
        command: TrustCommand<'_>,
        sender: &str,
        proxy: zbus::Proxy<'_>,
        resolve_only: bool,
    ) -> Option<TrustReceipt> {
        let receiver = proxy.destination().to_string();
        self.offer(command, sender, Some(receiver), resolve_only, |_, id| async move {
            let _ = proxy.call::<_, _, ()>("Launch", &(id,)).await;
        }).await
    }

    pub async fn run<F: Future<Output = ()>>(
        &self,
        command: TrustCommand<'_>,
        sender: &str,
        launch: impl FnOnce(u32, String) -> F,
    ) -> Option<TrustReceipt> {
        self.offer(command, sender, None, false, launch).await
    }

    /// Cancellation revokes the offer but never resolves the durable reservation.
    async fn offer<F: Future<Output = ()>>(
        &self,
        command: TrustCommand<'_>,
        sender: &str,
        receiver: Option<String>,
        resolve_only: bool,
        launch: impl FnOnce(u32, String) -> F,
    ) -> Option<TrustReceipt> {
        let id = OperationId::new().to_string();
        {
            let mut active = self.active.lock().ok()?;
            if active.is_some() {
                return None;
            }
            *active = Some(Launch {
                id: id.clone(),
                resolve_only,
                sender: sender.to_owned(),
                receiver,
                process: None,
                initiator_uid: command.initiator_uid,
                operation_id: command.operation_id.to_owned(),
                credential_id: command.credential_id.to_owned(),
                trusted: command.trusted,
                peer: None,
                receipt: None,
            });
        }
        let _armed = Armed(self, &id);
        launch(command.initiator_uid, id.clone()).await;
        let closed = self.active.lock().ok()?.take()?;
        closed.receipt
    }

    async fn executor(&self, connection: &Connection, header: &Header<'_>) -> fdo::Result<String> {
        let sender = header.sender().ok_or_else(denied)?;
        let uid = fdo::DBusProxy::new(connection).await.map_err(|_| denied())?
            .get_connection_unix_user(sender.to_owned().into()).await.map_err(|_| denied())?;
        if uid != self.executor_uid {
            return Err(denied());
        }
        Ok(sender.to_string())
    }
}

fn denied() -> fdo::Error {
    fdo::Error::AccessDenied("Trust dispatch denied".into())
}

#[interface(name = "org.niti.TrustDispatch1")]
impl TrustDispatch {
    async fn arm(
        &self,
        launch_id: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        let peer = header.sender().ok_or_else(denied)?;
        let creds = fdo::DBusProxy::new(connection).await.map_err(|_| denied())?
            .get_connection_credentials(peer.to_owned().into()).await.map_err(|_| denied())?;
        let mut active = self.active.lock().map_err(|_| denied())?;
        let entry = active.as_mut().ok_or_else(denied)?;
        if entry.id != launch_id || entry.process.is_some() || creds.unix_user_id() != Some(entry.initiator_uid) {
            return Err(denied());
        }
        let pid = creds.process_id().filter(|pid| *pid != 0).ok_or_else(denied)?;
        let fd = creds.into_process_fd().ok_or_else(denied)?;
        session::live(&fd).map_err(|_| denied())?;
        entry.process = Some(Process { connection: peer.to_string(), pid, fd });
        Ok(())
    }

    async fn claim(
        &self,
        launch_id: &str,
        initiator_uid: u32,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(bool, String, String, bool)> {
        let peer = self.executor(connection, &header).await?;
        let (sender, pid) = {
            let active = self.active.lock().map_err(|_| denied())?;
            let entry = active.as_ref().ok_or_else(denied)?;
            if entry.id != launch_id || entry.initiator_uid != initiator_uid || entry.peer.is_some() {
                return Err(denied());
            }
            let process = entry.process.as_ref().ok_or_else(denied)?;
            if process.connection == peer || entry.receiver.as_ref() == Some(&peer) {
                return Err(denied());
            }
            (entry.sender.clone(), process.pid)
        };
        session::verify(connection, &sender, &peer, initiator_uid, Some(pid)).await.map_err(|_| denied())?;
        let mut active = self.active.lock().map_err(|_| denied())?;
        let entry = active.as_mut().ok_or_else(denied)?;
        if entry.id != launch_id || entry.initiator_uid != initiator_uid || entry.peer.is_some() {
            return Err(denied());
        }
        session::live(&entry.process.as_ref().ok_or_else(denied)?.fd).map_err(|_| denied())?;
        entry.peer = Some(peer);
        Ok((entry.resolve_only, entry.operation_id.clone(), entry.credential_id.clone(), entry.trusted))
    }

    async fn complete(
        &self,
        launch_id: &str,
        receipt: TrustReceiptWire,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        let peer = self.executor(connection, &header).await?;
        let mut active = self.active.lock().map_err(|_| denied())?;
        let entry = active.as_mut().ok_or_else(denied)?;
        if entry.id != launch_id || entry.peer.as_ref() != Some(&peer) || entry.receipt.is_some() {
            return Err(denied());
        }
        let receipt = TrustReceipt::try_from(receipt).map_err(|_| denied())?;
        if receipt.operation_id != entry.operation_id
            || receipt.credential_id != entry.credential_id
            || receipt.trusted != entry.trusted
        {
            return Err(denied());
        }
        entry.receipt = Some(receipt);
        Ok(())
    }
}
