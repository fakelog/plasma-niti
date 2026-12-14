use std::{future::Future, sync::{Arc, Mutex}};

use niti_core::{trust_store::TrustReceiptWire, OperationId};
use zbus::{fdo, interface, message::Header, Connection};

use super::{TrustCommand, TrustReceipt};

struct Launch {
    id: String,
    sender: String,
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

    /// The coordinator holds its writer gate until the launcher exits. Cancellation
    /// revokes the offer but never resolves the durable reservation.
    pub async fn run<F: Future<Output = ()>>(
        &self,
        command: TrustCommand<'_>,
        sender: &str,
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
                sender: sender.to_owned(),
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
    async fn claim(
        &self,
        launch_id: &str,
        initiator_uid: u32,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(String, String, bool)> {
        let peer = self.executor(connection, &header).await?;
        let sender = {
            let active = self.active.lock().map_err(|_| denied())?;
            let entry = active.as_ref().ok_or_else(denied)?;
            if entry.id != launch_id || entry.initiator_uid != initiator_uid || entry.peer.is_some() {
                return Err(denied());
            }
            entry.sender.clone()
        };
        super::session::verify(connection, &sender, &peer, initiator_uid).await.map_err(|_| denied())?;
        let mut active = self.active.lock().map_err(|_| denied())?;
        let entry = active.as_mut().ok_or_else(denied)?;
        if entry.id != launch_id || entry.initiator_uid != initiator_uid || entry.peer.is_some() {
            return Err(denied());
        }
        entry.peer = Some(peer);
        Ok((entry.operation_id.clone(), entry.credential_id.clone(), entry.trusted))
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
