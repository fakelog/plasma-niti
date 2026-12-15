use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use niti_core::{ApiError, OperationId, Result};
use tokio::sync::oneshot;
use zbus::{
    names::{OwnedUniqueName, UniqueName},
    OwnedFd,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Use {
    WifiPsk,
    WifiEap,
    VpnEap,
}

impl Use {
    fn purpose(self) -> &'static str {
        match self {
            Self::WifiPsk => "wifi_psk",
            Self::WifiEap | Self::VpnEap => "eap_secret",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Scope {
    User { uid: u32, session: String },
    Machine,
}

#[derive(Clone)]
pub struct Request {
    pub operation: OperationId,
    pub sender: OwnedUniqueName,
    pub uid: u32,
    pub scope: Scope,
    pub usage: Use,
}

pub type Channel = (OwnedFd, String, u64);

pub struct Admission {
    pub scope: Scope,
    pub usage: Use,
    pub deadline: tokio::time::Instant,
    pub outcome: tokio::sync::oneshot::Receiver<Result<()>>,
}

pub trait Policy: Send + Sync {
    /// Bind the broker's outcome to this operation, never to a client-supplied scope.
    fn prepare(
        &self,
        profile: &niti_core::Profile,
        operation: &OperationId,
        sender: &UniqueName<'_>,
        uid: u32,
    ) -> Result<Option<Admission>>;
}

#[async_trait]
pub trait Broker: Send + Sync {
    /// Nonblocking handoff. The broker owns the reader and revalidates scope before commit.
    fn open(&self, request: &Request) -> Result<Channel>;
    /// Asynchronous handoff for brokers that await a remote step before completing the open.
    /// Dropping this future cancels the wait; `revoke` closes any pending channel.
    async fn open_async(&self, request: &Request) -> Result<Channel> {
        self.open(request)
    }
    /// Nonblocking and serialized with open for this registration only.
    fn revoke(&self, request: &Request);
}

enum Claim {
    Idle,
    Opening(oneshot::Sender<()>),
    Active(tokio::time::Instant),
    Revoked,
}

impl Claim {
    fn needs_revoke(&self, operation_deadline: Option<tokio::time::Instant>) -> bool {
        match self {
            Self::Revoked => false,
            Self::Idle => operation_deadline.is_some(),
            Self::Opening(_) | Self::Active(_) => true,
        }
    }
}

struct Entry {
    request: Request,
    broker: Arc<dyn Broker>,
    claim: Claim,
    operation_deadline: Option<tokio::time::Instant>,
}

type Table = Arc<Mutex<HashMap<String, Ticket>>>;

#[derive(Clone)]
pub struct Operations {
    table: Table,
    user: Arc<dyn Broker>,
    machine: Arc<dyn Broker>,
    pub(crate) policy: Option<Arc<dyn Policy>>,
}

#[must_use]
pub struct Registration {
    table: Table,
    id: String,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let ticket = self.table.lock().unwrap().get(&self.id).cloned().unwrap();
        let entry = ticket.0.lock().unwrap().take().unwrap();
        let revoke = entry.claim.needs_revoke(entry.operation_deadline);
        let cancel = match entry.claim {
            Claim::Opening(sender) => Some(sender),
            _ => None,
        };
        if revoke {
            entry.broker.revoke(&entry.request);
        }
        if let Some(sender) = cancel {
            let _ = sender.send(());
        }
        self.table.lock().unwrap().remove(&self.id);
    }
}

impl Operations {
    pub fn new(user: Arc<dyn Broker>, machine: Arc<dyn Broker>) -> Self {
        Self {
            table: Table::default(),
            user,
            machine,
            policy: None,
        }
    }

    pub fn with_policy(mut self, policy: Arc<dyn Policy>) -> Self {
        self.policy = Some(policy);
        self
    }

    pub fn register(&self, request: Request) -> Result<Registration> {
        self.register_until(request, None)
    }

    pub(crate) fn register_until(
        &self,
        request: Request,
        operation_deadline: Option<tokio::time::Instant>,
    ) -> Result<Registration> {
        let broker = match &request.scope {
            Scope::User { uid, session } if *uid == request.uid && !session.is_empty() => {
                &self.user
            }
            Scope::User { .. } => return Err(ApiError::InvalidArg),
            Scope::Machine => &self.machine,
        };
        let id = request.operation.as_str().to_owned();
        if id.is_empty() {
            return Err(ApiError::InvalidArg);
        }
        let mut table = self.table.lock().unwrap();
        if table.contains_key(&id) {
            return Err(ApiError::Conflict);
        }
        let entry = Entry {
            request,
            broker: broker.clone(),
            claim: Claim::Idle,
            operation_deadline,
        };
        table.insert(id.clone(), Ticket(Arc::new(Mutex::new(Some(entry)))));
        Ok(Registration {
            table: self.table.clone(),
            id,
        })
    }

    pub(super) fn snapshot(&self, id: &str) -> Option<Ticket> {
        self.table.lock().unwrap().get(id).cloned()
    }
}

// The same operation ID can be registered again while polkit is awaiting a reply.
#[derive(Clone)]
pub(super) struct Ticket(Arc<Mutex<Option<Entry>>>);

struct PendingGuard {
    ticket: Arc<Mutex<Option<Entry>>>,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut guard = self.ticket.lock().unwrap();
        let Some(entry) = guard.as_mut() else { return };
        if matches!(entry.claim, Claim::Opening(_)) {
            entry.broker.revoke(&entry.request);
            entry.claim = Claim::Idle;
        }
    }
}

enum OpenOutcome {
    Cancelled,
    Expired,
    Completed(Result<Channel>),
}

impl Ticket {
    pub(super) async fn open(
        self,
        purpose: &str,
        sender: Option<&UniqueName<'_>>,
        uid: Option<u32>,
    ) -> Result<Channel> {
        let (request, broker, mut cancel, operation_deadline) = {
            let mut guard = self.0.try_lock().map_err(|_| ApiError::Conflict)?;
            let entry = guard.as_mut().ok_or(ApiError::InvalidArg)?;
            let request = &entry.request;
            if Some(request.uid) != uid
                || sender.map(|name| name.as_str()) != Some(request.sender.as_str())
                || purpose != request.usage.purpose()
            {
                return Err(ApiError::InvalidArg);
            }
            let now = tokio::time::Instant::now();
            if entry.operation_deadline.is_some_and(|end| now >= end) {
                return Err(ApiError::InvalidArg);
            }
            match &entry.claim {
                Claim::Opening(_) => return Err(ApiError::Conflict),
                Claim::Revoked => return Err(ApiError::InvalidArg),
                Claim::Active(deadline) => {
                    if now < *deadline {
                        return Err(ApiError::Conflict);
                    }
                    entry.broker.revoke(&entry.request);
                }
                Claim::Idle => {}
            }
            let (cancel_tx, cancel_rx) = oneshot::channel();
            entry.claim = Claim::Opening(cancel_tx);
            (
                entry.request.clone(),
                entry.broker.clone(),
                cancel_rx,
                entry.operation_deadline,
            )
        };
        let _pending = PendingGuard {
            ticket: self.0.clone(),
        };
        let outcome = {
            let mut open = broker.open_async(&request);
            match operation_deadline {
                Some(deadline) => tokio::select! {
                    biased;
                    _ = &mut cancel => OpenOutcome::Cancelled,
                    _ = tokio::time::sleep_until(deadline) => OpenOutcome::Expired,
                    result = &mut open => OpenOutcome::Completed(result),
                },
                None => tokio::select! {
                    biased;
                    _ = &mut cancel => OpenOutcome::Cancelled,
                    result = &mut open => OpenOutcome::Completed(result),
                },
            }
        };
        let mut guard = self.0.lock().unwrap();
        let Some(entry) = guard.as_mut() else {
            return Err(ApiError::InvalidArg);
        };
        match outcome {
            OpenOutcome::Cancelled => {
                if matches!(entry.claim, Claim::Opening(_)) {
                    entry.broker.revoke(&entry.request);
                    entry.claim = Claim::Revoked;
                }
                Err(ApiError::InvalidArg)
            }
            OpenOutcome::Expired => {
                if matches!(entry.claim, Claim::Opening(_)) {
                    entry.broker.revoke(&entry.request);
                    entry.claim = Claim::Revoked;
                }
                Err(ApiError::InvalidArg)
            }
            OpenOutcome::Completed(result) => {
                if !matches!(entry.claim, Claim::Opening(_)) {
                    return Err(ApiError::Conflict);
                }
                let channel = match result {
                    Ok(channel) => channel,
                    Err(error) => {
                        entry.claim = Claim::Idle;
                        return Err(error);
                    }
                };
                let now = tokio::time::Instant::now();
                if entry.operation_deadline.is_some_and(|end| now >= end) {
                    entry.broker.revoke(&entry.request);
                    entry.claim = Claim::Revoked;
                    return Err(ApiError::InvalidArg);
                }
                let deadline = now.checked_add(std::time::Duration::from_millis(channel.2));
                if channel.1.is_empty() || channel.2 == 0 || deadline.is_none() {
                    entry.broker.revoke(&entry.request);
                    entry.claim = Claim::Idle;
                    return Err(ApiError::ServiceUnavailable);
                }
                entry.claim = Claim::Active(deadline.unwrap());
                Ok(channel)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct AsyncBroker {
        entered: Notify,
        release: Notify,
        revokes: AtomicUsize,
        outcome: Mutex<Option<Result<Channel>>>,
    }

    impl AsyncBroker {
        fn new(outcome: Option<Result<Channel>>) -> Arc<Self> {
            Arc::new(Self {
                entered: Notify::new(),
                release: Notify::new(),
                revokes: AtomicUsize::new(0),
                outcome: Mutex::new(outcome),
            })
        }
    }

    #[async_trait::async_trait]
    impl Broker for AsyncBroker {
        fn open(&self, _: &Request) -> Result<Channel> {
            panic!("async broker must use open_async")
        }

        async fn open_async(&self, _: &Request) -> Result<Channel> {
            self.entered.notify_one();
            self.release.notified().await;
            self.outcome
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Err(ApiError::ServiceUnavailable))
        }

        fn revoke(&self, _: &Request) {
            self.revokes.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn request(usage: Use) -> Request {
        Request {
            operation: OperationId::new(),
            sender: OwnedUniqueName::try_from(":1.1").unwrap(),
            uid: 1000,
            scope: Scope::Machine,
            usage,
        }
    }

    fn sender() -> zbus::names::UniqueName<'static> {
        zbus::names::UniqueName::from_static_str(":1.1").unwrap()
    }

    fn channel() -> Result<Channel> {
        let (_reader, writer) =
            std::os::unix::net::UnixStream::pair().map_err(|_| ApiError::ServiceUnavailable)?;
        Ok((
            zbus::OwnedFd::from(std::os::fd::OwnedFd::from(writer)),
            OperationId::new().to_string(),
            30000,
        ))
    }

    #[tokio::test]
    async fn opening_claim_rejects_a_second_authorize_while_open_is_pending() {
        let broker = AsyncBroker::new(Some(channel()));
        let operations = Operations::new(Arc::new(EndpointLike), broker.clone());
        let req = request(Use::WifiPsk);
        let id = req.operation.clone();
        let _registration = operations.register(req).unwrap();
        let ticket = operations.snapshot(id.as_str()).unwrap();
        let first = {
            let ticket = ticket.clone();
            tokio::spawn(async move { ticket.open("wifi_psk", Some(&sender()), Some(1000)).await })
        };
        broker.entered.notified().await;
        assert!(matches!(
            ticket
                .clone()
                .open("wifi_psk", Some(&sender()), Some(1000))
                .await,
            Err(ApiError::Conflict)
        ));
        broker.release.notify_one();
        let (_, token, ttl) = first.await.unwrap().unwrap();
        assert!(!token.is_empty());
        assert_eq!(ttl, 30000);
        assert_eq!(broker.revokes.load(Ordering::SeqCst), 0);
    }

    struct EndpointLike;
    impl Broker for EndpointLike {
        fn open(&self, _: &Request) -> Result<Channel> {
            Err(ApiError::ServiceUnavailable)
        }
        fn revoke(&self, _: &Request) {}
    }

    #[tokio::test]
    async fn dropping_the_registration_cancels_an_opening_claim_and_revokes_once() {
        let broker = AsyncBroker::new(None);
        let operations = Operations::new(Arc::new(EndpointLike), broker.clone());
        let req = request(Use::WifiPsk);
        let id = req.operation.clone();
        let registration = operations.register(req).unwrap();
        let ticket = operations.snapshot(id.as_str()).unwrap();
        let pending =
            tokio::spawn(async move { ticket.open("wifi_psk", Some(&sender()), Some(1000)).await });
        broker.entered.notified().await;
        drop(registration);
        assert_eq!(pending.await.unwrap(), Err(ApiError::InvalidArg));
        assert_eq!(broker.revokes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn expired_operation_deadline_aborts_opening_and_revokes_once() {
        let broker = AsyncBroker::new(None);
        let operations = Operations::new(Arc::new(EndpointLike), broker.clone());
        let req = request(Use::WifiPsk);
        let id = req.operation.clone();
        let registration = operations
            .register_until(
                req,
                Some(tokio::time::Instant::now() + std::time::Duration::from_millis(30)),
            )
            .unwrap();
        let ticket = operations.snapshot(id.as_str()).unwrap();
        let result = ticket.open("wifi_psk", Some(&sender()), Some(1000)).await;
        assert_eq!(result, Err(ApiError::InvalidArg));
        assert_eq!(broker.revokes.load(Ordering::SeqCst), 1);
        // The revoked claim stays refused, and dropping the registration adds no revoke.
        let ticket = operations.snapshot(id.as_str()).unwrap();
        assert_eq!(
            ticket.open("wifi_psk", Some(&sender()), Some(1000)).await,
            Err(ApiError::InvalidArg)
        );
        drop(registration);
        assert_eq!(broker.revokes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dropped_open_future_cancels_through_the_pending_guard() {
        let broker = AsyncBroker::new(None);
        let operations = Operations::new(Arc::new(EndpointLike), broker.clone());
        let req = request(Use::WifiPsk);
        let id = req.operation.clone();
        let _registration = operations.register(req).unwrap();
        let ticket = operations.snapshot(id.as_str()).unwrap();
        let sender = sender();
        let mut open = Box::pin(ticket.open("wifi_psk", Some(&sender), Some(1000)));
        let polled = tokio::select! {
            _ = &mut open => false,
            _ = broker.entered.notified() => true,
        };
        assert!(polled);
        drop(open);
        assert_eq!(broker.revokes.load(Ordering::SeqCst), 1);
    }
}
