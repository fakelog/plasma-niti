use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use niti_core::{ApiError, OperationId, Result};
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

pub trait Broker: Send + Sync {
    /// Nonblocking handoff. The broker owns the reader and revalidates scope before commit.
    fn open(&self, request: &Request) -> Result<Channel>;
    /// Nonblocking and serialized with open for this registration only.
    fn revoke(&self, request: &Request);
}

struct Entry {
    request: Request,
    broker: Arc<dyn Broker>,
    claimed_until: Option<std::time::Instant>,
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
        if entry.claimed_until.is_some() || entry.operation_deadline.is_some() {
            entry.broker.revoke(&entry.request);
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
            Scope::User { uid, session } if *uid == request.uid && !session.is_empty() => &self.user,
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
            claimed_until: None,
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

impl Ticket {
    pub(super) fn open(
        self,
        purpose: &str,
        sender: Option<&UniqueName<'_>>,
        uid: Option<u32>,
    ) -> Result<Channel> {
        let mut guard = self.0.try_lock().map_err(|_| ApiError::Conflict)?;
        let entry = guard.as_mut().ok_or(ApiError::InvalidArg)?;
        let request = &entry.request;
        if Some(request.uid) != uid
            || sender.map(|name| name.as_str()) != Some(request.sender.as_str())
            || purpose != request.usage.purpose()
        {
            return Err(ApiError::InvalidArg);
        }
        if entry.operation_deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
            return Err(ApiError::InvalidArg);
        }
        if let Some(deadline) = entry.claimed_until {
            if std::time::Instant::now() < deadline {
                return Err(ApiError::Conflict);
            }
            entry.broker.revoke(request);
            entry.claimed_until = None;
        }
        let channel = entry.broker.open(request)?;
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(channel.2));
        if channel.1.is_empty() || channel.2 == 0 || deadline.is_none() {
            entry.broker.revoke(request);
            return Err(ApiError::ServiceUnavailable);
        }
        entry.claimed_until = deadline;
        Ok(channel)
    }
}
