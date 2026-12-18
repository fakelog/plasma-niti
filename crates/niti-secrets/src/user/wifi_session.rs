use super::{network_manager::{self, Binding, Dispatch, Target, WifiOperation}, store::Stage, Broker};
use crate::{operation::Operation, Authorization, Failure};
use futures::{future::BoxFuture, FutureExt, StreamExt};
use futures::stream::BoxStream;
use std::{collections::{HashMap, VecDeque}, sync::{Arc, Mutex}};
use tokio::{sync::{mpsc, oneshot}, time::Instant};
use zbus::{fdo::DBusProxy, interface, message::Header, names::OwnedUniqueName, Connection, OwnedObjectPath};

pub const PATH: &str = "/org/niti/UserWifi1";
pub const INTERFACE: &str = "org.niti.UserWifi1";
type Connect = dyn Fn() -> BoxFuture<'static, zbus::Result<Connection>> + Send + Sync;
type Current = Arc<Mutex<CurrentState>>;
type Reply = oneshot::Sender<Result<(), Failure>>;
type Receipt = Result<OwnedObjectPath, Failure>;
type SessionId = (OwnedUniqueName, OwnedObjectPath);

const RETAINED_RESOLVED: usize = 64;
const MAX_RETIRED: usize = 64;
// Finite per-slot capacity for pending `Cancel` replies. A slot accepts at
// most this many unprocessed cancellation replies; any further concurrent
// `Cancel` is rejected immediately with the existing retryable
// `ServiceUnavailable` instead of queuing it. One slot, one waiter in flight.
const MAX_PENDING_CANCELLATIONS: usize = 1;

struct Entry {
    id: String,
    owner: OwnedUniqueName,
    birth: u64,
    device: OwnedObjectPath,
    phase: Phase,
}

struct CurrentState {
    entries: HashMap<u64, Entry>,
    resolved: VecDeque<u64>,
    daemon_changes: BoxStream<'static, ()>,
    epoch: u64,
}

impl CurrentState {
    // Drain the subscribed stream in the same critical section as slot
    // authorization. A loss and reacquisition by the same unique name must
    // invalidate old slots even when GetNameOwner already sees that name again.
    fn daemon_epoch(&mut self) -> Result<u64, Error> {
        while let Some(event) = self.daemon_changes.next().now_or_never() {
            event.ok_or_else(denied)?;
            self.epoch = self.epoch.checked_add(1).ok_or_else(denied)?;
        }
        Ok(self.epoch)
    }

    fn authorized(&mut self, slot: u64, header: &Header<'_>, id: &str) -> Result<&mut Entry, Error> {
        let epoch = self.daemon_epoch()?;
        let entry = self.entries.get_mut(&slot).ok_or_else(denied)?;
        if entry.id != id || entry.birth != epoch
            || header.sender().map(|s| s.as_str()) != Some(entry.owner.as_str()) {
            return Err(denied());
        }
        Ok(entry)
    }

    // Only resolved actions need one acknowledgement. Concluded slots can be
    // discarded immediately: Table never reuses a slot and missing means Denied.
    fn resolve(&mut self, slot: u64) {
        let entry = self.entries.get_mut(&slot).unwrap();
        if let Phase::Live(live) = &mut entry.phase {
            live.reader.close();
        }
        entry.phase = Phase::Resolved;
        self.resolved.push_back(slot);
        if self.resolved.len() > RETAINED_RESOLVED {
            let old = self.resolved.pop_front().unwrap();
            self.entries.remove(&old);
        }
    }

    fn retired_count(&self) -> usize {
        self.entries.values().filter(|e| matches!(e.phase, Phase::Retired(_))).count()
    }

    fn available(&self, device: &OwnedObjectPath) -> bool {
        self.retired_count() < MAX_RETIRED && !self.entries.values().any(|e| {
            e.busy() || (matches!(e.phase, Phase::Retired(_)) && e.device == *device)
        })
    }
}

enum Phase {
    Live(Box<Admission>),
    Retired(Box<Dispatch>),
    Cleaning(mpsc::Sender<Reply>),
    Resolved,
}

enum Decision {
    Save(Reply),
    Discard(Reply),
}

struct Admission {
    initiator: OwnedUniqueName,
    session: SessionId,
    start: Option<oneshot::Sender<()>>,
    /// MED-130 barrier: the worker sends its readiness (post-EOF validation,
    /// post-agent-registration) here for `AwaitInput`; `None` once consumed.
    ready: Option<oneshot::Receiver<Result<(), Failure>>>,
    /// MED-130 barrier: the authenticated `Run` releases this gate so the
    /// worker proceeds past the barrier to `dispatch.pending`/activation.
    resume: Option<oneshot::Sender<()>>,
    outcome: Option<oneshot::Receiver<Receipt>>,
    save: Option<(OwnedObjectPath, oneshot::Sender<Decision>)>,
    drain: mpsc::Sender<Reply>,
    grant: Option<Authorization>,
    reader: crate::Reader,
    committed: bool,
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
    InvalidArg(String),
    Unavailable(String),
}

fn denied() -> Error {
    Error::Denied(String::new())
}

fn error(failure: Failure) -> Error {
    match failure {
        Failure::AuthRequired => denied(),
        Failure::InvalidArg => Error::InvalidArg(String::new()),
        Failure::Cancelled => Error::Cancelled(String::new()),
        Failure::ServiceUnavailable => Error::Unavailable(String::new()),
    }
}

// Enqueue one per-slot cancellation reply without waiting. The drain is
// bounded (`MAX_PENDING_CANCELLATIONS`); a full drain means a waiter is
// already pending and this `Cancel` is rejected promptly with the existing
// retryable `ServiceUnavailable`. Never reports success the slot did not
// produce, and never consumes the reply on rejection (no waiting to enqueue).
fn try_send_cancellation(drain: &mut mpsc::Sender<Reply>, reply: Reply) -> Result<(), Error> {
    drain.try_send(reply).map_err(|_| error(Failure::ServiceUnavailable))
}

// Accept one `Cancel` on a live admission. Rejection leaves every piece of
// unresolved evidence (the reader, grant and start) intact; acceptance closes
// the reader and consumes the grant and start exactly as before.
fn cancel_live(live: &mut Admission, reply: Reply) -> Result<(), Error> {
    if live.committed { return Err(denied()); }
    try_send_cancellation(&mut live.drain, reply)?;
    live.reader.close();
    live.grant.take();
    live.start.take();
    Ok(())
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
    let dbus = DBusProxy::new(bus).await.map_err(|_| Failure::ServiceUnavailable)?;
    let changes = dbus.receive_name_owner_changed_with_args(&[(0, super::client::DAEMON)])
        .await.map_err(|_| Failure::ServiceUnavailable)?;
    let session = Session {
        broker: Broker::register(bus, daemon_uid).await?,
        daemon_uid,
        provider_uid,
        connect: Arc::new(move || connect().boxed()),
        current: Arc::new(Mutex::new(CurrentState {
            entries: HashMap::new(),
            resolved: VecDeque::new(),
            daemon_changes: changes.map(|_| ()).boxed(),
            epoch: 0,
        })),
    };
    if bus.object_server().at(PATH, session).await.map_err(|_| Failure::ServiceUnavailable)?.is_some() {
        return Err(Failure::ServiceUnavailable);
    }
    Ok(())
}

impl Entry {
    fn admission(&mut self) -> Option<&mut Admission> {
        if let Phase::Live(admission) = &mut self.phase { Some(admission) } else { None }
    }

    fn busy(&self) -> bool {
        matches!(self.phase, Phase::Live(_) | Phase::Cleaning(_))
    }
}

async fn execute(
    operation: &mut WifiOperation,
    binding: Binding,
    mut identity: Operation,
    start: oneshot::Receiver<()>,
    connect: Arc<Connect>,
    dispatch: &mut Dispatch,
) -> Result<Stage, Failure> {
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
    let mut stage = operation.run_bound(dedicated, identity, binding, dispatch).await?;
    stage.verify().await?;
    Ok(stage)
}

struct Worker {
    state: Current,
    cancellations: mpsc::Receiver<Reply>,
    dispatch: Dispatch,
    slot: u64,
}

impl Worker {
    fn pending(&mut self) {
        while let Ok(reply) = self.cancellations.try_recv() {
            let _ = reply.send(Err(Failure::ServiceUnavailable));
        }
    }

    fn finish(&mut self, keep_receipt: bool) {
        let mut guard = self.state.lock().unwrap();
        let mut cancelled = false;
        while let Ok(reply) = self.cancellations.try_recv() {
            cancelled = true;
            let _ = reply.send(Ok(()));
        }
        if keep_receipt && !cancelled {
            guard.resolve(self.slot);
        } else {
            guard.entries.remove(&self.slot);
        }
    }

    fn retire_unresolved(&mut self, request: &mut Option<Reply>) -> bool {
        if self.dispatch.pending() || self.dispatch.active.is_some() || !self.dispatch.needs_cleanup() {
            return false;
        }
        let mut guard = self.state.lock().unwrap();
        guard.entries.get_mut(&self.slot).unwrap().phase =
            Phase::Retired(Box::new(std::mem::take(&mut self.dispatch)));
        drop(guard);
        if let Some(reply) = request.take() {
            let _ = reply.send(Err(Failure::ServiceUnavailable));
        }
        self.pending();
        true
    }

    async fn rollback(&mut self, mut request: Option<Reply>) {
        self.dispatch.revoke();
        if self.dispatch.pending() {
            // A definitive refusal need not emit a signal. Keep Cancel attached to this drain.
            let _ = self.dispatch.receive().await;
        }
        self.dispatch.close().await;
        if self.retire_unresolved(&mut request) {
            return;
        }
        let mut events = self.dispatch.cleanup_events().await;
        loop {
            if self.dispatch.cleanup().await.is_ok() {
                self.finish(request.is_none());
                if let Some(reply) = request {
                    let _ = reply.send(Ok(()));
                }
                return;
            }
            if self.retire_unresolved(&mut request) {
                return;
            }
            if let Some(reply) = request.take() {
                let _ = reply.send(Err(Failure::ServiceUnavailable));
            }
            self.pending();
            tokio::select! {
                Some(reply) = self.cancellations.recv() => request = Some(reply),
                Some(()) = events.next() => (),
                else => return,
            }
        }
    }

    async fn run(mut self, mut operation: WifiOperation, binding: Binding, identity: Operation,
                 start: oneshot::Receiver<()>, connect: Arc<Connect>, done: oneshot::Sender<Receipt>,
                 deadline_ms: u64) {
        let deadline = operation.deadline();
        let result = tokio::select! {
            biased;
            _ = operation.revoked() => Err(Failure::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Failure::ServiceUnavailable),
            result = execute(&mut operation, binding, identity, start, connect, &mut self.dispatch) => result,
        };
        let mut stage = match result {
            Err(mut failure) => {
                let admission_grant_taken = {
                    let mut guard = self.state.lock().unwrap();
                    let entry = guard.entries.get_mut(&self.slot).unwrap().admission().unwrap();
                    let taken = entry.grant.is_none();
                    if taken {
                        failure = Failure::Cancelled;
                    }
                    taken
                };
                if let Some(ready) = operation.ready.take() {
                    // The barrier waiter (`AwaitInput`) must receive the same
                    // early verdict the worker produces, verbatim, as long as
                    // the worker has not yet reached the ready point.
                    let report = |failure: &Failure| -> Failure {
                        match failure {
                            Failure::InvalidArg => Failure::InvalidArg,
                            Failure::ServiceUnavailable => Failure::ServiceUnavailable,
                            Failure::Cancelled => Failure::Cancelled,
                            Failure::AuthRequired => Failure::AuthRequired,
                        }
                    };
                    let _ = ready.send(Err(report(&failure)));
                }
                if self.dispatch.needs_cleanup() {
                    let _ = done.send(Err(failure));
                    self.rollback(None).await;
                } else {
                    self.dispatch.close().await;
                    self.finish(!admission_grant_taken);
                    let _ = done.send(Err(failure));
                }
                return;
            }
            Ok(stage) => stage,
        };
        self.dispatch.close().await;
        let active = self.dispatch.active.clone().unwrap();
        let (save, authorization) = oneshot::channel();
        let published = {
            let mut guard = self.state.lock().unwrap();
            let entry = guard.entries.get_mut(&self.slot).unwrap().admission().unwrap();
            let result = if entry.grant.is_none() { Err(Failure::Cancelled) } else { stage.live() };
            let live = result.is_ok();
            if live { entry.save = Some((active.clone(), save)); }
            done.send(result.map(|_| active)).is_ok() && live
        };
        if !published {
            drop(stage);
            self.rollback(None).await;
            return;
        }
        enum Wake {
            Save(Option<Decision>),
            Cancel(Option<Reply>),
            None,
        }
        let mut authorization = authorization;
        let wake = tokio::select! {
            biased;
            result = &mut authorization => Wake::Save(result.ok()),
            reply = self.cancellations.recv() => Wake::Cancel(reply),
            _ = operation.revoked() => Wake::None,
            _ = tokio::time::sleep_until(deadline) => Wake::None,
            _ = stage.invalidated() => Wake::None,
        };
        let request = match wake {
            Wake::Save(Some(Decision::Save(reply))) => Some(reply),
            Wake::Save(Some(Decision::Discard(reply))) => {
                drop(stage);
                self.finish(false);
                let _ = reply.send(Ok(()));
                return;
            }
            Wake::Save(None) => {
                self.finish(false);
                return;
            }
            Wake::Cancel(reply) => {
                drop(stage);
                self.rollback(reply).await;
                return;
            }
            Wake::None => None,
        };
        let Some(reply) = request else {
            drop(stage);
            let saving = {
                let mut guard = self.state.lock().unwrap();
                let entry = guard.entries.get_mut(&self.slot).unwrap();
                let live = entry.admission().unwrap();
                if live.save.is_none() {
                    true
                } else if live.grant.is_none() {
                    false
                } else {
                    // Run may already have been committed. Only a later Cancel authorizes rollback.
                    entry.phase = Phase::Retired(Box::new(self.dispatch));
                    return;
                }
            };
            if saving {
                self.finish(false);
                match authorization.await {
                    Ok(Decision::Save(reply)) => { let _ = reply.send(Err(Failure::AuthRequired)); }
                    Ok(Decision::Discard(reply)) => { let _ = reply.send(Ok(())); }
                    Err(_) => {}
                }
            } else {
                self.rollback(None).await;
            }
            return;
        };
        // A matching Save is the daemon's commit. Subsequent errors are persistence-only.
        let mut reply = Some(reply);
        let persist = stage.persist(Some(deadline_ms));
        tokio::pin!(persist);
        let result = tokio::select! {
            biased;
            _ = operation.revoked() => {
                let _ = reply.take().unwrap().send(Err(Failure::Cancelled));
                persist.await
            }
            _ = tokio::time::sleep_until(deadline) => {
                let _ = reply.take().unwrap().send(Err(Failure::ServiceUnavailable));
                persist.await
            }
            result = &mut persist => result,
        };
        self.finish(false);
        if let Some(reply) = reply { let _ = reply.send(result); }
    }
}

impl Session {
    async fn caller(&self, bus: &Connection, header: &Header<'_>, slot: u64, id: &str) -> Result<(), Error> {
        let (initiator, session) = {
            let mut guard = self.current.lock().unwrap();
            let entry = guard.authorized(slot, header, id)?;
            let entry = entry.admission().ok_or_else(denied)?;
            (entry.initiator.clone(), entry.session.clone())
        };
        let mut identity = Operation::bind(bus, self.daemon_uid, id).await.map_err(error)?;
        if !identity.matches(header.sender().ok_or_else(denied)?, id) { return Err(denied()); }
        super::UserChannel::revalidate(bus, &initiator, rustix::process::geteuid().as_raw(), &session)
            .await.map_err(error)?;
        identity.verify().await.map_err(error)
    }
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
        nm_owner: &str,
        profile: OwnedObjectPath,
        interface: &str,
        deadline_ms: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] bus: &Connection,
    ) -> Result<u64, Error> {
        let sender = header.sender().ok_or_else(denied)?;
        let mut identity = Operation::bind(bus, self.daemon_uid, operation_id).await.map_err(error)?;
        if !identity.matches(sender, operation_id) {
            return Err(denied());
        }
        if uuid.is_empty() || ssid.is_empty() || ssid.len() > 32 || ssid.contains('\0')
            || device.as_str() == "/" || deadline_ms == 0 || profile.as_str() == "/"
            || zbus::names::UniqueName::try_from(nm_owner).is_err() || !network_manager::valid_interface(interface) {
            return Err(Error::InvalidArg(String::new()));
        }
        let birth = self.current.lock().unwrap().daemon_epoch()?;
        let now = Instant::now();
        let remaining = std::time::Duration::from_millis(deadline_ms)
            .checked_sub(super::client::monotonic().map_err(error)?)
            .filter(|d| !d.is_zero()).ok_or_else(|| error(Failure::ServiceUnavailable))?;
        let deadline = now.checked_add(remaining).ok_or_else(|| error(Failure::InvalidArg))?;
        let target = Target { provider_uid: self.provider_uid, uuid: uuid.into(), ssid: ssid.into(), device };
        let initiator: OwnedUniqueName = initiator.try_into().map_err(|_| Error::InvalidArg(String::new()))?;
        // Never let a retired worker deactivate a receipt a later activation
        // may reuse. Resolve the previous receipt before admitting this device.
        // At capacity probe the other devices too, keeping bounded retention
        // and per-device exclusion; no probe waits on impossible evidence.
        let probes = {
            let current = self.current.lock().unwrap();
            if current.entries.values().any(Entry::busy) {
                return Err(Error::Busy(String::new()));
            }
            let full = current.retired_count() >= MAX_RETIRED;
            current.entries.iter().filter_map(|(&slot, entry)| {
                let Phase::Retired(dispatch) = &entry.phase else { return None };
                if !full && entry.device != target.device { return None; }
                let probe = dispatch.retired_probe()?;
                Some((slot, probe))
            }).collect::<Vec<_>>()
        };
        for (slot, probe) in probes {
            if matches!(tokio::time::timeout_at(deadline, probe).await, Ok(Ok(true))) {
                let mut current = self.current.lock().unwrap();
                if matches!(current.entries.get(&slot).map(|e| &e.phase), Some(Phase::Retired(_))) {
                    current.resolve(slot);
                }
            }
        }
        if !self.current.lock().unwrap().available(&target.device) {
            return Err(Error::Busy(String::new()));
        }
        let name = super::client::well_known(rustix::process::geteuid().as_raw());
        let dbus = DBusProxy::new(bus).await.map_err(|_| error(Failure::ServiceUnavailable))?;
        let owners = dbus.receive_name_owner_changed_with_args(&[(0, name.as_str())])
            .await.map_err(|_| error(Failure::ServiceUnavailable))?;
        let owner = dbus.get_name_owner(name.as_str().try_into().unwrap()).await.map_err(|_| denied())?;
        if Some(&owner) != bus.unique_name() {
            return Err(denied());
        }
        let grant = Authorization::granted();
        let session = crate::session::verify(bus, initiator.as_str(), owner.as_str(),
            rustix::process::geteuid().as_raw(), None).await.map_err(|_| denied())?;
        let mut binding = tokio::time::timeout_at(deadline,
            Binding::new(bus, self.provider_uid, uuid, ssid, target.device.clone()))
            .await.map_err(|_| error(Failure::ServiceUnavailable))?.map_err(error)?;
        if !binding.matches(nm_owner, &profile, interface) { return Err(denied()); }
        binding.watch_broker(owners.map(|_| ())).map_err(error)?;
        let remaining = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
        if remaining == 0 { return Err(error(Failure::ServiceUnavailable)); }
        let device = target.device.clone();
        let mut operation = tokio::time::timeout_at(deadline, self.broker.admit_wifi(operation_id,
            initiator.clone(), &grant, remaining, target)).await
            .map_err(|_| error(Failure::ServiceUnavailable))?.map_err(error)?;
        let (ready_sender, ready_receiver) = oneshot::channel::<Result<(), Failure>>();
        let (resume_sender, resume_receiver) = oneshot::channel::<()>();
        operation.ready = Some(ready_sender);
        operation.resume = Some(resume_receiver);
        operation.constrain(deadline);
        identity.verify().await.map_err(error)?;
        binding.unchanged().map_err(error)?;
        if Instant::now() >= deadline { return Err(error(Failure::ServiceUnavailable)); }
        let slot = operation.slot();
        let (start, started) = oneshot::channel();
        let (done, outcome) = oneshot::channel();
        let mut current = self.current.lock().unwrap();
        if current.daemon_epoch()? != birth { return Err(denied()); }
        if !current.available(&device) { return Err(Error::Busy(String::new())); }
        let (drain, cancellations) = mpsc::channel(MAX_PENDING_CANCELLATIONS);
        current.entries.insert(slot, Entry {
            id: operation_id.into(), owner: sender.to_owned().into(), birth, device,
            phase: Phase::Live(Box::new(Admission {
                start: Some(start), ready: Some(ready_receiver), resume: Some(resume_sender), outcome: Some(outcome), grant: Some(grant), initiator, session, save: None, drain,
                reader: operation.reader(), committed: false,
            })),
        });
        let worker = Worker { state: self.current.clone(), slot, dispatch: Dispatch::default(), cancellations };
        tokio::spawn(worker.run(operation, binding, identity, started, self.connect.clone(), done, deadline_ms));
        Ok(slot)
    }

    async fn run(&self, slot: u64, operation_id: &str, #[zbus(header)] header: Header<'_>,
                 #[zbus(connection)] bus: &Connection)
        -> Result<OwnedObjectPath, Error>
    {
        self.caller(bus, &header, slot, operation_id).await?;
        let outcome = {
            let mut current = self.current.lock().unwrap();
            let entry = current.authorized(slot, &header, operation_id)?;
            let entry = entry.admission().ok_or_else(denied)?;
            // One-shot gate: `Run` after `AwaitInput` releases only the resume
            // barrier; a bare one-phase `Run` releases the start gate too.
            // Both absent means the activation was already gated once — a
            // repeated `Run` is denied rather than re-running anything.
            if let Some(start) = entry.start.take() {
                if start.send(()).is_err() { return Err(denied()); }
            }
            if let Some(resume) = entry.resume.take() {
                if resume.send(()).is_err() { return Err(denied()); }
            } else {
                return Err(denied());
            }
            entry.outcome.take().ok_or_else(denied)?
        };
        outcome.await.map_err(|_| Error::Unavailable(String::new()))?.map_err(error)
    }

    /// `org.niti.UserWifi1.AwaitInput`: MED-130 two-phase barrier.
    ///
    /// Starts the same worker the one-phase `Run` would start and blocks until
    /// it reaches the ready point — the post-EOF validation and one-shot agent
    /// registration — without permitting activation. Early validation errors
    /// are forwarded verbatim. Revocation, the original deadline and the owner
    /// checks remain effective around the barrier (the worker's own selects
    /// enforce them). The resume sender is installed only after the ready
    /// confirmation and an authorisation recheck, so a racing premature `Run`
    /// cannot slip past the barrier. A repeated `AwaitInput`, or one after
    /// `Run`, is denied.
    async fn await_input(&self, slot: u64, operation_id: &str, #[zbus(header)] header: Header<'_>,
                         #[zbus(connection)] bus: &Connection) -> Result<(), Error>
    {
        self.caller(bus, &header, slot, operation_id).await?;
        // The resume sender stays out of the entry until the ready point is
        // confirmed, so a racing premature `Run` finds nothing to release.
        let (ready, resume) = {
            let mut current = self.current.lock().unwrap();
            let entry = current.authorized(slot, &header, operation_id)?;
            let entry = entry.admission().ok_or_else(denied)?;
            let start = entry.start.take().ok_or_else(denied)?;
            if start.send(()).is_err() { return Err(denied()); }
            (entry.ready.take().ok_or_else(denied)?, entry.resume.take().ok_or_else(denied)?)
        };
        ready.await.map_err(|_| error(Failure::ServiceUnavailable))?.map_err(error)?;
        // Recheck authorisation after the ready point; only then is the resume
        // sender installed so a late or racing `Run` can release the barrier.
        let mut current = self.current.lock().unwrap();
        let entry = current.authorized(slot, &header, operation_id)?;
        entry.admission().ok_or_else(denied)?.resume = Some(resume);
        Ok(())
    }

    async fn discard(&self, slot: u64, operation_id: &str, active: OwnedObjectPath,
                     #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        let (reply, outcome) = oneshot::channel();
        {
            let mut current = self.current.lock().unwrap();
            let entry = current.authorized(slot, &header, operation_id)?;
            if let Phase::Retired(dispatch) = &entry.phase {
                if dispatch.active.as_ref() != Some(&active) { return Err(denied()); }
                current.entries.remove(&slot);
                return Ok(());
            }
            let live = entry.admission().filter(|e| e.grant.is_some()
                && e.save.as_ref().is_some_and(|(path, _)| path == &active))
                .ok_or_else(denied)?;
            live.save.take().unwrap().1.send(Decision::Discard(reply)).map_err(|_| denied())?;
            live.committed = true;
        }
        outcome.await.map_err(|_| error(Failure::ServiceUnavailable))?.map_err(error)
    }

    async fn save(&self, slot: u64, operation_id: &str, active: OwnedObjectPath,
                  #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        let (reply, outcome) = oneshot::channel();
        {
            let mut current = self.current.lock().unwrap();
            let entry = current.authorized(slot, &header, operation_id)?;
            if let Phase::Retired(dispatch) = &entry.phase {
                let matched = dispatch.active.as_ref() == Some(&active);
                if matched { current.entries.remove(&slot); }
                return Err(denied());
            }
            let entry = entry.admission().filter(|e| e.grant.is_some()
                && e.save.as_ref().is_some_and(|(path, _)| path == &active))
                .ok_or_else(denied)?;
            entry.save.take().unwrap().1.send(Decision::Save(reply)).map_err(|_| denied())?;
            entry.committed = true;
        }
        outcome.await.map_err(|_| error(Failure::ServiceUnavailable))?.map_err(error)
    }

    async fn cancel(&self, slot: u64, operation_id: &str, #[zbus(header)] header: Header<'_>,
                    #[zbus(connection)] bus: &Connection) -> Result<(), Error> {
        let sender = header.sender().ok_or_else(denied)?.to_owned();
        let mut identity = Operation::bind(bus, self.daemon_uid, operation_id).await.map_err(error)?;
        if !identity.matches(&sender, operation_id) { return Err(denied()); }
        identity.verify().await.map_err(error)?;
        let (reply, outcome) = oneshot::channel();
        {
            let mut current = self.current.lock().unwrap();
            let entry = current.authorized(slot, &header, operation_id)?;
            match &mut entry.phase {
                Phase::Resolved => {
                    current.entries.remove(&slot);
                    current.resolved.retain(|&old| old != slot);
                    return Ok(());
                }
                Phase::Live(live) => {
                    // A slot accepts only a finite number of pending cancellation
                    // replies. Excess concurrent `Cancel` is rejected here, before
                    // any evidence is consumed: the reader, grant and start survive
                    // so the unresolved admission stays revocable by a serial retry.
                    cancel_live(live, reply)?;
                }
                Phase::Cleaning(drain) => {
                    try_send_cancellation(drain, reply)?;
                }
                Phase::Retired(_) => {
                    // One cleanup per Retired slot: the phase is already Cleaning for
                    // every later `Cancel`, which serialises retries on the bounded drain.
                    let (drain, cancellations) = mpsc::channel(MAX_PENDING_CANCELLATIONS);
                    let Phase::Retired(dispatch) = std::mem::replace(&mut entry.phase, Phase::Cleaning(drain))
                        else { unreachable!() };
                    let mut worker = Worker { state: self.current.clone(), slot, dispatch: *dispatch, cancellations };
                    tokio::spawn(async move { worker.rollback(Some(reply)).await });
                }
            }
        }
        outcome.await.map_err(|_| error(Failure::ServiceUnavailable))?.map_err(error)
    }

    /// `org.niti.UserWifi1.RevokeInput`: physically close the outstanding input
    /// reader for `slot`/`operation_id` and refuse any later `Open`, without
    /// touching provider cleanup or the `Cancel` drain acknowledgement.
    /// Authentication matches `Cancel` exactly: the original owning unique name
    /// and the slot's birth epoch. The reply is owed only once the sole reader
    /// is physically closed; revocation and EOF serialize on the shared reader
    /// slot, so a queued or in-flight hand-off cannot keep the descriptor open,
    /// and a late `Open` cannot revive it.
    async fn revoke_input(&self, slot: u64, operation_id: &str, #[zbus(header)] header: Header<'_>,
                         #[zbus(connection)] bus: &Connection) -> Result<(), Error> {
        let sender = header.sender().ok_or_else(denied)?.to_owned();
        let mut identity = Operation::bind(bus, self.daemon_uid, operation_id).await.map_err(error)?;
        if !identity.matches(&sender, operation_id) { return Err(denied()); }
        identity.verify().await.map_err(error)?;
        let mut current = self.current.lock().unwrap();
        let entry = current.authorized(slot, &header, operation_id)?;
        revoke_input_entry(entry)?;
        drop(current);
        self.broker.revoke_slot(slot);
        Ok(())
    }
}

/// Close the live admission's shared reader handle (idempotent, permanent).
/// Retired, cleaning and resolved slots already dropped their reader: the
/// acknowledgement is still owed and no state is consumed. Never touches the
/// grant, provider cleanup, or the `Cancel` drain acknowledgement.
fn revoke_input_entry(entry: &mut Entry) -> Result<(), Error> {
    if let Phase::Live(live) = &mut entry.phase {
        live.reader.close();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::Future;
    use std::io::Write;
    use tokio::net::unix::pipe;

    #[tokio::test]
    async fn revoke_closes_sole_reader_before_blocked_read_poll() {
        // The reader's owning handle is the shared slot `Pending` holds (or the
        // table/hand-off clones): one poll of the read arm registers its waker
        // (the queued/in-flight hand-off case), is `Pending`, and then the
        // revocation physically closes the reader and wakes that exact waker.
        // The writer observes the broken pipe before the reader is polled
        // again — the proof is bounded: no task spawn, no `yield_now` between
        // the pending poll, the revocation and the failing write.
        let (writer, receiver) = pipe::pipe().unwrap();
        let mut writer = std::fs::File::from(writer.into_blocking_fd().unwrap());
        let slot = crate::Reader::new(receiver);
        let revoker = slot.clone();

        // One deterministic poll — the real waker of a blocked select arm —
        // leaves the read arm Pending with its waker stored on the shared slot.
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        let mut buf = [0u8; 1];
        let mut pending_read = std::pin::pin!(futures::future::poll_fn(|cx| slot.poll_read(cx, &mut buf)));
        assert!(matches!(pending_read.as_mut().poll(&mut cx), std::task::Poll::Pending));

        // Revoke: the physical close and the waker wake happen here, before any
        // second poll of the reader (not scheduled, not after a yield).
        revoker.close();
        assert!(revoker.is_closed());
        // Idempotent: a second close must not resurrect the reader (no put-back).
        revoker.close();
        assert!(revoker.is_closed());

        // The write fails closed immediately — the reader task was never polled
        // again between the revocation and this syscall: the sole reader is
        // physically closed, not merely "going to be closed".
        let write_err = writer.write_all(&[0u8]).unwrap_err();
        assert_eq!(write_err.kind(), std::io::ErrorKind::BrokenPipe);

        // The previously blocked read now resolves to the revoked-reader error,
        // never to data, never to EOF — the closed slot is permanent. The arm
        // was already observed Pending, so this second poll must be Ready.
        let read_err = match pending_read.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(result) => result.unwrap_err(),
            std::task::Poll::Pending => unreachable!("revocation closes the slot before the reader's next poll"),
        };
        assert_eq!(read_err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn pending_drop_closes_reader_even_with_surviving_revoker_handle() {
        let grant = crate::Authorization::granted();
        let (fd, _lease, pending) = crate::channel(&grant, 30_000).unwrap();
        let mut writer = std::fs::File::from(fd);
        let revoker = pending.reader();
        drop(pending);
        // The worker path dropped the reader handle: the descriptor closes even
        // though the revoker handle on the shared slot survives.
        let write_err = writer.write_all(b"x").unwrap_err();
        assert_eq!(write_err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(revoker.is_closed());
    }

    #[test]
    fn retention_never_evicts_unresolved_receipts() {
        let mut state = CurrentState {
            entries: HashMap::new(),
            resolved: VecDeque::new(),
            daemon_changes: futures::stream::pending().boxed(),
            epoch: 0,
        };
        let entry = |index: usize| Entry {
            id: index.to_string(),
            owner: ":1.1".try_into().unwrap(),
            birth: 0,
            device: format!("/device{index}").try_into().unwrap(),
            phase: Phase::Retired(Box::default()),
        };
        for index in 0..MAX_RETIRED {
            let item = entry(index);
            assert!(state.available(&item.device));
            state.entries.insert(index as u64, item);
        }
        assert!(!state.available(&entry(MAX_RETIRED).device));
        for index in MAX_RETIRED..MAX_RETIRED + RETAINED_RESOLVED * 2 {
            state.resolve((index - 1) as u64);
            let item = entry(index);
            assert!(state.available(&item.device));
            state.entries.insert(index as u64, item);
            assert!(state.entries.len() <= MAX_RETIRED + RETAINED_RESOLVED);
            assert_eq!(state.retired_count(), MAX_RETIRED);
            assert!(matches!(state.entries[&0].phase, Phase::Retired(_)));
        }
        assert!(!state.entries.contains_key(&((MAX_RETIRED - 1) as u64)));
        assert_eq!(state.resolved.len(), RETAINED_RESOLVED);
    }

    #[test]
    fn bounded_cancellation_drain_accepts_one_and_rejects_excess() {
        // The per-slot drain holds at most `MAX_PENDING_CANCELLATIONS` pending
        // replies. The one accepted waiter fits; the next concurrent `Cancel`
        // is rejected promptly (the synchronous `try_send` never waits to
        // enqueue) with the existing retryable `ServiceUnavailable`, never `Ok`.
        let (mut drain, _held) = mpsc::channel::<Reply>(MAX_PENDING_CANCELLATIONS);
        let (accepted, _accepted_outcome) = oneshot::channel::<Result<(), Failure>>();
        assert!(try_send_cancellation(&mut drain, accepted).is_ok());

        let (excess, _excess_outcome) = oneshot::channel::<Result<(), Failure>>();
        assert!(
            matches!(try_send_cancellation(&mut drain, excess), Err(Error::Unavailable(_))),
            "excess concurrent Cancel cannot be enqueued or reported as success"
        );
    }

    #[test]
    fn cancellation_never_reported_successful_when_the_drain_is_closed() {
        // A finished worker dropped the receiver: `Cancel` still must not return
        // false success — the retryable `ServiceUnavailable` is the only outcome.
        let (mut drain, closed) = mpsc::channel::<Reply>(MAX_PENDING_CANCELLATIONS);
        drop(closed);
        let (reply, _reply_outcome) = oneshot::channel::<Result<(), Failure>>();
        assert!(matches!(try_send_cancellation(&mut drain, reply), Err(Error::Unavailable(_))));
    }

    #[tokio::test]
    async fn rejected_live_cancellation_preserves_unresolved_evidence() {
        // The single waiter slot is occupied, so a concurrent live `Cancel` is
        // rejected with `ServiceUnavailable` and consumes nothing: the reader,
        // grant and start survive, leaving the admission revocable by a serial
        // retry instead of silently dropping its evidence.
        let (mut drain, _held) = mpsc::channel::<Reply>(MAX_PENDING_CANCELLATIONS);
        let (waiter, _waiter_outcome) = oneshot::channel::<Result<(), Failure>>();
        drain.try_send(waiter).unwrap();

        let (writer, receiver) = pipe::pipe().unwrap();
        let _writer = std::fs::File::from(writer.into_blocking_fd().unwrap());
        let grant = crate::Authorization::granted();
        let (start, _started) = oneshot::channel::<()>();
        let (ready_tx, _ready_rx) = oneshot::channel::<Result<(), Failure>>();
        let (resume_tx, _resume_rx) = oneshot::channel::<()>();
        let mut live = Admission {
            initiator: ":1.1".try_into().unwrap(),
            session: (":1.1".try_into().unwrap(), "/session".try_into().unwrap()),
            start: Some(start),
            ready: Some(_ready_rx),
            resume: Some(resume_tx),
            outcome: None,
            save: None,
            drain,
            grant: Some(grant),
            reader: crate::Reader::new(receiver),
            committed: false,
        };

        let (reply, _reply_outcome) = oneshot::channel::<Result<(), Failure>>();
        let result = cancel_live(&mut live, reply);
        assert!(matches!(result, Err(Error::Unavailable(_))));
        assert!(!live.reader.is_closed(), "rejected Cancel must not close the reader");
        assert!(live.grant.is_some(), "rejected Cancel must not consume the grant");
        assert!(live.start.is_some(), "rejected Cancel must not consume the start");
    }
}
