use super::{activation::Activation, Agent, Binding, Failure, UserChannel};
use crate::{operation::Operation, user::{store::Stage, Broker, Registration}, Authorization};
use futures::{future::BoxFuture, stream::BoxStream, FutureExt, StreamExt};
use std::future::Future;
use tokio::sync::{oneshot, watch};
use zbus::{names::OwnedUniqueName, Connection, OwnedObjectPath};

pub struct Target {
    pub provider_uid: u32,
    pub uuid: String,
    pub ssid: String,
    pub device: OwnedObjectPath,
}

#[must_use = "dropping the operation revokes its channel"]
pub struct WifiOperation {
    registration: Registration,
    channel: oneshot::Receiver<UserChannel>,
    authorization: watch::Receiver<()>,
    target: Target,
    /// MED-130 two-phase barrier, sent once the worker reaches the ready point
    /// (after `Agent::register_checked` returned with the precommit EOF
    /// validated and the one-shot agent registered). `AwaitInput` holds the
    /// matching receiver; an absent sender means the one-phase `Run` path.
    pub(crate) ready: Option<oneshot::Sender<Result<(), Failure>>>,
    /// MED-130 two-phase barrier, released by the authenticated `Run` that
    /// follows `AwaitInput`. The worker blocks on it before
    /// `dispatch.pending`/`ActivateConnection`. Absent once consumed.
    pub(crate) resume: Option<oneshot::Receiver<()>>,
}

#[derive(Default)]
pub(in crate::user) struct Dispatch {
    target: Option<Activation>,
    agent: Option<Agent>,
    pending: Option<BoxFuture<'static, zbus::Result<zbus::Message>>>,
    uncertain: bool,
    deactivation_sent: bool,
    /// Exact Run receipt. Only this path can authorize DeactivateConnection.
    pub(in crate::user) active: Option<OwnedObjectPath>,
}

impl Dispatch {
    pub(in crate::user) fn pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(in crate::user) fn needs_cleanup(&self) -> bool {
        self.pending() || self.uncertain || self.active.is_some()
    }

    /// Take a receipt snapshot without holding the admission lock across D-Bus calls.
    /// A disconnected device alone would allow reuse of a still-live receipt.
    pub(in crate::user) fn retired_probe(
        &self,
    ) -> Option<BoxFuture<'static, Result<bool, Failure>>> {
        let target = self.target.clone()?;
        let active = self.active.clone()?;
        Some(async move { target.receipt_absent(&active).await }.boxed())
    }

    pub(in crate::user) fn revoke(&self) {
        if let Some(agent) = &self.agent { agent.revoke(); }
    }

    pub(in crate::user) async fn close(&mut self) {
        if let Some(agent) = self.agent.take() { agent.close().await; }
    }

    pub(in crate::user) async fn receive(&mut self) -> Result<OwnedObjectPath, Failure> {
        let reply = self.pending.as_mut().unwrap().await;
        self.pending = None;
        match reply {
            Ok(message) => {
                if let Ok(active) = message.body().deserialize::<OwnedObjectPath>() {
                    if active.as_str() != "/" {
                        self.active = Some(active.clone());
                        return Ok(active);
                    }
                }
                self.uncertain = true;
            }
            Err(zbus::Error::MethodError(name, _, _)) => {
                // Only definitive pre-dispatch verdicts about this exact
                // ActivateConnection request (explicit profile/permission
                // refusals) count as a refusal; connection-level and
                // ambiguous provider errors leave the reply unknown and
                // cleanup exclusive until an exact receipt proves resolution.
                let definitive_refusal = matches!(name.as_str(),
                    "org.freedesktop.DBus.Error.AccessDenied"
                    | "org.freedesktop.DBus.Error.UnknownMethod"
                    | "org.freedesktop.DBus.Error.InvalidArgs"
                    | "org.freedesktop.NetworkManager.Error.PermissionDenied"
                    | "org.freedesktop.NetworkManager.Error.InvalidConnection"
                    | "org.freedesktop.NetworkManager.Error.ConnectionNotRegistered"
                    | "org.freedesktop.NetworkManager.Error.AlreadyConnected"
                    | "org.freedesktop.NetworkManager.Error.DeviceNotAvailable");
                if !definitive_refusal { self.uncertain = true; }
            }
            Err(error) => self.uncertain = !matches!(zbus::fdo::Error::from(error),
                zbus::fdo::Error::AccessDenied(_) | zbus::fdo::Error::UnknownMethod(_)
                | zbus::fdo::Error::InvalidArgs(_)),
        }
        Err(Failure::ServiceUnavailable)
    }

    pub(in crate::user) async fn cleanup_events(&mut self) -> BoxStream<'static, ()> {
        // Only an exact receipt has provider evidence to await. A missed
        // signal or temporarily unavailable subscription must not strand it.
        if self.active.is_none() {
            return futures::stream::pending().boxed();
        }
        let poll = futures::stream::unfold((), |_| async move {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            Some(((), ()))
        });
        if let Some(target) = &self.target {
            if let Ok(events) = target.cleanup_events(self.active.clone()).await {
                return futures::stream::select(events, poll).boxed();
            }
        }
        poll.boxed()
    }

    pub(in crate::user) async fn cleanup(&mut self) -> Result<(), Failure> {
        if self.pending() { return Err(Failure::ServiceUnavailable); }
        self.resolve_uncertain().await?;
        if let Some(active) = &self.active {
            self.target.as_ref().ok_or(Failure::ServiceUnavailable)?
                .cleanup(active, &mut self.deactivation_sent).await?;
        }
        Ok(())
    }

    /// A disconnected snapshot may predate dispatch. With no exact Run
    /// receipt, nothing observed on a foreign activation can prove the
    /// original request settled: stay exclusive and never deactivate.
    async fn resolve_uncertain(&mut self) -> Result<(), Failure> {
        if !self.uncertain { return Ok(()); }
        let Some(active) = self.active.as_ref() else {
            return Err(Failure::ServiceUnavailable);
        };
        let target = self.target.as_ref().ok_or(Failure::ServiceUnavailable)?;
        if !target.receipt_absent(active).await? {
            return Err(Failure::ServiceUnavailable);
        }
        self.uncertain = false;
        Ok(())
    }
}

impl Broker {
    pub async fn admit_wifi(
        &self,
        id: &str,
        initiator: OwnedUniqueName,
        authorization: &Authorization,
        ttl_ms: u64,
        target: Target,
    ) -> Result<WifiOperation, Failure> {
        let (registration, channel) = self.admit(id, initiator, authorization, ttl_ms).await?;
        Ok(WifiOperation {
            registration,
            channel,
            authorization: authorization.0.subscribe(),
            target,
            ready: None,
            resume: None,
        })
    }
}

impl WifiOperation {
    pub fn slot(&self) -> u64 {
        self.registration.slot()
    }

    pub(crate) fn reader(&self) -> crate::Reader {
        self.registration.reader()
    }

    pub(in crate::user) fn deadline(&self) -> tokio::time::Instant {
        self.registration.deadline
    }

    pub(in crate::user) fn constrain(&mut self, deadline: tokio::time::Instant) {
        self.registration.deadline = self.registration.deadline.min(deadline);
    }

    pub(in crate::user) fn revoked(&self) -> impl Future<Output = ()> + 'static {
        let mut authorization = self.authorization.clone();
        async move { let _ = authorization.changed().await; }
    }

    pub(in crate::user) async fn run_bound(
        &mut self,
        dedicated: Connection,
        mut identity: Operation,
        mut binding: Binding,
        dispatch: &mut Dispatch,
    ) -> Result<Stage, Failure> {
        let channel = tokio::select! {
            biased;
            _ = identity.invalidated() => return Err(Failure::AuthRequired),
            channel = self.wait_open() => channel?,
        };
        identity.verify().await?;
        binding.watch_broker(identity.changes())?;
        binding.activation.same_bus(&dedicated).await?;
        self.activate(dedicated, channel, Some(binding), dispatch,
            |_, _, _| std::future::ready(Ok(()))).await
    }

    async fn wait_open(&mut self) -> Result<UserChannel, Failure> {
        tokio::select! {
            biased;
            _ = self.authorization.changed() => Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(self.registration.deadline) => Err(Failure::ServiceUnavailable),
            channel = &mut self.channel => channel.map_err(|_| Failure::AuthRequired),
        }
    }

    /// The trusted policy must hold exclusive ownership until the operation ends.
    pub async fn run<F>(
        mut self,
        dedicated: Connection,
        authorize: impl FnOnce(OwnedUniqueName, OwnedObjectPath, OwnedObjectPath) -> F,
    ) -> Result<(), Failure>
    where
        F: Future<Output = Result<(), Failure>>,
    {
        let channel = self.wait_open().await?;
        let mut dispatch = Dispatch::default();
        let result = self.activate(dedicated, channel, None, &mut dispatch, authorize).await;
        dispatch.close().await;
        result.map(|_| ())
    }

    async fn activate<F>(
        &mut self,
        dedicated: Connection,
        mut channel: UserChannel,
        binding: Option<Binding>,
        dispatch: &mut Dispatch,
        authorize: impl FnOnce(OwnedUniqueName, OwnedObjectPath, OwnedObjectPath) -> F,
    ) -> Result<Stage, Failure>
    where
        F: Future<Output = Result<(), Failure>>,
    {
        let (confirm, confirmation) = oneshot::channel();
        let target = &self.target;
        channel.pending.deadline = self.registration.deadline;
        let prepare = async {
            let binding = match binding {
                Some(binding) => binding,
                None => Binding::new(&dedicated, target.provider_uid, &target.uuid, &target.ssid,
                    target.device.clone()).await?,
            };
            let activation = binding.activation.clone();
            let (agent, result) = Agent::register_checked(dedicated.clone(), binding, channel, confirmation,
                true, authorize).await?;
            Ok::<_, Failure>((activation, agent, result))
        };
        let (activation, agent, mut result) = tokio::select! {
            biased;
            _ = self.authorization.changed() => return Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(self.registration.deadline) => return Err(Failure::ServiceUnavailable),
            ready = prepare => ready?,
        };
        // MED-130 two-phase barrier: the authenticated `AwaitInput` has
        // already started this worker; confirm EOF/registration readiness and
        // block until the authenticated `Run` releases the activation gate.
        // The resume channel being dropped (never released) is an error, not
        // permission to proceed. Cancellation, the original deadline and
        // owner checks remain in force around the barrier through the
        // caller's selects. An absent receiver is the one-phase `Run` path:
        // no gate is held here.
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Ok(()));
        }
        if let Some(resume) = self.resume.take() {
            resume.await.map_err(|_| Failure::ServiceUnavailable)?;
        }
        let owner = agent.owner.clone();
        let path = agent.path.clone();
        let device = self.target.device.clone();
        dispatch.target = Some(activation);
        dispatch.agent = Some(agent);
        let nm = zbus::Proxy::new_owned(dedicated, owner,
            "/org/freedesktop/NetworkManager", super::NM).await.map_err(|_| Failure::ServiceUnavailable)?;
        let request = async move {
            let any_ap = zbus::ObjectPath::try_from("/").unwrap();
            nm.call_method("ActivateConnection", &(&path, &device, any_ap)).await
        };
        let activate = async {
            dispatch.pending = Some(request.boxed());
            dispatch.receive().await
        };
        tokio::select! {
            biased;
            _ = self.authorization.changed() => Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(self.registration.deadline) => Err(Failure::ServiceUnavailable),
            finished = &mut result => finished.map_err(|_| Failure::ServiceUnavailable)?,
            activation = activate => {
                let _ = confirm.send(Ok(activation?));
                result.await.map_err(|_| Failure::ServiceUnavailable)?
            }
        }
    }
}
