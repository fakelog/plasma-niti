//! Wi-Fi PSK activation through a session broker. Only the broker sees the PSK.

pub mod nm;
pub mod provider;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use futures::StreamExt;
use niti_core::{
    ApiError, ConnectionState, DaemonApi, OperationId, WifiCleanup,
    WifiDisconnect, WifiDisconnectReservation, WifiDispatch, WifiRequestError, WifiTargetIdentity,
};
use niti_secrets::{
    session,
    user::client::SessionBroker,
    Failure,
};
use tokio::{
    sync::{oneshot, Notify},
    time::Instant,
};
use zbus::{interface, message::Header, names::OwnedUniqueName, Connection, OwnedObjectPath};

use crate::api::{dictionary, parse_operation_id, text, Dictionary};
use crate::authorization::{error, Authorizer, NitiError, NitiResult as Result};
use crate::connection::Registry;
use crate::events::EventPublisher;
use crate::other::secrets::{Broker, Channel, Operations, Request, Scope, Use};
use provider::{DisconnectFailure, LinkState, NetworkProvider, WifiTarget};

const TTL_MS: u64 = 60_000;
const RETRY_MS: u64 = 100;
const CONNECT_ACTION: &str = "org.niti.v1.connection.connect";
const DISCONNECT_ACTION: &str = "org.niti.v1.connection.disconnect";

async fn next_cleanup_change(
    changes: &mut Option<futures::stream::BoxStream<'static, ()>>,
    wait_ms: u64,
) -> bool {
    if let Some(stream) = changes.as_mut() {
        match tokio::time::timeout(Duration::from_millis(wait_ms), stream.next()).await {
            Ok(Some(())) => return true,
            Ok(None) => *changes = None,
            Err(_) => {}
        }
    } else {
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }
    false
}

async fn disconnected_target(
    provider: &dyn NetworkProvider,
    link: &str,
    ssid: &str,
    expected: &WifiTargetIdentity,
) -> niti_core::Result<Option<WifiTarget>> {
    let (target, state) = provider.link_state(link, ssid).await?;
    if state != LinkState::Disconnected
        || target.interface != link
        || target.ssid != ssid
        || &target.identity() != expected
    {
        return Ok(None);
    }
    Ok(Some(target))
}

async fn broker_owner_bound(client: &SessionBroker) -> niti_core::Result<()> {
    // `check_owner` drains the NameOwnerChanged subscription held since
    // `SessionBroker::bind` and re-reads the live owner, so a released,
    // replaced or even transiently lost name fails closed.
    client.check_owner().await.map_err(|_| ApiError::AuthRequired)
}

struct Entry {
    client: Arc<SessionBroker>,
    slot: u64,
    deadline: Instant,
    revoked: oneshot::Sender<()>,
}

struct Admission {
    revoked: oneshot::Receiver<()>,
}

#[derive(Default)]
pub struct SessionBrokers {
    entries: Mutex<HashMap<String, Entry>>,
}

impl SessionBrokers {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Broker for SessionBrokers {
    fn open(&self, _: &Request) -> niti_core::Result<Channel> {
        Err(ApiError::ServiceUnavailable)
    }

    async fn open_async(&self, request: &Request) -> niti_core::Result<Channel> {
        let operation = request.operation.as_str();
        let (client, slot, deadline) = {
            let entries = self.entries.lock().unwrap();
            let entry = entries.get(operation).ok_or(ApiError::InvalidArg)?;
            (entry.client.clone(), entry.slot, entry.deadline)
        };
        let secret = client.open(slot, operation).await.map_err(failure_error)?;
        remaining(deadline.min(Instant::from_std(secret.deadline)))?;
        client.check_owner().await.map_err(failure_error)?;
        let ttl = remaining(deadline.min(Instant::from_std(secret.deadline)))?;
        Ok((secret.fd, operation.to_owned(), ttl))
    }

    fn revoke(&self, request: &Request) {
        // Registration::drop also runs on success. Only the worker can request rollback.
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap()
            .remove(request.operation.as_str())
        {
            let _ = entry.revoked.send(());
        }
    }
}

pub struct UnavailableMachine;

#[async_trait]
impl Broker for UnavailableMachine {
    fn open(&self, _: &Request) -> niti_core::Result<Channel> {
        Err(ApiError::ServiceUnavailable)
    }

    fn revoke(&self, _: &Request) {}
}

fn remaining(deadline: Instant) -> niti_core::Result<u64> {
    let ttl = deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    if ttl == 0 {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(ttl)
}

fn failure_error(failure: Failure) -> ApiError {
    match failure {
        Failure::InvalidArg => ApiError::InvalidArg,
        Failure::AuthRequired => ApiError::AuthRequired,
        Failure::ServiceUnavailable => ApiError::ServiceUnavailable,
        Failure::Cancelled => ApiError::Failed,
    }
}

fn rollback_error(error: ApiError) -> ApiError {
    match error {
        ApiError::InvalidArg
        | ApiError::AuthRequired
        | ApiError::ServiceUnavailable
        | ApiError::Conflict => error,
        _ => ApiError::Failed,
    }
}

fn request_error(failure: WifiRequestError, caller_token: bool) -> NitiError {
    match failure {
        WifiRequestError::Conflict(Some(id)) if caller_token => NitiError::Conflict(id.to_string()),
        WifiRequestError::Conflict(_) => error(ApiError::Conflict),
        WifiRequestError::Api(failure) => error(failure),
    }
}

fn reply(operation: &OperationId) -> Dictionary {
    dictionary([("operation_id", text(operation.as_str()))])
}

pub struct WifiConfig {
    pub sessions: Arc<SessionBrokers>,
    pub daemon_uid: u32,
    pub provider: Arc<dyn NetworkProvider>,
}

#[derive(Clone)]
pub struct WifiApi {
    pub api: Arc<DaemonApi>,
    pub authorizer: Authorizer,
    pub provider: Arc<dyn NetworkProvider>,
    pub operations: Operations,
    pub sessions: Arc<SessionBrokers>,
    pub registry: Registry,
    pub publisher: Arc<EventPublisher>,
    pub connection: Connection,
    pub daemon_uid: u32,
    pub loss_notifications: Arc<Notify>,
}

enum Recovery {
    Disconnect(WifiDisconnectReservation),
    Refusal(WifiDisconnectReservation, ApiError),
    Activation(WifiCleanup),
}

struct LossObserver {
    api: Arc<DaemonApi>,
    provider: Arc<dyn NetworkProvider>,
    publisher: Arc<EventPublisher>,
    connection: Connection,
    notifications: Arc<Notify>,
}

pub(crate) struct LossScan {
    observer: LossObserver,
    changes: Option<futures::stream::BoxStream<'static, ()>>,
    retry: bool,
}

#[interface(name = "org.niti.v1.Wifi")]
impl WifiApi {
    async fn connect_wifi(
        &self,
        ssid: &str,
        link_name: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let deadline = Instant::now() + Duration::from_millis(TTL_MS);
        let attempt = self
            .authorizer
            .begin(connection, &header, CONNECT_ACTION, None)
            .await?;
        let result = self
            .connect_wifi_inner(ssid, link_name, operation_id, &header, &attempt, deadline)
            .await;
        attempt.finish(result, "Accepted")
    }

    async fn disconnect_wifi(
        &self,
        link_name: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let attempt = self
            .authorizer
            .begin(connection, &header, DISCONNECT_ACTION, None)
            .await?;
        let result = self.disconnect_wifi_inner(link_name, operation_id).await;
        attempt.finish(result, "Success")
    }
}

impl WifiApi {
    async fn connect_wifi_inner(
        &self,
        ssid: &str,
        link_name: &str,
        operation_id: String,
        header: &Header<'_>,
        attempt: &crate::audit::Attempt,
        deadline: Instant,
    ) -> Result<Dictionary> {
        let caller_token = !operation_id.is_empty();
        let on_error = |failure| request_error(failure, caller_token);
        let operation = parse_operation_id(operation_id).unwrap_or_default();
        let sender = header
            .sender()
            .ok_or_else(|| error(ApiError::AuthRequired))?;
        let uid = attempt.uid().ok_or_else(|| error(ApiError::AuthRequired))?;
        remaining(deadline).map_err(error)?;
        if let Some(existing) = self
            .api
            .state()
            .check_wifi_connect(link_name, ssid, &operation, deadline)
            .await
            .map_err(on_error)?
        {
            return Ok(reply(&existing.operation_id));
        }
        let prepared = tokio::time::timeout_at(deadline, async {
            let target = self.provider.psk_profile(link_name, ssid).await?;
            if target.interface != link_name || target.ssid != ssid {
                return Err(ApiError::Conflict);
            }
            let client = Arc::new(
                SessionBroker::bind(&self.connection, self.daemon_uid, uid)
                    .await
                    .map_err(failure_error)?,
            );
            let session =
                session::verify(&self.connection, sender.as_str(), client.owner(), uid, None)
                    .await
                    .map_err(|_| ApiError::AuthRequired)?;
            target.ownership.check()?;
            let slot = client
                .prepare(
                    operation.as_str(),
                    sender.as_str(),
                    &target.uuid,
                    &target.ssid,
                    target.device.clone(),
                    target.nm_owner.as_str(),
                    target.profile.clone(),
                    &target.interface,
                    deadline,
                )
                .await
                .map_err(failure_error)?;
            Ok(Worker {
                wifi: self.clone(),
                target,
                client,
                slot,
                session,
                deadline,
                request: Request {
                    operation: operation.clone(),
                    sender: sender.to_owned().into(),
                    uid,
                    scope: Scope::User {
                        uid,
                        session: "local".to_owned(),
                    },
                    usage: Use::WifiPsk,
                },
            })
        })
        .await
        .map_err(|_| error(ApiError::ServiceUnavailable))?;
        let worker = match prepared {
            Ok(worker) => worker,
            Err(failure) => {
                // Another admission may have committed while the broker was busy.
                remaining(deadline).map_err(error)?;
                if let Some(existing) = self
                    .api
                    .state()
                    .check_wifi_connect(link_name, ssid, &operation, deadline)
                    .await
                    .map_err(on_error)?
                {
                    return Ok(reply(&existing.operation_id));
                }
                return Err(error(failure));
            }
        };
        let cancelled = match self
            .registry
            .start_wifi(
                &self.api,
                &worker.target,
                &operation,
                deadline,
                worker.client.clone(),
                worker.slot,
            )
            .await
        {
            Ok(Some(cancelled)) => cancelled,
            other => {
                let _ = worker.client.cancel(worker.slot, operation.as_str()).await;
                return other.map(|_| reply(&operation)).map_err(on_error);
            }
        };
        let grant = worker.admit().await;
        let _ = self.publisher.publish_new().await;
        tokio::spawn(worker.run(cancelled, grant));
        Ok(reply(&operation))
    }

    async fn disconnect_wifi_inner(&self, link: &str, operation_id: String) -> Result<Dictionary> {
        let caller_token = !operation_id.is_empty();
        let operation = parse_operation_id(operation_id).unwrap_or_default();
        let state = self.api.state();
        let reservation = match state
            .reserve_exact_wifi_disconnect(link, &operation)
            .await
            .map_err(|failure| request_error(failure, caller_token))?
        {
            WifiDisconnect::Replay(id) | WifiDisconnect::Noop(id) => return Ok(reply(&id)),
            WifiDisconnect::Reserved(reservation) => reservation,
        };
        // Every refusal below is persisted through finish_wifi_disconnect so
        // the running token is never stranded; only a transaction failure
        // hands the reservation to recovery.
        let prepared = self.exact_disconnect_target(&reservation).await;
        let (outcome, held) = match &prepared {
            Ok((target, receipt)) => {
                let outcome = match self.provider.disconnect(target, receipt).await {
                    Ok(()) => Ok(()),
                    Err(DisconnectFailure::Refused(failure)) => Err(failure),
                    Err(DisconnectFailure::Indeterminate) => {
                        // The dispatch outcome is unknown; never retry it. The
                        // reservation stays exclusive for recovery, which publishes
                        // only exact terminal + device-down evidence.
                        let _ = state.mark_wifi_disconnect_indeterminate(&reservation).await;
                        self.reconcile(Recovery::Disconnect(reservation));
                        return Err(error(ApiError::ServiceUnavailable));
                    }
                };
                (outcome, Some(target))
            }
            Err(failure) => (Err(*failure), None),
        };
        // Hold the stable ownership watch through the journal commit so a
        // takeover cannot publish a false Disconnected. A refusal publishes
        // nothing, so it is never gated on invalidation.
        let committed = match (outcome, held) {
            (Ok(()), Some(target)) => tokio::select! {
                biased;
                _ = target.ownership.invalidated() => false,
                result = state.finish_wifi_disconnect(&reservation, outcome) => result.is_ok(),
            },
            _ => state.finish_wifi_disconnect(&reservation, outcome).await.is_ok(),
        };
        if !committed {
            self.reconcile(match outcome {
                Ok(()) => Recovery::Disconnect(reservation),
                Err(failure) => Recovery::Refusal(reservation, failure),
            });
            return Err(error(ApiError::ServiceUnavailable));
        }
        if outcome.is_err() {
            self.loss_notifications.notify_one();
        }
        outcome.map_err(error)?;
        let _ = self.publisher.publish_new().await;
        Ok(reply(&reservation.operation_id))
    }

    /// Resolve the exact persisted generation target and receipt before
    /// dispatch. A reservation row from before exact evidence is required can
    /// never authorize a provider action, and neither can a mismatched
    /// generation; provider lookups keep their public error classification.
    async fn exact_disconnect_target(
        &self,
        reservation: &WifiDisconnectReservation,
    ) -> niti_core::Result<(WifiTarget, OwnedObjectPath)> {
        let receipt = reservation
            .receipt
            .as_deref()
            .filter(|receipt| !receipt.is_empty())
            .and_then(|receipt| OwnedObjectPath::try_from(receipt).ok())
            .ok_or(ApiError::ServiceUnavailable)?;
        let link = self.api.get_link(&reservation.link_name).await?;
        let ssid = link.ssid.ok_or(ApiError::ServiceUnavailable)?;
        let target = self
            .provider
            .psk_profile(&reservation.link_name, &ssid)
            .await?;
        if reservation.target.as_ref() != Some(&target.identity())
            || target.ssid != ssid
            || target.interface != reservation.link_name
        {
            return Err(ApiError::Conflict);
        }
        Ok((target, receipt))
    }

    pub(crate) async fn recover_pending(&self) -> niti_core::Result<()> {
        // Enumerate before exposing Wifi: a running RPC must never race its own recovery.
        let state = self.api.state();
        let deadline = Instant::now() + Duration::from_millis(TTL_MS);
        let cleanups = state.pending_wifi_cleanups(deadline).await?;
        for reservation in state.pending_wifi_disconnects().await? {
            self.reconcile(Recovery::Disconnect(reservation));
        }
        for cleanup in cleanups {
            if !matches!(cleanup.evidence(), WifiDispatch::PossiblyDispatched) {
                self.reconcile(Recovery::Activation(cleanup));
            }
        }
        Ok(())
    }

    pub(crate) async fn initial_loss_scan(&self) -> LossScan {
        let observer = LossObserver {
            api: self.api.clone(),
            provider: self.provider.clone(),
            publisher: self.publisher.clone(),
            connection: self.connection.clone(),
            notifications: self.loss_notifications.clone(),
        };
        let changes = observer.provider.recovery_changes().await.ok();
        let retry = observer.recheck().await;
        LossScan {
            observer,
            changes,
            retry,
        }
    }

    fn reconcile(&self, pending: Recovery) {
        let wifi = self.clone();
        tokio::spawn(async move {
            // Re-evaluate the current exact state after subscription
            // errors and failed attempts; an event only shortens the wait.
            let mut wait = RETRY_MS;
            let mut changes: Option<futures::stream::BoxStream<'static, ()>> = None;
            loop {
                if changes.is_none() {
                    changes = wifi.provider.recovery_changes().await.ok();
                }
                let outcome = match &pending {
                    Recovery::Disconnect(reservation) => wifi.resolve_disconnect(reservation).await,
                    Recovery::Refusal(reservation, failure) => wifi
                        .api
                        .state()
                        .finish_wifi_disconnect(reservation, Err(*failure))
                        .await
                        .map_err(|_| ApiError::ServiceUnavailable),
                    Recovery::Activation(cleanup) => wifi.resolve_cleanup(cleanup).await,
                };
                if outcome.is_ok() {
                    if matches!(&pending, Recovery::Refusal(..)) {
                        wifi.loss_notifications.notify_one();
                    }
                    let _ = wifi.publisher.publish_new().await;
                    return;
                }
                match changes.as_mut() {
                    Some(stream) => {
                        let next =
                            tokio::time::timeout(Duration::from_millis(wait), stream.next()).await;
                        if matches!(next, Ok(None)) {
                            changes = None;
                        }
                    }
                    None => tokio::time::sleep(Duration::from_millis(wait)).await,
                }
                wait = (wait * 2).min(1_000);
            }
        });
    }

    async fn resolve_cleanup(&self, cleanup: &WifiCleanup) -> niti_core::Result<()> {
        let deadline = Instant::now() + Duration::from_millis(TTL_MS);
        let expected = cleanup.target.as_ref().ok_or(ApiError::ServiceUnavailable)?;
        let (target, confirmed_receipt) = match cleanup.evidence() {
            WifiDispatch::NotDispatched => (
                self.disconnected_target(&cleanup.link_name, &cleanup.ssid, Some(expected))
                    .await?,
                None,
            ),
            WifiDispatch::Exact(path) => {
                let receipt = OwnedObjectPath::try_from(path.as_str())
                    .map_err(|_| ApiError::ServiceUnavailable)?;
                let target = self.provider.psk_profile(&cleanup.link_name, &cleanup.ssid).await?;
                if &target.identity() != expected || target.ssid != cleanup.ssid {
                    return Err(ApiError::ServiceUnavailable);
                }
                self.provider.confirm_cleanup(&target, &receipt).await?;
                (target, Some(path))
            }
            WifiDispatch::PossiblyDispatched => return Err(ApiError::ServiceUnavailable),
        };
        let state = self.api.state();
        tokio::select! {
            biased;
            _ = target.ownership.invalidated() => Err(ApiError::ServiceUnavailable),
            result = state.finish_wifi_cleanup(
                cleanup,
                confirmed_receipt.as_deref(),
                deadline,
            ) => result,
        }
    }

    async fn resolve_disconnect(
        &self,
        reservation: &WifiDisconnectReservation,
    ) -> niti_core::Result<()> {
        let link = self.api.get_link(&reservation.link_name).await?;
        let ssid = link.ssid.ok_or(ApiError::ServiceUnavailable)?;
        let state = self.api.state();
        // The provider can still be processing the original Disconnect.
        let Ok(target) = self
            .disconnected_target(&link.name, &ssid, reservation.target.as_ref())
            .await
        else {
            state
                .mark_wifi_disconnect_indeterminate(reservation)
                .await?;
            return Err(ApiError::ServiceUnavailable);
        };
        // Fail closed on a missing receipt: only exact terminal evidence may
        // publish Disconnected, and a persisted receipt is part of it.
        let receipt = match reservation.receipt.as_deref() {
            Some(receipt) if !receipt.is_empty() => receipt,
            _ => {
                state.mark_wifi_disconnect_indeterminate(reservation).await?;
                return Err(ApiError::ServiceUnavailable);
            }
        };
        let receipt: OwnedObjectPath = match receipt.try_into().ok() {
            Some(receipt) => receipt,
            None => {
                state.mark_wifi_disconnect_indeterminate(reservation).await?;
                return Err(ApiError::ServiceUnavailable);
            }
        };
        // The exact receipt must be terminal or gone, never still live, and
        // ownership (bus/unique owner, generation snapshot) plus the exclusive
        // device are re-pinned through the same exact-cleanup evidence used for
        // committed cleanups. Fail closed on missing evidence.
        if self.provider.settled_cleanup(&target, Some(&receipt)).await.is_err() {
            state.mark_wifi_disconnect_indeterminate(reservation).await?;
            return Err(ApiError::ServiceUnavailable);
        }
        tokio::select! {
            biased;
            _ = target.ownership.invalidated() => Err(ApiError::ServiceUnavailable),
            result = state.finish_wifi_disconnect(reservation, Ok(())) => result.map_err(|_| ApiError::ServiceUnavailable),
        }
    }

    async fn disconnected_target(
        &self,
        link: &str,
        ssid: &str,
        expected: Option<&WifiTargetIdentity>,
    ) -> niti_core::Result<WifiTarget> {
        let expected = expected.ok_or(ApiError::ServiceUnavailable)?;
        disconnected_target(self.provider.as_ref(), link, ssid, expected)
            .await?
            .ok_or(ApiError::ServiceUnavailable)
    }
}

impl LossScan {
    pub(crate) fn spawn(self) {
        tokio::spawn(self.observer.run(self.changes, self.retry));
    }
}

impl LossObserver {
    async fn run(
        self,
        mut changes: Option<futures::stream::BoxStream<'static, ()>>,
        mut retry_scan: bool,
    ) {
        let mut wait = RETRY_MS;
        loop {
            let scheduled = retry_scan || changes.is_none();
            tokio::select! {
                biased;
                _ = self.connection.closed() => return,
                _ = self.notifications.notified() => {
                    if changes.is_none() {
                        changes = self.provider.recovery_changes().await.ok();
                    }
                    retry_scan = self.recheck().await;
                    wait = RETRY_MS;
                }
                change = async {
                    match changes.as_mut() {
                        Some(stream) => stream.next().await,
                        None => std::future::pending::<Option<()>>().await,
                    }
                } => {
                    wait = RETRY_MS;
                    if change.is_some() {
                        retry_scan = self.recheck().await;
                    } else {
                        changes = None;
                        retry_scan = true;
                    }
                }
                _ = async {
                    if scheduled {
                        tokio::time::sleep(Duration::from_millis(wait)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let unsubscribed = changes.is_none();
                    if unsubscribed {
                        changes = self.provider.recovery_changes().await.ok();
                    }
                    let resubscribed = unsubscribed && changes.is_some();
                    if retry_scan || resubscribed {
                        retry_scan = self.recheck().await;
                    }
                    if retry_scan || changes.is_none() {
                        wait = (wait * 2).min(1_000);
                    } else {
                        wait = RETRY_MS;
                    }
                }
            }
        }
    }

    async fn recheck(&self) -> bool {
        let generations = match self.api.state().connected_wifi_generations().await {
            Ok(generations) => generations,
            Err(_) => return true,
        };
        let mut retry = false;
        for generation in generations {
            let Ok(receipt) = OwnedObjectPath::try_from(generation.receipt.as_str()) else {
                continue;
            };
            // A connected or occupied target is terminal for this signal, not
            // a reason to keep scanning it on a timer.
            let target = match disconnected_target(
                self.provider.as_ref(),
                &generation.link_name,
                &generation.ssid,
                &generation.target,
            )
            .await
            {
                Ok(Some(target)) => target,
                Ok(None) => continue,
                Err(_) => {
                    retry = true;
                    continue;
                }
            };
            match self.provider.confirm_disconnected(&target, &receipt).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(_) => {
                    retry = true;
                    continue;
                }
            }
            let committed = tokio::select! {
                biased;
                _ = target.ownership.invalidated() => false,
                result = self.api.state().commit_wifi_loss(&generation) => {
                    match result {
                        Ok(committed) => committed,
                        Err(_) => {
                            retry = true;
                            false
                        }
                    }
                }
            };
            if committed {
                let _ = self.publisher.publish_new().await;
            }
        }
        retry
    }
}

enum CleanupOutcome {
    Proven,
    Unresolved,
}

struct Worker {
    wifi: WifiApi,
    target: WifiTarget,
    client: Arc<SessionBroker>,
    slot: u64,
    session: (OwnedUniqueName, OwnedObjectPath),
    deadline: Instant,
    request: Request,
}

impl Worker {
    async fn advance(&self, state: ConnectionState) -> niti_core::Result<()> {
        self.wifi
            .registry
            .advance_wifi(&self.wifi.api, &self.target, &self.request.operation, state)
            .await
    }

    async fn admit(&self) -> niti_core::Result<Admission> {
        self.advance(ConnectionState::PreparingCredentials).await?;
        remaining(self.deadline)?;
        let (revoked, receiver) = oneshot::channel();
        let operation = self.request.operation.as_str();
        self.wifi.sessions.entries.lock().unwrap().insert(
            operation.to_owned(),
            Entry {
                client: self.client.clone(),
                slot: self.slot,
                deadline: self.deadline,
                revoked,
            },
        );
        if let Err(failure) = self
            .wifi
            .registry
            .admit_wifi(&self.wifi.operations, &self.request, self.deadline)
            .await
        {
            self.wifi.sessions.revoke(&self.request);
            return Err(failure);
        }
        Ok(Admission { revoked: receiver })
    }

    async fn run(
        self,
        mut cancelled: oneshot::Receiver<()>,
        grant: niti_core::Result<Admission>,
    ) {
        let mut receipt = None;
        let mut dispatched = false;
        let result = match grant {
            Err(failure) => Err(failure),
            Ok(Admission {
                revoked: mut revoked,
            }) => tokio::select! {
                biased;
                _ = &mut cancelled => Err(ApiError::Cancelled),
                _ = &mut revoked => Err(ApiError::ServiceUnavailable),
                _ = tokio::time::sleep_until(self.deadline) => Err(ApiError::ServiceUnavailable),
                _ = self.target.ownership.invalidated() => Err(ApiError::Conflict),
                result = self.activate(&mut receipt, &mut dispatched) => result,
            },
        };
        match result {
            Ok(active) => {
                self.wifi.loss_notifications.notify_one();
                let _ = self.wifi.publisher.publish_new().await;
                self.save(&active).await;
            }
            Err(failure) => {
                let (settle, registration) = self
                    .wifi
                    .registry
                    .begin_wifi_cleanup(&self.request.operation)
                    .await;
                drop(registration);
                if let Some(settle) = settle {
                    let _ = settle.await;
                }
                // Missing slot/receipt never proves that no activation was
                // dispatched. Only proven cleanup may release the admission;
                // an unresolved possible dispatch stays durable cleanup-pending.
                if matches!(
                    self.cleanup(receipt.as_ref(), dispatched).await,
                    CleanupOutcome::Unresolved
                ) {
                    let _ = self
                        .wifi
                        .api
                        .state()
                        .fail_connect(
                            &self.target.interface,
                            &self.request.operation,
                            ApiError::ServiceUnavailable,
                        )
                        .await;
                    return;
                }
                // Retry the journal commit separately. Never repeat a provider
                // action after cleanup or let the activation deadline release the link.
                let mut wait = RETRY_MS;
                loop {
                    if self
                        .wifi
                        .registry
                        .rollback_wifi(
                            &self.wifi.api,
                            &self.request.operation,
                            &self.target,
                            receipt.as_ref(),
                            rollback_error(failure),
                        )
                        .await
                        .is_ok()
                    {
                        let _ = self.wifi.publisher.publish_new().await;
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    wait = (wait * 2).min(1_000);
                }
            }
        }
    }

    async fn activate(
        &self,
        receipt: &mut Option<OwnedObjectPath>,
        dispatched: &mut bool,
    ) -> niti_core::Result<OwnedObjectPath> {
        self.client
            .await_input(self.slot, self.request.operation.as_str())
            .await
            .map_err(failure_error)?;
        let run = self
            .client
            .prepare_run(self.slot, self.request.operation.as_str())
            .await
            .map_err(failure_error)?;
        self.wifi
            .registry
            .claim_wifi_dispatch(&self.wifi.api, &self.request.operation)
            .await?;
        *dispatched = true;
        let active = run.await.map_err(failure_error)?;
        *receipt = Some(active.clone());
        // Record the exact receipt as soon as it is known; only an exact
        // receipt may later retire a possibly-dispatched cleanup.
        self
            .wifi
            .api
            .note_wifi_connect_receipt(&self.request.operation, active.as_str())
            .await?;
        for state in [
            ConnectionState::StartingProvider,
            ConnectionState::Connecting,
            ConnectionState::ApplyingNetworkPolicy,
        ] {
            self.advance(state).await?;
            let _ = self.wifi.publisher.publish_new().await;
        }
        if !self
            .wifi
            .provider
            .confirm_active(&self.target, &active)
            .await?
        {
            return Err(ApiError::ServiceUnavailable);
        }
        // The broker's well-known name can be released while its unique
        // connection and session live on; verify the binding before commit.
        broker_owner_bound(&self.client).await.map_err(|_| ApiError::AuthRequired)?;
        let session = session::verify(
            &self.wifi.connection,
            self.request.sender.as_str(),
            self.client.owner(),
            self.request.uid,
            None,
        )
        .await
        .map_err(|_| ApiError::AuthRequired)?;
        if session != self.session {
            return Err(ApiError::AuthRequired);
        }
        // The session verification is async: re-check the held owner
        // subscription so a release during it fails closed before Connected.
        broker_owner_bound(&self.client).await.map_err(|_| ApiError::AuthRequired)?;
        tokio::select! {
            biased;
            _ = self.client.invalidated() => return Err(ApiError::AuthRequired),
            result = self.advance(ConnectionState::Connected) => result?,
        }
        Ok(active)
    }

    // Refusing to persist must never touch the committed activation: after
    // Connected has committed, Cancel would undo it and provider cleanup is a
    // second lifecycle event. Discard the stage without authorizing a write.
    async fn save(&self, active: &OwnedObjectPath) {
        // The binding must still hold before the terminal Save. An invalidated
        // binding fails closed without Save or Cancel on the bus.
        if broker_owner_bound(&self.client).await.is_err() {
            eprintln!("Wi-Fi persistence refused: broker binding invalidated: org.niti.error.AuthRequired");
            return;
        }
        // Re-check after the async owner verification before calling save.
        let refused = Instant::now() >= self.deadline || self.target.ownership.check().is_err();
        if refused {
            eprintln!("Wi-Fi persistence refused: org.niti.error.ServiceUnavailable");
            // Deliver the one-shot terminal decision so the broker releases
            // its stage/receipt and a late Cancel cannot undo Connected.
            let _ = self
                .client
                .discard(self.slot, self.request.operation.as_str(), active)
                .await;
            return;
        }
        let save = self
            .client
            .save(self.slot, self.request.operation.as_str(), active);
        tokio::pin!(save);
        tokio::select! {
            biased;
            // Poll the started Save before the timeout branch can decide, so a
            // not-yet-polled Save never starts after expiry.
            result = &mut save => {
                if result.is_err() || Instant::now() >= self.deadline || self.target.ownership.check().is_err() {
                    eprintln!("Wi-Fi persistence failed: org.niti.error.ServiceUnavailable");
                }
            }
            _ = tokio::time::sleep_until(self.deadline) => {
                eprintln!("Wi-Fi persistence indeterminate: org.niti.error.ServiceUnavailable");
                let _ = save.await;
            }
        }
    }

    async fn cleanup(
        &self,
        receipt: Option<&OwnedObjectPath>,
        dispatched: bool,
    ) -> CleanupOutcome {
        let mut wait = RETRY_MS;
        let mut changes = None;
        let mut drained = false;
        let mut lost = false;
        loop {
            if changes.is_none() {
                changes = self.wifi.provider.recovery_changes().await.ok();
            }
            if !drained && !lost {
                match self.client.cancel(self.slot, self.request.operation.as_str()).await {
                    Ok(()) => drained = true,
                    Err(Failure::ServiceUnavailable) => {
                        // A live worker can still be collecting a late receipt.
                        // Keep retrying even after the activation deadline.
                        lost = broker_owner_bound(&self.client).await.is_err();
                    }
                    Err(_) => lost = true,
                }
            }
            let provider = &self.wifi.provider;
            let confirmed = if drained {
                provider.settled_cleanup(&self.target, receipt).await.is_ok()
            } else if lost {
                if dispatched {
                    // An unknown activation cannot be retired from a matching
                    // device path. Only an exact receipt permits passive cleanup.
                    let Some(receipt) = receipt else {
                        return CleanupOutcome::Unresolved;
                    };
                    provider.confirm_cleanup(&self.target, receipt).await.is_ok()
                } else {
                    // A known not-dispatched boundary still needs provider settlement.
                    provider.settled_cleanup(&self.target, receipt).await.is_ok()
                }
            } else {
                false
            };
            if confirmed {
                return CleanupOutcome::Proven;
            }
            if next_cleanup_change(&mut changes, wait).await {
                wait = RETRY_MS;
            } else {
                wait = (wait * 2).min(1_000);
            }
        }
    }
}
