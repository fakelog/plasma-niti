use std::sync::Arc;

use niti_core::trust_store::{TrustCandidateRow, TrustReceiptWire};
use niti_core::{ApiError, DaemonApi, Result, TrustAdmission, TrustOutcome, TrustRequest};
use tokio::sync::{Mutex, MutexGuard};
use zbus::Connection;

use crate::events::EventPublisher;

pub mod dispatch;
mod session;

/// The receipt shape is owned by the core trust store contract.
pub use niti_core::trust_store::TrustReceipt;

/// A borrowed command payload for trust operations, built from a `TrustRequest`.
/// The daemon owns the public operation; core owns only the receipt wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustCommand<'a> {
    pub initiator_uid: u32,
    pub operation_id: &'a str,
    pub credential_id: &'a str,
    pub trusted: bool,
}

impl<'a> From<&'a TrustRequest> for TrustCommand<'a> {
    fn from(request: &'a TrustRequest) -> Self {
        Self {
            initiator_uid: request.initiator_uid(),
            operation_id: request.operation_id().as_str(),
            credential_id: request.credential_id().as_str(),
            trusted: request.trusted(),
        }
    }
}

/// Async executor trait for trust operations. Daemon-local contract; the core
/// trust store owns only the receipt, the candidate row and the D-Bus proxy.
/// No blocking, no retries.
#[async_trait::async_trait]
pub trait TrustExecutor: Send + Sync {
    /// Pre-flight readiness check. A transport failure is reported as `false`
    /// so that `StateManager::begin_trust` may still return a saved terminal
    /// result or `Conflict`.
    async fn ready(&self) -> bool;

    async fn candidates(&self) -> zbus::Result<Vec<TrustCandidateRow>>;

    /// Apply a trust change (dispatch). `None` reports a lost answer.
    async fn apply(&self, command: TrustCommand<'_>, sender: &str) -> Option<TrustReceipt>;

    /// Status lookup only: never writes and never synthesizes a receipt.
    async fn outcome(&self, command: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>>;

    /// Explicit resolution only: may record a missing request as `NotApplied`.
    async fn resolve(&self, command: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>>;
}

pub struct TrustCoordinator {
    api: Arc<DaemonApi>,
    publisher: Arc<EventPublisher>,
    executor: Option<Arc<dyn TrustExecutor>>,
    launcher: Option<(Connection, dispatch::TrustDispatch)>,
    gate: Mutex<()>,
}

impl TrustCoordinator {
    pub(crate) fn new(
        api: Arc<DaemonApi>,
        publisher: Arc<EventPublisher>,
        executor: Option<Arc<dyn TrustExecutor>>,
    ) -> Self {
        Self {
            api,
            publisher,
            executor,
            launcher: None,
            gate: Mutex::new(()),
        }
    }

    pub async fn startup(
        api: Arc<DaemonApi>,
        publisher: Arc<EventPublisher>,
        executor: Option<Arc<dyn TrustExecutor>>,
    ) -> Self {
        let coordinator = Self::new(api, publisher, executor);
        if coordinator.executor.is_some() {
            // Terminal errors are journaled; an unresolved reservation still blocks reads and writes.
            let _ = coordinator.recover_pending().await;
        }
        coordinator
    }

    #[cfg(feature = "trust-arch")]
    pub async fn startup_arch(
        api: Arc<DaemonApi>,
        publisher: Arc<EventPublisher>,
        connection: &Connection,
    ) -> zbus::Result<Self> {
        let dispatch = dispatch::TrustDispatch::new(0);
        let path = niti_helper::managed_trust::dispatch::PATH;
        if connection.object_server().at(path, dispatch.clone()).await?.is_some() {
            return Err(zbus::Error::Failure("TrustDispatch1 already registered".into()));
        }
        let reader = Arc::new(BusTrustExecutor::new(connection.clone()));
        Ok(Self::startup(api, publisher, Some(reader)).await
            .with_session_launcher(connection.clone(), dispatch))
    }

    pub fn with_session_launcher(mut self, connection: Connection, dispatch: dispatch::TrustDispatch) -> Self {
        self.launcher = Some((connection, dispatch));
        self
    }

    pub(super) fn executor(&self) -> Option<&dyn TrustExecutor> {
        self.executor.as_deref()
    }

    /// Non-writing status lookup: it never dispatches and never resolves.
    pub(super) async fn read(&self) -> Result<MutexGuard<'_, ()>> {
        let guard = self.gate.lock().await;
        if self.api.state().pending_trust().await?.is_some() {
            return Err(ApiError::ServiceUnavailable);
        }
        if let Some(executor) = self.executor() {
            if !executor.ready().await {
                return Err(ApiError::ServiceUnavailable);
            }
        }
        Ok(guard)
    }

    pub(super) async fn submit(&self, request: &mut TrustRequest, sender: &str, server_token: bool) -> Result<()> {
        let store = self.executor().ok_or(ApiError::NotInstalled)?;
        let _guard = self.gate.lock().await;
        let state = self.api.state();
        let pending = state.pending_trust().await;
        if let Ok(Some(open)) = pending.as_ref() {
            if server_token && self.launcher.is_some()
                && open.initiator_uid() == request.initiator_uid()
                && open.credential_id() == request.credential_id()
                && open.trusted() == request.trusted()
            {
                *request = TrustRequest::new(open.initiator_uid(), open.credential_id().as_str(),
                    open.trusted(), open.operation_id().as_str().to_owned())?;
            }
        }
        let request = &*request;
        if matches!(&pending, Ok(Some(open)) if open == request) {
            let command = request.into();
            let mut receipt = store.outcome(command).await.map_err(|_| ApiError::ServiceUnavailable)?;
            if let (None, Some((connection, dispatch))) = (&receipt, &self.launcher) {
                let proxy = session::launcher(connection, sender, request.initiator_uid())
                    .await.ok_or(ApiError::ServiceUnavailable)?;
                receipt = dispatch.launch(command, sender, proxy, true).await;
            }
            return self.finish(request, receipt).await;
        }
        if state.replay_trust(request).await? {
            return Ok(());
        }
        // An unreadable reservation forbids dispatch, not replay of a verified terminal result.
        let ready = matches!(pending, Ok(None)) && store.ready().await;
        let launcher = match &self.launcher {
            Some((connection, dispatch)) if ready => session::launcher(connection, sender, request.initiator_uid())
                .await.map(|proxy| (dispatch, proxy)),
            _ => None,
        };
        let available = ready && (self.launcher.is_none() || launcher.is_some());
        match state.begin_trust(request, available).await? {
            TrustAdmission::Replay => Ok(()),
            TrustAdmission::Reserved => {
                let command = request.into();
                let receipt = match launcher {
                    Some((dispatch, proxy)) => dispatch.launch(command, sender, proxy, false).await,
                    None if self.launcher.is_none() => store.apply(command, sender).await,
                    None => return Err(ApiError::ServiceUnavailable),
                };
                self.finish(request, receipt).await
            }
        }
    }

    /// Reconcile even when the caller lost the server-assigned token. Never dispatch a write.
    pub async fn recover_pending(&self) -> Result<()> {
        self.recover(false).await
    }

    /// Definitive executor resolution of the open reservation, for a caller that
    /// may have crashed before dispatch. Still never dispatches a write.
    pub async fn resolve_pending(&self) -> Result<()> {
        self.recover(true).await
    }

    async fn recover(&self, resolve: bool) -> Result<()> {
        let _guard = self.gate.lock().await;
        let Some(request) = self.api.state().pending_trust().await? else {
            return Ok(());
        };
        let store = self.executor().ok_or(ApiError::NotInstalled)?;
        self.reconcile(store, &request, resolve).await
    }

    async fn reconcile(
        &self,
        store: &dyn TrustExecutor,
        request: &TrustRequest,
        resolve: bool,
    ) -> Result<()> {
        let command = request.into();
        let receipt = if resolve {
            store.resolve(command).await.map_err(|_| ApiError::ServiceUnavailable)?
        } else {
            store.outcome(command).await.map_err(|_| ApiError::ServiceUnavailable)?
        };
        self.finish(request, receipt).await
    }

    /// A missing, failed or uncorrelated answer fails closed and keeps the
    /// reservation open; only an exact receipt may close it.
    async fn finish(&self, request: &TrustRequest, receipt: Option<TrustReceipt>) -> Result<()> {
        let receipt = receipt.ok_or(ApiError::ServiceUnavailable)?;
        if receipt.operation_id != request.operation_id().as_str()
            || receipt.credential_id != request.credential_id().as_str()
            || receipt.trusted != request.trusted()
        {
            return Err(ApiError::ServiceUnavailable);
        }
        self.api.state().finish_trust(request, receipt.outcome).await?;
        if receipt.outcome == TrustOutcome::Applied {
            let _ = self.publisher.publish_new().await;
        }
        Ok(())
    }
}

/// Async D-Bus client executor for the isolated TrustStore1 service.
/// Uses the supplied connection only; no blocking, no retries.
pub struct BusTrustExecutor {
    connection: Connection,
}

impl BusTrustExecutor {
    /// Create a new executor using the provided D-Bus connection.
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    /// Get the async proxy for D-Bus calls. Awaits the generated core proxy on
    /// the stored connection; transport failures are reported per operation.
    async fn proxy(&self) -> Result<niti_core::trust_store::TrustStoreProxy<'_>> {
        niti_core::trust_store::TrustStoreProxy::new(&self.connection)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)
    }
}

#[async_trait::async_trait]
impl TrustExecutor for BusTrustExecutor {
    async fn ready(&self) -> bool {
        match self.proxy().await {
            Ok(proxy) => proxy.is_ready().await.unwrap_or(false),
            Err(_) => false,
        }
    }

    async fn candidates(&self) -> zbus::Result<Vec<TrustCandidateRow>> {
        niti_core::trust_store::TrustStoreProxy::new(&self.connection).await?
            .list_managed_trust_candidates().await
    }

    async fn apply(&self, command: TrustCommand<'_>, _sender: &str) -> Option<TrustReceipt> {
        let proxy = self.proxy().await.ok()?;
        let wire: TrustReceiptWire = proxy
            .apply_trust(command.operation_id, command.credential_id, command.trusted)
            .await
            .ok()?;
        wire.try_into().ok()
    }

    async fn outcome(&self, command: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>> {
        let proxy = self.proxy().await?;
        let wire: TrustReceiptWire = match proxy
            .get_trust_outcome(command.operation_id, command.credential_id, command.trusted)
            .await
        {
            Ok(wire) => wire,
            Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.error.TrustUnresolved" => {
                return Ok(None);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        };
        let receipt: TrustReceipt = wire.try_into()?;
        Ok(Some(receipt))
    }

    async fn resolve(&self, command: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>> {
        let proxy = self.proxy().await?;
        let wire: TrustReceiptWire = proxy
            .resolve_trust(command.operation_id, command.credential_id, command.trusted)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        let receipt: TrustReceipt = wire.try_into()?;
        Ok(Some(receipt))
    }
}
