use super::*;
use crate::{AgentClient, NetworkWriteFence};
use async_trait::async_trait;
use std::sync::Arc;

pub(super) struct Plan<'a> {
    pub(super) ownership: &'a EthernetOwnership,
    pub(super) claim: &'a InterfaceClaim,
    pub(super) pair: &'a Pair,
    pub(super) routes: &'a [ProviderVerification],
}

impl Plan<'_> {
    pub(super) fn check(&self) -> Result<(), ApiError> {
        if self.ownership.config.desired(&self.claim.interface)? != self.pair.target.backend
            || self.routes.last().map(|r| r.epoch) != Some(self.claim.provider_epoch)
            || !self.routes.iter().all(|v| self.ownership.api.providers().is_current(v))
        {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    pub(super) fn confirm(&self, current: &Pair, owner: Option<EthernetBackend>) -> Result<(), ApiError> {
        if current.source != self.pair.source
            || current.target != self.pair.target
            || current.managed != owner
        {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    async fn current(&self) -> Result<Pair, ApiError> {
        self.ownership.observer.pair(&self.claim.interface, self.claim.backend).await
    }
}

#[async_trait]
pub(super) trait Dispatch: Send + 'static {
    fn release_operation(&self) -> &'static str;
    fn durable(&self) -> bool;
    fn routes(
        &self,
        source: EthernetBackend,
        target: EthernetBackend,
        api: &DaemonApi,
    ) -> Result<Vec<ProviderVerification>, ApiError>;
    async fn prepare(&mut self, plan: &Plan<'_>) -> Result<(), ApiError>;
    async fn stage(&mut self, plan: &Plan<'_>, fence: &NetworkWriteFence) -> Result<(), ApiError>;
    async fn finish(&mut self, plan: &Plan<'_>, committed: bool) -> Result<(), ApiError>;
}

pub(super) struct System {
    agent: Arc<dyn AgentClient>,
    serial: Option<u64>,
}

impl System {
    pub(super) fn new(agent: Arc<dyn AgentClient>) -> Self {
        Self { agent, serial: None }
    }
}

#[async_trait]
impl Dispatch for System {
    fn release_operation(&self) -> &'static str {
        "transfer"
    }

    fn durable(&self) -> bool {
        true
    }

    fn routes(
        &self,
        source: EthernetBackend,
        target: EthernetBackend,
        api: &DaemonApi,
    ) -> Result<Vec<ProviderVerification>, ApiError> {
        Ok(vec![route(target, "transfer", api)?, route(source, "transfer", api)?])
    }

    async fn prepare(&mut self, plan: &Plan<'_>) -> Result<(), ApiError> {
        if plan.ownership.api.state().pending_ethernet_transfer().await?.is_some() {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    async fn stage(&mut self, plan: &Plan<'_>, fence: &NetworkWriteFence) -> Result<(), ApiError> {
        let serial = plan.ownership.api.state().begin_ethernet_transfer(fence).await?;
        self.serial = Some(serial);
        self.agent
            .stage_ethernet_transfer(
                serial,
                &plan.claim.claim_id,
                &plan.claim.interface,
                &plan.pair.source,
                &plan.pair.target,
            )
            .await
    }

    async fn finish(&mut self, plan: &Plan<'_>, committed: bool) -> Result<(), ApiError> {
        if let Some(serial) = self.serial {
            let state = plan.ownership.api.state();
            let token = &plan.claim.claim_id;
            let decision = state.pending_ethernet_transfer().await?.ok_or(ApiError::Failed)?;
            if decision != (serial, token.clone(), plan.claim.interface.clone(), committed) {
                return Err(ApiError::Conflict);
            }
            settle(state, self.agent.as_ref(), serial, token, committed).await?;
        }
        Ok(())
    }
}

async fn settle(
    state: &crate::StateManager,
    agent: &dyn AgentClient,
    serial: u64,
    token: &str,
    committed: bool,
) -> Result<(), ApiError> {
    agent.finish_ethernet_transfer(serial, token, committed).await?;
    state.acknowledge_ethernet_transfer(serial, token, committed).await
}

impl EthernetOwnership {
    pub async fn transfer_recovery_requested(&self) {
        self.recovery.notified().await;
    }

    pub async fn recover_transfer(&self, agent: &dyn AgentClient) -> Result<(), ApiError> {
        // Never resolve an undecided transaction while its coordinator can still commit.
        let _exclusive = self.policy.write().await;
        let state = self.api.state();
        if let Some((serial, token, interface, committed)) = state.pending_ethernet_transfer().await? {
            settle(state, agent, serial, &token, committed).await?;
            if !committed || state.interface_ownership(&interface).await?.state != OwnershipState::Verified {
                self.refresh(&interface).await?;
            }
        }
        Ok(())
    }
}

pub(super) struct Local<D: EthernetDriver> {
    driver: D,
    backup: Option<(D::Snapshot, D::Snapshot)>,
    acquired: bool,
}

impl<D: EthernetDriver> Local<D> {
    pub(super) fn new(driver: D) -> Self {
        Self { driver, backup: None, acquired: false }
    }
}

#[async_trait]
impl<D: EthernetDriver> Dispatch for Local<D> {
    fn release_operation(&self) -> &'static str {
        "disconnect"
    }

    fn durable(&self) -> bool {
        false
    }

    fn routes(
        &self,
        source: EthernetBackend,
        target: EthernetBackend,
        api: &DaemonApi,
    ) -> Result<Vec<ProviderVerification>, ApiError> {
        Ok(vec![
            route(target, "connect", api)?,
            route(target, "disconnect", api)?,
            route(source, "connect", api)?,
            route(source, "disconnect", api)?,
        ])
    }

    async fn prepare(&mut self, plan: &Plan<'_>) -> Result<(), ApiError> {
        let interface = &plan.claim.interface;
        let old = self.driver.snapshot(interface, &plan.pair.source).await?;
        let standby = self.driver.snapshot(interface, &plan.pair.target).await?;
        self.backup = Some((old, standby));
        Ok(())
    }

    async fn stage(&mut self, plan: &Plan<'_>, _: &NetworkWriteFence) -> Result<(), ApiError> {
        let interface = &plan.claim.interface;
        self.driver.apply(interface, &plan.pair.source, "release").await?;
        plan.confirm(&plan.current().await?, None)?;
        plan.check()?;
        self.acquired = true;
        self.driver.apply(interface, &plan.pair.target, "acquire").await
    }

    async fn finish(&mut self, plan: &Plan<'_>, committed: bool) -> Result<(), ApiError> {
        if committed {
            return Ok(());
        }
        let (old, standby) = self.backup.take().ok_or(ApiError::Failed)?;
        let interface = &plan.claim.interface;
        let pair = plan.pair;
        if self.acquired {
            let current = plan.current().await?;
            if current.target != pair.target || current.managed == Some(pair.source.backend) {
                return Err(ApiError::Failed);
            }
            self.driver.restore(interface, &pair.target, &standby).await?;
            if self.driver.snapshot(interface, &pair.target).await? != standby {
                return Err(ApiError::Failed);
            }
        }
        let current = plan.current().await?;
        if current.source != pair.source
            || current.target != pair.target
            || current.managed == Some(pair.target.backend)
        {
            return Err(ApiError::Failed);
        }
        self.driver.restore(interface, &pair.source, &old).await?;
        if self.driver.snapshot(interface, &pair.source).await? != old {
            return Err(ApiError::Failed);
        }
        plan.confirm(&plan.current().await?, Some(pair.source.backend))
    }
}
