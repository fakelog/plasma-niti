use super::*;

pub trait EthernetWriter: Send + 'static {
    fn apply(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
        operation: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;
}

/// Transfers require complete restorable snapshots, not just the managed flag.
pub trait EthernetDriver: EthernetWriter {
    type Snapshot: Eq + Send + Sync;

    fn snapshot(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
    ) -> impl Future<Output = Result<Self::Snapshot, ApiError>> + Send;

    fn restore(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
        snapshot: &Self::Snapshot,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;
}

fn route(
    backend: EthernetBackend,
    operation: &str,
    api: &DaemonApi,
) -> Result<ProviderVerification, ApiError> {
    api.providers().verify_operation(
        builtin_provider_id(backend),
        builtin_provider_identity(backend),
        ETHER_LINK_KIND,
        operation,
    )
}

fn matches_row(identity: &ObservedIdentity, row: &InterfaceOwnership) -> bool {
    row.verified_backend == Some(identity.backend)
        && row.service_owner.as_ref() == Some(&identity.service_owner)
        && row.link_identity.as_ref() == Some(&identity.link_identity)
}

async fn withdraw(state: &crate::StateManager, claim: &InterfaceClaim) -> Result<(), ApiError> {
    match state
        .invalidate_network_observation_token(
            &claim.interface,
            claim.observation_generation,
            claim.backend,
            "stale",
        )
        .await
    {
        Ok(()) | Err(ApiError::Conflict | ApiError::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

#[derive(PartialEq)]
struct Pair {
    source: ObservedIdentity,
    target: ObservedIdentity,
    managed: Option<EthernetBackend>,
}

pub struct OwnershipWatch {
    stream: MessageStream,
    owners: Owners,
    unrelated: Objects,
}

impl OwnershipWatch {
    pub async fn confirm(
        &mut self,
        observer: &NetworkObserver,
        interface: &str,
        expected: &ObservedIdentity,
    ) -> Result<(), ApiError> {
        // A provider can change its management state before emitting the signal.
        let (nm, netd) = self.probe(observer, interface).await?;
        if exclusive_identity(nm, netd)? != *expected {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    async fn probe(
        &mut self,
        observer: &NetworkObserver,
        interface: &str,
    ) -> Result<(BackendProbe, BackendProbe), ApiError> {
        let mut unrelated = Objects::new();
        let mut changed = Objects::new();
        let read = observer.probes(interface, &self.owners, &mut unrelated);
        let result = {
            tokio::pin!(read);
            loop {
                tokio::select! {
                    biased;
                    change = next_change(&mut self.stream, &self.owners) => match change? {
                        Change::Property(object) => { changed.insert(object); }
                        _ => return Err(ApiError::Conflict),
                    },
                    result = &mut read => break result?,
                }
            }
        };
        if !changed.is_subset(&unrelated) {
            return Err(ApiError::Conflict);
        }
        self.unrelated = unrelated;
        Ok(result)
    }

    async fn changed(&mut self) {
        while let Ok(Change::Property(object)) = next_change(&mut self.stream, &self.owners).await {
            if !self.unrelated.contains(&object) {
                break;
            }
        }
    }
}

fn exclusive_identity(nm: BackendProbe, netd: BackendProbe) -> Result<ObservedIdentity, ApiError> {
    if matches!(nm, BackendProbe::Unavailable) || matches!(netd, BackendProbe::Unavailable) {
        return Err(ApiError::NotInstalled);
    }
    match combine_probes(nm, netd) {
        Observation::Owner(identity) => Ok(identity),
        _ => Err(ApiError::Conflict),
    }
}

impl NetworkObserver {
    pub async fn observe_for_write(
        &self,
        interface: &str,
    ) -> Result<(ObservedIdentity, OwnershipWatch), ApiError> {
        if !crate::valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let (nm, netd, watch) = self.watch_probes(interface).await.map_err(|error| {
            if error == ApiError::ServiceUnavailable {
                ApiError::NotInstalled
            } else {
                error
            }
        })?;
        Ok((exclusive_identity(nm, netd)?, watch))
    }

    async fn pair(&self, interface: &str, source: EthernetBackend) -> Result<Pair, ApiError> {
        Ok(self.watch_pair(interface, source).await?.0)
    }

    async fn watch_probes(
        &self,
        interface: &str,
    ) -> Result<(BackendProbe, BackendProbe, OwnershipWatch), ApiError> {
        let (stream, owners) = self.subscribe_signals().await?;
        let mut watch = OwnershipWatch {
            stream,
            owners,
            unrelated: Objects::new(),
        };
        let (nm, netd) = watch.probe(self, interface).await?;
        Ok((nm, netd, watch))
    }

    async fn watch_pair(
        &self,
        interface: &str,
        source: EthernetBackend,
    ) -> Result<(Pair, OwnershipWatch), ApiError> {
        let (nm, netd, watch) = self.watch_probes(interface).await?;
        let probes = match source {
            EthernetBackend::NetworkManager => (nm, netd),
            EthernetBackend::Networkd => (netd, nm),
        };
        use BackendProbe::{NotOwner, Owner};
        let (source, target, managed) = match probes {
            (Owner(a), NotOwner(Some(b))) => (a, b, Some(source)),
            (NotOwner(Some(a)), Owner(b)) => {
                let backend = b.backend;
                (a, b, Some(backend))
            }
            (NotOwner(Some(a)), NotOwner(Some(b))) => (a, b, None),
            _ => return Err(ApiError::Conflict),
        };
        Ok((
            Pair {
                source,
                target,
                managed,
            },
            watch,
        ))
    }
}

impl EthernetOwnership {
    pub async fn execute(
        &self,
        expected: &WriteCandidate,
        backend: EthernetBackend,
        operation: &str,
        authorization: AdmissionAuthorization,
        token: &str,
        mut driver: impl EthernetWriter,
    ) -> Result<(), ApiError> {
        let this = self.clone();
        let expected = expected.clone();
        let interface = expected.owner.interface.clone();
        let operation = operation.to_owned();
        let token = token.to_owned();
        tokio::spawn(async move {
            let _policy = this.policy.read().await;
            let claim = this
                .api
                .admit_ethernet(
                    &interface,
                    builtin_provider_id(backend),
                    backend,
                    &operation,
                    authorization,
                    &token,
                )
                .await?;
            let state = this.api.state();
            let result = async {
                let row = state.interface_ownership(&interface).await?;
                if row != expected.owner
                    || claim.observation_generation != expected.owner.generation
                    || state.last_network_write(&interface)? != expected.last_write
                {
                    return Err(ApiError::Conflict);
                }
                let (mut stream, owners) = this.observer.subscribe_signals().await?;
                let mut unrelated = Objects::new();
                let observed = this
                    .observer
                    .observe_with_signals(&interface, &mut stream, &owners, &mut unrelated)
                    .await?
                    // The monitor owns the status recheck; a stale read must not revoke it.
                    .ok_or(ApiError::Conflict)?;
                let identity = match observed {
                    Observation::Owner(identity) if matches_row(&identity, &row) => identity,
                    _ => {
                        withdraw(state, &claim).await?;
                        return Err(ApiError::Conflict);
                    }
                };
                let mut watch = OwnershipWatch {
                    stream,
                    owners,
                    unrelated,
                };
                let policy = this.load_policy().await.map_err(|_| ApiError::Conflict)?;
                state
                    .revoke_unmatched_assignments(&policy, "config")
                    .await?;
                watch.confirm(&this.observer, &interface, &identity).await?;
                let fence = tokio::select! {
                    biased;
                    _ = watch.changed() => return Err(ApiError::Conflict),
                    result = state.begin_network_execution(&claim) => match result {
                        Err(ApiError::NotFound) => return Err(ApiError::Conflict),
                        other => other?,
                    },
                };
                drop(watch);
                if route(backend, &operation, &this.api)?.epoch != claim.provider_epoch {
                    return Err(ApiError::Conflict);
                }
                let result = driver.apply(&interface, &identity, &operation).await;
                if result == Err(ApiError::InvalidRequest) {
                    // The agent rejected the whole policy, not just this assignment.
                    state.invalidate_network_configuration("config").await?;
                    return Err(ApiError::Conflict);
                }
                if matches!(
                    result,
                    Err(ApiError::Conflict | ApiError::ServiceUnavailable)
                ) {
                    if result == Err(ApiError::ServiceUnavailable) {
                        // Losing a reply does not cancel an already dispatched write.
                        fence.quarantine();
                    }
                    withdraw(state, &claim).await?;
                }
                result
            }
            .await;
            state.release_network_claim(&claim).await?;
            result
        })
        .await
        .map_err(|_| ApiError::Failed)?
    }

    /// Apply a staged policy change before reload. Keep the transaction alive
    /// if the requesting client disconnects during a backend call.
    pub async fn transfer(
        &self,
        interface: &str,
        authorization: AdmissionAuthorization,
        token: &str,
        driver: impl EthernetDriver,
    ) -> Result<InterfaceOwnership, ApiError> {
        self.transfer_inner(interface, None, authorization, token, driver)
            .await
    }

    pub async fn transfer_checked(
        &self,
        interface: &str,
        expected: &WriteCandidate,
        source: EthernetBackend,
        target: EthernetBackend,
        authorization: AdmissionAuthorization,
        token: &str,
        driver: impl EthernetDriver,
    ) -> Result<InterfaceOwnership, ApiError> {
        self.transfer_inner(
            interface,
            Some((expected.clone(), source, target)),
            authorization,
            token,
            driver,
        )
        .await
    }

    async fn transfer_inner(
        &self,
        interface: &str,
        expected: Option<(WriteCandidate, EthernetBackend, EthernetBackend)>,
        authorization: AdmissionAuthorization,
        token: &str,
        mut driver: impl EthernetDriver,
    ) -> Result<InterfaceOwnership, ApiError> {
        if authorization != AdmissionAuthorization::Authorized {
            return Err(ApiError::AuthRequired);
        }
        let this = self.clone();
        let interface = interface.to_owned();
        let token = token.to_owned();
        tokio::spawn(async move {
            let _policy = this.policy.read().await;
            let state = this.api.state();
            let row = state.interface_ownership(&interface).await?;
            let (source, target) = if let Some((expected, source, target)) = &expected {
                if expected.owner.interface != interface
                    || row != expected.owner
                    || row.verified_backend != Some(*source)
                    || this.config.desired(&interface)? != *target
                {
                    return Err(ApiError::Conflict);
                }
                (*source, *target)
            } else {
                let source = row.verified_backend.ok_or(ApiError::Conflict)?;
                let target = this.config.desired(&interface)?;
                (source, target)
            };
            if source == target {
                return Err(ApiError::Conflict);
            }
            let claim = this
                .api
                .admit_ethernet(
                    &interface,
                    builtin_provider_id(source),
                    source,
                    "disconnect",
                    authorization,
                    &token,
                )
                .await?;
            let result = async {
                if let Some((expected, _, _)) = &expected {
                    let row = state.interface_ownership(&interface).await?;
                    if row != expected.owner
                        || claim.observation_generation != expected.owner.generation
                        || state.last_network_write(&interface)? != expected.last_write
                    {
                        return Err(ApiError::Conflict);
                    }
                }
                this.handoff(&row, &claim, target, &mut driver).await
            }
            .await;
            if result.is_err() {
                state.release_network_claim(&claim).await?;
            }
            result
        })
        .await
        .map_err(|_| ApiError::Failed)?
    }

    async fn handoff(
        &self,
        row: &InterfaceOwnership,
        claim: &InterfaceClaim,
        target: EthernetBackend,
        driver: &mut impl EthernetDriver,
    ) -> Result<InterfaceOwnership, ApiError> {
        let interface = &row.interface;
        let source = claim.backend;
        let state = self.api.state();
        let routes = [
            route(target, "connect", &self.api)?,
            route(target, "disconnect", &self.api)?,
            route(source, "connect", &self.api)?,
            route(source, "disconnect", &self.api)?,
        ];
        let check = || {
            if self.config.desired(interface)? != target
                || routes[3].epoch != claim.provider_epoch
                || !routes.iter().all(|v| self.api.providers().is_current(v))
            {
                return Err(ApiError::Conflict);
            }
            Ok(())
        };
        let mut pair = self.observer.pair(interface, source).await?;
        if pair.managed != Some(source) || !matches_row(&pair.source, row) {
            return Err(ApiError::Conflict);
        }
        let old = driver.snapshot(interface, &pair.source).await?;
        let standby = driver.snapshot(interface, &pair.target).await?;
        let (before, mut watch) = self.observer.watch_pair(interface, source).await?;
        if before != pair {
            return Err(ApiError::Conflict);
        }
        let fence = state.begin_network_execution(claim).await?;
        check()?;
        tokio::select! {
            biased;
            _ = watch.changed() => return Err(ApiError::Conflict),
            result = state.invalidate_network_observation_token(
                interface, claim.observation_generation, source, "transfer",
            ) => result?,
        }
        let mut acquired = false;
        let result = async {
            driver.apply(interface, &pair.source, "release").await?;
            pair.managed = None;
            if self.observer.pair(interface, source).await? != pair {
                return Err(ApiError::Conflict);
            }
            check()?;
            acquired = true;
            driver.apply(interface, &pair.target, "acquire").await?;
            let generation = state.interface_ownership(interface).await?.generation;
            pair.managed = Some(target);
            let (after, mut watch) = self.observer.watch_pair(interface, source).await?;
            if after != pair {
                return Err(ApiError::Conflict);
            }
            check()?;
            let outcome = NetworkObservationOutcome::Verified {
                provider_id: routes[0].provider_id.clone(),
                backend: target,
                provider_epoch: routes[0].epoch,
                service_owner: pair.target.service_owner.clone(),
                link_identity: pair.target.link_identity.clone(),
            };
            tokio::select! {
                biased;
                _ = watch.changed() => Err(ApiError::Conflict),
                result = state.commit_network_transfer(&fence, generation, outcome) => result,
            }
        }
        .await;
        if result.is_err() {
            let rollback = async {
                if acquired {
                    let current = self.observer.pair(interface, source).await?;
                    if current.target != pair.target || current.managed == Some(source) {
                        return Err(ApiError::Failed);
                    }
                    driver.restore(interface, &pair.target, &standby).await?;
                    if driver.snapshot(interface, &pair.target).await? != standby {
                        return Err(ApiError::Failed);
                    }
                }
                let current = self.observer.pair(interface, source).await?;
                if current.source != pair.source
                    || current.target != pair.target
                    || current.managed == Some(target)
                {
                    return Err(ApiError::Failed);
                }
                driver.restore(interface, &pair.source, &old).await?;
                if driver.snapshot(interface, &pair.source).await? != old {
                    return Err(ApiError::Failed);
                }
                pair.managed = Some(source);
                if self.observer.pair(interface, source).await? != pair {
                    return Err(ApiError::Failed);
                }
                Ok(())
            }
            .await;
            if rollback.is_err() {
                fence.quarantine();
                return Err(ApiError::Failed);
            }
            drop(fence);
            let restored = self.refresh(interface).await?;
            if !matches_row(&pair.source, &restored) {
                return Err(ApiError::Failed);
            }
        }
        result
    }
}
