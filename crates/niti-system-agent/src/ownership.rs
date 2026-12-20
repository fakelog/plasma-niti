use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use niti_core::{
    ethernet::{NetworkObserver, NetworkProviderConfig, ObservedIdentity, OwnershipWatch, Pair},
    ApiError, EthernetBackend,
};
use serde::{Deserialize, Serialize};
use transaction::{OwnershipManager, Platform, Position};
use zbus::Connection;

mod journal;
mod kernel;
mod networkd;
mod nm;
mod policy;
mod transaction;

#[cfg(test)]
mod tests;

#[async_trait]
trait Adapter: Sync {
    async fn observe(
        &self,
        bus: &Connection,
        endpoint: &Endpoint,
        link: &kernel::Link,
    ) -> Result<bool, ApiError>;

    /// ServiceUnavailable means the write may still take effect.
    async fn set(
        &self,
        bus: &Connection,
        endpoint: &Endpoint,
        link: &kernel::Link,
        managed: bool,
    ) -> Result<(), ApiError>;
}

fn adapter(backend: EthernetBackend) -> &'static dyn Adapter {
    match backend {
        EthernetBackend::NetworkManager => &nm::NetworkManager,
        EthernetBackend::Networkd => &networkd::Networkd,
    }
}

struct Endpoint {
    service: String,
    path: String,
    interface: String,
}

impl Endpoint {
    fn new(interface: &str, observed: &ObservedIdentity) -> Result<Self, ApiError> {
        let path = observed.backend.link_path(&observed.link_identity).ok_or(ApiError::Conflict)?;
        Ok(Self {
            service: observed.service_owner.clone(),
            path: path.to_owned(),
            interface: interface.to_owned(),
        })
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub(crate) interface: String,
    pub(crate) source_backend: String,
    pub(crate) source_owner: String,
    pub(crate) source_identity: String,
    pub(crate) target_owner: String,
    pub(crate) target_identity: String,
}

impl Binding {
    fn source(&self) -> Result<EthernetBackend, ApiError> {
        if !niti_core::valid_interface_name(&self.interface) {
            return Err(ApiError::InvalidArg);
        }
        EthernetBackend::parse(&self.source_backend).ok_or(ApiError::InvalidArg)
    }

    fn check(&self, pair: &Pair, link: &kernel::Link) -> Result<(), ApiError> {
        if pair.source.service_owner != self.source_owner
            || pair.source.link_identity != self.source_identity
            || pair.target.service_owner != self.target_owner
            || pair.target.link_identity != self.target_identity
        {
            return Err(ApiError::Conflict);
        }
        for identity in [&pair.source, &pair.target] {
            if identity.backend == EthernetBackend::Networkd
                && !identity.link_identity.starts_with(&format!("netd:{}:", link.index))
            {
                return Err(ApiError::Conflict);
            }
        }
        Ok(())
    }

    fn affects(&self, interface: &str, link_identity: &str) -> bool {
        self.interface == interface
            || self.source_identity == link_identity
            || self.target_identity == link_identity
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    binding: Binding,
    link: kernel::Link,
    policy: policy::Baseline,
}

struct Host<'a> {
    observer: NetworkObserver,
    config: &'a NetworkProviderConfig,
}

enum SelectorCheck {
    Strict,
    Written(bool),
    Compensating,
}

impl Host<'_> {
    async fn inspect(
        &self,
        before: &Snapshot,
        selector: SelectorCheck,
    ) -> Result<(Position, Pair, kernel::Link, OwnershipWatch), ApiError> {
        let binding = &before.binding;
        let interface = &binding.interface;
        let source = binding.source()?;
        let (pair, mut watch) = self.observer.watch_pair(interface, source).await?;
        let bus = self.observer.bus();
        let inspect = async {
            let link = kernel::inspect(interface).await?;
            binding.check(&pair, &link)?;
            let mut base = link.clone();
            base.selected = false;
            if base != before.link
                || policy::inspect(bus, interface, &link).await? != before.policy
                || self.config.desired(interface)? != pair.target.backend
            {
                return Err(ApiError::Conflict);
            }
            let mut networkd_view = link.clone();
            let pending = match selector {
                SelectorCheck::Strict => false,
                SelectorCheck::Written(value) => value == link.selected,
                SelectorCheck::Compensating => true,
            };
            if pending && pair.managed != Some(EthernetBackend::NetworkManager) {
                // Only an in-flight marker write may explain a stale networkd snapshot.
                networkd_view.selected = pair.managed == Some(EthernetBackend::Networkd);
            }
            for identity in [&pair.source, &pair.target] {
                let endpoint = Endpoint::new(interface, identity)?;
                let view = match identity.backend {
                    EthernetBackend::Networkd => &networkd_view,
                    EthernetBackend::NetworkManager => &link,
                };
                let managed = adapter(identity.backend).observe(bus, &endpoint, view).await?;
                if managed != (pair.managed == Some(identity.backend)) {
                    return Err(ApiError::Conflict);
                }
            }
            if kernel::inspect(interface).await? != link {
                return Err(ApiError::Conflict);
            }
            Ok(link)
        };
        let link = tokio::select! {
            biased;
            _ = watch.changed() => return Err(ApiError::Conflict),
            result = inspect => result?,
        };
        let position = match pair.managed {
            None => Position::Free,
            Some(owner) if owner == source => Position::Source,
            Some(_) => Position::Target,
        };
        Ok((position, pair, link, watch))
    }

    async fn sync_networkd(
        &self,
        before: &Snapshot,
        selected: bool,
        reversing: bool,
    ) -> Result<(), ApiError> {
        if reversing {
            let (_, pair, link, _) = self.inspect(before, SelectorCheck::Compensating).await?;
            if pair.managed == Some(EthernetBackend::NetworkManager) {
                return Err(ApiError::Conflict);
            }
            // networkd may have caught up since the compensation intent was persisted.
            if link.selected != selected {
                kernel::select(&link, selected).await?;
            }
        }
        let (_, pair, link, mut watch) = self.inspect(before, SelectorCheck::Written(selected)).await?;
        if link.selected != selected || pair.managed == Some(EthernetBackend::NetworkManager) {
            return Err(ApiError::Conflict);
        }
        if !reversing && (pair.managed == Some(EthernetBackend::Networkd)) == selected {
            return Ok(());
        }
        let identity = if pair.source.backend == EthernetBackend::Networkd {
            &pair.source
        } else {
            &pair.target
        };
        let endpoint = Endpoint::new(&before.binding.interface, identity)?;
        let proxy = tokio::select! {
            biased;
            _ = watch.changed() => return Err(ApiError::Conflict),
            result = networkd::prepare_reconfigure(self.observer.bus(), &endpoint, &link) => result?,
        };
        proxy.call("Reconfigure", &()).await.map_err(|_| ApiError::ServiceUnavailable)
    }
}

#[async_trait]
impl Platform for Host<'_> {
    type Snapshot = Snapshot;

    async fn position(&self, before: &Snapshot) -> Result<Position, ApiError> {
        self.inspect(before, SelectorCheck::Strict).await.map(|v| v.0)
    }

    async fn selector_lag(&self, before: &Snapshot, acquiring: bool) -> Result<bool, ApiError> {
        if (before.binding.source()? == EthernetBackend::Networkd) == acquiring {
            return Ok(false);
        }
        let (_, pair, link, _) = self.inspect(before, SelectorCheck::Written(acquiring)).await?;
        Ok(link.selected == acquiring && pair.managed != Some(EthernetBackend::NetworkManager)
            && (pair.managed == Some(EthernetBackend::Networkd)) != acquiring)
    }

    async fn restore_selector(
        &self,
        before: &Snapshot,
        selected: bool,
        reversing: bool,
    ) -> Result<(), ApiError> {
        if (before.binding.source()? == EthernetBackend::Networkd) != selected {
            return if reversing { Err(ApiError::Conflict) } else { Ok(()) };
        }
        self.sync_networkd(before, selected, reversing).await
    }

    async fn change(
        &self,
        before: &Snapshot,
        from: Position,
        to: Position,
    ) -> Result<(), ApiError> {
        use Position::*;
        let (position, pair, link, mut watch) = self.inspect(before, SelectorCheck::Strict).await?;
        if position != from {
            return Err(ApiError::Conflict);
        }
        let identity = match (from, to) {
            (Source, Free) | (Free, Source) => &pair.source,
            (Target, Free) | (Free, Target) => &pair.target,
            _ => return Err(ApiError::InvalidArg),
        };
        let endpoint = Endpoint::new(&before.binding.interface, identity)?;
        adapter(identity.backend)
            .set(self.observer.bus(), &endpoint, &link, to != Free)
            .await?;
        // One signal-driven settling window per step, within the synchronous RPC budget.
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut sync = identity.backend == EthernetBackend::Networkd;
            loop {
                if sync {
                    match self.sync_networkd(before, to != Free, false).await {
                        Ok(()) => sync = false,
                        Err(ApiError::Conflict) => {}
                        Err(_) => return Err(ApiError::ServiceUnavailable),
                    }
                }
                match self.position(before).await {
                    Ok(actual) if actual == to => return Ok(()),
                    Ok(actual) if actual != from => return Err(ApiError::ServiceUnavailable),
                    _ => watch.changed().await.map_err(|_| ApiError::ServiceUnavailable)?,
                }
            }
        })
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?
    }
}

#[async_trait]
pub(crate) trait TransferCoordinator: Send + Sync {
    fn idle_for(
        &self,
        bus: &Connection,
        config: &NetworkProviderConfig,
        interface: &str,
        link_identity: &str,
    ) -> Result<(), ApiError>;

    async fn stage(
        &self,
        bus: &Connection,
        config: &NetworkProviderConfig,
        serial: u64,
        token: &str,
        binding: Binding,
    ) -> Result<(), ApiError>;

    async fn finish(
        &self,
        bus: &Connection,
        config: &NetworkProviderConfig,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> Result<(), ApiError>;
}

pub(crate) struct Transfers {
    journal: Mutex<Option<Arc<journal::Journal>>>,
}

impl Transfers {
    pub(crate) fn system() -> Self {
        Self {
            journal: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture(path: &std::path::Path) -> Result<Self, ApiError> {
        Ok(Self {
            journal: Mutex::new(Some(Arc::new(journal::Journal::fixture(path)?))),
        })
    }

    fn journal(&self) -> Result<Arc<journal::Journal>, ApiError> {
        let mut slot = self
            .journal
            .lock()
            .map_err(|_| ApiError::ServiceUnavailable)?;
        if let Some(journal) = slot.as_ref() {
            return Ok(Arc::clone(journal));
        }
        let journal = Arc::new(journal::Journal::system()?);
        *slot = Some(Arc::clone(&journal));
        Ok(journal)
    }

    fn manager<'a>(
        journal: &'a journal::Journal,
        config: &'a NetworkProviderConfig,
        bus: &Connection,
    ) -> OwnershipManager<'a, Host<'a>> {
        OwnershipManager {
            journal,
            platform: Host { observer: NetworkObserver::new(bus.clone()), config },
        }
    }
}

#[async_trait]
impl TransferCoordinator for Transfers {
    fn idle_for(
        &self,
        bus: &Connection,
        config: &NetworkProviderConfig,
        interface: &str,
        link_identity: &str,
    ) -> Result<(), ApiError> {
        let journal = self.journal()?;
        Self::manager(journal.as_ref(), config, bus)
            .idle_for(|before| before.binding.affects(interface, link_identity))
    }

    async fn stage(
        &self,
        bus: &Connection,
        config: &NetworkProviderConfig,
        serial: u64,
        token: &str,
        binding: Binding,
    ) -> Result<(), ApiError> {
        let journal = self.journal()?;
        let manager = Self::manager(journal.as_ref(), config, bus);
        manager.idle()?;
        let source = binding.source()?;
        if config.desired(&binding.interface)? == source {
            return Err(ApiError::Conflict);
        }
        let mut link = kernel::inspect(&binding.interface).await?;
        let policy = policy::inspect(bus, &binding.interface, &link).await?;
        link.selected = false;
        manager.stage(serial, token, &Snapshot { binding, link, policy }).await
    }

    async fn finish(
        &self,
        bus: &Connection,
        config: &NetworkProviderConfig,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> Result<(), ApiError> {
        let journal = self.journal()?;
        Self::manager(journal.as_ref(), config, bus)
            .finish(serial, token, committed)
            .await
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    fn binding(interface: &str, source: &str, target: &str) -> Binding {
        Binding {
            interface: interface.to_owned(),
            source_backend: "networkmanager".to_owned(),
            source_owner: ":1.1".to_owned(),
            source_identity: source.to_owned(),
            target_owner: ":1.2".to_owned(),
            target_identity: target.to_owned(),
        }
    }

    #[test]
    fn scoped_binding_matches_only_the_same_interface_or_link() {
        let binding = binding("eth0", "nm:/dev/1", "netd:11:/link/11");
        assert!(binding.affects("eth0", "nm:/other"));
        assert!(binding.affects("eth1", "nm:/dev/1"));
        assert!(binding.affects("eth1", "netd:11:/link/11"));
        assert!(!binding.affects("eth1", "nm:/dev/2"));
        assert!(!binding.affects("eth1", "netd:22:/link/22"));
    }
}
