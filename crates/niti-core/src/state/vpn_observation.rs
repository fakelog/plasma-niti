use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_OBSERVATION_INSTANCE: AtomicU64 = AtomicU64::new(1);
static NEXT_DOMAIN_TOKEN: AtomicU64 = AtomicU64::new(1);


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VpnObservedState {
    Active,
    Inactive,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnObservationSnapshot {
    pub domain: String,
    pub state: VpnObservedState,
    pub revision: u64,
    pub unit_invocation: u64,
    pub subscription: u64,
    pub activation_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnObservationCheck {
    domain: String,
    revision: u64,
    unit_invocation: u64,
    subscription: u64,
    activation_id: Option<String>,
    instance: u64,
    domain_token: u64,
}

impl VpnObservationCheck {
    pub(super) fn result(
        &self,
        state: VpnObservedState,
        evidence_confirmed: bool,
    ) -> VpnObservationResult {
        VpnObservationResult {
            domain: self.domain.clone(),
            revision: self.revision,
            unit_invocation: self.unit_invocation,
            subscription: self.subscription,
            activation_id: self.activation_id.clone(),
            instance: self.instance,
            domain_token: self.domain_token,
            state,
            evidence_confirmed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnObservationResult {
    domain: String,
    pub(super) revision: u64,
    pub(super) unit_invocation: u64,
    pub(super) subscription: u64,
    pub(super) activation_id: Option<String>,
    instance: u64,
    domain_token: u64,
    pub(super) state: VpnObservedState,
    pub(super) evidence_confirmed: bool,
}

impl VpnObservationResult {
    pub(super) fn with_domain(mut self, domain: &str) -> Self {
        self.domain = domain.to_owned();
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnObservationContinuity {
    pub(super) session: String,
    pub(super) instance: u64,
    pub(super) domain_token: u64,
    pub(super) revision: u64,
    pub(super) unit_invocation: u64,
    pub(super) subscription: u64,
    pub(super) recovery_required: bool,
    pub(super) activation_intact: bool,
    pub(super) activation_id: Option<String>,
    pub(super) stopped_activation_id: Option<String>,
    pub(super) state: VpnObservedState,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VpnObservationOutcome {
    Applied,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VpnSaEvidence {
    pub(super) engine_instance: String,
    pub(super) configuration: String,
    pub(super) activation_id: String,
    pub(super) sa_name: String,
    pub(super) unique_id: u64,
    pub(super) replaces_unique_id: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct VpnNetworkEligibility {
    pub(super) domain: String,
    pub(super) grant_id: String,
    pub(super) session: String,
    pub(super) instance: u64,
    pub(super) unit_invocation: u64,
    pub(super) access: crate::vpn_policy::NetworkAccess,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VpnNetworkRevocationDecision {
    StopConfirmedSuccessor { successor_unique_id: u64 },
    NoStop,
}

#[derive(Clone, Debug)]
struct EngineGrantBinding {
    grant_id: String,
    domain: String,
    session: String,
    instance: u64,
    unit_invocation: u64,
    activation_id: String,
    successor_unique_id: u64,
}

#[derive(Clone, Debug)]
struct EngineReauthBinding {
    engine_instance: String,
    configuration: String,
    activation_id: String,
    predecessor_unique_id: u64,
    previous_predecessor_unique_id: Option<u64>,
    successor_unique_id: Option<u64>,
    grant: Option<EngineGrantBinding>,
}

#[derive(Clone, Debug)]
enum EngineOwnership {
    Unmanaged,
    Pending,
    Required(EngineReauthBinding),
}

#[derive(Clone, Debug)]
struct DomainObservation {
    domain_token: u64,
    revision: u64,
    unit_invocation: u64,
    subscription: u64,
    activation_id: Option<String>,
    stopped_activation_id: Option<String>,
    state: VpnObservedState,
    recovery_required: bool,
    activation_intact: bool,
    engine_ownership: EngineOwnership,
}

impl DomainObservation {
    fn new() -> Self {
        Self {
            domain_token: NEXT_DOMAIN_TOKEN.fetch_add(1, Ordering::Relaxed),
            revision: 0,
            unit_invocation: 0,
            subscription: 0,
            activation_id: None,
            stopped_activation_id: None,
            state: VpnObservedState::Unknown,
            recovery_required: false,
            activation_intact: false,
            engine_ownership: EngineOwnership::Unmanaged,
        }
    }

    fn active_ownership_verified(&self) -> bool {
        match &self.engine_ownership {
            EngineOwnership::Unmanaged => true,
            EngineOwnership::Pending => false,
            EngineOwnership::Required(binding) => binding.successor_unique_id.is_some(),
        }
    }

    fn stop_ownership_verified(&self) -> bool {
        match &self.engine_ownership {
            EngineOwnership::Unmanaged => true,
            EngineOwnership::Pending => false,
            EngineOwnership::Required(binding) => {
                binding.successor_unique_id.is_some()
                    && self.state == VpnObservedState::Active
                    && self.activation_id.as_deref() == Some(binding.activation_id.as_str())
            }
        }
    }

    fn clear_engine_successor(&mut self) {
        if let EngineOwnership::Required(binding) = &mut self.engine_ownership {
            binding.successor_unique_id = None;
            binding.grant = None;
        }
    }

    fn invalidate(&mut self) {
        self.revision = self.revision.saturating_add(1);
        self.state = VpnObservedState::Unknown;
    }

    fn check(&self, domain: &str, instance: u64) -> VpnObservationCheck {
        VpnObservationCheck {
            domain: domain.to_owned(),
            revision: self.revision,
            unit_invocation: self.unit_invocation,
            subscription: self.subscription,
            activation_id: self.activation_id.clone(),
            instance,
            domain_token: self.domain_token,
        }
    }

    fn matches(&self, result: &VpnObservationResult) -> bool {
        self.domain_token == result.domain_token
            && self.revision == result.revision
            && self.unit_invocation == result.unit_invocation
            && self.subscription == result.subscription
            && self.activation_id == result.activation_id
    }
}

#[derive(Debug)]
pub(super) struct VpnObservationModel {
    session: String,
    instance: u64,
    domains: BTreeMap<String, DomainObservation>,
}

impl VpnObservationModel {
    pub(super) fn new(domains: impl IntoIterator<Item = String>) -> Self {
        Self {
            session: uuid::Uuid::new_v4().to_string(),
            instance: NEXT_OBSERVATION_INSTANCE.fetch_add(1, Ordering::Relaxed),
            domains: domains
                .into_iter()
                .map(|domain| (domain, DomainObservation::new()))
                .collect(),
        }
    }

    pub(super) fn snapshot(&self, domain: &str) -> Option<VpnObservationSnapshot> {
        let observation = self.domains.get(domain)?;
        Some(VpnObservationSnapshot {
            domain: domain.to_owned(),
            state: observation.state,
            revision: observation.revision,
            unit_invocation: observation.unit_invocation,
            subscription: observation.subscription,
            activation_id: observation.activation_id.clone(),
        })
    }

    pub(super) fn continuity_token(&self, domain: &str) -> Option<VpnObservationContinuity> {
        let observation = self.domains.get(domain)?;
        Some(VpnObservationContinuity {
            session: self.session.clone(),
            instance: self.instance,
            domain_token: observation.domain_token,
            revision: observation.revision,
            unit_invocation: observation.unit_invocation,
            subscription: observation.subscription,
            recovery_required: observation.recovery_required,
            activation_intact: observation.activation_intact,
            activation_id: observation.activation_id.clone(),
            stopped_activation_id: observation.stopped_activation_id.clone(),
            state: observation.state,
        })
    }

    pub(super) fn begin_check(&mut self, domain: &str) -> Option<VpnObservationCheck> {
        let observation = self.domains.get_mut(domain)?;
        if observation.recovery_required {
            return None;
        }
        observation.invalidate();
        Some(observation.check(domain, self.instance))
    }

    pub(super) fn accept_event(&mut self, domain: &str) -> bool {
        let Some(observation) = self.domains.get_mut(domain) else {
            return false;
        };
        observation.invalidate();
        true
    }

    pub(super) fn observation_lost(&mut self, domain: &str) -> bool {
        let Some(observation) = self.domains.get_mut(domain) else {
            return false;
        };
        observation.invalidate();
        observation.recovery_required = true;
        observation.activation_intact = false;
        observation.clear_engine_successor();
        true
    }

    pub(super) fn unit_restarted(&mut self, domain: &str) -> bool {
        let Some(observation) = self.domains.get_mut(domain) else {
            return false;
        };
        observation.unit_invocation = observation.unit_invocation.saturating_add(1);
        observation.invalidate();
        observation.recovery_required = true;
        observation.activation_intact = false;
        observation.clear_engine_successor();
        true
    }

    pub(super) fn resubscribe(&mut self, domain: &str) -> bool {
        let Some(observation) = self.domains.get_mut(domain) else {
            return false;
        };
        observation.subscription = observation.subscription.saturating_add(1);
        observation.invalidate();
        observation.recovery_required = false;
        observation.activation_intact = false;
        observation.clear_engine_successor();
        true
    }

    pub(super) fn set_activation(&mut self, domain: &str, activation_id: &str) -> bool {
        let Some(observation) = self.domains.get_mut(domain) else {
            return false;
        };
        if observation.activation_id.as_deref() != Some(activation_id) {
            observation.activation_id = Some(activation_id.to_owned());
            observation.stopped_activation_id = None;
            observation.revision = observation.revision.saturating_add(1);
            observation.state = VpnObservedState::Unknown;
            observation.activation_intact = true;
            observation.engine_ownership = EngineOwnership::Unmanaged;
        }
        true
    }

    pub(super) fn verify_engine_reauth(
        &mut self,
        domain: &str,
        check: &VpnObservationCheck,
        predecessor: &VpnSaEvidence,
        successors: &[VpnSaEvidence],
        network: &VpnNetworkEligibility,
    ) -> VpnObservationOutcome {
        let model_session = self.session.clone();
        let model_instance = self.instance;
        let Some(observation) = self.domains.get_mut(domain) else {
            return VpnObservationOutcome::Rejected;
        };
        let check_matches = check.domain == domain
            && check.instance == model_instance
            && check.domain_token == observation.domain_token
            && check.revision == observation.revision
            && check.unit_invocation == observation.unit_invocation
            && check.subscription == observation.subscription
            && check.activation_id == observation.activation_id;
        if !check_matches || observation.recovery_required {
            return VpnObservationOutcome::Rejected;
        }
        let activation_matches = observation.activation_id.as_deref()
            == Some(predecessor.activation_id.as_str());
        let predecessor_valid = !predecessor.engine_instance.is_empty()
            && !predecessor.configuration.is_empty()
            && !predecessor.activation_id.is_empty()
            && !predecessor.sa_name.is_empty()
            && predecessor.unique_id != 0;
        let network_fresh = network.domain == domain
            && !network.grant_id.is_empty()
            && !network.grant_id.contains('\0')
            && network.access == crate::vpn_policy::NetworkAccess::Granted
            && network.session == model_session
            && network.instance == model_instance
            && network.unit_invocation == observation.unit_invocation
            && network.unit_invocation == check.unit_invocation;
        let current_previous = match &observation.engine_ownership {
            EngineOwnership::Required(binding) => binding.previous_predecessor_unique_id,
            EngineOwnership::Unmanaged | EngineOwnership::Pending => None,
        };
        let predecessor_lineage_valid = match predecessor.replaces_unique_id {
            None => true,
            Some(previous) => current_previous == Some(previous),
        };
        let base_valid = activation_matches
            && predecessor_valid
            && predecessor_lineage_valid
            && network_fresh;
        if matches!(
            &observation.engine_ownership,
            EngineOwnership::Unmanaged | EngineOwnership::Pending
        ) {
            if base_valid {
                observation.engine_ownership =
                    EngineOwnership::Required(EngineReauthBinding {
                        engine_instance: predecessor.engine_instance.clone(),
                        configuration: predecessor.configuration.clone(),
                        activation_id: predecessor.activation_id.clone(),
                        predecessor_unique_id: predecessor.unique_id,
                        previous_predecessor_unique_id: None,
                        successor_unique_id: None,
                        grant: None,
                    });
            } else {
                observation.engine_ownership = EngineOwnership::Pending;
                observation.invalidate();
                return VpnObservationOutcome::Rejected;
            }
        }
        let binding_matches = match &observation.engine_ownership {
            EngineOwnership::Required(binding) => {
                binding.engine_instance == predecessor.engine_instance
                    && binding.configuration == predecessor.configuration
                    && binding.activation_id == predecessor.activation_id
                    && binding.predecessor_unique_id == predecessor.unique_id
                    && predecessor_lineage_valid
            }
            EngineOwnership::Unmanaged | EngineOwnership::Pending => false,
        };
        if matches!(&observation.engine_ownership, EngineOwnership::Required(_))
            && !binding_matches
        {
            return VpnObservationOutcome::Rejected;
        }
        let valid_context = base_valid && binding_matches;
        let verified_successor = if valid_context && successors.len() == 1 {
            let successor = &successors[0];
            let successor_valid = !successor.sa_name.is_empty()
                && successor.sa_name == predecessor.sa_name
                && successor.unique_id != 0
                && successor.unique_id != predecessor.unique_id
                && successor.engine_instance == predecessor.engine_instance
                && successor.configuration == predecessor.configuration
                && successor.activation_id == predecessor.activation_id
                && successor.replaces_unique_id == Some(predecessor.unique_id);
            successor_valid.then_some(successor.unique_id)
        } else {
            None
        };
        let observation_unit_invocation = observation.unit_invocation;
        if let Some(unique_id) = verified_successor {
            if let EngineOwnership::Required(binding) = &mut observation.engine_ownership {
                let activation_id = binding.activation_id.clone();
                binding.previous_predecessor_unique_id = Some(binding.predecessor_unique_id);
                binding.predecessor_unique_id = unique_id;
                binding.successor_unique_id = Some(unique_id);
                binding.grant = Some(EngineGrantBinding {
                    grant_id: network.grant_id.clone(),
                    domain: domain.to_owned(),
                    session: model_session.clone(),
                    instance: model_instance,
                    unit_invocation: observation_unit_invocation,
                    activation_id,
                    successor_unique_id: unique_id,
                });
            }
            observation.invalidate();
            return VpnObservationOutcome::Applied;
        }
        let current_replacement = match &observation.engine_ownership {
            EngineOwnership::Required(binding) => {
                binding.successor_unique_id.is_some()
                    && binding.predecessor_unique_id == predecessor.unique_id
                    && binding.engine_instance == predecessor.engine_instance
                    && binding.configuration == predecessor.configuration
            }
            EngineOwnership::Unmanaged | EngineOwnership::Pending => false,
        };
        if current_replacement {
            if let EngineOwnership::Required(binding) = &mut observation.engine_ownership {
                binding.successor_unique_id = None;
                binding.grant = None;
            }
            observation.invalidate();
        }
        VpnObservationOutcome::Rejected
    }

    pub(super) fn decide_network_revocation(
        &self,
        domain: &str,
        revocation: &VpnNetworkEligibility,
    ) -> VpnNetworkRevocationDecision {
        let Some(observation) = self.domains.get(domain) else {
            return VpnNetworkRevocationDecision::NoStop;
        };
        if observation.recovery_required
            || observation.state != VpnObservedState::Active
        {
            return VpnNetworkRevocationDecision::NoStop;
        }
        if revocation.access != crate::vpn_policy::NetworkAccess::Revoked
            || revocation.domain != domain
            || revocation.grant_id.is_empty()
            || revocation.session != self.session
            || revocation.instance != self.instance
            || revocation.unit_invocation != observation.unit_invocation
        {
            return VpnNetworkRevocationDecision::NoStop;
        }
        let EngineOwnership::Required(binding) = &observation.engine_ownership else {
            return VpnNetworkRevocationDecision::NoStop;
        };
        if !observation.stop_ownership_verified() {
            return VpnNetworkRevocationDecision::NoStop;
        }
        let (Some(grant), Some(successor_unique_id)) =
            (&binding.grant, binding.successor_unique_id)
        else {
            return VpnNetworkRevocationDecision::NoStop;
        };
        if grant.grant_id != revocation.grant_id
            || grant.domain != revocation.domain
            || grant.session != revocation.session
            || grant.instance != revocation.instance
            || grant.unit_invocation != revocation.unit_invocation
            || grant.activation_id != binding.activation_id
            || observation.activation_id.as_deref()
                != Some(grant.activation_id.as_str())
            || grant.successor_unique_id != successor_unique_id
        {
            return VpnNetworkRevocationDecision::NoStop;
        }
        VpnNetworkRevocationDecision::StopConfirmedSuccessor {
            successor_unique_id,
        }
    }

    pub(super) fn apply(&mut self, result: VpnObservationResult) -> VpnObservationOutcome {
        if result.instance != self.instance {
            return VpnObservationOutcome::Rejected;
        }
        let Some(observation) = self.domains.get_mut(&result.domain) else {
            return VpnObservationOutcome::Rejected;
        };
        if observation.recovery_required || !observation.matches(&result) {
            return VpnObservationOutcome::Rejected;
        }
        if matches!(result.state, VpnObservedState::Active | VpnObservedState::Inactive)
            && !result.evidence_confirmed
        {
            return VpnObservationOutcome::Rejected;
        }
        if result.state == VpnObservedState::Active
            && (observation.activation_id.is_none()
                || result.activation_id != observation.activation_id
                || !observation.active_ownership_verified())
        {
            return VpnObservationOutcome::Rejected;
        }
        if observation.state != result.state {
            observation.state = result.state;
            observation.revision = observation.revision.saturating_add(1);
        }
        VpnObservationOutcome::Applied
    }

    pub(super) fn confirmed_stop_proof(
        &self,
        domain: &str,
    ) -> Option<VpnObservationContinuity> {
        let observation = self.domains.get(domain)?;
        if observation.recovery_required || !observation.activation_intact {
            return None;
        }
        let activation_id = observation.activation_id.clone()?;
        if !observation.stop_ownership_verified() {
            return None;
        }
        Some(VpnObservationContinuity {
            session: self.session.clone(),
            instance: self.instance,
            domain_token: observation.domain_token,
            revision: observation.revision.saturating_add(1),
            unit_invocation: observation.unit_invocation,
            subscription: observation.subscription,
            recovery_required: false,
            activation_intact: true,
            activation_id: None,
            stopped_activation_id: Some(activation_id),
            state: VpnObservedState::Inactive,
        })
    }

    pub(super) fn fail_confirmed_stop(&mut self, domain: &str) -> bool {
        let Some(observation) = self.domains.get_mut(domain) else {
            return false;
        };
        observation.invalidate();
        observation.activation_intact = false;
        true
    }

    pub(super) fn confirmed_external_stop(&mut self, domain: &str) -> bool {
        let Some(observation) = self.domains.get_mut(domain) else {
            return false;
        };
        observation.invalidate();
        observation.stopped_activation_id = observation.activation_id.take();
        observation.state = VpnObservedState::Inactive;
        observation.recovery_required = false;
        observation.clear_engine_successor();
        true
    }
}

impl StateManager {
    pub(super) async fn vpn_observation_snapshot(
        &self,
        domain: &str,
    ) -> Option<VpnObservationSnapshot> {
        self.vpn_observations.lock().await.snapshot(domain)
    }

    pub(super) async fn vpn_observation_begin_check(
        &self,
        domain: &str,
    ) -> Option<VpnObservationCheck> {
        self.vpn_observations.lock().await.begin_check(domain)
    }

    pub(super) async fn vpn_observation_apply(
        &self,
        result: VpnObservationResult,
    ) -> VpnObservationOutcome {
        self.vpn_observations.lock().await.apply(result)
    }

    pub(super) async fn vpn_observation_event(&self, domain: &str) -> bool {
        self.vpn_observations.lock().await.accept_event(domain)
    }

    pub(super) async fn vpn_observation_loss(&self, domain: &str) -> bool {
        self.vpn_observations.lock().await.observation_lost(domain)
    }

    pub(super) async fn vpn_observation_unit_restarted(&self, domain: &str) -> bool {
        self.vpn_observations.lock().await.unit_restarted(domain)
    }

    pub(super) async fn vpn_observation_resubscribe(&self, domain: &str) -> bool {
        self.vpn_observations.lock().await.resubscribe(domain)
    }

    pub(super) async fn vpn_observation_set_activation(
        &self,
        domain: &str,
        activation_id: &str,
    ) -> bool {
        self.vpn_observations
            .lock()
            .await
            .set_activation(domain, activation_id)
    }

    pub(super) async fn vpn_observation_continuity(
        &self,
        domain: &str,
    ) -> Option<VpnObservationContinuity> {
        self.vpn_observations.lock().await.continuity_token(domain)
    }

    pub(super) async fn fixture_vpn_engine_reauth_verify(
        &self,
        domain: &str,
        check: &VpnObservationCheck,
        predecessor: &VpnSaEvidence,
        successors: &[VpnSaEvidence],
        network: &VpnNetworkEligibility,
    ) -> VpnObservationOutcome {
        self.vpn_observations
            .lock()
            .await
            .verify_engine_reauth(domain, check, predecessor, successors, network)
    }

    pub(super) async fn fixture_vpn_network_revocation_decision(
        &self,
        domain: &str,
        revocation: &VpnNetworkEligibility,
    ) -> VpnNetworkRevocationDecision {
        self.vpn_observations
            .lock()
            .await
            .decide_network_revocation(domain, revocation)
    }
}
