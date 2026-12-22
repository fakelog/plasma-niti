use super::*;
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct UserTunnelSession {
    uid: u32,
    incarnation: String,
}

impl UserTunnelSession {
    pub(super) fn new(uid: u32, incarnation: &str) -> Result<Self> {
        if incarnation.is_empty() || incarnation.contains('\0') {
            return Err(ApiError::InvalidArg);
        }
        Ok(Self {
            uid,
            incarnation: incarnation.to_owned(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DeviceTunnelAuthorization {
    authorization_id: String,
}

impl DeviceTunnelAuthorization {
    pub(super) fn new(authorization_id: &str) -> Result<Self> {
        if authorization_id.is_empty() || authorization_id.contains('\0') {
            return Err(ApiError::InvalidArg);
        }
        Ok(Self {
            authorization_id: authorization_id.to_owned(),
        })
    }

    pub(super) fn id(&self) -> &str {
        &self.authorization_id
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FixtureDeviceTunnelGrant {
    pub(super) authorization_id: String,
    pub(super) grant_ref: String,
    pub(super) profile_id: ProfileId,
    pub(super) domain: String,
    pub(super) binding_id: String,
    pub(super) interface: String,
}

#[derive(Debug, Default)]
pub(super) struct FixtureDeviceTunnelGrants {
    grants: HashMap<String, FixtureDeviceTunnelGrant>,
    revoked: HashSet<String>,
}

impl FixtureDeviceTunnelGrants {
    fn insert(&mut self, grant: FixtureDeviceTunnelGrant) -> Result<()> {
        if self.grants.contains_key(&grant.authorization_id)
            || self.revoked.contains(&grant.authorization_id)
        {
            return Err(ApiError::Conflict);
        }
        self.grants.insert(grant.authorization_id.clone(), grant);
        Ok(())
    }

    fn get(&self, authorization_id: &str) -> Option<&FixtureDeviceTunnelGrant> {
        self.grants.get(authorization_id)
    }

    fn find_by_ref(&self, grant_ref: &str) -> Option<&FixtureDeviceTunnelGrant> {
        self.grants.values().find(|grant| grant.grant_ref == grant_ref)
    }

    fn revoke(&mut self, authorization_id: &str) {
        self.grants.remove(authorization_id);
        self.revoked.insert(authorization_id.to_owned());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FixtureTunnelOwner {
    UserSession(UserTunnelSession),
    DeviceTunnel(DeviceTunnelAuthorization),
    Unknown,
}

/// Trusted fixture lifecycle evidence for an activation and its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FixtureOwnedActivation {
    pub(super) interface: String,
    pub(super) operation_id: OperationId,
    pub(super) owner: FixtureTunnelOwner,
    pub(super) confirmed: bool,
    pub(super) active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserTunnelOwnershipDecision {
    Admit,
    Conflict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum UserTunnelLogoutDecision {
    StopOwnedActivation { operation_id: OperationId },
    IgnoreStale,
    UnknownOwnership,
}

impl StateManager {
    pub(super) async fn fixture_grant_device_tunnel(
        &self,
        authorization: &DeviceTunnelAuthorization,
        profile_id: &ProfileId,
        interface: &str,
    ) -> Result<()> {
        if !ProfileId::is_valid(profile_id.as_str())
            || interface.is_empty()
            || interface.contains('\0')
        {
            return Err(ApiError::InvalidArg);
        }
        let domain = self
            .vpn_domains
            .get(profile_id.as_str())
            .cloned()
            .ok_or(ApiError::Conflict)?;
        let binding_id = self
            .vpn_binding_id(profile_id)
            .await?
            .ok_or(ApiError::Conflict)?;
        self.fixture_device_tunnel_grants
            .lock()
            .map_err(|_| ApiError::Failed)?
            .insert(FixtureDeviceTunnelGrant {
                authorization_id: authorization.id().to_owned(),
                grant_ref: uuid::Uuid::new_v4().to_string(),
                profile_id: profile_id.clone(),
                domain,
                binding_id,
                interface: interface.to_owned(),
            })
    }

    pub(super) async fn fixture_revoke_device_tunnel(
        &self,
        authorization: &DeviceTunnelAuthorization,
    ) -> Result<()> {
        let _conn = self.conn.lock().await;
        let mut grants = self
            .fixture_device_tunnel_grants
            .lock()
            .map_err(|_| ApiError::Failed)?;
        grants.revoke(authorization.id());
        Ok(())
    }

    pub(super) async fn fixture_device_tunnel_start(
        &self,
        link_name: &str,
        profile_id: &ProfileId,
        authorization: &DeviceTunnelAuthorization,
        input: &crate::vpn_policy::PolicyInput,
        operation_id: &OperationId,
    ) -> Result<ConnectResult> {
        self.admit_vpn_connect(
            link_name,
            profile_id,
            operation_id,
            None,
            None,
            Some((authorization.id(), input)),
        )
        .await
    }

    pub(super) fn fixture_device_tunnel_grant_ref(
        &self,
        tx: &Transaction<'_>,
        authorization_id: &str,
        profile_id: &ProfileId,
        interface: &str,
        input: &crate::vpn_policy::PolicyInput,
    ) -> Result<Option<String>> {
        use crate::vpn_policy::{always_on_proposal, Proposal};

        let grant = self
            .fixture_device_tunnel_grants
            .lock()
            .map_err(|_| ApiError::Failed)?
            .get(authorization_id)
            .cloned();
        let Some(grant) = grant else {
            return Ok(None);
        };
        if !self.fixture_device_tunnel_grant_matches(tx, &grant, profile_id, interface)? {
            return Ok(None);
        }
        let profile = Self::read_profile(tx, profile_id)?;
        if always_on_proposal(&profile, input) != Some(Proposal::Start) {
            return Ok(None);
        }
        let free: i64 = tx
            .query_row(
                "SELECT NOT EXISTS (SELECT 1 FROM vpn_domain_intents WHERE domain = ?1)
                    AND NOT EXISTS (SELECT 1 FROM vpn_domain_claims WHERE domain = ?1)
                    AND NOT EXISTS (
                        SELECT 1 FROM vpn_domain_claims WHERE owner_link_name = ?2
                    )",
                params![grant.domain.as_str(), interface],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        if free == 0 {
            return Ok(None);
        }
        Ok(Some(grant.grant_ref))
    }

    pub(super) fn check_fixture_device_tunnel_dispatched(
        &self,
        tx: &Transaction<'_>,
        grant_ref: &str,
        profile_id: &ProfileId,
        interface: &str,
    ) -> Result<bool> {
        let grant = self
            .fixture_device_tunnel_grants
            .lock()
            .map_err(|_| ApiError::Failed)?
            .find_by_ref(grant_ref)
            .cloned();
        let Some(grant) = grant else {
            return Ok(false);
        };
        self.fixture_device_tunnel_grant_matches(tx, &grant, profile_id, interface)
    }

    fn fixture_device_tunnel_grant_matches(
        &self,
        tx: &Transaction<'_>,
        grant: &FixtureDeviceTunnelGrant,
        profile_id: &ProfileId,
        interface: &str,
    ) -> Result<bool> {
        let Some(domain) = self.vpn_domains.get(profile_id.as_str()).map(String::as_str) else {
            return Ok(false);
        };
        if grant.profile_id != *profile_id
            || grant.domain != domain
            || grant.interface != interface
        {
            return Ok(false);
        }
        if !Self::fixture_binding_table_exists(tx)? {
            return Ok(false);
        }
        let pinned = self
            .fixture_vpn_bindings
            .lock()
            .map_err(|_| ApiError::Failed)?
            .get(profile_id.as_str())
            .cloned();
        if pinned.as_deref() != Some(grant.binding_id.as_str()) {
            return Ok(false);
        }
        let binding_active: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM vpn_fixture_bindings
                 WHERE profile_id = ? AND domain = ? AND binding_id = ? AND active = 1",
                params![
                    profile_id.as_str(),
                    domain,
                    grant.binding_id.as_str()
                ],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Failed)?;
        Ok(binding_active == 1)
    }

    fn fixture_activation_for<'a>(
        activations: &'a [FixtureOwnedActivation],
        interface: &str,
        operation_id: &OperationId,
    ) -> Option<&'a FixtureOwnedActivation> {
        let mut matching = activations
            .iter()
            .filter(|activation| activation.operation_id == *operation_id);
        let activation = matching.next()?;
        if matching.next().is_some() || activation.interface != interface {
            return None;
        }
        Some(activation)
    }

    fn fixture_active_on_interface<'a>(
        activations: &'a [FixtureOwnedActivation],
        interface: &str,
    ) -> Vec<&'a FixtureOwnedActivation> {
        activations
            .iter()
            .filter(|activation| activation.interface == interface && activation.active)
            .collect()
    }

    async fn fixture_interface_reservations(&self, interface: &str) -> Result<Vec<OperationId>> {
        if interface.is_empty() || interface.contains('\0') {
            return Err(ApiError::InvalidArg);
        }
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT owner_operation_id FROM vpn_domain_claims
                 WHERE owner_link_name = ?
                 ORDER BY domain, owner_operation_id",
            )
            .map_err(|_| ApiError::Failed)?;
        let rows = stmt
            .query_map(params![interface], |row| row.get::<_, String>(0))
            .map_err(|_| ApiError::Failed)?;
        let mut reservations = Vec::new();
        for row in rows {
            reservations.push(OperationId::from_string(row.map_err(|_| ApiError::Failed)?));
        }
        Ok(reservations)
    }

    pub(super) async fn fixture_user_tunnel_admit(
        &self,
        session: &UserTunnelSession,
        interface: &str,
        activations: &[FixtureOwnedActivation],
    ) -> Result<UserTunnelOwnershipDecision> {
        let reservations = self.fixture_interface_reservations(interface).await?;
        if reservations.is_empty() {
            return Ok(if Self::fixture_active_on_interface(activations, interface).is_empty() {
                UserTunnelOwnershipDecision::Admit
            } else {
                UserTunnelOwnershipDecision::Conflict
            });
        }
        if reservations.len() != 1 {
            return Ok(UserTunnelOwnershipDecision::Conflict);
        }
        let Some(activation) =
            Self::fixture_activation_for(activations, interface, &reservations[0])
        else {
            return Ok(UserTunnelOwnershipDecision::Conflict);
        };
        if Self::fixture_active_on_interface(activations, interface)
            .iter()
            .any(|active| active.operation_id != activation.operation_id)
        {
            return Ok(UserTunnelOwnershipDecision::Conflict);
        }
        match &activation.owner {
            FixtureTunnelOwner::UserSession(owner) if owner == session => {
                Ok(UserTunnelOwnershipDecision::Admit)
            }
            _ => Ok(UserTunnelOwnershipDecision::Conflict),
        }
    }

    pub(super) async fn fixture_user_tunnel_logout(
        &self,
        session: &UserTunnelSession,
        interface: &str,
        activations: &[FixtureOwnedActivation],
    ) -> Result<UserTunnelLogoutDecision> {
        let reservations = self.fixture_interface_reservations(interface).await?;
        if reservations.is_empty() {
            return Ok(if Self::fixture_active_on_interface(activations, interface).is_empty() {
                UserTunnelLogoutDecision::IgnoreStale
            } else {
                UserTunnelLogoutDecision::UnknownOwnership
            });
        }
        if reservations.len() != 1 {
            return Ok(UserTunnelLogoutDecision::UnknownOwnership);
        }
        let Some(activation) =
            Self::fixture_activation_for(activations, interface, &reservations[0])
        else {
            return Ok(UserTunnelLogoutDecision::UnknownOwnership);
        };
        if Self::fixture_active_on_interface(activations, interface)
            .iter()
            .any(|active| active.operation_id != activation.operation_id)
        {
            return Ok(UserTunnelLogoutDecision::UnknownOwnership);
        }
        match &activation.owner {
            FixtureTunnelOwner::UserSession(owner) if owner == session => {
                if activation.confirmed && activation.active {
                    Ok(UserTunnelLogoutDecision::StopOwnedActivation {
                        operation_id: activation.operation_id.clone(),
                    })
                } else {
                    Ok(UserTunnelLogoutDecision::IgnoreStale)
                }
            }
            FixtureTunnelOwner::Unknown => Ok(UserTunnelLogoutDecision::UnknownOwnership),
            _ => Ok(UserTunnelLogoutDecision::IgnoreStale),
        }
    }
}