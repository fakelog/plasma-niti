use crate::types::Profile;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunnelSnapshot {
    Unknown,
    Absent,
    Starting,
    ConfirmedOwnedAlwaysOn { grant_matches: bool },
    ConfirmedOwnedManual,
    Foreign,
    Stopping,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Proposal {
    Start,
    StopOwned,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkAccess {
    Unknown,
    Granted,
    Revoked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AutoConnect {
    Allowed,
    UserDisconnected,
    ExternallyStopped,
}

pub(crate) struct PolicyInput {
    pub snapshot: TunnelSnapshot,
    pub pre_start_verified: bool,
    pub executor_verified: bool,
    pub network: NetworkAccess,
    pub credentials_current: bool,
    pub auto_connect: AutoConnect,
}

/// Evaluate a fresh snapshot of one profile. A proposal is not a grant to execute.
pub(crate) fn always_on_proposal(profile: &Profile, input: &PolicyInput) -> Option<Proposal> {
    if !input.executor_verified {
        return None;
    }
    match input.snapshot {
        TunnelSnapshot::Absent
            if profile.always_on
                && profile.enabled
                && input.pre_start_verified
                && input.network == NetworkAccess::Granted
                && input.credentials_current
                && input.auto_connect == AutoConnect::Allowed
                && profile.validate().is_ok() =>
        {
            Some(Proposal::Start)
        }
        TunnelSnapshot::ConfirmedOwnedAlwaysOn { grant_matches }
            if (grant_matches && input.network == NetworkAccess::Revoked)
                || input.auto_connect == AutoConnect::UserDisconnected =>
        {
            Some(Proposal::StopOwned)
        }
        _ => None,
    }
}
