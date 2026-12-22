use super::super::vpn_observation::{VpnObservationOutcome, VpnObservedState};
use super::super::vpn_resume::{
    VpnResumeAttempt, VpnResumeAuthorizer, VpnResumeCall, VpnResumeConfirmation,
    VpnResumeConfirmer,
};
use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

const OWNER: VpnInitiator<'_> = VpnInitiator {
    sender: ":1.77",
    uid: 1000,
};

async fn resume_manager(bindings: &[(&str, &str)]) -> (StateManager, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let manager = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        bindings,
    )
    .await
    .unwrap();
    (manager, dir)
}

async fn reopen_resume_manager(
    dir: &tempfile::TempDir,
    bindings: &[(&str, &str)],
) -> StateManager {
    StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        bindings,
    )
    .await
    .unwrap()
}

async fn save_always_on_profile(manager: &StateManager, id: &ProfileId) {
    save_test_profile(manager, id).await;
    let mut profile = manager.get_profile(id).await.unwrap();
    profile.always_on = true;
    manager
        .save_profile(&profile, &OperationId::new())
        .await
        .unwrap();
}

async fn observe_inactive(manager: &StateManager, domain: &str) {
    let check = manager.vpn_observation_begin_check(domain).await.unwrap();
    assert_eq!(
        manager
            .vpn_observation_apply(check.result(VpnObservedState::Inactive, true))
            .await,
        VpnObservationOutcome::Applied
    );
}

async fn domain_claim_count(manager: &StateManager) -> i64 {
    let conn = manager.conn.lock().await;
    conn.query_row("SELECT COUNT(*) FROM vpn_domain_claims", [], |row| row.get(0))
        .unwrap()
}

async fn advance_to_provider(
    manager: &StateManager,
    link: &str,
    profile: &ProfileId,
    operation: &OperationId,
) {
    manager.start_connect(link, profile, operation).await.unwrap();
    for state in [
        ConnectionState::PreparingCredentials,
        ConnectionState::StartingProvider,
    ] {
        manager.advance_state(link, state, operation).await.unwrap();
    }
}

async fn fixture_generation(manager: &StateManager, domain: &str) -> Option<i64> {
    let conn = manager.conn.lock().await;
    conn.query_row(
        "SELECT generation FROM vpn_fixture_resume_generations WHERE domain = ?",
        params![domain],
        |row| row.get(0),
    )
    .optional()
    .unwrap()
}

async fn intent_row(manager: &StateManager, domain: &str) -> Option<(i64, String, String, String)> {
    let conn = manager.conn.lock().await;
    conn.query_row(
        "SELECT generation, operation_id, source, phase
         FROM vpn_domain_intents WHERE domain = ?",
        params![domain],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .optional()
    .unwrap()
}

async fn receipt_count(manager: &StateManager, operation: &OperationId) -> i64 {
    let conn = manager.conn.lock().await;
    conn.query_row(
        "SELECT COUNT(*) FROM vpn_fixture_resume_receipts WHERE operation_id = ?",
        params![operation.as_str()],
        |row| row.get(0),
    )
    .unwrap()
}

#[derive(Clone)]
struct Authorizer {
    calls: Arc<StdMutex<Vec<VpnResumeCall>>>,
    outcomes: Arc<StdMutex<VecDeque<Result<()>>>>,
}

impl Authorizer {
    fn allowing() -> Self {
        Self {
            calls: Arc::new(StdMutex::new(Vec::new())),
            outcomes: Arc::new(StdMutex::new(VecDeque::new())),
        }
    }

    fn with_outcomes(outcomes: impl IntoIterator<Item = Result<()>>) -> Self {
        Self {
            calls: Arc::new(StdMutex::new(Vec::new())),
            outcomes: Arc::new(StdMutex::new(outcomes.into_iter().collect())),
        }
    }

    fn calls(&self) -> Vec<VpnResumeCall> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl VpnResumeAuthorizer for Authorizer {
    async fn authorize_resume(&self, call: &VpnResumeCall) -> Result<()> {
        self.calls.lock().unwrap().push(call.clone());
        let mut outcomes = self.outcomes.lock().unwrap();
        outcomes.pop_front().unwrap_or(Ok(()))
    }
}

#[derive(Clone)]
enum ConfirmBehavior {
    Fresh,
    Stale,
    ObserveLoss,
    CancelAlias(ProfileId),
}

#[derive(Clone)]
struct Confirmer {
    calls: Arc<StdMutex<Vec<VpnResumeAttempt>>>,
    manager: StateManager,
    profile: ProfileId,
    domain: String,
    behavior: ConfirmBehavior,
    read_while_unlocked: Arc<AtomicUsize>,
}

impl Confirmer {
    fn new(manager: &StateManager, profile: &ProfileId, domain: &str, behavior: ConfirmBehavior) -> Self {
        Self {
            calls: Arc::new(StdMutex::new(Vec::new())),
            manager: manager.clone(),
            profile: profile.clone(),
            domain: domain.to_owned(),
            behavior,
            read_while_unlocked: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

#[async_trait::async_trait]
impl VpnResumeConfirmer for Confirmer {
    async fn confirm_resume(&self, attempt: &VpnResumeAttempt) -> Result<VpnResumeConfirmation> {
        self.calls.lock().unwrap().push(attempt.clone());
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            self.manager.get_profile(&self.profile),
        )
        .await
        .map_err(|_| ApiError::ServiceUnavailable)??;
        assert_eq!(read.id, self.profile);
        self.read_while_unlocked.fetch_add(1, Ordering::SeqCst);
        match self.behavior {
            ConfirmBehavior::Fresh => Ok(VpnResumeConfirmation::for_attempt(attempt)),
            ConfirmBehavior::Stale => {
                let stale = VpnResumeAttempt {
                    attempt_id: "stale-attempt".to_owned(),
                    call: attempt.call.clone(),
                };
                Ok(VpnResumeConfirmation::for_attempt(&stale))
            }
            ConfirmBehavior::ObserveLoss => {
                assert!(self.manager.vpn_observation_loss(&self.domain).await);
                Ok(VpnResumeConfirmation::for_attempt(attempt))
            }
            ConfirmBehavior::CancelAlias(ref alias) => {
                let operation = OperationId::from_string("cancel-during-confirmation".to_owned());
                self.manager
                    .start_connect("tun-alias", alias, &operation)
                    .await
                    .unwrap();
                assert!(self.manager.cancel_operation(&operation).await.unwrap());
                Ok(VpnResumeConfirmation::for_attempt(attempt))
            }
        }
    }
}

pub(super) async fn resume_after_verified_stop(
    manager: &StateManager,
    profile: &ProfileId,
    generation: u64,
) {
    let binding = manager.vpn_binding_id(profile).await.unwrap().unwrap();
    let token = OperationId::from_string("resume-after-stop".to_owned());
    let authorizer = Authorizer::allowing();
    let confirmer = Confirmer::new(manager, profile, "netns-corp", ConfirmBehavior::Fresh);
    observe_inactive(manager, "netns-corp").await;
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER, profile, &binding, generation, &token, &authorizer, &confirmer,
            )
            .await,
        Ok(token)
    );
    assert_eq!(confirmer.calls(), 1);
}

async fn suppressed_domain(
    manager: &StateManager,
    primary: &ProfileId,
    alias: &ProfileId,
) -> (String, OperationId) {
    save_always_on_profile(manager, primary).await;
    save_always_on_profile(manager, alias).await;
    let cancelled = OperationId::from_string("suppressed-connect".to_owned());
    manager
        .start_connect("tun-corp", primary, &cancelled)
        .await
        .unwrap();
    assert!(manager.cancel_operation(&cancelled).await.unwrap());
    let binding = manager.vpn_binding_id(primary).await.unwrap().unwrap();
    (binding, cancelled)
}

#[tokio::test]
async fn exhausted_generation_rejects_cancellation_without_reusing_the_last_decision() {
    let (manager, _dir) = resume_manager(&[("primary", "netns-corp")]).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    save_always_on_profile(&manager, &primary).await;
    manager.conn.lock().await.execute(
        "INSERT INTO vpn_fixture_resume_generations (domain, generation) VALUES (?, ?)",
        params!["netns-corp", i64::MAX],
    ).unwrap();
    let operation = OperationId::from_string("generation-exhausted".to_owned());
    manager.start_connect("tun-corp", &primary, &operation).await.unwrap();
    assert!(matches!(
        manager.cancel_operation(&operation).await,
        Err(ApiError::Failed)
    ));
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(i64::MAX));
    let conn = manager.conn.lock().await;
    let counts: (i64, i64) = conn.query_row(
        "SELECT (SELECT COUNT(*) FROM vpn_domain_intents),
                (SELECT COUNT(*) FROM vpn_domain_claims WHERE owner_operation_id = ?)",
        params![operation.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(counts, (0, 1));
}

#[tokio::test]
async fn cancelled_dispatched_always_on_keeps_claim_and_suppression_after_reopen() {
    use super::vpn_domain_claims::domain_claims;
    use crate::vpn_policy::{AutoConnect, NetworkAccess, PolicyInput, TunnelSnapshot};
    let bindings = [("primary", "netns-corp"), ("alias", "netns-corp")];
    let (manager, dir) = resume_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    save_always_on_profile(&manager, &primary).await;
    save_always_on_profile(&manager, &alias).await;
    observe_inactive(&manager, "netns-corp").await;
    let profile = manager.get_profile(&primary).await.unwrap();
    let input = PolicyInput {
        snapshot: TunnelSnapshot::Absent,
        pre_start_verified: true,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::Allowed,
    };
    let op = OperationId::new();
    manager.reserve_always_on_start("tun0", &profile, &input, &op).await.unwrap();
    for state in [ConnectionState::PreparingCredentials, ConnectionState::StartingProvider] {
        manager.advance_state("tun0", state, &op).await.unwrap();
    }
    manager.mark_vpn_connect_dispatched(&op).await.unwrap();
    assert!(manager.cancel_operation(&op).await.unwrap());
    let intent = (1, op.to_string(), "manual_cancel".to_owned(), "cleanup_pending".to_owned());
    let expected_claims = vec![("netns-corp".to_owned(), primary.to_string(), op.to_string())];
    assert_eq!(intent_row(&manager, "netns-corp").await.as_ref(), Some(&intent));
    assert_eq!(domain_claims(&manager).await, expected_claims);
    drop(manager);

    let manager = reopen_resume_manager(&dir, &bindings).await;
    assert_eq!(intent_row(&manager, "netns-corp").await, Some(intent));
    assert_eq!(domain_claims(&manager).await, expected_claims);
    let alias_profile = manager.get_profile(&alias).await.unwrap();
    let retry = OperationId::new();
    assert!(matches!(
        manager.reserve_always_on_start("tun-alias", &alias_profile, &input, &retry).await,
        Err(ApiError::Conflict)
    ));
    assert!(manager.operation_record(&retry).await.unwrap().is_none());
    assert_eq!(domain_claims(&manager).await, expected_claims);
}

#[tokio::test]
async fn resume_success_replays_after_newer_cancel_pruning_and_reopen_without_dispatch() {
    let bindings = [
        ("primary", "netns-corp"),
        ("alias", "netns-corp"),
        ("other", "netns-other"),
    ];
    let (manager, dir) = resume_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    let other = ProfileId::new("other".to_owned()).unwrap();
    save_always_on_profile(&manager, &other).await;
    let (binding, _cancelled) = suppressed_domain(&manager, &primary, &alias).await;
    let token = OperationId::from_string("resume-receipt".to_owned());

    let authorizer = Authorizer::allowing();
    let confirmer = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &authorizer,
                &confirmer,
            )
            .await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_eq!(confirmer.calls(), 0);
    assert_eq!(authorizer.calls().len(), 1);
    assert_eq!(receipt_count(&manager, &token).await, 0);

    observe_inactive(&manager, "netns-corp").await;
    let before_events = manager.latest_event_id().await.unwrap();
    let before_links = manager.list_links().await.unwrap();
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &authorizer,
                &confirmer,
            )
            .await
            .unwrap(),
        token
    );
    assert_eq!(confirmer.calls(), 1);
    assert_eq!(confirmer.read_while_unlocked.load(Ordering::SeqCst), 1);
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(2));
    assert_eq!(intent_row(&manager, "netns-corp").await, None);
    assert_eq!(domain_claim_count(&manager).await, 0);
    assert_eq!(manager.latest_event_id().await.unwrap(), before_events);
    assert_eq!(manager.list_links().await.unwrap().len(), before_links.len());
    assert_eq!(
        manager.operation_record(&token).await.unwrap(),
        Some(("vpn_resume".to_owned(), "primary".to_owned()))
    );
    assert_eq!(
        authorizer.calls().last().unwrap().domain,
        "netns-corp".to_owned()
    );

    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &authorizer,
                &confirmer,
            )
            .await
            .unwrap(),
        token
    );
    assert_eq!(confirmer.calls(), 1, "replay must not request new confirmation");
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(2));

    use crate::vpn_policy::{AutoConnect, NetworkAccess, PolicyInput, TunnelSnapshot};
    let alias_profile = manager.get_profile(&alias).await.unwrap();
    let mut input = PolicyInput {
        snapshot: TunnelSnapshot::Absent,
        pre_start_verified: false,
        executor_verified: true,
        network: NetworkAccess::Granted,
        credentials_current: true,
        auto_connect: AutoConnect::Allowed,
    };
    let newer = OperationId::from_string("newer-cancel".to_owned());
    assert!(matches!(
        manager.reserve_always_on_start("tun-alias", &alias_profile, &input, &newer).await,
        Err(ApiError::Conflict)
    ));
    input.pre_start_verified = true;
    manager.reserve_always_on_start("tun-alias", &alias_profile, &input, &newer).await.unwrap();
    let duplicate = OperationId::from_string("duplicate-auto-start".to_owned());
    assert!(matches!(
        manager.reserve_always_on_start("tun-alias", &alias_profile, &input, &duplicate).await,
        Err(ApiError::Conflict)
    ));
    assert!(manager.cancel_operation(&newer).await.unwrap());
    assert_eq!(domain_claim_count(&manager).await, 0);
    assert!(matches!(
        manager.mark_vpn_connect_dispatched(&newer).await,
        Err(ApiError::Conflict)
    ));
    assert_eq!(domain_claim_count(&manager).await, 0);
    assert_eq!(
        intent_row(&manager, "netns-corp").await,
        Some((
            3,
            "newer-cancel".to_owned(),
            "manual_cancel".to_owned(),
            "cancelled".to_owned(),
        ))
    );
    manager
        .prune_terminal_operations("9999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert_eq!(
        operation_status(&manager, &token).await.as_deref(),
        Some("pruned")
    );
    assert_eq!(receipt_count(&manager, &token).await, 1);
    drop(manager);

    let manager = reopen_resume_manager(&dir, &bindings).await;
    let denied = Authorizer::with_outcomes([Err(ApiError::AuthRequired)]);
    let replay_confirmer = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &denied,
                &replay_confirmer,
            )
            .await,
        Err(ApiError::AuthRequired)
    );
    assert_eq!(denied.calls()[0].domain, "netns-corp");
    assert_eq!(replay_confirmer.calls(), 0);
    assert_eq!(
        intent_row(&manager, "netns-corp").await,
        Some((
            3,
            "newer-cancel".to_owned(),
            "manual_cancel".to_owned(),
            "cancelled".to_owned(),
        ))
    );

    let allow = Authorizer::allowing();
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &allow,
                &replay_confirmer,
            )
            .await
            .unwrap(),
        token
    );
    assert_eq!(allow.calls()[0].domain, "netns-corp");
    assert_eq!(replay_confirmer.calls(), 0);
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(3));
    assert_eq!(
        intent_row(&manager, "netns-corp").await,
        Some((
            3,
            "newer-cancel".to_owned(),
            "manual_cancel".to_owned(),
            "cancelled".to_owned(),
        ))
    );

    let wrong = Authorizer::allowing();
    let wrong_confirmer = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                "different-binding",
                1,
                &token,
                &wrong,
                &wrong_confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(wrong.calls()[0].domain, "netns-corp");
    assert_eq!(wrong_confirmer.calls(), 0);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                2,
                &token,
                &wrong,
                &wrong_confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );
    let mismatched = Authorizer::allowing();
    let mismatched_confirmer =
        Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &alias,
                &binding,
                1,
                &token,
                &mismatched,
                &mismatched_confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(mismatched.calls()[0].domain, "netns-corp");
    assert_eq!(mismatched_confirmer.calls(), 0);
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(3));
}

#[tokio::test]
async fn stale_confirmation_denial_and_changed_state_do_not_mutate() {
    let bindings = [("primary", "netns-corp"), ("alias", "netns-corp")];
    let (manager, _dir) = resume_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    let (binding, _) = suppressed_domain(&manager, &primary, &alias).await;
    observe_inactive(&manager, "netns-corp").await;
    let token = OperationId::from_string("resume-fresh".to_owned());
    let before_intent = intent_row(&manager, "netns-corp").await;

    let stale_authorizer = Authorizer::allowing();
    let stale = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Stale);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &stale_authorizer,
                &stale,
            )
            .await,
        Err(ApiError::AuthRequired)
    );
    assert_eq!(stale.calls(), 1);
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(1));
    assert_eq!(intent_row(&manager, "netns-corp").await, before_intent);
    assert_eq!(receipt_count(&manager, &token).await, 0);

    let reauth = Authorizer::with_outcomes([Ok(()), Err(ApiError::AuthRequired)]);
    let fresh = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &reauth,
                &fresh,
            )
            .await,
        Err(ApiError::AuthRequired)
    );
    assert_eq!(reauth.calls().len(), 2);
    assert_eq!(fresh.calls(), 1);
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(1));
    assert_eq!(intent_row(&manager, "netns-corp").await, before_intent);
    assert_eq!(receipt_count(&manager, &token).await, 0);

    let denied = Authorizer::with_outcomes([Err(ApiError::AuthRequired)]);
    let denied_confirmer =
        Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &denied,
                &denied_confirmer,
            )
            .await,
        Err(ApiError::AuthRequired)
    );
    assert_eq!(denied_confirmer.calls(), 0);

    let loss_authorizer = Authorizer::allowing();
    let loss = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::ObserveLoss);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &loss_authorizer,
                &loss,
            )
            .await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_eq!(loss.calls(), 1);
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(1));
    assert_eq!(intent_row(&manager, "netns-corp").await, before_intent);
    assert_eq!(receipt_count(&manager, &token).await, 0);

    assert!(manager.vpn_observation_resubscribe("netns-corp").await);
    observe_inactive(&manager, "netns-corp").await;
    let bump_authorizer = Authorizer::allowing();
    let bump = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::CancelAlias(alias));
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &bump_authorizer,
                &bump,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(bump.calls(), 1);
    assert_eq!(fixture_generation(&manager, "netns-corp").await, Some(2));
    assert_eq!(
        intent_row(&manager, "netns-corp").await,
        Some((
            2,
            "cancel-during-confirmation".to_owned(),
            "manual_cancel".to_owned(),
            "cancelled".to_owned(),
        ))
    );
    assert_eq!(receipt_count(&manager, &token).await, 0);
}

#[tokio::test]
async fn resume_requires_inactive_unclaimed_current_generation_and_binding() {
    let bindings = [("primary", "netns-corp"), ("alias", "netns-corp")];
    let (manager, _dir) = resume_manager(&bindings).await;
    let primary = ProfileId::new("primary".to_owned()).unwrap();
    let alias = ProfileId::new("alias".to_owned()).unwrap();
    let (binding, _) = suppressed_domain(&manager, &primary, &alias).await;
    let token = OperationId::from_string("resume-conditions".to_owned());

    let authorizer = Authorizer::allowing();
    let confirmer = Confirmer::new(&manager, &primary, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &authorizer,
                &confirmer,
            )
            .await,
        Err(ApiError::ServiceUnavailable)
    );
    assert_eq!(confirmer.calls(), 0);

    manager
        .vpn_observation_set_activation("netns-corp", "active-activation")
        .await;
    let check = manager.vpn_observation_begin_check("netns-corp").await.unwrap();
    assert_eq!(
        manager
            .vpn_observation_apply(check.result(VpnObservedState::Active, true))
            .await,
        VpnObservationOutcome::Applied
    );
    assert_eq!(
        manager
            .resume_auto_connect_if_current(
                OWNER,
                &primary,
                &binding,
                1,
                &token,
                &authorizer,
                &confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );

    let fresh_dir = tempdir().unwrap();
    let fresh = StateManager::new_with_vpn_domains(
        fresh_dir.path().to_str().unwrap().to_owned(),
        &bindings,
    )
    .await
    .unwrap();
    let primary2 = ProfileId::new("primary".to_owned()).unwrap();
    let alias2 = ProfileId::new("alias".to_owned()).unwrap();
    let (binding2, _) = suppressed_domain(&fresh, &primary2, &alias2).await;
    observe_inactive(&fresh, "netns-corp").await;
    let fresh_authorizer = Authorizer::allowing();
    let fresh_confirmer =
        Confirmer::new(&fresh, &primary2, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        fresh
            .resume_auto_connect_if_current(
                OWNER,
                &primary2,
                &binding2,
                99,
                &token,
                &fresh_authorizer,
                &fresh_confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );
    let claim_op = OperationId::from_string("alias-claim".to_owned());
    fresh.start_connect("tun-alias", &alias2, &claim_op).await.unwrap();
    assert_eq!(
        fresh
            .resume_auto_connect_if_current(
                OWNER,
                &primary2,
                &binding2,
                1,
                &token,
                &fresh_authorizer,
                &fresh_confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );

    let third_dir = tempdir().unwrap();
    let third = StateManager::new_with_vpn_domains(
        third_dir.path().to_str().unwrap().to_owned(),
        &bindings,
    )
    .await
    .unwrap();
    let primary3 = ProfileId::new("primary".to_owned()).unwrap();
    let alias3 = ProfileId::new("alias".to_owned()).unwrap();
    let (binding3, _) = suppressed_domain(&third, &primary3, &alias3).await;
    observe_inactive(&third, "netns-corp").await;
    let cleanup_op = OperationId::from_string("cleanup-op".to_owned());
    advance_to_provider(&third, "tun-alias", &alias3, &cleanup_op).await;
    third.mark_vpn_connect_dispatched(&cleanup_op).await.unwrap();
    assert!(third.cancel_operation(&cleanup_op).await.unwrap());
    let cleanup_intent = intent_row(&third, "netns-corp").await.unwrap();
    assert_eq!(cleanup_intent.3, "cleanup_pending");
    let cleanup_authorizer = Authorizer::allowing();
    let cleanup_confirmer =
        Confirmer::new(&third, &primary3, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        third
            .resume_auto_connect_if_current(
                OWNER,
                &primary3,
                &binding3,
                cleanup_intent.0 as u64,
                &token,
                &cleanup_authorizer,
                &cleanup_confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(cleanup_confirmer.calls(), 0);
    third
        .fail_vpn_connect_uninitiated("tun-alias", &cleanup_op, ApiError::NotFound)
        .await
        .unwrap();
    drop(cleanup_confirmer);
    drop(third);
    let reopened = reopen_resume_manager(&third_dir, &bindings).await;
    let settled = intent_row(&reopened, "netns-corp").await.unwrap();
    assert_eq!(settled.0, cleanup_intent.0);
    assert_eq!(settled.3, "cancelled");
    observe_inactive(&reopened, "netns-corp").await;
    let fresh_confirmation =
        Confirmer::new(&reopened, &primary3, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        reopened
            .resume_auto_connect_if_current(
                OWNER,
                &primary3,
                &binding3,
                cleanup_intent.0 as u64,
                &token,
                &cleanup_authorizer,
                &fresh_confirmation,
            )
            .await,
        Ok(token.clone())
    );
    assert_eq!(fresh_confirmation.calls(), 1);
    assert!(intent_row(&reopened, "netns-corp").await.is_none());

    let fourth_dir = tempdir().unwrap();
    let fourth = StateManager::new_with_vpn_domains(
        fourth_dir.path().to_str().unwrap().to_owned(),
        &bindings,
    )
    .await
    .unwrap();
    let primary4 = ProfileId::new("primary".to_owned()).unwrap();
    let alias4 = ProfileId::new("alias".to_owned()).unwrap();
    let (binding4, _) = suppressed_domain(&fourth, &primary4, &alias4).await;
    observe_inactive(&fourth, "netns-corp").await;
    {
        let conn = fourth.conn.lock().await;
        conn.execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             VALUES ('pending-disconnect', 'disconnect', 'link', 'tun-pending', ?, 'running')",
            params![serde_json::json!({"profile_id": "primary"}).to_string()],
        )
        .unwrap();
    }
    let pending_authorizer = Authorizer::allowing();
    let pending_confirmer =
        Confirmer::new(&fourth, &primary4, "netns-corp", ConfirmBehavior::Fresh);
    assert_eq!(
        fourth
            .resume_auto_connect_if_current(
                OWNER,
                &primary4,
                &binding4,
                1,
                &token,
                &pending_authorizer,
                &pending_confirmer,
            )
            .await,
        Err(ApiError::Conflict)
    );
    assert_eq!(pending_confirmer.calls(), 0);
}
