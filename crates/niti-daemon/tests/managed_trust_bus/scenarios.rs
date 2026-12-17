use super::{executor::FixtureStore, *};
use futures::StreamExt;
use niti_core::{TrustAdmission, TrustOutcome, TrustRequest};
use std::time::Duration;
use tokio::time::timeout;

const UNAVAILABLE: &str = "org.niti.error.ServiceUnavailable";
const DENIED: &str = "org.niti.error.AuthRequired";
const CONFLICT: &str = "org.niti.error.Conflict";
const DENIED_PATH: &str = "/fixture/denied";
const CREDENTIAL_EVENT_TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    client: Connection,
    state: Arc<StateManager>,
    trust: Arc<TrustCoordinator>,
    _daemon: Connection,
    _bus: PrivateBus,
}

impl Fixture {
    async fn start(dir: &tempfile::TempDir, store: &Arc<FixtureStore>) -> Self {
        let bus = PrivateBus::start();
        let daemon = connect(&bus.address()).await;
        let (state, trust) = install(&daemon, dir, true, Some(store.clone())).await;
        register(&daemon, DENIED_PATH, trust.clone(), false).await;
        Self {
            client: connect(&bus.address()).await,
            state,
            trust,
            _daemon: daemon,
            _bus: bus,
        }
    }

    async fn proxy(&self, path: &'static str) -> Proxy<'_> {
        Proxy::new(&self.client, "org.niti.v1", path, "org.niti.v1.Credential")
            .await
            .unwrap()
    }

    async fn uid(&self) -> u32 {
        let bus = zbus::fdo::DBusProxy::new(&self.client).await.unwrap();
        let sender = self.client.unique_name().unwrap().to_owned();
        bus.get_connection_unix_user(sender.into()).await.unwrap()
    }

    async fn blocked(&self) {
        let api = self.proxy(OBJECT_PATH).await;
        let rows = api.call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &()).await;
        assert_eq!(error_name(rows.unwrap_err()), UNAVAILABLE);
        let labels = api.call::<_, _, Vec<String>>("ListTrustAnchors", &()).await;
        assert_eq!(error_name(labels.unwrap_err()), UNAVAILABLE);
        assert_eq!(set(&api, ID, false, "next").await.unwrap_err(), UNAVAILABLE);
    }

    async fn connection_proxy(&self) -> zbus::Proxy<'_> {
        zbus::Proxy::new(&self.client, "org.niti.v1", OBJECT_PATH, "org.niti.v1.Connection")
            .await
            .unwrap()
    }
}

fn error_name(err: zbus::Error) -> String {
    match err {
        zbus::Error::MethodError(name, _, _) => name.as_str().to_owned(),
        other => panic!("unexpected transport error: {other:?}"),
    }
}

/// Bounded wait for the next public `CredentialChanged` signal and its
/// observable fields. Positive arrivals only; a later confirmed signal is the
/// boundary that rules out an earlier stray publication.
async fn expect_next_credential_event<S>(
    events: &mut S,
    credential_id: &str,
    change: &str,
    operation_id: &str,
) where
    S: futures::Stream<Item = zbus::Message> + Unpin,
{
    let message = timeout(CREDENTIAL_EVENT_TIMEOUT, events.next())
        .await
        .expect("CredentialChanged arrived within the bounded wait")
        .expect("signal stream ended");
    let event: Dictionary = message
        .body()
        .deserialize()
        .expect("CredentialChanged body is a Dictionary");
    assert_eq!(event["credential_id"].downcast_ref::<&str>().unwrap(), credential_id);
    assert_eq!(event["change"].downcast_ref::<&str>().unwrap(), change);
    assert_eq!(event["operation_id"].downcast_ref::<&str>().unwrap(), operation_id);
}

async fn set(api: &Proxy<'_>, id: &str, trusted: bool, token: &str) -> Result<String, String> {
    let result: Dictionary = api
        .call("SetTrust", &(id, trusted, token))
        .await
        .map_err(error_name)?;
    assert_eq!(result.len(), 1);
    Ok(result["operation_id"].downcast_ref::<&str>().unwrap().to_owned())
}

#[tokio::test]
async fn authorization_precedes_validation_reservation_and_replay() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    let fixture = Fixture::start(&dir, &store).await;
    let denied = fixture.proxy(DENIED_PATH).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    assert_eq!(set(&denied, "", true, "add").await.unwrap_err(), DENIED);
    assert_eq!(set(&denied, ID, true, "add").await.unwrap_err(), DENIED);
    assert_eq!(store.writes(), 0);
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    assert_eq!(set(&api, "", true, "add").await.unwrap_err(), "org.niti.error.InvalidArg");
    let upper = format!("sha256:{}", ID[7..].to_ascii_uppercase());
    let (first, retry) = tokio::join!(set(&api, &upper, true, "add"), set(&api, ID, true, "add"));
    assert_eq!(first.unwrap(), "add");
    assert_eq!(retry.unwrap(), "add");
    assert_eq!(set(&denied, ID, true, "add").await.unwrap_err(), DENIED);
    assert_eq!(set(&denied, ID, false, "add").await.unwrap_err(), DENIED);
    assert_eq!(set(&api, ID, false, "add").await.unwrap_err(), CONFLICT);
    assert_eq!(set(&api, ID, true, "add").await.unwrap(), "add");
    assert_eq!(store.writes(), 1);
    assert_eq!(store.lookups(), 0);
    assert_eq!(fixture.state.drain_events(0).await.unwrap().len(), 1);
}

#[tokio::test]
async fn ambiguous_reservations_block_recovery_but_not_completed_replay() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    let fixture = Fixture::start(&dir, &store).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    assert_eq!(set(&api, ID, true, "done").await.unwrap(), "done");
    let open = TrustRequest::new(fixture.uid().await, ID, false, "open".into()).unwrap();
    assert_eq!(fixture.state.begin_trust(&open, true).await, Ok(TrustAdmission::Reserved));
    rusqlite::Connection::open(dir.path().join("state.sqlite3"))
        .unwrap()
        .execute(
            "INSERT INTO operations (id, operation_kind, target_type, target_id, payload, status)
             SELECT 'second', operation_kind, target_type, target_id, payload, status
             FROM operations WHERE id = 'open'",
            [],
        )
        .unwrap();

    fixture.blocked().await;
    assert_eq!(set(&api, ID, false, "open").await.unwrap_err(), UNAVAILABLE);
    assert_eq!(set(&api, ID, true, "done").await.unwrap(), "done");
    assert_eq!(set(&api, ID, false, "done").await.unwrap_err(), CONFLICT);
    assert_eq!(store.writes(), 1);
    assert_eq!(store.lookups(), 0);
    assert_eq!(fixture.state.drain_events(0).await.unwrap().len(), 1);
}

#[tokio::test]
async fn foreign_uid_cannot_obtain_a_pending_or_terminal_result() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    let fixture = Fixture::start(&dir, &store).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    store.lose_reply();
    assert_eq!(set(&api, ID, true, "uid").await.unwrap_err(), UNAVAILABLE);
    let uid = fixture.uid().await;
    let own = TrustRequest::new(uid, ID, true, "uid".into()).unwrap();
    assert_eq!(fixture.state.pending_trust().await.unwrap().as_ref(), Some(&own));
    store.confirm();
    assert_eq!(set(&api, ID, true, "uid").await.unwrap(), "uid");

    let foreign = TrustRequest::new(uid ^ 1, ID, true, "foreign".into()).unwrap();
    assert_eq!(
        fixture.state.begin_trust(&foreign, true).await,
        Ok(TrustAdmission::Reserved)
    );
    let denied = fixture.proxy(DENIED_PATH).await;
    assert_eq!(set(&denied, ID, true, "foreign").await.unwrap_err(), DENIED);
    assert_eq!(set(&api, ID, true, "foreign").await.unwrap_err(), CONFLICT);
    fixture
        .state
        .finish_trust(&foreign, TrustOutcome::Unchanged)
        .await
        .unwrap();
    assert_eq!(set(&api, ID, true, "foreign").await.unwrap_err(), CONFLICT);
    assert_eq!(store.lookups(), 1);
    assert_eq!(store.writes(), 1);
}

#[tokio::test]
async fn snapshots_follow_managed_changes_but_not_no_ops() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    let fixture = Fixture::start(&dir, &store).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    let signal_proxy = fixture.connection_proxy().await;
    let mut credential_events = Box::pin(signal_proxy.receive_signal("CredentialChanged").await.unwrap());
    store.set_ready(false);
    fixture.blocked().await;
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    assert_eq!(store.writes(), 0);
    store.set_ready(true);
    assert_eq!(set(&api, ID, false, "next").await.unwrap(), "next");
    assert!(!store.anchored());
    let token = set(&api, ID, true, "").await.unwrap();
    assert!(!token.is_empty());
    expect_next_credential_event(&mut credential_events, ID, "trust_added", token.as_str()).await;
    store.remove_source();
    assert_eq!(set(&api, ID, true, "keep").await.unwrap(), "keep");
    let rows: Vec<Dictionary> = api.call("ListManagedTrustCandidates", &()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0]["source_available"].downcast_ref::<bool>().unwrap());
    assert!(rows[0]["managed_anchor"].downcast_ref::<bool>().unwrap());
    assert_eq!(set(&api, ID, false, "remove").await.unwrap(), "remove");
    assert!(!store.anchored());
    expect_next_credential_event(&mut credential_events, ID, "trust_removed", "remove").await;
    for _ in 0..2 {
        assert_eq!(set(&api, ID, true, "missing").await.unwrap_err(), "org.niti.error.NotFound");
    }
    assert_eq!(store.writes(), 5);
    let events = fixture.state.drain_events(0).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].operation_id.as_deref(), Some(token.as_str()));
    assert_eq!(events[0].payload["change"], "trust_added");
    assert_eq!(events[1].operation_id.as_deref(), Some("remove"));
    assert_eq!(events[1].payload["change"], "trust_removed");
}

#[tokio::test]
async fn restart_before_dispatch_never_converts_an_unknown_token_to_a_write_or_rollback() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    let before = Fixture::start(&dir, &store).await;
    let request = TrustRequest::new(before.uid().await, ID, true, "reserved".into()).unwrap();
    assert_eq!(
        before.state.begin_trust(&request, true).await,
        Ok(TrustAdmission::Reserved)
    );
    drop(before);

    let fixture = Fixture::start(&dir, &store).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    assert_eq!(
        fixture.trust.recover_pending().await,
        Err(niti_core::ApiError::ServiceUnavailable)
    );
    assert_eq!(
        fixture.trust.resolve_pending().await,
        Err(niti_core::ApiError::ServiceUnavailable)
    );
    assert_eq!(set(&api, ID, true, "reserved").await.unwrap_err(), UNAVAILABLE);
    fixture.blocked().await;
    assert_eq!(store.writes(), 0);
    assert_eq!(store.lookups(), 3);
    assert_eq!(store.resolutions(), 1);
    assert_eq!(fixture.state.pending_trust().await.unwrap(), Some(request));
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn only_a_definitive_not_applied_receipt_frees_an_undispatched_reservation() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    let before = Fixture::start(&dir, &store).await;
    let request = TrustRequest::new(before.uid().await, ID, true, "reserved".into()).unwrap();
    assert_eq!(
        before.state.begin_trust(&request, true).await,
        Ok(TrustAdmission::Reserved)
    );
    drop(before);

    let fixture = Fixture::start(&dir, &store).await;
    store.script_resolution("reserved", ID, false, TrustOutcome::NotApplied);
    assert_eq!(
        fixture.trust.resolve_pending().await,
        Err(niti_core::ApiError::ServiceUnavailable)
    );
    assert_eq!(fixture.state.pending_trust().await.unwrap(), Some(request));
    store.script_resolution("reserved", ID, true, TrustOutcome::NotApplied);
    assert_eq!(
        fixture.trust.resolve_pending().await,
        Err(niti_core::ApiError::Failed)
    );
    assert_eq!(
        store.last_resolution(),
        Some(("reserved".to_string(), ID.to_string(), true))
    );
    assert_eq!(store.resolutions(), 2);
    assert_eq!(store.writes(), 0);
    assert_eq!(store.lookups(), 1);
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
    drop(fixture);

    let fixture = Fixture::start(&dir, &store).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    for _ in 0..2 {
        assert_eq!(
            set(&api, ID, true, "reserved").await.unwrap_err(),
            "org.niti.error.Failed"
        );
    }
    assert!(!store.anchored());
    assert_eq!(store.writes(), 0);
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
    assert_eq!(set(&api, ID, false, "next").await.unwrap(), "next");
    assert_eq!(store.writes(), 1);
}

#[tokio::test]
async fn lost_commit_ack_recovers_only_a_matching_receipt_and_emits_once() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    store.lose_reply();
    {
        let before = Fixture::start(&dir, &store).await;
        let api = before.proxy(OBJECT_PATH).await;
        assert_eq!(set(&api, ID, true, "lost").await.unwrap_err(), UNAVAILABLE);
        assert!(store.anchored());
        assert!(before.state.drain_events(0).await.unwrap().is_empty());
    }
    let fixture = Fixture::start(&dir, &store).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    let signal_proxy = fixture.connection_proxy().await;
    let mut credential_events = Box::pin(signal_proxy.receive_signal("CredentialChanged").await.unwrap());
    let denied = fixture.proxy(DENIED_PATH).await;
    assert_eq!(set(&denied, ID, true, "lost").await.unwrap_err(), DENIED);
    assert_eq!(set(&api, ID, false, "lost").await.unwrap_err(), CONFLICT);
    assert_eq!(store.lookups(), 1);
    assert_eq!(set(&api, ID, true, "lost").await.unwrap_err(), UNAVAILABLE);
    store.confirm();
    store.fail_query();
    assert_eq!(set(&api, ID, true, "lost").await.unwrap_err(), UNAVAILABLE);
    store.mismatch();
    assert_eq!(set(&api, ID, true, "lost").await.unwrap_err(), UNAVAILABLE);
    fixture.blocked().await;
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
    fixture.trust.recover_pending().await.unwrap();
    fixture.trust.recover_pending().await.unwrap();
    assert_eq!(set(&api, ID, true, "lost").await.unwrap(), "lost");
    expect_next_credential_event(&mut credential_events, ID, "trust_added", "lost").await;
    assert_eq!(store.lookups(), 5);
    assert_eq!(store.writes(), 1);
    let events = fixture.state.drain_events(0).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].operation_id.as_deref(), Some("lost"));
    assert_eq!(events[0].payload["change"], "trust_added");
    assert_eq!(set(&api, ID, false, "next").await.unwrap(), "next");
    expect_next_credential_event(&mut credential_events, ID, "trust_removed", "next").await;
}

#[tokio::test]
async fn only_confirmed_rollback_is_terminal_and_replay_does_not_reapply() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    let fixture = Fixture::start(&dir, &store).await;
    let api = fixture.proxy(OBJECT_PATH).await;
    store.rollback();
    store.lose_reply();
    assert_eq!(set(&api, ID, true, "fail").await.unwrap_err(), UNAVAILABLE);
    fixture.blocked().await;
    store.confirm();
    for _ in 0..2 {
        assert_eq!(set(&api, ID, true, "fail").await.unwrap_err(), "org.niti.error.Failed");
    }
    assert_eq!(store.writes(), 1);
    assert!(!store.anchored());
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    assert!(fixture.state.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn startup_unblocks_after_matching_rollback_without_reapplying_or_emitting() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    store.rollback();
    store.lose_reply();
    {
        let before = Fixture::start(&dir, &store).await;
        let api = before.proxy(OBJECT_PATH).await;
        assert_eq!(set(&api, ID, true, "lost").await.unwrap_err(), UNAVAILABLE);
    }
    store.confirm();
    store.mismatch();
    {
        let uncertain = Fixture::start(&dir, &store).await;
        uncertain.blocked().await;
        assert!(uncertain.state.drain_events(0).await.unwrap().is_empty());
    }

    let recovered = Fixture::start(&dir, &store).await;
    let api = recovered.proxy(OBJECT_PATH).await;
    let rows: Vec<Dictionary> = api.call("ListManagedTrustCandidates", &()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0]["managed_anchor"].downcast_ref::<bool>().unwrap());
    assert_eq!(set(&api, ID, true, "lost").await.unwrap_err(), "org.niti.error.Failed");
    assert!(recovered.state.drain_events(0).await.unwrap().is_empty());
    assert_eq!(store.writes(), 1);
    assert_eq!(store.lookups(), 2);
    assert_eq!(store.resolutions(), 0);
    assert_eq!(set(&api, ID, true, "next").await.unwrap(), "next");
    assert!(store.anchored());
}

#[tokio::test]
async fn lost_reply_with_empty_token_reconciles_on_startup_via_outcome_lookup() {
    let dir = super::private_bus::isolated_temp_dir().unwrap();
    let store = Arc::new(FixtureStore::default());
    store.lose_reply();
    let token = {
        let before = Fixture::start(&dir, &store).await;
        let api = before.proxy(OBJECT_PATH).await;
        assert_eq!(set(&api, ID, true, "").await.unwrap_err(), UNAVAILABLE);
        let request = before.state.pending_trust().await.unwrap().unwrap();
        assert!(before.state.drain_events(0).await.unwrap().is_empty());
        request.operation_id().as_str().to_owned()
    };
    assert!(!token.is_empty());
    store.confirm();
    let fixture = Fixture::start(&dir, &store).await;
    assert!(fixture.state.pending_trust().await.unwrap().is_none());
    let events = fixture.state.drain_events(0).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "CredentialChanged");
    assert_eq!(events[0].operation_id.as_deref(), Some(token.as_str()));
    assert_eq!(events[0].payload["credential_id"], ID);
    assert_eq!(events[0].payload["change"], "trust_added");

    let api = fixture.proxy(OBJECT_PATH).await;
    let rows: Vec<Dictionary> = api.call("ListManagedTrustCandidates", &()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0]["managed_anchor"].downcast_ref::<bool>().unwrap());
    assert_eq!(set(&api, ID, true, &token).await.unwrap(), token);
    assert_eq!(fixture.state.drain_events(0).await.unwrap().len(), 1);
    assert_eq!(store.writes(), 1);
    assert_eq!(store.lookups(), 1);
    assert_eq!(store.resolutions(), 0);
}
