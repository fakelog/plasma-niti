use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use niti_core::{
    ApiError, DaemonApi, StateManager, SystemAgentBusProxy, SystemAgentClient, SystemAgentProxy,
};
use niti_daemon::authorization::Authorizer;
use niti_daemon::events::EventPublisher;
use niti_daemon::profile::ProfileApi;
use serde_json::{json, Value};
use zbus::{connection::Builder, object_server::SignalEmitter, Connection};

use super::{
    associations, changed, config_if_requested, exchange, reply, start_associations, Fixture,
    CONFIG, SA,
};
use crate::{test_bus::PrivateBus, SystemAgentService};

const FORBIDDEN: &[&str] = &[
    "gate",
    "lane",
    "charon",
    "ESTABLISHED",
    "REKEYING",
    "10.0.0",
    "10.0.1",
    "6.0.5",
];

async fn connect(bus: &PrivateBus) -> Connection {
    Builder::address(bus.address().as_str())
        .build()
        .await
        .unwrap()
}

struct ObserveOnlyProxy {
    inner: SystemAgentBusProxy<'static>,
    execute_calls: Arc<Mutex<Vec<(String, String, String)>>>,
}

#[async_trait::async_trait]
impl SystemAgentProxy for ObserveOnlyProxy {
    async fn observe_vpn(&self, profile_id: &str, observer_uid: u32) -> niti_core::Result<String> {
        SystemAgentProxy::observe_vpn(&self.inner, profile_id, observer_uid)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)
    }

    async fn execute(&self, group: &str, action: &str, payload: &str) -> niti_core::Result<String> {
        self.execute_calls.lock().unwrap().push((
            group.to_owned(),
            action.to_owned(),
            payload.to_owned(),
        ));
        Err(ApiError::ServiceUnavailable)
    }
}

struct Harness {
    _server: Connection,
    _daemon: Connection,
    caller: Connection,
    api: Arc<DaemonApi>,
    records: Arc<Mutex<Vec<Value>>>,
    execute_calls: Arc<Mutex<Vec<(String, String, String)>>>,
    uid: u32,
    _bus: PrivateBus,
}

struct Observation {
    result: Result<String, String>,
    detail: Option<String>,
    wire: Vec<u8>,
    fds: usize,
    audit: Value,
}

impl Observation {
    fn reply(&self) -> Result<&str, &str> {
        match &self.result {
            Ok(reply) => Ok(reply.as_str()),
            Err(name) => Err(name.as_str()),
        }
    }

    fn assert_sanitized(&self, forbidden: &[&str]) {
        assert_eq!(self.fds, 0, "reply carried a file descriptor");
        let result = match &self.result {
            Ok(reply) => reply.as_str(),
            Err(name) => name.as_str(),
        };
        let detail = self.detail.as_deref().unwrap_or_default();
        let wire = String::from_utf8_lossy(&self.wire);
        let audit = self.audit.to_string();
        let texts: [&str; 4] = [result, detail, wire.as_ref(), audit.as_str()];
        for &value in forbidden {
            for text in texts {
                assert!(
                    !text.contains(value),
                    "observation leaked {value:?}: {text}"
                );
            }
        }
    }
}

impl Harness {
    async fn start(fixture: &Fixture, authorized: bool, daemon_uid: u32) -> Self {
        let bus = PrivateBus::start();
        let server = connect(&bus).await;
        let mut service = SystemAgentService::new(daemon_uid);
        service.observer = fixture.observer();
        server
            .object_server()
            .at(crate::OBJECT_PATH, service)
            .await
            .unwrap();
        server.request_name(crate::WELL_KNOWN_NAME).await.unwrap();

        let daemon = connect(&bus).await;
        let execute_calls = Arc::new(Mutex::new(Vec::new()));
        let proxy = ObserveOnlyProxy {
            inner: SystemAgentBusProxy::new(&daemon).await.unwrap(),
            execute_calls: execute_calls.clone(),
        };
        let agent = Arc::new(SystemAgentClient::new(Default::default(), Arc::new(proxy)));
        let records = Arc::new(Mutex::new(Vec::new()));
        let sink = records.clone();
        let authorizer = Authorizer::mock(authorized).with_audit_sink(Arc::new(move |line| {
            sink.lock()
                .unwrap()
                .push(serde_json::from_str::<Value>(line).unwrap());
        }));
        let state_path = bus.dir().path().join("state");
        std::fs::create_dir(&state_path).unwrap();
        let state = StateManager::new(Some(state_path.to_str().unwrap().to_owned()))
            .await
            .unwrap();
        let api = Arc::new(DaemonApi::new(Arc::new(state)));
        let emitter = SignalEmitter::new(&daemon, niti_daemon::OBJECT_PATH).unwrap();
        let publisher = Arc::new(EventPublisher::new(api.clone(), emitter.clone()));
        publisher.initialize().await.unwrap();
        let profile = ProfileApi {
            api: api.clone(),
            agent,
            authorizer,
            emitter,
            publisher,
            cancellation_registry: Default::default(),
        };
        daemon
            .object_server()
            .at(niti_daemon::OBJECT_PATH, profile)
            .await
            .unwrap();
        daemon
            .request_name(niti_daemon::WELL_KNOWN_NAME)
            .await
            .unwrap();

        let caller = connect(&bus).await;
        Self {
            _server: server,
            _daemon: daemon,
            caller,
            api,
            records,
            execute_calls,
            uid: fixture.uid,
            _bus: bus,
        }
    }

    async fn observe(&self, profile_id: &str) -> Observation {
        let before = self.records.lock().unwrap().len();
        let call = self
            .caller
            .call_method(
                Some(niti_daemon::WELL_KNOWN_NAME),
                niti_daemon::OBJECT_PATH,
                Some("org.niti.v1.Profile"),
                "ObserveVpn",
                &(profile_id,),
            )
            .await;
        let (result, detail, wire, fds) = match call {
            Ok(msg) => (
                Ok(msg.body().deserialize::<String>().unwrap()),
                None,
                msg.data().bytes().to_vec(),
                msg.data().fds().len(),
            ),
            Err(zbus::Error::MethodError(name, detail, msg)) => (
                Err(name.as_str().to_owned()),
                detail,
                msg.data().bytes().to_vec(),
                msg.data().fds().len(),
            ),
            Err(error) => panic!("unexpected transport error: {error:?}"),
        };
        let records = self.records.lock().unwrap();
        assert_eq!(records.len(), before + 1);
        let audit = records[before].clone();
        assert_eq!(audit["action"], "org.niti.v1.profile.observe");
        assert_eq!(audit["uid"], json!(self.uid));
        assert_eq!(audit["sender"], self.caller.unique_name().unwrap().as_str());
        Observation {
            result,
            detail,
            wire,
            fds,
            audit,
        }
    }
}

async fn observe(fixture: &Fixture, authorized: bool, daemon_uid: u32) -> Observation {
    let harness = Harness::start(fixture, authorized, daemon_uid).await;
    let observation = harness.observe("profile-7").await;
    assert!(
        harness.execute_calls.lock().unwrap().is_empty(),
        "observe must not call Execute"
    );
    observation
}

async fn assert_no_lifecycle(api: &DaemonApi) {
    assert!(api.list_profiles().await.unwrap().is_empty());
    assert!(api.list_links().await.unwrap().is_empty());
    assert_eq!(api.latest_event_id().await.unwrap(), 0);
    assert!(api.drain_events(0).await.unwrap().is_empty());
    assert!(api
        .state()
        .active_operation_for_link("profile-7")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        api.state().get_link("profile-7").await,
        Err(ApiError::NotFound)
    );
    assert_eq!(
        api.state().get_connection_state("profile-7").await,
        Err(ApiError::NotFound)
    );
}

#[tokio::test]
async fn daemon_returns_only_normalized_state_and_audits_the_reference() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    let observation = exchange(
        harness.observe("profile-7"),
        fixture.serve(Some(SA), CONFIG),
    )
    .await;
    assert_eq!(observation.reply(), Ok("Installed"));
    assert_eq!(observation.audit["object_id"], "profile-7");
    assert_eq!(observation.audit["result"], "Observed");
    observation.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    fixture.untouched();
}

#[tokio::test]
async fn operation_daemon_and_profile_authorization_are_independent() {
    let fixture = Fixture::new();
    let observation = observe(&fixture, false, fixture.uid).await;
    assert_eq!(observation.reply(), Err("org.niti.error.AuthRequired"));
    assert_eq!(observation.audit["result"], "Denied");
    observation.assert_sanitized(FORBIDDEN);
    let observation = observe(&fixture, true, fixture.uid ^ 1).await;
    assert_eq!(observation.reply(), Err("org.niti.error.AuthRequired"));
    assert_eq!(observation.audit["result"], "AuthRequired");
    observation.assert_sanitized(FORBIDDEN);
    let mut record = fixture.record();
    record["observer_uid"] = json!(fixture.uid ^ 1);
    fixture.policy(json!([record]));
    let observation = observe(&fixture, true, fixture.uid).await;
    assert_eq!(observation.reply(), Err("org.niti.error.AuthRequired"));
    assert_eq!(observation.audit["result"], "AuthRequired");
    observation.assert_sanitized(FORBIDDEN);
    fixture.untouched();
}

#[tokio::test]
async fn observation_reports_absent_for_complete_empty_associations() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    let observation = exchange(harness.observe("profile-7"), fixture.serve(None, CONFIG)).await;
    assert_eq!(observation.reply(), Ok("Absent"));
    assert_eq!(observation.audit["object_id"], "profile-7");
    assert_eq!(observation.audit["result"], "Observed");
    observation.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    fixture.untouched();
}

#[tokio::test]
async fn interrupted_vici_exchange_is_service_unavailable() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    let interrupted = async {
        let mut stream = fixture.configured().await;
        associations(&mut stream, Some(SA)).await;
        drop(stream);
    };
    let observation = exchange(harness.observe("profile-7"), interrupted).await;
    assert_eq!(
        observation.reply(),
        Err("org.niti.error.ServiceUnavailable")
    );
    assert_eq!(observation.audit["result"], "ServiceUnavailable");
    observation.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    fixture.untouched();
}

#[tokio::test]
async fn ambiguous_association_is_failed() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    let ambiguous = changed(SA, b"child-sas", b"child-sas\x01\x06lane-8\x02");
    let observation = exchange(
        harness.observe("profile-7"),
        fixture.serve(Some(&ambiguous), CONFIG),
    )
    .await;
    assert_eq!(observation.reply(), Err("org.niti.error.Failed"));
    assert_eq!(observation.audit["result"], "Failed");
    observation.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    fixture.untouched();
}

#[tokio::test]
async fn invalid_profile_id_is_rejected_before_vici_without_execute() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    for id in ["../x", "profile/7"] {
        let observation = harness.observe(id).await;
        assert_eq!(observation.reply(), Err("org.niti.error.InvalidArg"));
        assert_eq!(observation.audit["result"], "InvalidArg");
        assert!(observation.audit["object_id"].is_null());
        observation.assert_sanitized(FORBIDDEN);
        observation.assert_sanitized(&[id]);
        assert!(harness.execute_calls.lock().unwrap().is_empty());
    }
    fixture.untouched();
}

#[tokio::test]
async fn invalid_vici_association_is_a_sanitized_failure() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    let invalid = changed(SA, b"\x0bESTABLISHED", b"\x08REKEYING");
    let observation = exchange(
        harness.observe("profile-7"),
        fixture.serve(Some(&invalid), CONFIG),
    )
    .await;
    assert_eq!(observation.reply(), Err("org.niti.error.Failed"));
    assert_eq!(observation.audit["result"], "Failed");
    observation.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    fixture.untouched();
}

#[tokio::test]
async fn revoked_mapping_is_auth_required() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    let revoked = async {
        let mut stream = fixture.configured().await;
        associations(&mut stream, Some(SA)).await;
        fixture.policy(json!([]));
        config_if_requested(&mut stream, CONFIG).await;
    };
    let observation = exchange(harness.observe("profile-7"), revoked).await;
    assert_eq!(observation.reply(), Err("org.niti.error.AuthRequired"));
    assert_eq!(observation.audit["object_id"], "profile-7");
    assert_eq!(observation.audit["result"], "AuthRequired");
    observation.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    fixture.untouched();
}

#[tokio::test]
async fn observation_leaves_state_policy_and_lifecycle_untouched() {
    let fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;
    assert_no_lifecycle(harness.api.as_ref()).await;
    let policy_path = fixture.dir.path().join("etc/niti/vpn-observe.json");
    let policy_before = std::fs::read(&policy_path).unwrap();
    let mode_before = std::fs::metadata(&policy_path)
        .unwrap()
        .permissions()
        .mode();

    let observation = exchange(
        harness.observe("profile-7"),
        fixture.serve(Some(SA), CONFIG),
    )
    .await;
    assert_eq!(observation.reply(), Ok("Installed"));
    assert_eq!(observation.audit["result"], "Observed");
    observation.assert_sanitized(FORBIDDEN);
    assert_no_lifecycle(harness.api.as_ref()).await;
    assert_eq!(std::fs::read(&policy_path).unwrap(), policy_before);
    assert_eq!(
        std::fs::metadata(&policy_path)
            .unwrap()
            .permissions()
            .mode(),
        mode_before
    );
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    fixture.untouched();

    let profiles = harness
        .caller
        .call_method(
            Some(niti_daemon::WELL_KNOWN_NAME),
            niti_daemon::OBJECT_PATH,
            Some("org.niti.v1.Profile"),
            "ListProfiles",
            &(),
        )
        .await
        .unwrap();
    let profiles: Vec<niti_daemon::api::Dictionary> = profiles.body().deserialize().unwrap();
    assert!(profiles.is_empty());
    let profile = harness
        .caller
        .call_method(
            Some(niti_daemon::WELL_KNOWN_NAME),
            niti_daemon::OBJECT_PATH,
            Some("org.niti.v1.Profile"),
            "GetProfile",
            &("profile-7",),
        )
        .await;
    assert!(matches!(
        profile,
        Err(zbus::Error::MethodError(name, ..)) if name.as_str() == "org.niti.error.NotFound"
    ));
}

#[tokio::test]
async fn replacement_socket_reused_ids_and_overlapping_records_are_not_cached_installed() {
    let mut fixture = Fixture::new();
    let harness = Harness::start(&fixture, true, fixture.uid).await;

    let initial = exchange(
        harness.observe("profile-7"),
        fixture.serve(Some(SA), CONFIG),
    )
    .await;
    assert_eq!(initial.reply(), Ok("Installed"));
    assert_eq!(initial.audit["result"], "Observed");
    initial.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    assert_no_lifecycle(harness.api.as_ref()).await;

    let lost_reply = async {
        let mut stream = fixture.configured().await;
        start_associations(&mut stream).await;
        reply(&mut stream, SA).await;
    };
    let lost = exchange(harness.observe("profile-7"), lost_reply).await;
    assert_eq!(lost.reply(), Err("org.niti.error.ServiceUnavailable"));
    assert_eq!(lost.audit["result"], "ServiceUnavailable");
    lost.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    assert_no_lifecycle(harness.api.as_ref()).await;

    let socket = fixture.dir.path().join("run/charon.vici");
    let previous_socket = fixture.dir.path().join("run/charon.vici.previous");
    std::fs::rename(&socket, &previous_socket).unwrap();
    let replacement = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    replacement.set_nonblocking(true).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let previous_listener = std::mem::replace(&mut fixture.listener, replacement);
    drop(previous_listener);
    std::fs::remove_file(&previous_socket).unwrap();

    let foreign_local = changed(SA, b"10.0.0.0/24", b"10.9.0.0/24");
    let foreign = changed(&foreign_local, b"10.0.1.0/24", b"10.9.1.0/24");
    let reused = exchange(
        harness.observe("profile-7"),
        fixture.serve(Some(&foreign), CONFIG),
    )
    .await;
    assert_eq!(reused.reply(), Err("org.niti.error.Failed"));
    assert_eq!(reused.audit["result"], "Failed");
    reused.assert_sanitized(FORBIDDEN);
    reused.assert_sanitized(&["10.9.0.0/24", "10.9.1.0/24"]);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    assert_no_lifecycle(harness.api.as_ref()).await;

    let fresh = exchange(
        harness.observe("profile-7"),
        fixture.serve(Some(SA), CONFIG),
    )
    .await;
    assert_eq!(fresh.reply(), Ok("Installed"));
    assert_eq!(fresh.audit["result"], "Observed");
    fresh.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    assert_no_lifecycle(harness.api.as_ref()).await;

    let rekey = changed(
        &changed(
            &changed(SA, b"\x017\x03", b"\x018\x03"),
            b"lane-9",
            b"lane-8",
        ),
        b"\x019\x03",
        b"\x018\x03",
    );
    let overlap = async {
        let mut stream = fixture.configured().await;
        start_associations(&mut stream).await;
        reply(&mut stream, SA).await;
        reply(&mut stream, &rekey).await;
    };
    let overlap = exchange(harness.observe("profile-7"), overlap).await;
    assert_eq!(overlap.reply(), Err("org.niti.error.Failed"));
    assert_eq!(overlap.audit["result"], "Failed");
    overlap.assert_sanitized(FORBIDDEN);
    assert!(harness.execute_calls.lock().unwrap().is_empty());
    assert_no_lifecycle(harness.api.as_ref()).await;
    fixture.untouched();
}
