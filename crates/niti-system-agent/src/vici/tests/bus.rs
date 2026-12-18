use std::sync::{Arc, Mutex};

use niti_core::{DaemonApi, StateManager, SystemAgentBusProxy, SystemAgentClient};
use niti_daemon::authorization::Authorizer;
use niti_daemon::events::EventPublisher;
use niti_daemon::profile::ProfileApi;
use serde_json::{json, Value};
use zbus::{connection::Builder, object_server::SignalEmitter, Connection};

use super::{exchange, Fixture, CONFIG, SA};
use crate::{test_bus::PrivateBus, SystemAgentService};

async fn connect(bus: &PrivateBus) -> Connection {
    Builder::address(bus.address().as_str())
        .build()
        .await
        .unwrap()
}

async fn observe(
    fixture: &Fixture,
    authorized: bool,
    daemon_uid: u32,
) -> (Result<String, String>, Value) {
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
    let proxy = SystemAgentBusProxy::new(&daemon).await.unwrap();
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
        api,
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
    let result = caller
        .call_method(
            Some(niti_daemon::WELL_KNOWN_NAME),
            niti_daemon::OBJECT_PATH,
            Some("org.niti.v1.Profile"),
            "ObserveVpn",
            &("profile-7",),
        )
        .await;
    let result = match result {
        Ok(msg) => Ok(msg.body().deserialize::<String>().unwrap()),
        Err(zbus::Error::MethodError(name, ..)) => Err(name.as_str().to_owned()),
        Err(_) => panic!("unexpected transport error"),
    };
    let records = records.lock().unwrap();
    assert_eq!(records.len(), 1);
    let record = records[0].clone();
    assert_eq!(record["action"], "org.niti.v1.profile.observe");
    assert_eq!(record["uid"], json!(fixture.uid));
    assert_eq!(record["sender"], caller.unique_name().unwrap().as_str());
    (result, record)
}

#[tokio::test]
async fn daemon_returns_only_normalized_state_and_audits_the_reference() {
    let fixture = Fixture::new();
    let (reply, record) = exchange(
        observe(&fixture, true, fixture.uid),
        fixture.serve(Some(SA), CONFIG),
    )
    .await;
    assert_eq!(reply, Ok("Installed".to_owned()));
    assert_eq!(record["object_id"], "profile-7");
    assert_eq!(record["result"], "Observed");
    for value in ["gate", "lane", "charon", "ESTABLISHED"] {
        assert!(!record.to_string().contains(value));
    }
}

#[tokio::test]
async fn operation_daemon_and_profile_authorization_are_independent() {
    let fixture = Fixture::new();
    let (reply, record) = observe(&fixture, false, fixture.uid).await;
    assert_eq!(reply, Err("org.niti.error.AuthRequired".to_owned()));
    assert_eq!(record["result"], "Denied");
    let (reply, _) = observe(&fixture, true, fixture.uid ^ 1).await;
    assert_eq!(reply, Err("org.niti.error.AuthRequired".to_owned()));
    let mut record = fixture.record();
    record["observer_uid"] = json!(fixture.uid ^ 1);
    fixture.policy(json!([record]));
    let (reply, _) = observe(&fixture, true, fixture.uid).await;
    assert_eq!(reply, Err("org.niti.error.AuthRequired".to_owned()));
    fixture.untouched();
}
