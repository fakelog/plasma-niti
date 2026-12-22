use super::{create_test_daemon, private_bus::{NoAgent, PrivateBus}};
use niti_core::{providers::{Capabilities, LinkCapabilities, Manifest}, ApiError};
use niti_daemon::{
    api::Dictionary, authorization::Authorizer, connection::ConnectionApi,
    events::EventPublisher, OBJECT_PATH,
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use futures::{Stream, StreamExt};
use zbus::{connection::Builder, object_server::SignalEmitter, Proxy};

type Rows = HashMap<String, Dictionary>;

fn strings(dict: &Dictionary, key: &str) -> Vec<String> {
    dict[key].clone().try_into().unwrap()
}

fn rows(dict: &Dictionary, key: &str) -> Rows {
    assert_eq!(dict[key].value_signature().to_string(), "a{sa{sv}}");
    dict[key].clone().try_into().unwrap()
}

async fn snapshot(proxy: &Proxy<'_>) -> Rows {
    let caps: Dictionary = proxy.call("GetCapabilities", &()).await.unwrap();
    assert_eq!(caps["vpn_observation"].value_signature().to_string(), "b");
    assert!(bool::try_from(caps["vpn_observation"].clone()).unwrap());
    for key in ["declared", "implemented"] {
        let m1: Dictionary = caps[key].clone().try_into().unwrap();
        assert_eq!(strings(&m1, "links"), ["vpn-profile"]);
        assert_eq!(strings(&m1, "profiles"), ["connect", "disconnect", "save", "delete", "list", "get"]);
        assert_eq!(strings(&m1, "lifecycle"), [
            "Validating", "PreparingCredentials", "StartingProvider", "Connecting",
            "ApplyingNetworkPolicy", "Connected", "Disconnected",
        ]);
    }
    rows(&caps, "providers")
}

fn link(ops: &[&str], states: &[&str]) -> LinkCapabilities {
    LinkCapabilities {
        operations: ops.iter().map(|s| s.to_string()).collect(),
        lifecycle: states.iter().map(|s| s.to_string()).collect(),
    }
}

fn manifest(id: &str) -> Manifest {
    Manifest {
        id: id.into(),
        identity: "fixture".into(),
        contract: "org.niti.provider.v1".into(),
        minors: [0, 2].into(),
        declared: [
            ("wlan".into(), link(&["renew", "connect"], &["Connected", "Connecting"])),
            ("ether".into(), link(&["renew"], &[])),
        ].into(),
        routes: [
            ("wlan".into(), link(&["connect"], &["Connecting"])),
            ("ether".into(), link(&["renew"], &[])),
        ].into(),
    }
}

fn check_unavailable(row: &Dictionary) {
    assert_eq!(zbus::Str::try_from(row["provider_contract"].clone()).unwrap().as_str(), "org.niti.provider.v1");
    assert_eq!(u32::try_from(row["minor"].clone()).unwrap(), 0);
    assert!(!bool::try_from(row["available"].clone()).unwrap());
    assert!(rows(row, "implemented").is_empty());
    let declared = rows(row, "declared");
    assert_eq!(strings(&declared["wlan"], "operations"), ["connect", "renew"]);
    assert_eq!(strings(&declared["wlan"], "lifecycle"), ["Connected", "Connecting"]);
}

fn check_removed(body: &Dictionary) {
    assert!(!bool::try_from(body["available"].clone()).unwrap());
    assert!(rows(body, "declared").is_empty());
    assert!(rows(body, "implemented").is_empty());
}

// The next distinct signal fences earlier rejected or unchanged updates.
async fn expect_capabilities_event(
    events: &mut (impl Stream<Item = zbus::Message> + Unpin),
    proxy: &Proxy<'_>,
    provider_id: &str,
    change: &str,
) {
    let body = next_event(events, provider_id, change).await;
    let current = snapshot(proxy).await;
    if change == "removed" {
        assert!(!current.contains_key(provider_id));
        check_removed(&body);
    } else {
        check_payload(&body, &current[provider_id]);
    }
}

async fn next_event(
    events: &mut (impl Stream<Item = zbus::Message> + Unpin),
    provider_id: &str,
    change: &str,
) -> Dictionary {
    let signal = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("missing CapabilitiesChanged")
        .expect("signal stream closed");
    assert_eq!(signal.header().member().unwrap().as_str(), "CapabilitiesChanged");
    assert_eq!(signal.header().interface().unwrap().as_str(), "org.niti.v1.Connection");
    let body: Dictionary = signal.body().deserialize().unwrap();
    assert_eq!(zbus::Str::try_from(body["provider_id"].clone()).unwrap().as_str(), provider_id);
    assert_eq!(zbus::Str::try_from(body["change"].clone()).unwrap().as_str(), change);
    body
}

async fn expect_health_lost(
    events: &mut (impl Stream<Item = zbus::Message> + Unpin),
    provider_id: &str,
) {
    let signal = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("missing ProviderHealthLost")
        .expect("signal stream closed");
    assert_eq!(signal.header().member().unwrap().as_str(), "ProviderHealthLost");
    assert_eq!(signal.header().interface().unwrap().as_str(), "org.niti.v1.Connection");
    assert_eq!(signal.body().signature().to_string(), "s");
    let id: String = signal.body().deserialize().unwrap();
    assert_eq!(id, provider_id);
}

fn check_payload(body: &Dictionary, row: &Dictionary) {
    assert_eq!(body["available"], row["available"]);
    for key in ["declared", "implemented"] {
        assert_eq!(rows(body, key), rows(row, key));
    }
}

#[tokio::test]
async fn provider_snapshot_never_combines_routes_or_revives_stale_capabilities() {
    let (api, _dir) = create_test_daemon().await;
    let profile = super::make_test_profile("legacy", "Legacy");
    api.state().save_profile(&profile, &super::OperationId::new()).await.unwrap();
    api.state().start_connect("legacy", &profile.id, &super::OperationId::new()).await.unwrap();
    let bus = PrivateBus::start();
    let address = bus.address();
    let daemon = Builder::address(address.as_str()).build().await.unwrap();
    let emitter = SignalEmitter::new(&daemon, OBJECT_PATH).unwrap();
    let publisher = Arc::new(EventPublisher::new(api.clone(), emitter));
    publisher.initialize().await.unwrap();
    let connection = ConnectionApi {
        api: api.clone(),
        agent: Arc::new(NoAgent),
        authorizer: Authorizer::mock(false),
        milestone: "M1".into(),
        publisher,
        cancellation_registry: Default::default(),
    };
    daemon.object_server().at(OBJECT_PATH, connection).await.unwrap();
    daemon.request_name("org.niti.v1").await.unwrap();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let proxy = Proxy::new(&client, "org.niti.v1", OBJECT_PATH, "org.niti.v1.Connection").await.unwrap();
    let mut events = proxy.receive_all_signals().await.unwrap();
    let registry = api.providers();
    assert!(snapshot(&proxy).await.is_empty());
    for bad in [
        Manifest { contract: "org.niti.provider.v2".into(), ..manifest("a") },
        Manifest { minors: [1].into(), ..manifest("a") },
    ] {
        assert_eq!(registry.register(bad), Err(ApiError::InvalidArg));
        assert!(snapshot(&proxy).await.is_empty());
    }
    registry.register(manifest("a")).unwrap();
    let initial = snapshot(&proxy).await;
    check_unavailable(&initial["a"]);
    expect_capabilities_event(&mut events, &proxy, "a", "registered").await;
    assert_eq!(registry.register(manifest("a")), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, initial);
    assert_eq!(registry.bind("a", "impostor").unwrap_err(), ApiError::AuthRequired);
    assert_eq!(snapshot(&proxy).await, initial);
    let first = registry.bind("a", "fixture").unwrap();
    assert_eq!(snapshot(&proxy).await, initial);
    let full = manifest("a").declared;
    assert_eq!(registry.update(&first, 1, 1, full.clone()), Err(ApiError::InvalidArg));
    assert_eq!(snapshot(&proxy).await, initial);
    registry.update(&first, 0, 1, full.clone()).unwrap();
    let ready = snapshot(&proxy).await;
    assert!(bool::try_from(ready["a"]["available"].clone()).unwrap());
    let implemented = rows(&ready["a"], "implemented");
    assert_eq!(strings(&implemented["wlan"], "operations"), ["connect"]);
    assert_eq!(strings(&implemented["wlan"], "lifecycle"), ["Connecting"]);
    assert_eq!(strings(&implemented["ether"], "operations"), ["renew"]);
    expect_capabilities_event(&mut events, &proxy, "a", "updated").await;
    let invalid = [("ether".into(), link(&["connect"], &[]))].into();
    assert_eq!(registry.update(&first, 0, 2, invalid), Err(ApiError::InvalidArg));
    assert_eq!(snapshot(&proxy).await, ready);

    registry.register(manifest("b")).unwrap();
    let registered = snapshot(&proxy).await;
    check_unavailable(&registered["b"]);
    expect_capabilities_event(&mut events, &proxy, "b", "registered").await;
    let other = registry.bind("b", "fixture").unwrap();
    assert_eq!(snapshot(&proxy).await, registered);
    registry.update(&other, 0, 1, [("ether".into(), link(&["renew"], &[]))].into()).unwrap();
    let both = snapshot(&proxy).await;
    assert_eq!(both["a"], ready["a"]);
    assert!(bool::try_from(both["b"]["available"].clone()).unwrap());
    let b = rows(&both["b"], "implemented");
    assert_eq!(b.len(), 1);
    assert_eq!(strings(&b["ether"], "operations"), ["renew"]);
    assert!(strings(&b["ether"], "lifecycle").is_empty());
    expect_capabilities_event(&mut events, &proxy, "b", "updated").await;
    registry.update(&first, 0, 2, Capabilities::new()).unwrap();
    let revoked = snapshot(&proxy).await;
    assert!(rows(&revoked["a"], "implemented").is_empty());
    assert_eq!(revoked["b"], both["b"]);
    expect_capabilities_event(&mut events, &proxy, "a", "updated").await;
    registry.update(&first, 0, 4, Capabilities::new()).unwrap();
    assert_eq!(snapshot(&proxy).await, revoked);
    assert_eq!(registry.update(&first, 0, 3, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, revoked);
    assert_eq!(registry.update(&first, 0, 4, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, revoked);
    registry.lost(&first).unwrap();
    let lost = snapshot(&proxy).await;
    check_unavailable(&lost["a"]);
    expect_capabilities_event(&mut events, &proxy, "a", "updated").await;
    expect_health_lost(&mut events, "a").await;
    assert_eq!(registry.lost(&first), Err(ApiError::Conflict));
    let unready = registry.bind("a", "fixture").unwrap();
    registry.lost(&unready).unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    let next = registry.bind("a", "fixture").unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    assert_eq!(registry.update(&next, 0, 1, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, lost);
    assert_eq!(registry.update(&first, 0, 6, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, lost);
    registry.update(&next, 0, 5, full.clone()).unwrap();
    assert_eq!(snapshot(&proxy).await, both);
    expect_capabilities_event(&mut events, &proxy, "a", "updated").await;
    assert_eq!(registry.lost(&first), Err(ApiError::Conflict));
    registry.lost(&next).unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    expect_capabilities_event(&mut events, &proxy, "a", "updated").await;
    expect_health_lost(&mut events, "a").await;
    assert_eq!(registry.lost(&next), Err(ApiError::Conflict));
    registry.remove("a").unwrap();
    let remaining = snapshot(&proxy).await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining["b"], both["b"]);
    expect_capabilities_event(&mut events, &proxy, "a", "removed").await;
    assert_eq!(registry.remove("a"), Err(ApiError::NotFound));
    assert_eq!(snapshot(&proxy).await, remaining);
    assert_eq!(registry.update(&next, 0, 6, full.clone()), Err(ApiError::NotFound));
    assert_eq!(snapshot(&proxy).await, remaining);
    registry.register(manifest("a")).unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    expect_capabilities_event(&mut events, &proxy, "a", "registered").await;
    let fresh = registry.bind("a", "fixture").unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    assert_eq!(registry.update(&next, 0, 6, full.clone()), Err(ApiError::Conflict));
    assert_eq!(registry.lost(&next), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, lost);
    check_unavailable(&snapshot(&proxy).await["a"]);
    registry.update(&fresh, 0, 1, full).unwrap();
    assert_eq!(snapshot(&proxy).await, both);
    expect_capabilities_event(&mut events, &proxy, "a", "updated").await;
    registry.update(&fresh, 0, 2, manifest("a").routes).unwrap();
    assert_eq!(snapshot(&proxy).await, both);
    registry.lost(&fresh).unwrap();
    registry.remove("a").unwrap();
    registry.register(manifest("a")).unwrap();
    let replacement = registry.bind("a", "fixture").unwrap();
    registry.update(&replacement, 0, 1, manifest("a").declared).unwrap();
    assert_eq!(registry.lost(&fresh), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, both);
    let loss = next_event(&mut events, "a", "updated").await;
    check_payload(&loss, &lost["a"]);
    expect_health_lost(&mut events, "a").await;
    let removed = next_event(&mut events, "a", "removed").await;
    check_removed(&removed);
    let registration = next_event(&mut events, "a", "registered").await;
    check_payload(&registration, &initial["a"]);
    expect_capabilities_event(&mut events, &proxy, "a", "updated").await;
    registry.remove("a").unwrap();
    expect_capabilities_event(&mut events, &proxy, "a", "removed").await;
    assert_eq!(registry.lost(&fresh), Err(ApiError::NotFound));
    registry.remove("b").unwrap();
    let without_b = snapshot(&proxy).await;
    assert!(without_b.is_empty());
    expect_capabilities_event(&mut events, &proxy, "b", "removed").await;
    registry.register(manifest("c")).unwrap();
    assert_eq!(snapshot(&proxy).await.len(), 1);
    expect_capabilities_event(&mut events, &proxy, "c", "registered").await;
    registry.remove("c").unwrap();
    expect_capabilities_event(&mut events, &proxy, "c", "removed").await;
}
