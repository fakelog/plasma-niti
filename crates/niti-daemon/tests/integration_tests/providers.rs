use super::{create_test_daemon, private_bus::{NoAgent, PrivateBus}};
use niti_core::{providers::{Capabilities, LinkCapabilities, Manifest}, ApiError};
use niti_daemon::{
    api::Dictionary, authorization::Authorizer, connection::ConnectionApi,
    events::EventPublisher, OBJECT_PATH,
};
use std::{collections::HashMap, sync::Arc};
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
    let connection = ConnectionApi {
        api: api.clone(),
        agent: Arc::new(NoAgent),
        authorizer: Authorizer::mock(false),
        milestone: "M1".into(),
        publisher: Arc::new(EventPublisher::new(api.clone(), emitter)),
        cancellation_registry: Default::default(),
    };
    daemon.object_server().at(OBJECT_PATH, connection).await.unwrap();
    daemon.request_name("org.niti.v1").await.unwrap();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let proxy = Proxy::new(&client, "org.niti.v1", OBJECT_PATH, "org.niti.v1.Connection").await.unwrap();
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
    let invalid = [("ether".into(), link(&["connect"], &[]))].into();
    assert_eq!(registry.update(&first, 0, 2, invalid), Err(ApiError::InvalidArg));
    assert_eq!(snapshot(&proxy).await, ready);

    registry.register(manifest("b")).unwrap();
    let registered = snapshot(&proxy).await;
    check_unavailable(&registered["b"]);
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
    registry.update(&first, 0, 2, Capabilities::new()).unwrap();
    let revoked = snapshot(&proxy).await;
    assert!(rows(&revoked["a"], "implemented").is_empty());
    assert_eq!(revoked["b"], both["b"]);
    registry.update(&first, 0, 4, Capabilities::new()).unwrap();
    assert_eq!(snapshot(&proxy).await, revoked);
    assert_eq!(registry.update(&first, 0, 3, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, revoked);
    assert_eq!(registry.update(&first, 0, 4, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, revoked);
    registry.lost(&first).unwrap();
    let lost = snapshot(&proxy).await;
    check_unavailable(&lost["a"]);
    let next = registry.bind("a", "fixture").unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    assert_eq!(registry.update(&next, 0, 1, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, lost);
    assert_eq!(registry.update(&first, 0, 6, full.clone()), Err(ApiError::Conflict));
    assert_eq!(snapshot(&proxy).await, lost);
    registry.update(&next, 0, 5, full.clone()).unwrap();
    assert_eq!(snapshot(&proxy).await, both);
    registry.lost(&next).unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    registry.remove("a").unwrap();
    let remaining = snapshot(&proxy).await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining["b"], both["b"]);
    assert_eq!(registry.remove("a"), Err(ApiError::NotFound));
    assert_eq!(snapshot(&proxy).await, remaining);
    assert_eq!(registry.update(&next, 0, 6, full.clone()), Err(ApiError::NotFound));
    assert_eq!(snapshot(&proxy).await, remaining);
    registry.register(manifest("a")).unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    let fresh = registry.bind("a", "fixture").unwrap();
    assert_eq!(snapshot(&proxy).await, lost);
    assert_eq!(registry.update(&next, 0, 6, full.clone()), Err(ApiError::Conflict));
    check_unavailable(&snapshot(&proxy).await["a"]);
    registry.update(&fresh, 0, 1, full).unwrap();
    assert_eq!(snapshot(&proxy).await, both);
}
