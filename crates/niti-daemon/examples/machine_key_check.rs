use futures::StreamExt;
use niti_core::{AgentClient, ApiError, CredentialId, DaemonApi, OperationId, Profile, ProfileId, StateManager};
use niti_daemon::{
    api::Dictionary, authorization::Authorizer, sfera::{sign, Error, Scheme},
    OBJECT_PATH, WELL_KNOWN_NAME,
};
use serde_json::{json, Value};
use std::{env, os::unix::fs::FileTypeExt, path::PathBuf, sync::Arc};
use zbus::{connection::Builder, Connection, Proxy};

struct FixtureAgent {
    bus: Connection,
    api: Arc<DaemonApi>,
    scheme: Scheme,
}

#[async_trait::async_trait]
impl AgentClient for FixtureAgent {
    async fn execute(&self, group: &str, action: &str, payload: Value) -> niti_core::Result<Value> {
        assert_eq!(group, "vpn");
        let id = ProfileId::new(payload["id"].as_str().unwrap().to_owned()).unwrap();
        assert!(payload == json!({"id": id.as_str()}));
        match action {
            "connect" => {
                let profile = self.api.get_profile(&id).await?;
                let challenge = OperationId::new();
                match sign(&self.bus, &profile.cert_id, self.scheme, challenge.as_str().as_bytes()).await {
                    Ok(_) => Ok(json!({"initiated": true})),
                    Err(Error::NotFound) => Err(ApiError::NotFound),
                    Err(_) => panic!("unexpected machine authentication failure"),
                }
            }
            "disconnect" => Ok(json!({"terminated": true})),
            _ => panic!("unexpected agent operation"),
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let root = PathBuf::from(env::var_os("SFERA_MACHINE_TEST_DIR").unwrap());
    assert!(root.starts_with("/tmp") && root.canonicalize().unwrap() == root);
    let socket = root.join("bus");
    assert!(socket.symlink_metadata().unwrap().file_type().is_socket());
    let address = format!("unix:path={}", socket.display());
    assert_eq!(env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap(), address);
    let conn = Builder::address(address.as_str()).name(niti_daemon::WELL_KNOWN_NAME)
        .build().await.unwrap();
    let id = CredentialId::new(env::args().nth(1).unwrap()).unwrap();
    let scheme = match env::args().nth(2).as_deref() {
        Some("rsa") => Scheme::RsaPkcs1Sha256,
        Some("ec") => Scheme::EcdsaSha256,
        _ => panic!("expected rsa or ec"),
    };
    let dir = tempfile::tempdir_in(&root).unwrap();
    let state = Arc::new(StateManager::new(Some(dir.path().to_str().unwrap().to_owned())).await.unwrap());
    let api = Arc::new(DaemonApi::new(state));
    let agent = Arc::new(FixtureAgent { bus: conn.clone(), api: api.clone(), scheme });
    niti_daemon::register_interfaces(
        conn.clone(), api.clone(), agent, Authorizer::mock(true), "M4".into(), None,
    ).await.unwrap();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let profiles = Proxy::new(&client, WELL_KNOWN_NAME, OBJECT_PATH, "org.niti.v1.Profile").await.unwrap();
    let links = Proxy::new(&client, WELL_KNOWN_NAME, OBJECT_PATH, "org.niti.v1.Connection").await.unwrap();
    let mut events = links.receive_signal("ConnectionStateChanged").await.unwrap();
    let missing = format!("sha256:{}", "0".repeat(64));
    for (name, auth, reference) in [
        ("absent", "cert", missing.as_str()),
        ("certificate", "cert", id.as_str()),
        ("eap", "eap-tls", id.as_str()),
    ] {
        let original = niti_helper::profile::Profile::from_value(&json!({
            "id": name, "name": name, "auth": auth,
            "gateway": "vpn.invalid", "server_id": "vpn.invalid",
            "local_id": "client.invalid",
            "eap_id": if auth == "eap-tls" { "client.invalid" } else { "" },
            "cert_id": reference, "ca_id": format!("sha256:{}", "a".repeat(64)),
        })).unwrap();
        original.validate().unwrap();
        let saved = original.render();
        let restored = niti_helper::profile::Profile::from_config(name, &saved).unwrap();
        restored.validate().unwrap();
        assert_eq!(restored.summary(), original.summary());
        let profile: Profile = serde_json::from_value(restored.summary()).unwrap();
        let mut changed = profile.clone();
        changed.gateway = "changed.invalid".into();
        api.save_profile(changed.clone(), None).await.unwrap();
        assert_eq!(api.get_profile(&profile.id).await.unwrap(), changed);
        api.save_profile(profile.clone(), None).await.unwrap();
        assert_eq!(api.get_profile(&profile.id).await.unwrap(), profile);
        let operation = OperationId::new();
        profiles.call_method("ConnectProfile", &(name, operation.as_str())).await.unwrap();
        loop {
            let message = events.next().await.unwrap();
            let event: Dictionary = message.body().deserialize().unwrap();
            let text = |field: &str| event[field].downcast_ref::<&str>().unwrap();
            assert_eq!(text("operation_id"), operation.as_str());
            assert_eq!(text("profile_id"), name);
            match text("state") {
                "Connected" => {
                    assert_ne!(name, "absent");
                    break;
                }
                "Disconnected" => {
                    assert_eq!(name, "absent");
                    assert_eq!(text("reason"), "failed");
                    break;
                }
                _ => {}
            }
        }
    }
}
