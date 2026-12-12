use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::Arc,
};

use niti_core::{
    trust_store::{OBJECT_PATH as STORE_PATH, SERVICE as STORE_NAME, TrustCandidateRow},
    AgentClient,
};
use niti_daemon::{api::Dictionary, authorization::Authorizer, other::CredentialApi};
use zbus::{connection::Builder, interface, Connection, Proxy};

const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";

struct PrivateBus {
    child: Child,
    dir: tempfile::TempDir,
}

impl PrivateBus {
    fn start() -> Self {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let config = dir.path().join("bus.conf");
        fs::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>unix:path={}/bus</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\">\
                 <allow user=\"*\"/><allow own=\"*\"/><allow send_destination=\"*\"/>\
                 <allow receive_sender=\"*\"/></policy></busconfig>",
                dir.path().display()
            ),
        )
        .unwrap();

        let absent = format!("unix:path={}/absent", dir.path().display());
        let child = Command::new("dbus-daemon")
            .arg("--config-file")
            .arg(config)
            .args(["--nofork", "--print-address"])
            .env_clear()
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .env("DBUS_SYSTEM_BUS_ADDRESS", &absent)
            .env("DBUS_SESSION_BUS_ADDRESS", &absent)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut bus = Self { child, dir };
        let mut address = String::new();
        BufReader::new(bus.child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        assert!(address.starts_with(&bus.address()));
        bus
    }

    fn address(&self) -> String {
        format!("unix:path={}/bus", self.dir.path().display())
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct NoAgent;

#[async_trait::async_trait]
impl AgentClient for NoAgent {
    async fn execute(&self, _: &str, _: &str, _: serde_json::Value) -> niti_core::Result<serde_json::Value> {
        panic!("managed trust may not consult the legacy agent");
    }
}

struct StoreDouble;

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.error")]
enum BackendError {
    ServiceUnavailable(String),
}

#[interface(name = "org.niti.TrustStore1")]
impl StoreDouble {
    fn list_managed_trust_candidates(&self) -> Vec<TrustCandidateRow> {
        vec![(ID.into(), "Fixture CA".into(), "Fixture Issuer".into(), false, true)]
    }
}

struct UnavailableStoreDouble;

#[interface(name = "org.niti.TrustStore1")]
impl UnavailableStoreDouble {
    fn list_managed_trust_candidates(&self) -> Result<Vec<TrustCandidateRow>, BackendError> {
        Err(BackendError::ServiceUnavailable("fixture detail".into()))
    }
}

struct BadStoreDouble;

#[interface(name = "org.niti.TrustStore1")]
impl BadStoreDouble {
    fn list_managed_trust_candidates(&self) -> String {
        "invalid reply type".into()
    }
}

async fn connect(address: &str) -> Connection {
    Builder::address(address).build().await.unwrap()
}

#[tokio::test]
async fn exports_metadata_and_distinguishes_missing_from_invalid_provider() {
    let bus = PrivateBus::start();
    let address = bus.address();
    let daemon = connect(&address).await;
    daemon
        .object_server()
        .at(
            "/org/niti/v1",
            CredentialApi {
                agent: Arc::new(NoAgent),
                authorizer: Authorizer::mock(false),
            },
        )
        .await
        .unwrap();
    daemon.request_name("org.niti.v1").await.unwrap();
    let client = connect(&address).await;
    let proxy = Proxy::new(&client, "org.niti.v1", "/org/niti/v1", "org.niti.v1.Credential")
        .await
        .unwrap();
    let absent = proxy
        .call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &())
        .await
        .unwrap_err();
    assert!(matches!(
        absent,
        zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.ServiceUnavailable"
    ));

    let provider = connect(&address).await;
    provider.object_server().at(STORE_PATH, StoreDouble).await.unwrap();
    provider.request_name(STORE_NAME).await.unwrap();
    let rows: Vec<Dictionary> = proxy.call("ListManagedTrustCandidates", &()).await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.len(), 5);
    assert_eq!(row["credential_id"].downcast_ref::<&str>().unwrap(), ID);
    assert_eq!(row["subject"].downcast_ref::<&str>().unwrap(), "Fixture CA");
    assert_eq!(row["issuer"].downcast_ref::<&str>().unwrap(), "Fixture Issuer");
    assert!(!row["source_available"].downcast_ref::<bool>().unwrap());
    assert!(row["managed_anchor"].downcast_ref::<bool>().unwrap());

    provider.release_name(STORE_NAME).await.unwrap();
    let unavailable = connect(&address).await;
    unavailable
        .object_server()
        .at(STORE_PATH, UnavailableStoreDouble)
        .await
        .unwrap();
    unavailable.request_name(STORE_NAME).await.unwrap();
    let failed = proxy
        .call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &())
        .await
        .unwrap_err();
    assert!(matches!(
        failed,
        zbus::Error::MethodError(name, detail, _) if name.as_str() == "org.niti.error.ServiceUnavailable"
            && !detail.as_deref().unwrap_or_default().contains("fixture detail")
    ));
    unavailable.release_name(STORE_NAME).await.unwrap();
    let invalid = connect(&address).await;
    invalid.object_server().at(STORE_PATH, BadStoreDouble).await.unwrap();
    invalid.request_name(STORE_NAME).await.unwrap();
    let malformed = proxy
        .call::<_, _, Vec<Dictionary>>("ListManagedTrustCandidates", &())
        .await
        .unwrap_err();
    assert!(matches!(
        malformed,
        zbus::Error::MethodError(name, _, _) if name.as_str() == "org.niti.error.Failed"
    ));
}
