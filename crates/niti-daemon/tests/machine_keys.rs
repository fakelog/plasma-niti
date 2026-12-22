use niti_core::{
    ApiError, ConnectionState, CredentialId, OperationId, Profile, ProfileId, StateManager,
};
use niti_daemon::sfera::{lookup, sign, Error, Scheme};
use rusqlite::OptionalExtension;
use std::sync::{atomic::{AtomicUsize, Ordering}, Arc, Mutex};
use zbus::{connection::Builder, interface, Connection};

#[path = "common/private_bus.rs"]
mod private_bus;

const SERVICE: &str = "ru.medusa.sfera.MachineCertificates1";
const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
const ED25519_ID: &str = "sha256:f1f6c9d0583db1324a58ab673eaadee5e215392b6910a81b8290b2e895fc0b21";
const ED25519_DER_B64: &str = "MIIBKzCB3qADAgECAhRByyuPEBhasSIssAXaCwDg8u4b1zAFBgMrZXAwHDEaMBgGA1UEAwwRTml0aSBFZDI1NTE5IFRlc3QwHhcNMjYxMjE4MTUwODIzWhcNMzYxMjE1MTUwODIzWjAcMRowGAYDVQQDDBFOaXRpIEVkMjU1MTkgVGVzdDAqMAUGAytlcAMhAN2DNxQRhcnG2o+6keEbdGlG27EmFN2QlICDwa3DjohDozIwMDAdBgNVHQ4EFgQUKgHc/zOvb3N/1yq8jkh/RENXe0IwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQDnkVW+OjtsnhaG0P+xPtpCBChyyLimQKnlsj2aO5g+gS6X/wwbfLk5rkj/Mmr1CaFaiFMV3zC9MNDCWY5S07MM";

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "ru.medusa.sfera.Error")]
enum Refusal {
    Denied(String),
    NotBound(String),
    ProviderUnavailable(String),
    NotFound(String),
    StorageUnavailable(String),
    Failed(String),
}

struct Catalog;

#[interface(name = "ru.medusa.sfera.MachineCertificates1")]
impl Catalog {
    fn get_certificate(&self, id: &str) -> Vec<u8> {
        assert_eq!(id, ID);
        let pem = include_str!("../../../helper/tests/fixtures/ca.pem");
        let encoded: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
        niti_helper::cert::base64_decode(&encoded).unwrap()
    }
}

struct Keys {
    calls: usize,
}

#[interface(name = "ru.medusa.sfera.MachineKeys1")]
impl Keys {
    async fn get_binding(
        &mut self, id: &str, #[zbus(connection)] bus: &Connection,
    ) -> Result<Vec<String>, Refusal> {
        assert_eq!(id, ID);
        self.calls += 1;
        match self.calls {
            1 => Err(Refusal::Denied(String::new())),
            2 => Err(Refusal::NotBound(String::new())),
            5 => {
                bus.release_name(SERVICE).await.unwrap();
                bus.request_name(SERVICE).await.unwrap();
                Ok(vec!["rsa-pkcs1-sha256".into()])
            }
            _ => Ok(vec!["ecdsa-sha256".into(), "rsa-pkcs1-sha256".into()]),
        }
    }

    fn sign(&self, id: &str, scheme: &str, data: Vec<u8>) -> Result<Vec<u8>, Refusal> {
        assert_eq!((id, scheme, data.as_slice()), (ID, "rsa-pkcs1-sha256", b"challenge".as_slice()));
        match self.calls {
            3 => Err(Refusal::ProviderUnavailable(String::new())),
            4 => Ok(vec![0; 256]),
            _ => panic!("unexpected signing request"),
        }
    }
}

fn fixture_der(file: &str) -> Vec<u8> {
    let pem = std::fs::read_to_string(file).unwrap();
    let encoded: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
    niti_helper::cert::base64_decode(&encoded).unwrap()
}

struct LookupCatalog {
    calls: Arc<AtomicUsize>,
}

#[interface(name = "ru.medusa.sfera.MachineCertificates1")]
impl LookupCatalog {
    async fn get_certificate(
        &self, id: &str, #[zbus(connection)] bus: &Connection,
    ) -> Result<Vec<u8>, Refusal> {
        assert_eq!(id, ID);
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let ca = || {
            let pem = include_str!("../../../helper/tests/fixtures/ca.pem");
            let encoded: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
            niti_helper::cert::base64_decode(&encoded).unwrap()
        };
        match call {
            1 => Ok(ca()),
            2 => Err(Refusal::NotFound(String::new())),
            3 => Ok(ca()),
            4 => Err(Refusal::Denied(String::new())),
            5 => Err(Refusal::StorageUnavailable(String::new())),
            6 => Err(Refusal::Failed(String::new())),
            7 => {
                let pem = include_str!("../../../helper/tests/fixtures/client.pem");
                let encoded: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
                Ok(niti_helper::cert::base64_decode(&encoded).unwrap())
            }
            8 => Ok(vec![0; 32]),
            9 => {
                bus.release_name(SERVICE).await.unwrap();
                Ok(ca())
            }
            11 => {
                bus.release_name(SERVICE).await.unwrap();
                Err(Refusal::NotFound(String::new()))
            }
            13 => {
                assert!(bus.release_name(SERVICE).await.unwrap());
                bus.request_name(SERVICE).await.unwrap();
                Ok(ca())
            }
            _ => Ok(ca()),
        }
    }
}

struct SpyKeys {
    calls: Arc<AtomicUsize>,
}

#[interface(name = "ru.medusa.sfera.MachineKeys1")]
impl SpyKeys {
    fn get_binding(&self, id: &str) -> Result<Vec<String>, Refusal> {
        assert_eq!(id, ID);
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Refusal::Failed(String::new()))
    }

    fn sign(&self, id: &str, scheme: &str, data: Vec<u8>) -> Result<Vec<u8>, Refusal> {
        assert_eq!((id, scheme, data.as_slice()), (ID, "rsa-pkcs1-sha256", b"challenge".as_slice()));
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Refusal::Failed(String::new()))
    }
}

#[tokio::test]
async fn lookup_reads_current_der_without_key_calls() {
    let bus = private_bus::PrivateBus::start();
    let address = bus.address();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let id = CredentialId::new(ID.into()).unwrap();
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::ServiceUnavailable);
    let upper = CredentialId::new(format!("sha256:{}", ID[7..].to_ascii_uppercase())).unwrap();
    assert_eq!(lookup(&client, &upper).await.unwrap_err(), Error::InvalidInput);
    let expected = fixture_der(concat!(env!("CARGO_MANIFEST_DIR"), "/../../helper/tests/fixtures/ca.pem"));
    let server = Builder::address(address.as_str()).build().await.unwrap();
    let catalog_calls = Arc::new(AtomicUsize::new(0));
    let key_calls = Arc::new(AtomicUsize::new(0));
    server.object_server().at("/ru/medusa/sfera/MachineCertificates1", LookupCatalog {
        calls: catalog_calls.clone(),
    }).await.unwrap();
    server.object_server().at("/ru/medusa/sfera/MachineKeys1", SpyKeys {
        calls: key_calls.clone(),
    }).await.unwrap();
    server.request_name(SERVICE).await.unwrap();
    assert_eq!(lookup(&client, &id).await.unwrap(), expected);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::NotFound);
    assert_eq!(lookup(&client, &id).await.unwrap(), expected);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::Denied);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::StorageUnavailable);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::Failed);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::Failed);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::Failed);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::ServiceUnavailable);
    server.request_name(SERVICE).await.unwrap();
    assert_eq!(lookup(&client, &id).await.unwrap(), expected);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::ServiceUnavailable);
    server.request_name(SERVICE).await.unwrap();
    assert_eq!(lookup(&client, &id).await.unwrap(), expected);
    assert_eq!(lookup(&client, &id).await.unwrap_err(), Error::ServiceUnavailable);
    assert_eq!(lookup(&client, &id).await.unwrap(), expected);
    assert_eq!(catalog_calls.load(Ordering::SeqCst), 14);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn lookup_accepts_ed25519_der_without_key_operations() {
    let expected = niti_helper::cert::base64_decode(ED25519_DER_B64).unwrap();
    let bus = private_bus::PrivateBus::start();
    let address = bus.address();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let id = CredentialId::new(ED25519_ID.into()).unwrap();
    let server = Builder::address(address.as_str()).build().await.unwrap();
    let key_calls = Arc::new(AtomicUsize::new(0));
    server.object_server().at("/ru/medusa/sfera/MachineCertificates1", Ed25519Catalog).await.unwrap();
    server.object_server().at("/ru/medusa/sfera/MachineKeys1", SpyKeys {
        calls: key_calls.clone(),
    }).await.unwrap();
    server.request_name(SERVICE).await.unwrap();
    assert_eq!(lookup(&client, &id).await.unwrap(), expected);
    assert_eq!(sign(&client, &id, Scheme::RsaPkcs1Sha256, b"challenge").await.unwrap_err(), Error::Failed);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);
}

struct Ed25519Catalog;

#[interface(name = "ru.medusa.sfera.MachineCertificates1")]
impl Ed25519Catalog {
    fn get_certificate(&self, id: &str) -> Result<Vec<u8>, Refusal> {
        assert_eq!(id, ED25519_ID);
        Ok(niti_helper::cert::base64_decode(ED25519_DER_B64).unwrap())
    }
}

#[tokio::test]
async fn refuses_failed_binding_forgery_and_reacquired_owner() {
    let bus = private_bus::PrivateBus::start();
    let address = bus.address();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let id = CredentialId::new(ID.into()).unwrap();
    let attempt = || sign(&client, &id, Scheme::RsaPkcs1Sha256, b"challenge");
    assert_eq!(attempt().await.unwrap_err(), Error::ServiceUnavailable);
    let server = Builder::address(address.as_str()).build().await.unwrap();
    server.object_server().at("/ru/medusa/sfera/MachineCertificates1", Catalog).await.unwrap();
    server.object_server().at("/ru/medusa/sfera/MachineKeys1", Keys { calls: 0 }).await.unwrap();
    server.request_name(SERVICE).await.unwrap();
    for error in [Error::Denied, Error::NotBound, Error::ProviderUnavailable, Error::Failed,
                  Error::ServiceUnavailable] {
        assert_eq!(attempt().await.unwrap_err(), error);
    }
}

struct ControlledCatalog {
    calls: Arc<AtomicUsize>,
    der: Arc<Mutex<Vec<u8>>>,
}

#[interface(name = "ru.medusa.sfera.MachineCertificates1")]
impl ControlledCatalog {
    fn get_certificate(&self, id: &str) -> Vec<u8> {
        assert_eq!(id, ID);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.der.lock().unwrap().clone()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AdmissionRefusal {
    Policy,
    Sfera(Error),
    Api(ApiError),
}

struct MachineCatalogPolicy {
    profile_id: ProfileId,
    cert_id: CredentialId,
}

impl MachineCatalogPolicy {
    async fn pin(manager: &StateManager, profile_id: &ProfileId) -> niti_core::Result<Self> {
        let profile = manager.get_profile(profile_id).await?;
        Ok(Self {
            profile_id: profile.id,
            cert_id: profile.cert_id,
        })
    }

    async fn admit(
        &self,
        manager: &StateManager,
        connection: &Connection,
        link: &str,
        operation: &OperationId,
    ) -> std::result::Result<niti_core::ConnectResult, AdmissionRefusal> {
        if manager
            .operation_record(operation)
            .await
            .map_err(AdmissionRefusal::Api)?
            .is_some()
        {
            return manager
                .start_vpn_connect(link, &self.profile_id, operation, None)
                .await
                .map_err(AdmissionRefusal::Api);
        }
        let profile = manager
            .get_profile(&self.profile_id)
            .await
            .map_err(AdmissionRefusal::Api)?;
        if profile.id != self.profile_id || profile.cert_id != self.cert_id {
            return Err(AdmissionRefusal::Policy);
        }
        lookup(connection, &self.cert_id)
            .await
            .map_err(AdmissionRefusal::Sfera)?;
        manager
            .start_vpn_connect_checked(link, &profile, operation, None)
            .await
            .map_err(AdmissionRefusal::Api)
    }
}

fn stored_profile() -> Profile {
    Profile {
        id: ProfileId::new("machine-vpn".into()).unwrap(),
        name: "machine-vpn".into(),
        enabled: true,
        gateway: "vpn.example.com".into(),
        server_id: "vpn.example.com".into(),
        auth: "cert".into(),
        local_id: "machine".into(),
        cert_id: CredentialId::new(ID.into()).unwrap(),
        ca_id: CredentialId::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        eap_id: String::new(),
        proposals_ike: "aes256-sha256-modp2048".into(),
        proposals_esp: "aes256-sha256".into(),
        mode: "full".into(),
        remote_ts: vec![],
        dns: vec![],
        dpd_delay: "30s".into(),
        always_on: false,
    }
}

async fn isolated_state(profile: &Profile) -> (StateManager, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let manager = StateManager::new_with_vpn_domains(
        dir.path().to_str().unwrap().to_owned(),
        &[(profile.id.as_str(), "fixture-vpn-domain")],
    )
    .await
    .unwrap();
    manager
        .save_profile(profile, &OperationId::from_string("save-machine-profile".into()))
        .await
        .unwrap();
    (manager, dir)
}

fn certificate_fixture(file: &str) -> Vec<u8> {
    fixture_der(&format!(
        "{}/../../helper/tests/fixtures/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))
}

fn claim_owner(
    dir: &tempfile::TempDir,
    operation: &OperationId,
) -> Option<(String, String, String, String)> {
    let conn = rusqlite::Connection::open_with_flags(
        dir.path().join("state.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    conn.query_row(
        "SELECT domain, owner_operation_id, owner_link_name, owner_profile_id
         FROM vpn_domain_claims WHERE owner_operation_id = ?1",
        [operation.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .optional()
    .unwrap()
}

#[tokio::test]
async fn catalog_admission_rejects_profile_changed_during_lookup() {
    struct UpdatingCatalog {
        manager: Arc<StateManager>,
    }

    #[interface(name = "ru.medusa.sfera.MachineCertificates1")]
    impl UpdatingCatalog {
        async fn get_certificate(&self, id: &str) -> Vec<u8> {
            assert_eq!(id, ID);
            let mut changed = stored_profile();
            changed.gateway = "replacement.example.com".into();
            self.manager.save_profile(&changed, &OperationId::new()).await.unwrap();
            certificate_fixture("ca.pem")
        }
    }

    let bus = private_bus::PrivateBus::start();
    let address = bus.address();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let server = Builder::address(address.as_str()).build().await.unwrap();
    let profile = stored_profile();
    let (manager, dir) = isolated_state(&profile).await;
    let manager = Arc::new(manager);
    let policy = MachineCatalogPolicy::pin(&manager, &profile.id).await.unwrap();
    server
        .object_server()
        .at(
            "/ru/medusa/sfera/MachineCertificates1",
            UpdatingCatalog { manager: manager.clone() },
        )
        .await
        .unwrap();
    server.request_name(SERVICE).await.unwrap();
    let operation = OperationId::new();
    let result = policy.admit(&manager, &client, "tun0", &operation).await;
    assert_eq!(manager.get_profile(&profile.id).await.unwrap().gateway, "replacement.example.com");
    assert_eq!(result.unwrap_err(), AdmissionRefusal::Api(ApiError::Conflict));
    assert!(manager.operation_record(&operation).await.unwrap().is_none());
    assert!(claim_owner(&dir, &operation).is_none());
}

#[tokio::test]
async fn catalog_admission_rejects_unavailable_and_wrong_der_before_reserving() {
    let bus = private_bus::PrivateBus::start();
    let address = bus.address();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let server = Builder::address(address.as_str()).build().await.unwrap();
    let catalog_calls = Arc::new(AtomicUsize::new(0));
    let key_calls = Arc::new(AtomicUsize::new(0));
    let der = Arc::new(Mutex::new(certificate_fixture("client.pem")));
    server
        .object_server()
        .at(
            "/ru/medusa/sfera/MachineCertificates1",
            ControlledCatalog { calls: catalog_calls.clone(), der: der.clone() },
        )
        .await
        .unwrap();
    server
        .object_server()
        .at("/ru/medusa/sfera/MachineKeys1", SpyKeys { calls: key_calls.clone() })
        .await
        .unwrap();

    let profile = stored_profile();
    let (manager, dir) = isolated_state(&profile).await;
    let policy = MachineCatalogPolicy::pin(&manager, &profile.id).await.unwrap();
    let operation = OperationId::from_string("machine-admission-operation".into());

    assert_eq!(
        policy.admit(&manager, &client, "tun0", &operation).await.unwrap_err(),
        AdmissionRefusal::Sfera(Error::ServiceUnavailable)
    );
    assert!(manager.operation_record(&operation).await.unwrap().is_none());
    assert!(claim_owner(&dir, &operation).is_none());
    assert_eq!(catalog_calls.load(Ordering::SeqCst), 0);

    server.request_name(SERVICE).await.unwrap();
    assert_eq!(
        policy.admit(&manager, &client, "tun0", &operation).await.unwrap_err(),
        AdmissionRefusal::Sfera(Error::Failed)
    );
    assert!(manager.operation_record(&operation).await.unwrap().is_none());
    assert!(claim_owner(&dir, &operation).is_none());
    assert_eq!(catalog_calls.load(Ordering::SeqCst), 1);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);

    *der.lock().unwrap() = certificate_fixture("ca.pem");
    let started = policy.admit(&manager, &client, "tun0", &operation).await.unwrap();
    assert!(started.changed);
    assert_eq!(started.operation_id, operation);
    assert_eq!(started.state, ConnectionState::Validating);
    assert_eq!(
        manager.operation_record(&operation).await.unwrap(),
        Some(("connect".to_string(), "tun0".to_string()))
    );
    assert_eq!(
        claim_owner(&dir, &operation),
        Some((
            "fixture-vpn-domain".into(),
            operation.to_string(),
            "tun0".into(),
            profile.id.to_string(),
        ))
    );
    assert_eq!(catalog_calls.load(Ordering::SeqCst), 2);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn catalog_admission_replays_without_io_after_catalog_loss_and_rejects_mismatch() {
    let bus = private_bus::PrivateBus::start();
    let address = bus.address();
    let client = Builder::address(address.as_str()).build().await.unwrap();
    let server = Builder::address(address.as_str()).build().await.unwrap();
    let catalog_calls = Arc::new(AtomicUsize::new(0));
    let key_calls = Arc::new(AtomicUsize::new(0));
    let der = Arc::new(Mutex::new(certificate_fixture("ca.pem")));
    server
        .object_server()
        .at(
            "/ru/medusa/sfera/MachineCertificates1",
            ControlledCatalog { calls: catalog_calls.clone(), der },
        )
        .await
        .unwrap();
    server
        .object_server()
        .at("/ru/medusa/sfera/MachineKeys1", SpyKeys { calls: key_calls.clone() })
        .await
        .unwrap();
    server.request_name(SERVICE).await.unwrap();

    let profile = stored_profile();
    let (manager, dir) = isolated_state(&profile).await;
    let policy = MachineCatalogPolicy::pin(&manager, &profile.id).await.unwrap();
    let operation = OperationId::from_string("machine-replay-operation".into());
    let owner = Some((
        "fixture-vpn-domain".to_string(),
        operation.to_string(),
        "tun0".to_string(),
        profile.id.to_string(),
    ));

    let started = policy.admit(&manager, &client, "tun0", &operation).await.unwrap();
    assert!(started.changed);
    assert_eq!(claim_owner(&dir, &operation), owner);
    assert_eq!(catalog_calls.load(Ordering::SeqCst), 1);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);

    assert!(server.release_name(SERVICE).await.unwrap());
    let replay = policy.admit(&manager, &client, "tun0", &operation).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(replay.operation_id, operation);
    assert_eq!(replay.state, ConnectionState::Validating);
    assert_eq!(claim_owner(&dir, &operation), owner);
    assert_eq!(catalog_calls.load(Ordering::SeqCst), 1);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);

    assert_eq!(
        policy.admit(&manager, &client, "tun1", &operation).await.unwrap_err(),
        AdmissionRefusal::Api(ApiError::Conflict)
    );
    assert_eq!(claim_owner(&dir, &operation), owner);
    assert_eq!(catalog_calls.load(Ordering::SeqCst), 1);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        manager.operation_record(&operation).await.unwrap(),
        Some(("connect".to_string(), "tun0".to_string()))
    );
}
