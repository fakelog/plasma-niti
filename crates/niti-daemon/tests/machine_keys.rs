use niti_core::CredentialId;
use niti_daemon::sfera::{sign, Error, Scheme};
use zbus::{connection::Builder, interface, Connection};

#[path = "common/private_bus.rs"]
mod private_bus;

const SERVICE: &str = "ru.medusa.sfera.MachineCertificates1";
const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "ru.medusa.sfera.Error")]
enum Refusal {
    Denied(String),
    NotBound(String),
    ProviderUnavailable(String),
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
