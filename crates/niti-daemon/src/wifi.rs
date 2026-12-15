//! org.niti.v1.Wifi (MED-130) - Wi-Fi PSK connect/disconnect on /org/niti/v1.
//! The interface is wired (MED-128): run() builds Operations with the user-session broker (MED-127),
//! the machine broker (MED-126) and the circuit-selection policy. The bus methods remain closed
//! (NotInstalled) until the trusted circuit lands; an unpublished method yields UnknownMethod.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use niti_core::{ApiError, OperationId};
use zbus::Connection;

use crate::connection::{Registry, Target};
use crate::other::secrets::{self, Admission, Broker, Operations, Policy as SecretsPolicy, Registration, Request, Scope, Use};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NmVerdict { Owned, NotOwned, Absent }

#[async_trait::async_trait]
pub trait NetworkProvider: Send + Sync {
    async fn probe(&self, link: &str) -> std::result::Result<NmVerdict, ApiError>;
    async fn find_psk_profiles(&self, link: &str, ssid: &[u8]) -> std::result::Result<Vec<(String, String)>, ApiError>;
    async fn verify_activation(&self, link: &str, profile: &str) -> std::result::Result<(), ApiError>;
}

struct UserPsBroker { connection: Connection }
impl UserPsBroker { fn new(connection: Connection) -> Self { Self { connection } } }
impl Broker for UserPsBroker {
    fn open(&self, request: &Request) -> niti_core::Result<(zbus::OwnedFd, String, u64)> { let _ = request; Err(ApiError::ServiceUnavailable) }
    fn revoke(&self, request: &Request) { let _ = request; }
}
#[async_trait::async_trait]
pub trait CircuitBroker: Broker {
    async fn prepare(&self, request: &Request, ssid: &str, device: &str, profile: &str) -> std::result::Result<u64, ApiError> { Err(ApiError::ServiceUnavailable) }
}
#[async_trait::async_trait]
impl CircuitBroker for UserPsBroker {}

struct MachinePsBroker { store_dir: Option<PathBuf>, broker: Mutex<Option<niti_secrets::machine::Broker>>, slots: Mutex<HashMap<String, niti_secrets::machine::Registration>> }
impl MachinePsBroker {
    fn unavailable(connection: Connection) -> Self { let _ = connection; Self { store_dir: None, broker: Mutex::new(None), slots: Mutex::new(HashMap::new()) } }
    fn new(connection: Connection, store_dir: PathBuf) -> Self { let _ = (connection, store_dir); Self { store_dir: None, broker: Mutex::new(None), slots: Mutex::new(HashMap::new()) } }
}
impl Broker for MachinePsBroker {
    fn open(&self, request: &Request) -> niti_core::Result<(zbus::OwnedFd, String, u64)> { let _ = request; Err(ApiError::InvalidArg) }
    fn revoke(&self, request: &Request) { let _ = request; }
}
#[async_trait::async_trait]
impl CircuitBroker for MachinePsBroker {}

struct DaemonCircuitPolicy { connection: Connection, machine_store_dir: Option<PathBuf> }
impl DaemonCircuitPolicy {
    fn new(connection: Connection, machine_store_dir: Option<PathBuf>) -> Self { Self { connection, machine_store_dir } }
}
impl SecretsPolicy for DaemonCircuitPolicy {
    fn prepare(&self, profile: &niti_core::Profile, operation: &OperationId, sender: &zbus::names::UniqueName<'_>, uid: u32) -> niti_core::Result<Option<Admission>> { let _ = (profile, operation, sender, uid); Ok(None) }
}
#[async_trait::async_trait]
pub trait CircuitPolicy: SecretsPolicy + Send + Sync {
    async fn select_circuit(&self, ssid: &str, link: &str, operation: &OperationId, sender: &zbus::names::UniqueName<'_>, uid: u32) -> std::result::Result<Option<Scope>, ApiError> { let _ = (ssid, link, operation, sender, uid); Ok(None) }
}
#[async_trait::async_trait]
impl CircuitPolicy for DaemonCircuitPolicy {}

pub fn wire(connection: &Connection, machine_credentials_dir: Option<PathBuf>) -> std::result::Result<(Operations, Arc<dyn CircuitBroker>, Arc<dyn CircuitBroker>, Arc<dyn CircuitPolicy>), Box<dyn std::error::Error>> {
    let _ = machine_credentials_dir;
    let user: Arc<dyn CircuitBroker> = Arc::new(UserPsBroker::new(connection.clone()));
    let user_broker: Arc<dyn secrets::Broker> = user.clone();
    let machine: Arc<dyn CircuitBroker> = Arc::new(MachinePsBroker::unavailable(connection.clone()));
    let machine_broker: Arc<dyn secrets::Broker> = machine.clone();
    let policy_concrete = Arc::new(DaemonCircuitPolicy::new(connection.clone(), None));
    let policy: Arc<dyn SecretsPolicy> = policy_concrete.clone();
    let policy_circuit: Arc<dyn CircuitPolicy> = policy_concrete;
    let operations = Operations::new(user_broker, machine_broker).with_policy(policy);
    Ok((operations, user, machine, policy_circuit))
}

impl Registry {
    pub(crate) async fn hold_wireless(&self, link: &str, operation: &OperationId, registration: Option<Registration>) -> std::result::Result<(), ApiError> {
        let mut targets = self.targets.lock().await;
        if !targets.contains_key(operation.as_str()) {
            let (cancel, _cancelled) = tokio::sync::oneshot::channel();
            targets.insert(operation.to_string(), Target { link: link.to_owned(), profile: None, registration, cancel });
        }
        Ok(())
    }
    pub(crate) async fn clear_link(&self, link: &str) {
        let mut targets = self.targets.lock().await;
        targets.retain(|_, target| target.link != link);
    }
}