//! Private-bus `org.freedesktop.PolicyKit1` authority double: owns the name, never activates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};

use zbus::{Connection, fdo::Error as FdoError, interface, message::Header};

use super::*;

pub const AUTHORITY_BUS_NAME: &str = "org.freedesktop.PolicyKit1";
pub const AUTHORITY_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";

#[derive(Clone, Debug, Default)]
pub struct FakeAuthority {
    calls: Arc<Mutex<Vec<(String, String, String, String)>>>,
    pub details: Arc<Mutex<Vec<HashMap<String, String>>>>,
    fail_next: Arc<AtomicBool>,
}

impl FakeAuthority {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn calls(&self) -> Vec<(String, String, String, String)> {
        self.calls.lock().unwrap().clone()
    }

    /// Next `CheckAuthorization` replies with a typed fdo error instead of a decision.
    pub fn fail_next(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }
}

#[derive(Clone)]
struct AuthorityService(FakeAuthority);

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl AuthorityService {
    async fn check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        subject: (String, Dictionary),
        action_id: String,
        details: HashMap<String, String>,
        _flags: u32,
        _cancellation_id: String,
    ) -> Result<((bool, bool, HashMap<String, String>),), FdoError> {
        let sender = header.sender().map(|name| name.to_string()).unwrap_or_default();
        let (kind, names) = subject;
        let subject_name = names
            .get("name")
            .map(|value| value.downcast_ref::<&str>().unwrap_or_default().to_owned())
            .unwrap_or_default();
        self.0
            .calls
            .lock()
            .unwrap()
            .push((sender.clone(), action_id.clone(), kind.clone(), subject_name.clone()));
        self.0.details.lock().unwrap().push(details);
        if self.0.fail_next.swap(false, Ordering::SeqCst) {
            return Err(FdoError::Failed("authority fixture failure".to_string()));
        }
        Ok(((false, false, HashMap::new()),))
    }
}

/// Serves the fake authority on the fixture bus with its own connection.
pub async fn spawn_fake_authority(bus: &PrivateBus) -> (Connection, FakeAuthority) {
    let connection = connect(&bus.address()).await;
    let fake = FakeAuthority::new();
    connection
        .object_server()
        .at(AUTHORITY_PATH, AuthorityService(fake.clone()))
        .await
        .unwrap();
    connection.request_name(AUTHORITY_BUS_NAME).await.unwrap();
    (connection, fake)
}