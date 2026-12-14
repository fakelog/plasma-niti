//! `niti-trust-store` — read-only trust store snapshot service (PUBLIC_API §4.3).
//!
//! A separate executable from the network agent on purpose: it only reads the
//! managed certificate namespaces and exposes no write path. It always uses the
//! system bus and accepts exactly one caller, the fixed `niti` daemon account,
//! whose UID is resolved once at startup and compared with the caller's UID read
//! from the bus.

use std::error::Error;

use niti_core::trust_store::{TrustCandidateRow, TrustReceiptWire, OBJECT_PATH, SERVICE};
use niti_helper::errors::Error as HelperError;
use niti_helper::managed_trust::dispatch;
use niti_helper::managed_trust::transaction::{Change, Finished};
use niti_helper::managed_trust::{read_system_receipt, ManagedCandidate};
#[cfg(not(feature = "trust-arch"))]
use niti_helper::managed_trust::read_system_inventory;
#[cfg(feature = "trust-arch")]
use niti_helper::managed_trust::read_system_arch_inventory as read_system_inventory;
use nix::unistd::User;
use tokio::signal::ctrl_c;
use zbus::{connection::Builder, interface, message::Header, Connection};

#[cfg(test)]
#[path = "../../niti-daemon/tests/common/private_bus.rs"]
mod test_bus;

#[cfg(test)]
mod test_trust_store;

#[cfg(test)]
#[path = "../../niti-daemon/tests/common/login_fixture.rs"]
mod login_fixture;

/// The one account allowed to read the snapshot. There is no override.
pub const DAEMON_ACCOUNT: &str = "niti";

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.niti.error")]
pub enum TrustStoreError {
    ServiceUnavailable(String),
    TrustUnresolved(String),
    #[zbus(error)]
    ZBus(zbus::Error),
}

fn denied() -> TrustStoreError {
    TrustStoreError::ZBus(zbus::fdo::Error::AccessDenied("Доступ запрещён.".to_string()).into())
}

fn unavailable() -> TrustStoreError {
    TrustStoreError::ServiceUnavailable("Хранилище доверия недоступно.".to_string())
}

pub struct TrustStoreService {
    daemon_uid: u32,
    inventory: fn() -> Result<Vec<ManagedCandidate>, HelperError>,
    read_outcome: fn(&Change) -> Result<Option<Finished>, HelperError>,
}

impl TrustStoreService {
    pub fn new(daemon_uid: u32) -> Self {
        Self { daemon_uid, inventory: read_system_inventory, read_outcome: read_system_receipt }
    }

    /// Deny by default: a missing sender UID (no sender, failed lookup) is a
    /// mismatch, not an exemption.
    pub fn authorize(&self, sender_uid: Option<u32>) -> Result<(), TrustStoreError> {
        if sender_uid == Some(self.daemon_uid) {
            Ok(())
        } else {
            Err(denied())
        }
    }
}

/// The wire row: `(credential_id, subject, issuer, source_available, managed_anchor)`.
pub fn rows(candidates: Vec<ManagedCandidate>) -> Vec<TrustCandidateRow> {
    candidates
        .into_iter()
        .map(|candidate| {
            (
                candidate.credential_id,
                candidate.subject,
                candidate.issuer,
                candidate.source_available,
                candidate.managed_anchor,
            )
        })
        .collect()
}

async fn sender_uid(connection: &Connection, header: &Header<'_>) -> Option<u32> {
    let sender = header.sender()?.to_owned();
    let proxy = zbus::fdo::DBusProxy::new(connection).await.ok()?;
    proxy.get_connection_unix_user(sender.into()).await.ok()
}

#[interface(name = "org.niti.TrustStore1")]
impl TrustStoreService {
    async fn is_ready(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<bool, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        Ok(cfg!(feature = "trust-arch")
            && tokio::task::spawn_blocking(self.inventory).await.is_ok_and(|rows| rows.is_ok()))
    }

    async fn list_managed_trust_candidates(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<TrustCandidateRow>, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        tokio::task::spawn_blocking(self.inventory)
            .await
            .map_err(|_| unavailable())?
            .map(rows)
            .map_err(|_| unavailable())
    }

    async fn get_trust_outcome(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<TrustReceiptWire, TrustStoreError> {
        self.authorize(sender_uid(connection, &header).await)?;
        let reader = self.read_outcome;
        let change = Change {
            operation_id: operation_id.to_owned(),
            credential_id: credential_id.to_owned(),
            trusted,
        };
        let finished = tokio::task::spawn_blocking(move || reader(&change))
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
        match finished {
            Some(record) => dispatch::receipt(record).map_err(|_| unavailable()),
            None => Err(TrustStoreError::TrustUnresolved(
                "Нет подтверждённого результата.".to_string(),
            )),
        }
    }
}

fn daemon_uid() -> Result<u32, Box<dyn Error>> {
    let user = User::from_name(DAEMON_ACCOUNT)
        .map_err(|_| format!("cannot resolve account {DAEMON_ACCOUNT}"))?
        .ok_or_else(|| format!("no such account: {DAEMON_ACCOUNT}"))?;
    Ok(user.uid.as_raw())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let daemon_uid = daemon_uid()?;
    let _connection = Builder::system()
        .serve_at(OBJECT_PATH, TrustStoreService::new(daemon_uid))
        .name(SERVICE)
        .build()
        .await?;

    ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> ManagedCandidate {
        ManagedCandidate {
            credential_id: "sha256:00".to_string(),
            subject: "CN=Niti Test CA".to_string(),
            issuer: "CN=Niti Test CA".to_string(),
            source_available: false,
            managed_anchor: true,
        }
    }

    #[test]
    fn only_the_daemon_uid_may_read() {
        let service = TrustStoreService::new(7);
        assert!(service.authorize(Some(7)).is_ok());
        for sender_uid in [Some(8), Some(0), None] {
            assert!(
                matches!(service.authorize(sender_uid), Err(TrustStoreError::ZBus(_))),
                "{sender_uid:?} must not read the snapshot"
            );
        }
    }

    #[test]
    fn rows_keep_the_published_field_order_and_flags() {
        assert_eq!(
            rows(vec![candidate()]),
            [(
                "sha256:00".to_string(),
                "CN=Niti Test CA".to_string(),
                "CN=Niti Test CA".to_string(),
                false,
                true,
            )]
        );
    }

    #[test]
    fn refusal_and_failure_carry_distinct_error_names() {
        assert_eq!(
            zbus::DBusError::name(&denied()).as_str(),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(
            zbus::DBusError::name(&unavailable()).as_str(),
            "org.niti.error.ServiceUnavailable"
        );
    }
}
