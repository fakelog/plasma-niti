use std::io::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use niti_core::{
    providers::{Capabilities, ProviderChange},
    CommittedEvent, CredentialChange, CredentialChangeType, DaemonApi, PolicyChange, ProfileChange,
    ProfileChangeType, StateChange,
};
use tokio::sync::Mutex;
use zbus::object_server::SignalEmitter;

use crate::{
    api::{boolean, dictionary, text, Dictionary},
    authorization::{error, NitiResult as Result},
    connection::{capabilities_dict, ConnectionApi},
};

/// Event publisher that drains committed events from StateManager and emits D-Bus signals
pub struct EventPublisher {
    api: Arc<DaemonApi>,
    emitter: Arc<SignalEmitter<'static>>,
    last_event_id: AtomicI64,
    /// Mutex to prevent concurrent publish attempts - subsequent call must drain
    publishing: Mutex<()>,
}

impl EventPublisher {
    pub fn new(api: Arc<DaemonApi>, emitter: SignalEmitter<'static>) -> Self {
        Self {
            api,
            emitter: Arc::new(emitter),
            last_event_id: AtomicI64::new(0),
            publishing: Mutex::new(()),
        }
    }

    /// Initialize last_event_id from the journal (call once at startup)
    pub async fn initialize(&self) -> Result<()> {
        let latest = self.api.latest_event_id().await.map_err(error)?;
        let mut changes = self.api.providers().subscribe().map_err(error)?;
        let mut ownership = self.api.providers().subscribe_ownership().map_err(error)?;
        let emitter = Arc::downgrade(&self.emitter);
        tokio::spawn(async move {
            while let Some((name, owner)) = ownership.recv().await {
                let Some(emitter) = emitter.upgrade() else {
                    break;
                };
                let mut change = dictionary([("link_name", text(name))]);
                let kind = if let Some(id) = owner {
                    change.insert("provider_id".into(), text(id));
                    "verified"
                } else {
                    "withdrawn"
                };
                change.insert("change".into(), text(kind));
                let _ = ConnectionApi::ownership_changed(&emitter, change).await;
            }
        });
        let emitter = Arc::downgrade(&self.emitter);
        tokio::spawn(async move {
            while let Some((id, change)) = changes.recv().await {
                let Some(emitter) = emitter.upgrade() else { break };
                let lost = matches!(&change, ProviderChange::Lost(_));
                let provider_id = id.clone();
                if let Ok(dict) = provider_change_to_dict(id, change) {
                    let _ = ConnectionApi::capabilities_changed(&emitter, dict).await;
                    if lost {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "Provider health lost: provider_id={provider_id:?}: org.niti.error.ServiceUnavailable"
                        );
                        let _ = ConnectionApi::provider_health_lost(&emitter, &provider_id).await;
                    }
                }
            }
        });
        self.last_event_id.store(latest, Ordering::SeqCst);
        Ok(())
    }

    /// Publish all new committed events since last published
    /// If another publish is in progress, this call will wait and drain after it completes
    pub async fn publish_new(&self) -> Result<()> {
        // Acquire lock - wait if another publish is in progress
        let _guard = self.publishing.lock().await;

        let since_id = self.last_event_id.load(Ordering::SeqCst);
        let events = self.api.drain_events(since_id).await.map_err(error)?;

        for event in events {
            self.emit_event(&event).await;
            self.last_event_id.store(event.id, Ordering::SeqCst);
        }

        Ok(())
    }

    /// Emit a single event as D-Bus signal
    async fn emit_event(&self, event: &CommittedEvent) {
        match event.event_type.as_str() {
            "ConnectionStateChanged" => {
                if let Ok(payload_str) = serde_json::to_string(&event.payload) {
                    if let Ok(change) = serde_json::from_str::<StateChange>(&payload_str) {
                        let dict = state_change_to_dict(&change);
                        let _ = Self::connection_state_changed(&self.emitter, dict).await;
                    }
                }
            }
            "ProfileChanged" => {
                if let Ok(payload_str) = serde_json::to_string(&event.payload) {
                    if let Ok(change) = serde_json::from_str::<ProfileChange>(&payload_str) {
                        let dict = profile_change_to_dict(&change);
                        let _ = Self::profile_changed(&self.emitter, dict).await;
                    }
                }
            }
            "CredentialChanged" => {
                if let Ok(payload_str) = serde_json::to_string(&event.payload) {
                    if let Ok(change) = serde_json::from_str::<CredentialChange>(&payload_str) {
                        let dict = credential_change_to_dict(&change);
                        let _ = Self::credential_changed(&self.emitter, dict).await;
                    }
                }
            }
            "PolicyChanged" => {
                if let Ok(payload_str) = serde_json::to_string(&event.payload) {
                    if let Ok(change) = serde_json::from_str::<PolicyChange>(&payload_str) {
                        let dict = policy_change_to_dict(&change);
                        let _ = Self::policy_changed(&self.emitter, dict).await;
                    }
                }
            }
            _ => {
                // Unknown event type, skip
            }
        }
    }

    // Signal emitters - use the generated signal methods from the Connection interface
    async fn connection_state_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()> {
        crate::connection::ConnectionApi::connection_state_changed(emitter, change).await
    }

    async fn profile_changed(emitter: &SignalEmitter<'_>, change: Dictionary) -> zbus::Result<()> {
        crate::connection::ConnectionApi::profile_changed(emitter, change).await
    }

    async fn credential_changed(
        emitter: &SignalEmitter<'_>,
        change: Dictionary,
    ) -> zbus::Result<()> {
        crate::connection::ConnectionApi::credential_changed(emitter, change).await
    }

    async fn policy_changed(emitter: &SignalEmitter<'_>, change: Dictionary) -> zbus::Result<()> {
        crate::connection::ConnectionApi::policy_changed(emitter, change).await
    }
}

fn provider_change_to_dict(id: String, change: ProviderChange) -> Result<Dictionary> {
    let (kind, snapshot) = match change {
        ProviderChange::Registered(row) => ("registered", Some(row)),
        ProviderChange::Updated(row) => ("updated", Some(row)),
        ProviderChange::Lost(row) => ("updated", Some(row)),
        ProviderChange::Removed => ("removed", None),
    };
    let empty = Capabilities::new();
    let (available, declared, implemented) = match &snapshot {
        Some(row) => (row.available, &row.declared, &row.implemented),
        None => (false, &empty, &empty),
    };
    Ok(dictionary([
        ("provider_id", text(id)),
        ("change", text(kind)),
        ("available", boolean(available)),
        ("declared", capabilities_dict(declared)?),
        ("implemented", capabilities_dict(implemented)?),
    ]))
}

/// Convert StateChange to Dictionary for D-Bus signal
/// Skip optional fields when None/empty (no empty strings in signals)
fn state_change_to_dict(change: &niti_core::types::StateChange) -> Dictionary {
    let mut dict = Dictionary::new();
    dict.insert("link_name".to_string(), text(change.link_name.as_str()));

    if let Some(pid) = &change.profile_id {
        dict.insert("profile_id".to_string(), text(pid.as_str()));
    }

    dict.insert("state".to_string(), text(change.state.to_string()));

    if let Some(oid) = &change.operation_id {
        dict.insert("operation_id".to_string(), text(oid.as_str()));
    }

    if let Some(reason) = &change.reason {
        dict.insert("reason".to_string(), text(reason.to_string()));
    }

    if let Some(error) = &change.error {
        dict.insert("error".to_string(), text(error.code().to_string()));
    }

    dict
}

/// Convert ProfileChange to Dictionary for D-Bus signal
fn profile_change_to_dict(change: &ProfileChange) -> Dictionary {
    dictionary([
        ("profile_id", text(change.profile_id.as_str())),
        (
            "change",
            text(match change.change {
                ProfileChangeType::Saved => "saved",
                ProfileChangeType::Deleted => "deleted",
            }),
        ),
        ("operation_id", text(change.operation_id.as_str())),
    ])
}

/// Convert CredentialChange to Dictionary for D-Bus signal
fn credential_change_to_dict(change: &CredentialChange) -> Dictionary {
    dictionary([
        ("credential_id", text(change.credential_id.as_str())),
        (
            "change",
            text(match change.change {
                CredentialChangeType::Imported => "imported",
                CredentialChangeType::Deleted => "deleted",
                CredentialChangeType::TrustAdded => "trust_added",
                CredentialChangeType::TrustRemoved => "trust_removed",
            }),
        ),
        ("operation_id", text(change.operation_id.as_str())),
    ])
}

/// Convert PolicyChange to Dictionary for D-Bus signal
fn policy_change_to_dict(change: &PolicyChange) -> Dictionary {
    dictionary([
        ("scope", text(&change.scope)),
        ("operation_id", text(change.operation_id.as_str())),
    ])
}
