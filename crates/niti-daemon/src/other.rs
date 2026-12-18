use std::{collections::HashSet, sync::Arc};

use niti_core::{
    trust_store::{TrustCandidateRow, TrustStoreProxy},
    AgentClient, ApiError, CredentialId, TrustRequest,
};
use zbus::{interface, message::Header, zvariant::OwnedVariant, OwnedFd};

use crate::{
    api::{boolean, dictionary, operation_result, text, Dictionary},
    authorization::{error, Authorizer, NitiError, NitiResult as Result},
};

pub mod trust;
pub mod secrets;

#[derive(Clone)]
pub struct CredentialApi {
    pub agent: Arc<dyn AgentClient>,
    pub authorizer: Authorizer,
    pub trust: Arc<trust::TrustCoordinator>,
}

fn trust_anchor_labels(data: &serde_json::Value) -> Result<Vec<String>> {
    data.get("anchors")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| error(ApiError::Failed))?
        .iter()
        .map(|anchor| {
            anchor.get("label")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| error(ApiError::Failed))
        })
        .collect()
}

/// Canonical form per PUBLIC_API §3.2 and §4.3: `sha256:` and 64 lowercase hex digits.
pub(crate) fn is_canonical_credential_id(raw_id: &str) -> bool {
    CredentialId::is_valid(raw_id) && !raw_id.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn managed_trust_candidates(rows: Vec<TrustCandidateRow>) -> Result<Vec<Dictionary>> {
    let mut seen = HashSet::new();
    let mut candidates = Vec::with_capacity(rows.len());
    for (credential_id, subject, issuer, source_available, managed_anchor) in rows {
        if !is_canonical_credential_id(&credential_id)
            || !(source_available || managed_anchor)
            || !seen.insert(credential_id.clone())
        {
            return Err(error(ApiError::Failed));
        }
        candidates.push(dictionary([
            ("credential_id", text(credential_id)),
            ("subject", text(subject)),
            ("issuer", text(issuer)),
            ("source_available", boolean(source_available)),
            ("managed_anchor", boolean(managed_anchor)),
        ]));
    }
    Ok(candidates)
}

fn trust_store_error(failure: zbus::Error) -> NitiError {
    error(if backend_unavailable(&failure) {
        ApiError::ServiceUnavailable
    } else {
        ApiError::Failed
    })
}

fn backend_unavailable(failure: &zbus::Error) -> bool {
    match failure {
        zbus::Error::InputOutput(_) | zbus::Error::Connection(..) => true,
        zbus::Error::MethodError(name, ..) => {
            name.as_str() == "org.niti.error.ServiceUnavailable"
        }
        zbus::Error::FDO(inner) => match &**inner {
            zbus::fdo::Error::ServiceUnknown(_)
            | zbus::fdo::Error::NameHasNoOwner(_)
            | zbus::fdo::Error::NoServer(_)
            | zbus::fdo::Error::NoNetwork(_)
            | zbus::fdo::Error::NoReply(_)
            | zbus::fdo::Error::IOError(_)
            | zbus::fdo::Error::AccessDenied(_)
            | zbus::fdo::Error::Timeout(_)
            | zbus::fdo::Error::TimedOut(_)
            | zbus::fdo::Error::Disconnected(_) => true,
            zbus::fdo::Error::ZBus(inner) => backend_unavailable(inner),
            inner => zbus::DBusError::name(inner)
                .as_str()
                .starts_with("org.freedesktop.DBus.Error.Spawn."),
        },
        _ => false,
    }
}

#[interface(name = "org.niti.v1.Credential")]
impl CredentialApi {
    async fn list_trust_anchors(&self) -> Result<Vec<String>> {
        let _snapshot = self.trust.read().await.map_err(error)?;
        let data = self
            .agent
            .execute("trust-read", "list", serde_json::json!({}))
            .await
            .map_err(error)?;
        trust_anchor_labels(&data)
    }

    async fn list_managed_trust_candidates(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Vec<Dictionary>> {
        let _snapshot = self.trust.read().await.map_err(error)?;
        if let Some(executor) = self.trust.executor() {
            let rows = executor.candidates().await.map_err(trust_store_error)?;
            return managed_trust_candidates(rows);
        }
        let store = TrustStoreProxy::new(connection)
            .await
            .map_err(trust_store_error)?;
        let rows = store
            .list_managed_trust_candidates()
            .await
            .map_err(trust_store_error)?;
        managed_trust_candidates(rows)
    }

    async fn list_credentials(&self, kind: &str) -> Result<Vec<Dictionary>> {
        if !matches!(kind, "personal" | "ca") {
            return Err(error(ApiError::InvalidArg));
        }
        let data = self
            .agent
            .execute("cert-read", "list", serde_json::json!({}))
            .await
            .map_err(error)?;
        let values = data
            .get(kind)
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();

        let mut result = Vec::new();
        for value in values {
            // Extract credential metadata from the helper response
            // The helper returns credentials with fields: id, kind, subject, issuer, serial, not_before, not_after, expired, san, eku, has_private_key
            let mut cred_dict = Dictionary::new();

            if let Some(id_str) = value.get("id").and_then(|v| v.as_str()) {
                cred_dict.insert(
                    "credential_id".to_string(),
                    OwnedVariant::from(zbus::Str::from(id_str)),
                );
            }
            if let Some(kind_str) = value.get("kind").and_then(|v| v.as_str()) {
                cred_dict.insert(
                    "kind".to_string(),
                    OwnedVariant::from(zbus::Str::from(kind_str)),
                );
            }
            if let Some(subject) = value.get("subject").and_then(|v| v.as_str()) {
                cred_dict.insert(
                    "subject".to_string(),
                    OwnedVariant::from(zbus::Str::from(subject)),
                );
            }
            if let Some(issuer) = value.get("issuer").and_then(|v| v.as_str()) {
                cred_dict.insert(
                    "issuer".to_string(),
                    OwnedVariant::from(zbus::Str::from(issuer)),
                );
            }
            if let Some(serial) = value.get("serial").and_then(|v| v.as_str()) {
                cred_dict.insert(
                    "serial".to_string(),
                    OwnedVariant::from(zbus::Str::from(serial)),
                );
            }
            if let Some(not_before) = value.get("not_before").and_then(|v| v.as_str()) {
                cred_dict.insert(
                    "not_before".to_string(),
                    OwnedVariant::from(zbus::Str::from(not_before)),
                );
            }
            if let Some(not_after) = value.get("not_after").and_then(|v| v.as_str()) {
                cred_dict.insert(
                    "not_after".to_string(),
                    OwnedVariant::from(zbus::Str::from(not_after)),
                );
            }
            if let Some(expired) = value.get("expired").and_then(|v| v.as_bool()) {
                cred_dict.insert("expired".to_string(), OwnedVariant::from(expired));
            }
            if let Some(san_arr) = value.get("san").and_then(|v| v.as_array()) {
                let sig = zbus::Signature::from_bytes(b"s").unwrap();
                let mut arr = zbus::Array::new(&sig);
                for item in san_arr {
                    if let Some(s) = item.as_str() {
                        arr.append(zbus::Variant::from(zbus::Str::from(s))).ok();
                    }
                }
                cred_dict.insert("san".to_string(), OwnedVariant::try_from(arr).unwrap());
            }
            if let Some(eku_arr) = value.get("eku").and_then(|v| v.as_array()) {
                let sig = zbus::Signature::from_bytes(b"s").unwrap();
                let mut arr = zbus::Array::new(&sig);
                for item in eku_arr {
                    if let Some(s) = item.as_str() {
                        arr.append(zbus::Variant::from(zbus::Str::from(s))).ok();
                    }
                }
                cred_dict.insert("eku".to_string(), OwnedVariant::try_from(arr).unwrap());
            }
            if let Some(has_private_key) = value.get("has_private_key").and_then(|v| v.as_bool()) {
                cred_dict.insert(
                    "has_private_key".to_string(),
                    OwnedVariant::from(has_private_key),
                );
            }

            result.push(cred_dict);
        }

        Ok(result)
    }

    async fn import_credential(
        &self,
        payload: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.credential.import", None)
            .await?;
        let _ = (payload, operation_id);
        attempt.finish(Err(error(ApiError::NotInstalled)), "Success")
    }

    async fn delete_credential(
        &self,
        credential_id: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.credential.delete", None)
            .await?;
        if let Ok(id) = CredentialId::new(credential_id.to_string()) {
            if is_canonical_credential_id(credential_id) {
                attempt.credential(&id);
            }
        }
        let _ = (credential_id, operation_id);
        attempt.finish(Err(error(ApiError::NotInstalled)), "Success")
    }

    async fn set_trust(
        &self,
        credential_id: &str,
        trusted: bool,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let mut attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.credential.trust", Some((credential_id, trusted)))
            .await?;
        let result = self
            .set_trust_inner(credential_id, trusted, operation_id, &header, &mut attempt)
            .await;
        attempt.finish(result, "Success")
    }
}

impl CredentialApi {
    async fn set_trust_inner(
        &self,
        credential_id: &str,
        trusted: bool,
        operation_id: String,
        header: &Header<'_>,
        attempt: &mut crate::audit::Attempt,
    ) -> Result<Dictionary> {
        if self.trust.executor().is_none() {
            if let Ok(id) = CredentialId::new(credential_id.to_string()) {
                if is_canonical_credential_id(credential_id) {
                    attempt.credential(&id);
                }
            }
            return Err(error(ApiError::NotInstalled));
        }
        let uid = attempt.uid().ok_or_else(|| error(ApiError::AuthRequired))?;
        let server_token = operation_id.is_empty();
        let mut request = TrustRequest::new(uid, credential_id, trusted, operation_id).map_err(error)?;
        attempt.credential(request.credential_id());
        let sender = header.sender().ok_or_else(|| error(ApiError::AuthRequired))?;
        self.trust.submit(&mut request, sender.as_str(), server_token).await.map_err(error)?;
        operation_result(request.operation_id()).map_err(error)
    }
}

#[derive(Clone)]
pub struct SecretApi {
    pub authorizer: Authorizer,
    pub operations: Option<secrets::Operations>,
}

#[interface(name = "org.niti.v1.Secret")]
impl SecretApi {
    async fn authorize_secret(
        &self,
        operation_id: &str,
        purpose: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(OwnedFd, String, u64)> {
        let pending = self.operations.as_ref().map(|ops| ops.snapshot(operation_id));
        let attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.secret.authorize", None)
            .await?;
        let result = match pending {
            None => Err(ApiError::NotInstalled),
            Some(None) => Err(ApiError::InvalidArg),
            Some(Some(ticket)) => ticket.open(purpose, header.sender(), attempt.uid()).await,
        };
        attempt.finish(result.map_err(error), "Success")
    }
}

#[derive(Clone)]
pub struct PolicyApi {
    pub authorizer: Authorizer,
}

#[interface(name = "org.niti.v1.Policy")]
impl PolicyApi {
    async fn get_policy(&self, scope: &str) -> Result<String> {
        let _ = scope;
        Err(error(ApiError::NotInstalled))
    }

    async fn set_policy(
        &self,
        scope: &str,
        policy: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Dictionary> {
        let attempt = self
            .authorizer
            .begin(connection, &header, "org.niti.v1.policy.set", None)
            .await?;
        let _ = (scope, policy, operation_id);
        attempt.finish(Err(error(ApiError::NotInstalled)), "Success")
    }
}

#[derive(Clone)]
pub struct DiagnosticsApi {
    pub api: Arc<niti_core::DaemonApi>,
    pub authorizer: Authorizer,
}

#[interface(name = "org.niti.v1.Diagnostics")]
impl DiagnosticsApi {
    async fn get_entries(
        &self,
        operation_id: &str,
        lines: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Vec<Dictionary>> {
        if lines == 0 || operation_id.is_empty() {
            return Err(error(ApiError::InvalidArg));
        }
        let attempt = self.authorizer.begin_diagnostics(connection, &header, operation_id).await?;
        let result = async {
            let caller = attempt.vpn_initiator().ok_or_else(|| error(ApiError::AuthRequired))?;
            let entries = self.api.state().vpn_diagnostics(operation_id, caller, lines)
                .await.map_err(error)?;
            Ok(entries.into_iter().map(|entry| {
                dictionary([
                    ("ts", OwnedVariant::from(entry.ts)),
                    ("level", text(entry.level)),
                    ("message", text(entry.message)),
                ])
            }).collect())
        }.await;
        attempt.finish(result, "Success")
    }
}

#[cfg(test)]
mod tests {
    use super::{managed_trust_candidates, trust_anchor_labels, trust_store_error};
    use crate::authorization::NitiError;
    use niti_core::{trust_store::TrustCandidateRow, ApiError};
    use serde_json::json;

    const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
    const OTHER_ID: &str =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn row(source_available: bool, managed_anchor: bool) -> TrustCandidateRow {
        (
            ID.to_string(),
            "Fixture CA".to_string(),
            "Fixture Issuer".to_string(),
            source_available,
            managed_anchor,
        )
    }

    #[test]
    fn trust_anchors_expose_only_labels() {
        let labels = trust_anchor_labels(&json!({"anchors": [
            {"label": "Example CA", "uri": "pkcs11:id=fixture"},
            {"label": ""},
            {"label": "Example CA"}
        ]}))
        .unwrap();
        assert_eq!(labels, vec!["Example CA", "", "Example CA"]);
    }

    #[test]
    fn malformed_trust_anchors_do_not_look_empty() {
        assert!(trust_anchor_labels(&json!({"anchors": []})).unwrap().is_empty());
        assert!(trust_anchor_labels(&json!({})).is_err());
        assert!(trust_anchor_labels(&json!({"anchors": [{"label": false}]})).is_err());
    }

    #[test]
    fn candidates_expose_the_five_typed_fields() {
        let candidates = managed_trust_candidates(vec![row(true, false)]).unwrap();
        assert_eq!(candidates.len(), 1);
        let candidate = &candidates[0];
        assert_eq!(candidate.len(), 5);
        assert_eq!(
            candidate["credential_id"].downcast_ref::<&str>().unwrap(),
            ID
        );
        assert_eq!(
            candidate["subject"].downcast_ref::<&str>().unwrap(),
            "Fixture CA"
        );
        assert_eq!(
            candidate["issuer"].downcast_ref::<&str>().unwrap(),
            "Fixture Issuer"
        );
        assert!(candidate["source_available"].downcast_ref::<bool>().unwrap());
        assert!(!candidate["managed_anchor"].downcast_ref::<bool>().unwrap());
    }

    #[test]
    fn candidates_keep_source_only_anchor_only_and_both() {
        let mut anchor = row(false, true);
        anchor.0 = OTHER_ID.to_string();
        let mut both = row(true, true);
        both.0 = format!("sha256:{}", "b".repeat(64));
        let candidates = managed_trust_candidates(vec![row(true, false), anchor, both]).unwrap();
        assert_eq!(candidates.len(), 3);
        let flags: Vec<(bool, bool)> = candidates
            .iter()
            .map(|candidate| {
                (
                    candidate["source_available"].downcast_ref::<bool>().unwrap(),
                    candidate["managed_anchor"].downcast_ref::<bool>().unwrap(),
                )
            })
            .collect();
        assert_eq!(flags, vec![(true, false), (false, true), (true, true)]);
    }

    #[test]
    fn successful_empty_read_is_an_empty_snapshot() {
        assert!(managed_trust_candidates(Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn invalid_rows_fail_without_leaking_values() {
        for rows in [
            vec![row(false, false)],
            vec![
                (
                    ID.to_string(),
                    "First".to_string(),
                    "Issuer".to_string(),
                    true,
                    true,
                ),
                (
                    ID.to_string(),
                    "Second".to_string(),
                    "Issuer".to_string(),
                    false,
                    true,
                ),
            ],
            vec![(
                "not-a-credential-id".to_string(),
                "CA".to_string(),
                "Issuer".to_string(),
                true,
                true,
            )],
            vec![(
                format!("{}A", &ID[..ID.len() - 1]),
                "CA".to_string(),
                "Issuer".to_string(),
                true,
                true,
            )],
            vec![(
                ID[7..].to_string(),
                "CA".to_string(),
                "Issuer".to_string(),
                true,
                true,
            )],
            vec![(
                format!("sha256:{}", "g".repeat(64)),
                "CA".to_string(),
                "Issuer".to_string(),
                true,
                true,
            )],
            vec![(
                format!("sha256:{}", "A".repeat(64)),
                "CA".to_string(),
                "Issuer".to_string(),
                true,
                true,
            )],
        ] {
            match managed_trust_candidates(rows) {
                Err(NitiError::Failed(_)) => {}
                Err(other) => panic!("expected Failed, got {other:?}"),
                Ok(candidates) => panic!("invalid rows became {candidates:?}"),
            }
        }
    }

    #[test]
    fn distinct_canonical_ids_are_preserved_in_order() {
        let candidates = managed_trust_candidates(vec![
            (OTHER_ID.to_string(), "Zero".to_string(), "I".to_string(), true, false),
            row(false, true),
        ])
        .unwrap();
        assert_eq!(
            candidates[0]["credential_id"].downcast_ref::<&str>().unwrap(),
            OTHER_ID
        );
        assert_eq!(
            candidates[1]["credential_id"].downcast_ref::<&str>().unwrap(),
            ID
        );
    }

    #[test]
    fn unavailable_backend_maps_to_service_unavailable() {
        for failure in [
            zbus::Error::FDO(Box::new(zbus::fdo::Error::ServiceUnknown(String::new()))),
            zbus::Error::FDO(Box::new(zbus::fdo::Error::NameHasNoOwner(String::new()))),
        ] {
            assert!(matches!(
                trust_store_error(failure),
                NitiError::ServiceUnavailable(_)
            ));
        }
    }

    #[test]
    fn provider_errors_map_to_failed() {
        for failure in [
            zbus::Error::Failure("decoder exploded".to_string()),
            zbus::Error::FDO(Box::new(zbus::fdo::Error::UnknownMethod(
                "secret detail".to_string(),
            ))),
        ] {
            match trust_store_error(failure) {
                NitiError::Failed(detail) => {
                    assert!(!detail.contains("decoder exploded"));
                    assert!(!detail.contains("secret detail"));
                }
                other => panic!("expected Failed, got {other:?}"),
            }
        }
    }

    #[test]
    fn error_mapping_never_leaks_backend_text() {
        let mapped = trust_store_error(zbus::Error::Failure(
            "org.freedesktop.DBus.Error.UnknownMethod: /etc/niti/secret.pem".to_string(),
        ));
        assert_eq!(
            crate::authorization::error(ApiError::Failed).to_string(),
            mapped.to_string()
        );
    }
}
