use std::sync::Arc;

use niti_core::{AgentClient, ApiError};
use zbus::{interface, message::Header, zvariant::OwnedVariant, OwnedFd};

use crate::{
    api::Dictionary,
    authorization::{error, Authorizer, NitiResult as Result},
};

#[derive(Clone)]
pub struct CredentialApi {
    pub agent: Arc<dyn AgentClient>,
    pub authorizer: Authorizer,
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

#[interface(name = "org.niti.v1.Credential")]
impl CredentialApi {
    async fn list_trust_anchors(&self) -> Result<Vec<String>> {
        let data = self
            .agent
            .execute("trust-read", "list", serde_json::json!({}))
            .await
            .map_err(error)?;
        trust_anchor_labels(&data)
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
    ) -> Result<Dictionary> {
        self.authorizer
            .authorize(&header, "org.niti.v1.credential.import")
            .await
            .map_err(error)?;
        let _ = (payload, operation_id);
        Err(error(ApiError::NotInstalled))
    }

    async fn delete_credential(
        &self,
        credential_id: &str,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Dictionary> {
        self.authorizer
            .authorize(&header, "org.niti.v1.credential.delete")
            .await
            .map_err(error)?;
        let _ = (credential_id, operation_id);
        Err(error(ApiError::NotInstalled))
    }

    async fn set_trust(
        &self,
        credential_id: &str,
        trusted: bool,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Dictionary> {
        self.authorizer
            .authorize(&header, "org.niti.v1.credential.trust")
            .await
            .map_err(error)?;
        let _ = (credential_id, trusted, operation_id);
        Err(error(ApiError::NotInstalled))
    }
}

#[derive(Clone)]
pub struct SecretApi {
    pub authorizer: Authorizer,
}

#[interface(name = "org.niti.v1.Secret")]
impl SecretApi {
    async fn authorize_secret(
        &self,
        operation_id: &str,
        purpose: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedFd, String, u64)> {
        self.authorizer
            .authorize(&header, "org.niti.v1.secret.authorize")
            .await
            .map_err(error)?;
        let _ = (operation_id, purpose);
        Err(error(ApiError::NotInstalled))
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
    ) -> Result<Dictionary> {
        self.authorizer
            .authorize(&header, "org.niti.v1.policy.set")
            .await
            .map_err(error)?;
        let _ = (scope, policy, operation_id);
        Err(error(ApiError::NotInstalled))
    }
}

#[derive(Clone)]
pub struct DiagnosticsApi;

#[interface(name = "org.niti.v1.Diagnostics")]
impl DiagnosticsApi {
    async fn get_entries(&self, operation_id: &str, lines: u32) -> Result<Vec<Dictionary>> {
        let _ = (operation_id, lines);
        Err(error(ApiError::NotInstalled))
    }
}

#[cfg(test)]
mod tests {
    use super::trust_anchor_labels;
    use serde_json::json;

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
}
