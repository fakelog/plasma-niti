use std::sync::Arc;

use niti_core::{ApiError, DaemonApi, EthernetBackend, PolicySetError};
use serde::Deserialize;
use zbus::{interface, message::Header};

use crate::{
    api::{operation_result, parse_operation_id, Dictionary},
    authorization::{error, Authorizer, NitiError, NitiResult as Result},
    events::EventPublisher,
    network::EthernetOwnership,
};

#[cfg(test)]
mod enterprise;
#[cfg(test)]
mod network_trust;

const POLICY_SET: &str = "org.niti.v1.policy.set";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    provider: String,
}

fn parse_scope(scope: &str) -> Result<&str> {
    let interface = scope
        .strip_prefix("ethernet:")
        .ok_or_else(|| error(ApiError::InvalidArg))?;
    if !niti_core::valid_interface_name(interface) {
        return Err(error(ApiError::InvalidArg));
    }
    Ok(interface)
}

fn parse_policy(policy: &str) -> Result<EthernetBackend> {
    if !policy.trim_start().starts_with('{') {
        return Err(error(ApiError::InvalidArg));
    }
    let document: PolicyDocument =
        serde_json::from_str(policy).map_err(|_| error(ApiError::InvalidArg))?;
    EthernetBackend::parse(&document.provider).ok_or_else(|| error(ApiError::InvalidArg))
}

fn canonical_policy(backend: EthernetBackend) -> String {
    format!("{{\"provider\":\"{}\"}}", backend.as_str())
}

fn policy_error(failure: PolicySetError) -> NitiError {
    match failure {
        PolicySetError::Conflict(Some(operation)) => {
            NitiError::Conflict(operation.as_str().to_owned())
        }
        PolicySetError::Conflict(None) => error(ApiError::Conflict),
        PolicySetError::Api(failure) => error(failure),
    }
}

#[derive(Clone)]
pub struct PolicyApi {
    pub api: Arc<DaemonApi>,
    pub authorizer: Authorizer,
    pub publisher: Arc<EventPublisher>,
    pub ownership: Option<EthernetOwnership>,
}

#[interface(name = "org.niti.v1.Policy")]
impl PolicyApi {
    async fn get_policy(&self, scope: &str) -> Result<String> {
        let interface = parse_scope(scope)?;
        let backend = self
            .api
            .state()
            .ethernet_policy(interface)
            .await
            .map_err(error)?;
        Ok(canonical_policy(backend))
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
            .begin(connection, &header, POLICY_SET, None)
            .await?;
        let result = async {
            let Some(ownership) = self.ownership.as_ref() else {
                return Err(error(ApiError::NotInstalled));
            };
            let interface = parse_scope(scope)?;
            let target = parse_policy(policy)?;
            let caller_token = !operation_id.is_empty();
            let operation = parse_operation_id(operation_id).unwrap_or_default();
            ownership
                .set_policy_checked(interface, target, &operation, caller_token)
                .await
                .map_err(policy_error)?;
            let _ = self.publisher.publish_new().await;
            operation_result(&operation).map_err(error)
        }
        .await;
        attempt.finish(result, "Success")
    }
}