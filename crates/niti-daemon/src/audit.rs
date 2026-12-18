use std::io::Write;
use std::sync::Arc;

use crate::authorization::{NitiError, NitiResult};

pub(crate) fn stderr_sink() -> Arc<dyn Fn(&str) + Send + Sync> {
    Arc::new(|line: &str| {
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    })
}

pub struct Attempt {
    sender: Option<String>,
    uid: Option<u32>,
    action: &'static str,
    object_id: Option<String>,
    trusted: Option<bool>,
    sink: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

impl Attempt {
    pub(crate) fn new(
        sender: Option<String>,
        uid: Option<u32>,
        action: &'static str,
        trusted: Option<bool>,
        sink: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> Self {
        Self {
            sender,
            uid,
            action,
            object_id: None,
            trusted,
            sink,
        }
    }

    pub fn uid(&self) -> Option<u32> {
        self.uid
    }

    pub(crate) fn vpn_initiator(&self) -> Option<niti_core::VpnInitiator<'_>> {
        Some(niti_core::VpnInitiator {
            sender: self.sender.as_deref()?,
            uid: self.uid?,
        })
    }

    pub fn profile(&mut self, id: &niti_core::ProfileId) {
        self.object_id = Some(id.as_str().to_string());
    }

    pub fn credential(&mut self, id: &niti_core::CredentialId) {
        self.object_id = Some(id.as_str().to_string());
    }

    pub fn finish<T>(self, result: NitiResult<T>, success: &'static str) -> NitiResult<T> {
        let result_label = match &result {
            Ok(_) => success,
            Err(error) => Self::variant_name(error),
        };
        self.record(result_label);
        result
    }

    pub(crate) fn record(&self, result: &str) {
        let Some(sink) = &self.sink else {
            return;
        };
        let Ok(line) = serde_json::to_string(&serde_json::json!({
            "sender": self.sender,
            "uid": self.uid,
            "action": self.action,
            "object_id": self.object_id,
            "trusted": self.trusted,
            "result": result,
        })) else {
            return;
        };
        sink(&line);
    }

    fn variant_name(error: &NitiError) -> &'static str {
        match error {
            NitiError::AuthRequired(_) => "AuthRequired",
            NitiError::InvalidRequest(_) => "InvalidRequest",
            NitiError::InvalidArg(_) => "InvalidArg",
            NitiError::NotFound(_) => "NotFound",
            NitiError::Conflict(_) => "Conflict",
            NitiError::NotInstalled(_) => "NotInstalled",
            NitiError::ServiceUnavailable(_) => "ServiceUnavailable",
            NitiError::Failed(_) => "Failed",
        }
    }
}