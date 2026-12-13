use crate::{ApiError, CredentialId, Result, TrustOutcome};
use niti_helper::managed_trust::transaction::{Finished, Outcome};
use zbus::proxy;

pub const SERVICE: &str = "org.niti.TrustStore1";
pub const OBJECT_PATH: &str = "/org/niti/TrustStore1";

pub type TrustCandidateRow = (String, String, String, bool, bool);

/// Definitive executor answer for a managed-trust change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustReceipt {
    pub operation_id: String,
    pub credential_id: String,
    pub trusted: bool,
    pub outcome: TrustOutcome,
}

/// Wire format for D-Bus: (operation_id, credential_id, trusted, outcome)
/// where outcome is exactly one of: Applied, Unchanged, NotFound, RolledBack, NotApplied
pub type TrustReceiptWire = (String, String, bool, String);

impl From<TrustReceipt> for TrustReceiptWire {
    fn from(receipt: TrustReceipt) -> Self {
        let outcome_str = match receipt.outcome {
            TrustOutcome::Applied => "Applied",
            TrustOutcome::Unchanged => "Unchanged",
            TrustOutcome::NotFound => "NotFound",
            TrustOutcome::RolledBack => "RolledBack",
            TrustOutcome::NotApplied => "NotApplied",
        };
        (
            receipt.operation_id,
            receipt.credential_id,
            receipt.trusted,
            outcome_str.to_string(),
        )
    }
}

impl TryFrom<TrustReceiptWire> for TrustReceipt {
    type Error = ApiError;

    fn try_from(wire: TrustReceiptWire) -> Result<Self> {
        let (operation_id, credential_id, trusted, outcome_str) = wire;
        if operation_id.is_empty() {
            return Err(ApiError::ServiceUnavailable);
        }
        if !CredentialId::is_valid(&credential_id)
            || credential_id.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err(ApiError::ServiceUnavailable);
        }
        let outcome = match outcome_str.as_str() {
            "Applied" => TrustOutcome::Applied,
            "Unchanged" => TrustOutcome::Unchanged,
            "NotFound" => TrustOutcome::NotFound,
            "RolledBack" => TrustOutcome::RolledBack,
            "NotApplied" => TrustOutcome::NotApplied,
            _ => return Err(ApiError::ServiceUnavailable),
        };
        Ok(Self {
            operation_id,
            credential_id,
            trusted,
            outcome,
        })
    }
}

impl TryFrom<Finished> for TrustReceipt {
    type Error = ApiError;

    /// Identity is preserved verbatim; only terminal persisted results become a
    /// receipt, never an arbitrary lookup error.
    fn try_from(finished: Finished) -> Result<Self> {
        let outcome = match finished.outcome {
            Ok(Outcome::Applied) => TrustOutcome::Applied,
            Ok(Outcome::Unchanged) => TrustOutcome::Unchanged,
            Ok(Outcome::NotApplied) => TrustOutcome::NotApplied,
            Err(niti_helper::errors::Error::Failed) => TrustOutcome::RolledBack,
            Err(niti_helper::errors::Error::NotFound) => TrustOutcome::NotFound,
            Err(err) => return Err(ApiError::from_helper_error(err)),
        };
        Ok(Self {
            operation_id: finished.change.operation_id,
            credential_id: finished.change.credential_id,
            trusted: finished.change.trusted,
            outcome,
        })
    }
}

/// Async proxy for the isolated TrustStore1 internal interface.
/// The single `#[proxy] pub trait TrustStore` declaration below is what the
/// zbus macro expands into the `TrustStoreProxy` type used by the daemon.
#[proxy(
    interface = "org.niti.TrustStore1",
    default_service = "org.niti.TrustStore1",
    default_path = "/org/niti/TrustStore1"
)]
pub trait TrustStore {
    /// Pre-flight readiness check; confirms no outcome.
    fn is_ready(&self) -> zbus::Result<bool>;

    /// List managed trust candidates.
    fn list_managed_trust_candidates(&self) -> zbus::Result<Vec<TrustCandidateRow>>;

    /// Apply a trust change: ssb (operation_id, credential_id, trusted) → ssbs receipt.
    fn apply_trust(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
    ) -> zbus::Result<(String, String, bool, String)>;

    /// Status lookup only: never writes and never synthesizes a receipt.
    fn get_trust_outcome(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
    ) -> zbus::Result<(String, String, bool, String)>;

    /// Explicit resolution only: creates the scripted NotApplied answer; dispatches nothing.
    fn resolve_trust(
        &self,
        operation_id: &str,
        credential_id: &str,
        trusted: bool,
    ) -> zbus::Result<(String, String, bool, String)>;
}

#[cfg(test)]
mod tests {
    use super::{TrustOutcome, TrustReceipt, TrustReceiptWire};
    use crate::{ApiError, CredentialId};

    const VALID_CRED_ID: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const VALID_OP_ID: &str = "operation-123";

    #[test]
    fn trust_receipt_wire_canonical_outcomes() {
        for (outcome, expected) in [
            (TrustOutcome::Applied, "Applied"),
            (TrustOutcome::Unchanged, "Unchanged"),
            (TrustOutcome::NotFound, "NotFound"),
            (TrustOutcome::RolledBack, "RolledBack"),
            (TrustOutcome::NotApplied, "NotApplied"),
        ] {
            let receipt = TrustReceipt {
                operation_id: VALID_OP_ID.to_string(),
                credential_id: VALID_CRED_ID.to_string(),
                trusted: false,
                outcome,
            };
            let wire: TrustReceiptWire = receipt.clone().into();
            assert_eq!(wire.0, VALID_OP_ID);
            assert_eq!(wire.1, VALID_CRED_ID);
            assert_eq!(wire.2, false);
            assert_eq!(wire.3, expected);
            let back: TrustReceipt = wire.try_into().expect("canonical wire round-trips");
            assert_eq!(back, receipt);
        }
    }

    #[test]
    fn trust_receipt_wire_core_validator_accepts_digit_hex() {
        assert!(CredentialId::is_valid(VALID_CRED_ID));
        assert!(!CredentialId::is_valid(
            "sha256:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"
        ));
        assert!(!CredentialId::is_valid("sha256:1111"));
    }

    #[test]
    fn trust_receipt_wire_malformed_credential_ids_rejected() {
        for cred_id in [
            "SHA256:1111111111111111111111111111111111111111111111111111111111111111",
            "sha256:111111111111111111111111111111111111111111111111111111111111111A",
            "sha256:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG",
            "sha512:1111111111111111111111111111111111111111111111111111111111111111",
            "sha256:1111",
            "",
        ] {
            let wire: TrustReceiptWire = (
                VALID_OP_ID.to_string(),
                cred_id.to_string(),
                true,
                "Applied".to_string(),
            );
            let result: Result<TrustReceipt, ApiError> = wire.try_into();
            assert!(matches!(result, Err(ApiError::ServiceUnavailable)));
        }
    }

    #[test]
    fn trust_receipt_wire_malformed_tokens_and_outcomes_rejected() {
        for (operation_id, outcome) in [
            ("", "Applied"),
            (VALID_OP_ID, ""),
            (VALID_OP_ID, "Unknown"),
            (VALID_OP_ID, "applied"),
            (VALID_OP_ID, " Applied "),
        ] {
            let wire: TrustReceiptWire = (
                operation_id.to_string(),
                VALID_CRED_ID.to_string(),
                true,
                outcome.to_string(),
            );
            let result: Result<TrustReceipt, ApiError> = wire.try_into();
            assert!(matches!(result, Err(ApiError::ServiceUnavailable)));
        }
    }
}
