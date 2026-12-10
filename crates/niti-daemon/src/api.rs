use std::collections::HashMap;

use niti_core::{OperationId, Profile, ProfileId, Result};
use zbus::{Array, OwnedVariant, Signature, Str, Variant};

pub type Dictionary = HashMap<String, OwnedVariant>;

pub fn text(value: impl Into<String>) -> OwnedVariant {
    OwnedVariant::from(Str::from(value.into()))
}

pub fn boolean(value: bool) -> OwnedVariant {
    OwnedVariant::from(value)
}

pub fn dictionary(
    entries: impl IntoIterator<Item = (impl Into<String>, OwnedVariant)>,
) -> Dictionary {
    entries
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect()
}

pub fn operation_result(id: &OperationId) -> Result<Dictionary> {
    Ok(dictionary([("operation_id", text(id.as_str()))]))
}

pub fn operation_result_save(result: &niti_core::types::SaveProfileResult) -> Result<Dictionary> {
    Ok(dictionary([(
        "operation_id",
        text(result.operation_id.as_str()),
    )]))
}

pub fn operation_result_delete(
    result: &niti_core::types::DeleteProfileResult,
) -> Result<Dictionary> {
    Ok(dictionary([(
        "operation_id",
        text(result.operation_id.as_str()),
    )]))
}

pub fn profile_id(value: &str) -> Result<ProfileId> {
    ProfileId::new(value.to_string()).map_err(|_| niti_core::ApiError::InvalidArg)
}

pub fn parse_operation_id(value: String) -> Option<OperationId> {
    if value.is_empty() {
        None
    } else {
        Some(OperationId::from_string(value))
    }
}

/// Convert Profile to a{sv} Dictionary without secret fields
/// Uses profile_id (not id) as per D-Bus contract
pub fn profile_to_dict(profile: Profile) -> Dictionary {
    let cert_id_str = profile.cert_id.as_str().to_string();
    let ca_id_str = profile.ca_id.as_str().to_string();

    // Create D-Bus arrays for Vec<String> fields using Variant directly
    let str_sig = Signature::from_bytes(b"s").unwrap();
    let mut remote_ts_arr = Array::new(&str_sig);
    for s in profile.remote_ts {
        remote_ts_arr.append(Variant::from(Str::from(s))).unwrap();
    }
    let mut dns_arr = Array::new(&str_sig);
    for s in profile.dns {
        dns_arr.append(Variant::from(Str::from(s))).unwrap();
    }

    dictionary([
        ("profile_id", text(profile.id.as_str())),
        ("name", text(profile.name)),
        ("enabled", boolean(profile.enabled)),
        ("gateway", text(profile.gateway)),
        ("server_id", text(profile.server_id)),
        ("auth", text(profile.auth)),
        ("local_id", text(profile.local_id)),
        ("cert_id", text(cert_id_str)),
        ("ca_id", text(ca_id_str)),
        ("eap_id", text(profile.eap_id)),
        ("proposals_ike", text(profile.proposals_ike)),
        ("proposals_esp", text(profile.proposals_esp)),
        ("mode", text(profile.mode)),
        ("remote_ts", OwnedVariant::try_from(remote_ts_arr).unwrap()),
        ("dns", OwnedVariant::try_from(dns_arr).unwrap()),
        ("dpd_delay", text(profile.dpd_delay)),
        ("always_on", boolean(profile.always_on)),
    ])
}
