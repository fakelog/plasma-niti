pub mod cert;
pub mod errors;
pub mod managed_trust;
pub mod paths;
pub mod profile;
pub mod swanctl;
pub mod trust;
pub mod vpn;

use serde_json::Value;

pub const SECRET_FIELDS: &[&str] = &[
    "eap_secret",
    "password",
    "content_b64",
    "private_key",
    "key_pem",
];

pub fn secret_field(value: &Value) -> Option<&'static str> {
    match value {
        Value::Object(map) => map.iter().find_map(|(key, nested)| {
            SECRET_FIELDS
                .iter()
                .copied()
                .find(|field| key.eq_ignore_ascii_case(field))
                .or_else(|| secret_field(nested))
        }),
        Value::Array(items) => items.iter().find_map(secret_field),
        _ => None,
    }
}
