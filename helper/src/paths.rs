use std::path::{Path, PathBuf};

use crate::errors::Error;

pub const SWANCTL_DIR: &str = "/etc/swanctl";
pub const CONF_D: &str = "/etc/swanctl/conf.d";
pub const X509: &str = "/etc/swanctl/x509";
pub const X509CA: &str = "/etc/swanctl/x509ca";
pub const PRIVATE: &str = "/etc/swanctl/private";
pub const PKCS12: &str = "/etc/swanctl/pkcs12";
pub const TRUST_ANCHORS: &str = "/etc/ca-certificates/trust-source/anchors";
pub const SECRETS_SUFFIX: &str = ".secrets.conf";
pub const PROFILE_PREFIX: &str = "niti-";

pub fn check_id(value: &str) -> Result<&str, Error> {
    let bytes = value.as_bytes();
    let valid_len = !bytes.is_empty() && bytes.len() <= 64;
    let valid_head = bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric());
    let valid_rest = bytes.iter().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
    });
    if valid_len && valid_head && valid_rest {
        Ok(value)
    } else {
        Err(Error::InvalidArg)
    }
}

pub fn check_cert_id(value: &str) -> Result<&str, Error> {
    let hex = value.strip_prefix("sha256:").ok_or(Error::InvalidArg)?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(value)
    } else {
        Err(Error::InvalidArg)
    }
}

pub fn profile_conf(id: &str) -> PathBuf {
    Path::new(CONF_D).join(format!("{PROFILE_PREFIX}{id}.conf"))
}

pub fn profile_secrets(id: &str) -> PathBuf {
    Path::new(CONF_D).join(format!("{PROFILE_PREFIX}{id}{SECRETS_SUFFIX}"))
}

pub fn profile_id_from_name(name: &str) -> Option<String> {
    let stem = name.strip_prefix(PROFILE_PREFIX)?;
    if stem.ends_with(SECRETS_SUFFIX) {
        return None;
    }
    let id = stem.strip_suffix(".conf")?;
    check_id(id).ok().map(str::to_string)
}
