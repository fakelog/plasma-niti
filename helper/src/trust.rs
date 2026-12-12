use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use crate::cert;
use crate::errors::{Error, Reply, Request};
use crate::paths;

pub fn handle(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list(),
        "add" => add(&request),
        "remove" => remove(&request),
        _ => Reply::err(Error::InvalidRequest, "Неизвестное действие для доверия."),
    }
}

pub fn handle_read(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list(),
        _ => Reply::err(Error::InvalidRequest, "Действие недоступно в режиме чтения."),
    }
}

fn list() -> Reply {
    let output = Command::new("trust")
        .args(["list", "--filter=ca-anchors"])
        .output();

    let entries = match output {
        Ok(out) if out.status.success() => parse_trust_list(&String::from_utf8_lossy(&out.stdout)),
        _ => return Reply::err(Error::Failed, "Не удалось прочитать системное хранилище доверия."),
    };
    Reply::ok(json!({ "anchors": entries }))
}

/// `trust list` prints a `pkcs11:id=...;type=cert` URI followed by indented
/// attributes; label is what a person recognizes, the id is what we operate on.
fn parse_trust_list(raw: &str) -> Vec<Value> {
    let mut anchors = Vec::new();
    let mut current_uri: Option<String> = None;
    let mut current_label = String::new();

    let flush = |anchors: &mut Vec<Value>, uri: &Option<String>, label: &str| {
        if let Some(uri) = uri {
            anchors.push(json!({
                "id": uri.clone(),
                "label": label.trim().to_string(),
                "uri": uri.clone(),
            }));
        }
    };

    for line in raw.lines() {
        if line.starts_with("pkcs11:") {
            flush(&mut anchors, &current_uri, &current_label);
            current_uri = Some(line.trim().to_string());
            current_label.clear();
        } else if let Some(rest) = line.trim().strip_prefix("label:") {
            current_label = rest.trim().to_string();
        }
    }
    flush(&mut anchors, &current_uri, &current_label);
    anchors
}

fn add(request: &Request) -> Reply {
    let id = match request.string("id").and_then(|id| {
        paths::check_cert_id(&id).map(|v| v.to_string()).map_err(|_| Error::InvalidArg)
    }) {
        Ok(id) => id,
        Err(err) => return Reply::from_error(err),
    };
    let source = match cert::find_by_id(&id) {
        Some(path) => path,
        None => return Reply::err(Error::NotFound, "Сертификат не найден в хранилище Niti."),
    };

    let content = match fs::read(&source) {
        Ok(content) => content,
        Err(_) => return Reply::err(Error::Failed, "Не удалось прочитать сертификат."),
    };
    let content = match prepare_anchor(&id, &content) {
        Ok(content) => content,
        Err(err) => return Reply::from_error(err),
    };

    let hex = id.trim_start_matches("sha256:");
    let target = Path::new(paths::TRUST_ANCHORS).join(format!("niti-{hex}.pem"));
    if let Err(err) = write_anchor(&target, &content) {
        return Reply::from_error(err);
    }

    if let Err(err) = update_ca_trust() {
        let _ = fs::remove_file(&target);
        return Reply::from_error(err);
    }
    Reply::ok(json!({ "id": id, "added": true }))
}

fn prepare_anchor(id: &str, content: &[u8]) -> Result<Vec<u8>, Error> {
    let der = decode_anchor_pem(content)?;
    validate_anchor_der(id, &der)?;
    Ok(cert::certificate_pem(&der).into_bytes())
}

pub(crate) fn decode_anchor_pem(content: &[u8]) -> Result<Vec<u8>, Error> {
    let text = std::str::from_utf8(content).map_err(|_| Error::InvalidArg)?;
    let mut lines = text.trim().lines();
    if lines.next() != Some("-----BEGIN CERTIFICATE-----")
        || lines.next_back() != Some("-----END CERTIFICATE-----")
    {
        return Err(Error::InvalidArg);
    }
    cert::base64_decode(&lines.collect::<String>()).ok_or(Error::InvalidArg)
}

pub(crate) fn validate_anchor_der<'a>(
    id: &str,
    der: &'a [u8],
) -> Result<x509_parser::certificate::X509Certificate<'a>, Error> {
    let (remainder, certificate) =
        x509_parser::parse_x509_certificate(der).map_err(|_| Error::InvalidArg)?;
    let is_ca = certificate
        .basic_constraints()
        .map_err(|_| Error::InvalidArg)?
        .is_some_and(|extension| extension.value.ca);
    if !remainder.is_empty() || !is_ca || cert::certificate_id(der) != id {
        return Err(Error::InvalidArg);
    }
    Ok(certificate)
}

fn remove(request: &Request) -> Reply {
    let id = match request.string("id").and_then(|id| {
        paths::check_cert_id(&id).map(|v| v.to_string()).map_err(|_| Error::InvalidArg)
    }) {
        Ok(id) => id,
        Err(err) => return Reply::from_error(err),
    };

    let hex = id.trim_start_matches("sha256:");
    let target = Path::new(paths::TRUST_ANCHORS).join(format!("niti-{hex}.pem"));
    if !target.exists() {
        return Reply::err(Error::NotFound, "Этот сертификат не добавлен в системное доверие Niti.");
    }
    if let Err(error) = fs::remove_file(&target) {
        return Reply::err(Error::Failed, &format!("Не удалось удалить якорь доверия: {error}"));
    }
    if let Err(err) = update_ca_trust() {
        return Reply::from_error(err);
    }
    Reply::ok(json!({ "id": id, "removed": true }))
}

fn write_anchor(path: &Path, content: &[u8]) -> Result<(), Error> {
    let parent = path.parent().ok_or(Error::Failed)?;
    fs::create_dir_all(parent).map_err(|_| Error::Failed)?;
    let temp = parent.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|name| name.to_str()).unwrap_or("niti")
    ));
    let _ = fs::remove_file(&temp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temp)
        .map_err(|_| Error::Failed)?;
    file.write_all(content).map_err(|_| Error::Failed)?;
    fs::rename(&temp, path).map_err(|_| Error::Failed)
}

fn update_ca_trust() -> Result<(), Error> {
    let output = Command::new("update-ca-trust").arg("extract").output();
    match output {
        Ok(out) if out.status.success() => Ok(()),
        _ => Err(Error::Failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_add_accepts_only_the_selected_ca_certificate() {
        let ca = include_bytes!("../tests/fixtures/ca.pem");
        let client = include_bytes!("../tests/fixtures/client.pem");
        let ca_id = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
        let client_id = "sha256:65bbd9869b08ea0b4d8002e161f1586b986976721045e81a91d98fbcb01ae9e8";
        assert_eq!(prepare_anchor(ca_id, ca).unwrap().as_slice(), ca);
        assert!(
            matches!(prepare_anchor(client_id, client), Err(Error::InvalidArg)),
            "an end-entity certificate was accepted as a CA"
        );
        assert!(
            matches!(prepare_anchor(client_id, ca), Err(Error::InvalidArg)),
            "the anchor did not match the selected fingerprint"
        );
        let bundle = [ca.as_slice(), client.as_slice()].concat();
        assert!(
            matches!(prepare_anchor(ca_id, &bundle), Err(Error::InvalidArg)),
            "an extra PEM object entered the trust store"
        );
    }

    #[test]
    fn anchors_are_paired_with_their_labels() {
        let raw = "pkcs11:id=%E1%D1;type=cert\n    type: certificate\n    label: Example Root CA\n    trust: anchor\n\npkcs11:id=%D2%87;type=cert\n    type: certificate\n    label: Second CA\n    trust: anchor\n";
        let anchors = parse_trust_list(raw);
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0]["label"], "Example Root CA");
        assert_eq!(anchors[1]["label"], "Second CA");
        assert!(anchors[0]["uri"].as_str().unwrap().starts_with("pkcs11:"));
    }

    #[test]
    fn empty_store_yields_no_anchors() {
        assert!(parse_trust_list("").is_empty());
    }
}
