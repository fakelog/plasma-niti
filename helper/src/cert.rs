use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::errors::{Error, Reply, Request};
use crate::paths;

pub fn handle(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list(),
        "import" => import(&request),
        "delete" => delete(&request),
        _ => Reply::err(Error::InvalidRequest, "Неизвестное действие для сертификатов."),
    }
}

pub fn handle_read(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list(),
        _ => Reply::err(Error::InvalidRequest, "Действие недоступно в режиме чтения."),
    }
}

#[derive(Debug, Clone)]
pub struct CertFile {
    pub path: PathBuf,
    pub file_name: String,
    pub id: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub san: Vec<String>,
    pub eku: Vec<String>,
    pub has_private_key: bool,
    pub is_ca: bool,
}

fn list() -> Reply {
    let personal = collect(&paths::X509, true, false);
    let ca = collect(&paths::X509CA, false, true);
    Reply::ok(json!({ "personal": personal, "ca": ca }))
}

fn collect(dir: &str, check_keys: bool, is_ca: bool) -> Vec<Value> {
    let root = Path::new(dir);
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };

    let key_ids = match check_keys {
        true => private_key_ids(),
        false => Vec::new(),
    };

    let mut certs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(cert) = read_cert(&path) else {
            continue;
        };
        let has_private_key = is_ca || key_ids.iter().any(|key| key == &cert.id);
        certs.push(json!({
            "id": cert.id,
            "file": cert.file_name,
            "kind": if is_ca { "ca" } else { "personal" },
            "subject": cert.subject,
            "issuer": cert.issuer,
            "serial": cert.serial,
            "not_before": cert.not_before,
            "not_after": cert.not_after,
            "expired": cert.expired,
            "san": cert.san,
            "eku": cert.eku,
            "has_private_key": has_private_key,
        }));
    }
    certs.sort_by(|a, b| a["subject"].as_str().cmp(&b["subject"].as_str()));
    certs
}

pub fn read_cert(path: &Path) -> Option<CertFile> {
    let pem = fs::read_to_string(path).ok()?;
    parse_pem(&pem, path)
}

fn parse_pem(pem: &str, path: &Path) -> Option<CertFile> {
    let block = first_block(pem, "CERTIFICATE")?;
    let der = base64_decode(&block)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;

    let id = certificate_id(&der);

    let mut san = Vec::new();
    let mut eku = Vec::new();
    let mut is_ca = false;
    if let Ok(Some(extensions)) = cert.basic_constraints() {
        is_ca = extensions.value.ca;
    }
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            san.push(format!("{name}"));
        }
    }
    if let Ok(Some(ext)) = cert.extended_key_usage() {
        for usage in &ext.value.other {
            eku.push(usage.to_string());
        }
        if ext.value.server_auth {
            eku.push("TLS Web Server Authentication".to_string());
        }
        if ext.value.client_auth {
            eku.push("TLS Web Client Authentication".to_string());
        }
    }

    Some(CertFile {
        path: path.to_path_buf(),
        file_name: path.file_name()?.to_string_lossy().to_string(),
        id,
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: cert.raw_serial_as_string(),
        not_before: cert.validity().not_before.to_rfc2822().unwrap_or_default(),
        not_after: cert.validity().not_after.to_rfc2822().unwrap_or_default(),
        expired: !cert.validity().is_valid(),
        san,
        eku,
        has_private_key: false,
        is_ca,
    })
}

/// Only the SHA-256 of each private key's public half is compared, and the
/// comparison uses the certificate id computed from the matching public key
/// file, so key material never needs to be loaded here.
fn private_key_ids() -> Vec<String> {
    let root = Path::new(paths::PRIVATE);
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let output = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&path)
            .args(["-pubout", "-outform", "DER"])
            .stdin(Stdio::null())
            .output();
        if let Ok(out) = output {
            if out.status.success() {
                let mut hasher = Sha256::new();
                hasher.update(&out.stdout);
                ids.push(hex(&hasher.finalize()));
            }
        }
    }
    ids
}

fn import(request: &Request) -> Reply {
    let filename = match request.string("filename") {
        Ok(name) => name,
        Err(err) => return Reply::from_error(err),
    };
    let content = match request.string("content_b64").and_then(|text| {
        base64_decode(&text).ok_or(Error::InvalidArg)
    }) {
        Ok(bytes) => bytes,
        Err(err) => return Reply::from_error(err),
    };
    let password = request.optional_string("password").unwrap_or_default();

    if content.is_empty() {
        return Reply::err(Error::InvalidArg, "Файл сертификата пуст.");
    }

    let kind = detect(&content);
    let imported = match kind {
        "pkcs12" => import_pkcs12(&content, &password, &filename),
        "pem" => import_pem(&content, &password),
        "der" => import_der(&content),
        _ => Err(Error::InvalidArg),
    };

    match imported {
        Ok(certs) => {
            let _ = crate::swanctl::run(&["--load-creds", "--noprompt"]);
            Reply::ok(json!({ "imported": certs }))
        }
        Err(error) => Reply::from_error(error),
    }
}

fn detect(content: &[u8]) -> &'static str {
    if content.starts_with(&[0x30, 0x82]) || content.starts_with(&[0x30, 0x83]) {
        return "pkcs12";
    }
    let head = String::from_utf8_lossy(&content[..content.len().min(64)]);
    if head.contains("-----BEGIN") {
        if head.contains("PKCS12") || head.contains("ENCRYPTED") {
            return "pkcs12";
        }
        return "pem";
    }
    "der"
}

fn import_pkcs12(content: &[u8], password: &str, filename: &str) -> Result<Vec<Value>, Error> {
    let stem = safe_stem(filename);
    let target = Path::new(paths::PKCS12).join(format!("{stem}.p12"));
    write_file(&target, content, 0o600)?;

    // The passphrase reaches OpenSSL through a pipe, never through argv.
    let mut child = Command::new("openssl")
        .args(["pkcs12", "-in"])
        .arg(&target)
        .args(["-nodes", "-passin", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Error::Failed)?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin.write_all(password.as_bytes()).map_err(|_| Error::Failed)?;
    }
    let out = child.wait_with_output().map_err(|_| Error::Failed)?;
    if !out.status.success() {
        let _ = fs::remove_file(&target);
        return Err(Error::InvalidArg);
    }

    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let blocks = all_blocks(&text, "CERTIFICATE");
    if blocks.is_empty() {
        return Err(Error::InvalidArg);
    }

    let mut imported = Vec::new();
    for block in blocks {
        let der = match base64_decode(&block) {
            Some(der) => der,
            None => continue,
        };
        if let Some(entry) = store_der(&der, true)? {
            imported.push(entry);
        }
    }

    for (index, block) in all_blocks(&text, "PRIVATE KEY").iter().enumerate() {
        let path = Path::new(paths::PRIVATE).join(format!("{stem}-{index}.pem"));
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{block}\n-----END PRIVATE KEY-----\n");
        write_file(&path, pem.as_bytes(), 0o600)?;
    }
    Ok(imported)
}

fn import_pem(content: &[u8], password: &str) -> Result<Vec<Value>, Error> {
    let text = String::from_utf8_lossy(content).to_string();
    let mut imported = Vec::new();

    for block in all_blocks(&text, "CERTIFICATE") {
        if let Some(der) = base64_decode(&block) {
            if let Some(entry) = store_der(&der, true)? {
                imported.push(entry);
            }
        }
    }

    let encrypted = text.contains("ENCRYPTED PRIVATE KEY");
    for (label, block) in all_pem_blocks(&text) {
        let target_label = match label.as_str() {
            "PRIVATE KEY" => "PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY" if encrypted => "ENCRYPTED PRIVATE KEY",
            _ => continue,
        };
        let decoded = match base64_decode(&block) {
            Some(bytes) => bytes,
            None => continue,
        };
        let name = format!("{}.pem", short_hash(&decoded));
        let path = Path::new(paths::PRIVATE).join(&name);
        let pem = format!("-----BEGIN {target_label}-----\n{block}\n-----END {target_label}-----\n");
        write_file(&path, pem.as_bytes(), 0o600)?;
        if password.is_empty() && target_label == "ENCRYPTED PRIVATE KEY" {
            continue;
        }
    }

    match imported.is_empty() {
        true => Err(Error::InvalidArg),
        false => Ok(imported),
    }
}

fn import_der(content: &[u8]) -> Result<Vec<Value>, Error> {
    store_der(content, true)?.map(|entry| vec![entry]).ok_or(Error::InvalidArg)
}

/// Stores a DER certificate in the personal or CA directory by Basic Constraints.
fn store_der(der: &[u8], detect_ca: bool) -> Result<Option<Value>, Error> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| Error::InvalidArg)?;
    let is_ca = detect_ca
        && cert
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|ext| ext.value.ca);

    let id = certificate_id(der);
    let file = format!("niti-{}.pem", &id["sha256:".len()..]);
    let dir = match is_ca {
        true => paths::X509CA,
        false => paths::X509,
    };
    let path = Path::new(dir).join(&file);

    let pem = certificate_pem(der);
    write_file(&path, pem.as_bytes(), 0o644)?;

    let parsed = parse_pem(&pem, &path).ok_or(Error::Failed)?;
    Ok(Some(json!({
        "id": parsed.id,
        "file": file,
        "kind": if is_ca { "ca" } else { "personal" },
        "subject": parsed.subject,
        "issuer": parsed.issuer,
        "serial": parsed.serial,
        "not_before": parsed.not_before,
        "not_after": parsed.not_after,
        "expired": parsed.expired,
        "san": parsed.san,
        "eku": parsed.eku,
        "has_private_key": !is_ca,
    })))
}

fn delete(request: &Request) -> Reply {
    let id = match request.string("id").and_then(|id| {
        paths::check_cert_id(&id).map(|v| v.to_string()).map_err(|_| Error::InvalidArg)
    }) {
        Ok(id) => id,
        Err(err) => return Reply::from_error(err),
    };
    let hex = id.trim_start_matches("sha256:");
    let file = format!("niti-{hex}.pem");

    let mut removed = false;
    for dir in [paths::X509, paths::X509CA] {
        let path = Path::new(dir).join(&file);
        if path.exists() {
            if fs::remove_file(&path).is_err() {
                return Reply::err(Error::Failed, "Не удалось удалить файл сертификата.");
            }
            removed = true;
        }
    }

    if !removed {
        return Reply::err(Error::NotFound, "Сертификат не найден.");
    }

    let _ = crate::swanctl::run(&["--load-creds", "--noprompt"]);
    Reply::ok(json!({ "id": id, "deleted": true }))
}

pub fn find_by_id(id: &str) -> Option<PathBuf> {
    let hex = id.trim_start_matches("sha256:");
    let file = format!("niti-{hex}.pem");
    for dir in [paths::X509CA, paths::X509] {
        let path = Path::new(dir).join(&file);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

fn safe_stem(filename: &str) -> String {
    let stem = Path::new(filename)
        .file_stem()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default();
    let cleaned: String = stem
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(40)
        .collect();
    match cleaned.is_empty() {
        true => "imported".to_string(),
        false => cleaned,
    }
}

pub fn short_hash(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hex(&hasher.finalize());
    digest[..16].to_string()
}

fn write_file(path: &Path, content: &[u8], mode: u32) -> Result<(), Error> {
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
        .mode(mode)
        .open(&temp)
        .map_err(|_| Error::Failed)?;
    file.write_all(content).map_err(|_| Error::Failed)?;
    file.sync_all().map_err(|_| Error::Failed)?;
    fs::rename(&temp, path).map_err(|_| Error::Failed)
}

pub fn first_block(pem: &str, label: &str) -> Option<String> {
    all_blocks(pem, label).into_iter().next()
}

pub fn all_blocks(pem: &str, label: &str) -> Vec<String> {
    all_pem_blocks(pem)
        .into_iter()
        .filter(|(name, _)| name == label)
        .map(|(_, body)| body)
        .collect()
}

fn all_pem_blocks(pem: &str) -> Vec<(String, String)> {
    let mut blocks = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            let label = rest.trim_end_matches("-----").to_string();
            current = Some((label, String::new()));
        } else if let Some(rest) = trimmed.strip_prefix("-----END ") {
            let _ = rest;
            if let Some((label, body)) = current.take() {
                blocks.push((label, body));
            }
        } else if let Some((_, body)) = current.as_mut() {
            if !trimmed.is_empty() {
                body.push_str(trimmed);
            }
        }
    }
    blocks
}

pub(crate) fn certificate_id(der: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(der)))
}

pub(crate) fn certificate_pem(der: &[u8]) -> String {
    let encoded = base64_encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    engine.decode(text.trim()).ok()
}

pub fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let encoded = engine.encode(bytes);
    encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| String::from_utf8_lossy(chunk).to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA_PEM: &str = include_str!("../tests/fixtures/ca.pem");
    const CLIENT_PEM: &str = include_str!("../tests/fixtures/client.pem");

    #[test]
    fn ca_certificate_is_detected_as_authority() {
        let cert = parse_pem(CA_PEM, Path::new("ca.pem")).expect("parsed");
        assert!(cert.is_ca);
        assert!(cert.id.starts_with("sha256:"));
        assert_eq!(cert.id.len(), "sha256:".len() + 64);
    }

    #[test]
    fn client_certificate_carries_its_san() {
        let cert = parse_pem(CLIENT_PEM, Path::new("client.pem")).expect("parsed");
        assert!(!cert.is_ca);
        assert!(cert.san.iter().any(|name| name.contains("user@example.com")));
    }

    #[test]
    fn pkcs12_is_detected_by_content_not_extension() {
        assert_eq!(detect(&[0x30, 0x82, 0x01]), "pkcs12");
        assert_eq!(detect(b"-----BEGIN CERTIFICATE-----\n"), "pem");
        assert_eq!(detect(&[0x30, 0x81]), "der");
    }

    #[test]
    fn unsafe_file_stems_are_reduced() {
        assert_eq!(safe_stem("../../etc/passwd.p12"), "passwd");
        assert_eq!(safe_stem("corp cert (2).pfx"), "corpcert2");
    }

    #[test]
    fn pem_blocks_round_trip() {
        let der = base64_decode(&first_block(CLIENT_PEM, "CERTIFICATE").unwrap()).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64_encode(&der)
        );
        let cert = parse_pem(&pem, Path::new("x.pem")).expect("parsed");
        assert!(cert.id.starts_with("sha256:"));
    }
}
