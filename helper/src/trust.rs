use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use crate::cert;
use crate::errors::{Error, Reply, Request};
use crate::paths;

pub fn handle(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list(),
        "add" | "remove" => write_request(&request, rustix::process::geteuid().is_root(), apply_change),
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

fn write_request(request: &Request, is_root: bool, apply: impl FnOnce(&str, bool) -> Reply) -> Reply {
    let Some(payload) = request.payload.as_object() else {
        return Reply::from_error(Error::InvalidArg);
    };
    let Some(id) = payload.get("id").and_then(Value::as_str) else {
        return Reply::from_error(Error::InvalidArg);
    };
    if payload.len() != 1 || paths::check_cert_id(id).is_err() {
        return Reply::from_error(Error::InvalidArg);
    }
    if !is_root {
        return Reply::from_error(Error::Failed);
    }
    apply(id, request.action == "add")
}

fn apply_change(id: &str, add: bool) -> Reply {
    let directory = Path::new(paths::TRUST_ANCHORS);
    if !add {
        return change_anchor(directory, id, None, update_ca_trust);
    }
    let content = match crate::managed_trust::read_legacy_ca(id)
        .and_then(|pem| prepare_anchor(id, &pem))
    {
        Ok(content) => content,
        Err(err) => return Reply::from_error(err),
    };

    change_anchor(directory, id, Some(&content), update_ca_trust)
}

fn prepare_anchor(id: &str, content: &[u8]) -> Result<Vec<u8>, Error> {
    let der = decode_anchor_pem(content)?;
    crate::managed_trust::validate_signing_ca(id, &der)?;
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

fn existing_anchor(id: &str, pem: &[u8]) -> bool {
    // Legacy CAs without keyCertSign must still be removable.
    decode_anchor_pem(pem).is_ok_and(|der| validate_anchor_der(id, &der).is_ok())
}

fn change_anchor(
    directory: &Path,
    id: &str,
    content: Option<&[u8]>,
    refresh: impl FnOnce() -> Result<(), Error>,
) -> Reply {
    if content.is_some() && fs::create_dir_all(directory).is_err() {
        return Reply::from_error(Error::Failed);
    }
    let lock = match fs::File::open(directory) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Reply::from_error(Error::NotFound),
        Err(_) => return Reply::from_error(Error::Failed),
    };
    if rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
        return Reply::err(Error::ServiceUnavailable, "Не удалось заблокировать каталог доверия.");
    }
    let hex = id.trim_start_matches("sha256:");
    let target = directory.join(format!("niti-{hex}.pem"));
    let previous = match fs::symlink_metadata(&target) {
        Ok(meta) if meta.is_file() && meta.nlink() == 1 => match fs::read(&target) {
            Ok(bytes) if existing_anchor(id, &bytes) => Some(bytes),
            Ok(_) => return Reply::from_error(Error::Conflict),
            Err(_) => return Reply::from_error(Error::Failed),
        },
        Ok(_) => return Reply::from_error(Error::Conflict),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Reply::from_error(Error::Failed),
    };
    if content.is_none() && previous.is_none() {
        return Reply::err(Error::NotFound, "Этот сертификат не добавлен в системное доверие Niti.");
    }
    let written = match content {
        Some(bytes) => match write_anchor(&target, bytes, previous.is_some()) {
            Ok(file) => Some(file),
            Err(err) => return Reply::from_error(err),
        },
        None => {
            if fs::remove_file(&target).is_err() {
                return Reply::from_error(Error::Failed);
            }
            None
        }
    };
    if let Err(err) = refresh() {
        let rollback = match (written, previous) {
            (Some(file), prior) => {
                // The directory lock does not exclude administrators replacing the file.
                let ours = file.metadata().is_ok_and(|saved| {
                    fs::symlink_metadata(&target).is_ok_and(|current| {
                        current.dev() == saved.dev() && current.ino() == saved.ino()
                            && current.nlink() == 1 && fs::read(&target).ok().as_deref() == content
                    })
                });
                if !ours {
                    Err(Error::Conflict)
                } else if let Some(bytes) = prior {
                    write_anchor(&target, &bytes, true).map(drop)
                } else {
                    fs::remove_file(&target).map_err(|_| Error::Failed)
                }
            }
            (None, Some(bytes)) => write_anchor(&target, &bytes, false).map(drop),
            (None, None) => unreachable!(),
        };
        if rollback.is_err() {
            return Reply::err(Error::ServiceUnavailable, "Не удалось восстановить якорь доверия.");
        }
        return Reply::from_error(err);
    }
    if content.is_some() {
        Reply::ok(json!({ "id": id, "added": true }))
    } else {
        Reply::ok(json!({ "id": id, "removed": true }))
    }
}

fn write_anchor(path: &Path, content: &[u8], replace: bool) -> Result<fs::File, Error> {
    let parent = path.parent().ok_or(Error::Failed)?;
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|name| name.to_str()).ok_or(Error::Failed)?,
        std::process::id()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temp)
        .map_err(|_| Error::Failed)?;
    let publish = || {
        if replace {
            fs::rename(&temp, path)
        } else {
            use rustix::fs::{renameat_with, RenameFlags, CWD};
            renameat_with(CWD, &temp, CWD, path, RenameFlags::NOREPLACE).map_err(Into::into)
        }
    };
    if file.write_all(content).and_then(|()| publish()).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(Error::Failed);
    }
    Ok(file)
}

fn update_ca_trust() -> Result<(), Error> {
    let output = Command::new("/usr/bin/update-ca-trust")
        .env_clear()
        .env("PATH", "/usr/bin")
        .arg("extract")
        .output();
    match output {
        Ok(out) if out.status.success() => Ok(()),
        _ => Err(Error::Failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_trust_writes_stop_before_store_access() {
        let id = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
        for action in ["add", "remove"] {
            for (payload, is_root, expected) in [
                (json!({"id": id, "path": "untrusted"}), true, "invalid_arg"),
                (json!({"id": id}), false, "failed"),
            ] {
                let request = Request { action: action.to_owned(), payload };
                let reply = write_request(&request, is_root, |_, _| panic!("unexpected store access"));
                assert_eq!(reply.error, Some(expected));
            }
            let request = Request { action: action.to_owned(), payload: json!({"id": id}) };
            let reply = write_request(&request, true, |selected, add| {
                assert_eq!((selected, add), (id, action == "add"));
                Reply::ok(json!({}))
            });
            assert!(reply.ok);
        }
    }

    #[test]
    fn non_signing_ca_cannot_be_added_but_can_be_removed() {
        let ca = include_bytes!("../tests/fixtures/non-signing-ca.pem");
        let id = "sha256:e1cabb0d7bfc9b530fd5d6a64842e69308e0146e5812d08190b1588e9a45ed40";
        assert_eq!(prepare_anchor(id, ca), Err(Error::InvalidArg));
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let file = dir.path().join(format!("niti-{}.pem", &id[7..]));
        fs::write(&file, ca).unwrap();
        assert!(change_anchor(dir.path(), id, None, || Ok(())).ok);
        assert!(!file.try_exists().unwrap());
    }

    #[test]
    fn failed_refresh_preserves_the_prior_anchor_on_add_and_remove() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let ca = include_bytes!("../tests/fixtures/ca.pem").as_slice();
        let id = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
        let file = dir.path().join(format!("niti-{}.pem", &id[7..]));
        let previous = [ca, b"\n"].concat();
        let mut restored = Vec::new();
        for (before, next) in [(None, Some(ca)), (Some(&previous), Some(ca)), (Some(&previous), None)] {
            if let Some(bytes) = before {
                fs::write(&file, bytes).unwrap();
            }
            let mut called = false;
            let reply = change_anchor(dir.path(), id, next, || {
                called = true;
                match next {
                    Some(bytes) => assert_eq!(fs::read(&file).unwrap(), bytes),
                    None => assert!(!file.try_exists().unwrap()),
                }
                let concurrent = change_anchor(dir.path(), id, Some(ca), || panic!("second writer"));
                assert_eq!(concurrent.error, Some("service_unavailable"));
                Err(Error::Failed)
            });
            assert!(called);
            assert_eq!(reply.error, Some("failed"));
            restored.push(match before {
                Some(bytes) => fs::read(&file).as_ref().is_ok_and(|actual| actual == bytes),
                None => !file.try_exists().unwrap(),
            });
        }
        assert_eq!(restored, [true, true, true], "first add, repeated add, remove");
    }

    #[test]
    fn failed_refresh_leaves_an_external_replacement_untouched() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let ca = include_bytes!("../tests/fixtures/ca.pem").as_slice();
        let id = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
        let file = dir.path().join(format!("niti-{}.pem", &id[7..]));
        for (before, next) in [(false, Some(ca)), (true, Some(ca)), (true, None)] {
            if before {
                fs::write(&file, ca).unwrap();
            }
            let reply = change_anchor(dir.path(), id, next, || {
                let foreign = dir.path().join("external");
                fs::write(&foreign, b"external").unwrap();
                fs::rename(foreign, &file).unwrap();
                Err(Error::Failed)
            });
            assert_eq!(fs::read(&file).unwrap(), b"external");
            assert_eq!(reply.error, Some("service_unavailable"));
        }
    }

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
