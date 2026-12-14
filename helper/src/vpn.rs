use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::process::Command;

use serde_json::{json, Value};

use crate::errors::{Error, Reply, Request};
use crate::paths;
use crate::profile::Profile;
use crate::swanctl;

pub fn handle(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list_profiles(),
        "status" => status(),
        "save" => save(&request, paths::CONF_D.as_ref(), reload),
        "delete" => delete(&request, paths::CONF_D.as_ref(), reload),
        "connect" => connect(&request, paths::CONF_D.as_ref(), swanctl::run),
        "disconnect" => disconnect(&request),
        "diagnostics" => diagnostics(&request),
        _ => Reply::err(Error::InvalidRequest, "Неизвестное действие VPN."),
    }
}

pub fn handle_read(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list_profiles(),
        "status" => status(),
        _ => Reply::err(Error::InvalidRequest, "Действие недоступно в режиме чтения."),
    }
}

fn service_block() -> Value {
    let installed = swanctl::installed();
    let vici = swanctl::daemon_running();
    let version = match installed {
        true => swanctl::version(),
        false => None,
    };
    json!({
        "installed": installed,
        "active": vici,
        "state": if vici { "active" } else { "inactive" },
        "vici": vici,
        "version": version,
    })
}

fn list_profiles() -> Reply {
    Reply::ok(json!({ "profiles": collect_profiles() }))
}

fn status() -> Reply {
    let service = service_block();
    let profiles = collect_profiles();
    let sas = match service["vici"].as_bool() {
        Some(true) => match swanctl::run(&["--list-sas", "--raw"]) {
            Ok(raw) => parse_sas(&raw),
            Err(Error::ServiceUnavailable) => Vec::new(),
            Err(err) => return Reply::from_error(err),
        },
        _ => Vec::new(),
    };
    Reply::ok(json!({
        "service": service,
        "profiles": profiles,
        "sas": sas,
    }))
}

/// The generated `niti-<id>.conf` is the only source of a profile's settings;
/// a file that no longer parses still lists, so the entry survives and the UI
/// can offer to recreate it.
fn collect_profiles() -> Vec<Value> {
    read_profiles(std::path::Path::new(paths::CONF_D))
}

fn read_profiles(dir: &std::path::Path) -> Vec<Value> {
    let mut profiles = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return profiles,
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(id) = paths::profile_id_from_name(&name) else {
            continue;
        };
        let text = fs::read_to_string(dir.join(&name)).unwrap_or_default();
        let mut value = match Profile::from_config(&id, &text) {
            Some(profile) => profile.summary(),
            None => json!({ "id": id, "name": id }),
        };
        if let Some(object) = value.as_object_mut() {
            object.insert("file".to_string(), json!(name));
            object.insert("has_secrets".to_string(), json!(false));
        }
        profiles.push(value);
    }
    profiles.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    profiles
}

fn parse_sas(raw: &str) -> Vec<Value> {
    let mut sas = Vec::new();
    for (name, fields) in swanctl::sections(raw) {
        let state = swanctl::field(&fields, "state").unwrap_or_default();
        let id = swanctl::field(&fields, "uniqueid").unwrap_or(&name).to_string();
        let established = state.eq_ignore_ascii_case("established");
        sas.push(json!({
            "id": connection_name(&name),
            "ike": name,
            "state": if established { "ESTABLISHED" } else { state },
            "local_ip": swanctl::field(&fields, "local-host").unwrap_or_default(),
            "remote_ip": swanctl::field(&fields, "remote-host").unwrap_or_default(),
            "uniqueid": id,
            "children": [],
        }));
    }
    sas
}

fn connection_name(section: &str) -> String {
    let stripped = section.trim_start_matches("niti-");
    match stripped.rsplit_once('-') {
        Some((head, tail)) if !head.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) => {
            head.to_string()
        }
        _ => stripped.to_string(),
    }
}

// --load-conns uses the shared configuration, not just the requested profile.
fn check_legacy_files(dir: &std::path::Path) -> Result<(), Reply> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Reply::from_error(Error::Failed)),
    };
    for entry in entries {
        let name = entry.map_err(|_| Reply::from_error(Error::Failed))?.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(paths::PROFILE_PREFIX.as_bytes())
            && bytes.ends_with(paths::SECRETS_SUFFIX.as_bytes())
        {
            return Err(Reply::err(
                Error::Conflict,
                "Администратор должен вывести прежние файлы секретов Niti из конфигурации strongSwan.",
            ));
        }
    }
    Ok(())
}

fn save(request: &Request, dir: &std::path::Path, reload: impl FnOnce() -> bool) -> Reply {
    if let Some(field) = crate::secret_field(&request.payload) {
        return Reply::err(Error::InvalidArg, &format!("Поле {field} не принимается."));
    }
    let profile = match Profile::from_value(&request.payload) {
        Ok(profile) => profile,
        Err(err) => return Reply::from_error(err),
    };
    let config_text = match profile.render_if_valid() {
        Ok(text) => text,
        Err((error, detail)) => return Reply::err(error, detail),
    };

    if let Err(reply) = check_legacy_files(dir) {
        return reply;
    }
    let config = paths::profile_conf_in(dir, &profile.id);
    if let Err(err) = write_private(&config, config_text.as_bytes(), 0o644) {
        return Reply::from_error(err);
    }

    let reloaded = reload();
    Reply::ok(json!({
        "id": profile.id,
        "profile": profile.summary(),
        "reloaded": reloaded,
    }))
}

fn delete(request: &Request, dir: &std::path::Path, reload: impl FnOnce() -> bool) -> Reply {
    let id = match request.string("id").and_then(|id| {
        paths::check_id(&id).map(|v| v.to_string()).map_err(|_| Error::InvalidArg)
    }) {
        Ok(id) => id,
        Err(err) => return Reply::from_error(err),
    };
    if let Err(reply) = check_legacy_files(dir) {
        return reply;
    }
    let config = paths::profile_conf_in(dir, &id);
    if !config.exists() {
        return Reply::err(Error::NotFound, "Профиль не найден.");
    }
    if let Err(error) = fs::remove_file(&config) {
        return Reply::err(Error::Failed, &format!("Не удалось удалить профиль: {error}"));
    }
    let _ = reload();
    Reply::ok(json!({ "id": id }))
}

fn connect(
    request: &Request,
    dir: &std::path::Path,
    run: impl FnOnce(&[&str]) -> Result<String, Error>,
) -> Reply {
    let id = match request_id(request) {
        Ok(id) => id,
        Err(err) => return Reply::from_error(err),
    };
    if let Err(reply) = check_legacy_files(dir) {
        return reply;
    }
    if !paths::profile_conf_in(dir, &id).exists() {
        return Reply::err(Error::NotFound, "Профиль не найден.");
    }
    let connection = format!("niti-{id}");
    match run(&["--initiate", "--ike", &connection]) {
        Ok(_) => Reply::ok(json!({ "id": id, "initiated": true })),
        Err(Error::ServiceUnavailable) => Reply::err(
            Error::ServiceUnavailable,
            "Служба strongSwan не запущена. Включите её: systemctl enable --now strongswan.service.",
        ),
        Err(err) => Reply::from_error(err),
    }
}

fn disconnect(request: &Request) -> Reply {
    let id = match request_id(request) {
        Ok(id) => id,
        Err(err) => return Reply::from_error(err),
    };
    let connection = format!("niti-{id}");
    match swanctl::run(&["--terminate", "--ike", &connection]) {
        Ok(_) => Reply::ok(json!({ "id": id, "terminated": true })),
        Err(Error::ServiceUnavailable) => Reply::err(
            Error::ServiceUnavailable,
            "Служба strongSwan не запущена. Включите её: systemctl enable --now strongswan.service.",
        ),
        Err(err) => Reply::from_error(err),
    }
}

fn diagnostics(request: &Request) -> Reply {
    let lines = request.optional_u64("lines").unwrap_or(200).clamp(1, 2000);
    if let Err(err) = request.string("id").and_then(|id| {
        paths::check_id(&id).map(|_| ()).map_err(|_| Error::InvalidArg)
    }) {
        return Reply::from_error(err);
    }
    let output = Command::new("journalctl")
        .args(["-u", "strongswan.service", "-n", &lines.to_string(), "-o", "json", "--no-pager"])
        .output();
    let entries = match output {
        Ok(out) if out.status.success() => parse_journal(&String::from_utf8_lossy(&out.stdout)),
        _ => Vec::new(),
    };
    Reply::ok(json!({ "entries": entries }))
}

fn parse_journal(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|entry| {
            let message = entry.get("MESSAGE")?;
            let text = match message {
                Value::String(text) => text.clone(),
                Value::Array(items) => items
                    .iter()
                    .filter_map(Value::as_u64)
                    .map(|byte| byte as u8 as char)
                    .collect::<String>(),
                _ => return None,
            };
            let ts = entry
                .get("__REALTIME_TIMESTAMP")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            Some(json!({
                "ts": ts,
                "level": entry.get("PRIORITY").and_then(Value::as_str).unwrap_or("info"),
                "message": text,
            }))
        })
        .collect()
}

fn request_id(request: &Request) -> Result<String, Error> {
    let id = request.string("id")?;
    paths::check_id(&id)?;
    Ok(id.to_string())
}

fn reload() -> bool {
    if !swanctl::daemon_running() {
        return false;
    }
    swanctl::run(&["--load-conns"]).is_ok()
}

fn write_private(path: &std::path::Path, content: &[u8], mode: u32) -> Result<(), Error> {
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
    fs::set_permissions(&temp, fs::Permissions::from_mode(mode)).map_err(|_| Error::Failed)?;
    fs::rename(&temp, path).map_err(|_| Error::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "queries the host strongSwan installation and VICI socket"]
    fn service_block_reports_absence_cleanly() {
        let block = service_block();
        assert!(block.get("installed").is_some());
        assert!(block.get("vici").is_some());
    }

    #[test]
    fn journal_entries_are_flattened() {
        let raw = r#"{"MESSAGE":"charon started","PRIORITY":"6","__REALTIME_TIMESTAMP":"1"}
{"MESSAGE":"loaded","PRIORITY":"5","__REALTIME_TIMESTAMP":"2"}"#;
        let entries = parse_journal(raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["message"], "charon started");
    }

    #[test]
    fn byte_array_messages_are_decoded() {
        let raw = r#"{"MESSAGE":[99,104,97,114,111,110]}"#;
        let entries = parse_journal(raw);
        assert_eq!(entries[0]["message"], "charon");
    }

    #[test]
    fn connection_name_strips_the_niti_prefix() {
        assert_eq!(connection_name("niti-corp-1"), "corp");
        assert_eq!(connection_name("niti-corp"), "corp");
    }

    fn sample_profile() -> Profile {
        Profile::from_value(&json!({
            "id": "corp-vpn",
            "name": "Corporate VPN",
            "gateway": "vpn.example.com",
            "server_id": "vpn.example.com",
            "auth": "eap-tls",
            "local_id": "user@example.com",
            "eap_id": "eap@example.com",
            "cert_id": format!("sha256:{}", "ab".repeat(32)),
            "ca_id": format!("sha256:{}", "cd".repeat(32)),
            "mode": "split",
            "remote_ts": ["10.0.0.0/8"],
            "dns": ["10.10.0.1"],
            "always_on": true,
        }))
        .expect("profile")
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("niti-vpn-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn listed_profiles_carry_their_full_settings() {
        let dir = scratch_dir("full");
        let profile = sample_profile();
        fs::write(dir.join("niti-corp-vpn.conf"), profile.render()).expect("write");
        fs::write(
            dir.join("niti-corp-vpn.secrets.conf"),
            "secrets {\n}\n",
        )
        .expect("write");

        let listed = read_profiles(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(listed.len(), 1, "legacy secrets file must not be listed");
        let entry = &listed[0];
        assert_eq!(entry["name"], "Corporate VPN");
        assert_eq!(entry["gateway"], "vpn.example.com");
        assert_eq!(entry["server_id"], "vpn.example.com");
        assert_eq!(entry["auth"], "eap-tls");
        assert_eq!(entry["local_id"], "user@example.com");
        assert_eq!(entry["eap_id"], "eap@example.com");
        assert_eq!(entry["cert_id"], profile.cert_id);
        assert_eq!(entry["ca_id"], profile.ca_id);
        assert_eq!(entry["mode"], "split");
        assert_eq!(entry["remote_ts"][0], "10.0.0.0/8");
        assert_eq!(entry["dns"][0], "10.10.0.1");
        assert_eq!(entry["always_on"], true);
        assert_eq!(entry["enabled"], true);
        assert_eq!(entry["has_secrets"], false, "has_secrets is compatibility-only");
        assert_eq!(entry["file"], "niti-corp-vpn.conf");
        assert!(entry.get("eap_secret").is_none());
    }

    #[test]
    fn save_rejects_secret_fields_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let base = sample_profile().summary();
        let cases = [
            ("eap_secret", json!(null)),
            ("eap_secret", json!("")),
            ("eap_secret", json!("fixture-marker")),
            ("password", json!("fixture-marker")),
            ("key_pem", json!("fixture-marker")),
            ("content_b64", json!("fixture-marker")),
            ("private_key", json!("fixture-marker")),
            ("extra", json!([{"EAP_SECRET": "fixture-marker"}])),
            ("id", json!("corp-vpn.secrets")),
        ];
        for (key, value) in cases {
            let mut payload = base.clone();
            payload[key] = value;
            let request = Request { action: "save".into(), payload };
            let reply = save(&request, dir.path(), || panic!("reloaded on refusal"));
            assert_eq!(reply.error, Some("invalid_arg"));
            assert!(!serde_json::to_string(&reply).unwrap().contains("fixture-marker"));
            assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
        }
    }

    #[test]
    fn legacy_file_blocks_shared_reload_and_initiation_before_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("niti-other.secrets.conf");
        let config = dir.path().join("niti-corp-vpn.conf");
        fs::write(&old, b"legacy-fixture").unwrap();
        fs::write(&config, b"original").unwrap();
        let request = Request { action: "save".into(), payload: sample_profile().summary() };
        let never = || panic!("unexpected reload");
        assert_eq!(save(&request, dir.path(), never).error, Some("conflict"));
        assert_eq!(delete(&request, dir.path(), never).error, Some("conflict"));
        assert_eq!(connect(&request, dir.path(), |_| panic!("initiated")).error, Some("conflict"));
        assert_eq!(fs::read(config).unwrap(), b"original");
        assert_eq!(fs::read(old).unwrap(), b"legacy-fixture");
    }

    #[test]
    fn offline_cutover_preserves_cert_profiles_and_rollback_without_old_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("conf.d");
        fs::create_dir(&active).unwrap();
        let old = active.join("niti-corp-vpn.secrets.conf");
        let retained = dir.path().join("retained");
        fs::write(&old, b"legacy-fixture").unwrap();
        fs::rename(&old, &retained).unwrap();
        let config = active.join("niti-corp-vpn.conf");
        let mut profile = sample_profile();
        for auth in ["cert", "eap-tls"] {
            profile.auth = auth.into();
            let request = Request { action: "save".into(), payload: profile.summary() };
            assert!(save(&request, &active, || true).ok);
            let listed = read_profiles(&active);
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0]["auth"], auth);
            assert_eq!(listed[0]["cert_id"], profile.cert_id);
            assert_eq!(listed[0]["ca_id"], profile.ca_id);
            let original = fs::read(&config).unwrap();
            let mut update = listed[0].clone();
            update["gateway"] = json!("new.example.org");
            let change = Request { action: "save".into(), payload: update };
            let failed = save(&change, &active, || false);
            assert_eq!(failed.data.unwrap()["reloaded"], false);
            assert_ne!(fs::read(&config).unwrap(), original);
            let restore = Request { action: "save".into(), payload: listed[0].clone() };
            assert!(save(&restore, &active, || true).ok);
            assert_eq!(fs::read(&config).unwrap(), original);
            assert!(connect(&request, &active, |args| {
                assert_eq!(args, ["--initiate", "--ike", "niti-corp-vpn"]);
                Ok(String::new())
            }).ok);
            assert!(!old.exists());
            assert_eq!(fs::read(&retained).unwrap(), b"legacy-fixture");
        }
        let request = Request { action: "delete".into(), payload: json!({"id": profile.id}) };
        assert!(delete(&request, &active, || true).ok);
        assert!(read_profiles(&active).is_empty());
        assert_eq!(fs::read(retained).unwrap(), b"legacy-fixture");
    }

    #[test]
    fn malformed_config_lists_an_id_only_entry() {
        let dir = scratch_dir("malformed");
        fs::write(dir.join("niti-broken.conf"), "connections {{{\n").expect("write");

        let listed = read_profiles(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["id"], "broken");
        assert_eq!(listed[0]["name"], "broken");
        assert_eq!(listed[0]["has_secrets"], false);
        assert!(listed[0].get("gateway").is_none());
    }

    #[test]
    fn a_handwritten_config_is_read_with_every_setting() {
        let created = scratch_dir("fixture");
        let dir = created.join("conf.d");
        fs::create_dir_all(&dir).expect("dir");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/niti-sample.conf");
        fs::copy(&fixture, dir.join("niti-corp-vpn.conf")).expect("copy");

        let listed = read_profiles(&dir);
        let _ = fs::remove_dir_all(&created);

        let entry = &listed[0];
        assert_eq!(entry["name"], "Corporate VPN");
        assert_eq!(entry["gateway"], "vpn.example.com");
        assert_eq!(entry["server_id"], "vpn.example.com");
        assert_eq!(entry["auth"], "eap-tls");
        assert_eq!(entry["local_id"], "user@example.com");
        assert_eq!(entry["eap_id"], "eap@example.com");
        assert_eq!(entry["cert_id"], format!("sha256:{}", "ab".repeat(32)));
        assert_eq!(entry["ca_id"], format!("sha256:{}", "cd".repeat(32)));
        assert_eq!(entry["proposals_ike"], "aes256gcm16-prfsha384-ecp384");
        assert_eq!(entry["proposals_esp"], "aes256gcm16-ecp384");
        assert_eq!(entry["mode"], "split");
        assert_eq!(entry["remote_ts"], json!(["10.0.0.0/8", "172.16.0.0/12"]));
        assert_eq!(entry["dns"], json!(["10.10.0.1", "10.10.0.2"]));
        assert_eq!(entry["dpd_delay"], "45s");
        assert_eq!(entry["always_on"], true);
        assert_eq!(entry["enabled"], true);
        assert_eq!(entry["has_secrets"], false);
    }

    #[test]
    fn unreadable_config_lists_an_id_only_entry() {
        let dir = scratch_dir("unreadable");
        fs::create_dir(dir.join("niti-ghost.conf")).expect("dir");

        let listed = read_profiles(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["id"], "ghost");
        assert!(listed[0].get("gateway").is_none());
    }

    #[test]
    fn missing_directory_lists_nothing() {
        let dir = std::env::temp_dir().join(format!("niti-vpn-absent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(read_profiles(&dir).is_empty());
    }
}
