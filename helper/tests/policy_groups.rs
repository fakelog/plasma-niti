use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde::Deserialize;
use serde_json::{json, Value};
use tempfile::tempdir;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/polkit-actions.json");
const BINARY: &str = env!("CARGO_BIN_EXE_niti-helper");
const SENTINEL: &str = "fixture-payload-sentinel";
const UNSAFE_ID: &str = "../fixture-payload-sentinel";
const UNKNOWN_GROUP: &str = "fixture-unknown-group";
const UNKNOWN_ACTION: &str = "fixture-unknown-action";

#[derive(Deserialize)]
struct Fixture {
    helper: BTreeMap<String, Row>,
}

#[derive(Deserialize)]
struct Row {
    argv1: String,
    active: String,
    protected: Vec<String>,
}

fn rows() -> Vec<Row> {
    let raw = std::fs::read_to_string(FIXTURE).expect("polkit action fixture is readable");
    let fixture: Fixture = serde_json::from_str(&raw).expect("polkit action fixture is JSON");
    let rows: Vec<Row> = fixture.helper.into_values()
        .filter(|row| cfg!(feature = "trust-arch") || row.argv1 != "trust-dispatch")
        .collect();
    assert!(!rows.is_empty(), "fixture declares no helper group");
    rows
}

fn protected(rows: &[Row]) -> Vec<&str> {
    rows.iter()
        .flat_map(|row| row.protected.iter().map(String::as_str))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Every field is unusable for every action, so a request that escapes its group
/// still cannot decode material, resolve a path, or reach a service.
fn call(argv1: &str, action: &str) -> Value {
    let body = json!({
        "action": action,
        "payload": {"id": UNSAFE_ID, "lines": 0, "filename": SENTINEL, "content_b64": SENTINEL},
    })
    .to_string();
    call_body(argv1, action, &body)
}

fn call_body(argv1: &str, action: &str, body: &str) -> Value {
    let tree = tempdir().expect("isolated working directory");
    let mut child = Command::new(BINARY)
        .arg(argv1)
        .env_clear()
        .current_dir(tree.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("helper binary starts");
    if (argv1, action) == ("vpn", "save") {
        // Require a read by the exec'd helper before sampling /proc, without sending the marker.
        let stdin = child.stdin.as_mut().unwrap();
        let capacity = rustix::pipe::fcntl_getpipe_size(&*stdin).unwrap();
        stdin.write_all(&vec![b' '; capacity + 1]).unwrap();
        let cmdline = fs::read(format!("/proc/{}/cmdline", child.id())).expect("helper argv");
        let environ = fs::read(format!("/proc/{}/environ", child.id())).expect("helper environment");
        assert!(cmdline == format!("{BINARY}\0vpn\0").as_bytes(), "unexpected helper argv");
        assert!(environ.is_empty(), "unexpected helper environment");
    }
    child
        .stdin
        .take()
        .expect("helper stdin is piped")
        .write_all(body.as_bytes())
        .expect("request body is written");
    let output = child.wait_with_output().expect("helper exits");
    assert!(fs::read_dir(tree.path()).unwrap().next().is_none(), "unexpected helper artifact");
    let stdout = std::str::from_utf8(&output.stdout).expect("helper stdout is UTF-8");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reply: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|_| panic!("{argv1}/{action}: stdout is not one JSON reply"));
    let ok = reply
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| panic!("{argv1}/{action}: reply has no boolean ok"));
    assert_eq!(
        output.status.success(),
        ok,
        "{argv1}/{action}: exit status disagrees with ok"
    );
    assert!(
        !stdout.contains(SENTINEL) && !stderr.contains(SENTINEL) && !reply.to_string().contains(SENTINEL),
        "{argv1}/{action}: reply leaks the request payload"
    );
    reply
}

fn assert_refused(argv1: &str, action: &str, expected: &str, reply: &Value) {
    assert_eq!(
        reply.get("ok").and_then(Value::as_bool),
        Some(false),
        "{argv1}/{action}: refusal is not reported as a failure"
    );
    assert_eq!(
        reply.get("error").and_then(Value::as_str),
        Some(expected),
        "{argv1}/{action}: unexpected error code"
    );
    assert!(
        reply.get("data").is_none(),
        "{argv1}/{action}: refusal carries data"
    );
    assert!(
        reply
            .get("detail")
            .and_then(Value::as_str)
            .is_some_and(|detail| !detail.trim().is_empty()),
        "{argv1}/{action}: refusal has no detail"
    );
}

#[test]
fn trust_dispatch_never_falls_back_to_direct_writes() {
    let body = r#"{"action":"trust_dispatch","payload":{"launch_id":"c45dc20c-ae92-4e42-a4bf-079676034cbc"}}"#;
    let expected = if cfg!(feature = "trust-arch") { "failed" } else { "invalid_request" };
    let group = "trust-dispatch";
    assert_refused(group, "trust_dispatch", expected, &call_body(group, "trust_dispatch", body));
    for legacy in ["cert", "cert-read", "trust", "trust-read"] {
        for action in ["list", "import", "delete", "add", "remove", "trust_dispatch"] {
            assert_refused(legacy, action, "invalid_request", &call(legacy, action));
        }
    }
    if cfg!(feature = "trust-arch") {
        for action in ["add", "remove", "list"] {
            assert_refused(group, action, "invalid_request", &call(group, action));
        }
        let duplicate = body.replace("\"payload\":", "\"payload\":{},\"payload\":");
        assert_refused(group, "trust_dispatch", "invalid_arg", &call_body(group, "trust_dispatch", &duplicate));
    }
}

#[test]
fn protected_actions_only_advance_in_their_authenticated_group() {
    let rows = rows();
    let all = protected(&rows);
    assert!(!all.is_empty(), "fixture declares no protected action");

    let mut advanced = BTreeSet::new();
    for row in &rows {
        let passwordless = row.active == "yes";
        for action in &all {
            let own = !passwordless && row.protected.iter().any(|entry| entry.as_str() == *action);
            if own {
                advanced.insert(*action);
            }
            let expected = if own { "invalid_arg" } else { "invalid_request" };
            let reply = call(&row.argv1, action);
            assert_refused(&row.argv1, action, expected, &reply);
        }
    }
    assert_eq!(
        advanced,
        all.iter().copied().collect::<BTreeSet<_>>(),
        "a protected action never reaches its authenticated group"
    );
}

#[test]
fn unknown_actions_and_groups_are_invalid_requests() {
    let rows = rows();
    let mut actions = protected(&rows);
    actions.push(UNKNOWN_ACTION);

    for row in &rows {
        let reply = call(&row.argv1, UNKNOWN_ACTION);
        assert_refused(&row.argv1, UNKNOWN_ACTION, "invalid_request", &reply);

        let argv1 = format!("{}-x", row.argv1);
        for action in &actions {
            let reply = call(&argv1, action);
            assert_refused(&argv1, action, "invalid_request", &reply);
        }
    }
    for action in &actions {
        let reply = call(UNKNOWN_GROUP, action);
        assert_refused(UNKNOWN_GROUP, action, "invalid_request", &reply);
    }
}

#[test]
fn vpn_save_refuses_documented_secret_fields_via_stdin() {
    for field in ["eap_secret", "password", "content_b64", "private_key", "key_pem"] {
        let body = json!({"action":"save", "payload":{(field): SENTINEL}});
        let reply = call_body("vpn", "save", &body.to_string());
        assert_refused("vpn", "save", "invalid_arg", &reply);
        assert!(reply["detail"] == format!("Поле {field} не принимается."));
    }
}
