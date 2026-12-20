use serde_json::{json, Value};
use std::process::Command;

#[test]
fn legacy_environment_and_positional_passwords_are_rejected_before_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let absent = format!("unix:path={}/absent", dir.path().display());
    for (legacy, option, error) in [
        (true, "--stdin", "invalid_arg"),
        (false, "--unsupported", "invalid_arg"),
        (false, "--stdin", "service_unavailable"),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_niti-network"));
        command
            .env_clear()
            .env("HOME", dir.path())
            .env("DBUS_SYSTEM_BUS_ADDRESS", &absent)
            .env("DBUS_SESSION_BUS_ADDRESS", &absent)
            .args(["wifi_connect", "Lab", "wlan9", option]);
        if legacy {
            command.env("NITI_SECRET_B64", "");
        }
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            json!({"success": false, "error": error})
        );
    }
}
