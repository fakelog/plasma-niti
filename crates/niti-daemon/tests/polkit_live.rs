use std::{path::Path, process::Command};

const ACTIONS: &[&str] = &[
    "org.niti.v1.connection.connect",
    "org.niti.v1.connection.disconnect",
    "org.niti.v1.connection.cancel",
    "org.niti.v1.connection.reconfigure",
    "org.niti.v1.connection.transfer-ownership",
    "org.niti.v1.profile.save",
    "org.niti.v1.profile.delete",
    "org.niti.v1.profile.connect",
    "org.niti.v1.profile.disconnect",
    "org.niti.v1.credential.import",
    "org.niti.v1.credential.delete",
    "org.niti.v1.credential.trust",
    "org.niti.v1.secret.authorize",
    "org.niti.v1.diagnostics.read",
    "org.niti.v1.policy.set",
];

#[test]
#[ignore = "starts real polkitd; live-service runs are outside project verification"]
fn real_polkit_registers_actions_and_fails_closed() {
    for command in ["bwrap", "dbus-daemon", "busctl"] {
        if Command::new(command).arg("--version").output().is_err() {
            eprintln!("capability skip: {command} is unavailable");
            return;
        }
    }
    if !Path::new("/usr/lib/polkit-1/polkitd").is_file() {
        eprintln!("capability skip: polkitd is unavailable");
        return;
    }

    let root = tempfile::tempdir().expect("temporary sandbox root");
    let actions = root.path().join("actions");
    let run = root.path().join("run");
    std::fs::create_dir(&actions).unwrap();
    std::fs::create_dir(&run).unwrap();
    let policy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../polkit/org.niti.v1.policy");
    std::fs::copy(&policy, actions.join("org.niti.v1.policy")).unwrap();
    let passwd = root.path().join("passwd");
    std::fs::write(
        &passwd,
        "root:x:0:0:root:/root:/bin/bash\n\
         polkitd:x:102:102:User for polkitd:/:/usr/bin/nologin\n\
         niti:x:102:102:Niti daemon:/var/lib/niti:/usr/bin/nologin\n\
         nobody:x:65534:65534:nobody:/:/usr/bin/nologin\n",
    )
    .unwrap();

    let script = r#"
set -eu
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/niti-live/bus
dbus-daemon --session --fork --print-address=1 --print-pid=1 \
  --address="$DBUS_SYSTEM_BUS_ADDRESS" >/tmp/niti-live/dbus-ready
DPID=$(tail -n1 /tmp/niti-live/dbus-ready)
busctl --system --timeout=10 \
  --match="type=signal,interface=org.freedesktop.DBus,member=NameOwnerChanged,arg0=org.freedesktop.PolicyKit1" \
  wait org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameOwnerChanged \
  >/tmp/niti-live/owner & WPID=$!
/usr/lib/polkit-1/polkitd --no-debug >/tmp/niti-live/polkit.log 2>&1 & PPID2=$!
cleanup() { kill "$PPID2" "$DPID" "$WPID" 2>/dev/null || true; }
trap cleanup EXIT
wait "$WPID"
SUBJ=$(busctl --system call org.freedesktop.DBus /org/freedesktop/DBus \
  org.freedesktop.DBus GetNameOwner s org.freedesktop.PolicyKit1 | awk '{print $2}' | tr -d '"')
for ACTION in $NITI_ACTIONS; do
  busctl --system --timeout=10 call org.freedesktop.PolicyKit1 \
    /org/freedesktop/PolicyKit1/Authority org.freedesktop.PolicyKit1.Authority \
    CheckAuthorization '(sa{sv})sa{ss}us' system-bus-name 1 name s "$SUBJ" \
    "$ACTION" 0 0 ''
done
if busctl --system --timeout=10 call org.freedesktop.PolicyKit1 \
  /org/freedesktop/PolicyKit1/Authority org.freedesktop.PolicyKit1.Authority \
  CheckAuthorization '(sa{sv})sa{ss}us' system-bus-name 1 name s "$SUBJ" \
  org.niti.v1.unknown 0 0 ''; then
  exit 21
fi
"#;

    let output = Command::new("bwrap")
        .args([
            "--dev-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-pid",
            "--uid",
            "102",
            "--gid",
            "102",
            "--bind",
        ])
        .arg(&actions)
        .arg("/usr/share/polkit-1/actions")
        .arg("--bind")
        .arg(&passwd)
        .arg("/etc/passwd")
        .args(["--dir", "/tmp/niti-live", "--bind"])
        .arg(&run)
        .arg("/tmp/niti-live")
        .args(["sh", "-c", script])
        .env("NITI_ACTIONS", ACTIONS.join(" "))
        .output()
        .expect("run isolated polkitd");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "sandbox failed: {stdout}\n{stderr}"
    );
    assert_eq!(
        stdout.matches("(bba{ss}) false false 0").count(),
        ACTIONS.len(),
        "{stdout}"
    );
    assert!(
        stderr.contains("Action org.niti.v1.unknown is not registered"),
        "{stderr}"
    );
    assert!(!stderr.contains("Only trusted callers"), "{stderr}");
}
