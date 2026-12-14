#![cfg(feature = "trust-fixture")]

//! MED-118: opt-in Arch integration test for `niti_helper::managed_trust::arch::LinkPlan`.
//!
//! Run only in the dedicated Arch KVM with `bwrap`, OpenSSL and `update-ca-trust`:
//! `cargo test --offline --locked -p niti-helper --features trust-fixture --test arch_links`.
//!
//! The whole file is compiled out without the feature, so the unprivileged `bwrap`
//! fixture never runs on a host that did not opt in. No real `/etc` is touched:
//! `update-ca-trust extract -o` writes into an isolated output tempdir bound into
//! the sandbox, and the live `certs` directory, the `cadir` snapshots and the
//! staging directory all live inside one scratch tempdir.

use std::fs::{self, File};
use std::os::unix::fs::{symlink, DirBuilderExt};
use std::path::Path;
use std::process::Command;

use niti_helper::errors::Error;
use niti_helper::managed_trust::arch::LinkPlan;
use tempfile::TempDir;

const CADIR: &str = "../../ca-certificates/extracted/cadir";
const FIXTURE_CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca.pem");
const FIXTURE_CLIENT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/client.pem");

fn extract(out: &Path, fixture_etc: &Path, empty_share: &Path) {
    fs::create_dir_all(out).unwrap();
    let status = Command::new("/usr/bin/bwrap")
        .args(["--unshare-all", "--die-with-parent", "--clearenv", "--setenv", "PATH", "/usr/bin"])
        .args(["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"])
        .args(["--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin"])
        .args(["--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64"])
        .arg("--ro-bind")
        .arg(empty_share)
        .arg("/usr/share/ca-certificates")
        .arg("--ro-bind")
        .arg(fixture_etc)
        .arg("/etc/ca-certificates")
        .arg("--bind")
        .arg(out)
        .arg("/out")
        .args(["/usr/bin/bash", "-c", "umask 022; exec /usr/bin/update-ca-trust extract -o /out"])
        .status()
        .expect("bwrap starts");
    if !status.success() {
        panic!("update-ca-trust extract failed with {status:?}");
    }
}

fn cadir_pem_name(cadir: &Path) -> String {
    let mut pem_names: Vec<String> = fs::read_dir(cadir)
        .expect("cadir is readable")
        .map(Result::unwrap)
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".pem"))
        .collect();
    pem_names.sort();
    assert_eq!(pem_names.len(), 1, "cadir must carry exactly one .pem file");
    pem_names.into_iter().next().expect("one pem name")
}

fn verify_leaf(certs_dir: &Path) -> bool {
    let output = Command::new("/usr/bin/openssl")
        .env_clear()
        .env("OPENSSL_CONF", "/dev/null")
        .arg("verify")
        // Pin verification to 2027-01-01 UTC, inside both fixture validity periods.
        .args(["-attime", "1798761600"])
        .arg("-no-CAfile")
        .arg("-no-CAstore")
        .arg("-CApath")
        .arg(certs_dir)
        .arg(FIXTURE_CLIENT)
        .output()
        .expect("openssl starts");
    match output.status.code() {
        Some(0) => true,
        Some(2) if String::from_utf8_lossy(&output.stderr).contains("error 20 at 0 depth") => false,
        _ => panic!("unexpected verification result: {output:?}"),
    }
}

#[test]
fn link_plan_publish_and_rollback_against_update_ca_trust_cadir() {
    let ca_pem = fs::read(FIXTURE_CA).unwrap();

    // Scratch root: the live certs dir, the real cadir, the previous snapshot
    // and the staging dir all share one filesystem.
    let root = TempDir::new().expect("scratch root");
    let root_path = root.path();

    let empty_share = root_path.join("share-empty");
    fs::create_dir_all(empty_share.join("trust-source")).expect("empty share dir");

    let fixture_etc_empty = root_path.join("etc-ca-empty");
    let fixture_etc_ca = root_path.join("etc-ca-ca");
    for fixture_etc in [&fixture_etc_empty, &fixture_etc_ca] {
        fs::create_dir_all(fixture_etc.join("trust-source/anchors"))
            .expect("fixture etc trust-source tree");
        fs::create_dir_all(fixture_etc.join("extracted")).expect("fixture etc extracted tree");
    }
    fs::write(fixture_etc_ca.join("trust-source/anchors/ca.pem"), ca_pem.clone())
        .expect("fixture ca anchor");

    let previous = root_path.join("previous");
    let extracted = root_path.join("etc/ca-certificates/extracted");
    extract(&previous, &fixture_etc_empty, &empty_share);
    extract(&extracted, &fixture_etc_ca, &empty_share);
    let previous_cadir = previous.join("cadir");
    assert!(fs::read_dir(&previous_cadir).unwrap().next().is_none());
    let real_cadir = extracted.join("cadir");

    let certs_dir = root_path.join("etc/ssl/certs");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&certs_dir).unwrap();
    // Foreign broken link: no general broken-link cleanup is part of the plan.
    symlink("nonexistent-foreign-target", certs_dir.join("foreign-broken"))
        .expect("foreign broken link");

    let staging_dir = root_path.join("staging");
    fs::DirBuilder::new().mode(0o700).create(&staging_dir).unwrap();

    let previous_file = File::open(&previous_cadir).expect("previous snapshot dir");
    let next_file = File::open(&real_cadir).expect("next snapshot dir at live location");
    let certs_file = File::open(&certs_dir).expect("live certs dir");
    let staging_file = File::open(&staging_dir).expect("staging dir");

    // Before publish the live directory matches the empty snapshot: no CA visible.
    assert_eq!(
        fs::read_dir(&certs_dir).expect("certs readable").count(),
        1,
        "only the foreign broken link is present before publish"
    );
    assert!(!verify_leaf(&certs_dir), "CA is not visible before publish");

    let plan = LinkPlan::prepare(&previous_file, &next_file, &certs_file, &staging_file)
        .expect("link plan against the two cadir snapshots");

    plan.publish().expect("publish applies the forward link transition");
    plan.publish().expect("publish is idempotent after the first application");

    let pem_name = cadir_pem_name(&real_cadir);
    let expected_target = format!("{CADIR}/{pem_name}");
    for entry in fs::read_dir(&real_cadir).unwrap() {
        let link_path = certs_dir.join(entry.unwrap().file_name());
        assert_eq!(fs::read_link(link_path).unwrap(), Path::new(&expected_target));
    }
    assert_eq!(
        fs::read(real_cadir.join(&pem_name)).expect("resolved cadir pem"),
        ca_pem,
        "resolved cadir pem matches the fixture source"
    );
    assert!(verify_leaf(&certs_dir), "CA is visible to OpenSSL after publish");

    // A foreign overwrite of a managed name is detected rather than applied, and
    // reverting the overwrite lets publish proceed again.
    let hash_names: Vec<String> = fs::read_dir(&certs_dir)
        .expect("certs readable")
        .map(Result::unwrap)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".0"))
        .collect();
    assert!(!hash_names.is_empty(), "cadir produced at least one hash link");
    let managed_hash = certs_dir.join(&hash_names[0]);
    fs::remove_file(&managed_hash).expect("drop managed hash link");
    fs::write(&managed_hash, b"foreign").expect("foreign overwrite of managed name");
    assert_eq!(
        plan.publish(),
        Err(Error::Conflict),
        "foreign change conflicts on publish instead of being applied"
    );
    assert_eq!(
        fs::read(&managed_hash).expect("foreign content survives publish conflict"),
        b"foreign",
        "foreign overwrite is left untouched on conflict"
    );
    fs::remove_file(&managed_hash).expect("drop foreign overwrite");
    symlink(expected_target.as_str(), &managed_hash).expect("restore managed hash link");
    assert_eq!(
        plan.publish(),
        Ok(()),
        "publish succeeds again once the managed link is restored"
    );

    plan.rollback().expect("rollback reverses the link transition");
    plan.rollback().expect("rollback is idempotent after the reversal");

    let mut after_rollback: Vec<String> = fs::read_dir(&certs_dir)
        .expect("certs readable")
        .map(Result::unwrap)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    after_rollback.sort();
    assert_eq!(
        after_rollback,
        vec!["foreign-broken".to_owned()],
        "certs returns to the empty snapshot after rollback"
    );
    assert!(
        fs::symlink_metadata(certs_dir.join("foreign-broken")).is_ok(),
        "foreign broken link survives rollback"
    );
    assert!(
        fs::metadata(certs_dir.join("foreign-broken")).is_err(),
        "foreign broken link still points nowhere after rollback"
    );
    assert!(!verify_leaf(&certs_dir), "CA is not visible after rollback");
}