//! Opt-in Arch integration test for `niti_helper::managed_trust::arch::Publication`.
//!
//! Run only in the dedicated Arch KVM with `bwrap`, OpenSSL and `update-ca-trust`:
//! `cargo test --offline --locked -p niti-helper --features arch-integration --test arch_links`.
//!
//! The whole file is compiled out without the feature, so the unprivileged `bwrap`
//! fixture never runs on a host that did not opt in. No real `/etc` is touched:
//! `update-ca-trust extract -o` writes into an isolated output tempdir bound into
//! the sandbox, and the live `certs` directory, the `cadir` snapshots and the
//! staging directory all live inside one scratch tempdir.

use std::fs::{self, File};
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use niti_helper::errors::Error;
use niti_helper::managed_trust::arch::Publication;
use niti_helper::managed_trust::{
    filesystem::{read_arch_inventory, read_arch_receipt, ArchBackend, FixtureBackend},
    transaction::{resolve, set_trust, Backend, Change, Outcome, Pending},
};
use tempfile::TempDir;

const CADIR: &str = "../../ca-certificates/extracted/cadir";
const CANDIDATES: &str = "etc/niti/providers.d/trust-store/candidates";
const ANCHORS: &str = "etc/ca-certificates/trust-source/anchors";
const STATE: &str = "var/lib/niti-trust/state";
const WORK: &str = "etc/ca-certificates/.niti-work";

fn system_tree() -> TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir_in("/tmp").unwrap()
}
const FIXTURE_CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca.pem");
const FIXTURE_CLIENT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/client.pem");

fn addition() -> Change {
    Change {
        operation_id: "arch-add".into(),
        credential_id: "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a".into(),
        trusted: true,
    }
}

fn extract(out: &Path, fixture_etc: &Path, share: &Path) {
    fs::create_dir_all(out).unwrap();
    let status = Command::new("/usr/bin/bwrap")
        .args(["--unshare-all", "--die-with-parent", "--clearenv", "--setenv", "PATH", "/usr/bin"])
        .args(["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"])
        .args(["--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin"])
        .args(["--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64"])
        .arg("--ro-bind")
        .arg(share)
        .arg("/usr/share/ca-certificates")
        .arg("--ro-bind")
        .arg(fixture_etc.join("trust-source"))
        .arg("/etc/ca-certificates/trust-source")
        .arg("--bind")
        .arg(out)
        .arg("/out")
        .args(["/usr/bin/bash", "-c", "umask 022; exec /usr/bin/update-ca-trust extract -o /out"])
        .status().unwrap();
    assert!(status.success());
}

fn generator(base: &Path, initialize: bool) -> Result<FixtureBackend, Error> {
    FixtureBackend::generate_arch(&File::open(base).unwrap(), initialize)
}

fn provision_state(base: &Path) {
    let state = base.join(STATE);
    fs::set_permissions(state.parent().unwrap(), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(state, fs::Permissions::from_mode(0o2750)).unwrap();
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
    const CHILD: &str = "NITI_TEST_ARCH_EXCHANGE";
    if let Ok(stage) = std::env::var(CHILD) {
        let ca = File::open("etc/ca-certificates").unwrap();
        let certs = File::open("etc/ssl/certs").unwrap();
        let work = File::open("work").unwrap();
        let mut plan = Publication::reopen(&ca, &certs, &work, &addition()).unwrap();
        if stage == "partial" {
            use rustix::fs::{renameat_with, RenameFlags};
            renameat_with(&ca, "extracted", &work, "next", RenameFlags::EXCHANGE).unwrap();
            let staging = File::open("work/links").unwrap();
            let name = fs::read_dir("work/links").unwrap().next().unwrap().unwrap().file_name();
            renameat_with(&staging, &name, &certs, &name, RenameFlags::NOREPLACE).unwrap();
        } else {
            assert_eq!(stage, "full");
            plan.publish().unwrap();
        }
        std::process::exit(0);
    }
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

    let ca = root_path.join("etc/ca-certificates");
    let work = root_path.join("work");
    let extracted = ca.join("extracted");
    let next = work.join("next");
    for dir in [&ca, &work, &extracted, &next] {
        fs::DirBuilder::new().recursive(true).mode(0o755).create(dir).unwrap();
    }
    extract(&extracted, &fixture_etc_empty, &empty_share);
    extract(&next, &fixture_etc_ca, &empty_share);
    let real_cadir = extracted.join("cadir");
    assert!(fs::read_dir(&real_cadir).unwrap().next().is_none());
    let bundles = ["tls-ca-bundle.pem", "email-ca-bundle.pem", "objsign-ca-bundle.pem",
        "ca-bundle.trust.crt", "edk2-cacerts.bin", "java-cacerts.jks"];
    let read_outputs = |dir: &Path| bundles.map(|name| fs::read(dir.join(name)).unwrap());
    let old_outputs = read_outputs(&extracted);
    let new_outputs = read_outputs(&next);
    assert_ne!(old_outputs, new_outputs);

    let certs_dir = root_path.join("etc/ssl/certs");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&certs_dir).unwrap();
    // Foreign broken link: no general broken-link cleanup is part of the plan.
    symlink("nonexistent-foreign-target", certs_dir.join("foreign-broken"))
        .expect("foreign broken link");

    let staging_dir = work.join("links");
    fs::DirBuilder::new().mode(0o700).create(&staging_dir).unwrap();

    let java = certs_dir.join("java/cacerts");
    fs::DirBuilder::new().mode(0o755).create(certs_dir.join("java")).unwrap();
    let ca_file = File::open(&ca).unwrap();
    let work_file = File::open(&work).unwrap();
    let certs_file = File::open(&certs_dir).expect("live certs dir");
    let prepare = || Publication::prepare(&ca_file, &certs_file, &work_file, &addition());
    let reopen = || Publication::reopen(&ca_file, &certs_file, &work_file, &addition()).unwrap();
    symlink("foreign", &java).unwrap();
    assert!(matches!(prepare(), Err(Error::Conflict)));
    assert_eq!(fs::read_link(&java).unwrap(), Path::new("foreign"));
    fs::remove_file(&java).unwrap();
    symlink("../../../ca-certificates/extracted/java-cacerts.jks", &java).unwrap();
    fs::write(next.join("unexpected"), b"foreign").unwrap();
    assert!(matches!(prepare(), Err(Error::Conflict)));
    fs::remove_file(next.join("unexpected")).unwrap();
    assert!(!verify_leaf(&certs_dir), "CA is not visible before publish");

    let prepared_name = cadir_pem_name(&next.join("cadir"));
    let expected_target = format!("{CADIR}/{prepared_name}");
    symlink(&expected_target, staging_dir.join(&prepared_name)).unwrap();
    let expected_names: Vec<_> = fs::read_dir(next.join("cadir")).unwrap()
        .map(|entry| entry.unwrap().file_name()).collect();
    let check_links = |published: bool| {
        let (populated, empty) = if published { (&certs_dir, &staging_dir) } else { (&staging_dir, &certs_dir) };
        for name in &expected_names {
            assert_eq!(fs::read_link(populated.join(name)).unwrap(), Path::new(&expected_target));
            assert_eq!(fs::symlink_metadata(empty.join(name)).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        }
        assert_eq!(fs::read_dir(&certs_dir).unwrap().count(), 2 + if published { expected_names.len() } else { 0 });
        assert_eq!(fs::read_dir(&staging_dir).unwrap().count(), if published { 0 } else { expected_names.len() });
        assert_eq!(fs::read_link(certs_dir.join("foreign-broken")).unwrap(), Path::new("nonexistent-foreign-target"));
    };
    drop(prepare().unwrap());
    check_links(false);
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.current_dir(root_path).env_clear().env(CHILD, "partial")
        .args(["--exact", std::thread::current().name().unwrap()]);
    if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
        child.env("LD_LIBRARY_PATH", path);
    }
    assert!(child.status().unwrap().success());
    assert_eq!(read_outputs(&extracted), new_outputs);
    assert_eq!(fs::read_dir(&certs_dir).unwrap().count(), 3);
    reopen().rollback().unwrap();
    check_links(false);
    assert_eq!(read_outputs(&extracted), old_outputs);
    assert!(!verify_leaf(&certs_dir));
    assert!(child.env(CHILD, "full").status().unwrap().success());
    check_links(true);
    assert_eq!(read_outputs(&extracted), new_outputs);
    assert_eq!(read_outputs(&next), old_outputs);
    assert_eq!(fs::read(&java).unwrap(), new_outputs[5]);
    let mut plan = reopen();
    plan.publish().expect("publish is idempotent after the first application");

    let pem_name = cadir_pem_name(&real_cadir);
    check_links(true);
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

    drop(plan);
    reopen().rollback().expect("rollback reverses the link transition");
    check_links(false);
    reopen().rollback().expect("rollback is idempotent after the reversal");
    check_links(false);
    assert_eq!(read_outputs(&extracted), old_outputs);
    assert_eq!(fs::read(&java).unwrap(), old_outputs[5]);
    assert!(fs::read_dir(&real_cadir).unwrap().next().is_none());

    let mut after_rollback: Vec<String> = fs::read_dir(&certs_dir)
        .expect("certs readable")
        .map(Result::unwrap)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    after_rollback.sort();
    assert_eq!(
        after_rollback,
        vec!["foreign-broken".to_owned(), "java".to_owned()],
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
    fs::rename(next.join("java-cacerts.jks"), work.join("saved-jks")).unwrap();
    fs::write(next.join("java-cacerts.jks"), b"changed").unwrap();
    fs::set_permissions(next.join("java-cacerts.jks"), fs::metadata(work.join("saved-jks")).unwrap().permissions()).unwrap();
    assert!(matches!(Publication::reopen(&ca_file, &certs_file, &work_file, &addition()), Err(Error::Conflict)));
    assert_eq!(read_outputs(&extracted), old_outputs);
}

#[test]
fn journal_decides_arch_recovery_after_process_exit() {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    const STAGE: &str = "NITI_ARCH_JOURNAL_CHILD";
    let change = addition();
    if let Ok(stage) = std::env::var(STAGE) {
        let mut writer = ArchBackend::for_claim(&File::open(".").unwrap(), &change, false).unwrap();
        if stage == "pending" {
            let pem = writer.source(&change.credential_id).unwrap().unwrap();
            writer.prepare_change(&Pending { change: change.clone(), previous_anchor: None }, Some(&pem)).unwrap();
            writer.replace_anchor(&change.credential_id, Some(&pem)).unwrap();
            writer.refresh_trust().unwrap();
        } else {
            assert_eq!(stage, "applied");
            assert_eq!(set_trust(&mut writer, &change), Ok(Outcome::Applied));
        }
        std::process::exit(0);
    }

    for stage in ["pending", "applied"] {
        let tree = system_tree();
        let base = tree.path();
        let name = format!("niti-{}.pem", change.credential_id.strip_prefix("sha256:").unwrap());
        for path in [CANDIDATES, ANCHORS, STATE,
            "etc/ca-certificates/extracted", "etc/ssl/certs/java", "usr/share/ca-certificates/trust-source",
            "empty/trust-source/anchors"] {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(base.join(path)).unwrap();
        }
        provision_state(base);
        let pem = fs::read(FIXTURE_CA).unwrap();
        File::options().write(true).create_new(true).mode(0o600)
            .open(base.join(CANDIDATES).join(&name)).unwrap().write_all(&pem).unwrap();
        let certs = base.join("etc/ssl/certs");
        let java = certs.join("java/cacerts");
        symlink("../../../ca-certificates/extracted/java-cacerts.jks", &java).unwrap();
        let extracted = base.join("etc/ca-certificates/extracted");
        extract(&extracted, &base.join("empty"), &base.join("usr/share/ca-certificates"));
        let original = fs::read(&java).unwrap();
        fs::set_permissions(base.join("etc/ca-certificates"), fs::Permissions::from_mode(0o2755)).unwrap();
        let anchor = base.join(ANCHORS).join(&name);
        let candidates = base.join(CANDIDATES);
        let moved = base.join("moved-candidates");
        fs::rename(&candidates, &moved).unwrap();
        symlink(&moved, &candidates).unwrap();
        assert!(matches!(generator(base, true), Err(Error::ServiceUnavailable)));
        assert!(!anchor.try_exists().unwrap());
        assert!(!base.join(STATE).join("journal.json").try_exists().unwrap());
        fs::remove_file(&candidates).unwrap();
        fs::rename(moved, &candidates).unwrap();
        let root = File::open(base).unwrap();
        assert_eq!(read_arch_receipt(&root, &change), Err(Error::ServiceUnavailable));
        assert_eq!(read_arch_inventory(&root), Err(Error::ServiceUnavailable));
        for resolve_only in [false, true] {
            assert!(ArchBackend::for_claim(&root, &change, resolve_only).is_err());
            assert!(!base.join(STATE).join("journal.json").try_exists().unwrap());
        }
        let mut failed = generator(base, true).unwrap();
        assert_eq!(read_arch_receipt(&root, &change), Err(Error::ServiceUnavailable));
        assert_eq!(read_arch_inventory(&root), Err(Error::ServiceUnavailable));
        assert_eq!(base.join(WORK).metadata().unwrap().permissions().mode() & 0o7777, 0o700);
        let denied_output = base.join(WORK).join("next");
        fs::set_permissions(&denied_output, fs::Permissions::from_mode(0o500)).unwrap();
        assert_eq!(set_trust(&mut failed, &change), Err(Error::ServiceUnavailable));
        assert!(failed.pending().unwrap().is_none());
        assert!(failed.finished(&change.operation_id).unwrap().is_none());
        assert!(!anchor.try_exists().unwrap());
        assert_eq!(fs::read(&java).unwrap(), original);
        assert!(!verify_leaf(&certs));
        fs::set_permissions(denied_output, fs::Permissions::from_mode(0o700)).unwrap();
        drop(failed);
        assert_eq!(read_arch_receipt(&root, &change), Ok(None));
        let rows = read_arch_inventory(&root).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id, change.credential_id);
        assert!(rows[0].source_available && !rows[0].managed_anchor);
        let canceled = Change { operation_id: "canceled".into(), ..change.clone() };
        let mut resolver = ArchBackend::for_claim(&root, &canceled, true).unwrap();
        assert_eq!(resolve(&mut resolver, &canceled).unwrap().outcome, Ok(Outcome::NotApplied));
        drop(resolver);
        let mut replay = ArchBackend::for_claim(&root, &canceled, false).unwrap();
        assert_eq!(set_trust(&mut replay, &canceled), Err(Error::Failed));
        assert_eq!(replay.finished("canceled").unwrap().unwrap().outcome, Ok(Outcome::NotApplied));
        assert!(!anchor.try_exists().unwrap());
        drop(replay);
        let sentinel = base.join(WORK).join("foreign");
        fs::write(&sentinel, b"preserve").unwrap();
        fs::write(base.join(WORK).join(".niti-temp-1-0"), b"partial").unwrap();
        let retired = base.join("etc/ca-certificates/.niti-retired");
        let preserved = base.join("etc/ca-certificates/.niti-preserved");
        let mut refused = generator(base, false).unwrap();
        symlink(&candidates, &preserved).unwrap();
        assert_eq!(set_trust(&mut refused, &change), Err(Error::ServiceUnavailable));
        assert_eq!(fs::read(&sentinel).unwrap(), b"preserve");
        assert!(!retired.try_exists().unwrap());
        assert_eq!(fs::read(candidates.join(&name)).unwrap(), pem);
        assert!(refused.pending().unwrap().is_none());
        fs::remove_file(&preserved).unwrap();
        drop(refused);
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.current_dir(base).env_clear().env(STAGE, stage)
            .args(["--exact", std::thread::current().name().unwrap()]);
        if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
            child.env("LD_LIBRARY_PATH", path);
        }
        assert!(child.status().unwrap().success());
        let image = base.join(STATE).join("journal.json");
        let before = fs::read(&image).unwrap();
        assert_eq!(image.metadata().unwrap().permissions().mode() & 0o7777, 0o640);
        let result = read_arch_receipt(&root, &change).unwrap();
        if stage == "pending" {
            assert_eq!(result, None);
            assert_eq!(read_arch_inventory(&root), Err(Error::ServiceUnavailable));
        } else {
            let rows = read_arch_inventory(&root).unwrap();
            assert_eq!(rows.len(), 1);
            assert!(rows[0].source_available && rows[0].managed_anchor);
            let receipt = result.unwrap();
            assert_eq!(receipt.change, change);
            assert_eq!(receipt.outcome, Ok(Outcome::Applied));
        }
        assert_eq!(fs::read(&image).unwrap(), before);
        assert!(!retired.try_exists().unwrap());
        let saved = fs::read_dir(&preserved).unwrap().next().unwrap().unwrap().path();
        assert_eq!(fs::read(saved.join("foreign")).unwrap(), b"preserve");
        assert_eq!(fs::read(saved.join(".niti-temp-1-0")).unwrap(), b"partial");
        assert!(verify_leaf(&certs));
        let published = fs::read(&java).unwrap();
        assert_eq!(extracted.metadata().unwrap().permissions().mode() & 0o777, 0o755);
        assert_ne!(published, original);
        assert_eq!(fs::read(&anchor).unwrap(), pem);
        assert_eq!(anchor.metadata().unwrap().permissions().mode() & 0o777, 0o644);
        let store = File::open(base).unwrap();
        let ca = File::open(base.join("etc/ca-certificates")).unwrap();
        let links = File::open(&certs).unwrap();
        let work = base.join(WORK);
        let reopen = |request: &Change| FixtureBackend::open_arch(&store, request);
        for wrong in [
            Change { operation_id: "other".into(), ..change.clone() },
            Change { trusted: false, ..change.clone() },
            Change { credential_id: format!("sha256:{}", "0".repeat(64)), ..change.clone() },
        ] {
            assert!(matches!(reopen(&wrong), Err(Error::Conflict)));
        }
        let applied = stage == "applied";
        if !applied {
            assert!(FixtureBackend::generate_arch(&store, false).is_err());
            assert!(ArchBackend::for_claim(&store, &change, false).is_err());
            assert!(ArchBackend::for_claim(&store, &canceled, true).is_err());
            let offline = base.join("offline-candidates");
            fs::rename(&candidates, &offline).unwrap();
            symlink(base.join(ANCHORS), &candidates).unwrap();
            assert!(matches!(ArchBackend::for_claim(&store, &change, true), Err(Error::ServiceUnavailable)));
            assert_eq!(fs::read(&anchor).unwrap(), pem);
            assert_eq!(fs::read(offline.join(&name)).unwrap(), pem);
            fs::remove_file(&candidates).unwrap();
            drop(ArchBackend::for_claim(&store, &change, true).unwrap());
            fs::rename(offline, &candidates).unwrap();
            assert!(!retired.try_exists().unwrap());
            let ssl = base.join("etc/ssl");
            let moved = base.join("moved-ssl");
            fs::rename(&ssl, &moved).unwrap();
            symlink(&moved, &ssl).unwrap();
            assert!(matches!(reopen(&change), Err(Error::Conflict)));
            fs::remove_file(&ssl).unwrap();
            fs::rename(moved, ssl).unwrap();
            assert_eq!(fs::read(&anchor).unwrap(), pem);
            assert!(verify_leaf(&certs));
            let other = base.join("other-work");
            for dir in ["links", "next"] {
                fs::DirBuilder::new().recursive(true).mode(0o700).create(other.join(dir)).unwrap();
            }
            extract(&other.join("next"), &base.join("empty"), &base.join("usr/share/ca-certificates"));
            drop(Publication::prepare(&ca, &links, &File::open(&other).unwrap(), &change).unwrap());
            let original_work = base.join("original-work");
            fs::rename(&work, &original_work).unwrap();
            symlink(&original_work, &work).unwrap();
            assert!(matches!(reopen(&change), Err(Error::Conflict)));
            fs::remove_file(&work).unwrap();
            fs::rename(&other, &work).unwrap();
            assert!(matches!(reopen(&change), Err(Error::Conflict)));
            fs::rename(&work, other).unwrap();
            fs::rename(original_work, &work).unwrap();
            assert_eq!(fs::read(&anchor).unwrap(), pem);
            assert!(verify_leaf(&certs));
        }
        let jks = extracted.join("java-cacerts.jks");
        let saved = base.join("saved-jks");
        fs::rename(&jks, &saved).unwrap();
        assert!(matches!(reopen(&change), Err(Error::Conflict)));
        assert_eq!(fs::read(&anchor).unwrap(), pem);
        fs::rename(saved, jks).unwrap();
        let expected = if applied { Ok(Outcome::Applied) } else { Err(Error::Failed) };
        let mut writer = if applied {
            reopen(&change).unwrap()
        } else {
            let mut resolver = ArchBackend::for_claim(&store, &change, true).unwrap();
            assert!(resolver.pending().unwrap().is_some());
            assert!(verify_leaf(&certs));
            assert_eq!(resolve(&mut resolver, &change).unwrap().outcome, expected);
            resolver
        };
        assert!(writer.pending().unwrap().is_none());
        assert_eq!(writer.finished(&change.operation_id).unwrap().unwrap().outcome, expected);
        assert_eq!(verify_leaf(&certs), applied);
        assert_eq!(anchor.try_exists().unwrap(), applied);
        assert_eq!(fs::read(&java).unwrap(), if applied { published } else { original });
        assert_eq!(set_trust(&mut writer, &change), expected);
        assert_eq!(verify_leaf(&certs), applied);
        drop(writer);
        if applied {
            fs::rename(&anchor, base.join("missing-anchor")).unwrap();
            assert!(matches!(reopen(&change), Err(Error::Conflict)));
            fs::rename(base.join("missing-anchor"), &anchor).unwrap();
            let vendor = base.join("usr/share/ca-certificates");
            let offline = base.join("offline-vendor");
            fs::rename(&vendor, &offline).unwrap();
            let previous = fs::read(work.join("next/java-cacerts.jks")).unwrap();
            let mut remove = generator(base, false).unwrap();
            assert_eq!(set_trust(&mut remove, &change), Ok(Outcome::Applied));
            assert!(!retired.try_exists().unwrap());
            assert_eq!(fs::read(work.join("next/java-cacerts.jks")).unwrap(), previous);
            fs::rename(offline, vendor).unwrap();
            let removal = Change { operation_id: "arch-remove".into(), trusted: false, ..change.clone() };
            let duplicate = base.join(ANCHORS).join(format!("niti-{}.pem", "0".repeat(64)));
            File::options().write(true).create_new(true).mode(0o600)
                .open(&duplicate).unwrap().write_all(&pem).unwrap();
            let journal = base.join(STATE).join("journal.json");
            let before = fs::read(&journal).unwrap();
            assert_eq!(set_trust(&mut remove, &removal), Err(Error::ServiceUnavailable));
            assert_eq!(fs::read(&journal).unwrap(), before);
            assert_eq!(fs::read(work.join("next/java-cacerts.jks")).unwrap(), previous);
            assert_eq!(fs::read(&anchor).unwrap(), pem);
            assert!(verify_leaf(&certs));
            fs::remove_file(duplicate).unwrap();
            fs::create_dir(&retired).unwrap();
            fs::set_permissions(&retired, fs::Permissions::from_mode(0o2700)).unwrap();
            assert_eq!(set_trust(&mut remove, &removal), Ok(Outcome::Applied));
            assert_eq!(retired.metadata().unwrap().permissions().mode() & 0o7777, 0o700);
            assert_eq!(fs::read_dir(&retired).unwrap().count(), 1);
            assert!(!anchor.try_exists().unwrap());
            assert!(!verify_leaf(&certs));
            assert_eq!(fs::read(&java).unwrap(), previous);
            assert_eq!(fs::read(base.join(CANDIDATES).join(&name)).unwrap(), pem);
        }
    }
}

#[test]
fn removing_niti_anchor_respects_vendor_trust_and_local_distrust() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    for blocked in [false, true] {
        let tree = system_tree();
        let base = tree.path();
        for path in [CANDIDATES, ANCHORS, STATE, "etc/ssl/certs/java",
            "etc/ca-certificates/trust-source/blocklist",
            "etc/ca-certificates/extracted", "usr/share/ca-certificates/trust-source/anchors", "empty/trust-source/anchors",
            "empty-share/trust-source"] {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(base.join(path)).unwrap();
        }
        provision_state(base);
        let certs = base.join("etc/ssl/certs");
        symlink("../../../ca-certificates/extracted/java-cacerts.jks", certs.join("java/cacerts")).unwrap();
        let ca = base.join("etc/ca-certificates");
        let extracted = ca.join("extracted");
        extract(&extracted, &base.join("empty"), &base.join("empty-share"));
        let change = addition();
        let name = format!("niti-{}.pem", change.credential_id.strip_prefix("sha256:").unwrap());
        let pem = fs::read(FIXTURE_CA).unwrap();
        File::options().write(true).create_new(true).mode(0o600)
            .open(base.join(CANDIDATES).join(&name)).unwrap().write_all(&pem).unwrap();
        let mut add = generator(base, true).unwrap();
        assert_eq!(set_trust(&mut add, &change), Ok(Outcome::Applied));
        drop(add);
        assert!(verify_leaf(&certs));

        let anchor = base.join(ANCHORS).join(&name);
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o600)).unwrap();
        let interrupted = Change { operation_id: "interrupt-remove".into(), trusted: false, ..change.clone() };
        let mut writer = generator(base, false).unwrap();
        if blocked {
            fs::rename(base.join(WORK), base.join("retired")).unwrap();
            fs::set_permissions(&ca, fs::Permissions::from_mode(0o500)).unwrap();
            assert_eq!(writer.prepare_change(&Pending {
                change: interrupted.clone(), previous_anchor: Some(pem.clone()),
            }, None), Err(Error::Failed));
            assert!(!base.join(WORK).try_exists().unwrap());
            assert!(writer.pending().unwrap().is_none());
            fs::set_permissions(&ca, fs::Permissions::from_mode(0o700)).unwrap();
        }
        writer.prepare_change(&Pending {
            change: interrupted.clone(), previous_anchor: Some(pem.clone()),
        }, None).unwrap();
        if blocked {
            writer.replace_anchor(&change.credential_id, None).unwrap();
        }
        drop(writer);
        fs::write(base.join(WORK).join("input/foreign"), b"before-recovery").unwrap();
        let recovered = FixtureBackend::open_arch(&File::open(base).unwrap(), &interrupted).unwrap();
        drop(recovered);
        assert_eq!(fs::read(&anchor).unwrap(), pem);
        assert_eq!(anchor.metadata().unwrap().permissions().mode() & 0o777, 0o600);

        let vendor = base.join("usr/share/ca-certificates/trust-source/anchors/vendor.pem");
        let block = ca.join("trust-source/blocklist/admin.pem");
        fs::write(&vendor, &pem).unwrap();
        if blocked {
            fs::write(&block, &pem).unwrap();
        }
        let removal = Change { operation_id: "arch-remove".into(), trusted: false, ..change };
        fs::rename(base.join(CANDIDATES), base.join("offline")).unwrap();
        let mut remove = generator(base, false).unwrap();
        assert_eq!(set_trust(&mut remove, &removal), Ok(Outcome::Applied));
        assert!(!base.join(ANCHORS).join(&name).try_exists().unwrap());
        assert!(!base.join(CANDIDATES).try_exists().unwrap());
        assert_eq!(fs::read(base.join("offline").join(&name)).unwrap(), pem);
        assert_eq!(verify_leaf(&certs), !blocked);
        let saved = fs::read_dir(ca.join(".niti-preserved")).unwrap().next().unwrap().unwrap().path();
        assert_eq!(fs::read(saved.join("input/foreign")).unwrap(), b"before-recovery");
        drop(remove);
        fs::write(base.join(WORK).join("next/foreign"), b"nested").unwrap();
        fs::rename(base.join("offline"), base.join(CANDIDATES)).unwrap();
        let mut again = generator(base, false).unwrap();
        let readd = Change { operation_id: "readd".into(), trusted: true, ..removal };
        assert_eq!(set_trust(&mut again, &readd), Ok(Outcome::Applied));
        let nested = fs::read_dir(ca.join(".niti-preserved")).unwrap()
            .map(|entry| entry.unwrap().path().join("next/foreign"))
            .find(|path| path.try_exists().unwrap()).unwrap();
        assert_eq!(fs::read(nested).unwrap(), b"nested");
        assert_eq!(fs::read(base.join(CANDIDATES).join(&name)).unwrap(), pem);
        assert_eq!(verify_leaf(&certs), !blocked);
        assert_eq!(fs::read(vendor).unwrap(), pem);
        if blocked {
            assert_eq!(fs::read(block).unwrap(), pem);
        }
    }
}