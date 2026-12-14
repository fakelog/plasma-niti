use niti_secrets::{machine::{Grant, Purpose, Store}, Failure};
use std::{fs::{self, File, Permissions}, os::unix::fs::{symlink, PermissionsExt}};

const REFERENCE: [u8; 32] = [0xab; 32];

fn directory() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn refuse(_: &[u8]) -> Result<(), Failure> {
    panic!("unauthorized credential dispatch")
}

#[test]
fn machine_permit_selects_only_its_provisioned_purpose_and_reference() {
    let dir = directory();
    let store = Store::new(File::open(dir.path()).unwrap()).unwrap();
    for (purpose, prefix, byte) in [
        (Purpose::WifiPsk, "wifi-psk", 1),
        (Purpose::WifiEap, "wifi-eap", 2),
        (Purpose::VpnEap, "vpn-eap", 3),
    ] {
        let path = dir.path().join(format!("niti.{prefix}.{}", "ab".repeat(32)));
        fs::write(&path, [byte; 4096]).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
        let (_grant, permit) = Grant::issue(purpose, REFERENCE);
        let mut applied = false;
        store.apply(permit, |bytes| {
            assert!(bytes == [byte; 4096]);
            applied = true;
            Ok(())
        }).unwrap();
        assert!(applied);
        let (_grant, other) = Grant::issue(purpose, [0; 32]);
        assert_eq!(store.apply(other, refuse), Err(Failure::ServiceUnavailable));
        let (grant, permit) = Grant::issue(purpose, REFERENCE);
        grant.revoke();
        assert_eq!(store.apply(permit, refuse), Err(Failure::AuthRequired));
        let (grant, permit) = Grant::issue(purpose, REFERENCE);
        drop(grant);
        assert_eq!(store.apply(permit, refuse), Err(Failure::AuthRequired));
    }
}

#[test]
fn machine_store_rejects_exposed_or_ambiguous_sources() {
    for case in ["empty", "oversize", "writable", "shared", "symlink", "hardlink", "directory"] {
        let dir = directory();
        let store = Store::new(File::open(dir.path()).unwrap()).unwrap();
        let path = dir.path().join(format!("niti.vpn-eap.{}", "ab".repeat(32)));
        let target = dir.path().join("target");
        let length = match case { "empty" => 0, "oversize" => 4097, _ => 16 };
        fs::write(&target, vec![1; length]).unwrap();
        let mode = match case { "writable" => 0o600, "shared" => 0o440, _ => 0o400 };
        fs::set_permissions(&target, Permissions::from_mode(mode)).unwrap();
        match case {
            "symlink" => symlink(&target, &path).unwrap(),
            "hardlink" => fs::hard_link(&target, &path).unwrap(),
            "directory" => fs::create_dir(&path).unwrap(),
            _ => fs::rename(&target, &path).unwrap(),
        }
        let (_grant, permit) = Grant::issue(Purpose::VpnEap, REFERENCE);
        assert_eq!(store.apply(permit, refuse), Err(Failure::ServiceUnavailable), "{case}");
    }
    let dir = directory();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(Store::new(File::open(dir.path()).unwrap()), Err(Failure::ServiceUnavailable)));
}
