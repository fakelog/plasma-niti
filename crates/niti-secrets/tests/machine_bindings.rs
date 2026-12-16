use niti_secrets::{machine::Bindings, Failure};
use std::{
    fs::{self, File, Permissions},
    os::unix::fs::{symlink, PermissionsExt},
};

// Integration tests link the non-test library. Keep the fixture owner override private.
mod fixture {
    include!("../src/machine/bindings.rs");

    pub fn load(directory: &File) -> Result<Bindings, Failure> {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        Bindings::read(directory, (uid, gid))
    }
}

const UUID: &str = "ba90ad7e-3c6d-472d-b4cb-8d6bb0218c64";

fn line() -> String {
    format!("{UUID}\t01ff41\twlan0\t{}\n", "ab".repeat(32))
}

#[test]
fn lookup_requires_the_exact_uuid_binary_ssid_and_link() {
    let other = format!("{UUID}\t{}\tx\t{}\n", "ff".repeat(32), "12".repeat(32));
    let table = Bindings::parse((line() + &other).as_bytes()).unwrap();
    assert_eq!(table.resolve(UUID, b"\x01\xffA", "wlan0"), Some([0xab; 32]));
    assert_eq!(table.resolve(UUID, &[0xff; 32], "x"), Some([0x12; 32]));
    assert_eq!(table.resolve(UUID, b"\x01\xffa", "wlan0"), None);
    assert_eq!(table.resolve(UUID, b"\x01\xffA", "wlan1"), None);
    assert_eq!(
        table.resolve(&UUID.to_uppercase(), b"\x01\xffA", "wlan0"),
        None
    );
}

#[test]
fn distinct_keys_may_share_one_reference_but_keys_must_be_unique() {
    let valid = line();
    let shared = valid.replace("wlan0", "wlan1");
    let rows = format!("{valid}{shared}");
    let table = Bindings::parse(rows.as_bytes()).unwrap();
    for interface in ["wlan0", "wlan1"] {
        assert_eq!(
            table.resolve(UUID, b"\x01\xffA", interface),
            Some([0xab; 32])
        );
    }
    for duplicate in [
        valid.clone(),
        valid.replace(&"ab".repeat(32), &"cd".repeat(32)),
    ] {
        assert!(Bindings::parse(format!("{rows}{duplicate}").as_bytes()).is_err());
    }
}

#[test]
fn malformed_or_ambiguous_rows_invalidate_the_whole_file() {
    let valid = line();
    let other = valid
        .replace("wlan0", "wlan1")
        .replace(&"ab".repeat(32), &"cd".repeat(32));
    for bad in [
        format!("\u{feff}{other}"),
        format!("# {other}"),
        format!("{other}\n"),
        other.trim_end().into(),
        other.replace('\n', "\r\n"),
        other.replace('\n', " \n"),
        other.replace('\t', "\t\t"),
        other.replacen('\t', " ", 1),
        other.replace(UUID, &UUID.to_uppercase()),
        other.replace("7e-3", "7-e3"),
        other.replace("7e-3", "7g-3"),
        other.replace(&"cd".repeat(32), &"CD".repeat(32)),
        other.replace(&"cd".repeat(32), &"cd".repeat(31)),
        other.replace(&"cd".repeat(32), &"cd".repeat(33)),
    ] {
        assert!(Bindings::parse(format!("{valid}{bad}").as_bytes()).is_err());
    }
    for ssid in ["", "0", "abc", "FG", "ffAA", "00ff41", "ff0041", &"ab".repeat(33)] {
        assert!(Bindings::parse(other.replace("01ff41", ssid).as_bytes()).is_err());
    }
    for name in [
        "",
        ".",
        "..",
        "ab/c",
        "ab:c",
        "a\0",
        "\x7f",
        "a b",
        "a\tb",
        "a\nb",
        "a\rb",
        "a\u{a0}",
        "1234567890123456",
    ] {
        assert!(Bindings::parse(other.replace("wlan1", name).as_bytes()).is_err());
    }
}

#[test]
fn missing_directory_means_no_bindings_but_invalid_paths_are_errors() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("niti");
    let table = Bindings::load(&dir).unwrap();
    assert_eq!(table.resolve(UUID, b"\x01\xffA", "wlan0"), None);

    let alias = root.path().join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(Bindings::load(&alias).is_err());
    fs::write(&dir, []).unwrap();
    assert!(Bindings::load(&dir).is_err());
}

#[test]
fn production_loaders_require_root_ownership_even_with_correct_modes() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
    let path = dir.path().join("machine-wifi.conf");
    fs::write(&path, line()).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o644)).unwrap();
    let root = rustix::process::geteuid().is_root() && rustix::process::getegid().is_root();
    assert_eq!(Bindings::load(dir.path()).is_ok(), root);
    assert_eq!(Bindings::from_directory(&File::open(dir.path()).unwrap()).is_ok(), root);
}

#[test]
fn loading_is_descriptor_relative_immutable_and_rejects_unsafe_paths() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("niti");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    let descriptor = File::open(&dir).unwrap();
    let path = dir.join("machine-wifi.conf");
    for empty in [true, false] {
        if !empty {
            fs::write(&path, []).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        }
        let table = fixture::load(&descriptor).unwrap();
        assert_eq!(table.resolve(UUID, b"\x01\xffA", "wlan0"), None);
    }
    fs::write(&path, line()).unwrap();
    let table = fixture::load(&descriptor).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o775)).unwrap();
    assert!(fixture::load(&descriptor).is_err());
    fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o664)).unwrap();
    assert!(fixture::load(&descriptor).is_err());
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    let alias = root.path().join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(fixture::Bindings::load(&alias).is_err());
    let other = root.path().join("other");
    fs::hard_link(&path, &other).unwrap();
    assert!(fixture::load(&descriptor).is_err());
    fs::remove_file(&path).unwrap();
    symlink(&other, &path).unwrap();
    assert!(fixture::load(&descriptor).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(fixture::load(&descriptor).is_err());
    assert_eq!(table.resolve(UUID, b"\x01\xffA", "wlan0"), Some([0xab; 32]));
}

#[test]
fn size_limit_is_inclusive_for_complete_distinct_rows() {
    let rows: String = (0..512)
        .map(|n| format!("{UUID}\t3132333435\twlan{n:010}\t{n:064x}\n"))
        .collect();
    assert_eq!(rows.len(), 65536);
    assert!(Bindings::parse(rows.as_bytes()).is_ok());
    let oversized = rows.replacen("wlan", "wlan0", 1);
    assert!(Bindings::parse(oversized.as_bytes()).is_err());
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), Permissions::from_mode(0o755)).unwrap();
    let path = root.path().join("machine-wifi.conf");
    fs::write(&path, &rows).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    let descriptor = File::open(root.path()).unwrap();
    assert!(fixture::load(&descriptor).is_ok());
    fs::write(path, oversized).unwrap();
    assert!(fixture::load(&descriptor).is_err());
}
