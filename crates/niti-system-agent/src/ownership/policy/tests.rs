use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

use nix::libc;
use niti_core::ApiError;
use serde_json::json;
use tempfile::TempDir;

use super::*;
use crate::test_bus::PrivateBus;

const MAC: &str = "020000000001";
const IFACE: &str = "eth9";
const INDEX: u32 = 7;
const BOOT: &str = "11111111-2222-3333-4444-555555555555";
const START_USEC: u64 = 4_000_000_000_000_000;

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mkdirs(root: &Path, paths: &[&str]) {
    for rel in paths {
        let path = root.join(rel);
        fs::create_dir_all(&path).unwrap();
        chmod(&path, 0o755);
    }
}

fn write_owned(root: &Path, rel: &str, bytes: &[u8], mode: u32) {
    let path = root.join(rel);
    fs::write(&path, bytes).unwrap();
    chmod(&path, mode);
}

fn set_time(path: &Path, sec: i64, nsec: i64) {
    let text = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let times = [
        libc::timespec { tv_sec: sec, tv_nsec: nsec },
        libc::timespec { tv_sec: sec, tv_nsec: nsec },
    ];
    assert_eq!(unsafe { libc::utimensat(libc::AT_FDCWD, text.as_ptr(), times.as_ptr(), 0) }, 0);
}

struct Fixture {
    dir: TempDir,
    owner: u32,
}

impl Fixture {
    fn valid() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let owner = unsafe { libc::geteuid() };
        chmod(dir.path(), 0o755);
        mkdirs(dir.path(), &[
            "etc", "etc/niti", "etc/niti/providers.d", "etc/niti/providers.d/ownership",
            "etc/systemd", "etc/systemd/network", "etc/NetworkManager", "etc/NetworkManager/conf.d",
            "run/systemd", "run/systemd/network", "usr", "usr/lib", "usr/lib/systemd",
            "usr/lib/systemd/network", "usr/lib/NetworkManager", "usr/lib/NetworkManager/conf.d",
            "proc", "proc/sys", "proc/sys/kernel", "proc/sys/kernel/random", "proc/sys/net",
            "proc/sys/net/ipv6", "proc/sys/net/ipv6/conf", "proc/sys/net/ipv6/conf/eth9",
        ]);
        write_owned(dir.path(), "proc/sys/kernel/random/boot_id", BOOT.as_bytes(), 0o644);
        write_owned(dir.path(), "proc/sys/net/ipv6/conf/eth9/accept_ra", b"0\n", 0o644);
        write_owned(dir.path(), "etc/niti/providers.d/ownership/eth9", format!("{MAC}\n").as_bytes(), 0o644);
        write_owned(dir.path(), "etc/niti/providers.d/network.json", b"[]", 0o644);
        write_owned(dir.path(), &format!("etc/systemd/network/{}", passive_name(MAC)), &passive_config(MAC), 0o644);
        write_owned(dir.path(), &format!("etc/systemd/network/{}", unmanaged_name(MAC)), &unmanaged_config(MAC), 0o644);
        write_owned(dir.path(), &format!("etc/NetworkManager/conf.d/{}", nm_conf_name(MAC)), &nm_config(MAC), 0o644);
        let fixture = Self { dir, owner };
        fixture.predate_configs();
        fixture
    }

    fn predate_configs(&self) {
        for rel in [
            format!("etc/systemd/network/{}", passive_name(MAC)),
            format!("etc/systemd/network/{}", unmanaged_name(MAC)),
            format!("etc/NetworkManager/conf.d/{}", nm_conf_name(MAC)),
        ] {
            set_time(&self.dir.path().join(rel), 1_700_000_000, 0);
        }
    }
}

fn read_opt_in(root: &Path, owner: u32, interface: &str, mac: &str) -> Result<(), ApiError> {
    let relative = format!("{OPT_IN_DIR}/{interface}");
    let (bytes, _) = read_trusted(root, &relative, owner, 13)?;
    if bytes != format!("{mac}\n").as_bytes() {
        return Err(ApiError::Conflict);
    }
    Ok(())
}

#[test]
fn exact_formats_bind_mac_and_hold_link_admin_state() {
    assert_eq!(passive_name(MAC), "10-niti-020000000001.network");
    assert_eq!(unmanaged_name(MAC), "20-niti-020000000001-unmanaged.network");
    assert_eq!(nm_conf_name(MAC), "90-niti-ownership-020000000001.conf");
    let passive = String::from_utf8(passive_config(MAC)).unwrap();
    for line in [
        "[Match]", "PermanentMACAddress=02:00:00:00:00:01", "Name=niti-networkd-020000000001",
        "[Link]", "ActivationPolicy=manual", "RequiredForOnline=no", "[Network]",
        "DHCP=no", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "ConfigureWithoutCarrier=yes",
    ] {
        assert!(passive.contains(&format!("{line}\n")), "{line}");
    }
    assert_eq!(
        String::from_utf8(unmanaged_config(MAC)).unwrap(),
        "[Match]\nPermanentMACAddress=02:00:00:00:00:01\n\n[Link]\nUnmanaged=yes\n"
    );
    let nm = String::from_utf8(nm_config(MAC)).unwrap();
    assert!(nm.contains("no-auto-default+=mac:02:00:00:00:00:01\n"));
    assert!(nm.contains("[device-niti-020000000001]\n"));
    assert!(nm.contains("match-device=mac:02:00:00:00:00:01\n"));
    assert!(nm.contains("managed=0\n"));
}

#[test]
fn networkd_glob_and_catchall_compete_with_our_rules() {
    for content in [
        b"[Match]\nName=eth?\n[Network]\nDHCP=yes\n".as_slice(),
        b"[Match]\n  Name=niti-net*\n[Network]\nDHCP=yes\n".as_slice(),
        b"[Match]\nName=lan0\n[Network]\nDHCP=yes\n".as_slice(),
        b"[Match]\nName=eth9\n[Network]\nDHCP=yes\n".as_slice(),
        b"[Match]\nName=*\n[Network]\nDHCP=yes\n".as_slice(),
    ] {
        let fixture = Fixture::valid();
        write_owned(
            fixture.dir.path(),
            "etc/systemd/network/05-niti-glob.network",
            content,
            0o644,
        );
        assert_eq!(
            inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, START_USEC).unwrap_err(),
            ApiError::Conflict
        );
    }
}

#[test]
fn prepared_profiles_for_another_mac_are_independent() {
    let fixture = Fixture::valid();
    let root = fixture.dir.path();
    let other = "020000000002";
    for (name, bytes) in [
        (passive_name(other), passive_config(other)),
        (unmanaged_name(other), unmanaged_config(other)),
    ] {
        write_owned(root, &format!("etc/systemd/network/{name}"), &bytes, 0o644);
    }
    write_owned(root, &format!("etc/NetworkManager/conf.d/{}", nm_conf_name(other)), &nm_config(other), 0o644);
    write_owned(root, NM_MAIN, b"# [device-example]\n  # managed=1\n[device-wifi]\nmatch-device=type:wifi\nmanaged=1\n", 0o644);
    inspect_networkd(root, fixture.owner, IFACE, MAC, START_USEC).unwrap();
    inspect_networkmanager_config(root, fixture.owner, MAC, START_USEC).unwrap();
}

#[test]
fn transfer_requires_runtime_directory_even_with_an_old_parent() {
    let fixture = Fixture::valid();
    let root = fixture.dir.path();
    let runtime = root.join("run/systemd/network");
    let parent = root.join("run/systemd");
    let baseline = inspect_networkd(root, fixture.owner, IFACE, MAC, START_USEC).unwrap();
    set_time(&parent, (START_USEC / 1_000_000) as i64 + 1, 0);
    require_runtime_directory(root, fixture.owner, START_USEC).unwrap();
    assert_eq!(inspect_networkd(root, fixture.owner, IFACE, MAC, START_USEC).unwrap(), baseline);

    fs::remove_dir(&runtime).unwrap();
    set_time(&parent, (START_USEC / 1_000_000) as i64 - 1, 0);
    assert_eq!(inspect_networkd(root, fixture.owner, IFACE, MAC, START_USEC).unwrap(), baseline);
    assert_eq!(
        require_runtime_directory(root, fixture.owner, START_USEC),
        Err(ApiError::Conflict)
    );
    assert!(!runtime.exists());
    set_time(&parent, (START_USEC / 1_000_000) as i64 + 1, 0);
    assert_eq!(
        inspect_networkd(root, fixture.owner, IFACE, MAC, START_USEC).unwrap_err(),
        ApiError::Conflict
    );
}

#[test]
fn changed_search_directory_cannot_prove_a_loaded_rule_was_absent() {
    let fixture = Fixture::valid();
    let root = fixture.dir.path();
    set_time(&root.join("run/systemd/network"), (START_USEC / 1_000_000) as i64 + 1, 0);
    assert_eq!(
        inspect_networkd(root, fixture.owner, IFACE, MAC, START_USEC).unwrap_err(),
        ApiError::Conflict
    );
}

#[test]
fn config_metadata_requires_start_order_and_detects_drift() {
    let fixture = Fixture::valid();
    let base = inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, START_USEC).unwrap();
    assert!(base.rules_predate_start);
    assert_eq!(
        inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, 1_700_000_000_000_000).unwrap_err(),
        ApiError::Conflict
    );
    let changed = Fixture::valid();
    set_time(
        &changed.dir.path().join(format!("etc/systemd/network/{}", passive_name(MAC))),
        (START_USEC / 1_000_000) as i64 + 1,
        0,
    );
    assert_eq!(
        inspect_networkd(changed.dir.path(), changed.owner, IFACE, MAC, START_USEC).unwrap_err(),
        ApiError::Conflict
    );
}

#[test]
fn rejects_untrusted_modes_hardlinks_and_symlinks() {
    let fixture = Fixture::valid();
    let opt = format!("etc/niti/providers.d/ownership/{IFACE}");
    chmod(&fixture.dir.path().join(&opt), 0o666);
    assert_eq!(read_trusted(fixture.dir.path(), &opt, fixture.owner, 13).unwrap_err(), ApiError::ServiceUnavailable);
    let fixture = Fixture::valid();
    let opt_path = fixture.dir.path().join(format!("etc/niti/providers.d/ownership/{IFACE}"));
    let other = fixture.dir.path().join("other");
    fs::write(&other, format!("{MAC}\n")).unwrap();
    chmod(&other, 0o644);
    fs::remove_file(&opt_path).unwrap();
    symlink(&other, &opt_path).unwrap();
    assert_eq!(read_trusted(fixture.dir.path(), &opt, fixture.owner, 13).unwrap_err(), ApiError::ServiceUnavailable);
    let fixture = Fixture::valid();
    fs::hard_link(&fixture.dir.path().join(&opt), fixture.dir.path().join("hardlink")).unwrap();
    assert_eq!(read_trusted(fixture.dir.path(), &opt, fixture.owner, 13).unwrap_err(), ApiError::ServiceUnavailable);
}

#[test]
fn opt_in_is_exact_lowercase_hex_newline_and_rejects_traversal() {
    for bad in [
        "020000000001".to_owned(), "020000000001\n\n".to_owned(), "020000000001 \n".to_owned(),
        "020000000001\0".to_owned(), "02000000000A\n".to_owned(),
    ] {
        let fixture = Fixture::valid();
        write_owned(fixture.dir.path(), "etc/niti/providers.d/ownership/eth9", bad.as_bytes(), 0o644);
        assert_eq!(read_opt_in(fixture.dir.path(), fixture.owner, IFACE, MAC).unwrap_err(), ApiError::Conflict);
    }
    let fixture = Fixture::valid();
    assert_eq!(trusted_join(fixture.dir.path(), "../outside"), Err(ApiError::ServiceUnavailable));
    assert_eq!(trusted_join(fixture.dir.path(), "/abs"), Err(ApiError::ServiceUnavailable));
}

#[test]
fn world_readable_opt_in_requires_parent_traversal() {
    let fixture = Fixture::valid();
    assert!(read_opt_in(fixture.dir.path(), fixture.owner, IFACE, MAC).is_ok());
    chmod(&fixture.dir.path().join("etc/niti/providers.d/ownership"), 0o700);
    assert_eq!(read_opt_in(fixture.dir.path(), fixture.owner, IFACE, MAC).unwrap_err(), ApiError::ServiceUnavailable);
}

#[test]
fn competing_rules_are_rejected_and_dropins_shadowing_fail_closed() {
    let fixture = Fixture::valid();
    write_owned(
        fixture.dir.path(),
        "etc/systemd/network/05-niti-compete.network",
        b"[Match]\nPermanentMACAddress=02:00:00:00:00:01\n\n[Link]\nUnmanaged=yes\n",
        0o644,
    );
    assert_eq!(inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, START_USEC).unwrap_err(), ApiError::Conflict);
    let fixture = Fixture::valid();
    write_owned(
        fixture.dir.path(),
        "usr/lib/systemd/network/05-niti-generic.network",
        b"[Match]\nName=*\n\n[Network]\nDHCP=yes\n",
        0o644,
    );
    assert_eq!(inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, START_USEC).unwrap_err(), ApiError::Conflict);
    let fixture = Fixture::valid();
    mkdirs(fixture.dir.path(), &[&format!("etc/systemd/network/{}.d", passive_name(MAC))]);
    write_owned(
        fixture.dir.path(),
        &format!("etc/systemd/network/{}.d/10.conf", passive_name(MAC)),
        b"[Network]\nDHCP=yes\n",
        0o644,
    );
    assert_eq!(inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, START_USEC).unwrap_err(), ApiError::Conflict);
    let fixture = Fixture::valid();
    write_owned(fixture.dir.path(), &format!("run/systemd/network/{}", passive_name(MAC)), &passive_config(MAC), 0o644);
    assert_eq!(inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, START_USEC).unwrap_err(), ApiError::Conflict);
}

#[test]
fn earlier_competing_networkmanager_rules_and_shadowing_fail_closed() {
    assert!(competing_nm(b"[device-wifi]\nmatch-device=type:wifi\nmatch-device+=type:ethernet\n"));
    assert!(competing_nm(b"[device-wifi]\nmatch-device=type:wifi\n[device-other]\nmanaged=1\n"));
    for (rel, content) in [
        ("etc/NetworkManager/conf.d/50-foo.conf", b"[device-eth9]\nmatch-device=interface-name:eth9\nmanaged=1\n".as_slice()),
        ("usr/lib/NetworkManager/conf.d/90-niti-ownership-020000000001.conf", nm_config(MAC).as_slice()),
        ("etc/NetworkManager/NetworkManager.conf", b"[device-eth9]\nmatch-device=mac:02:00:00:00:00:01\nmanaged=1\n".as_slice()),
    ] {
        let fixture = Fixture::valid();
        write_owned(fixture.dir.path(), rel, content, 0o644);
        assert_eq!(inspect_networkmanager_config(fixture.dir.path(), fixture.owner, MAC, START_USEC).unwrap_err(), ApiError::Conflict);
    }
}

#[tokio::test]
async fn boot_id_and_arp_acceptance_are_validated_exactly() {
    for bad in [b"0".as_slice(), b"1\n".as_slice(), b"2\n".as_slice(), b"0\n1\n".as_slice()] {
        let fixture = Fixture::valid();
        write_owned(fixture.dir.path(), "proc/sys/net/ipv6/conf/eth9/accept_ra", bad, 0o644);
        let bus = PrivateBus::start();
        let conn = zbus::connection::Builder::address(bus.address().as_str()).build().await.unwrap();
        assert_eq!(
            inspect_core(&conn, fixture.dir.path(), fixture.owner, IFACE, INDEX, MAC).await.unwrap_err(),
            ApiError::Conflict
        );
    }
    let fixture = Fixture::valid();
    write_owned(fixture.dir.path(), "proc/sys/kernel/random/boot_id", b"11111111-2222-3333-4444-55555555555\n", 0o644);
    assert_eq!(parse_boot_id(&fs::read(fixture.dir.path().join("proc/sys/kernel/random/boot_id")).unwrap()), Err(ApiError::Conflict));
}

#[test]
fn network_json_metadata_is_captured_without_parsing_policy() {
    let fixture = Fixture::valid();
    let meta = trusted_metadata(fixture.dir.path(), NETWORK_JSON, fixture.owner).unwrap();
    assert_eq!(meta.size, 2);
    assert_eq!(meta.mode & 0o022, 0);
    let fixture = Fixture::valid();
    write_owned(fixture.dir.path(), NETWORK_JSON, b"not json", 0o644);
    assert!(trusted_metadata(fixture.dir.path(), NETWORK_JSON, fixture.owner).is_ok());
}

#[test]
fn opt_in_absence_is_not_an_opt_in() {
    let fixture = Fixture::valid();
    fs::remove_file(fixture.dir.path().join(format!("etc/niti/providers.d/ownership/{IFACE}"))).unwrap();
    assert_eq!(
        read_trusted(fixture.dir.path(), &format!("etc/niti/providers.d/ownership/{IFACE}"), fixture.owner, 13).unwrap_err(),
        ApiError::ServiceUnavailable
    );
}

#[test]
fn duplicate_and_competing_networkd_catchalls_and_macs_are_rejected() {
    for (name, content) in [
        ("00-empty.network", b"".as_slice()),
        ("00-other.network", b"[Match]\nName=eth*\n[Network]\nDHCP=yes\n".as_slice()),
        ("05-mac.network", b"[Match]\nMACAddress=02:00:00:00:00:01\n".as_slice()),
    ] {
        let fixture = Fixture::valid();
        write_owned(fixture.dir.path(), &format!("etc/systemd/network/{name}"), content, 0o644);
        assert_eq!(inspect_networkd(fixture.dir.path(), fixture.owner, IFACE, MAC, START_USEC).unwrap_err(), ApiError::Conflict);
    }
}

#[test]
fn drift_evidence_is_metadata_only_without_profile_contents() {
    let fixture = Fixture::valid();
    let policy = json!({"interface":"eth9","provider_id":"networkd","backend":"networkd"});
    write_owned(fixture.dir.path(), NETWORK_JSON, policy.to_string().as_bytes(), 0o644);
    let meta = trusted_metadata(fixture.dir.path(), NETWORK_JSON, fixture.owner).unwrap();
    let serialized = serde_json::to_string(&meta).unwrap();
    assert!(!serialized.contains("provider_id"));
    verify_unchanged(fixture.dir.path(), NETWORK_JSON, fixture.owner, &meta).unwrap();
    write_owned(fixture.dir.path(), NETWORK_JSON, b"[]", 0o644);
    assert_eq!(verify_unchanged(fixture.dir.path(), NETWORK_JSON, fixture.owner, &meta).unwrap_err(), ApiError::Conflict);
}

#[test]
fn baseline_serialization_round_trips_and_rejects_unknown_fields() {
    let meta = FileMeta {
        dev: 1, ino: 2, uid: 0, mode: 0o644, nlink: 1, size: 13,
        mtime_sec: 1, mtime_nsec: 2, ctime_sec: 3, ctime_nsec: 4,
    };
    let baseline = Baseline {
        boot_id: BOOT.to_owned(), interface: IFACE.to_owned(), index: INDEX, mac: MAC.to_owned(),
        accept_ra: "0".to_owned(), opt_in: meta.clone(), network_json: meta.clone(),
        networkd: NetworkdBaseline { passive: meta.clone(), unmanaged: meta.clone(), rules_predate_start: true },
        networkmanager: NetworkManagerBaseline { config: meta, config_predates_start: true },
        resolved: ResolvedBaseline { dns: 0, domains: 0 },
        services: ServicesBaseline {
            networkd: UnitBaseline { unit: "systemd-networkd.service".to_owned(), active: "active".to_owned(), exec_start_usec: START_USEC },
            networkmanager: UnitBaseline { unit: "NetworkManager.service".to_owned(), active: "active".to_owned(), exec_start_usec: START_USEC },
        },
        effective_config_validated: true,
    };
    let encoded = serde_json::to_vec(&baseline).unwrap();
    let decoded: Baseline = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, baseline);
    let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    value["unexpected"] = json!(true);
    assert!(serde_json::from_value::<Baseline>(value).is_err());
    for forbidden in [b"selected".as_slice(), b"NetworkFile".as_slice()] {
        assert!(!encoded.windows(forbidden.len()).any(|part| part == forbidden));
    }
}