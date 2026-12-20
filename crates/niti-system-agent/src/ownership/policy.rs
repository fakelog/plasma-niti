use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use nix::libc;
use niti_core::ApiError;
use serde::{Deserialize, Serialize};
use zbus::names::{BusName, OwnedUniqueName};
use zbus::{Connection, OwnedObjectPath, OwnedVariant, Proxy};


const RUNTIME_NETWORK_DIR: &str = "run/systemd/network";
const NETWORK_DIRS: [&str; 4] = [
    "etc/systemd/network",
    RUNTIME_NETWORK_DIR,
    "usr/local/lib/systemd/network",
    "usr/lib/systemd/network",
];
const NM_CONF_DIRS: [&str; 3] = [
    "usr/lib/NetworkManager/conf.d",
    "run/NetworkManager/conf.d",
    "etc/NetworkManager/conf.d",
];
const OPT_IN_DIR: &str = "etc/niti/providers.d/ownership";
const NETWORK_JSON: &str = "etc/niti/providers.d/network.json";
const NM_MAIN: &str = "etc/NetworkManager/NetworkManager.conf";
const BOOT_ID: &str = "proc/sys/kernel/random/boot_id";
const MAX_CONFIG: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Baseline {
    boot_id: String,
    interface: String,
    index: u32,
    mac: String,
    accept_ra: String,
    opt_in: FileMeta,
    network_json: FileMeta,
    networkd: NetworkdBaseline,
    networkmanager: NetworkManagerBaseline,
    resolved: ResolvedBaseline,
    services: ServicesBaseline,
    effective_config_validated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileMeta {
    dev: u64,
    ino: u64,
    uid: u32,
    mode: u32,
    nlink: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl FileMeta {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            uid: meta.uid(),
            mode: meta.mode(),
            nlink: meta.nlink(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }

    fn latest_usec(&self) -> i128 {
        let mtime = self.mtime_sec as i128 * 1_000_000 + self.mtime_nsec as i128 / 1_000;
        let ctime = self.ctime_sec as i128 * 1_000_000 + self.ctime_nsec as i128 / 1_000;
        mtime.max(ctime)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkdBaseline {
    passive: FileMeta,
    unmanaged: FileMeta,
    rules_predate_start: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkManagerBaseline {
    config: FileMeta,
    config_predates_start: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvedBaseline {
    dns: usize,
    domains: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServicesBaseline {
    networkd: UnitBaseline,
    networkmanager: UnitBaseline,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitBaseline {
    unit: String,
    active: String,
    exec_start_usec: u64,
}

struct UnitInfo {
    unit: String,
    active: String,
    exec_start_usec: u64,
}

pub(super) async fn prepare(
    bus: &zbus::Connection,
    interface: &str,
    link: &super::kernel::Link,
) -> Result<Baseline, ApiError> {
    let baseline = inspect(bus, interface, link).await?;
    require_runtime_directory(Path::new("/"), 0, baseline.services.networkd.exec_start_usec)?;
    Ok(baseline)
}

pub(super) async fn inspect(
    bus: &zbus::Connection,
    interface: &str,
    link: &super::kernel::Link,
) -> Result<Baseline, niti_core::ApiError> {
    inspect_core(bus, Path::new("/"), 0, interface, link.index, &link.mac).await
}

async fn inspect_core(
    bus: &Connection,
    root: &Path,
    owner: u32,
    interface: &str,
    index: u32,
    mac: &str,
) -> Result<Baseline, ApiError> {
    if !niti_core::valid_interface_name(interface) {
        return Err(ApiError::InvalidArg);
    }
    let mac = mac.to_owned();
    if !valid_mac(&mac) {
        return Err(ApiError::Conflict);
    }
    let (boot, _) = read_trusted(root, BOOT_ID, owner, 64)?;
    let boot_id = parse_boot_id(&boot)?;
    let accept_rel = format!("proc/sys/net/ipv6/conf/{interface}/accept_ra");
    let (accept, _) = read_trusted(root, &accept_rel, owner, 16)?;
    if accept != b"0\n" {
        return Err(ApiError::Conflict);
    }
    let opt_rel = format!("{OPT_IN_DIR}/{interface}");
    let (opt_in, opt_meta) = read_trusted(root, &opt_rel, owner, 13)?;
    if opt_in != format!("{mac}\n").as_bytes() {
        return Err(ApiError::Conflict);
    }
    let network_json = trusted_metadata(root, NETWORK_JSON, owner)?;

    let systemd_owner = pin(bus, "org.freedesktop.systemd1")
        .await?
        .ok_or(ApiError::ServiceUnavailable)?;
    let resolved_owner = pin(bus, "org.freedesktop.resolve1").await?;

    let networkd_unit = inspect_unit(bus, &systemd_owner, "systemd-networkd.service").await?;
    let networkmanager_unit =
        inspect_unit(bus, &systemd_owner, "NetworkManager.service").await?;
    let resolved = inspect_resolved(bus, resolved_owner.as_ref(), index).await?;
    let networkd = inspect_networkd(
        root,
        owner,
        interface,
        &mac,
        networkd_unit.exec_start_usec,
    )?;
    let networkmanager = inspect_networkmanager_config(
        root,
        owner,
        &mac,
        networkmanager_unit.exec_start_usec,
    )?;

    if pin(bus, "org.freedesktop.systemd1").await? != Some(systemd_owner)
        || pin(bus, "org.freedesktop.resolve1").await? != resolved_owner
    {
        return Err(ApiError::Conflict);
    }
    verify_unchanged(root, &opt_rel, owner, &opt_meta)?;
    verify_unchanged(root, NETWORK_JSON, owner, &network_json)?;
    verify_unchanged(
        root,
        &format!("etc/systemd/network/{}", passive_name(&mac)),
        owner,
        &networkd.passive,
    )?;
    verify_unchanged(
        root,
        &format!("etc/systemd/network/{}", unmanaged_name(&mac)),
        owner,
        &networkd.unmanaged,
    )?;
    verify_unchanged(
        root,
        &format!("etc/NetworkManager/conf.d/{}", nm_conf_name(&mac)),
        owner,
        &networkmanager.config,
    )?;
    let (boot_after, _) = read_trusted(root, BOOT_ID, owner, 64)?;
    if parse_boot_id(&boot_after)? != boot_id {
        return Err(ApiError::Conflict);
    }
    let (accept_after, _) = read_trusted(root, &accept_rel, owner, 16)?;
    if accept_after != accept {
        return Err(ApiError::Conflict);
    }

    Ok(Baseline {
        boot_id,
        interface: interface.to_owned(),
        index,
        mac,
        accept_ra: "0".to_owned(),
        opt_in: opt_meta,
        network_json,
        networkd,
        networkmanager,
        resolved,
        services: ServicesBaseline {
            networkd: UnitBaseline {
                unit: networkd_unit.unit,
                active: networkd_unit.active,
                exec_start_usec: networkd_unit.exec_start_usec,
            },
            networkmanager: UnitBaseline {
                unit: networkmanager_unit.unit,
                active: networkmanager_unit.active,
                exec_start_usec: networkmanager_unit.exec_start_usec,
            },
        },
        effective_config_validated: true,
    })
}

fn read_directory(path: &Path) -> Result<Vec<String>, ApiError> {
    let entries = fs::read_dir(path).map_err(|_| ApiError::ServiceUnavailable)?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ApiError::ServiceUnavailable)?;
        let name = entry.file_name();
        names.push(name.to_str().ok_or(ApiError::Conflict)?.to_owned());
    }
    names.sort();
    Ok(names)
}

fn valid_mac(mac: &str) -> bool {
    mac.len() == 12 && mac.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn colon_mac(mac: &str) -> String {
    mac.as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap())
        .collect::<Vec<_>>()
        .join(":")
}

fn selected_name(mac: &str) -> String {
    format!("niti-networkd-{mac}")
}

fn passive_name(mac: &str) -> String {
    format!("10-niti-{mac}.network")
}

fn unmanaged_name(mac: &str) -> String {
    format!("20-niti-{mac}-unmanaged.network")
}

fn nm_conf_name(mac: &str) -> String {
    format!("90-niti-ownership-{mac}.conf")
}

fn passive_config(mac: &str) -> Vec<u8> {
    format!(
        "[Match]\nPermanentMACAddress={}\nName={}\n\n[Link]\nActivationPolicy=manual\nRequiredForOnline=no\n\n[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n",
        colon_mac(mac),
        selected_name(mac)
    )
    .into_bytes()
}

fn unmanaged_config(mac: &str) -> Vec<u8> {
    format!(
        "[Match]\nPermanentMACAddress={}\n\n[Link]\nUnmanaged=yes\n",
        colon_mac(mac)
    )
    .into_bytes()
}

fn nm_config(mac: &str) -> Vec<u8> {
    format!(
        "[main]\nno-auto-default+=mac:{}\n\n[device-niti-{}]\nmatch-device=mac:{}\nmanaged=0\n",
        colon_mac(mac),
        mac,
        colon_mac(mac)
    )
    .into_bytes()
}

fn trusted_join(root: &Path, relative: &str) -> Result<PathBuf, ApiError> {
    let relative = Path::new(relative);
    if !relative.is_absolute()
        && relative.components().all(|part| matches!(part, Component::Normal(_)))
    {
        return Ok(root.join(relative));
    }
    Err(ApiError::ServiceUnavailable)
}

fn check_dir(meta: &fs::Metadata, owner: u32) -> Result<(), ApiError> {
    if !meta.is_dir()
        || meta.uid() != owner
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o100 == 0
    {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(())
}

fn check_ancestors(root: &Path, relative: &Path, owner: u32) -> Result<(), ApiError> {
    let root_meta = fs::symlink_metadata(root).map_err(|_| ApiError::ServiceUnavailable)?;
    check_dir(&root_meta, owner)?;
    let mut current = root.to_owned();
    let components: Vec<_> = relative.components().collect();
    for (position, part) in components.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err(ApiError::ServiceUnavailable);
        };
        current.push(name);
        if position + 1 == components.len() {
            break;
        }
        let meta = fs::symlink_metadata(&current).map_err(|_| ApiError::ServiceUnavailable)?;
        check_dir(&meta, owner)?;
        if relative.starts_with(OPT_IN_DIR) && meta.mode() & 0o001 == 0 {
            return Err(ApiError::ServiceUnavailable);
        }
    }
    Ok(())
}

fn check_file_meta(meta: &fs::Metadata, owner: u32) -> Result<(), ApiError> {
    if !meta.is_file()
        || meta.uid() != owner
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o7000 != 0
        || meta.mode() & 0o400 == 0
    {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(())
}

fn trusted_metadata(root: &Path, relative: &str, owner: u32) -> Result<FileMeta, ApiError> {
    let path = trusted_join(root, relative)?;
    check_ancestors(root, Path::new(relative), owner)?;
    let meta = fs::symlink_metadata(&path).map_err(|_| ApiError::ServiceUnavailable)?;
    check_file_meta(&meta, owner)?;
    let file = open_trusted(&path)?;
    let opened = file.metadata().map_err(|_| ApiError::ServiceUnavailable)?;
    if !same_file(&meta, &opened) {
        return Err(ApiError::ServiceUnavailable);
    }
    check_file_meta(&opened, owner)?;
    Ok(FileMeta::from_metadata(&opened))
}

fn read_trusted(
    root: &Path,
    relative: &str,
    owner: u32,
    limit: usize,
) -> Result<(Vec<u8>, FileMeta), ApiError> {
    let path = trusted_join(root, relative)?;
    check_ancestors(root, Path::new(relative), owner)?;
    let expected = fs::symlink_metadata(&path).map_err(|_| ApiError::ServiceUnavailable)?;
    check_file_meta(&expected, owner)?;
    let before = FileMeta::from_metadata(&expected);
    let file = open_trusted(&path)?;
    let opened = file.metadata().map_err(|_| ApiError::ServiceUnavailable)?;
    if !same_file(&expected, &opened) {
        return Err(ApiError::ServiceUnavailable);
    }
    check_file_meta(&opened, owner)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ApiError::ServiceUnavailable)?;
    if bytes.len() > limit {
        return Err(ApiError::Conflict);
    }
    if !relative.starts_with("proc/sys/") && bytes.len() as u64 != opened.len() {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok((bytes, before))
}

fn read_optional(
    root: &Path,
    relative: &str,
    owner: u32,
) -> Result<Option<(Vec<u8>, FileMeta)>, ApiError> {
    let path = trusted_join(root, relative)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(ApiError::ServiceUnavailable),
        Ok(_) => read_trusted(root, relative, owner, MAX_CONFIG).map(Some),
    }
}

fn open_trusted(path: &Path) -> Result<File, ApiError> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ApiError::ServiceUnavailable)
}

fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn verify_unchanged(
    root: &Path,
    relative: &str,
    owner: u32,
    expected: &FileMeta,
) -> Result<(), ApiError> {
    let path = trusted_join(root, relative)?;
    check_ancestors(root, Path::new(relative), owner)?;
    let meta = fs::symlink_metadata(&path).map_err(|_| ApiError::ServiceUnavailable)?;
    check_file_meta(&meta, owner)?;
    let file = open_trusted(&path)?;
    let opened = file.metadata().map_err(|_| ApiError::ServiceUnavailable)?;
    if !same_file(&meta, &opened) || FileMeta::from_metadata(&opened) != *expected {
        return Err(ApiError::Conflict);
    }
    Ok(())
}

fn parse_boot_id(bytes: &[u8]) -> Result<String, ApiError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ApiError::Conflict)?;
    let text = text.trim();
    if text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(ApiError::Conflict)
    }
}

async fn pin(bus: &Connection, service: &str) -> Result<Option<OwnedUniqueName>, ApiError> {
    let name = BusName::try_from(service).map_err(|_| ApiError::ServiceUnavailable)?;
    let dbus = zbus::fdo::DBusProxy::new(bus)
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?;
    match dbus.get_name_owner(name).await {
        Ok(owner) => Ok(Some(owner)),
        Err(zbus::fdo::Error::NameHasNoOwner(_)) => Ok(None),
        Err(_) => Err(ApiError::ServiceUnavailable),
    }
}

async fn inspect_unit(
    bus: &Connection,
    owner: &OwnedUniqueName,
    unit: &str,
) -> Result<UnitInfo, ApiError> {
    let manager = Proxy::new_owned(
        bus.clone(),
        owner.clone(),
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable)?;
    let path: OwnedObjectPath = manager
        .call("GetUnit", &(unit,))
        .await
        .map_err(|_| ApiError::ServiceUnavailable)?;
    let props = properties(bus, owner, &path, "org.freedesktop.systemd1.Unit").await?;
    let active = text(&props, "ActiveState")
        .ok_or(ApiError::ServiceUnavailable)?
        .to_owned();
    let service = properties(bus, owner, &path, "org.freedesktop.systemd1.Service").await?;
    let exec_start_usec = u64_value(service.get("ExecMainStartTimestamp").ok_or(ApiError::ServiceUnavailable)?)
        .ok_or(ApiError::ServiceUnavailable)?;
    if active != "active" || exec_start_usec == 0 {
        return Err(ApiError::Conflict);
    }
    Ok(UnitInfo {
        unit: unit.to_owned(),
        active,
        exec_start_usec,
    })
}

// Only new transfers require a dedicated directory. Existing journals keep their original fences.
fn require_runtime_directory(root: &Path, owner: u32, started: u64) -> Result<(), ApiError> {
    network_directory(root, RUNTIME_NETWORK_DIR, owner, started)?
        .map(|_| ())
        .ok_or(ApiError::Conflict)
}

fn network_directory(
    root: &Path,
    directory: &str,
    owner: u32,
    started: u64,
) -> Result<Option<FileMeta>, ApiError> {
    let mut current = root.to_owned();
    let mut meta = fs::symlink_metadata(root).map_err(|_| ApiError::ServiceUnavailable)?;
    check_dir(&meta, owner)?;
    for component in Path::new(directory).components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(found) => {
                check_dir(&found, owner)?;
                meta = found;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A removed directory can leave networkd using rules absent from disk.
                if FileMeta::from_metadata(&meta).latest_usec() >= i128::from(started) {
                    return Err(ApiError::Conflict);
                }
                return Ok(None);
            }
            Err(_) => return Err(ApiError::ServiceUnavailable),
        }
    }
    let stamp = FileMeta::from_metadata(&meta);
    if stamp.latest_usec() >= i128::from(started) {
        return Err(ApiError::Conflict);
    }
    Ok(Some(stamp))
}

fn inspect_networkd(
    root: &Path,
    owner: u32,
    _interface: &str,
    mac: &str,
    exec_start_usec: u64,
) -> Result<NetworkdBaseline, ApiError> {
    let (unmanaged, unmanaged_meta) = read_trusted(
        root,
        &format!("etc/systemd/network/{}", unmanaged_name(mac)),
        owner,
        MAX_CONFIG,
    )?;
    if unmanaged != unmanaged_config(mac) {
        return Err(ApiError::Conflict);
    }
    let (passive, passive_meta) = read_trusted(
        root,
        &format!("etc/systemd/network/{}", passive_name(mac)),
        owner,
        MAX_CONFIG,
    )?;
    if passive != passive_config(mac) {
        return Err(ApiError::Conflict);
    }
    let rules_predate_start = passive_meta.latest_usec() < exec_start_usec as i128
        && unmanaged_meta.latest_usec() < exec_start_usec as i128;
    if !rules_predate_start {
        return Err(ApiError::Conflict);
    }
    let ours = [passive_name(mac), unmanaged_name(mac)];
    let mut basenames = BTreeMap::new();
    for directory in NETWORK_DIRS {
        let dir_path = trusted_join(root, directory)?;
        let Some(stamp) = network_directory(root, directory, owner, exec_start_usec)? else {
            continue;
        };
        for entry in read_directory(&dir_path)? {
            let name = entry;
            if name.ends_with(".network") {
                let rel = format!("{directory}/{name}");
                let (bytes, meta) = read_trusted(root, &rel, owner, MAX_CONFIG)?;
                if basenames.insert(name.to_owned(), directory).is_some() {
                    return Err(ApiError::Conflict);
                }
                if ours.iter().any(|own| own.as_str() == name) {
                    if directory != NETWORK_DIRS[0] {
                        return Err(ApiError::Conflict);
                    }
                } else if name < unmanaged_name(mac)
                    && (meta.latest_usec() >= i128::from(exec_start_usec)
                        || !independent_profile(&name, &bytes, mac))
                {
                    return Err(ApiError::Conflict);
                }
            } else if name.ends_with(".network.d") {
                return Err(ApiError::Conflict);
            }
        }
        if network_directory(root, directory, owner, exec_start_usec)? != Some(stamp) {
            return Err(ApiError::Conflict);
        }
    }
    for name in &ours {
        if basenames.get(name).copied() != Some(NETWORK_DIRS[0]) {
            return Err(ApiError::Conflict);
        }
        for directory in NETWORK_DIRS {
            let shadow = format!("{directory}/{name}.d");
            if fs::symlink_metadata(trusted_join(root, &shadow)?).is_ok() {
                return Err(ApiError::Conflict);
            }
        }
    }
    Ok(NetworkdBaseline {
        passive: passive_meta,
        unmanaged: unmanaged_meta,
        rules_predate_start,
    })
}

fn independent_profile(name: &str, bytes: &[u8], mac: &str) -> bool {
    // An arbitrary earlier rule can match on an alternative name during either transition.
    let Some(other) = name.strip_prefix("10-niti-").and_then(|s| s.strip_suffix(".network"))
        .or_else(|| name.strip_prefix("20-niti-").and_then(|s| s.strip_suffix("-unmanaged.network")))
    else {
        return false;
    };
    valid_mac(other) && other != mac
        && ((name == passive_name(other) && bytes == passive_config(other))
            || (name == unmanaged_name(other) && bytes == unmanaged_config(other)))
}

fn inspect_networkmanager_config(
    root: &Path,
    owner: u32,
    mac: &str,
    exec_start_usec: u64,
) -> Result<NetworkManagerBaseline, ApiError> {
    let rel = format!("etc/NetworkManager/conf.d/{}", nm_conf_name(mac));
    let (config, config_meta) = read_trusted(root, &rel, owner, MAX_CONFIG)?;
    if config != nm_config(mac) {
        return Err(ApiError::Conflict);
    }
    let config_predates_start = config_meta.latest_usec() < exec_start_usec as i128;
    if !config_predates_start {
        return Err(ApiError::Conflict);
    }
    let ours = nm_conf_name(mac);
    let mut seen_ours = false;
    for directory in NM_CONF_DIRS {
        let dir_path = trusted_join(root, directory)?;
        let meta = match fs::symlink_metadata(&dir_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(ApiError::ServiceUnavailable),
            Ok(meta) => meta,
        };
        check_dir(&meta, owner)?;
        for entry in read_directory(&dir_path)? {
            let name = entry;
            if !name.ends_with(".conf") {
                continue;
            }
            let file_rel = format!("{directory}/{name}");
            let (bytes, _) = read_trusted(root, &file_rel, owner, MAX_CONFIG)?;
            if name == ours {
                if directory != NM_CONF_DIRS[2] || seen_ours {
                    return Err(ApiError::Conflict);
                }
                seen_ours = true;
                continue;
            }
            if let Some(other) = name.strip_prefix("90-niti-ownership-")
                .and_then(|s| s.strip_suffix(".conf"))
                .filter(|other| valid_mac(other) && *other != mac)
            {
                if bytes == nm_config(other) {
                    continue;
                }
                return Err(ApiError::Conflict);
            }
            if competing_nm(&bytes) {
                return Err(ApiError::Conflict);
            }
        }
    }
    if !seen_ours {
        return Err(ApiError::Conflict);
    }
    if let Some((bytes, _)) = read_optional(root, NM_MAIN, owner)? {
        if competing_nm(&bytes) {
            return Err(ApiError::Conflict);
        }
    }
    Ok(NetworkManagerBaseline {
        config: config_meta,
        config_predates_start,
    })
}

fn competing_nm(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    let mut device = false;
    let mut wifi_only = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') || (device && !wifi_only) {
                return true;
            }
            device = line.starts_with("[device");
            wifi_only = false;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return true;
        };
        match key.trim().trim_end_matches(['+', '-']) {
            "no-auto-default" | "unmanaged-devices" => return true,
            "match-device" if device && key.trim() == "match-device"
                && value.trim() == "type:wifi" => wifi_only = true,
            "match-device" => return true,
            "managed" | "autoconnect" if !device => return true,
            _ => {}
        }
    }
    device && !wifi_only
}

async fn properties(
    bus: &Connection,
    owner: &OwnedUniqueName,
    path: &OwnedObjectPath,
    interface: &str,
) -> Result<HashMap<String, OwnedVariant>, ApiError> {
    let proxy = Proxy::new_owned(
        bus.clone(),
        owner.clone(),
        path.clone(),
        "org.freedesktop.DBus.Properties",
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable)?;
    proxy
        .call("GetAll", &(interface,))
        .await
        .map_err(|_| ApiError::ServiceUnavailable)
}

async fn inspect_resolved(
    bus: &Connection,
    owner: Option<&OwnedUniqueName>,
    index: u32,
) -> Result<ResolvedBaseline, ApiError> {
    let Some(owner) = owner else {
        return Ok(ResolvedBaseline {
            dns: 0,
            domains: 0,
        });
    };
    let manager = Proxy::new_owned(
        bus.clone(),
        owner.clone(),
        "/org/freedesktop/resolve1",
        "org.freedesktop.resolve1.Manager",
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable)?;
    let path: OwnedObjectPath = match manager.call("GetLink", &(index as i32,)).await {
        Ok(path) => path,
        Err(error) if no_resolved_link(&error) => {
            return Ok(ResolvedBaseline {
                dns: 0,
                domains: 0,
            });
        }
        Err(_) => return Err(ApiError::ServiceUnavailable),
    };
    let props = properties(bus, owner, &path, "org.freedesktop.resolve1.Link").await?;
    let dns = array_len(&props, "DNS")?;
    let domains = array_len(&props, "Domains")?;
    if dns != 0 || domains != 0 {
        return Err(ApiError::Conflict);
    }
    Ok(ResolvedBaseline { dns, domains })
}

fn array_len(props: &HashMap<String, OwnedVariant>, key: &str) -> Result<usize, ApiError> {
    let value = props.get(key).ok_or(ApiError::ServiceUnavailable)?;
    let array = value
        .downcast_ref::<zbus::Array<'_>>()
        .map_err(|_| ApiError::ServiceUnavailable)?;
    Ok(array.len())
}

fn no_resolved_link(error: &zbus::Error) -> bool {
    const ABSENT: &str = "org.freedesktop.resolve1.NoSuchLink";
    match error {
        zbus::Error::MethodError(name, ..) => name.as_str() == ABSENT,
        zbus::Error::FDO(error) => zbus::DBusError::name(error.as_ref()).as_str() == ABSENT,
        _ => false,
    }
}

fn text<'a>(props: &'a HashMap<String, OwnedVariant>, key: &str) -> Option<&'a str> {
    props.get(key)?.downcast_ref::<&str>().ok()
}

fn u64_value(value: &OwnedVariant) -> Option<u64> {
    value.downcast_ref::<u64>().ok()
}

#[cfg(test)]
mod tests;