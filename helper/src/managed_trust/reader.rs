use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{self, Mode, OFlags};

use crate::{errors::Error, paths};

use super::{directory::Directory, inventory, ManagedCandidate};

/// Fixed provider input for verified CAs; Niti never writes into this tree.
pub(super) const PROVIDER_CANDIDATES: &str = "/etc/niti/providers.d/trust-store/candidates";

pub(super) fn system_root() -> Result<OwnedFd, Error> {
    let root = fs::open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::ServiceUnavailable)?;
    if fs::fstat(&root).map_err(|_| Error::ServiceUnavailable)?.st_uid != 0 {
        return Err(Error::ServiceUnavailable);
    }
    Ok(root)
}

#[derive(Clone, Copy)]
enum Source {
    Legacy,
    Provider,
    Anchors,
}

impl Source {
    fn path(self) -> &'static str {
        match self {
            Source::Legacy => paths::X509CA,
            Source::Provider => PROVIDER_CANDIDATES,
            Source::Anchors => paths::TRUST_ANCHORS,
        }
    }
}

/// Reads the legacy Niti CA namespaces; this does not query effective trust
/// or grant authority to change a matching anchor.
pub fn read_system_inventory() -> Result<Vec<ManagedCandidate>, Error> {
    read_inventory(Source::Legacy)
}

/// Reads verified CAs from the provider candidate tree only: no legacy, Sfera
/// or VPN path is consulted, and this entry does not query effective trust or
/// grant authority to change a matching anchor.
pub fn read_provider_inventory() -> Result<Vec<ManagedCandidate>, Error> {
    read_inventory(Source::Provider)
}

fn read_inventory(source: Source) -> Result<Vec<ManagedCandidate>, Error> {
    read_from_root(system_root()?, source)
}

pub(crate) fn read_legacy_ca(id: &str) -> Result<Vec<u8>, Error> {
    legacy_ca_at(&system_root()?, id)
}

fn legacy_ca_at(root: &impl AsFd, id: &str) -> Result<Vec<u8>, Error> {
    let hex = id.strip_prefix("sha256:").ok_or(Error::InvalidArg)?;
    open_directory(root, Source::Legacy.path())?
        .read(&format!("niti-{hex}.pem"))?
        .ok_or(Error::NotFound)
}

fn read_from_root(root: OwnedFd, source: Source) -> Result<Vec<ManagedCandidate>, Error> {
    inventory_at(&root, source)
}

#[cfg(any(test, feature = "trust-backend"))]
pub(super) fn provider_at(root: &impl AsFd) -> Result<Vec<ManagedCandidate>, Error> {
    inventory_at(root, Source::Provider)
}

fn inventory_at(root: &impl AsFd, source: Source) -> Result<Vec<ManagedCandidate>, Error> {
    let source_dir = open_source(root, source.path())?;
    let anchor_dir =
        open_directory(root, Source::Anchors.path()).map_err(|_| Error::ServiceUnavailable)?;
    read_directories(source, source_dir.as_ref(), &anchor_dir)
}

fn read_directories(
    source: Source,
    source_dir: Option<&Directory>,
    anchor_dir: &Directory,
) -> Result<Vec<ManagedCandidate>, Error> {
    let sources = if let Some(dir) = source_dir {
        if dir.same_as(anchor_dir)? {
            return Err(Error::ServiceUnavailable);
        }
        scan(dir, source)?
    } else {
        Vec::new()
    };
    let anchors = scan(anchor_dir, Source::Anchors)?;
    fn borrowed((id, bytes): &(String, Vec<u8>)) -> (&str, &[u8]) {
        (id, bytes)
    }
    inventory(sources.iter().map(borrowed), anchors.iter().map(borrowed))
}

pub(super) fn open_source(root: &impl AsFd, path: &str) -> Result<Option<Directory>, Error> {
    match open_directory(root, path) {
        Ok(dir) => Ok(Some(dir)),
        Err(Error::NotFound) => Ok(None),
        Err(_) => Err(Error::ServiceUnavailable),
    }
}

pub(super) fn open_directory(root: &impl AsFd, path: &str) -> Result<Directory, Error> {
    let mut current = None;
    for component in Path::new(path).components() {
        let name = match component {
            Component::RootDir => continue,
            Component::Normal(name) => name.to_str().ok_or(Error::InvalidArg)?,
            _ => return Err(Error::InvalidArg),
        };
        current = Some(match current.as_ref() {
            Some(parent) => Directory::open(parent, name)?,
            None => Directory::open(root, name)?,
        });
    }
    current.ok_or(Error::InvalidArg)
}

fn scan(directory: &Directory, source: Source) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let names = directory.names().map_err(|_| Error::ServiceUnavailable)?;
    read_entries(directory, source, names)
}

fn read_entries(
    directory: &Directory,
    source: Source,
    names: Vec<String>,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut entries = Vec::new();
    for name in names {
        let Some(hex) = name.strip_prefix("niti-").and_then(|name| name.strip_suffix(".pem")) else {
            continue;
        };
        let id = format!("sha256:{hex}");
        if paths::check_cert_id(&id).is_err() || hex.bytes().any(|byte| byte.is_ascii_uppercase()) {
            continue;
        }
        match directory.read(&name) {
            Ok(Some(bytes)) => entries.push((id, bytes)),
            Ok(None) | Err(Error::NotFound) if matches!(source, Source::Provider) => continue,
            _ => return Err(Error::ServiceUnavailable),
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use crate::managed_trust::fixture_fs;
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    use super::*;

    use crate::trust::decode_anchor_pem;

    const CA: &[u8] = include_bytes!("../../tests/fixtures/ca.pem");
    const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
    const MANAGED: &str =
        "niti-1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a.pem";
    const ORPHAN: &str =
        "niti-65bbd9869b08ea0b4d8002e161f1586b986976721045e81a91d98fbcb01ae9e8.pem";
    // Contractual locations, written out independently of the reader constant.
    const CANDIDATES: &str = "/etc/niti/providers.d/trust-store/candidates";
    const SFERA_CERTIFICATES: &str = "/var/lib/niti/credentials/certificates/sfera";
    const SFERA_LEAF: &str =
        "1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a.der";

    struct Fixture(tempfile::TempDir);

    impl Fixture {
        fn new() -> Self {
            let fixture = Self(fixture_fs::root());
            fixture_fs::create_dir_all(fixture.at(paths::TRUST_ANCHORS)).unwrap();
            fixture
        }

        fn at(&self, path: &str) -> PathBuf {
            self.0.path().join(path.strip_prefix('/').unwrap())
        }

        fn read(&self) -> Result<Vec<ManagedCandidate>, Error> {
            read_from_root(fs::File::open(self.0.path()).unwrap().into(), Source::Legacy)
        }

        fn read_provider(&self) -> Result<Vec<ManagedCandidate>, Error> {
            read_from_root(fs::File::open(self.0.path()).unwrap().into(), Source::Provider)
        }

        /// Mirrors the Sfera machine catalog leaf layout: `<hex>.der` holding
        /// the public DER, plus a managed PEM name as bait for a PEM fallback.
        fn sfera_catalog(&self) {
            let catalog = self.at(SFERA_CERTIFICATES);
            fixture_fs::create_dir_all(&catalog).unwrap();
            fixture_fs::write(catalog.join(SFERA_LEAF), decode_anchor_pem(CA).unwrap()).unwrap();
            fixture_fs::write(catalog.join(MANAGED), CA).unwrap();
        }
    }

    #[test]
    fn trust_add_never_follows_a_link_or_falls_back_to_personal_certificates() {
        let fixture = Fixture::new();
        let root = fs::File::open(fixture.0.path()).unwrap();
        let personal = fixture.at(paths::X509);
        let sources = fixture.at(paths::X509CA);
        fixture_fs::create_dir_all(&personal).unwrap();
        fixture_fs::create_dir_all(&sources).unwrap();
        fixture_fs::write(personal.join(MANAGED), CA).unwrap();
        assert_eq!(legacy_ca_at(&root, ID), Err(Error::NotFound));
        symlink(personal.join(MANAGED), sources.join(MANAGED)).unwrap();
        assert_eq!(legacy_ca_at(&root, ID), Err(Error::Conflict));
        fs::remove_file(sources.join(MANAGED)).unwrap();
        fixture_fs::write(sources.join(MANAGED), CA).unwrap();
        assert_eq!(legacy_ca_at(&root, ID).unwrap(), CA);
    }

    #[test]
    fn snapshot_keeps_orphans_and_ignores_nonmanaged_names() {
        let fixture = Fixture::new();
        let anchors = fixture.at(paths::TRUST_ANCHORS);
        fixture_fs::write(anchors.join(MANAGED), CA).unwrap();
        symlink("missing", anchors.join("foreign.pem")).unwrap();
        let rows = fixture.read().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id, ID);
        assert!(rows[0].managed_anchor && !rows[0].source_available);
        let sources = fixture.at(paths::X509CA);
        fixture_fs::create_dir_all(&sources).unwrap();
        fixture_fs::write(sources.join(MANAGED), CA).unwrap();
        let rows = fixture.read().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].managed_anchor && rows[0].source_available);
    }

    #[test]
    fn a_managed_symlink_is_not_a_valid_snapshot() {
        let fixture = Fixture::new();
        let ca = fixture.at("/ca.pem");
        fixture_fs::write(&ca, CA).unwrap();
        symlink(ca, fixture.at(paths::TRUST_ANCHORS).join(MANAGED)).unwrap();
        assert_eq!(fixture.read(), Err(Error::ServiceUnavailable));
    }

    #[test]
    fn a_symlinked_source_directory_is_not_a_missing_source() {
        let fixture = Fixture::new();
        let sources = fixture.at(paths::X509CA);
        fixture_fs::create_dir_all(sources.parent().unwrap()).unwrap();
        symlink(fixture.at(paths::TRUST_ANCHORS), sources).unwrap();
        assert_eq!(fixture.read(), Err(Error::ServiceUnavailable));
    }

    #[test]
    fn source_directory_cannot_also_supply_managed_anchors() {
        let fixture = Fixture::new();
        fixture_fs::write(fixture.at(paths::TRUST_ANCHORS).join(MANAGED), CA).unwrap();
        let root = fs::File::open(fixture.0.path()).unwrap();
        let source = open_directory(&root, paths::TRUST_ANCHORS).unwrap();
        let anchor = open_directory(&root, paths::TRUST_ANCHORS).unwrap();
        assert_eq!(
            read_directories(Source::Provider, Some(&source), &anchor),
            Err(Error::ServiceUnavailable)
        );
    }

    #[test]
    fn only_provider_candidates_may_disappear_between_listing_and_reading() {
        let fixture = Fixture::new();
        let candidates = fixture.at(CANDIDATES);
        fixture_fs::create_dir_all(&candidates).unwrap();
        fixture_fs::write(candidates.join(MANAGED), CA).unwrap();
        let root = fs::File::open(fixture.0.path()).unwrap();
        let directory = open_directory(&root, CANDIDATES).unwrap();
        let names = directory.names().unwrap();
        fs::remove_file(candidates.join(MANAGED)).unwrap();
        for source in [Source::Legacy, Source::Anchors] {
            assert_eq!(
                read_entries(&directory, source, names.clone()),
                Err(Error::ServiceUnavailable)
            );
        }
        assert!(read_entries(&directory, Source::Provider, names).unwrap().is_empty());
    }

    #[test]
    fn provider_source_never_falls_back_to_the_legacy_directory() {
        let fixture = Fixture::new();
        let legacy = fixture.at(paths::X509CA);
        fixture_fs::create_dir_all(&legacy).unwrap();
        fixture_fs::write(legacy.join(MANAGED), CA).unwrap();
        assert_eq!(fixture.read_provider().unwrap(), Vec::new());
    }

    #[test]
    fn provider_source_ignores_the_sfera_machine_catalog() {
        let fixture = Fixture::new();
        fixture.sfera_catalog();
        assert_eq!(fixture.read_provider().unwrap(), Vec::new());
    }

    #[test]
    fn provider_fixture_keeps_candidate_and_parent_private() {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::new();
        let candidates = fixture.at(CANDIDATES);
        fixture_fs::create_dir_all(&candidates).unwrap();
        let file = candidates.join(MANAGED);
        fixture_fs::write(&file, CA).unwrap();
        for path in [fixture.0.path(), &candidates, &file] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        assert!(fixture.read_provider().unwrap()[0].source_available);
    }

    #[test]
    fn provider_source_supplies_verified_ca_and_retains_orphan() {
        let fixture = Fixture::new();
        fixture.sfera_catalog();
        let candidates = fixture.at(CANDIDATES);
        fixture_fs::create_dir_all(&candidates).unwrap();
        fixture_fs::write(candidates.join(MANAGED), CA).unwrap();
        let rows = fixture.read_provider().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id, ID);
        assert!(rows[0].source_available && !rows[0].managed_anchor);
        fixture_fs::write(fixture.at(paths::TRUST_ANCHORS).join(MANAGED), CA).unwrap();
        let rows = fixture.read_provider().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id, ID);
        assert!(rows[0].source_available && rows[0].managed_anchor);
        fs::remove_file(candidates.join(MANAGED)).unwrap();
        let rows = fixture.read_provider().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id, ID);
        assert!(!rows[0].source_available && rows[0].managed_anchor);
    }

    #[test]
    fn provider_snapshot_is_unavailable_on_an_unsafe_entry() {
        let fixture = Fixture::new();
        let candidates = fixture.at(CANDIDATES);
        fixture_fs::create_dir_all(&candidates).unwrap();
        fixture_fs::write(candidates.join(MANAGED), CA).unwrap();
        symlink(fixture.at("/ca.pem"), candidates.join(ORPHAN)).unwrap();
        assert_eq!(fixture.read_provider(), Err(Error::ServiceUnavailable));
    }
}
