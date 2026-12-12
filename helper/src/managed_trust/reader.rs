use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{self, Mode, OFlags};

use crate::{errors::Error, paths};

use super::{directory::Directory, inventory, ManagedCandidate};

/// Reads the legacy Niti CA namespaces; this does not query effective trust
/// or grant authority to change a matching anchor.
pub fn read_system_inventory() -> Result<Vec<ManagedCandidate>, Error> {
    let root = fs::open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::ServiceUnavailable)?;
    if fs::fstat(&root).map_err(|_| Error::ServiceUnavailable)?.st_uid != 0 {
        return Err(Error::ServiceUnavailable);
    }
    read_from_root(root)
}

fn read_from_root(root: OwnedFd) -> Result<Vec<ManagedCandidate>, Error> {
    let source_dir = match open_directory(&root, paths::X509CA) {
        Ok(dir) => Some(dir),
        Err(Error::NotFound) => None,
        Err(_) => return Err(Error::ServiceUnavailable),
    };
    let anchor_dir =
        open_directory(&root, paths::TRUST_ANCHORS).map_err(|_| Error::ServiceUnavailable)?;
    read_directories(source_dir.as_ref(), &anchor_dir)
}

fn read_directories(
    source_dir: Option<&Directory>,
    anchor_dir: &Directory,
) -> Result<Vec<ManagedCandidate>, Error> {
    if let Some(source) = source_dir {
        if source.same_as(anchor_dir)? {
            return Err(Error::ServiceUnavailable);
        }
    }
    let sources = source_dir.map(scan).transpose()?.unwrap_or_default();
    let anchors = scan(anchor_dir)?;
    fn borrowed((id, bytes): &(String, Vec<u8>)) -> (&str, &[u8]) {
        (id, bytes)
    }
    inventory(sources.iter().map(borrowed), anchors.iter().map(borrowed))
}

fn open_directory(root: &impl AsFd, path: &str) -> Result<Directory, Error> {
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

fn scan(directory: &Directory) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut entries = Vec::new();
    for name in directory.names().map_err(|_| Error::ServiceUnavailable)? {
        let Some(hex) = name.strip_prefix("niti-").and_then(|name| name.strip_suffix(".pem")) else {
            continue;
        };
        let id = format!("sha256:{hex}");
        if paths::check_cert_id(&id).is_err() || hex.bytes().any(|byte| byte.is_ascii_uppercase()) {
            continue;
        }
        let bytes = directory
            .read(&name)
            .map_err(|_| Error::ServiceUnavailable)?
            .ok_or(Error::ServiceUnavailable)?;
        entries.push((id, bytes));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    use super::*;

    const CA: &[u8] = include_bytes!("../../tests/fixtures/ca.pem");
    const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
    const MANAGED: &str =
        "niti-1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a.pem";

    struct Fixture(tempfile::TempDir);

    impl Fixture {
        fn new() -> Self {
            let fixture = Self(tempfile::tempdir_in("/tmp").unwrap());
            fs::create_dir_all(fixture.at(paths::TRUST_ANCHORS)).unwrap();
            fixture
        }

        fn at(&self, path: &str) -> PathBuf {
            self.0.path().join(path.strip_prefix('/').unwrap())
        }

        fn read(&self) -> Result<Vec<ManagedCandidate>, Error> {
            read_from_root(fs::File::open(self.0.path()).unwrap().into())
        }
    }

    #[test]
    fn snapshot_keeps_orphans_and_ignores_nonmanaged_names() {
        let fixture = Fixture::new();
        let anchors = fixture.at(paths::TRUST_ANCHORS);
        fs::write(anchors.join(MANAGED), CA).unwrap();
        symlink("missing", anchors.join("foreign.pem")).unwrap();
        let rows = fixture.read().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id, ID);
        assert!(rows[0].managed_anchor && !rows[0].source_available);
        let sources = fixture.at(paths::X509CA);
        fs::create_dir_all(&sources).unwrap();
        fs::write(sources.join(MANAGED), CA).unwrap();
        let rows = fixture.read().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].managed_anchor && rows[0].source_available);
    }

    #[test]
    fn a_managed_symlink_is_not_a_valid_snapshot() {
        let fixture = Fixture::new();
        let ca = fixture.at("/ca.pem");
        fs::write(&ca, CA).unwrap();
        symlink(ca, fixture.at(paths::TRUST_ANCHORS).join(MANAGED)).unwrap();
        assert_eq!(fixture.read(), Err(Error::ServiceUnavailable));
    }

    #[test]
    fn a_symlinked_source_directory_is_not_a_missing_source() {
        let fixture = Fixture::new();
        let sources = fixture.at(paths::X509CA);
        fs::create_dir_all(sources.parent().unwrap()).unwrap();
        symlink(fixture.at(paths::TRUST_ANCHORS), sources).unwrap();
        assert_eq!(fixture.read(), Err(Error::ServiceUnavailable));
    }

    #[test]
    fn source_directory_cannot_also_supply_managed_anchors() {
        let fixture = Fixture::new();
        fs::write(fixture.at(paths::TRUST_ANCHORS).join(MANAGED), CA).unwrap();
        let root = fs::File::open(fixture.0.path()).unwrap();
        let source = open_directory(&root, paths::TRUST_ANCHORS).unwrap();
        let anchor = open_directory(&root, paths::TRUST_ANCHORS).unwrap();
        assert_eq!(
            read_directories(Some(&source), &anchor),
            Err(Error::ServiceUnavailable)
        );
    }
}
