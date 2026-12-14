use std::collections::BTreeMap;

use crate::{
    errors::Error,
    trust::{decode_anchor_pem, validate_anchor_der},
};

mod directory;
pub mod dispatch;
mod reader;
pub mod transaction;

#[cfg(test)]
mod fixture_fs {
    use std::fs::{DirBuilder, File};
    use std::io::{self, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub fn root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("private fixture root")
    }

    pub fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
        DirBuilder::new().mode(0o700).create(path)
    }

    pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
        DirBuilder::new().recursive(true).mode(0o700).create(path)
    }

    pub fn write(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) -> io::Result<()> {
        File::options().create(true).write(true).truncate(true).mode(0o600)
            .open(path)?.write_all(bytes.as_ref())
    }
}

pub use reader::{read_provider_inventory, read_system_inventory};
pub(crate) use reader::read_legacy_ca;

#[cfg(feature = "trust-backend")]
pub fn read_system_receipt(change: &transaction::Change) -> Result<Option<transaction::Finished>, Error> {
    filesystem::read_arch_receipt(&std::fs::File::from(reader::system_root()?), change)
}

#[cfg(feature = "trust-arch")]
pub fn read_system_arch_inventory() -> Result<Vec<ManagedCandidate>, Error> {
    filesystem::read_arch_inventory(&std::fs::File::from(reader::system_root()?))
}

#[cfg(feature = "trust-arch")]
pub fn initialize_system_journal() -> Result<(), Error> {
    use nix::unistd::{Group, User};

    if !rustix::process::geteuid().is_root() || !rustix::process::getuid().is_root() {
        return Err(Error::Failed);
    }
    let reader = User::from_name("niti-trust")
        .map_err(|_| Error::ServiceUnavailable)?
        .filter(|user| !user.uid.is_root())
        .ok_or(Error::ServiceUnavailable)?;
    let group = Group::from_name("niti-trust")
        .map_err(|_| Error::ServiceUnavailable)?
        .filter(|group| group.gid == reader.gid && group.gid.as_raw() != 0)
        .ok_or(Error::ServiceUnavailable)?;
    let gid = rustix::process::Gid::from_raw(group.gid.as_raw());
    filesystem::initialize_arch(&std::fs::File::from(reader::system_root()?), gid)
}

#[cfg(feature = "trust-arch")]
pub fn open_system_writer(change: &transaction::Change, resolve_only: bool) -> Result<Box<filesystem::ArchBackend>, Error> {
    if !rustix::process::geteuid().is_root() {
        return Err(Error::Failed);
    }
    let root = std::fs::File::from(reader::system_root()?);
    Ok(Box::new(filesystem::ArchBackend::for_claim(&root, change, resolve_only)?))
}

#[cfg(any(test, feature = "trust-backend"))]
pub mod filesystem;
#[cfg(any(test, feature = "trust-backend"))]
pub mod arch;

#[derive(Debug, PartialEq, Eq)]
pub struct ManagedCandidate {
    pub credential_id: String,
    pub subject: String,
    pub issuer: String,
    pub source_available: bool,
    pub managed_anchor: bool,
}

/// Inputs come from separately read, trusted stores. `anchors` must contain
/// only Niti-managed files from a reconciled snapshot, never system trust labels.
pub fn inventory<'a>(
    sources: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    anchors: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<Vec<ManagedCandidate>, Error> {
    let mut candidates = BTreeMap::new();
    for (id, pem) in sources {
        if let Ok(candidate) = describe(id, pem, true) {
            candidates.insert(id, candidate);
        }
    }
    for (id, pem) in anchors {
        // An invalid managed anchor is not an absent anchor.
        let candidate = describe(id, pem, false).map_err(|_| Error::ServiceUnavailable)?;
        candidates
            .entry(id)
            .and_modify(|row| row.managed_anchor = true)
            .or_insert(candidate);
    }
    Ok(candidates.into_values().collect())
}

fn describe(id: &str, pem: &[u8], source: bool) -> Result<ManagedCandidate, Error> {
    let der = decode_anchor_pem(pem)?;
    let cert = validate_signing_ca(id, &der)?;
    Ok(ManagedCandidate {
        credential_id: id.to_owned(),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        source_available: source,
        managed_anchor: !source,
    })
}

pub(crate) fn validate_signing_ca<'a>(
    id: &str,
    der: &'a [u8],
) -> Result<x509_parser::certificate::X509Certificate<'a>, Error> {
    let cert = validate_anchor_der(id, der)?;
    if cert
        .key_usage()
        .map_err(|_| Error::InvalidArg)?
        .is_some_and(|usage| !usage.value.key_cert_sign())
    {
        return Err(Error::InvalidArg);
    }
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &[u8] = include_bytes!("../tests/fixtures/ca.pem");
    const CLIENT: &[u8] = include_bytes!("../tests/fixtures/client.pem");
    const CA_ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
    const CLIENT_ID: &str =
        "sha256:65bbd9869b08ea0b4d8002e161f1586b986976721045e81a91d98fbcb01ae9e8";

    #[test]
    fn inventory_exposes_only_verified_sources_and_merges_matching_anchors() {
        let rows = inventory([(CA_ID, CA), (CLIENT_ID, CLIENT)], [(CA_ID, CA)]).unwrap();
        assert_eq!(
            rows,
            [ManagedCandidate {
                credential_id: CA_ID.to_owned(),
                subject: "CN=Plasma Niti Test CA, O=Test".to_owned(),
                issuer: "CN=Plasma Niti Test CA, O=Test".to_owned(),
                source_available: true,
                managed_anchor: true,
            }]
        );
    }

    #[test]
    fn managed_anchor_remains_visible_after_source_disappears() {
        let rows = inventory([], [(CA_ID, CA)]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id, CA_ID);
        assert!(!rows[0].source_available);
        assert!(rows[0].managed_anchor);
    }

    #[test]
    fn cannot_report_a_known_anchor_under_a_different_fingerprint() {
        assert_eq!(
            inventory([(CA_ID, CA)], [(CLIENT_ID, CA)]),
            Err(Error::ServiceUnavailable)
        );
    }

    #[test]
    fn non_signing_ca_is_not_a_source_or_a_valid_managed_anchor() {
        let pem = include_bytes!("../tests/fixtures/non-signing-ca.pem").as_slice();
        let id = "sha256:e1cabb0d7bfc9b530fd5d6a64842e69308e0146e5812d08190b1588e9a45ed40";
        assert!(inventory([(id, pem)], []).unwrap().is_empty());
        assert_eq!(inventory([], [(id, pem)]), Err(Error::ServiceUnavailable));
    }
}
