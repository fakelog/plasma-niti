mod ffi;
mod files;
mod index;

use files::{Files, Leaf};
use index::Index;
use std::path::Path;

const MAX_INPUT: usize = 16 * 1024 * 1024;
const MAX_PAGE: u32 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
enum Error {
    InvalidInput = 1,
    InvalidCertificate = 2,
    NotFound = 3,
    StorageUnavailable = 4,
    Failed = 5,
}

fn valid_id(id: &[u8]) -> bool {
    id.len() == 71
        && id.starts_with(b"sha256:")
        && id[7..]
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn identifier(input: &[u8]) -> Result<&str, Error> {
    if !valid_id(input) {
        return Err(Error::InvalidInput);
    }
    std::str::from_utf8(input).map_err(|_| Error::InvalidInput)
}

struct Catalog<'a> {
    metadata: &'a Path,
    certificates: &'a Path,
}

struct OpenCatalog {
    // Drop the connection before releasing the flock shared with the C++ backend.
    index: Index,
    files: Files,
}

impl Catalog<'_> {
    fn open(&self) -> Result<OpenCatalog, Error> {
        let files = Files::open(self.metadata, self.certificates)?;
        let index = Index::open(files.database_path())?;
        Ok(OpenCatalog { index, files })
    }

    fn import_certificate(&self, id: &[u8], der: &[u8]) -> Result<(), Error> {
        if der.len() > MAX_INPUT {
            return Err(Error::InvalidInput);
        }
        let id = identifier(id)?;
        if der.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        let mut catalog = self.open()?;
        let indexed = catalog.index.contains(id)?;
        catalog.files.ensure_leaf(id, der, indexed)?;
        if !indexed {
            catalog.files.revoke_binding(id)?;
            catalog.index.insert(id)?;
        }
        Ok(())
    }

    fn list(&self, after: &[u8], limit: u32) -> Result<Vec<String>, Error> {
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(Error::InvalidInput);
        }
        let boundary = if after.is_empty() {
            ""
        } else {
            identifier(after)?
        };
        self.open()?.index.list(boundary, limit)
    }

    fn get(&self, id: &[u8]) -> Result<Vec<u8>, Error> {
        let id = identifier(id)?;
        Ok(self.open()?.matching_leaf(id)?.der)
    }

    fn remove(&self, id: &[u8]) -> Result<(), Error> {
        let id = identifier(id)?;
        let mut catalog = self.open()?;
        let leaf = catalog.matching_leaf(id)?;
        catalog.files.verify_identity(id, &leaf)?;
        catalog.files.revoke_binding(id)?;
        catalog.index.delete(id)?;
        catalog.files.cleanup(id);
        Ok(())
    }
}

impl OpenCatalog {
    fn matching_leaf(&self, id: &str) -> Result<Leaf, Error> {
        if !self.index.contains(id)? {
            return Err(Error::NotFound);
        }
        let leaf = self.files.read(id)?;
        if !ffi::matches_der(&leaf.der, id) {
            return Err(Error::Failed);
        }
        Ok(leaf)
    }
}
