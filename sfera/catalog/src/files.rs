use crate::{Error, MAX_INPUT};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use Error::{Failed, StorageUnavailable};

const INDEX: &CStr = c"catalog.sqlite3";

pub(super) struct Files {
    _lock: File,
    metadata: File,
    certificates: File,
    database: PathBuf,
}

pub(super) struct Leaf {
    pub(super) der: Vec<u8>,
    identity: Metadata,
}

fn open_at(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // A successful openat transfers its fresh descriptor to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn directory(path: &Path) -> Result<(File, Metadata), Error> {
    if !path.is_absolute() {
        return Err(StorageUnavailable);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| StorageUnavailable)?;
    let info = file.metadata().map_err(|_| StorageUnavailable)?;
    if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
        return Err(StorageUnavailable);
    }
    Ok((file, info))
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn leaf_name(id: &str) -> Result<CString, Error> {
    let digest = id.strip_prefix("sha256:").ok_or(Failed)?;
    CString::new(format!("{digest}.der")).map_err(|_| Failed)
}

impl Files {
    pub(super) fn open(metadata: &Path, certificates: &Path) -> Result<Self, Error> {
        let (root, root_info) = directory(metadata)?;
        let (certificates, cert_info) = directory(certificates)?;
        if same_file(&root_info, &cert_info) {
            return Err(StorageUnavailable);
        }
        let lock =
            open_at(&root, INDEX, libc::O_RDWR | libc::O_CREAT).map_err(|_| StorageUnavailable)?;
        let info = lock.metadata().map_err(|_| StorageUnavailable)?;
        if !info.is_file() || info.uid() != unsafe { libc::geteuid() } {
            return Err(StorageUnavailable);
        }
        while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(StorageUnavailable);
            }
        }
        let database = metadata.join("catalog.sqlite3");
        let current = database
            .symlink_metadata()
            .map_err(|_| StorageUnavailable)?;
        if !same_file(&current, &info) {
            return Err(StorageUnavailable);
        }
        Ok(Self {
            _lock: lock,
            metadata: root,
            certificates,
            database,
        })
    }

    pub(super) fn database_path(&self) -> &Path {
        &self.database
    }

    fn read_leaf(&self, name: &CStr, sync: bool) -> Result<Option<Leaf>, Error> {
        let file = match open_at(&self.certificates, name, libc::O_RDONLY | libc::O_NONBLOCK) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Failed),
        };
        let identity = file.metadata().map_err(|_| Failed)?;
        if !identity.is_file() || identity.len() > MAX_INPUT as u64 {
            return Err(Failed);
        }
        let mut der = Vec::new();
        (&file)
            .take(MAX_INPUT as u64 + 1)
            .read_to_end(&mut der)
            .map_err(|_| Failed)?;
        if der.len() as u64 != identity.len() {
            return Err(Failed);
        }
        if sync {
            file.sync_all().map_err(|_| Failed)?;
        }
        Ok(Some(Leaf { der, identity }))
    }

    pub(super) fn read(&self, id: &str) -> Result<Leaf, Error> {
        self.read_leaf(&leaf_name(id)?, false)?.ok_or(Failed)
    }

    pub(super) fn ensure_leaf(&self, id: &str, der: &[u8], indexed: bool) -> Result<(), Error> {
        let name = leaf_name(id)?;
        match self.read_leaf(&name, !indexed)? {
            Some(leaf) if leaf.der == der => {
                if indexed {
                    return Ok(());
                }
            }
            None if !indexed => self.publish(&name, der)?,
            _ => return Err(Failed),
        }
        // An orphan may have survived a crash before its directory entry was synced.
        self.certificates.sync_all().map_err(|_| Failed)
    }

    fn publish(&self, name: &CStr, der: &[u8]) -> Result<(), Error> {
        static SEQUENCE: AtomicU32 = AtomicU32::new(0);
        let directory = self.certificates.as_raw_fd();
        for _ in 0..8 {
            let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let temp = CString::new(format!(".catalog-{}-{n}.tmp", std::process::id()))
                .map_err(|_| Failed)?;
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
            let mut file = match open_at(&self.certificates, &temp, flags) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(Failed),
            };
            let written = file.write_all(der).and_then(|_| file.sync_all());
            let closed = unsafe { libc::close(file.into_raw_fd()) };
            let published = written.is_ok()
                && closed == 0
                && unsafe { libc::linkat(directory, temp.as_ptr(), directory, name.as_ptr(), 0) }
                    == 0;
            unsafe { libc::unlinkat(directory, temp.as_ptr(), 0) };
            return if published { Ok(()) } else { Err(Failed) };
        }
        Err(Failed)
    }

    pub(super) fn verify_identity(&self, id: &str, leaf: &Leaf) -> Result<(), Error> {
        let current = open_at(&self.certificates, &leaf_name(id)?, libc::O_PATH)
            .and_then(|file| file.metadata())
            .map_err(|_| Failed)?;
        if !current.is_file() || !same_file(&current, &leaf.identity) {
            return Err(Failed);
        }
        Ok(())
    }

    pub(super) fn cleanup(&self, id: &str) {
        if let Ok(name) = leaf_name(id) {
            unsafe { libc::unlinkat(self.certificates.as_raw_fd(), name.as_ptr(), 0) };
            let _ = self.certificates.sync_all();
        }
    }

    pub(super) fn revoke_binding(&self, id: &str) -> Result<(), Error> {
        let digest = id.strip_prefix("sha256:").ok_or(Failed)?;
        let name = CString::new(format!("{digest}.binding")).map_err(|_| Failed)?;
        let directory = self.metadata.as_raw_fd();
        match open_at(&self.metadata, &name, libc::O_PATH) {
            Ok(file) => {
                let info = file.metadata().map_err(|_| Failed)?;
                if !info.is_file()
                    || info.nlink() != 1
                    || (info.uid() != 0 && info.uid() != unsafe { libc::geteuid() })
                    || (info.mode() & (libc::S_IWGRP | libc::S_IWOTH)) != 0
                {
                    return Err(Failed);
                }
                if unsafe { libc::unlinkat(directory, name.as_ptr(), 0) } != 0
                    && io::Error::last_os_error().kind() != io::ErrorKind::NotFound
                {
                    return Err(Failed);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Failed),
        }
        self.metadata.sync_all().map_err(|_| StorageUnavailable)
    }
}
