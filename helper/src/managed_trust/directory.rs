use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(any(test, feature = "trust-backend"))]
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RawMode, Stat};
#[cfg(any(test, feature = "trust-backend"))]
use rustix::fs::FlockOperation;
use rustix::io::Errno;

use crate::errors::Error;

#[cfg(any(test, feature = "trust-backend"))]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Operations stay relative to the validated directory descriptor.
pub(super) struct Directory {
    dir: OwnedFd,
    owner: u32,
    #[cfg(any(test, feature = "trust-backend"))]
    locked: bool,
}

#[cfg(any(test, feature = "trust-backend"))]
impl Drop for Directory {
    fn drop(&mut self) {
        if self.locked {
            // A forked child can retain the open file description until exec.
            let _ = fs::flock(&self.dir, FlockOperation::Unlock);
        }
    }
}

impl AsFd for Directory {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.dir.as_fd()
    }
}

impl Directory {
    pub(super) fn open(parent: &impl AsFd, name: &str) -> Result<Self, Error> {
        Self::open_at(parent, component(name)?)
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn create_private(&self, name: &str) -> Result<Self, Error> {
        let mode = Mode::RUSR | Mode::WUSR | Mode::XUSR;
        fs::mkdirat(self, component(name)?, mode).map_err(|_| Error::Failed)?;
        let child = Self::open(self, name)?;
        fs::fchmod(&child, mode).map_err(|_| Error::Failed)?;
        child.sync()?;
        self.sync()?;
        Ok(child)
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn archive_if_present(&self, name: &str) -> Result<(), Error> {
        let mut dir = match Self::open(self, name) {
            Ok(dir) => dir,
            Err(Error::NotFound) => return Ok(()),
            Err(err) => return Err(err),
        };
        dir.lock_exclusive()?;
        let stat = fs::fstat(&dir).map_err(|_| Error::Failed)?;
        if !matches!(stat.st_mode & 0o7777, 0o700 | 0o2700) {
            return Err(Error::Conflict);
        }
        let retired = if super::arch::sealed(&dir).unwrap_or(false) {
            ".niti-retired"
        } else {
            ".niti-preserved"
        };
        let destination = match Self::open(self, retired) {
            Ok(destination) => destination,
            Err(Error::NotFound) => self.create_private(retired)?,
            Err(err) => return Err(err),
        };
        match fs::fstat(&destination).map_err(|_| Error::Failed)?.st_mode & 0o7777 {
            0o700 => {}
            0o2700 => {
                fs::fchmod(&destination, Mode::from_raw_mode(0o700)).map_err(|_| Error::Failed)?;
                destination.sync()?;
            }
            _ => return Err(Error::Conflict),
        }
        let archive = format!("{}-{}", stat.st_dev, stat.st_ino);
        fs::renameat_with(self, name, &destination, archive.as_str(), fs::RenameFlags::NOREPLACE)
            .map_err(|_| Error::Conflict)?;
        destination.sync()?;
        self.sync()
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn lock_root(root: &impl AsFd) -> Result<Self, Error> {
        let mut dir = Self::open_at(root, ".")?;
        dir.lock_exclusive()?;
        Ok(dir)
    }

    fn open_at(parent: &impl AsFd, name: &str) -> Result<Self, Error> {
        let parent_stat = fs::fstat(parent).map_err(|_| Error::Failed)?;
        let parent_mode = Mode::from_raw_mode(parent_stat.st_mode as RawMode);
        if file_type(&parent_stat) != FileType::Directory
            || parent_mode.intersects(Mode::WGRP | Mode::WOTH)
        {
            return Err(Error::Conflict);
        }
        let dir = match fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir) => dir,
            Err(Errno::NOENT) => return Err(Error::NotFound),
            Err(_) => return Err(Error::Conflict),
        };
        // The trusted owner is the one the fixture parent already carries; a
        // pre-planted foreign directory is never adopted as the namespace.
        let stat = fs::fstat(&dir).map_err(|_| Error::Failed)?;
        if file_type(&stat) != FileType::Directory
            || stat.st_uid != parent_stat.st_uid
            || Mode::from_raw_mode(stat.st_mode as RawMode).intersects(Mode::WGRP | Mode::WOTH)
        {
            return Err(Error::Conflict);
        }
        Ok(Directory {
            dir,
            owner: stat.st_uid,
            #[cfg(any(test, feature = "trust-backend"))]
            locked: false,
        })
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn lock_exclusive(&mut self) -> Result<(), Error> {
        fs::flock(&self.dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| Error::ServiceUnavailable)?;
        self.locked = true;
        Ok(())
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn sync(&self) -> Result<(), Error> {
        fs::fsync(&self.dir).map_err(|_| Error::Failed)
    }

    pub(super) fn read(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let name = component(name)?;
        let entry = match fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(Error::Failed),
        };
        self.read_inspected(name, &entry).map(Some)
    }

    fn read_inspected(&self, name: &str, entry: &Stat) -> Result<Vec<u8>, Error> {
        read_bytes(&self.open_inspected(name, entry)?)
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn read_synced(&self, name: &str) -> Result<Vec<u8>, Error> {
        let entry = fs::statat(&self.dir, component(name)?, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| Error::Conflict)?;
        let file = self.open_inspected(name, &entry)?;
        fs::fsync(&file).map_err(|_| Error::Failed)?;
        read_bytes(&file)
    }

    fn open_inspected(&self, name: &str, entry: &Stat) -> Result<OwnedFd, Error> {
        self.managed(entry)?;
        // O_NONBLOCK keeps a swapped-in FIFO from blocking the open; the
        // descriptor is then re-checked against the entry that was inspected.
        let file = match fs::openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => file,
            Err(Errno::NOENT) => return Err(Error::NotFound),
            Err(_) => return Err(Error::Failed),
        };
        let opened = fs::fstat(&file).map_err(|_| Error::Failed)?;
        self.managed(&opened)?;
        if !same_inode(entry, &opened) {
            return Err(Error::Conflict);
        }
        Ok(file)
    }

    pub(super) fn names(&self) -> Result<Vec<String>, Error> {
        let mut names = Vec::new();
        for entry in fs::Dir::read_from(&self.dir).map_err(|_| Error::Failed)? {
            let entry = entry.map_err(|_| Error::Failed)?;
            if let Ok(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        Ok(names)
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn replace(&self, name: &str, content: &[u8]) -> Result<(), Error> {
        self.replace_file(name, content, None)
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn anchor_mode(&self, name: &str) -> Result<u32, Error> {
        let entry = fs::statat(&self.dir, component(name)?, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| Error::Conflict)?;
        self.managed(&entry)?;
        Ok(entry.st_mode as u32 & 0o7777)
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn replace_file(&self, name: &str, content: &[u8], mode: Option<u32>) -> Result<(), Error> {
        if mode.is_some_and(|bits| bits & !0o644 != 0) {
            return Err(Error::Conflict);
        }
        let name = component(name)?;
        self.managed_target(name)?;
        let temp = temp_name();
        let file = fs::openat(
            &self.dir,
            &temp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| Error::Failed)?;
        let replaced = self.commit(&file, &temp, name, content, mode);
        if replaced.is_err() {
            let _ = fs::unlinkat(&self.dir, &temp, AtFlags::empty());
        }
        replaced
    }

    #[cfg(any(test, feature = "trust-backend"))]
    pub(super) fn remove(&self, name: &str) -> Result<(), Error> {
        let name = component(name)?;
        match fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                self.managed(&stat)?;
                fs::unlinkat(&self.dir, name, AtFlags::empty()).map_err(|_| Error::Failed)?;
            }
            Err(Errno::NOENT) => {}
            Err(_) => return Err(Error::Failed),
        }
        self.sync()
    }

    pub(super) fn same_as(&self, other: &Self) -> Result<bool, Error> {
        let left = fs::fstat(&self.dir).map_err(|_| Error::ServiceUnavailable)?;
        let right = fs::fstat(&other.dir).map_err(|_| Error::ServiceUnavailable)?;
        Ok(same_inode(&left, &right))
    }

    /// Writes are never opened through the managed name, so the only target
    /// that may already exist there is a complete managed file.
    #[cfg(any(test, feature = "trust-backend"))]
    fn managed_target(&self, name: &str) -> Result<(), Error> {
        match fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => self.managed(&stat),
            Err(Errno::NOENT) => Ok(()),
            Err(_) => Err(Error::Failed),
        }
    }

    #[cfg(any(test, feature = "trust-backend"))]
    fn commit(
        &self,
        file: &OwnedFd,
        temp: &str,
        name: &str,
        content: &[u8],
        mode: Option<u32>,
    ) -> Result<(), Error> {
        write_all(file, content)?;
        self.managed(&fs::fstat(file).map_err(|_| Error::Failed)?)?;
        if let Some(bits) = mode {
            fs::fchmod(file, Mode::from_raw_mode(bits as RawMode)).map_err(|_| Error::Failed)?;
        }
        fs::fsync(file).map_err(|_| Error::Failed)?;
        fs::renameat(&self.dir, temp, &self.dir, name).map_err(|_| Error::Failed)?;
        self.sync()
    }

    fn managed(&self, stat: &Stat) -> Result<(), Error> {
        if file_type(stat) != FileType::RegularFile
            || stat.st_nlink != 1
            || stat.st_uid != self.owner
            || Mode::from_raw_mode(stat.st_mode as RawMode).intersects(Mode::WGRP | Mode::WOTH)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn component(name: &str) -> Result<&str, Error> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.bytes().any(|byte| byte == b'/' || byte == 0)
    {
        return Err(Error::InvalidArg);
    }
    Ok(name)
}

fn file_type(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode as RawMode)
}

fn same_inode(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}

#[cfg(any(test, feature = "trust-backend"))]
fn temp_name() -> String {
    format!(
        ".niti-temp-{}-{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    )
}

fn read_bytes(file: &OwnedFd) -> Result<Vec<u8>, Error> {
    let mut content = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = rustix::io::retry_on_intr(|| rustix::io::read(file, &mut buffer[..]))
            .map_err(|_| Error::Failed)?;
        if read == 0 {
            return Ok(content);
        }
        content.extend_from_slice(&buffer[..read]);
    }
}

#[cfg(any(test, feature = "trust-backend"))]
fn write_all(file: &OwnedFd, mut content: &[u8]) -> Result<(), Error> {
    while !content.is_empty() {
        let written = rustix::io::retry_on_intr(|| rustix::io::write(file, content))
            .map_err(|_| Error::Failed)?;
        if written == 0 {
            return Err(Error::Failed);
        }
        content = &content[written..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_trust::fixture_fs;
    use std::fs as std_fs;
    use std::fs::File;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    struct Fixture {
        root: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let root = fixture_fs::root();
            fixture_fs::create_dir(root.path().join("managed")).expect("managed");
            Fixture { root }
        }

        fn parent(&self) -> File {
            File::open(self.root.path()).expect("parent")
        }

        fn open(&self, name: &str) -> Directory {
            Directory::open(&self.parent(), name).expect("directory")
        }

        fn managed(&self) -> PathBuf {
            self.root.path().join("managed")
        }

        fn path(&self, name: &str) -> PathBuf {
            self.managed().join(name)
        }
    }

    #[test]
    fn names_outside_the_directory_are_refused() {
        let fixture = Fixture::new();
        let parent = fixture.parent();
        for name in ["", ".", "..", "../escape", "managed/../managed", "niti\0"] {
            assert_eq!(Directory::open(&parent, name).err(), Some(Error::InvalidArg));
        }
        fixture_fs::write(fixture.root.path().join("file"), b"x").expect("file");
        symlink(fixture.managed(), fixture.root.path().join("link")).expect("link");
        assert_eq!(Directory::open(&parent, "missing").err(), Some(Error::NotFound));
        assert_eq!(Directory::open(&parent, "file").err(), Some(Error::Conflict));
        assert_eq!(Directory::open(&parent, "link").err(), Some(Error::Conflict));
        assert!(Directory::open(&parent, "managed").is_ok());
    }

    #[test]
    fn shareable_namespace_is_refused() {
        let fixture = Fixture::new();
        std_fs::set_permissions(fixture.root.path(), std_fs::Permissions::from_mode(0o720))
            .expect("mode");
        assert_eq!(Directory::open(&fixture.parent(), "managed").err(), Some(Error::Conflict));
        std_fs::set_permissions(fixture.root.path(), std_fs::Permissions::from_mode(0o700))
            .expect("mode");
        std_fs::set_permissions(fixture.managed(), std_fs::Permissions::from_mode(0o720))
            .expect("mode");
        assert_eq!(Directory::open(&fixture.parent(), "managed").err(), Some(Error::Conflict));
        std_fs::set_permissions(fixture.managed(), std_fs::Permissions::from_mode(0o700))
            .expect("mode");
        assert!(Directory::open(&fixture.parent(), "managed").is_ok());
    }

    #[test]
    fn unsafe_managed_names_are_never_read_replaced_or_removed() {
        let fixture = Fixture::new();
        let dir = fixture.open("managed");
        let sentinel = fixture.root.path().join("sentinel");
        fixture_fs::write(&sentinel, b"sentinel").expect("sentinel");
        symlink(&sentinel, fixture.path("pinned.pem")).expect("symlink");
        std_fs::hard_link(&sentinel, fixture.path("linked.pem")).expect("hardlink");
        fixture_fs::create_dir(fixture.path("nested")).expect("directory");
        rustix::fs::mkfifoat(&dir.dir, "fifo", Mode::RUSR | Mode::WUSR).expect("fifo");

        for name in ["pinned.pem", "linked.pem", "nested", "fifo"] {
            assert_eq!(dir.read(name).err(), Some(Error::Conflict));
            assert_eq!(dir.replace(name, b"payload").err(), Some(Error::Conflict));
            assert_eq!(dir.remove(name).err(), Some(Error::Conflict));
        }
        assert_eq!(std_fs::read(&sentinel).expect("sentinel"), b"sentinel".to_vec());
        let pinned = std_fs::symlink_metadata(fixture.path("pinned.pem")).expect("pinned");
        assert!(pinned.file_type().is_symlink());
        assert_eq!(std_fs::read_dir(fixture.managed()).expect("entries").count(), 4);
    }

    #[test]
    fn removal_after_inspection_is_distinct_from_an_unreadable_file() {
        let fixture = Fixture::new();
        let dir = fixture.open("managed");
        let name = "candidate.pem";
        fixture_fs::write(fixture.path(name), b"candidate").unwrap();
        let entry = fs::statat(&dir.dir, name, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        std_fs::remove_file(fixture.path(name)).unwrap();
        assert_eq!(dir.read_inspected(name, &entry), Err(Error::NotFound));
    }

    #[test]
    fn replacement_is_reopenable_and_removal_is_descriptor_relative() {
        let fixture = Fixture::new();
        let dir = fixture.open("managed");
        assert_eq!(dir.read("anchor.pem"), Ok(None));
        assert_eq!(dir.remove("anchor.pem"), Ok(()));
        dir.replace("anchor.pem", b"first").expect("replace");
        assert_eq!(dir.read("anchor.pem"), Ok(Some(b"first".to_vec())));
        dir.replace("anchor.pem", b"second").expect("replace");
        assert_eq!(dir.read("anchor.pem"), Ok(Some(b"second".to_vec())));
        assert_eq!(std_fs::read(fixture.path("anchor.pem")).expect("anchor"), b"second".to_vec());
        dir.remove("anchor.pem").expect("remove");
        assert_eq!(dir.read("anchor.pem"), Ok(None));
        assert!(!fixture.path("anchor.pem").exists());
        assert_eq!(std_fs::read_dir(fixture.managed()).expect("entries").count(), 0);
    }

    #[test]
    fn directory_namespace_is_identified_by_the_open_descriptor() {
        let fixture = Fixture::new();
        fixture_fs::create_dir(fixture.root.path().join("other")).expect("other");
        let mut first = fixture.open("managed");
        let mut second = fixture.open("managed");
        let other = fixture.open("other");
        assert_eq!(first.same_as(&second), Ok(true));
        assert_eq!(first.same_as(&other), Ok(false));
        first.lock_exclusive().expect("lock");
        assert_eq!(
            second.lock_exclusive(),
            Err(Error::ServiceUnavailable)
        );
        assert!(first.lock_exclusive().is_ok());
        let inherited = first.as_fd().try_clone_to_owned().unwrap();
        drop(first);
        assert_eq!(second.lock_exclusive(), Ok(()));
        drop(inherited);
    }
}
