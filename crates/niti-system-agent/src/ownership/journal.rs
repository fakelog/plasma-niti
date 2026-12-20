use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
#[cfg(test)]
use std::os::unix::ffi::OsStrExt;
#[cfg(test)]
use std::path::Path;
use std::sync::Mutex;

use nix::libc;
use niti_core::ApiError;
use serde::de::DeserializeOwned;
use serde::Serialize;

const RECORD_NAME: &CStr = c"journal.json";
const TEMP_NAME: &CStr = c"journal.json.tmp";
const MAX_RECORD_BYTES: usize = 64 * 1024;

pub(super) struct Journal {
    dir: File,
    owner: u32,
    gate: Mutex<()>,
}

impl Journal {
    pub(super) fn system() -> Result<Self, ApiError> {
        let dir = open_system_directory()?;
        Self::from_directory(dir, 0)
    }

    #[cfg(test)]
    pub(super) fn fixture(path: &Path) -> Result<Self, ApiError> {
        let dir = open_fixture_directory(path)?;
        Self::from_directory(dir, unsafe { libc::geteuid() })
    }

    fn from_directory(dir: File, owner: u32) -> Result<Self, ApiError> {
        check_directory(&dir, owner)?;
        lock_exclusive(&dir)?;
        sync_dir(&dir)?;
        cleanup_stale_temp(&dir, owner)?;
        match stat_at(dir.as_raw_fd(), RECORD_NAME)? {
            Some(stat) if valid_record_stat(&stat, owner) => {}
            Some(_) => return Err(ApiError::ServiceUnavailable),
            None => {}
        }
        Ok(Self {
            dir,
            owner,
            gate: Mutex::new(()),
        })
    }

    pub(super) fn load<T: DeserializeOwned>(&self) -> Result<Option<T>, ApiError> {
        let _gate = self.gate.lock().map_err(|_| ApiError::ServiceUnavailable)?;
        check_directory(&self.dir, self.owner)?;
        let dirfd = self.dir.as_raw_fd();
        let expected = match stat_at(dirfd, RECORD_NAME)? {
            None => return Ok(None),
            Some(stat) if valid_record_stat(&stat, self.owner) => stat,
            Some(_) => return Err(ApiError::ServiceUnavailable),
        };
        let file = open_record(dirfd)?;
        let meta = file.metadata().map_err(|_| ApiError::ServiceUnavailable)?;
        if meta.dev() != expected.st_dev as u64
            || meta.ino() != expected.st_ino as u64
            || !valid_record_metadata(&meta, self.owner)
        {
            return Err(ApiError::ServiceUnavailable);
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ApiError::ServiceUnavailable)?;
        if bytes.len() > MAX_RECORD_BYTES || bytes.len() as u64 != meta.len() {
            return Err(ApiError::ServiceUnavailable);
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| ApiError::Failed)
    }

    pub(super) fn store<T: Serialize>(&self, record: &T) -> Result<(), ApiError> {
        let bytes = serde_json::to_vec(record).map_err(|_| ApiError::Failed)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(ApiError::InvalidArg);
        }
        let _gate = self.gate.lock().map_err(|_| ApiError::ServiceUnavailable)?;
        check_directory(&self.dir, self.owner)?;
        cleanup_stale_temp(&self.dir, self.owner)?;
        let dirfd = self.dir.as_raw_fd();
        if let Some(stat) = stat_at(dirfd, RECORD_NAME)? {
            if !valid_record_stat(&stat, self.owner) {
                return Err(ApiError::ServiceUnavailable);
            }
        }
        self.write_atomic(&bytes)
    }

    fn write_atomic(&self, bytes: &[u8]) -> Result<(), ApiError> {
        let dirfd = self.dir.as_raw_fd();
        let mut temp = open_temp(dirfd)?;
        let prepared = (|| -> Result<(), ApiError> {
            let meta = temp.metadata().map_err(|_| ApiError::Failed)?;
            if !meta.is_file() || meta.uid() != self.owner || meta.nlink() != 1 {
                return Err(ApiError::ServiceUnavailable);
            }
            set_private_mode(&temp)?;
            temp.write_all(bytes).map_err(|_| ApiError::Failed)?;
            temp.sync_all().map_err(|_| ApiError::Failed)?;
            let meta = temp.metadata().map_err(|_| ApiError::Failed)?;
            if !meta.is_file()
                || meta.uid() != self.owner
                || meta.nlink() != 1
                || meta.mode() & 0o7777 != 0o600
                || meta.len() != bytes.len() as u64
            {
                return Err(ApiError::Failed);
            }
            Ok(())
        })();
        if let Err(error) = prepared {
            drop(temp);
            let _ = unlink_at(dirfd, TEMP_NAME);
            return Err(error);
        }
        drop(temp);
        if let Err(error) = rename_temp(dirfd) {
            let _ = unlink_at(dirfd, TEMP_NAME);
            return Err(error);
        }
        sync_dir(&self.dir)
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.dir.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn open_system_directory() -> Result<File, ApiError> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(ApiError::ServiceUnavailable);
    }
    let root_fd = loop {
        let fd = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            break fd;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::ServiceUnavailable);
    };
    let mut current = unsafe { File::from_raw_fd(root_fd) };
    check_trusted_ancestor(&current)?;
    for (index, component) in [c"var", c"lib", c"niti-ownership"].into_iter().enumerate() {
        let next = open_directory_at(current.as_raw_fd(), component)?;
        if index == 2 {
            check_directory(&next, 0)?;
        } else {
            check_trusted_ancestor(&next)?;
        }
        current = next;
    }
    Ok(current)
}

#[cfg(test)]
fn open_fixture_directory(path: &Path) -> Result<File, ApiError> {
    let encoded = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| ApiError::ServiceUnavailable)?;
    let fd = loop {
        let fd = unsafe {
            libc::open(
                encoded.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            break fd;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::ServiceUnavailable);
    };
    let dir = unsafe { File::from_raw_fd(fd) };
    check_directory(&dir, unsafe { libc::geteuid() })?;
    Ok(dir)
}

fn open_directory_at(dirfd: RawFd, name: &CStr) -> Result<File, ApiError> {
    loop {
        let fd = unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::ServiceUnavailable);
    }
}

fn check_trusted_ancestor(dir: &File) -> Result<(), ApiError> {
    let meta = dir.metadata().map_err(|_| ApiError::ServiceUnavailable)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(())
}

fn check_directory(dir: &File, owner: u32) -> Result<(), ApiError> {
    let meta = dir.metadata().map_err(|_| ApiError::ServiceUnavailable)?;
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o7777 != 0o700 {
        return Err(ApiError::ServiceUnavailable);
    }
    Ok(())
}

fn lock_exclusive(dir: &File) -> Result<(), ApiError> {
    loop {
        let rc = unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK) => return Err(ApiError::Conflict),
            _ => return Err(ApiError::ServiceUnavailable),
        }
    }
}

fn cleanup_stale_temp(dir: &File, owner: u32) -> Result<(), ApiError> {
    let dirfd = dir.as_raw_fd();
    match stat_at(dirfd, TEMP_NAME)? {
        None => Ok(()),
        Some(stat) if valid_temp_stat(&stat, owner) => {
            unlink_at(dirfd, TEMP_NAME)?;
            sync_dir(dir)
        }
        Some(_) => Err(ApiError::ServiceUnavailable),
    }
}

fn stat_at(dirfd: RawFd, name: &CStr) -> Result<Option<libc::stat>, ApiError> {
    loop {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
        let rc = unsafe {
            libc::fstatat(
                dirfd,
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(Some(unsafe { stat.assume_init() }));
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENOENT) => return Ok(None),
            Some(libc::EINTR) => continue,
            _ => return Err(ApiError::ServiceUnavailable),
        }
    }
}

fn valid_record_stat(stat: &libc::stat, owner: u32) -> bool {
    is_regular(stat)
        && stat.st_uid as u32 == owner
        && stat.st_mode as u32 & 0o7777 == 0o600
        && stat.st_nlink == 1
        && stat.st_size >= 0
        && stat.st_size as u64 <= MAX_RECORD_BYTES as u64
}

fn valid_temp_stat(stat: &libc::stat, owner: u32) -> bool {
    is_regular(stat)
        && stat.st_uid as u32 == owner
        && stat.st_mode as u32 & 0o7777 & !0o600 == 0
        && stat.st_nlink == 1
}

fn is_regular(stat: &libc::stat) -> bool {
    stat.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFREG as u32
}

fn valid_record_metadata(meta: &std::fs::Metadata, owner: u32) -> bool {
    meta.is_file()
        && meta.uid() == owner
        && meta.mode() & 0o7777 == 0o600
        && meta.nlink() == 1
        && meta.len() <= MAX_RECORD_BYTES as u64
}

fn open_record(dirfd: RawFd) -> Result<File, ApiError> {
    loop {
        let fd = unsafe {
            libc::openat(
                dirfd,
                RECORD_NAME.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::ServiceUnavailable);
    }
}

fn open_temp(dirfd: RawFd) -> Result<File, ApiError> {
    loop {
        let fd = unsafe {
            libc::openat(
                dirfd,
                TEMP_NAME.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::ServiceUnavailable);
    }
}

fn set_private_mode(file: &File) -> Result<(), ApiError> {
    loop {
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::Failed);
    }
}

fn rename_temp(dirfd: RawFd) -> Result<(), ApiError> {
    loop {
        let rc = unsafe {
            libc::renameat(
                dirfd,
                TEMP_NAME.as_ptr(),
                dirfd,
                RECORD_NAME.as_ptr(),
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::Failed);
    }
}

fn unlink_at(dirfd: RawFd, name: &CStr) -> Result<(), ApiError> {
    loop {
        let rc = unsafe { libc::unlinkat(dirfd, name.as_ptr(), 0) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENOENT) => return Ok(()),
            Some(libc::EINTR) => continue,
            _ => return Err(ApiError::Failed),
        }
    }
}

fn sync_dir(dir: &File) -> Result<(), ApiError> {
    loop {
        let rc = unsafe { libc::fsync(dir.as_raw_fd()) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ApiError::Failed);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde::Deserialize;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        serial: u64,
        token: String,
        settled: bool,
    }

    fn sample(serial: u64, settled: bool) -> Sample {
        Sample {
            serial,
            token: "00000000-0000-0000-0000-000000000001".to_owned(),
            settled,
        }
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    pub(in crate::ownership) fn state_dir() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        tmp
    }

    #[test]
    fn fixture_round_trips_a_single_slot_and_retains_the_settled_record() {
        let dir = state_dir();
        {
            let journal = Journal::fixture(dir.path()).unwrap();
            assert_eq!(journal.load::<Sample>().unwrap(), None);

            let staged = sample(1, false);
            journal.store(&staged).unwrap();
            assert_eq!(journal.load::<Sample>().unwrap(), Some(staged));

            let settled = sample(2, true);
            journal.store(&settled).unwrap();
            assert_eq!(journal.load::<Sample>().unwrap().as_ref(), Some(&settled));

            let record = dir.path().join("journal.json");
            let meta = fs::metadata(&record).unwrap();
            assert_eq!(meta.mode() & 0o7777, 0o600);
            assert!(!dir.path().join("journal.json.tmp").exists());
            let stored: Sample = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
            assert_eq!(stored, settled);
        }
        let reopened = Journal::fixture(dir.path()).unwrap();
        assert_eq!(reopened.load::<Sample>().unwrap(), Some(sample(2, true)));
    }

    #[test]
    fn a_second_live_journal_is_refused_without_disturbing_the_first() {
        let dir = state_dir();
        let first = Journal::fixture(dir.path()).unwrap();
        first.store(&sample(1, true)).unwrap();
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::Conflict)
        );
        assert_eq!(first.load::<Sample>().unwrap(), Some(sample(1, true)));
        drop(first);
        let reopened = Journal::fixture(dir.path()).unwrap();
        assert_eq!(reopened.load::<Sample>().unwrap(), Some(sample(1, true)));
    }

    #[test]
    fn stale_torn_temp_is_discarded_without_losing_the_record() {
        let dir = state_dir();
        let original = sample(1, false);
        {
            let journal = Journal::fixture(dir.path()).unwrap();
            journal.store(&original).unwrap();
        }
        let temp = dir.path().join("journal.json.tmp");
        write_private(&temp, b"{\"serial\":2,");

        let journal = Journal::fixture(dir.path()).unwrap();
        assert!(!temp.exists());
        assert_eq!(journal.load::<Sample>().unwrap(), Some(original.clone()));

        let next = sample(2, true);
        journal.store(&next).unwrap();
        assert!(!temp.exists());
        assert_eq!(journal.load::<Sample>().unwrap(), Some(next));
    }

    #[test]
    fn symlinked_temp_is_not_followed_or_removed() {
        let dir = state_dir();
        let target = dir.path().join("outside");
        write_private(&target, b"{}");
        let temp = dir.path().join("journal.json.tmp");
        symlink(&target, &temp).unwrap();
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );
        assert!(temp.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"{}");
    }

    #[test]
    fn untrusted_record_paths_and_permissions_are_rejected() {
        let dir = state_dir();
        let outside = dir.path().join("outside");
        write_private(&outside, b"{}");
        symlink(&outside, dir.path().join("journal.json")).unwrap();
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );

        let dir = state_dir();
        let outside = dir.path().join("outside");
        write_private(&outside, b"{}");
        fs::hard_link(&outside, dir.path().join("journal.json")).unwrap();
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );

        let dir = state_dir();
        {
            let journal = Journal::fixture(dir.path()).unwrap();
            journal.store(&sample(1, true)).unwrap();
        }
        fs::set_permissions(
            dir.path().join("journal.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );
    }

    #[test]
    fn non_regular_and_unbounded_records_are_rejected_without_blocking() {
        let dir = state_dir();
        let path = dir.path().join("journal.json");
        let encoded = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { nix::libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );

        let dir = state_dir();
        write_private(
            &dir.path().join("journal.json"),
            &vec![b'x'; MAX_RECORD_BYTES + 1],
        );
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );

        let dir = state_dir();
        fs::create_dir(dir.path().join("journal.json")).unwrap();
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );
    }

    #[test]
    fn insecure_or_missing_state_directory_is_rejected() {
        let dir = state_dir();
        assert_eq!(
            Journal::fixture(&dir.path().join("missing")).err(),
            Some(ApiError::ServiceUnavailable)
        );

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            Journal::fixture(dir.path()).err(),
            Some(ApiError::ServiceUnavailable)
        );

        let target = state_dir();
        let holder = state_dir();
        let link = holder.path().join("state-link");
        symlink(target.path(), &link).unwrap();
        assert_eq!(
            Journal::fixture(&link).err(),
            Some(ApiError::ServiceUnavailable)
        );
    }

    #[test]
    fn corrupt_record_is_reported_and_preserved() {
        let dir = state_dir();
        {
            let journal = Journal::fixture(dir.path()).unwrap();
            journal.store(&sample(1, false)).unwrap();
        }
        let path = dir.path().join("journal.json");
        write_private(&path, b"{\"serial\":");
        let journal = Journal::fixture(dir.path()).unwrap();
        assert_eq!(journal.load::<Sample>().err(), Some(ApiError::Failed));
        assert_eq!(fs::read(&path).unwrap(), b"{\"serial\":");
    }

    #[test]
    fn oversized_store_is_rejected_without_changing_the_record() {
        let dir = state_dir();
        let journal = Journal::fixture(dir.path()).unwrap();
        let original = sample(1, false);
        journal.store(&original).unwrap();
        let oversized = Sample {
            serial: 2,
            token: "x".repeat(MAX_RECORD_BYTES),
            settled: true,
        };
        assert_eq!(
            journal.store(&oversized).err(),
            Some(ApiError::InvalidArg)
        );
        assert_eq!(journal.load::<Sample>().unwrap(), Some(original));
        assert!(!dir.path().join("journal.json.tmp").exists());
    }
}
