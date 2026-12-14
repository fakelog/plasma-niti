use std::{collections::BTreeMap, fs::File};

use rustix::fs::{self, AtFlags, FileType, RawMode, RenameFlags};
use rustix::io::Errno;

use super::directory::Directory;
use crate::errors::Error;

mod publication;
pub use publication::Publication;
pub(super) use publication::sealed;

pub(super) fn extract(
    vendor: &Directory, local: &Directory, projection: &Directory, output: &Directory,
) -> Result<(), Error> {
    use rustix::io::{fcntl_setfd, FdFlags};
    use std::os::fd::AsFd;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut sandbox = Command::new("/usr/bin/bwrap");
    sandbox.env_clear().current_dir("/")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .args(["--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL"])
        .args(["--clearenv", "--setenv", "PATH", "/usr/bin"])
        .args(["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"])
        .args(["--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin"])
        .args(["--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64"]);
    let mounts = [
        (vendor, "--ro-bind-fd", "/usr/share/ca-certificates"),
        (local, "--ro-bind-fd", "/etc/ca-certificates/trust-source"),
        (projection, "--ro-bind-fd", "/etc/ca-certificates/trust-source/anchors"),
        (output, "--bind-fd", "/out"),
    ];
    let mut inherited = Vec::new();
    for (dir, flag, destination) in mounts {
        let fd = dir.as_fd().try_clone_to_owned().map_err(|_| Error::Failed)?;
        sandbox.arg(flag).arg(fd.as_raw_fd().to_string()).arg(destination);
        inherited.push(fd);
    }
    // Only the child may inherit these descriptors. fcntl is async-signal-safe.
    unsafe {
        sandbox.pre_exec(move || {
            for fd in &inherited {
                fcntl_setfd(fd, FdFlags::empty())?;
            }
            Ok(())
        });
    }
    let status = sandbox
        .args(["/usr/bin/bash", "-c", "umask 022; exec /usr/bin/update-ca-trust extract -o /out"])
        .status().map_err(|_| Error::Failed)?;
    if !status.success() {
        return Err(Error::Failed);
    }
    fs::fchmod(output, fs::Mode::from_raw_mode(0o755)).map_err(|_| Error::Failed)
}

const CADIR: &str = "../../ca-certificates/extracted/cadir";

pub(super) fn names(dir: &Directory) -> Result<Vec<String>, Error> {
    let mut names = Vec::new();
    for entry in fs::Dir::read_from(dir).map_err(|_| Error::Failed)? {
        let entry = entry.map_err(|_| Error::Failed)?;
        let name = entry.file_name().to_str().map_err(|_| Error::Conflict)?;
        if name != "." && name != ".." {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn link(dir: &Directory, name: &str) -> Result<Option<String>, Error> {
    match fs::readlinkat(dir, name, Vec::new()) {
        Ok(target) => target.into_string().map(Some).map_err(|_| Error::Conflict),
        Err(Errno::NOENT) => Ok(None),
        Err(_) => Err(Error::Conflict),
    }
}

fn snapshot(dir: &Directory) -> Result<BTreeMap<String, String>, Error> {
    let mut files = BTreeMap::new();
    let mut aliases = Vec::new();
    for name in names(dir)? {
        let stat = fs::statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(|_| Error::Conflict)?;
        match FileType::from_raw_mode(stat.st_mode as RawMode) {
            FileType::RegularFile if name.ends_with(".pem") => {
                dir.read(&name)?.ok_or(Error::Conflict)?;
                files.insert(name.clone(), format!("{CADIR}/{name}"));
            }
            FileType::Symlink => {
                let (hash, index) = name.split_once('.').ok_or(Error::Conflict)?;
                if hash.len() != 8 || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                    || index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Error::Conflict);
                }
                let target = link(dir, &name)?.ok_or(Error::Conflict)?;
                aliases.push((name, target));
            }
            _ => return Err(Error::Conflict),
        }
    }
    // Arch's ln -sr resolves the hash alias before making the relative link.
    for (alias, target) in aliases {
        if !target.ends_with(".pem") {
            return Err(Error::Conflict);
        }
        let resolved = files.get(&target).ok_or(Error::Conflict)?.clone();
        files.insert(alias, resolved);
    }
    Ok(files)
}

struct Change {
    name: String,
    before: Option<String>,
    after: Option<String>,
}

pub struct LinkPlan {
    _snapshots: [Directory; 2],
    certs: Directory,
    staging: Directory,
    changes: Vec<Change>,
}

impl LinkPlan {
    pub fn prepare(previous: &File, next: &File, certs: &File, staging: &File) -> Result<Self, Error> {
        let previous = Directory::lock_root(previous)?;
        let next = Directory::lock_root(next)?;
        let certs = Directory::lock_root(certs)?;
        let staging = Directory::lock_root(staging)?;
        Self::build(previous, next, certs, staging, false)
    }

    fn build(previous: Directory, next: Directory, certs: Directory, staging: Directory, reopen: bool) -> Result<Self, Error> {
        let old = snapshot(&previous)?;
        let new = snapshot(&next)?;
        let mut changes = Vec::new();
        for name in old.keys().chain(new.keys().filter(|name| !old.contains_key(*name))) {
            let before = old.get(name);
            let after = new.get(name);
            if (!reopen || before == after) && link(&certs, name)?.as_ref() != before {
                return Err(Error::Conflict);
            }
            if before != after {
                changes.push(Change { name: name.clone(), before: before.cloned(), after: after.cloned() });
            }
        }
        for name in names(&staging)? {
            let change = changes.iter().find(|entry| entry.name == name).ok_or(Error::Conflict)?;
            if !reopen && (change.after.is_none() || link(&staging, &name)? != change.after) {
                return Err(Error::Conflict);
            }
        }
        if !reopen {
            for change in &changes {
                if let Some(target) = &change.after {
                    if link(&staging, &change.name)?.is_none() {
                        fs::symlinkat(target.as_str(), &staging, change.name.as_str()).map_err(|_| Error::Failed)?;
                    }
                }
            }
            staging.sync()?;
        }
        let plan = Self { _snapshots: [previous, next], certs, staging, changes };
        plan.validate()?;
        Ok(plan)
    }

    fn validate(&self) -> Result<(), Error> {
        for change in &self.changes {
            let live = link(&self.certs, &change.name)?;
            let staged = link(&self.staging, &change.name)?;
            if !(live == change.before && staged == change.after
                || live == change.after && staged == change.before)
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    pub fn publish(&mut self) -> Result<(), Error> {
        self.transition(false)
    }

    pub fn rollback(&mut self) -> Result<(), Error> {
        self.transition(true)
    }

    fn transition(&self, reverse: bool) -> Result<(), Error> {
        for change in &self.changes {
            let name = change.name.as_str();
            let (from, to) = if reverse {
                (&change.after, &change.before)
            } else {
                (&change.before, &change.after)
            };
            let live = link(&self.certs, name)?;
            let staged = link(&self.staging, name)?;
            if &live == to && &staged == from {
                continue;
            }
            if &live != from || &staged != to {
                return Err(Error::Conflict);
            }
            let (source, destination, flags) = match (from, to) {
                (None, Some(_)) => (&self.staging, &self.certs, RenameFlags::NOREPLACE),
                (Some(_), None) => (&self.certs, &self.staging, RenameFlags::NOREPLACE),
                (Some(_), Some(_)) => (&self.staging, &self.certs, RenameFlags::EXCHANGE),
                (None, None) => unreachable!(),
            };
            fs::renameat_with(source, name, destination, name, flags).map_err(|_| Error::Failed)?;
            if &link(&self.certs, name)? != to || &link(&self.staging, name)? != from {
                return Err(Error::Conflict);
            }
        }
        self.certs.sync()?;
        self.staging.sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt};

    #[test]
    fn interrupted_hash_replacement_preserves_foreign_objects_and_can_roll_back() {
        let tree = tempfile::tempdir().unwrap();
        let [old, new, certs, stage] = ["old", "new", "certs", "stage"].map(|name| {
            let path = tree.path().join(name);
            std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            File::open(path).unwrap()
        });
        let at = |name: &str| tree.path().join(name);
        let pem = include_bytes!("../../tests/fixtures/ca.pem");
        for name in ["old/a.pem", "new/b.pem"] {
            File::options().write(true).create_new(true).mode(0o600)
                .open(at(name)).unwrap().write_all(pem).unwrap();
        }
        symlink("a.pem", at("old/12345678.0")).unwrap();
        symlink("../old/a.pem", at("new/12345678.0")).unwrap();
        for name in ["certs/a.pem", "certs/12345678.0"] {
            symlink(format!("{CADIR}/a.pem"), at(name)).unwrap();
        }
        assert!(matches!(LinkPlan::prepare(&old, &new, &certs, &stage), Err(Error::Conflict)));
        std::fs::remove_file(at("new/12345678.0")).unwrap();
        symlink("b.pem", at("new/12345678.0")).unwrap();
        symlink("foreign", at("certs/b.pem")).unwrap();
        assert!(matches!(LinkPlan::prepare(&old, &new, &certs, &stage), Err(Error::Conflict)));
        assert_eq!(std::fs::read_link(at("certs/b.pem")).unwrap(), std::path::Path::new("foreign"));
        std::fs::remove_file(at("certs/b.pem")).unwrap();
        symlink("foreign", at("stage/unknown")).unwrap();
        assert!(matches!(LinkPlan::prepare(&old, &new, &certs, &stage), Err(Error::Conflict)));
        assert_eq!(std::fs::read_link(at("stage/unknown")).unwrap(), std::path::Path::new("foreign"));
        std::fs::remove_file(at("stage/unknown")).unwrap();
        symlink(format!("{CADIR}/b.pem"), at("stage/b.pem")).unwrap();
        let mut plan = LinkPlan::prepare(&old, &new, &certs, &stage).unwrap();
        for snapshot in [&old, &new] {
            assert!(matches!(Directory::lock_root(snapshot), Err(Error::ServiceUnavailable)));
        }
        std::fs::write(at("certs/b.pem"), b"foreign").unwrap();
        assert_eq!(plan.publish(), Err(Error::Conflict));
        assert_eq!(std::fs::read(at("certs/b.pem")).unwrap(), b"foreign");
        assert_eq!(std::fs::read_link(at("certs/12345678.0")).unwrap().to_str().unwrap(), format!("{CADIR}/b.pem"));
        std::fs::remove_file(at("certs/b.pem")).unwrap();
        plan.rollback().unwrap();
        plan.rollback().unwrap();
        for name in ["certs/a.pem", "certs/12345678.0"] {
            assert_eq!(std::fs::read_link(at(name)).unwrap().to_str().unwrap(), format!("{CADIR}/a.pem"));
        }
        assert!(std::fs::symlink_metadata(at("certs/b.pem")).is_err());
        drop(plan);
        for snapshot in [&old, &new] {
            Directory::lock_root(snapshot).unwrap();
        }
    }
}
