use super::{link, names, Directory, Error, LinkPlan};
use crate::managed_trust::transaction::Change;
use rustix::fs::{self, AtFlags, FileType, RawMode, RenameFlags};
use sha2::{Digest, Sha256};
use std::os::fd::AsFd;

const JAVA: &str = "../../../ca-certificates/extracted/java-cacerts.jks";
const OUTPUTS: [&str; 6] = [
    "tls-ca-bundle.pem",
    "email-ca-bundle.pem",
    "objsign-ca-bundle.pem",
    "ca-bundle.trust.crt",
    "edk2-cacerts.bin",
    "java-cacerts.jks",
];
const RECORD: &str = "exchange-v2.json";
const SEAL: &str = "retirement.sha256";

fn retirement_digest(work: &Directory) -> Result<[u8; 32], Error> {
    let mut digest = Sha256::new();
    let mut stack = vec![(String::new(), Directory::open(work, "input")?),
        ("links".into(), Directory::open(work, "links")?),
        ("next".into(), Directory::open(work, "next")?)];
    for name in names(work)? {
        if !matches!(name.as_str(), "input" | "links" | "next" | RECORD | SEAL) {
            return Err(Error::Conflict);
        }
    }
    digest.update(Sha256::digest(work.read(RECORD)?.ok_or(Error::Conflict)?));
    while let Some((path, dir)) = stack.pop() {
        digest.update(Sha256::digest(path.as_bytes()));
        digest.update(identity(&dir)?.1.to_le_bytes());
        let mut entries = names(&dir)?;
        entries.sort();
        digest.update((entries.len() as u64).to_le_bytes());
        for name in entries {
            let stat = fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(|_| Error::Conflict)?;
            digest.update(Sha256::digest(name.as_bytes()));
            digest.update(stat.st_ino.to_le_bytes());
            digest.update(stat.st_mode.to_le_bytes());
            match FileType::from_raw_mode(stat.st_mode as RawMode) {
                FileType::Directory if matches!((path.as_str(), name.as_str()),
                    ("", "trust-source") | ("/trust-source", "anchors") | ("next", "cadir")) => {
                    stack.push((format!("{path}/{name}"), Directory::open(&dir, &name)?));
                }
                FileType::RegularFile => digest.update(Sha256::digest(dir.read(&name)?.ok_or(Error::Conflict)?)),
                FileType::Symlink => digest.update(Sha256::digest(link(&dir, &name)?.ok_or(Error::Conflict)?)),
                _ => return Err(Error::Conflict),
            }
        }
    }
    Ok(digest.finalize().into())
}

pub(in crate::managed_trust) fn sealed(work: &Directory) -> Result<bool, Error> {
    let Some(saved) = work.read(SEAL)? else { return Ok(false) };
    Ok(saved.as_slice() == retirement_digest(work)?)
}

fn locked(parent: &Directory, name: &str) -> Result<Directory, Error> {
    let mut dir = Directory::open(parent, name)?;
    dir.lock_exclusive()?;
    Ok(dir)
}

fn identity(dir: &Directory) -> Result<(u64, u64), Error> {
    let stat = fs::fstat(dir).map_err(|_| Error::Failed)?;
    Ok((stat.st_dev, stat.st_ino))
}

fn signature(dir: &Directory, cadir: &Directory) -> Result<[u8; 32], Error> {
    let mut hash = Sha256::new();
    hash.update(identity(dir)?.1.to_le_bytes());
    if names(dir)?.len() != OUTPUTS.len() + 1 {
        return Err(Error::Conflict);
    }
    for name in OUTPUTS {
        let data = dir.read_synced(name)?;
        hash.update(Sha256::digest(data));
    }
    let mut entries = names(cadir)?;
    entries.sort();
    for name in entries {
        hash.update(Sha256::digest(name.as_bytes()));
        let stat = fs::statat(cadir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(|_| Error::Conflict)?;
        match FileType::from_raw_mode(stat.st_mode as RawMode) {
            FileType::RegularFile => {
                hash.update(b"f");
                hash.update(Sha256::digest(cadir.read_synced(&name)?));
            }
            FileType::Symlink => {
                hash.update(b"l");
                hash.update(Sha256::digest(link(cadir, &name)?.ok_or(Error::Conflict)?));
            }
            _ => return Err(Error::Conflict),
        }
    }
    cadir.sync()?;
    dir.sync()?;
    Ok(hash.finalize().into())
}

pub struct Publication {
    reopened: bool,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) anchor_mode: u32,
    change: Change,
    ca: Directory,
    work: Directory,
    previous: Directory,
    next: Directory,
    links: LinkPlan,
}

impl Publication {
    pub fn prepare(ca: &impl AsFd, certs: &impl AsFd, work: &impl AsFd, change: &Change) -> Result<Self, Error> {
        Self::open(ca, certs, work, change, false)
    }

    pub fn reopen(ca: &impl AsFd, certs: &impl AsFd, work: &impl AsFd, change: &Change) -> Result<Self, Error> {
        Self::open(ca, certs, work, change, true)
    }

    pub(crate) fn change(&self) -> &Change {
        &self.change
    }

    fn open(ca: &impl AsFd, certs: &impl AsFd, work: &impl AsFd, change: &Change, reopen: bool) -> Result<Self, Error> {
        let ca = Directory::lock_root(ca)?;
        let work = Directory::lock_root(work)?;
        let certs = Directory::lock_root(certs)?;
        let staging = locked(&work, "links")?;
        if identity(&ca)?.0 != identity(&work)?.0 || identity(&certs)?.0 != identity(&staging)?.0 {
            return Err(Error::Conflict);
        }
        Self::check_java(&certs)?;
        let mut previous = locked(&ca, "extracted")?;
        let mut next = locked(&work, "next")?;
        let mut old = locked(&previous, "cadir")?;
        let mut new = locked(&next, "cadir")?;
        let pair = [signature(&previous, &old)?, signature(&next, &new)?];
        let binding = (&change.operation_id, &change.credential_id, change.trusted);
        let record = work.read(RECORD)?;
        let (image, anchor_mode) = if reopen {
            let record = record.ok_or(Error::ServiceUnavailable)?;
            let (operation, saved, mode): ((String, String, bool), [[u8; 32]; 2], u32) = serde_json::from_slice(&record)
                .map_err(|_| Error::ServiceUnavailable)?;
            if (&operation.0, &operation.1, operation.2) != binding || mode & !0o644 != 0
                || (change.trusted && mode != 0o644) {
                return Err(Error::Conflict);
            }
            if saved == [pair[1], pair[0]] {
                std::mem::swap(&mut previous, &mut next);
                std::mem::swap(&mut old, &mut new);
            } else if saved != pair {
                return Err(Error::Conflict);
            }
            (record, mode)
        } else {
            if record.is_some() {
                return Err(Error::Conflict);
            }
            let mode = if change.trusted {
                0o644
            } else {
                let trust = Directory::open(&ca, "trust-source")?;
                let anchors = Directory::open(&trust, "anchors")?;
                let name = crate::managed_trust::filesystem::managed_name(&change.credential_id)?;
                let mode = anchors.anchor_mode(&name)?;
                if mode & !0o644 != 0 {
                    return Err(Error::Conflict);
                }
                mode
            };
            (serde_json::to_vec(&(binding, pair, mode)).map_err(|_| Error::Failed)?, mode)
        };
        let links = LinkPlan::build(old, new, certs, staging, reopen)?;
        if !reopen {
            ca.sync()?;
            work.replace(RECORD, &image)?;
        }
        let fingerprint = Sha256::digest(image).into();
        Ok(Self { reopened: reopen, fingerprint, anchor_mode, change: change.clone(), ca, work, previous, next, links })
    }

    fn check_java(certs: &Directory) -> Result<(), Error> {
        let java = Directory::open(certs, "java")?;
        if link(&java, "cacerts")?.as_deref() != Some(JAVA) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn published(&self) -> Result<bool, Error> {
        let live = Directory::open(&self.ca, "extracted")?;
        let backup = Directory::open(&self.work, "next")?;
        if live.same_as(&self.previous)? && backup.same_as(&self.next)? {
            Ok(false)
        } else if live.same_as(&self.next)? && backup.same_as(&self.previous)? {
            Ok(true)
        } else {
            Err(Error::Conflict)
        }
    }

    pub fn publish(&mut self) -> Result<(), Error> {
        self.transition(true)
    }

    pub fn rollback(&mut self) -> Result<(), Error> {
        self.transition(false)
    }

    pub(crate) fn verify(&self, published: bool) -> Result<(), Error> {
        Self::check_java(&self.links.certs)?;
        if self.published()? != published {
            return Err(Error::Conflict);
        }
        self.links.validate()?;
        for change in &self.links.changes {
            let expected = if published { &change.after } else { &change.before };
            if link(&self.links.certs, &change.name)?.as_ref() != expected.as_ref() {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    pub(crate) fn seal(&self) -> Result<(), Error> {
        // Recovery verifies publication, not the provenance of abandoned inputs.
        if self.reopened {
            return Ok(());
        }
        self.work.replace(SEAL, &retirement_digest(&self.work)?)
    }

    fn transition(&mut self, publish: bool) -> Result<(), Error> {
        Self::check_java(&self.links.certs)?;
        self.links.validate()?;
        if self.published()? != publish {
            fs::renameat_with(&self.ca, "extracted", &self.work, "next", RenameFlags::EXCHANGE)
                .map_err(|_| Error::Failed)?;
        }
        self.ca.sync()?;
        self.work.sync()?;
        if self.published()? != publish {
            return Err(Error::Conflict);
        }
        self.links.transition(!publish)
    }
}
