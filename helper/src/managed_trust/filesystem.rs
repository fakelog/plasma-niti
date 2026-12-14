mod journal;

use std::fs::File;
#[cfg(test)]
use std::fs;
#[cfg(test)]
use super::fixture_fs;
#[cfg(test)]
use std::os::unix::fs::{symlink, PermissionsExt};
#[cfg(test)]
use std::path::Path;

use crate::{errors::Error, paths, trust::decode_anchor_pem};

use super::{
    arch::Publication,
    directory::Directory,
    reader::{open_directory, open_source, PROVIDER_CANDIDATES},
    transaction::{self, Backend, Change, Finished, Outcome, Pending},
    validate_signing_ca,
};
use journal::Journal;

#[cfg(test)]
const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
#[cfg(test)]
const CA: &[u8] = include_bytes!("../../tests/fixtures/ca.pem");
#[cfg(test)]
const OTHER_CERT: &[u8] = include_bytes!("../../tests/fixtures/client.pem");

pub fn read_receipt(root: &File, change: &Change) -> Result<Option<Finished>, Error> {
    let _root_lock = Directory::lock_root(root)?;
    Journal::read_receipt(Directory::open(root, "state")?, change)
}

fn lock_arch_store(root: &File) -> Result<Directory, Error> {
    let mut store = open_directory(root, "/var/lib/niti-trust")?;
    store.lock_exclusive()?;
    Ok(store)
}

#[cfg(any(test, feature = "trust-arch"))]
pub(super) fn initialize_arch(root: &File, gid: rustix::process::Gid) -> Result<(), Error> {
    use rustix::fs::{fchmod, fchown, fgetxattr, Mode};
    use rustix::io::Errno;

    let parent = open_directory(root, "/var/lib")?;
    // With inherited ACLs the group mode bits control the mask, not the reader.
    match fgetxattr(&parent, "system.posix_acl_default", &mut [0u8; 1][..]) {
        Err(Errno::NODATA | Errno::NOTSUP) => {}
        _ => return Err(Error::Conflict),
    }
    let ca = open_directory(root, "/etc/ca-certificates")?;
    match Directory::open(&ca, WORK) {
        Err(Error::NotFound) => {}
        _ => return Err(Error::Conflict),
    }
    // Exclusive creation is the first-install boundary. An interrupted setup
    // must never turn into permission to recreate a lost journal.
    let mut store = parent.create_private("niti-trust")?;
    store.lock_exclusive()?;
    let state = store.create_private("state")?;
    for dir in [&store, &state] {
        fchown(dir, None, Some(gid)).map_err(|_| Error::Failed)?;
    }
    fchmod(&state, Mode::from_raw_mode(0o2750)).map_err(|_| Error::Failed)?;
    state.sync()?;
    Journal::initialize(state)?;
    fchmod(&store, Mode::from_raw_mode(0o750)).map_err(|_| Error::Failed)?;
    store.sync()
}

fn arch_state(store: &Directory) -> Result<Directory, Error> {
    let state = Directory::open(store, "state")?;
    let parent = rustix::fs::fstat(store).map_err(|_| Error::ServiceUnavailable)?;
    let child = rustix::fs::fstat(&state).map_err(|_| Error::ServiceUnavailable)?;
    if parent.st_mode & 0o7777 != 0o750 || child.st_mode & 0o7777 != 0o2750
        || parent.st_gid != child.st_gid
    {
        return Err(Error::ServiceUnavailable);
    }
    Ok(state)
}

pub fn read_arch_receipt(root: &File, change: &Change) -> Result<Option<Finished>, Error> {
    let store = lock_arch_store(root)?;
    Journal::read_receipt(arch_state(&store)?, change)
}

pub fn read_arch_inventory(root: &File) -> Result<Vec<super::ManagedCandidate>, Error> {
    let store = lock_arch_store(root)?;
    let journal = Journal::open(arch_state(&store)?)?;
    if journal.pending()?.is_some() {
        return Err(Error::ServiceUnavailable);
    }
    super::reader::provider_at(root)
}

enum Outputs {
    Copies([Directory; 2]),
    Generate(Generator),
    Arch(Box<Publication>),
}

struct Generator {
    ca: Directory,
    certs: Directory,
    root: File,
    fresh: Option<Directory>,
}

const WORK: &str = ".niti-work";

impl Generator {
    fn create_work(&self) -> Result<Directory, Error> {
        let work = self.ca.create_private(WORK)?;
        work.create_private("input")?.create_private("trust-source")?.create_private("anchors")?;
        work.create_private("links")?;
        work.create_private("next")?;
        Ok(work)
    }

    fn generate(&mut self, anchors: &Directory, pending: &Pending, next: Option<&[u8]>) -> Result<Publication, Error> {
        let id = &pending.change.credential_id;
        let target = managed_name(id)?;
        if anchors.read(&target)? != pending.previous_anchor || next.is_some() != pending.change.trusted {
            return Err(Error::Conflict);
        }
        let mut retained = Vec::new();
        for name in super::arch::names(anchors)? {
            if name != target {
                let data = anchors.read(&name)?.ok_or(Error::Conflict)?;
                if name.starts_with("niti-") {
                    let der = decode_anchor_pem(&data)?;
                    let fingerprint = crate::cert::certificate_id(&der);
                    if managed_name(&fingerprint)? != name {
                        return Err(Error::Conflict);
                    }
                    validate_signing_ca(&fingerprint, &der)?;
                }
                retained.push((name, data));
            }
        }
        let work = match self.fresh.take() {
            Some(work) => work,
            None => {
                self.ca.archive_if_present(WORK)?;
                self.create_work()?
            }
        };
        if !work.same_as(&Directory::open(&self.ca, WORK)?)? {
            return Err(Error::Conflict);
        }
        let input = Directory::open(&work, "input")?;
        let trust = Directory::open(&input, "trust-source")?;
        let projection = Directory::open(&trust, "anchors")?;
        let output = Directory::open(&work, "next")?;
        if super::arch::names(&trust)? != ["anchors"]
            || !super::arch::names(&projection)?.is_empty()
            || !super::arch::names(&output)?.is_empty()
        {
            return Err(Error::Conflict);
        }
        for (name, data) in retained {
            projection.replace(&name, &data)?;
        }
        if let Some(pem) = next {
            check_ca(id, pem)?;
            projection.replace(&target, pem)?;
        }
        let local = Directory::open(&self.ca, "trust-source")?;
        let vendor = open_directory(&self.root, "/usr/share/ca-certificates")?;
        super::arch::extract(&vendor, &local, &projection, &output)?;
        Publication::prepare(&self.ca, &self.certs, &work, &pending.change)
    }
}

#[cfg(any(test, feature = "trust-fixture"))]
pub type FixtureBackend = ArchBackend;

pub struct ArchBackend {
    source: Option<Directory>,
    anchors: Directory,
    outputs: Outputs,
    journal: Journal,
    refresh_target: Option<String>,
    reject_refresh: bool,
    #[cfg(any(test, feature = "trust-fixture"))]
    pub fail_receipt_read: bool,
    refreshes: usize,
    _root_lock: Directory,
}

impl ArchBackend {
    #[cfg(any(test, feature = "trust-fixture"))]
    pub fn open(root: &File, initialize: bool) -> Result<Self, Error> {
        Self::open_with(root, initialize, None, None)
    }

    pub fn for_claim(root: &File, change: &Change, resolve_only: bool) -> Result<Self, Error> {
        Self::generator(root, false, resolve_only.then_some(change))
    }

    #[cfg(any(test, feature = "trust-fixture"))]
    pub fn generate_arch(root: &File, initialize: bool) -> Result<Self, Error> {
        Self::generator(root, initialize, None)
    }

    fn generator(root: &File, initialize: bool, resolution: Option<&Change>) -> Result<Self, Error> {
        let generator = Generator {
            ca: open_directory(root, "/etc/ca-certificates")?,
            certs: open_directory(root, "/etc/ssl/certs")?,
            root: root.try_clone().map_err(|_| Error::Failed)?,
            fresh: None,
        };
        let mut backend = Self::open_with(root, initialize, Some(Outputs::Generate(generator)), resolution)?;
        if resolution.is_some() {
            return Ok(backend);
        }
        if backend.pending()?.is_some() {
            return Err(Error::ServiceUnavailable);
        }
        if let Outputs::Generate(generator) = &mut backend.outputs {
            match Directory::open(&generator.ca, WORK) {
                Ok(_) => {}
                Err(Error::NotFound) => generator.fresh = Some(generator.create_work()?),
                Err(err) => return Err(err),
            }
        }
        Ok(backend)
    }

    #[cfg(any(test, feature = "trust-fixture"))]
    pub fn open_arch(root: &File, change: &Change) -> Result<Self, Error> {
        let ca = open_directory(root, "/etc/ca-certificates")?;
        let certs = open_directory(root, "/etc/ssl/certs")?;
        let work = Directory::open(&ca, WORK)?;
        let publication = Publication::reopen(&ca, &certs, &work, change)?;
        let mut backend = Self::open_with(root, false, Some(Outputs::Arch(Box::new(publication))), None)?;
        if let Some(pending) = backend.pending()? {
            if pending.change != *change {
                return Err(Error::Conflict);
            }
            transaction::recover(&mut backend)?;
        }
        let outcome = match backend.finished(&change.operation_id)? {
            Some(record) if record.change != *change => return Err(Error::Conflict),
            Some(record) => Some(record.outcome),
            None => None,
        };
        let applied = outcome == Some(Ok(Outcome::Applied));
        if applied || outcome == Some(Err(Error::Failed)) {
            let anchor = backend.anchor(&change.credential_id)?;
            if anchor.is_some() != (applied == change.trusted) {
                return Err(Error::Conflict);
            }
            if let Some(pem) = anchor {
                check_ca(&change.credential_id, &pem)?;
            }
        }
        if let Outputs::Arch(plan) = &backend.outputs {
            plan.verify(applied)?;
        }
        Ok(backend)
    }

    fn open_with(root: &File, initialize: bool, outputs: Option<Outputs>, resolution: Option<&Change>) -> Result<Self, Error> {
        let (root_lock, source, anchors, mut outputs) = match outputs {
            Some(outputs) => {
                let store = lock_arch_store(root)?;
                let source = open_source(root, PROVIDER_CANDIDATES)?;
                let anchors = open_directory(root, paths::TRUST_ANCHORS)?;
                (store, source, anchors, outputs)
            }
            None => (
                Directory::lock_root(root)?,
                Some(Directory::open(root, "source")?),
                Directory::open(root, "anchors")?,
                Outputs::Copies([Directory::open(root, "effective")?, Directory::open(root, "secondary")?]),
            ),
        };
        let state = match &outputs {
            Outputs::Copies(_) => Directory::open(&root_lock, "state")?,
            _ => arch_state(&root_lock)?,
        };
        let mut dirs = vec![&root_lock, &anchors, &state];
        dirs.extend(source.iter());
        if let Outputs::Copies(copies) = &outputs {
            dirs.extend(copies);
        }
        for (index, dir) in dirs.iter().enumerate() {
            for other in &dirs[..index] {
                if dir.same_as(other)? {
                    return Err(Error::ServiceUnavailable);
                }
            }
        }
        let journal = if initialize {
            Journal::initialize(state)?
        } else {
            Journal::open(state)?
        };
        if let Some(change) = resolution {
            if let Some(pending) = journal.pending()? {
                if pending.change != *change {
                    return Err(Error::Conflict);
                }
                let Outputs::Generate(generator) = &outputs else { return Err(Error::Conflict) };
                let work = Directory::open(&generator.ca, WORK)?;
                let plan = Publication::reopen(&generator.ca, &generator.certs, &work, change)?;
                outputs = Outputs::Arch(Box::new(plan));
            }
        }
        journal.check_exchange(match &outputs {
            Outputs::Arch(plan) => Some(plan.fingerprint),
            Outputs::Copies(_) | Outputs::Generate(_) => None,
        })?;
        Ok(Self {
            source,
            anchors,
            outputs,
            journal,
            refresh_target: None,
            reject_refresh: false,
            #[cfg(any(test, feature = "trust-fixture"))]
            fail_receipt_read: false,
            refreshes: 0,
            _root_lock: root_lock,
        })
    }
}

pub(super) fn managed_name(id: &str) -> Result<String, Error> {
    let id = paths::check_cert_id(id)?;
    let hex = id.strip_prefix("sha256:").ok_or(Error::InvalidArg)?;
    if hex.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(Error::InvalidArg);
    }
    Ok(format!("niti-{hex}.pem"))
}

fn check_ca(id: &str, pem: &[u8]) -> Result<(), Error> {
    let der = decode_anchor_pem(pem)?;
    validate_signing_ca(id, &der)?;
    Ok(())
}

impl Backend for ArchBackend {
    fn pending(&mut self) -> Result<Option<Pending>, Error> {
        self.journal.pending()
    }

    fn finished(&mut self, id: &str) -> Result<Option<Finished>, Error> {
        let record = self.journal.finished(id)?;
        #[cfg(any(test, feature = "trust-fixture"))]
        if record.is_some() && self.fail_receipt_read {
            return Err(Error::ServiceUnavailable);
        }
        Ok(record)
    }

    fn anchor(&mut self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        self.anchors.read(&managed_name(id)?)
    }

    fn source(&mut self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        let name = managed_name(id)?;
        match &self.source {
            Some(source) => source.read(&name),
            None => Ok(None),
        }
    }

    fn prepare_change(&mut self, pending: &Pending, next: Option<&[u8]>) -> Result<(), Error> {
        if let Outputs::Generate(generator) = &mut self.outputs {
            let plan = generator.generate(&self.anchors, pending, next)?;
            self.outputs = Outputs::Arch(Box::new(plan));
        }
        self.prepare(pending)
    }

    fn prepare(&mut self, pending: &Pending) -> Result<(), Error> {
        let exchange = match &self.outputs {
            Outputs::Generate(_) => return Err(Error::ServiceUnavailable),
            Outputs::Arch(plan) if plan.change() != &pending.change => return Err(Error::Conflict),
            Outputs::Arch(plan) => Some(plan.fingerprint),
            Outputs::Copies(_) => None,
        };
        self.journal.prepare_bound(pending, exchange)
    }

    fn replace_anchor(&mut self, id: &str, pem: Option<&[u8]>) -> Result<(), Error> {
        let name = managed_name(id)?;
        let existing = self.anchors.read(&name)?;
        for bytes in [existing.as_deref(), pem].into_iter().flatten() {
            check_ca(id, bytes)?;
        }
        self.refresh_target = Some(id.to_owned());
        match (pem, &self.outputs) {
            (Some(bytes), Outputs::Arch(plan)) => self.anchors.replace_file(&name, bytes, Some(plan.anchor_mode)),
            (Some(bytes), _) => self.anchors.replace(&name, bytes),
            (None, _) => self.anchors.remove(&name),
        }
    }

    fn refresh_trust(&mut self) -> Result<(), Error> {
        self.refreshes += 1;
        let id = self.refresh_target.as_deref().ok_or(Error::Failed)?;
        let target = managed_name(id)?;
        let anchor = self.anchors.read(&target)?;
        let outputs = match &mut self.outputs {
            Outputs::Generate(_) => return Err(Error::ServiceUnavailable),
            Outputs::Arch(plan) => {
                let pending = self.journal.pending()?.ok_or(Error::ServiceUnavailable)?;
                if &pending.change != plan.change() || pending.change.credential_id != id {
                    return Err(Error::Conflict);
                }
                return if anchor == pending.previous_anchor {
                    plan.rollback()
                } else if anchor.is_some() == pending.change.trusted {
                    plan.publish()
                } else {
                    Err(Error::Conflict)
                };
            }
            Outputs::Copies(copies) => copies,
        };
        for output in outputs {
            if let Some(existing) = output.read(&target)? {
                check_ca(id, &existing)?;
            }
            match &anchor {
                Some(bytes) => output.replace(&target, bytes)?,
                None => output.remove(&target)?,
            }
        }
        if std::mem::take(&mut self.reject_refresh) {
            return Err(Error::Failed);
        }
        Ok(())
    }

    fn finish(&mut self, finished: &Finished) -> Result<(), Error> {
        if let Outputs::Arch(plan) = &self.outputs {
            if plan.change() != &finished.change {
                return Err(Error::Conflict);
            }
            plan.verify(finished.outcome == Ok(Outcome::Applied))?;
        }
        self.journal.finish(finished)?;
        if let Outputs::Arch(plan) = &self.outputs {
            // A missing seal preserves the snapshot; it cannot undo a durable receipt.
            let _ = plan.seal();
        }
        Ok(())
    }
}

#[cfg(test)]
fn fixture() -> (tempfile::TempDir, File) {
    let dir = fixture_fs::root();
    for name in ["source", "anchors", "effective", "secondary", "state"] {
        fixture_fs::create_dir(dir.path().join(name)).unwrap();
    }
    let root = File::open(dir.path()).unwrap();
    (dir, root)
}

#[cfg(test)]
fn anchor_file(root: &Path, directory: &str) -> std::path::PathBuf {
    root.join(directory).join(managed_name(ID).unwrap())
}

#[cfg(test)]
fn change(token: &str, trusted: bool) -> Change {
    Change {
        operation_id: token.to_owned(),
        credential_id: ID.to_owned(),
        trusted,
    }
}

#[test]
fn receipt_lookup_never_repairs_or_bypasses_an_unsettled_journal() {
    let (dir, root) = fixture();
    let path = dir.path().join("state/journal.json");
    let request = change("missing", false);
    assert_eq!(read_receipt(&root, &request), Err(Error::ServiceUnavailable));
    assert!(!path.try_exists().unwrap());
    let mut writer = FixtureBackend::open(&root, true).unwrap();
    let result = transaction::resolve(&mut writer, &request).unwrap();
    assert_eq!(read_receipt(&root, &request), Err(Error::ServiceUnavailable));
    drop(writer);
    assert_eq!(read_receipt(&root, &request), Ok(Some(result)));
    assert_eq!(read_receipt(&root, &change("other", true)), Ok(None));
    let mut writer = FixtureBackend::open(&root, false).unwrap();
    writer.prepare(&Pending { change: change("other", true), previous_anchor: None }).unwrap();
    drop(writer);
    let pending = fs::read(&path).unwrap();
    assert_eq!(read_receipt(&root, &change("other", true)), Ok(None));
    assert_eq!(read_receipt(&root, &change("other", false)), Err(Error::ServiceUnavailable));
    assert_eq!(read_receipt(&root, &request), Err(Error::ServiceUnavailable));
    assert_eq!(fs::read(&path).unwrap(), pending);
    fixture_fs::write(&path, b"{").unwrap();
    assert_eq!(read_receipt(&root, &request), Err(Error::ServiceUnavailable));
    assert_eq!(fs::read(&path).unwrap(), b"{");
}

#[test]
#[cfg(feature = "arch-integration")]
fn inherited_acl_cannot_redirect_journal_access() {
    let tree = fixture_fs::root();
    let base = tree.path();
    let parent = base.join("var/lib");
    fixture_fs::create_dir_all(&parent).unwrap();
    fixture_fs::create_dir_all(base.join("etc/ca-certificates")).unwrap();
    assert!(std::process::Command::new("/usr/bin/setfacl")
        .args(["-m", "d:g::---,d:g:0:r-x"])
        .arg(&parent).status().unwrap().success());
    let root = File::open(base).unwrap();
    assert_eq!(initialize_arch(&root, rustix::process::getegid()), Err(Error::Conflict));
    assert!(!parent.join("niti-trust").try_exists().unwrap());
}

#[test]
fn initial_arch_setup_never_repairs_a_lost_or_interrupted_store() {
    use std::os::unix::fs::MetadataExt;

    let tree = fixture_fs::root();
    let base = tree.path();
    let root = File::open(base).unwrap();
    let gid = rustix::process::getegid();
    fixture_fs::create_dir_all(base.join("var/lib")).unwrap();
    fixture_fs::create_dir_all(base.join("etc/ca-certificates")).unwrap();
    let store = base.join("var/lib/niti-trust");
    let state = store.join("state");
    let journal = state.join("journal.json");
    let work = base.join("etc/ca-certificates/.niti-work");
    fixture_fs::create_dir(&work).unwrap();
    assert_eq!(initialize_arch(&root, gid), Err(Error::Conflict));
    assert!(!store.try_exists().unwrap());
    fs::rename(&work, base.join("old-work")).unwrap();
    initialize_arch(&root, gid).unwrap();
    for (path, mode) in [(&store, 0o750), (&state, 0o2750), (&journal, 0o640)] {
        let metadata = path.metadata().unwrap();
        assert_eq!(metadata.mode() & 0o7777, mode);
        assert_eq!(metadata.gid(), gid.as_raw());
    }
    assert_eq!(read_arch_receipt(&root, &change("new", true)), Ok(None));
    let original = journal.metadata().unwrap().ino();
    assert!(initialize_arch(&root, gid).is_err());
    assert_eq!(journal.metadata().unwrap().ino(), original);
    fs::rename(&journal, base.join("saved")).unwrap();
    assert!(initialize_arch(&root, gid).is_err());
    assert!(!journal.try_exists().unwrap());
    fs::rename(&state, base.join("old-state")).unwrap();
    assert!(initialize_arch(&root, gid).is_err());
    assert!(!state.try_exists().unwrap());
}

#[test]
fn process_exit_preserves_only_committed_publications() {
    use std::os::fd::AsFd;
    use std::process::{self, Command};

    const PHASE: &str = "NITI_TEST_TRUST_EXIT_PHASE";
    const EXIT_AFTER_PUBLICATION: i32 = 42;
    let add = change("process-exit", true);
    if let Ok(phase) = std::env::var(PHASE) {
        let root = File::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
        let mut backend = FixtureBackend::open(&root, true).unwrap();
        match phase.as_str() {
            "pending" => {
                backend.prepare(&Pending { change: add, previous_anchor: None }).unwrap();
                backend.replace_anchor(ID, Some(CA)).unwrap();
                backend.refresh_trust().unwrap();
            }
            "committed" => assert_eq!(transaction::set_trust(&mut backend, &add), Ok(Outcome::Applied)),
            _ => panic!("unknown exit phase"),
        }
        // Exit while holding both locks, without running the Rust destructors.
        process::exit(EXIT_AFTER_PUBLICATION);
    }

    for phase in ["pending", "committed"] {
        let (dir, root) = fixture();
        fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.env_clear();
        if let Some(search_path) = std::env::var_os("LD_LIBRARY_PATH") {
            child.env("LD_LIBRARY_PATH", search_path);
        }
        let status = child
            .args(["--exact", std::thread::current().name().unwrap()])
            .env(PHASE, phase)
            .stdin(root.try_clone().unwrap())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(EXIT_AFTER_PUBLICATION));
        let outputs = ["anchors", "effective", "secondary"];
        for output in outputs {
            assert_eq!(fs::read(anchor_file(dir.path(), output)).unwrap(), CA);
        }
        let mut backend = FixtureBackend::open(&root, false).unwrap();
        let committed = phase == "committed";
        assert_eq!(backend.pending().unwrap().is_some(), !committed);
        transaction::recover(&mut backend).unwrap();
        assert_eq!(backend.refreshes, usize::from(!committed));
        let expected = if committed { Ok(Outcome::Applied) } else { Err(Error::Failed) };
        assert_eq!(transaction::set_trust(&mut backend, &add), expected);
        assert_eq!(backend.refreshes, usize::from(!committed));
        for output in outputs {
            let file = anchor_file(dir.path(), output);
            if committed {
                assert_eq!(fs::read(file).unwrap(), CA);
            } else {
                assert!(!file.try_exists().unwrap());
            }
        }
    }
}

#[test]
fn published_but_uncommitted_anchor_is_not_trusted_after_reopen() {
    // Closing handles models restart, not loss of the freshly created namespace.
    for completed_steps in 0..=3 {
        let (dir, root) = fixture();
        fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
        let mut backend = FixtureBackend::open(&root, true).unwrap();
        let add = change("interrupted", true);
        if completed_steps >= 1 {
            backend
                .prepare(&Pending {
                    change: add.clone(),
                    previous_anchor: None,
                })
                .unwrap();
        }
        if completed_steps >= 2 {
            backend.replace_anchor(ID, Some(CA)).unwrap();
        }
        if completed_steps >= 3 {
            backend.refresh_trust().unwrap();
            assert_eq!(fs::read(anchor_file(dir.path(), "effective")).unwrap(), CA);
        }
        drop(backend);
        let mut reopened = FixtureBackend::open(&root, false).unwrap();
        transaction::recover(&mut reopened).unwrap();
        for path in ["anchors", "effective"] {
            assert_eq!(
                fs::read(anchor_file(dir.path(), path)).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
        }
        if completed_steps == 0 {
            assert_eq!(transaction::set_trust(&mut reopened, &add), Ok(Outcome::Applied));
        } else {
            assert_eq!(transaction::set_trust(&mut reopened, &add), Err(Error::Failed));
        }
    }
}

#[test]
fn finished_write_replays_after_reopen_without_reapplying() {
    let (dir, root) = fixture();
    let source = anchor_file(dir.path(), "source");
    fixture_fs::write(&source, CA).unwrap();
    let add = change("../opaque-token", true);
    let mut backend = FixtureBackend::open(&root, true).unwrap();
    assert_eq!(transaction::set_trust(&mut backend, &add), Ok(Outcome::Applied));
    assert_eq!(
        transaction::set_trust(&mut backend, &change("already", true)),
        Ok(Outcome::Unchanged)
    );
    assert!(FixtureBackend::open(&root, false).is_err());
    drop(backend);
    fs::remove_file(source).unwrap();

    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    assert_eq!(transaction::set_trust(&mut reopened, &add), Ok(Outcome::Applied));
    assert_eq!(
        transaction::set_trust(&mut reopened, &change("../opaque-token", false)),
        Err(Error::Conflict)
    );
    assert_eq!(fs::read(anchor_file(dir.path(), "effective")).unwrap(), CA);
    assert_eq!(
        transaction::set_trust(&mut reopened, &change("remove-orphan", false)),
        Ok(Outcome::Applied)
    );
    assert_eq!(
        transaction::set_trust(&mut reopened, &change("already", true)),
        Ok(Outcome::Unchanged)
    );
    assert_eq!(
        transaction::set_trust(&mut reopened, &change("missing", true)),
        Err(Error::NotFound)
    );
    drop(reopened);
    fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    assert_eq!(
        transaction::set_trust(&mut reopened, &change("missing", true)),
        Err(Error::NotFound)
    );
    assert!(!anchor_file(dir.path(), "effective").exists());
}

#[test]
fn failed_orphan_removal_restores_exact_bytes_and_persists_failure() {
    let (dir, root) = fixture();
    let previous = [CA, b"\n"].concat();
    let anchor = anchor_file(dir.path(), "anchors");
    let effective = anchor_file(dir.path(), "effective");
    fixture_fs::write(&anchor, &previous).unwrap();
    fixture_fs::write(&effective, &previous).unwrap();
    let mut backend = FixtureBackend::open(&root, true).unwrap();
    backend.reject_refresh = true;
    let remove = change("remove", false);
    assert_eq!(transaction::set_trust(&mut backend, &remove), Err(Error::Failed));
    drop(backend);
    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    assert_eq!(transaction::set_trust(&mut reopened, &remove), Err(Error::Failed));
    assert_eq!(fs::read(anchor).unwrap(), previous);
    assert_eq!(fs::read(effective).unwrap(), previous);
}

#[test]
fn denied_output_write_blocks_new_changes_until_recovery() {
    let (dir, root) = fixture();
    let source = anchor_file(dir.path(), "source");
    let anchor = anchor_file(dir.path(), "anchors");
    let effective = anchor_file(dir.path(), "effective");
    fixture_fs::write(&source, CA).unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(source.parent().unwrap(), fs::Permissions::from_mode(0o500)).unwrap();
    let mut backend = FixtureBackend::open(&root, true).unwrap();
    assert_eq!(
        transaction::set_trust(&mut backend, &change("add", true)),
        Ok(Outcome::Applied)
    );
    let previous = fs::read(&effective).unwrap();
    assert_eq!(fs::read(&anchor).unwrap(), previous);

    let output = effective.parent().unwrap();
    fs::set_permissions(output, fs::Permissions::from_mode(0o500)).unwrap();
    let remove = change("remove", false);
    assert_eq!(transaction::set_trust(&mut backend, &remove), Err(Error::ServiceUnavailable));
    drop(backend);

    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    let next = change("next", false);
    assert_eq!(transaction::set_trust(&mut reopened, &next), Err(Error::ServiceUnavailable));
    assert_eq!(reopened.pending().unwrap().unwrap().change, remove);
    assert_eq!(reopened.finished(&next.operation_id).unwrap(), None);
    assert_eq!(fs::read(&anchor).unwrap(), previous);
    assert_eq!(fs::read(&effective).unwrap(), previous);

    fs::set_permissions(output, fs::Permissions::from_mode(0o700)).unwrap();
    transaction::recover(&mut reopened).unwrap();
    assert_eq!(transaction::set_trust(&mut reopened, &remove), Err(Error::Failed));
    assert_eq!(transaction::set_trust(&mut reopened, &next), Ok(Outcome::Applied));
    assert!(!anchor.try_exists().unwrap());
    assert!(!effective.try_exists().unwrap());
    assert_eq!(fs::read(&source).unwrap(), CA);
    fs::set_permissions(source.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn partial_removal_blocks_writes_until_both_outputs_recover_without_touching_foreign_links() {
    let (dir, root) = fixture();
    let primary = anchor_file(dir.path(), "effective");
    let secondary = anchor_file(dir.path(), "secondary");
    let output = secondary.parent().unwrap();
    let independent = output.join("independent.pem");
    let link = output.join("other.0");
    let broken = output.join("missing.0");
    fixture_fs::write(&independent, CA).unwrap();
    symlink("independent.pem", &link).unwrap();
    symlink("missing.pem", &broken).unwrap();
    fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
    let mut backend = FixtureBackend::open(&root, true).unwrap();
    assert_eq!(transaction::set_trust(&mut backend, &change("add", true)), Ok(Outcome::Applied));
    let previous = fs::read(anchor_file(dir.path(), "anchors")).unwrap();
    assert_eq!(fs::read(&primary).unwrap(), previous);
    assert_eq!(fs::read(&secondary).unwrap(), previous);

    let remove = change("interrupted", false);
    backend.prepare(&Pending {
        change: remove.clone(),
        previous_anchor: Some(previous.clone()),
    }).unwrap();
    fs::set_permissions(output, fs::Permissions::from_mode(0o500)).unwrap();
    backend.replace_anchor(ID, None).unwrap();
    assert!(backend.refresh_trust().is_err());
    assert!(!primary.try_exists().unwrap());
    assert_eq!(fs::read(&secondary).unwrap(), previous);
    drop(backend);

    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    let next = change("retry", false);
    assert_eq!(transaction::set_trust(&mut reopened, &next), Err(Error::ServiceUnavailable));
    assert_eq!(reopened.pending().unwrap().unwrap().change, remove);
    assert_eq!(reopened.finished(&next.operation_id).unwrap(), None);
    fs::set_permissions(output, fs::Permissions::from_mode(0o700)).unwrap();
    transaction::recover(&mut reopened).unwrap();
    assert_eq!(transaction::set_trust(&mut reopened, &remove), Err(Error::Failed));
    for name in ["anchors", "effective", "secondary"] {
        assert_eq!(fs::read(anchor_file(dir.path(), name)).unwrap(), previous);
    }
    assert_eq!(transaction::set_trust(&mut reopened, &next), Ok(Outcome::Applied));
    assert!(!primary.try_exists().unwrap());
    assert!(!secondary.try_exists().unwrap());
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("independent.pem"));
    assert_eq!(fs::read(link).unwrap(), CA);
    assert_eq!(fs::read_link(broken).unwrap(), Path::new("missing.pem"));
}

#[test]
fn interrupted_rollback_refuses_unsafe_output_until_repaired() {
    let (dir, root) = fixture();
    let anchor = anchor_file(dir.path(), "anchors");
    let effective = anchor_file(dir.path(), "effective");
    let sentinel = dir.path().join("sentinel");
    fixture_fs::write(&anchor, CA).unwrap();
    fixture_fs::write(&sentinel, b"unrelated").unwrap();
    symlink(&sentinel, &effective).unwrap();
    let remove = change("remove", false);
    let mut backend = FixtureBackend::open(&root, true).unwrap();
    assert_eq!(
        transaction::set_trust(&mut backend, &remove),
        Err(Error::ServiceUnavailable)
    );
    drop(backend);

    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    assert_eq!(
        transaction::set_trust(&mut reopened, &change("new", false)),
        Err(Error::ServiceUnavailable)
    );
    assert_eq!(fs::read(&anchor).unwrap(), CA);
    assert_eq!(fs::read(&sentinel).unwrap(), b"unrelated");
    fs::remove_file(&effective).unwrap();
    transaction::recover(&mut reopened).unwrap();
    assert_eq!(fs::read(effective).unwrap(), CA);
    assert_eq!(transaction::set_trust(&mut reopened, &remove), Err(Error::Failed));
}

#[test]
fn refresh_does_not_replace_or_remove_a_different_certificate() {
    for trusted in [false, true] {
        let (dir, root) = fixture();
        let anchor = anchor_file(dir.path(), "anchors");
        let effective = anchor_file(dir.path(), "effective");
        fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
        if !trusted {
            fixture_fs::write(&anchor, CA).unwrap();
        }
        fixture_fs::write(&effective, OTHER_CERT).unwrap();
        let mut backend = FixtureBackend::open(&root, true).unwrap();
        assert_eq!(
            transaction::set_trust(&mut backend, &change("change", trusted)),
            Err(Error::ServiceUnavailable)
        );
        assert_eq!(fs::read(effective).unwrap(), OTHER_CERT);
        assert_eq!(anchor.exists(), !trusted);
    }
}

#[test]
fn replacing_state_directory_does_not_allow_another_writer() {
    let (dir, root) = fixture();
    let backend = FixtureBackend::open(&root, true).unwrap();
    let state = dir.path().join("state");
    fs::rename(&state, dir.path().join("old-state")).unwrap();
    fixture_fs::create_dir(&state).unwrap();
    assert_eq!(
        FixtureBackend::open(&root, true).err(),
        Some(Error::ServiceUnavailable)
    );
    assert!(fs::read_dir(&state).unwrap().next().is_none());
    drop(backend);
    assert!(FixtureBackend::open(&root, true).is_ok());
}

#[test]
fn fence_late_dispatch_mismatch_new_token_serialized() {
    let (dir, root) = fixture();
    fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
    let add = change("fence", true);
    let mismatched = change("fence", false);
    let other = change("other", true);

    let mut backend = FixtureBackend::open(&root, true).unwrap();
    let finished = transaction::resolve(&mut backend, &add).unwrap();
    assert_eq!(finished.outcome, Ok(Outcome::NotApplied));

    assert_eq!(FixtureBackend::open(&root, false).err(), Some(Error::ServiceUnavailable));

    assert_eq!(transaction::set_trust(&mut backend, &add), Err(Error::Failed));
    assert_eq!(transaction::resolve(&mut backend, &mismatched), Err(Error::Conflict));
    assert_eq!(
        fs::read(anchor_file(dir.path(), "effective")).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(fs::read(anchor_file(dir.path(), "anchors")).unwrap_err().kind(), std::io::ErrorKind::NotFound);

    drop(backend);
    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    assert_eq!(transaction::set_trust(&mut reopened, &add), Err(Error::Failed));
    assert_eq!(transaction::set_trust(&mut reopened, &other), Ok(Outcome::Applied));
    assert_eq!(fs::read(anchor_file(dir.path(), "effective")).unwrap(), CA);
}

#[test]
fn committed_receipt_replays_exact_applied_zero_refresh_on_resolve() {
    let (dir, root) = fixture();
    fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
    let add = change("committed", true);

    let mut backend = FixtureBackend::open(&root, true).unwrap();
    assert_eq!(transaction::set_trust(&mut backend, &add), Ok(Outcome::Applied));
    let journal_before = fs::read(dir.path().join("state").join("journal.json")).unwrap();
    drop(backend);

    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    let finished = transaction::resolve(&mut reopened, &add).unwrap();
    assert_eq!(finished.outcome, Ok(Outcome::Applied));
    assert_eq!(reopened.refreshes, 0);
    assert_eq!(fs::read(anchor_file(dir.path(), "effective")).unwrap(), CA);

    let journal_after = fs::read(dir.path().join("state").join("journal.json")).unwrap();
    assert_eq!(journal_before, journal_after);
}

#[test]
fn interrupted_removal_resolve_returns_stored_failed_after_compensation() {
    let (dir, root) = fixture();
    fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
    let previous = [CA, b"\n"].concat();
    fixture_fs::write(anchor_file(dir.path(), "anchors"), &previous).unwrap();
    fixture_fs::write(anchor_file(dir.path(), "effective"), &previous).unwrap();

    let mut backend = FixtureBackend::open(&root, true).unwrap();
    let remove = change("remove", false);
    backend
        .prepare(&Pending {
            change: remove.clone(),
            previous_anchor: Some(previous.clone()),
        })
        .unwrap();
    backend.replace_anchor(ID, None).unwrap();
    backend.refresh_trust().unwrap();
    for path in ["anchors", "effective"] {
        assert_eq!(
            fs::read(anchor_file(dir.path(), path)).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    drop(backend);

    let mut reopened = FixtureBackend::open(&root, false).unwrap();
    let finished = transaction::resolve(&mut reopened, &remove).unwrap();
    assert_eq!(finished.outcome, Err(Error::Failed));
    assert_eq!(fs::read(anchor_file(dir.path(), "anchors")).unwrap(), previous);
    assert_eq!(fs::read(anchor_file(dir.path(), "effective")).unwrap(), previous);
}

#[test]
fn resolve_unavailable_journal_fails_closed_no_second_writer_while_locked() {
    let (dir, root) = fixture();
    fixture_fs::write(anchor_file(dir.path(), "source"), CA).unwrap();
    let missing = change("missing-journal", true);

    let mut backend = FixtureBackend::open(&root, true).unwrap();
    let journal = dir.path().join("state").join("journal.json");
    fs::remove_file(&journal).unwrap();
    assert_eq!(
        transaction::resolve(&mut backend, &missing),
        Err(Error::ServiceUnavailable)
    );
    assert_eq!(backend.refreshes, 0);
    assert_eq!(FixtureBackend::open(&root, true).err(), Some(Error::ServiceUnavailable));
    drop(backend);

    assert_eq!(FixtureBackend::open(&root, false).err(), Some(Error::ServiceUnavailable));
    assert!(!journal.try_exists().unwrap());
}
