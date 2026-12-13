use super::*;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

const SENTINEL: &[u8] = b"existing container";
const STALE: &[u8] = b"existing file";

struct Fixture {
    _root: TempDir,
    root: PathBuf,
    ca: PathBuf,
    personal: PathBuf,
    private: PathBuf,
    pkcs12: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir_in("/tmp").expect("fixture root");
        let base = root.path().join("swanctl");
        Fixture {
            _root: root,
            root: base.clone(),
            ca: base.join("x509ca"),
            personal: base.join("x509"),
            private: base.join("private"),
            pkcs12: base.join("pkcs12"),
        }
    }

    fn import(&self, extracted: Result<Vec<u8>, Error>) -> Result<Vec<ImportedCert>, Reply> {
        let request = Request {
            action: "import".to_string(),
            payload: json!({
                "filename": "chain.p12",
                "content_b64": base64_encode(super::formats::EMPTY_PFX),
            }),
        };
        let dirs = ImportDirs { personal: &self.personal, ca: &self.ca, private: &self.private };
        import_into(&request, &dirs, |_, _| extracted)
    }

    fn chain(&self) -> Result<Vec<ImportedCert>, Reply> {
        self.import(Ok(format!("{CA_PEM}\n{CLIENT_PEM}").into_bytes()))
    }

    fn seed(&self, path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().expect("seeded path parent")).expect("seed dir");
        fs::write(path, bytes).expect("seed file");
    }
}

fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).expect("store dir exists when walked") {
            let entry = entry.expect("store entry");
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            } else {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

#[test]
fn import_writes_usable_chain_and_listing_below_missing_root() {
    let fx = Fixture::new();
    let entries = confirmed_entries(fx.chain().expect("chain import"), &[]);
    let ca = collect(fx.ca.to_str().unwrap(), true, &[]);
    let personal = collect(fx.personal.to_str().unwrap(), false, &[]);
    assert_eq!(ca[0]["id"], CA_ID);
    assert_eq!(personal[0]["id"], CLIENT_ID);
    assert_eq!(entries, [ca[0].clone(), personal[0].clone()]);
    assert_eq!(files_under(&fx.root), [fx.personal.join(CLIENT_FILE), fx.ca.join(CA_FILE)]);
}

#[test]
fn repeated_import_preserves_prior_files_and_creates_no_container() {
    let fx = Fixture::new();
    let sentinel = fx.pkcs12.join("chain.p12");
    fx.seed(&sentinel, SENTINEL);
    fx.chain().expect("first import");
    let ca = fx.ca.join(CA_FILE);
    let original = fs::File::open(&ca).unwrap();
    assert_eq!(fx.chain().expect("repeat").len(), 2);
    assert_eq!(fs::metadata(&ca).unwrap().ino(), original.metadata().unwrap().ino());
    assert_eq!(fs::read(&sentinel).unwrap(), SENTINEL);
    assert_eq!(files_under(&fx.root), [sentinel, fx.personal.join(CLIENT_FILE), ca]);
}

#[test]
fn extraction_failure_malformed_and_empty_results_keep_prior_data() {
    for result in [
        Err(Error::InvalidArg),
        Ok(format!("{CA_PEM}\n-----BEGIN CERTIFICATE-----\nbad\n").into_bytes()),
        Ok(Vec::new()),
    ] {
        let fx = Fixture::new();
        let personal_file = fx.personal.join(CLIENT_FILE);
        let sentinel = fx.pkcs12.join("chain.p12");
        fx.seed(&personal_file, CLIENT_PEM.as_bytes());
        fx.seed(&sentinel, SENTINEL);
        assert_eq!(fx.import(result).err().unwrap().error, Some("invalid_arg"));
        assert_eq!(fs::read(&personal_file).unwrap(), CLIENT_PEM.as_bytes());
        assert_eq!(fs::read(&sentinel).unwrap(), SENTINEL);
        assert_eq!(files_under(&fx.root), [sentinel, personal_file]);
    }

    let fx = Fixture::new();
    assert!(fx.import(Err(Error::Failed)).is_err());
    assert!(!fx.root.try_exists().unwrap());
}

#[test]
fn later_conflict_rolls_back_only_new_certificates() {
    for reuse_ca in [false, true] {
        let fx = Fixture::new();
        if reuse_ca {
            fx.import(Ok(CA_PEM.as_bytes().to_vec())).expect("seed CA");
        }
        let personal = fx.personal.join(CLIENT_FILE);
        fx.seed(&personal, STALE);
        let before = files_under(&fx.root);
        assert_eq!(fx.chain().err().unwrap().error, Some("conflict"));
        assert_eq!(files_under(&fx.root), before);
        assert_eq!(fs::read(personal).unwrap(), STALE);
        if reuse_ca {
            assert_eq!(read_cert(&fx.ca.join(CA_FILE)).unwrap().id, CA_ID);
        }
    }
}

#[test]
fn failed_directory_open_removes_only_the_directory_just_created() {
    let fx = Fixture::new();
    let fail = |_: &Path| Err(Error::Failed);
    assert_eq!(prepare_directory(&fx.root, 0o755, fail).unwrap_err(), Error::Failed);
    assert!(!fx.root.try_exists().unwrap());
    fs::create_dir(&fx.root).unwrap();
    assert_eq!(prepare_directory(&fx.root, 0o755, fail).unwrap_err(), Error::Failed);
    assert!(fx.root.is_dir());

    let moved = fx.root.join("moved");
    let result = prepare_directory(&fx.ca, 0o755, |path| {
        fs::rename(path, &moved).unwrap();
        fs::create_dir(path).unwrap();
        Err(Error::Failed)
    });
    assert_eq!(result.unwrap_err(), Error::Failed);
    assert!(fx.ca.is_dir() && moved.is_dir());
}

#[test]
fn symlink_target_conflict_rolls_back_own_files() {
    let fx = Fixture::new();
    let target = fx.ca.join("symlink-target");
    let personal_link = fx.personal.join(CLIENT_FILE);
    fx.seed(&target, b"symlink target");
    fs::create_dir(&fx.personal).unwrap();
    symlink(&target, &personal_link).expect("symlink seed");

    assert_eq!(fx.chain().err().unwrap().error, Some("conflict"));
    assert_eq!(fs::read_link(&personal_link).unwrap(), target);
    assert_eq!(fs::read(&target).unwrap(), b"symlink target");
    assert_eq!(files_under(&fx.ca), vec![target]);
}