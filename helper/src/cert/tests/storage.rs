use super::*;
use crate::profile::Profile;
use crate::swanctl::Block;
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
        let request = super::formats::request("chain.p12", super::formats::EMPTY_PFX);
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
fn openssl_import_keeps_only_certificate_and_key_and_preserves_previous_container() {
    let pair = Command::new("openssl")
        .args(["req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-nodes", "-keyout", "-", "-out", "-", "-subj", "/CN=fixture.invalid"])
        .args(["-addext", "basicConstraints=CA:FALSE"])
        .output()
        .expect("generate ephemeral key and certificate");
    assert!(pair.status.success(), "fixture generation failed");
    let input = anonymous_input(&pair.stdout).unwrap();
    let pfx = Command::new("openssl")
        .args(["pkcs12", "-export", "-in"])
        .arg(format!("/proc/{}/fd/{}", std::process::id(), input.as_raw_fd()))
        .args(["-passout", "stdin"])
        .stdin(anonymous_input(b"\n").unwrap())
        .output()
        .expect("export ephemeral PFX");
    assert!(pfx.status.success(), "fixture export failed");

    let fx = Fixture::new();
    let previous = fx.pkcs12.join("chain.p12");
    fx.seed(&previous, SENTINEL);
    let dirs = ImportDirs { personal: &fx.personal, ca: &fx.ca, private: &fx.private };
    let import = |bytes: &[u8]| {
        let request = super::formats::request("chain.p12", bytes);
        import_into(&request, &dirs, extract_pkcs12)
    };
    let imported = import(&pfx.stdout).unwrap_or_else(|_| panic!("import certificate and key"));
    assert_eq!(imported.len(), 1);
    let cert = &imported[0].cert.path;
    assert_eq!(cert.parent(), Some(fx.personal.as_path()));
    let key = fx.private.join("chain-0.pem");
    let original_key = fs::read(&key).unwrap();
    assert!(!original_key.is_empty());
    assert_eq!(fs::metadata(&key).unwrap().mode() & 0o777, 0o600);
    let expected = [previous.clone(), key.clone(), cert.clone()];
    assert_eq!(files_under(&fx.root), expected);
    assert!(fs::read(&previous).unwrap() == SENTINEL, "prior container overwritten");
    assert_eq!(import(super::formats::EMPTY_PFX).err().unwrap().error, Some("invalid_arg"));
    assert_eq!(files_under(&fx.root), expected);
    assert!(fs::read(previous).unwrap() == SENTINEL, "prior container changed on refusal");
    assert!(fs::read(key).unwrap() == original_key, "key changed on refusal");
    assert_eq!(read_cert(cert).unwrap().id, imported[0].cert.id);
    fx._root.close().expect("remove ephemeral import material");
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

fn profile_with(cert_id: &str, ca_id: &str) -> Profile {
    Profile::from_value(&json!({
        "name": "Corporate VPN",
        "gateway": "vpn.example.com",
        "server_id": "vpn.example.com",
        "local_id": "user@example.com",
        "cert_id": cert_id,
        "ca_id": ca_id,
    }))
    .expect("profile with defaults")
}

#[test]
fn imported_ids_render_as_the_files_the_chain_wrote_and_read_back_as_themselves() {
    let fx = Fixture::new();
    let entries = confirmed_entries(fx.chain().expect("chain import"), &[]);
    let personal = entries
        .iter()
        .find(|entry| entry["kind"].as_str() == Some("personal"))
        .expect("personal entry");
    let ca = entries
        .iter()
        .find(|entry| entry["kind"].as_str() == Some("ca"))
        .expect("ca entry");

    let profile = profile_with(
        personal["id"].as_str().expect("personal entry id"),
        ca["id"].as_str().expect("ca entry id"),
    );
    let text = profile.render_if_valid().expect("valid imported ids render");

    let root = Block::parse(&text);
    let connection = root
        .block("connections")
        .and_then(|block| block.block(&format!("niti-{}", profile.id)))
        .expect("connection block");

    let certs = connection
        .block("local")
        .expect("local block")
        .field("certs")
        .expect("local certs");
    let cacerts = connection
        .block("remote")
        .expect("remote block")
        .field("cacerts")
        .expect("remote cacerts");

    assert_eq!(certs, CLIENT_FILE);
    assert_eq!(cacerts, CA_FILE);

    let client_cert = read_cert(&fx.personal.join(certs)).expect("client cert reads back");
    let ca_cert = read_cert(&fx.ca.join(cacerts)).expect("ca cert reads back");
    assert_eq!(client_cert.id, CLIENT_ID);
    assert!(!client_cert.is_ca);
    assert_eq!(ca_cert.id, CA_ID);
    assert!(ca_cert.is_ca);
}

#[test]
fn bad_nonempty_cert_and_ca_ids_never_reach_a_rendered_config() {
    let hex = &CA_ID["sha256:".len()..];
    let bad = [
        format!("sha256:{}", &hex[..63]),
        format!("sha256:{}", "g".repeat(64)),
        format!("sha256:{hex}.pem"),
        format!("niti-{hex}.pem"),
    ];
    for id in &bad {
        let err = profile_with(id, CA_ID)
            .render_if_valid()
            .expect_err("bad cert id rejected before any config text");
        assert_eq!(err.0, Error::InvalidArg);
        let err = profile_with(CLIENT_ID, id)
            .render_if_valid()
            .expect_err("bad ca id rejected before any config text");
        assert_eq!(err.0, Error::InvalidArg);
    }

    assert!(profile_with(CLIENT_ID, CA_ID).render_if_valid().is_ok());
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

#[test]
fn publish_unlocks_despite_retained_duplicate_descriptors() {
    let fx = Fixture::new();
    fs::create_dir(&fx.root).expect("fixture root directory");
    let lock = LockedDirectory::acquire(open_directory(&fx.root).unwrap()).unwrap();
    let retained = lock.file().try_clone().unwrap();
    let err = fx.chain().err().expect("conflict while publication is in progress");
    assert_eq!(err.error, Some("conflict"));
    drop(lock);
    assert_eq!(fx.chain().expect("import after publication").len(), 2);
    drop(retained);
}