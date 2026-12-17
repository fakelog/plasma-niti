use std::borrow::Cow;
use std::fs;
use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{self as unix, FlockOperation, MemfdFlags, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::errors::{Error, Reply, Request};
use crate::paths;

pub fn handle(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list(),
        "import" => import(&request),
        "delete" => delete(&request),
        _ => Reply::err(Error::InvalidRequest, "Неизвестное действие для сертификатов."),
    }
}

pub fn handle_read(request: Request) -> Reply {
    match request.action.as_str() {
        "list" => list(),
        _ => Reply::err(Error::InvalidRequest, "Действие недоступно в режиме чтения."),
    }
}

#[derive(Debug, Clone)]
pub struct CertFile {
    pub path: PathBuf,
    pub file_name: String,
    pub id: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub san: Vec<String>,
    pub eku: Vec<String>,
    /// Never set while parsing: `cert_entry` resolves it against stored keys.
    pub has_private_key: bool,
    pub is_ca: bool,
}

fn list() -> Reply {
    let key_ids = private_key_ids();
    let personal = collect(&paths::X509, false, &key_ids);
    let ca = collect(&paths::X509CA, true, &key_ids);
    Reply::ok(json!({ "personal": personal, "ca": ca }))
}

fn collect(dir: &str, is_ca: bool, key_ids: &[String]) -> Vec<Value> {
    let root = Path::new(dir);
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };

    let mut certs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some((cert, key_digest)) = read_cert_entry(&path) else {
            continue;
        };
        let has_private_key = has_confirmed_key(key_ids, &key_digest);
        certs.push(cert_entry(cert, is_ca, has_private_key));
    }
    certs.sort_by(|a, b| a["subject"].as_str().cmp(&b["subject"].as_str()));
    certs
}

fn cert_entry(cert: CertFile, is_ca: bool, has_private_key: bool) -> Value {
    json!({
        "id": cert.id,
        "file": cert.file_name,
        "kind": if is_ca { "ca" } else { "personal" },
        "subject": cert.subject,
        "issuer": cert.issuer,
        "serial": cert.serial,
        "not_before": cert.not_before,
        "not_after": cert.not_after,
        "expired": cert.expired,
        "san": cert.san,
        "eku": cert.eku,
        "has_private_key": has_private_key,
    })
}

/// A stored key confirms a certificate only when the public half OpenSSL
/// prints for it is the certificate's own public key; an unreadable or
/// unrelated key file confirms nothing.
fn has_confirmed_key(key_ids: &[String], key_digest: &str) -> bool {
    key_ids.iter().any(|key| key == key_digest)
}

pub fn read_cert(path: &Path) -> Option<CertFile> {
    read_cert_entry(path).map(|(cert, _)| cert)
}

fn read_cert_entry(path: &Path) -> Option<(CertFile, String)> {
    let pem = fs::read_to_string(path).ok()?;
    parse_pem_entry(&pem, path)
}

fn parse_pem_entry(pem: &str, path: &Path) -> Option<(CertFile, String)> {
    let block = first_block(pem, "CERTIFICATE")?;
    let der = base64_decode(&block)?;
    parse_der_entry(&der, path)
}

fn parse_der_entry(der: &[u8], path: &Path) -> Option<(CertFile, String)> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    if !rest.is_empty() {
        return None;
    }

    let id = certificate_id(der);
    let key_digest = hex(&Sha256::digest(cert.tbs_certificate.public_key().raw));

    let mut san = Vec::new();
    let mut eku = Vec::new();
    let mut is_ca = false;
    if let Ok(Some(extensions)) = cert.basic_constraints() {
        is_ca = extensions.value.ca;
    }
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            san.push(format!("{name}"));
        }
    }
    if let Ok(Some(ext)) = cert.extended_key_usage() {
        for usage in &ext.value.other {
            eku.push(usage.to_string());
        }
        if ext.value.server_auth {
            eku.push("TLS Web Server Authentication".to_string());
        }
        if ext.value.client_auth {
            eku.push("TLS Web Client Authentication".to_string());
        }
    }

    Some((
        CertFile {
            path: path.to_path_buf(),
            file_name: path.file_name()?.to_string_lossy().to_string(),
            id,
            subject: cert.subject().to_string(),
            issuer: cert.issuer().to_string(),
            serial: cert.raw_serial_as_string(),
            not_before: cert.validity().not_before.to_rfc2822().unwrap_or_default(),
            not_after: cert.validity().not_after.to_rfc2822().unwrap_or_default(),
            expired: !cert.validity().is_valid(),
            san,
            eku,
            has_private_key: false,
            is_ca,
        },
        key_digest,
    ))
}

/// Only the SHA-256 of each private key's public half is kept, in the DER
/// SubjectPublicKeyInfo form OpenSSL prints for it, so the helper itself reads
/// no key material while matching. A certificate confirms a key when the same
/// digest comes from its own SubjectPublicKeyInfo; a key file OpenSSL cannot
/// read without a passphrase yields no digest and confirms nothing.
fn private_key_ids() -> Vec<String> {
    let root = Path::new(paths::PRIVATE);
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let output = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&path)
            .args(["-pubout", "-outform", "DER"])
            .args(["-passin", "stdin"])
            .stdin(Stdio::null())
            .output();
        if let Ok(out) = output {
            if out.status.success() {
                let mut hasher = Sha256::new();
                hasher.update(&out.stdout);
                ids.push(hex(&hasher.finalize()));
            }
        }
    }
    ids
}

struct ImportDirs<'a> {
    personal: &'a Path,
    ca: &'a Path,
    private: &'a Path,
}

fn import(request: &Request) -> Reply {
    let dirs = ImportDirs {
        personal: Path::new(paths::X509),
        ca: Path::new(paths::X509CA),
        private: Path::new(paths::PRIVATE),
    };
    import_with(request, &dirs, extract_pkcs12, || {
        let _ = crate::swanctl::run(&["--load-creds", "--noprompt"]);
        private_key_ids()
    })
}

fn import_with(
    request: &Request,
    dirs: &ImportDirs<'_>,
    extract: impl FnOnce(&[u8], &str) -> Result<Vec<u8>, Error>,
    reload_and_list_keys: impl FnOnce() -> Vec<String>,
) -> Reply {
    let certs = match import_into(request, dirs, extract) {
        Ok(certs) => certs,
        Err(reply) => return reply,
    };
    let key_ids = reload_and_list_keys();
    let confirmed = confirmed_entries(certs, &key_ids);
    Reply::ok(json!({ "imported": confirmed }))
}

fn import_into(
    request: &Request,
    dirs: &ImportDirs<'_>,
    extract: impl FnOnce(&[u8], &str) -> Result<Vec<u8>, Error>,
) -> Result<Vec<ImportedCert>, Reply> {
    let filename = request.string("filename").map_err(Reply::from_error)?;
    let encoded = request.string("content_b64").map_err(Reply::from_error)?;
    let content = base64_decode(&encoded).ok_or_else(|| Reply::from_error(Error::InvalidArg))?;
    let password = request.optional_string("password").unwrap_or_default();

    if content.is_empty() {
        return Err(Reply::err(Error::InvalidArg, "Файл сертификата пуст."));
    }

    let mut plan = ImportPlan::default();
    match detect(&content)? {
        Input::Der(der) => plan.add_certificate(dirs, der),
        Input::Pem(blocks) => plan.add_pem(dirs, blocks, None),
        Input::Pkcs12(bytes) => extract(&bytes, &password).and_then(|output| {
            let pem = String::from_utf8_lossy(&output);
            plan.add_pem(dirs, all_pem_blocks(&pem)?, Some(&safe_stem(&filename)))
        }),
    }
    .map_err(Reply::from_error)?;
    if plan.certs.is_empty() {
        return Err(Reply::from_error(Error::InvalidArg));
    }
    publish(&plan.files).map_err(Reply::from_error)?;
    Ok(plan.certs)
}

/// A stored certificate, held back from the reply until the paired key writes
/// of the same import are on disk.
struct ImportedCert {
    cert: CertFile,
    is_ca: bool,
    key_digest: String,
}

/// Resolves `has_private_key` for an import result once every write of that
/// import is complete, by the same rule and through the same entry builder the
/// listing uses: only a stored key whose public half matches the certificate
/// confirms it.
fn confirmed_entries(certs: Vec<ImportedCert>, key_ids: &[String]) -> Vec<Value> {
    certs
        .into_iter()
        .map(|imported| {
            let has_private_key = has_confirmed_key(key_ids, &imported.key_digest);
            cert_entry(imported.cert, imported.is_ca, has_private_key)
        })
        .collect()
}

enum Input<'a> {
    Der(&'a [u8]),
    Pem(Vec<(&'a str, String)>),
    Pkcs12(Cow<'a, [u8]>),
}

fn detect(content: &[u8]) -> Result<Input<'_>, Reply> {
    let invalid = || Reply::from_error(Error::InvalidArg);
    if let Ok((rest, _)) = x509_parser::parse_x509_certificate(content) {
        return rest.is_empty().then_some(Input::Der(content)).ok_or_else(invalid);
    }
    if pfx_envelope(content).is_some() {
        return Ok(Input::Pkcs12(Cow::Borrowed(content)));
    }

    let text = std::str::from_utf8(content).map_err(|_| invalid())?;
    if pem_lines(text).any(encrypted_pem_header) {
        return Err(Reply::err(Error::InvalidArg, "Зашифрованный PEM не поддерживается."));
    }
    let blocks = all_pem_blocks(text).map_err(Reply::from_error)?;
    if let [("PKCS12", body)] = blocks.as_slice() {
        let bytes = base64_decode(body).ok_or_else(invalid)?;
        pfx_envelope(&bytes).ok_or_else(invalid)?;
        return Ok(Input::Pkcs12(Cow::Owned(bytes)));
    }
    Ok(Input::Pem(blocks))
}

fn pem_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\r', '\n']).map(str::trim)
}

fn encrypted_pem_header(line: &str) -> bool {
    if line == "-----BEGIN ENCRYPTED PRIVATE KEY-----" {
        return true;
    }
    let Some((name, value)) = line.split_once(':') else {
        return false;
    };
    name.trim().eq_ignore_ascii_case("DEK-Info")
        || (name.trim().eq_ignore_ascii_case("Proc-Type")
            && value.split(',').any(|part| part.trim().eq_ignore_ascii_case("ENCRYPTED")))
}

fn der_field<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    use x509_parser::asn1_rs::{Any, FromDer};
    if input.first() != Some(&tag) {
        return None;
    }
    let (rest, field) = Any::from_der(*input).ok()?;
    *input = rest;
    Some(field.data)
}

fn single_der(mut input: &[u8], tag: u8) -> Option<&[u8]> {
    let value = der_field(&mut input, tag)?;
    input.is_empty().then_some(value)
}

// RFC 7292 §4: only a complete v3 PFX with a CMS authSafe is a candidate.
// OpenSSL remains responsible for the safe contents and integrity check.
fn pfx_envelope(input: &[u8]) -> Option<()> {
    let mut pfx = single_der(input, 0x30)?;
    if der_field(&mut pfx, 0x02)? != [3] {
        return None;
    }
    let mut info = der_field(&mut pfx, 0x30)?;
    let oid = der_field(&mut info, 0x06)?;
    let content = single_der(info, 0xa0)?;
    match oid {
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" => {
            single_der(single_der(content, 0x04)?, 0x30)?;
        }
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" => {
            single_der(content, 0x30)?;
        }
        _ => return None,
    }
    if !pfx.is_empty() {
        let mut mac = single_der(pfx, 0x30)?;
        let mut digest = der_field(&mut mac, 0x30)?;
        der_field(&mut digest, 0x30)?;
        single_der(digest, 0x04)?;
        der_field(&mut mac, 0x04)?;
        if !mac.is_empty() {
            single_der(mac, 0x02)?;
        }
    }
    Some(())
}

fn anonymous_input(content: &[u8]) -> Result<fs::File, Error> {
    let fd = unix::memfd_create("niti-import", MemfdFlags::CLOEXEC).map_err(|_| Error::Failed)?;
    let mut file = fs::File::from(fd);
    file.write_all(content).map_err(|_| Error::Failed)?;
    file.rewind().map_err(|_| Error::Failed)?;
    Ok(file)
}

fn extract_pkcs12(content: &[u8], password: &str) -> Result<Vec<u8>, Error> {
    if password.contains(['\0', '\r', '\n']) {
        return Err(Error::InvalidArg);
    }
    let container = anonymous_input(content)?;
    // Refer to the parent's descriptor so no unrelated exec inherits the container.
    let input = format!("/proc/{}/fd/{}", std::process::id(), container.as_raw_fd());
    let passphrase = anonymous_input(format!("{password}\n").as_bytes())?;
    let out = Command::new("openssl")
        .args(["pkcs12", "-in", &input, "-nodes", "-passin", "stdin"])
        .stdin(passphrase)
        .stderr(Stdio::null())
        .output()
        .map_err(|_| Error::Failed)?;
    if !out.status.success() {
        return Err(Error::InvalidArg);
    }
    Ok(out.stdout)
}

struct PendingFile {
    path: PathBuf,
    content: Vec<u8>,
    mode: u32,
}

#[derive(Default)]
struct ImportPlan {
    certs: Vec<ImportedCert>,
    files: Vec<PendingFile>,
}

impl ImportPlan {
    fn add_certificate(&mut self, dirs: &ImportDirs<'_>, der: &[u8]) -> Result<(), Error> {
        let id = certificate_id(der);
        let file = format!("niti-{}.pem", &id["sha256:".len()..]);
        let (mut cert, key_digest) = parse_der_entry(der, Path::new(&file)).ok_or(Error::InvalidArg)?;
        let is_ca = cert.is_ca;
        let dir = if is_ca { dirs.ca } else { dirs.personal };
        cert.path = dir.join(file);
        self.files.push(PendingFile {
            path: cert.path.clone(),
            content: certificate_pem(der).into_bytes(),
            mode: 0o644,
        });
        self.certs.push(ImportedCert { cert, is_ca, key_digest });
        Ok(())
    }

    fn add_pem(
        &mut self,
        dirs: &ImportDirs<'_>,
        blocks: Vec<(&str, String)>,
        pfx_stem: Option<&str>,
    ) -> Result<(), Error> {
        let mut index = 0;
        for (label, body) in blocks {
            let der = base64_decode(&body).ok_or(Error::InvalidArg)?;
            match label {
                "CERTIFICATE" => self.add_certificate(dirs, &der)?,
                "PRIVATE KEY" => {
                    validate_private_key(&der)?;
                    let name = match pfx_stem {
                        Some(stem) => format!("{stem}-{index}.pem"),
                        None => format!("{}.pem", short_hash(&der)),
                    };
                    index += 1;
                    let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
                    self.files.push(PendingFile {
                        path: dirs.private.join(name),
                        content: pem.into_bytes(),
                        mode: 0o600,
                    });
                }
                _ => return Err(Error::InvalidArg),
            }
        }
        Ok(())
    }
}

fn private_key_info(der: &[u8]) -> Option<()> {
    let mut key = single_der(der, 0x30)?;
    let version = der_field(&mut key, 0x02)?;
    let mut algorithm = der_field(&mut key, 0x30)?;
    der_field(&mut algorithm, 0x06)?;
    if let Some(&tag) = algorithm.first() {
        single_der(algorithm, tag)?;
    }
    if der_field(&mut key, 0x04)?.is_empty() {
        return None;
    }
    if key.first() == Some(&0xa0) {
        der_field(&mut key, 0xa0)?;
    }
    let public_key = key.first() == Some(&0x81);
    if public_key {
        der_field(&mut key, 0x81)?;
    }
    if !key.is_empty() {
        return None;
    }
    match version {
        [0] if !public_key => Some(()),
        [1] if public_key => Some(()),
        _ => None,
    }
}

fn validate_private_key(der: &[u8]) -> Result<(), Error> {
    private_key_info(der).ok_or(Error::InvalidArg)?;
    let status = Command::new("openssl")
        .args(["pkey", "-inform", "DER", "-check", "-noout"])
        .stdin(anonymous_input(der)?)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| Error::Failed)?;
    status.success().then_some(()).ok_or(Error::InvalidArg)
}

fn delete(request: &Request) -> Reply {
    let id = match request.string("id").and_then(|id| {
        paths::check_cert_id(&id).map(|v| v.to_string()).map_err(|_| Error::InvalidArg)
    }) {
        Ok(id) => id,
        Err(err) => return Reply::from_error(err),
    };
    let hex = id.trim_start_matches("sha256:");
    let file = format!("niti-{hex}.pem");

    let mut removed = false;
    for dir in [paths::X509, paths::X509CA] {
        let path = Path::new(dir).join(&file);
        if path.exists() {
            if fs::remove_file(&path).is_err() {
                return Reply::err(Error::Failed, "Не удалось удалить файл сертификата.");
            }
            removed = true;
        }
    }

    if !removed {
        return Reply::err(Error::NotFound, "Сертификат не найден.");
    }

    let _ = crate::swanctl::run(&["--load-creds", "--noprompt"]);
    Reply::ok(json!({ "id": id, "deleted": true }))
}

fn safe_stem(filename: &str) -> String {
    let stem = Path::new(filename)
        .file_stem()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default();
    let cleaned: String = stem
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(40)
        .collect();
    match cleaned.is_empty() {
        true => "imported".to_string(),
        false => cleaned,
    }
}

pub fn short_hash(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hex(&hasher.finalize());
    digest[..16].to_string()
}

fn publish(files: &[PendingFile]) -> Result<(), Error> {
    let root = files
        .first()
        .and_then(|file| file.path.ancestors().nth(2))
        .ok_or(Error::Failed)?;
    let (lock, new_root) = prepare_directory(root, 0o755, open_directory)?;
    // A second import must not reuse a file the first can still roll back.
    let lock = LockedDirectory::acquire(lock)?;
    check_identity(root, lock.file())?;
    let mut created = Vec::new();
    for pending in files {
        if let Err(error) = write_file(pending, &mut created) {
            let mut result = error;
            for (path, file) in created.iter().rev() {
                if remove_created(path, file).is_err() {
                    result = Error::Failed;
                }
            }
            if new_root && remove_created(root, lock.file()).is_err() {
                result = Error::Failed;
            }
            return Err(result);
        }
    }
    Ok(())
}

struct LockedDirectory {
    file: fs::File,
}

impl LockedDirectory {
    fn acquire(file: fs::File) -> Result<Self, Error> {
        unix::flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| Error::Conflict)?;
        Ok(Self { file })
    }

    fn file(&self) -> &fs::File {
        &self.file
    }
}

impl Drop for LockedDirectory {
    fn drop(&mut self) {
        // A forked child can retain the open file description until exec.
        let _ = unix::flock(&self.file, FlockOperation::Unlock);
    }
}

fn prepare_directory(
    path: &Path,
    mode: u32,
    open: impl FnOnce(&Path) -> Result<fs::File, Error>,
) -> Result<(fs::File, bool), Error> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return open(path).map(|dir| (dir, false));
        }
        Err(_) => return Err(Error::Failed),
    }
    let created = fs::symlink_metadata(path).map_err(|_| Error::Failed)?;
    if !created.is_dir() {
        return Err(Error::Conflict);
    }
    match open(path) {
        Ok(dir) => {
            same_entry(&created, &dir.metadata().map_err(|_| Error::Failed)?)?;
            Ok((dir, true))
        }
        Err(error) => {
            let current = fs::symlink_metadata(path).map_err(|_| Error::Failed)?;
            same_entry(&created, &current).map_err(|_| Error::Failed)?;
            fs::remove_dir(path).map_err(|_| Error::Failed)?;
            Err(error)
        }
    }
}

fn open_directory(path: &Path) -> Result<fs::File, Error> {
    unix::open(
        path,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map(fs::File::from)
    .map_err(|err| match err {
        Errno::NOTDIR | Errno::LOOP => Error::Conflict,
        _ => Error::Failed,
    })
}

fn same_entry(original: &fs::Metadata, current: &fs::Metadata) -> Result<(), Error> {
    if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn check_identity(path: &Path, file: &fs::File) -> Result<fs::Metadata, Error> {
    let original = file.metadata().map_err(|_| Error::Failed)?;
    let current = fs::symlink_metadata(path).map_err(|_| Error::Failed)?;
    same_entry(&original, &current)?;
    Ok(original)
}

fn remove_created(path: &Path, file: &fs::File) -> Result<(), Error> {
    if check_identity(path, file)?.is_dir() {
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
    .map_err(|_| Error::Failed)
}

fn write_file(pending: &PendingFile, created: &mut Vec<(PathBuf, fs::File)>) -> Result<(), Error> {
    let path = &pending.path;
    let parent = path.parent().ok_or(Error::Failed)?;
    let dir_mode = if pending.mode == 0o600 { 0o700 } else { 0o755 };
    let (dir, new_parent) = prepare_directory(parent, dir_mode, open_directory)?;
    if new_parent {
        created.push((parent.to_path_buf(), dir));
    }
    let name = path.file_name().and_then(|name| name.to_str()).ok_or(Error::Failed)?;
    let temp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(pending.mode)
        .open(&temp)
        .map_err(|_| Error::Failed)?;
    let result = file
        .write_all(&pending.content)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Failed)
        .and_then(|()| {
            unix::renameat_with(unix::CWD, &temp, unix::CWD, path, RenameFlags::NOREPLACE)
                .map_err(|err| if err == Errno::EXIST { Error::Conflict } else { Error::Failed })
        });
    match result {
        Ok(()) => {
            created.push((path.clone(), file));
            Ok(())
        }
        Err(error) => {
            remove_created(&temp, &file)?;
            if error != Error::Conflict {
                return Err(error);
            }
            reuse_identical(pending)
        }
    }
}

fn reuse_identical(pending: &PendingFile) -> Result<(), Error> {
    let fd = unix::open(
        &pending.path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| Error::Conflict)?;
    let mut file = fs::File::from(fd);
    let meta = file.metadata().map_err(|_| Error::Failed)?;
    if !meta.is_file() || meta.len() != pending.content.len() as u64
        || (pending.mode == 0o600 && meta.mode() & 0o077 != 0)
    {
        return Err(Error::Conflict);
    }
    let mut bytes = vec![0; pending.content.len()];
    file.read_exact(&mut bytes).map_err(|_| Error::Failed)?;
    if bytes != pending.content {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub fn first_block(pem: &str, label: &str) -> Option<String> {
    all_blocks(pem, label).into_iter().next()
}

pub fn all_blocks(pem: &str, label: &str) -> Vec<String> {
    all_pem_blocks(pem)
        .unwrap_or_default()
        .into_iter()
        .filter(|(name, _)| *name == label)
        .map(|(_, body)| body)
        .collect()
}

fn all_pem_blocks(pem: &str) -> Result<Vec<(&str, String)>, Error> {
    let mut blocks = Vec::new();
    let mut current: Option<(&str, String)> = None;
    for trimmed in pem_lines(pem) {
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            let label = rest.strip_suffix("-----").ok_or(Error::InvalidArg)?;
            if current.is_some() || label.is_empty() {
                return Err(Error::InvalidArg);
            }
            current = Some((label, String::new()));
        } else if let Some(rest) = trimmed.strip_prefix("-----END ") {
            let (label, body) = current.take().ok_or(Error::InvalidArg)?;
            if rest.strip_suffix("-----") != Some(label) || body.is_empty() {
                return Err(Error::InvalidArg);
            }
            blocks.push((label, body));
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(trimmed);
        }
    }
    if current.is_some() || blocks.is_empty() {
        return Err(Error::InvalidArg);
    }
    Ok(blocks)
}

pub(crate) fn certificate_id(der: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(der)))
}

pub(crate) fn certificate_pem(der: &[u8]) -> String {
    let encoded = base64_encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    engine.decode(text.trim()).ok()
}

pub fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let encoded = engine.encode(bytes);
    encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| String::from_utf8_lossy(chunk).to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    mod formats;
    mod storage;

    const CA_PEM: &str = include_str!("../tests/fixtures/ca.pem");
    const CLIENT_PEM: &str = include_str!("../tests/fixtures/client.pem");

    // Independent of the code under test: fingerprints of the fixture DER
    // (`openssl x509 -outform DER | sha256sum`) and SHA-256 of each fixture's
    // DER SubjectPublicKeyInfo, the bytes `openssl pkey -pubout -outform DER`
    // prints for the public half of the matching key. UNRELATED_KEY is the
    // public key of `tests/fixtures/non-signing-ca.pem`.
    const CA_ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
    const CLIENT_ID: &str = "sha256:65bbd9869b08ea0b4d8002e161f1586b986976721045e81a91d98fbcb01ae9e8";
    const CA_FILE: &str = "niti-1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a.pem";
    const CLIENT_FILE: &str = "niti-65bbd9869b08ea0b4d8002e161f1586b986976721045e81a91d98fbcb01ae9e8.pem";
    const CA_KEY: &str = "9b284bb0586a718054793bcc7b1ae4305d61215d956b0205d9074541221322a5";
    const CLIENT_KEY: &str = "8f9e47bc7c375a4b4e5ecb320437d941233d9cfdbf1b66269a76ce70612c138f";
    const UNRELATED_KEY: &str = "d40219b2bbd59de6a7da255d589d5dd48224d1ff6952b8561e201779a1d7705b";

    struct Store {
        _root: tempfile::TempDir,
        ca: String,
        personal: String,
    }

    fn store() -> Store {
        let root = tempfile::tempdir_in("/tmp").expect("store root");
        let ca = root.path().join("x509ca");
        let personal = root.path().join("x509");
        fs::create_dir_all(&ca).expect("ca directory");
        fs::create_dir_all(&personal).expect("personal directory");
        fs::write(ca.join(CA_FILE), CA_PEM).expect("ca certificate");
        fs::write(personal.join(CLIENT_FILE), CLIENT_PEM).expect("client certificate");
        Store {
            ca: ca.to_str().expect("ca path").to_string(),
            personal: personal.to_str().expect("personal path").to_string(),
            _root: root,
        }
    }

    fn keys(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn parsed(pem: &str, file: &str) -> (CertFile, String) {
        parse_pem_entry(pem, Path::new(file)).expect("parsed")
    }

    fn imported(pem: &str, file: &str, is_ca: bool) -> ImportedCert {
        let (cert, key_digest) = parsed(pem, file);
        ImportedCert { cert, is_ca, key_digest }
    }

    /// Every stored-key situation the listing has to tell apart: no key, the
    /// matching key of either certificate, a key of an unrelated certificate
    /// and a value that is a certificate fingerprint rather than a key.
    fn key_sets() -> Vec<(Vec<String>, bool, bool)> {
        vec![
            (Vec::new(), false, false),
            (keys(&[CA_KEY]), true, false),
            (keys(&[CLIENT_KEY]), false, true),
            (keys(&[UNRELATED_KEY]), false, false),
            (keys(&[CA_ID, CLIENT_ID]), false, false),
        ]
    }

    #[test]
    fn ca_certificate_is_detected_as_authority() {
        let (cert, _) = parsed(CA_PEM, CA_FILE);
        assert!(cert.is_ca);
        assert_eq!(cert.id, CA_ID);
    }

    #[test]
    fn client_certificate_carries_its_san() {
        let (cert, _) = parsed(CLIENT_PEM, CLIENT_FILE);
        assert!(!cert.is_ca);
        assert!(cert.san.iter().any(|name| name.contains("user@example.com")));
    }

    #[test]
    fn listing_reports_a_key_only_for_the_certificate_whose_public_key_it_matches() {
        let store = store();
        for (key_ids, ca_has_key, personal_has_key) in key_sets() {
            let ca = collect(&store.ca, true, &key_ids);
            let personal = collect(&store.personal, false, &key_ids);

            assert_eq!(ca.len(), 1);
            assert_eq!(ca[0]["id"], json!(CA_ID));
            assert_eq!(ca[0]["kind"], json!("ca"));
            assert_eq!(ca[0]["has_private_key"], json!(ca_has_key));

            assert_eq!(personal.len(), 1);
            assert_eq!(personal[0]["id"], json!(CLIENT_ID));
            assert_eq!(personal[0]["kind"], json!("personal"));
            assert_eq!(personal[0]["has_private_key"], json!(personal_has_key));
        }
    }

    #[test]
    fn import_result_matches_the_listing_for_the_same_stored_keys() {
        let store = store();
        for (key_ids, _, _) in key_sets() {
            let listed: Vec<Value> = collect(&store.ca, true, &key_ids)
                .into_iter()
                .chain(collect(&store.personal, false, &key_ids))
                .collect();
            let imported = confirmed_entries(
                vec![
                    imported(CA_PEM, CA_FILE, true),
                    imported(CLIENT_PEM, CLIENT_FILE, false),
                ],
                &key_ids,
            );

            assert_eq!(imported.len(), listed.len());
            for entry in &imported {
                let same = listed
                    .iter()
                    .find(|item| item["id"] == entry["id"])
                    .expect("listed certificate");
                assert_eq!(entry, same);
            }
        }
    }

    #[test]
    fn unsafe_file_stems_are_reduced() {
        assert_eq!(safe_stem("../../etc/passwd.p12"), "passwd");
        assert_eq!(safe_stem("corp cert (2).pfx"), "corpcert2");
    }

    #[test]
    fn pem_blocks_round_trip() {
        let der = base64_decode(&first_block(CLIENT_PEM, "CERTIFICATE").unwrap()).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64_encode(&der)
        );
        let (cert, _) = parse_pem_entry(&pem, Path::new("x.pem")).expect("parsed");
        assert!(cert.id.starts_with("sha256:"));
    }
}
