//! Offline migration of verified helper profiles into a copied state database.
//!
//! This module never opens `*.secrets.conf`, administrator engine configs, or
//! any production path. Callers supply explicit copies of the legacy profile
//! directory and SQLite state database.

use crate::types::{CredentialId, Profile, ProfileId};
use niti_helper::{paths, profile::Profile as HelperProfile};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const O_NOFOLLOW: i32 = 0o400000;
const PROFILE_COLUMNS: &str = "id, name, enabled, gateway, server_id, auth, local_id, cert_id, ca_id, \
    eap_id, proposals_ike, proposals_esp, mode, remote_ts, dns, dpd_delay, always_on";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileMigrationError {
    Conflict(ProfileId),
    Unsupported(String),
    Inconsistent,
    SchemaUnsupported,
    NotFound,
    Failed,
}

impl fmt::Display for ProfileMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(id) => write!(f, "profile migration conflict for {id}"),
            Self::Unsupported(name) => write!(f, "unsupported profile migration input for {name}"),
            Self::Inconsistent => write!(f, "inconsistent profile migration state"),
            Self::SchemaUnsupported => write!(f, "unsupported state database schema"),
            Self::NotFound => write!(f, "profile migration not found"),
            Self::Failed => write!(f, "profile migration failed"),
        }
    }
}

impl std::error::Error for ProfileMigrationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub migration_id: Option<String>,
    pub applied: Vec<ProfileId>,
    pub unchanged: Vec<ProfileId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    pub rolled_back: Vec<ProfileId>,
    pub already_rolled_back: bool,
}

fn validate_typed_profile(profile: &Profile) -> Result<(), ProfileMigrationError> {
    profile
        .validate()
        .map_err(|_| ProfileMigrationError::Unsupported(profile.id.to_string()))?;
    paths::check_id(profile.id.as_str())
        .map_err(|_| ProfileMigrationError::Unsupported(profile.id.to_string()))?;
    Ok(())
}

fn canonical_helper_profile(profile: &Profile) -> Result<HelperProfile, ProfileMigrationError> {
    let helper = HelperProfile {
        id: profile.id.as_str().to_string(),
        name: profile.name.clone(),
        enabled: profile.enabled,
        gateway: profile.gateway.clone(),
        server_id: profile.server_id.clone(),
        auth: profile.auth.clone(),
        local_id: profile.local_id.clone(),
        cert_id: profile.cert_id.as_str().to_string(),
        ca_id: profile.ca_id.as_str().to_string(),
        eap_id: profile.eap_id.clone(),
        proposals_ike: profile.proposals_ike.clone(),
        proposals_esp: profile.proposals_esp.clone(),
        mode: profile.mode.clone(),
        remote_ts: profile.remote_ts.clone(),
        dns: profile.dns.clone(),
        dpd_delay: profile.dpd_delay.clone(),
        always_on: profile.always_on,
    };
    helper
        .validate()
        .map_err(|_| ProfileMigrationError::Unsupported(profile.id.to_string()))?;
    Ok(helper)
}

fn copy_fs_error(error: std::io::Error) -> ProfileMigrationError {
    if error.kind() == std::io::ErrorKind::NotFound {
        ProfileMigrationError::NotFound
    } else {
        ProfileMigrationError::Failed
    }
}

fn verify_canonical_helper_file(
    path: &Path,
    expected: &[u8],
    name: &str,
) -> Result<(), ProfileMigrationError> {
    let meta = fs::symlink_metadata(path).map_err(copy_fs_error)?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err(ProfileMigrationError::Unsupported(name.to_string()));
    }
    if meta.len() != expected.len() as u64 {
        return Err(ProfileMigrationError::Unsupported(name.to_string()));
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(copy_fs_error)?;
    let opened = file.metadata().map_err(|_| ProfileMigrationError::Failed)?;
    if !opened.file_type().is_file()
        || opened.nlink() != 1
        || opened.dev() != meta.dev()
        || opened.ino() != meta.ino()
        || opened.len() != expected.len() as u64
    {
        return Err(ProfileMigrationError::Unsupported(name.to_string()));
    }
    let mut offset = 0usize;
    let mut buffer = [0u8; 512];
    while offset < expected.len() {
        let want = (expected.len() - offset).min(buffer.len());
        let mut filled = 0usize;
        while filled < want {
            match file.read(&mut buffer[filled..want]) {
                Ok(0) => return Err(ProfileMigrationError::Unsupported(name.to_string())),
                Ok(n) => filled += n,
                Err(_) => return Err(ProfileMigrationError::Failed),
            }
        }
        if buffer[..want] != expected[offset..offset + want] {
            return Err(ProfileMigrationError::Unsupported(name.to_string()));
        }
        offset += want;
    }
    let mut extra = [0u8; 1];
    match file.read(&mut extra) {
        Ok(0) => Ok(()),
        Ok(_) => Err(ProfileMigrationError::Unsupported(name.to_string())),
        Err(_) => Err(ProfileMigrationError::Failed),
    }
}

/// Verifies that a copied legacy profile directory contains exactly the canonical
/// helper files for the supplied trusted typed inventory. Secret sidecars are
/// skipped without being opened, and unrelated administrator configs are ignored
/// without being converted.
pub fn verify_copied_profile_inventory(
    copied_profile_dir: &Path,
    inventory: &[Profile],
) -> Result<(), ProfileMigrationError> {
    let mut expected = BTreeMap::new();
    for profile in inventory {
        validate_typed_profile(profile)?;
        if expected
            .insert(profile.id.as_str().to_string(), profile)
            .is_some()
        {
            return Err(ProfileMigrationError::Conflict(profile.id.clone()));
        }
    }

    let dir_meta = fs::symlink_metadata(copied_profile_dir).map_err(copy_fs_error)?;
    if !dir_meta.file_type().is_dir() {
        return Err(ProfileMigrationError::Unsupported(
            "profile directory".to_string(),
        ));
    }
    let entries = fs::read_dir(copied_profile_dir).map_err(copy_fs_error)?;
    let mut present = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|_| ProfileMigrationError::Failed)?;
        let name = entry.file_name();
        let bytes = name.as_os_str().as_bytes();
        if bytes.ends_with(paths::SECRETS_SUFFIX.as_bytes()) {
            continue;
        }
        let helper_name = bytes.starts_with(paths::PROFILE_PREFIX.as_bytes())
            && bytes.ends_with(b".conf");
        if !helper_name {
            continue;
        }
        let name_text = name.to_string_lossy().into_owned();
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(copy_fs_error)?;
        if meta.file_type().is_symlink() {
            return Err(ProfileMigrationError::Unsupported(name_text));
        }
        let Some(name_str) = name.to_str() else {
            return Err(ProfileMigrationError::Unsupported(name_text));
        };
        let Some(id) = paths::profile_id_from_name(name_str) else {
            return Err(ProfileMigrationError::Unsupported(name_str.to_string()));
        };
        if !meta.file_type().is_file() || meta.nlink() != 1 {
            return Err(ProfileMigrationError::Unsupported(name_str.to_string()));
        }
        if !expected.contains_key(id.as_str()) {
            return Err(ProfileMigrationError::Unsupported(name_str.to_string()));
        }
        if !present.insert(id) {
            return Err(ProfileMigrationError::Unsupported(name_str.to_string()));
        }
    }

    for (id, profile) in &expected {
        if !present.contains(id.as_str()) {
            return Err(ProfileMigrationError::NotFound);
        }
        let helper = canonical_helper_profile(profile)?;
        let expected_bytes = helper.render().into_bytes();
        let path = paths::profile_conf_in(copied_profile_dir, id);
        let name = format!("{}{}.conf", paths::PROFILE_PREFIX, id);
        verify_canonical_helper_file(&path, &expected_bytes, &name)?;
    }
    Ok(())
}

pub fn migrate_legacy_profiles_from_copy(
    source_state_db: &Path,
    output_state_db: &Path,
    copied_profile_dir: &Path,
    inventory: &[Profile],
) -> Result<MigrationReport, ProfileMigrationError> {
    verify_copied_profile_inventory(copied_profile_dir, inventory)?;
    migrate_legacy_profiles(source_state_db, output_state_db, inventory)
}

pub fn migrate_legacy_profiles(
    source_state_db: &Path,
    output_state_db: &Path,
    profiles: &[Profile],
) -> Result<MigrationReport, ProfileMigrationError> {
    let mut candidates = profiles.to_vec();
    candidates.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
    for pair in candidates.windows(2) {
        if pair[0].id == pair[1].id {
            return Err(ProfileMigrationError::Conflict(pair[0].id.clone()));
        }
    }
    for profile in &candidates {
        validate_typed_profile(profile)?;
    }

    let mut conn = open_copy(source_state_db, output_state_db)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ProfileMigrationError::Failed)?;
    validate_base_schema(&tx)?;

    let (mut apply, mut adopt, mut unchanged) = (Vec::new(), Vec::new(), Vec::new());
    for profile in candidates {
        let current = load_profile(&tx, profile.id.as_str())?;
        let owner = load_owner_status(&tx, profile.id.as_str())?;
        match (current, owner) {
            (Some(current), Some((owner, status))) => {
                if owner != "niti" || status != "applied" {
                    return Err(ProfileMigrationError::Inconsistent);
                }
                if current == profile {
                    unchanged.push(profile.id);
                } else {
                    return Err(ProfileMigrationError::Conflict(profile.id));
                }
            }
            (Some(current), None) => {
                if current != profile {
                    return Err(ProfileMigrationError::Conflict(profile.id));
                }
                unchanged.push(profile.id.clone());
                adopt.push(profile);
            }
            (None, Some(_)) => return Err(ProfileMigrationError::Inconsistent),
            (None, None) => apply.push(profile),
        }
    }

    if apply.is_empty() && adopt.is_empty() {
        tx.commit().map_err(|_| ProfileMigrationError::Failed)?;
        return Ok(MigrationReport {
            migration_id: None,
            applied: Vec::new(),
            unchanged,
        });
    }

    ensure_migration_tables(&tx)?;
    let migration_id = crate::OperationId::new().as_str().to_string();
    tx.execute(
        "INSERT INTO offline_profile_migrations (id, status, applied_at)
         VALUES (?, 'applied', datetime('now'))",
        params![migration_id],
    )
    .map_err(|_| ProfileMigrationError::Failed)?;

    let mut applied = Vec::new();
    for (profile, created) in apply
        .into_iter()
        .map(|profile| (profile, true))
        .chain(adopt.into_iter().map(|profile| (profile, false)))
    {
        if created {
            insert_profile(&tx, &profile)?;
            applied.push(profile.id.clone());
        }
        tx.execute(
            "INSERT INTO profile_owners (profile_id, owner, migration_id, applied_at)
             VALUES (?, 'niti', ?, datetime('now'))",
            params![profile.id.as_str(), migration_id],
        )
        .map_err(|_| ProfileMigrationError::Failed)?;
        let stored = serde_json::to_string(&profile).map_err(|_| ProfileMigrationError::Failed)?;
        tx.execute(
            "INSERT INTO offline_profile_migration_changes
                 (migration_id, profile_id, profile_json, created)
             VALUES (?, ?, ?, ?)",
            params![migration_id, profile.id.as_str(), stored, created],
        )
        .map_err(|_| ProfileMigrationError::Failed)?;
    }
    tx.commit().map_err(|_| ProfileMigrationError::Failed)?;
    Ok(MigrationReport {
        migration_id: Some(migration_id),
        applied,
        unchanged,
    })
}

pub fn rollback_profile_migration(
    source_state_db: &Path,
    output_state_db: &Path,
    migration_id: &str,
) -> Result<RollbackReport, ProfileMigrationError> {
    let mut conn = open_copy(source_state_db, output_state_db)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ProfileMigrationError::Failed)?;
    validate_base_schema(&tx)?;
    if !table_exists(&tx, "offline_profile_migrations")?
        || !table_exists(&tx, "profile_owners")?
        || !table_exists(&tx, "offline_profile_migration_changes")?
    {
        return Err(ProfileMigrationError::NotFound);
    }
    let status: Option<String> = tx
        .query_row(
            "SELECT status FROM offline_profile_migrations WHERE id = ?",
            params![migration_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ProfileMigrationError::Failed)?;
    let Some(status) = status else {
        return Err(ProfileMigrationError::NotFound);
    };
    if status == "rolled_back" {
        tx.commit().map_err(|_| ProfileMigrationError::Failed)?;
        return Ok(RollbackReport {
            rolled_back: Vec::new(),
            already_rolled_back: true,
        });
    }
    if status != "applied" {
        return Err(ProfileMigrationError::Inconsistent);
    }

    let changes = load_migration_changes(&tx, migration_id)?;
    for (profile_id, expected, created) in &changes {
        let id = ProfileId::new(profile_id.clone()).map_err(|_| ProfileMigrationError::Inconsistent)?;
        let owner_matches: Option<String> = tx
            .query_row(
                "SELECT migration_id FROM profile_owners
                 WHERE profile_id = ? AND owner = 'niti'",
                params![profile_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ProfileMigrationError::Failed)?;
        if owner_matches.as_deref() != Some(migration_id) {
            return Err(ProfileMigrationError::Conflict(id));
        }
        if load_profile(&tx, profile_id)? != Some(expected.clone()) {
            return Err(ProfileMigrationError::Conflict(id));
        }
        if *created && profile_in_use(&tx, profile_id)? {
            return Err(ProfileMigrationError::Conflict(id));
        }
    }

    let mut rolled_back = Vec::new();
    for (profile_id, _, created) in changes {
        let id = ProfileId::new(profile_id.clone()).map_err(|_| ProfileMigrationError::Inconsistent)?;
        let owner_removed = tx
            .execute(
                "DELETE FROM profile_owners WHERE profile_id = ? AND migration_id = ?",
                params![profile_id, migration_id],
            )
            .map_err(|_| ProfileMigrationError::Failed)?;
        if owner_removed != 1 {
            return Err(ProfileMigrationError::Inconsistent);
        }
        if created {
            let removed = tx
                .execute("DELETE FROM profiles WHERE id = ?", params![profile_id])
                .map_err(|_| ProfileMigrationError::Failed)?;
            if removed != 1 {
                return Err(ProfileMigrationError::Conflict(id));
            }
            rolled_back.push(id);
        }
    }
    tx.execute(
        "UPDATE offline_profile_migrations
         SET status = 'rolled_back', rolled_back_at = datetime('now')
         WHERE id = ? AND status = 'applied'",
        params![migration_id],
    )
    .map_err(|_| ProfileMigrationError::Failed)?;
    tx.commit().map_err(|_| ProfileMigrationError::Failed)?;
    Ok(RollbackReport {
        rolled_back,
        already_rolled_back: false,
    })
}

fn open_copy(source_path: &Path, output_path: &Path) -> Result<Connection, ProfileMigrationError> {
    match fs::metadata(source_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ProfileMigrationError::NotFound)
        }
        Err(_) => return Err(ProfileMigrationError::Failed),
    }
    match fs::symlink_metadata(output_path) {
        Ok(_) => return Err(ProfileMigrationError::Failed),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ProfileMigrationError::Failed),
    }

    let source = Connection::open_with_flags(
        source_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ProfileMigrationError::Failed)?;
    validate_base_schema(&source)?;
    let output = output_path.to_str().ok_or(ProfileMigrationError::Failed)?;
    source
        .execute("VACUUM INTO ?", params![output])
        .map_err(|_| ProfileMigrationError::Failed)?;
    drop(source);

    let conn = Connection::open_with_flags(
        output_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ProfileMigrationError::Failed)?;
    conn.execute("PRAGMA foreign_keys = ON", [])
        .map_err(|_| ProfileMigrationError::Failed)?;
    Ok(conn)
}

fn validate_base_schema(conn: &Connection) -> Result<(), ProfileMigrationError> {
    conn.prepare(&format!("SELECT {PROFILE_COLUMNS} FROM profiles LIMIT 0"))
        .map_err(|_| ProfileMigrationError::SchemaUnsupported)?;
    for table in ["links", "connection_states", "event_journal", "operations", "credentials", "trust_anchors"] {
        if !table_exists(conn, table)? {
            return Err(ProfileMigrationError::SchemaUnsupported);
        }
    }
    Ok(())
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, ProfileMigrationError> {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
        params![table],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| count > 0)
    .map_err(|_| ProfileMigrationError::Failed)
}

fn ensure_migration_tables(conn: &Connection) -> Result<(), ProfileMigrationError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS offline_profile_migrations (
             id TEXT PRIMARY KEY,
             status TEXT NOT NULL CHECK (status IN ('applied', 'rolled_back')),
             applied_at TEXT NOT NULL DEFAULT (datetime('now')),
             rolled_back_at TEXT
         );
         CREATE TABLE IF NOT EXISTS profile_owners (
             profile_id TEXT PRIMARY KEY,
             owner TEXT NOT NULL CHECK (owner = 'niti'),
             migration_id TEXT NOT NULL,
             applied_at TEXT NOT NULL DEFAULT (datetime('now')),
             FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
             FOREIGN KEY (migration_id) REFERENCES offline_profile_migrations(id)
         );
         CREATE TABLE IF NOT EXISTS offline_profile_migration_changes (
             migration_id TEXT NOT NULL,
             profile_id TEXT NOT NULL,
             profile_json TEXT NOT NULL,
             created INTEGER NOT NULL CHECK (created IN (0, 1)),
             PRIMARY KEY (migration_id, profile_id),
             FOREIGN KEY (migration_id) REFERENCES offline_profile_migrations(id)
         );",
    )
    .map_err(|_| ProfileMigrationError::Failed)
}

fn load_owner_status(
    conn: &Connection,
    profile_id: &str,
) -> Result<Option<(String, String)>, ProfileMigrationError> {
    if !table_exists(conn, "profile_owners")? {
        if table_exists(conn, "offline_profile_migrations")?
            || table_exists(conn, "offline_profile_migration_changes")?
        {
            return Err(ProfileMigrationError::Inconsistent);
        }
        return Ok(None);
    }
    if !table_exists(conn, "offline_profile_migrations")?
        || !table_exists(conn, "offline_profile_migration_changes")?
    {
        return Err(ProfileMigrationError::Inconsistent);
    }
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT o.owner, m.status
             FROM profile_owners o
             LEFT JOIN offline_profile_migrations m ON m.id = o.migration_id
             WHERE o.profile_id = ?",
            params![profile_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| ProfileMigrationError::Failed)?;
    let Some((owner, Some(status))) = row else {
        if conn
            .query_row(
                "SELECT 1 FROM profile_owners WHERE profile_id = ?",
                params![profile_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| ProfileMigrationError::Failed)?
            .is_some()
        {
            return Err(ProfileMigrationError::Inconsistent);
        }
        return Ok(None);
    };
    Ok(Some((owner, status)))
}

fn load_profile(
    conn: &Connection,
    profile_id: &str,
) -> Result<Option<Profile>, ProfileMigrationError> {
    let row = conn
        .query_row(
            &format!("SELECT {PROFILE_COLUMNS} FROM profiles WHERE id = ?"),
            params![profile_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, String>(15)?,
                    row.get::<_, i64>(16)?,
                ))
            },
        )
        .optional()
        .map_err(|_| ProfileMigrationError::Failed)?;
    let Some(raw) = row else {
        return Ok(None);
    };
    let id = ProfileId::new(raw.0).map_err(|_| ProfileMigrationError::Failed)?;
    let cert_id = CredentialId::new(raw.7).map_err(|_| ProfileMigrationError::Failed)?;
    let ca_id = CredentialId::new(raw.8).map_err(|_| ProfileMigrationError::Failed)?;
    let remote_ts: Vec<String> =
        serde_json::from_str(&raw.13).map_err(|_| ProfileMigrationError::Failed)?;
    let dns: Vec<String> =
        serde_json::from_str(&raw.14).map_err(|_| ProfileMigrationError::Failed)?;
    Ok(Some(Profile {
        id,
        name: raw.1,
        enabled: raw.2 != 0,
        gateway: raw.3,
        server_id: raw.4,
        auth: raw.5,
        local_id: raw.6,
        cert_id,
        ca_id,
        eap_id: raw.9,
        proposals_ike: raw.10,
        proposals_esp: raw.11,
        mode: raw.12,
        remote_ts,
        dns,
        dpd_delay: raw.15,
        always_on: raw.16 != 0,
    }))
}

fn insert_profile(conn: &Connection, profile: &Profile) -> Result<(), ProfileMigrationError> {
    conn.execute(
        "INSERT INTO profiles (id, name, enabled, gateway, server_id, auth, local_id, cert_id, ca_id,
                              eap_id, proposals_ike, proposals_esp, mode, remote_ts, dns, dpd_delay, always_on,
                              created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))",
        params![
            profile.id.as_str(),
            profile.name,
            profile.enabled as i64,
            profile.gateway,
            profile.server_id,
            profile.auth,
            profile.local_id,
            profile.cert_id.as_str(),
            profile.ca_id.as_str(),
            profile.eap_id,
            profile.proposals_ike,
            profile.proposals_esp,
            profile.mode,
            serde_json::to_string(&profile.remote_ts).map_err(|_| ProfileMigrationError::Failed)?,
            serde_json::to_string(&profile.dns).map_err(|_| ProfileMigrationError::Failed)?,
            profile.dpd_delay,
            profile.always_on as i64,
        ],
    )
    .map(|_| ())
    .map_err(|_| ProfileMigrationError::Failed)
}

fn load_migration_changes(
    conn: &Connection,
    migration_id: &str,
) -> Result<Vec<(String, Profile, bool)>, ProfileMigrationError> {
    let mut stmt = conn
        .prepare(
            "SELECT profile_id, profile_json, created FROM offline_profile_migration_changes
             WHERE migration_id = ? ORDER BY profile_id",
        )
        .map_err(|_| ProfileMigrationError::Failed)?;
    let rows = stmt
        .query_map(params![migration_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })
        .map_err(|_| ProfileMigrationError::Failed)?;
    let mut changes = Vec::new();
    for row in rows {
        let (id, json, created) = row.map_err(|_| ProfileMigrationError::Failed)?;
        let profile: Profile =
            serde_json::from_str(&json).map_err(|_| ProfileMigrationError::Inconsistent)?;
        if profile.id.as_str() != id {
            return Err(ProfileMigrationError::Inconsistent);
        }
        changes.push((id, profile, created));
    }
    Ok(changes)
}

fn profile_in_use(conn: &Connection, profile_id: &str) -> Result<bool, ProfileMigrationError> {
    let links: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM links WHERE profile_id = ?",
            params![profile_id],
            |row| row.get(0),
        )
        .map_err(|_| ProfileMigrationError::Failed)?;
    let states: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM connection_states WHERE profile_id = ?",
            params![profile_id],
            |row| row.get(0),
        )
        .map_err(|_| ProfileMigrationError::Failed)?;
    Ok(links > 0 || states > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateManager;
    use rusqlite::Connection as Sqlite;
    use tempfile::tempdir;

    fn core_fixture(id: &str, gateway: &str) -> Profile {
        let profile = Profile {
            id: ProfileId::new(id.to_string()).unwrap(),
            name: "Fixture VPN".into(),
            enabled: true,
            gateway: gateway.into(),
            server_id: gateway.into(),
            auth: "eap-tls".into(),
            local_id: "user@example.test".into(),
            cert_id: CredentialId::new(format!("sha256:{}", "ab".repeat(32))).unwrap(),
            ca_id: CredentialId::new(format!("sha256:{}", "cd".repeat(32))).unwrap(),
            eap_id: "eap@example.test".into(),
            proposals_ike: "aes256gcm16-prfsha384-ecp384".into(),
            proposals_esp: "aes256gcm16-ecp384".into(),
            mode: "split".into(),
            remote_ts: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into()],
            dns: vec!["10.10.0.1".into()],
            dpd_delay: "45s".into(),
            always_on: true,
        };
        profile.validate().unwrap();
        profile
    }

    async fn state_source() -> (tempfile::TempDir, std::path::PathBuf) {
        let source = tempdir().unwrap();
        let source_manager = StateManager::new(Some(source.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        drop(source_manager);
        let db = source.path().join("state.sqlite3");
        (source, db)
    }

    fn output_state() -> (tempfile::TempDir, std::path::PathBuf) {
        let output = tempdir().unwrap();
        let db = output.path().join("state.sqlite3");
        (output, db)
    }

    async fn raw_count(db: &Path, sql: &str) -> i64 {
        Sqlite::open(db)
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    fn write_canonical(dir: &Path, profile: &Profile) -> std::path::PathBuf {
        let helper = canonical_helper_profile(profile).unwrap();
        let path = paths::profile_conf_in(dir, profile.id.as_str());
        fs::write(&path, helper.render().as_bytes()).unwrap();
        path
    }

    fn copy_profile_files(source: &Path, target: &Path) {
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn typed_profiles_are_preserved_and_visible_after_handoff() {
        let (source, source_db) = state_source().await;
        let (first, first_db) = output_state();
        let corp = core_fixture("corp-vpn", "vpn.example.test");
        let mut second = core_fixture("second-vpn", "second.example.test");
        second.auth = "cert".into();
        second.mode = "full".into();
        second.remote_ts.clear();
        second.dns.clear();
        second.enabled = false;
        second.always_on = false;

        let existing = core_fixture("existing", "existing.example.test");
        let manager = StateManager::new(Some(source.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        manager
            .save_profile(&existing, &crate::OperationId::new())
            .await
            .unwrap();
        drop(manager);
        let events_before = raw_count(&source_db, "SELECT COUNT(*) FROM event_journal").await;
        let ops_before = raw_count(&source_db, "SELECT COUNT(*) FROM operations").await;

        let report = migrate_legacy_profiles(&source_db, &first_db, &[corp.clone(), second.clone()])
            .unwrap();
        assert!(report.migration_id.is_some());
        assert_eq!(report.applied, vec![
            ProfileId::new("corp-vpn".into()).unwrap(),
            ProfileId::new("second-vpn".into()).unwrap(),
        ]);
        assert!(report.unchanged.is_empty());
        assert_eq!(raw_count(&source_db, "SELECT COUNT(*) FROM profiles").await, 1);

        let manager = StateManager::new(Some(first.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        let listed = manager.list_profiles().await.unwrap();
        assert_eq!(listed.len(), 3);
        let migrated = manager.get_profile(&corp.id).await.unwrap();
        assert_eq!(migrated.id, corp.id);
        assert_eq!(migrated.cert_id, corp.cert_id);
        assert_eq!(migrated.ca_id, corp.ca_id);
        assert_eq!(migrated.gateway, "vpn.example.test");
        assert_eq!(migrated.remote_ts, vec!["10.0.0.0/8", "172.16.0.0/12"]);
        let second_saved = manager.get_profile(&second.id).await.unwrap();
        assert_eq!(second_saved.auth, "cert");
        assert_eq!(second_saved.mode, "full");
        assert!(!second_saved.enabled);
        assert_eq!(manager.get_profile(&existing.id).await.unwrap(), existing);
        drop(manager);

        assert_eq!(
            raw_count(&first_db, "SELECT COUNT(*) FROM event_journal").await,
            events_before
        );
        assert_eq!(
            raw_count(&first_db, "SELECT COUNT(*) FROM operations").await,
            ops_before
        );
        assert_eq!(
            raw_count(&first_db, "SELECT COUNT(*) FROM profile_owners").await,
            2
        );

        let (_repeat, repeat_db) = output_state();
        let repeat = migrate_legacy_profiles(&first_db, &repeat_db, &[corp, second]).unwrap();
        assert_eq!(repeat.migration_id, None);
        assert!(repeat.applied.is_empty());
        assert_eq!(repeat.unchanged.len(), 2);
        assert_eq!(
            raw_count(&repeat_db, "SELECT COUNT(*) FROM event_journal").await,
            events_before
        );
        assert_eq!(
            raw_count(&repeat_db, "SELECT COUNT(*) FROM offline_profile_migrations").await,
            1
        );
    }

    #[tokio::test]
    async fn invalid_typed_profile_is_rejected_without_output() {
        let (_source, source_db) = state_source().await;
        let (_output, output_db) = output_state();
        let mut invalid = core_fixture("invalid", "invalid.example.test");
        invalid.gateway = "invalid.example.test\nnot-metadata".into();

        assert_eq!(
            migrate_legacy_profiles(&source_db, &output_db, &[invalid]),
            Err(ProfileMigrationError::Unsupported("invalid".into()))
        );
        assert!(!output_db.exists());
        assert_eq!(raw_count(&source_db, "SELECT COUNT(*) FROM profiles").await, 0);
        assert_eq!(
            raw_count(&source_db, "SELECT COUNT(*) FROM sqlite_master WHERE name = 'profile_owners'").await,
            0
        );
    }

    #[tokio::test]
    async fn conflicting_existing_profile_is_explicit_and_unchanged() {
        let (source, source_db) = state_source().await;
        let (_output, output_db) = output_state();
        let existing = core_fixture("corp-vpn", "daemon.example.test");
        let candidate = core_fixture("corp-vpn", "vpn.example.test");
        let manager = StateManager::new(Some(source.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        manager
            .save_profile(&existing, &crate::OperationId::new())
            .await
            .unwrap();
        drop(manager);
        let events = raw_count(&source_db, "SELECT COUNT(*) FROM event_journal").await;

        assert_eq!(
            migrate_legacy_profiles(&source_db, &output_db, &[candidate]),
            Err(ProfileMigrationError::Conflict(existing.id.clone()))
        );
        let manager = StateManager::new(Some(source.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        assert_eq!(manager.get_profile(&existing.id).await.unwrap(), existing);
        assert_eq!(raw_count(&source_db, "SELECT COUNT(*) FROM event_journal").await, events);
    }

    #[tokio::test]
    async fn mixed_catalog_is_incremental_and_rollback_preserves_history_and_grants() {
        let (source, source_db) = state_source().await;
        let existing = core_fixture("existing", "existing.example.test");
        let manager = StateManager::new(Some(source.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        manager
            .save_profile(&existing, &crate::OperationId::new())
            .await
            .unwrap();
        drop(manager);
        let db_conn = Sqlite::open(&source_db).unwrap();
        db_conn
            .execute_batch(
                "INSERT INTO credentials (id, kind, subject, issuer, serial, not_before, not_after)
                 VALUES ('sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
                         'x509', 'CN=fixture', 'CN=ca', '1', '2024-01-01', '2030-01-01');
                 INSERT INTO trust_anchors (credential_id)
                 VALUES ('sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee');
                 INSERT INTO links (name, link_type, state, profile_id)
                 VALUES ('tun0', 'vpn-profile', 'Disconnected', 'existing');",
            )
            .unwrap();
        drop(db_conn);
        let events = raw_count(&source_db, "SELECT COUNT(*) FROM event_journal").await;
        let ops = raw_count(&source_db, "SELECT COUNT(*) FROM operations").await;

        let alpha = core_fixture("alpha", "alpha.example.test");
        let (_first, first_db) = output_state();
        let first = migrate_legacy_profiles(&source_db, &first_db, &[alpha.clone()]).unwrap();
        let first_id = first.migration_id.clone().unwrap();
        assert_eq!(first.applied, vec![alpha.id.clone()]);

        let beta = core_fixture("beta", "beta.example.test");
        let (_second, second_db) = output_state();
        let second = migrate_legacy_profiles(&first_db, &second_db, &[alpha.clone(), beta.clone()])
            .unwrap();
        let second_id = second.migration_id.clone().unwrap();
        assert_eq!(second.applied, vec![beta.id.clone()]);
        assert_eq!(second.unchanged, vec![alpha.id.clone()]);

        let conn = Sqlite::open(&second_db).unwrap();
        conn.execute(
            "DELETE FROM trust_anchors WHERE credential_id = 'sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'",
            [],
        )
        .unwrap();
        drop(conn);

        let (_rolled_back, rolled_back_db) = output_state();
        let rollback = rollback_profile_migration(&second_db, &rolled_back_db, &second_id).unwrap();
        assert_eq!(rollback.rolled_back, vec![beta.id.clone()]);
        assert!(!rollback.already_rolled_back);
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM profiles WHERE id IN ('alpha','existing')").await,
            2
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM profiles WHERE id = 'beta'").await,
            0
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'alpha'").await,
            1
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'beta'").await,
            0
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM offline_profile_migrations WHERE status = 'applied'").await,
            1
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM offline_profile_migration_changes").await,
            2
        );
        assert_eq!(raw_count(&rolled_back_db, "SELECT COUNT(*) FROM trust_anchors").await, 0);
        assert_eq!(raw_count(&source_db, "SELECT COUNT(*) FROM trust_anchors").await, 1);
        assert_eq!(raw_count(&rolled_back_db, "SELECT COUNT(*) FROM event_journal").await, events);
        assert_eq!(raw_count(&rolled_back_db, "SELECT COUNT(*) FROM operations").await, ops);
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM links WHERE name = 'tun0' AND profile_id = 'existing'").await,
            1
        );

        let (_repeated, repeated_db) = output_state();
        let repeated = rollback_profile_migration(&rolled_back_db, &repeated_db, &second_id).unwrap();
        assert!(repeated.already_rolled_back);
        assert!(repeated.rolled_back.is_empty());

        let (_first_rollback, first_rollback_db) = output_state();
        let rollback_first =
            rollback_profile_migration(&repeated_db, &first_rollback_db, &first_id).unwrap();
        assert_eq!(rollback_first.rolled_back, vec![alpha.id]);
        assert_eq!(raw_count(&first_rollback_db, "SELECT COUNT(*) FROM profiles").await, 1);
        assert_eq!(
            raw_count(&first_rollback_db, "SELECT COUNT(*) FROM offline_profile_migration_changes").await,
            2
        );
        assert_eq!(raw_count(&first_rollback_db, "SELECT COUNT(*) FROM event_journal").await, events);
        assert_eq!(raw_count(&first_rollback_db, "SELECT COUNT(*) FROM operations").await, ops);
    }

    #[tokio::test]
    async fn interrupted_migration_rolls_back_all_new_rows() {
        let (_source, source_db) = state_source().await;
        let alpha = core_fixture("alpha", "alpha.example.test");
        let beta = core_fixture("beta", "beta.example.test");
        let (_first, first_db) = output_state();
        let first = migrate_legacy_profiles(&source_db, &first_db, &[alpha.clone()]).unwrap();
        assert!(first.migration_id.is_some());

        {
            let conn = Sqlite::open(&first_db).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER reject_beta BEFORE INSERT ON profiles
                 WHEN NEW.id = 'beta' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
            )
            .unwrap();
        }
        let (_failed, failed_db) = output_state();
        assert_eq!(
            migrate_legacy_profiles(&first_db, &failed_db, &[alpha.clone(), beta.clone()]),
            Err(ProfileMigrationError::Failed)
        );
        assert_eq!(
            raw_count(&failed_db, "SELECT COUNT(*) FROM profiles WHERE id = 'beta'").await,
            0
        );
        assert_eq!(
            raw_count(&failed_db, "SELECT COUNT(*) FROM profiles WHERE id = 'alpha'").await,
            1
        );
        assert_eq!(
            raw_count(&failed_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'beta'").await,
            0
        );
        assert_eq!(
            raw_count(&failed_db, "SELECT COUNT(*) FROM offline_profile_migrations").await,
            1
        );
        assert_eq!(
            raw_count(&failed_db, "SELECT COUNT(*) FROM offline_profile_migration_changes").await,
            1
        );
        {
            let conn = Sqlite::open(&failed_db).unwrap();
            conn.execute("DROP TRIGGER reject_beta", []).unwrap();
        }
        let (_retry, retry_db) = output_state();
        let retry = migrate_legacy_profiles(&failed_db, &retry_db, &[alpha, beta]).unwrap();
        assert_eq!(retry.applied, vec![ProfileId::new("beta".into()).unwrap()]);
        assert_eq!(retry.unchanged, vec![ProfileId::new("alpha".into()).unwrap()]);
    }

    #[tokio::test]
    async fn rollback_refuses_modified_or_referenced_profiles_without_changes() {
        let (_source, source_db) = state_source().await;
        let alpha = core_fixture("alpha", "alpha.example.test");
        let (_migrated, migrated_db) = output_state();
        let migration = migrate_legacy_profiles(&source_db, &migrated_db, &[alpha]).unwrap();
        let migration_id = migration.migration_id.unwrap();

        let conn = Sqlite::open(&migrated_db).unwrap();
        conn.execute(
            "UPDATE profiles SET gateway = 'changed.example.test' WHERE id = 'alpha'",
            [],
        )
        .unwrap();
        drop(conn);
        let (_modified, modified_db) = output_state();
        assert_eq!(
            rollback_profile_migration(&migrated_db, &modified_db, &migration_id),
            Err(ProfileMigrationError::Conflict(
                ProfileId::new("alpha".into()).unwrap()
            ))
        );
        assert_eq!(
            raw_count(&modified_db, "SELECT COUNT(*) FROM profiles WHERE id = 'alpha' AND gateway = 'changed.example.test'").await,
            1
        );
        assert_eq!(
            raw_count(&modified_db, "SELECT COUNT(*) FROM offline_profile_migrations WHERE status = 'applied'").await,
            1
        );

        let conn = Sqlite::open(&migrated_db).unwrap();
        conn.execute(
            "UPDATE profiles SET gateway = 'alpha.example.test' WHERE id = 'alpha'",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO links (name, link_type, state, profile_id)
             VALUES ('tun0', 'vpn-profile', 'Disconnected', 'alpha')",
            [],
        )
        .unwrap();
        drop(conn);
        let (_referenced, referenced_db) = output_state();
        assert_eq!(
            rollback_profile_migration(&migrated_db, &referenced_db, &migration_id),
            Err(ProfileMigrationError::Conflict(
                ProfileId::new("alpha".into()).unwrap()
            ))
        );
        assert_eq!(
            raw_count(&referenced_db, "SELECT COUNT(*) FROM profiles WHERE id = 'alpha'").await,
            1
        );
        assert_eq!(
            raw_count(&referenced_db, "SELECT COUNT(*) FROM links WHERE name = 'tun0' AND profile_id = 'alpha'").await,
            1
        );
        assert_eq!(
            raw_count(&referenced_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'alpha'").await,
            1
        );
    }

    #[tokio::test]
    async fn rollback_refuses_deleted_and_recreated_identical_profile() {
        let (_source, source_db) = state_source().await;
        let alpha = core_fixture("alpha", "alpha.example.test");
        let (migrated, migrated_db) = output_state();
        let migration = migrate_legacy_profiles(&source_db, &migrated_db, &[alpha]).unwrap();
        let migration_id = migration.migration_id.unwrap();
        let id = ProfileId::new("alpha".into()).unwrap();

        let manager = StateManager::new(Some(migrated.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        let recreated = manager.get_profile(&id).await.unwrap();
        manager
            .delete_profile(&id, &crate::OperationId::new())
            .await
            .unwrap();
        manager
            .save_profile(&recreated, &crate::OperationId::new())
            .await
            .unwrap();
        drop(manager);
        let events = raw_count(&migrated_db, "SELECT COUNT(*) FROM event_journal").await;
        let operations = raw_count(&migrated_db, "SELECT COUNT(*) FROM operations").await;

        let (_rolled_back, rolled_back_db) = output_state();
        assert_eq!(
            rollback_profile_migration(&migrated_db, &rolled_back_db, &migration_id),
            Err(ProfileMigrationError::Conflict(id))
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM profiles WHERE id = 'alpha'").await,
            1
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'alpha'").await,
            0
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM event_journal").await,
            events
        );
        assert_eq!(
            raw_count(&rolled_back_db, "SELECT COUNT(*) FROM operations").await,
            operations
        );
    }

    #[tokio::test]
    async fn identical_existing_profile_is_unchanged_with_single_owner() {
        let (source, source_db) = state_source().await;
        let existing = core_fixture("corp-vpn", "vpn.example.test");
        let manager = StateManager::new(Some(source.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        manager
            .save_profile(&existing, &crate::OperationId::new())
            .await
            .unwrap();
        drop(manager);

        let (_first, first_db) = output_state();
        let report = migrate_legacy_profiles(&source_db, &first_db, &[existing.clone()]).unwrap();
        assert!(report.migration_id.is_some());
        assert!(report.applied.is_empty());
        assert_eq!(report.unchanged, vec![existing.id.clone()]);
        assert_eq!(
            raw_count(&first_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'corp-vpn'").await,
            1
        );

        let (_repeat, repeat_db) = output_state();
        let repeat = migrate_legacy_profiles(&first_db, &repeat_db, &[existing.clone()]).unwrap();
        assert_eq!(repeat.migration_id, None);
        assert!(repeat.applied.is_empty());
        assert_eq!(repeat.unchanged, vec![existing.id.clone()]);
        assert_eq!(
            raw_count(&repeat_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'corp-vpn'").await,
            1
        );

        let migration_id = report.migration_id.unwrap();
        let (rollback_dir, rollback_db) = output_state();
        let rollback =
            rollback_profile_migration(&repeat_db, &rollback_db, &migration_id).unwrap();
        assert!(rollback.rolled_back.is_empty());
        assert!(!rollback.already_rolled_back);
        assert_eq!(
            raw_count(&rollback_db, "SELECT COUNT(*) FROM profile_owners WHERE profile_id = 'corp-vpn'").await,
            0
        );
        let manager = StateManager::new(Some(rollback_dir.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        assert_eq!(manager.get_profile(&existing.id).await.unwrap(), existing);
    }

    #[tokio::test]
    async fn migration_does_not_write_through_source_alias() {
        let (_source, source_db) = state_source().await;
        let alias = source_db.parent().unwrap().join("source-alias.sqlite3");
        fs::hard_link(&source_db, &alias).unwrap();
        let alpha = core_fixture("alpha", "alpha.example.test");
        let (_output, output_db) = output_state();

        migrate_legacy_profiles(&alias, &output_db, &[alpha]).unwrap();

        assert_eq!(raw_count(&source_db, "SELECT COUNT(*) FROM profiles").await, 0);
        assert_eq!(raw_count(&alias, "SELECT COUNT(*) FROM profiles").await, 0);
        assert_eq!(raw_count(&output_db, "SELECT COUNT(*) FROM profiles").await, 1);
    }

    #[tokio::test]
    async fn missing_source_fails_without_output() {
        let missing_root = tempdir().unwrap();
        let missing = missing_root.path().join("state.sqlite3");
        let (_output, output_db) = output_state();

        assert_eq!(
            migrate_legacy_profiles(&missing, &output_db, &[]),
            Err(ProfileMigrationError::NotFound)
        );
        assert!(!output_db.exists());
    }

    #[tokio::test]
    async fn copied_profile_inventory_verifies_canonical_files_and_ignores_sidecars() {
        use std::os::unix::fs::PermissionsExt;

        let (source, source_db) = state_source().await;
        let existing = core_fixture("existing", "existing.example.test");
        let manager = StateManager::new(Some(source.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        manager
            .save_profile(&existing, &crate::OperationId::new())
            .await
            .unwrap();
        drop(manager);
        let events = raw_count(&source_db, "SELECT COUNT(*) FROM event_journal").await;

        let origin = tempdir().unwrap();
        let copied = tempdir().unwrap();
        let corp = core_fixture("corp-vpn", "vpn.example.test");
        let mut second = core_fixture("second-vpn", "second.example.test");
        second.auth = "cert".into();
        second.mode = "full".into();
        second.remote_ts.clear();
        second.dns.clear();
        second.enabled = false;
        second.always_on = false;
        write_canonical(origin.path(), &corp);
        write_canonical(origin.path(), &second);
        fs::write(
            origin.path().join("niti-corp-vpn.secrets.conf"),
            "fixture-secret-marker",
        )
        .unwrap();
        fs::write(
            origin.path().join("admin-swancfg.conf"),
            "fixture-admin-config-marker",
        )
        .unwrap();
        copy_profile_files(origin.path(), copied.path());
        let sidecar = copied.path().join("niti-corp-vpn.secrets.conf");
        let admin = copied.path().join("admin-swancfg.conf");
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&admin, fs::Permissions::from_mode(0o000)).unwrap();

        let (first, first_db) = output_state();
        let report = migrate_legacy_profiles_from_copy(
            &source_db,
            &first_db,
            copied.path(),
            &[corp.clone(), second.clone()],
        )
        .unwrap();
        assert!(report.migration_id.is_some());
        assert_eq!(report.applied, vec![corp.id.clone(), second.id.clone()]);
        assert!(report.unchanged.is_empty());
        assert_eq!(raw_count(&first_db, "SELECT COUNT(*) FROM profiles").await, 3);
        assert_eq!(
            raw_count(&first_db, "SELECT COUNT(*) FROM event_journal").await,
            events
        );
        let manager = StateManager::new(Some(first.path().to_str().unwrap().to_string()))
            .await
            .unwrap();
        let migrated = manager.get_profile(&corp.id).await.unwrap();
        assert_eq!(migrated, corp);
        assert_eq!(manager.get_profile(&second.id).await.unwrap(), second);
        assert_eq!(manager.get_profile(&existing.id).await.unwrap(), existing);
        drop(manager);
        let db_bytes = fs::read(&first_db).unwrap();
        assert!(!String::from_utf8_lossy(&db_bytes).contains("fixture-secret-marker"));
        assert!(!String::from_utf8_lossy(&db_bytes).contains("fixture-admin-config-marker"));

        let (_repeat, repeat_db) = output_state();
        let repeat = migrate_legacy_profiles_from_copy(
            &first_db,
            &repeat_db,
            copied.path(),
            &[corp, second],
        )
        .unwrap();
        assert_eq!(repeat.migration_id, None);
        assert!(repeat.applied.is_empty());
        assert_eq!(repeat.unchanged.len(), 2);

        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&admin, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&sidecar).unwrap(), b"fixture-secret-marker");
        assert_eq!(fs::read(&admin).unwrap(), b"fixture-admin-config-marker");
    }

    #[tokio::test]
    async fn helper_reserved_ids_are_rejected_without_output_or_reads() {
        use std::os::unix::fs::PermissionsExt;

        let (_source, source_db) = state_source().await;
        let (_output, output_db) = output_state();
        let reserved = core_fixture("corp.secrets", "corp.example.test");
        assert_eq!(
            migrate_legacy_profiles(&source_db, &output_db, &[reserved.clone()]),
            Err(ProfileMigrationError::Unsupported("corp.secrets".into()))
        );
        assert!(!output_db.exists());

        let copied = tempdir().unwrap();
        let sidecar = copied.path().join("niti-corp.secrets.conf");
        fs::write(&sidecar, "fixture-secret-marker").unwrap();
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(
            migrate_legacy_profiles_from_copy(&source_db, &output_db, copied.path(), &[reserved]),
            Err(ProfileMigrationError::Unsupported("corp.secrets".into()))
        );
        assert!(!output_db.exists());
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&sidecar).unwrap(), b"fixture-secret-marker");
    }

    #[tokio::test]
    async fn copied_profile_inventory_rejects_unsafe_and_missing_inputs() {
        use std::os::unix::fs::PermissionsExt;

        let (_source, source_db) = state_source().await;
        let (_output, output_db) = output_state();
        let alpha = core_fixture("alpha", "alpha.example.test");

        let origin = tempdir().unwrap();
        write_canonical(origin.path(), &alpha);
        let canonical = paths::profile_conf_in(origin.path(), alpha.id.as_str());

        let hardlinked = tempdir().unwrap();
        fs::hard_link(&canonical, hardlinked.path().join("niti-alpha.conf")).unwrap();
        assert_eq!(
            verify_copied_profile_inventory(hardlinked.path(), &[alpha.clone()]),
            Err(ProfileMigrationError::Unsupported("niti-alpha.conf".into()))
        );

        let linked = tempdir().unwrap();
        std::os::unix::fs::symlink(&canonical, linked.path().join("niti-alpha.conf")).unwrap();
        assert_eq!(
            verify_copied_profile_inventory(linked.path(), &[alpha.clone()]),
            Err(ProfileMigrationError::Unsupported("niti-alpha.conf".into()))
        );
        let linked_dir = tempdir().unwrap();
        let linked_target = tempdir().unwrap();
        std::os::unix::fs::symlink(linked_target.path(), linked_dir.path().join("profile-dir"))
            .unwrap();
        assert_eq!(
            verify_copied_profile_inventory(&linked_dir.path().join("profile-dir"), &[alpha.clone()]),
            Err(ProfileMigrationError::Unsupported("profile directory".into()))
        );

        let altered = tempdir().unwrap();
        write_canonical(altered.path(), &alpha);
        let path = paths::profile_conf_in(altered.path(), alpha.id.as_str());
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] = b' ';
        assert_eq!(bytes.len(), fs::metadata(&path).unwrap().len() as usize);
        fs::write(&path, bytes).unwrap();
        assert_eq!(
            verify_copied_profile_inventory(altered.path(), &[alpha.clone()]),
            Err(ProfileMigrationError::Unsupported("niti-alpha.conf".into()))
        );

        let short = tempdir().unwrap();
        fs::write(short.path().join("niti-alpha.conf"), "short").unwrap();
        assert_eq!(
            verify_copied_profile_inventory(short.path(), &[alpha.clone()]),
            Err(ProfileMigrationError::Unsupported("niti-alpha.conf".into()))
        );

        let unexpected = tempdir().unwrap();
        write_canonical(unexpected.path(), &alpha);
        fs::write(unexpected.path().join("niti-foreign.conf"), "fixture-admin-config-marker")
            .unwrap();
        assert_eq!(
            verify_copied_profile_inventory(unexpected.path(), &[alpha.clone()]),
            Err(ProfileMigrationError::Unsupported("niti-foreign.conf".into()))
        );

        let missing_file = tempdir().unwrap();
        assert_eq!(
            verify_copied_profile_inventory(missing_file.path(), &[alpha.clone()]),
            Err(ProfileMigrationError::NotFound)
        );
        let missing_dir = tempdir().unwrap().path().join("missing");
        assert_eq!(
            verify_copied_profile_inventory(&missing_dir, &[alpha.clone()]),
            Err(ProfileMigrationError::NotFound)
        );
        assert!(!output_db.exists());

        let admin = origin.path().join("admin-swancfg.conf");
        fs::write(&admin, "fixture-admin-config-marker").unwrap();
        let copied = tempdir().unwrap();
        copy_profile_files(origin.path(), copied.path());
        fs::set_permissions(
            &copied.path().join("admin-swancfg.conf"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let report = migrate_legacy_profiles_from_copy(
            &source_db,
            &output_db,
            copied.path(),
            &[alpha.clone()],
        )
        .unwrap();
        assert!(report.migration_id.is_some());
        assert_eq!(report.applied, vec![alpha.id]);
        assert_eq!(raw_count(&output_db, "SELECT COUNT(*) FROM profiles").await, 1);
        fs::set_permissions(
            &copied.path().join("admin-swancfg.conf"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(
            fs::read(copied.path().join("admin-swancfg.conf")).unwrap(),
            b"fixture-admin-config-marker"
        );
    }

    #[tokio::test]
    async fn hardlinked_sidecar_is_not_read_or_imported() {
        use std::os::unix::fs::PermissionsExt;

        let legacy = tempdir().unwrap();
        let sidecar = legacy.path().join("niti-corp-vpn.secrets.conf");
        fs::write(&sidecar, "fixture-secret-marker").unwrap();
        fs::hard_link(&sidecar, legacy.path().join("niti-corp-vpn.conf")).unwrap();
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o000)).unwrap();

        let (_source, source_db) = state_source().await;
        let (_output, output_db) = output_state();
        let typed = core_fixture("corp-vpn", "vpn.example.test");
        assert_eq!(
            migrate_legacy_profiles_from_copy(&source_db, &output_db, legacy.path(), &[typed]),
            Err(ProfileMigrationError::Unsupported("niti-corp-vpn.conf".into()))
        );
        assert!(!output_db.exists());
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&sidecar).unwrap(), b"fixture-secret-marker");
    }
}