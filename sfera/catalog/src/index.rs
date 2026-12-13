use crate::{valid_id, Error};
use rusqlite::{ffi, params, Connection, OpenFlags, TransactionBehavior};
use std::path::Path;
use std::time::Duration;

use Error::{Failed, StorageUnavailable};

// v1 compares sqlite_master.sql byte for byte, including whitespace.
const SCHEMA: &str = concat!(
    "CREATE TABLE certificates (",
    "id TEXT PRIMARY KEY NOT NULL",
    " CHECK (length(id) = 71",
    " AND substr(id, 1, 7) = 'sha256:'",
    " AND substr(id, 8) NOT GLOB '*[^0-9a-f]*')",
    ") WITHOUT ROWID"
);

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(code, _) = error {
            match code.extended_code & 0xff {
                ffi::SQLITE_CANTOPEN
                | ffi::SQLITE_NOTADB
                | ffi::SQLITE_CORRUPT
                | ffi::SQLITE_PERM
                | ffi::SQLITE_AUTH
                | ffi::SQLITE_BUSY
                | ffi::SQLITE_LOCKED
                | ffi::SQLITE_READONLY
                | ffi::SQLITE_FULL
                | ffi::SQLITE_IOERR => return StorageUnavailable,
                _ => {}
            }
        }
        Failed
    }
}

pub(super) struct Index(Connection);

impl Index {
    pub(super) fn open(path: &Path) -> Result<Self, Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(path, flags)?;
        db.busy_timeout(Duration::ZERO)?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            1 => verify_schema(&db)?,
            0 => {
                let count: i64 =
                    db.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))?;
                if count != 0 {
                    return Err(StorageUnavailable);
                }
            }
            _ => return Err(StorageUnavailable),
        }

        // Do not change persistent journal settings on an unrecognized database.
        db.execute_batch("PRAGMA synchronous = EXTRA")?;
        db.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))
            .map_err(|_| StorageUnavailable)?;
        let synchronous: i64 = db.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
        let journal: String = db.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if synchronous != 3 || journal != "delete" {
            return Err(StorageUnavailable);
        }
        if version == 0 {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(SCHEMA)?;
            tx.execute_batch("PRAGMA user_version = 1")?;
            tx.commit()?;
            verify_schema(&db)?;
        }
        Ok(Self(db))
    }

    pub(super) fn contains(&self, id: &str) -> Result<bool, Error> {
        let mut statement = self.0.prepare("SELECT 1 FROM certificates WHERE id = ?1")?;
        Ok(statement.exists([id])?)
    }

    pub(super) fn list(&self, after: &str, limit: u32) -> Result<Vec<String>, Error> {
        let mut statement = self
            .0
            .prepare("SELECT id FROM certificates WHERE id > ?1 ORDER BY id ASC LIMIT ?2")?;
        let mut rows = statement.query(params![after, limit])?;
        let mut page = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if !valid_id(id.as_bytes()) {
                return Err(Failed);
            }
            page.push(id);
        }
        Ok(page)
    }

    pub(super) fn insert(&mut self, id: &str) -> Result<(), Error> {
        self.change("INSERT INTO certificates (id) VALUES (?1)", id)
    }

    pub(super) fn delete(&mut self, id: &str) -> Result<(), Error> {
        self.change("DELETE FROM certificates WHERE id = ?1", id)
    }

    fn change(&mut self, sql: &str, id: &str) -> Result<(), Error> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(sql, [id])? != 1 {
            return Err(Failed);
        }
        tx.commit()?;
        Ok(())
    }
}

fn verify_schema(db: &Connection) -> Result<(), Error> {
    let mut statement = db.prepare("SELECT type, name, sql FROM sqlite_master")?;
    let mut rows = statement.query([])?;
    let row = rows
        .next()
        .map_err(|_| StorageUnavailable)?
        .ok_or(StorageUnavailable)?;
    for (column, expected) in ["table", "certificates", SCHEMA].iter().enumerate() {
        let value = row.get_ref(column).map_err(|_| StorageUnavailable)?;
        if value != rusqlite::types::ValueRef::Text(expected.as_bytes()) {
            return Err(StorageUnavailable);
        }
    }
    if rows.next().map_err(|_| StorageUnavailable)?.is_some() {
        return Err(StorageUnavailable);
    }
    Ok(())
}
