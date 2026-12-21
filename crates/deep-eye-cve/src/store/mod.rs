//! SQLite store: schema, PRAGMA user_version migrations, quarantine.

pub mod migrate;

pub use migrate::{migrate, open, open_in_memory, StoreError, CURRENT_VERSION, SCHEMA_SQL};

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

/// SHA-256 hex digest of canonical record bytes (provenance / content hash).
pub fn content_hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Input that failed validation; recorded in `quarantine`, never dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewQuarantine<'a> {
    pub run_id: Option<i64>,
    pub source_id: Option<&'a str>,
    pub source_key: Option<&'a str>,
    pub reason: &'a str,
    pub detail: Option<&'a str>,
    pub sha256: Option<&'a str>,
}

/// Insert a rejected record into `quarantine`; returns the new `q_id`.
pub fn quarantine(conn: &Connection, rec: &NewQuarantine<'_>) -> Result<i64, StoreError> {
    conn.execute(
        "INSERT INTO quarantine
           (run_id, source_id, source_key, reason, detail, sha256, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, datetime('now'))",
        params![
            rec.run_id,
            rec.source_id,
            rec.source_key,
            rec.reason,
            rec.detail,
            rec.sha256
        ],
    )?;
    Ok(conn.last_insert_rowid())
}
