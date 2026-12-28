//! Schema migration keyed on `PRAGMA user_version`, plus WAL setup.

use rusqlite::Connection;
use std::path::Path;

/// Full normalized schema (raw 04 section 4 DDL), idempotent with IF NOT EXISTS.
pub const SCHEMA_SQL: &str = include_str!("schema.sql");

/// Latest schema version.
pub const CURRENT_VERSION: i32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database schema version {found} is newer than supported {supported}")]
    NewerSchema { found: i32, supported: i32 },
}

/// Open (or create) a catalog file and migrate it to the current schema.
pub fn open(path: impl AsRef<Path>) -> Result<Connection, StoreError> {
    let conn = Connection::open(path)?;
    migrate(&conn)?;
    Ok(conn)
}

/// Open an in-memory catalog and migrate it to the current schema.
pub fn open_in_memory() -> Result<Connection, StoreError> {
    let conn = Connection::open_in_memory()?;
    migrate(&conn)?;
    Ok(conn)
}

/// Enable WAL and apply pending migrations from `PRAGMA user_version`.
///
/// Idempotent: a database already at [`CURRENT_VERSION`] is left untouched.
/// A database newer than [`CURRENT_VERSION`] is rejected.
pub fn migrate(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;",
    )?;
    let mut version: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > CURRENT_VERSION {
        return Err(StoreError::NewerSchema {
            found: version,
            supported: CURRENT_VERSION,
        });
    }
    while version < CURRENT_VERSION {
        match version {
            0 => {
                conn.execute_batch(SCHEMA_SQL)?;
            }
            other => {
                return Err(StoreError::NewerSchema {
                    found: other,
                    supported: CURRENT_VERSION,
                });
            }
        }
        version += 1;
        conn.pragma_update(None, "user_version", version)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{quarantine, NewQuarantine};
    use rusqlite::{params, Connection};

    #[test]
    fn migrates_from_v0_to_current_and_is_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        let v0: i32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v0, 0);
        migrate(&conn).unwrap();
        let v1: i32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v1, CURRENT_VERSION);
        // Second migration is a no-op.
        migrate(&conn).unwrap();
        let v2: i32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v2, CURRENT_VERSION);
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='cve'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn wal_enabled_on_file_database() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open(dir.path().join("catalog.db")).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
    }

    #[test]
    fn unique_cve_constraint() {
        let conn = open_in_memory().unwrap();
        let insert = "INSERT INTO cve (cve_id, content_hash, updated_at)
                      VALUES (?1, 'h', '2026-12-20T00:00:00Z')";
        conn.execute(insert, params!["CVE-2024-0001"]).unwrap();
        let err = conn.execute(insert, params!["CVE-2024-0001"]);
        assert!(err.is_err());
    }

    #[test]
    fn rejected_input_lands_in_quarantine() {
        let conn = open_in_memory().unwrap();
        // Invalid CVE id violates the CHECK constraint.
        let bad = conn.execute(
            "INSERT INTO cve (cve_id, content_hash, updated_at)
             VALUES ('NOT-A-CVE', 'h', '2026-12-20T00:00:00Z')",
            [],
        );
        assert!(bad.is_err());
        let q_id = quarantine(
            &conn,
            &NewQuarantine {
                run_id: None,
                source_id: Some("nvd"),
                source_key: Some("NOT-A-CVE"),
                reason: "invalid cve_id",
                detail: Some("failed CHECK cve_id GLOB"),
                sha256: Some("00"),
            },
        )
        .unwrap();
        assert_eq!(q_id, 1);
        let (source_id, reason): (String, String) = conn
            .query_row(
                "SELECT source_id, reason FROM quarantine WHERE q_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(source_id, "nvd");
        assert_eq!(reason, "invalid cve_id");
        let count: i64 = conn
            .query_row("SELECT count(*) FROM quarantine", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn fts_sync_insert_update_delete() {
        let conn = open_in_memory().unwrap();
        let search = |term: &str| -> Vec<String> {
            let mut stmt = conn
                .prepare("SELECT s.cve_id FROM cve_fts JOIN cve_search s ON s.rowid = cve_fts.rowid WHERE cve_fts MATCH ?1 ORDER BY s.cve_id")
                .unwrap();
            let rows = stmt
                .query_map(params![term], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            rows
        };

        conn.execute(
            "INSERT INTO cve_search (cve_id, description, products, cwe_text, refs)
             VALUES ('CVE-2024-0001', 'heap buffer overflow', 'nginx', 'CWE-787', 'https://example.test/a')",
            [],
        )
        .unwrap();
        assert_eq!(search("overflow"), vec!["CVE-2024-0001"]);
        assert!(search("log4j").is_empty());

        conn.execute(
            "UPDATE cve_search SET description = 'log4j jndi lookup' WHERE cve_id = 'CVE-2024-0001'",
            [],
        )
        .unwrap();
        assert!(search("overflow").is_empty());
        assert_eq!(search("log4j"), vec!["CVE-2024-0001"]);

        conn.execute("DELETE FROM cve_search WHERE cve_id = 'CVE-2024-0001'", [])
            .unwrap();
        assert!(search("log4j").is_empty());
    }

    #[test]
    fn exploit_table_stores_metadata_only() {
        let conn = open_in_memory().unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(exploit)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        for forbidden in ["payload", "body", "content", "script"] {
            assert!(
                !cols.iter().any(|c| c == forbidden),
                "unexpected column {forbidden}"
            );
        }
        for required in [
            "kind",
            "external_id",
            "url",
            "title",
            "platform",
            "verified",
        ] {
            assert!(
                cols.iter().any(|c| c == required),
                "missing column {required}"
            );
        }
    }

    #[test]
    fn epss_history_has_as_of_and_model_version() {
        let conn = open_in_memory().unwrap();
        conn.execute(
            "INSERT INTO epss_history (cve_id, as_of, epss, percentile, model_version)
             VALUES ('CVE-2024-0001', '2026-12-20', 0.42, 0.9, 'v2026.06.15')",
            [],
        )
        .unwrap();
        let (date, model): (String, String) = conn
            .query_row(
                "SELECT as_of, model_version FROM epss_history WHERE cve_id = 'CVE-2024-0001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(date, "2026-12-20");
        assert_eq!(model, "v2026.06.15");
    }
}
