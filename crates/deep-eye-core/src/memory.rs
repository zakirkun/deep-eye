//! Agent memory: short-term session store + persistent SQLite store with a single trait.

use crate::timeutil::Timestamp;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("memory serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("memory error: {0}")]
    Other(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub severity: String,
    pub kind: String,
    pub url: String,
    #[serde(default)]
    pub parameter: Option<String>,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub created_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskState {
    pub session_id: String,
    pub goal: String,
    pub status: String,
    pub step: u32,
    pub plan: Vec<String>,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MemoryRecord {
    Observation {
        session_id: String,
        note: String,
    },
    Summary {
        session_id: String,
        goal: String,
        text: String,
    },
    ToolResult {
        session_id: String,
        tool: String,
        summary: String,
    },
}

/// Clear interface for session and persistent memory.
pub trait MemoryStore: Send + Sync {
    fn save_task(&self, task: &TaskState) -> Result<(), MemoryError>;
    fn load_task(&self, session_id: &str) -> Result<Option<TaskState>, MemoryError>;
    fn add_finding(&self, session_id: &str, finding: &Finding) -> Result<(), MemoryError>;
    fn list_findings(&self, session_id: &str) -> Result<Vec<Finding>, MemoryError>;
    fn append_observation(&self, session_id: &str, note: &str) -> Result<(), MemoryError>;
    fn list_observations(&self, session_id: &str) -> Result<Vec<String>, MemoryError>;
    fn save_summary(&self, session_id: &str, goal: &str, text: &str) -> Result<(), MemoryError>;
    fn load_summary(&self, session_id: &str) -> Result<Option<String>, MemoryError>;
    fn list_sessions(&self) -> Result<Vec<String>, MemoryError>;
}

/// In-memory store; good for tests and ephemeral sessions.
#[derive(Default)]
pub struct InMemoryStore {
    tasks: Mutex<std::collections::HashMap<String, TaskState>>,
    findings: Mutex<std::collections::HashMap<String, Vec<Finding>>>,
    observations: Mutex<std::collections::HashMap<String, Vec<String>>>,
    summaries: Mutex<std::collections::HashMap<String, String>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl MemoryStore for InMemoryStore {
    fn save_task(&self, task: &TaskState) -> Result<(), MemoryError> {
        self.tasks
            .lock()
            .unwrap()
            .insert(task.session_id.clone(), task.clone());
        Ok(())
    }

    fn load_task(&self, session_id: &str) -> Result<Option<TaskState>, MemoryError> {
        Ok(self.tasks.lock().unwrap().get(session_id).cloned())
    }

    fn add_finding(&self, session_id: &str, finding: &Finding) -> Result<(), MemoryError> {
        let mut map = self.findings.lock().unwrap();
        let list = map.entry(session_id.to_string()).or_default();
        if let Some(existing) = list.iter_mut().find(|f| f.id == finding.id) {
            *existing = finding.clone();
        } else {
            list.push(finding.clone());
        }
        Ok(())
    }

    fn list_findings(&self, session_id: &str) -> Result<Vec<Finding>, MemoryError> {
        Ok(self
            .findings
            .lock()
            .unwrap()
            .get(session_id)
            .cloned()
            .unwrap_or_default())
    }

    fn append_observation(&self, session_id: &str, note: &str) -> Result<(), MemoryError> {
        self.observations
            .lock()
            .unwrap()
            .entry(session_id.to_string())
            .or_default()
            .push(note.to_string());
        Ok(())
    }

    fn list_observations(&self, session_id: &str) -> Result<Vec<String>, MemoryError> {
        Ok(self
            .observations
            .lock()
            .unwrap()
            .get(session_id)
            .cloned()
            .unwrap_or_default())
    }

    fn save_summary(&self, session_id: &str, _goal: &str, text: &str) -> Result<(), MemoryError> {
        self.summaries
            .lock()
            .unwrap()
            .insert(session_id.to_string(), text.to_string());
        Ok(())
    }

    fn load_summary(&self, session_id: &str) -> Result<Option<String>, MemoryError> {
        Ok(self.summaries.lock().unwrap().get(session_id).cloned())
    }

    fn list_sessions(&self) -> Result<Vec<String>, MemoryError> {
        Ok(self.tasks.lock().unwrap().keys().cloned().collect())
    }
}

/// Persistent SQLite-backed memory store.
pub struct SqliteMemory {
    conn: Mutex<Connection>,
}

impl SqliteMemory {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MemoryError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| MemoryError::Other(format!("mkdir {}: {e}", parent.display())))?;
            }
        }
        Self::from_connection(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self, MemoryError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, MemoryError> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS agent_tasks (
                session_id TEXT PRIMARY KEY,
                state_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agent_findings (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                data_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agent_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agent_summaries (
                session_id TEXT PRIMARY KEY,
                goal TEXT NOT NULL,
                summary TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#,
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl MemoryStore for SqliteMemory {
    fn save_task(&self, task: &TaskState) -> Result<(), MemoryError> {
        let json = serde_json::to_string(task)?;
        let now = Timestamp::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO agent_tasks(session_id, state_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(session_id) DO UPDATE SET state_json=excluded.state_json, updated_at=excluded.updated_at",
            params![task.session_id, json, now],
        )?;
        Ok(())
    }

    fn load_task(&self, session_id: &str) -> Result<Option<TaskState>, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT state_json FROM agent_tasks WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    fn add_finding(&self, session_id: &str, finding: &Finding) -> Result<(), MemoryError> {
        let json = serde_json::to_string(finding)?;
        let now = Timestamp::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO agent_findings(id, session_id, data_json, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![finding.id, session_id, json, now],
        )?;
        Ok(())
    }

    fn list_findings(&self, session_id: &str) -> Result<Vec<Finding>, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT data_json FROM agent_findings WHERE session_id = ?1 ORDER BY rowid ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn append_observation(&self, session_id: &str, note: &str) -> Result<(), MemoryError> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO agent_observations(session_id, note, created_at) VALUES (?1, ?2, ?3)",
            params![session_id, note, now],
        )?;
        Ok(())
    }

    fn list_observations(&self, session_id: &str) -> Result<Vec<String>, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT note FROM agent_observations WHERE session_id = ?1 ORDER BY id ASC")?;
        let rows = stmt.query_map(params![session_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn save_summary(&self, session_id: &str, goal: &str, text: &str) -> Result<(), MemoryError> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO agent_summaries(session_id, goal, summary, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id) DO UPDATE SET goal=excluded.goal, summary=excluded.summary, updated_at=excluded.updated_at",
            params![session_id, goal, text, now],
        )?;
        Ok(())
    }

    fn load_summary(&self, session_id: &str) -> Result<Option<String>, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT summary FROM agent_summaries WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw)
    }

    fn list_sessions(&self) -> Result<Vec<String>, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT session_id FROM agent_tasks UNION SELECT session_id FROM agent_summaries",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(store: &dyn MemoryStore) {
        let now = Timestamp::now();
        let task = TaskState {
            session_id: "s1".into(),
            goal: "recon example.com".into(),
            status: "running".into(),
            step: 2,
            plan: vec!["http_get".into(), "report".into()],
            updated_at: now,
        };
        store.save_task(&task).unwrap();
        let loaded = store.load_task("s1").unwrap().unwrap();
        assert_eq!(loaded.goal, "recon example.com");
        assert_eq!(loaded.plan.len(), 2);

        let f = Finding {
            id: "f1".into(),
            severity: "high".into(),
            kind: "xss".into(),
            url: "https://example.com/?q=1".into(),
            parameter: Some("q".into()),
            evidence: "reflected".into(),
            created_at: Some(now),
        };
        store.add_finding("s1", &f).unwrap();
        // Upsert same id does not duplicate
        store.add_finding("s1", &f).unwrap();
        let findings = store.list_findings("s1").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, "xss");

        store.append_observation("s1", "step 1 done").unwrap();
        store.append_observation("s1", "step 2 done").unwrap();
        assert_eq!(store.list_observations("s1").unwrap().len(), 2);

        store.save_summary("s1", "goal", "summary text").unwrap();
        assert_eq!(
            store.load_summary("s1").unwrap().as_deref(),
            Some("summary text")
        );
        assert!(store.list_sessions().unwrap().contains(&"s1".to_string()));
    }

    #[test]
    fn in_memory_store_roundtrip() {
        exercise(&InMemoryStore::new());
    }

    #[test]
    fn sqlite_store_roundtrip_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("memory.db");
        {
            let store = SqliteMemory::open(&path).unwrap();
            exercise(&store);
        }
        let reopened = SqliteMemory::open(&path).unwrap();
        assert_eq!(
            reopened.load_summary("s1").unwrap().as_deref(),
            Some("summary text")
        );
        assert_eq!(reopened.list_findings("s1").unwrap().len(), 1);
        assert_eq!(reopened.list_observations("s1").unwrap().len(), 2);
    }
}
