//! Brain: self-improving memory for the agent.
//!
//! Where [`crate::memory`] stores *what happened* in one session, the brain
//! stores *what tends to work* across sessions, and adjusts as evidence
//! accumulates:
//!
//! - a lesson is keyed by `(kind, scope, action)`, so re-observing the same
//!   combination reinforces one row instead of appending duplicates;
//! - reinforcement is a Laplace-smoothed success rate, so one lucky hit cannot
//!   outrank ten consistent wins;
//! - scores decay while unused, so stale lessons sink without being deleted;
//! - recall returns the highest-value lessons for a scope, which the agent
//!   injects into its prompt before planning.
//!
//! Everything here is local, offline and target-free by construction: a scope is
//! a technology/capability label, never a URL with a parameter.

use crate::timeutil::Timestamp;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum BrainError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("brain serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("brain error: {0}")]
    Other(String),
}

/// What kind of lesson this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LessonKind {
    /// A tool or module produced real findings in this scope.
    ToolEfficacy,
    /// A payload family or technique worked (or was blocked) for this scope.
    Technique,
    /// A property of the target that held across observations (WAF, framework).
    TargetTrait,
    /// Something that looked like a finding but was noise.
    FalsePositive,
}

impl LessonKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LessonKind::ToolEfficacy => "tool_efficacy",
            LessonKind::Technique => "technique",
            LessonKind::TargetTrait => "target_trait",
            LessonKind::FalsePositive => "false_positive",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tool_efficacy" => Some(LessonKind::ToolEfficacy),
            "technique" => Some(LessonKind::Technique),
            "target_trait" => Some(LessonKind::TargetTrait),
            "false_positive" => Some(LessonKind::FalsePositive),
            _ => None,
        }
    }
}

/// One reinforced lesson.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Lesson {
    pub id: String,
    pub kind: LessonKind,
    /// What the lesson is about (technology label, capability, module id).
    pub scope: String,
    /// The action that did or did not work (tool name, technique).
    pub action: String,
    /// Free-text note carried into the agent prompt.
    #[serde(default)]
    pub note: String,
    /// Successful observations.
    pub hits: u32,
    /// Unsuccessful observations.
    pub misses: u32,
    pub created_at: String,
    pub last_used_at: String,
}

impl Lesson {
    /// Idempotent identity for a `(kind, scope, action)` triple.
    pub fn make_id(kind: LessonKind, scope: &str, action: &str) -> String {
        format!("{}|{}|{}", kind.as_str(), scope, action)
    }

    /// Laplace-smoothed success rate: `(hits + 1) / (hits + misses + 2)`.
    ///
    /// A single hit scores 0.67, ten hits and zero misses scores 0.92, and a
    /// single miss on an otherwise untested pair still scores 0.33. Starting
    /// from 0.5 keeps an unobserved pair neutral instead of optimistic.
    pub fn success_rate(&self) -> f64 {
        (self.hits as f64 + 1.0) / ((self.hits + self.misses) as f64 + 2.0)
    }

    /// How fast an unused lesson fades. Zero means "never used", treated as fresh.
    pub fn age_days(&self, now: &Timestamp) -> f64 {
        let Some(last) = parse_rfc3339(&self.last_used_at) else {
            return 0.0;
        };
        let secs = now.unix_secs.saturating_sub(last.unix_secs);
        if secs <= 0 {
            0.0
        } else {
            secs as f64 / 86_400.0
        }
    }

    /// Success rate decayed over time. Half-life is [`HALF_LIFE_DAYS`], so a
    /// perfect lesson loses half its value after two weeks of silence and is
    /// still ahead of an untested one.
    pub fn score(&self, now: &Timestamp) -> f64 {
        let decay = 0.5f64.powf(self.age_days(now) / HALF_LIFE_DAYS);
        0.5 + (self.success_rate() - 0.5) * decay
    }
}

/// Days after which an unused lesson's edge halves.
pub const HALF_LIFE_DAYS: f64 = 14.0;

fn parse_rfc3339(s: &str) -> Option<Timestamp> {
    Timestamp::parse_rfc3339(s)
}

/// Persistent lesson store. Cheap to clone behind an `Arc`.
pub trait Brain: Send + Sync {
    /// Record one observation: `worked = true` reinforces, `false` weakens.
    fn record(
        &self,
        kind: LessonKind,
        scope: &str,
        action: &str,
        worked: bool,
        note: &str,
    ) -> Result<Lesson, BrainError>;

    /// Lessons for a scope, highest score first.
    fn recall(&self, scope: &str, limit: usize) -> Result<Vec<Lesson>, BrainError>;

    /// Best lessons across every scope, highest score first.
    fn top(&self, limit: usize) -> Result<Vec<Lesson>, BrainError>;

    /// Explicitly drop a lesson (a human disagreed with the evidence).
    fn forget(&self, id: &str) -> Result<bool, BrainError>;

    /// Counters for `deep-eye brain stats`.
    fn stats(&self) -> Result<BrainStats, BrainError>;
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BrainStats {
    pub lessons: usize,
    pub hits: u32,
    pub misses: u32,
    pub by_kind: std::collections::BTreeMap<String, usize>,
}

/// SQLite-backed brain.
pub struct SqliteBrain {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS brain_lessons (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    scope        TEXT NOT NULL,
    action       TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    hits         INTEGER NOT NULL DEFAULT 0,
    misses       INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL,
    last_used_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_brain_scope ON brain_lessons(scope);
CREATE INDEX IF NOT EXISTS idx_brain_score ON brain_lessons(hits, misses);
"#;

impl SqliteBrain {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BrainError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| BrainError::Other(format!("mkdir {}: {e}", parent.display())))?;
            }
        }
        Self::from_connection(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self, BrainError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, BrainError> {
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn row_lesson(row: &rusqlite::Row<'_>) -> rusqlite::Result<Lesson> {
        let kind: String = row.get(1)?;
        Ok(Lesson {
            id: row.get(0)?,
            kind: LessonKind::parse(&kind).unwrap_or(LessonKind::TargetTrait),
            scope: row.get(2)?,
            action: row.get(3)?,
            note: row.get(4)?,
            hits: row.get(5)?,
            misses: row.get(6)?,
            created_at: row.get(7)?,
            last_used_at: row.get(8)?,
        })
    }

    const COLUMNS: &'static str =
        "id, kind, scope, action, note, hits, misses, created_at, last_used_at";

    fn query(&self, sql: &str, arg: Option<&str>, limit: usize) -> Result<Vec<Lesson>, BrainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(sql)?;
        let mut out = Vec::new();
        let mut push = |l: Lesson| out.push(l);
        match arg {
            Some(a) => {
                let rows = stmt.query_map(params![a, limit as i64], Self::row_lesson)?;
                for r in rows {
                    push(r?);
                }
            }
            None => {
                let rows = stmt.query_map(params![limit as i64], Self::row_lesson)?;
                for r in rows {
                    push(r?);
                }
            }
        }
        Ok(out)
    }
}

impl Brain for SqliteBrain {
    fn record(
        &self,
        kind: LessonKind,
        scope: &str,
        action: &str,
        worked: bool,
        note: &str,
    ) -> Result<Lesson, BrainError> {
        let scope = scope.trim();
        let action = action.trim();
        if scope.is_empty() || action.is_empty() {
            return Err(BrainError::Other(
                "scope and action must not be empty".into(),
            ));
        }
        let id = Lesson::make_id(kind, scope, action);
        let now = Timestamp::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO brain_lessons(id, kind, scope, action, note, hits, misses, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(id) DO UPDATE SET
                 hits         = hits + excluded.hits,
                 misses       = misses + excluded.misses,
                 last_used_at = excluded.last_used_at,
                 note         = CASE WHEN excluded.note = '' THEN note ELSE excluded.note END",
            params![
                id,
                kind.as_str(),
                scope,
                action,
                note.trim(),
                if worked { 1 } else { 0 },
                if worked { 0 } else { 1 },
                now
            ],
        )?;
        let lesson = conn.query_row(
            &format!("SELECT {} FROM brain_lessons WHERE id = ?1", Self::COLUMNS),
            params![id],
            Self::row_lesson,
        )?;
        Ok(lesson)
    }

    fn recall(&self, scope: &str, limit: usize) -> Result<Vec<Lesson>, BrainError> {
        let mut rows = self.query(
            &format!(
                "SELECT {} FROM brain_lessons WHERE scope = ?1 \
                 ORDER BY (hits + 1.0) / (hits + misses + 2.0) DESC, hits DESC LIMIT ?2",
                Self::COLUMNS
            ),
            Some(scope.trim()),
            limit.max(1),
        )?;
        reorder_by_decayed_score(&mut rows);
        Ok(rows)
    }

    fn top(&self, limit: usize) -> Result<Vec<Lesson>, BrainError> {
        let mut rows = self.query(
            &format!(
                "SELECT {} FROM brain_lessons \
                 ORDER BY (hits + 1.0) / (hits + misses + 2.0) DESC, hits DESC LIMIT ?1",
                Self::COLUMNS
            ),
            None,
            limit.max(1),
        )?;
        reorder_by_decayed_score(&mut rows);
        Ok(rows)
    }

    fn forget(&self, id: &str) -> Result<bool, BrainError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute("DELETE FROM brain_lessons WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    fn stats(&self) -> Result<BrainStats, BrainError> {
        let conn = self.conn.lock().unwrap();
        let (lessons, hits, misses): (i64, i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(hits), 0), COALESCE(SUM(misses), 0) FROM brain_lessons",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let mut by_kind = std::collections::BTreeMap::new();
        let mut stmt = conn.prepare("SELECT kind, COUNT(*) FROM brain_lessons GROUP BY kind")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for r in rows {
            let (k, n) = r?;
            by_kind.insert(k, n as usize);
        }
        Ok(BrainStats {
            lessons: lessons as usize,
            hits: hits.max(0) as u32,
            misses: misses.max(0) as u32,
            by_kind,
        })
    }
}

/// Decayed score depends on wall-clock age, so SQL cannot order by it alone.
/// Rows are returned in a stable order already; this re-sorts the page.
fn reorder_by_decayed_score(rows: &mut [Lesson]) {
    let now = Timestamp::now();
    rows.sort_by(|a, b| {
        b.score(&now)
            .partial_cmp(&a.score(&now))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.hits.cmp(&a.hits))
    });
}

/// Brain that writes nothing to disk: used when no brain path is configured.
#[derive(Default)]
pub struct NullBrain;

impl Brain for NullBrain {
    fn record(
        &self,
        kind: LessonKind,
        scope: &str,
        action: &str,
        worked: bool,
        note: &str,
    ) -> Result<Lesson, BrainError> {
        let now = Timestamp::now().to_rfc3339();
        Ok(Lesson {
            id: Lesson::make_id(kind, scope, action),
            kind,
            scope: scope.to_string(),
            action: action.to_string(),
            note: note.to_string(),
            hits: u32::from(worked),
            misses: u32::from(!worked),
            created_at: now.clone(),
            last_used_at: now,
        })
    }

    fn recall(&self, _scope: &str, _limit: usize) -> Result<Vec<Lesson>, BrainError> {
        Ok(Vec::new())
    }

    fn top(&self, _limit: usize) -> Result<Vec<Lesson>, BrainError> {
        Ok(Vec::new())
    }

    fn forget(&self, _id: &str) -> Result<bool, BrainError> {
        Ok(false)
    }

    fn stats(&self) -> Result<BrainStats, BrainError> {
        Ok(BrainStats::default())
    }
}

/// Render lessons as a prompt block. Empty input renders nothing, so the caller
/// can concatenate unconditionally.
pub fn render_lessons(lessons: &[Lesson]) -> String {
    if lessons.is_empty() {
        return String::new();
    }
    let now = Timestamp::now();
    let mut out = String::from("<brain_lessons>\n");
    for l in lessons {
        out.push_str(&format!(
            "- [{}] {} -> {} (score {:.2}, {}/{} success)\n",
            l.kind.as_str(),
            l.scope,
            l.action,
            l.score(&now),
            l.hits,
            l.hits + l.misses
        ));
    }
    out.push_str("</brain_lessons>\n");
    out
}

/// Scope label for a technology, or `unknown` when it has no product.
///
/// Keeps the brain keyed by stable technology labels rather than by hostnames, so
/// lessons transfer between engagements without recording target identities.
pub fn scope_for_technology(tech: &crate::tech::Technology) -> String {
    match (&tech.product, &tech.version) {
        (Some(p), Some(v)) => format!("{p}/{v}"),
        (Some(p), None) => p.clone(),
        (None, _) => tech.name.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brain() -> SqliteBrain {
        SqliteBrain::in_memory().unwrap()
    }

    #[test]
    fn record_reinforces_one_row() {
        let b = brain();
        let first = b
            .record(LessonKind::ToolEfficacy, "nginx/1.25.3", "nuclei", true, "")
            .unwrap();
        assert_eq!((first.hits, first.misses), (1, 0));
        let second = b
            .record(LessonKind::ToolEfficacy, "nginx/1.25.3", "nuclei", true, "")
            .unwrap();
        assert_eq!((second.hits, second.misses), (2, 0));
        assert_eq!(b.stats().unwrap().lessons, 1);
    }

    #[test]
    fn misses_reduce_score() {
        let b = brain();
        b.record(LessonKind::ToolEfficacy, "iis/10.0", "nikto", true, "")
            .unwrap();
        let good = b.recall("iis/10.0", 5).unwrap()[0].success_rate();
        for _ in 0..3 {
            b.record(LessonKind::ToolEfficacy, "iis/10.0", "nikto", false, "")
                .unwrap();
        }
        let bad = b.recall("iis/10.0", 5).unwrap()[0].success_rate();
        assert!(bad < good, "{bad} should be below {good}");
    }

    #[test]
    fn recall_is_scoped_and_ranked() {
        let b = brain();
        for _ in 0..5 {
            b.record(LessonKind::Technique, "wordpress/6.4", "wpscan", true, "")
                .unwrap();
        }
        b.record(LessonKind::Technique, "wordpress/6.4", "sqlmap", false, "")
            .unwrap();
        b.record(LessonKind::Technique, "drupal/10", "nuclei", true, "")
            .unwrap();
        let got = b.recall("wordpress/6.4", 10).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].action, "wpscan");
        assert!(got.iter().all(|l| l.scope == "wordpress/6.4"));
    }

    #[test]
    fn top_spans_scopes() {
        let b = brain();
        b.record(LessonKind::ToolEfficacy, "a", "tool1", true, "")
            .unwrap();
        b.record(LessonKind::ToolEfficacy, "b", "tool2", true, "")
            .unwrap();
        assert_eq!(b.top(10).unwrap().len(), 2);
        assert_eq!(b.top(1).unwrap().len(), 1);
    }

    #[test]
    fn forget_removes_only_that_lesson() {
        let b = brain();
        let keep = b
            .record(LessonKind::TargetTrait, "s", "keep", true, "")
            .unwrap();
        let drop = b
            .record(LessonKind::TargetTrait, "s", "drop", true, "")
            .unwrap();
        assert!(b.forget(&drop.id).unwrap());
        assert!(!b.forget(&drop.id).unwrap());
        let left = b.recall("s", 10).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, keep.id);
    }

    #[test]
    fn empty_scope_or_action_is_rejected() {
        let b = brain();
        assert!(b
            .record(LessonKind::ToolEfficacy, " ", "x", true, "")
            .is_err());
        assert!(b
            .record(LessonKind::ToolEfficacy, "x", "", true, "")
            .is_err());
    }

    #[test]
    fn score_decays_with_age() {
        let now = Timestamp::now();
        let mut lesson = Lesson {
            id: "x".into(),
            kind: LessonKind::ToolEfficacy,
            scope: "s".into(),
            action: "a".into(),
            note: String::new(),
            hits: 9,
            misses: 0,
            created_at: now.to_rfc3339(),
            last_used_at: now.to_rfc3339(),
        };
        let fresh = lesson.score(&now);
        // 28 days = two half-lives of silence.
        lesson.last_used_at = Timestamp {
            unix_secs: now.unix_secs - 28 * 86_400,
        }
        .to_rfc3339();
        let stale = lesson.score(&now);
        assert!(fresh > stale, "fresh {fresh} should beat stale {stale}");
        assert!(stale > 0.5, "decay must not invert the lesson: {stale}");
        // A perfect record after two half-lives sits about a quarter of the way
        // from neutral to perfect: 0.5 + (0.9166-0.5)*0.25.
        assert!(
            (stale - 0.604).abs() < 0.01,
            "unexpected decayed score {stale}"
        );
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("brain.db");
        {
            let b = SqliteBrain::open(&path).unwrap();
            b.record(LessonKind::ToolEfficacy, "nginx", "nuclei", true, "smoke")
                .unwrap();
        }
        let reopened = SqliteBrain::open(&path).unwrap();
        let got = reopened.recall("nginx", 5).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].note, "smoke");
    }

    #[test]
    fn null_brain_never_writes() {
        let b = NullBrain;
        let l = b
            .record(LessonKind::ToolEfficacy, "s", "a", true, "")
            .unwrap();
        assert_eq!(l.hits, 1);
        assert!(b.recall("s", 5).unwrap().is_empty());
        assert_eq!(b.stats().unwrap().lessons, 0);
    }

    #[test]
    fn render_blocks_and_scope_labels() {
        let b = brain();
        b.record(LessonKind::Technique, "nginx/1.25.3", "nuclei", true, "")
            .unwrap();
        let block = render_lessons(&b.top(5).unwrap());
        assert!(block.starts_with("<brain_lessons>"));
        assert!(block.contains("nginx/1.25.3"));
        assert_eq!(render_lessons(&[]), "");

        let tech = crate::tech::normalize_technology(
            "nginx",
            Some("1.25.3"),
            crate::tech::EvidenceMethod::Header,
        );
        assert_eq!(scope_for_technology(&tech), "nginx/1.25.3");
        let unversioned =
            crate::tech::normalize_technology("nginx", None, crate::tech::EvidenceMethod::Header);
        assert_eq!(scope_for_technology(&unversioned), "nginx");
    }
}
