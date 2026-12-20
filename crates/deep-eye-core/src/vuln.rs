//! Offline technology -> CVE correlation over an in-memory SQLite catalog.
//!
//! Pure and offline: no network, no pickle, no secrets. The schema here is the
//! minimal subset needed for correlation (`cve_entries`, `cpe_match`, `kev`,
//! `epss`, `sync_state`); the full ingestion schema lives in
//! `docs/research/raw/04-cve-database.md`.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::cpe::Cpe23;
use crate::tech::Technology;
use crate::version::VersionRange;

/// Minimal catalog schema. `IF NOT EXISTS` keeps it idempotent.
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS cve_entries (
  cve_id       TEXT PRIMARY KEY,
  description  TEXT,
  cvss_score   REAL,
  severity     TEXT,
  published_at TEXT
);
CREATE TABLE IF NOT EXISTS cpe_match (
  match_id           INTEGER PRIMARY KEY,
  cve_id             TEXT NOT NULL REFERENCES cve_entries(cve_id) ON DELETE CASCADE,
  cpe                TEXT NOT NULL,
  vulnerable         INTEGER NOT NULL DEFAULT 1,
  version_start_incl TEXT,
  version_start_excl TEXT,
  version_end_incl   TEXT,
  version_end_excl   TEXT
);
CREATE INDEX IF NOT EXISTS idx_cpe_match_cve ON cpe_match(cve_id);
CREATE TABLE IF NOT EXISTS kev (
  cve_id        TEXT PRIMARY KEY,
  date_added    TEXT,
  ransomware    TEXT
);
CREATE TABLE IF NOT EXISTS epss (
  cve_id     TEXT PRIMARY KEY,
  epss       REAL NOT NULL,
  percentile REAL,
  date       TEXT
);
CREATE TABLE IF NOT EXISTS sync_state (
  source_id      TEXT PRIMARY KEY,
  last_sync_at   TEXT,
  source_version TEXT
);
"#;

/// Deterministic confidence weights. Documented in
/// `docs/research/ENGINEERING_TECH_CVE_PATCH.md`.
pub mod weights {
    /// Version present and inside an explicit CPE range.
    pub const VERSION_IN_RANGE: f64 = 0.6;
    /// Version present and exactly equal to the CPE version.
    pub const VERSION_EXACT: f64 = 0.5;
    /// Version present but the CPE match is unbounded.
    pub const VERSION_UNBOUNDED: f64 = 0.2;
    /// Version unknown and CPE match is unbounded.
    pub const NO_VERSION_UNBOUNDED: f64 = 0.1;
    /// Listed in CISA KEV.
    pub const KEV_BOOST: f64 = 0.1;
    /// Capped EPSS contribution.
    pub const EPSS_MAX: f64 = 0.1;

    /// Score for a version/range outcome, before KEV and EPSS boosts.
    pub fn base(version_matched: bool, has_version: bool, has_bounds: bool) -> f64 {
        match (has_version, version_matched, has_bounds) {
            (true, true, true) => VERSION_IN_RANGE,
            (true, true, false) => VERSION_UNBOUNDED,
            (true, false, _) => 0.0,
            (false, _, true) => 0.0,
            (false, _, false) => NO_VERSION_UNBOUNDED,
        }
    }

    /// Clamp a raw sum to `0.0..=0.95`; correlation is never certain.
    pub fn clamp(total: f64) -> f64 {
        total.clamp(0.0, 0.95)
    }
}

/// One correlated CVE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Correlation {
    pub cve_id: String,
    pub confidence: f64,
    pub in_kev: bool,
    pub epss: Option<f64>,
}

/// Product identity used to look up CPE rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductKey {
    pub vendor: String,
    pub product: String,
}

impl ProductKey {
    /// Prefix used with `LIKE`: `cpe:2.3:a:vendor:product:`.
    pub fn cpe_like_pattern(&self) -> String {
        format!("cpe:2.3:a:{}:{}:%", self.vendor, self.product)
    }

    pub fn from_technology(t: &Technology) -> Option<Self> {
        Some(ProductKey {
            vendor: t.vendor.clone()?,
            product: t.product.clone()?,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("invalid CPE in catalog: {0}")]
    Cpe(#[from] crate::cpe::CpeError),
}

/// Open an in-memory catalog with the minimal schema applied.
pub fn open_in_memory() -> Result<Connection, CatalogError> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(conn)
}

/// Insert a CPE match row. `range` fields are stored as text bounds.
pub fn insert_cpe_match(
    conn: &Connection,
    cve_id: &str,
    cpe: &Cpe23,
    vulnerable: bool,
    range: &VersionRange,
) -> Result<(), CatalogError> {
    conn.execute(
        "INSERT INTO cve_entries (cve_id) VALUES (?1) ON CONFLICT(cve_id) DO NOTHING",
        params![cve_id],
    )?;
    conn.execute(
        "INSERT INTO cpe_match
           (cve_id, cpe, vulnerable, version_start_incl, version_start_excl,
            version_end_incl, version_end_excl)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            cve_id,
            cpe.to_string(),
            vulnerable as i64,
            range.start_including,
            range.start_excluding,
            range.end_including,
            range.end_excluding,
        ],
    )?;
    Ok(())
}

/// Record KEV and EPSS enrichment for a CVE.
pub fn upsert_enrichment(
    conn: &Connection,
    cve_id: &str,
    kev_date_added: Option<&str>,
    epss: Option<f64>,
) -> Result<(), CatalogError> {
    if let Some(d) = kev_date_added {
        conn.execute(
            "INSERT INTO kev (cve_id, date_added) VALUES (?1, ?2)
             ON CONFLICT(cve_id) DO UPDATE SET date_added = excluded.date_added",
            params![cve_id, d],
        )?;
    }
    if let Some(e) = epss {
        conn.execute(
            "INSERT INTO epss (cve_id, epss) VALUES (?1, ?2)
             ON CONFLICT(cve_id) DO UPDATE SET epss = excluded.epss",
            params![cve_id, e],
        )?;
    }
    Ok(())
}

fn row_range(
    start_incl: Option<String>,
    start_excl: Option<String>,
    end_incl: Option<String>,
    end_excl: Option<String>,
) -> VersionRange {
    VersionRange {
        start_including: start_incl,
        start_excluding: start_excl,
        end_including: end_incl,
        end_excluding: end_excl,
    }
}

/// Correlate one technology against the catalog.
///
/// Rows are visited in `cve_id, match_id` order, so results are
/// deterministic. Duplicate CVEs are merged keeping the best confidence.
pub fn correlate(conn: &Connection, tech: &Technology) -> Result<Vec<Correlation>, CatalogError> {
    let Some(key) = ProductKey::from_technology(tech) else {
        return Ok(Vec::new());
    };
    let mut stmt = conn.prepare(
        "SELECT m.cve_id, m.cpe, m.version_start_incl, m.version_start_excl,
                m.version_end_incl, m.version_end_excl,
                k.cve_id IS NOT NULL, e.epss
           FROM cpe_match m
           LEFT JOIN kev  k ON k.cve_id = m.cve_id
           LEFT JOIN epss e ON e.cve_id = m.cve_id
          WHERE m.vulnerable = 1 AND m.cpe LIKE ?1
          ORDER BY m.cve_id, m.match_id",
    )?;
    let rows = stmt.query_map(params![key.cpe_like_pattern()], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row_range(row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?),
            row.get::<_, bool>(6)?,
            row.get::<_, Option<f64>>(7)?,
        ))
    })?;

    let mut out: Vec<Correlation> = Vec::new();
    for row in rows {
        let (cve_id, cpe_str, range, in_kev, epss) = row?;
        // Skip a malformed catalog CPE rather than failing the whole scan.
        let Ok(cpe) = Cpe23::parse(&cpe_str) else {
            continue;
        };
        let has_bounds = !range.is_unbounded();
        let has_version = tech.version.is_some();
        let (matched, has_bounds) = match &tech.version {
            Some(v) if has_bounds => (range.contains(v), true),
            Some(v) => (cpe.version == "*" || cpe.version == v.as_str(), false),
            None => (false, has_bounds),
        };
        let mut score = weights::base(matched, has_version, has_bounds);
        if score == 0.0 {
            continue;
        }
        if in_kev {
            score += weights::KEV_BOOST;
        }
        if let Some(e) = epss {
            score += e.clamp(0.0, 1.0) * weights::EPSS_MAX;
        }
        let confidence = weights::clamp(score);
        match out.iter_mut().find(|c| c.cve_id == cve_id) {
            Some(existing) => {
                if confidence > existing.confidence {
                    existing.confidence = confidence;
                    existing.in_kev = in_kev;
                    existing.epss = epss;
                }
            }
            None => out.push(Correlation {
                cve_id,
                confidence,
                in_kev,
                epss,
            }),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpe::Part;
    use crate::tech::{normalize_technology, EvidenceMethod};

    fn nginx_catalog() -> Connection {
        let conn = open_in_memory().unwrap();
        let cpe = Cpe23::new(Part::Application, "nginx", "nginx", "*");
        insert_cpe_match(&conn, "CVE-2024-0001", &cpe, true, &VersionRange::default()).unwrap();
        let cpe = Cpe23::new(Part::Application, "nginx", "nginx", "*");
        let range = VersionRange {
            start_including: Some("1.20.1".into()),
            end_excluding: Some("1.25.4".into()),
            ..Default::default()
        };
        insert_cpe_match(&conn, "CVE-2024-0002", &cpe, true, &range).unwrap();
        conn
    }

    #[test]
    fn schema_is_idempotent() {
        let conn = open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_SQL).unwrap();
        for t in ["cve_entries", "cpe_match", "kev", "epss", "sync_state"] {
            let n: i64 = conn
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    params![t],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "missing table {t}");
        }
    }

    #[test]
    fn version_in_range_and_unbounded() {
        let conn = nginx_catalog();
        let tech = normalize_technology("nginx", Some("1.25.3"), EvidenceMethod::Header);
        let res = correlate(&conn, &tech).unwrap();
        let ids: Vec<_> = res.iter().map(|c| c.cve_id.as_str()).collect();
        assert_eq!(ids, ["CVE-2024-0001", "CVE-2024-0002"]);
        // Exact range match (0.6) beats unbounded (0.2).
        assert!((res[1].confidence - 0.6).abs() < 1e-9);
        assert!((res[0].confidence - 0.2).abs() < 1e-9);
    }

    #[test]
    fn version_outside_range_is_dropped() {
        let conn = nginx_catalog();
        let tech = normalize_technology("nginx", Some("1.25.4"), EvidenceMethod::Header);
        let res = correlate(&conn, &tech).unwrap();
        let ids: Vec<_> = res.iter().map(|c| c.cve_id.as_str()).collect();
        // Range is end-exclusive: 1.25.4 excluded. Unbounded row still matches.
        assert_eq!(ids, ["CVE-2024-0001"]);
    }

    #[test]
    fn no_version_matches_only_unbounded() {
        let conn = nginx_catalog();
        let tech = normalize_technology("nginx", None, EvidenceMethod::Html);
        let res = correlate(&conn, &tech).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].cve_id, "CVE-2024-0001");
        assert!((res[0].confidence - 0.1).abs() < 1e-9);
    }

    #[test]
    fn kev_and_epss_boost_are_capped() {
        let conn = nginx_catalog();
        upsert_enrichment(&conn, "CVE-2024-0002", Some("2024-05-01"), Some(1.0)).unwrap();
        let tech = normalize_technology("nginx", Some("1.25.0"), EvidenceMethod::Banner);
        let res = correlate(&conn, &tech).unwrap();
        let hit = res.iter().find(|c| c.cve_id == "CVE-2024-0002").unwrap();
        assert!(hit.in_kev);
        assert!((hit.confidence - 0.8).abs() < 1e-9); // 0.6 + 0.1 + 0.1
        assert!(hit.confidence <= 0.95);
    }

    #[test]
    fn unknown_product_yields_nothing() {
        let conn = nginx_catalog();
        let tech = normalize_technology("acme widget", Some("1.0"), EvidenceMethod::Html);
        assert!(correlate(&conn, &tech).unwrap().is_empty());
    }

    #[test]
    fn malformed_catalog_cpe_is_skipped() {
        let conn = open_in_memory().unwrap();
        conn.execute(
            "INSERT INTO cve_entries (cve_id) VALUES ('CVE-2024-9999')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cpe_match (cve_id, cpe) VALUES ('CVE-2024-9999', 'garbage')",
            [],
        )
        .unwrap();
        let tech = normalize_technology("nginx", Some("1.0"), EvidenceMethod::Html);
        assert!(correlate(&conn, &tech).unwrap().is_empty());
    }

    #[test]
    fn product_key_pattern() {
        let key = ProductKey {
            vendor: "nginx".into(),
            product: "nginx".into(),
        };
        assert_eq!(key.cpe_like_pattern(), "cpe:2.3:a:nginx:nginx:%");
    }
}
