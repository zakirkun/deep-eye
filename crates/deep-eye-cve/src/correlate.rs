//! Offline structured technology -> CVE correlation over the normalized
//! catalog (`product`, `affected`, `cve`, `epss_history`).
//!
//! No network: correlation runs entirely against local SQLite rows. Synonym
//! normalization uses `deep_eye_core::tech`, CPE binding uses
//! `deep_eye_core::cpe::Cpe23`, and range tests use
//! `deep_eye_core::version::VersionRange`.

use deep_eye_core::cpe::{Cpe23, Part};
use deep_eye_core::tech::{
    lookup_synonym, normalize_name, normalize_technology, EvidenceMethod, Technology,
};
use deep_eye_core::version::VersionRange;
use deep_eye_core::vuln::weights;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Base confidence for an exact vendor+product CPE match (raw 03 section 8).
pub const PRODUCT_VENDOR_MATCH: f64 = 0.9;
/// Version unknown factor (raw 03 section 8): candidate, not confirmed.
pub const UNKNOWN_VERSION_FACTOR: f64 = 0.5;
/// Unknown/unbounded version candidates are capped here.
pub const UNKNOWN_VERSION_CAP: f64 = 0.5;
/// KEV-listed CVEs get a HIGH floor (raw 03 section 8).
pub const KEV_HIGH_FLOOR: f64 = 0.8;
/// Bucket thresholds from raw 03 section 8.
pub const HIGH_THRESHOLD: f64 = 0.8;
pub const MEDIUM_THRESHOLD: f64 = 0.5;

/// One correlated CVE for a technology.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedCve {
    pub cve_id: String,
    pub cpe_or_purl: String,
    pub confidence: f64,
    pub in_kev: bool,
    pub epss: Option<f64>,
    pub epss_as_of: Option<String>,
    pub epss_model: Option<String>,
    pub version_known: bool,
    pub candidate: bool,
    pub evidence: Vec<String>,
}

impl CorrelatedCve {
    /// `high` >= 0.8, `medium` >= 0.5, else `low` (raw 03 section 8).
    pub fn bucket(&self) -> &'static str {
        if self.confidence >= HIGH_THRESHOLD {
            "high"
        } else if self.confidence >= MEDIUM_THRESHOLD {
            "medium"
        } else {
            "low"
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CorrelateError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Resolve a technology to a normalized `(vendor, product)` pair.
///
/// Uses the technology's vendor/product when present, otherwise the synonym
/// table in `deep_eye_core::tech`. Unknown products yield `None`.
pub fn resolve_product(tech: &Technology) -> Option<(String, String)> {
    if let (Some(v), Some(p)) = (&tech.vendor, &tech.product) {
        if !v.is_empty() && !p.is_empty() {
            return Some((v.clone(), p.clone()));
        }
    }
    let name = normalize_name(&tech.name);
    lookup_synonym(&name).map(|(v, p)| (v.to_string(), p.to_string()))
}

/// Build the canonical CPE identity for a product row and verify vendor/product.
fn bind_cpe(prefix: Option<&str>, vendor: &str, product: &str) -> Option<String> {
    if let Some(raw) = prefix {
        let raw = raw.trim();
        if let Ok(cpe) = Cpe23::parse(raw) {
            if cpe.vendor.eq_ignore_ascii_case(vendor)
                && cpe.product.eq_ignore_ascii_case(product)
                && matches!(
                    cpe.part_kind(),
                    Some(Part::Application | Part::OperatingSystem)
                )
            {
                return Some(cpe.to_string());
            }
            return None;
        }
        // Accept a partial prefix (`cpe:2.3:a:vendor:product`) and bind it.
        let expected = format!(
            "cpe:2.3:a:{}:{}",
            vendor.to_ascii_lowercase(),
            product.to_ascii_lowercase()
        );
        if raw.eq_ignore_ascii_case(&expected) {
            return Some(Cpe23::new(Part::Application, vendor, product, "*").to_string());
        }
        return None;
    }
    Some(Cpe23::new(Part::Application, vendor, product, "*").to_string())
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

fn score_match(
    version: Option<&str>,
    range: &VersionRange,
    in_kev: bool,
    epss: Option<f64>,
) -> Option<(f64, bool, bool)> {
    let version = version.map(str::trim).filter(|v| !v.is_empty());
    let version_known = version.is_some();
    let has_bounds = !range.is_unbounded();
    let mut score = match version {
        Some(v) if has_bounds => {
            if !range.contains(v) {
                return None;
            }
            PRODUCT_VENDOR_MATCH
        }
        // Unknown version or unbounded CPE criteria: candidate only.
        Some(_) | None => PRODUCT_VENDOR_MATCH * UNKNOWN_VERSION_FACTOR,
    };
    let confirmed = version_known && has_bounds;
    if in_kev {
        score += weights::KEV_BOOST;
    }
    if let Some(e) = epss {
        score += e.clamp(0.0, 1.0) * weights::EPSS_MAX;
    }
    if in_kev && confirmed {
        score = score.max(KEV_HIGH_FLOOR);
    }
    if !confirmed {
        score = score.min(UNKNOWN_VERSION_CAP);
    }
    Some((weights::clamp(score), version_known, confirmed))
}

/// Correlate one normalized technology against the local catalog.
///
/// Offline only: synonyms resolve to exact `(vendor, product)`, CPE
/// `cpeMatch` ranges are tested with [`VersionRange`], KEV/EPSS are
/// left-joined by CVE id, and results are deduped by `(cpe_or_purl, cve_id)`.
pub fn correlate(
    conn: &Connection,
    tech: &Technology,
) -> Result<Vec<CorrelatedCve>, CorrelateError> {
    let Some((vendor, product)) = resolve_product(tech) else {
        return Ok(Vec::new());
    };
    let mut stmt = conn.prepare(
        "SELECT a.cve_id, p.cpe_prefix, p.vendor, p.product,
                a.version_start_incl, a.version_start_excl,
                a.version_end_incl, a.version_end_excl,
                COALESCE(c.kev, 0),
                COALESCE(eh.epss, c.epss),
                COALESCE(eh.as_of, c.epss_date),
                COALESCE(eh.model_version, c.epss_model)
           FROM affected a
           JOIN product p ON p.product_id = a.product_id
           LEFT JOIN cve c ON c.cve_id = a.cve_id
           LEFT JOIN epss_history eh ON eh.cve_id = a.cve_id
                AND eh.as_of = (SELECT MAX(e2.as_of) FROM epss_history e2
                                 WHERE e2.cve_id = a.cve_id)
          WHERE a.vulnerable = 1
            AND lower(p.vendor) = lower(?1)
            AND lower(p.product) = lower(?2)
          ORDER BY a.cve_id, a.affected_id",
    )?;
    let rows = stmt.query_map(params![vendor, product], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row_range(row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?),
            row.get::<_, bool>(8)?,
            row.get::<_, Option<f64>>(9)?,
            row.get::<_, Option<String>>(10)?,
            row.get::<_, Option<String>>(11)?,
        ))
    })?;

    let mut best: BTreeMap<(String, String), CorrelatedCve> = BTreeMap::new();
    for row in rows {
        let (
            cve_id,
            cpe_prefix,
            row_vendor,
            row_product,
            range,
            in_kev,
            epss,
            epss_as_of,
            epss_model,
        ) = row?;
        let Some(cpe) = bind_cpe(cpe_prefix.as_deref(), &row_vendor, &row_product) else {
            continue;
        };
        let Some((confidence, version_known, confirmed)) =
            score_match(tech.version.as_deref(), &range, in_kev, epss)
        else {
            continue;
        };
        let evidence = format!(
            "cpe={cpe} range=[{},{}|{},{}] kev={in_kev} epss={}",
            range.start_including.as_deref().unwrap_or("*"),
            range.start_excluding.as_deref().unwrap_or("*"),
            range.end_including.as_deref().unwrap_or("*"),
            range.end_excluding.as_deref().unwrap_or("*"),
            epss.map(|v| format!("{v:.4}"))
                .unwrap_or_else(|| "-".into()),
        );
        let key = (cpe.clone(), cve_id.clone());
        let candidate = CorrelatedCve {
            cve_id,
            cpe_or_purl: cpe,
            confidence,
            in_kev,
            epss,
            epss_as_of,
            epss_model,
            version_known,
            candidate: !confirmed,
            evidence: vec![evidence],
        };
        match best.get_mut(&key) {
            Some(existing) => {
                if candidate.confidence > existing.confidence {
                    let mut merged = existing.evidence.clone();
                    merged.extend(candidate.evidence.iter().cloned());
                    let mut best = candidate;
                    best.evidence = merged;
                    *existing = best;
                } else {
                    existing.evidence.extend(candidate.evidence);
                }
            }
            None => {
                best.insert(key, candidate);
            }
        }
    }
    Ok(best.into_values().collect())
}

/// Convenience wrapper: normalize a raw detection then correlate offline.
pub fn correlate_named(
    conn: &Connection,
    raw_name: &str,
    version: Option<&str>,
    method: EvidenceMethod,
) -> Result<Vec<CorrelatedCve>, CorrelateError> {
    let tech = normalize_technology(raw_name, version, method);
    correlate(conn, &tech)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::open_in_memory;

    fn fixture() -> Connection {
        let conn = open_in_memory().unwrap();
        conn.execute(
            "INSERT INTO product (product_id, vendor, product, canonical, cpe_prefix)
             VALUES (1, 'nginx', 'nginx', 'nginx:nginx', 'cpe:2.3:a:nginx:nginx')",
            [],
        )
        .unwrap();
        for (id, cve, start_incl, end_excl) in [
            (
                "CVE-2024-0001",
                "range inside",
                Some("1.20.0"),
                Some("1.25.4"),
            ),
            ("CVE-2024-0002", "kev bounded", Some("1.0.0"), Some("2.0.0")),
            ("CVE-2024-0003", "unbounded", None, None),
        ] {
            conn.execute(
                "INSERT INTO cve (cve_id, description, content_hash, updated_at)
                 VALUES (?1, ?2, 'h', '2026-12-20T00:00:00Z')",
                params![id, cve],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO affected
                   (cve_id, product_id, source_id, ecosystem, version_start_incl, version_end_excl, range_expr)
                 VALUES (?1, 1, 'nvd', 'cpe', ?2, ?3, ?4)",
                params![id, start_incl, end_excl, format!("{start_incl:?}..{end_excl:?}")],
            )
            .unwrap();
        }
        conn
    }

    #[test]
    fn version_inside_range_hits_and_boundary_does_not() {
        let conn = fixture();
        let hit = correlate_named(&conn, "nginx", Some("1.25.3"), EvidenceMethod::Header).unwrap();
        let ids: Vec<&str> = hit.iter().map(|c| c.cve_id.as_str()).collect();
        assert!(
            ids.contains(&"CVE-2024-0001"),
            "inside versionEndExcluding must hit: {ids:?}"
        );
        assert!(ids.contains(&"CVE-2024-0002"));
        assert!(ids.contains(&"CVE-2024-0003"));

        let boundary =
            correlate_named(&conn, "nginx", Some("1.25.4"), EvidenceMethod::Header).unwrap();
        let boundary_ids: Vec<&str> = boundary.iter().map(|c| c.cve_id.as_str()).collect();
        assert!(
            !boundary_ids.contains(&"CVE-2024-0001"),
            "at boundary must not hit"
        );
        let hit_2 = boundary
            .iter()
            .find(|c| c.cve_id == "CVE-2024-0002")
            .unwrap();
        assert!((hit_2.confidence - PRODUCT_VENDOR_MATCH).abs() < 1e-9);
        assert!(!hit_2.candidate);
    }

    #[test]
    fn unknown_version_is_candidate_capped_at_half() {
        let conn = fixture();
        conn.execute(
            "UPDATE cve SET kev = 1, epss = 0.99 WHERE cve_id = 'CVE-2024-0001'",
            [],
        )
        .unwrap();
        let res = correlate_named(&conn, "nginx", None, EvidenceMethod::Html).unwrap();
        assert!(!res.is_empty());
        for c in &res {
            assert!(c.candidate);
            assert!(!c.version_known);
            assert!(c.confidence <= UNKNOWN_VERSION_CAP + 1e-9);
        }
        let unbounded = res.iter().find(|c| c.cve_id == "CVE-2024-0003").unwrap();
        assert_eq!(unbounded.bucket(), "low");
    }

    #[test]
    fn kev_cve_gets_high_floor() {
        let conn = fixture();
        conn.execute(
            "UPDATE cve SET kev = 1, kev_date_added = '2026-01-01' WHERE cve_id = 'CVE-2024-0002'",
            [],
        )
        .unwrap();
        let res = correlate_named(&conn, "nginx", Some("1.5.0"), EvidenceMethod::Header).unwrap();
        let kev = res.iter().find(|c| c.cve_id == "CVE-2024-0002").unwrap();
        assert!(kev.in_kev);
        assert!(kev.confidence >= KEV_HIGH_FLOOR);
        assert_eq!(kev.bucket(), "high");
    }

    #[test]
    fn epss_is_returned_with_as_of_and_model() {
        let conn = fixture();
        conn.execute(
            "INSERT INTO epss_history (cve_id, as_of, epss, percentile, model_version)
             VALUES ('CVE-2024-0001', '2026-12-19', 0.10, 0.5, 'v-old'),
                    ('CVE-2024-0001', '2026-12-20', 0.42, 0.9, 'v2026.06.15')",
            [],
        )
        .unwrap();
        let res = correlate_named(&conn, "nginx", Some("1.25.3"), EvidenceMethod::Header).unwrap();
        let row = res.iter().find(|c| c.cve_id == "CVE-2024-0001").unwrap();
        assert_eq!(row.epss, Some(0.42));
        assert_eq!(row.epss_as_of.as_deref(), Some("2026-12-20"));
        assert_eq!(row.epss_model.as_deref(), Some("v2026.06.15"));
    }

    #[test]
    fn dedupes_by_cpe_and_cve_keeping_best() {
        let conn = fixture();
        // Second affected row for same CVE/product with a weaker overlapping range.
        conn.execute(
            "INSERT INTO affected
               (cve_id, product_id, source_id, ecosystem, version_start_incl, version_end_excl, range_expr)
             VALUES ('CVE-2024-0001', 1, 'nvd', 'cpe', '1.0.0', '3.0.0', 'overlap')",
            [],
        )
        .unwrap();
        let res = correlate_named(&conn, "nginx", Some("1.25.3"), EvidenceMethod::Header).unwrap();
        let matches: Vec<_> = res.iter().filter(|c| c.cve_id == "CVE-2024-0001").collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].evidence.len(), 2);
    }

    #[test]
    fn unknown_product_and_out_of_range_yield_nothing() {
        let conn = fixture();
        let unknown =
            correlate_named(&conn, "acme widget", Some("1.0"), EvidenceMethod::Html).unwrap();
        assert!(unknown.is_empty());
        let out = correlate_named(&conn, "nginx", Some("9.9.9"), EvidenceMethod::Header).unwrap();
        let ids: Vec<&str> = out.iter().map(|c| c.cve_id.as_str()).collect();
        assert_eq!(ids, ["CVE-2024-0003"]);
    }
}
