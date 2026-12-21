//! NVD CVE API 2.0 incremental ingest (B2).
//!
//! Windows are `lastModStartDate`/`lastModEndDate` pairs of at most
//! [`MAX_WINDOW_DAYS`], starting from the previous high-water `lastModified`
//! (or `now - days` on a cold catalog). Each window is paged with
//! `startIndex`/`resultsPerPage` until `totalResults` is covered.
//!
//! Pacing uses the injected [`Throttle`] + [`Clock`]: `acquire` is called
//! before every request and nothing sleeps, so tests observe the schedule
//! instead of waiting. The API key is carried by the [`Fetcher`] (CLI reads
//! `NVD_API_KEY`), so this source stays a unit struct.
//!
//! Every fetch lands in `raw_record`; every sync is exactly one `ingest_run`
//! row; invalid CVE records go to `quarantine`, never dropped.

use super::{
    begin_run, ensure_source, finish_run, high_water, iso_at, last_etag, record_raw, reject,
    FetchRequest, RunFinish, RunStatus, Source, SourceError, SyncOptions, SyncSummary,
    NVD_ATTRIBUTION,
};
use crate::store::content_hash;
use deep_eye_core::cpe::Cpe23;
use deep_eye_core::timeutil::Timestamp;
use rusqlite::{params, Connection};
use serde::Deserialize;

pub const ID: &str = "nvd";
pub const API_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const HOME_URL: &str = "https://nvd.nist.gov/developers/vulnerabilities";
pub const LICENSE: &str = "public-domain";
pub const LICENSE_URL: &str = "https://nvd.nist.gov/developers/terms-of-use";
pub const TERMS_URL: &str = "https://nvd.nist.gov/developers/terms-of-use";
/// NVD asks for no more than one sync every two hours.
pub const MIN_INTERVAL_S: i64 = 7200;
pub const MAX_WINDOW_DAYS: u32 = 120;
pub const DEFAULT_DAYS: u32 = 120;
pub const RESULTS_PER_PAGE: u32 = 2000;
/// Hard stop for a runaway pagination loop (2000 pages = 4M records).
const MAX_PAGES: u32 = 2000;

const DAY_MS: i64 = 86_400_000;

pub struct Nvd;

impl Source for Nvd {
    fn id(&self) -> &'static str {
        ID
    }

    fn attribution(&self) -> &'static str {
        NVD_ATTRIBUTION
    }

    fn sync(
        &self,
        conn: &Connection,
        opts: &mut SyncOptions<'_>,
    ) -> Result<SyncSummary, SourceError> {
        ensure_source(
            conn,
            ID,
            HOME_URL,
            LICENSE,
            Some(LICENSE_URL),
            Some(NVD_ATTRIBUTION),
            Some(TERMS_URL),
            MIN_INTERVAL_S,
        )?;
        let now_ms = opts.clock.now_ms();
        let run_id = begin_run(conn, ID, &iso_at(now_ms))?;
        match ingest(conn, opts, run_id, now_ms) {
            Ok(summary) => Ok(summary),
            Err(err) => {
                // The failed run keeps its own row; counts stay at 0.
                let _ = finish_run(
                    conn,
                    run_id,
                    &RunFinish {
                        status: RunStatus::Failed,
                        finished_at: &iso_at(opts.clock.now_ms()),
                        error: Some(&err.to_string()),
                        ..Default::default()
                    },
                );
                Err(err)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Wire format (NVD 2.0 subset we consume)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    #[serde(default)]
    start_index: u32,
    #[serde(default)]
    results_per_page: u32,
    #[serde(default)]
    total_results: u32,
    #[serde(default)]
    vulnerabilities: Vec<VulnEntry>,
}

#[derive(Debug, Deserialize)]
struct VulnEntry {
    cve: Cve,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    #[serde(default)]
    vuln_status: Option<String>,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
    #[serde(default)]
    descriptions: Vec<LangValue>,
    #[serde(default)]
    metrics: Option<Metrics>,
    #[serde(default)]
    weaknesses: Vec<Weakness>,
    #[serde(default)]
    configurations: Vec<Configuration>,
    #[serde(default)]
    references: Vec<Reference>,
}

#[derive(Debug, Deserialize)]
struct LangValue {
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metrics {
    #[serde(default)]
    cvss_metric_v31: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v40: Vec<Metric>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(default)]
    source: Option<String>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    cvss_data: CvssData,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    #[serde(default)]
    base_score: Option<f64>,
    #[serde(default)]
    vector_string: Option<String>,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Weakness {
    #[serde(default)]
    description: Vec<LangValue>,
}

#[derive(Debug, Deserialize)]
struct Configuration {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    criteria: String,
    #[serde(default)]
    vulnerable: Option<bool>,
    #[serde(default)]
    version_start_including: Option<String>,
    #[serde(default)]
    version_start_excluding: Option<String>,
    #[serde(default)]
    version_end_including: Option<String>,
    #[serde(default)]
    version_end_excluding: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Reference {
    url: String,
    #[serde(default)]
    tags: Vec<String>,
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

fn ingest(
    conn: &Connection,
    opts: &mut SyncOptions<'_>,
    run_id: i64,
    now_ms: i64,
) -> Result<SyncSummary, SourceError> {
    let previous = high_water(conn, ID)?;
    let etag = last_etag(conn, ID)?;
    let lookback = i64::from(opts.days.clamp(1, 3650)) * DAY_MS;
    let start = previous
        .as_deref()
        .and_then(parse_ms)
        .unwrap_or(now_ms - lookback);
    // A cursor at/after `now` still gets a 1 s window so the boundary record
    // is re-read instead of skipped.
    let end = now_ms.max(start + 1_000);

    let mut records_in = 0i64;
    let mut upserted = 0i64;
    let mut rejected = 0i64;
    let mut cursor: Option<String> = None;
    let mut seen_etag = etag.clone();
    let mut not_modified = false;
    let mut first = true;

    'windows: for (ws, we) in windows(start, end) {
        let mut index = 0u32;
        let mut pages = 0u32;
        loop {
            pages += 1;
            let url = request_url(ws, we, index);
            if let Some(wait) = opts.throttle.poll(opts.clock.now_ms()) {
                opts.clock.sleep_ms(wait);
            }
            opts.throttle.acquire(opts.clock.now_ms());
            let resp = opts.fetcher.get(&FetchRequest {
                url: url.clone(),
                etag: if first { etag.clone() } else { None },
                last_modified: None,
            })?;
            first = false;
            if resp.status == 304 {
                not_modified = true;
                break 'windows;
            }
            if !(200..300).contains(&resp.status) {
                return Err(SourceError::Http(format!(
                    "GET {url} -> HTTP {}",
                    resp.status
                )));
            }
            let fetched_at = iso_at(opts.clock.now_ms());
            record_raw(
                conn,
                ID,
                &format!("cves:{ws}:{index}"),
                run_id,
                &fetched_at,
                &url,
                &resp.body,
            )?;
            if let Some(tag) = &resp.etag {
                seen_etag = Some(tag.clone());
            }
            let page: Page =
                serde_json::from_slice(&resp.body).map_err(|e| SourceError::Invalid {
                    feed: "nvd",
                    detail: e.to_string(),
                })?;
            let now = iso_at(now_ms);
            for entry in &page.vulnerabilities {
                records_in += 1;
                match ingest_one(conn, entry, &now)? {
                    Ingest::Changed(modified) => {
                        upserted += 1;
                        cursor = bump(cursor, modified);
                    }
                    Ingest::Unchanged(modified) => cursor = bump(cursor, modified),
                    Ingest::Rejected(reason, source_key) => {
                        reject(conn, run_id, ID, &source_key, reason, None, None)?;
                        rejected += 1;
                    }
                }
            }
            let per_page = page.results_per_page.max(1);
            let next = page.start_index.saturating_add(per_page);
            // Guard against a fetcher that ignores `startIndex` (e.g. a single
            // `--offline-fixture` file) or a server echoing the same page: without
            // this the loop spins to MAX_PAGES and, with the real clock, sleeps the
            // throttle interval on every iteration.
            if next <= index {
                break;
            }
            index = next;
            if page.vulnerabilities.is_empty() || index >= page.total_results || pages >= MAX_PAGES
            {
                break;
            }
        }
    }

    let source_version = cursor.or(previous);
    let status = if rejected > 0 {
        RunStatus::Partial
    } else {
        RunStatus::Ok
    };
    finish_run(
        conn,
        run_id,
        &RunFinish {
            status,
            finished_at: &iso_at(opts.clock.now_ms()),
            source_version: source_version.as_deref(),
            etag: seen_etag.as_deref(),
            last_modified: None,
            records_in,
            records_upserted: upserted,
            records_rejected: rejected,
            error: None,
        },
    )?;
    Ok(SyncSummary {
        source_id: ID,
        run_id,
        status,
        not_modified,
        records_in,
        records_upserted: upserted,
        records_rejected: rejected,
        source_version,
        stale: false,
        staleness_hours: None,
    })
}

/// Split `[start, end)` into windows of at most [`MAX_WINDOW_DAYS`] days.
fn windows(start_ms: i64, end_ms: i64) -> Vec<(i64, i64)> {
    let step = i64::from(MAX_WINDOW_DAYS) * DAY_MS;
    let mut out = Vec::new();
    let mut cur = start_ms;
    while cur < end_ms {
        let next = (cur + step).min(end_ms);
        out.push((cur, next));
        cur = next;
    }
    out
}

/// `YYYY-MM-DDTHH:MM:SS.000+00:00`, the timestamp form NVD 2.0 accepts.
fn nvd_time(ms: i64) -> String {
    let iso = Timestamp::from_unix_secs(ms.div_euclid(1000)).to_rfc3339();
    format!("{}.000+00:00", iso.trim_end_matches('Z'))
}

fn request_url(start_ms: i64, end_ms: i64, start_index: u32) -> String {
    let enc = |s: String| s.replace(':', "%3A").replace('+', "%2B");
    format!(
        "{API_URL}?lastModStartDate={}&lastModEndDate={}&startIndex={start_index}&resultsPerPage={RESULTS_PER_PAGE}",
        enc(nvd_time(start_ms)),
        enc(nvd_time(end_ms)),
    )
}

fn parse_ms(s: &str) -> Option<i64> {
    Timestamp::parse_rfc3339(s).map(|t| t.unix_secs * 1000)
}

fn bump(cursor: Option<String>, modified: String) -> Option<String> {
    Some(match cursor {
        Some(c) if c >= modified => c,
        _ => modified,
    })
}

// ---------------------------------------------------------------------------
// One CVE record
// ---------------------------------------------------------------------------

enum Ingest {
    Changed(String),
    Unchanged(String),
    Rejected(&'static str, String),
}

fn ingest_one(conn: &Connection, entry: &VulnEntry, now: &str) -> Result<Ingest, SourceError> {
    let cve = &entry.cve;
    if !is_cve_id(&cve.id) {
        return Ok(Ingest::Rejected("invalid cve_id", cve.id.clone()));
    }
    let Some(description) = english(&cve.descriptions) else {
        return Ok(Ingest::Rejected(
            "missing english description",
            cve.id.clone(),
        ));
    };
    let Some(modified) = cve
        .last_modified
        .as_deref()
        .and_then(Timestamp::parse_rfc3339)
        .map(|t| t.to_rfc3339())
    else {
        return Ok(Ingest::Rejected(
            "missing or invalid lastModified",
            cve.id.clone(),
        ));
    };

    let metrics = cve.metrics.as_ref();
    let v31 = metrics.and_then(|m| pick(&m.cvss_metric_v31));
    let v40 = metrics.and_then(|m| pick(&m.cvss_metric_v40));
    let score = |m: Option<&Metric>| m.and_then(|m| m.cvss_data.base_score);
    let vector = |m: Option<&Metric>| m.and_then(|m| m.cvss_data.vector_string.clone());
    let severity = v40
        .and_then(|m| m.cvss_data.base_severity.clone())
        .or_else(|| v31.and_then(|m| m.cvss_data.base_severity.clone()));
    let cvss_source = v40
        .or(v31)
        .and_then(|m| m.source.clone())
        .unwrap_or_else(|| "nvd".into());
    let state = state_of(cve.vuln_status.as_deref());
    let cwe_ids = cwe_ids(cve);
    let affected = affected_rows(cve);
    let refs: Vec<(&str, String)> = cve
        .references
        .iter()
        .map(|r| {
            (
                r.url.as_str(),
                serde_json::to_string(&r.tags).unwrap_or_default(),
            )
        })
        .collect();

    let content = serde_json::json!({
        "cve_id": cve.id,
        "state": state,
        "description": description,
        "published": cve.published,
        "modified": modified,
        "cvss_v31_score": score(v31),
        "cvss_v31_vector": vector(v31),
        "cvss_v40_score": score(v40),
        "cvss_v40_vector": vector(v40),
        "severity": severity,
        "cwe_ids": cwe_ids,
        "affected": affected.iter().map(|a| serde_json::json!({
            "package": a.canonical,
            "criteria": a.criteria,
            "start_incl": a.start_incl,
            "start_excl": a.start_excl,
            "end_incl": a.end_incl,
            "end_excl": a.end_excl,
            "vulnerable": a.vulnerable,
        })).collect::<Vec<_>>(),
        "references": refs.iter().map(|(u, t)| serde_json::json!({"url": u, "tags": t}))
            .collect::<Vec<_>>(),
    });
    let hash = content_hash(
        &serde_json::to_vec(&content).map_err(|e| SourceError::Invalid {
            feed: "nvd",
            detail: e.to_string(),
        })?,
    );

    let tx = conn.unchecked_transaction()?;
    let changed = tx.execute(
        "INSERT INTO cve (cve_id, state, description, published_at, modified_at,
                          cvss_v31_score, cvss_v31_vector, cvss_v40_score, cvss_v40_vector,
                          cvss_source, severity, cwe_ids, content_hash, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(cve_id) DO UPDATE SET
           state = excluded.state,
           description = excluded.description,
           published_at = excluded.published_at,
           modified_at = excluded.modified_at,
           cvss_v31_score = excluded.cvss_v31_score,
           cvss_v31_vector = excluded.cvss_v31_vector,
           cvss_v40_score = excluded.cvss_v40_score,
           cvss_v40_vector = excluded.cvss_v40_vector,
           cvss_source = excluded.cvss_source,
           severity = excluded.severity,
           cwe_ids = excluded.cwe_ids,
           content_hash = excluded.content_hash,
           updated_at = excluded.updated_at
         WHERE excluded.content_hash <> cve.content_hash",
        params![
            cve.id,
            state,
            description,
            cve.published,
            modified,
            score(v31),
            vector(v31),
            score(v40),
            vector(v40),
            cvss_source,
            severity,
            serde_json::to_string(&cwe_ids).unwrap_or_else(|_| "[]".into()),
            hash,
            now,
        ],
    )? > 0;

    tx.execute(
        "INSERT INTO cve_source (cve_id, source_id, source_record_id, record_hash, source_modified)
         VALUES (?1, ?2, ?1, ?3, ?4)
         ON CONFLICT(cve_id, source_id, source_record_id) DO UPDATE SET
           record_hash = excluded.record_hash,
           source_modified = excluded.source_modified
         WHERE excluded.record_hash <> cve_source.record_hash",
        params![cve.id, ID, hash, modified],
    )?;
    if !changed {
        // Identical upstream content: no child rewrite, no `updated_at` bump.
        tx.commit()?;
        return Ok(Ingest::Unchanged(modified));
    }

    // Replace this source's child rows wholesale: NVD owns them.
    tx.execute("DELETE FROM affected WHERE cve_id = ?1", params![cve.id])?;
    tx.execute("DELETE FROM cve_cwe WHERE cve_id = ?1", params![cve.id])?;
    tx.execute("DELETE FROM reference WHERE cve_id = ?1", params![cve.id])?;

    for cwe in &cwe_ids {
        tx.execute(
            "INSERT OR IGNORE INTO cwe (cwe_id) VALUES (?1)",
            params![cwe],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO cve_cwe (cve_id, cwe_id) VALUES (?1, ?2)",
            params![cve.id, cwe],
        )?;
    }

    for a in &affected {
        tx.execute(
            "INSERT INTO product (vendor, product, canonical, cpe_prefix)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(canonical) DO NOTHING",
            params![a.vendor, a.product, a.canonical, a.prefix],
        )?;
        let product_id: i64 = tx.query_row(
            "SELECT product_id FROM product WHERE canonical = ?1",
            params![a.canonical],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO affected (cve_id, product_id, source_id, ecosystem, package,
                                   version_start_incl, version_start_excl,
                                   version_end_incl, version_end_excl, range_expr, vulnerable)
             VALUES (?1, ?2, ?3, 'cpe', ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                cve.id,
                product_id,
                ID,
                a.canonical,
                a.start_incl,
                a.start_excl,
                a.end_incl,
                a.end_excl,
                a.range_expr(),
                a.vulnerable,
            ],
        )?;
    }

    for (url, tags) in &refs {
        tx.execute(
            "INSERT OR REPLACE INTO reference (cve_id, url, tags) VALUES (?1, ?2, ?3)",
            params![cve.id, url, tags],
        )?;
    }

    let mut products: Vec<&str> = affected.iter().map(|a| a.canonical.as_str()).collect();
    products.sort_unstable();
    products.dedup();
    tx.execute(
        "INSERT INTO cve_search (cve_id, description, products, cwe_text, refs)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(cve_id) DO UPDATE SET
           description = excluded.description,
           products = excluded.products,
           cwe_text = excluded.cwe_text,
           refs = excluded.refs",
        params![
            cve.id,
            description,
            products.join(" "),
            cwe_ids.join(" "),
            cve.references
                .iter()
                .map(|r| r.url.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        ],
    )?;
    tx.commit()?;
    Ok(Ingest::Changed(modified))
}

struct Affected {
    vendor: String,
    product: String,
    canonical: String,
    prefix: String,
    criteria: String,
    start_incl: Option<String>,
    start_excl: Option<String>,
    end_incl: Option<String>,
    end_excl: Option<String>,
    vulnerable: bool,
}

impl Affected {
    /// Stable natural key for `affected.range_expr`.
    fn range_expr(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.criteria,
            self.start_incl.as_deref().unwrap_or(""),
            self.start_excl.as_deref().unwrap_or(""),
            self.end_incl.as_deref().unwrap_or(""),
            self.end_excl.as_deref().unwrap_or(""),
        )
    }
}

fn affected_rows(cve: &Cve) -> Vec<Affected> {
    let mut out = Vec::new();
    for config in &cve.configurations {
        for node in &config.nodes {
            for m in &node.cpe_match {
                // Unparseable criteria are not a CVE-level defect: skip the
                // match, keep the record.
                let Ok(cpe) = Cpe23::parse(&m.criteria) else {
                    continue;
                };
                if cpe.vendor.is_empty() || cpe.product.is_empty() {
                    continue;
                }
                out.push(Affected {
                    vendor: cpe.vendor.clone(),
                    product: cpe.product.clone(),
                    canonical: format!(
                        "{}:{}",
                        cpe.vendor.to_ascii_lowercase(),
                        cpe.product.to_ascii_lowercase()
                    ),
                    prefix: format!("cpe:2.3:{}:{}:{}", cpe.part, cpe.vendor, cpe.product),
                    criteria: m.criteria.clone(),
                    start_incl: m.version_start_including.clone(),
                    start_excl: m.version_start_excluding.clone(),
                    end_incl: m.version_end_including.clone(),
                    end_excl: m.version_end_excluding.clone(),
                    vulnerable: m.vulnerable.unwrap_or(true),
                });
            }
        }
    }
    out
}

fn pick(list: &[Metric]) -> Option<&Metric> {
    list.iter()
        .find(|m| m.kind.as_deref() == Some("Primary"))
        .or_else(|| list.first())
}

fn english(values: &[LangValue]) -> Option<&str> {
    values
        .iter()
        .find(|v| v.lang.as_deref() == Some("en"))
        .and_then(|v| v.value.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn cwe_ids(cve: &Cve) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for weakness in &cve.weaknesses {
        for d in &weakness.description {
            let Some(v) = d.value.as_deref().map(str::trim) else {
                continue;
            };
            if is_cwe_id(v) && !out.iter().any(|e| e == v) {
                out.push(v.to_string());
            }
        }
    }
    out
}

fn is_cwe_id(v: &str) -> bool {
    v.strip_prefix("CWE-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn is_cve_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && num.len() >= 4
        && num.bytes().all(|b| b.is_ascii_digit())
}

fn state_of(status: Option<&str>) -> &'static str {
    match status.map(str::trim) {
        Some("Rejected") => "REJECTED",
        Some("Disputed") => "DISPUTED",
        Some("Reserved") => "RESERVED",
        _ => "PUBLISHED",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_are_at_most_120_days_and_tile_the_range() {
        let start = 0;
        let end = 300 * DAY_MS;
        let w = windows(start, end);
        assert_eq!(w.len(), 3);
        assert_eq!(w[0], (0, 120 * DAY_MS));
        assert_eq!(w[2].1, end);
        for pair in w.windows(2) {
            assert_eq!(pair[0].1, pair[1].0, "windows must not overlap");
        }
    }

    #[test]
    fn url_carries_encoded_nvd_timestamps() {
        let url = request_url(0, DAY_MS, 40);
        assert!(url.contains("lastModStartDate=1970-01-01T00%3A00%3A00.000%2B00%3A00"));
        assert!(url.contains("lastModEndDate=1970-01-02T00%3A00%3A00.000%2B00%3A00"));
        assert!(url.contains("startIndex=40"));
        assert!(url.contains("resultsPerPage=2000"));
    }

    #[test]
    fn cve_id_validation() {
        assert!(is_cve_id("CVE-2026-0001"));
        assert!(!is_cve_id("CVE-26-0001"));
        assert!(!is_cve_id("CVE-2026-12"));
        assert!(!is_cve_id("cve-2026-0001"));
    }
}
