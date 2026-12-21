//! FIRST EPSS bulk CSV (gzip) ingest (B3).
//!
//! Feed: <https://epss.empiricalsecurity.com/epss_scores-current.csv.gz>.
//! No explicit redistribution license: attribute, never vendor (see
//! [`super::EPSS_ATTRIBUTION`]). The bulk CSV is for mirroring; the FIRST API
//! is lookup-only, so we only ever fetch this one file.
//!
//! Body is gzip by default; plain CSV is also accepted (gzip magic `1f 8b`
//! decides), which keeps offline fixtures readable. Only CVEs already present
//! locally are stored — EPSS never creates CVE rows (FIRST owns EPSS only).
//!
//! Staleness is surfaced, never silently reused: `score_date` older than
//! [`STALE_AFTER_HOURS`] sets [`SyncSummary::stale`]; the history row keeps its
//! true `as_of` (history stays truthful), and a newer stored `cve.epss` is
//! never overwritten by an older feed.

use super::{
    begin_run, ensure_source, finish_run, iso_at, parse_date_ms, record_raw, reject, RunFinish,
    RunStatus, Source, SourceError, SyncOptions, SyncSummary,
};
use flate2::read::GzDecoder;
use rusqlite::{params, Connection};
use std::io::Read;

pub const ID: &str = "epss";
pub const FEED_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
/// Bulk CSV has no explicit license; attribution-only, do not vendor.
pub const LICENSE: &str = "proprietary-attribution";
pub const TERMS_URL: &str = "https://www.first.org/epss/data";
/// Default staleness tolerance before `as_of` is surfaced as stale.
pub const STALE_AFTER_HOURS: i64 = 36;
const MIN_INTERVAL_S: i64 = 86_400;

/// Parsed EPSS header metadata.
#[derive(Debug, Default, PartialEq, Eq)]
struct Header {
    model_version: Option<String>,
    score_date: Option<String>,
}

/// Extract `model_version` and `score_date` from `#k:v,k:v` comment lines.
fn parse_header(text: &str) -> Header {
    let mut h = Header::default();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix('#') else {
            continue;
        };
        for field in rest.split(',') {
            let Some((key, value)) = field.split_once(':') else {
                continue;
            };
            match key.trim() {
                "model_version" => h.model_version = Some(value.trim().to_string()),
                "score_date" => {
                    // `2026-12-20T00:00:00+0000` or `2026-12-20` -> `YYYY-MM-DD`.
                    let v = value.trim();
                    h.score_date = Some(v.get(..10).unwrap_or(v).to_string());
                }
                _ => {}
            }
        }
    }
    h
}

fn decompress(body: &[u8]) -> Result<String, SourceError> {
    let bytes = if body.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        GzDecoder::new(body)
            .read_to_end(&mut out)
            .map_err(|e| SourceError::Invalid {
                feed: "epss",
                detail: format!("gzip decode: {e}"),
            })?;
        out
    } else {
        body.to_vec()
    };
    String::from_utf8(bytes).map_err(|e| SourceError::Invalid {
        feed: "epss",
        detail: format!("utf8: {e}"),
    })
}

fn valid_cve_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let (Some(year), Some(seq), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
}

struct Outcome {
    status: RunStatus,
    records_in: i64,
    records_upserted: i64,
    records_rejected: i64,
    source_version: Option<String>,
    stale: bool,
    staleness_hours: Option<i64>,
}

pub struct Epss;

impl Source for Epss {
    fn id(&self) -> &'static str {
        ID
    }
    fn attribution(&self) -> &'static str {
        super::EPSS_ATTRIBUTION
    }

    fn sync(
        &self,
        conn: &Connection,
        opts: &mut SyncOptions<'_>,
    ) -> Result<SyncSummary, SourceError> {
        ensure_source(
            conn,
            ID,
            FEED_URL,
            LICENSE,
            None,
            Some(super::EPSS_ATTRIBUTION),
            Some(TERMS_URL),
            MIN_INTERVAL_S,
        )?;

        let now = opts.clock.now_ms();
        let run_id = begin_run(conn, ID, &iso_at(now))?;

        let outcome: Result<Outcome, SourceError> = (|| {
            let req = super::FetchRequest {
                url: FEED_URL.to_string(),
                etag: None,
                last_modified: None,
            };
            opts.throttle.acquire(now);
            let resp = opts.fetcher.get(&req)?;
            if resp.status != 200 {
                return Err(SourceError::Http(format!(
                    "unexpected HTTP status {}",
                    resp.status
                )));
            }

            let text = decompress(&resp.body)?;
            let header = parse_header(&text);
            let as_of = header
                .score_date
                .clone()
                .ok_or_else(|| SourceError::Invalid {
                    feed: "epss",
                    detail: "missing score_date in header".into(),
                })?;
            let model = header.model_version.clone().unwrap_or_default();

            record_raw(conn, ID, &as_of, run_id, &iso_at(now), FEED_URL, &resp.body)?;

            let as_of_ms = parse_date_ms(&as_of);
            let (stale, staleness_hours) = match as_of_ms {
                Some(ms) => {
                    let hours = (now - ms).max(0) / 3_600_000;
                    (hours > STALE_AFTER_HOURS, Some(hours))
                }
                None => (false, None),
            };

            let mut records_in = 0i64;
            let mut records_upserted = 0i64;
            let mut records_rejected = 0i64;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with("cve,") {
                    continue;
                }
                records_in += 1;
                let cols: Vec<&str> = line.split(',').collect();
                let cve_id = cols.first().copied().unwrap_or("");
                if cols.len() != 3 || !valid_cve_id(cve_id) {
                    reject(
                        conn,
                        run_id,
                        ID,
                        cve_id,
                        "invalid epss row",
                        Some("expected cve,epss,percentile"),
                        None,
                    )?;
                    records_rejected += 1;
                    continue;
                }
                let (Ok(epss), Ok(percentile)) =
                    (cols[1].trim().parse::<f64>(), cols[2].trim().parse::<f64>())
                else {
                    reject(
                        conn,
                        run_id,
                        ID,
                        cve_id,
                        "invalid epss score",
                        Some(line),
                        None,
                    )?;
                    records_rejected += 1;
                    continue;
                };
                if !(0.0..=1.0).contains(&epss) || !(0.0..=1.0).contains(&percentile) {
                    reject(
                        conn,
                        run_id,
                        ID,
                        cve_id,
                        "epss out of range",
                        Some(line),
                        None,
                    )?;
                    records_rejected += 1;
                    continue;
                }

                // Only store for CVEs already present locally; EPSS never
                // creates CVE rows.
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM cve WHERE cve_id = ?1)",
                    params![cve_id],
                    |r| r.get(0),
                )?;
                if !exists {
                    continue;
                }

                conn.execute(
                    "INSERT INTO epss_history (cve_id, as_of, epss, percentile, model_version)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(cve_id, as_of) DO UPDATE SET
                       epss = excluded.epss,
                       percentile = excluded.percentile,
                       model_version = excluded.model_version",
                    params![cve_id, as_of, epss, percentile, model],
                )?;
                // Never overwrite a newer score with an older feed.
                conn.execute(
                    "UPDATE cve
                        SET epss = ?2, epss_percentile = ?3, epss_date = ?4, epss_model = ?5
                      WHERE cve_id = ?1
                        AND (epss_date IS NULL OR epss_date <= ?4)",
                    params![cve_id, epss, percentile, as_of, model],
                )?;
                records_upserted += 1;
            }

            Ok(Outcome {
                status: RunStatus::Ok,
                records_in,
                records_upserted,
                records_rejected,
                source_version: Some(as_of),
                stale,
                staleness_hours,
            })
        })();

        match outcome {
            Ok(o) => {
                finish_run(
                    conn,
                    run_id,
                    &RunFinish {
                        status: o.status,
                        finished_at: &iso_at(now),
                        source_version: o.source_version.as_deref(),
                        records_in: o.records_in,
                        records_upserted: o.records_upserted,
                        records_rejected: o.records_rejected,
                        ..Default::default()
                    },
                )?;
                Ok(SyncSummary {
                    source_id: ID,
                    run_id,
                    status: o.status,
                    not_modified: false,
                    records_in: o.records_in,
                    records_upserted: o.records_upserted,
                    records_rejected: o.records_rejected,
                    source_version: o.source_version,
                    stale: o.stale,
                    staleness_hours: o.staleness_hours,
                })
            }
            Err(err) => {
                let message = err.to_string();
                finish_run(
                    conn,
                    run_id,
                    &RunFinish {
                        status: RunStatus::Failed,
                        finished_at: &iso_at(now),
                        error: Some(&message),
                        ..Default::default()
                    },
                )?;
                Err(err)
            }
        }
    }
}

/// Newest EPSS `as_of` in history and its staleness against `now_ms`.
///
/// `None` when history is empty. Convenience over [`super::status`].
pub fn epss_staleness(conn: &Connection, now_ms: i64) -> Result<Option<i64>, SourceError> {
    let as_of: Option<String> = conn
        .query_row("SELECT MAX(as_of) FROM epss_history", [], |r| r.get(0))
        .ok()
        .flatten();
    Ok(as_of
        .and_then(|d| parse_date_ms(&d))
        .map(|ms| (now_ms - ms).max(0) / 3_600_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_variants() {
        let h = parse_header("#model_version:v2026.06.15,score_date:2026-12-20T00:00:00+0000\n");
        assert_eq!(h.model_version.as_deref(), Some("v2026.06.15"));
        assert_eq!(h.score_date.as_deref(), Some("2026-12-20"));
        let plain = parse_header("#model_version:v1,score_date:2026-12-01\n");
        assert_eq!(plain.score_date.as_deref(), Some("2026-12-01"));
    }

    #[test]
    fn validates_cve_ids() {
        assert!(valid_cve_id("CVE-2021-44228"));
        assert!(!valid_cve_id("CVE-2021-123"));
        assert!(!valid_cve_id("not-a-cve"));
    }
}
