//! CISA Known Exploited Vulnerabilities (KEV) ingest (B3).
//!
//! Feed: <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>
//! (public domain, CC0). KEV only sets the `kev*` columns on an existing `cve`
//! row; it never fabricates a CVE row. NVD (or another identity source) owns
//! `cve` rows, so an entry whose CVE is not present locally is counted in
//! `records_in` but not upserted (merge precedence, raw 04 section 6:
//! "KEV = CISA only").
//!
//! Keying: `cveID` + `catalogVersion`. The catalog version is persisted as
//! `ingest_run.source_version`; re-ingesting the same version is a no-op
//! (0 upserts) but still records a run.

use super::{
    begin_run, ensure_source, finish_run, high_water, iso_at, last_etag, record_raw, reject,
    RunFinish, RunStatus, Source, SourceError, SyncOptions, SyncSummary,
};
use rusqlite::{params, Connection};
use serde::Deserialize;

pub const ID: &str = "kev";
pub const FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// CISA KEV license (public domain dedication).
pub const LICENSE_URL: &str = "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt";
/// Daily cadence.
const MIN_INTERVAL_S: i64 = 86_400;

#[derive(Debug, Deserialize)]
struct Catalog {
    #[serde(rename = "catalogVersion")]
    catalog_version: String,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Deserialize)]
struct Vulnerability {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(default, rename = "dateAdded")]
    date_added: Option<String>,
    #[serde(default, rename = "knownRansomwareCampaignUse")]
    known_ransomware_campaign_use: Option<String>,
}

/// `CVE-YYYY-NNNN` with a 4-digit year and a 4-or-more digit sequence.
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
    not_modified: bool,
    records_in: i64,
    records_upserted: i64,
    records_rejected: i64,
    source_version: Option<String>,
    etag: Option<String>,
}

pub struct Kev;

impl Source for Kev {
    fn id(&self) -> &'static str {
        ID
    }
    fn attribution(&self) -> &'static str {
        super::KEV_ATTRIBUTION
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
            "CC0-1.0",
            Some(LICENSE_URL),
            Some(super::KEV_ATTRIBUTION),
            Some(LICENSE_URL),
            MIN_INTERVAL_S,
        )?;

        let now = opts.clock.now_ms();
        let run_id = begin_run(conn, ID, &iso_at(now))?;

        let outcome: Result<Outcome, SourceError> = (|| {
            let req = super::FetchRequest {
                url: FEED_URL.to_string(),
                etag: last_etag(conn, ID)?,
                last_modified: None,
            };
            opts.throttle.acquire(now);
            let resp = opts.fetcher.get(&req)?;
            let etag = resp.etag.clone();

            if resp.status == 304 {
                return Ok(Outcome {
                    status: RunStatus::Ok,
                    not_modified: true,
                    records_in: 0,
                    records_upserted: 0,
                    records_rejected: 0,
                    source_version: None,
                    etag,
                });
            }
            if resp.status != 200 {
                return Err(SourceError::Http(format!(
                    "unexpected HTTP status {}",
                    resp.status
                )));
            }

            let catalog: Catalog =
                serde_json::from_slice(&resp.body).map_err(|e| SourceError::Invalid {
                    feed: "kev",
                    detail: e.to_string(),
                })?;

            record_raw(
                conn,
                ID,
                &catalog.catalog_version,
                run_id,
                &iso_at(now),
                FEED_URL,
                &resp.body,
            )?;

            let records_in = catalog.vulnerabilities.len() as i64;

            // Same catalog already ingested: record the run, change nothing.
            if high_water(conn, ID)?.as_deref() == Some(catalog.catalog_version.as_str()) {
                return Ok(Outcome {
                    status: RunStatus::Ok,
                    not_modified: false,
                    records_in,
                    records_upserted: 0,
                    records_rejected: 0,
                    source_version: Some(catalog.catalog_version),
                    etag,
                });
            }

            let updated_at = iso_at(now);
            let mut records_upserted = 0i64;
            let mut records_rejected = 0i64;
            for vuln in &catalog.vulnerabilities {
                if !valid_cve_id(&vuln.cve_id) {
                    reject(
                        conn,
                        run_id,
                        ID,
                        &vuln.cve_id,
                        "invalid cve_id",
                        Some("expected CVE-YYYY-NNNN"),
                        None,
                    )?;
                    records_rejected += 1;
                    continue;
                }
                let changed = conn.execute(
                    "UPDATE cve
                        SET kev = 1, kev_date_added = ?2, kev_ransomware = ?3, updated_at = ?4
                      WHERE cve_id = ?1",
                    params![
                        vuln.cve_id,
                        vuln.date_added,
                        vuln.known_ransomware_campaign_use,
                        updated_at
                    ],
                )?;
                records_upserted += changed as i64;
            }

            Ok(Outcome {
                status: RunStatus::Ok,
                not_modified: false,
                records_in,
                records_upserted,
                records_rejected,
                source_version: Some(catalog.catalog_version),
                etag,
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
                        etag: o.etag.as_deref(),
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
                    not_modified: o.not_modified,
                    records_in: o.records_in,
                    records_upserted: o.records_upserted,
                    records_rejected: o.records_rejected,
                    source_version: o.source_version,
                    stale: false,
                    staleness_hours: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cve_ids() {
        assert!(valid_cve_id("CVE-2021-44228"));
        assert!(valid_cve_id("CVE-2024-123456"));
        assert!(!valid_cve_id("CVE-21-44228"));
        assert!(!valid_cve_id("CVE-2021-123"));
        assert!(!valid_cve_id("CVE-2021-ABCDE"));
        assert!(!valid_cve_id("cve-2021-44228"));
        assert!(!valid_cve_id("CVE-2021-44228-1"));
    }
}
