//! Global CVE feed sources (NVD 2.0, CISA KEV, FIRST EPSS) and the shared
//! scaffolding they need: injectable clock, request throttle, transport
//! abstraction, and `raw_record` / `ingest_run` / `quarantine` bookkeeping.
//!
//! Network access is confined to [`HttpFetcher`]. Every test drives a
//! [`ScriptedFetcher`] or [`FileFetcher`], so unit tests never touch the wire.

pub mod epss;
pub mod kev;
pub mod nvd;

use crate::store::{content_hash, quarantine, NewQuarantine, StoreError};
use deep_eye_core::timeutil::Timestamp;
use rusqlite::{params, Connection};
use serde::Serialize;

/// Attribution NVD requires wherever its data is presented.
pub const NVD_ATTRIBUTION: &str =
    "This product uses data from the NVD API but is not endorsed or certified by the NVD.";

/// CISA KEV is CC0; credit kept for provenance.
pub const KEV_ATTRIBUTION: &str =
    "CISA Known Exploited Vulnerabilities catalog (public domain, CC0).";

/// EPSS has no explicit redistribution license; attribute, do not vendor.
pub const EPSS_ATTRIBUTION: &str = "EPSS scores courtesy of FIRST (https://www.first.org/epss).";

/// `ingest_run.status` values (see `schema.sql` CHECK).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RunStatus {
    Running,
    #[default]
    Ok,
    Partial,
    Failed,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RunStatus::Running => "running",
            RunStatus::Ok => "ok",
            RunStatus::Partial => "partial",
            RunStatus::Failed => "failed",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("http error: {0}")]
    Http(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid {feed} payload: {detail}")]
    Invalid { feed: &'static str, detail: String },
    #[error("{0}")]
    Unavailable(&'static str),
}

// ---------------------------------------------------------------------------
// Clock: injectable so throttle tests never sleep.
// ---------------------------------------------------------------------------

/// Monotonic-ish wall clock in milliseconds since the Unix epoch.
pub trait Clock {
    fn now_ms(&self) -> i64;

    /// Block until `ms` have elapsed. Sources call this when the throttle
    /// asks them to wait, so a test clock can skip the wait entirely.
    fn sleep_ms(&self, ms: i64) {
        std::thread::sleep(std::time::Duration::from_millis(ms.max(0) as u64));
    }
}

/// Real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        Timestamp::now().unix_secs * 1000
    }
}

/// Test clock: starts at `start_ms`, advanced explicitly by the test.
pub struct ManualClock {
    now_ms: std::cell::Cell<i64>,
}

impl ManualClock {
    pub fn new(start_ms: i64) -> Self {
        Self {
            now_ms: std::cell::Cell::new(start_ms),
        }
    }

    pub fn advance(&self, ms: i64) {
        self.now_ms.set(self.now_ms.get() + ms);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.get()
    }

    /// Virtual time: the wait costs nothing and is observable afterwards.
    fn sleep_ms(&self, ms: i64) {
        self.advance(ms.max(0));
    }
}

// ---------------------------------------------------------------------------
// Throttle
// ---------------------------------------------------------------------------

/// Minimum spacing between requests, checked against an injected clock.
///
/// `poll` reports how long the caller still has to wait; `acquire` records a
/// request at `now_ms`. Nothing here sleeps, so tests assert the schedule.
#[derive(Debug, Clone)]
pub struct Throttle {
    min_interval_ms: i64,
    next_allowed_ms: i64,
}

/// NVD keyless limit: 5 requests per rolling 30 s.
pub const NVD_KEYLESS: (u32, i64) = (5, 30_000);
/// NVD keyed limit: 50 requests per rolling 30 s.
pub const NVD_KEYED: (u32, i64) = (50, 30_000);

impl Throttle {
    pub fn new(min_interval_ms: i64) -> Self {
        Self {
            min_interval_ms,
            next_allowed_ms: i64::MIN,
        }
    }

    /// Spread `requests` evenly over `window_ms` (NVD: 5/30 s -> 6 s spacing).
    pub fn from_rate(requests: u32, window_ms: i64) -> Self {
        Self::new(window_ms / i64::from(requests.max(1)))
    }

    pub fn nvd(has_api_key: bool) -> Self {
        let (req, window) = if has_api_key { NVD_KEYED } else { NVD_KEYLESS };
        Self::from_rate(req, window)
    }

    /// Milliseconds still to wait before the next request, if any.
    pub fn poll(&self, now_ms: i64) -> Option<i64> {
        (now_ms < self.next_allowed_ms).then(|| self.next_allowed_ms - now_ms)
    }

    /// Record that a request is being issued at `now_ms`.
    pub fn acquire(&mut self, now_ms: i64) {
        self.next_allowed_ms = now_ms.max(self.next_allowed_ms) + self.min_interval_ms;
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FetchResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

impl FetchResponse {
    pub fn not_modified() -> Self {
        Self {
            status: 304,
            body: Vec::new(),
            etag: None,
            last_modified: None,
        }
    }
}

pub trait Fetcher {
    fn get(&self, req: &FetchRequest) -> Result<FetchResponse, SourceError>;
}

/// Blocking HTTPS client. The only path that opens a socket.
pub struct HttpFetcher {
    client: reqwest::blocking::Client,
    api_key: Option<String>,
}

impl HttpFetcher {
    pub fn new(api_key: Option<String>) -> Result<Self, SourceError> {
        let client = reqwest::blocking::Client::builder()
            .user_agent(concat!("deep-eye/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .map_err(|e| SourceError::Http(e.to_string()))?;
        Ok(Self { client, api_key })
    }
}

impl Fetcher for HttpFetcher {
    fn get(&self, req: &FetchRequest) -> Result<FetchResponse, SourceError> {
        let mut r = self.client.get(&req.url);
        if let Some(etag) = &req.etag {
            r = r.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        if let Some(lm) = &req.last_modified {
            r = r.header(reqwest::header::IF_MODIFIED_SINCE, lm);
        }
        if let Some(key) = &self.api_key {
            r = r.header("apiKey", key);
        }
        let resp = r.send().map_err(|e| SourceError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        let header = |name: reqwest::header::HeaderName| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        };
        let etag = header(reqwest::header::ETAG);
        let last_modified = header(reqwest::header::LAST_MODIFIED);
        let body = resp
            .bytes()
            .map_err(|e| SourceError::Http(e.to_string()))?
            .to_vec();
        Ok(FetchResponse {
            status,
            body,
            etag,
            last_modified,
        })
    }
}

/// Canned responses, one per call; records the requests for assertions.
pub struct ScriptedFetcher {
    responses: std::cell::RefCell<std::collections::VecDeque<FetchResponse>>,
    requests: std::cell::RefCell<Vec<FetchRequest>>,
}

impl ScriptedFetcher {
    pub fn new(responses: impl IntoIterator<Item = FetchResponse>) -> Self {
        Self {
            responses: std::cell::RefCell::new(responses.into_iter().collect()),
            requests: std::cell::RefCell::new(Vec::new()),
        }
    }

    pub fn requests(&self) -> Vec<FetchRequest> {
        self.requests.borrow().clone()
    }
}

impl Fetcher for ScriptedFetcher {
    fn get(&self, req: &FetchRequest) -> Result<FetchResponse, SourceError> {
        self.requests.borrow_mut().push(req.clone());
        self.responses
            .borrow_mut()
            .pop_front()
            .ok_or(SourceError::Unavailable("scripted fetcher exhausted"))
    }
}

/// `--offline-fixture PATH`: serve one recorded payload for every request.
pub struct FileFetcher {
    path: std::path::PathBuf,
}

impl FileFetcher {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl Fetcher for FileFetcher {
    fn get(&self, _req: &FetchRequest) -> Result<FetchResponse, SourceError> {
        Ok(FetchResponse {
            status: 200,
            body: std::fs::read(&self.path)?,
            etag: None,
            last_modified: None,
        })
    }
}

// ---------------------------------------------------------------------------
// Options + summary
// ---------------------------------------------------------------------------

/// Per-sync inputs shared by all sources.
pub struct SyncOptions<'a> {
    pub fetcher: &'a dyn Fetcher,
    pub clock: &'a dyn Clock,
    pub throttle: &'a mut Throttle,
    /// Lookback window in days (NVD `lastModStartDate`); clamped to <= 120.
    pub days: u32,
}

/// Result of one source sync, mirrored into `ingest_run`.
#[derive(Debug, Clone, Serialize)]
pub struct SyncSummary {
    pub source_id: &'static str,
    pub run_id: i64,
    pub status: RunStatus,
    /// Upstream answered 304: nothing fetched, run is still `ok`.
    pub not_modified: bool,
    pub records_in: i64,
    pub records_upserted: i64,
    pub records_rejected: i64,
    pub source_version: Option<String>,
    /// Set when the data timestamp is older than the caller's tolerance.
    pub stale: bool,
    pub staleness_hours: Option<i64>,
}

/// One row per source for `deep-eye vulndb status`.
#[derive(Debug, Clone, Serialize)]
pub struct SourceStatus {
    pub source_id: String,
    pub attribution: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub status: Option<String>,
    pub records_in: i64,
    pub records_upserted: i64,
    pub records_rejected: i64,
    pub source_version: Option<String>,
    pub staleness_hours: Option<i64>,
}

/// A source that can ingest into the local catalog.
pub trait Source {
    fn id(&self) -> &'static str;
    fn attribution(&self) -> &'static str;
    fn sync(
        &self,
        conn: &Connection,
        opts: &mut SyncOptions<'_>,
    ) -> Result<SyncSummary, SourceError>;
}

/// Every implemented source, in dependency order.
pub const ALL: [&dyn Source; 3] = [&nvd::Nvd, &kev::Kev, &epss::Epss];

// ---------------------------------------------------------------------------
// Bookkeeping writers
// ---------------------------------------------------------------------------

/// Upsert the static `source` row (also carries the attribution obligation).
#[allow(clippy::too_many_arguments)]
pub fn ensure_source(
    conn: &Connection,
    source_id: &str,
    home_url: &str,
    license: &str,
    license_url: Option<&str>,
    attribution: Option<&str>,
    terms_url: Option<&str>,
    min_interval_s: i64,
) -> Result<(), SourceError> {
    conn.execute(
        "INSERT INTO source (source_id, home_url, license, license_url, attribution,
                             enabled, min_interval_s, terms_url)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)
         ON CONFLICT(source_id) DO UPDATE SET
           home_url = excluded.home_url,
           license = excluded.license,
           license_url = excluded.license_url,
           attribution = excluded.attribution,
           enabled = excluded.enabled,
           min_interval_s = excluded.min_interval_s,
           terms_url = excluded.terms_url",
        params![
            source_id,
            home_url,
            license,
            license_url,
            attribution,
            min_interval_s,
            terms_url
        ],
    )?;
    Ok(())
}

/// Insert a `running` run and return its id.
pub fn begin_run(conn: &Connection, source_id: &str, started_at: &str) -> Result<i64, SourceError> {
    conn.execute(
        "INSERT INTO ingest_run (source_id, started_at, status) VALUES (?1, ?2, 'running')",
        params![source_id, started_at],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Fields written when a run ends.
#[derive(Debug, Default)]
pub struct RunFinish<'a> {
    pub status: RunStatus,
    pub finished_at: &'a str,
    pub source_version: Option<&'a str>,
    pub etag: Option<&'a str>,
    pub last_modified: Option<&'a str>,
    pub records_in: i64,
    pub records_upserted: i64,
    pub records_rejected: i64,
    pub error: Option<&'a str>,
}

pub fn finish_run(conn: &Connection, run_id: i64, f: &RunFinish<'_>) -> Result<(), SourceError> {
    conn.execute(
        "UPDATE ingest_run
            SET finished_at = ?2, status = ?3, source_version = ?4, http_etag = ?5,
                http_last_modified = ?6, records_in = ?7, records_upserted = ?8,
                records_rejected = ?9, error = ?10
          WHERE run_id = ?1",
        params![
            run_id,
            f.finished_at,
            f.status.as_str(),
            f.source_version,
            f.etag,
            f.last_modified,
            f.records_in,
            f.records_upserted,
            f.records_rejected,
            f.error
        ],
    )?;
    Ok(())
}

/// Store the immutable raw payload. Returns `false` if the exact bytes were
/// already recorded (same source key + sha256).
pub fn record_raw(
    conn: &Connection,
    source_id: &str,
    source_key: &str,
    run_id: i64,
    fetched_at: &str,
    url: &str,
    content: &[u8],
) -> Result<bool, SourceError> {
    let sha = content_hash(content);
    let n = conn.execute(
        "INSERT INTO raw_record (source_id, source_key, run_id, fetched_at, url, sha256, content)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(source_id, source_key, sha256) DO NOTHING",
        params![source_id, source_key, run_id, fetched_at, url, sha, content],
    )?;
    Ok(n > 0)
}

/// Reject one record: quarantine row + counter bump. Never silently dropped.
#[allow(clippy::too_many_arguments)]
pub fn reject(
    conn: &Connection,
    run_id: i64,
    source_id: &str,
    source_key: &str,
    reason: &str,
    detail: Option<&str>,
    sha256: Option<&str>,
) -> Result<(), SourceError> {
    quarantine(
        conn,
        &NewQuarantine {
            run_id: Some(run_id),
            source_id: Some(source_id),
            source_key: Some(source_key),
            reason,
            detail,
            sha256,
        },
    )?;
    Ok(())
}

/// Last successful upstream cursor (`source_version`) for a source.
pub fn high_water(conn: &Connection, source_id: &str) -> Result<Option<String>, SourceError> {
    Ok(conn
        .query_row(
            "SELECT source_version FROM ingest_run
          WHERE source_id = ?1 AND status IN ('ok','partial') AND source_version IS NOT NULL
          ORDER BY run_id DESC LIMIT 1",
            params![source_id],
            |r| r.get(0),
        )
        .ok()
        .flatten())
}

/// ETag from the most recent successful fetch, for `If-None-Match`.
pub fn last_etag(conn: &Connection, source_id: &str) -> Result<Option<String>, SourceError> {
    Ok(conn
        .query_row(
            "SELECT http_etag FROM ingest_run
          WHERE source_id = ?1 AND status IN ('ok','partial') AND http_etag IS NOT NULL
          ORDER BY run_id DESC LIMIT 1",
            params![source_id],
            |r| r.get(0),
        )
        .ok()
        .flatten())
}

/// RFC3339 timestamp for `now_ms` (second precision).
pub fn iso_at(now_ms: i64) -> String {
    Timestamp::from_unix_secs(now_ms.div_euclid(1000)).to_rfc3339()
}

fn hours_between(now_ms: i64, then_ms: i64) -> i64 {
    (now_ms - then_ms).max(0) / 3_600_000
}

fn parse_iso_ms(s: &str) -> Option<i64> {
    Timestamp::parse_rfc3339(s).map(|t| t.unix_secs * 1000)
}

/// Parse `YYYY-MM-DD` (EPSS `score_date`) as midnight UTC, in ms.
pub fn parse_date_ms(d: &str) -> Option<i64> {
    parse_iso_ms(&format!("{}T00:00:00Z", d.trim()))
}

/// Per-source status for `deep-eye vulndb status`, newest run first.
///
/// `staleness_hours` is measured from the newest evidence the source gives:
/// `epss_history.as_of` for EPSS, the last finished run otherwise.
pub fn status(conn: &Connection, now_ms: i64) -> Result<Vec<SourceStatus>, SourceError> {
    let mut stmt = conn.prepare(
        "SELECT s.source_id, s.attribution, r.started_at, r.finished_at, r.status,
                r.records_in, r.records_upserted, r.records_rejected, r.source_version
           FROM source s
           LEFT JOIN ingest_run r ON r.run_id = (
                SELECT MAX(run_id) FROM ingest_run WHERE source_id = s.source_id)
          ORDER BY s.source_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(SourceStatus {
            source_id: row.get(0)?,
            attribution: row.get(1)?,
            started_at: row.get(2)?,
            finished_at: row.get(3)?,
            status: row.get(4)?,
            records_in: row.get(5)?,
            records_upserted: row.get(6)?,
            records_rejected: row.get(7)?,
            source_version: row.get(8)?,
            staleness_hours: None,
        })
    })?;
    let mut out: Vec<SourceStatus> = rows.collect::<Result<_, _>>()?;
    for s in &mut out {
        let evidence_ms = if s.source_id == epss::ID {
            let as_of: Option<String> = conn
                .query_row("SELECT MAX(as_of) FROM epss_history", [], |r| r.get(0))
                .ok()
                .flatten();
            as_of.and_then(|d| parse_date_ms(&d))
        } else {
            s.finished_at.as_deref().and_then(parse_iso_ms)
        };
        s.staleness_hours = evidence_ms.map(|ms| hours_between(now_ms, ms));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::open_in_memory;

    #[test]
    fn throttle_spaces_requests_without_sleeping() {
        let clock = ManualClock::new(0);
        let mut t = Throttle::nvd(false);
        assert_eq!(t.min_interval_ms, 6_000);
        t.acquire(clock.now_ms());
        assert_eq!(t.poll(clock.now_ms()), Some(6_000));
        clock.advance(5_999);
        assert_eq!(t.poll(clock.now_ms()), Some(1));
        clock.advance(1);
        assert_eq!(t.poll(clock.now_ms()), None);
        t.acquire(clock.now_ms());
        // Second request keeps 6 s spacing from the first, not from wall clock.
        assert_eq!(t.poll(clock.now_ms()), Some(6_000));
    }

    #[test]
    fn keyed_throttle_is_faster() {
        assert_eq!(Throttle::nvd(true).min_interval_ms, 600);
    }

    #[test]
    fn run_bookkeeping_round_trip() {
        let conn = open_in_memory().unwrap();
        ensure_source(
            &conn,
            "nvd",
            "https://nvd.nist.gov/developers/vulnerabilities",
            "public-domain",
            None,
            Some(NVD_ATTRIBUTION),
            None,
            7200,
        )
        .unwrap();
        let run = begin_run(&conn, "nvd", "2026-12-21T00:00:00Z").unwrap();
        assert!(record_raw(
            &conn,
            "nvd",
            "page-0",
            run,
            "2026-12-21T00:00:01Z",
            "u",
            b"{}"
        )
        .unwrap());
        // Same bytes: no duplicate raw row.
        assert!(!record_raw(
            &conn,
            "nvd",
            "page-0",
            run,
            "2026-12-21T00:00:02Z",
            "u",
            b"{}"
        )
        .unwrap());
        reject(
            &conn,
            run,
            "nvd",
            "CVE-BAD",
            "invalid cve_id",
            Some("detail"),
            Some("00"),
        )
        .unwrap();
        finish_run(
            &conn,
            run,
            &RunFinish {
                status: RunStatus::Partial,
                finished_at: "2026-12-21T00:00:03Z",
                source_version: Some("2026-12-20T23:00:00Z"),
                records_in: 3,
                records_upserted: 2,
                records_rejected: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            high_water(&conn, "nvd").unwrap().as_deref(),
            Some("2026-12-20T23:00:00Z")
        );
        let st = status(&conn, parse_iso_ms("2026-12-21T02:00:03Z").unwrap()).unwrap();
        let nvd = st.iter().find(|s| s.source_id == "nvd").unwrap();
        assert_eq!(nvd.status.as_deref(), Some("partial"));
        assert_eq!(nvd.records_rejected, 1);
        assert_eq!(nvd.staleness_hours, Some(2));
        assert_eq!(nvd.attribution.as_deref(), Some(NVD_ATTRIBUTION));
    }

    #[test]
    fn manual_clock_iso_round_trip() {
        let clock = ManualClock::new(parse_iso_ms("2026-12-21T10:00:00Z").unwrap());
        assert_eq!(iso_at(clock.now_ms()), "2026-12-21T10:00:00Z");
        assert_eq!(
            parse_date_ms("2026-12-20"),
            parse_iso_ms("2026-12-20T00:00:00Z")
        );
    }
}
