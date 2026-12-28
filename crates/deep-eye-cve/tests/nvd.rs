//! NVD 2.0 ingest acceptance tests (B2).
//!
//! Every test drives `ScriptedFetcher` + `ManualClock`: no sockets, no sleeps.

use deep_eye_cve::source::nvd::{self, Nvd};
use deep_eye_cve::source::{
    self, Clock, FetchResponse, Fetcher, ManualClock, ScriptedFetcher, Source, SyncOptions,
    Throttle, NVD_ATTRIBUTION,
};
use deep_eye_cve::store::open_in_memory;
use rusqlite::Connection;

const FIXTURE: &str = include_str!("fixtures/nvd_page.json");
const PAGE1: &str = include_str!("fixtures/nvd_page1.json");
const PAGE2: &str = include_str!("fixtures/nvd_page2.json");
const INVALID: &str = include_str!("fixtures/nvd_invalid.json");
/// 2026-12-21T00:00:00Z
const NOW_MS: i64 = 1_797_811_200_000;

fn ok(body: &str) -> FetchResponse {
    FetchResponse {
        status: 200,
        body: body.as_bytes().to_vec(),
        etag: None,
        last_modified: None,
    }
}

struct Harness {
    conn: Connection,
    clock: std::rc::Rc<ManualClock>,
    throttle: Throttle,
}

impl Harness {
    fn new(start_ms: i64) -> Self {
        Self {
            conn: open_in_memory().unwrap(),
            clock: std::rc::Rc::new(ManualClock::new(start_ms)),
            throttle: Throttle::nvd(false),
        }
    }

    fn sync(&mut self, fetcher: &dyn Fetcher, days: u32) -> source::SyncSummary {
        let mut opts = SyncOptions {
            fetcher,
            clock: &*self.clock,
            throttle: &mut self.throttle,
            days,
        };
        Nvd.sync(&self.conn, &mut opts).unwrap()
    }

    fn count(&self, sql: &str) -> i64 {
        self.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }
}

fn scripted(bodies: &[&str]) -> ScriptedFetcher {
    ScriptedFetcher::new(bodies.iter().map(|b| ok(b)).collect::<Vec<_>>())
}

#[test]
fn fixture_page_upserts_cve_children_and_search() {
    let mut h = Harness::new(NOW_MS);
    let fetcher = scripted(&[FIXTURE]);
    let summary = h.sync(&fetcher, 1);

    assert_eq!(summary.status, source::RunStatus::Ok);
    assert_eq!(summary.records_in, 2);
    assert_eq!(summary.records_upserted, 2);
    assert_eq!(summary.records_rejected, 0);
    assert!(!summary.not_modified);
    assert_eq!(
        summary.source_version.as_deref(),
        Some("2026-12-20T13:00:00Z")
    );

    let (desc, sev, score, vector, cvss_source): (String, String, f64, String, String) = h
        .conn
        .query_row(
            "SELECT description, severity, cvss_v31_score, cvss_v31_vector, cvss_source
               FROM cve WHERE cve_id = 'CVE-2026-0001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(desc, "Fixture vulnerability in nginx before 1.25.4.");
    assert_eq!(sev, "HIGH");
    assert_eq!(score, 7.5);
    assert!(vector.starts_with("CVSS:3.1/AV:N"));
    assert_eq!(cvss_source, "nvd@nist.gov");

    let (v40, sev40, cwe): (f64, String, String) = h
        .conn
        .query_row(
            "SELECT cvss_v40_score, severity, cwe_ids FROM cve WHERE cve_id = 'CVE-2026-0002'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(v40, 9.8);
    assert_eq!(sev40, "CRITICAL");
    assert_eq!(cwe, r#"["CWE-79","CWE-89"]"#);

    assert_eq!(h.count("SELECT COUNT(*) FROM cve"), 2);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM cve_source WHERE source_id='nvd'"),
        2
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM cve_cwe"), 3);
    assert_eq!(h.count("SELECT COUNT(*) FROM reference"), 3);
    // `apache:http_server` is shared by the a/o CPE parts.
    assert_eq!(h.count("SELECT COUNT(*) FROM product"), 2);
    assert_eq!(h.count("SELECT COUNT(*) FROM affected"), 3);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM affected WHERE vulnerable = 0"),
        1
    );

    let (vendor, product, prefix): (String, String, String) = h
        .conn
        .query_row(
            "SELECT vendor, product, cpe_prefix FROM product WHERE canonical = 'apache:http_server'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(vendor, "apache");
    assert_eq!(product, "http_server");
    assert_eq!(prefix, "cpe:2.3:a:apache:http_server");

    let (start, end): (String, String) = h
        .conn
        .query_row(
            "SELECT version_start_incl, version_end_incl FROM affected
              WHERE cve_id = 'CVE-2026-0002' AND vulnerable = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(start, "2.4.0");
    assert_eq!(end, "2.4.58");

    let (products, cwe_text, refs): (String, String, String) = h
        .conn
        .query_row(
            "SELECT products, cwe_text, refs FROM cve_search WHERE cve_id = 'CVE-2026-0002'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(products, "apache:http_server");
    assert_eq!(cwe_text, "CWE-79 CWE-89");
    assert!(refs.contains("https://example.test/CVE-2026-0002"));

    // FTS projection is live through the schema triggers.
    let hits: i64 = h
        .conn
        .query_row(
            "SELECT COUNT(*) FROM cve_fts WHERE cve_fts MATCH 'nginx'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hits, 1, "cve_fts must be populated for touched rows");

    // Exactly one run, one raw payload.
    let (runs, status, version): (i64, String, String) = h
        .conn
        .query_row(
            "SELECT COUNT(*), MAX(status), MAX(source_version) FROM ingest_run WHERE source_id='nvd'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(runs, 1);
    assert_eq!(status, "ok");
    assert_eq!(version, "2026-12-20T13:00:00Z");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM raw_record WHERE source_id='nvd'"),
        1
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM quarantine"), 0);
}

#[test]
fn second_run_with_unchanged_upstream_does_zero_upserts() {
    let mut h = Harness::new(NOW_MS);
    let first = scripted(&[FIXTURE]);
    h.sync(&first, 1);
    let before: String = h
        .conn
        .query_row(
            "SELECT updated_at FROM cve WHERE cve_id = 'CVE-2026-0001'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    h.clock.advance(7_200_000);

    let second = scripted(&[FIXTURE]);
    let summary = h.sync(&second, 1);
    assert_eq!(summary.records_upserted, 0, "{summary:?}");
    assert_eq!(summary.records_in, 2);
    assert!(!summary.not_modified);
    let after: String = h
        .conn
        .query_row(
            "SELECT updated_at FROM cve WHERE cve_id = 'CVE-2026-0001'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(before, after, "unchanged content must not bump updated_at");
    assert_eq!(h.count("SELECT COUNT(*) FROM cve"), 2);
    // Second window starts at the previous high-water mark, not `now - days`.
    let req = &second.requests()[0];
    assert!(
        req.url
            .contains("lastModStartDate=2026-12-20T13%3A00%3A00.000%2B00%3A00"),
        "{}",
        req.url
    );
}

#[test]
fn etag_304_marks_run_ok_without_records() {
    let mut h = Harness::new(NOW_MS);
    let first = scripted(&[FIXTURE]);
    h.sync(&first, 1);
    // Pretend the previous run stored an ETag.
    h.conn
        .execute(
            "UPDATE ingest_run SET http_etag = 'W/\"fixture-etag\"' WHERE source_id = 'nvd'",
            [],
        )
        .unwrap();
    h.clock.advance(7_200_000);

    let second = ScriptedFetcher::new([FetchResponse::not_modified()]);
    let summary = h.sync(&second, 1);
    assert!(summary.not_modified, "{summary:?}");
    assert_eq!(summary.status, source::RunStatus::Ok);
    assert_eq!(summary.records_in, 0);
    assert_eq!(summary.records_upserted, 0);
    assert_eq!(summary.records_rejected, 0);

    let requests = second.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].etag.as_deref(), Some("W/\"fixture-etag\""));

    let (status, error, etag): (String, Option<String>, String) = h
        .conn
        .query_row(
            "SELECT status, error, http_etag FROM ingest_run ORDER BY run_id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(status, "ok");
    assert_eq!(error, None);
    assert_eq!(etag, "W/\"fixture-etag\"");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM ingest_run WHERE source_id='nvd'"),
        2
    );
}

#[test]
fn requested_days_split_into_non_overlapping_120_day_windows() {
    let mut h = Harness::new(NOW_MS);
    // 300 days -> 120 + 120 + 60, each window one (empty) page.
    let empty = r#"{"resultsPerPage":2000,"startIndex":0,"totalResults":0,"vulnerabilities":[]}"#;
    let fetcher = scripted(&[empty, empty, empty]);
    let summary = h.sync(&fetcher, 300);
    assert_eq!(summary.records_in, 0);

    let requests = fetcher.requests();
    assert_eq!(
        requests.len(),
        3,
        "{:?}",
        requests.iter().map(|r| &r.url).collect::<Vec<_>>()
    );
    let bounds: Vec<(String, String)> = requests
        .iter()
        .map(|r| {
            let q = r.url.split('?').nth(1).unwrap();
            let mut start = String::new();
            let mut end = String::new();
            for pair in q.split('&') {
                let (k, v) = pair.split_once('=').unwrap();
                match k {
                    "lastModStartDate" => start = v.to_string(),
                    "lastModEndDate" => end = v.to_string(),
                    _ => {}
                }
            }
            (start, end)
        })
        .collect();
    for (start, end) in &bounds {
        let span = nvd::MAX_WINDOW_DAYS as i64 * 86_400_000;
        let s = deep_eye_core::timeutil::Timestamp::parse_rfc3339(
            &start.replace("%3A", ":").replace("%2B", "+"),
        )
        .unwrap();
        let e = deep_eye_core::timeutil::Timestamp::parse_rfc3339(
            &end.replace("%3A", ":").replace("%2B", "+"),
        )
        .unwrap();
        assert!(
            (e.unix_secs - s.unix_secs) * 1000 <= span,
            "window {start}..{end} exceeds 120 days"
        );
    }
    for pair in bounds.windows(2) {
        assert_eq!(pair[0].1, pair[1].0, "windows must be contiguous");
    }
    assert_eq!(bounds[2].1, "2026-12-21T00%3A00%3A00.000%2B00%3A00");
}

/// Records the clock reading at each fetch, so pacing is observable.
struct TimedFetcher {
    clock: std::rc::Rc<ManualClock>,
    responses: std::cell::RefCell<Vec<FetchResponse>>,
    seen: std::cell::RefCell<Vec<i64>>,
}

impl Fetcher for TimedFetcher {
    fn get(&self, _req: &source::FetchRequest) -> Result<FetchResponse, source::SourceError> {
        self.seen.borrow_mut().push(self.clock.now_ms());
        self.responses
            .borrow_mut()
            .pop()
            .ok_or(source::SourceError::Unavailable("exhausted"))
    }
}

#[test]
fn throttle_spaces_requests_without_real_sleep() {
    let mut h = Harness::new(NOW_MS);
    let empty = r#"{"resultsPerPage":2000,"startIndex":0,"totalResults":0,"vulnerabilities":[]}"#;
    let fetcher = TimedFetcher {
        clock: std::rc::Rc::clone(&h.clock),
        responses: std::cell::RefCell::new(vec![ok(empty), ok(empty), ok(empty)]),
        seen: std::cell::RefCell::new(Vec::new()),
    };
    let started = std::time::Instant::now();
    let summary = h.sync(&fetcher, 300);
    assert_eq!(summary.records_in, 0);
    // No wall-clock waiting: three keyless requests would otherwise be 12 s.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "sync must not sleep on the wire schedule"
    );
    let seen = fetcher.seen.borrow();
    assert_eq!(seen.len(), 3);
    for pair in seen.windows(2) {
        assert!(
            pair[1] - pair[0] >= 6_000,
            "requests {} and {} are only {} ms apart",
            pair[0],
            pair[1],
            pair[1] - pair[0]
        );
    }
}

#[test]
fn invalid_record_is_quarantined_and_run_is_partial() {
    let mut h = Harness::new(NOW_MS);
    let fetcher = scripted(&[INVALID]);
    let summary = h.sync(&fetcher, 1);
    assert_eq!(summary.status, source::RunStatus::Partial);
    assert_eq!(summary.records_in, 2);
    assert_eq!(summary.records_upserted, 1);
    assert_eq!(summary.records_rejected, 1);

    let (source_key, reason): (String, String) = h
        .conn
        .query_row("SELECT source_key, reason FROM quarantine", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(source_key, "CVE-26-0021");
    assert_eq!(reason, "invalid cve_id");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM cve WHERE cve_id = 'CVE-2026-0020'"),
        1
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM cve"), 1);

    let (status, rejected): (String, i64) = h
        .conn
        .query_row(
            "SELECT status, records_rejected FROM ingest_run WHERE source_id='nvd'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "partial");
    assert_eq!(rejected, 1);
}

#[test]
fn attribution_is_stored_on_the_source_row() {
    let mut h = Harness::new(NOW_MS);
    let fetcher = scripted(&[FIXTURE]);
    h.sync(&fetcher, 1);
    let (attribution, interval, license): (String, i64, String) = h
        .conn
        .query_row(
            "SELECT attribution, min_interval_s, license FROM source WHERE source_id = 'nvd'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(attribution, NVD_ATTRIBUTION);
    assert_eq!(
        attribution,
        "This product uses data from the NVD API but is not endorsed or certified by the NVD."
    );
    assert_eq!(interval, 7200);
    assert_eq!(license, "public-domain");
}

#[test]
fn pagination_ingests_every_page() {
    let mut h = Harness::new(NOW_MS);
    let fetcher = scripted(&[PAGE1, PAGE2]);
    let summary = h.sync(&fetcher, 1);
    assert_eq!(summary.records_in, 3);
    assert_eq!(summary.records_upserted, 3);
    assert_eq!(h.count("SELECT COUNT(*) FROM cve"), 3);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM raw_record WHERE source_id='nvd'"),
        2
    );

    let requests = fetcher.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0].url.contains("startIndex=0"),
        "{}",
        requests[0].url
    );
    assert!(
        requests[1].url.contains("startIndex=2"),
        "{}",
        requests[1].url
    );
    // Page 1 spans the same window as page 0.
    let window = |u: &str| u.split('?').nth(1).unwrap().to_string();
    let w0 = window(&requests[0].url).replace("startIndex=0", "");
    let w1 = window(&requests[1].url).replace("startIndex=2", "");
    assert_eq!(w0, w1);
}

/// A fetcher that ignores `startIndex` (as `FileFetcher` does with a single
/// `--offline-fixture` file) must not spin: the page cursor has to advance, or
/// the loop stops after one page. Reads as a hang before the fix because the
/// real clock slept the throttle interval on every iteration.
#[test]
fn non_advancing_fetcher_stops_after_one_page() {
    let mut h = Harness::new(NOW_MS);
    let fetcher = scripted(&[PAGE1, PAGE1, PAGE1]);
    let summary = h.sync(&fetcher, 1);
    // The fixture always reports `startIndex: 0`, so the cursor advances to 2 and
    // the next iteration sees `next <= index` and stops. Two requests, not
    // MAX_PAGES, and the third scripted response is never consumed.
    assert_eq!(summary.records_in, 4, "expected exactly two replayed pages");
    assert_eq!(
        fetcher.requests().len(),
        2,
        "loop must stop once the page cursor stops advancing: {:?}",
        fetcher
            .requests()
            .iter()
            .map(|r| r.url.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn bad_json_fails_the_run_row() {
    let mut h = Harness::new(NOW_MS);
    let fetcher = scripted(&["not json"]);
    let mut opts = SyncOptions {
        fetcher: &fetcher,
        clock: &*h.clock,
        throttle: &mut h.throttle,
        days: 1,
    };
    let err = Nvd.sync(&h.conn, &mut opts).unwrap_err();
    assert!(matches!(err, source::SourceError::Invalid { .. }), "{err}");
    let (status, error): (String, Option<String>) = h
        .conn
        .query_row(
            "SELECT status, error FROM ingest_run WHERE source_id='nvd'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "failed");
    assert!(error.is_some());
}
