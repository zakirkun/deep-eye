//! EPSS bulk CSV ingest acceptance tests (B3). Offline only.

use deep_eye_cve::source::{
    self, FetchResponse, Fetcher, ManualClock, ScriptedFetcher, Source, SyncOptions, Throttle,
};
use deep_eye_cve::store::open_in_memory;
use rusqlite::{params, Connection};

const FRESH_GZ: &[u8] = include_bytes!("fixtures/epss_fresh.csv.gz");
const STALE_GZ: &[u8] = include_bytes!("fixtures/epss_stale.csv.gz");
const MALFORMED_GZ: &[u8] = include_bytes!("fixtures/epss_malformed.csv.gz");

fn now_ms() -> i64 {
    source::parse_date_ms("2026-12-21").unwrap()
}

fn seed_cve(conn: &Connection, id: &str) {
    conn.execute(
        "INSERT INTO cve (cve_id, description, content_hash, updated_at)
         VALUES (?1, 'seed', 'h', '2026-12-20T00:00:00Z')",
        params![id],
    )
    .unwrap();
}

fn run(
    conn: &Connection,
    fetcher: &dyn Fetcher,
    clock: &ManualClock,
) -> deep_eye_cve::source::SyncSummary {
    let mut throttle = Throttle::new(0);
    let mut opts = SyncOptions {
        fetcher,
        clock,
        throttle: &mut throttle,
        days: 0,
    };
    source::epss::Epss.sync(conn, &mut opts).unwrap()
}

#[test]
fn epss_gzip_fixture_parses_and_updates_local_cves_only() {
    let conn = open_in_memory().unwrap();
    seed_cve(&conn, "CVE-2021-44228");
    seed_cve(&conn, "CVE-2024-0001");

    let clock = ManualClock::new(now_ms());
    let fetcher = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: FRESH_GZ.to_vec(),
        etag: None,
        last_modified: None,
    }]);

    let summary = run(&conn, &fetcher, &clock);
    assert_eq!(summary.records_in, 3);
    assert_eq!(summary.records_upserted, 2);
    assert_eq!(summary.records_rejected, 0);
    assert!(!summary.stale);
    assert_eq!(summary.source_version.as_deref(), Some("2026-12-20"));

    let (epss, pct, model): (f64, f64, String) = conn
        .query_row(
            "SELECT epss, percentile, model_version FROM epss_history
              WHERE cve_id = 'CVE-2021-44228' AND as_of = '2026-12-20'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!((epss - 0.9742).abs() < 1e-9);
    assert!((pct - 0.99987).abs() < 1e-9);
    assert_eq!(model, "v2026.06.15");

    let (cve_epss, cve_date, cve_model): (Option<f64>, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT epss, epss_date, epss_model FROM cve WHERE cve_id = 'CVE-2021-44228'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!((cve_epss.unwrap() - 0.9742).abs() < 1e-9);
    assert_eq!(cve_date.as_deref(), Some("2026-12-20"));
    assert_eq!(cve_model.as_deref(), Some("v2026.06.15"));

    // Unknown CVE (CVE-2099-99999) was NOT inserted into epss_history.
    let unknown: i64 = conn
        .query_row(
            "SELECT count(*) FROM epss_history WHERE cve_id = 'CVE-2099-99999'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unknown, 0);
}

#[test]
fn epss_stale_as_of_is_surfaced_not_silently_current() {
    let conn = open_in_memory().unwrap();
    seed_cve(&conn, "CVE-2021-44228");
    seed_cve(&conn, "CVE-2024-0001");

    let clock = ManualClock::new(now_ms());
    let fetcher = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: STALE_GZ.to_vec(),
        etag: None,
        last_modified: None,
    }]);
    let summary = run(&conn, &fetcher, &clock);
    assert!(summary.stale);
    assert!(summary.staleness_hours.unwrap() >= 36);

    // History keeps the truthful old as_of.
    let as_of: String = conn
        .query_row(
            "SELECT as_of FROM epss_history WHERE cve_id = 'CVE-2021-44228'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(as_of, "2026-12-01");

    // Fresh fixture is not stale.
    let conn2 = open_in_memory().unwrap();
    seed_cve(&conn2, "CVE-2021-44228");
    let clock2 = ManualClock::new(now_ms());
    let fresh = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: FRESH_GZ.to_vec(),
        etag: None,
        last_modified: None,
    }]);
    let s2 = run(&conn2, &fresh, &clock2);
    assert!(!s2.stale);
    assert!(s2.staleness_hours.unwrap() < 36);
}

#[test]
fn epss_older_feed_does_not_overwrite_newer_score() {
    let conn = open_in_memory().unwrap();
    seed_cve(&conn, "CVE-2021-44228");

    let clock = ManualClock::new(now_ms());
    let fresh = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: FRESH_GZ.to_vec(),
        etag: None,
        last_modified: None,
    }]);
    run(&conn, &fresh, &clock);

    let stale = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: STALE_GZ.to_vec(),
        etag: None,
        last_modified: None,
    }]);
    run(&conn, &stale, &clock);

    let (epss, date): (f64, String) = conn
        .query_row(
            "SELECT epss, epss_date FROM cve WHERE cve_id = 'CVE-2021-44228'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!((epss - 0.9742).abs() < 1e-9);
    assert_eq!(date, "2026-12-20");
}

#[test]
fn epss_malformed_rows_are_quarantined() {
    let conn = open_in_memory().unwrap();
    seed_cve(&conn, "CVE-2021-44228");
    seed_cve(&conn, "CVE-2024-0001");

    let clock = ManualClock::new(now_ms());
    let fetcher = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: MALFORMED_GZ.to_vec(),
        etag: None,
        last_modified: None,
    }]);
    let summary = run(&conn, &fetcher, &clock);
    assert_eq!(summary.records_in, 3);
    assert_eq!(summary.records_rejected, 2);
    assert_eq!(summary.records_upserted, 1);

    let q: i64 = conn
        .query_row(
            "SELECT count(*) FROM quarantine WHERE source_id = 'epss'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(q, 2);
}

#[test]
fn epss_attribution_and_raw_record() {
    assert!(source::epss::Epss.attribution().contains("FIRST"));
    let conn = open_in_memory().unwrap();
    seed_cve(&conn, "CVE-2021-44228");
    let clock = ManualClock::new(now_ms());
    let fetcher = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: FRESH_GZ.to_vec(),
        etag: None,
        last_modified: None,
    }]);
    run(&conn, &fetcher, &clock);

    let attr: String = conn
        .query_row(
            "SELECT attribution FROM source WHERE source_id = 'epss'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(attr.contains("FIRST"));
    let raw: i64 = conn
        .query_row(
            "SELECT count(*) FROM raw_record WHERE source_id = 'epss'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raw, 1);
}
