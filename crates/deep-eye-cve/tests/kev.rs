//! KEV ingest acceptance tests (B3). Offline only: ScriptedFetcher + ManualClock.

use deep_eye_cve::source::{
    self, FetchResponse, Fetcher, ManualClock, ScriptedFetcher, Source, SyncOptions, Throttle,
};
use deep_eye_cve::store::open_in_memory;
use rusqlite::{params, Connection};

const CATALOG_JSON: &str = include_str!("fixtures/kev_valid.json");
const INVALID_JSON: &str = include_str!("fixtures/kev_invalid.json");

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
    source::kev::Kev.sync(conn, &mut opts).unwrap()
}

#[test]
fn kev_marks_existing_cves_and_runs_are_recorded() {
    let conn = open_in_memory().unwrap();
    seed_cve(&conn, "CVE-2021-44228");
    seed_cve(&conn, "CVE-2024-0001");

    let clock = ManualClock::new(now_ms());
    let fetcher = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: CATALOG_JSON.as_bytes().to_vec(),
        etag: Some("\"etag-1\"".into()),
        last_modified: None,
    }]);

    let summary = run(&conn, &fetcher, &clock);
    assert_eq!(summary.source_id, "kev");
    assert_eq!(summary.records_in, 2);
    assert_eq!(summary.records_upserted, 2);
    assert_eq!(summary.records_rejected, 0);
    assert_eq!(summary.source_version.as_deref(), Some("2026.12.18"));

    let (kev, date, ransom): (i64, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT kev, kev_date_added, kev_ransomware FROM cve WHERE cve_id = 'CVE-2021-44228'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(kev, 1);
    assert_eq!(date.as_deref(), Some("2021-12-10"));
    assert_eq!(ransom.as_deref(), Some("Known"));

    // source row carries attribution.
    let attribution: String = conn
        .query_row(
            "SELECT attribution FROM source WHERE source_id = 'kev'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(attribution.contains("CISA Known Exploited"));

    // ingest_run + raw_record written.
    let runs: i64 = conn
        .query_row(
            "SELECT count(*) FROM ingest_run WHERE source_id = 'kev'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(runs, 1);
    let raws: i64 = conn
        .query_row(
            "SELECT count(*) FROM raw_record WHERE source_id = 'kev'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raws, 1);

    // Re-run same catalogVersion -> 0 upserts, second run recorded.
    let clock2 = ManualClock::new(now_ms());
    let fetcher2 = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: CATALOG_JSON.as_bytes().to_vec(),
        etag: Some("\"etag-1\"".into()),
        last_modified: None,
    }]);
    let summary2 = run(&conn, &fetcher2, &clock2);
    assert_eq!(summary2.records_upserted, 0);
    assert_eq!(summary2.records_in, 2);
    assert_eq!(summary2.source_version.as_deref(), Some("2026.12.18"));
    let runs: i64 = conn
        .query_row(
            "SELECT count(*) FROM ingest_run WHERE source_id = 'kev'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(runs, 2);
}

#[test]
fn kev_invalid_cve_id_is_quarantined() {
    let conn = open_in_memory().unwrap();
    seed_cve(&conn, "CVE-2021-44228");

    let clock = ManualClock::new(now_ms());
    let fetcher = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: INVALID_JSON.as_bytes().to_vec(),
        etag: None,
        last_modified: None,
    }]);

    let summary = run(&conn, &fetcher, &clock);
    assert_eq!(summary.records_rejected, 1);
    assert_eq!(summary.records_in, 2);

    let (source_key, reason): (String, String) = conn
        .query_row(
            "SELECT source_key, reason FROM quarantine WHERE source_id = 'kev'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(source_key, "NOT-A-CVE");
    assert_eq!(reason, "invalid cve_id");

    let run_rejected: i64 = conn
        .query_row(
            "SELECT records_rejected FROM ingest_run WHERE source_id = 'kev'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(run_rejected, 1);
}

#[test]
fn kev_304_is_ok_and_not_modified() {
    let conn = open_in_memory().unwrap();
    // Seed a prior run so `last_etag` has something to send.
    let clock = ManualClock::new(now_ms());
    let first = ScriptedFetcher::new([FetchResponse {
        status: 200,
        body: CATALOG_JSON.as_bytes().to_vec(),
        etag: Some("\"etag-1\"".into()),
        last_modified: None,
    }]);
    run(&conn, &first, &clock);

    let clock2 = ManualClock::new(now_ms());
    let second = ScriptedFetcher::new([FetchResponse::not_modified()]);
    let summary = run(&conn, &second, &clock2);

    assert_eq!(summary.status, source::RunStatus::Ok);
    assert!(summary.not_modified);
    assert_eq!(summary.records_in, 0);
    assert_eq!(summary.records_upserted, 0);

    // The conditional request carried the stored ETag.
    let reqs = second.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].etag.as_deref(), Some("\"etag-1\""));

    let (status, records_in): (String, i64) = conn
        .query_row(
            "SELECT status, records_in FROM ingest_run WHERE source_id = 'kev'
              ORDER BY run_id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "ok");
    assert_eq!(records_in, 0);
}

#[test]
fn kev_attribution_exposed() {
    assert!(source::kev::Kev.attribution().contains("CISA"));
}
