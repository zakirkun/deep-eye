use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_deep-eye")
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .env_remove("NVD_API_KEY")
        .output()
        .unwrap()
}

#[test]
fn vulndb_status_on_fresh_catalog_is_valid_json() {
    let dir = TempDir::new().unwrap();
    let catalog = dir.path().join("cve_catalog.db");
    let out = run(&["vulndb", "status", "--catalog", catalog.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v.is_array(), "expected JSON array, got {v}");
    assert!(catalog.exists());
}

#[test]
fn vulndb_sync_nvd_offline_fixture_then_status_reports_nvd() {
    let dir = TempDir::new().unwrap();
    let catalog = dir.path().join("cve_catalog.db");
    let fixture = fixture("nvd-2.0-page.json");
    let out = run(&[
        "vulndb",
        "sync",
        "--source",
        "nvd",
        "--offline-fixture",
        fixture.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains(
            "This product uses data from the NVD API but is not endorsed or certified by the NVD."
        ),
        "attribution missing from sync stdout: {stdout}"
    );
    assert_eq!(
        stderr.trim().lines().next(),
        Some(
            "This product uses data from the NVD API but is not endorsed or certified by the NVD."
        )
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["source_id"], "nvd");
    assert!(arr[0]["records_in"].as_i64().unwrap() >= 1, "{v}");

    let st = run(&["vulndb", "status", "--catalog", catalog.to_str().unwrap()]);
    assert!(
        st.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&st.stderr)
    );
    let sv: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    let nvd = sv
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["source_id"] == "nvd")
        .expect("nvd row in status");
    assert_eq!(nvd["status"], "ok");
    assert!(nvd["records_in"].as_i64().unwrap() >= 1, "{nvd}");
    assert_eq!(
        nvd["attribution"],
        "This product uses data from the NVD API but is not endorsed or certified by the NVD."
    );
}

#[test]
fn vulndb_sync_failure_exits_nonzero_for_bad_fixture() {
    let dir = TempDir::new().unwrap();
    let catalog = dir.path().join("cve_catalog.db");
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, b"not json").unwrap();
    let out = run(&[
        "vulndb",
        "sync",
        "--source",
        "nvd",
        "--offline-fixture",
        bad.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
}
