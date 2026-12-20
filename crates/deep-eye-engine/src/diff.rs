//! Scan diff + retest identity parity with Python `core/scan_diff.py`.

use crate::findings::ScanResultBundle;
use crate::findings::Vuln;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use url::Url;

pub fn normalize_url(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }
    match Url::parse(url) {
        Ok(mut parsed) => {
            let scheme = parsed.scheme().to_ascii_lowercase();
            let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
            let path = {
                let p = parsed.path();
                if p.len() > 1 && p.ends_with('/') {
                    p.trim_end_matches('/').to_string()
                } else {
                    p.to_string()
                }
            };
            let mut pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            pairs.sort();
            let query = pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let _ = &mut parsed;
            format!(
                "{scheme}://{host}{port}{path}{}",
                if query.is_empty() {
                    String::new()
                } else {
                    format!("?{query}")
                }
            )
        }
        Err(_) => url.to_string(),
    }
}

pub fn _identity(v: &Vuln) -> (String, String, String, String) {
    (
        v.kind.clone(),
        normalize_url(&v.url),
        v.parameter.clone().unwrap_or_default(),
        v.severity.clone(),
    )
}

pub fn _identity_no_sev(v: &Vuln) -> (String, String, String) {
    (
        v.kind.clone(),
        normalize_url(&v.url),
        v.parameter.clone().unwrap_or_default(),
    )
}

pub fn load_scan_json(path: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn vulns_from_value(value: &Value) -> Vec<Vuln> {
    value
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| serde_json::from_value::<Vuln>(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffScanMeta {
    pub target: String,
    pub scan_time: String,
    pub vuln_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffSummary {
    pub new: usize,
    pub fixed: usize,
    pub unchanged: usize,
    pub severity_changed: usize,
    pub net_delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDiff {
    pub baseline: DiffScanMeta,
    pub current: DiffScanMeta,
    pub summary: DiffSummary,
    pub new: Vec<Vuln>,
    pub fixed: Vec<Vuln>,
    pub unchanged: Vec<Vuln>,
    pub severity_changed: Vec<Value>,
}

pub fn diff_scans(baseline: &Value, current: &Value) -> ScanDiff {
    let base_vulns = vulns_from_value(baseline);
    let curr_vulns = vulns_from_value(current);

    let mut base_by_id = BTreeMap::new();
    let mut base_by_nosev = BTreeMap::new();
    for v in &base_vulns {
        base_by_id.insert(_identity(v), v.clone());
        base_by_nosev.insert(_identity_no_sev(v), v.clone());
    }
    let mut curr_by_id = BTreeMap::new();
    let mut curr_by_nosev = BTreeMap::new();
    for v in &curr_vulns {
        curr_by_id.insert(_identity(v), v.clone());
        curr_by_nosev.insert(_identity_no_sev(v), v.clone());
    }

    let mut severity_changed = Vec::new();
    let mut sev_keys = std::collections::HashSet::new();
    for (key, b) in &base_by_nosev {
        if let Some(c) = curr_by_nosev.get(key) {
            if b.severity != c.severity {
                sev_keys.insert(key.clone());
                severity_changed.push(serde_json::json!({"baseline": b, "current": c}));
            }
        }
    }

    let mut new_list = Vec::new();
    for (id, v) in &curr_by_id {
        if !base_by_id.contains_key(id) && !sev_keys.contains(&_identity_no_sev(v)) {
            new_list.push(v.clone());
        }
    }
    let mut fixed_list = Vec::new();
    for (id, v) in &base_by_id {
        if !curr_by_id.contains_key(id) && !sev_keys.contains(&_identity_no_sev(v)) {
            fixed_list.push(v.clone());
        }
    }
    let mut unchanged = Vec::new();
    for (id, v) in &curr_by_id {
        if base_by_id.contains_key(id) {
            unchanged.push(v.clone());
        }
    }

    let meta = |value: &Value, count: usize| DiffScanMeta {
        target: value
            .get("target")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string(),
        scan_time: value
            .get("end_time")
            .or_else(|| value.get("start_time"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        vuln_count: count,
    };
    let summary = DiffSummary {
        new: new_list.len(),
        fixed: fixed_list.len(),
        unchanged: unchanged.len(),
        severity_changed: severity_changed.len(),
        net_delta: new_list.len() as i64 - fixed_list.len() as i64,
    };
    ScanDiff {
        baseline: meta(baseline, base_vulns.len()),
        current: meta(current, curr_vulns.len()),
        summary,
        new: new_list,
        fixed: fixed_list,
        unchanged,
        severity_changed,
    }
}

/// Retest-new filter: keep findings whose identity (type,url,parameter) is absent in baseline.
pub fn filter_retest_new(findings: Vec<Vuln>, baseline: &Value) -> Vec<Vuln> {
    let base: std::collections::HashSet<_> = vulns_from_value(baseline)
        .iter()
        .filter(|v| !v.kind.is_empty() && !v.url.is_empty())
        .map(_identity_no_sev)
        .collect();
    findings
        .into_iter()
        .filter(|v| !base.contains(&_identity_no_sev(v)))
        .collect()
}

/// Dedupe by fingerprint parity Python `finding_fingerprint.fingerprint`.
pub fn fingerprint(v: &Vuln) -> String {
    use sha2::{Digest, Sha256};
    let t = v.kind.to_ascii_lowercase();
    let evidence: String = v.evidence.chars().take(120).collect();
    let payload: String = v
        .payload
        .clone()
        .unwrap_or_default()
        .chars()
        .take(80)
        .collect();
    let hint = format!("{t}|{payload}|{evidence}");
    let hint = regex::Regex::new(r"\s+")
        .unwrap()
        .replace_all(&hint, " ")
        .trim()
        .to_string();
    let raw = format!(
        "{}|{}|{}|{}",
        v.kind,
        normalize_url(&v.url),
        v.parameter.clone().unwrap_or_default(),
        hint
    );
    let digest = Sha256::digest(raw.as_bytes());
    hex::encode(digest)[..16].to_string()
}

pub fn dedupe_findings(vulns: Vec<Vuln>, prefer_higher_severity: bool) -> Vec<Vuln> {
    let mut best: BTreeMap<String, Vuln> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for mut v in vulns {
        let fp = v.fingerprint.clone().unwrap_or_else(|| fingerprint(&v));
        v.fingerprint = Some(fp.clone());
        if let Some(prev) = best.get(&fp) {
            let replace = if prefer_higher_severity {
                v.sev().rank() > prev.sev().rank()
            } else {
                true
            };
            if replace {
                best.insert(fp.clone(), v);
            }
        } else {
            order.push(fp.clone());
            best.insert(fp, v);
        }
    }
    order
        .into_iter()
        .filter_map(|fp| best.remove(&fp))
        .collect()
}

// Re-export bundle helper for callers reading JSON directly.
pub fn bundle_from_value(value: &Value) -> ScanResultBundle {
    serde_json::from_value(value.clone()).unwrap_or_default()
}
