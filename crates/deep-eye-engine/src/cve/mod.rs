//! CVE intelligence parity: matcher, live lookup helpers, compliance link.
//! Offline correlation foundation already lives in `deep_eye_core::{cpe,version,tech,vuln}`.

use crate::findings::Vuln;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use deep_eye_core::vuln::{correlate, open_in_memory, Correlation, ProductKey, SCHEMA_SQL};

/// Structured (offline) correlation over the normalized `deep-eye-cve` catalog.
///
/// Replaces keyword `LIKE` matching when CPE/version data exists: exact
/// vendor+product binding, `cpeMatch` range tests, KEV/EPSS left join, and
/// dedupe by `(cpe_or_purl, cve_id)`. The keyword path above stays for parity.
pub use deep_eye_cve::{
    correlate as correlate_structured, correlate_named as correlate_structured_named,
    correlate_path as correlate_structured_catalog, open_in_memory as open_structured_catalog,
    resolve_product as resolve_correlated_product, CorrelatedCve as StructuredCorrelation,
    Error as StructuredCorrelationError,
};

/// Open the normalized catalog at `path` (creating + migrating it) and
/// correlate one technology offline. Thin wrapper over `deep_eye_cve`.
pub fn correlate_technology_catalog(
    path: impl AsRef<std::path::Path>,
    tech: &deep_eye_core::tech::Technology,
) -> Result<Vec<deep_eye_cve::CorrelatedCve>, deep_eye_cve::Error> {
    deep_eye_cve::correlate_path(path, tech)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveEntry {
    pub cve_id: String,
    pub description: String,
    pub severity: String,
    #[serde(default)]
    pub cvss_score: Option<f32>,
    #[serde(default)]
    pub cwe_id: Option<String>,
    #[serde(default)]
    pub affected_products: Vec<String>,
}

/// Keyword-based matcher parity (Python `cve_matcher.py _TYPE_TERMS`), superseded by
/// structured correlation when CPE/version data exists.
pub fn type_terms(kind: &str) -> Vec<String> {
    let lower = kind.to_ascii_lowercase();
    let rows: &[(&[&str], &[&str])] = &[
        (&["sql", "sqli"], &["sql injection", "sqli"]),
        (
            &["xss", "cross-site scripting"],
            &["xss", "cross-site scripting"],
        ),
        (
            &["command", "rce", "code injection"],
            &["command injection", "rce", "remote code execution"],
        ),
        (&["xxe", "xml external"], &["xxe", "xml external"]),
        (&["ssrf"], &["ssrf", "server-side request forgery"]),
        (
            &["path", "traversal", "lfi"],
            &["path traversal", "directory traversal", "lfi"],
        ),
        (&["ssti", "template"], &["ssti", "template injection"]),
        (
            &["open redirect", "redirect"],
            &["open redirect", "url redirection"],
        ),
        (&["csrf"], &["csrf", "cross-site request forgery"]),
        (
            &["auth", "jwt", "session", "broken"],
            &["authentication", "authorization", "jwt", "session fixation"],
        ),
        (&["deserial"], &["deserialization", "unserialize"]),
        (&["upload"], &["file upload", "unrestricted upload"]),
        (
            &["smuggl"],
            &["http request smuggling", "request smuggling"],
        ),
        (&["prototype", "pollution"], &["prototype pollution"]),
        (
            &["idor", "bola"],
            &["idor", "insecure direct object", "bola"],
        ),
        (&["cors"], &["cors", "cross-origin"]),
        (
            &["header", "host header", "crlf"],
            &[
                "http header injection",
                "host header",
                "crlf",
                "response splitting",
            ],
        ),
        (
            &["log4j", "log4shell", "jndi"],
            &["log4j", "log4shell", "jndi"],
        ),
    ];
    let mut out = Vec::new();
    for (keys, terms) in rows {
        if keys.iter().any(|k| lower.contains(k)) {
            out.extend(terms.iter().map(|s| s.to_string()));
        }
    }
    out
}

/// Find entries whose description/product matches the finding type terms.
pub fn match_entries(kind: &str, entries: &[CveEntry]) -> Vec<CveEntry> {
    let terms = type_terms(kind);
    entries
        .iter()
        .filter(|e| {
            let hay =
                format!("{} {}", e.description, e.affected_products.join(" ")).to_ascii_lowercase();
            terms.iter().any(|t| hay.contains(t))
        })
        .cloned()
        .collect()
}

/// Enrich a finding with related CVE references (dedup, cap 5).
pub fn enrich_vulnerability(vuln: &mut Vuln, entries: &[CveEntry]) {
    if !vuln.cve_references.is_empty() {
        return;
    }
    let matches = match_entries(&vuln.kind, entries);
    let mut seen = BTreeMap::new();
    for m in matches {
        seen.entry(m.cve_id).or_insert(m.severity);
    }
    if seen.is_empty() {
        return;
    }
    let mut ids: Vec<String> = seen.keys().cloned().collect();
    ids.sort();
    ids.truncate(5);
    vuln.cve_references = ids;
}

pub fn nvd_detail_url(cve_id: &str) -> String {
    format!(
        "https://nvd.nist.gov/vuln/detail/{}",
        cve_id.trim().to_ascii_uppercase()
    )
}

pub fn exploitdb_search_url(cve_id: &str) -> String {
    format!(
        "https://www.exploit-db.com/search?cve={}",
        cve_id.trim().to_ascii_uppercase()
    )
}

pub fn github_poc_search_url(cve_id: &str) -> String {
    format!(
        "https://github.com/search?q={}+exploit+OR+poc&type=repositories",
        cve_id.trim().to_ascii_uppercase()
    )
}

pub fn attach_reference_links(cve_id: &str) -> BTreeMap<String, String> {
    let cid = cve_id.trim().to_ascii_uppercase();
    let mut m = BTreeMap::new();
    if cid.starts_with("CVE-") {
        m.insert("nvd".into(), nvd_detail_url(&cid));
        m.insert("exploit_db".into(), exploitdb_search_url(&cid));
        m.insert("github_poc".into(), github_poc_search_url(&cid));
    }
    m
}

/// Parse built-in seed list (parity minimal seed data in Python cve_matcher).
pub fn builtin_seed_entries() -> Vec<CveEntry> {
    vec![
        CveEntry {
            cve_id: "CVE-2021-44228".into(),
            description: "Apache Log4j2 JNDI Log4Shell remote code execution".into(),
            severity: "critical".into(),
            cvss_score: Some(10.0),
            cwe_id: Some("CWE-502".into()),
            affected_products: vec!["apache log4j".into()],
        },
        CveEntry {
            cve_id: "CVE-2017-5638".into(),
            description: "Apache Struts2 OGNL command injection RCE".into(),
            severity: "critical".into(),
            cvss_score: Some(10.0),
            cwe_id: Some("CWE-20".into()),
            affected_products: vec!["apache struts".into()],
        },
        CveEntry {
            cve_id: "CVE-2014-6271".into(),
            description: "GNU Bash Shellshock command injection RCE".into(),
            severity: "critical".into(),
            cvss_score: Some(9.8),
            cwe_id: Some("CWE-78".into()),
            affected_products: vec!["gnu bash".into()],
        },
        CveEntry {
            cve_id: "CVE-2019-0708".into(),
            description: "Remote Desktop Services BlueKeep RCE".into(),
            severity: "critical".into(),
            cvss_score: Some(9.8),
            cwe_id: Some("CWE-416".into()),
            affected_products: vec!["microsoft windows rdp".into()],
        },
    ]
}

#[cfg(test)]
mod structured_tests {
    use super::*;
    use deep_eye_core::tech::{normalize_technology, EvidenceMethod};
    use deep_eye_cve::{open_in_memory, quarantine, NewQuarantine};

    #[test]
    fn structured_catalog_correlates_offline() {
        let conn = open_in_memory().unwrap();
        conn.execute(
            "INSERT INTO product (product_id, vendor, product, canonical, cpe_prefix)
             VALUES (1, 'nginx', 'nginx', 'nginx:nginx', 'cpe:2.3:a:nginx:nginx')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cve (cve_id, description, kev, content_hash, updated_at)
             VALUES ('CVE-2024-0002', 'nginx range', 1, 'h', '2026-12-20T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO affected (cve_id, product_id, source_id, ecosystem, version_start_incl, version_end_excl, range_expr)
             VALUES ('CVE-2024-0002', 1, 'nvd', 'cpe', '1.20.0', '1.25.4', '1.20.0..1.25.4')",
            [],
        )
        .unwrap();
        let tech = normalize_technology("nginx", Some("1.25.3"), EvidenceMethod::Header);
        let res = correlate_structured(&conn, &tech).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].cve_id, "CVE-2024-0002");
        assert!(res[0].in_kev);
        assert!(res[0].confidence >= deep_eye_cve::KEV_HIGH_FLOOR);
        let out = correlate_structured(
            &conn,
            &normalize_technology("nginx", Some("1.25.4"), EvidenceMethod::Header),
        )
        .unwrap();
        assert!(out.is_empty());
        // Rejected input is quarantined, not dropped.
        let q = quarantine(
            &conn,
            &NewQuarantine {
                run_id: None,
                source_id: Some("nvd"),
                source_key: Some("bad"),
                reason: "invalid",
                detail: None,
                sha256: None,
            },
        )
        .unwrap();
        assert_eq!(q, 1);
    }
}
