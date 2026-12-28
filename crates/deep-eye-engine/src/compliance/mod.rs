//! Compliance mapping parity (PCI DSS v4, SOC 2, ISO 27001) + framework embeddings.
//! Python `utils/compliance/frameworks/*.json` are the reference datasets;
//! this module embeds normalized maps so Rust has parity even if JSON files are absent.

use crate::findings::Vuln;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameworkControl {
    pub framework: String,
    pub control_id: String,
    pub title: String,
    #[serde(default)]
    pub keywords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub frameworks: Vec<String>,
    pub matched: usize,
    pub unmatched: usize,
}

pub const FRAMEWORK_KEYS: &[&str] = &["pci_dss", "soc2", "iso_27001"];

fn builtin_frameworks() -> Vec<FrameworkControl> {
    let rows: &[(&str, &str, &str, &[&str])] = &[
        (
            "pci_dss",
            "6.2.4",
            "Prevent common attacks on bespoke software",
            &[
                "sql injection",
                "xss",
                "csrf",
                "command injection",
                "ssti",
                "xxe",
                "path traversal",
                "lfi",
                "rfi",
                "nosql injection",
                "ldap injection",
                "crlf",
            ],
        ),
        (
            "pci_dss",
            "6.3.2",
            "Inventory bespoke software components for vulnerabilities",
            &["cve", "outdated", "dependency", "supply chain", "component"],
        ),
        (
            "pci_dss",
            "8.3.6",
            "Strong authentication factors",
            &[
                "authentication",
                "weak credentials",
                "broken authentication",
                "jwt",
                "session",
            ],
        ),
        (
            "pci_dss",
            "4.2.1",
            "Strong cryptography during transmission",
            &[
                "sensitive data exposure",
                "cleartext",
                "https",
                "ssl",
                "tls",
            ],
        ),
        (
            "pci_dss",
            "10.2.1",
            "Audit logs protect against tampering",
            &["information disclosure", "stack trace", "log"],
        ),
        (
            "pci_dss",
            "1.3.1",
            "Restrict inbound traffic to cardholder data environment",
            &["open port", "port", "ssrf", "misconfiguration"],
        ),
        (
            "soc2",
            "CC6.1",
            "Logical access security software and infrastructure",
            &[
                "authentication",
                "authentication bypass",
                "idor",
                "bola",
                "jwt",
                "oauth",
                "access control",
            ],
        ),
        (
            "soc2",
            "CC6.6",
            "Boundaries against external threats",
            &[
                "ssrf",
                "open redirect",
                "cors",
                "host header",
                "smuggling",
                "cache poisoning",
                "waf",
            ],
        ),
        (
            "soc2",
            "CC7.1",
            "Detect configuration changes and vulnerabilities",
            &[
                "misconfiguration",
                "security misconfiguration",
                "missing header",
                "debug",
                "directory",
                "exposure",
            ],
        ),
        (
            "soc2",
            "CC7.2",
            "Monitor for anomalies",
            &["anomaly", "race condition", "rate limit"],
        ),
        (
            "soc2",
            "CC8.1",
            "Change management",
            &[
                "supply chain",
                "prototype pollution",
                "mass assignment",
                "outdated",
            ],
        ),
        (
            "iso_27001",
            "A.8.8",
            "Management of technical vulnerabilities",
            &[
                "cve",
                "vulnerability",
                "outdated",
                "dependency",
                "supply chain",
            ],
        ),
        (
            "iso_27001",
            "A.8.20",
            "Networks security",
            &[
                "ssrf",
                "open port",
                "smuggling",
                "host header",
                "cache poisoning",
            ],
        ),
        (
            "iso_27001",
            "A.8.24",
            "Use of cryptography",
            &[
                "tls",
                "ssl",
                "cleartext",
                "sensitive data exposure",
                "jwt",
                "csrf",
            ],
        ),
        (
            "iso_27001",
            "A.8.5",
            "Secure authentication",
            &[
                "authentication",
                "login",
                "session",
                "weak credentials",
                "broken authentication",
            ],
        ),
        (
            "iso_27001",
            "A.8.26",
            "Application security requirements",
            &[
                "xss",
                "sql injection",
                "command injection",
                "ssti",
                "xxe",
                "path traversal",
                "lfi",
                "rfi",
                "nosql",
                "ldap",
            ],
        ),
        (
            "iso_27001",
            "A.8.16",
            "Monitoring activities",
            &["information disclosure", "log", "stack trace", "anomaly"],
        ),
    ];
    rows.iter()
        .map(|(f, id, title, kws)| FrameworkControl {
            framework: (*f).to_string(),
            control_id: (*id).to_string(),
            title: (*title).to_string(),
            keywords: kws.iter().map(|s| s.to_string()).collect(),
        })
        .collect()
}

pub fn load_frameworks(keys: &[String]) -> Vec<FrameworkControl> {
    let selected: Vec<String> = if keys.is_empty() {
        FRAMEWORK_KEYS.iter().map(|s| s.to_string()).collect()
    } else {
        keys.to_vec()
    };
    builtin_frameworks()
        .into_iter()
        .filter(|c| {
            selected
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&c.framework))
        })
        .collect()
}

/// Map one vuln type/description to matching framework controls.
pub fn map_vuln(
    vuln_type: &str,
    description: &str,
    frameworks: &[String],
) -> Vec<(String, String)> {
    let hay = format!("{} {}", vuln_type, description).to_ascii_lowercase();
    let mut out = Vec::new();
    for c in load_frameworks(frameworks) {
        if c.keywords
            .iter()
            .any(|kw| hay.contains(&kw.to_ascii_lowercase()))
        {
            out.push((c.framework, c.control_id));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Enrich findings in-place with a `compliance` map: {pci_dss: [...], soc2: [...], iso_27001: [...]}.
pub fn enrich_vulnerabilities(vulns: &mut [Vuln], framework_keys: &[String]) -> ComplianceReport {
    let mut matched = 0usize;
    let mut unmatched = 0usize;
    for v in vulns.iter_mut() {
        let pairs = map_vuln(&v.kind, &v.description, framework_keys);
        if pairs.is_empty() {
            unmatched += 1;
            continue;
        }
        matched += 1;
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (fw, ctrl) in pairs {
            map.entry(fw).or_default().push(ctrl);
        }
        let mut obj = serde_json::Map::new();
        for (k, mut list) in map {
            list.sort();
            list.dedup();
            obj.insert(
                k,
                Value::Array(list.into_iter().map(Value::String).collect()),
            );
        }
        v.compliance = Some(Value::Object(obj));
    }
    ComplianceReport {
        frameworks: if framework_keys.is_empty() {
            FRAMEWORK_KEYS.iter().map(|s| s.to_string()).collect()
        } else {
            framework_keys.to_vec()
        },
        matched,
        unmatched,
    }
}

pub fn framework_catalog_json() -> Value {
    json!(builtin_frameworks())
}

/// CVSS/CWE mapping parity (`utils/cvss_cwe_mapper.py`).
pub fn cvss_cwe_for_type(
    vuln_type: &str,
) -> Option<(f32, &'static str, &'static str, &'static str)> {
    let t = vuln_type.to_ascii_lowercase();
    let rows: [(&str, f32, &str, &str, &str); 22] = [
        (
            "sql injection",
            9.8,
            "CWE-89",
            "SQL Injection",
            "A03:2021-Injection",
        ),
        (
            "xss",
            6.1,
            "CWE-79",
            "Cross-Site Scripting",
            "A03:2021-Injection",
        ),
        (
            "command injection",
            9.8,
            "CWE-78",
            "OS Command Injection",
            "A03:2021-Injection",
        ),
        (
            "ssrf",
            7.5,
            "CWE-918",
            "Server-Side Request Forgery",
            "A10:2021-SSRF",
        ),
        (
            "xxe",
            7.5,
            "CWE-611",
            "XML External Entity",
            "A05:2021-Security Misconfiguration",
        ),
        (
            "path traversal",
            7.5,
            "CWE-22",
            "Path Traversal",
            "A01:2021-Broken Access Control",
        ),
        (
            "lfi",
            7.5,
            "CWE-98",
            "Local File Inclusion",
            "A03:2021-Injection",
        ),
        (
            "rfi",
            9.8,
            "CWE-98",
            "Remote File Inclusion",
            "A03:2021-Injection",
        ),
        (
            "csrf",
            6.5,
            "CWE-352",
            "Cross-Site Request Forgery",
            "A01:2021-Broken Access Control",
        ),
        (
            "open redirect",
            4.3,
            "CWE-601",
            "Open Redirect",
            "A01:2021-Broken Access Control",
        ),
        (
            "cors",
            5.3,
            "CWE-942",
            "CORS Misconfiguration",
            "A05:2021-Security Misconfiguration",
        ),
        (
            "security misconfiguration",
            5.3,
            "CWE-16",
            "Security Misconfiguration",
            "A05:2021-Security Misconfiguration",
        ),
        (
            "insecure deserialization",
            9.8,
            "CWE-502",
            "Insecure Deserialization",
            "A08:2021-Software and Data Integrity Failures",
        ),
        (
            "authentication bypass",
            9.8,
            "CWE-287",
            "Authentication Bypass",
            "A07:2021-Identification and Authentication Failures",
        ),
        (
            "information disclosure",
            5.3,
            "CWE-200",
            "Information Disclosure",
            "A01:2021-Broken Access Control",
        ),
        (
            "sensitive data exposure",
            7.5,
            "CWE-200",
            "Sensitive Data Exposure",
            "A02:2021-Cryptographic Failures",
        ),
        (
            "jwt",
            7.5,
            "CWE-347",
            "JWT Verification Bypass",
            "A02:2021-Cryptographic Failures",
        ),
        (
            "broken authentication",
            7.5,
            "CWE-287",
            "Broken Authentication",
            "A07:2021-Identification and Authentication Failures",
        ),
        (
            "ssti",
            9.8,
            "CWE-1336",
            "Server-Side Template Injection",
            "A03:2021-Injection",
        ),
        (
            "crlf",
            6.1,
            "CWE-93",
            "CRLF Injection",
            "A03:2021-Injection",
        ),
        (
            "host header",
            5.3,
            "CWE-644",
            "Host Header Injection",
            "A03:2021-Injection",
        ),
        (
            "ldap injection",
            7.5,
            "CWE-90",
            "LDAP Injection",
            "A03:2021-Injection",
        ),
    ];
    for (key, score, cwe, name, owasp) in rows {
        if t.contains(key) {
            return Some((score, cwe, name, owasp));
        }
    }
    None
}

pub fn enrich_cvss_cwe(vulns: &mut [Vuln]) {
    for v in vulns.iter_mut() {
        if v.cvss_score.is_none() || v.cwe_id.is_none() {
            if let Some((score, cwe, name, _owasp)) = cvss_cwe_for_type(&v.kind) {
                if v.cvss_score.is_none() {
                    v.cvss_score = Some(score);
                }
                if v.cwe_id.is_none() {
                    v.cwe_id = Some(cwe.to_string());
                }
                if v.description.is_empty() {
                    v.description = name.to_string();
                }
            }
        }
    }
}
