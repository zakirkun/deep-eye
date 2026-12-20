//! Defense module tests: every fixture must yield at least one detection, and
//! negatives must stay clean.

use deep_eye_engine::defense::{
    fixtures, forensics, hardening, headers, mappings, misconfig, threat_intel, tls,
};
use deep_eye_engine::findings::{Severity, Vuln};

fn header_list(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

const NOW_2026_12_20: u64 = 1_797_768_000; // 2026-12-20T12:00:00Z

// --- headers ---------------------------------------------------------------

#[test]
fn headers_flags_missing_and_weak() {
    let hdrs = header_list(fixtures::RESPONSE_HEADERS);
    let found = headers::analyze(&hdrs);
    let kinds: Vec<&str> = found.iter().map(|v| v.kind.as_str()).collect();
    assert!(kinds.contains(&"headers.hsts_missing"), "{kinds:?}");
    assert!(kinds.contains(&"headers.csp_missing"), "{kinds:?}");
    assert!(kinds.contains(&"headers.cookie_no_secure"), "{kinds:?}");
    assert!(kinds.contains(&"headers.cookie_no_httponly"), "{kinds:?}");
    assert!(!found.is_empty());
}

#[test]
fn headers_clean_set_has_no_high_severity() {
    let hdrs = header_list(
        "Strict-Transport-Security: max-age=31536000; includeSubDomains\n\
         Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\n\
         X-Content-Type-Options: nosniff\n\
         Referrer-Policy: strict-origin-when-cross-origin\n\
         Permissions-Policy: geolocation=()\n\
         Cross-Origin-Opener-Policy: same-origin\n\
         Cross-Origin-Resource-Policy: same-origin\n\
         Set-Cookie: s=1; Secure; HttpOnly; SameSite=Lax",
    );
    let found = headers::analyze(&hdrs);
    assert!(
        found.iter().all(|v| v.sev() < Severity::Medium),
        "{found:?}"
    );
}

#[test]
fn headers_raw_parsing_matches_analyze() {
    let raw = "Server: x\nSet-Cookie: a=b\n";
    assert_eq!(
        headers::analyze_raw(raw).len(),
        headers::analyze(&header_list(raw)).len()
    );
}

// --- misconfig -------------------------------------------------------------

#[test]
fn misconfig_detects_disclosure_and_cors() {
    let hdrs = header_list(fixtures::RESPONSE_HEADERS);
    let body = b"<title>Index of /</title>\n-----BEGIN RSA PRIVATE KEY-----\n";
    let resp = misconfig::Response {
        url: "https://example.test/",
        status: 200,
        headers: &hdrs,
        body,
    };
    let found = misconfig::analyze(&resp);
    let kinds: Vec<&str> = found.iter().map(|v| v.kind.as_str()).collect();
    assert!(kinds.contains(&"misconfig.directory_listing"), "{kinds:?}");
    assert!(kinds.contains(&"misconfig.version_disclosure"), "{kinds:?}");
    assert!(
        kinds.contains(&"misconfig.private_key_exposed"),
        "{kinds:?}"
    );
    assert!(kinds.contains(&"misconfig.cors_wildcard"), "{kinds:?}");

    let report = misconfig::report(&resp);
    assert_eq!(report.findings.len(), found.len());
    assert_eq!(report.status, 200);
}

#[test]
fn misconfig_clean_response() {
    let hdrs = header_list("X-Content-Type-Options: nosniff\nCache-Control: no-store\nAccess-Control-Allow-Origin: https://app.example\n");
    let resp = misconfig::Response {
        url: "https://example.test/",
        status: 200,
        headers: &hdrs,
        body: b"<html>ok</html>",
    };
    assert!(misconfig::analyze(&resp).is_empty());
}

// --- tls -------------------------------------------------------------------

#[test]
fn tls_parses_good_certificate() {
    let info = tls::inspect_pem(fixtures::CERT_GOOD_PEM).expect("good cert parses");
    assert_eq!(info.public_key_algorithm, "RSA");
    assert_eq!(info.public_key_bits, Some(2048));
    assert!(
        info.san_dns.iter().any(|s| s == "example.com"),
        "{:?}",
        info.san_dns
    );
    assert!(info.matches_host("example.com"));
    assert!(info.matches_host("www.example.com"));
    assert!(!info.matches_host("other.example"));
    assert_eq!(info.not_after_rfc3339.len(), 20); // YYYY-MM-DDTHH:MM:SSZ
}

#[test]
fn tls_expired_certificate_flagged() {
    let info = tls::inspect_pem(fixtures::CERT_EXPIRED_PEM).expect("expired cert parses");
    let found = tls::analyze_info(&info, Some("example.com"), NOW_2026_12_20);
    let kinds: Vec<&str> = found.iter().map(|v| v.kind.as_str()).collect();
    assert!(kinds.contains(&"tls.expired"), "{kinds:?}");
}

#[test]
fn tls_weak_certificate_flagged() {
    let info = tls::inspect_pem(fixtures::CERT_WEAK_PEM).expect("weak cert parses");
    let found = tls::analyze_info(&info, None, NOW_2026_12_20);
    let kinds: Vec<&str> = found.iter().map(|v| v.kind.as_str()).collect();
    assert!(kinds.contains(&"tls.weak_key"), "{kinds:?}");
    assert!(kinds.contains(&"tls.weak_signature"), "{kinds:?}");
}

#[test]
fn tls_hostname_mismatch_flagged() {
    let info = tls::inspect_pem(fixtures::CERT_GOOD_PEM).unwrap();
    let found = tls::analyze_info(&info, Some("evil.example"), NOW_2026_12_20);
    assert!(found.iter().any(|v| v.kind == "tls.hostname_mismatch"));
}

#[test]
fn tls_garbage_is_none_not_panic() {
    assert!(tls::inspect_der(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
    assert!(tls::inspect_pem("not a cert").is_none());
    assert!(tls::inspect_der(&[]).is_none());
}

#[test]
fn tls_rfc3339_roundtrip_known_epoch() {
    assert_eq!(tls::rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(tls::rfc3339(1_797_768_000), "2026-12-20T12:00:00Z");
}

// --- forensics -------------------------------------------------------------

#[test]
fn forensics_auth_bruteforce() {
    let found = forensics::analyze_auth(fixtures::AUTH_LOG);
    let kinds: Vec<&str> = found.iter().map(|v| v.kind.as_str()).collect();
    assert!(kinds.contains(&"forensics.auth_bruteforce"), "{kinds:?}");
    assert!(kinds.contains(&"forensics.auth_invalid_users"), "{kinds:?}");
    let summary = forensics::auth_summary(fixtures::AUTH_LOG);
    assert_eq!(
        summary.top_source_ips.first().map(|(ip, _)| ip.as_str()),
        Some("203.0.113.5")
    );
    assert_eq!(summary.successful_logins, 1);
}

#[test]
fn forensics_access_scanner() {
    let found = forensics::analyze_access(fixtures::ACCESS_LOG);
    let kinds: Vec<&str> = found.iter().map(|v| v.kind.as_str()).collect();
    assert!(kinds.contains(&"forensics.access_scanner_ua"), "{kinds:?}");
    assert!(
        kinds.contains(&"forensics.access_suspicious_paths"),
        "{kinds:?}"
    );
}

#[test]
fn forensics_edr_suspicious() {
    let summary = forensics::edr_summary(fixtures::EDR_JSONL);
    assert_eq!(summary.events, 3);
    let found = forensics::analyze_edr(fixtures::EDR_JSONL);
    assert!(
        found
            .iter()
            .any(|v| v.kind == "forensics.edr_suspicious_process"),
        "{found:?}"
    );
}

#[test]
fn forensics_windows_events() {
    let summary = forensics::windows_events(fixtures::WINDOWS_SECURITY_XML);
    assert_eq!(summary.by_event_id.get(&4625).copied(), Some(5));
    let found = forensics::analyze_windows(fixtures::WINDOWS_SECURITY_XML);
    let kinds: Vec<&str> = found.iter().map(|v| v.kind.as_str()).collect();
    assert!(
        kinds.contains(&"forensics.win_failed_logon_burst"),
        "{kinds:?}"
    );
    assert!(
        kinds.contains(&"forensics.win_special_privileges"),
        "{kinds:?}"
    );
}

#[test]
fn forensics_ioc_extraction_with_defanging() {
    let text = "C2 at hxxp://evil.example/p.sh and 203[.]0[.]113[.]5 hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let iocs = forensics::extract_iocs(text);
    assert!(iocs.ipv4.contains("203.0.113.5"), "{iocs:?}");
    assert!(iocs.domains.contains("evil.example"), "{iocs:?}");
    assert!(
        iocs.urls.iter().any(|u| u == "http://evil.example/p.sh"),
        "{iocs:?}"
    );
    assert_eq!(iocs.sha256.len(), 1);
}

// --- threat_intel ----------------------------------------------------------

#[test]
fn threat_intel_yaml_feed() {
    let inds = threat_intel::parse_feed_yaml(fixtures::INTEL_FEED_YAML);
    assert_eq!(inds.len(), 4, "{inds:?}");
    assert!(inds.iter().any(|i| i.kind == "ipv4"
        && i.value == "203.0.113.5"
        && i.technique.as_deref() == Some("T1110")));
}

#[test]
fn threat_intel_stix_and_misp() {
    let stix = threat_intel::parse_stix(fixtures::STIX_BUNDLE);
    assert_eq!(stix.len(), 2, "{stix:?}");
    let misp = threat_intel::parse_misp(fixtures::MISP_EXPORT);
    assert_eq!(misp.len(), 3, "{misp:?}");
    assert!(misp
        .iter()
        .any(|i| i.kind == "domain" && i.value == "bad.example"));
}

#[test]
fn threat_intel_matches_text_and_finds() {
    let inds = threat_intel::parse_feed_yaml(fixtures::INTEL_FEED_YAML);
    let text = "GET http://evil.example/payload.sh from 203.0.113.5";
    let m = threat_intel::match_text(&inds, text);
    assert!(m.matches.len() >= 2, "{m:?}");
    assert!(m.techniques.contains("T1110"));
    let found = threat_intel::analyze(&inds, text, "sensor");
    assert!(found.iter().any(|v| v.kind == "threat_intel.ioc_match"));
}

#[test]
fn threat_intel_no_match_no_finding() {
    let inds = threat_intel::parse_feed_yaml(fixtures::INTEL_FEED_YAML);
    assert!(
        threat_intel::analyze(&inds, "benign traffic to docs.example.org", "sensor").is_empty()
    );
}

#[test]
fn threat_intel_technique_table() {
    let t = threat_intel::technique("T1110").unwrap();
    assert_eq!(t.name, "Brute Force");
    assert_eq!(t.tactic, "credential-access");
    assert!(threat_intel::technique("T9999").is_none());
}

// --- hardening -------------------------------------------------------------

#[test]
fn hardening_ssh_profile() {
    let snap = fixtures::hardening_snapshot();
    let report = hardening::linux_ssh(&snap);
    assert_eq!(report.failed, 0, "{report:?}");
    assert!(report.passed >= 6, "{report:?}");
    assert_eq!(report.score, 100);
}

#[test]
fn hardening_failures_detected() {
    let mut snap = hardening::Snapshot::new();
    snap.insert("PermitRootLogin".into(), "yes".into());
    snap.insert("PasswordAuthentication".into(), "yes".into());
    let report = hardening::linux_ssh(&snap);
    assert!(report.failed >= 2, "{report:?}");
    let findings = report.findings();
    assert!(findings
        .iter()
        .any(|f| f.kind == "hardening.ssh_permit_root_login"));
    // Unknown items (absent from snapshot) are not failures.
    assert!(report.unknown >= 1);
    assert!(report.score < 100);
}

#[test]
fn hardening_all_profiles_serialize() {
    let snap = fixtures::hardening_snapshot();
    let reports = hardening::all(&snap);
    assert_eq!(reports.len(), 6);
    for r in &reports {
        let json = serde_json::to_string(r).unwrap();
        assert!(json.contains("\"profile\""));
    }
}

// --- mappings --------------------------------------------------------------

#[test]
fn mappings_severity_normalization() {
    use deep_eye_engine::defense::mappings::normalize_severity;
    assert_eq!(normalize_severity("HIGH"), Severity::High);
    assert_eq!(normalize_severity("moderate"), Severity::Medium);
    assert_eq!(normalize_severity("severe"), Severity::Critical);
    assert_eq!(normalize_severity("banana"), Severity::Info);
}

#[test]
fn mappings_attack_and_d3fend() {
    let v = Vuln::new(
        "forensics.auth_bruteforce",
        "high",
        "auth.log",
        "failed passwords",
        "block",
    );
    let m = mappings::map(&v);
    assert_eq!(m.severity, Severity::High);
    assert!(m.attack.iter().any(|t| t.id == "T1110"), "{m:?}");
    assert!(m.d3fend.iter().any(|h| h.starts_with("D3-")));
    assert!(m
        .sigma
        .to_yaml()
        .contains("title: Deep Eye: forensics.auth_bruteforce"));
}

#[test]
fn mappings_sigma_ids_are_stable() {
    let v = Vuln::new("headers.csp_missing", "medium", "x", "y", "z");
    let a = mappings::sigma_rule(&v);
    let b = mappings::sigma_rule(&v);
    assert_eq!(a.id, b.id);
    assert_eq!(a.level, "medium");
    let yaml = a.to_yaml();
    assert!(yaml.contains("logsource:"));
    assert!(yaml.contains("detection:"));
}
