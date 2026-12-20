//! Embedded, sanitized fixtures used by the defense modules' tests.
//!
//! Everything here is synthetic: reserved documentation ranges
//! (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and `example`
//! domains. No real target data.

pub const AUTH_LOG: &str = include_str!("fixtures/auth.log");
pub const ACCESS_LOG: &str = include_str!("fixtures/access.log");
pub const EDR_JSONL: &str = include_str!("fixtures/edr.jsonl");
pub const WINDOWS_SECURITY_XML: &str = include_str!("fixtures/security.xml");
pub const INTEL_FEED_YAML: &str = include_str!("fixtures/feed.yaml");
pub const STIX_BUNDLE: &str = include_str!("fixtures/stix.json");
pub const MISP_EXPORT: &str = include_str!("fixtures/misp.json");
pub const RESPONSE_HEADERS: &str = include_str!("fixtures/response_headers.txt");
pub const HARDENING_SNAPSHOT: &str = include_str!("fixtures/hardening_snapshot.txt");

/// Certificate valid 2026-12-20 → 2036-12-17, RSA 2048, sha256, CN=example.com,
/// SAN example.com + www.example.com, CA:TRUE.
pub const CERT_GOOD_PEM: &str = include_str!("fixtures/good.pem");
/// Certificate valid 2020-01-01 → 2021-01-01.
pub const CERT_EXPIRED_PEM: &str = include_str!("fixtures/expired.pem");
/// Certificate with RSA 1024 and sha1WithRSAEncryption.
pub const CERT_WEAK_PEM: &str = include_str!("fixtures/weak.pem");

/// Key/value hardening snapshot (space-separated).
pub fn hardening_snapshot() -> super::hardening::Snapshot {
    HARDENING_SNAPSHOT
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}
