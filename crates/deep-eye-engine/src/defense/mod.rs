//! Defensive / blue-team analysis modules.
//!
//! All analyzers are pure functions over caller-supplied artifacts (headers,
//! HTTP responses, PEM/JSON certificate metadata, log text, IOC feeds, config
//! inventories). No module performs network I/O, so they are safe to run
//! against collected evidence in offline or air-gapped environments.
//!
//! Findings use the engine's canonical [`crate::findings::Vuln`] contract and
//! typed reports derive `serde::Serialize`.

pub mod fixtures;
pub mod forensics;
pub mod hardening;
pub mod headers;
pub mod mappings;
pub mod misconfig;
pub mod threat_intel;
pub mod tls;

use crate::findings::Vuln;

/// Build a finding with the defense module conventions: `kind` is namespaced
/// (`<module>.<check>`), evidence is a short factual string, remediation is
/// actionable.
pub(crate) fn finding(
    kind: &str,
    severity: &str,
    target: &str,
    evidence: impl Into<String>,
    remediation: impl Into<String>,
) -> Vuln {
    Vuln::new(kind, severity, target, evidence, remediation)
}

/// Case-insensitive HTTP header lookup returning every value for `name`.
pub(crate) fn header_values<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> impl Iterator<Item = &'a str> {
    let name = name.to_ascii_lowercase();
    headers
        .iter()
        .filter(move |(k, _)| k.eq_ignore_ascii_case(&name))
        .map(|(_, v)| v.as_str())
}

/// First value for a header, case-insensitive.
pub(crate) fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    header_values(headers, name).next()
}
