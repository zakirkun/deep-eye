//! Header-based technology/version detection (backlog A2) and its tool entry.
//!
//! Reads an already-fetched, authorized HTTP response only: the caller passes
//! headers it already has. No network, no target interaction.
//!
//! Detection is normalized through `deep_eye_core::tech` so the correlation
//! engine (backlog A5) receives a product and version, not a bare name.

use async_trait::async_trait;
use deep_eye_core::tech::{
    normalize_technology, parse_product_version, EvidenceMethod, Technology,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

use crate::{Tool, ToolError, ToolOutput, ToolSpec};

/// Headers whose value is a whitespace-separated list of `product/version`
/// tokens, e.g. `nginx/1.25.3 (Ubuntu)` or
/// `Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f`.
const TOKEN_HEADERS: &[&str] = &[
    "server",
    "x-powered-by",
    "x-runtime",
    "x-aem-instance",
    "x-drupal-cache",
];

/// Headers carrying the version alone, with the product implied by the name.
const VERSION_ONLY_HEADERS: &[(&str, &str)] = &[
    ("x-aspnet-version", "asp.net"),
    ("x-aspnetmvc-version", "asp.net mvc"),
];

/// Headers whose value is `product version`, space separated (`WordPress 6.4`).
const PRODUCT_SPACE_VERSION_HEADERS: &[&str] = &["x-generator"];

/// Confidence multiplier for a detection with no version. The product is still
/// usable against unbounded CPE matches, but the observation is weaker evidence.
pub const UNVERSIONED_SCALE: f64 = 0.8;

/// One detected technology plus the raw header line that produced it.
#[derive(Debug, Clone, PartialEq)]
pub struct Detection {
    pub tech: Technology,
    /// Raw `Name: value` line, preserved so a report can cite the evidence.
    pub evidence: String,
}

impl Detection {
    /// Evidence-method confidence, scaled down when no version was captured.
    pub fn confidence(&self) -> f64 {
        let base = self.tech.confidence();
        if self.tech.version.is_some() {
            base
        } else {
            base * UNVERSIONED_SCALE
        }
    }
}

/// Detect technologies from response headers.
///
/// Unknown products are still reported (`vendor = None`) so callers can show
/// them; `correlate` refuses them rather than guessing a CPE vendor.
pub fn detect_from_headers(headers: &BTreeMap<String, String>) -> Vec<Detection> {
    let mut out: Vec<Detection> = Vec::new();

    for name in TOKEN_HEADERS {
        let Some((key, value)) = lookup(headers, name) else {
            continue;
        };
        let evidence = format!("{key}: {value}");
        for token in value.split_whitespace() {
            if let Some((product, version)) = parse_product_version(token) {
                push(&mut out, product, Some(version), &evidence);
            } else if is_plain_product(token) {
                push(&mut out, token, None, &evidence);
            }
        }
    }

    for (name, product) in VERSION_ONLY_HEADERS {
        let Some((key, value)) = lookup(headers, name) else {
            continue;
        };
        let version = value.split_whitespace().next().unwrap_or(value);
        push(&mut out, product, Some(version), &format!("{key}: {value}"));
    }

    for name in PRODUCT_SPACE_VERSION_HEADERS {
        let Some((key, value)) = lookup(headers, name) else {
            continue;
        };
        let mut parts = value.split_whitespace();
        if let (Some(product), Some(version)) = (parts.next(), parts.next()) {
            push(&mut out, product, Some(version), &format!("{key}: {value}"));
        }
    }

    // Deterministic order: name, then version. Dedupe keeps the first evidence.
    out.sort_by(|a, b| (&a.tech.name, &a.tech.version).cmp(&(&b.tech.name, &b.tech.version)));
    out.dedup_by(|a, b| a.tech.name == b.tech.name && a.tech.version == b.tech.version);
    out
}

/// Detected technologies without the evidence lines.
pub fn technologies(headers: &BTreeMap<String, String>) -> Vec<Technology> {
    detect_from_headers(headers)
        .into_iter()
        .map(|d| d.tech)
        .collect()
}

/// Case-insensitive header lookup, returning the header's own casing and the
/// trimmed value. Empty values are treated as absent.
fn lookup<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<(&'a str, &'a str)> {
    let (k, v) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))?;
    let v = v.trim();
    (!v.is_empty()).then_some((k.as_str(), v))
}

/// A token with no slash that still names a product: alphanumeric/`.`/`-` only,
/// at least two chars, not a pure number. Parenthesised notes such as
/// `(Ubuntu)` are commentary, never products.
fn is_plain_product(token: &str) -> bool {
    if token.starts_with('(') {
        return false;
    }
    let token = token.trim_matches(|c: char| c == '(' || c == ')' || c == ',');
    token.len() >= 2
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        && !token.chars().all(|c| c.is_ascii_digit() || c == '.')
}

fn push(out: &mut Vec<Detection>, product: &str, version: Option<&str>, evidence: &str) {
    let tech = normalize_technology(product, version, EvidenceMethod::Header);
    if !tech.name.is_empty() {
        out.push(Detection {
            tech,
            evidence: evidence.to_string(),
        });
    }
}

/// Tool wrapper: detect technologies from headers the caller already fetched.
pub struct TechDetectTool;

#[async_trait]
impl Tool for TechDetectTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "tech_detect".into(),
            description: "Detect product/version from already-fetched HTTP response headers."
                .into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "headers": { "type": "object" }
                },
                "required": ["headers"]
            }),
            timeout_secs: 5,
            runtime: "host".into(),
            container_backed: false,
        }
    }

    async fn execute(&self, arguments: Value) -> Result<ToolOutput, ToolError> {
        let raw = arguments
            .get("headers")
            .and_then(Value::as_object)
            .ok_or_else(|| ToolError::InvalidArgs {
                tool: "tech_detect".into(),
                reason: "headers must be an object".into(),
            })?;
        let headers: BTreeMap<String, String> = raw
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
            .collect();
        let detections = detect_from_headers(&headers);
        let data = Value::Array(
            detections
                .iter()
                .map(|d| {
                    json!({
                        "name": d.tech.name,
                        "vendor": d.tech.vendor,
                        "product": d.tech.product,
                        "version": d.tech.version,
                        "cpe_prefix": d.tech.cpe_prefix(),
                        "confidence": d.confidence(),
                        "evidence": d.evidence,
                    })
                })
                .collect(),
        );
        let summary = if detections.is_empty() {
            "no technologies detected".to_string()
        } else {
            detections
                .iter()
                .map(|d| match &d.tech.version {
                    Some(v) => format!("{}/{}", d.tech.name, v),
                    None => d.tech.name.clone(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        Ok(ToolOutput::success(summary, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn server_header_yields_product_and_version() {
        let got = detect_from_headers(&headers(&[("Server", "nginx/1.25.3 (Ubuntu)")]));
        assert_eq!(got.len(), 1);
        let d = &got[0];
        assert_eq!(d.tech.name, "nginx");
        assert_eq!(d.tech.vendor.as_deref(), Some("nginx"));
        assert_eq!(d.tech.product.as_deref(), Some("nginx"));
        assert_eq!(d.tech.version.as_deref(), Some("1.25.3"));
        assert_eq!(d.tech.method, EvidenceMethod::Header);
        assert_eq!(d.confidence(), 1.0);
        assert_eq!(
            d.tech.cpe_prefix().as_deref(),
            Some("cpe:2.3:a:nginx:nginx")
        );
        assert_eq!(d.evidence, "Server: nginx/1.25.3 (Ubuntu)");
    }

    #[test]
    fn server_without_version_lowers_confidence() {
        let got = detect_from_headers(&headers(&[("server", "nginx")]));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].tech.name, "nginx");
        assert_eq!(got[0].tech.version, None);
        assert!((got[0].confidence() - UNVERSIONED_SCALE).abs() < 1e-9);
    }

    #[test]
    fn multiple_tokens_in_one_header() {
        let got = detect_from_headers(&headers(&[(
            "server",
            "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f",
        )]));
        let names: Vec<&str> = got.iter().map(|d| d.tech.name.as_str()).collect();
        assert!(names.contains(&"apache"));
        assert!(names.contains(&"openssl"));
        let apache = got.iter().find(|d| d.tech.name == "apache").unwrap();
        assert_eq!(apache.tech.product.as_deref(), Some("http_server"));
        assert_eq!(apache.tech.version.as_deref(), Some("2.4.41"));
        assert!(apache.evidence.starts_with("server: Apache/2.4.41"));
    }

    #[test]
    fn powered_by_php_and_case_insensitivity() {
        let got = detect_from_headers(&headers(&[("X-Powered-By", "PHP/8.1.2")]));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].tech.name, "php");
        assert_eq!(got[0].tech.version.as_deref(), Some("8.1.2"));
    }

    #[test]
    fn version_only_header_uses_implied_product() {
        let got = detect_from_headers(&headers(&[("x-aspnet-version", "4.0.30319")]));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].tech.name, "asp_net");
        assert_eq!(got[0].tech.version.as_deref(), Some("4.0.30319"));
    }

    #[test]
    fn generator_header_split_on_space() {
        let got = detect_from_headers(&headers(&[("x-generator", "WordPress 6.4")]));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].tech.name, "wordpress");
        assert_eq!(got[0].tech.vendor.as_deref(), Some("wordpress"));
        assert_eq!(got[0].tech.version.as_deref(), Some("6.4"));
    }

    #[test]
    fn duplicate_observations_collapse() {
        let got = detect_from_headers(&headers(&[
            ("server", "nginx/1.25.3"),
            ("x-powered-by", "nginx/1.25.3"),
        ]));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].tech.version.as_deref(), Some("1.25.3"));
    }

    #[test]
    fn malformed_and_empty_headers_do_not_panic() {
        assert!(detect_from_headers(&headers(&[])).is_empty());
        assert!(detect_from_headers(&headers(&[("server", "   ")])).is_empty());
        assert!(detect_from_headers(&headers(&[("server", "///")])).is_empty());
        assert!(detect_from_headers(&headers(&[("server", "()")])).is_empty());
    }

    #[test]
    fn output_is_deterministic() {
        let got = detect_from_headers(&headers(&[
            ("server", "nginx/1.25.3"),
            ("x-powered-by", "PHP/8.1.2"),
        ]));
        let names: Vec<&str> = got.iter().map(|d| d.tech.name.as_str()).collect();
        assert_eq!(names, vec!["nginx", "php"]);
    }

    #[tokio::test]
    async fn tool_returns_structured_detections() {
        let out = TechDetectTool
            .execute(json!({ "headers": { "Server": "nginx/1.25.3" } }))
            .await
            .expect("execute");
        assert!(out.ok);
        assert_eq!(out.summary, "nginx/1.25.3");
        assert_eq!(out.data[0]["cpe_prefix"], "cpe:2.3:a:nginx:nginx");
    }

    #[tokio::test]
    async fn tool_rejects_missing_headers() {
        let err = TechDetectTool.execute(json!({})).await.unwrap_err();
        assert!(matches!(err, ToolError::InvalidArgs { .. }));
    }
}
