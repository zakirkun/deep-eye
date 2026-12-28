//! Header-based technology/version detection (backlog A2) and its tool entry.
//!
//! Reads an already-fetched, authorized HTTP response only: the caller passes
//! headers it already has. No network, no target interaction.
//!
//! Detection is normalized through `deep_eye_core::tech` so the correlation
//! engine (backlog A5) receives a product and version, not a bare name.

use async_trait::async_trait;
use deep_eye_core::tech::{
    normalize_name, normalize_technology, parse_product_version, EvidenceMethod, Technology,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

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
    /// Favicon identity is inherently versionless, so it keeps its 0.6 weight.
    pub fn confidence(&self) -> f64 {
        let base = self.tech.confidence();
        if self.tech.version.is_some() || self.tech.method == EvidenceMethod::Favicon {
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

// ---------------------------------------------------------------------------
// Favicon identity signal (backlog A4): Shodan-compatible mmh3 favicon hash.
// ---------------------------------------------------------------------------

/// Standard base64 alphabet (RFC 4648), no line wrapping.
const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64-encode `data` with a newline every 76 characters (RFC 2045 style),
/// which is exactly what Shodan hashes. Pure, allocation-bounded.
pub fn base64_mime(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4 + data.len() / 57 + 1);
    let mut line_len = 0usize;
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        let mut quad = [
            B64_ALPHABET[((n >> 18) & 0x3f) as usize],
            B64_ALPHABET[((n >> 12) & 0x3f) as usize],
            B64_ALPHABET[((n >> 6) & 0x3f) as usize],
            B64_ALPHABET[(n & 0x3f) as usize],
        ];
        match chunk.len() {
            1 => {
                quad[2] = b'=';
                quad[3] = b'=';
            }
            2 => quad[3] = b'=',
            _ => {}
        }
        for &c in &quad {
            out.push(c as char);
            line_len += 1;
            if line_len == 76 {
                out.push('\n');
                line_len = 0;
            }
        }
    }
    if line_len != 0 {
        out.push('\n');
    }
    out
}

/// MurmurHash3 x86 32-bit (`mmh3.hash`), unsigned intermediate.
fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e2d51;
    const C2: u32 = 0x1b873593;
    let mut h1 = seed;
    let nblocks = data.len() / 4;
    for i in 0..nblocks {
        let mut k1 = u32::from_le_bytes([
            data[i * 4],
            data[i * 4 + 1],
            data[i * 4 + 2],
            data[i * 4 + 3],
        ]);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe6546b64);
    }
    let tail = &data[nblocks * 4..];
    let mut k1 = 0u32;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if let Some(&b) = tail.first() {
        k1 ^= b as u32;
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
    }
    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85ebca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2ae35);
    h1 ^= h1 >> 16;
    h1
}

/// Shodan-compatible favicon hash: base64 (76-char lines) of the raw favicon
/// bytes, MurmurHash3 x86 32-bit, returned as a signed 32-bit integer.
pub fn favicon_hash(favicon: &[u8]) -> i32 {
    murmur3_32(base64_mime(favicon).as_bytes(), 0) as i32
}

/// One entry in the favicon hash table (`data/tech_favicon_map.json`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FaviconEntry {
    pub hash: i32,
    pub product: String,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// Hash -> entry table, keyed by the signed 32-bit hash.
pub type FaviconMap = BTreeMap<i32, FaviconEntry>;

#[derive(Deserialize)]
struct FaviconFile {
    entries: Vec<FaviconEntry>,
}

/// Embedded, hand-authored hash table. Deliberately tiny: placeholder values
/// documented in `data/tech_favicon_map.json`. Not vendored Wappalyzer data.
const FAVICON_MAP_JSON: &str = include_str!("../../../data/tech_favicon_map.json");

fn favicon_map() -> &'static FaviconMap {
    static MAP: OnceLock<FaviconMap> = OnceLock::new();
    MAP.get_or_init(|| {
        serde_json::from_str::<FaviconFile>(FAVICON_MAP_JSON)
            .map(|f| f.entries.into_iter().map(|e| (e.hash, e)).collect())
            .unwrap_or_default()
    })
}

/// Look up a favicon hash in the embedded table.
pub fn lookup_favicon_hash(hash: i32) -> Option<&'static FaviconEntry> {
    favicon_map().get(&hash)
}

/// Detect a technology from already-fetched favicon bytes.
///
/// Returns `None` on a hash-table miss. On a hit, emits a `Detection` with
/// `EvidenceMethod::Favicon` (base confidence 0.6 per raw 03 §8) and the hash
/// as evidence. Reads only the supplied bytes; never fetches anything.
pub fn detect_from_favicon(favicon: &[u8]) -> Option<Detection> {
    if favicon.is_empty() {
        return None;
    }
    let hash = favicon_hash(favicon);
    let entry = lookup_favicon_hash(hash)?;
    let name = entry.name.clone().unwrap_or_else(|| entry.product.clone());
    let normalized = normalize_name(&name);
    let mut tech = normalize_technology(&normalized, None, EvidenceMethod::Favicon);
    if entry.vendor.is_some() {
        tech.vendor = entry.vendor.clone();
    }
    if entry.product != normalized && !entry.product.is_empty() {
        tech.product = Some(normalize_name(&entry.product));
    }
    if tech.name.is_empty() {
        return None;
    }
    Some(Detection {
        tech,
        evidence: format!("favicon:mmh3={hash}"),
    })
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

    // -- A4: favicon mmh3 hash identity signal ----------------------------

    /// Deterministic fixture bytes standing in for a fetched favicon. Its
    /// base64-mime mmh3 hash is the table entry in `data/tech_favicon_map.json`.
    fn favicon_fixture() -> Vec<u8> {
        b"deep-eye-favicon-fixture-acme-panel-v1\x00\x01\x02\x03".to_vec()
    }

    #[test]
    fn mmh3_matches_reference_vectors() {
        // Reference MurmurHash3 x86 32-bit outputs for seed 0.
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"foo", 0) as i32, -156908512);
        assert_eq!(murmur3_32(b"hello", 0) as i32, 613153351);
    }

    #[test]
    fn mime_base64_matches_reference() {
        assert_eq!(base64_mime(b""), "");
        assert_eq!(base64_mime(b"f"), "Zg==\n");
        assert_eq!(base64_mime(b"fo"), "Zm8=\n");
        assert_eq!(base64_mime(b"foo"), "Zm9v\n");
        // 57 input bytes produce exactly 76 base64 chars, then a newline.
        let long: Vec<u8> = (0..57u8).collect();
        let encoded = base64_mime(&long);
        assert_eq!(encoded.len(), 77);
        assert_eq!(&encoded[76..], "\n");
        assert!(encoded.bytes().take(76).all(|b| b != b'\n'));
        // 58 bytes: 80 base64 chars wrap to 76 + newline + 4 + newline.
        let long: Vec<u8> = (0..58u8).collect();
        let encoded = base64_mime(&long);
        assert_eq!(encoded.matches('\n').count(), 2);
        assert_eq!(encoded.len(), 82);
    }

    #[test]
    fn favicon_fixture_hash_is_stable_and_signed() {
        let bytes = favicon_fixture();
        let hash = favicon_hash(&bytes);
        assert_eq!(hash, 1262303957);
        assert_eq!(favicon_hash(&bytes), hash);
        // A short common input yields a negative signed hash.
        assert_eq!(favicon_hash(b"hello world"), -1787112514);
        assert!(favicon_hash(b"hello world") < 0);
    }

    #[test]
    fn favicon_hash_miss_yields_no_finding() {
        assert_eq!(lookup_favicon_hash(1), None);
        assert!(detect_from_favicon(b"unlisted favicon bytes").is_none());
        assert!(detect_from_favicon(b"").is_none());
        assert_eq!(
            lookup_favicon_hash(favicon_hash(&favicon_fixture()))
                .unwrap()
                .product,
            "acme_panel"
        );
    }

    #[test]
    fn favicon_hash_match_yields_favicon_detection_at_0_6() {
        let d = detect_from_favicon(&favicon_fixture()).expect("fixture is in map");
        assert_eq!(d.tech.name, "acme_panel");
        assert_eq!(d.tech.vendor.as_deref(), Some("acme"));
        assert_eq!(d.tech.product.as_deref(), Some("acme_panel"));
        assert_eq!(d.tech.version, None);
        assert_eq!(d.tech.method, EvidenceMethod::Favicon);
        // Confidence per raw 03 §8: favicon hash match x0.6; unversioned
        // favicon detections stay at the base 0.6 (no version signal).
        assert!((d.confidence() - 0.6).abs() < 1e-9);
        assert_eq!(d.evidence, "favicon:mmh3=1262303957");
    }
}
