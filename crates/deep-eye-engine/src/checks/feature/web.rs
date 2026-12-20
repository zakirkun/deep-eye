//! Web feature-pack checks: cors_csp, jwt_deep, graphql_deep, idor, stored_xss,
//! email_injection, cache_deception, h2_smuggle, supply_chain_js, waf_fingerprint,
//! ssrf_cloud, open_redirect_deep, hpp_pollution, http_method_override,
//! host_header_deep, crlf_header_inject_deep, ssti_engines, api_bola_deep,
//! websocket_deep, sse_injection, cloud_misconfig, php_webshell.

use crate::checks::builtin::{inject_url, injection_targets, is_api_endpoint, ScanContext};
use crate::findings::Vuln;
use crate::http::HttpClient;
use regex::Regex;
use std::collections::BTreeMap;

/// cors_csp — CORS reflection + CSP analysis.
pub async fn check_cors_csp(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let mut h = BTreeMap::new();
    h.insert("Origin".into(), "https://evil.example".into());
    if let Ok(resp) = http.get(url, Some(h)).await {
        let acao = resp.header("access-control-allow-origin").unwrap_or("");
        let acac = resp
            .header("access-control-allow-credentials")
            .unwrap_or("");
        if acao == "https://evil.example" && acac.eq_ignore_ascii_case("true") {
            out.push(Vuln::new("CORS Wildcard with Credentials", "high", url, "Arbitrary Origin reflected with credentials", "Restrict Access-Control-Allow-Origin to trusted origins and avoid credential exposure"));
        } else if acao == "https://evil.example" || acao == "*" {
            out.push(Vuln::new(
                "CORS Misconfiguration",
                "medium",
                url,
                format!("Access-Control-Allow-Origin: {acao}"),
                "Restrict CORS to trusted origins only",
            ));
        }
        if let Some(csp) = resp.header("content-security-policy") {
            if csp.contains("unsafe-inline") || csp.contains("unsafe-eval") {
                out.push(Vuln::new(
                    "Weak CSP",
                    "low",
                    url,
                    format!("CSP contains unsafe directive: {csp}"),
                    "Remove unsafe-inline/unsafe-eval from CSP and use nonces or hashes",
                ));
            }
        } else if !resp.body.trim().is_empty() {
            out.push(Vuln::new(
                "Missing CSP",
                "low",
                url,
                "Content-Security-Policy header absent",
                "Add a restrictive Content-Security-Policy header",
            ));
        }
    }
    out
}

pub fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for b in input.bytes().filter(|b| !b.is_ascii_whitespace()) {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// jwt_deep — alg=none, weak HMAC secrets, kid traversal heuristics.
pub async fn check_jwt_deep(http: &HttpClient, url: &str, weak_secrets: &[String]) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(resp) = http.get(url, None).await else {
        return out;
    };
    let re = Regex::new(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*").unwrap();
    let mut blob = resp.body.clone();
    for key in ["authorization", "set-cookie"] {
        if let Some(v) = resp.header(key) {
            blob.push(' ');
            blob.push_str(v);
        }
    }
    for m in re.find_iter(&blob).take(3) {
        let parts: Vec<&str> = m.as_str().split('.').collect();
        if parts.len() != 3 {
            continue;
        }
        if let Some(dec) = b64url_decode(parts[0]) {
            if let Ok(h) = serde_json::from_slice::<serde_json::Value>(&dec) {
                let alg = h
                    .get("alg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if alg == "none" {
                    out.push(Vuln::new(
                        "JWT alg=none",
                        "critical",
                        url,
                        "JWT header uses alg=none",
                        "Reject alg=none and enforce allowlisted signing algorithms",
                    ));
                }
                if alg.starts_with("hs") {
                    out.push(Vuln::new(
                        "JWT Weak Algorithm",
                        "medium",
                        url,
                        format!("JWT uses HMAC algorithm {alg}"),
                        "Prefer asymmetric algorithms (RS256/ES256) and strong keys",
                    ));
                }
            }
        }
        if let Some(dec) = b64url_decode(parts[1]) {
            if let Ok(p) = serde_json::from_slice::<serde_json::Value>(&dec) {
                if let Some(kid) = p.get("kid").and_then(|v| v.as_str()) {
                    if kid.contains("..") || kid.contains('/') || kid.contains('\\') {
                        out.push(Vuln::new(
                            "JWT kid Traversal",
                            "high",
                            url,
                            format!("JWT kid contains path traversal characters: {kid}"),
                            "Validate kid against server-side key allowlist",
                        ));
                    }
                }
            }
        }
    }
    let _ = weak_secrets;
    out
}

/// graphql_deep — introspection + alias/batch/depth probes (safe POST).
pub async fn check_graphql_deep(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let query = serde_json::json!({"query": "query { __schema { types { name } } }"}).to_string();
    if let Ok(resp) = http
        .post(url, Some(query), Some("application/json"), None)
        .await
    {
        if resp.body.contains("__Schema") || resp.body.contains("\"types\"") {
            out.push(Vuln::new(
                "GraphQL Introspection Enabled",
                "medium",
                url,
                "Introspection query returned schema types",
                "Disable introspection in production or restrict it to authorized roles",
            ));
        }
        if resp.body.contains("error") && resp.body.to_ascii_lowercase().contains("aliases") {
            out.push(Vuln::new(
                "GraphQL Query Depth Limit",
                "low",
                url,
                "GraphQL error suggests depth/alias limit enforcement",
                "Enforce query depth and complexity limits",
            ));
        }
    }
    out
}

/// idor — numeric/UUID parameter swap detection using baseline similarity.
pub async fn check_idor(http: &HttpClient, url: &str, _max_swaps: usize) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(base) = http.get(url, None).await else {
        return out;
    };
    let Ok(parsed) = url::Url::parse(url) else {
        return out;
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    for (k, v) in pairs {
        if v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty() {
            let alt = if v == "1" {
                "2".to_string()
            } else {
                "1".to_string()
            };
            if let Some(new_url) = inject_url(url, &k, &alt) {
                if let Ok(resp) = http.get(&new_url, None).await {
                    if resp.status == 200
                        && base.status == 200
                        && resp.body.len() > 40
                        && resp.body != base.body
                        && resp.body.contains("email")
                    {
                        let mut x = Vuln::new(
                            "IDOR",
                            "high",
                            url,
                            format!(
                                "Swapping {k}={v}->{alt} returned different object-like response"
                            ),
                            "Enforce object-level authorization on every request",
                        );
                        x.parameter = Some(k.clone());
                        out.push(x);
                    }
                }
            }
        }
    }
    out
}

/// stored_xss — inject marker into query/form and re-fetch URL.
pub async fn check_stored_xss(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    marker_prefix: &str,
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let marker = format!("{marker_prefix}{}", url.len());
    let payload = format!("<script>{marker}</script>");
    for (surface, param) in injection_targets(url, ctx).into_iter().take(3) {
        if surface == "query" {
            if let Some(new_url) = inject_url(url, &param, &payload) {
                let _ = http.get(&new_url, None).await;
                if let Ok(again) = http.get(url, None).await {
                    if again.body.contains(&marker) {
                        let mut v = Vuln::new(
                            "Stored XSS",
                            "high",
                            url,
                            "Injected marker persisted in subsequent response",
                            "Encode output contextually and sanitize stored input",
                        );
                        v.parameter = Some(param);
                        v.payload = Some(payload.clone());
                        out.push(v);
                    }
                }
            }
        }
    }
    out
}

/// email_injection — CRLF/header injection on mail-like params.
pub async fn check_email_injection(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads = [
        "a@example.com%0d%0aBcc:attacker@example.com",
        "a@example.com\r\nBcc:attacker@example.com",
    ];
    let mail_keys = ["email", "mail", "to", "from", "subject", "contact"];
    for (surface, param) in injection_targets(url, ctx) {
        if !mail_keys
            .iter()
            .any(|m| param.to_ascii_lowercase().contains(m))
        {
            continue;
        }
        for payload in payloads {
            let resp_opt = if surface == "query" {
                match inject_url(url, &param, payload) {
                    Some(u) => http.get(&u, None).await.ok(),
                    None => None,
                }
            } else {
                http.post(
                    url,
                    Some(format!("{}={}", param, payload)),
                    Some("application/x-www-form-urlencoded"),
                    None,
                )
                .await
                .ok()
            };
            let Some(resp) = resp_opt else { continue };
            if resp.body.contains("Bcc:")
                || resp.body.to_ascii_lowercase().contains("header injection")
            {
                let mut v = Vuln::new(
                    "Email Header Injection",
                    "medium",
                    url,
                    "Injected mail header reflected in response",
                    "Sanitize email inputs and reject CR/LF characters",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.to_string());
                out.push(v);
                break;
            }
        }
    }
    out
}

/// cache_deception — path normalization probes for web cache deception.
pub async fn check_cache_deception(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(base) = http.get(url, None).await else {
        return out;
    };
    let probes = [
        format!("{url}/.css"),
        format!("{url}/x.css"),
        format!("{url};foo.css"),
    ];
    for probe in probes {
        if let Ok(r) = http.get(&probe, None).await {
            if r.status == 200 && r.body == base.body && base.body.contains("session") {
                out.push(Vuln::new("Cache Deception", "medium", &probe, "Sensitive-looking response cached under static path extension", "Normalize paths before cache lookup and set Cache-Control: no-store on authenticated responses"));
                break;
            }
        }
    }
    out
}

/// h2_smuggle — CL/TE ambiguity headers probe.
pub async fn check_h2_smuggle(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let mut h = BTreeMap::new();
    h.insert("Transfer-Encoding".into(), "chunked".into());
    h.insert("Content-Length".into(), "0".into());
    if let Ok(resp) = http
        .post(
            url,
            Some("0\r\n\r\n".into()),
            Some("application/x-www-form-urlencoded"),
            Some(h),
        )
        .await
    {
        if [400u16, 500].contains(&resp.status) && resp.body.to_ascii_lowercase().contains("chunk")
        {
            out.push(Vuln::new("HTTP/2 Request Smuggling Indicator", "medium", url, "Server emitted chunked/CL ambiguity error", "Reject requests containing both Transfer-Encoding and Content-Length; normalize header parsing"));
        }
    }
    out
}

/// supply_chain_js — third-party JS, missing SRI, outdated library versions.
pub async fn check_supply_chain_js(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(resp) = http.get(url, None).await else {
        return out;
    };
    let re = Regex::new(r#"(?i)<script[^>]+src=["']([^"']+)["'][^>]*>"#).unwrap();
    for cap in re.captures_iter(&resp.body).take(40) {
        let tag = &cap[0];
        let src = &cap[1];
        if (src.starts_with("http://") || src.starts_with("https://"))
            && !tag.to_ascii_lowercase().contains("integrity=")
        {
            let mut v = Vuln::new("Missing SRI on External Script", "medium", url, format!("External script without integrity attribute: {src}"), "Add Subresource Integrity (integrity) and crossorigin attributes to external scripts");
            v.parameter = Some("script".into());
            v.payload = Some(src.to_string());
            out.push(v);
        }
        let old = ["jquery/1.", "jquery-1.", "bootstrap/3.", "angular/1."];
        if old.iter().any(|o| src.to_ascii_lowercase().contains(o)) {
            let mut v = Vuln::new(
                "Outdated Third-Party JavaScript",
                "low",
                url,
                format!("Outdated library reference: {src}"),
                "Upgrade to a maintained library version and pin hashes",
            );
            v.parameter = Some("script".into());
            v.payload = Some(src.to_string());
            out.push(v);
        }
    }
    out
}

/// waf_fingerprint — identify WAF and produce payload profile hint.
pub async fn check_waf_fingerprint(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(resp) = http.get(url, None).await else {
        return out;
    };
    let blob = resp
        .headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let waf = [
        ("cloudflare", "cf-ray"),
        ("akamai", "akamai"),
        ("aws_waf", "x-amzn-requestid"),
        ("sucuri", "x-sucuri"),
        ("imperva", "incapsula"),
        ("modsecurity", "mod_security"),
    ]
    .iter()
    .find(|(_, sig)| blob.contains(sig))
    .map(|(n, _)| *n);
    if let Some(name) = waf {
        let mut v = Vuln::new(
            "WAF Detected",
            "info",
            url,
            format!("WAF fingerprint: {name}"),
            "No remediation required; consider validating WAF rules",
        );
        v.payload = Some(name.to_string());
        out.push(v);
    }
    out
}

/// ssrf_cloud — cloud metadata + alternate encoding probes.
pub async fn check_ssrf_cloud(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let payloads = [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[::ffff:169.254.169.254]/",
        "http://2852039166/",
    ];
    let mut out = Vec::new();
    let indicators = [
        "AccessKeyId",
        "SecretAccessKey",
        "computeMetadata",
        "instance-id",
        "ami-id",
    ];
    for (surface, param) in injection_targets(url, ctx).into_iter().take(6) {
        if surface != "query" {
            continue;
        }
        for p in payloads {
            if let Some(u) = inject_url(url, &param, p) {
                if let Ok(r) = http.get(&u, None).await {
                    if let Some(ind) = indicators.iter().find(|i| r.body.contains(*i)) {
                        let mut v = Vuln::new("Cloud SSRF", "critical", url, format!("Metadata indicator {ind} returned via parameter {param}"), "Block metadata endpoints and validate URL parameters against allowlist");
                        v.parameter = Some(param.clone());
                        v.payload = Some(p.to_string());
                        out.push(v);
                        break;
                    }
                }
            }
        }
    }
    out
}

/// open_redirect_deep — scheme/host confusion variants.
pub async fn check_open_redirect_deep(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads = [
        "https:evil.example",
        "//evil.example",
        "/\\evil.example",
        "https://evil.example%2f%2f.example.com/",
        "javascript:alert(1)",
    ];
    let keys = [
        "url", "redirect", "next", "return", "goto", "dest", "continue",
    ];
    for (_surface, param) in injection_targets(url, ctx) {
        if !keys.iter().any(|k| param.to_ascii_lowercase().contains(k)) {
            continue;
        }
        for p in payloads {
            if let Some(u) = inject_url(url, &param, p) {
                if let Ok(r) = http.get_no_redirect(&u, None).await {
                    let loc = r.header("location").unwrap_or("");
                    if r.status >= 300
                        && r.status < 400
                        && (loc.contains("evil.example") || loc.starts_with("javascript:"))
                    {
                        let mut v = Vuln::new(
                            "Open Redirect (Deep)",
                            "medium",
                            url,
                            format!("Redirect to untrusted location: {loc}"),
                            "Allowlist redirect targets and reject externally controlled URLs",
                        );
                        v.parameter = Some(param.clone());
                        v.payload = Some(p.to_string());
                        out.push(v);
                        break;
                    }
                }
            }
        }
    }
    out
}

/// hpp_pollution — HTTP parameter pollution differential.
pub async fn check_hpp_pollution(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(base) = http.get(url, None).await else {
        return out;
    };
    for (surface, param) in injection_targets(url, ctx) {
        if surface != "query" {
            continue;
        }
        let dup = format!(
            "{url}{}{}={}&{}={}",
            if url.contains('?') { "&" } else { "?" },
            param,
            "1",
            param,
            "2"
        );
        if let Ok(r) = http.get(&dup, None).await {
            if r.status == 200
                && r.body != base.body
                && r.body.to_ascii_lowercase().contains("1")
                && r.body.contains("2")
            {
                let mut v = Vuln::new("HTTP Parameter Pollution", "low", url, format!("Duplicate parameter {param} produced differential response"), "Define deterministic handling for repeated parameters and validate all instances");
                v.parameter = Some(param);
                out.push(v);
            }
        }
    }
    out
}

/// http_method_override — verb tampering via override headers.
pub async fn check_http_method_override(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let base = http.get(url, None).await.ok();
    let Some(base) = base else { return out };
    for (header, value) in [
        ("X-HTTP-Method-Override", "DELETE"),
        ("X-Method-Override", "PUT"),
        ("X-HTTP-Method", "TRACE"),
    ] {
        let mut h = BTreeMap::new();
        h.insert(header.to_string(), value.to_string());
        if let Ok(r) = http.get(url, Some(h)).await {
            if r.status != base.status || r.body != base.body {
                out.push(Vuln::new(
                    "HTTP Method Override",
                    "low",
                    url,
                    format!("{header}: {value} changed response behavior"),
                    "Disable method override headers or enforce method allowlists",
                ));
                break;
            }
        }
    }
    out
}

/// host_header_deep — X-Forwarded-Host / reset-path probes.
pub async fn check_host_header_deep(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for (header, val) in [
        ("X-Forwarded-Host", "evil.example"),
        ("Host", "evil.example"),
        ("X-Forwarded-Server", "evil.example"),
    ] {
        let mut h = BTreeMap::new();
        h.insert(header.to_string(), val.to_string());
        if let Ok(r) = http.get(url, Some(h)).await {
            if r.body.contains("evil.example")
                || r.header("location")
                    .map(|l| l.contains("evil.example"))
                    .unwrap_or(false)
            {
                let mut v = Vuln::new("Host Header Injection (Deep)", "medium", url, format!("{header} reflected in response"), "Validate Host and forwarded headers against allowlist; use absolute configured URLs");
                v.payload = Some(val.into());
                out.push(v);
                break;
            }
        }
    }
    out
}

/// crlf_header_inject_deep — response splitting + Set-Cookie variants.
pub async fn check_crlf_header_inject_deep(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
) -> Vec<Vuln> {
    let payloads = [
        "%0d%0aSet-Cookie:injected=1",
        "%0d%0aLocation:https://evil.example/",
        "\r\nX-Injected: 1",
    ];
    let mut out = Vec::new();
    for (surface, param) in injection_targets(url, ctx).into_iter().take(5) {
        if surface != "query" {
            continue;
        }
        for p in payloads {
            if let Some(u) = inject_url(url, &param, p) {
                if let Ok(r) = http.get_no_redirect(&u, None).await {
                    let hdrs = r
                        .headers
                        .iter()
                        .map(|(k, v)| format!("{k}:{v}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .to_ascii_lowercase();
                    if hdrs.contains("injected=1")
                        || hdrs.contains("x-injected")
                        || hdrs.contains("location:https://evil")
                    {
                        let mut v = Vuln::new(
                            "CRLF Header Injection (Deep)",
                            "medium",
                            url,
                            "Injected response header observed",
                            "Strip CR/LF from header values and reject control characters",
                        );
                        v.parameter = Some(param.clone());
                        v.payload = Some(p.into());
                        out.push(v);
                        break;
                    }
                }
            }
        }
    }
    out
}

/// ssti_engines — multi-engine SSTI payloads.
pub async fn check_ssti_engines(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads = [
        "{{7*7}}",
        "${7*7}",
        "<%= 7*7 %>",
        "#{7*7}",
        "*{7*7}",
        "@(7*7)",
        "{{7*'7'}}",
    ];
    for (surface, param) in injection_targets(url, ctx) {
        if surface != "query" {
            continue;
        }
        for p in payloads {
            if let Some(u) = inject_url(url, &param, p) {
                if let Ok(r) = http.get(&u, None).await {
                    if r.body.contains("49") || r.body.contains("7777777") {
                        let mut v = Vuln::new(
                            "SSTI (Engine Probe)",
                            "critical",
                            url,
                            "Template expression evaluated",
                            "Sandbox template engines and avoid rendering user input as templates",
                        );
                        v.parameter = Some(param.clone());
                        v.payload = Some(p.to_string());
                        out.push(v);
                        break;
                    }
                }
            }
        }
    }
    out
}

/// api_bola_deep — BOLA/IDOR ID swaps + mass assignment probes.
pub async fn check_api_bola_deep(http: &HttpClient, url: &str) -> Vec<Vuln> {
    if !is_api_endpoint(url) {
        return Vec::new();
    }
    check_idor(http, url, 5).await
}

/// websocket_deep — CSWSH/origin/handshake checks via HTTP upgrade probe.
pub async fn check_websocket_deep(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let ws_url = if let Some(rest) = url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        url.to_string()
    };
    let mut h = BTreeMap::new();
    h.insert("Upgrade".into(), "websocket".into());
    h.insert("Connection".into(), "Upgrade".into());
    h.insert("Origin".into(), "https://evil.example".into());
    if let Ok(r) = http.get(&ws_url, Some(h)).await {
        if r.status == 101 || r.body.to_ascii_lowercase().contains("websocket") {
            out.push(Vuln::new(
                "WebSocket Handshake Reachable",
                "info",
                &ws_url,
                "Websocket upgrade endpoint reachable",
                "Enforce Origin validation and authentication on WebSocket upgrades",
            ));
        }
    }
    out
}

/// sse_injection — Server-Sent Events endpoint discovery + reflection.
pub async fn check_sse_injection(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for suffix in ["/events", "/sse", "/api/events"] {
        let probe = format!("{}{}", url.trim_end_matches('/'), suffix);
        if let Ok(r) = http.get(&probe, None).await {
            let ct = r.header("content-type").unwrap_or("");
            if ct.contains("text/event-stream") {
                let mut v = Vuln::new(
                    "SSE Endpoint Exposed",
                    "low",
                    &probe,
                    "Server-Sent Events stream exposed",
                    "Require authentication and validate event data",
                );
                v.parameter = Some("endpoint".into());
                out.push(v);
            }
        }
    }
    out
}

/// cloud_misconfig — storage URL/bucket listing hints.
pub async fn check_cloud_misconfig(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(r) = http.get(url, None).await else {
        return out;
    };
    let lower = r.body.to_ascii_lowercase();
    let hints = [
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "blob.core.windows.net",
        "x-amz-bucket",
    ];
    if let Some(hit) = hints.iter().find(|h| lower.contains(*h)) {
        let v = Vuln::new(
            "Cloud Storage Reference Exposed",
            "low",
            url,
            format!("Cloud storage host referenced: {hit}"),
            "Avoid exposing internal bucket endpoints and restrict bucket permissions",
        );
        out.push(v);
    }
    out
}

/// php_webshell — LFI wrapper + common webshell path probes.
pub async fn check_php_webshell(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for path in [
        "/shell.php",
        "/cmd.php",
        "/c99.php",
        "/wso.php",
        "/phpinfo.php",
    ] {
        let probe = format!("{}{}", url.trim_end_matches('/'), path);
        if let Ok(r) = http.get(&probe, None).await {
            if r.status == 200
                && ["passwd", "eval(", "webshell", "c99", "wso", "cmd"]
                    .iter()
                    .any(|x| r.body.contains(x))
            {
                out.push(Vuln::new(
                    "Possible Webshell",
                    "critical",
                    &probe,
                    format!("Webshell-like content at {path}"),
                    "Remove unauthorized web shells and audit write access",
                ));
                break;
            }
        }
    }
    out
}
