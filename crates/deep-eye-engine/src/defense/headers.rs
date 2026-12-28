//! HTTP security header analysis.
//!
//! Pure over a header list; suitable for a live response's headers or a stored
//! HAR / proxy export.

use crate::defense::{finding, header, header_values};
use crate::findings::Vuln;

/// Analyze response headers for missing or weak security controls.
pub fn analyze(headers: &[(String, String)]) -> Vec<Vuln> {
    let mut out = Vec::new();
    let target = "response.headers";

    // Strict-Transport-Security
    match header(headers, "strict-transport-security") {
        None => out.push(finding(
            "headers.hsts_missing",
            "medium",
            target,
            "Strict-Transport-Security absent",
            "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses",
        )),
        Some(v) => {
            let lower = v.to_ascii_lowercase();
            let max_age = lower
                .split(';')
                .find_map(|p| p.trim().strip_prefix("max-age="))
                .and_then(|n| n.trim().parse::<u64>().ok());
            match max_age {
                None => out.push(finding(
                    "headers.hsts_no_max_age",
                    "medium",
                    target,
                    format!("HSTS without max-age: {v}"),
                    "Set `max-age=31536000` (or a larger value) in Strict-Transport-Security",
                )),
                Some(0) => out.push(finding(
                    "headers.hsts_max_age_zero",
                    "medium",
                    target,
                    "HSTS max-age=0 disables the policy",
                    "Use a max-age of at least 15552000 (180 days)",
                )),
                Some(n) if n < 15_552_000 => out.push(finding(
                    "headers.hsts_short_max_age",
                    "low",
                    target,
                    format!("HSTS max-age={n} below 180 days"),
                    "Raise max-age to at least 15552000",
                )),
                Some(_) => {}
            }
            if !lower.contains("includesubdomains") {
                out.push(finding(
                    "headers.hsts_no_subdomains",
                    "low",
                    target,
                    "HSTS lacks includeSubDomains",
                    "Add `includeSubDomains` if all subdomains are HTTPS-only",
                ));
            }
        }
    }

    // Content-Security-Policy
    match header(headers, "content-security-policy") {
        None => {
            let frame_ancestors = header(headers, "x-frame-options").is_some();
            out.push(finding(
                "headers.csp_missing",
                if frame_ancestors { "low" } else { "medium" },
                target,
                "Content-Security-Policy absent",
                "Deploy a restrictive CSP, e.g. `default-src 'self'; frame-ancestors 'none'`",
            ));
        }
        Some(v) => {
            let lower = v.to_ascii_lowercase();
            if lower.contains("unsafe-inline") {
                out.push(finding(
                    "headers.csp_unsafe_inline",
                    "medium",
                    target,
                    "CSP allows 'unsafe-inline'",
                    "Remove 'unsafe-inline'; use nonces or hashes for inline scripts/styles",
                ));
            }
            if lower.contains("unsafe-eval") {
                out.push(finding(
                    "headers.csp_unsafe_eval",
                    "medium",
                    target,
                    "CSP allows 'unsafe-eval'",
                    "Remove 'unsafe-eval' and refactor code that relies on eval/Function",
                ));
            }
            if lower
                .split(|c: char| c.is_whitespace() || c == ';')
                .any(|t| t == "*")
            {
                out.push(finding(
                    "headers.csp_wildcard",
                    "medium",
                    target,
                    "CSP uses wildcard `*` source",
                    "Enumerate explicit origins instead of `*`",
                ));
            }
            if !lower.contains("frame-ancestors") && header(headers, "x-frame-options").is_none() {
                out.push(finding(
                    "headers.frame_protection_missing",
                    "medium",
                    target,
                    "Neither CSP frame-ancestors nor X-Frame-Options set",
                    "Add `frame-ancestors 'none'` to CSP (or `X-Frame-Options: DENY`)",
                ));
            }
        }
    }

    // X-Content-Type-Options
    match header(headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => {}
        Some(v) => out.push(finding(
            "headers.xcto_invalid",
            "low",
            target,
            format!("X-Content-Type-Options: {v}"),
            "Set `X-Content-Type-Options: nosniff`",
        )),
        None => out.push(finding(
            "headers.xcto_missing",
            "low",
            target,
            "X-Content-Type-Options absent",
            "Set `X-Content-Type-Options: nosniff`",
        )),
    }

    // Referrer-Policy
    match header(headers, "referrer-policy") {
        None => out.push(finding(
            "headers.referrer_policy_missing",
            "low",
            target,
            "Referrer-Policy absent",
            "Set `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`)",
        )),
        Some(v) => {
            let lower = v.to_ascii_lowercase();
            if lower.contains("unsafe-url") || lower.contains("no-referrer-when-downgrade") {
                out.push(finding(
                    "headers.referrer_policy_weak",
                    "low",
                    target,
                    format!("Referrer-Policy: {v}"),
                    "Use `strict-origin-when-cross-origin` or `no-referrer`",
                ));
            }
        }
    }

    // Permissions-Policy
    if header(headers, "permissions-policy").is_none()
        && header(headers, "feature-policy").is_none()
    {
        out.push(finding(
            "headers.permissions_policy_missing",
            "info",
            target,
            "Permissions-Policy absent",
            "Disable unused features, e.g. `geolocation=(), camera=(), microphone=()`",
        ));
    }

    // Cross-origin isolation
    for (name, sev) in [
        ("cross-origin-opener-policy", "low"),
        ("cross-origin-resource-policy", "low"),
    ] {
        if header(headers, name).is_none() {
            out.push(finding(
                &format!("headers.{}_missing", name.replace('-', "_")),
                sev,
                target,
                format!("{name} absent"),
                format!("Set `{name}: same-origin`"),
            ));
        }
    }

    // Cookies
    for v in header_values(headers, "set-cookie") {
        let lower = v.to_ascii_lowercase();
        let cookie_name = v.split('=').next().unwrap_or("").trim();
        if !lower.contains("secure") {
            out.push(finding(
                "headers.cookie_no_secure",
                "medium",
                target,
                format!("Cookie {cookie_name} lacks Secure"),
                "Add the `Secure` attribute to all cookies",
            ));
        }
        if !lower.contains("httponly") {
            out.push(finding(
                "headers.cookie_no_httponly",
                "medium",
                target,
                format!("Cookie {cookie_name} lacks HttpOnly"),
                "Add `HttpOnly` to cookies not read by JavaScript",
            ));
        }
        if !lower.contains("samesite") {
            out.push(finding(
                "headers.cookie_no_samesite",
                "low",
                target,
                format!("Cookie {cookie_name} lacks SameSite"),
                "Add `SameSite=Lax` or `SameSite=Strict`",
            ));
        } else if lower.contains("samesite=none") && !lower.contains("secure") {
            out.push(finding(
                "headers.cookie_samesite_none_no_secure",
                "medium",
                target,
                format!("Cookie {cookie_name} SameSite=None without Secure"),
                "Browsers require `Secure` with `SameSite=None`; add it",
            ));
        }
    }

    out
}

/// Analyze a raw `Name: Value` header block (e.g. pasted response headers).
pub fn analyze_raw(raw: &str) -> Vec<Vuln> {
    let headers: Vec<(String, String)> = raw
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    analyze(&headers)
}
