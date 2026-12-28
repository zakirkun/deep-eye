//! Passive misconfiguration analysis over a captured HTTP response.

use crate::defense::{finding, header};
use crate::findings::Vuln;
use serde::Serialize;

/// A captured response: status, headers, body and the URL it came from.
#[derive(Debug, Clone)]
pub struct Response<'a> {
    pub url: &'a str,
    pub status: u16,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MisconfigFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub evidence: String,
}

/// Structured summary used by reports.
#[derive(Debug, Clone, Serialize)]
pub struct MisconfigReport {
    pub url: String,
    pub status: u16,
    pub findings: Vec<MisconfigFinding>,
}

const MAX_BODY: usize = 64 * 1024;

/// Check a response for common misconfiguration indicators.
pub fn analyze(resp: &Response<'_>) -> Vec<Vuln> {
    let mut out = Vec::new();
    let body = &resp.body[..resp.body.len().min(MAX_BODY)];
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    let push =
        |id: &str, sev: &str, title: &str, evidence: String, fix: &str, out: &mut Vec<Vuln>| {
            out.push(finding(
                &format!("misconfig.{id}"),
                sev,
                resp.url,
                format!("{title}: {evidence}"),
                fix,
            ));
        };

    // Directory listing
    if lower.contains("index of /") && lower.contains("<title>index of") {
        push(
            "directory_listing",
            "medium",
            "Directory listing enabled",
            "index of / page".into(),
            "Disable autoindex (nginx: `autoindex off`; Apache: `Options -Indexes`)",
            &mut out,
        );
    }

    // Server / framework version disclosure
    for name in ["server", "x-powered-by", "x-aspnet-version", "x-generator"] {
        if let Some(v) = header(resp.headers, name) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                push(
                    "version_disclosure",
                    "low",
                    "Version disclosure",
                    format!("{name}: {v}"),
                    "Remove or genericize version banners",
                    &mut out,
                );
            }
        }
    }

    // Debug / stack trace leaks
    for (needle, id) in [
        ("stack trace", "stack_trace"),
        ("traceback (most recent call last)", "stack_trace"),
        ("phpinfo()", "phpinfo"),
        ("whitelabel error page", "spring_whitelabel"),
        ("debug mode", "debug_mode"),
        ("django debug", "django_debug"),
    ] {
        if lower.contains(needle) {
            push(
                id,
                "medium",
                "Debug information exposed",
                format!("body contains `{needle}`"),
                "Disable debug mode in production and return generic error pages",
                &mut out,
            );
        }
    }

    // .git / .env / backup exposure via URL or content
    for (needle, id, sev) in [
        (".git/", "git_exposed", "high"),
        ("/.env", "env_exposed", "high"),
        ("wp-config", "wp_config_exposed", "high"),
        (
            "-----begin rsa private key-----",
            "private_key_exposed",
            "critical",
        ),
    ] {
        if lower.contains(needle) {
            push(
                id,
                sev,
                "Sensitive file exposure",
                format!("matched `{needle}`"),
                "Remove from web root and block via server config",
                &mut out,
            );
        }
    }

    // CORS wildcard with credentials
    if let Some(origin) = header(resp.headers, "access-control-allow-origin") {
        let creds = header(resp.headers, "access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if origin == "*" && creds {
            push(
                "cors_wildcard_credentials",
                "high",
                "CORS wildcard with credentials",
                "ACAO: * + ACAC: true".into(),
                "Reflect an allowlisted origin instead of `*` when credentials are allowed",
                &mut out,
            );
        } else if origin == "*" {
            push(
                "cors_wildcard",
                "low",
                "CORS wildcard origin",
                "ACAO: *".into(),
                "Restrict to trusted origins if the endpoint returns sensitive data",
                &mut out,
            );
        }
    }

    // Missing security headers delegated to headers module? Keep focused checks:
    if header(resp.headers, "x-content-type-options").is_none() {
        push(
            "nosniff_missing",
            "low",
            "X-Content-Type-Options missing",
            "header absent".into(),
            "Set `X-Content-Type-Options: nosniff`",
            &mut out,
        );
    }

    // Cacheable sensitive response
    if matches!(resp.status, 200) && header(resp.headers, "cache-control").is_none() {
        push(
            "cache_control_missing",
            "info",
            "Cache-Control missing",
            "no Cache-Control on 200".into(),
            "Set explicit caching policy; `no-store` for authenticated content",
            &mut out,
        );
    }

    // HTTP error statuses on a page that looks like an app error
    if resp.status >= 500 {
        push(
            "server_error",
            "info",
            "Server error response",
            format!("status {}", resp.status),
            "Investigate server logs; ensure errors do not leak details",
            &mut out,
        );
    }

    out
}

/// Structured variant of [`analyze`].
pub fn report(resp: &Response<'_>) -> MisconfigReport {
    MisconfigReport {
        url: resp.url.to_string(),
        status: resp.status,
        findings: analyze(resp)
            .into_iter()
            .map(|v| MisconfigFinding {
                id: v.kind,
                title: v.evidence,
                severity: v.severity,
                evidence: v.description,
            })
            .collect(),
    }
}
