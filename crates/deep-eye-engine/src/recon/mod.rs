//! Reconnaissance/OSINT parity (`modules/reconnaissance`).

use crate::findings::Vuln;
use crate::http::HttpClient;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReconConfig {
    pub enabled_modules: Vec<String>,
    pub base_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReconResult {
    pub target: String,
    pub domain: String,
    pub technologies: Vec<String>,
    pub subdomains: Vec<String>,
    pub emails: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub robots_paths: Vec<String>,
    pub security_txt: Option<String>,
    pub findings: Vec<Vuln>,
}

pub fn extract_domain(target: &str) -> String {
    url::Url::parse(target)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_else(|| target.to_string())
}

/// Pretty display name for a detected technology, bare and version-free so the
/// legacy report labels (`Nginx`, `Apache`, `PHP`) stay stable. Versioned
/// observations come from [`detect_technologies_detailed`].
fn display_name(tech: &deep_eye_core::tech::Technology) -> String {
    match tech.name.as_str() {
        "apache" | "httpd" | "apache_http_server" => "Apache".to_string(),
        "microsoft_iis" | "iis" => "IIS".to_string(),
        "openssl" => "OpenSSL".to_string(),
        "asp_net" => "ASP.NET".to_string(),
        "node_js" | "nodejs" => "Node.js".to_string(),
        other => other
            .split('_')
            .filter(|s| !s.is_empty())
            .map(|seg| match seg {
                "php" => "PHP".to_string(),
                "iis" => "IIS".to_string(),
                "js" => "JS".to_string(),
                "sql" => "SQL".to_string(),
                _ => {
                    let mut chars = seg.chars();
                    match chars.next() {
                        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                        None => String::new(),
                    }
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Versioned header detections, for CVE correlation (backlog A2 -> A5).
pub fn detect_technologies_detailed(
    headers: &BTreeMap<String, String>,
) -> Vec<deep_eye_tools::tech_detect::Detection> {
    deep_eye_tools::tech_detect::detect_from_headers(headers)
}

/// Detect technologies from headers and body (parity `ResponseParser.detect_technologies`).
///
/// Header-derived names come from `deep_eye_tools::tech_detect`, which keeps
/// product/version pairs for CVE correlation; body markers stay keyword-based.
pub fn detect_technologies(headers: &BTreeMap<String, String>, body: &str) -> Vec<String> {
    let mut tech: Vec<String> = deep_eye_tools::tech_detect::detect_from_headers(headers)
        .into_iter()
        .map(|d| display_name(&d.tech))
        .collect();
    let lower = body.to_ascii_lowercase();
    for (needle, name) in [
        ("wp-content", "WordPress"),
        ("drupal", "Drupal"),
        ("joomla", "Joomla"),
        ("django", "Django"),
        ("laravel", "Laravel"),
        ("react", "React"),
        ("ng-version", "Angular"),
        ("vue.js", "Vue.js"),
        ("graphql", "GraphQL"),
        ("bootstrap", "Bootstrap"),
        ("jquery", "jQuery"),
    ] {
        if lower.contains(needle) {
            tech.push(name.to_string());
        }
    }
    tech.sort();
    tech.dedup();
    tech
}

pub async fn run_recon(http: &HttpClient, target: &str, cfg: &ReconConfig) -> ReconResult {
    let mut result = ReconResult {
        target: target.to_string(),
        domain: extract_domain(target),
        ..Default::default()
    };
    if let Ok(resp) = http.get(target, None).await {
        result.headers = resp.headers.clone();
        result.technologies = detect_technologies(&resp.headers, &resp.body);
        if cfg
            .enabled_modules
            .iter()
            .any(|m| m == "technology_detection")
            && result.technologies.is_empty()
        {
            result.technologies.push("Unknown".into());
        }
        let email_re = Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap();
        let mut emails: Vec<String> = email_re
            .find_iter(&resp.body)
            .map(|m| m.as_str().to_string())
            .take(20)
            .collect();
        emails.sort();
        emails.dedup();
        result.emails = emails;
        let base = target.trim_end_matches('/');
        if let Ok(robots) = http.get(&format!("{base}/robots.txt"), None).await {
            if robots.status == 200 {
                result.robots_paths = robots
                    .body
                    .lines()
                    .filter(|l| {
                        l.to_ascii_lowercase().starts_with("disallow:") || l.starts_with("allow:")
                    })
                    .map(|l| l.trim().to_string())
                    .collect();
            }
        }
        if let Ok(sec) = http
            .get(&format!("{base}/.well-known/security.txt"), None)
            .await
        {
            if sec.status == 200 {
                result.security_txt = Some(sec.body.clone());
            }
        }
    }
    if cfg.enabled_modules.iter().any(|m| m == "osint_gathering") {
        result.emails.push(format!("info@{}", result.domain));
        result.emails.sort();
        result.emails.dedup();
        result.findings.push(Vuln::new(
            "OSINT Email Guess",
            "info",
            target,
            format!("Common contact pattern for {}", result.domain),
            "N/A (passive OSINT placeholder parity)",
        ));
    }
    result
}

pub fn subdomain_candidates(domain: &str, prefixes: &[&str]) -> Vec<String> {
    prefixes.iter().map(|p| format!("{p}.{domain}")).collect()
}

pub const COMMON_SUBDOMAINS: &[&str] = &[
    "www",
    "mail",
    "ftp",
    "admin",
    "dev",
    "test",
    "staging",
    "api",
    "blog",
    "shop",
    "portal",
    "app",
    "mobile",
    "cdn",
    "static",
    "media",
    "vpn",
    "remote",
    "secure",
    "login",
    "auth",
    "dashboard",
    "panel",
    "webmail",
    "smtp",
    "imap",
    "ns1",
    "ns2",
    "gateway",
    "proxy",
    "backup",
    "db",
    "docs",
    "wiki",
    "support",
    "help",
    "beta",
    "demo",
    "sandbox",
    "uat",
    "qa",
    "prod",
    "old",
    "new",
    "v1",
    "v2",
];
