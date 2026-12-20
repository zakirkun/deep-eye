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

/// Detect technologies from headers and body (parity `ResponseParser.detect_technologies`).
pub fn detect_technologies(headers: &BTreeMap<String, String>, body: &str) -> Vec<String> {
    let mut tech = Vec::new();
    let server = headers
        .get("server")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    for (needle, name) in [
        ("apache", "Apache"),
        ("nginx", "Nginx"),
        ("iis", "IIS"),
        ("cloudflare", "Cloudflare"),
        ("openresty", "OpenResty"),
    ] {
        if server.contains(needle) {
            tech.push(name.to_string());
        }
    }
    let powered = headers
        .get("x-powered-by")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    for (needle, name) in [
        ("php", "PHP"),
        ("asp.net", "ASP.NET"),
        ("express", "Node.js"),
        ("next.js", "Next.js"),
    ] {
        if powered.contains(needle) {
            tech.push(name.to_string());
        }
    }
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
