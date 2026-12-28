//! Secrets scanner parity (`modules/secrets_scanner` + `modules/secret_scanning`).

use crate::findings::Vuln;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretPattern {
    pub name: String,
    pub pattern: String,
    pub severity: String,
    pub entropy_check: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecretsConfig {
    pub enabled: bool,
    pub min_entropy: f64,
    pub check_entropy: bool,
    pub whitelist_emails: Vec<String>,
    pub whitelist_domains: Vec<String>,
}

pub fn patterns() -> Vec<SecretPattern> {
    let mk = |name: &str, pat: &str, sev: &str, entropy: bool| SecretPattern {
        name: name.into(),
        pattern: pat.into(),
        severity: sev.into(),
        entropy_check: entropy,
    };
    vec![
        mk(
            "aws_access_key",
            r#"(?:AWS|aws|Aws)?_?(?:ACCESS|access|Access)?_?(?:KEY|key|Key)?_?(?:ID|id|Id)?\s*[:=]\s*["']?(AKIA[0-9A-Z]{16})["']?"#,
            "critical",
            false,
        ),
        mk(
            "aws_secret_key",
            r#"(?:AWS|aws|Aws)?_?(?:SECRET|secret|Secret)?_?(?:ACCESS|access|Access)?_?(?:KEY|key|Key)?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"#,
            "critical",
            true,
        ),
        mk("gcp_api_key", r"AIza[0-9A-Za-z\-_]{35}", "critical", false),
        mk(
            "gcp_service_account",
            r#""type":\s*"service_account""#,
            "critical",
            false,
        ),
        mk(
            "github_token",
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b",
            "high",
            false,
        ),
        mk(
            "gitlab_token",
            r"\bglpat-[A-Za-z0-9_-]{20,}\b",
            "high",
            false,
        ),
        mk(
            "slack_token",
            r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
            "high",
            false,
        ),
        mk(
            "slack_webhook",
            r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
            "medium",
            false,
        ),
        mk(
            "discord_webhook",
            r"https://(?:discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
            "medium",
            false,
        ),
        mk(
            "stripe_api_key",
            r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b",
            "high",
            false,
        ),
        mk("twilio_api_key", r"\bSK[0-9a-fA-F]{32}\b", "high", false),
        mk(
            "sendgrid_api_key",
            r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b",
            "medium",
            false,
        ),
        mk(
            "private_key_pem",
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            "critical",
            false,
        ),
        mk(
            "jwt_token",
            r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
            "high",
            false,
        ),
        mk(
            "database_url",
            r#"(?i)(?:mysql|postgresql|mongodb|postgres|mssql|oracle)://[^:\s]+:[^@\s]+@[^:/\s]+"#,
            "critical",
            false,
        ),
        mk(
            "generic_api_key",
            r#"(?i)(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']"#,
            "high",
            false,
        ),
        mk(
            "high_entropy_string",
            r#"(?:["']|^)([a-zA-Z0-9+/]{32,})(?:["']|$)"#,
            "low",
            true,
        ),
        mk(
            "password_in_url",
            r"https?://[^:/\s]+:[^@\s]+@[^\s/]+",
            "high",
            false,
        ),
        mk(
            "basic_auth_header",
            r"(?i)authorization:\s*basic\s+[A-Za-z0-9+/=]{8,}",
            "high",
            false,
        ),
    ]
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    let len = s.chars().count() as f64;
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn mask_secret(secret: &str, visible: usize) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= visible * 2 {
        return "***".into();
    }
    let head: String = chars[..visible].iter().collect();
    let tail: String = chars[chars.len() - visible..].iter().collect();
    format!("{head}{}{tail}", "*".repeat(chars.len() - visible * 2))
}

fn whitelisted(cfg: &SecretsConfig, value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    cfg.whitelist_emails
        .iter()
        .any(|e| lower.contains(&e.to_ascii_lowercase()))
        || cfg
            .whitelist_domains
            .iter()
            .any(|d| lower.contains(&format!("@{}", d.to_ascii_lowercase())))
}

/// Scan content for secrets. Returns findings with masked evidence.
pub fn scan_content(url: &str, content: &str, location: &str, cfg: &SecretsConfig) -> Vec<Vuln> {
    if !cfg.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for p in patterns() {
        let Ok(re) = Regex::new(&p.pattern) else {
            continue;
        };
        for caps in re.captures_iter(content) {
            let m = caps.get(0).unwrap();
            let value = caps
                .get(1)
                .map(|x| x.as_str())
                .unwrap_or_else(|| m.as_str());
            if value.len() < 4 {
                continue;
            }
            if whitelisted(cfg, value) || whitelisted(cfg, m.as_str()) {
                continue;
            }
            if p.entropy_check && cfg.check_entropy && shannon_entropy(value) < cfg.min_entropy {
                continue;
            }
            let key = format!(
                "{url}:{}:{}",
                p.name,
                value.chars().take(20).collect::<String>()
            );
            if !seen.insert(key) {
                continue;
            }
            let mut v = Vuln::new(
                format!("Secret Exposure - {}", p.name),
                &p.severity,
                url,
                mask_secret(value, 4),
                "Immediately rotate the exposed credential. Remove sensitive data from client-side code. Use environment variables for secrets.",
            );
            v.parameter = Some(location.to_string());
            v.description = format!("Potentially leaked {} detected", p.name);
            v.extra
                .insert("secret_type".into(), serde_json::json!(p.name));
            v.extra
                .insert("location".into(), serde_json::json!(location));
            out.push(v);
        }
    }
    out
}

pub fn scan_response(
    url: &str,
    body: &str,
    headers: &BTreeMap<String, String>,
    cfg: &SecretsConfig,
) -> Vec<Vuln> {
    let mut out = scan_content(url, body, "response_body", cfg);
    let header_text = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    out.extend(scan_content(url, &header_text, "response_headers", cfg));
    if url.ends_with(".js") {
        out.extend(scan_content(url, body, "javascript", cfg));
    }
    out
}

pub fn check_git_exposure(body: &str, url: &str) -> Vec<Vuln> {
    if body.contains("[core]") && body.contains("repositoryformatversion") {
        vec![Vuln::new(
            "Exposed Git Repository",
            "critical",
            url,
            "Exposed .git/config contents detected",
            "Block access to .git directories at the web server layer",
        )]
    } else {
        Vec::new()
    }
}

/// Simple entropy-only scanner for `secret_scanning` check parity.
pub fn scan_high_entropy(url: &str, content: &str, min_entropy: f64, min_len: usize) -> Vec<Vuln> {
    let pat = format!(r"[A-Za-z0-9+/=_-]{{{min_len},}}");
    let re = Regex::new(&pat).unwrap_or_else(|_| Regex::new(r"[A-Za-z0-9+/=_-]{24,}").unwrap());
    let mut out = Vec::new();
    for m in re.find_iter(content).take(50) {
        let token = m.as_str().trim();
        if token.len() >= min_len && shannon_entropy(token) >= min_entropy {
            let mut v = Vuln::new(
                "Secret Leak",
                "medium",
                url,
                mask_secret(token, 4),
                "Rotate leaked secret and remove from source",
            );
            v.description = "High entropy string detected".into();
            out.push(v);
        }
    }
    out
}
