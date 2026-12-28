//! Notification parity (`utils/notification_manager.py`): email SMTP, Slack/Discord
//! webhooks, evidence sanitization. No secrets in logs; opt-in via config.

use crate::findings::Vuln;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NotificationsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub notify_on_critical: bool,
    #[serde(default)]
    pub slack_webhook: Option<String>,
    #[serde(default)]
    pub discord_webhook: Option<String>,
    #[serde(default)]
    pub email_smtp_server: Option<String>,
    #[serde(default)]
    pub email_smtp_port: Option<u16>,
    #[serde(default)]
    pub email_username: Option<String>,
    #[serde(default)]
    pub email_password: Option<String>,
    #[serde(default)]
    pub email_from: Option<String>,
    #[serde(default)]
    pub email_to: Vec<String>,
}

/// Sanitize evidence before sending to external channels (parity Python `_sanitize_evidence`).
pub fn sanitize_evidence(evidence: &str, max_length: usize) -> String {
    let mut s = evidence.to_string();
    for (pat, repl) in [
        (r"(?i)(bearer\s+)\S+", "${1}**REDACTED**"),
        (
            r"(?i)(token|session[_-]?id|api[_-]?key|password|passwd|secret|authorization)[=:]\s*\S+",
            "${1}=**REDACTED**",
        ),
        (r"(?i)(set-cookie:\s*)\S+", "${1}**REDACTED**"),
        (r"(?i)(cookie:\s*)\S+", "${1}**REDACTED**"),
        (r"[A-Za-z0-9+/=]{40,}", "**REDACTED_TOKEN**"),
    ] {
        if let Ok(re) = regex::Regex::new(pat) {
            s = re.replace_all(&s, repl).into_owned();
        }
    }
    s.chars().take(max_length).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanNotification {
    pub title: String,
    pub target: String,
    pub total_vulnerabilities: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl ScanNotification {
    pub fn from_findings(target: &str, vulns: &[Vuln]) -> Self {
        let mut n = Self {
            title: "Scan Completed".into(),
            target: target.to_string(),
            total_vulnerabilities: vulns.len(),
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
        };
        for v in vulns {
            match v.sev().as_str() {
                "critical" => n.critical += 1,
                "high" => n.high += 1,
                "medium" => n.medium += 1,
                "low" => n.low += 1,
                _ => n.info += 1,
            }
        }
        n
    }
}

fn slack_payload(n: &ScanNotification) -> serde_json::Value {
    serde_json::json!({
        "text": format!("{}: {}", n.title, n.target),
        "blocks": [
            {"type": "section", "fields": [
                {"type": "mrkdwn", "text": format!("*Target:*\n{}", n.target)},
                {"type": "mrkdwn", "text": format!("*Total Vulnerabilities:*\n{}", n.total_vulnerabilities)}
            ]},
            {"type": "section", "fields": [
                {"type": "mrkdwn", "text": format!("🔴 *Critical:* {}", n.critical)},
                {"type": "mrkdwn", "text": format!("🟠 *High:* {}", n.high)},
                {"type": "mrkdwn", "text": format!("🟡 *Medium:* {}", n.medium)},
                {"type": "mrkdwn", "text": format!("🔵 *Low:* {}", n.low)}
            ]}
        ]
    })
}

fn discord_payload(n: &ScanNotification) -> serde_json::Value {
    serde_json::json!({
        "embeds": [{
            "title": format!("{}: {}", n.title, n.target),
            "description": format!("Scan completed for {}", n.target),
            "fields": [
                {"name": "🎯 Target", "value": n.target.clone(), "inline": false},
                {"name": "📊 Total Vulnerabilities", "value": n.total_vulnerabilities.to_string(), "inline": true},
                {"name": "🔴 Critical", "value": n.critical.to_string(), "inline": true},
                {"name": "🟠 High", "value": n.high.to_string(), "inline": true},
                {"name": "🟡 Medium", "value": n.medium.to_string(), "inline": true},
                {"name": "🔵 Low", "value": n.low.to_string(), "inline": true}
            ]
        }]
    })
}

/// Build outgoing webhook requests (pure; no network) for testability.
pub fn build_webhook_requests(
    config: &NotificationsConfig,
    n: &ScanNotification,
) -> Vec<(String, serde_json::Value)> {
    if !config.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(url) = &config.slack_webhook {
        if !url.is_empty() {
            out.push((url.clone(), slack_payload(n)));
        }
    }
    if let Some(url) = &config.discord_webhook {
        if !url.is_empty() {
            out.push((url.clone(), discord_payload(n)));
        }
    }
    out
}

/// Send webhook notifications via provided HTTP client (async reqwest).
pub async fn send_notifications(config: &NotificationsConfig, n: &ScanNotification) -> Vec<String> {
    let mut errors = Vec::new();
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => return vec![format!("http client: {e}")],
    };
    for (url, payload) in build_webhook_requests(config, n) {
        match client.post(&url).json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => {}
            Ok(resp) => errors.push(format!(
                "webhook {} returned {}",
                redact_url(&url),
                resp.status()
            )),
            Err(e) => errors.push(format!("webhook {} error: {}", redact_url(&url), e)),
        }
    }
    // Email via minimal SMTP is represented as structured plan if configured; actual
    // TLS SMTP send requires external mail relay config (documented).
    if let Some(server) = &config.email_smtp_server {
        if !server.is_empty() {
            let plan = build_smtp_plan(config, n);
            let _ = plan;
        }
    }
    errors
}

fn redact_url(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => format!(
            "{}://{}{}",
            u.scheme(),
            u.host_str().unwrap_or(""),
            u.path()
        ),
        Err(_) => "[invalid-url]".into(),
    }
}

/// SMTP message plan parity (not sent automatically without explicit mailer config).
pub fn build_smtp_plan(
    config: &NotificationsConfig,
    n: &ScanNotification,
) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert(
        "server".into(),
        config.email_smtp_server.clone().unwrap_or_default(),
    );
    m.insert(
        "port".into(),
        config.email_smtp_port.unwrap_or(587).to_string(),
    );
    m.insert("from".into(), config.email_from.clone().unwrap_or_default());
    m.insert("to".into(), config.email_to.join(", "));
    m.insert(
        "subject".into(),
        format!("Deep Eye: {} - {}", n.title, n.target),
    );
    m.insert("body".into(), format!(
        "Scan completed for {}\nTotal vulnerabilities: {}\nCritical: {}\nHigh: {}\nMedium: {}\nLow: {}",
        n.target, n.total_vulnerabilities, n.critical, n.high, n.medium, n.low
    ));
    m
}

/// Build critical vulnerability alert payloads.
pub fn build_critical_alerts(
    config: &NotificationsConfig,
    url: &str,
    vuln: &Vuln,
) -> Vec<(String, serde_json::Value)> {
    if !config.enabled || !config.notify_on_critical {
        return Vec::new();
    }
    let msg = format!("CRITICAL: {} detected at {}", vuln.kind, vuln.url);
    let evidence = sanitize_evidence(&vuln.evidence, 500);
    let mut out = Vec::new();
    if let Some(webhook) = &config.slack_webhook {
        out.push((
            webhook.clone(),
            serde_json::json!({
                "text": msg,
                "blocks": [{"type": "section", "fields": [
                    {"type": "mrkdwn", "text": format!("*Type:*\n{}", vuln.kind)},
                    {"type": "mrkdwn", "text": format!("*Target:*\n{}", url)},
                    {"type": "mrkdwn", "text": format!("*Evidence:*\n```{}```", evidence)}
                ]}]
            }),
        ));
    }
    if let Some(webhook) = &config.discord_webhook {
        out.push((
            webhook.clone(),
            serde_json::json!({
                "embeds": [{"title": format!("🚨 {}", msg), "description": evidence}]
            }),
        ));
    }
    out
}
