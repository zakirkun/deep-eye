//! Log forensics over collected artifacts (auth logs, web access logs, JSONL
//! EDR events, Windows event XML). Pure text analysis: no live systems.

use crate::defense::finding;
use crate::findings::Vuln;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// auth.log / sshd
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default)]
pub struct AuthSummary {
    pub failed_logins: u64,
    pub successful_logins: u64,
    pub top_source_ips: Vec<(String, u64)>,
    pub top_users: Vec<(String, u64)>,
    pub invalid_users: BTreeSet<String>,
}

const FAILED_WINDOW_THRESHOLD: u64 = 10;

/// Parse OpenSSH/`sshd` style auth logs (also works for many PAM formats).
pub fn auth_summary(log: &str) -> AuthSummary {
    let mut s = AuthSummary::default();
    let mut by_ip: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_user: BTreeMap<String, u64> = BTreeMap::new();
    for line in log.lines() {
        let lower = line.to_ascii_lowercase();
        let invalid_user = lower.contains("invalid user");
        let failed = lower.contains("failed password")
            || lower.contains("authentication failure")
            || invalid_user;
        let success = line.contains("Accepted password")
            || line.contains("Accepted publickey")
            || line.contains("session opened for user");
        if failed {
            s.failed_logins += 1;
            if let Some(ip) = extract_ip(line) {
                *by_ip.entry(ip).or_default() += 1;
            }
            if let Some(user) = extract_user(line) {
                if invalid_user {
                    s.invalid_users.insert(user.clone());
                }
                *by_user.entry(user).or_default() += 1;
            }
        } else if success {
            s.successful_logins += 1;
        }
    }
    let mut ips: Vec<_> = by_ip.into_iter().collect();
    ips.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut users: Vec<_> = by_user.into_iter().collect();
    users.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    s.top_source_ips = ips;
    s.top_users = users;
    s
}

fn extract_ip(line: &str) -> Option<String> {
    line.split(|c: char| c.is_whitespace() || c == ',' || c == ':')
        .find(|t| looks_like_ipv4(t))
        .map(str::to_string)
}

fn looks_like_ipv4(t: &str) -> bool {
    let parts: Vec<&str> = t.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

fn extract_user(line: &str) -> Option<String> {
    // "Failed password for [invalid user] X from IP ..."
    let toks: Vec<&str> = line.split_whitespace().collect();
    let i = toks.iter().position(|t| *t == "for")?;
    let next = *toks.get(i + 1)?;
    if next == "invalid" {
        toks.get(i + 3).map(|s| s.to_string())
    } else {
        Some(next.to_string())
    }
}

/// Detect brute-force behavior in auth logs.
pub fn analyze_auth(log: &str) -> Vec<Vuln> {
    let s = auth_summary(log);
    let mut out = Vec::new();
    if let Some((ip, n)) = s.top_source_ips.first() {
        if *n >= FAILED_WINDOW_THRESHOLD {
            out.push(finding(
                "forensics.auth_bruteforce",
                "high",
                "auth.log",
                format!(
                    "{n} failed logins from {ip} ({} total failures)",
                    s.failed_logins
                ),
                "Block the source, enforce key-only auth, and enable fail2ban/rate limiting",
            ));
        }
    }
    if !s.invalid_users.is_empty() {
        out.push(finding(
            "forensics.auth_invalid_users",
            "medium",
            "auth.log",
            format!(
                "Login attempts for non-existent users: {:?}",
                s.invalid_users
            ),
            "Disable password auth for unknown users; investigate the source",
        ));
    }
    if s.successful_logins > 0 && s.failed_logins >= FAILED_WINDOW_THRESHOLD {
        out.push(finding(
            "forensics.auth_fail_then_success",
            "high",
            "auth.log",
            format!(
                "{} failures and {} successes in the same log",
                s.failed_logins, s.successful_logins
            ),
            "Correlate source IPs of successes after failures; rotate credentials if suspicious",
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Web access logs (combined format)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default)]
pub struct AccessSummary {
    pub total: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    pub top_ips: Vec<(String, u64)>,
    pub scanner_user_agents: BTreeSet<String>,
    pub suspicious_paths: BTreeSet<String>,
}

/// Parse common/combined access logs: `ip - - [date] "METHOD path HTTP/x" status size ...`.
pub fn access_summary(log: &str) -> AccessSummary {
    let mut s = AccessSummary::default();
    let mut by_ip: BTreeMap<String, u64> = BTreeMap::new();
    for line in log.lines() {
        let Some(start) = line.find('"') else {
            continue;
        };
        let Some(end) = line[start + 1..].find('"') else {
            continue;
        };
        let request = &line[start + 1..start + 1 + end];
        let after = &line[start + 1 + end + 1..];
        let status: u16 = after
            .split_whitespace()
            .next()
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        if status == 0 {
            continue;
        }
        s.total += 1;
        if (400..500).contains(&status) {
            s.client_errors += 1;
        } else if status >= 500 {
            s.server_errors += 1;
        }
        let ip = line.split_whitespace().next().unwrap_or("").to_string();
        if !ip.is_empty() {
            *by_ip.entry(ip).or_default() += 1;
        }
        if let Some(ua) = line.split('"').nth(5) {
            let lower = ua.to_ascii_lowercase();
            for marker in [
                "sqlmap",
                "nikto",
                "nmap",
                "masscan",
                "nuclei",
                "zgrab",
                "dirbuster",
                "gobuster",
                "wfuzz",
                "hydra",
            ] {
                if lower.contains(marker) {
                    s.scanner_user_agents.insert(ua.trim().to_string());
                }
            }
        }
        let path = request.split_whitespace().nth(1).unwrap_or("");
        for marker in [
            "/../",
            ".git/",
            "/.env",
            "phpmyadmin",
            "/wp-login",
            "/admin",
            "'",
            "../",
            "%2e%2e",
            "union%20select",
            "<script",
        ] {
            if path.to_ascii_lowercase().contains(marker) {
                s.suspicious_paths.insert(path.to_string());
            }
        }
    }
    let mut ips: Vec<_> = by_ip.into_iter().collect();
    ips.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    s.top_ips = ips;
    s
}

/// Detect scanning/exploitation patterns in access logs.
pub fn analyze_access(log: &str) -> Vec<Vuln> {
    let s = access_summary(log);
    let mut out = Vec::new();
    if s.client_errors >= 20 {
        out.push(finding(
            "forensics.access_error_burst",
            "medium",
            "access.log",
            format!("{} 4xx responses out of {}", s.client_errors, s.total),
            "Rate-limit or block the offending sources; review the paths requested",
        ));
    }
    if !s.scanner_user_agents.is_empty() {
        out.push(finding(
            "forensics.access_scanner_ua",
            "medium",
            "access.log",
            format!("Scanner user agents: {:?}", s.scanner_user_agents),
            "Confirm authorized testing; otherwise block by UA and IP",
        ));
    }
    if !s.suspicious_paths.is_empty() {
        out.push(finding(
            "forensics.access_suspicious_paths",
            "high",
            "access.log",
            format!(
                "Suspicious requests: {:?}",
                s.suspicious_paths.into_iter().take(10).collect::<Vec<_>>()
            ),
            "Review server logs for successful responses to these paths; patch and block",
        ));
    }
    if s.server_errors > 0 {
        out.push(finding(
            "forensics.access_server_errors",
            "info",
            "access.log",
            format!("{} 5xx responses", s.server_errors),
            "Investigate application errors; they may indicate successful exploitation attempts",
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// JSONL EDR / process events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default)]
pub struct EdrSummary {
    pub events: u64,
    pub processes: BTreeSet<String>,
    pub suspicious: Vec<String>,
}

const SUSPICIOUS_PROCESS_MARKERS: &[&str] = &[
    "mimikatz",
    "nc ",
    "netcat",
    "ncat",
    "socat",
    "curl ",
    "wget ",
    "base64 -d",
    "chmod +x",
    "powershell -enc",
    "powershell -e ",
    "certutil",
    "bitsadmin",
    "mshta",
    "rundll32",
    "regsvr32",
];

/// Summarize newline-delimited JSON events, looking for process names in
/// `process`/`image`/`exe`/`command_line`/`cmd` fields.
pub fn edr_summary(jsonl: &str) -> EdrSummary {
    let mut s = EdrSummary::default();
    for line in jsonl.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        s.events += 1;
        let mut fields = Vec::new();
        collect_strings(&v, &mut fields);
        let joined = fields.join(" ").to_ascii_lowercase();
        for key in ["process", "image", "exe"] {
            if let Some(p) = v.get(key).and_then(|x| x.as_str()) {
                s.processes.insert(p.to_string());
            }
        }
        for m in SUSPICIOUS_PROCESS_MARKERS {
            if joined.contains(m) {
                s.suspicious.push(format!(
                    "{m}: {}",
                    joined.chars().take(200).collect::<String>()
                ));
                break;
            }
        }
    }
    s
}

fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| collect_strings(x, out)),
        _ => {}
    }
}

/// Detect suspicious process activity in EDR JSONL.
pub fn analyze_edr(jsonl: &str) -> Vec<Vuln> {
    let s = edr_summary(jsonl);
    let mut out = Vec::new();
    if !s.suspicious.is_empty() {
        out.push(finding(
            "forensics.edr_suspicious_process",
            "high",
            "edr.jsonl",
            format!(
                "{} suspicious events, e.g. {}",
                s.suspicious.len(),
                s.suspicious.first().map(String::as_str).unwrap_or("")
            ),
            "Triage the processes, collect hashes, and isolate the host if confirmed",
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Windows event XML
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default)]
pub struct WindowsEventSummary {
    pub events: u64,
    pub by_event_id: BTreeMap<u32, u64>,
}

/// Parse Windows EVTX-as-XML exports and count `<EventID>` occurrences.
pub fn windows_events(xml: &str) -> WindowsEventSummary {
    let mut s = WindowsEventSummary::default();
    for chunk in xml.split("<EventID").skip(1) {
        let Some(close) = chunk.find('>') else {
            continue;
        };
        let head = &chunk[..close];
        let body = &chunk[close + 1..];
        let text = body.split('<').next().unwrap_or("").trim();
        let id: u32 = if let Ok(n) = text.parse() {
            n
        } else if let Some(q) = head.find('"') {
            // <EventID Qualifiers="0">4624</EventID> handled above; fallback:
            head[q..]
                .split('"')
                .nth(1)
                .and_then(|x| x.parse().ok())
                .unwrap_or(0)
        } else {
            0
        };
        if id != 0 {
            s.events += 1;
            *s.by_event_id.entry(id).or_default() += 1;
        }
    }
    s
}

/// Detect security-relevant Windows events: 4625 failed logon bursts, 4624
/// logons, 4672 special privileges, 4688 process creation of LOLBins.
pub fn analyze_windows(xml: &str) -> Vec<Vuln> {
    let s = windows_events(xml);
    let mut out = Vec::new();
    let get = |id: u32| s.by_event_id.get(&id).copied().unwrap_or(0);
    if get(4625) >= 5 {
        out.push(finding(
            "forensics.win_failed_logon_burst",
            "high",
            "security.evtx",
            format!("{} event 4625 failed logons", get(4625)),
            "Identify the source workstation and account; lock the account if needed",
        ));
    }
    if get(4672) > 0 && get(4624) > 0 {
        out.push(finding(
            "forensics.win_special_privileges",
            "medium",
            "security.evtx",
            format!(
                "{} event 4672 (special privileges) alongside {} logons",
                get(4672),
                get(4624)
            ),
            "Verify the privileged logons are expected; audit admin group membership",
        ));
    }
    if get(4688) > 0 {
        out.push(finding(
            "forensics.win_process_creation",
            "info",
            "security.evtx",
            format!("{} event 4688 process creations", get(4688)),
            "Enable command-line auditing and forward to a SIEM",
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// IOC extraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ExtractedIocs {
    pub ipv4: BTreeSet<String>,
    pub domains: BTreeSet<String>,
    pub urls: BTreeSet<String>,
    pub sha256: BTreeSet<String>,
}

/// Remove defanging (`hxxp`, `[.]`, `[:]`, `(@)`).
pub fn refang(text: &str) -> String {
    text.replace("hxxps", "https")
        .replace("hxxp", "http")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
        .replace("[@]", "@")
        .replace("(@)", "@")
        .replace("[at]", "@")
}

/// Extract common IOC types from free text (logs, reports, emails).
pub fn extract_iocs(text: &str) -> ExtractedIocs {
    let text = refang(text);
    let mut out = ExtractedIocs::default();
    for tok in text.split(|c: char| c.is_whitespace() || "\"'<>()[]{},;".contains(c)) {
        let tok = tok.trim_end_matches(['.', ':']);
        if looks_like_ipv4(tok) {
            out.ipv4.insert(tok.to_string());
        } else if tok.starts_with("http://") || tok.starts_with("https://") {
            out.urls.insert(tok.to_string());
            if let Some(host) = tok.split('/').nth(2) {
                if !looks_like_ipv4(host.split(':').next().unwrap_or(host)) && host.contains('.') {
                    out.domains
                        .insert(host.split(':').next().unwrap_or(host).to_string());
                }
            }
        } else if is_sha256(tok) {
            out.sha256.insert(tok.to_ascii_lowercase());
        } else if is_domain(tok) {
            out.domains.insert(tok.to_ascii_lowercase());
        }
    }
    out
}

fn is_sha256(t: &str) -> bool {
    t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_domain(t: &str) -> bool {
    let labels: Vec<&str> = t.split('.').collect();
    labels.len() >= 2
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && labels
            .iter()
            .any(|l| l.chars().any(|c| c.is_ascii_alphabetic()))
}
