//! Natural-language scope parser parity (`utils/nl_scope.py`).

use deep_eye_core::scope::ScopeConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParsedNlScope {
    pub enabled: bool,
    pub allowed_hosts: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub allowed_ports: Vec<u16>,
    pub path_allow: Vec<String>,
}

fn find_after(text: &str, keys: &[&str]) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for key in keys {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(key) {
            let idx = start + pos;
            let before_ok = idx == 0 || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
            if before_ok {
                let rest = &text[idx + key.len()..];
                let token = rest.split_whitespace().next().unwrap_or("");
                if !token.is_empty() {
                    out.push(token.trim_matches(|c| c == ',' || c == '.').to_string());
                }
            }
            start = idx + key.len();
        }
    }
    out
}

fn paths_from(text: &str, keys: &[&str]) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for key in keys {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(key) {
            let idx = start + pos;
            let before_ok = idx == 0 || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
            if before_ok {
                let rest = &text[idx + key.len()..];
                for tok in rest.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                    let t = tok.trim();
                    if t.starts_with('/')
                        && t.len() > 1
                        && t.chars()
                            .all(|c| c.is_ascii_alphanumeric() || "/-_.*[]{}".contains(c))
                    {
                        out.push(t.to_string());
                    } else if !t.is_empty()
                        && !t.starts_with('/')
                        && !t.starts_with("no")
                        && !t.starts_with("only")
                    {
                        break;
                    }
                }
            }
            start = idx + key.len();
        }
    }
    out
}

pub fn parse_nl_scope(text: &str) -> ParsedNlScope {
    let trimmed = text.trim();
    let mut result = ParsedNlScope::default();
    if trimmed.is_empty() {
        return result;
    }
    let lower = trimmed.to_ascii_lowercase();
    let hosts = find_after(&lower, &["host", "hosts", "domain"]);
    let mut host_set: BTreeSet<String> = hosts.into_iter().collect();
    // wildcard domains like *.example.com
    for tok in trimmed.split_whitespace() {
        if tok.starts_with("*.") || tok.starts_with("www.") {
            let cleaned = tok.trim_matches(|c| c == ',' || c == ';' || c == '.');
            if (cleaned.contains('.') && !cleaned.starts_with('*') || cleaned.starts_with("*."))
                && cleaned.split('.').count() >= 2
                && !cleaned.contains('/')
            {
                host_set.insert(cleaned.to_string());
            }
        }
    }
    result.allowed_hosts = host_set.into_iter().collect();

    if let Some(pos) = lower.find("port") {
        let rest = &lower[pos..];
        let nums = rest
            .split_whitespace()
            .skip(1)
            .take(1)
            .next()
            .unwrap_or("")
            .split(',');
        let mut ports = Vec::new();
        for n in nums {
            let n = n.trim_matches(|c: char| !c.is_ascii_digit());
            if let Ok(p) = n.parse::<u16>() {
                ports.push(p);
            }
        }
        result.allowed_ports = ports;
    }

    let allow = paths_from(trimmed, &["only", "allow", "include"]);
    let mut allow_set = BTreeSet::new();
    for p in allow {
        allow_set.insert(p);
    }
    result.path_allow = allow_set.into_iter().collect();

    let excl = paths_from(trimmed, &["no", "not", "exclude", "skip"]);
    let mut excl_set = BTreeSet::new();
    for p in excl {
        let pat = p.replace('.', r"\.").replace('*', ".*");
        excl_set.insert(pat);
    }
    result.excluded_paths = excl_set.into_iter().collect();

    result.enabled = !(result.allowed_hosts.is_empty()
        && result.excluded_paths.is_empty()
        && result.allowed_ports.is_empty()
        && result.path_allow.is_empty());
    result
}

pub fn apply_nl_scope(scope: &mut ScopeConfig, text: &str) {
    let parsed = parse_nl_scope(text);
    if !parsed.enabled {
        return;
    }
    scope.enabled = true;
    for h in parsed.allowed_hosts {
        if !scope.allowed_hosts.contains(&h) {
            scope.allowed_hosts.push(h);
        }
    }
    for p in parsed.excluded_paths {
        if !scope.excluded_paths.contains(&p) {
            scope.excluded_paths.push(p);
        }
    }
    if !parsed.allowed_ports.is_empty() {
        for p in parsed.allowed_ports {
            if !scope.allowed_ports.contains(&p) {
                scope.allowed_ports.push(p);
            }
        }
    }
    for p in parsed.path_allow {
        if !scope.path_allow.contains(&p) {
            scope.path_allow.push(p);
        }
    }
}
