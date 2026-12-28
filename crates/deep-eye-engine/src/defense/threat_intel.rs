//! Offline threat-intelligence handling: IOC feeds (YAML/JSON), STIX 2.1
//! indicators, MISP attributes, and ATT&CK technique mapping.
//!
//! No network calls: feeds are supplied by the caller (files, pasted text).

use crate::defense::finding;
use crate::defense::forensics::extract_iocs;
use crate::findings::Vuln;
use serde::Serialize;
use std::collections::BTreeSet;

/// A normalized indicator.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Indicator {
    /// `ipv4`, `domain`, `url`, `sha256`.
    pub kind: String,
    pub value: String,
    /// Optional ATT&CK technique id from the feed.
    pub technique: Option<String>,
    /// Optional human label from the feed.
    pub label: Option<String>,
}

impl Indicator {
    fn new(kind: &str, value: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            value: value.into(),
            technique: None,
            label: None,
        }
    }
}

/// Result of matching a text/artifact against indicators.
#[derive(Debug, Clone, Serialize, Default)]
pub struct IntelMatch {
    pub indicators: Vec<Indicator>,
    pub matches: Vec<Indicator>,
    pub techniques: BTreeSet<String>,
}

fn classify(value: &str) -> Option<&'static str> {
    let iocs = extract_iocs(value);
    if iocs.ipv4.contains(value) {
        Some("ipv4")
    } else if iocs.sha256.contains(&value.to_ascii_lowercase()) {
        Some("sha256")
    } else if value.starts_with("http://") || value.starts_with("https://") {
        Some("url")
    } else if iocs.domains.contains(&value.to_ascii_lowercase()) {
        Some("domain")
    } else {
        None
    }
}

fn indicator_from_value(
    value: &str,
    technique: Option<&str>,
    label: Option<&str>,
) -> Option<Indicator> {
    let kind = classify(value)?;
    let mut ind = Indicator::new(kind, value);
    ind.technique = technique.map(str::to_string);
    ind.label = label.map(str::to_string);
    Some(ind)
}

/// Parse a YAML/JSON indicator feed.
///
/// Accepted shapes:
/// ```yaml
/// indicators:
///   - value: 203.0.113.10
///     technique: T1071
///     label: C2
/// ```
/// or a bare list of strings.
pub fn parse_feed_yaml(text: &str) -> Vec<Indicator> {
    let Ok(value) = deep_eye_core::yaml::from_str(text) else {
        return Vec::new();
    };
    let list = match &value {
        deep_eye_core::yaml::Value::Sequence(s) => s.clone(),
        deep_eye_core::yaml::Value::Mapping(m) => m
            .get("indicators")
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in list {
        match item {
            deep_eye_core::yaml::Value::String(s) => {
                out.extend(indicator_from_value(&s, None, None));
            }
            deep_eye_core::yaml::Value::Mapping(m) => {
                let get = |k: &str| m.get(k).and_then(|v| v.as_str());
                if let Some(v) = get("value") {
                    out.extend(indicator_from_value(v, get("technique"), get("label")));
                }
            }
            _ => {}
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Parse STIX 2.1 JSON: `indicator` objects with `pattern` like
/// `[ipv4-addr:value = '203.0.113.10']` or `[domain-name:value = 'evil.example']`.
pub fn parse_stix(text: &str) -> Vec<Indicator> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let objects: Vec<&serde_json::Value> = match &v {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(o) => o
            .get("objects")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for obj in objects {
        if obj.get("type").and_then(|t| t.as_str()) != Some("indicator") {
            continue;
        }
        let Some(pattern) = obj.get("pattern").and_then(|p| p.as_str()) else {
            continue;
        };
        let label = obj.get("name").and_then(|n| n.as_str()).or_else(|| {
            obj.get("labels")
                .and_then(|l| l.as_array())
                .and_then(|a| a.first())
                .and_then(|x| x.as_str())
        });
        for quoted in pattern.split('\'').skip(1).step_by(2) {
            if let Some(ind) = indicator_from_value(quoted, None, label) {
                out.push(ind);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Parse a MISP attribute export (`{"Attribute": [{"type": "ip-dst", "value": ...}]}`
/// or a bare array of attributes).
pub fn parse_misp(text: &str) -> Vec<Indicator> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let attrs: &[serde_json::Value] = match &v {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(o) => o
            .get("Attribute")
            .and_then(|x| x.as_array())
            .map(|a| a.as_slice())
            .unwrap_or_default(),
        _ => &[],
    };
    let mut out = Vec::new();
    for a in attrs {
        let Some(value) = a.get("value").and_then(|x| x.as_str()) else {
            continue;
        };
        let comment = a.get("comment").and_then(|x| x.as_str());
        let misp_type = a.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let value2 = if misp_type.starts_with("domain") || misp_type == "ip-dst" {
            value.split('|').next().unwrap_or(value)
        } else {
            value
        };
        if let Some(ind) = indicator_from_value(value2, None, comment) {
            out.push(ind);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Combine indicators from every parser.
pub fn parse_any(text: &str) -> Vec<Indicator> {
    let trimmed = text.trim_start();
    let mut out = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let mut v = parse_stix(text);
        if v.is_empty() {
            v = parse_misp(text);
        }
        v
    } else {
        parse_feed_yaml(text)
    };
    out.sort();
    out.dedup();
    out
}

/// Match indicators against free text (logs, alert bodies, file hashes).
pub fn match_text(indicators: &[Indicator], text: &str) -> IntelMatch {
    let hay = text.to_ascii_lowercase();
    let mut matches = Vec::new();
    let mut techniques = BTreeSet::new();
    for ind in indicators {
        if hay.contains(&ind.value.to_ascii_lowercase()) {
            matches.push(ind.clone());
            if let Some(t) = &ind.technique {
                techniques.insert(t.clone());
            }
        }
    }
    IntelMatch {
        indicators: indicators.to_vec(),
        matches,
        techniques,
    }
}

/// Turn intel matches into findings.
pub fn analyze(indicators: &[Indicator], text: &str, target: &str) -> Vec<Vuln> {
    let m = match_text(indicators, text);
    if m.matches.is_empty() {
        return Vec::new();
    }
    let values: Vec<&str> = m
        .matches
        .iter()
        .map(|i| i.value.as_str())
        .take(10)
        .collect();
    vec![finding(
        "threat_intel.ioc_match",
        "high",
        target,
        format!("{} indicator(s) matched: {:?}", m.matches.len(), values),
        "Isolate or block the matched infrastructure; pivot with the ATT&CK techniques",
    )]
}

// ---------------------------------------------------------------------------
// ATT&CK mapping
// ---------------------------------------------------------------------------

/// Technique metadata for mappings and Sigma skeletons.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Technique {
    pub id: String,
    pub name: String,
    pub tactic: String,
}

/// A small built-in technique table covering common defense-relevant cases.
pub fn technique(id: &str) -> Option<Technique> {
    let (name, tactic) = match id.to_ascii_uppercase().as_str() {
        "T1110" => ("Brute Force", "credential-access"),
        "T1078" => ("Valid Accounts", "defense-evasion"),
        "T1059" => ("Command and Scripting Interpreter", "execution"),
        "T1059.001" => ("PowerShell", "execution"),
        "T1059.004" => ("Unix Shell", "execution"),
        "T1071" => ("Application Layer Protocol", "command-and-control"),
        "T1046" => ("Network Service Discovery", "discovery"),
        "T1190" => ("Exploit Public-Facing Application", "initial-access"),
        "T1505.003" => ("Web Shell", "persistence"),
        "T1003" => ("OS Credential Dumping", "credential-access"),
        "T1105" => ("Ingress Tool Transfer", "command-and-control"),
        "T1027" => ("Obfuscated Files or Information", "defense-evasion"),
        "T1547" => ("Boot or Logon Autostart Execution", "persistence"),
        "T1486" => ("Data Encrypted for Impact", "impact"),
        "T1552" => ("Unsecured Credentials", "credential-access"),
        "T1595" => ("Active Scanning", "reconnaissance"),
        _ => return None,
    };
    Some(Technique {
        id: id.to_ascii_uppercase(),
        name: name.into(),
        tactic: tactic.into(),
    })
}
