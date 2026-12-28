//! Finding mappings: severity normalization, ATT&CK techniques, Sigma rule
//! skeletons, D3FEND countermeasures, and compliance framework controls.

use crate::compliance::map_vuln;
use crate::defense::threat_intel::{technique, Technique};
use crate::findings::{Severity, Vuln};
use serde::Serialize;

/// Normalize a free-form severity string to the crate's [`Severity`].
pub fn normalize_severity(raw: &str) -> Severity {
    Severity::parse(raw).unwrap_or_else(|| {
        // Common non-standard labels.
        match raw.trim().to_ascii_lowercase().as_str() {
            "moderate" | "warning" | "med" => Severity::Medium,
            "important" | "serious" => Severity::High,
            "none" | "informational" | "note" => Severity::Info,
            "critical" | "severe" => Severity::Critical,
            _ => Severity::Info,
        }
    })
}

/// Map a finding to ATT&CK techniques by keyword in its kind/description.
pub fn attack_techniques(v: &Vuln) -> Vec<Technique> {
    let hay = format!("{} {}", v.kind, v.description).to_ascii_lowercase();
    let table: &[(&str, &str)] = &[
        ("brute", "T1110"),
        ("password", "T1110"),
        ("credential", "T1003"),
        ("sql", "T1190"),
        ("rce", "T1190"),
        ("inject", "T1190"),
        ("xss", "T1059"),
        ("shell", "T1059.004"),
        ("powershell", "T1059.001"),
        ("webshell", "T1505.003"),
        ("c2", "T1071"),
        ("beacon", "T1071"),
        ("download", "T1105"),
        ("encoded", "T1027"),
        ("obfusc", "T1027"),
        ("persistence", "T1547"),
        ("ransom", "T1486"),
        ("secret", "T1552"),
        ("scan", "T1595"),
        ("discovery", "T1046"),
    ];
    let mut ids: Vec<&str> = table
        .iter()
        .filter(|(kw, _)| hay.contains(kw))
        .map(|(_, id)| *id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids.into_iter().filter_map(technique).collect()
}

/// D3FEND countermeasure hints for a finding kind.
pub fn d3fend_hints(kind: &str) -> Vec<&'static str> {
    let k = kind.to_ascii_lowercase();
    let mut out = Vec::new();
    let push = |out: &mut Vec<&'static str>, hint| {
        if !out.contains(&hint) {
            out.push(hint);
        }
    };
    if k.starts_with("headers.") {
        push(&mut out, "D3-HTTPHDR: HTTP Header Filtering");
        push(&mut out, "D3-AL: Application Lockdown");
    }
    if k.starts_with("tls.") {
        push(&mut out, "D3-CA: Certificate Analysis");
        push(&mut out, "D3-ET: Encrypted Traffic Inspection");
    }
    if k.starts_with("threat_intel.") {
        push(&mut out, "D3-IOCA: Indicator of Compromise Analysis");
        push(&mut out, "D3-NTA: Network Traffic Analysis");
    }
    if k.starts_with("forensics.") {
        push(&mut out, "D3-BA: Behavioral Analysis");
        push(&mut out, "D3-EAL: Event Analysis");
    }
    if k.starts_with("hardening.") {
        push(&mut out, "D3-CH: Configuration Hardening");
        push(&mut out, "D3-PM: Platform Monitoring");
    }
    if k.starts_with("misconfig.") {
        push(&mut out, "D3-CH: Configuration Hardening");
    }
    out
}

/// Compliance controls matched to a finding (PCI DSS / SOC 2 / ISO 27001).
pub fn compliance_controls(v: &Vuln) -> Vec<(String, String)> {
    map_vuln(&v.kind, &v.description, &[])
}

/// Deterministic Sigma rule id derived from the finding kind.
fn sigma_id(kind: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    let d = h.finalize();
    let hex = hex::encode(&d[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SigmaRule {
    pub title: String,
    pub id: String,
    pub status: String,
    pub description: String,
    pub logsource_product: String,
    pub selection_field: String,
    pub selection_value: String,
    pub level: String,
    pub techniques: Vec<String>,
}

impl SigmaRule {
    /// Render as Sigma YAML text.
    pub fn to_yaml(&self) -> String {
        let tags = if self.techniques.is_empty() {
            String::new()
        } else {
            format!(
                "\ntags:\n{}",
                self.techniques
                    .iter()
                    .map(|t| format!("  - attack.{}", t.to_ascii_lowercase()))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        };
        format!(
            "title: {title}\nid: {id}\nstatus: {status}\ndescription: {desc}\nlogsource:\n  product: {product}\ndetection:\n  selection:\n    {field}|contains: '{value}'\n  condition: selection\nfalsepositives:\n  - Legitimate administrative activity\nlevel: {level}{tags}\n",
            title = self.title,
            id = self.id,
            status = self.status,
            desc = self.description,
            product = self.logsource_product,
            field = self.selection_field,
            value = self.selection_value.replace('\'', "''"),
            level = self.level,
            tags = tags
        )
    }
}

/// Build a Sigma skeleton from a finding.
pub fn sigma_rule(v: &Vuln) -> SigmaRule {
    let sev = v.sev();
    let level = match sev {
        Severity::Critical | Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "informational",
    };
    let k = v.kind.to_ascii_lowercase();
    let (product, field, value) = if k.starts_with("forensics.auth") {
        ("linux", "message", "Failed password")
    } else if k.starts_with("forensics.access") {
        ("webserver", "cs-uri", v.url.as_str())
    } else if k.starts_with("forensics.edr") {
        ("windows", "Image", "cmd.exe")
    } else if k.starts_with("forensics.win") {
        ("windows", "EventID", "4625")
    } else if k.starts_with("threat_intel") {
        ("network", "destination.ip", "203.0.113.10")
    } else {
        ("generic", "event.outcome", "failure")
    };
    SigmaRule {
        title: format!("Deep Eye: {}", v.kind),
        id: sigma_id(&v.kind),
        status: "experimental".into(),
        description: if v.description.is_empty() {
            v.evidence.clone()
        } else {
            v.description.clone()
        },
        logsource_product: product.into(),
        selection_field: field.into(),
        selection_value: value.to_string(),
        level: level.into(),
        techniques: attack_techniques(v).into_iter().map(|t| t.id).collect(),
    }
}

/// Everything mapped for one finding.
#[derive(Debug, Clone, Serialize)]
pub struct FindingMappings {
    pub severity: Severity,
    pub attack: Vec<Technique>,
    pub d3fend: Vec<&'static str>,
    pub compliance: Vec<(String, String)>,
    pub sigma: SigmaRule,
}

/// Map one finding into every supported framework.
pub fn map(v: &Vuln) -> FindingMappings {
    FindingMappings {
        severity: normalize_severity(&v.severity),
        attack: attack_techniques(v),
        d3fend: d3fend_hints(&v.kind),
        compliance: compliance_controls(v),
        sigma: sigma_rule(v),
    }
}
