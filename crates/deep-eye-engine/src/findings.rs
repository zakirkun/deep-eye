//! Finding / vulnerability data contract compatible with legacy Python dicts.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "info" | "informational" => Some(Self::Info),
            _ => None,
        }
    }
    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 4,
            Self::High => 3,
            Self::Medium => 2,
            Self::Low => 1,
            Self::Info => 0,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical vulnerability record. Mirrors Python finding dict keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Vuln {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cve_references: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_evidence_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub false_positive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compliance: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_source: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

impl Vuln {
    pub fn new(
        kind: impl Into<String>,
        severity: impl Into<String>,
        url: impl Into<String>,
        evidence: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            severity: severity.into(),
            url: url.into(),
            evidence: evidence.into(),
            remediation: remediation.into(),
            ..Self::default()
        }
    }
    pub fn with(
        param: Option<String>,
        payload: Option<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            parameter: param,
            payload,
            description: description.into(),
            ..Self::default()
        }
    }
    pub fn sev(&self) -> Severity {
        Severity::parse(&self.severity).unwrap_or(Severity::Info)
    }
}

// Python legacy uses both `Finding` and `Vuln`; expose alias.
pub type Finding = Vuln;

/// Engine scan result shape matching Python `ScannerEngine.scan()` result dict.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanResultBundle {
    pub target: String,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub duration: Option<String>,
    #[serde(default)]
    pub urls_crawled: usize,
    #[serde(default)]
    pub discovered_urls: Vec<String>,
    #[serde(default)]
    pub vulnerabilities: Vec<Vuln>,
    #[serde(default)]
    pub severity_summary: serde_json::Map<String, Value>,
    #[serde(default)]
    pub reconnaissance: Option<Value>,
    #[serde(default)]
    pub openapi_endpoints: Option<usize>,
    #[serde(default)]
    pub attack_plan: Option<Value>,
    #[serde(default)]
    pub mobile_findings: Option<usize>,
    #[serde(default)]
    pub subdomain_scan: Option<Value>,
    #[serde(default)]
    pub config: Option<Value>,
}

impl ScanResultBundle {
    pub fn severity_summary(&self) -> serde_json::Map<String, Value> {
        let mut out = serde_json::Map::new();
        for s in ["critical", "high", "medium", "low", "info"] {
            out.insert(s.into(), Value::from(0u64));
        }
        for v in &self.vulnerabilities {
            let sev = v.sev().as_str();
            let n = out.get(sev).and_then(|v| v.as_u64()).unwrap_or(0) + 1;
            out.insert(sev.into(), Value::from(n));
        }
        out
    }
}

/// Convenience alias used by engine helpers.
pub type VulnVec = Vec<Vuln>;
