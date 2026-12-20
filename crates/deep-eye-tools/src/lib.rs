//! Tool registry with typed schemas, policy/scope enforcement, and audit logging.

use async_trait::async_trait;
use deep_eye_core::scope::ScopePolicy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("unknown tool: {0}")]
    UnknownTool(String),
    #[error("invalid arguments for {tool}: {reason}")]
    InvalidArgs { tool: String, reason: String },
    #[error("tool denied by policy: {reason}")]
    Denied { reason: String },
    #[error("tool execution failed: {0}")]
    Execution(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    /// JSON Schema for arguments.
    pub input_schema: Value,
    /// Default timeout for a single invocation.
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolOutput {
    pub ok: bool,
    pub summary: String,
    pub data: Value,
    /// Optional structured finding(s) produced by the tool.
    #[serde(default)]
    pub findings: Vec<deep_eye_core::memory::Finding>,
}

impl ToolOutput {
    pub fn success(summary: impl Into<String>, data: Value) -> Self {
        Self {
            ok: true,
            summary: summary.into(),
            data,
            findings: Vec::new(),
        }
    }
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            summary: message.into(),
            data: Value::Null,
            findings: Vec::new(),
        }
    }
}

/// Policy gate checked before every tool execution.
pub trait ToolPolicy: Send + Sync {
    fn check(&self, call: &ToolCall) -> Result<(), String>;
}

/// Enforces ScopePolicy on any argument field named "url" (or nested "url" values).
pub struct ScopeToolPolicy {
    scope: ScopePolicy,
}

impl ScopeToolPolicy {
    pub fn new(scope: ScopePolicy) -> Self {
        Self { scope }
    }
}

fn find_urls(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "url" {
                    if let Some(s) = v.as_str() {
                        out.push(s.to_string());
                    }
                } else {
                    find_urls(v, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                find_urls(item, out);
            }
        }
        _ => {}
    }
}

impl ToolPolicy for ScopeToolPolicy {
    fn check(&self, call: &ToolCall) -> Result<(), String> {
        let mut urls = Vec::new();
        find_urls(&call.arguments, &mut urls);
        for url in urls {
            self.scope
                .check(&url)
                .map_err(|reason| format!("scope policy rejected {url}: {reason}"))?;
        }
        Ok(())
    }
}

/// Policy that denies tools not listed in an allowlist.
pub struct AllowListPolicy {
    allowed: Vec<String>,
    inner: Option<Arc<dyn ToolPolicy>>,
}

impl AllowListPolicy {
    pub fn new(allowed: Vec<String>, inner: Option<Arc<dyn ToolPolicy>>) -> Self {
        Self { allowed, inner }
    }
}

impl ToolPolicy for AllowListPolicy {
    fn check(&self, call: &ToolCall) -> Result<(), String> {
        if !self.allowed.is_empty() && !self.allowed.iter().any(|t| t == &call.name) {
            return Err(format!("tool {} not in allowlist", call.name));
        }
        if let Some(inner) = &self.inner {
            inner.check(call)?;
        }
        Ok(())
    }
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;
    async fn execute(&self, arguments: Value) -> Result<ToolOutput, ToolError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub session_id: String,
    pub tool: String,
    pub allowed: bool,
    pub reason: Option<String>,
    pub arguments_redacted: String,
    pub ok: Option<bool>,
    pub summary: Option<String>,
}

/// Append-only audit log (JSONL). Redacts secrets before writing.
pub struct AuditLog {
    path: Option<PathBuf>,
    entries: Mutex<Vec<AuditEntry>>,
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            entries: Mutex::new(Vec::new()),
        }
    }

    pub fn record(&self, entry: AuditEntry) {
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                if let Ok(line) = serde_json::to_string(&entry) {
                    let _ = writeln!(file, "{line}");
                }
            }
        }
        self.entries.lock().unwrap().push(entry);
    }

    pub fn entries(&self) -> Vec<AuditEntry> {
        self.entries.lock().unwrap().clone()
    }
}

/// Central registry: validates schemas/policy, runs tools within timeout, audits every call.
pub struct ToolRegistry {
    tools: BTreeMap<String, Arc<dyn Tool>>,
    policy: Arc<dyn ToolPolicy>,
    audit: Arc<AuditLog>,
    redactor: deep_eye_core::redact::SecretRedactor,
    max_calls_per_run: Option<usize>,
    call_count: Mutex<usize>,
}

impl ToolRegistry {
    pub fn new(
        policy: Arc<dyn ToolPolicy>,
        audit: Arc<AuditLog>,
        redactor: deep_eye_core::redact::SecretRedactor,
    ) -> Self {
        Self {
            tools: BTreeMap::new(),
            policy,
            audit,
            redactor,
            max_calls_per_run: None,
            call_count: Mutex::new(0),
        }
    }

    pub fn with_call_budget(mut self, max_calls: usize) -> Self {
        self.max_calls_per_run = Some(max_calls);
        self
    }

    pub fn register(&mut self, tool: Arc<dyn Tool>) {
        let name = tool.spec().name;
        self.tools.insert(name, tool);
    }

    pub fn specs(&self) -> Vec<ToolSpec> {
        self.tools.values().map(|t| t.spec()).collect()
    }

    pub fn names(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    /// Validate arguments against the tool's declared required fields.
    fn validate_args(spec: &ToolSpec, args: &Value) -> Result<(), ToolError> {
        let Some(obj) = args.as_object() else {
            return Err(ToolError::InvalidArgs {
                tool: spec.name.clone(),
                reason: "arguments must be a JSON object".into(),
            });
        };
        if let Some(required) = spec.input_schema.get("required").and_then(|v| v.as_array()) {
            for field in required {
                if let Some(fname) = field.as_str() {
                    if !obj.contains_key(fname) {
                        return Err(ToolError::InvalidArgs {
                            tool: spec.name.clone(),
                            reason: format!("missing required field '{fname}'"),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn call(&self, session_id: &str, call: ToolCall) -> Result<ToolOutput, ToolError> {
        let redacted_args = self.redactor.redact(&call.arguments.to_string());
        let deny = |reason: String| {
            self.audit.record(AuditEntry {
                timestamp: chrono::Utc::now().to_rfc3339(),
                session_id: session_id.to_string(),
                tool: call.name.clone(),
                allowed: false,
                reason: Some(reason.clone()),
                arguments_redacted: redacted_args.clone(),
                ok: Some(false),
                summary: None,
            });
            ToolError::Denied { reason }
        };

        let Some(tool) = self.tools.get(&call.name).cloned() else {
            return Err(deny(format!("unknown tool: {}", call.name)));
        };
        let spec = tool.spec();
        if let Err(e) = Self::validate_args(&spec, &call.arguments) {
            return Err(deny(e.to_string()));
        }
        if let Err(reason) = self.policy.check(&call) {
            return Err(deny(reason));
        }
        if let Some(limit) = self.max_calls_per_run {
            let mut count = self.call_count.lock().unwrap();
            if *count >= limit {
                return Err(deny(format!("max tool calls per run exceeded ({limit})")));
            }
            *count += 1;
        }

        let timeout = std::time::Duration::from_secs(spec.timeout_secs.max(1));
        let result = tokio::time::timeout(timeout, tool.execute(call.arguments.clone())).await;
        match result {
            Ok(Ok(mut output)) => {
                output.summary = self.redactor.redact(&output.summary);
                self.audit.record(AuditEntry {
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    session_id: session_id.to_string(),
                    tool: call.name.clone(),
                    allowed: true,
                    reason: None,
                    arguments_redacted: redacted_args,
                    ok: Some(true),
                    summary: Some(output.summary.clone()),
                });
                Ok(output)
            }
            Ok(Err(e)) => {
                let msg = self.redactor.redact(&e.to_string());
                self.audit.record(AuditEntry {
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    session_id: session_id.to_string(),
                    tool: call.name.clone(),
                    allowed: true,
                    reason: None,
                    arguments_redacted: redacted_args,
                    ok: Some(false),
                    summary: Some(msg.clone()),
                });
                Err(ToolError::Execution(msg))
            }
            Err(_) => {
                let msg = format!("tool {} timed out after {}s", call.name, spec.timeout_secs);
                self.audit.record(AuditEntry {
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    session_id: session_id.to_string(),
                    tool: call.name.clone(),
                    allowed: true,
                    reason: None,
                    arguments_redacted: redacted_args,
                    ok: Some(false),
                    summary: Some(msg.clone()),
                });
                Err(ToolError::Execution(msg))
            }
        }
    }
}

/// Built-in tool: HTTP GET, scope-checked through the registry policy.
pub struct HttpGetTool {
    client: reqwest::Client,
    dry_run: bool,
}

impl HttpGetTool {
    pub fn new(dry_run: bool) -> Self {
        Self {
            client: reqwest::Client::builder()
                .user_agent("deep-eye-rust/0.1")
                .build()
                .expect("http client"),
            dry_run,
        }
    }
}

#[async_trait]
impl Tool for HttpGetTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "http_get".into(),
            description:
                "Fetch an in-scope URL with HTTP GET and return status/headers/body preview.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Absolute http(s) URL within scope"}
                },
                "required": ["url"]
            }),
            timeout_secs: 30,
        }
    }

    async fn execute(&self, arguments: Value) -> Result<ToolOutput, ToolError> {
        let url = arguments
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::InvalidArgs {
                tool: "http_get".into(),
                reason: "url must be a string".into(),
            })?;
        if self.dry_run {
            return Ok(ToolOutput::success(
                format!("dry-run: would GET {url}"),
                json!({"url": url, "dry_run": true}),
            ));
        }
        let resp = self
            .client
            .get(url)
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| ToolError::Execution(format!("request failed: {e}")))?;
        let status = resp.status().as_u16();
        let headers: BTreeMap<String, String> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let body = resp.text().await.unwrap_or_default();
        let preview: String = body.chars().take(2048).collect();
        let mut findings = Vec::new();
        if status >= 500 {
            findings.push(deep_eye_core::memory::Finding {
                id: format!("http-{status}-{url}"),
                severity: "info".into(),
                kind: "http_error_status".into(),
                url: url.to_string(),
                parameter: None,
                evidence: format!("HTTP {status}"),
                created_at: Some(chrono::Utc::now()),
            });
        }
        let mut out = ToolOutput::success(
            format!("GET {url} -> {status} ({} bytes)", body.len()),
            json!({"url": url, "status": status, "headers": headers, "body_preview": preview}),
        );
        out.findings = findings;
        Ok(out)
    }
}

/// Built-in passive tool: report scope decision for a URL without sending traffic.
pub struct ScopeCheckTool {
    scope: ScopePolicy,
}

impl ScopeCheckTool {
    pub fn new(scope: ScopePolicy) -> Self {
        Self { scope }
    }
}

#[async_trait]
impl Tool for ScopeCheckTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "scope_check".into(),
            description: "Check whether a URL is allowed by the configured scope policy.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"]
            }),
            timeout_secs: 5,
        }
    }

    async fn execute(&self, arguments: Value) -> Result<ToolOutput, ToolError> {
        let url = arguments
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::InvalidArgs {
                tool: "scope_check".into(),
                reason: "url must be a string".into(),
            })?;
        match self.scope.check(url) {
            Ok(_) => Ok(ToolOutput::success(
                format!("{url} is in scope"),
                json!({"url": url, "allowed": true}),
            )),
            Err(reason) => Ok(ToolOutput::success(
                format!("{url} denied: {reason}"),
                json!({"url": url, "allowed": false, "reason": reason}),
            )),
        }
    }
}

/// Serializable summary of a tool for LLM prompts.
pub fn tool_specs_json(specs: &[ToolSpec]) -> String {
    serde_json::to_string_pretty(specs).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use deep_eye_core::scope::ScopeConfig;

    fn scope() -> ScopePolicy {
        ScopePolicy::from_config(&ScopeConfig {
            enabled: true,
            allowed_hosts: vec!["target.example".into()],
            allowed_ports: vec![443],
            ..Default::default()
        })
        .unwrap()
    }

    #[tokio::test]
    async fn scope_policy_denies_out_of_scope_and_audits() {
        let audit = Arc::new(AuditLog::new(None));
        let policy = Arc::new(ScopeToolPolicy::new(scope()));
        let mut reg = ToolRegistry::new(policy, audit.clone(), Default::default());
        reg.register(Arc::new(HttpGetTool::new(true)));
        let err = reg
            .call(
                "s1",
                ToolCall {
                    name: "http_get".into(),
                    arguments: json!({"url": "https://evil.example/"}),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Denied { .. }));
        let entries = audit.entries();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].allowed);
        assert!(entries[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("not in allowed_hosts"));
    }

    #[tokio::test]
    async fn allowed_dry_run_tool_succeeds_and_validates_args() {
        let audit = Arc::new(AuditLog::new(None));
        let policy = Arc::new(ScopeToolPolicy::new(scope()));
        let mut reg = ToolRegistry::new(policy, audit, Default::default());
        reg.register(Arc::new(HttpGetTool::new(true)));
        let out = reg
            .call(
                "s1",
                ToolCall {
                    name: "http_get".into(),
                    arguments: json!({"url": "https://target.example/api"}),
                },
            )
            .await
            .unwrap();
        assert!(out.ok);
        assert!(out.summary.contains("dry-run"));

        let bad = reg
            .call(
                "s1",
                ToolCall {
                    name: "http_get".into(),
                    arguments: json!({}),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(bad, ToolError::Denied { .. }));
    }

    #[tokio::test]
    async fn call_budget_and_allowlist_enforced() {
        let audit = Arc::new(AuditLog::new(None));
        let policy = Arc::new(AllowListPolicy::new(vec!["scope_check".into()], None));
        let mut reg = ToolRegistry::new(policy, audit, Default::default()).with_call_budget(2);
        reg.register(Arc::new(ScopeCheckTool::new(scope())));
        reg.register(Arc::new(HttpGetTool::new(true)));
        let deny = reg
            .call(
                "s",
                ToolCall {
                    name: "http_get".into(),
                    arguments: json!({"url": "https://target.example/"}),
                },
            )
            .await
            .unwrap_err();
        assert!(deny.to_string().contains("allowlist"));
        let ok = reg
            .call(
                "s",
                ToolCall {
                    name: "scope_check".into(),
                    arguments: json!({"url": "https://target.example/"}),
                },
            )
            .await
            .unwrap();
        assert!(ok.ok);
        let _ = reg
            .call(
                "s",
                ToolCall {
                    name: "scope_check".into(),
                    arguments: json!({"url": "https://target.example/"}),
                },
            )
            .await
            .unwrap();
        let over = reg
            .call(
                "s",
                ToolCall {
                    name: "scope_check".into(),
                    arguments: json!({"url": "https://target.example/"}),
                },
            )
            .await
            .unwrap_err();
        assert!(over.to_string().contains("max tool calls"));
    }

    #[tokio::test]
    async fn audit_file_is_written_as_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = Arc::new(AuditLog::new(Some(path.clone())));
        let mut reg = ToolRegistry::new(
            Arc::new(ScopeToolPolicy::new(scope())),
            audit,
            Default::default(),
        );
        reg.register(Arc::new(ScopeCheckTool::new(scope())));
        let _ = reg
            .call(
                "sess",
                ToolCall {
                    name: "scope_check".into(),
                    arguments: json!({"url": "https://target.example/"}),
                },
            )
            .await;
        let content = std::fs::read_to_string(path).unwrap();
        assert!(content.contains("\"tool\":\"scope_check\""));
        assert!(content.contains("\"session_id\":\"sess\""));
    }
}
