//! Tool registry with typed schemas, policy/scope enforcement, and audit logging.

pub mod container;
pub mod schema;
pub mod search;
pub mod tech_detect;

pub use search::SearxngSearchTool;
pub use tech_detect::TechDetectTool;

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
    /// Runtime marker: `host` for in-process tools, `docker-kali` for
    /// container-backed external tools. External tools never run on the host.
    #[serde(default = "default_runtime")]
    pub runtime: String,
    /// True when the tool must be executed through the Docker Kali runtime.
    #[serde(default)]
    pub container_backed: bool,
}

pub fn default_runtime() -> String {
    "host".to_string()
}

impl ToolSpec {
    pub fn host(mut self) -> Self {
        self.runtime = "host".into();
        self.container_backed = false;
        self
    }

    pub fn container(mut self) -> Self {
        self.runtime = crate::container::CONTAINER_RUNTIME.into();
        self.container_backed = true;
        self
    }
}

// Host-side built-in tools are registered statically so skills can reference them.
deep_eye_core::register_module!(
    "scope_check",
    deep_eye_core::ModuleKind::Tool,
    "Check URL against scope policy",
    deep_eye_core::ModuleCapability::OFFLINE,
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "http_get",
    deep_eye_core::ModuleKind::Tool,
    "Scope-checked HTTP GET",
    deep_eye_core::ModuleCapability::NEEDS_NETWORK
        .union(deep_eye_core::ModuleCapability::READS_UNTRUSTED_INPUT),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "searxng_search",
    deep_eye_core::ModuleKind::Tool,
    "SearXNG JSON API search",
    deep_eye_core::ModuleCapability::NEEDS_NETWORK
        .union(deep_eye_core::ModuleCapability::READS_UNTRUSTED_INPUT),
    "deep-eye-tools"
);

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

/// Enforces ScopePolicy on every URL-like string in the tool arguments
/// (URL-bearing keys at any depth, array elements, URLs embedded in strings).
/// Fail closed: a URL-bearing value that is not a valid http(s) URL is rejected.
pub struct ScopeToolPolicy {
    scope: ScopePolicy,
}

impl ScopeToolPolicy {
    pub fn new(scope: ScopePolicy) -> Self {
        Self { scope }
    }

    pub fn scope(&self) -> &ScopePolicy {
        &self.scope
    }
}

impl ToolPolicy for ScopeToolPolicy {
    fn check(&self, call: &ToolCall) -> Result<(), String> {
        check_scope(&self.scope, &call.arguments)
    }
}

/// Scope-check every URL-like argument. Only http/https is accepted for URL-like
/// values; malformed URLs are rejected rather than ignored.
pub fn check_scope(scope: &ScopePolicy, arguments: &Value) -> Result<(), String> {
    for url in schema::extract_urls(arguments) {
        let parsed = reqwest::Url::parse(&url).map_err(|e| format!("invalid URL {url}: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "unsupported scheme for {url}: only http/https allowed"
            ));
        }
        scope
            .check(&url)
            .map_err(|reason| format!("scope policy rejected {url}: {reason}"))?;
    }
    Ok(())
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

    /// Validate arguments against the tool's declared JSON-Schema subset.
    fn validate_args(spec: &ToolSpec, args: &Value) -> Result<(), ToolError> {
        schema::validate(&spec.input_schema, args).map_err(|reason| ToolError::InvalidArgs {
            tool: spec.name.clone(),
            reason,
        })
    }

    pub async fn call(&self, session_id: &str, call: ToolCall) -> Result<ToolOutput, ToolError> {
        let redacted_args = self.redactor.redact(&call.arguments.to_string());
        let deny = |reason: String| {
            self.audit.record(AuditEntry {
                timestamp: deep_eye_core::timeutil::Timestamp::now().to_rfc3339(),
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
                    timestamp: deep_eye_core::timeutil::Timestamp::now().to_rfc3339(),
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
                    timestamp: deep_eye_core::timeutil::Timestamp::now().to_rfc3339(),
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
                    timestamp: deep_eye_core::timeutil::Timestamp::now().to_rfc3339(),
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

/// Built-in tool: HTTP GET with execution-boundary scope enforcement.
///
/// Redirects are never followed automatically: each `Location` hop is parsed,
/// scope-checked, and only then requested, capped at [`MAX_REDIRECT_HOPS`].
pub struct HttpGetTool {
    client: reqwest::Client,
    scope: Option<ScopePolicy>,
    dry_run: bool,
}

/// Maximum redirect hops followed, each re-validated against scope.
pub const MAX_REDIRECT_HOPS: usize = 5;

impl HttpGetTool {
    /// Dry-run-only constructor with no scope (never sends traffic).
    pub fn new(dry_run: bool) -> Self {
        Self::with_scope(None, dry_run)
    }

    /// Scope-enforcing constructor: every hop URL is checked before connecting.
    pub fn scoped(scope: ScopePolicy) -> Self {
        Self::with_scope(Some(scope), false)
    }

    pub fn with_scope(scope: Option<ScopePolicy>, dry_run: bool) -> Self {
        Self {
            client: Self::client_builder().build().expect("http client"),
            scope,
            dry_run,
        }
    }

    /// Route requests through an explicit HTTP(S) proxy (e.g. Caido).
    /// Empty/whitespace disables proxying; invalid or unsupported URLs error.
    pub fn with_proxy(mut self, proxy: Option<&str>) -> Result<Self, String> {
        let Some(proxy) = proxy.map(str::trim).filter(|p| !p.is_empty()) else {
            return Ok(self);
        };
        let parsed =
            reqwest::Url::parse(proxy).map_err(|e| format!("invalid proxy URL {proxy:?}: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "unsupported proxy scheme '{}' (use http:// or https://)",
                parsed.scheme()
            ));
        }
        let proxy = reqwest::Proxy::all(parsed).map_err(|e| e.to_string())?;
        self.client = Self::client_builder()
            .proxy(proxy)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(self)
    }

    fn client_builder() -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .user_agent("deep-eye-rust/0.1")
            .redirect(reqwest::redirect::Policy::none())
    }

    /// Check one hop URL against scope. Without a scope, only dry-run is safe.
    fn guard(&self, url: &str) -> Result<(), ToolError> {
        match &self.scope {
            Some(scope) => check_scope(scope, &json!({ "url": url }))
                .map_err(|reason| ToolError::Denied { reason }),
            None if self.dry_run => Ok(()),
            None => Err(ToolError::Denied {
                reason: "http_get: no scope policy configured".into(),
            }),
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
            runtime: "host".into(),
            container_backed: false,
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
        self.guard(url)?;
        if self.dry_run {
            return Ok(ToolOutput::success(
                format!("dry-run: would GET {url}"),
                json!({"url": url, "dry_run": true}),
            ));
        }
        let mut current = url.to_string();
        let mut hops = 0usize;
        let (status, headers, body, final_url) = loop {
            let resp = self
                .client
                .get(&current)
                .timeout(std::time::Duration::from_secs(20))
                .send()
                .await
                .map_err(|e| ToolError::Execution(format!("request failed: {e}")))?;
            let status = resp.status();
            if status.is_redirection() {
                let Some(location) = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    break (status.as_u16(), BTreeMap::new(), String::new(), current);
                };
                // Resolve relative Location against the current hop, then re-check scope.
                let base = reqwest::Url::parse(&current)
                    .map_err(|e| ToolError::Execution(format!("bad URL {current}: {e}")))?;
                let next = base
                    .join(location)
                    .map_err(|e| ToolError::Denied {
                        reason: format!("invalid redirect target {location:?}: {e}"),
                    })?
                    .to_string();
                hops += 1;
                if hops > MAX_REDIRECT_HOPS {
                    return Err(ToolError::Denied {
                        reason: format!("too many redirects (>{MAX_REDIRECT_HOPS})"),
                    });
                }
                self.guard(&next)?;
                current = next;
                continue;
            }
            let headers: BTreeMap<String, String> = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
                .collect();
            let code = status.as_u16();
            let body = resp.text().await.unwrap_or_default();
            break (code, headers, body, current);
        };
        let preview: String = body.chars().take(2048).collect();
        let mut findings = Vec::new();
        if status >= 500 {
            findings.push(deep_eye_core::memory::Finding {
                id: format!("http-{status}-{final_url}"),
                severity: "info".into(),
                kind: "http_error_status".into(),
                url: final_url.clone(),
                parameter: None,
                evidence: format!("HTTP {status}"),
                created_at: Some(deep_eye_core::timeutil::Timestamp::now()),
            });
        }
        let mut out = ToolOutput::success(
            format!("GET {final_url} -> {status} ({} bytes)", body.len()),
            json!({"url": final_url, "status": status, "headers": headers, "body_preview": preview}),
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
            runtime: "host".into(),
            container_backed: false,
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

    fn local_scope() -> ScopePolicy {
        ScopePolicy::from_config(&ScopeConfig {
            enabled: true,
            allowed_hosts: vec!["127.0.0.1".into()],
            allow_private_networks: true,
            ..Default::default()
        })
        .unwrap()
    }

    /// Serve one redirect per connection, counting requests.
    async fn redirect_server(location: &'static str) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                // Redirect once, then serve a final 200.
                let resp = if n == 0 {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (port, hits)
    }

    #[tokio::test]
    async fn redirect_to_metadata_endpoint_is_denied_and_not_followed() {
        use std::sync::atomic::Ordering;
        let (port, hits) = redirect_server("http://169.254.169.254/latest/meta-data/").await;
        let tool = HttpGetTool::scoped(local_scope());
        let err = tool
            .execute(json!({"url": format!("http://127.0.0.1:{port}/")}))
            .await
            .unwrap_err();
        match err {
            ToolError::Denied { reason } => assert!(reason.contains("169.254.169.254"), "{reason}"),
            other => panic!("expected denial, got {other:?}"),
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "redirect must not be followed"
        );
    }

    #[tokio::test]
    async fn redirect_within_scope_is_followed() {
        let (port, hits) = redirect_server("/final").await;
        let tool = HttpGetTool::scoped(local_scope());
        let out = tool
            .execute(json!({"url": format!("http://127.0.0.1:{port}/")}))
            .await
            .unwrap();
        assert!(out.ok);
        assert_eq!(out.data["status"], 200);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn http_get_without_scope_denies_non_dry_run() {
        let tool = HttpGetTool::with_scope(None, false);
        let err = tool
            .execute(json!({"url": "https://target.example/"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Denied { .. }));
    }

    #[tokio::test]
    async fn http_get_routes_through_configured_proxy() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let saw_absolute_uri = Arc::new(AtomicBool::new(false));
        let flag = saw_absolute_uri.clone();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            if req.starts_with("GET http://127.0.0.1:9/") {
                flag.store(true, Ordering::SeqCst);
            }
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied",
                )
                .await;
            let _ = sock.shutdown().await;
        });

        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let tool = HttpGetTool::scoped(local_scope())
            .with_proxy(Some(&proxy))
            .unwrap();
        let out = tool
            .execute(json!({"url": "http://127.0.0.1:9/"}))
            .await
            .unwrap();
        assert_eq!(out.data["status"], 200);
        assert!(
            saw_absolute_uri.load(Ordering::SeqCst),
            "request did not go through the configured proxy"
        );
        assert!(
            HttpGetTool::with_scope(None, true)
                .with_proxy(Some("ftp://127.0.0.1:21"))
                .is_err(),
            "unsupported proxy scheme must fail, not be ignored"
        );
    }

    #[test]
    fn scope_checks_urls_in_any_key_array_or_embedded() {
        let scope = scope();
        // Nested / non-"url" keys are still checked.
        let err = check_scope(&scope, &json!({"href": "https://evil.example/"})).unwrap_err();
        assert!(err.contains("not in allowed_hosts"), "{err}");
        let err = check_scope(
            &scope,
            &json!({"items": [{"endpoint": "https://evil.example/x"}]}),
        )
        .unwrap_err();
        assert!(err.contains("evil.example"));
        let err =
            check_scope(&scope, &json!({"payload": "next=https://evil.example/cb"})).unwrap_err();
        assert!(err.contains("evil.example"));
        // Malformed URL-bearing value fails closed.
        assert!(check_scope(&scope, &json!({"url": "not a url"})).is_err());
        // Non-http(s) scheme rejected even if host would pass.
        assert!(check_scope(&scope, &json!({"url": "ftp://target.example/"})).is_err());
        // In-scope passes.
        check_scope(&scope, &json!({"url": "https://target.example/api"})).unwrap();
    }

    #[test]
    fn registry_rejects_extra_fields_and_wrong_types() {
        let spec = ToolSpec {
            name: "t".into(),
            description: String::new(),
            input_schema: json!({
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
                "additionalProperties": false
            }),
            timeout_secs: 1,
            runtime: "host".into(),
            container_backed: false,
        };
        assert!(ToolRegistry::validate_args(&spec, &json!({"url": "x", "extra": 1})).is_err());
        assert!(ToolRegistry::validate_args(&spec, &json!({"url": 5})).is_err());
        assert!(ToolRegistry::validate_args(&spec, &json!({})).is_err());
        assert!(ToolRegistry::validate_args(&spec, &json!({"url": "x"})).is_ok());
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
