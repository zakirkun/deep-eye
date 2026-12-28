//! MCP support: JSON-RPC 2.0 framing, stdio client with lifecycle/timeout/permissions,
//! HTTP transport client, and a server trait for exposing Deep Eye tools later.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

pub const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error("transport error: {0}")]
    Transport(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("RPC error {code}: {message}")]
    Rpc {
        code: i64,
        message: String,
        data: Option<Value>,
    },
    #[error("timeout waiting for response (request id {0})")]
    Timeout(i64),
    #[error("tool denied by MCP permission policy: {0}")]
    Denied(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: i64,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default)]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, rename = "inputSchema")]
    pub input_schema: Value,
}

/// Validate skill-declared MCP requirements against the configured MCP servers/tools.
///
/// Returns `(satisfied, missing)`. Never panics: unknown servers/tools are
/// reported as missing so a skill is marked unavailable instead of failing load.
pub fn validate_skill_mcp_requirements(
    required: &[String],
    configured_servers: &[String],
    available_tools: &[McpToolInfo],
) -> (Vec<String>, Vec<String>) {
    let mut satisfied = Vec::new();
    let mut missing = Vec::new();
    for req in required {
        let req_lower = req.to_ascii_lowercase();
        let server_match = configured_servers
            .iter()
            .any(|s| s.eq_ignore_ascii_case(req) || s.to_ascii_lowercase().contains(&req_lower));
        let tool_match = available_tools
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(req));
        if server_match || tool_match {
            satisfied.push(req.clone());
        } else {
            missing.push(req.clone());
        }
    }
    (satisfied, missing)
}

/// Expose configured/available MCP tools as a compact catalog (names + descriptions).
pub fn available_tools_catalog(tools: &[McpToolInfo]) -> Vec<(String, String)> {
    tools
        .iter()
        .map(|t| (t.name.clone(), t.description.clone()))
        .collect()
}

/// Encode/decode newline-delimited JSON-RPC (MCP stdio framing).
pub fn encode_message<T: Serialize>(msg: &T) -> Result<String, McpError> {
    let s = serde_json::to_string(msg).map_err(|e| McpError::Protocol(e.to_string()))?;
    Ok(format!("{s}\n"))
}

pub fn decode_line(line: &str) -> Result<JsonRpcResponse, McpError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(McpError::Protocol("empty line".into()));
    }
    serde_json::from_str(trimmed).map_err(|e| McpError::Protocol(format!("invalid JSON-RPC: {e}")))
}

/// Permission policy for MCP tool calls. Deny by default: only tools listed
/// explicitly are allowed, and `"*"` must be listed to allow every tool.
#[derive(Debug, Clone, Default)]
pub struct McpPermissions {
    allowed_tools: Vec<String>,
}

impl McpPermissions {
    /// Explicit opt-in to every tool. Requires the literal `"*"` entry, not an empty list.
    pub fn allow_all() -> Self {
        Self {
            allowed_tools: vec!["*".to_string()],
        }
    }
    pub fn allowlist(tools: Vec<String>) -> Self {
        Self {
            allowed_tools: tools,
        }
    }
    /// Deny every tool (the default).
    pub fn deny_all() -> Self {
        Self::default()
    }
    pub fn check(&self, tool: &str) -> Result<(), McpError> {
        if self.allowed_tools.iter().any(|t| t == tool || t == "*") {
            Ok(())
        } else {
            Err(McpError::Denied(format!(
                "tool {tool} not in MCP allowlist"
            )))
        }
    }
}

#[async_trait]
pub trait McpClient: Send + Sync {
    async fn initialize(&mut self) -> Result<Value, McpError>;
    async fn list_tools(&mut self) -> Result<Vec<McpToolInfo>, McpError>;
    async fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, McpError>;
    async fn shutdown(&mut self) -> Result<(), McpError>;
}

/// Stdio MCP client for a subprocess server.
pub struct StdioMcpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicI64,
    timeout: Duration,
    permissions: McpPermissions,
    name: String,
    initialized: bool,
}

impl StdioMcpClient {
    pub async fn spawn(
        name: impl Into<String>,
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        timeout: Duration,
        permissions: McpPermissions,
    ) -> Result<Self, McpError> {
        // Least privilege: do not inherit the parent environment (secrets, tokens).
        // Only the explicitly configured map is visible to the server, so the
        // command needs an absolute path or an explicit PATH entry in `env`.
        let mut cmd = Command::new(command);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear()
            .kill_on_drop(true);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| McpError::Transport(format!("failed to spawn {command}: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| McpError::Transport("missing stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| McpError::Transport("missing stdout".into()))?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: AtomicI64::new(1),
            timeout,
            permissions,
            name: name.into(),
            initialized: false,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    async fn send_request(&mut self, method: &str, params: Value) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id,
            method: method.to_string(),
            params: Some(params),
        };
        let frame = encode_message(&req)?;
        self.stdin.write_all(frame.as_bytes()).await?;
        self.stdin.flush().await?;

        let fut = async {
            loop {
                let mut line = String::new();
                let n = self.stdout.read_line(&mut line).await?;
                if n == 0 {
                    return Err(McpError::Transport(format!(
                        "MCP server {} closed stdout",
                        self.name
                    )));
                }
                // Skip notifications / malformed lines without ids.
                let Ok(resp) = decode_line(&line) else {
                    continue;
                };
                if resp.id.as_ref().and_then(|v| v.as_i64()) != Some(id) {
                    continue;
                }
                if let Some(err) = resp.error {
                    return Err(McpError::Rpc {
                        code: err.code,
                        message: err.message,
                        data: err.data,
                    });
                }
                return Ok(resp.result.unwrap_or(Value::Null));
            }
        };
        match tokio::time::timeout(self.timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err(McpError::Timeout(id)),
        }
    }

    async fn send_notification(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), McpError> {
        let notif = JsonRpcNotification {
            jsonrpc: "2.0".into(),
            method: method.to_string(),
            params,
        };
        let frame = encode_message(&notif)?;
        self.stdin.write_all(frame.as_bytes()).await?;
        self.stdin.flush().await?;
        Ok(())
    }
}

#[async_trait]
impl McpClient for StdioMcpClient {
    async fn initialize(&mut self) -> Result<Value, McpError> {
        let result = self
            .send_request(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "deep-eye-cli", "version": env!("CARGO_PKG_VERSION")}
                }),
            )
            .await?;
        self.send_notification("notifications/initialized", None)
            .await?;
        self.initialized = true;
        Ok(result)
    }

    async fn list_tools(&mut self) -> Result<Vec<McpToolInfo>, McpError> {
        if !self.initialized {
            return Err(McpError::Protocol("initialize must be called first".into()));
        }
        let result = self.send_request("tools/list", json!({})).await?;
        let tools = result
            .get("tools")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        Ok(tools)
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, McpError> {
        if !self.initialized {
            return Err(McpError::Protocol("initialize must be called first".into()));
        }
        self.permissions.check(name)?;
        self.send_request("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    async fn shutdown(&mut self) -> Result<(), McpError> {
        let _ = self.send_request("shutdown", json!({})).await;
        let _ = self
            .send_notification("notifications/cancelled", None)
            .await;
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
        Ok(())
    }
}

/// Minimal HTTP (streamable JSON) MCP client.
pub struct HttpMcpClient {
    url: String,
    client: reqwest::Client,
    timeout: Duration,
    permissions: McpPermissions,
    next_id: AtomicI64,
    initialized: bool,
    bearer: Option<String>,
}

impl HttpMcpClient {
    pub fn new(
        url: impl Into<String>,
        timeout: Duration,
        permissions: McpPermissions,
        bearer: Option<String>,
    ) -> Result<Self, McpError> {
        let client = reqwest::Client::builder()
            .user_agent("deep-eye-rust/0.1")
            .build()
            .map_err(|e| McpError::Transport(format!("http client init: {e}")))?;
        Ok(Self {
            url: url.into(),
            client,
            timeout,
            permissions,
            next_id: AtomicI64::new(1),
            initialized: false,
            bearer,
        })
    }

    async fn post(&self, payload: &Value) -> Result<JsonRpcResponse, McpError> {
        let mut req = self
            .client
            .post(&self.url)
            .json(payload)
            .timeout(self.timeout);
        if let Some(token) = &self.bearer {
            req = req.bearer_auth(token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| McpError::Transport(format!("HTTP MCP request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(McpError::Transport(format!(
                "HTTP MCP server returned {}",
                resp.status()
            )));
        }
        let body = resp
            .text()
            .await
            .map_err(|e| McpError::Transport(e.to_string()))?;
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Err(McpError::Protocol("empty HTTP MCP response".into()));
        }
        decode_line(trimmed)
    }
}

#[async_trait]
impl McpClient for HttpMcpClient {
    async fn initialize(&mut self) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .post(&json!({
                "jsonrpc": "2.0", "id": id, "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "deep-eye-cli", "version": env!("CARGO_PKG_VERSION")}
                }
            }))
            .await?;
        if let Some(err) = resp.error {
            return Err(McpError::Rpc {
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }
        self.initialized = true;
        Ok(resp.result.unwrap_or(Value::Null))
    }

    async fn list_tools(&mut self) -> Result<Vec<McpToolInfo>, McpError> {
        if !self.initialized {
            return Err(McpError::Protocol("initialize must be called first".into()));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .post(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {}}))
            .await?;
        if let Some(err) = resp.error {
            return Err(McpError::Rpc {
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }
        let tools = resp
            .result
            .as_ref()
            .and_then(|r| r.get("tools"))
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        Ok(tools)
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, McpError> {
        if !self.initialized {
            return Err(McpError::Protocol("initialize must be called first".into()));
        }
        self.permissions.check(name)?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .post(&json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}
            }))
            .await?;
        if let Some(err) = resp.error {
            return Err(McpError::Rpc {
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    async fn shutdown(&mut self) -> Result<(), McpError> {
        self.initialized = false;
        Ok(())
    }
}

/// Trait for exposing Deep Eye capabilities as an MCP server later.
#[async_trait]
pub trait McpServer: Send + Sync {
    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError>;
    async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, McpError>;
    fn server_info(&self) -> Value {
        json!({"name": "deep-eye", "version": env!("CARGO_PKG_VERSION")})
    }
}

/// Handle one JSON-RPC request line against a server implementation (used for stdio server loops / tests).
pub async fn handle_server_request(
    server: &dyn McpServer,
    request: &JsonRpcRequest,
) -> JsonRpcResponse {
    let result = match request.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": server.server_info()
        })),
        "tools/list" => server
            .list_tools()
            .await
            .map(|tools| json!({"tools": tools})),
        "tools/call" => {
            let name = request
                .params
                .as_ref()
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = request
                .params
                .as_ref()
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            server.call_tool(name, args).await
        }
        "ping" => Ok(json!({})),
        other => Err(McpError::Rpc {
            code: -32601,
            message: format!("method not found: {other}"),
            data: None,
        }),
    };
    match result {
        Ok(value) => JsonRpcResponse {
            jsonrpc: "2.0".into(),
            id: Some(json!(request.id)),
            result: Some(value),
            error: None,
        },
        Err(McpError::Rpc {
            code,
            message,
            data,
        }) => JsonRpcResponse {
            jsonrpc: "2.0".into(),
            id: Some(json!(request.id)),
            result: None,
            error: Some(JsonRpcError {
                code,
                message,
                data,
            }),
        },
        Err(e) => JsonRpcResponse {
            jsonrpc: "2.0".into(),
            id: Some(json!(request.id)),
            result: None,
            error: Some(JsonRpcError {
                code: -32603,
                message: e.to_string(),
                data: None,
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framer_roundtrip() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: 7,
            method: "initialize".into(),
            params: Some(json!({"protocolVersion": PROTOCOL_VERSION})),
        };
        let line = encode_message(&req).unwrap();
        assert!(line.ends_with('\n'));
        let decoded: JsonRpcRequest = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(decoded.id, 7);
        assert_eq!(decoded.method, "initialize");
    }

    #[test]
    fn decode_rejects_bad_json() {
        assert!(matches!(
            decode_line("not json"),
            Err(McpError::Protocol(_))
        ));
        assert!(matches!(decode_line("   "), Err(McpError::Protocol(_))));
    }

    #[tokio::test]
    async fn stdio_lifecycle_tools_and_permissions() {
        // Tiny Python MCP-like server speaking newline JSON-RPC.
        let script = r#"
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "echo", "description": "echo", "inputSchema": {"type": "object"}}, {"name": "blocked", "description": "blocked", "inputSchema": {"type": "object"}}]}
    elif m == "tools/call":
        name = msg["params"]["name"]
        res = {"content": [{"type": "text", "text": "called " + name}]}
    elif m == "shutdown":
        res = {}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
        break
    else:
        res = {}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
"#;
        let mut client = StdioMcpClient::spawn(
            "mock",
            "python3",
            &["-c".to_string(), script.to_string()],
            &BTreeMap::new(),
            Duration::from_secs(5),
            McpPermissions::allowlist(vec!["echo".into()]),
        )
        .await
        .unwrap();
        let info = client.initialize().await.unwrap();
        assert_eq!(info["protocolVersion"], "2024-11-05");
        let tools = client.list_tools().await.unwrap();
        assert_eq!(tools.len(), 2);
        let out = client.call_tool("echo", json!({"x": 1})).await.unwrap();
        assert!(out.to_string().contains("called echo"));
        let denied = client.call_tool("blocked", json!({})).await.unwrap_err();
        assert!(matches!(denied, McpError::Denied(_)));
        client.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn stdio_timeout_and_process_exit() {
        let script = "import sys, time; time.sleep(30)\n";
        let mut client = StdioMcpClient::spawn(
            "slow",
            "python3",
            &["-c".to_string(), script.to_string()],
            &BTreeMap::new(),
            Duration::from_millis(200),
            McpPermissions::allow_all(),
        )
        .await
        .unwrap();
        let err = client.initialize().await.unwrap_err();
        assert!(matches!(err, McpError::Timeout(_)));
        let _ = client.shutdown().await;

        let mut dead = StdioMcpClient::spawn(
            "dead",
            "python3",
            &["-c".to_string(), "import sys; sys.exit(0)".to_string()],
            &BTreeMap::new(),
            Duration::from_secs(2),
            McpPermissions::allow_all(),
        )
        .await
        .unwrap();
        let err = dead.initialize().await.unwrap_err();
        assert!(matches!(err, McpError::Transport(_)));
    }

    #[test]
    fn permissions_deny_by_default_and_star_is_explicit() {
        assert!(McpPermissions::default().check("echo").is_err());
        assert!(McpPermissions::allowlist(vec![]).check("echo").is_err());
        assert!(McpPermissions::deny_all().check("echo").is_err());
        assert!(McpPermissions::allowlist(vec!["echo".into()])
            .check("echo")
            .is_ok());
        assert!(McpPermissions::allowlist(vec!["echo".into()])
            .check("blocked")
            .is_err());
        // "*" is a wildcard only when literally listed.
        assert!(McpPermissions::allowlist(vec!["*".into()])
            .check("anything")
            .is_ok());
        assert!(McpPermissions::allow_all().check("anything").is_ok());
    }

    #[tokio::test]
    async fn stdio_child_env_is_cleared_except_configured() {
        // Sentinel exists only in the parent; the child must not see it.
        std::env::set_var("DEEP_EYE_PARENT_ONLY_SENTINEL", "leak-me");
        let script = "import os, json; print(json.dumps(dict(os.environ)))
";
        let mut env = BTreeMap::new();
        env.insert("DEEP_EYE_EXPLICIT".to_string(), "ok".to_string());
        let mut client = StdioMcpClient::spawn(
            "env",
            "python3",
            &["-c".to_string(), script.to_string()],
            &env,
            Duration::from_secs(5),
            McpPermissions::deny_all(),
        )
        .await
        .unwrap();
        let mut line = String::new();
        use tokio::io::AsyncBufReadExt;
        client.stdout.read_line(&mut line).await.unwrap();
        let seen: std::collections::BTreeMap<String, String> = serde_json::from_str(&line).unwrap();
        assert_eq!(
            seen.get("DEEP_EYE_EXPLICIT").map(String::as_str),
            Some("ok")
        );
        assert!(
            !seen.contains_key("DEEP_EYE_PARENT_ONLY_SENTINEL"),
            "parent env leaked into child: {:?}",
            seen.keys().collect::<Vec<_>>()
        );
        std::env::remove_var("DEEP_EYE_PARENT_ONLY_SENTINEL");
        let _ = client.shutdown().await;
    }

    struct MockServer;

    #[async_trait]
    impl McpServer for MockServer {
        async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
            Ok(vec![McpToolInfo {
                name: "hello".into(),
                description: "hi".into(),
                input_schema: json!({"type": "object"}),
            }])
        }
        async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, McpError> {
            if name == "hello" {
                Ok(json!({"echo": arguments}))
            } else {
                Err(McpError::Denied(name.to_string()))
            }
        }
    }

    #[tokio::test]
    async fn server_handler_responds_to_initialize_list_and_errors() {
        let srv = MockServer;
        let init = handle_server_request(
            &srv,
            &JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: 1,
                method: "initialize".into(),
                params: None,
            },
        )
        .await;
        assert_eq!(init.result.unwrap()["protocolVersion"], PROTOCOL_VERSION);
        let list = handle_server_request(
            &srv,
            &JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: 2,
                method: "tools/list".into(),
                params: None,
            },
        )
        .await;
        assert_eq!(list.result.unwrap()["tools"][0]["name"], "hello");
        let unknown = handle_server_request(
            &srv,
            &JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: 3,
                method: "nope".into(),
                params: None,
            },
        )
        .await;
        assert_eq!(unknown.error.unwrap().code, -32601);
    }
    #[test]
    fn skill_mcp_requirements_validate_without_panic() {
        let tools = vec![McpToolInfo {
            name: "scope_check".into(),
            description: "check scope".into(),
            input_schema: serde_json::json!({"type": "object"}),
        }];
        let (ok, missing) = validate_skill_mcp_requirements(
            &["deep-eye-mcp".into(), "scope_check".into()],
            &["deep-eye-mcp".into()],
            &tools,
        );
        assert_eq!(
            ok,
            vec!["deep-eye-mcp".to_string(), "scope_check".to_string()]
        );
        assert!(missing.is_empty());
        let (_ok, missing) = validate_skill_mcp_requirements(
            &["unknown-mcp".into()],
            &["deep-eye-mcp".into()],
            &tools,
        );
        assert_eq!(missing, vec!["unknown-mcp".to_string()]);
        assert_eq!(available_tools_catalog(&tools).len(), 1);
    }
}
