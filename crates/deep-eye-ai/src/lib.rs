//! LLM providers: OpenAI-compatible HTTP client (Orvex default), retries, failover, redaction.
// ProviderError carries structured fields for diagnostics; boxing it would ripple across traits.
#![allow(clippy::result_large_err)]

use async_trait::async_trait;
use deep_eye_core::config::{AiProviderConfig, ProviderKind, ORVEX_API_KEY_ENV};
use deep_eye_core::redact::SecretRedactor;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".into(),
            content: content.into(),
        }
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: content.into(),
        }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".into(),
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatResponse {
    pub content: String,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<TokenUsage>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

impl TokenUsage {
    fn from_response(value: &Value) -> Option<Self> {
        let usage = value.get("usage")?;
        let prompt_tokens = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .and_then(Value::as_u64)?;
        let completion_tokens = usage
            .get("completion_tokens")
            .or_else(|| usage.get("output_tokens"))
            .and_then(Value::as_u64)?;
        let total_tokens = usage
            .get("total_tokens")
            .and_then(Value::as_u64)
            .or_else(|| prompt_tokens.checked_add(completion_tokens))?;
        Some(Self {
            prompt_tokens,
            completion_tokens,
            total_tokens,
        })
    }
}

/// Structured API error returned by a provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderError {
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub retryable: bool,
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] {} (status={:?}, code={:?}, request_id={:?}, retryable={})",
            self.provider, self.message, self.status, self.code, self.request_id, self.retryable
        )
    }
}

impl std::error::Error for ProviderError {}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    async fn complete(&self, request: ChatRequest) -> Result<ChatResponse, ProviderError>;
}

/// Raw transport abstraction so retry logic can be tested without a network.
#[async_trait]
pub trait ChatTransport: Send + Sync {
    async fn post_chat(
        &self,
        base_url: &str,
        api_key: &str,
        request: &ChatRequest,
        timeout: Duration,
    ) -> Result<ChatResponse, ProviderError>;
}

/// The only destination an Orvex API key may ever be sent to.
const ORVEX_CHAT_ENDPOINT: &str = "https://api.orvex.id/v1/chat/completions";

fn is_orvex_key(api_key: &str) -> bool {
    api_key.starts_with("ovx_") || api_key.starts_with("ovx-")
}

fn chat_url(base_url: &str) -> String {
    format!("{}/chat/completions", base_url.trim_end_matches('/'))
}

/// Fail closed: an Orvex key is bound to the exact canonical Orvex endpoint.
/// String equality (not prefix/parse) so userinfo, ports, query, fragments,
/// lookalike hosts and scheme downgrades are all rejected.
fn ensure_key_destination(url: &str, api_key: &str) -> Result<(), ProviderError> {
    if is_orvex_key(api_key.trim()) {
        check_orvex_destination(url)?;
    }
    Ok(())
}

fn check_orvex_destination(url: &str) -> Result<(), ProviderError> {
    if url != ORVEX_CHAT_ENDPOINT {
        return Err(ProviderError {
            provider: "http".into(),
            status: None,
            code: Some("key_destination_rejected".into()),
            error_type: Some("security".into()),
            message: "refusing to send Orvex API key to non-allowlisted URL".into(),
            request_id: None,
            retryable: false,
        });
    }
    Ok(())
}

/// OpenAI-compatible `/chat/completions` transport over reqwest (rustls).
pub struct HttpTransport {
    client: reqwest::Client,
}

impl HttpTransport {
    pub fn new() -> Result<Self, ProviderError> {
        let client = reqwest::Client::builder()
            .user_agent("deep-eye-rust/0.1")
            // No redirect following: a 3xx must not carry the bearer token elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ProviderError {
                provider: "http".into(),
                status: None,
                code: Some("client_init".into()),
                error_type: Some("transport".into()),
                message: format!("failed to build HTTP client: {e}"),
                request_id: None,
                retryable: false,
            })?;
        Ok(Self { client })
    }
}

#[async_trait]
impl ChatTransport for HttpTransport {
    async fn post_chat(
        &self,
        base_url: &str,
        api_key: &str,
        request: &ChatRequest,
        timeout: Duration,
    ) -> Result<ChatResponse, ProviderError> {
        let url = chat_url(base_url);
        // Reject before building/sending the request so the key never leaves the process.
        ensure_key_destination(&url, api_key)?;
        let body = serde_json::json!({
            "model": request.model,
            "messages": request.messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        });
        let resp = self
            .client
            .post(&url)
            .bearer_auth(api_key)
            .timeout(timeout)
            .json(&body)
            .send()
            .await
            .map_err(|e| ProviderError {
                provider: "http".into(),
                status: None,
                code: Some("network_error".into()),
                error_type: Some("transport".into()),
                message: format!("request failed: {e}"),
                request_id: None,
                retryable: e.is_timeout() || e.is_connect(),
            })?;

        let status = resp.status().as_u16();
        let header_req_id = resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let text = resp.text().await.map_err(|e| ProviderError {
            provider: "http".into(),
            status: Some(status),
            code: Some("body_read".into()),
            error_type: Some("transport".into()),
            message: format!("failed reading body: {e}"),
            request_id: header_req_id.clone(),
            retryable: true,
        })?;

        if !(200..300).contains(&status) {
            return Err(parse_error_body(status, &text, header_req_id));
        }

        let parsed: Value = serde_json::from_str(&text).map_err(|e| ProviderError {
            provider: "http".into(),
            status: Some(status),
            code: Some("invalid_json".into()),
            error_type: Some("response_parse".into()),
            message: format!("failed to parse response JSON: {e}"),
            request_id: header_req_id.clone(),
            retryable: false,
        })?;
        let content = parsed
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| ProviderError {
                provider: "http".into(),
                status: Some(status),
                code: Some("empty_response".into()),
                error_type: Some("response_parse".into()),
                message: "response contained no assistant content".into(),
                request_id: header_req_id.clone(),
                retryable: false,
            })?;
        Ok(ChatResponse {
            content,
            usage: TokenUsage::from_response(&parsed),
            request_id: header_req_id,
            model: parsed
                .get("model")
                .and_then(|v| v.as_str())
                .map(String::from),
        })
    }
}

fn parse_error_body(status: u16, body: &str, header_req_id: Option<String>) -> ProviderError {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let err = parsed.as_ref().and_then(|v| v.get("error"));
    let code = err
        .and_then(|e| e.get("code"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let error_type = err
        .and_then(|e| e.get("type"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let message = err
        .and_then(|e| e.get("message"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| format!("HTTP {status}"));
    let body_req_id = err
        .and_then(|e| e.get("request_id"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let retryable = status == 429 || status >= 500;
    ProviderError {
        provider: "http".into(),
        status: Some(status),
        code,
        error_type,
        message,
        request_id: body_req_id.or(header_req_id),
        retryable,
    }
}

/// Provider with retry/backoff and full secret redaction of error text.
pub struct RetryingProvider<T: ChatTransport> {
    name: String,
    base_url: String,
    api_key: String,
    model: String,
    temperature: f32,
    max_tokens: u32,
    timeout: Duration,
    max_retries: u32,
    backoff_base: Duration,
    transport: T,
    redactor: SecretRedactor,
}

impl RetryingProvider<HttpTransport> {
    pub fn from_config(
        name: &str,
        cfg: &AiProviderConfig,
        api_key: String,
    ) -> Result<Self, ProviderError> {
        if cfg.provider_type == ProviderKind::Orvex
            || cfg.api_key_env.as_deref() == Some(ORVEX_API_KEY_ENV)
            || name.eq_ignore_ascii_case("orvex")
        {
            check_orvex_destination(&chat_url(&cfg.base_url))?;
        }
        let transport = HttpTransport::new()?;
        Ok(Self::new(
            name,
            cfg,
            api_key,
            transport,
            Duration::from_millis(250),
        ))
    }
}

impl<T: ChatTransport> RetryingProvider<T> {
    pub fn new(
        name: &str,
        cfg: &AiProviderConfig,
        api_key: String,
        transport: T,
        backoff_base: Duration,
    ) -> Self {
        let mut redactor = SecretRedactor::new();
        redactor.register(&api_key);
        if let Some(k) = &cfg.api_key {
            redactor.register(k);
        }
        Self {
            name: name.to_string(),
            base_url: cfg.base_url.clone(),
            api_key,
            model: cfg.model.clone(),
            temperature: cfg.temperature,
            max_tokens: cfg.max_tokens,
            timeout: Duration::from_secs(cfg.timeout_secs),
            max_retries: cfg.max_retries,
            backoff_base,
            transport,
            redactor,
        }
    }

    pub fn redactor(&self) -> &SecretRedactor {
        &self.redactor
    }
}

#[async_trait]
impl<T: ChatTransport> LlmProvider for RetryingProvider<T> {
    fn name(&self) -> &str {
        &self.name
    }

    async fn complete(&self, request: ChatRequest) -> Result<ChatResponse, ProviderError> {
        let mut last_err: Option<ProviderError> = None;
        let attempts = self.max_retries.saturating_add(1);
        for attempt in 0..attempts {
            let mut req = request.clone();
            if req.model.trim().is_empty() {
                req.model = self.model.clone();
            }
            if req.temperature.is_none() {
                req.temperature = Some(self.temperature);
            }
            if req.max_tokens.is_none() {
                req.max_tokens = Some(self.max_tokens);
            }
            // Never send secrets to the provider: redact every message before transport.
            for message in &mut req.messages {
                message.content = self.redactor.redact(&message.content);
            }
            match self
                .transport
                .post_chat(&self.base_url, &self.api_key, &req, self.timeout)
                .await
            {
                Ok(mut resp) => {
                    resp.content = self.redactor.redact(&resp.content);
                    return Ok(resp);
                }
                Err(mut err) => {
                    err.provider = self.name.clone();
                    err.message = self.redactor.redact(&err.message);
                    let retry = err.retryable && attempt + 1 < attempts;
                    last_err = Some(err);
                    if !retry {
                        break;
                    }
                    let factor = 1u32 << attempt.min(5);
                    tokio::time::sleep(self.backoff_base * factor).await;
                }
            }
        }
        Err(last_err.unwrap_or(ProviderError {
            provider: self.name.clone(),
            status: None,
            code: Some("unknown".into()),
            error_type: None,
            message: "provider call failed without error detail".into(),
            request_id: None,
            retryable: false,
        }))
    }
}

/// Primary provider plus ordered failover providers.
pub struct ProviderRouter {
    providers: Vec<Box<dyn LlmProvider>>,
    redactor: SecretRedactor,
}

impl ProviderRouter {
    pub fn new(providers: Vec<Box<dyn LlmProvider>>, redactor: SecretRedactor) -> Self {
        Self {
            providers,
            redactor,
        }
    }

    pub fn provider_names(&self) -> Vec<String> {
        self.providers
            .iter()
            .map(|p| p.name().to_string())
            .collect()
    }

    pub fn redactor(&self) -> &SecretRedactor {
        &self.redactor
    }

    /// Try providers in order; returns first success or aggregated error with all provider names.
    pub async fn complete(&self, request: ChatRequest) -> Result<ChatResponse, ProviderError> {
        if self.providers.is_empty() {
            return Err(ProviderError {
                provider: "router".into(),
                status: None,
                code: Some("no_provider".into()),
                error_type: Some("configuration".into()),
                message: "no enabled AI provider is configured".into(),
                request_id: None,
                retryable: false,
            });
        }
        let mut errors = Vec::new();
        for provider in &self.providers {
            match provider.complete(request.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    tracing::warn!(provider = %e.provider, code = ?e.code, "provider failed");
                    errors.push(e);
                }
            }
        }
        let last = errors.pop().unwrap();
        Err(ProviderError {
            provider: "router".into(),
            status: last.status,
            code: Some("all_providers_failed".into()),
            error_type: Some("failover".into()),
            message: format!(
                "all AI providers failed: {}",
                self.redactor.redact(&last.message)
            ),
            request_id: last.request_id,
            retryable: false,
        })
    }
}

#[async_trait]
impl LlmProvider for ProviderRouter {
    fn name(&self) -> &str {
        "router"
    }
    async fn complete(&self, request: ChatRequest) -> Result<ChatResponse, ProviderError> {
        ProviderRouter::complete(self, request).await
    }
}

/// Build a router from AppConfig in deterministic order (primary first, then failover names, then remaining enabled).
pub fn build_router(
    config: &deep_eye_core::AppConfig,
    env: &impl Fn(&str) -> Option<String>,
) -> Result<ProviderRouter, ProviderError> {
    let redactor = config.redactor(env);
    let mut ordered_names: Vec<String> = Vec::new();
    let primary = config.enabled_provider().map(|(n, _)| n.to_string());
    if let Some(p) = primary {
        ordered_names.push(p.clone());
        if let Some(cfg) = config.ai_providers.get(&p) {
            for f in &cfg.failover {
                if config
                    .ai_providers
                    .get(f)
                    .map(|fp| fp.enabled)
                    .unwrap_or(false)
                    && !ordered_names.contains(f)
                {
                    ordered_names.push(f.clone());
                }
            }
        }
    }
    for (name, p) in &config.ai_providers {
        if p.enabled && !ordered_names.contains(name) {
            ordered_names.push(name.clone());
        }
    }
    let mut providers: Vec<Box<dyn LlmProvider>> = Vec::new();
    for name in ordered_names {
        let Some(cfg) = config.ai_providers.get(&name) else {
            continue;
        };
        if cfg.provider_type == ProviderKind::Ollama {
            // Ollama exposes an OpenAI-compatible endpoint at /v1; cover via normalizer.
            let mut c = cfg.clone();
            if !c.base_url.ends_with("/v1") {
                c.base_url = format!("{}/v1", c.base_url.trim_end_matches('/'));
            }
            let key = c
                .resolve_api_key(env)
                .unwrap_or_else(|| "ollama".to_string());
            providers.push(Box::new(
                RetryingProvider::from_config(&name, &c, key).map_err(|e| ProviderError {
                    provider: name.clone(),
                    ..e
                })?,
            ));
            continue;
        }
        let key = cfg
            .resolve_api_key(env)
            .or_else(|| {
                if cfg.provider_type == ProviderKind::Ollama {
                    Some("ollama".to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| ProviderError {
                provider: name.clone(),
                status: None,
                code: Some("missing_api_key".into()),
                error_type: Some("configuration".into()),
                message: format!(
                    "missing API key for provider {name}; set {}",
                    cfg.api_key_env.as_deref().unwrap_or(ORVEX_API_KEY_ENV)
                ),
                request_id: None,
                retryable: false,
            })?;
        let provider =
            RetryingProvider::from_config(&name, cfg, key).map_err(|e| ProviderError {
                provider: name.clone(),
                ..e
            })?;
        providers.push(Box::new(provider));
    }
    Ok(ProviderRouter::new(providers, redactor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct MockTransport {
        calls: Arc<AtomicUsize>,
        fail_times: usize,
        retryable: bool,
        response_text: String,
        seen: Option<Arc<std::sync::Mutex<Vec<ChatRequest>>>>,
    }

    #[async_trait]
    impl ChatTransport for MockTransport {
        async fn post_chat(
            &self,
            _base_url: &str,
            _api_key: &str,
            request: &ChatRequest,
            _timeout: Duration,
        ) -> Result<ChatResponse, ProviderError> {
            if let Some(seen) = &self.seen {
                seen.lock().unwrap().push(request.clone());
            }
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_times {
                return Err(ProviderError {
                    provider: "mock".into(),
                    status: Some(500),
                    code: Some("server_error".into()),
                    error_type: Some("server".into()),
                    message: "temporary failure with secret leak sk-abcdef1234567890".into(),
                    request_id: None,
                    retryable: self.retryable,
                });
            }
            Ok(ChatResponse {
                content: self.response_text.clone(),
                usage: None,
                request_id: Some("req_123".into()),
                model: Some("mock".into()),
            })
        }
    }

    fn cfg(max_retries: u32) -> AiProviderConfig {
        AiProviderConfig {
            max_retries,
            ..Default::default()
        }
    }

    #[test]
    fn token_usage_distinguishes_missing_from_zero() {
        let value = serde_json::json!({"usage": {"prompt_tokens": 15, "completion_tokens": 4}});
        assert_eq!(TokenUsage::from_response(&value).unwrap().total_tokens, 19);
        assert_eq!(TokenUsage::from_response(&serde_json::json!({})), None);
        assert_eq!(
            TokenUsage::from_response(&serde_json::json!({"usage": {"prompt_tokens": 1}})),
            None
        );
    }

    #[tokio::test]
    async fn retries_retryable_errors_then_succeeds() {
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = MockTransport {
            calls: calls.clone(),
            fail_times: 2,
            retryable: true,
            response_text: "ok".into(),
            seen: None,
        };
        let provider = RetryingProvider::new(
            "orvex",
            &cfg(2),
            "ovx_live_secretkey12345".into(),
            transport,
            Duration::from_millis(1),
        );
        let resp = provider
            .complete(ChatRequest {
                model: String::new(),
                messages: vec![ChatMessage::user("hi")],
                temperature: None,
                max_tokens: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.content, "ok");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn does_not_retry_non_retryable_and_redacts() {
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = MockTransport {
            calls: calls.clone(),
            fail_times: 5,
            retryable: false,
            response_text: "never".into(),
            seen: None,
        };
        let provider = RetryingProvider::new(
            "orvex",
            &cfg(3),
            "ovx_live_secretkey12345".into(),
            transport,
            Duration::from_millis(1),
        );
        let err = provider
            .complete(ChatRequest {
                model: "m".into(),
                messages: vec![],
                temperature: None,
                max_tokens: None,
            })
            .await
            .unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!err.message.contains("sk-abcdef1234567890"));
        assert!(err.message.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn router_fails_over_to_second_provider() {
        let first = RetryingProvider::new(
            "primary",
            &cfg(0),
            "k1".into(),
            MockTransport {
                calls: Arc::new(AtomicUsize::new(0)),
                fail_times: 1,
                retryable: false,
                response_text: "never".into(),
                seen: None,
            },
            Duration::from_millis(1),
        );
        let second = RetryingProvider::new(
            "backup",
            &cfg(0),
            "k2".into(),
            MockTransport {
                calls: Arc::new(AtomicUsize::new(0)),
                fail_times: 0,
                retryable: false,
                response_text: "from backup".into(),
                seen: None,
            },
            Duration::from_millis(1),
        );
        let router = ProviderRouter::new(
            vec![Box::new(first), Box::new(second)],
            SecretRedactor::new(),
        );
        let resp = router
            .complete(ChatRequest {
                model: "m".into(),
                messages: vec![],
                temperature: None,
                max_tokens: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.content, "from backup");
    }

    #[tokio::test]
    async fn request_messages_are_redacted_before_transport() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: Arc::new(AtomicUsize::new(0)),
            fail_times: 0,
            retryable: false,
            response_text: "ok".into(),
            seen: Some(seen.clone()),
        };
        let provider = RetryingProvider::new(
            "orvex",
            &cfg(0),
            "ovx_live_secretkey12345".into(),
            transport,
            Duration::from_millis(1),
        );
        provider
            .complete(ChatRequest {
                model: "m".into(),
                messages: vec![
                    ChatMessage::system("sys"),
                    ChatMessage::user("token=ovx_live_secretkey12345 and sk-abcdef1234567890"),
                ],
                temperature: None,
                max_tokens: None,
            })
            .await
            .unwrap();
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let sent = requests[0].messages[1].content.clone();
        assert!(!sent.contains("ovx_live_secretkey12345"), "sent: {sent}");
        assert!(!sent.contains("sk-abcdef1234567890"), "sent: {sent}");
        assert!(sent.contains("[REDACTED]"));
    }

    #[test]
    fn parse_error_uses_orvex_shape() {
        let body = r#"{"error":{"code":"unsupported_capability","type":"invalid_request_error","message":"bad","request_id":"req_abc"}}"#;
        let e = parse_error_body(400, body, Some("hdr".into()));
        assert_eq!(e.code.as_deref(), Some("unsupported_capability"));
        assert_eq!(e.request_id.as_deref(), Some("req_abc"));
        assert!(!e.retryable);
    }

    #[test]
    fn orvex_key_allowed_only_for_exact_canonical_endpoint() {
        // Allowlist is exact-match on one literal; no network.
        assert_eq!(chat_url("https://api.orvex.id/v1"), ORVEX_CHAT_ENDPOINT);
        assert_eq!(chat_url("https://api.orvex.id/v1/"), ORVEX_CHAT_ENDPOINT);
        for key in ["ovx_live_secretkey12345", "ovx-abc123"] {
            assert!(
                ensure_key_destination(ORVEX_CHAT_ENDPOINT, key).is_ok(),
                "key={key}"
            );
        }
    }

    #[test]
    fn orvex_key_rejected_for_malicious_urls() {
        let attacks = [
            "http://api.orvex.id/v1/chat/completions",      // downgrade
            "https://api.orvex.id/v1/chat/completions/",    // trailing slash
            "https://api.orvex.id/v1/chat/completions?x=1", // query
            "https://api.orvex.id/v1/chat/completions#frag", // fragment
            "https://api.orvex.id.evil.com/v1/chat/completions", // lookalike host
            "https://evil.com/https://api.orvex.id/v1/chat/completions", // embed
            "https://user:pw@api.orvex.id/v1/chat/completions", // userinfo
            "https://api.orvex.id:8443/v1/chat/completions", // wrong port
            "https://API.ORVEX.ID/v1/chat/completions",     // case variance
            "https://api.orvex.id/v1/chat/completions/../evil", // traversal
            "http://localhost:11434/v1/chat/completions",   // local
            "https://evil.com/v1/chat/completions",         // arbitrary
        ];
        for url in attacks {
            let err = ensure_key_destination(url, "ovx_live_secretkey12345")
                .expect_err(&format!("must reject {url}"));
            assert_eq!(err.code.as_deref(), Some("key_destination_rejected"));
            assert!(!err.retryable, "must not be retried: {url}");
            assert!(
                !err.message.contains("ovx_live_secretkey12345"),
                "error must not leak key: {}",
                err.message
            );
        }
    }

    #[test]
    fn non_orvex_keys_are_not_destination_gated() {
        // Other providers (OpenAI/Ollama/etc.) keep working on custom base URLs.
        for url in [
            "https://api.openai.com/v1/chat/completions",
            "http://localhost:11434/v1/chat/completions",
        ] {
            assert!(ensure_key_destination(url, "sk-abc").is_ok());
            assert!(ensure_key_destination(url, "ollama").is_ok());
        }
        // Near-miss prefixes are not Orvex keys, so they are not gated.
        let anywhere = "https://x.dev/v1/chat/completions";
        assert!(ensure_key_destination(anywhere, "ovx").is_ok());
        assert!(ensure_key_destination(anywhere, "xvx_live").is_ok());
    }

    #[test]
    fn http_transport_builds_with_redirects_disabled() {
        // Constructs the real client locally; no socket is opened.
        assert!(HttpTransport::new().is_ok());
    }

    #[tokio::test]
    async fn real_transport_blocks_orvex_key_before_any_send() {
        let transport = HttpTransport::new().unwrap();
        let err = transport
            .post_chat(
                "https://evil.example/v1", // would be a network call if not rejected first
                "ovx_live_secretkey12345",
                &ChatRequest {
                    model: "m".into(),
                    messages: vec![ChatMessage::user("hi")],
                    temperature: None,
                    max_tokens: None,
                },
                Duration::from_millis(50),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("key_destination_rejected"));
        assert!(!err.retryable);
    }
}
