//! Configuration schema, validation, env expansion, and onboarding result types.

use crate::redact::SecretRedactor;
use crate::scope::ScopeConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

pub const DEFAULT_ORVEX_BASE_URL: &str = "https://api.orvex.id/v1";
pub const ORVEX_API_KEY_ENV: &str = "ORVEX_API_KEY";
pub const DEFAULT_ORVEX_MODEL: &str = "orvexa/smart-chat";

pub fn default_orvex_model() -> String {
    DEFAULT_ORVEX_MODEL.to_string()
}

pub fn default_orvex_base_url() -> String {
    DEFAULT_ORVEX_BASE_URL.to_string()
}
pub fn default_timeout_secs() -> u64 {
    60
}
pub fn default_max_tokens() -> u32 {
    2000
}
pub fn default_temperature() -> f32 {
    0.2
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML parse error: {0}")]
    Yaml(#[from] crate::yaml::YamlError),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    #[default]
    Orvex,
    Openai,
    Ollama,
    /// Any OpenAI-compatible endpoint with custom base_url.
    OpenaiCompatible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_orvex_base_url")]
    pub base_url: String,
    /// Literal key. Prefer env_var or api_key_env; literal values are rejected on disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Name of the environment variable holding the key (default ORVEX_API_KEY).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default = "default_orvex_model")]
    pub model: String,
    #[serde(default = "default_temperature")]
    pub temperature: f32,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    #[serde(default = "default_timeout_secs", alias = "timeout")]
    pub timeout_secs: u64,
    /// Maximum retry attempts after the first try (exponential backoff).
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default)]
    pub provider_type: ProviderKind,
    /// Optional ordered failover provider names (keys of ai_providers).
    #[serde(default)]
    pub failover: Vec<String>,
}

fn default_max_retries() -> u32 {
    2
}

impl Default for AiProviderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            base_url: default_orvex_base_url(),
            api_key: None,
            api_key_env: Some(ORVEX_API_KEY_ENV.to_string()),
            model: default_orvex_model(),
            temperature: default_temperature(),
            max_tokens: default_max_tokens(),
            timeout_secs: default_timeout_secs(),
            max_retries: default_max_retries(),
            provider_type: ProviderKind::Orvex,
            failover: Vec::new(),
        }
    }
}

impl AiProviderConfig {
    /// Resolve API key from the configured env var, never logging the value.
    pub fn resolve_api_key(&self, env: &impl Fn(&str) -> Option<String>) -> Option<String> {
        let env_var = self
            .api_key_env
            .as_deref()
            .or_else(|| (self.provider_type == ProviderKind::Orvex).then_some(ORVEX_API_KEY_ENV));
        if let Some(var) = env_var {
            if let Some(v) = env(var) {
                if !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
        match &self.api_key {
            Some(v) if !v.trim().is_empty() && !is_placeholder(v) => Some(v.trim().to_string()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig {
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default = "default_threads")]
    pub default_threads: u16,
    #[serde(default = "default_depth")]
    pub default_depth: u8,
    #[serde(default = "default_timeout_secs", alias = "timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub max_urls: u32,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub custom_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
}

fn default_threads() -> u16 {
    5
}
fn default_depth() -> u8 {
    2
}
fn default_true() -> bool {
    true
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            target_url: None,
            default_threads: 5,
            default_depth: 2,
            timeout_secs: 10,
            verify_ssl: true,
            max_urls: 200,
            proxy: None,
            custom_headers: BTreeMap::new(),
            cookies: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SafetyConfig {
    #[serde(default = "default_true")]
    pub require_scope_allowlist: bool,
    #[serde(default = "default_true")]
    pub dry_run_tools: bool,
    #[serde(default)]
    pub max_tool_calls_per_run: u32,
    #[serde(default)]
    pub audit_log_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReportingConfig {
    #[serde(default)]
    pub output_directory: Option<String>,
    #[serde(default)]
    pub formats: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OnboardingConfig {
    #[serde(default)]
    pub completed: bool,
    #[serde(default)]
    pub version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub ai_providers: BTreeMap<String, AiProviderConfig>,
    #[serde(default)]
    pub scanner: ScannerConfig,
    #[serde(default)]
    pub scope: ScopeConfig,
    #[serde(default)]
    pub safety: SafetyConfig,
    #[serde(default)]
    pub reporting: ReportingConfig,
    #[serde(default)]
    pub onboarding: OnboardingConfig,
    #[serde(default)]
    pub memory_path: Option<String>,
    /// SQLite path for the self-improving brain (cross-session lessons).
    /// Unset or empty disables learning.
    #[serde(default)]
    pub brain_path: Option<String>,
    #[serde(default)]
    pub skill_directories: Vec<String>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerConfig>,
    #[serde(default)]
    pub search: SearchConfig,
    #[serde(default)]
    pub tools: ToolsConfig,
}

/// Runtime settings for the container-backed external tools.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolsConfig {
    #[serde(default = "default_tools_runtime")]
    pub runtime: String,
    #[serde(default)]
    pub container: ContainerToolsConfig,
}

fn default_tools_runtime() -> String {
    "docker-kali".to_string()
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            runtime: default_tools_runtime(),
            container: ContainerToolsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerToolsConfig {
    #[serde(default = "default_container_image")]
    pub image: String,
    #[serde(default = "default_container_network")]
    pub network: String,
    #[serde(default = "default_container_memory")]
    pub memory: String,
    #[serde(default = "default_container_cpus")]
    pub cpus: String,
    #[serde(default = "default_container_pids")]
    pub pids_limit: u32,
    #[serde(default = "default_container_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_container_output_cap")]
    pub output_cap_bytes: usize,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

fn default_container_image() -> String {
    "deep-eye/kali-tools:latest".to_string()
}
fn default_container_network() -> String {
    "bridge".to_string()
}
fn default_container_memory() -> String {
    "512m".to_string()
}
fn default_container_cpus() -> String {
    "1.0".to_string()
}
fn default_container_pids() -> u32 {
    128
}
fn default_container_timeout() -> u64 {
    600
}
fn default_container_output_cap() -> usize {
    262_144
}

impl Default for ContainerToolsConfig {
    fn default() -> Self {
        Self {
            image: default_container_image(),
            network: default_container_network(),
            memory: default_container_memory(),
            cpus: default_container_cpus(),
            pids_limit: default_container_pids(),
            timeout_secs: default_container_timeout(),
            output_cap_bytes: default_container_output_cap(),
            env: BTreeMap::new(),
        }
    }
}

/// Optional search backend settings (SearXNG JSON API).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchConfig {
    /// Base URL of a SearXNG instance with `search.formats` including `json`.
    #[serde(default)]
    pub searxng_url: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ai_providers: BTreeMap::new(),
            scanner: ScannerConfig::default(),
            scope: ScopeConfig::default(),
            safety: SafetyConfig {
                require_scope_allowlist: true,
                dry_run_tools: true,
                max_tool_calls_per_run: 25,
                audit_log_path: None,
            },
            reporting: ReportingConfig::default(),
            onboarding: OnboardingConfig::default(),
            memory_path: None,
            brain_path: None,
            skill_directories: vec![".agents/skills".to_string()],
            mcp_servers: Vec::new(),
            search: SearchConfig::default(),
            tools: ToolsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_timeout_secs", alias = "timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
}

pub fn is_placeholder(value: &str) -> bool {
    let v = value.trim().to_lowercase();
    if v.is_empty() {
        return true;
    }
    let markers = [
        "your-",
        "your_",
        "sk-your",
        "sk-ant-your",
        "xai-your",
        "replace",
        "placeholder",
        "changeme",
        "example",
        "<",
        ">",
        "todo",
    ];
    if markers.iter().any(|m| v.contains(m)) {
        return true;
    }
    // a key like "xxxx" or "..." or "test"
    if ["xxx", "...", "test", "dummy"].iter().any(|m| v == *m) {
        return true;
    }
    false
}

fn expand_env_in_str(input: &str, env: &impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let token = &after[..end];
            let (name, default) = match token.split_once(":-") {
                Some((n, d)) => (n, Some(d)),
                None => (token, None),
            };
            if name.contains(':') || name.is_empty() {
                // Leave unknown syntax untouched.
                out.push_str(&rest[start..start + 2 + end + 1]);
            } else {
                match env(name) {
                    Some(v) if !v.is_empty() => out.push_str(&v),
                    _ => {
                        if let Some(d) = default {
                            out.push_str(d);
                        } else {
                            out.push_str(&rest[start..start + 2 + end + 1]);
                        }
                    }
                }
            }
            rest = &after[end + 1..];
        } else {
            out.push_str("${");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn expand_env_yaml(
    value: crate::yaml::Value,
    env: &impl Fn(&str) -> Option<String>,
) -> crate::yaml::Value {
    match value {
        crate::yaml::Value::String(s) => crate::yaml::Value::String(expand_env_in_str(&s, env)),
        crate::yaml::Value::Sequence(items) => crate::yaml::Value::Sequence(
            items.into_iter().map(|v| expand_env_yaml(v, env)).collect(),
        ),
        crate::yaml::Value::Mapping(map) => crate::yaml::Value::Mapping(
            map.into_iter()
                .map(|(k, v)| (k, expand_env_yaml(v, env)))
                .collect(),
        ),
        other => other,
    }
}

impl AppConfig {
    /// Load YAML with env expansion, then validate.
    pub fn load_from_str(
        yaml: &str,
        env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let raw: crate::yaml::Value = crate::yaml::from_str(yaml).map_err(ConfigError::Yaml)?;
        let expanded = expand_env_yaml(raw, env);
        let mut cfg: AppConfig = crate::yaml::from_value(expanded).map_err(ConfigError::Yaml)?;
        // If base_url is still the website URL, normalize to documented API base.
        for p in cfg.ai_providers.values_mut() {
            normalize_provider_urls(p);
        }
        cfg.validate(env)?;
        Ok(cfg)
    }

    pub fn load_from_path(
        path: &Path,
        env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)?;
        Self::load_from_str(&text, env)
    }

    pub fn validate(&self, env: &impl Fn(&str) -> Option<String>) -> Result<(), ConfigError> {
        if self.ai_providers.is_empty() {
            return Err(ConfigError::Invalid(
                "no ai_providers configured; run `deep-eye onboard`".into(),
            ));
        }
        for (name, p) in &self.ai_providers {
            if p.enabled && name == "orvex" {
                validate_base_url(&p.base_url)?;
                // Key can live in env var; if literal on disk is a placeholder, reject.
                if let Some(k) = p.api_key.as_deref() {
                    if !k.contains("${") && is_placeholder(k) {
                        return Err(ConfigError::Invalid(format!(
                            "provider {name}: api_key is a placeholder; use env {ORVEX_API_KEY_ENV} or a real key"
                        )));
                    }
                }
                if p.resolve_api_key(env).is_none() {
                    return Err(ConfigError::Invalid(format!(
                        "provider {name}: API key not found; export {ORVEX_API_KEY_ENV} or configure api_key_env"
                    )));
                }
            }
            validate_base_url(&p.base_url)?;
            if p.timeout_secs == 0 {
                return Err(ConfigError::Invalid(format!(
                    "provider {name}: timeout_secs must be > 0"
                )));
            }
        }
        if self.scope.enabled || self.safety.require_scope_allowlist {
            // Fail closed: enabled scope requires explicit hosts.
            if self.scope.enabled && self.scope.allowed_hosts.is_empty() {
                return Err(ConfigError::Invalid(
                    "scope.enabled is true but allowed_hosts is empty (deny-by-default)".into(),
                ));
            }
        }
        if self.scanner.default_threads == 0 || self.scanner.default_threads > 50 {
            return Err(ConfigError::Invalid(
                "scanner.default_threads must be 1-50".into(),
            ));
        }
        if !matches!(self.tools.container.network.as_str(), "none" | "bridge") {
            return Err(ConfigError::Invalid(
                "tools.container.network must be none or bridge (host is forbidden)".into(),
            ));
        }
        if self.tools.container.pids_limit == 0 {
            return Err(ConfigError::Invalid(
                "tools.container.pids_limit must be > 0".into(),
            ));
        }
        if let Some(url) = self
            .search
            .searxng_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
        {
            let parsed = url::Url::parse(url).map_err(|e| {
                ConfigError::Invalid(format!("search.searxng_url {url:?} is invalid: {e}"))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(ConfigError::Invalid(
                    "search.searxng_url must be an http(s) URL with a host".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn enabled_provider(&self) -> Option<(&str, &AiProviderConfig)> {
        self.ai_providers
            .iter()
            .find(|(_, p)| p.enabled)
            .map(|(n, p)| (n.as_str(), p))
    }

    pub fn redactor(&self, env: &impl Fn(&str) -> Option<String>) -> SecretRedactor {
        let mut r = SecretRedactor::new();
        for p in self.ai_providers.values() {
            if let Some(k) = p.resolve_api_key(env) {
                r.register(k);
            }
            if let Some(k) = &p.api_key {
                r.register(k);
            }
        }
        for key in ["CAIDO_ACCESS_TOKEN", "SEARXNG_SECRET"] {
            if let Some(v) = env(key) {
                if !v.trim().is_empty() {
                    r.register(v.trim());
                }
            }
        }
        let mut register_secret_env = |k: &str, v: &str| {
            let lower = k.to_ascii_lowercase();
            if !v.contains("${")
                && (lower.contains("token")
                    || lower.contains("key")
                    || lower.contains("secret")
                    || lower.contains("password"))
            {
                r.register(v);
            }
        };
        for server in &self.mcp_servers {
            for (k, v) in &server.env {
                register_secret_env(k, v);
            }
        }
        for (k, v) in &self.tools.container.env {
            register_secret_env(k, v);
        }
        r
    }
}

fn normalize_provider_urls(p: &mut AiProviderConfig) {
    let trimmed = p.base_url.trim().trim_end_matches('/').to_string();
    p.base_url = if trimmed == "https://orvex.id" || trimmed == "http://orvex.id" {
        DEFAULT_ORVEX_BASE_URL.to_string()
    } else {
        trimmed
    };
}

fn validate_base_url(url: &str) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| ConfigError::Invalid(format!("invalid base_url {url:?}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConfigError::Invalid(format!(
            "base_url {url:?} must use http or https"
        )));
    }
    Ok(())
}

/// Serialize config to YAML without ever writing resolved API keys.
pub fn serialize_without_secrets(cfg: &AppConfig) -> Result<String, ConfigError> {
    let mut copy = cfg.clone();
    for (name, p) in copy.ai_providers.iter_mut() {
        p.api_key = None;
        if p.api_key_env.is_none() {
            p.api_key_env = Some(if name == "orvex" {
                ORVEX_API_KEY_ENV.to_string()
            } else {
                format!("{}_API_KEY", name.to_uppercase().replace('-', "_"))
            });
        }
    }
    crate::yaml::to_string(&copy).map_err(ConfigError::Yaml)
}

/// Produces a valid default config for onboarding non-interactive paths.
pub fn build_onboarding_config(model: &str, base_url: &str, scope_hosts: Vec<String>) -> AppConfig {
    let mut providers = BTreeMap::new();
    providers.insert(
        "orvex".to_string(),
        AiProviderConfig {
            enabled: true,
            base_url: if base_url.trim().is_empty() {
                default_orvex_base_url()
            } else {
                base_url.trim().to_string()
            },
            api_key: None,
            api_key_env: Some(ORVEX_API_KEY_ENV.to_string()),
            model: if model.trim().is_empty() {
                DEFAULT_ORVEX_MODEL.to_string()
            } else {
                model.trim().to_string()
            },
            ..AiProviderConfig::default()
        },
    );
    AppConfig {
        ai_providers: providers,
        scope: ScopeConfig {
            enabled: !scope_hosts.is_empty(),
            allowed_hosts: scope_hosts,
            allowed_ports: vec![80, 443],
            ..ScopeConfig::default()
        },
        safety: SafetyConfig {
            require_scope_allowlist: true,
            dry_run_tools: true,
            max_tool_calls_per_run: 25,
            audit_log_path: Some("logs/agent-audit.jsonl".to_string()),
        },
        onboarding: OnboardingConfig {
            completed: true,
            version: 1,
        },
        reporting: ReportingConfig {
            output_directory: Some("reports".to_string()),
            formats: vec!["json".to_string()],
        },
        scanner: ScannerConfig::default(),
        memory_path: Some("data/agent_memory.db".to_string()),
        brain_path: Some("data/brain.db".to_string()),
        skill_directories: vec![".agents/skills".to_string()],
        mcp_servers: Vec::new(),
        search: SearchConfig::default(),
        tools: ToolsConfig::default(),
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ProviderKind::Orvex => "orvex",
            ProviderKind::Openai => "openai",
            ProviderKind::Ollama => "ollama",
            ProviderKind::OpenaiCompatible => "openai-compatible",
        };
        write!(f, "{s}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_orvex(_: &str) -> Option<String> {
        Some("ovx_live_realdealkey123456".to_string())
    }
    fn env_none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn env_expansion_and_defaults() {
        let yaml = r#"
ai_providers:
  orvex:
    enabled: true
    api_key: "${ORVEX_API_KEY}"
    model: "orvexa/gpt-4o-mini"
"#;
        let cfg = AppConfig::load_from_str(yaml, &env_orvex).unwrap();
        let p = &cfg.ai_providers["orvex"];
        assert_eq!(p.base_url, DEFAULT_ORVEX_BASE_URL);
        assert_eq!(p.api_key.as_deref(), Some("ovx_live_realdealkey123456"));
        assert_eq!(p.model, "orvexa/gpt-4o-mini");
        let s = serialize_without_secrets(&cfg).unwrap();
        assert!(!s.contains("realdealkey"));
    }

    #[test]
    fn rejects_placeholder_key() {
        let yaml = r#"
ai_providers:
  orvex:
    enabled: true
    api_key: "sk-your-api-key-here"
"#;
        let err = AppConfig::load_from_str(yaml, &env_none).unwrap_err();
        assert!(err.to_string().contains("placeholder"));
    }

    #[test]
    fn rejects_missing_key_via_env() {
        let yaml = "ai_providers:\n  orvex:\n    enabled: true\n";
        let err = AppConfig::load_from_str(yaml, &env_none).unwrap_err();
        assert!(err.to_string().contains("ORVEX_API_KEY"));
    }

    #[test]
    fn normalizes_website_url_to_api_base() {
        let yaml = r#"
ai_providers:
  orvex:
    enabled: true
    base_url: "https://orvex.id/"
    api_key_env: "ORVEX_API_KEY"
"#;
        let cfg = AppConfig::load_from_str(yaml, &env_orvex).unwrap();
        assert_eq!(
            cfg.ai_providers["orvex"].base_url,
            "https://api.orvex.id/v1"
        );
    }

    #[test]
    fn rejects_enabled_scope_with_empty_hosts() {
        let yaml = r#"
ai_providers:
  orvex:
    enabled: true
scope:
  enabled: true
  allowed_hosts: []
"#;
        let err = AppConfig::load_from_str(yaml, &env_orvex).unwrap_err();
        assert!(err.to_string().contains("allowed_hosts"));
    }

    #[test]
    fn onboarding_config_is_valid_with_env_key() {
        let cfg = build_onboarding_config("", "", vec![]);
        cfg.validate(&env_orvex).unwrap();
        assert_eq!(cfg.ai_providers["orvex"].base_url, DEFAULT_ORVEX_BASE_URL);
        assert!(cfg.safety.dry_run_tools);
        assert!(!cfg.scope.enabled);
    }

    #[test]
    fn env_default_syntax() {
        let out = expand_env_in_str("${MISSING:-fallback}", &env_none);
        assert_eq!(out, "fallback");
    }

    #[test]
    fn validates_searxng_url_scheme() {
        let ok = r#"
ai_providers:
  orvex:
    enabled: true
    api_key_env: "ORVEX_API_KEY"
search:
  searxng_url: "http://127.0.0.1:8888/"
"#;
        AppConfig::load_from_str(ok, &env_orvex).unwrap();
        let bad = r#"
ai_providers:
  orvex:
    enabled: true
    api_key_env: "ORVEX_API_KEY"
search:
  searxng_url: "ftp://127.0.0.1/"
"#;
        let err = AppConfig::load_from_str(bad, &env_orvex).unwrap_err();
        assert!(err.to_string().contains("search.searxng_url"));
    }
}
