//! Provider parity bridge: map Python provider blocks (openai, claude, grok, ollama,
//! gemini, openrouter, orcarouter, requesty, mistral, groq, lmstudio, litellm,
//! nvidia_nim) to Rust provider configs. Orvex remains primary hardened provider.

use deep_eye_core::config::{AiProviderConfig, AppConfig, ProviderKind};
use deep_eye_core::redact::SecretRedactor;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProviderCompatStatus {
    pub name: String,
    pub enabled: bool,
    pub transport: String,
    pub note: String,
}

pub const PYTHON_PROVIDERS: &[(&str, &str, &str)] = &[
    ("openai", "https://api.openai.com/v1", "openai"),
    (
        "claude",
        "https://api.anthropic.com/v1",
        "claude (OpenAI-compatible proxy or Anthropic Messages; use claude_proxy provider)",
    ),
    ("grok", "https://api.x.ai/v1", "openai-compatible"),
    (
        "ollama",
        "http://localhost:11434/v1",
        "openai-compatible local",
    ),
    (
        "gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "openai-compatible google endpoint",
    ),
    (
        "openrouter",
        "https://openrouter.ai/api/v1",
        "openai-compatible",
    ),
    (
        "orcarouter",
        "https://api.orcarouter.ai/v1",
        "openai-compatible",
    ),
    (
        "requesty",
        "https://router.requesty.ai/v1",
        "openai-compatible",
    ),
    ("mistral", "https://api.mistral.ai/v1", "openai-compatible"),
    (
        "groq",
        "https://api.groq.com/openai/v1",
        "openai-compatible",
    ),
    (
        "lmstudio",
        "http://localhost:1234/v1",
        "openai-compatible local",
    ),
    (
        "litellm",
        "http://localhost:4000/v1",
        "openai-compatible proxy",
    ),
    (
        "nvidia_nim",
        "https://integrate.api.nvidia.com/v1",
        "openai-compatible",
    ),
    (
        "orvex",
        "https://api.orvex.id/v1",
        "primary OpenAI-compatible hardened",
    ),
];

/// Convert Python-style provider entries in a flat YAML map into Rust `AppConfig`
/// provider blocks (OpenAI-compatible path for all HTTP providers; CLI-only provider
/// specifics stay in Python if a non-OpenAI protocol is needed).
pub fn migrate_python_providers(
    flat: &deep_eye_core::yaml::Value,
) -> Vec<(String, AiProviderConfig)> {
    let mut out = Vec::new();
    let Some(map) = flat.as_mapping() else {
        return out;
    };
    for (name, block) in map {
        let Some(obj) = block.as_mapping() else {
            continue;
        };
        let enabled = obj
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let model = obj
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let base = obj
            .get("base_url")
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| {
                PYTHON_PROVIDERS
                    .iter()
                    .find(|(n, _, _)| *n == name)
                    .map(|(_, b, _)| (*b).to_string())
            })
            .unwrap_or_default();
        let api_key = obj
            .get("api_key")
            .and_then(|v| v.as_str())
            .map(String::from);
        let timeout = obj.get("timeout").and_then(|v| v.as_u64()).unwrap_or(60);
        let temperature = obj
            .get("temperature")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.7) as f32;
        let max_tokens = obj
            .get("max_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(2000) as u32;
        let env_var = format!("{}_API_KEY", name.to_ascii_uppercase());
        let provider_type = if name == "orvex" {
            ProviderKind::Orvex
        } else if name == "ollama" {
            ProviderKind::Ollama
        } else {
            ProviderKind::OpenaiCompatible
        };
        out.push((
            name.to_string(),
            AiProviderConfig {
                enabled,
                base_url: base,
                api_key,
                api_key_env: Some(env_var),
                model,
                temperature,
                max_tokens,
                timeout_secs: timeout,
                max_retries: 2,
                provider_type,
                failover: Vec::new(),
            },
        ));
    }
    out
}

/// Convert a Python config YAML into AppConfig (preserving orvex/fallback provider list).
pub fn parse_python_config_yaml(yaml: &str) -> Result<AppConfig, String> {
    let value: deep_eye_core::yaml::Value =
        deep_eye_core::yaml::from_str(yaml).map_err(|e| e.to_string())?;
    let providers_val = value
        .get("ai_providers")
        .cloned()
        .unwrap_or(deep_eye_core::yaml::Value::Null);
    let providers = migrate_python_providers(&providers_val);
    let mut app = AppConfig::default();
    for (name, cfg) in providers {
        app.ai_providers.insert(name, cfg);
    }
    if let Some(scanner) = value.get("scanner") {
        if let Some(threads) = scanner.get("default_threads").and_then(|v| v.as_u64()) {
            app.scanner.default_threads = threads as u16;
        }
        if let Some(depth) = scanner.get("default_depth").and_then(|v| v.as_u64()) {
            app.scanner.default_depth = depth as u8;
        }
        if let Some(timeout) = scanner.get("timeout").and_then(|v| v.as_u64()) {
            app.scanner.timeout_secs = timeout;
        }
        if let Some(target) = scanner.get("target_url").and_then(|v| v.as_str()) {
            app.scanner.target_url = Some(target.to_string());
        }
    }
    if let Some(scope) = value.get("scope") {
        if let Ok(s) = serde_json::from_value::<serde_json::Value>(
            serde_json::to_value(scope).map_err(|e| e.to_string())?,
        ) {
            app.scope.enabled = s.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            app.scope.allowed_hosts = s
                .get("allowed_hosts")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            app.scope.excluded_paths = s
                .get("excluded_paths")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            app.scope.allowed_ports = s
                .get("allowed_ports")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64().map(|y| y as u16))
                        .collect()
                })
                .unwrap_or_default();
            app.scope.path_allow = s
                .get("path_allow")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            app.scope.allow_private_networks = s
                .get("allow_private_networks")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        }
    }
    Ok(app)
}

pub fn redactor_for_providers(
    app: &AppConfig,
    env: &impl Fn(&str) -> Option<String>,
) -> SecretRedactor {
    app.redactor(env)
}

pub fn provider_statuses(app: &AppConfig) -> Vec<ProviderCompatStatus> {
    PYTHON_PROVIDERS
        .iter()
        .map(|(name, default_base, note)| {
            let configured = app.ai_providers.get(*name);
            ProviderCompatStatus {
                name: (*name).to_string(),
                enabled: configured.map(|c| c.enabled).unwrap_or(false),
                transport: configured
                    .map(|c| c.base_url.clone())
                    .unwrap_or_else(|| (*default_base).to_string()),
                note: (*note).to_string(),
            }
        })
        .collect()
}
