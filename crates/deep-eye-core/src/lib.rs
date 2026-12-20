//! Core primitives for the Rust Deep Eye port: config, scope, redaction, and memory.

pub mod config;
pub mod memory;
pub mod redact;
pub mod scope;

pub use config::{
    default_max_tokens, default_orvex_base_url, default_temperature, default_timeout_secs,
    AiProviderConfig, AppConfig, ConfigError, OnboardingConfig, ProviderKind, ReportingConfig,
    SafetyConfig, ScannerConfig,
};
pub use memory::{MemoryStore, SqliteMemory};
pub use redact::{redact_secrets, SecretRedactor};
pub use scope::{Decision, ScopePolicy};
