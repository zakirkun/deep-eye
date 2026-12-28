//! Core primitives for the Rust Deep Eye port: config, scope, redaction, and memory.

pub mod brain;
pub mod config;
pub mod cpe;
pub mod memory;
pub mod module_registry;
pub mod range;
pub mod redact;
pub mod scope;
pub mod tech;
pub mod timeutil;
pub mod version;
pub mod vuln;
pub mod yaml;

pub use cpe::Cpe23;
pub use range::{Interval, OsvEvent, RangeMatch, RangeSet};
pub use tech::{normalize_technology, Technology};
pub use version::{
    compare_debian, compare_in, compare_pep440, compare_semver, compare_versions, VersionOrder,
    VersionRange, VersionScheme,
};
pub use vuln::{correlate, open_in_memory, CatalogError, Correlation, ProductKey, SCHEMA_SQL};

pub use brain::{Brain, BrainError, BrainStats, Lesson, LessonKind, NullBrain, SqliteBrain};
pub use config::{
    default_max_tokens, default_orvex_base_url, default_temperature, default_timeout_secs,
    AiProviderConfig, AppConfig, ConfigError, OnboardingConfig, ProviderKind, ReportingConfig,
    SafetyConfig, ScannerConfig,
};
#[doc(hidden)]
pub use inventory;
pub use memory::{MemoryStore, SqliteMemory};
pub use module_registry::{ModuleCapability, ModuleDescriptor, ModuleKind, ModuleRegistry};
pub use redact::{redact_secrets, SecretRedactor};
pub use scope::{Decision, ScopePolicy};
pub use timeutil::Timestamp;
