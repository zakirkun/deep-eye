//! Engine configuration wrapper over `deep_eye_core::AppConfig` (YAML config parity).

use deep_eye_core::config::{AppConfig, ConfigError};
use deep_eye_core::scope::ScopeConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EngineConfig {
    pub raw: AppConfig,
    #[serde(default)]
    pub output_dir: String,
    #[serde(default)]
    pub formats: Vec<String>,
}

impl EngineConfig {
    pub fn load_from_str(
        yaml: &str,
        env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let raw = AppConfig::load_from_str(yaml, env)?;
        Ok(Self {
            output_dir: "reports".into(),
            formats: vec![],
            raw,
        })
    }
    pub fn load_from_path(
        path: &Path,
        env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let raw = AppConfig::load_from_path(path, env)?;
        Ok(Self {
            output_dir: "reports".into(),
            formats: vec![],
            raw,
        })
    }
    pub fn scope(&self) -> ScopeConfig {
        self.raw.scope.clone()
    }
}
