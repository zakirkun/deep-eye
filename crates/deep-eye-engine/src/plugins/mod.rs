//! Plugin system parity (`core/plugin_manager.py` + `plugins/` directory).
//! Plugins in Rust are declarative TOML/JSON rules executed by the engine; native Rust
//! plugins can implement the `Plugin` trait. No arbitrary shell/Python execution.

use crate::findings::Vuln;
use crate::http::HttpClient;
use crate::templates::{load_templates, run_template, Template};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PluginConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub enabled: bool,
    /// Optional JSON findings rules checked against response headers/body.
    #[serde(default)]
    pub checks: Vec<HeaderCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderCheck {
    pub name: String,
    /// "missing-header" | "header-equals" | "body-contains"
    pub kind: String,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub matcher: Option<String>,
    #[serde(default = "default_sev")]
    pub severity: String,
}

fn default_sev() -> String {
    "info".into()
}

pub trait Plugin: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    fn enabled(&self) -> bool;
    fn scan(
        &self,
        url: &str,
        status: u16,
        headers: &std::collections::BTreeMap<String, String>,
        body: &str,
    ) -> Vec<Vuln>;
}

pub struct DeclarativePlugin {
    pub config: PluginConfig,
}

impl Plugin for DeclarativePlugin {
    fn id(&self) -> &str {
        &self.config.id
    }
    fn name(&self) -> &str {
        &self.config.name
    }
    fn enabled(&self) -> bool {
        self.config.enabled
    }
    fn scan(
        &self,
        url: &str,
        _status: u16,
        headers: &std::collections::BTreeMap<String, String>,
        body: &str,
    ) -> Vec<Vuln> {
        let mut out = Vec::new();
        for check in &self.config.checks {
            let hit = match check.kind.as_str() {
                "missing-header" => {
                    let h = check.header.as_deref().unwrap_or("").to_ascii_lowercase();
                    !h.is_empty() && !headers.contains_key(&h)
                }
                "header-equals" => {
                    let h = check.header.as_deref().unwrap_or("").to_ascii_lowercase();
                    headers
                        .get(&h)
                        .map(|v| v == check.value.as_deref().unwrap_or(""))
                        .unwrap_or(false)
                }
                "body-contains" => {
                    let m = check.matcher.as_deref().unwrap_or("");
                    !m.is_empty() && body.contains(m)
                }
                _ => false,
            };
            if hit {
                let mut v = Vuln::new(
                    check.name.clone(),
                    check.severity.clone(),
                    url,
                    format!("plugin rule '{}' matched ({})", check.name, check.kind),
                    "Review plugin recommendation",
                );
                v.plugin = Some(self.config.name.clone());
                out.push(v);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginReport {
    pub loaded: usize,
    pub enabled: usize,
    pub errors: Vec<String>,
    pub plugins: Vec<String>,
}

pub fn load_plugin_manifests(
    directory: &Path,
    global_enabled: bool,
) -> (Vec<DeclarativePlugin>, PluginReport) {
    let mut plugins = Vec::new();
    let mut report = PluginReport::default();
    if !directory.is_dir() {
        return (plugins, report);
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return (plugins, report);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext != "json" && ext != "yaml" && ext != "yml" {
            continue;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                report.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        let cfg: Result<PluginConfig, String> = if ext == "json" {
            serde_json::from_str(&text).map_err(|e| e.to_string())
        } else {
            deep_eye_core::yaml::from_str(&text)
                .and_then(deep_eye_core::yaml::from_value::<PluginConfig>)
                .map_err(|e| e.to_string())
        };
        match cfg {
            Ok(mut c) => {
                if c.id.is_empty() {
                    c.id = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("plugin")
                        .to_ascii_lowercase();
                }
                if !global_enabled {
                    c.enabled = false;
                }
                report.loaded += 1;
                if c.enabled {
                    report.enabled += 1;
                }
                report.plugins.push(c.id.clone());
                plugins.push(DeclarativePlugin { config: c });
            }
            Err(e) => report.errors.push(format!("{}: {e}", path.display())),
        }
    }
    (plugins, report)
}

pub fn run_plugins(
    plugins: &[DeclarativePlugin],
    url: &str,
    status: u16,
    headers: &std::collections::BTreeMap<String, String>,
    body: &str,
) -> Vec<Vuln> {
    let mut out = Vec::new();
    for p in plugins {
        if p.enabled() {
            out.extend(p.scan(url, status, headers, body));
        }
    }
    out
}

pub fn parse_manifest_file(path: &Path) -> Result<PluginConfig, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    if path.extension().and_then(|s| s.to_str()) == Some("json") {
        serde_json::from_str(&text).map_err(|e| e.to_string())
    } else {
        deep_eye_core::yaml::from_str(&text)
            .and_then(deep_eye_core::yaml::from_value::<PluginConfig>)
            .map_err(|e| e.to_string())
    }
}

pub async fn run_plugin_templates(
    http: &HttpClient,
    dirs: &[String],
    target: &str,
) -> (Vec<Vuln>, Vec<Template>) {
    let templates = load_templates(dirs, None, None);
    let mut out = Vec::new();
    for t in &templates {
        out.extend(run_template(http, t, target).await);
    }
    (out, templates)
}
