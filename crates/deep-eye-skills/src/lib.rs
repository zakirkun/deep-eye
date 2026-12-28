//! Skill loader for SKILL.md workflows and playbook markdown files.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum SkillError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid skill metadata: {0}")]
    InvalidMetadata(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillMetadata {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub path: PathBuf,
    #[serde(default)]
    pub tags: Vec<String>,
    pub has_frontmatter: bool,
    /// Body length after frontmatter (for listing without loading full content).
    pub body_chars: usize,
    /// Embedded dependencies declared in frontmatter.
    #[serde(default)]
    pub embedded: EmbeddedDeps,
    /// Readiness after validation against the catalogs (filled by `SkillLoader::validate`).
    #[serde(default)]
    pub readiness: Readiness,
}

/// Dependencies a skill embeds/needs: tools, engine modules, knowledge docs,
/// context requirements and MCP servers/tools.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmbeddedDeps {
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub knowledge: Vec<String>,
    #[serde(default)]
    pub context: Vec<String>,
    #[serde(default)]
    pub mcp: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Readiness {
    /// `ready` | `degraded` | `unavailable`
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub resolved: Vec<String>,
    #[serde(default)]
    pub missing: Vec<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
}

impl Readiness {
    pub fn is_ready(&self) -> bool {
        self.status == "ready"
    }
}

/// Catalog of what the runtime provides, used to validate skill dependencies.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(default)]
    pub tools: BTreeSet<String>,
    #[serde(default)]
    pub modules: BTreeSet<String>,
    #[serde(default)]
    pub mcp_servers: BTreeSet<String>,
    #[serde(default)]
    pub mcp_tools: BTreeSet<String>,
    /// Knowledge references that exist (paths/slugs).
    #[serde(default)]
    pub knowledge: BTreeSet<String>,
    /// Context capabilities the agent can supply (e.g. "http", "browser", "container").
    #[serde(default)]
    pub context: BTreeSet<String>,
}

impl Catalog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_tools(mut self, tools: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.tools.extend(tools.into_iter().map(Into::into));
        self
    }
    pub fn with_modules(mut self, modules: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.modules.extend(modules.into_iter().map(Into::into));
        self
    }
    pub fn with_mcp<S, T>(mut self, servers: S, tools: T) -> Self
    where
        S: IntoIterator,
        S::Item: Into<String>,
        T: IntoIterator,
        T::Item: Into<String>,
    {
        self.mcp_servers.extend(servers.into_iter().map(Into::into));
        self.mcp_tools.extend(tools.into_iter().map(Into::into));
        self
    }
    pub fn with_knowledge(
        mut self,
        knowledge: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.knowledge.extend(knowledge.into_iter().map(Into::into));
        self
    }
    pub fn with_context(mut self, context: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.context.extend(context.into_iter().map(Into::into));
        self
    }
    /// Resolve embedded deps of one skill into a readiness verdict.
    pub fn readiness(&self, deps: &EmbeddedDeps) -> Readiness {
        let mut resolved = Vec::new();
        let mut missing = Vec::new();
        let mut reasons = Vec::new();
        for tool in &deps.tools {
            if self.tools.contains(tool) {
                resolved.push(format!("tool:{tool}"));
            } else {
                missing.push(format!("tool:{tool}"));
                reasons.push(format!("tool '{tool}' not in tool registry"));
            }
        }
        for module in &deps.modules {
            if self.modules.contains(module) {
                resolved.push(format!("module:{module}"));
            } else {
                missing.push(format!("module:{module}"));
                reasons.push(format!("engine module '{module}' not registered"));
            }
        }
        for server in &deps.mcp {
            if self.mcp_servers.contains(server) || self.mcp_tools.contains(server) {
                resolved.push(format!("mcp:{server}"));
            } else {
                missing.push(format!("mcp:{server}"));
                reasons.push(format!("MCP server/tool '{server}' not configured"));
            }
        }
        for k in &deps.knowledge {
            if self.knowledge.contains(k)
                || std::path::Path::new(k).exists()
                || k.starts_with("http://")
                || k.starts_with("https://")
            {
                resolved.push(format!("knowledge:{k}"));
            } else {
                missing.push(format!("knowledge:{k}"));
                reasons.push(format!("knowledge reference '{k}' not found"));
            }
        }
        for c in &deps.context {
            if self.context.contains(c) {
                resolved.push(format!("context:{c}"));
            } else {
                missing.push(format!("context:{c}"));
                reasons.push(format!("context '{c}' not provided by agent"));
            }
        }
        let status = if missing.is_empty() {
            "ready"
        } else if resolved.is_empty() {
            "unavailable"
        } else {
            "degraded"
        };
        Readiness {
            status: status.into(),
            resolved,
            missing,
            reasons,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SkillLoader {
    directories: Vec<PathBuf>,
    skills: BTreeMap<String, Skill>,
}

impl SkillLoader {
    pub fn new(directories: Vec<PathBuf>) -> Self {
        Self {
            directories,
            skills: BTreeMap::new(),
        }
    }

    pub fn from_config_dirs(dirs: &[String]) -> Self {
        Self::new(dirs.iter().map(PathBuf::from).collect())
    }

    pub fn directories(&self) -> &[PathBuf] {
        &self.directories
    }

    /// Discover and validate skills. Invalid files are skipped (collected in `warnings`).
    pub fn discover(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        self.skills.clear();
        let dirs = self.directories.clone();
        for dir in &dirs {
            if !dir.exists() {
                warnings.push(format!("skill directory not found: {}", dir.display()));
                continue;
            }
            self.walk(dir, &mut warnings);
        }
        warnings
    }

    fn walk(&mut self, dir: &Path, warnings: &mut Vec<String>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                warnings.push(format!("cannot read {}: {e}", dir.display()));
                return;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                self.walk(&path, warnings);
                continue;
            }
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.ends_with(".md") {
                continue;
            }
            let is_skill_md = fname.eq_ignore_ascii_case("SKILL.md");
            // Ignore README and other non-skill markdown docs.
            if !is_skill_md && fname.eq_ignore_ascii_case("README.md") {
                continue;
            }
            match parse_skill_file(&path, is_skill_md) {
                Ok(skill) => {
                    if let Some(existing) = self.skills.get(&skill.name) {
                        warnings.push(format!(
                            "duplicate skill '{}' at {} (keeping {})",
                            skill.name,
                            path.display(),
                            existing.path.display()
                        ));
                        continue;
                    }
                    self.skills.insert(skill.name.clone(), skill);
                }
                Err(e) => warnings.push(format!("skipped {}: {e}", path.display())),
            }
        }
    }

    pub fn list(&self) -> Vec<Skill> {
        self.skills.values().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Option<&Skill> {
        self.skills
            .get(name)
            .or_else(|| self.skills.values().find(|s| s.name == name.to_lowercase()))
    }

    /// Names + short descriptions for prompt injection (does not load full bodies).
    pub fn available_block(&self) -> String {
        let mut out = String::from("<available_skills>\n");
        for skill in self.skills.values() {
            out.push_str(&format!(
                "- {}: {} ({})\n",
                skill.name,
                skill.description,
                skill.path.display()
            ));
        }
        out.push_str("</available_skills>");
        out
    }

    /// Validate every loaded skill against a catalog, filling `readiness`.
    /// Skills are never rejected at load time; they are marked unavailable with reasons.
    pub fn validate(&mut self, catalog: &Catalog) -> Vec<String> {
        let mut warnings = Vec::new();
        for skill in self.skills.values_mut() {
            skill.readiness = catalog.readiness(&skill.embedded);
            if skill.readiness.status == "unavailable" {
                warnings.push(format!(
                    "skill '{}' unavailable: {}",
                    skill.name,
                    skill.readiness.reasons.join("; ")
                ));
            }
        }
        warnings
    }

    /// Skills with readiness status and resolved/missing dependencies.
    pub fn readiness_report(&self) -> Vec<(String, Readiness)> {
        self.skills
            .values()
            .map(|s| (s.name.clone(), s.readiness.clone()))
            .collect()
    }

    pub fn ready_skills(&self) -> Vec<&Skill> {
        self.skills
            .values()
            .filter(|s| s.readiness.is_ready())
            .collect()
    }

    /// Available block annotated with readiness status (only ready/degraded by default).
    pub fn available_block_with_status(&self, include_unavailable: bool) -> String {
        let mut out = String::from("<available_skills>\n");
        for skill in self.skills.values() {
            let status = if skill.readiness.status.is_empty() {
                "unchecked"
            } else {
                skill.readiness.status.as_str()
            };
            if !include_unavailable && status == "unavailable" {
                continue;
            }
            let mut line = format!(
                "- {}: {} ({}) [{}]",
                skill.name,
                skill.description,
                skill.path.display(),
                status
            );
            if !skill.embedded.tools.is_empty() {
                line.push_str(&format!(" tools={}", skill.embedded.tools.join(",")));
            }
            if !skill.embedded.modules.is_empty() {
                line.push_str(&format!(" modules={}", skill.embedded.modules.join(",")));
            }
            if !skill.readiness.missing.is_empty() {
                line.push_str(&format!(" missing={}", skill.readiness.missing.join(",")));
            }
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str("</available_skills>");
        out
    }

    pub fn load_body(&self, name: &str) -> Option<String> {
        let skill = self.get(name)?;
        std::fs::read_to_string(&skill.path).ok()
    }
}

/// Load a single skill file. SKILL.md requires YAML frontmatter with name+description;
/// playbook markdown derives metadata from the first heading and trigger line.
pub fn parse_skill_file(path: &Path, require_frontmatter: bool) -> Result<Skill, SkillError> {
    let raw = std::fs::read_to_string(path)?;
    let (meta, body) = split_frontmatter(&raw)?;
    let has_frontmatter = meta.is_some();
    let mut embedded = EmbeddedDeps::default();
    let (name, description, tags) = match meta {
        Some(mut map) => {
            let name = map
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| SkillError::InvalidMetadata("missing 'name'".into()))?;
            let description = map
                .get("description")
                .and_then(|v| v.as_str())
                .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            if description.is_empty() {
                return Err(SkillError::InvalidMetadata("missing 'description'".into()));
            }
            let tags = map
                .remove("tags")
                .map(serde_yaml_value_to_strings)
                .unwrap_or_default();
            for field in ["tools", "modules", "knowledge", "context", "mcp"] {
                if let Some(value) = map.remove(field) {
                    let items = serde_yaml_value_to_strings(value);
                    match field {
                        "tools" => embedded.tools = items,
                        "modules" => embedded.modules = items,
                        "knowledge" => embedded.knowledge = items,
                        "context" => embedded.context = items,
                        "mcp" => embedded.mcp = items,
                        _ => {}
                    }
                }
            }
            if let Some(deep_eye_core::yaml::Value::Mapping(meta_map)) = map.remove("metadata") {
                for (k, v) in meta_map {
                    if let deep_eye_core::yaml::Value::String(sv) = v {
                        embedded.metadata.insert(k, sv);
                    }
                }
            }
            for (k, v) in map {
                if k.starts_with("de.") {
                    if let deep_eye_core::yaml::Value::String(sv) = v {
                        embedded.metadata.insert(k, sv);
                    }
                }
            }
            (name, description, tags)
        }
        None => {
            if require_frontmatter {
                return Err(SkillError::InvalidMetadata(
                    "SKILL.md requires YAML frontmatter with name and description".into(),
                ));
            }
            let fallback_name = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .or_else(|| path.file_stem().and_then(|s| s.to_str()))
                .unwrap_or("unnamed")
                .to_string();
            let (name, description) = derive_playbook_metadata(&body, &fallback_name);
            (name, description, Vec::new())
        }
    };
    if name.len() > 128 || name.contains('\n') {
        return Err(SkillError::InvalidMetadata("invalid skill name".into()));
    }
    Ok(Skill {
        name,
        description,
        path: path.to_path_buf(),
        tags,
        has_frontmatter,
        body_chars: body.chars().count(),
        embedded,
        readiness: Readiness::default(),
    })
}

fn split_frontmatter(
    raw: &str,
) -> Result<
    (
        Option<std::collections::BTreeMap<String, deep_eye_core::yaml::Value>>,
        String,
    ),
    SkillError,
> {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if let Some(rest) = stripped
        .strip_prefix("---\n")
        .or_else(|| stripped.strip_prefix("---\r\n"))
    {
        if let Some(end_idx) = rest.find("\n---") {
            let yaml_part = &rest[..end_idx];
            let after = &rest[end_idx + 4..];
            let body = after
                .strip_prefix("\r\n")
                .or_else(|| after.strip_prefix('\n'))
                .unwrap_or(after);
            let value: deep_eye_core::yaml::Value = deep_eye_core::yaml::from_str(yaml_part)
                .map_err(|e| SkillError::InvalidMetadata(format!("bad YAML frontmatter: {e}")))?;
            let mapping = value.as_mapping().cloned().ok_or_else(|| {
                SkillError::InvalidMetadata("frontmatter must be a mapping".into())
            })?;
            return Ok((Some(mapping), body.to_string()));
        }
    }
    Ok((None, stripped.to_string()))
}

fn serde_yaml_value_to_strings(v: deep_eye_core::yaml::Value) -> Vec<String> {
    match v {
        deep_eye_core::yaml::Value::Sequence(seq) => seq
            .into_iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        deep_eye_core::yaml::Value::String(s) => vec![s],
        _ => Vec::new(),
    }
}

fn derive_playbook_metadata(body: &str, fallback_name: &str) -> (String, String) {
    let mut name = fallback_name.to_string();
    let mut desc = String::new();
    for line in body.lines() {
        let line = line.trim();
        if name == fallback_name && line.starts_with("# ") {
            name = line[2..].trim().to_string();
        }
        if desc.is_empty()
            && (line.starts_with("**Trigger condition:**")
                || line.starts_with("Trigger condition:"))
        {
            desc = line
                .trim_start_matches("**Trigger condition:**")
                .trim_start_matches("Trigger condition:")
                .trim()
                .to_string();
        }
        if !line.is_empty() && !line.starts_with('#') && desc.is_empty() {
            desc = line.chars().take(200).collect();
        }
    }
    if desc.is_empty() {
        desc = "Playbook skill".to_string();
    }
    (name, desc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn loads_frontmatter_and_playbooks_and_skips_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("pentest")).unwrap();
        fs::write(
            root.join("pentest/SKILL.md"),
            "---\nname: pentest\ndescription: >-\n  Authorized testing.\n---\n# Pentest\nbody",
        )
        .unwrap();
        fs::create_dir_all(root.join("vulnerabilities")).unwrap();
        fs::write(
            root.join("vulnerabilities/xss.md"),
            "# Cross-Site Scripting (XSS)\n\n**Trigger condition:** Reflected params.\n",
        )
        .unwrap();
        fs::write(root.join("bad/SKILL.md"), "no frontmatter here").ok();
        fs::create_dir_all(root.join("bad")).unwrap();
        fs::write(
            root.join("bad/SKILL.md"),
            "---\ndescription: missing name\n---\n",
        )
        .unwrap();
        fs::write(root.join("README.md"), "# readme").unwrap();

        let mut loader = SkillLoader::new(vec![root.to_path_buf()]);
        let warnings = loader.discover();
        assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
        let names: Vec<_> = loader.list().into_iter().map(|s| s.name).collect();
        assert!(names.contains(&"pentest".to_string()));
        assert!(names.contains(&"Cross-Site Scripting (XSS)".to_string()));
        assert!(!names.iter().any(|n| n == "README"));
        assert!(loader.load_body("pentest").unwrap().contains("# Pentest"));
        assert!(loader.available_block().contains("pentest"));
    }

    #[test]
    fn missing_directory_warns_not_panics() {
        let mut loader = SkillLoader::new(vec![PathBuf::from("/nonexistent/skills")]);
        let warnings = loader.discover();
        assert_eq!(warnings.len(), 1);
        assert!(loader.list().is_empty());
    }

    #[test]
    fn discovers_repo_agents_skills() {
        let repo_skills = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".agents/skills");
        let mut loader = SkillLoader::new(vec![repo_skills]);
        let _ = loader.discover();
        let names: Vec<_> = loader.list().into_iter().map(|s| s.name).collect();
        assert!(names.contains(&"pentest".to_string()), "names: {names:?}");
    }
    #[test]
    fn parses_embedded_deps_and_validates_readiness() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("defense/soc")).unwrap();
        fs::write(
            root.join("defense/soc/SKILL.md"),
            "---\nname: soc-triage\ndescription: Defensive SOC triage.\ntools: [http_get, scope_check]\nmodules: [cors_csp, compliance_mapping]\nknowledge: [docs/DEFENSE_MODULES.md]\ncontext: [http, offline]\nmcp: [deep-eye-mcp]\nmetadata:\n  de.workflow: security-ops\n  de.content-class: defensive\n---\n# SOC\nbody",
        )
        .unwrap();
        let mut loader = SkillLoader::new(vec![root.to_path_buf()]);
        let warnings = loader.discover();
        assert!(warnings.is_empty(), "{warnings:?}");
        let skill = loader.get("soc-triage").unwrap();
        assert_eq!(skill.embedded.tools, vec!["http_get", "scope_check"]);
        assert_eq!(
            skill.embedded.modules,
            vec!["cors_csp", "compliance_mapping"]
        );
        assert_eq!(skill.embedded.context, vec!["http", "offline"]);
        assert_eq!(
            skill
                .embedded
                .metadata
                .get("de.content-class")
                .map(|s| s.as_str()),
            Some("defensive")
        );
        // Nothing provided yet -> unavailable, with reasons, no panic.
        let empty = Catalog::new();
        let w = loader.validate(&empty);
        assert_eq!(w.len(), 1);
        assert_eq!(
            loader.get("soc-triage").unwrap().readiness.status,
            "unavailable"
        );
        assert!(!loader
            .get("soc-triage")
            .unwrap()
            .readiness
            .missing
            .is_empty());
        // Partial catalog -> degraded.
        let partial = Catalog::new()
            .with_tools(["http_get"])
            .with_context(["http"]);
        loader.validate(&partial);
        assert_eq!(
            loader.get("soc-triage").unwrap().readiness.status,
            "degraded"
        );
        // Full catalog -> ready.
        let full = Catalog::new()
            .with_tools(["http_get", "scope_check"])
            .with_modules(["cors_csp", "compliance_mapping"])
            .with_knowledge(["docs/DEFENSE_MODULES.md"])
            .with_context(["http", "offline"])
            .with_mcp(["deep-eye-mcp"], Vec::<&str>::new());
        loader.validate(&full);
        let skill = loader.get("soc-triage").unwrap();
        assert_eq!(skill.readiness.status, "ready");
        assert!(skill.readiness.missing.is_empty());
        assert!(loader
            .available_block_with_status(false)
            .contains("[ready]"));
    }

    #[test]
    fn unknown_mcp_and_module_are_reported_not_panicked() {
        let deps = EmbeddedDeps {
            mcp: vec!["missing-mcp".into()],
            modules: vec!["missing-mod".into()],
            ..Default::default()
        };
        let catalog = Catalog::new().with_mcp(["deep-eye-mcp"], Vec::<&str>::new());
        let r = catalog.readiness(&deps);
        assert_eq!(r.status, "unavailable");
        assert!(r.missing.iter().any(|m| m == "mcp:missing-mcp"));
        assert!(r.missing.iter().any(|m| m == "module:missing-mod"));
    }
}
