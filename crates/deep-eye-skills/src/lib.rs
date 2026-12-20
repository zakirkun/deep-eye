//! Skill loader for SKILL.md workflows and playbook markdown files.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
}
