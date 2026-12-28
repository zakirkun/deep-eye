//! Attack-chain knowledge base: typed, validated, queryable maps of attack
//! *patterns* to CVEs, tech stacks, ATT&CK techniques, detection and hardening.
//!
//! Schema and corpus layout: `docs/ATTACK_CHAINS.md`. Entries are behavior-level
//! mappings only; `safety.weaponized` must be `false` and no entry carries
//! executable exploit content.
//!
//! Loading is infallible by design: a missing directory yields an empty KB and
//! per-file problems land in [`AttackChainKb::errors`] so one bad YAML cannot
//! hide the rest of the corpus.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::LazyLock;

use deep_eye_core::{register_module, ModuleCapability, ModuleKind};
use regex::Regex;
use serde::{Deserialize, Serialize};

register_module!(
    "attack_chains",
    ModuleKind::Pipeline,
    "pipeline: attack-chain knowledge base (offline, validated)",
    ModuleCapability::OFFLINE,
    "deep-eye-engine",
);

/// Repo-relative corpus location (`data/attack_chains`), resolved from the crate.
const DEFAULT_CORPUS: &str = "../../data/attack_chains";

static CVE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^CVE-\d{4}-\d{4,}$").expect("cve regex"));
static ATTACK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^T\d{4}(\.\d{3})?$").expect("technique regex"));

/// Chain category (matches `docs/ATTACK_CHAINS.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Recon,
    WebFramework,
    WebServer,
    CiCd,
    Collaboration,
    VpnEdge,
    Cloud,
    Container,
    Database,
    CryptoIdentity,
    Network,
    Desktop,
    SupplyChain,
    Mobile,
    AiLlm,
}

impl Category {
    /// Every category, in declaration order.
    pub const ALL: [Category; 15] = [
        Category::Recon,
        Category::WebFramework,
        Category::WebServer,
        Category::CiCd,
        Category::Collaboration,
        Category::VpnEdge,
        Category::Cloud,
        Category::Container,
        Category::Database,
        Category::CryptoIdentity,
        Category::Network,
        Category::Desktop,
        Category::SupplyChain,
        Category::Mobile,
        Category::AiLlm,
    ];

    /// Kebab-case name used in YAML and CLI flags (same as serde).
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Recon => "recon",
            Category::WebFramework => "web-framework",
            Category::WebServer => "web-server",
            Category::CiCd => "ci-cd",
            Category::Collaboration => "collaboration",
            Category::VpnEdge => "vpn-edge",
            Category::Cloud => "cloud",
            Category::Container => "container",
            Category::Database => "database",
            Category::CryptoIdentity => "crypto-identity",
            Category::Network => "network",
            Category::Desktop => "desktop",
            Category::SupplyChain => "supply-chain",
            Category::Mobile => "mobile",
            Category::AiLlm => "ai-llm",
        }
    }
}

/// Parse error for an unknown category name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownCategory(pub String);

impl std::fmt::Display for UnknownCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = Category::ALL.iter().map(|c| c.as_str()).collect();
        write!(
            f,
            "unknown category: {} (expected one of: {})",
            self.0,
            names.join(", ")
        )
    }
}

impl std::error::Error for UnknownCategory {}

impl FromStr for Category {
    type Err = UnknownCategory;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let needle = s.trim();
        Category::ALL
            .into_iter()
            .find(|c| c.as_str().eq_ignore_ascii_case(needle))
            .ok_or_else(|| UnknownCategory(s.to_string()))
    }
}

/// Chain stage phase (matches `docs/ATTACK_CHAINS.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    Recon,
    InitialAccess,
    Execution,
    Persistence,
    PrivilegeEscalation,
    LateralMovement,
    Impact,
}

/// One technology in the chain's stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tech {
    pub product: String,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub versions: Option<String>,
}

/// One stage of the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage {
    pub phase: Phase,
    pub summary: String,
    #[serde(default)]
    pub observables: Vec<String>,
}

/// Detection content mapped to the chain.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    #[serde(default)]
    pub sigma_rules: Vec<String>,
    #[serde(default)]
    pub attack_techniques: Vec<String>,
    #[serde(default)]
    pub log_sources: Vec<String>,
}

/// Ethical constraints carried by every entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Safety {
    /// `required` or `recommended` (validated, not typed, so violations surface
    /// as validation errors rather than opaque YAML parse failures).
    pub authorization: String,
    /// Must be `false`: the corpus is defensive-only.
    pub weaponized: bool,
    #[serde(default)]
    pub notes: String,
}

/// One validated attack chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackChain {
    pub id: String,
    pub name: String,
    pub category: Category,
    #[serde(default)]
    pub tech_stack: Vec<Tech>,
    #[serde(default)]
    pub cve_ids: Vec<String>,
    #[serde(default)]
    pub prerequisites: Vec<String>,
    #[serde(default)]
    pub stages: Vec<Stage>,
    #[serde(default)]
    pub detection: Detection,
    #[serde(default)]
    pub hardening: Vec<String>,
    #[serde(default)]
    pub mitigation: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    pub safety: Safety,
}

impl AttackChain {
    /// Every defect in this entry, as human-readable messages. Empty = valid.
    ///
    /// Corpus-wide invariants (unique ids, unique `(product, cve)` pairs) are
    /// enforced by [`AttackChainKb::load_dir`], which records them in
    /// [`AttackChainKb::errors`].
    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();

        if self.id.trim().is_empty() {
            errs.push("id is empty".into());
        } else if !self.id.starts_with("ac-") {
            errs.push(format!("id '{}' lacks 'ac-' prefix", self.id));
        }
        if self.name.trim().is_empty() {
            errs.push("name is empty".into());
        }

        if self.stages.is_empty() {
            errs.push("no stages".into());
        }
        for (i, stage) in self.stages.iter().enumerate() {
            if stage.summary.trim().is_empty() {
                errs.push(format!("stage {i} has empty summary"));
            }
        }

        for cve in &self.cve_ids {
            if !CVE_RE.is_match(cve) {
                errs.push(format!("bad cve id '{cve}'"));
            }
        }

        if self.detection.attack_techniques.is_empty() {
            errs.push("no attack techniques".into());
        }
        for tech in &self.detection.attack_techniques {
            if !ATTACK_RE.is_match(tech) {
                errs.push(format!("bad attack technique '{tech}'"));
            }
        }

        if self.tech_stack.is_empty() {
            errs.push("tech_stack is empty".into());
        }
        for tech in &self.tech_stack {
            if tech.product.trim().is_empty() {
                errs.push("tech_stack entry has empty product".into());
            }
        }

        if !self.references.iter().any(|r| r.starts_with("https://")) {
            errs.push("no https reference".into());
        }

        if self.safety.weaponized {
            errs.push("safety.weaponized must be false".into());
        }
        if !matches!(self.safety.authorization.trim(), "required" | "recommended") {
            errs.push(format!(
                "safety.authorization '{}' not in {{required, recommended}}",
                self.safety.authorization
            ));
        }

        errs
    }
}

/// Loaded corpus plus per-path problems.
#[derive(Debug, Default, Clone)]
pub struct AttackChainKb {
    chains: Vec<AttackChain>,
    errors: Vec<String>,
}

impl AttackChainKb {
    /// Default corpus path: `<repo>/data/attack_chains` via `CARGO_MANIFEST_DIR`.
    pub fn default_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(DEFAULT_CORPUS)
    }

    /// Load every `*.yaml`/`*.yml` below `dir` (recursively). Missing or
    /// unreadable directory yields an empty KB, not an error.
    ///
    /// Files that fail to parse, fail [`AttackChain::validate`], repeat an id, or
    /// repeat a `(product, cve)` pair are dropped and the reason recorded in
    /// [`Self::errors`].
    pub fn load_dir(dir: &Path) -> Self {
        let mut kb = AttackChainKb::default();
        let mut files = Vec::new();
        collect_yaml_files(dir, &mut files);
        files.sort();

        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        let mut seen_pairs: BTreeMap<(String, String), String> = BTreeMap::new();

        for path in files {
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    kb.errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let chain: AttackChain = match deep_eye_core::yaml::from_str(&text)
                .and_then(deep_eye_core::yaml::from_value::<AttackChain>)
            {
                Ok(c) => c,
                Err(e) => {
                    kb.errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let defects = chain.validate();
            if !defects.is_empty() {
                kb.errors
                    .push(format!("{}: {}", path.display(), defects.join("; ")));
                continue;
            }
            if !seen_ids.insert(chain.id.clone()) {
                kb.errors
                    .push(format!("{}: duplicate id '{}'", path.display(), chain.id));
                continue;
            }

            let mut clash = None;
            for tech in &chain.tech_stack {
                let product = tech.product.to_lowercase();
                for cve in &chain.cve_ids {
                    let key = (product.clone(), cve.clone());
                    if let Some(owner) = seen_pairs.get(&key) {
                        clash = Some(format!(
                            "{}: duplicate (tech, cve) pair ({}, {cve}) already in '{owner}'",
                            path.display(),
                            tech.product
                        ));
                        break;
                    }
                }
                if clash.is_some() {
                    break;
                }
            }
            if let Some(err) = clash {
                kb.errors.push(err);
                continue;
            }
            for tech in &chain.tech_stack {
                for cve in &chain.cve_ids {
                    seen_pairs.insert((tech.product.to_lowercase(), cve.clone()), chain.id.clone());
                }
            }
            kb.chains.push(chain);
        }
        kb
    }

    /// Load the repository corpus. Empty KB (no error) when it is absent.
    pub fn load_default() -> Self {
        Self::load_dir(&Self::default_dir())
    }

    /// Loaded entries, in file-path order.
    pub fn chains(&self) -> &[AttackChain] {
        &self.chains
    }

    /// Problems encountered while loading (dropped files, duplicates).
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// Chains whose tech stack mentions `needle` (case-insensitive substring on
    /// product or vendor).
    pub fn by_tech(&self, needle: &str) -> Vec<&AttackChain> {
        let needle = needle.trim().to_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }
        self.chains
            .iter()
            .filter(|c| {
                c.tech_stack.iter().any(|t| {
                    t.product.to_lowercase().contains(&needle)
                        || t.vendor
                            .as_deref()
                            .is_some_and(|v| v.to_lowercase().contains(&needle))
                })
            })
            .collect()
    }

    /// Chains referencing `cve` (case-insensitive).
    pub fn by_cve(&self, cve: &str) -> Vec<&AttackChain> {
        let cve = cve.trim();
        self.chains
            .iter()
            .filter(|c| c.cve_ids.iter().any(|id| id.eq_ignore_ascii_case(cve)))
            .collect()
    }

    /// Chains in `category`.
    pub fn by_category(&self, category: Category) -> Vec<&AttackChain> {
        self.chains
            .iter()
            .filter(|c| c.category == category)
            .collect()
    }

    /// Chains whose tech stack matches a technology commonly exposed on `port`
    /// (offline port table, e.g. 6379 -> redis -> Redis chains).
    pub fn by_port(&self, port: u16) -> Vec<&AttackChain> {
        let mut out: Vec<&AttackChain> = Vec::new();
        for tech in deep_eye_core::tech::port_technologies(port) {
            for chain in self.by_tech(tech) {
                if !out.iter().any(|c| c.id == chain.id) {
                    out.push(chain);
                }
            }
        }
        out
    }

    /// Chains tagging `technique`, or any sub-technique of it (`T1190` matches
    /// `T1190.001`).
    pub fn by_attack_technique(&self, technique: &str) -> Vec<&AttackChain> {
        let q = technique.trim().to_ascii_uppercase();
        if q.is_empty() {
            return Vec::new();
        }
        let prefix = format!("{q}.");
        self.chains
            .iter()
            .filter(|c| {
                c.detection.attack_techniques.iter().any(|t| {
                    let t = t.trim().to_ascii_uppercase();
                    t == q || t.starts_with(&prefix)
                })
            })
            .collect()
    }

    /// Intersect the optional CLI filters. `None` on all three returns every
    /// chain. Empty `tech`/`cve` strings match nothing (same as the single-key
    /// queries).
    pub fn filter(
        &self,
        tech: Option<&str>,
        cve: Option<&str>,
        category: Option<Category>,
    ) -> Vec<&AttackChain> {
        let tech_hits: Option<BTreeSet<&str>> =
            tech.map(|t| self.by_tech(t).into_iter().map(|c| c.id.as_str()).collect());
        let cve_hits: Option<BTreeSet<&str>> =
            cve.map(|c| self.by_cve(c).into_iter().map(|c| c.id.as_str()).collect());
        self.chains
            .iter()
            .filter(|chain| {
                tech_hits
                    .as_ref()
                    .is_none_or(|ids| ids.contains(chain.id.as_str()))
                    && cve_hits
                        .as_ref()
                        .is_none_or(|ids| ids.contains(chain.id.as_str()))
                    && category.is_none_or(|cat| chain.category == cat)
            })
            .collect()
    }

    /// Number of loaded chains.
    pub fn len(&self) -> usize {
        self.chains.len()
    }

    /// True when nothing was loaded.
    pub fn is_empty(&self) -> bool {
        self.chains.is_empty()
    }

    /// Chain counts per category (only populated categories).
    pub fn categories(&self) -> BTreeMap<Category, usize> {
        let mut counts = BTreeMap::new();
        for chain in &self.chains {
            *counts.entry(chain.category).or_insert(0) += 1;
        }
        counts
    }
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_files(&path, out);
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yaml" | "yml")
        ) {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_yaml(id: &str) -> String {
        format!(
            r#"
id: {id}
name: Sample chain
category: web-framework
tech_stack:
  - product: Spring Framework
cve_ids: [CVE-2022-22965]
stages:
  - phase: initial-access
    summary: Reach the exposed endpoint
detection:
  attack_techniques: [T1190]
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2022-22965
safety:
  authorization: required
  weaponized: false
"#
        )
    }

    #[test]
    fn category_names_match_doc() {
        assert_eq!(Category::CiCd.as_str(), "ci-cd");
        assert_eq!("ai-llm".parse::<Category>(), Ok(Category::AiLlm));
        assert!("nope".parse::<Category>().is_err());
        assert_eq!(Category::ALL.len(), 15);
    }

    #[test]
    fn valid_chain_passes() {
        let chain: AttackChain = deep_eye_core::yaml::from_str(&chain_yaml("ac-0001-sample"))
            .and_then(deep_eye_core::yaml::from_value)
            .expect("parse");
        assert_eq!(chain.validate(), Vec::<String>::new());
        assert_eq!(chain.stages[0].phase, Phase::InitialAccess);
    }

    #[test]
    fn validate_rejects_defects() {
        let mut chain: AttackChain = deep_eye_core::yaml::from_str(&chain_yaml("ac-0002-sample"))
            .and_then(deep_eye_core::yaml::from_value)
            .expect("parse");

        chain.safety.weaponized = true;
        assert!(chain.validate().iter().any(|e| e.contains("weaponized")));

        chain.safety.weaponized = false;
        chain.cve_ids = vec!["CVE-22-1".into()];
        assert!(chain.validate().iter().any(|e| e.contains("bad cve")));

        chain.cve_ids.clear();
        chain.stages.clear();
        assert!(chain.validate().iter().any(|e| e.contains("no stages")));

        chain.stages = vec![Stage {
            phase: Phase::Recon,
            summary: " ".into(),
            observables: vec![],
        }];
        assert!(chain.validate().iter().any(|e| e.contains("empty summary")));

        chain.stages[0].summary = "ok".into();
        chain.references = vec!["http://example.com".into()];
        assert!(chain
            .validate()
            .iter()
            .any(|e| e.contains("https reference")));

        chain.references = vec!["https://example.com".into()];
        chain.detection.attack_techniques = vec!["1190".into()];
        assert!(chain
            .validate()
            .iter()
            .any(|e| e.contains("bad attack technique")));

        chain.detection.attack_techniques = vec!["T1190".into()];
        chain.id = "0003-sample".into();
        assert!(chain.validate().iter().any(|e| e.contains("ac-")));
    }
}
