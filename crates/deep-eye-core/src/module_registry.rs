//! Auto-registering module registry.
//!
//! Every pentest/defensive module declares itself next to its code with
//! [`register_module!`]. Registration is link-time (`inventory`), so there is no
//! hand-maintained central list: adding a module is one macro call.
//!
//! Skills and the agent query [`ModuleRegistry`] to discover what exists:
//! which modules are checks, pipeline services, container tools, skills or MCP
//! servers, and what each needs (container, network, LLM, untrusted input).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// What a registered module is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    /// A vulnerability/security check (engine dispatch name).
    Check,
    /// A pipeline service (auth, OAST, OpenAPI ingest, compliance, ...).
    Pipeline,
    /// An external tool wrapper run inside the Kali container.
    Tool,
    /// A SKILL.md skill.
    Skill,
    /// An MCP server/client integration.
    Mcp,
}

impl ModuleKind {
    /// All kinds, in declaration order.
    pub const ALL: [ModuleKind; 5] = [
        ModuleKind::Check,
        ModuleKind::Pipeline,
        ModuleKind::Tool,
        ModuleKind::Skill,
        ModuleKind::Mcp,
    ];

    /// Stable lowercase name used in docs and serialized output.
    pub fn as_str(self) -> &'static str {
        match self {
            ModuleKind::Check => "check",
            ModuleKind::Pipeline => "pipeline",
            ModuleKind::Tool => "tool",
            ModuleKind::Skill => "skill",
            ModuleKind::Mcp => "mcp",
        }
    }
}

/// What a module needs or how it may be used (bit flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ModuleCapability(u32);

impl ModuleCapability {
    /// Runs external binaries in the Kali container.
    pub const NEEDS_CONTAINER_KALI: ModuleCapability = ModuleCapability(1 << 0);
    /// Makes outbound network requests to the target.
    pub const NEEDS_NETWORK: ModuleCapability = ModuleCapability(1 << 1);
    /// Works with no network and no container.
    pub const OFFLINE: ModuleCapability = ModuleCapability(1 << 2);
    /// Calls an LLM provider.
    pub const NEEDS_LLM: ModuleCapability = ModuleCapability(1 << 3);
    /// Parses attacker-controlled input (target responses, files, payloads).
    pub const READS_UNTRUSTED_INPUT: ModuleCapability = ModuleCapability(1 << 4);
    /// Sends no attack payloads; safe in passive mode.
    pub const PASSIVE_ONLY: ModuleCapability = ModuleCapability(1 << 5);
    /// Writes files (evidence, images, wordlists) inside the container.
    pub const WRITES_FILES: ModuleCapability = ModuleCapability(1 << 6);
    /// No capabilities.
    pub const NONE: ModuleCapability = ModuleCapability(0);

    /// True when every flag in `other` is set.
    pub fn contains(self, other: ModuleCapability) -> bool {
        self.0 & other.0 == other.0
    }

    /// Combine flags (usable in const context).
    pub const fn union(self, other: ModuleCapability) -> ModuleCapability {
        ModuleCapability(self.0 | other.0)
    }

    /// Raw bits.
    pub fn bits(self) -> u32 {
        self.0
    }
}

impl std::ops::BitOr for ModuleCapability {
    type Output = ModuleCapability;
    fn bitor(self, rhs: ModuleCapability) -> ModuleCapability {
        ModuleCapability(self.0 | rhs.0)
    }
}

/// One module, registered at link time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleDescriptor {
    /// Unique stable id, e.g. `sql_injection` or `container_nmap`.
    pub id: &'static str,
    /// What the module is.
    pub kind: ModuleKind,
    /// One-line human description.
    pub description: &'static str,
    /// Optional feature gate (config key or cargo feature) that enables it.
    pub feature_gate: Option<&'static str>,
    /// What it needs / how it may run.
    pub capabilities: ModuleCapability,
    /// Crate that owns the implementation.
    pub owner_crate: &'static str,
}

inventory::collect!(ModuleDescriptor);

/// Register one module. Call next to the implementation.
#[macro_export]
macro_rules! register_module {
    ($id:expr, $kind:expr, $description:expr, $capabilities:expr, $owner:expr $(,)?) => {
        $crate::register_module! { $id, $kind, $description, None, $capabilities, $owner }
    };
    ($id:expr, $kind:expr, $description:expr, $gate:expr, $capabilities:expr, $owner:expr $(,)?) => {
        $crate::inventory::submit! {
            $crate::ModuleDescriptor {
                id: $id,
                kind: $kind,
                description: $description,
                feature_gate: $gate,
                capabilities: $capabilities,
                owner_crate: $owner,
            }
        }
    };
}

/// Queryable view over every linked [`ModuleDescriptor`].
#[derive(Debug, Default, Clone)]
pub struct ModuleRegistry;

impl ModuleRegistry {
    /// Empty registry handle; descriptors are read from the link-time collection.
    pub fn new() -> Self {
        Self
    }

    /// Every registered module, sorted by id then kind.
    pub fn list(&self) -> Vec<&'static ModuleDescriptor> {
        let mut modules: Vec<_> = inventory::iter::<ModuleDescriptor>.into_iter().collect();
        modules.sort_by(|a, b| a.id.cmp(b.id).then(a.kind.cmp(&b.kind)));
        modules
    }

    /// The module registered under `id`, if any.
    pub fn get(&self, id: &str) -> Option<&'static ModuleDescriptor> {
        inventory::iter::<ModuleDescriptor>
            .into_iter()
            .find(|m| m.id == id)
    }

    /// Modules of one kind, sorted by id.
    pub fn by_kind(&self, kind: ModuleKind) -> Vec<&'static ModuleDescriptor> {
        self.list().into_iter().filter(|m| m.kind == kind).collect()
    }

    /// Modules that have every capability in `required`.
    pub fn by_capability(&self, required: ModuleCapability) -> Vec<&'static ModuleDescriptor> {
        self.list()
            .into_iter()
            .filter(|m| m.capabilities.contains(required))
            .collect()
    }

    /// All registered ids, deduplicated and sorted.
    pub fn ids(&self) -> BTreeSet<&'static str> {
        self.list().into_iter().map(|m| m.id).collect()
    }

    /// Ids registered more than once (with different descriptors or not).
    pub fn duplicate_ids(&self) -> Vec<&'static str> {
        let mut seen = BTreeSet::new();
        let mut dups = BTreeSet::new();
        for m in inventory::iter::<ModuleDescriptor> {
            if !seen.insert(m.id) {
                dups.insert(m.id);
            }
        }
        dups.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_capabilities_compose() {
        let caps = ModuleCapability::NEEDS_CONTAINER_KALI | ModuleCapability::NEEDS_NETWORK;
        assert!(caps.contains(ModuleCapability::NEEDS_NETWORK));
        assert!(!caps.contains(ModuleCapability::OFFLINE));
        let roundtrip: ModuleCapability =
            serde_json::from_str(&serde_json::to_string(&caps).unwrap()).unwrap();
        assert_eq!(roundtrip, caps);
        assert_eq!(ModuleKind::ALL.len(), 5);
        assert_eq!(ModuleKind::Tool.as_str(), "tool");
    }

    #[test]
    fn registry_lookup_roundtrip() {
        register_module!(
            "registry_selftest_module",
            ModuleKind::Pipeline,
            "self-test descriptor",
            ModuleCapability::OFFLINE,
            "deep-eye-core",
        );
        let registry = ModuleRegistry::new();
        let found = registry
            .get("registry_selftest_module")
            .expect("registered");
        assert_eq!(found.kind, ModuleKind::Pipeline);
        assert!(registry.ids().contains("registry_selftest_module"));
        assert!(registry
            .by_kind(ModuleKind::Pipeline)
            .iter()
            .any(|m| m.id == found.id));
        assert!(registry
            .by_capability(ModuleCapability::OFFLINE)
            .iter()
            .any(|m| m.id == found.id));
        assert!(registry.get("no_such_module_xyz").is_none());
    }
}
