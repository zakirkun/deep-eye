//! Curated container tool registry invariants.

use deep_eye_core::ModuleCapability;
use deep_eye_tools::container::{tool_specs, TOOL_REGISTRY};
use std::collections::BTreeSet;

const VALID_CATEGORIES: &[&str] = &[
    "recon",
    "web",
    "network",
    "active_directory",
    "tls",
    "cloud",
    "supply_chain",
    "forensics",
    "malware",
    "hardening",
    "credentials",
    "wireless",
    "mobile",
    "utility",
];

#[test]
fn registry_has_at_least_116_tools_and_unique_ids() {
    assert!(
        TOOL_REGISTRY.len() >= 116,
        "expected >=116 tools, found {}",
        TOOL_REGISTRY.len()
    );
    let mut names = BTreeSet::new();
    let mut binaries = BTreeSet::new();
    for t in TOOL_REGISTRY {
        assert!(names.insert(t.name), "duplicate tool name {}", t.name);
        assert!(
            binaries.insert(format!("{}:{}", t.category, t.binary)),
            "duplicate binary {} in category {}",
            t.binary,
            t.category
        );
        assert!(!t.binary.trim().is_empty(), "{} has empty binary", t.name);
    }
}

#[test]
fn categories_are_valid_and_populated() {
    for t in TOOL_REGISTRY {
        assert!(
            VALID_CATEGORIES.contains(&t.category),
            "{} has invalid category {}",
            t.name,
            t.category
        );
    }
    for cat in VALID_CATEGORIES {
        let n = TOOL_REGISTRY.iter().filter(|t| t.category == *cat).count();
        assert!(n > 0, "category {cat} has no tools");
    }
}

#[test]
fn network_tools_carry_flag_and_capability() {
    for t in TOOL_REGISTRY {
        assert!(
            t.capabilities
                .contains(ModuleCapability::NEEDS_CONTAINER_KALI),
            "{} missing container capability",
            t.name
        );
        if t.needs_network {
            assert!(
                t.capabilities.contains(ModuleCapability::NEEDS_NETWORK),
                "{} is network-required but lacks the capability flag",
                t.name
            );
        }
        assert!(
            !t.version_args.is_empty(),
            "{} needs version_args for the offline smoke test",
            t.name
        );
        assert!(t.timeout_secs > 0, "{} has zero timeout", t.name);
    }
}

#[test]
fn specs_are_container_backed_without_host_fallback() {
    let specs = tool_specs();
    assert_eq!(specs.len(), TOOL_REGISTRY.len());
    for s in specs {
        assert_eq!(s.runtime, "docker-kali");
        assert!(s.container_backed);
    }
}
