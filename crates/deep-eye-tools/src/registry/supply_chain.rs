//! supply_chain tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const SUPPLY_CHAIN: &[ToolMetadata] = &[
    ToolMetadata {
        name: "grype",
        binary: "grype",
        category: "supply_chain",
        description: "Container/filesystem vulnerability scanner (offline DB).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["version"],
        target_flag: None,
        version_args: &["version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "gitleaks",
        binary: "gitleaks",
        category: "supply_chain",
        description: "Secret scanning for repositories.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["version"],
        target_flag: None,
        version_args: &["version"],
        timeout_secs: 300,
    },
];
