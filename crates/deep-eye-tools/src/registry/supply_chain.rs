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
    ToolMetadata {
        name: "trivy",
        binary: "trivy",
        category: "supply_chain",
        description: "Container/filesystem/IaC vulnerability scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "syft",
        binary: "syft",
        category: "supply_chain",
        description: "SBOM generation for images and directories.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "cosign",
        binary: "cosign",
        category: "supply_chain",
        description: "Container signature verification.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "cargo-audit",
        binary: "cargo-audit",
        category: "supply_chain",
        description: "RustSec advisory audit for Cargo.lock.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "bandit",
        binary: "bandit",
        category: "supply_chain",
        description: "Python static security analysis.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "skopeo",
        binary: "skopeo",
        category: "supply_chain",
        description: "Inspect remote container images without a daemon.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["inspect"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 180,
    },
];
