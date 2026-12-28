//! utility tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const UTILITY: &[ToolMetadata] = &[
    ToolMetadata {
        name: "curl",
        binary: "curl",
        category: "utility",
        description: "HTTP client.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-sS", "--max-time", "20"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "jq",
        binary: "jq",
        category: "utility",
        description: "JSON processor.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "zip",
        binary: "zip",
        category: "utility",
        description: "Archive utility.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::WRITES_FILES),
        base_args: &["-v"],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "unzip",
        binary: "unzip",
        category: "utility",
        description: "Archive extraction.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-v"],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "xz",
        binary: "xz",
        category: "utility",
        description: "Compression utility.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::WRITES_FILES),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "searchsploit",
        binary: "searchsploit",
        category: "utility",
        description: "Search the local Exploit-DB metadata index.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "httpie",
        binary: "http",
        category: "utility",
        description: "Human-friendly HTTP client for crafted API requests.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "hashid",
        binary: "hashid",
        category: "utility",
        description: "Identify hash types from hash strings.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "checksec",
        binary: "checksec",
        category: "utility",
        description: "Inspect ELF binary mitigations (NX, PIE, RELRO, canary).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
];
