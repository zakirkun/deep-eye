//! credentials tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const CREDENTIALS: &[ToolMetadata] = &[
    ToolMetadata {
        name: "hashcat",
        binary: "hashcat",
        category: "credentials",
        description: "Offline password hash cracking (authorized).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "hydra",
        binary: "hydra",
        category: "credentials",
        description: "Online credential testing against authorized services.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "medusa",
        binary: "medusa",
        category: "credentials",
        description: "Parallel credential testing (authorized).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "ncrack",
        binary: "ncrack",
        category: "credentials",
        description: "Network credential testing (authorized).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "crunch",
        binary: "crunch",
        category: "credentials",
        description: "Wordlist generation.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::WRITES_FILES),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "cewl",
        binary: "cewl",
        category: "credentials",
        description: "Wordlist generation from authorized sites.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "trufflehog",
        binary: "trufflehog",
        category: "credentials",
        description: "Verified secret scanning across repos/filesystems.",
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
        name: "sprayhound",
        binary: "sprayhound",
        category: "credentials",
        description: "Password spraying against AD accounts.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "patator",
        binary: "patator",
        category: "credentials",
        description: "Multi-protocol brute-force and fuzzing harness (authorized testing).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 300,
    },
];
