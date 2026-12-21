//! network tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const NETWORK: &[ToolMetadata] = &[
    ToolMetadata {
        name: "nmap",
        binary: "nmap",
        category: "network",
        description: "Port and service scan.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 900,
    },
    ToolMetadata {
        name: "naabu",
        binary: "naabu",
        category: "network",
        description: "Fast port scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-host"),
        version_args: &["-version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "socat",
        binary: "socat",
        category: "network",
        description: "Relay and socket utility for controlled tests.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-V"],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "ncat",
        binary: "ncat",
        category: "network",
        description: "Netcat from the nmap project.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "dsniff",
        binary: "dsniff",
        category: "network",
        description: "Credential sniffing in isolated authorized labs only.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "ettercap",
        binary: "ettercap",
        category: "network",
        description: "MITM framework for isolated lab traffic analysis.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-v"],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "proxychains4",
        binary: "proxychains4",
        category: "network",
        description: "Route traffic through an authorized proxy chain.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--help"],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 120,
    },
];
