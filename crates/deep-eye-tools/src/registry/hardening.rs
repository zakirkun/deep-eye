//! hardening tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const HARDENING: &[ToolMetadata] = &[
    ToolMetadata {
        name: "lynis",
        binary: "lynis",
        category: "hardening",
        description: "Host hardening audit.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "chkrootkit",
        binary: "chkrootkit",
        category: "hardening",
        description: "Rootkit detection.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-V"],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "rkhunter",
        binary: "rkhunter",
        category: "hardening",
        description: "Rootkit and hardening checks.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "aide",
        binary: "aide",
        category: "hardening",
        description: "File integrity monitoring.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "suricata",
        binary: "suricata",
        category: "hardening",
        description: "IDS/IPS rule validation and pcap replay.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "zeek",
        binary: "zeek",
        category: "hardening",
        description: "Network security monitor for pcap analysis.",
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
        name: "snort",
        binary: "snort",
        category: "hardening",
        description: "Snort IDS rule check and pcap replay.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 600,
    },
];
