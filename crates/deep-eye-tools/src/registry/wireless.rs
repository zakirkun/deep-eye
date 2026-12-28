//! wireless tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const WIRELESS: &[ToolMetadata] = &[
    ToolMetadata {
        name: "aircrack-ng",
        binary: "aircrack-ng",
        category: "wireless",
        description: "Wireless security testing (authorized/lab only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--help"],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "wifite",
        binary: "wifite",
        category: "wireless",
        description: "Wireless audit automation (authorized/lab only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--help"],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "reaver",
        binary: "reaver",
        category: "wireless",
        description: "WPS testing (authorized/lab only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "bully",
        binary: "bully",
        category: "wireless",
        description: "WPS testing (authorized/lab only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "pixiewps",
        binary: "pixiewps",
        category: "wireless",
        description: "WPS offline attack helper (authorized/lab only).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "hcxdumptool",
        binary: "hcxdumptool",
        category: "wireless",
        description: "802.11 capture tool (authorized/lab only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "hcxpcapngtool",
        binary: "hcxpcapngtool",
        category: "wireless",
        description: "Capture conversion for wireless audit (hcxtools).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "kismet",
        binary: "kismet",
        category: "wireless",
        description: "Wireless/network detector (authorized/lab only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
];
