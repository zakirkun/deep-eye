//! mobile tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const MOBILE: &[ToolMetadata] = &[
    ToolMetadata {
        name: "adb",
        binary: "adb",
        category: "mobile",
        description: "Android Debug Bridge (authorized test devices).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["version"],
        target_flag: None,
        version_args: &["version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "fastboot",
        binary: "fastboot",
        category: "mobile",
        description: "Android fastboot client (authorized devices).",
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
        name: "apktool",
        binary: "apktool",
        category: "mobile",
        description: "APK decode/rebuild.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "jadx",
        binary: "jadx",
        category: "mobile",
        description: "Dex to Java decompiler.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "d2j-dex2jar",
        binary: "d2j-dex2jar",
        category: "mobile",
        description: "Dex to jar converter (dex2jar).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--help"],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "ideviceinfo",
        binary: "ideviceinfo",
        category: "mobile",
        description: "iOS device info (libimobiledevice-utils).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "ifuse",
        binary: "ifuse",
        category: "mobile",
        description: "iOS filesystem mount (authorized devices).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "plistutil",
        binary: "plistutil",
        category: "mobile",
        description: "Plist conversion (libplist-utils).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 30,
    },
];
