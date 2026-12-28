//! forensics tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const FORENSICS: &[ToolMetadata] = &[
    ToolMetadata {
        name: "fls",
        binary: "fls",
        category: "forensics",
        description: "List files in a disk image (sleuthkit).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-V"],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "dc3dd",
        binary: "dc3dd",
        category: "forensics",
        description: "Forensic imaging with hashing.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::WRITES_FILES),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "ddrescue",
        binary: "dd_rescue",
        category: "forensics",
        description: "Data recovery and imaging.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::WRITES_FILES),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "foremost",
        binary: "foremost",
        category: "forensics",
        description: "File carving from images.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-V"],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "scalpel",
        binary: "scalpel",
        category: "forensics",
        description: "File carving with configurable headers.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "ewfinfo",
        binary: "ewfinfo",
        category: "forensics",
        description: "EWF/E01 image metadata (ewf-tools).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-V"],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "affinfo",
        binary: "affinfo",
        category: "forensics",
        description: "AFF image information (afflib-tools).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "chntpw",
        binary: "chntpw",
        category: "forensics",
        description: "Offline Windows registry/SAM editing (authorized).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "regripper",
        binary: "regripper",
        category: "forensics",
        description: "Windows registry artifact parser (regripper).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "binwalk",
        binary: "binwalk",
        category: "forensics",
        description: "Firmware and embedded file analysis.",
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
        name: "file",
        binary: "file",
        category: "forensics",
        description: "File type identification.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "xxd",
        binary: "xxd",
        category: "forensics",
        description: "Hex dump utility.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-v"],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "exiftool",
        binary: "exiftool",
        category: "forensics",
        description: "Metadata extraction (libimage-exiftool-perl).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-ver"],
        target_flag: None,
        version_args: &["-ver"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "testdisk",
        binary: "testdisk",
        category: "forensics",
        description: "Partition recovery and analysis.",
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
        name: "photorec",
        binary: "photorec",
        category: "forensics",
        description: "File recovery from media.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["/version"],
        target_flag: None,
        version_args: &["/version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "rmlint",
        binary: "rmlint",
        category: "forensics",
        description: "Duplicate/lint file analysis for triage.",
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
        name: "hashdeep",
        binary: "hashdeep",
        category: "forensics",
        description: "Recursive hashing for evidence integrity.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-V"],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "tshark",
        binary: "tshark",
        category: "forensics",
        description: "Packet capture analysis (Wireshark CLI).",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-v"],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "tcpdump",
        binary: "tcpdump",
        category: "forensics",
        description: "Packet capture.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "tcpflow",
        binary: "tcpflow",
        category: "forensics",
        description: "TCP stream reconstruction.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "ngrep",
        binary: "ngrep",
        category: "forensics",
        description: "Network grep for packet payloads.",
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
        name: "plaso",
        binary: "log2timeline.py",
        category: "forensics",
        description: "Super-timeline generation from disk images.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 900,
    },
    ToolMetadata {
        name: "chainsaw",
        binary: "chainsaw",
        category: "forensics",
        description: "Rapid Windows event log hunting.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 600,
    },
];
