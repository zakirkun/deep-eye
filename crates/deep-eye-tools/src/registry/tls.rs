//! tls tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const TLS: &[ToolMetadata] = &[
    ToolMetadata {
        name: "openssl",
        binary: "openssl",
        category: "tls",
        description: "TLS/crypto toolkit.",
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
        name: "testssl",
        binary: "testssl",
        category: "tls",
        description: "TLS/SSL configuration testing.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "sslscan",
        binary: "sslscan",
        category: "tls",
        description: "TLS cipher and protocol scan.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "sslyze",
        binary: "sslyze",
        category: "tls",
        description: "Modern TLS configuration scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "tlssled",
        binary: "tlssled",
        category: "tls",
        description: "TLS/SSL security assessment wrapper.",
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
        name: "sslsplit",
        binary: "sslsplit",
        category: "tls",
        description: "TLS interception in isolated authorized labs.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
];
