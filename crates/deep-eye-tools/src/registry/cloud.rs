//! cloud tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const CLOUD: &[ToolMetadata] = &[
    ToolMetadata {
        name: "kubectl",
        binary: "kubectl",
        category: "cloud",
        description: "Kubernetes API client for authorized posture checks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["version", "--client"],
        target_flag: None,
        version_args: &["version", "--client"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "azurehound",
        binary: "AzureHound",
        category: "cloud",
        description: "Azure/Entra ID data collector for BloodHound.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "cloud-enum",
        binary: "cloud_enum",
        category: "cloud",
        description: "Multi-cloud public bucket and domain enumeration.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "pacu",
        binary: "pacu",
        category: "cloud",
        description: "AWS exploitation framework (authorized accounts).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "s3scanner",
        binary: "s3scanner",
        category: "cloud",
        description: "Find open or misconfigured S3 buckets.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["scan"],
        target_flag: Some("--bucket"),
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "peirates",
        binary: "peirates",
        category: "cloud",
        description: "Kubernetes service-account abuse and pod escape assessment.",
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
