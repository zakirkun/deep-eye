//! cloud tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const CLOUD: &[ToolMetadata] = &[ToolMetadata {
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
}];
