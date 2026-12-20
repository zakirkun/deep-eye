//! Registry API over descriptors registered by this test binary.

use deep_eye_core::{
    register_module, ModuleCapability, ModuleDescriptor, ModuleKind, ModuleRegistry,
};

register_module!(
    "test_offline_service",
    ModuleKind::Pipeline,
    "offline test service",
    ModuleCapability::OFFLINE,
    "deep-eye-core",
);
register_module!(
    "test_llm_service",
    ModuleKind::Pipeline,
    "llm test service",
    Some("ai.enabled"),
    ModuleCapability::NEEDS_LLM,
    "deep-eye-core",
);
register_module!(
    "test_tool",
    ModuleKind::Tool,
    "container test tool",
    ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools",
);

#[test]
fn descriptor_fields_roundtrip() {
    let registry = ModuleRegistry::new();
    let d = registry.get("test_llm_service").expect("registered");
    assert_eq!(d.kind, ModuleKind::Pipeline);
    assert_eq!(d.feature_gate, Some("ai.enabled"));
    assert_eq!(d.owner_crate, "deep-eye-core");
    assert!(d.capabilities.contains(ModuleCapability::NEEDS_LLM));
    assert!(!d.capabilities.contains(ModuleCapability::OFFLINE));
}

#[test]
fn by_kind_and_by_capability() {
    let registry = ModuleRegistry::new();
    let tools = registry.by_kind(ModuleKind::Tool);
    assert_eq!(
        tools,
        vec![&ModuleDescriptor {
            id: "test_tool",
            kind: ModuleKind::Tool,
            description: "container test tool",
            feature_gate: None,
            capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
                .union(ModuleCapability::NEEDS_NETWORK),
            owner_crate: "deep-eye-tools",
        }]
    );
    let offline: Vec<&str> = registry
        .by_capability(ModuleCapability::OFFLINE)
        .iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(offline, vec!["test_offline_service"]);
    let kali_net = registry.by_capability(
        ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::NEEDS_NETWORK),
    );
    assert_eq!(kali_net.len(), 1);
}

#[test]
fn ids_sorted_unique_and_no_duplicates() {
    let registry = ModuleRegistry::new();
    let ids = registry.ids();
    assert_eq!(ids.len(), 3);
    assert!(ids.contains("test_offline_service"));
    assert_eq!(registry.duplicate_ids(), Vec::<&str>::new());
    assert!(registry.get("absent").is_none());
}

#[test]
fn list_is_sorted_by_id() {
    let registry = ModuleRegistry::new();
    let ids: Vec<&str> = registry.list().iter().map(|m| m.id).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
}
