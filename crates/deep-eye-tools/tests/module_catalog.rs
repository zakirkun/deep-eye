//! Ensures host/container tools are auto-registered in the module catalog.

use deep_eye_core::ModuleRegistry;
use deep_eye_tools::container::TOOL_REGISTRY;

#[test]
fn every_container_tool_is_registered() {
    let registry = ModuleRegistry::new();
    let ids = registry.ids();
    for meta in TOOL_REGISTRY {
        let id = format!("container_{}", meta.name);
        assert!(
            ids.contains(id.as_str()),
            "missing module registration for {id}: {ids:?}"
        );
        let desc = registry.get(&id).expect("descriptor");
        assert!(desc
            .capabilities
            .contains(deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI));
    }
    assert!(ids.contains("scope_check"));
    assert!(ids.contains("http_get"));
    assert!(
        registry.duplicate_ids().is_empty(),
        "duplicates: {:?}",
        registry.duplicate_ids()
    );
}
