//! Registry behavior over the engine's auto-registered modules.

use deep_eye_core::{ModuleCapability, ModuleKind, ModuleRegistry};

fn registry() -> ModuleRegistry {
    // Container tool descriptors live next to their implementation in deep-eye-tools;
    // reference them so the linker keeps the registration object file in this test binary.
    let _ = deep_eye_tools::container::TOOL_REGISTRY.len();
    deep_eye_engine::modules::registry()
}

const EXPECTED: &[&str] = &[
    "sql_injection",
    "xss",
    "cors_csp",
    "jwt_deep",
    "openapi_ingest",
    "oast_server",
    "secrets_scanning",
    "compliance_mapping",
    "notify_webhooks",
    "recon",
    "container_nmap",
    "container_nuclei",
];

#[test]
fn expected_modules_registered() {
    let registry = registry();
    for id in EXPECTED {
        assert!(registry.get(id).is_some(), "missing module {id}");
    }
}

#[test]
fn no_duplicate_ids() {
    let registry = registry();
    assert_eq!(registry.duplicate_ids(), Vec::<&str>::new());
}

#[test]
fn container_tools_need_kali_and_network() {
    let registry = registry();
    let tools: Vec<_> = registry
        .by_kind(ModuleKind::Tool)
        .into_iter()
        .filter(|m| m.id.starts_with("container_"))
        .collect();
    assert_eq!(tools.len(), 16);
    let kali = ModuleCapability::NEEDS_CONTAINER_KALI | ModuleCapability::NEEDS_NETWORK;
    for tool in tools {
        assert!(
            tool.capabilities.contains(kali),
            "{} lacks kali/network",
            tool.id
        );
        assert!(tool.id.starts_with("container_"), "{}", tool.id);
    }
}

#[test]
fn passive_checks_are_tagged_passive() {
    let registry = registry();
    let passive = registry.by_capability(ModuleCapability::PASSIVE_ONLY);
    let ids: Vec<&str> = passive.iter().map(|m| m.id).collect();
    for id in ["cors_csp", "jwt_deep", "secret_scanning"] {
        assert!(ids.contains(&id), "{id} not passive");
    }
    assert!(
        !ids.contains(&"sql_injection"),
        "sql_injection must stay active"
    );
    assert!(!ids.contains(&"xss"), "xss must stay active");
}

#[test]
fn llm_modules_need_llm() {
    let registry = registry();
    let llm = registry.by_capability(ModuleCapability::NEEDS_LLM);
    let ids: Vec<&str> = llm.iter().map(|m| m.id).collect();
    assert!(ids.contains(&"ai_triage"));
    assert!(ids.contains(&"ai_payloads"));
}

#[test]
fn unknown_id_is_none() {
    assert!(registry().get("does_not_exist_xyz").is_none());
}

#[test]
fn kinds_are_populated() {
    let registry = registry();
    assert!(!registry.by_kind(ModuleKind::Check).is_empty());
    assert!(!registry.by_kind(ModuleKind::Pipeline).is_empty());
    assert!(!registry.by_kind(ModuleKind::Tool).is_empty());
    assert!(registry.by_kind(ModuleKind::Skill).is_empty());
    assert!(registry.by_kind(ModuleKind::Mcp).is_empty());
}

#[test]
fn check_ids_match_engine_dispatch() {
    // Source of truth: `has("...")` in engine.rs.
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/engine.rs"))
        .expect("engine.rs");
    let mut dispatch = std::collections::BTreeSet::new();
    for line in source.lines() {
        let mut rest = line;
        while let Some(pos) = rest.find("has(\"") {
            rest = &rest[pos + 5..];
            if let Some(end) = rest.find('"') {
                dispatch.insert(rest[..end].to_string());
            }
        }
    }
    assert!(
        dispatch.len() > 60,
        "suspiciously few dispatch ids: {}",
        dispatch.len()
    );
    let registry = registry();
    let registered: std::collections::BTreeSet<&str> = registry
        .by_kind(ModuleKind::Check)
        .iter()
        .map(|m| m.id)
        .collect();
    let missing: Vec<&str> = dispatch
        .iter()
        .map(String::as_str)
        .filter(|id| !registered.contains(id))
        .collect();
    assert!(missing.is_empty(), "unregistered dispatch ids: {missing:?}");
    let extra: Vec<&&str> = registered
        .iter()
        .filter(|id| !dispatch.contains(**id))
        .collect();
    assert!(extra.is_empty(), "stale check registrations: {extra:?}");
}

#[test]
fn tool_ids_match_container_registry() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../deep-eye-tools/src/container.rs"
    ))
    .expect("container.rs");
    let mut tools = std::collections::BTreeSet::new();
    for line in source.lines() {
        if let Some(rest) = line.trim().strip_prefix("name: \"") {
            if let Some(end) = rest.find('"') {
                tools.insert(rest[..end].to_string());
            }
        }
    }
    assert_eq!(
        tools.len(),
        16,
        "unexpected tool registry size: {:?}",
        tools
    );
    let registry = registry();
    let registered: std::collections::BTreeSet<String> = registry
        .by_kind(ModuleKind::Tool)
        .iter()
        .filter(|m| m.id.starts_with("container_"))
        .map(|m| m.id.trim_start_matches("container_").to_string())
        .collect();
    assert_eq!(registered, tools);
}
