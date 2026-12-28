# Module Registry

Auto-registering catalog of Deep Eye modules: vulnerability checks, pipeline
services, Kali container tools, skills, and MCP integrations. No hand-maintained
central list: a module registers itself next to its code at link time.

## Why

Skills and the agent need to know what exists and what each module needs
(container, network, LLM, untrusted input, passive-safe) without a list that
drifts from the implementation.

## Pieces

| Piece | Location |
|---|---|
| Types, `ModuleRegistry`, `register_module!` | `crates/deep-eye-core/src/module_registry.rs` |
| Engine registrations (`register_modules`, `registry`) | `crates/deep-eye-engine/src/modules.rs` |
| Core API tests | `crates/deep-eye-core/tests/module_registry.rs` |
| Drift/behavior tests | `crates/deep-eye-engine/tests/modules_registry.rs` |

`inventory` collects every `ModuleDescriptor` submitted at link time.

## Adding a module

Put one macro call next to the implementation (or in `modules.rs` when the
engine file is not yours to edit):

```rust
use deep_eye_core::{register_module, ModuleCapability, ModuleKind};

register_module!(
    "my_check",
    ModuleKind::Check,
    "what it does",
    ModuleCapability::NEEDS_NETWORK.union(ModuleCapability::READS_UNTRUSTED_INPUT),
    "deep-eye-engine",
);
// optional feature gate as 4th argument:
register_module!("my_tool", ModuleKind::Tool, "…", Some("tools.container_enabled"), caps, "deep-eye-tools");
```

Nothing else to update.

## Kinds

`Check`, `Pipeline`, `Tool`, `Skill`, `Mcp`.

## Capabilities

`NEEDS_CONTAINER_KALI`, `NEEDS_NETWORK`, `OFFLINE`, `NEEDS_LLM`,
`READS_UNTRUSTED_INPUT`, `PASSIVE_ONLY`. Combine with `|` at runtime or
`.union(..)` in const context.

## Consuming

```rust
let registry = deep_eye_engine::modules::registry(); // pins registrations
registry.get("sql_injection");
registry.by_kind(ModuleKind::Tool);
registry.by_capability(ModuleCapability::NEEDS_CONTAINER_KALI);
registry.ids();
registry.duplicate_ids();
```

`deep_eye_core::ModuleRegistry::new()` works too, but from a binary that links
the engine use `modules::registry()`: the linker may otherwise drop the
registration object file since nothing references it.

## Drift protection

`crates/deep-eye-engine/tests/modules_registry.rs` parses `engine.rs` for
`has("...")` dispatch names and `deep-eye-tools/src/container.rs` for the tool
allowlist, then asserts the registry matches exactly (missing and stale entries
both fail). Adding a check to `engine.rs` without registering it fails CI.
