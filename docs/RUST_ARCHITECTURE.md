# Rust Architecture (migration track)

Rust workspace lives at repo root (`Cargo.toml`).
The Python CLI (`deep_eye.py`) has been removed from this branch; legacy Python is preserved at tag `legacy-python-v1.4.0`.

## Crate layout

```
crates/
├── deep-eye-core/    # config, scope, redaction, memory (SQLite + in-memory)
├── deep-eye-ai/      # LlmProvider, OpenAI-compatible transport, Orvex, retry/failover
├── deep-eye-tools/   # Tool registry, schema validation, policy, audit log
├── deep-eye-mcp/     # JSON-RPC framing, stdio/HTTP MCP client, McpServer trait
├── deep-eye-skills/  # SKILL.md / playbook loader + metadata validation
├── deep-eye-agent/   # plan -> tool -> observation -> memory -> report loop
└── deep-eye-cli/     # `deep-eye` binary
```

## Data flow

- `deep-eye onboard` writes/validates `config/config.yaml` (no plaintext API keys).
- `deep-eye agent --goal "..."` loads config/memory/tools, builds provider router
  with failover, runs agent loop. Every tool call is validated, checked against
  `ToolPolicy` (scope), executed under timeout, and appended to audit JSONL.
- Memory persists `TaskState`, observations, findings, and summaries in SQLite
  (`data/agent_memory.db` by default).
- MCP servers configured under `mcp_servers` can be inspected via `deep-eye mcp`.

See `docs/adr/0001-rust-monorepo-migration.md` for rationale.
