# Agentic Rust core

Status: migration track (`crates/`). Python legacy remains authoritative for
scanning parity.

## Loop

`deep-eye agent --goal "..."` runs:

1. Save goal/task state to memory (SQLite `data/agent_memory.db` or in-memory).
2. LLM returns a JSON decision: `plan`, `tool`, or `report` (model choice via
   `ai_providers.orvex.model`, failover via provider router).
3. Tool decision goes through `ToolRegistry.call`:
   - tool exists + required args validated against JSON schema
   - `ToolPolicy` checked (scope deny-by-default, MCP/tool allowlist optional)
   - timeout enforced per tool
   - audit entry appended to `safety.audit_log_path` (JSONL, redacted args)
4. Observation appended to memory; tool findings stored in SQLite.
5. On `report`, summary + findings persisted and returned; `max_steps` bounds the loop.

## Memory interface

`deep_eye_core::memory::MemoryStore`:

- `save_task` / `load_task` — task state (goal, status, step, plan)
- `add_finding` / `list_findings` — findings
- `append_observation` / `list_observations` — short-term step notes
- `save_summary` / `load_summary` — session summary
- `list_sessions`

Implementations: `SqliteMemory` (durable) and `InMemoryStore` (tests/ephemeral).

## Tools and safety

Current built-in tools:

- `http_get`: live GET only when `safety.dry_run_tools: false` or `--allow-live-tools`;
  otherwise returns a dry-run result. Scope policy always checked first.
- `scope_check`: returns scope decision without sending traffic.

Safety defaults written by onboarding: `safety.dry_run_tools: true`,
`safety.require_scope_allowlist: true`, `safety.max_tool_calls_per_run: 25`,
`safety.audit_log_path: logs/agent-audit.jsonl`.

With `require_scope_allowlist: true` and no scope configured, only
`scope_check` is allowed by the agent CLI (fail-closed).

## MCP

`deep-eye mcp servers` lists configured servers. `deep-eye mcp tools --server <name>`
performs JSON-RPC `initialize` -> `notifications/initialized` -> `tools/list` -> shutdown.
`deep-eye mcp call --server <name> --tool <tool> --args '{...}'` enforces the
per-server `allowed_tools` allowlist. Stdio subprocesses support timeout and
are killed on drop; HTTP client uses JSON-RPC POST. `McpServer` trait +
`handle_server_request` exist for exposing Deep Eye as an MCP server later
(not yet wired into CLI server mode).

## Skills

`deep-eye skills list` / `show` loads `.agents/skills/**/*.md` and additional
`skill_directories` from config. `SKILL.md` files require YAML frontmatter with
`name` and `description`; other markdown playbooks derive metadata from the
first heading and trigger line. Invalid files are skipped with warnings.
