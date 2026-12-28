# ADR 0001: Rust monorepo migration alongside legacy Python

- Status: Accepted
- Date: 2026-12-20
- Branch: `feat/rust-monorepo-agentic-core`

## Context

Deep Eye v1.4.0 (Hanzou) is a Python sync `requests` + `ThreadPoolExecutor`
scanner under `core/`, `modules/`, `utils/`, `ai_providers/`. We want a
hardened Rust monorepo with an agentic core, typed tool policy, MCP support,
and first-class Orvex LLM provider, while keeping the Python CLI unchanged
until feature parity is reached.

## Decision

Add a Cargo workspace at the repository root:

| Crate | Responsibility |
|-------|----------------|
| `deep-eye-core` | Config schema/validation/env expansion, scope policy, secret redaction, agent memory trait + SQLite store |
| `deep-eye-ai` | `LlmProvider` trait, OpenAI-compatible HTTP transport (Orvex default), retries/backoff, structured `ProviderError`, failover router |
| `deep-eye-tools` | Typed `Tool` registry, argument validation, `ToolPolicy` (scope allow/deny, allowlist), append-only JSONL audit log, `http_get`/`scope_check` tools |
| `deep-eye-mcp` | JSON-RPC 2.0 framing, stdio + HTTP MCP clients (lifecycle/timeout/permissions), `McpServer` trait + request handler |
| `deep-eye-skills` | `SKILL.md`/playbook loader from `.agents/skills` and configured dirs, metadata validation |
| `deep-eye-agent` | Agent loop: goal/plan → tool → observation → memory → report |
| `deep-eye-cli` | `deep-eye` binary: `onboard`, `agent`, `mcp`, `skills`, `config` |

Legacy Python code is untouched and remains the default CLI (`deep_eye.py`).

## CLI/TUI framework choice

- `clap` (derive) for CLI: minimal compile footprint, standard in Rust CLI ecosystem, strong subcommand support (`onboard`, `agent`, `mcp`, `skills`).
- `dialoguer` for interactive onboarding prompts: lightweight, no full TUI runtime, supports hidden password input (`Password`) and select/confirm.
- TUI (ratatui) is intentionally deferred: agent commands are non-interactive by default, avoiding a heavy dependency before UX requirements are fixed.

## HTTP/transport choice

- `reqwest` with `rustls-tls` (no OpenSSL system dependency).
- Async runtime `tokio` for provider calls, MCP stdio subprocess I/O, and tool timeouts.

## Persistence choice

- `rusqlite` with `bundled` feature (no system sqlite pkg-config requirement) for agent memory.

## Compatibility / parity policy

1. Keep Python tests/CLI passing; do not delete `core/`, `modules/`, `utils/`, `deep_eye.py`.
2. Rust core exposes only capabilities covered by tests: config/onboarding, provider, memory, tool policy, MCP client/server trait, skills loader, agent loop.
3. Scanner parity (50+ checks, reports, crawl) is a later track; Rust `http_get` tool is a minimal wrapper, dry-run by default.

## Consequences

- Two toolchains (Python + Rust) during migration.
- New binary name `deep-eye` is distinct from legacy `python deep_eye.py`.
- Security posture: scope deny-by-default when enabled, private IPs blocked unless explicitly allowed, secrets redacted in logs/errors/tool args, API keys referenced via env vars rather than written to YAML.
