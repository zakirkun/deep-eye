# Configuration (Rust)

Source of truth for keys: `config/config.example.yaml`. Copy it to
`config/config.yaml` (gitignored) or run `deep-eye onboard`.

## First-time setup
`deep-eye onboard` writes a minimal valid config. Non-interactive:
```bash
deep-eye onboard --non-interactive --provider orvex --model orvex-code \
  --scope-hosts target.example
```
`config/config.yaml.legacy` is the old Python-era config kept for reference only.

## AI providers
`ai_providers.<name>` blocks support `enabled`, `base_url`, `api_key` or
`api_key_env`, `model`, `temperature`, `max_tokens`, `timeout_secs`,
`max_retries`, `provider_type` (`orvex`, `openai_compatible`, `ollama`) and
`failover`. Orvex is the primary hardened provider. Keys should come from env
(e.g. `ORVEX_API_KEY`); never commit real keys.
`deep-eye config providers` prints per-provider compatibility status.

## Core keys (implemented in `deep-eye-core`)
| Key | Notes |
|---|---|
| `scanner.target_url` | Default target (`-u` overrides) |
| `scanner.default_threads` | 1-50 |
| `scanner.default_depth` | Crawl depth |
| `scanner.timeout_secs` | HTTP timeout |
| `scanner.verify_ssl` | TLS verification |
| `scanner.max_urls` | URL cap (also response size heuristic) |
| `scanner.proxy` | HTTP(S) proxy |
| `scanner.custom_headers`, `scanner.cookies` | Extra request headers / cookies |
| `scope.enabled` | If true, deny anything not in `allowed_hosts` |
| `scope.allowed_hosts` | Host allowlist (exact or wildcard `*.example.com`) |
| `scope.excluded_paths`, `scope.allowed_ports`, `scope.path_allow` | Path/port filters |
| `scope.allow_private_networks` | Default false (blocks loopback/private/link-local) |
| `safety.dry_run_tools` | Dry-run tool calls by default |
| `safety.require_scope_allowlist` | Restrict agent tools to `scope_check` |
| `safety.max_tool_calls_per_run` | Tool call budget |
| `safety.audit_log_path` | JSONL audit log |
| `memory_path` | SQLite memory path |
| `skill_directories` | Skill roots (default `.agents/skills`) |
| `mcp_servers` | `name`, `command`/`args`/`env`, or `url`, `allowed_tools`, `timeout_secs` |

## Engine keys (read by `deep-eye-engine`)
`vulnerability_scanner.enabled_checks`, `payload_generation.*`, `reporting.dedupe`
and `formats`, `compliance.enabled/frameworks`, `secrets_scanner.*`,
`openapi.enabled/source`, `templates.enabled/template_directories`,
`plugin_manager.enabled/plugin_directory`, `captcha.*`, `oast.*`,
`ai_triage.*`, `bug_bounty.*`, `evidence_summary.*`, `fp_replay.enabled`,
`ai_planner.enabled`, `idor.max_swaps`, `jwt_deep.weak_secrets`,
`stored_xss.marker`, `reconnaissance.enabled_modules`, `rate_limiting.*`,
`passive_mode.enabled`, `mobile.*`, `notifications.*`, `auth_session.*`.

Env substitution: `${VAR}` and `${VAR:-default}` in YAML values.

## Docker tools
`tools.runtime: docker-kali`, `tools.container.{image,network,memory,cpus,pids_limit,timeout_secs,output_cap_bytes,env}`.
Only `none` or `bridge` networks are allowed.
