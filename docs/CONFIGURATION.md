# Configuration (Rust)

Source of truth for keys: `config/config.example.yaml`. Copy it to
`config/config.yaml` (gitignored) or run `deep-eye onboard`.

## First-time setup
`deep-eye onboard` writes a minimal valid config. Non-interactive:
```bash
deep-eye onboard --non-interactive --provider orvex --model orvex-code \
  --scope-hosts target.example
```
Optional integrations can be set during setup (secrets go to `.env`, never YAML):
```bash
deep-eye onboard --caido-url http://127.0.0.1:8080 --caido-token "$CAIDO_ACCESS_TOKEN" \
  --searxng-url http://127.0.0.1:8888 --searxng-secret "$SEARXNG_SECRET" \
  --env TOOL_API_KEY=... --start-docker
```
`--start-docker` runs `docker compose -f docker/searxng/docker-compose.yml up -d`
(using the generated/prompted `SEARXNG_SECRET`), then checks Docker CLI/daemon,
builds the Kali image automatically when missing, starts the `deep-eye-kali-tools`
container when stopped, and reports status. `--no-docker` skips the check/start/build.
Docker failures are warnings, never fatal. Check anytime with:
```bash
deep-eye tools status [--container NAME ...]   # JSON
```
`deep-eye` loads `.env` from the repo/config root automatically without
overriding explicit environment variables. `config/config.yaml.legacy` is the old
Python-era config kept for reference only.

## AI providers
`ai_providers.<name>` blocks support `enabled`, `base_url`, `api_key` or
`api_key_env`, `model`, `temperature`, `max_tokens`, `timeout_secs`,
`max_retries`, `provider_type` (`orvex`, `openai_compatible`, `ollama`) and
`failover`. The primary provider is hardened. Keys should come from env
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
| `scanner.proxy` | HTTP(S) proxy for engine scans and agent `http_get` (e.g. Caido) |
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
| `search.searxng_url` | Optional SearXNG base URL with JSON API enabled |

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
Only `none` or `bridge` networks are allowed. Values are applied to the agent's
`ContainerRuntime` (network is forced to `none` for offline tools).
`deep-eye tools status` probes `docker --version`, `docker info`, the Kali image
and the `deep-eye-kali-tools`/`deep-eye-searxng` containers; set
`DEEP_EYE_DOCKER_BIN` to test against a fake Docker binary.

## Integrations

### Caido (intercepting proxy)
- Run Caido (desktop or `caido-cli --no-open`; Kali package `caido`).
- Set `scanner.proxy` to the Caido proxy URL (or run `deep-eye onboard --caido-url
  ... --caido-token ...`, which also adds the `caido` MCP server entry and writes
  the token to `.env` as `CAIDO_ACCESS_TOKEN`). Engine scans and agent `http_get`
  traverse it (redirects remain scope-checked per hop). Container tools run in
  the isolated Kali container and do not inherit `scanner.proxy`.
- Optional MCP: install `caido-mcp-server` on the host and add the `caido`
  `mcp_servers` entry from `config/config.example.yaml` (env
  `CAIDO_URL`/`CAIDO_ACCESS_TOKEN`). Review `deep-eye mcp tools --server caido`
  before widening `allowed_tools`.
- Skill: `.agents/skills/caido/SKILL.md`.

### SearXNG (passive OSINT search)
- Start the bundled instance (JSON API enabled, localhost only):
  ```bash
  export SEARXNG_SECRET=$(openssl rand -hex 32)
  docker compose -f docker/searxng/docker-compose.yml up -d
  ```
  Or let onboarding do it: `deep-eye onboard --searxng-url http://127.0.0.1:8888
  --start-docker` (generates and stores `SEARXNG_SECRET` in `.env` if omitted).
- Set `search.searxng_url: "http://127.0.0.1:8888"`. Tool `searxng_search`
  (agent and MCP server) queries it; dry-run aware, results capped/truncated
  and secret-redacted.
- Check container state with `deep-eye tools status` (look for
  `deep-eye-searxng`).

### SecLists
Installed inside the Kali image at `/usr/share/seclists` (symlink
`/wordlists/seclists`); see `docs/KALI_DOCKER.md`.
