# Quick Start (Rust)

Development setup, running from source and troubleshooting: `docs/DEVELOPMENT.md`.

## Requirements
- Rust stable (`rust-toolchain.toml`), `cargo`
- Docker for the Kali tool container and bundled SearXNG; optional for scanner-only use

## Build
```bash
cargo build --workspace
cargo build --release -p deep-eye-cli      # binary: target/release/deep-eye
```

## First run
```bash
cargo run -p deep-eye-cli -- onboard       # writes config/config.yaml
export ORVEX_API_KEY=<your-key>
cargo run -p deep-eye-cli -- -u https://target.example
```
Non-interactive/CI setup:
```bash
deep-eye onboard --non-interactive --scope-hosts target.example
```
`onboard` writes secrets to `.env` next to the config (loaded automatically on
startup without overriding explicit environment variables). Never put real keys in
`config/config.yaml`.

Optional integrations during onboarding:
```bash
deep-eye onboard --non-interactive \
  --caido-url http://127.0.0.1:8080 --caido-token "$CAIDO_ACCESS_TOKEN" \
  --searxng-url http://127.0.0.1:8888 --searxng-secret "$SEARXNG_SECRET" \
  --env CUSTOM_API_KEY=value --start-docker
```
- `--caido-url` sets `scanner.proxy` and adds the `caido` MCP server entry.
- `--searxng-url` sets `search.searxng_url` and enables the `searxng_search` tool.
- `--start-docker` (alias `--docker-up`) starts the bundled SearXNG compose file
  and probes Docker status; `--no-docker` skips Docker actions.
- Docker failures are warnings, never fatal.

With no subcommand or URL on a TTY, `deep-eye` opens the read-only local settings
view and a local prompt (`/status`, `/model`, `/scan <url>`, `/agent <goal>`,
`/exit`). It does not contact an LLM until `/agent` runs.

## Common commands
```bash
deep-eye scan -u https://target.example --formats html,json,sarif,junit,csv,xlsx,pdf
deep-eye scan -u https://target.example --scope-nl "only /api/* no /logout host target.example"
deep-eye --diff baseline.json current.json --diff-format html --diff-output diff.html
deep-eye scan -u https://target.example --retest-new reports/baseline.json
deep-eye agent --goal "assess /api for IDOR" --max-steps 6 --brain-scope nginx/1.25.3
deep-eye mcp serve
deep-eye mcp servers
deep-eye skills list
deep-eye catalog modules
deep-eye catalog skills
deep-eye config providers
deep-eye tools list
deep-eye tools status [--container NAME ...]   # JSON Docker probe
deep-eye brain stats|list|record|forget
deep-eye vulndb seed
deep-eye vulndb chains [--tech X] [--cve Y] [--category Z] [--port 6379]
deep-eye vulndb inventory technologies.json
# Global CVE catalog (SQLite, default data/cve_catalog.db)
deep-eye vulndb sync --source nvd --days 30            # nvd | kev | epss | all
deep-eye vulndb sync --source all --offline-fixture path/to/page.json
deep-eye vulndb status --catalog data/cve_catalog.db
```

## Kali tool container
```bash
scripts/build-kali-tools.sh
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
  deep-eye/kali-tools:latest nmap --version
```
No pentest binaries are installed on the host. The agent registers 190
container-backed tools by default and configures runtime limits from
`tools.container` in the config (`image`, `network`, `memory`, `cpus`,
`pids_limit`, `timeout_secs`, `output_cap_bytes`, `env`).

## SearXNG (optional)
```bash
export SEARXNG_SECRET=$(openssl rand -hex 32)
docker compose -f docker/searxng/docker-compose.yml up -d
deep-eye tools status          # look for deep-eye-searxng
```
Then set `search.searxng_url: "http://127.0.0.1:8888"` (or use
`onboard --searxng-url ... --start-docker`).

## Caido proxy (optional)
Set `scanner.proxy: "http://127.0.0.1:8080"` (or use `onboard --caido-url ...`).
Engine scans and agent `http_get` use the proxy; redirects remain scope-checked.
Container tools run in the isolated Kali container and do not inherit the proxy.
Caido MCP access requires the host-installed `caido-mcp-server`; see
`docs/CONFIGURATION.md` and `.agents/skills/caido/SKILL.md`.

## Tests
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
scripts/ci.sh        # fmt + clippy + test + deny/audit (SKIP_AUDIT=1 to skip)
```

## CLI reference (global flags)
| Flag | Description |
|---|---|
| `-u, --url` | Target URL (runs a scan when no subcommand) |
| `-c, --config` | Config path (default `config/config.yaml`) |
| `-v, --verbose` | Debug logging |
| `--no-banner` | Accepted for compatibility (no banner is printed) |
| `--formats` | Comma list: html,pdf,json,sarif,junit,csv,xlsx |
| `--diff A B` | Diff two scan JSON files |
| `--diff-output`, `--diff-format` | Diff output path and html/json/csv |
| `--retest-new` | Keep only findings new vs baseline JSON |
| `--scope-nl` | Natural-language scope |
| `--setup`, `--setup-force` | Run onboarding |
| `--json` | JSON output where supported |

Subcommands: `onboard`, `agent`, `mcp`, `skills`, `config`, `vulndb`, `scan`,
`tools`, `catalog`, `brain`.

Onboarding flags: `--non-interactive`, `--force`, `--provider`, `--model`,
`--base-url`, `--scope-hosts`, `--caido-url`, `--caido-token`, `--searxng-url`,
`--searxng-secret`, `--env KEY=VALUE`, `--start-docker`/`--docker-up`,
`--no-docker`, `--skill-dir`.
