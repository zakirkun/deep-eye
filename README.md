<p align="center">
  <img src="./assets/logo.png" height="300">
</p>

<h1 align="center">Deep Eye</h1>

<p align="center">
  <a href="https://orvex.id/en">Deep-Eye Powered By Orvexa</a>
</p>

<p align="center">
  Scope-gated security assessment toolkit in Rust
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-Rust-orange" alt="Rust">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="License">
  <img src="https://img.shields.io/badge/use-authorized%20only-red" alt="Authorized use only">
</p>

Deep Eye is a web and API security assessment toolkit. The scanner, checks,
pipeline, reporting, skills, MCP server and agent loop are written in Rust. It is
intended **only** for authorized testing (your own systems, a signed engagement, a bug
bounty scope, or a CTF/lab).

> The previous Python implementation (v1.4.0 "Hanzou") is preserved at tag
> `legacy-python-v1.4.0` for reference. This branch contains the Rust implementation.

## Features

- **Scan engine** (`deep-eye-engine`): crawl, OpenAPI seeding, 60+ check names, built-in and
  feature checks, compliance mapping, CVSS/CWE enrichment, dedupe/fingerprinting, scan diff
  and retest-new, 7 report formats (html, pdf, json, sarif, junit, csv, xlsx).
- **AI pipeline**: OpenAI-compatible providers (OpenAI, Claude-compatible endpoints, Grok,
  Gemini, OpenRouter, Mistral, Groq, Ollama, LM Studio, LiteLLM, NVIDIA NIM, Requesty,
  OrcaRouter), failover, payload generation, AI planner, evidence summaries, triage,
  bug-bounty writer. The primary provider is preconfigured in the example config.
- **Safety controls**: scope policy enforced on every URL argument and at execution
  boundaries, redirect re-checks (SSRF/rebinding protection), MCP deny-by-default with
  env clearing, secret redaction before memory/prompt/provider/audit. Provider HTTP
  redirects are disabled so bearer tokens are not forwarded, and keys for the default
  provider are bound to their canonical endpoint.
- **Agent core**: `deep-eye-agent`, `deep-eye-ai`, `deep-eye-mcp` (stdio JSON-RPC
  server/client), `deep-eye-skills` (extended `SKILL.md` loader with embedded
  tools/modules/knowledge/context/MCP and readiness validation), `deep-eye-tools`
  (typed tools, policy, audit, SearXNG search, Kali container runtime with Docker
  status probes). Agents can delegate sub-tasks with the `spawn` action
  (depth 2, 4 steps per child).
- **Module catalog**: `register_module!` + `inventory` collects every pentest and
  defensive module at link time (`deep-eye catalog modules`).
- **Defensive modules**: header/CSP analysis, misconfiguration, TLS certificate review,
  log/forensic parsers, offline threat intel, hardening checklists, ATT&CK/Sigma/D3FEND
  and compliance mappings.
- **Container tools**: 190 pentest and defensive binaries
  (recon, web/API, network, AD/Kerberos, TLS, cloud/container, forensics/DFIR,
  malware/RE, hardening, credentials, wireless, mobile, utilities) run only inside a
  hardened Kali Rolling Docker container (`docker/kali-tools`), never from the host.
  The image includes SecLists, `semgrep-mcp` and `mcp-nmap-server`.
- **Attack chains**: 150 schema-validated chains mapping CVEs and tech stacks to
  ATT&CK techniques, detection guidance and hardening
  (`data/attack_chains/`, `deep-eye vulndb chains [--port PORT]`).
- **Skills**: 27 `SKILL.md` workflows plus flat playbooks under `.agents/skills/`.
- **Integrations**: Caido intercepting proxy (`scanner.proxy`) and optional SearXNG
  JSON search (`search.searxng_url`, bundled compose in `docker/searxng/`). Onboarding
  stores secrets in `.env`, never in YAML.

## Workspace

| Crate | Responsibility |
|---|---|
| `deep-eye-core` | Config, scope policy, redaction, memory, brain, CPE/version/tech/port/CVE correlation, YAML, time |
| `deep-eye-cve` | SQLite CVE catalog and NVD/KEV/EPSS ingest |
| `deep-eye-engine` | Scan lifecycle, checks, HTTP client, crawl, pipeline services, AI features, reports, attack chains |
| `deep-eye-ai` | LLM provider adapters, router/failover, retry, redaction |
| `deep-eye-agent` | Agent loop (plan/tool/spawn/observe/report) with memory and sub-agents |
| `deep-eye-tools` | Tool trait/registry, policy enforcement, audit log, SearXNG tool, Kali container runtime |
| `deep-eye-mcp` | MCP stdio client/server (JSON-RPC 2.0) |
| `deep-eye-skills` | `SKILL.md` discovery/parsing and readiness validation |
| `deep-eye-cli` | `deep-eye` binary: scan, agent, mcp, skills, config, vulndb, tools, catalog, brain, onboard |

## Install

Prebuilt binaries for Linux, macOS and Windows:

```bash
# Linux / macOS
curl -fsSL https://github.com/zakirkun/deep-eye/releases/latest/download/install.sh | sh
```

```powershell
# Windows (PowerShell)
iwr -useb https://github.com/zakirkun/deep-eye/releases/latest/download/install.ps1 | iex
```

Assets per target: `deep-eye-<target>.tar.gz` (Linux/macOS) and
`deep-eye-<target>.zip` (Windows), with `SHA256SUMS` published alongside. Both
installers resolve `latest` through the GitHub release redirect, verify the
checksum, and accept `DEEP_EYE_VERSION=v1.5.0` to pin a tag. Install dir:
`~/.local/bin` (or `/usr/local/bin` when writable) on unix,
`%LOCALAPPDATA%\Programs\deep-eye` on Windows.

Release targets: `x86_64`/`aarch64` x `unknown-linux-gnu`, `apple-darwin`,
`pc-windows-msvc`.

## Requirements

- Rust stable (see `rust-toolchain.toml`), `cargo`
- Docker for the Kali tool container and bundled SearXNG; optional otherwise

## Build

```bash
cargo build --workspace
cargo build --release -p deep-eye-cli
```

## Quick start

```bash
cargo run -p deep-eye-cli -- onboard          # first-run config (interactive or headless)
export ORVEX_API_KEY=<your-key>
cargo run -p deep-eye-cli -- -u https://target.example --formats html,json
```

`deep-eye` with no arguments on a TTY opens the read-only local settings view and
prompt (`/status`, `/model`, `/scan`, `/agent`, `/exit`). Non-interactive/CI setup:
`deep-eye onboard --non-interactive --scope-hosts target.example`. Optional
integrations accept `--caido-url`, `--caido-token`, `--searxng-url`,
`--searxng-secret`, `--env KEY=VALUE`, `--start-docker`/`--no-docker`; secrets are
written to `.env` and loaded automatically without overriding existing environment
variables.

`config/config.example.yaml` documents every key. Never commit real API keys
(`config/config.yaml` is gitignored).

## CLI

Global flags (Python-CLI compatible): `-u/--url`, `-c/--config`, `-v/--verbose`,
`--version`, `--no-banner`, `--formats`, `--diff BASELINE CURRENT`, `--diff-output`,
`--diff-format`, `--retest-new BASELINE`, `--scope-nl`, `--setup`, `--setup-force`,
`--json`.

Subcommands:

```bash
deep-eye scan -u https://target.example --formats sarif,junit
deep-eye agent --goal "assess /api/v1 for IDOR" --max-steps 6 --brain-scope nginx/1.25.3
deep-eye mcp serve            # MCP server over stdio
deep-eye mcp servers|tools --server NAME|call --server NAME --tool T --args '{}'
deep-eye skills list|show NAME
deep-eye config validate|show|providers
deep-eye vulndb seed|correlate NAME VERSION|links CVE-2021-44228
deep-eye vulndb sync --source nvd|kev|epss|all [--offline-fixture PATH]
deep-eye vulndb status
deep-eye vulndb inventory technologies.json
deep-eye vulndb chains [--tech Spring --cve CVE-2022-22965 --category cloud --port 6379]
deep-eye tools list|version nmap|status [--container NAME ...]
deep-eye onboard [--non-interactive] [--force] [--caido-url ...] [--searxng-url ...] [--start-docker]
deep-eye catalog modules|skills
deep-eye brain stats|list|record|forget
```

Skills declare embedded `tools`, `modules`, `knowledge`, `context` and `mcp`; the loader
validates them against the runtime catalog and marks each skill `ready`, `degraded` or
`unavailable` with reasons. Add a skill under `.agents/skills/` and a module with
`register_module!` next to its code; registration is automatic.

## Docker Kali sandbox

All external pentest tools live in one image; the host needs no pentest binaries.

```bash
scripts/build-kali-tools.sh
# or
docker build -t deep-eye/kali-tools:latest -f docker/kali-tools/Dockerfile .
```

The runtime (`deep-eye-tools::container`) invokes `docker run` with an argv array
(not a shell string), `--cap-drop ALL`, `no-new-privileges`, non-root user,
read-only root, pids/memory/cpu limits, no host mounts or docker socket, an explicit
env allowlist, scope checked **before** the container starts, timeout and output caps.

Check Docker/container status as JSON with `deep-eye tools status` (honors
`DEEP_EYE_DOCKER_BIN`). Onboarding and the interactive console check Docker, build
the Kali image when missing with the embedded Dockerfile, and start the
`deep-eye-kali-tools` container when it is not running. Start the bundled SearXNG
instance with `docker compose -f docker/searxng/docker-compose.yml up -d` or
`deep-eye onboard --searxng-url http://127.0.0.1:8888 --start-docker`.
See `docs/KALI_DOCKER.md`, `docs/CONFIGURATION.md` and
`docs/MCP_SECURITY_SERVERS.md` for the toolset, integrations and installed MCP
servers.

## Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check      # needs cargo-deny
cargo audit           # needs cargo-audit
scripts/ci.sh         # local mirror of CI (SKIP_AUDIT=1 to skip deny/audit)
```

Tests use mock HTTP servers, fake Docker scripts and mock LLM transports; no real
targets are contacted.

## Parity status

`docs/RUST_PARITY_MATRIX.md` lists per-feature Python to Rust parity and remaining
gaps: browser automation (Playwright), challenge solver, TLS evasion (curl_cffi
impersonation), live Frida attach, SMTP delivery, scan checkpoint/resume, OSV/GHSA
ingest and FTS5 RAG query. NVD 2.0, CISA KEV and FIRST EPSS sync into the local
SQLite catalog is implemented.

## Documentation

`docs/DEVELOPMENT.md`, `docs/QUICKSTART.md`, `docs/CONFIGURATION.md`, `docs/ARCHITECTURE.md`,
`docs/RUST_ARCHITECTURE.md`, `docs/AGENTIC_CORE.md`, `docs/SCAN_FLOW.md`,
`docs/MODULES.md`, `docs/MODULE_REGISTRY.md`, `docs/SKILLS.md`,
`docs/DEFENSE_MODULES.md`, `docs/ATTACK_CHAINS.md`, `docs/ATTACK_CHAINS_IMPL.md`,
`docs/KALI_DOCKER.md`, `docs/MCP_SECURITY_SERVERS.md`, `docs/ORVEX.md`,
`docs/DEPENDENCY_POLICY.md`, `docs/RUST_PARITY_MATRIX.md`, `docs/RELEASE.md`.

## Legal

Use only against systems you own or are explicitly authorized to test. You are
responsible for complying with applicable law (CFAA, UK CMA, and local equivalents).
This is not legal advice.

## License

MIT
