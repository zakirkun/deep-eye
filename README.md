<p align="center">
  <img src="./assets/logo.png" height="300">
</p>

<h1 align="center">Deep Eye</h1>

<p align="center">
  AI-driven, scope-gated security assessment tooling in Rust
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-Rust-orange" alt="Rust">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="License">
  <img src="https://img.shields.io/badge/use-authorized%20only-red" alt="Authorized use only">
</p>

Deep Eye is an AI-driven web/API security assessment toolkit. The scanner, checks,
pipeline, reporting, skills, MCP server and agentic loop are implemented in Rust. It is
intended **only** for authorized testing (your own systems, a signed engagement, a bug
bounty scope, or a CTF/lab).

> The previous Python implementation (v1.4.0 "Hanzou") is preserved at tag
> `legacy-python-v1.4.0` for reference. This branch contains the Rust implementation.

## Features

- **Scan engine** (`deep-eye-engine`): crawl, OpenAPI seeding, 60+ check names, built-in and
  feature checks, compliance mapping, CVSS/CWE enrichment, dedupe/fingerprinting, scan diff
  and retest-new, 7 report formats (html, pdf, json, sarif, junit, csv, xlsx).
- **AI pipeline**: Orvex as the primary hardened provider, OpenAI-compatible providers
  (OpenAI, Claude-compatible endpoints, Grok, Gemini, OpenRouter, Mistral, Groq, Ollama,
  LM Studio, LiteLLM, NVIDIA NIM, Requesty, OrcaRouter), failover, payload generation,
  AI planner, evidence summaries, triage, bug-bounty writer.
- **Safety first**: scope policy enforced on every URL argument and at execution
  boundaries, redirect re-checks (SSRF/rebinding protection), MCP deny-by-default with
  env clearing, secret redaction before memory/prompt/provider/audit.
- **Agentic core**: `deep-eye-agent`, `deep-eye-ai`, `deep-eye-mcp` (stdio JSON-RPC
  server/client), `deep-eye-skills` (extended `SKILL.md` loader with embedded
  tools/modules/knowledge/context/MCP and readiness validation), `deep-eye-tools`
  (typed tools, policy, audit).
- **Auto-registered module catalog**: `register_module!` + `inventory` collects every
  pentest and defensive module at link time (`deep-eye catalog modules`).
- **Defensive modules**: header/CSP analysis, misconfiguration, TLS certificate review,
  log/forensic parsers, offline threat intel, hardening checklists, ATT&CK/Sigma/D3FEND
  and compliance mappings.
- **Container-backed tools**: 129 curated pentest and defensive binaries
  (recon, web/API, network, AD/Kerberos, TLS, cloud/container, forensics/DFIR,
  malware/RE, hardening, credentials, wireless, mobile, utilities) run only inside a
  hardened Kali Rolling Docker container (`docker/kali-tools`), never from the host.
- **Attack-chain knowledge base**: 135 schema-validated chains mapping real CVEs and
  tech stacks to ATT&CK techniques, detection guidance and hardening
  (`data/attack_chains/`, `deep-eye vulndb chains`).

## Workspace

| Crate | Responsibility |
|---|---|
| `deep-eye-core` | Config, scope policy, redaction, memory, CPE/version/tech/CVE correlation, YAML, time |
| `deep-eye-engine` | Scan lifecycle, checks, HTTP client, crawl, pipeline services, AI features, reports |
| `deep-eye-ai` | LLM provider adapters, router/failover, retry, redaction |
| `deep-eye-agent` | Agentic loop (plan -> tool -> observe -> report) with bounded memory |
| `deep-eye-tools` | Tool trait/registry, policy enforcement, audit log, Kali container runtime |
| `deep-eye-mcp` | MCP stdio client/server (JSON-RPC 2.0) |
| `deep-eye-skills` | `SKILL.md` discovery/parsing |
| `deep-eye-cli` | `deep-eye` binary: scan, agent, mcp, skills, config, vulndb, tools, onboard |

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

Release targets: `x86_64`/`aarch64` × `unknown-linux-gnu`, `apple-darwin`,
`pc-windows-msvc`.

## Requirements

- Rust stable (see `rust-toolchain.toml`), `cargo`
- Docker (only for the Kali tool container)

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
deep-eye agent --goal "assess /api/v1 for IDOR" --max-steps 6
deep-eye mcp serve            # MCP server over stdio
deep-eye mcp servers|tools --server NAME|call --server NAME --tool T --args '{}'
deep-eye skills list|show NAME
deep-eye config validate|show|providers
deep-eye vulndb seed|correlate NAME VERSION|links CVE-2021-44228
deep-eye tools list|version nmap
deep-eye onboard [--non-interactive] [--force]
deep-eye catalog modules|skills
deep-eye vulndb chains [--tech Spring --cve CVE-2022-22965 --category cloud]
```

Skills declare embedded `tools`, `modules`, `knowledge`, `context` and `mcp`; the loader
validates them against the runtime catalog and marks each skill `ready`, `degraded` or
`unavailable` with reasons (never panics). Add a skill under `.agents/skills/` and a
module with `register_module!` next to its code; registration is automatic.

## Docker Kali sandbox

All external pentest tools live in one image; the host needs no pentest binaries.

```bash
scripts/build-kali-tools.sh
# or
docker build -t deep-eye/kali-tools:latest -f docker/kali-tools/Dockerfile .
```

The runtime (`deep-eye-tools::container`) invokes `docker run` with an argv array
(never a shell string), `--cap-drop ALL`, `no-new-privileges`, non-root user,
read-only root, pids/memory/cpu limits, no host mounts or docker socket, an explicit
env allowlist, scope checked **before** the container starts, timeout + output caps.
See `docs/KALI_DOCKER.md` for the curated toolset and security notes.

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

`docs/RUST_PARITY_MATRIX.md` is the honest, per-feature Python -> Rust matrix with
remaining gaps: browser automation (Playwright), challenge solver, TLS evasion
(curl_cffi impersonation), live Frida attach, SMTP delivery, scan checkpoint/resume,
online NVD/OSV sync + RAG. Everything else in the legacy feature inventory has a Rust
path.

## Documentation

`docs/QUICKSTART.md`, `docs/CONFIGURATION.md`, `docs/ARCHITECTURE.md`,
`docs/SCAN_FLOW.md`, `docs/MODULES.md`, `docs/SKILLS.md`, `docs/DEPENDENCY_POLICY.md`,
`docs/RUST_PARITY_MATRIX.md`, `docs/KALI_DOCKER.md`, `docs/RELEASE.md`.

## Legal

Use only against systems you own or are explicitly authorized to test. You are
responsible for complying with applicable law (CFAA, UK CMA, and local equivalents).
This is not legal advice.

## License

MIT
