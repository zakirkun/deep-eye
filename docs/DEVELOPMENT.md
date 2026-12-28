# Development Guide

This guide covers local development, running Deep Eye from source, and the checks
required before opening a pull request. Deep Eye is authorized-use security tooling;
use owned systems or lab targets only.

## Prerequisites

- Rust stable via `rustup` (the workspace pins `stable` with `rustfmt` and `clippy`
  in `rust-toolchain.toml`, MSRV 1.82 in `Cargo.toml`).
- Git.
- C/C++ linker toolchain:
  - Linux: `build-essential` (or distro equivalent).
  - macOS: Xcode Command Line Tools.
  - Windows: Visual Studio Build Tools with the MSVC C++ workload
    (`link.exe` must be on the build environment PATH).
- Docker: optional for scanner-only work. Required for container-backed tools and the
  bundled SearXNG instance.
- Optional supply-chain tools: `cargo install cargo-deny cargo-audit --locked`.

No Python runtime is required. The legacy Python implementation is preserved at tag
`legacy-python-v1.4.0` for reference only.

## Get the source

```bash
git clone https://github.com/zakirkun/deep-eye.git
cd deep-eye
rustup show          # installs/uses the pinned stable toolchain
```

## Workspace layout

The Cargo workspace has 9 crates:

| Crate | Responsibility |
|---|---|
| `deep-eye-core` | Config, scope, redaction, memory, brain, version/tech/port/CVE correlation, YAML, time |
| `deep-eye-cve` | SQLite CVE catalog and NVD 2.0 / CISA KEV / FIRST EPSS ingest |
| `deep-eye-engine` | Scan lifecycle, checks, HTTP/crawl, pipeline services, AI features, reports, attack chains |
| `deep-eye-ai` | LLM provider transport, router/failover, retries, redaction |
| `deep-eye-agent` | Agent loop, catalog-aware prompts, bounded sub-agents |
| `deep-eye-tools` | Tool registry/policy/audit, SearXNG tool, Kali container runtime, Docker status |
| `deep-eye-mcp` | MCP stdio client/server (JSON-RPC 2.0) |
| `deep-eye-skills` | `SKILL.md` and playbook loading, readiness validation |
| `deep-eye-cli` | `deep-eye` binary, onboarding, local settings UI, subcommands |

Other locations: `docker/kali-tools/` (hardened tool image), `docker/searxng/`
(bundled SearXNG compose), `.agents/skills/` (skills and playbooks),
`data/attack_chains/` (attack-chain corpus), `config/` (example config), `scripts/`
(build, smoke, CI helpers), `docs/` (documentation).

## Run from source

Build the workspace:

```bash
cargo build --workspace
```

Create local configuration and set a provider key. Secrets belong in the environment
or `.env`, never in committed YAML:

```bash
cargo run -p deep-eye-cli -- onboard
export ORVEX_API_KEY=<your-key>
```

PowerShell equivalent for the key:

```powershell
$env:ORVEX_API_KEY = "<your-key>"
```

The shell scripts under `scripts/` require bash; on Windows run them from Git Bash
or WSL.

Pass `--non-interactive` for CI or headless shells, and `--force` to overwrite an
existing config:

```bash
cargo run -p deep-eye-cli -- onboard --non-interactive --force \
  --scope-hosts target.example
```

`onboard` accepts optional integration flags (`--caido-url`, `--caido-token`,
`--searxng-url`, `--searxng-secret`, `--env KEY=VALUE`, `--start-docker`/`--no-docker`).
Secrets are written to `.env` next to the config and loaded at startup without
overriding explicit environment variables.

Run commands through Cargo:

```bash
cargo run -p deep-eye-cli -- --help
cargo run -p deep-eye-cli -- config show
cargo run -p deep-eye-cli -- config validate
cargo run -p deep-eye-cli -- skills list
cargo run -p deep-eye-cli -- catalog modules
cargo run -p deep-eye-cli -- tools list
cargo run -p deep-eye-cli -- tools status
cargo run -p deep-eye-cli -- vulndb chains --port 6379
cargo run -p deep-eye-cli -- brain stats
cargo run -p deep-eye-cli -- mcp serve
```

Start a scan against an authorized target:

```bash
cargo run -p deep-eye-cli -- -u https://target.example --formats json,html
```

Run the agent (tools are dry-run by default; `--allow-live-tools` enables live HTTP
while keeping scope enforcement):

```bash
cargo run -p deep-eye-cli -- agent --goal "assess /api for IDOR" --max-steps 6
```

Interactive local mode: running `deep-eye` with no subcommand or `-u` on a TTY opens
the read-only local settings view and prompt (`/status`, `/model`, `/scan <url>`,
`/agent <goal>`, `/exit`). Non-TTY shells require a subcommand or URL.

Windows example session from PowerShell:

```powershell
cargo run -p deep-eye-cli -- onboard
$env:ORVEX_API_KEY = "<your-key>"
cargo run -p deep-eye-cli -- config validate
cargo run -p deep-eye-cli -- -u https://target.example --formats json,html
```

Build the release binary:

```bash
cargo build --release -p deep-eye-cli
# target/release/deep-eye (Linux/macOS) or target\release\deep-eye.exe (Windows)
```

## Environment variables

| Variable | Purpose |
|---|---|
| `ORVEX_API_KEY` | Orvex API key; required for `agent` and configured providers |
| `RUST_LOG` | Optional tracing filter override (e.g. `RUST_LOG=debug`) |
| `DEEP_EYE_NONINTERACTIVE` | `1`/`true`/`yes` forces non-interactive onboarding |
| `CI` | When set, onboarding runs non-interactively |
| `DEEP_EYE_DOCKER_BIN` | Override the Docker binary (used for fake-Docker tests) |
| `DEEP_EYE_SEARXNG_COMPOSE` | Override the bundled SearXNG compose path |
| `NVD_API_KEY` | Optional NVD API key for `vulndb sync --source nvd` |
| `SEARXNG_SECRET` | Required by `docker/searxng/docker-compose.yml` |

## Docker development

Build the Kali tools image and run its smoke test (host needs no pentest binaries):

```bash
scripts/build-kali-tools.sh
```

Run the full registry smoke test (requires Docker, bash, Python 3, and a release
build):

```bash
cargo build --release -p deep-eye-cli
scripts/smoke-kali-tools.sh
```

The build takes significant disk space because the image includes SecLists. See
`docs/KALI_DOCKER.md` for image contents, security flags and tool-registry rules.

Run the bundled SearXNG service locally:

```bash
export SEARXNG_SECRET=$(openssl rand -hex 32)
docker compose -f docker/searxng/docker-compose.yml up -d
cargo run -p deep-eye-cli -- tools status     # look for deep-eye-searxng
docker compose -f docker/searxng/docker-compose.yml down
```

## Tests and checks

Run the same checks as CI:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
scripts/ci.sh                    # fmt + clippy + test + deny/audit
SKIP_AUDIT=1 scripts/ci.sh       # skip cargo-deny/cargo-audit when not installed
```

Targeted checks while iterating:

```bash
cargo test -p deep-eye-engine attack_chains --locked
cargo test -p deep-eye-agent --locked
cargo test -p deep-eye-tools --locked
cargo test -p deep-eye-cli --locked
cargo metadata --locked --no-deps
```

Tests are offline: they use mock HTTP servers, mock LLM transports and fake Docker
scripts. Never scan real or third-party targets in tests. Fake-Docker shell tests are
Unix-only (`#[cfg(unix)]`); on Windows they are skipped.

## Development rules

- Keep scope checks fail-closed; private/loopback targets require explicit config.
- Never add host pentest binaries. Add tools to the container registry and
  `docker/kali-tools/Dockerfile`; external tools run only through `docker run` argv
  arrays.
- Redact secrets before logs, memory, prompts, provider requests and audit entries.
- Keep credentials out of YAML; use environment variables or `.env`.
- Register engine modules with `register_module!` next to the implementation.
- Add tests for behavior changes and update `CHANGELOG.md` plus affected docs.
- Update `docs/RUST_PARITY_MATRIX.md` when parity changes; document known gaps
  instead of claiming full parity.

See `CONTRIBUTING.md` for contribution workflow and `SECURITY.md` for reporting
vulnerabilities.

## Troubleshooting

- `linker link.exe not found` on Windows: install Visual Studio Build Tools with
  the MSVC C++ workload, then run from a developer environment or ensure `link.exe`
  is on PATH.
- `provider orvex: API key not found`: export `ORVEX_API_KEY` or place it in `.env`;
  placeholder keys in YAML are rejected.
- `tools status` reports Docker unavailable: start Docker Desktop/daemon, build the
  image with `scripts/build-kali-tools.sh`, or set `DEEP_EYE_DOCKER_BIN` for tests.
- `Blocking waiting for file lock` / stale build: stop other Cargo processes or run
  `cargo clean`.
