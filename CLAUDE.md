# CLAUDE.md

Guidance for AI agents working in this repository.

## Overview
Deep Eye is an authorized-use, AI-driven security assessment tool written in Rust
(MIT). The workspace has 9 crates (`deep-eye-core`, `deep-eye-cve`, `engine`, `ai`,
`agent`, `tools`, `mcp`, `skills`, `cli`). The previous Python implementation
(v1.4.0 "Hanzou") is preserved at tag `legacy-python-v1.4.0` for reference and is
not active code.

## Development
See `docs/DEVELOPMENT.md` for local setup, development runs, Docker development,
tests and troubleshooting.

## Commands
```bash
# Build
cargo build --workspace
cargo build --release -p deep-eye-cli

# Run
cargo run -p deep-eye-cli -- onboard
export ORVEX_API_KEY=...
cargo run -p deep-eye-cli -- -u https://target.example
cargo run -p deep-eye-cli -- scan -u https://target.example --formats sarif,junit
cargo run -p deep-eye-cli -- --diff baseline.json current.json --diff-format html
cargo run -p deep-eye-cli -- scan -u https://target.example --retest-new baseline.json
cargo run -p deep-eye-cli -- -u https://target.example --scope-nl "only /api/* no /logout host target.example"
cargo run -p deep-eye-cli -- agent --goal "assess /api for IDOR"
cargo run -p deep-eye-cli -- mcp serve
cargo run -p deep-eye-cli -- skills list
cargo run -p deep-eye-cli -- config providers
```bash
cargo run -p deep-eye-cli -- tools list
cargo run -p deep-eye-cli -- tools status
cargo run -p deep-eye-cli -- vulndb seed
cargo run -p deep-eye-cli -- vulndb chains --port 6379
cargo run -p deep-eye-cli -- catalog modules
cargo run -p deep-eye-cli -- brain stats

# Kali tools image (host needs no pentest binaries)
scripts/build-kali-tools.sh

# Tests / checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check && cargo audit
scripts/ci.sh            # all of the above; SKIP_AUDIT=1 to skip deny/audit
```

## Architecture
CLI -> `ScanEngine::scan` (engine.rs): OAST/auth -> recon/subdomain -> crawl/OpenAPI ->
per-URL checks -> dedupe -> triage -> fp replay -> evidence -> bounty/notifications ->
`ScanResultBundle` -> export. Tool calls go through `deep-eye-tools` policy/audit;
external binaries through `container.rs` (Docker Kali, checked scope before spawn).

## Do / Don't
- Do run fmt/clippy/test before finishing; keep scope checks fail-closed.
- Do keep untrusted output as data (delimited, sanitized) and redact secrets.
- Don't add host pentest binaries; put tools in `docker/kali-tools`.
- Don't commit secrets; `config/config.yaml` is gitignored.
- Don't scan real targets in tests; use mock servers/fake docker scripts.
- Parity gaps are tracked in `docs/RUST_PARITY_MATRIX.md`; don't claim full parity.
