# PROJECT KNOWLEDGE BASE (Rust)

**Branch:** `feat/rust-monorepo-agentic-core`
**Stack:** Rust workspace (stable, see `rust-toolchain.toml`), Docker for Kali tools.
Python legacy is preserved at tag `legacy-python-v1.4.0` (frozen reference, not active).

## OVERVIEW
Authorized-use security scanner + agentic core: scope-gated HTTP crawl/OpenAPI seed ->
60+ check names -> dedupe/fingerprint -> AI triage/evidence/bounty -> compliance/CVE
enrichment -> reports (html/pdf/json/sarif/junit/csv/xlsx). External pentest binaries run
only inside the hardened Kali container.

## STRUCTURE
```
deep-eye/
├── Cargo.toml                 # workspace: 8 crates
├── crates/
│   ├── deep-eye-core/         # config, scope, redact, memory, CPE/version/tech/CVE, YAML, time
│   ├── deep-eye-engine/       # ScanEngine, checks, HTTP, crawl, pipeline, AI, formats
│   ├── deep-eye-ai/           # provider adapters, router/failover, retry, redaction
│   ├── deep-eye-agent/        # agentic loop
│   ├── deep-eye-tools/        # tool registry/policy/audit + Kali container runtime
│   ├── deep-eye-mcp/         # MCP stdio JSON-RPC client/server
│   ├── deep-eye-skills/       # SKILL.md loader
│   └── deep-eye-cli/         # `deep-eye` binary
├── docker/kali-tools/         # Kali Rolling tooling image (no host pentest binaries)
├── .agents/skills/            # Skills (markdown)
├── config/config.example.yaml # config source of truth
├── templates/                 # example Nuclei-style YAML data
├── docs/                      # QUICKSTART, CONFIGURATION, ARCHITECTURE, RUST_PARITY_MATRIX, ...
├── scripts/                   # build-kali-tools.sh, ci.sh
└── assets/                    # logos/screenshots
```

## WHERE TO LOOK
| Task | Location |
|---|---|
| CLI flags/subcommands | `crates/deep-eye-cli/src/main.rs` |
| Scan lifecycle/wiring | `crates/deep-eye-engine/src/engine.rs` |
| Checks | `crates/deep-eye-engine/src/checks/` |
| HTTP/rate limit/retry | `crates/deep-eye-engine/src/http.rs` |
| Crawl/filter | `crates/deep-eye-engine/src/crawl.rs` |
| Reports/export/diff | `crates/deep-eye-engine/src/formats/`, `diff.rs` |
| AI features | `crates/deep-eye-engine/src/ai/` |
| Scope/redaction/config | `crates/deep-eye-core/src/` |
| Tool safety/container | `crates/deep-eye-tools/src/` |
| MCP | `crates/deep-eye-mcp/src/lib.rs` |
| Parity status | `docs/RUST_PARITY_MATRIX.md` |

## CONVENTIONS
- Authorized-use only; never scan third-party targets.
- Scope every URL (fail closed); private/loopback blocked unless allowed.
- External tools only via `docker run` argv arrays, never host binaries.
- Redact secrets before logs, memory, prompts, provider requests, audit.
- Tests: `cargo test --workspace --locked`; no live targets (mock servers/fake docker).

## COMMANDS
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check && cargo audit
scripts/build-kali-tools.sh
scripts/ci.sh
```
