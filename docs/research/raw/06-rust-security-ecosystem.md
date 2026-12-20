# 06 — Rust ecosystem for security tooling

Scope: survey crates relevant to Deep Eye's Rust workspace (`crates/deep-eye-*`, MSRV 1.82, edition 2021, resolver 2). Grounded in the checked-in workspace `Cargo.toml` (reqwest+rustls, rusqlite bundled, clap, dialoguer, tokio, serde_yaml, regex, url already in use). No scans/exploits run; all claims cite public docs.

## Current baseline (from repo)

| Already used | Where | Note |
|---|---|---|
| `reqwest` (rustls-tls, json, stream) | deep-eye-ai, deep-eye-mcp, deep-eye-tools | No OpenSSL dependency |
| `rusqlite` (bundled) | deep-eye-core (`memory.rs`) | Bundles SQLite C amalgamation |
| `clap` (derive), `dialoguer` | deep-eye-cli | CLI + prompts |
| `tokio`, `serde`, `serde_json`, `serde_yaml`, `regex`, `url`, `thiserror`, `anyhow` | workspace | |

## Candidate table

Priority: P0 = adopt now / already load-bearing, P1 = adopt next phase, P2 = evaluate only.

| Crate | URL | Purpose | License | Maturity | Dep/attack surface | unsafe / C | TLS/OpenSSL | Fit for Deep Eye | Priority |
|---|---|---|---|---|---|---|---|---|---|
| clap | https://crates.io/crates/clap | CLI parsing | MIT/Apache-2.0 | Mature | Low | safe | none | Already in `deep-eye-cli` | P0 |
| ratatui | https://crates.io/crates/ratatui | TUI | MIT | Mature | Med (crossterm) | safe | none | Optional interactive scan view; not needed yet | P2 |
| dialoguer | https://crates.io/crates/dialoguer | Prompts | MIT | Mature | Low | safe | none | Already used for onboard/setup prompts | P0 |
| reqwest | https://crates.io/crates/reqwest | HTTP client | MIT/Apache-2.0 | Mature | Med-High (hyper, rustls) | safe | rustls; no OpenSSL by default | Core transport for AI/MCP/tools; keep `default-features=false` | P0 |
| hyper | https://crates.io/crates/hyper | HTTP primitives | MIT | Mature | Med | safe | via rustls | Indirect (reqwest). Direct only if custom server/proxy needed | P2 |
| rustls | https://crates.io/crates/rustls | TLS | Apache-2.0/ISC | Mature | Med | minimal unsafe | Pure-Rust TLS, no OpenSSL | TLS backend; keep. Needed for TLS-fingerprint control | P0 |
| tokio | https://crates.io/crates/tokio | Async runtime | MIT | Mature | Med | safe API, internal unsafe | none | Runtime for AI/MCP/tools; keep feature-minimal | P0 |
| scraper | https://crates.io/crates/scraper | HTML parsing (CSS selectors) | MIT | Mature | Med (html5ever) | safe | none | Could replace Python crawl parsing if ported; not yet needed in Rust | P2 |
| lol_html | https://crates.io/crates/lol_html | Streaming HTML rewrite | BSD-3-Clause | Active (Cloudflare) | Med | safe | none | Useful for streaming crawl/extraction at scale | P2 |
| regex | https://crates.io/crates/regex | Regex | MIT/Apache-2.0 | Mature | Low | safe | none | Already used; no backtracking DoS | P0 |
| url | https://crates.io/crates/url | URL parsing | MIT/Apache-2.0 | Mature | Low | safe | none | Scope/injection checks; already used | P0 |
| hickory-dns (trust-dns) | https://crates.io/crates/hickory-resolver | DNS resolver | MIT/Apache-2.0 | Mature | Med | safe | DoH/DoT via rustls | For DNS recon / OAST callbacks in Rust; Python owns recon today | P1 |
| rusqlite | https://crates.io/crates/rusqlite | SQLite bindings | MIT | Mature | Low-Med | unsafe bindings to C SQLite | none | Memory/history store; keep `bundled` for portability | P0 |
| sqlx | https://crates.io/crates/sqlx | Async SQL | MIT/Apache-2.0 | Mature | High (many DB drivers) | safe | none | Overkill vs rusqlite for single-file SQLite; FTS via SQLite directly | P2 |
| serde | https://crates.io/crates/serde | Serialization | MIT/Apache-2.0 | Mature | Low | safe (derive) | none | Everywhere | P0 |
| serde_yaml | https://crates.io/crates/serde_yaml | YAML | MIT/Apache-2.0 | Deprecated (unmaintained) | Low | safe | none | Used for config/skills. Risk: unmaintained; consider `serde_yaml_ng` or `saphyr` | P0 (migrate P1) |
| ring | https://crates.io/crates/ring | Crypto primitives | ISC-style | Mature | Med | C+asm (BoringSSL-derived) | Own TLS; not OpenSSL | Transitively via rustls; do not call directly | P0 |
| jsonwebtoken | https://crates.io/crates/jsonwebtoken | JWT parse/verify | MIT | Mature | Low (ring) | safe | none | JWT testing/config validation in Rust tools | P1 |
| age | https://crates.io/crates/age | File encryption | MIT/Apache-2.0 | Mature | Med | safe | X25519/ChaCha | Encrypt stored secrets/session files at rest | P1 |
| boring / impersonation (`boring`, `rquest`) | https://github.com/refactorordie/rquest | TLS fingerprint impersonation | MIT/Apache-2.0 (rquest) | Active, less formal | High (BoringSSL C) | C (BoringSSL) | Uses BoringSSL, not rustls | Needed only if Deep Eye must mimic browser JA3/JA4; couples to OpenSSL-like C build. Python side already has fingerprint module | P2 |
| rmcp (modelcontextprotocol) | https://crates.io/crates/rmcp | Official-ish MCP SDK | MIT | Young | Med | safe | none | Deep Eye has custom MCP (`deep-eye-mcp`); evaluate protocol conformance, don't rewrite | P1 |
| osv crate / osv.dev API | https://osv.dev | Vulnerability advisory data | Apache-2.0 (API) | Service | n/a | n/a | none | Parse OSV JSON via serde; CVE DB sync. Prefer API + serde over bespoke |
| cargo-audit | https://crates.io/crates/cargo-audit | RustSec advisory scan | MIT/Apache-2.0 | Mature | dev tool | safe | none | CI gate over Cargo.lock | P0 |
| cargo-deny | https://crates.io/crates/cargo-deny | Licenses, bans, advisories, sources | MIT/Apache-2.0 | Mature | dev tool | safe | none | Enforce license allowlist + duplicate/ban list + git source policy | P0 |
| proptest | https://crates.io/crates/proptest | Property testing | MIT/Apache-2.0 | Mature | dev | safe | none | Fuzz scope matching, redaction, parsers | P1 |
| insta | https://crates.io/crates/insta | Snapshot tests | Apache-2.0 | Mature | dev | safe | none | Snapshot report/JSON output, config parsing | P1 |
| wiremock | https://crates.io/crates/wiremock | Async HTTP mocking | MIT/Apache-2.0 | Active | dev (hyper) | safe | none | Test AI provider / MCP over HTTP without network | P1 |
| mockito | https://crates.io/crates/mockito | Sync HTTP mocking | MIT | Active | dev | safe | none | Simpler sync variant; wiremock better fits tokio stack | P2 |
| printpdf / genpdf | https://crates.io/crates/printpdf | PDF generation | MIT | Active | Med | safe | none | Only if PDF reporting moves to Rust; Python ReportLab owns it now | P2 |
| `redact`-style secret scanning (`secretscan`) | https://github.com/rust-sec-secrets/… (evaluate) | Secret detection | varies | Young | dev | safe | none | `deep-eye-core::redact` already custom; keep and test rather than add | P2 |

Crate URLs verified against crates.io/docs.rs/GitHub at time of writing; re-check versions before adopting.

## Supply-chain safeguards

| Control | Tool | Action |
|---|---|---|
| Advisory scan | `cargo-audit` | CI job over committed `Cargo.lock`; fail on vulnerability advisories |
| Policy (licenses/bans/sources) | `cargo-deny` | `[licenses]` allowlist MIT/Apache-2.0/BSD-3/ISC; `[advisories]`; `[bans]` deny duplicates + unmaintained (flags serde_yaml); `[sources]` deny unknown registries/git |
| Lockfile | `Cargo.lock` | Commit it (workspace binary); review diffs on dependency bumps |
| Vendoring | `cargo vendor` | Optional for air-gapped builds; keep `.cargo/config.toml` source replacement out of default CI |
| MSRV | `rust-version = "1.82"` | Pin in `rust-toolchain.toml`; `cargo msrv` or CI matrix checks |
| Minimal features | `default-features = false` | Keep reqwest pattern; audit tokio/clap features |
| Reproducibility | `--locked` | All CI builds/tests use `cargo test --locked` |

## Adoption plan

- **P0 (now):** keep rustls-only HTTP, rusqlite bundled, clap/dialoguer, regex/url/serde. Add `cargo-audit` + `cargo-deny` CI, commit `Cargo.lock`, enforce `--locked` and MSRV 1.82.
- **P1 (next):** migrate off unmaintained `serde_yaml` (evaluate `serde_yaml_ng`/`saphyr`); wiremock for AI/MCP tests; insta snapshots; proptest on scope/redaction; osv.dev advisory parsing via serde; `jsonwebtoken` if JWT checks land in Rust; `age` for encrypted secret/session storage; hickory-dns only if DNS recon migrates; evaluate `rmcp` for MCP protocol conformance.
- **P2 (evaluate):** ratatui TUI, scraper/lol_html if crawl parsing moves to Rust, sqlx (only if DB grows beyond SQLite), `boring`/`rquest` impersonation (only if JA3/JA4 spoofing becomes a hard requirement; accept BoringSSL C/OpenSSL-like build cost), printpdf (only if PDF moves to Rust).

## Limitations / risks

- Version numbers and maintenance status drift; the table is a snapshot, not pinned. Verify against crates.io/docs.rs.
- `serde_yaml` is unmaintained; a migration touches config + skills parsing and needs snapshot tests before switching.
- `rusqlite` `bundled` compiles SQLite C (needs a C compiler; acceptable, portable, but adds build time).
- TLS fingerprint impersonation (`boring`/`rquest`) pulls in BoringSSL C and contradicts the current rustls-only posture; treat as a deliberate, isolated decision, never a global swap.
- `rmcp` is young; Deep Eye's MCP is bespoke and working; conformance evaluation only, no rewrite.
- License claims are from crates.io metadata at survey time and must be re-validated by `cargo-deny`.
- Bridges to the Python legacy code (PyO3/subprocess) are out of scope for this doc.

## Non-goals

- No rewriting the Python scanner in Rust.
- No weaponized payloads or target interaction.
- No secrets/API keys or scanning of live targets.
- No new dependency added in this task; this is a survey only.
