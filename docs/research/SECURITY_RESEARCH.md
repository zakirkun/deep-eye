# Security Research Synthesis — Deep Eye

Date: 2026-12-20. Branch: `feat/rust-monorepo-agentic-core`.
Scope: defensive/authorized-use research only. No live scans, exploits, weaponized payloads, or secrets.

## Research index

| # | File | Domain | Author session (Orca) |
|---|------|--------|-----------------------|
| 01 | `docs/research/raw/01-pentest-tools.md` | Pentest tools landscape + Rust/MCP integration candidates | `5dbcaf32-3dd6-41b4-ac81-f09d7064629e` (omp) |
| 02 | `docs/research/raw/02-skills-taxonomy.md` | Security skills taxonomy + SKILL.md metadata/ethics | `ee9824a8-d398-4d9e-a6c6-cdcdb69ca1c4` (omp) |
| 03 | `docs/research/raw/03-tech-correlation.md` | Tech fingerprint -> version -> CVE/CPE/OSV/GHSA/KEV/EPSS | `9d30b0ec-486a-4264-b4ee-0f4baff00f22` (omp) |
| 04 | `docs/research/raw/04-cve-database.md` | CVE DB sources, schema, ingestion, licensing, indexing | `9eb4f458-cf5c-49ed-9fe8-e0fc3a549a08` (omp) |
| 05 | `docs/research/raw/05-agentic-llm-security.md` | Agentic/LLM security: prompt injection, MCP, scope, memory, audit | `0e4c3853-80ca-4a9f-97ec-4cca0bc0155b` (omp) |
| 06 | `docs/research/raw/06-rust-security-ecosystem.md` | Rust crates, supply chain, MSRV, TLS posture | `f76c0c41-7dbd-445e-9006-15ed4bb2bce5` (omp) |
| 07 | `docs/research/raw/07-security-topics.md` | OSINT, threat intel, cloud, mobile, web/API, detection, compliance | `5f030764-aab7-4c6b-84d8-482bdb4224d3` (omp) |

Synthesized / derived documents:

| File | Purpose | Author session |
|------|---------|----------------|
| `docs/research/IMPLEMENTATION_BACKLOG.md` | Prioritized P0/P1/P2 engineering backlog (areas A-F) with acceptance tests | `6b849297-b654-47f3-b4da-e61d0df063fe` (omp) |
| `docs/research/CATALOG.md` | Consolidated tool/feed/skill/crate catalog (license, maturity, ADAPT/WRAP/REFERENCE, priority) | `6b849297-b654-47f3-b4da-e61d0df063fe` (omp) |
| `docs/research/SKILLS_SPEC.md` | Concrete SKILL.md metadata schema, validation rules, authorization block, P0 skills | `6b849297-b654-47f3-b4da-e61d0df063fe` (omp) |
| `docs/research/ENGINEERING_TECH_CVE_PATCH.md` | Implemented Rust tech/CVE correlation foundation + original gaps | `4181db77-a21a-4f3b-8e57-877e3f54e0dd` (omp, existing session) |
| `docs/research/OPENCODE_VERIFICATION.md` | Unit test / fmt / clippy verification, initial + re-verification | `0d439ba3-f278-43e6-9cf9-aa47b665da70` (opencode) |

## Key findings

### 1) Pentest tools landscape (raw 01)
- 60+ tools across 10 categories. Integration split: **ADAPT** concepts cleanly into Rust/MIT crates; **WRAP** GPL/AGPL/proprietary tools only as separate processes (never link/bundle).
- P0 candidates: `httpx`, `nuclei`, `nmap` (WRAP process only; NPSL), ZAP API, `trivy`, `gitleaks`, `oasdiff`.
- Critical caveat: wrapped tools can escape scope via redirects/subdomains; Rust layer must re-check every resolved host, not trust `-t` flags. MCP children need env allowlist, timeout, audit entry.

### 2) Security skills taxonomy (raw 02, SKILLS_SPEC.md)
- Existing repo skills are path-only markdown; frontmatter is cosmetic today. Adopt Agent Skills spec (`agentskills.io/specification`) with Deep Eye extensions under `metadata.de.*`.
- Two dimensions: authorization/content class (`defensive`, `dual-use`, `offensive-authorized`, `prohibited`, `sensitive-data`) × 14 workflow domains.
- Ethics/authorization invariant: every workflow skill needs a 6-point block (scope source, allowed targets, prohibited actions, data handling, stop conditions, disclosure path). `offensive-authorized` requires `de.authorization: required` + non-empty scope; `prohibited` shipped skill rejected; never refuse on topic alone, gate on target/authorization.
- P0 new skills: `web-api`, `governance/authorization-and-ethics`, `meta/skill-authoring`; update `pentest`/`bug-bounty` metadata.

### 3) Tech correlation (raw 03)
- Current Python matcher is keyword `LIKE %tech%` and naive CPE `split(':')`; false positives across all versions. No EPSS.
- Pipeline: fingerprint (headers/HTML/templates/favicon/TLS/DNS/banners) -> `Technology{vendor,product,version,confidence}` -> normalize CPE 2.3 / purl / VERS -> offline SQLite correlation -> scored finding. Fingerprinting online, correlation offline (no target data sent to NVD/OSV).
- Licenses: NVD public domain, OSV schema Apache-2.0, GHSA CC-BY-4.0, KEV CC0, EPSS free (lookup-only API; CSV mirror), Wappalyzer data GPL/commercial (do not vendor; use MIT wappalyzergo semantics as reference).

### 4) CVE database (raw 04)
- Sources & cadence: NVD API 2.0 (rate limit 5 req/30s keyless, 50/30s keyed, 120-day delta windows), NVD JSON feeds+META sha256, CISA KEV daily, FIRST EPSS daily CSV, OSV, GHSA, MITRE CVE 5.x.
- Replace denormalized legacy DB and unsafe pickle RAG with normalized SQLite schema with provenance (`source`, `ingest_run`, `raw_record`, `cve`, `cpe_match`, `kev`, `epss_history`, quarantine) + FTS5 (already enabled in bundled rusqlite).
- Rust-first `crates/deep-eye-cve` design; keep Python working via compatibility views during migration.

### 5) Agentic/LLM security (raw 05)
- 24-threat catalog mapped to repo with 20 concrete gaps. Critical/P0:
  - G2 `ScopeToolPolicy` checks only key literally named `url` — bypass via `href`/`target`/`endpoint`/array/query content.
  - G3 `HttpGetTool` follows redirects without execution-boundary scope re-check (SSRF/redirect escape).
  - G4 MCP allow-all on empty allowlist + `*`; G5 MCP stdio inherits full parent env.
  - G8 agent observations/memory stored unredacted; G10 provider redacts response/error but not request messages.
  - G1 tool output injected verbatim into prompt (indirect prompt injection).
- Backlog has ready-to-write unit tests (mock transport/http server/stdin scripts) for each.

### 6) Rust ecosystem (raw 06)
- Keep rustls-only `reqwest`, bundled `rusqlite`, `clap`, `dialoguer`, `tokio`, `regex`, `url`, `serde`.
- `serde_yaml` is unmaintained — P1 migrate to `serde_yaml_ng`/`saphyr` with snapshot tests.
- P0 supply chain: commit `Cargo.lock`, `--locked` CI, `cargo-audit`, `cargo-deny` license/source policy.
- P1 dev tools: `wiremock`, `insta`, `proptest`; `boring`/`rquest` rejected as default (BoringSSL C contradicts rustls posture).

### 7) Security topics / standards (raw 07)
- P0: ATT&CK ID on findings, OWASP API Top 10 + ASVS IDs, CIS cloud mapping data model, Sigma template in blue-team skill, authorization gate in bug-bounty/red-team skills, compliance disclaimer.
- P1: STIX 2.1 export, MASVS/WSTG IDs, Prowler ingest, YARA-X, NIST CSF/HIPAA mappings, OSV/Grype SBOM ingest.
- Explicit refusal boundaries: unauthorized targets, weaponized/evasive payloads, credential theft at scale, C2/persistence/lateral movement for real use, doxxing/deanonymization.

## Implemented in this branch (Rust, offline & isolated)

`crates/deep-eye-core/src/{cpe.rs,version.rs,tech.rs,vuln.rs}` (+ `lib.rs` exports):
- CPE 2.3 parse/format with escaped `\:`/`\\`, ANY/NA round-trip.
- Tolerant version comparison (`compare_versions`) and `VersionRange`.
- Technology normalization + synth map, banner `product/version` parser, evidence confidence.
- SQLite schema subset (`cve_entries`, `cpe_match`, `kev`, `epss`, `sync_state`), deterministic offline `correlate()` with KEV/EPSS boost capped at 0.95.
- Tests: +22 unit tests in deep-eye-core (39 total in crate; 63 workspace).

No network, no pickle, no Python changes, no all-in-one scanner parity claims.

## Verification

Opencode ran, on dirty tree after engineering patch:
- `cargo fmt --all -- --check` -> exit 0
- `cargo clippy --workspace --all-targets -- -D warnings` -> exit 0
- `cargo test --workspace` -> exit 0, **63 passed, 0 failed, 0 ignored**

Full detail: `docs/research/OPENCODE_VERIFICATION.md`.

## Top next actions

1. **P0 safety fixes** from `IMPLEMENTATION_BACKLOG.md` C1-C3 / raw 05 G2-G5, G8, G10: scope URL extraction + redirect policy, MCP deny-by-default/env_clear, redaction before memory/prompt/provider request.
2. **P0 tech/CVE**: NVD/KEV/EPSS ingestion + full provenance/FTS5 schema (`crates/deep-eye-cve`), replace pickle RAG.
3. **P0 skills**: frontmatter validation + authorization invariants in `deep-eye-skills`, create P0 skills per `SKILLS_SPEC.md`.
4. **P0 tool adapters**: WRAP `httpx`/`nuclei`/`nmap`/ZAP/`trivy`/`gitleaks`/`oasdiff` via owned MCP/adapter with host re-check.
5. **P1 governance**: `cargo-audit`/`cargo-deny` CI, YAML crate migration, wiremock/insta/proptest.
