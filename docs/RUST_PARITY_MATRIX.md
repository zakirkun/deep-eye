# Python -> Rust Parity Matrix

Date: 2026-12-20. Branch: `feat/rust-monorepo-agentic-core`.
Python legacy (`deep_eye.py`, `core/`, `modules/`, `utils/`, `ai_providers/`) lived in this repo
until the Rust migration; it is preserved at git tag `legacy-python-v1.4.0` as frozen reference.
The Python source is no longer in the working tree. Status values: **Implemented** (Rust code +
tests), **Container** (implemented via Docker Kali runtime, no host binaries), **Partial**
(implemented core path, documented external/runtime gap).

Inventory source: `docs/parity/PYTHON_INVENTORY.md`.

## 1. CLI flags (`deep_eye.py`)

| Python flag | Rust CLI (`deep-eye`) | Status | Notes |
|---|---|---|---|
| `-u/--url` | global `-u/--url`, `scan -u` | Implemented | Runs full Rust engine scan when no subcommand |
| `-c/--config` | global `-c/--config` (default `config/config.yaml`) | Implemented | |
| `-v/--verbose` | global `-v/--verbose` | Implemented | tracing filter |
| `--version` | clap `--version` | Implemented | |
| `--no-banner` | global `--no-banner` | Implemented (accepted, no banner) | |
| `--formats` | global `--formats`, `scan --formats` | Implemented | html/pdf/json/sarif/junit/csv/xlsx |
| `--diff BASE CUR` | global `--diff` | Implemented | `crates/deep-eye-engine/src/diff.rs` |
| `--diff-output`, `--diff-format` | global | Implemented | html/json/csv renderers |
| `--retest-new BASELINE` | global `--retest-new` | Implemented | Recomputes severity summary (Python bug fixed) |
| `--scope-nl TEXT` | global `--scope-nl` | Implemented | `deep-eye-engine/src/scope_nl.rs` |
| `--setup`, `--setup-force` | global `--setup`; `onboard --force` | Implemented | Interactive TTY + non-interactive path |

Extra Rust subcommands: `onboard`, `agent`, `mcp` (serve/servers/tools/call), `skills`
(list/show), `config` (validate/show/providers), `vulndb` (seed/correlate/links/sync/status), `scan`,
`tools` (list/version). MCP server mode exposed via `mcp serve` (stdio JSON-RPC 2.0).

## 2. Top-level config keys (46 in `config/config.example.yaml`)

| Key | Rust handling | Status |
|---|---|---|
| `ai_providers` | `deep-eye-core` AppConfig + `deep-eye-ai` + `deep-eye-engine/src/ai/provider_compat.rs` | Implemented |
| `scanner` | `deep-eye-engine/src/engine.rs` (`EngineConfigView`) | Implemented |
| `vulnerability_scanner` | `checks/*` dispatch in engine | Implemented |
| `websocket` | `checks/feature/web.rs` + `classic/web.rs` | Implemented |
| `ml_detection` | `checks/classic/infra.rs` `AnomalyDetector`, wired in `engine.rs` per-URL | Implemented (pure Rust heuristic, engine-wired) |
| `osint` | `recon/mod.rs` passive OSINT subset | Partial (no HIBP key integration; passive only) |
| `payload_obfuscation` | `ai/mod.rs` `obfuscate_payload` all techniques | Implemented |
| `api_security` | `checks/classic/web.rs` `check_api_security` | Implemented |
| `business_logic` | `checks/classic/web.rs` `check_business_logic` | Implemented |
| `authentication` | `checks/classic/web.rs` `check_authentication` | Implemented |
| `file_upload` | `checks/classic/web.rs` `check_file_upload` | Implemented |
| `collaboration` | library-style Python only | Not ported (out of scanner path; documented gap) |
| `reconnaissance` | `recon/mod.rs` + engine recon phase | Implemented |
| `reporting` | `formats/mod.rs` + engine export | Implemented |
| `openapi` | `pipeline/openapi.rs` + engine seed | Implemented |
| `auth_session` | `pipeline/mod.rs` + engine applies role cookies/headers before scan | Implemented |
| `ai_planner` | `ai/mod.rs` `plan_with_ai`/`plan_without_ai` | Implemented |
| `evidence_summary` | `ai/mod.rs` `summarize_evidence` | Implemented |
| `fp_replay` | `ai/mod.rs` `fp_replay` (ordered AFTER AI triage) | Implemented |
| `idor` | `checks/feature/web.rs` `check_idor` | Implemented |
| `jwt_deep` | `checks/feature/web.rs` `check_jwt_deep` | Implemented |
| `stored_xss` | `checks/feature/web.rs` `check_stored_xss` | Implemented |
| `compliance` | `compliance/mod.rs` (PCI-DSS/SOC2/ISO27001 embedded maps) | Implemented |
| `rag` | offline CVE seed correlation + `cve/mod.rs`; TF-IDF replaced by offline correlate; `deep-eye-cve` SQLite catalog with NVD 2.0 / CISA KEV / FIRST EPSS ingest (`deep-eye vulndb sync|status`) | Partial (NVD/KEV/EPSS ingest done; OSV/GHSA, CVE 5.x, exploit index, FTS5 query pending) |
| `ai_triage` | `ai/mod.rs` `triage_vulnerabilities` | Implemented |
| `bug_bounty` | `ai/mod.rs` `generate_bounty_reports` | Implemented |
| `captcha` | `pipeline/mod.rs` `detect_captcha` + engine skip | Implemented |
| `login_replay` | `pipeline/mod.rs` macro player + engine auth-store application | Implemented |
| `templates` | `templates/mod.rs` parser/loader/matcher/executor | Implemented |
| `challenge_solver` | `pipeline/mod.rs` `detect_challenge` | Partial (detection; Playwright solve is container/browser external) |
| `intercepting_proxy` | `pipeline/mod.rs` config/command builder | Container/external (mitmproxy process, not host-installed) |
| `tls_evasion` | Rust uses rustls; curl_cffi impersonation not bundled | Partial (documented gap; container/manual option) |
| `logging` | CLI tracing + legacy `utils/logger` removed with the Python tree (tag `legacy-python-v1.4.0`) | Implemented (Rust logging via tracing) |
| `database` | SQLite memory + JSONL audit + offline CVE schema | Partial (scan checkpoint/resume not ported) |
| `rate_limiting` | `http.rs` throttle + `rate_limiting.requests_per_second` -> `EngineConfigView.rate_limit_rps` | Implemented |
| `proxy` | `ScannerConfig.proxy` -> `HttpConfig.proxy` -> reqwest | Implemented |
| `advanced` | crawl exclusions, scope, timeouts in `crawl.rs`/`http.rs` | Implemented (browser-use AI not ported) |
| `scope` | `deep-eye-core/src/scope.rs` + engine + tools + MCP | Implemented |
| `oast` | `pipeline/mod.rs` `OastServer` | Implemented |
| `passive_mode` | `engine.rs` restricts dispatch to passive check allowlist when enabled | Implemented |
| `experimental` | `EngineConfigView.experimental_enabled`; offline CVE seed/schema in `cve/mod.rs` | Partial (online NVD/OSV sync is backlog; no Rust scraper) |
| `mobile` | `checks/classic/mobile.rs` static/manifest/plist/ssl-pin/ai-chain; engine runs artifact scan when `mobile.enabled` | Implemented (Frida attach external, Python parity) |
| `plugin_manager` | `plugins/mod.rs` declarative JSON/YAML plugins + trait | Implemented (Rust-native plugins; Python drop-ins not executed) |
| `notifications` | `notify.rs` + engine sends webhooks at end of scan; SMTP plan | Implemented (SMTP delivery plan external) |
| `secrets_scanner` | `secrets/mod.rs` patterns + entropy + whitelist | Implemented |
| `tools` | `deep-eye-tools/src/container.rs` + `config.example.yaml` tools runtime | Container |

## 3. Built-in checks (`core/vulnerability_scanner.py`)

All implemented in `crates/deep-eye-engine/src/checks/builtin.rs` and dispatched from
`engine.rs`: `sql_injection`, `xss`, `command_injection`, `ssrf`, `xxe`, `path_traversal`,
`csrf`, `open_redirect`, `cors_misconfiguration`, `security_misconfiguration` (missing
headers), `lfi`, `rfi`, `ssti`, `crlf_injection`, `host_header_injection`, `ldap_injection`,
`xml_injection`, `insecure_deserialization`, `authentication_bypass`, `information_disclosure`,
`sensitive_data_exposure`, `jwt_vulnerabilities`, `broken_authentication` (+ aliases
`api_vulnerabilities`, `graphql_vulnerabilities`). Tests: `tests/parity_tests.rs`.

## 4. `_feature_testers` (27)

Implemented in `crates/deep-eye-engine/src/checks/feature/web.rs`:
`cors_csp`, `jwt_deep`, `graphql_deep`, `idor`, `stored_xss`, `email_injection`,
`cache_deception`, `h2_smuggle`, `supply_chain_js`, `waf_fingerprint`, `ssrf_cloud`,
`open_redirect_deep`, `hpp_pollution`, `http_method_override`, `host_header_deep`,
`crlf_header_inject_deep`, `ssti_engines`, `api_bola_deep`, `websocket_deep`,
`sse_injection`, `cloud_misconfig`, `php_webshell`; mobile testers
(`frida_mobile`, `android_static`, `ios_plist`, `mobile_ssl_pinning`, `mobile_ai_chain`)
in `checks/classic/mobile.rs`. All dispatchable via `enabled_checks`.

## 5. Classic modules wired in `VulnerabilityScanner.scan`

`api_security` (+ GraphQL), `business_logic`, `authentication`, `file_upload`, `websocket`,
`anomaly_detector`, `secret_scanning`, `nosql_injection`, `http_smuggling`, `race_condition`,
`log4shell`, `oauth_testing`, `mass_assignment`, `prototype_pollution` — implemented in
`crates/deep-eye-engine/src/checks/classic/web.rs` and `infra.rs`, dispatched by engine.

## 6. Extra engine modules (5)

`directory_bruteforce`, `port_scanner`, `saml_attacks`, `subdomain_takeover`,
`cache_poisoning` — implemented in `checks/classic/infra.rs`. `port_scanner` network scan is
implemented for tests/local opt-in; sanctioned external scans go through the Docker Kali
container (`deep-eye-tools::container`), host has no pentest binaries.

## 7. Pipeline services

| Service | Rust location | Status |
|---|---|---|
| `login_replay` | `pipeline/mod.rs` | Implemented |
| `auth_session` | `pipeline/mod.rs` | Implemented |
| `captcha_detection` | `pipeline/mod.rs` | Implemented |
| `challenge_solver` | `pipeline/mod.rs` detection | Partial (Playwright solve external) |
| `intercepting_proxy` | `pipeline/mod.rs` command/config | Container/external |
| `template_engine` | `templates/mod.rs` | Implemented |
| `openapi_ingest` | `pipeline/openapi.rs` | Implemented |
| `recon`/`osint` | `recon/mod.rs` | Implemented (passive subset) |
| `subdomain_scanner` | `pipeline/mod.rs` DNS discovery, wired when `scan_subdomains` | Implemented |
| `oast_server` | `pipeline/mod.rs`; engine starts it when `oast.enabled` and records callbacks | Implemented |
| `secrets_scanner` + `secret_scanning` | `secrets/mod.rs` | Implemented |
| `cve_intelligence` | `cve/mod.rs` + `deep-eye-core::{cpe,version,tech,vuln}` | Partial (schema/correlate/seed; online scrapers not Rust) |
| `compliance` | `compliance/mod.rs` | Implemented |
| `ai_planner`/`evidence_summary`/`ai_triage`/`bug_bounty`/`fp_replay` | `ai/mod.rs` | Implemented |
| `plugin_manager` | `plugins/mod.rs` | Implemented (declarative + trait) |
| `browser_automation` | Playwright/browser-use external | Not ported (documented gap) |
| `notifications` | Python legacy | Not ported (documented gap) |
| `mobile/frida` | `checks/classic/mobile.rs` static | Partial (live Frida external) |

## 8. AI providers

All Python provider entries have a Rust path through `ai/provider_compat.rs` +
`deep-eye-ai` OpenAI-compatible transport: `orvex` (primary hardened), `openai`, `claude`,
`grok`, `ollama`, `gemini`, `openrouter`, `orcarouter`, `requesty`, `mistral`, `groq`,
`lmstudio`, `litellm`, `nvidia_nim`; failover via `ProviderRouter`; key via env; redaction;
retry/backoff/timeout. Tests cover config/redaction/retry/failover; `provider status` CLI
command lists compatibility.

## 9. Reporting / export formats

`formats/mod.rs`: `html`, `pdf` (minimal valid PDF), `json`, `sarif`, `junit`, `csv`,
`xlsx` (SpreadsheetML XML), plus diff `html/json/csv`. All validated in parity tests.

## 10. Tools / container boundary

All external pentest tools are container-backed (`deep-eye-tools/src/container.rs`,
`ToolSpec { runtime: "docker-kali", container_backed: true }`), no host-binary fallback;
`deep-eye tools list|version` and `deep-eye mcp serve` expose them with scope-before-spawn.
Image: `docker/kali-tools/Dockerfile` (Kali Rolling curated toolset), CI build job added.

## Known remaining gaps (explicit decisions)

1. `tls_evasion` browser JA3/JA4 impersonation: not bundled in Rust (rustls-only posture);
   use external proxy/container for impersonation needs.
2. `challenge_solver` Playwright solve and `browser_automation`: detected/structured but
   browser runtime is external, not a host-installed pentest binary.
3. `notifications`: Rust builds webhook payloads and sends Slack/Discord HTTP webhooks; SMTP
transport is represented as an explicit plan and requires an external mail relay config.
4. `cve_intelligence` online NVD/OSV scrapers and pickle RAG: Rust has offline schema,
   correlate engine, seed entries, reference links; full online sync is backlog (P0/P1 in
   `docs/research/IMPLEMENTATION_BACKLOG.md`). `experimental` key accepted, not driving new scrapers.
8. `database` scan checkpoint/resume (`core/pentest_state_manager.py`) is not ported; memory and
   audit persistence are.
5. `collaboration` and `reporting/interactive_report` demo modules are library-only in Python;
   not in Rust engine path.
6. `browser_use` AI optional mode: not ported (Playwright/browser-use are optional Python deps).
7. Python legacy is removed from this branch and preserved at tag `legacy-python-v1.4.0`; it
   stays frozen as reference.


## 11. Skills, defense and module registry (Rust extensions)

| Area | Rust location | Status |
|---|---|---|
| Extended SKILL.md schema (`tools/modules/knowledge/context/mcp` + `de.*`) with readiness validation | `crates/deep-eye-skills/src/lib.rs` | Implemented |
| Auto-registering `ModuleRegistry` (`inventory` + `register_module!`) | `crates/deep-eye-core/src/module_registry.rs`, `crates/deep-eye-engine/src/modules.rs` | Implemented |
| Defensive modules: headers, misconfig, TLS, forensics, threat intel, hardening, mappings | `crates/deep-eye-engine/src/defense/` | Implemented (offline fixtures) |
| Agent catalog-aware prompt + unregistered tool rejection | `crates/deep-eye-agent/src/lib.rs` | Implemented |
| MCP skill requirement validation | `crates/deep-eye-mcp/src/lib.rs` | Implemented |
| Skills expansion research + defensive sample skills | `docs/research/SKILLS_EXPANSION.md`, `.agents/skills/defense/` | Implemented (research + 10 samples) |
| Live browser/Playwright, challenge solve, Frida attach, SMTP send, online NVD/OSV sync | external runtime | Gap (documented above) |
