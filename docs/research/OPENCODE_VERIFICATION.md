# OpenCode Verification Report

- **Branch:** `feat/rust-monorepo-agentic-core`
- **Commit:** `81bd6b1`
- **Date:** 2026-12-20
- **Toolchain:** rustc 1.100.1, cargo 1.100.1 (stable, rust-toolchain.toml components: rustfmt, clippy)
- **Scope:** Rust workspace only (`crates/{deep-eye-core,agent,ai,tools,mcp,skills,cli}`). Python legacy, `docs/research/raw`, docs/research raw content untouched. No commits/pushes.

## Commands and exact results

| # | Command | Exit code | Result |
|---|---------|-----------|--------|
| 1 | `cargo fmt --all -- --check` | 0 | Clean, no diff |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 | `Finished dev profile` with zero warnings |
| 3 | `cargo test --workspace` | 0 | All 41 tests passed, 0 failed, 0 ignored |

### Test counts/names (`cargo test --workspace`)

- **deep-eye-agent** (unittests, 4 passed):
  - `tests::agent_plan_tool_report_updates_memory`
  - `tests::agent_rejects_invalid_llm_output`
  - `tests::agent_max_steps_terminates`
  - `tests::allowlist_policy_blocks_unlisted_tool_in_agent_loop`
- **deep-eye-ai** (unittests, 4 passed):
  - `tests::retries_retryable_errors_then_succeeds`
  - `tests::does_not_retry_non_retryable_and_redacts`
  - `tests::router_fails_over_to_second_provider`
  - `tests::parse_error_uses_orvex_shape`
- **deep-eye-cli (binary unittests)** (0 tests)
- **deep-eye-cli integration `tests/cli.rs`** (4 passed):
  - `non_interactive_onboard_creates_valid_config_without_key_prompt`
  - `onboard_with_env_key_never_writes_key_plaintext`
  - `validate_rejects_placeholder_key_in_config`
  - `skills_list_prints_repo_skills`
- **deep-eye-core** (unittests, 17 passed):
  - `config::tests::env_expansion_and_defaults`
  - `config::tests::rejects_placeholder_key`
  - `config::tests::rejects_missing_key_via_env`
  - `config::tests::normalizes_website_url_to_api_base`
  - `config::tests::rejects_enabled_scope_with_empty_hosts`
  - `config::tests::onboarding_config_is_valid_with_env_key`
  - `config::tests::env_default_syntax`
  - `redact::tests::redacts_bare_keys_and_assignments`
  - `redact::tests::redactor_masks_registered_secret_even_if_short`
  - `redact::tests::redacts_orvex_prefixed_key`
  - `memory::tests::in_memory_store_roundtrip`
  - `memory::tests::sqlite_store_roundtrip_and_reopen`
  - `scope::tests::allows_matching_host_port_and_path`
  - `scope::tests::denies_excluded_path_bad_port_and_private_ip`
  - `scope::tests::denies_out_of_scope_hosts_and_apex_wildcard`
  - `scope::tests::disabled_scope_still_blocks_private_networks`
  - `scope::tests::empty_allowed_hosts_denies_when_enabled`
- **deep-eye-mcp** (unittests, 5 passed):
  - `tests::framer_roundtrip`
  - `tests::decode_rejects_bad_json`
  - `tests::stdio_lifecycle_tools_and_permissions`
  - `tests::stdio_timeout_and_process_exit`
  - `tests::server_handler_responds_to_initialize_list_and_errors`
- **deep-eye-skills** (unittests, 3 passed):
  - `tests::loads_frontmatter_and_playbooks_and_skips_invalid`
  - `tests::missing_directory_warns_not_panics`
  - `tests::discovers_repo_agents_skills`
- **deep-eye-tools** (unittests, 4 passed):
  - `tests::allowed_dry_run_tool_succeeds_and_validates_args`
  - `tests::scope_policy_denies_out_of_scope_and_audits`
  - `tests::call_budget_and_allowlist_enforced`
  - `tests::audit_file_is_written_as_jsonl`
- **Doc-tests:** 0 across all crates.

**Total:** 41 passed, 0 failed, 0 ignored.

**Failures:** none.

**Fixes made:** none. No test or source changes were required; working tree has only the new untracked report plus pre-existing `docs/research/` content.

## Requested coverage inspection

### Provider config / redaction — covered
- Env expansion (`${ORVEX_API_KEY}`, `${VAR:-fallback}`), Orvex default base URL and website→API normalization, placeholder-key rejection, missing-env-key rejection, enabled-scope empty hosts rejection, onboarding config validity (`deep-eye-core/src/config.rs`).
- Redaction of bare provider keys (`sk-`, `ovx_`, `ghp_`, etc.), Bearer tokens, `key=value` assignments, registered short secrets (`redact.rs`).
- Retryable retry, non-retryable no-retry, error-message redaction, provider failover, Orvex-shaped error parsing (`deep-eye-ai`).
- CLI `config validate` rejects placeholder key and does not echo it (`tests/cli.rs`).

**Gaps:** no tests for OpenAI/Ollama/OpenAI-compatible provider config paths; no live HTTP transport test (only `MockTransport`); no test for overlapping/multiple registered secrets, URL-embedded credentials, or redaction in audit/observation paths; no test verifying actual request headers are redacted.

### Onboarding non-interactive — covered
- `onboard --non-interactive` creates config with pinned model/scope hosts and `api_key_env`, works without env key, warns to stderr, never writes plaintext key even when env key set.
- `validate_rejects_placeholder_key_in_config`; `skills_list_prints_repo_skills` also exercises onboard.

**Gaps:** interactive/TTY onboarding path untested; non-Orvex provider onboarding flags untested; no assertion on file permissions of generated config; no explicit test of `--non-interactive` without `DEEP_EYE_NONINTERACTIVE` env (one test sets both).

### Memory — covered
- Shared roundtrip exercise against both `InMemoryStore` and `SqliteMemory`: task save/load, finding upsert dedupe by id, observation append/list, summary save/load, session listing.
- SQLite reopen persistence test.

**Gaps:** concurrent store access/locked DB behavior, corrupted DB/open failure, schema migration/versioning, empty-session queries, ordering guarantees for observations/findings, large payload handling, error paths for poisoned mutex.

### Tool policy — covered
- Scope policy denies out-of-scope URL and writes audit entry with reason.
- Dry-run tool succeeds plus invalid-args denial.
- Allowlist denial and call-budget exhaustion.
- Audit JSONL file content.
- Agent-loop denial records `allowed=false` without executing.

**Gaps:** non-dry-run `http_get` network execution, timeout enforcement, response size limits, empty/unknown tool name, invalid JSON argument types beyond missing field, multiple policy composition, per-session vs global call budget isolation, audit file append/error behavior, redaction inside tool output.

### MCP framing / lifecycle — covered
- Newline JSON-RPC encode/decode roundtrip and bad/blank JSON decode rejection.
- Real stdio child-process lifecycle via Python mock: initialize, tools/list, tools/call, allowlist denial, shutdown.
- Request timeout and child process exit (`Transport` error).
- In-process server handler for initialize, tools/list, unknown method (-32601), plus `MockServer` call_tool allow/deny.

**Gaps:** fragmented/partial reads and oversized lines, stderr handling, request-id correlation under concurrent/in-flight calls, notification handling, Content-Length framing (if required beyond newline), server `tools/call` success/error path in handler tests, env var passing to child, repeated initialize/reinitialize, shutdown-kill fallback for unresponsive process.

### Skills loader — covered
- Frontmatter skill parsing, playbook metadata derivation from headings/trigger condition, invalid skill skip with warning count, README exclusion, body load, available block, missing directory warning, repo `.agents/skills` discovery (`pentest`).

**Gaps:** malformed YAML frontmatter, nested directories/duplicate skill names, deterministic ordering, non-UTF8/unreadable files, symlink handling, multiple search roots precedence, reload/change detection, available-block truncation/size limits.

### Agent loop mock LLM — covered
- Scripted mock LLM drives plan → allowed tool → denied out-of-scope tool → report; asserts status, step count, allowed flags, observations, memory task/summary, prompt includes tool schema and prior observations.
- Invalid non-JSON output surfaces `AgentError::Llm`.
- `max_steps` termination status.
- Allowlist policy denial inside agent loop.

**Gaps:** empty-goal validation path, fenced/markdown-wrapped JSON handling and unknown action error, LLM provider error propagation, tool execution error that is not `Denied`, findings aggregation from `ToolOutput.findings` into report/memory, skills injection into prompt (`skills: Some(...)`), session isolation across concurrent runs, malformed arguments for registered tools, non-zero temperature/request field assertions.

## Residual summary
All required checks are green with real execution on the current commit. No test-only fixes were needed. Main residual risk is edge/adversarial coverage: non-Orvex provider configs, live HTTP/tool execution and limits, MCP concurrency/framing edge cases, and agent findings/skills/error-path tests.

---

## Re-verification after engine core patch

- **Branch:** `feat/rust-monorepo-agentic-core`
- **HEAD commit:** `81bd6b1` (unchanged; new work is uncommitted)
- **Dirty-tree note:** dirty working tree. `M crates/deep-eye-core/src/lib.rs` (exports + `mod cpe/tech/version/vuln`); untracked `crates/deep-eye-core/src/cpe.rs`, `version.rs`, `tech.rs`, `vuln.rs`; untracked `docs/research/` (including this report). Nothing committed or pushed.
- **Scope:** rerun Rust verification only; no feature rewrites, no test fixes needed, no Python/raw docs touched.

### Commands and exact results

| # | Command | Exit code | Result |
|---|---------|-----------|--------|
| 1 | `cargo fmt --all -- --check` | 0 | Clean, no diff |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Finished dev profile, zero warnings |
| 3 | `cargo test --workspace` | 0 | All 63 tests passed, 0 failed, 0 ignored |

### Test counts

- deep-eye-agent: 4
- deep-eye-ai: 4
- deep-eye-cli binary: 0
- deep-eye-cli integration (`tests/cli.rs`): 4
- deep-eye-core: **39** (was 17; +22 new)
- deep-eye-mcp: 5
- deep-eye-skills: 3
- deep-eye-tools: 4
- Doc-tests: 0
- **Total: 63 passed, 0 failed, 0 ignored.**

### New engine-core tests (all passed)

- `cpe::tests::parses_standard_cpe`
- `cpe::tests::handles_escaped_colon_and_backslash`
- `cpe::tests::rejects_bad_prefix_count_part_and_escape`
- `cpe::tests::any_and_na_roundtrip`
- `cpe::tests::new_fills_any`
- `version::tests::numeric_segments`
- `version::tests::prerelease_and_postrelease`
- `version::tests::separators_and_metadata_ignored`
- `version::tests::range_bounds`
- `tech::tests::normalizes_names`
- `tech::tests::resolves_known_synonyms`
- `tech::tests::unknown_product_has_no_vendor`
- `tech::tests::parses_banner_product_version`
- `tech::tests::evidence_confidence_is_ordered`
- `vuln::tests::schema_is_idempotent`
- `vuln::tests::version_in_range_and_unbounded`
- `vuln::tests::version_outside_range_is_dropped`
- `vuln::tests::no_version_matches_only_unbounded`
- `vuln::tests::kev_and_epss_boost_are_capped`
- `vuln::tests::unknown_product_yields_nothing`
- `vuln::tests::malformed_catalog_cpe_is_skipped`
- `vuln::tests::product_key_pattern`

### Tech-correlation / CVE coverage gaps

- `vuln::weights::VERSION_EXACT` (0.5) is defined but never used in `correlate`; unbounded rows with an exact CPE version score `VERSION_UNBOUNDED` (0.2). No test covers exact-version CPE matching or asserts the intended weight.
- No coverage of `vulnerable = 0` rows being excluded, or of duplicate CVE rows merging to best confidence (both branches exist in `correlate`).
- No test for `upsert_enrichment` overwrite/update behavior, missing enrichment (`in_kev=false`, `epss=None`), or EPSS out-of-range clamping (e.g. negative or >1).
- Clamp ceiling (0.95) is not actually exercised; highest tested confidence is 0.8.
- SQL `LIKE` pattern construction is unescaped for `%`/`_` and does not test CPE `*`/`?` escaping in CPE fields, embedded wildcard products, or false-prefix collisions (e.g. product name prefixes).
- `cpe.rs`/`tech.rs` don't test wildcard `*`/`?` escaping, non-ASCII normalization, full synonym table, or unknown CPE part; `VersionRange` tests do not exercise `start_excluding` or `end_including`, nor prerelease versions against ranges.
- No end-to-end test chaining `parse_product_version` → `normalize_technology` → `correlate`, no multi-vendor OS/hardware CPE correlation (ProductKey hardcodes `cpe:2.3:a:`), and no persistence test against a file-backed catalog.

**Failures:** none.
**Fixes made:** none.

---

## Final verification pass (P0 safety + CI + Docker Kali)

- **Date:** 2026-12-20
- **Branch:** `feat/rust-monorepo-agentic-core`
- **HEAD commit:** `4d94e1c` (`feat(docker): add hardened Kali container runtime adapter and registry for external tools`)
- **Tree:** clean at start; only this report edited afterwards. No commits or pushes.
- **Toolchain:** rustc 1.100.1, cargo 1.100.1
- **Scope:** Rust workspace only. P0 safety fixes (`9e6f28a`), serde_yaml_ng + CI migration (`0b5c24d`), Docker Kali adapter (`e52eefa`, `4d94e1c`). Python legacy, docs/research raw, `docker/` untouched.

### Commands and exact results

| # | Command | Exit code | Result |
|---|---------|-----------|--------|
| 1 | `cargo fmt --all -- --check` | 0 | Clean, no diff |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Finished dev profile, zero warnings |
| 3 | `cargo test --workspace` | 0 | 86 passed, 0 failed, 0 ignored |
| 4 | `cargo test --workspace --locked` | 0 | 86 passed, 0 failed, 0 ignored; lockfile consistent (no mismatch) |

### Test counts (`cargo test --workspace`, matches `--locked`)

- deep-eye-agent: 5
- deep-eye-ai: 5
- deep-eye-cli binary: 0
- deep-eye-cli integration (`tests/cli.rs`): 4
- deep-eye-core: 39
- deep-eye-mcp: 7
- deep-eye-skills: 3
- deep-eye-tools unittests: 12
- deep-eye-tools integration (`tests/container_tests.rs`): 11
- Doc-tests: 0 across all crates
- **Total: 86 passed, 0 failed, 0 ignored.**

### Requested coverage inspection (all present and passing)

- **Scope URL extraction / redirect:** `deep-eye-tools/src/schema.rs` tests cover URLs in any key, arrays, nested objects, embedded query strings, malformed URL-bearing values failing closed (`extracts_urls_from_any_key_arrays_and_embedded`, `url_bearing_key_with_non_url_value_is_still_extracted`). `deep-eye-tools/src/lib.rs` covers scope checks across keys/arrays/embedded, non-http scheme rejection, and redirects: metadata endpoint redirect denied and not followed (hit count 1), in-scope redirect followed (hit count 2).
- **MCP deny-by-default / env_clear:** `deep-eye-mcp/src/lib.rs` `permissions_deny_by_default_and_star_is_explicit`, `stdio_lifecycle_tools_and_permissions`, `stdio_child_env_is_cleared_except_configured` (parent sentinel absent, explicit env present), plus timeout/exit tests.
- **Redaction before memory / prompt / provider:** agent `secrets_redacted_and_untrusted_output_delimited` asserts canary/newline/ANSI removed from memory observations and later LLM prompt, with `<untrusted_tool_output>` delimiters; AI `request_messages_are_redacted_before_transport` asserts outbound request content redacted before mock transport; `does_not_retry_non_retryable_and_redacts` covers error redaction. Core redact tests cover bare keys, assignments, registered short secrets, `ovx_` keys.
- **Container adapter:** `crates/deep-eye-tools/tests/container_tests.rs` covers hardened argv (`--rm`, cap-drop ALL, no-new-privileges, uid 10001, pids/mem/cpu limits, read-only, no mounts/docker.sock/host env/host network; target one element), scope-before-spawn with fake docker recording (out-of-scope and whitespace target never create record), dangerous args rejected (`--privileged`, `--cap-add`, `-v`, `--mount`, `--network=host`, host runtime network), timeout kills child, output cap + truncation flag, secret redaction and ANSI/control stripping, non-zero exit, argv element preservation (no shell metachar interpretation), curated unique registry, unknown tool rejected.
- **serde_yaml_ng config / skills:** core config tests exercise `load_from_str`, env expansion/defaults, placeholder/missing-key rejection, URL normalization, scope validation, onboarding config, secret-free serialization via `serde_yaml_ng`; skills tests parse YAML frontmatter, skip invalid skills with warnings, missing dir warns, discover repo `.agents/skills`. CI `rust-ci.yml` runs fmt, clippy `--locked`, test `--locked`, cargo-deny, cargo-audit; `Cargo.lock` tracked and contains `serde_yaml_ng`.
- **Failures/regressions:** none.
- **Fixes made:** none; no test-only changes needed.

### Residual gaps

- MCP env test mutates process env (`set_var`/`remove_var`) rather than isolating; fine as-is but not parallel-safe if more env-mutating tests are added.
- Container tests rely on fake `docker` shell script under `/bin/sh` (Unix-only); no real Docker/Kali image execution, `docker build`/smoke script, or seccomp profile test in `cargo test`.
- CI cargo-audit/cargo-deny results not executed locally in this pass (workflow only inspected); clippy/test run without `--locked` for command 2 as requested, and with `--locked` for tests.
- Pre-existing coverage gaps from earlier sections remain (live HTTP transport, non-Orvex providers, interactive onboarding, MCP framing/concurrency, tech/CVE exact-version and edge cases).



### Post-verification note (tech lead)

During the verification pass, `crates/deep-eye-tools/src/container.rs` was briefly rewritten in
the working tree (breaking `container_tests.rs` exports). That rewrite was reverted to the
committed `4d94e1c` implementation; no source/test changes remain from that pass other than this
report. Re-verified after revert:
`cargo fmt --all -- --check` (exit 0), `cargo clippy --workspace --all-targets --locked -- -D warnings`
(exit 0), `cargo test --workspace --locked` (86 passed, 0 failed).

---

## Full Rust parity verification

- **Date:** 2026-12-20
- **Branch:** `feat/rust-monorepo-agentic-core`
- **HEAD:** `58acb17` (`fix(python-legacy): add compliance framework JSON datasets to fix legacy pytest failures`)
- **Tree:** clean at start (`git status --short` empty). Only this report edited afterwards. No commits or pushes.
- **Toolchain:** rustc 1.100.1 (20ddd0171), cargo 1.100.1 (3acc79c0c), `rust-toolchain.toml` = stable + rustfmt + clippy.
- **Scope:** full workspace re-run after the Rust parity port, YAML/chrono migrations, CI/Docker decisions and parity matrix. Python legacy, `docs/research/raw`, `docker/` and Cargo deps untouched. No source or test changes were required.

### Commands and exact results

| # | Command | Exit code | Result |
|---|---------|-----------|--------|
| 1 | `cargo fmt --all -- --check` | 0 | Clean, no diff |
| 2 | `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 | `Finished dev profile`, zero warnings |
| 3 | `cargo test --workspace --locked` | 0 | **121 passed, 0 failed, 0 ignored** |
| 4 | `cargo deny check` | 0 | `advisories ok, bans ok, licenses ok, sources ok` (duplicate/wildcard warnings only) |
| 5 | `cargo audit` | 0 | 214 crate dependencies scanned, 0 vulnerabilities reported |
| 6 | `.deep-venv/bin/python -m pytest -q tests` | 0 | **303 passed, 7 skipped** in 4.39s |

Notes: `cargo audit` loaded 1663 advisories from the RustSec DB and exited 0. `cargo deny check` emits `warning[duplicate]` (base64, getrandom, syn, thiserror, windows-sys) and `warning[wildcard]` (path deps) only; no denies.

### Test counts (`cargo test --workspace --locked`)

- deep-eye-agent: 5
- deep-eye-ai: 5
- deep-eye-cli binary: 0
- deep-eye-cli integration (`tests/cli.rs`): 4
- deep-eye-core: 39
- deep-eye-engine unittests: 3
- deep-eye-engine integration (`tests/parity_tests.rs`): 5
- deep-eye-mcp: 7
- deep-eye-skills: 3
- deep-eye-tools unittests: 12
- deep-eye-tools integration (`tests/container_tests.rs`): 11
- Doc-tests: 0 across all crates
- **Total: 121 passed, 0 failed, 0 ignored.**

### Python legacy skips (7, all `openpyxl not installed`)

`tests/test_compliance_mapping.py:174,210,241`; `tests/test_export_formats.py:195,210,225,240`. `openpyxl` is not in `requirements.txt`/`requirements-dev.txt`, so xlsx validation paths are skipped, not failed.

### Parity matrix inspection (`docs/RUST_PARITY_MATRIX.md` vs code/tests)

Matrix header claims hold: `config/config.example.yaml` has 46 top-level keys; all 23 built-in checks are dispatched in `engine.rs`; 66 check names are reachable via `has(...)`; the documented `_feature_testers` and classic module functions exist.

Mismatches / overstated claims found:

1. **`mobile`** claimed "Implemented" (section 4: "All dispatchable via `enabled_checks`"). `checks/classic/mobile.rs` functions are never called from `engine.rs` or the CLI, no mobile check name is dispatched, and `parity_tests.rs` never calls them. Static helpers exist; the runtime path does not.
2. **`ml_detection` / `anomaly_detector`** claimed "Implemented". `AnomalyDetector` (`checks/classic/infra.rs:390`) is never instantiated outside its own file and `anomaly_detector` has no dispatch branch in `engine.rs`.
3. **`auth_session`** claimed "Implemented" (section 7). `AuthSessionStore` and `AuthSessionConfigView` exist in `pipeline/mod.rs` / `engine.rs:60`, but nothing in the scan path uses them.
4. **`login_replay`** claimed "Implemented". `play_login_macro` (`pipeline/mod.rs:166`) has no caller in engine/CLI and no test.
5. **`notifications`** is listed as "Implemented" in section 2 but "Not ported (documented gap)" in section 7. `notify.rs` exists with payload/sanitization tests, but `send_notifications` is never called by engine/CLI. The section 7 row contradicts section 2 and the known-gaps list.
6. **`subdomain_scanner`** claimed "Implemented" (section 7). `discover_subdomains_by_dns` (`pipeline/mod.rs:522`) has no caller; `ReconResult.subdomains` is never populated.
7. **`oast_server`** claimed "Implemented". `OastServer` works (tested), but it is never started by the engine scan.
8. **`challenge_solver`, `intercepting_proxy`** rows are honest ("Partial"/"Container/external"), and their functions have no engine callers, consistent with the stated gaps.
9. **`proxy`** row says "`scanner.proxy`/HttpConfig proxy | Implemented". `HttpConfig.proxy` exists (`http.rs:43`), but `scanner.proxy` is not read anywhere: `config_view_from_app` ignores `AppConfig` (`engine.rs:152 let _ = cfg;`) and `from_app_config` builds `HttpConfig` without proxy, custom headers or cookies.
10. **`rate_limiting`** row "`http.rs` throttle + config": the throttle exists (`requests_per_second` default 10), but the YAML `rate_limiting` block is never mapped into it.
11. **`passive_mode`** row says "engine honors read-only checks when set via config view". No `passive` code exists in `crates/`; the flag is not even read into the config view. (Marked Partial, but the described partial behavior is absent.)
12. **`experimental`** row "CVE matching seed + config view": the config key is never read; only `cve::builtin_seed_entries` exists.
13. **`directory_bruteforce`, `port_scanner`, `saml_attacks`, `subdomain_takeover`, `cache_poisoning`** (section 6) are dispatched, but only `directory_bruteforce` is exercised by parity tests; the others are untested.
14. **`api_security`, `authentication`, `mass_assignment`** parity tests call them but discard the result with `let _ = ...` (no assertion). Many feature testers (`h2_smuggle`, `cache_deception`, `idor`, `stored_xss`, `email_injection`, `http_method_override`, `host_header_deep`, `crlf_header_inject_deep`, `ssti_engines`, `api_bola_deep`, `websocket_deep`, `sse_injection`, `cloud_misconfig`, `open_redirect_deep`, `hpp_pollution`) have no direct test; 63 public check functions exist vs 22 `check_` call sites in `parity_tests.rs`.
15. **Section 8 "provider status CLI command"**: the actual command is `config providers` (`provider status` does not exist).
16. **`database`** row "JSONL/SQLite memory + ... checkpoint/memory path": SQLite memory exists (`deep-eye-core/src/memory.rs`) and the tool audit log is JSONL, but no scan checkpoint/resume code exists in Rust (Python `core/pentest_state_manager.py` does it).

### YAML/chrono migration verification

- `chrono` absent from `Cargo.toml`, `Cargo.lock` and all `crates/*/Cargo.toml`; replaced by `deep_eye_core::timeutil::Timestamp` (only a local helper named `chrono_stamp()` remains in `cli/main.rs:813`).
- YAML: `saphyr-parser` 0.4 via `deep_eye_core::yaml`; `serde_yaml`/`serde_yaml_ng` absent from the lock.
- `cargo audit` exit 0 confirms the RUSTSEC goals stated in `docs/DEPENDENCY_POLICY.md` for the current lock.

### Failures / regressions

None. No test failed and no clippy/fmt/deny/audit finding was raised.

### Fixes made

None. No test or production file was changed; nothing was committed.

### Residual gaps

- Dispatch wiring gaps listed above (mobile, anomaly_detector, auth_session, login_replay, notifications, OAST start, subdomain discovery, passive_mode) are the largest parity risk: code exists but is not reachable from a scan.
- `config_view_from_app` discards `AppConfig`, so most YAML scan knobs (proxy, rate limits, headers/cookies, mobile, notifications) do not affect an engine scan; only the keys mapped by `apply_engine_view_from_yaml` in the CLI do.
- Coverage: untested feature testers/classic modules, no live HTTP transport, no end-to-end `ScanEngine::scan` test, no non-Orvex provider transport tests, no interactive onboarding test.
- Python xlsx paths remain skipped without `openpyxl`.
- CI jobs (fmt/clippy/test/deny/audit/docker-kali-image) were not executed in CI here; the same local commands were run instead. The Kali Docker build was not re-run.


### Follow-up after wiring fixes (tech lead)

Opencode's parity review flagged code-not-reachable gaps (mobile, anomaly detector, auth_session,
login_replay, notifications, OAST start, subdomain discovery, passive_mode) and discarded
`AppConfig` fields. Follow-up commit `47966b6` wired those services into `ScanEngine::scan` and
`ScannerConfig` (proxy/headers/cookies) into `HttpConfig`, and updated `docs/RUST_PARITY_MATRIX.md`.
Re-verified: `cargo fmt --all -- --check` exit 0, `cargo clippy --workspace --all-targets --locked -D warnings`
exit 0, `cargo test --workspace --locked` 96 passed / 0 failed.

## Skills, defense and module catalog verification

- **Date:** 2026-12-20
- **Branch:** `feat/rust-monorepo-agentic-core`, **HEAD:** `2746683` (`feat(catalog): register defense modules and tools, expose catalog CLI, validate skill readiness and MCP requirements`)
- **Tree:** clean at start (`git status --porcelain` empty). Only this report edited afterwards. No commits or pushes.
- **Scope:** verification after auto-registering `ModuleRegistry` (inventory), extended `SKILL.md` schema with readiness validation, defensive blue-team modules, agent catalog awareness, MCP skill requirement validation and skills expansion research. No production code, raw research docs, docker files, Python legacy tag or Cargo deps touched.

### Commands and exact results

| # | Command | Exit | Result |
|---|---------|------|--------|
| 1 | `cargo fmt --all -- --check` | 0 | Clean, no diff |
| 2 | `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 | `Finished dev profile`, zero warnings |
| 3 | `cargo test --workspace --locked` | 0 | **143 passed, 0 failed, 0 ignored** across 22 `test result:` suites |
| 4 | `cargo deny check` | 0 | `advisories ok, bans ok, licenses ok, sources ok` |
| 5 | `ORVEX_API_KEY=test-placeholder-ovx_0000000000000000 cargo run -q -p deep-eye-cli -- catalog skills` | 0 | 37 skills: 35 ready, 2 degraded, 0 unavailable; no panic |
| 6 | `ORVEX_API_KEY=test-placeholder-ovx_0000000000000000 cargo run -q -p deep-eye-cli -- catalog modules` | 0 | 128 descriptors, 112 unique ids |

`cargo audit` was not run in this pass (only `cargo deny check` was requested).

### Skill catalog

- `catalog skills` (exit 0, empty stderr) reports **37 skills**, matching `deep-eye skills list` (37 lines): 38 markdown files under `.agents/skills` minus the skipped `README.md`.
- 16 `SKILL.md` files (10 under `defense/`) plus 21 playbook markdown files.
- Readiness: **35 `ready`, 2 `degraded`, 0 `unavailable`**. Degraded: `soc-triage` and `threat-intel`, both `missing=[mcp:deep-eye-mcp]` with reason `MCP server/tool 'deep-eye-mcp' not configured` because `config/config.yaml` has `mcp_servers: []`. So 8/10 defense skills are ready, 2 degraded.

### Module catalog

- 128 descriptors: **73 check, 21 pipeline, 34 tool**; 112 unique ids.
- **16 duplicated ids in the CLI binary:** each `container_*` tool is registered twice, once by `kali_tool!` in `crates/deep-eye-engine/src/modules.rs` and once by `register_module!` in `crates/deep-eye-tools/src/container.rs`, because the CLI links both crates.
- `ids()` deduplicates so consumers are unaffected, but the drift tests (`crates/deep-eye-engine/tests/modules_registry.rs`, `crates/deep-eye-tools/tests/module_catalog.rs`) each link only one crate and assert `duplicate_ids()` is empty, so this duplication is invisible to CI.

### Docs vs code

Mismatches found:

1. `docs/RUST_ARCHITECTURE.md` crate layout lists 7 crates and **omits `deep-eye-engine`**; the workspace has 8 (README's table lists all 8).
2. `docs/SKILLS.md` layout table **omits `defense/`**, which holds 10 defensive skills.
3. `docs/AGENTIC_CORE.md:3` says "Python legacy remains authoritative for scanning parity" - stale: Python was removed on this branch (commit `28d37bf`) and is preserved only at tag `legacy-python-v1.4.0`.
4. `docs/AGENTIC_CORE.md` describes the agent prompt as catalog-aware, but `deep-eye agent` (`cmd_agent`, `crates/deep-eye-cli/src/main.rs:708`) never calls `with_catalog`/`with_modules`; only `catalog skills` uses `with_modules`. Catalog awareness is library-level only.
5. `docs/RUST_PARITY_MATRIX.md`: `catalog` is missing from the extra-subcommands list; `notifications` is "Implemented" in section 2 (line 79) but "Not ported" in section 7 (line 138); lines 68 and 178 still reference untouched Python (`utils/logger`, "Python legacy remains untouched") after its removal; known-gap numbering is out of order (1,2,3,4,8,5,6,7).
6. `validate_skill_mcp_requirements` (`crates/deep-eye-mcp/src/lib.rs:85`) is exercised only by its unit test; no CLI or engine caller.
7. `docs/MODULE_REGISTRY.md`'s drift claim holds per crate, but the cross-crate duplicate registrations above escape it.

Verified as matching:

- `docs/MODULE_REGISTRY.md`: `register_module!` + `inventory` mechanism, listed file locations, 5 `ModuleKind` variants and the 6 capability constants all exist as documented.
- `docs/DEFENSE_MODULES.md`: every module and the listed entry points exist (`headers`, `misconfig`, `tls` including `now`, `forensics`, `threat_intel`, `hardening`, `mappings`, `fixtures`); no network I/O in `defense/*.rs`; fixtures are synthetic (RFC 5737 ranges, example domains).
- `docs/SKILLS.md`: frontmatter schema and readiness rules match `crates/deep-eye-skills/src/lib.rs` (all -> `ready`, some -> `degraded`, none -> `unavailable`; never rejected on readiness; `readiness_report`, `ready_skills`, `available_block_with_status`).
- `docs/RUST_PARITY_MATRIX.md` section 11 "10 samples": exactly 10 defense `SKILL.md` files exist.

Unverified: per-check details of `DEFENSE_MODULES.md` beyond spot checks, and the contents of `docs/research/SKILLS_SPEC.md` / `SKILLS_EXPANSION.md` (not compared line by line; out of the permitted edit scope).

### Python and secrets

- `git ls-files | grep -c '\.py$'` = **0**; `find . -name '*.py'` outside `target/`/`.git` = **0**.
- Secret grep (`ovx_live`, `sk-`, `AKIA`, PEM private keys, `xox*`, `ghp_`) over tracked files finds only placeholders, test canaries (`ovx_live_canarysecret1234`, `ovx_live_secretkey12345`), documented examples, and `AKIAIOSFODNN7EXAMPLE`/fake `ghp_...` values in parity tests. No real credentials; `config/config.yaml` is untracked and gitignored.
- No live target scans: tests use mock HTTP servers and fake docker scripts; nothing was pointed at a real target in this pass.

### Fixes made

None. No test was clearly broken: 143/143 pass.

### Residual gaps

- `crates/deep-eye-engine/src/defense/fixtures/stix.json` and `misp.json` are matched by `.gitignore:21` (`*.json`) and untracked, yet `fixtures.rs` `include_str!`s them: a fresh clone would fail to compile `deep-eye-engine` until they are force-added or the ignore rule is narrowed.
- Container tool descriptors are registered twice when engine and tools are linked together.
- The runtime catalog is not wired into the `deep-eye agent` CLI.
- `cargo audit` not run in this pass.


### Follow-up after verifier fixes (tech lead)

Commit `da326ee` addressed the mismatches above: duplicate `container_*` registrations were
removed from `deep-eye-engine/src/modules.rs` (single source in `deep-eye-tools`); the engine
drift test now force-links the `deep-eye-tools` descriptors; `deep-eye agent` builds and passes
the runtime catalog (`with_catalog`/`with_modules`); defense JSON fixtures are tracked via a
`.gitignore` negation; `RUST_ARCHITECTURE`, `SKILLS`, `AGENTIC_CORE` and `RUST_PARITY_MATRIX`
were corrected. Re-verified: fmt exit 0, clippy exit 0, `cargo test --workspace --locked`
143 passed / 0 failed, `cargo deny check` all ok, `cargo audit` no vulnerabilities,
`catalog modules` 112 descriptors with 112 unique ids, `catalog skills` 35 ready / 2 degraded
(`soc-triage`, `threat-intel` need an unconfigured MCP server).

## Tools and attack chains verification

- **Date:** 2026-12-21
- **Branch:** `feat/rust-monorepo-agentic-core`, **HEAD:** `07f54d7` (`docs(readme): document 129 container tools and 135 attack chains`; earlier `a14fe79`)
- **Tree:** clean apart from this appended report (the `README.md` tool/chain count edit was committed as `07f54d7` during the pass). No commits, no pushes, no production code, docker or Cargo changes.
- **Scope:** independent verification of the 129-tool Kali registry, its docs, and the 135-chain attack-chain corpus. All cargo runs used `CARGO_TARGET_DIR=/var/tmp/de-t`.

### Commands and exact results

| # | Command | Exit | Result |
|---|---------|------|--------|
| 1 | `cargo fmt --all -- --check` | 0 | Clean, no diff |
| 2 | `CARGO_TARGET_DIR=/var/tmp/de-t cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 | `Finished dev profile`, zero warnings |
| 3 | `CARGO_TARGET_DIR=/var/tmp/de-t cargo test --workspace --locked` | 0 | **159 passed, 0 failed, 0 ignored** across 24 `test result:` suites (16 with tests, 8 doc-test suites empty) |
| 4 | `cargo deny check` | 0 | `advisories ok, bans ok, licenses ok, sources ok` |
| 5 | `... vulndb chains` | 0 | **135 chains, 15 categories, `errors: []`** |
| 6 | `... tools list` | 0 | **129 tools, all `runtime: docker-kali`, all `container_backed: true`** |
| 7 | `... catalog skills` | 0 | 37 skills: 35 ready, 2 degraded (`soc-triage`, `threat-intel`, `mcp:deep-eye-mcp` unconfigured) |

`vulndb chains` filters behave: `--category cloud` -> 13, `--cve CVE-2024-3400` -> `ac-0054-globalprotect-command-injection`, `--tech OpenResty` -> `ac-0024-openresty-lua-injection`.

Test total rose from 143 to 159 with the new `attack_chains_tests` (9) and `tool_registry_tests`/`container_tests` additions; `cargo test -p deep-eye-engine --locked --test attack_chains_tests` = 9/9 pass.

### Tool registry (129) vs `docs/KALI_DOCKER.md`

- Registry totals per category match the doc table exactly: recon 20, web 24, network 7, active_directory 12, tls 6, cloud 1, supply_chain 2, forensics 21, malware 5, hardening 4, credentials 6, wireless 8, mobile 8, utility 5 = **129**. Name sets, order and categories are identical (0 discrepancies); `tools list` names equal the registry names (129 = 129).
- `container.rs` declares exactly 129 `container_<name>` descriptors, one per registry entry, no extras or gaps.
- Binaries inside `deep-eye/kali-tools:latest` under `--network none --cap-drop ALL --read-only --user 10001`: **129/129 present**; running every registered `version_args` gave **0 failures** (`FAILED=0`).
- Doc image size "5.5 GB compressed layers": image is 5.53 GB disk / 1.43 GB content; wording is loose but the number matches disk usage.

Doc/code mismatches found (not edited; reporting only):

1. **`testssl` row is wrong and its symlink dangles.** The doc says package `testssl.sh` installs `/usr/bin/testssl.sh` and an alias `testssl` is created. In kali-rolling the package ships **`/usr/bin/testssl`** (no `testssl.sh` file), so `/usr/local/bin/testssl -> /usr/bin/testssl.sh` is a dangling symlink. `command -v testssl` still resolves via the real `/usr/bin/testssl`, so the tool works; the doc path and the Dockerfile `ln -s` are both inaccurate.
2. **`gddrescue`/`ddrescue` packages are swapped in the doc.** `/usr/bin/dd_rescue` comes from package **`ddrescue`**; package **`gddrescue`** ships `/usr/bin/ddrescue`. The doc row says `gddrescue -> /usr/bin/dd_rescue`. Both packages are installed and both binaries exist, so the registry entry `ddrescue -> dd_rescue` resolves, but the doc's package attribution is inverted.
3. **`theharvester` case is undocumented.** Registry name `theharvester` maps to binary `theHarvester` (real binary is `/usr/bin/theHarvester`); the alias table has no row for it. Cosmetic, binary present.
4. **`scripts/smoke-kali-tools.sh` is referenced but does not exist.** `scripts/build-kali-tools.sh:18` and `docs/KALI_DOCKER.md` both point to it; only the inline representative-sample loop exists. The full-registry smoke claim is therefore not reproducible from the repo (verified independently here instead).
5. `kinit` and `traceroute` are not literal files in `kali-rolling` Contents: they resolve through dpkg alternatives (`kinit -> kinit.mit`, `/usr/sbin/traceroute -> traceroute.db`). Both work in the image; no action needed, but a Contents-only audit will flag them.
6. `regripper` alias-table row is identity (`regripper -> regripper`, not an alias). Harmless.

### Attack chains (135) vs `docs/ATTACK_CHAINS.md`

- **135 chains**, ids contiguous `ac-0001`..`ac-0135` with no gaps and no duplicates; every file's `category:` equals its directory; 15 categories, counts: web-framework 19, cloud 13, database 12, vpn-edge 11, ci-cd 10, container 10, web-server 10, collaboration 8, crypto-identity 8, network 8, ai-llm 6, desktop 6, supply-chain 6, mobile 4, recon 4.
- Schema matches the doc and the Rust types (`category, cve_ids, detection, hardening, id, mitigation, name, prerequisites, references, safety, stages, tech_stack`).
- Validation invariants hold over the whole corpus: `safety.weaponized == false` **135/135**; `authorization == "required"` **135/135**; every chain has >=1 `https://` reference (**204 refs, 199 unique, 0 non-https**); all stages use a documented `phase` (all 135 have recon/initial-access/execution/impact; persistence in 50, privilege-escalation 12, lateral-movement 8); all `attack_techniques` match `T####`/`T####.###`; **82 CVE refs across 62 chains**, all `CVE-YYYY-NNNN+`.
- Loader `errors` is empty, and the corpus loads with `load_default()`; skills `knowledge: attack_chains:*` refs resolve (`apache-http-server`, `confluence-server`, `fortigate-ssl-vpn`, `spring-framework`, `jenkins` all appear as resolved, not missing).
- No exploit payloads: the only `payload` hits are the `safety.notes` string "no payloads, exploit code or target data" and two sigma rule titles ("HTML Email Payload", "Operator Payload"). No shell commands, URLs to exploit kits, or CVE PoC links.

Spot-check of 5 chains (NVD 2.0 API, live):

| Chain | CVE(s) | Verdict |
|---|---|---|
| `ac-0018-citrix-adc-path-traversal` | CVE-2019-19781 | Correct: Citrix ADC/Gateway 10.5/11.1/12.0/12.1/13.0 path traversal. |
| `ac-0049-fortinet-heap-overflow` | CVE-2022-42475 | Correct: FortiOS SSL-VPN heap overflow, versions 7.2.0-7.2.2/7.0.0-7.0.8/6.x match NVD. |
| `ac-0054-globalprotect-command-injection` | CVE-2024-3400 | Correct: PAN-OS GlobalProtect arbitrary file creation / command injection. |
| `ac-0019-exchange-proxylogon-proxyshell` | CVE-2021-26855/26857/27065/34473/34523/31207 | Correct: all six are the ProxyLogon/ProxyShell set. |
| `ac-0053-sonicwall-ssl-vpn-sqli` | CVE-2019-7481, CVE-2021-20038 | **Mismatch.** CVE-2019-7481 is unauthenticated read access (path traversal, not SQLi); CVE-2021-20038 is a mod_cgi stack overflow. SonicWall's SRA SQLi is CVE-2021-20028. Title/name "SQL injection to credential theft" does not match the cited CVEs. |

Broader check: every `(product, cve)` pair (82 unique) was resolved against NVD and compared by product tokens; **81/82 match** the cited product. The one borderline hit is `ac-0028-apache-druid-rce`, where CVE-2023-25194 is a Kafka Connect issue (relevant to Druid's Kafka ingestion, but the CPE names Kafka Connect, not Druid). CVE-2021-25646 in the same chain is a genuine Druid RCE.

Reference URL plausibility: 12 randomly sampled reference URLs fetched -> **12/12 HTTP 200** (NVD, kubernetes.io, docs.aws.amazon.com, openresty.org, cwiki.apache.org, attack.mitre.org). Host distribution is 72 hosts, 82 NVD detail pages plus first-party vendor docs; no shorteners, no lookalike domains.

### Python, secrets, live targets

- `git ls-files | grep -c '\.py$'` = **0**; `find . -name '*.py'` outside `target/`/`.git` = **0**.
- Secret grep (`AKIA`, `sk-`, `ovx_*`, PEM private keys) over changed files finds only documented placeholders/canaries (`AKIAIOSFODNN7EXAMPLE`, `ovx_...placeholder`, a truncated `-----BEGIN RSA PRIVATE KEY-----` header string used as a redaction test input).
- No real-target scans: tests bind `127.0.0.1:0` mock servers; the chain corpus is static YAML; `vulndb chains` and `tools list` are offline (`--network none` for every container run in this pass).

### Fixes made

None. Nothing was clearly broken: fmt/clippy/test/deny all clean, 129/129 tools resolve, 135/135 chains validate.

### Residual gaps

- `ac-0053-sonicwall-ssl-vpn-sqli` cites the wrong CVEs for SQL injection (CVE-2021-20028 is the correct one); needs a corpus fix by the owner, not a verifier edit.
- `ac-0028-apache-druid-rce` cites a Kafka Connect CVE; acceptable as context but not a Druid CVE.
- `scripts/smoke-kali-tools.sh` is referenced but absent; the "full registry smoke" claim in `docs/KALI_DOCKER.md` is unbacked by the repo.
- `docs/KALI_DOCKER.md` alias table: `testssl.sh` path wrong (binary is `/usr/bin/testssl`), `gddrescue`/`ddrescue` packages swapped, `theHarvester` case not listed. Registry and image both work regardless.
- Dockerfile `/usr/local/bin/testssl -> /usr/bin/testssl.sh` symlink is dangling (harmless because `/usr/bin/testssl` exists).
