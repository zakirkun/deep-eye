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
