# Dependency & supply-chain policy (Rust workspace)

Scope: `Cargo.toml`, `Cargo.lock`, `deny.toml`, `.github/workflows/rust-ci.yml`, `scripts/ci.sh`.

## YAML crate: `serde_yaml_ng` 0.10

`serde_yaml` is deprecated/unmaintained (`0.9.34+deprecated`) and `serde_yaml_ng` still pulled
unmaintained `unsafe-libyaml`. Migrated to pure-Rust `saphyr-parser` 0.4
(https://crates.io/crates/saphyr-parser, maintained) via `deep_eye_core::yaml` (Value/parse/serialize
subset). No `unsafe-libyaml` in the dependency graph.

Migration is a rename only: workspace dependency, three `Cargo.toml` entries
(`deep-eye-core`, `deep-eye-skills`, `deep-eye-cli`) and the `serde_yaml::` paths in
`crates/deep-eye-core/src/config.rs`, `crates/deep-eye-skills/src/lib.rs`, `crates/deep-eye-cli/src/main.rs`. Behavior and tests unchanged
(`cargo test --workspace --locked` green).

Alternative considered: `saphyr` (pure-Rust YAML) — not a drop-in for serde `Value`; would need a
rewrite of config/frontmatter parsing. Re-evaluate if `serde_yaml_ng` goes stale.

## License policy (`deny.toml`)

Allowlist verified by running `cargo deny check licenses` on the current graph: MIT, Apache-2.0,
Apache-2.0 WITH LLVM-exception, BSD-3-Clause, ISC, Unicode-3.0, Zlib, CDLA-Permissive-2.0
(webpki-roots CA data). BSD-2-Clause and MPL-2.0 are not needed yet; add only if a real dependency
requires them (cargo-deny warns `license-not-encountered` for unused entries).
Copyleft expressions (`r-efi` LGPL-2.1-or-later, `libsqlite3-sys` SQLite public domain) are satisfied
by the permissive branch of their OR expression.

## Advisories, bans, sources

- `[advisories]`: deny yanked crates; ignore list is empty. `chrono` was replaced with the
  internal `deep_eye_core::timeutil::Timestamp` (UTC RFC3339 formatting/parsing) to clear
  RUSTSEC-2026-0543. `unsafe-libyaml` (RUSTSEC-2024-0449) was removed by migrating YAML to
  pure-Rust `saphyr-parser`. `cargo audit` should report zero warnings after these changes.
- `[bans]`: duplicate versions warn (not fail); wildcard requirements warn (workspace crates are
  path deps with no version, which cargo-deny counts as wildcards).
- `[sources]`: only the crates.io registry allowed; unknown registries and git sources deny.

Current state: `cargo deny check` → advisories ok, bans ok, licenses ok, sources ok
(duplicate warnings only). `rusqlite` was bumped 0.32 → 0.44 for RUSTSEC-2026-0459
(libsqlite3-sys SQLite CVE-2026-119375).

## CI (`rust-ci.yml`) and local run

Jobs: `fmt`, `clippy` (`-D warnings`), `test --locked`, `deny` (EmbarkStudios/cargo-deny-action),
`audit` (rustsec/audit-check).

Local:

```bash
scripts/ci.sh              # fmt + clippy + test + deny/audit
SKIP_AUDIT=1 scripts/ci.sh  # skip deny/audit when tools are not installed
cargo install cargo-deny cargo-audit --locked
```

## Update cadence

- Monthly: run `cargo update`, `cargo audit`, `cargo deny check`; commit `Cargo.lock` changes with the
  advisory results.
- On any RUSTSEC advisory affecting a locked crate: patch or pin the dependency in the same PR.
- Quarterly: re-check maintenance of YAML/parsing crates (this doc).
