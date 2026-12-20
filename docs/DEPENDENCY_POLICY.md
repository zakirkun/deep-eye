# Dependency & supply-chain policy (Rust workspace)

Scope: `Cargo.toml`, `Cargo.lock`, `deny.toml`, `.github/workflows/rust-ci.yml`, `scripts/ci.sh`.

## YAML crate: `serde_yaml_ng` 0.10

`serde_yaml` is deprecated/unmaintained (`0.9.34+deprecated`). Replaced with `serde_yaml_ng` 0.10.0
(https://crates.io/crates/serde_yaml_ng, repo https://github.com/acatton/serde-yaml-ng), a maintained
fork with the same `serde` API (`Value`, `Mapping`, `from_str`, `from_value`, `to_string`).
`serde_yaml_ng` 0.10 still depends on `unsafe-libyaml` (same C binding as `serde_yaml`), so that
transitive risk is unchanged; if an advisory lands on `unsafe-libyaml`, track the upstream fix in
`serde_yaml_ng` or re-evaluate `saphyr`.

Migration is a rename only: workspace dependency, three `Cargo.toml` entries
(`deep-eye-core`, `deep-eye-skills`, `deep-eye-cli`) and the `serde_yaml::` paths in
`core/src/config.rs`, `skills/src/lib.rs`, `cli/src/main.rs`. Behavior and tests unchanged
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

- `[advisories]`: deny yanked crates. Ignored: `RUSTSEC-2026-0543` (chrono unmaintained; tracked in
  chronotope/chrono#1768). Every ignore needs the RUSTSEC id and the upstream fix/issue.
  `cargo audit` also warns on `RUSTSEC-2024-0449` (unsafe-libyaml unmaintained, pulled in by
  `serde_yaml_ng`) as an allowed warning; no fix available upstream yet.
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
