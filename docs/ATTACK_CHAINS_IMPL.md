# Attack Chains: Implementation Notes

Companion to `docs/ATTACK_CHAINS.md` (schema contract owned by tech lead).

## Module

`crates/deep-eye-engine/src/attack_chains.rs`

| Item | Purpose |
|---|---|
| `AttackChain`, `Tech`, `Stage`, `Detection`, `Safety` | `serde` model of the YAML schema |
| `Category`, `Phase` | kebab-case enums; `Category: FromStr` for the CLI `--category` flag |
| `AttackChain::validate() -> Vec<String>` | per-entry invariants; empty vector = valid |
| `AttackChainKb` | corpus loader + queries |
| `AttackChainKb::default_dir()` / `load_default()` | `<repo>/data/attack_chains` via `CARGO_MANIFEST_DIR/../../` |
| `AttackChainKb::load_dir(&Path)` | recursive `*.yaml`/`*.yml`, sorted for determinism |

Registered as `ModuleKind::Pipeline` with `ModuleCapability::OFFLINE` through
`register_module!` in the module file itself (link-time `inventory`), id
`attack_chains`.

## Validation split

Per-entry, in `validate()`: non-empty `id` with `ac-` prefix, non-empty `name`,
`^CVE-\d{4}-\d{4,}$` for every `cve_ids`, at least one stage with a non-empty
summary, at least one ATT&CK id matching `^T\d{4}(\.\d{3})?$`, `safety.weaponized
== false`, `safety.authorization` in `{required, recommended}`, at least one
`https://` reference, non-empty `tech_stack` with non-empty `product`.

Corpus-wide, in `load_dir`: id uniqueness and `(product lowercase, cve)`
uniqueness. Both are reported via `AttackChainKb::errors()`, never panics; a bad
file is dropped and the rest of the corpus still loads. A missing directory is an
empty KB with no errors.

## Queries

`by_tech` matches product or vendor as a case-insensitive substring.
`by_cve` is case-insensitive equality. `by_category` is exact. `by_attack_technique`
matches the exact id or its sub-techniques (`T1190` matches `T1190.001`).
`categories()` returns `BTreeMap<Category, usize>` over populated categories only.

## CLI

`deep-eye vulndb chains [--tech X] [--cve Y] [--category Z]` loads the default
corpus and prints `{count, errors, chains}` as JSON. Filters intersect. An unknown
`--category` is a hard error listing the accepted names via the `FromStr` message.

## Tests

`crates/deep-eye-engine/tests/attack_chains_tests.rs` uses small fixtures under
`tests/fixtures/attack_chains/` and temp dirs for the invalid cases (weaponized,
bad CVE, missing stage, http-only reference, duplicate id, duplicate tech/CVE
pair). The default-corpus test asserts `>= 100` entries only when
`data/attack_chains` exists and is non-empty; otherwise it prints a skip line, so
it cannot pass on a fabricated count.
