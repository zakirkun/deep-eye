# Engineering: Tech → CVE Correlation Foundation (Rust)

Branch: `feat/rust-monorepo-agentic-core`. Scope: `crates/deep-eye-core` only.
Sources: `docs/research/raw/03-tech-correlation.md`, `docs/research/raw/04-cve-database.md`.
No network, no pickle, no secrets, no Python changes.

## Files changed

| File | Status | Contents |
|---|---|---|
| `crates/deep-eye-core/src/lib.rs` | modified | `pub mod cpe/tech/version/vuln;` + re-exports. Existing exports untouched. |
| `crates/deep-eye-core/src/cpe.rs` | new | CPE 2.3 formatted-string parse/format. |
| `crates/deep-eye-core/src/version.rs` | new | Tolerant version compare + `VersionRange`. |
| `crates/deep-eye-core/src/tech.rs` | new | Fingerprint normalization + banner parse. |
| `crates/deep-eye-core/src/vuln.rs` | new | Minimal SQLite schema + offline correlation + scoring. |

## Public API

### `cpe`
- `Cpe23` (11 attributes), `Part {Application, OperatingSystem, Hardware}`.
- `Cpe23::parse(&str) -> Result<Cpe23, CpeError>`, `Display` (round-trips).
- `Cpe23::new(part, vendor, product, version)` fills the rest with `*`.
- `CpeError`: `BadPrefix`, `AttributeCount(usize)`, `BadPart(String)`, `DanglingEscape`.
- Escapes `\:` and `\\` handled; split happens before unescape.

### `version`
- `compare_versions(a, b) -> Ordering`: numeric runs vs word runs; separators ignored;
  `+metadata` dropped; trailing zeros trimmed; leading `v`/`version` dropped;
  pre-release words (`rc`, `alpha`, `beta`, …) sort below absence; post-release words
  (`p`, `sp`, `patch`, …) above.
- `VersionRange { start_including, start_excluding, end_including, end_excluding }`,
  `contains(&str)`, `is_unbounded()`.

### `tech`
- `EvidenceMethod {TlsOrDns, Favicon, Html, Banner, Header}` with `confidence()`
  (0.4 / 0.6 / 0.8 / 1.0 / 1.0).
- `normalize_name`, `lookup_synonym`, `normalize_technology(name, version, method) -> Technology`.
- `Technology { name, vendor, product, version, method }`, `confidence()`, `cpe_prefix()`.
- `parse_product_version("nginx/1.25.3 (Ubuntu)") -> Some(("nginx", "1.25.3"))`.
- Unknown products get `vendor = None` → correlation refuses them (no guessing).

### `vuln`
- `SCHEMA_SQL`: `cve_entries`, `cpe_match`, `kev`, `epss`, `sync_state` (subset of the full DDL in 04).
- `open_in_memory() -> Connection`, `insert_cpe_match(..)`, `upsert_enrichment(..)`.
- `ProductKey { vendor, product }`, `cpe_like_pattern()` → `cpe:2.3:a:<v>:<p>:%`.
- `correlate(&Connection, &Technology) -> Result<Vec<Correlation>, CatalogError>`.
- `Correlation { cve_id, confidence, in_kev, epss }`.

## Confidence scoring (deterministic)

`weights::base`:
| version known | match | bounded range | base |
|---|---|---|---|
| yes | in range / equal | yes | 0.6 |
| yes | yes | no | 0.2 |
| yes | no | any | 0.0 (dropped) |
| no | – | yes | 0.0 (dropped) |
| no | – | no | 0.1 |

Boosts: KEV `+0.1`, EPSS `+0.1 * min(epss, 1.0)`. Final `clamp(0.0, 0.95)`.
Ordering is fixed: rows are read `ORDER BY cve_id, match_id`; duplicate CVEs keep max confidence.
Malformed catalog CPE rows are skipped, not fatal.

## Tests

`cargo test -p deep-eye-core`: 39 passed (17 pre-existing + 22 new: 5 cpe, 4 version, 5 tech, 8 vuln).
Workspace: `cargo test --workspace` all green; `cargo clippy --workspace --all-targets -- -D warnings` clean;
`cargo fmt --all` applied.

Covered: CPE round-trip with escapes, ANY/NA, bad inputs; numeric/prerelease/separator ordering;
range inclusivity/exclusivity; synonym resolution; banner parse; schema idempotency; in-range vs
unbounded; out-of-range drop; KEV+EPSS cap; unknown product; malformed CPE skip.

## Gaps

- CPE WFN binding and proper CPE name matching (wildcard attribute semantics) not implemented; lookup uses `LIKE` on the vendor/product prefix only.
- Product synonym table is a small static list, not NVD-derived.
- `cpe_match` does not model `target_sw`/`target_hw`/`update` constraints.
- No CVSS-based severity ordering of results, no OSV/GHSA ecosystems.
- Full ingestion schema (source, ingest_run, raw_record, quarantine, FTS5) not ported.
- No integration tests against a real catalog fixture.

## Backlog

**P0**
- CPE attribute matching semantics (`*`/`-`/escaped) instead of `LIKE` prefix.
- Validate `cpe_match` rows on insert (reject malformed CPE at write time too).
- Property tests for `compare_versions` (totality, antisymmetry, transitivity).

**P1**
- Port full DDL + migrations (`PRAGMA user_version`) from 04.
- Severity/CVSS ordering and EPSS percentile in `Correlation`.
- Derive synonym/product table from NVD CPE dictionary at ingest time.

**P2**
- OSV/GHSA ecosystem ranges (`>=1.0 <1.2` expressions).
- FTS5 search over CVE descriptions.
- CLI/tool wiring in `deep-eye-tools` once correlation is stable.
