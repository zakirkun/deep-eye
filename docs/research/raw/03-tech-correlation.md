# 03 - Technology fingerprint -> version -> CVE / CPE / OSV / GHSA / KEV / EPSS correlation

Status: research. No code changed. All claims cite public sources. Repo grounding: Deep Eye 1.4.0 (legacy Python) + Rust workspace `crates/*` 0.1.0.

## 1. Where Deep Eye stands today (grounding)

| Fact | Evidence in repo |
|---|---|
| CVE matching is keyword-only: `LIKE %tech%` against `description`, `affected_products`, `product`, `vendor` | `modules/cve_intelligence/cve_matcher.py` `match_technology_cves` |
| CPE extraction is a naive `split(':')` on the URI; ignores `\:` escaping and the range fields (`versionStartIncluding`, `versionEndExcluding`, ...) | `modules/cve_intelligence/cve_scraper.py` `_extract_affected_products` |
| Local DB already stores `affected_products`, `vendor`, `product`, `versions`, `cvss_vector`, `exploit_available` | `data/cve_intelligence.db` `cve_entries` schema |
| NVD API 2.0, CISA KEV, Exploit-DB, MITRE scraping already exist in a maintenance script | `scripts/update_cve_database.py`, `cve_scraper.py` |
| No EPSS ingest anywhere | grep `epss` in `modules/`, `utils/`, `core/` -> no hits |
| Fingerprinting = WAF regexes over headers/body only; no technology catalog, no version extraction | `modules/waf_fingerprint/detector.py` `_SIGNATURES` |
| Rust side has no CVE/fingerprint code yet; only `core` (config, memory, scope, redact, SQLite), `tools` (Tool trait, findings), `ai`, `mcp`, `skills`, `agent`, `cli` | `crates/*/src` |

Consequence: today a finding like "nginx" can match every CVE whose description contains "nginx", across all versions. That is the main false-positive source this task addresses.

## 2. Target pipeline

```
HTTP response / TLS cert / DNS / favicon / banner
        │  (fingerprint)
        ▼
Technology { name, vendor, product, version?, confidence, evidence[] }
        │  (normalize)
        ▼
Identifiers { cpe23?, purl?, vers? }
        │  (correlate, offline)
        ▼
Vulnerability { cve, ghsa, osv ids, severity, cvss, kev, epss, exploit_refs }
        │  (score)
        ▼
Finding { technology, version, cve, confidence, priority(SSVC-like) }
```

Design rule: fingerprinting is online (it touches the target), correlation is offline against a synced local database. This matches Deep Eye's existing split between scan and `data/cve_intelligence.db`, and keeps rate-limited upstreams (NVD) out of the scan path.

## 3. Fingerprint / technology detection sources

| Method | What it yields | Public source / docs | License / terms | Maturity | Relevance to Deep Eye | Recommendation | Prio |
|---|---|---|---|---|---|---|---|
| HTTP headers (`Server`, `X-Powered-By`, `Via`, `X-Generator`) + cookies | product, often version (`nginx/1.25.3`) | RFC 9110 https://www.rfc-editor.org/rfc/rfc9110 | IETF (public) | High | Already partially used by `waf_fingerprint` | Add a header parser that emits `(product, version)` and feeds `Finding.kind` | **P0** |
| HTML meta/generator, script src paths, asset hashes | framework/CMS, sometimes version | Wappalyzer fingerprint format (community fork) https://github.com/enthec/webappanalyzer | GPL-3.0 (repo) | High | No equivalent today | Re-implement a small original catalog; do NOT vendor GPL data into MIT crate | P1 |
| wappalyzergo (Go, Wappalyzer-style engine) | tech + version, includes `cpe` per technology | https://github.com/projectdiscovery/wappalyzergo | MIT | High | Closest permissive reference; can port rules | Reference for rule semantics; port to Rust, attribute MIT | P1 |
| WhatWeb plugins | tech, version, CPE-ish fields | https://github.com/urbanadventurer/WhatWeb | GPL-2.0 | High | Ruby, GPL | Use as test oracle only, never copy plugin data | P2 |
| Nuclei `tech-detect.yaml` | Wappalyzer-style regexes over response | https://github.com/projectdiscovery/nuclei-templates/blob/main/http/technologies/tech-detect.yaml | MIT (nuclei-templates LICENSE.md) | High | Deep Eye already has a template engine (`modules/template_engine`) | Load as a template, extract `technology`/`version` matcher groups | P1 |
| Favicon hash (mmh3 / MurmurHash3) | stable product identity when headers are stripped | Shodan: http://blog.shodan.io/deep-dive-http-favicon ; hash CLI https://book.shodan.io/command-line-tools/shodan-hash | Shodan docs (public) | Medium | Cheap, one request, good for appliance/panel detection | Implement mmh3 (32-bit signed) in Rust; map hash -> tech in local table | P1 |
| TLS certificate (subject CN/O, SAN, issuer, serial) | org, product hints, sometimes version | RFC 5280 https://www.rfc-editor.org/rfc/rfc5280 | IETF | High | Deep Eye has no TLS inspection module | Parse cert with `rustls`/`x509-parser`, feed org/product hints at low weight | P2 |
| DNS (PTR, TXT, CNAME to SaaS) | hosting platform (e.g. Cloudflare, Shopify) | RFC 1034/1035 https://www.rfc-editor.org/rfc/rfc1034 | IETF | High | `modules/reconnaissance` exists | Add PTR/TXT/CNAME signals as low-confidence tech hints | P2 |
| nmap service/version probes (`nmap-service-probes`) | service banner -> product/version | https://github.com/nmap/nmap ; https://nmap.org/book/man-version-detection.html | NPSL (nmap Public Source License), not OSI https://nmap.org/book/man-legal.html | High | `modules/port_scanner` exists | Do not link NPSL code into MIT crates; use banner parsing on our own probes | P2 |
| Banner/version extraction (`Server`, SSH, FTP, SMTP, DB) | product + version grammar | CPE 2.3 naming https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf | NIST public domain | High | Needed for version grammar | Reuse CPE vendor/product vocabulary for normalization | P0 |
| Error pages / stack traces | framework + version (`Django 4.2`, `Tomcat/9.0.x`) | OWASP WSTG https://owasp.org/www-project-web-security-testing-guide/ | CC-BY-SA 4.0 | Medium | Scanner already captures evidence | Regex catalog over captured bodies, version-capture groups | P1 |

Rule of engagement: only fingerprint an authorized target (existing `ScopePolicy` in `crates/deep-eye-core/src/scope.rs`).

## 4. Normalization: CPE 2.3, purl, VERS, SBOM

### 4.1 CPE 2.3

- Spec: NISTIR 7695 (naming), 7696 (matching), 7697 (dictionary). https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf , https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/cpe
- Formatted string: `cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:<edition>:<language>:<sw_edition>:<target_sw>:<target_hw>:<other>` (11 attributes, `*` ANY, `-` NA).
- Escaping: literal `:` inside a field is `\:`; backslash itself `\\`. The current Python splitter ignores this (repo fact above) and will mis-parse such CPEs.
- Binding to WFN is required for correct matching (case-fold, punctuation collapse), not string equality.
- Dictionary/API: CPE API `https://services.nvd.nist.gov/rest/json/cpes/2.0` , docs https://nvd.nist.gov/developers/products . Same rate limits as CVE API (see 5.1).
- Reference implementation: https://pages.nist.gov/cpe-reference-implementation (Java).

Recommendation: implement a CPE 2.3 formatted-string parser + WFN binder in `deep-eye-core` (pure, no I/O, unit-testable). Never compare CPE strings textually.

### 4.2 purl

- Spec: https://github.com/package-url/purl-spec (MIT), standardized as ECMA-427 https://ecma-international.org/publications-and-standards/standards/ecma-427
- Syntax: `pkg:type/namespace/name@version?qualifiers#subpath`
- Use for: web-stack components that have ecosystem homes (`pkg:npm/jquery@3.6.0`, `pkg:pypi/django@4.2`, `pkg:cargo/serde@1`).

### 4.3 VERS (version range)

- Spec: https://github.com/package-url/vers-spec , TC54 page https://tc54.org/vers
- Syntax: `vers:<type>/<constraints>` with `|` alternatives, e.g. `vers:deb/>=1.0|<2.0`.
- Use as the canonical serialized range for findings; OSV ranges and NVD `cpeMatch` ranges both lower into it.

### 4.4 SBOM export

- CycloneDX 1.7 (ECMA-424): https://cyclonedx.org/specification/overview/ ; Rust tooling https://github.com/CycloneDX/cyclonedx-rust-cargo (Apache-2.0)
- SPDX 3.0 (ISO/IEC 5962): https://spdx.dev/
- Recommendation: emit the scan's technology inventory as CycloneDX JSON (`components[]` with `bom-ref`, `name`, `version`, `cpe`, `purl`, `evidence[]`). This is the clean interchange for downstream correlation and matches the existing JSON report export.

## 5. Vulnerability data sources

### 5.1 NVD API 2.0

| Item | Detail |
|---|---|
| Endpoint | `https://services.nvd.nist.gov/rest/json/cves/2.0` |
| Docs | https://nvd.nist.gov/developers/start-here , https://nvd.nist.gov/developers/vulnerabilities |
| Rate limit | 5 requests / rolling 30 s without key; 50 / 30 s with key; recommended sleep 6 s between requests |
| Key | header `apiKey:<key>`; request page https://nvd.nist.gov/developers/api-key-requested |
| Terms | https://nvd.nist.gov/developers/terms-of-use ; required notice: "This product uses data from the NVD API but is not endorsed or certified by the NVD." |
| License | US Government work, public domain (17 USC 105) |
| Constraints | Date-filtered queries limited to 120-day spans; paginate `startIndex` by `resultsPerPage`; incremental sync via `lastModStartDate`/`lastModEndDate` no more than every 2 h |
| Key schema fields | `vulnerabilities[].cve.id`, `.descriptions[]`, `.metrics.cvssMetricV40/V31/V30/V2[]`, `.weaknesses[].description[]`, `.configurations[].nodes[].cpeMatch[]` with `criteria`, `matchCriteriaId`, `vulnerable`, `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`, `.references[]` |

Implementation note: `modules/cve_intelligence/cve_scraper.py` already calls this endpoint and handles the datetime format; the Rust port should reuse the same throttle policy (repo fact).

### 5.2 OSV

| Item | Detail |
|---|---|
| Endpoint | `https://api.osv.dev/v1/query`, `/v1/querybatch`, `/v1/vulns/{id}` |
| Docs | https://google.github.io/osv.dev/api/ , https://google.github.io/osv.dev/post-v1-query |
| Auth | none |
| License | schema Apache-2.0 (https://github.com/ossf/osv-schema); per-record licenses come from each ecosystem source (see https://google.github.io/osv.dev/data) |
| Schema | https://ossf.github.io/osv-schema , JSON Schema https://github.com/ossf/osv-schema/blob/main/validation/schema.json |
| Key fields | `id`, `aliases`, `related`, `modified`, `summary`, `details`, `severity[] {type, score}`, `affected[] {package{ecosystem,name,purl}, ranges[{type: SEMVER/ECOSYSTEM/GIT, repo, events[{introduced,fixed,last_affected,limit}]}], versions[], ecosystem_specific, database_specific}`, `references[]`, `credits[]` |
| Constraint | `querybatch` returns only `id`+`modified`; a second fetch is needed for full records. Query what you can name by purl/ecosystem; version ranges use OSV's own semantics, not CPE. |

### 5.3 GitHub Advisory Database (GHSA)

| Item | Detail |
|---|---|
| API | `https://api.github.com/advisories` |
| Docs | https://docs.github.com/en/rest/security-advisories/global-advisories |
| Repo | https://github.com/github/advisory-database |
| License | CC-BY-4.0 (repo README/LICENSE); attribution required |
| Rate limit | 60 req/h unauthenticated, 5000 req/h with token; Deep Eye already has `github_token` config knob |
| Format | OSV-shaped records; fields `ghsa_id`, `cve_id`, `identifiers[]`, `severity`, `summary`, `vulnerabilities[].package`, `vulnerable_version_range` (e.g. `>= 1.0, < 1.4.2`), `first_patched_version` |

Overlap: GHSA is also mirrored into OSV. Prefer OSV as the single ingest path and use GHSA API only for advisory detail/credit data.

### 5.4 CISA KEV

| Item | Detail |
|---|---|
| JSON | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| CSV | `https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv` |
| Page | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| Schema | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json |
| License | CC0 (US Government work): https://www.cisa.gov/sites/default/files/licenses/kev/license.txt |
| Fields | `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`, `notes` |
| Constraint | Whole-file download, no query API, no auth. Already consumed by `cve_scraper.py`. |

### 5.5 FIRST EPSS

| Item | Detail |
|---|---|
| API | `https://api.first.org/data/v1/epss?cve=CVE-2024-1234[,CVE-...]` |
| API docs | https://api.first.org/epss |
| Data page | https://www.first.org/epss/data |
| Bulk CSV | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (gzip CSV: `cve,epss,percentile`) |
| FAQ / method | https://www.first.org/epss/faq , https://www.first.org/epss/how-it-works |
| Use policy | API is for lookup/small batches; bulk sync must use the daily CSV or the GitHub repo |
| Fields | `cve`, `epss` (0-1 probability of exploitation in 30 days), `percentile`, `date` |
| Constraint | Scores are predictions, not ground truth; recomputed daily; no license fee, cite FIRST. |

Repository: https://github.com/empiricalsec/epss_scores (historical scores).

### 5.6 Exploit-DB

| Item | Detail |
|---|---|
| Mirror | https://gitlab.com/exploit-database/exploitdb (`files_exploits.csv`) |
| Website | https://www.exploit-db.com/ |
| API terms | https://www.exploit-db.com/terms (section G: abuse of API can suspend access) |
| CLI | searchsploit https://www.exploit-db.com/searchsploit |
| Use | Presence of an exploit reference (EDB-ID) as a triage signal, not as a payload source. Existing Deep Eye code only stores links/search URLs. |

Optional cross-check: Metasploit module DB (BSD-3-Clause) https://github.com/rapid7/metasploit-framework , and CVE JSON 5.0 (CC0 for the CVE records, CVE Services terms) https://github.com/CVEProject/cvelistV5 , API docs https://cveawg.mitre.org/api-docs/.

## 6. Correlation algorithm

Input: `Technology { vendor?, product, version? }` + identifiers.

1. Resolve technology -> CPE name via a vendor/product synonym table (e.g. `nginx` -> `cpe:2.3:a:nginx:nginx`, `Microsoft-IIS` -> `cpe:2.3:a:microsoft:internet_information_services`). Exact vendor/product binding only; no substring match.
2. For each CVE `cpeMatch` entry with the same WFN (vendor+product, `part=a` or `o`):
   - if version is known: test against `versionStartIncluding/Excluding`, `versionEndIncluding/Excluding`, and exact `version` (with `*`/`-` handled).
   - if version is unknown: mark CVE as `candidate`, confidence capped (see 8).
3. Merge OSV/GHSA results by purl + version range; alias `CVE-*` ids to the NVD rows via `aliases[]`.
4. Left-join KEV (`cveID`) and EPSS (`cve`) into the final row.
5. Deduplicate by `(cpe_or_purl, cve_id)`; keep best confidence and the evidence list.

Version comparison is per-ecosystem: CPE versions are vendor strings (not semver); use a tolerant comparator (numeric segments, `p`, `rc`, `alpha`, `-`, `_`) and keep unknown comparisons at reduced confidence instead of guessing.

## 7. Version range parsing (Rust)

| Need | Candidate | Source | License | Notes |
|---|---|---|---|---|
| Generic tolerant compare (CPE/vendor versions) | `versions` | https://crates.io/crates/versions | MIT OR Apache-2.0 | parses arbitrary schemes; good for CPE versions |
| Simple operator compare (`>=`, `<`) | `version-compare` | https://crates.io/crates/version-compare | MIT | small, no ecosystem semantics |
| Semver | `semver` | https://crates.io/crates/semver | MIT OR Apache-2.0 | Cargo flavor only; npm ranges differ |
| PEP 440 (Python packages) | `pep440_rs` | https://crates.io/crates/pep440_rs | MIT OR Apache-2.0 (from uv) | for `pkg:pypi` |
| Debian/OS distro versions | `debversion` / `version-ranges` (Debian family) | https://crates.io/crates/debversion | crate license per crates.io | for OSV `ECOSYSTEM` ranges |
| CVSS parse | `cvss` | https://crates.io/crates/cvss | per crates.io metadata | v2/v3/v4 vectors |
| RustSec advisory client | `rustsec` | https://crates.io/crates/rustsec | MIT OR Apache-2.0 | reference for advisory range matching |

Recommendation: one `Version` trait in `deep-eye-core` with per-scheme impls (`Cpe`, `Semver`, `Pep440`, `Debian`), and a `Range` enum lowered from both OSV `events` and NVD `cpeMatch` bounds. The existing workspace has no such crate dependency yet (`crates/*/Cargo.toml`); add exactly one per scheme, not a meta-crate.

## 8. Confidence scoring

Proposal: multiplicative score 0-1 per `(tech, cve)` pair, then bucket.

| Signal | Weight | Rationale |
|---|---|---|
| Exact product + vendor match in CPE | 0.9 base | structural match, not keyword |
| Version known and inside range | x1.0 | definitive |
| Version known and outside range | drop | prevents the current FP class |
| Version unknown | x0.5 | candidate only |
| Version parsed from header/banner (authoritative) | x1.0 | direct evidence |
| Version inferred from HTML/JS asset path | x0.8 | can be stale CDN path |
| Favicon hash match | x0.6 | product identity, no version |
| TLS/DNS hint only | x0.4 | weak |
| Two independent methods agree | +0.1 (cap 1.0) | corroboration |
| KEV listed | priority floor HIGH | actively exploited |
| EPSS >= 0.1 or percentile >= 0.9 | priority bump | likelihood signal |
| Exploit-DB/Metasploit reference | +0.05 confidence, priority bump | exploitability |

Buckets: `>=0.8 high`, `0.5-0.8 medium`, `<0.5 low` -> mapped into the existing `Finding.severity` string field in `crates/deep-eye-core/src/memory.rs`, plus `evidence` carrying the matched CPE/purl, range, KEV/EPSS values.

## 9. False positives / false negatives

| Cause | Effect | Mitigation |
|---|---|---|
| Keyword LIKE matching (current code) | FP: unrelated CVEs | structured CPE/purl match only |
| Header spoofing / reverse proxy (`Server: nginx` in front of Tomcat) | FP | multiple methods, cap single-source confidence |
| Generic product names (`http_server`, `php`) | FP | require vendor + product; version required for high |
| Missing version in response | FN | keep candidate rows with low confidence instead of dropping |
| Vendor CPE naming drift (`apache:http_server` vs `apache:tomcat`) | FN | synonym table + CPE API dictionary sync |
| CPE `-` (NA) vs `*` (ANY) misuse | FN/FP | proper WFN binding |
| NVD `cpeMatch` ranges incomplete or `versionEndExcluding` absent | FN | cross-check OSV/GHSA by purl |
| Backported distro patches (vendor version unchanged) | FP | OSV ecosystem ranges for distro packages |
| EPSS/KEV staleness | wrong priority | store `as_of` date with every score |
| Favicon hash collisions | FP | only as corroborating signal |
| Wappalyzer dataset license | legal, not accuracy | do not vendor GPL/non-free data |

## 10. Offline correlation architecture (Rust)

```
deep-eye-core
  cpe.rs        CPE 2.3 parse/bind/serialize (pure)
  version.rs    Version trait + Cpe/Semver/Pep440/Debian impls
  range.rs      Range enum; from_osv_events(), from_cpe_match()
  correlate.rs  match(tech, db) -> Vec<Correlated>
  vulndb.rs     rusqlite schema + queries (already a core dep)
deep-eye-tools
  tool: tech_detect      (HTTP headers/HTML/favicon -> Technologies)
  tool: vuln_correlate   (Technologies -> findings, offline)
deep-eye-cli / scripts
  `deep-eye vulndb sync` (NVD/OSV/KEV/EPSS/GHSA into SQLite)
  `deep-eye vulndb export --format cyclonedx`
```

SQLite sketch (extends existing `cve_entries`; keeps `affected_products` for back-compat):

```sql
CREATE TABLE cpe_match (
  cve_id TEXT, criteria TEXT, match_criteria_id TEXT,
  vulnerable INTEGER, part TEXT, vendor TEXT, product TEXT,
  version_start_incl TEXT, version_start_excl TEXT,
  version_end_incl TEXT, version_end_excl TEXT
);
CREATE TABLE cve_alias (cve_id TEXT, alias_id TEXT, source TEXT);  -- GHSA/OSV ids
CREATE TABLE kev (cve_id PRIMARY KEY, date_added TEXT, ransomware TEXT, due_date TEXT);
CREATE TABLE epss (cve_id PRIMARY KEY, score REAL, percentile REAL, as_of TEXT);
CREATE TABLE tech_cpe (tech TEXT, cpe_prefix TEXT, confidence REAL);  -- synonym table
CREATE TABLE sync_state (source TEXT PRIMARY KEY, last_mod TEXT, etag TEXT);
```

Sync policy:
- NVD: incremental `lastModStartDate` windows <= 120 days, every >= 2 h, 6 s sleep, key from existing `nvd_api_key`.
- OSV: on-demand per detected purl (querybatch), plus weekly bulk mirror if needed.
- KEV: daily whole file (small).
- EPSS: daily CSV, store only CVEs present in local DB (bounded).
- GHSA: optional, token from existing `github_token`.
- Ship a prebuilt SQLite as an optional "offline bundle"; the DB path is already configurable (`cve_database_path`).

## 11. API / schema quick reference

| Source | Auth | Rate limit | Format | Update cadence |
|---|---|---|---|---|
| NVD CVE API 2.0 | optional `apiKey` header | 5/30 s; 50/30 s keyed | JSON | continuous, incremental by `lastModified` |
| NVD CPE API 2.0 | same | same | JSON | continuous |
| OSV | none | fair use (SLO docs https://osv.dev/blog/posts/api-latency-improvements-and-revised-slos) | JSON | continuous |
| GHSA API | optional token | 60/h; 5000/h token | JSON | continuous |
| KEV JSON | none | static file | JSON | as catalog updates |
| EPSS API | none | lookup only | JSON | daily |
| EPSS CSV | none | bulk | gzip CSV | daily |
| Exploit-DB mirror | none (git) | n/a | CSV + files | periodic |

## 12. Limitations and risks

- NVD CPE applicability is imperfect and sometimes missing; OSV covers open-source packages better, NVD covers commercial/appliance products better. Neither alone is sufficient.
- Version strings from banners are frequently absent, patched-away, or fake; high confidence must require a version.
- EPSS is a probability model, not evidence of exploitation; KEV is a floor, not a ceiling.
- NVD 120-day window and rate limits force incremental sync; a full refresh takes hours and must be a background job, never inside a scan.
- OSV `ECOSYSTEM` ranges depend on per-ecosystem comparator semantics; wrong comparator = silent FN.
- Licensing: Wappalyzer data (commercial terms https://www.wappalyzer.com/terms), community fork GPL-3.0, WhatWeb GPL-2.0, nmap NPSL. Only MIT/Apache/CC0/CC-BY sources may be linked into the MIT workspace; attribution for CC-BY (GHSA) and notice for NVD must appear in reports/docs.
- Querying third-party APIs from a pentest tool can leak tested hostnames/product versions to those services. Correlation should be local by default; only NVD/OSV/KEV/EPSS ingestion talks to the internet, and it must never send target data (only sync the global database).
- No scanning, exploitation, or payload generation in this backlog; correlation only.

## 13. Non-goals

- Not building an active vulnerability probe per CVE (that stays in `_feature_testers` / templates).
- Not ingesting exploit code or weaponized payloads; Exploit-DB only as a reference ID.
- Not replacing the AI triage/planner (`modules/ai_planner`, `ai_triage`); correlation output feeds them.
- Not vendoring GPL/NPSL/non-free fingerprint datasets.
- Not a full SBOM inventory of the host OS; only what the scan observed.
- Not changing `vulnerability_scanner.py` growth policy (per `AGENTS.md` anti-patterns, new logic goes into modules/crates).

## 14. Backlog

| Prio | Item | Where | Acceptance |
|---|---|---|---|
| **P0** | CPE 2.3 parser + WFN binder | `crates/deep-eye-core/src/cpe.rs` | escapes (`\:`, `\\`), `*`/`-`, round-trip; unit tests |
| **P0** | Version-aware correlation replacing `LIKE %tech%` | `crates/deep-eye-core/src/correlate.rs`; legacy `cve_matcher.py` delegates | version outside range -> no match; version unknown -> capped confidence |
| **P0** | Fix `_extract_affected_products` to keep range fields and stop naive `split(':')` | `modules/cve_intelligence/cve_scraper.py` | parses NVD `cpeMatch` with `versionEndExcluding` |
| **P0** | KEV + EPSS columns and join | SQLite schema + report output | every finding carries `kev`, `epss`, `as_of` |
| **P0** | HTTP header/banner tech+version detector | `deep-eye-tools` tool `tech_detect` | `Server: nginx/1.25.3` -> `nginx 1.25.3` |
| **P0** | Vendor/product synonym table + CPE API sync | `tech_cpe` table, sync job | `Microsoft-IIS` binds to `microsoft:internet_information_services` |
| **P1** | OSV `querybatch` by purl | sync + correlate | Django 4.2 finding resolves OSV ranges |
| **P1** | VERS serialization + CycloneDX 1.7 export | `range.rs`, CLI `vulndb export` | valid CycloneDX JSON with `cpe`+`purl` |
| **P1** | Confidence scoring model | `correlate.rs` | documented weights, regression fixtures |
| **P1** | Favicon mmh3 hash detection | `tech_detect` | hash table lookup, no external service |
| **P1** | Nuclei `tech-detect` template support | `modules/template_engine` | extracts technology/version from matcher groups |
| **P1** | Offline DB bundle + staleness warnings | `data/`, config | scan refuses silent stale data older than N days (warn) |
| **P2** | GHSA API detail enrichment | sync job | aliased ids, CWE, credits |
| **P2** | TLS cert + DNS hints | `tech_detect` | low weight only |
| **P2** | nmap banner grammar (own probes) | `modules/port_scanner` / Rust tool | no NPSL code linkage |
| **P2** | Exploit-DB CSV reference join | sync job | `edb_id` on finding, no payload |
| **P2** | SSVC-style priority decision | report | `Track/Track*/Attend/Act` from KEV/EPSS/exposure |

## 15. Source index

- NVD start here / rate limits: https://nvd.nist.gov/developers/start-here
- NVD terms: https://nvd.nist.gov/developers/terms-of-use
- NVD products/CPE API: https://nvd.nist.gov/developers/products
- CPE 2.3 naming (NISTIR 7695): https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf
- CPE specs: https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/cpe
- OSV API: https://google.github.io/osv.dev/api/
- OSV schema: https://ossf.github.io/osv-schema
- OSV data sources: https://google.github.io/osv.dev/data
- GHSA docs: https://docs.github.com/en/rest/security-advisories/global-advisories
- GHSA repo (CC-BY-4.0): https://github.com/github/advisory-database
- KEV catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- KEV JSON: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- KEV schema: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json
- KEV license: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
- EPSS data: https://www.first.org/epss/data
- EPSS API: https://api.first.org/epss
- EPSS FAQ: https://www.first.org/epss/faq
- purl spec: https://github.com/package-url/purl-spec
- VERS spec: https://github.com/package-url/vers-spec
- CycloneDX: https://cyclonedx.org/specification/overview/
- SPDX: https://spdx.dev/
- wappalyzergo (MIT): https://github.com/projectdiscovery/wappalyzergo
- Wappalyzer community fingerprints (GPL-3.0): https://github.com/enthec/webappanalyzer
- WhatWeb (GPL-2.0): https://github.com/urbanadventurer/WhatWeb
- nuclei-templates (MIT): https://github.com/projectdiscovery/nuclei-templates
- tech-detect template: https://github.com/projectdiscovery/nuclei-templates/blob/main/http/technologies/tech-detect.yaml
- nmap (NPSL): https://github.com/nmap/nmap , https://nmap.org/book/man-legal.html
- Shodan favicon hashing: http://blog.shodan.io/deep-dive-http-favicon
- Exploit-DB terms: https://www.exploit-db.com/terms
- Exploit-DB mirror: https://gitlab.com/exploit-database/exploitdb
- Rust `versions`: https://crates.io/crates/versions
- Rust `version-compare`: https://crates.io/crates/version-compare
- Rust `pep440_rs`: https://crates.io/crates/pep440_rs
- Rust `semver`: https://crates.io/crates/semver
- Rust `cvss`: https://crates.io/crates/cvss
- Rust `rustsec`: https://crates.io/crates/rustsec
