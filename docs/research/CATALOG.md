# Deep Eye Catalog (consolidated)

Date: 2026-12-20. Derived from `docs/research/raw/01-07`. Research snapshot only; stars/licenses are a 2026-12-20 GitHub API snapshot and must be re-verified before distribution decisions (`docs/research/raw/01-pentest-tools.md`).

Integration mode: **ADAPT** = reimplement idea inside Deep Eye, no upstream code shipped. **WRAP** = invoke external binary/service at runtime (user installs it); never link GPL/AGPL into the MIT workspace. **REFERENCE** = spec/docs/oracle only.

Priority: **P0** now, **P1** next, **P2** later.

---

## 1. Research-derived tools

| Name | URL | License | Maturity | Deep Eye relevance | Mode | Prio |
|---|---|---|---|---|---|---|
| httpx | https://github.com/projectdiscovery/httpx | MIT | High | probe, tech-detect, JSONL | WRAP | P0 |
| nuclei | https://github.com/projectdiscovery/nuclei | MIT | High | template engine (`modules/template_engine`) | WRAP + ADAPT | P0 |
| nmap | https://github.com/nmap/nmap | NPSL (GPL-2.0-family) | High | service/version detect for `port_scanner` | WRAP (process) | P0 |
| ZAP | https://github.com/zaproxy/zaproxy | Apache-2.0 | High | DAST API mode, JSON report merge | WRAP (API) | P0 |
| trivy | https://github.com/aquasecurity/trivy | Apache-2.0 | High | vuln/SBOM/misconfig | WRAP + ADAPT (DB) | P0 |
| gitleaks | https://github.com/gitleaks/gitleaks | MIT | High | secrets scan; TOML ruleset is data | ADAPT/embed or WRAP | P0 |
| oasdiff | https://github.com/oasdiff/oasdiff | Apache-2.0 | High | OpenAPI breaking-change diff (`--diff`, `--retest-new`) | ADAPT | P0 |
| subfinder | https://github.com/projectdiscovery/subfinder | MIT | High | passive subdomain sources | WRAP / ADAPT | P1 |
| amass | https://github.com/owasp-amass/amass | Apache-2.0 | High | OSINT asset graph | WRAP | P1 |
| gau | https://github.com/lc/gau | MIT | High | passive URLs (wayback/otx/urlscan) | ADAPT | P1 |
| naabu | https://github.com/projectdiscovery/naabu | MIT | High | fast port scan reference | ADAPT | P1 |
| ffuf | https://github.com/ffuf/ffuf | MIT | High | matcher/filter semantics for `directory_bruteforce` | ADAPT | P1 |
| feroxbuster | https://github.com/epi052/feroxbuster | MIT | High | recursive discovery, Rust reference | ADAPT | P1 |
| gobuster | https://github.com/OJ/gobuster | Apache-2.0 | High | dir/dns/vhost fuzz | ADAPT | P2 |
| dirsearch | https://github.com/maurosoria/dirsearch | Python (see repo) | High | wordlist/extension heuristics | ADAPT | P2 |
| katana | https://github.com/projectdiscovery/katana | MIT | High | JS-aware crawl | WRAP optional | P2 |
| dnsx | https://github.com/projectdiscovery/dnsx | MIT | High | DNS brute/resolve | ADAPT | P2 |
| zgrab2 | https://github.com/zmap/zgrab2 | Apache-2.0 | Medium | protocol banners | ADAPT | P2 |
| masscan | https://github.com/robertdavidgraham/masscan | AGPL-3.0 | High | fast sweep (needs root) | WRAP only, scope-gated | P2 |
| hakrawler | https://github.com/hakluke/hakrawler | GPL-3.0 | Medium | crawl | WRAP only | P2 |
| Burp Suite | https://portswigger.net/burp | Proprietary | High | DAST, Montoya/MCP extensions | WRAP | P1 |
| sqlmap | https://github.com/sqlmapproject/sqlmap | GPL-2.0 (see repo) | High | SQLi confirmation | WRAP only | P1 |
| dalfox | https://github.com/hahwul/dalfox | MIT | High | XSS scan/verification model | WRAP/ADAPT | P1 |
| Arjun | https://github.com/s0md3v/Arjun | AGPL-3.0 | Medium | hidden param discovery (idea) | ADAPT concept / WRAP | P2 |
| kiterunner | https://github.com/Assetnote/kiterunner | AGPL-3.0 | Medium | API route discovery | ADAPT concept | P2 |
| Nikto | https://github.com/sullo/nikto | GPL-2.0 (see repo) | High | server misconfig | WRAP only | P2 |
| WPScan | https://github.com/wpscanteam/wpscan | Proprietary (source-available) | High | WordPress | WRAP | P2 |
| tshark | https://github.com/wireshark/wireshark | GPL-2.0 | High | pcap parse | WRAP tshark only | P1 |
| mitmproxy | https://github.com/mitmproxy/mitmproxy | MIT | High | intercept/replay (`intercepting_proxy`) | WRAP | P1 |
| syft | https://github.com/anchore/syft | Apache-2.0 | High | SBOM generate | WRAP | P1 |
| grype | https://github.com/anchore/grype | Apache-2.0 | High | vuln match on SBOM | WRAP | P1 |
| semgrep | https://github.com/semgrep/semgrep | LGPL-2.1 | High | SAST rules | WRAP (process) | P1 |
| trufflehog | https://github.com/trufflesecurity/trufflehog | AGPL-3.0 | High | secrets + verify (phones home) | WRAP only | P2 |
| detect-secrets | https://github.com/Yelp/detect-secrets | Apache-2.0 | Medium | entropy/plugin model | ADAPT | P1 |
| MobSF | https://github.com/MobSF/Mobile-Security-Framework-MobSF | GPL-3.0 | High | mobile static/dynamic via REST | WRAP (HTTP API) | P1 |
| Frida | https://github.com/frida/frida | LGPL-2.1 (wxWindows, verify) | High | dynamic mobile hooking | WRAP | P1 |
| objection | https://github.com/sensepost/objection | GPL-3.0 | Medium | Frida wrapper | WRAP only | P2 |
| Apktool | https://github.com/iBotPeaches/Apktool | Apache-2.0 | High | APK decompile | WRAP | P1 |
| jadx | https://github.com/skylot/jadx | Apache-2.0 | High | dex -> Java | WRAP | P1 |
| Prowler | https://github.com/prowler-cloud/prowler | Apache-2.0 | High | cloud CIS checks | WRAP (JSON ingest) | P0 |
| cloudfox | https://github.com/BishopFox/cloudfox | MIT | Medium | cloud enum | WRAP/ADAPT | P1 |
| ScoutSuite | https://github.com/nccgroup/ScoutSuite | GPL-2.0 | Medium | multi-cloud audit | WRAP only | P2 |
| Pacu | https://github.com/rhinosecuritylabs/pacu | BSD-3-Clause | Medium | AWS exploit framework | WRAP only, auth-gated | P2 |
| Impacket | https://github.com/fortra/impacket | MIT (see repo) | High | AD/SMB/Kerberos | WRAP only | P1 |
| NetExec | https://github.com/Pennyw0rth/NetExec | BSD-2-Clause | High | AD/SMB/WinRM/LDAP | WRAP only | P1 |
| Certipy | https://github.com/ly4k/Certipy | MIT | Medium | ADCS | WRAP only | P1 |
| BloodHound | https://github.com/SpecterOps/BloodHound | Apache-2.0 | High | AD graph via API | WRAP (API) | P1 |
| Rubeus | https://github.com/GhostPack/Rubeus | MIT (see repo) | Medium | Kerberos (Windows) | WRAP only | P2 |
| Responder | https://github.com/lgandx/Responder | GPL-3.0 | Medium | LLMNR/NBT-NS poison (lab) | WRAP only, lab | P2 |
| hashcat | https://github.com/hashcat/hashcat | MIT | High | offline crack | WRAP only | P2 |
| AFL++ | https://github.com/AFLplusplus/AFLplusplus | AGPL-3.0 | High | native fuzzing | WRAP only | P2 |
| honggfuzz | https://github.com/google/honggfuzz | Apache-2.0 | High | native fuzzing | WRAP | P2 |
| OSS-Fuzz | https://github.com/google/oss-fuzz | Apache-2.0 | High | fuzz corpus/CI practice | ADAPT | P2 |
| schemathesis | https://github.com/schemathesis/schemathesis | MIT | High | OpenAPI property tests | ADAPT | P1 |
| RESTler | https://github.com/Microsoft/restler-fuzzer | MIT | Medium | stateful REST fuzz model | ADAPT | P1 |
| DefectDojo | https://github.com/DefectDojo/django-DefectDojo | BSD-3-Clause | High | import + dedupe/fingerprint model | WRAP (API) / ADAPT | P1 |
| Faraday | https://github.com/infobyte/faraday | GPL-2.0 (see repo) | Medium | vuln mgmt platform | WRAP only | P2 |
| OpenVAS | https://github.com/greenbone/openvas-scanner | GPL-2.0 | Medium | network vuln scan | WRAP only | P2 |
| waybackurls | https://github.com/tomnomnom/waybackurls | MIT (see repo) | Stale (2024) | superseded by gau | skip | P2 |

---

## 2. Data sources / CVE feeds

| Name | URL | License / terms | Maturity | Deep Eye relevance | Mode | Prio |
|---|---|---|---|---|---|---|
| NVD CVE API 2.0 | https://nvd.nist.gov/developers/vulnerabilities | US Gov public domain; attribution https://nvd.nist.gov/developers/terms-of-use | High | primary CVE/CVSS/CPE records | WRAP (API ingest) | P0 |
| NVD CPE API 2.0 | https://services.nvd.nist.gov/rest/json/cpes/2.0 | same | High | CPE dictionary/synonyms | WRAP | P0 |
| NVD JSON 2.0 feeds | https://nvd.nist.gov/vuln/data-feeds | same | High | bulk offline catalog, META sha256 | WRAP | P0 |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | CC0 https://www.cisa.gov/sites/default/files/licenses/kev/license.txt | High | exploited-in-wild floor | WRAP | P0 |
| FIRST EPSS (CSV) | https://epss.empiricalsecurity.com/epss_scores-current.csv.gz | Free; cite FIRST; no explicit redistribution license | High | exploit probability ranking | WRAP | P0 |
| FIRST EPSS (API) | https://api.first.org/epss | Lookup only https://www.first.org/epss/data | Medium (BETA) | single-CVE enrichment | WRAP | P2 |
| MITRE CVE 5.x | https://github.com/CVEProject/cvelistV5 | CVE Terms https://www.cve.org/Legal/TermsOfUse | High | CNA CVSS v4, authoritative id | WRAP | P1 |
| OSV.dev | https://osv.dev | Schema Apache-2.0 https://ossf.github.io/osv-schema | High | ecosystem version ranges | WRAP (API ingest) | P1 |
| GHSA | https://github.com/github/advisory-database | CC-BY-4.0 | High | advisory detail, alias to CVE | WRAP (API) | P1 |
| Exploit-DB | https://www.exploit-db.com/ | Site ToS https://www.exploit-db.com/terms | Medium | exploitability signal (metadata only) | REFERENCE | P2 |
| Metasploit modules | https://github.com/rapid7/metasploit-framework | BSD-3-Clause (framework) | High | module metadata only | REFERENCE | P2 |
| Vulners | https://vulners.com | Commercial | High | optional enrichment | WRAP (opt-in key) | P2 |
| ET Open / Suricata rules | https://rules.emergingthreats.net/open | BSD/GPL mix (per sid) | High | CVE -> detection sid mapping | REFERENCE | P2 |
| Wappalyzer fingerprints | https://github.com/enthec/webappanalyzer | GPL-3.0 (repo); commercial terms https://www.wappalyzer.com/terms | High | tech catalog idea only, do not vendor | REFERENCE | P1 |
| wappalyzergo | https://github.com/projectdiscovery/wappalyzergo | MIT | High | permissive rule semantics, port to Rust | ADAPT | P1 |
| WhatWeb plugins | https://github.com/urbanadventurer/WhatWeb | GPL-2.0 | High | test oracle only | REFERENCE | P2 |
| Nuclei tech-detect | https://github.com/projectdiscovery/nuclei-templates/blob/main/http/technologies/tech-detect.yaml | MIT | High | template-based tech/version detect | ADAPT | P1 |
| Sigma rules | https://github.com/SigmaHQ/sigma | DRL 1.1 | High | blue-team detection output | ADAPT | P0 |
| YARA-X | https://github.com/VirusTotal/yara-x | BSD-3-Clause | Beta | artifact rules in Rust | ADAPT | P1 |
| MISP | https://www.misp-project.org/ | AGPL-3.0 | High | intel sharing export | WRAP (client) | P2 |
| OpenCTI | https://github.com/OpenCTI-Platform/opencti | Apache-2.0 (community) | High | STIX export target | WRAP | P2 |
| CIS Benchmarks | https://www.cisecurity.org/cis-benchmarks | CIS terms (registration) | High | cloud hardening control IDs only | REFERENCE | P0 |
| MITRE ATT&CK | https://attack.mitre.org/ | MITRE terms (free) | High | technique id on findings | REFERENCE | P0 |
| MITRE D3FEND | https://d3fend.mitre.org/ | MITRE terms | Beta | defense mapping for remediation | REFERENCE | P1 |
| OWASP WSTG / MASTG / ASVS / API Top 10 | https://wstg.owasp.org/ · https://mas.owasp.org/ · https://owasp.org/www-project-application-security-verification-standard/ · https://owasp.org/API-Security/ | CC-BY-SA 4.0 | High | requirement ids per finding | REFERENCE | P0 |

API reference: `docs/research/raw/03-tech-correlation.md` §11 (auth, rate limits, cadence).

---

## 3. Skills taxonomy

Two orthogonal dimensions (raw 02 §2): authorization class and workflow domain.

### 3.1 Authorization / content classes

| Class | Posture | Default handling |
|---|---|---|
| defensive | own/authorized estate | allow |
| dual-use | same knowledge attack + defense | allow + authorization precondition |
| offensive-authorized | active technique, needs scope | allow only under written scope (`de.authorization: required`) |
| prohibited | primary value harms non-consenting parties | refuse; defense/lab doc only |
| sensitive-data | personal/regulated data | allow + privacy constraints |

### 3.2 Workflow domains

| Domain | Standards refs | Current skill | Priority |
|---|---|---|---|
| pentest | PTES http://www.pentest-standard.org/ , OWASP WSTG https://wstg.owasp.org/ | `.agents/skills/pentest` | P0 |
| web-api | WSTG, API Top 10 https://owasp.org/API-Security/ | (new `web-api/`) | P0 |
| bug-bounty | CISA CVD https://www.cisa.gov/resources-tools/resources/establishing-coordinated-vulnerability-disclosure-program-work-security-researchers , HackerOne https://www.hackerone.com/terms/disclosure-guidelines | `.agents/skills/bug-bounty` | P0 |
| governance-ethics | Menlo Report https://www.dhs.gov/sites/default/files/publications/menlo-report.pdf | (new `governance/`) | P0 |
| red-team | MITRE ATT&CK https://attack.mitre.org/ | `.agents/skills/red-team` | P1 |
| blue-team | D3FEND https://d3fend.mitre.org/ , NIST SP 800-61r3 https://csrc.nist.gov/pubs/sp/800/61/r3/final | `.agents/skills/blue-team` | P1 |
| security-ops | SP 800-61r3 | `.agents/skills/security-ops` | P1 |
| detection-response | Sigma https://sigmahq.io/ , D3FEND | (new `detection/`) | P1 |
| threat-intel | ATT&CK, MISP | (new `threat-intel/`) | P1 |
| osint | OSINT Framework https://osintframework.com/ | (new `osint/`, passive only) | P1 |
| cloud | CIS Benchmarks, CSA CCM https://cloudsecurityalliance.org/ | (new `cloud/`) | P1 |
| mobile | OWASP MASTG https://mas.owasp.org/ | (new `mobile/`) | P2 |
| ctf | own ranges only | `.agents/skills/ctf` | P2 |
| compliance-privacy | NIST CSF 2.0 https://www.nist.gov/cyberframework , ISO 27001, PCI DSS, GDPR, SOC 2 | (new `compliance/`) | P2 |

Existing unrelated skills: `reconnaissance`, `protocols`, `technologies`, `vulnerabilities/`, `payloads/`, `tools/`, `frameworks/` (e.g. `frameworks/nextjs.md`).

---

## 4. Rust crates

Workspace: MSRV 1.82, edition 2021, 7 crates (`deep-eye-core|agent|ai|tools|mcp|skills|cli`). Existing deps from `Cargo.toml`: `reqwest` (rustls), `rusqlite` (bundled), `clap`, `dialoguer`, `tokio`, `serde`, `serde_json`, `serde_yaml`, `regex`, `url`, `thiserror`, `anyhow`, `chrono`, `uuid`, `tracing`.

| Crate | URL | License | Maturity | Deep Eye relevance | Mode | Prio |
|---|---|---|---|---|---|---|
| reqwest | https://crates.io/crates/reqwest | MIT/Apache-2.0 | Mature | HTTP transport (keep `default-features=false`) | use | P0 |
| rustls | https://crates.io/crates/rustls | Apache-2.0/ISC | Mature | TLS, no OpenSSL | use | P0 |
| tokio | https://crates.io/crates/tokio | MIT | Mature | async runtime | use | P0 |
| rusqlite | https://crates.io/crates/rusqlite | MIT | Mature | memory + CVE store (bundled, FTS5) | use | P0 |
| serde / serde_json | https://crates.io/crates/serde | MIT/Apache-2.0 | Mature | serialization | use | P0 |
| regex | https://crates.io/crates/regex | MIT/Apache-2.0 | Mature | no backtracking DoS | use | P0 |
| url | https://crates.io/crates/url | MIT/Apache-2.0 | Mature | scope/injection checks | use | P0 |
| clap / dialoguer | https://crates.io/crates/clap | MIT/Apache-2.0 / MIT | Mature | CLI + prompts | use | P0 |
| cargo-audit | https://crates.io/crates/cargo-audit | MIT/Apache-2.0 | Mature | RustSec CI gate | use (dev) | P0 |
| cargo-deny | https://crates.io/crates/cargo-deny | MIT/Apache-2.0 | Mature | license/ban/source policy | use (dev) | P0 |
| serde_yaml | https://crates.io/crates/serde_yaml | MIT/Apache-2.0 | Unmaintained | config/skills YAML | migrate away | P0 -> P1 |
| serde_yaml_ng / saphyr | https://crates.io/crates/serde_yaml_ng | per crates.io | Active | replacement YAML | evaluate | P1 |
| versions | https://crates.io/crates/versions | MIT/Apache-2.0 | Mature | CPE/vendor version compare | use | P1 |
| semver | https://crates.io/crates/semver | MIT/Apache-2.0 | Mature | Cargo-style ranges | use | P1 |
| pep440_rs | https://crates.io/crates/pep440_rs | MIT/Apache-2.0 | Active | Python package ranges | use | P1 |
| debversion | https://crates.io/crates/debversion | per crates.io | Active | Debian/OS ranges | use | P1 |
| cvss | https://crates.io/crates/cvss | per crates.io | Active | v2/v3/v4 vectors | use | P1 |
| rustsec | https://crates.io/crates/rustsec | MIT/Apache-2.0 | Mature | advisory range matching reference | reference | P2 |
| hickory-resolver | https://crates.io/crates/hickory-resolver | MIT/Apache-2.0 | Mature | DNS recon (if migrated to Rust) | evaluate | P1 |
| rmcp | https://crates.io/crates/rmcp | MIT | Young | MCP conformance reference only | reference | P1 |
| jsonwebtoken | https://crates.io/crates/jsonwebtoken | MIT | Mature | JWT checks | evaluate | P1 |
| age | https://crates.io/crates/age | MIT/Apache-2.0 | Mature | encrypt secrets/session at rest | use | P1 |
| wiremock | https://crates.io/crates/wiremock | MIT/Apache-2.0 | Active | mock AI provider / HTTP MCP | use (dev) | P1 |
| insta | https://crates.io/crates/insta | Apache-2.0 | Mature | snapshot reports/JSON | use (dev) | P1 |
| proptest | https://crates.io/crates/proptest | MIT/Apache-2.0 | Mature | scope/redaction/parser properties | use (dev) | P1 |
| sha2 | https://crates.io/crates/sha2 | MIT/Apache-2.0 | Mature | feed + audit hash chain | use | P1 |
| flate2 / zip | https://crates.io/crates/flate2 | MIT/Apache-2.0 | Mature | feed decompression | use | P1 |
| csv | https://crates.io/crates/csv | MIT | Mature | EPSS CSV | use | P1 |
| zstd | https://crates.io/crates/zstd | MIT | Mature | raw_record blob compression | use | P1 |
| scraper / lol_html | https://crates.io/crates/scraper | MIT / BSD-3-Clause | Mature | HTML parse if crawl moves to Rust | evaluate | P2 |
| sqlx | https://crates.io/crates/sqlx | MIT/Apache-2.0 | Mature | overkill for single SQLite | evaluate | P2 |
| ratatui | https://crates.io/crates/ratatui | MIT | Mature | TUI (not needed yet) | evaluate | P2 |
| boring / rquest | https://github.com/refactorordie/rquest | MIT/Apache-2.0 (rquest) | Active | JA3/JA4 impersonation; contradicts rustls-only posture | evaluate only | P2 |
| printpdf | https://crates.io/crates/printpdf | MIT | Active | PDF if reporting moves to Rust | evaluate | P2 |
| yara-x | https://github.com/VirusTotal/yara-x | BSD-3-Clause | Beta | YARA rules in Rust | evaluate | P2 |

Supply-chain controls: commit `Cargo.lock`, `cargo test --locked`, `cargo-deny` license allowlist (MIT/Apache-2.0/BSD-3/ISC), deny unknown registries/git sources, `cargo vendor` optional for air-gapped builds.
