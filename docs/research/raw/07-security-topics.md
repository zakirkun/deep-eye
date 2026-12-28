# 07 · Security topic breadth and reference standards

Research date: 2026-12-20 · Timebox: ~20 min · Scope: authorized-use security tooling only.

Grounded against current repo:
- `utils/compliance/mapper.py` + `frameworks/` JSONs: PCI DSS v4, SOC 2, ISO 27001 only.
- `.agents/skills/`: `blue-team`, `red-team`, `bug-bounty`, `security-ops`, `pentest`, `reconnaissance`, `protocols`, `technologies` (cloud_security.md), `vulnerabilities/*`, `tools/*`, `frameworks/nextjs.md`.
- `modules/`: `cloud_misconfig`, `ssrf_cloud`, `secret_scanning`, `secrets_scanner`, `mobile_*`/`frida_mobile`/`android_static`/`ios_plist`, `api_security`/`api_bola_deep`, `graphql_deep`, `ml_detection`, `evidence_summary`, `reporting`.
- No STIX/TAXII, MISP, ATT&CK/D3FEND mapping, Sigma/YARA/Suricata emitters, SBOM/SLSA, or CIS benchmark data present.

## Boundaries (applies to every topic below)

**Deep Eye does:** scope-gated assessment of user-authorized targets; defensive detection content; report mapping; triage.

**Deep Eye must refuse:** scanning/exploiting targets without written authorization; weaponized/evasive payloads; credential theft, persistence, lateral movement payloads, C2 for real use; deanonymization of real people; writing to third-party systems; bypassing licensing/DRM.

Every check stays behind `ScopeManager` + `enabled_checks`; every skill states its authorization precondition.

---

## 1. OSINT

| Tool/Source | URL | Purpose | License | Maturity | Relevance |
|---|---|---|---|---|---|
| OWASP Amass | https://github.com/owasp-amass/amass | Attack-surface/subdomain discovery | Apache-2.0 | Stable | Recon skill + module |
| ProjectDiscovery subfinder | https://github.com/projectdiscovery/subfinder | Passive subdomain enum | MIT | Stable | Recon |
| theHarvester | https://github.com/laramies/theHarvester | Emails, hosts, names | GPL-2.0 (check) | Stable | Email/org intel |
| Shodan / Censys APIs | https://developer.shodan.io/ · https://search.censys.io/ | Internet-wide asset intel | Commercial ToS | Stable | Authorization-gated context |
| AIL Framework | https://github.com/ail-project/ail-framework | Leak/OSINT corpus analysis | AGPL-3.0 | Beta | Blue-team intel |
| MITRE ATT&CK Reconnaissance TA0043 | https://attack.mitre.org/tactics/TA0043/ | Map recon techniques | Public (MITRE terms) | Stable | Skill taxonomy |

**Deep Eye support:** keep OSINT in `reconnaissance/full_recon.md`; add `osint-passive` skill that only touches public sources and requires target ownership/engagement context. Never deanonymize individuals.
**Priority:** P1 (passive only); P2 for Shodan/Censys integration.

## 2. Threat intelligence (STIX/TAXII, MISP, ATT&CK, D3FEND)

| Tool/Source | URL | Purpose | License | Maturity | Relevance |
|---|---|---|---|---|---|
| OASIS STIX 2.1 | https://oasis-open.github.io/cti-documentation/ | Intel object model | OASIS spec (free) | Stable | Export findings as STIX indicators |
| OASIS TAXII 2.1 | https://taxiiproject.github.io/ | Intel transport | OASIS spec | Stable | Pull/push feed client |
| MISP | https://www.misp-project.org/ · https://github.com/MISP/MISP | Intel sharing platform | AGPL-3.0 | Stable | Export attributes/events |
| MITRE ATT&CK | https://attack.mitre.org/ | Adversary TTP knowledge base | MITRE terms (free) | Stable | Map checks → technique IDs |
| MITRE D3FEND | https://d3fend.mitre.org/ | Defensive countermeasure ontology | MITRE terms | Beta | Map remediations → D3FL technique |
| OpenCTI | https://github.com/OpenCTI-Platform/opencti | Intel platform (STIX native) | Apache-2.0 (community) | Stable | Optional export target |

**Deep Eye support:** `utils/exports/` emitter for STIX 2.1 bundles; ATT&CK technique field on vuln dict (alongside `utils/cvss_cwe_mapper.py`); D3FEND ID in remediation. TAXII/MISP clients config-gated, read-only by default.
**Priority:** P0 (ATT&CK ID on findings), P1 (STIX export), P2 (TAXII/MISP clients).

## 3. Cloud security (CIS benchmarks, CSPM/CIEM)

| Tool/Source | URL | Purpose | License | Maturity | Relevance |
|---|---|---|---|---|---|
| CIS Benchmarks | https://www.cisecurity.org/cis-benchmarks | Hardening baselines AWS/GCP/Azure | Free download (CIS terms, registration) | Stable | Map `cloud_misconfig` rules |
| AWS Security Hub FSBP | https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards-fsbp.html | AWS control set | AWS docs | Stable | Rule IDs |
| Google Cloud SCC | https://cloud.google.com/security-command-center/docs | GCP posture | Google docs | Stable | Rule mapping |
| Microsoft Defender for Cloud | https://learn.microsoft.com/azure/defender-for-cloud/ | Azure posture | MS docs | Stable | Rule mapping |
| Prowler | https://github.com/prowler-cloud/prowler | Multi-cloud CIS checks | Apache-2.0 | Stable | Reference/optional backend |
| ScoutSuite | https://github.com/nccgroup/ScoutSuite | Cloud audit | GPL-2.0 (check) | Stable | Reference |
| Cloud Custodian | https://cloudcustodian.io/ | Policy as code | Apache-2.0 | Stable | Remediation examples |
| AWS IAM Access Analyzer | https://docs.aws.amazon.com/iam/ | CIEM (unused perms, external access) | AWS docs | Stable | CIEM guidance |

**Deep Eye support:** extend `compliance/frameworks/` with `cis_aws.json`, `cis_gcp.json`, `cis_azure.json`; expand `technologies/cloud_security.md` with read-only credential posture guidance. Credentials only from env/config, never logged.
**Priority:** P0 (CIS mapping data model), P1 (Prowler JSON ingest), P2 (CIEM).

## 4. Mobile (MASVS/MASTG)

| Tool/Source | URL | Purpose | License | Maturity | Relevance |
|---|---|---|---|---|---|
| OWASP MASVS v2 | https://mas.owasp.org/MASVS/ | Mobile security requirements | CC-BY-SA 4.0 | Stable | Control mapping |
| OWASP MASTG | https://mas.owasp.org/MASTG/ | Test procedures Android/iOS | CC-BY-SA 4.0 | Stable | Test IDs on findings |
| OWASP Mobile Top 10 | https://owasp.org/www-project-mobile-top-10/ | Risk categories | CC-BY-SA | Stable | Report category |
| MobSF | https://github.com/MobSF/Mobile-Security-Framework-MobSF | Static/dynamic mobile analysis | GPL-3.0 | Stable | Optional backend |
| Frida | https://frida.re/ | Dynamic instrumentation | wxWindows/LGPL | Stable | `frida_mobile` module |

**Deep Eye support:** tag `android_static`, `ios_plist`, `mobile_ssl_pinning` findings with MASVS IDs (MSTG-TEST IDs). Only on apps user owns.
**Priority:** P1.

## 5. Web/API (ASVS, WSTG, API Top 10)

| Tool/Source | URL | Purpose | License | Maturity | Relevance |
|---|---|---|---|---|---|
| OWASP ASVS v4/v5 | https://owasp.org/www-project-application-security-verification-standard/ | Verification requirements | CC-BY-SA | Stable | Requirement IDs per finding |
| OWASP WSTG v4.2 | https://owasp.org/www-project-web-security-testing-guide/ | Test cases | CC-BY-SA | Stable | WSTG-ID mapping |
| OWASP API Security Top 10 (2023) | https://owasp.org/API-Security/editions/2023/en/0x11-t10/ | API risk classes | CC-BY-SA | Stable | `api_security`, `api_bola_deep` |
| OWASP Top 10 (2021) | https://owasp.org/Top10/ | Risk classes | CC-BY-SA | Stable | Report category |
| OWASP GraphQL Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html | GraphQL hardening | CC-BY-SA | Stable | `graphql_deep` |

**Deep Eye support:** add `owasp` field to vuln dict: `{asvs, wstg, api_top10, top10}` in mapper alongside CWE. Cheap, high value.
**Priority:** P0 (API Top 10 + ASVS IDs), P1 (WSTG IDs).

## 6. Detection and response (Sigma, YARA, Suricata, SIEM, NIST 800-61)

| Tool/Source | URL | Purpose | License | Maturity | Relevance |
|---|---|---|---|---|---|
| Sigma | https://github.com/SigmaHQ/sigma | Vendor-agnostic detection rules | Detection Rule License (DRL) 1.1 | Stable | Blue-team detection output |
| sigma-cli / pySigma | https://github.com/SigmaHQ/pySigma | Convert Sigma → SIEM queries | LGPL-2.1 | Stable | Backend conversion |
| YARA | https://virustotal.github.io/yara/ | Pattern matching | BSD-3-Clause | Stable | Malware/artifact rules |
| yara-x | https://github.com/VirusTotal/yara-x | YARA rewrite (Rust) | BSD-3-Clause | Beta | Fits new Rust crates |
| Suricata | https://suricata.io/ | IDS/IPS rules | GPL-2.0 | Stable | Network detection |
| Splunk | https://docs.splunk.com/ | SIEM/SPL | Commercial | Stable | Sigma target backend |
| Microsoft Sentinel KQL | https://learn.microsoft.com/azure/sentinel/ | SIEM/KQL | MS docs | Stable | Sigma target backend |
| Elastic Common Schema | https://www.elastic.co/guide/en/ecs/current/index.html | Field naming | Elastic license (docs free) | Stable | Normalized telemetry fields |
| NIST SP 800-61r2 | https://csrc.nist.gov/pubs/sp/800/61/r2/final | IR lifecycle | Public domain | Stable | Blue-team skill flow |

**Deep Eye support:** blue-team skill emits Sigma draft + YARA for artifacts; use ECS field names. Keep rules non-weaponized (detection only).
**Priority:** P0 (Sigma template in blue-team skill), P1 (YARA-X), P2 (Suricata).

## 7. Compliance and privacy (PCI DSS 4, SOC 2, ISO 27001, GDPR, HIPAA)

| Framework | URL | License/Terms | Maturity | Relevance |
|---|---|---|---|---|
| PCI DSS v4.0 | https://www.pcisecuritystandards.org/document_library/ | Free download (PCI terms) | Stable | Already mapped (`pci_dss_v4.json`) |
| SOC 2 (TSC) | https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2 | AICPA terms | Stable | `soc2_cc.json` |
| ISO/IEC 27001:2022 | https://www.iso.org/standard/27001 | Paid standard (summaries public) | Stable | `iso_27001_2022.json` |
| GDPR | https://eur-lex.europa.eu/eli/reg/2016/679/oj | Public EU law | Stable | Add privacy mapping |
| HIPAA Security Rule | https://www.hhs.gov/hipaa/for-professionals/security/index.html | Public US regulation | Stable | Add mapping |
| NIST CSF 2.0 | https://www.nist.gov/cyberframework | Public domain | Stable | Cross-framework spine |
| NIST 800-53r5 | https://csrc.nist.gov/pubs/sp/800/53/r5/final | Public domain | Stable | Control catalog |

**Deep Eye support:** add `gdpr.json`, `hipaa.json`, `nist_csf.json` following existing `FRAMEWORK_KEYS` pattern (`pci_dss_v4.json` schema). Mapping is technical control hint, not an audit opinion; state that in the report.
**Priority:** P1 (NIST CSF + HIPAA), P2 (GDPR).

## 8. Bug bounty / VDP safe harbor

| Tool/Source | URL | Purpose | License | Relevance |
|---|---|---|---|---|
| disclose.io | https://disclose.io/ | VDP/bounty policy language | Open (project terms) | Safe-harbor templates |
| HackerOne policy guide | https://docs.hackerone.com/ | Policy structure | Platform terms | Report structure |
| CISA VDP | https://www.cisa.gov/vulnerability-disclosure-policy | Coordinated disclosure | Public | Safe-harbor baseline |
| DOJ CFAA policy | https://www.justice.gov/archives/opa/press-release/file/1328521/download | Prosecution policy (good-faith) | Public | Legal boundary framing |
| CERT/CC CVD guide | https://www.sei.cmu.edu/education-outreach/vulnerability-disclosure/ | Coordination process | CMU terms | Disclosure flow |
| FIRST CVSS 4.0 | https://www.first.org/cvss/ | Severity scoring | FIRST terms | Severity in reports |

**Deep Eye support:** bug-bounty skill must require scope statement + program policy; report template includes scope citation and CVSS. Refuse targets outside program scope.
**Priority:** P0 (scope gate in skill), P1 (disclose.io template).

## 9. Red / blue / purple teaming

| Tool/Source | URL | Purpose | License | Relevance |
|---|---|---|---|---|
| MITRE ATT&CK | https://attack.mitre.org/ | TTP common language | MITRE terms | All three |
| Atomic Red Team | https://github.com/redcanaryco/atomic-red-team | Atomic tests | MIT License | Purple team tests (lab only) |
| CALDERA | https://github.com/mitre/caldera | Automated adversary emulation | Apache-2.0 | Lab adversary sim |
| Stratus Red Team | https://github.com/DataDog/stratus-red-team | Cloud attack emulation | Apache-2.0 | Cloud purple (authorized) |
| Detection Engineering (Palantir alerting primer) | https://github.com/palantir/alerting-detection-strategy-framework | ADS framework | Apache-2.0 | Detection design |
| Invoke-AtomicRedTeam | https://github.com/redcanaryco/invoke-atomicredteam | Run atomics | MIT | Lab runner |

**Deep Eye support:** purple-team skill maps ATT&CK → atomic test → Sigma detection → gap. Only against owned lab environments; refuse real-target adversary emulation.
**Priority:** P1.

## 10. Gray-/black-hat ethics and legal boundaries

| Source | URL | Terms | Relevance |
|---|---|---|---|
| CFAA (US) | https://www.justice.gov/ | Public law | Legal boundary |
| UK Computer Misuse Act 1990 | https://www.legislation.gov.uk/ukpga/1990/18 | Public law | Legal boundary |
| EU Cyber Resilience / NIS2 | https://eur-lex.europa.eu/ | Public law | Compliance context |
| Budapest Convention | https://www.coe.int/en/web/cybercrime/the-budapest-convention | Public treaty | International framing |
| (ISC)² Code of Ethics | https://www.isc2.org/ethics | (ISC)² terms | Professional ethics |
| ACM Code of Ethics | https://www.acm.org/code-of-ethics | Free | Engineering ethics |

**Position:** Gray-hat activity without authorization is not supported. Deep Eye assists only with written authorization, ownership, or a published safe-harbor policy. Black-hat tooling (evasion, exfiltration, persistence, C2) is out of scope and refused. Skills must state the boundary and ask for authorization evidence when unclear.

## 11. Supply chain security (SLSA, Sigstore, SBOM)

| Tool/Source | URL | Purpose | License | Maturity | Relevance |
|---|---|---|---|---|---|
| SLSA | https://slsa.dev/ | Build integrity levels | Open spec | Stable | Provenance checks |
| Sigstore | https://www.sigstore.dev/ | Signing/verification (cosign) | Apache-2.0 | Stable | Artifact verification |
| CycloneDX | https://cyclonedx.org/ | SBOM spec | Apache-2.0 | Stable | SBOM output |
| SPDX | https://spdx.dev/ | SBOM/license spec | CC-BY-3.0 / Apache-2.0 | Stable | SBOM output |
| Syft | https://github.com/anchore/syft | SBOM generator | Apache-2.0 | Stable | Optional backend |
| Grype | https://github.com/anchore/grype | SBOM vuln scan | Apache-2.0 | Stable | Dependency check |
| OSV | https://osv.dev/ | Open vuln DB/API | Apache-2.0 / CC-BY | Stable | CVE enrichment |
| OpenSSF Scorecard | https://github.com/ossf/scorecard | Repo health checks | Apache-2.0 | Stable | Repo posture |
| ntia-minimum-elements | https://www.ntia.gov/sbom | SBOM minimum fields | Public | Stable | SBOM schema |

**Deep Eye support:** dependency/artifact mode: parse SBOM (CycloneDX/SPDX), match OSV, verify cosign signatures, report SLSA level. Reuses `cve_intelligence` module. Read-only; never alters builds.
**Priority:** P1 (OSV + Grype ingest), P2 (Sigstore verify, SLSA).

---

## Consolidated priority

| P0 | P1 | P2 |
|---|---|---|
| ATT&CK ID on findings | STIX export | TAXII/MISP clients |
| OWASP API Top 10 + ASVS IDs | WSTG IDs, MASVS IDs | MISP events |
| CIS cloud mapping data model | Prowler JSON ingest | CIEM |
| Sigma template in blue-team skill | YARA-X, NIST CSF/HIPAA mapping | Suricata, GDPR |
| Scope/authorization gate in bug-bounty & red-team skills | Purple-team ATT&CK loop | Shodan/Censys |
| Compliance disclaimer in report | OSV/Grype SBOM ingest | Sigstore/SLSA verify |

## Limitations and risks

- Framework IDs drift across versions (ASVS v4→v5, PCI DSS 4.0→4.0.1, MASVS v1→v2); pin versions in mapping JSONs.
- Redistributing CIS benchmark content may violate CIS terms: store only control IDs/titles, not their text, unless license permits.
- Sigma/YARA rules generated by AI need human review before deployment; false positives/negatives are real.
- Compliance mapping is indicative, never an audit attestation.
- ATT&CK/D3FEND are MITRE copyright; attribute when reproducing.
- Threat-intel sharing can leak client data; exports must be redacted by default.

## Non-goals

- No offensive payloads, exploit weaponization, C2, or evasion content.
- No scanning without authorization; no deanonymization; no credential theft.
- No full SIEM/SOAR implementation, no cloud account enumeration without credentials the user supplies.
- No legal advice; framework summaries only.
- No real-target adversary emulation.
