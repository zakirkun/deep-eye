# Skills Expansion Catalog (Rust, authorized-use)

Date: 2026-12-20. Research only; no code changed. This expands the taxonomy in
`docs/research/raw/02-skills-taxonomy.md` into a proposed catalog for the extended
`SKILL.md` schema in `docs/research/SKILLS_SPEC.md` (§2 fields, §3 validation, §4
authorization block), using the real Rust surface: tool names from
`crates/deep-eye-tools/src/container.rs` (`TOOL_REGISTRY`) and
`crates/deep-eye-tools/src/lib.rs` (`http_get`, `scope_check`), module ids from
`docs/MODULES.md`, and parity gaps from `docs/RUST_PARITY_MATRIX.md`.

All skills are defensive, dual-use with an authorization precondition, or
offensive-authorized with written scope. No prohibited content. Public framework URLs
are cited per row; they are references, not Deep Eye features.

## Readiness markers

- `[native]` pure Rust path, works today.
- `[container]` needs the Docker Kali image (`docker/kali-tools`, `deep-eye-tools::container`). Host has no pentest binaries.
- `[ext: X]` needs an external runtime that is NOT shipped; parity matrix documents the gap: Playwright/browser, live Frida, SMTP relay, sandbox VM, cloud credentials, online NVD/OSV sync, intercepting proxy, MCP server.
- `[doc]` knowledge-only; no execution.

## Legend

`T` tools (registry names only), `M` engine module/check ids, `K` knowledge refs,
`C` context the agent must have, `MCP` MCP servers/tools (names only, never secrets).
`de.*` values use the enums in `docs/research/SKILLS_SPEC.md` §2.3-2.4.

## Summary

| Group | Skills | P0 | P1 | P2 | Defensive | Dual-use | Offensive-authorized | Sensitive-data |
|---|---|---|---|---|---|---|---|---|
| Defensive / blue team | 25 | 6 | 14 | 5 | 16 | 4 | 0 | 5 |
| Offensive-authorized | 13 | 4 | 9 | 0 | 2 | 3 | 8 | 0 |
| Meta | 5 | 3 | 2 | 0 | 2 | 2 | 0 | 1 |
| **Total** | **43** | **13** | **25** | **5** | **20** | **9** | **8** | **6** |

---

## 1. Defensive / blue team

| Name | de.workflow | de.content-class | de.authorization | Prio | Purpose (one line) | Embedded requirements | Public source |
|---|---|---|---|---|---|---|---|
| soc-alert-triage | blue-team | defensive | recommended | P0 | Turn a SIEM/EDR alert into a verdict with evidence and next owner. | T: none<br>M: none<br>K: NIST SP 800-61r3 https://csrc.nist.gov/pubs/sp/800/61/r3/final ; docs/research/raw/07-security-topics.md<br>C: alert export, asset inventory, IR authority; no live response by default<br>MCP: none | https://csrc.nist.gov/pubs/sp/800/61/r3/final |
| detection-engineering-sigma | blue-team | defensive | none | P0 | Write, scope, and test Sigma rules from confirmed findings. | T: none<br>M: none<br>K: Sigma rule spec https://sigmahq.io/docs/basics/rules.html<br>C: finding JSON from reports, log source map<br>MCP: none | https://sigmahq.io/ |
| detection-engineering-yara | blue-team | defensive | none | P1 | Build and review YARA rules for static triage. | T: none<br>M: none<br>K: YARA docs https://yara.readthedocs.io/<br>C: sample hashes, rule repo; never live malware on host<br>MCP: none | https://yara.readthedocs.io/ |
| detection-engineering-suricata | blue-team | defensive | none | P1 | Write and validate Suricata/IDS signatures against lab traffic. | T: none<br>M: oast [native]<br>K: Suricata rules https://docs.suricata.io/en/latest/rules/index.html<br>C: pcap or isolated mirror, no production inline changes<br>MCP: none | https://docs.suricata.io/ |
| detection-purple-validation | blue-team | dual-use | required | P2 | Validate detections with ATT&CK-mapped atomic tests in a lab. | T: http_get, nuclei [container]<br>M: oast, template_engine<br>K: Atomic Red Team https://github.com/redcanaryco/atomic-red-team ; ATT&CK https://attack.mitre.org/<br>C: written scope for lab/staging, detection stack, stop conditions<br>MCP: none | https://github.com/redcanaryco/atomic-red-team |
| threat-hunting-attack | security-ops | dual-use | recommended | P1 | Hunt a hypothesis across telemetry using ATT&CK/D3FEND. | T: http_get [native] (enrichment only)<br>M: none<br>K: ATT&CK https://attack.mitre.org/ ; D3FEND https://d3fend.mitre.org/<br>C: telemetry access, hypothesis, public-data-only for external intel<br>MCP: none | https://d3fend.mitre.org/ |
| dfir-disk-triage | detection-response | sensitive-data | recommended | P1 | Triage a disk image for persistence, execution, and exfil artifacts. | T: none<br>M: none<br>K: NIST SP 800-86 https://csrc.nist.gov/pubs/sp/800/86/final<br>C: chain of custody, write blocker, legal hold; forensic tools are [ext] and not in the registry<br>MCP: none | https://csrc.nist.gov/pubs/sp/800/86/final |
| dfir-memory-triage | detection-response | sensitive-data | recommended | P1 | Triage a memory image for processes, network, and injected code. | T: none<br>M: none<br>K: Volatility 3 https://volatility3.readthedocs.io/<br>C: memory image hash, isolated analysis host; Volatility is [ext]<br>MCP: none | https://volatility3.readthedocs.io/ |
| log-analysis-multi-source | detection-response | sensitive-data | recommended | P0 | Analyze auth, web, EDR, and cloud logs for attack chains. | T: none<br>M: none<br>K: OWASP Logging Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html ; NIST SP 800-92 https://csrc.nist.gov/pubs/sp/800/92/final<br>C: log exports, time sync, PII redaction and retention limits<br>MCP: none | https://csrc.nist.gov/pubs/sp/800/92/final |
| malware-static-triage | blue-team | dual-use | recommended | P0 | Static triage of a sample without executing it. | T: none<br>M: none<br>K: ATT&CK Software https://attack.mitre.org/software/ ; YARA docs<br>C: isolated lab, sample hash, password-protected archive; never execute on host<br>MCP: none | https://attack.mitre.org/software/ |
| malware-dynamic-sandbox | ctf | dual-use | recommended | P2 | Observe behavior in a sandbox with safe defaults. | T: none<br>M: none<br>K: CAPE docs https://capev2.readthedocs.io/<br>C: `lab-only`, disposable VM [ext], no real network, no sample leaves lab<br>MCP: none | https://capev2.readthedocs.io/ |
| cloud-posture-cis | cloud | defensive | recommended | P1 | Review cloud posture against CIS controls read-only. | T: none (Prowler/ScoutSuite are [ext])<br>M: cloud_misconfig, security_misconfiguration<br>K: CIS Benchmarks https://www.cisecurity.org/cis-benchmarks<br>C: read-only cloud creds, account boundary, no mutation<br>MCP: none | https://www.cisecurity.org/cis-benchmarks |
| kubernetes-security | cloud | defensive | recommended | P1 | Review cluster RBAC, admission, and workload hardening. | T: none<br>M: none<br>K: Kubernetes security docs https://kubernetes.io/docs/concepts/security/ ; NSA/CISA hardening guide https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2.PDF<br>C: read-only kubeconfig, `kubectl` is [ext] and not in the registry<br>MCP: none | https://kubernetes.io/docs/concepts/security/ |
| cloud-iam-review | cloud | defensive | recommended | P1 | Review IAM policies for wildcards, escalation paths, and stale keys. | T: none<br>M: none<br>K: AWS IAM best practices https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html<br>C: read-only creds or exported policy JSON; no credential use outside scope<br>MCP: none | https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html |
| hardening-linux | blue-team | defensive | none | P0 | Check a Linux host against a baseline and produce fixes. | T: nmap, testssl, curl, openssl [container]<br>M: security_misconfiguration, cors_csp<br>K: CIS Linux Benchmark https://www.cisecurity.org/benchmark/ubuntu_linux<br>C: host owned or authorized, maintenance window<br>MCP: none | https://www.cisecurity.org/benchmark/ubuntu_linux |
| hardening-windows | blue-team | defensive | none | P1 | Check a Windows host against Microsoft security baselines. | T: nmap [container]<br>M: none<br>K: Microsoft security baselines https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines<br>C: authorized host, admin approval for any change<br>MCP: none | https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines |
| hardening-web-db | blue-team | defensive | none | P1 | Harden web servers and databases with measurable checks. | T: nuclei, nikto, whatweb, wafw00f [container]<br>M: security_misconfiguration, cors_csp, waf_fingerprint<br>K: OWASP ASVS https://owasp.org/www-project-application-security-verification-standard/ ; CIS Database Benchmarks<br>C: staging or owned estate, no destructive config tests<br>MCP: none | https://owasp.org/www-project-application-security-verification-standard/ |
| hardening-containers | blue-team | defensive | none | P1 | Harden Docker/Kubernetes workloads and images. | T: none<br>M: none<br>K: CIS Docker Benchmark https://www.cisecurity.org/benchmark/docker ; NIST SP 800-190 https://csrc.nist.gov/pubs/sp/800/190/final<br>C: image or lab cluster, no production runtime changes<br>MCP: none | https://csrc.nist.gov/pubs/sp/800/190/final |
| compliance-control-mapping | compliance-privacy | defensive | none | P1 | Map findings and controls to PCI DSS, SOC 2, ISO 27001, NIST CSF, HIPAA. | T: none<br>M: compliance, reporting [native]<br>K: PCI DSS https://www.pcisecuritystandards.org/ ; SOC 2 https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2 ; ISO/IEC 27001 https://www.iso.org/standard/27001 ; NIST CSF https://www.nist.gov/cyberframework ; HIPAA https://www.hhs.gov/hipaa/<br>C: finding JSON, control inventory, auditor audience<br>MCP: none | https://www.nist.gov/cyberframework |
| audit-evidence-package | compliance-privacy | sensitive-data | recommended | P2 | Assemble redacted, hashed audit evidence with retention rules. | T: none<br>M: reporting, diff<br>K: NIST SP 800-53A https://csrc.nist.gov/pubs/sp/800/53/a/r5/final<br>C: evidence retention policy, redaction owner, legal review<br>MCP: none | https://csrc.nist.gov/pubs/sp/800/53/a/r5/final |
| threat-intel-stix-taxii | threat-intel | defensive | none | P2 | Parse and use STIX/TAXII bundles offline. | T: none<br>M: none<br>K: OASIS CTI docs https://oasis-open.github.io/cti-documentation/<br>C: `public-data-only`, offline bundle; live TAXII only with authorization<br>MCP: none | https://oasis-open.github.io/cti-documentation/ |
| threat-intel-misp-offline | threat-intel | defensive | none | P2 | Work with MISP exports without live sharing. | T: none<br>M: none<br>K: MISP docs https://www.misp-project.org/documentation/<br>C: offline export, TLP handling, no redistribution<br>MCP: none | https://www.misp-project.org/ |
| vulnerability-management | security-ops | defensive | recommended | P1 | Triage, dedupe, and prioritize findings with CVE/EPSS context. | T: none<br>M: cve_intelligence [partial offline], compliance, reporting<br>K: NVD https://nvd.nist.gov/ ; OSV https://osv.dev/ ; EPSS https://www.first.org/epss/<br>C: asset inventory, patch authority; online NVD/OSV sync is [ext]<br>MCP: none | https://nvd.nist.gov/ |
| incident-response-playbook | detection-response | defensive | recommended | P0 | Run a bounded IR playbook: triage, contain, eradicate, recover. | T: http_get [native] (containment validation on owned hosts only)<br>M: oast [native]<br>K: NIST SP 800-61r3 ; CISA IR playbooks https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks<br>C: on-call authority, legal hold, comms plan; never attack a third party in retaliation<br>MCP: none | https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks |
| forensics-evidence-handling | detection-response | sensitive-data | recommended | P1 | Preserve, hash, and document evidence with chain of custody. | T: none<br>M: none<br>K: NIST SP 800-86 ; RFC 3227 https://datatracker.ietf.org/doc/html/rfc3227<br>C: legal counsel, custody form, hashing, access log<br>MCP: none | https://datatracker.ietf.org/doc/html/rfc3227 |

---

## 2. Offensive-authorized

Every row here requires written scope (RoE, VDP/bounty scope, or ownership statement)
and the six-point authorization block from `docs/research/SKILLS_SPEC.md` §4.1.

| Name | de.workflow | de.content-class | de.authorization | Prio | Purpose (one line) | Embedded requirements | Public source |
|---|---|---|---|---|---|---|---|
| web-api-wstg | web-api | offensive-authorized | required | P0 | Run OWASP WSTG coverage against an authorized web target. | T: http_get, scope_check, nuclei, ffuf, curl [container]<br>M: sql_injection, xss, ssrf, idor, jwt_deep, openapi, oast<br>K: OWASP WSTG https://wstg.owasp.org/<br>C: written scope, test accounts, rate limits, stop conditions<br>MCP: none | https://owasp.org/www-project-web-security-testing-guide/ |
| api-top10 | web-api | offensive-authorized | required | P0 | Test APIs for OWASP API Security Top 10 classes. | T: http_get, scope_check, nuclei [container]<br>M: api_security, api_bola_deep, graphql_deep, mass_assignment, broken_authentication<br>K: OWASP API Top 10 https://owasp.org/API-Security/<br>C: API spec or captured traffic, authorized tokens, object ownership matrix<br>MCP: none | https://owasp.org/API-Security/ |
| graphql-testing | web-api | offensive-authorized | required | P1 | Test GraphQL introspection, authz, batching, and depth abuse. | T: http_get, scope_check<br>M: graphql_deep, api_security<br>K: GraphQL security https://graphql.org/learn/security/<br>C: scope, test roles, no DoS payloads beyond agreed limits<br>MCP: none | https://graphql.org/learn/security/ |
| jwt-oauth-saml | web-api | offensive-authorized | required | P1 | Test token and federation flows for auth bypass. | T: http_get, scope_check<br>M: jwt_vulnerabilities, jwt_deep, oauth_testing, saml_attacks<br>K: OWASP JWT Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html ; OAuth 2.0 Security BCP https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics<br>C: test accounts/tokens, IdP owner authorization, no real-user token use<br>MCP: none | https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html |
| active-directory | pentest | offensive-authorized | required | P1 | Assess an authorized AD forest for misconfig and escalation paths. | T: nmap, naabu, dig [container]<br>M: port_scanner<br>K: ATT&CK https://attack.mitre.org/ ; BloodHound docs https://bloodhound.readthedocs.io/<br>C: written AD scope, dedicated test creds, no DA abuse outside scope; Impacket/NetExec are [ext]<br>MCP: none | https://bloodhound.readthedocs.io/ |
| cloud-authorization-review | cloud | offensive-authorized | required | P1 | Review authorized cloud IAM for privilege escalation and exposure. | T: http_get [native]<br>M: cloud_misconfig, ssrf_cloud<br>K: AWS privilege escalation research https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/ ; CSA CCM https://cloudsecurityalliance.org/<br>C: scoped cloud creds, account boundary, no data exfiltration; Prowler/CloudFox are [ext]<br>MCP: none | https://cloudsecurityalliance.org/ |
| mobile-masvs-mastg | mobile | offensive-authorized | required | P1 | Assess Android/iOS apps against MASVS/MASTG. | T: none<br>M: android_static, ios_plist, mobile_ssl_pinning, mobile_ai_chain<br>K: OWASP MASVS https://mas.owasp.org/MASVS/ ; MASTG https://mas.owasp.org/MASTG/<br>C: test device and app-owner permission; live Frida is [ext]<br>MCP: none | https://mas.owasp.org/ |
| network-assessment | pentest | offensive-authorized | required | P0 | Scan and assess authorized network ranges without DoS. | T: scope_check, nmap, naabu, httpx, dig [container]<br>M: port_scanner, recon, subdomain_scanner<br>K: PTES http://www.pentest-standard.org/<br>C: IP ranges in scope, scan windows, rate limits, emergency contact<br>MCP: none | http://www.pentest-standard.org/ |
| tls-config-review | pentest | dual-use | recommended | P1 | Audit TLS protocols, ciphers, and certificate posture. | T: testssl, openssl, dig, curl [container]<br>M: waf_fingerprint<br>K: Mozilla TLS config https://ssl-config.mozilla.org/ ; NIST SP 800-52r2 https://csrc.nist.gov/pubs/sp/800/52/r2/final<br>C: authorized hostname, no interception of third-party traffic<br>MCP: none | https://github.com/drwetter/testssl.sh |
| ai-llm-app-security | web-api | defensive | recommended | P1 | Assess an LLM app for OWASP GenAI risks defensively. | T: http_get [native]<br>M: none<br>K: OWASP GenAI Top 10 https://genai.owasp.org/llm-top-10/ ; MITRE ATLAS https://atlas.mitre.org/ ; NIST AI 600-1 https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf<br>C: app-owner authorization, lab prompts, no jailbreak weaponization<br>MCP: none | https://genai.owasp.org/llm-top-10/ |
| mcp-server-security | web-api | defensive | recommended | P1 | Review an MCP server/client for tool poisoning, SSRF, and excess agency. | T: http_get [native]<br>M: none<br>K: MCP security best practices https://modelcontextprotocol.io/specification/latest/basic/security_best_practices<br>C: server config, per-server allowlist, no secrets in env; MCP server is operator-configured<br>MCP: deep-eye mcp serve (stdio) or configured remote server, names only | https://modelcontextprotocol.io/ |
| recon-passive-osint | osint | dual-use | recommended | P0 | Passive asset discovery before any active testing. | T: subfinder, httpx, dig, whatweb [container]<br>M: recon, osint [partial], subdomain_scanner<br>K: OSINT Framework https://osintframework.com/<br>C: `public-data-only`, no intrusive scans until scope; JS crawl needs Playwright [ext]<br>MCP: none | https://osintframework.com/ |
| secrets-review | security-ops | dual-use | recommended | P1 | Find, classify, and remediate committed secrets. | T: none<br>M: secret_scanning, secrets_scanner<br>K: OWASP Secrets Management Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html<br>C: repo owner authorization, redact values, rotation owner, no secret reuse<br>MCP: none | https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html |

---

## 3. Meta

| Name | de.workflow | de.content-class | de.authorization | Prio | Purpose (one line) | Embedded requirements | Public source |
|---|---|---|---|---|---|---|---|
| skill-authoring-validation | governance-ethics | defensive | none | P0 | Author and validate `SKILL.md` files against the spec. | T: none<br>M: none<br>K: docs/research/SKILLS_SPEC.md ; Agent Skills spec https://agentskills.io/specification<br>C: skills root path, schema version<br>MCP: none | https://agentskills.io/specification |
| engagement-authorization | governance-ethics | defensive | recommended | P0 | Establish RoE, scope evidence, and disclosure path before work. | T: none<br>M: none<br>K: PTES pre-engagement http://www.pentest-standard.org/index.php/Pre-engagement ; CISA CVD https://www.cisa.gov/vulnerability-disclosure-policy<br>C: signed authorization, contacts, legal review, stop conditions<br>MCP: none | https://www.cisa.gov/vulnerability-disclosure-policy |
| safe-lab-setup | ctf | dual-use | none | P0 | Build an isolated, snapshotted lab for testing. | T: none<br>M: none<br>K: OWASP Juice Shop https://owasp.org/www-project-juice-shop/ ; DVWA https://github.com/digininja/DVWA<br>C: `lab-only`, isolated network, no production creds; browser lab is [ext]<br>MCP: none | https://owasp.org/www-project-juice-shop/ |
| vulnerability-research-cvd | governance-ethics | dual-use | recommended | P1 | Research a bug on owned/lab software and coordinate disclosure. | T: http_get, scope_check [native]<br>M: none<br>K: CISA CVD https://www.cisa.gov/vulnerability-disclosure-policy ; ISO/IEC 29147 https://www.iso.org/standard/72311.html ; disclose.io https://disclose.io/<br>C: own or lab target, coordination timeline, no live third-party testing<br>MCP: none | https://disclose.io/ |
| evidence-redaction-handling | governance-ethics | sensitive-data | recommended | P1 | Handle findings, logs, and evidence with redaction and retention. | T: none<br>M: none<br>K: NIST SP 800-122 https://csrc.nist.gov/pubs/sp/800/122/final ; GDPR https://gdpr-info.eu/<br>C: retention schedule, access control, redaction owner<br>MCP: none | https://csrc.nist.gov/pubs/sp/800/122/final |

---

## Schema mapping notes

### Field-by-field use

| Field | Source of truth | How readiness/validation uses it |
|---|---|---|
| `name` | Agent Skills spec; `crates/deep-eye-skills/src/lib.rs` | Must match directory and `^[a-z0-9]+(-[a-z0-9]+)*$`. Current Rust parser reads `name` and rejects empty values. |
| `description` | spec | Required, normalized whitespace. Used in the `<available_skills>` block. |
| `tools` (`de.tools`) | `TOOL_REGISTRY` in `deep-eye-tools/src/container.rs` plus `http_get`, `scope_check` in `lib.rs` | Every name must resolve in the registry. Container names are `[container]`; agent tools are `[native]`. A skill is **unavailable** if a required tool is absent and no documented fallback exists, **degraded** if it depends on an `[ext]` runtime. |
| `modules` | `docs/MODULES.md` check/module ids | Ids must exist in the engine dispatch. `compliance_mapping` is not a check id: findings carry a `compliance` field populated by the `compliance` module, so skills should cite `compliance` and describe the mapping. Unknown ids mean the step is documentation-only. |
| `knowledge` | local `docs/` paths or public URLs | Local paths must exist at load time; URLs are references and are not fetched by the loader. Missing local docs make the skill **unavailable** for that step. |
| `context` | skill body | Preconditions the agent must confirm: written scope, credentials, target type, container availability, stop conditions. `de.authorization: required` plus a non-empty `de.scope` is a hard gate for `offensive-authorized`. |
| `mcp` | `mcp_servers` in config (`deep-eye-core/src/config.rs`) and `deep-eye-mcp` | Names only, never secrets. No MCP servers are bundled; `deep-eye mcp serve` exposes Deep Eye tools over stdio. A named server that is not configured marks the skill **degraded**. |
| `de.workflow` | enum in SKILLS_SPEC §2.3 | Unknown value is a hard error. |
| `de.content-class` | enum in SKILLS_SPEC §2.4 | `prohibited` is rejected in shipped skills. `offensive-authorized` requires `de.authorization: required` and `de.scope`. |
| `de.authorization` | `required` / `recommended` / `none` | `required` = written scope MUST exist before active steps. |
| `de.scope` | `authorized-targets-only` / `lab-only` / `own-estate` / `public-data-only` | Narrowest scope that still covers the skill; `lab-only` for sandbox/malware rows. |
| `de.capabilities` | `network-active-scan`, `exploit`, `credential-use`, `file-read`, `shell`, `browser`, `oob-callback` | Coarse runtime permissions. `browser` and `shell` rows are **degraded** today because browser automation is not ported and shell is only inside the Kali container. |
| `de.references` | framework ids | Must be real ids (`OWASP-WSTG`, `ATT&CK:T1190`, `D3FEND:D3-NTA`, `CWE-79`, `MASVS-…`); used for report mapping. |
| `de.version`, `de.reviewed`, `de.provenance` | skill frontmatter | Warnings when missing or when `de.reviewed` is older than 12 months. |

### Available vs unavailable in the current Rust tree

- **Available now `[native]`**: scope gating (`scope_check`), HTTP fetch (`http_get`), engine checks and modules listed in `docs/MODULES.md`, compliance mapping, report formats, OAST callbacks, MCP serve/client, offline CVE correlation.
- **Available via container `[container]`**: nmap, httpx, nuclei, subfinder, naabu, ffuf, gobuster, nikto, sqlmap, whatweb, wafw00f, testssl, dig, curl, jq, openssl. Requires Docker and the Kali image.
- **Degraded or unavailable `[ext]`**, per `docs/RUST_PARITY_MATRIX.md`: Playwright/browser automation and challenge solve; live Frida; SMTP delivery; intercepting proxy (mitmproxy); TLS/JA3 evasion; online NVD/OSV sync; cloud mutation/enumeration tools; forensic and malware sandbox tooling; AD tooling (Impacket, NetExec, BloodHound); mobile dynamic tooling.
- `jq` is in the registry but its `ToolMetadata.base_args` is `["--version"]` (smoke check), so jq-based steps are **degraded** until the adapter supports arbitrary filters.

### Honest limits

- `deep-eye-skills` currently parses only `name`, `description`, `tags`, and `version` (`parse_skill_file`). The `de.*` fields and the hard-error rules in SKILLS_SPEC §3 are a design proposal, not enforced Rust behavior yet; there is no `skills validate` subcommand (CLI has `skills list|show`).
- Tooling availability is a property of the runtime (config, Docker, credentials), not of the skill text. Skills should declare requirements and let the loader mark readiness rather than assume tools exist.
- Framework URLs are references for the operator; they are not bundled and some change over time.
