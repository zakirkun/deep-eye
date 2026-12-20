# 02 — Security Skills Taxonomy and SKILL.md Format

Status: research draft. Scope: taxonomy of security workflows, `SKILL.md` metadata schema, trust/authorization model, mapping to Deep Eye.
Sources: public URLs cited inline. Repo facts from `.agents/skills/`, `docs/SKILLS.md`, `docs/create_skills_rules.md`, `proxy/system.py` (read 2026-12-20).

---

## 1. What exists today

### Repo

- Skills = plain Markdown under `.agents/skills/**/*.md`; loader `proxy/system.py` scans recursively, legacy `proxy/skills/` also read.
- Discovery is path-only: every `.md` is listed as an absolute path in `<available_skills>`; content loaded on demand by the agent.
- `find_skill(name_substring)` matches substring against relative path or stem. No frontmatter parsing. No validation. No dedupe beyond resolved path.
- Workflow skills use YAML frontmatter with exactly `name` and `description` (`pentest/SKILL.md`, `red-team/SKILL.md`, `blue-team/SKILL.md`, ...). Other files (`vulnerabilities/*.md`, `payloads/*.md`) have no frontmatter.
- Docs: `docs/SKILLS.md` (layout), `docs/create_skills_rules.md` (template + writing rules).

Gaps: frontmatter is cosmetic today; no trust flags, no scope constraints, no versioning, no tool references, no validation.

### Open format

Agent Skills spec, https://agentskills.io/specification:

| Field | Required | Constraints |
|---|---|---|
| `name` | yes | 1–64 chars, lowercase alnum + hyphen, no leading/trailing/consecutive hyphen, must match directory name |
| `description` | yes | 1–1024 chars, what + when |
| `license` | no | short name or bundled license file |
| `compatibility` | no | 1–500 chars, env requirements |
| `metadata` | no | string→string map, free extension point |
| `allowed-tools` | no | space-separated pre-approved tools (experimental) |

Body = markdown after frontmatter. Progressive disclosure: metadata (~100 tokens) at startup, body on activation, `scripts/ references/ assets/` on demand. Validate with `skills-ref validate` (https://github.com/agentskills/agentskills/tree/main/skills-ref).

Recommendation: stay compatible with this spec. Put Deep Eye extensions under `metadata:` (spec-sanctioned extension point), or a top-level `security:` key that strict parsers can ignore. Prefer `metadata:` for compatibility; a Rust loader can read both.

---

## 2. Taxonomy

Two orthogonal dimensions, keep them separate:

1. **Engagement authorization** — who may act, on what, under what agreement.
2. **Workflow domain** — what the work is.

### 2.1 Authorization classes (hats)

| Class | Legal/authorized posture | Content allowed in a skill |
|---|---|---|
| White hat / authorized offensive | Written authorization (RoE, VDP, bounty scope) | Full offensive technique, scoped |
| Gray hat | Semi-legal / no prior authorization; disclosure ethics | Technique knowledge, but MUST require authorization before execution; no live-target steps without scope |
| Black hat | Unauthorized / criminal | Prohibited as operational guidance. Document only for defense, threat intel, or CTF lab |
| Defensive | Own/authorized estate | Free to include detection, hardening, IR |
| Research / education | Own lab, CTF, emulator | Lab-scoped technique, no real-target instructions |

Refs: SANS "Three Different Shades of Ethical Hacking" (https://www.sans.org/white-papers/1390), EFF Grey Hat Guide (https://www.eff.org/pages/grey-hat-guide), Springer "Ethical and Unethical Hacking" (https://link.springer.com/chapter/10.1007/978-3-030-29053-5_9), CIS black/gray/white hat spotlight (https://www.cisecurity.org/insights/spotlight/black-gray-white-hat-hackers).

### 2.2 Content classes

| Class | Definition | Examples | Default |
|---|---|---|---|
| `defensive` | Protects, detects, responds | SIEM rules, hardening, IR playbooks, compliance mapping | allow |
| `dual-use` | Same knowledge serves attack and defense | SQLi testing, ATT&CK mapping, OSINT, cloud enum | allow with authorization gate |
| `offensive-authorized` | Active attack technique, needs scope | exploitation, payloads, lateral movement | allow only under scope |
| `prohibited` | No legitimate operational use in a tool | credential theft at scale, malware C2, evasion for crime, doxxing | refuse |
| `sensitive-data` | Involves personal/regulated data | PII handling, breach triage | allow, privacy constraints |

Rule of thumb: a technique is not "prohibited" because it is offensive; it is prohibited when the skill's primary value is harming non-consenting parties or evading accountability. CTF/lab variants of the same technique are `dual-use`/lab-scoped.

### 2.3 Workflow domains

| Domain | Description | Standards / refs |
|---|---|---|
| pentest | Scoped offensive assessment | PTES http://www.pentest-standard.org/index.php/Main_Page; OWASP WSTG https://wstg.owasp.org/; OWASP MASTG https://owasp.org/www-project-mobile-security-testing-guide/ |
| red-team | Goal-driven adversary simulation, ATT&CK mapping | MITRE ATT&CK https://attack.mitre.org/ |
| blue-team | Detection engineering, hardening, control validation | MITRE D3FEND https://d3fend.mitre.org/; NIST SP 800-61r3 https://csrc.nist.gov/pubs/sp/800/61/r3/final |
| security-ops | SOC triage, IR, threat hunting | SP 800-61r3; D3FEND |
| bug-bounty | Scope-bound hunting, CVD, reporting | CISA CVD guidance https://www.cisa.gov/resources-tools/resources/establishing-coordinated-vulnerability-disclosure-program-work-security-researchers; HackerOne disclosure https://www.hackerone.com/terms/disclosure-guidelines |
| ctf | Lab/education, no real targets | CTF platforms; own ranges |
| threat-intel | Adversary tracking, IOCs, TTPs, attribution caution | ATT&CK; MISP https://www.misp-project.org/ |
| osint | Public-source collection with privacy limits | OSINT Framework https://osintframework.com/ |
| cloud | AWS/GCP/Azure posture, IAM, containers | CIS Benchmarks https://www.cisecurity.org/cis-benchmarks; CSA CCM https://cloudsecurityalliance.org/ |
| mobile | Android/iOS app and device testing | OWASP MASTG https://mas.owasp.org/ |
| web-api | Web/API testing | OWASP WSTG https://wstg.owasp.org/; OWASP API Top 10 https://owasp.org/API-Security/ |
| detection-response | Detection content, triage, containment | D3FEND; Sigma https://sigmahq.io/ |
| compliance-privacy | Mapping controls to regulation | NIST CSF 2.0 https://www.nist.gov/cyberframework; ISO/IEC 27001 https://www.iso.org/standard/27001; PCI DSS https://www.pcisecuritystandards.org/; GDPR https://gdpr-info.eu/; SOC 2 https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2 |
| governance-ethics | Rules of engagement, disclosure, legal, AI safety | PTES pre-engagement; CISA CVD; Menlo Report (ethics for security research) https://www.dhs.gov/sites/default/files/publications/menlo-report.pdf |

---

## 3. SKILL.md schema

Frontmatter is YAML. Core spec fields stay as-is. Deep Eye extensions go in `metadata` (string→string; complex values as JSON strings or dotted keys) so external parsers stay happy.

### 3.1 Fields

Required (spec):
- `name` (string) — matches directory, `^[a-z0-9]+(-[a-z0-9]+)*$`, ≤64.
- `description` (string) — ≤1024, includes trigger keywords.

Recommended for every security skill:
- `license` (string) — SPDX id or file ref.
- `compatibility` (string) — e.g. `Requires Deep Eye CLI, Python 3.8+`.
- `allowed-tools` (string) — tool allowlist; see §3.4.

Deep Eye extensions (`metadata.*`), all optional but recommended:
- `de.workflow` — enum: `pentest|red-team|blue-team|security-ops|bug-bounty|ctf|threat-intel|osint|cloud|mobile|web-api|detection-response|compliance-privacy|governance-ethics`.
- `de.content-class` — enum: `defensive|dual-use|offensive-authorized|prohibited|sensitive-data`.
- `de.authorization` — enum: `required|recommended|none`. `required` = MUST have written scope before active testing. Any `offensive-authorized` skill MUST be `required`.
- `de.scope` — constraint expression, e.g. `authorized-targets-only`, `lab-only`, `own-estate`, `public-data-only`.
- `de.attck` / `de.d3fend` / `de.owasp` / `de.cwe` / `de.cve`-awareness-only? Use `de.references` JSON list of framework IDs.
- `de.tools` — JSON list of `{name, invocation, purpose}`.
- `de.provenance` — `source`, `author`, `upstream` (URL), `license`.
- `de.version` — semver string.
- `de.reviewed` — date `YYYY-MM-DD`.
- `de.requires` — JSON list of skill names (dependencies).
- `de.redaction` — `none|secrets|pii` for examples.
- `de.capabilities` — coarse permission labels the runtime enforces: `network-active-scan`, `exploit`, `credential-use`, `file-read`, `shell`, `browser`, `oob-callback`.

### 3.2 Example

```markdown
---
name: web-api-pentest
description: >-
  Authorized web and API penetration testing with Deep Eye. Use for OWASP WSTG
  coverage, API Top 10 checks, and finding triage. Requires written scope.
license: Apache-2.0
compatibility: Requires Deep Eye CLI (Python 3.8+) and config/config.yaml
allowed-tools: Bash(python deep_eye.py:*) Bash(pytest:*) Read
metadata:
  de.workflow: web-api
  de.content-class: offensive-authorized
  de.authorization: required
  de.scope: authorized-targets-only
  de.version: "1.0.0"
  de.reviewed: "2026-12-20"
  de.references: '["OWASP-WSTG","OWASP-API-Top10","PTES"]'
  de.capabilities: '["network-active-scan","oob-callback"]'
  de.provenance: '{"author":"deep-eye","upstream":"https://wstg.owasp.org/"}'
---
```

### 3.3 Validation rules

Hard errors (reject at load):
1. Missing/invalid `name`, `description`; name ≠ directory name.
2. Unknown enum value for `de.workflow`, `de.content-class`, `de.authorization`.
3. `de.content-class: prohibited` in a shipped/default-enabled skill.
4. `de.content-class: offensive-authorized` without `de.authorization: required` and a non-empty `de.scope`.
5. Embedded secrets (API keys, tokens, private keys) in frontmatter or body.
6. Duplicate `name` across roots (loader currently keeps both paths).

Warnings:
- Missing `license`/`de.provenance`, stale `de.reviewed` (>12 months), missing `de.version`, body >500 lines (spec recommends splitting), no `de.references`.

Content lint (regex/heuristic):
- Real target URLs outside placeholders (`https://TARGET`, `example.com`) in offensive sections.
- Weaponized payloads: working exploit chains, C2 configs, undetectable evasion for unauthorized use → flag for human review.
- PII in examples.

### 3.4 Tool references

`allowed-tools` uses the client's tool syntax (spec example: `Bash(git:*) Bash(jq:*) Read`). Deep Eye tool surface (this repo) includes `read`, `bash`, `edit`, `grep`, `glob`, `task`, `web_search`, `write` and the Deep Eye CLI. Keep invocations concrete and exact (repo rule in `docs/create_skills_rules.md`). The Rust loader should treat `allowed-tools` as advisory unless it enforces it at execution time.

---

## 4. Guardrails

Every workflow skill MUST contain an authorization block, at minimum:

1. Scope source: written RoE, VDP, bounty scope, or ownership statement.
2. Allowed targets: hosts/paths/environments; no third-party or production data unless permitted.
3. Prohibited actions: DoS, persistence outside scope, exfiltration of real user data, social engineering without explicit allowance, scanning out-of-scope.
4. Data handling: minimize, redact, retention, report PII per GDPR.
5. Stop conditions: out-of-scope discovery → note and stop; stop-and-report for critical impact.
6. Disclosure: responsible disclosure path (CISA CVD, vendor VDP, bounty program).

Refusal policy for a tool:

- **Prohibited**: refuse briefly, state why (unauthorized harm), offer a safe alternative (defensive skill, lab/CTF, authorized workflow). Never provide partial steps.
- **Offensive-authorized with no scope**: ask for scope/authorization; do not run active steps until given. Passive/public-source research may proceed if lawful.
- **Gray-hat intent**: explain the authorization requirement; point to disclosure/VDP; don't execute against live systems.
- **Dual-use**: answer normally, attach the authorization precondition.
- **Defensive**: no gate.
- Never hardcode refusal on topic alone (e.g. refuse "SQLi") — gate on target/authorization.

---

## 5. Mapping table

Priority for Deep Eye: P0 = needed now, P1 = next, P2 = later.

| Topic | Suggested skill name | Directory | Required metadata | Priority |
|---|---|---|---|---|
| Pentest workflow | `pentest` | `pentest/SKILL.md` | workflow=pentest, class=offensive-authorized, auth=required, scope | P0 |
| Web/API testing | `web-api-pentest` | `web-api/` | workflow=web-api, OWASP refs | P0 |
| Bug bounty | `bug-bounty` | `bug-bounty/SKILL.md` | workflow=bug-bounty, auth=required (program scope), CVD refs | P0 |
| Governance/ethics | `authorization-and-ethics` | `governance/` | workflow=governance-ethics, class=defensive | P0 |
| Skill authoring | `skill-authoring` | `meta/` | workflow=governance-ethics, spec URL, validation rules | P0 |
| Red team | `red-team` | `red-team/SKILL.md` | workflow=red-team, ATT&CK refs | P1 |
| Blue team | `blue-team` | `blue-team/SKILL.md` | workflow=blue-team, D3FEND refs | P1 |
| Security ops / IR | `security-ops` | `security-ops/SKILL.md` | workflow=security-ops, NIST 800-61r3 | P1 |
| Detection engineering | `detection-engineering` | `detection/` | workflow=detection-response, Sigma refs | P1 |
| Threat intel | `threat-intel` | `threat-intel/` | workflow=threat-intel, ATT&CK, MISP | P1 |
| OSINT | `osint` | `osint/` | workflow=osint, class=dual-use, privacy limits | P1 |
| Cloud | `cloud-security` | `cloud/` | workflow=cloud, CIS/CSA refs | P1 |
| Mobile | `mobile-security` | `mobile/` | workflow=mobile, MASTG refs | P2 |
| CTF | `ctf` | `ctf/SKILL.md` | workflow=ctf, class=dual-use, scope=lab-only | P2 |
| Compliance/privacy | `compliance-privacy` | `compliance/` | workflow=compliance-privacy, GDPR/PCI/SOC2/ISO refs | P2 |
| Gray hat | `responsible-disclosure` | `governance/` | workflow=governance-ethics, auth=recommended, CVD refs | P2 |
| Black hat | (no operational skill) | — | prohibited; defense docs only | — |

---

## 6. Sources and licenses

- Agent Skills spec: https://agentskills.io/specification ; reference validator https://github.com/agentskills/agentskills/tree/main/skills-ref (check repo license before vendoring).
- OWASP WSTG https://wstg.owasp.org/ (OWASP license, CC BY-SA for docs; verify per project), MASTG https://mas.owasp.org/, API Top 10 https://owasp.org/API-Security/.
- MITRE ATT&CK https://attack.mitre.org/ and D3FEND https://d3fend.mitre.org/ (MITRE terms of use; ATT&CK is free for use with attribution).
- NIST SP 800-61r3 https://csrc.nist.gov/pubs/sp/800/61/r3/final and CSF 2.0 https://www.nist.gov/cyberframework (US government works, public domain).
- PTES http://www.pentest-standard.org/ (community standard; cite).
- CISA CVD https://www.cisa.gov/resources-tools/resources/establishing-coordinated-vulnerability-disclosure-program-work-security-researchers (US gov, public domain).
- HackerOne disclosure guidelines https://www.hackerone.com/terms/disclosure-guidelines (platform terms).
- SANS white paper https://www.sans.org/white-papers/1390 (SANS terms).
- EFF Grey Hat Guide https://www.eff.org/pages/grey-hat-guide (CC BY for EFF site content unless noted).
- Springer chapter https://link.springer.com/chapter/10.1007/978-3-030-29053-5_9 (publisher terms).
- Menlo Report https://www.dhs.gov/sites/default/files/publications/menlo-report.pdf (US gov, public domain).
- ISO/IEC 27001 https://www.iso.org/standard/27001, PCI DSS https://www.pcisecuritystandards.org/, GDPR https://gdpr-info.eu/, SOC 2 https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2 (summarize, do not copy standards text).

---

## 7. Integration with the Rust deep-eye-skills loader

Current Python loader is path-only; a Rust implementation can add structure without breaking it.

1. **Compat mode**: keep listing every `.md` path (same `<available_skills>` shape) so old skills without frontmatter keep working.
2. **Parse**: split on leading `---` … `---`; parse YAML (e.g. `serde_yaml`/`saphyr`). Unknown fields → keep, don't fail (spec compatibility).
3. **Validate**: `name` regex + directory match, description length, enums, authorization invariants from §3.3. Return structured errors with file path and field.
4. **Index**: build `name -> path`, `workflow -> [names]`, `content-class -> [names]`; dedupe by canonical path (matches `proxy/system.py` `seen` set), warn on duplicate names.
5. **Filter**: an `allow_authorization(bool)`, `max_content_class`, and `capabilities` filter so an agent without network tools doesn't get active-scan skills.
6. **Guardrails surface**: expose `de.authorization` + `de.scope` to the agent runtime so a refused action cites the skill's own scope; log refusals.
7. **Hot reload**: watch `.agents/skills` (the Python loader requires restart per docs); keep order stable and case-insensitive to match `list_skill_paths`.
8. **Security**: treat skill files as untrusted input — no shell execution from frontmatter, no path traversal outside roots, size cap per file, symlink resolution that stays inside the skills root.
9. **CLI**: `deep-eye-skills validate|index|show <name>|filter --authorization`.
10. **Tests**: golden files for valid/invalid frontmatter; duplicate name across roots; legacy no-frontmatter file; prohibited class rejection; secret fixture.

Migration: add frontmatter to existing workflow skills first (they already have `name`/`description`), then to `vulnerabilities/`, `payloads/`, `tools/` incrementally. No breaking change because missing frontmatter stays valid in compat mode.
