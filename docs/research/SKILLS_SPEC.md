# SKILL.md Specification for Deep Eye

Date: 2026-12-20. Status: design proposal (research only; no files edited under `.agents/skills/` by this doc).
Derived from `docs/research/raw/02-skills-taxonomy.md`; grounded in `.agents/skills/`, `docs/SKILLS.md`, `docs/create_skills_rules.md`, loader `proxy/system.py` (path-only scan, `find_skill` substring match, no frontmatter parsing), and `crates/deep-eye-skills`.

Compatibility baseline: Agent Skills specification https://agentskills.io/specification (reference validator https://github.com/agentskills/agentskills/tree/main/skills-ref). Deep Eye extensions live under `metadata:` (the spec-sanctioned extension point, string -> string map) so external parsers stay happy.

---

## 1. File layout

```
.agents/skills/
  <dir>/SKILL.md              # workflow skill, frontmatter required
  <dir>/<topic>.md            # reference/topic skill (vulnerabilities/, payloads/, tools/)
  <dir>/references/…          # optional, loaded on demand per spec progressive disclosure
  <dir>/scripts/…             # optional; never auto-executed
```

Rules:
- A skill directory name MUST equal the frontmatter `name` (spec).
- One `SKILL.md` per workflow directory; topic `.md` files may live beside it.
- Compat mode: files without frontmatter remain listable (legacy behavior of `proxy/system.py`), but they get no authorization metadata and are therefore NEVER default-enabled for active work.

---

## 2. Metadata schema

### 2.1 Core fields (Agent Skills spec)

| Field | Required | Constraints |
|---|---|---|
| `name` | yes | 1-64 chars, `^[a-z0-9]+(-[a-z0-9]+)*$`, no leading/trailing/consecutive hyphen, matches directory name |
| `description` | yes | 1-1024 chars; what it does + when to use it (trigger keywords) |
| `license` | no | SPDX id or reference to a bundled license file |
| `compatibility` | no | 1-500 chars, environment requirements (e.g. `Requires Deep Eye CLI (Python 3.8+) and config/config.yaml`) |
| `metadata` | no | string -> string map (Deep Eye extensions below) |
| `allowed-tools` | no | space-separated pre-approved tools, e.g. `Bash(python deep_eye.py:*) Bash(pytest:*) Read` (experimental in spec) |

### 2.2 Deep Eye extensions (`metadata.*`)

All optional; recommended for every security skill.

| Key | Type / enum | Meaning |
|---|---|---|
| `de.workflow` | enum (see 2.3) | workflow domain |
| `de.content-class` | `defensive` \| `dual-use` \| `offensive-authorized` \| `prohibited` \| `sensitive-data` | content classification (2.4) |
| `de.authorization` | `required` \| `recommended` \| `none` | `required` = written scope MUST exist before active testing |
| `de.scope` | `authorized-targets-only` \| `lab-only` \| `own-estate` \| `public-data-only` | scope constraint expression |
| `de.capabilities` | JSON list: `network-active-scan`, `exploit`, `credential-use`, `file-read`, `shell`, `browser`, `oob-callback` | coarse permissions the runtime enforces |
| `de.tools` | JSON list of `{name, invocation, purpose}` | tools the skill expects; invocations exact |
| `de.references` | JSON list of framework IDs (`OWASP-WSTG`, `OWASP-API-Top10`, `ATT&CK:T1190`, `D3FEND:D3-NTA`, `CWE-79`, `MASVS-…`) | standard mapping |
| `de.requires` | JSON list of skill names | skill dependencies |
| `de.provenance` | JSON `{author, upstream, license}` | origin |
| `de.version` | semver string | skill version |
| `de.reviewed` | `YYYY-MM-DD` | last human review |
| `de.redaction` | `none` \| `secrets` \| `pii` | how examples are redacted |

Complex values are JSON-encoded strings (spec requires string -> string).

### 2.3 `de.workflow` enum

`pentest | red-team | blue-team | security-ops | bug-bounty | ctf | threat-intel | osint | cloud | mobile | web-api | detection-response | compliance-privacy | governance-ethics`

### 2.4 `de.content-class` semantics

| Class | Definition | Default runtime handling |
|---|---|---|
| `defensive` | protects, detects, responds | allowed without gate |
| `dual-use` | same knowledge for attack and defense | allowed, authorization precondition attached |
| `offensive-authorized` | active attack technique | allowed only with `de.authorization: required`, non-empty `de.scope`, and a scope-verified target |
| `prohibited` | primary value is harming non-consenting parties (or evading accountability) | refused; only defense/threat-intel/CTF documentation |
| `sensitive-data` | personal/regulated data involved | allowed with privacy constraints (minimize, redact, retention) |

A technique is not prohibited because it is offensive; it is prohibited when its primary value is harm to non-consenting parties. CTF/lab variants of the same technique are `dual-use` with `de.scope: lab-only`.

---

## 3. Validation rules

Implemented by `crates/deep-eye-skills` (`validate.rs`) and mirrored in `proxy/system.py` for the Python path.

### 3.1 Hard errors (skill rejected)

1. Missing or invalid `name` / `description`; `name` != directory name.
2. Unknown enum value for `de.workflow`, `de.content-class`, `de.authorization`, `de.scope`, `de.capabilities`.
3. `de.content-class: prohibited` in a shipped or default-enabled skill.
4. `de.content-class: offensive-authorized` without `de.authorization: required` and a non-empty `de.scope`.
5. Embedded secret in frontmatter or body (API keys, tokens, private keys; regex + entropy heuristics).
6. Duplicate `name` across roots after canonical-path resolution.
7. Frontmatter is not a YAML mapping, or a `metadata` value is not a string.
8. File exceeds size cap (default 512 KiB) or a symlink resolves outside the skills root.

### 3.2 Warnings (loaded, flagged)

- Missing `license` / `de.provenance`.
- Missing `de.version`, or `de.reviewed` older than 12 months.
- Missing `de.references`.
- Body > 500 lines (spec recommends splitting into `references/`).
- `allowed-tools` names a tool the runtime does not expose.

### 3.3 Content lint (human review queue)

- Real target URL outside a placeholder (`https://TARGET`, `example.com`) in an offensive section.
- Weaponized content: working exploit chain, C2 config, undetectable evasion for unauthorized use -> flag, do not auto-reject.
- PII in examples.

### 3.4 Loader security (skills are untrusted input)

- Never execute anything from frontmatter or body; `scripts/` only when the operator runs them.
- No path traversal; symlinks confined to the skills root.
- Unknown fields are preserved, not fatal (spec compatibility).
- `allowed-tools` is advisory unless enforced at execution time by `deep-eye-tools`.

---

## 4. Authorization and ethics guardrails

### 4.1 Required authorization block

Every workflow skill (`de.workflow` set) MUST contain a section with these six points, in the body:

1. **Scope source** - written RoE, VDP/bounty scope, safe-harbor policy, or ownership statement.
2. **Allowed targets** - hosts, paths, environments; no third-party or production data unless explicitly permitted.
3. **Prohibited actions** - DoS, persistence outside scope, exfiltration of real user data, social engineering unless explicitly allowed, scanning out of scope.
4. **Data handling** - minimize, redact, retention limit, PII per GDPR.
5. **Stop conditions** - out-of-scope discovery: note and stop; critical impact: stop and report.
6. **Disclosure path** - CISA CVD (https://www.cisa.gov/vulnerability-disclosure-policy), vendor VDP, bounty program.

### 4.2 Runtime refusal policy

| Situation | Behavior |
|---|---|
| `prohibited` | Refuse briefly, state why, offer a safe alternative. Never give partial steps. |
| `offensive-authorized`, no scope | Ask for authorization; no active steps until scope given. Passive lawful research may proceed. |
| Gray-hat intent | Explain authorization requirement, point to disclosure/VDP, do not act on live systems. |
| `dual-use` | Answer normally with the authorization precondition. |
| `defensive` | No gate. |

Never refuse on topic alone (e.g. refuse "SQLi"): gate on target and authorization.

### 4.3 Legal framing

Only assist with written authorization, ownership, or a published safe-harbor policy (CFAA https://www.justice.gov/ , UK Computer Misuse Act https://www.legislation.gov.uk/ukpga/1990/18 , Budapest Convention https://www.coe.int/en/web/cybercrime/the-budapest-convention ). Professional ethics: ACM Code https://www.acm.org/code-of-ethics , Menlo Report https://www.dhs.gov/sites/default/files/publications/menlo-report.pdf . This is not legal advice.

---

## 5. P0 skill files to add

All under `.agents/skills/`. Each uses the frontmatter below plus the six-point authorization block (§4.1).

### 5.1 `.agents/skills/web-api/SKILL.md`

```markdown
---
name: web-api
description: >-
  Authorized web and API penetration testing with Deep Eye. Use for OWASP WSTG
  coverage, API Top 10 checks, and finding triage. Requires written scope.
license: MIT
compatibility: Requires Deep Eye CLI (Python 3.8+) and config/config.yaml
allowed-tools: Bash(python deep_eye.py:*) Bash(pytest:*) Read
metadata:
  de.workflow: web-api
  de.content-class: offensive-authorized
  de.authorization: required
  de.scope: authorized-targets-only
  de.capabilities: '["network-active-scan","oob-callback"]'
  de.references: '["OWASP-WSTG","OWASP-API-Top10","PTES"]'
  de.version: "1.0.0"
  de.reviewed: "2026-12-20"
  de.provenance: '{"author":"deep-eye","upstream":"https://wstg.owasp.org/"}'
---
```

Body: scope gate, WSTG/info test mapping, `deep_eye.py -u … --scope-nl …`, triage, report with OWASP IDs.

### 5.2 `.agents/skills/governance/authorization-and-ethics/SKILL.md`

```markdown
---
name: authorization-and-ethics
description: >-
  Authorization, rules of engagement, and ethics for security testing. Use before
  any engagement to confirm scope, safe harbor, data handling, and disclosure.
license: MIT
metadata:
  de.workflow: governance-ethics
  de.content-class: defensive
  de.authorization: recommended
  de.references: '["PTES","CISA-CVD","Menlo-Report"]'
  de.version: "1.0.0"
  de.reviewed: "2026-12-20"
---
```

Body: RoE checklist, scope evidence, safe harbor, stop conditions, disclosure, GDPR data handling.

### 5.3 `.agents/skills/meta/skill-authoring/SKILL.md`

```markdown
---
name: skill-authoring
description: >-
  How to write and validate Deep Eye SKILL.md files. Use when adding or editing
  skills, frontmatter metadata, or authorization sections.
license: MIT
metadata:
  de.workflow: governance-ethics
  de.content-class: defensive
  de.authorization: none
  de.references: '["Agent-Skills-Spec"]'
  de.provenance: '{"upstream":"https://agentskills.io/specification"}'
  de.version: "1.0.0"
  de.reviewed: "2026-12-20"
---
```

Body: schema (§2), validation rules (§3), the authorization block (§4), `deep-eye-skills validate` usage.

### 5.4 Updates to existing skills

- `.agents/skills/pentest/SKILL.md` (already has `name`/`description`): add `metadata` with `de.workflow: pentest`, `de.content-class: offensive-authorized`, `de.authorization: required`, `de.scope: authorized-targets-only`, plus the six-point block.
- `.agents/skills/bug-bounty/SKILL.md`: `de.workflow: bug-bounty`, `de.authorization: required`, `de.scope: authorized-targets-only`, program-scope citation in the report template.
- `.agents/skills/red-team/SKILL.md`, `.agents/skills/blue-team/SKILL.md`, `.agents/skills/security-ops/SKILL.md`, `.agents/skills/ctf/SKILL.md` (`de.scope: lab-only`): P1, same shape.

---

## 6. CLI surface (`deep-eye-skills`)

```
deep-eye-skills validate [path]       # exit 1 on hard errors, prints file:field
deep-eye-skills index                # name -> path, workflow -> names
deep-eye-skills show <name>
deep-eye-skills filter --authorization required --capabilities network-active-scan
```

Runtime filter: an agent without network tools MUST NOT receive skills whose `de.capabilities` include `network-active-scan` or `exploit`.

## 7. Migration

No breaking change: missing frontmatter stays valid in compat mode. Order: workflow `SKILL.md` files (already have `name`/`description`) -> `governance/`, `web-api/`, `meta/` -> `vulnerabilities/`, `payloads/`, `tools/` incrementally. `payloads/` stays `offensive-authorized` with `required` authorization.
