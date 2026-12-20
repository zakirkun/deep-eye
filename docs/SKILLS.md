# Deep Eye Skills (Rust)

Skills are plain Markdown under `.agents/skills/`, loaded by
`deep-eye-skills` (`SkillLoader`) and exposed to the agent as an
`<available_skills>` block for on-demand reading.

## Layout
| Path | Purpose |
|---|---|
| `pentest/`, `bug-bounty/`, `red-team/`, `blue-team/`, `ctf/`, `security-ops/` | Workflow `SKILL.md` |
| `vulnerabilities/` | Vuln-class playbooks |
| `reconnaissance/` | Recon SOP |
| `protocols/` | GraphQL etc. |
| `payloads/` | Short payload packs |
| `tools/` | Deep Eye CLI / browser |
| `technologies/`, `frameworks/` | Cloud / framework notes |
| `defense/` | Blue-team skills (SOC, DFIR, hunting, detection, cloud/k8s, hardening, compliance, intel, malware safety, log analysis) |

## Use
```bash
deep-eye skills list
deep-eye skills show pentest
```
In code: `SkillLoader::from_config_dirs(&dirs)`, `discover()`, `list()`,
`load_body(name)`, `available_block()`.

## Format
`SKILL.md` starts with YAML frontmatter followed by the Markdown body:

```yaml
---
name: soc-triage
description: Defensive SOC alert triage.
tools: [scope_check, http_get]           # names from the tool registry
modules: [cors_csp, compliance_mapping]  # engine module ids
knowledge: [docs/DEFENSE_MODULES.md]     # knowledge-base refs
context: [offline, http]                 # context the agent must supply
mcp: [deep-eye-mcp]                     # MCP servers/tools required
metadata:
  de.workflow: security-ops
  de.content-class: defensive
---
```

## Embedded dependencies and readiness
`EmbeddedDeps` (`crates/deep-eye-skills/src/lib.rs`) holds `tools`, `modules`,
`knowledge`, `context`, `mcp` and `de.*` metadata. `SkillLoader::validate(&Catalog)`
resolves them against the runtime catalog:
- all deps present -> `ready`
- some present -> `degraded`
- none present -> `unavailable`

Skills are never rejected at load time; they carry `readiness.missing` and reasons.
Queries: `readiness_report()`, `ready_skills()`,
`available_block_with_status(include_unavailable)`. CLI:
`deep-eye catalog skills` (against the auto-registered module registry + container tools + configured MCP servers).

## Adding a skill
1. Create `.agents/skills/<group>/<name>/SKILL.md`.
2. Declare only real tool/module ids (see `deep-eye catalog modules` and
   `deep-eye tools list`).
3. Validate with `deep-eye catalog skills`; fix `missing` entries or mark the
   dependency as an external runtime in the skill body.

See `docs/create_skills_rules.md` and `docs/research/SKILLS_EXPANSION.md`.

## Rules
Authorized targets only. One vuln class per file. Exact Deep Eye commands.
