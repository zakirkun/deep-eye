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

## Use
```bash
deep-eye skills list
deep-eye skills show pentest
```
In code: `SkillLoader::from_config_dirs(&dirs)`, `discover()`, `list()`,
`load_body(name)`, `available_block()`.

## Format
`SKILL.md` starts with YAML frontmatter (`name`, `description`) followed by the
Markdown body. See `docs/create_skills_rules.md` and `docs/research/SKILLS_SPEC.md`
for the extended Deep Eye metadata proposal.

## Rules
Authorized targets only. One vuln class per file. Exact Deep Eye commands.
