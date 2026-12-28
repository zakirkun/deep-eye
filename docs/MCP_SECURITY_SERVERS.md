# Sub-agents and security MCP research

Status: initial implementation (2026-12-28). Authorized-testing use only.

## Sub-agents

Implemented in `crates/deep-eye-agent/src/lib.rs`:

- `Agent::spawn_subagent(goal)` runs a child agent with a new session id.
- Child shares the same LLM, tool registry, memory store, redactor, skills, catalog and brain.
- `SubagentLimits` defaults: `max_depth = 2`, `max_steps = 4`.
- Empty goal and depth exhaustion return `AgentError::Other` before any LLM call.
- Tool calls still pass the parent registry's scope policy, audit log, call budget and dry-run setting.

Exposed to the planner as the agent-loop action `{"action":"spawn","goal":"..."}`. Children inherit the same LLM, registry, memory, redactor, skills, catalog and brain; depth limit 2, max steps 4.

## Container tools added

Verified against `kalilinux/kali-rolling` apt metadata:

- `zaproxy` 2.17.1 — OWASP ZAP baseline (`-quickurl`), registered as `container_zaproxy`.
- `spiderfoot` 4.0 — already registered; now installed in the image.
- `nodejs`, `npm`, `python3-venv` — required for the MCP servers below.

Metasploit (`metasploit-framework` 6.5.12) exists in kali-rolling but is not added by default: large footprint and licensing/support tradeoffs. Add deliberately if needed.

## MCP servers installed in image

| Server | Package | Verified |
|---|---|---|
| Semgrep MCP | `semgrep-mcp==0.9.0` + `pydantic==2.11.7` on Python 3.13 venv `/opt/mcp/semgrep` | verified `semgrep-mcp --help` works in Kali |
| Nmap MCP | `mcp-nmap-server@1.0.1` (npm, global; no bin — run `node /usr/local/lib/node_modules/mcp-nmap-server/dist/index.js`) | package installed; PhialsBasement/nmap-mcp-server |

Candidates researched but not installed:

- `c0tton-fluff/caido-mcp-server` v4.8.0 — Caido proxy MCP (host install; `serve`, env `CAIDO_URL` + `CAIDO_ACCESS_TOKEN`). Not bundled in the image because MCP stdio servers are configured on the host; see `config/config.example.yaml` and `.agents/skills/caido/SKILL.md`.
- PortSwigger Burp MCP (`PortSwigger/mcp-server`) — requires Burp Suite running and Java; not headless-friendly.
- `cyproxio/mcp-for-security` — collection of MCP servers for SQLMap/FFUF/NMAP/Masscan; setup not verified.
- `0x4m4/hexstrike-ai` — large autonomous pentest MCP framework; review scope/policy before use.

## Safety

MCP servers and container tools are untrusted-input surfaces. Keep scope allowlists enabled, prefer passive/baseline modes, keep audit logging and dry-run defaults, and only run against owned or authorized targets. Do not wire any external MCP server's tools into auto-approval without reviewing its tool list.
