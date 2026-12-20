# Architecture (Rust)

## Overview
Deep Eye is a config-driven security scanner and agentic core implemented as a Rust
workspace. `deep-eye-cli` is the binary; `deep-eye-engine` owns scan lifecycle and
checks; `deep-eye-agent` runs the bounded agent loop; `deep-eye-ai` talks to LLM
providers; `deep-eye-tools` enforces tool policy/audit/container runtime;
`deep-eye-mcp` speaks MCP over stdio; `deep-eye-skills` loads `SKILL.md`;
`deep-eye-core` holds config, scope, redaction, memory and CVE primitives.
The Python implementation is preserved at tag `legacy-python-v1.4.0`.

## Crates
| Crate | Role |
|---|---|
| `deep-eye-core` | AppConfig, ScopePolicy, SecretRedactor, MemoryStore, CPE/version/tech/CVE correlation, pure-Rust YAML, Timestamp |
| `deep-eye-engine` | ScanEngine, HTTP client, crawl, checks, pipeline services, AI features, formats, plugins, templates, secrets, recon, compliance, notify, diff |
| `deep-eye-ai` | Provider adapters (OpenAI-compatible), router/failover, retry, redaction |
| `deep-eye-agent` | Agent loop: plan -> tool -> observe -> report, max steps, memory |
| `deep-eye-tools` | Tool trait/registry, policy, audit log, Kali Docker runtime |
| `deep-eye-mcp` | JSON-RPC framing, stdio client/server |
| `deep-eye-skills` | Skill discovery and frontmatter parsing |
| `deep-eye-cli` | `deep-eye` command: flags + subcommands |

## Scan pipeline
```
deep-eye -u URL / deep-eye scan
  -> HttpConfig/Scope from AppConfig
  -> OAST server (optional)
  -> auth session role (optional)
  -> recon / subdomain (optional)
  -> crawl BFS + OpenAPI seed
  -> AI planner (optional)
  -> per-URL: GET -> captcha/challenge detection -> payloads
             -> built-in + classic + feature checks
             -> templates, plugins, secrets, mobile artifact, anomaly detector
  -> dedupe -> AI triage -> fp replay -> evidence summary -> dedupe
  -> bounty reports -> notifications -> OAST callbacks
  -> export (html/pdf/json/sarif/junit/csv/xlsx)
```
See `SCAN_FLOW.md`.

## Safety model
Scope is deny-by-default when enabled (`ScopePolicy`), checked on every URL-like
argument and at execution boundaries (redirect hops, container launch, MCP tools).
Private/loopback/link-local hosts are blocked unless explicitly allowed. Tool output
is treated as untrusted data (wrapped, control chars stripped), secrets are redacted
before memory, prompts, provider requests and audit logs. MCP is deny-by-default and
clears child env. External pentest binaries run only in the hardened Kali container.
