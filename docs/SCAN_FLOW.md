# Scan Flow (Rust)

## Entry
```bash
deep-eye -u https://target.example [--scope-nl "..."] [--retest-new baseline.json]
deep-eye scan -u https://target.example --formats html,json
```

`deep-eye-cli/src/main.rs`:
1. Parse global flags/subcommand.
2. `--diff` or `--setup` short-circuit.
3. `cmd_scan`: load config -> merge `--scope-nl` -> build LLM router -> `ScanEngine::from_app_config`
   -> apply YAML engine keys -> `engine.scan(...)` -> optional `--retest-new` -> export formats
   -> print summary/JSON.

## Phases (`deep-eye-engine/src/engine.rs`)
```
INIT
  OAST server (optional)
  auth-session cookies/headers (optional)
RECON
  recon engine + optional DNS subdomain discovery
CRAWL
  BFS with exclude extensions/patterns + scope; OpenAPI endpoint seed
  AI planner may cap URLs
PER-URL SCAN
  scope skip -> GET -> captcha/challenge skip -> forms/cookies context
  payload generation
  built-in checks -> classic modules -> feature checks -> extra modules
  templates -> plugins -> secrets -> anomaly detection
POST
  dedupe -> AI triage -> fp replay -> evidence summary -> dedupe
  bug-bounty reports -> notifications -> OAST callbacks
RESULT
  ScanResultBundle (target, urls, vulnerabilities, severity_summary, duration)
```

Every network step is scope-checked; every external tool is container-backed.
