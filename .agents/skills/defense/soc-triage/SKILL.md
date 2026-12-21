---
name: soc-triage
description: Triage security alerts defensively - classify, enrich, decide, document - using the Deep Eye module catalog.
tags: [defensive, soc, triage, blue-team]
tools: [scope_check, http_get]
modules: [cors_csp, compliance_mapping, secret_scanning, waf_fingerprint, defense_mappings]
knowledge: [docs/DEFENSE_MODULES.md, docs/MODULES.md, docs/ATTACK_CHAINS.md, attack_chains:confluence-server]
context: [offline, http]
mcp: [deep-eye-mcp]
metadata:
  de.workflow: security-ops
  de.content-class: defensive
  de.authorization: none
  de.capabilities: [alert-triage, evidence-collection, severity-mapping]
  de.references: [NIST-SP-800-61r3, MITRE-ATTACK]
---

# SOC Alert Triage

**Trigger condition:** An alert (SIEM/EDR/WAF) needs a decision: true positive,
false positive, or needs more data.

## Steps

1. Restate the alert source, rule, and affected asset (never invent fields).
2. Enrich with the offline catalog: header/CSP/CORS checks (`cors_csp`), secret
   exposure (`secrets_scanning`), WAF fingerprint (`waf_fingerprint`), anomalies
   (`anomaly_detector`).
3. Map to ATT&CK technique and D3FEND countermeasure when known
   (`deep-eye-engine::defense::mappings`).
4. Decide: `true_positive`, `false_positive`, `needs_investigation`; record why.
5. For true positives, open an IR note with evidence hashes and next owner.
6. Never contact the attacker infrastructure; use only passive data.

## Output

| Field | Example |
|---|---|
| alert_id | SIEM-1234 |
| verdict | true_positive |
| severity | high |
| attack_id | T1190 |
| evidence | header dump hash, log excerpt |
| next_action | contain host, rotate secret |

## Rules

- Authorized data only; no active scanning of third-party infrastructure.
- Redact credentials from notes (Deep Eye redacts before memory/audit).
- Do not claim exploitation you did not observe.

## Related

`defense/dfir-triage`, `defense/log-analysis`, `docs/DEFENSE_MODULES.md`
