---
name: log-analysis
description: Parse and analyze auth, web, EDR and cloud logs for anomalies, brute force, scanners and data exfil patterns.
tags: [defensive, logs, forensics, detection]
tools: [scope_check]
modules: [defense_forensics, defense_threat_intel, secret_scanning]
knowledge: [docs/DEFENSE_MODULES.md]
context: [offline]
metadata:
  de.workflow: security-ops
  de.content-class: defensive
  de.authorization: none
  de.capabilities: [log-parsing, anomaly-detection, timeline]
  de.references: [MITRE-ATTACK, NIST-SP-800-92]
---

# Log Analysis

**Trigger condition:** Suspicious timeframe or a periodic log review.

## Steps

1. Identify sources and timezone; normalize timestamps (UTC).
2. Parse with `defense::forensics`: auth.log failures/success by IP/user,
   web access 4xx/5xx bursts + scanner UAs, JSONL EDR events, Windows 4624/4625.
3. Flag: brute force thresholds, new admin logins, unusual UAs/paths,
   large transfers, privilege changes, disabled logging.
4. Extract IOCs, check offline intel feed, map ATT&CK.
5. Build a short timeline with counts and evidence refs.

## Rules

- Read-only; handle PII carefully; no active response without authorization.

## Related

`defense/dfir-triage`, `defense/soc-triage`
