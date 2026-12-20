---
name: threat-hunting
description: Hypothesis-driven threat hunting mapped to MITRE ATT&CK and D3FEND using offline telemetry.
tags: [defensive, threat-hunting, attack, detection]
tools: [scope_check]
modules: [waf_fingerprint, anomaly_detector, threat_intel, log_analysis]
knowledge: [docs/DEFENSE_MODULES.md, docs/research/raw/07-security-topics.md]
context: [offline]
metadata:
  de.workflow: threat-intel
  de.content-class: defensive
  de.authorization: none
  de.capabilities: [hypothesis-mapping, telemetry-analysis, detection-gap-analysis]
  de.references: [MITRE-ATTACK, MITRE-D3FEND, SigmaHQ]
---

# Threat Hunting

**Trigger condition:** Periodic hunt or a new intel report suggests a technique.

## Steps

1. Write a falsifiable hypothesis: actor/technique/data source/expected signal.
2. Map to ATT&CK technique + D3FEND countermeasure; identify telemetry needed.
3. Query logs (auth, web, EDR, cloud audit) offline; summarize counts.
4. Compare against baseline; flag outliers with evidence.
5. If a gap exists, propose a Sigma rule (skeleton) and detection ticket.
6. Record negative results too.

## Rules

- No offensive action against real infrastructure.
- Do not exfiltrate logs or PII; aggregate and redact.

## Related

`defense/detection-engineering`, `defense/threat-intel`
