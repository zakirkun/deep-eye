---
name: detection-engineering
description: Write, review and tune Sigma/YARA/Suricata detections with offline test fixtures and ATT&CK coverage mapping.
tags: [defensive, detection, sigma, yara, suricata]
tools: [scope_check]
modules: [compliance_mapping, defense_mappings]
knowledge: [docs/DEFENSE_MODULES.md, docs/ATTACK_CHAINS.md, attack_chains:apache-http-server]
context: [offline]
metadata:
  de.workflow: detection-response
  de.content-class: defensive
  de.authorization: none
  de.capabilities: [rule-authoring, false-positive-analysis, coverage-mapping]
  de.references: [SigmaHQ, YARA-X, MITRE-ATTACK]
---

# Detection Engineering

**Trigger condition:** New ATT&CK technique, incident lesson, or noisy rule.

## Steps

1. Define the behavior precisely (process, file, network, log field).
2. Write the rule: Sigma for logs, YARA for artifacts, Suricata for network.
3. Test with benign and malicious fixtures offline; document FPs/FNs.
4. Map coverage to ATT&CK technique; note D3FEND countermeasure.
5. Set severity, tags, references and owner; open a review ticket.
6. After deploy, review alerts for tuning in 1-2 weeks.

## Rule skeleton (Sigma)

```yaml
title: Suspicious behavior
id: <uuid>
status: experimental
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4625}
  condition: selection | count() by SourceIp > 10
level: medium
tags: [attack.t1110]
```

## Rules

- Defensive only; no payload or evasion content.
- Bake test fixtures into the rule PR.

## Related

`defense/threat-hunting`, `defense/log-analysis`
