---
name: threat-intel
description: Consume and produce offline threat intelligence (STIX 2.1, MISP, IOC feeds) with confidence and TLP handling.
tags: [defensive, threat-intel, ioc, stix, misp]
tools: [scope_check]
modules: [defense_threat_intel, waf_fingerprint, defense_mappings]
knowledge: [docs/DEFENSE_MODULES.md, docs/ATTACK_CHAINS.md, attack_chains:spring-framework, attack_chains:fortigate-ssl-vpn]
context: [offline]
mcp: [deep-eye-mcp]
metadata:
  de.workflow: threat-intel
  de.content-class: defensive
  de.authorization: none
  de.capabilities: [ioc-matching, stix-parsing, misp-ingest, sharing]
  de.references: [MITRE-ATTACK, STIX-2.1, MISP, OpenCTI]
---

# Threat Intelligence

**Trigger condition:** New feed, incident IOC set, or intel-sharing request.

## Steps

1. Normalize IOCs: type, value, first/last seen, source, confidence, TLP.
2. Match offline against local feed (`defense::threat_intel`), never call
   suspicious infrastructure.
3. Parse STIX 2.1 indicators / MISP attributes; deduplicate.
4. Enrich internal events (logs, findings) and assign ATT&CK techniques.
5. Share only at allowed TLP with the platform's export (STIX/JSON).
6. Expire stale indicators.

## Rules

- No active requests to attacker hosts; passive/offline only.
- Handle TLP correctly; redact personal data.

## Related

`defense/threat-hunting`, `defense/dfir-triage`
