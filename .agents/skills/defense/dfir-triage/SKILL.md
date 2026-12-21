---
name: dfir-triage
description: First-responder digital forensics and incident response triage for disk, memory and log artifacts.
tags: [defensive, dfir, incident-response, forensics]
tools: [scope_check]
modules: [secret_scanning, defense_forensics, compliance_mapping]
knowledge: [docs/DEFENSE_MODULES.md, docs/ATTACK_CHAINS.md, attack_chains:jenkins]
context: [offline]
metadata:
  de.workflow: security-ops
  de.content-class: sensitive-data
  de.authorization: required
  de.capabilities: [evidence-collection, timeline-building, ioc-extraction]
  de.references: [NIST-SP-800-86, ISO-27037]
---

# DFIR Triage

**Trigger condition:** A suspected compromise needs evidence preservation and
first-pass triage.

## Steps

1. Confirm written authorization and evidence handling rules; work on copies.
2. Inventory artifacts: disk image, memory dump, logs (auth/web/EDR/cloud).
3. Parse with `deep-eye-engine::defense::forensics`: SSH auth failures/success,
   web 4xx/5xx bursts, JSONL EDR events, Windows 4624/4625 XML.
4. Extract IOCs (IP/domain/URL/SHA256/MD5), defang them in reports.
5. Build a timeline and map to ATT&CK; link D3FEND counters.
6. Hash every artifact (sha256) and record chain of custody.
7. Recommend containment/eradication only after authorization.

## Rules

- Never modify originals; preserve metadata and hashes.
- Treat personal data as sensitive: minimize, redact, restrict access.
- Do not run live malware; use isolated lab only if authorized.

## Related

`defense/malware-analysis-safety`, `defense/log-analysis`, `defense/threat-intel`
