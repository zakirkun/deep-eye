---
name: hardening-baseline
description: Apply and verify hardening checklists for Linux, Windows, web servers, databases and containers.
tags: [defensive, hardening, cis, baseline]
tools: [scope_check, http_get]
modules: [security_misconfiguration, cors_csp, compliance_mapping, authentication]
knowledge: [docs/DEFENSE_MODULES.md, docs/CONFIGURATION.md]
context: [http, offline]
metadata:
  de.workflow: blue-team
  de.content-class: defensive
  de.authorization: none
  de.capabilities: [baseline-evaluation, remediation-guidance, verification]
  de.references: [CIS-Benchmarks, NIST-SP-800-123, OWASP-ASVS]
---

# Hardening Baseline

**Trigger condition:** New host/service, audit finding, or periodic review.

## Steps

1. Select benchmark profile (CIS Level 1 or 2) for the asset.
2. Collect configuration (read-only) and evaluate with
   `deep-eye-engine::defense::hardening` -> pass/fail/unknown per item.
3. For failures, write remediation with risk note and rollback.
4. Re-check after change; store before/after evidence.
5. Map to compliance controls (`compliance_mapping`).

## Common P0 items

- Patch level, no default accounts, SSH key auth + no root login,
  firewall default-deny, TLS modern config, security headers,
  backups tested, centralized logging, secret rotation.

## Rules

- Change only systems you own/have change authorization for.
- Preserve evidence before change; use change windows.

## Related

`defense/compliance-audit`, `defense/cloud-k8s-security`
