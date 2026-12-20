---
name: compliance-audit
description: Map technical findings to compliance frameworks (PCI DSS 4, SOC 2, ISO 27001, NIST CSF, HIPAA) with evidence.
tags: [defensive, compliance, audit, governance]
tools: [scope_check]
modules: [compliance_mapping, security_misconfiguration, secrets_scanning]
knowledge: [docs/DEFENSE_MODULES.md, docs/RUST_PARITY_MATRIX.md]
context: [offline]
metadata:
  de.workflow: compliance-privacy
  de.content-class: defensive
  de.authorization: none
  de.capabilities: [control-mapping, evidence-tracking, gap-analysis]
  de.references: [PCI-DSS-4, SOC2, ISO-27001-2022, NIST-CSF-2]
---

# Compliance Audit Support

**Trigger condition:** Audit preparation or a finding needs control mapping.

## Steps

1. Identify framework + version and the exact control statement.
2. Map technical evidence: finding type, severity, evidence excerpt, date.
3. Use `compliance::map_vuln`/`enrich_vulnerabilities` for PCI-DSS, SOC 2,
   ISO 27001 controls; note remaining frameworks as informational mappings.
4. Classify: `compliant`, `non_compliant`, `partially_compliant`, `not_applicable`.
5. Document owner, remediation plan, and retest date.

## Rules

- This is technical audit support, not certification or legal advice.
- Do not fabricate evidence; cite files/commands/outputs.

## Related

`defense/hardening-baseline`, `defense/soc-triage`
