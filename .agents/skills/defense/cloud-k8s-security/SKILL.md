---
name: cloud-k8s-security
description: Cloud and Kubernetes posture review - IAM, storage exposure, pod security, secrets - defensive only.
tags: [defensive, cloud, kubernetes, aws, azure, gcp]
tools: [scope_check, http_get]
modules: [cloud_misconfig, cors_csp, secrets_scanning, compliance_mapping, authentication]
knowledge: [docs/DEFENSE_MODULES.md, .agents/skills/technologies/cloud_security.md]
context: [http, offline]
metadata:
  de.workflow: cloud
  de.content-class: defensive
  de.authorization: required
  de.capabilities: [posture-review, iam-analysis, k8s-hardening]
  de.references: [CIS-Benchmarks, CSA-CCM, NIST-800-190]
---

# Cloud / Kubernetes Security Review

**Trigger condition:** New cluster, cloud account, or periodic posture check.

## Checks (defensive, read-only)

- IAM: MFA on root/break-glass, least privilege, unused keys, long-lived tokens.
- Storage: public buckets, encryption at rest, versioning, logging.
- Network: default-deny, security groups, public admin ports.
- K8s: RBAC, NetworkPolicy, PodSecurity admission, secrets encryption,
  no privileged/hostPath/hostNetwork, image provenance.
- Logging: CloudTrail/GuardDuty/Azure Monitor/GCP audit logs enabled.
- Use `cloud_misconfig` against owned endpoints/fixtures for URL-level checks.

## Rules

- Read-only API calls on your own accounts only; no lateral movement.
- Never paste credentials into the agent; use env/keyfiles with least privilege.

## Related

`defense/hardening-baseline`, `defense/compliance-audit`
