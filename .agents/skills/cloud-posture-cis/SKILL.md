---
name: cloud-posture-cis
description: "Read-only cloud and Kubernetes posture review against CIS and vendor hardening guidance."
tags:
  - cloud
  - hardening
  - cis
tools:
  - kubectl
  - azurehound
  - cloud-enum
  - s3scanner
  - pacu
  - peirates
  - skopeo
knowledge:
  - "https://www.cisecurity.org/cis-benchmarks"
  - "https://kubernetes.io/docs/concepts/security/"
  - "https://csrc.nist.gov/pubs/sp/800/190/final"
context:
  - container
---

# Cloud posture (read-only)

Use read-only credentials scoped to the authorization boundary. No mutations,
no data exfiltration, no credential reuse outside the engagement.

## Steps

1. Enumerate public buckets/domains with `cloud-enum` and `s3scanner`.
2. Inspect container images with `skopeo` (no daemon required).
3. Review Kubernetes exposure and RBAC with `kubectl` and `peirates` in lab or
   authorized clusters only.
4. Use `azurehound` and `pacu` only with scoped test credentials and offline
   result analysis.
5. Map findings to CIS Benchmarks and cloud attack chains
   (`deep-eye vulndb chains --category cloud`).
