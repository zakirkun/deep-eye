---
name: secrets-review
description: "Find, classify and remediate committed secrets with redaction and rotation ownership."
tags:
  - secrets
  - review
  - supply-chain
tools:
  - gitleaks
  - trufflehog
  - scope_check
  - http_get
knowledge:
  - "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
context:
  - container
---

# Secrets review

Repository owner authorization is required. Never print, log or reuse secret
values; rotate any exposed credential through its owner.

## Steps

1. Scan with `gitleaks` or `trufflehog` in dry/offline mode where possible.
2. Classify each finding (type, location, live status) without echoing values.
3. Verify only in-scope endpoints with `http_get` if authorized.
4. Recommend rotation, revocation and history cleanup.
5. Correlate leaked cloud tokens with cloud/ci-cd attack chains.
