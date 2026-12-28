---
name: engagement-authorization
description: "Establish written RoE, scope evidence and stop conditions before any authorized testing."
tags:
  - governance
  - pentest
  - authorization
knowledge:
  - "http://www.pentest-standard.org/index.php/Pre-engagement"
  - "https://www.cisa.gov/vulnerability-disclosure-policy"
context:
  - offline
---

# Engagement authorization

No active tool calls, scans or credential use until all items are confirmed.

## Required before testing

1. Signed authorization / RoE naming targets, methods, time windows and limits.
2. In-scope hosts, paths and excluded systems; emergency stop contact.
3. Test account ownership, lockout policy and data handling rules.
4. Disclosure/coordination path and evidence redaction/retention plan.
5. Confirm Deep Eye scope is enabled and fail-closed before running tools.

If any item is missing, stop and request it; do not scan third parties.
