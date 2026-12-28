---
name: tls-config-review
description: "Audit TLS protocol, cipher and certificate posture on authorized endpoints."
tags:
  - tls
  - hardening
  - review
tools:
  - testssl
  - openssl
  - sslscan
  - sslyze
  - dig
knowledge:
  - "https://ssl-config.mozilla.org/"
  - "https://csrc.nist.gov/pubs/sp/800/52/r2/final"
context:
  - container
---

# TLS configuration review

Only test hostnames you own or are authorized to test; do not intercept
third-party traffic.

## Checks

- Protocol versions and deprecated ciphers with `testssl`, `sslscan`, `sslyze`.
- Certificate chain, expiry, hostname mismatch and SANs with `openssl`.
- DNS/hostname correlation with `dig`.
- Map weaknesses to hardening guidance (Mozilla SSL config, NIST SP 800-52r2)
  and note TLS downgrade chains (for example CVE-2014-3566).
