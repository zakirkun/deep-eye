---
name: active-directory
description: "Authorized Active Directory assessment for enumeration, roasting and escalation paths."
tags:
  - pentest
  - active-directory
tools:
  - nmap
  - enum4linux-ng
  - smbclient
  - nxc
  - impacket-GetNPUsers
  - certipy
  - bloodyad
  - coercer
  - kerberoast
knowledge:
  - "https://attack.mitre.org/"
  - "https://bloodhound.readthedocs.io/"
context:
  - container
---

# Active Directory assessment (authorized)

Requires written forest scope, dedicated test credentials and an agreed lockout
policy. Never abuse DA access outside scope.

## Workflow

1. Enumerate exposed services with `nmap`; confirm LDAP/SMB/Kerberos ports.
2. Collect domain metadata with `enum4linux-ng`, `smbclient` and `nxc`.
3. Request roastable tickets with `impacket-GetNPUsers` and `kerberoast` using
   low-rate test accounts.
4. Check ADCS and ACL paths with `certipy` and `bloodyad` (read-only first).
5. Use `coercer` only with a controlled listener in the lab/authorized estate.
6. Correlate findings with crypto-identity attack chains (kerberoasting,
   asrep-roasting, adcs-esc1).
