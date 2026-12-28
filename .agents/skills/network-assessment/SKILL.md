---
name: network-assessment
description: "Authorized network range assessment: host discovery, port information and service fingerprinting."
tags:
  - pentest
  - network
  - ports
tools:
  - scope_check
  - nmap
  - naabu
  - masscan
  - httpx
  - dig
  - testssl
knowledge:
  - "http://www.pentest-standard.org/"
context:
  - container
---

# Network assessment (authorized)

IP ranges, scan windows, rate limits and emergency contacts must be in writing.

## Workflow

1. Verify every range/host against scope before scanning.
2. Discover hosts and ports with `naabu` or `nmap` connect scans; avoid raw SYN
   scans unless the runtime explicitly grants NET_RAW.
3. Use Deep Eye port information tables (`port_service`, `port_technologies`) to
   label open ports (for example 6379 Redis, 9200 Elasticsearch, 6443 Kubernetes).
4. Probe web/TLS services with `httpx` and `testssl` inside scope.
5. Correlate services with attack chains by technology and category.

Never run denial-of-service or packet-storm scans without explicit approval.
