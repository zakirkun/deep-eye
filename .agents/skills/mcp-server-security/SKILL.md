---
name: mcp-server-security
description: "Review MCP servers and clients for tool poisoning, SSRF and excessive agency."
tags:
  - mcp
  - ai
  - review
tools:
  - scope_check
  - http_get
knowledge:
  - "https://modelcontextprotocol.io/specification/latest/basic/security_best_practices"
context:
  - http
---

# MCP server security review

Only connect to operator-configured MCP servers; keep per-server allowlists and
never place secrets in tool arguments or logs.

## Checklist

- Tool descriptions and schemas are trusted and reviewed before enabling.
- Per-server `allowed_tools` is explicit; `*` only by deliberate decision.
- Server commands/URLs are pinned and do not receive unrelated credentials.
- Tool outputs are treated as untrusted input and passed through redaction.
- Outbound URLs from tools are scope-checked (SSRF prevention).
- Deep Eye's own server: `deep-eye mcp serve` exposes scope-gated tools only.
