---
name: web-api-wstg
description: "Authorized OWASP WSTG coverage for web and API targets using Deep Eye checks, HTTP tools and container scanners."
tags:
  - pentest
  - web
  - api
  - owasp
tools:
  - http_get
  - scope_check
  - nuclei
  - ffuf
  - sqlmap
  - curl
knowledge:
  - "https://owasp.org/www-project-web-security-testing-guide/"
  - "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
context:
  - http
  - container
---

# Web/API WSTG (authorized)

Written scope (hosts, paths, accounts, windows) is required before active steps.

## Workflow

1. Confirm scope with `scope_check`; fail closed when the host is not allowlisted.
2. Map the surface with `http_get`, crawl/OpenAPI modules and `tech_detect`.
3. Cover WSTG categories with engine checks (sql_injection, xss, ssrf, idor,
   jwt_deep, openapi, oast).
4. Use `nuclei` templates in scoped mode, `ffuf` with small rate limits, and
   `sqlmap` only in explicit authorized test windows. Wordlists are in the
   container at `/usr/share/seclists` (`/wordlists/seclists`), e.g. for `ffuf`
   `-w /usr/share/seclists/Discovery/Web-Content/common.txt`.
5. Correlate detected technologies with `deep-eye vulndb chains --tech <product>`
   and report evidence with redaction.

## Stop conditions

Rate-limit or errors on production targets, out-of-scope domains in redirects,
or any destructive test without written approval.
