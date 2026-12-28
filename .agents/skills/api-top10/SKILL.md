---
name: api-top10
description: "Test authorized APIs for OWASP API Security Top 10 classes using Deep Eye API checks and captured traffic."
tags:
  - pentest
  - api
  - owasp
tools:
  - http_get
  - scope_check
  - nuclei
  - httpie
knowledge:
  - "https://owasp.org/API-Security/"
context:
  - http
  - container
---

# API Top 10 (authorized)

Use only with API owner authorization, test accounts and an ownership matrix.

## Coverage

- Broken object level authorization (api_bola_deep, idor)
- Broken authentication (jwt_deep, broken_authentication, oauth_testing)
- Excessive data exposure and mass assignment
- Rate limiting and resource abuse with agreed thresholds
- SSRF through URL-fetching parameters (ssrf_cloud)
- GraphQL/gRPC-specific checks (graphql_deep, api_security)

Use `httpie` or `http_get` for crafted requests against in-scope base URLs,
then correlate findings with `deep-eye vulndb chains --category web-framework`.
