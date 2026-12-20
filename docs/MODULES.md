# Modules (Rust)

Python packages under `modules/` were ported into `crates/deep-eye-engine`.
The legacy tree is at tag `legacy-python-v1.4.0`.

## Result contract
`Vuln { type/kind, severity, url, parameter, payload, evidence, description, remediation,
cve_references, compliance, cvss_score, cwe_id, confidence, false_positive, ... }`
(`deep-eye-engine/src/findings.rs`).

Enable checks with `vulnerability_scanner.enabled_checks`.

## Built-in checks (`checks/builtin.rs`)
sql_injection, xss, command_injection, ssrf, xxe, path_traversal, csrf, open_redirect,
cors_misconfiguration, security_misconfiguration, lfi, rfi, ssti, crlf_injection,
host_header_injection, ldap_injection, xml_injection, insecure_deserialization,
authentication_bypass, information_disclosure, sensitive_data_exposure,
jwt_vulnerabilities, broken_authentication.

## Classic modules (`checks/classic/`)
api_security (+ GraphQL), business_logic, authentication, file_upload, websocket,
nosql_injection, http_smuggling, race_condition, log4shell, oauth_testing,
mass_assignment, prototype_pollution, secret_scanning, directory_bruteforce,
port_scanner, subdomain_takeover, cache_poisoning, saml_attacks, anomaly_detector,
mobile static (android manifest, iOS plist, SSL pinning, AI chain).

## Feature checks (`checks/feature/web.rs`)
cors_csp, jwt_deep, graphql_deep, idor, stored_xss, email_injection, cache_deception,
h2_smuggle, supply_chain_js, waf_fingerprint, ssrf_cloud, open_redirect_deep,
hpp_pollution, http_method_override, host_header_deep, crlf_header_inject_deep,
ssti_engines, api_bola_deep, websocket_deep, sse_injection, cloud_misconfig, php_webshell.

## Pipeline (`pipeline/`)
openapi ingest, auth_session, login_replay macro, captcha/challenge detection,
intercepting proxy config, OAST callback server, subdomain discovery.

## AI (`ai/`)
payload generation/obfuscation, planner, evidence summary, triage, bug-bounty writer,
fp replay, provider compatibility.

## External tools
Pentest binaries are container-backed through `deep-eye-tools::container` (Kali image),
never host binaries.
