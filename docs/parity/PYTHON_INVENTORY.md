# Python legacy inventory (generated for Rust parity)

This file is the authoritative checklist for Python features to port to Rust.
Generated from repository inspection on 2026-12-20. Do not delete Python files.

## 1. CLI flags (`deep_eye.py`)

- `-u/--url`, `-c/--config` (default `config/config.yaml`), `-v/--verbose`, `--version`, `--no-banner`
- `--formats` (comma list: html,pdf,json,sarif,junit,csv,xlsx)
- `--diff BASELINE CURRENT`, `--diff-output`, `--diff-format html|json|csv`
- `--retest-new BASELINE_JSON`
- `--scope-nl TEXT`
- `--setup`, `--setup-force`

## 2. Top-level config keys (`config/config.example.yaml`, 46)
ai_providers, scanner, vulnerability_scanner, websocket, ml_detection, osint, payload_obfuscation,
api_security, business_logic, authentication, file_upload, collaboration, reconnaissance,
reporting, openapi, auth_session, ai_planner, evidence_summary, fp_replay, idor, jwt_deep,
stored_xss, compliance, rag, ai_triage, bug_bounty, captcha, login_replay, templates,
challenge_solver, intercepting_proxy, tls_evasion, logging, database, rate_limiting, proxy,
advanced, scope, oast, passive_mode, experimental, mobile, plugin_manager, notifications,
secrets_scanner, tools.

## 3. Built-in checks in `core/vulnerability_scanner.py`

sql_injection, xss, command_injection, ssrf, xxe, path_traversal, csrf, open_redirect,
cors_misconfiguration, security_misconfiguration (missing headers), lfi, rfi, ssti,
crlf_injection, host_header_injection, ldap_injection, xml_injection, insecure_deserialization,
authentication_bypass, information_disclosure, sensitive_data_exposure, jwt_vulnerabilities,
broken_authentication; plus aliases api_vulnerabilities, graphql_vulnerabilities.

## 4. Feature testers (`_feature_testers`, 27)

cors_csp, jwt_deep, graphql_deep, idor, stored_xss, email_injection, cache_deception, h2_smuggle,
supply_chain_js, waf_fingerprint, ssrf_cloud, open_redirect_deep, hpp_pollution,
http_method_override, host_header_deep, crlf_header_inject_deep, ssti_engines, api_bola_deep,
websocket_deep, sse_injection, cloud_misconfig, php_webshell, frida_mobile, android_static,
ios_plist, mobile_ssl_pinning, mobile_ai_chain.

## 5. Classic modules wired in `VulnerabilityScanner.scan`

api_security (+ GraphQLTester), business_logic, authentication, file_upload, websocket,
anomaly_detector (ml_detection), secret_scanning, nosql_injection, http_smuggling,
race_condition, log4shell, oauth_testing, mass_assignment, prototype_pollution.

## 6. Extra engine modules (`ScannerEngine._init_extra_module_testers`, 5)

directory_bruteforce, port_scanner, saml_attacks, subdomain_takeover, cache_poisoning.

## 7. Pipeline services
- login_replay (JSON macro, playwright step)
- recon engine (dns, whois placeholder, tech detect, ssl placeholder, subdomain enumeration) + osint_enhanced
- subdomain_scanner (+ subdomain_hunter)
- crawl BFS + advanced URL filter (exclude_extensions/patterns, scope)
- openapi_ingest (load + expand endpoints)
- ai_planner (check order / max_urls / threads)
- auth_session (multi-role cookies/headers store)
- captcha_detection, challenge_solver (Playwright), intercepting_proxy (mitmweb subprocess)
- template_engine (Nuclei-style YAML: parser/loader/matcher/executor)
- plugin_manager (PluginBase drop-ins)
- browser_automation (Playwright smart tester; browser-use optional)
- secrets_scanner (regex + entropy) + secret_scanning content scanner
- oast_server (local callback HTTP server) / scanner.oast_callback_url
- tls_evasion (curl_cffi impersonate)
- cve_intelligence: cve_matcher, cve_scraper, rag_index (TF-IDF pickle), live_lookup (NVD/GitHub)
- compliance (pci_dss, soc2, iso_27001 mapper + frameworks)
- ai_triage + bug_bounty writer, evidence_summary, fp_replay
- notifications (email SMTP, Slack, Discord)
- plugins directory, templates directory
- skills (.agents/skills via proxy/system.py)

## 8. AI providers (`ai_providers/`): openai, claude, grok, ollama, gemini, openrouter,
orcarouter, requesty, mistral, groq, lmstudio, litellm, nvidia_nim; + provider_manager failover.

## 9. Reporting/export formats
html (Jinja inline + DataTables/Chart.js CDN), pdf (ReportLab), json, sarif, junit, csv, xlsx
(openpyxl), plus scan diff renderer html/json/csv.

## 10. Other utilities
config_loader (env ${VAR} / ${VAR:-default}), onboard wizard, scope_manager, nl_scope,
finding_fingerprint/dedupe, cvss_cwe_mapper, parser (links/forms/tech), http_client
(rate limit TokenBucket, retries, size cap, proxy, cookies, headers), logger, oast_server,
scan_diff, report_generator.
