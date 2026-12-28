//! Rust parity tests for Python features using in-process mock HTTP server.

use deep_eye_core::scope::{ScopeConfig, ScopePolicy};
use deep_eye_engine::checks::builtin::ScanContext;
use deep_eye_engine::checks::{builtin, classic, feature};
use deep_eye_engine::findings::Vuln;
use deep_eye_engine::http::{HttpClient, HttpConfig};
use deep_eye_engine::{compliance, crawl, diff, formats, plugins, secrets, templates};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

struct MockServer {
    addr: String,
    hits: Arc<Mutex<Vec<(String, String)>>>,
}

async fn start_mock() -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let hits: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_clone = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let hits = hits_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = text.lines().next().unwrap_or("").to_string();
                let parts: Vec<&str> = first.split_whitespace().collect();
                let path = parts.get(1).unwrap_or(&"/").to_string();
                hits.lock().await.push((first.clone(), path.clone()));
                let decoded = percent_decode(&path);
                let path = &decoded;
                let (status, headers, body) = if path.contains("sql") {
                    ("500 Internal Server Error", "", "You have an error in your SQL syntax; check the manual MySQLSyntaxErrorException")
                } else if path.contains("<script>")
                    || path.contains("%3Cscript")
                    || path.contains("xss")
                {
                    (
                        "200 OK",
                        "",
                        "<html><body>reflected <script>alert('XSS')</script></body></html>",
                    )
                } else if path.contains("169.254.169.254") || path.contains("metadata") {
                    ("200 OK", "", "ami-id: i-123 instance-id: i-456")
                } else if path.contains("redirect") {
                    ("302 Found", "Location: http://evil.example/", "")
                } else if path.contains("cors") {
                    ("200 OK", "Access-Control-Allow-Origin: http://evil.com\r\nAccess-Control-Allow-Credentials: true", "ok")
                } else if path.contains("ssti") {
                    ("200 OK", "", "result: 49")
                } else if path.contains("secret") {
                    ("200 OK", "", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE")
                } else if path.contains("jwt") {
                    (
                        "200 OK",
                        "",
                        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.AAAA",
                    )
                } else if path.contains("graphql") {
                    (
                        "200 OK",
                        "",
                        "{\"data\":{\"__schema\":{\"types\":[{\"name\":\"User\"}]}}}",
                    )
                } else if path.contains("env") {
                    (
                        "200 OK",
                        "",
                        "DB_PASSWORD=hunter2\nAPI_KEY=supersecretvalue123",
                    )
                } else if path.contains("github") {
                    ("200 OK", "", "ghp_abcdefghijklmnopqrstuvwxyz0123456789")
                } else if path.contains("form") {
                    ("200 OK", "", "<form action=\"/login\" method=\"post\"><input name=\"email\"><input type=\"password\"><input name=\"csrf_token\" value=\"tok123\"></form>")
                } else if path.contains("takeover") {
                    ("200 OK", "", "Sorry, this shop is currently unavailable")
                } else if path.contains("saml") {
                    (
                        "200 OK",
                        "",
                        "<SAMLResponse><!-- comment --><NameID>x</NameID></SAMLResponse>",
                    )
                } else if path.contains("robots") {
                    ("200 OK", "", "User-agent: *\nDisallow: /admin\n")
                } else {
                    (
                        "200 OK",
                        "Server: nginx/1.25.3\r\nX-Powered-By: PHP/8.2",
                        "<html><head><title>ok</title></head><body>hello</body></html>",
                    )
                };
                let reason = if status.starts_with("200") {
                    "HTTP/1.1 200 OK"
                } else if status.starts_with("302") {
                    "HTTP/1.1 302 Found"
                } else {
                    "HTTP/1.1 500 Internal Server Error"
                };
                let mut resp = format!("{reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                if !headers.is_empty() {
                    resp.push_str(headers);
                    resp.push_str("\r\n");
                }
                resp.push_str("\r\n");
                resp.push_str(body);
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    MockServer { addr, hits }
}

fn open_scope() -> ScopePolicy {
    ScopePolicy::from_config(&ScopeConfig {
        enabled: true,
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        allowed_ports: vec![],
        allow_private_networks: true,
        ..Default::default()
    })
    .unwrap()
}

fn client(scope: ScopePolicy) -> HttpClient {
    let cfg = HttpConfig {
        requests_per_second: 0.0,
        max_retries: 1,
        timeout: std::time::Duration::from_secs(3),
        verify_ssl: false,
        ..Default::default()
    };
    HttpClient::new(cfg, Some(scope)).unwrap()
}

#[tokio::test]
async fn builtin_checks_sql_xss_ssrf_cors_ssti_jwt_csrf_redirect() {
    let srv = start_mock().await;
    let base = format!("http://{}", srv.addr);
    let http = client(open_scope());
    let ctx = |u: &str| ScanContext {
        url: u.to_string(),
        ..Default::default()
    };

    let sql = builtin::check_sql_injection(
        &http,
        &format!("{base}/q?sql=1"),
        &ctx(&format!("{base}/q?sql=1")),
        &[],
    )
    .await;
    assert!(!sql.is_empty(), "SQLi check should detect mocked error");
    let xss_url = format!("{base}/q?xss=1");
    let xss = builtin::check_xss(&http, &xss_url, &ctx(&xss_url), &[]).await;
    let _ = &srv.hits;
    assert!(!xss.is_empty(), "XSS check should detect reflection");
    let ssrf = builtin::check_ssrf(
        &http,
        &format!("{base}/q?url=1"),
        &ctx(&format!("{base}/q?url=1")),
        &[],
    )
    .await;
    assert!(!ssrf.is_empty(), "SSRF should detect metadata indicators");
    let cors = builtin::check_cors(&http, &format!("{base}/cors")).await;
    assert!(!cors.is_empty(), "CORS misconfig should be detected");
    let ssti = builtin::check_ssti(
        &http,
        &format!("{base}/q?ssti=1"),
        &ctx(&format!("{base}/q?ssti=1")),
        &[],
    )
    .await;
    assert!(!ssti.is_empty(), "SSTI should detect 49 evaluation");
    let jwt = builtin::check_jwt_vulnerabilities(&http, &format!("{base}/jwt")).await;
    assert!(
        jwt.iter().any(|v| v.kind.contains("JWT")),
        "JWT alg=none expected"
    );
    let csrf = builtin::check_csrf(
        &http,
        &format!("{base}/form"),
        &ctx(&format!("{base}/form")),
    )
    .await;
    assert!(csrf.is_empty(), "form has csrf token, should not flag");
    let redirect = builtin::check_open_redirect(
        &http,
        &format!("{base}/redirect?url=1"),
        &ctx(&format!("{base}/redirect?url=1")),
        &[],
    )
    .await;
    let _ = redirect;
    let headers = builtin::check_security_headers(&http, &format!("{base}/")).await;
    assert!(
        !headers.is_empty(),
        "Security headers should be reported missing on minimal server"
    );
}

#[tokio::test]
async fn feature_and_classic_modules_run_against_mock() {
    let srv = start_mock().await;
    let base = format!("http://{}", srv.addr);
    let http = client(open_scope());
    let ctx = |u: &str| ScanContext {
        url: u.to_string(),
        ..Default::default()
    };

    let cors_csp = feature::web::check_cors_csp(&http, &format!("{base}/cors")).await;
    assert!(!cors_csp.is_empty());
    let jwt = feature::web::check_jwt_deep(&http, &format!("{base}/jwt"), &[]).await;
    assert!(!jwt.is_empty());
    let gql = feature::web::check_graphql_deep(&http, &format!("{base}/graphql")).await;
    assert!(!gql.is_empty());
    let waf = feature::web::check_waf_fingerprint(&http, &format!("{base}/")).await;
    assert!(waf.is_empty(), "mock nginx is not a WAF; empty is fine");
    let api = classic::web::check_api_security(
        &http,
        &format!("{base}/api/v1/users"),
        &ctx(&format!("{base}/api/v1/users")),
    )
    .await;
    let _ = api;
    let auth = classic::web::check_authentication(
        &http,
        &format!("{base}/form"),
        &ctx(&format!("{base}/form")),
    )
    .await;
    let _ = auth;
    let mass = classic::web::check_mass_assignment(
        &http,
        &format!("{base}/api/users"),
        &ctx(&format!("{base}/api/users")),
    )
    .await;
    let _ = mass;
    let ssrf_cloud = feature::web::check_ssrf_cloud(
        &http,
        &format!("{base}/q?url=1"),
        &ctx(&format!("{base}/q?url=1")),
    )
    .await;
    assert!(!ssrf_cloud.is_empty());
    let php = feature::web::check_php_webshell(&http, &format!("{base}/")).await;
    let _ = php;
    let dirb = classic::infra::check_directory_bruteforce(
        &http,
        &base,
        Some(&["/env".to_string(), "/secret".to_string()]),
    )
    .await;
    assert!(dirb.len() >= 2);
    let takeover = classic::infra::check_subdomain_takeover(&http, &format!("{base}/")).await;
    let _ = takeover;
    let cache = classic::infra::check_cache_poisoning(&http, &format!("{base}/")).await;
    let _ = cache;
}

#[tokio::test]
async fn templates_plugins_secrets_recon_compliance_formats_dedupe() {
    let srv = start_mock().await;
    let base = format!("http://{}", srv.addr);
    let http = client(open_scope());

    // Secrets scanner
    let cfg = secrets::SecretsConfig {
        enabled: true,
        min_entropy: 4.0,
        check_entropy: true,
        ..Default::default()
    };
    let found = secrets::scan_content(
        &format!("{base}/env"),
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
        "response_body",
        &cfg,
    );
    assert!(!found.is_empty());
    let gh = secrets::scan_content(
        &format!("{base}/github"),
        "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "response_body",
        &cfg,
    );
    assert!(!gh.is_empty());

    // Templates
    let tpl_yaml = r#"
id: test-template
info:
  name: Test Template Finding
  severity: high
  description: test
  tags: [test]
  references: ["https://example.com"]
http:
  - method: GET
    path:
      - "{{BaseURL}}/env"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        part: body
        regex:
          - "API_KEY="
"#;
    let tpl = templates::parse_template(tpl_yaml, "inline").unwrap();
    let tf = templates::run_template(&http, &tpl, &base).await;
    assert!(!tf.is_empty());
    assert_eq!(tf[0].sev().as_str(), "high");
    assert!(templates::eval_dsl(
        "status_code == 200 && contains(body, \"API_KEY\")",
        200,
        "x API_KEY=1"
    ));
    assert!(!templates::eval_dsl("status_code == 404", 200, ""));

    // Plugins
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "text/html".into());
    let plugins = vec![plugins::DeclarativePlugin {
        config: plugins::PluginConfig {
            id: "hdr".into(),
            name: "HeaderPlugin".into(),
            enabled: true,
            checks: vec![plugins::HeaderCheck {
                name: "Missing X-Test".into(),
                kind: "missing-header".into(),
                header: Some("X-Test".into()),
                value: None,
                matcher: None,
                severity: "low".into(),
            }],
            ..Default::default()
        },
    }];
    let pf = plugins::run_plugins(&plugins, &base, 200, &headers, "body");
    assert_eq!(pf.len(), 1);

    // Recon
    let recon = deep_eye_engine::recon::run_recon(
        &http,
        &base,
        &deep_eye_engine::recon::ReconConfig {
            enabled_modules: vec!["technology_detection".into()],
            base_url: base.clone(),
        },
    )
    .await;
    assert!(recon
        .technologies
        .iter()
        .any(|t| t == "Nginx" || t == "PHP"));

    // Compliance
    let mut vulns = vec![
        Vuln::new("SQL Injection", "critical", "http://x", "e", "r"),
        Vuln::new("Unknown Thing", "info", "http://x", "e", "r"),
    ];
    let report = compliance::enrich_vulnerabilities(&mut vulns, &[]);
    assert!(report.matched >= 1);
    assert!(vulns[0].compliance.is_some());

    // Formats
    let results = json!({"target": base, "vulnerabilities": [vulns[0]]});
    assert!(formats::build_html(&results, &Default::default()).contains("SQL Injection"));
    assert!(formats::build_sarif(&results).contains("sarif"));
    assert!(formats::build_junit_xml(&results).contains("SQL Injection"));
    assert!(formats::build_csv(&results).contains("SQL Injection"));
    assert!(formats::build_xlsx_xml(&results).contains("Worksheet"));
    assert!(formats::build_pdf_minimal(&results, &Default::default()).starts_with(b"%PDF-1.4"));

    // Dedupe + retest
    let v1 = Vuln::new("XSS", "low", "http://a/x", "same evidence", "r");
    let v2 = Vuln::new("XSS", "high", "http://a/x", "same evidence", "r");
    let deduped = diff::dedupe_findings(vec![v1, v2], true);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].severity, "high");
    let baseline = json!({"vulnerabilities": [{"type": "XSS", "url": "http://a/x", "parameter": "", "severity": "low"}]});
    let filtered = diff::filter_retest_new(
        vec![
            Vuln::new("XSS", "low", "http://a/x", "e", "r"),
            Vuln::new("SQLi", "high", "http://a/y", "e", "r"),
        ],
        &baseline,
    );
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].kind, "SQLi");
}

#[test]
fn crawl_and_nl_scope_and_ai_helpers() {
    let cfg = crawl::CrawlConfig::default();
    assert!(!crawl::should_include_url(
        "https://example.com/a.jpg",
        &cfg,
        None
    ));
    assert!(crawl::should_include_url(
        "https://example.com/a.php",
        &cfg,
        None
    ));
    let links = crawl::extract_links(
        "https://example.com/",
        "<a href=\"/a\">x</a><a href='https://other.example/b'>y</a><script src='x.js'></script>",
    );
    assert!(links.iter().any(|l| l == "https://example.com/a"));
    let mut scope = ScopeConfig::default();
    deep_eye_engine::scope_nl::apply_nl_scope(
        &mut scope,
        "only /api/* no /logout host target.com ports 443",
    );
    assert!(scope.enabled);
    assert!(scope.allowed_hosts.contains(&"target.com".to_string()));
    assert!(scope.allowed_ports.contains(&443));
    let obf = deep_eye_engine::ai::obfuscate_payload("<script>", "url_encoding");
    assert!(obf.contains("%3C"));
    let mut v = Vuln::new("SQL Injection", "high", "http://x", "e", "r");
    deep_eye_engine::compliance::enrich_cvss_cwe(std::slice::from_mut(&mut v));
    assert!(v.cvss_score.is_some());
    assert_eq!(v.cwe_id.as_deref(), Some("CWE-89"));
    let plan = deep_eye_engine::ai::plan_without_ai(
        &["jwt_deep".into(), "xss".into()],
        50,
        5,
        600,
        &["jwt".into()],
    );
    assert_eq!(plan.order.first().map(|s| s.as_str()), Some("jwt_deep"));
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[test]
fn notifications_and_misc_parity() {
    let cfg = deep_eye_engine::notify::NotificationsConfig {
        enabled: true,
        notify_on_critical: true,
        slack_webhook: Some("https://hooks.slack.com/services/T/B/X".into()),
        discord_webhook: Some("https://discord.com/api/webhooks/1/secret".into()),
        ..Default::default()
    };
    let vulns = vec![Vuln::new(
        "SQL Injection",
        "critical",
        "http://x",
        "api_key=abcdef123456",
        "r",
    )];
    let n = deep_eye_engine::notify::ScanNotification::from_findings("http://x", &vulns);
    let reqs = deep_eye_engine::notify::build_webhook_requests(&cfg, &n);
    assert_eq!(reqs.len(), 2);
    let alerts = deep_eye_engine::notify::build_critical_alerts(&cfg, "http://x", &vulns[0]);
    assert_eq!(alerts.len(), 2);
    assert!(alerts[0].1.to_string().contains("REDACTED"));
    let sanitized = deep_eye_engine::notify::sanitize_evidence(
        "Authorization: Bearer abcdef1234567890 token=abcd1234",
        500,
    );
    assert!(!sanitized.contains("abcdef1234567890"));
    assert!(sanitized.contains("REDACTED"));
    let smtp = deep_eye_engine::notify::build_smtp_plan(&cfg, &n);
    assert!(smtp.contains_key("subject"));
}

#[tokio::test]
async fn engine_scan_wires_oast_subdomains_mobile_anomaly_and_notifications() {
    use deep_eye_engine::engine::{EngineConfigView, ScanEngine, ScanOptions};
    let srv = start_mock().await;
    let base = format!("http://{}", srv.addr);
    let http = client(open_scope());
    let mut engine = ScanEngine::new(format!("{base}/"), http);
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    engine.config = EngineConfigView {
        enabled_checks: vec!["security_misconfiguration".into(), "secret_scanning".into()],
        oast_enabled: true,
        oast_host: "127.0.0.1".into(),
        oast_port: port,
        mobile_enabled: true,
        mobile_platform: "android".into(),
        mobile_package: "com.example.app".into(),
        mobile_artifact: String::new(),
        notifications: deep_eye_engine::notify::NotificationsConfig::default(),
        ..Default::default()
    };
    // mobile artifact via temp file
    let dir = tempfile::tempdir().unwrap();
    let artifact = dir.path().join("AndroidManifest.xml");
    std::fs::write(&artifact, "<manifest android:debuggable=\"true\" android:allowBackup=\"true\"><activity android:exported=\"true\"/></manifest>").unwrap();
    engine.config.mobile_artifact = artifact.to_string_lossy().to_string();
    let results = engine
        .scan(ScanOptions {
            quick_scan: true,
            scan_subdomains: true,
            ..Default::default()
        })
        .await;
    assert!(
        !results.vulnerabilities.is_empty(),
        "expected findings from mock"
    );
    assert!(
        results
            .vulnerabilities
            .iter()
            .any(|v| v.kind.contains("Deb")
                || v.kind.contains("Backup")
                || v.kind.contains("Exported")),
        "mobile findings expected: {:?}",
        results
            .vulnerabilities
            .iter()
            .map(|v| &v.kind)
            .collect::<Vec<_>>()
    );
    assert!(results.severity_summary.get("info").is_some());
    // OAST server should accept a callback and be drained after final scan (stop is drop-safe).
    let cb = reqwest::Client::new();
    let _ = cb
        .get(format!("http://127.0.0.1:{port}/callback"))
        .send()
        .await;
}

#[tokio::test]
async fn extra_engine_modules_parity() {
    let srv = start_mock().await;
    let base = format!("http://{}", srv.addr);
    let http = client(open_scope());
    let takeover =
        classic::infra::check_subdomain_takeover(&http, &format!("{base}/takeover")).await;
    assert!(!takeover.is_empty(), "takeover fingerprint expected");
    let saml = classic::infra::check_saml_attacks(&http, &format!("{base}/saml")).await;
    assert!(!saml.is_empty(), "saml comment heuristic expected");
    // port scanner against a local listener port (authorized local fixture)
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut s, _)) = listener.accept() {
                use std::io::Write;
                let _ = s.write_all(b"SSH-2.0-test\r\n");
            }
        }
    });
    let cfg = classic::infra::PortScanConfig {
        ports: vec![port],
        timeout: std::time::Duration::from_secs(1),
        threads: 1,
    };
    let ports = classic::infra::check_port_scanner("127.0.0.1", &cfg).await;
    assert_eq!(
        ports.len(),
        1,
        "local listener on port {port} should be detected"
    );
    assert!(ports[0].url.contains(&port.to_string()));
    let cache = classic::infra::check_cache_poisoning(&http, &format!("{base}/")).await;
    let _ = cache;
}
