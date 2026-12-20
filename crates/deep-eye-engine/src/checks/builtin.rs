//! Built-in `_check_*` parity checks.

use crate::findings::Vuln;
use crate::http::{HttpClient, HttpResponse};
use regex::Regex;
use std::collections::BTreeMap;
use url::Url;

#[derive(Debug, Clone, Default)]
pub struct ScanContext {
    pub url: String,
    pub response: Option<HttpResponse>,
    pub forms: Vec<String>,
    pub cookies: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub html_content: String,
}

pub fn is_api_endpoint(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    [
        "/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/graphql", ".json", "/ws/",
    ]
    .iter()
    .any(|i| lower.contains(i))
}

pub fn is_upload_endpoint(url: &str, ctx: &ScanContext) -> bool {
    let lower = url.to_ascii_lowercase();
    if ["upload", "file", "attachment", "media", "image", "document"]
        .iter()
        .any(|i| lower.contains(i))
    {
        return true;
    }
    ctx.forms.iter().any(|f| {
        f.to_ascii_lowercase().contains("type=\"file\"")
            || f.to_ascii_lowercase().contains("input type=file")
    })
}

/// Collect injection targets from query params + form inputs + path segments (basic surface parity).
pub fn injection_targets(url: &str, ctx: &ScanContext) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Ok(parsed) = Url::parse(url) {
        for (k, _) in parsed.query_pairs() {
            let k = k.to_string();
            if seen.insert(("query".to_string(), k.clone())) {
                out.push(("query".to_string(), k));
            }
        }
    }
    for p in extract_form_param_names(&ctx.forms) {
        if seen.insert(("form".to_string(), p.clone())) {
            out.push(("form".to_string(), p));
        }
    }
    for k in ctx.cookies.keys() {
        if seen.insert(("cookie".to_string(), k.clone())) {
            out.push(("cookie".to_string(), k.clone()));
        }
    }
    out
}

pub fn extract_form_param_names(forms: &[String]) -> Vec<String> {
    let re = Regex::new(r#"(?i)<input[^>]+name=["']([^"']+)["']"#).unwrap();
    let mut out = Vec::new();
    for f in forms {
        for c in re.captures_iter(f) {
            out.push(c[1].to_string());
        }
    }
    out
}

pub fn inject_url(url: &str, param: &str, payload: &str) -> Option<String> {
    let mut parsed = Url::parse(url).ok()?;
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            if k == param {
                (k.to_string(), payload.to_string())
            } else {
                (k.to_string(), v.to_string())
            }
        })
        .collect();
    if !pairs.iter().any(|(k, _)| k == param) {
        pairs.push((param.to_string(), payload.to_string()));
    }
    {
        let mut serializer = parsed.query_pairs_mut();
        serializer.clear();
        for (k, v) in pairs {
            serializer.append_pair(&k, &v);
        }
    }
    Some(parsed.to_string())
}

async fn fetch_candidate(
    http: &HttpClient,
    url: &str,
    surface: &str,
    param: &str,
    payload: &str,
    ctx: &ScanContext,
) -> Option<HttpResponse> {
    if surface == "query" || surface.is_empty() {
        let target = inject_url(url, param, payload)?;
        http.get(&target, None).await.ok()
    } else if surface == "form" {
        // POST form body to URL
        let body = format!("{param}={}", urlencoding(payload));
        http.post(
            url,
            Some(body),
            Some("application/x-www-form-urlencoded"),
            None,
        )
        .await
        .ok()
    } else if surface == "cookie" {
        let mut h = BTreeMap::new();
        h.insert("Cookie".to_string(), format!("{param}={payload}"));
        http.get(url, Some(h)).await.ok()
    } else {
        let _ = ctx;
        http.get(&inject_url(url, param, payload)?, None).await.ok()
    }
}

fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn default_payloads(kind: &str) -> Vec<String> {
    let v: &[&str] = match kind {
        "sql_injection" => &["' OR '1'='1", "'", "\"", "1' AND '1'='1", "1 AND 1=1"],
        "xss" => &[
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg/onload=alert(1)>",
            "\"><script>alert(1)</script>",
            "'\"><img src=x onerror=alert(1)>",
        ],
        "command_injection" => &[";id", "|id", "&id", "`id`", "$(id)", ";sleep 5"],
        "ssrf" => &[
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost/",
            "file:///etc/passwd",
            "http://[::1]/",
        ],
        "path_traversal" | "lfi" => &[
            "../../../etc/passwd",
            "..\\..\\..\\windows\\win.ini",
            "....//....//etc/passwd",
            "..%2F..%2F..%2Fetc%2Fpasswd",
            "/etc/passwd",
        ],
        "ssti" | "ssti_engines" => &["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{7*'7'}}"],
        "ldap_injection" => &[
            "*",
            "*)(&",
            "*)(uid=*",
            "admin)(&(password=*",
            "*)(objectClass=*",
        ],
        "crlf_injection" => &[
            "%0d%0aSet-Cookie:test=crlf",
            "%0aSet-Cookie:test=crlf",
            "%0d%0aLocation:http://evil.example",
        ],
        "open_redirect" => &[
            "https://evil.example/",
            "//evil.example/",
            "///evil.example/",
            "/\\evil.example/",
        ],
        "rfi" => &[
            "http://127.0.0.1/rfi-probe-deepeye.txt",
            "https://127.0.0.1/rfi-probe-deepeye.php",
        ],
        "nosql_injection" => &[
            "{\"$gt\":\"\"}",
            "{\"$ne\":null}",
            "{\"$regex\":\".*\"}",
            "[$ne]=1",
        ],
        _ => &["'\"<>", "{{7*7}}"],
    };
    v.iter().map(|s| s.to_string()).collect()
}

fn error_patterns(kind: &str) -> &'static [&'static str] {
    match kind {
        "sql_injection" => &[
            "SQL syntax",
            "Warning: mysql_",
            "MySQLSyntaxErrorException",
            "valid MySQL result",
            "ODBC SQL Server Driver",
            "SQLServer JDBC Driver",
            "Oracle error",
            "PostgreSQL.*ERROR",
            "Warning: pg_",
            "valid PostgreSQL result",
            "Npgsql.",
            "PG::SyntaxError:",
            "SQLite/JDBCDriver",
            "SQLite.Exception",
            "System.Data.SQLite.SQLiteException",
        ],
        _ => &[],
    }
}

fn body_contains_any(body: &str, needles: &[&str], regex: bool) -> Option<String> {
    for n in needles {
        if regex {
            if let Ok(re) = Regex::new(n) {
                if re.is_match(body) {
                    return Some((*n).to_string());
                }
            }
        } else if body.contains(n) {
            return Some((*n).to_string());
        }
    }
    None
}

pub async fn check_sql_injection(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads = if payloads.is_empty() {
        default_payloads("sql_injection")
    } else {
        payloads.to_vec()
    };
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(5) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            if let Some(pat) = body_contains_any(&resp.body, error_patterns("sql_injection"), true)
            {
                let mut v = Vuln::new(
                    "SQL Injection",
                    "critical",
                    url,
                    format!("SQL error pattern detected: {pat}"),
                    "Use parameterized queries or prepared statements",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description =
                    "SQL injection vulnerability allows attackers to manipulate database queries"
                        .into();
                v.extra.insert("surface".into(), serde_json::json!(surface));
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_xss(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads = if payloads.is_empty() {
        default_payloads("xss")
    } else {
        payloads.to_vec()
    };
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(5) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            let marker: String = payload
                .chars()
                .take(if payload.len() > 10 {
                    40
                } else {
                    payload.len()
                })
                .collect();
            if !marker.is_empty() && resp.body.contains(&marker) {
                let mut v = Vuln::new(
                    "Cross-Site Scripting (XSS)",
                    "high",
                    url,
                    format!("Payload reflected in response ({surface})"),
                    "Encode output contextually; use CSP",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description = "Reflected XSS allows script injection into responses".into();
                v.extra.insert("surface".into(), serde_json::json!(surface));
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_command_injection(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads = if payloads.is_empty() {
        default_payloads("command_injection")
    } else {
        payloads.to_vec()
    };
    let indicators = [
        "root:x:0:0",
        "nobody:x:65534",
        "[boot loader]",
        "www-data",
        "uid=",
        "gid=",
    ];
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(3) {
            let start = std::time::Instant::now();
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            let elapsed = start.elapsed().as_secs_f64();
            if payload.to_ascii_lowercase().contains("sleep") && elapsed > 4.5 {
                let mut v = Vuln::new(
                    "Command Injection",
                    "critical",
                    url,
                    format!("Response delayed by {elapsed:.2} seconds"),
                    "Avoid executing system commands with user input",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description = "Command injection allows arbitrary command execution".into();
                v.extra.insert("surface".into(), serde_json::json!(surface));
                out.push(v);
                continue;
            }
            if let Some(ind) = body_contains_any(&resp.body, &indicators, false) {
                let mut v = Vuln::new(
                    "Command Injection",
                    "critical",
                    url,
                    format!("Command output indicator found: {ind}"),
                    "Avoid executing system commands with user input",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description = "Command injection allows arbitrary command execution".into();
                v.extra.insert("surface".into(), serde_json::json!(surface));
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_ssrf(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let mut all = if payloads.is_empty() {
        Vec::new()
    } else {
        payloads.to_vec()
    };
    for p in [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        "http://127.0.0.1/",
        "http://localhost/",
        "http://[::1]/",
        "file:///etc/passwd",
    ] {
        all.push(p.to_string());
    }
    all.sort();
    all.dedup();
    all.truncate(12);
    let indicators = [
        "ami-id",
        "instance-id",
        "local-hostname",
        "public-hostname",
        "computeMetadata",
        "project/project-id",
        "vmId",
        "subscriptionId",
        "droplet_id",
        "zone-id",
        "region-id",
        "OpenSSH",
        "SSH-2.0",
        "mysql_native_password",
        "MariaDB",
        "root:x:0:0",
    ];
    for (surface, param) in injection_targets(url, ctx) {
        for payload in &all {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            if let Some(ind) = body_contains_any(&resp.body, &indicators, false) {
                let mut v = Vuln::new("Server-Side Request Forgery (SSRF)", "critical", url, format!("SSRF indicator \"{ind}\" found in response"), "Validate and whitelist allowed URLs/domains. Block requests to internal IPs and cloud metadata endpoints.");
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description = "Server-side request forgery allows accessing internal resources and cloud metadata".into();
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_path_traversal(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    check_file_read(
        http,
        url,
        ctx,
        payloads,
        "Path Traversal",
        &[
            "../../../etc/passwd",
            "..\\..\\..\\windows\\win.ini",
            "....//....//etc/passwd",
        ],
        &[
            "root:x:0:0",
            "[fonts]",
            "[extensions]",
            "www-data",
            "WINDIR=",
        ],
        "path traversal allows accessing files outside web root",
    )
    .await
}
pub async fn check_lfi(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    check_file_read(
        http,
        url,
        ctx,
        payloads,
        "Local File Inclusion (LFI)",
        &[
            "../../../etc/passwd",
            "..\\..\\..\\windows\\win.ini",
            "....//....//....//etc/passwd",
            "..%2F..%2F..%2Fetc%2Fpasswd",
            "php://filter/convert.base64-encode/resource=index.php",
            "/etc/passwd",
        ],
        &[
            "root:x:0:0",
            "[boot loader]",
            "www-data",
            "[extensions]",
            "for 16-bit app support",
            "WINDIR=",
        ],
        "LFI allows reading local files on the server",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn check_file_read(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
    kind: &str,
    defaults: &[&str],
    indicators: &[&str],
    desc: &str,
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        defaults.iter().map(|s| s.to_string()).collect()
    } else {
        payloads.to_vec()
    };
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(5) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            if let Some(ind) = body_contains_any(&resp.body, indicators, false) {
                let mut v = Vuln::new(
                    kind,
                    "high",
                    url,
                    format!("File content indicator found: {ind}"),
                    "Validate and sanitize file paths, use whitelisting",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description = desc.into();
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_rfi(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
    oast: &str,
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        if !oast.is_empty() {
            let base = oast.trim_end_matches('/');
            vec![format!("{base}/rfi.txt"), format!("{base}/rfi.php")]
        } else {
            vec![
                "http://127.0.0.1/rfi-probe-deepeye.txt".into(),
                "https://127.0.0.1/rfi-probe-deepeye.php".into(),
            ]
        }
    } else {
        payloads.to_vec()
    };
    let markers = [
        "rfi-probe-deepeye",
        "deepeye_rfi",
        "failed to open stream",
        "include(",
        "require(",
        "allow_url_include",
    ];
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(3) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            let lower = resp.body.to_ascii_lowercase();
            if markers.iter().any(|m| lower.contains(m)) {
                let mut v = Vuln::new(
                    "Remote File Inclusion (RFI)",
                    "critical",
                    url,
                    "Remote file content or include error in response",
                    "Disable allow_url_include, validate and sanitize file paths, use whitelist",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description =
                    "RFI allows including remote files, potentially leading to RCE".into();
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_ssti(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        default_payloads("ssti")
    } else {
        payloads.to_vec()
    };
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(5) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            let evaluated = (resp.body.contains("49") && payload.contains("7*7"))
                || (resp.body.contains("7777777") && payload.replace('"', "'").contains("7*'7'"));
            if evaluated {
                let mut v = Vuln::new("Server-Side Template Injection (SSTI)", "critical", url, "Template expression evaluated in response", "Use sandboxed templates, validate user input, avoid user-controlled template content");
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                v.description = "SSTI allows arbitrary code execution on the server".into();
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_ldap_injection(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        default_payloads("ldap_injection")
    } else {
        payloads.to_vec()
    };
    let errors = [
        "javax.naming.NameNotFoundException",
        "LDAPException",
        "com.sun.jndi.ldap",
        "Search: Bad search filter",
        "Protocol error occurred",
        "Size limit exceeded",
        "invalid dn",
        "bad search filter",
    ];
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(5) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            let lower = resp.body.to_ascii_lowercase();
            if let Some(e) = errors
                .iter()
                .find(|e| lower.contains(&e.to_ascii_lowercase()))
            {
                let mut v = Vuln::new(
                    "LDAP Injection",
                    "high",
                    url,
                    format!("LDAP error detected: {e}"),
                    "Use parameterized LDAP queries, validate and sanitize input",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_crlf_injection(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        default_payloads("crlf_injection")
    } else {
        payloads.to_vec()
    };
    for (surface, param) in injection_targets(url, ctx) {
        for payload in payloads.iter().take(5) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            let hdrs = resp
                .headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join("\n")
                .to_ascii_lowercase();
            if hdrs.contains("test=crlf") || (hdrs.contains("set-cookie") && hdrs.contains("crlf"))
            {
                let mut v = Vuln::new(
                    "CRLF Injection",
                    "medium",
                    url,
                    "Injected header found in response",
                    "Validate and sanitize user input, remove newline characters",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_open_redirect(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
    payloads: &[String],
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        default_payloads("open_redirect")
    } else {
        payloads.to_vec()
    };
    let keys = [
        "url",
        "redirect",
        "next",
        "return",
        "returnurl",
        "redirect_uri",
        "goto",
        "dest",
        "continue",
    ];
    let markers = ["evil.example", "evil.com", "//evil"];
    for (surface, param) in injection_targets(url, ctx) {
        if !keys.iter().any(|k| param.to_ascii_lowercase().contains(k)) {
            continue;
        }
        for payload in payloads.iter().take(5) {
            let Some(resp) = fetch_candidate(http, url, &surface, &param, payload, ctx).await
            else {
                continue;
            };
            let location = resp.header("location").unwrap_or("");
            let body = &resp.body;
            let hit = markers
                .iter()
                .any(|m| location.contains(m) || body.contains(m));
            if ([301u16, 302, 303, 307, 308].contains(&resp.status) && hit)
                || (body.to_ascii_lowercase().contains("window.location") && hit)
            {
                let mut v = Vuln::new(
                    "Open Redirect",
                    "medium",
                    url,
                    format!(
                        "status={} Location={}",
                        resp.status,
                        location.chars().take(120).collect::<String>()
                    ),
                    "Validate redirect URLs against whitelist",
                );
                v.parameter = Some(param.clone());
                v.payload = Some(payload.clone());
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_csrf(http: &HttpClient, url: &str, _ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    if let Ok(resp) = http.get(url, None).await {
        let lower = resp.body.to_ascii_lowercase();
        if lower.contains("<form")
            && !["csrf", "token", "_token", "authenticity_token"]
                .iter()
                .any(|t| lower.contains(t))
        {
            out.push(Vuln::new(
                "Cross-Site Request Forgery (CSRF)",
                "medium",
                url,
                "Form found without CSRF token",
                "Implement CSRF tokens for all state-changing operations",
            ));
        }
    }
    out
}

pub async fn check_cors(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let mut h = BTreeMap::new();
    h.insert("Origin".to_string(), "http://evil.com".to_string());
    if let Ok(resp) = http.get(url, Some(h)).await {
        if let Some(acao) = resp.header("access-control-allow-origin") {
            if acao == "http://evil.com" || acao == "*" {
                out.push(Vuln::new(
                    "CORS Misconfiguration",
                    "medium",
                    url,
                    format!("Access-Control-Allow-Origin: {acao}"),
                    "Restrict CORS to trusted origins only",
                ));
            }
        }
    }
    out
}

pub async fn check_security_headers(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if let Ok(resp) = http.get(url, None).await {
        let required = [
            (
                "x-frame-options",
                "Clickjacking protection missing",
                "X-Frame-Options",
            ),
            (
                "x-content-type-options",
                "MIME sniffing protection missing",
                "X-Content-Type-Options",
            ),
            (
                "strict-transport-security",
                "HSTS not enforced",
                "Strict-Transport-Security",
            ),
            (
                "content-security-policy",
                "CSP not implemented",
                "Content-Security-Policy",
            ),
            (
                "x-xss-protection",
                "XSS protection header missing",
                "X-XSS-Protection",
            ),
        ];
        for (key, desc, header) in required {
            if !resp.headers.contains_key(key) {
                let mut v = Vuln::new(
                    "Security Misconfiguration",
                    "low",
                    url,
                    format!("Missing header: {header}"),
                    format!("Add {header} header to all responses"),
                );
                v.description = desc.into();
                out.push(v);
            }
        }
    }
    out
}

pub async fn check_host_header_injection(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for evil in ["evil.com", "attacker.com", "test.evil.com"] {
        let mut h = BTreeMap::new();
        h.insert("Host".into(), evil.to_string());
        if let Ok(resp) = http.get(url, Some(h)).await {
            if resp.body.contains(evil) {
                let mut v = Vuln::new(
                    "Host Header Injection",
                    "medium",
                    url,
                    format!("Injected host \"{evil}\" reflected in response"),
                    "Validate Host header against whitelist, use absolute URLs",
                );
                v.payload = Some(evil.into());
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_xxe(http: &HttpClient, url: &str, payloads: &[String]) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        vec![
            "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>".into(),
            "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>".into(),
        ]
    } else {
        payloads.to_vec()
    };
    for payload in payloads.iter().take(2) {
        if let Ok(resp) = http
            .post(url, Some(payload.clone()), Some("application/xml"), None)
            .await
        {
            if resp.body.contains("root:x:0:0") || resp.body.contains("www-data") {
                let mut v = Vuln::new(
                    "XML External Entity (XXE)",
                    "high",
                    url,
                    "File content disclosed in response",
                    "Disable external entity processing in XML parsers",
                );
                v.payload = Some(payload.clone());
                out.push(v);
            }
        }
    }
    out
}

pub async fn check_xml_injection(http: &HttpClient, url: &str, payloads: &[String]) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payloads: Vec<String> = if payloads.is_empty() {
        vec![
            "<foo>test</foo>".into(),
            "<?xml version=\"1.0\"?><foo>test</foo>".into(),
            "<test><foo>bar</foo></test>".into(),
            "</foo><injected>test</injected><foo>".into(),
        ]
    } else {
        payloads.to_vec()
    };
    for payload in payloads.iter().take(3) {
        if let Ok(resp) = http
            .post(url, Some(payload.clone()), Some("application/xml"), None)
            .await
        {
            if resp.body.contains("injected") || resp.body.contains("test") {
                let mut v = Vuln::new(
                    "XML Injection",
                    "medium",
                    url,
                    "Injected XML content reflected in response",
                    "Validate and sanitize XML input, use XML schema validation",
                );
                v.payload = Some(payload.clone());
                out.push(v);
                break;
            }
        }
    }
    out
}

pub async fn check_insecure_deserialization(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if let Ok(resp) = http.get(url, None).await {
        let patterns = [
            r"rO0[A-Za-z0-9+/=]+",
            r"__reduce__",
            r"O:\d+:",
            r"AC ED 00 05",
        ];
        for pat in patterns {
            if let Ok(re) = Regex::new(pat) {
                if re.is_match(&resp.body) {
                    out.push(Vuln::new("Insecure Deserialization", "critical", url, format!("Serialization pattern detected: {pat}"), "Avoid deserializing untrusted data, use safe serialization formats like JSON"));
                    break;
                }
            }
        }
    }
    out
}

pub async fn check_authentication_bypass(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let baseline = http.get(url, None).await.ok();
    let Some(baseline) = baseline else { return out };
    let techniques: [(&str, &str, &str); 4] = [
        ("X-Original-URL", "/admin", "X-Original-URL header bypass"),
        ("X-Rewrite-URL", "/admin", "X-Rewrite-URL header bypass"),
        ("X-Forwarded-For", "127.0.0.1", "IP whitelist bypass"),
        (
            "X-Custom-IP-Authorization",
            "127.0.0.1",
            "Custom IP header bypass",
        ),
    ];
    for (hname, hval, technique) in techniques {
        let mut h = BTreeMap::new();
        h.insert(hname.to_string(), hval.to_string());
        if let Ok(resp) = http.get(url, Some(h)).await {
            if resp.status == 200 && [401u16, 403].contains(&baseline.status) {
                out.push(Vuln::new(
                    "Authentication Bypass",
                    "critical",
                    url,
                    format!("Bypass successful using {technique}"),
                    "Implement proper authentication checks, validate all headers",
                ));
            }
        }
    }
    out
}

pub async fn check_information_disclosure(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if let Ok(resp) = http.get(url, None).await {
        let patterns: [(&str, &str); 7] = [
            (
                r#"(?i)(password|passwd|pwd)\s*[:=]\s*["']?([^"'\s]+)"#,
                "Password in response",
            ),
            (
                r#"(?i)(api[_-]?key|apikey)\s*[:=]\s*["']?([^"'\s]+)"#,
                "API key in response",
            ),
            (
                r#"(?i)(secret|token)\s*[:=]\s*["']?([^"'\s]+)"#,
                "Secret/token in response",
            ),
            (r"mysql_connect\(", "Database credentials exposed"),
            (r"(?i)connection\s+string", "Connection string exposed"),
            (r"(?i)private\s+key", "Private key exposed"),
            (
                r"-----BEGIN (RSA|DSA|EC) PRIVATE KEY-----",
                "Private key in response",
            ),
        ];
        for (pat, desc) in patterns {
            if Regex::new(pat)
                .map(|re| re.is_match(&resp.body))
                .unwrap_or(false)
            {
                let mut v = Vuln::new(
                    "Information Disclosure",
                    "high",
                    url,
                    desc,
                    "Remove sensitive data from responses, implement proper error handling",
                );
                v.description = "Sensitive information exposed in response".into();
                out.push(v);
            }
        }
        if Regex::new(r"(?i)exception|error|stack\s+trace")
            .map(|re| re.is_match(&resp.body))
            .unwrap_or(false)
        {
            out.push(Vuln::new(
                "Information Disclosure",
                "high",
                url,
                "Stack trace/error details exposed",
                "Remove sensitive data from responses, implement proper error handling",
            ));
        }
    }
    out
}

pub async fn check_sensitive_data_exposure(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if !url.starts_with("https://") {
        out.push(Vuln::new(
            "Sensitive Data Exposure",
            "medium",
            url,
            "Data transmitted over unencrypted connection",
            "Use HTTPS for all sensitive data transmission",
        ));
    }
    if let Ok(resp) = http.get(url, None).await {
        let patterns: [(&str, &str); 4] = [
            (r"\b\d{3}-\d{2}-\d{4}\b", "SSN pattern detected"),
            (r"\b\d{16}\b", "Credit card number pattern detected"),
            (
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                "Email addresses exposed",
            ),
            (r"\b\d{3}[- ]?\d{3}[- ]?\d{4}\b", "Phone numbers exposed"),
        ];
        for (pat, desc) in patterns {
            if let Ok(re) = Regex::new(pat) {
                let n = re.find_iter(&resp.body).count();
                if n > 0 {
                    let mut v = Vuln::new(
                        "Sensitive Data Exposure",
                        "high",
                        url,
                        format!("{desc} - {n} occurrence(s) found"),
                        "Mask or remove sensitive data, implement proper data protection",
                    );
                    v.description = "Sensitive data exposed in response".into();
                    out.push(v);
                }
            }
        }
    }
    out
}

fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for b in clean {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

pub async fn check_jwt_vulnerabilities(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if let Ok(resp) = http.get(url, None).await {
        let jwt_re = Regex::new(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").unwrap();
        let auth = resp.header("authorization").unwrap_or("").to_string();
        let mut blob = auth;
        blob.push(' ');
        if let Some(c) = resp.header("set-cookie") {
            blob.push_str(c);
        }
        blob.push(' ');
        blob.push_str(&resp.body);
        for m in jwt_re.find_iter(&blob).take(2) {
            let token = m.as_str();
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() == 3 {
                if let Some(decoded) = b64url_decode(parts[0]) {
                    if let Ok(header) = serde_json::from_slice::<serde_json::Value>(&decoded) {
                        let alg = header
                            .get("alg")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if alg == "none" {
                            out.push(Vuln::new(
                                "JWT Vulnerability",
                                "critical",
                                url,
                                "JWT uses \"none\" algorithm",
                                "Never accept \"none\" algorithm, use strong signing algorithms",
                            ));
                        } else if ["hs256", "hs384", "hs512"].contains(&alg.as_str()) {
                            out.push(Vuln::new(
                                "JWT Vulnerability",
                                "medium",
                                url,
                                format!("JWT uses symmetric algorithm: {alg}"),
                                "Use asymmetric algorithms (RS256, ES256) for better security",
                            ));
                        }
                    }
                }
            }
        }
    }
    out
}

pub async fn check_broken_authentication(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if let Ok(resp) = http.get(url, None).await {
        if let Some(cookie) = resp.header("set-cookie") {
            let lower = cookie.to_ascii_lowercase();
            if lower.contains("session") || lower.contains("token") {
                if !lower.contains("secure") {
                    out.push(Vuln::new(
                        "Broken Authentication",
                        "high",
                        url,
                        "Session cookie lacks Secure flag",
                        "Set Secure flag on all session cookies",
                    ));
                }
                if !lower.contains("httponly") {
                    out.push(Vuln::new(
                        "Broken Authentication",
                        "medium",
                        url,
                        "Session cookie lacks HttpOnly flag",
                        "Set HttpOnly flag on all session cookies",
                    ));
                }
            }
        }
    }
    out
}
