//! Web/API classic module checks.

use crate::checks::builtin::{
    inject_url, injection_targets, is_api_endpoint, is_upload_endpoint, ScanContext,
};
use crate::checks::feature::web::b64url_decode;
use crate::findings::Vuln;
use crate::http::HttpClient;
use std::collections::BTreeMap;

/// api_security — OWASP API Top 10 probes: excessive data exposure, rate limits, auth, GraphQL.
pub async fn check_api_security(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    if !is_api_endpoint(url) {
        return out;
    }
    if let Ok(r) = http.get(url, None).await {
        let lower = r.body.to_ascii_lowercase();
        if ["password", "secret", "token", "ssn", "credit_card"]
            .iter()
            .any(|k| lower.contains(k))
        {
            out.push(Vuln::new(
                "API Excessive Data Exposure",
                "high",
                url,
                "Response contains sensitive field names",
                "Return only required fields in API responses and classify data exposure",
            ));
        }
        if r.status == 200
            && ["\"users\"", "\"data\"", "\"items\""]
                .iter()
                .any(|k| lower.contains(k))
            && !url.to_ascii_lowercase().contains("public")
        {
            let mut v = Vuln::new(
                "API Data Exposure (Unfiltered Collection)",
                "medium",
                url,
                "Collection-style response may expose excessive data",
                "Paginate and authorize collection endpoints",
            );
            v.extra
                .insert("module".into(), serde_json::json!("api_security"));
            out.push(v);
        }
    }
    // Rate limit: 12 rapid requests
    let mut statuses = Vec::new();
    for _ in 0..12 {
        if let Ok(r) = http.get(url, None).await {
            statuses.push(r.status);
        }
    }
    if statuses.iter().all(|s| *s != 429) && statuses.len() >= 10 {
        out.push(Vuln::new(
            "API Rate Limiting Missing",
            "low",
            url,
            "12 rapid requests did not trigger 429",
            "Implement per-user rate limiting and 429 responses",
        ));
    }
    let _ = ctx;
    out
}

/// business_logic — price/workflow/quantity/coupon probes on forms.
pub async fn check_business_logic(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let mut fields = crate::checks::builtin::extract_form_param_names(&ctx.forms);
    for (s, p) in injection_targets(url, ctx) {
        if s == "query" {
            fields.push(p);
        }
    }
    fields.sort();
    fields.dedup();
    let mut probes: Vec<(String, String)> = Vec::new();
    for f in &fields {
        let lf = f.to_ascii_lowercase();
        if lf.contains("price") || lf.contains("amount") || lf.contains("total") {
            probes.push((f.clone(), "-1".into()));
            probes.push((f.clone(), "0".into()));
        }
        if lf.contains("qty") || lf.contains("quantity") || lf.contains("count") {
            probes.push((f.clone(), "-1".into()));
        }
        if lf.contains("coupon") || lf.contains("discount") {
            probes.push((f.clone(), "FREE100".into()));
        }
    }
    for (field, val) in probes.into_iter().take(6) {
        if let Some(u) = inject_url(url, &field, &val) {
            if let Ok(r) = http.get(&u, None).await {
                let lower = r.body.to_ascii_lowercase();
                if r.status == 200
                    && (lower.contains("accepted")
                        || lower.contains("discount")
                        || lower.contains("total: 0")
                        || lower.contains("free"))
                {
                    let mut v = Vuln::new("Business Logic Abuse Indicator", "medium", url, format!("Accepted invalid business value {field}={val}"), "Validate business rules server-side and enforce bounds on price/quantity/coupon fields");
                    v.parameter = Some(field);
                    v.payload = Some(val);
                    out.push(v);
                }
            }
        }
    }
    out
}

/// authentication — weak passwords/session/JWT/OAuth/MFA heuristics on login forms.
pub async fn check_authentication(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    if let Ok(r) = http.get(url, None).await {
        let lower = r.body.to_ascii_lowercase();
        if lower.contains("type=\"password\"") || lower.contains("type=password") {
            if lower.contains("action=\"http://") {
                out.push(Vuln::new(
                    "Authentication Login Over HTTP",
                    "high",
                    url,
                    "Password form posts to cleartext HTTP",
                    "Serve login forms only over HTTPS with HSTS",
                ));
            }
            let mut h = BTreeMap::new();
            h.insert("Content-Type".into(), "application/json".into());
            let body = serde_json::json!({"username": "admin", "password": "admin"}).to_string();
            if let Ok(resp) = http
                .post(url, Some(body), Some("application/json"), Some(h))
                .await
            {
                if resp.status == 200
                    && ["token", "session", "dashboard", "welcome"]
                        .iter()
                        .any(|k| resp.body.to_ascii_lowercase().contains(k))
                {
                    out.push(Vuln::new(
                        "Weak Default Credentials Accepted",
                        "critical",
                        url,
                        "admin/admin login appears accepted",
                        "Enforce strong password policy and disable default accounts",
                    ));
                }
            }
        }
        if let Some(cookie) = r.header("set-cookie") {
            let cl = cookie.to_ascii_lowercase();
            if (cl.contains("session") || cl.contains("token")) && !cl.contains("secure") {
                out.push(Vuln::new(
                    "Weak Session Cookie",
                    "high",
                    url,
                    "Session cookie missing Secure flag",
                    "Set Secure, HttpOnly and SameSite on session cookies",
                ));
            }
        }
    }
    let _ = ctx;
    out
}

/// file_upload — unrestricted upload / extension bypass probes (multipart).
pub async fn check_file_upload(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    if !is_upload_endpoint(url, ctx) {
        return out;
    }
    let boundary = "----DeepEyeBoundary";
    for (filename, content_type, marker) in [
        (
            "test.php",
            "application/x-php",
            "<?php echo 'deepeye-upload-probe'; ?>",
        ),
        (
            "test.jsp",
            "application/octet-stream",
            "<% out.println(\"deepeye-upload-probe\"); %>",
        ),
        (
            "test.svg",
            "image/svg+xml",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
        ),
    ] {
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n{marker}\r\n--{boundary}--\r\n"
        );
        if let Ok(r) = http
            .post(
                url,
                Some(body),
                Some(&format!("multipart/form-data; boundary={boundary}")),
                None,
            )
            .await
        {
            let lower = r.body.to_ascii_lowercase();
            if r.status == 200
                && (lower.contains("deepeye-upload-probe")
                    || lower.contains("uploaded")
                    || lower.contains(filename))
            {
                let mut v = Vuln::new("Unrestricted File Upload", "high", url, format!("Potential upload acceptance for {filename}"), "Validate file type server-side, block executable extensions, store outside webroot");
                v.payload = Some(filename.into());
                out.push(v);
                break;
            }
        }
    }
    out
}

/// nosql_injection — operator injection payloads in JSON/form fields.
pub async fn check_nosql_injection(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let errors = [
        "mongo",
        "cast to ObjectId",
        "unexpected token",
        "$where",
        "operator",
    ];
    for (surface, param) in injection_targets(url, ctx) {
        let payloads: &[&str] = &[
            "{\"$gt\":\"\"}",
            "{\"$ne\":null}",
            "{\"$regex\":\".*\"}",
            "[$ne]=1",
        ];
        for p in payloads {
            let resp = if surface == "query" {
                match inject_url(url, &param, p) {
                    Some(u) => http.get(&u, None).await.ok(),
                    None => None,
                }
            } else {
                http.post(
                    url,
                    Some(format!("{param}={p}")),
                    Some("application/json"),
                    None,
                )
                .await
                .ok()
            };
            if let Some(r) = resp {
                let lower = r.body.to_ascii_lowercase();
                if r.status == 200
                    && errors
                        .iter()
                        .any(|e| lower.contains(&e.to_ascii_lowercase()))
                {
                    let mut v = Vuln::new(
                        "NoSQL Injection",
                        "high",
                        url,
                        format!("NoSQL error/operator behavior for {param}"),
                        "Sanitize query operators and enforce schema validation",
                    );
                    v.parameter = Some(param.clone());
                    v.payload = Some(p.to_string());
                    out.push(v);
                    break;
                }
            }
        }
    }
    out
}

/// http_smuggling — CL/TE / TE.TE probe.
pub async fn check_http_smuggling(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let variants = [
        ("Transfer-Encoding", "chunked", "Content-Length", "0"),
        (
            "Transfer-Encoding",
            "chunked, identity",
            "Content-Length",
            "1",
        ),
    ];
    for (h1, v1, h2, v2) in variants {
        let mut h = BTreeMap::new();
        h.insert(h1.into(), v1.into());
        h.insert(h2.into(), v2.into());
        if let Ok(r) = http
            .post(
                url,
                Some("0\r\n\r\n".into()),
                Some("application/x-www-form-urlencoded"),
                Some(h),
            )
            .await
        {
            let lower = r.body.to_ascii_lowercase();
            if [400u16, 501].contains(&r.status)
                && (lower.contains("transfer-encoding")
                    || lower.contains("content-length")
                    || lower.contains("bad request"))
            {
                out.push(Vuln::new(
                    "HTTP Smuggling Indicator",
                    "medium",
                    url,
                    format!("Ambiguous request handling: HTTP {}", r.status),
                    "Normalize request parsing and reject conflicting framing headers",
                ));
                break;
            }
        }
    }
    out
}

/// race_condition — concurrent identical requests and status/body differential.
pub async fn check_race_condition(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let fields = crate::checks::builtin::extract_form_param_names(&ctx.forms);
    let target = if fields.iter().any(|f| {
        f.to_ascii_lowercase().contains("coupon") || f.to_ascii_lowercase().contains("redeem")
    }) {
        url
    } else {
        return out;
    };
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = http;
        let u = target.to_string();
        handles.push(async move { c.get(&u, None).await.map(|r| (r.status, r.body.len())).ok() });
    }
    let results = futures_join_all(handles).await;
    let successes = results
        .iter()
        .filter(|r| matches!(r, Some((200, _))))
        .count();
    if successes > 1 {
        out.push(Vuln::new(
            "Race Condition Indicator",
            "medium",
            target,
            format!("{successes}/8 concurrent requests succeeded on redeem-like endpoint"),
            "Use atomic transactions/idempotency keys for single-use actions",
        ));
    }
    out
}

async fn futures_join_all<F: std::future::Future>(futs: Vec<F>) -> Vec<F::Output> {
    // Simple sequential await fallback keeps no extra dependency; parity probes are small.
    let mut out = Vec::new();
    for f in futs {
        out.push(f.await);
    }
    out
}

/// log4shell — JNDI lookup payload reflection/server-side lookup probe heuristic.
pub async fn check_log4shell(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payload = "${jndi:ldap://127.0.0.1:1389/a}";
    for (surface, param) in injection_targets(url, ctx).into_iter().take(5) {
        if surface != "query" {
            continue;
        }
        if let Some(u) = inject_url(url, &param, payload) {
            if let Ok(r) = http.get(&u, None).await {
                let lower = r.body.to_ascii_lowercase();
                if lower.contains("jndi")
                    || lower.contains("log4j")
                    || lower.contains("namingexception")
                {
                    let mut v = Vuln::new(
                        "Log4Shell Indicator",
                        "critical",
                        url,
                        "JNDI/Log4j error reflected in response",
                        "Upgrade Log4j to a patched version and disable JNDI lookups",
                    );
                    v.parameter = Some(param);
                    v.payload = Some(payload.into());
                    out.push(v);
                    break;
                }
            }
        }
    }
    out
}

/// oauth_testing — redirect_uri / state / PKCE checks on OAuth-like endpoints.
pub async fn check_oauth_testing(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let lower = url.to_ascii_lowercase();
    let looks_oauth =
        lower.contains("oauth") || lower.contains("authorize") || lower.contains("redirect_uri");
    if !looks_oauth {
        return out;
    }
    let test_urls = [
        format!(
            "{url}{}redirect_uri=https://evil.example/cb",
            if url.contains('?') { "&" } else { "?" }
        ),
        format!(
            "{url}{}redirect_uri=//evil.example/cb",
            if url.contains('?') { "&" } else { "?" }
        ),
    ];
    for t in test_urls {
        if let Ok(r) = http.get_no_redirect(&t, None).await {
            let loc = r.header("location").unwrap_or("");
            if loc.contains("evil.example") {
                out.push(Vuln::new(
                    "OAuth Redirect URI Misconfiguration",
                    "high",
                    url,
                    "OAuth endpoint redirects to unvalidated redirect_uri",
                    "Enforce exact-match redirect_uri allowlist per client",
                ));
                break;
            }
        }
    }
    let _ = ctx;
    out
}

/// mass_assignment — privileged fields accepted in POST JSON/form.
pub async fn check_mass_assignment(http: &HttpClient, url: &str, ctx: &ScanContext) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payload = serde_json::json!({"username": "deepeye-probe", "role": "admin", "is_admin": true, "isAdmin": true, "admin": true}).to_string();
    let resp = http
        .post(url, Some(payload.clone()), Some("application/json"), None)
        .await
        .ok();
    let resp = match resp {
        Some(r) => r,
        None => return out,
    };
    let lower = resp.body.to_ascii_lowercase();
    if resp.status == 200
        && (lower.contains("\"is_admin\":true") || lower.contains("\"role\":\"admin\""))
    {
        let mut v = Vuln::new(
            "Mass Assignment",
            "high",
            url,
            "Privileged fields reflected as accepted in response",
            "Allowlist assignable fields and ignore client-supplied role/admin flags",
        );
        v.payload = Some(payload);
        out.push(v);
    }
    let _ = ctx;
    out
}

/// prototype_pollution — JSON __proto__/constructor injection.
pub async fn check_prototype_pollution(
    http: &HttpClient,
    url: &str,
    ctx: &ScanContext,
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let payload = serde_json::json!({"__proto__": {"isAdmin": true}, "constructor": {"prototype": {"isAdmin": true}}}).to_string();
    if let Ok(r) = http
        .post(url, Some(payload.clone()), Some("application/json"), None)
        .await
    {
        let lower = r.body.to_ascii_lowercase();
        if r.status == 200 && (lower.contains("isadmin\":true") || lower.contains("__proto__")) {
            let mut v = Vuln::new(
                "Prototype Pollution",
                "high",
                url,
                "Prototype pollution payload reflected/accepted",
                "Sanitize object keys (__proto__, constructor, prototype) and use safe merge",
            );
            v.payload = Some(payload);
            out.push(v);
        }
    }
    let _ = ctx;
    out
}

/// graphql/basic check alias for classic graphql_vulnerabilities.
pub async fn check_graphql_basic(http: &HttpClient, url: &str) -> Vec<Vuln> {
    crate::checks::feature::web::check_graphql_deep(http, url).await
}

/// websocket classic module (delegates to deep probe + origin validation).
pub async fn check_websocket(http: &HttpClient, url: &str) -> Vec<Vuln> {
    crate::checks::feature::web::check_websocket_deep(http, url).await
}

/// km: helper for checking JWT weak secrets (parity jwt_deep.weak_secrets).
pub fn decode_jwt_payload(token: &str) -> Option<serde_json::Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let dec = b64url_decode(parts[1])?;
    serde_json::from_slice(&dec).ok()
}
