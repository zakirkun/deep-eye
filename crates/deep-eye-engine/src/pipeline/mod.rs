//! Pipeline services parity: openapi ingest, auth_session, login_replay, captcha,
//! challenge solver detection, intercepting proxy (container/external), OAST server,
//! ai_triage/bounty/evidence/planner wrappers, subdomain scanner.

use crate::findings::Vuln;
use crate::http::HttpClient;
use crate::pipeline::openapi::{expand_endpoints, load_openapi_str};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub mod openapi;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthRole {
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthSessionConfig {
    pub enabled: bool,
    pub default_role: String,
    pub store_path: String,
    pub roles: BTreeMap<String, AuthRole>,
}

pub struct AuthSessionStore {
    pub config: AuthSessionConfig,
    pub active_role: Option<String>,
}

impl AuthSessionStore {
    pub fn new(config: AuthSessionConfig) -> Self {
        Self {
            config,
            active_role: None,
        }
    }
    pub fn apply_role(&mut self, role: &str) -> Result<&AuthRole, String> {
        let r = self
            .config
            .roles
            .get(role)
            .ok_or_else(|| format!("unknown role: {role}"))?;
        self.active_role = Some(role.to_string());
        Ok(r)
    }
    pub fn load_from_file(path: &str) -> Self {
        let cfg: AuthSessionConfig = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self::new(cfg)
    }
    pub fn save_to_file(&self) -> Result<(), String> {
        if self.config.store_path.is_empty() {
            return Ok(());
        }
        if let Some(parent) = std::path::Path::new(&self.config.store_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(
            &self.config.store_path,
            serde_json::to_string_pretty(&self.config).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoginReplayConfig {
    pub enabled: bool,
    pub macro_path: String,
    pub abort_on_fail: bool,
    pub recheck_interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoginMacro {
    #[serde(default)]
    pub steps: Vec<LoginStep>,
    #[serde(default)]
    pub auth_check: Option<AuthCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoginStep {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub data: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub seconds: Option<f64>,
    #[serde(default)]
    pub expect_status: Option<u16>,
    #[serde(default)]
    pub save_as: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthCheck {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub expect_status: Vec<u16>,
    #[serde(default)]
    pub expect_text: Option<String>,
    #[serde(default)]
    pub reject_text: Option<String>,
}

pub fn load_login_macro(path: &str) -> Result<LoginMacro, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).or_else(|_| {
        deep_eye_core::yaml::from_value(
            deep_eye_core::yaml::from_str(&text).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())
    })
}

pub fn extract_csrf_value(html: &str, selector: &str) -> Option<String> {
    if let Some(cap) = Regex::new(r#"input\[name=["']?([\w-]+)["']?\]"#)
        .ok()?
        .captures(selector)
    {
        let name = &cap[1];
        for pat in [
            format!(
                r#"(?i)<input[^>]+name=["']?{}["']?[^>]+value=["']([^"']+)["']"#,
                regex::escape(name)
            ),
            format!(
                r#"(?i)<input[^>]+value=["']([^"']+)["'][^>]+name=["']?{}["']?"#,
                regex::escape(name)
            ),
        ] {
            if let Ok(re) = Regex::new(&pat) {
                if let Some(c) = re.captures(html) {
                    return Some(c[1].to_string());
                }
            }
        }
    }
    // generic meta csrf-token fallback
    Regex::new(r#"(?i)<meta[^>]+name=["']csrf-token["'][^>]+content=["']([^"']+)["']"#)
        .ok()
        .and_then(|re| re.captures(html))
        .map(|c| c[1].to_string())
}

pub async fn play_login_macro(http: &HttpClient, macro_: &LoginMacro) -> bool {
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut last_body = String::new();
    let subst = |s: &str, vars: &BTreeMap<String, String>| -> String {
        let mut out = s.to_string();
        for (k, v) in vars {
            out = out.replace(&format!("${{{k}}}"), v);
        }
        out
    };
    for step in &macro_.steps {
        let action = step.action.as_str();
        match action {
            "get" => {
                let Some(url) = step.url.as_deref().map(|u| subst(u, &vars)) else {
                    continue;
                };
                let mut headers = BTreeMap::new();
                for (k, v) in &step.headers {
                    headers.insert(k.clone(), subst(v, &vars));
                }
                match http
                    .get(
                        &url,
                        if headers.is_empty() {
                            None
                        } else {
                            Some(headers)
                        },
                    )
                    .await
                {
                    Ok(r) => {
                        if let Some(expect) = step.expect_status {
                            if r.status != expect {
                                return false;
                            }
                        }
                        last_body = r.body;
                    }
                    Err(_) => return false,
                }
            }
            "post" => {
                let Some(url) = step.url.as_deref().map(|u| subst(u, &vars)) else {
                    continue;
                };
                let mut data = serde_json::Map::new();
                for (k, v) in &step.data {
                    data.insert(k.clone(), serde_json::Value::String(subst(v, &vars)));
                }
                let mut headers = BTreeMap::new();
                for (k, v) in &step.headers {
                    headers.insert(k.clone(), subst(v, &vars));
                }
                let body = serde_json::Value::Object(data).to_string();
                let is_json = headers.keys().any(|k| {
                    k.eq_ignore_ascii_case("content-type")
                        && headers.get(k).map(|v| v.contains("json")).unwrap_or(false)
                });
                let ct = if is_json {
                    "application/json"
                } else {
                    "application/x-www-form-urlencoded"
                };
                let body = if is_json {
                    body
                } else {
                    step.data
                        .iter()
                        .map(|(k, v)| {
                            format!("{}={}", urlencoding(k), urlencoding(&subst(v, &vars)))
                        })
                        .collect::<Vec<_>>()
                        .join("&")
                };
                match http
                    .post(
                        &url,
                        Some(body),
                        Some(ct),
                        if headers.is_empty() {
                            None
                        } else {
                            Some(headers)
                        },
                    )
                    .await
                {
                    Ok(r) => {
                        if let Some(expect) = step.expect_status {
                            if r.status != expect {
                                return false;
                            }
                        }
                        if let (Some(name), Some(val)) = (&step.save_as, &step.name) {
                            let _ = val;
                            vars.insert(
                                name.clone(),
                                r.header("location").unwrap_or("").to_string(),
                            );
                        }
                        last_body = r.body;
                    }
                    Err(_) => return false,
                }
            }
            "extract_csrf" => {
                let selector = step.from.clone().unwrap_or_default();
                let save_as = step.save_as.clone().unwrap_or_else(|| "csrf".into());
                let value = extract_csrf_value(&last_body, &selector).unwrap_or_default();
                vars.insert(save_as, value);
            }
            "extract_header" => {
                let save_as = step.save_as.clone().unwrap_or_else(|| "header".into());
                vars.insert(save_as, String::new());
            }
            "set_cookie" => {
                if let (Some(name), Some(value)) = (&step.name, &step.value) {
                    http.set_header("Cookie", &format!("{name}={}", subst(value, &vars)));
                }
            }
            "wait" => {
                let secs = step.seconds.unwrap_or(1.0).clamp(0.0, 30.0);
                tokio::time::sleep(std::time::Duration::from_secs_f64(secs)).await;
            }
            _ => {}
        }
    }
    if let Some(check) = &macro_.auth_check {
        if let Some(url) = &check.url {
            if let Ok(r) = http.get(url, None).await {
                if !check.expect_status.is_empty() && !check.expect_status.contains(&r.status) {
                    return false;
                }
                if let Some(t) = &check.expect_text {
                    if !r.body.contains(t) {
                        return false;
                    }
                }
                if let Some(t) = &check.reject_text {
                    if r.body.contains(t) {
                        return false;
                    }
                }
                return true;
            }
            return false;
        }
    }
    true
}

fn urlencoding(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

// ---------------- CAPTCHA + Challenge detection ----------------

pub fn detect_captcha(html: &str, vendors: &[String]) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let checks: [(&str, &[&str]); 4] = [
        (
            "recaptcha",
            &["g-recaptcha", "recaptcha/api.js", "recaptcha.net"],
        ),
        ("hcaptcha", &["h-captcha", "hcaptcha.com/1/api.js"]),
        (
            "turnstile",
            &["cf-turnstile", "challenges.cloudflare.com/turnstile"],
        ),
        (
            "generic",
            &["captcha", "are you human", "verify you are human"],
        ),
    ];
    for (vendor, sigs) in checks {
        if !vendors.is_empty() && !vendors.iter().any(|v| v.eq_ignore_ascii_case(vendor)) {
            continue;
        }
        if sigs.iter().any(|s| lower.contains(s)) {
            return Some(vendor.to_string());
        }
    }
    None
}

pub fn detect_challenge(html: &str, headers: &BTreeMap<String, String>) -> Option<String> {
    let server = headers
        .get("server")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let lower = html.to_ascii_lowercase();
    if headers
        .get("cf-mitigated")
        .map(|v| v.eq_ignore_ascii_case("challenge"))
        .unwrap_or(false)
        || (server.contains("cloudflare")
            && (lower.contains("just a moment")
                || lower.contains("cf-chl")
                || lower.contains("checking your browser")))
    {
        return Some("cloudflare".into());
    }
    if headers.get("akamai-grn").is_some() || lower.contains("akamai bot manager") {
        return Some("akamai".into());
    }
    None
}

// ---------------- Intercepting proxy config (mitmweb external; no host dep in Rust) ----------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InterceptingProxyConfig {
    pub enabled: bool,
    pub required: bool,
    pub bind_host: String,
    pub proxy_port: u16,
    pub mitmweb_port: u16,
}
impl InterceptingProxyConfig {
    pub fn proxy_url(&self) -> String {
        format!("http://{}:{}", self.bind_host, self.proxy_port)
    }
    pub fn build_command(&self) -> Vec<String> {
        vec![
            "mitmweb".into(),
            "--listen-host".into(),
            self.bind_host.clone(),
            "--listen-port".into(),
            self.proxy_port.to_string(),
            "--web-host".into(),
            self.bind_host.clone(),
            "--web-port".into(),
            self.mitmweb_port.to_string(),
            "--no-web-open-browser".into(),
        ]
    }
}

// ---------------- OAST callback server parity ----------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CallbackEntry {
    pub timestamp: String,
    pub source_ip: String,
    pub source_port: u16,
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OastConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
}

pub struct OastServer {
    config: OastConfig,
    callbacks: Arc<Mutex<Vec<CallbackEntry>>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl OastServer {
    pub fn new(config: OastConfig) -> Self {
        Self {
            config,
            callbacks: Arc::new(Mutex::new(Vec::new())),
            shutdown: None,
        }
    }
    pub fn callback_url(&self) -> String {
        let host = if self.config.host.is_empty() || self.config.host == "0.0.0.0" {
            "127.0.0.1"
        } else {
            &self.config.host
        };
        format!("http://{host}:{}/callback", self.config.port)
    }
    pub fn callbacks(&self) -> Vec<CallbackEntry> {
        self.callbacks.lock().unwrap().clone()
    }
    pub fn start(&mut self) -> Result<(), String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind((self.config.host.as_str(), self.config.port))
            .map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?;
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        self.shutdown = Some(tx);
        let callbacks = self.callbacks.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept = listener.accept() => {
                        let Ok((mut stream, addr)) = accept else { continue };
                        let callbacks = callbacks.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            let n = stream.read(&mut buf).await.unwrap_or(0);
                            let text = String::from_utf8_lossy(&buf[..n]);
                            let mut lines = text.lines();
                            let first = lines.next().unwrap_or("");
                            let mut parts = first.split_whitespace();
                            let method = parts.next().unwrap_or("").to_string();
                            let path = parts.next().unwrap_or("").to_string();
                            let mut headers = BTreeMap::new();
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                                }
                            }
                            callbacks.lock().unwrap().push(CallbackEntry {
                                timestamp: deep_eye_core::timeutil::Timestamp::now().to_rfc3339(),
                                source_ip: addr.ip().to_string(),
                                source_port: addr.port(),
                                method,
                                path,
                                headers,
                            });
                            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK").await;
                        });
                    }
                }
            }
        });
        Ok(())
    }
    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

// ---------------- Subdomain scanner ----------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubdomainScanResult {
    pub main_domain: String,
    pub subdomain_urls: Vec<String>,
    pub findings: Vec<Vuln>,
}

pub async fn discover_subdomains_by_dns(domain: &str, prefixes: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for prefix in prefixes {
        let name = format!("{prefix}.{domain}");
        if tokio::net::lookup_host((name.as_str(), 443)).await.is_ok() {
            out.push(format!("https://{name}"));
        }
    }
    out
}

pub fn openapi_endpoints_for_base(source_text: &str, base: &str) -> Vec<String> {
    match load_openapi_str(source_text) {
        Ok(spec) => expand_endpoints(&spec, base),
        Err(_) => Vec::new(),
    }
}

/// Example helper to compose openapi path expansion with base URL.
pub fn openapi_seed_summary(source_text: &str, base: &str) -> (usize, Vec<String>) {
    let eps = openapi_endpoints_for_base(source_text, base);
    (eps.len(), eps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captcha_and_challenge_detection() {
        assert_eq!(
            detect_captcha("<div class=\"g-recaptcha\"></div>", &[]),
            Some("recaptcha".into())
        );
        assert_eq!(detect_captcha("<p>captcha</p>", &["hcaptcha".into()]), None);
        let mut h = BTreeMap::new();
        h.insert("cf-mitigated".into(), "challenge".into());
        assert_eq!(
            detect_challenge("<html></html>", &h),
            Some("cloudflare".into())
        );
    }

    #[test]
    fn csrf_extraction_variants() {
        assert_eq!(
            extract_csrf_value(
                "<input name=\"csrf_token\" value=\"abc123\">",
                "input[name=csrf_token]"
            ),
            Some("abc123".into())
        );
        assert_eq!(
            extract_csrf_value("<meta name=\"csrf-token\" content=\"meta456\">", "meta"),
            Some("meta456".into())
        );
    }

    #[tokio::test]
    async fn oast_server_captures_callback() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut srv = OastServer::new(OastConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            port,
        });
        srv.start().unwrap();
        let url = srv.callback_url();
        let client = reqwest::Client::new();
        let resp = client.get(&url).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let cbs = srv.callbacks();
        assert!(!cbs.is_empty());
        srv.stop();
    }
}
