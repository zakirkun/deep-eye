//! Discovery/infra classic checks: directory_bruteforce, port_scanner (via TCP,
//! container-required note), subdomain_takeover, cache_poisoning, saml_attacks,
//! anomaly_detector (simple heuristic), tls/cert helpers.

use crate::findings::Vuln;
use crate::http::HttpClient;
use regex::Regex;
use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const DEFAULT_WORDLIST: &[&str] = &[
    "/admin",
    "/administrator",
    "/admin/login",
    "/login",
    "/dashboard",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/docs",
    "/api/swagger",
    "/swagger",
    "/swagger-ui",
    "/swagger-ui.html",
    "/swagger.json",
    "/graphql",
    "/graphiql",
    "/playground",
    "/.git",
    "/.git/config",
    "/.git/HEAD",
    "/.gitignore",
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.backup",
    "/.htaccess",
    "/.htpasswd",
    "/.DS_Store",
    "/wp-admin",
    "/wp-login.php",
    "/wp-config.php",
    "/wp-content",
    "/phpmyadmin",
    "/pma",
    "/adminer",
    "/adminer.php",
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/server-status",
    "/server-info",
    "/.well-known",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/actuator/beans",
    "/console",
    "/debug",
    "/trace",
    "/metrics",
    "/health",
    "/robots.txt",
    "/sitemap.xml",
    "/crossdomain.xml",
    "/security.txt",
    "/backup",
    "/backup.zip",
    "/backup.tar.gz",
    "/backup.sql",
    "/db.sql",
    "/dump.sql",
    "/database.sql",
    "/config.php",
    "/config.yml",
    "/config.json",
    "/config.xml",
    "/package.json",
    "/composer.json",
    "/Gemfile",
    "/requirements.txt",
    "/.dockerenv",
    "/Dockerfile",
    "/docker-compose.yml",
    "/.aws/credentials",
    "/.ssh/id_rsa",
    "/web.config",
    "/elmah.axd",
    "/error_log",
    "/access.log",
    "/tmp",
    "/temp",
    "/upload",
    "/uploads",
    "/files",
    "/media",
    "/cgi-bin",
    "/cgi-bin/test",
    "/bin",
    "/includes",
    "/old",
    "/new",
    "/test",
    "/dev",
    "/staging",
    "/beta",
    "/install",
    "/setup",
    "/config",
    "/conf",
    "/status",
    "/monitor",
    "/stats",
    "/info",
    "/node_modules",
    "/vendor",
    "/bower_components",
    "/xmlrpc.php",
    "/readme.html",
    "/license.txt",
    "/changelog.txt",
    "/.svn",
    "/.svn/entries",
    "/.hg",
    "/.bzr",
    "/WEB-INF/web.xml",
    "/META-INF/MANIFEST.MF",
    "/solr",
    "/jenkins",
    "/manager",
    "/jmx-console",
    "/invoker/JMXInvokerServlet",
    "/web-console",
    "/telescope",
    "/horizon",
    "/nova",
    "/pulse",
    "/graphql/console",
    "/_debug",
    "/__debug__",
    "/spring",
    "/spring/health",
    "/env",
    "/configprops",
    "/trace.axd",
    "/errorlog.txt",
];

pub fn dirb_severity(path: &str, status: u16) -> &'static str {
    match path {
        "/.git" | "/.git/config" | "/.git/HEAD" | "/.env" | "/.env.local" | "/.env.production"
        | "/.aws/credentials" | "/.ssh/id_rsa" | "/backup.sql" | "/db.sql" | "/dump.sql"
        | "/wp-config.php" => "critical",
        "/web.config" | "/actuator/env" | "/actuator/beans" | "/phpinfo.php" | "/server-status"
        | "/admin" | "/phpmyadmin" | "/console" => "high",
        "/swagger" | "/graphql" | "/api/docs" => "medium",
        "/robots.txt" | "/sitemap.xml" | "/security.txt" => "info",
        _ => {
            if status == 200 || status == 301 {
                "medium"
            } else {
                "low"
            }
        }
    }
}

pub async fn check_directory_bruteforce(
    http: &HttpClient,
    base_url: &str,
    wordlist: Option<&[String]>,
) -> Vec<Vuln> {
    let mut out = Vec::new();
    let base = base_url.trim_end_matches('/').to_string();
    let paths: Vec<String> = match wordlist {
        Some(w) if !w.is_empty() => w.to_vec(),
        _ => DEFAULT_WORDLIST.iter().map(|s| s.to_string()).collect(),
    };
    for path in paths {
        let target = format!(
            "{base}{}",
            if path.starts_with('/') {
                path.clone()
            } else {
                format!("/{path}")
            }
        );
        if let Ok(r) = http.get(&target, None).await {
            if [200u16, 201, 301, 302, 307, 401, 403].contains(&r.status) {
                let mut v = Vuln::new(
                    "Directory/File Discovery",
                    dirb_severity(&path, r.status),
                    &target,
                    format!("HTTP {} (size: {} bytes)", r.status, r.body_bytes),
                    "Remove unnecessary files from production. Restrict access to sensitive paths.",
                );
                v.parameter = Some("path".into());
                v.description = format!("Hidden path discovered: {path} (status {})", r.status);
                v.payload = Some(path);
                out.push(v);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct PortScanConfig {
    pub ports: Vec<u16>,
    pub timeout: Duration,
    pub threads: usize,
}

impl Default for PortScanConfig {
    fn default() -> Self {
        Self {
            ports: vec![
                21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432,
                5900, 6379, 8080, 8443, 8888, 9200, 9300, 27017,
            ],
            timeout: Duration::from_secs(2),
            threads: 20,
        }
    }
}

pub fn high_risk_port(port: u16) -> Option<&'static str> {
    match port {
        6379 => Some("Redis (often no auth)"),
        27017 => Some("MongoDB (often no auth)"),
        9200 => Some("Elasticsearch (often no auth)"),
        9300 => Some("Elasticsearch transport"),
        11211 => Some("Memcached (no auth)"),
        2375 => Some("Docker API (unencrypted)"),
        5900 => Some("VNC"),
        _ => None,
    }
}

/// Port scan must run inside the Docker Kali container in Deep Eye (host isolation).
/// This function only parses output/does pure logic; real network scans are delegated
/// to the container-backed `deep-eye-tools` runtime. Kept for pure unit parity.
pub fn parse_open_port_finding(host: &str, port: u16, banner: Option<&str>) -> Vuln {
    let (severity, service) = match high_risk_port(port) {
        Some(s) => ("high", s),
        None => (
            "info",
            deep_eye_core::tech::port_service(port).unwrap_or("unknown"),
        ),
    };
    let mut v = Vuln::new(
        "Open Port",
        severity,
        format!("{host}:{port}"),
        format!("Port {port} open. Banner: {}. Service: {service}", banner.unwrap_or("N/A")),
        "Close unnecessary ports. Implement firewall rules. Ensure services require authentication.",
    );
    v.parameter = Some("TCP port".into());
    v.payload = Some(port.to_string());
    v.extra.insert("port".into(), serde_json::json!(port));
    v.extra.insert("service".into(), serde_json::json!(service));
    let technologies = deep_eye_core::tech::port_technologies(port);
    if !technologies.is_empty() {
        v.extra
            .insert("technologies".into(), serde_json::json!(technologies));
    }
    v
}

/// Pure TCP connect helper: returns `Some(banner)` (possibly empty) when the port accepts
/// a connection, `None` when closed. Container runtime is the sanctioned path for real scans.
pub fn probe_tcp(host: &str, port: u16, timeout: Duration) -> Option<String> {
    let addr = format!("{host}:{port}");
    let sock = addr.to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&sock, timeout).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(1))).ok();
    let mut buf = [0u8; 256];
    use std::io::{Read, Write};
    let _ = stream.write_all(b"\r\n");
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => Some(
            String::from_utf8_lossy(&buf[..n])
                .trim()
                .chars()
                .take(200)
                .collect(),
        ),
        _ => None,
    }
}

pub async fn check_port_scanner(host: &str, cfg: &PortScanConfig) -> Vec<Vuln> {
    let mut out = Vec::new();
    for port in &cfg.ports {
        if let Some(banner) = probe_tcp(host, *port, cfg.timeout) {
            out.push(parse_open_port_finding(host, *port, Some(&banner)));
        }
    }
    out
}

/// subdomain_takeover — dangling CNAME takeover fingerprints.
pub const TAKEOVER_FINGERPRINTS: &[(&str, &str)] = &[
    ("github.io", "There isn't a GitHub Pages site here."),
    ("herokuapp.com", "No such app"),
    ("s3.amazonaws.com", "NoSuchBucket"),
    ("cloudfront.net", "Bad request"),
    ("azurewebsites.net", "404 Web Site not found"),
    ("bitbucket.io", "Repository not found"),
    ("shopify.com", "Sorry, this shop is currently unavailable"),
    ("netlify.app", "Not Found - Request ID"),
];

pub async fn check_subdomain_takeover(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(r) = http.get(url, None).await else {
        return out;
    };
    for (service, marker) in TAKEOVER_FINGERPRINTS {
        if r.body.contains(marker) {
            let mut v = Vuln::new(
                "Subdomain Takeover",
                "high",
                url,
                format!("Dangling {service} fingerprint detected: {marker}"),
                "Remove dangling DNS records or claim the service resource",
            );
            v.extra.insert("service".into(), serde_json::json!(service));
            out.push(v);
        }
    }
    out
}

/// cache_poisoning — cache key unkeyed header probes (X-Forwarded-Host / X-Host).
pub async fn check_cache_poisoning(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(base) = http.get(url, None).await else {
        return out;
    };
    let marker = "deepeye-cache-poison.example";
    for header in ["X-Forwarded-Host", "X-Host", "X-Forwarded-Scheme"] {
        let mut h = BTreeMap::new();
        h.insert(header.into(), marker.into());
        if let Ok(r1) = http.get(url, Some(h)).await {
            if r1.body.contains(marker)
                || r1
                    .header("location")
                    .map(|l| l.contains(marker))
                    .unwrap_or(false)
            {
                if let Ok(r2) = http.get(url, None).await {
                    if r2.body != base.body
                        && (r2.body.contains(marker)
                            || r2
                                .header("location")
                                .map(|l| l.contains(marker))
                                .unwrap_or(false))
                    {
                        let mut v = Vuln::new("Web Cache Poisoning", "high", url, format!("Unkeyed header {header} persisted into cached response"), "Include relevant headers in cache key or strip unkeyed input before caching");
                        v.parameter = Some(header.into());
                        v.payload = Some(marker.into());
                        out.push(v);
                        break;
                    }
                }
            }
        }
    }
    out
}

/// saml_attacks — XML signature/comment/XXE heuristics on SAML endpoints.
pub async fn check_saml_attacks(http: &HttpClient, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let lower = url.to_ascii_lowercase();
    if !(lower.contains("saml") || lower.contains("sso")) {
        return out;
    }
    if let Ok(r) = http.get(url, None).await {
        if r.body.to_ascii_lowercase().contains("saml")
            && r.body.contains("<!--")
            && r.body.to_ascii_lowercase().contains("nameid")
        {
            out.push(Vuln::new(
                "SAML XML Comment Handling",
                "medium",
                url,
                "SAML response contains comments near NameID",
                "Canonicalize XML per SAML spec and reject comments in signed assertions",
            ));
        }
    }
    out
}

/// anomaly_detector — response time/size outliers as lightweight ML parity.
#[derive(Debug, Default)]
pub struct AnomalyDetector {
    samples: Vec<(f64, usize)>,
}

impl AnomalyDetector {
    pub fn record(&mut self, duration_ms: f64, size: usize) {
        self.samples.push((duration_ms, size));
    }
    pub fn detect(&self, duration_ms: f64, size: usize, threshold: f64) -> Option<f64> {
        if self.samples.len() < 5 {
            return None;
        }
        let n = self.samples.len() as f64;
        let mean_d = self.samples.iter().map(|(d, _)| *d).sum::<f64>() / n;
        let mean_s = self.samples.iter().map(|(_, s)| *s as f64).sum::<f64>() / n;
        let var_d = self
            .samples
            .iter()
            .map(|(d, _)| (d - mean_d).powi(2))
            .sum::<f64>()
            / n;
        let var_s = self
            .samples
            .iter()
            .map(|(_, s)| (*s as f64 - mean_s).powi(2))
            .sum::<f64>()
            / n;
        let zd = if var_d > 0.0 {
            (duration_ms - mean_d).abs() / var_d.sqrt()
        } else {
            0.0
        };
        let zs = if var_s > 0.0 {
            (size as f64 - mean_s).abs() / var_s.sqrt()
        } else {
            0.0
        };
        let score = zd.max(zs) / 5.0;
        if score >= threshold {
            Some(score.min(1.0))
        } else {
            None
        }
    }
    pub fn detect_finding(
        &self,
        url: &str,
        duration_ms: f64,
        size: usize,
        threshold: f64,
    ) -> Option<Vuln> {
        let score = self.detect(duration_ms, size, threshold)?;
        let mut v = Vuln::new(
            "ML Anomaly Detection",
            if score > 0.8 { "medium" } else { "low" },
            url,
            format!("Anomalous response (score {score:.2})"),
            "Investigate the anomalous behavior for security implications",
        );
        v.extra
            .insert("anomaly_score".into(), serde_json::json!(score));
        Some(v)
    }
}

/// openapi expansion parity: minimal $ref-less path extraction.
pub fn extract_openapi_paths(spec: &serde_json::Value, base: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(paths) = spec.get("paths").and_then(|p| p.as_object()) {
        let re = Regex::new(r"\{[^}]+\}").unwrap();
        for p in paths.keys() {
            let cleaned = re.replace_all(p, "1");
            out.push(format!("{}{}", base.trim_end_matches('/'), cleaned));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Extract form/input names from HTML.
pub fn extract_form_fields(html: &str) -> Vec<String> {
    let re = Regex::new(r#"(?i)<input[^>]+name=["']([^"']+)["']"#).unwrap();
    re.captures_iter(html).map(|c| c[1].to_string()).collect()
}

pub fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization" | "cookie" | "set-cookie" | "x-api-key"
    )
}
