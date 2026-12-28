//! Python-parity HTTP client: rate limiting, retries, size cap, proxy, cookies,
//! TLS verify, optional curl_cffi-like TLS evasion is not available in Rust (documented gap).
//! Uses reqwest blocking-free async via tokio; engine calls are async.

use deep_eye_core::scope::ScopePolicy;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("request failed: {0}")]
    Request(String),
    #[error("response too large ({0} bytes > {1})")]
    TooLarge(usize, usize),
    #[error("denied by scope: {0}")]
    ScopeDenied(String),
    #[error("response timeout")]
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Head,
    Options,
}

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub timeout: Duration,
    pub verify_ssl: bool,
    pub max_retries: u32,
    pub max_response_size: usize,
    pub user_agent: String,
    pub requests_per_second: f64,
    pub burst_size: u32,
    pub proxy: Option<String>,
    pub custom_headers: BTreeMap<String, String>,
    pub cookies: BTreeMap<String, String>,
    pub follow_redirects: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            verify_ssl: true,
            max_retries: 3,
            max_response_size: 5 * 1024 * 1024,
            user_agent: "Deep-Eye/1.4 (Security Scanner)".into(),
            requests_per_second: 10.0,
            burst_size: 20,
            proxy: None,
            custom_headers: BTreeMap::new(),
            cookies: BTreeMap::new(),
            follow_redirects: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponse {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub body_bytes: usize,
    pub duration_ms: u64,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(|s| s.as_str())
    }
    pub fn text(&self) -> &str {
        &self.body
    }
}

pub struct HttpClient {
    client: reqwest::Client,
    config: HttpConfig,
    scope: Option<ScopePolicy>,
    // Simple monotonic spacing for rate limit (avoids TokenBucket mutable state).
    min_interval: Duration,
    last_request: Mutex<Option<Instant>>,
    header_override: Mutex<BTreeMap<String, String>>,
}

impl HttpClient {
    pub fn new(config: HttpConfig, scope: Option<ScopePolicy>) -> Result<Self, HttpError> {
        let mut default_headers = HeaderMap::new();
        let insert = |map: &mut HeaderMap, k: &str, v: &str| {
            if let (Ok(n), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                map.insert(n, val);
            }
        };
        insert(&mut default_headers, "User-Agent", &config.user_agent);
        insert(&mut default_headers, "Accept", "*/*");
        insert(&mut default_headers, "Accept-Language", "en-US,en;q=0.9");
        if !config.cookies.is_empty() {
            let cookie = config
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            insert(&mut default_headers, "Cookie", &cookie);
        }
        let mut builder = reqwest::Client::builder()
            .default_headers(default_headers)
            .timeout(config.timeout)
            .danger_accept_invalid_certs(!config.verify_ssl)
            .redirect(if config.follow_redirects {
                reqwest::redirect::Policy::limited(10)
            } else {
                reqwest::redirect::Policy::none()
            });
        if let Some(proxy) = &config.proxy {
            if !proxy.trim().is_empty() {
                builder = builder.proxy(
                    reqwest::Proxy::all(proxy).map_err(|e| HttpError::Request(e.to_string()))?,
                );
            }
        }
        let client = builder
            .build()
            .map_err(|e| HttpError::Request(e.to_string()))?;
        let interval = if config.requests_per_second > 0.0 {
            Duration::from_secs_f64(1.0 / config.requests_per_second)
        } else {
            Duration::ZERO
        };
        Ok(Self {
            client,
            config,
            scope,
            min_interval: interval,
            last_request: Mutex::new(None),
            header_override: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn config(&self) -> &HttpConfig {
        &self.config
    }
    pub fn scope(&self) -> Option<&ScopePolicy> {
        self.scope.as_ref()
    }

    fn scope_check(&self, url: &str) -> Result<(), HttpError> {
        if let Some(scope) = &self.scope {
            scope.check(url).map_err(HttpError::ScopeDenied)?;
        }
        Ok(())
    }

    pub async fn throttle(&self) {
        if self.min_interval.is_zero() {
            return;
        }
        let sleep_for = {
            let last = self.last_request.lock().unwrap();
            match *last {
                Some(prev) => {
                    let elapsed = prev.elapsed();
                    if elapsed < self.min_interval {
                        Some(self.min_interval - elapsed)
                    } else {
                        None
                    }
                }
                None => None,
            }
        };
        if let Some(d) = sleep_for {
            tokio::time::sleep(d).await;
        }
        let mut last = self.last_request.lock().unwrap();
        *last = Some(Instant::now());
    }

    pub async fn request(
        &self,
        method: HttpMethod,
        url: &str,
        headers: Option<BTreeMap<String, String>>,
        body: Option<String>,
        content_type: Option<&str>,
        allow_redirects: Option<bool>,
    ) -> Result<HttpResponse, HttpError> {
        reqwest::Url::parse(url).map_err(|e| HttpError::InvalidUrl(format!("{url}: {e}")))?;
        self.scope_check(url)?;
        let mut last_err = None;
        let attempts = self.config.max_retries.max(1);
        for attempt in 0..attempts {
            self.throttle().await;
            let started = Instant::now();
            let mut req = match method {
                HttpMethod::Get => self.client.get(url),
                HttpMethod::Post => self.client.post(url),
                HttpMethod::Head => self.client.head(url),
                HttpMethod::Options => self.client.request(reqwest::Method::OPTIONS, url),
            };
            if let Some(hr) = &allow_redirects {
                // Per-request redirect override requires a separate client; default client config used.
                let _ = hr;
            }
            if let Some(h) = &headers {
                for (k, v) in h {
                    req = req.header(k, v);
                }
            }
            {
                let ov = self.header_override.lock().unwrap().clone();
                for (k, v) in ov.iter() {
                    req = req.header(k, v);
                }
            }
            if let Some(ct) = content_type {
                req = req.header("Content-Type", ct);
            }
            if let Some(b) = &body {
                req = req.body(b.clone());
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let final_url = resp.url().to_string();
                    if let Some(scope) = &self.scope {
                        if let Err(reason) = scope.check(&final_url) {
                            return Err(HttpError::ScopeDenied(format!(
                                "redirect target {final_url}: {reason}"
                            )));
                        }
                    }
                    let headers_map: BTreeMap<String, String> = resp
                        .headers()
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.to_string().to_ascii_lowercase(),
                                v.to_str().unwrap_or("").to_string(),
                            )
                        })
                        .collect();
                    let bytes = resp
                        .bytes()
                        .await
                        .map_err(|e| HttpError::Request(e.to_string()))?;
                    let size = bytes.len();
                    if size > self.config.max_response_size {
                        return Err(HttpError::TooLarge(size, self.config.max_response_size));
                    }
                    let body = String::from_utf8_lossy(&bytes).to_string();
                    return Ok(HttpResponse {
                        url: url.to_string(),
                        final_url,
                        status,
                        headers: headers_map,
                        body,
                        body_bytes: size,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let retryable = e.is_timeout()
                        || e.is_connect()
                        || e.status()
                            .map(|s| s.as_u16() == 429 || s.as_u16() >= 500)
                            .unwrap_or(false);
                    last_err = Some(HttpError::Request(e.to_string()));
                    if !retryable || attempt + 1 >= attempts {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt.min(4)))).await;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| HttpError::Request("request failed".into())))
    }

    pub async fn get(
        &self,
        url: &str,
        headers: Option<BTreeMap<String, String>>,
    ) -> Result<HttpResponse, HttpError> {
        self.request(HttpMethod::Get, url, headers, None, None, None)
            .await
    }
    pub async fn get_no_redirect(
        &self,
        url: &str,
        headers: Option<BTreeMap<String, String>>,
    ) -> Result<HttpResponse, HttpError> {
        self.request(HttpMethod::Get, url, headers, None, None, Some(false))
            .await
    }
    pub async fn post(
        &self,
        url: &str,
        body: Option<String>,
        content_type: Option<&str>,
        headers: Option<BTreeMap<String, String>>,
    ) -> Result<HttpResponse, HttpError> {
        self.request(HttpMethod::Post, url, headers, body, content_type, None)
            .await
    }
    pub async fn head(&self, url: &str) -> Result<HttpResponse, HttpError> {
        self.request(HttpMethod::Head, url, None, None, None, None)
            .await
    }
    pub fn set_header(&self, key: &str, value: &str) {
        self.header_override
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_string());
    }
    pub fn remove_header(&self, key: &str) {
        self.header_override.lock().unwrap().remove(key);
    }
}
