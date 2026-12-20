//! Crawl URL filtering + BFS crawler parity (fixes Python crawl timeout bug).

use crate::findings::Vuln;
use crate::http::HttpClient;
use deep_eye_core::scope::ScopePolicy;
use regex::Regex;
use std::collections::{HashSet, VecDeque};
use url::Url;

#[derive(Debug, Clone)]
pub struct CrawlConfig {
    pub max_depth: u8,
    pub max_urls: usize,
    pub exclude_extensions: Vec<String>,
    pub exclude_patterns: Vec<String>,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            max_depth: 2,
            max_urls: 1000,
            exclude_extensions: vec![
                ".jpg", ".jpeg", ".png", ".gif", ".css", ".js", ".woff", ".woff2", ".ttf", ".svg",
                ".ico",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            exclude_patterns: Vec::new(),
        }
    }
}

/// Same as Python `ScannerEngine._should_include_url`.
pub fn should_include_url(url: &str, cfg: &CrawlConfig, scope: Option<&ScopePolicy>) -> bool {
    let parsed = match Url::parse(url) {
        Ok(u) => u,
        Err(_) => return false,
    };
    let path = parsed.path();
    let lower = path.to_ascii_lowercase();
    for ext in &cfg.exclude_extensions {
        if lower.ends_with(&ext.to_ascii_lowercase()) {
            return false;
        }
    }
    for pat in &cfg.exclude_patterns {
        if let Ok(re) = Regex::new(pat) {
            if re.is_match(url) {
                return false;
            }
        }
    }
    if let Some(scope) = scope {
        let decision = scope.is_allowed(url);
        if !decision.is_allow() {
            return false;
        }
    }
    true
}

/// Extract links from HTML (href, src, action) with basic URL resolution.
pub fn extract_links(base_url: &str, html: &str) -> Vec<String> {
    let base = match Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return vec![],
    };
    let re = Regex::new(r#"(?i)(?:href|src|action)\s*=\s*["']([^"'#]+)["']"#).unwrap();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for cap in re.captures_iter(html) {
        let raw = cap[1].trim();
        if raw.is_empty()
            || raw.starts_with("javascript:")
            || raw.starts_with("mailto:")
            || raw.starts_with("data:")
        {
            continue;
        }
        if let Ok(joined) = base.join(raw) {
            if matches!(joined.scheme(), "http" | "https") {
                let s = joined.to_string();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
    }
    out
}

fn same_host(a: &str, b: &str) -> bool {
    match (Url::parse(a), Url::parse(b)) {
        (Ok(ua), Ok(ub)) => {
            ua.host_str().map(|h| h.to_ascii_lowercase())
                == ub.host_str().map(|h| h.to_ascii_lowercase())
        }
        _ => false,
    }
}

pub struct CrawlResult {
    pub urls: Vec<String>,
    pub pages: Vec<(String, String)>,
    pub errors: Vec<String>,
}

pub async fn crawl(
    http: &HttpClient,
    target: &str,
    cfg: &CrawlConfig,
    scope: Option<&ScopePolicy>,
    mut on_links: impl FnMut(usize),
) -> CrawlResult {
    let mut all: HashSet<String> = HashSet::new();
    let mut order: Vec<String> = Vec::new();
    let mut queue: VecDeque<(String, u8)> = VecDeque::new();
    let mut pages = Vec::new();
    let mut errors = Vec::new();
    all.insert(target.to_string());
    order.push(target.to_string());
    queue.push_back((target.to_string(), 0));

    while let Some((url, depth)) = queue.pop_front() {
        if depth >= cfg.max_depth || order.len() >= cfg.max_urls {
            continue;
        }
        match http.get(&url, None).await {
            Ok(resp) => {
                let links = extract_links(&resp.final_url, &resp.body);
                pages.push((url.clone(), resp.body.clone()));
                for link in links {
                    if !same_host(&link, target) {
                        continue;
                    }
                    if !should_include_url(&link, cfg, scope) {
                        continue;
                    }
                    if all.insert(link.clone()) {
                        order.push(link.clone());
                        queue.push_back((link, depth + 1));
                        on_links(order.len());
                        if order.len() >= cfg.max_urls {
                            break;
                        }
                    }
                }
            }
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    CrawlResult {
        urls: order,
        pages,
        errors,
    }
}

pub fn dedupe_urls(urls: Vec<String>) -> Vec<Vuln> {
    let _ = urls;
    Vec::new()
}
