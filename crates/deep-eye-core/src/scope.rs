//! Scope policy shared by tools, agent loop, and MCP. Deny-by-default when enabled.

use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

impl Decision {
    pub fn is_allow(self) -> bool {
        matches!(self, Decision::Allow)
    }
}

impl std::ops::Not for Decision {
    type Output = bool;
    fn not(self) -> bool {
        !self.is_allow()
    }
}

impl From<bool> for Decision {
    fn from(v: bool) -> Self {
        if v {
            Decision::Allow
        } else {
            Decision::Deny
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScopeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub excluded_paths: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    #[serde(default)]
    pub path_allow: Vec<String>,
    #[serde(default)]
    pub allow_private_networks: bool,
}

/// Compiled scope allow/deny rules.
#[derive(Debug, Clone, Default)]
pub struct ScopePolicy {
    enabled: bool,
    allowed_hosts: Vec<String>,
    excluded_paths: Vec<String>,
    path_allow: Vec<String>,
    allowed_ports: Vec<u16>,
    allow_private_networks: bool,
}

impl ScopePolicy {
    pub fn from_config(cfg: &ScopeConfig) -> Result<Self, String> {
        // Validate regex patterns early so bad config fails loudly.
        for p in &cfg.excluded_paths {
            regex::Regex::new(p).map_err(|e| format!("invalid excluded_paths regex {p:?}: {e}"))?;
        }
        for p in &cfg.path_allow {
            // path_allow uses simple glob-style "*" converted to regex in checks.
            let _ = glob_to_regex(p);
        }
        Ok(Self {
            enabled: cfg.enabled,
            allowed_hosts: cfg.allowed_hosts.iter().map(|h| h.to_lowercase()).collect(),
            excluded_paths: cfg.excluded_paths.clone(),
            path_allow: cfg.path_allow.clone(),
            allowed_ports: cfg.allowed_ports.clone(),
            allow_private_networks: cfg.allow_private_networks,
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_allowed(&self, raw_url: &str) -> Decision {
        self.check(raw_url).unwrap_or(Decision::Deny)
    }

    /// Checks a URL against the policy. Returns Err(reason) for audit logs.
    pub fn check(&self, raw_url: &str) -> Result<Decision, String> {
        let url = Url::parse(raw_url).map_err(|e| format!("invalid URL: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!("unsupported scheme: {}", url.scheme()));
        }
        let host = url.host_str().unwrap_or("").to_lowercase();
        if host.is_empty() {
            return Err("missing host".into());
        }
        if !self.allow_private_networks && is_private_host(&host) {
            return Err(format!("private/loopback host not allowed: {host}"));
        }
        if !self.enabled {
            return Ok(Decision::Allow);
        }
        if self.allowed_hosts.is_empty() {
            return Err("scope enabled but allowed_hosts is empty".into());
        }
        if !self
            .allowed_hosts
            .iter()
            .any(|pattern| host_matches(&host, pattern))
        {
            return Err(format!("host {host} not in allowed_hosts"));
        }
        let port = url
            .port_or_known_default()
            .ok_or_else(|| "URL has no resolvable port".to_string())?;
        if !self.allowed_ports.is_empty() && !self.allowed_ports.contains(&port) {
            return Err(format!("port {port} not in allowed_ports"));
        }
        let path = url.path();
        for pattern in &self.excluded_paths {
            if let Ok(re) = regex::Regex::new(pattern) {
                if re.is_match(path) {
                    return Err(format!("path {path} matches excluded_paths"));
                }
            }
        }
        if !self.path_allow.is_empty() {
            let ok = self.path_allow.iter().any(|glob| {
                glob_to_regex(glob)
                    .map(|re| re.is_match(path))
                    .unwrap_or(false)
            });
            if !ok {
                return Err(format!("path {path} not in path_allow"));
            }
        }
        Ok(Decision::Allow)
    }
}

fn host_matches(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Match subdomains only, not the bare apex.
        host.ends_with(&format!(".{suffix}")) && host.len() > suffix.len() + 1
    } else {
        host == pattern
    }
}

fn glob_to_regex(glob: &str) -> Result<regex::Regex, String> {
    let mut out = String::from("^");
    for ch in glob.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '.' => out.push_str("\\."),
            other => out.push_str(&regex::escape(&other.to_string())),
        }
    }
    out.push('$');
    regex::Regex::new(&out).map_err(|e| format!("invalid path glob {glob:?}: {e}"))
}

fn is_private_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        };
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ScopeConfig {
        ScopeConfig {
            enabled: true,
            allowed_hosts: vec!["target.example".into(), "*.target.example".into()],
            excluded_paths: vec!["/logout".into(), "^/admin".into()],
            allowed_ports: vec![443, 8443],
            path_allow: vec!["/api/*".into()],
            allow_private_networks: false,
        }
    }

    #[test]
    fn allows_matching_host_port_and_path() {
        let p = ScopePolicy::from_config(&cfg()).unwrap();
        assert_eq!(
            p.is_allowed("https://target.example/api/users"),
            Decision::Allow
        );
        assert_eq!(
            p.is_allowed("https://api.target.example/api/v1"),
            Decision::Allow
        );
    }

    #[test]
    fn denies_out_of_scope_hosts_and_apex_wildcard() {
        let mut c = cfg();
        c.allowed_hosts = vec!["*.target.example".into()];
        let p = ScopePolicy::from_config(&c).unwrap();
        assert!(!p.is_allowed("https://target.example/api/x"));
        assert!(!p.is_allowed("https://evil.example/api/x"));
    }

    #[test]
    fn denies_excluded_path_bad_port_and_private_ip() {
        let p = ScopePolicy::from_config(&cfg()).unwrap();
        assert!(!p.is_allowed("https://target.example/api/logout"));
        assert!(!p.is_allowed("https://target.example:8080/api/x"));
        assert!(!p.is_allowed("http://127.0.0.1/api/x"));
        assert!(!p.is_allowed("http://169.254.169.254/latest/meta-data"));
        assert!(!p.is_allowed("file:///etc/passwd"));
    }

    #[test]
    fn empty_allowed_hosts_denies_when_enabled() {
        let c = ScopeConfig {
            enabled: true,
            ..Default::default()
        };
        let p = ScopePolicy::from_config(&c).unwrap();
        assert!(!p.is_allowed("https://anything.example/"));
    }

    #[test]
    fn disabled_scope_still_blocks_private_networks() {
        let p = ScopePolicy::default();
        assert!(p.is_allowed("https://public.example/"));
        assert!(!p.is_allowed("http://localhost:3000/"));
    }
}
