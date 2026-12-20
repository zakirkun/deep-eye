//! Technology fingerprint normalization: evidence method, vendor/product
//! synonyms, and product/version extraction from banners.
//!
//! Pure and offline. Detection itself (HTTP, TLS, favicon) stays in
//! `deep-eye-tools`; this module only normalizes what was detected.

use serde::{Deserialize, Serialize};

/// How a technology was identified. Drives the base confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EvidenceMethod {
    TlsOrDns,
    Favicon,
    Html,
    Banner,
    Header,
}

impl EvidenceMethod {
    pub fn confidence(self) -> f64 {
        match self {
            EvidenceMethod::TlsOrDns => 0.4,
            EvidenceMethod::Favicon => 0.6,
            EvidenceMethod::Html => 0.8,
            EvidenceMethod::Banner => 1.0,
            EvidenceMethod::Header => 1.0,
        }
    }
}

/// A normalized technology observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Technology {
    pub name: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub method: EvidenceMethod,
}

impl Technology {
    pub fn confidence(&self) -> f64 {
        self.method.confidence()
    }

    pub fn cpe_prefix(&self) -> Option<String> {
        Some(format!(
            "cpe:2.3:a:{}:{}",
            self.vendor.as_deref()?,
            self.product.as_deref()?
        ))
    }
}

/// Lowercase, trim, and collapse every non-alphanumeric run into `_`.
pub fn normalize_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_sep = true;
    for c in raw.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_sep = false;
        } else if !last_sep {
            out.push('_');
            last_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Static product synonym table: `(alias, vendor, product)`.
const SYNONYMS: &[(&str, &str, &str)] = &[
    ("nginx", "nginx", "nginx"),
    ("apache", "apache", "http_server"),
    ("apache_http_server", "apache", "http_server"),
    ("httpd", "apache", "http_server"),
    (
        "microsoft_iis",
        "microsoft",
        "internet_information_services",
    ),
    ("iis", "microsoft", "internet_information_services"),
    ("tomcat", "apache", "tomcat"),
    ("apache_tomcat", "apache", "tomcat"),
    ("openssh", "openbsd", "openssh"),
    ("php", "php", "php"),
    ("jquery", "jquery", "jquery"),
    ("wordpress", "wordpress", "wordpress"),
    ("drupal", "drupal", "drupal"),
    ("joomla", "joomla", "joomla"),
    ("express", "expressjs", "express"),
    ("django", "djangoproject", "django"),
    ("flask", "palletsprojects", "flask"),
    ("spring", "vmware", "spring_framework"),
    ("spring_boot", "vmware", "spring_boot"),
    ("laravel", "laravel", "laravel"),
    ("node_js", "nodejs", "node.js"),
    ("nodejs", "nodejs", "node.js"),
    ("mysql", "mysql", "mysql"),
    ("postgresql", "postgresql", "postgresql"),
    ("redis", "redis", "redis"),
    ("mongodb", "mongodb", "mongodb"),
];

/// Resolve a normalized name to `(vendor, product)`.
pub fn lookup_synonym(normalized: &str) -> Option<(&'static str, &'static str)> {
    SYNONYMS
        .iter()
        .find(|(alias, _, _)| *alias == normalized)
        .map(|(_, v, p)| (*v, *p))
}

/// Normalize a raw detection into a `Technology`.
///
/// Unknown products keep `vendor = None` and `product = normalized name`, so
/// correlation refuses them instead of guessing.
pub fn normalize_technology(
    raw_name: &str,
    version: Option<&str>,
    method: EvidenceMethod,
) -> Technology {
    let name = normalize_name(raw_name);
    let (vendor, product) = match lookup_synonym(&name) {
        Some((v, p)) => (Some(v.to_string()), Some(p.to_string())),
        None => (None, Some(name.clone())),
    };
    Technology {
        name,
        vendor,
        product,
        version: version
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        method,
    }
}

/// Parse `product/version` from a banner or `Server` header, e.g.
/// `nginx/1.25.3 (Ubuntu)` -> `("nginx", "1.25.3")`.
pub fn parse_product_version(s: &str) -> Option<(&str, &str)> {
    let (product, rest) = s.trim().split_once('/')?;
    let product = product.trim();
    if product.is_empty() {
        return None;
    }
    let rest = rest.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+')))
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some((product, &rest[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_names() {
        assert_eq!(
            normalize_name("  Apache HTTP Server "),
            "apache_http_server"
        );
        assert_eq!(normalize_name("Microsoft-IIS"), "microsoft_iis");
        assert_eq!(normalize_name("nginx"), "nginx");
        assert_eq!(normalize_name("@@@"), "");
    }

    #[test]
    fn resolves_known_synonyms() {
        let t = normalize_technology("Microsoft-IIS", Some("10.0"), EvidenceMethod::Header);
        assert_eq!(t.vendor.as_deref(), Some("microsoft"));
        assert_eq!(t.product.as_deref(), Some("internet_information_services"));
        assert_eq!(
            t.cpe_prefix().as_deref(),
            Some("cpe:2.3:a:microsoft:internet_information_services")
        );
        assert_eq!(t.confidence(), 1.0);
    }

    #[test]
    fn unknown_product_has_no_vendor() {
        let t = normalize_technology("Acme Widget", None, EvidenceMethod::Html);
        assert_eq!(t.name, "acme_widget");
        assert!(t.vendor.is_none());
        assert!(t.cpe_prefix().is_none());
        assert_eq!(t.confidence(), 0.8);
    }

    #[test]
    fn parses_banner_product_version() {
        assert_eq!(
            parse_product_version("nginx/1.25.3 (Ubuntu)"),
            Some(("nginx", "1.25.3"))
        );
        assert_eq!(
            parse_product_version("Apache/2.4.58"),
            Some(("Apache", "2.4.58"))
        );
        assert_eq!(parse_product_version("nginx"), None);
        assert_eq!(parse_product_version("nginx/"), None);
    }

    #[test]
    fn evidence_confidence_is_ordered() {
        assert!(EvidenceMethod::Header.confidence() > EvidenceMethod::Html.confidence());
        assert!(EvidenceMethod::Html.confidence() > EvidenceMethod::Favicon.confidence());
        assert!(EvidenceMethod::Favicon.confidence() > EvidenceMethod::TlsOrDns.confidence());
    }
}
