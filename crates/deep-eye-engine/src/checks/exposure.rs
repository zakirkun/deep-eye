//! Passive exposure checks for common accidental-disclosure paths.
//!
//! Each check issues `HEAD`/`GET` requests for a small fixed list of well-known
//! paths derived from the target URL, and reports a finding only when the
//! response is a positive hit (2xx with a body marker, or a directory listing).
//! No payloads are crafted, nothing is brute-forced, and every request goes
//! through the scope-checked [`HttpClient`].
//!
//! These complement the existing checks: `secret_scanning` reads the body it is
//! given, `directory_bruteforce` needs a wordlist. These know the handful of
//! paths that leak source, backups and directory indexes on their own.

use crate::findings::Vuln;
use crate::http::HttpClient;
use url::Url;

/// Paths that indicate an exposed VCS working copy.
///
/// `.git/config` is the cheap positive: a 200 with `[core]` means the whole
/// repository is fetchable, which is a source-code disclosure, not a misconfig.
pub const VCS_PATHS: &[(&str, &str)] = &[
    ("/.git/config", "[core]"),
    ("/.git/HEAD", "ref: refs/"),
    ("/.svn/entries", ""),
    ("/.hg/requires", "revlog"),
    ("/.bzr/branch-format", "Bazaar"),
];

/// Backup and editor-swap leftovers that ship the source next to the app.
pub const BACKUP_SUFFIXES: &[&str] = &[
    "~", ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo", ".tmp", ".zip", ".tar.gz",
    ".sql", ".env.bak",
];

/// Database dumps commonly left in a web root.
pub const DUMP_PATHS: &[&str] = &[
    "/backup.sql",
    "/dump.sql",
    "/database.sql",
    "/db.sql",
    "/backup.zip",
    "/backup.tar.gz",
    "/www.zip",
    "/site.zip",
];

/// Source-map references: shipping `.map` files exposes the original sources.
pub const SOURCE_MAP_MARKER: &str = "sourceMappingURL=";

/// Paths worth probing for directory listings.
pub const LISTING_PATHS: &[&str] = &["/uploads/", "/files/", "/backup/", "/backups/", "/static/"];

/// Paths that commonly expose an API description document.
pub const API_DOC_PATHS: &[&str] = &[
    "/swagger.json",
    "/openapi.json",
    "/api/swagger.json",
    "/api/openapi.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/graphql",
];

/// Resolve a path against the target origin, ignoring any path/query on the target.
fn origin_join(target: &str, path: &str) -> Option<String> {
    let mut u = Url::parse(target).ok()?;
    u.set_path(path);
    u.set_query(None);
    u.set_fragment(None);
    Some(u.to_string())
}

async fn probe(http: &HttpClient, url: &str) -> Option<(u16, String)> {
    let resp = http.get(url, None).await.ok()?;
    Some((resp.status, resp.body))
}

/// `.git`/`.svn`/`.hg` exposure: any 2xx whose body carries the marker.
pub async fn check_exposed_vcs(http: &HttpClient, target: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for (path, marker) in VCS_PATHS {
        let Some(url) = origin_join(target, path) else {
            continue;
        };
        let Some((status, body)) = probe(http, &url).await else {
            continue;
        };
        if !(200..300).contains(&status) {
            continue;
        }
        // Marker empty means "any 2xx is a hit" (`.svn/entries` has no stable header).
        if !marker.is_empty() && !body.contains(marker) {
            continue;
        }
        // A login page returned with 200 for every path would be a false positive.
        if looks_like_login(&body) {
            continue;
        }
        out.push(
            Vuln::new(
                "Exposed Version Control",
                "high",
                &url,
                format!(
                    "{path} returned {status}{}",
                    if marker.is_empty() {
                        String::new()
                    } else {
                        format!(" containing `{marker}`")
                    }
                ),
                "Block dotfile paths at the web server and remove VCS metadata from the document root",
            )
            .tap_extra("path", path),
        );
    }
    out
}

/// Backup/swap/dump files left reachable.
pub async fn check_backup_files(http: &HttpClient, target: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let mut candidates: Vec<String> = Vec::new();
    // Derive `<page>.bak` style names from the target's own last path segment.
    if let Ok(u) = Url::parse(target) {
        let last = u
            .path_segments()
            .and_then(|mut s| s.rfind(|seg| !seg.is_empty()))
            .unwrap_or("index");
        let last = if last.contains('.') {
            last
        } else {
            "index.php"
        };
        for suffix in BACKUP_SUFFIXES {
            candidates.push(format!("/{last}{suffix}"));
        }
    }
    candidates.extend(DUMP_PATHS.iter().map(|p| (*p).to_string()));

    for path in candidates {
        let Some(url) = origin_join(target, &path) else {
            continue;
        };
        let Some((status, body)) = probe(http, &url).await else {
            continue;
        };
        if !(200..300).contains(&status) || body.trim().is_empty() || looks_like_login(&body) {
            continue;
        }
        // A backup is binary-ish or SQL; an HTML page is usually a soft 404.
        if body.contains("<!DOCTYPE") || body.contains("<html") {
            continue;
        }
        let severity = if path.starts_with("/.env") || path.ends_with(".sql") {
            "critical"
        } else {
            "high"
        };
        out.push(
            Vuln::new(
                "Exposed Backup/Leftover File",
                severity,
                &url,
                format!("{path} returned {status} with {} bytes", body.len()),
                "Remove backup files from the document root and deny these suffixes at the web server",
            )
            .tap_extra("path", &path),
        );
    }
    out
}

/// JavaScript source maps referenced by the page body but publicly fetchable.
pub async fn check_source_map_leak(http: &HttpClient, target: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let Ok(resp) = http.get(target, None).await else {
        return out;
    };
    let maps = extract_source_maps(&resp.body);
    for map in maps {
        let url = if map.starts_with("http://") || map.starts_with("https://") {
            map.clone()
        } else {
            match origin_join(target, &format!("/{}", map.trim_start_matches('/'))) {
                Some(u) => u,
                None => continue,
            }
        };
        let Some((status, body)) = probe(http, &url).await else {
            continue;
        };
        if !(200..300).contains(&status) || !body.contains("\"sources\"") {
            continue;
        }
        out.push(
            Vuln::new(
                "Source Map Exposed",
                "medium",
                &url,
                format!("source map reachable ({status}) exposing `sources`"),
                "Serve source maps only to internal build tooling, or strip sourceMappingURL in release bundles",
            )
            .tap_extra("map", &map),
        );
    }
    out
}

/// Directory listing enabled on common upload/static paths.
pub async fn check_directory_listing(http: &HttpClient, target: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for path in LISTING_PATHS {
        let Some(url) = origin_join(target, path) else {
            continue;
        };
        let Some((status, body)) = probe(http, &url).await else {
            continue;
        };
        if !(200..300).contains(&status) || !is_directory_listing(&body) {
            continue;
        }
        out.push(
            Vuln::new(
                "Directory Listing Enabled",
                "medium",
                &url,
                format!("{path} returned a directory index"),
                "Disable autoindex (nginx `autoindex off`, Apache `Options -Indexes`)",
            )
            .tap_extra("path", path),
        );
    }
    out
}

/// API description documents reachable without authentication.
pub async fn check_api_schema_exposure(http: &HttpClient, target: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for path in API_DOC_PATHS {
        let Some(url) = origin_join(target, path) else {
            continue;
        };
        let Some((status, body)) = probe(http, &url).await else {
            continue;
        };
        if !(200..300).contains(&status) {
            continue;
        }
        let is_doc = body.contains("\"swagger\"")
            || body.contains("\"openapi\"")
            || (path.ends_with("/graphql") && body.contains("\"data\""));
        if !is_doc {
            continue;
        }
        out.push(
            Vuln::new(
                "API Schema Exposed",
                "low",
                &url,
                format!("{path} returned a machine-readable API description"),
                "Require authentication for API docs, or publish them only to internal consumers",
            )
            .tap_extra("path", path),
        );
    }
    out
}

/// Extract `sourceMappingURL=` targets from JS/HTML text.
pub fn extract_source_maps(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in body.split(SOURCE_MAP_MARKER).skip(1) {
        let target: String = chunk
            .trim_start()
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != '*')
            .collect();
        if target.ends_with(".map") && !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// Heuristic: a listing page enumerates links to sibling files.
pub fn is_directory_listing(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("index of /") || lower.contains("<title>directory listing")
}

/// Heuristic: the body is a login form, i.e. the server answers 200 for any path.
pub fn looks_like_login(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    (lower.contains("type=\"password\"") || lower.contains("type='password'"))
        && (lower.contains("<form"))
}

trait TapExtra {
    fn tap_extra(self, key: &str, value: &str) -> Self;
}

impl TapExtra for Vuln {
    fn tap_extra(mut self, key: &str, value: &str) -> Self {
        self.extra.insert(key.to_string(), serde_json::json!(value));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_join_ignores_target_path_and_query() {
        let got = origin_join("https://a.example/app/page?id=1", "/.git/config").unwrap();
        assert_eq!(got, "https://a.example/.git/config");
    }

    #[test]
    fn origin_join_rejects_non_url() {
        assert!(origin_join("not a url", "/.git/config").is_none());
    }

    #[test]
    fn extracts_source_map_targets() {
        let body = r#"
            //# sourceMappingURL=app.bundle.js.map
            /*# sourceMappingURL=/static/vendors.js.map */
            //# sourceMappingURL=https://cdn.example/x.js.map
            //# sourceMappingURL=data:application/json;base64,AAAA
        "#;
        let got = extract_source_maps(body);
        assert_eq!(
            got,
            vec![
                "app.bundle.js.map",
                "/static/vendors.js.map",
                "https://cdn.example/x.js.map"
            ]
        );
    }

    #[test]
    fn ignores_non_map_references() {
        let got = extract_source_maps("//# sourceMappingURL=app.js");
        assert!(got.is_empty());
    }

    #[test]
    fn recognises_directory_listing() {
        assert!(is_directory_listing("<title>Index of /uploads</title>"));
        assert!(is_directory_listing("<h1>INDEX OF /FILES</h1>"));
        assert!(!is_directory_listing("<title>App</title>"));
    }

    #[test]
    fn recognises_login_pages() {
        assert!(looks_like_login(
            r#"<form action="/login"><input type="password" name="p"></form>"#
        ));
        assert!(!looks_like_login(
            r#"<form action="/q"><input name="q"></form>"#
        ));
        assert!(!looks_like_login("plain body"));
    }
}
