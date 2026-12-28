//! Secret redaction helpers used by logs, reports, and error messages.

use regex::Regex;
use std::fmt;
use std::sync::OnceLock;

/// Marker substituted for any detected credential.
pub const REDACTED: &str = "[REDACTED]";

/// Redacts common secret shapes (bearer tokens, API-key prefixes, key=value pairs).
pub fn redact_secrets(input: &str) -> String {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            // Authorization: Bearer <token>
            r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}",
            // Known provider key prefixes
            r"\b(?:sk|ovx|pk|rk)-[A-Za-z0-9_-]{8,}\b",
            r"\bovx_(?:live|test)_[A-Za-z0-9_-]{8,}\b",
            r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
            r"\bAIza[0-9A-Za-z_-]{20,}\b",
            r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
            // key=value or key: value assignments
            r#"(?i)\b(api[_-]?key|secret|token|password|passwd|authorization)\s*[:=]\s*['"]?[^\s'"&,;}]{6,}"#,
        ]
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect()
    });

    let mut out = input.to_string();
    for (idx, re) in patterns.iter().enumerate() {
        // Pattern 0 has a capture group for the "Bearer " prefix.
        if idx == 0 {
            out = re
                .replace_all(&out, |caps: &regex::Captures| {
                    format!("{}{}", &caps[1], REDACTED)
                })
                .into_owned();
        } else if idx >= 6 {
            out = re
                .replace_all(&out, |caps: &regex::Captures| {
                    let full = &caps[0];
                    if let Some(pos) = full.find([':', '=']) {
                        format!("{}{}{}", &full[..=pos], " ", REDACTED)
                    } else {
                        REDACTED.to_string()
                    }
                })
                .into_owned();
        } else {
            out = re.replace_all(&out, REDACTED).into_owned();
        }
    }
    out
}

/// Stateful redactor that also knows the exact active API key(s) and can mask any
/// occurrence, regardless of shape (useful for short or custom keys).
#[derive(Clone, Default)]
pub struct SecretRedactor {
    secrets: Vec<String>,
}

impl fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRedactor")
            .field(
                "secrets",
                &format_args!("<{} redacted>", self.secrets.len()),
            )
            .finish()
    }
}

impl SecretRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, secret: impl AsRef<str>) {
        let trimmed = secret.as_ref().trim();
        if trimmed.len() >= 4 && !self.secrets.iter().any(|s| s == trimmed) {
            self.secrets.push(trimmed.to_string());
            // Longest first so overlapping secrets are fully masked.
            self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
    }

    pub fn redact(&self, input: &str) -> String {
        let mut out = redact_secrets(input);
        for secret in &self.secrets {
            if !secret.is_empty() {
                out = out.replace(secret, REDACTED);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bare_keys_and_assignments() {
        let raw = "Authorization: Bearer abcdefgh12345678 and api_key=supersecretvalue";
        let red = redact_secrets(raw);
        assert!(!red.contains("abcdefgh12345678"));
        assert!(!red.contains("supersecretvalue"));
        assert!(red.contains(REDACTED));
    }

    #[test]
    fn redactor_masks_registered_secret_even_if_short() {
        let mut r = SecretRedactor::new();
        r.register("xyz12345");
        assert_eq!(
            r.redact("token is xyz12345 here"),
            "token is [REDACTED] here"
        );
    }

    #[test]
    fn debug_does_not_expose_registered_secrets() {
        let mut r = SecretRedactor::new();
        r.register("xyz12345");
        let normal = format!("{r:?}");
        let pretty = format!("{r:#?}");
        for out in [normal, pretty] {
            assert!(!out.contains("xyz12345"));
            assert!(out.contains("1 redacted"));
        }
    }

    #[test]
    fn redacts_orvex_prefixed_key() {
        let raw = "using ovx_live_abcdef1234567890 for calls";
        let red = redact_secrets(raw);
        assert!(!red.contains("ovx_live_abcdef1234567890"));
    }
}
