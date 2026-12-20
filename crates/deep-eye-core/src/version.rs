//! Tolerant version comparison for vendor / CPE version strings.
//!
//! CPE versions are vendor strings, not semver. Tokens are numeric runs and
//! alphabetic runs; separators (`.`, `-`, `_`, `~`, ...) are ignored and
//! build metadata after `+` is dropped. Trailing zero tokens are trimmed so
//! `1.0` equals `1.0.0`. Pre-release words (`rc`, `alpha`, `beta`, ...) sort
//! below absence, post-release words (`p`, `patch`, `sp`, ...) above it.
//! A numeric token always sorts above a word token at the same position.

use std::cmp::Ordering;

const PRE_RELEASE: &[&str] = &[
    "alpha",
    "beta",
    "cr",
    "dev",
    "milestone",
    "pre",
    "preview",
    "rc",
    "snapshot",
];
const POST_RELEASE: &[&str] = &[
    "build", "p", "patch", "pl", "post", "r", "rev", "sp", "update",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Num(u64),
    Word(String),
}

fn tokenize(s: &str) -> Vec<Token> {
    let s = s.split('+').next().unwrap_or(s).to_ascii_lowercase();
    let tokens = tokenize_inner(&s);
    // Tolerate a leading `v` / `version` marker: `v1.2.3` == `1.2.3`.
    match tokens.as_slice() {
        [Token::Word(w), Token::Num(_), ..] if w == "v" || w == "version" => tokens[1..].to_vec(),
        _ => tokens,
    }
}

fn tokenize_inner(s: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_digit: Option<bool> = None;
    let flush = |cur: &mut String, digit: &mut Option<bool>, out: &mut Vec<Token>| {
        if cur.is_empty() {
            return;
        }
        let tok = if *digit == Some(true) {
            cur.parse::<u64>()
                .map(Token::Num)
                .unwrap_or_else(|_| Token::Word(cur.clone()))
        } else {
            Token::Word(cur.clone())
        };
        out.push(tok);
        cur.clear();
        *digit = None;
    };
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            let d = c.is_ascii_digit();
            if cur_digit.is_some() && cur_digit != Some(d) {
                flush(&mut cur, &mut cur_digit, &mut out);
            }
            cur_digit = Some(d);
            cur.push(c);
        } else {
            flush(&mut cur, &mut cur_digit, &mut out);
        }
    }
    flush(&mut cur, &mut cur_digit, &mut out);
    out
}

fn trim_trailing_zeros(mut tokens: Vec<Token>) -> Vec<Token> {
    while matches!(tokens.last(), Some(Token::Num(0))) {
        tokens.pop();
    }
    tokens
}

fn classify(t: &Token) -> i8 {
    match t {
        Token::Word(w) if PRE_RELEASE.contains(&w.as_str()) => -1,
        Token::Word(w) if POST_RELEASE.contains(&w.as_str()) => 1,
        _ => 0,
    }
}

fn cmp_token(a: &Token, b: &Token) -> Ordering {
    match (a, b) {
        (Token::Num(x), Token::Num(y)) => x.cmp(y),
        (Token::Word(x), Token::Word(y)) => classify(a).cmp(&classify(b)).then_with(|| x.cmp(y)),
        (Token::Num(_), Token::Word(_)) => Ordering::Greater,
        (Token::Word(_), Token::Num(_)) => Ordering::Less,
    }
}

/// True when the remaining tokens only describe a pre-release
/// (`1.0.0-rc1`), so the version without them is greater.
fn rest_is_prerelease(rest: &[Token]) -> bool {
    for t in rest {
        match t {
            Token::Num(0) => continue,
            Token::Num(_) => return false,
            Token::Word(w) if PRE_RELEASE.contains(&w.as_str()) => return true,
            Token::Word(_) => return false,
        }
    }
    true
}

/// Compare two version strings tolerantly. Deterministic and total.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let ta = trim_trailing_zeros(tokenize(a));
    let tb = trim_trailing_zeros(tokenize(b));
    let mut i = 0;
    loop {
        match (ta.get(i), tb.get(i)) {
            (None, None) => return Ordering::Equal,
            (Some(_), None) => {
                return if rest_is_prerelease(&ta[i..]) {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (None, Some(_)) => {
                return if rest_is_prerelease(&tb[i..]) {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (Some(x), Some(y)) => match cmp_token(x, y) {
                Ordering::Equal => i += 1,
                ord => return ord,
            },
        }
    }
}

/// A CPE-match style version range. Empty bounds mean "unbounded".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionRange {
    pub start_including: Option<String>,
    pub start_excluding: Option<String>,
    pub end_including: Option<String>,
    pub end_excluding: Option<String>,
}

impl VersionRange {
    pub fn is_unbounded(&self) -> bool {
        self.start_including.is_none()
            && self.start_excluding.is_none()
            && self.end_including.is_none()
            && self.end_excluding.is_none()
    }

    /// True when `version` satisfies every configured bound.
    pub fn contains(&self, version: &str) -> bool {
        if let Some(s) = &self.start_including {
            if compare_versions(version, s) == Ordering::Less {
                return false;
            }
        }
        if let Some(s) = &self.start_excluding {
            if compare_versions(version, s) != Ordering::Greater {
                return false;
            }
        }
        if let Some(e) = &self.end_including {
            if compare_versions(version, e) == Ordering::Greater {
                return false;
            }
        }
        if let Some(e) = &self.end_excluding {
            if compare_versions(version, e) != Ordering::Less {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_segments() {
        assert_eq!(compare_versions("1.2.10", "1.2.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.10", "1.9"), Ordering::Greater);
        assert_eq!(compare_versions("2", "2.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0.1", "1.0.0"), Ordering::Greater);
    }

    #[test]
    fn prerelease_and_postrelease() {
        assert_eq!(compare_versions("1.0.0-rc1", "1.0.0"), Ordering::Less);
        assert_eq!(
            compare_versions("1.0.0-alpha", "1.0.0-beta"),
            Ordering::Less
        );
        assert_eq!(compare_versions("1.0.0", "1.0.0-p1"), Ordering::Less);
        assert_eq!(
            compare_versions("1.0.0-rc2", "1.0.0-rc1"),
            Ordering::Greater
        );
    }

    #[test]
    fn separators_and_metadata_ignored() {
        assert_eq!(compare_versions("1.2.3", "1_2-3"), Ordering::Equal);
        assert_eq!(compare_versions("1.2.3+build.7", "1.2.3"), Ordering::Equal);
        assert_eq!(compare_versions("v1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn range_bounds() {
        let r = VersionRange {
            start_including: Some("1.0".into()),
            end_excluding: Some("1.20".into()),
            ..Default::default()
        };
        assert!(r.contains("1.0"));
        assert!(r.contains("1.19.9"));
        assert!(!r.contains("1.20"));
        assert!(!r.contains("0.9"));
        assert!(VersionRange::default().is_unbounded());
        assert!(VersionRange::default().contains("anything"));
    }
}
