//! Tolerant version comparison for vendor / CPE version strings.
//!
//! CPE versions are vendor strings, not semver. Tokens are numeric runs and
//! alphabetic runs; separators (`.`, `-`, `_`, `~`, ...) are ignored and
//! build metadata after `+` is dropped. Trailing zero tokens are trimmed so
//! `1.0` equals `1.0.0`. Pre-release words (`rc`, `alpha`, `beta`, ...) sort
//! below absence, post-release words (`p`, `patch`, `sp`, ...) above it.
//! A numeric token always sorts above a word token at the same position.

use std::cmp::Ordering;

/// Version comparison schemes supported by the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionScheme {
    /// Vendor/CPE tolerant comparison (existing `compare_versions`).
    Generic,
    /// Semantic Versioning 2.0.0.
    Semver,
    /// Python PEP 440.
    Pep440,
    /// Debian dpkg version.
    Debian,
}

/// Three-way version comparison that can refuse to guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionOrder {
    Less,
    Equal,
    Greater,
    Unknown,
}

impl From<Ordering> for VersionOrder {
    fn from(o: Ordering) -> Self {
        match o {
            Ordering::Less => VersionOrder::Less,
            Ordering::Equal => VersionOrder::Equal,
            Ordering::Greater => VersionOrder::Greater,
        }
    }
}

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

/// Compare two version strings with the given scheme. Values that the scheme
/// cannot parse — and any empty input — return `VersionOrder::Unknown`.
pub fn compare_in(scheme: VersionScheme, a: &str, b: &str) -> VersionOrder {
    let a = a.trim();
    let b = b.trim();
    if a.is_empty() || b.is_empty() {
        return VersionOrder::Unknown;
    }
    match scheme {
        VersionScheme::Generic => VersionOrder::from(compare_versions(a, b)),
        VersionScheme::Semver => compare_semver(a, b),
        VersionScheme::Pep440 => compare_pep440(a, b),
        VersionScheme::Debian => compare_debian(a, b),
    }
}

fn parse_semver(s: &str) -> Option<(u64, u64, u64, Vec<SemverPre>)> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let s = s.split('+').next().unwrap_or(s);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let mut pres = Vec::new();
    if let Some(pre) = pre {
        if pre.is_empty() {
            return None;
        }
        for ident in pre.split('.') {
            if ident.is_empty() {
                return None;
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                pres.push(SemverPre::Num(ident.parse().ok()?));
            } else if ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                pres.push(SemverPre::Text(ident.to_string()));
            } else {
                return None;
            }
        }
    }
    Some((major, minor, patch, pres))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SemverPre {
    Num(u64),
    Text(String),
}

/// Semantic Versioning 2.0.0 comparison. Requires `major.minor.patch`.
pub fn compare_semver(a: &str, b: &str) -> VersionOrder {
    let (Some((a0, a1, a2, ap)), Some((b0, b1, b2, bp))) = (parse_semver(a), parse_semver(b))
    else {
        return VersionOrder::Unknown;
    };
    let ord = (a0, a1, a2)
        .cmp(&(b0, b1, b2))
        .then_with(|| match (ap.is_empty(), bp.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (x, y) in ap.iter().zip(bp.iter()) {
                    let c = match (x, y) {
                        (SemverPre::Num(n), SemverPre::Num(m)) => n.cmp(m),
                        (SemverPre::Num(_), SemverPre::Text(_)) => Ordering::Less,
                        (SemverPre::Text(_), SemverPre::Num(_)) => Ordering::Greater,
                        (SemverPre::Text(s), SemverPre::Text(t)) => s.cmp(t),
                    };
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                ap.len().cmp(&bp.len())
            }
        });
    VersionOrder::from(ord)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PepPreKind {
    A,
    B,
    Rc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pep440 {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(PepPreKind, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    local: Option<Vec<PepLocal>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PepLocal {
    Num(u64),
    Text(String),
}

impl Pep440 {
    fn parse(s: &str) -> Option<Self> {
        let lower = s.trim().to_ascii_lowercase();
        let lower = lower.strip_prefix('v').unwrap_or(&lower);
        let (epoch, rest) = match lower.split_once('!') {
            Some((e, r)) => (e.parse().ok()?, r),
            None => (0, lower),
        };
        let (head, local_raw) = match rest.split_once('+') {
            Some((h, l)) => (h, Some(l)),
            None => (rest, None),
        };
        // Release segments: leading digits separated by `.` or `-`/`_`.
        let bytes = head.as_bytes();
        let mut end = 0;
        let mut release = Vec::new();
        loop {
            let start = end;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end == start {
                break;
            }
            release.push(head[start..end].parse().ok()?);
            if end < bytes.len() && matches!(bytes[end], b'.' | b'-' | b'_') {
                end += 1;
            } else {
                break;
            }
        }
        if release.is_empty() {
            return None;
        }
        let mut rest = &head[end..];

        let mut pre = None;
        let mut post = None;
        let mut dev = None;

        let take_num = |r: &mut &str| -> Option<u64> {
            let s = *r;
            let e = s.bytes().take_while(u8::is_ascii_digit).count();
            if e == 0 {
                return Some(0);
            }
            let n = s[..e].parse().ok()?;
            *r = &s[e..];
            Some(n)
        };
        let strip_sep = |r: &mut &str| {
            while let Some(c) = r.chars().next() {
                if matches!(c, '.' | '-' | '_') {
                    *r = &r[c.len_utf8()..];
                } else {
                    break;
                }
            }
        };

        strip_sep(&mut rest);
        for (tag, kind) in [
            ("alpha", PepPreKind::A),
            ("a", PepPreKind::A),
            ("beta", PepPreKind::B),
            ("b", PepPreKind::B),
            ("preview", PepPreKind::Rc),
            ("pre", PepPreKind::Rc),
            ("rc", PepPreKind::Rc),
            ("c", PepPreKind::Rc),
        ] {
            if let Some(r) = rest.strip_prefix(tag) {
                if r.is_empty()
                    || r.as_bytes()[0].is_ascii_digit()
                    || matches!(r.as_bytes()[0], b'.' | b'-' | b'_')
                {
                    rest = r;
                    strip_sep(&mut rest);
                    pre = Some((kind, take_num(&mut rest)?));
                    break;
                }
            }
        }
        if rest.starts_with("post") || rest.starts_with("rev") || rest.starts_with('r') {
            let tag = if let Some(r) = rest.strip_prefix("post") {
                r
            } else if let Some(r) = rest.strip_prefix("rev") {
                r
            } else {
                &rest[1..]
            };
            rest = tag;
            strip_sep(&mut rest);
            post = Some(take_num(&mut rest)?);
        }
        if let Some(r) = rest.strip_prefix("dev") {
            rest = r;
            strip_sep(&mut rest);
            dev = Some(take_num(&mut rest)?);
        }
        if !rest.is_empty() {
            return None;
        }
        let local = match local_raw {
            None => None,
            Some(l) => {
                if l.is_empty() {
                    return None;
                }
                let mut segs = Vec::new();
                for part in l.split(['.', '-', '_']) {
                    if part.is_empty() {
                        return None;
                    }
                    if part.bytes().all(|b| b.is_ascii_digit()) {
                        segs.push(PepLocal::Num(part.parse().ok()?));
                    } else {
                        segs.push(PepLocal::Text(part.to_string()));
                    }
                }
                Some(segs)
            }
        };
        Some(Pep440 {
            epoch,
            release,
            pre,
            post,
            dev,
            local,
        })
    }

    fn cmp_key(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| {
                let ra = trim_num_zeros(&self.release);
                let rb = trim_num_zeros(&other.release);
                cmp_num_slices(&ra, &rb)
            })
            .then_with(|| self.pre_key().cmp(&other.pre_key()))
            .then_with(|| self.post.cmp(&other.post))
            .then_with(|| cmp_local(self.local.as_deref(), other.local.as_deref()))
    }

    fn pre_key(&self) -> (i8, u8, u64, u8) {
        match (&self.pre, self.dev.is_some()) {
            (Some((kind, n)), has_dev) => (1, *kind as u8, *n, if has_dev { 0 } else { 1 }),
            (None, true) => (0, 0, 0, 0),
            (None, false) => (2, 0, 0, 0),
        }
    }
}

fn trim_num_zeros(v: &[u64]) -> Vec<u64> {
    let mut out = v.to_vec();
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn cmp_num_slices(a: &[u64], b: &[u64]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

fn cmp_local(a: Option<&[PepLocal]>, b: Option<&[PepLocal]>) -> Ordering {
    fn rank(v: Option<&[PepLocal]>) -> Vec<(i8, u64, String)> {
        match v {
            None => Vec::new(),
            Some(segs) => segs
                .iter()
                .map(|s| match s {
                    PepLocal::Num(n) => (1, *n, String::new()),
                    PepLocal::Text(t) => (0, 0, t.clone()),
                })
                .collect(),
        }
    }
    rank(a).cmp(&rank(b))
}

/// PEP 440 comparison for Python package versions.
pub fn compare_pep440(a: &str, b: &str) -> VersionOrder {
    let (Some(x), Some(y)) = (Pep440::parse(a), Pep440::parse(b)) else {
        return VersionOrder::Unknown;
    };
    // PEP 440 local versions: a version with a local segment sorts after the
    // same version without one only for equal public parts; simplified here.
    VersionOrder::from(x.cmp_key(&y))
}

struct DebianVersion<'a> {
    epoch: u64,
    upstream: &'a str,
    revision: &'a str,
}

impl<'a> DebianVersion<'a> {
    fn parse(s: &'a str) -> Option<Self> {
        let (epoch, rest) = match s.split_once(':') {
            Some((e, r)) => (e.parse().ok()?, r),
            None => (0, s),
        };
        if rest.is_empty() {
            return None;
        }
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((u, r)) => (u, r),
            None => (rest, ""),
        };
        if upstream.is_empty() {
            return None;
        }
        Some(DebianVersion {
            epoch,
            upstream,
            revision,
        })
    }
}

fn deb_order(c: char) -> i32 {
    match c {
        '~' => -1,
        c if c.is_ascii_alphabetic() => c as i32,
        c => c as i32 + 256,
    }
}

fn deb_cmp_part(a: &str, b: &str) -> Ordering {
    let mut ai = 0;
    let mut bi = 0;
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    loop {
        // Non-digit run comparison.
        while (ai < ab.len() && !ab[ai].is_ascii_digit())
            || (bi < bb.len() && !bb[bi].is_ascii_digit())
        {
            let ca = ai < ab.len() && !ab[ai].is_ascii_digit();
            let cb = bi < bb.len() && !bb[bi].is_ascii_digit();
            let oa = if ca { deb_order(ab[ai] as char) } else { 0 };
            let ob = if cb { deb_order(bb[bi] as char) } else { 0 };
            if oa != ob {
                return oa.cmp(&ob);
            }
            if ca {
                ai += 1;
            }
            if cb {
                bi += 1;
            }
        }
        // Digit run comparison, ignoring leading zeros.
        let sa = ai;
        while ai < ab.len() && ab[ai].is_ascii_digit() {
            ai += 1;
        }
        let sb = bi;
        while bi < bb.len() && bb[bi].is_ascii_digit() {
            bi += 1;
        }
        let da = a[sa..ai].trim_start_matches('0');
        let db = b[sb..bi].trim_start_matches('0');
        let ord = da
            .len()
            .cmp(&db.len())
            .then_with(|| da.as_bytes().cmp(db.as_bytes()));
        if ord != Ordering::Equal {
            return ord;
        }
        if ai >= ab.len() && bi >= bb.len() {
            return Ordering::Equal;
        }
    }
}

/// Debian dpkg version comparison (`[epoch:]upstream[-revision]`).
pub fn compare_debian(a: &str, b: &str) -> VersionOrder {
    let (Some(x), Some(y)) = (DebianVersion::parse(a), DebianVersion::parse(b)) else {
        return VersionOrder::Unknown;
    };
    VersionOrder::from(
        x.epoch
            .cmp(&y.epoch)
            .then_with(|| deb_cmp_part(x.upstream, y.upstream))
            .then_with(|| deb_cmp_part(x.revision, y.revision)),
    )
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

    #[test]
    fn semver_scheme() {
        assert_eq!(
            compare_in(VersionScheme::Semver, "1.2.3", "1.10.0"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Semver, "1.0.0-rc.1", "1.0.0"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Semver, "1.0.0-alpha.1", "1.0.0-alpha.beta"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Semver, "1.0.0+build.1", "1.0.0+build.2"),
            VersionOrder::Equal
        );
        assert_eq!(
            compare_in(VersionScheme::Semver, "1.2.3", "1.2"),
            VersionOrder::Unknown
        );
        assert_eq!(
            compare_in(VersionScheme::Semver, "not-a-version", "1.2.3"),
            VersionOrder::Unknown
        );
        assert_eq!(
            compare_in(VersionScheme::Semver, "", "1.2.3"),
            VersionOrder::Unknown
        );
    }

    #[test]
    fn pep440_scheme() {
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.2.3", "1.10.0"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0rc1", "1.0"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0", "1.0.post1"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0.dev1", "1.0a1"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0a1", "1.0b1"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0b1", "1.0rc1"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0.post1", "1.0"),
            VersionOrder::Greater
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1!1.0", "2.0"),
            VersionOrder::Greater
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0", "garbage!!"),
            VersionOrder::Unknown
        );
        assert_eq!(
            compare_in(VersionScheme::Pep440, "1.0", "1.0.0"),
            VersionOrder::Equal
        );
    }

    #[test]
    fn debian_scheme() {
        assert_eq!(
            compare_in(VersionScheme::Debian, "1:1.0-1", "1:1.0-2"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Debian, "1.0-1", "1.0-2"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Debian, "1.0~rc1", "1.0"),
            VersionOrder::Less
        );
        assert_eq!(
            compare_in(VersionScheme::Debian, "2:1.0", "1:9.9"),
            VersionOrder::Greater
        );
        assert_eq!(
            compare_in(VersionScheme::Debian, "1.0", "bogus:ver"),
            VersionOrder::Unknown
        );
        assert_eq!(
            compare_in(VersionScheme::Debian, "1:1.0-1", "1:1.0-1"),
            VersionOrder::Equal
        );
    }

    #[test]
    fn unparseable_never_panics() {
        for scheme in [
            VersionScheme::Generic,
            VersionScheme::Semver,
            VersionScheme::Pep440,
            VersionScheme::Debian,
        ] {
            for bad in [
                "",
                " ",
                "??",
                "\u{0}\u{1}",
                "::::",
                "1.0.0-",
                "9999999999999999999999999999",
            ] {
                let ord = compare_in(scheme, bad, "1.0");
                assert!(matches!(
                    ord,
                    VersionOrder::Unknown
                        | VersionOrder::Less
                        | VersionOrder::Greater
                        | VersionOrder::Equal
                ));
                let ord = compare_in(scheme, bad, bad);
                assert!(matches!(ord, VersionOrder::Unknown | VersionOrder::Equal));
            }
        }
    }
}
