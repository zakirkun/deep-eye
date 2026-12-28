//! TLS certificate inspection.
//!
//! Parses X.509 DER (and PEM wrapping it) directly: no crypto dependency is
//! added. The parser reads the fields a posture review needs (validity, subject
//! alternative names, signature algorithm, RSA modulus size, basic
//! constraints). It is deliberately lenient: malformed structures yield
//! `None` rather than panics.

use crate::defense::finding;
use crate::findings::Vuln;
use serde::Serialize;

/// Decoded certificate facts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CertificateInfo {
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: u64,
    pub not_after: u64,
    pub not_before_rfc3339: String,
    pub not_after_rfc3339: String,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<usize>,
    pub san_dns: Vec<String>,
    pub is_ca: bool,
    pub self_signed: bool,
}

impl CertificateInfo {
    /// Days between notBefore and notAfter.
    pub fn validity_days(&self) -> u64 {
        self.not_after.saturating_sub(self.not_before) / 86_400
    }

    /// Whether any SAN (or the subject CN) matches `host`, honoring a single
    /// leading `*.` wildcard.
    pub fn matches_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let candidates = if self.san_dns.is_empty() {
            self.subject_cn().into_iter().collect::<Vec<_>>()
        } else {
            self.san_dns.clone()
        };
        candidates.iter().any(|n| dns_name_matches(n, &host))
    }

    fn subject_cn(&self) -> Option<String> {
        self.subject.as_ref().and_then(|s| cn_of(s))
    }
}

fn cn_of(name: &str) -> Option<String> {
    name.split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("CN=").map(str::to_string))
}

fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        host.split_once('.')
            .is_some_and(|(_, rest)| rest == suffix && !host.starts_with('.'))
    } else {
        p == host
    }
}

// ---------------------------------------------------------------------------
// DER primitives
// ---------------------------------------------------------------------------

/// One TLV: returns `(tag, value, rest)`.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&len0, mut rest) = rest.split_first()?;
    let len = if len0 & 0x80 == 0 {
        len0 as usize
    } else {
        let n = (len0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let mut l = 0usize;
        for &x in &rest[..n] {
            l = (l << 8) | x as usize;
        }
        rest = &rest[n..];
        l
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// OID encodings (without the leading tag/length).
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

fn sig_alg_name(oid: &[u8]) -> String {
    let name = match oid {
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04] => "md5WithRSAEncryption",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05] => "sha1WithRSAEncryption",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B] => "sha256WithRSAEncryption",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C] => "sha384WithRSAEncryption",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D] => "sha512WithRSAEncryption",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02] => "ecdsa-with-SHA256",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03] => "ecdsa-with-SHA384",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04] => "ecdsa-with-SHA512",
        _ => "unknown",
    };
    name.to_string()
}

fn pk_alg_name(oid: &[u8]) -> String {
    if oid == OID_RSA {
        "RSA".into()
    } else if oid == OID_EC {
        "EC".into()
    } else {
        "unknown".into()
    }
}

/// Extract the CN from a DER Name (content of the SEQUENCE).
fn parse_name(content: &[u8]) -> Option<String> {
    let mut rest = content;
    while let Some((tag, val, r)) = tlv(rest) {
        rest = r;
        if tag != 0x31 {
            continue;
        }
        let mut inner = val;
        while let Some((t2, v2, r2)) = tlv(inner) {
            inner = r2;
            if t2 != 0x30 {
                continue;
            }
            if let Some((0x06, oid, after)) = tlv(v2) {
                if oid == OID_CN {
                    if let Some((_, v3, _)) = tlv(after) {
                        return Some(String::from_utf8_lossy(v3).into_owned());
                    }
                }
            }
        }
    }
    None
}

/// Parse a UTCTime (0x17) or GeneralizedTime (0x18) into Unix seconds.
fn parse_time(tag: u8, val: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(val).ok()?;
    let (year, rest): (i64, &str) = if tag == 0x17 {
        let yy: i64 = s.get(0..2)?.parse().ok()?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
    } else {
        (s.get(0..4)?.parse().ok()?, s.get(4..)?)
    };
    let mo: u64 = rest.get(0..2)?.parse().ok()?;
    let d: u64 = rest.get(2..4)?.parse().ok()?;
    let h: u64 = rest.get(4..6)?.parse().ok()?;
    let mi: u64 = rest.get(6..8)?.parse().ok()?;
    let se: u64 = rest.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(year, mo, d) as u64 * 86_400 + h * 3600 + mi * 60 + se)
}

fn days_from_civil(y: i64, m: u64, d: u64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u64, u64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u64;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u64;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Format Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn rsa_bits(bit_string: &[u8]) -> Option<usize> {
    // BIT STRING value: unused-bits octet then DER RSAPublicKey.
    let der = bit_string.get(1..)?;
    let (0x30, seq, _) = tlv(der)? else {
        return None;
    };
    let (0x02, modulus, _) = tlv(seq)? else {
        return None;
    };
    let m = modulus.strip_prefix(&[0u8]).unwrap_or(modulus);
    let first = *m.first()?;
    Some((m.len() - 1) * 8 + (8 - first.leading_zeros() as usize))
}

/// Parse a DER-encoded certificate.
pub fn inspect_der(der: &[u8]) -> Option<CertificateInfo> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, rest) = tlv(cert)? else {
        return None;
    };
    // Outer signature algorithm.
    let (0x30, sig_alg, _) = tlv(rest)? else {
        return None;
    };
    let sig_oid = tlv(sig_alg)?.1;

    // Sequence of TBSCertificate fields; the version [0] is optional.
    let mut fields = Vec::new();
    let mut rest = tbs;
    while let Some((tag, val, r)) = tlv(rest) {
        rest = r;
        fields.push((tag, val));
    }
    let mut idx = 0;
    if fields.first().is_some_and(|(tag, _)| *tag == 0xA0) {
        idx += 1; // version
    }
    let get = |i: usize| fields.get(i).map(|(_, v)| *v);
    let _serial = get(idx)?;
    let _tbs_sig_alg = get(idx + 1)?;
    let issuer_der = get(idx + 2)?;
    let validity_der = get(idx + 3)?;
    let subject_der = get(idx + 4)?;
    let spki = get(idx + 5)?;

    let issuer = parse_name(issuer_der);
    let subject = parse_name(subject_der);

    let v = validity_der;
    let (t1, nb, v) = tlv(v)?;
    let (t2, na, _) = tlv(v)?;
    let not_before = parse_time(t1, nb)?;
    let not_after = parse_time(t2, na)?;

    let (0x30, spki_alg, spki_rest) = tlv(spki)? else {
        return None;
    };
    let pk_oid = tlv(spki_alg)?.1;
    let (0x03, bitstr, _) = tlv(spki_rest)? else {
        return None;
    };
    let public_key_algorithm = pk_alg_name(pk_oid);
    let public_key_bits = if pk_oid == OID_RSA {
        rsa_bits(bitstr)
    } else {
        None
    };

    // Extensions are the remaining [3] context tag.
    let mut san_dns = Vec::new();
    let mut is_ca = false;
    for &(tag, val) in fields.iter().skip(idx) {
        if tag != 0xA3 {
            continue;
        }
        if let Some((0x30, exts, _)) = tlv(val) {
            let mut exts = exts;
            while let Some((0x30, ext, r2)) = tlv(exts) {
                exts = r2;
                let Some((0x06, oid, after)) = tlv(ext) else {
                    continue;
                };
                let mut after = after;
                if let Some((0x01, _, r3)) = tlv(after) {
                    after = r3;
                }
                let Some((0x04, extn, _)) = tlv(after) else {
                    continue;
                };
                if oid == OID_SAN {
                    if let Some((0x30, names, _)) = tlv(extn) {
                        let mut names = names;
                        while let Some((t, v, r4)) = tlv(names) {
                            names = r4;
                            if t == 0x82 {
                                san_dns.push(String::from_utf8_lossy(v).into_owned());
                            }
                        }
                    }
                } else if oid == OID_BASIC_CONSTRAINTS {
                    if let Some((0x30, bc, _)) = tlv(extn) {
                        if let Some((0x01, b, _)) = tlv(bc) {
                            is_ca = b.first().is_some_and(|x| *x != 0);
                        }
                    }
                }
            }
        }
    }

    let self_signed = subject.is_some() && subject == issuer;
    Some(CertificateInfo {
        subject,
        issuer,
        not_before,
        not_after,
        not_before_rfc3339: rfc3339(not_before),
        not_after_rfc3339: rfc3339(not_after),
        signature_algorithm: sig_alg_name(sig_oid),
        public_key_algorithm,
        public_key_bits,
        san_dns,
        is_ca,
        self_signed,
    })
}

/// Minimal base64 decoder for PEM payloads.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in input.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Decode the first PEM block in `pem` and inspect it.
pub fn inspect_pem(pem: &str) -> Option<CertificateInfo> {
    let body: String = pem
        .lines()
        .skip_while(|l| !l.contains("BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.contains("END CERTIFICATE"))
        .collect();
    let der = base64_decode(&body)?;
    inspect_der(&der)
}

// ---------------------------------------------------------------------------
// Posture checks
// ---------------------------------------------------------------------------

const DAY: u64 = 86_400;

/// Check a certificate against a clock (`now`, Unix seconds) and optional
/// expected hostname.
pub fn analyze_info(info: &CertificateInfo, expected_host: Option<&str>, now: u64) -> Vec<Vuln> {
    let mut out = Vec::new();
    let target = expected_host
        .map(|h| format!("tls://{h}"))
        .unwrap_or_else(|| "tls://certificate".into());

    if info.not_after <= now {
        out.push(finding(
            "tls.expired",
            "high",
            &target,
            format!("Certificate expired at {}", info.not_after_rfc3339),
            "Renew the certificate and automate renewal (ACME)",
        ));
    } else if info.not_after - now < 30 * DAY {
        out.push(finding(
            "tls.expiring_soon",
            "low",
            &target,
            format!("Expires {}", info.not_after_rfc3339),
            "Renew before expiry; verify automated renewal",
        ));
    }
    if info.not_before > now {
        out.push(finding(
            "tls.not_yet_valid",
            "medium",
            &target,
            format!("notBefore {} is in the future", info.not_before_rfc3339),
            "Check the issuing system's clock",
        ));
    }

    let sig = info.signature_algorithm.to_ascii_lowercase();
    if sig.contains("sha1") || sig.contains("md5") {
        out.push(finding(
            "tls.weak_signature",
            "high",
            &target,
            format!("Signature algorithm {}", info.signature_algorithm),
            "Reissue with SHA-256 or better",
        ));
    }

    match info.public_key_bits {
        Some(bits) if bits < 2048 => out.push(finding(
            "tls.weak_key",
            "high",
            &target,
            format!("RSA key is {bits} bits"),
            "Reissue with an RSA key of at least 2048 bits (4096 preferred) or an EC P-256+ key",
        )),
        Some(bits) if bits < 4096 => out.push(finding(
            "tls.modest_key",
            "info",
            &target,
            format!("RSA key is {bits} bits"),
            "Consider 4096-bit RSA or an EC key",
        )),
        _ => {}
    }

    if info.validity_days() > 398 {
        out.push(finding(
            "tls.long_validity",
            "low",
            &target,
            format!("Validity {} days exceeds 398", info.validity_days()),
            "Keep leaf validity at or below 398 days for browser trust",
        ));
    }

    if info.is_ca {
        out.push(finding(
            "tls.leaf_is_ca",
            "medium",
            &target,
            "basicConstraints cA=TRUE on a presented certificate",
            "Issue end-entity certificates with cA=FALSE; keep CA certs out of the serving chain",
        ));
    }

    if info.self_signed {
        out.push(finding(
            "tls.self_signed",
            "low",
            &target,
            format!(
                "Subject equals issuer ({})",
                info.subject.as_deref().unwrap_or("?")
            ),
            "Use a certificate issued by a trusted CA for public services",
        ));
    }

    if let Some(host) = expected_host {
        if !info.matches_host(host) {
            out.push(finding(
                "tls.hostname_mismatch",
                "high",
                &target,
                format!(
                    "Host {host} not covered; SAN={:?} subject={}",
                    info.san_dns,
                    info.subject.as_deref().unwrap_or("?")
                ),
                "Reissue with a SAN covering the served hostname",
            ));
        }
    }

    out
}

/// Inspect DER and analyze. Returns `None` when the certificate cannot be
/// parsed.
pub fn analyze_der(der: &[u8], expected_host: Option<&str>, now: u64) -> Option<Vec<Vuln>> {
    inspect_der(der).map(|info| analyze_info(&info, expected_host, now))
}

/// Inspect PEM and analyze.
pub fn analyze_pem(pem: &str, expected_host: Option<&str>, now: u64) -> Option<Vec<Vuln>> {
    inspect_pem(pem).map(|info| analyze_info(&info, expected_host, now))
}

/// Current Unix time.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
