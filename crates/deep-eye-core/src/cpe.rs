//! CPE 2.3 formatted-string parsing and formatting (NISTIR 7695 subset).
//!
//! Pure and offline: no I/O, no network. Only the formatted-string binding is
//! implemented. WFN binding and CPE name matching semantics are a follow-up.

use std::fmt;

/// CPE attribute value meaning ANY.
pub const ANY: &str = "*";
/// CPE attribute value meaning NOT APPLICABLE.
pub const NA: &str = "-";

const ATTR_COUNT: usize = 11;

/// CPE logical part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Application,
    OperatingSystem,
    Hardware,
}

impl Part {
    pub fn as_str(self) -> &'static str {
        match self {
            Part::Application => "a",
            Part::OperatingSystem => "o",
            Part::Hardware => "h",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "a" => Some(Part::Application),
            "o" => Some(Part::OperatingSystem),
            "h" => Some(Part::Hardware),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CpeError {
    #[error("not a CPE 2.3 string: expected prefix `cpe:2.3`")]
    BadPrefix,
    #[error("expected {ATTR_COUNT} attributes after `cpe:2.3`, got {0}")]
    AttributeCount(usize),
    #[error("invalid part `{0}` (expected a, o or h)")]
    BadPart(String),
    #[error("dangling escape at end of CPE string")]
    DanglingEscape,
}

/// A parsed CPE 2.3 formatted string.
///
/// Attribute values are stored unescaped. `*` and `-` are preserved as the
/// ANY / NA sentinels; a literal `*` or `-` cannot be represented (same
/// limitation as most CPE implementations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cpe23 {
    pub part: String,
    pub vendor: String,
    pub product: String,
    pub version: String,
    pub update: String,
    pub edition: String,
    pub language: String,
    pub sw_edition: String,
    pub target_sw: String,
    pub target_hw: String,
    pub other: String,
}

impl Cpe23 {
    /// Build a CPE with the given part/vendor/product/version and ANY elsewhere.
    pub fn new(part: Part, vendor: &str, product: &str, version: &str) -> Self {
        Cpe23 {
            part: part.as_str().to_string(),
            vendor: vendor.to_string(),
            product: product.to_string(),
            version: version.to_string(),
            update: ANY.to_string(),
            edition: ANY.to_string(),
            language: ANY.to_string(),
            sw_edition: ANY.to_string(),
            target_sw: ANY.to_string(),
            target_hw: ANY.to_string(),
            other: ANY.to_string(),
        }
    }

    pub fn part_kind(&self) -> Option<Part> {
        Part::parse(&self.part)
    }

    pub fn parse(s: &str) -> Result<Self, CpeError> {
        let raw = split_raw(s)?;
        if raw.len() < 2 || raw[0] != "cpe" || raw[1] != "2.3" {
            return Err(CpeError::BadPrefix);
        }
        let attrs = &raw[2..];
        if attrs.len() != ATTR_COUNT {
            return Err(CpeError::AttributeCount(attrs.len()));
        }
        let fields: Vec<String> = attrs.iter().map(|r| unescape_field(r)).collect();
        let part = &fields[0];
        if part != ANY && part != NA && Part::parse(part).is_none() {
            return Err(CpeError::BadPart(part.clone()));
        }
        Ok(Cpe23 {
            part: fields[0].clone(),
            vendor: fields[1].clone(),
            product: fields[2].clone(),
            version: fields[3].clone(),
            update: fields[4].clone(),
            edition: fields[5].clone(),
            language: fields[6].clone(),
            sw_edition: fields[7].clone(),
            target_sw: fields[8].clone(),
            target_hw: fields[9].clone(),
            other: fields[10].clone(),
        })
    }

    fn attrs(&self) -> [&str; ATTR_COUNT] {
        [
            &self.part,
            &self.vendor,
            &self.product,
            &self.version,
            &self.update,
            &self.edition,
            &self.language,
            &self.sw_edition,
            &self.target_sw,
            &self.target_hw,
            &self.other,
        ]
    }
}

impl fmt::Display for Cpe23 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cpe:2.3")?;
        for a in self.attrs() {
            f.write_str(":")?;
            f.write_str(&escape_field(a))?;
        }
        Ok(())
    }
}

/// Split on unescaped `:` while keeping escape sequences intact.
fn split_raw(s: &str) -> Result<Vec<String>, CpeError> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.next().ok_or(CpeError::DanglingEscape)?;
                cur.push('\\');
                cur.push(next);
            }
            ':' => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    Ok(fields)
}

fn unescape_field(raw: &str) -> String {
    if raw == ANY || raw == NA {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape_field(value: &str) -> String {
    if value == ANY || value == NA {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c == '\\' || c == ':' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NGINX: &str = "cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*";

    #[test]
    fn parses_standard_cpe() {
        let cpe = Cpe23::parse(NGINX).unwrap();
        assert_eq!(cpe.part_kind(), Some(Part::Application));
        assert_eq!(cpe.vendor, "nginx");
        assert_eq!(cpe.product, "nginx");
        assert_eq!(cpe.version, "1.25.3");
        assert_eq!(cpe.update, ANY);
        assert_eq!(cpe.to_string(), NGINX);
    }

    #[test]
    fn handles_escaped_colon_and_backslash() {
        let raw = r"cpe:2.3:a:vendor:prod\:uct:1.0\\beta:*:*:*:*:*:*:*";
        let cpe = Cpe23::parse(raw).unwrap();
        assert_eq!(cpe.product, "prod:uct");
        assert_eq!(cpe.version, r"1.0\beta");
        assert_eq!(cpe.to_string(), raw);
    }

    #[test]
    fn rejects_bad_prefix_count_part_and_escape() {
        assert_eq!(Cpe23::parse("cpe:2.2:a:x:y:1"), Err(CpeError::BadPrefix));
        assert_eq!(
            Cpe23::parse("cpe:2.3:a:x:y"),
            Err(CpeError::AttributeCount(3))
        );
        assert!(matches!(
            Cpe23::parse("cpe:2.3:z:x:y:1:*:*:*:*:*:*:*"),
            Err(CpeError::BadPart(_))
        ));
        assert_eq!(
            Cpe23::parse(r"cpe:2.3:a:x:y:1\"),
            Err(CpeError::DanglingEscape)
        );
    }

    #[test]
    fn any_and_na_roundtrip() {
        let raw = "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*";
        let cpe = Cpe23::parse(raw).unwrap();
        assert_eq!(cpe.part_kind(), Some(Part::OperatingSystem));
        assert_eq!(cpe.version, NA);
        assert_eq!(cpe.to_string(), raw);
    }

    #[test]
    fn new_fills_any() {
        let cpe = Cpe23::new(Part::Application, "apache", "tomcat", "9.0.1");
        assert_eq!(cpe.target_sw, ANY);
        assert_eq!(
            cpe.to_string(),
            "cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*"
        );
    }
}
