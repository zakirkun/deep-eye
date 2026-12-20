//! Minimal UTC timestamp utility replacing unmaintained chrono.
//! Serializes as RFC3339-like string; format matches `YYYY-MM-DDTHH:MM:SSZ`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Timestamp {
    pub unix_secs: i64,
}

impl Timestamp {
    pub fn now() -> Self {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self { unix_secs: secs }
    }

    pub fn from_unix_secs(secs: i64) -> Self {
        Self { unix_secs: secs }
    }

    pub fn parse_rfc3339(s: &str) -> Option<Self> {
        let s = s.trim();
        // YYYY-MM-DDTHH:MM:SS(.frac)?(Z|+00:00)
        if s.len() < 20 || &s[4..5] != "-" || &s[7..8] != "-" || &s[10..11] != "T" {
            return None;
        }
        let year: i64 = s[0..4].parse().ok()?;
        let month: i64 = s[5..7].parse().ok()?;
        let day: i64 = s[8..10].parse().ok()?;
        let hour: i64 = s[11..13].parse().ok()?;
        let min: i64 = s[14..16].parse().ok()?;
        let sec: i64 = s[17..19].parse().ok()?;
        // days since epoch via civil calendar algorithm
        let y = if month <= 2 { year - 1 } else { year };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = (month + 9) % 12;
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        Some(Self {
            unix_secs: days * 86400 + hour * 3600 + min * 60 + sec,
        })
    }

    pub fn to_rfc3339(&self) -> String {
        let secs = self.unix_secs;
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400);
        let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
        let z = days + 719468;
        let era = if z >= 0 { z } else { z - 146096 } / 146097;
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let mth = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if mth <= 2 { y + 1 } else { y };
        format!("{year:04}-{mth:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
    }

    pub fn format_compact_z(&self) -> String {
        self.to_rfc3339()
    }

    pub fn duration_since(&self, earlier: Timestamp) -> Duration {
        let diff = self.unix_secs - earlier.unix_secs;
        if diff >= 0 {
            Duration::from_secs(diff as u64)
        } else {
            Duration::ZERO
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Timestamp::parse_rfc3339(&s).ok_or_else(|| serde::de::Error::custom("invalid timestamp"))
    }
}
