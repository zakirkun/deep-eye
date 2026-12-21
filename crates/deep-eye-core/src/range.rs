//! Version-range sets for per-ecosystem matching (backlog A6).
//!
//! A `RangeSet` is an ordered set of OSV-style intervals
//! (`introduced`, `fixed`, `last_affected`, `limit`) evaluated with a
//! `VersionScheme`. Bounds that the scheme cannot parse yield
//! `RangeMatch::Unknown` instead of guessing. Pure and offline.

use crate::version::{compare_in, VersionOrder, VersionScheme};

/// A version comparison outcome for range membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeMatch {
    Matches,
    DoesNotMatch,
    Unknown,
}

/// One OSV-style interval for a range set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interval {
    /// Inclusive lower bound (`introduced`); `None` means unbounded below.
    /// The OSV sentinel `"0"` means "from the beginning".
    pub introduced: Option<String>,
    /// First version that is no longer affected.
    pub fixed: Option<String>,
    /// Last version that is still affected (inclusive).
    pub last_affected: Option<String>,
    /// Upper bound (exclusive) used instead of `fixed` in some ranges.
    pub limit: Option<String>,
}

impl Interval {
    /// True when `version` lies inside this interval under `scheme`.
    pub fn contains(&self, scheme: VersionScheme, version: &str) -> RangeMatch {
        let mut unknown = false;

        if let Some(introduced) = &self.introduced {
            if introduced != "0" {
                match compare_in(scheme, version, introduced) {
                    VersionOrder::Less => return RangeMatch::DoesNotMatch,
                    VersionOrder::Equal | VersionOrder::Greater => {}
                    VersionOrder::Unknown => unknown = true,
                }
            }
        }

        if let Some(fixed) = &self.fixed {
            match compare_in(scheme, version, fixed) {
                VersionOrder::Less => {}
                VersionOrder::Equal | VersionOrder::Greater => return RangeMatch::DoesNotMatch,
                VersionOrder::Unknown => unknown = true,
            }
        }

        if let Some(last) = &self.last_affected {
            match compare_in(scheme, version, last) {
                VersionOrder::Less | VersionOrder::Equal => {}
                VersionOrder::Greater => return RangeMatch::DoesNotMatch,
                VersionOrder::Unknown => unknown = true,
            }
        }

        if let Some(limit) = &self.limit {
            match compare_in(scheme, version, limit) {
                VersionOrder::Less => {}
                VersionOrder::Equal | VersionOrder::Greater => return RangeMatch::DoesNotMatch,
                VersionOrder::Unknown => unknown = true,
            }
        }

        if unknown {
            RangeMatch::Unknown
        } else {
            RangeMatch::Matches
        }
    }
}

/// A set of intervals; a version matches when it matches any interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeSet {
    pub scheme: VersionScheme,
    pub intervals: Vec<Interval>,
}

impl RangeSet {
    pub fn new(scheme: VersionScheme) -> Self {
        RangeSet {
            scheme,
            intervals: Vec::new(),
        }
    }

    pub fn push(&mut self, interval: Interval) -> &mut Self {
        self.intervals.push(interval);
        self
    }

    /// Evaluate a version against every interval. Any match wins; otherwise an
    /// unknown anywhere yields `Unknown`; otherwise `DoesNotMatch`.
    pub fn matches(&self, version: &str) -> RangeMatch {
        if self.intervals.is_empty() {
            return RangeMatch::DoesNotMatch;
        }
        let version = version.trim();
        if version.is_empty() {
            return RangeMatch::Unknown;
        }
        let mut unknown = false;
        for interval in &self.intervals {
            match interval.contains(self.scheme, version) {
                RangeMatch::Matches => return RangeMatch::Matches,
                RangeMatch::DoesNotMatch => {}
                RangeMatch::Unknown => unknown = true,
            }
        }
        if unknown {
            RangeMatch::Unknown
        } else {
            RangeMatch::DoesNotMatch
        }
    }

    /// Lower OSV-style events (`introduced` / `fixed` / `last_affected` /
    /// `limit`) into one interval per `introduced` event.
    pub fn from_osv_events(scheme: VersionScheme, events: &[OsvEvent]) -> Self {
        let mut set = RangeSet::new(scheme);
        let mut current: Option<Interval> = None;
        for event in events {
            match event {
                OsvEvent::Introduced(v) => {
                    if let Some(prev) = current.take() {
                        set.intervals.push(prev);
                    }
                    current = Some(Interval {
                        introduced: Some(v.clone()),
                        fixed: None,
                        last_affected: None,
                        limit: None,
                    });
                }
                OsvEvent::Fixed(v) => {
                    if let Some(int) = current.as_mut() {
                        int.fixed = Some(v.clone());
                    }
                }
                OsvEvent::LastAffected(v) => {
                    if let Some(int) = current.as_mut() {
                        int.last_affected = Some(v.clone());
                    }
                }
                OsvEvent::Limit(v) => {
                    if let Some(int) = current.as_mut() {
                        int.limit = Some(v.clone());
                    }
                    if let Some(done) = current.take() {
                        set.intervals.push(done);
                    }
                }
            }
        }
        if let Some(last) = current {
            set.intervals.push(last);
        }
        set
    }
}

/// One OSV range event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsvEvent {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events() -> Vec<OsvEvent> {
        vec![
            OsvEvent::Introduced("0".into()),
            OsvEvent::Fixed("1.4.0".into()),
            OsvEvent::Introduced("2.0.0".into()),
            OsvEvent::Fixed("2.0.5".into()),
        ]
    }

    #[test]
    fn osv_events_lower_into_intervals() {
        let set = RangeSet::from_osv_events(VersionScheme::Semver, &events());
        assert_eq!(set.intervals.len(), 2);
        assert_eq!(set.matches("1.3.9"), RangeMatch::Matches);
        assert_eq!(set.matches("1.4.0"), RangeMatch::DoesNotMatch);
        assert_eq!(set.matches("2.0.4"), RangeMatch::Matches);
        assert_eq!(set.matches("2.0.5"), RangeMatch::DoesNotMatch);
        assert_eq!(set.matches("3.0.0"), RangeMatch::DoesNotMatch);
    }

    #[test]
    fn last_affected_is_inclusive() {
        let set = RangeSet::from_osv_events(
            VersionScheme::Semver,
            &[
                OsvEvent::Introduced("1.0.0".into()),
                OsvEvent::LastAffected("1.2.0".into()),
            ],
        );
        assert_eq!(set.matches("1.2.0"), RangeMatch::Matches);
        assert_eq!(set.matches("1.2.1"), RangeMatch::DoesNotMatch);
        assert_eq!(set.matches("0.9.0"), RangeMatch::DoesNotMatch);
    }

    #[test]
    fn limit_bounds_exclusive() {
        let set = RangeSet::from_osv_events(
            VersionScheme::Semver,
            &[
                OsvEvent::Introduced("1.0.0".into()),
                OsvEvent::Limit("2.0.0".into()),
            ],
        );
        assert_eq!(set.matches("1.9.9"), RangeMatch::Matches);
        assert_eq!(set.matches("2.0.0"), RangeMatch::DoesNotMatch);
    }

    #[test]
    fn unparseable_version_or_bounds_yield_unknown() {
        let set = RangeSet::from_osv_events(VersionScheme::Semver, &events());
        assert_eq!(set.matches("not-semver"), RangeMatch::Unknown);
        assert_eq!(set.matches(""), RangeMatch::Unknown);

        let bad_bounds = RangeSet::from_osv_events(
            VersionScheme::Debian,
            &[
                OsvEvent::Introduced("not:valid".into()),
                OsvEvent::Fixed("also:invalid".into()),
            ],
        );
        assert_eq!(bad_bounds.matches("1:1.0-1"), RangeMatch::Unknown);
    }

    #[test]
    fn empty_range_and_debian_ecosystem() {
        assert_eq!(
            RangeSet::new(VersionScheme::Generic).matches("1.0"),
            RangeMatch::DoesNotMatch
        );

        let deb = RangeSet::from_osv_events(
            VersionScheme::Debian,
            &[
                OsvEvent::Introduced("0".into()),
                OsvEvent::Fixed("1:1.0-2".into()),
            ],
        );
        assert_eq!(deb.matches("1:1.0-1"), RangeMatch::Matches);
        assert_eq!(deb.matches("1:1.0-2"), RangeMatch::DoesNotMatch);
    }
}
