//! Deterministic version comparison and advisory range evaluation.
//!
//! Version comparisons never fall back to ambiguous lexical sorting. When a
//! component or advisory range declares an unsupported scheme or unparseable
//! version, comparison returns [`RangeMatch::Unsupported`] so the evaluator
//! records an explicit coverage gap instead of claiming a clean result.

use std::cmp::Ordering;

use crate::model::{AffectedRange, VersionScheme};

/// Outcome of testing a package version against an advisory [`AffectedRange`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeMatch {
    /// Version is strictly within the affected range.
    Affected,
    /// Version is provably outside the affected range.
    Unaffected,
    /// Version or range could not be compared under the declared scheme.
    Unsupported,
}

/// Compares two version strings under a declared [`VersionScheme`].
///
/// Returns `None` when either version cannot be parsed under `scheme` or when
/// `scheme` is [`VersionScheme::Provider`].
#[must_use]
pub fn compare_versions(scheme: VersionScheme, left: &str, right: &str) -> Option<Ordering> {
    match scheme {
        VersionScheme::Semver => {
            let left = parse_lenient_semver(left)?;
            let right = parse_lenient_semver(right)?;
            Some(left.cmp(&right))
        }
        VersionScheme::Numeric => {
            let left = parse_numeric_segments(left)?;
            let right = parse_numeric_segments(right)?;
            Some(compare_numeric_segments(&left, &right))
        }
        VersionScheme::Provider => None,
    }
}

/// Returns whether a candidate version falls within optional major/minor series bounds.
///
/// Returns `None` when the version cannot be parsed under `scheme`.
#[must_use]
pub fn matches_series(
    scheme: VersionScheme,
    version: &str,
    series_major: Option<u64>,
    series_minor: Option<u64>,
) -> Option<bool> {
    let Some(expected_major) = series_major else {
        return Some(true);
    };

    let (major, minor) = match scheme {
        VersionScheme::Semver => {
            let parsed = parse_lenient_semver(version)?;
            (parsed.major, parsed.minor)
        }
        VersionScheme::Numeric => {
            let segments = parse_numeric_segments(version)?;
            let major = *segments.first()?;
            let minor = segments.get(1).copied().unwrap_or(0);
            (major, minor)
        }
        VersionScheme::Provider => return None,
    };

    if major != expected_major {
        return Some(false);
    }
    if let Some(expected_minor) = series_minor {
        return Some(minor == expected_minor);
    }
    Some(true)
}

/// Evaluates whether `version` is matched by an advisory [`AffectedRange`].
#[must_use]
pub fn match_affected_range(version: &str, range: &AffectedRange) -> RangeMatch {
    if range
        .exact_versions
        .iter()
        .any(|candidate| candidate == version)
    {
        return RangeMatch::Affected;
    }

    let has_bounds =
        range.introduced.is_some() || range.fixed.is_some() || range.last_affected.is_some();
    if !has_bounds {
        return if range.exact_versions.is_empty() {
            RangeMatch::Unsupported
        } else {
            RangeMatch::Unaffected
        };
    }

    if let Some(introduced) = &range.introduced
        && introduced != "0"
    {
        match compare_versions(range.scheme, version, introduced) {
            Some(Ordering::Less) => return RangeMatch::Unaffected,
            Some(Ordering::Equal | Ordering::Greater) => {}
            None => return RangeMatch::Unsupported,
        }
    }

    if let Some(fixed) = &range.fixed {
        match compare_versions(range.scheme, version, fixed) {
            Some(Ordering::Less) => return RangeMatch::Affected,
            Some(Ordering::Equal | Ordering::Greater) => return RangeMatch::Unaffected,
            None => return RangeMatch::Unsupported,
        }
    }

    if let Some(last_affected) = &range.last_affected {
        match compare_versions(range.scheme, version, last_affected) {
            Some(Ordering::Less | Ordering::Equal) => return RangeMatch::Affected,
            Some(Ordering::Greater) => return RangeMatch::Unaffected,
            None => return RangeMatch::Unsupported,
        }
    }

    // `introduced` matched and no upper bound is published yet.
    RangeMatch::Affected
}

/// Parses a standard semver string, tolerating a leading `v` or two-segment `MAJOR.MINOR`.
fn parse_lenient_semver(raw: &str) -> Option<semver::Version> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    if let Ok(parsed) = semver::Version::parse(trimmed) {
        return Some(parsed);
    }

    // Handle `MAJOR.MINOR` (for example `1.3` -> `1.3.0`) without accepting junk.
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(semver::Version::new(major, minor, 0))
}

/// Parses a dot-separated sequence of unsigned integers (`1.2.3.4`).
fn parse_numeric_segments(raw: &str) -> Option<Vec<u64>> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    if trimmed.is_empty() {
        return None;
    }
    let mut segments = Vec::new();
    for segment in trimmed.split('.') {
        if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        segments.push(segment.parse::<u64>().ok()?);
    }
    Some(segments)
}

fn compare_numeric_segments(left: &[u64], right: &[u64]) -> Ordering {
    let max_len = left.len().max(right.len());
    for index in 0..max_len {
        let lhs = left.get(index).copied().unwrap_or(0);
        let rhs = right.get(index).copied().unwrap_or(0);
        match lhs.cmp(&rhs) {
            Ordering::Equal => {}
            non_equal => return non_equal,
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_and_numeric_comparisons_are_deterministic() {
        assert_eq!(
            compare_versions(VersionScheme::Semver, "1.3.1", "1.3.2"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_versions(VersionScheme::Semver, "v1.3", "1.3.0"),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_versions(VersionScheme::Numeric, "3.0.14", "3.0.9"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_versions(VersionScheme::Provider, "1.0.0", "2.0.0"),
            None
        );
    }

    #[test]
    fn affected_range_respects_introduced_fixed_and_unsupported() {
        let range = AffectedRange {
            scheme: VersionScheme::Semver,
            introduced: Some("1.2.0".into()),
            fixed: Some("1.3.2".into()),
            last_affected: None,
            exact_versions: Vec::new(),
        };
        assert_eq!(
            match_affected_range("1.1.9", &range),
            RangeMatch::Unaffected
        );
        assert_eq!(match_affected_range("1.2.0", &range), RangeMatch::Affected);
        assert_eq!(match_affected_range("1.3.1", &range), RangeMatch::Affected);
        assert_eq!(
            match_affected_range("1.3.2", &range),
            RangeMatch::Unaffected
        );
        assert_eq!(
            match_affected_range("not-a-semver", &range),
            RangeMatch::Unsupported
        );
    }
}
