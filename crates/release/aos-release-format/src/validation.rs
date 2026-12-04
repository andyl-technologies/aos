//! Shared structural, timestamp, and uniqueness validators for release contracts.
//!
//! Centralizes the fail-closed invariants shared across release plans,
//! receipts, TUF metadata, fitness attestations, profile overrides, and
//! qualification records so every schema applies identical checks.

use std::collections::BTreeSet;
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};

/// Ensures a document's `schema_version` matches its exact expected schema.
///
/// # Errors
///
/// Returns an error when `actual` differs from `expected`.
pub(crate) fn require_schema(actual: &str, expected: &str, label: &str) -> Result<()> {
    if actual != expected {
        bail!("unsupported {label} schema");
    }
    Ok(())
}

/// Parses an RFC 3339 timestamp and requires an explicit UTC `Z` suffix.
///
/// # Errors
///
/// Returns an error when `value` does not end in `Z` or fails RFC 3339 parsing.
pub(crate) fn parse_utc_rfc3339(value: &str, label: &str) -> Result<SystemTime> {
    if !value.ends_with('Z') {
        bail!("{label} must be RFC 3339 UTC");
    }
    humantime::parse_rfc3339(value).with_context(|| format!("parsing {label}"))
}

/// Validates that `value` is an RFC 3339 UTC timestamp.
///
/// # Errors
///
/// Returns an error when `value` is not valid RFC 3339 UTC.
pub(crate) fn require_utc_rfc3339(value: &str, label: &str) -> Result<()> {
    let _ = parse_utc_rfc3339(value, label)?;
    Ok(())
}

/// Ensures a human-readable diagnostic or reference string is not blank.
///
/// # Errors
///
/// Returns an error when `value` is empty after trimming ASCII/Unicode whitespace.
pub(crate) fn require_non_empty_trimmed(value: &str, label: &str) -> Result<()> {
    if value.trim().is_empty() {
        bail!("{label} must not be empty");
    }
    Ok(())
}

/// Ensures every item in `items` produces a distinct key under `key`.
///
/// # Errors
///
/// Returns an error on the first duplicate key.
pub(crate) fn require_unique_by<'a, T, K, F>(items: &'a [T], key: F, label: &str) -> Result<()>
where
    K: Ord,
    F: Fn(&'a T) -> K,
{
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(key(item)) {
            bail!("{label} contains duplicate entries");
        }
    }
    Ok(())
}

/// Ensures `items` are strictly increasing (both sorted and unique) under `key`.
///
/// # Errors
///
/// Returns an error when any adjacent pair is equal or out of order.
pub(crate) fn require_strictly_sorted_unique<'a, T, K, F>(
    items: &'a [T],
    key: F,
    label: &str,
) -> Result<()>
where
    K: Ord,
    F: Fn(&'a T) -> K,
{
    if items.windows(2).any(|pair| key(&pair[0]) >= key(&pair[1])) {
        bail!("{label} must be unique and sorted");
    }
    Ok(())
}

/// Ensures two string key iterables represent the exact same set of keys.
///
/// # Errors
///
/// Returns an error when any expected key is missing or any unexpected key is present.
pub(crate) fn require_exact_key_set<'a>(
    expected: impl IntoIterator<Item = &'a str>,
    actual: impl IntoIterator<Item = &'a str>,
    label: &str,
) -> Result<()> {
    let expected: BTreeSet<&str> = expected.into_iter().collect();
    let actual: BTreeSet<&str> = actual.into_iter().collect();
    if expected != actual {
        bail!("{label}");
    }
    Ok(())
}

/// Ensures `value` is an exact lowercase hexadecimal encoding of `bytes` raw bytes.
///
/// # Errors
///
/// Returns an error when `value` has the wrong length or contains non-lowercase-hex characters.
pub(crate) fn require_lowercase_hex_bytes(value: &str, bytes: usize, label: &str) -> Result<()> {
    let expected_len = bytes.saturating_mul(2);
    if value.len() != expected_len
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} must be {bytes} lowercase hexadecimal bytes");
    }
    Ok(())
}
