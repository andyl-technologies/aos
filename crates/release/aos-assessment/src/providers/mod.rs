//! Runtime-independent parsers for upstream and advisory provider payloads.
//!
//! Callers execute HTTP requests in their native or WebAssembly runtime and pass
//! bounded response bytes here. Parsers perform no network, filesystem, or clock
//! I/O and reject malformed or oversized payloads fail-closed.

mod nvd;
mod osv;
#[cfg(test)]
mod tests;
mod upstream;

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use serde_json::Value;

use crate::model::Timestamp;

pub use nvd::{parse_kev_catalog, parse_nvd_response};
pub use osv::{parse_osv_batch_response, parse_osv_vuln, parse_osv_vuln_value};
pub use upstream::{parse_github_releases, parse_github_tags, parse_go_releases};

/// Maximum JSON payload bytes accepted by provider parsers (8 MiB).
pub const MAX_PROVIDER_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum single-line summary length stored on normalized advisory records.
const MAX_SUMMARY_BYTES: usize = 2048;

/// Maximum reference URLs retained per advisory record.
const MAX_REFERENCES: usize = 32;

/// Strips control characters and bounds summary text to [`MAX_SUMMARY_BYTES`].
#[must_use]
pub fn sanitize_summary(raw: &str) -> String {
    let mut output = String::new();
    let mut previous_space = false;
    for ch in raw.chars() {
        if ch.is_control() {
            if !previous_space && !output.is_empty() {
                output.push(' ');
                previous_space = true;
            }
            continue;
        }
        let next_len = output.len() + ch.len_utf8();
        if next_len > MAX_SUMMARY_BYTES {
            break;
        }
        previous_space = ch.is_whitespace();
        output.push(ch);
    }
    let trimmed = output.trim();
    if trimmed.is_empty() {
        "Advisory details unavailable".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`) into
/// a UTC [`Timestamp`].
///
/// Numeric timezone offsets (`+HH:MM` / `-HH:MM`) are validated and converted
/// to UTC; missing or malformed timezone specifiers and pre-epoch timestamps
/// are rejected.
#[must_use]
pub fn parse_rfc3339_timestamp(raw: &str) -> Option<Timestamp> {
    let utc_secs = aos_core::time::parse_rfc3339_secs(raw.trim()).ok()?;
    let unix_secs = u64::try_from(utc_secs).ok()?;
    Timestamp::from_unix_seconds(unix_secs).ok()
}

/// Parses a decimal CVSS score string or JSON number into integer tenths (0..=100) without floats.
#[must_use]
pub fn parse_cvss_tenths_str(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, "0"),
    };
    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if frac_str.is_empty() || !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u16 = whole_str.parse().ok()?;
    let first_frac = u16::from(frac_str.as_bytes()[0] - b'0');
    let tenths = whole.checked_mul(10)?.checked_add(first_frac)?;
    (tenths <= 100).then_some(tenths)
}

pub(super) fn parse_bounded_json(bytes: &[u8], label: &str) -> Result<Value> {
    if bytes.len() > MAX_PROVIDER_PAYLOAD_BYTES {
        bail!("{label} payload exceeds maximum size of {MAX_PROVIDER_PAYLOAD_BYTES} bytes");
    }
    serde_json::from_slice(bytes).with_context(|| format!("parsing {label} JSON"))
}

pub(super) fn extract_references(items: Option<&Vec<Value>>) -> Vec<String> {
    let mut refs = BTreeSet::new();
    if let Some(list) = items {
        for entry in list {
            if let Some(url) = entry.get("url").and_then(Value::as_str) {
                let trimmed = url.trim();
                if aos_core::net::has_scheme_ascii_case(trimmed, "https") && trimmed.len() <= 2048 {
                    refs.insert(trimmed.to_owned());
                    if refs.len() >= MAX_REFERENCES {
                        break;
                    }
                }
            }
        }
    }
    refs.into_iter().collect()
}
