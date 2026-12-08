//! Shared client-side parsing, formatting, and structured JSON encoding helpers.
//!
//! These helpers are compiled on every target so browser workflows and native
//! unit tests share the exact same validation, UTC calendar conversion,
//! Ed25519 fingerprint computation, and canonical JSON projections.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Structured fields for an endpoint probe signing configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderProbeDraft {
    /// Signer provider kind (`native_file`, `worker_secret`, or `external`).
    pub provider: String,
    /// Provider-local signer secret reference.
    pub signer_secret_ref: String,
    /// Unpadded base64url-encoded 32-byte Ed25519 verifying key.
    pub public_key: String,
}

/// Encodes structured endpoint probe fields into the exact canonical JSON
/// projection accepted by the Hub control plane.
///
/// # Errors
///
/// Returns an error if the provider kind is unsupported, required fields are
/// empty, or JSON serialization fails.
pub fn encode_provider_probe(draft: &ProviderProbeDraft) -> Result<String, String> {
    let provider = draft.provider.trim();
    if !matches!(provider, "native_file" | "worker_secret" | "external") {
        return Err("Probe provider must be native_file, worker_secret, or external".to_string());
    }
    let signer_secret_ref = draft.signer_secret_ref.trim();
    if signer_secret_ref.is_empty() {
        return Err("Probe signer secret reference is required".to_string());
    }
    let public_key = draft.public_key.trim();
    if public_key.is_empty() {
        return Err("Probe Ed25519 public key (base64url) is required".to_string());
    }
    let normalized = ProviderProbeDraft {
        provider: provider.to_string(),
        signer_secret_ref: signer_secret_ref.to_string(),
        public_key: public_key.to_string(),
    };
    serde_json::to_string(&normalized).map_err(|err| format!("Failed to encode probe JSON: {err}"))
}

/// Parses a canonical endpoint probe JSON string into structured fields.
#[must_use]
pub fn decode_provider_probe(raw: &str) -> Option<ProviderProbeDraft> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<ProviderProbeDraft>(trimmed).ok()
}

/// Computes the canonical unpadded base64 key and lowercase hex SHA-256
/// fingerprint for a pasted Ed25519 public key.
///
/// Accepts standard base64 (padded or unpadded).
///
/// # Errors
///
/// Returns an error when the input is not valid base64 or does not decode to
/// 32 raw Ed25519 public-key bytes.
pub fn compute_ed25519_fingerprint(raw_public_key: &str) -> Result<(String, String), String> {
    let trimmed = raw_public_key.trim();
    if trimmed.is_empty() {
        return Err("Public key is required".to_string());
    }
    let unpadded = trimmed.trim_end_matches('=');
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(unpadded)
        .map_err(|_| "Public key must be valid base64".to_string())?;
    if bytes.len() != 32 {
        return Err(format!(
            "Ed25519 public key must decode to 32 bytes (got {})",
            bytes.len()
        ));
    }
    let canonical_key = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&bytes);
    let fingerprint = hex::encode(Sha256::digest(&bytes));
    Ok((canonical_key, fingerprint))
}

/// Formats a positive Unix timestamp in seconds as a UTC `YYYY-MM-DDTHH:MM`
/// value suitable for `<input type="datetime-local">`.
#[must_use]
pub fn unix_secs_to_datetime_local(value: i64) -> String {
    if value <= 0 {
        return String::new();
    }
    let days = value.div_euclid(86_400);
    let secs_of_day = value.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}")
}

/// Formats a positive Unix timestamp in seconds as a human-readable UTC string
/// (`YYYY-MM-DD HH:MM:SS UTC`), or returns `missing` when non-positive.
#[must_use]
pub fn format_utc_timestamp(value: i64, missing: &str) -> String {
    if value <= 0 {
        return missing.to_string();
    }
    let days = value.div_euclid(86_400);
    let secs_of_day = value.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Parses an HTML `datetime-local` string (`YYYY-MM-DDTHH:MM` or
/// `YYYY-MM-DDTHH:MM:SS`, interpreted as UTC) or a positive Unix epoch integer
/// into Unix seconds.
///
/// # Errors
///
/// Returns an error if the string is malformed or represents an out-of-range
/// calendar date or time.
pub fn parse_datetime_local_to_unix_secs(input: &str) -> Result<i64, String> {
    let trimmed = input.trim().trim_end_matches('Z');
    if trimmed.is_empty() {
        return Err("Timestamp is required".to_string());
    }
    if let Ok(raw) = trimmed.parse::<i64>() {
        if raw > 0 {
            return Ok(raw);
        }
        return Err("Timestamp must be after 1970-01-01T00:00 UTC".to_string());
    }
    let (date_part, time_part) = trimmed
        .split_once('T')
        .or_else(|| trimmed.split_once(' '))
        .ok_or_else(|| "Use YYYY-MM-DDTHH:MM (UTC)".to_string())?;
    let mut date_parts = date_part.split('-');
    let year: i64 = date_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Invalid year in timestamp".to_string())?;
    let month: u32 = date_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Invalid month in timestamp".to_string())?;
    let day: u32 = date_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Invalid day in timestamp".to_string())?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || day == 0 {
        return Err("Invalid calendar date in timestamp".to_string());
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return Err("Day out of range for selected month".to_string());
    }

    let mut time_parts = time_part.split(':');
    let hour: i64 = time_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Invalid hour in timestamp".to_string())?;
    let minute: i64 = time_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Invalid minute in timestamp".to_string())?;
    let second: i64 = match time_parts.next() {
        Some(sec) => sec
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "Invalid second in timestamp".to_string())?,
        None => 0,
    };
    if time_parts.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err("Invalid time of day in timestamp".to_string());
    }

    let days = days_from_civil(year, month, day);
    let total = days
        .checked_mul(86_400)
        .and_then(|secs| secs.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or_else(|| "Timestamp overflows supported range".to_string())?;
    if total <= 0 {
        return Err("Timestamp must be after 1970-01-01T00:00 UTC".to_string());
    }
    Ok(total)
}

/// Converts days since 1970-01-01 into `(year, month, day)` using Howard
/// Hinnant's civil-from-days algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Converts `(year, month, day)` into days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// One structured mapping row between an OIDC claim value and an AOS Hub role.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SsoRoleMapEntry {
    /// Claim value matched from the identity provider token.
    pub claim_value: String,
    /// AOS Hub role assigned when the claim matches.
    pub role: String,
}

/// Decodes a JSON role-map object (`{"group": "role"}`) into ordered rows.
#[must_use]
pub fn decode_sso_role_map(raw: &str) -> Option<Vec<SsoRoleMapEntry>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let map = serde_json::from_str::<std::collections::BTreeMap<String, String>>(trimmed).ok()?;
    Some(
        map.into_iter()
            .map(|(claim_value, role)| SsoRoleMapEntry { claim_value, role })
            .collect(),
    )
}

/// Encodes structured role-map rows into canonical JSON.
///
/// # Errors
///
/// Returns an error if a row specifies a claim value without a role or if JSON
/// serialization fails.
pub fn encode_sso_role_map(entries: &[SsoRoleMapEntry]) -> Result<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for entry in entries {
        let claim = entry.claim_value.trim();
        let role = entry.role.trim();
        if claim.is_empty() && role.is_empty() {
            continue;
        }
        if claim.is_empty() {
            return Err("Role-map claim value cannot be empty".to_string());
        }
        if role.is_empty() {
            return Err(format!("Select a role for claim value '{claim}'"));
        }
        map.insert(claim.to_string(), role.to_string());
    }
    serde_json::to_string(&map).map_err(|err| format!("Failed to encode role map JSON: {err}"))
}

/// Returns `value` when non-empty, or `fallback` when empty.
#[must_use]
pub fn display_or(value: &str, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_string()
    } else {
        value.to_string()
    }
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut divisor: u128 = 1;
    let mut unit = 0;
    let value = u128::from(bytes);
    while value >= divisor * 1024 && unit + 1 < UNITS.len() {
        divisor *= 1024;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        let tenths = (value * 10 + divisor / 2) / divisor;
        format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
    }
}

/// Trims `value` and returns `Some` only when non-empty.
#[must_use]
pub fn nonempty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Validates that `value` is non-empty after trimming.
///
/// # Errors
///
/// Returns a user-facing validation error naming `field` when `value` is blank.
pub fn required(value: impl AsRef<str>, field: &str) -> Result<String, String> {
    nonempty(value.as_ref()).ok_or_else(|| format!("{field} is required"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_text_helpers_normalize_values() {
        assert_eq!(display_or("", "none"), "none");
        assert_eq!(display_or("ready", "none"), "ready");
        assert_eq!(nonempty("   "), None);
        assert_eq!(nonempty("  ok  "), Some("ok".to_string()));
        assert_eq!(required("  slug ", "Slug"), Ok("slug".to_string()));
        assert_eq!(required("  ", "Slug"), Err("Slug is required".to_string()));
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MiB");
    }

    #[test]
    fn provider_probe_round_trips_canonical_json() {
        let draft = ProviderProbeDraft {
            provider: "native_file".to_string(),
            signer_secret_ref: "test-probe-key".to_string(),
            public_key: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".to_string(),
        };
        let encoded = encode_provider_probe(&draft).unwrap();
        assert_eq!(
            encoded,
            r#"{"provider":"native_file","signerSecretRef":"test-probe-key","publicKey":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
        );
        assert_eq!(decode_provider_probe(&encoded), Some(draft));
    }

    #[test]
    fn ed25519_fingerprint_normalizes_padding_and_computes_sha256() {
        let raw = [7_u8; 32];
        let padded = base64::engine::general_purpose::STANDARD.encode(raw);
        let unpadded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw);
        let (canonical, fp) = compute_ed25519_fingerprint(&padded).unwrap();
        assert_eq!(canonical, unpadded);
        assert_eq!(fp, hex::encode(Sha256::digest(raw)));
        assert!(compute_ed25519_fingerprint("not-valid").is_err());
    }

    #[test]
    fn datetime_local_and_utc_timestamp_round_trip() {
        let ts = 1_767_225_600_i64; // 2026-01-01T00:00:00Z
        assert_eq!(unix_secs_to_datetime_local(ts), "2026-01-01T00:00");
        assert_eq!(
            parse_datetime_local_to_unix_secs("2026-01-01T00:00").unwrap(),
            ts
        );
        assert_eq!(format_utc_timestamp(ts, "Never"), "2026-01-01 00:00:00 UTC");
        assert_eq!(format_utc_timestamp(0, "Never"), "Never");
    }

    #[test]
    fn sso_role_map_round_trips() {
        let entries = vec![
            SsoRoleMapEntry {
                claim_value: "admins".to_string(),
                role: "admin".to_string(),
            },
            SsoRoleMapEntry {
                claim_value: "devs".to_string(),
                role: "maintainer".to_string(),
            },
        ];
        let encoded = encode_sso_role_map(&entries).unwrap();
        assert_eq!(encoded, r#"{"admins":"admin","devs":"maintainer"}"#);
        assert_eq!(decode_sso_role_map(&encoded).unwrap(), entries);
    }
}
