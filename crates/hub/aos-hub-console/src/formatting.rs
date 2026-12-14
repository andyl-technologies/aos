//! Shared client-side parsing, formatting, and structured JSON encoding helpers.
//!
//! These helpers are compiled on every target so browser workflows and native
//! unit tests share the exact same validation, UTC calendar conversion,
//! Ed25519 fingerprint computation, and canonical JSON projections.

use aos_core::Sha256Digest;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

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

/// Maximum character count retained when sanitizing an HTTP error detail.
pub const MAX_ERROR_DETAIL_CHARS: usize = 16 * 1024;

/// Parses a pasted Ed25519 public key into `(optional_name, canonical_base64, sha256_hex)`.
///
/// Accepts both raw standard base64 (padded or unpadded) and the named
/// `name:Ed25519:base64` format used by AOS trust anchors.
///
/// # Errors
///
/// Returns an error when the input is blank, malformed, specifies an
/// unsupported algorithm, is not valid base64, or does not decode to 32 raw
/// Ed25519 public-key bytes.
pub fn parse_ed25519_public_key(input: &str) -> Result<(Option<String>, String, String), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Public key is required".to_string());
    }

    let (parsed_name, raw_key) = if trimmed.contains(':') {
        let mut parts = trimmed.split(':');
        let name = parts.next().unwrap_or_default().trim();
        let algorithm = parts.next().unwrap_or_default().trim();
        let key = parts.next().unwrap_or_default().trim();
        if parts.next().is_some() || key.is_empty() {
            return Err("Public key must be raw base64 or name:Ed25519:base64".to_string());
        }
        if name.is_empty() {
            return Err("Key name before ':Ed25519:' cannot be empty".to_string());
        }
        if !algorithm.eq_ignore_ascii_case("ed25519") {
            return Err(format!(
                "Unsupported key algorithm '{algorithm}'; expected Ed25519"
            ));
        }
        (Some(name.to_string()), key)
    } else {
        (None, trimmed)
    };

    let verifying_key = if raw_key.ends_with('=') {
        aos_crypto::ed25519::parse_verifying_key_base64(raw_key)
    } else {
        aos_crypto::ed25519::parse_verifying_key_base64_unpadded(raw_key)
    }
    .map_err(|error| match error {
        aos_crypto::Ed25519Error::InvalidBase64 { .. } => {
            "Public key must be valid canonical base64".to_string()
        }
        aos_crypto::Ed25519Error::InvalidLength { actual, .. } => {
            format!("Ed25519 public key must decode to 32 bytes (got {actual})")
        }
        _ => "Public key is not a valid Ed25519 curve point".to_string(),
    })?;
    let canonical_key =
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(verifying_key.as_bytes());
    let fingerprint = Sha256Digest::digest_hex(verifying_key.as_bytes());
    Ok((parsed_name, canonical_key, fingerprint))
}

/// Computes the canonical unpadded base64 key and lowercase hex SHA-256
/// fingerprint for a pasted Ed25519 public key.
///
/// Accepts standard base64 (padded or unpadded) and `name:Ed25519:base64`.
///
/// # Errors
///
/// Returns an error when the input is malformed, specifies a non-Ed25519
/// algorithm, is not valid base64, or does not decode to 32 raw Ed25519
/// public-key bytes.
pub fn compute_ed25519_fingerprint(raw_public_key: &str) -> Result<(String, String), String> {
    let (_, canonical_key, fingerprint) = parse_ed25519_public_key(raw_public_key)?;
    Ok((canonical_key, fingerprint))
}

/// Sanitizes an arbitrary response body into a single-line bounded error string.
///
/// Replaces line breaks and tabs with spaces so words remain separated, strips
/// other control characters, and falls back to `"request rejected"` when empty.
#[must_use]
pub fn sanitize_error_detail(body: &str) -> String {
    let mut detail = String::new();
    let mut prev_space = false;

    for ch in body.chars() {
        if detail.chars().count() >= MAX_ERROR_DETAIL_CHARS {
            break;
        }
        if matches!(ch, '\n' | '\r' | '\t' | ' ') {
            if !detail.is_empty() && !prev_space {
                detail.push(' ');
                prev_space = true;
            }
        } else if !ch.is_control() {
            detail.push(ch);
            prev_space = false;
        }
    }

    let trimmed = detail.trim_end();
    if trimmed.is_empty() {
        "request rejected".to_string()
    } else if trimmed.len() == detail.len() {
        detail
    } else {
        trimmed.to_string()
    }
}

/// Extracts a human-readable message from a Connect-JSON error envelope.
///
/// Connect errors include `code`, `message`, and optional `details[].debug`
/// metadata alongside a base64 protobuf `value` blob. This helper extracts the
/// readable message, optional debug reason, and retry hint without exposing
/// raw JSON or base64 protobuf bytes. Non-JSON responses fall back to
/// [`sanitize_error_detail`].
#[must_use]
pub fn parse_connect_error_detail(body: &str, retry_after: Option<&str>) -> String {
    let parsed = serde_json::from_str::<serde_json::Value>(body).ok();
    let Some(object) = parsed.as_ref().and_then(serde_json::Value::as_object) else {
        return append_retry_hint(sanitize_error_detail(body), retry_after, None);
    };

    let raw_message = object
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map(sanitize_error_detail)
        .filter(|value| value != "request rejected");
    let raw_code = object
        .get("code")
        .and_then(serde_json::Value::as_str)
        .map(sanitize_error_detail)
        .filter(|value| value != "request rejected");

    if raw_message.is_none() && raw_code.is_none() {
        return append_retry_hint(sanitize_error_detail(body), retry_after, None);
    }

    let mut debug_reason: Option<String> = None;
    let mut debug_retry_secs: Option<u64> = None;
    if let Some(details) = object.get("details").and_then(serde_json::Value::as_array) {
        for entry in details {
            let Some(debug) = entry.get("debug").and_then(serde_json::Value::as_object) else {
                continue;
            };
            if debug_reason.is_none() {
                debug_reason = debug
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .map(sanitize_error_detail)
                    .filter(|value| value != "request rejected");
            }
            if debug_retry_secs.is_none() {
                debug_retry_secs = debug
                    .get("retryAfterSeconds")
                    .or_else(|| debug.get("retry_after_seconds"))
                    .and_then(|value| {
                        value
                            .as_u64()
                            .or_else(|| value.as_str().and_then(|raw| raw.parse::<u64>().ok()))
                    })
                    .filter(|secs| *secs > 0);
            }
        }
    }

    let mut base = match (raw_message, raw_code) {
        (Some(message), _) => message,
        (None, Some(code)) => code.replace('_', " "),
        (None, None) => "request rejected".to_string(),
    };

    if let Some(reason) = debug_reason
        && !base.contains(&reason)
    {
        base.push_str(" (");
        base.push_str(&reason);
        base.push(')');
    }

    append_retry_hint(base, retry_after, debug_retry_secs)
}

fn append_retry_hint(
    mut detail: String,
    retry_after_header: Option<&str>,
    debug_retry_secs: Option<u64>,
) -> String {
    let header_value = retry_after_header
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let retry_label = match header_value {
        Some(raw) if raw.bytes().all(|byte| byte.is_ascii_digit()) => Some(format!("{raw}s")),
        Some(raw) => Some(sanitize_error_detail(raw)),
        None => debug_retry_secs.map(|secs| format!("{secs}s")),
    };
    if let Some(retry) = retry_label
        && !detail.to_ascii_lowercase().contains("retry")
    {
        detail.push_str(" (retry after ");
        detail.push_str(&retry);
        detail.push(')');
    }
    detail
}

/// Validates a cache upload URL against the current browser origin.
///
/// Returns `Ok((same_origin, expects_part_receipt))`. Cross-origin HTTP(S)
/// presigned URLs return `Ok((false, false))` so no Hub bearer is attached.
/// Same-origin URLs MUST target either `/aos.hub.v1.BinaryCacheService/UploadObject/<id>`
/// or `/aos.hub.v1.BinaryCacheService/UploadPart/<id>` without a query string;
/// any other same-origin path fails closed to prevent arbitrary same-origin `PUT`s.
///
/// # Errors
///
/// Returns an error when the URL is malformed, uses a non-HTTP(S) scheme,
/// carries credentials or a fragment, or targets a non-upload same-origin path.
pub fn validate_cache_upload_url_against_origin(
    upload_url: &str,
    origin: &str,
) -> Result<(bool, bool), &'static str> {
    #[cfg(not(target_arch = "wasm32"))]
    let (parsed_origin, path, has_query) = {
        let parsed = url::Url::parse(upload_url).map_err(|_| "malformed upload URL")?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err("invalid upload URL scheme or authority");
        }
        (
            parsed.origin().ascii_serialization(),
            parsed.path().to_string(),
            parsed.query().is_some(),
        )
    };
    #[cfg(target_arch = "wasm32")]
    let (parsed_origin, path, has_query) = {
        let parsed = leptos::web_sys::Url::new(upload_url).map_err(|_| "malformed upload URL")?;
        if !matches!(parsed.protocol().as_str(), "http:" | "https:")
            || !parsed.username().is_empty()
            || !parsed.password().is_empty()
            || !parsed.hash().is_empty()
        {
            return Err("invalid upload URL scheme or authority");
        }
        (
            parsed.origin(),
            parsed.pathname(),
            !parsed.search().is_empty(),
        )
    };

    let normalized_origin = origin.trim_end_matches('/');
    if parsed_origin != normalized_origin {
        return Ok((false, false));
    }

    let object_prefix = "/aos.hub.v1.BinaryCacheService/UploadObject/";
    let part_prefix = "/aos.hub.v1.BinaryCacheService/UploadPart/";
    let valid_suffix = |suffix: &str| {
        !suffix.is_empty()
            && !suffix.contains("//")
            && !suffix
                .split('/')
                .any(|segment| matches!(segment, "." | ".."))
    };
    let is_object = path.strip_prefix(object_prefix).is_some_and(valid_suffix);
    let is_part = path.strip_prefix(part_prefix).is_some_and(valid_suffix);
    if !(is_object || is_part) || has_query {
        return Err("same-origin upload URL escapes typed binary-cache upload routes");
    }

    Ok((true, is_part))
}

/// Pure representation of a Hub-authenticated route access policy draft.
///
/// Keeps `allow_anonymous_metadata` intact across policy round-trips so editing
/// unrelated route fields never silently clears anonymous metadata reads.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HubAuthDraft {
    /// Newline-separated allowed principals.
    pub principals: String,
    /// Newline-separated allowed client classes.
    pub client_classes: String,
    /// Whether anonymous clients may still read metadata endpoints.
    pub allow_anonymous_metadata: bool,
}

impl HubAuthDraft {
    /// Projects a protocol [`aos_hub_api::HubAuthPolicy`] into editable fields.
    #[must_use]
    pub fn from_policy(policy: &aos_hub_api::HubAuthPolicy) -> Self {
        Self {
            principals: policy.principals.join("\n"),
            client_classes: policy.client_classes.join("\n"),
            allow_anonymous_metadata: policy.allow_anonymous_metadata,
        }
    }

    /// Converts editable fields back into a canonical [`aos_hub_api::HubAuthPolicy`].
    #[must_use]
    pub fn into_policy(self) -> aos_hub_api::HubAuthPolicy {
        aos_hub_api::HubAuthPolicy {
            principals: normalized_sorted_lines(&self.principals),
            client_classes: normalized_sorted_lines(&self.client_classes),
            allow_anonymous_metadata: self.allow_anonymous_metadata,
        }
    }
}

/// Splits multi-line text into trimmed, sorted, deduplicated non-empty lines.
#[must_use]
pub fn normalized_sorted_lines(value: &str) -> Vec<String> {
    let mut values = value
        .lines()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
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
    let (year, month, day) = aos_core::time::civil_from_days(days);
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
    aos_core::time::format_utc_datetime(value)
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
    let max_day = aos_core::time::days_in_month(year, month);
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

    let days = aos_core::time::days_from_civil(year, month, day);
    let total = days
        .checked_mul(86_400)
        .and_then(|secs| secs.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or_else(|| "Timestamp overflows supported range".to_string())?;
    if total <= 0 {
        return Err("Timestamp must be after 1970-01-01T00:00 UTC".to_string());
    }
    Ok(total)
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

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`, `PiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    aos_core::fmt::format_bytes_iec(bytes)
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
    fn ed25519_fingerprint_normalizes_padding_and_accepts_named_format() {
        // RFC 8032 test vector 1 Ed25519 public key (valid curve point).
        let raw: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let padded = base64::engine::general_purpose::STANDARD.encode(raw);
        let unpadded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw);
        let expected_fp = Sha256Digest::digest_hex(raw);

        let (name, canonical, fp) = parse_ed25519_public_key(&padded).unwrap();
        assert_eq!(name, None);
        assert_eq!(canonical, unpadded);
        assert_eq!(fp, expected_fp);

        let named_input = format!("release-key-1:Ed25519:{padded}");
        let (name, canonical, fp) = parse_ed25519_public_key(&named_input).unwrap();
        assert_eq!(name.as_deref(), Some("release-key-1"));
        assert_eq!(canonical, unpadded);
        assert_eq!(fp, expected_fp);

        let (canonical_fp_key, fp2) = compute_ed25519_fingerprint(&named_input).unwrap();
        assert_eq!(canonical_fp_key, unpadded);
        assert_eq!(fp2, expected_fp);

        // 32-byte value (y = 2) that does not decompress to a valid Ed25519 curve point.
        let mut invalid_curve_point = [0_u8; 32];
        invalid_curve_point[0] = 2;
        let invalid_b64 =
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(invalid_curve_point);
        assert!(parse_ed25519_public_key(&invalid_b64).is_err());

        assert!(parse_ed25519_public_key("not-valid").is_err());
        assert!(parse_ed25519_public_key(":Ed25519:AAAA").is_err());
        assert!(parse_ed25519_public_key(&format!("k:RSA:{unpadded}")).is_err());
        assert!(parse_ed25519_public_key(&format!("k:Ed25519:{unpadded}:extra")).is_err());
    }

    #[test]
    fn connect_error_parser_extracts_clean_message_and_retry_hint() {
        let envelope = r#"{
            "code": "failed_precondition",
            "message": "access token resource version is stale",
            "details": [{
                "type": "aos.hub.v1.ErrorDetail",
                "value": "Cg9TVEFMRV9WRVJTSU9O",
                "debug": { "reason": "stale_resource_version" }
            }]
        }"#;
        let parsed = parse_connect_error_detail(envelope, None);
        assert_eq!(
            parsed,
            "access token resource version is stale (stale_resource_version)"
        );
        assert!(!parsed.contains("Cg9TVEFMRV9WRVJTSU9O"));

        let rate_limited = r#"{
            "code": "resource_exhausted",
            "message": "rate limit exceeded",
            "details": [{
                "type": "aos.hub.v1.ErrorDetail",
                "value": "AAA",
                "debug": { "retryAfterSeconds": 45 }
            }]
        }"#;
        assert_eq!(
            parse_connect_error_detail(rate_limited, Some("30")),
            "rate limit exceeded (retry after 30s)"
        );
        assert_eq!(
            parse_connect_error_detail(rate_limited, None),
            "rate limit exceeded (retry after 45s)"
        );

        assert_eq!(sanitize_error_detail("bad\nrequest"), "bad request");
        assert_eq!(sanitize_error_detail(" \n\r\t "), "request rejected");
        assert_eq!(
            sanitize_error_detail(&"x".repeat(20_000)).len(),
            MAX_ERROR_DETAIL_CHARS
        );
    }

    #[test]
    fn cache_upload_url_validator_rejects_arbitrary_same_origin_paths() {
        let origin = "https://hub.example.test";
        assert_eq!(
            validate_cache_upload_url_against_origin(
                "https://hub.example.test/aos.hub.v1.BinaryCacheService/UploadObject/abc123",
                origin,
            ),
            Ok((true, false))
        );
        assert_eq!(
            validate_cache_upload_url_against_origin(
                "https://hub.example.test/aos.hub.v1.BinaryCacheService/UploadPart/abc123/1",
                origin,
            ),
            Ok((true, true))
        );
        assert_eq!(
            validate_cache_upload_url_against_origin(
                "https://s3.external.test/bucket/object?X-Amz-Signature=deadbeef",
                origin,
            ),
            Ok((false, false))
        );

        for rejected in [
            "https://hub.example.test/arbitrary/path",
            "https://hub.example.test/-/auth/session-token",
            "https://hub.example.test/aos.hub.v1.BinaryCacheService/UploadObject/",
            "https://hub.example.test/aos.hub.v1.BinaryCacheService/UploadObject/abc?extra=1",
            "https://hub.example.test/aos.hub.v1.BinaryCacheService/UploadObject/../evil",
            "https://user:pass@hub.example.test/aos.hub.v1.BinaryCacheService/UploadObject/abc",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_cache_upload_url_against_origin(rejected, origin).is_err(),
                "unexpectedly accepted {rejected}"
            );
        }
    }

    #[test]
    fn hub_auth_draft_preserves_allow_anonymous_metadata() {
        let original = aos_hub_api::HubAuthPolicy {
            principals: vec!["user:alice@example.test".to_string()],
            client_classes: vec!["nix".to_string()],
            allow_anonymous_metadata: true,
        };
        let draft = HubAuthDraft::from_policy(&original);
        assert!(draft.allow_anonymous_metadata);
        let round_tripped = draft.into_policy();
        assert_eq!(round_tripped, original);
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
