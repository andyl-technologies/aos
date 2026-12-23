//! Error text and upload addresses received from the Hub.

/// Maximum character count retained when sanitizing an HTTP error detail.
pub(crate) const MAX_ERROR_DETAIL_CHARS: usize = 16 * 1024;

/// Sanitizes an arbitrary response body into a single-line bounded error string.
///
/// Replaces line breaks and tabs with spaces so words remain separated, strips
/// other control characters, and falls back to `"request rejected"` when empty.
#[must_use]
pub(crate) fn sanitize_error_detail(body: &str) -> String {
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
pub(crate) fn parse_connect_error_detail(body: &str, retry_after: Option<&str>) -> String {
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
pub(crate) fn validate_cache_upload_url_against_origin(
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
        let parsed = web_sys::Url::new(upload_url).map_err(|_| "malformed upload URL")?;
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

/// Words a refusal. Status codes only help when the Hub itself failed.
pub(crate) fn describe_refusal(status: u16, detail: &str) -> String {
    if status >= 500 {
        return format!("The Hub had a problem (HTTP {status}): {detail}");
    }
    let mut letters = detail.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => format!("The Hub refused the request (HTTP {status})."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_read_as_sentences_and_outages_keep_their_status() {
        assert_eq!(describe_refusal(400, "path is taken"), "Path is taken");
        assert!(describe_refusal(500, "database is locked").contains("HTTP 500"));
        assert!(describe_refusal(403, "").contains("HTTP 403"));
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
}
