//! HTTP status retry classification and RFC 9110 `Retry-After` parsing.
//!
//! Provides a single shared classification for HTTP status codes (transient,
//! permanent, or rate-limited) and a bounded parser for RFC 9110 `Retry-After`
//! delta-seconds header values so callers never sleep indefinitely on hostile
//! headers.

use std::time::Duration;

/// Default upper bound applied to parsed `Retry-After` header delays (1 hour).
pub const DEFAULT_MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);

/// Classification of an HTTP error for retry decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    /// Transient errors that may succeed on retry (5xx, timeouts, resets).
    Transient,
    /// Permanent errors that should not be retried (4xx other than 429).
    Permanent,
    /// Rate limiting (429) -- retry after respecting `Retry-After` when present.
    RateLimit,
}

/// Classifies an HTTP status code into an [`ErrorClass`].
///
/// - `429` maps to [`ErrorClass::RateLimit`].
/// - Other `4xx` codes map to [`ErrorClass::Permanent`].
/// - `5xx` and unrecognized codes map to [`ErrorClass::Transient`].
#[must_use]
pub const fn classify_http_status(status: u16) -> ErrorClass {
    match status {
        429 => ErrorClass::RateLimit,
        400..=499 => ErrorClass::Permanent,
        500..=599 => ErrorClass::Transient,
        _ => ErrorClass::Transient,
    }
}

/// Parses an RFC 9110 `Retry-After` delta-seconds header value, clamped to
/// [`DEFAULT_MAX_RETRY_AFTER`].
///
/// Leading and trailing ASCII whitespace is ignored. Only non-negative decimal
/// integer `delay-seconds` values (`1*DIGIT`) are accepted; empty strings,
/// negative numbers, signs, and HTTP-date values return `None`.
#[must_use]
pub fn parse_retry_after_header(value: &str) -> Option<Duration> {
    parse_retry_after_header_clamped(value, DEFAULT_MAX_RETRY_AFTER)
}

/// Parses an RFC 9110 `Retry-After` delta-seconds header value, clamped to
/// `max_delay`.
///
/// Leading and trailing ASCII whitespace is ignored. Only non-negative decimal
/// integer `delay-seconds` values (`1*DIGIT`) are accepted; empty strings,
/// signs, non-digits, and HTTP-date values return `None`.
#[must_use]
pub fn parse_retry_after_header_clamped(value: &str, max_delay: Duration) -> Option<Duration> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    // Overflowing `u64` still represents an unboundedly large positive integer,
    // which safely clamps to `max_delay` rather than failing parsing.
    let delay = match trimmed.parse::<u64>() {
        Ok(seconds) => Duration::from_secs(seconds),
        Err(_) => max_delay,
    };
    Some(delay.min(max_delay))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_http_status_covers_4xx_429_and_5xx() {
        assert_eq!(classify_http_status(400), ErrorClass::Permanent);
        assert_eq!(classify_http_status(401), ErrorClass::Permanent);
        assert_eq!(classify_http_status(403), ErrorClass::Permanent);
        assert_eq!(classify_http_status(404), ErrorClass::Permanent);
        assert_eq!(classify_http_status(429), ErrorClass::RateLimit);
        assert_eq!(classify_http_status(500), ErrorClass::Transient);
        assert_eq!(classify_http_status(502), ErrorClass::Transient);
        assert_eq!(classify_http_status(503), ErrorClass::Transient);
        assert_eq!(classify_http_status(504), ErrorClass::Transient);
    }

    #[test]
    fn parse_retry_after_header_handles_valid_clamped_and_invalid_values() {
        assert_eq!(parse_retry_after_header("0"), Some(Duration::from_secs(0)));
        assert_eq!(
            parse_retry_after_header("  120  "),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_retry_after_header("86400"),
            Some(DEFAULT_MAX_RETRY_AFTER)
        );
        assert_eq!(
            parse_retry_after_header("99999999999999999999999999"),
            Some(DEFAULT_MAX_RETRY_AFTER)
        );
        assert_eq!(
            parse_retry_after_header_clamped("60", Duration::from_secs(15)),
            Some(Duration::from_secs(15))
        );

        assert_eq!(parse_retry_after_header(""), None);
        assert_eq!(parse_retry_after_header("   "), None);
        assert_eq!(parse_retry_after_header("-5"), None);
        assert_eq!(parse_retry_after_header("+5"), None);
        assert_eq!(parse_retry_after_header("1.5"), None);
        assert_eq!(
            parse_retry_after_header("Wed, 21 Oct 2026 07:28:00 GMT"),
            None
        );
    }
}
