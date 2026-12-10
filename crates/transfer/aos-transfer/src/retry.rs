//! Retry logic with exponential backoff and jitter.

use std::time::Duration;

use anyhow::Result;
use rand::Rng;

/// Configuration for retry behavior.
///
/// The default is 3 attempts with a 1 second initial delay, a 2x
/// backoff factor, a 30 second delay cap, and jitter enabled.
#[derive(Debug, Clone)]
pub struct RetryConfig {
    /// Maximum number of attempts (including the first).
    pub max_attempts: u32,
    /// Initial delay before the first retry.
    pub initial_delay: Duration,
    /// Maximum delay between retries.
    pub max_delay: Duration,
    /// Multiplier applied to the delay after each attempt.
    pub backoff_factor: f64,
    /// Whether to add random jitter to delays. When enabled, each
    /// delay is drawn uniformly from `0..=computed_backoff` to avoid
    /// thundering-herd retries.
    pub jitter: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            backoff_factor: 2.0,
            jitter: true,
        }
    }
}

/// Classification of errors for retry decisions.
pub use aos_http::retry::ErrorClass;

/// Classify an error based on HTTP status and error type.
///
/// If `status` is provided it takes precedence: 429 is
/// [`ErrorClass::RateLimit`], other 4xx are [`ErrorClass::Permanent`],
/// and 5xx are [`ErrorClass::Transient`]. Otherwise the error chain is
/// inspected: reqwest timeouts/connect failures and I/O errors are
/// transient, and a reqwest error carrying a status is classified by
/// that status. Unknown errors default to transient so they get
/// retried.
pub fn classify_error(status: Option<u16>, error: &anyhow::Error) -> ErrorClass {
    if error
        .downcast_ref::<crate::multipart::MultipartSessionMissing>()
        .is_some()
    {
        return ErrorClass::Permanent;
    }
    if let Some(status) = status {
        return classify_status(status);
    }
    if let Some(response) = error.downcast_ref::<crate::protocol::http::HttpStatusError>() {
        return classify_status(response.status);
    }

    // Check for reqwest-specific errors.
    if let Some(reqwest_err) = error.downcast_ref::<reqwest::Error>() {
        if reqwest_err.is_timeout() {
            return ErrorClass::Transient;
        }
        if reqwest_err.is_connect() {
            return ErrorClass::Transient;
        }
        if let Some(status) = reqwest_err.status() {
            return classify_status(status.as_u16());
        }
    }

    // Check for I/O errors (connection reset, broken pipe, etc.).
    if let Some(io_error) = error.downcast_ref::<std::io::Error>() {
        return if io_error.kind() == std::io::ErrorKind::NotFound {
            ErrorClass::Permanent
        } else {
            ErrorClass::Transient
        };
    }

    // Default to transient for unknown errors.
    ErrorClass::Transient
}

/// Classify a bare HTTP status code into an [`ErrorClass`].
fn classify_status(status: u16) -> ErrorClass {
    aos_http::retry::classify_http_status(status)
}

/// Execute an async operation with retry logic.
///
/// The `operation` closure is called on each attempt. If it fails with a
/// transient error, it will be retried according to the config. Permanent
/// errors cause an immediate return.
///
/// For rate-limit errors (429), the delay is either the Retry-After value
/// (if extractable from the error) or the computed backoff delay.
///
/// # Errors
///
/// Returns the operation's error immediately if it is classified as
/// [`ErrorClass::Permanent`], or the last error observed once
/// `max_attempts` retryable failures have occurred.
pub async fn with_retry<F, Fut, T>(config: &RetryConfig, operation: F) -> Result<T>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 0..config.max_attempts {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(err) => {
                let class = classify_error(None, &err);

                match class {
                    ErrorClass::Permanent => {
                        tracing::debug!(
                            attempt = attempt + 1,
                            "permanent error, not retrying: {}",
                            err
                        );
                        return Err(err);
                    }
                    ErrorClass::RateLimit | ErrorClass::Transient => {
                        if attempt + 1 >= config.max_attempts {
                            tracing::debug!(
                                attempt = attempt + 1,
                                max = config.max_attempts,
                                "max retries reached: {}",
                                err
                            );
                            last_err = Some(err);
                            break;
                        }

                        let delay = compute_delay(config, attempt);
                        tracing::debug!(
                            attempt = attempt + 1,
                            delay_ms = delay.as_millis(),
                            "transient error, retrying: {}",
                            err
                        );
                        last_err = Some(err);
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("retry exhausted with no error captured")))
}

/// Execute an async operation with retry logic and HTTP status classification.
///
/// Similar to [`with_retry`] but accepts an operation that returns
/// `(Option<u16>, Result<T>)` where the first element is the HTTP status
/// code for error classification.
///
/// # Errors
///
/// Returns the operation's error immediately if the status/error is
/// classified as [`ErrorClass::Permanent`], or the last error observed
/// once `max_attempts` retryable failures have occurred.
pub async fn with_retry_status<F, Fut, T>(config: &RetryConfig, operation: F) -> Result<T>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = (Option<u16>, Result<T>)>,
{
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 0..config.max_attempts {
        let (status, result) = operation().await;

        match result {
            Ok(value) => return Ok(value),
            Err(err) => {
                let class = classify_error(status, &err);

                match class {
                    ErrorClass::Permanent => {
                        return Err(err);
                    }
                    ErrorClass::RateLimit | ErrorClass::Transient => {
                        if attempt + 1 >= config.max_attempts {
                            last_err = Some(err);
                            break;
                        }

                        let delay = compute_delay(config, attempt);
                        tracing::debug!(
                            attempt = attempt + 1,
                            delay_ms = delay.as_millis(),
                            ?status,
                            "retrying after error: {}",
                            err
                        );
                        last_err = Some(err);
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("retry exhausted with no error captured")))
}

/// Compute the delay for a retry attempt.
///
/// `attempt` is zero-based: attempt 0 yields the initial delay,
/// attempt 1 the initial delay times the backoff factor, and so on,
/// clamped to `max_delay` (with jitter applied if configured).
///
/// Used by the transfer engine's manual retry loop.
pub fn compute_retry_delay(config: &RetryConfig, attempt: u32) -> Duration {
    compute_delay(config, attempt)
}

/// Exponential backoff: `initial_delay * backoff_factor^attempt`,
/// clamped to `max_delay`, optionally jittered over `0..=delay`.
///
/// Decodes `backoff_factor` via IEEE 754 bit fields and computes all scaling
/// with pure-integer [`aos_core::retry::ExponentialBackoff`] arithmetic so
/// extreme `attempt` counts or non-finite / non-positive `backoff_factor`
/// values never panic in [`Duration`].
fn compute_delay(config: &RetryConfig, attempt: u32) -> Duration {
    let Some((num, den)) = f64_to_ratio(config.backoff_factor) else {
        let backoff =
            aos_core::retry::ExponentialBackoff::new(config.initial_delay, config.max_delay)
                .with_ratio(1, 1);
        return apply_optional_jitter(&backoff, attempt, config.jitter);
    };

    if num < den {
        // Handle shrinking multipliers (0 < factor < 1) with pure integer
        // division, then apply the same optional full jitter.
        let mut nanos = config.initial_delay.as_nanos().min(config.max_delay.as_nanos());
        let num_u128 = u128::from(num);
        let den_u128 = u128::from(den);
        for _ in 0..attempt {
            let next = nanos.saturating_mul(num_u128) / den_u128;
            if next == nanos || next == 0 {
                nanos = next;
                break;
            }
            nanos = next;
        }
        let secs = u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX);
        let subsec = (nanos % 1_000_000_000) as u32;
        let shrunk = Duration::new(secs, subsec);
        let backoff =
            aos_core::retry::ExponentialBackoff::new(shrunk, config.max_delay).with_ratio(1, 1);
        return apply_optional_jitter(&backoff, 0, config.jitter);
    }

    let backoff = aos_core::retry::ExponentialBackoff::new(config.initial_delay, config.max_delay)
        .with_ratio(num, den);
    apply_optional_jitter(&backoff, attempt, config.jitter)
}

fn apply_optional_jitter(
    backoff: &aos_core::retry::ExponentialBackoff,
    attempt: u32,
    jitter: bool,
) -> Duration {
    if jitter {
        let sample: u64 = rand::rng().random();
        backoff.delay_with_jitter_percent(attempt, 100, sample)
    } else {
        backoff.delay_for_attempt(attempt)
    }
}

/// Converts a positive finite normal `f64` multiplier to a reduced integer
/// ratio `(num, den)` without floating-point arithmetic.
fn f64_to_ratio(factor: f64) -> Option<(u32, u32)> {
    const SCALE: u32 = 1_000_000;

    let bits = factor.to_bits();
    let sign = bits >> 63;
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1_u64 << 52) - 1);

    // Reject negative, zero, subnormal, infinity, and NaN.
    if sign != 0 || exp_bits == 0 || exp_bits == 0x7ff {
        return None;
    }

    let mantissa = u128::from((1_u64 << 52) | frac);
    let exp = exp_bits - 1023 - 52;
    let scaled = mantissa.checked_mul(u128::from(SCALE))?;
    let rounded = if exp >= 0 {
        let shift = u32::try_from(exp).ok()?;
        if shift >= 128 {
            return Some((u32::MAX, 1));
        }
        scaled.checked_shl(shift).unwrap_or(u128::MAX)
    } else {
        let shift = u32::try_from(-exp).ok()?;
        if shift >= 128 {
            0
        } else {
            let half = 1_u128 << (shift - 1);
            scaled.saturating_add(half) >> shift
        }
    };

    if rounded == 0 {
        return Some((0, 1));
    }
    if rounded > u128::from(u32::MAX) {
        return Some((u32::MAX, 1));
    }

    let num = rounded as u32;
    let divisor = gcd_u32(num, SCALE);
    Some((num / divisor, SCALE / divisor))
}

const fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let rem = a % b;
        a = b;
        b = rem;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_status_5xx() {
        assert_eq!(classify_status(500), ErrorClass::Transient);
        assert_eq!(classify_status(502), ErrorClass::Transient);
        assert_eq!(classify_status(503), ErrorClass::Transient);
    }

    #[test]
    fn test_classify_status_4xx() {
        assert_eq!(classify_status(400), ErrorClass::Permanent);
        assert_eq!(classify_status(403), ErrorClass::Permanent);
        assert_eq!(classify_status(404), ErrorClass::Permanent);
    }

    #[test]
    fn test_classify_status_429() {
        assert_eq!(classify_status(429), ErrorClass::RateLimit);
    }

    #[test]
    fn typed_http_missing_objects_are_not_retried() {
        let missing = anyhow::Error::new(crate::protocol::http::HttpStatusError {
            status: 404,
            url: "https://registry.example/channels/stable/00".into(),
            body: "missing partition".into(),
        })
        .context("reading channel partition");
        assert_eq!(classify_error(None, &missing), ErrorClass::Permanent);

        let unavailable = anyhow::Error::new(crate::protocol::http::HttpStatusError {
            status: 503,
            url: "https://registry.example/channels/stable/00".into(),
            body: "unavailable".into(),
        });
        assert_eq!(classify_error(None, &unavailable), ErrorClass::Transient);
    }

    #[test]
    fn test_classify_unknown_error() {
        let err = anyhow::anyhow!("connection refused");
        assert_eq!(classify_error(None, &err), ErrorClass::Transient);
    }

    #[test]
    fn test_classify_with_status() {
        let err = anyhow::anyhow!("not found");
        assert_eq!(classify_error(Some(404), &err), ErrorClass::Permanent);
    }

    #[test]
    fn compute_delay_handles_extreme_attempts_and_non_finite_factors() {
        let cfg = RetryConfig {
            max_attempts: 5,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            backoff_factor: 2.0,
            jitter: false,
        };
        assert_eq!(compute_delay(&cfg, 0), Duration::from_secs(1));
        assert_eq!(compute_delay(&cfg, 2), Duration::from_secs(4));
        assert_eq!(compute_delay(&cfg, u32::MAX), Duration::from_secs(30));

        let nan_cfg = RetryConfig {
            backoff_factor: f64::NAN,
            jitter: true,
            ..cfg.clone()
        };
        assert!(compute_delay(&nan_cfg, 5) <= Duration::from_secs(30));

        let neg_cfg = RetryConfig {
            backoff_factor: -5.0,
            jitter: false,
            ..cfg
        };
        assert_eq!(compute_delay(&neg_cfg, 3), Duration::from_secs(1));
    }

    #[test]
    fn test_compute_delay_no_jitter() {
        let config = RetryConfig {
            initial_delay: Duration::from_secs(1),
            backoff_factor: 2.0,
            max_delay: Duration::from_secs(30),
            jitter: false,
            ..Default::default()
        };

        let d0 = compute_delay(&config, 0);
        assert_eq!(d0, Duration::from_secs(1));

        let d1 = compute_delay(&config, 1);
        assert_eq!(d1, Duration::from_secs(2));

        let d2 = compute_delay(&config, 2);
        assert_eq!(d2, Duration::from_secs(4));
    }

    #[test]
    fn test_compute_delay_clamped() {
        let config = RetryConfig {
            initial_delay: Duration::from_secs(10),
            backoff_factor: 10.0,
            max_delay: Duration::from_secs(30),
            jitter: false,
            ..Default::default()
        };

        let d2 = compute_delay(&config, 2);
        assert_eq!(d2, Duration::from_secs(30));
    }

    #[test]
    fn test_default_config() {
        let config = RetryConfig::default();
        assert_eq!(config.max_attempts, 3);
        assert_eq!(config.initial_delay, Duration::from_secs(1));
        assert_eq!(config.max_delay, Duration::from_secs(30));
        assert_eq!(config.backoff_factor, 2.0);
        assert!(config.jitter);
    }

    #[tokio::test]
    async fn test_with_retry_immediate_success() {
        let config = RetryConfig::default();
        let result = with_retry(&config, || async { Ok::<_, anyhow::Error>(42) }).await;
        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test]
    async fn test_with_retry_permanent_error() {
        let config = RetryConfig {
            max_attempts: 3,
            jitter: false,
            initial_delay: Duration::from_millis(1),
            ..Default::default()
        };
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let c = counter.clone();

        let result: Result<i32> = with_retry_status(&config, || {
            let c = c.clone();
            async move {
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (Some(404), Err(anyhow::anyhow!("not found")))
            }
        })
        .await;

        assert!(result.is_err());
        // Should only be called once (permanent error, no retry).
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
