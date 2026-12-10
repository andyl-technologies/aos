//! Pure-integer exponential backoff schedules and deterministic jitter helpers.
//!
//! All computations use saturating `u128` integer nanosecond arithmetic with
//! zero floating-point operations and zero RNG dependencies, making the module
//! deterministic, overflow-safe, and portable across native and WebAssembly
//! targets.

use std::time::Duration;

/// Basis-point denominator representing 100% (`10_000` bps).
const MAX_JITTER_BPS: u16 = 10_000;

/// Number of exact rational multiplication steps executed before switching to
/// fixed-point exponentiation by squaring for extreme `attempt` values.
const MAX_EXACT_STEPS: u32 = 1024;

/// Fractional bit width for the Q48 binary-exponentiation fallback used on
/// extreme attempt counts with near-unit rational multipliers.
const FALLBACK_FRAC_BITS: u32 = 48;

/// Exponential backoff policy with a rational growth multiplier and hard cap.
///
/// Attempt numbers are zero-based: attempt `0` yields `min(base, max)`,
/// attempt `1` yields `min(base * num / den, max)`, and so on. Callers whose
/// retry counters start at `1` should pass `attempt.saturating_sub(1)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExponentialBackoff {
    /// Initial delay returned for attempt `0` (clamped to [`Self::max`]).
    pub base: Duration,
    /// Maximum delay returned for any attempt.
    pub max: Duration,
    /// Numerator of the per-attempt growth ratio (default `2`).
    pub multiplier_num: u32,
    /// Denominator of the per-attempt growth ratio (default `1`).
    pub multiplier_den: u32,
}

impl ExponentialBackoff {
    /// Creates an exponential backoff schedule with the standard `2x` (`2/1`)
    /// growth multiplier.
    #[must_use]
    pub const fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            multiplier_num: 2,
            multiplier_den: 1,
        }
    }

    /// Configures the per-attempt growth ratio `num / den` (for example,
    /// `(3, 2)` for `1.5x`).
    ///
    /// Invalid or shrinking ratios (`den == 0` or `num < den`) saturate to a
    /// constant `1/1` multiplier so delays never panic or divide by zero.
    #[must_use]
    pub const fn with_ratio(mut self, num: u32, den: u32) -> Self {
        if den == 0 || num < den {
            self.multiplier_num = 1;
            self.multiplier_den = 1;
        } else {
            self.multiplier_num = num;
            self.multiplier_den = den;
        }
        self
    }

    /// Computes the deterministic backoff delay for zero-based `attempt`,
    /// capped at [`Self::max`].
    ///
    /// Uses saturating `u128` nanosecond arithmetic so extreme `attempt` counts
    /// (including `u32::MAX`) never overflow or panic.
    #[must_use]
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let max_nanos = self.max.as_nanos();
        let base_nanos = self.base.as_nanos().min(max_nanos);
        if base_nanos == 0 || max_nanos == 0 || attempt == 0 {
            return duration_from_nanos_saturating(base_nanos);
        }

        let num = u128::from(self.multiplier_num);
        let den = u128::from(self.multiplier_den);
        if den == 0 || num <= den {
            return duration_from_nanos_saturating(base_nanos);
        }

        // Fast path for the common 2x doubling schedule.
        if den == 1 && num == 2 {
            let scaled = if attempt > base_nanos.leading_zeros() {
                max_nanos
            } else {
                (base_nanos << attempt).min(max_nanos)
            };
            return duration_from_nanos_saturating(scaled);
        }

        let exact_steps = attempt.min(MAX_EXACT_STEPS);
        let mut current = base_nanos;
        for _ in 0..exact_steps {
            let next = current
                .checked_mul(num)
                .map_or(max_nanos, |product| (product / den).min(max_nanos));
            if next == current || next >= max_nanos {
                return duration_from_nanos_saturating(next);
            }
            current = next;
        }

        let remaining = attempt - exact_steps;
        if remaining == 0 {
            return duration_from_nanos_saturating(current);
        }

        // Fallback for extreme attempt counts with near-unit ratios so runtime
        // remains O(log attempt) even for `attempt == u32::MAX`.
        let scaled = scale_q48_pow(current, num, den, remaining, max_nanos);
        duration_from_nanos_saturating(scaled)
    }

    /// Computes a deterministically jittered delay for zero-based `attempt`.
    ///
    /// `jitter_bps` is expressed in basis points (`0..=10_000`, where `10_000`
    /// is 100%; larger values are clamped to `10_000`). The returned delay lies
    /// within `[delay * (10_000 - jitter_bps) / 10_000, delay]`, guaranteeing
    /// it never exceeds [`Self::max`]. `sample` is an arbitrary caller-supplied
    /// `u64` entropy value (`0` maps to the lower bound, `u64::MAX` maps to the
    /// unjittered delay).
    #[must_use]
    pub fn delay_with_jitter(&self, attempt: u32, jitter_bps: u16, sample: u64) -> Duration {
        let delay_nanos = self.delay_for_attempt(attempt).as_nanos();
        let bps = u128::from(jitter_bps.min(MAX_JITTER_BPS));
        if delay_nanos == 0 || bps == 0 {
            return duration_from_nanos_saturating(delay_nanos);
        }

        let span = delay_nanos.saturating_mul(bps) / u128::from(MAX_JITTER_BPS);
        if span == 0 {
            return duration_from_nanos_saturating(delay_nanos);
        }

        let min_nanos = delay_nanos.saturating_sub(span);
        let offset = scale_u64_to_inclusive_span(sample, span);
        duration_from_nanos_saturating(min_nanos.saturating_add(offset))
    }

    /// Computes a deterministically jittered delay using a percentage in
    /// `0..=100` (values above `100` are clamped to `100`).
    ///
    /// Equivalent to [`Self::delay_with_jitter`] with `jitter_bps = percent *
    /// 100`. Passing `jitter_percent = 100` produces full jitter uniformly
    /// spanning `0..=delay_for_attempt(attempt)`.
    #[must_use]
    pub fn delay_with_jitter_percent(
        &self,
        attempt: u32,
        jitter_percent: u8,
        random_u64: u64,
    ) -> Duration {
        let bps = u16::from(jitter_percent.min(100)) * 100;
        self.delay_with_jitter(attempt, bps, random_u64)
    }
}

/// Scales `value` by `(num / den)^exponent` using Q48 fixed-point binary
/// exponentiation, clamping to `max_nanos`.
fn scale_q48_pow(value: u128, num: u128, den: u128, mut exponent: u32, max_nanos: u128) -> u128 {
    let one = 1_u128 << FALLBACK_FRAC_BITS;
    let mut factor = (num << FALLBACK_FRAC_BITS) / den;
    let mut acc = one;

    while exponent > 0 {
        if (exponent & 1) == 1 {
            acc = match acc.checked_mul(factor) {
                Some(product) => product >> FALLBACK_FRAC_BITS,
                None => return max_nanos,
            };
            if value
                .checked_mul(acc)
                .is_none_or(|scaled| (scaled >> FALLBACK_FRAC_BITS) >= max_nanos)
            {
                return max_nanos;
            }
        }
        exponent >>= 1;
        if exponent > 0 {
            factor = match factor.checked_mul(factor) {
                Some(product) => product >> FALLBACK_FRAC_BITS,
                None => return max_nanos,
            };
        }
    }

    value.checked_mul(acc).map_or(max_nanos, |scaled| {
        (scaled >> FALLBACK_FRAC_BITS).min(max_nanos)
    })
}

/// Maps a uniform `u64` sample onto the closed integer range `0..=span`.
fn scale_u64_to_inclusive_span(sample: u64, span: u128) -> u128 {
    if let Some(count) = span.checked_add(1)
        && let Some(product) = u128::from(sample).checked_mul(count)
    {
        return (product >> 64).min(span);
    }

    // Fallback only reachable when `span >= 2^64 - 1` (~584 years in nanos).
    u128::from(sample).min(span)
}

/// Converts a `u128` nanosecond count into a [`Duration`], saturating at
/// [`Duration::MAX`].
fn duration_from_nanos_saturating(nanos: u128) -> Duration {
    let secs = nanos / 1_000_000_000;
    let Ok(secs) = u64::try_from(secs) else {
        return Duration::MAX;
    };
    let subsec_nanos = (nanos % 1_000_000_000) as u32;
    Duration::new(secs, subsec_nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_doubling_schedule_caps_without_overflow() {
        let backoff = ExponentialBackoff::new(Duration::from_millis(250), Duration::from_secs(2));
        assert_eq!(backoff.delay_for_attempt(0), Duration::from_millis(250));
        assert_eq!(backoff.delay_for_attempt(1), Duration::from_millis(500));
        assert_eq!(backoff.delay_for_attempt(2), Duration::from_secs(1));
        assert_eq!(backoff.delay_for_attempt(3), Duration::from_secs(2));
        assert_eq!(backoff.delay_for_attempt(4), Duration::from_secs(2));
        assert_eq!(backoff.delay_for_attempt(u32::MAX), Duration::from_secs(2));
    }

    #[test]
    fn rational_multiplier_computes_exact_integer_steps() {
        let backoff = ExponentialBackoff::new(Duration::from_secs(1), Duration::from_secs(10))
            .with_ratio(3, 2);
        assert_eq!(backoff.delay_for_attempt(0), Duration::from_secs(1));
        assert_eq!(backoff.delay_for_attempt(1), Duration::from_millis(1500));
        assert_eq!(backoff.delay_for_attempt(2), Duration::from_millis(2250));
        assert_eq!(backoff.delay_for_attempt(3), Duration::from_millis(3375));
        assert_eq!(backoff.delay_for_attempt(20), Duration::from_secs(10));
        assert_eq!(backoff.delay_for_attempt(u32::MAX), Duration::from_secs(10));
    }

    #[test]
    fn invalid_and_edge_parameters_fail_safe() {
        let zero_den = ExponentialBackoff::new(Duration::from_secs(2), Duration::from_secs(10))
            .with_ratio(3, 0);
        assert_eq!(zero_den.delay_for_attempt(5), Duration::from_secs(2));

        let shrinking = ExponentialBackoff::new(Duration::from_secs(2), Duration::from_secs(10))
            .with_ratio(1, 2);
        assert_eq!(shrinking.delay_for_attempt(5), Duration::from_secs(2));

        let base_exceeds_max =
            ExponentialBackoff::new(Duration::from_secs(30), Duration::from_secs(5));
        assert_eq!(
            base_exceeds_max.delay_for_attempt(0),
            Duration::from_secs(5)
        );

        let zero_base = ExponentialBackoff::new(Duration::ZERO, Duration::from_secs(5));
        assert_eq!(zero_base.delay_for_attempt(10), Duration::ZERO);

        // Near-unit ratio with extreme attempt must terminate quickly and cap.
        let near_unit = ExponentialBackoff::new(Duration::from_secs(1), Duration::from_secs(60))
            .with_ratio(1_000_001, 1_000_000);
        assert_eq!(
            near_unit.delay_for_attempt(u32::MAX),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn deterministic_jitter_respects_bounds_and_endpoints() {
        let backoff = ExponentialBackoff::new(Duration::from_secs(1), Duration::from_secs(30));

        // 0% jitter leaves delay unchanged.
        assert_eq!(
            backoff.delay_with_jitter_percent(2, 0, 0),
            Duration::from_secs(4)
        );
        assert_eq!(
            backoff.delay_with_jitter_percent(2, 0, u64::MAX),
            Duration::from_secs(4)
        );

        // 25% jitter spans [3s, 4s] for attempt 2 (4s base).
        assert_eq!(
            backoff.delay_with_jitter_percent(2, 25, 0),
            Duration::from_secs(3)
        );
        assert_eq!(
            backoff.delay_with_jitter_percent(2, 25, u64::MAX),
            Duration::from_secs(4)
        );
        let mid = backoff.delay_with_jitter_percent(2, 25, u64::MAX / 2);
        assert!(mid >= Duration::from_secs(3) && mid <= Duration::from_secs(4));

        // 100% jitter (full jitter) spans [0, 4s].
        assert_eq!(backoff.delay_with_jitter_percent(2, 100, 0), Duration::ZERO);
        assert_eq!(
            backoff.delay_with_jitter_percent(2, 100, u64::MAX),
            Duration::from_secs(4)
        );

        // Values above 100% / 10_000 bps clamp safely without exceeding max.
        assert!(backoff.delay_with_jitter(10, u16::MAX, u64::MAX) <= Duration::from_secs(30));
    }
}
