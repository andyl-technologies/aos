//! Monotonic deadline tracking for bounded provider operations and transports.
//!
//! Activation providers and boundary observers enforce per-invocation timeouts
//! using the host's monotonic clock. Keeping `Instant::now()` behind
//! [`Deadline`] ensures monotonic time never leaks into desired state, journal
//! records, revisions, or emitted evidence while centralizing the single
//! workspace-justified `clippy::disallowed_methods` allowance.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};

/// A monotonic point in time bounding one live provider operation or transport exchange.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Deadline {
    expires_at: Instant,
}

impl Deadline {
    /// Constructs a deadline `timeout` in the future.
    ///
    /// # Errors
    ///
    /// Returns an error if `timeout` is zero or overflows the monotonic clock.
    pub fn from_duration(timeout: Duration) -> Result<Self> {
        ensure!(!timeout.is_zero(), "operation deadline expired");
        let expires_at = monotonic_now()
            .checked_add(timeout)
            .context("operation deadline overflow")?;
        Ok(Self { expires_at })
    }

    /// Constructs a deadline `timeout_ms` milliseconds in the future.
    ///
    /// # Errors
    ///
    /// Returns an error if `timeout_ms` is zero or overflows the monotonic clock.
    pub fn from_timeout_ms(timeout_ms: u64) -> Result<Self> {
        Self::from_duration(Duration::from_millis(timeout_ms))
    }

    /// Returns the non-zero time remaining until this deadline, or `None` once expired.
    #[must_use]
    pub fn remaining(&self) -> Option<Duration> {
        self.expires_at
            .checked_duration_since(monotonic_now())
            .filter(|duration| !duration.is_zero())
    }

    /// Returns the remaining budget in milliseconds (at least `1` while unexpired).
    ///
    /// # Errors
    ///
    /// Returns an error when the deadline has expired or the remaining
    /// millisecond count overflows `u64`.
    pub fn remaining_ms(&self) -> Result<u64> {
        let remaining = self.remaining().context("operation deadline expired")?;
        u64::try_from(remaining.as_millis().max(1)).context("operation deadline overflow")
    }

    /// Returns `true` once this deadline has elapsed.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.remaining().is_none()
    }
}

// Monotonic time only bounds live subprocess or transport execution; it never
// enters desired state, revisions, journal identities, or emitted evidence.
#[allow(
    clippy::disallowed_methods,
    reason = "monotonic deadlines bound live operations without entering deterministic state"
)]
pub(crate) fn monotonic_now() -> Instant {
    Instant::now()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn zero_timeout_is_rejected_as_expired() {
        assert!(Deadline::from_timeout_ms(0).is_err());
        assert!(Deadline::from_duration(Duration::ZERO).is_err());
    }

    #[test]
    fn unexpired_deadline_reports_positive_remaining_budget() {
        let deadline = Deadline::from_timeout_ms(5_000).unwrap();
        assert!(!deadline.is_expired());
        assert!(deadline.remaining().is_some());
        let ms = deadline.remaining_ms().unwrap();
        assert!((1..=5_000).contains(&ms));
    }

    #[test]
    fn elapsed_deadline_reports_expired() {
        let deadline = Deadline::from_duration(Duration::from_nanos(1)).unwrap();
        std::thread::sleep(Duration::from_millis(2));
        assert!(deadline.is_expired());
        assert_eq!(deadline.remaining(), None);
        assert!(deadline.remaining_ms().is_err());
    }
}
