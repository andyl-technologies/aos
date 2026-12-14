//! Cancellation and bounded process execution controls for native handlers.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// A cancellation signal shared with an in-flight trusted adapter.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Requests bounded cancellation of the current execution.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Reports whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Exposes the bounded attempt controls available to a trusted adapter.
pub trait RuntimeControl {
    /// Reports whether the controller has requested cancellation.
    fn is_cancelled(&self) -> bool;

    /// Returns the elapsed transaction budget in milliseconds.
    fn elapsed_millis(&self) -> u64;

    /// Returns the remaining time in this attempt.
    fn attempt_remaining_millis(&self) -> u64;

    /// Returns the remaining total recovery budget.
    fn recovery_remaining_millis(&self) -> u64;
}

/// Fixed or deadline-bounded [`RuntimeControl`] with optional cancellation.
///
/// Replaces per-caller budget wrappers for store imports, handler invocations,
/// module evaluation, and staging helpers. By default the control reports a
/// constant millisecond budget with no cancellation signal; callers may attach
/// a [`CancellationToken`] with [`Self::with_cancellation`] and subtract
/// monotonic elapsed time since a starting [`Instant`] with
/// [`Self::with_deadline_from`].
#[derive(Clone, Copy, Debug)]
pub struct FixedRuntimeControl<'a> {
    timeout_ms: u64,
    cancellation: Option<&'a CancellationToken>,
    started: Option<Instant>,
}

impl<'a> FixedRuntimeControl<'a> {
    /// Creates a fixed runtime budget measured in milliseconds.
    #[must_use]
    pub const fn new(timeout_ms: u64) -> Self {
        Self {
            timeout_ms,
            cancellation: None,
            started: None,
        }
    }

    /// Attaches a cooperative cancellation signal to this runtime control.
    #[must_use]
    pub const fn with_cancellation(mut self, cancellation: &'a CancellationToken) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    /// Tracks remaining budget by subtracting monotonic time elapsed since
    /// `started` from the configured timeout.
    #[must_use]
    pub const fn with_deadline_from(mut self, started: Instant) -> Self {
        self.started = Some(started);
        self
    }
}

impl RuntimeControl for FixedRuntimeControl<'_> {
    fn is_cancelled(&self) -> bool {
        self.cancellation
            .is_some_and(CancellationToken::is_cancelled)
    }

    fn elapsed_millis(&self) -> u64 {
        0
    }

    fn attempt_remaining_millis(&self) -> u64 {
        match self.started {
            Some(started) => {
                let elapsed = crate::provider::deadline::monotonic_now()
                    .saturating_duration_since(started)
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64;
                self.timeout_ms.saturating_sub(elapsed)
            }
            None => self.timeout_ms,
        }
    }

    fn recovery_remaining_millis(&self) -> u64 {
        self.attempt_remaining_millis()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn fixed_control_reports_constant_budget_without_cancellation_or_deadline() {
        let control = FixedRuntimeControl::new(60_000);

        assert!(!control.is_cancelled());
        assert_eq!(control.elapsed_millis(), 0);
        assert_eq!(control.attempt_remaining_millis(), 60_000);
        assert_eq!(control.recovery_remaining_millis(), 60_000);
    }

    #[test]
    fn fixed_control_forwards_cancellation_token() {
        let token = CancellationToken::default();
        let control = FixedRuntimeControl::new(5_000).with_cancellation(&token);

        assert!(!control.is_cancelled());
        token.cancel();
        assert!(control.is_cancelled());
    }

    #[test]
    fn fixed_control_with_deadline_subtracts_elapsed_time() {
        let started = crate::provider::deadline::monotonic_now();
        let control = FixedRuntimeControl::new(5).with_deadline_from(started);

        assert_eq!(control.elapsed_millis(), 0);
        assert!(control.attempt_remaining_millis() <= 5);

        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(control.attempt_remaining_millis(), 0);
        assert_eq!(control.recovery_remaining_millis(), 0);
    }
}
