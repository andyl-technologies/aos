//! Immutable accepted producer time window rechecked before new dispatch.
//!
//! Waiting for capacity cannot renew an independently signed acceptance. This
//! window belongs only to new admission and provider effects; exact historical
//! acknowledgement and physical guard readback have their own authority.

use anyhow::{ensure, Result};

pub(crate) struct AcceptedProducerWindow {
    issued_at: u64,
    valid_until: u64,
    uncertainty: u64,
}

impl AcceptedProducerWindow {
    /// Bounded grace period past `valid_until` during which already-admitted
    /// in-flight upload sessions (`StatusBatch`, `GrantPartsBatch`,
    /// `ReportPartsBatch`, `CompleteBatch`, `Abort`) may continue while an
    /// acceptance artifact rotates. New `BeginBatch` admissions always require
    /// [`Self::latest_now`] (`< valid_until`).
    pub(crate) const IN_FLIGHT_ROTATION_GRACE_SECONDS: u64 = 3_600;

    pub(crate) fn new(issued_at: u64, valid_until: u64, uncertainty: u64) -> Result<Self> {
        ensure!(
            issued_at < valid_until && (1..30).contains(&uncertainty),
            "accepted producer window is invalid"
        );
        Ok(Self {
            issued_at,
            valid_until,
            uncertainty,
        })
    }

    pub(crate) fn bounds(&self) -> (u64, u64) {
        (self.issued_at, self.valid_until)
    }

    /// Strict producer-window check required for new `BeginBatch` admissions.
    pub(crate) fn latest_now(&self, now: u64) -> Result<u64> {
        let latest = now
            .checked_add(self.uncertainty)
            .ok_or_else(|| anyhow::anyhow!("accepted producer clock overflow"))?;
        ensure!(
            self.issued_at <= now && latest < self.valid_until,
            "accepted producer window expired or clock regressed"
        );
        Ok(latest)
    }

    /// Bounded grace check for already-admitted in-flight sessions across an
    /// acceptance-window rotation.
    ///
    /// Permits `latest < valid_until + IN_FLIGHT_ROTATION_GRACE_SECONDS` while
    /// still rejecting clock regressions before `issued_at` and overflow.
    pub(crate) fn latest_now_in_flight(&self, now: u64) -> Result<u64> {
        let latest = now
            .checked_add(self.uncertainty)
            .ok_or_else(|| anyhow::anyhow!("accepted producer clock overflow"))?;
        let grace_until = self
            .valid_until
            .saturating_add(Self::IN_FLIGHT_ROTATION_GRACE_SECONDS);
        ensure!(
            self.issued_at <= now && latest < grace_until,
            "accepted producer in-flight grace expired or clock regressed"
        );
        Ok(latest)
    }

    /// Bounded grace check for a specific already-admitted session, capped by
    /// both [`Self::IN_FLIGHT_ROTATION_GRACE_SECONDS`] and the session's
    /// original `session_expires_at`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn latest_now_for_session(&self, now: u64, session_expires_at: u64) -> Result<u64> {
        let latest = self.latest_now_in_flight(now)?;
        ensure!(
            latest < session_expires_at,
            "accepted producer session horizon expired"
        );
        Ok(latest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_wait_cannot_renew_original_signed_window() {
        let window = AcceptedProducerWindow::new(100, 130, 2).unwrap();
        assert_eq!(window.latest_now(100).unwrap(), 102);
        assert_eq!(window.latest_now(127).unwrap(), 129);
        assert!(window.latest_now(128).is_err());
        assert!(window.latest_now(129).is_err());
        assert!(window.latest_now(99).is_err());
        assert!(window.latest_now(u64::MAX).is_err());
    }

    #[test]
    fn in_flight_rotation_grace_allows_admitted_sessions_but_rejects_new_begin_after_valid_until() {
        let window = AcceptedProducerWindow::new(100, 130, 2).unwrap();
        let grace = AcceptedProducerWindow::IN_FLIGHT_ROTATION_GRACE_SECONDS;

        // New BeginBatch (strict latest_now) fails at valid_until - uncertainty.
        assert!(window.latest_now(128).is_err());
        assert!(window.latest_now(130).is_err());

        // Already-admitted in-flight sessions succeed within bounded grace.
        assert_eq!(window.latest_now_in_flight(128).unwrap(), 130);
        assert_eq!(window.latest_now_in_flight(130).unwrap(), 132);
        assert_eq!(
            window.latest_now_in_flight(130 + grace - 3).unwrap(),
            130 + grace - 1
        );

        // Grace is strictly bounded and rejects clock regressions before issued_at.
        assert!(window.latest_now_in_flight(130 + grace - 2).is_err());
        assert!(window.latest_now_in_flight(130 + grace).is_err());
        assert!(window.latest_now_in_flight(99).is_err());
        assert!(window.latest_now_in_flight(u64::MAX).is_err());

        // Original session expiry still caps an in-flight session inside grace.
        assert_eq!(window.latest_now_for_session(135, 200).unwrap(), 137);
        assert!(window.latest_now_for_session(198, 200).is_err());
    }

    #[test]
    fn malformed_bounds_fail_before_dispatch() {
        assert!(AcceptedProducerWindow::new(130, 130, 1).is_err());
        assert!(AcceptedProducerWindow::new(131, 130, 1).is_err());
        assert!(AcceptedProducerWindow::new(100, 130, 0).is_err());
        assert!(AcceptedProducerWindow::new(100, 130, 30).is_err());
    }
}
