//! Durable unresolved sessions and conservative Native observation intervals.
//!
//! A session is committed before its first sample and is never cleared by
//! serving. Every returned interval covers a fresh post-commit observation under
//! externally reviewed uncertainty, latency and whole-second rounding bounds.
//! Successful observations do not authorize automatic restart; an unresolved
//! session requires a later explicit reviewed operator resolution.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context as _, Result};
use aos_hub_db::storage_authority::lease::LeaseClock;
use aos_hub_db::storage_authority::lease::LeaseInteger;

use crate::authority_journal::{AuthorityClockSession, AuthorityJournal};

/// Maximum consecutive transient commit-latency spikes tolerated before
/// permanently latching `continuity.failed = true`.
const MAX_CONSECUTIVE_LATENCY_SPIKES: u32 = 3;

/// Number of immediate in-call retries attempted when a commit exceeds the
/// reviewed latency bound without any clock rollback.
const LATENCY_RETRY_ATTEMPTS: u32 = 2;

pub(super) trait ClockSource: Send + Sync {
    fn observe(&self) -> Result<LeaseClock>;

    /// Marks an orderly process shutdown so routine restarts resume without
    /// offline recovery. No-op for deterministic test clocks.
    fn mark_clean_shutdown(&self) -> Result<()> {
        Ok(())
    }
}

struct ClockContinuity {
    greatest_sample: i64,
    failed: bool,
    consecutive_latency_spikes: u32,
}

enum ObservationFailure {
    /// Transient slow disk commit where wall time still advanced monotonically.
    TransientLatency(anyhow::Error),
    /// Clock rollback, overflow, or journal integrity failure — immediately fatal.
    Fatal(anyhow::Error),
}

pub(super) struct NativeClock {
    session: AuthorityClockSession,
    uncertainty: i64,
    latency_seconds: i64,
    continuity: Mutex<ClockContinuity>,
}

impl NativeClock {
    pub(super) fn new(
        journal: AuthorityJournal,
        uncertainty: i64,
        latency_seconds: i64,
        retained_floor: i64,
    ) -> Result<Self> {
        Self::new_with_resolution(journal, uncertainty, latency_seconds, retained_floor, None)
    }

    pub(super) fn new_with_resolution(
        journal: AuthorityJournal,
        uncertainty: i64,
        latency_seconds: i64,
        retained_floor: i64,
        resolution: Option<&crate::authority_journal::recovery::ClockRecoveryReceipt>,
    ) -> Result<Self> {
        ensure!(
            uncertainty >= 0 && latency_seconds > 0 && retained_floor >= 0,
            "invalid clock qualification"
        );
        let total = uncertainty
            .checked_add(latency_seconds)
            .and_then(|value| value.checked_add(1))
            .context("clock interval qualification overflow")?;
        let current = journal.load()?;
        ensure!(
            total
                <= current
                    .journal
                    .policy
                    .timing_profile
                    .maximum_clock_uncertainty
                    .get(),
            "uncertainty, commit latency and rounding exceed reviewed profile"
        );
        // No SystemTime sample precedes this actual retained claim. A crash or
        // failed bound check cannot silently regain clock authority on restart.
        let session = match resolution {
            Some(receipt) => journal.begin_recovered_clock_session(receipt)?,
            None => journal.begin_clock_observation_session()?,
        };
        Ok(Self {
            session,
            uncertainty,
            latency_seconds,
            continuity: Mutex::new(ClockContinuity {
                greatest_sample: retained_floor,
                failed: false,
                consecutive_latency_spikes: 0,
            }),
        })
    }

    fn observe_once(
        &self,
        continuity: &mut ClockContinuity,
    ) -> std::result::Result<LeaseClock, ObservationFailure> {
        let monotonic_start = Instant::now();
        let start = sample().map_err(ObservationFailure::Fatal)?;
        if start < continuity.greatest_sample {
            return Err(ObservationFailure::Fatal(anyhow::anyhow!(
                "authority clock rolled backwards"
            )));
        }
        continuity.greatest_sample = start;
        let padding = self
            .latency_seconds
            .checked_add(1)
            .context("clock rounding overflow")
            .map_err(ObservationFailure::Fatal)?;
        let ceiling = start
            .checked_add(padding)
            .context("clock ceiling overflow")
            .map_err(ObservationFailure::Fatal)?;
        let uncertainty = self
            .uncertainty
            .checked_add(padding)
            .context("clock uncertainty overflow")
            .map_err(ObservationFailure::Fatal)?;
        if start < uncertainty {
            return Err(ObservationFailure::Fatal(anyhow::anyhow!(
                "clock interval has a negative lower bound"
            )));
        }
        // Retain the actual sample as the monotonic floor. Commit latency
        // widens the interval; it must not manufacture a future observation
        // that an immediate consumer would mistake for clock rollback.
        let interval = LeaseClock {
            observed_at: start,
            uncertainty,
        };
        self.session
            .retain_ceiling(interval)
            .map_err(ObservationFailure::Fatal)?;

        // This actual observation follows the last commit and every operation
        // it could delay. It exposes no time unless the durable interval covers
        // it; no further commit/await follows, so there is no recursive observer.
        let final_sample = sample().map_err(ObservationFailure::Fatal)?;
        if final_sample < continuity.greatest_sample {
            return Err(ObservationFailure::Fatal(anyhow::anyhow!(
                "authority clock rolled backwards after commit"
            )));
        }
        continuity.greatest_sample = final_sample;
        let max_elapsed = Duration::from_secs(
            u64::try_from(self.latency_seconds).map_err(|e| ObservationFailure::Fatal(e.into()))?,
        );
        if monotonic_start.elapsed() > max_elapsed || final_sample > ceiling {
            return Err(ObservationFailure::TransientLatency(anyhow::anyhow!(
                "clock observation exceeded reviewed interval"
            )));
        }
        LeaseInteger::new(start).map_err(ObservationFailure::Fatal)?;
        Ok(interval)
    }
}

impl ClockSource for NativeClock {
    fn observe(&self) -> Result<LeaseClock> {
        let mut continuity = self
            .continuity
            .lock()
            .map_err(|_| anyhow::anyhow!("authority clock continuity unavailable"))?;
        ensure!(!continuity.failed, "authority clock session is uncertain");

        let mut last_latency_error: Option<anyhow::Error> = None;
        for attempt in 0..=LATENCY_RETRY_ATTEMPTS {
            match self.observe_once(&mut continuity) {
                Ok(interval) => {
                    continuity.consecutive_latency_spikes = 0;
                    return Ok(interval);
                }
                Err(ObservationFailure::Fatal(error)) => {
                    // Clock rollback or integrity error latches immediately.
                    continuity.failed = true;
                    return Err(error);
                }
                Err(ObservationFailure::TransientLatency(error)) => {
                    continuity.consecutive_latency_spikes =
                        continuity.consecutive_latency_spikes.saturating_add(1);
                    tracing::warn!(
                        attempt = attempt + 1,
                        consecutive_spikes = continuity.consecutive_latency_spikes,
                        "authority journal commit exceeded latency bound without clock rollback"
                    );
                    if continuity.consecutive_latency_spikes >= MAX_CONSECUTIVE_LATENCY_SPIKES {
                        continuity.failed = true;
                        return Err(error);
                    }
                    last_latency_error = Some(error);
                }
            }
        }
        Err(last_latency_error
            .unwrap_or_else(|| anyhow::anyhow!("clock observation exceeded reviewed interval")))
    }

    fn mark_clean_shutdown(&self) -> Result<()> {
        let continuity = self
            .continuity
            .lock()
            .map_err(|_| anyhow::anyhow!("authority clock continuity unavailable"))?;
        ensure!(
            !continuity.failed,
            "refusing clean-shutdown marker after failed clock continuity"
        );
        self.session.mark_clean_shutdown()
    }
}

fn sample() -> Result<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}
