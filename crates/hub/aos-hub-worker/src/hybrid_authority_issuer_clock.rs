//! Durable monotonic clock-floor state for the Worker authority issuer.
//!
//! Durable Objects may evict and restart between requests, resetting any
//! in-memory `Cell<i64>` back to zero. Persisting the highest observed clock
//! floor under a dedicated versioned storage key ensures a restarted isolate
//! cannot accept a regressed wall-clock reading even after failed issuance
//! attempts or `Current` queries that did not rewrite the main journal head.
//!
//! ```json
//! {"version":1,"clock_floor":1730000000}
//! ```

use anyhow::{Context as _, Result, ensure};
use aos_hub_db::storage_authority::lease::LeaseClock;
use serde::{Deserialize, Serialize};

/// Durable Object storage key retaining the monotonic issuer clock floor.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) const CLOCK_FLOOR_STORAGE_KEY: &str = "issuer-clock-floor-v1";

/// Versioned durable clock-floor record persisted in DO storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableClockFloor {
    /// Record format version; only version 1 is accepted.
    pub(crate) version: u8,
    /// Largest observed Unix timestamp (seconds) ever admitted by this issuer.
    pub(crate) clock_floor: i64,
}

impl DurableClockFloor {
    /// Constructs a validated version-1 durable clock-floor record.
    ///
    /// # Errors
    /// Returns an error if `clock_floor` is negative.
    pub(crate) fn new(clock_floor: i64) -> Result<Self> {
        ensure!(clock_floor >= 0, "durable issuer clock floor is negative");
        Ok(Self {
            version: 1,
            clock_floor,
        })
    }

    /// Serializes this record into its canonical JSON wire representation.
    ///
    /// # Errors
    /// Returns an error if the floor is invalid or JSON encoding fails.
    pub(crate) fn encode(&self) -> Result<String> {
        ensure!(self.version == 1, "unsupported durable clock floor version");
        ensure!(
            self.clock_floor >= 0,
            "durable issuer clock floor is negative"
        );
        serde_json::to_string(self).context("encoding durable issuer clock floor")
    }

    /// Decodes and validates a persisted durable clock-floor record.
    ///
    /// Corrupt or unknown-version records fail closed rather than resetting to
    /// zero.
    ///
    /// # Errors
    /// Returns an error for malformed JSON, unsupported versions, or negative
    /// timestamps.
    pub(crate) fn decode(raw: &str) -> Result<Self> {
        let record: Self =
            serde_json::from_str(raw).context("decoding durable issuer clock floor")?;
        ensure!(
            record.version == 1,
            "unsupported durable clock floor version"
        );
        ensure!(
            record.clock_floor >= 0,
            "durable issuer clock floor is negative"
        );
        Ok(record)
    }
}

/// Computes the effective monotonic clock floor from durable storage, the
/// retained issuer journal head (for backward-compatible hydration), and any
/// in-memory observation floor.
///
/// # Errors
/// Returns an error if any persisted or in-memory floor is negative.
pub(crate) fn hydrate_clock_floor(
    persisted_floor: Option<i64>,
    journal_floor: Option<i64>,
    in_memory_floor: i64,
) -> Result<i64> {
    if let Some(floor) = persisted_floor {
        ensure!(floor >= 0, "persisted issuer clock floor is negative");
    }
    if let Some(floor) = journal_floor {
        ensure!(floor >= 0, "journal issuer clock floor is negative");
    }
    ensure!(
        in_memory_floor >= 0,
        "in-memory issuer clock floor is negative"
    );
    Ok(persisted_floor
        .unwrap_or(0)
        .max(journal_floor.unwrap_or(0))
        .max(in_memory_floor))
}

/// Validates a new wall-clock observation against the hydrated monotonic floor.
///
/// # Errors
/// Returns an error if `observed_at` rolled back behind `floor` or if the
/// uncertainty bound is negative.
pub(crate) fn advance_clock_floor(
    observed_at: i64,
    uncertainty: i64,
    floor: i64,
) -> Result<(LeaseClock, i64)> {
    ensure!(floor >= 0, "issuer clock floor is negative");
    ensure!(uncertainty >= 0, "issuer clock uncertainty is negative");
    ensure!(
        observed_at >= floor,
        "issuer clock rolled back behind durable floor"
    );
    Ok((
        LeaseClock {
            observed_at,
            uncertainty,
        },
        observed_at,
    ))
}

/// Computes the next durable clock floor to persist inside an atomic storage
/// transaction, refusing any rollback behind an already-persisted floor.
///
/// Returns `Ok(Some(next))` when storage must be updated, or `Ok(None)` when
/// the stored floor already equals `observed_at`.
///
/// # Errors
/// Returns an error if `observed_at` is negative or strictly behind `stored`.
pub(crate) fn next_durable_clock_floor(
    stored: Option<i64>,
    observed_at: i64,
) -> Result<Option<DurableClockFloor>> {
    ensure!(observed_at >= 0, "observed issuer clock is negative");
    if let Some(existing) = stored {
        ensure!(existing >= 0, "persisted issuer clock floor is negative");
        ensure!(
            observed_at >= existing,
            "issuer clock rolled back behind durable storage floor"
        );
        if observed_at == existing {
            return Ok(None);
        }
    }
    Ok(Some(DurableClockFloor::new(observed_at)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_clock_floor_roundtrips_and_rejects_corruption() {
        let encoded = DurableClockFloor::new(1_730_000_123)
            .unwrap()
            .encode()
            .unwrap();
        let decoded = DurableClockFloor::decode(&encoded).unwrap();
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.clock_floor, 1_730_000_123);

        for bad in [
            "",
            "{}",
            r#"{"version":2,"clock_floor":100}"#,
            r#"{"version":1,"clock_floor":-1}"#,
            r#"{"version":1,"clock_floor":100,"extra":true}"#,
        ] {
            assert!(DurableClockFloor::decode(bad).is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn restart_hydration_prevents_clock_regression_after_do_eviction() {
        // Before eviction, isolate observed T = 1000 and persisted it even if
        // the journal head was still at T = 900 (e.g., after a Current or
        // aborted operation).
        let persisted = next_durable_clock_floor(None, 1000).unwrap().unwrap();
        assert_eq!(persisted.clock_floor, 1000);

        // After DO eviction and cold restart, in-memory Cell resets to 0.
        let floor_after_restart =
            hydrate_clock_floor(Some(persisted.clock_floor), Some(900), 0).unwrap();
        assert_eq!(floor_after_restart, 1000);

        // A regressed wall clock (999 or 950) fails closed.
        assert!(advance_clock_floor(999, 2, floor_after_restart).is_err());
        assert!(advance_clock_floor(950, 2, floor_after_restart).is_err());
        assert!(next_durable_clock_floor(Some(persisted.clock_floor), 999).is_err());

        // Same or advancing wall clock succeeds and persists monotonically.
        let (clock_same, next_floor) = advance_clock_floor(1000, 2, floor_after_restart).unwrap();
        assert_eq!(clock_same.observed_at, 1000);
        assert_eq!(next_floor, 1000);
        assert!(
            next_durable_clock_floor(Some(1000), 1000)
                .unwrap()
                .is_none()
        );

        let (clock_fwd, next_floor) = advance_clock_floor(1005, 2, next_floor).unwrap();
        assert_eq!(clock_fwd.observed_at, 1005);
        assert_eq!(next_floor, 1005);
        assert_eq!(
            next_durable_clock_floor(Some(1000), 1005)
                .unwrap()
                .unwrap()
                .clock_floor,
            1005
        );
    }

    #[test]
    fn legacy_do_without_clock_floor_key_hydrates_from_journal_floor() {
        let floor = hydrate_clock_floor(None, Some(1_700_000_500), 0).unwrap();
        assert_eq!(floor, 1_700_000_500);
        assert!(advance_clock_floor(1_700_000_499, 2, floor).is_err());
        assert!(advance_clock_floor(1_700_000_500, 2, floor).is_ok());
    }
}
