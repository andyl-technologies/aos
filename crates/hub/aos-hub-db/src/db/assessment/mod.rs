//! Normalized database persistence for Hub package assessments.
//!
//! All queries use the portable SQL subset translated by [`crate::dialect::Dialect`]
//! so one implementation serves SQLite, Cloudflare Durable Object SQLite,
//! PostgreSQL, and MySQL. List queries use deterministic keyset pagination
//! rather than stateful server-side snapshot tables.

mod alerts;
mod dispositions;
mod records;
mod scans;
mod schedules;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

pub use records::{
    AlertTransitionSummary, AssessmentAlertRecord, AssessmentAlertState,
    AssessmentDispositionRecord, AssessmentHeadRecord, AssessmentInventoryRecord,
    AssessmentScanRecord, AssessmentScanState, AssessmentScheduleRecord, KeysetPage,
};
pub use scans::DEFAULT_ASSESSMENT_SCAN_LEASE_SECS;
