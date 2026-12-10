//! Snapshot freshness and structure evaluator.

use std::path::Path;

use crate::advisory::CalendarDate;
use crate::advisory::snapshot::{AdvisorySnapshotFile, load_snapshot_from_path};

use super::CheckAccumulator;

/// Result of evaluating the advisory snapshot file.
pub(super) struct SnapshotEval {
    pub(super) data: Option<AdvisorySnapshotFile>,
    pub(super) generated_date: Option<CalendarDate>,
}

/// Validates snapshot structure and, in live mode, freshness against `today`.
pub(super) fn evaluate_snapshot(
    snapshot_path: &Path,
    today: Option<CalendarDate>,
    acc: &mut CheckAccumulator,
) -> SnapshotEval {
    let mut generated_date = None;
    let data = match load_snapshot_from_path(snapshot_path) {
        Ok((snapshot, _)) => {
            match CalendarDate::parse_iso(&snapshot.generated_on) {
                Ok(generated) => {
                    generated_date = Some(generated);
                    if let Some(today) = today {
                        let age = today.days_since(generated);
                        if age < 0 {
                            acc.record_failure(
                                "snapshot-freshness",
                                "advisory.snapshot-future-dated",
                                format!(
                                    "advisory snapshot generated_on ({}) is in the future relative to {today}",
                                    snapshot.generated_on
                                ),
                                "Correct generated_on in security/advisories/snapshot.json or pass an accurate --today date",
                            );
                        } else if age > snapshot.maximum_age_days {
                            acc.record_failure(
                                "snapshot-freshness",
                                "advisory.snapshot-stale",
                                format!(
                                    "advisory snapshot is {age} days old (generated {}); maximum is {} days",
                                    snapshot.generated_on, snapshot.maximum_age_days
                                ),
                                "Refresh security/advisories/snapshot.json (rustsec_revision and generated_on) and update the fetchgit hash in tests/advisory-gate/default.nix",
                            );
                        } else {
                            acc.record_pass(
                                "snapshot-freshness",
                                format!(
                                    "snapshot {} is {age}/{} days old",
                                    snapshot.generated_on, snapshot.maximum_age_days
                                ),
                            );
                        }
                    } else {
                        acc.record_pass(
                            "snapshot-freshness",
                            format!(
                                "hermetic mode: snapshot {} structure valid (max age {}d)",
                                snapshot.generated_on, snapshot.maximum_age_days
                            ),
                        );
                    }
                }
                Err(error) => {
                    acc.record_failure(
                        "snapshot-freshness",
                        "advisory.snapshot-invalid",
                        format!("{error:#}"),
                        "Fix generated_on in security/advisories/snapshot.json",
                    );
                }
            }
            Some(snapshot)
        }
        Err(error) => {
            acc.record_failure(
                "snapshot-freshness",
                "advisory.snapshot-invalid",
                format!("{error:#}"),
                "Repair security/advisories/snapshot.json",
            );
            None
        }
    };

    SnapshotEval {
        data,
        generated_date,
    }
}
