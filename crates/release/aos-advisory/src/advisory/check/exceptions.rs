//! Advisory exception expiry, policy bounds, and uniqueness evaluator.

use std::collections::BTreeSet;
use std::path::Path;

use crate::advisory::snapshot::load_exceptions_from_path;
use crate::advisory::{CalendarDate, CheckFailure, CheckItemResult, MAX_EXCEPTION_DAYS};

use super::CheckAccumulator;

/// Result of evaluating the repository's advisory exceptions file.
pub(super) struct ExceptionsEval {
    pub(super) active_pairs: BTreeSet<(String, String)>,
    pub(super) ok: bool,
}

/// Validates exception metadata completeness, expiry windows, and duplicate detection.
pub(super) fn evaluate_exceptions(
    exceptions_path: &Path,
    today: Option<CalendarDate>,
    snapshot_generated_date: Option<CalendarDate>,
    acc: &mut CheckAccumulator,
) -> ExceptionsEval {
    let mut active_pairs = BTreeSet::new();
    let mut ok = false;

    match load_exceptions_from_path(exceptions_path) {
        Ok(exceptions_file) => {
            let mut exc_issues = Vec::new();
            for entry in &exceptions_file.exceptions {
                if entry.id.trim().is_empty()
                    || entry.component.trim().is_empty()
                    || entry.owner.trim().is_empty()
                    || entry.reason.trim().is_empty()
                    || entry.remediation.trim().is_empty()
                {
                    exc_issues.push((
                        "advisory.exception-incomplete",
                        format!(
                            "exception {} for {} is missing required metadata",
                            entry.id, entry.component
                        ),
                        "Populate id, component, owner, reason, remediation, and expires_on in security/advisories/exceptions.json",
                    ));
                    continue;
                }
                match CalendarDate::parse_iso(&entry.expires_on) {
                    Ok(expiry) => {
                        let bounds_violation = check_expiry_bounds(
                            &entry.id,
                            &entry.component,
                            &entry.expires_on,
                            expiry,
                            today,
                            snapshot_generated_date,
                        );
                        if let Some(issue) = bounds_violation {
                            exc_issues.push(issue);
                        } else {
                            let pair = (entry.id.clone(), entry.component.clone());
                            if !active_pairs.insert(pair) {
                                exc_issues.push((
                                    "advisory.exception-duplicate",
                                    format!(
                                        "duplicate advisory exception {} for {}",
                                        entry.id, entry.component
                                    ),
                                    "Remove duplicate entries in security/advisories/exceptions.json",
                                ));
                            }
                        }
                    }
                    Err(error) => {
                        exc_issues.push((
                            "advisory.exception-invalid-date",
                            format!(
                                "exception {} has invalid expires_on: {error:#}",
                                entry.id
                            ),
                            "Use an ISO YYYY-MM-DD date for expires_on in security/advisories/exceptions.json",
                        ));
                    }
                }
            }

            if exc_issues.is_empty() {
                ok = true;
                acc.record_pass(
                    "exceptions",
                    format!(
                        "{} active exceptions within 90-day policy",
                        exceptions_file.exceptions.len()
                    ),
                );
            } else {
                acc.checks.push(CheckItemResult {
                    name: "exceptions".to_string(),
                    passed: false,
                    summary: format!("{} exception policy violations", exc_issues.len()),
                });
                for (code, summary, remediation) in exc_issues {
                    acc.failures.push(CheckFailure {
                        code: code.to_string(),
                        summary,
                        remediation: remediation.to_string(),
                    });
                }
            }
        }
        Err(error) => {
            acc.record_failure(
                "exceptions",
                "advisory.exceptions-invalid",
                format!("{error:#}"),
                "Repair security/advisories/exceptions.json",
            );
        }
    }

    ExceptionsEval { active_pairs, ok }
}

fn check_expiry_bounds(
    id: &str,
    component: &str,
    expires_on: &str,
    expiry: CalendarDate,
    today: Option<CalendarDate>,
    snapshot_generated_date: Option<CalendarDate>,
) -> Option<(&'static str, String, &'static str)> {
    if let Some(today) = today {
        let remaining = expiry.days_since(today);
        if remaining < 0 {
            return Some((
                "advisory.exception-expired",
                format!(
                    "advisory exception {id} for {component} expired on {expires_on} ({} days ago)",
                    -remaining
                ),
                "Resolve the underlying vulnerability or renew the bounded exception in security/advisories/exceptions.json after security review",
            ));
        }
        if remaining > MAX_EXCEPTION_DAYS {
            return Some((
                "advisory.exception-oversized",
                format!(
                    "advisory exception {id} for {component} expires in {remaining} days (maximum is {MAX_EXCEPTION_DAYS} days)"
                ),
                "Shorten expires_on in security/advisories/exceptions.json to at most 90 days from today",
            ));
        }
        return None;
    }

    if let Some(snapshot_date) = snapshot_generated_date {
        let remaining = expiry.days_since(snapshot_date);
        if remaining < 0 {
            return Some((
                "advisory.exception-expired",
                format!(
                    "advisory exception {id} for {component} expired {expires_on} before snapshot date {snapshot_date}"
                ),
                "Resolve the underlying vulnerability or update expires_on in security/advisories/exceptions.json to on or after snapshot.generated_on",
            ));
        }
        if remaining > MAX_EXCEPTION_DAYS {
            return Some((
                "advisory.exception-oversized",
                format!(
                    "advisory exception {id} for {component} exceeds {MAX_EXCEPTION_DAYS} days from snapshot date {snapshot_date} ({remaining} days)"
                ),
                "Shorten expires_on in security/advisories/exceptions.json to at most 90 days from snapshot.generated_on",
            ));
        }
    }

    None
}
