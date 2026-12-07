//! Repository advisory check evaluation and Nix advisory gate execution.

use super::*;

/// Evaluates all repository advisory checks against `repo` for the given date.
pub fn evaluate_check(repo: &Path, today: CalendarDate, offline: bool) -> AdvisoryCheckReport {
    let mut checks = Vec::new();
    let mut failures = Vec::new();

    // 1. Snapshot freshness and structure.
    let snapshot_loaded = load_snapshot(repo);
    let snapshot_data = match snapshot_loaded {
        Ok((snapshot, _)) => {
            match CalendarDate::parse_iso(&snapshot.generated_on) {
                Ok(generated) => {
                    let age = today.days_since(generated);
                    if age < 0 {
                        let summary = format!(
                            "advisory snapshot generated_on ({}) is in the future relative to {today}",
                            snapshot.generated_on
                        );
                        checks.push(CheckItemResult {
                            name: "snapshot-freshness".to_string(),
                            passed: false,
                            summary: summary.clone(),
                        });
                        failures.push(CheckFailure {
                            code: "advisory.snapshot-future-dated".to_string(),
                            summary,
                            remediation: "Correct generated_on in security/advisories/snapshot.json or pass an accurate --today date".to_string(),
                        });
                    } else if age > snapshot.maximum_age_days {
                        let summary = format!(
                            "advisory snapshot is {age} days old (generated {}); maximum is {} days",
                            snapshot.generated_on, snapshot.maximum_age_days
                        );
                        checks.push(CheckItemResult {
                            name: "snapshot-freshness".to_string(),
                            passed: false,
                            summary: summary.clone(),
                        });
                        failures.push(CheckFailure {
                            code: "advisory.snapshot-stale".to_string(),
                            summary,
                            remediation: "Refresh security/advisories/snapshot.json (rustsec_revision and generated_on) and update the fetchgit hash in tests/advisory-gate/default.nix".to_string(),
                        });
                    } else {
                        checks.push(CheckItemResult {
                            name: "snapshot-freshness".to_string(),
                            passed: true,
                            summary: format!(
                                "snapshot {} is {age}/{} days old",
                                snapshot.generated_on, snapshot.maximum_age_days
                            ),
                        });
                    }
                }
                Err(error) => {
                    let summary = format!("{error:#}");
                    checks.push(CheckItemResult {
                        name: "snapshot-freshness".to_string(),
                        passed: false,
                        summary: summary.clone(),
                    });
                    failures.push(CheckFailure {
                        code: "advisory.snapshot-invalid".to_string(),
                        summary,
                        remediation: "Fix generated_on in security/advisories/snapshot.json"
                            .to_string(),
                    });
                }
            }
            Some(snapshot)
        }
        Err(error) => {
            let summary = format!("{error:#}");
            checks.push(CheckItemResult {
                name: "snapshot-freshness".to_string(),
                passed: false,
                summary: summary.clone(),
            });
            failures.push(CheckFailure {
                code: "advisory.snapshot-invalid".to_string(),
                summary,
                remediation: "Repair security/advisories/snapshot.json".to_string(),
            });
            None
        }
    };

    // 2. Exceptions expiry and policy bounds.
    let mut active_exception_pairs = BTreeSet::new();
    match load_exceptions(repo) {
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
                        let remaining = expiry.days_since(today);
                        if remaining < 0 {
                            exc_issues.push((
                                "advisory.exception-expired",
                                format!(
                                    "advisory exception {} for {} expired on {} ({} days ago)",
                                    entry.id,
                                    entry.component,
                                    entry.expires_on,
                                    -remaining
                                ),
                                "Resolve the underlying vulnerability or renew the bounded exception in security/advisories/exceptions.json after security review",
                            ));
                        } else if remaining > MAX_EXCEPTION_DAYS {
                            exc_issues.push((
                                "advisory.exception-oversized",
                                format!(
                                    "advisory exception {} for {} expires in {remaining} days (maximum is {MAX_EXCEPTION_DAYS} days)",
                                    entry.id, entry.component
                                ),
                                "Shorten expires_on in security/advisories/exceptions.json to at most 90 days from today",
                            ));
                        } else {
                            let pair = (entry.id.clone(), entry.component.clone());
                            if !active_exception_pairs.insert(pair) {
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
                checks.push(CheckItemResult {
                    name: "exceptions".to_string(),
                    passed: true,
                    summary: format!(
                        "{} active exceptions within 90-day policy",
                        exceptions_file.exceptions.len()
                    ),
                });
            } else {
                checks.push(CheckItemResult {
                    name: "exceptions".to_string(),
                    passed: false,
                    summary: format!("{} exception policy violations", exc_issues.len()),
                });
                for (code, summary, remediation) in exc_issues {
                    failures.push(CheckFailure {
                        code: code.to_string(),
                        summary,
                        remediation: remediation.to_string(),
                    });
                }
            }
        }
        Err(error) => {
            let summary = format!("{error:#}");
            checks.push(CheckItemResult {
                name: "exceptions".to_string(),
                passed: false,
                summary: summary.clone(),
            });
            failures.push(CheckFailure {
                code: "advisory.exceptions-invalid".to_string(),
                summary,
                remediation: "Repair security/advisories/exceptions.json".to_string(),
            });
        }
    }

    // 3. Native inventory version & patch SHA-256 verification.
    let mut native_coordinates = BTreeSet::new();
    match load_native_inventory(repo) {
        Ok((inventory, _)) => {
            let mut lock_cache = BTreeMap::new();
            let mut inventory_issues = Vec::new();
            let mut total_patches = 0usize;
            for component in &inventory.components {
                let status = verify_component_integrity(repo, component, &mut lock_cache);
                total_patches += status.patches_total;
                if status.issues.is_empty() {
                    let coord = format!("{}@{}", component.name, component.version);
                    if !native_coordinates.insert(coord.clone()) {
                        inventory_issues.push(format!("duplicate native component {coord}"));
                    }
                } else {
                    inventory_issues.extend(status.issues);
                }
            }

            if inventory_issues.is_empty() {
                checks.push(CheckItemResult {
                    name: "native-inventory".to_string(),
                    passed: true,
                    summary: format!(
                        "{} native components and {total_patches} patches verified",
                        inventory.components.len()
                    ),
                });
            } else {
                checks.push(CheckItemResult {
                    name: "native-inventory".to_string(),
                    passed: false,
                    summary: format!(
                        "{} native inventory or patch verification failures",
                        inventory_issues.len()
                    ),
                });
                for issue in inventory_issues {
                    let is_patch = issue.contains("patch");
                    failures.push(CheckFailure {
                        code: if is_patch {
                            "advisory.native-patch-mismatch".to_string()
                        } else {
                            "advisory.native-version-drift".to_string()
                        },
                        summary: issue,
                        remediation: if is_patch {
                            "Verify the backport patch file and recipe backports entry, then run `aos maintain advisory refresh-inventory` after security review".to_string()
                        } else {
                            "Review the package version change and run `aos maintain advisory refresh-inventory`".to_string()
                        },
                    });
                }
            }
        }
        Err(error) => {
            let summary = format!("{error:#}");
            checks.push(CheckItemResult {
                name: "native-inventory".to_string(),
                passed: false,
                summary: summary.clone(),
            });
            failures.push(CheckFailure {
                code: "advisory.native-inventory-invalid".to_string(),
                summary,
                remediation: "Repair security/advisories/native-inventory.json".to_string(),
            });
        }
    }

    // 4. Native findings disposition check.
    if let Some(snapshot) = &snapshot_data {
        let mut undisposed = Vec::new();
        for finding in &snapshot.native_findings {
            if !finding.component.contains('@') {
                undisposed.push(format!(
                    "native finding {} must use an exact name@version coordinate (got {})",
                    finding.id, finding.component
                ));
                continue;
            }
            if !native_coordinates.contains(&finding.component) {
                continue;
            }
            if !active_exception_pairs.contains(&(finding.id.clone(), finding.component.clone())) {
                undisposed.push(format!(
                    "native finding {} for {} lacks an active exception (fixed in {})",
                    finding.id, finding.component, finding.fixed_version
                ));
            }
        }
        if undisposed.is_empty() {
            checks.push(CheckItemResult {
                name: "native-findings".to_string(),
                passed: true,
                summary: format!(
                    "{} recorded native findings checked",
                    snapshot.native_findings.len()
                ),
            });
        } else {
            checks.push(CheckItemResult {
                name: "native-findings".to_string(),
                passed: false,
                summary: format!("{} undisposed native findings", undisposed.len()),
            });
            for summary in undisposed {
                failures.push(CheckFailure {
                    code: "advisory.native-finding-undisposed".to_string(),
                    summary,
                    remediation: "Upgrade the affected native component or add a bounded exception to security/advisories/exceptions.json".to_string(),
                });
            }
        }
    }

    // 5. Full Nix checks.advisories gate (RustSec cargo-deny + hermetic validator).
    if !offline {
        match run_nix_advisory_gate(repo) {
            Ok(()) => checks.push(CheckItemResult {
                name: "checks.advisories".to_string(),
                passed: true,
                summary: "nix-build -A checks.advisories --no-out-link passed".to_string(),
            }),
            Err(error) => {
                let summary = format!("{error:#}");
                checks.push(CheckItemResult {
                    name: "checks.advisories".to_string(),
                    passed: false,
                    summary: summary.clone(),
                });
                failures.push(CheckFailure {
                    code: "advisory.nix-gate-failed".to_string(),
                    summary,
                    remediation: "Run `nix-build -A checks.advisories --no-out-link` to inspect RustSec cargo-deny diagnostics and resolve or dispose affected crates".to_string(),
                });
            }
        }
    }

    AdvisoryCheckReport {
        today: today.to_string(),
        offline,
        passed: failures.is_empty(),
        checks,
        failures,
    }
}

pub(super) fn run_nix_advisory_gate(repo: &Path) -> Result<()> {
    let output = Command::new("nix-build")
        .args(["-A", "checks.advisories", "--no-out-link"])
        .current_dir(repo)
        .output()
        .context("failed to invoke `nix-build -A checks.advisories --no-out-link`")?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail = stderr
        .lines()
        .rev()
        .take(12)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    bail!(
        "nix-build -A checks.advisories failed (status {}): {}",
        output
            .status
            .code()
            .map_or_else(|| "signal".to_string(), |c| c.to_string()),
        tail.trim()
    );
}


