//! Cargo lockfile loading, native component inventory verification, and native
//! advisory finding disposition evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::advisory::inventory::{
    load_cargo_lock_packages_with_context, load_native_inventory_from_path,
    verify_component_integrity_with_locks,
};
use crate::advisory::snapshot::AdvisorySnapshotFile;
use crate::advisory::{CheckFailure, CheckItemResult};

use super::CheckAccumulator;

/// Result of verifying explicit Cargo lockfiles and the native component inventory.
pub(super) struct InventoryEval {
    pub(super) native_coordinates: BTreeSet<String>,
    pub(super) ok: bool,
}

/// Validates any explicitly supplied Cargo lockfiles and verifies every native
/// component and backport patch declared in `inventory_path`.
pub(super) fn evaluate_locks_and_inventory(
    repository: &Path,
    locks: &[String],
    inventory_path: &Path,
    acc: &mut CheckAccumulator,
) -> InventoryEval {
    let mut lock_cache = BTreeMap::new();
    let mut declared_locks = BTreeSet::new();
    let mut locks_ok = true;

    if !locks.is_empty() {
        let mut lock_issues = Vec::new();
        for lock_rel in locks {
            match load_cargo_lock_packages_with_context(repository, lock_rel, "--lock") {
                Ok((normalized_key, packages)) => {
                    declared_locks.insert(normalized_key.clone());
                    lock_cache.insert(normalized_key, packages);
                }
                Err(error) => {
                    lock_issues.push(format!("{error:#}"));
                }
            }
        }
        if lock_issues.is_empty() {
            acc.record_pass(
                "cargo-locks",
                format!("{} Cargo lockfiles loaded", locks.len()),
            );
        } else {
            locks_ok = false;
            acc.checks.push(CheckItemResult {
                name: "cargo-locks".to_string(),
                passed: false,
                summary: format!("{} Cargo lockfile errors", lock_issues.len()),
            });
            for issue in lock_issues {
                acc.failures.push(CheckFailure {
                    code: "advisory.cargo-lock-invalid".to_string(),
                    summary: issue,
                    remediation:
                        "Pass valid normalized repository-relative Cargo.lock paths via --lock"
                            .to_string(),
                });
            }
        }
    }

    let allowed_locks = (!locks.is_empty()).then_some(&declared_locks);
    let mut native_coordinates = BTreeSet::new();
    let mut native_inventory_ok = false;

    match load_native_inventory_from_path(inventory_path) {
        Ok((inventory, _)) => {
            let mut inventory_issues = Vec::new();
            let mut total_patches = 0usize;
            for component in &inventory.components {
                let status = verify_component_integrity_with_locks(
                    repository,
                    component,
                    &mut lock_cache,
                    allowed_locks,
                );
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
                native_inventory_ok = locks_ok;
                acc.record_pass(
                    "native-inventory",
                    format!(
                        "{} native components and {total_patches} patches verified",
                        inventory.components.len()
                    ),
                );
            } else {
                acc.checks.push(CheckItemResult {
                    name: "native-inventory".to_string(),
                    passed: false,
                    summary: format!(
                        "{} native inventory or patch verification failures",
                        inventory_issues.len()
                    ),
                });
                for issue in inventory_issues {
                    let is_patch = issue.contains("patch");
                    acc.failures.push(CheckFailure {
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
            acc.record_failure(
                "native-inventory",
                "advisory.native-inventory-invalid",
                format!("{error:#}"),
                "Repair security/advisories/native-inventory.json",
            );
        }
    }

    InventoryEval {
        native_coordinates,
        ok: native_inventory_ok,
    }
}

/// Validates recorded native findings in `snapshot` and ensures every finding
/// applicable to `native_coordinates` has an active disposition.
pub(super) fn evaluate_native_findings(
    snapshot: &AdvisorySnapshotFile,
    native_coordinates: &BTreeSet<String>,
    active_exception_pairs: &BTreeSet<(String, String)>,
    acc: &mut CheckAccumulator,
) -> BTreeSet<(String, String)> {
    let mut applicable = BTreeSet::new();
    let mut finding_issues: Vec<(&'static str, String, &'static str)> = Vec::new();

    for (index, finding) in snapshot.native_findings.iter().enumerate() {
        if finding.id.trim().is_empty()
            || finding.component.trim().is_empty()
            || finding.fixed_version.trim().is_empty()
            || finding.source.trim().is_empty()
        {
            finding_issues.push((
                "advisory.native-finding-invalid",
                format!(
                    "native finding {index} ({}) is missing required id, component, fixed_version, or source",
                    finding.id
                ),
                "Populate id, component, fixed_version, and source for every native finding in security/advisories/snapshot.json",
            ));
            continue;
        }
        let Some((name, version)) = finding.component.rsplit_once('@') else {
            finding_issues.push((
                "advisory.native-finding-invalid",
                format!(
                    "native finding {} must use an exact name@version coordinate (got {})",
                    finding.id, finding.component
                ),
                "Use an exact name@version coordinate in security/advisories/snapshot.json",
            ));
            continue;
        };
        if name.trim().is_empty() || version.trim().is_empty() {
            finding_issues.push((
                "advisory.native-finding-invalid",
                format!(
                    "native finding {} must use an exact name@version coordinate (got {})",
                    finding.id, finding.component
                ),
                "Use an exact name@version coordinate in security/advisories/snapshot.json",
            ));
            continue;
        }
        if !native_coordinates.contains(&finding.component) {
            continue;
        }
        if finding.fixed_version == version {
            finding_issues.push((
                "advisory.native-finding-invalid",
                format!(
                    "native finding {} does not advance {} (fixed_version equals version)",
                    finding.id, finding.component
                ),
                "Record a fixed_version newer than the affected version, or remove the resolved finding from security/advisories/snapshot.json",
            ));
            continue;
        }
        let pair = (finding.id.clone(), finding.component.clone());
        if !applicable.insert(pair.clone()) {
            finding_issues.push((
                "advisory.native-finding-duplicate",
                format!(
                    "duplicate native finding {} for {}",
                    finding.id, finding.component
                ),
                "Remove duplicate native_findings entries from security/advisories/snapshot.json",
            ));
            continue;
        }
        if !active_exception_pairs.contains(&pair) {
            finding_issues.push((
                "advisory.native-finding-undisposed",
                format!(
                    "findings lack active dispositions: {} for {} (fixed in {})",
                    finding.id, finding.component, finding.fixed_version
                ),
                "Upgrade the affected native component or add a bounded exception to security/advisories/exceptions.json",
            ));
        }
    }

    if finding_issues.is_empty() {
        acc.record_pass(
            "native-findings",
            format!(
                "{} recorded native findings checked",
                snapshot.native_findings.len()
            ),
        );
    } else {
        acc.checks.push(CheckItemResult {
            name: "native-findings".to_string(),
            passed: false,
            summary: format!("{} native finding policy failures", finding_issues.len()),
        });
        for (code, summary, remediation) in finding_issues {
            acc.failures.push(CheckFailure {
                code: code.to_string(),
                summary,
                remediation: remediation.to_string(),
            });
        }
    }

    applicable
}
