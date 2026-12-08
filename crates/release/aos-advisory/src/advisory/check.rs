//! Repository advisory check evaluation, `cargo-deny` JSONL report parsing,
//! and Nix advisory gate execution.

use std::fs;

use serde_json::Value;

use super::inventory::{
    load_cargo_lock_packages_with_context, load_native_inventory_from_path,
    verify_component_integrity_with_locks,
};
use super::snapshot::{load_exceptions_from_path, load_snapshot_from_path};
use super::*;

/// Options controlling repository and pinned hermetic advisory gate checks.
#[derive(Clone, Debug)]
pub struct CheckOptions {
    /// Repository root used to resolve relative recipe, patch, and Cargo lockfile paths.
    pub repository: PathBuf,
    /// Optional explicit path to `snapshot.json` (defaults to `security/advisories/snapshot.json` under `repository`).
    pub snapshot: Option<PathBuf>,
    /// Optional explicit path to `exceptions.json` (defaults to `security/advisories/exceptions.json` under `repository`).
    pub exceptions: Option<PathBuf>,
    /// Optional explicit path to `native-inventory.json` (defaults to `security/advisories/native-inventory.json` under `repository`).
    pub native_inventory: Option<PathBuf>,
    /// Optional repository-relative Cargo lockfile paths to preload and enforce for `cargo-package` components.
    pub locks: Vec<String>,
    /// JSONL diagnostic reports emitted by `cargo-deny -f json check advisories`.
    pub cargo_reports: Vec<PathBuf>,
    /// Wall-clock reference calendar date (`None` in hermetic mode).
    pub today: Option<CalendarDate>,
    /// Validate deterministically against `snapshot.generated_on` without wall-clock freshness enforcement.
    pub hermetic: bool,
    /// Skip invoking `nix-build -A checks.advisories --no-out-link`.
    pub offline: bool,
}

impl CheckOptions {
    /// Creates standard live-date repository check options for `aos maintain advisory check`.
    pub fn live(repository: &Path, today: CalendarDate, offline: bool) -> Self {
        Self {
            repository: repository.to_path_buf(),
            snapshot: None,
            exceptions: None,
            native_inventory: None,
            locks: Vec::new(),
            cargo_reports: Vec::new(),
            today: Some(today),
            hermetic: false,
            offline,
        }
    }

    /// Creates deterministic hermetic gate options rooted at `repository`.
    pub fn hermetic(repository: &Path) -> Self {
        Self {
            repository: repository.to_path_buf(),
            snapshot: None,
            exceptions: None,
            native_inventory: None,
            locks: Vec::new(),
            cargo_reports: Vec::new(),
            today: None,
            hermetic: true,
            offline: true,
        }
    }
}

/// Evaluates all repository advisory checks against `repo` for the given date.
pub fn evaluate_check(repo: &Path, today: CalendarDate, offline: bool) -> AdvisoryCheckReport {
    evaluate_check_with_options(&CheckOptions::live(repo, today, offline))
}

/// Evaluates repository or pinned hermetic advisory checks according to `options`.
pub fn evaluate_check_with_options(options: &CheckOptions) -> AdvisoryCheckReport {
    let mut checks = Vec::new();
    let mut failures = Vec::new();

    let effective_offline =
        options.offline || options.hermetic || !options.cargo_reports.is_empty();
    let today_label = options
        .today
        .map_or_else(|| "hermetic".to_string(), |date| date.to_string());

    // Enforce mutual exclusion between `--hermetic` and `--today`.
    if options.hermetic && options.today.is_some() {
        let summary = "--today cannot be combined with --hermetic".to_string();
        checks.push(CheckItemResult {
            name: "options".to_string(),
            passed: false,
            summary: summary.clone(),
        });
        failures.push(CheckFailure {
            code: "advisory.invalid-options".to_string(),
            summary,
            remediation: "Pass either --today YYYY-MM-DD or --hermetic, not both".to_string(),
        });
        return AdvisoryCheckReport {
            today: today_label,
            offline: effective_offline,
            hermetic: options.hermetic,
            passed: false,
            checks,
            failures,
        };
    }
    if !options.hermetic && options.today.is_none() {
        let summary = "specify either --today YYYY-MM-DD or --hermetic".to_string();
        checks.push(CheckItemResult {
            name: "options".to_string(),
            passed: false,
            summary: summary.clone(),
        });
        failures.push(CheckFailure {
            code: "advisory.invalid-options".to_string(),
            summary,
            remediation: "Pass --today YYYY-MM-DD for live freshness checks or --hermetic for deterministic validation".to_string(),
        });
        return AdvisoryCheckReport {
            today: today_label,
            offline: effective_offline,
            hermetic: options.hermetic,
            passed: false,
            checks,
            failures,
        };
    }

    let snapshot_path = options
        .snapshot
        .clone()
        .unwrap_or_else(|| options.repository.join(SNAPSHOT_REL_PATH));
    let exceptions_path = options
        .exceptions
        .clone()
        .unwrap_or_else(|| options.repository.join(EXCEPTIONS_REL_PATH));
    let inventory_path = options
        .native_inventory
        .clone()
        .unwrap_or_else(|| options.repository.join(NATIVE_INVENTORY_REL_PATH));

    // 1. Snapshot freshness and structure.
    let mut snapshot_generated_date = None;
    let snapshot_data = match load_snapshot_from_path(&snapshot_path) {
        Ok((snapshot, _)) => {
            match CalendarDate::parse_iso(&snapshot.generated_on) {
                Ok(generated) => {
                    snapshot_generated_date = Some(generated);
                    if let Some(today) = options.today {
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
                    } else {
                        checks.push(CheckItemResult {
                            name: "snapshot-freshness".to_string(),
                            passed: true,
                            summary: format!(
                                "hermetic mode: snapshot {} structure valid (max age {}d)",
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
    let mut exceptions_ok = false;
    match load_exceptions_from_path(&exceptions_path) {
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
                        let bounds_violation = if let Some(today) = options.today {
                            let remaining = expiry.days_since(today);
                            if remaining < 0 {
                                Some((
                                    "advisory.exception-expired",
                                    format!(
                                        "advisory exception {} for {} expired on {} ({} days ago)",
                                        entry.id,
                                        entry.component,
                                        entry.expires_on,
                                        -remaining
                                    ),
                                    "Resolve the underlying vulnerability or renew the bounded exception in security/advisories/exceptions.json after security review",
                                ))
                            } else if remaining > MAX_EXCEPTION_DAYS {
                                Some((
                                    "advisory.exception-oversized",
                                    format!(
                                        "advisory exception {} for {} expires in {remaining} days (maximum is {MAX_EXCEPTION_DAYS} days)",
                                        entry.id, entry.component
                                    ),
                                    "Shorten expires_on in security/advisories/exceptions.json to at most 90 days from today",
                                ))
                            } else {
                                None
                            }
                        } else if let Some(snapshot_date) = snapshot_generated_date {
                            let remaining = expiry.days_since(snapshot_date);
                            if remaining < 0 {
                                Some((
                                    "advisory.exception-expired",
                                    format!(
                                        "advisory exception {} for {} expired {} before snapshot date {snapshot_date}",
                                        entry.id, entry.component, entry.expires_on
                                    ),
                                    "Resolve the underlying vulnerability or update expires_on in security/advisories/exceptions.json to on or after snapshot.generated_on",
                                ))
                            } else if remaining > MAX_EXCEPTION_DAYS {
                                Some((
                                    "advisory.exception-oversized",
                                    format!(
                                        "advisory exception {} for {} exceeds {MAX_EXCEPTION_DAYS} days from snapshot date {snapshot_date} ({remaining} days)",
                                        entry.id, entry.component
                                    ),
                                    "Shorten expires_on in security/advisories/exceptions.json to at most 90 days from snapshot.generated_on",
                                ))
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        if let Some(issue) = bounds_violation {
                            exc_issues.push(issue);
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
                exceptions_ok = true;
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

    // 3. Explicit Cargo lockfiles (when provided) and native inventory verification.
    let mut lock_cache = BTreeMap::new();
    let mut declared_locks = BTreeSet::new();
    let mut locks_ok = true;
    if !options.locks.is_empty() {
        let mut lock_issues = Vec::new();
        for lock_rel in &options.locks {
            match load_cargo_lock_packages_with_context(&options.repository, lock_rel, "--lock") {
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
            checks.push(CheckItemResult {
                name: "cargo-locks".to_string(),
                passed: true,
                summary: format!("{} Cargo lockfiles loaded", options.locks.len()),
            });
        } else {
            locks_ok = false;
            checks.push(CheckItemResult {
                name: "cargo-locks".to_string(),
                passed: false,
                summary: format!("{} Cargo lockfile errors", lock_issues.len()),
            });
            for issue in lock_issues {
                failures.push(CheckFailure {
                    code: "advisory.cargo-lock-invalid".to_string(),
                    summary: issue,
                    remediation: "Pass valid normalized repository-relative Cargo.lock paths via --lock".to_string(),
                });
            }
        }
    }

    let allowed_locks = (!options.locks.is_empty()).then_some(&declared_locks);
    let mut native_coordinates = BTreeSet::new();
    let mut native_inventory_ok = false;
    match load_native_inventory_from_path(&inventory_path) {
        Ok((inventory, _)) => {
            let mut inventory_issues = Vec::new();
            let mut total_patches = 0usize;
            for component in &inventory.components {
                let status = verify_component_integrity_with_locks(
                    &options.repository,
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

    // 4. Native findings validation and disposition check.
    let mut applicable_native_findings = BTreeSet::new();
    if let Some(snapshot) = &snapshot_data {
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
            if !applicable_native_findings.insert(pair.clone()) {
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
                summary: format!("{} native finding policy failures", finding_issues.len()),
            });
            for (code, summary, remediation) in finding_issues {
                failures.push(CheckFailure {
                    code: code.to_string(),
                    summary,
                    remediation: remediation.to_string(),
                });
            }
        }
    }

    // 5. Cargo-deny JSONL report parsing, disposition matching, and unused-exception enforcement.
    if !options.cargo_reports.is_empty() {
        match parse_cargo_deny_reports(&options.cargo_reports) {
            Ok(cargo_findings) => {
                let undisposed_cargo: Vec<String> = cargo_findings
                    .difference(&active_exception_pairs)
                    .map(|(id, component)| format!("{id} for {component}"))
                    .collect();
                if undisposed_cargo.is_empty() {
                    checks.push(CheckItemResult {
                        name: "cargo-advisories".to_string(),
                        passed: true,
                        summary: format!(
                            "{} cargo-deny reports checked ({} findings)",
                            options.cargo_reports.len(),
                            cargo_findings.len()
                        ),
                    });
                } else {
                    let summary = format!(
                        "findings lack active dispositions: {}",
                        undisposed_cargo.join(", ")
                    );
                    checks.push(CheckItemResult {
                        name: "cargo-advisories".to_string(),
                        passed: false,
                        summary: summary.clone(),
                    });
                    failures.push(CheckFailure {
                        code: "advisory.cargo-finding-undisposed".to_string(),
                        summary,
                        remediation: "Upgrade the affected Rust dependency or add a bounded exception to security/advisories/exceptions.json".to_string(),
                    });
                }

                if snapshot_data.is_some() && exceptions_ok && native_inventory_ok {
                    let recognized: BTreeSet<(String, String)> = applicable_native_findings
                        .union(&cargo_findings)
                        .cloned()
                        .collect();
                    let unused: Vec<String> = active_exception_pairs
                        .difference(&recognized)
                        .map(|(id, component)| format!("{id} for {component}"))
                        .collect();
                    if unused.is_empty() {
                        checks.push(CheckItemResult {
                            name: "unused-exceptions".to_string(),
                            passed: true,
                            summary: format!(
                                "all {} active exceptions match a current finding",
                                active_exception_pairs.len()
                            ),
                        });
                    } else {
                        let summary = format!(
                            "dispositions do not match a current finding: {}",
                            unused.join(", ")
                        );
                        checks.push(CheckItemResult {
                            name: "unused-exceptions".to_string(),
                            passed: false,
                            summary: summary.clone(),
                        });
                        failures.push(CheckFailure {
                            code: "advisory.exception-unused".to_string(),
                            summary,
                            remediation: "Remove resolved or unused entries from security/advisories/exceptions.json".to_string(),
                        });
                    }
                }
            }
            Err(error) => {
                let summary = format!("{error:#}");
                checks.push(CheckItemResult {
                    name: "cargo-advisories".to_string(),
                    passed: false,
                    summary: summary.clone(),
                });
                failures.push(CheckFailure {
                    code: "advisory.cargo-report-error".to_string(),
                    summary,
                    remediation: "Inspect cargo-deny JSON output and fix scanner or configuration errors".to_string(),
                });
            }
        }
    }

    // 6. Full Nix checks.advisories gate (RustSec cargo-deny + hermetic validator).
    if !effective_offline {
        match run_nix_advisory_gate(&options.repository) {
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
        today: today_label,
        offline: effective_offline,
        hermetic: options.hermetic,
        passed: failures.is_empty(),
        checks,
        failures,
    }
}

/// Parses one or more `cargo-deny -f json check advisories` JSONL report files
/// and returns deduplicated `(advisory_id, "crate@version")` findings.
///
/// # Errors
///
/// Returns an error if any report cannot be read, contains malformed JSON,
/// emits an `ERROR`-level log entry, emits a non-advisory diagnostic with
/// `severity == "error"`, or contains incomplete advisory/package graph fields.
pub fn parse_cargo_deny_reports(reports: &[PathBuf]) -> Result<BTreeSet<(String, String)>> {
    let mut findings = BTreeSet::new();
    for report in reports {
        let source = fs::read_to_string(report)
            .with_context(|| format!("cannot read cargo-deny report {}", report.display()))?;
        let label = report.display().to_string();
        let report_findings = parse_cargo_deny_jsonl(&source, &label)?;
        findings.extend(report_findings);
    }
    Ok(findings)
}

/// Parses a single `cargo-deny -f json` JSONL stream into `(advisory_id, "crate@version")` pairs.
///
/// # Errors
///
/// Returns an error on malformed JSON lines, `ERROR`-level scanner logs,
/// non-advisory error diagnostics, or missing advisory/package graph metadata.
pub fn parse_cargo_deny_jsonl(
    source: &str,
    report_label: &str,
) -> Result<BTreeSet<(String, String)>> {
    let mut findings = BTreeSet::new();
    for (idx, line) in source.lines().enumerate() {
        let line_number = idx + 1;
        let value: Value = serde_json::from_str(line).with_context(|| {
            format!("{report_label}:{line_number} is not a cargo-deny JSON diagnostic")
        })?;
        let Some(diagnostic) = value.as_object() else {
            bail!("{report_label}:{line_number} is not a JSON object");
        };

        let event_type = diagnostic.get("type").and_then(Value::as_str);
        if event_type == Some("log") {
            if let Some(fields) = diagnostic.get("fields").and_then(Value::as_object)
                && fields.get("level").and_then(Value::as_str) == Some("ERROR")
            {
                let message = fields
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("cargo-deny failed");
                bail!("{report_label}:{line_number}: {message}");
            }
            continue;
        }
        if event_type != Some("diagnostic") {
            continue;
        }

        let Some(fields) = diagnostic.get("fields").and_then(Value::as_object) else {
            bail!("{report_label}:{line_number} has invalid diagnostic fields");
        };
        let code = fields.get("code").and_then(Value::as_str);
        if !matches!(code, Some("vulnerability" | "unsound" | "notice")) {
            if fields.get("severity").and_then(Value::as_str) == Some("error") {
                let message = fields
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("cargo-deny failed");
                let code_display = code.unwrap_or("unknown");
                bail!("{report_label}:{line_number}: cargo-deny {code_display}: {message}");
            }
            continue;
        }

        let Some(advisory) = fields.get("advisory").and_then(Value::as_object) else {
            bail!("{report_label}:{line_number} has incomplete advisory fields");
        };
        let Some(graphs) = fields.get("graphs").and_then(Value::as_array) else {
            bail!("{report_label}:{line_number} has incomplete advisory fields");
        };
        let advisory_id = require_non_empty_json_string(
            advisory,
            "id",
            &format!("{report_label}:{line_number} advisory"),
        )?;
        if graphs.is_empty() {
            bail!("{report_label}:{line_number} advisory has no package graph");
        }
        for graph in graphs {
            let Some(package) = graph
                .as_object()
                .and_then(|entry| entry.get("Krate"))
                .and_then(Value::as_object)
            else {
                bail!("{report_label}:{line_number} has invalid package graph");
            };
            let name = require_non_empty_json_string(
                package,
                "name",
                &format!("{report_label}:{line_number} package"),
            )?;
            let version = require_non_empty_json_string(
                package,
                "version",
                &format!("{report_label}:{line_number} package"),
            )?;
            findings.insert((advisory_id.to_string(), format!("{name}@{version}")));
        }
    }
    Ok(findings)
}

fn require_non_empty_json_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    field: &str,
    context: &str,
) -> Result<&'a str> {
    let Some(value) = object.get(field).and_then(Value::as_str) else {
        bail!("{context}.{field} must be a non-empty string");
    };
    if value.trim().is_empty() {
        bail!("{context}.{field} must be a non-empty string");
    }
    Ok(value)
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
