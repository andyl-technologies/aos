//! Dependency advisory inspection, validation, native-inventory refresh, and
//! release advisory-disposition generation/verification.
//!
//! # On-disk release disposition format
//!
//! ```text
//! {"authority_id":"release-security-review","plan_digest":"sha256:...","reviewed_at":"2026-10-22T00:00:00Z","sbom_digest":"sha256:...","schema_version":"aos.release.advisory-disposition/v1","sources":[{"name":"aos-native-inventory","snapshot":"..."},{"name":"aos-rustsec","snapshot":"..."}],"unresolved_advisories":[]}
//! ```

pub mod disposition;
pub mod inventory;
pub mod nix_recipe;
pub mod snapshot;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::discovery::{AdvisoryKind, DiscoverySnapshotV1};
use aos_package_maintenance::presentation::escape_terminal;
use serde::Serialize;

use self::disposition::{GenerateDispositionReport, VerifyDispositionReport};
use self::inventory::{
    InventoryRefreshReport, load_native_inventory, verify_component_integrity,
};
use self::snapshot::{SnapshotRefreshReport, load_exceptions, load_snapshot};

pub const ADVISORY_CLI_SCHEMA: &str = "aos.maintain.advisory/v1";
pub(crate) const SNAPSHOT_SCHEMA: &str = "aos.advisory-snapshot/v1";
pub(crate) const EXCEPTIONS_SCHEMA: &str = "aos.advisory-exceptions/v1";
pub(crate) const NATIVE_INVENTORY_SCHEMA: &str = "aos.native-advisory-inventory/v1";
pub(crate) const ADVISORY_DISPOSITION_V1: &str = "aos.release.advisory-disposition/v1";

pub const MAX_EXCEPTION_DAYS: i64 = 90;
const EXPIRING_SOON_DAYS: i64 = 14;

pub const SNAPSHOT_REL_PATH: &str = "security/advisories/snapshot.json";
pub const EXCEPTIONS_REL_PATH: &str = "security/advisories/exceptions.json";
pub const NATIVE_INVENTORY_REL_PATH: &str = "security/advisories/native-inventory.json";

/// Locates the repository root containing `security/advisories/snapshot.json`
/// by walking ancestors from `start`.
///
/// # Errors
///
/// Returns an error if no ancestor contains `security/advisories/snapshot.json`.
pub fn locate_repository_root_from(start: &Path) -> Result<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join(SNAPSHOT_REL_PATH).is_file() {
            return Ok(ancestor.to_path_buf());
        }
    }
    bail!("cannot locate repository root containing {SNAPSHOT_REL_PATH}");
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CalendarDate {
    year: i32,
    month: u8,
    day: u8,
}

impl CalendarDate {
    pub fn parse_iso(value: &str) -> Result<Self> {
        let bytes = value.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            bail!("invalid ISO calendar date {value:?}; expected YYYY-MM-DD");
        }
        let year: i32 = value[0..4]
            .parse()
            .with_context(|| format!("invalid year in date {value:?}"))?;
        let month: u8 = value[5..7]
            .parse()
            .with_context(|| format!("invalid month in date {value:?}"))?;
        let day: u8 = value[8..10]
            .parse()
            .with_context(|| format!("invalid day in date {value:?}"))?;
        if !(1..=12).contains(&month) {
            bail!("month out of range in date {value:?}");
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            bail!("day out of range in date {value:?}");
        }
        Ok(Self { year, month, day })
    }

    fn today_utc() -> Result<Self> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is earlier than UNIX epoch")?;
        let days =
            i64::try_from(elapsed.as_secs() / 86_400).context("UTC calendar day count overflow")?;
        Ok(Self::from_days_since_epoch(days))
    }

    /// Converts a Gregorian calendar date to days since 1970-01-01 using
    /// Howard Hinnant's civil-calendar algorithm.
    fn days_since_epoch(self) -> i64 {
        let year = i64::from(self.year) - i64::from(self.month <= 2);
        let era = year.div_euclid(400);
        let year_of_era = year - era * 400;
        let month = i64::from(self.month);
        let day = i64::from(self.day);
        let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }

    fn from_days_since_epoch(days: i64) -> Self {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let day_of_era = z - era * 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let year = year_of_era + era * 400;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let mp = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * mp + 2) / 5 + 1;
        let month = mp + if mp < 10 { 3 } else { -9 };
        let year = year + i64::from(month <= 2);
        Self {
            year: year as i32,
            month: month as u8,
            day: day as u8,
        }
    }

    pub fn days_since(self, earlier: Self) -> i64 {
        self.days_since_epoch() - earlier.days_since_epoch()
    }

    pub fn format_rfc3339_midnight(self) -> String {
        format!("{self}T00:00:00Z")
    }
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:04}-{:02}-{:02}",
            self.year, self.month, self.day
        )
    }
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

pub fn parse_today(override_today: Option<&str>) -> Result<CalendarDate> {
    match override_today {
        Some(raw) => CalendarDate::parse_iso(raw),
        None => CalendarDate::today_utc(),
    }
}


#[derive(Clone, Debug, Serialize)]
pub struct AdvisoryJsonEnvelope<'a, T> {
    pub schema_version: &'static str,
    pub command: &'static str,
    #[serde(flatten)]
    pub payload: &'a T,
}

#[derive(Clone, Debug, Serialize)]
pub struct AdvisoryStatusReport {
    pub today: String,
    pub healthy: bool,
    pub snapshot: SnapshotStatusSummary,
    pub native_inventory: NativeInventorySummary,
    pub exceptions: ExceptionsSummary,
    pub discovery_cached: bool,
    pub repology_vulnerable: Vec<RepologyVulnerableUnit>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SnapshotStatusSummary {
    pub generated_on: String,
    pub maximum_age_days: i64,
    pub age_days: i64,
    pub stale: bool,
    pub future_dated: bool,
    pub rustsec_revision: String,
    pub native_findings_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeInventorySummary {
    pub tracked_components: usize,
    pub drifted_components: usize,
    pub total_patches: usize,
    pub verified_patches: usize,
    pub failed_patches: usize,
    pub components: Vec<ComponentStatus>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ComponentStatus {
    pub name: String,
    pub version: String,
    pub observed_version: Option<String>,
    pub version_ok: bool,
    pub patches_total: usize,
    pub patches_verified: usize,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExceptionsSummary {
    pub total: usize,
    pub active: usize,
    pub expiring_soon: usize,
    pub expired: usize,
    pub oversized: usize,
    pub entries: Vec<ExceptionStatusEntry>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExceptionLifecycle {
    Active,
    ExpiringSoon,
    Expired,
    Oversized,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExceptionStatusEntry {
    pub id: String,
    pub component: String,
    pub owner: String,
    pub expires_on: String,
    pub days_remaining: i64,
    pub status: ExceptionLifecycle,
}

#[derive(Clone, Debug, Serialize)]
pub struct RepologyVulnerableUnit {
    pub unit_id: String,
    pub component: String,
    pub provider: String,
    pub project: String,
    pub current_version: String,
    pub candidate_versions: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AdvisoryCheckReport {
    pub today: String,
    pub offline: bool,
    pub passed: bool,
    pub checks: Vec<CheckItemResult>,
    pub failures: Vec<CheckFailure>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CheckItemResult {
    pub name: String,
    pub passed: bool,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CheckFailure {
    pub code: String,
    pub summary: String,
    pub remediation: String,
}


pub fn evaluate_status(
    repo: &Path,
    today: CalendarDate,
    cached_discovery: Option<&DiscoverySnapshotV1>,
) -> Result<AdvisoryStatusReport> {
    let (snapshot, _) = load_snapshot(repo)?;
    let exceptions_file = load_exceptions(repo)?;
    let (inventory, _) = load_native_inventory(repo)?;

    let generated = CalendarDate::parse_iso(&snapshot.generated_on)?;
    let age_days = today.days_since(generated);
    let future_dated = age_days < 0;
    let stale = age_days > snapshot.maximum_age_days || future_dated;

    let snapshot_summary = SnapshotStatusSummary {
        generated_on: snapshot.generated_on,
        maximum_age_days: snapshot.maximum_age_days,
        age_days,
        stale,
        future_dated,
        rustsec_revision: snapshot.rustsec_revision,
        native_findings_count: snapshot.native_findings.len(),
    };

    let mut lock_cache = BTreeMap::new();
    let components = inventory
        .components
        .iter()
        .map(|component| verify_component_integrity(repo, component, &mut lock_cache))
        .collect::<Vec<_>>();
    let tracked_components = components.len();
    let drifted_components = components.iter().filter(|c| !c.issues.is_empty()).count();
    let total_patches = components.iter().map(|c| c.patches_total).sum();
    let verified_patches = components.iter().map(|c| c.patches_verified).sum();
    let failed_patches = total_patches - verified_patches;

    let native_inventory = NativeInventorySummary {
        tracked_components,
        drifted_components,
        total_patches,
        verified_patches,
        failed_patches,
        components,
    };

    let mut active = 0usize;
    let mut expiring_soon = 0usize;
    let mut expired = 0usize;
    let mut oversized = 0usize;
    let mut exception_entries = Vec::with_capacity(exceptions_file.exceptions.len());

    for entry in &exceptions_file.exceptions {
        let expires_on = CalendarDate::parse_iso(&entry.expires_on)?;
        let days_remaining = expires_on.days_since(today);
        let status = if days_remaining < 0 {
            expired += 1;
            ExceptionLifecycle::Expired
        } else if days_remaining > MAX_EXCEPTION_DAYS {
            oversized += 1;
            ExceptionLifecycle::Oversized
        } else if days_remaining <= EXPIRING_SOON_DAYS {
            expiring_soon += 1;
            ExceptionLifecycle::ExpiringSoon
        } else {
            active += 1;
            ExceptionLifecycle::Active
        };
        exception_entries.push(ExceptionStatusEntry {
            id: entry.id.clone(),
            component: entry.component.clone(),
            owner: entry.owner.clone(),
            expires_on: entry.expires_on.clone(),
            days_remaining,
            status,
        });
    }

    let exceptions = ExceptionsSummary {
        total: exception_entries.len(),
        active,
        expiring_soon,
        expired,
        oversized,
        entries: exception_entries,
    };

    let mut repology_vulnerable = Vec::new();
    if let Some(discovery) = cached_discovery {
        for unit in &discovery.units {
            for finding in &unit.advisories {
                if finding.kind == AdvisoryKind::VulnerableCurrent {
                    repology_vulnerable.push(RepologyVulnerableUnit {
                        unit_id: unit.unit_id.clone(),
                        component: finding.component.clone(),
                        provider: finding.provider.clone(),
                        project: finding.project.clone(),
                        current_version: finding.current_version.clone(),
                        candidate_versions: finding.candidate_versions.clone(),
                    });
                }
            }
        }
    }

    let healthy = !snapshot_summary.stale
        && native_inventory.drifted_components == 0
        && exceptions.expired == 0
        && exceptions.oversized == 0
        && repology_vulnerable.is_empty();

    Ok(AdvisoryStatusReport {
        today: today.to_string(),
        healthy,
        snapshot: snapshot_summary,
        native_inventory,
        exceptions,
        discovery_cached: cached_discovery.is_some(),
        repology_vulnerable,
    })
}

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

fn run_nix_advisory_gate(repo: &Path) -> Result<()> {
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


pub fn render_status_human(report: &AdvisoryStatusReport, screen_reader: bool, printer: &Printer) {
    printer.header("AOS Dependency Advisory Status");
    printer.kv("Date (UTC)", &report.today);
    printer.kv(
        "Snapshot",
        &format!(
            "{} ({}d old / max {}d)  rustsec={}",
            report.snapshot.generated_on,
            report.snapshot.age_days,
            report.snapshot.maximum_age_days,
            &report.snapshot.rustsec_revision[..report.snapshot.rustsec_revision.len().min(12)]
        ),
    );
    if report.snapshot.future_dated {
        printer.warning("Advisory snapshot is dated in the future");
    } else if report.snapshot.stale {
        printer.warning(&format!(
            "Advisory snapshot is STALE ({} days old; maximum is {} days)",
            report.snapshot.age_days, report.snapshot.maximum_age_days
        ));
    } else {
        printer.success(if screen_reader {
            "Snapshot fresh"
        } else {
            "✓ Snapshot fresh"
        });
    }

    printer.plain("");
    printer.header("Native Inventory");
    printer.kv(
        "Tracked",
        &format!(
            "{} components ({} drifted), {}/{} patches verified",
            report.native_inventory.tracked_components,
            report.native_inventory.drifted_components,
            report.native_inventory.verified_patches,
            report.native_inventory.total_patches,
        ),
    );
    for component in &report.native_inventory.components {
        let state = if component.issues.is_empty() {
            "ok"
        } else {
            "DRIFT"
        };
        printer.plain(&format!(
            "  {:<18} {:<10} patches={}/{}  status={}",
            escape_terminal(&component.name, 64),
            escape_terminal(&component.version, 32),
            component.patches_verified,
            component.patches_total,
            state,
        ));
        for issue in &component.issues {
            printer.warning(&format!("    {}", escape_terminal(issue, 512)));
        }
    }

    printer.plain("");
    printer.header("Exceptions");
    printer.kv(
        "Summary",
        &format!(
            "{} total ({} active, {} expiring <=14d, {} expired, {} >90d)",
            report.exceptions.total,
            report.exceptions.active,
            report.exceptions.expiring_soon,
            report.exceptions.expired,
            report.exceptions.oversized,
        ),
    );
    for entry in &report.exceptions.entries {
        let label = match entry.status {
            ExceptionLifecycle::Active => "active",
            ExceptionLifecycle::ExpiringSoon => "expiring-soon",
            ExceptionLifecycle::Expired => "EXPIRED",
            ExceptionLifecycle::Oversized => "OVERSIZED",
        };
        printer.plain(&format!(
            "  {:<18} {:<24} expires={} ({:+}d)  [{}]",
            escape_terminal(&entry.id, 64),
            escape_terminal(&entry.component, 64),
            entry.expires_on,
            entry.days_remaining,
            label,
        ));
    }

    printer.plain("");
    printer.header("Cached Repology Signals");
    if !report.discovery_cached {
        printer.plain("  No cached discovery snapshot (run `aos maintain scan` to populate)");
    } else if report.repology_vulnerable.is_empty() {
        printer.plain("  No Repology-flagged vulnerable units in cached discovery");
    } else {
        for item in &report.repology_vulnerable {
            printer.warning(&format!(
                "  {} ({}) version={} flagged vulnerable by {} ({})",
                escape_terminal(&item.unit_id, 64),
                escape_terminal(&item.component, 64),
                escape_terminal(&item.current_version, 64),
                escape_terminal(&item.provider, 64),
                escape_terminal(&item.project, 64),
            ));
        }
    }
}

pub fn render_check_human(report: &AdvisoryCheckReport, screen_reader: bool, printer: &Printer) {
    printer.header("AOS Dependency Advisory Check");
    printer.kv("Date (UTC)", &report.today);
    printer.kv("Mode", if report.offline { "offline" } else { "full" });
    for item in &report.checks {
        let marker = if item.passed {
            if screen_reader { "PASS" } else { "✓" }
        } else if screen_reader {
            "FAIL"
        } else {
            "✗"
        };
        printer.plain(&format!(
            "  {} {:<20} {}",
            marker,
            escape_terminal(&item.name, 64),
            escape_terminal(&item.summary, 512),
        ));
    }
    if report.passed {
        printer.success("All advisory checks passed");
    } else {
        printer.plain("");
        printer.header("Remediation");
        for failure in &report.failures {
            printer.error(&format!(
                "{}: {}",
                failure.code,
                escape_terminal(&failure.summary, 512)
            ));
            printer.plain(&format!(
                "  -> {}",
                escape_terminal(&failure.remediation, 512)
            ));
        }
    }
}

pub fn render_refresh_human(report: &InventoryRefreshReport, _screen_reader: bool, printer: &Printer) {
    printer.header("AOS Native Advisory Inventory Refresh");
    if !report.drifted {
        printer.success("Native advisory inventory is up to date");
    } else {
        for change in &report.changes {
            printer.plain(&format!(
                "  {}.{}  {} -> {}",
                escape_terminal(&change.component, 64),
                escape_terminal(&change.field, 64),
                escape_terminal(&change.previous, 128),
                escape_terminal(&change.observed, 128),
            ));
        }
        if report.updated {
            printer.success("Updated security/advisories/native-inventory.json");
        } else if report.check_only {
            printer.error("Drift detected under --check; native-inventory.json was not modified");
        }
    }
    for warning in &report.warnings {
        printer.warning(&escape_terminal(warning, 512));
    }
}

pub fn render_refresh_snapshot_human(
    report: &SnapshotRefreshReport,
    _screen_reader: bool,
    printer: &Printer,
) {
    printer.header("AOS Advisory Snapshot Refresh");
    printer.kv("Target date (UTC)", &report.generated_on);
    printer.kv("RustSec revision", &report.rustsec_revision);
    printer.kv("Maximum age (days)", &report.maximum_age_days.to_string());

    if !report.changes.is_empty() {
        for change in &report.changes {
            printer.plain(&format!(
                "  {:<18} {} -> {}",
                escape_terminal(&change.field, 64),
                escape_terminal(&change.previous, 128),
                escape_terminal(&change.updated, 128),
            ));
        }
    }

    for warning in &report.warnings {
        printer.warning(&escape_terminal(warning, 512));
    }
    for issue in &report.issues {
        printer.error(&escape_terminal(issue, 512));
    }

    if !report.issues.is_empty() {
        printer.error("Snapshot consistency check failed; snapshot.json was not modified");
    } else if !report.changed {
        printer.success("Advisory snapshot metadata is up to date");
    } else if report.updated {
        printer.success("Updated security/advisories/snapshot.json");
    } else if report.check_only {
        printer.error("Snapshot changes detected under --check; snapshot.json was not modified");
    }
}

pub fn render_generate_human(
    report: &GenerateDispositionReport,
    _screen_reader: bool,
    printer: &Printer,
) {
    printer.header("AOS Release Advisory Disposition");
    printer.kv("Output", &report.output);
    printer.kv(
        "Registry",
        &format!("{} ({})", report.registry, report.tier),
    );
    printer.kv("Plan digest", &report.plan_digest);
    printer.kv("SBOM digest", &report.sbom_digest);
    printer.kv("Reviewed at", &report.reviewed_at);
    printer.kv("Authority", &report.authority_id);
    printer.kv("Sources", &report.sources.len().to_string());
    printer.kv(
        "Unresolved",
        &report.unresolved_advisories.len().to_string(),
    );
    if report.draft_with_unresolved {
        printer.warning(
            "Draft disposition contains unresolved advisories; production-tier assembly will reject it",
        );
    } else {
        printer.success("Wrote canonical advisory-disposition.json");
    }
}

pub fn render_verify_human(report: &VerifyDispositionReport, _screen_reader: bool, printer: &Printer) {
    printer.header("AOS Release Advisory Disposition Verification");
    if !report.registry.is_empty() {
        printer.kv(
            "Registry",
            &format!("{} ({})", report.registry, report.tier),
        );
    }
    if !report.plan_digest.is_empty() {
        printer.kv("Plan digest", &report.plan_digest);
        printer.kv("SBOM digest", &report.sbom_digest);
    }
    if report.valid {
        printer.kv("Sources", &report.source_count.to_string());
        printer.kv("Unresolved", &report.unresolved_count.to_string());
        printer.success("Advisory disposition is valid for this plan, SBOM, and registry tier");
    } else if let Some(error) = &report.error {
        printer.error(&escape_terminal(error, 512));
    }
}


#[cfg(test)]
#[path = "../../../aos-release-format/src/test_support/qualification/mod.rs"]
#[allow(dead_code)]
mod qualification_fixture;

#[cfg(test)]
mod tests {
    use std::fs;
    use super::*;
    use super::disposition::{
        AdvisoryDispositionV1, generate_disposition, verify_disposition_files,
    };
    use super::inventory::{
        NativeComponentFile, NativeInventoryFile, NativePatchFile, refresh_native_inventory,
        resolve_repo_relative_path,
    };
    use super::nix_recipe::parse_nix_backports;
    use super::snapshot::{
        AdvisoryExceptionFile, AdvisoryExceptionsFile, AdvisorySnapshotFile, NativeFindingFile,
        refresh_snapshot,
    };
    use crate::scan::LiveQueryConfig;
    use aos_release_format::canonical;
    use aos_release_format::digest::Sha256Digest;
    use aos_release_format::plan::ReleasePlan;
    use aos_release_format::registry::registry_policy;
    use aos_release_format::sbom::SpdxDocument;
    use sha2::{Digest as _, Sha256};
    use aos_package_maintenance::discovery::{AdvisoryFinding, UnitDiscovery};
    use aos_package_maintenance::workflow::DiscoveryDecision;
    use aos_release_format::build::{BUILD_REPORT_V1, BuildOutputEvidence, ReproducibilityResult};
    use aos_release_format::inventory::PackagePublicationMetadata;
    use aos_release_format::plan::{
        ImagePlan, PackagePlan, PlannedArtifact, PlannedArtifactSet, PlannedSurface, PlatformCell,
        ReleaseClass, RetentionPolicy, SourceIdentity, SurfaceKind, SurfaceRole,
    };
    use aos_release_format::platform::{MatrixCell, Platform};
    use aos_release_format::qualification::change_scope::{CHANGE_SCOPE, ChangedPackageCell};
    use aos_release_format::qualification::{ChangeScope, PackageRule};
    use aos_release_format::registry::{EXPERIMENTAL_REGISTRY, MAIN_REGISTRY};
    use aos_release_format::signing::{SignerRequirement, SignerRole};

    struct AdvisoryFixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        patch_hash: String,
    }

    impl AdvisoryFixture {
        fn new() -> Result<Self> {
            let temp = tempfile::TempDir::new()?;
            let root = temp.path().to_path_buf();
            fs::create_dir_all(root.join("security/advisories"))?;
            fs::create_dir_all(root.join("pkgs/networking"))?;
            fs::create_dir_all(root.join("crates"))?;

            let patch_bytes =
                b"--- a/src/transport.c\n+++ b/src/transport.c\n@@ -1 +1 @@\n-old\n+new\n";
            let patch_hash = hex::encode(Sha256::digest(patch_bytes));
            fs::write(root.join("pkgs/networking/libssh2-fix.patch"), patch_bytes)?;
            fs::write(
                root.join("pkgs/networking/libssh2.nix"),
                format!(
                    "let\n  version = \"1.11.1\";\n  backports = [\n    {{\n      identity = \"aos/fix-1\";\n      file = ./libssh2-fix.patch;\n      sha256 = \"{patch_hash}\";\n    }}\n  ];\nin version\n"
                ),
            )?;
            fs::write(
                root.join("crates/Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"libgit2-sys\"\nversion = \"0.18.8+1.9.7\"\n",
            )?;

            let fixture = Self {
                _temp: temp,
                root,
                patch_hash,
            };
            fixture.write_snapshot("2026-10-22", Vec::new())?;
            fixture.write_exceptions(vec![AdvisoryExceptionFile {
                id: "RUSTSEC-2023-0071".to_string(),
                component: "rsa@0.9.10".to_string(),
                owner: "Hub maintainers".to_string(),
                reason: "Upstream fix unavailable".to_string(),
                remediation: "Migrate off RSA".to_string(),
                expires_on: "2026-12-15".to_string(),
            }])?;
            fixture.write_inventory(&fixture.patch_hash)?;
            Ok(fixture)
        }

        fn write_snapshot(
            &self,
            generated_on: &str,
            native_findings: Vec<NativeFindingFile>,
        ) -> Result<()> {
            let snapshot = AdvisorySnapshotFile {
                schema: SNAPSHOT_SCHEMA.to_string(),
                generated_on: generated_on.to_string(),
                maximum_age_days: 31,
                rustsec_revision: "640bf5a9f06e66d8721e8772766531fe77c8630d".to_string(),
                native_findings,
            };
            fs::write(
                self.root.join(SNAPSHOT_REL_PATH),
                serde_json::to_vec_pretty(&snapshot)?,
            )?;
            Ok(())
        }

        fn write_exceptions(&self, exceptions: Vec<AdvisoryExceptionFile>) -> Result<()> {
            let file = AdvisoryExceptionsFile {
                schema: EXCEPTIONS_SCHEMA.to_string(),
                exceptions,
            };
            fs::write(
                self.root.join(EXCEPTIONS_REL_PATH),
                serde_json::to_vec_pretty(&file)?,
            )?;
            Ok(())
        }

        fn write_inventory(&self, patch_hash: &str) -> Result<()> {
            let inventory = NativeInventoryFile {
                schema: NATIVE_INVENTORY_SCHEMA.to_string(),
                components: vec![
                    NativeComponentFile {
                        name: "libssh2".to_string(),
                        version: "1.11.1".to_string(),
                        kind: "nix-literal".to_string(),
                        path: Some("pkgs/networking/libssh2.nix".to_string()),
                        field: Some("version".to_string()),
                        occurrence: None,
                        lock: None,
                        package: None,
                        package_version: None,
                        patches: vec![NativePatchFile {
                            identity: "aos/fix-1".to_string(),
                            path: Some("pkgs/networking/libssh2-fix.patch".to_string()),
                            sha256: patch_hash.to_string(),
                        }],
                    },
                    NativeComponentFile {
                        name: "libgit2".to_string(),
                        version: "1.9.7".to_string(),
                        kind: "cargo-package".to_string(),
                        path: None,
                        field: None,
                        occurrence: None,
                        lock: Some("crates/Cargo.lock".to_string()),
                        package: Some("libgit2-sys".to_string()),
                        package_version: Some("0.18.8+1.9.7".to_string()),
                        patches: Vec::new(),
                    },
                ],
            };
            fs::write(
                self.root.join(NATIVE_INVENTORY_REL_PATH),
                serde_json::to_vec_pretty(&inventory)?,
            )?;
            Ok(())
        }
    }

    fn test_plan_and_sbom(
        dir: &Path,
        registry: &str,
    ) -> Result<(PathBuf, PathBuf, Sha256Digest, Sha256Digest)> {
        let oid = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string();
        let d = |label: &str| Sha256Digest::of_bytes(label.as_bytes());
        let planned = |ids: &[String]| PlannedArtifactSet {
            artifacts: ids
                .iter()
                .map(|id| PlannedArtifact {
                    id: id.clone(),
                    derivation: None,
                    output: None,
                    store_path: None,
                    source_store_paths: Vec::new(),
                })
                .collect(),
        };
        let package_cells: Vec<PlatformCell<PlannedArtifactSet>> = Platform::ALL
            .into_iter()
            .map(|platform| {
                let ids = vec![format!("package/example/{platform}")];
                PlatformCell {
                    platform,
                    decision: MatrixCell::Artifact {
                        artifact: planned(&ids),
                    },
                }
            })
            .collect();
        let image_cells: Vec<PlatformCell<PlannedArtifactSet>> = Platform::LINUX
            .into_iter()
            .map(|platform| {
                let ids = [
                    "logical-disk",
                    "raw",
                    "qcow2",
                    "vmdk",
                    "vhd",
                    "uki",
                    "recovery-uki",
                    "recovery-bundle",
                    "metadata",
                ]
                .into_iter()
                .map(|kind| format!("image/server/{platform}/{kind}"))
                .collect::<Vec<_>>();
                PlatformCell {
                    platform,
                    decision: MatrixCell::Artifact {
                        artifact: planned(&ids),
                    },
                }
            })
            .collect();

        let mut qualification = qualification_fixture::contract()?;
        qualification.package_rules = vec![PackageRule {
            name: "example".to_string(),
            role: aos_release_format::qualification::PackageRole::GeneralCatalog,
            inherit_dependency_obligations: true,
            execution: None,
        }];

        let is_main = registry == MAIN_REGISTRY;
        let release_class = if is_main {
            ReleaseClass::Stable
        } else {
            ReleaseClass::Edge
        };
        let version = if is_main {
            "2026.10.0".to_string()
        } else {
            "2026.10.0-dev.20261022.1".to_string()
        };
        let change_scope = if is_main {
            None
        } else {
            Some(ChangeScope {
                schema_version: CHANGE_SCOPE.to_string(),
                predecessor_manifest_digest: Some(d("predecessor")),
                image_affecting: false,
                container_affecting: true,
                changed_package_cells: vec![ChangedPackageCell {
                    package: "example".to_string(),
                    platform: Platform::X86_64Linux,
                }],
                reason: "fixture: one package cell changed".to_string(),
            })
        };
        let tier = registry_policy(registry)?.tier();
        let requested = qualification
            .destinations_for(tier)
            .filter(|cell| {
                if is_main {
                    cell.channel == "candidate" || cell.channel == "stable"
                } else {
                    cell.channel == "edge"
                }
            })
            .map(|cell| aos_release_format::plan::RequestedDestination {
                surface: cell.surface,
                channel: cell.channel.clone(),
                effective: None,
            })
            .collect::<Vec<_>>();
        let destinations = aos_release_format::plan::planned_destinations(
            &qualification,
            registry,
            &requested,
            change_scope.as_ref(),
        )?;
        let channel_tuf_role = if is_main {
            SignerRole::TufStable
        } else {
            SignerRole::TufEdge
        };
        let signers = [
            SignerRole::Registry,
            SignerRole::Cache,
            SignerRole::Provenance,
            SignerRole::ReleaseEvidence,
            SignerRole::Qualification,
            SignerRole::TufRoot,
            SignerRole::TufTargets,
            channel_tuf_role,
            SignerRole::TufSnapshot,
            SignerRole::TufTimestamp,
            SignerRole::SecureBootDb,
            SignerRole::KernelModule,
            SignerRole::PcrPolicy,
            SignerRole::Channel,
        ]
        .into_iter()
        .map(|role| SignerRequirement {
            role,
            threshold: 1,
            key_ids: vec![format!("key-{role:?}").to_ascii_lowercase()],
            provider_revision: "provider-v1".to_string(),
        })
        .collect();
        let surfaces = vec![
            PlannedSurface {
                role: SurfaceRole::Staging,
                kind: SurfaceKind::Hub,
                origin: "https://aos.staging.andyl.org".to_string(),
                readback_origin: None,
                identity: "hub-staging-v1".to_string(),
            },
            PlannedSurface {
                role: SurfaceRole::Production,
                kind: SurfaceKind::Hub,
                origin: "https://aos.andyl.org".to_string(),
                readback_origin: None,
                identity: "hub-production-v1".to_string(),
            },
        ];

        let public_evidence_policy_digest = qualification.digest()?;
        let plan = ReleasePlan {
            schema_version: aos_release_format::RELEASE_PLAN.to_string(),
            qualification,
            qualification_predecessor: Some(
                aos_release_format::release_tests::QualificationPredecessor {
                    registry: registry.to_string(),
                    release_id: "preceding-snapshot".to_string(),
                    manifest_digest: d("predecessor"),
                },
            ),
            release_id: "release-2026.10.0".to_string(),
            version: version.clone(),
            release_class,
            registry: registry.to_string(),
            registry_base_commit: oid.clone(),
            registry_base_generation: 1,
            source: SourceIdentity {
                commit: oid.clone(),
                tree_digest: d("tree"),
                protected_branch: "master".to_string(),
                source_tag: format!("release/{version}"),
                contributor_authorization_digest: d("authorization"),
            },
            packages: vec![PackagePlan {
                platform_versions: BTreeMap::new(),
                name: "example".to_string(),
                publication: Some(PackagePublicationMetadata {
                    output_packages: BTreeMap::new(),
                    version: "1.0.0".to_string(),
                    description: "Example package".to_string(),
                    homepage: None,
                    license_expression: "Apache-2.0".to_string(),
                    maintainers: vec!["Maintainer".to_string()],
                }),
                platforms: package_cells,
            }],
            images: vec![ImagePlan {
                system_variant: "server".to_string(),
                platforms: image_cells,
            }],
            signers,
            surfaces,
            destinations,
            change_scope,
            profile_overrides: Vec::new(),
            retention: RetentionPolicy {
                policy_id: "retention-v1".to_string(),
                policy_digest: d("retention"),
                require_corresponding_source: true,
            },
            public_evidence_policy_digest,
            restricted_operator_policy_digest: d("operator-policy"),
        };
        plan.validate()?;
        let plan_bytes = canonical::to_vec(&plan)?;
        let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
        let plan_path = dir.join("plan.json");
        fs::write(&plan_path, &plan_bytes)?;

        let report = aos_release_format::build::BuildReportV1 {
            schema_version: BUILD_REPORT_V1.to_string(),
            plan_digest,
            source_commit: oid,
            outputs: vec![BuildOutputEvidence {
                id: "package/example/x86_64-linux".to_string(),
                package: "example".to_string(),
                version: "1.0.0".to_string(),
                license_expression: "Apache-2.0".to_string(),
                source_store_paths: Vec::new(),
                platform: Platform::X86_64Linux,
                derivation: "/nix/store/22222222222222222222222222222222-example.drv".to_string(),
                output: "out".to_string(),
                store_path: "/nix/store/11111111111111111111111111111111-example".to_string(),
                nar_hash: format!("sha256:{}", "a".repeat(64)),
                nar_size: 128,
                closure_size: 128,
                references: Vec::new(),
                reproducibility: ReproducibilityResult::Reproduced,
            }],
            sources: Vec::new(),
            completed_at: "2026-10-22T00:00:00Z".to_string(),
        };
        let sbom = SpdxDocument::from_build(&report);
        sbom.validate()?;
        let sbom_bytes = canonical::to_vec(&sbom)?;
        let sbom_digest = Sha256Digest::of_bytes(&sbom_bytes);
        let sbom_path = dir.join("sbom.spdx.json");
        fs::write(&sbom_path, &sbom_bytes)?;

        Ok((plan_path, sbom_path, plan_digest, sbom_digest))
    }

    #[test]
    fn calendar_date_handles_leap_years_and_day_diffs() -> Result<()> {
        let feb_28 = CalendarDate::parse_iso("2024-02-28")?;
        let mar_01 = CalendarDate::parse_iso("2024-03-01")?;
        assert_eq!(mar_01.days_since(feb_28), 2);

        let non_leap_feb_28 = CalendarDate::parse_iso("2026-02-28")?;
        let non_leap_mar_01 = CalendarDate::parse_iso("2026-03-01")?;
        assert_eq!(non_leap_mar_01.days_since(non_leap_feb_28), 1);

        assert!(CalendarDate::parse_iso("2026-02-29").is_err());
        assert!(CalendarDate::parse_iso("2024-02-29").is_ok());
        assert!(CalendarDate::parse_iso("2026-13-01").is_err());

        let round_trip = CalendarDate::from_days_since_epoch(feb_28.days_since_epoch());
        assert_eq!(round_trip, feb_28);
        Ok(())
    }

    #[test]
    fn status_reports_health_staleness_and_cached_repology_findings() -> Result<()> {
        let fixture = AdvisoryFixture::new()?;
        let discovery = DiscoverySnapshotV1 {
            schema: aos_package_maintenance::DISCOVERY_SNAPSHOT_V1.to_string(),
            inventory_envelope_digest: aos_core::Sha256Digest::of_bytes("inv"),
            evaluated_at_unix: 1_700_000_000,
            observations: BTreeMap::new(),
            units: vec![UnitDiscovery {
                unit_id: "openssl-4".to_string(),
                decision: DiscoveryDecision::UpdateAvailable,
                components: Vec::new(),
                advisories: vec![AdvisoryFinding {
                    component: "main".to_string(),
                    provider: "repology".to_string(),
                    project: "openssl".to_string(),
                    kind: AdvisoryKind::VulnerableCurrent,
                    current_version: "4.0.3".to_string(),
                    candidate_versions: vec!["4.0.4".to_string()],
                    current_licenses: Vec::new(),
                    candidate_licenses: Vec::new(),
                }],
            }],
        };

        let report = evaluate_status(
            &fixture.root,
            CalendarDate::parse_iso("2026-10-25")?,
            Some(&discovery),
        )?;
        assert!(!report.snapshot.stale);
        assert_eq!(report.snapshot.age_days, 3);
        assert_eq!(report.native_inventory.tracked_components, 2);
        assert_eq!(report.native_inventory.verified_patches, 1);
        assert_eq!(report.exceptions.active, 1);
        assert_eq!(report.repology_vulnerable.len(), 1);
        assert!(!report.healthy);

        // Clean discovery -> healthy.
        let clean = evaluate_status(&fixture.root, CalendarDate::parse_iso("2026-10-25")?, None)?;
        assert!(clean.healthy);

        // Stale snapshot (>31 days).
        let stale = evaluate_status(&fixture.root, CalendarDate::parse_iso("2026-11-30")?, None)?;
        assert!(stale.snapshot.stale);
        assert!(!stale.healthy);
        Ok(())
    }

    #[test]
    fn check_enforces_freshness_expiry_and_patch_hashes() -> Result<()> {
        let fixture = AdvisoryFixture::new()?;

        // Fresh snapshot, active exception, valid patch hash.
        let ok = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-10-25")?, true);
        assert!(ok.passed, "unexpected check failures: {:?}", ok.failures);

        // Stale snapshot fails closed.
        let stale = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-11-23")?, true);
        assert!(!stale.passed);
        assert!(
            stale
                .failures
                .iter()
                .any(|f| f.code == "advisory.snapshot-stale")
        );

        // Expired exception fails closed.
        let expired = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-12-20")?, true);
        assert!(!expired.passed);
        assert!(
            expired
                .failures
                .iter()
                .any(|f| f.code == "advisory.exception-expired")
        );

        // Tampered patch file fails closed.
        fs::write(
            fixture.root.join("pkgs/networking/libssh2-fix.patch"),
            b"tampered patch bytes\n",
        )?;
        let tampered = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-10-25")?, true);
        assert!(!tampered.passed);
        assert!(
            tampered
                .failures
                .iter()
                .any(|f| f.code == "advisory.native-patch-mismatch")
        );
        Ok(())
    }

    #[test]
    fn refresh_inventory_detects_and_updates_version_and_patch_drift() -> Result<()> {
        let fixture = AdvisoryFixture::new()?;

        // Clean check passes with no drift.
        let clean = refresh_native_inventory(&fixture.root, true)?;
        assert!(!clean.drifted);
        assert!(!clean.updated);

        // Modify patch file and Cargo.lock version.
        let new_patch_bytes = b"updated patch contents\n";
        let new_patch_hash = hex::encode(Sha256::digest(new_patch_bytes));
        fs::write(
            fixture.root.join("pkgs/networking/libssh2-fix.patch"),
            new_patch_bytes,
        )?;
        fs::write(
            fixture.root.join("pkgs/networking/libssh2.nix"),
            format!(
                "let\n  version = \"1.11.2\";\n  backports = [\n    {{\n      identity = \"aos/fix-1\";\n      file = ./libssh2-fix.patch;\n      sha256 = \"{new_patch_hash}\";\n    }}\n  ];\nin version\n"
            ),
        )?;
        fs::write(
            fixture.root.join("crates/Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"libgit2-sys\"\nversion = \"0.19.0+1.9.8\"\n",
        )?;

        // --check detects drift without modifying file.
        let drifted = refresh_native_inventory(&fixture.root, true)?;
        assert!(drifted.drifted);
        assert!(!drifted.updated);
        assert!(
            drifted
                .changes
                .iter()
                .any(|c| c.component == "libssh2" && c.field == "version")
        );
        assert!(
            drifted
                .changes
                .iter()
                .any(|c| c.component == "libssh2" && c.field.contains("sha256"))
        );
        assert!(
            drifted
                .changes
                .iter()
                .any(|c| c.component == "libgit2" && c.field == "package_version")
        );
        assert!(
            drifted
                .changes
                .iter()
                .any(|c| c.component == "libgit2" && c.field == "version" && c.observed == "1.9.8")
        );

        // Refresh in place writes updated native-inventory.json; subsequent check is clean.
        let updated = refresh_native_inventory(&fixture.root, false)?;
        assert!(updated.drifted);
        assert!(updated.updated);

        let after = refresh_native_inventory(&fixture.root, true)?;
        assert!(!after.drifted);
        Ok(())
    }

    #[tokio::test]
    async fn generate_and_verify_disposition_round_trips_canonically() -> Result<()> {
        let fixture = AdvisoryFixture::new()?;
        let (plan_path, sbom_path, plan_digest, sbom_digest) =
            test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;
        let output_path = fixture.root.join("advisory-disposition.json");

        // Stale snapshot must fail closed.
        let stale_err = generate_disposition(
            &fixture.root,
            &plan_path,
            &sbom_path,
            &output_path,
            CalendarDate::parse_iso("2026-11-30")?,
            "2026-11-30T00:00:00Z",
            "release-security-review",
            None,
            None,
            false,
        )
        .await;
        assert!(stale_err.is_err());
        assert!(!output_path.exists());

        // Fresh snapshot generates canonical disposition verified by both
        // `verify-disposition` and the exact `aos-release-format` canonical parser.
        let generated = generate_disposition(
            &fixture.root,
            &plan_path,
            &sbom_path,
            &output_path,
            CalendarDate::parse_iso("2026-10-25")?,
            "2026-10-25T00:00:00Z",
            "release-security-review",
            None,
            None,
            false,
        )
        .await?;
        assert_eq!(generated.plan_digest, plan_digest.to_string());
        assert_eq!(generated.sbom_digest, sbom_digest.to_string());
        assert!(generated.unresolved_advisories.is_empty());

        let raw_bytes = fs::read(&output_path)?;
        canonical::require_canonical(&raw_bytes, "advisory disposition")?;
        let parsed: AdvisoryDispositionV1 =
            canonical::from_slice(&raw_bytes, "advisory disposition")?;
        assert_eq!(parsed.schema_version, ADVISORY_DISPOSITION_V1);
        assert_eq!(parsed.plan_digest, plan_digest);
        assert_eq!(parsed.sbom_digest, sbom_digest);
        assert_eq!(parsed.sources.len(), 2);

        let verified = verify_disposition_files(&plan_path, &sbom_path, &output_path);
        assert!(
            verified.valid,
            "unexpected verify error: {:?}",
            verified.error
        );
        Ok(())
    }

    #[tokio::test]
    async fn unresolved_advisories_fail_closed_unless_allowed_and_tier_enforced() -> Result<()> {
        let fixture = AdvisoryFixture::new()?;
        let (prod_plan, sbom_path, _, _) = test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;
        let exp_dir = fixture.root.join("exp");
        fs::create_dir_all(&exp_dir)?;
        let (exp_plan, exp_sbom, _, _) = test_plan_and_sbom(&exp_dir, EXPERIMENTAL_REGISTRY)?;

        let osv_path = fixture.root.join("osv.json");
        fs::write(
            &osv_path,
            serde_json::to_vec(&serde_json::json!({
                "results": [{
                    "packages": [{
                        "package": {
                            "name": "example",
                            "version": "1.0.0",
                            "ecosystem": "crates.io"
                        },
                        "vulnerabilities": [{
                            "id": "GHSA-0000-0000-0000"
                        }]
                    }]
                }]
            }))?,
        )?;

        let output_path = fixture.root.join("draft-disposition.json");

        // Refuses without --allow-unresolved.
        assert!(
            generate_disposition(
                &fixture.root,
                &prod_plan,
                &sbom_path,
                &output_path,
                CalendarDate::parse_iso("2026-10-25")?,
                "2026-10-25T00:00:00Z",
                "release-security-review",
                Some(&osv_path),
                None,
                false,
            )
            .await
            .is_err()
        );
        assert!(!output_path.exists());

        // Succeeds as draft with --allow-unresolved, but production verify rejects it.
        let draft = generate_disposition(
            &fixture.root,
            &prod_plan,
            &sbom_path,
            &output_path,
            CalendarDate::parse_iso("2026-10-25")?,
            "2026-10-25T00:00:00Z",
            "release-security-review",
            Some(&osv_path),
            None,
            true,
        )
        .await?;
        assert!(draft.draft_with_unresolved);
        assert_eq!(
            draft.unresolved_advisories,
            vec!["crates.io:example@1.0.0: GHSA-0000-0000-0000".to_string()]
        );

        let prod_verify = verify_disposition_files(&prod_plan, &sbom_path, &output_path);
        assert!(!prod_verify.valid);
        assert!(
            prod_verify
                .error
                .as_deref()
                .is_some_and(|msg| msg.contains("unresolved"))
        );

        // On Testing tier (andyl/experimental), unresolved advisories pass verification.
        let exp_output = exp_dir.join("exp-disposition.json");
        let _ = generate_disposition(
            &fixture.root,
            &exp_plan,
            &exp_sbom,
            &exp_output,
            CalendarDate::parse_iso("2026-10-25")?,
            "2026-10-25T00:00:00Z",
            "release-security-review",
            Some(&osv_path),
            None,
            true,
        )
        .await?;
        let exp_verify = verify_disposition_files(&exp_plan, &exp_sbom, &exp_output);
        assert!(
            exp_verify.valid,
            "unexpected exp verify error: {:?}",
            exp_verify.error
        );

        // Non-canonical JSON or mismatched SBOM fails verify-disposition closed.
        let pretty_path = exp_dir.join("pretty.json");
        let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&exp_output)?)?;
        fs::write(&pretty_path, serde_json::to_vec_pretty(&parsed)?)?;
        assert!(!verify_disposition_files(&exp_plan, &exp_sbom, &pretty_path).valid);
        assert!(!verify_disposition_files(&prod_plan, &exp_sbom, &exp_output).valid);
        Ok(())
    }

    #[test]
    fn refresh_snapshot_validates_sha_exceptions_and_writes_cleanly() -> Result<()> {
        let fixture = AdvisoryFixture::new()?;
        let new_rev = "1111111111111111111111111111111111111111";

        // Invalid commit SHA fails closed.
        assert!(
            refresh_snapshot(
                &fixture.root,
                CalendarDate::parse_iso("2026-10-25")?,
                Some("not-a-sha"),
                None,
                true,
            )
            .is_err()
        );

        // --check detects date & rev changes without modifying snapshot.json.
        let checked = refresh_snapshot(
            &fixture.root,
            CalendarDate::parse_iso("2026-10-25")?,
            Some(new_rev),
            None,
            true,
        )?;
        assert!(checked.changed);
        assert!(!checked.updated);
        assert!(checked.issues.is_empty());
        assert!(
            checked
                .warnings
                .iter()
                .any(|w| w.contains("tests/advisory-gate/default.nix"))
        );

        // Applying refresh updates snapshot.json atomically.
        let applied = refresh_snapshot(
            &fixture.root,
            CalendarDate::parse_iso("2026-10-25")?,
            Some(new_rev),
            None,
            false,
        )?;
        assert!(applied.updated);
        let (reloaded, _) = load_snapshot(&fixture.root)?;
        assert_eq!(reloaded.generated_on, "2026-10-25");
        assert_eq!(reloaded.rustsec_revision, new_rev);

        // Target date after an exception's expiry reports consistency issue and refuses write.
        let conflicted = refresh_snapshot(
            &fixture.root,
            CalendarDate::parse_iso("2026-12-20")?,
            None,
            None,
            false,
        )?;
        assert!(!conflicted.issues.is_empty());
        assert!(!conflicted.updated);
        let (unchanged, _) = load_snapshot(&fixture.root)?;
        assert_eq!(unchanged.generated_on, "2026-10-25");
        Ok(())
    }

    #[tokio::test]
    async fn generate_disposition_live_merges_osv_and_self_verifies() -> Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let fixture = AdvisoryFixture::new()?;
        let (plan_path, sbom_path, plan_digest, sbom_digest) =
            test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;

        let report_vuln = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&report_vuln);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let osv_base = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let flag = Arc::clone(&flag);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let body = if first.starts_with("POST /v1/querybatch") {
                        if flag.load(Ordering::SeqCst) {
                            serde_json::json!({
                                "results": [{ "vulns": [{ "id": "OSV-2026-LIVE-1" }] }]
                            })
                            .to_string()
                        } else {
                            serde_json::json!({ "results": [{}] }).to_string()
                        }
                    } else if first.starts_with("GET /v1/vulns/OSV-2026-LIVE-1") {
                        serde_json::json!({
                            "id": "OSV-2026-LIVE-1",
                            "aliases": ["CVE-2026-8888"],
                            "summary": "Live OSV finding on example@1.0.0",
                            "database_specific": {"severity": "HIGH"},
                            "affected": [{
                                "package": {"name": "example", "ecosystem": "crates.io"},
                                "ranges": [{"events": [{"fixed": "1.0.1"}]}]
                            }]
                        })
                        .to_string()
                    } else {
                        "{}".to_string()
                    };
                    let raw = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(raw.as_bytes()).await;
                });
            }
        });

        let live = LiveQueryConfig::new(Some(&osv_base), false, None, "AOS_GITHUB_READ_TOKEN");
        let output_path = fixture.root.join("live-disposition.json");

        // 1. Clean live scan generates canonical verified disposition with `osv-live` source.
        let generated = generate_disposition(
            &fixture.root,
            &plan_path,
            &sbom_path,
            &output_path,
            CalendarDate::parse_iso("2026-10-25")?,
            "2026-10-25T00:00:00Z",
            "release-security-review",
            None,
            Some(&live),
            false,
        )
        .await?;
        assert_eq!(generated.plan_digest, plan_digest.to_string());
        assert_eq!(generated.sbom_digest, sbom_digest.to_string());
        assert!(generated.sources.iter().any(|s| s.name == "osv-live"));
        let verified = verify_disposition_files(&plan_path, &sbom_path, &output_path);
        assert!(
            verified.valid,
            "unexpected verify error: {:?}",
            verified.error
        );

        // 2. Live vulnerability without exception fails closed.
        report_vuln.store(true, Ordering::SeqCst);
        let blocked_out = fixture.root.join("blocked-live-disposition.json");
        assert!(
            generate_disposition(
                &fixture.root,
                &plan_path,
                &sbom_path,
                &blocked_out,
                CalendarDate::parse_iso("2026-10-25")?,
                "2026-10-25T00:00:00Z",
                "release-security-review",
                None,
                Some(&live),
                false,
            )
            .await
            .is_err()
        );
        assert!(!blocked_out.exists());

        // 3. Adding a bounded exception matching the CVE alias allows generation to pass.
        fixture.write_exceptions(vec![AdvisoryExceptionFile {
            id: "CVE-2026-8888".to_string(),
            component: "example@1.0.0".to_string(),
            owner: "Security team".to_string(),
            reason: "Mitigated pending upstream release".to_string(),
            remediation: "Upgrade example to 1.0.1".to_string(),
            expires_on: "2026-12-15".to_string(),
        }])?;
        let excepted = generate_disposition(
            &fixture.root,
            &plan_path,
            &sbom_path,
            &blocked_out,
            CalendarDate::parse_iso("2026-10-25")?,
            "2026-10-25T00:00:00Z",
            "release-security-review",
            None,
            Some(&live),
            false,
        )
        .await?;
        assert!(excepted.unresolved_advisories.is_empty());
        assert!(verify_disposition_files(&plan_path, &sbom_path, &blocked_out).valid);

        server.abort();
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resolve_repo_relative_path_rejects_broken_and_parent_escaping_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = dir.path().join("repo");
        let outside = dir.path().join("outside");
        fs::create_dir_all(repo.join("pkgs"))?;
        fs::create_dir_all(&outside)?;

        // Broken symlink directly pointing outside the repo.
        std::os::unix::fs::symlink(outside.join("missing.patch"), repo.join("pkgs/broken.patch"))?;
        assert!(resolve_repo_relative_path(&repo, "pkgs/broken.patch", "patch").is_err());

        // Symlinked directory pointing outside the repo with a nonexistent child file.
        std::os::unix::fs::symlink(&outside, repo.join("pkgs/escape-dir"))?;
        assert!(resolve_repo_relative_path(&repo, "pkgs/escape-dir/new.patch", "patch").is_err());

        // Nonexistent regular path inside the repo is allowed.
        let inside = resolve_repo_relative_path(&repo, "pkgs/future.patch", "patch")?;
        assert!(inside.starts_with(repo.canonicalize()?));
        Ok(())
    }

    #[test]
    fn parse_nix_backports_handles_nested_attrsets_and_interpolations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("pkgs/demo"))?;
        fs::write(repo.join("pkgs/demo/fix.patch"), b"patch")?;
        let recipe = repo.join("pkgs/demo/default.nix");
        fs::write(
            &recipe,
            r#"
let
  tag = "v1";
  backports = [
    {
      identity = "aos/nested-fix";
      file = ./fix.patch;
      sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
      meta = {
        note = "applies to ${tag}";
      };
    }
  ];
in backports
"#,
        )?;

        let parsed = parse_nix_backports(&recipe, repo)?;
        let bp = parsed
            .get("aos/nested-fix")
            .expect("nested attrset backport should be parsed");
        assert_eq!(bp.relative_path, "pkgs/demo/fix.patch");
        assert_eq!(
            bp.sha256.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );

        // Escaping backport path must fail closed even when nonexistent.
        let escaping_recipe = repo.join("pkgs/demo/escape.nix");
        fs::write(
            &escaping_recipe,
            r#"[ { identity = "aos/escape"; file = ../../../outside.patch; } ]"#,
        )?;
        assert!(parse_nix_backports(&escaping_recipe, repo).is_err());
        Ok(())
    }
}
