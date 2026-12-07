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

/// Schema identifier for JSON envelopes emitted by `aos maintain advisory`.
pub const ADVISORY_CLI_SCHEMA: &str = "aos.maintain.advisory/v1";
pub(crate) const SNAPSHOT_SCHEMA: &str = "aos.advisory-snapshot/v1";
pub(crate) const EXCEPTIONS_SCHEMA: &str = "aos.advisory-exceptions/v1";
pub(crate) const NATIVE_INVENTORY_SCHEMA: &str = "aos.native-advisory-inventory/v1";
pub(crate) const ADVISORY_DISPOSITION_V1: &str = "aos.release.advisory-disposition/v1";

/// Maximum lifetime in calendar days permitted for any advisory exception.
pub const MAX_EXCEPTION_DAYS: i64 = 90;
const EXPIRING_SOON_DAYS: i64 = 14;

/// Repository-relative path to the checked-in advisory snapshot.
pub const SNAPSHOT_REL_PATH: &str = "security/advisories/snapshot.json";
/// Repository-relative path to the checked-in advisory exceptions policy file.
pub const EXCEPTIONS_REL_PATH: &str = "security/advisories/exceptions.json";
/// Repository-relative path to the native package advisory inventory file.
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

/// Proleptic Gregorian calendar date (`YYYY-MM-DD`) used for advisory policy deadlines.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CalendarDate {
    year: i32,
    month: u8,
    day: u8,
}

impl CalendarDate {
    /// Parses a strict `YYYY-MM-DD` ISO calendar date.
    ///
    /// # Errors
    ///
    /// Returns an error if the string length, separators, or numeric calendar
    /// bounds are invalid.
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

    /// Returns the signed day offset `self - earlier`.
    pub fn days_since(self, earlier: Self) -> i64 {
        self.days_since_epoch() - earlier.days_since_epoch()
    }

    /// Formats this date as an RFC 3339 UTC midnight timestamp (`YYYY-MM-DDT00:00:00Z`).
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

/// Parses an optional `--today` override or resolves the current UTC date.
///
/// # Errors
///
/// Returns an error if `override_today` is malformed or the system clock is
/// before the UNIX epoch.
pub fn parse_today(override_today: Option<&str>) -> Result<CalendarDate> {
    match override_today {
        Some(raw) => CalendarDate::parse_iso(raw),
        None => CalendarDate::today_utc(),
    }
}

/// Top-level JSON output wrapper emitted by `aos maintain advisory` commands.
#[derive(Clone, Debug, Serialize)]
pub struct AdvisoryJsonEnvelope<'a, T> {
    pub schema_version: &'static str,
    pub command: &'static str,
    #[serde(flatten)]
    pub payload: &'a T,
}

/// Aggregated repository advisory health report emitted by `advisory status`.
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

/// Freshness and finding-count summary for `security/advisories/snapshot.json`.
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

/// Version-alignment and patch-verification summary for tracked native components.
#[derive(Clone, Debug, Serialize)]
pub struct NativeInventorySummary {
    pub tracked_components: usize,
    pub drifted_components: usize,
    pub total_patches: usize,
    pub verified_patches: usize,
    pub failed_patches: usize,
    pub components: Vec<ComponentStatus>,
}

/// Integrity status of one tracked native component in the repository.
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

/// Lifecycle breakdown of all checked-in advisory exceptions.
#[derive(Clone, Debug, Serialize)]
pub struct ExceptionsSummary {
    pub total: usize,
    pub active: usize,
    pub expiring_soon: usize,
    pub expired: usize,
    pub oversized: usize,
    pub entries: Vec<ExceptionStatusEntry>,
}

/// Lifecycle classification of a single advisory exception entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExceptionLifecycle {
    /// Active and more than 14 days before expiry.
    Active,
    /// Active and expiring within 14 days.
    ExpiringSoon,
    /// Past its `expires_on` date.
    Expired,
    /// Exceeds [`MAX_EXCEPTION_DAYS`].
    Oversized,
}

/// Evaluated status of a single advisory exception.
#[derive(Clone, Debug, Serialize)]
pub struct ExceptionStatusEntry {
    pub id: String,
    pub component: String,
    pub owner: String,
    pub expires_on: String,
    pub days_remaining: i64,
    pub status: ExceptionLifecycle,
}

/// Maintenance unit flagged as vulnerable by cached Repology discovery data.
#[derive(Clone, Debug, Serialize)]
pub struct RepologyVulnerableUnit {
    pub unit_id: String,
    pub component: String,
    pub provider: String,
    pub project: String,
    pub current_version: String,
    pub candidate_versions: Vec<String>,
}

/// Complete report emitted by `aos maintain advisory check`.
#[derive(Clone, Debug, Serialize)]
pub struct AdvisoryCheckReport {
    pub today: String,
    pub offline: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hermetic: bool,
    pub passed: bool,
    pub checks: Vec<CheckItemResult>,
    pub failures: Vec<CheckFailure>,
}

/// Result of one individual advisory policy check.
#[derive(Clone, Debug, Serialize)]
pub struct CheckItemResult {
    pub name: String,
    pub passed: bool,
    pub summary: String,
}

/// Structured failure and remediation hint reported by `advisory check`.
#[derive(Clone, Debug, Serialize)]
pub struct CheckFailure {
    pub code: String,
    pub summary: String,
    pub remediation: String,
}

/// Evaluates repository advisory status from snapshot, exceptions, and native inventory.
///
/// # Errors
///
/// Returns an error if the snapshot, exceptions, or native inventory files
/// cannot be loaded or contain malformed dates.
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


mod check;
mod render;
#[cfg(test)]
mod tests;

pub use check::{
    CheckOptions, evaluate_check, evaluate_check_with_options, parse_cargo_deny_jsonl,
    parse_cargo_deny_reports,
};
pub use render::{
    render_check_human, render_generate_human, render_refresh_human,
    render_refresh_snapshot_human, render_status_human, render_verify_human,
};
