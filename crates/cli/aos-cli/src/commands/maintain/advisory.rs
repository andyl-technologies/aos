//! Dependency advisory inspection, validation, native-inventory refresh, and
//! release advisory-disposition generation/verification.
//!
//! This module implements the `aos maintain advisory` command tree:
//!
//! - `status`: summarizes pinned advisory snapshot age, native inventory
//!   version/patch integrity, exception lifecycle, and cached Repology
//!   vulnerability signals.
//! - `check`: enforces live UTC wall-clock snapshot freshness and exception
//!   expiry alongside native-inventory version/patch SHA-256 verification and
//!   (unless `--offline`) `nix-build -A checks.advisories --no-out-link`.
//! - `scan`: scans an SPDX JSON SBOM or `native-inventory.json` against offline
//!   reports or live OSV/GHSA vulnerability databases.
//! - `refresh-inventory`: recomputes native component versions and patch
//!   SHA-256 digests from repository `.nix` recipes and `Cargo.lock` files.
//! - `refresh-snapshot`: validates and updates `security/advisories/snapshot.json`
//!   metadata against commit SHA format, UTC date, native inventory, and
//!   exception expiry bounds.
//! - `generate-disposition`: produces a canonical
//!   `aos.release.advisory-disposition/v1` document bound to an exact release
//!   plan and SPDX SBOM (optionally merging offline or `--live` OSV/GHSA scans)
//!   for `aos maintain release assemble`.
//! - `verify-disposition`: validates an existing `advisory-disposition.json`
//!   offline against a release plan, SBOM digest, and registry tier policy.
//!
//! # On-disk release disposition format
//!
//! ```text
//! {"authority_id":"release-security-review","plan_digest":"sha256:...","reviewed_at":"2026-10-22T00:00:00Z","sbom_digest":"sha256:...","schema_version":"aos.release.advisory-disposition/v1","sources":[{"name":"aos-native-inventory","snapshot":"..."},{"name":"aos-rustsec","snapshot":"..."}],"unresolved_advisories":[]}
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::discovery::{AdvisoryKind, DiscoverySnapshotV1};
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, NextAction, PrimaryValue, escape_terminal,
};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::registry::{RegistryTier, registry_policy};
use aos_release_format::sbom::SpdxDocument;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cli::{
    Cli, MaintainAdvisoryArgs, MaintainAdvisoryCheckArgs, MaintainAdvisoryCommand,
    MaintainAdvisoryGenerateDispositionArgs, MaintainAdvisoryRefreshInventoryArgs,
    MaintainAdvisoryRefreshSnapshotArgs, MaintainAdvisoryStatusArgs,
    MaintainAdvisoryVerifyDispositionArgs, MaintainArgs,
};

use super::advisory_scan::{
    self, LiveQueryConfig, evaluate_findings_with_exceptions, extract_packages_from_sbom_file,
    query_live_advisories, render_osv_report_bytes,
};
use super::{completion, current_store, diagnostic, write_json};

const ADVISORY_CLI_SCHEMA: &str = "aos.maintain.advisory/v1";
const SNAPSHOT_SCHEMA: &str = "aos.advisory-snapshot/v1";
const EXCEPTIONS_SCHEMA: &str = "aos.advisory-exceptions/v1";
const NATIVE_INVENTORY_SCHEMA: &str = "aos.native-advisory-inventory/v1";
const ADVISORY_DISPOSITION_V1: &str = "aos.release.advisory-disposition/v1";

pub(super) const MAX_EXCEPTION_DAYS: i64 = 90;
const EXPIRING_SOON_DAYS: i64 = 14;

const SNAPSHOT_REL_PATH: &str = "security/advisories/snapshot.json";
const EXCEPTIONS_REL_PATH: &str = "security/advisories/exceptions.json";
const NATIVE_INVENTORY_REL_PATH: &str = "security/advisories/native-inventory.json";

/// Exact canonical advisory disposition consumed by `aos maintain release assemble`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdvisoryDispositionV1 {
    pub(crate) schema_version: String,
    pub(crate) plan_digest: Sha256Digest,
    pub(crate) sbom_digest: Sha256Digest,
    pub(crate) reviewed_at: String,
    pub(crate) authority_id: String,
    pub(crate) sources: Vec<AdvisorySource>,
    pub(crate) unresolved_advisories: Vec<String>,
}

/// One named advisory source snapshot recorded in [`AdvisoryDispositionV1`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdvisorySource {
    pub(crate) name: String,
    pub(crate) snapshot: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct CalendarDate {
    year: i32,
    month: u8,
    day: u8,
}

impl CalendarDate {
    pub(super) fn parse_iso(value: &str) -> Result<Self> {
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

    pub(super) fn days_since(self, earlier: Self) -> i64 {
        self.days_since_epoch() - earlier.days_since_epoch()
    }

    fn format_rfc3339_midnight(self) -> String {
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

pub(super) fn parse_today(override_today: Option<&str>) -> Result<CalendarDate> {
    match override_today {
        Some(raw) => CalendarDate::parse_iso(raw),
        None => CalendarDate::today_utc(),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdvisorySnapshotFile {
    pub(super) schema: String,
    pub(super) generated_on: String,
    pub(super) maximum_age_days: i64,
    pub(super) rustsec_revision: String,
    pub(super) native_findings: Vec<NativeFindingFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeFindingFile {
    pub(super) id: String,
    pub(super) component: String,
    pub(super) fixed_version: String,
    pub(super) source: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdvisoryExceptionsFile {
    pub(super) schema: String,
    pub(super) exceptions: Vec<AdvisoryExceptionFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdvisoryExceptionFile {
    pub(super) id: String,
    pub(super) component: String,
    pub(super) owner: String,
    pub(super) reason: String,
    pub(super) remediation: String,
    pub(super) expires_on: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeInventoryFile {
    pub(super) schema: String,
    pub(super) components: Vec<NativeComponentFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeComponentFile {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) occurrence: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lock: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) package_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) patches: Vec<NativePatchFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativePatchFile {
    pub(super) identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) path: Option<String>,
    pub(super) sha256: String,
}

#[derive(Clone, Debug)]
struct RecipeBackport {
    file: PathBuf,
    relative_path: String,
    sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct AdvisoryJsonEnvelope<'a, T> {
    schema_version: &'static str,
    command: &'static str,
    #[serde(flatten)]
    payload: &'a T,
}

#[derive(Clone, Debug, Serialize)]
struct AdvisoryStatusReport {
    today: String,
    healthy: bool,
    snapshot: SnapshotStatusSummary,
    native_inventory: NativeInventorySummary,
    exceptions: ExceptionsSummary,
    discovery_cached: bool,
    repology_vulnerable: Vec<RepologyVulnerableUnit>,
}

#[derive(Clone, Debug, Serialize)]
struct SnapshotStatusSummary {
    generated_on: String,
    maximum_age_days: i64,
    age_days: i64,
    stale: bool,
    future_dated: bool,
    rustsec_revision: String,
    native_findings_count: usize,
}

#[derive(Clone, Debug, Serialize)]
struct NativeInventorySummary {
    tracked_components: usize,
    drifted_components: usize,
    total_patches: usize,
    verified_patches: usize,
    failed_patches: usize,
    components: Vec<ComponentStatus>,
}

#[derive(Clone, Debug, Serialize)]
struct ComponentStatus {
    name: String,
    version: String,
    observed_version: Option<String>,
    version_ok: bool,
    patches_total: usize,
    patches_verified: usize,
    issues: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct ExceptionsSummary {
    total: usize,
    active: usize,
    expiring_soon: usize,
    expired: usize,
    oversized: usize,
    entries: Vec<ExceptionStatusEntry>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ExceptionLifecycle {
    Active,
    ExpiringSoon,
    Expired,
    Oversized,
}

#[derive(Clone, Debug, Serialize)]
struct ExceptionStatusEntry {
    id: String,
    component: String,
    owner: String,
    expires_on: String,
    days_remaining: i64,
    status: ExceptionLifecycle,
}

#[derive(Clone, Debug, Serialize)]
struct RepologyVulnerableUnit {
    unit_id: String,
    component: String,
    provider: String,
    project: String,
    current_version: String,
    candidate_versions: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct AdvisoryCheckReport {
    today: String,
    offline: bool,
    passed: bool,
    checks: Vec<CheckItemResult>,
    failures: Vec<CheckFailure>,
}

#[derive(Clone, Debug, Serialize)]
struct CheckItemResult {
    name: String,
    passed: bool,
    summary: String,
}

#[derive(Clone, Debug, Serialize)]
struct CheckFailure {
    code: String,
    summary: String,
    remediation: String,
}

#[derive(Clone, Debug, Serialize)]
struct InventoryRefreshReport {
    check_only: bool,
    drifted: bool,
    updated: bool,
    changes: Vec<InventoryDriftChange>,
    warnings: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct InventoryDriftChange {
    component: String,
    field: String,
    previous: String,
    observed: String,
}

#[derive(Clone, Debug, Serialize)]
struct GenerateDispositionReport {
    output: String,
    plan_digest: String,
    sbom_digest: String,
    registry: String,
    tier: String,
    reviewed_at: String,
    authority_id: String,
    sources: Vec<AdvisorySource>,
    unresolved_advisories: Vec<String>,
    draft_with_unresolved: bool,
}

#[derive(Clone, Debug, Serialize)]
struct VerifyDispositionReport {
    valid: bool,
    plan_digest: String,
    sbom_digest: String,
    registry: String,
    tier: String,
    authority_id: Option<String>,
    reviewed_at: Option<String>,
    source_count: usize,
    unresolved_count: usize,
    error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct SnapshotRefreshReport {
    check_only: bool,
    changed: bool,
    updated: bool,
    generated_on: String,
    rustsec_revision: String,
    maximum_age_days: i64,
    changes: Vec<SnapshotFieldChange>,
    warnings: Vec<String>,
    issues: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct SnapshotFieldChange {
    field: String,
    previous: String,
    updated: String,
}

/// Returns the stable maintenance command name for an advisory invocation.
#[must_use]
pub(super) const fn command_name(command: &MaintainAdvisoryArgs) -> &'static str {
    match command.command {
        MaintainAdvisoryCommand::Status(_) => "advisory-status",
        MaintainAdvisoryCommand::Check(_) => "advisory-check",
        MaintainAdvisoryCommand::Scan(_) => "advisory-scan",
        MaintainAdvisoryCommand::RefreshInventory(_) => "advisory-refresh-inventory",
        MaintainAdvisoryCommand::RefreshSnapshot(_) => "advisory-refresh-snapshot",
        MaintainAdvisoryCommand::GenerateDisposition(_) => "advisory-generate-disposition",
        MaintainAdvisoryCommand::VerifyDisposition(_) => "advisory-verify-disposition",
    }
}

/// Returns the progress activity label for long-running advisory checks.
#[must_use]
pub(super) const fn activity_label(command: &MaintainAdvisoryArgs) -> Option<&'static str> {
    match &command.command {
        MaintainAdvisoryCommand::Check(args) if !args.offline => {
            Some("Running advisory freshness, native inventory, and checks.advisories gate")
        }
        MaintainAdvisoryCommand::Scan(args) if args.live => {
            Some("Querying live OSV/GHSA advisory databases")
        }
        MaintainAdvisoryCommand::GenerateDisposition(args) if args.live => {
            Some("Querying live OSV/GHSA advisories and generating canonical disposition")
        }
        _ => None,
    }
}

/// Dispatches `aos maintain advisory` subcommands.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// maintenance command completion or when stdout serialization fails.
pub(super) async fn run(
    cli: &Cli,
    args: &MaintainArgs,
    command: &MaintainAdvisoryArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    match &command.command {
        MaintainAdvisoryCommand::Status(sub) => run_status(cli, args, sub, printer),
        MaintainAdvisoryCommand::Check(sub) => run_check(cli, args, sub, printer),
        MaintainAdvisoryCommand::Scan(sub) => {
            advisory_scan::run_scan(cli, args, sub, printer).await
        }
        MaintainAdvisoryCommand::RefreshInventory(sub) => {
            run_refresh_inventory(cli, args, sub, printer)
        }
        MaintainAdvisoryCommand::RefreshSnapshot(sub) => {
            run_refresh_snapshot(cli, args, sub, printer)
        }
        MaintainAdvisoryCommand::GenerateDisposition(sub) => {
            run_generate_disposition(cli, args, sub, printer).await
        }
        MaintainAdvisoryCommand::VerifyDisposition(sub) => {
            run_verify_disposition(cli, args, sub, printer)
        }
    }
}

fn run_status(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryStatusArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation("advisory-status", "maintain.advisory-invalid-date", &error);
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-status",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let cached_discovery = load_cached_discovery(args);
    let report = match evaluate_status(&repo, today, cached_discovery.as_ref()) {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-status",
                "maintain.advisory-status-failed",
                &format!("{error:#}"),
                None,
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("healthy".to_string(), report.healthy.to_string());
    values.insert(
        "snapshotAgeDays".to_string(),
        report.snapshot.age_days.to_string(),
    );
    values.insert(
        "snapshotStale".to_string(),
        report.snapshot.stale.to_string(),
    );
    values.insert(
        "trackedComponents".to_string(),
        report.native_inventory.tracked_components.to_string(),
    );
    values.insert(
        "verifiedPatches".to_string(),
        report.native_inventory.verified_patches.to_string(),
    );
    values.insert(
        "expiredExceptions".to_string(),
        report.exceptions.expired.to_string(),
    );
    values.insert(
        "repologyVulnerable".to_string(),
        report.repology_vulnerable.len().to_string(),
    );

    emit_or_mark_rendered(cli, args, "status", &report, &mut values, || {
        render_status_human(&report, args.screen_reader, printer);
    })?;

    completion(
        "advisory-status",
        CommandDisposition::Success,
        CommandData {
            values,
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

fn run_check(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryCheckArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation("advisory-check", "maintain.advisory-invalid-date", &error);
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-check",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let report = evaluate_check(&repo, today, sub.offline);

    let mut values = BTreeMap::new();
    values.insert("passed".to_string(), report.passed.to_string());
    values.insert("offline".to_string(), report.offline.to_string());
    values.insert(
        "failureCount".to_string(),
        report.failures.len().to_string(),
    );

    emit_or_mark_rendered(cli, args, "check", &report, &mut values, || {
        render_check_human(&report, args.screen_reader, printer);
    })?;

    let diagnostics = report
        .failures
        .iter()
        .map(|failure| Diagnostic {
            code: failure.code.clone(),
            severity: DiagnosticSeverity::Error,
            summary: failure.summary.clone(),
            detail: None,
            span: None,
            remediation: Some(failure.remediation.clone()),
        })
        .collect();

    let disposition = if report.passed {
        CommandDisposition::Success
    } else {
        CommandDisposition::OperationFailed
    };

    completion(
        "advisory-check",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        Vec::new(),
    )
}

fn run_refresh_inventory(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryRefreshInventoryArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-refresh-inventory",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let report = match refresh_native_inventory(&repo, sub.check) {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-refresh-inventory",
                "maintain.advisory-refresh-failed",
                &format!("{error:#}"),
                Some("Inspect security/advisories/native-inventory.json and its referenced files"),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("checkOnly".to_string(), report.check_only.to_string());
    values.insert("drifted".to_string(), report.drifted.to_string());
    values.insert("updated".to_string(), report.updated.to_string());
    values.insert("changeCount".to_string(), report.changes.len().to_string());

    emit_or_mark_rendered(cli, args, "refresh-inventory", &report, &mut values, || {
        render_refresh_human(&report, args.screen_reader, printer);
    })?;

    let (disposition, diagnostics, next_actions) = if report.check_only && report.drifted {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-inventory-drift".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: format!(
                    "native-inventory.json has {} drifted fields",
                    report.changes.len()
                ),
                detail: None,
                span: None,
                remediation: Some(
                    "Review component changes and run `aos maintain advisory refresh-inventory`"
                        .to_string(),
                ),
            }],
            vec![NextAction {
                label: "Update native-inventory.json in place".to_string(),
                argv: vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "advisory".to_string(),
                    "refresh-inventory".to_string(),
                ],
                reason: "recomputes versions and patch SHA-256 digests from repository files"
                    .to_string(),
                prerequisites: vec!["review the reported version and patch changes".to_string()],
                effect_class: EffectClass::LocalMutation,
                bound_context: None,
            }],
        )
    } else {
        (CommandDisposition::Success, Vec::new(), Vec::new())
    };

    completion(
        "advisory-refresh-inventory",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        next_actions,
    )
}

fn run_refresh_snapshot(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryRefreshSnapshotArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation(
                "advisory-refresh-snapshot",
                "maintain.advisory-invalid-date",
                &error,
            );
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-refresh-snapshot",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let report = match refresh_snapshot(
        &repo,
        today,
        sub.rustsec_rev.as_deref(),
        sub.maximum_age_days,
        sub.check,
    ) {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-refresh-snapshot",
                "maintain.advisory-snapshot-refresh-failed",
                &format!("{error:#}"),
                Some(
                    "Verify security/advisories/{snapshot,exceptions,native-inventory}.json and retry",
                ),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("checkOnly".to_string(), report.check_only.to_string());
    values.insert("changed".to_string(), report.changed.to_string());
    values.insert("updated".to_string(), report.updated.to_string());
    values.insert("generatedOn".to_string(), report.generated_on.clone());
    values.insert(
        "rustsecRevision".to_string(),
        report.rustsec_revision.clone(),
    );
    values.insert("issueCount".to_string(), report.issues.len().to_string());

    emit_or_mark_rendered(cli, args, "refresh-snapshot", &report, &mut values, || {
        render_refresh_snapshot_human(&report, args.screen_reader, printer);
    })?;

    let (disposition, diagnostics) = if !report.issues.is_empty() {
        (
            CommandDisposition::OperationFailed,
            report
                .issues
                .iter()
                .map(|issue| Diagnostic {
                    code: "maintain.advisory-snapshot-consistency-error".to_string(),
                    severity: DiagnosticSeverity::Error,
                    summary: issue.clone(),
                    detail: None,
                    span: None,
                    remediation: Some(
                        "Resolve native-inventory or exception drift before refreshing snapshot.json"
                            .to_string(),
                    ),
                })
                .collect(),
        )
    } else if report.check_only && report.changed {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-snapshot-drift".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: format!(
                    "snapshot.json requires {} metadata updates under --check",
                    report.changes.len()
                ),
                detail: None,
                span: None,
                remediation: Some(
                    "Re-run `aos maintain advisory refresh-snapshot` without --check to write snapshot.json"
                        .to_string(),
                ),
            }],
        )
    } else {
        (CommandDisposition::Success, Vec::new())
    };

    completion(
        "advisory-refresh-snapshot",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        Vec::new(),
    )
}

async fn run_generate_disposition(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryGenerateDispositionArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation(
                "advisory-generate-disposition",
                "maintain.advisory-invalid-date",
                &error,
            );
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-generate-disposition",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let reviewed_at = match sub.today.as_deref() {
        Some(_) => today.format_rfc3339_midnight(),
        None => humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
    };

    let live_config = sub.live.then(|| {
        LiveQueryConfig::new(
            sub.osv_url.as_deref(),
            sub.ghsa,
            sub.ghsa_url.as_deref(),
            &sub.token_env,
        )
    });

    let report = match generate_disposition(
        &repo,
        &sub.plan,
        &sub.sbom,
        &sub.output,
        today,
        &reviewed_at,
        &sub.authority,
        sub.osv_report.as_deref(),
        live_config.as_ref(),
        sub.allow_unresolved,
    )
    .await
    {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-generate-disposition",
                "maintain.advisory-disposition-generation-failed",
                &format!("{error:#}"),
                Some("Resolve reported findings or refresh security/advisories/ before retrying"),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("output".to_string(), report.output.clone());
    values.insert("planDigest".to_string(), report.plan_digest.clone());
    values.insert("sbomDigest".to_string(), report.sbom_digest.clone());
    values.insert(
        "unresolvedCount".to_string(),
        report.unresolved_advisories.len().to_string(),
    );

    emit_or_mark_rendered(
        cli,
        args,
        "generate-disposition",
        &report,
        &mut values,
        || {
            render_generate_human(&report, args.screen_reader, printer);
        },
    )?;

    completion(
        "advisory-generate-disposition",
        CommandDisposition::Success,
        CommandData {
            values,
            ..CommandData::default()
        },
        Vec::new(),
        vec![PrimaryValue {
            name: "dispositionPath".to_string(),
            value: report.output,
        }],
        Vec::new(),
    )
}

fn run_verify_disposition(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryVerifyDispositionArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let report = verify_disposition_files(&sub.plan, &sub.sbom, &sub.disposition);

    let mut values = BTreeMap::new();
    values.insert("valid".to_string(), report.valid.to_string());
    values.insert("planDigest".to_string(), report.plan_digest.clone());
    values.insert("sbomDigest".to_string(), report.sbom_digest.clone());
    values.insert("tier".to_string(), report.tier.clone());
    values.insert(
        "unresolvedCount".to_string(),
        report.unresolved_count.to_string(),
    );

    emit_or_mark_rendered(
        cli,
        args,
        "verify-disposition",
        &report,
        &mut values,
        || {
            render_verify_human(&report, args.screen_reader, printer);
        },
    )?;

    let (disposition, diagnostics) = if report.valid {
        (CommandDisposition::Success, Vec::new())
    } else {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-disposition-invalid".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: report
                    .error
                    .clone()
                    .unwrap_or_else(|| "advisory disposition failed verification".to_string()),
                detail: None,
                span: None,
                remediation: Some(
                    "Regenerate the disposition with `aos maintain advisory generate-disposition`"
                        .to_string(),
                ),
            }],
        )
    };

    completion(
        "advisory-verify-disposition",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        Vec::new(),
    )
}

fn emit_or_mark_rendered<T: Serialize, F: FnOnce()>(
    cli: &Cli,
    args: &MaintainArgs,
    command: &'static str,
    payload: &T,
    values: &mut BTreeMap<String, String>,
    render_human: F,
) -> Result<()> {
    if cli.json {
        write_json(&AdvisoryJsonEnvelope {
            schema_version: ADVISORY_CLI_SCHEMA,
            command,
            payload,
        })?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        render_human();
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }
    Ok(())
}

pub(super) fn invalid_invocation(
    command: &str,
    code: &str,
    error: &anyhow::Error,
) -> Result<CommandCompletion> {
    completion(
        command,
        CommandDisposition::InvalidInvocation,
        CommandData::default(),
        vec![diagnostic(
            code,
            DiagnosticSeverity::Error,
            &format!("{error:#}"),
        )],
        Vec::new(),
        Vec::new(),
    )
}

pub(super) fn operation_failed(
    cli: &Cli,
    args: &MaintainArgs,
    command: &'static str,
    code: &str,
    summary: &str,
    remediation: Option<&str>,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let mut values = BTreeMap::new();
    let payload = serde_json::json!({
        "ok": false,
        "code": code,
        "error": summary,
        "remediation": remediation,
    });
    if cli.json {
        write_json(&AdvisoryJsonEnvelope {
            schema_version: ADVISORY_CLI_SCHEMA,
            command,
            payload: &payload,
        })?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        printer.error(&format!("{code}: {}", escape_terminal(summary, 4096)));
        if let Some(hint) = remediation {
            printer.plain(&format!("Remediation: {}", escape_terminal(hint, 4096)));
        }
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }
    completion(
        command,
        CommandDisposition::OperationFailed,
        CommandData {
            values,
            ..CommandData::default()
        },
        vec![Diagnostic {
            code: code.to_string(),
            severity: DiagnosticSeverity::Error,
            summary: summary.to_string(),
            detail: None,
            span: None,
            remediation: remediation.map(str::to_string),
        }],
        Vec::new(),
        Vec::new(),
    )
}

// ---------------------------------------------------------------------------
// Repository & advisory file loading
// ---------------------------------------------------------------------------

pub(super) fn locate_repository_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("resolving current working directory")?;
    if let Ok(coordinates) = super::inventory::repository_coordinates(&cwd)
        && coordinates.root.join(SNAPSHOT_REL_PATH).is_file()
    {
        return Ok(coordinates.root);
    }

    for ancestor in cwd.ancestors() {
        if ancestor.join(SNAPSHOT_REL_PATH).is_file() {
            return Ok(ancestor.to_path_buf());
        }
    }

    bail!("cannot locate repository root containing {SNAPSHOT_REL_PATH}");
}

fn load_cached_discovery(args: &MaintainArgs) -> Option<DiscoverySnapshotV1> {
    let (store, _) = current_store(args).ok()?;
    store.read_discovery().ok().flatten()
}

pub(super) fn load_snapshot(repo: &Path) -> Result<(AdvisorySnapshotFile, Vec<u8>)> {
    let path = repo.join(SNAPSHOT_REL_PATH);
    let bytes =
        fs::read(&path).with_context(|| format!("reading advisory snapshot {}", path.display()))?;
    let snapshot: AdvisorySnapshotFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing advisory snapshot {}", path.display()))?;
    if snapshot.schema != SNAPSHOT_SCHEMA {
        bail!("unsupported advisory snapshot schema: {}", snapshot.schema);
    }
    if snapshot.maximum_age_days < 1 {
        bail!("advisory snapshot.maximum_age_days must be positive");
    }
    if snapshot.rustsec_revision.trim().is_empty() {
        bail!("advisory snapshot.rustsec_revision must be non-empty");
    }
    let _ = CalendarDate::parse_iso(&snapshot.generated_on)?;
    Ok((snapshot, bytes))
}

pub(super) fn load_exceptions(repo: &Path) -> Result<AdvisoryExceptionsFile> {
    let path = repo.join(EXCEPTIONS_REL_PATH);
    let bytes = fs::read(&path)
        .with_context(|| format!("reading advisory exceptions {}", path.display()))?;
    let file: AdvisoryExceptionsFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing advisory exceptions {}", path.display()))?;
    if file.schema != EXCEPTIONS_SCHEMA {
        bail!("unsupported advisory exceptions schema: {}", file.schema);
    }
    Ok(file)
}

pub(super) fn load_native_inventory(repo: &Path) -> Result<(NativeInventoryFile, Vec<u8>)> {
    let path = repo.join(NATIVE_INVENTORY_REL_PATH);
    let bytes = fs::read(&path)
        .with_context(|| format!("reading native advisory inventory {}", path.display()))?;
    let inventory: NativeInventoryFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing native advisory inventory {}", path.display()))?;
    if inventory.schema != NATIVE_INVENTORY_SCHEMA {
        bail!("unsupported native inventory schema: {}", inventory.schema);
    }
    if inventory.components.is_empty() {
        bail!("native advisory inventory must contain at least one component");
    }
    Ok((inventory, bytes))
}

// ---------------------------------------------------------------------------
// Native component version & patch SHA-256 verification
// ---------------------------------------------------------------------------

/// Lexically normalizes `path` without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Walks every component of `relative` beneath `canonical_repo`, verifying via
/// `symlink_metadata` that neither existing symlinks nor broken symlinks can
/// escape `canonical_repo` even when the final target does not exist.
fn verify_repo_contained_components(
    canonical_repo: &Path,
    relative: &Path,
    context: &str,
    raw_display: &str,
) -> Result<PathBuf> {
    let mut current = canonical_repo.to_path_buf();
    let mut components = relative.components();

    while let Some(component) = components.next() {
        let Component::Normal(part) = component else {
            bail!("{context} must be a normalized repository-relative path: {raw_display:?}");
        };
        let next = current.join(part);
        match fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                match fs::canonicalize(&next) {
                    Ok(resolved) => {
                        if !resolved.starts_with(canonical_repo) {
                            bail!("{context} escapes repository root: {raw_display:?}");
                        }
                        current = resolved;
                    }
                    Err(_) => {
                        // Broken symlink: inspect its target directly and reject
                        // any target that leaves the repository root.
                        let link_target = fs::read_link(&next).with_context(|| {
                            format!("reading symlink target for {context} ({raw_display})")
                        })?;
                        let resolved_target = if link_target.is_absolute() {
                            normalize_lexical(&link_target)
                        } else {
                            normalize_lexical(&current.join(&link_target))
                        };
                        if !resolved_target.starts_with(canonical_repo) {
                            bail!("{context} escapes repository root: {raw_display:?}");
                        }
                        current = resolved_target;
                    }
                }
            }
            Ok(_) => {
                current = next;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                current = next;
                for remaining in components {
                    let Component::Normal(rest_part) = remaining else {
                        bail!(
                            "{context} must be a normalized repository-relative path: {raw_display:?}"
                        );
                    };
                    current.push(rest_part);
                }
                break;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspecting {context} ({raw_display})"));
            }
        }
    }

    if !current.starts_with(canonical_repo) {
        bail!("{context} escapes repository root: {raw_display:?}");
    }
    Ok(current)
}

fn resolve_repo_relative_path(repo: &Path, relative: &str, context: &str) -> Result<PathBuf> {
    if relative.trim().is_empty() {
        bail!("{context} must be a non-empty relative path");
    }
    let candidate = Path::new(relative);
    if candidate.is_absolute()
        || candidate.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("{context} must be a normalized repository-relative path: {relative:?}");
    }
    let normalized = normalize_lexical(candidate);
    let canonical_repo = repo
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo.display()))?;
    verify_repo_contained_components(&canonical_repo, &normalized, context, relative)
}

fn read_nix_literal_version(
    repo: &Path,
    relative_path: &str,
    field: &str,
    occurrence: usize,
) -> Result<(String, PathBuf)> {
    if occurrence == 0 {
        bail!("native component {relative_path}.occurrence must be positive");
    }
    let source_path = resolve_repo_relative_path(
        repo,
        relative_path,
        &format!("native component {relative_path}.path"),
    )?;
    let source = fs::read_to_string(&source_path)
        .with_context(|| format!("reading Nix recipe {}", source_path.display()))?;
    let pattern = Regex::new(&format!(
        r#"(?m)^\s*{}\s*=\s*"([^"]+)";"#,
        regex::escape(field)
    ))
    .context("compiling Nix field regex")?;
    let matches = pattern
        .captures_iter(&source)
        .filter_map(|capture| capture.get(1).map(|m| m.as_str().to_string()))
        .collect::<Vec<_>>();
    if let Some(version) = matches.get(occurrence - 1) {
        Ok((version.clone(), source_path))
    } else {
        bail!(
            "{} has no {field:?} string assignment at occurrence {occurrence}",
            source_path.display()
        )
    }
}

fn nix_attr_single_key(entry: &rnix::types::KeyValue) -> Option<String> {
    use rnix::types::{TokenWrapper as _, TypedNode as _};
    let key = entry.key()?;
    let mut parts = key.path();
    let first = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    rnix::types::Ident::cast(first).map(|ident| ident.as_str().to_string())
}

fn nix_string_literal(node: &rnix::SyntaxNode) -> Option<String> {
    use rnix::types::TypedNode as _;
    let string = rnix::types::Str::cast(node.clone())?;
    match string.parts().as_slice() {
        [rnix::StrPart::Literal(value)] => Some(value.to_string()),
        _ => None,
    }
}

fn nix_path_literal(node: &rnix::SyntaxNode) -> Option<String> {
    if node.kind() != rnix::SyntaxKind::NODE_LITERAL {
        return None;
    }
    let token = node.first_token()?;
    if token.kind() != rnix::SyntaxKind::TOKEN_PATH {
        return None;
    }
    let text = token.text().trim();
    if text.starts_with("./") || text.starts_with("../") {
        Some(text.to_string())
    } else {
        None
    }
}

fn parse_nix_backports(
    recipe_path: &Path,
    repo: &Path,
) -> Result<BTreeMap<String, RecipeBackport>> {
    use rnix::types::{EntryHolder as _, TypedNode as _};

    let source = fs::read_to_string(recipe_path)
        .with_context(|| format!("reading Nix recipe {}", recipe_path.display()))?;
    let canonical_repo = repo
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo.display()))?;
    let recipe_dir = recipe_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "Nix recipe {} has no parent directory",
            recipe_path.display()
        )
    })?;
    let canonical_recipe_dir = recipe_dir.canonicalize().with_context(|| {
        format!(
            "canonicalizing Nix recipe directory {}",
            recipe_dir.display()
        )
    })?;
    if !canonical_recipe_dir.starts_with(&canonical_repo) {
        bail!(
            "Nix recipe {} escapes repository root",
            recipe_path.display()
        );
    }

    let parsed = rnix::parse(&source);
    let mut backports = BTreeMap::new();

    for node in parsed.node().descendants() {
        let Some(set) = rnix::types::AttrSet::cast(node) else {
            continue;
        };

        let mut identity = None;
        let mut raw_file = None;
        let mut sha256 = None;

        for entry in set.entries() {
            let Some(key) = nix_attr_single_key(&entry) else {
                continue;
            };
            let Some(value) = entry.value() else {
                continue;
            };
            match key.as_str() {
                "identity" => identity = nix_string_literal(&value),
                "file" => raw_file = nix_path_literal(&value),
                "sha256" => sha256 = nix_string_literal(&value),
                _ => {}
            }
        }

        let (Some(identity), Some(raw_file)) = (identity, raw_file) else {
            continue;
        };

        let lexically_resolved = normalize_lexical(&canonical_recipe_dir.join(&raw_file));
        let Ok(repo_relative) = lexically_resolved.strip_prefix(&canonical_repo) else {
            bail!(
                "{} backport {identity} escapes repository root: {raw_file:?}",
                recipe_path.display()
            );
        };
        let resolved = verify_repo_contained_components(
            &canonical_repo,
            repo_relative,
            &format!("{} backport {identity}", recipe_path.display()),
            &raw_file,
        )?;
        let relative_path = resolved
            .strip_prefix(&canonical_repo)
            .or_else(|_| resolved.strip_prefix(repo))
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| raw_file.clone());

        backports.insert(
            identity,
            RecipeBackport {
                file: resolved,
                relative_path,
                sha256,
            },
        );
    }

    Ok(backports)
}

#[derive(Deserialize)]
struct CargoLockFile {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
}

fn load_cargo_lock_packages(repo: &Path, lock_rel: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let lock_path = resolve_repo_relative_path(repo, lock_rel, "Cargo lockfile path")?;
    let source = fs::read_to_string(&lock_path)
        .with_context(|| format!("reading Cargo lockfile {}", lock_path.display()))?;
    let parsed: CargoLockFile = toml::from_str(&source)
        .with_context(|| format!("parsing Cargo lockfile {}", lock_path.display()))?;
    let mut packages: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pkg in parsed.package {
        packages.entry(pkg.name).or_default().push(pkg.version);
    }
    for versions in packages.values_mut() {
        versions.sort();
        versions.dedup();
    }
    Ok(packages)
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading patch file {}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_component_integrity(
    repo: &Path,
    component: &NativeComponentFile,
    lock_cache: &mut BTreeMap<String, BTreeMap<String, Vec<String>>>,
) -> ComponentStatus {
    let mut issues = Vec::new();
    let mut observed_version = None;
    let mut version_ok = false;
    let mut recipe_path = None;

    match component.kind.as_str() {
        "nix-literal" => {
            let path = component.path.as_deref().unwrap_or("");
            let field = component.field.as_deref().unwrap_or("");
            let occurrence = component.occurrence.unwrap_or(1);
            if path.is_empty() || field.is_empty() {
                issues.push(format!(
                    "native component {} is missing required nix-literal path or field",
                    component.name
                ));
            } else {
                match read_nix_literal_version(repo, path, field, occurrence) {
                    Ok((version, resolved_recipe)) => {
                        version_ok = version == component.version;
                        if !version_ok {
                            issues.push(format!(
                                "native component {} expected version {}, found {}",
                                component.name, component.version, version
                            ));
                        }
                        observed_version = Some(version);
                        recipe_path = Some(resolved_recipe);
                    }
                    Err(error) => issues.push(format!("{error:#}")),
                }
            }
        }
        "cargo-package" => {
            let lock = component.lock.as_deref().unwrap_or("");
            let package = component.package.as_deref().unwrap_or("");
            let expected_pkg_ver = component.package_version.as_deref().unwrap_or("");
            if lock.is_empty() || package.is_empty() || expected_pkg_ver.is_empty() {
                issues.push(format!(
                    "native component {} is missing required cargo-package fields",
                    component.name
                ));
            } else {
                let lock_result = if let Some(cached) = lock_cache.get(lock) {
                    Ok(cached)
                } else {
                    match load_cargo_lock_packages(repo, lock) {
                        Ok(parsed) => {
                            lock_cache.insert(lock.to_string(), parsed);
                            lock_cache
                                .get(lock)
                                .ok_or_else(|| anyhow::anyhow!("lockfile cache lookup failed"))
                        }
                        Err(error) => Err(error),
                    }
                };
                match lock_result {
                    Ok(packages) => {
                        let found_versions = packages.get(package);
                        if found_versions
                            .is_some_and(|versions| versions.iter().any(|v| v == expected_pkg_ver))
                        {
                            version_ok = true;
                            observed_version = Some(component.version.clone());
                        } else {
                            let found_desc = found_versions
                                .map(|versions| versions.join(", "))
                                .unwrap_or_else(|| "absent".to_string());
                            issues.push(format!(
                                "native component {} source package drifted from {package}@{expected_pkg_ver} in {lock} (found: {found_desc})",
                                component.name
                            ));
                            observed_version = found_versions.and_then(|v| v.first().cloned());
                        }
                    }
                    Err(error) => issues.push(format!("{error:#}")),
                }
            }
        }
        other => {
            issues.push(format!(
                "native component {} has unsupported kind {other:?}",
                component.name
            ));
        }
    }

    let recipe_backports = recipe_path
        .as_deref()
        .map(|path| parse_nix_backports(path, repo))
        .transpose();
    let recipe_backports = match recipe_backports {
        Ok(Some(map)) => map,
        Ok(None) => BTreeMap::new(),
        Err(error) => {
            issues.push(format!("{error:#}"));
            BTreeMap::new()
        }
    };

    let mut seen_identities = BTreeSet::new();
    let mut patches_verified = 0usize;

    for patch in &component.patches {
        if patch.identity.trim().is_empty() {
            issues.push(format!(
                "native component {} contains a patch with an empty identity",
                component.name
            ));
            continue;
        }
        if !seen_identities.insert(patch.identity.clone()) {
            issues.push(format!(
                "native component {} has duplicate patch identity {:?}",
                component.name, patch.identity
            ));
            continue;
        }
        if !is_lower_hex_sha256(&patch.sha256) {
            issues.push(format!(
                "native component {} patch {} sha256 must be 64 lowercase hex digits",
                component.name, patch.identity
            ));
            continue;
        }

        let recipe_entry = recipe_backports.get(&patch.identity);
        let patch_file = if let Some(declared_path) = patch.path.as_deref() {
            match resolve_repo_relative_path(
                repo,
                declared_path,
                &format!(
                    "native component {} patch {}.path",
                    component.name, patch.identity
                ),
            ) {
                Ok(path) => {
                    if let Some(backport) = recipe_entry {
                        if backport.file != path {
                            issues.push(format!(
                                "native component {} patch {} path {:?} disagrees with recipe backport {:?}",
                                component.name,
                                patch.identity,
                                declared_path,
                                backport.relative_path
                            ));
                            continue;
                        }
                        if backport
                            .sha256
                            .as_deref()
                            .is_some_and(|recipe_hash| recipe_hash != patch.sha256)
                        {
                            issues.push(format!(
                                "native component {} patch {} sha256 disagrees with recipe backport hash",
                                component.name, patch.identity
                            ));
                            continue;
                        }
                    }
                    path
                }
                Err(error) => {
                    issues.push(format!("{error:#}"));
                    continue;
                }
            }
        } else if let Some(backport) = recipe_entry {
            if backport
                .sha256
                .as_deref()
                .is_some_and(|recipe_hash| recipe_hash != patch.sha256)
            {
                issues.push(format!(
                    "native component {} patch {} sha256 disagrees with recipe backport hash",
                    component.name, patch.identity
                ));
                continue;
            }
            backport.file.clone()
        } else {
            issues.push(format!(
                "native component {} patch {} cannot be resolved to a patch file",
                component.name, patch.identity
            ));
            continue;
        };

        if !patch_file.is_file() {
            issues.push(format!(
                "native component {} patch {} file is missing: {}",
                component.name,
                patch.identity,
                patch_file.display()
            ));
            continue;
        }

        match sha256_file_hex(&patch_file) {
            Ok(observed_hash) if observed_hash == patch.sha256 => {
                patches_verified += 1;
            }
            Ok(observed_hash) => {
                issues.push(format!(
                    "native component {} patch {} sha256 mismatch: expected {}, found {}",
                    component.name, patch.identity, patch.sha256, observed_hash
                ));
            }
            Err(error) => issues.push(format!("{error:#}")),
        }
    }

    ComponentStatus {
        name: component.name.clone(),
        version: component.version.clone(),
        observed_version,
        version_ok,
        patches_total: component.patches.len(),
        patches_verified,
        issues,
    }
}

// ---------------------------------------------------------------------------
// Subcommand core evaluators
// ---------------------------------------------------------------------------

fn evaluate_status(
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

fn evaluate_check(repo: &Path, today: CalendarDate, offline: bool) -> AdvisoryCheckReport {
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

fn refresh_native_inventory(repo: &Path, check_only: bool) -> Result<InventoryRefreshReport> {
    let (mut inventory, _) = load_native_inventory(repo)?;
    let mut lock_cache = BTreeMap::new();
    let mut changes = Vec::new();
    let mut warnings = Vec::new();

    for component in &mut inventory.components {
        let mut recipe_path = None;
        match component.kind.as_str() {
            "nix-literal" => {
                let path = component
                    .path
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing path", component.name))?;
                let field = component
                    .field
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing field", component.name))?;
                let occurrence = component.occurrence.unwrap_or(1);
                let (observed, resolved) = read_nix_literal_version(repo, path, field, occurrence)?;
                if observed != component.version {
                    changes.push(InventoryDriftChange {
                        component: component.name.clone(),
                        field: "version".to_string(),
                        previous: component.version.clone(),
                        observed: observed.clone(),
                    });
                    component.version = observed;
                }
                recipe_path = Some(resolved);
            }
            "cargo-package" => {
                let lock = component
                    .lock
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing lock", component.name))?;
                let package = component
                    .package
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing package", component.name))?;
                let current_pkg_ver = component.package_version.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("{} is missing package_version", component.name)
                })?;
                if !lock_cache.contains_key(lock) {
                    lock_cache.insert(lock.to_string(), load_cargo_lock_packages(repo, lock)?);
                }
                let versions = lock_cache
                    .get(lock)
                    .and_then(|pkgs| pkgs.get(package))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "native component {} package {package} is absent from {lock}",
                            component.name
                        )
                    })?;
                if !versions.iter().any(|v| v == current_pkg_ver) {
                    if versions.len() != 1 {
                        bail!(
                            "native component {} package {package} has multiple versions in {lock} ({}); resolve manually",
                            component.name,
                            versions.join(", ")
                        );
                    }
                    let observed_pkg_ver = versions[0].clone();
                    let derived_version = derive_upstream_version(
                        &component.version,
                        current_pkg_ver,
                        &observed_pkg_ver,
                    );
                    changes.push(InventoryDriftChange {
                        component: component.name.clone(),
                        field: "package_version".to_string(),
                        previous: current_pkg_ver.to_string(),
                        observed: observed_pkg_ver.clone(),
                    });
                    component.package_version = Some(observed_pkg_ver);
                    if let Some(new_ver) = derived_version {
                        if new_ver != component.version {
                            changes.push(InventoryDriftChange {
                                component: component.name.clone(),
                                field: "version".to_string(),
                                previous: component.version.clone(),
                                observed: new_ver.clone(),
                            });
                            component.version = new_ver;
                        }
                    } else {
                        warnings.push(format!(
                            "could not automatically derive upstream version for {}; review component.version manually",
                            component.name
                        ));
                    }
                }
            }
            other => bail!(
                "native component {} has unsupported kind {other:?}",
                component.name
            ),
        }

        let recipe_backports = recipe_path
            .as_deref()
            .map(|path| parse_nix_backports(path, repo))
            .transpose()?
            .unwrap_or_default();

        for patch in &mut component.patches {
            let recipe_entry = recipe_backports.get(&patch.identity);
            let patch_file = if let Some(declared_path) = patch.path.as_deref() {
                resolve_repo_relative_path(
                    repo,
                    declared_path,
                    &format!(
                        "native component {} patch {}.path",
                        component.name, patch.identity
                    ),
                )?
            } else if let Some(backport) = recipe_entry {
                changes.push(InventoryDriftChange {
                    component: component.name.clone(),
                    field: format!("patches[{}].path", patch.identity),
                    previous: "<omitted>".to_string(),
                    observed: backport.relative_path.clone(),
                });
                patch.path = Some(backport.relative_path.clone());
                backport.file.clone()
            } else {
                bail!(
                    "native component {} patch {} cannot be resolved to a patch file",
                    component.name,
                    patch.identity
                );
            };

            if !patch_file.is_file() {
                bail!(
                    "native component {} patch {} file is missing: {}",
                    component.name,
                    patch.identity,
                    patch_file.display()
                );
            }
            let observed_hash = sha256_file_hex(&patch_file)?;
            if observed_hash != patch.sha256 {
                changes.push(InventoryDriftChange {
                    component: component.name.clone(),
                    field: format!("patches[{}].sha256", patch.identity),
                    previous: patch.sha256.clone(),
                    observed: observed_hash.clone(),
                });
                patch.sha256 = observed_hash;
            }
        }
    }

    let drifted = !changes.is_empty();
    let updated = if drifted && !check_only {
        let mut rendered = serde_json::to_string_pretty(&inventory)
            .context("serializing refreshed native-inventory.json")?;
        rendered.push('\n');
        atomic_write_file(&repo.join(NATIVE_INVENTORY_REL_PATH), rendered.as_bytes())?;
        true
    } else {
        false
    };

    Ok(InventoryRefreshReport {
        check_only,
        drifted,
        updated,
        changes,
        warnings,
    })
}

fn derive_upstream_version(
    previous_version: &str,
    previous_pkg_version: &str,
    observed_pkg_version: &str,
) -> Option<String> {
    if previous_pkg_version == previous_version {
        return Some(observed_pkg_version.to_string());
    }
    let (_, prev_meta) = previous_pkg_version.split_once('+')?;
    let (_, obs_meta) = observed_pkg_version.split_once('+')?;
    let prefix = prev_meta.strip_suffix(previous_version)?;
    obs_meta.strip_prefix(prefix).map(str::to_string)
}

fn is_lower_hex_sha1(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn refresh_snapshot(
    repo: &Path,
    today: CalendarDate,
    rustsec_rev: Option<&str>,
    maximum_age_days: Option<i64>,
    check_only: bool,
) -> Result<SnapshotRefreshReport> {
    let (mut snapshot, _) = load_snapshot(repo)?;
    let exceptions_file = load_exceptions(repo)?;
    let (inventory, _) = load_native_inventory(repo)?;

    let target_date = today.to_string();
    let target_rev = match rustsec_rev {
        Some(rev) => {
            let trimmed = rev.trim();
            if !is_lower_hex_sha1(trimmed) {
                bail!(
                    "invalid --rustsec-rev {rev:?}: expected a 40-character lowercase hexadecimal Git commit SHA"
                );
            }
            trimmed.to_string()
        }
        None => {
            if !is_lower_hex_sha1(&snapshot.rustsec_revision) {
                bail!(
                    "existing snapshot.rustsec_revision {:?} is not a 40-character lowercase hexadecimal Git commit SHA",
                    snapshot.rustsec_revision
                );
            }
            snapshot.rustsec_revision.clone()
        }
    };
    let target_max_age = match maximum_age_days {
        Some(days) => {
            if !(1..=MAX_EXCEPTION_DAYS).contains(&days) {
                bail!(
                    "invalid --maximum-age-days {days}: expected an integer between 1 and {MAX_EXCEPTION_DAYS}"
                );
            }
            days
        }
        None => snapshot.maximum_age_days,
    };

    let mut changes = Vec::new();
    let mut warnings = Vec::new();
    let mut issues = Vec::new();

    if snapshot.generated_on != target_date {
        changes.push(SnapshotFieldChange {
            field: "generated_on".to_string(),
            previous: snapshot.generated_on.clone(),
            updated: target_date.clone(),
        });
    }
    let rev_changed = snapshot.rustsec_revision != target_rev;
    if rev_changed {
        changes.push(SnapshotFieldChange {
            field: "rustsec_revision".to_string(),
            previous: snapshot.rustsec_revision.clone(),
            updated: target_rev.clone(),
        });
        warnings.push(
            "rustsec_revision changed; update the matching fetchgit hash in tests/advisory-gate/default.nix before running checks.advisories"
                .to_string(),
        );
    }
    if snapshot.maximum_age_days != target_max_age {
        changes.push(SnapshotFieldChange {
            field: "maximum_age_days".to_string(),
            previous: snapshot.maximum_age_days.to_string(),
            updated: target_max_age.to_string(),
        });
    }

    // Cross-check native inventory integrity & drift.
    let mut lock_cache = BTreeMap::new();
    let mut native_coords = BTreeSet::new();
    for component in &inventory.components {
        let status = verify_component_integrity(repo, component, &mut lock_cache);
        if status.issues.is_empty() {
            native_coords.insert(format!("{}@{}", component.name, component.version));
        } else {
            issues.extend(status.issues);
        }
    }

    // Warn on native_findings referencing components no longer tracked in native-inventory.json.
    for finding in &snapshot.native_findings {
        if !native_coords.contains(&finding.component) {
            warnings.push(format!(
                "snapshot native finding {} references {} which is not present in native-inventory.json",
                finding.id, finding.component
            ));
        }
    }

    // Cross-check exceptions against target generated_on (mirrors hermetic gate bounds).
    for entry in &exceptions_file.exceptions {
        let expiry = CalendarDate::parse_iso(&entry.expires_on)?;
        let remaining = expiry.days_since(today);
        if remaining < 0 {
            issues.push(format!(
                "exception {} for {} expired on {} relative to target snapshot date {today}",
                entry.id, entry.component, entry.expires_on
            ));
        } else if remaining > MAX_EXCEPTION_DAYS {
            issues.push(format!(
                "exception {} for {} expires in {remaining} days from {today} (maximum is {MAX_EXCEPTION_DAYS} days)",
                entry.id, entry.component
            ));
        }
    }

    let changed = !changes.is_empty();
    let updated = if changed && !check_only && issues.is_empty() {
        snapshot.generated_on = target_date.clone();
        snapshot.rustsec_revision = target_rev.clone();
        snapshot.maximum_age_days = target_max_age;
        let mut rendered = serde_json::to_string_pretty(&snapshot)
            .context("serializing refreshed snapshot.json")?;
        rendered.push('\n');
        atomic_write_file(&repo.join(SNAPSHOT_REL_PATH), rendered.as_bytes())?;
        true
    } else {
        false
    };

    Ok(SnapshotRefreshReport {
        check_only,
        changed,
        updated,
        generated_on: target_date,
        rustsec_revision: target_rev,
        maximum_age_days: target_max_age,
        changes,
        warnings,
        issues,
    })
}

// ---------------------------------------------------------------------------
// Release advisory-disposition generation & offline verification
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn generate_disposition(
    repo: &Path,
    plan_path: &Path,
    sbom_path: &Path,
    output_path: &Path,
    today: CalendarDate,
    reviewed_at: &str,
    authority_id: &str,
    osv_report_path: Option<&Path>,
    live_config: Option<&LiveQueryConfig>,
    allow_unresolved: bool,
) -> Result<GenerateDispositionReport> {
    aos_release_format::artifact::require_identifier(
        authority_id,
        "advisory disposition authority",
    )?;
    let _ = require_utc(reviewed_at, "advisory review time")?;

    // Validate canonical release plan and SPDX SBOM identically to `release assemble`.
    let (plan, plan_digest) = load_canonical_plan(plan_path)?;
    let (_sbom, sbom_digest) = load_canonical_sbom(sbom_path)?;
    let tier = registry_policy(&plan.registry)?.tier();

    // Enforce offline advisory preconditions (fresh snapshot, valid exceptions,
    // verified native versions and patch SHA-256 digests).
    let (snapshot, _snapshot_bytes) = load_snapshot(repo)?;
    let generated = CalendarDate::parse_iso(&snapshot.generated_on)?;
    let age = today.days_since(generated);
    if age < 0 {
        bail!(
            "advisory snapshot generated_on ({}) is dated in the future relative to {today}",
            snapshot.generated_on
        );
    }
    if age > snapshot.maximum_age_days {
        bail!(
            "advisory snapshot is {age} days old (maximum {} days); refresh security/advisories/snapshot.json before generating a release disposition",
            snapshot.maximum_age_days
        );
    }

    let exceptions_file = load_exceptions(repo)?;
    let mut active_exceptions = BTreeSet::new();
    for entry in &exceptions_file.exceptions {
        let expiry = CalendarDate::parse_iso(&entry.expires_on)?;
        let remaining = expiry.days_since(today);
        if remaining < 0 {
            bail!(
                "advisory exception {} for {} expired on {}; resolve or renew it before generating a disposition",
                entry.id,
                entry.component,
                entry.expires_on
            );
        }
        if remaining > MAX_EXCEPTION_DAYS {
            bail!(
                "advisory exception {} for {} exceeds {MAX_EXCEPTION_DAYS} days",
                entry.id,
                entry.component
            );
        }
        active_exceptions.insert((entry.id.clone(), entry.component.clone()));
    }

    let (inventory, inventory_bytes) = load_native_inventory(repo)?;
    let mut lock_cache = BTreeMap::new();
    let mut native_coords = BTreeSet::new();
    for component in &inventory.components {
        let status = verify_component_integrity(repo, component, &mut lock_cache);
        if !status.issues.is_empty() {
            bail!(
                "native advisory inventory failed integrity verification: {}",
                status.issues.join("; ")
            );
        }
        native_coords.insert(format!("{}@{}", component.name, component.version));
    }

    // Collect unresolved advisories from native_findings and optional OSV report.
    let mut unresolved = BTreeSet::new();
    for finding in &snapshot.native_findings {
        if !native_coords.contains(&finding.component) {
            continue;
        }
        if !active_exceptions.contains(&(finding.id.clone(), finding.component.clone())) {
            unresolved.insert(format!("native:{}: {}", finding.component, finding.id));
        }
    }

    let mut sources = vec![
        AdvisorySource {
            name: "aos-native-inventory".to_string(),
            snapshot: format!(
                "{}:{}",
                snapshot.generated_on,
                Sha256Digest::of_bytes(&inventory_bytes)
            ),
        },
        AdvisorySource {
            name: "aos-rustsec".to_string(),
            snapshot: format!("{}@{}", snapshot.generated_on, snapshot.rustsec_revision),
        },
    ];

    if let Some(osv_path) = osv_report_path {
        let osv_bytes = fs::read(osv_path)
            .with_context(|| format!("reading OSV report {}", osv_path.display()))?;
        let osv_digest = Sha256Digest::of_bytes(&osv_bytes);
        let osv_findings = parse_osv_report(&osv_bytes)?;
        for finding in osv_findings {
            let covered = finding
                .all_ids()
                .any(|id| active_exceptions.contains(&(id.to_string(), finding.component.clone())));
            if !covered {
                unresolved.insert(finding.format_unresolved());
            }
        }
        sources.push(AdvisorySource {
            name: "osv".to_string(),
            snapshot: osv_digest.to_string(),
        });
    }

    if let Some(live) = live_config {
        let sbom_packages = extract_packages_from_sbom_file(sbom_path)?;
        let live_outcome = query_live_advisories(&sbom_packages, live).await?;

        let evaluated_osv = evaluate_findings_with_exceptions(
            live_outcome.osv_findings,
            &exceptions_file.exceptions,
            today,
        )?;
        for finding in &evaluated_osv {
            if !finding.resolved_by_exception {
                unresolved.insert(finding.format_unresolved());
            }
        }
        let osv_live_bytes = render_osv_report_bytes(&evaluated_osv)?;
        sources.push(AdvisorySource {
            name: "osv-live".to_string(),
            snapshot: format!("{today}:{}", Sha256Digest::of_bytes(&osv_live_bytes)),
        });

        if live.query_ghsa {
            let evaluated_ghsa = evaluate_findings_with_exceptions(
                live_outcome.ghsa_findings,
                &exceptions_file.exceptions,
                today,
            )?;
            for finding in &evaluated_ghsa {
                if !finding.resolved_by_exception {
                    unresolved.insert(finding.format_unresolved());
                }
            }
            let ghsa_live_bytes = render_osv_report_bytes(&evaluated_ghsa)?;
            sources.push(AdvisorySource {
                name: "ghsa-live".to_string(),
                snapshot: format!("{today}:{}", Sha256Digest::of_bytes(&ghsa_live_bytes)),
            });
        }
    }

    sources.sort_by(|left, right| left.name.cmp(&right.name));
    let unresolved_advisories = unresolved.into_iter().collect::<Vec<_>>();

    if !unresolved_advisories.is_empty() && !allow_unresolved {
        bail!(
            "refusing to generate release disposition with {} unresolved advisories ({}); resolve them or pass --allow-unresolved for draft inspection",
            unresolved_advisories.len(),
            unresolved_advisories.join(", ")
        );
    }

    let disposition = AdvisoryDispositionV1 {
        schema_version: ADVISORY_DISPOSITION_V1.to_string(),
        plan_digest,
        sbom_digest,
        reviewed_at: reviewed_at.to_string(),
        authority_id: authority_id.to_string(),
        sources: sources.clone(),
        unresolved_advisories: unresolved_advisories.clone(),
    };

    // Serialize into exact AOS canonical JSON and self-verify before writing.
    let canonical_bytes = canonical::to_vec(&disposition)?;
    canonical::require_canonical(&canonical_bytes, "advisory disposition")?;
    let round_trip: AdvisoryDispositionV1 =
        canonical::from_slice(&canonical_bytes, "advisory disposition")?;
    validate_advisory_disposition(
        &round_trip,
        plan_digest,
        sbom_digest,
        if allow_unresolved {
            RegistryTier::Testing
        } else {
            tier
        },
    )?;

    atomic_write_file(output_path, &canonical_bytes)?;

    Ok(GenerateDispositionReport {
        output: output_path.display().to_string(),
        plan_digest: plan_digest.to_string(),
        sbom_digest: sbom_digest.to_string(),
        registry: plan.registry,
        tier: tier.to_string(),
        reviewed_at: reviewed_at.to_string(),
        authority_id: authority_id.to_string(),
        sources,
        draft_with_unresolved: !unresolved_advisories.is_empty(),
        unresolved_advisories,
    })
}

fn verify_disposition_files(
    plan_path: &Path,
    sbom_path: &Path,
    disposition_path: &Path,
) -> VerifyDispositionReport {
    let loaded = (|| -> Result<VerifyDispositionReport> {
        let (plan, plan_digest) = load_canonical_plan(plan_path)?;
        let (_sbom, sbom_digest) = load_canonical_sbom(sbom_path)?;
        let tier = registry_policy(&plan.registry)?.tier();

        let disposition_bytes = fs::read(disposition_path).with_context(|| {
            format!(
                "reading advisory disposition {}",
                disposition_path.display()
            )
        })?;
        canonical::require_canonical(&disposition_bytes, "advisory disposition")?;
        let disposition: AdvisoryDispositionV1 =
            canonical::from_slice(&disposition_bytes, "advisory disposition")?;

        match validate_advisory_disposition(&disposition, plan_digest, sbom_digest, tier) {
            Ok(()) => Ok(VerifyDispositionReport {
                valid: true,
                plan_digest: plan_digest.to_string(),
                sbom_digest: sbom_digest.to_string(),
                registry: plan.registry,
                tier: tier.to_string(),
                authority_id: Some(disposition.authority_id),
                reviewed_at: Some(disposition.reviewed_at),
                source_count: disposition.sources.len(),
                unresolved_count: disposition.unresolved_advisories.len(),
                error: None,
            }),
            Err(error) => Ok(VerifyDispositionReport {
                valid: false,
                plan_digest: plan_digest.to_string(),
                sbom_digest: sbom_digest.to_string(),
                registry: plan.registry,
                tier: tier.to_string(),
                authority_id: Some(disposition.authority_id),
                reviewed_at: Some(disposition.reviewed_at),
                source_count: disposition.sources.len(),
                unresolved_count: disposition.unresolved_advisories.len(),
                error: Some(format!("{error:#}")),
            }),
        }
    })();

    match loaded {
        Ok(report) => report,
        Err(error) => VerifyDispositionReport {
            valid: false,
            plan_digest: String::new(),
            sbom_digest: String::new(),
            registry: String::new(),
            tier: String::new(),
            authority_id: None,
            reviewed_at: None,
            source_count: 0,
            unresolved_count: 0,
            error: Some(format!("{error:#}")),
        },
    }
}

/// Validates an [`AdvisoryDispositionV1`] using the exact contract enforced by
/// `aos maintain release assemble`.
pub(crate) fn validate_advisory_disposition(
    advisory: &AdvisoryDispositionV1,
    plan_digest: Sha256Digest,
    sbom_digest: Sha256Digest,
    tier: RegistryTier,
) -> Result<()> {
    aos_release_format::artifact::require_identifier(
        &advisory.authority_id,
        "advisory disposition authority",
    )?;
    if advisory.schema_version != ADVISORY_DISPOSITION_V1
        || advisory.plan_digest != plan_digest
        || advisory.sbom_digest != sbom_digest
        || advisory.sources.is_empty()
        || advisory
            .sources
            .windows(2)
            .any(|pair| pair[0].name >= pair[1].name)
        || advisory.sources.iter().any(|source| {
            source.name.trim().is_empty()
                || source.snapshot.trim().is_empty()
                || source.name.chars().any(char::is_control)
                || source.snapshot.chars().any(char::is_control)
        })
    {
        bail!("advisory disposition is incomplete or bound to different inputs");
    }

    if advisory
        .unresolved_advisories
        .iter()
        .any(|entry| entry.trim().is_empty() || entry.chars().any(char::is_control))
    {
        bail!("advisory disposition lists a blank or malformed unresolved advisory");
    }
    if !advisory.unresolved_advisories.is_empty() && !tier.accepts_unresolved_advisories() {
        bail!(
            "advisory disposition leaves {} advisories unresolved, which the {tier} registry tier refuses",
            advisory.unresolved_advisories.len()
        );
    }
    let _ = require_utc(&advisory.reviewed_at, "advisory review time")?;
    Ok(())
}

fn load_canonical_plan(path: &Path) -> Result<(ReleasePlan, Sha256Digest)> {
    let bytes =
        fs::read(path).with_context(|| format!("reading release plan {}", path.display()))?;
    canonical::require_canonical(&bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&bytes, "release plan")?;
    plan.validate()?;
    Ok((plan, Sha256Digest::of_bytes(&bytes)))
}

fn load_canonical_sbom(path: &Path) -> Result<(SpdxDocument, Sha256Digest)> {
    let bytes =
        fs::read(path).with_context(|| format!("reading release SBOM {}", path.display()))?;
    canonical::require_canonical(&bytes, "release SBOM")?;
    let sbom: SpdxDocument = canonical::from_slice(&bytes, "release SBOM")?;
    sbom.validate()?;
    Ok((sbom, Sha256Digest::of_bytes(&bytes)))
}

fn require_utc(value: &str, label: &str) -> Result<SystemTime> {
    if !value.ends_with('Z') {
        bail!("{label} must be an RFC 3339 UTC timestamp");
    }
    humantime::parse_rfc3339(value).with_context(|| format!("parsing {label}"))
}

// ---------------------------------------------------------------------------
// External OSV report parser
// ---------------------------------------------------------------------------

pub(super) struct OsvFinding {
    pub(super) ecosystem: String,
    pub(super) component: String,
    pub(super) id: String,
    pub(super) aliases: Vec<String>,
}

impl OsvFinding {
    fn all_ids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.id.as_str()).chain(self.aliases.iter().map(String::as_str))
    }

    fn format_unresolved(&self) -> String {
        format!("{}:{}: {}", self.ecosystem, self.component, self.id)
    }
}

pub(super) fn parse_osv_report(bytes: &[u8]) -> Result<Vec<OsvFinding>> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).context("parsing external OSV report JSON")?;
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("OSV report must contain a JSON object"))?;

    let mut findings = Vec::new();
    if let Some(results) = object.get("results") {
        let results = results
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("OSV report `results` must be an array"))?;
        for result in results {
            let Some(packages) = result.get("packages").and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            for package_entry in packages {
                let pkg = package_entry
                    .get("package")
                    .and_then(serde_json::Value::as_object)
                    .ok_or_else(|| anyhow::anyhow!("OSV package entry lacks `package` object"))?;
                let name = pkg
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("OSV package lacks non-empty `name`"))?;
                let version = pkg
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("OSV package lacks non-empty `version`"))?;
                let ecosystem = pkg
                    .get("ecosystem")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("osv");
                let component = format!("{name}@{version}");

                let Some(vulns) = package_entry
                    .get("vulnerabilities")
                    .and_then(serde_json::Value::as_array)
                else {
                    continue;
                };
                for vuln in vulns {
                    let id = vuln
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            anyhow::anyhow!("OSV vulnerability entry lacks non-empty `id`")
                        })?;
                    let aliases = vuln
                        .get("aliases")
                        .and_then(serde_json::Value::as_array)
                        .map(|list| {
                            list.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(str::to_string)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    findings.push(OsvFinding {
                        ecosystem: ecosystem.to_string(),
                        component: component.clone(),
                        id: id.to_string(),
                        aliases,
                    });
                }
            }
        }
        return Ok(findings);
    }

    if let Some(vulns) = object.get("vulnerabilities") {
        let vulns = vulns
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("OSV report `vulnerabilities` must be an array"))?;
        for vuln in vulns {
            let id = vuln
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("OSV vulnerability lacks non-empty `id`"))?;
            let component = vuln
                .get("component")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("OSV vulnerability lacks non-empty `component`"))?;
            let ecosystem = vuln
                .get("ecosystem")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("osv");
            let aliases = vuln
                .get("aliases")
                .and_then(serde_json::Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            findings.push(OsvFinding {
                ecosystem: ecosystem.to_string(),
                component: component.to_string(),
                id: id.to_string(),
                aliases,
            });
        }
        return Ok(findings);
    }

    bail!("unrecognized OSV report structure: expected top-level `results` or `vulnerabilities`");
}

pub(super) fn atomic_write_file(destination: &Path, bytes: &[u8]) -> Result<()> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory {}", parent.display()))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temporary file in {}", parent.display()))?;
    temp.write_all(bytes)
        .with_context(|| format!("writing {}", destination.display()))?;
    temp.as_file()
        .sync_all()
        .with_context(|| format!("syncing {}", destination.display()))?;
    temp.persist(destination)
        .map_err(|error| error.error)
        .with_context(|| format!("persisting {}", destination.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Human renderers
// ---------------------------------------------------------------------------

fn render_status_human(report: &AdvisoryStatusReport, screen_reader: bool, printer: &Printer) {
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

fn render_check_human(report: &AdvisoryCheckReport, screen_reader: bool, printer: &Printer) {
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

fn render_refresh_human(report: &InventoryRefreshReport, _screen_reader: bool, printer: &Printer) {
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

fn render_refresh_snapshot_human(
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

fn render_generate_human(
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

fn render_verify_human(report: &VerifyDispositionReport, _screen_reader: bool, printer: &Printer) {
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
#[path = "../../../../../release/aos-release-format/src/test_support/qualification/mod.rs"]
#[allow(dead_code)]
mod qualification_fixture;

#[cfg(test)]
mod tests {
    use super::*;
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
