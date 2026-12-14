//! Advisory snapshot, bounded exception loading, metadata refresh, and
//! external OSV report parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};

use super::inventory::{load_native_inventory, verify_component_integrity};
use super::{
    CalendarDate, EXCEPTIONS_REL_PATH, EXCEPTIONS_SCHEMA, MAX_EXCEPTION_DAYS, SNAPSHOT_REL_PATH,
    SNAPSHOT_SCHEMA,
};

/// Parsed representation of `security/advisories/snapshot.json`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorySnapshotFile {
    pub schema: String,
    pub generated_on: String,
    pub maximum_age_days: i64,
    pub rustsec_revision: String,
    pub native_findings: Vec<NativeFindingFile>,
}

/// One manually recorded native component advisory finding in `snapshot.json`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFindingFile {
    pub id: String,
    pub component: String,
    pub fixed_version: String,
    pub source: String,
}

/// Parsed representation of `security/advisories/exceptions.json`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryExceptionsFile {
    pub schema: String,
    pub exceptions: Vec<AdvisoryExceptionFile>,
}

/// One time-bounded advisory exception entry in `exceptions.json`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryExceptionFile {
    pub id: String,
    pub component: String,
    pub owner: String,
    pub reason: String,
    pub remediation: String,
    pub expires_on: String,
}

/// Summary report emitted after checking or refreshing `snapshot.json`.
#[derive(Clone, Debug, Serialize)]
pub struct SnapshotRefreshReport {
    pub check_only: bool,
    pub changed: bool,
    pub updated: bool,
    pub generated_on: String,
    pub rustsec_revision: String,
    pub maximum_age_days: i64,
    pub changes: Vec<SnapshotFieldChange>,
    pub warnings: Vec<String>,
    pub issues: Vec<String>,
}

/// One metadata field change recorded while refreshing `snapshot.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SnapshotFieldChange {
    pub field: String,
    pub previous: String,
    pub updated: String,
}

/// Upper bound on `security/advisories/snapshot.json` files loaded into memory.
const MAX_ADVISORY_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on `security/advisories/exceptions.json` files loaded into memory.
const MAX_ADVISORY_EXCEPTIONS_BYTES: usize = 4 * 1024 * 1024;

/// Loads and validates `security/advisories/snapshot.json` from `repo`.
///
/// # Errors
///
/// Returns an error if the snapshot cannot be read or parsed, has an
/// unsupported schema, has a non-positive max age, has an empty RustSec
/// revision, or has an invalid `generated_on` date.
pub fn load_snapshot(repo: &Path) -> Result<(AdvisorySnapshotFile, Vec<u8>)> {
    load_snapshot_from_path(&repo.join(SNAPSHOT_REL_PATH))
}

/// Loads and validates an advisory snapshot JSON file from an explicit `path`.
///
/// # Errors
///
/// Returns an error if the snapshot cannot be read or parsed, has an
/// unsupported schema, has a non-positive max age, has an empty RustSec
/// revision, or has an invalid `generated_on` date.
pub fn load_snapshot_from_path(path: &Path) -> Result<(AdvisorySnapshotFile, Vec<u8>)> {
    let bytes = aos_fs::read_regular(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_ADVISORY_SNAPSHOT_BYTES),
    )
    .with_context(|| format!("reading advisory snapshot {}", path.display()))?;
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

/// Loads and validates `security/advisories/exceptions.json` from `repo`.
///
/// # Errors
///
/// Returns an error if the file cannot be read or parsed or uses an
/// unsupported schema identifier.
pub fn load_exceptions(repo: &Path) -> Result<AdvisoryExceptionsFile> {
    load_exceptions_from_path(&repo.join(EXCEPTIONS_REL_PATH))
}

/// Loads and validates an advisory exceptions JSON file from an explicit `path`.
///
/// # Errors
///
/// Returns an error if the file cannot be read or parsed or uses an
/// unsupported schema identifier.
pub fn load_exceptions_from_path(path: &Path) -> Result<AdvisoryExceptionsFile> {
    let bytes = aos_fs::read_regular(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_ADVISORY_EXCEPTIONS_BYTES),
    )
    .with_context(|| format!("reading advisory exceptions {}", path.display()))?;
    let file: AdvisoryExceptionsFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing advisory exceptions {}", path.display()))?;
    if file.schema != EXCEPTIONS_SCHEMA {
        bail!("unsupported advisory exceptions schema: {}", file.schema);
    }
    Ok(file)
}

pub(crate) fn is_lower_hex_sha1(value: &str) -> bool {
    aos_core::digest::is_lower_hex_len(value, 40)
}

/// Refreshes metadata fields in `security/advisories/snapshot.json` and checks consistency.
///
/// # Errors
///
/// Returns an error if repository advisory files cannot be loaded, override
/// parameters are invalid, or atomic persistence fails.
pub fn refresh_snapshot(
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

/// Normalized vulnerability finding parsed from an external OSV JSON report.
pub struct OsvFinding {
    pub ecosystem: String,
    pub component: String,
    pub id: String,
    pub aliases: Vec<String>,
}

impl OsvFinding {
    pub(crate) fn all_ids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.id.as_str()).chain(self.aliases.iter().map(String::as_str))
    }

    pub(crate) fn format_unresolved(&self) -> String {
        format!("{}:{}: {}", self.ecosystem, self.component, self.id)
    }
}

/// Parses an external OSV report (`results` or flat `vulnerabilities` layout).
///
/// # Errors
///
/// Returns an error if `bytes` is not valid JSON or does not match either
/// supported OSV report structure.
pub fn parse_osv_report(bytes: &[u8]) -> Result<Vec<OsvFinding>> {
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

/// Upper bound for external OSV JSON report files loaded into memory.
pub(crate) const MAX_OSV_REPORT_BYTES: usize = 16 * 1024 * 1024;

/// Reads an external OSV report off the async runtime with a strict regular-file cap.
pub(crate) async fn read_osv_report(path: &Path) -> Result<Vec<u8>> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        aos_fs::read_regular(
            &owned,
            aos_fs::RegularReadOptions::nofollow(MAX_OSV_REPORT_BYTES),
        )
        .with_context(|| format!("reading OSV report {}", owned.display()))
    })
    .await
    .context("joining OSV report reader task")?
}

/// Atomically writes `bytes` to `destination` with `0o644` permissions, creating parent directories.
///
/// # Errors
///
/// Returns an error if creating parent directories or atomic file persistence fails.
pub fn atomic_write_file(destination: &Path, bytes: &[u8]) -> Result<()> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory {}", parent.display()))?;
    aos_fs::write_atomic(
        destination,
        bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("persisting {}", destination.display()))?;
    Ok(())
}
