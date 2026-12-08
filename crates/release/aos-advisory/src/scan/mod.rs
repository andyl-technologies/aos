//! Live OSV/GHSA and offline advisory scanning over SPDX SBOMs and native
//! component inventories.
//!
//! # JSON output format (`aos.maintain.advisory-scan/v1`)
//!
//! ```text
//! {"schema_version":"aos.maintain.advisory-scan/v1","command":"scan","today":"2026-10-25","mode":"live","packages_scanned":2,"total_findings":1,"unresolved_count":0,"excepted_count":1,"findings":[...]}
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::escape_terminal;
use futures_util::StreamExt as _;
use reqwest::header::{ACCEPT, USER_AGENT};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::advisory::inventory::{NativeInventoryFile, load_native_inventory};
use crate::advisory::snapshot::{
    AdvisoryExceptionFile, AdvisorySnapshotFile, OsvFinding, atomic_write_file, load_exceptions,
    load_snapshot, parse_osv_report,
};
use crate::advisory::{CalendarDate, MAX_EXCEPTION_DAYS};

/// Schema identifier for JSON reports produced by `aos maintain advisory scan`.
pub const ADVISORY_SCAN_SCHEMA: &str = "aos.maintain.advisory-scan/v1";
/// Default OSV REST API base URL used for live scans.
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";
/// Default GitHub Security Advisory API base URL used for live scans.
pub const DEFAULT_GHSA_API_URL: &str = "https://api.github.com";

const OSV_BATCH_CHUNK_SIZE: usize = 1000;
const MAX_BATCH_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_VULN_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_GHSA_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT_VALUE: &str =
    "aos-maintain/0.1 (+https://github.com/andyl-technologies/aos/issues)";

/// One normalized package target extracted from an SPDX SBOM or native inventory.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ScanPackage {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpe: Option<String>,
}

/// Live query configuration shared by `advisory scan --live` and `generate-disposition --live`.
#[derive(Clone, Debug)]
pub struct LiveQueryConfig {
    pub osv_base_url: String,
    pub query_ghsa: bool,
    pub ghsa_base_url: String,
    pub token_env: String,
}

impl LiveQueryConfig {
    /// Creates a live query configuration, falling back to the default API endpoints.
    pub fn new(
        osv_url: Option<&str>,
        query_ghsa: bool,
        ghsa_url: Option<&str>,
        token_env: &str,
    ) -> Self {
        Self {
            osv_base_url: osv_url.unwrap_or(DEFAULT_OSV_API_URL).to_string(),
            query_ghsa,
            ghsa_base_url: ghsa_url.unwrap_or(DEFAULT_GHSA_API_URL).to_string(),
            token_env: token_env.to_string(),
        }
    }
}

/// Exception disposition status for one scanned vulnerability finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingExceptionStatus {
    /// Covered by an active, non-expired exception within the 90-day policy.
    Active,
    /// Matched an exception that has expired or violates the 90-day ceiling.
    Expired,
    /// No matching exception in `security/advisories/exceptions.json`.
    None,
}

/// Structured finding emitted by `aos maintain advisory scan`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AdvisoryScanFinding {
    pub id: String,
    pub aliases: Vec<String>,
    pub package: String,
    pub version: String,
    pub component: String,
    pub ecosystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub source: String,
    pub exception_status: FindingExceptionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_expires_on: Option<String>,
    pub resolved_by_exception: bool,
}

impl AdvisoryScanFinding {
    /// Formats an unresolved finding as `<ecosystem>:<component>: <id>`.
    pub fn format_unresolved(&self) -> String {
        format!("{}:{}: {}", self.ecosystem, self.component, self.id)
    }
}

/// Complete report emitted by `aos maintain advisory scan`.
#[derive(Clone, Debug, Serialize)]
pub struct AdvisoryScanReport {
    pub schema_version: &'static str,
    pub command: &'static str,
    pub today: String,
    pub mode: String,
    pub input_source: String,
    pub packages_scanned: usize,
    pub total_findings: usize,
    pub unresolved_count: usize,
    pub excepted_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_report: Option<String>,
    pub findings: Vec<AdvisoryScanFinding>,
}

/// Raw vulnerability finding collected before exception evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawVulnerability {
    pub id: String,
    pub aliases: Vec<String>,
    pub package: String,
    pub version: String,
    pub ecosystem: String,
    pub fixed_version: Option<String>,
    pub severity: Option<String>,
    pub summary: Option<String>,
    pub source: String,
}


/// Core evaluator for `aos maintain advisory scan`.
///
/// # Errors
///
/// Returns an error if input SBOM or inventory files cannot be loaded, live
/// advisory queries fail, exception dates are malformed, or writing the
/// optional OSV output report fails.
pub async fn evaluate_scan(
    repo: Option<&Path>,
    sbom_path: Option<&Path>,
    osv_report_path: Option<&Path>,
    live_config: Option<&LiveQueryConfig>,
    output_path: Option<&Path>,
    today: CalendarDate,
) -> Result<AdvisoryScanReport> {
    let (packages, input_source) = match sbom_path {
        Some(path) => (
            extract_packages_from_sbom_file(path)?,
            format!("sbom:{}", path.display()),
        ),
        None => {
            let repo_root = repo.ok_or_else(|| {
                anyhow::anyhow!("repository root is required when --sbom is omitted")
            })?;
            let (inventory, _) = load_native_inventory(repo_root)?;
            (
                extract_packages_from_native_inventory(&inventory),
                "native-inventory".to_string(),
            )
        }
    };

    let exceptions = match repo {
        Some(root) => load_exceptions(root)?.exceptions,
        None => Vec::new(),
    };
    let snapshot = match repo {
        Some(root) => Some(load_snapshot(root)?.0),
        None => None,
    };
    let native_inventory = match repo {
        Some(root) => Some(load_native_inventory(root)?.0),
        None => None,
    };

    let mut raw_findings = Vec::new();
    let mode = if let Some(live) = live_config {
        let live_results = query_live_advisories(&packages, live).await?;
        raw_findings.extend(live_results.osv_findings);
        raw_findings.extend(live_results.ghsa_findings);
        if live.query_ghsa {
            "live-osv+ghsa".to_string()
        } else {
            "live-osv".to_string()
        }
    } else {
        "offline".to_string()
    };

    // Always merge explicit --osv-report findings when supplied.
    if let Some(report_path) = osv_report_path {
        let bytes = fs::read(report_path)
            .with_context(|| format!("reading OSV report {}", report_path.display()))?;
        let parsed = parse_osv_report(&bytes)?;
        raw_findings.extend(parsed.into_iter().map(osv_finding_to_raw));
    }

    // In offline mode (or when scanning native inventory), include local
    // snapshot native_findings matching active native coordinates.
    if live_config.is_none()
        && let (Some(snap), Some(inv)) = (&snapshot, &native_inventory)
    {
        raw_findings.extend(collect_snapshot_native_findings(snap, inv));
    }

    let findings = evaluate_findings_with_exceptions(raw_findings, &exceptions, today)?;

    if let Some(dest) = output_path {
        let report_bytes = render_osv_report_bytes(&findings)?;
        atomic_write_file(dest, &report_bytes)?;
    }

    let unresolved_count = findings
        .iter()
        .filter(|finding| !finding.resolved_by_exception)
        .count();
    let excepted_count = findings.len().saturating_sub(unresolved_count);

    Ok(AdvisoryScanReport {
        schema_version: ADVISORY_SCAN_SCHEMA,
        command: "scan",
        today: today.to_string(),
        mode,
        input_source,
        packages_scanned: packages.len(),
        total_findings: findings.len(),
        unresolved_count,
        excepted_count,
        output_report: output_path.map(|path| path.display().to_string()),
        findings,
    })
}

/// Result of a live OSV + optional GHSA scan, separated by provider for
/// provenance recording in release dispositions.
#[derive(Clone, Debug, Default)]
pub struct LiveQueryOutcome {
    pub osv_findings: Vec<RawVulnerability>,
    pub ghsa_findings: Vec<RawVulnerability>,
}

/// Queries live OSV (and optionally GHSA) databases for the given packages.
///
/// # Errors
///
/// Returns an error if an API base URL is invalid, HTTP client construction
/// fails, or any upstream advisory query fails or returns malformed data.
pub async fn query_live_advisories(
    packages: &[ScanPackage],
    config: &LiveQueryConfig,
) -> Result<LiveQueryOutcome> {
    let osv_base = validate_api_base_url(&config.osv_base_url, "OSV")?;
    let osv_client = build_api_client(&osv_base)?;
    let osv_findings = query_osv_live(&osv_client, &osv_base, packages).await?;

    let ghsa_findings = if config.query_ghsa {
        let ghsa_base = validate_api_base_url(&config.ghsa_base_url, "GHSA")?;
        let ghsa_client = build_api_client(&ghsa_base)?;
        let token = read_optional_token(&config.token_env)?;
        query_ghsa_live(&ghsa_client, &ghsa_base, packages, token.as_deref()).await?
    } else {
        Vec::new()
    };

    Ok(LiveQueryOutcome {
        osv_findings,
        ghsa_findings,
    })
}

/// Extracts scannable packages from an SPDX JSON file (supports both canonical
/// AOS `SpdxDocument` and generic SPDX 2.3 JSON with PURL/CPE externalRefs).
///
/// # Errors
///
/// Returns an error if the file cannot be read or contains invalid SPDX JSON.
pub fn extract_packages_from_sbom_file(path: &Path) -> Result<Vec<ScanPackage>> {
    let bytes = fs::read(path).with_context(|| format!("reading SPDX SBOM {}", path.display()))?;
    extract_packages_from_sbom_bytes(&bytes)
}

/// Extracts scannable packages from raw SPDX JSON bytes.
///
/// # Errors
///
/// Returns an error if `bytes` is not valid JSON or lacks a `packages` array.
pub fn extract_packages_from_sbom_bytes(bytes: &[u8]) -> Result<Vec<ScanPackage>> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).context("parsing SPDX SBOM JSON")?;
    let packages = value
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("SPDX SBOM JSON lacks a `packages` array"))?;

    let mut deduped = BTreeSet::new();
    for entry in packages {
        let Some(name) = entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(version) = entry
            .get("versionInfo")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty() && *v != "source" && *v != "NOASSERTION" && *v != "NONE")
        else {
            continue;
        };

        let mut purl = None;
        let mut cpe = None;
        if let Some(refs) = entry
            .get("externalRefs")
            .and_then(serde_json::Value::as_array)
        {
            for ext in refs {
                let ref_type = ext
                    .get("referenceType")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let locator = ext
                    .get("referenceLocator")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(loc) = locator {
                    if ref_type == "purl" && purl.is_none() {
                        purl = Some(loc.to_string());
                    } else if matches!(ref_type, "cpe23Type" | "cpe22Type") && cpe.is_none() {
                        cpe = Some(loc.to_string());
                    }
                }
            }
        }

        let ecosystem = purl.as_deref().and_then(ecosystem_from_purl);
        deduped.insert(ScanPackage {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem,
            purl,
            cpe,
        });
    }

    Ok(deduped.into_iter().collect())
}

/// Extracts scannable packages from `security/advisories/native-inventory.json`.
pub fn extract_packages_from_native_inventory(
    inventory: &NativeInventoryFile,
) -> Vec<ScanPackage> {
    let mut deduped = BTreeSet::new();
    for component in &inventory.components {
        if component.kind == "cargo-package"
            && let (Some(pkg), Some(pkg_ver)) = (&component.package, &component.package_version)
        {
            deduped.insert(ScanPackage {
                name: pkg.clone(),
                version: pkg_ver.clone(),
                ecosystem: Some("crates.io".to_string()),
                purl: Some(format!("pkg:cargo/{pkg}@{pkg_ver}")),
                cpe: None,
            });
        }
        deduped.insert(ScanPackage {
            name: component.name.clone(),
            version: component.version.clone(),
            ecosystem: None,
            purl: None,
            cpe: None,
        });
    }
    deduped.into_iter().collect()
}

fn ecosystem_from_purl(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let kind = rest.split('/').next()?;
    let mapped = match kind {
        "cargo" => "crates.io",
        "golang" => "Go",
        "pypi" => "PyPI",
        "npm" => "npm",
        "maven" => "Maven",
        "nuget" => "NuGet",
        "gem" => "RubyGems",
        "composer" => "Packagist",
        _ => return None,
    };
    Some(mapped.to_string())
}

// ---------------------------------------------------------------------------
// Live OSV batch + vulnerability detail client
// ---------------------------------------------------------------------------


mod live;
mod report;
#[cfg(test)]
mod tests;

use live::{osv_finding_to_raw, query_ghsa_live, query_osv_live};
pub use report::{evaluate_findings_with_exceptions, render_osv_report_bytes, render_scan_human};
use report::*;
