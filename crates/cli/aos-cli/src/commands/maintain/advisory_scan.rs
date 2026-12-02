//! Live OSV/GHSA and offline advisory scanning for `aos maintain advisory`.
//!
//! This module implements:
//!
//! - `aos maintain advisory scan`: parses packages from an SPDX JSON SBOM
//!   (or `security/advisories/native-inventory.json` when `--sbom` is omitted),
//!   evaluates them against either offline OSV reports + local advisory files
//!   or live OSV (`POST /v1/querybatch` + `GET /v1/vulns/<id>`) and optional
//!   GitHub Advisory Database (`GET /advisories`) endpoints, matches local
//!   bounded exceptions, renders a human table or `aos.maintain.advisory-scan/v1`
//!   JSON output, and optionally writes an OSV report consumable by
//!   `generate-disposition --osv-report`.
//! - Live OSV/GHSA query execution shared with `generate-disposition --live`.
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
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    PrimaryValue, escape_terminal,
};
use futures_util::StreamExt as _;
use reqwest::header::{ACCEPT, USER_AGENT};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::cli::{Cli, MaintainAdvisoryScanArgs, MaintainArgs};

use super::advisory::{
    AdvisoryExceptionFile, AdvisorySnapshotFile, CalendarDate, MAX_EXCEPTION_DAYS,
    NativeInventoryFile, OsvFinding, atomic_write_file, invalid_invocation, load_exceptions,
    load_native_inventory, load_snapshot, locate_repository_root, operation_failed,
    parse_osv_report, parse_today,
};
use super::{completion, write_json};

pub(super) const ADVISORY_SCAN_SCHEMA: &str = "aos.maintain.advisory-scan/v1";
pub(super) const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";
pub(super) const DEFAULT_GHSA_API_URL: &str = "https://api.github.com";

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
pub(super) struct ScanPackage {
    pub(super) name: String,
    pub(super) version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ecosystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cpe: Option<String>,
}

/// Live query configuration shared by `advisory scan --live` and `generate-disposition --live`.
#[derive(Clone, Debug)]
pub(super) struct LiveQueryConfig {
    pub(super) osv_base_url: String,
    pub(super) query_ghsa: bool,
    pub(super) ghsa_base_url: String,
    pub(super) token_env: String,
}

impl LiveQueryConfig {
    pub(super) fn new(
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
pub(super) enum FindingExceptionStatus {
    /// Covered by an active, non-expired exception within the 90-day policy.
    Active,
    /// Matched an exception that has expired or violates the 90-day ceiling.
    Expired,
    /// No matching exception in `security/advisories/exceptions.json`.
    None,
}

/// Structured finding emitted by `aos maintain advisory scan`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AdvisoryScanFinding {
    pub(super) id: String,
    pub(super) aliases: Vec<String>,
    pub(super) package: String,
    pub(super) version: String,
    pub(super) component: String,
    pub(super) ecosystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) fixed_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<String>,
    pub(super) source: String,
    pub(super) exception_status: FindingExceptionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) exception_owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) exception_expires_on: Option<String>,
    pub(super) resolved_by_exception: bool,
}

impl AdvisoryScanFinding {
    pub(super) fn format_unresolved(&self) -> String {
        format!("{}:{}: {}", self.ecosystem, self.component, self.id)
    }
}

/// Complete report emitted by `aos maintain advisory scan`.
#[derive(Clone, Debug, Serialize)]
pub(super) struct AdvisoryScanReport {
    pub(super) schema_version: &'static str,
    pub(super) command: &'static str,
    pub(super) today: String,
    pub(super) mode: String,
    pub(super) input_source: String,
    pub(super) packages_scanned: usize,
    pub(super) total_findings: usize,
    pub(super) unresolved_count: usize,
    pub(super) excepted_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) output_report: Option<String>,
    pub(super) findings: Vec<AdvisoryScanFinding>,
}

/// Raw vulnerability finding collected before exception evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RawVulnerability {
    pub(super) id: String,
    pub(super) aliases: Vec<String>,
    pub(super) package: String,
    pub(super) version: String,
    pub(super) ecosystem: String,
    pub(super) fixed_version: Option<String>,
    pub(super) severity: Option<String>,
    pub(super) summary: Option<String>,
    pub(super) source: String,
}

/// Dispatches `aos maintain advisory scan`.
pub(super) async fn run_scan(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryScanArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation("advisory-scan", "maintain.advisory-invalid-date", &error);
        }
    };

    let repo = locate_repository_root().ok();
    if sub.sbom.is_none() && repo.is_none() {
        return operation_failed(
            cli,
            args,
            "advisory-scan",
            "maintain.advisory-repo-not-found",
            "cannot locate repository root containing security/advisories/ and no --sbom was provided",
            Some("Pass --sbom <SPDX_JSON> or run from inside an AOS repository checkout"),
            printer,
        );
    }

    let live_config = sub.live.then(|| {
        LiveQueryConfig::new(
            sub.osv_url.as_deref(),
            sub.ghsa,
            sub.ghsa_url.as_deref(),
            &sub.token_env,
        )
    });

    let report = match evaluate_scan(
        repo.as_deref(),
        sub.sbom.as_deref(),
        sub.osv_report.as_deref(),
        live_config.as_ref(),
        sub.output.as_deref(),
        today,
    )
    .await
    {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-scan",
                "maintain.advisory-scan-failed",
                &format!("{error:#}"),
                Some("Verify SBOM/report inputs, network reachability, or API URLs and retry"),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("mode".to_string(), report.mode.clone());
    values.insert(
        "packagesScanned".to_string(),
        report.packages_scanned.to_string(),
    );
    values.insert(
        "totalFindings".to_string(),
        report.total_findings.to_string(),
    );
    values.insert(
        "unresolvedCount".to_string(),
        report.unresolved_count.to_string(),
    );
    values.insert(
        "exceptedCount".to_string(),
        report.excepted_count.to_string(),
    );
    if let Some(output) = &report.output_report {
        values.insert("outputReport".to_string(), output.clone());
    }

    if cli.json {
        write_json(&report)?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        render_scan_human(&report, args.screen_reader, printer);
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }

    let primary = report
        .output_report
        .clone()
        .map(|path| {
            vec![PrimaryValue {
                name: "osvReportPath".to_string(),
                value: path,
            }]
        })
        .unwrap_or_default();

    let (disposition, diagnostics) = if report.unresolved_count > 0 {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-unresolved-vulnerabilities".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: format!(
                    "advisory scan found {} unresolved vulnerabilities across {} scanned packages",
                    report.unresolved_count, report.packages_scanned
                ),
                detail: None,
                span: None,
                remediation: Some(
                    "Upgrade affected packages or record a bounded exception in security/advisories/exceptions.json after security review"
                        .to_string(),
                ),
            }],
        )
    } else {
        (CommandDisposition::Success, Vec::new())
    };

    completion(
        "advisory-scan",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        primary,
        Vec::new(),
    )
}

/// Core evaluator for `aos maintain advisory scan`.
pub(super) async fn evaluate_scan(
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
pub(super) struct LiveQueryOutcome {
    pub(super) osv_findings: Vec<RawVulnerability>,
    pub(super) ghsa_findings: Vec<RawVulnerability>,
}

/// Queries live OSV (and optionally GHSA) databases for the given packages.
pub(super) async fn query_live_advisories(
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
pub(super) fn extract_packages_from_sbom_file(path: &Path) -> Result<Vec<ScanPackage>> {
    let bytes = fs::read(path).with_context(|| format!("reading SPDX SBOM {}", path.display()))?;
    extract_packages_from_sbom_bytes(&bytes)
}

/// Extracts scannable packages from raw SPDX JSON bytes.
pub(super) fn extract_packages_from_sbom_bytes(bytes: &[u8]) -> Result<Vec<ScanPackage>> {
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
pub(super) fn extract_packages_from_native_inventory(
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

#[derive(Serialize)]
struct OsvQueryBatchRequest {
    queries: Vec<OsvQueryItem>,
}

#[derive(Serialize)]
struct OsvQueryItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    package: OsvQueryPackage,
}

#[derive(Serialize)]
struct OsvQueryPackage {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ecosystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
}

#[derive(Deserialize)]
struct OsvQueryBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResultSlot>,
}

#[derive(Deserialize)]
struct OsvBatchResultSlot {
    #[serde(default)]
    vulns: Vec<OsvBatchVulnStub>,
}

#[derive(Deserialize)]
struct OsvBatchVulnStub {
    id: String,
}

#[derive(Clone, Debug, Deserialize)]
struct OsvVulnDetail {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
    #[serde(default)]
    affected: Vec<OsvAffectedEntry>,
}

#[derive(Clone, Debug, Deserialize)]
struct OsvSeverityEntry {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    score: String,
}

#[derive(Clone, Debug, Deserialize)]
struct OsvAffectedEntry {
    #[serde(default)]
    package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Clone, Debug, Deserialize)]
struct OsvAffectedPackage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Clone, Debug, Deserialize)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvRangeEvent>,
}

#[derive(Clone, Debug, Deserialize)]
struct OsvRangeEvent {
    #[serde(default)]
    fixed: Option<String>,
}

async fn query_osv_live(
    client: &reqwest::Client,
    base_url: &Url,
    packages: &[ScanPackage],
) -> Result<Vec<RawVulnerability>> {
    if packages.is_empty() {
        return Ok(Vec::new());
    }

    let batch_url = base_url
        .join("v1/querybatch")
        .context("constructing OSV querybatch URL")?;

    // Map each package index -> returned vulnerability IDs.
    let mut matched: Vec<(&ScanPackage, String)> = Vec::new();
    let mut unique_ids = BTreeSet::new();

    for chunk in packages.chunks(OSV_BATCH_CHUNK_SIZE) {
        let queries = chunk
            .iter()
            .map(|pkg| {
                if let Some(purl) = &pkg.purl {
                    OsvQueryItem {
                        version: None,
                        package: OsvQueryPackage {
                            name: None,
                            ecosystem: None,
                            purl: Some(purl.clone()),
                        },
                    }
                } else {
                    OsvQueryItem {
                        version: Some(pkg.version.clone()),
                        package: OsvQueryPackage {
                            name: Some(pkg.name.clone()),
                            ecosystem: pkg.ecosystem.clone(),
                            purl: None,
                        },
                    }
                }
            })
            .collect::<Vec<_>>();

        let request_body = OsvQueryBatchRequest { queries };
        let response = client
            .post(batch_url.clone())
            .header(USER_AGENT, USER_AGENT_VALUE)
            .header(ACCEPT, "application/json")
            .json(&request_body)
            .send()
            .await
            .context("sending OSV querybatch request")?;
        let status = response.status();
        if !status.is_success() {
            bail!("OSV querybatch returned HTTP {status}");
        }
        let bytes =
            read_bounded_http_body(response, MAX_BATCH_RESPONSE_BYTES, "OSV querybatch").await?;
        let batch: OsvQueryBatchResponse =
            serde_json::from_slice(&bytes).context("parsing OSV querybatch response")?;

        if batch.results.len() != chunk.len() {
            bail!(
                "OSV querybatch returned {} results for {} queried packages",
                batch.results.len(),
                chunk.len()
            );
        }

        for (pkg, slot) in chunk.iter().zip(batch.results) {
            for vuln in slot.vulns {
                let id = vuln.id.trim().to_string();
                if !id.is_empty() {
                    unique_ids.insert(id.clone());
                    matched.push((pkg, id));
                }
            }
        }
    }

    // Fetch full vulnerability details once per unique advisory ID.
    let mut details = BTreeMap::<String, OsvVulnDetail>::new();
    for id in &unique_ids {
        let detail = fetch_osv_vuln_detail(client, base_url, id).await?;
        details.insert(id.clone(), detail);
    }

    let mut findings = Vec::with_capacity(matched.len());
    for (pkg, id) in matched {
        let Some(detail) = details.get(&id) else {
            continue;
        };
        let ecosystem = pkg
            .ecosystem
            .clone()
            .or_else(|| {
                detail
                    .affected
                    .iter()
                    .find_map(|a| a.package.as_ref().map(|p| p.ecosystem.clone()))
                    .filter(|e| !e.is_empty())
            })
            .unwrap_or_else(|| "osv".to_string());
        let fixed_version = extract_osv_fixed_version(detail, &pkg.name);
        let severity = extract_osv_severity(detail);
        let mut aliases = detail.aliases.clone();
        aliases.sort();
        aliases.dedup();
        findings.push(RawVulnerability {
            id: detail.id.clone(),
            aliases,
            package: pkg.name.clone(),
            version: pkg.version.clone(),
            ecosystem,
            fixed_version,
            severity,
            summary: detail.summary.clone(),
            source: "osv".to_string(),
        });
    }

    Ok(findings)
}

async fn fetch_osv_vuln_detail(
    client: &reqwest::Client,
    base_url: &Url,
    vuln_id: &str,
) -> Result<OsvVulnDetail> {
    if vuln_id.is_empty()
        || vuln_id.len() > 256
        || vuln_id.contains('/')
        || vuln_id.contains('\\')
        || vuln_id.contains("..")
        || vuln_id.bytes().any(|b| b.is_ascii_control())
    {
        bail!("refusing to fetch malformed OSV vulnerability ID {vuln_id:?}");
    }
    let mut url = base_url.clone();
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("OSV API base URL cannot accept path segments"))?;
        segments.pop_if_empty();
        segments.push("v1");
        segments.push("vulns");
        segments.push(vuln_id);
    }

    let response = client
        .get(url)
        .header(USER_AGENT, USER_AGENT_VALUE)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("fetching OSV vulnerability {vuln_id}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("OSV vulnerability lookup for {vuln_id} returned HTTP {status}");
    }
    let bytes = read_bounded_http_body(
        response,
        MAX_VULN_RESPONSE_BYTES,
        "OSV vulnerability detail",
    )
    .await?;
    let detail: OsvVulnDetail = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing OSV vulnerability detail for {vuln_id}"))?;
    Ok(detail)
}

fn extract_osv_fixed_version(detail: &OsvVulnDetail, package_name: &str) -> Option<String> {
    let mut preferred = None;
    let mut fallback = None;
    for affected in &detail.affected {
        let name_matches = affected
            .package
            .as_ref()
            .is_some_and(|pkg| pkg.name.eq_ignore_ascii_case(package_name));
        for range in &affected.ranges {
            for event in &range.events {
                if let Some(fixed) = &event.fixed
                    && !fixed.trim().is_empty()
                {
                    if name_matches && preferred.is_none() {
                        preferred = Some(fixed.clone());
                    } else if fallback.is_none() {
                        fallback = Some(fixed.clone());
                    }
                }
            }
        }
    }
    preferred.or(fallback)
}

fn extract_osv_severity(detail: &OsvVulnDetail) -> Option<String> {
    if let Some(db_sev) = detail
        .database_specific
        .as_ref()
        .and_then(|obj| obj.get("severity"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return Some(db_sev.to_ascii_uppercase());
    }
    detail.severity.first().map(|entry| {
        if entry.kind.is_empty() {
            entry.score.clone()
        } else {
            format!("{}:{}", entry.kind, entry.score)
        }
    })
}

// ---------------------------------------------------------------------------
// Live GitHub Advisory Database (GHSA) client
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct GhsaAdvisory {
    ghsa_id: String,
    #[serde(default)]
    cve_id: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    vulnerabilities: Vec<GhsaVulnerability>,
}

#[derive(Deserialize)]
struct GhsaVulnerability {
    #[serde(default)]
    package: Option<GhsaPackage>,
    #[serde(default)]
    first_patched_version: Option<String>,
}

#[derive(Deserialize)]
struct GhsaPackage {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    name: String,
}

async fn query_ghsa_live(
    client: &reqwest::Client,
    base_url: &Url,
    packages: &[ScanPackage],
    token: Option<&str>,
) -> Result<Vec<RawVulnerability>> {
    let mut findings = Vec::new();
    for pkg in packages {
        let mut url = base_url
            .join("advisories")
            .context("constructing GitHub Advisory API URL")?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("affects", &format!("{}@{}", pkg.name, pkg.version));
            if let Some(ghsa_eco) = pkg.ecosystem.as_deref().and_then(ghsa_ecosystem_name) {
                query.append_pair("ecosystem", ghsa_eco);
            }
            query.append_pair("per_page", "100");
        }

        let mut request = client
            .get(url)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(secret) = token {
            request = request.bearer_auth(secret);
        }

        let response = request
            .send()
            .await
            .with_context(|| format!("querying GitHub Advisory Database for {}", pkg.name))?;
        let status = response.status();
        if !status.is_success() {
            bail!(
                "GitHub Advisory Database query for {} returned HTTP {status}",
                pkg.name
            );
        }
        let bytes =
            read_bounded_http_body(response, MAX_GHSA_RESPONSE_BYTES, "GHSA advisories").await?;
        let advisories: Vec<GhsaAdvisory> =
            serde_json::from_slice(&bytes).context("parsing GitHub Advisory Database response")?;

        for advisory in advisories {
            if advisory.ghsa_id.trim().is_empty() {
                continue;
            }
            let matching_vuln = advisory.vulnerabilities.iter().find(|v| {
                v.package
                    .as_ref()
                    .is_some_and(|p| p.name.eq_ignore_ascii_case(&pkg.name))
            });
            let ecosystem = pkg
                .ecosystem
                .clone()
                .or_else(|| {
                    matching_vuln
                        .and_then(|v| v.package.as_ref())
                        .map(|p| p.ecosystem.clone())
                        .filter(|e| !e.is_empty())
                })
                .unwrap_or_else(|| "ghsa".to_string());
            let fixed_version = matching_vuln
                .and_then(|v| v.first_patched_version.clone())
                .filter(|v| !v.trim().is_empty());
            let mut aliases = Vec::new();
            if let Some(cve) = advisory.cve_id.filter(|s| !s.trim().is_empty()) {
                aliases.push(cve);
            }
            findings.push(RawVulnerability {
                id: advisory.ghsa_id,
                aliases,
                package: pkg.name.clone(),
                version: pkg.version.clone(),
                ecosystem,
                fixed_version,
                severity: advisory.severity.map(|s| s.to_ascii_uppercase()),
                summary: advisory.summary,
                source: "ghsa".to_string(),
            });
        }
    }
    Ok(findings)
}

fn ghsa_ecosystem_name(ecosystem: &str) -> Option<&'static str> {
    match ecosystem {
        "crates.io" | "cargo" => Some("rust"),
        "Go" | "go" => Some("go"),
        "PyPI" | "pip" => Some("pip"),
        "npm" => Some("npm"),
        "Maven" | "maven" => Some("maven"),
        "NuGet" | "nuget" => Some("nuget"),
        "RubyGems" | "rubygems" => Some("rubygems"),
        "Packagist" | "composer" => Some("composer"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Finding deduplication, exception matching & OSV report serialization
// ---------------------------------------------------------------------------

fn osv_finding_to_raw(finding: OsvFinding) -> RawVulnerability {
    let (package, version) = finding
        .component
        .rsplit_once('@')
        .map_or((finding.component.clone(), String::new()), |(n, v)| {
            (n.to_string(), v.to_string())
        });
    RawVulnerability {
        id: finding.id,
        aliases: finding.aliases,
        package,
        version,
        ecosystem: finding.ecosystem,
        fixed_version: None,
        severity: None,
        summary: None,
        source: "osv-report".to_string(),
    }
}

fn collect_snapshot_native_findings(
    snapshot: &AdvisorySnapshotFile,
    inventory: &NativeInventoryFile,
) -> Vec<RawVulnerability> {
    let coords = inventory
        .components
        .iter()
        .map(|c| format!("{}@{}", c.name, c.version))
        .collect::<BTreeSet<_>>();
    let mut output = Vec::new();
    for finding in &snapshot.native_findings {
        if !coords.contains(&finding.component) {
            continue;
        }
        let (package, version) = finding
            .component
            .rsplit_once('@')
            .map_or((finding.component.clone(), String::new()), |(n, v)| {
                (n.to_string(), v.to_string())
            });
        output.push(RawVulnerability {
            id: finding.id.clone(),
            aliases: Vec::new(),
            package,
            version,
            ecosystem: "native".to_string(),
            fixed_version: Some(finding.fixed_version.clone()),
            severity: None,
            summary: Some(finding.source.clone()),
            source: "native-snapshot".to_string(),
        });
    }
    output
}

pub(super) fn evaluate_findings_with_exceptions(
    raw: Vec<RawVulnerability>,
    exceptions: &[AdvisoryExceptionFile],
    today: CalendarDate,
) -> Result<Vec<AdvisoryScanFinding>> {
    // Index exceptions by (id, component) -> (entry, active_within_policy).
    let mut exception_map = BTreeMap::<(String, String), (&AdvisoryExceptionFile, bool)>::new();
    for entry in exceptions {
        let expiry = CalendarDate::parse_iso(&entry.expires_on)?;
        let remaining = expiry.days_since(today);
        let active = (0..=MAX_EXCEPTION_DAYS).contains(&remaining);
        exception_map.insert((entry.id.clone(), entry.component.clone()), (entry, active));
    }

    // Deduplicate findings by (component, canonical_id), merging aliases/metadata.
    let mut merged = BTreeMap::<(String, String), RawVulnerability>::new();
    for item in raw {
        let component = if item.version.is_empty() {
            item.package.clone()
        } else {
            format!("{}@{}", item.package, item.version)
        };
        let key = (component, item.id.clone());
        match merged.get_mut(&key) {
            Some(existing) => {
                for alias in item.aliases {
                    if !existing.aliases.contains(&alias) {
                        existing.aliases.push(alias);
                    }
                }
                existing.aliases.sort();
                if existing.fixed_version.is_none() {
                    existing.fixed_version = item.fixed_version;
                }
                if existing.severity.is_none() {
                    existing.severity = item.severity;
                }
                if existing.summary.is_none() {
                    existing.summary = item.summary;
                }
            }
            None => {
                merged.insert(key, item);
            }
        }
    }

    let mut findings = Vec::with_capacity(merged.len());
    for ((component, _), mut item) in merged {
        item.aliases.sort();
        item.aliases.dedup();

        let mut matched_exception: Option<(&AdvisoryExceptionFile, bool)> = None;
        for candidate_id in
            std::iter::once(item.id.as_str()).chain(item.aliases.iter().map(String::as_str))
        {
            if let Some(&(entry, active)) =
                exception_map.get(&(candidate_id.to_string(), component.clone()))
            {
                matched_exception = Some((entry, active));
                if active {
                    break;
                }
            }
        }

        let (exception_status, exception_owner, exception_expires_on, resolved_by_exception) =
            match matched_exception {
                Some((entry, true)) => (
                    FindingExceptionStatus::Active,
                    Some(entry.owner.clone()),
                    Some(entry.expires_on.clone()),
                    true,
                ),
                Some((entry, false)) => (
                    FindingExceptionStatus::Expired,
                    Some(entry.owner.clone()),
                    Some(entry.expires_on.clone()),
                    false,
                ),
                None => (FindingExceptionStatus::None, None, None, false),
            };

        findings.push(AdvisoryScanFinding {
            id: item.id,
            aliases: item.aliases,
            package: item.package,
            version: item.version,
            component,
            ecosystem: item.ecosystem,
            fixed_version: item.fixed_version,
            severity: item.severity,
            summary: item.summary,
            source: item.source,
            exception_status,
            exception_owner,
            exception_expires_on,
            resolved_by_exception,
        });
    }

    Ok(findings)
}

/// Renders scan findings into standard OSV report JSON consumable by
/// `aos maintain advisory generate-disposition --osv-report`.
pub(super) fn render_osv_report_bytes(findings: &[AdvisoryScanFinding]) -> Result<Vec<u8>> {
    let mut by_pkg = BTreeMap::<(String, String, String), Vec<&AdvisoryScanFinding>>::new();
    for finding in findings {
        by_pkg
            .entry((
                finding.ecosystem.clone(),
                finding.package.clone(),
                finding.version.clone(),
            ))
            .or_default()
            .push(finding);
    }

    let packages = by_pkg
        .into_iter()
        .map(|((ecosystem, name, version), vulns)| {
            let vulnerabilities = vulns
                .into_iter()
                .map(|v| {
                    let mut entry = serde_json::json!({
                        "id": v.id,
                        "aliases": v.aliases,
                    });
                    if let Some(obj) = entry.as_object_mut() {
                        if let Some(summary) = &v.summary {
                            obj.insert("summary".to_string(), serde_json::json!(summary));
                        }
                        if let Some(severity) = &v.severity {
                            obj.insert("severity".to_string(), serde_json::json!(severity));
                        }
                        if let Some(fixed) = &v.fixed_version {
                            obj.insert("fixed_version".to_string(), serde_json::json!(fixed));
                        }
                    }
                    entry
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "package": {
                    "name": name,
                    "version": version,
                    "ecosystem": ecosystem,
                },
                "vulnerabilities": vulnerabilities,
            })
        })
        .collect::<Vec<_>>();

    let document = serde_json::json!({
        "results": [
            {
                "packages": packages
            }
        ]
    });
    let mut rendered =
        serde_json::to_string_pretty(&document).context("serializing OSV report JSON")?;
    rendered.push('\n');
    Ok(rendered.into_bytes())
}

// ---------------------------------------------------------------------------
// HTTP client safety & helpers
// ---------------------------------------------------------------------------

fn validate_api_base_url(raw: &str, label: &str) -> Result<Url> {
    let mut normalized = raw.trim().to_string();
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    let url = Url::parse(&normalized).with_context(|| format!("parsing {label} API URL"))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        bail!("{label} API URL must use HTTPS (or loopback HTTP for local testing): {raw:?}");
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        bail!("{label} API URL must not include credentials or fragments");
    }
    Ok(url)
}

fn build_api_client(base_url: &Url) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let same_origin = attempt.previous().first().is_none_or(|initial| {
                initial.scheme() == attempt.url().scheme()
                    && initial.host_str() == attempt.url().host_str()
                    && initial.port_or_known_default() == attempt.url().port_or_known_default()
            });
            if attempt.previous().len() >= 3 || !same_origin {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }));
    if matches!(
        base_url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]")
    ) {
        builder = builder.no_proxy();
    }
    builder.build().context("constructing advisory HTTP client")
}

async fn read_bounded_http_body(
    response: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > u64::try_from(max_bytes).unwrap_or(u64::MAX))
    {
        bail!("{label} response exceeds {max_bytes} bytes");
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("reading {label} response body"))?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            bail!("{label} response exceeds {max_bytes} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn read_optional_token(env_name: &str) -> Result<Option<String>> {
    if env_name.trim().is_empty()
        || !env_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        bail!("invalid token environment variable name {env_name:?}");
    }
    Ok(std::env::var(env_name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty()))
}

// ---------------------------------------------------------------------------
// Human table renderer
// ---------------------------------------------------------------------------

fn render_scan_human(report: &AdvisoryScanReport, _screen_reader: bool, printer: &Printer) {
    printer.header("AOS Dependency Advisory Scan");
    printer.kv("Date (UTC)", &report.today);
    printer.kv("Mode", &report.mode);
    printer.kv("Input", &report.input_source);
    printer.kv("Packages scanned", &report.packages_scanned.to_string());
    printer.kv(
        "Findings",
        &format!(
            "{} total ({} unresolved, {} excepted)",
            report.total_findings, report.unresolved_count, report.excepted_count
        ),
    );
    if let Some(output) = &report.output_report {
        printer.kv("OSV report", output);
    }

    if report.findings.is_empty() {
        printer.success("No vulnerabilities found");
        return;
    }

    printer.plain("");
    printer.plain(&format!(
        "  {:<22} {:<20} {:<24} {:<12} {:<10} {}",
        "ADVISORY", "ALIASES", "PACKAGE", "FIXED", "SEVERITY", "EXCEPTION"
    ));
    for finding in &report.findings {
        let aliases = if finding.aliases.is_empty() {
            "-".to_string()
        } else {
            finding.aliases.join(",")
        };
        let fixed = finding.fixed_version.as_deref().unwrap_or("-");
        let severity = finding.severity.as_deref().unwrap_or("-");
        let exception = match finding.exception_status {
            FindingExceptionStatus::Active => format!(
                "active (exp {})",
                finding.exception_expires_on.as_deref().unwrap_or("?")
            ),
            FindingExceptionStatus::Expired => format!(
                "EXPIRED ({})",
                finding.exception_expires_on.as_deref().unwrap_or("?")
            ),
            FindingExceptionStatus::None => "UNRESOLVED".to_string(),
        };
        printer.plain(&format!(
            "  {:<22} {:<20} {:<24} {:<12} {:<10} {}",
            escape_terminal(&finding.id, 64),
            escape_terminal(&aliases, 64),
            escape_terminal(&finding.component, 64),
            escape_terminal(fixed, 32),
            escape_terminal(severity, 32),
            escape_terminal(&exception, 64),
        ));
    }

    if report.unresolved_count > 0 {
        printer.plain("");
        printer.error(&format!(
            "{} unresolved vulnerabilities require upgrade or bounded security exception",
            report.unresolved_count
        ));
    } else {
        printer.plain("");
        printer.success("All reported findings are covered by active bounded exceptions");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    struct MockHttpResponse {
        status: u16,
        body: String,
    }

    async fn spawn_mock_advisory_server<F>(
        handler: F,
    ) -> Result<(String, tokio::task::JoinHandle<()>)>
    where
        F: Fn(&str, &str, &str, &str) -> MockHttpResponse + Send + Sync + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0_u8; 4096];
                    let mut header_end = None;
                    let mut content_length = 0usize;

                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let headers = String::from_utf8_lossy(&buf[..pos]);
                            for line in headers.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_length = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(end) = header_end
                            && buf.len() >= end + content_length
                        {
                            break;
                        }
                    }

                    let Some(end) = header_end else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let body = String::from_utf8_lossy(&buf[end..]).to_string();
                    let mut lines = head.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    let auth = lines
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("authorization")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap_or_default();

                    let resp = handler(method, path, &auth, &body);
                    let reason = match resp.status {
                        200 => "OK",
                        404 => "Not Found",
                        _ => "Error",
                    };
                    let raw = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp.status,
                        reason,
                        resp.body.len(),
                        resp.body
                    );
                    let _ = stream.write_all(raw.as_bytes()).await;
                });
            }
        });

        Ok((base_url, handle))
    }

    #[tokio::test]
    async fn live_osv_batch_detail_and_exception_matching_work_end_to_end() -> Result<()> {
        let (osv_base, server) = spawn_mock_advisory_server(|method, path, _auth, body| {
            if method == "POST" && path == "/v1/querybatch" {
                let req: serde_json::Value =
                    serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({}));
                let queries = req
                    .get("queries")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let results = queries
                    .iter()
                    .map(|q| {
                        let purl = q.pointer("/package/purl").and_then(serde_json::Value::as_str);
                        let name = q.pointer("/package/name").and_then(serde_json::Value::as_str);
                        if purl == Some("pkg:cargo/rsa@0.9.10") || name == Some("rsa") {
                            serde_json::json!({
                                "vulns": [{"id": "RUSTSEC-2023-0071", "modified": "2026-01-01T00:00:00Z"}]
                            })
                        } else if name == Some("openssl") {
                            serde_json::json!({
                                "vulns": [{"id": "OSV-2026-9999", "modified": "2026-10-01T00:00:00Z"}]
                            })
                        } else {
                            serde_json::json!({})
                        }
                    })
                    .collect::<Vec<_>>();
                return MockHttpResponse {
                    status: 200,
                    body: serde_json::json!({ "results": results }).to_string(),
                };
            }
            if method == "GET" && path == "/v1/vulns/RUSTSEC-2023-0071" {
                return MockHttpResponse {
                    status: 200,
                    body: serde_json::json!({
                        "id": "RUSTSEC-2023-0071",
                        "aliases": ["CVE-2023-49092", "GHSA-c38w-74pg-36hr"],
                        "summary": "Marvin Attack: potential key recovery through timing sidechannels",
                        "database_specific": {"severity": "MODERATE"},
                        "affected": [{
                            "package": {"name": "rsa", "ecosystem": "crates.io"},
                            "ranges": [{"events": [{"introduced": "0"}]}]
                        }]
                    })
                    .to_string(),
                };
            }
            if method == "GET" && path == "/v1/vulns/OSV-2026-9999" {
                return MockHttpResponse {
                    status: 200,
                    body: serde_json::json!({
                        "id": "OSV-2026-9999",
                        "aliases": ["CVE-2026-4242"],
                        "summary": "Synthetic OpenSSL parser issue",
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{
                            "package": {"name": "openssl", "ecosystem": "OSS-Fuzz"},
                            "ranges": [{"events": [{"introduced": "4.0.0"}, {"fixed": "4.0.4"}]}]
                        }]
                    })
                    .to_string(),
                };
            }
            MockHttpResponse {
                status: 404,
                body: "{}".to_string(),
            }
        })
        .await?;

        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir_all(root.join("security/advisories"))?;
        fs::write(
            root.join("security/advisories/snapshot.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "aos.advisory-snapshot/v1",
                "generated_on": "2026-10-22",
                "maximum_age_days": 31,
                "rustsec_revision": "640bf5a9f06e66d8721e8772766531fe77c8630d",
                "native_findings": []
            }))?,
        )?;
        fs::write(
            root.join("security/advisories/exceptions.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "aos.advisory-exceptions/v1",
                "exceptions": [{
                    "id": "CVE-2023-49092",
                    "component": "rsa@0.9.10",
                    "owner": "Hub identity maintainers",
                    "reason": "Exception matched via CVE alias",
                    "remediation": "Replace RSA usage",
                    "expires_on": "2026-12-15"
                }]
            }))?,
        )?;
        fs::write(
            root.join("security/advisories/native-inventory.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "aos.native-advisory-inventory/v1",
                "components": [{
                    "name": "openssl",
                    "version": "4.0.3",
                    "kind": "nix-literal",
                    "path": "pkgs/security/openssl.nix",
                    "field": "version"
                }]
            }))?,
        )?;

        let sbom_path = root.join("sbom.spdx.json");
        fs::write(
            &sbom_path,
            serde_json::to_vec(&serde_json::json!({
                "spdxVersion": "SPDX-2.3",
                "packages": [
                    {
                        "SPDXID": "SPDXRef-rsa",
                        "name": "rsa",
                        "versionInfo": "0.9.10",
                        "externalRefs": [{
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": "pkg:cargo/rsa@0.9.10"
                        }]
                    },
                    {
                        "SPDXID": "SPDXRef-openssl",
                        "name": "openssl",
                        "versionInfo": "4.0.3",
                        "externalRefs": [{
                            "referenceCategory": "SECURITY",
                            "referenceType": "cpe23Type",
                            "referenceLocator": "cpe:2.3:a:openssl:openssl:4.0.3:*:*:*:*:*:*:*"
                        }]
                    }
                ]
            }))?,
        )?;

        let osv_out = root.join("scan-osv-report.json");
        let live = LiveQueryConfig::new(Some(&osv_base), false, None, "AOS_GITHUB_READ_TOKEN");
        let report = evaluate_scan(
            Some(root),
            Some(&sbom_path),
            None,
            Some(&live),
            Some(&osv_out),
            CalendarDate::parse_iso("2026-10-25")?,
        )
        .await?;

        assert_eq!(report.schema_version, ADVISORY_SCAN_SCHEMA);
        assert_eq!(report.packages_scanned, 2);
        assert_eq!(report.total_findings, 2);
        assert_eq!(report.excepted_count, 1);
        assert_eq!(report.unresolved_count, 1);

        // RSA finding matched exception through its CVE-2023-49092 alias.
        let rsa_finding = report
            .findings
            .iter()
            .find(|f| f.id == "RUSTSEC-2023-0071")
            .ok_or_else(|| anyhow::anyhow!("missing rsa finding"))?;
        assert!(rsa_finding.resolved_by_exception);
        assert_eq!(rsa_finding.exception_status, FindingExceptionStatus::Active);

        // OpenSSL finding has fixed_version, severity, aliases, and is unresolved.
        let ssl_finding = report
            .findings
            .iter()
            .find(|f| f.id == "OSV-2026-9999")
            .ok_or_else(|| anyhow::anyhow!("missing openssl finding"))?;
        assert!(!ssl_finding.resolved_by_exception);
        assert_eq!(ssl_finding.fixed_version.as_deref(), Some("4.0.4"));
        assert_eq!(ssl_finding.severity.as_deref(), Some("HIGH"));
        assert_eq!(ssl_finding.aliases, vec!["CVE-2026-4242".to_string()]);

        // Written OSV report is directly parseable by `parse_osv_report` (used by `generate-disposition`).
        let emitted = parse_osv_report(&fs::read(&osv_out)?)?;
        assert_eq!(emitted.len(), 2);

        // After exception expiry, RSA finding also becomes unresolved (fail-closed).
        let expired = evaluate_scan(
            Some(root),
            Some(&sbom_path),
            Some(&osv_out),
            None,
            None,
            CalendarDate::parse_iso("2026-12-20")?,
        )
        .await?;
        assert_eq!(expired.unresolved_count, 2);
        let expired_rsa = expired
            .findings
            .iter()
            .find(|f| f.id == "RUSTSEC-2023-0071")
            .ok_or_else(|| anyhow::anyhow!("missing expired rsa finding"))?;
        assert_eq!(
            expired_rsa.exception_status,
            FindingExceptionStatus::Expired
        );
        assert!(!expired_rsa.resolved_by_exception);

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn live_ghsa_query_merges_findings_and_extracts_patched_version() -> Result<()> {
        let (osv_base, osv_server) = spawn_mock_advisory_server(|method, path, _auth, _body| {
            if method == "POST" && path == "/v1/querybatch" {
                return MockHttpResponse {
                    status: 200,
                    body: serde_json::json!({ "results": [{}] }).to_string(),
                };
            }
            MockHttpResponse {
                status: 404,
                body: "{}".to_string(),
            }
        })
        .await?;

        let (ghsa_base, ghsa_server) = spawn_mock_advisory_server(|method, path, _auth, _body| {
            if method == "GET" && path.starts_with("/advisories") {
                return MockHttpResponse {
                    status: 200,
                    body: serde_json::json!([{
                        "ghsa_id": "GHSA-test-1234-5678",
                        "cve_id": "CVE-2026-7777",
                        "summary": "Synthetic GHSA issue",
                        "severity": "critical",
                        "vulnerabilities": [{
                            "package": {"ecosystem": "rust", "name": "example"},
                            "first_patched_version": "1.0.1"
                        }]
                    }])
                    .to_string(),
                };
            }
            MockHttpResponse {
                status: 404,
                body: "[]".to_string(),
            }
        })
        .await?;

        let packages = vec![ScanPackage {
            name: "example".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: Some("crates.io".to_string()),
            purl: Some("pkg:cargo/example@1.0.0".to_string()),
            cpe: None,
        }];
        let config = LiveQueryConfig::new(
            Some(&osv_base),
            true,
            Some(&ghsa_base),
            "AOS_NONEXISTENT_TEST_TOKEN",
        );
        let outcome = query_live_advisories(&packages, &config).await?;
        assert!(outcome.osv_findings.is_empty());
        assert_eq!(outcome.ghsa_findings.len(), 1);
        assert_eq!(outcome.ghsa_findings[0].id, "GHSA-test-1234-5678");
        assert_eq!(
            outcome.ghsa_findings[0].aliases,
            vec!["CVE-2026-7777".to_string()]
        );
        assert_eq!(
            outcome.ghsa_findings[0].fixed_version.as_deref(),
            Some("1.0.1")
        );
        assert_eq!(
            outcome.ghsa_findings[0].severity.as_deref(),
            Some("CRITICAL")
        );

        osv_server.abort();
        ghsa_server.abort();
        Ok(())
    }
}
