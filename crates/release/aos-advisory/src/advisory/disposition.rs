//! Canonical release advisory-disposition generation and offline verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_fs::RegularReadOptions;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::registry::{RegistryTier, registry_policy};
use aos_release_format::sbom::SpdxDocument;
use serde::Serialize;

use crate::scan::{
    LiveQueryConfig, evaluate_findings_with_exceptions, extract_packages_from_sbom_file,
    query_live_advisories, render_osv_report_bytes,
};

use super::inventory::{load_native_inventory, verify_component_integrity};
use super::snapshot::{
    AdvisoryExceptionFile, AdvisoryExceptionsFile, AdvisorySnapshotFile, atomic_write_file,
    load_exceptions, load_snapshot, parse_osv_report, read_osv_report,
};
use super::{ADVISORY_DISPOSITION_V1, CalendarDate, MAX_EXCEPTION_DAYS};

/// Upper bound on canonical `aos.release.advisory-disposition/v1` documents.
const MAX_DISPOSITION_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on canonical release plan documents.
const MAX_RELEASE_PLAN_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on canonical SPDX release SBOM documents.
const MAX_RELEASE_SBOM_BYTES: usize = 64 * 1024 * 1024;

pub use aos_release_format::advisory::{AdvisoryDispositionV1, AdvisorySource};

/// Summary emitted after generating a release advisory disposition artifact.
#[derive(Clone, Debug, Serialize)]
pub struct GenerateDispositionReport {
    pub output: String,
    pub plan_digest: String,
    pub sbom_digest: String,
    pub registry: String,
    pub tier: String,
    pub reviewed_at: String,
    pub authority_id: String,
    pub sources: Vec<AdvisorySource>,
    pub unresolved_advisories: Vec<String>,
    pub draft_with_unresolved: bool,
}

/// Result of offline verification of an advisory disposition against a plan and SBOM.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyDispositionReport {
    pub valid: bool,
    pub plan_digest: String,
    pub sbom_digest: String,
    pub registry: String,
    pub tier: String,
    pub authority_id: Option<String>,
    pub reviewed_at: Option<String>,
    pub source_count: usize,
    pub unresolved_count: usize,
    pub error: Option<String>,
}

/// Input parameters for generating a canonical `aos.release.advisory-disposition/v1` file.
#[derive(Clone, Copy, Debug)]
pub struct DispositionRequest<'a> {
    /// Repository root containing `security/advisories/` and package definitions.
    pub repo: &'a Path,
    /// Path to the canonical release plan JSON file.
    pub plan_path: &'a Path,
    /// Path to the canonical SPDX SBOM JSON file.
    pub sbom_path: &'a Path,
    /// Destination path for the canonical disposition output file.
    pub output_path: &'a Path,
    /// UTC calendar date used to enforce snapshot freshness and exception expiry.
    pub today: CalendarDate,
    /// RFC 3339 UTC timestamp recorded as the review time in the disposition.
    pub reviewed_at: &'a str,
    /// Identifier of the authority signing off on the advisory review.
    pub authority_id: &'a str,
    /// Optional offline OSV scanner JSON report to merge into findings.
    pub osv_report_path: Option<&'a Path>,
    /// Optional live OSV/GHSA query configuration.
    pub live_config: Option<&'a LiveQueryConfig>,
    /// Whether unresolved advisories are written as a draft instead of failing closed.
    pub allow_unresolved: bool,
}

/// Generates and writes a canonical `aos.release.advisory-disposition/v1` file.
///
/// # Errors
///
/// Returns an error if the authority identifier is invalid, inputs fail
/// canonical validation, live queries fail, unresolved advisories are disallowed,
/// or writing the disposition fails.
pub async fn generate_disposition(
    request: &DispositionRequest<'_>,
) -> Result<GenerateDispositionReport> {
    let DispositionRequest {
        repo,
        plan_path,
        sbom_path,
        output_path,
        today,
        reviewed_at,
        authority_id,
        osv_report_path,
        live_config,
        allow_unresolved,
    } = *request;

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
    let snapshot = load_fresh_snapshot(repo, today)?;
    let (exceptions_file, active_exceptions) = load_active_exceptions(repo, today)?;
    let (inventory_bytes, native_coords) = verify_native_inventory_coords(repo)?;

    let mut unresolved =
        collect_unresolved_native_findings(&snapshot, &native_coords, &active_exceptions);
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
        merge_offline_osv_report(osv_path, &active_exceptions, &mut unresolved, &mut sources)
            .await?;
    }

    if let Some(live) = live_config {
        merge_live_advisory_queries(
            sbom_path,
            live,
            &exceptions_file.exceptions,
            today,
            &mut unresolved,
            &mut sources,
        )
        .await?;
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

    let canonical_bytes = serialize_and_verify_disposition(
        &disposition,
        plan_digest,
        sbom_digest,
        tier,
        allow_unresolved,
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

fn load_fresh_snapshot(repo: &Path, today: CalendarDate) -> Result<AdvisorySnapshotFile> {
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
    Ok(snapshot)
}

fn load_active_exceptions(
    repo: &Path,
    today: CalendarDate,
) -> Result<(AdvisoryExceptionsFile, BTreeSet<(String, String)>)> {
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
    Ok((exceptions_file, active_exceptions))
}

fn verify_native_inventory_coords(repo: &Path) -> Result<(Vec<u8>, BTreeSet<String>)> {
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
    Ok((inventory_bytes, native_coords))
}

fn collect_unresolved_native_findings(
    snapshot: &AdvisorySnapshotFile,
    native_coords: &BTreeSet<String>,
    active_exceptions: &BTreeSet<(String, String)>,
) -> BTreeSet<String> {
    let mut unresolved = BTreeSet::new();
    for finding in &snapshot.native_findings {
        if !native_coords.contains(&finding.component) {
            continue;
        }
        if !active_exceptions.contains(&(finding.id.clone(), finding.component.clone())) {
            unresolved.insert(format!("native:{}: {}", finding.component, finding.id));
        }
    }
    unresolved
}

async fn merge_offline_osv_report(
    osv_path: &Path,
    active_exceptions: &BTreeSet<(String, String)>,
    unresolved: &mut BTreeSet<String>,
    sources: &mut Vec<AdvisorySource>,
) -> Result<()> {
    let osv_bytes = read_osv_report(osv_path).await?;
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
    Ok(())
}

async fn merge_live_advisory_queries(
    sbom_path: &Path,
    live: &LiveQueryConfig,
    exceptions: &[AdvisoryExceptionFile],
    today: CalendarDate,
    unresolved: &mut BTreeSet<String>,
    sources: &mut Vec<AdvisorySource>,
) -> Result<()> {
    let sbom_packages = extract_packages_from_sbom_file(sbom_path)?;
    let live_outcome = query_live_advisories(&sbom_packages, live).await?;

    let evaluated_osv =
        evaluate_findings_with_exceptions(live_outcome.osv_findings, exceptions, today)?;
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
        let evaluated_ghsa =
            evaluate_findings_with_exceptions(live_outcome.ghsa_findings, exceptions, today)?;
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

    Ok(())
}

fn serialize_and_verify_disposition(
    disposition: &AdvisoryDispositionV1,
    plan_digest: Sha256Digest,
    sbom_digest: Sha256Digest,
    tier: RegistryTier,
    allow_unresolved: bool,
) -> Result<Vec<u8>> {
    // Serialize into exact AOS canonical JSON and self-verify before writing.
    let canonical_bytes = canonical::to_vec(disposition)?;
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
    Ok(canonical_bytes)
}

/// Verifies an advisory disposition file against the release plan and SBOM on disk.
pub fn verify_disposition_files(
    plan_path: &Path,
    sbom_path: &Path,
    disposition_path: &Path,
) -> VerifyDispositionReport {
    let loaded = (|| -> Result<VerifyDispositionReport> {
        let (plan, plan_digest) = load_canonical_plan(plan_path)?;
        let (_sbom, sbom_digest) = load_canonical_sbom(sbom_path)?;
        let tier = registry_policy(&plan.registry)?.tier();

        let disposition_bytes = aos_fs::read_regular(
            disposition_path,
            RegularReadOptions::nofollow(MAX_DISPOSITION_BYTES),
        )
        .with_context(|| {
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
///
/// # Errors
///
/// Returns an error if the authority ID, schema version, bound plan/SBOM
/// digests, sources, or tier-specific unresolved-advisory rules fail validation.
pub fn validate_advisory_disposition(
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
    let bytes = aos_fs::read_regular(path, RegularReadOptions::nofollow(MAX_RELEASE_PLAN_BYTES))
        .with_context(|| format!("reading release plan {}", path.display()))?;
    canonical::require_canonical(&bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&bytes, "release plan")?;
    plan.validate()?;
    Ok((plan, Sha256Digest::of_bytes(&bytes)))
}

fn load_canonical_sbom(path: &Path) -> Result<(SpdxDocument, Sha256Digest)> {
    let bytes = aos_fs::read_regular(path, RegularReadOptions::nofollow(MAX_RELEASE_SBOM_BYTES))
        .with_context(|| format!("reading release SBOM {}", path.display()))?;
    canonical::require_canonical(&bytes, "release SBOM")?;
    let sbom: SpdxDocument = canonical::from_slice(&bytes, "release SBOM")?;
    sbom.validate()?;
    Ok((sbom, Sha256Digest::of_bytes(&bytes)))
}

fn require_utc(value: &str, label: &str) -> Result<SystemTime> {
    aos_release_format::validation::parse_utc_rfc3339(value, label)
}
