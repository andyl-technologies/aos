//! Deterministic assessment evaluator over a frozen evidence snapshot.
//!
//! [`evaluate`] consumes an explicit [`AssessmentInput`] (subjects, upstream
//! observations, advisory records, KEV catalog IDs, dispositions, and explicit
//! `evaluated_at` timestamp) and produces a canonical [`PackageAssessmentV1`]
//! whose SHA-256 identity is identical across local CLI, Native Hub, and
//! Cloudflare Worker runtimes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::PACKAGE_ASSESSMENT_V1;
use crate::model::{
    AdvisoryObservation, AdvisoryPackage, AdvisoryRecord, AssessmentProfile, ComponentDeclaration,
    CoverageState, DispositionDecision, ObservationStatus, SecurityDisposition, SecurityIdentity,
    Severity, SubjectDeclaration, Timestamp, UpstreamCandidate, UpstreamObservation,
};
use crate::ranges::{RangeMatch, compare_versions, match_affected_range, matches_series};

/// Default freshness window for upstream and advisory observations (24 hours).
pub const DEFAULT_FRESHNESS_TTL_SECONDS: u64 = 86_400;

/// Frozen inputs supplied to [`evaluate`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AssessmentInput {
    /// Profiles requested for this evaluation (deduplicated and sorted on evaluate).
    pub profiles: Vec<AssessmentProfile>,
    /// Explicit evaluation timestamp supplied by the caller.
    pub evaluated_at: Timestamp,
    /// Freshness window in seconds beyond which observations are marked stale.
    pub freshness_ttl_seconds: u64,
    /// Package or update-unit subjects to assess.
    pub subjects: Vec<SubjectDeclaration>,
    /// Upstream release/tag observations keyed by `(subject_ref, component_name)`.
    #[serde(default)]
    pub upstream_observations: Vec<UpstreamObservation>,
    /// Advisory query status observations keyed by `(subject_ref, component_name, provider)`.
    #[serde(default)]
    pub advisory_observations: Vec<AdvisoryObservation>,
    /// Normalized advisory records collected from OSV, NVD, or GHSA.
    #[serde(default)]
    pub advisories: Vec<AdvisoryRecord>,
    /// Set of CVE identifiers present in the CISA KEV catalog.
    #[serde(default)]
    pub kev_cves: BTreeSet<String>,
    /// Reviewed security dispositions evaluated against active findings.
    #[serde(default)]
    pub dispositions: Vec<SecurityDisposition>,
}

/// Recommended update candidate produced for one component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateFinding {
    /// Component name within the subject.
    pub component_name: String,
    /// Currently packaged version.
    pub current_version: String,
    /// Highest eligible upstream version.
    pub candidate_version: String,
    /// Exact upstream tag or release identifier.
    pub candidate_upstream_id: String,
    /// Upstream provider that supplied the candidate.
    pub provider: String,
}

/// Active disposition applied to a vulnerability finding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AppliedDisposition {
    /// Stable disposition identifier.
    pub disposition_id: String,
    /// Reviewed decision.
    pub decision: DispositionDecision,
    /// Expiry timestamp of the disposition.
    pub expires_at: Timestamp,
}

/// Deduplicated vulnerability finding for one component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VulnerabilityFinding {
    /// Component name within the subject.
    pub component_name: String,
    /// Canonical primary identifier (prefers CVE ID when present among aliases).
    pub advisory_id: String,
    /// Sorted alias identifiers merged into this finding.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub aliases: BTreeSet<String>,
    /// Highest severity observed across merged provider records.
    pub severity: Severity,
    /// Highest CVSS score in tenths when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_tenths: Option<u16>,
    /// Whether any identifier in this finding's alias group appears in CISA KEV.
    pub known_exploited: bool,
    /// Sanitized single-line advisory summary.
    pub summary: String,
    /// First fixed version suggested by matching ranges, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    /// Active non-expired disposition, when one applies to this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<AppliedDisposition>,
    /// Reference links for remediation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

impl VulnerabilityFinding {
    /// Returns whether this finding remains unresolved (no active suppressing disposition).
    #[must_use]
    pub fn is_unresolved(&self) -> bool {
        self.disposition.is_none()
    }
}

/// Per-profile coverage accounting for one subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProfileCoverage {
    /// Assessed profile.
    pub profile: AssessmentProfile,
    /// Conservative overall coverage state.
    pub state: CoverageState,
    /// Total components declared on the subject.
    pub components_total: u32,
    /// Components evaluated with fresh, complete evidence.
    pub components_evaluated: u32,
    /// Sorted machine-readable gap reasons (empty when `state == Complete`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

/// Complete assessment outcome for one package subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubjectAssessment {
    /// Stable subject identifier.
    pub subject_ref: String,
    /// Package display name.
    pub package_name: String,
    /// Current packaged version.
    pub current_version: String,
    /// Per-profile coverage records.
    pub coverage: Vec<ProfileCoverage>,
    /// Eligible upstream updates (sorted by component name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<UpdateFinding>,
    /// Matched vulnerabilities (sorted by severity descending, then advisory ID).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<VulnerabilityFinding>,
}

impl SubjectAssessment {
    /// Returns the highest severity among unresolved vulnerabilities, if any.
    #[must_use]
    pub fn highest_unresolved_severity(&self) -> Option<Severity> {
        self.vulnerabilities
            .iter()
            .filter(|finding| finding.is_unresolved())
            .map(|finding| finding.severity)
            .max()
    }

    /// Returns the number of unresolved vulnerabilities.
    #[must_use]
    pub fn unresolved_vulnerability_count(&self) -> u32 {
        u32::try_from(
            self.vulnerabilities
                .iter()
                .filter(|finding| finding.is_unresolved())
                .count(),
        )
        .unwrap_or(u32::MAX)
    }
}

/// Aggregate summary counts across all assessed subjects.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AssessmentSummary {
    /// Total subjects evaluated.
    pub subjects_total: u32,
    /// Total subjects with at least one eligible update.
    pub subjects_with_updates: u32,
    /// Total subjects with at least one unresolved vulnerability.
    pub subjects_with_vulnerabilities: u32,
    /// Total unresolved vulnerabilities across all subjects.
    pub unresolved_vulnerabilities: u32,
    /// Total vulnerabilities matched by an active disposition.
    pub dispositioned_vulnerabilities: u32,
    /// Total subject-profile pairs whose coverage is not [`CoverageState::Complete`].
    pub coverage_gaps: u32,
}

/// Canonical deterministic assessment output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageAssessmentV1 {
    /// Fixed schema identifier ([`PACKAGE_ASSESSMENT_V1`]).
    pub schema: String,
    /// Sorted unique profiles evaluated.
    pub profiles: Vec<AssessmentProfile>,
    /// Explicit evaluation timestamp.
    pub evaluated_at: Timestamp,
    /// Aggregate summary counts.
    pub summary: AssessmentSummary,
    /// Subject assessments ordered strictly by `subject_ref`.
    pub subjects: Vec<SubjectAssessment>,
    /// Canonical SHA-256 content identity of this assessment payload.
    pub assessment_digest: Sha256Digest,
}

/// Evaluates `input` deterministically and computes its canonical [`Sha256Digest`].
///
/// # Errors
///
/// Returns an error if `profiles` is empty, if duplicate `subject_ref` entries
/// are present, or if canonical digest encoding fails.
pub fn evaluate(input: &AssessmentInput) -> Result<PackageAssessmentV1> {
    if input.profiles.is_empty() {
        bail!("assessment requires at least one profile");
    }

    let profiles: Vec<AssessmentProfile> = input
        .profiles
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut subjects_by_ref = BTreeMap::new();
    for subject in &input.subjects {
        if subjects_by_ref
            .insert(subject.subject_ref.as_str(), subject)
            .is_some()
        {
            bail!(
                "duplicate subject_ref in assessment input: {}",
                subject.subject_ref
            );
        }
    }

    let upstream_index = index_upstream_observations(&input.upstream_observations);
    let advisory_obs_index = index_advisory_observations(&input.advisory_observations);

    let mut subject_results = Vec::with_capacity(subjects_by_ref.len());
    let mut summary = AssessmentSummary {
        subjects_total: u32::try_from(subjects_by_ref.len()).unwrap_or(u32::MAX),
        ..AssessmentSummary::default()
    };

    for subject in subjects_by_ref.values() {
        let mut coverage = Vec::with_capacity(profiles.len());
        let mut updates = Vec::new();
        let mut vulnerabilities = Vec::new();

        for &profile in &profiles {
            match profile {
                AssessmentProfile::Updates => {
                    let (cov, found_updates) = evaluate_updates_profile(
                        subject,
                        &upstream_index,
                        input.evaluated_at,
                        input.freshness_ttl_seconds,
                    );
                    if cov.state.is_gap() {
                        summary.coverage_gaps = summary.coverage_gaps.saturating_add(1);
                    }
                    coverage.push(cov);
                    updates.extend(found_updates);
                }
                AssessmentProfile::Vulnerabilities => {
                    let (cov, found_vulns) = evaluate_vulnerabilities_profile(
                        subject,
                        &advisory_obs_index,
                        &input.advisories,
                        &input.kev_cves,
                        &input.dispositions,
                        input.evaluated_at,
                        input.freshness_ttl_seconds,
                    );
                    if cov.state.is_gap() {
                        summary.coverage_gaps = summary.coverage_gaps.saturating_add(1);
                    }
                    coverage.push(cov);
                    vulnerabilities.extend(found_vulns);
                }
            }
        }

        updates.sort_by(|a, b| a.component_name.cmp(&b.component_name));
        vulnerabilities.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.known_exploited.cmp(&a.known_exploited))
                .then_with(|| a.advisory_id.cmp(&b.advisory_id))
                .then_with(|| a.component_name.cmp(&b.component_name))
        });

        if !updates.is_empty() {
            summary.subjects_with_updates = summary.subjects_with_updates.saturating_add(1);
        }
        let unresolved = u32::try_from(
            vulnerabilities
                .iter()
                .filter(|finding| finding.is_unresolved())
                .count(),
        )
        .unwrap_or(u32::MAX);
        let dispositioned = u32::try_from(
            vulnerabilities
                .iter()
                .filter(|finding| !finding.is_unresolved())
                .count(),
        )
        .unwrap_or(u32::MAX);
        if unresolved > 0 {
            summary.subjects_with_vulnerabilities =
                summary.subjects_with_vulnerabilities.saturating_add(1);
        }
        summary.unresolved_vulnerabilities = summary
            .unresolved_vulnerabilities
            .saturating_add(unresolved);
        summary.dispositioned_vulnerabilities = summary
            .dispositioned_vulnerabilities
            .saturating_add(dispositioned);

        subject_results.push(SubjectAssessment {
            subject_ref: subject.subject_ref.clone(),
            package_name: subject.package_name.clone(),
            current_version: subject.current_version.clone(),
            coverage,
            updates,
            vulnerabilities,
        });
    }

    let digest_payload = CanonicalAssessmentBody {
        schema: PACKAGE_ASSESSMENT_V1,
        profiles: &profiles,
        evaluated_at: input.evaluated_at,
        summary: &summary,
        subjects: &subject_results,
    };
    let assessment_digest = Sha256Digest::of_canonical(PACKAGE_ASSESSMENT_V1, &digest_payload)?;

    Ok(PackageAssessmentV1 {
        schema: PACKAGE_ASSESSMENT_V1.to_owned(),
        profiles,
        evaluated_at: input.evaluated_at,
        summary,
        subjects: subject_results,
        assessment_digest,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalAssessmentBody<'a> {
    schema: &'a str,
    profiles: &'a [AssessmentProfile],
    evaluated_at: Timestamp,
    summary: &'a AssessmentSummary,
    subjects: &'a [SubjectAssessment],
}

fn index_upstream_observations(
    observations: &[UpstreamObservation],
) -> BTreeMap<(&str, &str), &UpstreamObservation> {
    let mut map = BTreeMap::new();
    for obs in observations {
        map.entry((obs.subject_ref.as_str(), obs.component_name.as_str()))
            .and_modify(|existing: &mut &UpstreamObservation| {
                if obs.observed_at > existing.observed_at {
                    *existing = obs;
                }
            })
            .or_insert(obs);
    }
    map
}

fn index_advisory_observations(
    observations: &[AdvisoryObservation],
) -> BTreeMap<(&str, &str), Vec<&AdvisoryObservation>> {
    let mut map: BTreeMap<(&str, &str), Vec<&AdvisoryObservation>> = BTreeMap::new();
    for obs in observations {
        map.entry((obs.subject_ref.as_str(), obs.component_name.as_str()))
            .or_default()
            .push(obs);
    }
    map
}

fn is_stale(observed_at: Timestamp, evaluated_at: Timestamp, ttl_seconds: u64) -> bool {
    if ttl_seconds == 0 {
        return false;
    }
    evaluated_at
        .unix_seconds()
        .saturating_sub(observed_at.unix_seconds())
        > ttl_seconds
}

fn evaluate_updates_profile(
    subject: &SubjectDeclaration,
    observations: &BTreeMap<(&str, &str), &UpstreamObservation>,
    evaluated_at: Timestamp,
    ttl_seconds: u64,
) -> (ProfileCoverage, Vec<UpdateFinding>) {
    let mut reasons = BTreeSet::new();
    let mut findings = Vec::new();
    let mut evaluated = 0_u32;
    let mut any_failed = false;
    let mut any_stale = false;

    for component in &subject.components {
        let Some(obs) = observations.get(&(subject.subject_ref.as_str(), component.name.as_str()))
        else {
            reasons.insert("missing-upstream-observation".to_owned());
            continue;
        };

        match obs.status {
            ObservationStatus::Failed => {
                any_failed = true;
                reasons.insert("provider-unavailable".to_owned());
                continue;
            }
            ObservationStatus::Truncated => {
                any_failed = true;
                reasons.insert("coverage-truncated".to_owned());
            }
            ObservationStatus::Complete => {}
        }

        if is_stale(obs.observed_at, evaluated_at, ttl_seconds) {
            any_stale = true;
            reasons.insert("observation-stale".to_owned());
        }

        let Some(best_opt) = select_best_update(component, &obs.candidates, evaluated_at) else {
            reasons.insert("version-unsupported".to_owned());
            continue;
        };

        if obs.status == ObservationStatus::Complete
            && !is_stale(obs.observed_at, evaluated_at, ttl_seconds)
        {
            evaluated = evaluated.saturating_add(1);
        }

        if let Some(best) = best_opt {
            findings.push(UpdateFinding {
                component_name: component.name.clone(),
                current_version: component.current_version.clone(),
                candidate_version: best.version.clone(),
                candidate_upstream_id: best.upstream_id.clone(),
                provider: obs.provider.clone(),
            });
        }
    }

    let total = u32::try_from(subject.components.len()).unwrap_or(u32::MAX);
    let state = derive_coverage_state(total, evaluated, any_failed, any_stale, !reasons.is_empty());

    (
        ProfileCoverage {
            profile: AssessmentProfile::Updates,
            state,
            components_total: total,
            components_evaluated: evaluated,
            reasons: reasons.into_iter().collect(),
        },
        findings,
    )
}

fn select_best_update<'a>(
    component: &ComponentDeclaration,
    candidates: &'a [UpstreamCandidate],
    evaluated_at: Timestamp,
) -> Option<Option<&'a UpstreamCandidate>> {
    // Verify current version is comparable under the declared scheme.
    compare_versions(
        component.version_scheme,
        &component.current_version,
        &component.current_version,
    )?;

    let min_age_secs = component.minimum_age_days.saturating_mul(86_400);
    let mut best: Option<&UpstreamCandidate> = None;

    for candidate in candidates {
        if candidate.prerelease && !component.allow_prerelease {
            continue;
        }
        if matches_series(
            component.version_scheme,
            &candidate.version,
            component.series_major,
            component.series_minor,
        ) != Some(true)
        {
            continue;
        }
        if let Some(published_at) = candidate.published_at
            && min_age_secs > 0
            && evaluated_at
                .unix_seconds()
                .saturating_sub(published_at.unix_seconds())
                < min_age_secs
        {
            continue;
        }
        if compare_versions(
            component.version_scheme,
            &candidate.version,
            &component.current_version,
        ) != Some(Ordering::Greater)
        {
            continue;
        }
        match best {
            None => best = Some(candidate),
            Some(current_best) => {
                if compare_versions(
                    component.version_scheme,
                    &candidate.version,
                    &current_best.version,
                ) == Some(Ordering::Greater)
                {
                    best = Some(candidate);
                }
            }
        }
    }

    Some(best)
}

fn evaluate_vulnerabilities_profile(
    subject: &SubjectDeclaration,
    observations: &BTreeMap<(&str, &str), Vec<&AdvisoryObservation>>,
    advisories: &[AdvisoryRecord],
    kev_cves: &BTreeSet<String>,
    dispositions: &[SecurityDisposition],
    evaluated_at: Timestamp,
    ttl_seconds: u64,
) -> (ProfileCoverage, Vec<VulnerabilityFinding>) {
    let mut reasons = BTreeSet::new();
    let mut evaluated = 0_u32;
    let mut any_failed = false;
    let mut any_stale = false;
    let mut findings = Vec::new();

    for component in &subject.components {
        let Some(security) = &component.security else {
            reasons.insert("missing-security-identity".to_owned());
            continue;
        };

        let actionable_identities: Vec<&SecurityIdentity> = security
            .identities
            .iter()
            .filter(|id| !matches!(id, SecurityIdentity::Unmapped { .. }))
            .collect();
        if actionable_identities.is_empty() {
            reasons.insert("unmapped-security-identity".to_owned());
            continue;
        }

        let Some(comp_obs) =
            observations.get(&(subject.subject_ref.as_str(), component.name.as_str()))
        else {
            reasons.insert("missing-advisory-observation".to_owned());
            continue;
        };

        let mut comp_failed = false;
        let mut comp_stale = false;
        for obs in comp_obs {
            match obs.status {
                ObservationStatus::Failed => {
                    comp_failed = true;
                    any_failed = true;
                    reasons.insert("provider-unavailable".to_owned());
                }
                ObservationStatus::Truncated => {
                    comp_failed = true;
                    any_failed = true;
                    reasons.insert("coverage-truncated".to_owned());
                }
                ObservationStatus::Complete => {}
            }
            if is_stale(obs.observed_at, evaluated_at, ttl_seconds) {
                comp_stale = true;
                any_stale = true;
                reasons.insert("observation-stale".to_owned());
            }
        }

        let mut matched_records: Vec<(&AdvisoryRecord, Option<String>)> = Vec::new();
        let mut unsupported_range = false;
        for record in advisories {
            if record.withdrawn {
                continue;
            }
            match match_record_to_component(
                record,
                &actionable_identities,
                &component.current_version,
            ) {
                ComponentMatch::Affected { fixed_version } => {
                    matched_records.push((record, fixed_version));
                }
                ComponentMatch::Unsupported => {
                    unsupported_range = true;
                    reasons.insert("advisory-range-unsupported".to_owned());
                }
                ComponentMatch::Unaffected => {}
            }
        }

        if !comp_failed && !comp_stale && !unsupported_range {
            evaluated = evaluated.saturating_add(1);
        }

        findings.extend(merge_component_findings(
            &subject.subject_ref,
            &component.name,
            &matched_records,
            kev_cves,
            dispositions,
            evaluated_at,
        ));
    }

    let total = u32::try_from(subject.components.len()).unwrap_or(u32::MAX);
    let state = derive_coverage_state(total, evaluated, any_failed, any_stale, !reasons.is_empty());

    (
        ProfileCoverage {
            profile: AssessmentProfile::Vulnerabilities,
            state,
            components_total: total,
            components_evaluated: evaluated,
            reasons: reasons.into_iter().collect(),
        },
        findings,
    )
}

enum ComponentMatch {
    Affected { fixed_version: Option<String> },
    Unaffected,
    Unsupported,
}

fn match_record_to_component(
    record: &AdvisoryRecord,
    identities: &[&SecurityIdentity],
    version: &str,
) -> ComponentMatch {
    let mut saw_unsupported = false;
    for affected in &record.affected {
        if !identities
            .iter()
            .any(|identity| identity_matches_package(identity, affected))
        {
            continue;
        }
        if affected.ranges.is_empty() {
            saw_unsupported = true;
            continue;
        }
        for range in &affected.ranges {
            match match_affected_range(version, range) {
                RangeMatch::Affected => {
                    return ComponentMatch::Affected {
                        fixed_version: range.fixed.clone(),
                    };
                }
                RangeMatch::Unsupported => saw_unsupported = true,
                RangeMatch::Unaffected => {}
            }
        }
    }
    if saw_unsupported {
        ComponentMatch::Unsupported
    } else {
        ComponentMatch::Unaffected
    }
}

fn identity_matches_package(identity: &SecurityIdentity, pkg: &AdvisoryPackage) -> bool {
    match identity {
        SecurityIdentity::Ecosystem { ecosystem, name } => {
            pkg.ecosystem
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(ecosystem))
                && pkg
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
        }
        SecurityIdentity::Purl { value } => pkg.purl.as_deref().is_some_and(|p| {
            let clean_id = value.split('@').next().unwrap_or(value);
            let clean_pkg = p.split('@').next().unwrap_or(p);
            clean_id.eq_ignore_ascii_case(clean_pkg)
        }),
        SecurityIdentity::Cpe { .. } => {
            let Some(prefix) = identity.cpe_prefix() else {
                return false;
            };
            pkg.cpe_prefix
                .as_deref()
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(&prefix))
        }
        SecurityIdentity::Git { .. } | SecurityIdentity::Unmapped { .. } => false,
    }
}

fn merge_component_findings(
    subject_ref: &str,
    component_name: &str,
    records: &[(&AdvisoryRecord, Option<String>)],
    kev_cves: &BTreeSet<String>,
    dispositions: &[SecurityDisposition],
    evaluated_at: Timestamp,
) -> Vec<VulnerabilityFinding> {
    // Group records sharing a canonical primary ID (preferring CVE IDs when present).
    let mut grouped: BTreeMap<String, Vec<(&AdvisoryRecord, &Option<String>)>> = BTreeMap::new();
    for (record, fixed_version) in records {
        let canonical_id = canonical_advisory_id(record);
        grouped
            .entry(canonical_id)
            .or_default()
            .push((*record, fixed_version));
    }

    let mut findings = Vec::with_capacity(grouped.len());
    for (primary_id, group) in grouped {
        let mut all_ids = BTreeSet::new();
        all_ids.insert(primary_id.clone());
        let mut severity = Severity::Unknown;
        let mut cvss_tenths: Option<u16> = None;
        let mut summary = String::new();
        let mut fixed_version: Option<String> = None;
        let mut refs = BTreeSet::new();

        for (record, fixed) in group {
            all_ids.insert(record.advisory_id.clone());
            all_ids.extend(record.aliases.iter().cloned());
            if record.severity > severity {
                severity = record.severity;
            }
            if let Some(tenths) = record.cvss_tenths {
                cvss_tenths = Some(cvss_tenths.map_or(tenths, |prev| prev.max(tenths)));
            }
            if summary.is_empty() && !record.summary.is_empty() {
                summary.clone_from(&record.summary);
            }
            if fixed_version.is_none()
                && let Some(ver) = fixed
            {
                fixed_version = Some(ver.clone());
            }
            refs.extend(record.references.iter().cloned());
        }

        let known_exploited = all_ids.iter().any(|id| kev_cves.contains(id));
        let disposition =
            find_active_disposition(dispositions, subject_ref, &all_ids, evaluated_at);

        let mut aliases = all_ids;
        aliases.remove(&primary_id);

        findings.push(VulnerabilityFinding {
            component_name: component_name.to_owned(),
            advisory_id: primary_id,
            aliases,
            severity,
            cvss_tenths,
            known_exploited,
            summary: if summary.is_empty() {
                "Advisory details unavailable".to_owned()
            } else {
                summary
            },
            fixed_version,
            disposition,
            references: refs.into_iter().collect(),
        });
    }
    findings
}

fn canonical_advisory_id(record: &AdvisoryRecord) -> String {
    if record.advisory_id.starts_with("CVE-") {
        return record.advisory_id.clone();
    }
    if let Some(cve) = record.aliases.iter().find(|id| id.starts_with("CVE-")) {
        return cve.clone();
    }
    record.advisory_id.clone()
}

fn find_active_disposition(
    dispositions: &[SecurityDisposition],
    subject_ref: &str,
    advisory_ids: &BTreeSet<String>,
    evaluated_at: Timestamp,
) -> Option<AppliedDisposition> {
    dispositions
        .iter()
        .filter(|d| {
            d.subject_ref == subject_ref
                && advisory_ids.contains(&d.advisory_id)
                && d.expires_at > evaluated_at
        })
        .min_by(|a, b| a.disposition_id.cmp(&b.disposition_id))
        .map(|d| AppliedDisposition {
            disposition_id: d.disposition_id.clone(),
            decision: d.decision,
            expires_at: d.expires_at,
        })
}

fn derive_coverage_state(
    total: u32,
    evaluated: u32,
    any_failed: bool,
    any_stale: bool,
    has_reasons: bool,
) -> CoverageState {
    if total == 0 {
        return CoverageState::Unassessed;
    }
    if any_failed {
        return CoverageState::Failed;
    }
    if any_stale {
        return CoverageState::Stale;
    }
    if evaluated == total && !has_reasons {
        return CoverageState::Complete;
    }
    if evaluated == 0 {
        return CoverageState::Unassessed;
    }
    CoverageState::Partial
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AdvisoryProvider, AffectedRange, ComponentSecurity, CpePart, VersionScheme,
    };

    fn sample_input() -> AssessmentInput {
        let now = Timestamp::from_unix_seconds(1_770_000_000).expect("valid ts");
        AssessmentInput {
            profiles: vec![
                AssessmentProfile::Updates,
                AssessmentProfile::Vulnerabilities,
            ],
            evaluated_at: now,
            freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
            subjects: vec![SubjectDeclaration {
                subject_ref: "unit:zlib-1".into(),
                package_name: "zlib".into(),
                current_version: "1.3.1".into(),
                components: vec![ComponentDeclaration {
                    name: "main".into(),
                    current_version: "1.3.1".into(),
                    version_scheme: VersionScheme::Semver,
                    series_major: Some(1),
                    series_minor: None,
                    allow_prerelease: false,
                    minimum_age_days: 0,
                    upstream_source: Some("github:madler/zlib".into()),
                    security: Some(ComponentSecurity {
                        identities: vec![SecurityIdentity::Cpe {
                            part: CpePart::Application,
                            vendor: "zlib".into(),
                            product: "zlib".into(),
                            edition: None,
                            target_software: None,
                            target_hardware: None,
                        }],
                        advisory_sources: vec![AdvisoryProvider::Nvd, AdvisoryProvider::Osv],
                        dependency_coverage: None,
                    }),
                }],
            }],
            upstream_observations: vec![UpstreamObservation {
                subject_ref: "unit:zlib-1".into(),
                component_name: "main".into(),
                provider: "github-releases".into(),
                observed_at: now,
                status: ObservationStatus::Complete,
                candidates: vec![
                    UpstreamCandidate {
                        upstream_id: "v1.3.2".into(),
                        version: "1.3.2".into(),
                        prerelease: false,
                        published_at: Some(now),
                    },
                    UpstreamCandidate {
                        upstream_id: "v2.0.0".into(),
                        version: "2.0.0".into(),
                        prerelease: false,
                        published_at: Some(now),
                    },
                ],
                diagnostic: None,
            }],
            advisory_observations: vec![AdvisoryObservation {
                subject_ref: "unit:zlib-1".into(),
                component_name: "main".into(),
                provider: AdvisoryProvider::Nvd,
                observed_at: now,
                status: ObservationStatus::Complete,
                diagnostic: None,
            }],
            advisories: vec![AdvisoryRecord {
                provider: AdvisoryProvider::Nvd,
                advisory_id: "CVE-2026-1000".into(),
                aliases: BTreeSet::from(["GHSA-aaaa-bbbb-cccc".into()]),
                severity: Severity::High,
                cvss_tenths: Some(81),
                summary: "Heap overflow in inflate".into(),
                withdrawn: false,
                modified_at: Some(now),
                affected: vec![AdvisoryPackage {
                    ecosystem: None,
                    name: None,
                    purl: None,
                    cpe_prefix: Some("cpe:2.3:a:zlib:zlib".into()),
                    ranges: vec![AffectedRange {
                        scheme: VersionScheme::Semver,
                        introduced: Some("1.0.0".into()),
                        fixed: Some("1.3.2".into()),
                        last_affected: None,
                        exact_versions: Vec::new(),
                    }],
                }],
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2026-1000".into()],
            }],
            kev_cves: BTreeSet::from(["CVE-2026-1000".into()]),
            dispositions: Vec::new(),
        }
    }

    #[test]
    fn equal_frozen_inputs_yield_identical_digest() {
        let input = sample_input();
        let first = evaluate(&input).expect("first eval");
        let second = evaluate(&input).expect("second eval");
        assert_eq!(first, second);
        assert_eq!(first.assessment_digest, second.assessment_digest);
        assert_eq!(first.summary.subjects_with_updates, 1);
        assert_eq!(first.summary.unresolved_vulnerabilities, 1);
        assert_eq!(first.summary.coverage_gaps, 0);
        assert_eq!(first.subjects[0].updates[0].candidate_version, "1.3.2");
        assert!(first.subjects[0].vulnerabilities[0].known_exploited);
    }

    #[test]
    fn active_disposition_marks_finding_without_erasing_it() {
        let mut input = sample_input();
        let expires_at = input
            .evaluated_at
            .checked_add_seconds(3_600)
            .expect("valid expiry");
        input.dispositions.push(SecurityDisposition {
            disposition_id: "disp-1".into(),
            subject_ref: "unit:zlib-1".into(),
            advisory_id: "CVE-2026-1000".into(),
            decision: DispositionDecision::Mitigated,
            justification: "Backported patch applied".into(),
            expires_at,
        });

        let result = evaluate(&input).expect("eval");
        assert_eq!(result.subjects[0].vulnerabilities.len(), 1);
        assert!(!result.subjects[0].vulnerabilities[0].is_unresolved());
        assert_eq!(result.summary.unresolved_vulnerabilities, 0);
        assert_eq!(result.summary.dispositioned_vulnerabilities, 1);
    }

    #[test]
    fn stale_or_missing_observations_never_become_complete() {
        let mut input = sample_input();
        input.upstream_observations[0].observed_at =
            Timestamp::from_unix_seconds(1_769_000_000).expect("older ts");
        input.advisory_observations.clear();

        let result = evaluate(&input).expect("eval");
        let updates_cov = result.subjects[0]
            .coverage
            .iter()
            .find(|c| c.profile == AssessmentProfile::Updates)
            .expect("updates coverage");
        let vulns_cov = result.subjects[0]
            .coverage
            .iter()
            .find(|c| c.profile == AssessmentProfile::Vulnerabilities)
            .expect("vulns coverage");
        assert_eq!(updates_cov.state, CoverageState::Stale);
        assert_eq!(vulns_cov.state, CoverageState::Unassessed);
        assert_eq!(result.summary.coverage_gaps, 2);
    }
}
