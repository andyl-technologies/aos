//! Deterministic assessment evaluator over a frozen evidence snapshot.
//!
//! [`evaluate`] consumes an explicit [`AssessmentInput`] (subjects, upstream
//! observations, advisory records, KEV catalog IDs, dispositions, and explicit
//! `evaluated_at` timestamp) and produces a canonical [`PackageAssessmentV1`]
//! whose SHA-256 identity is identical across local CLI, Native Hub, and
//! Cloudflare Worker runtimes.

mod output;
mod updates;
mod vulnerabilities;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use aos_core::Sha256Digest;

use crate::PACKAGE_ASSESSMENT_V1;
use crate::model::{AssessmentProfile, CoverageState, Timestamp};

pub use output::{
    AppliedDisposition, AssessmentInput, AssessmentSummary, DEFAULT_FRESHNESS_TTL_SECONDS,
    PackageAssessmentV1, ProfileCoverage, SubjectAssessment, UpdateFinding, VulnerabilityFinding,
};

use output::CanonicalAssessmentBody;
use updates::{evaluate_updates_profile, index_upstream_observations};
use vulnerabilities::{evaluate_vulnerabilities_profile, index_advisory_observations};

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

pub(super) fn is_stale(observed_at: Timestamp, evaluated_at: Timestamp, ttl_seconds: u64) -> bool {
    if ttl_seconds == 0 {
        return false;
    }
    evaluated_at
        .unix_seconds()
        .saturating_sub(observed_at.unix_seconds())
        > ttl_seconds
}

pub(super) fn derive_coverage_state(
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
