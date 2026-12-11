//! Upstream version update profile evaluation.
//!
//! Indexes upstream release observations by `(subject_ref, component_name)`,
//! checks freshness and completeness, and selects the highest eligible release
//! candidate honoring series constraints, prerelease policy, and release age.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    AssessmentProfile, ComponentDeclaration, ObservationStatus, SubjectDeclaration, Timestamp,
    UpstreamCandidate, UpstreamObservation,
};
use crate::ranges::{compare_versions, matches_series};

use super::output::{ProfileCoverage, UpdateFinding};
use super::{derive_coverage_state, is_stale};

pub(super) fn index_upstream_observations(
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

pub(super) fn evaluate_updates_profile(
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
