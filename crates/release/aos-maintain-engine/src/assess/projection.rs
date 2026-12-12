//! Inventory projection, unit filtering, and CLI profile/policy parsing for assessments.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use aos_assessment::model::{
    AssessmentProfile, ComponentDeclaration, Severity, SubjectDeclaration, Timestamp,
};
use aos_assessment::policy::{FailOnCondition, FailOnPolicy};
use aos_package_maintenance::inventory::{DiscoveryProvider, MaintenanceInventoryV1, UpdateUnit};

/// Projects validated maintenance units into portable [`SubjectDeclaration`] values.
pub(crate) fn project_inventory(units: &[&UpdateUnit]) -> Vec<SubjectDeclaration> {
    units
        .iter()
        .map(|unit| {
            let components = unit
                .components
                .iter()
                .map(|(comp_id, comp)| ComponentDeclaration {
                    name: comp_id.as_str().to_owned(),
                    current_version: comp.current.comparison_version.clone(),
                    version_scheme: comp.release_policy.version_scheme,
                    series_major: comp.release_policy.series_major,
                    series_minor: comp.release_policy.series_minor,
                    allow_prerelease: comp.release_policy.allow_prerelease,
                    minimum_age_days: u64::from(comp.release_policy.minimum_age_days),
                    upstream_source: comp.primary.as_ref().map(provider_descriptor),
                    security: comp.security.clone(),
                })
                .collect();

            SubjectDeclaration {
                subject_ref: format!("unit:{}", unit.unit_id),
                package_name: unit.family.as_str().to_owned(),
                current_version: unit
                    .package
                    .as_ref()
                    .map(|p| p.current_version.clone())
                    .unwrap_or_else(|| "unknown".to_owned()),
                components,
            }
        })
        .collect()
}

fn provider_descriptor(provider: &DiscoveryProvider) -> String {
    match provider {
        DiscoveryProvider::GithubReleases { repository, .. } => {
            format!("github-releases:{repository}")
        }
        DiscoveryProvider::GithubTags { repository, .. } => format!("github-tags:{repository}"),
        DiscoveryProvider::GoReleases => "go-releases".to_owned(),
        DiscoveryProvider::Repology { project } => format!("repology:{project}"),
    }
}

pub(super) fn filter_units<'a>(
    inventory: &'a MaintenanceInventoryV1,
    requested: &[String],
) -> Vec<&'a UpdateUnit> {
    if requested.is_empty() {
        return inventory.units.iter().collect();
    }
    let set: BTreeSet<&str> = requested.iter().map(String::as_str).collect();
    inventory
        .units
        .iter()
        .filter(|unit| {
            set.contains(unit.unit_id.as_str())
                || set.contains(unit.family.as_str())
                || unit
                    .members
                    .iter()
                    .any(|member| set.contains(member.as_str()))
        })
        .collect()
}

pub(super) fn parse_profiles(raw: &str) -> Result<Vec<AssessmentProfile>> {
    let mut out = BTreeSet::new();
    for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        match token {
            "all" => {
                out.insert(AssessmentProfile::Updates);
                out.insert(AssessmentProfile::Vulnerabilities);
            }
            other => {
                let profile = AssessmentProfile::parse(other).ok_or_else(|| {
                    anyhow::anyhow!(
                        "unsupported assessment profile '{other}'; expected updates, vulnerabilities, or all"
                    )
                })?;
                out.insert(profile);
            }
        }
    }
    if out.is_empty() {
        bail!("at least one assessment profile is required");
    }
    Ok(out.into_iter().collect())
}

pub(super) fn parse_fail_on(raw: Option<&str>, min_severity: &str) -> Result<FailOnPolicy> {
    let severity = Severity::parse(min_severity).ok_or_else(|| {
        anyhow::anyhow!(
            "unsupported --min-severity '{min_severity}'; expected low, medium, high, or critical"
        )
    })?;
    let conditions = match raw {
        Some(list) => FailOnCondition::parse_list(list)?,
        None => BTreeSet::new(),
    };
    Ok(FailOnPolicy {
        conditions,
        min_severity: severity,
    })
}

pub(super) fn current_timestamp() -> Result<Timestamp> {
    Timestamp::from_unix_seconds(aos_core::time::unix_now_secs())
}
