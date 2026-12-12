//! Deterministic policy-driven candidate version selection and ordering.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use anyhow::{Result, bail};
use semver::Version;

use crate::inventory::{Component, ComponentVersion, ReleasePolicy, UpdateUnit, VersionScheme};
use crate::workflow::DiscoveryDecision;

use super::{
    CandidateRejection, ComponentDiscovery, ObservationCandidate, UnitDiscovery,
    UpstreamObservationV1,
};

/// Selects one complete unit result from component-keyed primary evidence.
///
/// `now_unix` and `observation_max_age_seconds` are explicit so selection is
/// deterministic and independently testable.
///
/// # Errors
///
/// Returns an error when an observation is malformed or version policy cannot
/// interpret the unit's current version.
pub fn select_unit(
    unit: &UpdateUnit,
    observations: &BTreeMap<String, UpstreamObservationV1>,
    now_unix: u64,
    observation_max_age_seconds: u64,
) -> Result<UnitDiscovery> {
    select_unit_expedited(
        unit,
        observations,
        now_unix,
        observation_max_age_seconds,
        false,
    )
}

/// Selects one complete unit result, optionally bypassing `minimumAgeDays`.
///
/// Expedited selection is intended for urgent security or CVE updates and
/// skips only the `minimumAgeDays` stabilization delay; freshness, coverage
/// completeness, yanked exclusion, prerelease rules, version ordering, and
/// series bounds remain enforced.
///
/// # Errors
///
/// Returns an error when an observation is malformed or version policy cannot
/// interpret the unit's current version.
pub fn select_unit_expedited(
    unit: &UpdateUnit,
    observations: &BTreeMap<String, UpstreamObservationV1>,
    now_unix: u64,
    observation_max_age_seconds: u64,
    bypass_minimum_age: bool,
) -> Result<UnitDiscovery> {
    let mut components = Vec::with_capacity(unit.components.len());
    for (component_id, component) in &unit.components {
        let result = match observations.get(component_id.as_str()) {
            Some(observation) => select_component(
                component_id.as_str(),
                component,
                observation,
                now_unix,
                observation_max_age_seconds,
                bypass_minimum_age,
            )?,
            None => ComponentDiscovery {
                component: component_id.to_string(),
                decision: DiscoveryDecision::Unknown,
                selected: None,
                rejected: Vec::new(),
            },
        };
        components.push(result);
    }

    let decision = if components
        .iter()
        .any(|component| component.decision == DiscoveryDecision::Quarantined)
    {
        DiscoveryDecision::Quarantined
    } else if components
        .iter()
        .any(|component| component.decision == DiscoveryDecision::Unknown)
    {
        DiscoveryDecision::Unknown
    } else if components
        .iter()
        .any(|component| component.decision == DiscoveryDecision::UpdateAvailable)
    {
        DiscoveryDecision::UpdateAvailable
    } else {
        DiscoveryDecision::Current
    };

    Ok(UnitDiscovery {
        unit_id: unit.unit_id.to_string(),
        decision,
        components,
        advisories: Vec::new(),
    })
}

/// Reports whether a candidate version advances the package's maintained stream.
///
/// This applies the same ordering and major-series rules used during direct
/// provider selection. Callers remain responsible for provider authenticity,
/// release age, prerelease, and yank policy.
///
/// # Errors
///
/// Returns an error when either version cannot be parsed under the declared
/// version scheme.
pub fn version_is_newer_in_stream(
    policy: &ReleasePolicy,
    current: &str,
    candidate: &str,
) -> Result<bool> {
    let current = version_key(policy.version_scheme, current)?;
    let candidate = version_key(policy.version_scheme, candidate)?;

    if let Some(major) = policy.series_major
        && candidate.major() != Some(major)
    {
        return Ok(false);
    }

    if let Some(minor) = policy.series_minor
        && candidate.minor() != Some(minor)
    {
        return Ok(false);
    }

    Ok(candidate.cmp(&current) == Ordering::Greater)
}

fn select_component(
    component_id: &str,
    component: &Component,
    observation: &UpstreamObservationV1,
    now_unix: u64,
    observation_max_age_seconds: u64,
    bypass_minimum_age: bool,
) -> Result<ComponentDiscovery> {
    observation.validate()?;
    if now_unix < observation.retrieved_at_unix
        || now_unix.saturating_sub(observation.retrieved_at_unix) > observation_max_age_seconds
        || !observation
            .coverage
            .is_sufficient(&component.current.upstream_id)
    {
        return Ok(component_result(component_id, DiscoveryDecision::Unknown));
    }

    let current = version_key(
        component.release_policy.version_scheme,
        &component.current.comparison_version,
    )?;
    let minimum_age = if bypass_minimum_age {
        0
    } else {
        u64::from(component.release_policy.minimum_age_days) * 86_400
    };
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for candidate in &observation.candidates {
        let rejection = if candidate.yanked {
            Some("yanked")
        } else if candidate.prerelease && !component.release_policy.allow_prerelease {
            Some("prerelease-disallowed")
        } else {
            let observed_at = candidate
                .published_at_unix
                .unwrap_or(candidate.first_observed_at_unix);
            if now_unix < observed_at || now_unix.saturating_sub(observed_at) < minimum_age {
                Some("stabilizing")
            } else {
                None
            }
        };
        if let Some(reason) = rejection {
            rejected.push(reject(candidate, reason));
            continue;
        }

        let key = match version_key(
            component.release_policy.version_scheme,
            &candidate.raw_version,
        ) {
            Ok(key) => key,
            Err(_) => {
                rejected.push(reject(candidate, "unorderable-version"));
                continue;
            }
        };
        if key.is_prerelease() && !component.release_policy.allow_prerelease {
            rejected.push(reject(candidate, "prerelease-disallowed"));
            continue;
        }
        if let Some(major) = component.release_policy.series_major
            && key.major() != Some(major)
        {
            rejected.push(reject(candidate, "outside-maintained-stream"));
            continue;
        }
        if let Some(minor) = component.release_policy.series_minor
            && key.minor() != Some(minor)
        {
            rejected.push(reject(candidate, "outside-maintained-stream"));
            continue;
        }
        if key.cmp(&current) != Ordering::Greater {
            rejected.push(reject(candidate, "not-newer"));
            continue;
        }
        accepted.push((key, candidate));
    }

    accepted.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.raw_id.cmp(&right.1.raw_id))
    });
    if accepted
        .windows(2)
        .any(|pair| pair[0].0 == pair[1].0 && pair[0].1.raw_id != pair[1].1.raw_id)
    {
        return Ok(ComponentDiscovery {
            component: component_id.to_string(),
            decision: DiscoveryDecision::Quarantined,
            selected: None,
            rejected,
        });
    }
    let selected = accepted.last().map(|(_, candidate)| ComponentVersion {
        upstream_id: candidate.raw_id.clone(),
        comparison_version: candidate.raw_version.clone(),
    });
    Ok(ComponentDiscovery {
        component: component_id.to_string(),
        decision: if selected.is_some() {
            DiscoveryDecision::UpdateAvailable
        } else {
            DiscoveryDecision::Current
        },
        selected,
        rejected,
    })
}

fn component_result(component: &str, decision: DiscoveryDecision) -> ComponentDiscovery {
    ComponentDiscovery {
        component: component.to_string(),
        decision,
        selected: None,
        rejected: Vec::new(),
    }
}

fn reject(candidate: &ObservationCandidate, reason: &str) -> CandidateRejection {
    CandidateRejection {
        raw_id: candidate.raw_id.clone(),
        reason: reason.to_string(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum VersionKey {
    Semver(Version),
    Numeric(Vec<u64>),
    Provider(String),
}

impl VersionKey {
    fn major(&self) -> Option<u64> {
        match self {
            Self::Semver(version) => Some(version.major),
            Self::Numeric(parts) => parts.first().copied(),
            Self::Provider(_) => None,
        }
    }

    fn minor(&self) -> Option<u64> {
        match self {
            Self::Semver(version) => Some(version.minor),
            Self::Numeric(parts) => Some(parts.get(1).copied().unwrap_or(0)),
            Self::Provider(_) => None,
        }
    }

    fn is_prerelease(&self) -> bool {
        matches!(self, Self::Semver(version) if !version.pre.is_empty())
    }
}

impl Ord for VersionKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Semver(left), Self::Semver(right)) => left.cmp(right),
            (Self::Numeric(left), Self::Numeric(right)) => numeric_cmp(left, right),
            (Self::Provider(left), Self::Provider(right)) => left.cmp(right),
            _ => Ordering::Equal,
        }
    }
}

impl PartialOrd for VersionKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn version_key(scheme: VersionScheme, value: &str) -> Result<VersionKey> {
    match scheme {
        VersionScheme::Semver => Ok(VersionKey::Semver(
            Version::parse(value).map_err(|error| anyhow::anyhow!("invalid SemVer: {error}"))?,
        )),
        VersionScheme::Numeric => {
            let parts = value
                .split('.')
                .map(|part| {
                    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                        bail!("invalid numeric version")
                    }
                    part.parse::<u64>()
                        .map_err(|error| anyhow::anyhow!("invalid numeric version: {error}"))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(VersionKey::Numeric(parts))
        }
        VersionScheme::Provider => Ok(VersionKey::Provider(value.to_string())),
    }
}

fn numeric_cmp(left: &[u64], right: &[u64]) -> Ordering {
    let length = left.len().max(right.len());
    (0..length)
        .map(|index| {
            left.get(index)
                .copied()
                .unwrap_or(0)
                .cmp(&right.get(index).copied().unwrap_or(0))
        })
        .find(|ordering| *ordering != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}
