//! Foreground upstream adapters and repository-bound discovery snapshots.
//!
//! Coordinates per-unit provider queries across [`github`], [`go`], and
//! [`repology`], caches bounded observations against the active inventory
//! envelope digest, and emits progress updates over the JSONL stream.

mod github;
mod go;
mod repology;

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::DISCOVERY_SNAPSHOT_V1;
use aos_package_maintenance::discovery::{
    DiscoverySnapshotV1, ObservationCandidate, UpstreamObservationV1, select_unit,
};
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::inventory::DiscoveryProvider;
use aos_package_maintenance::workflow::TaskStatus;
use serde_json::Value;

use self::github::{github_releases, github_tags, read_optional_token};
use self::go::go_releases;
use self::repology::{paced_repology, repology_advisory_summary, repology_current_versions};
use super::state::StateStore;

pub(super) const ADAPTER_VERSION: &str = "aos-maintain-providers/v1";
const OBSERVATION_MAX_AGE_SECONDS: u64 = 24 * 60 * 60;
const MAX_REPOLOGY_FALLBACK_REQUESTS: usize = 1_000;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);
pub(super) const USER_AGENT_VALUE: &str =
    "aos-maintain/0.1 (+https://github.com/andyl-technologies/aos/issues)";

/// Returns a completed snapshot plus non-fatal advisory diagnostics.
pub(super) struct ScanOutcome {
    pub(super) snapshot: DiscoverySnapshotV1,
    pub(super) warnings: Vec<String>,
    pub(super) advisory_newer: u64,
    pub(super) advisory_vulnerable: u64,
    pub(super) advisory_license_change: u64,
    pub(super) repology_fallbacks: u64,
}

/// Evaluates every declared direct provider and records bounded observations.
pub(super) async fn scan(
    envelope: &InventoryEnvelopeV1,
    store: &StateStore,
    offline: bool,
    token_env: &str,
    repology_fallback: bool,
    repology_limit: usize,
    stream: &super::JsonlStream,
) -> Result<ScanOutcome> {
    if repology_limit > MAX_REPOLOGY_FALLBACK_REQUESTS {
        bail!("Repology fallback request limit exceeds {MAX_REPOLOGY_FALLBACK_REQUESTS}");
    }
    let evaluated_at = super::state::now_unix()?;
    let envelope_digest = Sha256Digest::of_canonical(
        aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
        envelope,
    )?;
    let cached = store.read_discovery()?;
    let cached_matches = cached
        .as_ref()
        .is_some_and(|snapshot| snapshot.inventory_envelope_digest == envelope_digest);
    let mut observations = if cached_matches {
        cached
            .as_ref()
            .map(|snapshot| snapshot.observations.clone())
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let mut warnings = Vec::new();
    let github_token = if offline {
        None
    } else {
        read_optional_token(token_env)?
    };
    let mut repology_by_project = observations
        .values()
        .filter(|observation| observation.provider == "repology")
        .map(|observation| (observation.project.clone(), observation.clone()))
        .collect::<BTreeMap<_, _>>();
    let repology_current_versions = repology_current_versions(envelope);
    let mut repology_requests = 0_usize;
    let mut repology_fallbacks = 0_u64;
    let mut last_repology_request = None;
    let mut fallback_limit_reported = false;
    let client =
        crate::http::same_origin_client(UPSTREAM_CONNECT_TIMEOUT, UPSTREAM_REQUEST_TIMEOUT)?;

    let mut units = Vec::with_capacity(envelope.inventory.units.len());
    let total_units = u64::try_from(envelope.inventory.units.len()).unwrap_or(u64::MAX);
    stream.emit(
        "discovery",
        None,
        TaskStatus::Running,
        &format!(
            "Scanning {} maintenance units",
            envelope.inventory.units.len()
        ),
        Some(0),
        Some(total_units),
    )?;

    for (unit_index, unit) in envelope.inventory.units.iter().enumerate() {
        let mut primary = BTreeMap::new();
        for (component_id, component) in &unit.components {
            let key = observation_key(unit.unit_id.as_str(), component_id.as_str(), "primary");
            let fresh_primary = observations
                .get(&key)
                .filter(|observation| observation_is_fresh(observation, evaluated_at))
                .cloned();
            let observation = if offline {
                observations.get(&key).cloned()
            } else if fresh_primary.is_some() {
                fresh_primary
            } else {
                match &component.primary {
                    Some(DiscoveryProvider::GoReleases) => match go_releases(
                        &client,
                        store,
                        &component.current.upstream_id,
                        evaluated_at,
                    )
                    .await
                    {
                        Ok(observation) => {
                            observations.insert(key.clone(), observation.clone());
                            Some(observation)
                        }
                        Err(error) => {
                            warnings.push(format!(
                                "{} {} primary discovery failed: {error:#}",
                                unit.unit_id, component_id
                            ));
                            None
                        }
                    },
                    Some(DiscoveryProvider::GithubReleases {
                        repository,
                        tag_prefix,
                    }) => match github_releases(
                        &client,
                        store,
                        repository,
                        tag_prefix,
                        &component.current.upstream_id,
                        evaluated_at,
                        github_token.as_deref(),
                    )
                    .await
                    {
                        Ok(observation) => {
                            observations.insert(key.clone(), observation.clone());
                            Some(observation)
                        }
                        Err(error) => {
                            warnings.push(format!(
                                "{} {} primary discovery failed: {error:#}",
                                unit.unit_id, component_id
                            ));
                            None
                        }
                    },
                    Some(DiscoveryProvider::GithubTags {
                        repository,
                        tag_prefix,
                    }) => match github_tags(
                        &client,
                        store,
                        repository,
                        tag_prefix,
                        &component.current.upstream_id,
                        evaluated_at,
                        github_token.as_deref(),
                    )
                    .await
                    {
                        Ok(observation) => {
                            observations.insert(key.clone(), observation.clone());
                            Some(observation)
                        }
                        Err(error) => {
                            warnings.push(format!(
                                "{} {} primary discovery failed: {error:#}",
                                unit.unit_id, component_id
                            ));
                            None
                        }
                    },
                    Some(DiscoveryProvider::Repology { .. }) => {
                        warnings.push(format!(
                            "{} {} declares advisory-only Repology as primary",
                            unit.unit_id, component_id
                        ));
                        None
                    }
                    None => None,
                }
            };
            if let Some(observation) = observation {
                primary.insert(component_id.to_string(), observation);
            }

            if !offline {
                for (index, advisor) in component.advisors.iter().enumerate() {
                    if let DiscoveryProvider::Repology { project } = advisor {
                        let advisor_key = observation_key(
                            unit.unit_id.as_str(),
                            component_id.as_str(),
                            &format!("advisor-{index}"),
                        );
                        let observed = if let Some(observation) = repology_by_project
                            .get(project)
                            .filter(|observation| observation_is_fresh(observation, evaluated_at))
                        {
                            Ok(observation.clone())
                        } else {
                            let relevant_versions =
                                repology_current_versions.get(project).ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "Repology project lacks current-version context"
                                    )
                                })?;
                            let result = paced_repology(
                                &client,
                                store,
                                project,
                                relevant_versions,
                                &mut last_repology_request,
                            )
                            .await;
                            if let Ok(observation) = &result {
                                repology_by_project.insert(project.clone(), observation.clone());
                            }
                            result
                        };
                        match observed {
                            Ok(observation) => {
                                observations.insert(advisor_key, observation);
                            }
                            Err(error) => warnings.push(format!(
                                "{} {} Repology advisory failed: {error:#}",
                                unit.unit_id, component_id
                            )),
                        }
                    }
                }
            }

            let has_repology_advisor = component
                .advisors
                .iter()
                .any(|advisor| matches!(advisor, DiscoveryProvider::Repology { .. }));
            if !offline && repology_fallback && !has_repology_advisor {
                let project = unit.family.as_str();
                let fallback_key = observation_key(
                    unit.unit_id.as_str(),
                    component_id.as_str(),
                    "fallback-repology",
                );
                let cached_fallback = observations
                    .get(&fallback_key)
                    .filter(|observation| observation_is_fresh(observation, evaluated_at))
                    .cloned()
                    .or_else(|| {
                        repology_by_project
                            .get(project)
                            .filter(|observation| observation_is_fresh(observation, evaluated_at))
                            .cloned()
                    });
                let observed = if let Some(observation) = cached_fallback {
                    Some(observation)
                } else if repology_requests < repology_limit {
                    repology_requests += 1;
                    let relevant_versions =
                        repology_current_versions.get(project).ok_or_else(|| {
                            anyhow::anyhow!("Repology project lacks current-version context")
                        })?;
                    match paced_repology(
                        &client,
                        store,
                        project,
                        relevant_versions,
                        &mut last_repology_request,
                    )
                    .await
                    {
                        Ok(observation) => {
                            repology_by_project.insert(project.to_string(), observation.clone());
                            Some(observation)
                        }
                        Err(error) => {
                            warnings.push(format!(
                                "{} {} Repology fallback failed: {error:#}",
                                unit.unit_id, component_id
                            ));
                            None
                        }
                    }
                } else {
                    if !fallback_limit_reported {
                        warnings.push(format!(
                            "Repology fallback stopped after {repology_limit} uncached requests"
                        ));
                        fallback_limit_reported = true;
                    }
                    None
                };
                if let Some(observation) = observed {
                    repology_fallbacks += 1;
                    observations.insert(fallback_key, observation);
                }
            }
        }
        units.push(select_unit(
            unit,
            &primary,
            evaluated_at,
            OBSERVATION_MAX_AGE_SECONDS,
        )?);
        if (unit_index + 1) % 25 == 0 || unit_index + 1 == envelope.inventory.units.len() {
            stream.emit(
                "discovery",
                None,
                TaskStatus::Running,
                &format!(
                    "Scanned {}/{} maintenance units",
                    unit_index + 1,
                    envelope.inventory.units.len()
                ),
                Some(u64::try_from(unit_index + 1).unwrap_or(total_units)),
                Some(total_units),
            )?;
        }
    }

    stream.emit(
        "discovery",
        None,
        TaskStatus::Completed,
        &format!("Completed discovery for {} units", units.len()),
        Some(total_units),
        Some(total_units),
    )?;
    units.sort_by(|left, right| left.unit_id.cmp(&right.unit_id));

    let mut snapshot = DiscoverySnapshotV1 {
        schema: DISCOVERY_SNAPSHOT_V1.to_string(),
        inventory_envelope_digest: envelope_digest,
        observations,
        units,
        evaluated_at_unix: evaluated_at,
    };
    snapshot.validate()?;
    let advisory = repology_advisory_summary(envelope, &snapshot.observations, &mut snapshot.units);
    snapshot.validate()?;
    Ok(ScanOutcome {
        snapshot,
        warnings,
        advisory_newer: advisory.newer,
        advisory_vulnerable: advisory.vulnerable,
        advisory_license_change: advisory.license_change,
        repology_fallbacks,
    })
}

fn observation_is_fresh(observation: &UpstreamObservationV1, now_unix: u64) -> bool {
    now_unix >= observation.retrieved_at_unix
        && now_unix.saturating_sub(observation.retrieved_at_unix) <= OBSERVATION_MAX_AGE_SECONDS
}

pub(super) fn record_provider_first_observed(
    store: &StateStore,
    provider: &str,
    repository: &str,
    candidates: &mut [ObservationCandidate],
    retrieved_at: u64,
) -> Result<()> {
    let first_keys = candidates
        .iter()
        .map(|candidate| {
            format!(
                "{provider}:{}:{repository}:{}:{}",
                repository.len(),
                candidate.raw_id.len(),
                candidate.raw_id
            )
        })
        .collect::<Vec<_>>();
    let first_observed = store.record_first_observed_batch(&first_keys, retrieved_at)?;
    for (candidate, first_key) in candidates.iter_mut().zip(first_keys) {
        candidate.first_observed_at_unix = first_observed
            .get(&first_key)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("GitHub candidate observation was not recorded"))?;
    }
    Ok(())
}

pub(super) async fn bounded_body(response: reqwest::Response) -> Result<Vec<u8>> {
    crate::http::read_bounded_body(response, MAX_RESPONSE_BYTES, "provider response").await
}

pub(super) fn append_response(output: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    if output.len().saturating_add(bytes.len()) > MAX_RESPONSE_BYTES {
        bail!("provider response exceeds byte limit");
    }
    output.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn append_page(output: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let length = u64::try_from(bytes.len()).context("provider page length does not fit u64")?;
    append_response(output, &length.to_be_bytes())?;
    append_response(output, bytes)
}

pub(super) fn required_string(value: &Value, field: &str, label: &str) -> Result<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("{label} lacks string field {field}"))
}

fn observation_key(unit: &str, component: &str, role: &str) -> String {
    format!("{unit}/{component}/{role}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::github::{
        github_release_timestamp, github_release_url, normalized_github_tag,
        parse_github_api_base_url, validate_github_repository,
    };
    use super::repology::{repology_version_is_relevant, unanimous_licenses};
    use super::*;

    #[test]
    fn github_repository_and_release_urls_are_structural() -> Result<()> {
        validate_github_repository("madler/zlib")?;
        assert!(validate_github_repository("madler/zlib/extra").is_err());
        assert!(validate_github_repository("madler/../zlib").is_err());
        assert_eq!(
            github_release_url("madler/zlib", "release/1.0")?,
            "https://github.com/madler/zlib/releases/tag/release%2F1.0"
        );
        Ok(())
    }

    #[test]
    fn response_accumulation_is_bounded() {
        let mut output = vec![0_u8; MAX_RESPONSE_BYTES];
        assert!(append_response(&mut output, &[1]).is_err());
    }

    #[test]
    fn github_tag_prefix_is_an_exact_candidate_boundary() {
        assert_eq!(normalized_github_tag("v2.3.4", "v"), Some("2.3.4"));
        assert_eq!(normalized_github_tag("release-2.3.4", "v"), None);
        assert_eq!(normalized_github_tag("v", "v"), None);
        assert_eq!(normalized_github_tag("2.3.4", ""), Some("2.3.4"));
    }

    #[test]
    fn github_release_publication_time_is_optional_and_bounded() -> Result<()> {
        let published = serde_json::json!({"published_at": "2026-08-29T12:34:56Z"});
        assert_eq!(github_release_timestamp(&published)?, Some(1_788_006_896));
        assert_eq!(github_release_timestamp(&serde_json::json!({}))?, None);
        assert!(
            github_release_timestamp(&serde_json::json!({
                "published_at": "not-a-timestamp"
            }))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn license_advisories_require_unanimous_nonempty_reports() {
        let mut first = advisory_candidate("repo-a", &["MIT"]);
        let second = advisory_candidate("repo-b", &["MIT"]);
        assert_eq!(
            unanimous_licenses(&[&first, &second]),
            Some(BTreeSet::from(["MIT".to_string()]))
        );

        first.licenses = vec!["Apache-2.0".to_string()];
        assert_eq!(unanimous_licenses(&[&first, &second]), None);

        first.licenses.clear();
        assert_eq!(unanimous_licenses(&[&first, &second]), None);
        assert_eq!(unanimous_licenses(&[&first]), None);
    }

    #[test]
    fn repology_observations_retain_only_current_and_newest_versions() {
        let current = BTreeSet::from(["7.7.1".to_string(), "8.6.0".to_string()]);

        assert!(repology_version_is_relevant(
            "7.7.1",
            Some("outdated"),
            &current
        ));
        assert!(repology_version_is_relevant(
            "9.2.0",
            Some("newest"),
            &current
        ));
        assert!(!repology_version_is_relevant(
            "6.5.0",
            Some("legacy"),
            &current
        ));
    }

    #[test]
    fn github_api_base_is_https_and_preserves_enterprise_paths() -> Result<()> {
        assert_eq!(
            parse_github_api_base_url("https://github.example/api/v3")?
                .join("repos/owner/project/tags")?
                .as_str(),
            "https://github.example/api/v3/repos/owner/project/tags"
        );
        assert!(parse_github_api_base_url("http://github.example/api/v3").is_err());
        assert!(parse_github_api_base_url("https://token@github.example/api/v3").is_err());
        assert!(parse_github_api_base_url("https://github.example/api/v3?token=x").is_err());
        Ok(())
    }

    fn advisory_candidate(repository: &str, licenses: &[&str]) -> ObservationCandidate {
        ObservationCandidate {
            raw_id: repository.to_string(),
            raw_version: "1.0".to_string(),
            published_at_unix: None,
            first_observed_at_unix: 1,
            prerelease: false,
            yanked: false,
            release_url: None,
            status: Some("newest".to_string()),
            vulnerable: Some(false),
            licenses: licenses
                .iter()
                .map(|license| (*license).to_string())
                .collect(),
        }
    }
}
