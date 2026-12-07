//! Repology advisory discovery adapter and finding aggregation.
//!
//! Fetches rate-limited Repology project entries for current and newest
//! versions, then summarizes vulnerability, newer-version, and unanimous
//! license-change advisories per maintenance unit.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use aos_core::json;
use aos_package_maintenance::discovery::{
    AdvisoryFinding, AdvisoryKind, ObservationCandidate, ObservationCoverage, UnitDiscovery,
    UpstreamObservationV1, version_is_newer_in_stream,
};
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::inventory::{Component, DiscoveryProvider, VersionScheme};
use reqwest::header::USER_AGENT;
use serde_json::Value;
use url::Url;

use super::{ADAPTER_VERSION, USER_AGENT_VALUE, bounded_body};
use crate::state::{StateStore, now_unix};

#[derive(Default)]
pub(super) struct AdvisorySummary {
    pub(super) newer: u64,
    pub(super) vulnerable: u64,
    pub(super) license_change: u64,
}

pub(super) fn repology_advisory_summary(
    envelope: &InventoryEnvelopeV1,
    observations: &BTreeMap<String, UpstreamObservationV1>,
    units: &mut [UnitDiscovery],
) -> AdvisorySummary {
    let mut summary = AdvisorySummary::default();

    for unit in &envelope.inventory.units {
        for (component_id, component) in &unit.components {
            let observation_prefix = format!("{}/{component_id}/", unit.unit_id);
            let Some(observation) = observations
                .iter()
                .find(|(key, observation)| {
                    key.starts_with(&observation_prefix) && observation.provider == "repology"
                })
                .map(|(_, observation)| observation)
            else {
                continue;
            };

            let current = observation
                .candidates
                .iter()
                .filter(|candidate| candidate.raw_version == component.current.comparison_version)
                .collect::<Vec<_>>();
            if current
                .iter()
                .any(|candidate| candidate.vulnerable == Some(true))
            {
                summary.vulnerable += 1;
                push_advisory(
                    units,
                    unit.unit_id.as_str(),
                    AdvisoryFinding {
                        component: component_id.to_string(),
                        provider: "repology".to_string(),
                        project: observation.project.clone(),
                        kind: AdvisoryKind::VulnerableCurrent,
                        current_version: component.current.comparison_version.clone(),
                        candidate_versions: vec![component.current.comparison_version.clone()],
                        current_licenses: Vec::new(),
                        candidate_licenses: Vec::new(),
                    },
                );
            }

            let newest = observation
                .candidates
                .iter()
                .filter(|candidate| candidate.status.as_deref() == Some("newest"))
                .collect::<Vec<_>>();
            let candidate_versions = if current.is_empty() {
                Vec::new()
            } else {
                newest
                    .iter()
                    .filter(|candidate| repology_candidate_is_newer(component, candidate))
                    .map(|candidate| candidate.raw_version.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
            };
            if !candidate_versions.is_empty() {
                summary.newer += 1;
                push_advisory(
                    units,
                    unit.unit_id.as_str(),
                    AdvisoryFinding {
                        component: component_id.to_string(),
                        provider: "repology".to_string(),
                        project: observation.project.clone(),
                        kind: AdvisoryKind::NewerVersion,
                        current_version: component.current.comparison_version.clone(),
                        candidate_versions,
                        current_licenses: Vec::new(),
                        candidate_licenses: Vec::new(),
                    },
                );
            }

            let current_licenses = unanimous_licenses(&current);
            let newest_licenses = unanimous_licenses(&newest);
            if let Some((current_licenses, newest_licenses)) = current_licenses
                .zip(newest_licenses)
                .filter(|(current, newest)| current != newest)
            {
                summary.license_change += 1;
                push_advisory(
                    units,
                    unit.unit_id.as_str(),
                    AdvisoryFinding {
                        component: component_id.to_string(),
                        provider: "repology".to_string(),
                        project: observation.project.clone(),
                        kind: AdvisoryKind::LicenseChange,
                        current_version: component.current.comparison_version.clone(),
                        candidate_versions: newest
                            .iter()
                            .map(|candidate| candidate.raw_version.clone())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect(),
                        current_licenses: current_licenses.into_iter().collect(),
                        candidate_licenses: newest_licenses.into_iter().collect(),
                    },
                );
            }
        }
    }

    summary
}

fn repology_candidate_is_newer(component: &Component, candidate: &ObservationCandidate) -> bool {
    if component.release_policy.version_scheme == VersionScheme::Provider {
        return component.release_policy.series_major.is_none()
            && candidate.raw_version != component.current.comparison_version;
    }

    matches!(
        version_is_newer_in_stream(
            &component.release_policy,
            &component.current.comparison_version,
            &candidate.raw_version,
        ),
        Ok(true)
    )
}

fn push_advisory(units: &mut [UnitDiscovery], unit_id: &str, finding: AdvisoryFinding) {
    if let Some(unit) = units.iter_mut().find(|unit| unit.unit_id == unit_id) {
        unit.advisories.push(finding);
        unit.advisories.sort_by(|left, right| {
            (left.component.as_str(), left.kind).cmp(&(right.component.as_str(), right.kind))
        });
    }
}

pub(super) fn unanimous_licenses(candidates: &[&ObservationCandidate]) -> Option<BTreeSet<String>> {
    if candidates.is_empty()
        || candidates
            .iter()
            .any(|candidate| candidate.licenses.is_empty())
    {
        return None;
    }

    let mut reported = candidates
        .iter()
        .map(|candidate| candidate.licenses.iter().cloned().collect::<BTreeSet<_>>());
    let first = reported.next()?;
    reported.all(|licenses| licenses == first).then_some(first)
}

pub(super) fn repology_current_versions(
    envelope: &InventoryEnvelopeV1,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut versions = BTreeMap::<String, BTreeSet<String>>::new();
    for unit in &envelope.inventory.units {
        for component in unit.components.values() {
            versions
                .entry(unit.family.to_string())
                .or_default()
                .insert(component.current.comparison_version.clone());
            for advisor in &component.advisors {
                if let DiscoveryProvider::Repology { project } = advisor {
                    versions
                        .entry(project.clone())
                        .or_default()
                        .insert(component.current.comparison_version.clone());
                }
            }
        }
    }
    versions
}

pub(super) async fn paced_repology(
    client: &reqwest::Client,
    store: &StateStore,
    project: &str,
    relevant_versions: &BTreeSet<String>,
    last_request: &mut Option<tokio::time::Instant>,
) -> Result<UpstreamObservationV1> {
    if let Some(last_request) = last_request {
        tokio::time::sleep_until(*last_request + std::time::Duration::from_secs(1)).await;
    }
    *last_request = Some(tokio::time::Instant::now());
    repology(client, store, project, relevant_versions, now_unix()?).await
}

async fn repology(
    client: &reqwest::Client,
    store: &StateStore,
    project: &str,
    relevant_versions: &BTreeSet<String>,
    retrieved_at: u64,
) -> Result<UpstreamObservationV1> {
    store.claim_repology_request(retrieved_at)?;
    let mut url = Url::parse("https://repology.org/api/v1/project/")?;
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("Repology URL cannot accept path segments"))?
        .pop_if_empty()
        .push(project);
    let response = client
        .get(url.clone())
        .header(USER_AGENT, USER_AGENT_VALUE)
        .send()
        .await
        .context("requesting Repology project")?;
    let status = response.status();
    if !status.is_success() {
        bail!("Repology returned HTTP {status}");
    }
    let bytes = bounded_body(response).await?;
    let value = json::parse_json(&bytes, "Repology response")?;
    let entries = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Repology response is not an array"))?;

    struct ParsedCandidate {
        raw_id: String,
        raw_version: String,
        first_key: String,
        yanked: bool,
        status: Option<String>,
        vulnerable: Option<bool>,
        licenses: Vec<String>,
    }

    let mut parsed = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let Some(version) = entry.get("version").and_then(Value::as_str) else {
            continue;
        };
        let status = entry.get("status").and_then(Value::as_str);
        if !repology_version_is_relevant(version, status, relevant_versions) {
            continue;
        }
        let repository = entry
            .get("repo")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let original_version = entry
            .get("origversion")
            .and_then(Value::as_str)
            .unwrap_or(version);
        let raw_id = format!("{repository}:{original_version}:{index}");
        let first_key = format!(
            "repology:{}:{project}:{}:{repository}:{}:{original_version}",
            project.len(),
            repository.len(),
            original_version.len()
        );
        let mut licenses = entry
            .get("licenses")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>();
        licenses.sort();
        licenses.dedup();
        parsed.push(ParsedCandidate {
            raw_id,
            raw_version: version.to_string(),
            first_key,
            yanked: matches!(status, Some("ignored" | "incorrect" | "untrusted")),
            status: status.map(str::to_string),
            vulnerable: entry.get("vulnerable").and_then(Value::as_bool),
            licenses,
        });
    }

    let first_keys = parsed
        .iter()
        .map(|candidate| candidate.first_key.clone())
        .collect::<Vec<_>>();
    let first_observed = store.record_first_observed_batch(&first_keys, retrieved_at)?;
    let mut candidates = parsed
        .into_iter()
        .map(|candidate| {
            let observed_at = first_observed
                .get(&candidate.first_key)
                .copied()
                .ok_or_else(|| {
                    anyhow::anyhow!("Repology candidate observation was not recorded")
                })?;
            Ok(ObservationCandidate {
                raw_id: candidate.raw_id,
                raw_version: candidate.raw_version,
                published_at_unix: None,
                first_observed_at_unix: observed_at,
                prerelease: false,
                yanked: candidate.yanked,
                release_url: None,
                status: candidate.status,
                vulnerable: candidate.vulnerable,
                licenses: candidate.licenses,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    candidates.sort_by(|left, right| left.raw_id.cmp(&right.raw_id));

    let observation = UpstreamObservationV1 {
        schema: aos_package_maintenance::UPSTREAM_OBSERVATION_V1.to_string(),
        provider: "repology".to_string(),
        project: project.to_string(),
        retrieved_at_unix: retrieved_at,
        request_url: url.to_string(),
        adapter_version: ADAPTER_VERSION.to_string(),
        coverage: ObservationCoverage::Complete,
        response_digest: store.store_provider_response(&bytes)?,
        candidates,
    };
    observation.validate()?;
    Ok(observation)
}

pub(super) fn repology_version_is_relevant(
    version: &str,
    status: Option<&str>,
    relevant_versions: &BTreeSet<String>,
) -> bool {
    status == Some("newest") || relevant_versions.contains(version)
}
