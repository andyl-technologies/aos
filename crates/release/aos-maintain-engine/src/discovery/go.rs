//! Go official download feed discovery adapter.
//!
//! Fetches `https://go.dev/dl/?mode=json`, selects stable releases carrying
//! matching `.src.tar.gz` source archives, and validates coverage against the
//! current upstream identity.

use anyhow::{Context as _, Result, bail};
use aos_core::json;
use aos_package_maintenance::discovery::{
    ObservationCandidate, ObservationCoverage, UpstreamObservationV1,
};
use reqwest::header::{ACCEPT, USER_AGENT};
use serde_json::Value;

use super::{
    ADAPTER_VERSION, USER_AGENT_VALUE, bounded_body, record_provider_first_observed,
    required_string,
};
use crate::state::StateStore;

pub(super) async fn go_releases(
    client: &reqwest::Client,
    store: &StateStore,
    current_identity: &str,
    retrieved_at: u64,
) -> Result<UpstreamObservationV1> {
    let request_url = "https://go.dev/dl/?mode=json";
    let response = client
        .get(request_url)
        .header(USER_AGENT, USER_AGENT_VALUE)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .context("requesting Go release feed")?;
    let status = response.status();
    if !status.is_success() {
        bail!("Go release feed returned HTTP {status}");
    }

    let bytes = bounded_body(response).await?;
    let value = json::parse_json(&bytes, "Go release feed")?;
    let entries = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Go release feed is not an array"))?;
    let mut candidates = Vec::new();
    for entry in entries {
        if !entry
            .get("stable")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let raw_id = required_string(entry, "version", "Go release")?;
        let raw_version = raw_id
            .strip_prefix("go")
            .filter(|version| !version.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Go release has an invalid version identity"))?;
        if raw_id.len() > 512 || raw_version.len() > 256 {
            bail!("Go release identity is oversized");
        }
        let source_filename = format!("{raw_id}.src.tar.gz");
        let has_source = entry
            .get("files")
            .and_then(Value::as_array)
            .is_some_and(|files| {
                files.iter().any(|file| {
                    file.get("kind").and_then(Value::as_str) == Some("source")
                        && file.get("filename").and_then(Value::as_str)
                            == Some(source_filename.as_str())
                })
            });
        if !has_source {
            continue;
        }

        candidates.push(ObservationCandidate {
            raw_id: raw_id.clone(),
            raw_version: raw_version.to_string(),
            published_at_unix: None,
            first_observed_at_unix: retrieved_at,
            prerelease: false,
            yanked: false,
            release_url: Some(format!("https://go.dev/dl/#{raw_id}")),
            status: None,
            vulnerable: None,
            licenses: Vec::new(),
        });
    }
    record_provider_first_observed(store, "go-releases", "go", &mut candidates, retrieved_at)?;
    candidates.sort_by(|left, right| left.raw_id.cmp(&right.raw_id));
    if candidates
        .windows(2)
        .any(|pair| pair[0].raw_id == pair[1].raw_id)
    {
        bail!("Go release feed returned duplicate release identities");
    }
    let coverage = if candidates
        .iter()
        .any(|candidate| candidate.raw_id == current_identity)
    {
        ObservationCoverage::ThroughCurrent {
            identity: current_identity.to_string(),
        }
    } else {
        ObservationCoverage::Truncated {
            reason: "go-feed-does-not-cover-current".to_string(),
        }
    };
    let observation = UpstreamObservationV1 {
        schema: aos_package_maintenance::UPSTREAM_OBSERVATION_V1.to_string(),
        provider: "go-releases".to_string(),
        project: "go".to_string(),
        retrieved_at_unix: retrieved_at,
        request_url: request_url.to_string(),
        adapter_version: ADAPTER_VERSION.to_string(),
        coverage,
        response_digest: store.store_provider_response(&bytes)?,
        candidates,
    };
    observation.validate()?;
    Ok(observation)
}
