//! GitHub releases and tags upstream discovery adapters.
//!
//! Queries GitHub's REST API with bounded pagination, exact tag-prefix
//! filtering, structural repository validation, and uncredentialed HTTPS base
//! URL enforcement.

use std::env;
use std::time::UNIX_EPOCH;

use anyhow::{Context as _, Result, bail};
use aos_core::json;
use aos_package_maintenance::discovery::{
    ObservationCandidate, ObservationCoverage, UpstreamObservationV1,
};
use reqwest::header::{ACCEPT, LINK, USER_AGENT};
use serde_json::Value;
use url::Url;

use super::{
    ADAPTER_VERSION, USER_AGENT_VALUE, append_page, bounded_body, record_provider_first_observed,
    required_string,
};
use crate::state::StateStore;

const MAX_GITHUB_PAGES: u32 = 10;
const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com";

pub(super) async fn github_releases(
    client: &reqwest::Client,
    store: &StateStore,
    repository: &str,
    tag_prefix: &str,
    current_identity: &str,
    retrieved_at: u64,
    token: Option<&str>,
) -> Result<UpstreamObservationV1> {
    validate_github_repository(repository)?;
    let api_base = github_api_base_url()?;
    let mut candidates = Vec::new();
    let mut response_bytes = Vec::new();
    let mut coverage = ObservationCoverage::Truncated {
        reason: "github-page-limit".to_string(),
    };
    let mut first_url = None;

    for page in 1..=MAX_GITHUB_PAGES {
        let url = api_base
            .join(&format!(
                "repos/{repository}/releases?per_page=100&page={page}"
            ))
            .context("constructing GitHub releases URL")?
            .to_string();
        if first_url.is_none() {
            first_url = Some(url.clone());
        }
        let mut request = client
            .get(&url)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .header(ACCEPT, "application/vnd.github+json");
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.context("requesting GitHub releases")?;
        let status = response.status();
        let has_next = response
            .headers()
            .get(LINK)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.split(',').any(|link| link.contains("rel=\"next\"")));
        if !status.is_success() {
            bail!("GitHub releases returned HTTP {status}");
        }
        let bytes = bounded_body(response).await?;
        append_page(&mut response_bytes, &bytes)?;
        let value = json::parse_json(&bytes, "GitHub releases response")?;
        let entries = value
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("GitHub releases response is not an array"))?;
        for entry in entries {
            let raw_id = required_string(entry, "tag_name", "GitHub release")?;
            if raw_id.len() > 512 {
                bail!("GitHub release identity is oversized");
            }
            let Some(raw_version) = normalized_github_tag(&raw_id, tag_prefix) else {
                continue;
            };
            candidates.push(ObservationCandidate {
                raw_id: raw_id.clone(),
                raw_version: raw_version.to_string(),
                published_at_unix: github_release_timestamp(entry)?,
                first_observed_at_unix: retrieved_at,
                prerelease: entry
                    .get("prerelease")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                yanked: entry.get("draft").and_then(Value::as_bool).unwrap_or(false),
                release_url: entry
                    .get("html_url")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                status: None,
                vulnerable: None,
                licenses: Vec::new(),
            });
        }
        if candidates
            .iter()
            .any(|candidate| candidate.raw_id == current_identity)
        {
            coverage = ObservationCoverage::ThroughCurrent {
                identity: current_identity.to_string(),
            };
            break;
        }
        if !has_next {
            coverage = ObservationCoverage::Complete;
            break;
        }
    }
    record_provider_first_observed(
        store,
        "github-releases",
        repository,
        &mut candidates,
        retrieved_at,
    )?;
    candidates.sort_by(|left, right| left.raw_id.cmp(&right.raw_id));
    if candidates
        .windows(2)
        .any(|pair| pair[0].raw_id == pair[1].raw_id)
    {
        bail!("GitHub returned duplicate release identities");
    }
    let observation = UpstreamObservationV1 {
        schema: aos_package_maintenance::UPSTREAM_OBSERVATION_V1.to_string(),
        provider: "github-releases".to_string(),
        project: repository.to_string(),
        retrieved_at_unix: retrieved_at,
        request_url: first_url.ok_or_else(|| anyhow::anyhow!("GitHub request was not issued"))?,
        adapter_version: ADAPTER_VERSION.to_string(),
        coverage,
        response_digest: store.store_provider_response(&response_bytes)?,
        candidates,
    };
    observation.validate()?;
    Ok(observation)
}

pub(super) async fn github_tags(
    client: &reqwest::Client,
    store: &StateStore,
    repository: &str,
    tag_prefix: &str,
    current_identity: &str,
    retrieved_at: u64,
    token: Option<&str>,
) -> Result<UpstreamObservationV1> {
    validate_github_repository(repository)?;
    let api_base = github_api_base_url()?;
    let mut candidates = Vec::new();
    let mut response_bytes = Vec::new();
    let mut coverage = ObservationCoverage::Truncated {
        reason: "github-page-limit".to_string(),
    };
    let mut first_url = None;

    for page in 1..=MAX_GITHUB_PAGES {
        let url = api_base
            .join(&format!("repos/{repository}/tags?per_page=100&page={page}"))
            .context("constructing GitHub tags URL")?
            .to_string();
        if first_url.is_none() {
            first_url = Some(url.clone());
        }
        let mut request = client
            .get(&url)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .header(ACCEPT, "application/vnd.github+json");
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.context("requesting GitHub tags")?;
        let status = response.status();
        let has_next = response
            .headers()
            .get(LINK)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.split(',').any(|link| link.contains("rel=\"next\"")));
        if !status.is_success() {
            bail!("GitHub tags returned HTTP {status}");
        }
        let bytes = bounded_body(response).await?;
        append_page(&mut response_bytes, &bytes)?;
        let value = json::parse_json(&bytes, "GitHub tags response")?;
        let entries = value
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("GitHub tags response is not an array"))?;
        for entry in entries {
            let raw_id = required_string(entry, "name", "GitHub tag")?;
            if raw_id.len() > 512 {
                bail!("GitHub tag identity is oversized");
            }
            let Some(raw_version) = normalized_github_tag(&raw_id, tag_prefix) else {
                continue;
            };
            candidates.push(ObservationCandidate {
                raw_id: raw_id.clone(),
                raw_version: raw_version.to_string(),
                published_at_unix: None,
                first_observed_at_unix: retrieved_at,
                prerelease: false,
                yanked: false,
                release_url: github_release_url(repository, &raw_id).ok(),
                status: None,
                vulnerable: None,
                licenses: Vec::new(),
            });
        }
        if candidates
            .iter()
            .any(|candidate| candidate.raw_id == current_identity)
        {
            coverage = ObservationCoverage::ThroughCurrent {
                identity: current_identity.to_string(),
            };
            break;
        }
        if !has_next {
            coverage = ObservationCoverage::Complete;
            break;
        }
    }
    record_provider_first_observed(
        store,
        "github-tags",
        repository,
        &mut candidates,
        retrieved_at,
    )?;
    candidates.sort_by(|left, right| left.raw_id.cmp(&right.raw_id));
    if candidates
        .windows(2)
        .any(|pair| pair[0].raw_id == pair[1].raw_id)
    {
        bail!("GitHub returned duplicate tag identities");
    }
    let observation = UpstreamObservationV1 {
        schema: aos_package_maintenance::UPSTREAM_OBSERVATION_V1.to_string(),
        provider: "github-tags".to_string(),
        project: repository.to_string(),
        retrieved_at_unix: retrieved_at,
        request_url: first_url.ok_or_else(|| anyhow::anyhow!("GitHub request was not issued"))?,
        adapter_version: ADAPTER_VERSION.to_string(),
        coverage,
        response_digest: store.store_provider_response(&response_bytes)?,
        candidates,
    };
    observation.validate()?;
    Ok(observation)
}

pub(super) fn github_release_timestamp(entry: &Value) -> Result<Option<u64>> {
    let Some(timestamp) = entry.get("published_at").and_then(Value::as_str) else {
        return Ok(None);
    };
    let system_time =
        humantime::parse_rfc3339(timestamp).context("parsing GitHub release publication time")?;
    let seconds = system_time
        .duration_since(UNIX_EPOCH)
        .context("GitHub release publication time predates the Unix epoch")?
        .as_secs();
    Ok(Some(seconds))
}

fn github_api_base_url() -> Result<Url> {
    let configured =
        env::var("GITHUB_API_URL").unwrap_or_else(|_| DEFAULT_GITHUB_API_URL.to_string());
    parse_github_api_base_url(&configured)
}

pub(super) fn parse_github_api_base_url(configured: &str) -> Result<Url> {
    let mut url = Url::parse(configured).context("parsing GITHUB_API_URL")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("GITHUB_API_URL must be an uncredentialed HTTPS base URL");
    }
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

pub(super) fn normalized_github_tag<'a>(tag: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(tag)
    } else {
        tag.strip_prefix(prefix)
            .filter(|version| !version.is_empty())
    }
}

pub(super) fn read_optional_token(variable: &str) -> Result<Option<String>> {
    if variable.is_empty()
        || variable.len() > 128
        || !variable
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        bail!("GitHub discovery token environment variable name is invalid");
    }
    let Some(value) = std::env::var_os(variable) else {
        return Ok(None);
    };
    let value = value
        .into_string()
        .map_err(|_| anyhow::anyhow!("GitHub discovery token is not UTF-8"))?;
    if value.is_empty()
        || value.len() > 4096
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        bail!("GitHub discovery token is invalid");
    }
    Ok(Some(value))
}

pub(super) fn validate_github_repository(repository: &str) -> Result<()> {
    let mut parts = repository.split('/');
    let owner = parts.next();
    let name = parts.next();
    if owner.is_none_or(|part| part.is_empty() || matches!(part, "." | ".."))
        || name.is_none_or(|part| part.is_empty() || matches!(part, "." | ".."))
        || parts.next().is_some()
        || repository.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
        })
    {
        bail!("GitHub repository must use safe owner/name syntax");
    }
    Ok(())
}

pub(super) fn github_release_url(repository: &str, tag: &str) -> Result<String> {
    let mut url = Url::parse("https://github.com/")?;
    let mut path = url
        .path_segments_mut()
        .map_err(|()| anyhow::anyhow!("GitHub URL cannot accept path segments"))?;
    for part in repository.split('/') {
        path.push(part);
    }
    path.push("releases").push("tag").push(tag);
    drop(path);
    Ok(url.to_string())
}
