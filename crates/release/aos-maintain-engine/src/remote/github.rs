//! Bounded GitHub REST API client, pagination helpers, and pull-request DTOs.

use anyhow::{Context as _, Result, bail};
use aos_package_maintenance::presentation::PullRequestDraft;
use base64::Engine as _;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};

const GITHUB_API: &str = "https://api.github.com";
const MAX_REMOTE_BODY: usize = 2 * 1024 * 1024;
const MAX_REMOTE_PAGES: u32 = 10;
const REMOTE_PAGE_SIZE: usize = 100;

pub(super) fn github_repository(remote: &str) -> Result<(&str, &str)> {
    let path = remote.strip_prefix("https://github.com/").ok_or_else(|| {
        anyhow::anyhow!("pull-request publication supports canonical GitHub remotes")
    })?;
    let (owner, repository) = path
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("canonical GitHub remote is malformed"))?;
    if owner.is_empty() || repository.is_empty() || repository.contains('/') {
        bail!("canonical GitHub remote is malformed");
    }
    Ok((owner, repository))
}

pub(super) fn github_client(token: &str) -> Result<reqwest::Client> {
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"));
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static("aos-maintain/0.1"));
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/vnd.github+json"),
    );
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {encoded}"))
            .context("GitHub token contains invalid header bytes")?,
    );
    headers.insert(
        "x-github-api-version",
        HeaderValue::from_static("2026-03-10"),
    );
    crate::http::no_redirect_client(headers).context("constructing isolated GitHub publisher")
}

pub(super) async fn reconcile_pull_request(
    client: &reqwest::Client,
    owner: &str,
    repository: &str,
    draft: &PullRequestDraft,
) -> Result<PullResponse> {
    let head_filter = format!("{owner}:{}", draft.branch);
    let existing: Vec<PullResponse> = get_json(
        client,
        &format!("/repos/{owner}/{repository}/pulls"),
        Some(&format!(
            "state=open&head={head_filter}&base={}",
            draft.base_branch
        )),
    )
    .await?;
    match existing.as_slice() {
        [] => {
            post_json(
                client,
                &format!("/repos/{owner}/{repository}/pulls"),
                &CreatePull {
                    title: &draft.title,
                    head: &draft.branch,
                    base: &draft.base_branch,
                    body: &draft.body,
                },
            )
            .await
        }
        [pull] => {
            if pull.head.sha != draft.head
                || pull.head.reference != draft.branch
                || pull.base.reference != draft.base_branch
            {
                bail!("the matching open pull request has another exact head or base");
            }
            patch_json(
                client,
                &format!("/repos/{owner}/{repository}/pulls/{}", pull.number),
                &UpdatePull {
                    title: &draft.title,
                    body: &draft.body,
                    base: &draft.base_branch,
                },
            )
            .await
        }
        _ => bail!("more than one open pull request matches the exact source branch and base"),
    }
}

pub(super) async fn all_check_runs(
    client: &reqwest::Client,
    owner: &str,
    repository: &str,
    head: &str,
) -> Result<Vec<CheckRunResponse>> {
    let path = format!("/repos/{owner}/{repository}/commits/{head}/check-runs?filter=latest");
    paginated(
        client,
        &path,
        Some("application/vnd.github+json"),
        |page: CheckRunsResponse| page.check_runs,
    )
    .await
}

pub(super) async fn all_statuses(
    client: &reqwest::Client,
    owner: &str,
    repository: &str,
    head: &str,
) -> Result<Vec<CommitStatusResponse>> {
    let path = format!("/repos/{owner}/{repository}/commits/{head}/status");
    paginated(client, &path, None, |page: StatusResponse| page.statuses).await
}

pub(super) async fn all_reviews(
    client: &reqwest::Client,
    owner: &str,
    repository: &str,
    pull_request: u64,
) -> Result<Vec<ReviewResponse>> {
    let path = format!("/repos/{owner}/{repository}/pulls/{pull_request}/reviews");
    paginated(client, &path, None, |page: Vec<ReviewResponse>| page).await
}

async fn paginated<T, U, F>(
    client: &reqwest::Client,
    path: &str,
    accept: Option<&str>,
    project: F,
) -> Result<Vec<U>>
where
    T: serde::de::DeserializeOwned,
    F: Fn(T) -> Vec<U>,
{
    let mut output = Vec::new();
    for page in 1..=MAX_REMOTE_PAGES {
        let mut request = client
            .get(format!("{GITHUB_API}{path}"))
            .query(&[("per_page", REMOTE_PAGE_SIZE), ("page", page as usize)]);
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        let values = project(decode_response(request.send().await?).await?);
        let complete = values.len() < REMOTE_PAGE_SIZE;
        output.extend(values);
        if complete {
            return Ok(output);
        }
    }
    bail!("GitHub collection exceeds the bounded pagination limit")
}

pub(super) async fn get_json<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    path: &str,
    query_or_accept: Option<&str>,
) -> Result<T> {
    let mut request = client.get(format!("{GITHUB_API}{path}"));
    if let Some(value) = query_or_accept {
        if value.contains('=') {
            request = request.query(
                &value
                    .split('&')
                    .filter_map(|part| part.split_once('='))
                    .collect::<Vec<_>>(),
            );
        } else {
            request = request.header(ACCEPT, value);
        }
    }
    decode_response(request.send().await?).await
}

async fn post_json<T: serde::de::DeserializeOwned, B: Serialize + ?Sized>(
    client: &reqwest::Client,
    path: &str,
    body: &B,
) -> Result<T> {
    decode_response(
        client
            .post(format!("{GITHUB_API}{path}"))
            .json(body)
            .send()
            .await?,
    )
    .await
}

async fn patch_json<T: serde::de::DeserializeOwned, B: Serialize + ?Sized>(
    client: &reqwest::Client,
    path: &str,
    body: &B,
) -> Result<T> {
    decode_response(
        client
            .patch(format!("{GITHUB_API}{path}"))
            .json(body)
            .send()
            .await?,
    )
    .await
}

async fn decode_response<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    let bytes =
        crate::http::read_bounded_body(response, MAX_REMOTE_BODY, "GitHub response").await?;
    if !status.is_success() {
        let message = serde_json::from_slice::<ApiError>(&bytes)
            .map(|error| error.message)
            .unwrap_or_else(|_| "unparseable remote error".to_string());
        bail!("GitHub API returned {status}: {message}");
    }
    serde_json::from_slice(&bytes).context("decoding bounded GitHub response")
}

#[derive(Serialize)]
struct CreatePull<'a> {
    title: &'a str,
    head: &'a str,
    base: &'a str,
    body: &'a str,
}

#[derive(Serialize)]
struct UpdatePull<'a> {
    title: &'a str,
    body: &'a str,
    base: &'a str,
}

#[derive(Deserialize)]
pub(super) struct PullResponse {
    pub(super) number: u64,
    pub(super) html_url: String,
    pub(super) head: PullRef,
    pub(super) base: PullRef,
    #[serde(default)]
    pub(super) mergeable: Option<bool>,
    #[serde(default)]
    pub(super) merged: bool,
    #[serde(default)]
    pub(super) merge_commit_sha: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct PullRef {
    #[serde(rename = "ref")]
    pub(super) reference: String,
    pub(super) sha: String,
}

#[derive(Deserialize)]
struct CheckRunsResponse {
    check_runs: Vec<CheckRunResponse>,
}

#[derive(Deserialize)]
pub(super) struct CheckRunResponse {
    pub(super) name: String,
    pub(super) conclusion: Option<String>,
}

#[derive(Deserialize)]
struct StatusResponse {
    statuses: Vec<CommitStatusResponse>,
}

#[derive(Deserialize)]
pub(super) struct CommitStatusResponse {
    pub(super) context: String,
    pub(super) state: String,
}

#[derive(Deserialize)]
pub(super) struct ReviewResponse {
    pub(super) id: u64,
    pub(super) state: String,
    pub(super) user: Option<ReviewUser>,
}

#[derive(Deserialize)]
pub(super) struct ReviewUser {
    pub(super) id: u64,
}

#[derive(Deserialize)]
struct ApiError {
    message: String,
}
