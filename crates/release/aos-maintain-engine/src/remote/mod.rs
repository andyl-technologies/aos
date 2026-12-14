//! Explicit, exact-ref GitHub publication and read-only PR observation.

mod git;
mod github;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::PACKAGE_UPDATE_PR_OBSERVATION_V1;
use aos_package_maintenance::PACKAGE_UPDATE_PR_PUBLICATION_V2;
use aos_package_maintenance::envelope::GitObjectId;
use aos_package_maintenance::presentation::PullRequestDraft;
use aos_package_maintenance::remote::{
    PullRequestObservationV1, PullRequestPublicationV2, RemoteCheck,
};
use aos_package_maintenance::run::PackageUpdateRunV1;
use serde::Serialize;

use super::inventory::RepositoryCoordinates;
use super::state;

use crate::git::git_config_get;

use self::git::{
    authenticated_git, remote_head, run_bounded_git_async, sanitized_git, sanitized_git_stderr,
    secret_from_environment, validate_environment_name, validate_ref_component, verify_candidate,
};
#[cfg(test)]
use self::github::ReviewUser;
use self::github::{
    PullResponse, ReviewResponse, all_check_runs, all_reviews, all_statuses, get_json,
    github_client, github_repository, reconcile_pull_request,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PublicationRequest<'a> {
    schema: &'static str,
    run_id: &'a str,
    remote: &'a str,
    branch: &'a str,
    base_branch: &'a str,
    head: &'a str,
    expected_remote_head: Option<&'a str>,
    gate_results_digest: Sha256Digest,
    title: &'a str,
    body: &'a str,
    token_environment: &'a str,
}

pub(super) fn publication_request_digest(
    coordinates: &RepositoryCoordinates,
    run: &PackageUpdateRunV1,
    draft: &PullRequestDraft,
    expected_remote_head: Option<&str>,
    token_environment: &str,
) -> Result<Sha256Digest> {
    validate_environment_name(token_environment)?;
    let request = PublicationRequest {
        schema: "aos.package-update-publication-request/v2",
        run_id: run.run_id.as_str(),
        remote: &coordinates.canonical_remote,
        branch: &draft.branch,
        base_branch: &draft.base_branch,
        head: &draft.head,
        expected_remote_head,
        gate_results_digest: draft.gate_results_digest,
        title: &draft.title,
        body: &draft.body,
        token_environment,
    };
    Sha256Digest::of_canonical("aos.package-update-publication-request/v2", &request)
}

const DEFAULT_AUTHORIZATION_CHECK: &str = "contributor-authorization";

/// Resolves the required contributor-authorization check name.
///
/// Priority order:
/// 1. Explicit `--authorization-check`
/// 2. `git config --get aos.authorizationCheck`
/// 3. `"contributor-authorization"`
///
/// # Errors
///
/// Returns an error if the resolved name is empty, oversized, or Git config
/// cannot be read.
pub(super) fn resolve_authorization_check(root: &Path, explicit: Option<&str>) -> Result<String> {
    resolve_authorization_check_with(explicit, || git_config_get(root, "aos.authorizationCheck"))
}

fn resolve_authorization_check_with(
    explicit: Option<&str>,
    lookup: impl FnOnce() -> Result<Option<String>>,
) -> Result<String> {
    let check = match explicit {
        Some(value) => value.to_string(),
        None => lookup()?.unwrap_or_else(|| DEFAULT_AUTHORIZATION_CHECK.to_string()),
    };
    if check.is_empty() || check.len() > 256 || check.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("authorization check name is empty, oversized, or contains control characters");
    }
    Ok(check)
}

pub(super) fn default_branch(coordinates: &RepositoryCoordinates) -> Result<String> {
    let mut command = sanitized_git(&coordinates.root)?;
    command.args(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"]);
    let output = aos_proc::run_bounded(command, &aos_proc::CommandLimits::new())
        .context("resolving origin's default branch")?;
    if !output.status.success() {
        bail!(
            "origin/HEAD is unavailable; set it explicitly with `git remote set-head origin --auto`"
        );
    }
    let value = String::from_utf8(output.stdout).context("origin/HEAD is not UTF-8")?;
    let branch = value
        .trim()
        .strip_prefix("origin/")
        .ok_or_else(|| anyhow::anyhow!("origin/HEAD does not name an origin branch"))?;
    validate_ref_component(branch, "base branch")?;
    Ok(branch.to_string())
}

pub(super) async fn publish(
    coordinates: &RepositoryCoordinates,
    run: &PackageUpdateRunV1,
    draft: &PullRequestDraft,
    expected_remote_head: Option<&str>,
    token_environment: &str,
) -> Result<PullRequestPublicationV2> {
    validate_environment_name(token_environment)?;
    let token = secret_from_environment(token_environment)?;
    verify_candidate(run, draft, token_environment).await?;

    let actual_remote_head = remote_head(coordinates, &run.branch, &token).await?;
    let already_published = actual_remote_head.as_deref() == Some(draft.head.as_str());
    if !already_published && actual_remote_head.as_deref() != expected_remote_head {
        bail!(
            "remote branch changed since preview; inspect it and create a new publication request"
        );
    }
    if !already_published && let Some(previous) = &actual_remote_head {
        let mut command = sanitized_git(Path::new(&run.worktree))?;
        command.args(["merge-base", "--is-ancestor", previous, &draft.head]);
        let output =
            run_bounded_git_async(command, "verifying publication is fast-forward").await?;
        if !output.status.success() {
            bail!("candidate is not a fast-forward of the expected remote branch");
        }
    }

    if !already_published {
        let lease = match expected_remote_head {
            Some(head) => format!("--force-with-lease=refs/heads/{}:{head}", run.branch),
            None => format!("--force-with-lease=refs/heads/{}:", run.branch),
        };
        let refspec = format!("{}:refs/heads/{}", draft.head, run.branch);
        let mut command = authenticated_git(
            Path::new(&run.worktree),
            &coordinates.canonical_remote,
            &token,
        )?;
        command.args([
            "-c",
            "core.hooksPath=/dev/null",
            "push",
            &lease,
            &coordinates.canonical_remote,
            &refspec,
        ]);
        let output = run_bounded_git_async(command, "publishing exact candidate branch").await?;
        if !output.status.success() {
            bail!(
                "Git could not atomically publish the exact candidate branch: {}",
                sanitized_git_stderr(&output.stderr, Some(&token))
            );
        }
    }
    if remote_head(coordinates, &run.branch, &token)
        .await?
        .as_deref()
        != Some(draft.head.as_str())
    {
        bail!("remote branch does not contain the exact candidate after push");
    }

    let (owner, repository) = github_repository(&coordinates.canonical_remote)?;
    let client = github_client(&token)?;
    let pull = reconcile_pull_request(&client, owner, repository, draft).await?;
    if pull.head.sha != draft.head || pull.base.reference != draft.base_branch {
        bail!("GitHub returned a pull request with an unexpected head or base");
    }

    let head = git_object(run, draft.head.clone())?;
    let previous_remote_head = expected_remote_head
        .map(str::to_string)
        .map(|value| git_object(run, value))
        .transpose()?;
    let publication = PullRequestPublicationV2 {
        schema: PACKAGE_UPDATE_PR_PUBLICATION_V2.to_string(),
        run_id: run.run_id.clone(),
        remote: coordinates.canonical_remote.clone(),
        branch: run.branch.clone(),
        base_branch: draft.base_branch.clone(),
        head,
        previous_remote_head,
        gate_results_digest: draft.gate_results_digest,
        pull_request_number: pull.number,
        pull_request_url: pull.html_url,
        published_at_unix: state::now_unix()?,
    };
    publication.validate()?;
    Ok(publication)
}

pub(super) async fn observe(
    publication: &PullRequestPublicationV2,
    authorization_check: &str,
    token_environment: &str,
) -> Result<PullRequestObservationV1> {
    publication.validate()?;
    if authorization_check.is_empty() || authorization_check.len() > 256 {
        bail!("authorization check name is empty or oversized");
    }
    validate_environment_name(token_environment)?;
    let token = secret_from_environment(token_environment)?;
    let (owner, repository) = github_repository(&publication.remote)?;
    let client = github_client(&token)?;
    let pull: PullResponse = get_json(
        &client,
        &format!(
            "/repos/{owner}/{repository}/pulls/{}",
            publication.pull_request_number
        ),
        None,
    )
    .await?;
    if pull.number != publication.pull_request_number
        || pull.head.sha != publication.head.value
        || pull.head.reference != publication.branch
        || pull.base.reference != publication.base_branch
    {
        bail!("pull request no longer matches the exact published head and base");
    }

    let check_runs = all_check_runs(&client, owner, repository, &publication.head.value).await?;
    let statuses = all_statuses(&client, owner, repository, &publication.head.value).await?;
    let reviews = all_reviews(&client, owner, repository, publication.pull_request_number).await?;

    let mut checks = BTreeMap::<(String, String), RemoteCheck>::new();
    for check in check_runs {
        let conclusion = check.conclusion.unwrap_or_else(|| "pending".to_string());
        let key = ("check-run".to_string(), check.name.clone());
        let candidate = RemoteCheck {
            name: check.name,
            source: "check-run".to_string(),
            conclusion,
        };
        if checks.insert(key, candidate).is_some() {
            bail!("GitHub returned an ambiguous duplicate check-run context");
        }
    }
    for status in statuses {
        let key = ("commit-status".to_string(), status.context.clone());
        let candidate = RemoteCheck {
            name: status.context,
            source: "commit-status".to_string(),
            conclusion: status.state,
        };
        if checks.insert(key, candidate).is_some() {
            bail!("GitHub returned an ambiguous duplicate commit-status context");
        }
    }
    let checks = checks.into_values().collect::<Vec<_>>();
    let succeeded = |value: &str| matches!(value, "success" | "neutral" | "skipped");
    let checks_succeeded =
        !checks.is_empty() && checks.iter().all(|check| succeeded(&check.conclusion));
    let authorization_succeeded = checks
        .iter()
        .any(|check| check.name == authorization_check && check.conclusion == "success");

    let (approvals, changes_requested) = latest_review_counts(reviews)?;
    let merge_commit = pull
        .merged
        .then_some(pull.merge_commit_sha)
        .flatten()
        .map(|value| GitObjectId {
            algorithm: publication.head.algorithm,
            value,
        });
    let observation = PullRequestObservationV1 {
        schema: PACKAGE_UPDATE_PR_OBSERVATION_V1.to_string(),
        run_id: publication.run_id.clone(),
        pull_request_number: publication.pull_request_number,
        head: publication.head.clone(),
        base_branch: publication.base_branch.clone(),
        authorization_check: authorization_check.to_string(),
        authorization_succeeded,
        checks,
        approvals,
        changes_requested,
        mergeable: pull.mergeable.unwrap_or(false),
        mergeable_computing: pull.mergeable.is_none(),
        checks_succeeded,
        merged: pull.merged,
        merge_commit,
        observed_at_unix: state::now_unix()?,
    };
    observation.validate()?;
    Ok(observation)
}

fn latest_review_counts(reviews: Vec<ReviewResponse>) -> Result<(u32, u32)> {
    let mut latest_reviews = BTreeMap::new();
    for review in reviews {
        if let Some(user) = review.user {
            let state = review.state.to_ascii_uppercase();
            if latest_reviews
                .get(&user.id)
                .is_none_or(|(id, _): &(u64, String)| *id < review.id)
            {
                latest_reviews.insert(user.id, (review.id, state));
            }
        }
    }
    let approvals = latest_reviews
        .values()
        .filter(|(_, state)| state == "APPROVED")
        .count()
        .try_into()
        .context("approval count overflow")?;
    let changes_requested = latest_reviews
        .values()
        .filter(|(_, state)| state == "CHANGES_REQUESTED")
        .count()
        .try_into()
        .context("review count overflow")?;
    Ok((approvals, changes_requested))
}

fn git_object(run: &PackageUpdateRunV1, value: String) -> Result<GitObjectId> {
    let object = GitObjectId {
        algorithm: run.base_commit.algorithm,
        value,
    };
    object.validate()?;
    Ok(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_credential_names_and_git_refs() {
        assert!(validate_environment_name("AOS_GITHUB_TOKEN").is_ok());
        assert!(validate_environment_name("1TOKEN").is_err());
        assert!(validate_ref_component("dplecki/upgrade-zlib-1-3", "branch").is_ok());
        assert!(validate_ref_component("refs/../main", "branch").is_err());
    }

    #[test]
    fn parses_only_canonical_github_repository_urls() {
        assert_eq!(
            github_repository("https://github.com/andyl-technologies/aos").unwrap(),
            ("andyl-technologies", "aos")
        );
        assert!(github_repository("https://example.com/owner/repo").is_err());
    }

    #[test]
    fn review_reduction_uses_numeric_order_not_response_order() {
        let user = |id| Some(ReviewUser { id });
        let reviews = vec![
            ReviewResponse {
                id: 30,
                state: "dismissed".to_string(),
                user: user(1),
            },
            ReviewResponse {
                id: 50,
                state: "changes_requested".to_string(),
                user: user(2),
            },
            ReviewResponse {
                id: 20,
                state: "approved".to_string(),
                user: user(1),
            },
            ReviewResponse {
                id: 60,
                state: "approved".to_string(),
                user: user(2),
            },
        ];

        assert_eq!(latest_review_counts(reviews).unwrap(), (1, 0));
    }

    #[test]
    fn authorization_check_defaults_from_git_config_then_standard_name() -> Result<()> {
        assert_eq!(
            resolve_authorization_check_with(Some("custom-check"), || Ok(Some(
                "git-check".to_string()
            )))?,
            "custom-check"
        );
        assert_eq!(
            resolve_authorization_check_with(None, || Ok(Some("git-check".to_string())))?,
            "git-check"
        );
        assert_eq!(
            resolve_authorization_check_with(None, || Ok(None))?,
            "contributor-authorization"
        );
        assert!(resolve_authorization_check_with(Some(""), || Ok(None)).is_err());
        Ok(())
    }

    #[test]
    fn sanitized_git_stderr_surfaces_errors_and_redacts_tokens() {
        let msg = sanitized_git_stderr(
            b"fatal: authentication failed for token ghp_secret123\n",
            Some("ghp_secret123"),
        );
        assert!(msg.contains("authentication failed"));
        assert!(!msg.contains("ghp_secret123"));
        assert!(msg.contains("[redacted]"));
    }
}
