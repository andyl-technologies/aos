//! Isolated, sanitized Git execution and credential-name validation for remote publication.

use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use aos_package_maintenance::presentation::PullRequestDraft;
use aos_package_maintenance::run::PackageUpdateRunV1;
use base64::Engine as _;

use crate::inventory::RepositoryCoordinates;

use super::github::github_repository;

pub(super) fn git_config_get(root: &Path, key: &str) -> Result<Option<String>> {
    let output = aos_proc::run_noninteractive_git_bounded(
        root,
        &["config", "--get", key],
        &aos_proc::CommandLimits::new(),
    )
    .with_context(|| format!("reading git config {key}"))?;
    match output.status.code() {
        Some(0) => {
            let value = String::from_utf8(output.stdout)
                .with_context(|| format!("git config {key} is not UTF-8"))?;
            let trimmed = value.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(1) => Ok(None),
        _ => bail!(
            "Git could not read config key {key}: {}",
            sanitized_git_stderr(&output.stderr, None)
        ),
    }
}

pub(super) async fn run_bounded_git_async(
    command: Command,
    context: impl Into<String>,
) -> Result<aos_proc::CommandOutput> {
    let context = context.into();
    tokio::task::spawn_blocking(move || {
        aos_proc::run_bounded(command, &aos_proc::CommandLimits::new())
    })
    .await
    .with_context(|| format!("joining bounded Git worker while {context}"))?
    .with_context(|| context)
}

pub(super) async fn verify_candidate(
    run: &PackageUpdateRunV1,
    draft: &PullRequestDraft,
    _token_environment: &str,
) -> Result<()> {
    let root = Path::new(&run.worktree);
    let mut command = sanitized_git(root)?;
    command.args(["status", "--porcelain=v2", "-z"]);
    let output = run_bounded_git_async(command, "checking candidate worktree cleanliness").await?;
    if !output.status.success() || !output.stdout.is_empty() {
        bail!("candidate worktree is not clean");
    }
    let head = git_text_without(root, &["rev-parse", "--verify", "HEAD^{commit}"]).await?;
    let branch = git_text_without(root, &["branch", "--show-current"]).await?;
    if head != draft.head || branch != run.branch || draft.branch != run.branch {
        bail!("publication draft no longer matches the exact candidate branch");
    }
    Ok(())
}

pub(super) async fn remote_head(
    coordinates: &RepositoryCoordinates,
    branch: &str,
    token: &str,
) -> Result<Option<String>> {
    validate_ref_component(branch, "source branch")?;
    let reference = format!("refs/heads/{branch}");
    let mut command = authenticated_git(&coordinates.root, &coordinates.canonical_remote, token)?;
    command.args([
        "ls-remote",
        "--heads",
        &coordinates.canonical_remote,
        &reference,
    ]);
    let output = run_bounded_git_async(command, "querying exact remote branch").await?;
    if !output.status.success() {
        bail!(
            "Git could not query the exact remote branch: {}",
            sanitized_git_stderr(&output.stderr, Some(token))
        );
    }
    let value = String::from_utf8(output.stdout).context("remote branch response is not UTF-8")?;
    let mut lines = value.lines();
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        bail!("remote returned more than one exact branch");
    }
    let (head, returned_ref) = line
        .split_once('\t')
        .ok_or_else(|| anyhow::anyhow!("remote branch response is malformed"))?;
    if returned_ref != reference {
        bail!("remote returned an unexpected branch");
    }
    Ok(Some(head.to_string()))
}

pub(super) fn sanitized_git_stderr(stderr: &[u8], secret: Option<&str>) -> String {
    let mut text = String::from_utf8_lossy(stderr).trim().to_string();
    if let Some(secret) = secret
        && !secret.is_empty()
    {
        text = text.replace(secret, "[redacted]");
    }
    if text.is_empty() {
        "no stderr captured".to_string()
    } else {
        text.chars().take(2048).collect()
    }
}

async fn git_text_without(root: &Path, arguments: &[&str]) -> Result<String> {
    let mut command = sanitized_git(root)?;
    command.args(arguments);
    let context = format!("running git {}", arguments.join(" "));
    let output = run_bounded_git_async(command, context).await?;
    if !output.status.success() {
        bail!("Git command failed: git {}", arguments.join(" "));
    }
    Ok(String::from_utf8(output.stdout)
        .context("Git output is not UTF-8")?
        .trim_end()
        .to_string())
}

pub(super) fn sanitized_git(root: &Path) -> Result<Command> {
    let path =
        std::env::var_os("PATH").ok_or_else(|| anyhow::anyhow!("PATH is unavailable for Git"))?;
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(root)
        .env_clear()
        .env("PATH", path)
        .env("HOME", "/var/empty")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_SSH_COMMAND", "false");
    Ok(command)
}

pub(super) fn authenticated_git(root: &Path, remote: &str, token: &str) -> Result<Command> {
    let _ = github_repository(remote)?;
    let authorization =
        base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"));
    let mut command = sanitized_git(root)?;
    command
        .env("GIT_CONFIG_COUNT", "2")
        .env("GIT_CONFIG_KEY_0", "credential.helper")
        .env("GIT_CONFIG_VALUE_0", "")
        .env("GIT_CONFIG_KEY_1", "http.https://github.com/.extraheader")
        .env(
            "GIT_CONFIG_VALUE_1",
            format!("AUTHORIZATION: basic {authorization}"),
        );
    Ok(command)
}

pub(super) fn secret_from_environment(name: &str) -> Result<String> {
    validate_environment_name(name)?;
    let value = std::env::var(name).with_context(|| {
        format!("required credential environment variable {name} is unavailable")
    })?;
    if value.is_empty() || value.len() > 8192 || value.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("credential environment value is empty or invalid");
    }
    Ok(value)
}

pub(super) fn validate_environment_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit())
        })
    {
        bail!("credential environment variable name is invalid");
    }
    Ok(())
}

pub(super) fn validate_ref_component(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 160
        || value.starts_with('-')
        || value.contains("..")
        || value.contains("@{")
        || value.ends_with('.')
        || value.ends_with('/')
        || value.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte == b' '
                || matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
    {
        bail!("{label} is not a safe Git ref component");
    }
    Ok(())
}
