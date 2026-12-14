//! Git source-identity derivation, branch-prefix resolution, and clean-tree verification.

use std::path::Path;
use std::process::Output;

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{PlanningSource, SourceIdentity};

use super::super::config::{MaintainerConfig, normalize_branch_prefix};

/// Environment variable configuring the maintainer hotfix branch prefix.
pub(in super::super) const BRANCH_PREFIX_ENV: &str = "AOS_BRANCH_PREFIX";

pub(super) fn derive_source_identity(
    root: &Path,
    overridden: bool,
    source_policy: &PlanningSource,
    authorization_digest: Sha256Digest,
    cli_branch_prefix: Option<&str>,
) -> Result<SourceIdentity> {
    let status = git_text(
        root,
        &["status", "--porcelain=v1", "--untracked-files=normal"],
    )?;
    if !status.is_empty() {
        bail!("release planning requires a clean source tree");
    }
    let branch = git_text(root, &["symbolic-ref", "--quiet", "--short", "HEAD"])?;
    let branch_prefix = resolve_branch_prefix(
        root,
        cli_branch_prefix,
        std::env::var(BRANCH_PREFIX_ENV).ok().as_deref(),
        default_config_branch_prefix().as_deref(),
    )?;
    let hotfix = validate_source_branch(
        overridden,
        &branch,
        &source_policy.protected_branch,
        branch_prefix.as_deref(),
    )?;
    let object_format = git_text(root, &["rev-parse", "--show-object-format"])?;
    if !matches!(object_format.as_str(), "sha1" | "sha256") {
        bail!("source repository uses an unsupported Git object format");
    }
    let commit = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    require_lower_hex_oid(&commit, &object_format, "source commit")?;
    let reachable = git(
        root,
        &[
            "merge-base",
            "--is-ancestor",
            &commit,
            &source_policy.protected_branch,
        ],
    )?;
    if !reachable.status.success() {
        bail!("source commit is not reachable from the protected branch");
    }
    if !hotfix {
        let protected_head = git_text(
            root,
            &["rev-parse", "--verify", &source_policy.protected_branch],
        )?;
        if commit != protected_head {
            bail!("normal release source is not the protected branch head");
        }
    }
    require_unused_or_matching_source_tag(root, &source_policy.source_tag, &commit)?;

    Ok(SourceIdentity {
        commit,
        tree_digest: source_tree_digest(root)?,
        protected_branch: source_policy.protected_branch.clone(),
        source_tag: source_policy.source_tag.clone(),
        contributor_authorization_digest: authorization_digest,
    })
}

/// Requires the source tag to be absent or to already name the planned commit.
///
/// The tag is `release/<version>`, which is not registry-qualified. A main
/// edge release and a testing edge release of the same version are planned
/// from the same protected commit, so the second plan finds the tag the first
/// one created. That is the same immutable source identity, not a reuse of a
/// version for different content, so it is accepted. A tag naming any other
/// commit is a version collision and fails closed.
fn require_unused_or_matching_source_tag(
    root: &Path,
    source_tag: &str,
    commit: &str,
) -> Result<()> {
    let tag_ref = format!("refs/tags/{source_tag}");
    let tag_probe = git(root, &["rev-parse", "--quiet", "--verify", &tag_ref])?;
    if tag_probe.status.code() == Some(1) {
        return Ok(());
    }
    if !tag_probe.status.success() {
        bail!("Git failed while checking whether the source tag exists");
    }

    let peeled = format!("{tag_ref}^{{commit}}");
    let tagged_commit = git_text(root, &["rev-parse", "--verify", &peeled])?;
    if tagged_commit != commit {
        bail!("source tag {source_tag} already names a different commit");
    }
    Ok(())
}

/// Rejects profile evaluation from a checkout other than the frozen clean source.
pub(in super::super) fn require_planned_source(root: &Path, source: &SourceIdentity) -> Result<()> {
    let status = git_text(
        root,
        &["status", "--porcelain=v1", "--untracked-files=normal"],
    )?;
    if !status.is_empty() {
        bail!("release artifact profile verification requires a clean source tree");
    }
    let commit = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    if commit != source.commit || source_tree_digest(root)? != source.tree_digest {
        bail!("release artifact profile source differs from the frozen release plan");
    }
    Ok(())
}

fn source_tree_digest(root: &Path) -> Result<Sha256Digest> {
    let output = git(root, &["ls-tree", "-rz", "--full-tree", "HEAD"])?;
    if !output.status.success() {
        bail!("Git failed to enumerate the complete source tree");
    }
    Ok(Sha256Digest::separated(
        "aos.release.git-tree/v1",
        output.stdout,
    ))
}

/// Resolves the maintainer hotfix branch prefix in precedence order.
///
/// Order:
/// 1. explicit `--branch-prefix` CLI argument;
/// 2. `AOS_BRANCH_PREFIX` environment variable;
/// 3. `branch_prefix` in the maintainer configuration;
/// 4. `git config --get aos.branchPrefix`;
/// 5. `git config --get spice.branchCreate.prefix`;
/// 6. `git config --get github.user`.
///
/// Every resolved value is validated and normalized with a trailing `/`.
/// Explicit non-empty sources that are invalid fail closed instead of falling
/// through.
fn resolve_branch_prefix(
    root: &Path,
    cli_prefix: Option<&str>,
    env_prefix: Option<&str>,
    config_prefix: Option<&str>,
) -> Result<Option<String>> {
    resolve_branch_prefix_with_global(root, cli_prefix, env_prefix, config_prefix, None)
}

pub(super) fn resolve_branch_prefix_with_global(
    root: &Path,
    cli_prefix: Option<&str>,
    env_prefix: Option<&str>,
    config_prefix: Option<&str>,
    global_config: Option<&Path>,
) -> Result<Option<String>> {
    for candidate in [cli_prefix, env_prefix, config_prefix]
        .into_iter()
        .flatten()
    {
        if candidate.is_empty() {
            continue;
        }
        return normalize_branch_prefix(candidate).map(Some);
    }

    for key in [
        "aos.branchPrefix",
        "spice.branchCreate.prefix",
        "github.user",
    ] {
        if let Some(value) = git_config_get(root, key, global_config)? {
            return normalize_branch_prefix(&value)
                .with_context(|| format!("invalid hotfix branch prefix from git config {key}"))
                .map(Some);
        }
    }

    Ok(None)
}

/// Reads an optional `branch_prefix` from the default maintainer configuration
/// when `step plan` is invoked directly without an explicit `--branch-prefix`.
fn default_config_branch_prefix() -> Option<String> {
    MaintainerConfig::load(None)
        .ok()
        .and_then(|(_, config)| config.branch_prefix)
}

/// Reads a single non-empty Git configuration value, returning `None` if unset.
fn git_config_get(root: &Path, key: &str, global_config: Option<&Path>) -> Result<Option<String>> {
    let output = git_with_global(root, &["config", "--get", key], global_config)?;
    if output.status.code() == Some(1) {
        return Ok(None);
    }
    if !output.status.success() {
        bail!("Git failed while reading configuration key {key}");
    }
    let value = String::from_utf8(output.stdout)
        .with_context(|| format!("git config {key} is not UTF-8"))?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_owned()))
}

/// Checks the checked-out branch and returns whether it is a hotfix branch.
///
/// A `<prefix>hotfix-*` head may be planned only when the plan carries an
/// accepted profile override; every other plan builds the local master head.
pub(super) fn validate_source_branch(
    overridden: bool,
    branch: &str,
    protected_branch: &str,
    branch_prefix: Option<&str>,
) -> Result<bool> {
    if !matches!(protected_branch, "master" | "origin/master") {
        bail!("release planning requires the protected master branch");
    }
    if branch == "master" {
        return Ok(false);
    }
    let Some(raw_prefix) = branch_prefix else {
        bail!(
            "release planning on non-master branch {branch:?} requires a hotfix branch matching \
             <prefix>hotfix-*, but no branch prefix is configured (set --branch-prefix, \
             {BRANCH_PREFIX_ENV}, branch_prefix in maintainer config, or git config aos.branchPrefix)"
        );
    };
    let prefix = normalize_branch_prefix(raw_prefix)?;
    let expected = format!("{prefix}hotfix-");
    if let Some(suffix) = branch.strip_prefix(&expected)
        && !suffix.is_empty()
    {
        if !overridden {
            bail!("only a plan with an accepted profile override may build a hotfix branch");
        }
        return Ok(true);
    }
    bail!(
        "release planning requires the local master branch or an overridden hotfix branch \
         matching {expected}*"
    );
}

fn git_text(root: &Path, arguments: &[&str]) -> Result<String> {
    let output = git(root, arguments)?;
    if !output.status.success() {
        bail!("Git command failed: git {}", arguments.join(" "));
    }
    String::from_utf8(output.stdout)
        .context("Git output is not UTF-8")
        .map(|text| text.trim_end().to_owned())
}

fn git(root: &Path, arguments: &[&str]) -> Result<Output> {
    git_with_global(root, arguments, None)
}

pub(super) fn git_with_global(
    root: &Path,
    arguments: &[&str],
    global_config: Option<&Path>,
) -> Result<Output> {
    let mut command = aos_proc::git::noninteractive_git(root);
    command.args(arguments);
    if let Some(path) = global_config {
        command.env("GIT_CONFIG_GLOBAL", path);
    }
    aos_proc::run_bounded(command, &aos_proc::CommandLimits::new())
        .map(aos_proc::CommandOutput::into_std_output)
        .with_context(|| format!("running git {}", arguments.join(" ")))
}

pub(super) fn require_lower_hex_oid(value: &str, object_format: &str, label: &str) -> Result<()> {
    let expected_length = match object_format {
        "sha1" => 40,
        "sha256" => 64,
        _ => bail!("unsupported Git object format"),
    };
    if value.len() != expected_length
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} does not match the repository's Git object format");
    }
    Ok(())
}
