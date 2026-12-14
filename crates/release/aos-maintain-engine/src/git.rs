//! Candidate patch reconciliation and maintainer-authored Git commits.

use std::path::Path;
use std::process::Output;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::envelope::GitObjectId;
use aos_package_maintenance::plan::PackageUpdatePlanV1;
use aos_package_maintenance::run::PackageUpdateRunV1;
use aos_package_maintenance::workflow::{ActorClass, RunState};

use super::state::{self, StateStore};

/// Verifies and returns the exact retained candidate patch identity.
///
/// # Errors
///
/// Returns an error when materialization evidence is absent or the current
/// worktree diff differs from the retained candidate.
pub(super) fn candidate_digest(
    store: &StateStore,
    run: &PackageUpdateRunV1,
) -> Result<Sha256Digest> {
    let retained = store
        .read_patch(run.run_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run has no retained candidate"))?;
    let retained_digest = Sha256Digest::separated("aos.package-update-patch/v1", &retained);
    let root = Path::new(&run.worktree);
    let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    if !untracked.status.success() || !untracked.stdout.is_empty() {
        bail!("worktree contains untracked files not present in the retained candidate patch");
    }
    let diff = git(
        root,
        &["diff", "--no-ext-diff", "--full-index", "HEAD", "--"],
    )?;
    if !diff.status.success()
        || Sha256Digest::separated("aos.package-update-patch/v1", &diff.stdout) != retained_digest
    {
        bail!("worktree differs from the retained candidate patch");
    }
    Ok(retained_digest)
}

/// Creates or reconciles the exact accepted candidate commit.
///
/// Git uses the maintainer's configured identity and signing policy while
/// repository hooks are disabled for this automation-owned effect.
///
/// # Errors
///
/// Returns an error unless acceptance, patch, branch, base, commit message,
/// resulting commit, and clean-worktree postconditions all match.
pub(super) fn commit_candidate(
    store: &StateStore,
    plan: &PackageUpdatePlanV1,
    run: &mut PackageUpdateRunV1,
) -> Result<GitObjectId> {
    if run.state == RunState::Committed {
        return verified_commit(plan, run);
    }
    if run.state != RunState::CandidateAccepted {
        bail!("run has not been accepted for commit");
    }
    let accepted = run
        .accepted_candidate
        .ok_or_else(|| anyhow::anyhow!("accepted run has no candidate digest"))?;
    let root = Path::new(&run.worktree);
    let head = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    if head != plan.base_commit.value {
        let commit = reconcile_created_commit(plan, run, accepted)?;
        finish_commit(store, run, commit.clone())?;
        return Ok(commit);
    }
    if candidate_digest(store, run)? != accepted {
        bail!("accepted candidate no longer matches the worktree");
    }
    let changed_paths = current_attempt_paths(store, plan, run)?;
    if plan
        .units
        .iter()
        .flat_map(|unit| unit.semantic_mutations.iter())
        .any(|mutation| mutation.owner.starts_with("pkgs/emulation/qemu"))
        || changed_paths
            .iter()
            .any(|path| path.starts_with("pkgs/emulation/qemu"))
    {
        bail!("QEMU-side changes require a human-created legal-name DCO commit");
    }
    let index = git(root, &["diff", "--cached", "--quiet", "--exit-code", "--"])?;
    if !index.status.success() {
        bail!("candidate index is not clean before the commit effect");
    }
    let mut add = aos_proc::git::noninteractive_git(root);
    add.args(["add", "--"]).args(&changed_paths);
    let add_output = aos_proc::run_bounded(add, &aos_proc::CommandLimits::new())
        .map(aos_proc::CommandOutput::into_std_output)
        .context("staging accepted candidate")?;
    if !add_output.status.success() {
        bail!(
            "Git could not stage the accepted candidate: {}",
            bounded_git_error(&add_output)
        );
    }
    let message = if let Ok(unit) = plan.single_unit() {
        format!(
            "pkg: update {} to {}",
            unit.unit_id, unit.target_package_version
        )
    } else {
        format!(
            "pkg: update {} cohort",
            plan.cohort
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("campaign has no cohort identity"))?
        )
    };
    let mut commit_cmd = aos_proc::git::noninteractive_git(root);
    commit_cmd
        .args(["-c", "core.hooksPath=/dev/null", "commit", "-m"])
        .arg(&message);
    let output = aos_proc::run_bounded(commit_cmd, &aos_proc::CommandLimits::new())
        .map(aos_proc::CommandOutput::into_std_output)
        .context("committing accepted candidate")?;
    if !output.status.success() {
        let detail = bounded_git_error(&output);
        restore_unstaged_candidate(root, &changed_paths)?;
        bail!("Git could not commit the accepted candidate: {detail}");
    }
    let commit = reconcile_created_commit(plan, run, accepted)?;
    finish_commit(store, run, commit.clone())?;
    Ok(commit)
}

fn current_attempt_paths(
    store: &StateStore,
    plan: &PackageUpdatePlanV1,
    run: &PackageUpdateRunV1,
) -> Result<Vec<String>> {
    if run.attempt > 0 {
        let repairs = store.read_repair_attempts(run)?;
        if let Some(latest) = repairs.last() {
            return Ok(latest.changed_paths.clone());
        }
    }
    if let Some(materialization) = store.read_materialization(run.run_id.as_str())? {
        return Ok(materialization.changed_paths);
    }
    Ok(plan
        .units
        .iter()
        .flat_map(|unit| unit.semantic_mutations.iter())
        .map(|mutation| mutation.owner.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn restore_unstaged_candidate(root: &Path, paths: &[String]) -> Result<()> {
    let mut reset = aos_proc::git::noninteractive_git(root);
    reset.args(["reset", "--quiet", "HEAD", "--"]).args(paths);
    let output = aos_proc::run_bounded(reset, &aos_proc::CommandLimits::new())
        .map(aos_proc::CommandOutput::into_std_output)
        .context("restoring the candidate index after a failed commit")?;
    if !output.status.success() {
        bail!(
            "Git commit failed and the candidate index could not be restored: {}",
            bounded_git_error(&output)
        );
    }
    Ok(())
}

fn reconcile_created_commit(
    plan: &PackageUpdatePlanV1,
    run: &PackageUpdateRunV1,
    accepted: Sha256Digest,
) -> Result<GitObjectId> {
    let root = Path::new(&run.worktree);
    let branch = git_text(root, &["branch", "--show-current"])?;
    let status = git(root, &["status", "--porcelain=v2", "-z"])?;
    let head = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let diff = git(
        root,
        &[
            "diff",
            "--no-ext-diff",
            "--full-index",
            &plan.base_commit.value,
            &head,
            "--",
        ],
    )?;
    if branch != run.branch
        || !status.status.success()
        || !status.stdout.is_empty()
        || !diff.status.success()
        || Sha256Digest::separated("aos.package-update-patch/v1", &diff.stdout) != accepted
    {
        bail!("candidate commit postconditions do not match the accepted patch");
    }
    let commit = GitObjectId {
        algorithm: plan.base_commit.algorithm,
        value: head,
    };
    commit.validate()?;
    Ok(commit)
}

fn finish_commit(
    store: &StateStore,
    run: &mut PackageUpdateRunV1,
    commit: GitObjectId,
) -> Result<()> {
    run.candidate_commit = Some(commit);
    run.updated_at_unix = state::now_unix()?;
    store.write_run(run)?;
    store.transition(
        run,
        RunState::Committed,
        ActorClass::Maintainer,
        state::now_unix()?,
    )
}

fn verified_commit(plan: &PackageUpdatePlanV1, run: &PackageUpdateRunV1) -> Result<GitObjectId> {
    let expected = run
        .candidate_commit
        .clone()
        .ok_or_else(|| anyhow::anyhow!("committed run has no commit identity"))?;
    let head = git_text(
        Path::new(&run.worktree),
        &["rev-parse", "--verify", "HEAD^{commit}"],
    )?;
    if head != expected.value || expected.algorithm != plan.base_commit.algorithm {
        bail!("worktree HEAD differs from the recorded candidate commit");
    }
    Ok(expected)
}

/// Runs a non-interactive Git command inside `root` and returns trimmed UTF-8 stdout.
///
/// # Errors
///
/// Returns an error if Git fails to spawn, exits non-zero, or emits non-UTF-8 stdout.
pub(crate) fn git_text(root: &Path, arguments: &[&str]) -> Result<String> {
    let output = git(root, arguments)?;
    if !output.status.success() {
        bail!(
            "Git command failed: git {}: {}",
            arguments.join(" "),
            bounded_git_error(&output)
        );
    }
    String::from_utf8(output.stdout)
        .context("Git output is not UTF-8")
        .map(|text| text.trim_end().to_string())
}

/// Reads a single Git configuration value under `root`, returning `Ok(None)` when unset.
///
/// # Errors
///
/// Returns an error if Git fails with a status other than `0` or `1`, or if the
/// configured value is not valid UTF-8.
pub(crate) fn git_config_get(root: &Path, key: &str) -> Result<Option<String>> {
    let output = run_git(root, &["config", "--get", key])?;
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
            bounded_git_error(&output)
        ),
    }
}

fn bounded_git_error(output: &Output) -> String {
    let raw = if !output.stderr.is_empty() {
        String::from_utf8_lossy(&output.stderr)
    } else {
        String::from_utf8_lossy(&output.stdout)
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        format!("exit status {}", output.status)
    } else {
        trimmed.chars().take(2048).collect()
    }
}

/// Runs a non-interactive Git command inside `root` with process-group
/// isolation and bounded output capture.
pub(crate) fn run_git(root: &Path, arguments: &[&str]) -> Result<Output> {
    aos_proc::run_noninteractive_git_bounded(root, arguments, &aos_proc::CommandLimits::new())
        .map(aos_proc::CommandOutput::into_std_output)
        .with_context(|| format!("running git {}", arguments.join(" ")))
}

fn git(root: &Path, arguments: &[&str]) -> Result<Output> {
    run_git(root, arguments)
}
