//! Git worktree diff policy enforcement and recorded patch verification.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::plan::PackageUpdatePlanV1;
use aos_package_maintenance::run::{MaterializationRecordV1, PackageUpdateRunV1};

use super::super::state::StateStore;

const MAX_PATCH_BYTES: usize = 32 * 1024 * 1024;

/// Returns the bounded current base-to-worktree patch for review.
///
/// # Errors
///
/// Returns an error when Git cannot produce the patch or it exceeds the
/// maintenance evidence limit.
pub(in super::super) fn worktree_patch(root: &Path) -> Result<Vec<u8>> {
    let patch = git(root, &["diff", "--no-ext-diff", "--full-index", "--"])?;
    if !patch.status.success() || patch.stdout.len() > MAX_PATCH_BYTES {
        bail!("worktree patch is unavailable or oversized");
    }
    Ok(patch.stdout)
}

pub(super) fn checked_patch(
    root: &Path,
    plan: &PackageUpdatePlanV1,
) -> Result<(Vec<u8>, Vec<String>)> {
    let names = git(root, &["diff", "--name-only", "-z", "--"])?;
    if !names.status.success() {
        bail!("Git could not enumerate the materialized diff");
    }
    let changed_paths = names
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).context("changed path is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    let owners = planned_owners(plan);
    if changed_paths.iter().cloned().collect::<BTreeSet<_>>() != owners {
        bail!("deterministic materialization changed a path outside the plan");
    }
    let summary = git(root, &["diff", "--summary", "--"])?;
    if !summary.status.success() || !summary.stdout.is_empty() {
        bail!("deterministic materialization changed a file mode, kind, or path identity");
    }
    let numstat = git(root, &["diff", "--numstat", "--"])?;
    if !numstat.status.success() || numstat.stdout.windows(2).any(|pair| pair == b"-\t") {
        bail!("binary materialization diffs are forbidden");
    }
    let patch = git(root, &["diff", "--no-ext-diff", "--full-index", "--"])?;
    if !patch.status.success() || patch.stdout.len() > MAX_PATCH_BYTES {
        bail!("materialization patch is unavailable or oversized");
    }
    Ok((patch.stdout, changed_paths))
}

pub(super) fn checked_adopted_patch(
    root: &Path,
    plan: &PackageUpdatePlanV1,
) -> Result<(Vec<u8>, Vec<String>)> {
    let owners = planned_owners(plan);
    let owner_dirs = planned_owner_dirs(&owners);

    let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    if !untracked.status.success() {
        bail!("Git could not enumerate untracked worktree files");
    }
    let untracked_paths = untracked
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).context("untracked path is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    for path in &untracked_paths {
        if !is_allowed_adopted_path(path, &owners, &owner_dirs) || owners.contains(path) {
            bail!(
                "worktree contains an untracked file outside the allowed package patch scope: {path}"
            );
        }
        let full = root.join(path);
        let metadata = full
            .symlink_metadata()
            .with_context(|| format!("inspecting untracked patch file {path}"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("untracked patch file is not a regular non-symlink file: {path}");
        }
    }
    if !untracked_paths.is_empty() {
        let mut add = Command::new("git");
        add.arg("-C")
            .arg(root)
            .args(["add", "-N", "--"])
            .args(&untracked_paths)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
        let output = add
            .output()
            .context("recording intent-to-add for new package patch files")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Git could not register new package patch files: {}",
                stderr.trim()
            );
        }
    }

    let names = git(root, &["diff", "--name-only", "-z", "HEAD", "--"])?;
    if !names.status.success() {
        bail!("Git could not enumerate the adopted worktree diff");
    }
    let changed_paths = names
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).context("changed path is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    if changed_paths.is_empty() {
        bail!("worktree contains no changes to adopt");
    }
    for path in &changed_paths {
        if !is_allowed_adopted_path(path, &owners, &owner_dirs) {
            bail!("maintainer edits touch a path outside the unit's package directory: {path}");
        }
    }

    let summary = git(root, &["diff", "--summary", "HEAD", "--"])?;
    if !summary.status.success() {
        bail!("Git could not summarize the adopted worktree diff");
    }
    validate_adopted_summary(&summary.stdout, &owners, &owner_dirs)?;

    let numstat = git(root, &["diff", "--numstat", "HEAD", "--"])?;
    if !numstat.status.success() || numstat.stdout.windows(2).any(|pair| pair == b"-\t") {
        bail!("binary worktree diffs are forbidden");
    }
    let patch = git(
        root,
        &["diff", "--no-ext-diff", "--full-index", "HEAD", "--"],
    )?;
    if !patch.status.success() || patch.stdout.len() > MAX_PATCH_BYTES {
        bail!("adopted worktree patch is unavailable or oversized");
    }
    Ok((patch.stdout, changed_paths))
}

fn planned_owners(plan: &PackageUpdatePlanV1) -> BTreeSet<String> {
    plan.units
        .iter()
        .flat_map(|unit| unit.semantic_mutations.iter())
        .map(|mutation| mutation.owner.clone())
        .collect()
}

pub(super) fn planned_owner_dirs(owners: &BTreeSet<String>) -> BTreeSet<String> {
    owners
        .iter()
        .filter_map(|owner| {
            Path::new(owner)
                .parent()
                .and_then(|parent| parent.to_str())
                .filter(|dir| !dir.is_empty() && dir.starts_with("pkgs"))
                .map(str::to_string)
        })
        .collect()
}

pub(super) fn is_allowed_adopted_path(
    relative: &str,
    owners: &BTreeSet<String>,
    owner_dirs: &BTreeSet<String>,
) -> bool {
    let path = Path::new(relative);
    if relative.is_empty()
        || !relative.starts_with("pkgs/")
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::CurDir
                    | std::path::Component::RootDir
            )
        })
    {
        return false;
    }

    if owners.contains(relative) {
        return true;
    }

    let is_patch = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| matches!(ext, "patch" | "diff"));
    if !is_patch {
        return false;
    }

    owner_dirs.iter().any(|dir| {
        let prefix = format!("{dir}/");
        relative.starts_with(&prefix)
    })
}

pub(super) fn validate_adopted_summary(
    summary: &[u8],
    owners: &BTreeSet<String>,
    owner_dirs: &BTreeSet<String>,
) -> Result<()> {
    let text = std::str::from_utf8(summary).context("Git diff summary is not UTF-8")?;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let path = line
            .strip_prefix("create mode 100644 ")
            .or_else(|| line.strip_prefix("delete mode 100644 "));
        match path {
            Some(path)
                if !owners.contains(path) && is_allowed_adopted_path(path, owners, owner_dirs) => {}
            _ => {
                bail!(
                    "adopted worktree changed a file mode, kind, or disallowed path identity: {line}"
                );
            }
        }
    }
    Ok(())
}

pub(super) fn ensure_clean_base(
    root: &Path,
    plan: &PackageUpdatePlanV1,
    branch: &str,
) -> Result<()> {
    let status = git(root, &["status", "--porcelain=v2", "-z"])?;
    let head = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let current_branch = git_text(root, &["branch", "--show-current"])?;
    if !status.status.success()
        || !status.stdout.is_empty()
        || head != plan.base_commit.value
        || current_branch != branch
    {
        bail!("worktree contains unrecorded changes or no longer matches the plan base");
    }
    Ok(())
}

pub(super) fn verified_record(
    store: &StateStore,
    run: &PackageUpdateRunV1,
) -> Result<MaterializationRecordV1> {
    let record = store
        .read_materialization(run.run_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run state has no matching materialization evidence"))?;
    verify_recorded_patch(Path::new(&run.worktree), &record)?;
    Ok(record)
}

pub(super) fn verify_recorded_patch(root: &Path, record: &MaterializationRecordV1) -> Result<()> {
    let patch = git(root, &["diff", "--no-ext-diff", "--full-index", "--"])?;
    if !patch.status.success()
        || Sha256Digest::separated("aos.package-update-patch/v1", &patch.stdout)
            != record.patch_digest
    {
        bail!("worktree diff no longer matches the recorded deterministic attempt");
    }
    Ok(())
}

pub(super) fn git_text(root: &Path, arguments: &[&str]) -> Result<String> {
    let output = git(root, arguments)?;
    if !output.status.success() {
        bail!("Git command failed: git {}", arguments.join(" "));
    }
    String::from_utf8(output.stdout)
        .context("Git output is not UTF-8")
        .map(|text| text.trim_end().to_string())
}

pub(super) fn git(root: &Path, arguments: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .with_context(|| format!("running git {}", arguments.join(" ")))
}
