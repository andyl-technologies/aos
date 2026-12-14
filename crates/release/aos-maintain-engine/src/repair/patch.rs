//! Repair patch validation, disposable-view application, and worktree diff checks.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_fs::{AtomicWriteOptions, CustodyPolicy, OpenRegularOptions, RegularReadOptions};

use crate::git::run_git;

const MAX_CONTEXT_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CANDIDATE_PATCH_BYTES: usize = 32 * 1024 * 1024;

pub(super) fn validate_proposal_patch(patch: &str, allowed: &BTreeSet<String>) -> Result<()> {
    if patch.is_empty()
        || patch.len() > aos_package_maintenance::agent::MAX_AGENT_PATCH_BYTES
        || patch.bytes().any(|byte| byte == 0)
        || patch.contains("GIT binary patch")
        || patch.contains("Binary files ")
        || patch.lines().any(|line| {
            line.starts_with("new file mode ")
                || line.starts_with("deleted file mode ")
                || line.starts_with("old mode ")
                || line.starts_with("new mode ")
                || line.starts_with("rename from ")
                || line.starts_with("rename to ")
                || line.starts_with("similarity index ")
        })
    {
        bail!("repair proposal is empty, oversized, binary, or changes path identity");
    }
    let mut paths = BTreeSet::new();
    for line in patch.lines().filter(|line| line.starts_with("diff --git ")) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 4
            || !fields[2].starts_with("a/")
            || !fields[3].starts_with("b/")
            || fields[2][2..] != fields[3][2..]
        {
            bail!("repair proposal has an invalid diff header");
        }
        paths.insert(fields[2][2..].to_string());
    }
    if paths.is_empty() || paths != *allowed {
        bail!("repair proposal changes a path outside its exact writable scope");
    }
    for line in patch.lines().filter_map(|line| line.strip_prefix('+')) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("nixpkgs")
            || lower.contains("/usr/bin/env")
            || lower.contains("/bin/bash")
            || lower.contains("/bin/sh")
            || lower.contains("docheck = false")
            || lower.contains("networking = true")
        {
            bail!("repair proposal introduces a forbidden build or test pattern");
        }
    }
    Ok(())
}

pub(super) fn apply_in_disposable_view(
    root: &Path,
    scratch: &Path,
    patch: &str,
    allowed: &BTreeSet<String>,
) -> Result<Vec<u8>> {
    if allowed.len() != 1 {
        bail!("the initial repair gateway supports exactly one owner path");
    }
    let view = scratch.join("apply-view");
    secure_directory(&view)?;
    let owner = allowed
        .first()
        .ok_or_else(|| anyhow::anyhow!("repair writable scope is empty"))?;
    let source = read_context_file(&root.join(owner))?;
    let destination = view.join(owner);
    aos_fs::write_atomic(
        &destination,
        &source,
        AtomicWriteOptions::new().mode(0o600).create_parents(true),
    )
    .with_context(|| format!("staging disposable repair view {}", destination.display()))?;
    run_git_apply(&view, patch, true)?;
    run_git_apply(&view, patch, false)?;
    let updated = read_context_file(&destination)?;
    let text = std::str::from_utf8(&updated).context("repair output is not UTF-8")?;
    if !rnix::parse(text).errors().is_empty() {
        bail!("repair output is not valid Nix syntax");
    }
    Ok(source)
}

fn run_git_apply(view: &Path, patch: &str, check: bool) -> Result<()> {
    let mut command = aos_proc::git::hermetic_git(view);
    command.args(["apply", "--whitespace=error-all"]);
    if check {
        command.arg("--check");
    }
    command.arg("-");
    let limits = aos_proc::CommandLimits::new()
        .timeout(Duration::from_secs(60))
        .stdin(patch.as_bytes());
    let output =
        aos_proc::run_bounded(command, &limits).context("running repair patch validator")?;
    if !output.status.success() {
        bail!("repair proposal does not apply exactly to its disposable view");
    }
    Ok(())
}

pub(super) fn validate_cumulative_diff(root: &Path, allowed: &BTreeSet<String>) -> Result<()> {
    let changed = changed_paths(root)?.into_iter().collect::<BTreeSet<_>>();
    if changed != *allowed {
        bail!("repair changed a path outside the approved owner scope");
    }
    let summary = run_git(root, &["diff", "--summary", "--"])?;
    let numstat = run_git(root, &["diff", "--numstat", "--"])?;
    if !summary.status.success()
        || !summary.stdout.is_empty()
        || !numstat.status.success()
        || numstat.stdout.windows(2).any(|pair| pair == b"-\t")
    {
        bail!("repair changed a file mode, kind, identity, or binary content");
    }
    Ok(())
}

pub(super) fn changed_paths(root: &Path) -> Result<Vec<String>> {
    let output = run_git(root, &["diff", "--name-only", "-z", "--"])?;
    if !output.status.success() {
        bail!("Git could not enumerate the repaired candidate");
    }
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8(part.to_vec()).context("changed path is not UTF-8"))
        .collect()
}

pub(super) fn cumulative_patch(root: &Path) -> Result<Vec<u8>> {
    let output = run_git(root, &["diff", "--no-ext-diff", "--full-index", "--"])?;
    if !output.status.success() || output.stdout.len() > MAX_CANDIDATE_PATCH_BYTES {
        bail!("cumulative candidate patch is unavailable or oversized");
    }
    Ok(output.stdout)
}

pub(super) fn read_context_file(path: &Path) -> Result<Vec<u8>> {
    let max_bytes = usize::try_from(MAX_CONTEXT_FILE_BYTES).unwrap_or(usize::MAX);
    aos_fs::read_regular(path, RegularReadOptions::nofollow(max_bytes)).map_err(|error| match error
    {
        aos_fs::FsError::NotRegularFile | aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!("repair context file is unsafe or oversized")
        }
        other => {
            anyhow::Error::new(other).context(format!("reading repair context {}", path.display()))
        }
    })
}

pub(super) fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let file =
        aos_fs::open_regular(path, OpenRegularOptions::nofollow()).map_err(
            |error| match error {
                aos_fs::FsError::NotRegularFile => {
                    anyhow::anyhow!("repair destination is not a regular non-symlink file")
                }
                other => anyhow::Error::new(other)
                    .context(format!("opening repair destination {}", path.display())),
            },
        )?;
    let mode = file.metadata()?.permissions().mode() & 0o7777;
    drop(file);
    aos_fs::write_atomic(path, bytes, AtomicWriteOptions::new().mode(mode))
        .with_context(|| format!("atomically replacing {}", path.display()))?;
    Ok(())
}

pub(super) fn secure_directory(path: &Path) -> Result<()> {
    aos_fs::open_private_dir(
        path,
        CustodyPolicy::system_or_user_private()
            .create_missing(true)
            .enforce_leaf_mode(true),
    )
    .with_context(|| format!("securing repair scratch directory {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn patch_gateway_rejects_scope_escape_and_forbidden_builds() {
        let allowed = BTreeSet::from(["pkgs/test.nix".to_string()]);
        let escaped = "diff --git a/pkgs/test.nix b/pkgs/other.nix\n";
        assert!(validate_proposal_patch(escaped, &allowed).is_err());
        let forbidden = "diff --git a/pkgs/test.nix b/pkgs/test.nix\n--- a/pkgs/test.nix\n+++ b/pkgs/test.nix\n@@ -1 +1 @@\n-old\n+import <nixpkgs> {}\n";
        assert!(validate_proposal_patch(forbidden, &allowed).is_err());
        let disabled_checks = "diff --git a/pkgs/test.nix b/pkgs/test.nix\n--- a/pkgs/test.nix\n+++ b/pkgs/test.nix\n@@ -1 +1 @@\n-doCheck = true;\n+doCheck = false;\n";
        assert!(validate_proposal_patch(disabled_checks, &allowed).is_err());
    }

    #[test]
    fn disposable_gateway_applies_without_git_metadata() -> Result<()> {
        let repository = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let owner = "pkgs/test.nix";
        let path = repository.path().join(owner);
        fs::create_dir_all(
            path.parent()
                .ok_or_else(|| anyhow::anyhow!("fixture owner has no parent"))?,
        )?;
        fs::write(&path, b"{ value = \"old\"; }\n")?;
        let patch = "diff --git a/pkgs/test.nix b/pkgs/test.nix\nindex 0000000..1111111 100644\n--- a/pkgs/test.nix\n+++ b/pkgs/test.nix\n@@ -1 +1 @@\n-{ value = \"old\"; }\n+{ value = \"new\"; }\n";
        let allowed = BTreeSet::from([owner.to_string()]);

        let original =
            apply_in_disposable_view(repository.path(), scratch.path(), patch, &allowed)?;

        assert_eq!(original, b"{ value = \"old\"; }\n");
        assert_eq!(
            fs::read(scratch.path().join("apply-view").join(owner))?,
            b"{ value = \"new\"; }\n"
        );
        assert!(!scratch.path().join("apply-view/.git").exists());
        Ok(())
    }
}
