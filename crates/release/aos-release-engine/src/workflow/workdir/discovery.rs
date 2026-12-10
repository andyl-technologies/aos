//! Work-directory discovery, activity classification, and implicit selection.

use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::plan::ReleasePlan;

use crate::capture;

use super::{ReleaseIndex, WorkDir};

/// Implicit `--work` selection policy when `--work` is omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SelectionMode {
    /// Mutating operations require a single unambiguous active release.
    ActiveOnly,
    /// Read-only inspection selects the sole active release, or falls back to
    /// the newest completed release when no active release exists.
    ReadOnly,
}

/// Lifecycle classification of a discovered release work directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ReleaseActivity {
    /// Non-complete, non-failed release (or unreadable state treated conservatively as active).
    Active(String),
    /// Every planned destination has completed.
    Completed,
    /// Terminal failure recorded in the journal.
    Failed,
}

/// One discovered release directory under `work_root`.
#[derive(Clone, Debug)]
pub(crate) struct DiscoveredRelease {
    /// Work directory root.
    pub(crate) work: WorkDir,
    /// Parsed `release.toml` index.
    pub(crate) index: ReleaseIndex,
    /// Active, completed, or failed classification.
    pub(crate) activity: ReleaseActivity,
}

/// Discovers every release directory under `work_root`, sorted newest first.
///
/// Missing `work_root` returns an empty list. Each release is classified as
/// active, completed, or failed from its plan and newest journal.
///
/// # Errors
/// Returns an error when `work_root` exists but cannot be read, or when a
/// discovered `release.toml` is malformed.
pub(crate) fn discover_releases(work_root: &Path) -> Result<Vec<DiscoveredRelease>> {
    let entries = match fs::read_dir(work_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("reading work root {}", work_root.display()));
        }
    };
    let mut releases = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let work = WorkDir::new(&path)?;
        if !work.index_path().is_file() {
            continue;
        }
        let index = work
            .read_index()
            .with_context(|| format!("reading {}", work.index_path().display()))?;
        let activity = classify_activity(&work);
        releases.push(DiscoveredRelease {
            work,
            index,
            activity,
        });
    }
    releases.sort_by(|left, right| {
        right
            .index
            .created_at
            .cmp(&left.index.created_at)
            .then_with(|| right.work.root().cmp(left.work.root()))
    });
    Ok(releases)
}

/// Classifies one release directory as active, completed, or failed.
fn classify_activity(work: &WorkDir) -> ReleaseActivity {
    let Ok(plan_bytes) = capture::control_file(&work.plan(), "release plan") else {
        return ReleaseActivity::Active("unplanned".to_owned());
    };
    let Ok(plan) = canonical::from_slice::<ReleasePlan>(&plan_bytes, "release plan") else {
        return ReleaseActivity::Active("unreadable plan".to_owned());
    };
    match work.latest_journal(&plan) {
        Ok(Some((_, journal))) => {
            if journal.summary.is_failed() {
                ReleaseActivity::Failed
            } else if journal.summary.is_complete(&plan) {
                ReleaseActivity::Completed
            } else {
                ReleaseActivity::Active(journal.summary.global.to_string())
            }
        }
        Ok(None) => ReleaseActivity::Active("planned".to_owned()),
        Err(_) => ReleaseActivity::Active("journal error".to_owned()),
    }
}

/// Selects a release implicitly when `--work` is omitted, failing closed if
/// more than one active release exists.
pub(super) fn select_implicit(work_root: &Path, mode: SelectionMode) -> Result<WorkDir> {
    let discovered = discover_releases(work_root)?;
    let active: Vec<&DiscoveredRelease> = discovered
        .iter()
        .filter(|entry| matches!(entry.activity, ReleaseActivity::Active(_)))
        .collect();

    if active.len() > 1 {
        let mut lines = vec![format!(
            "multiple active releases exist under {}; pass --work <DIR> to choose one explicitly:",
            work_root.display()
        )];
        for entry in &active {
            let state = match &entry.activity {
                ReleaseActivity::Active(label) => label.as_str(),
                ReleaseActivity::Completed => "complete",
                ReleaseActivity::Failed => "failed",
            };
            lines.push(format!(
                "  - {} ({state}, created {}): --work {}",
                entry.index.release_id,
                entry.index.created_at,
                entry.work.root().display()
            ));
        }
        bail!("{}", lines.join("\n"));
    }

    if let Some(sole) = active.first() {
        return Ok(sole.work.clone());
    }

    if mode == SelectionMode::ReadOnly
        && let Some(completed) = discovered
            .iter()
            .find(|entry| entry.activity == ReleaseActivity::Completed)
    {
        return Ok(completed.work.clone());
    }

    if discovered.is_empty() {
        bail!(
            "no release under {}; run aos maintain release new or pass --work <DIR>",
            work_root.display()
        );
    }
    bail!(
        "no active release under {} ({} completed/failed release(s) retained); \
         run aos maintain release list, start a new release with aos maintain release new, \
         or pass --work <DIR>",
        work_root.display(),
        discovered.len()
    )
}
