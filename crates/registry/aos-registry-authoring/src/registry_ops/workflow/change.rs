//! Git-backed Hub change-request listing, review, and signed promotion (`apr change`).

use std::path::Path;

use anyhow::{Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;

use crate::ChangeCommand;
use crate::registry_ops::channels::{CHANGE_ID_TRAILER, HUB_CHANGES_NS};
use crate::registry_ops::config::{registry_dir, resolve_registry_name};
use crate::registry_ops::git::{
    commit_staged_registry, current_git_branch, current_git_head, diff_text, fetch_refspecs,
    is_ancestor, list_refs, log_commits, push_branch, refresh_registry_object_store,
    reset_worktree_to_tree, rev_parse_oid,
};
use crate::registry_ops::signing::resolve_producer_signing_key;

use super::workspace::git_ref_exists;

/// Dispatch the `apr change` subcommands for git-backed change requests.
///
/// A hub commits web edits to committed config as change requests under
/// `refs/hub/changes/<id>`, signed by a non-roster draft-signing key. These
/// subcommands let a maintainer review and **promote** them locally:
///
/// - `list` fetches the remote's `refs/hub/changes/*` and lists each draft.
/// - `show` fetches one draft and diffs it against the current branch HEAD.
/// - `merge` fetches one draft, verifies it is a fast-forward of HEAD, replays
///   its tree as a new commit re-signed with a roster key, and pushes — the
///   draft (hub-signed, non-roster) becomes roster-signed state consumers
///   accept. The hub's draft-signing key is **not** a roster key, so a draft
///   never verifies for consumers until this promotion.
///
/// # Errors
///
/// Returns an error on a missing registry/clone, a fetch/push failure, an
/// unknown change id, a non-fast-forwardable draft, a missing signing key, or
/// any underlying git failure.
pub async fn run_change(
    config: &ApmConfig,
    command: &ChangeCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        ChangeCommand::List { registry } => change_list(config, registry.as_deref(), printer).await,
        ChangeCommand::Show { id, stat, registry } => {
            change_show(config, id, *stat, registry.as_deref(), printer).await
        }
        ChangeCommand::Merge {
            id,
            key,
            key_id,
            registry,
        } => {
            change_merge(
                config,
                id,
                key.as_deref(),
                key_id.as_deref(),
                registry.as_deref(),
                printer,
            )
            .await
        }
    }
}

/// Fetch the remote's `refs/hub/changes/*` into the local clone, mirroring them
/// under the same namespace.
fn fetch_change_refs(dir: &Path) -> Result<()> {
    let refspec = format!("+{HUB_CHANGES_NS}*:{HUB_CHANGES_NS}*");
    fetch_refspecs(dir, "origin", &[refspec.as_str()])
}

/// The local ref path for change request `id`.
fn change_ref(id: &str) -> String {
    format!("{HUB_CHANGES_NS}{id}")
}

/// One change request discovered in the local `refs/hub/changes/*` mirror.
struct DiscoveredChange {
    id: String,
    commit: String,
    summary: String,
    change_id_trailer: Option<String>,
}

/// List the change requests mirrored under `refs/hub/changes/*`.
fn discover_changes(dir: &Path) -> Result<Vec<DiscoveredChange>> {
    let mut out = Vec::new();
    for entry in list_refs(dir, &[HUB_CHANGES_NS])? {
        let id = entry
            .refname
            .strip_prefix(HUB_CHANGES_NS)
            .unwrap_or(&entry.refname)
            .to_string();
        let body = log_commits(dir, Some(&entry.oid), None, Some(1))
            .ok()
            .and_then(|mut commits| commits.pop())
            .map(|commit| commit.message)
            .unwrap_or_default();
        let change_id_trailer = body.lines().find_map(|line| {
            line.trim()
                .strip_prefix(&format!("{CHANGE_ID_TRAILER}:"))
                .map(|rest| rest.trim().to_string())
        });
        out.push(DiscoveredChange {
            id,
            commit: entry.oid,
            summary: entry.subject,
            change_id_trailer,
        });
    }
    Ok(out)
}

/// `apr change list` — fetch and list the registry's open change requests.
async fn change_list(config: &ApmConfig, registry: Option<&str>, printer: &Printer) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    fetch_change_refs(&dir)?;
    let changes = discover_changes(&dir)?;

    if printer.mode() == OutputMode::Json {
        let rows: Vec<_> = changes
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "commit": c.commit,
                    "summary": c.summary,
                    "change_id": c.change_id_trailer,
                })
            })
            .collect();
        printer.json(&serde_json::json!({ "change_requests": rows }));
        return Ok(());
    }
    if changes.is_empty() {
        printer.info("No open change requests.");
        return Ok(());
    }
    for change in &changes {
        printer.plain(&format!(
            "{}  {}  {}",
            short_commit(&change.commit),
            change.id,
            change.summary
        ));
    }
    Ok(())
}

/// `apr change show <id>` — diff a change request vs the current branch HEAD.
async fn change_show(
    config: &ApmConfig,
    id: &str,
    stat: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    fetch_change_refs(&dir)?;
    let reference = change_ref(id);
    if !git_ref_exists(&dir, &reference)? {
        bail!("no change request '{id}' (looked for {reference})");
    }
    let output = diff_text(&dir, Some(("HEAD", reference.as_str())), stat)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "id": id,
            "ref": reference,
            "stat": stat,
            "clean": output.is_empty(),
            "output": output,
        }));
        return Ok(());
    }
    if output.is_empty() {
        printer.info("Change request matches the current branch (no diff).");
    } else {
        printer.plain(&output);
    }
    Ok(())
}

/// `apr change merge <id>` — promote a change request onto the tracked branch.
///
/// Fetches the draft, verifies it is a fast-forward of the current HEAD (so its
/// tree cleanly replaces the branch tip), replays its tree as a new commit
/// re-signed with the maintainer's roster key, refreshes the static object
/// store, and pushes. The promotion turns a non-roster, hub-signed draft into
/// roster-signed state consumers accept.
async fn change_merge(
    config: &ApmConfig,
    id: &str,
    key: Option<&str>,
    key_id: Option<&str>,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    fetch_change_refs(&dir)?;
    let reference = change_ref(id);
    if !git_ref_exists(&dir, &reference)? {
        bail!("no change request '{id}' (looked for {reference})");
    }

    // The draft must be a fast-forward of HEAD: the current tip is an ancestor
    // of the draft, so replaying its tree is an unambiguous promotion (not a
    // merge). A stale draft (HEAD moved on past its base) is rejected.
    if !is_ancestor(&dir, "HEAD", &reference)? {
        bail!(
            "change request '{id}' is not a fast-forward of the current branch HEAD; \
             it was branched from an older commit — re-create the change against the \
             current tip before merging"
        );
    }

    // Show the diff so the maintainer reviews exactly what they are signing.
    let diff = diff_text(&dir, Some(("HEAD", reference.as_str())), false)?;
    if !diff.is_empty() {
        printer.plain(&diff);
    }

    // Resolve the roster signing key (the same producer signing path the rest
    // of `apr` uses).
    let signing_key = resolve_producer_signing_key(config, &dir, &registry_name, key, key_id)?;

    // The diff above is the whole point of a preview here, so the dry run stops
    // only once the maintainer has seen exactly what promoting would sign.
    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would promote change request '{id}' into '{}' of registry '{registry_name}', \
             re-signed with {}",
            current_git_branch(&dir)?,
            signing_key.path()
        ));
        printer.info("Dry run: nothing was committed or pushed.");
        return Ok(());
    }

    // Replay the draft's tree onto the working tree + index, then commit it as a
    // fresh, roster-signed child of HEAD (a cherry-pick of the change).
    let change_commit = rev_parse_oid(&dir, &reference)?;
    reset_worktree_to_tree(&dir, &change_commit)?;
    let subject = log_commits(&dir, Some(&reference), None, Some(1))?
        .into_iter()
        .next()
        .map(|commit| commit.subject)
        .unwrap_or_default();
    let message = format!("{subject}\n\npromoted from change request {id}");
    commit_staged_registry(&dir, &message, Some(signing_key.path()))?;

    // Refresh the dumb-HTTP object store so the new commit is fetchable, then
    // push the branch.
    refresh_registry_object_store(&dir)?;
    let branch = current_git_branch(&dir)?;
    push_branch(&dir, "origin", Some(&branch), false)?;

    let new_commit = current_git_head(&dir)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "id": id,
            "branch": branch,
            "commit": new_commit,
            "promoted_from": change_commit,
        }));
        return Ok(());
    }
    printer.info(&format!(
        "Promoted change request {id} as {} on {branch} (pushed).",
        short_commit(&new_commit)
    ));
    Ok(())
}

fn short_commit(commit: &str) -> &str {
    aos_core::text::truncate_chars(commit, 12)
}

#[cfg(test)]
mod tests {
    use super::short_commit;

    #[test]
    fn short_commit_truncates_multibyte_utf8_without_panicking() {
        // 11 ASCII bytes followed by a multi-byte UTF-8 character straddling byte 12.
        let multibyte = "12345678901éabcdef";
        assert_eq!(short_commit(multibyte), "12345678901é");

        let emoji = "🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀";
        assert_eq!(short_commit(emoji), "🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀");
        assert_eq!(short_commit("short"), "short");
    }
}
