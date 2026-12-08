//! Read-only history and tree inspection command implementations for
//! `terrane`: `diff`, `log`, and `blame`.

use std::collections::{BTreeSet, VecDeque};

use serde_json::{Value, json};
use terrane_core::algebra::{Change, diff as diff_trees};
use terrane_core::base::Digest;
use terrane_core::ident::format_digest;
use terrane_core::refs::RefTarget;
use terrane_format::commit::StoredCommit;
use terrane_jobs::pack_cache::GatewayPackCache;

use super::store::{
    AuthCreds, StoreHandle, build_commit_history_trees, load_commit_obj, resolve_rev_commit,
    resolve_view_tree,
};
use super::{CliError, render_path_bytes, require_store_raw, selected_domain, selected_ref};
use crate::parser::{Failure, Invocation, Rev, parse_rev, parse_tree_path, parse_view};

pub(super) async fn cmd_diff(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let old_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing old view argument"))?;
    let new_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing new view argument"))?;
    let old_view = parse_view(old_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {old_raw}")))?;
    let new_view = parse_view(new_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {new_raw}")))?;

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let objects = store.load_all_objects(&domain).await?;
    let (_, old_tree) = resolve_view_tree(&store, &domain, &objects, &old_view).await?;
    let (_, new_tree) = resolve_view_tree(&store, &domain, &objects, &new_view).await?;

    let changes = diff_trees(&old_tree, &new_tree);
    let mut added = 0usize;
    let mut changed = 0usize;
    let mut removed = 0usize;
    for ch in &changes {
        match ch {
            Change::Added { .. } => added += 1,
            Change::Changed { .. } => changed += 1,
            Change::Removed { .. } => removed += 1,
        }
    }

    if inv.has_flag("json") {
        if inv.has_flag("stat") {
            return Ok(json!({
                "added": added,
                "changed": changed,
                "removed": removed,
                "total": changes.len(),
            })
            .to_string());
        }
        let rows: Vec<Value> = changes
            .iter()
            .map(|ch| match ch {
                Change::Added { path, .. } => {
                    json!({ "kind": "added", "path": render_path_bytes(path) })
                }
                Change::Changed { path, .. } => {
                    json!({ "kind": "changed", "path": render_path_bytes(path) })
                }
                Change::Removed { path } => {
                    json!({ "kind": "removed", "path": render_path_bytes(path) })
                }
            })
            .collect();
        return Ok(json!({ "changes": rows }).to_string());
    }

    if inv.has_flag("stat") {
        return Ok(format!(
            "{} added, {} changed, {} removed ({} total)",
            added,
            changed,
            removed,
            changes.len()
        ));
    }

    let lines: Vec<String> = changes
        .iter()
        .map(|ch| match ch {
            Change::Added { path, .. } => format!("A {}", render_path_bytes(path)),
            Change::Changed { path, .. } => format!("M {}", render_path_bytes(path)),
            Change::Removed { path } => format!("D {}", render_path_bytes(path)),
        })
        .collect();
    Ok(lines.join("\n"))
}

pub(super) async fn cmd_log(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let rev = match inv.args.first() {
        Some(raw) => parse_rev(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {raw}")))?,
        None => Rev::Ref(selected_ref(inv)?),
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;

    if let StoreHandle::Gateway { client, .. } = &store {
        let Rev::Ref(ref_name) = &rev else {
            return Err(CliError::new(
                Failure::Usage,
                "`terrane log` against an HTTP gateway requires a ref name",
            ));
        };
        let (mut records, _now) = client
            .get_log(&domain, ref_name, 1)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        records.sort_by_key(|rec| std::cmp::Reverse(rec.seq));

        if inv.has_flag("json") {
            let rows: Vec<Value> = records
                .iter()
                .filter_map(|rec| match rec.target {
                    RefTarget::Commit(cid) => Some(json!({
                        "seq": rec.seq,
                        "epoch": rec.epoch,
                        "commit": format_digest(&cid),
                    })),
                    RefTarget::Deleted => None,
                })
                .collect();
            return Ok(json!({ "commits": rows }).to_string());
        }

        let lines: Vec<String> = records
            .iter()
            .filter_map(|rec| match rec.target {
                RefTarget::Commit(cid) => Some(format!("seq={} {}", rec.seq, format_digest(&cid))),
                RefTarget::Deleted => None,
            })
            .collect();
        return Ok(lines.join("\n"));
    }

    let objects = store.load_all_objects(&domain).await?;
    let head = resolve_rev_commit(&store, &domain, &rev).await?;

    let mut entries: Vec<(Digest, StoredCommit)> = Vec::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(head);
    queue.push_back(head);
    while let Some(cid) = queue.pop_front() {
        if let Ok(commit) = load_commit_obj(&objects, &cid) {
            for &p in &commit.parents {
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
            entries.push((cid, commit));
        }
    }
    entries.sort_by(|a, b| b.1.time.cmp(&a.1.time).then_with(|| a.0.cmp(&b.0)));

    if inv.has_flag("json") {
        let rows: Vec<Value> = entries
            .iter()
            .map(|(cid, c)| {
                json!({
                    "commit": format_digest(cid),
                    "tree": format_digest(&c.tree),
                    "parents": c.parents.iter().map(format_digest).collect::<Vec<_>>(),
                    "author": c.author,
                    "time": c.time,
                    "message": c.message,
                })
            })
            .collect();
        Ok(json!({ "commits": rows }).to_string())
    } else {
        let lines: Vec<String> = entries
            .iter()
            .map(|(cid, c)| {
                format!(
                    "{} {} {} {}",
                    format_digest(cid),
                    c.time,
                    c.author,
                    c.message
                )
            })
            .collect();
        Ok(lines.join("\n"))
    }
}

pub(super) async fn cmd_blame(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let view_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing view argument"))?;
    let path_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing path argument"))?;
    let view = parse_view(view_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?;
    let rel_parts = parse_tree_path(path_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid tree path: {path_raw}")))?;

    let mut full_path: Vec<Vec<u8>> = view.subdir.clone();
    full_path.extend(rel_parts);

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let objects = store.load_all_objects(&domain).await?;
    let head_cid = resolve_rev_commit(&store, &domain, &view.rev).await?;
    let history = build_commit_history_trees(&objects, &head_cid)?;

    let blame_res = history
        .blame(|tree, p| tree.lookup(p).cloned(), &head_cid, &full_path)
        .ok_or_else(|| {
            CliError::new(
                Failure::NotFound,
                format!(
                    "path `{}` not found at {}",
                    render_path_bytes(&full_path),
                    format_digest(&head_cid)
                ),
            )
        })?;
    let intro_commit = load_commit_obj(&objects, &blame_res.introduced)?;

    if inv.has_flag("json") {
        Ok(json!({
            "path": render_path_bytes(&full_path),
            "introduced": format_digest(&blame_res.introduced),
            "author": intro_commit.author,
            "time": intro_commit.time,
            "message": intro_commit.message,
            "carriedBy": blame_res.carried_by.iter().map(format_digest).collect::<Vec<_>>(),
        })
        .to_string())
    } else {
        Ok(format!(
            "{} {} {} {}",
            format_digest(&blame_res.introduced),
            intro_commit.time,
            intro_commit.author,
            intro_commit.message
        ))
    }
}
