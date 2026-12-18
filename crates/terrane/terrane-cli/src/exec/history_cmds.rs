//! Read-only history and tree inspection command implementations for
//! `terrane`: `diff`, `log`, and `blame`.

use serde_json::{Value, json};
use terrane_sdk::{Rev, TreeChange};

use super::client::{
    CliAuth, ExecOptions, convert_path_segments, convert_rev, convert_view, map_sdk_error,
    open_read_only_client,
};
use super::{CliError, require_store_raw, selected_domain, selected_ref, selected_selector};
use crate::parser::{Failure, Invocation, parse_rev, parse_tree_path, parse_view};

pub(super) async fn cmd_diff(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let old_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing old view argument"))?;
    let new_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing new view argument"))?;
    let old_view = convert_view(
        &parse_view(old_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {old_raw}")))?,
    )?;
    let new_view = convert_view(
        &parse_view(new_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {new_raw}")))?,
    )?;

    let auth = CliAuth::from_invocation(inv)?;
    let client = open_read_only_client(raw_url, &auth, selector.clone(), options).await?;
    let changes = client
        .domain(domain)
        .diff(&old_view, &new_view, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;

    let mut added = 0usize;
    let mut changed = 0usize;
    let mut removed = 0usize;
    for ch in &changes {
        match ch {
            TreeChange::Added { .. } => added += 1,
            TreeChange::Changed { .. } => changed += 1,
            TreeChange::Removed { .. } => removed += 1,
            _ => {}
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
            .filter_map(|ch| match ch {
                TreeChange::Added { path, .. } => {
                    Some(json!({ "kind": "added", "path": path.to_string() }))
                }
                TreeChange::Changed { path, .. } => {
                    Some(json!({ "kind": "changed", "path": path.to_string() }))
                }
                TreeChange::Removed { path } => {
                    Some(json!({ "kind": "removed", "path": path.to_string() }))
                }
                _ => None,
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
        .filter_map(|ch| match ch {
            TreeChange::Added { path, .. } => Some(format!("A {path}")),
            TreeChange::Changed { path, .. } => Some(format!("M {path}")),
            TreeChange::Removed { path } => Some(format!("D {path}")),
            _ => None,
        })
        .collect();
    Ok(lines.join("\n"))
}

pub(super) async fn cmd_log(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let rev = match inv.args.first() {
        Some(raw) => convert_rev(
            &parse_rev(raw)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {raw}")))?,
        )?,
        None => Rev::Ref(selected_ref(inv)?),
    };

    let auth = CliAuth::from_invocation(inv)?;
    let client = open_read_only_client(raw_url, &auth, selector.clone(), options).await?;
    let entries = client
        .domain(domain)
        .log(&rev, None, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        let rows: Vec<Value> = entries
            .iter()
            .map(|c| {
                json!({
                    "commit": c.commit_id.to_string(),
                    "tree": c.tree_id.to_string(),
                    "parents": c.parents.iter().map(ToString::to_string).collect::<Vec<_>>(),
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
            .map(|c| format!("{} {} {} {}", c.commit_id, c.time, c.author, c.message))
            .collect();
        Ok(lines.join("\n"))
    }
}

pub(super) async fn cmd_blame(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let view_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing view argument"))?;
    let path_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing path argument"))?;
    let view = convert_view(
        &parse_view(view_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?,
    )?;
    let rel_parts = parse_tree_path(path_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid tree path: {path_raw}")))?;
    let rel_path = convert_path_segments(&rel_parts)?;

    let auth = CliAuth::from_invocation(inv)?;
    let client = open_read_only_client(raw_url, &auth, selector.clone(), options).await?;
    let blame_res = client
        .domain(domain)
        .blame(&view, &rel_path, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "path": blame_res.path.to_string(),
            "introduced": blame_res.introduced.commit_id.to_string(),
            "author": blame_res.introduced.author,
            "time": blame_res.introduced.time,
            "message": blame_res.introduced.message,
            "carriedBy": blame_res.carried_by.iter().map(ToString::to_string).collect::<Vec<_>>(),
        })
        .to_string())
    } else {
        Ok(format!(
            "{} {} {} {}",
            blame_res.introduced.commit_id,
            blame_res.introduced.time,
            blame_res.introduced.author,
            blame_res.introduced.message
        ))
    }
}
