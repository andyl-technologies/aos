//! Snapshots, Nix store roots, host/Terrane attachments, and build-cache handlers.
//!
//! Handles `snapshot`, `restore`, `snapshot-delete`, `snapshots`, `roots`,
//! `attach`, `detach`, and `cache-clear`.

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use aos_sandbox_core::authz::Response;
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::layout::{Item, sandbox_dir};
use aos_sandbox_core::lifecycle::Op;
use aos_sandbox_core::report::AuditRecord;
use aos_sandbox_core::spec::{AttachSource, Attachment};
use aos_sandbox_core::wire::WireResult;
use serde_json::{Value, json};

use crate::ipc::write_json_frame;
use crate::state::{LoadedSandbox, list_named_entries, list_sandboxes, write_spec};

use super::context::{LockMode, RequestCtx, owner_refusals, references_valid};
use super::helpers::{run_bind_sync_helper, run_helper, run_store_sync_helper};

/// Shared helper for exclusive, single-helper rootfs/tree operations.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_simple_rootfs_op<F>(
    ctx: &RequestCtx<'_>,
    id: u64,
    op: Op,
    verb: &'static str,
    detail: Option<String>,
    build_call: F,
    stream: &mut UnixStream,
) -> Result<(), String>
where
    F: FnOnce(&LoadedSandbox) -> (HelperCall, Value),
{
    let Some(auth) = ctx
        .lock_and_authorize(id, verb, op, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, verb, Some(id), None, detail) {
        return Ok(());
    }

    let (call, job) = build_call(&auth.sbx);
    match run_helper(ctx.config, &call, &job, None) {
        Ok(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": verb, "message": msg}),
            );
        }
    }
    Ok(())
}

/// Lists sorted directory entries under `<sandbox_dir>/<subdir>` for `snapshots` or `exports`.
pub(crate) async fn handle_list_named_entries(
    ctx: &RequestCtx<'_>,
    id: u64,
    verb: &'static str,
    subdir: &'static str,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_auth) = ctx
        .lock_and_authorize(id, verb, Op::View, LockMode::None, false, stream)
        .await?
    else {
        return Ok(());
    };
    let names = list_named_entries(&PathBuf::from(sandbox_dir(id)).join(subdir));
    ctx.audit_and_send(
        stream,
        AuditRecord {
            verb: verb.to_string(),
            sandbox: Some(id),
            peer_uid: ctx.peer.uid,
            peer_pid: ctx.cred.pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
        json!({"version": 1, "result": "ok", "names": names}),
    );
    Ok(())
}

/// Handles a `snapshot` request creating a named snapshot of sandbox `id`.
pub(crate) async fn handle_snapshot(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_simple_rootfs_op(
        ctx,
        id,
        Op::Snapshot,
        "snapshot",
        Some(name.clone()),
        |sbx| {
            (
                HelperCall::RootfsSnapshot(id, name.clone()),
                json!({"roots": sbx.spec.roots}),
            )
        },
        stream,
    )
    .await
}

/// Handles a `restore` request rolling sandbox `id` back to snapshot `name`.
pub(crate) async fn handle_restore(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(mut auth) = ctx
        .lock_and_authorize(
            id,
            "restore",
            Op::Restore,
            LockMode::Exclusive,
            true,
            stream,
        )
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, "restore", Some(id), None, Some(name.clone())) {
        return Ok(());
    }

    let call = HelperCall::RootfsRestore(id, name.clone());
    match run_helper(ctx.config, &call, &json!({}), None) {
        Ok(_) => {
            let roots_path = PathBuf::from(Item::Snapshot(&name).path(id)).join("roots.json");
            if roots_path.exists() {
                match fs::read_to_string(&roots_path)
                    .map_err(|e| format!("read snapshot roots.json: {e}"))
                    .and_then(|raw| {
                        serde_json::from_str::<Vec<String>>(&raw)
                            .map_err(|e| format!("parse snapshot roots.json: {e}"))
                    })
                    .and_then(|roots| {
                        auth.sbx.spec.roots = roots;
                        write_spec(id, &auth.sbx.spec)
                            .map_err(|e| format!("write restored spec: {e}"))
                    }) {
                    Ok(()) => {}
                    Err(msg) => {
                        let _ = write_json_frame(
                            stream,
                            &json!({"version": 1, "result": "failed", "step": "restore", "message": msg}),
                        );
                        return Ok(());
                    }
                }
            }
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "restore", "message": msg}),
            );
        }
    }
    Ok(())
}

/// Handles a `snapshot-delete` request deleting named snapshot `name`.
pub(crate) async fn handle_snapshot_delete(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_simple_rootfs_op(
        ctx,
        id,
        Op::Prune,
        "snapshot-delete",
        Some(name.clone()),
        |_| {
            (
                HelperCall::RootfsSnapshotDelete(id, name.clone()),
                json!({}),
            )
        },
        stream,
    )
    .await
}

/// Handles a `snapshots` request listing named snapshots of sandbox `id`.
pub(crate) async fn handle_snapshots(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_list_named_entries(ctx, id, "snapshots", "snapshots", stream).await
}

/// Handles a `cache-clear` request wiping private build caches for sandbox `id`.
pub(crate) async fn handle_cache_clear(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_simple_rootfs_op(
        ctx,
        id,
        Op::CacheClear,
        "cache-clear",
        None,
        |_| (HelperCall::RootfsCacheClear(id), json!({})),
        stream,
    )
    .await
}

/// Handles a `roots` request adding/removing Nix store roots and syncing live mounts.
pub(crate) async fn handle_roots(
    ctx: &RequestCtx<'_>,
    id: u64,
    add: Vec<String>,
    remove: Vec<String>,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(mut auth) = ctx
        .lock_and_authorize(id, "roots", Op::Update, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };

    for r in add {
        if !auth.sbx.spec.roots.contains(&r) {
            auth.sbx.spec.roots.push(r);
        }
    }
    auth.sbx.spec.roots.retain(|r| !remove.contains(r));

    let problems = auth.sbx.spec.problems();
    if !problems.is_empty() {
        ctx.audit_problems(stream, "roots", Some(id), &problems);
        return Ok(());
    }

    if !ctx.audit_ok_or_unavailable(stream, "roots", Some(id), None, None) {
        return Ok(());
    }

    write_spec(id, &auth.sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    if auth.phase.active()
        && let Err(msg) = run_store_sync_helper(ctx.config, ctx.policy, &auth.sbx)
    {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "store", "message": msg}),
        );
        return Ok(());
    }
    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}

/// Handles an `attach` request (including live Terrane `refresh`) on sandbox `id`.
pub(crate) async fn handle_attach(
    ctx: &RequestCtx<'_>,
    id: u64,
    attachment: Attachment,
    replace: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let refresh = ctx
        .raw_req
        .get("refresh")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let Some(mut auth) = ctx
        .lock_and_authorize(id, "attach", Op::Attach, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };

    if refresh {
        let existing_terrane = auth.sbx.spec.attachments.iter().find(|a| {
            a.name == attachment.name && matches!(a.source, AttachSource::Terrane { .. })
        });
        if existing_terrane.is_none() {
            ctx.send_simple_audited(
                stream,
                "attach",
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        if !ctx.audit_ok_or_unavailable(
            stream,
            "attach",
            Some(id),
            None,
            Some(format!("refresh:{}", attachment.name)),
        ) {
            return Ok(());
        }
        if auth.phase.active()
            && let Err(msg) = run_bind_sync_helper(ctx.config, ctx.policy, &auth.sbx)
        {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "binds", "message": msg}),
            );
            return Ok(());
        }
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        return Ok(());
    }

    let exists = auth
        .sbx
        .spec
        .attachments
        .iter()
        .any(|a| a.name == attachment.name);
    if exists && !replace {
        ctx.send_simple_audited(
            stream,
            "attach",
            Some(id),
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }
    let prev_spec = auth.sbx.spec.clone();
    auth.sbx
        .spec
        .attachments
        .retain(|a| a.name != attachment.name);
    auth.sbx.spec.attachments.push(attachment);

    let problems = auth.sbx.spec.problems();
    if !problems.is_empty() {
        ctx.audit_problems(stream, "attach", Some(id), &problems);
        return Ok(());
    }

    let refusals = owner_refusals(
        ctx.policy,
        &ctx.authz_pol,
        auth.sbx.meta.owner,
        &auth.sbx.spec,
    );
    if !refusals.is_empty() {
        ctx.audit_refusals(stream, "attach", Some(id), &refusals);
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    if !references_valid(&all, auth.sbx.meta.owner, &auth.sbx.spec) {
        ctx.send_simple_audited(
            stream,
            "attach",
            Some(id),
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }

    if !ctx.audit_ok_or_unavailable(stream, "attach", Some(id), None, None) {
        return Ok(());
    }

    write_spec(id, &auth.sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    if auth.phase.active()
        && let Err(msg) = run_bind_sync_helper(ctx.config, ctx.policy, &auth.sbx)
    {
        let _ = write_spec(id, &prev_spec);
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "binds", "message": msg}),
        );
        return Ok(());
    }
    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}

/// Handles a `detach` request removing attachment `name` from sandbox `id`.
pub(crate) async fn handle_detach(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(mut auth) = ctx
        .lock_and_authorize(id, "detach", Op::Detach, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, "detach", Some(id), None, Some(name.clone())) {
        return Ok(());
    }

    let prev_spec = auth.sbx.spec.clone();
    auth.sbx.spec.attachments.retain(|a| a.name != name);
    write_spec(id, &auth.sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    if auth.phase.active()
        && let Err(msg) = run_bind_sync_helper(ctx.config, ctx.policy, &auth.sbx)
    {
        let _ = write_spec(id, &prev_spec);
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "binds", "message": msg}),
        );
        return Ok(());
    }
    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}
