//! Snapshots, Nix store roots, host/Terrane attachments, and build-cache handlers.
//!
//! Handles `snapshot`, `restore`, `snapshot-delete`, `snapshots`, `roots`,
//! `attach`, `detach`, and `cache-clear`.

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use aos_sandbox_core::authz::Response;
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::layout::{Item, host_lock, sandbox_dir};
use aos_sandbox_core::lifecycle::Op;
use aos_sandbox_core::nesting::{
    domain_allowed, effective_disclosure_domain, is_strict_ancestor, join_disclosure_domains,
};
use aos_sandbox_core::report::AuditRecord;
use aos_sandbox_core::spec::{AttachSource, Attachment, valid_terrane_domain, valid_terrane_ref};
use aos_sandbox_core::wire::WireResult;
use serde_json::{Value, json};

use crate::ipc::write_json_frame;
use crate::snapshot_terrane::{publish_snapshot_to_terrane, restore_snapshot_from_terrane};
use crate::state::{LoadedSandbox, list_named_entries, list_sandboxes, write_meta, write_spec};
use crate::sys::FileLock;

use super::context::{CallerOrigin, LockMode, RequestCtx, owner_refusals, references_valid};
use super::helpers::{run_bind_sync_helper, run_helper, run_store_sync_helper};
use super::nesting::{
    check_nesting_attenuation, parent_map, send_nesting_refusals, sticky_taint_for_domain,
};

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

/// Handles a `snapshot-publish` request publishing local snapshot `name` to Terrane.
pub(crate) async fn handle_snapshot_publish(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_authorize(
            id,
            "snapshot-publish",
            Op::Export,
            LockMode::Exclusive,
            true,
            stream,
        )
        .await?
    else {
        return Ok(());
    };

    let dest_ref = ctx.raw_req.get("to").and_then(Value::as_str).unwrap_or("");
    let domain = ctx
        .raw_req
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("public");
    if !valid_terrane_ref(dest_ref) || !valid_terrane_domain(domain) {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "invalid",
                "problems": [{"problem": "attachmentTerrane", "subject": dest_ref}],
            }),
        );
        return Ok(());
    }

    let sbx_domain = match effective_disclosure_domain(
        &auth.sbx.spec,
        auth.sbx.meta.disclosure_taint.as_deref(),
    ) {
        Ok(dom) => dom,
        Err(_) => {
            ctx.send_simple_audited(
                stream,
                "snapshot-publish",
                Some(id),
                WireResult::Decided(Response::Denied),
            );
            return Ok(());
        }
    };

    // Disclosure non-downgrade: a sandbox tainted with `private/X` may only
    // publish into `private/X`, never into `public` or a distinct `private/Y`.
    if !domain_allowed(domain, &sbx_domain) {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "refused",
                "refusals": [{"refusal": "domain-escalation", "subject": domain}],
            }),
        );
        return Ok(());
    }

    let allowed = ctx.policy.terrane.enabled
        && !ctx.policy.terrane.store.is_empty()
        && (ctx.policy.terrane.domains.is_empty()
            || ctx.policy.terrane.domains.iter().any(|d| d == domain));
    if !allowed {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "refused",
                "refusals": [{"refusal": "attachment", "subject": domain}],
            }),
        );
        return Ok(());
    }

    if !ctx.audit_ok_or_unavailable(
        stream,
        "snapshot-publish",
        Some(id),
        None,
        Some(format!("{name}->terrane:{domain}:{dest_ref}")),
    ) {
        return Ok(());
    }

    let author = format!("sandbox:{}:uid:{}", id, ctx.peer.uid);
    match publish_snapshot_to_terrane(
        id,
        &name,
        &auth.sbx.spec.base,
        dest_ref,
        domain,
        &ctx.policy.terrane,
        &author,
    ) {
        Ok(pub_commit) => {
            let _ = write_json_frame(
                stream,
                &json!({
                    "version": 1,
                    "result": "ok",
                    "commit": pub_commit.commit,
                    "tree": pub_commit.tree,
                    "ref": pub_commit.ref_name,
                    "domain": pub_commit.domain,
                    "seq": pub_commit.seq,
                    "files": pub_commit.files,
                    "bytes": pub_commit.bytes,
                }),
            );
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "snapshot-publish", "message": msg}),
            );
        }
    }
    Ok(())
}

/// Handles a `restore` request rolling sandbox `id` back to local snapshot
/// `name` or a Terrane snapshot reference (`from_terrane`).
pub(crate) async fn handle_restore(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    if let Some(terrane_req) = ctx.raw_req.get("from_terrane") {
        return handle_restore_from_terrane(ctx, id, terrane_req, stream).await;
    }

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

async fn handle_restore_from_terrane(
    ctx: &RequestCtx<'_>,
    id: u64,
    terrane_req: &Value,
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

    let src_ref = terrane_req.get("ref").and_then(Value::as_str).unwrap_or("");
    let domain = terrane_req
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("public");
    if !valid_terrane_ref(src_ref) || !valid_terrane_domain(domain) {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "invalid",
                "problems": [{"problem": "attachmentTerrane", "subject": src_ref}],
            }),
        );
        return Ok(());
    }

    let joined_domain = match effective_disclosure_domain(
        &auth.sbx.spec,
        auth.sbx.meta.disclosure_taint.as_deref(),
    )
    .and_then(|cur| join_disclosure_domains(&cur, domain))
    {
        Ok(dom) => dom,
        Err(_) => {
            let _ = write_json_frame(
                stream,
                &json!({
                    "version": 1,
                    "result": "refused",
                    "refusals": [{"refusal": "domain-escalation", "subject": domain}],
                }),
            );
            return Ok(());
        }
    };

    let allowed = ctx.policy.terrane.enabled
        && !ctx.policy.terrane.store.is_empty()
        && (ctx.policy.terrane.domains.is_empty()
            || ctx.policy.terrane.domains.iter().any(|d| d == domain));
    if !allowed {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "refused",
                "refusals": [{"refusal": "attachment", "subject": domain}],
            }),
        );
        return Ok(());
    }

    if !ctx.audit_ok_or_unavailable(
        stream,
        "restore",
        Some(id),
        None,
        Some(format!("terrane:{domain}:{src_ref}")),
    ) {
        return Ok(());
    }

    let sbx_dir = PathBuf::from(sandbox_dir(id));
    let tmp_target = sbx_dir.join(format!(".terrane-restore.{}.tmp", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_target);

    let manifest = match restore_snapshot_from_terrane(
        id,
        src_ref,
        domain,
        &ctx.policy.terrane,
        &tmp_target,
    ) {
        Ok(m) => m,
        Err(msg) => {
            let _ = fs::remove_dir_all(&tmp_target);
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "restore", "message": msg}),
            );
            return Ok(());
        }
    };

    let swap_res: Result<(), String> = (|| {
        let upper_path = PathBuf::from(Item::Upper.path(id));
        let work_path = PathBuf::from(Item::Work.path(id));
        let upper_old = sbx_dir.join(".upper.old");
        let work_old = sbx_dir.join(".work.old");
        let _ = fs::remove_dir_all(&upper_old);
        let _ = fs::remove_dir_all(&work_old);

        if upper_path.exists() {
            fs::rename(&upper_path, &upper_old).map_err(|e| format!("rotate upper: {e}"))?;
        }
        fs::rename(tmp_target.join("upper"), &upper_path)
            .map_err(|e| format!("swap restored upper: {e}"))?;
        let _ = fs::remove_dir_all(&upper_old);

        if work_path.exists() {
            fs::rename(&work_path, &work_old).map_err(|e| format!("rotate work: {e}"))?;
        }
        fs::rename(tmp_target.join("work"), &work_path)
            .map_err(|e| format!("swap restored work: {e}"))?;
        let _ = fs::remove_dir_all(&work_old);

        let ow = PathBuf::from(Item::OverlayWork.path(id));
        let _ = fs::remove_dir_all(&ow);
        fs::create_dir_all(&ow).map_err(|e| format!("recreate overlay-work: {e}"))?;
        run_helper(
            ctx.config,
            &HelperCall::RootfsCacheClear(id),
            &json!({}),
            None,
        )?;

        auth.sbx.spec.roots = manifest.roots.clone();
        if let Some(taint) = sticky_taint_for_domain(&joined_domain)
            && auth.sbx.meta.disclosure_taint.as_deref() != Some(taint.as_str())
        {
            auth.sbx.meta.disclosure_taint = Some(taint);
            write_meta(&auth.sbx.meta).map_err(|e| format!("write restored meta: {e}"))?;
        }
        write_spec(id, &auth.sbx.spec).map_err(|e| format!("write restored spec: {e}"))?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_target);
    match swap_res {
        Ok(()) => {
            let _ = write_json_frame(
                stream,
                &json!({
                    "version": 1,
                    "result": "ok",
                    "manifest": manifest,
                }),
            );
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
    let _host_lock = if matches!(ctx.origin, CallerOrigin::Sandbox { .. }) {
        Some(
            FileLock::lock_exclusive(Path::new(&host_lock()))
                .map_err(|e| format!("lock host: {e}"))?,
        )
    } else {
        None
    };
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

    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        let all = list_sandboxes().unwrap_or_default();
        let parents = parent_map(&all);
        if !is_strict_ancestor(&parents, parent_id, id) {
            ctx.send_simple_audited(
                stream,
                "roots",
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        let direct_parent = auth.sbx.spec.nesting.parent.unwrap_or(parent_id);
        let nesting_refusals = check_nesting_attenuation(
            &all,
            parent_id,
            direct_parent,
            Some(id),
            &auth.sbx.spec,
            auth.sbx.meta.disclosure_taint.as_deref(),
            None,
        );
        if !nesting_refusals.is_empty() {
            send_nesting_refusals(ctx, stream, "roots", Some(id), &nesting_refusals);
            return Ok(());
        }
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
    let _host_lock = if !refresh && matches!(ctx.origin, CallerOrigin::Sandbox { .. }) {
        Some(
            FileLock::lock_exclusive(Path::new(&host_lock()))
                .map_err(|e| format!("lock host: {e}"))?,
        )
    } else {
        None
    };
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

    let effective_domain = match effective_disclosure_domain(
        &auth.sbx.spec,
        auth.sbx.meta.disclosure_taint.as_deref(),
    ) {
        Ok(dom) => dom,
        Err(_) => {
            ctx.send_simple_audited(stream, "attach", Some(id), WireResult::Invalid);
            return Ok(());
        }
    };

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
    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        let parents = parent_map(&all);
        if !is_strict_ancestor(&parents, parent_id, id) {
            ctx.send_simple_audited(
                stream,
                "attach",
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        let direct_parent = auth.sbx.spec.nesting.parent.unwrap_or(parent_id);
        let nesting_refusals = check_nesting_attenuation(
            &all,
            parent_id,
            direct_parent,
            Some(id),
            &auth.sbx.spec,
            auth.sbx.meta.disclosure_taint.as_deref(),
            None,
        );
        if !nesting_refusals.is_empty() {
            send_nesting_refusals(ctx, stream, "attach", Some(id), &nesting_refusals);
            return Ok(());
        }
    }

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

    if let Some(taint) = sticky_taint_for_domain(&effective_domain)
        && auth.sbx.meta.disclosure_taint.as_deref() != Some(taint.as_str())
    {
        auth.sbx.meta.disclosure_taint = Some(taint);
        write_meta(&auth.sbx.meta).map_err(|e| format!("write meta: {e}"))?;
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
