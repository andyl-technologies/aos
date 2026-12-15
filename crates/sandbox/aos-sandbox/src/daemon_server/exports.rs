//! Workspace export creation, Terrane publishing, export deletion, and host views.
//!
//! Handles `export` (both immutable local exports via `aos-sbx-tree` and
//! content-addressed Terrane publishing), `export-delete`, `export-view`, and
//! `exports`.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use aos_sandbox_core::authz::Response;
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::layout::{Item, host_lock};
use aos_sandbox_core::lifecycle::Op;
use aos_sandbox_core::nesting::{domain_allowed, effective_disclosure_domain};
use aos_sandbox_core::spec::{
    AttachSource, valid_subpath, valid_terrane_domain, valid_terrane_ref,
};
use aos_sandbox_core::wire::WireResult;
use serde_json::{Value, json};

use crate::ipc::write_json_frame;
use crate::state::list_sandboxes;
use crate::sys::FileLock;
use crate::terrane_bridge::publish_dir_to_terrane;

use super::context::{CallerOrigin, LockMode, RequestCtx};
use super::helpers::run_helper;
use super::storage::{handle_list_named_entries, handle_simple_rootfs_op};

/// Handles an `export` request, dispatching either to Terrane publish or local tree export.
pub(crate) async fn handle_export(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    subpath: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    if let Some(terrane_req) = ctx.raw_req.get("terrane") {
        return handle_export_terrane(ctx, id, subpath, terrane_req, stream).await;
    }

    handle_simple_rootfs_op(
        ctx,
        id,
        Op::Export,
        "export",
        Some(name.clone()),
        |_| {
            (
                HelperCall::TreeExport(id, name.clone()),
                json!({"subpath": subpath}),
            )
        },
        stream,
    )
    .await
}

async fn handle_export_terrane(
    ctx: &RequestCtx<'_>,
    id: u64,
    subpath: String,
    terrane_req: &Value,
    stream: &mut UnixStream,
) -> Result<(), String> {
    if matches!(ctx.origin, CallerOrigin::Sandbox { .. }) {
        ctx.send_simple_audited(
            stream,
            "export",
            Some(id),
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    let Some(auth) = ctx
        .lock_and_authorize(id, "export", Op::Export, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };

    let ref_raw = terrane_req.get("ref").and_then(Value::as_str).unwrap_or("");
    let domain = terrane_req
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("public");
    let message = terrane_req
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("sandbox export");

    if !valid_terrane_ref(ref_raw) || !valid_terrane_domain(domain) || !valid_subpath(&subpath) {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "invalid",
                "problems": [{"problem": "attachmentTerrane", "subject": ref_raw}],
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
                "export",
                Some(id),
                WireResult::Decided(Response::Denied),
            );
            return Ok(());
        }
    };

    // Disclosure non-downgrade: never export a `private/X`-tainted sandbox into
    // `"public"` or a distinct `"private/Y"` domain.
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

    let mut source_dir = PathBuf::from(Item::Work.path(id));
    if !subpath.is_empty() {
        for seg in subpath.split('/').filter(|s| !s.is_empty()) {
            source_dir.push(seg);
        }
    }
    if !source_dir.is_dir() {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "failed",
                "step": "export",
                "message": format!("export source `{}` is not a directory", source_dir.display()),
            }),
        );
        return Ok(());
    }

    if !ctx.audit_ok_or_unavailable(
        stream,
        "export",
        Some(id),
        None,
        Some(format!("terrane:{domain}:{ref_raw}")),
    ) {
        return Ok(());
    }

    let author = format!("sandbox:{}:uid:{}", id, ctx.peer.uid);
    match publish_dir_to_terrane(
        &ctx.policy.terrane.store,
        domain,
        ref_raw,
        &source_dir,
        &author,
        message,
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
                &json!({"version": 1, "result": "failed", "step": "export", "message": msg}),
            );
        }
    }
    Ok(())
}

/// Handles an `export-delete` request after verifying no sandbox attaches the export.
pub(crate) async fn handle_export_delete(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let _host_lock =
        FileLock::lock_exclusive(Path::new(&host_lock())).map_err(|e| format!("lock host: {e}"))?;
    let Some(_auth) = ctx
        .lock_and_authorize(
            id,
            "export-delete",
            Op::Prune,
            LockMode::Exclusive,
            true,
            stream,
        )
        .await?
    else {
        return Ok(());
    };

    let all = list_sandboxes().unwrap_or_default();
    let in_use = all.values().any(|other| {
        other.spec.attachments.iter().any(|att| {
            matches!(
                &att.source,
                AttachSource::Export { exporter, name: exp_name }
                    if *exporter == id && exp_name == &name
            )
        })
    });
    if in_use {
        ctx.send_simple_audited(
            stream,
            "export-delete",
            Some(id),
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    if !ctx.audit_ok_or_unavailable(stream, "export-delete", Some(id), None, Some(name.clone())) {
        return Ok(());
    }

    match run_helper(
        ctx.config,
        &HelperCall::TreeExportDelete(id, name),
        &json!({}),
        None,
    ) {
        Ok(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "export-delete", "message": msg}),
            );
        }
    }
    Ok(())
}

/// Handles an `export-view` request exposing an immutable export as a read-only host view.
pub(crate) async fn handle_export_view(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_authorize(
            id,
            "export-view",
            Op::View,
            LockMode::Exclusive,
            false,
            stream,
        )
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, "export-view", Some(id), None, Some(name.clone())) {
        return Ok(());
    }

    let job = json!({
        "owner": auth.sbx.meta.owner,
        "slot": auth.sbx.meta.slot,
        "uidBase": ctx.policy.uid_base,
    });
    match run_helper(ctx.config, &HelperCall::TreeView(id, name), &job, None) {
        Ok(path) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "ok", "path": path.trim()}),
            );
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "export-view", "message": msg}),
            );
        }
    }
    Ok(())
}

/// Handles an `exports` request listing named immutable exports of sandbox `id`.
pub(crate) async fn handle_exports(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_list_named_entries(ctx, id, "exports", "exports", stream).await
}
