//! Sandbox lifecycle handlers (`start`, `stop`, `repair`, `freeze`, `thaw`, `remove`, `wait`).
//!
//! Coordinates per-sandbox and host locks, validates lifecycle transitions,
//! delegates activation/teardown to [`super::activation`], and polls unit state
//! for blocking `wait` clients.

use std::collections::BTreeMap;
use std::os::unix::net::UnixStream;
use std::path::Path;

use aos_sandbox_core::alloc::project_id;
use aos_sandbox_core::authz::{Peer, Response, is_admin};
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::layout::{host_lock, sandbox_dir, unit};
use aos_sandbox_core::lifecycle::Op;
use aos_sandbox_core::report::{Residue, observe_phase};
use aos_sandbox_core::spec::AttachSource;
use aos_sandbox_core::wire::WireResult;
use serde_json::{Value, json};

use crate::ipc::write_json_frame;
use crate::state::{detect_residue_with_units, list_sandboxes};
use crate::sys::{FileLock, lookup_user};

use super::activation::{
    cleanup_sandbox_views, extract_output_binds, extract_supplied_secrets, start_sandbox_locked,
    stop_sandbox_locked,
};
use super::context::{LockMode, RequestCtx, references_valid};
use super::helpers::run_helper;

/// Handles a `start` request, re-checking owner policy and running activation steps.
pub(crate) async fn handle_start(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let supplied_secrets = extract_supplied_secrets(ctx.raw_req);
    let output_binds = match extract_output_binds(ctx.raw_req) {
        Ok(b) => b,
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "unit", "message": msg}),
            );
            return Ok(());
        }
    };
    let Some(auth) = ctx
        .lock_and_authorize(id, "start", Op::Start, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };
    let sbx = auth.sbx;

    let problems = sbx.spec.problems();
    if !problems.is_empty() {
        ctx.audit_problems(stream, "start", Some(id), &problems);
        return Ok(());
    }

    // Re-check policy against the sandbox's OWNER (`HostPolicy.lean`).
    let (owner_home, owner_gid, owner_groups) =
        lookup_user(sbx.meta.owner).unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
    let owner_peer = Peer {
        uid: sbx.meta.owner,
        groups: owner_groups.clone(),
    };
    let refusals = ctx.policy.refusals(
        &owner_home,
        is_admin(&ctx.authz_pol, &owner_peer),
        &sbx.spec,
    );
    if !refusals.is_empty() {
        ctx.audit_refusals(stream, "start", Some(id), &refusals);
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    if !references_valid(&all, sbx.meta.owner, &sbx.spec) {
        ctx.send_simple_audited(
            stream,
            "start",
            Some(id),
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }

    let detail = if sbx.spec.secrets.is_empty() {
        None
    } else {
        Some(
            sbx.spec
                .secrets
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(","),
        )
    };
    if !ctx.audit_ok_or_unavailable(stream, "start", Some(id), None, detail) {
        return Ok(());
    }

    // Strict Activation.startSteps order: rootfs -> net -> store -> binds -> publish -> unit.
    let start_res = start_sandbox_locked(
        ctx.config,
        ctx.systemd,
        ctx.policy,
        &sbx,
        &all,
        &owner_home,
        owner_gid,
        &owner_groups,
        &supplied_secrets,
        &output_binds,
    )
    .await;

    match start_res {
        Ok(()) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err((step, message)) => {
            let _ = stop_sandbox_locked(ctx.config, ctx.systemd, Some(ctx.policy), id).await;
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": step, "message": message}),
            );
        }
    }
    Ok(())
}

/// Handles a `stop` request for sandbox `id`.
pub(crate) async fn handle_stop(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_stop_or_repair(ctx, id, false, stream).await
}

/// Handles a `repair` request (including `--dry-run` residue inspection) for sandbox `id`.
pub(crate) async fn handle_repair(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_stop_or_repair(ctx, id, true, stream).await
}

async fn handle_stop_or_repair(
    ctx: &RequestCtx<'_>,
    id: u64,
    is_repair: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let verb = if is_repair { "repair" } else { "stop" };
    let dry_run = is_repair
        && ctx
            .raw_req
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let Some(auth) = ctx
        .lock_and_authorize(id, verb, Op::Stop, LockMode::Exclusive, !is_repair, stream)
        .await?
    else {
        return Ok(());
    };

    if !ctx.audit_ok_or_unavailable(
        stream,
        verb,
        Some(id),
        None,
        dry_run.then(|| "dry-run".to_string()),
    ) {
        return Ok(());
    }

    if dry_run {
        let pub_units = ctx
            .systemd
            .list_units_matching(&format!("aos-sandbox-{id}-pub-*"))
            .await
            .unwrap_or_default();
        let residue = detect_residue_with_units(id, &pub_units);
        let mut actions: Vec<&str> = Vec::new();
        if auth.phase.active() {
            actions.push("stop-unit");
        }
        for r in &residue {
            match r {
                Residue::Publish => actions.push("stop-publish"),
                Residue::Binds => actions.push("unmount-binds"),
                Residue::Store => actions.push("unmount-store"),
                Residue::Net => actions.push("teardown-net"),
                Residue::Rootfs => actions.push("unmount-rootfs"),
            }
        }
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "ok",
                "dry_run": true,
                "phase": auth.phase.as_str(),
                "residue": residue,
                "actions": actions,
            }),
        );
        return Ok(());
    }

    // Cascade stop bottom-up across any nested descendants while holding the
    // parent's exclusive lock (strict top-down lock acquisition order: parent
    // before child, preventing deadlocks).
    let all = list_sandboxes().unwrap_or_default();
    let parents: BTreeMap<u64, Option<u64>> = all
        .iter()
        .map(|(&sid, s)| (sid, s.spec.nesting.parent))
        .collect();
    let order = aos_sandbox_core::nesting::cascade_teardown_order(&parents, id);
    for child_id in order.into_iter().filter(|&cid| cid != id) {
        if let Ok(_child_lock) = FileLock::lock_exclusive(Path::new(
            &aos_sandbox_core::layout::Item::Lock.path(child_id),
        )) {
            let _ = stop_sandbox_locked(ctx.config, ctx.systemd, Some(ctx.policy), child_id).await;
        }
    }

    let reply = match stop_sandbox_locked(ctx.config, ctx.systemd, Some(ctx.policy), id).await {
        Ok(()) => json!({"version": 1, "result": "ok"}),
        Err((step, message)) => {
            json!({"version": 1, "result": "failed", "step": step, "message": message})
        }
    };
    let _ = write_json_frame(stream, &reply);
    Ok(())
}

/// Handles a `freeze` request for sandbox `id`.
pub(crate) async fn handle_freeze(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_freeze_thaw(ctx, id, true, stream).await
}

/// Handles a `thaw` request for sandbox `id`.
pub(crate) async fn handle_thaw(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_freeze_thaw(ctx, id, false, stream).await
}

async fn handle_freeze_thaw(
    ctx: &RequestCtx<'_>,
    id: u64,
    freeze: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let verb = if freeze { "freeze" } else { "thaw" };
    let op = if freeze { Op::Freeze } else { Op::Thaw };
    let Some(_auth) = ctx
        .lock_and_authorize(id, verb, op, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };

    if !ctx.audit_ok_or_unavailable(stream, verb, Some(id), None, None) {
        return Ok(());
    }

    let res = if freeze {
        ctx.systemd.freeze_unit(&unit(id)).await
    } else {
        ctx.systemd.thaw_unit(&unit(id)).await
    };
    match res {
        Ok(()) => {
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

/// Handles a `remove` request, tearing down resources and destroying rootfs state.
pub(crate) async fn handle_remove(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let _host_lock =
        FileLock::lock_exclusive(Path::new(&host_lock())).map_err(|e| format!("lock host: {e}"))?;
    let Some(auth) = ctx
        .lock_and_authorize(id, "remove", Op::Remove, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };

    // Refuse removing a sandbox whose exports are attached by another live sandbox.
    let all = list_sandboxes().unwrap_or_default();
    let attached_elsewhere = all.iter().any(|(&other_id, other)| {
        other_id != id
            && other.spec.attachments.iter().any(
                |att| matches!(att.source, AttachSource::Export { exporter, .. } if exporter == id),
            )
    });
    if attached_elsewhere {
        ctx.send_simple_audited(
            stream,
            "remove",
            Some(id),
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    if !ctx.audit_ok_or_unavailable(stream, "remove", Some(id), None, None) {
        return Ok(());
    }

    // Cascade stop + destroy bottom-up across any nested descendants (children
    // first, then `id`), acquiring locks strictly top-down.
    let parents: BTreeMap<u64, Option<u64>> = all
        .iter()
        .map(|(&sid, s)| (sid, s.spec.nesting.parent))
        .collect();
    let teardown_order = aos_sandbox_core::nesting::cascade_teardown_order(&parents, id);
    for child_id in teardown_order.into_iter().filter(|&cid| cid != id) {
        if let Ok(_child_lock) = FileLock::lock_exclusive(Path::new(
            &aos_sandbox_core::layout::Item::Lock.path(child_id),
        )) && let Some(child_sbx) = all.get(&child_id)
        {
            let child_proj = project_id(ctx.policy.project_base, child_sbx.meta.slot);
            let _ = stop_sandbox_locked(ctx.config, ctx.systemd, Some(ctx.policy), child_id).await;
            cleanup_sandbox_views(child_id);
            let _ = run_helper(
                ctx.config,
                &HelperCall::RootfsDestroy(child_id),
                &json!({"project": child_proj}),
                None,
            );
        }
    }

    let proj = project_id(ctx.policy.project_base, auth.sbx.meta.slot);
    let _ = stop_sandbox_locked(ctx.config, ctx.systemd, Some(ctx.policy), id).await;
    cleanup_sandbox_views(id);
    match run_helper(
        ctx.config,
        &HelperCall::RootfsDestroy(id),
        &json!({"project": proj}),
        None,
    ) {
        Ok(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "destroy", "message": msg}),
            );
        }
    }
    Ok(())
}

/// Handles a blocking `wait` request until sandbox `id` reaches the requested phase or times out.
pub(crate) async fn handle_wait(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_auth) = ctx
        .lock_and_authorize(id, "wait", Op::View, LockMode::None, false, stream)
        .await?
    else {
        return Ok(());
    };

    if !ctx.audit_ok_or_unavailable(stream, "wait", Some(id), None, None) {
        return Ok(());
    }

    let target = ctx
        .raw_req
        .get("for")
        .and_then(Value::as_str)
        .unwrap_or("stopped");
    let timeout_secs = ctx
        .raw_req
        .get("timeout")
        .and_then(Value::as_u64)
        .unwrap_or(300);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let exists = Path::new(&sandbox_dir(id)).is_dir();
        let cur_obs = ctx.systemd.observe_unit(&unit(id)).await;
        let cur = observe_phase(exists, cur_obs.unit_state());
        if cur.as_str() == target {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "ok", "phase": cur.as_str()}),
            );
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "wait", "message": "timed out"}),
            );
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Ok(())
}
