//! Sandbox creation, dry-run admission checks, workspace seeding, and forking.
//!
//! Handles `create` (including dry-run admission evaluation, streamed Terrane
//! pack seeding, and Terrane store seeding) and `fork` (including snapshot
//! forks and foreign-owner reference stripping).

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aos_sandbox_core::alloc::project_id;
use aos_sandbox_core::authz::{Grant, Response, is_admin, may_create};
use aos_sandbox_core::daemon::admit;
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::layout::{Item, host_lock};
use aos_sandbox_core::lifecycle::{Op, next};
use aos_sandbox_core::nesting::{
    effective_disclosure_domain, is_strict_ancestor, join_disclosure_domains,
};
use aos_sandbox_core::report::AuditRecord;
use aos_sandbox_core::spec::{Spec, Target, valid_terrane_domain, valid_terrane_ref};
use aos_sandbox_core::wire::WireResult;
use serde_json::{Map, Value, json};

use crate::ipc::write_json_frame;
use crate::state::{
    Meta, allocate_free_slot, existing_summaries, list_sandboxes, peek_next_id, take_next_id,
    write_access, write_meta, write_spec,
};
use crate::sys::FileLock;
use crate::terrane_bridge::{materialize_terrane_tree, resolve_terrane_tree_verified};

use super::config_modules::{copy_config_modules, parse_config_modules, write_config_modules};
use super::context::{CallerOrigin, LockMode, RequestCtx, references_valid};
use super::helpers::{lchown_tree_recursive, run_helper, run_helper_with_stdin_stream};
use super::nesting::{
    check_nesting_attenuation, parent_map, send_nesting_refusals, sticky_taint_for_domain,
};

/// Handles a `create` request, including dry-run checks and optional workspace seeding.
pub(crate) fn handle_create(
    ctx: &RequestCtx<'_>,
    mut spec: Spec,
    mut grants: Vec<Grant>,
    seed: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let dry_run = ctx
        .raw_req
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let seed_terrane = ctx.raw_req.get("seed_terrane").cloned();
    let seed_terrane_domain = seed_terrane.as_ref().map(|st| {
        st.get("domain")
            .and_then(Value::as_str)
            .unwrap_or("public")
            .to_string()
    });
    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        spec.nesting.parent = Some(parent_id);
        grants.clear();
    }
    let config_modules = match parse_config_modules(ctx.raw_req.get("config_modules")) {
        Ok(mods) => mods,
        Err(_) => {
            ctx.send_simple_audited(stream, "create", None, WireResult::Invalid);
            return Ok(());
        }
    };

    let _host_lock =
        FileLock::lock_exclusive(Path::new(&host_lock())).map_err(|e| format!("lock host: {e}"))?;

    if !may_create(&ctx.authz_pol, &ctx.peer) {
        ctx.send_simple_audited(
            stream,
            "create",
            None,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }

    if dry_run {
        return handle_create_dry_run(ctx, &spec, seed_terrane_domain.as_deref(), stream);
    }

    let problems = spec.problems();
    if !problems.is_empty() {
        ctx.audit_problems(stream, "create", None, &problems);
        return Ok(());
    }

    let effective_domain = match effective_disclosure_domain(&spec, None).and_then(|dom| {
        match seed_terrane_domain.as_deref() {
            Some(sd) => join_disclosure_domains(&dom, sd),
            None => Ok(dom),
        }
    }) {
        Ok(dom) => dom,
        Err(_) => {
            ctx.send_simple_audited(stream, "create", None, WireResult::Invalid);
            return Ok(());
        }
    };

    let refusals = ctx
        .policy
        .refusals(&ctx.peer_home, is_admin(&ctx.authz_pol, &ctx.peer), &spec);
    if !refusals.is_empty() {
        ctx.audit_refusals(stream, "create", None, &refusals);
        return Ok(());
    }

    let existing = list_sandboxes().map_err(|e| format!("list sandboxes: {e}"))?;

    // Enforce full ancestor-chain monotonic attenuation under `host_lock()`.
    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        let nesting_refusals = check_nesting_attenuation(
            &existing,
            parent_id,
            parent_id,
            None,
            &spec,
            None,
            seed_terrane_domain.as_deref(),
        );
        if !nesting_refusals.is_empty() {
            send_nesting_refusals(ctx, stream, "create", Some(parent_id), &nesting_refusals);
            return Ok(());
        }
    }
    if existing
        .values()
        .any(|s| s.meta.owner == ctx.peer.uid && s.spec.name == spec.name)
    {
        ctx.send_simple_audited(
            stream,
            "create",
            None,
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    if !references_valid(&existing, ctx.peer.uid, &spec) {
        ctx.send_simple_audited(
            stream,
            "create",
            None,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }

    let summaries = existing_summaries(&existing);
    let Some(slot) = allocate_free_slot(&existing, ctx.policy.capacity) else {
        ctx.send_simple_audited(
            stream,
            "create",
            None,
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    };
    if !admit(ctx.policy, &summaries, ctx.peer.uid, spec.limits.disk) {
        ctx.send_simple_audited(
            stream,
            "create",
            None,
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    }

    let peeked_id = match peek_next_id() {
        Ok(id) => id,
        Err(_) => {
            ctx.send_simple_audited(
                stream,
                "create",
                None,
                WireResult::Decided(Response::Exhausted),
            );
            return Ok(());
        }
    };

    if !ctx.audit_ok_or_unavailable(
        stream,
        "create",
        None,
        Some(peeked_id),
        Some(spec.name.clone()),
    ) {
        return Ok(());
    }

    let fresh_id = match take_next_id() {
        Ok(id) => id,
        Err(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "exhausted"}));
            return Ok(());
        }
    };

    let proj = project_id(ctx.policy.project_base, slot);
    let job = json!({
        "slot": slot,
        "project": proj,
        "quota": spec.limits.disk,
    });
    if let Err(msg) = run_helper(ctx.config, &HelperCall::RootfsCreate(fresh_id), &job, None) {
        let _ = run_helper(
            ctx.config,
            &HelperCall::RootfsDestroy(fresh_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "create", "message": msg}),
        );
        return Ok(());
    }

    // Host sandbox creation metadata timestamp (not Crucible simulation state).
    #[allow(clippy::disallowed_methods)]
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let meta = Meta {
        id: fresh_id,
        owner: ctx.peer.uid,
        slot,
        created,
        disclosure_taint: sticky_taint_for_domain(&effective_domain),
    };

    if let Err(err) = write_meta(&meta)
        .and_then(|()| write_spec(fresh_id, &spec))
        .and_then(|()| write_access(fresh_id, &grants))
        .and_then(|()| match &config_modules {
            Some(mods) => write_config_modules(fresh_id, mods),
            None => Ok(()),
        })
    {
        let _ = run_helper(
            ctx.config,
            &HelperCall::RootfsDestroy(fresh_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "write", "message": err.to_string()}),
        );
        return Ok(());
    }

    if seed {
        // Reply ok before streaming the Terrane seed pack on the same connection (`Wire.lean`).
        write_json_frame(
            stream,
            &json!({"version": 1, "result": "ok", "sandbox": fresh_id}),
        )
        .map_err(|e| format!("send seed ack: {e}"))?;

        let seed_job = json!({"user": spec.user, "group": spec.group});
        let call = HelperCall::TreeSeed(fresh_id);
        if let Err(msg) = run_helper_with_stdin_stream(ctx.config, &call, &seed_job, stream) {
            let _ = run_helper(
                ctx.config,
                &HelperCall::RootfsDestroy(fresh_id),
                &json!({"project": proj}),
                None,
            );
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "seed", "message": msg}),
            );
            return Ok(());
        }
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "ok", "sandbox": fresh_id}),
        );
    } else if let Some(st) = seed_terrane {
        seed_from_terrane(ctx, fresh_id, proj, &spec, &st, stream);
    } else {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "ok", "sandbox": fresh_id}),
        );
    }

    Ok(())
}

fn handle_create_dry_run(
    ctx: &RequestCtx<'_>,
    spec: &Spec,
    seed_terrane_domain: Option<&str>,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let problems: Vec<Value> = spec.problems().iter().map(|p| p.to_json()).collect();
    let mut refusals: Vec<Value> = ctx
        .policy
        .refusals(&ctx.peer_home, is_admin(&ctx.authz_pol, &ctx.peer), spec)
        .iter()
        .map(|r| r.to_json())
        .collect();
    let existing = list_sandboxes().map_err(|e| format!("list sandboxes: {e}"))?;
    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        for r in check_nesting_attenuation(
            &existing,
            parent_id,
            parent_id,
            None,
            spec,
            None,
            seed_terrane_domain,
        ) {
            refusals.push(json!(r.code()));
        }
    }
    let mut conflicts = Vec::new();
    if existing
        .values()
        .any(|s| s.meta.owner == ctx.peer.uid && s.spec.name == spec.name)
    {
        conflicts.push(json!("nameInUse"));
    }
    if !references_valid(&existing, ctx.peer.uid, spec) {
        conflicts.push(json!("missingReference"));
    }
    let mut exhausted = Vec::new();
    let next_slot = allocate_free_slot(&existing, ctx.policy.capacity);
    if next_slot.is_none() {
        exhausted.push(json!("capacityFull"));
    }
    if !admit(
        ctx.policy,
        &existing_summaries(&existing),
        ctx.peer.uid,
        spec.limits.disk,
    ) {
        exhausted.push(json!("quotaOrUserLimit"));
    }
    let would_admit =
        problems.is_empty() && refusals.is_empty() && conflicts.is_empty() && exhausted.is_empty();
    ctx.audit_and_send(
        stream,
        AuditRecord {
            verb: "create".to_string(),
            sandbox: None,
            peer_uid: ctx.peer.uid,
            peer_pid: ctx.cred.pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: Some("dry-run".to_string()),
        },
        json!({
            "version": 1,
            "result": "ok",
            "dry_run": true,
            "would_admit": would_admit,
            "slot": next_slot,
            "problems": problems,
            "refusals": refusals,
            "conflicts": conflicts,
            "exhausted": exhausted,
            "effective_limits": {
                "memory": spec.limits.memory,
                "cpu": spec.limits.cpu,
                "tasks": spec.limits.tasks,
                "disk": spec.limits.disk,
            },
        }),
    );
    Ok(())
}

fn seed_from_terrane(
    ctx: &RequestCtx<'_>,
    fresh_id: u64,
    proj: u64,
    spec: &Spec,
    st: &Value,
    stream: &mut UnixStream,
) {
    let terrane_ref = st
        .get("ref")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let terrane_domain = st
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("public")
        .to_string();
    let allowed = ctx.policy.terrane.enabled
        && !ctx.policy.terrane.store.is_empty()
        && valid_terrane_ref(&terrane_ref)
        && valid_terrane_domain(&terrane_domain)
        && (ctx.policy.terrane.domains.is_empty()
            || ctx
                .policy
                .terrane
                .domains
                .iter()
                .any(|d| d == &terrane_domain));
    if !allowed {
        let _ = run_helper(
            ctx.config,
            &HelperCall::RootfsDestroy(fresh_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "refused",
                "refusals": [{"refusal": "attachment", "subject": "seed-terrane"}],
            }),
        );
        return;
    }

    let work_dir = PathBuf::from(Item::Work.path(fresh_id));
    let resolved = match resolve_terrane_tree_verified(
        &ctx.policy.terrane.store,
        &terrane_domain,
        &terrane_ref,
        "",
        &ctx.policy.terrane.issuers,
        true,
    ) {
        Ok(r) => r,
        Err(msg) => {
            let _ = run_helper(
                ctx.config,
                &HelperCall::RootfsDestroy(fresh_id),
                &json!({"project": proj}),
                None,
            );
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "seed", "message": msg}),
            );
            return;
        }
    };
    if let Err(msg) = materialize_terrane_tree(&resolved, &work_dir, None) {
        let _ = run_helper(
            ctx.config,
            &HelperCall::RootfsDestroy(fresh_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "seed", "message": msg}),
        );
        return;
    }
    lchown_tree_recursive(&work_dir, spec.user, spec.group);
    let _ = write_json_frame(
        stream,
        &json!({
            "version": 1,
            "result": "ok",
            "sandbox": fresh_id,
            "commit": resolved.commit_hex,
        }),
    );
}

/// Handles a `fork` request, cloning either a live sandbox or a named snapshot.
pub(crate) async fn handle_fork(
    ctx: &RequestCtx<'_>,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let from_snapshot = ctx
        .raw_req
        .get("from_snapshot")
        .and_then(Value::as_str)
        .map(str::to_string);

    let _host_lock =
        FileLock::lock_exclusive(Path::new(&host_lock())).map_err(|e| format!("lock host: {e}"))?;
    let Some(auth) = ctx
        .lock_and_authorize(id, "fork", Op::Fork(0), LockMode::Exclusive, false, stream)
        .await?
    else {
        return Ok(());
    };
    let parent = auth.sbx;

    if !may_create(&ctx.authz_pol, &ctx.peer) {
        ctx.send_simple_audited(
            stream,
            "fork",
            Some(id),
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(auth.phase, Op::Fork(0)).is_none() {
        ctx.send_simple_audited(
            stream,
            "fork",
            Some(id),
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    let mut child_spec = parent.spec.clone();
    child_spec.name = name;
    if let Some(snap) = &from_snapshot {
        let snap_dir = PathBuf::from(Item::Snapshot(snap).path(id));
        if !snap_dir.is_dir() {
            ctx.send_simple_audited(
                stream,
                "fork",
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        let roots_path = snap_dir.join("roots.json");
        if roots_path.exists()
            && let Ok(raw) = fs::read_to_string(&roots_path)
            && let Ok(roots) = serde_json::from_str::<Vec<String>>(&raw)
        {
            child_spec.roots = roots;
        }
    }
    // Foreign-owner fork strips all owner-bound references (`Attach.fork_foreign`, `Secrets.fork_foreign`).
    if ctx.peer.uid != parent.meta.owner {
        child_spec.attachments.clear();
        child_spec.secrets.clear();
        child_spec.sockets.clear();
        for cache in &mut child_spec.caches {
            cache.seed = None;
        }
        child_spec
            .network
            .allow
            .retain(|a| !matches!(a.target, Target::Sandbox(_)));
        child_spec.network.publish.clear();
    }

    let problems = child_spec.problems();
    if !problems.is_empty() {
        ctx.audit_problems(stream, "fork", Some(id), &problems);
        return Ok(());
    }

    let refusals = ctx.policy.refusals(
        &ctx.peer_home,
        is_admin(&ctx.authz_pol, &ctx.peer),
        &child_spec,
    );
    if !refusals.is_empty() {
        ctx.audit_refusals(stream, "fork", Some(id), &refusals);
        return Ok(());
    }

    let existing = list_sandboxes().map_err(|e| format!("list sandboxes: {e}"))?;

    let parent_effective_domain =
        match effective_disclosure_domain(&parent.spec, parent.meta.disclosure_taint.as_deref()) {
            Ok(dom) => dom,
            Err(_) => {
                ctx.send_simple_audited(stream, "fork", Some(id), WireResult::Invalid);
                return Ok(());
            }
        };
    let child_taint = sticky_taint_for_domain(&parent_effective_domain);

    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        let parents = parent_map(&existing);
        if !is_strict_ancestor(&parents, parent_id, id) {
            ctx.send_simple_audited(
                stream,
                "fork",
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        child_spec.nesting.parent = Some(parent_id);
        let nesting_refusals = check_nesting_attenuation(
            &existing,
            parent_id,
            parent_id,
            None,
            &child_spec,
            child_taint.as_deref(),
            None,
        );
        if !nesting_refusals.is_empty() {
            send_nesting_refusals(ctx, stream, "fork", Some(id), &nesting_refusals);
            return Ok(());
        }
    }

    if existing
        .values()
        .any(|s| s.meta.owner == ctx.peer.uid && s.spec.name == child_spec.name)
    {
        ctx.send_simple_audited(
            stream,
            "fork",
            Some(id),
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    let Some(slot) = allocate_free_slot(&existing, ctx.policy.capacity) else {
        ctx.send_simple_audited(
            stream,
            "fork",
            Some(id),
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    };
    if !admit(
        ctx.policy,
        &existing_summaries(&existing),
        ctx.peer.uid,
        child_spec.limits.disk,
    ) {
        ctx.send_simple_audited(
            stream,
            "fork",
            Some(id),
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    }

    let peeked_child_id = match peek_next_id() {
        Ok(cid) => cid,
        Err(_) => {
            ctx.send_simple_audited(
                stream,
                "fork",
                Some(id),
                WireResult::Decided(Response::Exhausted),
            );
            return Ok(());
        }
    };

    if !ctx.audit_ok_or_unavailable(
        stream,
        "fork",
        Some(id),
        Some(peeked_child_id),
        Some(child_spec.name.clone()),
    ) {
        return Ok(());
    }

    let child_id = match take_next_id() {
        Ok(cid) => cid,
        Err(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "exhausted"}));
            return Ok(());
        }
    };

    let proj = project_id(ctx.policy.project_base, slot);
    let mut job_map = Map::new();
    job_map.insert("slot".to_string(), json!(slot));
    job_map.insert("project".to_string(), json!(proj));
    job_map.insert("quota".to_string(), json!(child_spec.limits.disk));
    if let Some(snap) = &from_snapshot {
        job_map.insert("fromSnapshot".to_string(), json!(snap));
    }
    let job = Value::Object(job_map);
    if let Err(msg) = run_helper(
        ctx.config,
        &HelperCall::RootfsFork {
            parent: id,
            child: child_id,
        },
        &job,
        None,
    ) {
        let _ = run_helper(
            ctx.config,
            &HelperCall::RootfsDestroy(child_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "fork", "message": msg}),
        );
        return Ok(());
    }

    // Host sandbox creation metadata timestamp (not Crucible simulation state).
    #[allow(clippy::disallowed_methods)]
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let meta = Meta {
        id: child_id,
        owner: ctx.peer.uid,
        slot,
        created,
        disclosure_taint: child_taint,
    };

    if let Err(err) = write_meta(&meta)
        .and_then(|()| write_spec(child_id, &child_spec))
        .and_then(|()| write_access(child_id, &[]))
        .and_then(|()| {
            if ctx.peer.uid == parent.meta.owner {
                copy_config_modules(id, child_id)
            } else {
                Ok(())
            }
        })
    {
        let _ = run_helper(
            ctx.config,
            &HelperCall::RootfsDestroy(child_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "write", "message": err.to_string()}),
        );
        return Ok(());
    }

    let _ = write_json_frame(
        stream,
        &json!({"version": 1, "result": "ok", "sandbox": child_id}),
    );
    Ok(())
}
