//! Read-only observation, streaming logs/events, session listing, and access grants.
//!
//! Handles `list`, `limits`, `status`, `stats`, `logs`, `events`, `sessions`,
//! `access`, and `share`.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use aos_sandbox_core::addr::format_dotted;
use aos_sandbox_core::alloc::{host_uid, project_id};
use aos_sandbox_core::authz::{Grant, Response, Subject, is_admin, may_create, rank_of};
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::layout::{Item, Runtime, STATE_ROOT, sandbox_dir, unit};
use aos_sandbox_core::lifecycle::{Op, Phase};
use aos_sandbox_core::report::{AuditRecord, Status, observe_phase};
use aos_sandbox_core::spec::{Cache, Target};
use aos_sandbox_core::text::{parse_number, valid_name};
use aos_sandbox_core::wire::{WireResult, grant_to_json, parse_grant_json};
use serde_json::{Value, json};

use crate::ipc::write_json_frame;
use crate::state::{
    detect_residue_with_units, list_named_entries, list_sandboxes, load_sandbox,
    write_access_with_mappings,
};
use crate::sys::{FileLock, lookup_groupname, lookup_username};
use crate::terrane_bridge::probe_terrane_health;
use crate::xfs::get_project_usage;

use super::config_modules::list_config_modules;
use super::context::{CallerOrigin, LockMode, RequestCtx};
use super::exec::session_registry;
use super::helpers::run_helper;

/// Handles a `list` request, returning sandboxes visible to the connecting peer.
pub(crate) async fn handle_list(
    ctx: &RequestCtx<'_>,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let show_all = ctx
        .raw_req
        .get("all")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !ctx.audit_ok_or_unavailable(stream, "list", None, None, None) {
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    let parents: BTreeMap<u64, Option<u64>> = all
        .iter()
        .map(|(&id, s)| (id, s.spec.nesting.parent))
        .collect();
    let mut entries = Vec::new();
    for (id, sbx) in all {
        if let super::context::CallerOrigin::Sandbox { parent_id } = ctx.origin
            && !aos_sandbox_core::nesting::is_strict_ancestor(&parents, parent_id, id)
        {
            continue;
        }
        let obs = ctx.systemd.observe_unit(&unit(id)).await;
        let phase = observe_phase(true, obs.unit_state());
        let rec = sbx.authz_record(phase);
        if rank_of(&ctx.authz_pol, &ctx.peer, &rec) >= 1 {
            let directly_related = sbx.meta.owner == ctx.peer.uid
                || sbx.access.iter().any(|g| match g.subject {
                    Subject::User(u) => u == ctx.peer.uid,
                    Subject::Group(gid) => ctx.peer.groups.contains(&gid),
                });
            if show_all || directly_related || !is_admin(&ctx.authz_pol, &ctx.peer) {
                let mut entry = json!({
                    "id": id,
                    "name": sbx.spec.name,
                    "owner": sbx.meta.owner,
                    "phase": phase.as_str(),
                    "slot": sbx.meta.slot,
                    "busy": FileLock::is_busy(Path::new(&Item::Lock.path(id))),
                });
                if let Some(owner_name) = lookup_username(sbx.meta.owner)
                    && let Some(obj) = entry.as_object_mut()
                {
                    obj.insert("ownerName".to_string(), json!(owner_name));
                }
                entries.push(entry);
            }
        }
    }
    let _ = write_json_frame(
        stream,
        &json!({"version": 1, "result": "ok", "sandboxes": entries}),
    );
    Ok(())
}

/// Builds a strictly attenuated `limits` payload for a nested sandbox caller
/// (`CallerOrigin::Sandbox`), exposing only the parent sandbox's own base and
/// resource envelope with zero host policy internals (no host subnet, roots,
/// destinations, issuers, signer public keys, or store paths).
fn attenuated_sandbox_limits_body(parent: &crate::state::LoadedSandbox) -> Value {
    let max_disk = parent.spec.limits.disk.min(parent.spec.nesting.disk_pool);
    let internet = parent
        .spec
        .network
        .allow
        .iter()
        .any(|rule| matches!(rule.target, Target::Internet));
    json!({
        "version": 1,
        "result": "ok",
        "capacity": parent.spec.nesting.max_children,
        "maxDisk": max_disk,
        "maxMemory": parent.spec.limits.memory,
        "maxCpu": parent.spec.limits.cpu,
        "maxTasks": parent.spec.limits.tasks,
        "bases": [parent.spec.base],
        "attachRoots": [],
        "secretRoots": [],
        "socketRoots": [],
        "destinations": [],
        "internet": internet,
        "hostRegistry": false,
    })
}

/// Handles a `limits` request returning host policy limits and Terrane health.
///
/// For nested sandbox callers (`CallerOrigin::Sandbox`), returns only the
/// sanitized parent-attenuated envelope so host policy internals are never
/// disclosed over `child.sock`.
pub(crate) fn handle_limits(ctx: &RequestCtx<'_>, stream: &mut UnixStream) {
    let allowed = may_create(&ctx.authz_pol, &ctx.peer);
    let (res, body) = if !allowed {
        (
            WireResult::Decided(Response::Denied),
            json!({"version": 1, "result": "denied"}),
        )
    } else if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        match load_sandbox(parent_id).ok().flatten() {
            Some(parent) => (
                WireResult::Decided(Response::Ok),
                attenuated_sandbox_limits_body(&parent),
            ),
            None => (
                WireResult::Decided(Response::Denied),
                json!({"version": 1, "result": "denied"}),
            ),
        }
    } else {
        let mut obj = ctx
            .policy
            .to_json()
            .as_object()
            .cloned()
            .unwrap_or_default();
        obj.insert(
            "terrane".to_string(),
            probe_terrane_health(&ctx.policy.terrane),
        );
        obj.insert("version".to_string(), json!(1));
        obj.insert("result".to_string(), json!("ok"));
        (WireResult::Decided(Response::Ok), Value::Object(obj))
    };
    ctx.audit_and_send(
        stream,
        AuditRecord {
            verb: "limits".to_string(),
            sandbox: None,
            peer_uid: ctx.cred.uid,
            peer_pid: ctx.cred.pid,
            result: res,
            created: None,
            detail: None,
        },
        body,
    );
}

/// Handles a `status` request for sandbox `id`.
pub(crate) async fn handle_status(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_status_or_stats(ctx, id, "status", stream).await
}

/// Handles a `stats` request for sandbox `id`.
pub(crate) async fn handle_stats(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_status_or_stats(ctx, id, "stats", stream).await
}

async fn handle_status_or_stats(
    ctx: &RequestCtx<'_>,
    id: u64,
    verb: &'static str,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_authorize(id, verb, Op::View, LockMode::Shared, false, stream)
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, verb, Some(id), None, None) {
        return Ok(());
    }

    let sbx = &auth.sbx;
    let obs = &auth.obs;
    let phase = auth.phase;

    let proj = project_id(ctx.policy.project_base, sbx.meta.slot);
    let disk_used = u32::try_from(proj)
        .ok()
        .and_then(|p| get_project_usage(Path::new(STATE_ROOT), p).ok())
        .unwrap_or(0);
    let residue = if phase == Phase::Stopped {
        let pub_units = ctx
            .systemd
            .list_units_matching(&format!("aos-sandbox-{id}-pub-*"))
            .await
            .unwrap_or_default();
        detect_residue_with_units(id, &pub_units)
    } else {
        Vec::new()
    };
    let status = Status {
        id,
        name: sbx.spec.name.clone(),
        owner: sbx.meta.owner,
        phase,
        slot: sbx.meta.slot,
        busy: FileLock::is_busy(Path::new(&Item::Lock.path(id))),
        unit: unit(id),
        uid_first: host_uid(ctx.policy.uid_base, sbx.meta.slot, 0),
        project: proj,
        address: format_dotted(ctx.policy.address(sbx.meta.slot as u32)),
        memory_current: obs.memory_current,
        memory_peak: obs.memory_peak,
        memory_max: sbx.spec.limits.memory,
        cpu_usage: obs.cpu_usage,
        cpu_throttled: obs.cpu_throttled,
        tasks_current: obs.tasks_current,
        tasks_max: sbx.spec.limits.tasks,
        disk_used,
        disk_quota: sbx.spec.limits.disk,
        oom_kills: obs.oom_kills,
        roots: sbx.spec.roots.clone(),
        snapshots: list_named_entries(&PathBuf::from(sandbox_dir(id)).join("snapshots")),
        exports: list_named_entries(&PathBuf::from(sandbox_dir(id)).join("exports")),
        attachments: sbx
            .spec
            .attachments
            .iter()
            .map(|a| a.name.clone())
            .collect(),
        residue,
    };
    let mut obj = serde_json::to_value(&status)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    obj.insert("version".to_string(), json!(1));
    obj.insert("result".to_string(), json!("ok"));
    if let Some(owner_name) = lookup_username(sbx.meta.owner) {
        obj.insert("ownerName".to_string(), json!(owner_name));
    }
    obj.insert("configModules".to_string(), json!(list_config_modules(id)));
    obj.insert("network".to_string(), sbx.spec.network.to_json());
    obj.insert("spec".to_string(), sbx.spec.to_json());
    obj.insert(
        "caches".to_string(),
        collect_cache_status(id, &sbx.spec.caches),
    );
    let _ = write_json_frame(stream, &Value::Object(obj));
    Ok(())
}

/// Handles a `logs` request streaming console output for sandbox `id`.
pub(crate) async fn handle_logs(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_logs_or_events(ctx, id, false, stream).await
}

/// Handles an `events` request streaming audit and unit events for sandbox `id`.
pub(crate) async fn handle_events(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_logs_or_events(ctx, id, true, stream).await
}

async fn handle_logs_or_events(
    ctx: &RequestCtx<'_>,
    id: u64,
    events: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let verb = if events { "events" } else { "logs" };
    let Some(_auth) = ctx
        .lock_and_authorize(id, verb, Op::View, LockMode::None, false, stream)
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, verb, Some(id), None, None) {
        return Ok(());
    }

    write_json_frame(stream, &json!({"version": 1, "result": "ok"}))
        .map_err(|e| format!("send logs ok: {e}"))?;
    let job = json!({
        "lines": ctx.raw_req.get("lines").and_then(Value::as_u64),
        "since": ctx.raw_req.get("since").and_then(Value::as_str),
        "resumeAfter": ctx.raw_req.get("resume_after").and_then(Value::as_str),
        "follow": ctx.raw_req.get("follow").and_then(Value::as_bool).unwrap_or(false),
        "events": events,
        "auditOnly": ctx.raw_req.get("audit_only").and_then(Value::as_bool).unwrap_or(false),
        "json": ctx.raw_req.get("json").and_then(Value::as_bool).unwrap_or(false),
        "jsonLines": ctx.raw_req.get("json_lines").and_then(Value::as_bool).unwrap_or(false),
    });
    let _ = run_helper(
        ctx.config,
        &HelperCall::Logs(id),
        &job,
        Some(stream.as_raw_fd()),
    );
    Ok(())
}

/// Handles a `sessions` request returning active interactive sessions in sandbox `id`.
pub(crate) async fn handle_sessions(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_authorize(id, "sessions", Op::View, LockMode::Shared, false, stream)
        .await?
    else {
        return Ok(());
    };

    let sessions = if auth.phase == Phase::Running {
        let live_guest: Vec<Value> = match run_helper(
            ctx.config,
            &HelperCall::ExecRun(id),
            &json!({"do": "sessions"}),
            None,
        ) {
            Ok(stdout) => serde_json::from_str::<Vec<Value>>(&stdout).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let root_path = PathBuf::from(Runtime::Root.path(id));
        session_registry().merge_live_sessions(id, &root_path, &live_guest)
    } else {
        session_registry().clear_sandbox(id);
        Vec::new()
    };

    ctx.audit_and_send(
        stream,
        AuditRecord {
            verb: "sessions".to_string(),
            sandbox: Some(id),
            peer_uid: ctx.peer.uid,
            peer_pid: ctx.cred.pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
        json!({
            "version": 1,
            "result": "ok",
            "sessions": sessions,
        }),
    );
    Ok(())
}

/// Handles an `access` request listing owner and enriched access grants for sandbox `id`.
pub(crate) async fn handle_access(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_authorize(id, "access", Op::View, LockMode::Shared, false, stream)
        .await?
    else {
        return Ok(());
    };
    let sbx = &auth.sbx;

    let enriched_grants: Vec<Value> = sbx
        .access
        .iter()
        .map(|grant| {
            let mut val = grant_to_json(grant);
            if let Some(obj) = val.as_object_mut() {
                let subj_name = match grant.subject {
                    Subject::User(u) => lookup_username(u),
                    Subject::Group(g) => lookup_groupname(g),
                };
                if let Some(name) = subj_name {
                    obj.insert("subjectName".to_string(), json!(name));
                }
                if let Some(guest_user) = sbx.guest_users.get(&grant.subject) {
                    obj.insert("guestUser".to_string(), json!(guest_user));
                }
            }
            val
        })
        .collect();
    let mut body = json!({
        "version": 1,
        "result": "ok",
        "owner": sbx.meta.owner,
        "grants": enriched_grants,
    });
    if let Some(owner_name) = lookup_username(sbx.meta.owner)
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("ownerName".to_string(), json!(owner_name));
    }

    ctx.audit_and_send(
        stream,
        AuditRecord {
            verb: "access".to_string(),
            sandbox: Some(id),
            peer_uid: ctx.peer.uid,
            peer_pid: ctx.cred.pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
        body,
    );
    Ok(())
}

/// Handles a `share` request updating sandbox access grants and optional guest-user mappings.
pub(crate) async fn handle_share(
    ctx: &RequestCtx<'_>,
    id: u64,
    grants: Vec<Grant>,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_load(id, "share", LockMode::Exclusive, stream)
        .await?
    else {
        return Ok(());
    };
    let rec = auth.sbx.authz_record(auth.phase);
    if rank_of(&ctx.authz_pol, &ctx.peer, &rec) != 3 {
        ctx.send_simple_audited(
            stream,
            "share",
            Some(id),
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }

    let mut guest_users = BTreeMap::new();
    if let Some(raw_grants) = ctx.raw_req.get("grants").and_then(Value::as_array) {
        for entry in raw_grants {
            if let Ok(parsed_grant) = parse_grant_json(entry)
                && let Some(guest) = entry.get("guestUser").and_then(Value::as_str)
            {
                if !(valid_name(guest) || parse_number(guest).is_some()) {
                    ctx.send_simple_audited(stream, "share", Some(id), WireResult::Invalid);
                    return Ok(());
                }
                guest_users.insert(parsed_grant.subject, guest.to_string());
            }
        }
    }

    if !ctx.audit_ok_or_unavailable(stream, "share", Some(id), None, None) {
        return Ok(());
    }

    if let Err(err) = write_access_with_mappings(id, &grants, &guest_users) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "share", "message": err.to_string()}),
        );
    } else {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    }
    Ok(())
}

fn collect_cache_status(id: u64, caches: &[Cache]) -> Value {
    let entries: Vec<Value> = caches
        .iter()
        .enumerate()
        .map(|(index, cache)| {
            let data_dir = PathBuf::from(Item::Cache(index).path(id)).join("data");
            let (bytes, files) = measure_tree_usage(&data_dir);
            json!({
                "index": index,
                "path": cache.path,
                "seed": cache.seed,
                "bytes": bytes,
                "files": files,
            })
        })
        .collect();
    Value::Array(entries)
}

fn measure_tree_usage(root: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (bytes, files)
}
