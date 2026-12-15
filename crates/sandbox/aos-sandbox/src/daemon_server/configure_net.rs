//! Persistent spec reconfiguration, live network rule updates, and firewall helpers.
//!
//! Handles `configure` (including `--dry-run`, XFS quota adjustments, and config
//! module updates), `allow` (widen: disk then firewall), `deny` (narrow:
//! firewall then disk), and `aos-sbx-net` helper invocations.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::Path;

use aos_sandbox_core::addr::format_dotted;
use aos_sandbox_core::alloc::project_id;
use aos_sandbox_core::authz::Response;
use aos_sandbox_core::firewall::{egress, host_in, install_with_proxy};
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::layout::{STATE_ROOT, host_lock};
use aos_sandbox_core::lifecycle::Op;
use aos_sandbox_core::nesting::{effective_disclosure_domain, is_strict_ancestor};
use aos_sandbox_core::report::AuditRecord;
use aos_sandbox_core::spec::{Allow, Spec};
use aos_sandbox_core::wire::WireResult;
use serde_json::{Value, json};

use crate::ipc::write_json_frame;
use crate::state::{LoadedSandbox, list_sandboxes, write_meta, write_spec};
use crate::sys::FileLock;
use crate::xfs::set_project_quota;

use super::DaemonConfig;
use super::config_modules::{list_config_modules, parse_config_modules, write_config_modules};
use super::context::{CallerOrigin, LockMode, RequestCtx, owner_refusals, references_valid};
use super::helpers::{helper_exists, run_helper};
use super::nesting::{
    check_nesting_attenuation, parent_map, send_nesting_refusals, sticky_taint_for_domain,
};

/// Handles a `configure` request for a stopped sandbox, including dry-run checks.
pub(crate) async fn handle_configure(
    ctx: &RequestCtx<'_>,
    id: u64,
    new_spec: Spec,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let dry_run = ctx
        .raw_req
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let config_modules = match parse_config_modules(ctx.raw_req.get("config_modules")) {
        Ok(mods) => mods,
        Err(_) => {
            ctx.send_simple_audited(stream, "configure", Some(id), WireResult::Invalid);
            return Ok(());
        }
    };

    let _host_lock =
        FileLock::lock_exclusive(Path::new(&host_lock())).map_err(|e| format!("lock host: {e}"))?;
    let Some(auth) = ctx
        .lock_and_authorize(
            id,
            "configure",
            Op::Configure,
            LockMode::Exclusive,
            true,
            stream,
        )
        .await?
    else {
        return Ok(());
    };
    let mut sbx = auth.sbx;

    if dry_run {
        handle_configure_dry_run(ctx, id, &sbx, &new_spec, stream);
        return Ok(());
    }

    // `nesting.parent` is immutable after creation so a nested child can never
    // be detached from its ancestor chain or reparented via `configure`.
    if new_spec.nesting.parent != sbx.spec.nesting.parent {
        ctx.audit_and_send(
            stream,
            AuditRecord {
                verb: "configure".to_string(),
                sandbox: Some(id),
                peer_uid: ctx.cred.uid,
                peer_pid: ctx.cred.pid,
                result: WireResult::Refused,
                created: None,
                detail: Some("parent-immutable".to_string()),
            },
            json!({
                "version": 1,
                "result": "refused",
                "refusals": ["parent-immutable"],
            }),
        );
        return Ok(());
    }

    let problems = new_spec.problems();
    if !problems.is_empty() {
        ctx.audit_problems(stream, "configure", Some(id), &problems);
        return Ok(());
    }

    let effective_domain =
        match effective_disclosure_domain(&new_spec, sbx.meta.disclosure_taint.as_deref()) {
            Ok(dom) => dom,
            Err(_) => {
                ctx.send_simple_audited(stream, "configure", Some(id), WireResult::Invalid);
                return Ok(());
            }
        };

    let refusals = owner_refusals(ctx.policy, &ctx.authz_pol, sbx.meta.owner, &new_spec);
    if !refusals.is_empty() {
        ctx.audit_refusals(stream, "configure", Some(id), &refusals);
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();

    // Enforce full ancestor-chain monotonic attenuation under `host_lock()`.
    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        let parents = parent_map(&all);
        if !is_strict_ancestor(&parents, parent_id, id) {
            ctx.send_simple_audited(
                stream,
                "configure",
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        let direct_parent = sbx.spec.nesting.parent.unwrap_or(parent_id);
        let nesting_refusals = check_nesting_attenuation(
            &all,
            parent_id,
            direct_parent,
            Some(id),
            &new_spec,
            sbx.meta.disclosure_taint.as_deref(),
            None,
        );
        if !nesting_refusals.is_empty() {
            send_nesting_refusals(ctx, stream, "configure", Some(id), &nesting_refusals);
            return Ok(());
        }
    }
    if new_spec.name != sbx.spec.name
        && all.values().any(|other| {
            other.meta.id != id
                && other.meta.owner == sbx.meta.owner
                && other.spec.name == new_spec.name
        })
    {
        ctx.send_simple_audited(
            stream,
            "configure",
            Some(id),
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }
    if new_spec.limits.disk > sbx.spec.limits.disk {
        let used_without_self: u64 = all
            .values()
            .filter(|other| other.meta.id != id)
            .map(|other| other.spec.limits.disk)
            .sum();
        if used_without_self.saturating_add(new_spec.limits.disk) > ctx.policy.pool {
            ctx.send_simple_audited(
                stream,
                "configure",
                Some(id),
                WireResult::Decided(Response::Exhausted),
            );
            return Ok(());
        }
    }
    if !references_valid(&all, sbx.meta.owner, &new_spec) {
        ctx.send_simple_audited(
            stream,
            "configure",
            Some(id),
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }
    if !ctx.audit_ok_or_unavailable(stream, "configure", Some(id), None, None) {
        return Ok(());
    }

    if new_spec.limits.disk != sbx.spec.limits.disk {
        let proj = project_id(ctx.policy.project_base, sbx.meta.slot);
        if let Ok(proj_u32) = u32::try_from(proj)
            && let Err(err) =
                set_project_quota(Path::new(STATE_ROOT), proj_u32, new_spec.limits.disk)
        {
            // Tolerate ENOTTY/EOPNOTSUPP on non-XFS test filesystems while failing on real quota errors.
            if !matches!(
                err.raw_os_error(),
                Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
            ) {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "quota", "message": err.to_string()}),
                );
                return Ok(());
            }
        }
    }

    if let Some(taint) = sticky_taint_for_domain(&effective_domain)
        && sbx.meta.disclosure_taint.as_deref() != Some(taint.as_str())
    {
        sbx.meta.disclosure_taint = Some(taint);
        if let Err(err) = write_meta(&sbx.meta) {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "configure", "message": err.to_string()}),
            );
            return Ok(());
        }
    }

    if let Err(err) = write_spec(id, &new_spec).and_then(|()| match &config_modules {
        Some(mods) => write_config_modules(id, mods),
        None => Ok(()),
    }) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "configure", "message": err.to_string()}),
        );
    } else {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    }
    Ok(())
}

fn handle_configure_dry_run(
    ctx: &RequestCtx<'_>,
    id: u64,
    sbx: &LoadedSandbox,
    new_spec: &Spec,
    stream: &mut UnixStream,
) {
    let problems: Vec<Value> = new_spec.problems().iter().map(|p| p.to_json()).collect();
    let mut refusals: Vec<Value> =
        owner_refusals(ctx.policy, &ctx.authz_pol, sbx.meta.owner, new_spec)
            .iter()
            .map(|r| r.to_json())
            .collect();
    if new_spec.nesting.parent != sbx.spec.nesting.parent {
        refusals.push(json!("parent-immutable"));
    }
    let all = list_sandboxes().unwrap_or_default();
    if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
        let direct_parent = sbx.spec.nesting.parent.unwrap_or(parent_id);
        for r in check_nesting_attenuation(
            &all,
            parent_id,
            direct_parent,
            Some(id),
            new_spec,
            sbx.meta.disclosure_taint.as_deref(),
            None,
        ) {
            refusals.push(json!(r.code()));
        }
    }
    let mut conflicts = Vec::new();
    if new_spec.name != sbx.spec.name
        && all.values().any(|other| {
            other.meta.id != id
                && other.meta.owner == sbx.meta.owner
                && other.spec.name == new_spec.name
        })
    {
        conflicts.push(json!("nameInUse"));
    }
    if !references_valid(&all, sbx.meta.owner, new_spec) {
        conflicts.push(json!("missingReference"));
    }
    let mut exhausted = Vec::new();
    if new_spec.limits.disk > sbx.spec.limits.disk {
        let used_without_self: u64 = all
            .values()
            .filter(|other| other.meta.id != id)
            .map(|other| other.spec.limits.disk)
            .sum();
        if used_without_self.saturating_add(new_spec.limits.disk) > ctx.policy.pool {
            exhausted.push(json!("poolExceeded"));
        }
    }
    let would_admit =
        problems.is_empty() && refusals.is_empty() && conflicts.is_empty() && exhausted.is_empty();
    ctx.audit_and_send(
        stream,
        AuditRecord {
            verb: "configure".to_string(),
            sandbox: Some(id),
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
            "problems": problems,
            "refusals": refusals,
            "conflicts": conflicts,
            "exhausted": exhausted,
            "effective_limits": {
                "memory": new_spec.limits.memory,
                "cpu": new_spec.limits.cpu,
                "tasks": new_spec.limits.tasks,
                "disk": new_spec.limits.disk,
            },
        }),
    );
}

/// Handles a `config-sync` request, atomically staging host-layered Nix
/// configuration modules and live-swapping `/run/host/config/modules` when the
/// sandbox is active.
pub(crate) async fn handle_config_sync(
    ctx: &RequestCtx<'_>,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_authorize(
            id,
            "config-sync",
            Op::Update,
            LockMode::Exclusive,
            true,
            stream,
        )
        .await?
    else {
        return Ok(());
    };

    let clear = ctx
        .raw_req
        .get("clear")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let modules = if clear {
        Vec::new()
    } else {
        match parse_config_modules(ctx.raw_req.get("config_modules")) {
            Ok(Some(mods)) => mods,
            Ok(None) | Err(_) => {
                ctx.send_simple_audited(stream, "config-sync", Some(id), WireResult::Invalid);
                return Ok(());
            }
        }
    };

    if !ctx.audit_ok_or_unavailable(stream, "config-sync", Some(id), None, None) {
        return Ok(());
    }

    if let Err(err) = write_config_modules(id, &modules) {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "failed",
                "step": "config-sync",
                "message": err.to_string(),
            }),
        );
        return Ok(());
    }

    let is_active = auth.phase.active();
    if is_active {
        let job = json!({
            "slot": auth.sbx.meta.slot,
            "uidBase": ctx.policy.uid_base,
        });
        if let Err(msg) = run_helper(ctx.config, &HelperCall::RootfsConfigSync(id), &job, None) {
            let _ = write_json_frame(
                stream,
                &json!({
                    "version": 1,
                    "result": "failed",
                    "step": "config-sync",
                    "message": msg,
                }),
            );
            return Ok(());
        }
    }

    let _ = write_json_frame(
        stream,
        &json!({
            "version": 1,
            "result": "ok",
            "config_modules": list_config_modules(id),
            "synced": is_active,
        }),
    );
    Ok(())
}

/// Handles an `allow` request adding an egress rule to sandbox `id`.
pub(crate) async fn handle_allow(
    ctx: &RequestCtx<'_>,
    id: u64,
    rule: Allow,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_net_rule_change(ctx, id, rule, true, stream).await
}

/// Handles a `deny` request removing an egress rule from sandbox `id`.
pub(crate) async fn handle_deny(
    ctx: &RequestCtx<'_>,
    id: u64,
    rule: Allow,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_net_rule_change(ctx, id, rule, false, stream).await
}

async fn handle_net_rule_change(
    ctx: &RequestCtx<'_>,
    id: u64,
    rule: Allow,
    is_allow: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let verb = if is_allow { "allow" } else { "deny" };
    // Acquire `host_lock()` BEFORE per-sandbox lock when mutating from `child.sock`
    // so ancestor-chain attenuation is evaluated atomically without lock inversion.
    let _host_lock = if is_allow && matches!(ctx.origin, CallerOrigin::Sandbox { .. }) {
        Some(
            FileLock::lock_exclusive(Path::new(&host_lock()))
                .map_err(|e| format!("lock host: {e}"))?,
        )
    } else {
        None
    };
    let Some(mut auth) = ctx
        .lock_and_authorize(id, verb, Op::Rules, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };

    if is_allow {
        if !auth.sbx.spec.network.allow.contains(&rule) {
            auth.sbx.spec.network.allow.push(rule);
        }
        let problems = auth.sbx.spec.problems();
        if !problems.is_empty() {
            ctx.audit_problems(stream, verb, Some(id), &problems);
            return Ok(());
        }
        let refusals = owner_refusals(
            ctx.policy,
            &ctx.authz_pol,
            auth.sbx.meta.owner,
            &auth.sbx.spec,
        );
        if !refusals.is_empty() {
            ctx.audit_refusals(stream, verb, Some(id), &refusals);
            return Ok(());
        }
        let all = list_sandboxes().unwrap_or_default();
        if let CallerOrigin::Sandbox { parent_id } = ctx.origin {
            let parents = parent_map(&all);
            if !is_strict_ancestor(&parents, parent_id, id) {
                ctx.send_simple_audited(
                    stream,
                    verb,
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
                send_nesting_refusals(ctx, stream, verb, Some(id), &nesting_refusals);
                return Ok(());
            }
        }
        if !references_valid(&all, auth.sbx.meta.owner, &auth.sbx.spec) {
            ctx.send_simple_audited(
                stream,
                verb,
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
    } else {
        auth.sbx.spec.network.allow.retain(|r| r != &rule);
    }

    if !ctx.audit_ok_or_unavailable(stream, verb, Some(id), None, None) {
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    let assigned_ip = u32::try_from(auth.sbx.meta.slot)
        .ok()
        .map(|slot| Ipv4Addr::from(ctx.policy.address(slot)));
    if is_allow {
        // Widening (`Net.widen`): disk first, then firewall, then live proxy & broker policy.
        write_spec(id, &auth.sbx.spec).map_err(|e| format!("write spec: {e}"))?;
        if auth.phase.active() {
            if let Err(msg) = run_net_rules_helper(ctx.config, ctx.policy, &auth.sbx, &all) {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "net", "message": msg}),
                );
                return Ok(());
            }
            if let Err(msg) = super::net_proxy_sync::sync_sandbox_policy_with_ip(
                ctx.config,
                &auth.sbx,
                assigned_ip,
                false,
            ) {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "net-proxy", "message": msg}),
                );
                return Ok(());
            }
            if auth.sbx.spec.nesting.build_broker
                && let Err(msg) = super::build_brokers::update_broker_network_policy(&auth.sbx)
            {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "build-broker", "message": msg}),
                );
                return Ok(());
            }
        }
    } else {
        // Narrowing (`Net.narrow`): revoke live proxy tunnels + update broker policy FIRST,
        // then narrow firewall (`conntrack -D`), then persist to disk. Any revocation
        // failure fails closed instead of silently returning `"ok"`.
        if auth.phase.active() {
            let proxy_res = super::net_proxy_sync::sync_sandbox_policy_with_ip(
                ctx.config,
                &auth.sbx,
                assigned_ip,
                true,
            );
            let broker_res = if auth.sbx.spec.nesting.build_broker {
                super::build_brokers::update_broker_network_policy(&auth.sbx).map(|_| ())
            } else {
                Ok(())
            };

            // If live proxy revocation failed while `net_proxy_port` is configured,
            // strip the proxy firewall rule immediately (fail-closed) before returning
            // an explicit failure to the caller.
            let include_proxy_rule = proxy_res.is_ok();
            let fw_res = run_net_rules_helper_with_proxy(
                ctx.config,
                ctx.policy,
                &auth.sbx,
                &all,
                include_proxy_rule,
            );

            if let Err(msg) = proxy_res {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "net-proxy", "message": msg}),
                );
                return Ok(());
            }
            if let Err(msg) = broker_res {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "build-broker", "message": msg}),
                );
                return Ok(());
            }
            if let Err(msg) = fw_res {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "net", "message": msg}),
                );
                return Ok(());
            }
        }
        write_spec(id, &auth.sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    }

    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}

/// Maps peer sandbox IDs belonging to the same owner to their IPv4 addresses.
pub(crate) fn same_owner_peers(
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
) -> BTreeMap<u64, u32> {
    all.iter()
        .filter(|(_, other)| other.meta.owner == sbx.meta.owner)
        .map(|(&pid, other)| (pid, policy.address(other.meta.slot as u32)))
        .collect()
}

/// Brings up the sandbox network namespace, veth pair, and initial firewall via `aos-sbx-net`.
pub(crate) fn run_net_up_helper(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
) -> Result<(), String> {
    let id = sbx.meta.id;
    if sbx.spec.network.is_offline() {
        let job = json!({ "offline": true });
        return run_helper(config, &HelperCall::NetUp(id), &job, None).map(|_| ());
    }
    let addr = policy.address(sbx.meta.slot as u32);
    let gw = policy.gateway();
    let peers = same_owner_peers(policy, sbx, all);
    let forward = egress(addr, &peers, &sbx.spec.network);
    let host = host_in(addr, gw, &sbx.spec.network);
    let script = install_with_proxy(
        policy.subnet,
        id,
        &forward,
        &host,
        gw,
        config.net_proxy_port,
    );

    let job = json!({
        "address": format_dotted(addr),
        "gateway": format_dotted(gw),
        "script": script,
    });
    run_helper(config, &HelperCall::NetUp(id), &job, None).map(|_| ())
}

/// Reapplies firewall egress/ingress rules for an active sandbox via `aos-sbx-net`.
pub(crate) fn run_net_rules_helper(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
) -> Result<(), String> {
    run_net_rules_helper_with_proxy(config, policy, sbx, all, true)
}

fn run_net_rules_helper_with_proxy(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
    allow_proxy_port: bool,
) -> Result<(), String> {
    if !helper_exists(config, "aos-sbx-net") {
        return Ok(());
    }
    let id = sbx.meta.id;
    let addr = policy.address(sbx.meta.slot as u32);
    let gw = policy.gateway();
    let peers = same_owner_peers(policy, sbx, all);
    let forward = egress(addr, &peers, &sbx.spec.network);
    let host = host_in(addr, gw, &sbx.spec.network);
    let proxy_port = (allow_proxy_port && !sbx.spec.network.is_offline())
        .then_some(config.net_proxy_port)
        .flatten();
    let script = install_with_proxy(policy.subnet, id, &forward, &host, gw, proxy_port);

    let job = json!({
        "address": format_dotted(addr),
        "script": script,
    });
    run_helper(config, &HelperCall::NetRules(id), &job, None).map(|_| ())
}
