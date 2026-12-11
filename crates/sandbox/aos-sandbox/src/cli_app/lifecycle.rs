//! Sandbox lifecycle, query, snapshot, store, attachment, export, network,
//! sharing, and cache CLI handlers for `aos-sandbox`.
//!
//! Each handler takes a [`CliClient`] and parsed [`Invocation`], issues the
//! corresponding JSON RPC frames to `aos-sandboxd`, and renders either
//! machine-readable JSON or human-readable output via [`super::format`].

use aos_sandbox_core::authz::Subject;
use aos_sandbox_core::cli::{Invocation, parse_grant, parse_rule};
use aos_sandbox_core::spec::{AttachSource, Attachment};
use aos_sandbox_core::wire::{grant_to_json, parse_grant_json};
use serde_json::{Map, Value, json};

use super::config::exec_guest_helper;
use super::format::{
    print_access_human, print_cache_status, print_dry_run_plan, print_export_terrane_human,
    print_json, print_limits_human, print_list_human, print_net_human, print_repair_dry_run_human,
    print_sessions_human, print_stats_human, print_status_human, print_string_array_human,
};
use super::rpc::{CliClient, flag_value, flag_values, has_flag};
use super::spec_builder::{
    build_configure_patch, build_create_spec, collect_supplied_secrets,
    load_config_modules_from_flags, parse_attachment_from_flags, resolve_grant_arg,
    resolve_rule_arg,
};
use super::transfer::{resolve_create_seed_plan, stream_seed_pack};
use crate::ipc::{read_json_frame, write_json_frame};
use crate::sys::{lookup_gid_by_name, lookup_uid_by_name};

/// Lists visible sandboxes (`list`, `ls`, `ps`).
pub(super) fn cmd_list(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "list",
        "all": has_flag(inv, "all"),
    }))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }
    if client.json {
        print_json(&reply);
    } else {
        print_list_human(&reply);
    }
    Ok(0)
}

/// Prints daemon capacity and per-sandbox limits (`limits`).
pub(super) fn cmd_limits(client: &CliClient<'_>) -> Result<i32, (i32, String)> {
    let reply = client.rpc_simple(&json!({"version": 1, "do": "limits"}))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }
    if client.json {
        print_json(&reply);
    } else {
        print_limits_human(&reply);
    }
    Ok(0)
}

/// Creates a new sandbox (`create`), optionally streaming a seed pack.
pub(super) fn cmd_create(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let limits_reply = client.rpc_simple(&json!({"version": 1, "do": "limits"}))?;
    let limits_code = client.check_reply(&limits_reply)?;
    if limits_code != 0 {
        return Ok(limits_code);
    }

    let spec = build_create_spec(client, inv, &limits_reply)?;
    let grants = flag_values(inv, "share")
        .into_iter()
        .map(|raw| {
            let parsed = parse_grant(raw).ok_or_else(|| (2, format!("invalid grant `{raw}`")))?;
            resolve_grant_arg(&parsed)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let dry_run = has_flag(inv, "dry-run");
    let seed_plan = match resolve_create_seed_plan(client, inv, dry_run)? {
        Ok(plan) => plan,
        Err(code) => return Ok(code),
    };
    let config_modules = load_config_modules_from_flags(inv)?;

    let mut req_obj = Map::new();
    req_obj.insert("version".to_string(), json!(1));
    req_obj.insert("do".to_string(), json!("create"));
    req_obj.insert("spec".to_string(), spec.to_json());
    req_obj.insert(
        "grants".to_string(),
        json!(grants.iter().map(grant_to_json).collect::<Vec<_>>()),
    );
    req_obj.insert("seed".to_string(), json!(seed_plan.seed_dir.is_some()));
    req_obj.insert("dry_run".to_string(), json!(dry_run));
    if let Some(mods) = config_modules {
        req_obj.insert("config_modules".to_string(), json!(mods));
    }
    if let Some((tref, domain)) = seed_plan.seed_terrane {
        req_obj.insert(
            "seed_terrane".to_string(),
            json!({"ref": tref, "domain": domain}),
        );
    }

    let mut stream = client.connect()?;
    write_json_frame(&mut stream, &Value::Object(req_obj))
        .map_err(|e| (1, format!("send create: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read create reply: {e}")))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    if dry_run {
        return Ok(print_dry_run_plan(&reply, client.json));
    }

    if let Some(seed_dir) = seed_plan.seed_dir.as_deref() {
        let final_code = stream_seed_pack(client, &mut stream, seed_dir)?;
        if final_code != 0 {
            return Ok(final_code);
        }
    }

    if client.json {
        print_json(&reply);
    } else if let Some(id) = reply.get("sandbox").and_then(Value::as_u64) {
        println!("{id}");
    }
    Ok(0)
}

/// Reconfigures an existing sandbox (`configure`).
pub(super) fn cmd_configure(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let status_reply = client.rpc_simple(&json!({"version": 1, "do": "status", "sandbox": id}))?;
    let status_code = client.check_reply(&status_reply)?;
    if status_code != 0 {
        return Ok(status_code);
    }

    let patched_spec = build_configure_patch(client, inv, &status_reply)?;
    let config_modules = load_config_modules_from_flags(inv)?;
    let dry_run = has_flag(inv, "dry-run");

    let mut req_obj = Map::new();
    req_obj.insert("version".to_string(), json!(1));
    req_obj.insert("do".to_string(), json!("configure"));
    req_obj.insert("sandbox".to_string(), json!(id));
    req_obj.insert("spec".to_string(), patched_spec.to_json());
    req_obj.insert("dry_run".to_string(), json!(dry_run));
    if let Some(mods) = config_modules {
        req_obj.insert("config_modules".to_string(), json!(mods));
    }

    let reply = client.rpc_simple(&Value::Object(req_obj))?;
    let code = client.check_reply(&reply)?;
    if code == 0 && dry_run {
        return Ok(print_dry_run_plan(&reply, client.json));
    }
    Ok(code)
}

/// Forks a sandbox into a new named sandbox (`fork`).
pub(super) fn cmd_fork(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let mut req = Map::new();
    req.insert("version".to_string(), json!(1));
    req.insert("do".to_string(), json!("fork"));
    req.insert("sandbox".to_string(), json!(id));
    req.insert("name".to_string(), json!(inv.args[1]));
    if let Some(snap) = flag_value(inv, "from-snapshot") {
        req.insert("from_snapshot".to_string(), json!(snap));
    }
    let reply = client.rpc_simple(&Value::Object(req))?;
    let code = client.check_reply(&reply)?;
    if code == 0 {
        if client.json {
            print_json(&reply);
        } else if let Some(new_id) = reply.get("sandbox").and_then(Value::as_u64) {
            println!("{new_id}");
        }
    }
    Ok(code)
}

/// Starts a stopped sandbox with optional supplied `--secret` values (`start`).
pub(super) fn cmd_start(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let secrets = collect_supplied_secrets(inv)?;
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "start",
        "sandbox": id,
        "secrets": secrets,
    }))?;
    client.check_reply(&reply)
}

/// Dispatches single-sandbox actions (`stop`, `freeze`, `thaw`, `remove`, `cache clear`).
pub(super) fn cmd_simple_action(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": inv.command.sends,
        "sandbox": id,
    }))?;
    client.check_reply(&reply)
}

/// Dispatches named two-argument actions (`snapshot create`, `snapshot delete`,
/// `restore`, `detach`, `export delete`).
pub(super) fn cmd_named_op(
    client: &CliClient<'_>,
    inv: &Invocation,
    op: &str,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": op,
        "sandbox": id,
        "name": inv.args[1],
    }))?;
    client.check_reply(&reply)
}

/// Runs or previews sandbox recovery actions (`repair`).
pub(super) fn cmd_repair(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let dry_run = has_flag(inv, "dry-run");
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "repair",
        "sandbox": id,
        "dry_run": dry_run,
    }))?;
    let code = client.check_reply(&reply)?;
    if code == 0 {
        if client.json {
            print_json(&reply);
        } else if dry_run {
            print_repair_dry_run_human(id, &reply);
        }
    }
    Ok(code)
}

/// Runs single-sandbox read queries (`status`, `stats`, `access`, `sessions`,
/// `store list`, `net show`, `cache status`).
pub(super) fn cmd_query(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let rpc_do = match inv.command.words {
        ["cache", "status"] => "status",
        _ => inv.command.sends,
    };
    let reply = client.rpc_simple(&json!({"version": 1, "do": rpc_do, "sandbox": id}))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    match (inv.command.words, client.json) {
        (["cache", "status"], _) => print_cache_status(&reply, client.json),
        (["store", "list"], true) => {
            print_json(&json!({"roots": reply.get("roots").cloned().unwrap_or_else(|| json!([]))}));
        }
        (["store", "list"], false) => print_string_array_human(&reply, "roots"),
        (["net", "show"], true) => {
            print_json(
                &json!({"network": reply.get("network").cloned().unwrap_or_else(|| json!({}))}),
            );
        }
        (["net", "show"], false) => print_net_human(&reply),
        (_, true) => print_json(&reply),
        (["status"], false) => print_status_human(&reply),
        (["stats"], false) => print_stats_human(&reply),
        (["access"], false) => print_access_human(&reply),
        (["sessions"], false) => print_sessions_human(&reply),
        _ => print_json(&reply),
    }
    Ok(0)
}

/// Lists snapshots or exports returned in a `names` array (`snapshot list`, `export list`).
pub(super) fn cmd_list_names(
    client: &CliClient<'_>,
    inv: &Invocation,
    op: &str,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let reply = client.rpc_simple(&json!({"version": 1, "do": op, "sandbox": id}))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }
    if client.json {
        print_json(&reply);
    } else {
        print_string_array_human(&reply, "names");
    }
    Ok(0)
}

/// Waits for a sandbox to reach a target phase (`wait`).
pub(super) fn cmd_wait(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let mut req = Map::new();
    req.insert("version".to_string(), json!(1));
    req.insert("do".to_string(), json!("wait"));
    req.insert("sandbox".to_string(), json!(id));
    if let Some(phase) = flag_value(inv, "for") {
        req.insert("for".to_string(), json!(phase));
    }
    if let Some(t) = flag_value(inv, "timeout").and_then(|s| s.parse::<u64>().ok()) {
        req.insert("timeout".to_string(), json!(t));
    }
    let reply = client.rpc_simple(&Value::Object(req))?;
    let code = client.check_reply(&reply)?;
    if code == 0 && client.json {
        print_json(&reply);
    }
    Ok(code)
}

/// Freezes (if running), snapshots, and stops a sandbox (`hibernate`).
pub(super) fn cmd_hibernate(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let snap_name = flag_value(inv, "snapshot").unwrap_or("hibernated");

    // Check current phase; freeze first if running so the snapshot is crash-consistent.
    let st = client.rpc_simple(&json!({"version": 1, "do": "status", "sandbox": id}))?;
    let st_code = client.check_reply(&st)?;
    if st_code != 0 {
        return Ok(st_code);
    }
    let phase = st.get("phase").and_then(Value::as_str).unwrap_or("stopped");
    if phase == "running" {
        let fr = client.rpc_simple(&json!({"version": 1, "do": "freeze", "sandbox": id}))?;
        let fc = client.check_reply(&fr)?;
        if fc != 0 {
            return Ok(fc);
        }
    }

    // Replace existing default hibernation snapshot if present.
    let _ = client.rpc_simple(&json!({
        "version": 1,
        "do": "snapshot-delete",
        "sandbox": id,
        "name": snap_name,
    }));
    let snap_reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "snapshot",
        "sandbox": id,
        "name": snap_name,
    }))?;
    let snap_code = client.check_reply(&snap_reply)?;
    if snap_code != 0 {
        if phase == "running" {
            let _ = client.rpc_simple(&json!({"version": 1, "do": "thaw", "sandbox": id}));
        }
        return Ok(snap_code);
    }

    if phase != "stopped" {
        let stop_reply = client.rpc_simple(&json!({"version": 1, "do": "stop", "sandbox": id}))?;
        let stop_code = client.check_reply(&stop_reply)?;
        if stop_code != 0 {
            return Ok(stop_code);
        }
    }
    if client.json {
        print_json(&json!({
            "sandbox": id,
            "snapshot": snap_name,
            "phase": "stopped",
        }));
    } else {
        println!("hibernated sandbox {id} to snapshot `{snap_name}`");
    }
    Ok(0)
}

/// Adds or removes a single Nix store root (`store add`, `store remove`).
pub(super) fn cmd_store_root_edit(
    client: &CliClient<'_>,
    inv: &Invocation,
    add: bool,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let (added, removed): (Vec<&str>, Vec<&str>) = if add {
        (vec![inv.args[1].as_str()], Vec::new())
    } else {
        (Vec::new(), vec![inv.args[1].as_str()])
    };
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "roots",
        "sandbox": id,
        "add": added,
        "remove": removed,
    }))?;
    client.check_reply(&reply)
}

/// Builds the in-guest `apm install` argument vector for `store install`,
/// selecting the read-only `/run/host/registry` mirror when `has_host_registry`
/// is `true`.
#[must_use]
pub fn build_apm_install_argv(packages: &[String], has_host_registry: bool) -> Vec<String> {
    let mut argv = vec![
        "apm".to_string(),
        "install".to_string(),
        "--yes".to_string(),
    ];
    if has_host_registry {
        argv.push("--registry".to_string());
        argv.push("file:///run/host/registry".to_string());
    }
    argv.extend(packages.iter().cloned());
    argv
}

/// Installs one or more `/nix/store/...` paths (via zero-copy `roots` sync)
/// and/or `apm` package names (via in-sandbox `apm install`, using the offline
/// host registry at `/run/host/registry` when configured).
pub(super) fn cmd_store_install(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;

    let mut targets: Vec<&str> = Vec::with_capacity(1 + inv.rest.len());
    targets.push(inv.args[1].as_str());
    for extra in &inv.rest {
        targets.push(extra.as_str());
    }

    let mut store_paths: Vec<String> = Vec::new();
    let mut packages: Vec<String> = Vec::new();
    for raw in targets {
        if raw.starts_with("/nix/store/") {
            if !aos_sandbox_core::spec::valid_store_path(raw) {
                return Err((2, format!("invalid store path `{raw}`")));
            }
            if !store_paths.iter().any(|p| p == raw) {
                store_paths.push(raw.to_string());
            }
        } else {
            if raw.is_empty()
                || raw.starts_with('-')
                || raw.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
            {
                return Err((2, format!("invalid package name `{raw}`")));
            }
            if !packages.iter().any(|p| p == raw) {
                packages.push(raw.to_string());
            }
        }
    }

    if !store_paths.is_empty() {
        let reply = client.rpc_simple(&json!({
            "version": 1,
            "do": "roots",
            "sandbox": id,
            "add": store_paths,
            "remove": [],
        }))?;
        let code = client.check_reply(&reply)?;
        if code != 0 {
            return Ok(code);
        }
        if !client.json {
            for p in &store_paths {
                println!("{p}");
            }
        }
    }

    if !packages.is_empty() {
        let limits_reply = client.rpc_simple(&json!({"version": 1, "do": "limits"}))?;
        let limits_code = client.check_reply(&limits_reply)?;
        if limits_code != 0 {
            return Ok(limits_code);
        }
        let has_host_registry = limits_reply
            .get("hostRegistry")
            .and_then(Value::as_str)
            .is_some_and(|dir| !dir.is_empty());
        let argv = build_apm_install_argv(&packages, has_host_registry);
        return exec_guest_helper(client, id, &argv, None);
    }

    Ok(0)
}

/// Publishes a named local snapshot into Terrane (`snapshot publish`).
pub(super) fn cmd_snapshot_publish(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let snap_name = &inv.args[1];
    let dest_ref = flag_value(inv, "to")
        .ok_or_else(|| (2, "snapshot publish requires --to <ref>".to_string()))?;
    let domain = flag_value(inv, "domain").unwrap_or("public");

    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "snapshot-publish",
        "sandbox": id,
        "name": snap_name,
        "to": dest_ref,
        "domain": domain,
    }))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }
    if client.json {
        print_json(&reply);
    } else {
        print_export_terrane_human(&reply, dest_ref);
    }
    Ok(0)
}

/// Restores a sandbox from either a local snapshot name or `--from-terrane <ref>` (`restore`).
pub(super) fn cmd_restore(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let local_name = inv.args.get(1).map(String::as_str);
    let from_terrane = flag_value(inv, "from-terrane");

    if local_name.is_some() && from_terrane.is_some() {
        return Err((
            2,
            "cannot specify both a local snapshot name and --from-terrane".to_string(),
        ));
    }

    let req = if let Some(src_ref) = from_terrane {
        let domain = flag_value(inv, "domain").unwrap_or("public");
        json!({
            "version": 1,
            "do": "restore",
            "sandbox": id,
            "from_terrane": {
                "ref": src_ref,
                "domain": domain,
            },
        })
    } else if let Some(name) = local_name {
        json!({
            "version": 1,
            "do": "restore",
            "sandbox": id,
            "name": name,
        })
    } else {
        return Err((
            2,
            "restore requires either a snapshot <name> or --from-terrane <ref>".to_string(),
        ));
    };

    let reply = client.rpc_simple(&req)?;
    let code = client.check_reply(&reply)?;
    if code == 0 && client.json {
        print_json(&reply);
    }
    Ok(code)
}

/// Attaches a host path, export, or Terrane reference into a sandbox (`attach`).
pub(super) fn cmd_attach(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let att = parse_attachment_from_flags(client, inv)?;
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "attach",
        "sandbox": id,
        "attachment": att.to_json(),
        "replace": has_flag(inv, "replace"),
    }))?;
    client.check_reply(&reply)
}

/// Refreshes a following Terrane attachment in place (`refresh`).
pub(super) fn cmd_refresh(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let att = Attachment {
        name: inv.args[1].clone(),
        source: AttachSource::Terrane {
            reference: "heads/refresh".to_string(),
            domain: "public".to_string(),
            subpath: String::new(),
            follow: true,
        },
        write: false,
        noexec: false,
    };
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "attach",
        "sandbox": id,
        "attachment": att.to_json(),
        "replace": true,
        "refresh": true,
    }))?;
    client.check_reply(&reply)
}

/// Creates a named immutable workspace export (`export create`).
pub(super) fn cmd_export_create(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let subpath = flag_value(inv, "subpath").unwrap_or("");
    let want_freeze = has_flag(inv, "freeze");
    let reply = match client.with_optional_freeze(id, want_freeze, || {
        client.rpc_simple(&json!({
            "version": 1,
            "do": "export",
            "sandbox": id,
            "name": inv.args[1],
            "subpath": subpath,
        }))
    })? {
        Ok(reply) => reply,
        Err(code) => return Ok(code),
    };
    client.check_reply(&reply)
}

/// Prints the host-visible noexec path of a named export (`export path`).
pub(super) fn cmd_export_path(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "export-view",
        "sandbox": id,
        "name": inv.args[1],
    }))?;
    let code = client.check_reply(&reply)?;
    if code == 0 {
        if client.json {
            print_json(&reply);
        } else if let Some(p) = reply.get("path").and_then(Value::as_str) {
            println!("{p}");
        }
    }
    Ok(code)
}

/// Adds or removes a sandbox egress rule (`net allow`, `net deny`).
pub(super) fn cmd_net_rule(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let rule_arg =
        parse_rule(&inv.args[1]).ok_or_else(|| (2, format!("invalid rule `{}`", inv.args[1])))?;
    let allow = resolve_rule_arg(client, rule_arg)?;
    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": inv.command.sends,
        "sandbox": id,
        "rule": allow.to_json(),
    }))?;
    client.check_reply(&reply)
}

/// Adds or replaces an access grant for a user or group (`share`).
pub(super) fn cmd_share(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let grant_arg =
        parse_grant(&inv.args[1]).ok_or_else(|| (2, format!("invalid grant `{}`", inv.args[1])))?;
    let new_grant = resolve_grant_arg(&grant_arg)?;
    let mut new_val = grant_to_json(&new_grant);
    if let Some(gu) = flag_value(inv, "as")
        && let Some(obj) = new_val.as_object_mut()
    {
        obj.insert("guestUser".to_string(), json!(gu));
    }
    update_grants(client, id, &new_grant.subject, Some(new_val))
}

/// Removes an access grant for a `user:NAME` or `group:NAME` subject (`unshare`).
pub(super) fn cmd_unshare(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let subject_raw = &inv.args[1];
    let (kind, name) = subject_raw.split_once(':').ok_or_else(|| {
        (
            2,
            format!("expected user:NAME or group:NAME, got `{subject_raw}`"),
        )
    })?;
    let target_subject = match kind {
        "user" => Subject::User(lookup_uid_by_name(name).map_err(|e| (2, e.to_string()))?),
        "group" => Subject::Group(lookup_gid_by_name(name).map_err(|e| (2, e.to_string()))?),
        _ => return Err((2, format!("unknown subject kind `{kind}`"))),
    };
    update_grants(client, id, &target_subject, None)
}

fn update_grants(
    client: &CliClient<'_>,
    id: u64,
    exclude: &Subject,
    append: Option<Value>,
) -> Result<i32, (i32, String)> {
    let access_reply = client.rpc_simple(&json!({"version": 1, "do": "access", "sandbox": id}))?;
    let code = client.check_reply(&access_reply)?;
    if code != 0 {
        return Ok(code);
    }

    let mut grants_json: Vec<Value> = access_reply
        .get("grants")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let g = parse_grant_json(v).ok()?;
            if &g.subject == exclude {
                return None;
            }
            let mut out = grant_to_json(&g);
            if let Some(gu) = v.get("guestUser").and_then(Value::as_str)
                && let Some(obj) = out.as_object_mut()
            {
                obj.insert("guestUser".to_string(), json!(gu));
            }
            Some(out)
        })
        .collect();
    if let Some(new_val) = append {
        grants_json.push(new_val);
    }

    let reply = client.rpc_simple(&json!({
        "version": 1,
        "do": "share",
        "sandbox": id,
        "grants": grants_json,
    }))?;
    client.check_reply(&reply)
}
