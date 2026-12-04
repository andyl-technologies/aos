//! Unprivileged `aos-sandbox` CLI client.
//!
//! Parses command lines using [`aos_sandbox_core::cli::parse`], resolves
//! sandbox names via `list` + [`aos_sandbox_core::cli::pick`], communicates
//! strictly over `/run/aos-sandbox/daemon.sock`, handles PTY / pipe I/O and
//! port forwarding in-process, and exits with the exact codes specified by
//! `Sandbox.Wire.Result.exitCode` and `Sandbox.Init.exitStatus`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;

use aos_sandbox_core::addr::{format_dotted, parse_dotted};
use aos_sandbox_core::cli::{
    CliError, Invocation, RuleTarget, SecretFrom, canonical_path, parse as parse_cli, parse_grant,
    parse_publish, parse_rule, parse_secret, parse_size, pick,
};
use aos_sandbox_core::init_proto::{Control, DEFAULT_LIMIT, Reply, exit_status};
use aos_sandbox_core::layout::daemon_socket;
use aos_sandbox_core::spec::{
    Allow, AttachSource, Attachment, Cache, Limits, Network, Secret, SecretSource, Socket, Spec,
    StoreMode, Target,
};
use aos_sandbox_core::wire::{WireResult, grant_to_json};
use base64::Engine;
use serde_json::{Map, Value, json};

use crate::ipc::{read_json_frame, write_json_frame};
use crate::sys::{
    create_pipe, lookup_gid_by_name, lookup_uid_by_name, recv_msg_with_fds, send_msg_with_fds,
};

/// Runs the `aos-sandbox` CLI and returns the POSIX process exit code.
#[must_use]
pub fn run_cli(args: &[String]) -> i32 {
    let invocation = match parse_cli(args) {
        Ok(inv) => inv,
        Err(err) => {
            let (code, about) = err.code();
            if about.is_empty() {
                eprintln!("aos-sandbox: {code}");
            } else {
                eprintln!("aos-sandbox: {code}: {}", about.join(" "));
            }
            return 2;
        }
    };

    let sock_path =
        PathBuf::from(std::env::var("AOS_SANDBOX_SOCKET").unwrap_or_else(|_| daemon_socket()));

    match execute_invocation(&sock_path, &invocation) {
        Ok(code) => code,
        Err((code, msg)) => {
            if !msg.is_empty() {
                eprintln!("aos-sandbox: {msg}");
            }
            code
        }
    }
}

fn execute_invocation(sock_path: &Path, inv: &Invocation) -> Result<i32, (i32, String)> {
    let words = inv.command.words;
    let json_output = has_flag(inv, "json");

    match words {
        ["list"] => {
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "list", "all": has_flag(inv, "all")}),
            )?;
            let code = check_reply(&reply)?;
            if code != 0 {
                return Ok(code);
            }
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&reply).unwrap_or_default()
                );
            } else if let Some(arr) = reply.get("sandboxes").and_then(Value::as_array) {
                for s in arr {
                    println!(
                        "{}\t{}\t{}\towner={}\tslot={}",
                        s["id"],
                        s["name"].as_str().unwrap_or(""),
                        s["phase"].as_str().unwrap_or(""),
                        s["owner"],
                        s["slot"],
                    );
                }
            }
            Ok(0)
        }

        ["limits"] => {
            let reply = rpc_simple(sock_path, &json!({"version": 1, "do": "limits"}))?;
            let code = check_reply(&reply)?;
            if code != 0 {
                return Ok(code);
            }
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&reply).unwrap_or_default()
                );
            } else {
                print_limits_human(&reply);
            }
            Ok(0)
        }

        ["create"] => cmd_create(sock_path, inv),

        ["configure"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let status_reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "status", "sandbox": id}),
            )?;
            let status_code = check_reply(&status_reply)?;
            if status_code != 0 {
                return Ok(status_code);
            }
            let base_spec = build_spec_from_flags(sock_path, inv, None, Some(&status_reply))?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "configure", "sandbox": id, "spec": base_spec.to_json()}),
            )?;
            check_reply(&reply)
        }

        ["fork"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "fork", "sandbox": id, "name": inv.args[1]}),
            )?;
            let code = check_reply(&reply)?;
            if code == 0
                && let Some(new_id) = reply.get("sandbox").and_then(Value::as_u64)
            {
                println!("{new_id}");
            }
            Ok(code)
        }

        ["start"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let secrets = collect_supplied_secrets(inv)?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "start", "sandbox": id, "secrets": secrets}),
            )?;
            check_reply(&reply)
        }

        ["stop"] | ["freeze"] | ["thaw"] | ["remove"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": inv.command.sends, "sandbox": id}),
            )?;
            check_reply(&reply)
        }

        ["repair"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let dry_run = has_flag(inv, "dry-run");
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "repair", "sandbox": id, "dry_run": dry_run}),
            )?;
            let code = check_reply(&reply)?;
            if code == 0 && dry_run {
                let phase = reply["phase"].as_str().unwrap_or("unknown");
                let actions: Vec<&str> = reply["actions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                if actions.is_empty() {
                    println!("sandbox {id} ({phase}): clean (no repair actions needed)");
                } else {
                    println!("sandbox {id} ({phase}): would run {}", actions.join(", "));
                }
            }
            Ok(code)
        }

        ["status"] | ["stats"] | ["access"] | ["store", "list"] | ["net", "show"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": inv.command.sends, "sandbox": id}),
            )?;
            let code = check_reply(&reply)?;
            if code != 0 {
                return Ok(code);
            }
            match (words, json_output) {
                (["store", "list"], true) => {
                    let out = json!({"roots": reply.get("roots").cloned().unwrap_or_else(|| json!([]))});
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                }
                (["store", "list"], false) => {
                    if let Some(roots) = reply.get("roots").and_then(Value::as_array) {
                        for r in roots {
                            if let Some(s) = r.as_str() {
                                println!("{s}");
                            }
                        }
                    }
                }
                (["net", "show"], true) => {
                    let out = json!({"network": reply.get("network").cloned().unwrap_or_else(|| json!({}))});
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                }
                (["net", "show"], false) => print_net_human(&reply),
                (_, true) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&reply).unwrap_or_default()
                    );
                }
                (["status"], false) => print_status_human(&reply),
                (["stats"], false) => print_stats_human(&reply),
                (["access"], false) => print_access_human(&reply),
                _ => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&reply).unwrap_or_default()
                    );
                }
            }
            Ok(0)
        }

        ["wait"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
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
            let reply = rpc_simple(sock_path, &Value::Object(req))?;
            check_reply(&reply)
        }

        ["exec"] => cmd_exec(sock_path, inv, false),
        ["shell"] => cmd_exec(sock_path, inv, true),
        ["forward"] => cmd_forward(sock_path, inv),

        ["job", sub] => cmd_job(sock_path, inv, sub),

        ["snapshot", "create"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "snapshot", "sandbox": id, "name": inv.args[1]}),
            )?;
            check_reply(&reply)
        }
        ["snapshot", "list"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "snapshots", "sandbox": id}),
            )?;
            let code = check_reply(&reply)?;
            if code != 0 {
                return Ok(code);
            }
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&reply).unwrap_or_default()
                );
            } else if let Some(names) = reply.get("names").and_then(Value::as_array) {
                for n in names {
                    if let Some(s) = n.as_str() {
                        println!("{s}");
                    }
                }
            }
            Ok(0)
        }
        ["snapshot", "delete"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "snapshot-delete", "sandbox": id, "name": inv.args[1]}),
            )?;
            check_reply(&reply)
        }
        ["restore"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "restore", "sandbox": id, "name": inv.args[1]}),
            )?;
            check_reply(&reply)
        }

        ["store", "add"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "roots", "sandbox": id, "add": [inv.args[1]], "remove": []}),
            )?;
            check_reply(&reply)
        }
        ["store", "remove"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "roots", "sandbox": id, "add": [], "remove": [inv.args[1]]}),
            )?;
            check_reply(&reply)
        }

        ["attach"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let name = inv.args[1].clone();
            let source_raw = &inv.args[2];
            let write = has_flag(inv, "write");
            let replace = has_flag(inv, "replace");
            let is_export = has_flag(inv, "export");

            let source = if is_export {
                let (exp_sbx_raw, exp_name) = source_raw
                    .split_once('/')
                    .ok_or_else(|| (2, format!("invalid export ref `{source_raw}`")))?;
                let exp_id = resolve_sandbox_id(sock_path, exp_sbx_raw)?;
                AttachSource::Export {
                    exporter: exp_id,
                    name: exp_name.to_string(),
                }
            } else {
                let cwd = std::env::current_dir()
                    .map_err(|e| (1, format!("cwd: {e}")))?
                    .to_string_lossy()
                    .into_owned();
                let abs = canonical_path(&cwd, source_raw)
                    .ok_or_else(|| (2, format!("invalid host path `{source_raw}`")))?;
                AttachSource::Host(abs)
            };

            let att = Attachment {
                name,
                source,
                write,
            };
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "attach", "sandbox": id, "attachment": att.to_json(), "replace": replace}),
            )?;
            check_reply(&reply)
        }
        ["detach"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "detach", "sandbox": id, "name": inv.args[1]}),
            )?;
            check_reply(&reply)
        }

        ["export", "create"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let subpath = flag_value(inv, "subpath").unwrap_or("");
            let want_freeze = has_flag(inv, "freeze");
            let mut froze = false;
            if want_freeze {
                let st = rpc_simple(
                    sock_path,
                    &json!({"version": 1, "do": "status", "sandbox": id}),
                )?;
                if st.get("phase").and_then(Value::as_str) == Some("running") {
                    let fr = rpc_simple(
                        sock_path,
                        &json!({"version": 1, "do": "freeze", "sandbox": id}),
                    )?;
                    let fc = check_reply(&fr)?;
                    if fc != 0 {
                        return Ok(fc);
                    }
                    froze = true;
                }
            }
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "export", "sandbox": id, "name": inv.args[1], "subpath": subpath}),
            );
            if froze {
                let _ = rpc_simple(
                    sock_path,
                    &json!({"version": 1, "do": "thaw", "sandbox": id}),
                );
            }
            check_reply(&reply?)
        }
        ["export", "list"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "exports", "sandbox": id}),
            )?;
            let code = check_reply(&reply)?;
            if code != 0 {
                return Ok(code);
            }
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&reply).unwrap_or_default()
                );
            } else if let Some(names) = reply.get("names").and_then(Value::as_array) {
                for n in names {
                    if let Some(s) = n.as_str() {
                        println!("{s}");
                    }
                }
            }
            Ok(0)
        }
        ["export", "delete"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "export-delete", "sandbox": id, "name": inv.args[1]}),
            )?;
            check_reply(&reply)
        }
        ["export", "path"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "export-view", "sandbox": id, "name": inv.args[1]}),
            )?;
            let code = check_reply(&reply)?;
            if code == 0
                && let Some(p) = reply.get("path").and_then(Value::as_str)
            {
                println!("{p}");
            }
            Ok(code)
        }

        ["net", "allow"] | ["net", "deny"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let rule_arg = parse_rule(&inv.args[1])
                .ok_or_else(|| (2, format!("invalid rule `{}`", inv.args[1])))?;
            let allow = resolve_rule_arg(sock_path, rule_arg)?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": inv.command.sends, "sandbox": id, "rule": allow.to_json()}),
            )?;
            check_reply(&reply)
        }

        ["share"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let grant_arg = parse_grant(&inv.args[1])
                .ok_or_else(|| (2, format!("invalid grant `{}`", inv.args[1])))?;
            let new_grant = resolve_grant_arg(&grant_arg)?;
            let access_reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "access", "sandbox": id}),
            )?;
            let code = check_reply(&access_reply)?;
            if code != 0 {
                return Ok(code);
            }
            let mut grants: Vec<aos_sandbox_core::authz::Grant> = access_reply
                .get("grants")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| aos_sandbox_core::wire::parse_grant_json(v).ok())
                .collect();
            grants.retain(|g| g.subject != new_grant.subject);
            grants.push(new_grant);
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "share", "sandbox": id, "grants": grants.iter().map(grant_to_json).collect::<Vec<_>>()}),
            )?;
            check_reply(&reply)
        }
        ["unshare"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let subject_raw = &inv.args[1];
            let (kind, name) = subject_raw.split_once(':').ok_or_else(|| {
                (
                    2,
                    format!("expected user:NAME or group:NAME, got `{subject_raw}`"),
                )
            })?;
            let target_subject = match kind {
                "user" => aos_sandbox_core::authz::Subject::User(
                    lookup_uid_by_name(name).map_err(|e| (2, e.to_string()))?,
                ),
                "group" => aos_sandbox_core::authz::Subject::Group(
                    lookup_gid_by_name(name).map_err(|e| (2, e.to_string()))?,
                ),
                _ => return Err((2, format!("unknown subject kind `{kind}`"))),
            };
            let access_reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "access", "sandbox": id}),
            )?;
            let code = check_reply(&access_reply)?;
            if code != 0 {
                return Ok(code);
            }
            let mut grants: Vec<aos_sandbox_core::authz::Grant> = access_reply
                .get("grants")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| aos_sandbox_core::wire::parse_grant_json(v).ok())
                .collect();
            grants.retain(|g| g.subject != target_subject);
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "share", "sandbox": id, "grants": grants.iter().map(grant_to_json).collect::<Vec<_>>()}),
            )?;
            check_reply(&reply)
        }

        ["cache", "clear"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "cache-clear", "sandbox": id}),
            )?;
            check_reply(&reply)
        }

        ["logs"] | ["events"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let mut req = Map::new();
            req.insert("version".to_string(), json!(1));
            req.insert("do".to_string(), json!(inv.command.sends));
            req.insert("sandbox".to_string(), json!(id));
            if let Some(lines) = flag_value(inv, "lines").and_then(|s| s.parse::<u64>().ok()) {
                req.insert("lines".to_string(), json!(lines));
            }
            if let Some(since) = flag_value(inv, "since") {
                req.insert("since".to_string(), json!(since));
            }
            req.insert("follow".to_string(), json!(has_flag(inv, "follow")));
            req.insert("json".to_string(), json!(json_output));

            let mut stream = connect_daemon(sock_path)?;
            write_json_frame(&mut stream, &Value::Object(req))
                .map_err(|e| (1, format!("send request: {e}")))?;
            let reply =
                read_json_frame(&mut stream).map_err(|e| (1, format!("read reply: {e}")))?;
            let code = check_reply(&reply)?;
            if code != 0 {
                return Ok(code);
            }
            let _ = io::copy(&mut stream, &mut io::stdout());
            Ok(0)
        }

        _ => Err((2, format!("unhandled command `{}`", words.join(" ")))),
    }
}

fn cmd_create(sock_path: &Path, inv: &Invocation) -> Result<i32, (i32, String)> {
    let limits_reply = rpc_simple(sock_path, &json!({"version": 1, "do": "limits"}))?;
    let limits_code = check_reply(&limits_reply)?;
    if limits_code != 0 {
        return Ok(limits_code);
    }

    let spec = build_spec_from_flags(sock_path, inv, Some(&limits_reply), None)?;
    let grants: Vec<aos_sandbox_core::authz::Grant> = flag_values(inv, "share")
        .into_iter()
        .map(|raw| {
            let parsed = parse_grant(raw).ok_or_else(|| (2, format!("invalid grant `{raw}`")))?;
            resolve_grant_arg(&parsed)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let seed_flag = flag_value(inv, "seed").map(PathBuf::from);
    let seed_export_flag = flag_value(inv, "seed-export");
    if seed_flag.is_some() && seed_export_flag.is_some() {
        return Err((2, "cannot specify both --seed and --seed-export".to_string()));
    }
    let seed_path = if let Some(raw_ref) = seed_export_flag {
        let (exp_sbx_raw, exp_name) = raw_ref
            .split_once('/')
            .ok_or_else(|| (2, format!("invalid --seed-export `{raw_ref}`")))?;
        let exp_id = resolve_sandbox_id(sock_path, exp_sbx_raw)?;
        let view_reply = rpc_simple(
            sock_path,
            &json!({"version": 1, "do": "export-view", "sandbox": exp_id, "name": exp_name}),
        )?;
        let view_code = check_reply(&view_reply)?;
        if view_code != 0 {
            return Ok(view_code);
        }
        let view_path = view_reply
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| (1, "export-view returned no path".to_string()))?;
        Some(PathBuf::from(view_path))
    } else {
        seed_flag
    };
    let has_seed = seed_path.is_some();

    let req = json!({
        "version": 1,
        "do": "create",
        "spec": spec.to_json(),
        "grants": grants.iter().map(grant_to_json).collect::<Vec<_>>(),
        "seed": has_seed,
    });

    let mut stream = connect_daemon(sock_path)?;
    write_json_frame(&mut stream, &req).map_err(|e| (1, format!("send create: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read create reply: {e}")))?;
    let code = check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    if let Some(seed_dir) = seed_path {
        crate::nar::write_nar(&seed_dir, &mut stream)
            .map_err(|e| (1, format!("stream seed NAR: {e}")))?;
        let _ = stream.shutdown(Shutdown::Write);
        let final_reply =
            read_json_frame(&mut stream).map_err(|e| (1, format!("read seed reply: {e}")))?;
        let final_code = check_reply(&final_reply)?;
        if final_code != 0 {
            return Ok(final_code);
        }
    }

    if let Some(id) = reply.get("sandbox").and_then(Value::as_u64) {
        println!("{id}");
    }
    Ok(0)
}

fn cmd_exec(sock_path: &Path, inv: &Invocation, is_shell: bool) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
    let detach = !is_shell && has_flag(inv, "detach");
    let no_tty = has_flag(inv, "no-tty");
    let tty = if detach || no_tty {
        false
    } else if is_shell || has_flag(inv, "tty") {
        true
    } else {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    };

    let argv = if is_shell {
        vec!["/bin/sh".to_string(), "-i".to_string()]
    } else if inv.rest.is_empty() {
        return Err((2, "missing command to execute".to_string()));
    } else {
        inv.rest.clone()
    };

    let env: Vec<Value> = flag_values(inv, "env")
        .into_iter()
        .filter_map(|raw| raw.split_once('='))
        .map(|(k, v)| json!({"name": k, "value": v}))
        .collect();
    let limit = flag_value(inv, "output-limit")
        .and_then(parse_size)
        .unwrap_or(DEFAULT_LIMIT);

    let mut req = Map::new();
    req.insert("version".to_string(), json!(1));
    req.insert("do".to_string(), json!("exec"));
    req.insert("sandbox".to_string(), json!(id));
    req.insert("argv".to_string(), json!(argv));
    req.insert("env".to_string(), json!(env));
    req.insert("tty".to_string(), json!(tty));
    req.insert("detach".to_string(), json!(detach));
    req.insert("limit".to_string(), json!(limit));
    if let Some(u) = flag_value(inv, "user").and_then(|s| s.parse::<u32>().ok()) {
        req.insert("user".to_string(), json!(u));
    }
    if let Some(g) = flag_value(inv, "group").and_then(|s| s.parse::<u32>().ok()) {
        req.insert("group".to_string(), json!(g));
    }
    if let Some(wd) = flag_value(inv, "workdir") {
        req.insert("workdir".to_string(), json!(wd));
    }
    if let Ok(term) = std::env::var("TERM") {
        req.insert("term".to_string(), json!(term));
    }
    if tty
        && let Some((rows, cols)) = query_terminal_size()
    {
        req.insert("rows".to_string(), json!(rows));
        req.insert("cols".to_string(), json!(cols));
    }

    let mut stream = connect_daemon(sock_path)?;
    write_json_frame(&mut stream, &Value::Object(req))
        .map_err(|e| (125, format!("send exec: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (125, format!("read exec reply: {e}")))?;
    if reply.get("result").and_then(Value::as_str) != Some("ok") {
        let _ = check_reply(&reply);
        return Ok(125);
    }

    if detach {
        if let Some(job_id) = reply.get("job").and_then(Value::as_u64) {
            println!("{job_id}");
        }
        return Ok(0);
    }

    let mut marker = [0u8; 8];
    let (n, fds) = recv_msg_with_fds(stream.as_fd(), &mut marker, 4)
        .map_err(|e| (255, format!("receive exec descriptors: {e}")))?;
    if n == 0 {
        return Ok(255);
    }

    if marker[0] == b'T' {
        let mut iter = fds.into_iter();
        let (Some(ctrl_sock), Some(pty_fd)) = (iter.next(), iter.next()) else {
            return Ok(255);
        };
        Ok(pump_pty(ctrl_sock, pty_fd, has_flag(inv, "no-stdin")))
    } else if marker[0] == b'P' {
        let mut iter = fds.into_iter();
        let (Some(ctrl_sock), Some(in_w), Some(out_r), Some(err_r)) =
            (iter.next(), iter.next(), iter.next(), iter.next())
        else {
            return Ok(255);
        };
        Ok(pump_pipes(
            ctrl_sock,
            in_w,
            out_r,
            err_r,
            has_flag(inv, "no-stdin"),
        ))
    } else {
        Ok(255)
    }
}

static SIGNAL_PIPE_W: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_forwarded_signal(sig: libc::c_int) {
    let fd = SIGNAL_PIPE_W.load(Ordering::Relaxed);
    if fd >= 0 && (1..=255).contains(&sig) {
        let byte = sig as u8;
        // SAFETY: Async-signal-safe 1-byte write to non-blocking self-pipe.
        let _ = unsafe { libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1) };
    }
}

struct SignalForwarderGuard {
    saved: Vec<(libc::c_int, libc::sigaction)>,
    pipe_w: Option<OwnedFd>,
    worker: Option<thread::JoinHandle<()>>,
}

impl SignalForwarderGuard {
    fn start(ctrl_fd: RawFd, pty_fd: Option<RawFd>) -> Option<Self> {
        let (r_fd, w_fd) = create_pipe().ok()?;
        // SAFETY: Making signal self-pipe write end nonblocking so signal handler never blocks.
        unsafe {
            let flags = libc::fcntl(w_fd.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(w_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        SIGNAL_PIPE_W.store(w_fd.as_raw_fd(), Ordering::SeqCst);

        let mut signals = vec![
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGUSR1,
            libc::SIGUSR2,
        ];
        if pty_fd.is_some() {
            signals.push(libc::SIGWINCH);
        }

        let mut saved = Vec::with_capacity(signals.len());
        for sig in signals {
            // SAFETY: Zero-initialized `sigaction` with async-signal-safe handler.
            let mut new_act: libc::sigaction = unsafe { std::mem::zeroed() };
            new_act.sa_sigaction = handle_forwarded_signal as *const () as usize;
            new_act.sa_flags = libc::SA_RESTART;
            // SAFETY: Installing signal handler and saving previous disposition.
            let mut old_act: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(sig, &raw const new_act, &raw mut old_act) } == 0 {
                saved.push((sig, old_act));
            }
        }

        let worker = thread::spawn(move || {
            let mut reader = File::from(r_fd);
            let mut byte = [0u8; 1];
            while reader.read_exact(&mut byte).is_ok() {
                let sig = i32::from(byte[0]);
                if sig == libc::SIGWINCH {
                    if let Some(pfd) = pty_fd
                        && let Some((rows, cols)) = query_terminal_size()
                    {
                        let ws = libc::winsize {
                            ws_row: rows,
                            ws_col: cols,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        };
                        // SAFETY: Forwarding terminal resize via `TIOCSWINSZ` to open PTY master.
                        let _ = unsafe { libc::ioctl(pfd, libc::TIOCSWINSZ, &raw const ws) };
                    }
                } else {
                    let frame = Control::Signal(byte[0]).encode();
                    // SAFETY: `ctrl_fd` stays open while `SignalForwarderGuard` is alive.
                    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(ctrl_fd) };
                    let _ = send_msg_with_fds(borrowed, &frame, &[]);
                }
            }
        });

        Some(Self {
            saved,
            pipe_w: Some(w_fd),
            worker: Some(worker),
        })
    }
}

impl Drop for SignalForwarderGuard {
    fn drop(&mut self) {
        SIGNAL_PIPE_W.store(-1, Ordering::SeqCst);
        for (sig, old_act) in &self.saved {
            // SAFETY: Restoring previous signal handler disposition.
            let _ = unsafe { libc::sigaction(*sig, old_act, std::ptr::null_mut()) };
        }
        // Close write end first so the signal-watcher thread observes EOF and exits
        // before `ctrl_sock` or `pty_fd` are closed by the caller.
        drop(self.pipe_w.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn query_terminal_size() -> Option<(u16, u16)> {
    for fd in [io::stdout().as_raw_fd(), io::stdin().as_raw_fd()] {
        // SAFETY: Querying terminal window size via `TIOCGWINSZ`.
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut ws) } == 0
            && ws.ws_row > 0
            && ws.ws_col > 0
        {
            return Some((ws.ws_row, ws.ws_col));
        }
    }
    None
}

fn pump_pipes(
    ctrl_sock: OwnedFd,
    in_w: OwnedFd,
    out_r: OwnedFd,
    err_r: OwnedFd,
    no_stdin: bool,
) -> i32 {
    let _sig_guard = SignalForwarderGuard::start(ctrl_sock.as_raw_fd(), None);

    if !no_stdin {
        thread::spawn(move || {
            let mut w = File::from(in_w);
            let _ = io::copy(&mut io::stdin(), &mut w);
        });
    } else {
        drop(in_w);
    }

    let out_handle = thread::spawn(move || {
        let mut r = File::from(out_r);
        let _ = io::copy(&mut r, &mut io::stdout());
        let _ = io::stdout().flush();
    });
    let err_handle = thread::spawn(move || {
        let mut r = File::from(err_r);
        let _ = io::copy(&mut r, &mut io::stderr());
        let _ = io::stderr().flush();
    });

    let mut reply_buf = [0u8; 16];
    let last_reply = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((n, _)) if n > 0 => Reply::decode(&reply_buf[..n]),
        _ => None,
    };

    drop(_sig_guard);
    let _ = out_handle.join();
    let _ = err_handle.join();
    i32::from(exit_status(last_reply))
}

fn pump_pty(ctrl_sock: OwnedFd, pty_fd: OwnedFd, no_stdin: bool) -> i32 {
    let raw_guard = RawTerminalGuard::enter();
    let pty_read = match pty_fd.try_clone() {
        Ok(fd) => fd,
        Err(_) => return 255,
    };
    let _sig_guard = SignalForwarderGuard::start(ctrl_sock.as_raw_fd(), Some(pty_read.as_raw_fd()));

    if !no_stdin {
        thread::spawn(move || {
            let mut w = File::from(pty_fd);
            let mut buf = [0u8; 1024];
            let mut stdin = io::stdin();
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 || w.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    } else {
        drop(pty_fd);
    }

    let out_handle = thread::spawn(move || {
        let mut r = File::from(pty_read);
        let mut buf = [0u8; 4096];
        let mut stdout = io::stdout();
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 || stdout.write_all(&buf[..n]).is_err() {
                break;
            }
            let _ = stdout.flush();
        }
    });

    let mut reply_buf = [0u8; 16];
    let last_reply = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((n, _)) if n > 0 => Reply::decode(&reply_buf[..n]),
        _ => None,
    };

    drop(_sig_guard);
    let _ = out_handle.join();
    drop(raw_guard);
    i32::from(exit_status(last_reply))
}

struct RawTerminalGuard {
    saved: Option<rustix::termios::Termios>,
}

impl RawTerminalGuard {
    fn enter() -> Self {
        let stdin = io::stdin();
        if !stdin.is_terminal() {
            return Self { saved: None };
        }
        let Ok(orig) = rustix::termios::tcgetattr(stdin.as_fd()) else {
            return Self { saved: None };
        };
        let mut raw = orig.clone();
        raw.make_raw();
        let _ =
            rustix::termios::tcsetattr(stdin.as_fd(), rustix::termios::OptionalActions::Now, &raw);
        Self { saved: Some(orig) }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(orig) = &self.saved {
            let stdin = io::stdin();
            let _ = rustix::termios::tcsetattr(
                stdin.as_fd(),
                rustix::termios::OptionalActions::Now,
                orig,
            );
        }
    }
}

fn cmd_job(sock_path: &Path, inv: &Invocation, sub: &str) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
    let (job_id, action) = match sub {
        "list" => (0u64, json!("list")),
        "logs" => (
            inv.args[1]
                .parse::<u64>()
                .map_err(|_| (2, "bad job id".to_string()))?,
            json!("logs"),
        ),
        "wait" => (
            inv.args[1]
                .parse::<u64>()
                .map_err(|_| (2, "bad job id".to_string()))?,
            json!("wait"),
        ),
        "kill" => {
            let sig = flag_value(inv, "signal")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(15);
            (
                inv.args[1]
                    .parse::<u64>()
                    .map_err(|_| (2, "bad job id".to_string()))?,
                json!({"kill": sig}),
            )
        }
        _ => return Err((2, format!("unknown job subcommand `{sub}`"))),
    };

    let req = json!({
        "version": 1,
        "do": "job",
        "sandbox": id,
        "job": job_id,
        "action": action,
        "follow": has_flag(inv, "follow"),
    });

    let mut stream = connect_daemon(sock_path)?;
    write_json_frame(&mut stream, &req).map_err(|e| (1, format!("send job: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read job reply: {e}")))?;
    let code = check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    let mut marker = [0u8; 8];
    let (n, fds) = recv_msg_with_fds(stream.as_fd(), &mut marker, 2)
        .map_err(|e| (1, format!("receive job descriptors: {e}")))?;
    if n == 0 {
        return Ok(255);
    }

    let mut iter = fds.into_iter();
    let Some(ctrl_sock) = iter.next() else {
        return Ok(255);
    };
    if let Some(out_r) = iter.next() {
        let mut r = File::from(out_r);
        if sub == "list" && !has_flag(inv, "json") {
            let mut raw = String::new();
            let _ = r.read_to_string(&mut raw);
            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) {
                for item in items {
                    let jid = item["id"].as_u64().unwrap_or(0);
                    let state = item["state"].as_str().unwrap_or("unknown");
                    let written = item["written"].as_u64().unwrap_or(0);
                    let dropped = item["dropped"].as_u64().unwrap_or(0);
                    println!("{jid}\t{state}\twritten={written}\tdropped={dropped}");
                }
            } else {
                let _ = io::stdout().write_all(raw.as_bytes());
                let _ = io::stdout().flush();
            }
        } else {
            let _ = io::copy(&mut r, &mut io::stdout());
            let _ = io::stdout().flush();
        }
    }
    let mut reply_buf = [0u8; 16];
    let decoded = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((m, _)) if m > 0 => Reply::decode(&reply_buf[..m]),
        _ => None,
    };
    Ok(i32::from(exit_status(decoded)))
}

fn cmd_forward(sock_path: &Path, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
    let pub_spec = parse_publish(&inv.args[1])
        .ok_or_else(|| (2, format!("invalid port forward `{}`", inv.args[1])))?;
    let bind_addr = format!(
        "{}:{}",
        format_dotted(pub_spec.host_address),
        pub_spec.host_port
    );
    let listener =
        TcpListener::bind(&bind_addr).map_err(|e| (1, format!("bind {bind_addr}: {e}")))?;

    for incoming in listener.incoming() {
        let Ok(mut client_tcp) = incoming else {
            continue;
        };
        let sock = sock_path.to_path_buf();
        let target_port = pub_spec.sandbox_port;
        thread::spawn(move || {
            let Ok(mut daemon) = connect_daemon(&sock) else {
                return;
            };
            let req = json!({"version": 1, "do": "dial", "sandbox": id, "port": target_port});
            if write_json_frame(&mut daemon, &req).is_err() {
                return;
            }
            let Ok(reply) = read_json_frame(&mut daemon) else {
                return;
            };
            if reply.get("result").and_then(Value::as_str) != Some("ok") {
                return;
            }
            let mut marker = [0u8; 8];
            let Ok((n, fds)) = recv_msg_with_fds(daemon.as_fd(), &mut marker, 1) else {
                return;
            };
            if n == 0 || marker[0] != b'D' {
                return;
            }
            let Some(fd) = fds.into_iter().next() else {
                return;
            };
            let mut remote_tcp = TcpStream::from(fd);
            let Ok(mut c_read) = client_tcp.try_clone() else {
                return;
            };
            let Ok(mut r_write) = remote_tcp.try_clone() else {
                return;
            };
            let h = thread::spawn(move || {
                let _ = io::copy(&mut c_read, &mut r_write);
                let _ = r_write.shutdown(Shutdown::Write);
            });
            let _ = io::copy(&mut remote_tcp, &mut client_tcp);
            let _ = client_tcp.shutdown(Shutdown::Write);
            let _ = h.join();
        });
    }
    Ok(0)
}

fn build_spec_from_flags(
    sock_path: &Path,
    inv: &Invocation,
    limits_reply: Option<&Value>,
    existing_status: Option<&Value>,
) -> Result<Spec, (i32, String)> {
    let cwd = std::env::current_dir()
        .map_err(|e| (1, format!("cwd: {e}")))?
        .to_string_lossy()
        .into_owned();

    // When `configure` runs, start from the complete existing spec returned by
    // `status` so unspecified flags preserve all existing fields instead of wiping them.
    let mut spec = if let Some(st) = existing_status {
        if let Some(spec_val) = st.get("spec") {
            Spec::from_json(spec_val)
                .map_err(|e| (1, format!("parse existing spec from status: {e}")))?
        } else {
            Spec {
                version: 1,
                name: st["name"].as_str().unwrap_or("sandbox").to_string(),
                base: String::new(),
                store: StoreMode::Closure,
                roots: Vec::new(),
                limits: Limits {
                    memory: 512 * 1024 * 1024,
                    cpu: 200,
                    tasks: 256,
                    disk: 256 * 1024 * 1024,
                },
                fuse: false,
                network: Network {
                    dns: false,
                    allow: Vec::new(),
                    publish: Vec::new(),
                },
                attachments: Vec::new(),
                secrets: Vec::new(),
                sockets: Vec::new(),
                caches: Vec::new(),
                user: 0,
                group: 0,
                workdir: "/work".to_string(),
                env: Vec::new(),
            }
        }
    } else {
        let default_image = limits_reply
            .and_then(|v| v.get("images").and_then(Value::as_array))
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .unwrap_or("");
        Spec {
            version: 1,
            name: inv.args[0].clone(),
            base: default_image.to_string(),
            store: StoreMode::Closure,
            roots: Vec::new(),
            limits: Limits {
                memory: 512 * 1024 * 1024,
                cpu: 200,
                tasks: 256,
                disk: 256 * 1024 * 1024,
            },
            fuse: false,
            network: Network {
                dns: false,
                allow: Vec::new(),
                publish: Vec::new(),
            },
            attachments: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            caches: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
        }
    };

    if let Some(img) = flag_value(inv, "image") {
        spec.base = img.to_string();
    }
    if let Some(store_raw) = flag_value(inv, "store") {
        spec.store = match store_raw {
            "open" => StoreMode::Open,
            _ => StoreMode::Closure,
        };
    }
    let root_vals = flag_values(inv, "root");
    if !root_vals.is_empty() {
        spec.roots = root_vals.into_iter().map(str::to_string).collect();
    }
    if let Some(mem) = flag_value(inv, "memory").and_then(parse_size) {
        spec.limits.memory = mem;
    }
    if let Some(cpu) = flag_value(inv, "cpu").and_then(|s| s.parse::<u64>().ok()) {
        spec.limits.cpu = cpu;
    }
    if let Some(tasks) = flag_value(inv, "tasks").and_then(|s| s.parse::<u64>().ok()) {
        spec.limits.tasks = tasks;
    }
    if let Some(disk) = flag_value(inv, "disk").and_then(parse_size) {
        spec.limits.disk = disk;
    }
    if let Some(fuse_raw) = flag_value(inv, "fuse") {
        spec.fuse = fuse_raw == "on";
    }
    if let Some(dns_raw) = flag_value(inv, "dns") {
        spec.network.dns = dns_raw == "on";
    }
    let allow_vals = flag_values(inv, "allow");
    if !allow_vals.is_empty() {
        let mut allow = Vec::new();
        for raw in allow_vals {
            let arg =
                parse_rule(raw).ok_or_else(|| (2, format!("invalid allow rule `{raw}`")))?;
            allow.push(resolve_rule_arg(sock_path, arg)?);
        }
        spec.network.allow = allow;
    }
    let publish_vals = flag_values(inv, "publish");
    if !publish_vals.is_empty() {
        let mut publish = Vec::new();
        for raw in publish_vals {
            let p =
                parse_publish(raw).ok_or_else(|| (2, format!("invalid publish `{raw}`")))?;
            publish.push(p);
        }
        spec.network.publish = publish;
    }
    let secret_file_vals = flag_values(inv, "secret-file");
    let secret_sup_vals = flag_values(inv, "secret-supplied");
    if !secret_file_vals.is_empty() || !secret_sup_vals.is_empty() {
        let mut secrets = Vec::new();
        for raw in secret_file_vals {
            let (env_name, spath) = raw
                .split_once('=')
                .ok_or_else(|| (2, format!("invalid secret-file `{raw}`")))?;
            let abs = canonical_path(&cwd, spath)
                .ok_or_else(|| (2, format!("invalid secret path `{spath}`")))?;
            let lower = env_name.to_ascii_lowercase();
            let trimmed = lower.trim_start_matches('_');
            let sname = if trimmed.is_empty() {
                "secret"
            } else {
                trimmed
            };
            secrets.push(Secret {
                name: sname.to_string(),
                source: SecretSource::File(abs),
                env: Some(env_name.to_string()),
            });
        }
        for sname in secret_sup_vals {
            secrets.push(Secret {
                name: sname.to_string(),
                source: SecretSource::Supplied,
                env: None,
            });
        }
        spec.secrets = secrets;
    }
    let socket_vals = flag_values(inv, "socket");
    if !socket_vals.is_empty() {
        let mut sockets = Vec::new();
        for raw in socket_vals {
            let (env_name, spath) = raw
                .split_once('=')
                .ok_or_else(|| (2, format!("invalid socket `{raw}`")))?;
            let abs = canonical_path(&cwd, spath)
                .ok_or_else(|| (2, format!("invalid socket path `{spath}`")))?;
            let lower = env_name.to_ascii_lowercase();
            let trimmed = lower.trim_start_matches('_');
            let sname = if trimmed.is_empty() {
                "socket"
            } else {
                trimmed
            };
            sockets.push(Socket {
                name: sname.to_string(),
                path: abs,
                env: Some(env_name.to_string()),
            });
        }
        spec.sockets = sockets;
    }
    let cache_vals = flag_values(inv, "cache");
    if !cache_vals.is_empty() {
        let mut caches = Vec::new();
        for raw in cache_vals {
            let (path, seed) = match raw.split_once(':') {
                Some((p, s)) => (
                    p.to_string(),
                    Some(
                        canonical_path(&cwd, s)
                            .ok_or_else(|| (2, format!("invalid cache seed `{s}`")))?,
                    ),
                ),
                None => (raw.to_string(), None),
            };
            caches.push(Cache { path, seed });
        }
        spec.caches = caches;
    }
    if let Some(u) = flag_value(inv, "user").and_then(|s| s.parse::<u32>().ok()) {
        spec.user = u;
    }
    if let Some(g) = flag_value(inv, "group").and_then(|s| s.parse::<u32>().ok()) {
        spec.group = g;
    }
    if let Some(wd) = flag_value(inv, "workdir") {
        spec.workdir = wd.to_string();
    }
    let env_vals = flag_values(inv, "env");
    if !env_vals.is_empty() {
        spec.env = env_vals
            .into_iter()
            .filter_map(|raw| raw.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    }

    Ok(spec)
}

fn collect_supplied_secrets(inv: &Invocation) -> Result<BTreeMap<String, String>, (i32, String)> {
    let mut out = BTreeMap::new();
    for raw in flag_values(inv, "secret") {
        let (name, src) =
            parse_secret(raw).ok_or_else(|| (2, format!("invalid --secret `{raw}`")))?;
        let bytes = match src {
            SecretFrom::Stdin => {
                let mut buf = Vec::new();
                io::stdin()
                    .read_to_end(&mut buf)
                    .map_err(|e| (1, format!("read secret stdin: {e}")))?;
                buf
            }
            SecretFrom::Env(var) => std::env::var(&var)
                .map_err(|_| (2, format!("environment variable `{var}` not set")))?
                .into_bytes(),
            SecretFrom::File(path) => {
                fs::read(&path).map_err(|e| (1, format!("read secret file `{path}`: {e}")))?
            }
        };
        out.insert(
            name,
            base64::engine::general_purpose::STANDARD.encode(bytes),
        );
    }
    Ok(out)
}

fn resolve_rule_arg(
    sock_path: &Path,
    arg: aos_sandbox_core::cli::RuleArg,
) -> Result<Allow, (i32, String)> {
    let target = match arg.target {
        RuleTarget::Internet => Target::Internet,
        RuleTarget::Cidr(c) => Target::Cidr(c),
        RuleTarget::Sandbox(name) => Target::Sandbox(resolve_sandbox_id(sock_path, &name)?),
    };
    Ok(Allow {
        target,
        port: arg.port,
        proto: arg.proto,
    })
}

fn resolve_grant_arg(
    arg: &aos_sandbox_core::cli::GrantArg,
) -> Result<aos_sandbox_core::authz::Grant, (i32, String)> {
    let subject = if arg.group {
        aos_sandbox_core::authz::Subject::Group(
            lookup_gid_by_name(&arg.name).map_err(|e| (2, e.to_string()))?,
        )
    } else {
        aos_sandbox_core::authz::Subject::User(
            lookup_uid_by_name(&arg.name).map_err(|e| (2, e.to_string()))?,
        )
    };
    Ok(aos_sandbox_core::authz::Grant {
        subject,
        share: arg.share,
    })
}

fn resolve_sandbox_id(sock_path: &Path, typed: &str) -> Result<u64, (i32, String)> {
    let list_reply = rpc_simple(sock_path, &json!({"version": 1, "do": "list"}))?;
    let mut visible = Vec::new();
    if let Some(arr) = list_reply.get("sandboxes").and_then(Value::as_array) {
        for item in arr {
            if let (Some(id), Some(name)) = (
                item.get("id").and_then(Value::as_u64),
                item.get("name").and_then(Value::as_str),
            ) {
                visible.push((id, name.to_string()));
            }
        }
    }

    pick(&visible, typed).map_err(|err| {
        let exit = match &err {
            CliError::Ambiguous(_, _) => 2,
            _ => 4,
        };
        let (code, about) = err.code();
        (exit, format!("{code}: {}", about.join(" ")))
    })
}

fn print_limits_human(reply: &Value) {
    println!("capacity:\t{}", reply["capacity"]);
    println!("pool:\t\t{} bytes", reply["pool"]);
    println!("max_per_user:\t{}", reply["maxPerUser"]);
    println!("max_disk:\t{} bytes", reply["maxDisk"]);
    println!("max_memory:\t{} bytes", reply["maxMemory"]);
    println!("max_cpu:\t{}%", reply["maxCpu"]);
    println!("max_tasks:\t{}", reply["maxTasks"]);
    println!("internet:\t{}", reply["internet"]);
    if let Some(images) = reply.get("images").and_then(Value::as_array) {
        let list: Vec<&str> = images.iter().filter_map(Value::as_str).collect();
        println!("images:\t\t{}", list.join(", "));
    }
}

fn print_status_human(reply: &Value) {
    println!("id:\t\t{}", reply["id"]);
    println!("name:\t\t{}", reply["name"].as_str().unwrap_or(""));
    println!("owner:\t\t{}", reply["owner"]);
    println!("phase:\t\t{}", reply["phase"].as_str().unwrap_or(""));
    println!("slot:\t\t{}", reply["slot"]);
    println!("address:\t{}", reply["address"].as_str().unwrap_or(""));
    println!("unit:\t\t{}", reply["unit"].as_str().unwrap_or(""));
    println!(
        "memory:\t\t{} / {} bytes (peak {})",
        reply["memory_current"], reply["memory_max"], reply["memory_peak"]
    );
    println!(
        "disk:\t\t{} / {} bytes",
        reply["disk_used"], reply["disk_quota"]
    );
    println!(
        "tasks:\t\t{} / {}",
        reply["tasks_current"], reply["tasks_max"]
    );
    if let Some(snaps) = reply.get("snapshots").and_then(Value::as_array)
        && !snaps.is_empty()
    {
        let names: Vec<&str> = snaps.iter().filter_map(Value::as_str).collect();
        println!("snapshots:\t{}", names.join(", "));
    }
    if let Some(exps) = reply.get("exports").and_then(Value::as_array)
        && !exps.is_empty()
    {
        let names: Vec<&str> = exps.iter().filter_map(Value::as_str).collect();
        println!("exports:\t{}", names.join(", "));
    }
    if let Some(atts) = reply.get("attachments").and_then(Value::as_array)
        && !atts.is_empty()
    {
        let names: Vec<&str> = atts.iter().filter_map(Value::as_str).collect();
        println!("attachments:\t{}", names.join(", "));
    }
    if let Some(res) = reply.get("residue").and_then(Value::as_array)
        && !res.is_empty()
    {
        let names: Vec<&str> = res.iter().filter_map(Value::as_str).collect();
        println!("residue:\t{}", names.join(", "));
    }
}

fn print_stats_human(reply: &Value) {
    println!("memory_current:\t{} bytes", reply["memory_current"]);
    println!("memory_peak:\t{} bytes", reply["memory_peak"]);
    println!("memory_max:\t{} bytes", reply["memory_max"]);
    println!("cpu_usage:\t{} us", reply["cpu_usage"]);
    println!("cpu_throttled:\t{} us", reply["cpu_throttled"]);
    println!("tasks:\t\t{} / {}", reply["tasks_current"], reply["tasks_max"]);
    println!("disk:\t\t{} / {} bytes", reply["disk_used"], reply["disk_quota"]);
    println!("oom_kills:\t{}", reply["oom_kills"]);
}

fn print_access_human(reply: &Value) {
    println!("owner:\t{}", reply["owner"]);
    if let Some(grants) = reply.get("grants").and_then(Value::as_array) {
        if grants.is_empty() {
            println!("grants:\t(none)");
        } else {
            for g in grants {
                let kind = g["kind"].as_str().unwrap_or("?");
                let id = &g["id"];
                let share = g["share"].as_str().unwrap_or("?");
                println!("grant:\t{kind}:{id}={share}");
            }
        }
    }
}

fn print_net_human(reply: &Value) {
    let Some(net) = reply.get("network") else {
        println!("(no network info)");
        return;
    };
    println!("dns:\t{}", net["dns"]);
    if let Some(allow) = net.get("allow").and_then(Value::as_array) {
        for r in allow {
            println!("allow:\t{r}");
        }
    }
    if let Some(publish) = net.get("publish").and_then(Value::as_array) {
        for p in publish {
            println!("publish:\t{p}");
        }
    }
}

fn connect_daemon(sock_path: &Path) -> Result<UnixStream, (i32, String)> {
    UnixStream::connect(sock_path)
        .map_err(|e| (8, format!("connect daemon {}: {e}", sock_path.display())))
}

fn rpc_simple(sock_path: &Path, req: &Value) -> Result<Value, (i32, String)> {
    let mut stream = connect_daemon(sock_path)?;
    write_json_frame(&mut stream, req).map_err(|e| (1, format!("write request: {e}")))?;
    read_json_frame(&mut stream).map_err(|e| (1, format!("read reply: {e}")))
}

fn check_reply(reply: &Value) -> Result<i32, (i32, String)> {
    let res_name = reply
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or("failed");
    let res = WireResult::parse(res_name).unwrap_or(WireResult::Failed);
    let code = i32::from(res.exit_code());
    if code != 0 {
        if let Some(msg) = reply.get("message").and_then(Value::as_str) {
            let step = reply.get("step").and_then(Value::as_str).unwrap_or("");
            if step.is_empty() {
                eprintln!("aos-sandbox: {res_name}: {msg}");
            } else {
                eprintln!("aos-sandbox: {res_name} ({step}): {msg}");
            }
        } else if let Some(problems) = reply.get("problems") {
            eprintln!("aos-sandbox: {res_name}: {problems}");
        } else if let Some(refusals) = reply.get("refusals") {
            eprintln!("aos-sandbox: {res_name}: {refusals}");
        } else {
            eprintln!("aos-sandbox: {res_name}");
        }
    }
    Ok(code)
}

fn has_flag(inv: &Invocation, name: &str) -> bool {
    inv.flags.iter().any(|(k, _)| k == name)
}

fn flag_value<'a>(inv: &'a Invocation, name: &str) -> Option<&'a str> {
    inv.flags
        .iter()
        .find_map(|(k, v)| (k == name).then_some(v.as_deref()).flatten())
}

fn flag_values<'a>(inv: &'a Invocation, name: &str) -> Vec<&'a str> {
    inv.flags
        .iter()
        .filter_map(|(k, v)| (k == name).then_some(v.as_deref()).flatten())
        .collect()
}

// Keep `parse_dotted` referenced if needed in future CLI helpers.
#[allow(dead_code)]
fn _check_addr(raw: &str) -> Option<u32> {
    parse_dotted(raw)
}
