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
    CliError, Invocation, RuleTarget, SecretFrom, canonical_path, generate_completions,
    parse as parse_cli, parse_grant, parse_publish, parse_rule, parse_secret, parse_signal,
    parse_size, pick, render_help,
};
use aos_sandbox_core::init_proto::{Control, DEFAULT_LIMIT, Reply, exit_status};
use aos_sandbox_core::layout::daemon_socket;
use aos_sandbox_core::spec::{
    Allow, AttachSource, Attachment, Cache, Limits, Network, Secret, SecretSource, Socket, Spec,
    Target,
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
    run_cli_with_name("aos-sandbox", args)
}

/// Runs the sandbox CLI with an explicit display program name (e.g. `"aos sandbox"`).
#[must_use]
pub fn run_cli_with_name(program: &str, args: &[String]) -> i32 {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", render_help(program));
        return 0;
    }
    if args[0] == "completions" {
        let Some(shell) = args.get(1).map(String::as_str) else {
            eprintln!("{program}: usage: {program} completions <bash|fish|zsh>");
            return 2;
        };
        if let Some(script) = generate_completions(program, shell) {
            print!("{script}");
            return 0;
        }
        eprintln!("{program}: unsupported shell `{shell}` (expected bash, fish, or zsh)");
        return 2;
    }

    let mut normalized_args: Vec<String> = args.to_vec();
    if let Some(first) = normalized_args.first_mut() {
        match first.as_str() {
            "rm" => *first = "remove".to_string(),
            "ls" | "ps" => *first = "list".to_string(),
            _ => {}
        }
    }

    let invocation = match parse_cli(&normalized_args) {
        Ok(inv) => inv,
        Err(err) => {
            let (code, about) = err.code();
            if about.is_empty() {
                eprintln!("{program}: {code}");
            } else {
                eprintln!("{program}: {code}: {}", about.join(" "));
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
                eprintln!("{program}: {msg}");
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
                    let owner = format_owner(&s["owner"], s.get("ownerName").and_then(Value::as_str));
                    println!(
                        "{}\t{}\t{}\towner={}\tslot={}",
                        s["id"],
                        s["name"].as_str().unwrap_or(""),
                        s["phase"].as_str().unwrap_or(""),
                        owner,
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
            let config_modules = load_config_modules_from_flags(inv)?;
            let dry_run = has_flag(inv, "dry-run");
            let mut req_obj = Map::new();
            req_obj.insert("version".to_string(), json!(1));
            req_obj.insert("do".to_string(), json!("configure"));
            req_obj.insert("sandbox".to_string(), json!(id));
            req_obj.insert("spec".to_string(), base_spec.to_json());
            req_obj.insert("dry_run".to_string(), json!(dry_run));
            if let Some(mods) = config_modules {
                req_obj.insert("config_modules".to_string(), json!(mods));
            }
            let reply = rpc_simple(sock_path, &Value::Object(req_obj))?;
            let code = check_reply(&reply)?;
            if code == 0 && dry_run {
                return Ok(print_dry_run_plan(&reply, json_output));
            }
            Ok(code)
        }

        ["fork"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let mut req = Map::new();
            req.insert("version".to_string(), json!(1));
            req.insert("do".to_string(), json!("fork"));
            req.insert("sandbox".to_string(), json!(id));
            req.insert("name".to_string(), json!(inv.args[1]));
            if let Some(snap) = flag_value(inv, "from-snapshot") {
                req.insert("from_snapshot".to_string(), json!(snap));
            }
            let reply = rpc_simple(sock_path, &Value::Object(req))?;
            let code = check_reply(&reply)?;
            if code == 0
                && let Some(new_id) = reply.get("sandbox").and_then(Value::as_u64)
            {
                println!("{new_id}");
            }
            Ok(code)
        }

        ["hibernate"] => cmd_hibernate(sock_path, inv),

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

        ["status"] | ["stats"] | ["access"] | ["sessions"] | ["store", "list"] | ["net", "show"] => {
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
                    let out =
                        json!({"roots": reply.get("roots").cloned().unwrap_or_else(|| json!([]))});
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
                (["sessions"], false) => print_sessions_human(&reply),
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
        ["store", "install"] => cmd_store_install(sock_path, inv),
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
            let mut is_export = has_flag(inv, "export");
            let mut is_terrane = has_flag(inv, "terrane");
            let mut source_str = source_raw.as_str();
            if !is_export && !is_terrane {
                if let Some(rest) = source_str.strip_prefix("terrane:") {
                    is_terrane = true;
                    source_str = rest;
                } else if let Some(rest) = source_str.strip_prefix("export:") {
                    is_export = true;
                    source_str = rest;
                }
            }
            let noexec = has_flag(inv, "noexec");
            if is_export && is_terrane {
                return Err((2, "cannot specify both --export and --terrane".to_string()));
            }

            let source = if is_export {
                let (exp_sbx_raw, exp_name) = source_str
                    .split_once('/')
                    .ok_or_else(|| (2, format!("invalid export ref `{source_str}`")))?;
                let exp_id = resolve_sandbox_id(sock_path, exp_sbx_raw)?;
                AttachSource::Export {
                    exporter: exp_id,
                    name: exp_name.to_string(),
                }
            } else if is_terrane {
                let domain = flag_value(inv, "domain").unwrap_or("public").to_string();
                let subpath = flag_value(inv, "subpath").unwrap_or("").to_string();
                let follow = has_flag(inv, "follow");
                AttachSource::Terrane {
                    reference: source_str.to_string(),
                    domain,
                    subpath,
                    follow,
                }
            } else {
                let cwd = std::env::current_dir()
                    .map_err(|e| (1, format!("cwd: {e}")))?
                    .to_string_lossy()
                    .into_owned();
                let abs = canonical_path(&cwd, source_str)
                    .ok_or_else(|| (2, format!("invalid host path `{source_str}`")))?;
                AttachSource::Host(abs)
            };

            let att = Attachment {
                name,
                source,
                write,
                noexec,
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
        ["export", "git-bundle"] => cmd_export_git_bundle(sock_path, inv),
        ["export", "terrane"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let ref_raw = &inv.args[1];
            let subpath = flag_value(inv, "subpath").unwrap_or("");
            let domain = flag_value(inv, "domain").unwrap_or("public");
            let message = flag_value(inv, "message").unwrap_or("sandbox export");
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
                &json!({
                    "version": 1,
                    "do": "export",
                    "sandbox": id,
                    "name": "terrane",
                    "subpath": subpath,
                    "terrane": {
                        "ref": ref_raw,
                        "domain": domain,
                        "message": message,
                    },
                }),
            );
            if froze {
                let _ = rpc_simple(
                    sock_path,
                    &json!({"version": 1, "do": "thaw", "sandbox": id}),
                );
            }
            let reply = reply?;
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
                println!(
                    "{}\t{}\tseq={}\tfiles={}\tbytes={}",
                    reply.get("commit").and_then(Value::as_str).unwrap_or(""),
                    reply.get("ref").and_then(Value::as_str).unwrap_or(ref_raw),
                    reply.get("seq").and_then(Value::as_u64).unwrap_or(0),
                    reply.get("files").and_then(Value::as_u64).unwrap_or(0),
                    reply.get("bytes").and_then(Value::as_u64).unwrap_or(0),
                );
            }
            Ok(0)
        }
        ["refresh"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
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
            let reply = rpc_simple(
                sock_path,
                &json!({
                    "version": 1,
                    "do": "attach",
                    "sandbox": id,
                    "attachment": att.to_json(),
                    "replace": true,
                    "refresh": true,
                }),
            )?;
            check_reply(&reply)
        }
        ["inspect-files"] => cmd_inspect_files(sock_path, inv, json_output),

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
            let guest_as = flag_value(inv, "as").map(str::to_string);
            let access_reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "access", "sandbox": id}),
            )?;
            let code = check_reply(&access_reply)?;
            if code != 0 {
                return Ok(code);
            }
            let mut grants_json: Vec<Value> = access_reply
                .get("grants")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| {
                    let g = aos_sandbox_core::wire::parse_grant_json(v).ok()?;
                    if g.subject == new_grant.subject {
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
            let mut new_val = grant_to_json(&new_grant);
            if let Some(gu) = guest_as
                && let Some(obj) = new_val.as_object_mut()
            {
                obj.insert("guestUser".to_string(), json!(gu));
            }
            grants_json.push(new_val);
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "share", "sandbox": id, "grants": grants_json}),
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
            let grants_json: Vec<Value> = access_reply
                .get("grants")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| {
                    let g = aos_sandbox_core::wire::parse_grant_json(v).ok()?;
                    if g.subject == target_subject {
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
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "share", "sandbox": id, "grants": grants_json}),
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
        ["cache", "status"] => {
            let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
            let reply = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "status", "sandbox": id}),
            )?;
            let code = check_reply(&reply)?;
            if code != 0 {
                return Ok(code);
            }
            let caches = reply.get("caches").cloned().unwrap_or_else(|| json!([]));
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"caches": caches})).unwrap_or_default()
                );
            } else if let Some(arr) = caches.as_array() {
                if arr.is_empty() {
                    println!("(no caches configured)");
                } else {
                    for c in arr {
                        let seed = c["seed"].as_str().unwrap_or("-");
                        println!(
                            "{}\t{}\tbytes={}\tfiles={}\tseed={seed}",
                            c["index"],
                            c["path"].as_str().unwrap_or(""),
                            c["bytes"],
                            c["files"],
                        );
                    }
                }
            }
            Ok(0)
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
            if let Some(cursor) = flag_value(inv, "resume-after") {
                req.insert("resume_after".to_string(), json!(cursor));
            }
            req.insert("follow".to_string(), json!(has_flag(inv, "follow")));
            req.insert("audit_only".to_string(), json!(has_flag(inv, "audit-only")));
            req.insert("json".to_string(), json!(json_output));
            req.insert("json_lines".to_string(), json!(has_flag(inv, "json-lines")));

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

    let dry_run = has_flag(inv, "dry-run");
    let json_output = has_flag(inv, "json");

    let raw_seed = flag_value(inv, "seed");
    let mut seed_flag: Option<PathBuf> = None;
    let mut seed_export_flag = flag_value(inv, "seed-export");
    let mut seed_git_flag = flag_value(inv, "seed-git").map(PathBuf::from);
    let mut seed_terrane_flag = flag_value(inv, "seed-terrane");
    if let Some(s) = raw_seed {
        if let Some(rest) = s.strip_prefix("terrane:") {
            if seed_terrane_flag.is_some() {
                return Err((
                    2,
                    "cannot specify both --seed terrane:... and --seed-terrane".to_string(),
                ));
            }
            seed_terrane_flag = Some(rest);
        } else if let Some(rest) = s.strip_prefix("export:") {
            if seed_export_flag.is_some() {
                return Err((
                    2,
                    "cannot specify both --seed export:... and --seed-export".to_string(),
                ));
            }
            seed_export_flag = Some(rest);
        } else if let Some(rest) = s.strip_prefix("git:") {
            if seed_git_flag.is_some() {
                return Err((
                    2,
                    "cannot specify both --seed git:... and --seed-git".to_string(),
                ));
            }
            seed_git_flag = Some(PathBuf::from(rest));
        } else if let Some(rest) = s.strip_prefix("dir:") {
            seed_flag = Some(PathBuf::from(rest));
        } else {
            seed_flag = Some(PathBuf::from(s));
        }
    }
    let terrane_domain = flag_value(inv, "terrane-domain").unwrap_or("public");
    let seed_sources = usize::from(seed_flag.is_some())
        + usize::from(seed_export_flag.is_some())
        + usize::from(seed_git_flag.is_some())
        + usize::from(seed_terrane_flag.is_some());
    if seed_sources > 1 {
        return Err((
            2,
            "cannot specify more than one of --seed, --seed-export, --seed-git, and --seed-terrane"
                .to_string(),
        ));
    }

    let mut temp_git_seed: Option<PathBuf> = None;
    let seed_path = if dry_run {
        None
    } else if let Some(raw_ref) = seed_export_flag {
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
    } else if let Some(repo_dir) = seed_git_flag {
        let staged = prepare_sanitized_git_seed(&repo_dir)
            .map_err(|e| (1, format!("prepare sanitized git seed: {e}")))?;
        temp_git_seed = Some(staged.clone());
        Some(staged)
    } else {
        seed_flag
    };
    let has_seed = seed_path.is_some();

    let config_modules = load_config_modules_from_flags(inv)?;

    let mut req_obj = Map::new();
    req_obj.insert("version".to_string(), json!(1));
    req_obj.insert("do".to_string(), json!("create"));
    req_obj.insert("spec".to_string(), spec.to_json());
    req_obj.insert(
        "grants".to_string(),
        json!(grants.iter().map(grant_to_json).collect::<Vec<_>>()),
    );
    req_obj.insert("seed".to_string(), json!(has_seed));
    req_obj.insert("dry_run".to_string(), json!(dry_run));
    if let Some(mods) = config_modules {
        req_obj.insert("config_modules".to_string(), json!(mods));
    }
    if let Some(tref) = seed_terrane_flag {
        req_obj.insert(
            "seed_terrane".to_string(),
            json!({"ref": tref, "domain": terrane_domain}),
        );
    }
    let req = Value::Object(req_obj);

    let mut stream = connect_daemon(sock_path)?;
    write_json_frame(&mut stream, &req).map_err(|e| (1, format!("send create: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read create reply: {e}")))?;
    let code = check_reply(&reply)?;
    if code != 0 {
        if let Some(tmp) = temp_git_seed {
            let _ = fs::remove_dir_all(tmp);
        }
        return Ok(code);
    }

    if dry_run {
        return Ok(print_dry_run_plan(&reply, json_output));
    }

    if let Some(seed_dir) = seed_path {
        let seed_res = crate::terrane_bridge::write_seed_pack(&seed_dir, &mut stream);
        if let Some(tmp) = temp_git_seed {
            let _ = fs::remove_dir_all(tmp);
        }
        seed_res.map_err(|e| (1, format!("stream Terrane seed pack: {e}")))?;
        let _ = stream.shutdown(Shutdown::Write);
        let final_reply =
            read_json_frame(&mut stream).map_err(|e| (1, format!("read seed reply: {e}")))?;
        let final_code = check_reply(&final_reply)?;
        if final_code != 0 {
            return Ok(final_code);
        }
    }

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&reply).unwrap_or_default()
        );
    } else if let Some(id) = reply.get("sandbox").and_then(Value::as_u64) {
        println!("{id}");
    }
    Ok(0)
}

fn cmd_exec(sock_path: &Path, inv: &Invocation, is_shell: bool) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;

    if has_flag(inv, "start") {
        let status = rpc_simple(
            sock_path,
            &json!({"version": 1, "do": "status", "sandbox": id}),
        )?;
        let status_code = check_reply(&status)?;
        if status_code != 0 {
            return Ok(status_code);
        }
        if status.get("phase").and_then(Value::as_str) == Some("stopped") {
            let started = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "start", "sandbox": id, "secrets": {}}),
            )?;
            let start_code = check_reply(&started)?;
            if start_code != 0 {
                return Ok(start_code);
            }
        }
    }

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
    } else if let Some(shell_cmd) = flag_value(inv, "shell") {
        if !inv.rest.is_empty() {
            return Err((
                2,
                "cannot pass both --shell and trailing command".to_string(),
            ));
        }
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            shell_cmd.to_string(),
        ]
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
    if is_shell {
        req.insert("login_shell".to_string(), json!(true));
    }
    if let Some(t) = flag_value(inv, "timeout").and_then(|s| s.parse::<u64>().ok()) {
        req.insert("timeout".to_string(), json!(t));
    }
    if let Some(sl) = flag_value(inv, "stdout-limit").and_then(parse_size) {
        req.insert("stdout_limit".to_string(), json!(sl));
    }
    if let Some(el) = flag_value(inv, "stderr-limit").and_then(parse_size) {
        req.insert("stderr_limit".to_string(), json!(el));
    }
    if let Some(raw_user) = flag_value(inv, "user") {
        if let Ok(u) = raw_user.parse::<u32>() {
            req.insert("user".to_string(), json!(u));
        } else {
            req.insert("user_name".to_string(), json!(raw_user));
        }
    }
    if let Some(raw_group) = flag_value(inv, "group") {
        if let Ok(g) = raw_group.parse::<u32>() {
            req.insert("group".to_string(), json!(g));
        } else {
            req.insert("group_name".to_string(), json!(raw_group));
        }
    }
    if let Some(wd) = flag_value(inv, "workdir") {
        req.insert("workdir".to_string(), json!(wd));
    }
    if let Ok(term) = std::env::var("TERM") {
        req.insert("term".to_string(), json!(term));
    }
    if tty && let Some((rows, cols)) = query_terminal_size() {
        req.insert("rows".to_string(), json!(rows));
        req.insert("cols".to_string(), json!(cols));
    }

    let mut stream = connect_daemon(sock_path)?;
    write_json_frame(&mut stream, &Value::Object(req))
        .map_err(|e| (125, format!("send exec: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (125, format!("read exec reply: {e}")))?;
    if reply.get("result").and_then(Value::as_str) != Some("ok") {
        let _ = check_reply(&reply);
        if reply.get("result").and_then(Value::as_str) == Some("rejected")
            && reply.get("phase").and_then(Value::as_str) == Some("stopped")
            && !has_flag(inv, "start")
        {
            eprintln!(
                "hint: sandbox `{}` is stopped; run `aos sandbox start {}` or pass `--start`",
                inv.args[0], inv.args[0]
            );
        }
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
                .and_then(parse_signal)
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
        let mut base = Spec {
            version: 1,
            name: inv.args[0].clone(),
            base: default_image.to_string(),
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
        };
        if let Some(spec_path) = flag_value(inv, "spec") {
            let raw = fs::read_to_string(spec_path)
                .map_err(|e| (2, format!("read --spec `{spec_path}`: {e}")))?;
            let val: Value = serde_json::from_str(&raw)
                .map_err(|e| (2, format!("parse --spec `{spec_path}`: {e}")))?;
            apply_spec_overlay(&mut base, &val)?;
        }
        if let Some(profile_name) = flag_value(inv, "profile") {
            let profile_val = load_project_profile(Path::new(&cwd), profile_name)?;
            apply_spec_overlay(&mut base, &profile_val)?;
        }
        base.name = inv.args[0].clone();
        base
    };

    if let Some(img) = flag_value(inv, "image") {
        spec.base = img.to_string();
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
            let arg = parse_rule(raw).ok_or_else(|| (2, format!("invalid allow rule `{raw}`")))?;
            allow.push(resolve_rule_arg(sock_path, arg)?);
        }
        spec.network.allow = allow;
    }
    let publish_vals = flag_values(inv, "publish");
    if !publish_vals.is_empty() {
        let mut publish = Vec::new();
        for raw in publish_vals {
            let p = parse_publish(raw).ok_or_else(|| (2, format!("invalid publish `{raw}`")))?;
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

fn format_owner(id: &Value, name: Option<&str>) -> String {
    match name {
        Some(n) if !n.is_empty() => format!("{n}({id})"),
        _ => id.to_string(),
    }
}

fn print_status_human(reply: &Value) {
    println!("id:\t\t{}", reply["id"]);
    println!("name:\t\t{}", reply["name"].as_str().unwrap_or(""));
    println!(
        "owner:\t\t{}",
        format_owner(&reply["owner"], reply.get("ownerName").and_then(Value::as_str))
    );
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
    if let Some(mods) = reply.get("configModules").and_then(Value::as_array)
        && !mods.is_empty()
    {
        let names: Vec<&str> = mods.iter().filter_map(Value::as_str).collect();
        println!("config:\t\t{}", names.join(", "));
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
    println!(
        "tasks:\t\t{} / {}",
        reply["tasks_current"], reply["tasks_max"]
    );
    println!(
        "disk:\t\t{} / {} bytes",
        reply["disk_used"], reply["disk_quota"]
    );
    println!("oom_kills:\t{}", reply["oom_kills"]);
}

fn print_access_human(reply: &Value) {
    println!(
        "owner:\t{}",
        format_owner(&reply["owner"], reply.get("ownerName").and_then(Value::as_str))
    );
    if let Some(grants) = reply.get("grants").and_then(Value::as_array) {
        if grants.is_empty() {
            println!("grants:\t(none)");
        } else {
            for g in grants {
                let kind = g["kind"].as_str().unwrap_or("?");
                let subj = format_owner(&g["id"], g.get("subjectName").and_then(Value::as_str));
                let share = g["share"].as_str().unwrap_or("?");
                if let Some(guest_user) = g.get("guestUser").and_then(Value::as_str) {
                    println!("grant:\t{kind}:{subj}={share} [as {guest_user}]");
                } else {
                    println!("grant:\t{kind}:{subj}={share}");
                }
            }
        }
    }
}

fn print_sessions_human(reply: &Value) {
    let Some(sessions) = reply.get("sessions").and_then(Value::as_array) else {
        return;
    };
    if sessions.is_empty() {
        println!("(no active sessions)");
        return;
    }
    for s in sessions {
        let sid = &s["sessionId"];
        let host = match (
            s.get("hostUser").and_then(Value::as_str),
            s.get("hostUid").and_then(Value::as_u64),
        ) {
            (Some(name), Some(uid)) => format!("{name}({uid})"),
            (None, Some(uid)) => uid.to_string(),
            _ => "unknown".to_string(),
        };
        let guest = format_owner(
            &s["guestUid"],
            s.get("guestUser").and_then(Value::as_str),
        );
        let kind = if s.get("tty").and_then(Value::as_bool).unwrap_or(false) {
            "tty"
        } else {
            "pipe"
        };
        let pid = &s["pid"];
        let cmd = s.get("command").and_then(Value::as_str).unwrap_or("");
        println!("session={sid}\thost={host}\tguest={guest}\tkind={kind}\tpid={pid}\tcmd={cmd}");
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

fn print_dry_run_plan(reply: &Value, json_output: bool) -> i32 {
    let would_admit = reply
        .get("would_admit")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(reply).unwrap_or_default()
        );
    } else if would_admit {
        if let Some(slot) = reply.get("slot").and_then(Value::as_u64) {
            println!("dry-run: admitted (next free slot {slot})");
        } else {
            println!("dry-run: admitted");
        }
    } else {
        println!("dry-run: rejected");
        for key in ["problems", "refusals", "conflicts", "exhausted"] {
            if let Some(arr) = reply.get(key).and_then(Value::as_array)
                && !arr.is_empty()
            {
                println!("  {key}: {}", Value::Array(arr.clone()));
            }
        }
    }
    if would_admit { 0 } else { 1 }
}

fn cmd_hibernate(sock_path: &Path, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
    let snap_name = flag_value(inv, "snapshot").unwrap_or("hibernated");

    // Check current phase; freeze first if running so the snapshot is crash-consistent.
    let st = rpc_simple(
        sock_path,
        &json!({"version": 1, "do": "status", "sandbox": id}),
    )?;
    let st_code = check_reply(&st)?;
    if st_code != 0 {
        return Ok(st_code);
    }
    let phase = st.get("phase").and_then(Value::as_str).unwrap_or("stopped");
    if phase == "running" {
        let fr = rpc_simple(
            sock_path,
            &json!({"version": 1, "do": "freeze", "sandbox": id}),
        )?;
        let fc = check_reply(&fr)?;
        if fc != 0 {
            return Ok(fc);
        }
    }

    // Replace existing default hibernation snapshot if present.
    let _ = rpc_simple(
        sock_path,
        &json!({"version": 1, "do": "snapshot-delete", "sandbox": id, "name": snap_name}),
    );
    let snap_reply = rpc_simple(
        sock_path,
        &json!({"version": 1, "do": "snapshot", "sandbox": id, "name": snap_name}),
    )?;
    let snap_code = check_reply(&snap_reply)?;
    if snap_code != 0 {
        if phase == "running" {
            let _ = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "thaw", "sandbox": id}),
            );
        }
        return Ok(snap_code);
    }

    if phase != "stopped" {
        let stop_reply = rpc_simple(
            sock_path,
            &json!({"version": 1, "do": "stop", "sandbox": id}),
        )?;
        let stop_code = check_reply(&stop_reply)?;
        if stop_code != 0 {
            return Ok(stop_code);
        }
    }
    println!("hibernated sandbox {id} to snapshot `{snap_name}`");
    Ok(0)
}

fn cmd_inspect_files(
    sock_path: &Path,
    inv: &Invocation,
    json_output: bool,
) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
    let subpath = flag_value(inv, "subpath").unwrap_or("");
    let export_name = match flag_value(inv, "export") {
        Some(name) => name.to_string(),
        None => {
            #[allow(clippy::disallowed_methods)]
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            format!("inspect-{ts}")
        }
    };

    // Check if export already exists; if not, create it automatically.
    let list_reply = rpc_simple(
        sock_path,
        &json!({"version": 1, "do": "exports", "sandbox": id}),
    )?;
    let exists = list_reply
        .get("names")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(export_name.as_str())));
    if !exists {
        let mut froze_for_export = false;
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
            froze_for_export = true;
        }
        let exp_reply = rpc_simple(
            sock_path,
            &json!({"version": 1, "do": "export", "sandbox": id, "name": export_name, "subpath": subpath}),
        )?;
        if froze_for_export {
            let _ = rpc_simple(
                sock_path,
                &json!({"version": 1, "do": "thaw", "sandbox": id}),
            );
        }
        let exp_code = check_reply(&exp_reply)?;
        if exp_code != 0 {
            return Ok(exp_code);
        }
    }

    let view_reply = rpc_simple(
        sock_path,
        &json!({"version": 1, "do": "export-view", "sandbox": id, "name": export_name}),
    )?;
    let view_code = check_reply(&view_reply)?;
    if view_code != 0 {
        return Ok(view_code);
    }
    let view_path = view_reply
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(&view_path) {
        for entry in rd.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                let kind = entry
                    .file_type()
                    .map(|t| {
                        if t.is_dir() {
                            "dir"
                        } else if t.is_symlink() {
                            "symlink"
                        } else {
                            "file"
                        }
                    })
                    .unwrap_or("other");
                entries.push(json!({"name": name, "kind": kind}));
            }
        }
    }
    entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "export": export_name,
                "path": view_path,
                "entries": entries,
            }))
            .unwrap_or_default()
        );
    } else {
        println!("export:\t{export_name}");
        println!("path:\t{view_path}");
        for e in &entries {
            println!(
                "  {}\t{}",
                e["kind"].as_str().unwrap_or(""),
                e["name"].as_str().unwrap_or("")
            );
        }
    }
    Ok(0)
}

fn cmd_store_install(sock_path: &Path, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
    let pkg = &inv.args[1];

    let store_paths: Vec<String> = if aos_sandbox_core::spec::valid_store_path(pkg) {
        vec![pkg.clone()]
    } else {
        let output = std::process::Command::new("nix")
            .args(["build", "--no-link", "--print-out-paths", pkg])
            .output()
            .map_err(|e| (1, format!("run nix build for `{pkg}`: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err((1, format!("nix build `{pkg}` failed: {}", stderr.trim())));
        }
        let paths: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| aos_sandbox_core::spec::valid_store_path(l))
            .map(str::to_string)
            .collect();
        if paths.is_empty() {
            return Err((
                1,
                format!("nix build `{pkg}` produced no valid store paths"),
            ));
        }
        paths
    };

    let reply = rpc_simple(
        sock_path,
        &json!({"version": 1, "do": "roots", "sandbox": id, "add": store_paths, "remove": []}),
    )?;
    let code = check_reply(&reply)?;
    if code == 0 {
        for p in &store_paths {
            println!("{p}");
        }
    }
    Ok(code)
}

fn cmd_export_git_bundle(sock_path: &Path, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = resolve_sandbox_id(sock_path, &inv.args[0])?;
    let out_path = PathBuf::from(&inv.args[1]);
    let git_ref = flag_value(inv, "ref").unwrap_or("--all");

    // Run `git bundle create - <ref>` inside the sandbox so host `git` never
    // reads an untrusted sandbox `.git` directory or executes untrusted hooks.
    let req = json!({
        "version": 1,
        "do": "exec",
        "sandbox": id,
        "argv": ["git", "bundle", "create", "-", git_ref],
        "env": [],
        "tty": false,
        "detach": false,
        "limit": DEFAULT_LIMIT,
    });

    let mut stream = connect_daemon(sock_path)?;
    write_json_frame(&mut stream, &req).map_err(|e| (1, format!("send git-bundle exec: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read reply: {e}")))?;
    let code = check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    let mut marker = [0u8; 8];
    let (n, fds) = recv_msg_with_fds(stream.as_fd(), &mut marker, 4)
        .map_err(|e| (1, format!("receive exec descriptors: {e}")))?;
    if n == 0 || marker[0] != b'P' {
        return Err((1, "unexpected exec descriptor stream".to_string()));
    }
    let mut iter = fds.into_iter();
    let (Some(ctrl_sock), Some(in_w), Some(out_r), Some(err_r)) =
        (iter.next(), iter.next(), iter.next(), iter.next())
    else {
        return Err((1, "incomplete exec descriptors".to_string()));
    };
    drop(in_w);

    let err_handle = thread::spawn(move || {
        let mut s = String::new();
        let _ = File::from(err_r).read_to_string(&mut s);
        s
    });
    let mut bundle_bytes = Vec::new();
    File::from(out_r)
        .read_to_end(&mut bundle_bytes)
        .map_err(|e| (1, format!("read bundle stream: {e}")))?;

    let mut reply_buf = [0u8; 16];
    let last_reply = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((m, _)) if m > 0 => Reply::decode(&reply_buf[..m]),
        _ => None,
    };
    let stderr = err_handle.join().unwrap_or_default();
    let status = i32::from(exit_status(last_reply));
    if status != 0 {
        return Err((
            status,
            format!("in-sandbox git bundle failed: {}", stderr.trim()),
        ));
    }

    // Verify canonical git bundle header before writing host file.
    if !(bundle_bytes.starts_with(b"# v2 git bundle\n")
        || bundle_bytes.starts_with(b"# v3 git bundle\n"))
    {
        return Err((
            1,
            "refused output: sandbox did not emit a valid v2/v3 git bundle header".to_string(),
        ));
    }
    fs::write(&out_path, &bundle_bytes)
        .map_err(|e| (1, format!("write bundle {}: {e}", out_path.display())))?;
    println!("{}", out_path.display());
    Ok(0)
}

/// Sanitizes a `.git/config` file by stripping keys that execute external commands
/// or reference host paths/credentials (`core.fsmonitor`, `core.sshCommand`,
/// `core.hooksPath`, `core.pager`, `core.editor`, `credential.*`, `filter.*`,
/// `diff.*.textconv`, `alias.*`, `include.*`, `includeIf.*`).
#[must_use]
pub fn sanitize_git_config(raw: &str) -> String {
    let mut out = String::new();
    let mut section = String::new();
    let mut skip_section = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let inner = &trimmed[1..trimmed.len() - 1];
            let sec_name = inner
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            section = sec_name.clone();
            skip_section = matches!(
                sec_name.as_str(),
                "credential" | "filter" | "alias" | "include" | "includeif"
            );
            if !skip_section {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        if skip_section {
            continue;
        }
        if let Some((raw_key, _)) = trimmed.split_once('=') {
            let key = raw_key.trim().to_ascii_lowercase();
            let dangerous = (section == "core"
                && matches!(
                    key.as_str(),
                    "fsmonitor" | "sshcommand" | "hookspath" | "pager" | "editor" | "askpass"
                ))
                || (section == "diff" && key == "textconv")
                || (section == "merge" && key == "driver")
                || key == "external";
            if dangerous {
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Copies a Git repository working tree into a temporary directory while stripping
/// `.git/hooks`, `.git/modules/*/hooks`, and dangerous `.git/config` entries.
///
/// # Errors
/// Returns an I/O error if reading `repo_dir` or staging the sanitized copy fails.
pub fn prepare_sanitized_git_seed(repo_dir: &Path) -> io::Result<PathBuf> {
    if !repo_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("git repository `{}` is not a directory", repo_dir.display()),
        ));
    }
    #[allow(clippy::disallowed_methods)]
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let staging = std::env::temp_dir().join(format!(
        "aos-sandbox-git-seed-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&staging)?;
    copy_sanitized_git_dir(repo_dir, &staging, Path::new(""))?;
    Ok(staging)
}

fn copy_sanitized_git_dir(src: &Path, dst: &Path, rel: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let child_rel = rel.join(&name);
        let rel_str = child_rel.to_string_lossy();

        // Strip `.git/hooks` and nested submodule hooks unconditionally.
        if rel_str == ".git/hooks" || (rel_str.starts_with(".git/modules/") && name_str == "hooks")
        {
            continue;
        }

        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_dir() {
            copy_sanitized_git_dir(&src_path, &dst_path, &child_rel)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&src_path)?;
            std::os::unix::fs::symlink(target, &dst_path)?;
        } else if meta.file_type().is_file() {
            if rel_str == ".git/config"
                || (rel_str.starts_with(".git/modules/") && name_str == "config")
            {
                let raw = fs::read_to_string(&src_path)?;
                let clean = sanitize_git_config(&raw);
                fs::write(&dst_path, clean)?;
            } else {
                fs::copy(&src_path, &dst_path)?;
            }
            let _ = fs::set_permissions(&dst_path, meta.permissions());
        }
    }
    Ok(())
}

fn load_project_profile(start_dir: &Path, profile_name: &str) -> Result<Value, (i32, String)> {
    let mut candidates = Vec::new();
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        candidates.push(dir.join(".aos-sandbox.json"));
        cur = dir.parent();
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        candidates.push(PathBuf::from(xdg).join("aos-sandbox/profiles.json"));
    } else if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join(".config/aos-sandbox/profiles.json"));
    }

    for path in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let doc: Value = serde_json::from_str(&raw)
            .map_err(|e| (2, format!("parse profile file {}: {e}", path.display())))?;
        if let Some(profile) = doc
            .get("profiles")
            .and_then(Value::as_object)
            .and_then(|m| m.get(profile_name))
        {
            return Ok(profile.clone());
        }
    }
    Err((
        2,
        format!("profile `{profile_name}` not found in .aos-sandbox.json or user profiles.json"),
    ))
}

fn apply_spec_overlay(spec: &mut Spec, overlay: &Value) -> Result<(), (i32, String)> {
    let Some(obj) = overlay.as_object() else {
        return Err((2, "spec/profile must be a JSON object".to_string()));
    };
    if let Some(base) = obj
        .get("base")
        .or_else(|| obj.get("image"))
        .and_then(Value::as_str)
    {
        spec.base = base.to_string();
    }
    if let Some(roots) = obj.get("roots").and_then(Value::as_array) {
        spec.roots = roots
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
    if let Some(limits) = obj.get("limits").and_then(Value::as_object) {
        if let Some(m) = limits.get("memory").and_then(Value::as_u64) {
            spec.limits.memory = m;
        }
        if let Some(c) = limits.get("cpu").and_then(Value::as_u64) {
            spec.limits.cpu = c;
        }
        if let Some(t) = limits.get("tasks").and_then(Value::as_u64) {
            spec.limits.tasks = t;
        }
        if let Some(d) = limits.get("disk").and_then(Value::as_u64) {
            spec.limits.disk = d;
        }
    }
    if let Some(fuse) = obj.get("fuse").and_then(Value::as_bool) {
        spec.fuse = fuse;
    }
    if let Some(net) = obj.get("network")
        && let Ok(parsed_net) = aos_sandbox_core::spec::Network::from_json(net)
    {
        spec.network = parsed_net;
    }
    if let Some(caches) = obj.get("caches").and_then(Value::as_array) {
        spec.caches = caches
            .iter()
            .filter_map(|v| aos_sandbox_core::spec::Cache::from_json(v).ok())
            .collect();
    }
    if let Some(u) = obj.get("user").and_then(Value::as_u64) {
        spec.user = u as u32;
    }
    if let Some(g) = obj.get("group").and_then(Value::as_u64) {
        spec.group = g as u32;
    }
    if let Some(wd) = obj.get("workdir").and_then(Value::as_str) {
        spec.workdir = wd.to_string();
    }
    if let Some(env_arr) = obj.get("env").and_then(Value::as_array) {
        spec.env = env_arr
            .iter()
            .filter_map(|v| {
                Some((
                    v.get("name")?.as_str()?.to_string(),
                    v.get("value")?.as_str()?.to_string(),
                ))
            })
            .collect();
    }
    Ok(())
}

const MAX_CONFIG_MODULES: usize = 32;
const MAX_CONFIG_MODULE_BYTES: u64 = 1_048_576;

/// Reads `--config <path.nix>` modules using the caller's unprivileged
/// credentials and normalizes each filename to a deterministic `00-host-NN-*`
/// entrypoint name accepted by `apm config add`.
fn load_config_modules_from_flags(inv: &Invocation) -> Result<Option<Vec<Value>>, (i32, String)> {
    let paths = flag_values(inv, "config");
    if paths.is_empty() {
        return Ok(None);
    }
    if paths.len() > MAX_CONFIG_MODULES {
        return Err((
            2,
            format!(
                "too many --config modules (got {}, max {MAX_CONFIG_MODULES})",
                paths.len()
            ),
        ));
    }

    let mut modules = Vec::with_capacity(paths.len());
    for (idx, raw_path) in paths.into_iter().enumerate() {
        let path = Path::new(raw_path);
        let meta = fs::metadata(path)
            .map_err(|e| (1, format!("read --config `{raw_path}` metadata: {e}")))?;
        if !meta.is_file() {
            return Err((2, format!("--config `{raw_path}` is not a regular file")));
        }
        if meta.len() > MAX_CONFIG_MODULE_BYTES {
            return Err((
                2,
                format!(
                    "--config `{raw_path}` exceeds maximum size of {MAX_CONFIG_MODULE_BYTES} bytes"
                ),
            ));
        }

        let content = fs::read_to_string(path)
            .map_err(|e| (1, format!("read --config `{raw_path}` as UTF-8: {e}")))?;
        if content.contains('\0') {
            return Err((2, format!("--config `{raw_path}` contains NUL bytes")));
        }

        let raw_stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("module")
            .strip_suffix(".nix")
            .unwrap_or_else(|| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("module")
            });
        let sanitized: String = raw_stem
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '-'
                }
            })
            .take(48)
            .collect();
        let trimmed = sanitized.trim_matches(|c| c == '.' || c == '-');
        let stem = if trimmed.is_empty() {
            "module"
        } else {
            trimmed
        };
        let name = format!("00-host-{idx:02}-{stem}.nix");

        modules.push(json!({
            "name": name,
            "content": content,
        }));
    }

    Ok(Some(modules))
}
