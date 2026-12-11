//! Host-side `config` porcelain for live Nix configuration syncing and in-guest
//! `apm config` management (`aos sandbox config <subcommand>`).
//!
//! Owns:
//! - `config sync`: stages host-layered `.nix` modules (or clears them) via the
//!   daemon `config-sync` RPC, hot-swapping `/run/host/config/modules` for
//!   running sandboxes and optionally running `/usr/lib/aos-container/apply-host-config`.
//! - `config status|list|add|replace|remove|diff|apply|rollback|discard`:
//!   forwards interactive worktree operations to `/usr/lib/aos-container/host-config-ctl`
//!   over non-TTY UID-0 `exec`, streaming host `.nix` module bytes over stdin so
//!   files are always read under the caller's unprivileged credentials.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::Path;
use std::thread;

use aos_sandbox_core::cli::Invocation;
use aos_sandbox_core::init_proto::{DEFAULT_LIMIT, Reply, exit_status};
use aos_sandbox_core::spec::MAX_CONFIG_MODULE_BYTES;
use serde_json::{Map, Value, json};

use super::rpc::{CliClient, flag_value, has_flag};
use super::spec_builder::load_config_modules_from_flags;
use crate::ipc::{read_json_frame, write_json_frame};
use crate::sys::recv_msg_with_fds;

const GUEST_APPLY_HOST_CONFIG: &str = "/usr/lib/aos-container/apply-host-config";
const GUEST_HOST_CONFIG_CTL: &str = "/usr/lib/aos-container/host-config-ctl";

/// Stages host-layered `--config` modules (or clears them) via `config-sync`,
/// optionally converging them live via `/usr/lib/aos-container/apply-host-config`.
pub(super) fn cmd_config_sync(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let clear = has_flag(inv, "clear");
    let apply = has_flag(inv, "apply");
    let config_modules = load_config_modules_from_flags(inv)?;

    if clear && config_modules.is_some() {
        return Err((2, "cannot pass both --clear and --config".to_string()));
    }
    if !clear && config_modules.is_none() {
        return Err((
            2,
            "config sync requires at least one --config <file.nix> or --clear".to_string(),
        ));
    }

    let mut req = Map::new();
    req.insert("version".to_string(), json!(1));
    req.insert("do".to_string(), json!("config-sync"));
    req.insert("sandbox".to_string(), json!(id));
    if clear {
        req.insert("clear".to_string(), json!(true));
    } else if let Some(mods) = config_modules {
        req.insert("config_modules".to_string(), json!(mods));
    }

    let mut reply = client.rpc_simple(&Value::Object(req))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    let synced = reply
        .get("synced")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut applied = false;
    if apply && synced {
        let apply_code =
            exec_guest_helper(client, id, &[GUEST_APPLY_HOST_CONFIG.to_string()], None)?;
        if apply_code != 0 {
            return Ok(apply_code);
        }
        applied = true;
    }

    if client.json {
        if apply && let Some(obj) = reply.as_object_mut() {
            obj.insert("applied".to_string(), json!(applied));
        }
        let formatted = serde_json::to_string_pretty(&reply)
            .map_err(|e| (1, format!("format config-sync reply: {e}")))?;
        println!("{formatted}");
        return Ok(0);
    }

    let names: Vec<&str> = reply
        .get("config_modules")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let state = if applied {
        "synced and applied"
    } else if synced {
        "synced live"
    } else {
        "staged for next start"
    };
    if names.is_empty() {
        println!("config modules cleared ({state})");
    } else {
        println!("config modules ({state}): {}", names.join(", "));
    }
    Ok(0)
}

/// Dispatches `config <status|list|add|replace|remove|diff|apply|rollback|discard>`
/// to `/usr/lib/aos-container/host-config-ctl` inside the running sandbox.
pub(super) fn cmd_config_ctl(
    client: &CliClient<'_>,
    inv: &Invocation,
    sub: &str,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;

    let mut argv = vec![GUEST_HOST_CONFIG_CTL.to_string()];
    if client.json {
        argv.push("--json".to_string());
    }

    let stdin_bytes = match sub {
        "status" | "list" | "diff" | "apply" | "discard" => {
            argv.push(sub.to_string());
            None
        }
        "add" => {
            let file_path = &inv.args[1];
            let bytes = read_host_config_file(file_path)?;
            let name = match flag_value(inv, "name") {
                Some(explicit) => explicit.to_string(),
                None => Path::new(file_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
                    .ok_or_else(|| (2, format!("cannot derive module name from `{file_path}`")))?,
            };
            validate_guest_module_name(&name)?;
            argv.push("add".to_string());
            argv.push(name);
            Some(bytes)
        }
        "replace" => {
            let name = &inv.args[1];
            let file_path = &inv.args[2];
            validate_guest_module_name(name)?;
            let bytes = read_host_config_file(file_path)?;
            argv.push("replace".to_string());
            argv.push(name.clone());
            Some(bytes)
        }
        "remove" => {
            let name = &inv.args[1];
            validate_guest_module_name(name)?;
            argv.push("remove".to_string());
            argv.push(name.clone());
            None
        }
        "rollback" => {
            argv.push("rollback".to_string());
            if let Some(generation) = flag_value(inv, "generation") {
                argv.push("--generation".to_string());
                argv.push(generation.to_string());
            }
            None
        }
        other => return Err((2, format!("unknown config subcommand `{other}`"))),
    };

    exec_guest_helper(client, id, &argv, stdin_bytes)
}

fn validate_guest_module_name(name: &str) -> Result<(), (i32, String)> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err((2, format!("invalid config module name `{name}`")));
    }
    Ok(())
}

fn read_host_config_file(raw_path: &str) -> Result<Vec<u8>, (i32, String)> {
    let path = Path::new(raw_path);
    let meta = fs::metadata(path)
        .map_err(|e| (1, format!("read config file `{raw_path}` metadata: {e}")))?;
    if !meta.is_file() {
        return Err((2, format!("config file `{raw_path}` is not a regular file")));
    }
    if !usize::try_from(meta.len()).is_ok_and(|len| len <= MAX_CONFIG_MODULE_BYTES) {
        return Err((
            2,
            format!(
                "config file `{raw_path}` exceeds maximum size of {MAX_CONFIG_MODULE_BYTES} bytes"
            ),
        ));
    }

    let content = fs::read_to_string(path)
        .map_err(|e| (1, format!("read config file `{raw_path}` as UTF-8: {e}")))?;
    if content.contains('\0') {
        return Err((2, format!("config file `{raw_path}` contains NUL bytes")));
    }

    Ok(content.into_bytes())
}

pub(super) fn exec_guest_helper(
    client: &CliClient<'_>,
    id: u64,
    argv: &[String],
    stdin_bytes: Option<Vec<u8>>,
) -> Result<i32, (i32, String)> {
    let req = json!({
        "version": 1,
        "do": "exec",
        "sandbox": id,
        "argv": argv,
        "env": [],
        "user": 0,
        "group": 0,
        "tty": false,
        "detach": false,
        "limit": DEFAULT_LIMIT,
    });

    let mut stream = client.connect()?;
    write_json_frame(&mut stream, &req).map_err(|e| (1, format!("send config exec: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read config reply: {e}")))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    let mut marker = [0u8; 8];
    let (n, fds) = recv_msg_with_fds(stream.as_fd(), &mut marker, 4)
        .map_err(|e| (255, format!("receive config exec descriptors: {e}")))?;
    if n == 0 || marker[0] != b'P' {
        return Ok(255);
    }

    let mut iter = fds.into_iter();
    let (Some(ctrl_sock), Some(in_w), Some(out_r), Some(err_r)) =
        (iter.next(), iter.next(), iter.next(), iter.next())
    else {
        return Ok(255);
    };

    let in_handle = match stdin_bytes {
        Some(bytes) => Some(thread::spawn(move || {
            let mut w = File::from(in_w);
            let _ = w.write_all(&bytes);
        })),
        None => {
            drop(in_w);
            None
        }
    };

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
        Ok((m, _)) if m > 0 => Reply::decode(&reply_buf[..m]),
        _ => None,
    };

    if let Some(handle) = in_handle {
        let _ = handle.join();
    }
    let _ = out_handle.join();
    let _ = err_handle.join();
    Ok(i32::from(exit_status(last_reply)))
}
