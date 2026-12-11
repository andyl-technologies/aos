//! Workspace seeding, Terrane seed-pack streaming, sanitized Git staging, and
//! host-side file export/inspection helpers for `aos-sandbox`.
//!
//! Handles `--seed` / `--seed-export` / `--seed-git` / `--seed-terrane`
//! staging during `create`, streaming Terrane seed packs over the daemon
//! socket, running in-sandbox `git bundle create` for `export git-bundle`, and
//! inspecting exported trees via `inspect-files`.

use std::fs::{self, File};
use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;

use aos_sandbox_core::cli::Invocation;
use aos_sandbox_core::init_proto::{DEFAULT_LIMIT, Reply, exit_status};
use serde_json::{Value, json};

use super::format::{print_export_terrane_human, print_json};
use super::rpc::{CliClient, flag_value, has_flag};
use crate::ipc::{read_json_frame, write_json_frame};
use crate::sys::recv_msg_with_fds;

/// Resolved workspace seeding plan for `create`, including an optional
/// temporary sanitized Git directory removed automatically on drop.
pub(super) struct CreateSeedPlan<'a> {
    /// Host directory to stream as a Terrane seed pack after the create handshake.
    pub(super) seed_dir: Option<PathBuf>,
    /// Optional Terrane reference (`ref`, `domain`) resolved directly by the daemon.
    pub(super) seed_terrane: Option<(&'a str, &'a str)>,
    temp_git_seed: Option<PathBuf>,
}

impl Drop for CreateSeedPlan<'_> {
    fn drop(&mut self) {
        if let Some(tmp) = self.temp_git_seed.take() {
            let _ = fs::remove_dir_all(tmp);
        }
    }
}

/// Resolves mutually exclusive `--seed`, `--seed-export`, `--seed-git`, and
/// `--seed-terrane` flags for `create`.
///
/// When `dry_run` is true, validates the flags and preserves any Terrane ref
/// for admission checking without staging host directories or calling
/// `export-view`.
pub(super) fn resolve_create_seed_plan<'a>(
    client: &CliClient<'_>,
    inv: &'a Invocation,
    dry_run: bool,
) -> Result<Result<CreateSeedPlan<'a>, i32>, (i32, String)> {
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
    let seed_dir = if dry_run {
        None
    } else if let Some(raw_ref) = seed_export_flag {
        let (exp_sbx_raw, exp_name) = raw_ref
            .split_once('/')
            .ok_or_else(|| (2, format!("invalid --seed-export `{raw_ref}`")))?;
        let exp_id = client.resolve_sandbox_id(exp_sbx_raw)?;
        let view_reply = client.rpc_simple(
            &json!({"version": 1, "do": "export-view", "sandbox": exp_id, "name": exp_name}),
        )?;
        let view_code = client.check_reply(&view_reply)?;
        if view_code != 0 {
            return Ok(Err(view_code));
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

    Ok(Ok(CreateSeedPlan {
        seed_dir,
        seed_terrane: seed_terrane_flag.map(|tref| (tref, terrane_domain)),
        temp_git_seed,
    }))
}

/// Streams a host directory as a Terrane seed pack over an open `create`
/// daemon connection, half-closes the write side, and checks the final reply.
pub(super) fn stream_seed_pack(
    client: &CliClient<'_>,
    stream: &mut UnixStream,
    seed_dir: &Path,
) -> Result<i32, (i32, String)> {
    crate::terrane_bridge::write_seed_pack(seed_dir, stream)
        .map_err(|e| (1, format!("stream Terrane seed pack: {e}")))?;
    let _ = stream.shutdown(Shutdown::Write);
    let final_reply = read_json_frame(stream).map_err(|e| (1, format!("read seed reply: {e}")))?;
    client.check_reply(&final_reply)
}

/// Exports a sandbox workspace directly into a Terrane ref (`export terrane`).
pub(super) fn cmd_export_terrane(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let ref_raw = &inv.args[1];
    let subpath = flag_value(inv, "subpath").unwrap_or("");
    let domain = flag_value(inv, "domain").unwrap_or("public");
    let message = flag_value(inv, "message").unwrap_or("sandbox export");
    let want_freeze = has_flag(inv, "freeze");

    let reply = match client.with_optional_freeze(id, want_freeze, || {
        client.rpc_simple(&json!({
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
        }))
    })? {
        Ok(reply) => reply,
        Err(code) => return Ok(code),
    };

    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }
    if client.json {
        print_json(&reply);
    } else {
        print_export_terrane_human(&reply, ref_raw);
    }
    Ok(0)
}

/// Runs `git bundle create - <ref>` inside the sandbox, validates the v2/v3
/// bundle header on the host, and writes the bundle to the target path.
pub(super) fn cmd_export_git_bundle(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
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

    let mut stream = client.connect()?;
    write_json_frame(&mut stream, &req).map_err(|e| (1, format!("send git-bundle exec: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read reply: {e}")))?;
    let code = client.check_reply(&reply)?;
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

/// Ensures an immutable export exists for `inv.args[0]` and lists its top-level
/// entries from the host-side `export-view` path.
pub(super) fn cmd_inspect_files(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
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

    // Check if export already exists; if not, create it automatically while frozen.
    let list_reply = client.rpc_simple(&json!({"version": 1, "do": "exports", "sandbox": id}))?;
    let exists = list_reply
        .get("names")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(export_name.as_str())));
    if !exists {
        let exp_reply = match client.with_optional_freeze(id, true, || {
            client.rpc_simple(&json!({
                "version": 1,
                "do": "export",
                "sandbox": id,
                "name": export_name,
                "subpath": subpath,
            }))
        })? {
            Ok(reply) => reply,
            Err(code) => return Ok(code),
        };
        let exp_code = client.check_reply(&exp_reply)?;
        if exp_code != 0 {
            return Ok(exp_code);
        }
    }

    let view_reply = client.rpc_simple(
        &json!({"version": 1, "do": "export-view", "sandbox": id, "name": export_name}),
    )?;
    let view_code = client.check_reply(&view_reply)?;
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

    if client.json {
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
