//! Command execution, detached job management, loopback dialing, and session tracking.
//!
//! Handles `exec`, `job`, and `dial` by resolving guest identities, building
//! container environments, recording attached host-session metadata, and
//! handing off client sockets to `aos-sbx-exec`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aos_sandbox_core::authz::Response;
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::init_proto::{EnvValue, environment, workdir};
use aos_sandbox_core::layout::Runtime;
use aos_sandbox_core::lifecycle::{Op, next};
use aos_sandbox_core::report::AuditRecord;
use aos_sandbox_core::wire::{ExecCommand, JobAction, WireResult};
use serde_json::{Value, json};

use crate::ipc::write_json_frame;
use crate::sys::lookup_username;

use super::context::{LockMode, RequestCtx};
use super::helpers::run_helper;
use super::identity::{
    default_account, parse_guest_passwd, resolve_guest_identity_from_root, select_login_shell_argv,
};

/// Handles an `exec` request, resolving guest identity and handing off to `aos-sbx-exec`.
pub(crate) async fn handle_exec(
    ctx: &RequestCtx<'_>,
    id: u64,
    command: ExecCommand,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(auth) = ctx
        .lock_and_authorize(id, "exec", Op::Exec, LockMode::Exclusive, false, stream)
        .await?
    else {
        return Ok(());
    };
    let sbx = auth.sbx;
    let phase = auth.phase;

    if next(phase, Op::Exec).is_none() {
        if ctx
            .audit
            .write(&AuditRecord {
                verb: "exec".to_string(),
                sandbox: Some(id),
                peer_uid: ctx.peer.uid,
                peer_pid: ctx.cred.pid,
                result: WireResult::Decided(Response::Rejected),
                created: None,
                detail: None,
            })
            .is_err()
        {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
            return Ok(());
        }
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "rejected", "phase": phase.as_str()}),
        );
        return Ok(());
    }
    if command.argv.is_empty() {
        ctx.send_simple_audited(stream, "exec", Some(id), WireResult::Invalid);
        return Ok(());
    }

    let root_path = PathBuf::from(Runtime::Root.path(id));
    let mut effective_command = command;
    let mut user_name: Option<String> = ctx
        .raw_req
        .get("user_name")
        .and_then(Value::as_str)
        .map(str::to_string);
    if user_name.is_none()
        && effective_command.user.is_none()
        && let Some(mapped) = sbx.mapped_guest_user(&ctx.peer)
    {
        if let Ok(uid_num) = mapped.parse::<u32>() {
            effective_command.user = Some(uid_num);
        } else {
            user_name = Some(mapped.to_string());
        }
    }
    let group_name = ctx.raw_req.get("group_name").and_then(Value::as_str);
    let resolved = match resolve_guest_identity_from_root(
        &root_path,
        &sbx.spec,
        &effective_command,
        user_name.as_deref(),
        group_name,
    ) {
        Ok(res) => res,
        Err(msg) => {
            if ctx
                .audit
                .write(&AuditRecord {
                    verb: "exec".to_string(),
                    sandbox: Some(id),
                    peer_uid: ctx.peer.uid,
                    peer_pid: ctx.cred.pid,
                    result: WireResult::Invalid,
                    created: None,
                    detail: Some(msg.clone()),
                })
                .is_err()
            {
                let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "invalid", "message": msg}),
            );
            return Ok(());
        }
    };

    let argv = if ctx
        .raw_req
        .get("login_shell")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        select_login_shell_argv(&resolved.account.shell)
    } else {
        effective_command.argv.clone()
    };

    if !ctx.audit_ok_or_unavailable(stream, "exec", Some(id), None, argv.first().cloned()) {
        return Ok(());
    }

    let term = ctx.raw_req.get("term").and_then(Value::as_str);
    let mut env_pairs = environment(&sbx.spec, &resolved.account, &effective_command, term);
    let explicit_path = sbx.spec.env.iter().any(|(k, _)| k == "PATH")
        || effective_command.env.iter().any(|(k, _)| k == "PATH");
    if !explicit_path {
        for (k, v) in &mut env_pairs {
            if k == "PATH"
                && let EnvValue::Literal(val) = v
            {
                *val = format!(
                    "/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:{val}"
                );
            }
        }
    }
    let proxy_url = (ctx.config.net_proxy_connect_enabled && !sbx.spec.network.is_offline())
        .then_some(ctx.config.net_proxy_port)
        .flatten()
        .map(|port| {
            format!(
                "http://{}:{port}",
                aos_sandbox_core::addr::format_dotted(ctx.policy.gateway())
            )
        });
    apply_daemon_exec_env(&mut env_pairs, &sbx.spec.name, id, proxy_url.as_deref());
    let user_runtime_dir = format!("/run/user/{}", resolved.uid);
    if (effective_command.tty
        || root_path
            .join(user_runtime_dir.trim_start_matches('/'))
            .is_dir())
        && !env_pairs.iter().any(|(k, _)| k == "XDG_RUNTIME_DIR")
    {
        env_pairs.push((
            "XDG_RUNTIME_DIR".to_string(),
            EnvValue::Literal(user_runtime_dir),
        ));
    }

    let env_entries: Vec<Value> = env_pairs
        .into_iter()
        .map(|(k, v)| match v {
            EnvValue::Literal(val) => json!({"name": k, "value": val}),
            EnvValue::Credential(cred) => json!({"name": k, "credential": cred}),
        })
        .collect();

    let session_id = if !effective_command.detach {
        // Host session start timestamp (not Crucible simulation state).
        #[allow(clippy::disallowed_methods)]
        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        session_registry().record_attached(
            id,
            HostSessionMeta {
                host_uid: ctx.peer.uid,
                host_user: lookup_username(ctx.peer.uid),
                guest_uid: resolved.uid,
                guest_user: resolved.account.name.clone(),
                tty: effective_command.tty,
                command: argv.join(" "),
                started_at,
            },
        )
    } else {
        0
    };

    let job = json!({
        "do": "spawn",
        "argv": argv,
        "env": env_entries,
        "cwd": workdir(&sbx.spec, &effective_command),
        "uid": resolved.uid,
        "gid": resolved.gid,
        "groups": resolved.groups,
        "sessionId": session_id,
        "tty": effective_command.tty,
        "rows": ctx.raw_req.get("rows").and_then(Value::as_u64).unwrap_or(24),
        "cols": ctx.raw_req.get("cols").and_then(Value::as_u64).unwrap_or(80),
        "term": term.unwrap_or("xterm-256color"),
        "detach": effective_command.detach,
        "limit": effective_command.limit,
        "timeout": ctx.raw_req.get("timeout").and_then(Value::as_u64),
        "stdoutLimit": ctx.raw_req.get("stdout_limit").and_then(Value::as_u64),
        "stderrLimit": ctx.raw_req.get("stderr_limit").and_then(Value::as_u64),
    });

    if effective_command.detach {
        match run_helper(
            ctx.config,
            &HelperCall::ExecRun(id),
            &job,
            Some(stream.as_raw_fd()),
        ) {
            Ok(stdout) => {
                let job_id = serde_json::from_str::<Value>(&stdout)
                    .ok()
                    .and_then(|v| v.get("job").and_then(Value::as_u64))
                    .unwrap_or(0);
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "ok", "job": job_id}),
                );
            }
            Err(msg) => {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "exec", "message": msg}),
                );
            }
        }
    } else if let Err(msg) = run_helper(
        ctx.config,
        &HelperCall::ExecRun(id),
        &job,
        Some(stream.as_raw_fd()),
    ) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "exec", "message": msg}),
        );
    }
    Ok(())
}

/// Handles a `job` request (`list`, `logs`, `wait`, `kill`) against detached sandbox jobs.
pub(crate) async fn handle_job(
    ctx: &RequestCtx<'_>,
    id: u64,
    job_id: u64,
    action: JobAction,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_auth) = ctx
        .lock_and_authorize(id, "job", Op::Job, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, "job", Some(id), None, None) {
        return Ok(());
    }

    let init_job = match action {
        JobAction::List => json!({"do": "jobs"}),
        JobAction::Logs => json!({
            "do": "logs",
            "job": job_id,
            "follow": ctx.raw_req.get("follow").and_then(Value::as_bool).unwrap_or(false),
        }),
        JobAction::Wait => json!({"do": "wait", "job": job_id}),
        JobAction::Kill(signal) => json!({"do": "kill", "job": job_id, "signal": signal}),
    };

    if let Err(msg) = run_helper(
        ctx.config,
        &HelperCall::ExecRun(id),
        &init_job,
        Some(stream.as_raw_fd()),
    ) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "job", "message": msg}),
        );
    }
    Ok(())
}

/// Handles a `dial` request bridging a client connection to a loopback TCP port inside sandbox `id`.
pub(crate) async fn handle_dial(
    ctx: &RequestCtx<'_>,
    id: u64,
    port: u32,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_auth) = ctx
        .lock_and_authorize(id, "dial", Op::Dial, LockMode::Exclusive, true, stream)
        .await?
    else {
        return Ok(());
    };
    if !ctx.audit_ok_or_unavailable(stream, "dial", Some(id), None, Some(port.to_string())) {
        return Ok(());
    }

    if let Err(msg) = run_helper(
        ctx.config,
        &HelperCall::ExecDial(id),
        &json!({"port": port}),
        Some(stream.as_raw_fd()),
    ) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "dial", "message": msg}),
        );
    }
    Ok(())
}

/// Host-side metadata captured when an interactive session attaches to a sandbox.
#[derive(Debug, Clone)]
pub(crate) struct HostSessionMeta {
    pub(crate) host_uid: u32,
    pub(crate) host_user: Option<String>,
    pub(crate) guest_uid: u32,
    pub(crate) guest_user: String,
    pub(crate) tty: bool,
    pub(crate) command: String,
    pub(crate) started_at: u64,
}

/// Ephemeral in-memory correlation table pairing live guest session IDs with host callers.
pub(crate) struct SessionRegistry {
    next_id: AtomicU64,
    by_sandbox: Mutex<BTreeMap<u64, BTreeMap<u64, HostSessionMeta>>>,
}

impl SessionRegistry {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            by_sandbox: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn record_attached(&self, sandbox_id: u64, meta: HostSessionMeta) -> u64 {
        let session_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.by_sandbox.lock() {
            guard
                .entry(sandbox_id)
                .or_default()
                .insert(session_id, meta);
        }
        session_id
    }

    pub(crate) fn clear_sandbox(&self, sandbox_id: u64) {
        if let Ok(mut guard) = self.by_sandbox.lock() {
            guard.remove(&sandbox_id);
        }
    }

    pub(crate) fn merge_live_sessions(
        &self,
        sandbox_id: u64,
        root_path: &Path,
        live_guest: &[Value],
    ) -> Vec<Value> {
        let live_ids: BTreeSet<u64> = live_guest
            .iter()
            .filter_map(|v| v.get("sessionId").and_then(Value::as_u64))
            .filter(|&sid| sid > 0)
            .collect();

        let host_snapshot: BTreeMap<u64, HostSessionMeta> =
            if let Ok(mut guard) = self.by_sandbox.lock() {
                if let Some(map) = guard.get_mut(&sandbox_id) {
                    map.retain(|sid, _| live_ids.contains(sid));
                    map.clone()
                } else {
                    BTreeMap::new()
                }
            } else {
                BTreeMap::new()
            };

        let passwd = parse_guest_passwd(root_path);
        let mut out = Vec::with_capacity(live_guest.len());
        for entry in live_guest {
            let sid = entry.get("sessionId").and_then(Value::as_u64).unwrap_or(0);
            let pid = entry.get("pid").and_then(Value::as_i64).unwrap_or(0);
            if let Some(meta) = host_snapshot.get(&sid) {
                out.push(json!({
                    "sessionId": sid,
                    "pid": pid,
                    "hostUid": meta.host_uid,
                    "hostUser": meta.host_user,
                    "guestUid": meta.guest_uid,
                    "guestUser": meta.guest_user,
                    "tty": meta.tty,
                    "command": meta.command,
                    "startedAt": meta.started_at,
                }));
            } else {
                let guest_uid = entry
                    .get("uid")
                    .and_then(Value::as_u64)
                    .and_then(|u| u32::try_from(u).ok())
                    .unwrap_or(0);
                let guest_user = passwd
                    .iter()
                    .find(|p| p.uid == guest_uid)
                    .map_or_else(|| default_account(guest_uid).name, |p| p.name.clone());
                let tty = entry.get("tty").and_then(Value::as_bool).unwrap_or(false);
                let command = entry
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                out.push(json!({
                    "sessionId": sid,
                    "pid": pid,
                    "hostUid": Value::Null,
                    "hostUser": Value::Null,
                    "guestUid": guest_uid,
                    "guestUser": guest_user,
                    "tty": tty,
                    "command": command,
                    "startedAt": Value::Null,
                }));
            }
        }
        out
    }
}

/// Unconditionally enforces daemon-controlled runtime identity variables
/// (`AOS_RUNTIME`, `AOS_SANDBOX_NAME`, `AOS_SANDBOX_ID`) and, when the host
/// `aos-net-proxy` CONNECT proxy is enabled, unconditionally overwrites
/// `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy`/`NO_PROXY`/`no_proxy`
/// so spec or caller environment entries cannot spoof or bypass proxy routing.
fn apply_daemon_exec_env(
    env_pairs: &mut Vec<(String, EnvValue)>,
    sandbox_name: &str,
    id: u64,
    proxy_url: Option<&str>,
) {
    let mut set_env = |key: &str, val: String| {
        if let Some((_, existing)) = env_pairs.iter_mut().find(|(k, _)| k == key) {
            *existing = EnvValue::Literal(val);
        } else {
            env_pairs.push((key.to_string(), EnvValue::Literal(val)));
        }
    };
    set_env("AOS_RUNTIME", "container".to_string());
    set_env("AOS_SANDBOX_NAME", sandbox_name.to_string());
    set_env("AOS_SANDBOX_ID", id.to_string());
    if let Some(url) = proxy_url {
        set_env("HTTP_PROXY", url.to_string());
        set_env("HTTPS_PROXY", url.to_string());
        set_env("http_proxy", url.to_string());
        set_env("https_proxy", url.to_string());
        set_env("NO_PROXY", "localhost,127.0.0.1,::1".to_string());
        set_env("no_proxy", "localhost,127.0.0.1,::1".to_string());
    }
}

/// Returns the process-wide [`SessionRegistry`] singleton.
pub(crate) fn session_registry() -> &'static SessionRegistry {
    static REGISTRY: OnceLock<SessionRegistry> = OnceLock::new();
    REGISTRY.get_or_init(SessionRegistry::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_env<'a>(env: &'a [(String, EnvValue)], key: &str) -> Option<&'a str> {
        env.iter().find_map(|(k, v)| match v {
            EnvValue::Literal(val) if k == key => Some(val.as_str()),
            _ => None,
        })
    }

    #[test]
    fn apply_daemon_exec_env_unconditionally_overwrites_runtime_and_proxy_vars() {
        let mut env = vec![
            (
                "AOS_RUNTIME".to_string(),
                EnvValue::Literal("spoofed".to_string()),
            ),
            (
                "AOS_SANDBOX_NAME".to_string(),
                EnvValue::Literal("fake".to_string()),
            ),
            (
                "AOS_SANDBOX_ID".to_string(),
                EnvValue::Literal("9999".to_string()),
            ),
            (
                "HTTP_PROXY".to_string(),
                EnvValue::Literal("http://evil:1234".to_string()),
            ),
            (
                "https_proxy".to_string(),
                EnvValue::Literal("http://evil:1234".to_string()),
            ),
            ("NO_PROXY".to_string(), EnvValue::Literal("*".to_string())),
            ("KEEP_ME".to_string(), EnvValue::Literal("yes".to_string())),
        ];

        apply_daemon_exec_env(&mut env, "worker", 42, Some("http://10.207.0.1:3128"));

        assert_eq!(find_env(&env, "AOS_RUNTIME"), Some("container"));
        assert_eq!(find_env(&env, "AOS_SANDBOX_NAME"), Some("worker"));
        assert_eq!(find_env(&env, "AOS_SANDBOX_ID"), Some("42"));
        assert_eq!(find_env(&env, "HTTP_PROXY"), Some("http://10.207.0.1:3128"));
        assert_eq!(
            find_env(&env, "HTTPS_PROXY"),
            Some("http://10.207.0.1:3128")
        );
        assert_eq!(find_env(&env, "http_proxy"), Some("http://10.207.0.1:3128"));
        assert_eq!(
            find_env(&env, "https_proxy"),
            Some("http://10.207.0.1:3128")
        );
        assert_eq!(find_env(&env, "NO_PROXY"), Some("localhost,127.0.0.1,::1"));
        assert_eq!(find_env(&env, "no_proxy"), Some("localhost,127.0.0.1,::1"));
        assert_eq!(find_env(&env, "KEEP_ME"), Some("yes"));
    }
}
