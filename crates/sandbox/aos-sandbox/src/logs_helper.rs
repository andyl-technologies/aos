//! Sandbox console log and trusted audit event streaming helper (`aos-sbx-logs`).
//!
//! Reads its JSON job from stdin and streams `journalctl` output directly onto
//! inherited client FD 3:
//!
//! - `events = false`: queries `--namespace=aos-sandbox` for
//!   `_SYSTEMD_UNIT=aos-sandbox-<ID>.service`.
//! - `events = true`: queries `--namespace=aos-audit` filtering strictly on
//!   kernel-attributed `_UID=0`, `_SYSTEMD_UNIT=aos-sandboxd.service`, and
//!   `AOS_SANDBOX=<ID>`, so forged entries from unprivileged users or guest
//!   payloads can never appear as daemon audit events.

use std::fs::File;
use std::os::fd::FromRawFd;
use std::process::{Command, Stdio};

use aos_sandbox_core::layout::unit;
use serde_json::Value;

use crate::rootfs::{parse_helper_args, read_stdin_json};

const CLIENT_FD: i32 = 3;

/// Parsed job payload for `aos-sbx-logs read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogsReadJob {
    /// Maximum trailing lines (`-n`), if specified.
    pub lines: Option<u64>,
    /// Optional `--since` timestamp specification.
    pub since: Option<String>,
    /// Optional `--after-cursor` resume token (`--resume-after`).
    pub resume_after: Option<String>,
    /// Whether to follow new entries (`-f`).
    pub follow: bool,
    /// `true` for trusted audit events (`aos-audit`) + unit events, `false` for console logs (`aos-sandbox`).
    pub events: bool,
    /// When `events = true`, restrict output strictly to `aos-audit` records.
    pub audit_only: bool,
    /// `true` to emit JSON lines (`--output=json`).
    pub json: bool,
}

/// Runs the `aos-sbx-logs` CLI helper.
///
/// # Errors
/// Returns `(exit_code, message)` on invalid arguments or `journalctl` failure.
pub fn run_logs_helper(args: &[String]) -> Result<(), (i32, String)> {
    let parsed = parse_helper_args(args)?;
    let job = read_stdin_json()?;

    match parsed.verb.as_str() {
        "read" => {
            let read_job = parse_logs_job(&job)?;
            cmd_read(parsed.id, &read_job)
        }
        unknown => Err((2, format!("unknown verb `{unknown}`"))),
    }
}

/// Parses a JSON job for `aos-sbx-logs read`.
///
/// # Errors
/// Returns `(2, message)` if optional fields have invalid types.
pub fn parse_logs_job(job: &Value) -> Result<LogsReadJob, (i32, String)> {
    let lines = match job.get("lines") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| (2, "job.lines must be an unsigned integer".to_string()))?,
        ),
    };
    let since = match job.get("since") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| (2, "job.since must be a string".to_string()))?
                .to_string(),
        ),
    };
    let resume_after = match job.get("resumeAfter") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| (2, "job.resumeAfter must be a string".to_string()))?
                .to_string(),
        ),
    };
    let follow = job.get("follow").and_then(Value::as_bool).unwrap_or(false);
    let events = job.get("events").and_then(Value::as_bool).unwrap_or(false);
    let audit_only = job
        .get("auditOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let json = job.get("json").and_then(Value::as_bool).unwrap_or(false)
        || job
            .get("jsonLines")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    Ok(LogsReadJob {
        lines,
        since,
        resume_after,
        follow,
        events,
        audit_only,
        json,
    })
}

/// Builds the exact `journalctl` argument vector for `(id, job)`.
#[must_use]
pub fn build_journalctl_args(id: u64, job: &LogsReadJob) -> Vec<String> {
    let mut args = vec!["--no-pager".to_string()];

    if job.events {
        args.push("--namespace=aos-audit".to_string());
    } else {
        args.push("--namespace=aos-sandbox".to_string());
    }

    if job.json {
        args.push("--output=json".to_string());
    }

    if let Some(lines) = job.lines {
        args.push("-n".to_string());
        args.push(lines.to_string());
    }
    if let Some(since) = &job.since {
        args.push(format!("--since={since}"));
    }
    if let Some(cursor) = &job.resume_after {
        args.push(format!("--after-cursor={cursor}"));
    }
    if job.follow {
        args.push("-f".to_string());
    }

    if job.events {
        args.push("_UID=0".to_string());
        args.push("_SYSTEMD_UNIT=aos-sandboxd.service".to_string());
        args.push(format!("AOS_SANDBOX={id}"));
    } else {
        args.push(format!("_SYSTEMD_UNIT={}", unit(id)));
    }

    args
}

/// Builds the secondary `journalctl` arguments for systemd unit lifecycle events
/// (start, stop, OOM) when `events = true`.
#[must_use]
pub fn build_unit_event_journalctl_args(id: u64, job: &LogsReadJob) -> Vec<String> {
    let mut args = vec!["--no-pager".to_string()];
    if job.json {
        args.push("--output=json".to_string());
    }
    if let Some(lines) = job.lines {
        args.push("-n".to_string());
        args.push(lines.to_string());
    }
    if let Some(since) = &job.since {
        args.push(format!("--since={since}"));
    }
    if job.follow {
        args.push("-f".to_string());
    }
    args.push(format!("UNIT={}", unit(id)));
    args
}

fn cmd_read(id: u64, job: &LogsReadJob) -> Result<(), (i32, String)> {
    let jargs = build_journalctl_args(id, job);

    // Duplicate inherited client stream FD 3 so `journalctl` writes directly to it.
    // SAFETY: FD 3 is the daemon-provided client stream socket.
    let dup_fd = unsafe { libc::fcntl(CLIENT_FD, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err((1, "missing inherited client stream FD 3".to_string()));
    }
    // SAFETY: `dup_fd` is a valid newly duplicated file descriptor.
    let client_file = unsafe { File::from_raw_fd(dup_fd) };

    if job.events && !job.follow && !job.audit_only {
        let client_file2 = client_file
            .try_clone()
            .map_err(|e| (1, format!("clone client fd: {e}")))?;
        let status = Command::new("journalctl")
            .args(&jargs)
            .stdin(Stdio::null())
            .stdout(Stdio::from(client_file))
            .stderr(Stdio::null())
            .status()
            .map_err(|e| (1, format!("spawn journalctl: {e}")))?;
        let unit_args = build_unit_event_journalctl_args(id, job);
        let _ = Command::new("journalctl")
            .args(&unit_args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(client_file2))
            .stderr(Stdio::null())
            .status();
        if status.success() {
            return Ok(());
        }
        return Err((1, format!("journalctl exited with status {status}")));
    }

    let status = Command::new("journalctl")
        .args(&jargs)
        .stdin(Stdio::null())
        .stdout(Stdio::from(client_file))
        .stderr(Stdio::null())
        .status()
        .map_err(|e| (1, format!("spawn journalctl: {e}")))?;

    if status.success() || job.follow {
        Ok(())
    } else {
        Err((1, format!("journalctl exited with status {status}")))
    }
}
