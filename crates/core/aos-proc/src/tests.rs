#![allow(
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit tests use monotonic wall time and panic on assertion failures"
)]

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::tempdir;

use crate::error::ProcError;
use crate::executable::{
    ExecutablePolicy, validate_executable, validate_executable_with_policy,
    validate_store_executable_in,
};
use crate::git::{hermetic_git, noninteractive_git};
use crate::group::{ProcessGroupGuard, kill_process_group_gracefully};
use crate::run::{CapturePolicy, CommandLimits, format_exit_error, run_bounded};

fn find_bin(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

fn sh_command(script: &str) -> Option<Command> {
    let shell = find_bin("sh")?;
    let mut cmd = Command::new(shell);
    cmd.args(["-c", script]);
    Some(cmd)
}

#[test]
fn run_bounded_avoids_grandchild_hang_after_leader_exit() {
    let Some(sleep) = find_bin("sleep") else {
        return;
    };
    let Some(cmd) = sh_command(&format!("printf ok; ({} 30) &", sleep.display())) else {
        return;
    };

    let started = Instant::now();
    let limits = CommandLimits::new().timeout(Duration::from_secs(10));
    let output = run_bounded(cmd, &limits).unwrap();

    assert!(output.status.success());
    assert_eq!(output.stdout, b"ok");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "leader exit hung waiting for orphaned grandchild"
    );
}

#[test]
fn run_bounded_kills_process_group_on_timeout_with_grace_escalation() {
    let Some(sleep) = find_bin("sleep") else {
        return;
    };
    let dir = tempdir().unwrap();
    let pid_file = dir.path().join("grandchild.pid");
    let script = format!(
        "trap '' TERM; {} 30 & echo $! > {}; wait",
        sleep.display(),
        pid_file.display()
    );
    let Some(cmd) = sh_command(&script) else {
        return;
    };

    let started = Instant::now();
    let limits = CommandLimits::new()
        .timeout(Duration::from_millis(150))
        .kill_grace(Duration::from_millis(80));
    let err = run_bounded(cmd, &limits).unwrap_err();

    assert!(matches!(err, ProcError::Timeout { .. }));
    assert!(started.elapsed() < Duration::from_secs(3));

    if let Ok(raw_pid) = fs::read_to_string(&pid_file)
        && let Ok(pid_num) = raw_pid.trim().parse::<i32>()
        && let Some(pid) = rustix::process::Pid::from_raw(pid_num)
    {
        let is_dead_or_zombie = || {
            if rustix::process::test_kill_process(pid).is_err() {
                return true;
            }
            fs::read_to_string(format!("/proc/{pid_num}/status"))
                .map(|status| {
                    status
                        .lines()
                        .any(|line| line.starts_with("State:") && line.contains('Z'))
                })
                .unwrap_or(true)
        };
        let check_deadline = Instant::now() + Duration::from_secs(1);
        while !is_dead_or_zombie() && Instant::now() < check_deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            is_dead_or_zombie(),
            "grandchild process survived PGID termination"
        );
    }
}

#[test]
fn run_bounded_avoids_pipe_deadlock_with_large_stderr_and_stdout() {
    let Some(cmd) = sh_command(
        "head -c 200000 /dev/zero | tr '\\0' 'e' >&2; \
         head -c 200000 /dev/zero | tr '\\0' 'o'",
    ) else {
        return;
    };

    let limits = CommandLimits::new()
        .timeout(Duration::from_secs(10))
        .max_stdout_bytes(4096)
        .max_stderr_bytes(4096)
        .stdout_policy(CapturePolicy::Truncate)
        .stderr_policy(CapturePolicy::Truncate);

    let output = run_bounded(cmd, &limits).unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 4096);
    assert_eq!(output.stderr.len(), 4096);
    assert!(output.stdout_truncated);
    assert!(output.stderr_truncated);
    assert!(output.stdout.iter().all(|&b| b == b'o'));
    assert!(output.stderr.iter().all(|&b| b == b'e'));
}

#[test]
fn run_bounded_rejects_oversized_output_fast() {
    let Some(cmd) = sh_command("trap '' PIPE; head -c 200000 /dev/zero | tr '\\0' 'x'; sleep 30")
    else {
        return;
    };

    let started = Instant::now();
    let limits = CommandLimits::new()
        .timeout(Duration::from_secs(15))
        .max_stdout_bytes(1024)
        .reject_on_overflow();

    let err = run_bounded(cmd, &limits).unwrap_err();
    assert!(matches!(
        err,
        ProcError::OutputLimitExceeded {
            stream: "stdout",
            limit: 1024
        }
    ));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn run_bounded_feeds_large_stdin_concurrently() {
    let Some(cat) = find_bin("cat") else {
        return;
    };
    let payload = vec![b'a'; 192 * 1024];
    let limits = CommandLimits::new()
        .timeout(Duration::from_secs(10))
        .max_stdout_bytes(256 * 1024)
        .stdin(&payload);

    let output = run_bounded(Command::new(cat), &limits).unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, payload);
    assert!(!output.stdout_truncated);
}

#[test]
fn run_bounded_honors_cancellation_flag() {
    let Some(sleep) = find_bin("sleep") else {
        return;
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&cancel);
    let flipper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        trigger.store(true, Ordering::SeqCst);
    });

    let started = Instant::now();
    let mut cmd = Command::new(sleep);
    cmd.arg("30");
    let limits = CommandLimits::new()
        .timeout(Duration::from_secs(10))
        .cancel(&cancel);
    let err = run_bounded(cmd, &limits).unwrap_err();
    flipper.join().unwrap();

    assert!(matches!(err, ProcError::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn process_group_guard_drop_terminates_running_child() {
    let Some(sleep) = find_bin("sleep") else {
        return;
    };
    let mut cmd = Command::new(sleep);
    cmd.arg("30").stdout(Stdio::null()).stderr(Stdio::null());
    let guard = ProcessGroupGuard::spawn(&mut cmd).unwrap();
    let pgid = guard.id().unwrap();
    let pid = rustix::process::Pid::from_raw(pgid as i32).unwrap();
    assert!(rustix::process::test_kill_process_group(pid).is_ok());

    drop(guard);

    let deadline = Instant::now() + Duration::from_secs(1);
    while rustix::process::test_kill_process_group(pid).is_ok() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(rustix::process::test_kill_process_group(pid).is_err());
}

#[test]
fn kill_process_group_gracefully_terminates_live_group() {
    let Some(sleep) = find_bin("sleep") else {
        return;
    };
    let mut cmd = Command::new(sleep);
    cmd.arg("30").stdout(Stdio::null()).stderr(Stdio::null());
    let guard = ProcessGroupGuard::spawn(&mut cmd).unwrap();
    let pgid = guard.id().unwrap();

    kill_process_group_gracefully(pgid, Duration::from_millis(200));
    let status = guard.wait().unwrap();
    assert!(!status.success());
}

#[test]
fn validate_store_executable_in_enforces_containment_and_mode() {
    let root = tempdir().unwrap();
    let store = root.path().join("store");
    let pkg = store.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tool");
    let bin = pkg.join("bin");
    fs::create_dir_all(&bin).unwrap();

    let exe = bin.join("tool");
    fs::write(&exe, b"#!/bin/sh\n").unwrap();
    assert!(validate_store_executable_in(&exe, &store).is_err());

    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    let validated = validate_store_executable_in(&exe, &store).unwrap();
    assert_eq!(validated, fs::canonicalize(&exe).unwrap());

    // Symlink escape out of the package root is rejected.
    let outside = root.path().join("outside");
    fs::write(&outside, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
    let escape = bin.join("escape");
    symlink(&outside, &escape).unwrap();
    assert!(validate_store_executable_in(&escape, &store).is_err());

    // Non-normalized path with `..` is rejected.
    let non_normalized = bin.join("..").join("bin").join("tool");
    assert!(validate_store_executable_in(&non_normalized, &store).is_err());
}

#[test]
fn validate_executable_rejects_world_writable_and_hardlink_aliases() {
    let dir = tempdir().unwrap();
    let exe = dir.path().join("helper");
    fs::write(&exe, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(validate_executable(&exe, false).is_ok());
    assert!(validate_executable(&exe, true).is_err());
    assert!(validate_executable(Path::new("relative/helper"), false).is_err());

    fs::set_permissions(&exe, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(validate_executable(&exe, false).is_err());

    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    let alias = dir.path().join("alias");
    fs::hard_link(&exe, &alias).unwrap();
    assert!(validate_executable_with_policy(&exe, &ExecutablePolicy::external_signer()).is_err());
}

#[test]
fn git_builders_set_expected_isolation_environment() {
    let dir = tempdir().unwrap();

    let hermetic = hermetic_git(dir.path());
    let hermetic_envs: Vec<_> = hermetic.get_envs().collect();
    assert!(
        hermetic_envs
            .iter()
            .any(|(k, v)| *k == "GIT_CONFIG_NOSYSTEM" && *v == Some(std::ffi::OsStr::new("1")))
    );
    assert!(
        hermetic_envs
            .iter()
            .any(|(k, v)| *k == "GIT_CONFIG_GLOBAL" && *v == Some(std::ffi::OsStr::new("/dev/null")))
    );
    assert!(
        hermetic_envs
            .iter()
            .any(|(k, v)| *k == "GIT_TERMINAL_PROMPT" && *v == Some(std::ffi::OsStr::new("0")))
    );

    let noninteractive = noninteractive_git(dir.path());
    let noninteractive_envs: Vec<_> = noninteractive.get_envs().collect();
    assert!(
        noninteractive_envs
            .iter()
            .any(|(k, v)| *k == "GIT_CONFIG_NOSYSTEM" && *v == Some(std::ffi::OsStr::new("1")))
    );
    assert!(
        !noninteractive_envs
            .iter()
            .any(|(k, _)| *k == "GIT_CONFIG_GLOBAL")
    );
}

#[test]
fn format_exit_error_handles_empty_short_and_truncated_stderr() {
    use std::os::unix::process::ExitStatusExt as _;
    let status = ExitStatus::from_raw(1 << 8);

    assert_eq!(
        format_exit_error("tool", status, b"   \n", 32),
        format!("tool failed with {status}")
    );
    assert_eq!(
        format_exit_error("tool", status, b"bad input\n", 32),
        format!("tool failed with {status}: bad input")
    );
    assert_eq!(
        format_exit_error("tool", status, b"abcdefghij", 5),
        format!("tool failed with {status}: abcde...")
    );
}

#[cfg(feature = "tokio")]
mod async_tests {
    use std::io::Cursor;

    use tokio::process::Command as TokioCommand;

    use super::*;
    use crate::async_run::{
        read_async_bounded, read_async_bounded_draining, run_bounded_async,
    };

    #[tokio::test]
    async fn read_async_bounded_and_draining_enforce_caps() {
        let exact = read_async_bounded(Cursor::new(b"hello".as_slice()), 5)
            .await
            .unwrap();
        assert_eq!(exact, b"hello");

        let err = read_async_bounded(Cursor::new(b"hello!".as_slice()), 5)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ProcError::OutputLimitExceeded { limit: 5, .. }
        ));

        let payload = vec![b'z'; 40_000];
        let (retained, truncated) = read_async_bounded_draining(Cursor::new(payload), 12)
            .await
            .unwrap();
        assert_eq!(retained, vec![b'z'; 12]);
        assert!(truncated);
    }

    #[tokio::test]
    async fn run_bounded_async_avoids_grandchild_hang_and_kills_on_timeout() {
        let (Some(shell), Some(sleep)) = (find_bin("sh"), find_bin("sleep")) else {
            return;
        };

        let mut cmd = TokioCommand::new(&shell);
        cmd.args(["-c", &format!("printf ok; ({} 30) &", sleep.display())]);
        let started = Instant::now();
        let output = run_bounded_async(cmd, &CommandLimits::new().timeout(Duration::from_secs(10)))
            .await
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ok");
        assert!(started.elapsed() < Duration::from_secs(3));

        let mut slow_cmd = TokioCommand::new(&shell);
        slow_cmd.args(["-c", &format!("({} 30) & wait", sleep.display())]);
        let started = Instant::now();
        let err = run_bounded_async(
            slow_cmd,
            &CommandLimits::new().timeout(Duration::from_millis(120)),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProcError::Timeout { .. }));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn run_bounded_async_handles_large_concurrent_stdin_stdout_stderr() {
        let Some(shell) = find_bin("sh") else {
            return;
        };
        let mut cmd = TokioCommand::new(shell);
        cmd.args([
            "-c",
            "head -c 150000 /dev/zero | tr '\\0' 'e' >&2; cat",
        ]);
        let payload = vec![b'm'; 150_000];
        let limits = CommandLimits::new()
            .timeout(Duration::from_secs(10))
            .max_stdout_bytes(200_000)
            .max_stderr_bytes(4096)
            .stdin(&payload);

        let output = run_bounded_async(cmd, &limits).await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, payload);
        assert_eq!(output.stderr.len(), 4096);
        assert!(output.stderr_truncated);
    }

    #[tokio::test]
    async fn run_bounded_async_rejects_oversized_stream_fast() {
        let Some(shell) = find_bin("sh") else {
            return;
        };
        let mut cmd = TokioCommand::new(shell);
        cmd.args([
            "-c",
            "trap '' PIPE; head -c 200000 /dev/zero | tr '\\0' 'x'; sleep 30",
        ]);
        let started = Instant::now();
        let limits = CommandLimits::new()
            .timeout(Duration::from_secs(15))
            .max_stdout_bytes(1024)
            .reject_on_overflow();

        let err = run_bounded_async(cmd, &limits).await.unwrap_err();
        assert!(matches!(
            err,
            ProcError::OutputLimitExceeded {
                stream: "stdout",
                limit: 1024
            }
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
