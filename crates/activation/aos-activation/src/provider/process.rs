//! Immutable store-executable validation and bounded subprocess execution.
//!
//! Every child runs with a cleared environment (`env_clear()`), in its own
//! process group (`process_group(0)`), and with concurrent bounded stdout and
//! stderr readers so pipes can never deadlock or grow without bound. When the
//! timeout expires — or when the leader exits while orphaned grandchildren
//! still hold pipes open — the entire process group receives `SIGKILL`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use anyhow::{Context as _, Result};

const DEFAULT_STORE_ROOT: &str = "/nix/store";

/// Distinguishes a subprocess deadline expiration from ordinary exit failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommandDeadlineExpired;

impl std::fmt::Display for CommandDeadlineExpired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("native command deadline expired")
    }
}

impl std::error::Error for CommandDeadlineExpired {}

/// Validates that `path` is a normalized, executable regular file contained
/// within a single package root beneath `store_root`.
///
/// # Errors
///
/// Returns an error when `path` is relative, non-normalized, outside
/// `store_root`, escapes its store package via symlinks, or is not an
/// executable regular file.
pub fn validate_store_executable_path(path: &Path, store_root: &Path) -> Result<PathBuf> {
    aos_proc::validate_store_executable_in(path, store_root)
        .context("validating native store executable")
}

/// Runs an immutable `/nix/store` executable with cleared environment,
/// process-group timeout enforcement, and bounded concurrent output capture.
///
/// # Errors
///
/// Returns an error when `path` fails store containment checks, the command
/// cannot be spawned, stdout/stderr exceeds `max_output_bytes`, or `timeout_ms`
/// expires (with [`CommandDeadlineExpired`] as the error source).
pub fn run_store_executable(
    path: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    timeout_ms: u64,
    max_output_bytes: u64,
) -> Result<Output> {
    run_store_executable_in(
        Path::new(DEFAULT_STORE_ROOT),
        path,
        args,
        stdin,
        timeout_ms,
        max_output_bytes,
        max_output_bytes,
    )
}

/// Runs an executable contained beneath `store_root` with independent stdout
/// and stderr byte limits.
///
/// # Errors
///
/// Returns an error when `path` fails containment beneath `store_root`, the
/// command fails to spawn, either pipe exceeds its byte limit, or `timeout_ms`
/// expires (with [`CommandDeadlineExpired`] as the error source).
pub fn run_store_executable_in(
    store_root: &Path,
    path: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    timeout_ms: u64,
    max_stdout_bytes: u64,
    max_stderr_bytes: u64,
) -> Result<Output> {
    let canonical = validate_store_executable_path(path, store_root)?;
    let mut command = Command::new(canonical);
    command.args(args);
    run_command_bounded(command, stdin, timeout_ms, max_stdout_bytes, max_stderr_bytes)
}

/// Executes a pre-configured `Command` with cleared environment, process-group
/// timeout termination, optional piped stdin, and concurrent bounded capture.
///
/// # Errors
///
/// Returns an error when `timeout_ms == 0`, spawning fails, output exceeds its
/// bound, or the deadline expires (returning [`CommandDeadlineExpired`]).
pub fn run_command_bounded(
    mut command: Command,
    stdin_bytes: Option<&[u8]>,
    timeout_ms: u64,
    max_stdout_bytes: u64,
    max_stderr_bytes: u64,
) -> Result<Output> {
    if timeout_ms == 0 {
        return Err(CommandDeadlineExpired.into());
    }

    let max_stdout =
        usize::try_from(max_stdout_bytes).context("command output byte bound overflow")?;
    let max_stderr =
        usize::try_from(max_stderr_bytes).context("command output byte bound overflow")?;

    command.env_clear();

    let limits = aos_proc::CommandLimits::new()
        .timeout(Duration::from_millis(timeout_ms))
        .max_stdout_bytes(max_stdout)
        .max_stderr_bytes(max_stderr)
        .reject_on_overflow()
        .optional_stdin(stdin_bytes);

    match aos_proc::run_bounded(command, &limits) {
        Ok(output) => Ok(output.into_std_output()),
        Err(aos_proc::ProcError::Timeout { .. }) => Err(CommandDeadlineExpired.into()),
        Err(aos_proc::ProcError::OutputLimitExceeded { .. }) => {
            anyhow::bail!("native command output exceeds the bound");
        }
        Err(error) => Err(error).context("running exact native command"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::time::Instant;

    use tempfile::tempdir;

    use super::*;

    fn find_bin(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(name))
                .find(|candidate| candidate.is_file())
        })
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn timeout_kills_process_group_and_clears_environment() {
        let (Some(shell), Some(sleep)) = (find_bin("sh"), find_bin("sleep")) else {
            return;
        };

        let mut env_cmd = Command::new(&shell);
        env_cmd.args(["-c", "printf '%s' \"${HOME-}\""]);
        let output = run_command_bounded(env_cmd, None, 5_000, 1024, 1024).unwrap();
        assert!(output.status.success());
        assert!(output.stdout.is_empty());

        let mut timeout_cmd = Command::new(&shell);
        timeout_cmd.args(["-c", &format!("({} 30) & wait", sleep.display())]);
        let started = Instant::now();
        let error = run_command_bounded(timeout_cmd, None, 100, 1024, 1024).unwrap_err();
        assert!(error.downcast_ref::<CommandDeadlineExpired>().is_some());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn leader_exit_does_not_hang_on_orphaned_grandchild() {
        let (Some(shell), Some(sleep)) = (find_bin("sh"), find_bin("sleep")) else {
            return;
        };

        let mut cmd = Command::new(&shell);
        cmd.args(["-c", &format!("printf ok; ({} 30) &", sleep.display())]);
        let started = Instant::now();
        let output = run_command_bounded(cmd, None, 10_000, 1024, 1024).unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ok");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn store_executable_validation_rejects_escapes_and_non_executables() {
        let root = tempdir().unwrap();
        let store = root.path().join("store");
        let pkg = store.join("pkg-a");
        let bin = pkg.join("bin");
        fs::create_dir_all(&bin).unwrap();

        let exe = bin.join("tool");
        fs::write(&exe, b"#!/bin/sh\n").unwrap();
        assert!(validate_store_executable_path(&exe, &store).is_err());

        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_store_executable_path(&exe, &store).is_ok());

        let outside = root.path().join("outside");
        fs::write(&outside, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let escape = bin.join("escape");
        symlink(&outside, &escape).unwrap();
        assert!(validate_store_executable_path(&escape, &store).is_err());
    }
}
