//! Immutable store-executable validation and bounded subprocess execution.
//!
//! Every child runs with a cleared environment (`env_clear()`), in its own
//! process group (`process_group(0)`), and with concurrent bounded stdout and
//! stderr readers so pipes can never deadlock or grow without bound. When the
//! timeout expires, the entire process group receives `SIGKILL` so grandchildren
//! cannot keep captured pipes open.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use rustix::process::{Pid, Signal, kill_process_group};

const DEFAULT_STORE_ROOT: &str = "/nix/store";
const POLL_INTERVAL: Duration = Duration::from_millis(10);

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
    ensure!(
        path.is_absolute() && path.starts_with(store_root),
        "native executable is outside immutable store"
    );
    ensure!(
        path.components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "native executable path is not normalized"
    );

    let relative = path
        .strip_prefix(store_root)
        .context("executable is outside immutable store")?;
    let mut components = relative.components();
    let package = components
        .next()
        .context("native executable has no store package root")?;
    ensure!(
        matches!(package, Component::Normal(_)),
        "invalid store package root"
    );
    ensure!(
        components.next().is_some(),
        "native executable must point inside its store package"
    );

    let package_root = store_root.join(package.as_os_str());
    let canonical_store = fs::canonicalize(store_root).context("resolving immutable store root")?;
    let canonical_package =
        fs::canonicalize(&package_root).context("resolving store package root")?;
    ensure!(
        canonical_package.starts_with(&canonical_store),
        "native executable package escapes immutable store"
    );
    let canonical = fs::canonicalize(path).context("resolving native executable")?;
    ensure!(
        canonical.starts_with(&canonical_package),
        "native executable escapes its store artifact"
    );

    let metadata = fs::metadata(&canonical).context("inspecting native executable")?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
        "native executable is not an executable regular file"
    );
    Ok(canonical)
}

/// Runs an immutable `/nix/store` executable with cleared environment,
/// process-group timeout enforcement, and bounded concurrent output capture.
///
/// # Errors
///
/// Returns an error when `path` fails store containment checks, the command
/// cannot be spawned, stdout/stderr exceeds `max_output_bytes`, or `timeout_ms`
/// expires (with [`CommandDeadlineExpired`] as the error source).
#[allow(clippy::disallowed_methods)]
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
#[allow(clippy::disallowed_methods)]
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
#[allow(clippy::disallowed_methods)]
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

    command
        .env_clear()
        .process_group(0)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn().context("starting exact native command")?;

    let stdin_writer = if let Some(bytes) = stdin_bytes {
        let owned = bytes.to_vec();
        let mut stdin = child
            .stdin
            .take()
            .context("native command stdin is unavailable")?;
        Some(thread::spawn(move || -> std::io::Result<()> {
            match stdin.write_all(&owned) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
                Err(error) => Err(error),
            }
        }))
    } else {
        None
    };

    let stdout = child
        .stdout
        .take()
        .context("native command stdout is unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("native command stderr is unavailable")?;
    let stdout_reader = thread::spawn(move || read_bounded(stdout, max_stdout_bytes));
    let stderr_reader = thread::spawn(move || read_bounded(stderr, max_stderr_bytes));

    let deadline = Instant::now()
        .checked_add(Duration::from_millis(timeout_ms))
        .context("native command deadline overflow")?;

    let status = loop {
        if let Some(status) = child.try_wait().context("waiting for native command")? {
            break status;
        }
        if Instant::now() >= deadline {
            if let Some(pgid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
                let _ = kill_process_group(pgid, Signal::KILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            if let Some(writer) = stdin_writer {
                let _ = writer.join();
            }
            let _ = join_reader(stdout_reader, "stdout");
            let _ = join_reader(stderr_reader, "stderr");
            return Err(CommandDeadlineExpired.into());
        }
        thread::sleep(POLL_INTERVAL);
    };

    if let Some(writer) = stdin_writer {
        let write_result = writer
            .join()
            .map_err(|_| anyhow::anyhow!("native command stdin writer panicked"))?;
        if status.success() {
            write_result.context("writing native command stdin")?;
        }
    }

    let stdout = join_reader(stdout_reader, "stdout")?;
    let stderr = join_reader(stderr_reader, "stderr")?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_bounded(reader: impl Read, max_bytes: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = max_bytes
        .checked_add(1)
        .context("command output byte bound overflow")?;
    reader.take(limit).read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= max_bytes,
        "native command output exceeds the bound"
    );
    Ok(bytes)
}

fn join_reader(reader: thread::JoinHandle<Result<Vec<u8>>>, stream: &str) -> Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| anyhow::anyhow!("native command {stream} reader panicked"))?
        .with_context(|| format!("reading native command {stream}"))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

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
