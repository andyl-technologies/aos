//! Exact executable validation and bounded process execution.

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use rustix::process::{Pid, Signal, kill_process_group};

const MAX_OUTPUT_BYTES: u64 = 256 * 1024;

/// Distinguishes an expired command from an ordinary native-tool failure.
#[derive(Debug)]
pub(crate) struct CommandDeadlineExpired;

impl std::fmt::Display for CommandDeadlineExpired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("native command deadline expired")
    }
}

impl std::error::Error for CommandDeadlineExpired {}

/// Runs an immutable executable with cleared environment and bounded I/O.
///
/// # Errors
/// Returns an error for a non-store path, unavailable executable, failed process
/// transport, output overflow, or expired deadline.
#[allow(clippy::disallowed_methods)]
pub fn run_native(path: &Path, arguments: &[&str], remaining_millis: u64) -> Result<Output> {
    ensure!(
        path.is_absolute() && path.starts_with("/nix/store"),
        "native executable is outside immutable store"
    );
    ensure!(
        path.components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "native executable path is not normalized"
    );
    let store_root = path.components().take(4).collect::<PathBuf>();
    let canonical = fs::canonicalize(path).context("resolving native executable")?;
    ensure!(
        canonical.starts_with(&store_root),
        "native executable escapes its store artifact"
    );
    ensure!(remaining_millis > 0, "native command deadline expired");
    let mut command = Command::new(path);
    command.args(arguments).env_clear();
    run_command_bounded(command, path, remaining_millis)
}

#[allow(clippy::disallowed_methods)]
fn run_command_bounded(
    mut command: Command,
    display: &Path,
    remaining_millis: u64,
) -> Result<Output> {
    ensure!(remaining_millis > 0, "native command deadline expired");
    // Native tools have their own captured pipes. Report their lifecycle on the
    // provider's diagnostic pipe so a host can locate an incomplete operation.
    let _ = writeln!(
        std::io::stderr(),
        "storage: starting {} ({remaining_millis} ms)",
        display.display()
    );
    let mut child = command
        // Place the child in its own process group so timeout termination can
        // kill any grandchildren holding stdout/stderr open.
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting exact native command")?;
    let stdout = child
        .stdout
        .take()
        .context("native command stdout is unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("native command stderr is unavailable")?;
    let stdout_reader = thread::spawn(move || read_bounded(stdout));
    let stderr_reader = thread::spawn(move || read_bounded(stderr));
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(remaining_millis))
        .context("native command deadline overflow")?;
    let status = loop {
        if let Some(status) = child.try_wait().context("waiting for native command")? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = writeln!(
                std::io::stderr(),
                "storage: deadline expired for {}",
                display.display()
            );
            if let Some(pgid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
                let _ = kill_process_group(pgid, Signal::KILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = join_reader(stdout_reader, "stdout");
            let _ = join_reader(stderr_reader, "stderr");
            return Err(CommandDeadlineExpired.into());
        }
        thread::sleep(Duration::from_millis(10));
    };
    let _ = writeln!(
        std::io::stderr(),
        "storage: exited {} ({status}); collecting output",
        display.display()
    );
    let stdout = join_reader(stdout_reader, "stdout")?;
    let stderr = join_reader(stderr_reader, "stderr")?;
    let _ = writeln!(
        std::io::stderr(),
        "storage: completed {} ({status})",
        display.display()
    );
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_bounded(reader: impl std::io::Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_OUTPUT_BYTES as usize,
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
    use super::*;

    fn test_shell() -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("sh"))
                .find(|candidate| candidate.is_file())
        })
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn timeout_kills_process_group_including_grandchildren_holding_pipes() {
        let Some(shell) = test_shell() else {
            return;
        };
        let mut command = Command::new(&shell);
        command.args(["-c", "(sleep 30) & wait"]);

        let started = Instant::now();
        let error = run_command_bounded(command, &shell, 100).unwrap_err();
        assert!(error.downcast_ref::<CommandDeadlineExpired>().is_some());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "grandchild held pipe open after timeout ({:?})",
            started.elapsed()
        );
    }
}
