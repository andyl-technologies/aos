//! Bounded asynchronous subprocess execution and process-group guards for
//! Tokio runtimes.
//!
//! [`AsyncProcessGroupGuard`] places a [`tokio::process::Command`] into its
//! own Unix process group with `kill_on_drop(true)` and sends `SIGKILL` to the
//! entire process group on drop or completion so timeouts and cancellations
//! never leak grandchild processes.
//!
//! [`run_bounded_async`] concurrently feeds optional stdin, drains stdout and
//! stderr under strict byte caps, terminates orphaned grandchildren when the
//! leader exits, and enforces optional wall-clock deadlines.

use std::io::{self, ErrorKind};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::Notify;

use crate::error::ProcError;
use crate::group::{pgid_from_u32, terminate_pgid_immediately};
use crate::run::{CapturePolicy, CommandLimits, CommandOutput};

const STREAM_BUFFER_BYTES: usize = 16 * 1024;
const ASYNC_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Async RAII guard owning a [`tokio::process::Child`] in its own Unix process
/// group.
///
/// Dropping this guard before [`Self::wait`] or [`Self::terminate`] completes
/// sends `SIGKILL` to the entire process group immediately.
pub struct AsyncProcessGroupGuard {
    child: Option<Child>,
    pgid: Option<u32>,
}

impl AsyncProcessGroupGuard {
    /// Configures `process_group(0)` and `kill_on_drop(true)`, spawns
    /// `command`, and returns an active [`AsyncProcessGroupGuard`].
    ///
    /// # Errors
    ///
    /// Returns [`ProcError::Spawn`] if spawning the command fails.
    pub fn spawn(command: &mut Command) -> Result<Self, ProcError> {
        command.process_group(0);
        command.kill_on_drop(true);
        let program = command
            .as_std()
            .get_program()
            .to_string_lossy()
            .into_owned();
        let child = command
            .spawn()
            .map_err(|source| ProcError::Spawn { program, source })?;
        Ok(Self::from_child(child))
    }

    /// Wraps an already-spawned [`tokio::process::Child`] configured with
    /// `process_group(0)`.
    #[must_use]
    pub fn from_child(child: Child) -> Self {
        let pgid = child.id();
        Self {
            child: Some(child),
            pgid,
        }
    }

    /// Returns the child's PID/PGID, if still active.
    #[must_use]
    pub const fn id(&self) -> Option<u32> {
        self.pgid
    }

    /// Returns a mutable reference to the wrapped [`Child`], if still active.
    pub fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    /// Takes the child's piped stdin handle, if present.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|child| child.stdin.take())
    }

    /// Takes the child's piped stdout handle, if present.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|child| child.stdout.take())
    }

    /// Takes the child's piped stderr handle, if present.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|child| child.stderr.take())
    }

    /// Waits for the direct child to exit, kills any surviving grandchildren in
    /// its process group, and disarms the drop guard.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if waiting fails or the child was already
    /// consumed.
    pub async fn wait(mut self) -> io::Result<ExitStatus> {
        let Some(mut child) = self.child.take() else {
            return Err(io::Error::other("guarded async child was already reaped"));
        };
        let pgid = self.pgid.take();
        let status = child.wait().await?;
        if let Some(pgid) = pgid {
            terminate_pgid_immediately(pgid);
        }
        Ok(status)
    }

    /// Terminates the entire process group (`SIGTERM`, async wait up to
    /// `grace`, then `SIGKILL`), reaps the direct child, and disarms the drop
    /// guard.
    ///
    /// # Errors
    ///
    /// Returns any [`io::Error`] reported while waiting on or reaping the child.
    pub async fn terminate(mut self, grace: Duration) -> io::Result<Option<ExitStatus>> {
        let Some(mut child) = self.child.take() else {
            return Ok(None);
        };
        let pgid = self.pgid.take();

        if !grace.is_zero()
            && let Some(pid) = pgid.and_then(pgid_from_u32)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            let deadline = tokio::time::Instant::now() + grace;
            loop {
                if let Some(status) = child.try_wait()? {
                    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                    return Ok(Some(status));
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(ASYNC_POLL_INTERVAL).await;
            }
        }

        if let Some(pgid) = pgid {
            terminate_pgid_immediately(pgid);
        }
        let _ = child.kill().await;
        child.wait().await.map(Some)
    }
}

impl Drop for AsyncProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            terminate_pgid_immediately(pgid);
        }
    }
}

/// Reads at most `max_bytes` from an async `reader`, failing with
/// [`ProcError::OutputLimitExceeded`] if any additional byte is present.
///
/// # Errors
///
/// Returns [`ProcError::OutputLimitExceeded`] when `reader` yields more than
/// `max_bytes`, or [`ProcError::Io`] on underlying read errors.
pub async fn read_async_bounded<R>(reader: R, max_bytes: usize) -> Result<Vec<u8>, ProcError>
where
    R: AsyncRead + Unpin,
{
    read_async_bounded_named(reader, max_bytes, "stream").await
}

/// Reads at most `max_bytes` from an async `reader`, attributing limit errors
/// to `stream`.
async fn read_async_bounded_named<R>(
    reader: R,
    max_bytes: usize,
    stream: &'static str,
) -> Result<Vec<u8>, ProcError>
where
    R: AsyncRead + Unpin,
{
    let probe_limit = (max_bytes as u64).saturating_add(1);
    let mut output = Vec::new();
    reader.take(probe_limit).read_to_end(&mut output).await?;
    if output.len() > max_bytes {
        return Err(ProcError::OutputLimitExceeded {
            stream,
            limit: max_bytes,
        });
    }
    Ok(output)
}

/// Reads an async `reader` completely to EOF while retaining at most
/// `max_bytes` in memory.
///
/// Returns `(retained, truncated)`. Draining to EOF prevents pipe writers from
/// deadlocking while bounding heap usage.
///
/// # Errors
///
/// Returns any underlying [`io::Error`] reported by `reader`.
pub async fn read_async_bounded_draining<R>(
    mut reader: R,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, bool)>
where
    R: AsyncRead + Unpin,
{
    let mut retained = Vec::new();
    let mut buffer = [0_u8; STREAM_BUFFER_BYTES];
    let mut truncated = false;

    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(retained.len());
        let accepted = remaining.min(count);
        retained.extend_from_slice(&buffer[..accepted]);
        truncated |= accepted < count;
    }

    Ok((retained, truncated))
}

/// Runs a Tokio [`Command`] in an isolated Unix process group with concurrent
/// bounded stdin/stdout/stderr handling, post-exit grandchild cleanup, and
/// optional timeout enforcement.
///
/// # Errors
///
/// Returns [`ProcError::Timeout`] if `limits.timeout` is zero or expires,
/// [`ProcError::OutputLimitExceeded`] if a stream exceeds its cap under
/// [`CapturePolicy::Reject`], [`ProcError::Spawn`] if spawning fails, or
/// [`ProcError::Io`] on pipe or wait failures.
pub async fn run_bounded_async(
    command: Command,
    limits: &CommandLimits<'_>,
) -> Result<CommandOutput, ProcError> {
    let stdin = if limits.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    run_bounded_async_inner(command, stdin, limits.stdin, limits).await
}

/// Runs a Tokio [`Command`] in an isolated Unix process group with a caller-provided
/// [`Stdio`] handle on stdin and live bounded stdout/stderr capture.
///
/// Unlike [`run_bounded_async`], this binds `stdin` directly (for example a
/// large regular file opened without buffering it in memory) and ignores
/// [`CommandLimits::stdin`].
///
/// # Errors
///
/// Returns the same errors as [`run_bounded_async`].
pub async fn run_bounded_async_with_stdin(
    command: Command,
    stdin: Stdio,
    limits: &CommandLimits<'_>,
) -> Result<CommandOutput, ProcError> {
    run_bounded_async_inner(command, stdin, None, limits).await
}

async fn run_bounded_async_inner(
    mut command: Command,
    stdin: Stdio,
    stdin_bytes: Option<&[u8]>,
    limits: &CommandLimits<'_>,
) -> Result<CommandOutput, ProcError> {
    if let Some(timeout) = limits.timeout
        && timeout.is_zero()
    {
        return Err(ProcError::Timeout { timeout });
    }

    command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(if limits.inherit_stderr {
            Stdio::inherit()
        } else {
            Stdio::piped()
        });

    let mut guard = AsyncProcessGroupGuard::spawn(&mut command)?;
    let pgid = guard.id();

    let stdin_pipe = if stdin_bytes.is_some() {
        Some(
            guard
                .take_stdin()
                .ok_or(ProcError::MissingPipe { stream: "stdin" })?,
        )
    } else {
        None
    };
    let stdout_pipe = guard
        .take_stdout()
        .ok_or(ProcError::MissingPipe { stream: "stdout" })?;
    let stderr_pipe = if limits.inherit_stderr {
        None
    } else {
        Some(
            guard
                .take_stderr()
                .ok_or(ProcError::MissingPipe { stream: "stderr" })?,
        )
    };

    let overflow_notify = Arc::new(Notify::new());
    let run_future = async {
        let write_stdin = async {
            let (Some(mut pipe), Some(bytes)) = (stdin_pipe, stdin_bytes) else {
                return Ok::<(), ProcError>(());
            };
            match pipe.write_all(bytes).await {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::BrokenPipe => return Ok(()),
                Err(error) => return Err(ProcError::Io(error)),
            }
            match pipe.shutdown().await {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::BrokenPipe => {}
                Err(error) => return Err(ProcError::Io(error)),
            }
            // Drop pipe explicitly so the child observes EOF immediately.
            drop(pipe);
            Ok(())
        };

        let read_stdout = async {
            let result = read_async_with_policy(
                stdout_pipe,
                "stdout",
                limits.max_stdout_bytes,
                limits.stdout_policy,
            )
            .await;
            if matches!(result, Err(ProcError::OutputLimitExceeded { .. })) {
                overflow_notify.notify_waiters();
            }
            result
        };

        let read_stderr = async {
            let Some(pipe) = stderr_pipe else {
                return Ok::<(Vec<u8>, bool), ProcError>((Vec::new(), false));
            };
            let result = read_async_with_policy(
                pipe,
                "stderr",
                limits.max_stderr_bytes,
                limits.stderr_policy,
            )
            .await;
            if matches!(result, Err(ProcError::OutputLimitExceeded { .. })) {
                overflow_notify.notify_waiters();
            }
            result
        };

        let wait_child = async {
            let Some(child) = guard.child_mut() else {
                return Err(ProcError::Io(io::Error::other(
                    "guarded async child was already reaped",
                )));
            };
            tokio::select! {
                status = child.wait() => {
                    // Leader exited; immediately terminate any surviving
                    // grandchildren holding stdout/stderr pipes open so
                    // concurrent readers hit EOF without hanging.
                    if let Some(pgid) = pgid {
                        terminate_pgid_immediately(pgid);
                    }
                    status.map_err(ProcError::Io)
                }
                () = overflow_notify.notified() => {
                    if let Some(pgid) = pgid {
                        terminate_pgid_immediately(pgid);
                    }
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    Err(ProcError::OutputLimitExceeded {
                        stream: "stream",
                        limit: limits.max_stdout_bytes.min(limits.max_stderr_bytes),
                    })
                }
            }
        };

        let (stdin_res, stdout_res, stderr_res, status_res) =
            tokio::join!(write_stdin, read_stdout, read_stderr, wait_child);

        // Prioritize explicit stream overflow errors over secondary wait errors
        // caused by our overflow-triggered kill.
        let (stdout, stdout_truncated) = stdout_res?;
        let (stderr, stderr_truncated) = stderr_res?;
        let status = status_res?;
        if status.success() {
            stdin_res?;
        }

        // Disarm drop guard now that the child is reaped and group terminated.
        guard.child.take();
        guard.pgid.take();

        Ok(CommandOutput {
            status,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        })
    };

    match limits.timeout {
        Some(timeout) => match tokio::time::timeout(timeout, run_future).await {
            Ok(result) => result,
            Err(_) => {
                let _ = guard.terminate(limits.kill_grace).await;
                Err(ProcError::Timeout { timeout })
            }
        },
        None => run_future.await,
    }
}

async fn read_async_with_policy<R>(
    reader: R,
    stream: &'static str,
    max_bytes: usize,
    policy: CapturePolicy,
) -> Result<(Vec<u8>, bool), ProcError>
where
    R: AsyncRead + Unpin,
{
    match policy {
        CapturePolicy::Truncate => read_async_bounded_draining(reader, max_bytes)
            .await
            .map_err(ProcError::Io),
        CapturePolicy::Reject => read_async_bounded_named(reader, max_bytes, stream)
            .await
            .map(|bytes| (bytes, false)),
    }
}
