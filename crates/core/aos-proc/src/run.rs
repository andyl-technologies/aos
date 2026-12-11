//! Bounded synchronous subprocess execution with process-group isolation.
//!
//! [`run_bounded`] executes a [`Command`] in its own Unix process group, feeds
//! optional stdin on a worker thread, concurrently drains stdout and stderr
//! with configurable byte caps, enforces wall-clock deadlines and cooperative
//! cancellation, and kills any surviving grandchildren in the process group
//! before joining pipe reader threads so orphaned descendants can never hang
//! capture.

use std::io::{self, ErrorKind, Read, Write};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use aos_core::io::{BoundedReadError, read_bounded as read_bounded_strict, read_bounded_draining};

use crate::error::ProcError;
use crate::group::ProcessGroupGuard;

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Default stdout capture cap (16 MiB) used by [`CommandLimits::default`].
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// Default stderr capture cap (256 KiB) used by [`CommandLimits::default`].
pub const DEFAULT_MAX_STDERR_BYTES: usize = 256 * 1024;

/// Policy applied when a captured subprocess stream exceeds its byte limit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CapturePolicy {
    /// Continue draining the stream to EOF while retaining only the first
    /// `max_*_bytes`, reporting truncation via [`CommandOutput`].
    #[default]
    Truncate,
    /// Fail the invocation with [`ProcError::OutputLimitExceeded`] as soon as
    /// the stream yields more than `max_*_bytes`.
    Reject,
}

/// Execution limits and I/O policy for [`run_bounded`] and
/// [`crate::async_run::run_bounded_async`].
#[derive(Clone, Copy, Debug)]
pub struct CommandLimits<'a> {
    /// Optional wall-clock deadline before terminating the process group.
    pub timeout: Option<Duration>,
    /// Grace period between `SIGTERM` and `SIGKILL` on timeout or cancellation.
    pub kill_grace: Duration,
    /// Maximum stdout bytes retained or permitted.
    pub max_stdout_bytes: usize,
    /// Maximum stderr bytes retained or permitted.
    pub max_stderr_bytes: usize,
    /// Behavior when stdout exceeds [`Self::max_stdout_bytes`].
    pub stdout_policy: CapturePolicy,
    /// Behavior when stderr exceeds [`Self::max_stderr_bytes`].
    pub stderr_policy: CapturePolicy,
    /// Optional bytes written to the child's stdin pipe before closing EOF.
    /// When `None`, stdin is bound to [`Stdio::null`].
    pub stdin: Option<&'a [u8]>,
    /// Optional cooperative cancellation flag polled during synchronous runs.
    pub cancel: Option<&'a AtomicBool>,
    /// When `true`, stderr inherits the parent's stderr instead of being piped.
    pub inherit_stderr: bool,
}

impl Default for CommandLimits<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CommandLimits<'a> {
    /// Creates default limits: no timeout, immediate `SIGKILL`, 16 MiB stdout
    /// cap, 256 KiB stderr cap, [`CapturePolicy::Truncate`], null stdin, and
    /// captured stderr.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            timeout: None,
            kill_grace: Duration::ZERO,
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
            stdout_policy: CapturePolicy::Truncate,
            stderr_policy: CapturePolicy::Truncate,
            stdin: None,
            cancel: None,
            inherit_stderr: false,
        }
    }

    /// Sets a wall-clock timeout.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets an optional wall-clock timeout.
    #[must_use]
    pub const fn optional_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the `SIGTERM`-to-`SIGKILL` grace period used on timeout or
    /// cancellation.
    #[must_use]
    pub const fn kill_grace(mut self, grace: Duration) -> Self {
        self.kill_grace = grace;
        self
    }

    /// Sets the maximum stdout byte cap.
    #[must_use]
    pub const fn max_stdout_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stdout_bytes = max_bytes;
        self
    }

    /// Sets the maximum stderr byte cap.
    #[must_use]
    pub const fn max_stderr_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stderr_bytes = max_bytes;
        self
    }

    /// Sets the capture policy for stdout.
    #[must_use]
    pub const fn stdout_policy(mut self, policy: CapturePolicy) -> Self {
        self.stdout_policy = policy;
        self
    }

    /// Sets the capture policy for stderr.
    #[must_use]
    pub const fn stderr_policy(mut self, policy: CapturePolicy) -> Self {
        self.stderr_policy = policy;
        self
    }

    /// Configures both stdout and stderr to fail closed with
    /// [`ProcError::OutputLimitExceeded`] when their caps are exceeded.
    #[must_use]
    pub const fn reject_on_overflow(mut self) -> Self {
        self.stdout_policy = CapturePolicy::Reject;
        self.stderr_policy = CapturePolicy::Reject;
        self
    }

    /// Supplies bytes to write to the child's piped stdin.
    #[must_use]
    pub const fn stdin(mut self, bytes: &'a [u8]) -> Self {
        self.stdin = Some(bytes);
        self
    }

    /// Supplies optional bytes to write to the child's piped stdin.
    #[must_use]
    pub const fn optional_stdin(mut self, bytes: Option<&'a [u8]>) -> Self {
        self.stdin = bytes;
        self
    }

    /// Supplies a cooperative cancellation flag polled during synchronous runs.
    #[must_use]
    pub const fn cancel(mut self, cancel: &'a AtomicBool) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Configures whether stderr inherits the parent's stderr stream.
    #[must_use]
    pub const fn inherit_stderr(mut self, inherit: bool) -> Self {
        self.inherit_stderr = inherit;
        self
    }
}

/// Captured output from a completed subprocess run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandOutput {
    /// Exit status of the direct child process.
    pub status: ExitStatus,
    /// Captured stdout bytes (capped by [`CommandLimits::max_stdout_bytes`]).
    pub stdout: Vec<u8>,
    /// Captured stderr bytes (capped by [`CommandLimits::max_stderr_bytes`], or
    /// empty when [`CommandLimits::inherit_stderr`] is `true`).
    pub stderr: Vec<u8>,
    /// `true` if stdout exceeded its cap under [`CapturePolicy::Truncate`].
    pub stdout_truncated: bool,
    /// `true` if stderr exceeded its cap under [`CapturePolicy::Truncate`].
    pub stderr_truncated: bool,
}

impl CommandOutput {
    /// Converts this bounded output into a standard library [`Output`].
    #[must_use]
    pub fn into_std_output(self) -> Output {
        Output {
            status: self.status,
            stdout: self.stdout,
            stderr: self.stderr,
        }
    }
}

/// Runs `command` synchronously in an isolated Unix process group with bounded
/// concurrent pipe capture, optional timeout, and optional cancellation.
///
/// The child is always placed in its own process group (`process_group(0)`).
/// Standard streams are configured according to `limits`: stdin is piped when
/// `limits.stdin` is `Some` and `/dev/null` otherwise, stdout is piped, and
/// stderr is piped unless `limits.inherit_stderr` is `true`.
///
/// When the direct child exits, any surviving grandchildren in its process
/// group are terminated before joining the stdout/stderr reader threads so
/// leaked descriptors cannot hang output collection.
///
/// # Errors
///
/// Returns [`ProcError::Timeout`] if `limits.timeout` is zero or expires,
/// [`ProcError::Cancelled`] if `limits.cancel` becomes `true`,
/// [`ProcError::OutputLimitExceeded`] if a stream exceeds its cap under
/// [`CapturePolicy::Reject`], [`ProcError::Spawn`] if spawning fails, or
/// [`ProcError::Io`] / [`ProcError::WorkerPanicked`] on I/O or thread failure.
#[allow(
    clippy::disallowed_methods,
    reason = "host subprocess deadlines use monotonic wall time"
)]
pub fn run_bounded(
    mut command: Command,
    limits: &CommandLimits<'_>,
) -> Result<CommandOutput, ProcError> {
    if let Some(cancel) = limits.cancel
        && cancel.load(Ordering::SeqCst)
    {
        return Err(ProcError::Cancelled);
    }

    let deadline = match limits.timeout {
        Some(timeout) if timeout.is_zero() => return Err(ProcError::Timeout { timeout }),
        Some(timeout) => Some((
            timeout,
            Instant::now()
                .checked_add(timeout)
                .ok_or(ProcError::InvalidTimeout {
                    reason: "deadline arithmetic overflowed",
                })?,
        )),
        None => None,
    };

    command
        .stdin(if limits.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(if limits.inherit_stderr {
            Stdio::inherit()
        } else {
            Stdio::piped()
        });

    let mut guard = ProcessGroupGuard::spawn(&mut command)?;

    let stdin_writer = if let Some(bytes) = limits.stdin {
        let mut stdin = guard
            .take_stdin()
            .ok_or(ProcError::MissingPipe { stream: "stdin" })?;
        let owned = bytes.to_vec();
        Some(thread::spawn(move || -> io::Result<()> {
            match stdin.write_all(&owned) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
                Err(error) => Err(error),
            }
        }))
    } else {
        None
    };

    let overflow_triggered = Arc::new(AtomicBool::new(false));

    let stdout = guard
        .take_stdout()
        .ok_or(ProcError::MissingPipe { stream: "stdout" })?;
    let stdout_max = limits.max_stdout_bytes;
    let stdout_policy = limits.stdout_policy;
    let stdout_overflow = Arc::clone(&overflow_triggered);
    let stdout_reader = thread::spawn(move || {
        read_stream_with_policy(stdout, "stdout", stdout_max, stdout_policy, &stdout_overflow)
    });

    let stderr_reader = if limits.inherit_stderr {
        None
    } else {
        let stderr = guard
            .take_stderr()
            .ok_or(ProcError::MissingPipe { stream: "stderr" })?;
        let stderr_max = limits.max_stderr_bytes;
        let stderr_policy = limits.stderr_policy;
        let stderr_overflow = Arc::clone(&overflow_triggered);
        Some(thread::spawn(move || {
            read_stream_with_policy(stderr, "stderr", stderr_max, stderr_policy, &stderr_overflow)
        }))
    };

    let wait_outcome = wait_for_leader(&mut guard, deadline, limits.cancel, &overflow_triggered);

    match wait_outcome {
        WaitOutcome::Exited(reaped_status) => {
            // Leader exited; kill any surviving grandchildren while the leader
            // may still be pinned, then reap the leader so reader threads hit
            // EOF cleanly without hanging on leaked pipe descriptors.
            let status = match reaped_status {
                Some(status) => status,
                None => guard.wait()?,
            };
            let stdin_result = join_stdin(stdin_writer)?;
            let (stdout_bytes, stdout_truncated) = join_reader(stdout_reader, "stdout")?;
            let (stderr_bytes, stderr_truncated) = match stderr_reader {
                Some(reader) => join_reader(reader, "stderr")?,
                None => (Vec::new(), false),
            };
            if status.success() {
                stdin_result?;
            }
            Ok(CommandOutput {
                status,
                stdout: stdout_bytes,
                stderr: stderr_bytes,
                stdout_truncated,
                stderr_truncated,
            })
        }
        WaitOutcome::Overflow => {
            let _ = guard.terminate(Duration::ZERO);
            let _ = join_stdin(stdin_writer);
            let stdout_res = join_reader(stdout_reader, "stdout");
            let stderr_res = match stderr_reader {
                Some(reader) => join_reader(reader, "stderr"),
                None => Ok((Vec::new(), false)),
            };
            stdout_res?;
            stderr_res?;
            Err(ProcError::OutputLimitExceeded {
                stream: "stream",
                limit: limits.max_stdout_bytes.min(limits.max_stderr_bytes),
            })
        }
        WaitOutcome::TimedOut(timeout) => {
            let _ = guard.terminate(limits.kill_grace);
            let _ = join_stdin(stdin_writer);
            let _ = stdout_reader.join();
            if let Some(reader) = stderr_reader {
                let _ = reader.join();
            }
            Err(ProcError::Timeout { timeout })
        }
        WaitOutcome::Cancelled => {
            let _ = guard.terminate(limits.kill_grace);
            let _ = join_stdin(stdin_writer);
            let _ = stdout_reader.join();
            if let Some(reader) = stderr_reader {
                let _ = reader.join();
            }
            Err(ProcError::Cancelled)
        }
        WaitOutcome::IoError(error) => {
            let _ = guard.terminate(Duration::ZERO);
            let _ = join_stdin(stdin_writer);
            let _ = stdout_reader.join();
            if let Some(reader) = stderr_reader {
                let _ = reader.join();
            }
            Err(ProcError::Io(error))
        }
    }
}

enum WaitOutcome {
    Exited(Option<ExitStatus>),
    Overflow,
    TimedOut(Duration),
    Cancelled,
    IoError(io::Error),
}

#[allow(
    clippy::disallowed_methods,
    reason = "host subprocess deadline polling uses monotonic wall time"
)]
fn wait_for_leader(
    guard: &mut ProcessGroupGuard,
    deadline: Option<(Duration, Instant)>,
    cancel: Option<&AtomicBool>,
    overflow_triggered: &AtomicBool,
) -> WaitOutcome {
    loop {
        if overflow_triggered.load(Ordering::Acquire) {
            return WaitOutcome::Overflow;
        }
        if let Some(flag) = cancel
            && flag.load(Ordering::SeqCst)
        {
            return WaitOutcome::Cancelled;
        }

        // Prefer non-reaping WNOWAIT observation so the PGID remains pinned
        // until guard.wait() sends SIGKILL to any orphaned grandchildren.
        match guard.poll_leader_exited_nowait() {
            Ok(true) => return WaitOutcome::Exited(None),
            Ok(false) => {}
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::NOSYS.raw_os_error()) => {
                // Fallback when waitid is unavailable.
                match guard.try_wait() {
                    Ok(Some(status)) => return WaitOutcome::Exited(Some(status)),
                    Ok(None) => {}
                    Err(wait_error) => return WaitOutcome::IoError(wait_error),
                }
            }
            Err(error) => return WaitOutcome::IoError(error),
        }

        if let Some((timeout, limit)) = deadline
            && Instant::now() >= limit
        {
            return WaitOutcome::TimedOut(timeout);
        }

        thread::sleep(POLL_INTERVAL);
    }
}

fn read_stream_with_policy<R: Read>(
    mut reader: R,
    stream: &'static str,
    max_bytes: usize,
    policy: CapturePolicy,
    overflow_triggered: &AtomicBool,
) -> Result<(Vec<u8>, bool), ProcError> {
    match policy {
        CapturePolicy::Truncate => read_bounded_draining(&mut reader, max_bytes).map_err(ProcError::Io),
        CapturePolicy::Reject => match read_bounded_strict(reader, max_bytes) {
            Ok(bytes) => Ok((bytes, false)),
            Err(BoundedReadError::ExceedsLimit { limit }) => {
                overflow_triggered.store(true, Ordering::Release);
                Err(ProcError::OutputLimitExceeded { stream, limit })
            }
            Err(BoundedReadError::Io(source)) => Err(ProcError::Io(source)),
        },
    }
}

fn join_stdin(
    writer: Option<thread::JoinHandle<io::Result<()>>>,
) -> Result<io::Result<()>, ProcError> {
    let Some(handle) = writer else {
        return Ok(Ok(()));
    };
    handle
        .join()
        .map_err(|_| ProcError::WorkerPanicked { worker: "stdin" })
}

fn join_reader(
    reader: thread::JoinHandle<Result<(Vec<u8>, bool), ProcError>>,
    worker: &'static str,
) -> Result<(Vec<u8>, bool), ProcError> {
    reader
        .join()
        .map_err(|_| ProcError::WorkerPanicked { worker })?
}

/// Formats a concise, bounded error description for a non-zero exit status.
///
/// Trims `stderr_bytes`, lossily decodes UTF-8, and truncates to at most
/// `max_stderr_chars` Unicode scalar values.
#[must_use]
pub fn format_exit_error(
    program: &str,
    status: ExitStatus,
    stderr_bytes: &[u8],
    max_stderr_chars: usize,
) -> String {
    let decoded = String::from_utf8_lossy(stderr_bytes);
    let trimmed = decoded.trim();
    if trimmed.is_empty() || max_stderr_chars == 0 {
        return format!("{program} failed with {status}");
    }

    let mut chars = trimmed.chars();
    let snippet: String = chars.by_ref().take(max_stderr_chars).collect();
    if chars.next().is_some() {
        format!("{program} failed with {status}: {snippet}...")
    } else {
        format!("{program} failed with {status}: {snippet}")
    }
}
