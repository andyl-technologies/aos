//! Bounded synchronous subprocess execution using only `std`.
//!
//! Boot-time media helpers invoke fixed executables (`blkid`, `openssl`,
//! `sbverify`, `veritysetup`, `jq`, `mount`, `efibootmgr`, `sgdisk`, `zpool`)
//! without third-party dependencies. Calling [`Command::output`] or
//! [`std::process::Child::wait_with_output`] directly leaves stdout, stderr,
//! and execution time unbounded, and writing to stdin before draining stdout
//! can deadlock when pipe buffers fill.
//!
//! [`run_bounded_output`] and [`run_bounded_with_stdin`] address both risks
//! using [`std::thread::scope`]:
//!
//! - Stdout and stderr are drained concurrently on scoped worker threads up to
//!   caller-specified byte caps. Exceeding either cap trips an atomic overflow
//!   flag, closes the pipe, kills and reaps the child, and returns
//!   [`io::ErrorKind::FileTooLarge`].
//! - When stdin is supplied, a third scoped worker streams bytes concurrently
//!   and drops the pipe on completion or `BrokenPipe`, preventing stdin/stdout
//!   pipe deadlocks.
//! - The calling thread polls [`std::process::Child::try_wait`] against the
//!   caller's timeout budget and kills and reaps the child on timeout,
//!   returning [`io::ErrorKind::TimedOut`].

use std::io::{self, Read, Write};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const IO_CHUNK_BYTES: usize = 8 * 1024;

/// Default timeout for routine boot-media helper commands.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// Default stdout capture limit (1 MiB) for routine boot-media helpers.
pub const DEFAULT_MAX_STDOUT: usize = 1024 * 1024;

/// Default stderr capture limit (256 KiB) for routine boot-media helpers.
pub const DEFAULT_MAX_STDERR: usize = 256 * 1024;

/// Executes `command` with `/dev/null` stdin, bounded stdout/stderr capture,
/// and a timeout.
///
/// Stdout and stderr are configured as piped and drained concurrently on scoped
/// threads. If either stream exceeds its byte cap or `timeout` elapses before
/// the child exits, the child process is killed and reaped before returning.
///
/// # Errors
///
/// Returns an [`io::Error`] if spawning fails, if stdout or stderr exceeds its
/// limit ([`io::ErrorKind::FileTooLarge`]), if the timeout elapses
/// ([`io::ErrorKind::TimedOut`]), or if a pipe read/wait operation fails.
pub fn run_bounded_output(
    command: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> io::Result<Output> {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    collect_bounded(
        child,
        Option::<io::Empty>::None,
        timeout,
        max_stdout,
        max_stderr,
    )
}

/// Executes `command` while concurrently streaming `stdin`, capturing bounded
/// stdout and stderr, and enforcing a timeout.
///
/// Stdin, stdout, and stderr are all handled on concurrent scoped threads so a
/// child that emits stdout or stderr while reading stdin cannot deadlock on
/// kernel pipe buffers. A [`io::ErrorKind::BrokenPipe`] while writing to the
/// child's stdin is treated as EOF so the caller observes the child's exit
/// status and diagnostics instead of a spurious pipe error; read errors from
/// `stdin` itself are propagated.
///
/// # Errors
///
/// Returns an [`io::Error`] if spawning fails, if reading `stdin` fails, if
/// stdout or stderr exceeds its limit ([`io::ErrorKind::FileTooLarge`]), if
/// the timeout elapses ([`io::ErrorKind::TimedOut`]), or if a pipe
/// read/write/wait operation fails.
pub fn run_bounded_with_stdin<R: Read + Send>(
    command: &mut Command,
    stdin: R,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> io::Result<Output> {
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    collect_bounded(child, Some(stdin), timeout, max_stdout, max_stderr)
}

fn collect_bounded<R: Read + Send>(
    mut child: Child,
    stdin_reader: Option<R>,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> io::Result<Output> {
    let child_stdin = match stdin_reader {
        Some(reader) => {
            let pipe = child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("subprocess stdin pipe was not created"))?;
            Some((reader, pipe))
        }
        None => None,
    };
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("subprocess stdout pipe was not created"))?;
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("subprocess stderr pipe was not created"))?;

    let overflow = AtomicBool::new(false);

    let (wait_outcome, stdin_result, stdout_result, stderr_result) = thread::scope(|scope| {
        let stdin_handle =
            child_stdin.map(|(reader, pipe)| scope.spawn(move || feed_stdin(reader, pipe)));
        let stdout_handle =
            scope.spawn(|| drain_pipe(child_stdout, max_stdout, &overflow, "stdout"));
        let stderr_handle =
            scope.spawn(|| drain_pipe(child_stderr, max_stderr, &overflow, "stderr"));

        let wait_outcome = wait_with_timeout(&mut child, timeout, &overflow);

        let stdin_result = match stdin_handle {
            Some(handle) => handle
                .join()
                .map_err(|_| io::Error::other("subprocess stdin writer thread panicked"))
                .and_then(|inner| inner),
            None => Ok(()),
        };
        let stdout_result = stdout_handle
            .join()
            .map_err(|_| io::Error::other("subprocess stdout reader thread panicked"))
            .and_then(|inner| inner);
        let stderr_result = stderr_handle
            .join()
            .map_err(|_| io::Error::other("subprocess stderr reader thread panicked"))
            .and_then(|inner| inner);

        (wait_outcome, stdin_result, stdout_result, stderr_result)
    });

    let status = match wait_outcome? {
        WaitOutcome::Exited(status) => status,
        WaitOutcome::TimedOut => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("subprocess timed out after {} ms", timeout.as_millis()),
            ));
        }
        WaitOutcome::Overflow => {
            let _ = stdout_result?;
            let _ = stderr_result?;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "subprocess output exceeded byte limit",
            ));
        }
    };

    let stdout = stdout_result?;
    let stderr = stderr_result?;
    stdin_result?;

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
    Overflow,
}

fn wait_with_timeout(
    child: &mut Child,
    timeout: Duration,
    overflow: &AtomicBool,
) -> io::Result<WaitOutcome> {
    let mut remaining = timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(WaitOutcome::Exited(status));
        }
        if overflow.load(Ordering::Acquire) {
            kill_and_reap(child);
            return Ok(WaitOutcome::Overflow);
        }
        if remaining.is_zero() {
            kill_and_reap(child);
            return Ok(WaitOutcome::TimedOut);
        }
        let step = POLL_INTERVAL.min(remaining);
        thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn drain_pipe(
    mut pipe: impl Read,
    max_bytes: usize,
    overflow: &AtomicBool,
    stream_name: &'static str,
) -> io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; IO_CHUNK_BYTES];
    loop {
        let read = match pipe.read(&mut chunk) {
            Ok(0) => return Ok(buffer),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let remaining = max_bytes.saturating_sub(buffer.len());
        if read > remaining {
            overflow.store(true, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!("subprocess {stream_name} exceeded {max_bytes}-byte limit"),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn feed_stdin(mut reader: impl Read, mut pipe: impl Write) -> io::Result<()> {
    let mut chunk = [0_u8; IO_CHUNK_BYTES];
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if let Err(error) = write_all_retry(&mut pipe, &chunk[..read]) {
            if error.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(error);
        }
    }
}

fn write_all_retry(writer: &mut impl Write, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match writer.write(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer to subprocess stdin",
                ));
            }
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::Duration;

    use super::{run_bounded_output, run_bounded_with_stdin};

    fn find_bin(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(name))
                .find(|candidate| candidate.is_file())
        })
    }

    fn sh_command(script: &str) -> Option<Command> {
        let shell = find_bin("sh")?;
        let mut command = Command::new(shell);
        command.args(["-c", script]);
        Some(command)
    }

    #[test]
    fn captures_stdout_and_stderr_within_limits() -> io::Result<()> {
        let Some(mut command) = sh_command("printf 'hello'; printf 'warn' >&2") else {
            return Ok(());
        };

        let output = run_bounded_output(&mut command, Duration::from_secs(5), 64, 64)?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"hello");
        assert_eq!(output.stderr, b"warn");
        Ok(())
    }

    #[test]
    fn kills_subprocess_on_timeout() {
        let Some(sleep) = find_bin("sleep") else {
            return;
        };
        let mut command = Command::new(sleep);
        command.arg("30");

        let error = match run_bounded_output(&mut command, Duration::from_millis(120), 64, 64) {
            Ok(_) => panic!("sleeping subprocess must time out"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn rejects_oversized_stdout_and_stderr() {
        let Some(mut loud_stdout) = sh_command("printf '0123456789abcdef'") else {
            return;
        };
        let error = match run_bounded_output(&mut loud_stdout, Duration::from_secs(5), 8, 64) {
            Ok(_) => panic!("oversized stdout must fail closed"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);

        let Some(mut loud_stderr) = sh_command("printf '0123456789abcdef' >&2") else {
            return;
        };
        let error = match run_bounded_output(&mut loud_stderr, Duration::from_secs(5), 64, 8) {
            Ok(_) => panic!("oversized stderr must fail closed"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
    }

    #[test]
    fn streams_large_stdin_concurrently_without_pipe_deadlock() -> io::Result<()> {
        let Some(cat) = find_bin("cat") else {
            return Ok(());
        };
        // Larger than Linux's default 64 KiB pipe buffer to exercise concurrent
        // stdin writing and stdout draining without deadlocking.
        let payload = vec![b'A'; 256 * 1024];
        let mut command = Command::new(cat);

        let output = run_bounded_with_stdin(
            &mut command,
            Cursor::new(&payload),
            Duration::from_secs(5),
            512 * 1024,
            64 * 1024,
        )?;
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), payload.len());
        assert_eq!(output.stdout, payload);
        Ok(())
    }

    #[test]
    fn broken_pipe_on_early_exit_preserves_child_status() -> io::Result<()> {
        let Some(mut command) = sh_command("printf 'bad input' >&2; exit 7") else {
            return Ok(());
        };
        let payload = vec![b'Z'; 256 * 1024];

        let output = run_bounded_with_stdin(
            &mut command,
            Cursor::new(&payload),
            Duration::from_secs(5),
            64 * 1024,
            64 * 1024,
        )?;
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stderr, b"bad input");
        Ok(())
    }
}
