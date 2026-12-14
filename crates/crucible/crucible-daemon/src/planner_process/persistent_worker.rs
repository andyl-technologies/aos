//! Persistent planner worker process ownership, background reaping, and pipe exchange.

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process_group};
use rustix::time::Timespec;

use crucible_campaign::MAX_PLANNER_COMPONENT_MESSAGE_BYTES;

use crate::supervision::ProcessDeadline;

use super::owner;
use super::protocol::{CapturedOutput, process_io, worker_failed, write_frame};
use super::{
    CHILD_POLL_INTERVAL, CanonicalPlannerProcessError, FRAME_HEADER_BYTES, FRAME_MAGIC,
    MAX_REJECTION_BYTES, MAX_STDERR_BYTES, PERSISTENT_CLEANUP_RETRY, PERSISTENT_CLEANUP_WAIT,
    PROPOSAL_KIND, REJECTION_KIND, REQUEST_KIND,
};

#[derive(Default)]
struct PersistentWorkerState {
    child: Option<Child>,
    reap_requested: bool,
    closed: bool,
}

#[derive(Default)]
struct PersistentWorkerShared {
    state: Mutex<PersistentWorkerState>,
    changed: Condvar,
}

pub(super) struct PersistentWorkerPipes {
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    pub(super) executable_dev: u64,
    pub(super) executable_ino: u64,
    pub(super) requests_served: usize,
}

pub(super) struct PersistentWorkerOwner {
    shared: Arc<PersistentWorkerShared>,
}

pub(super) struct UnwindCleanupGuard<'a> {
    shared: &'a PersistentWorkerShared,
    armed: bool,
}

impl UnwindCleanupGuard<'_> {
    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UnwindCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.reap_requested = true;
            self.shared.changed.notify_all();
        }
    }
}

impl PersistentWorkerOwner {
    pub(super) fn new() -> Result<Self, CanonicalPlannerProcessError> {
        let shared = Arc::new(PersistentWorkerShared::default());
        let worker = Arc::clone(&shared);
        thread::Builder::new()
            .name(String::from("crucible-planner-reaper"))
            .spawn(move || persistent_reap_loop(worker))
            .map_err(|source| process_io("spawn-canonical-planner-reaper", source))?;
        Ok(Self { shared })
    }

    pub(super) fn arm_unwind_cleanup(&self) -> UnwindCleanupGuard<'_> {
        UnwindCleanupGuard {
            shared: &self.shared,
            armed: true,
        }
    }

    pub(super) fn spawn_worker(
        &self,
        command: &mut Command,
        executable_dev: u64,
        executable_ino: u64,
    ) -> Result<PersistentWorkerPipes, CanonicalPlannerProcessError> {
        let mut state = self.shared.state.lock().map_err(|_| {
            CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner owner is poisoned",
            )
        })?;
        if state.child.is_some() || state.closed {
            return Err(CanonicalPlannerProcessError::CleanupPending);
        }
        let mut child = command
            .process_group(0)
            .spawn()
            .map_err(|source| process_io("spawn-canonical-planner", source))?;
        let pipes = match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
            (Some(stdin), Some(stdout), Some(stderr)) => (stdin, stdout, stderr),
            _ => {
                state.child = Some(child);
                state.reap_requested = true;
                self.shared.changed.notify_all();
                drop(state);
                self.wait_reaped()?;
                return Err(CanonicalPlannerProcessError::InvalidConfiguration(
                    "canonical planner child pipe is unavailable",
                ));
            }
        };
        let (stdin, stdout, stderr) = pipes;
        let setup_result = set_nonblocking(&stdin)
            .and_then(|()| set_nonblocking(&stdout))
            .and_then(|()| set_nonblocking(&stderr));
        state.child = Some(child);
        if let Err(error) = setup_result {
            drop((stdin, stdout, stderr));
            state.reap_requested = true;
            self.shared.changed.notify_all();
            drop(state);
            self.wait_reaped()?;
            return Err(error);
        }
        Ok(PersistentWorkerPipes {
            stdin,
            stdout,
            stderr,
            executable_dev,
            executable_ino,
            requests_served: 0,
        })
    }

    pub(super) fn observe_exit(&self) -> Result<Option<ExitStatus>, CanonicalPlannerProcessError> {
        let state = self.shared.state.lock().map_err(|_| {
            CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner owner is poisoned",
            )
        })?;
        let Some(child) = state.child.as_ref() else {
            return Ok(None);
        };
        owner::observe_exit(child).map_err(|source| process_io("poll-canonical-planner", source))
    }

    pub(super) fn kill_and_reap(&self) -> Result<(), CanonicalPlannerProcessError> {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.child.is_none() {
                return Ok(());
            }
            state.reap_requested = true;
            self.shared.changed.notify_all();
        }
        self.wait_reaped()
    }

    fn wait_reaped(&self) -> Result<(), CanonicalPlannerProcessError> {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (state, _) = self
            .shared
            .changed
            .wait_timeout_while(state, PERSISTENT_CLEANUP_WAIT, |state| {
                state.child.is_some()
            })
            .unwrap_or_else(|error| error.into_inner());
        if state.child.is_some() {
            Err(CanonicalPlannerProcessError::CleanupPending)
        } else {
            Ok(())
        }
    }
}

impl Drop for PersistentWorkerOwner {
    fn drop(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        state.reap_requested = true;
        self.shared.changed.notify_all();
        let (_state, _) = self
            .shared
            .changed
            .wait_timeout_while(state, PERSISTENT_CLEANUP_WAIT, |state| {
                state.child.is_some()
            })
            .unwrap_or_else(|error| error.into_inner());
    }
}

fn persistent_reap_loop(shared: Arc<PersistentWorkerShared>) {
    let mut state = shared
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    loop {
        if !state.reap_requested && !state.closed {
            state = shared
                .changed
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
            continue;
        }
        let completed = match state.child.as_mut() {
            None => true,
            Some(child) => reap_process_group_once(child),
        };
        if completed {
            state.child = None;
            state.reap_requested = false;
            shared.changed.notify_all();
            if state.closed {
                return;
            }
        } else {
            let (next, _) = shared
                .changed
                .wait_timeout(state, PERSISTENT_CLEANUP_RETRY)
                .unwrap_or_else(|error| error.into_inner());
            state = next;
        }
    }
}

fn reap_process_group_once(child: &mut Child) -> bool {
    let Some(pid) = Pid::from_raw(child.id() as i32) else {
        return false;
    };
    // Keep the process-group leader waitable until after SIGKILL so a recycled
    // PID cannot identify an unrelated process group.
    match kill_process_group(pid, Signal::KILL) {
        Ok(()) | Err(Errno::SRCH) => {}
        Err(_) => return false,
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

fn set_nonblocking(fd: &impl AsFd) -> Result<(), CanonicalPlannerProcessError> {
    fcntl_getfl(fd)
        .and_then(|flags| fcntl_setfl(fd, flags | OFlags::NONBLOCK))
        .map_err(|source| process_io("configure-canonical-planner-pipe", source.into()))
}

fn check_persistent_boundary(
    deadline: ProcessDeadline,
    canceled: &AtomicBool,
) -> Result<(), CanonicalPlannerProcessError> {
    if canceled.load(Ordering::Acquire) {
        return Err(CanonicalPlannerProcessError::Canceled);
    }
    if deadline.expired() {
        return Err(CanonicalPlannerProcessError::TimedOut);
    }
    Ok(())
}

fn retryable_pipe_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

struct PersistentStderrCapture {
    output: CapturedOutput,
    maximum: usize,
    eof: bool,
}

impl PersistentStderrCapture {
    fn new(maximum: usize) -> Self {
        Self {
            output: CapturedOutput {
                bytes: Vec::with_capacity(maximum.min(4 * 1024)),
                overflow: false,
            },
            maximum,
            eof: false,
        }
    }

    fn read_once(&mut self, reader: &mut impl Read) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut buffer = [0_u8; 4 * 1024];
        match reader.read(&mut buffer) {
            Ok(0) => {
                self.eof = true;
                Ok(true)
            }
            Ok(count) => {
                let retained = count.min(self.maximum.saturating_sub(self.output.bytes.len()));
                self.output.bytes.extend_from_slice(&buffer[..retained]);
                self.output.overflow |= retained != count;
                Ok(true)
            }
            Err(error) if retryable_pipe_io(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

pub(super) fn exchange_persistent(
    owner: &PersistentWorkerOwner,
    pipes: &mut PersistentWorkerPipes,
    request: &[u8],
    deadline: ProcessDeadline,
    canceled: &AtomicBool,
    expect_rss: bool,
) -> Result<(CapturedOutput, CapturedOutput), CanonicalPlannerProcessError> {
    let mut request_frame = Vec::with_capacity(FRAME_HEADER_BYTES + request.len());
    write_frame(&mut request_frame, REQUEST_KIND, request)
        .map_err(|source| process_io("frame-canonical-planner-request", source))?;

    let max_response_bytes = FRAME_HEADER_BYTES + MAX_PLANNER_COMPONENT_MESSAGE_BYTES;
    let mut written = 0;
    let mut write_broken_pipe = false;
    let mut stdout_bytes = Vec::with_capacity(4 * 1024);
    let mut stdout_eof = false;
    let mut expected_len: Option<usize> = None;
    let mut frame_kind: Option<u8> = None;
    let mut diagnostic = PersistentStderrCapture::new(MAX_STDERR_BYTES);
    let mut status: Option<ExitStatus> = None;
    let mut read_buf = [0_u8; 16 * 1024];

    loop {
        check_persistent_boundary(deadline, canceled)?;
        let mut progressed = false;

        if written < request_frame.len() && !write_broken_pipe {
            match pipes.stdin.write(&request_frame[written..]) {
                Ok(0) => {
                    return Err(process_io(
                        "write-canonical-planner-request",
                        io::ErrorKind::WriteZero.into(),
                    ));
                }
                Ok(count) => {
                    written += count;
                    progressed = true;
                }
                Err(error) if retryable_pipe_io(&error) => {}
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    write_broken_pipe = true;
                    progressed = true;
                }
                Err(source) => return Err(process_io("write-canonical-planner-request", source)),
            }
        }

        if !stdout_eof {
            match pipes.stdout.read(&mut read_buf) {
                Ok(0) => {
                    stdout_eof = true;
                    progressed = true;
                }
                Ok(count) => {
                    progressed = true;
                    if stdout_bytes.len().saturating_add(count) > max_response_bytes {
                        return Err(CanonicalPlannerProcessError::OutputLimitExceeded);
                    }
                    stdout_bytes.extend_from_slice(&read_buf[..count]);
                    if expected_len.is_none() && stdout_bytes.len() >= FRAME_HEADER_BYTES {
                        if &stdout_bytes[..8] != FRAME_MAGIC || stdout_bytes[9..12] != [0, 0, 0] {
                            return Err(CanonicalPlannerProcessError::ProtocolViolation(
                                "canonical planner response header is invalid",
                            ));
                        }
                        let kind = stdout_bytes[8];
                        let body_len =
                            u32::from_be_bytes(stdout_bytes[12..16].try_into().map_err(|_| {
                                CanonicalPlannerProcessError::ProtocolViolation(
                                    "canonical planner response length is invalid",
                                )
                            })?) as usize;
                        if body_len > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
                            return Err(CanonicalPlannerProcessError::ProtocolViolation(
                                "canonical planner response body length is invalid",
                            ));
                        }
                        if kind == REJECTION_KIND && body_len > MAX_REJECTION_BYTES {
                            return Err(CanonicalPlannerProcessError::ProtocolViolation(
                                "canonical planner rejection exceeds 4 KiB",
                            ));
                        }
                        expected_len = Some(FRAME_HEADER_BYTES.saturating_add(body_len));
                        frame_kind = Some(kind);
                    }
                    if let Some(expected) = expected_len
                        && stdout_bytes.len() > expected
                    {
                        return Err(CanonicalPlannerProcessError::ProtocolViolation(
                            "canonical planner response body length is invalid",
                        ));
                    }
                }
                Err(error) if retryable_pipe_io(&error) => {}
                Err(source) => return Err(process_io("read-canonical-planner-response", source)),
            }
        }

        progressed |= diagnostic
            .read_once(&mut pipes.stderr)
            .map_err(|source| process_io("read-canonical-planner-stderr", source))?;

        let frame_complete = written == request_frame.len()
            && expected_len.is_some_and(|expected| stdout_bytes.len() == expected);
        let rss_complete = !expect_rss
            || frame_kind != Some(PROPOSAL_KIND)
            || diagnostic.output.bytes.contains(&b'\n')
            || diagnostic.eof
            || diagnostic.output.overflow;
        if frame_complete && rss_complete {
            return Ok((
                CapturedOutput {
                    bytes: stdout_bytes,
                    overflow: false,
                },
                diagnostic.output,
            ));
        }

        if stdout_eof || write_broken_pipe {
            if status.is_none() {
                status = owner.observe_exit()?;
            }
            if let Some(exit_status) = status
                && diagnostic.eof
            {
                if !exit_status.success() {
                    return Err(worker_failed(exit_status, diagnostic.output));
                }
                return Err(CanonicalPlannerProcessError::ProtocolViolation(
                    "canonical planner response header is invalid",
                ));
            }
        }

        if !progressed {
            let need_stdin = written < request_frame.len() && !write_broken_pipe;
            let need_stdout =
                !stdout_eof && !expected_len.is_some_and(|expected| stdout_bytes.len() == expected);
            let need_stderr = !diagnostic.eof;
            wait_for_persistent_pipe_activity(
                need_stdin.then_some(&pipes.stdin),
                need_stdout.then_some(&pipes.stdout),
                need_stderr.then_some(&pipes.stderr),
                deadline,
            )?;
        }
    }
}

fn wait_for_persistent_pipe_activity(
    stdin: Option<&std::process::ChildStdin>,
    stdout: Option<&std::process::ChildStdout>,
    stderr: Option<&std::process::ChildStderr>,
    deadline: ProcessDeadline,
) -> Result<(), CanonicalPlannerProcessError> {
    let wait = CHILD_POLL_INTERVAL.min(deadline.remaining());
    if wait.is_zero() {
        return Ok(());
    }
    let mut descriptors = Vec::with_capacity(3);
    if let Some(pipe) = stdin {
        descriptors.push(PollFd::new(pipe, PollFlags::OUT));
    }
    if let Some(pipe) = stdout {
        descriptors.push(PollFd::new(pipe, PollFlags::IN));
    }
    if let Some(pipe) = stderr {
        descriptors.push(PollFd::new(pipe, PollFlags::IN));
    }
    if descriptors.is_empty() {
        deadline.pause(Duration::from_millis(1).min(wait));
        return Ok(());
    }
    let timeout = Timespec::try_from(wait).map_err(|source| {
        process_io(
            "poll-canonical-planner-pipes",
            io::Error::new(io::ErrorKind::InvalidInput, source),
        )
    })?;
    match poll(&mut descriptors, Some(&timeout)) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(source) => Err(process_io("poll-canonical-planner-pipes", source.into())),
    }
}
