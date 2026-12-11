//! Unix process-group isolation and RAII child termination guards.
//!
//! Spawning a subprocess with
//! [`std::os::unix::process::CommandExt::process_group`] set to `0` makes the
//! direct child the leader of a new Unix process group whose PGID equals the
//! child's PID. [`ProcessGroupGuard`] ensures the entire process group —
//! including any grandchildren that inherited stdout/stderr pipes — is
//! terminated and reaped on timeout, cancellation, leader exit, or early drop.

use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

use crate::error::ProcError;

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Converts a raw `u32` PID/PGID into a valid [`Pid`].
pub(crate) fn pgid_from_u32(pgid: u32) -> Option<Pid> {
    i32::try_from(pgid).ok().and_then(Pid::from_raw)
}

/// Immediately sends `SIGKILL` to every process in process group `pgid`.
///
/// Errors such as `ESRCH` (group already exited) are ignored because this
/// helper is used on best-effort teardown and post-exit grandchild cleanup
/// paths.
pub fn terminate_pgid_immediately(pgid: u32) {
    if let Some(pid) = pgid_from_u32(pgid) {
        let _ = kill_process_group(pid, Signal::KILL);
    }
}

/// Terminates every process in process group `pgid`, escalating from `SIGTERM`
/// to `SIGKILL` after `grace`.
///
/// When `grace` is zero, `SIGKILL` is sent immediately without a `SIGTERM`
/// phase.
#[allow(
    clippy::disallowed_methods,
    reason = "host process-group grace periods use monotonic wall time"
)]
pub fn kill_process_group_gracefully(pgid: u32, grace: Duration) {
    let Some(pid) = pgid_from_u32(pgid) else {
        return;
    };

    if grace.is_zero() {
        let _ = kill_process_group(pid, Signal::KILL);
        return;
    }

    if kill_process_group(pid, Signal::TERM).is_err() {
        return;
    }

    let deadline = Instant::now().checked_add(grace);
    loop {
        if rustix::process::test_kill_process_group(pid).is_err() {
            return;
        }
        if deadline.is_none_or(|limit| Instant::now() >= limit) {
            break;
        }
        thread::sleep(POLL_INTERVAL);
    }

    let _ = kill_process_group(pid, Signal::KILL);
}

/// Alias for [`kill_process_group_gracefully`] intended for post-exit
/// grandchild cleanup and explicit PGID teardown.
pub fn terminate_pgid(pgid: u32, grace: Duration) {
    kill_process_group_gracefully(pgid, grace);
}

/// Terminates a process-group leader and all descendants in its group, then
/// reaps the direct child so no zombie remains.
#[allow(
    clippy::disallowed_methods,
    reason = "host process-group termination grace uses monotonic wall time"
)]
pub(crate) fn terminate_child_and_group(child: &mut Child, grace: Duration) -> io::Result<ExitStatus> {
    let pgid = pgid_from_u32(child.id());

    if !grace.is_zero() {
        if let Some(pid) = pgid {
            let _ = kill_process_group(pid, Signal::TERM);
        }
        let deadline = Instant::now().checked_add(grace);
        loop {
            if let Some(status) = child.try_wait()? {
                // Leader exited during grace; immediately kill any surviving
                // grandchildren that might still hold pipes open.
                if let Some(pid) = pgid {
                    let _ = kill_process_group(pid, Signal::KILL);
                }
                return Ok(status);
            }
            if deadline.is_none_or(|limit| Instant::now() >= limit) {
                break;
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    if let Some(pid) = pgid {
        let _ = kill_process_group(pid, Signal::KILL);
    }
    let _ = child.kill();
    child.wait()
}

/// RAII guard owning a [`Child`] spawned in its own Unix process group.
///
/// Dropping a [`ProcessGroupGuard`] before calling [`Self::wait`] or
/// [`Self::terminate`] kills the entire process group and reaps the direct
/// child so neither zombies nor orphaned grandchildren remain.
pub struct ProcessGroupGuard {
    child: Option<Child>,
    drop_grace: Duration,
}

impl ProcessGroupGuard {
    /// Places `command` in its own Unix process group (`process_group(0)`),
    /// spawns it, and returns a guard that owns the child.
    ///
    /// # Errors
    ///
    /// Returns [`ProcError::Spawn`] if spawning the command fails.
    pub fn spawn(command: &mut Command) -> Result<Self, ProcError> {
        command.process_group(0);
        let program = command.get_program().to_string_lossy().into_owned();
        let child = command.spawn().map_err(|source| ProcError::Spawn {
            program,
            source,
        })?;
        Ok(Self::from_child(child))
    }

    /// Wraps an already-spawned [`Child`] whose command configured
    /// `process_group(0)`.
    #[must_use]
    pub const fn from_child(child: Child) -> Self {
        Self {
            child: Some(child),
            drop_grace: Duration::ZERO,
        }
    }

    /// Sets the `SIGTERM` grace period applied if this guard is dropped while
    /// the child is still running.
    ///
    /// Defaults to [`Duration::ZERO`] (immediate `SIGKILL` on drop).
    #[must_use]
    pub const fn with_drop_grace(mut self, grace: Duration) -> Self {
        self.drop_grace = grace;
        self
    }

    /// Returns the OS process identifier (and PGID) of the guarded child, or
    /// `None` if it has already been waited or terminated.
    #[must_use]
    pub fn id(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Returns a mutable reference to the inner [`Child`], if still active.
    pub fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    /// Takes the child's piped standard input handle, if present.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|child| child.stdin.take())
    }

    /// Takes the child's piped standard output handle, if present.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|child| child.stdout.take())
    }

    /// Takes the child's piped standard error handle, if present.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|child| child.stderr.take())
    }

    /// Polls whether the direct child has exited without blocking.
    ///
    /// When the child has exited (`Ok(Some(status))`), any surviving members of
    /// its process group are terminated immediately and the drop guard is
    /// disarmed so a recycled PID is never signalled on drop.
    ///
    /// # Errors
    ///
    /// Returns any OS error reported by [`Child::try_wait`].
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        match child.try_wait()? {
            Some(status) => {
                let pgid = child.id();
                self.child = None;
                terminate_pgid_immediately(pgid);
                Ok(Some(status))
            }
            None => Ok(None),
        }
    }

    /// Sends `signal` to the child's process group without reaping the child.
    pub fn kill_group(&self, signal: Signal) {
        if let Some(pid) = self.id().and_then(pgid_from_u32) {
            let _ = kill_process_group(pid, signal);
        }
    }

    /// Checks whether the process-group leader has exited while leaving it
    /// waitable (`WNOWAIT`) so the kernel keeps its PGID pinned until the
    /// caller kills surviving descendants and reaps the leader.
    pub(crate) fn poll_leader_exited_nowait(&self) -> io::Result<bool> {
        let Some(pid) = self.id().and_then(pgid_from_u32) else {
            return Ok(true);
        };
        let observed = waitid(
            WaitId::Pid(pid),
            WaitIdOptions::NOHANG | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )?;
        Ok(observed.is_some())
    }

    /// Waits for the direct child to exit, terminates any remaining members of
    /// its process group so orphaned grandchildren cannot leak or hold pipes
    /// open, reaps the child, and disarms the drop guard.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if waiting fails or the child was already
    /// consumed.
    pub fn wait(mut self) -> io::Result<ExitStatus> {
        let Some(mut child) = self.child.take() else {
            return Err(io::Error::other("guarded child was already reaped"));
        };
        let pgid = pgid_from_u32(child.id());

        // Pin the leader in zombie state while cleaning up grandchildren so
        // the PGID cannot be recycled before SIGKILL is delivered.
        if let Some(pid) = pgid
            && waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            )
            .is_ok()
        {
            let _ = kill_process_group(pid, Signal::KILL);
            return child.wait();
        }

        let status = child.wait()?;
        if let Some(pid) = pgid {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        Ok(status)
    }

    /// Gracefully terminates the entire process group (`SIGTERM`, wait up to
    /// `grace`, then `SIGKILL`), reaps the direct child, and disarms the drop
    /// guard.
    ///
    /// # Errors
    ///
    /// Returns any OS error reported while waiting on or reaping the child.
    pub fn terminate(mut self, grace: Duration) -> io::Result<Option<ExitStatus>> {
        let Some(mut child) = self.child.take() else {
            return Ok(None);
        };
        terminate_child_and_group(&mut child, grace).map(Some)
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = terminate_child_and_group(&mut child, self.drop_grace);
        }
    }
}
