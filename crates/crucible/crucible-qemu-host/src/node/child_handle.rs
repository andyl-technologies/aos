//! Direct QEMU child process handle and bounded reap discipline.

use super::*;

/// The one QEMU child process owned by a [`QemuNode`].
#[derive(Debug)]
pub struct QemuNodeChild {
    pub(super) child: Child,
    reaped: bool,
}

impl QemuNodeChild {
    /// Wraps a fixture process with the same unique wait authority as QEMU.
    ///
    /// This constructor is available only with the `test-support` feature.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn from_test_process(child: Child) -> Self {
        Self::new(child)
    }

    /// Takes ownership of a spawned QEMU child process.
    #[must_use]
    // crucible-lint: allow rust-allow -- non-Linux builds do not construct child wrappers in this target.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) const fn new(child: Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    /// Returns whether the owned child has been reaped by this wrapper.
    #[must_use]
    pub const fn reaped(&self) -> bool {
        self.reaped
    }

    /// Returns the operating-system process identifier of the owned child.
    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.child.id()
    }

    /// Polls for a natural child exit without sending a signal.
    ///
    /// A returned status is the exact `waitpid` result and marks this wrapper
    /// reaped, so dropping it cannot hide the outcome with kill-and-wait
    /// cleanup.
    ///
    /// # Errors
    ///
    /// Returns [`QemuShutdownTargetError`] when the child was already reaped or
    /// the nonblocking wait fails.
    pub fn try_wait_natural_exit(
        &mut self,
    ) -> Result<Option<std::process::ExitStatus>, QemuShutdownTargetError> {
        if self.reaped {
            return Err(QemuShutdownTargetError::new(
                "poll natural QEMU exit",
                "child was already reaped",
            ));
        }
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.reaped = true;
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(QemuShutdownTargetError::new(
                "poll natural QEMU exit",
                error.to_string(),
            )),
        }
    }

    pub(super) fn send_sigterm(&mut self) -> Result<(), QemuShutdownTargetError> {
        signal_child(self.child.id(), libc::SIGTERM, "send SIGTERM")
    }

    pub(super) fn send_sigkill(&mut self) -> Result<(), QemuShutdownTargetError> {
        signal_child(self.child.id(), libc::SIGKILL, "send SIGKILL")
    }

    pub(super) fn wait_for_exit(
        &mut self,
        _rung: QemuShutdownRung,
        timeout: Duration,
    ) -> Result<QemuChildWait, QemuShutdownTargetError> {
        let state = wait_child(&mut self.child, timeout)?;
        if state == QemuChildWait::Exited {
            self.reaped = true;
        }
        Ok(state)
    }

    pub(super) fn reap(&mut self, timeout: Duration) -> Result<QemuReap, QemuShutdownTargetError> {
        if self.reaped {
            return Ok(QemuReap::Reaped);
        }

        match wait_child(&mut self.child, timeout)? {
            QemuChildWait::Exited => {
                self.reaped = true;
                Ok(QemuReap::Reaped)
            }
            QemuChildWait::StillRunning => Ok(QemuReap::StillAlive),
        }
    }

    /// Force-kills and synchronously reaps a failed fresh realization.
    ///
    /// This failure-only path deliberately has no reap timeout: returning an
    /// assembly error while abandoning this process would leave a live child or
    /// zombie owned by the long-running host. Ordinary node shutdown remains
    /// bounded by [`QemuShutdownPolicy`].
    pub(crate) fn force_kill_and_reap_failed_realization(
        &mut self,
    ) -> Result<(), QemuShutdownTargetError> {
        if self.reaped {
            return Ok(());
        }
        // A kill error can mean the child exited between the factory failure
        // and this call. Waiting is still mandatory and decides whether the
        // child was actually reaped.
        let _kill_result = self.child.kill();
        self.child.wait().map_err(|error| {
            QemuShutdownTargetError::new("reap failed QEMU realization", error.to_string())
        })?;
        self.reaped = true;
        Ok(())
    }

    /// Force-kills and boundedly reaps one failed attempt helper process.
    ///
    /// A timeout deliberately leaves this wrapper unreaped so the caller can
    /// transfer its unique direct-child wait authority into the attempt owner.
    /// Repeated calls retry cleanup with that same authority; successful reap
    /// makes subsequent calls no-ops.
    ///
    /// # Errors
    ///
    /// Returns [`QemuShutdownTargetError`] if waiting fails or the original
    /// child remains alive after the bounded wait. The caller must retain this
    /// wrapper and its attempt resource enforcement until cleanup succeeds.
    pub fn force_kill_and_reap_failed_helper(
        &mut self,
        timeout: Duration,
    ) -> Result<(), QemuShutdownTargetError> {
        if self.reaped {
            return Ok(());
        }
        let _kill_result = self.child.kill();
        match wait_child(&mut self.child, timeout)? {
            QemuChildWait::Exited => {
                self.reaped = true;
                Ok(())
            }
            QemuChildWait::StillRunning => Err(QemuShutdownTargetError::new(
                "reap failed QEMU helper",
                "child remained alive after SIGKILL and the bounded wait",
            )),
        }
    }
}

/// Bounded deadline for reaping a force-killed child in [`QemuNodeChild::drop`].
///
/// A wedged QEMU (for example blocked in uninterruptible kernel sleep on a stuck
/// host ioctl) can outlive a `SIGKILL` until the kernel operation completes, so
/// the destructor bounds its reap to this deadline and abandons the process
/// rather than blocking the dropping thread forever.
const DROP_REAP_DEADLINE: Duration = Duration::from_secs(5);

impl Drop for QemuNodeChild {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        // Force-kill (SIGKILL) and reap within a hard deadline. A blocking
        // `wait()` here would hang teardown indefinitely on a wedged child;
        // `wait_child` polls non-blockingly up to `DROP_REAP_DEADLINE` and then
        // abandons. `reaped` stays false on abandonment so the wrapper never
        // claims a reap it did not observe; the process was already SIGKILL'd,
        // so the OS reaps the zombie once it leaves any uninterruptible section.
        // The destructor has no error channel and this crate's lint bans direct
        // stderr diagnostics, so an abandonment is intentionally silent.
        let _ = self.child.kill();
        if let Ok(QemuChildWait::Exited) = wait_child(&mut self.child, DROP_REAP_DEADLINE) {
            self.reaped = true;
        }
    }
}
