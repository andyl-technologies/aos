//! Cgroup cancellation control and persistent watcher supervision.

use super::*;

/// Shared cancellation and kill authority for one attempt cgroup.
#[derive(Debug)]
pub struct LinuxQemuCgroupControl {
    pub(super) parent_directory: OwnedFd,
    pub(super) name: String,
    pub(super) directory: OwnedFd,
    pub(super) cancellation_event: OwnedFd,
    pub(super) cancellation_fanout: Arc<QemuCancellationFanout>,
    pub(super) cgroup_kill: File,
    pub(super) cgroup_events: File,
    pub(super) path: PathBuf,
    pub(super) watcher_state: Arc<AtomicU8>,
}

/// Narrow sticky-cancellation authority for one attempt process group.
///
/// This capability can close child minting and wake the persistent cgroup
/// watcher, but cannot alter resource controls, inspect membership, or release
/// namespace ownership.
#[derive(Debug)]
pub(crate) struct LinuxQemuCgroupCancellationSignal {
    pub(super) cancellation_event: OwnedFd,
    pub(super) cancellation_fanout: Arc<QemuCancellationFanout>,
    pub(super) watcher_state: Arc<AtomicU8>,
    pub(super) path: PathBuf,
}

impl LinuxQemuCgroupCancellationSignal {
    /// Makes cancellation permanently visible to existing and future children.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::Io`] when the sticky event cannot be
    /// published. Future child minting remains closed even on that error.
    pub(crate) fn signal(&self) -> Result<(), LinuxQemuCgroupError> {
        signal_terminal(
            &self.watcher_state,
            self.cancellation_event.as_raw_fd(),
            &self.cancellation_fanout,
        )
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "signal QEMU cancellation eventfd",
            path: self.path.clone(),
            source,
        })
    }
}

impl LinuxQemuCgroupControl {
    /// Duplicates this authority for a persistent cancellation watcher.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::Io`] when either descriptor cannot be
    /// duplicated.
    pub fn try_clone(&self) -> Result<Self, LinuxQemuCgroupError> {
        let directory = duplicate_fd(
            self.directory.as_raw_fd(),
            "duplicate QEMU cgroup directory",
            &self.path,
        )?;
        Ok(Self {
            parent_directory: duplicate_fd(
                self.parent_directory.as_raw_fd(),
                "retain QEMU cgroup namespace lock",
                &self.path,
            )?,
            name: self.name.clone(),
            cgroup_kill: open_control(&directory, &self.path, "cgroup.kill", ControlAccess::Write)?,
            cgroup_events: open_control(
                &directory,
                &self.path,
                "cgroup.events",
                ControlAccess::Read,
            )?,
            directory,
            cancellation_event: duplicate_fd(
                self.cancellation_event.as_raw_fd(),
                "duplicate QEMU cancellation eventfd",
                &self.path,
            )?,
            cancellation_fanout: Arc::clone(&self.cancellation_fanout),
            path: self.path.clone(),
            watcher_state: Arc::clone(&self.watcher_state),
        })
    }

    pub(super) fn cancellation_signal(
        &self,
    ) -> Result<LinuxQemuCgroupCancellationSignal, LinuxQemuCgroupError> {
        Ok(LinuxQemuCgroupCancellationSignal {
            cancellation_event: duplicate_fd(
                self.cancellation_event.as_raw_fd(),
                "duplicate QEMU cancellation signal",
                &self.path,
            )?,
            cancellation_fanout: Arc::clone(&self.cancellation_fanout),
            watcher_state: Arc::clone(&self.watcher_state),
            path: self.path.clone(),
        })
    }

    /// Makes cancellation permanently visible to every future child contract.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::Io`] when the eventfd write fails.
    pub fn signal_cancellation(&mut self) -> Result<(), LinuxQemuCgroupError> {
        signal_terminal(
            &self.watcher_state,
            self.cancellation_event.as_raw_fd(),
            &self.cancellation_fanout,
        )
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "signal QEMU cancellation eventfd",
            path: self.path.clone(),
            source,
        })?;
        Ok(())
    }

    /// Kills every current cgroup member without disarming future cancellation.
    ///
    /// Persistent cancellation watchers call this repeatedly until the cgroup
    /// is empty so a child racing with the first kill cannot escape.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::Io`] when `cgroup.kill` rejects the
    /// request.
    pub fn kill_members(&mut self) -> Result<(), LinuxQemuCgroupError> {
        write_kill(&mut self.cgroup_kill, &self.path)
    }

    /// Returns whether this cgroup currently contains a live process.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError`] when `cgroup.events` cannot be read or
    /// contains a noncanonical `populated` field.
    pub fn is_populated(&mut self) -> Result<bool, LinuxQemuCgroupError> {
        read_populated(&mut self.cgroup_events, &self.path)
    }
}

/// Persistent cancellation and kill owner for one attempt cgroup.
#[derive(Debug)]
#[must_use = "the watcher must be joined or transferred to quarantine"]
pub struct LinuxQemuCgroupWatcher {
    pub(super) cancellation_event: OwnedFd,
    cancellation_fanout: Arc<QemuCancellationFanout>,
    pub(super) watcher_state: Arc<AtomicU8>,
    join: Option<JoinHandle<LinuxQemuCgroupControl>>,
    pub(super) path: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LinuxQemuCgroupWatcherAttempt {
    Closed,
    Retry,
    Panicked,
}

impl LinuxQemuCgroupWatcher {
    pub(super) fn start(mut control: LinuxQemuCgroupControl) -> Result<Self, LinuxQemuCgroupError> {
        let path = control.path.clone();
        control
            .watcher_state
            .compare_exchange(
                WATCHER_NOT_STARTED,
                WATCHER_RUNNING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| LinuxQemuCgroupError::WatcherAlreadyStarted { path: path.clone() })?;
        let watcher_state = Arc::clone(&control.watcher_state);
        let cancellation_event = duplicate_fd(
            control.cancellation_event.as_raw_fd(),
            "retain QEMU watcher cancellation eventfd",
            &path,
        )
        .inspect_err(|_| {
            let _ = watcher_state.compare_exchange(
                WATCHER_RUNNING,
                WATCHER_NOT_STARTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        })?;
        let cancellation_fanout = Arc::clone(&control.cancellation_fanout);
        let thread_fanout = Arc::clone(&cancellation_fanout);
        let thread_state = Arc::clone(&watcher_state);
        let thread_event = duplicate_fd(
            control.cancellation_event.as_raw_fd(),
            "retain QEMU watcher exit eventfd",
            &path,
        )
        .inspect_err(|_| {
            let _ = watcher_state.compare_exchange(
                WATCHER_RUNNING,
                WATCHER_NOT_STARTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        })?;
        let join = match thread::Builder::new()
            .name(String::from("crucible-qemu-cgroup"))
            .spawn(move || {
                loop {
                    match run_cgroup_watcher_attempt(|| cgroup_watcher_loop(&mut control)) {
                        LinuxQemuCgroupWatcherAttempt::Closed => break,
                        LinuxQemuCgroupWatcherAttempt::Retry => {
                            let _ = signal_terminal(
                                &thread_state,
                                thread_event.as_raw_fd(),
                                &thread_fanout,
                            );
                            thread::sleep(CGROUP_KILL_INTERVAL);
                        }
                        LinuxQemuCgroupWatcherAttempt::Panicked => {
                            let _ = signal_terminal(
                                &thread_state,
                                thread_event.as_raw_fd(),
                                &thread_fanout,
                            );
                            // Unwinding invalidates the worker's local
                            // invariants. Retain every authority descriptor in
                            // a parked quarantine instead of re-entering the
                            // panicked body or detaching populated ownership.
                            loop {
                                thread::park();
                            }
                        }
                    }
                }
                let _ = signal_terminal(&thread_state, thread_event.as_raw_fd(), &thread_fanout);
                control
            }) {
            Ok(join) => join,
            Err(source) => {
                let _ = watcher_state.compare_exchange(
                    WATCHER_RUNNING,
                    WATCHER_NOT_STARTED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                return Err(LinuxQemuCgroupError::Io {
                    operation: "spawn QEMU cgroup cancellation watcher",
                    path,
                    source,
                });
            }
        };
        Ok(Self {
            cancellation_event,
            cancellation_fanout,
            watcher_state,
            join: Some(join),
            path,
        })
    }

    /// Closes the watcher after the caller has independently reaped QEMU.
    ///
    /// Ordinary finalization deliberately latches the same sticky event as
    /// cancellation. That closes child minting and makes any already-minted
    /// pre-exec contract fail before QEMU code, so no stop race can disarm the
    /// watcher. Killing an already-empty cgroup is harmless.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupWatcherWaitError`] with the live watcher on a
    /// signal failure or timeout, or a terminal watcher error after exit.
    pub fn finish_and_wait(self, timeout: Duration) -> Result<(), LinuxQemuCgroupWatcherWaitError> {
        self.close_and_wait(timeout)
    }

    fn close_and_wait(self, timeout: Duration) -> Result<(), LinuxQemuCgroupWatcherWaitError> {
        if let Err(source) = signal_terminal(
            &self.watcher_state,
            self.cancellation_event.as_raw_fd(),
            &self.cancellation_fanout,
        ) {
            return Err(LinuxQemuCgroupWatcherWaitError::Signal {
                watcher: Box::new(self),
                source,
            });
        }
        self.wait(timeout)
    }

    /// Waits for a previously requested terminal watcher outcome.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupWatcherWaitError::Timeout`] with this watcher
    /// when the deadline expires, or a terminal watcher/thread failure.
    /// This clock bounds a host-only join and never enters modeled or canonical
    /// Crucible state.
    // crucible-lint: allow clippy-disallowed-method -- the bounded host operation is operational only and cannot enter modeled state.
    #[allow(clippy::disallowed_methods)]
    pub fn wait(mut self, timeout: Duration) -> Result<(), LinuxQemuCgroupWatcherWaitError> {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return Err(LinuxQemuCgroupWatcherWaitError::Timeout {
                watcher: Box::new(self),
            });
        };
        loop {
            let Some(join) = self.join.as_ref() else {
                return Err(LinuxQemuCgroupWatcherWaitError::DetachedThreadPanicked {
                    path: self.path.clone(),
                });
            };
            if join.is_finished() {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(LinuxQemuCgroupWatcherWaitError::Timeout {
                    watcher: Box::new(self),
                });
            }
            thread::sleep(WATCHER_WAIT_POLL_INTERVAL.min(deadline.duration_since(now)));
        }
        let Some(join) = self.join.take() else {
            return Err(LinuxQemuCgroupWatcherWaitError::DetachedThreadPanicked {
                path: self.path.clone(),
            });
        };
        match join.join() {
            Ok(authority) => {
                drop(authority);
                Ok(())
            }
            Err(_) => Err(LinuxQemuCgroupWatcherWaitError::DetachedThreadPanicked {
                path: self.path.clone(),
            }),
        }
    }

    /// Joins a terminal watcher without surrendering the caller's cgroup authority.
    ///
    /// This blocking operation is reserved for the dedicated process-quarantine
    /// worker after sticky cancellation is visible and the direct child has
    /// been reaped. A caught watcher-body panic deliberately never returns: its
    /// thread parks while retaining the duplicated control authority.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::Io`] when the watcher thread terminates
    /// through an unguarded panic. The caller still owns the configured cgroup
    /// and can continue kill and empty-group validation.
    pub(super) fn join_terminal_blocking(&mut self) -> Result<(), LinuxQemuCgroupError> {
        let Some(join) = self.join.take() else {
            return Ok(());
        };
        join.join()
            .map(|_| ())
            .map_err(|_| LinuxQemuCgroupError::Io {
                operation: "join QEMU cgroup cancellation watcher",
                path: self.path.clone(),
                source: io::Error::other("watcher thread panicked outside its guarded body"),
            })
    }
}

impl Drop for LinuxQemuCgroupWatcher {
    fn drop(&mut self) {
        if self.join.is_some() {
            let _ = signal_terminal(
                &self.watcher_state,
                self.cancellation_event.as_raw_fd(),
                &self.cancellation_fanout,
            );
        }
    }
}

/// Failed watcher signaling or bounded completion.
#[derive(Debug, Error)]
pub enum LinuxQemuCgroupWatcherWaitError {
    /// A wake event failed while the watcher still owns its thread.
    #[error("failed to signal QEMU cgroup watcher: {source}")]
    Signal {
        /// Watcher retained for retry or quarantine.
        watcher: Box<LinuxQemuCgroupWatcher>,
        /// Underlying eventfd failure.
        source: io::Error,
    },
    /// The bounded wait expired while the watcher remained live.
    #[error("timed out waiting for QEMU cgroup watcher")]
    Timeout {
        /// Watcher retained for retry or quarantine.
        watcher: Box<LinuxQemuCgroupWatcher>,
    },
    /// The worker panicked outside the guarded worker body.
    #[error("QEMU cgroup watcher thread detached during panic for {path}")]
    DetachedThreadPanicked {
        /// Affected cgroup path.
        path: PathBuf,
    },
}

impl LinuxQemuCgroupWatcherWaitError {
    /// Recovers the still-running watcher after a signal failure or timeout.
    #[must_use]
    pub fn into_watcher(self) -> Option<LinuxQemuCgroupWatcher> {
        match self {
            Self::Signal { watcher, .. } | Self::Timeout { watcher } => Some(*watcher),
            Self::DetachedThreadPanicked { .. } => None,
        }
    }
}

fn cgroup_watcher_loop(control: &mut LinuxQemuCgroupControl) -> Result<(), LinuxQemuCgroupError> {
    wait_for_cgroup_watcher_signal(control.cancellation_event.as_raw_fd(), &control.path)?;
    loop {
        control.kill_members()?;
        if !control.is_populated()? {
            return Ok(());
        }
        thread::sleep(CGROUP_KILL_INTERVAL);
    }
}

pub(super) fn run_cgroup_watcher_attempt(
    attempt: impl FnOnce() -> Result<(), LinuxQemuCgroupError>,
) -> LinuxQemuCgroupWatcherAttempt {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(attempt)) {
        Ok(Ok(())) => LinuxQemuCgroupWatcherAttempt::Closed,
        Ok(Err(_)) => LinuxQemuCgroupWatcherAttempt::Retry,
        Err(_) => LinuxQemuCgroupWatcherAttempt::Panicked,
    }
}

fn wait_for_cgroup_watcher_signal(
    cancellation_event: RawFd,
    path: &Path,
) -> Result<(), LinuxQemuCgroupError> {
    let mut signal = libc::pollfd {
        fd: cancellation_event,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let ready = unsafe {
            // SAFETY: `signal` is one initialized pollfd value.
            libc::poll(&mut signal, 1, -1)
        };
        if ready < 0 {
            let source = io::Error::last_os_error();
            if source.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(LinuxQemuCgroupError::Io {
                operation: "wait for QEMU cgroup watcher signal",
                path: path.to_owned(),
                source,
            });
        }
        if signal.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(LinuxQemuCgroupError::Io {
                operation: "wait for QEMU cgroup watcher signal",
                path: path.to_owned(),
                source: io::Error::from_raw_os_error(libc::EBADF),
            });
        }
        if signal.revents & libc::POLLIN != 0 {
            return Ok(());
        }
    }
}
