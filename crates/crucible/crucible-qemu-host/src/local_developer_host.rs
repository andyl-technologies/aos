//! Explicit zero-root single-developer local QEMU attempt host authority.
//!
//! This module provides [`LocalUnprivilegedAttemptHostConfig`] and
//! [`LocalUnprivilegedAttemptHostFactory`] for an unprivileged developer
//! workstation without root, `/etc/crucible/packaged-executor.toml`, a system
//! cgroup-v2 delegation root, or an ext4 `prjquota` mount.
//!
//! Security boundary:
//! - Every contract minted by this module carries
//!   [`QemuProcessIsolationTier::LocalDeveloperUnprivileged`] and can never
//!   construct a [`QemuProcessIsolationTier::ProductionGuarded`] contract.
//! - Attempt roots are created private (`0o700`) on a disk-backed filesystem
//!   (never `tmpfs` or `ramfs`) and pinned by `(st_dev, st_ino)` descriptors
//!   with `O_NOFOLLOW`.
//! - When the current process resides in a writable delegated cgroup v2 with
//!   `memory` and `pids` controllers, a best-effort child cgroup is created;
//!   otherwise the contract cleanly omits cgroup attachment (`cgroup_procs: None`).
//! - Pre-exec still enforces `PR_SET_PDEATHSIG = SIGKILL`, `PR_SET_NO_NEW_PRIVS`,
//!   `RLIMIT_FSIZE`, sticky cancellation eventfd polling, and descriptor-pinned
//!   run directories without attempting privileged UID/GID transitions.
//! - Teardown enforces strict reap-before-delete: tracked children receive
//!   `SIGKILL` via `pidfd_send_signal` and are reaped with `waitpid` before
//!   the attempt directory is removed.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fchmod, fstat, fstatfs, mkdirat, open, openat, statat,
    unlinkat,
};
use rustix::process::{Pid, PidfdFlags, Signal, geteuid, pidfd_open, pidfd_send_signal};

use crate::cancellation_fanout::QemuCancellationFanout;
use crate::linux_attempt_process::{
    MAX_LINUX_QEMU_PROCESS_FINISH_TIMEOUT, MIN_LINUX_QEMU_PROCESS_FINISH_TIMEOUT,
};
use crate::spawn::{QemuChildProcessContract, validate_guarded_launch_requirements};
use crate::{
    QemuLaunchResourceRequirements, QemuNodeChild, QemuPreparedRunDirectory, QemuVmRealizationError,
};

const ATTEMPT_COUNTER_HEX_BYTES: usize = 16;
const ATTEMPT_NAME_SEPARATOR_BYTES: usize = 1;
const MAX_LOCAL_ATTEMPT_NAME_BYTES: usize = 128;
const MAX_LOCAL_ATTEMPT_NAMESPACE_BYTES: usize =
    MAX_LOCAL_ATTEMPT_NAME_BYTES - ATTEMPT_NAME_SEPARATOR_BYTES - ATTEMPT_COUNTER_HEX_BYTES;
const MAX_CLEANUP_DEPTH: usize = 32;
const MAX_CLEANUP_ENTRIES: usize = 65_536;
const DEFAULT_LOCAL_DELEGATED_PIDS_MAX: u32 = 256;
const CGROUP_DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(5);
const CGROUP_DRAIN_DEADLINE: Duration = Duration::from_secs(2);

/// Default bounded wait for local developer attempt teardown.
pub const DEFAULT_LOCAL_DEVELOPER_FINISH_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated configuration for single-developer unprivileged local QEMU attempts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalUnprivilegedAttemptHostConfig {
    run_root: PathBuf,
    attempt_namespace: String,
    finish_timeout: Duration,
}

impl LocalUnprivilegedAttemptHostConfig {
    /// Validates one local developer attempt namespace configuration.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] when `run_root` is not
    /// absolute, `attempt_namespace` is empty or contains unsupported
    /// characters, or `finish_timeout` is outside the reviewed bound.
    pub fn new(
        run_root: impl Into<PathBuf>,
        attempt_namespace: impl Into<String>,
        finish_timeout: Duration,
    ) -> Result<Self, QemuVmRealizationError> {
        let run_root = run_root.into();
        let attempt_namespace = attempt_namespace.into();
        if !run_root.is_absolute() {
            return Err(invalid_config(
                "local developer QEMU attempt run root must be an absolute path",
            ));
        }
        if attempt_namespace.is_empty()
            || attempt_namespace.len() > MAX_LOCAL_ATTEMPT_NAMESPACE_BYTES
            || !attempt_namespace
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid_config(
                "local developer attempt namespace must be bounded ASCII alphanumeric, dash, or underscore",
            ));
        }
        if !(MIN_LINUX_QEMU_PROCESS_FINISH_TIMEOUT..=MAX_LINUX_QEMU_PROCESS_FINISH_TIMEOUT)
            .contains(&finish_timeout)
        {
            return Err(invalid_config(
                "local developer process finish timeout is outside the reviewed bound",
            ));
        }
        Ok(Self {
            run_root,
            attempt_namespace,
            finish_timeout,
        })
    }

    /// Returns the disk-backed private attempt root path.
    #[must_use]
    pub fn run_root(&self) -> &Path {
        &self.run_root
    }

    /// Returns the process-local attempt directory namespace prefix.
    #[must_use]
    pub fn attempt_namespace(&self) -> &str {
        &self.attempt_namespace
    }

    /// Returns the bounded normal-finish reap wait.
    #[must_use]
    pub const fn finish_timeout(&self) -> Duration {
        self.finish_timeout
    }
}

/// Allocator for single-developer unprivileged local QEMU attempt owners.
///
/// This allocator mints only
/// [`crate::QemuProcessIsolationTier::LocalDeveloperUnprivileged`] contracts.
/// It cannot construct production-guarded contracts.
#[derive(Debug)]
#[must_use = "the local developer host allocator owns the pinned attempt root"]
pub struct LocalUnprivilegedAttemptHostFactory {
    config: LocalUnprivilegedAttemptHostConfig,
    root_directory: OwnedFd,
    root_identity: DirectoryIdentity,
    next_attempt: u64,
}

impl LocalUnprivilegedAttemptHostFactory {
    /// Creates (if absent), validates, and pins the private disk-backed attempt root.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] when the root is a symlink,
    /// is not owned by the current effective user, or resides on a RAM-backed
    /// filesystem (`tmpfs` / `ramfs`), and
    /// [`QemuVmRealizationError::ExecutorUnavailable`] on host I/O failures.
    pub fn open(
        config: LocalUnprivilegedAttemptHostConfig,
    ) -> Result<Self, QemuVmRealizationError> {
        ensure_private_directory_chain(config.run_root())?;

        let root_directory = open(
            config.run_root(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| {
            io_unavailable("open local developer QEMU attempt root", source.into())
        })?;

        let metadata = fstat(&root_directory).map_err(|source| {
            io_unavailable("inspect local developer QEMU attempt root", source.into())
        })?;
        if FileType::from_raw_mode(metadata.st_mode) != FileType::Directory {
            return Err(invalid_config(
                "local developer QEMU attempt root is not a directory",
            ));
        }
        let current_uid = geteuid().as_raw();
        if metadata.st_uid != current_uid {
            return Err(invalid_config(
                "local developer QEMU attempt root must be owned by the current user",
            ));
        }

        let filesystem = fstatfs(&root_directory).map_err(|source| {
            io_unavailable(
                "inspect local developer QEMU attempt-root filesystem",
                source.into(),
            )
        })?;
        if is_ram_backed_filesystem_type(filesystem.f_type) {
            return Err(invalid_config(
                "local developer QEMU attempt root must reside on disk, never on tmpfs or ramfs",
            ));
        }

        fchmod(&root_directory, Mode::from_bits_truncate(0o700)).map_err(|source| {
            io_unavailable(
                "enforce private 0o700 mode on local developer QEMU attempt root",
                source.into(),
            )
        })?;

        let root_identity = DirectoryIdentity::from_stat(&metadata);
        Ok(Self {
            config,
            root_directory,
            root_identity,
            next_attempt: 0,
        })
    }

    /// Returns the validated configuration.
    #[must_use]
    pub const fn config(&self) -> &LocalUnprivilegedAttemptHostConfig {
        &self.config
    }

    /// Installs one local developer unprivileged attempt owner.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError`] when any ceiling is zero, the
    /// attempt root changed identity, or directory/eventfd creation fails.
    pub fn begin(
        &mut self,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
    ) -> Result<LocalUnprivilegedAttemptHostOwner, QemuVmRealizationError> {
        self.begin_with_checkpoint_root(
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            None,
        )
    }

    /// Installs one local developer unprivileged attempt owner bound to an
    /// authenticated exact checkpoint root.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError`] under the same conditions as
    /// [`Self::begin`].
    pub fn begin_exact_checkpoint(
        &mut self,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
        exact_checkpoint_root: crucible_engine::ContentHash,
    ) -> Result<LocalUnprivilegedAttemptHostOwner, QemuVmRealizationError> {
        self.begin_with_checkpoint_root(
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            Some(exact_checkpoint_root),
        )
    }

    fn begin_with_checkpoint_root(
        &mut self,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
        exact_checkpoint_root: Option<crucible_engine::ContentHash>,
    ) -> Result<LocalUnprivilegedAttemptHostOwner, QemuVmRealizationError> {
        if maximum_vcpus == 0 || maximum_resident_bytes == 0 || maximum_writable_bytes == 0 {
            return Err(invalid_config(
                "local developer QEMU resource ceilings must be nonzero",
            ));
        }

        self.revalidate_root()?;

        let sequence = self.next_attempt;
        self.next_attempt = self.next_attempt.checked_add(1).ok_or_else(|| {
            QemuVmRealizationError::ExecutorUnavailable {
                operation: "allocate local developer QEMU attempt directory",
                message: String::from("attempt sequence counter is exhausted"),
            }
        })?;
        let attempt_name = format!("{}-{sequence:016x}", self.config.attempt_namespace);
        let attempt_path = self.config.run_root.join(&attempt_name);

        mkdirat(
            &self.root_directory,
            &attempt_name,
            Mode::from_bits_truncate(0o700),
        )
        .map_err(|source| {
            io_unavailable(
                "create local developer QEMU attempt directory",
                source.into(),
            )
        })?;
        let attempt_directory = openat(
            &self.root_directory,
            &attempt_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable("pin local developer QEMU attempt directory", source.into())
        })?;
        if let Err(source) = fchmod(&attempt_directory, Mode::from_bits_truncate(0o700)) {
            drop(attempt_directory);
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            return Err(io_unavailable(
                "set 0o700 permissions on local developer QEMU attempt directory",
                source.into(),
            ));
        }
        let attempt_metadata = fstat(&attempt_directory).map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable(
                "inspect local developer QEMU attempt directory",
                source.into(),
            )
        })?;
        let attempt_identity = DirectoryIdentity::from_stat(&attempt_metadata);

        let parent_directory = self.root_directory.try_clone().map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable("duplicate local developer attempt root handle", source)
        })?;

        let cancellation_fanout = Arc::new(QemuCancellationFanout::default());
        let cancellation_event = cancellation_fanout.mint().map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable("create local developer cancellation eventfd", source)
        })?;

        let delegated_cgroup =
            try_create_delegated_user_cgroup(&attempt_name, maximum_resident_bytes);
        let (cgroup_directory, cgroup_procs, retained_cgroup) = match delegated_cgroup {
            Some((dir_fd, procs_fd, cleanup)) => (Some(dir_fd), Some(procs_fd), Some(cleanup)),
            None => (None, None, None),
        };

        let contract = QemuChildProcessContract::new_local_developer_unprivileged(
            cgroup_directory,
            cgroup_procs,
            cancellation_event,
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            exact_checkpoint_root,
        )
        .map_err(|error| {
            if let Some(cleanup) = retained_cgroup.as_ref() {
                cleanup.remove_best_effort();
            }
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            QemuVmRealizationError::Executor {
                operation: "seal local developer QEMU child process contract",
                message: error.to_string(),
            }
        })?
        .with_cancellation_fanout(Arc::clone(&cancellation_fanout));

        Ok(LocalUnprivilegedAttemptHostOwner {
            parent_directory,
            attempt_name,
            attempt_path,
            attempt_directory: Some(attempt_directory),
            attempt_identity,
            contract: Some(contract),
            cancellation_fanout,
            canceled: Arc::new(AtomicBool::new(false)),
            delegated_cgroup: retained_cgroup,
            tracked_children: Vec::new(),
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            finish_timeout: self.config.finish_timeout,
            next_generation: 0,
            terminal: false,
            cleaned_up: false,
        })
    }

    fn revalidate_root(&self) -> Result<(), QemuVmRealizationError> {
        let metadata = fstat(&self.root_directory).map_err(|source| {
            io_unavailable("reinspect local developer QEMU attempt root", source.into())
        })?;
        if DirectoryIdentity::from_stat(&metadata) != self.root_identity {
            return Err(invalid_config(
                "local developer QEMU attempt root identity changed",
            ));
        }
        Ok(())
    }
}

/// Narrow sticky cancellation handle for one local developer QEMU attempt.
#[derive(Clone, Debug)]
pub struct LocalUnprivilegedAttemptCancellationSignal {
    fanout: Arc<QemuCancellationFanout>,
    canceled: Arc<AtomicBool>,
}

impl LocalUnprivilegedAttemptCancellationSignal {
    /// Signals sticky cancellation to every existing and future attempt child.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::ExecutorUnavailable`] when signaling
    /// the attempt's cancellation eventfds fails.
    pub fn signal(&self) -> Result<(), QemuVmRealizationError> {
        self.canceled.store(true, Ordering::Release);
        self.fanout
            .signal()
            .map_err(|source| io_unavailable("signal local developer QEMU cancellation", source))
    }
}

/// Process and disk-directory authority for one single-developer local attempt.
///
/// Teardown strictly kills and reaps every tracked child process before
/// removing the attempt directory.
#[derive(Debug)]
#[must_use = "finish the local developer host owner to reap children and remove the attempt directory"]
pub struct LocalUnprivilegedAttemptHostOwner {
    parent_directory: OwnedFd,
    attempt_name: String,
    attempt_path: PathBuf,
    attempt_directory: Option<OwnedFd>,
    attempt_identity: DirectoryIdentity,
    contract: Option<QemuChildProcessContract>,
    cancellation_fanout: Arc<QemuCancellationFanout>,
    canceled: Arc<AtomicBool>,
    delegated_cgroup: Option<DelegatedUserCgroup>,
    tracked_children: Vec<TrackedLocalChild>,
    maximum_vcpus: u32,
    maximum_resident_bytes: u64,
    maximum_writable_bytes: u64,
    finish_timeout: Duration,
    next_generation: u64,
    terminal: bool,
    cleaned_up: bool,
}

#[derive(Debug)]
struct TrackedLocalChild {
    child: QemuNodeChild,
    pidfd: Option<OwnedFd>,
}

impl TrackedLocalChild {
    fn new(child: QemuNodeChild) -> Self {
        let pidfd = i32::try_from(child.process_id())
            .ok()
            .and_then(Pid::from_raw)
            .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok());
        Self { child, pidfd }
    }

    fn kill_and_reap(&mut self, timeout: Duration) -> Result<(), QemuVmRealizationError> {
        if self.child.reaped() {
            return Ok(());
        }
        if let Some(pidfd) = self.pidfd.as_ref() {
            // ESRCH means the child already exited and is awaiting waitpid.
            match pidfd_send_signal(pidfd, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(_) => {}
            }
        }
        self.child
            .force_kill_and_reap_failed_helper(timeout)
            .map_err(|error| QemuVmRealizationError::ReapQuarantined {
                operation: "reap local developer QEMU child",
                message: error.to_string(),
            })
    }
}

impl LocalUnprivilegedAttemptHostOwner {
    /// Returns the admitted CPU, resident-memory, and aggregate writable-byte ceiling.
    #[must_use]
    pub const fn resource_ceiling(&self) -> (u32, u64, u64) {
        (
            self.maximum_vcpus,
            self.maximum_resident_bytes,
            self.maximum_writable_bytes,
        )
    }

    /// Returns the diagnostic path of this attempt's private run directory.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] after terminal cleanup.
    pub fn run_directory(&self) -> Result<&Path, QemuVmRealizationError> {
        if self.cleaned_up {
            return Err(missing_authority(
                "read local developer QEMU attempt directory",
            ));
        }
        Ok(&self.attempt_path)
    }

    /// Returns the sealed local developer child process contract while active.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] after cancellation or
    /// terminal cleanup closes launch authority.
    pub fn process_contract(&self) -> Result<&QemuChildProcessContract, QemuVmRealizationError> {
        if self.terminal || self.canceled.load(Ordering::Acquire) {
            return Err(missing_authority(
                "lend local developer QEMU child process contract",
            ));
        }
        self.contract
            .as_ref()
            .ok_or_else(|| missing_authority("lend local developer QEMU child process contract"))
    }

    /// Provisions one descriptor-pinned generation directory under this attempt.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError`] when launch admission fails, the
    /// pinned attempt directory changed identity, or generation provisioning fails.
    pub fn prepare_generation_run_directory(
        &mut self,
        requirements: QemuLaunchResourceRequirements,
    ) -> Result<QemuPreparedRunDirectory, QemuVmRealizationError> {
        if self.terminal || self.canceled.load(Ordering::Acquire) {
            return Err(missing_authority(
                "prepare local developer QEMU generation directory",
            ));
        }
        let contract = self.contract.as_ref().ok_or_else(|| {
            missing_authority("prepare local developer QEMU generation directory")
        })?;
        validate_guarded_launch_requirements(requirements, contract).map_err(|error| {
            QemuVmRealizationError::Executor {
                operation: "admit local developer QEMU generation resources",
                message: error.to_string(),
            }
        })?;

        let _ = self.revalidate_attempt_directory()?;
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or_else(|| {
            QemuVmRealizationError::ExecutorUnavailable {
                operation: "allocate local developer QEMU generation directory",
                message: String::from("generation sequence counter is exhausted"),
            }
        })?;
        let attempt_directory = self.attempt_directory.as_ref().ok_or_else(|| {
            missing_authority("prepare local developer QEMU generation directory")
        })?;
        let contract = self.contract.as_ref().ok_or_else(|| {
            missing_authority("prepare local developer QEMU generation directory")
        })?;

        let generation_name = format!("gen-{generation:016x}");
        let generation_path = self.attempt_path.join(&generation_name);

        mkdirat(
            attempt_directory,
            &generation_name,
            Mode::from_bits_truncate(0o700),
        )
        .map_err(|source| {
            io_unavailable(
                "create local developer QEMU generation directory",
                source.into(),
            )
        })?;
        let generation_directory = openat(
            attempt_directory,
            &generation_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| {
            io_unavailable(
                "pin local developer QEMU generation directory",
                source.into(),
            )
        })?;
        fchmod(&generation_directory, Mode::from_bits_truncate(0o700)).map_err(|source| {
            io_unavailable(
                "set 0o700 mode on local developer QEMU generation directory",
                source.into(),
            )
        })?;

        let vmstate = openat(
            &generation_directory,
            crate::DEFAULT_VMSTATE_FILE_NAME,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|source| {
            io_unavailable(
                "provision local developer exact-VMState container",
                source.into(),
            )
        })?;
        fchmod(&vmstate, Mode::from_bits_truncate(0o600)).map_err(|source| {
            io_unavailable(
                "set 0o600 mode on local developer exact-VMState container",
                source.into(),
            )
        })?;

        QemuPreparedRunDirectory::from_admitted_descriptors(
            requirements,
            &generation_path,
            generation_directory,
            vmstate,
            contract,
        )
        .map_err(|error| QemuVmRealizationError::Executor {
            operation: "seal local developer QEMU prepared run directory",
            message: error.to_string(),
        })
    }

    /// Duplicates the narrow sticky process-cancellation capability.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] after terminal cleanup.
    pub fn cancellation_signal(
        &self,
    ) -> Result<LocalUnprivilegedAttemptCancellationSignal, QemuVmRealizationError> {
        if self.terminal {
            return Err(missing_authority(
                "duplicate local developer QEMU cancellation signal",
            ));
        }
        Ok(LocalUnprivilegedAttemptCancellationSignal {
            fanout: Arc::clone(&self.cancellation_fanout),
            canceled: Arc::clone(&self.canceled),
        })
    }

    /// Verifies that the local developer attempt owner remains active and uncanceled.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Canceled`] when canceled or
    /// [`QemuVmRealizationError::Executor`] after terminal cleanup or directory
    /// identity drift.
    pub fn check_operational_boundary(&mut self) -> Result<(), QemuVmRealizationError> {
        if self.terminal {
            return Err(missing_authority(
                "check local developer QEMU operational boundary",
            ));
        }
        if self.canceled.load(Ordering::Acquire) {
            return Err(QemuVmRealizationError::Canceled {
                operation: "local developer QEMU operational boundary",
            });
        }
        let _ = self.revalidate_attempt_directory()?;
        Ok(())
    }

    /// Retains a failed launch's direct child wait handle for reap-before-delete.
    pub fn retain_failed_child(&mut self, child: QemuNodeChild) {
        self.tracked_children.push(TrackedLocalChild::new(child));
    }

    /// Kills and reaps every tracked child, then removes the attempt directory.
    ///
    /// This method enforces strict reap-before-delete: if any tracked child
    /// cannot be reaped within `finish_timeout`, the attempt directory is NOT
    /// removed and [`QemuVmRealizationError::ReapQuarantined`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::ReapQuarantined`] when a tracked child
    /// remains unreaped, or [`QemuVmRealizationError::ExecutorUnavailable`] on
    /// filesystem cleanup errors.
    pub fn finish(&mut self) -> Result<(), QemuVmRealizationError> {
        if self.cleaned_up {
            return Ok(());
        }

        self.terminal = true;
        self.canceled.store(true, Ordering::Release);
        let _ = self.cancellation_fanout.signal();
        self.contract = None;

        self.reap_all_tracked_children()?;
        if let Some(cgroup) = self.delegated_cgroup.as_ref() {
            cgroup.kill_and_drain();
        }

        self.remove_attempt_directory()?;
        if let Some(cgroup) = self.delegated_cgroup.take() {
            cgroup.remove_best_effort();
        }
        self.cleaned_up = true;
        Ok(())
    }

    /// Marks the owner terminal, signals cancellation, and attempts reap-before-delete.
    pub fn quarantine(&mut self) {
        let _ = self.finish();
    }

    fn reap_all_tracked_children(&mut self) -> Result<(), QemuVmRealizationError> {
        let deadline = Instant::now() + self.finish_timeout;
        let mut remaining = Vec::new();
        let mut first_error = None;

        for mut tracked in self.tracked_children.drain(..) {
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            if let Err(error) = tracked.kill_and_reap(budget) {
                first_error.get_or_insert(error);
                remaining.push(tracked);
            }
        }
        self.tracked_children = remaining;

        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }

    fn revalidate_attempt_directory(&self) -> Result<&OwnedFd, QemuVmRealizationError> {
        let directory = self
            .attempt_directory
            .as_ref()
            .ok_or_else(|| missing_authority("inspect local developer QEMU attempt directory"))?;
        let retained = fstat(directory).map_err(|source| {
            io_unavailable(
                "reinspect local developer QEMU attempt directory",
                source.into(),
            )
        })?;
        let named = statat(
            &self.parent_directory,
            &self.attempt_name,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|source| {
            io_unavailable(
                "reinspect named local developer QEMU attempt directory",
                source.into(),
            )
        })?;
        if DirectoryIdentity::from_stat(&retained) != self.attempt_identity
            || DirectoryIdentity::from_stat(&named) != self.attempt_identity
        {
            return Err(invalid_config(
                "local developer QEMU attempt directory identity changed",
            ));
        }
        Ok(directory)
    }

    fn remove_attempt_directory(&mut self) -> Result<(), QemuVmRealizationError> {
        let Some(directory) = self.attempt_directory.take() else {
            return Ok(());
        };
        let retained = fstat(&directory).map_err(|source| {
            io_unavailable(
                "verify local developer QEMU attempt directory before removal",
                source.into(),
            )
        })?;
        let named = statat(
            &self.parent_directory,
            &self.attempt_name,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|source| {
            io_unavailable(
                "verify named local developer QEMU attempt directory before removal",
                source.into(),
            )
        })?;
        if DirectoryIdentity::from_stat(&retained) != self.attempt_identity
            || DirectoryIdentity::from_stat(&named) != self.attempt_identity
        {
            self.attempt_directory = Some(directory);
            return Err(invalid_config(
                "refusing to delete local developer attempt directory after identity change",
            ));
        }

        let mut visited = 0_usize;
        let cleanup_result = remove_directory_contents_bounded(
            &directory,
            self.attempt_identity.device,
            0,
            &mut visited,
        );
        drop(directory);
        cleanup_result?;

        unlinkat(
            &self.parent_directory,
            &self.attempt_name,
            AtFlags::REMOVEDIR,
        )
        .map_err(|source| {
            io_unavailable(
                "remove local developer QEMU attempt directory",
                source.into(),
            )
        })?;
        Ok(())
    }
}

impl Drop for LocalUnprivilegedAttemptHostOwner {
    fn drop(&mut self) {
        if !self.cleaned_up {
            let _ = self.finish();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirectoryIdentity {
    device: u128,
    inode: u128,
}

impl DirectoryIdentity {
    fn from_stat(metadata: &rustix::fs::Stat) -> Self {
        Self {
            device: u128::from(metadata.st_dev),
            inode: u128::from(metadata.st_ino),
        }
    }
}

/// Optional best-effort child cgroup created under the current user's delegated cgroup v2.
#[derive(Debug)]
struct DelegatedUserCgroup {
    path: PathBuf,
}

impl DelegatedUserCgroup {
    fn kill_and_drain(&self) {
        let kill_file = self.path.join("cgroup.kill");
        if fs::write(&kill_file, b"1\n").is_err() {
            self.signal_remaining_pids();
        }

        let procs_file = self.path.join("cgroup.procs");
        let deadline = Instant::now() + CGROUP_DRAIN_DEADLINE;
        while Instant::now() < deadline {
            match fs::read_to_string(&procs_file) {
                Ok(contents) if contents.trim().is_empty() => break,
                Ok(_) => {
                    self.signal_remaining_pids();
                    thread::sleep(CGROUP_DRAIN_POLL_INTERVAL);
                }
                Err(_) => break,
            }
        }
    }

    fn signal_remaining_pids(&self) {
        let Ok(contents) = fs::read_to_string(self.path.join("cgroup.procs")) else {
            return;
        };
        for line in contents.lines() {
            if let Ok(raw_pid) = line.trim().parse::<i32>()
                && let Some(pid) = Pid::from_raw(raw_pid)
                && let Ok(pidfd) = pidfd_open(pid, PidfdFlags::empty())
            {
                let _ = pidfd_send_signal(&pidfd, Signal::KILL);
            }
        }
    }

    fn remove_best_effort(&self) {
        let _ = fs::remove_dir(&self.path);
    }
}

fn try_create_delegated_user_cgroup(
    attempt_name: &str,
    maximum_resident_bytes: u64,
) -> Option<(OwnedFd, OwnedFd, DelegatedUserCgroup)> {
    let parent_path = detect_delegated_user_cgroup_v2_parent()?;
    let child_path = parent_path.join(attempt_name);
    fs::create_dir(&child_path).ok()?;

    let directory = match open(
        &child_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = fs::remove_dir(&child_path);
            return None;
        }
    };
    let filesystem = match fstatfs(&directory) {
        Ok(stat) if stat.f_type == libc::CGROUP2_SUPER_MAGIC => stat,
        _ => {
            drop(directory);
            let _ = fs::remove_dir(&child_path);
            return None;
        }
    };
    let _ = filesystem;

    let procs = match openat(
        &directory,
        "cgroup.procs",
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => {
            drop(directory);
            let _ = fs::remove_dir(&child_path);
            return None;
        }
    };

    // Best-effort memory and pids ceilings if controllers are delegated into the child.
    let _ = fs::write(
        child_path.join("memory.max"),
        format!("{maximum_resident_bytes}\n"),
    );
    let _ = fs::write(
        child_path.join("pids.max"),
        format!("{DEFAULT_LOCAL_DELEGATED_PIDS_MAX}\n"),
    );

    Some((directory, procs, DelegatedUserCgroup { path: child_path }))
}

fn detect_delegated_user_cgroup_v2_parent() -> Option<PathBuf> {
    let cgroup_table = fs::read_to_string("/proc/self/cgroup").ok()?;
    let relative = parse_unified_cgroup_v2_path(&cgroup_table)?;
    let trimmed = relative.trim_start_matches('/');
    let parent = if trimmed.is_empty() {
        PathBuf::from("/sys/fs/cgroup")
    } else {
        Path::new("/sys/fs/cgroup").join(trimmed)
    };

    let parent_fd = open(
        &parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .ok()?;
    let filesystem = fstatfs(&parent_fd).ok()?;
    if filesystem.f_type != libc::CGROUP2_SUPER_MAGIC {
        return None;
    }

    let controllers = fs::read_to_string(parent.join("cgroup.controllers")).ok()?;
    let has_memory = controllers.split_ascii_whitespace().any(|c| c == "memory");
    let has_pids = controllers.split_ascii_whitespace().any(|c| c == "pids");
    if !has_memory || !has_pids {
        return None;
    }

    // Moving a child from the parent cgroup into a child cgroup in pre_exec
    // requires write access to the parent's `cgroup.procs` as well as the child's.
    OpenOptions::new()
        .write(true)
        .open(parent.join("cgroup.procs"))
        .ok()?;

    Some(parent)
}

fn parse_unified_cgroup_v2_path(proc_self_cgroup: &str) -> Option<&str> {
    proc_self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
}

fn ensure_private_directory_chain(path: &Path) -> Result<(), QemuVmRealizationError> {
    if path.exists() {
        return Ok(());
    }
    fs::create_dir_all(path)
        .map_err(|source| io_unavailable("create local developer QEMU attempt root", source))?;
    let opened = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|source| io_unavailable("open created local developer attempt root", source.into()))?;
    fchmod(&opened, Mode::from_bits_truncate(0o700)).map_err(|source| {
        io_unavailable("chmod created local developer attempt root", source.into())
    })
}

const RAMFS_MAGIC: libc::c_long = 0x8584_58f6;

fn is_ram_backed_filesystem_type(f_type: libc::c_long) -> bool {
    f_type == libc::TMPFS_MAGIC || f_type == RAMFS_MAGIC
}

fn remove_directory_contents_bounded(
    directory: &OwnedFd,
    expected_device: u128,
    depth: usize,
    visited: &mut usize,
) -> Result<(), QemuVmRealizationError> {
    if depth > MAX_CLEANUP_DEPTH {
        return Err(invalid_config(
            "local developer QEMU attempt directory exceeded cleanup nesting limit",
        ));
    }

    let reader_fd = openat(
        directory,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|source| {
        io_unavailable(
            "open local developer cleanup directory stream",
            source.into(),
        )
    })?;
    let mut entries = Vec::new();
    let dir = Dir::read_from(&reader_fd).map_err(|source| {
        io_unavailable("read local developer cleanup directory", source.into())
    })?;
    for entry in dir {
        let entry = entry.map_err(|source| {
            io_unavailable("iterate local developer cleanup directory", source.into())
        })?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        *visited = visited.saturating_add(1);
        if *visited > MAX_CLEANUP_ENTRIES {
            return Err(invalid_config(
                "local developer QEMU attempt directory exceeded cleanup entry limit",
            ));
        }
        entries.push(entry.file_name().to_owned());
    }
    drop(reader_fd);

    for name in entries {
        let metadata = match statat(directory, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(metadata) => metadata,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(source) => {
                return Err(io_unavailable(
                    "inspect local developer cleanup entry",
                    source.into(),
                ));
            }
        };
        if u128::from(metadata.st_dev) != expected_device {
            return Err(invalid_config(
                "local developer QEMU cleanup encountered a foreign mount point",
            ));
        }
        if FileType::from_raw_mode(metadata.st_mode) == FileType::Directory {
            let child = openat(
                directory,
                &name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|source| {
                io_unavailable("open local developer cleanup subdirectory", source.into())
            })?;
            remove_directory_contents_bounded(&child, expected_device, depth + 1, visited)?;
            drop(child);
            unlinkat(directory, &name, AtFlags::REMOVEDIR).map_err(|source| {
                io_unavailable("remove local developer cleanup subdirectory", source.into())
            })?;
        } else {
            unlinkat(directory, &name, AtFlags::empty()).map_err(|source| {
                io_unavailable("unlink local developer cleanup entry", source.into())
            })?;
        }
    }

    Ok(())
}

fn invalid_config(message: &str) -> QemuVmRealizationError {
    QemuVmRealizationError::Executor {
        operation: "configure local developer QEMU host",
        message: message.to_owned(),
    }
}

fn missing_authority(operation: &'static str) -> QemuVmRealizationError {
    QemuVmRealizationError::Executor {
        operation,
        message: String::from("local developer QEMU host authority is already terminal"),
    }
}

fn io_unavailable(operation: &'static str, source: io::Error) -> QemuVmRealizationError {
    QemuVmRealizationError::ExecutorUnavailable {
        operation,
        message: source.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};

    use super::*;
    use crate::QemuProcessIsolationTier;
    use crate::linux_cgroup::LinuxQemuCgroupLimits;
    use crate::spawn::{QemuChildCredentials, QemuSpawnError};

    fn disk_backed_tempdir() -> Result<tempfile::TempDir, Box<dyn Error>> {
        let base = std::env::current_dir()?;
        Ok(tempfile::Builder::new()
            .prefix("crucible-local-dev-host-test-")
            .tempdir_in(base)?)
    }

    #[test]
    fn local_developer_factory_mints_unprivileged_contract_and_cleans_up()
    -> Result<(), Box<dyn Error>> {
        let root = disk_backed_tempdir()?;
        let attempt_root = root.path().join("local-attempts");
        let config = LocalUnprivilegedAttemptHostConfig::new(
            &attempt_root,
            "local-unit-test",
            Duration::from_secs(2),
        )?;
        let mut factory = LocalUnprivilegedAttemptHostFactory::open(config)?;

        let root_mode = fs::metadata(&attempt_root)?.permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700);

        let mut owner = factory.begin(2, 512 * 1024 * 1024, 1024 * 1024 * 1024)?;
        assert_eq!(
            owner.resource_ceiling(),
            (2, 512 * 1024 * 1024, 1024 * 1024 * 1024)
        );
        let attempt_path = owner.run_directory()?.to_path_buf();
        assert!(attempt_path.exists());
        assert_eq!(
            fs::metadata(&attempt_path)?.permissions().mode() & 0o777,
            0o700
        );

        let contract = owner.process_contract()?;
        assert_eq!(
            contract.isolation_tier(),
            QemuProcessIsolationTier::LocalDeveloperUnprivileged
        );
        if owner.delegated_cgroup.is_none() {
            assert!(
                contract.duplicate_hot_fork_descriptors().is_err(),
                "hot-fork descriptor duplication must fail closed without cgroup descriptors"
            );
        }

        let requirements = QemuLaunchResourceRequirements::from_vm_shape(64, 1, false);
        let prepared = owner.prepare_generation_run_directory(requirements)?;
        assert!(prepared.path().exists());
        assert!(
            prepared
                .path()
                .join(crate::DEFAULT_VMSTATE_FILE_NAME)
                .is_file()
        );
        drop(prepared);

        owner.finish()?;
        assert!(!attempt_path.exists());
        assert!(owner.process_contract().is_err());
        Ok(())
    }

    #[test]
    fn ram_backed_filesystem_magic_is_rejected() {
        assert!(is_ram_backed_filesystem_type(libc::TMPFS_MAGIC));
        assert!(is_ram_backed_filesystem_type(RAMFS_MAGIC));
        assert!(!is_ram_backed_filesystem_type(libc::EXT4_SUPER_MAGIC));
    }

    #[test]
    fn same_uid_and_root_child_credentials_still_fail_closed() {
        let euid = rustix::process::geteuid().as_raw();
        let egid = rustix::process::getegid().as_raw();

        assert!(matches!(
            QemuChildCredentials::new(euid, egid),
            Err(QemuSpawnError::InvalidChildCredentials { .. })
        ));
        assert!(matches!(
            QemuChildCredentials::new(0, 65_534),
            Err(QemuSpawnError::InvalidChildCredentials { .. })
        ));
        assert!(matches!(
            QemuChildCredentials::new(65_534, 0),
            Err(QemuSpawnError::InvalidChildCredentials { .. })
        ));
    }

    #[test]
    fn production_contract_still_requires_cgroup_v2_descriptors() -> Result<(), Box<dyn Error>> {
        let temp = disk_backed_tempdir()?;
        let fake_dir = open(
            temp.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let fake_procs = open("/dev/null", OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
        let fanout = QemuCancellationFanout::default();
        let event = fanout.mint()?;
        let limits = LinuxQemuCgroupLimits::new(1, 64 * 1024 * 1024, 16)?;

        // Pick non-root credentials distinct from the current supervisor and its supplementary groups.
        let credentials = (60_000_u32..65_000_u32)
            .find_map(|id| QemuChildCredentials::new(id, id).ok())
            .ok_or("no distinct non-root test credential available")?;

        let result = QemuChildProcessContract::new(
            fake_dir,
            fake_procs,
            event,
            limits,
            64 * 1024 * 1024,
            credentials,
            None,
        );
        assert!(
            result.is_err(),
            "ProductionGuarded contract must still reject non-cgroup2 descriptors"
        );
        Ok(())
    }

    #[test]
    fn finish_reaps_retained_child_before_deleting_attempt_directory() -> Result<(), Box<dyn Error>>
    {
        let root = disk_backed_tempdir()?;
        let attempt_root = root.path().join("local-attempts");
        let config = LocalUnprivilegedAttemptHostConfig::new(
            &attempt_root,
            "local-reap-test",
            Duration::from_secs(5),
        )?;
        let mut factory = LocalUnprivilegedAttemptHostFactory::open(config)?;
        let mut owner = factory.begin(1, 64 * 1024 * 1024, 64 * 1024 * 1024)?;
        let attempt_path = owner.run_directory()?.to_path_buf();

        // Spawn a real child that stays alive until SIGKILL.
        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let child_pid = child.id();
        owner.retain_failed_child(QemuNodeChild::new(child));

        assert!(attempt_path.exists());
        owner.finish()?;

        // Child must be completely reaped (not even a zombie) and directory removed.
        assert!(!attempt_path.exists());
        assert!(
            !Path::new(&format!("/proc/{child_pid}")).exists(),
            "retained child pid {child_pid} must be reaped before attempt directory removal"
        );
        Ok(())
    }

    #[test]
    fn parses_unified_cgroup_v2_line() {
        assert_eq!(
            parse_unified_cgroup_v2_path("0::/user.slice/user-1000.slice\n"),
            Some("/user.slice/user-1000.slice")
        );
        assert_eq!(parse_unified_cgroup_v2_path("1:name=systemd:/foo\n"), None);
    }
}
