//! Strictly non-root Linux QEMU attempt host authority.
//!
//! This module provides [`UnprivilegedAttemptHostConfig`],
//! [`UnprivilegedAttemptHostFactory`], [`UnprivilegedAttemptHostOwner`], and
//! [`UnprivilegedAttemptCancellationSignal`] for running QEMU attempts without
//! root privileges, distinct child UID/GID transitions, or an ext4 `prjquota`
//! mount.
//!
//! Security boundary:
//! - Every contract minted by this module carries
//!   [`crate::AttemptIsolationMode::Unprivileged`] and can never construct a
//!   [`crate::AttemptIsolationMode::Guarded`] contract.
//! - Attempt roots are created private (`0o700`) on a disk-backed filesystem
//!   (rejecting `tmpfs` and `ramfs` via `fstatfs`) and pinned by
//!   `(st_dev, st_ino)` descriptors opened with `O_NOFOLLOW`.
//! - When a strict ancestor in the user's delegated cgroup-v2 hierarchy is
//!   owned by the effective UID, already enables `memory` and `pids` in
//!   `cgroup.subtree_control`, and exposes writable `cgroup.procs`, a
//!   descriptor-pinned sibling attempt cgroup is created with both `memory.max`
//!   and `pids.max` enforced. Otherwise cgroup attachment is omitted cleanly
//!   without mutating the user's slice.
//! - Pre-exec enforces `PR_SET_PDEATHSIG = SIGKILL`, `PR_SET_NO_NEW_PRIVS`,
//!   `RLIMIT_FSIZE`, `RLIMIT_CORE = 0`, sticky cancellation eventfd polling,
//!   descriptor-pinned run directories, and Landlock LSM confinement scoped to
//!   the private `0o700` attempt root.
//! - Teardown enforces strict reap-before-delete: tracked children receive
//!   `SIGKILL` via `pidfd_send_signal` and are reaped with `waitpid` before
//!   the attempt directory is removed.

use std::fs::{self, File};
use std::io::{self, Read, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fchmod, fstat, fstatfs, fsync, mkdirat, open, openat,
    statat, unlinkat,
};
use rustix::process::{Pid, PidfdFlags, Signal, getegid, geteuid, pidfd_open, pidfd_send_signal};

use crate::cancellation_fanout::QemuCancellationFanout;
use crate::linux_attempt_process::{
    LinuxQemuHotForkChildProcessAuthority, MAX_LINUX_QEMU_PROCESS_FINISH_TIMEOUT,
    MIN_LINUX_QEMU_PROCESS_FINISH_TIMEOUT, verify_pidfd_process_id,
};
use crate::spawn::{QemuChildProcessContract, validate_guarded_launch_requirements};
use crate::{
    QemuHotForkChildProcessBasis, QemuHotForkChildProcessOwner, QemuLaunchResourceRequirements,
    QemuNodeChannelError, QemuNodeChild, QemuPreparedRunDirectory, QemuVmRealizationError,
    linux_process_identity,
};

const ATTEMPT_COUNTER_HEX_BYTES: usize = 16;
const ATTEMPT_NAME_SEPARATOR_BYTES: usize = 1;
const MAX_UNPRIVILEGED_ATTEMPT_NAME_BYTES: usize = 128;
const MAX_UNPRIVILEGED_ATTEMPT_NAMESPACE_BYTES: usize =
    MAX_UNPRIVILEGED_ATTEMPT_NAME_BYTES - ATTEMPT_NAME_SEPARATOR_BYTES - ATTEMPT_COUNTER_HEX_BYTES;
const MAX_CLEANUP_DEPTH: usize = 32;
const MAX_CLEANUP_ENTRIES: usize = 65_536;
const MAX_CGROUP_ANCESTOR_DEPTH: usize = 32;
const MAX_CGROUP_CONTROL_READ_BYTES: u64 = 16 * 1024;
const CGROUP_DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(5);
const SUPERVISOR_METADATA_DIRECTORY: &str = "supervisor-metadata";
const RAMFS_MAGIC: libc::c_long = 0x8584_58f6;

/// Default bounded wait for unprivileged attempt child reap and teardown.
pub const DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT: Duration = Duration::from_secs(5);

/// Default delegated cgroup `pids.max` and hot-fork child retention limit.
pub const DEFAULT_UNPRIVILEGED_PIDS_MAX: u32 = 256;

/// Default bounded wait to drain processes from a delegated user cgroup on teardown.
pub const DEFAULT_UNPRIVILEGED_CGROUP_DRAIN_DEADLINE: Duration = Duration::from_secs(2);

/// Validated configuration for strictly non-root Linux QEMU attempts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnprivilegedAttemptHostConfig {
    run_root: PathBuf,
    attempt_namespace: String,
    finish_timeout: Duration,
    pids_max: u32,
    cgroup_drain_deadline: Duration,
}

impl UnprivilegedAttemptHostConfig {
    /// Validates one unprivileged attempt namespace configuration.
    ///
    /// Configuration validation completes without touching the filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] when `run_root` is not an
    /// absolute dedicated directory, `attempt_namespace` is empty or contains
    /// unsupported characters, or `finish_timeout` is outside the reviewed
    /// bound.
    pub fn new(
        run_root: impl Into<PathBuf>,
        attempt_namespace: impl Into<String>,
        finish_timeout: Duration,
    ) -> Result<Self, QemuVmRealizationError> {
        let run_root = run_root.into();
        let attempt_namespace = attempt_namespace.into();
        if !run_root.is_absolute() || run_root.parent().is_none() {
            return Err(invalid_config(
                "unprivileged QEMU attempt run root must be an absolute dedicated directory",
            ));
        }
        if attempt_namespace.is_empty()
            || attempt_namespace.len() > MAX_UNPRIVILEGED_ATTEMPT_NAMESPACE_BYTES
            || !attempt_namespace
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid_config(
                "unprivileged attempt namespace must be bounded ASCII alphanumeric, dash, or underscore",
            ));
        }
        if !(MIN_LINUX_QEMU_PROCESS_FINISH_TIMEOUT..=MAX_LINUX_QEMU_PROCESS_FINISH_TIMEOUT)
            .contains(&finish_timeout)
        {
            return Err(invalid_config(
                "unprivileged process finish timeout is outside the supported bound",
            ));
        }
        Ok(Self {
            run_root,
            attempt_namespace,
            finish_timeout,
            pids_max: DEFAULT_UNPRIVILEGED_PIDS_MAX,
            cgroup_drain_deadline: DEFAULT_UNPRIVILEGED_CGROUP_DRAIN_DEADLINE,
        })
    }

    /// Overrides the delegated cgroup `pids.max` and hot-fork child retention ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] when `pids_max` is zero.
    pub fn with_pids_max(mut self, pids_max: u32) -> Result<Self, QemuVmRealizationError> {
        if pids_max == 0 {
            return Err(invalid_config(
                "unprivileged QEMU delegated pids_max must be nonzero",
            ));
        }
        self.pids_max = pids_max;
        Ok(self)
    }

    /// Overrides the bounded wait to drain a delegated cgroup during teardown.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] when `deadline` is zero.
    pub fn with_cgroup_drain_deadline(
        mut self,
        deadline: Duration,
    ) -> Result<Self, QemuVmRealizationError> {
        if deadline.is_zero() {
            return Err(invalid_config(
                "unprivileged QEMU cgroup drain deadline must be nonzero",
            ));
        }
        self.cgroup_drain_deadline = deadline;
        Ok(self)
    }

    /// Returns the dedicated disk-backed attempt run root.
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

    /// Returns the configured delegated cgroup `pids.max` and child retention limit.
    #[must_use]
    pub const fn pids_max(&self) -> u32 {
        self.pids_max
    }

    /// Returns the configured delegated cgroup drain deadline.
    #[must_use]
    pub const fn cgroup_drain_deadline(&self) -> Duration {
        self.cgroup_drain_deadline
    }
}

/// Allocator for strictly non-root Linux QEMU attempt owners.
///
/// This allocator mints only [`crate::AttemptIsolationMode::Unprivileged`]
/// contracts and can never construct guarded root-transitioned contracts.
#[derive(Debug)]
#[must_use = "the unprivileged host allocator owns the pinned attempt root"]
pub struct UnprivilegedAttemptHostFactory {
    config: UnprivilegedAttemptHostConfig,
    root_directory: OwnedFd,
    root_identity: DirectoryIdentity,
    next_attempt: u64,
}

impl UnprivilegedAttemptHostFactory {
    /// Creates (if absent), validates, and pins the private disk-backed attempt root.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] when the root is a symlink,
    /// is not owned by the current effective user, or resides on a RAM-backed
    /// filesystem (`tmpfs` or `ramfs`), and
    /// [`QemuVmRealizationError::ExecutorUnavailable`] on host I/O failures.
    pub fn open(config: UnprivilegedAttemptHostConfig) -> Result<Self, QemuVmRealizationError> {
        ensure_private_directory_chain(config.run_root())?;

        let root_directory = open(
            config.run_root(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| io_unavailable("open unprivileged QEMU attempt root", source.into()))?;

        let metadata = fstat(&root_directory).map_err(|source| {
            io_unavailable("inspect unprivileged QEMU attempt root", source.into())
        })?;
        if FileType::from_raw_mode(metadata.st_mode) != FileType::Directory {
            return Err(invalid_config(
                "unprivileged QEMU attempt root is not a directory",
            ));
        }
        let current_uid = geteuid().as_raw();
        if metadata.st_uid != current_uid {
            return Err(invalid_config(
                "unprivileged QEMU attempt root must be owned by the current user",
            ));
        }

        let filesystem = fstatfs(&root_directory).map_err(|source| {
            io_unavailable(
                "inspect unprivileged QEMU attempt-root filesystem",
                source.into(),
            )
        })?;
        if is_ram_backed_filesystem_type(filesystem.f_type) {
            return Err(invalid_config(
                "unprivileged QEMU attempt root must reside on disk, never on tmpfs or ramfs",
            ));
        }

        fchmod(&root_directory, Mode::from_bits_truncate(0o700)).map_err(|source| {
            io_unavailable(
                "enforce private 0o700 mode on unprivileged QEMU attempt root",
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
    pub const fn config(&self) -> &UnprivilegedAttemptHostConfig {
        &self.config
    }

    /// Installs one unprivileged attempt owner.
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
    ) -> Result<UnprivilegedAttemptHostOwner, QemuVmRealizationError> {
        self.begin_with_checkpoint_root(
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            None,
        )
    }

    /// Installs one unprivileged attempt owner bound to an authenticated exact
    /// checkpoint root.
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
    ) -> Result<UnprivilegedAttemptHostOwner, QemuVmRealizationError> {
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
    ) -> Result<UnprivilegedAttemptHostOwner, QemuVmRealizationError> {
        if maximum_vcpus == 0 || maximum_resident_bytes == 0 || maximum_writable_bytes == 0 {
            return Err(invalid_config(
                "unprivileged QEMU resource ceilings must be nonzero",
            ));
        }

        self.revalidate_root()?;

        let sequence = self.next_attempt;
        self.next_attempt = self.next_attempt.checked_add(1).ok_or_else(|| {
            QemuVmRealizationError::ExecutorUnavailable {
                operation: "allocate unprivileged QEMU attempt directory",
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
            io_unavailable("create unprivileged QEMU attempt directory", source.into())
        })?;

        let attempt_directory = openat(
            &self.root_directory,
            &attempt_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable("pin unprivileged QEMU attempt directory", source.into())
        })?;
        if let Err(source) = fchmod(&attempt_directory, Mode::from_bits_truncate(0o700)) {
            drop(attempt_directory);
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            return Err(io_unavailable(
                "set 0o700 permissions on unprivileged QEMU attempt directory",
                source.into(),
            ));
        }
        let attempt_metadata = fstat(&attempt_directory).map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable("inspect unprivileged QEMU attempt directory", source.into())
        })?;
        let attempt_identity = DirectoryIdentity::from_stat(&attempt_metadata);

        let parent_directory = self.root_directory.try_clone().map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable("duplicate unprivileged attempt root handle", source)
        })?;
        // Pin Landlock to the private 0o700 attempt root (`self.root_directory`)
        // rather than a single attempt subdirectory: retained hot-fork template
        // QEMUs copy child-private VMState and overlay files into sibling
        // attempt directories via `/proc/self/fd/<N>`, and forked child QEMUs
        // inherit the source template's Landlock ruleset.
        let landlock_rw_root = self.root_directory.try_clone().map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable(
                "duplicate unprivileged Landlock attempt root handle",
                source,
            )
        })?;

        let cancellation_fanout = Arc::new(QemuCancellationFanout::default());
        let cancellation_event = cancellation_fanout.mint().map_err(|source| {
            let _ = unlinkat(&self.root_directory, &attempt_name, AtFlags::REMOVEDIR);
            io_unavailable("create unprivileged cancellation eventfd", source)
        })?;

        let delegated_cgroup = try_create_delegated_user_cgroup(
            &attempt_name,
            maximum_resident_bytes,
            self.config.pids_max,
            self.config.cgroup_drain_deadline,
        );
        let (cgroup_directory, cgroup_procs, retained_cgroup) = match delegated_cgroup {
            Some((dir_fd, procs_fd, cleanup)) => (Some(dir_fd), Some(procs_fd), Some(cleanup)),
            None => (None, None, None),
        };

        let contract = QemuChildProcessContract::new_unprivileged(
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
                operation: "seal unprivileged QEMU child process contract",
                message: error.to_string(),
            }
        })?
        .with_cancellation_fanout(Arc::clone(&cancellation_fanout))
        .with_landlock_rw_root(landlock_rw_root);

        Ok(UnprivilegedAttemptHostOwner {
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
            hot_fork_children_retained: 0,
            tracked_hot_fork_pidfds: Vec::new(),
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            pids_max: self.config.pids_max,
            finish_timeout: self.config.finish_timeout,
            next_generation: 0,
            terminal: false,
            cleaned_up: false,
        })
    }

    fn revalidate_root(&self) -> Result<(), QemuVmRealizationError> {
        let metadata = fstat(&self.root_directory).map_err(|source| {
            io_unavailable("reinspect unprivileged QEMU attempt root", source.into())
        })?;
        if DirectoryIdentity::from_stat(&metadata) != self.root_identity {
            return Err(invalid_config(
                "unprivileged QEMU attempt root identity changed",
            ));
        }
        Ok(())
    }
}

/// Narrow sticky cancellation handle for one unprivileged QEMU attempt.
#[derive(Clone, Debug)]
pub struct UnprivilegedAttemptCancellationSignal {
    fanout: Arc<QemuCancellationFanout>,
    canceled: Arc<AtomicBool>,
}

impl UnprivilegedAttemptCancellationSignal {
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
            .map_err(|source| io_unavailable("signal unprivileged QEMU cancellation", source))
    }
}

/// Process and disk-directory authority for one strictly non-root attempt.
///
/// Teardown strictly kills and reaps every tracked child process before
/// removing the attempt directory.
#[derive(Debug)]
#[must_use = "finish the unprivileged host owner to reap children and remove the attempt directory"]
pub struct UnprivilegedAttemptHostOwner {
    parent_directory: OwnedFd,
    attempt_name: String,
    attempt_path: PathBuf,
    attempt_directory: Option<OwnedFd>,
    attempt_identity: DirectoryIdentity,
    contract: Option<QemuChildProcessContract>,
    cancellation_fanout: Arc<QemuCancellationFanout>,
    canceled: Arc<AtomicBool>,
    delegated_cgroup: Option<DelegatedUserCgroup>,
    tracked_children: Vec<TrackedUnprivilegedChild>,
    hot_fork_children_retained: u32,
    tracked_hot_fork_pidfds: Vec<OwnedFd>,
    maximum_vcpus: u32,
    maximum_resident_bytes: u64,
    maximum_writable_bytes: u64,
    pids_max: u32,
    finish_timeout: Duration,
    next_generation: u64,
    terminal: bool,
    cleaned_up: bool,
}

#[derive(Debug)]
struct TrackedUnprivilegedChild {
    child: QemuNodeChild,
    pidfd: Option<OwnedFd>,
}

impl TrackedUnprivilegedChild {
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
                operation: "reap unprivileged QEMU child",
                message: error.to_string(),
            })
    }
}

impl UnprivilegedAttemptHostOwner {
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
                "read unprivileged QEMU attempt directory",
            ));
        }
        Ok(&self.attempt_path)
    }

    /// Seals the private attempt root and creates a supervisor metadata directory.
    ///
    /// Mirrors [`crate::LinuxQemuAttemptHostOwner::seal_supervisor_workspace`] so
    /// retained observation workspaces work identically under unprivileged host
    /// isolation. The attempt root remains private (`0o700`) and owned by the
    /// effective user.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError`] when the owner is terminal, directory
    /// identity drifted, or metadata directory creation/verification fails.
    pub fn seal_supervisor_workspace(&mut self) -> Result<PathBuf, QemuVmRealizationError> {
        if self.terminal || self.cleaned_up || self.canceled.load(Ordering::Acquire) {
            return Err(missing_authority(
                "seal unprivileged QEMU attempt workspace",
            ));
        }

        let directory = self.revalidate_attempt_directory()?;
        fchmod(directory, Mode::from_bits_truncate(0o700)).map_err(|source| {
            io_unavailable("enforce unprivileged workspace mode", source.into())
        })?;
        fsync(directory).map_err(|source| {
            io_unavailable("synchronize unprivileged workspace", source.into())
        })?;

        let metadata_path = self.attempt_path.join(SUPERVISOR_METADATA_DIRECTORY);
        mkdirat(
            directory,
            SUPERVISOR_METADATA_DIRECTORY,
            Mode::from_bits_truncate(0o700),
        )
        .map_err(|source| {
            io_unavailable(
                "create unprivileged workspace metadata directory",
                source.into(),
            )
        })?;
        let metadata_dir = openat(
            directory,
            SUPERVISOR_METADATA_DIRECTORY,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| {
            io_unavailable(
                "open unprivileged workspace metadata directory",
                source.into(),
            )
        })?;
        fchmod(&metadata_dir, Mode::from_bits_truncate(0o700)).map_err(|source| {
            io_unavailable("set unprivileged workspace metadata mode", source.into())
        })?;
        fsync(&metadata_dir).map_err(|source| {
            io_unavailable("synchronize unprivileged workspace metadata", source.into())
        })?;

        let stat = fstat(&metadata_dir).map_err(|source| {
            io_unavailable("inspect unprivileged workspace metadata", source.into())
        })?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
            || stat.st_uid != geteuid().as_raw()
            || stat.st_gid != getegid().as_raw()
            || stat.st_mode & 0o777 != 0o700
        {
            return Err(invalid_config(
                "unprivileged workspace metadata directory policy did not verify",
            ));
        }
        fsync(directory).map_err(|source| {
            io_unavailable("synchronize unprivileged workspace", source.into())
        })?;

        Ok(metadata_path)
    }

    /// Returns the sealed unprivileged child process contract while active.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Executor`] after cancellation or
    /// terminal cleanup closes launch authority.
    pub fn process_contract(&self) -> Result<&QemuChildProcessContract, QemuVmRealizationError> {
        if self.terminal || self.canceled.load(Ordering::Acquire) {
            return Err(missing_authority(
                "lend unprivileged QEMU child process contract",
            ));
        }
        self.contract
            .as_ref()
            .ok_or_else(|| missing_authority("lend unprivileged QEMU child process contract"))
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
                "prepare unprivileged QEMU generation directory",
            ));
        }
        let contract = self
            .contract
            .as_ref()
            .ok_or_else(|| missing_authority("prepare unprivileged QEMU generation directory"))?;
        validate_guarded_launch_requirements(requirements, contract).map_err(|error| {
            QemuVmRealizationError::Executor {
                operation: "admit unprivileged QEMU generation resources",
                message: error.to_string(),
            }
        })?;

        let _ = self.revalidate_attempt_directory()?;
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or_else(|| {
            QemuVmRealizationError::ExecutorUnavailable {
                operation: "allocate unprivileged QEMU generation directory",
                message: String::from("generation sequence counter is exhausted"),
            }
        })?;
        let attempt_directory = self
            .attempt_directory
            .as_ref()
            .ok_or_else(|| missing_authority("prepare unprivileged QEMU generation directory"))?;
        let contract = self
            .contract
            .as_ref()
            .ok_or_else(|| missing_authority("prepare unprivileged QEMU generation directory"))?;

        let generation_name = format!("gen-{generation:016x}");
        let generation_path = self.attempt_path.join(&generation_name);

        mkdirat(
            attempt_directory,
            &generation_name,
            Mode::from_bits_truncate(0o700),
        )
        .map_err(|source| {
            io_unavailable(
                "create unprivileged QEMU generation directory",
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
            io_unavailable("pin unprivileged QEMU generation directory", source.into())
        })?;
        fchmod(&generation_directory, Mode::from_bits_truncate(0o700)).map_err(|source| {
            io_unavailable(
                "set 0o700 mode on unprivileged QEMU generation directory",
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
                "provision unprivileged exact-VMState container",
                source.into(),
            )
        })?;
        fchmod(&vmstate, Mode::from_bits_truncate(0o600)).map_err(|source| {
            io_unavailable(
                "set 0o600 mode on unprivileged exact-VMState container",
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
            operation: "seal unprivileged QEMU prepared run directory",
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
    ) -> Result<UnprivilegedAttemptCancellationSignal, QemuVmRealizationError> {
        if self.terminal {
            return Err(missing_authority(
                "duplicate unprivileged QEMU cancellation signal",
            ));
        }
        Ok(UnprivilegedAttemptCancellationSignal {
            fanout: Arc::clone(&self.cancellation_fanout),
            canceled: Arc::clone(&self.canceled),
        })
    }

    /// Verifies that the unprivileged attempt owner remains active and uncanceled.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError::Canceled`] when canceled or
    /// [`QemuVmRealizationError::Executor`] after terminal cleanup or directory
    /// identity drift.
    pub fn check_operational_boundary(&mut self) -> Result<(), QemuVmRealizationError> {
        if self.terminal {
            return Err(missing_authority(
                "check unprivileged QEMU operational boundary",
            ));
        }
        if self.canceled.load(Ordering::Acquire) {
            return Err(QemuVmRealizationError::Canceled {
                operation: "unprivileged QEMU operational boundary",
            });
        }
        let _ = self.revalidate_attempt_directory()?;
        Ok(())
    }

    /// Retains a failed launch's direct child wait handle for reap-before-delete.
    pub fn retain_failed_child(&mut self, child: QemuNodeChild) {
        self.tracked_children
            .push(TrackedUnprivilegedChild::new(child));
    }

    /// Kills and reaps every tracked child, then removes the attempt directory.
    ///
    /// Enforces strict reap-before-delete: if any tracked child cannot be reaped
    /// within `finish_timeout`, the attempt directory is NOT removed and
    /// [`QemuVmRealizationError::ReapQuarantined`] is returned.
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

        let mut remaining_hot_fork = Vec::new();
        for pidfd in self.tracked_hot_fork_pidfds.drain(..) {
            if let Err(error) = kill_and_wait_pidfd_exit(&pidfd, deadline) {
                first_error.get_or_insert(error);
                remaining_hot_fork.push(pidfd);
            }
        }
        self.tracked_hot_fork_pidfds = remaining_hot_fork;

        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }

    fn revalidate_attempt_directory(&self) -> Result<&OwnedFd, QemuVmRealizationError> {
        let directory = self
            .attempt_directory
            .as_ref()
            .ok_or_else(|| missing_authority("inspect unprivileged QEMU attempt directory"))?;
        let retained = fstat(directory).map_err(|source| {
            io_unavailable(
                "reinspect unprivileged QEMU attempt directory",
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
                "reinspect named unprivileged QEMU attempt directory",
                source.into(),
            )
        })?;
        if DirectoryIdentity::from_stat(&retained) != self.attempt_identity
            || DirectoryIdentity::from_stat(&named) != self.attempt_identity
        {
            return Err(invalid_config(
                "unprivileged QEMU attempt directory identity changed",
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
                "reinspect unprivileged QEMU attempt directory",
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
                "reinspect named unprivileged QEMU attempt directory",
                source.into(),
            )
        })?;
        if DirectoryIdentity::from_stat(&retained) != self.attempt_identity
            || DirectoryIdentity::from_stat(&named) != self.attempt_identity
        {
            self.attempt_directory = Some(directory);
            return Err(invalid_config(
                "refusing to delete unprivileged attempt directory after identity change",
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
            io_unavailable("remove unprivileged QEMU attempt directory", source.into())
        })?;
        Ok(())
    }
}

impl Drop for UnprivilegedAttemptHostOwner {
    fn drop(&mut self) {
        if !self.cleaned_up {
            let _ = self.finish();
        }
    }
}

impl QemuHotForkChildProcessOwner for UnprivilegedAttemptHostOwner {
    type Authority = LinuxQemuHotForkChildProcessAuthority;

    fn retain_hot_fork_child(
        &mut self,
        basis: QemuHotForkChildProcessBasis,
    ) -> Result<Self::Authority, QemuNodeChannelError> {
        if self.terminal || self.cleaned_up || self.canceled.load(Ordering::Acquire) {
            return Err(QemuNodeChannelError::new(
                "retain forked child process",
                "unprivileged attempt host authority is terminal or canceled",
            ));
        }
        if self.hot_fork_children_retained >= self.pids_max {
            return Err(QemuNodeChannelError::new(
                "retain forked child process",
                "unprivileged attempt host exhausted its bounded hot-fork child slots",
            ));
        }

        let child_pid = basis.child_process_id();
        let source_pid = basis.source_process_id();
        let raw_process_id = i32::try_from(child_pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| {
                QemuNodeChannelError::new(
                    "retain forked child process",
                    "hot-fork child PID is outside the supported Linux range",
                )
            })?;
        let pidfd = pidfd_open(raw_process_id, PidfdFlags::empty()).map_err(|source| {
            QemuNodeChannelError::new(
                "retain forked child process",
                format!("open pidfd for hot-fork child: {source}"),
            )
        })?;
        verify_pidfd_process_id(&pidfd, child_pid)?;

        let identity = linux_process_identity(child_pid)
            .map_err(|source| {
                QemuNodeChannelError::new(
                    "retain forked child process",
                    format!("inspect hot-fork child process identity: {source}"),
                )
            })?
            .ok_or_else(|| {
                QemuNodeChannelError::new(
                    "retain forked child process",
                    "hot-fork child exited before identity authentication",
                )
            })?;

        verify_child_parent_and_executable(child_pid, source_pid)?;
        if let Some(cgroup) = self.delegated_cgroup.as_ref() {
            verify_pid_in_delegated_cgroup(cgroup, child_pid)?;
        }
        // Re-verify the pidfd after `/proc` and cgroup reads to close PID-reuse races.
        verify_pidfd_process_id(&pidfd, child_pid)?;

        let tracked_pidfd = pidfd.try_clone().map_err(|source| {
            QemuNodeChannelError::new(
                "retain forked child process",
                format!("duplicate hot-fork child pidfd for teardown tracking: {source}"),
            )
        })?;
        self.hot_fork_children_retained = self
            .hot_fork_children_retained
            .checked_add(1)
            .ok_or_else(|| {
                QemuNodeChannelError::new(
                    "retain forked child process",
                    "unprivileged hot-fork child accounting overflowed",
                )
            })?;
        self.tracked_hot_fork_pidfds.push(tracked_pidfd);
        Ok(LinuxQemuHotForkChildProcessAuthority::from_authenticated_parts(basis, identity, pidfd))
    }
}

fn verify_child_parent_and_executable(
    child_pid: u32,
    source_pid: u32,
) -> Result<(), QemuNodeChannelError> {
    let stat = fs::read_to_string(format!("/proc/{child_pid}/stat")).map_err(|source| {
        QemuNodeChannelError::new(
            "retain forked child process",
            format!("read /proc/{child_pid}/stat: {source}"),
        )
    })?;
    let suffix = stat
        .rsplit_once(") ")
        .map(|(_, suffix)| suffix)
        .ok_or_else(|| {
            QemuNodeChannelError::new(
                "retain forked child process",
                format!("malformed /proc/{child_pid}/stat"),
            )
        })?;
    let observed_ppid = suffix
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| {
            QemuNodeChannelError::new(
                "retain forked child process",
                format!("missing parent PID in /proc/{child_pid}/stat"),
            )
        })?;
    if observed_ppid != source_pid {
        return Err(QemuNodeChannelError::new(
            "retain forked child process",
            format!(
                "hot-fork child parent PID {observed_ppid} does not match source PID {source_pid}"
            ),
        ));
    }

    let child_exe = fs::metadata(format!("/proc/{child_pid}/exe")).map_err(|source| {
        QemuNodeChannelError::new(
            "retain forked child process",
            format!("inspect /proc/{child_pid}/exe: {source}"),
        )
    })?;
    let source_exe = fs::metadata(format!("/proc/{source_pid}/exe")).map_err(|source| {
        QemuNodeChannelError::new(
            "retain forked child process",
            format!("inspect /proc/{source_pid}/exe: {source}"),
        )
    })?;
    if child_exe.dev() != source_exe.dev() || child_exe.ino() != source_exe.ino() {
        return Err(QemuNodeChannelError::new(
            "retain forked child process",
            "hot-fork child executable identity does not match source QEMU executable",
        ));
    }
    Ok(())
}

fn verify_pid_in_delegated_cgroup(
    cgroup: &DelegatedUserCgroup,
    child_pid: u32,
) -> Result<(), QemuNodeChannelError> {
    let procs = read_cgroup_control_at(&cgroup.directory, "cgroup.procs").map_err(|source| {
        QemuNodeChannelError::new(
            "retain forked child process",
            format!("read delegated attempt cgroup.procs: {source}"),
        )
    })?;
    let present = procs
        .lines()
        .any(|line| line.trim().parse::<u32>().ok() == Some(child_pid));
    if !present {
        return Err(QemuNodeChannelError::new(
            "retain forked child process",
            format!("hot-fork child PID {child_pid} is absent from delegated attempt cgroup"),
        ));
    }
    Ok(())
}

fn kill_and_wait_pidfd_exit(
    pidfd: &OwnedFd,
    deadline: Instant,
) -> Result<(), QemuVmRealizationError> {
    match pidfd_send_signal(pidfd, Signal::KILL) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => {}
        Err(source) => {
            return Err(QemuVmRealizationError::ReapQuarantined {
                operation: "signal unprivileged hot-fork child",
                message: source.to_string(),
            });
        }
    }

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX);
        let mut descriptor = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `descriptor` points to a single valid `libc::pollfd` for the
        // duration of the blocking `poll` syscall on the live owned `pidfd`.
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(QemuVmRealizationError::ReapQuarantined {
                operation: "wait for unprivileged hot-fork child exit",
                message: error.to_string(),
            });
        }
        if ready > 0 {
            if (descriptor.revents & libc::POLLNVAL) != 0 {
                return Err(QemuVmRealizationError::ReapQuarantined {
                    operation: "wait for unprivileged hot-fork child exit",
                    message: String::from("tracked hot-fork pidfd became invalid"),
                });
            }
            if (descriptor.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(QemuVmRealizationError::ReapQuarantined {
                operation: "wait for unprivileged hot-fork child exit",
                message: String::from("tracked hot-fork child did not exit within finish timeout"),
            });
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

/// Optional best-effort sibling cgroup created under a delegated cgroup-v2 ancestor.
///
/// Every operation is pinned by directory descriptors so raw path TOCTOU races
/// cannot redirect cleanup or signaling.
#[derive(Debug)]
struct DelegatedUserCgroup {
    parent_directory: OwnedFd,
    directory: OwnedFd,
    name: String,
    drain_deadline: Duration,
}

impl DelegatedUserCgroup {
    fn kill_and_drain(&self) {
        if write_cgroup_control_at(&self.directory, "cgroup.kill", b"1\n").is_err() {
            self.signal_remaining_pids();
        }

        let deadline = Instant::now() + self.drain_deadline;
        while Instant::now() < deadline {
            match read_cgroup_control_at(&self.directory, "cgroup.procs") {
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
        let Ok(contents) = read_cgroup_control_at(&self.directory, "cgroup.procs") else {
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
        let _ = unlinkat(&self.parent_directory, &self.name, AtFlags::REMOVEDIR);
    }
}

fn try_create_delegated_user_cgroup(
    attempt_name: &str,
    maximum_resident_bytes: u64,
    pids_max: u32,
    drain_deadline: Duration,
) -> Option<(OwnedFd, OwnedFd, DelegatedUserCgroup)> {
    let parent_directory = detect_delegated_user_cgroup_v2_parent()?;
    mkdirat(
        &parent_directory,
        attempt_name,
        Mode::from_bits_truncate(0o700),
    )
    .ok()?;

    let cleanup_on_failure = || {
        let _ = unlinkat(&parent_directory, attempt_name, AtFlags::REMOVEDIR);
    };

    let directory = match openat(
        &parent_directory,
        attempt_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => {
            cleanup_on_failure();
            return None;
        }
    };

    match fstatfs(&directory) {
        Ok(stat) if stat.f_type == libc::CGROUP2_SUPER_MAGIC => {}
        _ => {
            drop(directory);
            cleanup_on_failure();
            return None;
        }
    }

    let controllers = match read_cgroup_control_at(&directory, "cgroup.controllers") {
        Ok(contents) => contents,
        Err(_) => {
            drop(directory);
            cleanup_on_failure();
            return None;
        }
    };
    if !has_memory_and_pids_controllers(&controllers) {
        drop(directory);
        cleanup_on_failure();
        return None;
    }

    let memory_value = format!("{maximum_resident_bytes}\n");
    let pids_value = format!("{pids_max}\n");
    if write_cgroup_control_at(&directory, "memory.max", memory_value.as_bytes()).is_err()
        || write_cgroup_control_at(&directory, "pids.max", pids_value.as_bytes()).is_err()
    {
        drop(directory);
        cleanup_on_failure();
        return None;
    }

    let procs = match openat(
        &directory,
        "cgroup.procs",
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => {
            drop(directory);
            cleanup_on_failure();
            return None;
        }
    };

    let retained_directory = match directory.try_clone() {
        Ok(fd) => fd,
        Err(_) => {
            drop(procs);
            drop(directory);
            cleanup_on_failure();
            return None;
        }
    };

    let cleanup = DelegatedUserCgroup {
        parent_directory,
        directory: retained_directory,
        name: attempt_name.to_owned(),
        drain_deadline,
    };
    Some((directory, procs, cleanup))
}

/// Finds a writable delegated cgroup-v2 strict ancestor with `memory` and `pids`
/// already enabled in `cgroup.subtree_control`.
///
/// Cgroup v2's "no internal processes" rule forbids enabling controllers on a
/// populated leaf cgroup (such as the supervisor's own cgroup). Walking strict
/// ancestors starting from `self_cgroup.parent()` avoids mutating the user's
/// shared slice while finding a valid sibling parent when systemd or a user
/// manager has delegated one.
fn detect_delegated_user_cgroup_v2_parent() -> Option<OwnedFd> {
    let cgroup_table = fs::read_to_string("/proc/self/cgroup").ok()?;
    let relative = parse_unified_cgroup_v2_path(&cgroup_table)?;
    let self_cgroup = unified_cgroup_v2_mount_path(relative);

    let leaf_fd = open(
        &self_cgroup,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .ok()?;
    if fstatfs(&leaf_fd).ok()?.f_type != libc::CGROUP2_SUPER_MAGIC {
        return None;
    }
    let leaf_type = read_cgroup_control_at(&leaf_fd, "cgroup.type").ok()?;
    if leaf_type.trim() != "domain" {
        return None;
    }

    let current_uid = geteuid().as_raw();
    for candidate in strict_cgroup_v2_ancestors(relative) {
        let Ok(ancestor_fd) = open(
            &candidate,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) else {
            continue;
        };
        let Ok(filesystem) = fstatfs(&ancestor_fd) else {
            continue;
        };
        if filesystem.f_type != libc::CGROUP2_SUPER_MAGIC {
            continue;
        }
        let Ok(metadata) = fstat(&ancestor_fd) else {
            continue;
        };
        if metadata.st_uid != current_uid {
            continue;
        }
        let Ok(subtree_control) = read_cgroup_control_at(&ancestor_fd, "cgroup.subtree_control")
        else {
            continue;
        };
        if !has_memory_and_pids_controllers(&subtree_control) {
            continue;
        }
        // Moving a child from `self_cgroup` into a sibling under `ancestor`
        // requires write permission on the common ancestor's `cgroup.procs`.
        if openat(
            &ancestor_fd,
            "cgroup.procs",
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .is_err()
        {
            continue;
        }
        return Some(ancestor_fd);
    }

    None
}

fn unified_cgroup_v2_mount_path(relative: &str) -> PathBuf {
    let trimmed = relative.trim_start_matches('/');
    if trimmed.is_empty() {
        PathBuf::from("/sys/fs/cgroup")
    } else {
        Path::new("/sys/fs/cgroup").join(trimmed)
    }
}

/// Computes strict cgroup-v2 ancestor paths above `relative`, stopping before
/// `/sys/fs/cgroup` and bounded to [`MAX_CGROUP_ANCESTOR_DEPTH`].
fn strict_cgroup_v2_ancestors(relative: &str) -> Vec<PathBuf> {
    let mount_root = Path::new("/sys/fs/cgroup");
    let leaf = unified_cgroup_v2_mount_path(relative);
    if leaf == mount_root || !leaf.starts_with(mount_root) {
        return Vec::new();
    }
    let mut ancestors = Vec::new();
    let mut current = leaf.parent();
    while let Some(candidate) = current {
        if candidate == mount_root
            || !candidate.starts_with(mount_root)
            || ancestors.len() >= MAX_CGROUP_ANCESTOR_DEPTH
        {
            break;
        }
        ancestors.push(candidate.to_path_buf());
        current = candidate.parent();
    }
    ancestors
}

fn has_memory_and_pids_controllers(contents: &str) -> bool {
    let mut has_memory = false;
    let mut has_pids = false;
    for token in contents.split_ascii_whitespace() {
        if token == "memory" {
            has_memory = true;
        } else if token == "pids" {
            has_pids = true;
        }
    }
    has_memory && has_pids
}

fn read_cgroup_control_at(directory: &OwnedFd, file_name: &str) -> io::Result<String> {
    let fd = openat(
        directory,
        file_name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let mut file = File::from(fd);
    let mut contents = String::new();
    (&mut file)
        .take(MAX_CGROUP_CONTROL_READ_BYTES)
        .read_to_string(&mut contents)?;
    Ok(contents)
}

fn write_cgroup_control_at(directory: &OwnedFd, file_name: &str, value: &[u8]) -> io::Result<()> {
    let fd = openat(
        directory,
        file_name,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let mut file = File::from(fd);
    file.write_all(value)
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
        .map_err(|source| io_unavailable("create unprivileged QEMU attempt root", source))?;
    let opened = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|source| io_unavailable("open created unprivileged attempt root", source.into()))?;
    fchmod(&opened, Mode::from_bits_truncate(0o700))
        .map_err(|source| io_unavailable("chmod created unprivileged attempt root", source.into()))
}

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
            "unprivileged QEMU attempt directory exceeded cleanup nesting limit",
        ));
    }

    let reader_fd = openat(
        directory,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|source| {
        io_unavailable("open unprivileged cleanup directory stream", source.into())
    })?;
    let mut entries = Vec::new();
    let dir = Dir::read_from(&reader_fd)
        .map_err(|source| io_unavailable("read unprivileged cleanup directory", source.into()))?;
    for entry in dir {
        let entry = entry.map_err(|source| {
            io_unavailable("iterate unprivileged cleanup directory", source.into())
        })?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        *visited = visited.saturating_add(1);
        if *visited > MAX_CLEANUP_ENTRIES {
            return Err(invalid_config(
                "unprivileged QEMU attempt directory exceeded cleanup entry limit",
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
                    "inspect unprivileged cleanup entry",
                    source.into(),
                ));
            }
        };
        if u128::from(metadata.st_dev) != expected_device {
            return Err(invalid_config(
                "unprivileged QEMU cleanup encountered a foreign mount point",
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
                io_unavailable("open unprivileged cleanup subdirectory", source.into())
            })?;
            remove_directory_contents_bounded(&child, expected_device, depth + 1, visited)?;
            drop(child);
            unlinkat(directory, &name, AtFlags::REMOVEDIR).map_err(|source| {
                io_unavailable("remove unprivileged cleanup subdirectory", source.into())
            })?;
        } else {
            unlinkat(directory, &name, AtFlags::empty()).map_err(|source| {
                io_unavailable("remove unprivileged cleanup file", source.into())
            })?;
        }
    }
    Ok(())
}

fn invalid_config(message: &'static str) -> QemuVmRealizationError {
    QemuVmRealizationError::Executor {
        operation: "configure unprivileged QEMU attempt host",
        message: String::from(message),
    }
}

fn missing_authority(operation: &'static str) -> QemuVmRealizationError {
    QemuVmRealizationError::Executor {
        operation,
        message: String::from("unprivileged attempt host authority is terminal"),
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
    use std::process::{Command, Stdio};

    use super::*;
    use crate::AttemptIsolationMode;
    use crate::linux_cgroup::LinuxQemuCgroupLimits;
    use crate::spawn::{QemuChildCredentials, QemuSpawnError};

    fn is_disk_backed_dir(path: &Path) -> bool {
        let Ok(fd) = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return false;
        };
        let Ok(stat) = fstatfs(&fd) else {
            return false;
        };
        !is_ram_backed_filesystem_type(stat.f_type)
    }

    fn disk_backed_tempdir() -> Result<tempfile::TempDir, Box<dyn Error>> {
        let mut candidates = Vec::new();
        if let Some(tmpdir) = std::env::var_os("TMPDIR") {
            candidates.push(PathBuf::from(tmpdir));
        }
        candidates.push(PathBuf::from("/var/tmp"));
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd);
        }

        for parent in candidates {
            if is_disk_backed_dir(&parent) {
                return Ok(tempfile::Builder::new()
                    .prefix("crucible-unpriv-host-")
                    .tempdir_in(parent)?);
            }
        }
        Err("no disk-backed temporary directory available for unprivileged host test".into())
    }

    #[test]
    fn config_rejects_invalid_roots_namespaces_and_timeouts() {
        assert!(
            UnprivilegedAttemptHostConfig::new(
                "relative/path",
                "ok-ns",
                DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
            )
            .is_err()
        );
        assert!(
            UnprivilegedAttemptHostConfig::new("/", "ok-ns", DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT)
                .is_err()
        );
        assert!(
            UnprivilegedAttemptHostConfig::new(
                "/var/tmp/crucible-test",
                "",
                DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
            )
            .is_err()
        );
        assert!(
            UnprivilegedAttemptHostConfig::new(
                "/var/tmp/crucible-test",
                "bad/namespace",
                DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
            )
            .is_err()
        );
        assert!(
            UnprivilegedAttemptHostConfig::new(
                "/var/tmp/crucible-test",
                "ok-ns",
                Duration::from_millis(0),
            )
            .is_err()
        );
    }

    #[test]
    fn unprivileged_factory_creates_private_attempt_seals_workspace_and_cleans_up()
    -> Result<(), Box<dyn Error>> {
        let root = disk_backed_tempdir()?;
        let attempt_root = root.path().join("unprivileged-attempts");
        let config = UnprivilegedAttemptHostConfig::new(
            &attempt_root,
            "unpriv-lifecycle-test",
            DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
        )?;
        let mut factory = UnprivilegedAttemptHostFactory::open(config)?;
        let mut owner = factory.begin(2, 128 * 1024 * 1024, 1024 * 1024 * 1024)?;

        let attempt_path = owner.run_directory()?.to_path_buf();
        assert_eq!(fs::metadata(&attempt_path)?.mode() & 0o777, 0o700);

        let metadata_dir = owner.seal_supervisor_workspace()?;
        assert!(metadata_dir.is_dir());
        assert_eq!(fs::metadata(&metadata_dir)?.mode() & 0o777, 0o700);

        let contract = owner.process_contract()?;
        assert_eq!(
            contract.isolation_mode(),
            AttemptIsolationMode::Unprivileged
        );
        if owner.delegated_cgroup.is_none() {
            let (cgroup_pair, _cancel) = contract.duplicate_hot_fork_descriptors()?;
            assert!(
                cgroup_pair.is_none(),
                "unprivileged hot-fork descriptor duplication without delegated cgroup must return None"
            );
        } else {
            let (cgroup_pair, _cancel) = contract.duplicate_hot_fork_descriptors()?;
            assert!(
                cgroup_pair.is_some(),
                "unprivileged hot-fork descriptor duplication with delegated cgroup must return Some"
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
    fn guarded_contract_still_requires_cgroup_v2_descriptors() -> Result<(), Box<dyn Error>> {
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
            "Guarded contract must still reject non-cgroup2 descriptors"
        );
        Ok(())
    }

    #[test]
    fn finish_reaps_retained_child_before_deleting_attempt_directory() -> Result<(), Box<dyn Error>>
    {
        let root = disk_backed_tempdir()?;
        let attempt_root = root.path().join("unprivileged-attempts");
        let config = UnprivilegedAttemptHostConfig::new(
            &attempt_root,
            "unpriv-reap-test",
            DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
        )?;
        let mut factory = UnprivilegedAttemptHostFactory::open(config)?;
        let mut owner = factory.begin(1, 64 * 1024 * 1024, 64 * 1024 * 1024)?;
        let attempt_path = owner.run_directory()?.to_path_buf();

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

    #[test]
    fn cgroup_v2_ancestor_walk_excludes_leaf_and_mount_root() {
        let ancestors = strict_cgroup_v2_ancestors(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/crucible.scope",
        );
        assert_eq!(
            ancestors,
            vec![
                PathBuf::from(
                    "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice"
                ),
                PathBuf::from("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service"),
                PathBuf::from("/sys/fs/cgroup/user.slice/user-1000.slice"),
                PathBuf::from("/sys/fs/cgroup/user.slice"),
            ]
        );
        assert!(strict_cgroup_v2_ancestors("/").is_empty());
        assert!(strict_cgroup_v2_ancestors("/single").is_empty());

        let deep = format!(
            "/{}",
            (0..40)
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        assert_eq!(
            strict_cgroup_v2_ancestors(&deep).len(),
            MAX_CGROUP_ANCESTOR_DEPTH
        );
    }

    fn test_hot_fork_request() -> crate::QmpHotForkRequest {
        crate::QmpHotForkRequest::for_test(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
    }

    #[test]
    fn retain_hot_fork_child_helper_process() {
        if std::env::var_os("CRUCIBLE_UNPRIV_HOT_FORK_CHILD_HELPER").is_none() {
            return;
        }
        thread::sleep(Duration::from_secs(60));
    }

    #[test]
    fn retain_hot_fork_child_rejects_dead_mismatched_source_and_foreign_exe()
    -> Result<(), Box<dyn Error>> {
        let root = disk_backed_tempdir()?;
        let attempt_root = root.path().join("unprivileged-attempts");
        let config = UnprivilegedAttemptHostConfig::new(
            &attempt_root,
            "unpriv-hfork-reject",
            DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
        )?;
        let mut factory = UnprivilegedAttemptHostFactory::open(config)?;
        let mut owner = factory.begin(1, 64 * 1024 * 1024, 64 * 1024 * 1024)?;

        let mut exited = Command::new("true").spawn()?;
        let dead_pid = exited.id();
        exited.wait()?;
        let dead_basis = QemuHotForkChildProcessBasis::for_test(
            std::process::id(),
            dead_pid,
            test_hot_fork_request(),
        );
        assert!(owner.retain_hot_fork_child(dead_basis).is_err());

        let mut foreign = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let foreign_pid = foreign.id();

        let wrong_source_basis =
            QemuHotForkChildProcessBasis::for_test(1, foreign_pid, test_hot_fork_request());
        assert!(owner.retain_hot_fork_child(wrong_source_basis).is_err());

        let foreign_exe_basis = QemuHotForkChildProcessBasis::for_test(
            std::process::id(),
            foreign_pid,
            test_hot_fork_request(),
        );
        assert!(owner.retain_hot_fork_child(foreign_exe_basis).is_err());

        let _ = foreign.kill();
        let _ = foreign.wait();
        assert_eq!(owner.hot_fork_children_retained, 0);
        assert!(owner.tracked_hot_fork_pidfds.is_empty());
        owner.finish()?;
        Ok(())
    }

    #[test]
    fn retain_hot_fork_child_accepts_matching_child_and_kills_via_pidfd_before_dir_removal()
    -> Result<(), Box<dyn Error>> {
        use std::os::unix::process::ExitStatusExt as _;

        let root = disk_backed_tempdir()?;
        let attempt_root = root.path().join("unprivileged-attempts");
        let config = UnprivilegedAttemptHostConfig::new(
            &attempt_root,
            "unpriv-hfork-accept",
            DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
        )?;
        let mut factory = UnprivilegedAttemptHostFactory::open(config)?;
        let mut owner = factory.begin(1, 64 * 1024 * 1024, 64 * 1024 * 1024)?;
        let attempt_path = owner.run_directory()?.to_path_buf();

        let mut child = Command::new(std::env::current_exe()?)
            .env("CRUCIBLE_UNPRIV_HOT_FORK_CHILD_HELPER", "1")
            .args([
                "--exact",
                "unprivileged_attempt_host::tests::retain_hot_fork_child_helper_process",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let child_pid = child.id();

        if let Some(cgroup) = owner.delegated_cgroup.as_ref() {
            write_cgroup_control_at(
                &cgroup.directory,
                "cgroup.procs",
                format!("{child_pid}\n").as_bytes(),
            )?;
        }

        let basis = QemuHotForkChildProcessBasis::for_test(
            std::process::id(),
            child_pid,
            test_hot_fork_request(),
        );
        let authority = owner.retain_hot_fork_child(basis)?;
        assert_eq!(authority.basis(), basis);
        assert_eq!(authority.identity().process_id, child_pid);
        assert_eq!(owner.hot_fork_children_retained, 1);
        assert_eq!(owner.tracked_hot_fork_pidfds.len(), 1);

        assert!(attempt_path.exists());
        owner.finish()?;
        assert!(!attempt_path.exists());
        assert!(owner.tracked_hot_fork_pidfds.is_empty());

        let status = child.wait()?;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        drop(authority);
        Ok(())
    }

    #[test]
    fn unprivileged_config_defaults_and_overrides_pids_and_drain_deadline()
    -> Result<(), Box<dyn Error>> {
        let base = UnprivilegedAttemptHostConfig::new(
            "/var/tmp/crucible-unpriv-limits",
            "unpriv-limits",
            DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT,
        )?;
        assert_eq!(base.pids_max(), DEFAULT_UNPRIVILEGED_PIDS_MAX);
        assert_eq!(
            base.cgroup_drain_deadline(),
            DEFAULT_UNPRIVILEGED_CGROUP_DRAIN_DEADLINE
        );

        let custom = base
            .clone()
            .with_pids_max(512)?
            .with_cgroup_drain_deadline(Duration::from_secs(7))?;
        assert_eq!(custom.pids_max(), 512);
        assert_eq!(custom.cgroup_drain_deadline(), Duration::from_secs(7));

        assert!(base.clone().with_pids_max(0).is_err());
        assert!(base.with_cgroup_drain_deadline(Duration::ZERO).is_err());
        Ok(())
    }
}
