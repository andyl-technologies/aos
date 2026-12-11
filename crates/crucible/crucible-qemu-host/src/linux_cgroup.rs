//! Linux cgroup-v2 authority for attempt-contained QEMU processes.
//!
//! This module owns the privileged host boundary that turns an operator-
//! delegated cgroup directory into the sealed pre-exec contract consumed by
//! [`crate::spawn_prepared_qemu_child_with_fds_in_directory_guarded`]. It does
//! so through pinned parent/child directory descriptors rather than trusting a
//! mutable path after creation. Every production child contract also requires
//! a non-root user and group distinct from every supervisor credential; the
//! pre-exec path clears supplementary groups and installs those IDs after
//! cgroup attachment. One attempt owner now composes normal watcher completion,
//! direct-child retention, and nondroppable quarantine transfer. Raw control
//! and cleanup types remain crate-internal; [`crate::LinuxQemuAttemptProcessFactory`]
//! exposes only the sealed process facade required by daemon composition. The
//! process facade does not own aggregate quota, campaign semantics, VMState, or
//! QEMU/plugin code.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, flock, fstat, fstatfs, mkdirat, open, openat, unlinkat,
};
use thiserror::Error;

use crate::cancellation_fanout::{QemuCancellationFanout, write_eventfd};
use crate::ram_policy::RamPolicy;
use crate::spawn::{QemuChildCredentials, QemuChildProcessContract};
use crate::{QemuNodeChild, QemuProcessIdentity, linux_process_identity};

mod attempt_owner;
mod quarantine;
mod sysfs;
mod watcher;

use sysfs::*;
pub(crate) use watcher::LinuxQemuCgroupCancellationSignal;
pub use watcher::{LinuxQemuCgroupControl, LinuxQemuCgroupWatcher};
#[cfg(test)]
use watcher::{LinuxQemuCgroupWatcherAttempt, run_cgroup_watcher_attempt};

pub(crate) use attempt_owner::{
    LinuxQemuAttemptProcessOwner, LinuxQemuAttemptProcessOwnerError,
    LinuxQemuAttemptProcessOwnerStatus,
};

const CPU_PERIOD_MICROS: u64 = 100_000;
const MAX_CGROUP_CONTROL_BYTES: u64 = 4096;
const CGROUP_KILL_INTERVAL: Duration = Duration::from_millis(10);
const WATCHER_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const WATCHER_NOT_STARTED: u8 = 0;
const WATCHER_RUNNING: u8 = 1;
const WATCHER_TERMINAL: u8 = 2;
const REQUIRED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

/// Maximum task count accepted by the local QEMU cgroup authority.
pub const MAX_LINUX_QEMU_CGROUP_TASKS: u32 = 65_536;

/// Exact cgroup-v2 ceilings installed for one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxQemuCgroupLimits {
    maximum_vcpus: u32,
    maximum_resident_bytes: u64,
    maximum_tasks: u32,
    soft_resident_bytes: Option<u64>,
    swap_max_bytes: u64,
}

impl LinuxQemuCgroupLimits {
    /// Builds nonzero CPU-rate, resident-memory, and task ceilings with swap
    /// disabled (`memory.swap.max = 0`).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::InvalidLimit`] when any ceiling is zero
    /// or the cgroup CPU quota cannot be represented.
    pub fn new(
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_tasks: u32,
    ) -> Result<Self, LinuxQemuCgroupError> {
        if maximum_vcpus == 0
            || maximum_resident_bytes == 0
            || maximum_tasks == 0
            || maximum_tasks > MAX_LINUX_QEMU_CGROUP_TASKS
        {
            return Err(LinuxQemuCgroupError::InvalidLimit);
        }
        u64::from(maximum_vcpus)
            .checked_mul(CPU_PERIOD_MICROS)
            .ok_or(LinuxQemuCgroupError::InvalidLimit)?;
        Ok(Self {
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_tasks,
            soft_resident_bytes: None,
            swap_max_bytes: 0,
        })
    }

    /// Derives cgroup-v2 CPU, resident-memory, soft-reclaim, swap, and task
    /// ceilings from an explicit [`RamPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::InvalidLimit`] when `maximum_vcpus` or
    /// `maximum_tasks` is outside the supported checked range.
    pub fn from_ram_policy(
        maximum_vcpus: u32,
        maximum_tasks: u32,
        policy: &RamPolicy,
    ) -> Result<Self, LinuxQemuCgroupError> {
        Self::new(
            maximum_vcpus,
            policy.per_vm_hard_limit_bytes(),
            maximum_tasks,
        )?
        .with_soft_resident_bytes(policy.per_vm_soft_limit_bytes())
        .map(|limits| limits.with_swap_max_bytes(policy.swap_mode().swap_max_bytes()))
    }

    /// Configures an explicit cgroup-v2 `memory.swap.max` ceiling in bytes.
    #[must_use]
    pub const fn with_swap_max_bytes(mut self, swap_max_bytes: u64) -> Self {
        self.swap_max_bytes = swap_max_bytes;
        self
    }

    /// Configures an optional cgroup-v2 `memory.high` soft reclaim ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::InvalidLimit`] when `soft_resident_bytes`
    /// is zero or exceeds `maximum_resident_bytes`.
    pub const fn with_soft_resident_bytes(
        mut self,
        soft_resident_bytes: u64,
    ) -> Result<Self, LinuxQemuCgroupError> {
        if soft_resident_bytes == 0 || soft_resident_bytes > self.maximum_resident_bytes {
            return Err(LinuxQemuCgroupError::InvalidLimit);
        }
        self.soft_resident_bytes = Some(soft_resident_bytes);
        Ok(self)
    }

    /// Formats the exact `memory.max` control string written to cgroup v2.
    #[must_use]
    pub fn memory_max_control(self) -> String {
        format!("{}\n", self.maximum_resident_bytes)
    }

    /// Formats the optional `memory.high` control string written to cgroup v2.
    #[must_use]
    pub fn memory_high_control(self) -> Option<String> {
        self.soft_resident_bytes.map(|bytes| format!("{bytes}\n"))
    }

    /// Formats the exact `memory.swap.max` control string written to cgroup v2.
    #[must_use]
    pub fn memory_swap_max_control(self) -> String {
        format!("{}\n", self.swap_max_bytes)
    }

    fn cpu_max(self) -> Result<String, LinuxQemuCgroupError> {
        let quota = u64::from(self.maximum_vcpus)
            .checked_mul(CPU_PERIOD_MICROS)
            .ok_or(LinuxQemuCgroupError::InvalidLimit)?;
        Ok(format!("{quota} {CPU_PERIOD_MICROS}\n"))
    }

    pub(crate) const fn maximum_vcpus(self) -> u32 {
        self.maximum_vcpus
    }

    pub(crate) const fn maximum_resident_bytes(self) -> u64 {
        self.maximum_resident_bytes
    }
}

/// Failure while constructing or operating one QEMU attempt cgroup.
#[derive(Debug, Error)]
pub enum LinuxQemuCgroupError {
    /// A limit was zero or outside the supported checked range.
    #[error("QEMU cgroup limits must be nonzero and representable")]
    InvalidLimit,
    /// The cgroup name was empty, reserved, or path-like.
    #[error("QEMU cgroup name is not a stable single path component: {name}")]
    InvalidName {
        /// Rejected operator-provided name.
        name: String,
    },
    /// The delegated parent does not expose every required controller.
    #[error("delegated cgroup is missing required controller `{controller}`")]
    MissingController {
        /// Missing cgroup-v2 controller name.
        controller: &'static str,
    },
    /// The delegated directory is not on the unified cgroup-v2 filesystem.
    #[error("delegated QEMU cgroup root is not cgroup v2: {path}")]
    NotCgroupV2 {
        /// Rejected delegated root.
        path: PathBuf,
    },
    /// Another supervisor already owns the delegated cgroup namespace.
    #[error("delegated QEMU cgroup root is already locked: {path}")]
    NamespaceLocked {
        /// Contended delegated root.
        path: PathBuf,
    },
    /// A cgroup-v2 filesystem operation failed.
    #[error("{operation} failed for {path}: {source}")]
    Io {
        /// Stable operation label.
        operation: &'static str,
        /// Affected cgroup path.
        path: PathBuf,
        /// Underlying host error.
        source: io::Error,
    },
    /// The exact process generation is absent from this cgroup.
    #[error("QEMU process generation is not an exact member of {path}")]
    ProcessMembership {
        /// Attempt cgroup path.
        path: PathBuf,
    },
    /// The named child no longer identifies the pinned cgroup directory.
    #[error("QEMU cgroup path no longer names the pinned directory: {path}")]
    DirectoryIdentity {
        /// Attempt cgroup path.
        path: PathBuf,
    },
    /// This attempt already created its one persistent watcher.
    #[error("QEMU cgroup watcher is already started: {path}")]
    WatcherAlreadyStarted {
        /// Attempt cgroup path.
        path: PathBuf,
    },
    /// This attempt has no live watcher or has already entered terminal closure.
    #[error("QEMU cgroup watcher is not running: {path}")]
    WatcherNotRunning {
        /// Attempt cgroup path.
        path: PathBuf,
    },
    /// A controller did not retain the exact installed value.
    #[error("QEMU cgroup control {path} retained `{actual}` instead of `{expected}`")]
    ControlValue {
        /// Affected cgroup control file.
        path: PathBuf,
        /// Exact value requested by the authority.
        expected: String,
        /// Value read back from the kernel.
        actual: String,
    },
    /// The cgroup event file was not canonical or complete.
    #[error("QEMU cgroup events are invalid for {path}: {message}")]
    InvalidEvents {
        /// Attempt cgroup path.
        path: PathBuf,
        /// Stable parse diagnostic.
        message: String,
    },
}

/// Failed cgroup creation with optional ownership of the incomplete child.
#[derive(Debug, Error)]
#[error("failed to create QEMU cgroup: {source}")]
#[must_use = "recover and release any incomplete cgroup authority"]
pub struct LinuxQemuCgroupCreateError {
    source: LinuxQemuCgroupError,
    cleanup: Option<Box<LinuxQemuCgroupCleanupAuthority>>,
}

impl LinuxQemuCgroupCreateError {
    fn without_cleanup(source: LinuxQemuCgroupError) -> Self {
        Self {
            source,
            cleanup: None,
        }
    }

    fn with_cleanup(
        source: LinuxQemuCgroupError,
        cleanup: LinuxQemuCgroupCleanupAuthority,
    ) -> Self {
        Self {
            source,
            cleanup: Some(Box::new(cleanup)),
        }
    }

    /// Returns the setup failure without consuming retained cleanup authority.
    #[must_use]
    pub const fn source_error(&self) -> &LinuxQemuCgroupError {
        &self.source
    }

    /// Recovers ownership of the incomplete child when creation reached mkdir.
    #[must_use]
    pub fn into_cleanup_authority(self) -> Option<LinuxQemuCgroupCleanupAuthority> {
        self.cleanup.map(|cleanup| *cleanup)
    }
}

/// Exclusive cleanup authority for a created but incompletely configured child.
#[derive(Debug)]
#[must_use = "the incomplete cgroup must be removed or transferred to quarantine"]
pub struct LinuxQemuCgroupCleanupAuthority {
    path: PathBuf,
    parent_directory: OwnedFd,
    name: String,
    directory: Option<OwnedFd>,
}

impl LinuxQemuCgroupCleanupAuthority {
    fn pin_directory(&mut self) -> Result<(), LinuxQemuCgroupError> {
        if self.directory.is_none() {
            self.directory = Some(open_directory_at(
                &self.parent_directory,
                &self.name,
                &self.path,
            )?);
        }
        Ok(())
    }
}

/// Failed cgroup removal that retains the complete supervision authority.
#[derive(Debug, Error)]
#[error("failed to release QEMU cgroup: {source}")]
pub struct LinuxQemuCgroupReleaseError {
    group: Box<LinuxQemuCgroup>,
    source: LinuxQemuCgroupError,
}

impl LinuxQemuCgroupReleaseError {
    /// Recovers the complete cgroup authority for kill, reap, or retry.
    pub fn into_group(self) -> LinuxQemuCgroup {
        *self.group
    }
}

/// Exclusive authority over one operator-delegated cgroup-v2 namespace.
#[derive(Debug)]
#[must_use = "the namespace lock must outlive every attempt cgroup"]
pub struct LinuxQemuCgroupRoot {
    path: PathBuf,
    directory: OwnedFd,
}

impl LinuxQemuCgroupRoot {
    /// Opens, validates, and exclusively locks a delegated cgroup-v2 root.
    ///
    /// Every conforming supervisor that can mutate the delegated namespace
    /// must acquire this advisory lock. The operator must not grant a separate
    /// non-cooperating writer access to the same root. A process forked while
    /// an owner was live can retain the close-on-exec descriptor until it
    /// reaches `exec`; a replacement supervisor may therefore observe a short,
    /// fail-closed [`LinuxQemuCgroupError::NamespaceLocked`] transition after
    /// the prior owner drops its final Rust authority.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError`] when the directory is not unified
    /// cgroup v2, required controllers are not delegated, or another owner
    /// already holds the namespace lock.
    pub fn acquire(path: impl AsRef<Path>) -> Result<Self, LinuxQemuCgroupError> {
        let path = path.as_ref();
        let directory = open_directory(path, "open delegated cgroup root")?;
        validate_cgroup_v2(&directory, path)?;
        validate_delegated_controllers(&directory, path)?;
        lock_namespace(&directory, path)?;
        Ok(Self {
            path: path.to_owned(),
            directory,
        })
    }

    /// Creates and configures one attempt child below this exclusive root.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupCreateError`] when the name is unsafe, the child
    /// already exists, or any limit/control file cannot be installed exactly.
    /// Once the child directory exists, the error retains cleanup authority so
    /// the caller can kill, quarantine, or remove the incomplete cgroup.
    pub fn create(
        &mut self,
        name: impl Into<String>,
        limits: LinuxQemuCgroupLimits,
    ) -> Result<LinuxQemuCgroup, LinuxQemuCgroupCreateError> {
        let name = name.into();
        validate_cgroup_name(&name).map_err(LinuxQemuCgroupCreateError::without_cleanup)?;
        let path = self.path.join(&name);
        let parent_directory = duplicate_fd(
            self.directory.as_raw_fd(),
            "retain delegated cgroup namespace lock",
            &path,
        )
        .map_err(LinuxQemuCgroupCreateError::without_cleanup)?;
        mkdirat(
            &self.directory,
            name.as_str(),
            Mode::from_bits_truncate(0o700),
        )
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "create QEMU attempt cgroup",
            path: path.clone(),
            source: source.into(),
        })
        .map_err(LinuxQemuCgroupCreateError::without_cleanup)?;

        let mut cleanup = LinuxQemuCgroupCleanupAuthority {
            path: path.clone(),
            parent_directory,
            name,
            directory: None,
        };
        let directory =
            match open_directory_at(&cleanup.parent_directory, &cleanup.name, &cleanup.path) {
                Ok(directory) => directory,
                Err(source) => {
                    return Err(LinuxQemuCgroupCreateError::with_cleanup(source, cleanup));
                }
            };
        cleanup.directory = Some(directory);
        match LinuxQemuCgroup::open_configured(cleanup, limits) {
            Ok(group) => Ok(group),
            Err((source, cleanup)) => {
                Err(LinuxQemuCgroupCreateError::with_cleanup(source, *cleanup))
            }
        }
    }
}

/// One configured, operator-delegated cgroup for a QEMU attempt.
#[derive(Debug)]
#[must_use = "the cgroup authority must be released or transferred to quarantine"]
pub struct LinuxQemuCgroup {
    path: PathBuf,
    parent_directory: OwnedFd,
    name: String,
    limits: LinuxQemuCgroupLimits,
    control: LinuxQemuCgroupControl,
}

impl LinuxQemuCgroup {
    fn open_configured(
        mut cleanup: LinuxQemuCgroupCleanupAuthority,
        limits: LinuxQemuCgroupLimits,
    ) -> Result<Self, (LinuxQemuCgroupError, Box<LinuxQemuCgroupCleanupAuthority>)> {
        if let Err(source) = cleanup.pin_directory() {
            return Err((source, Box::new(cleanup)));
        }
        let path = cleanup.path.clone();
        let configured = (|| {
            let directory = cleanup
                .directory
                .as_ref()
                .ok_or_else(|| LinuxQemuCgroupError::DirectoryIdentity { path: path.clone() })?;
            write_control(directory, &path, "cpu.max", limits.cpu_max()?.as_bytes())?;
            write_control(
                directory,
                &path,
                "memory.max",
                limits.memory_max_control().as_bytes(),
            )?;
            if let Some(memory_high) = limits.memory_high_control() {
                write_control(directory, &path, "memory.high", memory_high.as_bytes())?;
            }
            write_control(
                directory,
                &path,
                "memory.swap.max",
                limits.memory_swap_max_control().as_bytes(),
            )?;
            write_control(
                directory,
                &path,
                "pids.max",
                format!("{}\n", limits.maximum_tasks).as_bytes(),
            )?;
            let cgroup_events =
                open_control(directory, &path, "cgroup.events", ControlAccess::Read)?;
            let cgroup_kill = open_control(directory, &path, "cgroup.kill", ControlAccess::Write)?;
            let cancellation_event = create_cancellation_eventfd(&path)?;
            let control_parent_directory = duplicate_fd(
                cleanup.parent_directory.as_raw_fd(),
                "retain QEMU cgroup namespace lock for control",
                &path,
            )?;
            Ok((
                cgroup_events,
                cgroup_kill,
                cancellation_event,
                control_parent_directory,
            ))
        })();
        let (cgroup_events, cgroup_kill, cancellation_event, control_parent_directory) =
            match configured {
                Ok(configured) => configured,
                Err(source) => return Err((source, Box::new(cleanup))),
            };
        let directory = match cleanup.directory.take() {
            Some(directory) => directory,
            None => {
                return Err((
                    LinuxQemuCgroupError::DirectoryIdentity {
                        path: cleanup.path.clone(),
                    },
                    Box::new(cleanup),
                ));
            }
        };
        let name = cleanup.name;
        Ok(Self {
            path: cleanup.path.clone(),
            parent_directory: cleanup.parent_directory,
            name: name.clone(),
            limits,
            control: LinuxQemuCgroupControl {
                parent_directory: control_parent_directory,
                name,
                directory,
                cancellation_event,
                cancellation_fanout: Arc::default(),
                cgroup_kill,
                cgroup_events,
                path: cleanup.path,
                watcher_state: Arc::new(AtomicU8::new(WATCHER_NOT_STARTED)),
            },
        })
    }

    /// Duplicates cancellation/kill authority for the supervisor watcher.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError`] when descriptors cannot be duplicated.
    pub fn control(&self) -> Result<LinuxQemuCgroupControl, LinuxQemuCgroupError> {
        self.control.try_clone()
    }

    /// Starts the one persistent cancellation watcher over duplicated authority.
    ///
    /// Child contracts can be minted only while this watcher is running. Its
    /// worker retries ordinary control failures at the fixed 10 ms kill cadence
    /// and parks without re-entry after a caught invariant panic.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError::WatcherAlreadyStarted`] after the one
    /// attempt-owned watcher has been created. Descriptor duplication or worker
    /// startup failures leave the one-shot capability available for retry.
    pub fn start_watcher(&mut self) -> Result<LinuxQemuCgroupWatcher, LinuxQemuCgroupError> {
        LinuxQemuCgroupWatcher::start(self.control()?)
    }

    /// Mints one unforgeable child-side containment contract.
    ///
    /// `maximum_writable_bytes` is both the admitted aggregate writable-byte
    /// ceiling checked against the launch profile and a conservative per-file
    /// `RLIMIT_FSIZE` backstop. The concrete attempt store must still enforce
    /// that aggregate filesystem quota across every writable artifact.
    /// `child_user_id` and `child_group_id` must be non-root and distinct from
    /// every real, effective, saved, or supplementary supervisor identity.
    /// Guarded pre-exec clears supplementary groups and switches all real,
    /// effective, and saved IDs after cgroup attachment.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError`] when the watcher is not running, the
    /// child credentials overlap the supervisor, descriptors cannot be
    /// duplicated, or the sealed contract rejects their provenance.
    pub(crate) fn child_process_contract(
        &self,
        maximum_writable_bytes: u64,
        child_user_id: libc::uid_t,
        child_group_id: libc::gid_t,
        exact_checkpoint_root: Option<crucible_engine::ContentHash>,
    ) -> Result<QemuChildProcessContract, LinuxQemuCgroupError> {
        if self.control.watcher_state.load(Ordering::Acquire) != WATCHER_RUNNING {
            return Err(LinuxQemuCgroupError::WatcherNotRunning {
                path: self.path.clone(),
            });
        }
        let cgroup_procs = open_control(
            &self.control.directory,
            &self.path,
            "cgroup.procs",
            ControlAccess::Write,
        )?
        .into();
        let cancellation_event = duplicate_fd(
            self.control.cancellation_event.as_raw_fd(),
            "duplicate QEMU cancellation eventfd",
            &self.path,
        )?;
        let credentials =
            QemuChildCredentials::new(child_user_id, child_group_id).map_err(|source| {
                LinuxQemuCgroupError::Io {
                    operation: "validate QEMU child credentials",
                    path: self.path.clone(),
                    source: io::Error::new(io::ErrorKind::InvalidInput, source),
                }
            })?;
        if self.control.watcher_state.load(Ordering::Acquire) != WATCHER_RUNNING {
            return Err(LinuxQemuCgroupError::WatcherNotRunning {
                path: self.path.clone(),
            });
        }
        QemuChildProcessContract::new(
            duplicate_fd(
                self.control.directory.as_raw_fd(),
                "duplicate QEMU cgroup directory for child contract",
                &self.path,
            )?,
            cgroup_procs,
            cancellation_event,
            self.limits,
            maximum_writable_bytes,
            credentials,
            exact_checkpoint_root,
        )
        .map(|contract| {
            contract.with_cancellation_fanout(Arc::clone(&self.control.cancellation_fanout))
        })
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "seal QEMU child process contract",
            path: self.path.clone(),
            source: io::Error::new(io::ErrorKind::InvalidInput, source),
        })
    }

    /// Proves that `process` is live and is an exact member of this cgroup.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError`] when process identity changed or its PID
    /// is absent from the authoritative `cgroup.procs` membership set.
    fn verify_process_member(
        &mut self,
        process: &QemuProcessIdentity,
    ) -> Result<(), LinuxQemuCgroupError> {
        if !process_identity_matches(process, &self.path)? {
            return Err(LinuxQemuCgroupError::ProcessMembership {
                path: self.path.clone(),
            });
        }
        let mut cgroup_procs = open_control(
            &self.control.directory,
            &self.path,
            "cgroup.procs",
            ControlAccess::Read,
        )?;
        if !contains_member_pid(
            &mut cgroup_procs,
            &self.path,
            process.process_id,
            self.limits.maximum_tasks,
        )? {
            return Err(LinuxQemuCgroupError::ProcessMembership {
                path: self.path.clone(),
            });
        }
        if !process_identity_matches(process, &self.path)? {
            return Err(LinuxQemuCgroupError::ProcessMembership {
                path: self.path.clone(),
            });
        }
        Ok(())
    }

    fn authenticate_process_id(
        &mut self,
        process_id: u32,
    ) -> Result<QemuProcessIdentity, LinuxQemuCgroupError> {
        let process = linux_process_identity(process_id)
            .map_err(|source| LinuxQemuCgroupError::Io {
                operation: "derive QEMU direct-child identity",
                path: self.path.clone(),
                source: io::Error::other(source),
            })?
            .ok_or_else(|| LinuxQemuCgroupError::ProcessMembership {
                path: self.path.clone(),
            })?;
        self.verify_process_member(&process)?;
        Ok(process)
    }

    /// Returns whether this cgroup currently contains a live process.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupError`] when `cgroup.events` cannot be read or
    /// contains a noncanonical `populated` field.
    pub fn is_populated(&mut self) -> Result<bool, LinuxQemuCgroupError> {
        self.control.is_populated()
    }

    /// Removes this cgroup after proving that it is empty.
    ///
    /// The supervisor must first rejoin every watcher or otherwise ensure no
    /// independently cloned control authority will be used after removal.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxQemuCgroupReleaseError`] with the complete authority when
    /// members remain, event validation fails, or removal fails. The caller can
    /// recover the group and continue kill/reap supervision without losing the
    /// cgroup descriptors.
    pub fn remove_if_empty(mut self) -> Result<(), LinuxQemuCgroupReleaseError> {
        if let Err(source) = self.remove_if_empty_in_place() {
            return Err(LinuxQemuCgroupReleaseError {
                group: Box::new(self),
                source,
            });
        }
        Ok(())
    }

    /// Removes the named cgroup while retaining this authority until success.
    ///
    /// The dedicated quarantine state machine uses this borrowed form so an
    /// unwind cannot drop the namespace authority between validation and an
    /// unsuccessful removal. After success the pinned descriptors may be
    /// dropped because the authenticated named directory no longer exists.
    fn remove_if_empty_in_place(&mut self) -> Result<(), LinuxQemuCgroupError> {
        if self.is_populated()? {
            return Err(LinuxQemuCgroupError::InvalidEvents {
                path: self.path.clone(),
                message: String::from("cgroup remained populated at release"),
            });
        }
        self.verify_named_directory()?;
        unlinkat(
            &self.parent_directory,
            self.name.as_str(),
            AtFlags::REMOVEDIR,
        )
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "remove empty QEMU attempt cgroup",
            path: self.path.clone(),
            source: source.into(),
        })?;
        Ok(())
    }

    fn verify_named_directory(&self) -> Result<(), LinuxQemuCgroupError> {
        verify_directory_identity(
            &self.parent_directory,
            &self.name,
            &self.control.directory,
            &self.path,
        )
    }
}

#[cfg(test)]
mod tests;
