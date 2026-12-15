//! Linux QEMU process spawning with fixed inherited descriptors.
//!
//! This module owns the Linux-only process boundary. It creates the per-node
//! control socket pair, shared-memory memfd, and wake eventfd before `exec`,
//! maps the child descriptors to the fixed
//! plugin fd numbers, clears the inherited host environment, and sets
//! `PR_SET_PDEATHSIG=SIGKILL` in the child. Children are spawned from one
//! process-lifetime launcher thread, because Linux ties that signal to the
//! creating thread rather than the supervisor process.

use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write as _};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::supervision::HostSupervisionDeadline;

use rustix::fs::{FileType, OFlags, fcntl_getfl, fcntl_setfl, fstat, fstatfs};
use thiserror::Error;

use crate::{
    QEMU_PLUGIN_CONTROL_FD, QEMU_PLUGIN_SHMEM_FD, QEMU_PLUGIN_WAKE_FD, QemuLaunchCommand,
    QemuNodeChild,
};

mod control_delivery_trace;
mod image_launch;
mod materialization;
mod run_directory;

mod contract;
mod guarded_probe;
mod landlock;
mod unix_primitives;

pub(crate) use control_delivery_trace::valid_control_delivery_row;
pub(crate) use run_directory::valid_rr_control_boundary_row;

use image_launch::{GuardedLaunchImagePins, GuardedSetupProbeCommand, guarded_launch_args};
pub(crate) use materialization::QemuProductionExactRestoreSource;
pub(crate) use materialization::SealedAtomicExactRestoreInputs;
pub(crate) use materialization::{
    QemuExactDeviceStateBinding, QemuGuardedExactRamInput, require_exact_restore_not_canceled,
};
pub use run_directory::QemuPreparedRunDirectory;
use run_directory::{PinnedFileIdentity, open_prepared_root_overlay};

const QEMU_VMSTATE_LAUNCH_FD: RawFd = QEMU_PLUGIN_WAKE_FD + 1;
const QEMU_ROOT_OVERLAY_READ_LAUNCH_FD: RawFd = QEMU_VMSTATE_LAUNCH_FD + 1;
const QEMU_ROOT_OVERLAY_WRITE_LAUNCH_FD: RawFd = QEMU_ROOT_OVERLAY_READ_LAUNCH_FD + 1;
// Every inherited source is relocated above all fixed exec targets before dup2.
const CHILD_SOURCE_FD_MIN: RawFd = QEMU_ROOT_OVERLAY_WRITE_LAUNCH_FD + 1;
const CGROUP_ATTACH_SELF: &[u8] = b"0\n";
const MAX_SUPERVISOR_GROUPS: usize = 65_536;
const VMSTATE_FILE_NAME_C: &[u8] = b"crucible-vmstate.qcow2\0";
/// Default wall-clock ceiling for one guarded image-tool subprocess (such as `qemu-img`).
pub const DEFAULT_GUARDED_IMAGE_TOOL_TIMEOUT: Duration = Duration::from_secs(60);

/// Default wall-clock ceiling to force-kill and reap a failed guarded helper subprocess.
pub const DEFAULT_GUARDED_IMAGE_TOOL_REAP_TIMEOUT: Duration = Duration::from_secs(5);

const GUARDED_IMAGE_TOOL_POLL_INTERVAL: Duration = Duration::from_millis(2);

/// Operational timeout bounds for guarded QEMU image-tool and helper subprocesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuSpawnTimeouts {
    /// Maximum wall-clock duration for one guarded image-tool invocation.
    pub image_tool_timeout: Duration,
    /// Maximum wall-clock duration to force-kill and reap a failed helper.
    pub reap_timeout: Duration,
}

impl QemuSpawnTimeouts {
    /// Returns these timeouts with a different guarded image-tool deadline.
    #[must_use]
    pub const fn with_image_tool_timeout(mut self, timeout: Duration) -> Self {
        self.image_tool_timeout = timeout;
        self
    }

    /// Returns these timeouts with a different failed-helper reap deadline.
    #[must_use]
    pub const fn with_reap_timeout(mut self, timeout: Duration) -> Self {
        self.reap_timeout = timeout;
        self
    }

    /// Validates that both timeout bounds are nonzero.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError::Io`] when either timeout is zero.
    pub fn validate(self) -> Result<(), QemuSpawnError> {
        if self.image_tool_timeout.is_zero() {
            return Err(QemuSpawnError::Io {
                operation: "validate guarded image tool timeout",
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "image_tool_timeout must be nonzero",
                ),
            });
        }
        if self.reap_timeout.is_zero() {
            return Err(QemuSpawnError::Io {
                operation: "validate guarded helper reap timeout",
                source: io::Error::new(io::ErrorKind::InvalidInput, "reap_timeout must be nonzero"),
            });
        }
        Ok(())
    }
}

impl Default for QemuSpawnTimeouts {
    fn default() -> Self {
        Self {
            image_tool_timeout: DEFAULT_GUARDED_IMAGE_TOOL_TIMEOUT,
            reap_timeout: DEFAULT_GUARDED_IMAGE_TOOL_REAP_TIMEOUT,
        }
    }
}

pub(crate) use contract::QemuChildCredentials;
use contract::*;
pub use contract::{
    QemuChildProcessContract, QemuGuardedImagePreparationError, QemuSpawnError,
    QemuSpawnHostResources, QemuSpawnSetupResources, QemuSpawnedChild,
};
use guarded_probe::*;
pub(crate) use guarded_probe::{guarded_qemu_process_command, run_guarded_qemu_setup_probe};
pub(crate) use unix_primitives::memfd_region;
use unix_primitives::*;

/// Spawns QEMU from an already-provisioned run directory under `contract`.
///
/// This fixed-FD operation never invokes `qemu-img` or creates the exact-VMState
/// container. The supervisor must provision and validate that container under
/// its own bounded service policy before admitting the attempt. Before
/// revalidating that authority, this path validates the command's fixed
/// resource baseline against the ceilings sealed into `contract`. The child
/// writes itself into the attempt cgroup and checks cancellation in `pre_exec`,
/// before QEMU executes.
///
/// # Errors
///
/// Returns [`QemuSpawnError`] when the launch exceeds its admitted resources,
/// the prepared container is absent or not a regular file, descriptor
/// preparation fails, the pre-exec containment contract rejects the child, or
/// QEMU cannot be spawned.
pub(crate) fn spawn_prepared_qemu_child_with_fds_in_directory_guarded(
    command: &QemuLaunchCommand,
    run_directory: &QemuPreparedRunDirectory,
    region_len: u64,
    contract: &QemuChildProcessContract,
) -> Result<QemuSpawnedChild, QemuSpawnError> {
    run_directory.validate_launch_basis(command, contract)?;
    run_directory.revalidate()?;
    let image_pins = GuardedLaunchImagePins::new(run_directory)?;
    let launch_args = guarded_launch_args(
        command.args(),
        image_pins.overlay.is_some(),
        run_directory.path(),
        image_launch::qemu_supports_sandbox(command.executable()),
    )?;
    let (mut resources, child_resources) = create_spawn_resources(region_len)?;
    resources.fault_node_hash = command.plugin_fault_node_hash();
    let child = spawn_process_with_resources(
        command.executable(),
        &launch_args,
        run_directory,
        child_resources,
        &image_pins,
        command.diagnostic_envs(),
        Some(contract),
    )?;
    Ok(QemuSpawnedChild {
        child: QemuNodeChild::new(child),
        resources,
    })
}

pub(crate) fn validate_guarded_launch_resources(
    command: &QemuLaunchCommand,
    contract: &QemuChildProcessContract,
) -> Result<(), QemuSpawnError> {
    validate_guarded_launch_requirements(command.resource_requirements(), contract)
}

pub(crate) fn validate_guarded_launch_requirements(
    requirements: crate::QemuLaunchResourceRequirements,
    contract: &QemuChildProcessContract,
) -> Result<(), QemuSpawnError> {
    requirements
        .validate_ceiling(
            contract.maximum_vcpus,
            contract.maximum_resident_bytes,
            contract.maximum_writable_bytes,
        )
        .map_err(|source| QemuSpawnError::LaunchResources { source })
}
#[derive(Debug)]
struct QemuSpawnChildResources {
    control_socket: OwnedFd,
    shmem_fd: OwnedFd,
    wake_fd: OwnedFd,
}

fn create_spawn_resources(
    region_len: u64,
) -> Result<(QemuSpawnHostResources, QemuSpawnChildResources), QemuSpawnError> {
    if region_len == 0 {
        return Err(QemuSpawnError::RegionLengthZero);
    }

    let (host_control, child_control) = socket_pair()?;
    let child_control =
        duplicate_cloexec_fd(child_control.as_raw_fd(), "duplicate plugin control fd")?;
    let host_shmem = memfd_region(region_len)?;
    let child_shmem = duplicate_cloexec_fd(host_shmem.as_raw_fd(), "duplicate shmem fd")?;
    let host_wake = event_fd()?;
    let child_wake = duplicate_cloexec_fd(host_wake.as_raw_fd(), "duplicate wake fd")?;

    Ok((
        QemuSpawnHostResources {
            control_socket: host_control,
            shmem_fd: host_shmem,
            wake_fd: host_wake,
            region_len,
            fault_node_hash: [0; 32],
        },
        QemuSpawnChildResources {
            control_socket: child_control,
            shmem_fd: child_shmem,
            wake_fd: child_wake,
        },
    ))
}

#[cfg(test)]
/// Creates host setup resources and the child-side control socket for tests.
///
/// # Errors
///
/// Returns [`QemuSpawnError`] when descriptor setup fails or `region_len` is
/// zero.
pub(crate) fn create_test_spawn_resource_pair(
    region_len: u64,
) -> Result<(QemuSpawnHostResources, UnixStream), QemuSpawnError> {
    let (mut host_resources, child_resources) = create_spawn_resources(region_len)?;
    host_resources.fault_node_hash = crate::qemu_fault_target_hash("standalone-vm-slot-0");
    Ok((
        host_resources,
        UnixStream::from(child_resources.control_socket),
    ))
}

fn spawn_process_with_resources(
    executable: &str,
    args: &[String],
    run_directory: &QemuPreparedRunDirectory,
    child_resources: QemuSpawnChildResources,
    image_pins: &GuardedLaunchImagePins,
    envs: &[(&str, &str)],
    process_contract: Option<&QemuChildProcessContract>,
) -> Result<Child, QemuSpawnError> {
    let control_fd = child_resources.control_socket.as_raw_fd();
    let shmem_fd = child_resources.shmem_fd.as_raw_fd();
    let wake_fd = child_resources.wake_fd.as_raw_fd();
    let expected_parent_pid = unsafe {
        // SAFETY: `getpid` has no preconditions.
        libc::getpid()
    };
    let writable_scope = process_contract
        .and_then(|contract| contract.landlock_rw_root.as_ref())
        .unwrap_or(&run_directory.directory);
    let landlock_ruleset = if process_contract.is_some() {
        landlock::build_child_ruleset(Path::new(executable), args, writable_scope.as_fd())?
    } else {
        None
    };
    let landlock_ruleset_fd = landlock_ruleset.as_ref().map(AsRawFd::as_raw_fd);
    let process_contract = process_contract.map(|contract| ChildProcessContractRaw {
        cgroup_procs: contract.cgroup_procs.as_ref().map(AsRawFd::as_raw_fd),
        cancellation_event: contract.cancellation_event.as_raw_fd(),
        maximum_file_bytes: contract.maximum_writable_bytes,
        credentials: contract.switch_credentials,
    });
    let pinned_run_directory = PreparedRunDirectoryRaw {
        directory: run_directory.directory.as_raw_fd(),
        vmstate_device: run_directory.vmstate_identity.device,
        vmstate_inode: run_directory.vmstate_identity.inode,
    };
    let vmstate_fd = image_pins.vmstate.as_raw_fd();
    let overlay_fds = image_pins
        .overlay
        .as_ref()
        .map(|overlay| (overlay.read.as_raw_fd(), overlay.write.as_raw_fd()));

    let mut command = guarded_qemu_process_command(executable, args, envs);

    // SAFETY: the closure only calls async-signal-safe syscalls between fork
    // and exec: `write`, `poll`, `setrlimit`, `openat`, `fstat`, `fchdir`, raw
    // credential syscalls, `landlock_restrict_self`, `prctl`, `getppid`,
    // `dup2`, and `close`. It captures only integers and raw descriptor
    // numbers, not heap-owning Rust values.
    unsafe {
        command.pre_exec(move || {
            if let Some(contract) = process_contract {
                install_attempt_process_contract(contract)?;
            }
            install_prepared_run_directory(pinned_run_directory)?;
            if let Some(credentials) = process_contract.and_then(|contract| contract.credentials) {
                install_child_credentials(credentials)?;
            }
            if let Some(ruleset_fd) = landlock_ruleset_fd {
                landlock::restrict_self_in_pre_exec(ruleset_fd)?;
            }
            install_child_process_contract(control_fd, shmem_fd, wake_fd, expected_parent_pid)?;
            install_guarded_launch_image_pins(vmstate_fd, overlay_fds)
        });
    }

    let result =
        process_parent::spawn_from_process_parent(command).map_err(|source| QemuSpawnError::Io {
            operation: "spawn guarded QEMU child",
            source,
        });
    drop(landlock_ruleset);
    result
}

/// Constructs the actual child command with an empty inherited environment.

#[cfg(test)]
mod tests;
