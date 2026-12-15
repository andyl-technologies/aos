//! Guarded child process contracts, credentials, spawn resources, and error types.

use super::*;

/// Owned pre-exec contract for one attempt-contained child process.
///
/// The cgroup descriptors pin the attempt directory and its `cgroup.procs`
/// file. The cancellation descriptor is a nonblocking eventfd that becomes
/// readable once cancellation wins. All descriptors must be opened by the
/// supervising resource guard and remain owned by that guard independently of
/// this per-spawn duplicate. A production contract also carries validated non-root
/// child credentials; pre-exec clears supplementary groups, sets
/// `no_new_privs`, and switches every user/group identity after attaching the
/// child to the cgroup. The contract seals the exact admitted vCPU,
/// resident-memory, and aggregate writable-byte ceilings so guarded launch can
/// reject an incompatible command before touching the run directory or
/// allocating child descriptors. A private lifecycle token also binds every
/// prepared run-directory authority to this exact contract rather than merely
/// to another attempt with equal numeric limits.
#[derive(Debug)]
pub struct QemuChildProcessContract {
    pub(super) isolation_mode: crate::AttemptIsolationMode,
    pub(super) cgroup_directory: Option<OwnedFd>,
    pub(super) cgroup_procs: Option<OwnedFd>,
    pub(super) cancellation_event: OwnedFd,
    /// Attempt-wide sticky cancellation that mints per-node eventfds; absent
    /// only for unvalidated test contracts.
    pub(super) cancellation_fanout: Option<Arc<crate::cancellation_fanout::QemuCancellationFanout>>,
    pub(super) maximum_vcpus: u32,
    pub(super) maximum_resident_bytes: u64,
    pub(super) maximum_writable_bytes: u64,
    pub(super) switch_credentials: Option<QemuChildCredentials>,
    pub(super) peer_credentials: Option<(libc::uid_t, libc::gid_t)>,
    /// Optional private `0o700` attempt-root directory pinned for Landlock
    /// writable scope so hot-fork children can adopt sibling generation dirs
    /// while remaining confined to the attempt root.
    pub(super) landlock_rw_root: Option<OwnedFd>,
    pub(super) attempt_binding: Arc<AttemptResourceBinding>,
    pub(super) exact_checkpoint_root: Option<crucible_engine::ContentHash>,
}

#[derive(Debug)]
pub(super) struct AttemptResourceBinding;

pub(super) fn invalid_input(operation: &'static str, message: &'static str) -> QemuSpawnError {
    QemuSpawnError::Io {
        operation,
        source: io::Error::new(io::ErrorKind::InvalidInput, message),
    }
}

/// Distinct unprivileged credentials installed in a guarded QEMU child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QemuChildCredentials {
    pub(super) user_id: libc::uid_t,
    pub(super) group_id: libc::gid_t,
}

pub(super) struct SupervisorCredentials {
    pub(super) user_ids: [libc::uid_t; 3],
    pub(super) group_ids: [libc::gid_t; 3],
    pub(super) supplementary_group_ids: Vec<libc::gid_t>,
}

impl QemuChildCredentials {
    /// Validates credentials that cannot retain the supervisor's identity.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError::InvalidChildCredentials`] when either ID is
    /// root, the user ID equals any real, effective, or saved daemon user, or
    /// the group ID equals any real, effective, saved, or supplementary daemon
    /// group. Returns
    /// [`QemuSpawnError::Io`] when the daemon group set cannot be inspected
    /// within its explicit bound.
    pub(crate) fn new(user_id: libc::uid_t, group_id: libc::gid_t) -> Result<Self, QemuSpawnError> {
        let supervisor = current_supervisor_credentials()?;
        if user_id == 0
            || group_id == 0
            || supervisor.user_ids.contains(&user_id)
            || supervisor.group_ids.contains(&group_id)
            || supervisor.supplementary_group_ids.contains(&group_id)
        {
            return Err(QemuSpawnError::InvalidChildCredentials { user_id, group_id });
        }
        Ok(Self { user_id, group_id })
    }
}

pub(super) fn current_supervisor_credentials() -> Result<SupervisorCredentials, QemuSpawnError> {
    let mut real_user_id = 0;
    let mut effective_user_id = 0;
    let mut saved_user_id = 0;
    let users_read = unsafe {
        // SAFETY: all three pointers name writable uid_t values.
        libc::getresuid(
            &mut real_user_id,
            &mut effective_user_id,
            &mut saved_user_id,
        )
    };
    if users_read != 0 {
        return Err(last_io_error("inspect supervisor user credentials"));
    }
    let mut real_group_id = 0;
    let mut effective_group_id = 0;
    let mut saved_group_id = 0;
    let groups_read = unsafe {
        // SAFETY: all three pointers name writable gid_t values.
        libc::getresgid(
            &mut real_group_id,
            &mut effective_group_id,
            &mut saved_group_id,
        )
    };
    if groups_read != 0 {
        return Err(last_io_error("inspect supervisor group credentials"));
    }
    Ok(SupervisorCredentials {
        user_ids: [real_user_id, effective_user_id, saved_user_id],
        group_ids: [real_group_id, effective_group_id, saved_group_id],
        supplementary_group_ids: current_supplementary_groups()?,
    })
}

pub(super) fn current_supplementary_groups() -> Result<Vec<libc::gid_t>, QemuSpawnError> {
    let count = unsafe {
        // SAFETY: a zero count permits a null list and returns its required size.
        libc::getgroups(0, std::ptr::null_mut())
    };
    if count < 0 {
        return Err(last_io_error("inspect supervisor supplementary groups"));
    }
    let count = usize::try_from(count).map_err(|source| QemuSpawnError::Io {
        operation: "bound supervisor supplementary groups",
        source: io::Error::new(io::ErrorKind::InvalidData, source),
    })?;
    if count > MAX_SUPERVISOR_GROUPS {
        return Err(QemuSpawnError::Io {
            operation: "bound supervisor supplementary groups",
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                "supervisor supplementary groups exceed the supported bound",
            ),
        });
    }
    let mut groups = vec![0; count];
    if count == 0 {
        return Ok(groups);
    }
    let returned = unsafe {
        // SAFETY: `groups` contains exactly `count` writable gid_t elements.
        libc::getgroups(count as libc::c_int, groups.as_mut_ptr())
    };
    if returned < 0 {
        return Err(last_io_error("read supervisor supplementary groups"));
    }
    if usize::try_from(returned).ok() != Some(count) {
        return Err(QemuSpawnError::Io {
            operation: "read supervisor supplementary groups",
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                "supervisor supplementary groups changed while inspected",
            ),
        });
    }
    Ok(groups)
}

impl QemuChildProcessContract {
    /// Returns the host isolation mode bound to this contract.
    #[must_use]
    pub const fn isolation_mode(&self) -> crate::AttemptIsolationMode {
        self.isolation_mode
    }

    /// Duplicates the sticky cancellation event for one bounded QMP operation.
    ///
    /// The returned descriptor observes the same eventfd counter as the child
    /// process contract. An attempt cancellation therefore interrupts both a
    /// process blocked in setup and a descriptor-backed QMP capture or restore.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError::Io`] when the retained eventfd cannot be
    /// duplicated.
    pub fn try_clone_cancellation_event(&self) -> Result<OwnedFd, QemuSpawnError> {
        self.cancellation_event
            .try_clone()
            .map_err(|source| QemuSpawnError::Io {
                operation: "duplicate QMP cancellation eventfd",
                source,
            })
    }

    /// Duplicates this contract for another generation under the same attempt.
    ///
    /// The duplicated descriptors retain the same cgroup, cancellation event,
    /// credentials, resource ceilings, and private attempt binding. This is for
    /// a lifecycle launcher whose aggregate guard is shared through an ownership
    /// registry and therefore cannot lend a reference while that registry is
    /// unlocked.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError::Io`] when a retained descriptor cannot be
    /// duplicated.
    pub fn try_clone_for_attempt_generation(&self) -> Result<Self, QemuSpawnError> {
        let cgroup_directory = self
            .cgroup_directory
            .as_ref()
            .map(OwnedFd::try_clone)
            .transpose()
            .map_err(|source| QemuSpawnError::Io {
                operation: "duplicate generation cgroup directory",
                source,
            })?;
        let cgroup_procs = self
            .cgroup_procs
            .as_ref()
            .map(OwnedFd::try_clone)
            .transpose()
            .map_err(|source| QemuSpawnError::Io {
                operation: "duplicate generation cgroup.procs descriptor",
                source,
            })?;
        let cancellation_event =
            self.cancellation_event
                .try_clone()
                .map_err(|source| QemuSpawnError::Io {
                    operation: "duplicate generation cancellation eventfd",
                    source,
                })?;
        let landlock_rw_root = self
            .landlock_rw_root
            .as_ref()
            .map(OwnedFd::try_clone)
            .transpose()
            .map_err(|source| QemuSpawnError::Io {
                operation: "duplicate generation Landlock writable root",
                source,
            })?;

        Ok(Self {
            isolation_mode: self.isolation_mode,
            cgroup_directory,
            cgroup_procs,
            cancellation_event,
            cancellation_fanout: self.cancellation_fanout.clone(),
            maximum_vcpus: self.maximum_vcpus,
            maximum_resident_bytes: self.maximum_resident_bytes,
            maximum_writable_bytes: self.maximum_writable_bytes,
            switch_credentials: self.switch_credentials,
            peer_credentials: self.peer_credentials,
            landlock_rw_root,
            attempt_binding: Arc::clone(&self.attempt_binding),
            exact_checkpoint_root: self.exact_checkpoint_root,
        })
    }

    /// Duplicates this contract for one concurrently launched node.
    ///
    /// The duplicate matches [`Self::try_clone_for_attempt_generation`] except
    /// that it carries its own cancellation eventfd, which the attempt's sticky
    /// cancellation also signals. QEMU clears `O_NONBLOCK` on every descriptor
    /// it receives over `SCM_RIGHTS`, and that flag belongs to the open file
    /// description, so concurrent nodes must not hand one description to
    /// several QEMU processes that each validate it. Unvalidated test
    /// contracts have no attempt cancellation and keep a shared duplicate.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError::Io`] when a descriptor cannot be duplicated
    /// or the attempt cannot mint another node eventfd.
    pub fn try_clone_for_concurrent_node(&self) -> Result<Self, QemuSpawnError> {
        let mut contract = self.try_clone_for_attempt_generation()?;
        if let Some(fanout) = &self.cancellation_fanout {
            contract.cancellation_event = fanout.mint().map_err(|source| QemuSpawnError::Io {
                operation: "mint concurrent node cancellation eventfd",
                source,
            })?;
        }
        Ok(contract)
    }

    /// Derives a contract for a newly authenticated repository checkpoint.
    ///
    /// The returned contract retains this attempt's cgroup, cancellation,
    /// resource ceilings, credentials, and private directory binding. Its root
    /// is fixed at construction, so an exact restore request cannot substitute
    /// another repository closure. The caller must first publish and
    /// authenticate `root` in its selected campaign checkpoint store.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError`] when an attempt descriptor cannot be cloned.
    pub fn try_derive_for_exact_checkpoint_root(
        &self,
        root: crucible_engine::ContentHash,
    ) -> Result<Self, QemuSpawnError> {
        let mut contract = self.try_clone_for_attempt_generation()?;
        contract.exact_checkpoint_root = Some(root);
        Ok(contract)
    }

    pub(super) fn admitted_resource_ceiling(&self) -> (u32, u64, u64) {
        (
            self.maximum_vcpus,
            self.maximum_resident_bytes,
            self.maximum_writable_bytes,
        )
    }

    /// Builds one guarded child-side containment and credential contract.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError`] when either descriptor is invalid.
    pub(crate) fn new(
        cgroup_directory: OwnedFd,
        cgroup_procs: OwnedFd,
        cancellation_event: OwnedFd,
        cgroup_limits: crate::linux_cgroup::LinuxQemuCgroupLimits,
        maximum_writable_bytes: u64,
        credentials: QemuChildCredentials,
        exact_checkpoint_root: Option<crucible_engine::ContentHash>,
    ) -> Result<Self, QemuSpawnError> {
        validate_cgroup_directory_fd(&cgroup_directory)?;
        validate_cgroup_procs_fd(&cgroup_procs)?;
        validate_cancellation_eventfd(cancellation_event.as_raw_fd())?;
        Ok(Self {
            isolation_mode: crate::AttemptIsolationMode::Guarded,
            cgroup_directory: Some(cgroup_directory),
            cgroup_procs: Some(cgroup_procs),
            cancellation_event,
            cancellation_fanout: None,
            maximum_vcpus: cgroup_limits.maximum_vcpus(),
            maximum_resident_bytes: cgroup_limits.maximum_resident_bytes(),
            maximum_writable_bytes,
            switch_credentials: Some(credentials),
            peer_credentials: Some((credentials.user_id, credentials.group_id)),
            landlock_rw_root: None,
            attempt_binding: Arc::new(AttemptResourceBinding),
            exact_checkpoint_root,
        })
    }

    /// Builds one strictly non-root child process contract.
    ///
    /// Enforces `cgroup_directory.is_some() == cgroup_procs.is_some()`, never
    /// installs UID/GID transition credentials, and authenticates Unix socket
    /// peers against the supervisor's effective `(euid, egid)`.
    ///
    /// # Errors
    ///
    /// Returns [`QemuSpawnError`] when resource ceilings are zero, optional
    /// cgroup descriptors are half-present or invalid, or the cancellation
    /// eventfd is invalid.
    pub(crate) fn new_unprivileged(
        cgroup_directory: Option<OwnedFd>,
        cgroup_procs: Option<OwnedFd>,
        cancellation_event: OwnedFd,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
        exact_checkpoint_root: Option<crucible_engine::ContentHash>,
    ) -> Result<Self, QemuSpawnError> {
        if maximum_vcpus == 0 || maximum_resident_bytes == 0 || maximum_writable_bytes == 0 {
            return Err(invalid_input(
                "validate unprivileged child process contract",
                "unprivileged resource ceilings must be nonzero",
            ));
        }
        if cgroup_directory.is_some() != cgroup_procs.is_some() {
            return Err(invalid_input(
                "validate unprivileged child process contract",
                "cgroup directory and cgroup.procs descriptors must either both be present or both be absent",
            ));
        }
        if let Some(dir) = cgroup_directory.as_ref() {
            validate_cgroup_directory_fd(dir)?;
        }
        if let Some(procs) = cgroup_procs.as_ref() {
            validate_cgroup_procs_fd(procs)?;
        }
        validate_cancellation_eventfd(cancellation_event.as_raw_fd())?;

        let peer_uid = rustix::process::geteuid().as_raw();
        let peer_gid = rustix::process::getegid().as_raw();
        Ok(Self {
            isolation_mode: crate::AttemptIsolationMode::Unprivileged,
            cgroup_directory,
            cgroup_procs,
            cancellation_event,
            cancellation_fanout: None,
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            switch_credentials: None,
            peer_credentials: Some((peer_uid, peer_gid)),
            landlock_rw_root: None,
            attempt_binding: Arc::new(AttemptResourceBinding),
            exact_checkpoint_root,
        })
    }

    /// Pins a private `0o700` attempt root as the Landlock writable scope.
    #[must_use]
    pub(crate) fn with_landlock_rw_root(mut self, root: OwnedFd) -> Self {
        self.landlock_rw_root = Some(root);
        self
    }

    /// Binds the attempt cancellation that mints per-node eventfds.
    ///
    /// `cancellation_fanout` must belong to the same attempt cgroup as this
    /// contract's cancellation eventfd.
    #[must_use]
    pub(crate) fn with_cancellation_fanout(
        mut self,
        cancellation_fanout: Arc<crate::cancellation_fanout::QemuCancellationFanout>,
    ) -> Self {
        self.cancellation_fanout = Some(cancellation_fanout);
        self
    }

    pub(crate) fn require_exact_checkpoint_root(
        &self,
        root: crucible_engine::ContentHash,
    ) -> Result<(), QemuSpawnError> {
        if self.exact_checkpoint_root != Some(root) {
            return Err(invalid_input(
                "authenticate exact checkpoint root",
                "attempt process contract is not bound to this exact checkpoint root",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn for_test(
        cgroup_procs: OwnedFd,
        cancellation_event: OwnedFd,
        maximum_writable_bytes: u64,
    ) -> Self {
        Self::from_unvalidated_test_descriptors_with_root(
            cgroup_procs,
            cancellation_event,
            u32::MAX,
            u64::MAX,
            maximum_writable_bytes,
            None,
        )
    }

    #[cfg(test)]
    pub(super) fn for_exact_checkpoint_test(
        cgroup_procs: OwnedFd,
        cancellation_event: OwnedFd,
        maximum_writable_bytes: u64,
        exact_checkpoint_root: crucible_engine::ContentHash,
    ) -> Self {
        Self::from_unvalidated_test_descriptors_with_root(
            cgroup_procs,
            cancellation_event,
            u32::MAX,
            u64::MAX,
            maximum_writable_bytes,
            Some(exact_checkpoint_root),
        )
    }

    /// Builds an unvalidated process contract for cross-crate conformance tests.
    ///
    /// This constructor exists only with the `test-support` feature or while
    /// compiling this crate's unit tests. It must never be used as a production
    /// containment boundary.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn from_unvalidated_test_descriptors(
        cgroup_procs: OwnedFd,
        cancellation_event: OwnedFd,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
    ) -> Self {
        Self::from_unvalidated_test_descriptors_with_root(
            cgroup_procs,
            cancellation_event,
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            None,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn from_unvalidated_test_descriptors_with_root(
        cgroup_procs: OwnedFd,
        cancellation_event: OwnedFd,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
        exact_checkpoint_root: Option<crucible_engine::ContentHash>,
    ) -> Self {
        Self {
            isolation_mode: crate::AttemptIsolationMode::Guarded,
            cgroup_directory: None,
            cgroup_procs: Some(cgroup_procs),
            cancellation_event,
            cancellation_fanout: None,
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            switch_credentials: None,
            peer_credentials: None,
            landlock_rw_root: None,
            attempt_binding: Arc::new(AttemptResourceBinding),
            exact_checkpoint_root,
        }
    }

    /// Builds an unvalidated hot-fork process contract for cross-crate tests.
    ///
    /// Unlike [`Self::from_unvalidated_test_descriptors`], this value carries a
    /// directory descriptor so tests can exercise retained-template descriptor
    /// transfer. No descriptor provenance or credential policy is validated.
    /// It must never be used as a production containment boundary.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn from_unvalidated_hot_fork_test_descriptors(
        cgroup_directory: OwnedFd,
        cgroup_procs: OwnedFd,
        cancellation_event: OwnedFd,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
    ) -> Self {
        Self {
            isolation_mode: crate::AttemptIsolationMode::Guarded,
            cgroup_directory: Some(cgroup_directory),
            cgroup_procs: Some(cgroup_procs),
            cancellation_event,
            cancellation_fanout: None,
            maximum_vcpus,
            maximum_resident_bytes,
            maximum_writable_bytes,
            switch_credentials: None,
            peer_credentials: None,
            landlock_rw_root: None,
            attempt_binding: Arc::new(AttemptResourceBinding),
            exact_checkpoint_root: None,
        }
    }

    /// Duplicates the optional cgroup directory and `cgroup.procs` pair plus
    /// the cancellation eventfd for one hot-fork contract stage.
    ///
    /// Guarded contracts always require both cgroup descriptors and return
    /// `Some((cgroup_directory, cgroup_procs))`. Unprivileged contracts return
    /// `Some((cgroup_directory, cgroup_procs))` when a delegated user cgroup is
    /// bound, or `None` when both cgroup descriptors are absent, rejecting any
    /// half-present pair.
    pub(crate) fn duplicate_hot_fork_descriptors(
        &self,
    ) -> Result<(Option<(OwnedFd, OwnedFd)>, OwnedFd), QemuSpawnError> {
        let cgroup_pair = match (
            self.isolation_mode,
            self.cgroup_directory.as_ref(),
            self.cgroup_procs.as_ref(),
        ) {
            (_, Some(directory), Some(procs)) => {
                let cgroup_directory =
                    directory.try_clone().map_err(|source| QemuSpawnError::Io {
                        operation: "duplicate hot-fork cgroup directory",
                        source,
                    })?;
                let cgroup_procs = procs.try_clone().map_err(|source| QemuSpawnError::Io {
                    operation: "duplicate hot-fork cgroup.procs descriptor",
                    source,
                })?;
                Some((cgroup_directory, cgroup_procs))
            }
            (crate::AttemptIsolationMode::Unprivileged, None, None) => None,
            (crate::AttemptIsolationMode::Unprivileged, _, _) => {
                return Err(QemuSpawnError::Io {
                    operation: "duplicate hot-fork cgroup descriptors",
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unprivileged process contract must carry both cgroup descriptors or neither",
                    ),
                });
            }
            (crate::AttemptIsolationMode::Guarded, None, _) => {
                return Err(QemuSpawnError::Io {
                    operation: "duplicate hot-fork cgroup directory",
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "process contract has no cgroup directory",
                    ),
                });
            }
            (crate::AttemptIsolationMode::Guarded, Some(_), None) => {
                return Err(QemuSpawnError::Io {
                    operation: "duplicate hot-fork cgroup.procs descriptor",
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "process contract has no cgroup.procs descriptor",
                    ),
                });
            }
        };
        let cancellation_event =
            self.cancellation_event
                .try_clone()
                .map_err(|source| QemuSpawnError::Io {
                    operation: "duplicate hot-fork cancellation eventfd",
                    source,
                })?;
        Ok((cgroup_pair, cancellation_event))
    }

    pub(crate) const fn maximum_writable_bytes(&self) -> u64 {
        self.maximum_writable_bytes
    }
}

/// Host-side descriptors retained after spawning a QEMU child.
#[derive(Debug)]
pub struct QemuSpawnHostResources {
    pub(super) control_socket: OwnedFd,
    pub(super) shmem_fd: OwnedFd,
    pub(super) wake_fd: OwnedFd,
    pub(super) region_len: u64,
    pub(super) fault_node_hash: [u8; 32],
}

impl QemuSpawnHostResources {
    /// Returns the host end of the plugin IPC control socket.
    #[must_use]
    pub fn control_socket_fd(&self) -> RawFd {
        self.control_socket.as_raw_fd()
    }

    /// Returns the host shared-memory descriptor.
    #[must_use]
    pub fn shmem_fd(&self) -> RawFd {
        self.shmem_fd.as_raw_fd()
    }

    /// Returns the host wake event descriptor.
    #[must_use]
    pub fn wake_fd(&self) -> RawFd {
        self.wake_fd.as_raw_fd()
    }

    /// Returns the shared-memory region length used to size the memfd.
    #[must_use]
    pub const fn region_len(&self) -> u64 {
        self.region_len
    }

    /// Consumes retained host descriptors into setup-driver resources.
    #[must_use]
    pub fn into_setup_resources(self) -> QemuSpawnSetupResources {
        QemuSpawnSetupResources {
            control_socket: UnixStream::from(self.control_socket),
            shmem_fd: self.shmem_fd,
            wake_fd: self.wake_fd,
            region_len: self.region_len,
            fault_node_hash: self.fault_node_hash,
        }
    }
}

/// Host-side descriptors in the shape required by the setup protocol driver.
#[derive(Debug)]
pub struct QemuSpawnSetupResources {
    pub(super) control_socket: UnixStream,
    pub(super) shmem_fd: OwnedFd,
    pub(super) wake_fd: OwnedFd,
    pub(super) region_len: u64,
    pub(super) fault_node_hash: [u8; 32],
}

impl QemuSpawnSetupResources {
    /// Returns the host end of the plugin IPC control socket.
    #[must_use]
    pub fn control_socket_fd(&self) -> RawFd {
        self.control_socket.as_raw_fd()
    }

    /// Returns the host shared-memory descriptor.
    #[must_use]
    pub fn shmem_fd(&self) -> RawFd {
        self.shmem_fd.as_raw_fd()
    }

    /// Returns the host wake event descriptor.
    #[must_use]
    pub fn wake_fd(&self) -> RawFd {
        self.wake_fd.as_raw_fd()
    }

    /// Returns the shared-memory region length used to size the memfd.
    #[must_use]
    pub const fn region_len(&self) -> u64 {
        self.region_len
    }

    /// Returns the node identity hash encoded in the spawned plugin argument.
    #[must_use]
    pub const fn fault_node_hash(&self) -> [u8; 32] {
        self.fault_node_hash
    }

    /// Consumes the setup resources into their owned parts.
    #[must_use]
    pub fn into_parts(self) -> (UnixStream, OwnedFd, OwnedFd, u64, [u8; 32]) {
        (
            self.control_socket,
            self.shmem_fd,
            self.wake_fd,
            self.region_len,
            self.fault_node_hash,
        )
    }
}

/// A spawned QEMU child plus the host descriptors retained for its node.
#[derive(Debug)]
pub struct QemuSpawnedChild {
    pub(super) child: QemuNodeChild,
    pub(super) resources: QemuSpawnHostResources,
}

/// Failed guarded image preparation with optional unreaped helper ownership.
///
/// Callers must transfer an unreaped helper into their attempt-wide process
/// owner before dropping the error. Errors without a child attest that no
/// helper was spawned or that every spawned helper was synchronously reaped.
#[derive(Debug, Error)]
#[error("{source}")]
pub struct QemuGuardedImagePreparationError {
    pub(super) source: QemuSpawnError,
    pub(super) child: Option<QemuNodeChild>,
}

impl QemuGuardedImagePreparationError {
    /// Takes the unique wait authority for an unreaped image-tool helper.
    #[must_use]
    pub fn take_unreaped_child(&mut self) -> Option<QemuNodeChild> {
        self.child.take()
    }
}

impl QemuSpawnedChild {
    /// Consumes the spawn result into its node child and retained host resources.
    #[must_use]
    pub fn into_parts(self) -> (QemuNodeChild, QemuSpawnHostResources) {
        (self.child, self.resources)
    }
}

/// Errors returned while preparing or spawning a QEMU child.
#[derive(Debug, Error)]
pub enum QemuSpawnError {
    /// The shared-memory region length was zero.
    #[error("shared-memory region length must be non-zero")]
    RegionLengthZero,
    /// The shared-memory region length cannot be represented by `ftruncate`.
    #[error("shared-memory region length {region_len} is too large for ftruncate")]
    RegionLengthTooLarge {
        /// Requested shared-memory region length.
        region_len: u64,
    },
    /// A Linux descriptor or process operation failed.
    #[error("{operation} failed: {source}")]
    Io {
        /// Operation being attempted.
        operation: &'static str,
        /// Underlying OS error.
        source: io::Error,
    },
    /// A guarded image-tool helper exited unsuccessfully.
    #[error("guarded qemu-img operation `{operation}` failed with {status}")]
    GuardedImageTool {
        /// Stable preparation operation.
        operation: &'static str,
        /// Rendered process exit status.
        status: String,
    },
    /// A guarded image-tool helper exceeded its absolute execution deadline.
    #[error("guarded qemu-img operation `{operation}` exceeded its execution deadline")]
    GuardedImageToolTimeout {
        /// Stable preparation operation.
        operation: &'static str,
    },
    /// A guarded QEMU setup probe exceeded its absolute execution deadline.
    #[error("guarded QEMU setup probe exceeded its execution deadline")]
    GuardedQemuProbeTimeout,
    /// A guarded QEMU setup probe exceeded its bounded diagnostic output.
    #[error("guarded QEMU setup probe exceeded its {maximum_bytes}-byte output limit")]
    GuardedQemuProbeOutputLimit {
        /// Maximum bytes retained independently for stdout and stderr.
        maximum_bytes: usize,
    },
    /// A fixed diagnostic trace had the wrong filesystem identity.
    #[error(
        "diagnostic trace `{file}` metadata is invalid: type={file_type_mode:o} links={links} owner={user_id}:{group_id} mode={mode:o}"
    )]
    DiagnosticTraceMetadata {
        /// Fixed trace file name.
        file: &'static str,
        /// Observed file-type mode bits.
        file_type_mode: u32,
        /// Observed hard-link count.
        links: u64,
        /// Observed owning user.
        user_id: libc::uid_t,
        /// Observed owning group.
        group_id: libc::gid_t,
        /// Observed permission and special-mode bits.
        mode: u32,
    },
    /// A fixed diagnostic trace was empty or exceeded its byte limit.
    #[error("diagnostic trace `{file}` length {actual} is outside maximum {maximum}")]
    DiagnosticTraceLength {
        /// Fixed trace file name.
        file: &'static str,
        /// Observed byte length.
        actual: u64,
        /// Fixed maximum byte length.
        maximum: u64,
    },
    /// A fixed diagnostic trace exceeded its line limit.
    #[error("diagnostic trace `{file}` line count {actual} is outside maximum {maximum}")]
    DiagnosticTraceLines {
        /// Fixed trace file name.
        file: &'static str,
        /// Observed newline count.
        actual: usize,
        /// Fixed maximum newline count.
        maximum: usize,
    },
    /// A streamed diagnostic trace contained an invalid complete row.
    #[error("diagnostic trace `{file}` row {line} is malformed: {reason}")]
    DiagnosticTraceMalformed {
        /// Fixed trace file name.
        file: &'static str,
        /// One-based row number.
        line: usize,
        /// Failed row invariant.
        reason: &'static str,
    },
    /// The fixed trace and launch artifacts exceeded aggregate storage admission.
    #[error(
        "diagnostic trace `{file}` uses {trace_bytes} bytes outside aggregate writable maximum {maximum}"
    )]
    DiagnosticTraceExceedsAdmission {
        /// Fixed trace file name.
        file: &'static str,
        /// Trace bytes counted with the other launch artifacts.
        trace_bytes: u64,
        /// Aggregate attempt ceiling.
        maximum: u64,
    },
    /// The fixed trace name or inode changed while being retained.
    #[error("diagnostic trace `{file}` changed during retention")]
    DiagnosticTraceChanged {
        /// Fixed trace file name.
        file: &'static str,
    },
    /// The fixed trace was not valid UTF-8 text.
    #[error("diagnostic trace `{file}` is not UTF-8: {source}")]
    DiagnosticTraceUtf8 {
        /// Fixed trace file name.
        file: &'static str,
        /// UTF-8 decoding failure.
        #[source]
        source: std::string::FromUtf8Error,
    },
    /// A disk-backed fresh launch omitted its immutable root image.
    #[error("fresh disk-backed QEMU preparation requires one root image")]
    FreshRootImageMissing,
    /// A diskless fresh launch was paired with an unexpected root image.
    #[error("diskless fresh QEMU preparation received an unexpected root image")]
    FreshRootImageUnexpected,
    /// Guarded fresh preparation requires a path immune to cwd changes.
    #[error("guarded qemu-img path must be absolute: {path}")]
    FreshImageToolPath {
        /// Rejected adjacent image-tool path.
        path: PathBuf,
    },
    /// The immutable root image has no bytes.
    #[error("fresh QEMU root image is empty: {path}")]
    FreshRootImageEmpty {
        /// Root-image path used only for diagnostics.
        path: PathBuf,
    },
    /// Fresh image-tool output has not been completely sealed.
    #[error("fresh QEMU generation artifacts are not ready: {path}")]
    FreshArtifactsNotReady {
        /// Descriptor-pinned generation path used only for diagnostics.
        path: PathBuf,
    },
    /// The guarded run directory lacks its pre-provisioned device-state container.
    #[error("guarded QEMU launch requires pre-provisioned device-state container {path}")]
    MissingPreparedDeviceState {
        /// Required device-state container path.
        path: PathBuf,
    },
    /// The retained run-directory descriptor no longer names its opened inode.
    #[error("prepared QEMU run-directory identity changed: {path}")]
    PreparedRunDirectoryChanged {
        /// Original diagnostic path of the pinned directory.
        path: PathBuf,
    },
    /// The device-state name no longer resolves to the retained regular file.
    #[error("prepared device-state identity changed: {path}")]
    PreparedDeviceStateChanged {
        /// Original diagnostic path of the device-state container.
        path: PathBuf,
    },
    /// The command, admitted ceiling, or attempt lifecycle differs from preparation.
    #[error("prepared QEMU run directory is bound to a different launch admission")]
    PreparedLaunchAdmissionChanged,
    /// A prepared writable artifact has an invalid length.
    #[error("prepared QEMU artifact is not ready: {path}")]
    PreparedArtifactNotReady {
        /// Descriptor-pinned artifact path used only for diagnostics.
        path: PathBuf,
    },
    /// The complete prepared artifact pair exceeds the aggregate quota.
    #[error(
        "prepared artifacts use {device_state_bytes} device-state bytes and {root_overlay_bytes} root-overlay bytes, above maximum {maximum}"
    )]
    PreparedArtifactsTooLarge {
        /// Logical device-state bytes.
        device_state_bytes: u64,
        /// Logical root-overlay bytes.
        root_overlay_bytes: u64,
        /// Admitted aggregate writable-byte ceiling.
        maximum: u64,
    },
    /// A declared exact restore exceeds the aggregate writable-byte admission.
    #[error(
        "exact checkpoint artifacts use {device_state_bytes} device-state bytes, {root_overlay_bytes} root-overlay bytes, and {ram_bytes} RAM bytes, above maximum {maximum}"
    )]
    PreparedExactCheckpointArtifactsTooLarge {
        /// Declared device-state bytes.
        device_state_bytes: u64,
        /// Declared root-overlay bytes.
        root_overlay_bytes: u64,
        /// Sum of every declared RAM layer.
        ram_bytes: u64,
        /// Admitted aggregate writable-byte ceiling.
        maximum: u64,
    },
    /// Exact-checkpoint admission metadata could not be allocated.
    #[error("exact checkpoint artifact-set admission allocation failed")]
    PreparedExactCheckpointAdmissionAllocation,
    /// An exact-checkpoint materialization set is incomplete.
    #[error("prepared exact-checkpoint materialization is not ready: {path}")]
    PreparedExactCheckpointNotReady {
        /// Pinned generation path used only for diagnostics.
        path: PathBuf,
    },
    /// The exact device-state input has an invalid declared byte length.
    #[error(
        "prepared exact device-state length {length} is outside the admitted maximum {maximum}"
    )]
    PreparedDeviceStateLength {
        /// Declared exact checkpoint bytes.
        length: u64,
        /// Admitted aggregate writable-byte ceiling.
        maximum: u64,
    },
    /// The exact device-state input is absent or incomplete.
    #[error("prepared sealed device-state input is absent or incomplete")]
    PreparedDeviceStateNotReady,
    /// A materialized exact descriptor input is shorter or longer than declared.
    #[error("prepared exact input is incomplete: expected {expected} bytes, found {actual}")]
    PreparedExactInputIncomplete {
        /// Declared complete checkpoint length.
        expected: u64,
        /// Bytes written or found in the pinned file.
        actual: u64,
    },
    /// The root-overlay name no longer resolves to the retained regular file.
    #[error("prepared root-overlay identity changed: {path}")]
    PreparedRootOverlayChanged {
        /// Original diagnostic path of the root overlay.
        path: PathBuf,
    },
    /// The exact root overlay has an invalid declared byte length.
    #[error(
        "prepared exact root-overlay length {length} is outside the admitted maximum {maximum}"
    )]
    PreparedRootOverlayLength {
        /// Declared exact checkpoint bytes.
        length: u64,
        /// Conservative aggregate writable-byte share.
        maximum: u64,
    },
    /// The exact root-overlay destination already exists.
    #[error("prepared exact root-overlay destination already exists: {path}")]
    PreparedRootOverlayAlreadyExists {
        /// Pinned root-overlay path used only for diagnostics.
        path: PathBuf,
    },
    /// The exact root overlay is absent or remains incomplete.
    #[error("prepared exact root-overlay materialization is not ready: {path}")]
    PreparedRootOverlayNotReady {
        /// Pinned root-overlay path used only for diagnostics.
        path: PathBuf,
    },
    /// The materialized root overlay is shorter or longer than declared.
    #[error("prepared exact root overlay is incomplete: expected {expected} bytes, found {actual}")]
    PreparedRootOverlayIncomplete {
        /// Declared complete checkpoint length.
        expected: u64,
        /// Bytes written or found in the pinned file.
        actual: u64,
    },
    /// The guarded child would retain root or a supervisor credential.
    #[error(
        "QEMU child credentials must be non-root and distinct from the supervisor: {user_id}:{group_id}"
    )]
    InvalidChildCredentials {
        /// Requested child user ID.
        user_id: libc::uid_t,
        /// Requested child group ID.
        group_id: libc::gid_t,
    },
    /// The validated launch command exceeds the attempt's admitted ceiling.
    #[error("QEMU launch exceeds admitted attempt resources: {source}")]
    LaunchResources {
        /// Exact launch-resource mismatch.
        source: crate::QemuLaunchResourceError,
    },
}
