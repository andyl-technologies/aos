//! Hot-fork child resource binding, endpoint validation, and barrier collection.

use super::*;

/// Process-lifetime ownership of workers created after a successful fork.
pub(super) struct HotForkChildWorkerOwner {
    pub(super) _control_reader: std::thread::JoinHandle<()>,
    pub(super) _teardown_worker: std::thread::JoinHandle<()>,
}

/// Exact QEMU-staged resource basis installed into one fork child.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct HotForkChildResourceBinding {
    pub(super) parent_process_generation: u64,
    pub(super) child_process_generation: u64,
    pub(super) template_generation: u64,
    pub(super) private_ring_generation: u64,
    pub(super) plugin_endpoint_generation: u64,
    pub(super) plugin_barrier_generation: u64,
    pub(super) control_socket_cookie: u64,
    pub(super) wake_eventfd_id: u64,
    pub(super) source_mapping_start: u64,
    pub(super) source_mapping_length: u64,
    pub(super) source_mapping_offset: u64,
}

impl From<crate::QemuPluginHotForkChildPlan> for HotForkChildResourceBinding {
    fn from(plan: crate::QemuPluginHotForkChildPlan) -> Self {
        Self {
            parent_process_generation: plan.parent_process_generation,
            child_process_generation: plan.child_process_generation,
            template_generation: plan.template_generation,
            private_ring_generation: plan.private_ring_generation,
            plugin_endpoint_generation: plan.plugin_endpoint_generation,
            plugin_barrier_generation: plan.plugin_barrier_generation,
            control_socket_cookie: plan.control_socket_cookie,
            wake_eventfd_id: plan.wake_eventfd_id,
            source_mapping_start: plan.source_mapping_start,
            source_mapping_length: plan.source_mapping_length,
            source_mapping_offset: plan.source_mapping_offset,
        }
    }
}

/// Exact process-local state of the plugin fork-child transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HotForkChildRuntimeSnapshot {
    /// Closed internal lifecycle phase.
    pub(super) phase: u8,
    /// Exact sealed worker accounting observed in this process.
    pub(super) workers: WorkerQuiescenceSnapshot,
    /// Whether the retained callback barrier remains held.
    pub(super) callbacks_held: bool,
    /// Whether the branch-private ring mapping has been installed.
    pub(super) mapping_installed: bool,
    /// Exact staged resource basis installed in this process, if any.
    pub(super) binding: HotForkChildResourceBinding,
}

/// Failure while replacing template-process resources in a fork child.
#[derive(Debug, Error)]
pub(super) enum HotForkChildRuntimeError {
    /// This process already attempted or completed child initialization.
    #[error("fork-child runtime initialization is unavailable in phase {phase}")]
    WrongPhase {
        /// Current closed child-runtime phase.
        phase: u8,
    },
    /// The callback, ring, or worker barrier was not fully quiescent.
    #[error("fork-child runtime requires the complete held template barrier")]
    TemplateNotQuiescent,
    /// The staged child generation was not the exact successor of this runtime.
    #[error("fork-child process generation did not exactly advance the template")]
    ProcessGeneration,
    /// The private setup-region mapping could not be installed and revalidated.
    #[error("fork-child private setup mapping failed")]
    Mapping {
        /// Exact mapping or layout failure.
        source: crate::setup::PluginSetupChildMappingError,
    },
    /// The replacement control endpoint could not be duplicated.
    #[error("fork-child control endpoint duplication failed")]
    DuplicateControl {
        /// Underlying descriptor duplication failure.
        source: std::io::Error,
    },
    /// Callback-held teardown routes could not be rebound.
    #[error("fork-child teardown route replacement failed")]
    TeardownRoute,
    /// Inherited parked worker accounting could not be reset safely.
    #[error("fork-child worker accounting reset failed")]
    WorkerReset {
        /// Exact inherited worker-state failure.
        source: WorkerForkChildResetError,
    },
    /// The optional fingerprint worker could not be recreated.
    #[error("fork-child fingerprint worker initialization failed")]
    FingerprintWorker {
        /// Underlying worker construction failure.
        source: LiveVcpuTimeCallbackError,
    },
    /// The replacement teardown worker cannot address the exact mapped slot.
    #[error("fork-child teardown slot is unavailable")]
    TeardownSlot {
        /// Underlying mapped-region access failure.
        source: crucible_qemu_shmem::MappedSetupRegionAccessError,
    },
    /// A required replacement worker thread could not be created.
    #[error("fork-child {worker} thread creation failed")]
    WorkerSpawn {
        /// Stable worker role.
        worker: &'static str,
        /// Underlying thread creation failure.
        source: std::io::Error,
    },
    /// The process-local replacement worker owner was poisoned or occupied.
    #[error("fork-child worker ownership is unavailable")]
    WorkerOwner,
    /// Fresh workers have not all reached their held receive boundary.
    #[error("fork-child workers have not reached the complete parked set")]
    WorkersNotReady,
    /// The private ring mapping was not held and drained at release.
    #[error("fork-child private ring barrier is not quiescent")]
    RingBarrier,
}

/// Rejects checkpoint handoff when guest RX ownership is ambiguous.
pub(super) fn check_hot_fork_network_rx(
    live: Option<&live_callbacks::LiveVcpuTimeCallbackState>,
    action: u32,
) -> Result<(), std::os::raw::c_int> {
    if matches!(
        action,
        crate::QEMU_PLUGIN_HOT_FORK_BARRIER_HOLD | crate::QEMU_PLUGIN_HOT_FORK_BARRIER_QUERY
    ) && live.is_some_and(live_callbacks::LiveVcpuTimeCallbackState::network_rx_commit_uncertain)
    {
        return Err(-libc::EPROTO);
    }

    Ok(())
}

/// Checks RX ownership before and after acquiring the barrier's factual state.
pub(super) fn collect_hot_fork_state_with_network_rx_check<T>(
    live: Option<&live_callbacks::LiveVcpuTimeCallbackState>,
    action: u32,
    collect: impl FnOnce() -> Result<T, std::os::raw::c_int>,
) -> Result<T, std::os::raw::c_int> {
    check_hot_fork_network_rx(live, action)?;
    let snapshot = collect()?;

    // An RX callback may fail after the entry check but before the acquired
    // quiescence snapshot. Recheck after observing in-flight work.
    check_hot_fork_network_rx(live, action)?;
    Ok(snapshot)
}

pub(super) extern "C" fn crucible_qemu_plugin_hot_fork_barrier(
    action: u32,
    status: *mut crate::QemuPluginHotForkBarrierStatus,
    userdata: *mut std::ffi::c_void,
) -> std::os::raw::c_int {
    if status.is_null() || userdata.is_null() {
        return -libc::EINVAL;
    }
    // SAFETY: registration passes the stable pinned runtime-owner address, and
    // production retains that allocation for the QEMU process lifetime.
    let state = unsafe { &*userdata.cast::<OwnedCallbackRuntimeState>() };
    let snapshot = collect_hot_fork_state_with_network_rx_check(
        state
            .live_vcpu_time
            .as_ref()
            .map(|live| live.as_ref().get_ref()),
        action,
        || {
            let snapshot = match action {
                crate::QEMU_PLUGIN_HOT_FORK_BARRIER_HOLD => {
                    let snapshot = state.quiescence.hold_hot_fork();
                    let Ok(rings) = state.setup.mapped_region().hold_hot_fork_ring_io() else {
                        state.quiescence.release_hot_fork();
                        return Err(-libc::EPROTO);
                    };
                    let workers = state.workers.hold();
                    if !state.mapping_excluded_from_child.load(Ordering::Acquire) {
                        if let Err(error) =
                            state.setup.mapped_region().exclude_from_hot_fork_child()
                        {
                            state.workers.release();
                            let _released_rings =
                                state.setup.mapped_region().release_hot_fork_ring_io();
                            state.quiescence.release_hot_fork();
                            return Err(hot_fork_mapping_disposition_status(error));
                        }
                        state
                            .mapping_excluded_from_child
                            .store(true, Ordering::Release);
                    }
                    (snapshot, rings, workers)
                }
                crate::QEMU_PLUGIN_HOT_FORK_BARRIER_QUERY => {
                    let snapshot = state.quiescence.snapshot();
                    let Ok(rings) = state.setup.mapped_region().hot_fork_ring_io_snapshot() else {
                        return Err(-libc::EPROTO);
                    };
                    let workers = state.workers.snapshot();
                    (snapshot, rings, workers)
                }
                crate::QEMU_PLUGIN_HOT_FORK_BARRIER_RELEASE => {
                    if state.mapping_excluded_from_child.load(Ordering::Acquire) {
                        if let Err(error) = state
                            .setup
                            .mapped_region()
                            .restore_hot_fork_parent_inheritance()
                        {
                            return Err(hot_fork_mapping_disposition_status(error));
                        }
                        state
                            .mapping_excluded_from_child
                            .store(false, Ordering::Release);
                    }
                    let Ok(rings) = state.setup.mapped_region().release_hot_fork_ring_io() else {
                        return Err(-libc::EPROTO);
                    };
                    let snapshot = state.quiescence.release_hot_fork();
                    let workers = state.workers.release();
                    (snapshot, rings, workers)
                }
                _ => return Err(-libc::EINVAL),
            };
            Ok(snapshot)
        },
    );
    let (snapshot, rings, workers) = match snapshot {
        Ok(snapshot) => snapshot,
        Err(status) => return status,
    };
    if snapshot.hot_fork_held != workers.held {
        return -libc::EPROTO;
    }
    let Ok(struct_size) =
        u32::try_from(std::mem::size_of::<crate::QemuPluginHotForkBarrierStatus>())
    else {
        return -libc::EOVERFLOW;
    };
    let flags = (u32::from(snapshot.hot_fork_held) * crate::QEMU_PLUGIN_HOT_FORK_BARRIER_FLAG_HELD)
        | (u32::from(snapshot.teardown_closed) * crate::QEMU_PLUGIN_HOT_FORK_BARRIER_FLAG_TEARDOWN)
        | (u32::from(state.mapping_excluded_from_child.load(Ordering::Acquire))
            * crate::QEMU_PLUGIN_HOT_FORK_BARRIER_FLAG_MAPPING_DONTFORK);
    // SAFETY: the caller supplied a non-null out pointer for this synchronous
    // callback. The fixed C/Rust ABI layouts are checked by QEMU before use.
    unsafe {
        status.write(crate::QemuPluginHotForkBarrierStatus {
            schema_version: crate::QEMU_PLUGIN_HOT_FORK_BARRIER_STATUS_VERSION,
            struct_size,
            flags,
            reserved: 0,
            in_flight: snapshot.in_flight,
            ring_count: rings.ring_count(),
            rings_held: rings.held_rings(),
            ring_producers_in_flight: rings.producers_in_flight(),
            ring_consumers_in_flight: rings.consumers_in_flight(),
            worker_mask: workers.worker_mask,
            parked_worker_mask: workers.parked_mask,
            pending_worker_mask: workers.pending_mask,
            worker_operations_in_flight: workers.operations_in_flight,
        });
    }
    0
}

pub(super) extern "C" fn crucible_qemu_plugin_hot_fork_child_runtime(
    action: u32,
    plan: *const crate::QemuPluginHotForkChildPlan,
    status: *mut crate::QemuPluginHotForkChildStatus,
    userdata: *mut std::ffi::c_void,
) -> std::os::raw::c_int {
    if status.is_null() || userdata.is_null() {
        return -libc::EINVAL;
    }

    // SAFETY: registration passes the stable pinned runtime-owner address.
    // QEMU invokes initialization/release only while the complete plugin
    // barrier excludes every callback and inherited worker operation.
    let state = unsafe { &mut *userdata.cast::<OwnedCallbackRuntimeState>() };
    let result = match action {
        crate::QEMU_PLUGIN_HOT_FORK_CHILD_INITIALIZE => {
            if plan.is_null() {
                return -libc::EINVAL;
            }
            // SAFETY: QEMU retains the fixed-layout plan for this synchronous
            // callback invocation, and the non-null pointer is read only once.
            let plan = unsafe { *plan };
            if let Some(rejected) = hot_fork_child_plan_rejection(&plan, state) {
                // The child's stderr is its branch-private diagnostics stream
                // by now, so the host learns which check failed.
                emit_control_worker_diagnostic(&format!(
                    "hot-fork child plan rejected: {rejected}"
                ));
                return -libc::EPROTO;
            }
            let Some(identity) = crucible_qemu_shmem::SetupRegionBackingIdentity::from_parts(
                plan.shmem_device,
                plan.shmem_inode,
                plan.shmem_length,
            ) else {
                return -libc::EPROTO;
            };
            // SAFETY: the plan guarantees that QEMU owns this descriptor for
            // the synchronous callback. Installation duplicates the mapping,
            // not descriptor ownership, before the callback returns.
            let private_ring_fd = unsafe { BorrowedFd::borrow_raw(plan.private_ring_fd) };
            // SAFETY: the process-lifetime owner was pinned before registration
            // and the mutable reference is not used to move it.
            let state = unsafe { Pin::new_unchecked(state) };
            state.prepare_hot_fork_child(private_ring_fd, identity, plan.into())
        }
        crate::QEMU_PLUGIN_HOT_FORK_CHILD_QUERY => Ok(state.hot_fork_child_snapshot()),
        crate::QEMU_PLUGIN_HOT_FORK_CHILD_RELEASE => state.release_hot_fork_child(),
        _ => return -libc::EINVAL,
    };
    let snapshot = match result {
        Ok(snapshot) => snapshot,
        Err(error) => {
            emit_control_worker_diagnostic(&format!(
                "hot-fork child runtime action {action} failed: {error}"
            ));
            return hot_fork_child_runtime_status(error);
        }
    };

    let Ok(struct_size) = u32::try_from(std::mem::size_of::<crate::QemuPluginHotForkChildStatus>())
    else {
        return -libc::EOVERFLOW;
    };
    let workers_ready = snapshot.phase == CHILD_RUNTIME_WORKERS_HELD
        && snapshot.workers.held
        && snapshot.workers.parked_mask == snapshot.workers.worker_mask
        && snapshot.workers.pending_mask == 0
        && snapshot.workers.operations_in_flight == 0;
    let flags = (u32::from(snapshot.callbacks_held)
        * crate::QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_CALLBACKS_HELD)
        | (u32::from(snapshot.mapping_installed)
            * crate::QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_MAPPING_INSTALLED)
        | (u32::from(workers_ready) * crate::QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_WORKERS_READY)
        | (u32::from(snapshot.phase == CHILD_RUNTIME_ACTIVE)
            * crate::QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_ACTIVE)
        | (u32::from(snapshot.phase == CHILD_RUNTIME_FAILED)
            * crate::QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_FAILED);
    // SAFETY: the caller supplied a non-null out pointer for this synchronous
    // callback. QEMU validates the exact fixed layout before using the result.
    unsafe {
        status.write(crate::QemuPluginHotForkChildStatus {
            schema_version: crate::QEMU_PLUGIN_HOT_FORK_CHILD_STATUS_VERSION,
            struct_size,
            flags,
            phase: u32::from(snapshot.phase),
            parent_process_generation: snapshot.binding.parent_process_generation,
            child_process_generation: snapshot.binding.child_process_generation,
            template_generation: snapshot.binding.template_generation,
            private_ring_generation: snapshot.binding.private_ring_generation,
            plugin_endpoint_generation: snapshot.binding.plugin_endpoint_generation,
            plugin_barrier_generation: snapshot.binding.plugin_barrier_generation,
            control_socket_cookie: snapshot.binding.control_socket_cookie,
            wake_eventfd_id: snapshot.binding.wake_eventfd_id,
            source_mapping_start: snapshot.binding.source_mapping_start,
            source_mapping_length: snapshot.binding.source_mapping_length,
            source_mapping_offset: snapshot.binding.source_mapping_offset,
            worker_mask: snapshot.workers.worker_mask,
            parked_worker_mask: snapshot.workers.parked_mask,
            pending_worker_mask: snapshot.workers.pending_mask,
            worker_operations_in_flight: snapshot.workers.operations_in_flight,
        });
    }
    0
}

pub(super) const HOT_FORK_ENDPOINT_FDINFO_MAX_BYTES: u64 = 4_096;

/// Returns the first check a fork-child plan fails, named for diagnostics.
///
/// Every check is a protocol invariant between QEMU's plan and the runtime
/// state the plugin sealed at registration; the first failure is reported
/// because later checks describe the same plan.
pub(super) fn hot_fork_child_plan_rejection(
    plan: &crate::QemuPluginHotForkChildPlan,
    state: &OwnedCallbackRuntimeState,
) -> Option<&'static str> {
    let expected_size = std::mem::size_of::<crate::QemuPluginHotForkChildPlan>();
    let checks: [(&'static str, bool); 21] = [
        (
            "schema version",
            plan.schema_version == crate::QEMU_PLUGIN_HOT_FORK_CHILD_PLAN_VERSION,
        ),
        (
            "struct size",
            usize::try_from(plan.struct_size).ok() == Some(expected_size),
        ),
        ("flags", plan.flags == 0),
        ("reserved", plan.reserved == 0),
        (
            "process generation",
            hot_fork_child_process_generation_matches(plan, state.process_generation),
        ),
        ("template generation", plan.template_generation != 0),
        ("private ring generation", plan.private_ring_generation != 0),
        (
            "plugin endpoint generation",
            plan.plugin_endpoint_generation != 0,
        ),
        (
            "plugin barrier generation",
            plan.plugin_barrier_generation != 0,
        ),
        ("control socket cookie", plan.control_socket_cookie != 0),
        ("wake eventfd id", plan.wake_eventfd_id != 0),
        ("reserved fd", plan.reserved_fd == -1),
        ("private ring fd", plan.private_ring_fd >= 0),
        ("control fd", plan.control_fd == state.control_fd),
        ("wake fd", plan.wake_fd == state.setup.wake_fd().as_raw_fd()),
        (
            "private ring fd distinct from control fd",
            plan.private_ring_fd != plan.control_fd,
        ),
        (
            "private ring fd distinct from wake fd",
            plan.private_ring_fd != plan.wake_fd,
        ),
        (
            "worker mask",
            plan.worker_mask == state.workers.worker_mask(),
        ),
        (
            "endpoint identity",
            hot_fork_child_endpoint_identity_matches(plan),
        ),
        (
            "mapping basis",
            hot_fork_child_mapping_basis_matches(plan, &state.setup),
        ),
        ("plan", true),
    ];
    checks
        .into_iter()
        .find_map(|(name, holds)| (!holds).then_some(name))
}

pub(super) fn hot_fork_child_endpoint_identity_matches(
    plan: &crate::QemuPluginHotForkChildPlan,
) -> bool {
    hot_fork_control_socket_cookie(plan.control_fd).ok() == Some(plan.control_socket_cookie)
        && hot_fork_wake_eventfd_id(plan.wake_fd).ok() == Some(plan.wake_eventfd_id)
}

/// Returns the whole-page VMA extent that a shared mapping of `length` spans.
///
/// The setup region length is an exact protocol value while QEMU binds and
/// reports the page-rounded mapping, so the plan is compared at page
/// granularity.
pub(super) fn host_mapping_extent(length: u64) -> u64 {
    // SAFETY: sysconf reads a process-constant kernel parameter and touches no
    // memory owned by this crate.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = u64::try_from(page).unwrap_or(4096).max(1);
    length
        .checked_add(page - 1)
        .map_or(u64::MAX, |rounded| rounded - rounded % page)
}

pub(super) fn hot_fork_child_mapping_basis_matches(
    plan: &crate::QemuPluginHotForkChildPlan,
    setup: &crate::setup::PluginSetupCompletion,
) -> bool {
    usize::try_from(plan.source_mapping_start).ok() == Some(setup.mapped_region().mapping_start())
        && plan.source_mapping_length == host_mapping_extent(setup.mapped_region().region_len())
        && plan.source_mapping_length == host_mapping_extent(plan.shmem_length)
        && plan.source_mapping_offset == 0
        && plan
            .source_mapping_start
            .checked_add(plan.source_mapping_length)
            .is_some()
}

pub(super) fn hot_fork_child_process_generation_matches(
    plan: &crate::QemuPluginHotForkChildPlan,
    current: u64,
) -> bool {
    current != 0
        && plan.parent_process_generation == current
        && current.checked_add(1) == Some(plan.child_process_generation)
}

pub(super) fn hot_fork_control_socket_cookie(descriptor: std::os::fd::RawFd) -> io::Result<u64> {
    let mut cookie = 0_u64;
    let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
    let status =
        // SAFETY: `cookie` and `length` are valid output buffers for SO_COOKIE.
        unsafe {
            libc::getsockopt(
                descriptor,
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                std::ptr::from_mut(&mut cookie).cast(),
                &mut length,
            )
        };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<u64>() || cookie == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control socket returned an invalid SO_COOKIE",
        ));
    }
    Ok(cookie)
}

// The versioned child plan carries kernel eventfd-id plus one; zero is absent.
pub(super) fn hot_fork_wake_eventfd_id(descriptor: std::os::fd::RawFd) -> io::Result<u64> {
    let path = format!("/proc/self/fdinfo/{descriptor}");
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(HOT_FORK_ENDPOINT_FDINFO_MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > HOT_FORK_ENDPOINT_FDINFO_MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "eventfd fdinfo exceeds its fixed bound",
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("eventfd fdinfo is not UTF-8: {error}"),
        )
    })?;
    hot_fork_eventfd_identity_token_from_fdinfo(text)
}

pub(super) fn hot_fork_eventfd_identity_token_from_fdinfo(text: &str) -> io::Result<u64> {
    let mut identity = None;
    for line in text.lines() {
        let Some(value) = line.strip_prefix("eventfd-id:") else {
            continue;
        };
        if identity.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "eventfd fdinfo repeats eventfd-id",
            ));
        }
        let parsed = value.trim().parse::<u64>().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("eventfd-id is invalid: {error}"),
            )
        })?;
        // Linux may allocate eventfd ID zero. The versioned plan uses a
        // one-based token so zero can keep denoting an absent identity.
        identity = Some(parsed.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "eventfd-id exceeds token range")
        })?);
    }
    identity.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "eventfd fdinfo omits eventfd-id",
        )
    })
}

pub(super) fn hot_fork_child_runtime_status(
    error: HotForkChildRuntimeError,
) -> std::os::raw::c_int {
    match error {
        HotForkChildRuntimeError::WrongPhase { .. } => -libc::EALREADY,
        HotForkChildRuntimeError::WorkersNotReady => -libc::EAGAIN,
        HotForkChildRuntimeError::DuplicateControl { source }
        | HotForkChildRuntimeError::WorkerSpawn { source, .. } => source
            .raw_os_error()
            .filter(|errno| *errno > 0)
            .map_or(-libc::EIO, |errno| -errno),
        HotForkChildRuntimeError::TemplateNotQuiescent
        | HotForkChildRuntimeError::ProcessGeneration
        | HotForkChildRuntimeError::Mapping { .. }
        | HotForkChildRuntimeError::TeardownRoute
        | HotForkChildRuntimeError::WorkerReset { .. }
        | HotForkChildRuntimeError::FingerprintWorker { .. }
        | HotForkChildRuntimeError::TeardownSlot { .. }
        | HotForkChildRuntimeError::WorkerOwner
        | HotForkChildRuntimeError::RingBarrier => -libc::EPROTO,
    }
}

pub(super) fn hot_fork_mapping_disposition_status(
    error: crucible_qemu_shmem::HotForkMappingDispositionError,
) -> std::os::raw::c_int {
    match error {
        crucible_qemu_shmem::HotForkMappingDispositionError::Unsupported => -libc::ENOTSUP,
        crucible_qemu_shmem::HotForkMappingDispositionError::Madvise { source, .. } => source
            .raw_os_error()
            .filter(|errno| *errno > 0)
            .map_or(-libc::EIO, |errno| -errno),
    }
}
