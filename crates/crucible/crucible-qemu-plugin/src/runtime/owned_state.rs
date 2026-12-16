//! Pinned plugin callback runtime state, registration masks, and hot-fork barrier handling.

use std::os::fd::AsRawFd;
use std::sync::atomic::AtomicI32;

use super::*;

/// Bit mask describing callback families owned by the installed plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedCallbackRegistrationMask {
    bits: u16,
}

impl OwnedCallbackRegistrationMask {
    const VCPU: u16 = 1 << 0;
    const NETWORK: u16 = 1 << 1;
    const BLOCK: u16 = 1 << 2;
    const NINEP: u16 = 1 << 3;
    const ACCELERATOR: u16 = 1 << 4;
    const WHITEBOX: u16 = 1 << 5;
    pub(super) const BASE_REQUIRED: u16 =
        Self::VCPU | Self::NETWORK | Self::BLOCK | Self::NINEP | Self::ACCELERATOR;

    pub(super) const fn base_required() -> Self {
        Self {
            bits: Self::BASE_REQUIRED,
        }
    }

    pub(super) const fn with_whitebox(mut self) -> Self {
        self.bits |= Self::WHITEBOX;
        self
    }

    pub(super) fn required_for(args: &PluginArgs) -> Self {
        let whitebox = if args.whitebox().is_on() {
            Self::WHITEBOX
        } else {
            0
        };
        Self {
            bits: Self::BASE_REQUIRED | whitebox,
        }
    }

    pub(super) fn validate_for(
        self,
        args: &PluginArgs,
    ) -> Result<(), OwnedCallbackRegistrationError> {
        let required = Self::required_for(args);
        if self == required {
            Ok(())
        } else {
            Err(OwnedCallbackRegistrationError::IncompleteRegistrationMask {
                required: required.bits(),
                actual: self.bits(),
            })
        }
    }

    /// Returns the raw stable bit representation used in diagnostics and tests.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.bits
    }
}

/// Heap-stable state addressed by future QEMU callback userdata pointers.
///
/// The setup mapping and wake descriptor move into this allocation before any
/// owned callback may be registered. The allocation remains pinned while the
/// proof is live, so moving the proof never moves callback-addressable state.
pub(crate) struct OwnedCallbackRuntimeState {
    pub(super) quiescence: Arc<LiveCallbackQuiescence>,
    pub(super) workers: Arc<LiveWorkerQuiescence>,
    pub(super) teardown_router: Arc<LiveRuntimeTeardownRouter>,
    pub(super) live_vcpu_time: Option<Pin<Box<live_callbacks::LiveVcpuTimeCallbackState>>>,
    pub(super) live_whitebox: Option<Pin<Box<live_whitebox::LiveWhiteboxState>>>,
    pub(super) setup: PluginSetupCompletion,
    pub(super) coverage: Option<LiveBasicBlockCoverage>,
    pub(super) mapping_excluded_from_child: AtomicBool,
    pub(super) child_runtime_state: AtomicU8,
    pub(super) child_mapping_installed: AtomicBool,
    pub(super) child_binding: Mutex<Option<HotForkChildResourceBinding>>,
    pub(super) child_workers: Mutex<Option<HotForkChildWorkerOwner>>,
    pub(super) process_generation: u64,
    pub(super) slot_index: u32,
    pub(super) control_fd: std::os::fd::RawFd,
    pub(super) control_reader_fd: AtomicI32,
    pub(super) control_interrupt_fd: AtomicI32,
    pub(super) control_fds_owner_pid: AtomicI32,
    pub(super) inherited_fds: Option<crate::PluginInheritedFds>,
    pub(super) request_shutdown: QemuRequestShutdownFn,
    #[cfg(test)]
    pub(super) allow_missing_fault_command_state: bool,
    pub(super) _pin: PhantomPinned,
}

impl OwnedCallbackRuntimeState {
    pub(super) fn pin(
        worker_mask: u64,
        setup: PluginSetupCompletion,
        teardown_router: Arc<LiveRuntimeTeardownRouter>,
        process_generation: u64,
        slot_index: u32,
        control_fd: std::os::fd::RawFd,
        control_reader_fd: std::os::fd::RawFd,
        control_interrupt_fd: std::os::fd::RawFd,
        inherited_fds: Option<crate::PluginInheritedFds>,
        request_shutdown: QemuRequestShutdownFn,
    ) -> Pin<Box<Self>> {
        // SAFETY: `getpid` is always safe and returns the current process id.
        let owner_pid = unsafe { libc::getpid() };
        Box::pin(Self {
            quiescence: Arc::new(LiveCallbackQuiescence::new()),
            workers: LiveWorkerQuiescence::new(worker_mask),
            teardown_router,
            live_vcpu_time: None,
            live_whitebox: None,
            setup,
            coverage: None,
            mapping_excluded_from_child: AtomicBool::new(false),
            child_runtime_state: AtomicU8::new(CHILD_RUNTIME_TEMPLATE),
            child_mapping_installed: AtomicBool::new(false),
            child_binding: Mutex::new(None),
            child_workers: Mutex::new(None),
            process_generation,
            slot_index,
            control_fd,
            control_reader_fd: AtomicI32::new(control_reader_fd),
            control_interrupt_fd: AtomicI32::new(control_interrupt_fd),
            control_fds_owner_pid: AtomicI32::new(owner_pid),
            inherited_fds,
            request_shutdown,
            #[cfg(test)]
            allow_missing_fault_command_state: false,
            _pin: PhantomPinned,
        })
    }

    pub(super) fn control_teardown_handle(
        &self,
        process_generation: u64,
    ) -> Result<LiveControlTeardownHandle, crucible_qemu_shmem::MappedSetupRegionAccessError> {
        let slot = self.setup.mapped_region().node_slot(self.slot_index)?;
        Ok(LiveControlTeardownHandle {
            quiescence: Arc::clone(&self.quiescence),
            header_address: std::ptr::from_ref(self.setup.mapped_region().header()) as usize,
            slot_address: std::ptr::from_ref(slot) as usize,
            wake_fd: self.setup.wake_fd().as_raw_fd(),
            control_callback_witness: self
                .live_vcpu_time
                .as_ref()
                .map(|live| Arc::clone(&live.control_callback_witness)),
            region_identity: self.setup.mapped_region().backing_identity(),
            slot_index: self.slot_index,
            process_generation,
        })
    }

    /// Installs private child resources and starts every replacement worker.
    ///
    /// The caller invokes this only in the fork child after QEMU has replaced
    /// the manifest control and wake descriptor numbers. Callback, ring, and
    /// worker barriers remain held on success; QEMU must poll
    /// [`Self::hot_fork_child_snapshot`] and call
    /// [`Self::release_hot_fork_child`] before guest execution resumes.
    pub(super) fn prepare_hot_fork_child(
        mut self: Pin<&mut Self>,
        private_ring_fd: BorrowedFd<'_>,
        expected_identity: crucible_qemu_shmem::SetupRegionBackingIdentity,
        binding: HotForkChildResourceBinding,
    ) -> Result<HotForkChildRuntimeSnapshot, HotForkChildRuntimeError> {
        let state = self.as_ref().get_ref();
        if let Err(phase) =
            state
                .child_runtime_state
                .fetch_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |current| match current {
                        CHILD_RUNTIME_TEMPLATE | CHILD_RUNTIME_ACTIVE => {
                            Some(CHILD_RUNTIME_INITIALIZING)
                        }
                        _ => None,
                    },
                )
        {
            return Err(HotForkChildRuntimeError::WrongPhase { phase });
        }

        // SAFETY: the hot-fork barrier has excluded every callback and worker
        // operation before this method is invoked. Mutating fields in place
        // does not move the pinned runtime or any callback allocation.
        let state = unsafe { self.as_mut().get_unchecked_mut() };
        let result =
            state.prepare_hot_fork_child_inner(private_ring_fd, expected_identity, binding);
        match result {
            Ok(snapshot) => Ok(snapshot),
            Err(error) => {
                state
                    .child_runtime_state
                    .store(CHILD_RUNTIME_FAILED, Ordering::Release);
                Err(error)
            }
        }
    }

    pub(super) fn prepare_hot_fork_child_inner(
        &mut self,
        private_ring_fd: BorrowedFd<'_>,
        expected_identity: crucible_qemu_shmem::SetupRegionBackingIdentity,
        binding: HotForkChildResourceBinding,
    ) -> Result<HotForkChildRuntimeSnapshot, HotForkChildRuntimeError> {
        let callbacks = self.quiescence.snapshot();
        let workers = self.workers.snapshot();
        if !callbacks.hot_fork_held
            || callbacks.teardown_closed
            || callbacks.in_flight != 0
            || !workers.held
            || workers.parked_mask != workers.worker_mask
            || workers.pending_mask != 0
            || workers.operations_in_flight != 0
            || !self.mapping_excluded_from_child.load(Ordering::Acquire)
        {
            return Err(HotForkChildRuntimeError::TemplateNotQuiescent);
        }
        if binding.parent_process_generation != self.process_generation
            || binding.parent_process_generation == 0
            || binding.parent_process_generation.checked_add(1)
                != Some(binding.child_process_generation)
        {
            return Err(HotForkChildRuntimeError::ProcessGeneration);
        }

        self.close_parent_control_duplicates_after_fork(private_ring_fd);
        let control = crate::abi::duplicate_control_stream(self.control_fd)
            .map_err(|source| HotForkChildRuntimeError::DuplicateControl { source })?;
        let child_reader_fd = control.as_raw_fd();
        let control = ControlLifecycleStream::restored_run_via_shared_memory(control);
        let (teardown_sender, teardown_receiver) = mpsc::channel();

        self.child_mapping_installed.store(false, Ordering::Release);
        self.setup
            .install_hot_fork_child_mapping(private_ring_fd, expected_identity)
            .map_err(|source| HotForkChildRuntimeError::Mapping { source })?;
        self.rebind_inherited_hot_fork_descriptors(private_ring_fd);
        self.record_child_control_reader_fd(child_reader_fd);
        self.child_mapping_installed.store(true, Ordering::Release);
        self.mapping_excluded_from_child
            .store(false, Ordering::Release);

        // MADV_DONTFORK deliberately leaves the retained mapping owner unable
        // to dereference its template address until the exact private mapping
        // has been installed. Validate the copied ring barrier only after that
        // replacement is present, but before any replacement worker starts.
        let rings = self
            .setup
            .mapped_region()
            .hot_fork_ring_io_snapshot()
            .map_err(|_source| HotForkChildRuntimeError::TemplateNotQuiescent)?;
        if !rings.quiescent() {
            return Err(HotForkChildRuntimeError::TemplateNotQuiescent);
        }

        self.teardown_router
            .replace(teardown_sender.clone())
            .map_err(|()| HotForkChildRuntimeError::TeardownRoute)?;
        self.workers
            .reset_fork_child_workers()
            .map_err(|source| HotForkChildRuntimeError::WorkerReset { source })?;

        if let Some(live) = self.live_vcpu_time.as_mut() {
            live.as_mut()
                .get_mut()
                .rebind_hot_fork_process_generation(
                    binding.parent_process_generation,
                    binding.child_process_generation,
                )
                .map_err(|_source| HotForkChildRuntimeError::ProcessGeneration)?;
            live.as_mut().get_mut().rebind_stop_caller_identity(
                expected_identity,
                self.slot_index,
                binding.child_process_generation,
            );
            live.as_mut().get_mut().rebind_control_stage_identity(
                expected_identity,
                self.slot_index,
                binding.child_process_generation,
            );
            live.as_mut()
                .get_mut()
                .reinitialize_hot_fork_child_workers(Arc::clone(&self.workers))
                .map_err(|source| HotForkChildRuntimeError::FingerprintWorker { source })?;
        }

        let teardown_handle = self
            .control_teardown_handle(binding.child_process_generation)
            .map_err(|source| HotForkChildRuntimeError::TeardownSlot { source })?;
        let request_shutdown = self.request_shutdown;
        let teardown_workers = Arc::clone(&self.workers);
        let teardown_worker = std::thread::Builder::new()
            .name(String::from("crucible-teardown"))
            .spawn(move || {
                run_runtime_thread_fail_loud("fork-child teardown worker", || {
                    run_teardown_worker(
                        teardown_receiver,
                        teardown_handle,
                        request_shutdown,
                        teardown_workers,
                    );
                });
            })
            .map_err(|source| HotForkChildRuntimeError::WorkerSpawn {
                worker: "teardown",
                source,
            })?;

        let reader_sender = teardown_sender;
        let control_workers = Arc::clone(&self.workers);
        let control_reader = std::thread::Builder::new()
            .name(String::from("crucible-run-control"))
            .spawn(move || {
                run_runtime_thread_fail_loud("fork-child RUN control reader", || {
                    let _delivered = run_control_reader(control, reader_sender, control_workers);
                });
            })
            .map_err(|source| HotForkChildRuntimeError::WorkerSpawn {
                worker: "RUN control reader",
                source,
            })?;

        // Both guards are released before the snapshot below, which takes the
        // binding lock again; holding it across that call deadlocks the child
        // on its own mutex, which the live fork flight surfaced as a child
        // that never greeted on its private QMP endpoint.
        {
            let mut owner = self
                .child_workers
                .lock()
                .map_err(|_poisoned| HotForkChildRuntimeError::WorkerOwner)?;
            if let Some(inherited) = owner.replace(HotForkChildWorkerOwner {
                _control_reader: control_reader,
                _teardown_worker: teardown_worker,
            }) {
                // Inherited JoinHandles belong to parent pthreads that do not
                // exist after fork(); avoid detaching stale pthread_t values.
                std::mem::forget(inherited);
            }
        }
        {
            let mut installed_binding = self
                .child_binding
                .lock()
                .map_err(|_poisoned| HotForkChildRuntimeError::WorkerOwner)?;
            *installed_binding = Some(binding);
        }
        self.process_generation = binding.child_process_generation;
        self.child_runtime_state
            .store(CHILD_RUNTIME_WORKERS_HELD, Ordering::Release);
        Ok(self.hot_fork_child_snapshot())
    }

    /// Closes parent-process duplicate control-socket descriptors that survived
    /// `fork()` because the parent's `crucible-run-control` thread and forgotten
    /// `PluginRuntimeOwner` no longer run destructors in the child.
    fn close_parent_control_duplicates_after_fork(
        &self,
        private_ring_fd: std::os::fd::BorrowedFd<'_>,
    ) {
        // SAFETY: `getpid` is always safe and returns the current process id.
        let current_pid = unsafe { libc::getpid() };
        if current_pid == self.control_fds_owner_pid.load(Ordering::Acquire) {
            return;
        }
        let reader_fd = self.control_reader_fd.swap(-1, Ordering::AcqRel);
        let interrupt_fd = self.control_interrupt_fd.swap(-1, Ordering::AcqRel);
        let active_wake_fd = self.setup.wake_fd().as_raw_fd();
        let ring_fd = private_ring_fd.as_raw_fd();

        for (index, fd) in [reader_fd, interrupt_fd].into_iter().enumerate() {
            if index == 1 && fd == reader_fd {
                continue;
            }
            if fd >= 0 && fd != self.control_fd && fd != active_wake_fd && fd != ring_fd {
                // SAFETY: `fd` belonged exclusively to the parent's dead reader thread
                // or forgotten `PluginRuntimeOwner` and is distinct from every active
                // child descriptor.
                let _ = unsafe { libc::close(fd) };
            }
        }
    }

    fn record_child_control_reader_fd(&self, reader_fd: std::os::fd::RawFd) {
        // SAFETY: `getpid` is always safe and returns the current process id.
        let current_pid = unsafe { libc::getpid() };
        self.control_reader_fd.store(reader_fd, Ordering::Release);
        self.control_interrupt_fd.store(-1, Ordering::Release);
        self.control_fds_owner_pid
            .store(current_pid, Ordering::Release);
    }

    /// Rebinds any inherited launch-time shmem/wake descriptors onto the child's
    /// private objects so no forked sibling retains an open handle to the
    /// template source's writable memfd or wake eventfd.
    #[cfg(target_os = "linux")]
    fn rebind_inherited_hot_fork_descriptors(&self, private_ring_fd: std::os::fd::BorrowedFd<'_>) {
        let Some(inherited) = self.inherited_fds else {
            return;
        };
        let active_wake_fd = self.setup.wake_fd().as_raw_fd();
        let ring_fd = private_ring_fd.as_raw_fd();

        if inherited.shmem_fd >= 0
            && inherited.shmem_fd != ring_fd
            && inherited.shmem_fd != self.control_fd
            && inherited.shmem_fd != active_wake_fd
        {
            dup3_cloexec_retrying_eintr(ring_fd, inherited.shmem_fd);
        }
        if inherited.wake_fd >= 0
            && inherited.wake_fd != active_wake_fd
            && inherited.wake_fd != self.control_fd
            && inherited.wake_fd != ring_fd
            && inherited.wake_fd != inherited.shmem_fd
        {
            dup3_cloexec_retrying_eintr(active_wake_fd, inherited.wake_fd);
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn rebind_inherited_hot_fork_descriptors(&self, _private_ring_fd: std::os::fd::BorrowedFd<'_>) {
    }

    /// Returns one exact snapshot of fork-child mapping and worker readiness.
    pub(super) fn hot_fork_child_snapshot(&self) -> HotForkChildRuntimeSnapshot {
        let callbacks = self.quiescence.snapshot();
        let binding = self
            .child_binding
            .lock()
            .map_or_else(|poisoned| **poisoned.get_ref(), |binding| *binding)
            .unwrap_or_default();
        HotForkChildRuntimeSnapshot {
            phase: self.child_runtime_state.load(Ordering::Acquire),
            workers: self.workers.snapshot(),
            callbacks_held: callbacks.hot_fork_held,
            mapping_installed: self.child_mapping_installed.load(Ordering::Acquire),
            binding,
        }
    }

    /// Releases a fully reconstructed child runtime into ordinary execution.
    pub(super) fn release_hot_fork_child(
        &self,
    ) -> Result<HotForkChildRuntimeSnapshot, HotForkChildRuntimeError> {
        let phase = self.child_runtime_state.load(Ordering::Acquire);
        if phase != CHILD_RUNTIME_WORKERS_HELD {
            return Err(HotForkChildRuntimeError::WrongPhase { phase });
        }
        if !self.workers.fork_child_workers_ready() {
            return Err(HotForkChildRuntimeError::WorkersNotReady);
        }
        let rings = self
            .setup
            .mapped_region()
            .hot_fork_ring_io_snapshot()
            .map_err(|_source| HotForkChildRuntimeError::RingBarrier)?;
        if !rings.quiescent() {
            return Err(HotForkChildRuntimeError::RingBarrier);
        }

        self.setup
            .mapped_region()
            .release_hot_fork_ring_io()
            .map_err(|_source| HotForkChildRuntimeError::RingBarrier)?;
        let callbacks = self.quiescence.release_hot_fork();
        let workers = self.workers.release();
        if callbacks.hot_fork_held
            || callbacks.teardown_closed
            || callbacks.in_flight != 0
            || workers.held
        {
            self.child_runtime_state
                .store(CHILD_RUNTIME_FAILED, Ordering::Release);
            return Err(HotForkChildRuntimeError::RingBarrier);
        }
        self.child_runtime_state
            .store(CHILD_RUNTIME_ACTIVE, Ordering::Release);
        Ok(self.hot_fork_child_snapshot())
    }

    /// Marks an isolated registration-order fixture that intentionally does
    /// not construct callback-addressable state.
    #[cfg(test)]
    pub(super) fn allow_missing_fault_command_state_for_test(self: Pin<&mut Self>) {
        // SAFETY: the assignment does not move any field of the pinned owner.
        unsafe {
            self.get_unchecked_mut().allow_missing_fault_command_state = true;
        }
    }

    /// Returns the stable opaque pointer supplied as QEMU callback userdata.
    pub(crate) fn userdata(self: Pin<&mut Self>) -> *mut std::ffi::c_void {
        // SAFETY: obtaining a pointer does not move the `!Unpin` state. The
        // caller may register it only while the owning pinned allocation is
        // retained for at least as long as QEMU can invoke the callback.
        let state = unsafe { self.get_unchecked_mut() };
        std::ptr::from_mut(state).cast()
    }

    // crucible-lint: allow rust-allow -- the bridge transfers the fixed QEMU, clock, slot, and RX capabilities.
    #[allow(
        clippy::too_many_arguments,
        reason = "the registration bridge transfers fixed QEMU, clock, slot, and RX capabilities into pinned state"
    )]
    pub(super) fn prepare_live_vcpu_time_state(
        self: Pin<&mut Self>,
        vcpu_count: u32,
        slot_index: u32,
        fault_node_hash: [u8; 32],
        icount_raw: crate::QemuIcountRawFn,
        force_vcpu_exit: crate::QemuForceVcpuExitFn,
        force_vcpu_tb_exit: Option<crate::QemuForceVcpuTbExitFn>,
        request_vmstop: crate::QemuRequestVmstopFn,
        preemption_injector: crate::PluginPreemptionInjector,
        initial_raw_icount: u64,
        exact_deadline: crate::ExactDeadlineReader,
        queued_idle_advance: crate::QueuedIdleAdvance,
        virtual_timer_witness: crate::QemuVirtualTimerWitness,
        idle_wake_wait: crate::QemuIdleWakeWait,
        network_rx: crate::QemuCanonicalNetworkRx,
        network_tx_next_seq: u32,
        ninep_next_request_id: u32,
        storage_history_limits: crate::PluginStorageHistoryLimits,
        process_generation: u64,
        fault_command_apis: crate::fault_command::QemuFaultCommandApis,
        fingerprint: Option<crate::fingerprint_sampler::PluginFingerprintSampling>,
    ) -> Result<*mut live_callbacks::LiveVcpuTimeCallbackState, LiveVcpuTimeCallbackError> {
        // SAFETY: this projection does not move the pinned parent or any
        // independently pinned callback allocation. The new allocation is
        // installed before its address becomes observable to QEMU.
        let state = unsafe { self.get_unchecked_mut() };
        let stop_backing_identity = state.setup.mapped_region().backing_identity();
        let header = std::ptr::NonNull::from(state.setup.mapped_region().header());
        let fault_commands = crate::fault_command::FaultCommandBridge::new(
            fault_command_apis,
            fault_node_hash,
            state.setup.mapped_region_mut(),
            slot_index,
        )
        .map_err(|source| LiveVcpuTimeCallbackError::FaultCommands { source })?;
        let fault_command_ring = fault_commands.command_ring_header();
        let router_slot = crucible_qemu_shmem::SLOT_NET_ROUTER as u32;
        let mapped = state
            .setup
            .mapped_region_mut()
            .node_directed_ring_pair_mut(
                slot_index,
                slot_index,
                router_slot,
                router_slot,
                slot_index,
            )
            .map_err(|source| LiveVcpuTimeCallbackError::MappedNodeSlot { source })?;
        // SAFETY: `header` points into the same setup-owned mapping as the
        // validated pair and remains live while callback state is retained.
        let header = unsafe { header.as_ref() };
        let callback_state = live_callbacks::LiveVcpuTimeCallbackState::new(
            icount_raw,
            force_vcpu_exit,
            idle_wake_wait,
            request_vmstop,
            preemption_injector,
            vcpu_count,
            initial_raw_icount,
            exact_deadline,
            queued_idle_advance,
            virtual_timer_witness,
            Box::new(fault_commands),
            header,
            mapped.node_slot,
            Arc::clone(&state.quiescence),
            Arc::clone(&state.teardown_router),
        )?
        .with_force_vcpu_tb_exit(force_vcpu_tb_exit)
        .attach_fault_command_ring(fault_command_ring)
        .attach_stop_caller_identity(stop_backing_identity, slot_index, process_generation)
        .attach_network(
            slot_index,
            mapped.first,
            mapped.second,
            network_rx,
            network_tx_next_seq,
        )?;
        let block_slot = crucible_qemu_shmem::SLOT_BLK_IO as u32;
        let mapped = state
            .setup
            .mapped_region_mut()
            .node_directed_ring_pair_mut(slot_index, slot_index, block_slot, block_slot, slot_index)
            .map_err(|source| LiveVcpuTimeCallbackError::MappedNodeSlot { source })?;
        let block_rings = live_callbacks::LiveDirectedRingPair::new(mapped.first, mapped.second)?;
        let ninep_slot = crucible_qemu_shmem::SLOT_9P_IO as u32;
        let mapped = state
            .setup
            .mapped_region_mut()
            .node_directed_ring_pair_mut(slot_index, slot_index, ninep_slot, ninep_slot, slot_index)
            .map_err(|source| LiveVcpuTimeCallbackError::MappedNodeSlot { source })?;
        let ninep_rings = live_callbacks::LiveDirectedRingPair::new(mapped.first, mapped.second)?;
        let accelerator_rings = state
            .setup
            .mapped_region_mut()
            .plugin_accelerator_rings_mut(slot_index)
            .map_err(|source| LiveVcpuTimeCallbackError::MappedNodeSlot { source })?;
        // SAFETY: the pinned runtime retains this unique plugin role and its
        // owning mapping for every QEMU callback.
        let accelerator_rings = unsafe { accelerator_rings.detach_for_mapping_lifetime() };
        let callback_state = callback_state.attach_devices_with_history_limits(
            slot_index,
            block_rings,
            ninep_rings,
            ninep_next_request_id,
            storage_history_limits,
            process_generation,
            accelerator_rings,
        )?;
        let callback_state = match fingerprint {
            Some(sampling) => {
                let slot = state
                    .setup
                    .mapped_region()
                    .fingerprint_sample(slot_index)
                    .map_err(|source| LiveVcpuTimeCallbackError::MappedFingerprintSlot {
                        source,
                    })?;
                callback_state.attach_fingerprint(sampling, slot, Arc::clone(&state.workers))?
            }
            None => callback_state,
        };
        let callback_state = callback_state.attach_control_stage_identity(
            state.setup.mapped_region().backing_identity(),
            slot_index,
            process_generation,
        );
        let callback_state = Box::pin(callback_state);
        let callback_pointer = std::ptr::from_ref(callback_state.as_ref().get_ref()).cast_mut();
        state.live_vcpu_time = Some(callback_state);
        Ok(callback_pointer)
    }

    pub(super) fn prepare_live_whitebox_state(
        self: Pin<&mut Self>,
        apis: live_whitebox::LiveWhiteboxApis,
        args: &crate::PluginArgs,
        target_architecture: crate::abi::QemuPluginTargetArchitecture,
        vcpu_count: u32,
        request_shutdown: QemuRequestShutdownFn,
    ) -> Result<&mut live_whitebox::LiveWhiteboxState, live_whitebox::LiveWhiteboxError> {
        // SAFETY: assigning an independently heap-owned callback runtime does
        // not move the pinned parent or its setup mapping.
        let state = unsafe { self.get_unchecked_mut() };
        let live_vcpu_time = state.live_vcpu_time.as_ref().ok_or_else(|| {
            live_whitebox::LiveWhiteboxError::RegistrationPlan {
                message: "live selectable handoff requires installed vCPU callback state"
                    .to_owned(),
            }
        })?;
        let selectable_vmstop = live_vcpu_time
            .as_ref()
            .get_ref()
            .selectable_vmstop_handoff();
        let logical_icount_offset = live_vcpu_time.as_ref().get_ref().logical_icount_offset();
        let selectable_catalog_plan = state.setup.take_selectable_catalog_plan();
        let marker_ring = state
            .setup
            .mapped_region_mut()
            .whitebox_marker_ring_mut(args.slot())
            .map_err(|source| live_whitebox::LiveWhiteboxError::MappedMarkerQueue { source })?;
        // SAFETY: `state.setup` owns the mapping for at least as long as the
        // sibling live white-box callback owner. The mapped accessor returns
        // the unique per-VM producer slice; the host is its sole SPSC consumer.
        let marker_output = unsafe {
            live_whitebox::LiveWhiteboxMarkerShmemProducer::from_raw_parts(
                std::ptr::from_ref(marker_ring.header),
                marker_ring.entries.as_mut_ptr(),
                marker_ring.entries.len(),
            )
        };
        let selectable_reply_ring = state
            .setup
            .mapped_region_mut()
            .selectable_reply_ring_mut(args.slot())
            .map_err(
                |source| live_whitebox::LiveWhiteboxError::MappedSelectableReplyQueue { source },
            )?;
        // SAFETY: the setup mapping is retained beside the pinned live
        // white-box owner. The host is the sole SPSC producer and this plugin
        // state is the sole consumer for the VM-local ring.
        let selectable_reply_input = unsafe {
            live_whitebox::LiveSelectableReplyShmemConsumer::from_raw_parts(
                std::ptr::from_ref(selectable_reply_ring.header),
                selectable_reply_ring.entries.as_mut_ptr(),
                selectable_reply_ring.entries.len(),
            )
        };
        let guest_introspection_rings = state
            .setup
            .mapped_region_mut()
            .plugin_guest_introspection_rings_mut(args.slot())
            .map_err(
                |source| live_whitebox::LiveWhiteboxError::MappedGuestIntrospectionRings { source },
            )?;
        let guest_introspection_rings = {
            // SAFETY: the pinned runtime retains the setup mapping for the
            // entire callback lifetime and installs exactly one plugin-side
            // role handle.
            unsafe { guest_introspection_rings.detach_for_mapping_lifetime() }
        };
        let callback_state = live_whitebox::LiveWhiteboxState::new(
            apis,
            live_whitebox::LiveWhiteboxTarget::new(target_architecture, args.whitebox_setup()),
            vcpu_count,
            live_whitebox::LiveWhiteboxProcessControl::new(
                request_shutdown,
                selectable_vmstop,
                logical_icount_offset,
            ),
            live_whitebox::LiveWhiteboxShmem::new(
                marker_output,
                selectable_reply_input,
                guest_introspection_rings,
            ),
            live_whitebox::LiveWhiteboxLaunchPlans::new(
                args.app_random(),
                state.setup.app_random_branch_plan(),
                selectable_catalog_plan.as_ref(),
                args.campaign_marker_parking().is_on(),
            ),
        )?;
        let mut callback_state = Box::pin(callback_state);
        // SAFETY: the independently boxed state is pinned and retained by this
        // process-lifetime owner before its address is registered with QEMU.
        let callback_pointer = unsafe {
            callback_state.as_mut().get_unchecked_mut() as *mut live_whitebox::LiveWhiteboxState
        };
        state.live_whitebox = Some(callback_state);
        // SAFETY: `callback_pointer` points into the pinned allocation just
        // retained by `state.live_whitebox`.
        Ok(unsafe { &mut *callback_pointer })
    }

    pub(super) fn register_basic_block_coverage(
        self: Pin<&mut Self>,
        plugin_id: QemuPluginId,
        slot_index: u32,
        callback: crate::CoverageCallback,
        apis: QemuBasicBlockCoverageApis,
    ) -> Result<(), CoverageError> {
        // SAFETY: assigning an independently heap-owned callback runtime does
        // not move `setup` or the pinned outer state. The callback runtime is
        // installed at most once during the ordered registration sequence.
        let state = unsafe { self.get_unchecked_mut() };
        if state.coverage.is_some() {
            return Err(CoverageError::LiveRegistrationAlreadyExists { plugin_id });
        }
        let coverage_ring = state
            .setup
            .mapped_region_mut()
            .coverage_ring_mut(slot_index)
            .map_err(|source| CoverageError::MappedCoverageQueue { source })?;
        // SAFETY: `state.setup` owns the mapping for at least as long as the
        // sibling `state.coverage` owner. The validated accessor returns the
        // unique per-VM producer slice; the host maps it separately as the sole
        // SPSC consumer. Pinning prevents the owner relationship from changing.
        let output = unsafe {
            LiveCoverageShmemProducer::from_raw_parts(
                std::ptr::from_ref(coverage_ring.header),
                coverage_ring.entries.as_mut_ptr(),
                coverage_ring.entries.len(),
            )
        };
        let whitebox_translation = state
            .live_whitebox
            .as_mut()
            .map(|whitebox| whitebox.as_mut().get_mut().translation_consumer());
        state.coverage = Some(LiveBasicBlockCoverage::register_with_whitebox(
            plugin_id,
            callback,
            apis,
            output,
            Arc::clone(&state.quiescence),
            whitebox_translation,
        )?);
        Ok(())
    }
}

/// Typed proof that every required plugin-owned callback was registered.
///
/// This proof owns the pinned callback runtime state rather than merely marking
/// a logical milestone. It can be constructed only after the exact callback
/// mask for the selected launch mode is complete.
pub struct RequiredOwnedCallbacksRegistered {
    pub(super) state: Pin<Box<OwnedCallbackRuntimeState>>,
    registration_mask: OwnedCallbackRegistrationMask,
    #[cfg(test)]
    _teardown_receiver: Option<mpsc::Receiver<LiveRuntimeTeardownTrigger>>,
}

impl std::fmt::Debug for RequiredOwnedCallbacksRegistered {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequiredOwnedCallbacksRegistered")
            .field("registration_mask", &self.registration_mask())
            .finish_non_exhaustive()
    }
}

impl RequiredOwnedCallbacksRegistered {
    pub(super) fn from_registered(
        state: Pin<Box<OwnedCallbackRuntimeState>>,
        registration_mask: OwnedCallbackRegistrationMask,
    ) -> Self {
        Self {
            state,
            registration_mask,
            #[cfg(test)]
            _teardown_receiver: None,
        }
    }

    /// Returns the exact callback-family mask proven by this owner.
    #[must_use]
    pub fn registration_mask(&self) -> OwnedCallbackRegistrationMask {
        self.registration_mask
    }

    pub(crate) fn setup(&self) -> &PluginSetupCompletion {
        &self.state.as_ref().get_ref().setup
    }

    pub(super) fn userdata(&mut self) -> *mut std::ffi::c_void {
        self.state.as_mut().userdata()
    }

    /// Processes the mandatory setup-time fault capability query.
    ///
    /// # Errors
    ///
    /// Returns [`LiveVcpuTimeCallbackError`] when command transport, QEMU
    /// capability enumeration, or result publication fails.
    pub(crate) fn admit_fault_capabilities(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        #[cfg(test)]
        if self
            .state
            .as_ref()
            .get_ref()
            .allow_missing_fault_command_state
        {
            return Ok(());
        }
        self.state
            .as_ref()
            .get_ref()
            .live_vcpu_time
            .as_ref()
            .ok_or(LiveVcpuTimeCallbackError::FaultCommandStateUnavailable)?
            .admit_fault_capabilities()
    }

    /// Installs live basic-block coverage into the pinned callback state.
    ///
    /// # Errors
    ///
    /// Returns [`CoverageError`] when the slot ring cannot be mapped, its
    /// capacity is invalid, or coverage was already registered.
    pub(crate) fn register_basic_block_coverage(
        &mut self,
        plugin_id: QemuPluginId,
        slot_index: u32,
        callback: crate::CoverageCallback,
        apis: QemuBasicBlockCoverageApis,
    ) -> Result<(), CoverageError> {
        self.state
            .as_mut()
            .register_basic_block_coverage(plugin_id, slot_index, callback, apis)
    }

    /// Registers the setup wake fd after every owned callback is live.
    ///
    /// # Errors
    ///
    /// Returns [`PluginSetupError`] when the setup sequence is out of order,
    /// QEMU rejects the wake fd, or the failure acknowledgement cannot be sent.
    pub(crate) fn register_wake_fd_after_callbacks<W>(
        &mut self,
        writer: &mut W,
        register_wake_fd: QemuRegisterWakeFdFn,
    ) -> Result<(), PluginSetupError>
    where
        W: std::io::Write,
    {
        // SAFETY: this projection does not move `setup` out of the pinned state;
        // the called method only mutates fields in place.
        let state = unsafe { self.state.as_mut().get_unchecked_mut() };
        state
            .setup
            .register_wake_fd_after_callbacks(writer, register_wake_fd)
    }

    /// Waits for the scheduler's initial ceiling after the ready acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`crate::PluginSetupBootBarrierError`] when the acknowledgement
    /// is invalid, the slot does not match, or the shared-memory barrier fails.
    pub(crate) fn wait_boot_barrier(
        &mut self,
        setup_ack: crate::PluginReadySetupAck,
        slot_index: u32,
    ) -> Result<BootBarrierRelease, crate::PluginSetupBootBarrierError> {
        // SAFETY: this projection keeps `setup` at its pinned address and the
        // barrier implementation only borrows its mapping in place.
        let state = unsafe { self.state.as_mut().get_unchecked_mut() };
        state.setup.wait_boot_barrier(setup_ack, slot_index)
    }

    #[cfg(test)]
    pub(crate) fn for_test(args: &PluginArgs, setup: PluginSetupCompletion) -> Self {
        let mask = OwnedCallbackRegistrationMask::required_for(args);
        let (teardown_sender, teardown_receiver) = mpsc::channel();
        let mut registered = Self::from_registered(
            OwnedCallbackRuntimeState::pin(
                plugin_worker_mask(args),
                setup,
                LiveRuntimeTeardownRouter::new(teardown_sender),
                args.process_generation(),
                args.slot(),
                args.sim_fd(),
                -1,
                -1,
                args.inherited_fds(),
                test_hot_fork_child_request_shutdown,
            ),
            mask,
        );
        registered._teardown_receiver = Some(teardown_receiver);
        registered
    }

    #[cfg(test)]
    pub(super) fn state_address_for_test(&self) -> usize {
        std::ptr::from_ref(self.state.as_ref().get_ref()) as usize
    }

    #[cfg(test)]
    pub(super) fn coverage_is_registered_for_test(&self) -> bool {
        self.state.as_ref().get_ref().coverage.is_some()
    }

    #[cfg(unix)]
    pub(super) fn control_teardown_handle(
        &self,
        slot_index: u32,
    ) -> Result<LiveControlTeardownHandle, PluginRuntimeInstallError> {
        let state = self.state.as_ref().get_ref();
        debug_assert_eq!(slot_index, state.slot_index);
        state
            .control_teardown_handle(state.process_generation)
            .map_err(|source| PluginRuntimeInstallError::TeardownSlot { source })
    }

    #[cfg(not(test))]
    pub(super) fn worker_quiescence(&self) -> Arc<LiveWorkerQuiescence> {
        Arc::clone(&self.state.as_ref().get_ref().workers)
    }
}

#[cfg(target_os = "linux")]
fn dup3_cloexec_retrying_eintr(source_fd: std::os::fd::RawFd, target_fd: std::os::fd::RawFd) {
    loop {
        // SAFETY: `source_fd` is a live owned/borrowed descriptor in this child process,
        // `target_fd` is a distinct non-negative inherited launch descriptor slot that is
        // not owned by any active Rust `OwnedFd`, and `O_CLOEXEC` prevents child exec leaks.
        let result = unsafe { libc::dup3(source_fd, target_fd, libc::O_CLOEXEC) };
        if result >= 0 {
            return;
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return;
        }
    }
}
