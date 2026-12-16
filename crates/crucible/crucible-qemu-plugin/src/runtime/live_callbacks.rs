//! Live vCPU-boundary and sim-loop shared-memory callback adapters.
//!
//! These adapters join the production callback families wired end to end:
//! standard vCPU initialization, the sim loop's current-icount/ceiling bridge,
//! exact-timer all-idle parking, queued time advance, normal-main-loop
//! completion, network TX/RX, block submit/poll, and 9p burst/submit/poll. The
//! optional white-box family remains disabled unless its launch switch is on.

use std::os::raw::{c_uint, c_void};
use std::pin::Pin;
use std::ptr::NonNull;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{Arc, Mutex, TryLockError};

use crucible_qemu_shmem::{
    AdvanceStopCondition, DirectedRing, FingerprintSampleSlot, FrameEntry, MappedDirectedRingMut,
    MappedSetupRegionAccessError, NodeSlot, NodeSlotError, PreemptionMailboxError,
    RegionControlAction, RegionHeader, RingHeader, SLOT_NET_ROUTER,
};

use crate::fault_command::{FaultCommandBridge, QemuFaultCommandApis};
use crate::fingerprint_sampler::PluginFingerprintSampling;
use crate::{
    ExactDeadlineError, ExactDeadlineReader, ExactDeadlineReport, IdleHotLoopError,
    IdleParkRequest, IdleWakeCause, InboundFrameError, InboundFrameRing, NetworkRxError,
    NetworkTxError, NetworkTxRing, PendingIdleAdvance, PluginArgs, PluginInboundFrames,
    PluginNetworkRx, PluginNetworkTx, PluginPreemptionInjector, PluginShmemOrdering,
    PluginShutdownRequested, PreemptionError, QEMU_PLUGIN_REGISTER_9P_CB_SYMBOL,
    QEMU_PLUGIN_REGISTER_BLK_CB_SYMBOL, QEMU_PLUGIN_REGISTER_BLK_EVENT_CB_SYMBOL,
    QEMU_PLUGIN_REGISTER_BLK_WAIT_CB_SYMBOL, QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_CB_SYMBOL,
    QEMU_PLUGIN_REGISTER_NET_TX_CB_SYMBOL, QEMU_PLUGIN_REGISTER_SIM_SHMEM_DISPATCH_CB_SYMBOL,
    QEMU_PLUGIN_REGISTER_SIM_SHMEM_SETTLEMENT_CB_SYMBOL,
    QEMU_PLUGIN_REGISTER_TIME_ADVANCE_CB_SYMBOL, QEMU_PLUGIN_REGISTER_VCPU_IDLE_RESUME_CB_SYMBOL,
    QEMU_PLUGIN_REGISTER_VCPU_INIT_CB_SYMBOL, QemuAdvanceTimeTicksFn, QemuCanonicalNetworkRx,
    QemuClockDeadlineFn, QemuForceVcpuExitFn, QemuIcountRawFn, QemuIdleWakeWait,
    QemuIdleWakeWaitStatus, QemuPluginExecutionModel, QemuPluginId, QemuPluginNetInjectFn,
    QemuPluginTargetArchitecture, QemuRegisterBlkCbFn, QemuRegisterBlkEventCbFn,
    QemuRegisterBlkWaitCbFn, QemuRegisterControlBoundaryCbFn,
    QemuRegisterControlBoundaryNeededCbFn, QemuRegisterNetTxCbFn, QemuRegisterNinePCbFn,
    QemuRegisterSimShmemDispatchCbFn, QemuRegisterSimShmemSettlementCbFn,
    QemuRegisterTimeAdvanceCbFn, QemuRegisterVcpuIdleResumeCbFn, QemuRegisterVcpuInitCbFn,
    QueuedIdleAdvance, QueuedIdleAdvanceError, RoundRobinError, SchedulerCeiling,
    TimeAdvanceCompletion, VcpuHaltTracker, compute_idle_wake_plan,
};

use super::{
    LiveRuntimeTeardownRouter, LiveRuntimeTeardownTrigger, OwnedCallbackRegistrar,
    OwnedCallbackRegistrationError, OwnedCallbackRegistrationMask, OwnedCallbackRuntimeState,
    callback_quiescence::{LiveCallbackInFlight, LiveCallbackQuiescence},
    live_whitebox::{
        LiveWhiteboxApis, crucible_qemu_plugin_live_whitebox_vcpu_init_cb,
        deliver_selectable_reply_on_vcpu_resume, rebind_selectable_pending_boundary,
    },
    worker_quiescence::{LiveWorkerQuiescence, WORKER_FINGERPRINT, WorkerIdleGuard},
};

mod checkpoint_stop_witness;
mod control_callback_stage;
mod control_callback_witness;
pub(super) use control_callback_witness::ControlCallbackWitness;
mod devices;
mod error;
mod handles;
mod io_and_faults;
mod logical_restore;
mod network_inbound;
mod network_output_stop;
mod preemption;
mod registrar;
mod settlement;
mod vcpu_loop;

pub use devices::LiveDeviceCallbackError;
use devices::LiveDeviceCallbackState;
pub use error::LiveVcpuTimeCallbackError;
pub(super) use handles::LiveDirectedRingPair;
pub(crate) use handles::NetworkInboundHeadObservation;
use handles::*;
use io_and_faults::*;
pub(crate) use io_and_faults::{
    crucible_qemu_plugin_live_block_wait_cb, crucible_qemu_plugin_live_control_boundary_cb,
    crucible_qemu_plugin_live_control_boundary_needed_cb,
    crucible_qemu_plugin_live_logical_ceiling_cb, crucible_qemu_plugin_live_max_advance_icount_cb,
    crucible_qemu_plugin_live_network_tx_cb, crucible_qemu_plugin_live_publish_icount_cb,
    crucible_qemu_plugin_live_time_advance_completion_cb, crucible_qemu_plugin_live_vcpu_idle_cb,
    crucible_qemu_plugin_live_vcpu_init_cb, crucible_qemu_plugin_live_vcpu_resume_cb,
};
use logical_restore::raw_icount_publication_is_superseded;
use registrar::*;
pub(crate) use registrar::{
    LiveVcpuTimeCallbackCapabilities, LiveVcpuTimeCallbackRegistrar, SelectableVmstopHandoff,
};
#[cfg(test)]
pub(crate) mod test_support;

static LIVE_VCPU_TIME_STATE: AtomicPtr<LiveVcpuTimeCallbackState> =
    AtomicPtr::new(std::ptr::null_mut());

/// Heap-stable state shared by the joined production callback families.
///
/// Atomic state covers callback paths that can run without mutable access. The
/// block and 9p adapters share a separate mutex whose nonblocking acquisition
/// rejects callback re-entry before a mutable ring or freeze-state borrow forms.
pub(crate) struct LiveVcpuTimeCallbackState {
    quiescence: Arc<LiveCallbackQuiescence>,
    teardown_router: Arc<LiveRuntimeTeardownRouter>,
    shared_shutdown_signaled: AtomicBool,
    icount_raw: QemuIcountRawFn,
    sim_tick_observed: Option<crate::abi::QemuSimTickObservedFn>,
    force_vcpu_exit: QemuForceVcpuExitFn,
    force_vcpu_tb_exit: Option<crate::QemuForceVcpuTbExitFn>,
    idle_wake_wait: QemuIdleWakeWait,
    request_vmstop: crate::QemuRequestVmstopFn,
    selectable_vmstop: Arc<SelectableVmstopHandoff>,
    preemption_injector: PluginPreemptionInjector,
    vcpu_count: u32,
    header: StableRegionHeaderHandle,
    slot: StableNodeSlotHandle,
    exact_deadline: ExactDeadlineReader,
    queued_idle_advance: QueuedIdleAdvance,
    virtual_timer_witness: crate::QemuVirtualTimerWitness,
    initialized_vcpus: Box<[AtomicBool]>,
    halted_vcpus: Mutex<VcpuHaltTracker>,
    all_halted_idle_handled: AtomicBool,
    last_raw_icount: AtomicU64,
    logical_icount_offset: Arc<AtomicU64>,
    preemption_enqueue_active: AtomicBool,
    fault_command_pump_active: AtomicBool,
    control_boundary_dispatch_generation: AtomicU32,
    control_boundary_defer_diagnostic_generation: AtomicU64,
    pub(super) control_callback_witness: Arc<ControlCallbackWitness>,
    stop_caller_witness: checkpoint_stop_witness::StopCallerWitness,
    control_stage_identity: Option<control_callback_stage::ControlStageIdentity>,
    idle_advance_completion_active: AtomicBool,
    last_icount: AtomicU64,
    /// Last logical coordinate where inbound network RX delivery ran.
    ///
    /// Device callbacks update `last_icount` without draining inbound frames;
    /// keeping the RX delivery floor separate ensures an unaligned due frame
    /// crossed by a single retired instruction is never misclassified as late
    /// before the boundary callback delivers it.
    last_network_rx_floor_icount: AtomicU64,
    logical_restore_continuation_generation: AtomicU32,
    // Read-only callbacks use this release-published coordinate without
    // borrowing the mutex-owned QEMU token or buffered network payloads.
    pending_idle_advance_active: AtomicBool,
    pending_idle_advance_raw_icount: AtomicU64,
    /// One plus the sequence of the last zero-length advance this plugin
    /// answered with a boundary publication, or zero before any.
    answered_zero_length_advance: AtomicU64,
    pending_idle_advance_target_icount: AtomicU64,
    idle_advance_generation: AtomicU64,
    pending_idle_advance: Mutex<Option<LivePendingIdleAdvance>>,
    network: Option<LiveNetworkCallbackState>,
    devices: Option<Mutex<LiveDeviceCallbackState>>,
    block_outbound_ring: Option<StableRingHeaderHandle>,
    block_inbound_ring: Option<StableRingHeaderHandle>,
    block_completed_pending: Arc<AtomicUsize>,
    /// Block request IDs newly submitted in the current coroutine entry that
    /// have not yet yielded from their initial `on_block_wait`.
    ///
    /// Deferring that initial synchronous wait lets QEMU's submission loop
    /// finish enqueueing every request in a multi-request batch before any
    /// coroutine can observe an already-drained outbound ring and arm a later
    /// request's deadline ahead of an earlier sibling.
    block_initial_wait_pending: Mutex<std::collections::BTreeSet<u32>>,
    ninep_inbound_ring: Option<StableRingHeaderHandle>,
    fingerprint: Option<LiveFingerprintCallbackState>,
    fault_command_ring: Option<StableRingHeaderHandle>,
    fault_commands: Mutex<Box<dyn LiveFaultCommandControl>>,
}

#[derive(Debug)]
struct LivePendingIdleAdvance {
    generation: u64,
    raw_icount_at_request: u64,
    target_icount: u64,
    pending: PendingIdleAdvance,
    timer_witness: Option<crate::ArmedVirtualTimerWitness>,
    buffered_tx_payloads: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdleAdvanceArmOutcome {
    Armed { generation: u64 },
    Occupied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdleSchedulerWaitDisposition {
    AdvanceTo(u64),
    ReturnToQemu,
    RescanInQemu,
}

/// How a boundary publication classifies the node's reached icount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BoundaryIcountPublication {
    /// A retirement boundary of a running node.
    Reached,
    /// A zero-length advance answer, which keeps an idle boundary published
    /// at the same coordinate.
    RetainingIdle,
    /// QEMU's settlement through the sampled ceiling.
    Settled(u64),
}

/// Releases exclusive fault-command pump ownership on every return path.
struct FaultCommandPumpGuard<'a>(&'a AtomicBool);

impl Drop for FaultCommandPumpGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Releases exclusive idle-completion ownership on every return path.
struct IdleAdvanceCompletionGuard<'a>(&'a AtomicBool);

impl Drop for IdleAdvanceCompletionGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl LiveVcpuTimeCallbackState {
    fn scheduler_advance(&self) -> Result<(u64, AdvanceStopCondition), LiveVcpuTimeCallbackError> {
        PluginShmemOrdering::load_scheduler_advance(self.slot.get()).map_err(|source| {
            LiveVcpuTimeCallbackError::IdleHotLoop {
                source: IdleHotLoopError::AdvanceStopCondition { source },
            }
        })
    }

    /// Reads the host authorization horizon in exact logical ticks.
    fn logical_ceiling(&self) -> Result<u64, LiveVcpuTimeCallbackError> {
        self.scheduler_advance()
            .map(|(ceiling, _condition)| ceiling)
    }

    fn scheduler_idle_ceiling(
        &self,
        desired_wake_icount: u64,
    ) -> Result<u64, LiveVcpuTimeCallbackError> {
        let (ceiling_icount, stop_condition) = self.scheduler_advance()?;
        if stop_condition != AdvanceStopCondition::Ceiling {
            return Err(LiveVcpuTimeCallbackError::IdleHotLoop {
                source: IdleHotLoopError::WakeNotAuthorized {
                    desired_wake_icount,
                    ceiling_icount,
                },
            });
        }
        Ok(ceiling_icount)
    }

    // crucible-lint: allow rust-allow -- construction binds the fixed QEMU clock, mapping, and slot capabilities.
    #[allow(
        clippy::too_many_arguments,
        reason = "the constructor binds one fixed QEMU clock, mapping header, and node slot"
    )]
    pub(super) fn new(
        icount_raw: QemuIcountRawFn,
        force_vcpu_exit: QemuForceVcpuExitFn,
        idle_wake_wait: QemuIdleWakeWait,
        request_vmstop: crate::QemuRequestVmstopFn,
        preemption_injector: PluginPreemptionInjector,
        vcpu_count: u32,
        initial_raw_icount: u64,
        exact_deadline: ExactDeadlineReader,
        queued_idle_advance: QueuedIdleAdvance,
        virtual_timer_witness: crate::QemuVirtualTimerWitness,
        fault_commands: Box<dyn LiveFaultCommandControl>,
        header: &RegionHeader,
        slot: &NodeSlot,
        quiescence: Arc<LiveCallbackQuiescence>,
        teardown_router: Arc<LiveRuntimeTeardownRouter>,
    ) -> Result<Self, LiveVcpuTimeCallbackError> {
        let snapshot = slot.snapshot();
        AdvanceStopCondition::decode(snapshot.advance_stop_condition).map_err(|source| {
            LiveVcpuTimeCallbackError::IdleHotLoop {
                source: IdleHotLoopError::AdvanceStopCondition { source },
            }
        })?;
        if snapshot.current_icount > snapshot.max_advance_icount {
            return Err(LiveVcpuTimeCallbackError::IcountBeyondCeiling {
                current_icount: snapshot.current_icount,
                ceiling_icount: snapshot.max_advance_icount,
            });
        }
        let logical_icount_offset = snapshot
            .current_icount
            .checked_sub(
                initial_raw_icount
                    .checked_mul(crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
                    .ok_or(LiveVcpuTimeCallbackError::InitialRawIcountBeyondLogical {
                        raw_icount: initial_raw_icount,
                        logical_icount: snapshot.current_icount,
                    })?,
            )
            .ok_or(LiveVcpuTimeCallbackError::InitialRawIcountBeyondLogical {
                raw_icount: initial_raw_icount,
                logical_icount: snapshot.current_icount,
            })?;
        let initialized_vcpus = (0..vcpu_count)
            .map(|_vcpu| AtomicBool::new(false))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        #[cfg(not(test))]
        let sim_tick_observed = Some(crate::abi::resolve_qemu_sim_tick_observed_symbol().ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: crate::abi::QEMU_PLUGIN_SIM_TICK_OBSERVED_SYMBOL,
            },
        )?);
        #[cfg(test)]
        let sim_tick_observed = None;
        let control_callback_witness = Arc::new(ControlCallbackWitness::from_env());
        let stop_caller_witness =
            checkpoint_stop_witness::StopCallerWitness::new(control_callback_witness.is_enabled());
        Ok(Self {
            quiescence,
            teardown_router,
            shared_shutdown_signaled: AtomicBool::new(false),
            icount_raw,
            sim_tick_observed,
            force_vcpu_exit,
            force_vcpu_tb_exit: None,
            idle_wake_wait,
            request_vmstop,
            selectable_vmstop: Arc::new(SelectableVmstopHandoff::new()),
            preemption_injector,
            vcpu_count,
            header: StableRegionHeaderHandle::new(header),
            slot: StableNodeSlotHandle::new(slot),
            exact_deadline,
            queued_idle_advance,
            virtual_timer_witness,
            initialized_vcpus,
            halted_vcpus: Mutex::new(
                VcpuHaltTracker::new(vcpu_count)
                    .map_err(|source| LiveVcpuTimeCallbackError::VcpuHaltTracking { source })?,
            ),
            all_halted_idle_handled: AtomicBool::new(false),
            last_raw_icount: AtomicU64::new(initial_raw_icount),
            logical_icount_offset: Arc::new(AtomicU64::new(logical_icount_offset)),
            preemption_enqueue_active: AtomicBool::new(false),
            fault_command_pump_active: AtomicBool::new(false),
            control_boundary_dispatch_generation: AtomicU32::new(u32::MAX),
            control_boundary_defer_diagnostic_generation: AtomicU64::new(u64::MAX),
            control_callback_witness,
            stop_caller_witness,
            control_stage_identity: None,
            idle_advance_completion_active: AtomicBool::new(false),
            last_icount: AtomicU64::new(snapshot.current_icount),
            last_network_rx_floor_icount: AtomicU64::new(snapshot.current_icount),
            logical_restore_continuation_generation: AtomicU32::new(0),
            pending_idle_advance_active: AtomicBool::new(false),
            pending_idle_advance_raw_icount: AtomicU64::new(0),
            answered_zero_length_advance: AtomicU64::new(0),
            pending_idle_advance_target_icount: AtomicU64::new(0),
            idle_advance_generation: AtomicU64::new(0),
            pending_idle_advance: Mutex::new(None),
            network: None,
            devices: None,
            block_outbound_ring: None,
            block_inbound_ring: None,
            block_completed_pending: Arc::new(AtomicUsize::new(0)),
            block_initial_wait_pending: Mutex::new(std::collections::BTreeSet::new()),
            ninep_inbound_ring: None,
            fingerprint: None,
            fault_command_ring: None,
            fault_commands: Mutex::new(fault_commands),
        })
    }

    fn callback_guard(&self) -> Option<LiveCallbackInFlight<'_>> {
        self.callback_guard_with_rejection(|_| {})
    }

    fn callback_guard_with_rejection(
        &self,
        mut rejected: impl FnMut(control_callback_witness::Rejection),
    ) -> Option<LiveCallbackInFlight<'_>> {
        let in_flight = self.quiescence.enter_with_rejection(|observation| {
            rejected(control_callback_witness::Rejection::Admission(observation));
        })?;
        if PluginShmemOrdering::observe_shutdown_requested(self.header.get()) {
            rejected(control_callback_witness::Rejection::SharedShutdown);
            if let Err(error) = self.signal_shared_shutdown() {
                abort_live_callback(error);
            }
            return None;
        }
        Some(in_flight)
    }

    /// Delivers the first shared shutdown proof without waiting on capacity.
    ///
    /// The standard channel is unbounded, so `send` never waits for a receiver
    /// to drain capacity. A disconnected worker is returned as a fatal callback
    /// error rather than allowing QEMU to continue after shutdown was observed.
    fn signal_shared_shutdown(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        let proof = PluginShutdownRequested::from_region_header(self.header.get())
            .map_err(|_error| LiveVcpuTimeCallbackError::SharedShutdownProofUnavailable)?;
        if self
            .shared_shutdown_signaled
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        self.teardown_router
            .send(LiveRuntimeTeardownTrigger::SharedShutdown(proof))
            .map_err(|()| LiveVcpuTimeCallbackError::TeardownWorkerUnavailable)
    }

    pub(super) fn with_force_vcpu_tb_exit(
        mut self,
        force_vcpu_tb_exit: Option<crate::QemuForceVcpuTbExitFn>,
    ) -> Self {
        self.force_vcpu_tb_exit = force_vcpu_tb_exit;
        self
    }

    /// Returns the effective host-published device-completion deadline, or zero
    /// while any submitted block request remains unconsumed in the outbound ring
    /// or any due response remains unconsumed in an inbound ring or out-of-order
    /// demux buffer.
    ///
    /// Ordering is load-ordered against both host and main-loop producers:
    /// 1. Check `block_outbound_ring` before loading `device_completion_deadline_tick`.
    ///    The host release-stores the tightened deadline before release-incrementing
    ///    `outbound.read_index`, so an empty acquire observation guarantees the
    ///    subsequent deadline load observes the pinned request.
    /// 2. Acquire-load `device_completion_deadline_tick` from the node slot.
    /// 3. Check `block_inbound_ring` (and `ninep_inbound_ring`) *after* loading
    ///    the deadline. The host enqueues a due response onto the inbound ring
    ///    (release-incrementing `inbound.write_index`) before release-storing
    ///    the next in-flight request's later deadline into the node slot; thus
    ///    if step 2 observes that later deadline, step 3 is guaranteed to see
    ///    the unconsumed inbound response unless QEMU has already dequeued it.
    /// 4. Check `block_completed_pending` *after* checking `block_inbound_ring`.
    ///    Out-of-order demux release-increments `block_completed_pending` before
    ///    dequeuing a frame from `block_inbound_ring` and release-decrements it
    ///    only after the owning coroutine consumes the buffered response, so an
    ///    empty inbound ring followed by a zero acquire load guarantees no
    ///    buffered completion is still awaiting delivery.
    pub(super) fn effective_device_completion_deadline_tick(&self) -> u64 {
        if let Some(ring_handle) = self.block_outbound_ring.as_ref() {
            let ring = ring_handle.get();
            if ring.read_index() != ring.write_index() {
                return 0;
            }
        }
        let deadline = PluginShmemOrdering::device_completion_deadline_tick(self.slot.get());
        if let Some(ring_handle) = self.block_inbound_ring.as_ref() {
            let ring = ring_handle.get();
            if ring.read_index() != ring.write_index() {
                return 0;
            }
        }
        if let Some(ring_handle) = self.ninep_inbound_ring.as_ref() {
            let ring = ring_handle.get();
            if ring.read_index() != ring.write_index() {
                return 0;
            }
        }
        if self.block_completed_pending.load(Ordering::Acquire) != 0 {
            return 0;
        }
        deadline
    }

    pub(super) fn attach_fault_command_ring(mut self, header: NonNull<RingHeader>) -> Self {
        self.fault_command_ring = Some(StableRingHeaderHandle::new(header));
        self
    }

    pub(super) fn attach_network(
        mut self,
        vm_slot: u32,
        outbound: MappedDirectedRingMut<'_>,
        inbound: MappedDirectedRingMut<'_>,
        rx_queue: QemuCanonicalNetworkRx,
        next_tx_sequence: u32,
    ) -> Result<Self, LiveVcpuTimeCallbackError> {
        self.network = Some(LiveNetworkCallbackState::new(
            vm_slot,
            outbound,
            inbound,
            rx_queue,
            next_tx_sequence,
        )?);
        Ok(self)
    }

    /// Binds the resolved fingerprint sampler and this VM's shared-memory slot.
    ///
    /// Called only when the launch enabled `fingerprint=on`; afterwards an
    /// explicit, quiesced main-loop control boundary captures a black-box
    /// fingerprint sample synchronously in-place and publishes it to `slot`.
    /// `slot` is the per-node [`FingerprintSampleSlot`] retained by the same
    /// setup mapping owner as the node slot and directed rings.
    pub(super) fn attach_fingerprint(
        mut self,
        sampling: PluginFingerprintSampling,
        slot: &FingerprintSampleSlot,
        worker_quiescence: Arc<LiveWorkerQuiescence>,
    ) -> Result<Self, LiveVcpuTimeCallbackError> {
        let slot = StableFingerprintSlotHandle::new(slot);
        let idle_guard = worker_quiescence.idle(WORKER_FINGERPRINT);
        self.fingerprint = Some(LiveFingerprintCallbackState {
            sampling,
            slot,
            idle_guard,
        });
        Ok(self)
    }

    /// Re-arms the synchronous fingerprint quiescence marker in a fork child.
    ///
    /// The caller holds callback and worker admission and has already reset
    /// the child's parked-worker mask to zero. Abandon the inherited parent
    /// guard after installing the child's parked marker so dropping it does
    /// not clear the fresh child bit.
    pub(super) fn reinitialize_hot_fork_child_workers(
        &mut self,
        worker_quiescence: Arc<LiveWorkerQuiescence>,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.require_consumed_network_output_stop()?;
        let Some(fingerprint) = self.fingerprint.as_mut() else {
            return Ok(());
        };
        let idle_guard = worker_quiescence.idle(WORKER_FINGERPRINT);
        let inherited = std::mem::replace(&mut fingerprint.idle_guard, idle_guard);
        std::mem::forget(inherited);
        Ok(())
    }

    /// Captures and publishes a requested fingerprint synchronously at a control boundary.
    ///
    /// A no-op unless the launch enabled `fingerprint=on`. The host first
    /// requests a capture generation, then drives the main loop to the BQL-held
    /// control boundary after device I/O quiesces. QEMU hashes dirty 4 KiB RAM
    /// pages incrementally and streams the device projection directly into
    /// BLAKE3 in-place, and this call publishes the resulting sample and
    /// release-acknowledges `capture_request` before returning.
    ///
    /// # Errors
    ///
    /// Returns [`LiveVcpuTimeCallbackError::FingerprintSample`] when device I/O
    /// has not quiesced, boundary introspection or digest capture fails, or
    /// slot publication / capture acknowledgement fails.
    fn publish_fingerprint_sample(
        &self,
        icount: u64,
        boundary: &'static str,
        capture_request: u32,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let Some(fingerprint) = self.fingerprint.as_ref() else {
            return Ok(());
        };
        if PluginShmemOrdering::device_io_active(self.slot.get()) {
            return Err(LiveVcpuTimeCallbackError::FingerprintSample {
                boundary,
                message: String::from("device projection requested before device I/O quiesced"),
            });
        }
        let sample = fingerprint
            .sampling
            .capture(icount, self.vcpu_count)
            .map_err(|source| LiveVcpuTimeCallbackError::FingerprintSample {
                boundary,
                message: source.to_string(),
            })?;
        fingerprint.slot.get().publish(&sample).map_err(|source| {
            LiveVcpuTimeCallbackError::FingerprintSample {
                boundary,
                message: source.to_string(),
            }
        })?;
        if !fingerprint
            .slot
            .get()
            .acknowledge_capture_v1(capture_request)
        {
            return Err(LiveVcpuTimeCallbackError::FingerprintSample {
                boundary,
                message: format!(
                    "fingerprint capture request {capture_request} changed before publication"
                ),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn clear_live_vcpu_time_state_for_test() {
    LIVE_VCPU_TIME_STATE.store(std::ptr::null_mut(), Ordering::Release);
}

#[cfg(test)]
pub(crate) mod tests;
