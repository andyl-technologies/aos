//! Scheduler-facing QEMU node wrapper.
//!
//! The wrapper owns exactly one child handle and the three QEMU
//! channels for that child: plugin IPC control, shared-memory hot path, and
//! QMP machine control. It exposes the synchronous backend boundary while
//! keeping per-quantum timing and frame traffic on the shared-memory channel.

use std::any::Any;
#[cfg(target_os = "linux")]
use std::process::Child;
use std::time::Duration;

#[cfg(target_os = "linux")]
use std::path::Path;

use crate::async_driver::run_bounded_qemu_node_step_with_start_hook;
use crate::console_observation::QemuConsoleObservationSpool;
use crate::shutdown::{
    QemuChildWait, QemuReap, QemuShutdownPolicy, QemuShutdownReport, QemuShutdownRung,
    QemuShutdownTarget, QemuShutdownTargetError, shutdown_qemu_child, signal_child, wait_child,
};
use crate::supervision::HostSupervisionDeadline;
use crate::{
    QemuAdvanceCompletionFence, QemuAsyncCrashEscalationTarget, QemuAsyncDriverPolicy,
    QemuAsyncDriverTargetError, QemuAsyncNodeStepOutcome, QemuAsyncNodeStepTarget,
    QemuAsyncQuantumCompletion, QemuCrashDetector, QemuGdbstubChannelConfig, QemuHostIoRuntime,
    run_bounded_qemu_node_step,
};
#[cfg(target_os = "linux")]
use crucible_engine::model::{FaultCoordinate, ResolvedBindingAction};
use crucible_engine::{
    AdvanceOutcome, Backend, BackendEffect, BackendError, BackendInput, BackendNetworkOutput,
    BackendPhysicalStop, BackendRngEvidence, BackendSnapshot, Checkpoint, EventLog,
    ExecutionFingerprint, ExecutionHorizon, FingerprintSample, Icount, NodeId, ObservableEvent,
    SchedulerEventLogAppend, SimulationBackend, StepObservation, VirtualTime,
};
use crucible_qemu_protocol::guest_introspection::GuestIntrospectionRecord;
#[cfg(test)]
use crucible_qemu_shmem::SchedulerPreemptionKind as ShmemSchedulerPreemptionKind;
use crucible_qemu_shmem::{
    DequeuedFaultEvent, DequeuedFaultResult, FAULT_COMMAND_FLAG_PREPARE_ONLY, FaultCapabilityRowV1,
    FaultCommandHeaderV1, FaultResultStatus, FingerprintSample as QemuFingerprintSample,
    SchedulerPreemptionCommand,
};

mod backend_impl;
mod channels;
mod checkpoint_and_shutdown;
mod child_handle;
mod fault_commands;
mod rr_trace;
mod stepping;

pub use rr_trace::{
    DEFAULT_NODE_RR_SWITCH_QUANTUM, QemuNodeRrTraceObserver, build_scheduler_preemption_command,
    scheduler_preemption_rr_clock_fields,
};

use backend_impl::virtual_time_from_advance_outcome;
pub(crate) use channels::QemuQmpMachineControlChannel;
pub use channels::{QemuNodePendingQuantum, QemuPluginIpcControlChannel, QemuShmemHotPathChannel};
use checkpoint_and_shutdown::QemuNodeShutdownTarget;
pub use child_handle::QemuNodeChild;
mod error;
mod exact_snapshot;
mod network_output;
#[cfg(target_os = "linux")]
pub use exact_snapshot::{
    QemuExactCheckpointCaptureAdmission, QemuExactCheckpointCaptureBoundary,
    QemuExactCheckpointCaptureOutputs, QemuExactCheckpointCaptureResult,
};
mod fault_events;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_child_console.rs"]
mod hot_fork_child_console;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_child_files.rs"]
mod hot_fork_child_files;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_child_qmp.rs"]
mod hot_fork_child_qmp;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_diagnostics.rs"]
mod hot_fork_diagnostics;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_disk.rs"]
mod hot_fork_disk;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_operation.rs"]
mod hot_fork_operation;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_plugin_endpoints.rs"]
mod hot_fork_plugin_endpoints;
#[cfg(target_os = "linux")]
#[cfg(test)]
pub(crate) use hot_fork_plugin_endpoints::create_nonblocking_eventfd;
pub(crate) use hot_fork_plugin_endpoints::eventfd_id;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_preparation.rs"]
mod hot_fork_preparation;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_process_contract.rs"]
mod hot_fork_process_contract;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_rearm.rs"]
mod hot_fork_rearm;
#[cfg(unix)]
#[path = "node/hot_fork_ring_image.rs"]
mod hot_fork_ring_image;
#[cfg(target_os = "linux")]
#[path = "node/hot_fork_scheduler_continuation.rs"]
mod hot_fork_scheduler_continuation;
#[path = "node/process_control.rs"]
mod process_control;
#[cfg(target_os = "linux")]
mod process_identity;
pub use error::{
    QemuBoundedSchedulerPreemptionTargetError, QemuNodeChannelError, QemuNodeChannelPlane,
    QemuNodeError,
};
#[cfg(target_os = "linux")]
use hot_fork_child_console::QemuHotForkChildConsoleStage;
#[cfg(target_os = "linux")]
pub use hot_fork_child_console::{
    QemuHotForkChildConsoleObservation, QemuHotForkChildConsoleStageError,
    QemuHotForkChildConsoleStageProof, QemuHotForkChildConsoleStageState,
};
#[cfg(target_os = "linux")]
use hot_fork_child_files::QemuHotForkChildFilesStage;
#[cfg(target_os = "linux")]
pub use hot_fork_child_files::{QemuHotForkChildFileDestination, QemuHotForkChildFilesStageProof};
#[cfg(target_os = "linux")]
use hot_fork_child_qmp::QemuHotForkChildQmpStage;
#[cfg(target_os = "linux")]
pub use hot_fork_child_qmp::{
    QemuHotForkChildQmpHandshakeError, QemuHotForkChildQmpHostEndpoint,
    QemuHotForkChildQmpStageError, QemuHotForkChildQmpStageProof, QemuHotForkChildQmpStageState,
};
#[cfg(target_os = "linux")]
use hot_fork_diagnostics::QemuHotForkChildDiagnosticStage;
#[cfg(target_os = "linux")]
pub use hot_fork_diagnostics::{
    MAX_QEMU_HOT_FORK_CHILD_DIAGNOSTIC_BYTES, QemuHotForkChildDiagnosticCapture,
    QemuHotForkChildDiagnosticConsumer, QemuHotForkChildDiagnosticDrain,
    QemuHotForkChildDiagnosticStageError, QemuHotForkChildDiagnosticStageProof,
    QemuHotForkChildDiagnosticStageState,
};
#[cfg(target_os = "linux")]
pub use hot_fork_operation::{
    QemuHotForkChildLaunch, QemuHotForkChildProcessBasis, QemuHotForkChildProcessOwner,
    QemuHotForkCommandError, QemuHotForkHostContinuation, QemuHotForkLaunchError,
};
#[cfg(target_os = "linux")]
use hot_fork_plugin_endpoints::QemuHotForkPluginEndpointStage;
#[cfg(target_os = "linux")]
pub use hot_fork_plugin_endpoints::{
    QemuHotForkPluginEndpointStageError, QemuHotForkPluginEndpointStageProof,
    QemuHotForkPluginEndpointStageState, QemuHotForkPluginHostEndpoint,
};
#[cfg(target_os = "linux")]
pub use hot_fork_preparation::{
    QemuHotForkChildResourcePreparationError, QemuHotForkPreparedChildResources,
};
#[cfg(target_os = "linux")]
use hot_fork_process_contract::QemuHotForkChildProcessContractStage;
#[cfg(target_os = "linux")]
pub use hot_fork_process_contract::QemuHotForkChildProcessContractStageProof;
#[cfg(target_os = "linux")]
pub use hot_fork_rearm::{QemuHotForkDetachedChildResources, QemuHotForkSourceRearmError};
#[cfg(unix)]
pub use hot_fork_ring_image::QemuHotForkPluginRingImage;
#[cfg(target_os = "linux")]
use hot_fork_ring_image::QemuHotForkPrivateRingStage;
#[cfg(target_os = "linux")]
pub use hot_fork_ring_image::{
    QemuHotForkPrivateRingMapping, QemuHotForkPrivateRingStageError,
    QemuHotForkPrivateRingStageProof, QemuHotForkPrivateRingStageState,
};
#[cfg(target_os = "linux")]
use hot_fork_scheduler_continuation::QemuHotForkInstalledNodeAuthority;
#[cfg(target_os = "linux")]
pub use hot_fork_scheduler_continuation::{
    QemuHotForkNodeStateContinuation, QemuHotForkSchedulerNodeAssemblyError,
    QemuHotForkSchedulerNodeContinuation, QemuHotForkSchedulerNodeInstallError,
};
pub use process_control::QemuNodeExternalProcessControl;
use process_control::QemuNodeProcessControl;
#[cfg(target_os = "linux")]
use process_identity::linux_process_identity_components;
#[cfg(target_os = "linux")]
pub use process_identity::{QemuProcessIdentity, linux_process_identity};

/// Force-kills a surviving QEMU only when its complete recorded identity matches.
///
/// A missing process or a reused PID is already contained and succeeds. An
/// exact match receives `SIGKILL`, after which this function waits until the
/// identity disappears or changes.
///
/// # Errors
///
/// Returns [`QemuNodeError`] when `/proc` cannot be validated, signaling fails,
/// or the matching process remains present through `timeout`.
#[cfg(target_os = "linux")]
pub fn quarantine_orphaned_qemu_process(
    expected: &QemuProcessIdentity,
    timeout: Duration,
) -> Result<(), QemuNodeError> {
    if linux_process_identity(expected.process_id)?.as_ref() != Some(expected) {
        return Ok(());
    }
    signal_child(
        expected.process_id,
        libc::SIGKILL,
        "kill orphaned QEMU generation",
    )
    .map_err(|error| QemuNodeError::fault_command(error.to_string()))?;
    let deadline = HostSupervisionDeadline::start(timeout);
    loop {
        if linux_process_identity(expected.process_id)?.as_ref() != Some(expected) {
            return Ok(());
        }
        if !deadline.has_time_remaining() {
            return Err(QemuNodeError::fault_command(format!(
                "orphaned QEMU PID {} remained present through {:?}",
                expected.process_id, timeout
            )));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Lifecycle state tracked by the host wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QemuNodeLifecycleState {
    /// The child is expected to be available for scheduler operations.
    Running,
    /// The node has completed the shutdown escalation and reaped the child.
    ShutdownRequested,
    /// The child cannot participate after an ambiguous supervision outcome.
    Quarantined,
}

/// A frame emitted by the QEMU node over the shared-memory hot path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QemuNodeEmittedFrame {
    /// The source node that emitted the frame.
    pub source: NodeId,
    /// The destination node for the frame.
    pub destination: NodeId,
    /// The source node icount at which the guest emitted the frame.
    pub emit_icount: Icount,
    /// The per-source deterministic frame sequence number.
    pub sequence: u64,
    /// The emitted payload bytes.
    pub payload: Vec<u8>,
}

/// The node's current idle observation from shared memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QemuNodeIdleState {
    /// Current logical picosecond coordinate observed for the node.
    pub current_icount: Icount,
    /// The next logical picosecond deadline that can wake the idle node.
    pub next_deadline: Option<Icount>,
}

/// Plugin logical-time calibration observed at one coherent shared-memory boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QemuLogicalTimeCalibration {
    /// Scheduler-visible logical picoseconds.
    pub logical_icount: u64,
    /// QEMU VMState-owned raw retired-instruction count.
    pub raw_icount: u64,
}

/// Plugin-validated native evidence for an actual virtual-timer callback.
pub type QemuVirtualTimerFireWitness = crucible_qemu_shmem::VirtualTimerFireWitness;

impl QemuLogicalTimeCalibration {
    /// Returns the picosecond bias over QEMU's scaled raw instruction count.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when the scaled raw count overflows or
    /// exceeds logical time.
    pub fn offset(self) -> Result<u64, QemuNodeChannelError> {
        let raw_picoseconds = self
            .raw_icount
            .checked_mul(crucible_engine::SIM_TICKS_PER_INSTRUCTION)
            .ok_or_else(|| {
                QemuNodeChannelError::new(
                    "read logical-time calibration",
                    format!("raw icount {} overflows picoseconds", self.raw_icount),
                )
            })?;
        self.logical_icount
            .checked_sub(raw_picoseconds)
            .ok_or_else(|| {
                QemuNodeChannelError::new(
                    "read logical-time calibration",
                    format!(
                        "scaled raw icount {raw_picoseconds} is ahead of logical picoseconds {}",
                        self.logical_icount
                    ),
                )
            })
    }
}

/// The three logical channel roles owned by one QEMU node.
///
/// The shared-memory role includes its futex and eventfd wake objects; this
/// bundle describes protocol planes rather than a count of kernel objects.
pub struct QemuNodeChannels {
    plugin_control: Box<dyn QemuPluginIpcControlChannel>,
    shmem_hot_path: Box<dyn QemuShmemHotPathChannel>,
    qmp_machine_control: Box<dyn QemuQmpMachineControlChannel>,
}

impl QemuNodeChannels {
    /// Builds the three-plane role bundle for one QEMU child.
    #[must_use]
    pub(crate) fn new(
        plugin_control: impl QemuPluginIpcControlChannel + 'static,
        shmem_hot_path: impl QemuShmemHotPathChannel + 'static,
        qmp_machine_control: impl QemuQmpMachineControlChannel + 'static,
    ) -> Self {
        Self {
            plugin_control: Box::new(plugin_control),
            shmem_hot_path: Box::new(shmem_hot_path),
            qmp_machine_control: Box::new(qmp_machine_control),
        }
    }

    /// Returns the fixed roles carried by this channel bundle.
    #[must_use]
    pub const fn roles(&self) -> [QemuNodeChannelPlane; 3] {
        [
            QemuNodeChannelPlane::PluginIpcControl,
            QemuNodeChannelPlane::ShmemHotPath,
            QemuNodeChannelPlane::QmpMachineControl,
        ]
    }
}

/// Reader for QEMU's output-only per-node console stream.
struct QemuConsoleObservation {
    node: NodeId,
    spool: QemuConsoleObservationSpool,
}

/// Host-side wrapper exposing one QEMU child as a synchronous scheduler node.
pub struct QemuNode {
    child: QemuNodeProcessControl,
    channels: QemuNodeChannels,
    #[cfg(target_os = "linux")]
    checkpoint_cancellation: Option<std::os::fd::OwnedFd>,
    #[cfg(target_os = "linux")]
    hot_fork_private_ring_stage: Option<QemuHotForkPrivateRingStage>,
    #[cfg(target_os = "linux")]
    hot_fork_ring_template: Option<crucible_qemu_shmem::HotForkSparseRingTemplate>,
    #[cfg(target_os = "linux")]
    hot_fork_child_diagnostic_stage: Option<QemuHotForkChildDiagnosticStage>,
    #[cfg(target_os = "linux")]
    hot_fork_child_qmp_stage: Option<QemuHotForkChildQmpStage>,
    #[cfg(target_os = "linux")]
    hot_fork_child_console_stage: Option<QemuHotForkChildConsoleStage>,
    #[cfg(target_os = "linux")]
    hot_fork_child_process_contract_stage: Option<QemuHotForkChildProcessContractStage>,
    #[cfg(target_os = "linux")]
    hot_fork_child_files_stage: Option<QemuHotForkChildFilesStage>,
    #[cfg(target_os = "linux")]
    hot_fork_plugin_endpoint_stage: Option<QemuHotForkPluginEndpointStage>,
    #[cfg(target_os = "linux")]
    _hot_fork_scheduler_authority: Option<QemuHotForkInstalledNodeAuthority>,
    lifecycle_state: QemuNodeLifecycleState,
    shutdown_policy: QemuShutdownPolicy,
    async_policy: QemuAsyncDriverPolicy,
    crash_detector: QemuCrashDetector,
    host_io_runtime: Box<dyn QemuHostIoRuntime>,
    last_observed_time: VirtualTime,
    last_step_ceiling: Option<Icount>,
    last_step_final_state: Option<QemuNodeIdleState>,
    last_step_inbound_frames_consumed: usize,
    // Console polling proves availability only at the scheduler-requested boundary.
    console_observation_boundary: VirtualTime,
    gdbstub: Option<QemuGdbstubChannelConfig>,
    pending_preemption: Option<stepping::QemuScheduledPreemption>,
    bounded_scheduler_preemption: Option<crate::BoundedSchedulerPreemptionEvidenceClaim>,
    selectable_resume_pending: bool,
    network_output_resume_pending: bool,
    // A fork child inherits the stopped template until its first ceiling is published.
    hot_fork_resume_pending: bool,
    pending_network_outputs: Vec<QemuNodeEmittedFrame>,
    pending_priming_observations: Vec<ObservableEvent>,
    next_network_output_sequence: u64,
    console_observation: Option<QemuConsoleObservation>,
    fault_capabilities: Vec<FaultCapabilityRowV1>,
    ready_markers: std::collections::BTreeSet<crucible_engine::model::FaultObjectId>,
    exact_fault_manifests: Option<crate::fault_capability::QemuExactFaultManifests>,
    next_fault_command_sequence: u64,
    setup_fault_command_sequence_floor: u64,
    next_fault_event_sequence: u64,
    fault_event_terminal_failure: Option<String>,
    fault_coordinator_installed: bool,
    // Observer-only formal-trace bridge; never enters checkpoints or hot-fork state.
    rr_trace: QemuNodeRrTraceObserver,
}

impl QemuNode {
    /// Returns this node's authoritative live block-device handle, when present.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn shared_block_device(&self) -> Option<crate::QemuSharedBlockDevice> {
        self.host_io_runtime.shared_block_device()
    }

    /// Returns accumulated diagnostics for the live block-service path.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn block_io_diagnostics(&self) -> Option<crate::BlockIoDiagnosticsSnapshot> {
        self.host_io_runtime.block_io_diagnostics()
    }

    /// Captures block state for rollback of an uncommitted scheduler boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the host-I/O runtime cannot capture the
    /// complete block-fault continuation.
    #[cfg(target_os = "linux")]
    pub fn checkpoint_block_boundary_state(
        &self,
    ) -> Result<Option<crucible_device::block::BlockFaultState>, QemuNodeError> {
        self.host_io_runtime
            .checkpoint_block_boundary_state()
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })
    }

    /// Restores block state captured before an uncommitted scheduler boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the host-I/O runtime cannot restore the
    /// captured topology and state exactly.
    #[cfg(target_os = "linux")]
    pub fn restore_block_boundary_state(
        &mut self,
        state: Option<crucible_device::block::BlockFaultState>,
    ) -> Result<(), QemuNodeError> {
        self.host_io_runtime
            .restore_block_boundary_state(state)
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })
    }

    /// Applies storage-targeted actions through this node's live block adapter.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the coordinator rejects the boundary.
    #[cfg(target_os = "linux")]
    pub fn apply_block_boundary_actions(
        &mut self,
        coordinate: FaultCoordinate,
        evaluation_sequence: u64,
        actions: &[ResolvedBindingAction],
    ) -> Result<(), QemuNodeError> {
        self.host_io_runtime
            .apply_block_boundary_actions(coordinate, evaluation_sequence, actions)
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })
    }

    /// Installs the production signal coordinator for this node's block device.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the host-I/O runtime has no attached block
    /// servicer or already owns a coordinator.
    #[cfg(target_os = "linux")]
    pub fn install_block_fault_coordinator(
        &mut self,
        coordinator: Box<dyn crate::QemuBlockFaultCoordinator>,
    ) -> Result<(), QemuNodeError> {
        self.host_io_runtime
            .install_block_fault_coordinator(coordinator)
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })?;
        self.fault_coordinator_installed = true;
        Ok(())
    }

    /// Installs the production signal coordinator for this node's 9p device.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the host-I/O runtime has no attached 9p
    /// servicer or already owns a coordinator.
    #[cfg(target_os = "linux")]
    pub fn install_ninep_fault_coordinator(
        &mut self,
        coordinator: Box<dyn crate::QemuNinepFaultCoordinator>,
    ) -> Result<(), QemuNodeError> {
        self.host_io_runtime
            .install_ninep_fault_coordinator(coordinator)
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })?;
        self.fault_coordinator_installed = true;
        Ok(())
    }

    /// Replaces or clears the zero-perturbation formal-trace observer sink on
    /// this node and its host-I/O servicers.
    pub fn set_formal_sink(
        &mut self,
        node_id: &str,
        sink: Option<std::sync::Arc<dyn crucible_engine::formal_trace::FormalEventSink>>,
    ) {
        self.rr_trace.set_formal_sink(node_id, sink.clone());
        self.host_io_runtime.set_formal_sink(node_id, sink);
    }

    /// Enables or disables zero-overhead guest-tape storage-operation capture
    /// on this node's attached host-I/O servicers.
    pub fn set_guest_tape_storage_recording(&mut self, enabled: bool) {
        self.host_io_runtime
            .set_guest_tape_storage_recording(enabled);
    }

    /// Drains all block operations captured by this node's block servicer
    /// during the completed quantum.
    pub fn drain_guest_tape_block_ops(&mut self) -> Vec<crucible_engine::GuestTapeBlockOp> {
        self.host_io_runtime.drain_guest_tape_block_ops()
    }

    /// Drains all 9P operations captured by this node's 9P servicer during the
    /// completed quantum.
    pub fn drain_guest_tape_ninep_ops(&mut self) -> Vec<crucible_engine::GuestTapeNinepOp> {
        self.host_io_runtime.drain_guest_tape_ninep_ops()
    }

    /// Pins the configured deterministic RR switch quantum reported in
    /// [`crucible_engine::formal_trace::FormalTraceEvent::RrMachineTransition`]
    /// observations emitted by this node.
    #[must_use]
    pub const fn with_rr_switch_quantum(mut self, rr_switch_quantum: u64) -> Self {
        self.rr_trace.set_switch_quantum(rr_switch_quantum);
        self
    }

    /// Returns whether a block or 9p fault coordinator is installed on this node.
    #[must_use]
    pub(crate) const fn has_fault_coordinator(&self) -> bool {
        self.fault_coordinator_installed
    }

    /// Activates the dormant guest-introspection bootstrap after a non-canonical fork.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the bounded QMP activation command fails.
    pub fn activate_debug_guest(&mut self) -> Result<(), QemuNodeError> {
        self.channels
            .qmp_machine_control
            .activate_debug_guest()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::QmpMachineControl, source)
            })
    }

    /// Sends one request to this VM's debug guest agent.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory request path is
    /// unavailable, malformed, or full.
    pub fn send_guest_introspection(
        &mut self,
        record: GuestIntrospectionRecord,
    ) -> Result<(), QemuNodeError> {
        self.channels
            .shmem_hot_path
            .send_guest_introspection(record)
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Receives one currently available response from this VM's debug guest agent.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory response path is
    /// unavailable or malformed.
    pub fn receive_guest_introspection(
        &mut self,
    ) -> Result<Option<GuestIntrospectionRecord>, QemuNodeError> {
        self.channels
            .shmem_hot_path
            .receive_guest_introspection()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Binds an explicit scripted host-I/O fixture to its configured World.
    ///
    /// This method is available only to test support. It creates no native
    /// Source, owner or dispatch authority and refuses ordinary QEMU runtimes.
    ///
    /// # Errors
    ///
    /// Refuses unsupported runtimes, foreign nodes or unrepresented queues.
    #[cfg(any(test, feature = "test-support"))]
    pub fn bind_scripted_io_inventory_for_test(
        &mut self,
        world: &crucible_engine::model::World,
        node: &NodeId,
    ) -> Result<(), BackendError> {
        self.host_io_runtime
            .bind_scripted_io_inventory_for_test(world, node)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn observe_scripted_io_inventory_for_test(
        &self,
        node: &NodeId,
    ) -> Result<crucible_engine::BackendIoInventory, BackendError> {
        self.host_io_runtime.observe_scripted_io_inventory_for_test(
            node,
            crucible_engine::NodeCounter {
                ticks: self.last_observed_time.ticks,
            },
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn validate_scripted_run_admission_for_test(
        &self,
        admission: &crucible_engine::PreparedRunAdmission,
    ) -> Result<(), BackendError> {
        self.host_io_runtime
            .validate_scripted_run_admission_for_test(admission)
    }

    /// Builds a QEMU scheduler node from one owned child handle and its channels.
    #[must_use]
    pub fn new(
        child: QemuNodeChild,
        channels: QemuNodeChannels,
        shutdown_policy: QemuShutdownPolicy,
        async_policy: QemuAsyncDriverPolicy,
        crash_detector: QemuCrashDetector,
        host_io_runtime: impl QemuHostIoRuntime + 'static,
        initial_fault_command_sequence: u64,
    ) -> Self {
        Self {
            child: QemuNodeProcessControl::Direct(child),
            channels,
            #[cfg(target_os = "linux")]
            checkpoint_cancellation: None,
            #[cfg(target_os = "linux")]
            hot_fork_private_ring_stage: None,
            #[cfg(target_os = "linux")]
            hot_fork_ring_template: None,
            #[cfg(target_os = "linux")]
            hot_fork_child_diagnostic_stage: None,
            #[cfg(target_os = "linux")]
            hot_fork_child_qmp_stage: None,
            #[cfg(target_os = "linux")]
            hot_fork_child_console_stage: None,
            #[cfg(target_os = "linux")]
            hot_fork_child_process_contract_stage: None,
            #[cfg(target_os = "linux")]
            hot_fork_child_files_stage: None,
            #[cfg(target_os = "linux")]
            hot_fork_plugin_endpoint_stage: None,
            #[cfg(target_os = "linux")]
            _hot_fork_scheduler_authority: None,
            lifecycle_state: QemuNodeLifecycleState::Running,
            shutdown_policy,
            async_policy,
            crash_detector,
            host_io_runtime: Box::new(host_io_runtime),
            last_observed_time: VirtualTime::default(),
            last_step_ceiling: None,
            last_step_final_state: None,
            last_step_inbound_frames_consumed: 0,
            console_observation_boundary: VirtualTime::default(),
            gdbstub: None,
            pending_preemption: None,
            bounded_scheduler_preemption: None,
            selectable_resume_pending: false,
            network_output_resume_pending: false,
            hot_fork_resume_pending: false,
            pending_network_outputs: Vec::new(),
            pending_priming_observations: Vec::new(),
            next_network_output_sequence: 0,
            console_observation: None,
            fault_capabilities: Vec::new(),
            ready_markers: std::collections::BTreeSet::new(),
            exact_fault_manifests: None,
            next_fault_command_sequence: initial_fault_command_sequence,
            setup_fault_command_sequence_floor: initial_fault_command_sequence,
            next_fault_event_sequence: 1,
            fault_event_terminal_failure: None,
            fault_coordinator_installed: false,
            rr_trace: QemuNodeRrTraceObserver::new(),
        }
    }

    /// Enables one host-only bounded preemption sequence for this node.
    ///
    /// The sequence is consumed by the node's next published scheduler quantum.
    /// Its pidfd-authenticated report is written to `evidence` and never enters
    /// the deterministic guest event stream.
    pub fn enable_bounded_scheduler_preemption(
        &mut self,
        evidence: crate::BoundedSchedulerPreemptionEvidenceClaim,
    ) {
        self.bounded_scheduler_preemption = Some(evidence);
    }

    /// Returns this node with staged console bytes exposed as observations.
    pub(crate) fn with_console_observation(
        mut self,
        node: NodeId,
        spool: QemuConsoleObservationSpool,
    ) -> Self {
        self.console_observation = Some(QemuConsoleObservation { node, spool });
        self
    }

    /// Retains setup-time observations for the first authoritative scheduler drain.
    #[must_use]
    pub(crate) fn with_priming_observable_events(
        mut self,
        mut events: Vec<ObservableEvent>,
        ready_boundary: VirtualTime,
    ) -> Self {
        for event in &mut events {
            event.set_observation_time(ready_boundary);
        }
        self.pending_priming_observations = events;
        self
    }

    fn drain_scheduler_observable_events(&mut self) -> Result<Vec<ObservableEvent>, QemuNodeError> {
        let mut boundary_events = self
            .channels
            .shmem_hot_path
            .drain_observable_events()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })?;
        let mut events = std::mem::take(&mut self.pending_priming_observations);
        events.append(&mut boundary_events);
        Ok(events)
    }

    /// Attaches a configured mediated gdbstub channel to this node wrapper.
    #[must_use]
    pub fn with_gdbstub(mut self, gdbstub: QemuGdbstubChannelConfig) -> Self {
        self.gdbstub = Some(gdbstub);
        self
    }

    /// Returns the configured gdbstub channel, when this node supports one.
    #[must_use]
    pub const fn gdbstub_channel(&self) -> Option<&QemuGdbstubChannelConfig> {
        self.gdbstub.as_ref()
    }

    /// Returns the wrapper's current lifecycle state.
    #[must_use]
    pub const fn lifecycle_state(&self) -> QemuNodeLifecycleState {
        self.lifecycle_state
    }

    /// Returns whether the owned child has been reaped by this wrapper.
    #[must_use]
    pub fn child_reaped(&self) -> bool {
        self.child.reaped()
    }

    /// Consumes this failed node and transfers its direct-child wait authority.
    ///
    /// This crate-internal handoff deliberately drops every modeled channel and
    /// live-backend capability. The returned child must be authenticated and
    /// transferred to the attempt's cgroup reaper before any resource guard is
    /// released.
    pub(crate) fn into_direct_child_for_quarantine(self) -> Option<QemuNodeChild> {
        self.child.into_direct_child()
    }

    /// Returns the operating-system process identifier of this QEMU generation.
    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.child.process_id()
    }

    /// Returns the complete Linux identity of this QEMU process generation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when `/proc` cannot be read or no longer names
    /// this child.
    #[cfg(target_os = "linux")]
    pub fn process_identity(&self) -> Result<QemuProcessIdentity, QemuNodeError> {
        linux_process_identity(self.process_id())?.ok_or_else(|| {
            QemuNodeError::fault_command(format!(
                "QEMU child PID {} has no live process identity",
                self.process_id()
            ))
        })
    }

    /// Queries QEMU's registered fork-child runtime without mutating it.
    ///
    /// The response binds callback registration to the complete plugin
    /// resource manifest and current process generation. It does not
    /// initialize a child or acknowledge hot-fork proof bit 8.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when QMP I/O or strict response
    /// validation fails.
    pub fn query_hot_fork_child_runtime(
        &mut self,
    ) -> Result<crate::QmpHotForkChildRuntimeState, QemuNodeChannelError> {
        self.channels
            .qmp_machine_control
            .query_hot_fork_child_runtime()
    }

    /// Starts or advances QEMU's retained hot-fork template transaction.
    ///
    /// This does not fork a process. A blocked result proves that QEMU acquired
    /// and then rolled back every currently implemented subsystem barrier after
    /// the complete readiness bitmap remained unavailable.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when QEMU cannot acquire, observe, or
    /// roll back the transaction or violates the closed response contract.
    pub fn prepare_hot_fork_template(
        &mut self,
        block_snapshot_bindings: &[crate::QmpHotForkBlockSnapshotBinding],
    ) -> Result<crate::QmpHotForkTemplateState, QemuNodeChannelError> {
        self.channels
            .qmp_machine_control
            .prepare_hot_fork_template(block_snapshot_bindings)
    }

    /// Acquires all retained template barriers before child-resource staging.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when bounded acquisition fails or
    /// QEMU changes the retained transaction generation.
    pub fn prepare_hot_fork_template_barriers(
        &mut self,
        block_snapshot_bindings: &[crate::QmpHotForkBlockSnapshotBinding],
    ) -> Result<crate::QmpHotForkTemplateState, QemuNodeChannelError> {
        self.channels
            .qmp_machine_control
            .prepare_hot_fork_template_barriers(block_snapshot_bindings)
    }

    /// Queries QEMU's retained hot-fork template transaction.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when QMP I/O or strict response
    /// validation fails.
    pub fn query_hot_fork_template(
        &mut self,
    ) -> Result<crate::QmpHotForkTemplateState, QemuNodeChannelError> {
        self.channels.qmp_machine_control.query_hot_fork_template()
    }

    /// Re-adopts this reconstructed child as a fresh template source.
    ///
    /// The operation consumes the inherited reconstruction records and, when
    /// `working_directory` is supplied, rebinds the adopted child's working
    /// directory to that descriptor. It does not prepare a descendant template
    /// or stage any resources.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when the child is incomplete, the VM is
    /// outside the exact paused boundary, or QEMU rejects its parent rebinding.
    pub fn adopt_hot_fork_child_as_template_source(
        &mut self,
        working_directory: Option<std::os::fd::OwnedFd>,
    ) -> Result<crate::QmpHotForkTemplateState, QemuNodeChannelError> {
        self.channels
            .qmp_machine_control
            .adopt_hot_fork_child_as_template_source(
                working_directory.as_ref().map(std::os::fd::AsFd::as_fd),
            )
    }

    /// Aborts QEMU's retained hot-fork template transaction.
    ///
    /// A draining response leaves restoration pending. The owner must keep the
    /// source stopped and retry until `rollback_complete()` is true.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when QEMU cannot roll back every
    /// acquired subsystem barrier or violates the closed abort response.
    pub fn abort_hot_fork_template(
        &mut self,
    ) -> Result<crate::QmpHotForkTemplateState, QemuNodeChannelError> {
        self.channels.qmp_machine_control.abort_hot_fork_template()
    }

    /// Returns numeric identity components after authenticating a preowned executable path.
    ///
    /// The successful path uses fixed stack storage, allowing lifecycle code to
    /// populate preallocated durable ownership after launch without allocating.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when `/proc` cannot be read, its bounded stat
    /// representation is malformed, or the executable inode does not match.
    #[cfg(target_os = "linux")]
    pub fn process_identity_components(
        &self,
        expected_executable: &Path,
    ) -> Result<(u32, u64), QemuNodeError> {
        linux_process_identity_components(self.process_id(), expected_executable)
    }

    /// Waits for the exact child to complete a terminal lifecycle fault.
    ///
    /// The authenticated fault event is only a declaration that QEMU has
    /// requested termination. This method independently reaps the owned child
    /// and requires its process status to agree with the transition-specific
    /// status before the host may classify the exit as intentional.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the child does not exit before the
    /// bounded supervision deadline, waitpid fails, the process is terminated
    /// by a signal, or its exit code differs from `expected_exit_code`.
    pub fn await_intended_lifecycle_exit(
        &mut self,
        expected_exit_code: i32,
        action: crucible_engine::ContentHash,
    ) -> Result<i32, QemuNodeError> {
        let deadline = HostSupervisionDeadline::start(self.async_policy.advance_completion_timeout);
        loop {
            let status = match self.child.try_wait_natural_exit() {
                Ok(status) => status,
                Err(source) => {
                    self.lifecycle_state = QemuNodeLifecycleState::Quarantined;
                    return Err(QemuNodeError::fault_command(format!(
                        "wait for intended lifecycle exit {}: {source}",
                        action.to_hex()
                    )));
                }
            };
            match status {
                Some(status) => {
                    let Some(actual) = status.code() else {
                        self.lifecycle_state = QemuNodeLifecycleState::Quarantined;
                        return Err(QemuNodeError::fault_command(format!(
                            "intended lifecycle exit {} terminated without an exit code: {status}",
                            action.to_hex()
                        )));
                    };
                    if actual != expected_exit_code {
                        self.lifecycle_state = QemuNodeLifecycleState::Quarantined;
                        return Err(QemuNodeError::fault_command(format!(
                            "intended lifecycle exit {} returned {actual}, expected {expected_exit_code}",
                            action.to_hex()
                        )));
                    }
                    self.lifecycle_state = QemuNodeLifecycleState::ShutdownRequested;
                    return Ok(actual);
                }
                None if deadline.has_time_remaining() => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                None => {
                    self.lifecycle_state = QemuNodeLifecycleState::Quarantined;
                    return Err(QemuNodeError::fault_command(format!(
                        "intended lifecycle exit {} did not complete within {:?}",
                        action.to_hex(),
                        self.async_policy.advance_completion_timeout
                    )));
                }
            }
        }
    }

    /// Instructs patched QEMU to complete a previously authenticated terminal
    /// lifecycle decision.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the node is not running or QEMU cannot
    /// acknowledge the terminal completion command. A failed acknowledgement
    /// quarantines the node because the process outcome is then ambiguous.
    pub fn complete_terminal_lifecycle_exit(
        &mut self,
        action: crucible_engine::ContentHash,
        evidence: crucible_engine::ContentHash,
        process_generation: u64,
    ) -> Result<(), QemuNodeError> {
        if self.lifecycle_state != QemuNodeLifecycleState::Running {
            return Err(QemuNodeError::fault_command(
                "terminal lifecycle completion requires a running node",
            ));
        }
        if let Err(source) = self
            .channels
            .qmp_machine_control
            .complete_terminal_lifecycle_exit(action, evidence, process_generation)
        {
            self.lifecycle_state = QemuNodeLifecycleState::Quarantined;
            return Err(QemuNodeError::from_channel(
                QemuNodeChannelPlane::QmpMachineControl,
                source,
            ));
        }
        Ok(())
    }
}

#[path = "node/async_step.rs"]
mod async_step;

use async_step::*;

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub(crate) mod test_support;
#[cfg(all(target_os = "linux", feature = "test-support"))]
pub use test_support::hot_fork::{
    QemuTestHotForkIsolationFault, QemuTestHotForkOutcome, QemuTestHotForkSourceError,
    QemuTestQuantumBoundary, scripted_hot_fork_source_for_test,
    scripted_hot_fork_source_with_observations_for_test,
    scripted_hot_fork_source_with_script_for_test, scripted_hot_fork_source_with_state_for_test,
};

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#[allow(clippy::expect_used, clippy::unwrap_used)]
pub(crate) mod tests;
