//! First live [`QemuNode`] bring-up and bounded-step proof gate.
//!
//! This is the first gate that drives a real scheduler-facing [`QemuNode`]
//! against a live QEMU child. The M1 quantum and fingerprint gates drive the
//! mapped shared-memory hot path directly and never construct a node; this gate
//! stands the whole node up -- plugin IPC control, the mapped quantum hot path,
//! the production [`QemuLiveHostIoRuntime`], and a typed QMP VMState channel --
//! then advances it a bounded number of quanta through the public
//! [`QemuNode::advance_to_ceiling`] API.
//!
//! # Bring-up
//!
//! The launch/setup handshake mirrors the M1 quantum gate's `run_one_scenario`
//! with one deliberate divergence: the launch command adds a QMP endpoint and
//! the runner connects a [`QemuQmpVmStateControlChannel`] after setup, because
//! [`build_qemu_node_from_completed_setup`] requires a QMP machine-control
//! channel and the M1 quantum gate never wires QMP.
//!
//! ```text
//! spawn qemu-crucible (Rust plugin + QMP) -> complete plugin setup handshake
//!   -> QemuLiveHostIoRuntime::from_shmem_fd (independent read-only shmem view)
//!   -> publish the boot-barrier ceiling while the guest remains stopped
//!   -> authenticate QMP and the device projection, then acknowledge `cont`
//!   -> QemuNodeFactoryRuntime::new(...) -> build_qemu_node_from_completed_setup
//!   -> drive QemuNode::advance_to_ceiling over a busy-window ceiling schedule
//! ```
//!
//! # Busy-window determinism
//!
//! Every scheduled ceiling stays strictly below the diskless-firmware idle onset
//! (~15.8M icount), so the guest is always executing and each bounded step stops
//! exactly at the published ceiling. That avoids the open early-boot idle-warp
//! nondeterminism (which only occurs in idle windows) and lets the gate assert
//! that the two runs reach byte-identical completion icounts and a byte-identical
//! execution fingerprint. Because the window is busy, `start_quantum`'s
//! shared-memory futex wake is sufficient to release each step -- the separate
//! idle-wake eventfd signal the multi-quantum M1 scheduler needs after the guest
//! first idles is not required here.
//!
//! # Raw-versus-logical accounting
//!
//! Each step records its requested ceiling (the raw scheduler target) against the
//! node's published completion icount (the logical value the plugin reports). In
//! a busy window the plugin applies no idle-jump offset, so the logical offset
//! (`completion_icount - target_icount`) must be zero at every boundary. A
//! nonzero offset would mean an idle-jump offset leaked into a busy-window
//! boundary -- the M3 raw-versus-logical aggregation regression this accounting
//! guards against.

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crucible_device::block::{BaseImage, BlockDurabilityConfig, BlockLatency};
use crucible_device::{FsTree, NinepLatency};
use crucible_engine::model::FaultResourceLimits;
use crucible_engine::{
    BackendInput, BasicBlockCoverageConfig, Checkpoint, CheckpointKind, ContentHash, Icount,
    NodeId, SchedulerError, SchedulerNodeId, SchedulerSendAuthorization, SchedulerSendAuthorizer,
    VirtualTime,
};
use crucible_qemu_shmem::{
    FrameDeliveryState, RegionAllocation, RegionConfig, SLOT_NET_ROUTER, mmap_setup_region,
};

use crate::QemuChildProcessContract;
use crate::console_observation::{QemuConsoleObservationReader, QemuConsoleObservationSpool};
use crate::node_factory::QemuNodeRestorePlan;
use crate::node_factory::{
    build_qemu_node_from_completed_setup, build_qemu_node_from_restored_checkpoint,
    build_qemu_node_from_restored_checkpoint_paused,
};
use crate::supervision::{
    BlockIoDiagnostics, NinepIoDiagnostics, QemuLive9pIoServicer, QemuLiveAcceleratorServicer,
    QemuLiveBlockIoServicer, QemuLiveHostIoRuntime,
};
use crate::{
    CrucibleAcceleratorDevice, CrucibleShmem9pDevice, CrucibleShmemBlockDevice,
    CrucibleShmemNetworkDevice, LaunchProfileCandidate, LaunchProfileError,
    LivePluginGuestArchitecture, QemuAsyncDriverPolicy, QemuCrashDetector,
    QemuExactCheckpointRestoreDescriptors, QemuGdbstubChannelConfig, QemuHostPluginSetupError,
    QemuLaunchAppRandomConfig, QemuLaunchArtifact, QemuLaunchCommandBuilder,
    QemuLaunchCommandError, QemuLaunchPluginConfig, QemuLaunchPluginSwitch,
    QemuMappedQuantumShmemHotPath, QemuMappedQuantumShmemHotPathError, QemuNode,
    QemuNodeChannelError, QemuNodeError, QemuNodeFactoryError, QemuNodeFactoryRuntime,
    QemuPreparedRunDirectory, QemuQmpChannelConfig, QemuQuantumShmemConfig, QemuRootImageFormat,
    QemuShmemHotPathChannel, QemuShutdownPolicy, QemuVmLaunchConfig, QemuVmSnapshot,
    QemuWhiteboxSetupError, QmpError, complete_qemu_host_plugin_setup_with_plugin_setup_plan,
    spawn_prepared_qemu_child_with_fds_in_directory_guarded,
};

use super::QemuLiveHostIoRuntimeError;

mod error;
pub use error::QemuLiveNodeStepGateError;
mod config;
mod exact_snapshot;
mod launch;
mod plugin_resources;
mod restore;
pub use exact_snapshot::{
    QemuLiveHotForkChildReport, QemuLiveHotForkChildStressReport,
    run_qemu_live_hot_fork_child_gate, run_qemu_live_hot_fork_child_stress_gate,
};

/// Content-addressing domain for node-step launch artifacts.
const GATE_DOMAIN: &str = "crucible.loaded-qemu-live-node-step.v1";
/// Stable node name for the single-VM node-step run.
const GATE_NODE: &str = "live-node-step-vm";
/// Default QEMU round-robin subdivision in node icount units.
const GATE_RR_SWITCH_QUANTUM: u64 = 4_096;
/// Stable router name reserved by the shared-memory hot path.
const GATE_ROUTER: &str = "live-node-step-router";
/// VM slot negotiated during the handshake.
const GATE_SLOT: u32 = 0;
/// Fixed inbound/outbound ring capacity for the single-node run.
const GATE_QUEUE_CAPACITY: u32 = 4;
/// Conservative guest memory size for the node-step run.
const GATE_MEMORY_MIB: u32 = 64;
/// The only supported QEMU instruction-count shift.
/// QMP socket file created in the run directory for VMState control.
const GATE_QMP_SOCKET_FILE_NAME: &str = "crucible-live-node-step-qmp.sock";
/// Inputs for one guarded live [`QemuNode`] launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuLiveNodeStepGateConfig {
    architecture: LivePluginGuestArchitecture,
    doorbell_instruction_abi_version: u16,
    qemu_executable: PathBuf,
    plugin: PathBuf,
    kernel: PathBuf,
    firmware: PathBuf,
    firmware_boot: bool,
    root_image: Option<PathBuf>,
    root_image_format: QemuRootImageFormat,
    run_directory: PathBuf,
    initrd: Option<PathBuf>,
    kernel_cmdline: Option<String>,
    gdbstub: Option<QemuGdbstubChannelConfig>,
    memory_mib: u32,
    smp_vcpus: u16,
    rr_switch_quantum: u64,
    scenario_seed: u64,
    process_generation: u64,
    network_tx_next_sequence: u32,
    ninep_next_request_id: u32,
    storage_completed_history_epochs: u64,
    storage_completed_history_gaps: u64,
    whitebox: QemuLaunchPluginSwitch,
    campaign_marker_parking: bool,
    app_random: Option<QemuLaunchAppRandomConfig>,
    selectable_catalog_plan:
        Option<crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan>,
    coverage: QemuLaunchPluginSwitch,
    fingerprint: QemuLaunchPluginSwitch,
    shmem_network_mac: Option<String>,
    boot_network_backpressure_capture: Option<QemuLiveNodeStepNetworkCapture>,
    shmem_block: Option<QemuLiveNodeStepBlockConfig>,
    shmem_ninep: Option<QemuLiveNodeStepNinepConfig>,
    accelerator: bool,
    queue_capacity: u32,
    completion_timeout: Duration,
    qmp_config: Option<crate::QmpClientConfig>,
    unbounded_advance_completion: bool,
    console_capture: bool,
    max_console_observation_bytes: usize,
    /// Sizes the TCG code buffer from guest RAM.
    guest_derived_code_buffer: bool,
    rr_control_boundary_trace: bool,
    runtime_determinism_trace: bool,
    runtime_determinism_trace_budget_bytes: u64,
    runtime_liveness_trace: bool,
    fault_capabilities: Option<crucible_engine::model::WorldNodeFaultCapabilities>,
    exact_gate_fault_manifests: Option<crate::fault_capability::QemuExactFaultManifests>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QemuLiveNodeStepBlockConfig {
    world_binding: Option<super::QemuWorldIoBinding>,
    base: BaseImage,
    durability: BlockDurabilityConfig,
    latency: BlockLatency,
    require_fault_directives: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QemuLiveNodeStepNinepConfig {
    world_binding: Option<super::QemuWorldIoBinding>,
    tree: FsTree,
    latency: NinepLatency,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QemuLiveNodeStepNetworkCapture {
    payload: Vec<u8>,
    capture_icount: u64,
}

/// Deterministic scheduler-facing names for one live QEMU node generation.
#[derive(Clone, Copy, Debug)]
pub struct QemuLiveNodeIdentity<'a> {
    pub(super) node: &'a str,
    pub(super) router: &'a str,
    pub(super) crash_detector: &'a str,
}

impl<'a> QemuLiveNodeIdentity<'a> {
    /// Creates the three exact names consumed by a live node launch.
    #[must_use]
    pub const fn new(node: &'a str, router: &'a str, crash_detector: &'a str) -> Self {
        Self {
            node,
            router,
            crash_detector,
        }
    }
}

use launch::*;
pub(crate) use restore::resume_restored_exact_node;
#[cfg(target_os = "linux")]
pub(crate) use restore::{AtomicExactRestoreAdmission, launch_atomic_exact_restore};
pub use restore::{QemuProductionFreshLaunchAdmission, launch_qemu_production_fresh_node};

mod support;

#[cfg(test)]
mod setup_failure_tests;

use support::*;
