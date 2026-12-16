//! QEMU plugin ABI installation and callback ownership.
//!
//! QEMU loads this crate as a `cdylib` and looks up the exported install
//! symbol:
//!
//! ```text
//! qemu_plugin_install(id, info, argc, argv)
//! ```
//!
//! This module keeps that raw ABI boundary narrow, validates the execution model,
//! and admits the complete set of required runtime exports before registration.
//! Under the required single-threaded round-robin TCG model, QEMU serializes
//! registered vCPU-thread callbacks so plugin callback state is not accessed
//! concurrently.

use std::ffi::CStr;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_int, c_uint, c_void};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

use crate::{
    ExactDeadlineError, ExactDeadlineReader, QemuAdvanceTimeTicksFn, QemuArmVirtualTimerWitnessFn,
    QemuClockDeadlineFn, QemuInjectPreemptionFn, QemuQueryVirtualTimerWitnessFn,
    QemuReadRrCursorFn, QemuReadVcpuRegsFn, QemuRegisterTimeAdvanceCbFn, QemuRequestTimeControlFn,
    QueuedIdleAdvance, QueuedIdleAdvanceError,
};
use crate::{PLUGIN_ARG_SIMFD, PluginArgs, PluginArgsParseError};
use crate::{PluginPreemptionInjector, PreemptionError};
use crate::{PluginVcpuIntrospector, VcpuIntrospectionError};

/// QEMU plugin identifier type passed to the install entry point.
pub type QemuPluginId = u64;

#[repr(C)]
#[derive(Clone, Copy)]
struct QemuPluginApiVersionRange {
    min: c_int,
    cur: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct QemuPluginSystemInfo {
    smp_vcpus: c_int,
    max_vcpus: c_int,
}

/// Minimal QEMU `qemu_info_t` layout consumed by the install boundary.
///
/// This mirrors the prefix and single `system` union member installed by AOS
/// QEMU 11.1.1. The install boundary copies only scalar ABI-version and vCPU-count
/// fields while QEMU guarantees the pointer is live during `qemu_plugin_install`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QemuPluginInfo {
    target_name: *const c_char,
    version: QemuPluginApiVersionRange,
    system_emulation: bool,
    system: QemuPluginSystemInfo,
}

/// Guest instruction-set architecture reported by QEMU at plugin install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QemuPluginTargetArchitecture {
    /// The `x86_64-softmmu` target.
    X86_64,
    /// The `aarch64-softmmu` target.
    Aarch64,
}

/// QEMU install return value meaning the plugin loaded successfully.
pub const QEMU_PLUGIN_INSTALL_OK: c_int = 0;
/// QEMU install return value meaning plugin registration failed.
pub const QEMU_PLUGIN_INSTALL_ERROR: c_int = -1;
/// QEMU plugin API version exported by AOS QEMU 11.1.1.
pub const QEMU_PLUGIN_API_VERSION: c_int = 7;
/// QEMU plugin API symbol used to read raw instruction count.
pub const QEMU_PLUGIN_ICOUNT_RAW_SYMBOL: &str = "qemu_plugin_icount_raw";
/// QEMU's authoritative simulated logical-tick observation export.
pub const QEMU_PLUGIN_SIM_TICK_OBSERVED_SYMBOL: &str = "qemu_plugin_sim_tick_observed";
/// QEMU plugin API symbol used to request current-vCPU exit.
pub const QEMU_PLUGIN_FORCE_VCPU_EXIT_SYMBOL: &str = "qemu_plugin_force_vcpu_exit";
/// QEMU plugin API symbol used to force immediate translation-block exit on the active vCPU.
pub const QEMU_PLUGIN_CRUCIBLE_FORCE_VCPU_TB_EXIT_SYMBOL: &str =
    "qemu_plugin_crucible_force_vcpu_tb_exit";
/// QEMU plugin API symbol used to enter the native paused runstate.
pub const QEMU_PLUGIN_REQUEST_VMSTOP_SYMBOL: &str = "qemu_plugin_request_vmstop";
/// QEMU plugin API symbol used to register the setup wake fd with QEMU.
pub const QEMU_PLUGIN_REGISTER_WAKE_FD_SYMBOL: &str = "qemu_plugin_register_wake_fd";
/// QEMU plugin API symbol used to seal the fixed resource manifest.
pub const QEMU_PLUGIN_REGISTER_RESOURCE_MANIFEST_SYMBOL: &str =
    "qemu_plugin_crucible_register_resource_manifest";
/// QEMU plugin API symbol used to register the reversible hot-fork callback barrier.
pub const QEMU_PLUGIN_REGISTER_HOT_FORK_BARRIER_SYMBOL: &str =
    "qemu_plugin_crucible_register_hot_fork_barrier";
/// QEMU plugin API symbol used to register fork-child runtime reconstruction.
pub const QEMU_PLUGIN_REGISTER_HOT_FORK_CHILD_RUNTIME_SYMBOL: &str =
    "qemu_plugin_crucible_register_hot_fork_child_runtime";
/// QEMU plugin API symbol used to request a clean or fail-loud process shutdown.
pub const QEMU_PLUGIN_REQUEST_SHUTDOWN_SYMBOL: &str = "qemu_plugin_request_shutdown";
/// QEMU plugin API symbol that binds the immutable process generation.
pub const QEMU_PLUGIN_SET_PROCESS_GENERATION_SYMBOL: &str =
    "qemu_plugin_crucible_lifecycle_set_process_generation";
/// QEMU plugin API symbol used to register shmem block submit/poll callbacks.
pub const QEMU_PLUGIN_REGISTER_BLK_CB_SYMBOL: &str = "qemu_plugin_register_blk_cb";
/// QEMU plugin API symbol used to register asynchronous block transport events.
pub const QEMU_PLUGIN_REGISTER_BLK_EVENT_CB_SYMBOL: &str = "qemu_plugin_register_blk_event_cb";
/// QEMU plugin API symbol used to register the blocked-device wait callback.
pub const QEMU_PLUGIN_REGISTER_BLK_WAIT_CB_SYMBOL: &str = "qemu_plugin_register_blk_wait_cb";
/// QEMU plugin API symbol used to register shmem 9p burst/submit/poll callbacks.
pub const QEMU_PLUGIN_REGISTER_9P_CB_SYMBOL: &str = "qemu_plugin_register_9p_cb";
/// QEMU accelerator callback registration export.
pub const QEMU_PLUGIN_REGISTER_ACCELERATOR_CB_SYMBOL: &str = "qemu_plugin_register_accelerator_cb";
/// QEMU plugin API symbol used to register the standard vCPU-init callback.
pub const QEMU_PLUGIN_REGISTER_VCPU_INIT_CB_SYMBOL: &str = "qemu_plugin_register_vcpu_init_cb";
/// QEMU plugin API symbol used to register Crucible all-idle/resume callbacks.
pub const QEMU_PLUGIN_REGISTER_VCPU_IDLE_RESUME_CB_SYMBOL: &str =
    "qemu_plugin_register_vcpu_idle_resume_cb";
/// QEMU plugin API symbol used to register exact drained-control boundaries.
pub const QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_CB_SYMBOL: &str =
    "qemu_plugin_register_control_boundary_cb";
/// QEMU plugin API symbol used to register the lock-free control-boundary predicate.
pub const QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_NEEDED_CB_SYMBOL: &str =
    "qemu_plugin_register_control_boundary_needed_cb";
/// QEMU plugin API symbol used to connect the sim loop to shared-memory time state.
pub const QEMU_PLUGIN_REGISTER_SIM_SHMEM_DISPATCH_CB_SYMBOL: &str =
    "qemu_plugin_register_sim_shmem_dispatch_cb";
/// QEMU plugin API symbol used to register bounded-ceiling settlement callbacks.
pub const QEMU_PLUGIN_REGISTER_SIM_SHMEM_SETTLEMENT_CB_SYMBOL: &str =
    "qemu_plugin_register_sim_shmem_settlement_cb";
/// QEMU plugin API symbol used to capture synchronous incremental fingerprint digests.
pub const QEMU_PLUGIN_CRUCIBLE_CAPTURE_FINGERPRINT_DIGESTS_SYMBOL: &str =
    "qemu_plugin_crucible_capture_fingerprint_digests";
/// Minimum supported vCPU count under single-threaded round-robin TCG.
pub const MIN_SUPPORTED_VCPU_COUNT: u32 = 1;
const QEMU_PLUGIN_CLOCK_DEADLINE_SYMBOL_C: &[u8] = b"qemu_plugin_clock_deadline_ps\0";
const QEMU_PLUGIN_ADVANCE_TIME_TICKS_SYMBOL_C: &[u8] = b"qemu_plugin_advance_time_ticks\0";
const QEMU_PLUGIN_REGISTER_TIME_ADVANCE_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_time_advance_cb\0";
const QEMU_PLUGIN_CRUCIBLE_ARM_VIRTUAL_TIMER_WITNESS_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_arm_virtual_timer_witness\0";
const QEMU_PLUGIN_CRUCIBLE_QUERY_VIRTUAL_TIMER_WITNESS_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_query_virtual_timer_witness\0";
const QEMU_PLUGIN_CRUCIBLE_WAIT_IDLE_WAKE_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_wait_idle_wake\0";
const QEMU_PLUGIN_INJECT_PREEMPTION_SYMBOL_C: &[u8] = b"qemu_plugin_inject_preemption\0";
const QEMU_PLUGIN_READ_VCPU_REGS_SYMBOL_C: &[u8] = b"qemu_plugin_read_vcpu_regs\0";
const QEMU_PLUGIN_RR_CURSOR_SYMBOL_C: &[u8] = b"qemu_plugin_rr_cursor\0";
const QEMU_PLUGIN_ICOUNT_RAW_SYMBOL_C: &[u8] = b"qemu_plugin_icount_raw\0";
const QEMU_PLUGIN_SIM_TICK_OBSERVED_SYMBOL_C: &[u8] = b"qemu_plugin_sim_tick_observed\0";
const QEMU_PLUGIN_FORCE_VCPU_EXIT_SYMBOL_C: &[u8] = b"qemu_plugin_force_vcpu_exit\0";
const QEMU_PLUGIN_CRUCIBLE_FORCE_VCPU_TB_EXIT_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_force_vcpu_tb_exit\0";
const QEMU_PLUGIN_REQUEST_VMSTOP_SYMBOL_C: &[u8] = b"qemu_plugin_request_vmstop\0";
const QEMU_PLUGIN_REGISTER_WAKE_FD_SYMBOL_C: &[u8] = b"qemu_plugin_register_wake_fd\0";
const QEMU_PLUGIN_REGISTER_RESOURCE_MANIFEST_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_register_resource_manifest\0";
const QEMU_PLUGIN_REGISTER_HOT_FORK_BARRIER_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_register_hot_fork_barrier\0";
const QEMU_PLUGIN_REGISTER_HOT_FORK_CHILD_RUNTIME_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_register_hot_fork_child_runtime\0";
const QEMU_PLUGIN_REQUEST_SHUTDOWN_SYMBOL_C: &[u8] = b"qemu_plugin_request_shutdown\0";
const QEMU_PLUGIN_SET_PROCESS_GENERATION_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_lifecycle_set_process_generation\0";
const QEMU_PLUGIN_REGISTER_VCPU_TB_TRANS_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_vcpu_tb_trans_cb\0";
const QEMU_PLUGIN_REGISTER_VCPU_TB_EXEC_COND_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_vcpu_tb_exec_cond_cb\0";
const QEMU_PLUGIN_SCOREBOARD_NEW_SYMBOL_C: &[u8] = b"qemu_plugin_scoreboard_new\0";
const QEMU_PLUGIN_SCOREBOARD_FREE_SYMBOL_C: &[u8] = b"qemu_plugin_scoreboard_free\0";
const QEMU_PLUGIN_U64_SET_SYMBOL_C: &[u8] = b"qemu_plugin_u64_set\0";
const QEMU_PLUGIN_NUM_VCPUS_SYMBOL_C: &[u8] = b"qemu_plugin_num_vcpus\0";
const QEMU_PLUGIN_ICOUNT_AT_TB_ENTRY_SYMBOL_C: &[u8] = b"qemu_plugin_icount_at_tb_entry\0";
const QEMU_PLUGIN_REGISTER_FLUSH_CB_SYMBOL_C: &[u8] = b"qemu_plugin_register_flush_cb\0";
const QEMU_PLUGIN_TB_VADDR_SYMBOL_C: &[u8] = b"qemu_plugin_tb_vaddr\0";
const QEMU_PLUGIN_TB_N_INSNS_SYMBOL_C: &[u8] = b"qemu_plugin_tb_n_insns\0";
const QEMU_PLUGIN_TB_GET_INSN_SYMBOL_C: &[u8] = b"qemu_plugin_tb_get_insn\0";
const QEMU_PLUGIN_INSN_SIZE_SYMBOL_C: &[u8] = b"qemu_plugin_insn_size\0";
const QEMU_PLUGIN_REGISTER_BLK_CB_SYMBOL_C: &[u8] = b"qemu_plugin_register_blk_cb\0";
const QEMU_PLUGIN_REGISTER_BLK_EVENT_CB_SYMBOL_C: &[u8] = b"qemu_plugin_register_blk_event_cb\0";
const QEMU_PLUGIN_REGISTER_BLK_WAIT_CB_SYMBOL_C: &[u8] = b"qemu_plugin_register_blk_wait_cb\0";
const QEMU_PLUGIN_REGISTER_9P_CB_SYMBOL_C: &[u8] = b"qemu_plugin_register_9p_cb\0";
const QEMU_PLUGIN_REGISTER_ACCELERATOR_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_accelerator_cb\0";
const QEMU_PLUGIN_REGISTER_VCPU_INIT_CB_SYMBOL_C: &[u8] = b"qemu_plugin_register_vcpu_init_cb\0";
const QEMU_PLUGIN_REGISTER_VCPU_IDLE_RESUME_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_vcpu_idle_resume_cb\0";
const QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_control_boundary_cb\0";
const QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_NEEDED_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_control_boundary_needed_cb\0";
const QEMU_PLUGIN_REGISTER_SIM_SHMEM_DISPATCH_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_sim_shmem_dispatch_cb\0";
const QEMU_PLUGIN_REGISTER_SIM_SHMEM_SETTLEMENT_CB_SYMBOL_C: &[u8] =
    b"qemu_plugin_register_sim_shmem_settlement_cb\0";
const QEMU_PLUGIN_CRUCIBLE_CAPTURE_FINGERPRINT_DIGESTS_SYMBOL_C: &[u8] =
    b"qemu_plugin_crucible_capture_fingerprint_digests\0";
const QEMU_PLUGIN_REQUEST_TIME_CONTROL_SYMBOL_C: &[u8] = b"qemu_plugin_request_time_control\0";
const QEMU_PLUGIN_SINGLE_THREADED_RR_SYMBOL_C: &[u8] = b"qemu_plugin_crucible_single_threaded_rr\0";
/// QEMU capability required to observe the callback serialization mode.
pub const QEMU_PLUGIN_SINGLE_THREADED_RR_SYMBOL: &str = "qemu_plugin_crucible_single_threaded_rr";
/// QEMU callback-serialization proof returning one only for single-threaded RR.
pub type QemuSingleThreadedRrFn = extern "C" fn() -> c_int;

/// The TCG threading mode relevant to plugin callback serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QemuTcgThreading {
    /// QEMU serializes all vCPU callbacks onto one host thread.
    SingleThreadedRoundRobin,
    /// QEMU may execute vCPU callbacks concurrently and is unsupported.
    MultiThreadedTcg,
}

/// Validated QEMU execution model for the plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuPluginExecutionModel {
    smp_vcpus: u32,
    threading: QemuTcgThreading,
}

impl QemuPluginExecutionModel {
    /// Validates the vCPU count and TCG threading mode.
    ///
    /// # Errors
    ///
    /// Returns [`QemuPluginAbiError::NoVcpus`] when `smp_vcpus` is zero, or
    /// [`QemuPluginAbiError::MultiThreadedTcg`] when MTTCG would invalidate the
    /// plugin's single-threaded callback-state invariant.
    pub const fn validate(
        smp_vcpus: u32,
        threading: QemuTcgThreading,
    ) -> Result<Self, QemuPluginAbiError> {
        if smp_vcpus < MIN_SUPPORTED_VCPU_COUNT {
            return Err(QemuPluginAbiError::NoVcpus);
        }
        if matches!(threading, QemuTcgThreading::MultiThreadedTcg) {
            return Err(QemuPluginAbiError::MultiThreadedTcg);
        }
        Ok(Self {
            smp_vcpus,
            threading,
        })
    }

    /// Returns the number of guest vCPUs in this QEMU process.
    #[must_use]
    pub const fn smp_vcpus(self) -> u32 {
        self.smp_vcpus
    }

    /// Returns the validated TCG threading mode.
    #[must_use]
    pub const fn threading(self) -> QemuTcgThreading {
        self.threading
    }

    /// Returns whether the current process uses the degenerate single-vCPU case.
    #[must_use]
    pub const fn is_single_vcpu(self) -> bool {
        self.smp_vcpus == 1
    }
}

/// A callback family owned by the QEMU plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginDeviceCallbackKind {
    /// Guest network transmit interception.
    NetworkTx,
    /// Guest network receive injection.
    NetworkRx,
    /// Block-device submit interception.
    BlockSubmit,
    /// Block-device completion polling.
    BlockPoll,
    /// 9p request submit interception.
    Virtio9pSubmit,
    /// 9p completion polling.
    Virtio9pPoll,
    /// Optional white-box guest doorbell trap.
    WhiteboxDoorbell,
}

/// All device and channel callback families the plugin owns.
pub const OWNED_DEVICE_CALLBACK_KINDS: [PluginDeviceCallbackKind; 7] = [
    PluginDeviceCallbackKind::NetworkTx,
    PluginDeviceCallbackKind::NetworkRx,
    PluginDeviceCallbackKind::BlockSubmit,
    PluginDeviceCallbackKind::BlockPoll,
    PluginDeviceCallbackKind::Virtio9pSubmit,
    PluginDeviceCallbackKind::Virtio9pPoll,
    PluginDeviceCallbackKind::WhiteboxDoorbell,
];

/// QEMU raw-icount reader exported by `crucible-plugin-icount-raw`.
pub type QemuIcountRawFn = extern "C" fn() -> u64;
/// Returns the current exact simulated tick, or a negative value if invalid.
pub type QemuSimTickObservedFn = extern "C" fn() -> i64;
/// QEMU current-vCPU exit request exported by `crucible-plugin-vcpu-exit`.
pub type QemuForceVcpuExitFn = extern "C" fn();
/// QEMU active-vCPU immediate translation-block exit export.
pub type QemuForceVcpuTbExitFn = extern "C" fn() -> c_int;
/// QEMU native VM-stop request exported by the checkpoint-handoff patch.
pub type QemuRequestVmstopFn = extern "C" fn() -> c_int;
/// QEMU wake-fd registration exported by `crucible-plugin-wake-fd`.
pub type QemuRegisterWakeFdFn = extern "C" fn(c_int) -> c_int;

/// Fixed-layout scalar plugin resource manifest consumed by patched QEMU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct QemuPluginResourceManifest {
    /// Manifest schema version, currently two.
    pub schema_version: u32,
    /// Exact C ABI structure size.
    pub struct_size: u32,
    /// Nonzero host-supervised QEMU process generation.
    pub process_generation: u64,
    /// Nonzero QEMU plugin identity.
    pub plugin_id: u64,
    /// Closed plugin-owned resource-class mask.
    pub resource_mask: u64,
    /// Closed callback-registration-class mask.
    pub callback_mask: u64,
    /// Closed process-lifetime worker-class mask.
    pub worker_mask: u64,
    /// Shared-memory backing device number captured before mmap.
    pub shmem_device: u64,
    /// Shared-memory backing inode captured before mmap.
    pub shmem_inode: u64,
    /// Exact shared-memory mapping length.
    pub shmem_length: u64,
    /// Assigned VM slot index.
    pub slot_index: u32,
    /// Shared-memory topology node count.
    pub node_count: u32,
    /// Plugin control-socket descriptor number.
    pub control_fd: i32,
    /// QEMU-registered wake descriptor number.
    pub wake_fd: i32,
}

/// QEMU function that validates and seals the plugin resource manifest.
pub type QemuRegisterResourceManifestFn = extern "C" fn(*const QemuPluginResourceManifest) -> c_int;
/// Hot-fork barrier callback action that acquires the reversible hold.
pub const QEMU_PLUGIN_HOT_FORK_BARRIER_HOLD: u32 = 1;
/// Hot-fork barrier callback action that observes the current state.
pub const QEMU_PLUGIN_HOT_FORK_BARRIER_QUERY: u32 = 2;
/// Hot-fork barrier callback action that releases the reversible hold.
pub const QEMU_PLUGIN_HOT_FORK_BARRIER_RELEASE: u32 = 3;
/// Current fixed-layout callback, ring, worker, and mapping barrier schema.
pub const QEMU_PLUGIN_HOT_FORK_BARRIER_STATUS_VERSION: u32 = 6;
/// Callback-barrier status flag indicating that the reversible hold is active.
pub const QEMU_PLUGIN_HOT_FORK_BARRIER_FLAG_HELD: u32 = 1_u32 << 0;
/// Callback-barrier status flag indicating permanent teardown closure.
pub const QEMU_PLUGIN_HOT_FORK_BARRIER_FLAG_TEARDOWN: u32 = 1_u32 << 1;
/// Callback-barrier status flag indicating the source mapping is `MADV_DONTFORK`.
pub const QEMU_PLUGIN_HOT_FORK_BARRIER_FLAG_MAPPING_DONTFORK: u32 = 1_u32 << 2;

/// Fixed-layout status copied from the plugin callback-admission owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct QemuPluginHotForkBarrierStatus {
    /// Status schema version, currently six.
    pub schema_version: u32,
    /// Exact C ABI structure size.
    pub struct_size: u32,
    /// Closed flag mask describing held, teardown, and mapping-disposition state.
    pub flags: u32,
    /// Reserved field that must remain zero.
    pub reserved: u32,
    /// Exact callbacks admitted but not yet returned at the snapshot instant.
    pub in_flight: u64,
    /// Exact number of SPSC rings in the validated shared-memory layout.
    pub ring_count: u64,
    /// Number of rings whose reversible producer and consumer barriers are held.
    pub rings_held: u64,
    /// Checked aggregate of admitted producer publications still in flight.
    pub ring_producers_in_flight: u64,
    /// Checked aggregate of admitted consumer operations still in flight.
    pub ring_consumers_in_flight: u64,
    /// Exact sealed process-lifetime worker-class mask.
    pub worker_mask: u64,
    /// Worker classes currently parked at an operation boundary.
    pub parked_worker_mask: u64,
    /// Parked worker classes retaining one dequeued item in thread-local state.
    pub pending_worker_mask: u64,
    /// Checked count of worker operations admitted before the hold.
    pub worker_operations_in_flight: u64,
}

/// Plugin callback that changes or observes the callback-admission barrier.
pub type QemuPluginHotForkBarrierCbFn =
    extern "C" fn(u32, *mut QemuPluginHotForkBarrierStatus, *mut c_void) -> c_int;
/// QEMU function that registers the process-lifetime hot-fork barrier callback.
pub type QemuRegisterHotForkBarrierFn =
    extern "C" fn(QemuPluginId, Option<QemuPluginHotForkBarrierCbFn>, *mut c_void) -> c_int;
/// Fork-child runtime callback action that installs process-private resources.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_INITIALIZE: u32 = 1;
/// Fork-child runtime callback action that observes reconstruction progress.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_QUERY: u32 = 2;
/// Fork-child runtime callback action that releases reconstructed workers.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_RELEASE: u32 = 3;
/// Current fixed-layout fork-child runtime plan schema.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_PLAN_VERSION: u32 = 4;
/// Current fixed-layout fork-child runtime status schema.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_STATUS_VERSION: u32 = 4;
/// Child status flag indicating that callback admission remains held.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_CALLBACKS_HELD: u32 = 1_u32 << 0;
/// Child status flag indicating that the private shared-memory mapping exists.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_MAPPING_INSTALLED: u32 = 1_u32 << 1;
/// Child status flag indicating that every replacement worker is parked.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_WORKERS_READY: u32 = 1_u32 << 2;
/// Child status flag indicating that ordinary callback and worker admission is active.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_ACTIVE: u32 = 1_u32 << 3;
/// Child status flag indicating a terminal reconstruction failure.
pub const QEMU_PLUGIN_HOT_FORK_CHILD_FLAG_FAILED: u32 = 1_u32 << 4;

/// Exact staged-resource basis supplied to a fork-child runtime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct QemuPluginHotForkChildPlan {
    /// Plan schema version, currently four.
    pub schema_version: u32,
    /// Exact C ABI structure size.
    pub struct_size: u32,
    /// Closed flag mask; version four requires zero.
    pub flags: u32,
    /// Reserved field that must remain zero.
    pub reserved: u32,
    /// Exact process generation retained by the fork template.
    pub parent_process_generation: u64,
    /// Exact successor process generation assigned to this child.
    pub child_process_generation: u64,
    /// Exact template transaction generation that admitted every staged resource.
    pub template_generation: u64,
    /// Exact branch-private ring mutation generation.
    pub private_ring_generation: u64,
    /// Exact replacement endpoint-pair mutation generation.
    pub plugin_endpoint_generation: u64,
    /// Exact quiescent plugin-barrier generation captured at endpoint staging.
    pub plugin_barrier_generation: u64,
    /// Exact sealed worker mask copied from the template manifest.
    pub worker_mask: u64,
    /// Linux `SO_COOKIE` identity of the replacement control socket.
    pub control_socket_cookie: u64,
    /// Linux `/proc/self/fdinfo` eventfd ID plus one for the replacement wake eventfd.
    pub wake_eventfd_id: u64,
    /// Device number of the branch-private shared-memory backing object.
    pub shmem_device: u64,
    /// Inode number of the branch-private shared-memory backing object.
    pub shmem_inode: u64,
    /// Exact branch-private shared-memory mapping length.
    pub shmem_length: u64,
    /// Authenticated template setup-region VMA start address.
    pub source_mapping_start: u64,
    /// Exact authenticated template setup-region VMA length.
    pub source_mapping_length: u64,
    /// Exact authenticated template setup-region file offset; version four requires zero.
    pub source_mapping_offset: u64,
    /// Descriptor carrying the branch-private shared-memory object.
    pub private_ring_fd: i32,
    /// Replacement control socket at the template manifest descriptor number.
    pub control_fd: i32,
    /// Replacement wake eventfd at the template manifest descriptor number.
    pub wake_fd: i32,
    /// Reserved descriptor field that must remain negative one.
    pub reserved_fd: i32,
}

/// Exact process-local progress reported by the fork-child runtime callback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct QemuPluginHotForkChildStatus {
    /// Status schema version, currently four.
    pub schema_version: u32,
    /// Exact C ABI structure size.
    pub struct_size: u32,
    /// Closed callback, mapping, worker, active, and failure flag mask.
    pub flags: u32,
    /// Closed internal child-runtime phase.
    pub phase: u32,
    /// Exact process generation inherited from the fork template.
    pub parent_process_generation: u64,
    /// Exact successor process generation installed in this child.
    pub child_process_generation: u64,
    /// Exact template transaction generation installed in this child.
    pub template_generation: u64,
    /// Exact branch-private ring generation installed in this child.
    pub private_ring_generation: u64,
    /// Exact replacement endpoint generation installed in this child.
    pub plugin_endpoint_generation: u64,
    /// Exact plugin-barrier generation authorizing this child transition.
    pub plugin_barrier_generation: u64,
    /// Linux `SO_COOKIE` identity of the installed control socket.
    pub control_socket_cookie: u64,
    /// Linux eventfd ID plus one for the installed wake descriptor.
    pub wake_eventfd_id: u64,
    /// Authenticated template setup-region VMA start used for installation.
    pub source_mapping_start: u64,
    /// Exact authenticated template setup-region VMA length.
    pub source_mapping_length: u64,
    /// Exact authenticated template setup-region file offset.
    pub source_mapping_offset: u64,
    /// Exact sealed process-lifetime worker-class mask.
    pub worker_mask: u64,
    /// Replacement worker classes parked at their held operation boundary.
    pub parked_worker_mask: u64,
    /// Parked replacement workers retaining one dequeued item.
    pub pending_worker_mask: u64,
    /// Replacement worker operations admitted before their hold.
    pub worker_operations_in_flight: u64,
}

/// Plugin callback that initializes, observes, or releases the fork-child runtime.
pub type QemuPluginHotForkChildRuntimeCbFn = extern "C" fn(
    u32,
    *const QemuPluginHotForkChildPlan,
    *mut QemuPluginHotForkChildStatus,
    *mut c_void,
) -> c_int;
/// QEMU function that registers the process-lifetime fork-child runtime callback.
pub type QemuRegisterHotForkChildRuntimeFn =
    extern "C" fn(QemuPluginId, Option<QemuPluginHotForkChildRuntimeCbFn>, *mut c_void) -> c_int;
/// QEMU shutdown request function; nonzero selects the fail-loud host-error path.
pub type QemuRequestShutdownFn = extern "C" fn(c_int);
/// QEMU immutable process-generation provisioning function.
pub type QemuSetProcessGenerationFn = extern "C" fn(u64) -> c_int;
/// Block submit callback body passed to QEMU's shmem block driver.
pub type QemuBlkSubmitCbFn =
    extern "C" fn(u64, u32, u32, u64, *const u8, usize, *mut c_void) -> c_int;
/// Block completion poll callback body passed to QEMU's shmem block driver.
pub type QemuBlkPollCbFn = extern "C" fn(u64, u32, *mut u8, usize, *mut c_void) -> i64;
/// Asynchronous block transport-event poll callback body.
pub type QemuBlkEventPollCbFn = extern "C" fn(*mut u8, usize, *mut c_void) -> i64;
/// Commit callback for an event accepted by QEMU after exact validation.
pub type QemuBlkEventCommitCbFn = extern "C" fn(*mut c_void) -> c_int;
/// VMState size-query/save callback for the permissive transport continuation.
pub type QemuBlkTransportSaveCbFn = extern "C" fn(*mut u8, usize, *mut c_void) -> i64;
/// VMState restore callback paired with QEMU's allocator state.
pub type QemuBlkTransportRestoreCbFn =
    extern "C" fn(*const u8, usize, u64, u32, *mut c_void) -> c_int;
/// Block device-wait callback body passed to QEMU's shmem block driver.
pub type QemuBlkWaitCbFn = extern "C" fn(u32, *mut c_void);
/// QEMU shmem block callback registration exported by `crucible-blk-shmem`.
pub type QemuRegisterBlkCbFn =
    extern "C" fn(Option<QemuBlkSubmitCbFn>, Option<QemuBlkPollCbFn>, *mut c_void);
/// QEMU asynchronous block event registration export.
pub type QemuRegisterBlkEventCbFn = extern "C" fn(
    Option<QemuBlkEventPollCbFn>,
    Option<QemuBlkEventCommitCbFn>,
    Option<QemuBlkTransportSaveCbFn>,
    Option<QemuBlkTransportRestoreCbFn>,
    *mut c_void,
);
/// QEMU shmem block wait registration exported by the device-completion patch.
pub type QemuRegisterBlkWaitCbFn = extern "C" fn(Option<QemuBlkWaitCbFn>, *mut c_void);
/// 9p burst callback body passed to QEMU's virtio-9p device.
pub type QemuNinePBurstCbFn = extern "C" fn(*mut c_void);
/// 9p submit callback body passed to QEMU's virtio-9p device.
pub type QemuNinePSubmitCbFn = extern "C" fn(u32, *const u8, usize, usize, *mut c_void) -> c_int;
/// 9p completion poll callback body passed to QEMU's virtio-9p device.
pub type QemuNinePPollCbFn = extern "C" fn(u32, *mut u8, usize, *mut c_void) -> i64;
/// QEMU shmem 9p callback registration exported by `crucible-dev-cb-api`.
pub type QemuRegisterNinePCbFn = extern "C" fn(
    Option<QemuNinePBurstCbFn>,
    Option<QemuNinePSubmitCbFn>,
    Option<QemuNinePPollCbFn>,
    Option<QemuNinePBurstCbFn>,
    *mut c_void,
);
/// Accelerator submit callback body passed to QEMU's deterministic device.
pub type QemuAcceleratorSubmitCbFn = extern "C" fn(
    u64,
    *const u8,
    u16,
    u16,
    u16,
    u64,
    *const u8,
    usize,
    usize,
    *mut c_void,
) -> c_int;
/// Accelerator completion callback body passed to QEMU's deterministic device.
pub type QemuAcceleratorPollCbFn = extern "C" fn(u64, *mut u16, *mut u8, usize, *mut c_void) -> i64;
/// Accelerator wait notification passed to QEMU's deterministic device.
pub type QemuAcceleratorWaitCbFn = extern "C" fn(u64, *mut c_void);
/// Accelerator pending-request restore callback.
pub type QemuAcceleratorRestoreCbFn =
    extern "C" fn(u64, *const u8, u16, u16, u16, u64, usize, *mut c_void) -> c_int;
/// Accelerator restore-transaction begin callback.
pub type QemuAcceleratorRestoreBeginCbFn = extern "C" fn(u32, *mut c_void) -> c_int;
/// Accelerator restore-transaction commit callback.
pub type QemuAcceleratorRestoreCommitCbFn = extern "C" fn(*mut c_void) -> c_int;
/// Accelerator restore-transaction abort callback.
pub type QemuAcceleratorRestoreAbortCbFn = extern "C" fn(*mut c_void);
/// Accelerator pending-request cancellation callback.
pub type QemuAcceleratorCancelCbFn = extern "C" fn(u64, *mut c_void) -> c_int;
/// QEMU deterministic accelerator callback registration export.
pub type QemuRegisterAcceleratorCbFn = extern "C" fn(
    Option<QemuAcceleratorSubmitCbFn>,
    Option<QemuAcceleratorPollCbFn>,
    Option<QemuAcceleratorWaitCbFn>,
    Option<QemuAcceleratorRestoreBeginCbFn>,
    Option<QemuAcceleratorRestoreCbFn>,
    Option<QemuAcceleratorRestoreCommitCbFn>,
    Option<QemuAcceleratorRestoreAbortCbFn>,
    Option<QemuAcceleratorCancelCbFn>,
    *mut c_void,
);
/// Standard QEMU vCPU lifecycle callback body.
pub(crate) type QemuVcpuSimpleCbFn = extern "C" fn(c_uint, *mut c_void);
/// Standard QEMU vCPU-init callback registration function.
pub(crate) type QemuRegisterVcpuInitCbFn =
    extern "C" fn(QemuPluginId, QemuVcpuSimpleCbFn, *mut c_void);
/// Crucible all-vCPUs-idle or resume callback body.
pub type QemuVcpuIdleResumeCbFn = extern "C" fn(c_uint, u64, *mut c_void);
/// QEMU registration function for Crucible all-idle and resume callbacks.
pub type QemuRegisterVcpuIdleResumeCbFn =
    extern "C" fn(Option<QemuVcpuIdleResumeCbFn>, Option<QemuVcpuIdleResumeCbFn>, *mut c_void);
/// QEMU registration function for exact drained-control boundaries.
pub type QemuRegisterControlBoundaryCbFn =
    extern "C" fn(Option<QemuVcpuIdleResumeCbFn>, *mut c_void);
/// Lock-free predicate reporting whether QEMU must take a main-loop control boundary.
pub type QemuControlBoundaryNeededCbFn = extern "C" fn(*mut c_void) -> bool;
/// QEMU registration function for the optional lock-free control-boundary predicate.
pub type QemuRegisterControlBoundaryNeededCbFn =
    extern "C" fn(Option<QemuControlBoundaryNeededCbFn>, *mut c_void);
/// Sim-loop callback that publishes the raw aggregate instruction count.
pub type QemuSimShmemPublishIcountCbFn = extern "C" fn(u64, *mut c_void);
/// Sim-loop callback that reads the scheduler-published instruction ceiling.
pub type QemuSimShmemMaxAdvanceIcountCbFn = extern "C" fn(*mut c_void) -> u64;
/// Pure sim-loop callback that reads the scheduler's exact logical ceiling.
pub type QemuSimShmemLogicalCeilingCbFn = extern "C" fn(*mut c_void) -> u64;
/// QEMU registration function for sim-loop shared-memory time dispatch.
pub type QemuRegisterSimShmemDispatchCbFn = extern "C" fn(
    Option<QemuSimShmemPublishIcountCbFn>,
    Option<QemuSimShmemMaxAdvanceIcountCbFn>,
    Option<QemuSimShmemLogicalCeilingCbFn>,
    *mut c_void,
);
/// Sim-loop callback that publishes a raw instruction count together with
/// QEMU's settlement of the logical ceiling it sampled.
pub type QemuSimShmemPublishSettledCbFn = extern "C" fn(u64, u64, *mut c_void);
/// Sim-loop callback that reads the earliest plugin-owned exact event, in
/// logical ticks, or `u64::MAX` when none is pending.
pub type QemuSimShmemExactEventCbFn = extern "C" fn(*mut c_void) -> u64;
/// QEMU registration function for bounded-ceiling settlement callbacks.
pub type QemuRegisterSimShmemSettlementCbFn = extern "C" fn(
    Option<QemuSimShmemPublishSettledCbFn>,
    Option<QemuSimShmemExactEventCbFn>,
    *mut c_void,
);

/// Synchronous BLAKE3 digests returned by QEMU's zero-copy fingerprint capture export.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QemuFingerprintDigests {
    /// BLAKE3-256 root digest over writable guest RAM (incremental 4 KiB pages).
    pub ram_digest: [u8; crucible_qemu_shmem::FINGERPRINT_DIGEST_BYTES],
    /// Guest RAM bytes represented by `ram_digest`.
    pub ram_bytes: u64,
    /// Number of 4 KiB pages re-hashed during this capture.
    pub ram_dirty_pages: u64,
    /// BLAKE3-256 digest of the admitted device/volatile projection.
    pub device_digest: [u8; crucible_qemu_shmem::FINGERPRINT_DIGEST_BYTES],
    /// Canonical read-only projection bytes represented by `device_digest`.
    pub device_bytes: u64,
    /// Canonical digest of the admitted read-only projection schema.
    pub device_schema_digest: [u8; crucible_qemu_shmem::FINGERPRINT_DIGEST_BYTES],
    /// Nonzero number of admitted device/volatile projection sections.
    pub device_schema_sections: u64,
}

const _: () = assert!(std::mem::offset_of!(QemuFingerprintDigests, ram_digest) == 0);
const _: () = assert!(std::mem::offset_of!(QemuFingerprintDigests, ram_bytes) == 32);
const _: () = assert!(std::mem::offset_of!(QemuFingerprintDigests, ram_dirty_pages) == 40);
const _: () = assert!(std::mem::offset_of!(QemuFingerprintDigests, device_digest) == 48);
const _: () = assert!(std::mem::offset_of!(QemuFingerprintDigests, device_bytes) == 80);
const _: () = assert!(std::mem::offset_of!(QemuFingerprintDigests, device_schema_digest) == 88);
const _: () = assert!(std::mem::offset_of!(QemuFingerprintDigests, device_schema_sections) == 120);
const _: () = assert!(std::mem::size_of::<QemuFingerprintDigests>() == 128);

/// QEMU synchronous incremental fingerprint digest capture export.
pub type QemuCaptureFingerprintDigestsFn = extern "C" fn(*mut QemuFingerprintDigests) -> c_int;

/// Required runtime APIs added by the Crucible QEMU runtime patch group.
#[derive(Clone, Copy, Debug)]
pub struct PluginRuntimeApis {
    icount_raw: QemuIcountRawFn,
    force_vcpu_exit: QemuForceVcpuExitFn,
    idle_wake_wait: crate::QemuIdleWakeWait,
    register_wake_fd: QemuRegisterWakeFdFn,
}

impl PluginRuntimeApis {
    /// Requires every patched-QEMU runtime export before install succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`QemuPluginAbiError::RuntimeApiCapability`] naming the first
    /// missing QEMU symbol.
    pub fn require(
        icount_raw: Option<QemuIcountRawFn>,
        force_vcpu_exit: Option<QemuForceVcpuExitFn>,
        wait_idle_wake: Option<crate::QemuCrucibleWaitIdleWakeFn>,
        register_wake_fd: Option<QemuRegisterWakeFdFn>,
    ) -> Result<Self, QemuPluginAbiError> {
        Ok(Self {
            icount_raw: require_runtime_api(icount_raw, QEMU_PLUGIN_ICOUNT_RAW_SYMBOL)?,
            force_vcpu_exit: require_runtime_api(
                force_vcpu_exit,
                QEMU_PLUGIN_FORCE_VCPU_EXIT_SYMBOL,
            )?,
            idle_wake_wait: crate::QemuIdleWakeWait::from_required_pointer(require_runtime_api(
                wait_idle_wake,
                crate::QEMU_PLUGIN_CRUCIBLE_WAIT_IDLE_WAKE_SYMBOL,
            )?),
            register_wake_fd: require_runtime_api(
                register_wake_fd,
                QEMU_PLUGIN_REGISTER_WAKE_FD_SYMBOL,
            )?,
        })
    }

    /// Returns the raw icount reader.
    #[must_use]
    pub const fn icount_raw(self) -> QemuIcountRawFn {
        self.icount_raw
    }

    /// Returns the current-vCPU exit requester.
    #[must_use]
    pub const fn force_vcpu_exit(self) -> QemuForceVcpuExitFn {
        self.force_vcpu_exit
    }

    /// Returns QEMU's one-shot BQL-releasing idle wake wait.
    #[must_use]
    pub(crate) const fn idle_wake_wait(self) -> crate::QemuIdleWakeWait {
        self.idle_wake_wait
    }

    /// Returns QEMU's wake-fd registration function.
    #[must_use]
    pub const fn register_wake_fd(self) -> QemuRegisterWakeFdFn {
        self.register_wake_fd
    }
}

/// An error produced while validating the QEMU plugin ABI installation.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum QemuPluginAbiError {
    /// QEMU passed a negative argument count.
    #[error("QEMU plugin install argc {argc} is negative")]
    NegativeArgc {
        /// Rejected `argc` value.
        argc: c_int,
    },
    /// QEMU passed arguments but no argument vector.
    #[error("QEMU plugin install argv is null for argc {argc}")]
    MissingArgv {
        /// Positive `argc` value.
        argc: c_int,
    },
    /// QEMU did not provide plugin information.
    #[error("QEMU plugin install info pointer is null")]
    MissingInfo,
    /// QEMU did not provide a target architecture name.
    #[error("QEMU plugin target name pointer is null")]
    MissingTargetName,
    /// QEMU's target architecture name was not valid UTF-8.
    #[error("QEMU plugin target name is not valid UTF-8")]
    InvalidTargetNameUtf8,
    /// QEMU loaded the plugin for an architecture Crucible does not support.
    #[error("QEMU plugin target architecture `{target}` is unsupported")]
    UnsupportedTargetArchitecture {
        /// Rejected QEMU target name.
        target: String,
    },
    /// One plugin argument pointer was null.
    #[error("QEMU plugin install argv[{index}] is null")]
    NullArgvEntry {
        /// Index of the null argument pointer.
        index: usize,
    },
    /// One plugin argument was not valid UTF-8.
    #[error("QEMU plugin install argv[{index}] is not valid UTF-8")]
    InvalidArgvUtf8 {
        /// Index of the non-UTF-8 argument.
        index: usize,
    },
    /// QEMU's plugin arguments failed Crucible's fail-closed parser.
    #[error("QEMU plugin install arguments are invalid: {source}")]
    PluginArgs {
        /// Underlying argument parser error.
        source: PluginArgsParseError,
    },
    /// QEMU's supported plugin API range does not include this plugin.
    #[error("QEMU plugin API range {min}..={cur} does not include required version {required}")]
    UnsupportedPluginApi {
        /// Minimum API version supported by QEMU.
        min: c_int,
        /// Current API version supported by QEMU.
        cur: c_int,
        /// Plugin API version exported by this crate.
        required: c_int,
    },
    /// QEMU reported zero guest vCPUs.
    #[error("QEMU plugin execution model has no vCPUs")]
    NoVcpus,
    /// QEMU loaded the plugin outside system emulation.
    #[error("QEMU plugin requires system emulation")]
    NotSystemEmulation,
    /// QEMU is using multi-threaded TCG, which can re-enter plugin state concurrently.
    #[error("QEMU plugin requires single-threaded round-robin TCG, not MTTCG")]
    MultiThreadedTcg,
    /// The required exact deadline capability is unavailable.
    #[error("QEMU plugin exact deadline capability failed")]
    ExactDeadlineCapability {
        /// Underlying exact deadline error.
        source: ExactDeadlineError,
    },
    /// The required queued idle-advance capability is unavailable.
    #[error("QEMU plugin queued idle-advance capability failed")]
    QueuedIdleAdvanceCapability {
        /// Underlying queued idle-advance error.
        source: QueuedIdleAdvanceError,
    },
    /// The required commanded preemption-injection capability is unavailable.
    #[error("QEMU plugin preemption-injection capability failed")]
    PreemptionInjectionCapability {
        /// Underlying preemption injection error.
        source: PreemptionError,
    },
    /// The required vCPU introspection capability is unavailable.
    #[error("QEMU plugin vCPU introspection capability failed")]
    VcpuIntrospectionCapability {
        /// Underlying vCPU introspection error.
        source: VcpuIntrospectionError,
    },
    /// The required closed QEMU fault registry is unavailable or malformed.
    #[error("QEMU plugin fault-command capability failed: {source}")]
    FaultCommandCapability {
        /// Underlying fault bridge capability error.
        source: crate::FaultCommandBridgeError,
    },
    /// A required patched-QEMU runtime API export is unavailable.
    #[error("QEMU plugin runtime API capability {symbol} is unavailable")]
    RuntimeApiCapability {
        /// Missing QEMU symbol.
        symbol: &'static str,
    },
    /// QEMU rejected the launch-provisioned process generation.
    #[error("QEMU rejected process generation {generation} with status {status}")]
    ProcessGenerationProvision {
        /// Generation supplied by the launch profile.
        generation: u64,
        /// Negative errno status returned by QEMU.
        status: c_int,
    },
}

mod install;
mod symbols;

pub(crate) use install::duplicate_control_stream;
use install::require_runtime_api;
#[cfg(test)]
use install::*;
#[cfg(test)]
pub(crate) use install::{RequiredRuntimeApiSymbols, admit_required_runtime_apis};
pub use install::{qemu_plugin_install, qemu_plugin_version, validate_install_boundary};
pub use symbols::*;

#[cfg(test)]
mod tests;
