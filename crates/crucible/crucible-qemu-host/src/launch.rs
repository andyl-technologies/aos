//! Deterministic QEMU launch profile construction.
//!
//! The launch profile is the Contract-A boundary where host-specific QEMU
//! defaults become explicit, content-addressed inputs. The module does not spawn
//! QEMU; it validates and serializes the deterministic argument subset that
//! later supervision code will pass to the child process.

mod canonical;
mod command_builder;
mod control_channels;
mod crucible_accelerator;
mod crucible_shmem_9p;
mod crucible_shmem_block;
mod crucible_shmem_network;
mod deterministic_profile;
mod device_topology;
mod entropy;
mod error;
mod fingerprint_projection;
mod helpers;
mod modes;
mod plugin_config;
mod profile_candidate;
#[cfg(test)]
mod profile_tests;
mod validation;
mod vm_config;
mod whitebox_setup;

use std::collections::BTreeMap;
use std::fmt;

use canonical::canonical_node_tick_scale_lines;
pub use command_builder::{
    QemuLaunchCommand, QemuLaunchCommandBuilder, QemuLaunchResourceRequirements,
};
pub use control_channels::{QemuGdbstubChannelConfig, QemuQmpChannelConfig};
pub use crucible_accelerator::{CrucibleAcceleratorDevice, DEFAULT_CRUCIBLE_ACCELERATOR_DEVICE_ID};
#[cfg(test)]
use crucible_engine::ContentHash;
use crucible_engine::Seed;
pub use crucible_shmem_9p::{
    CrucibleShmem9pDevice, DEFAULT_CRUCIBLE_SHMEM_9P_DEVICE_ID, DEFAULT_CRUCIBLE_SHMEM_9P_FSDEV_ID,
    DEFAULT_CRUCIBLE_SHMEM_9P_MOUNT_TAG,
};
pub use crucible_shmem_block::{
    CrucibleShmemBlockDevice, DEFAULT_CRUCIBLE_SHMEM_BLOCK_NODE_NAME,
    DEFAULT_CRUCIBLE_SHMEM_DEVICE_ID,
};
pub use crucible_shmem_network::{
    CrucibleShmemNetworkDevice, DEFAULT_CRUCIBLE_SHMEM_NETDEV_ID,
    DEFAULT_CRUCIBLE_SHMEM_NETWORK_DEVICE_ID, DEFAULT_CRUCIBLE_SHMEM_NETWORK_MAC,
};
pub use deterministic_profile::DeterministicLaunchProfile;
pub use device_topology::QemuRootImageFormat;
use device_topology::{
    QEMU_ACCELERATOR_PCI_ADDRESS, QEMU_NETWORK_PCI_ADDRESS, QEMU_NINEP_PCI_ADDRESS, QEMU_PCI_BUS,
    QEMU_SHMEM_BLOCK_PCI_ADDRESS,
};
#[cfg(test)]
use device_topology::{QEMU_DEBUG_SERIAL_PCI_ADDRESS, QEMU_RNG_PCI_ADDRESS, QEMU_ROOT_PCI_ADDRESS};
pub use entropy::{GuestEntropySeed, GuestEntropySeedFile};
pub use error::{QemuLaunchCommandError, QemuLaunchResourceError};
use helpers::{
    validate_fd, validate_guest_artifact_path, validate_launch_text, validate_overlay_file_name,
    validate_store_path,
};
pub use modes::{
    DiskImageMode, GuestBackingStateMode, GuestCoreContentMode, InputPolicy, MachineResetMode,
};
pub use plugin_config::{
    QemuLaunchAppRandomConfig, QemuLaunchInheritedFds, QemuLaunchPluginConfig,
    QemuLaunchPluginSwitch,
};
pub use profile_candidate::LaunchProfileCandidate;
use validation::validate_fixed_text;
pub use validation::{
    LaunchProfileError, QemuPreSpawnLaunchValidation, QemuPreSpawnLaunchValidationError,
    validate_pre_spawn_qemu_launch_args,
};
pub use vm_config::{QemuLaunchArtifact, QemuVmLaunchConfig};
#[cfg(target_os = "linux")]
pub(crate) use whitebox_setup::probe_x86_whitebox_setup_guarded;
pub use whitebox_setup::{
    QemuWhiteboxSetupError, QemuWhiteboxSetupValidation, validate_aarch64_whitebox_setup,
    validate_x86_whitebox_hmp_mtree,
};

/// Stable QEMU chardev identifier for output-only guest console capture.
pub const QEMU_CONSOLE_CHARDEV_ID: &str = "crucible-console";
/// Stable run-directory Unix socket carrying output-only guest console bytes.
pub const QEMU_CONSOLE_SOCKET_FILE_NAME: &str = "crucible-console.sock";
/// Run-directory file containing the RR control-boundary trace when enabled.
pub const QEMU_RR_CONTROL_BOUNDARY_TRACE_FILE_NAME: &str = "crucible-rr-control-boundary.trace";
pub(crate) const QEMU_RR_CONTROL_BOUNDARY_TRACE_SELECTION: &str =
    "enable=crucible_sim_rr_control_boundary";
pub(crate) const QEMU_RR_CONTROL_DELIVERY_TRACE_SELECTION: &str =
    "enable=crucible_sim_rr_control_delivery";
const CONTROL_CALLBACK_WITNESS_ENV: &str = "CRUCIBLE_CONTROL_CALLBACK_WITNESS";
pub(crate) const QEMU_IDLE_PREFIX_TRACE_SELECTION: &str = "enable=crucible_sim_idle_*";
pub(crate) const MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_LINES: usize = 65_536;
/// Fixed child-relative file used by the runtime-determinism diagnostic trace.
pub const QEMU_RUNTIME_DETERMINISM_TRACE_FILE_NAME: &str = "crucible-runtime-determinism.trace";
pub(crate) const QEMU_RUNTIME_DETERMINISM_TRACE_SELECTION: &str =
    "enable=crucible_sim_determinism_*";
// Keep the diagnostic trace sparse enough that the bounded retained tail
// includes the QMP exchange after a 60-second command timeout.
pub(crate) const QEMU_RUNTIME_LIVENESS_TRACE_SELECTION: &str = "enable=*qmp*";
pub(crate) const MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const MAXIMUM_RUNTIME_DETERMINISM_TRACE_LINES: usize = 131_072;
pub(crate) const MAXIMUM_STREAMED_RUNTIME_DETERMINISM_TRACE_BYTES: u64 = 256 * 1024 * 1024;
/// Stable QEMU chardev identifier for fork-time debug guest activation.
pub const QEMU_DEBUG_GUEST_ACTIVATION_CHARDEV_ID: &str = "crucible-debug-activation";
/// Stable run-directory socket used to inject the fork-time activation token.
pub const QEMU_DEBUG_GUEST_ACTIVATION_SOCKET_FILE_NAME: &str = "crucible-debug-activation.sock";
/// Stable virtio-serial controller identifier for debugger-only guest channels.
pub const QEMU_DEBUG_GUEST_VIRTIO_SERIAL_ID: &str = "crucible-debug-serial";
/// Stable guest-visible virtio-port name for the dormant debugger bootstrap.
pub const QEMU_DEBUG_GUEST_ACTIVATION_PORT_NAME: &str = "org.aos.crucible.debug";

/// Guest architecture selected by a deterministic QEMU launch profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LivePluginGuestArchitecture {
    /// Boots the x86_64 PC machine contract.
    #[default]
    X86_64,
    /// Boots the aarch64 `virt` machine contract.
    Aarch64,
}

const DEFAULT_CPU_MODEL: &str = "qemu64,-rdrand,-rdseed";
const DEFAULT_MACHINE_TYPE: &str = "pc-q35-9.2";
const DEFAULT_MEMORY_MIB: u32 = 512;
const DEFAULT_ACCEL: &str = "sim,thread=single";
const SIM_OFF_ACCEL: &str = "tcg,thread=single";
/// Guest RAM divided by this is a production live node's TCG code buffer.
///
/// QEMU before 5.2 sized the system-mode code buffer at a quarter of guest
/// RAM; current QEMU defaults to 1 GiB whatever the guest size, and a forked
/// child may dirty every page of it. The buffer size is performance-only
/// under icount: a full buffer flushes translations, which are retranslated
/// on demand, while retirement accounting and event delivery stay keyed to
/// guest instruction counts, so no guest-visible event moves.
pub const CODE_BUFFER_GUEST_RAM_DIVISOR: u32 = 4;
const DEFAULT_RTC_EPOCH_UTC: &str = "2026-01-01T00:00:00";
const DEFAULT_KERNEL_CMDLINE: &str = "console=ttyS0 reboot=k panic=1 quiet";
const DEFAULT_SCENARIO_SEED: u64 = 0x0010_c001;
const DEFAULT_RUN_SEED: u64 = 0x0010_c001;
const DEFAULT_RR_SWITCH_QUANTUM: u64 = 4096;
const WHITEBOX_SETUP_X86_PORT_UNCLAIMED_V1: &str = "x86-port-00e7-unclaimed-v1";
const WHITEBOX_SETUP_AARCH64_HINT_INERT_V1: &str = "aarch64-hint-4c-inert-v1";
const FAULT_TARGET_NODE_DOMAIN: &[u8] = b"crucible.qemu.fault-target-node.v1\0";

/// Derives the process-bound fault target identity from a canonical node name.
#[must_use]
pub fn qemu_fault_target_hash(node_name: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FAULT_TARGET_NODE_DOMAIN);
    hasher.update(node_name.as_bytes());
    *hasher.finalize().as_bytes()
}

const FIXED_PLUGIN_SIM_FD: i32 = 3;
const FIXED_PLUGIN_SHMEM_FD: i32 = 4;
const FIXED_PLUGIN_WAKE_FD: i32 = 5;
/// Fixed child descriptor number for the host/plugin control socket.
pub const QEMU_PLUGIN_CONTROL_FD: i32 = FIXED_PLUGIN_SIM_FD;
/// Fixed child descriptor number for the inherited shared-memory region.
pub const QEMU_PLUGIN_SHMEM_FD: i32 = FIXED_PLUGIN_SHMEM_FD;
/// Fixed child descriptor number for the inherited wake event descriptor.
pub const QEMU_PLUGIN_WAKE_FD: i32 = FIXED_PLUGIN_WAKE_FD;
/// Default per-run copy-on-write overlay file consumed by QEMU launch commands.
pub const DEFAULT_ROOT_OVERLAY_FILE_NAME: &str = "crucible-root-overlay.qcow2";
/// Default per-run qcow2 container for exact VMState snapshots.
pub const DEFAULT_VMSTATE_FILE_NAME: &str = "crucible-vmstate.qcow2";
/// Node name of the parentless qcow2 VMState container in every launch.
///
/// Hot-fork child-private file plans select the container's writable leaf by
/// this name, so it is part of the QEMU-facing launch contract.
pub const DEFAULT_VMSTATE_NODE_NAME: &str = "vmstate";
const VMSTATE_DRIVE_ID: &str = DEFAULT_VMSTATE_NODE_NAME;
/// Stable QEMU block-backend identifier for the writable root overlay.
pub const ROOT_DRIVE_ID: &str = "crucible-root0";
/// Stable graph node name of the writable root overlay at launch.
///
/// The retained block seal authenticates this current leaf before replacing it
/// with a fresh overlay. A generated node name would leave no stable root for
/// the source to identify at the exact stopped boundary.
pub const ROOT_OVERLAY_NODE_NAME: &str = "crucible-root-overlay";
const ROOT_DEVICE_ID: &str = "crucible-root-device0";
const ICOUNT_SHIFT: u8 = 0;
const MAX_RR_SWITCH_QUANTUM: u64 = i32::MAX as u64;

#[cfg(test)]
mod code_buffer_tests {
    use super::*;

    #[test]
    fn guest_derived_code_buffer_is_recorded_in_argv_and_validates() {
        let profile = DeterministicLaunchProfile::conservative_default()
            .unwrap_or_else(|error| panic!("default profile should build: {error}"));
        let kernel = QemuLaunchArtifact::new(
            ContentHash::from_canonical_material("kernel", "/nix/store/aaaa-kernel/bzImage"),
            "/nix/store/aaaa-kernel/bzImage",
        );
        let root_image = QemuLaunchArtifact::new(
            ContentHash::from_canonical_material("root-image", "/nix/store/bbbb-root/root.qcow2"),
            "/nix/store/bbbb-root/root.qcow2",
        );
        let vm = QemuVmLaunchConfig::new("node-a", kernel, root_image);
        let plugin =
            QemuLaunchPluginConfig::new("/nix/store/cccc-plugin/libcrucible_qemu_plugin.so", 0)
                .with_fault_target_node("node-a");
        let build = |derived: bool| {
            let builder = QemuLaunchCommandBuilder::new_for_live_gate(
                profile.clone(),
                vm.clone(),
                "/nix/store/dddd-qemu/bin/qemu-system-x86_64",
                plugin.clone(),
                LivePluginGuestArchitecture::X86_64,
            );
            let builder = if derived {
                builder.with_guest_derived_code_buffer()
            } else {
                builder
            };
            builder
                .build()
                .unwrap_or_else(|error| panic!("launch command should build: {error}"))
        };

        let canonical = build(false);
        let derived = build(true);

        assert!(
            canonical
                .args()
                .windows(2)
                .any(|window| window == ["-accel", "sim,thread=single"])
        );

        let accelerator = "sim,thread=single,tb-size=128";
        assert!(
            derived
                .args()
                .windows(2)
                .any(|window| window == ["-accel", accelerator])
        );
        assert!(
            derived
                .command_line_hash_material()
                .lines()
                .any(|line| line.ends_with(&format!("]={accelerator}")))
        );
        let validation = validate_pre_spawn_qemu_launch_args(derived.args())
            .unwrap_or_else(|error| panic!("derived launch args should validate: {error}"));
        assert_eq!(validation.accelerator(), accelerator);
    }
}
