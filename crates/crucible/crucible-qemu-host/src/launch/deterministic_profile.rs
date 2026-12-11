//! Validated deterministic QEMU launch profile and canonical scenario hash material.

use crucible_engine::{SIM_TICKS_PER_INSTRUCTION, SIM_TICKS_PER_NS};

use super::canonical::canonical_node_tick_scale_lines;
use super::device_topology::{QEMU_PCI_BUS, QEMU_RNG_PCI_ADDRESS};
use super::entropy::{
    GUEST_ENTROPY_FW_CFG_NAME, GUEST_ENTROPY_RNG_ID, GUEST_ENTROPY_SEED_FILE_NAME,
};
use super::helpers::validate_node_ids;
use super::*;

/// A validated QEMU launch profile for Contract-A hermeticity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeterministicLaunchProfile {
    pub(super) cpu_model: String,
    pub(super) machine_type: String,
    pub(super) memory_mib: u32,
    pub(super) smp_vcpus: u16,
    pub(super) rr_switch_quantum: u64,
    pub(super) kernel_cmdline: String,
    pub(super) scenario_seed: u64,
    pub(super) run_seed: u64,
    pub(super) disk_image_mode: DiskImageMode,
    pub(super) guest_backing_state: GuestBackingStateMode,
    pub(super) guest_core_content: GuestCoreContentMode,
    pub(super) guest_entropy_seed: GuestEntropySeed,
}

impl DeterministicLaunchProfile {
    /// Builds the conservative deterministic launch profile.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchProfileError`] if the checked-in default profile drifts
    /// away from the deterministic Contract-A requirements.
    pub fn conservative_default() -> Result<Self, LaunchProfileError> {
        LaunchProfileCandidate::default().try_into_deterministic()
    }

    /// Returns the canonical CPU-model identity pinned by this profile.
    #[must_use]
    pub(crate) fn cpu_model(&self) -> &str {
        &self.cpu_model
    }

    /// Returns the QEMU arguments that pin the deterministic launch surface.
    #[must_use]
    pub fn canonical_qemu_args(&self) -> Vec<String> {
        self.canonical_qemu_args_with_accelerator(DEFAULT_ACCEL)
    }

    /// Returns stock-TCG arguments for sim-off inertness comparisons.
    ///
    /// This argument vector is not a valid Crucible runtime launch. It exists
    /// only to prove that the patched QEMU binary retains ordinary QEMU
    /// behavior when the TCG-derived `sim` accelerator is not selected.
    #[must_use]
    pub(crate) fn canonical_sim_off_qemu_args(&self) -> Vec<String> {
        self.canonical_qemu_args_with_accelerator(SIM_OFF_ACCEL)
    }

    fn canonical_qemu_args_with_accelerator(&self, accelerator: &str) -> Vec<String> {
        let seed_file = self.guest_entropy_seed_file();

        vec![
            "-nodefaults".to_owned(),
            "-no-user-config".to_owned(),
            "-display".to_owned(),
            "none".to_owned(),
            "-monitor".to_owned(),
            "none".to_owned(),
            "-serial".to_owned(),
            "none".to_owned(),
            "-parallel".to_owned(),
            "none".to_owned(),
            "-machine".to_owned(),
            self.machine_type.clone(),
            "-m".to_owned(),
            format!("{}M", self.memory_mib),
            "-accel".to_owned(),
            accelerator.to_owned(),
            "-cpu".to_owned(),
            self.cpu_model.clone(),
            "-smp".to_owned(),
            self.smp_vcpus.to_string(),
            "-icount".to_owned(),
            format!(
                "shift={ICOUNT_SHIFT},sleep=off,align=off,rr_switch_quantum={}",
                self.rr_switch_quantum
            ),
            "-rtc".to_owned(),
            format!("base={DEFAULT_RTC_EPOCH_UTC},clock=vm"),
            "-seed".to_owned(),
            self.run_seed.to_string(),
            "-fw_cfg".to_owned(),
            format!(
                "name={GUEST_ENTROPY_FW_CFG_NAME},file={}",
                seed_file.file_name()
            ),
            "-object".to_owned(),
            format!("rng-builtin,id={GUEST_ENTROPY_RNG_ID}"),
            "-device".to_owned(),
            format!(
                "virtio-rng-pci,rng={GUEST_ENTROPY_RNG_ID},bus={QEMU_PCI_BUS},addr={QEMU_RNG_PCI_ADDRESS}"
            ),
            "-append".to_owned(),
            self.kernel_cmdline.clone(),
        ]
    }

    /// Builds a concrete QEMU launch command with the supplied plugin config.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLaunchCommandError`] when the World manifest is invalid,
    /// any node, architecture, or CPU identity differs, command construction
    /// fails, or final pre-spawn validation rejects the command.
    pub fn qemu_launch_command(
        &self,
        vm: QemuVmLaunchConfig,
        executable: impl Into<String>,
        plugin: QemuLaunchPluginConfig,
        node: &crucible_engine::model::WorldNodeFaultCapabilities,
    ) -> Result<QemuLaunchCommand, QemuLaunchCommandError> {
        let requirement = crate::QemuFaultCapabilityRequirement::current_v1_for_node(node)
            .map_err(|_source| QemuLaunchCommandError::InvalidFaultCapabilityRequirement)?;
        QemuLaunchCommandBuilder::new(self.clone(), vm, executable, plugin, requirement).build()
    }

    /// Builds a loaded-backend gate command with live manifest discovery.
    ///
    /// This crate-private path exists only for gates whose purpose is to query
    /// the real QEMU backend. Production launches use [`Self::qemu_launch_command`].
    pub(crate) fn qemu_launch_command_for_live_gate(
        &self,
        vm: QemuVmLaunchConfig,
        executable: impl Into<String>,
        plugin: QemuLaunchPluginConfig,
        architecture: LivePluginGuestArchitecture,
    ) -> Result<QemuLaunchCommand, QemuLaunchCommandError> {
        QemuLaunchCommandBuilder::new_for_live_gate(
            self.clone(),
            vm,
            executable,
            plugin,
            architecture,
        )
        .build()
    }

    /// Returns canonical material that must be included in the scenario hash.
    #[must_use]
    pub fn scenario_hash_material(&self) -> String {
        [
            "crucible.launch.v3".to_owned(),
            format!("cpu_model={}", self.cpu_model),
            format!("machine_type={}", self.machine_type),
            format!("memory_mib={}", self.memory_mib),
            format!("smp_vcpus={}", self.smp_vcpus),
            "vcpu_topology=fixed-at-genesis".to_owned(),
            "runtime_cpu_hotplug=forbidden".to_owned(),
            format!("accelerator={DEFAULT_ACCEL}"),
            "accelerator_family=tcg-derived-sim".to_owned(),
            "simulation_mode=on".to_owned(),
            "stock_tcg_crucible_runtime=forbidden".to_owned(),
            format!("qemu_icount_shift={ICOUNT_SHIFT}"),
            "sim_tick=picosecond".to_owned(),
            format!("sim_ticks_per_ns={SIM_TICKS_PER_NS}"),
            format!("sim_ticks_per_instruction={SIM_TICKS_PER_INSTRUCTION}"),
            format!("rr_switch_quantum={}", self.rr_switch_quantum),
            "rr_switch_quantum_units=retired-instructions".to_owned(),
            "rr_vcpu_rotation=ascending-vcpu-id".to_owned(),
            format!("virtual_time_ns=floor(sim_tick/{SIM_TICKS_PER_NS})"),
            "per_vcpu_cpu_model=uniform".to_owned(),
            "per_vcpu_tsc_source=logical-picoseconds-div-250".to_owned(),
            format!("rtc_epoch_utc={DEFAULT_RTC_EPOCH_UTC}"),
            "rtc_clock=vm".to_owned(),
            "guest_time_sources=rtc,tsc,timer-devices:logical-picosecond-virtual-time-with-ns-projections".to_owned(),
            "guest_time_epoch=fixed-rtc-epoch".to_owned(),
            "time_control_owner=crucible-qemu-plugin".to_owned(),
            "time_control_acquire=registration-before-first-visible-instruction".to_owned(),
            "idle_warp_under_time_control=suppressed".to_owned(),
            "icount_budget_deadline_source=QEMU_CLOCK_VIRTUAL".to_owned(),
            "realtime_deadline_in_precise_budget=false".to_owned(),
            "device_completion_delivery=synchronous-at-request-icount".to_owned(),
            "machine_reset=deterministic-zeroed-ram-fixed-devices".to_owned(),
            "ram_reset=zeroed-fresh-anonymous-memory".to_owned(),
            format!("disk_image_mode={}", self.disk_image_mode),
            format!("guest_write_policy={}", self.disk_image_mode),
            format!("guest_backing_state={}", self.guest_backing_state),
            "guest_on_disk_mutation_policy=forbidden-by-launch-profile".to_owned(),
            format!("guest_core_content={}", self.guest_core_content),
            "input_policy=no-interactive-input".to_owned(),
            format!("scenario_seed={}", self.scenario_seed),
            format!("qemu_run_seed={}", self.run_seed),
            "qemu_run_seed_controls=guest-random,glib-global-prng,rng-builtin".to_owned(),
            format!("guest_entropy_fw_cfg_name={GUEST_ENTROPY_FW_CFG_NAME}"),
            format!("guest_entropy_seed_file_name={GUEST_ENTROPY_SEED_FILE_NAME}"),
            "guest_entropy_seed_source=scenario-seed".to_owned(),
            format!(
                "guest_entropy_seed_hex={}",
                self.guest_entropy_seed.to_lower_hex()
            ),
            format!("guest_entropy_rng_object=rng-builtin,id={GUEST_ENTROPY_RNG_ID}"),
            format!(
                "guest_entropy_rng_device=virtio-rng-pci,rng={GUEST_ENTROPY_RNG_ID},bus={QEMU_PCI_BUS},addr={QEMU_RNG_PCI_ADDRESS}"
            ),
            "guest_entropy_host_sources=disabled".to_owned(),
            "per_vcpu_rng_source=scenario-seed-and-run-seed".to_owned(),
            "per_vcpu_rng_timing_axis=raw-retirement-rr-order".to_owned(),
            "secondary_vcpu_bringup=rr-sim-tcg-icount-deterministic".to_owned(),
            format!("kernel_cmdline={}", self.kernel_cmdline),
        ]
        .join("\n")
    }

    /// Returns scenario material that includes the complete QEMU command line.
    #[must_use]
    pub fn scenario_hash_material_for_launch_command(&self, command: &QemuLaunchCommand) -> String {
        let mut material = self.scenario_hash_material();
        material.push('\n');
        material.push_str(command.vm_launch_hash_material());
        material.push('\n');
        material.push_str(&command.command_line_hash_material());
        material
    }

    /// Returns canonical scenario hash material after validating node IDs.
    ///
    /// Fixed node tick scales are sorted by node identifier before they enter
    /// the material so callers do not have to preserve a host-dependent
    /// iteration order.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchProfileError`] when a node identifier is not stable text
    /// or a node is declared more than once.
    pub fn scenario_hash_material_for_nodes(
        &self,
        node_ids: &[crucible_engine::NodeId],
    ) -> Result<String, LaunchProfileError> {
        let node_shift_lines = canonical_node_tick_scale_lines(node_ids)?;
        let mut material = self.scenario_hash_material();
        for line in node_shift_lines {
            material.push('\n');
            material.push_str(&line);
        }
        Ok(material)
    }

    /// Returns the scenario seed used for guest entropy derivation.
    #[must_use]
    pub fn scenario_seed(&self) -> u64 {
        self.scenario_seed
    }

    /// Returns the deterministic firmware seed supplied to guest entropy.
    #[must_use]
    pub fn guest_entropy_seed(&self) -> GuestEntropySeed {
        self.guest_entropy_seed
    }

    /// Returns the seed-file artifact that must be materialized for QEMU.
    #[must_use]
    pub fn guest_entropy_seed_file(&self) -> GuestEntropySeedFile {
        GuestEntropySeedFile {
            file_name: GUEST_ENTROPY_SEED_FILE_NAME,
            bytes: *self.guest_entropy_seed.bytes(),
        }
    }

    /// Returns the exact guest kernel command line emitted through `-append`.
    #[must_use]
    pub fn kernel_cmdline(&self) -> &str {
        &self.kernel_cmdline
    }

    /// Returns the validated guest block-storage policy.
    #[must_use]
    pub const fn disk_image_mode(&self) -> DiskImageMode {
        self.disk_image_mode
    }

    /// Returns the validated guest backing-state policy.
    #[must_use]
    pub const fn guest_backing_state(&self) -> GuestBackingStateMode {
        self.guest_backing_state
    }

    /// Returns the fixed QEMU `-smp` vCPU count.
    #[must_use]
    pub fn smp_vcpus(&self) -> u16 {
        self.smp_vcpus
    }

    /// Returns the fixed single-threaded round-robin switch quantum.
    #[must_use]
    pub fn rr_switch_quantum(&self) -> u64 {
        self.rr_switch_quantum
    }

    /// Validates each node identifier before rendering its fixed tick scale.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchProfileError`] when a node identifier is not stable text
    /// or a node is declared more than once.
    pub fn validate_node_ids(
        &self,
        node_ids: &[crucible_engine::NodeId],
    ) -> Result<(), LaunchProfileError> {
        validate_node_ids(node_ids)
    }

    /// Converts an instruction count to virtual nanoseconds.
    #[must_use]
    pub const fn virtual_ns_from_tick(&self, tick: u64) -> u64 {
        tick / SIM_TICKS_PER_NS
    }
}
