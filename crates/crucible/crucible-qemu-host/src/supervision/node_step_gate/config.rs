//! Builder and accessor methods for [`QemuLiveNodeStepGateConfig`].

use super::*;

impl QemuLiveNodeStepGateConfig {
    /// Compares immutable replay inputs while excluding process-local fields.
    #[must_use]
    pub(crate) fn has_same_replay_profile(&self, other: &Self) -> bool {
        // Exact-checkpoint replay restores the checkpoint's selectable
        // continuation on the exact leg while the thin leg cold-replays from
        // genesis; compare only the immutable declaration and limit basis.
        let same_selectable_basis = match (
            &self.selectable_catalog_plan,
            &other.selectable_catalog_plan,
        ) {
            (None, None) => true,
            (Some(left), Some(right)) => {
                left.limits() == right.limits() && left.declarations() == right.declarations()
            }
            (None, Some(_)) | (Some(_), None) => false,
        };
        if !same_selectable_basis {
            return false;
        }

        let mut left = self.clone();
        left.run_directory = PathBuf::new();
        left.process_generation = 0;
        left.gdbstub = None;
        left.selectable_catalog_plan = None;
        left.qmp_config = None;
        left.max_console_observation_bytes = crate::DEFAULT_MAX_CONSOLE_OBSERVATION_BYTES;

        let mut right = other.clone();
        right.run_directory = PathBuf::new();
        right.process_generation = 0;
        right.gdbstub = None;
        right.selectable_catalog_plan = None;
        right.qmp_config = None;
        right.max_console_observation_bytes = crate::DEFAULT_MAX_CONSOLE_OBSERVATION_BYTES;

        left == right
    }

    /// Returns this launch configuration rooted in a fresh run directory.
    ///
    /// Intended crash/restart relaunches use a new directory so stale QMP
    /// sockets, shared-memory files, and writable overlays from the stopped
    /// process cannot leak into the restarted runtime.
    #[must_use]
    pub fn with_run_directory(mut self, run_directory: impl Into<PathBuf>) -> Self {
        self.run_directory = run_directory.into();
        self
    }

    /// Returns this launch profile without an operator debugger endpoint.
    ///
    /// Background bake and replay-oracle generations must not reuse a live
    /// attempt's private gdbstub socket path or operator listener. Removing the
    /// endpoint does not change modeled guest execution.
    #[must_use]
    pub fn without_gdbstub(mut self) -> Self {
        self.gdbstub = None;
        self
    }

    /// Returns the fixed host-resource baseline for this launch profile.
    ///
    /// The value is independent of the generation run-directory namespace and
    /// can therefore be admitted before that directory exists. The concrete
    /// launch command must reproduce this exact profile before guarded spawn.
    #[must_use]
    pub const fn resource_requirements(&self) -> crate::QemuLaunchResourceRequirements {
        let mut requirements = crate::QemuLaunchResourceRequirements::from_vm_shape(
            self.memory_mib,
            self.smp_vcpus,
            self.root_image.is_some(),
        );
        if self.rr_control_boundary_trace {
            requirements = requirements.with_diagnostic_trace_bytes(
                crate::launch::MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_BYTES,
            );
        } else if self.runtime_determinism_trace {
            requirements = requirements
                .with_diagnostic_trace_bytes(self.runtime_determinism_trace_budget_bytes);
        } else if self.runtime_liveness_trace {
            requirements = requirements.with_diagnostic_trace_bytes(
                crate::launch::MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES,
            );
        }
        requirements
    }

    /// Returns the exact QEMU executable selected by this launch profile.
    #[must_use]
    pub fn qemu_executable(&self) -> &Path {
        &self.qemu_executable
    }

    /// Returns the immutable root-image path selected by this launch profile.
    #[must_use]
    pub fn root_image(&self) -> Option<&Path> {
        self.root_image.as_deref()
    }

    /// Returns the generation run directory sealed into this launch profile.
    #[must_use]
    pub fn run_directory(&self) -> &Path {
        &self.run_directory
    }

    /// Builds a node-step configuration with bounded defaults.
    ///
    /// The gate always launches the diskless-firmware guest profile, so a pinned
    /// firmware image is required rather than a root disk.
    #[must_use]
    pub fn new(
        qemu_executable: impl Into<PathBuf>,
        plugin: impl Into<PathBuf>,
        kernel: impl Into<PathBuf>,
        firmware: impl Into<PathBuf>,
        run_directory: impl Into<PathBuf>,
    ) -> Self {
        Self {
            architecture: LivePluginGuestArchitecture::X86_64,
            doorbell_instruction_abi_version:
                crucible_qemu_protocol::WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION,
            qemu_executable: qemu_executable.into(),
            plugin: plugin.into(),
            kernel: kernel.into(),
            firmware: firmware.into(),
            firmware_boot: false,
            root_image: None,
            root_image_format: QemuRootImageFormat::Qcow2,
            run_directory: run_directory.into(),
            initrd: None,
            kernel_cmdline: None,
            gdbstub: None,
            memory_mib: GATE_MEMORY_MIB,
            smp_vcpus: 1,
            rr_switch_quantum: GATE_RR_SWITCH_QUANTUM,
            scenario_seed: 0,
            process_generation: 1,
            network_tx_next_sequence: 0,
            ninep_next_request_id: 0,
            storage_completed_history_epochs: FaultResourceLimits::compiled_maximum()
                .storage_completed_history_epochs,
            storage_completed_history_gaps: FaultResourceLimits::compiled_maximum()
                .storage_completed_history_gaps,
            whitebox: QemuLaunchPluginSwitch::Off,
            campaign_marker_parking: false,
            app_random: None,
            selectable_catalog_plan: None,
            coverage: QemuLaunchPluginSwitch::Off,
            fingerprint: QemuLaunchPluginSwitch::Off,
            shmem_network_mac: None,
            boot_network_backpressure_capture: None,
            shmem_block: None,
            shmem_ninep: None,
            accelerator: false,
            queue_capacity: GATE_QUEUE_CAPACITY,
            completion_timeout: Duration::from_secs(240),
            qmp_config: None,
            unbounded_advance_completion: false,
            console_capture: false,
            max_console_observation_bytes: crate::DEFAULT_MAX_CONSOLE_OBSERVATION_BYTES,
            guest_derived_code_buffer: false,
            rr_control_boundary_trace: false,
            runtime_determinism_trace: false,
            runtime_determinism_trace_budget_bytes:
                crate::launch::MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES,
            runtime_liveness_trace: false,
            fault_capabilities: None,
            exact_gate_fault_manifests: None,
        }
    }

    /// Builds a node-step configuration backed by an immutable root image.
    ///
    /// QEMU writes into the deterministic overlay file in each run directory;
    /// the supplied root image remains read-only launch material.
    #[must_use]
    pub fn new_with_root_image(
        qemu_executable: impl Into<PathBuf>,
        plugin: impl Into<PathBuf>,
        kernel: impl Into<PathBuf>,
        root_image: impl Into<PathBuf>,
        run_directory: impl Into<PathBuf>,
    ) -> Self {
        Self {
            architecture: LivePluginGuestArchitecture::X86_64,
            doorbell_instruction_abi_version:
                crucible_qemu_protocol::WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION,
            qemu_executable: qemu_executable.into(),
            plugin: plugin.into(),
            kernel: kernel.into(),
            firmware: PathBuf::new(),
            firmware_boot: false,
            root_image: Some(root_image.into()),
            root_image_format: QemuRootImageFormat::Qcow2,
            run_directory: run_directory.into(),
            initrd: None,
            kernel_cmdline: None,
            gdbstub: None,
            memory_mib: GATE_MEMORY_MIB,
            smp_vcpus: 1,
            rr_switch_quantum: GATE_RR_SWITCH_QUANTUM,
            scenario_seed: 0,
            process_generation: 1,
            network_tx_next_sequence: 0,
            ninep_next_request_id: 0,
            storage_completed_history_epochs: FaultResourceLimits::compiled_maximum()
                .storage_completed_history_epochs,
            storage_completed_history_gaps: FaultResourceLimits::compiled_maximum()
                .storage_completed_history_gaps,
            whitebox: QemuLaunchPluginSwitch::Off,
            campaign_marker_parking: false,
            app_random: None,
            selectable_catalog_plan: None,
            coverage: QemuLaunchPluginSwitch::Off,
            fingerprint: QemuLaunchPluginSwitch::Off,
            shmem_network_mac: None,
            boot_network_backpressure_capture: None,
            shmem_block: None,
            shmem_ninep: None,
            accelerator: false,
            queue_capacity: GATE_QUEUE_CAPACITY,
            completion_timeout: Duration::from_secs(240),
            qmp_config: None,
            unbounded_advance_completion: false,
            console_capture: false,
            max_console_observation_bytes: crate::DEFAULT_MAX_CONSOLE_OBSERVATION_BYTES,
            guest_derived_code_buffer: false,
            rr_control_boundary_trace: false,
            runtime_determinism_trace: false,
            runtime_determinism_trace_budget_bytes:
                crate::launch::MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES,
            runtime_liveness_trace: false,
            fault_capabilities: None,
            exact_gate_fault_manifests: None,
        }
    }

    /// Returns this configuration with the selected guest architecture.
    #[must_use]
    pub const fn with_guest_architecture(
        mut self,
        architecture: LivePluginGuestArchitecture,
    ) -> Self {
        self.architecture = architecture;
        self
    }

    /// Returns this configuration with the immutable root image's format.
    #[must_use]
    pub const fn with_root_image_format(mut self, format: QemuRootImageFormat) -> Self {
        self.root_image_format = format;
        self
    }

    /// Returns this configuration with a content-addressed initrd.
    #[must_use]
    pub fn with_initrd(mut self, initrd: impl Into<PathBuf>) -> Self {
        self.initrd = Some(initrd.into());
        self
    }

    /// Returns this configuration with firmware-managed boot device discovery.
    ///
    /// The launch omits QEMU's direct `-kernel` and `-initrd` payloads. Attached
    /// block devices are therefore reached through the firmware's normal boot
    /// path.
    #[must_use]
    pub const fn with_firmware_boot(mut self) -> Self {
        self.firmware_boot = true;
        self
    }

    /// Returns this configuration with an explicit guest kernel command line.
    #[must_use]
    pub fn with_kernel_cmdline(mut self, kernel_cmdline: impl Into<String>) -> Self {
        self.kernel_cmdline = Some(kernel_cmdline.into());
        self
    }

    /// Returns this configuration with a mediated debugger gdbstub channel.
    #[must_use]
    pub fn with_gdbstub(mut self, gdbstub: QemuGdbstubChannelConfig) -> Self {
        self.gdbstub = Some(gdbstub);
        self
    }

    /// Returns the guest RAM size in MiB this configuration launches with.
    #[must_use]
    pub const fn memory_mib(&self) -> u32 {
        self.memory_mib
    }

    /// Returns this configuration with the World-declared VM shape.
    #[must_use]
    pub const fn with_vm_shape(mut self, memory_mib: u32, smp_vcpus: u16) -> Self {
        self.memory_mib = memory_mib;
        self.smp_vcpus = smp_vcpus;
        self
    }

    /// Returns this configuration with the deterministic scenario seed.
    #[must_use]
    pub const fn with_scenario_seed(mut self, scenario_seed: u64) -> Self {
        self.scenario_seed = scenario_seed;
        self
    }

    /// Returns this configuration with the production white-box channel set.
    #[must_use]
    pub const fn with_whitebox(mut self, whitebox: QemuLaunchPluginSwitch) -> Self {
        self.whitebox = whitebox;
        self
    }

    /// Enables exact parking at the declared network-campaign guest markers.
    #[must_use]
    pub const fn with_campaign_marker_parking(mut self) -> Self {
        self.campaign_marker_parking = true;
        self
    }

    /// Returns this configuration with the seeded app-random source set.
    #[must_use]
    pub fn with_app_random(mut self, app_random: QemuLaunchAppRandomConfig) -> Self {
        self.app_random = Some(app_random);
        self
    }

    /// Returns this configuration with a node-local guest-selectable catalog plan.
    #[must_use]
    pub fn with_selectable_catalog_plan(
        mut self,
        plan: crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan,
    ) -> Self {
        self.selectable_catalog_plan = Some(plan);
        self
    }

    /// Returns the configured guest-selectable catalog plan, if present.
    #[must_use]
    pub const fn selectable_catalog_plan(
        &self,
    ) -> Option<&crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan> {
        self.selectable_catalog_plan.as_ref()
    }

    /// Returns whether this launch enables the app-random white-box source.
    #[must_use]
    pub const fn app_random_configured(&self) -> bool {
        self.app_random.is_some()
    }

    /// Returns the configured app-random continuation, if enabled.
    #[must_use]
    pub const fn app_random_configuration(&self) -> Option<&QemuLaunchAppRandomConfig> {
        self.app_random.as_ref()
    }

    /// Returns this configuration with observation-only basic-block coverage.
    #[must_use]
    pub const fn with_coverage(mut self, coverage: QemuLaunchPluginSwitch) -> Self {
        self.coverage = coverage;
        self
    }

    /// Returns this configuration with black-box execution fingerprinting set.
    #[must_use]
    pub const fn with_fingerprint(mut self, fingerprint: QemuLaunchPluginSwitch) -> Self {
        self.fingerprint = fingerprint;
        self
    }

    /// Returns this configuration with a hostless shared-memory NIC.
    #[must_use]
    pub fn with_shmem_network_mac(mut self, mac: impl Into<String>) -> Self {
        self.shmem_network_mac = Some(mac.into());
        self
    }

    /// Returns this configuration with one World-backed shared-memory block device.
    ///
    /// The immutable base image and durability contract are retained together so
    /// launch, servicing, checkpoint, and restart cannot accidentally select
    /// different storage identities.
    #[must_use]
    pub fn with_shmem_block(mut self, base: BaseImage, durability: BlockDurabilityConfig) -> Self {
        self.shmem_block = Some(QemuLiveNodeStepBlockConfig {
            world_binding: None,
            base,
            durability,
            latency: BlockLatency::default(),
            require_fault_directives: true,
        });
        self
    }

    /// Returns this configuration with an explicitly fault-free block device.
    ///
    /// Setup-time and live servicing both use the authored fault-free path, so
    /// no request can outrun a later coordinator installation.
    #[must_use]
    pub fn with_fault_free_shmem_block(
        mut self,
        base: BaseImage,
        durability: BlockDurabilityConfig,
    ) -> Self {
        self.shmem_block = Some(QemuLiveNodeStepBlockConfig {
            world_binding: None,
            base,
            durability,
            latency: BlockLatency::default(),
            require_fault_directives: false,
        });
        self
    }

    /// Returns this configuration with one World-backed shared-memory 9p device.
    #[must_use]
    pub fn with_shmem_ninep(mut self, tree: FsTree, latency: NinepLatency) -> Self {
        self.shmem_ninep = Some(QemuLiveNodeStepNinepConfig {
            world_binding: None,
            tree,
            latency,
        });
        self
    }

    /// Retains the actual World binding for the configured block queue.
    #[must_use]
    pub fn with_world_shmem_block(
        mut self,
        binding: crate::QemuWorldIoBinding,
        base: BaseImage,
        durability: BlockDurabilityConfig,
    ) -> Self {
        self = self.with_shmem_block(base, durability);
        if let Some(block) = &mut self.shmem_block {
            block.world_binding = Some(binding);
        }
        self
    }

    /// Marks any configured shared-memory block device fault-free for standalone
    /// single-node replay validation without a live signal-fault coordinator.
    #[must_use]
    pub fn with_fault_free_shmem_block_for_replay(mut self) -> Self {
        if let Some(block) = &mut self.shmem_block {
            block.require_fault_directives = false;
        }
        self
    }

    /// Retains the actual World binding for the configured 9p queue.
    #[must_use]
    pub fn with_world_shmem_ninep(
        mut self,
        binding: crate::QemuWorldIoBinding,
        tree: FsTree,
        latency: NinepLatency,
    ) -> Self {
        self = self.with_shmem_ninep(tree, latency);
        if let Some(ninep) = &mut self.shmem_ninep {
            ninep.world_binding = Some(binding);
        }
        self
    }

    /// Returns this configuration with the production accelerator device and host adapter.
    #[must_use]
    pub const fn with_accelerator(mut self) -> Self {
        self.accelerator = true;
        self
    }

    /// Returns this configuration with a per-direction shared-memory queue capacity.
    ///
    /// `capacity` must be a nonzero power of two; region construction validates
    /// the bound before QEMU is launched.
    #[must_use]
    pub const fn with_queue_capacity(mut self, capacity: u32) -> Self {
        self.queue_capacity = capacity;
        self
    }

    /// Returns this configuration with a QEMU round-robin subdivision size.
    ///
    /// The value is expressed in node icount units and becomes part of the
    /// validated deterministic launch profile used by capture and restore.
    #[must_use]
    pub const fn with_rr_switch_quantum(mut self, quantum: u64) -> Self {
        self.rr_switch_quantum = quantum;
        self
    }

    /// Returns this configuration with a different per-step completion bound.
    #[must_use]
    pub const fn with_completion_timeout(mut self, completion_timeout: Duration) -> Self {
        self.completion_timeout = completion_timeout;
        self
    }

    /// Returns this configuration with an explicit QMP client configuration.
    ///
    /// When omitted, QMP greeting and command timeouts inherit
    /// `completion_timeout` while framing and job-polling bounds use
    /// [`crate::QmpClientConfig::default`].
    #[must_use]
    pub const fn with_qmp_config(mut self, qmp_config: crate::QmpClientConfig) -> Self {
        self.qmp_config = Some(qmp_config);
        self
    }

    /// Returns the effective QMP client configuration for this launch.
    #[must_use]
    pub const fn qmp_config(&self) -> crate::QmpClientConfig {
        match self.qmp_config {
            Some(config) => config,
            None => crate::QmpClientConfig::from_timeout(self.completion_timeout),
        }
    }

    /// Selects renewable advance polling while keeping lifecycle waits bounded.
    #[must_use]
    pub const fn with_unbounded_advance_completion(mut self, enabled: bool) -> Self {
        self.unbounded_advance_completion = enabled;
        self
    }

    /// Returns this configuration with output-only serial console capture enabled.
    #[must_use]
    pub const fn with_console_capture(mut self) -> Self {
        self.console_capture = true;
        self
    }

    /// Returns this configuration with a custom per-boundary console retention ceiling.
    #[must_use]
    pub const fn with_max_console_observation_bytes(mut self, max_bytes: usize) -> Self {
        self.max_console_observation_bytes = max_bytes;
        self
    }

    /// Returns the per-boundary console observation retention ceiling in bytes.
    #[must_use]
    pub const fn max_console_observation_bytes(&self) -> usize {
        self.max_console_observation_bytes
    }

    /// Returns this configuration with the native RR control-boundary trace enabled.
    ///
    /// The trace is written to the fixed
    /// [`crate::QEMU_RR_CONTROL_BOUNDARY_TRACE_FILE_NAME`] beneath the pinned
    /// generation directory and is included in the authenticated command line.
    #[must_use]
    pub const fn with_rr_control_boundary_trace(mut self) -> Self {
        self.rr_control_boundary_trace = true;
        self.runtime_determinism_trace = false;
        self.runtime_liveness_trace = false;
        self
    }

    /// Returns this configuration with runtime-determinism diagnostics enabled.
    ///
    /// The fixed trace records native idle-advance and virtual-timer ordering in
    /// the pinned generation directory. It is mutually exclusive with the RR
    /// control-boundary trace and remains part of authenticated launch identity.
    #[must_use]
    pub const fn with_runtime_determinism_trace(mut self) -> Self {
        self.rr_control_boundary_trace = false;
        self.runtime_determinism_trace = true;
        self.runtime_liveness_trace = false;
        self
    }

    /// Returns this trace configuration with a pre-admitted byte ceiling.
    ///
    /// The caller must use the same ceiling when inspecting the complete
    /// pinned trace after clean QEMU reap. The global maximum is 256 MiB.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveNodeStepGateError`] if `bytes` is zero or exceeds
    /// the finite maximum.
    pub fn with_runtime_determinism_trace_budget(
        mut self,
        bytes: u64,
    ) -> Result<Self, QemuLiveNodeStepGateError> {
        if bytes == 0 || bytes > crate::launch::MAXIMUM_STREAMED_RUNTIME_DETERMINISM_TRACE_BYTES {
            return Err(QemuLiveNodeStepGateError::InvalidRuntimeTraceBudget {
                requested: bytes,
                maximum: crate::launch::MAXIMUM_STREAMED_RUNTIME_DETERMINISM_TRACE_BYTES,
            });
        }
        self.runtime_determinism_trace_budget_bytes = bytes;
        Ok(self)
    }

    /// Returns this configuration with a TCG code buffer sized from guest RAM.
    ///
    /// Production live nodes opt in so a forked child's code-buffer dirty
    /// bound scales with its guest instead of QEMU's fixed 1 GiB default.
    #[must_use]
    pub const fn with_guest_derived_code_buffer(mut self) -> Self {
        self.guest_derived_code_buffer = true;
        self
    }

    /// Returns this configuration with fixed QMP monitor diagnostics.
    ///
    /// The trace shows monitor command receipt, queueing, dispatch, and reply
    /// needed to localize a bounded QMP timeout.
    #[must_use]
    pub const fn with_runtime_liveness_trace(mut self) -> Self {
        self.rr_control_boundary_trace = false;
        self.runtime_determinism_trace = false;
        self.runtime_liveness_trace = true;
        self
    }

    pub(super) fn apply_diagnostic_trace(
        &self,
        command: QemuLaunchCommandBuilder,
    ) -> QemuLaunchCommandBuilder {
        if self.rr_control_boundary_trace {
            command.with_rr_control_boundary_trace()
        } else if self.runtime_determinism_trace {
            command
                .with_runtime_determinism_trace()
                .with_runtime_determinism_trace_budget(self.runtime_determinism_trace_budget_bytes)
        } else if self.runtime_liveness_trace {
            command.with_runtime_liveness_trace()
        } else {
            command
        }
    }

    /// Returns this configuration bound to one exact World fault manifest.
    #[must_use]
    pub fn with_fault_capabilities(
        mut self,
        capabilities: crucible_engine::model::WorldNodeFaultCapabilities,
    ) -> Self {
        self.fault_capabilities = Some(capabilities);
        self
    }
}
