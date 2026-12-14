//! Concrete QEMU launch command, resource baseline, and command builder.

use super::device_topology::{QEMU_DEBUG_SERIAL_PCI_ADDRESS, QEMU_PCI_BUS};
use super::fingerprint_projection::expected_fingerprint_projection_manifest;
use super::helpers::{encode_lowercase_hex, validate_store_path};
use super::*;

/// A validated QEMU launch command prepared for process spawning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuLaunchCommand {
    executable: String,
    pub(super) args: Vec<String>,
    control_callback_witness: bool,
    pub(super) vmstate_size_mib: u64,
    vm_hash_material: String,
    gdbstub: Option<QemuGdbstubChannelConfig>,
    qmp: Option<QemuQmpChannelConfig>,
    plugin_coverage: QemuLaunchPluginSwitch,
    plugin_fault_node_hash: [u8; 32],
    fault_capability_requirement: crate::QemuFaultCapabilityRequirement,
    resource_requirements: QemuLaunchResourceRequirements,
    plugin_setup_plan: crucible_qemu_protocol::plugin_setup_plan::PluginSetupPlan,
    plugin_setup_plan_digest: [u8; 32],
    fingerprint_projection_manifest: crate::qmp::QmpFingerprintProjectionManifest,
}

/// Static host-resource baseline derived from one validated launch command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuLaunchResourceRequirements {
    virtual_cpus: u32,
    guest_memory_bytes: u64,
    minimum_writable_bytes: u64,
    root_overlay: bool,
}

impl QemuLaunchResourceRequirements {
    /// Builds the fixed host-resource baseline for one VM shape.
    ///
    /// The base writable minimum reserves the guest memory plus the fixed
    /// VMState container headroom. Command construction adds any enabled fixed
    /// diagnostic trace ceiling before process admission.
    #[must_use]
    pub const fn from_vm_shape(memory_mib: u32, smp_vcpus: u16, root_overlay: bool) -> Self {
        let mebibyte = 1024_u64 * 1024;
        Self {
            virtual_cpus: smp_vcpus as u32,
            guest_memory_bytes: memory_mib as u64 * mebibyte,
            minimum_writable_bytes: (memory_mib as u64 + 512) * mebibyte,
            root_overlay,
        }
    }

    /// Adds one fixed diagnostic trace ceiling to pre-spawn writable admission.
    pub(crate) const fn with_diagnostic_trace_bytes(mut self, trace_bytes: u64) -> Self {
        self.minimum_writable_bytes = self.minimum_writable_bytes.saturating_add(trace_bytes);
        self
    }

    /// Returns the exact fixed virtual-CPU count.
    #[must_use]
    pub const fn virtual_cpus(self) -> u32 {
        self.virtual_cpus
    }

    /// Returns the fixed guest-RAM baseline in bytes.
    #[must_use]
    pub const fn guest_memory_bytes(self) -> u64 {
        self.guest_memory_bytes
    }

    /// Returns the minimum writable bytes needed by VMState and fixed diagnostics.
    #[must_use]
    pub const fn minimum_writable_bytes(self) -> u64 {
        self.minimum_writable_bytes
    }

    /// Returns whether the launch also uses a writable root overlay.
    #[must_use]
    pub const fn has_root_overlay(self) -> bool {
        self.root_overlay
    }

    /// Validates this fixed baseline against admitted executor ceilings.
    ///
    /// The resident value is only the guest-RAM baseline; the concrete host
    /// guard must still reserve QEMU/plugin overhead within the admitted
    /// ceiling. Likewise, a root overlay consumes the remaining aggregate
    /// writable quota after the VMState minimum.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLaunchResourceError`] when vCPU, resident-memory, or
    /// writable-byte admission is below the command's fixed baseline.
    pub const fn validate_ceiling(
        self,
        maximum_vcpus: u32,
        maximum_resident_bytes: u64,
        maximum_writable_bytes: u64,
    ) -> Result<(), QemuLaunchResourceError> {
        if self.virtual_cpus > maximum_vcpus {
            return Err(QemuLaunchResourceError::VirtualCpus {
                required: self.virtual_cpus,
                admitted: maximum_vcpus,
            });
        }
        if self.guest_memory_bytes > maximum_resident_bytes {
            return Err(QemuLaunchResourceError::ResidentBytes {
                required: self.guest_memory_bytes,
                admitted: maximum_resident_bytes,
            });
        }
        if self.minimum_writable_bytes > maximum_writable_bytes {
            return Err(QemuLaunchResourceError::WritableBytes {
                required: self.minimum_writable_bytes,
                admitted: maximum_writable_bytes,
            });
        }
        Ok(())
    }
}

impl QemuLaunchCommand {
    /// Returns the executable name or path that will be invoked.
    #[must_use]
    pub fn executable(&self) -> &str {
        &self.executable
    }

    #[cfg(test)]
    pub(crate) fn with_test_executable(mut self, executable: impl Into<String>) -> Self {
        self.executable = executable.into();
        self
    }

    /// Returns the argv tail passed after the executable.
    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Returns the fixed diagnostic opt-in admitted for this child command.
    ///
    /// Guarded spawn clears every inherited host variable and applies only
    /// these named, constant values. Environment entries do not enter launch
    /// hash material; the existing argv hash includes the exact trace selections.
    pub(crate) fn diagnostic_envs(&self) -> &'static [(&'static str, &'static str)] {
        if self.control_callback_witness {
            &[(CONTROL_CALLBACK_WITNESS_ENV, "1")]
        } else {
            &[]
        }
    }

    /// Returns the world-derived VM launch material paired with this command.
    #[must_use]
    pub fn vm_launch_hash_material(&self) -> &str {
        &self.vm_hash_material
    }

    /// Returns the optional debug gdbstub channel for this launch.
    #[must_use]
    pub const fn gdbstub_channel(&self) -> Option<&QemuGdbstubChannelConfig> {
        self.gdbstub.as_ref()
    }

    /// Returns the optional QMP machine-control channel for this launch.
    #[must_use]
    pub const fn qmp_channel(&self) -> Option<&QemuQmpChannelConfig> {
        self.qmp.as_ref()
    }

    /// Returns the registration-time coverage mode encoded in `-plugin`.
    #[must_use]
    pub const fn plugin_coverage(&self) -> QemuLaunchPluginSwitch {
        self.plugin_coverage
    }

    /// Returns the node identity hash authenticated by the fault bridge.
    #[must_use]
    pub const fn plugin_fault_node_hash(&self) -> [u8; 32] {
        self.plugin_fault_node_hash
    }

    /// Returns the exact fault manifest bound to this launch identity.
    #[must_use]
    pub const fn fault_capability_requirement(&self) -> &crate::QemuFaultCapabilityRequirement {
        &self.fault_capability_requirement
    }

    /// Returns the static resource baseline authenticated by this command.
    #[must_use]
    pub const fn resource_requirements(&self) -> QemuLaunchResourceRequirements {
        self.resource_requirements
    }

    /// Returns the complete current-version plugin setup plan.
    #[must_use]
    pub const fn plugin_setup_plan(
        &self,
    ) -> &crucible_qemu_protocol::plugin_setup_plan::PluginSetupPlan {
        &self.plugin_setup_plan
    }

    /// Returns the exact ordered projection manifest admitted for this launch.
    #[must_use]
    pub(crate) const fn fingerprint_projection_manifest(
        &self,
    ) -> &crate::qmp::QmpFingerprintProjectionManifest {
        &self.fingerprint_projection_manifest
    }

    /// Returns current v3 canonical material for hashing the complete QEMU command line.
    ///
    /// Every launch identity binds the complete encoded plugin setup plan.
    #[must_use]
    pub fn command_line_hash_material(&self) -> String {
        let mut lines = Vec::with_capacity(self.args.len() + 6);
        lines.push("crucible.qemu-launch-command.v3".to_owned());
        lines.push("command_line_in_hash=executable-and-argv".to_owned());
        lines.push(format!("executable={}", self.executable));
        lines.push(format!(
            "fault_capability_manifest_v1={}",
            encode_lowercase_hex(&self.fault_capability_requirement.digest())
        ));
        lines.push(format!(
            "ready_marker_manifest_v1={}",
            encode_lowercase_hex(&self.fault_capability_requirement.ready_marker_digest())
        ));
        lines.push(format!(
            "plugin_setup_plan_v1={}",
            encode_lowercase_hex(&self.plugin_setup_plan_digest)
        ));
        for (index, argument) in self.args.iter().enumerate() {
            lines.push(format!("argv[{index}]={argument}"));
        }
        lines.join("\n")
    }
}

/// Builds the concrete QEMU launch command from a deterministic profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuLaunchCommandBuilder {
    profile: DeterministicLaunchProfile,
    vm: QemuVmLaunchConfig,
    executable: String,
    plugin: QemuLaunchPluginConfig,
    gdbstub: Option<QemuGdbstubChannelConfig>,
    qmp: Option<QemuQmpChannelConfig>,
    console_capture: bool,
    fault_capability_requirement: crate::QemuFaultCapabilityRequirement,
    allow_live_gate_manifest_discovery: bool,
    debug_guest_activation_endpoint: bool,
    /// TCG code-buffer size in MiB, when derived from guest RAM.
    code_buffer_mib: Option<u32>,
    rr_control_boundary_trace: bool,
    runtime_determinism_trace: bool,
    runtime_determinism_trace_budget_bytes: u64,
    runtime_liveness_trace: bool,
}

impl QemuLaunchCommandBuilder {
    /// Builds a command builder for an exact World-bound fault manifest.
    #[must_use]
    pub fn new(
        profile: DeterministicLaunchProfile,
        vm: QemuVmLaunchConfig,
        executable: impl Into<String>,
        plugin: QemuLaunchPluginConfig,
        fault_capability_requirement: crate::QemuFaultCapabilityRequirement,
    ) -> Self {
        let executable = executable.into();
        Self {
            profile,
            vm,
            executable,
            plugin,
            gdbstub: None,
            qmp: None,
            console_capture: false,
            fault_capability_requirement,
            allow_live_gate_manifest_discovery: false,
            debug_guest_activation_endpoint: false,
            code_buffer_mib: None,
            rr_control_boundary_trace: false,
            runtime_determinism_trace: false,
            runtime_determinism_trace_budget_bytes: MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES,
            runtime_liveness_trace: false,
        }
    }

    /// Builds an internal loaded-backend gate command that discovers the live manifest.
    #[must_use]
    pub(crate) fn new_for_live_gate(
        profile: DeterministicLaunchProfile,
        vm: QemuVmLaunchConfig,
        executable: impl Into<String>,
        plugin: QemuLaunchPluginConfig,
        architecture: LivePluginGuestArchitecture,
    ) -> Self {
        let node_name = vm.node_id();
        let requirement = crate::QemuFaultCapabilityRequirement::live_gate_v1(
            architecture,
            profile.cpu_model.clone(),
            node_name,
            vm.crucible_accelerator().is_some(),
        );
        let mut builder = Self::new(profile, vm, executable, plugin, requirement);
        builder.allow_live_gate_manifest_discovery = true;
        builder
    }

    /// Builds an internal gate command bound to previously observed exact manifests.
    pub(crate) fn new_for_exact_live_gate(
        profile: DeterministicLaunchProfile,
        vm: QemuVmLaunchConfig,
        executable: impl Into<String>,
        plugin: QemuLaunchPluginConfig,
        requirement: crate::QemuFaultCapabilityRequirement,
    ) -> Result<Self, QemuLaunchCommandError> {
        if !requirement.is_exact_live_gate_bound() {
            return Err(QemuLaunchCommandError::InvalidFaultCapabilityRequirement);
        }
        let mut builder = Self::new(profile, vm, executable, plugin, requirement);
        builder.allow_live_gate_manifest_discovery = true;
        Ok(builder)
    }

    /// Returns a builder that enables the debug-session gdbstub channel.
    #[must_use]
    pub fn with_gdbstub(mut self, gdbstub: QemuGdbstubChannelConfig) -> Self {
        self.gdbstub = Some(gdbstub);
        self
    }

    /// Returns a builder that enables QMP control from a stopped guest.
    ///
    /// QMP-bearing production launches stay stopped until the host completes
    /// capabilities negotiation and authenticates the realized device
    /// projection. The lifecycle owner resumes the guest only after those
    /// checks succeed.
    #[must_use]
    pub fn with_qmp(mut self, qmp: QemuQmpChannelConfig) -> Self {
        self.qmp = Some(qmp);
        self
    }

    /// Returns a builder that captures guest serial output in the node run directory.
    ///
    /// The character device is an output sink only from Crucible's perspective:
    /// no host-to-guest write operation is exposed by the runtime.
    #[must_use]
    pub const fn with_console_capture(mut self) -> Self {
        self.console_capture = true;
        self
    }

    /// Returns a builder with the inert debugger activation endpoint.
    ///
    /// No host connects or sends the fixed token until a non-canonical debugger
    /// fork commits, so canonical execution cannot activate the guest agent.
    #[must_use]
    pub const fn with_debug_guest_activation_endpoint(mut self) -> Self {
        self.debug_guest_activation_endpoint = true;
        self
    }

    /// Sizes the TCG code buffer from guest RAM instead of QEMU's fixed default.
    ///
    /// The `sim` accelerator argument gains `tb-size=<guest MiB / 4>`, so the
    /// size is part of the recorded argv and launch identity. It stays out of
    /// scenario hash material because it cannot change guest-visible behavior.
    #[must_use]
    pub const fn with_guest_derived_code_buffer(mut self) -> Self {
        let mebibytes = self.profile.memory_mib / CODE_BUFFER_GUEST_RAM_DIVISOR;
        self.code_buffer_mib = Some(if mebibytes == 0 { 1 } else { mebibytes });
        self
    }

    /// Enables the native RR control-boundary trace in the launch directory.
    ///
    /// The trace observes native request, acknowledgement, and completion
    /// generations. Its fixed event and file names keep the diagnostic part of
    /// the command identity and prevent callers from injecting arbitrary QEMU
    /// trace patterns or host paths.
    #[must_use]
    pub(crate) const fn with_rr_control_boundary_trace(mut self) -> Self {
        self.rr_control_boundary_trace = true;
        self.runtime_determinism_trace = false;
        self.runtime_liveness_trace = false;
        self
    }

    /// Enables the fixed runtime-determinism trace in the launch directory.
    ///
    /// This diagnostic records only native virtual-timer callbacks and
    /// idle-advance request/completion snapshots needed to localize a cross-run
    /// divergence. Its fixed event selection and child-relative file name are
    /// part of launch identity.
    #[must_use]
    pub(crate) const fn with_runtime_determinism_trace(mut self) -> Self {
        self.rr_control_boundary_trace = false;
        self.runtime_determinism_trace = true;
        self.runtime_liveness_trace = false;
        self
    }

    /// Admits a fixed, caller-selected runtime trace ceiling before launch.
    #[must_use]
    pub(crate) const fn with_runtime_determinism_trace_budget(mut self, bytes: u64) -> Self {
        self.runtime_determinism_trace_budget_bytes = bytes;
        self
    }

    /// Enables the fixed QMP monitor trace in the launch directory.
    ///
    /// The monitor receive, queue, dispatch, and response events distinguish
    /// a QMP transport stall from a command stuck in QEMU's dispatcher. The
    /// sparse selection leaves the final exchange in the bounded trace tail.
    #[must_use]
    pub(crate) const fn with_runtime_liveness_trace(mut self) -> Self {
        self.rr_control_boundary_trace = false;
        self.runtime_determinism_trace = false;
        self.runtime_liveness_trace = true;
        self
    }

    /// Builds and validates the concrete QEMU command.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLaunchCommandError`] when the executable or plugin launch
    /// fields are not stable command-line text, an immutable input is not an
    /// AOS store path, or the resulting argv fails the pre-spawn determinism
    /// validator.
    pub fn build(self) -> Result<QemuLaunchCommand, QemuLaunchCommandError> {
        validate_store_path("qemu_executable", &self.executable)?;
        self.vm.validate()?;
        self.plugin.validate()?;
        let fault_capability_requirement = self.fault_capability_requirement;
        let required_target = fault_capability_requirement
            .target_manifest()
            .ok_or(QemuLaunchCommandError::InvalidFaultCapabilityRequirement)?;
        if !self.allow_live_gate_manifest_discovery
            && (!fault_capability_requirement.is_world_bound()
                || required_target.exact_register_manifest().is_none())
        {
            return Err(QemuLaunchCommandError::UnboundFaultCapabilityRequirement);
        }
        if required_target.node_hash() != crate::qemu_fault_target_hash(self.vm.node_id())
            || required_target.node_hash() != self.plugin.fault_node_hash()
        {
            return Err(QemuLaunchCommandError::FaultCapabilityNodeMismatch);
        }
        if self.vm.crucible_accelerator().is_some()
            != required_target.exact_accelerator_manifest().is_some()
        {
            return Err(QemuLaunchCommandError::AcceleratorCapabilityMismatch);
        }
        let executable_architecture = if self.executable.ends_with("qemu-system-x86_64") {
            crucible_qemu_shmem::FaultCapabilityScope::X86_64
        } else if self.executable.ends_with("qemu-system-aarch64") {
            crucible_qemu_shmem::FaultCapabilityScope::Aarch64
        } else {
            return Err(
                QemuLaunchCommandError::UnsupportedFaultCapabilityArchitecture {
                    executable: self.executable.clone(),
                },
            );
        };
        if required_target.architecture() != executable_architecture {
            return Err(QemuLaunchCommandError::FaultCapabilityArchitectureMismatch);
        }
        let fingerprint_projection_manifest = expected_fingerprint_projection_manifest(
            required_target.architecture(),
            self.profile.smp_vcpus,
            &self.vm,
            self.console_capture,
            self.debug_guest_activation_endpoint,
        )
        .ok_or(QemuLaunchCommandError::InvalidFaultCapabilityRequirement)?;
        let configured_cpu = self
            .profile
            .cpu_model
            .split(',')
            .next()
            .unwrap_or(&self.profile.cpu_model);
        let expected_suffix = match required_target.architecture() {
            crucible_qemu_shmem::FaultCapabilityScope::X86_64 => "-x86_64-cpu",
            crucible_qemu_shmem::FaultCapabilityScope::Aarch64 => "-arm-cpu",
            _ => return Err(QemuLaunchCommandError::InvalidFaultCapabilityRequirement),
        };
        let realized_cpu = if configured_cpu.ends_with(expected_suffix) {
            configured_cpu.to_owned()
        } else {
            format!("{configured_cpu}{expected_suffix}")
        };
        if required_target.realized_cpu_type() != realized_cpu {
            return Err(QemuLaunchCommandError::FaultCapabilityCpuModelMismatch);
        }
        if let Some(gdbstub) = &self.gdbstub {
            gdbstub.validate()?;
        }
        if let Some(qmp) = &self.qmp {
            qmp.validate()?;
        }
        let vmstate_size_mib = u64::from(self.profile.memory_mib) + 512;
        let mut resource_requirements = QemuLaunchResourceRequirements::from_vm_shape(
            self.profile.memory_mib,
            self.profile.smp_vcpus,
            self.vm.root_image().is_some(),
        );
        if self.rr_control_boundary_trace {
            resource_requirements = resource_requirements
                .with_diagnostic_trace_bytes(MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_BYTES);
        } else if self.runtime_determinism_trace {
            resource_requirements = resource_requirements
                .with_diagnostic_trace_bytes(self.runtime_determinism_trace_budget_bytes);
        } else if self.runtime_liveness_trace {
            resource_requirements = resource_requirements
                .with_diagnostic_trace_bytes(MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES);
        }
        let mut vm_hash_material = self.vm.launch_hash_material();
        if self.debug_guest_activation_endpoint {
            vm_hash_material.push_str("\ndebug_guest_activation_endpoint=fixed-inert-v1");
        }
        let mut args = self.profile.canonical_qemu_args();
        if let Some(mebibytes) = self.code_buffer_mib {
            replace_option_value(
                &mut args,
                "-accel",
                &format!("{DEFAULT_ACCEL},tb-size={mebibytes}"),
            )?;
        }
        if self.vm.kernel().is_none() {
            remove_option_with_value(&mut args, "-append")?;
        }
        if self.console_capture {
            replace_option_value(
                &mut args,
                "-serial",
                &format!("chardev:{QEMU_CONSOLE_CHARDEV_ID}"),
            )?;
            args.extend([
                "-chardev".to_owned(),
                format!(
                    "socket,id={QEMU_CONSOLE_CHARDEV_ID},path={QEMU_CONSOLE_SOCKET_FILE_NAME},server=on,wait=off,sim-decoupled-tx=on"
                ),
            ]);
        }
        args.extend(self.vm.qemu_args());
        if self.debug_guest_activation_endpoint {
            args.extend([
                "-chardev".to_owned(),
                format!(
                    "socket,id={QEMU_DEBUG_GUEST_ACTIVATION_CHARDEV_ID},path={QEMU_DEBUG_GUEST_ACTIVATION_SOCKET_FILE_NAME}"
                ),
                "-device".to_owned(),
                format!(
                    "virtio-serial-pci,id={QEMU_DEBUG_GUEST_VIRTIO_SERIAL_ID},bus={QEMU_PCI_BUS},addr={QEMU_DEBUG_SERIAL_PCI_ADDRESS}"
                ),
                "-device".to_owned(),
                format!(
                    "virtserialport,bus={QEMU_DEBUG_GUEST_VIRTIO_SERIAL_ID}.0,chardev={QEMU_DEBUG_GUEST_ACTIVATION_CHARDEV_ID},name={QEMU_DEBUG_GUEST_ACTIVATION_PORT_NAME}"
                ),
            ]);
        }
        args.extend(["-plugin".to_owned(), self.plugin.qemu_plugin_argument()]);
        if let Some(qmp) = &self.qmp {
            args.extend(["-S".to_owned(), "-qmp".to_owned(), qmp.qemu_endpoint()]);
        }
        if let Some(gdbstub) = &self.gdbstub {
            args.extend(["-gdb".to_owned(), gdbstub.qemu_endpoint().to_owned()]);
        }
        let control_callback_witness = self.rr_control_boundary_trace
            && std::env::var_os(CONTROL_CALLBACK_WITNESS_ENV).as_deref()
                == Some(std::ffi::OsStr::new("1"));
        if self.rr_control_boundary_trace {
            // The explicit witness pair takes precedence over the broader idle
            // diagnostic mode; witness-off launches retain its existing selection.
            let selection = if !control_callback_witness
                && std::env::var_os("CRUCIBLE_PHASE7_IDLE_TRACE").is_some()
            {
                QEMU_IDLE_PREFIX_TRACE_SELECTION
            } else {
                QEMU_RR_CONTROL_BOUNDARY_TRACE_SELECTION
            };
            args.extend([
                "-D".to_owned(),
                QEMU_RR_CONTROL_BOUNDARY_TRACE_FILE_NAME.to_owned(),
                "-trace".to_owned(),
                selection.to_owned(),
            ]);
            if control_callback_witness {
                // QEMU applies each -trace selection independently. Two fixed
                // event names preserve the boundary receipt and avoid enabling
                // unrelated future events through a wildcard.
                args.extend([
                    "-trace".to_owned(),
                    QEMU_RR_CONTROL_DELIVERY_TRACE_SELECTION.to_owned(),
                ]);
            }
        } else if self.runtime_determinism_trace {
            args.extend([
                "-D".to_owned(),
                QEMU_RUNTIME_DETERMINISM_TRACE_FILE_NAME.to_owned(),
                "-trace".to_owned(),
                QEMU_RUNTIME_DETERMINISM_TRACE_SELECTION.to_owned(),
            ]);
        } else if self.runtime_liveness_trace {
            args.extend([
                "-D".to_owned(),
                QEMU_RUNTIME_DETERMINISM_TRACE_FILE_NAME.to_owned(),
                "-trace".to_owned(),
                QEMU_RUNTIME_LIVENESS_TRACE_SELECTION.to_owned(),
            ]);
        }
        validate_pre_spawn_qemu_launch_args(&args)
            .map_err(|source| QemuLaunchCommandError::PreSpawnValidation { source })?;

        let plugin_setup_plan = self.plugin.plugin_setup_plan();
        let plugin_setup_plan_bytes = plugin_setup_plan
            .encode()
            .map_err(|_source| QemuLaunchCommandError::InvalidPluginSetupPlan)?;
        let plugin_setup_plan_digest = *blake3::hash(&plugin_setup_plan_bytes).as_bytes();
        Ok(QemuLaunchCommand {
            executable: self.executable,
            args,
            control_callback_witness,
            vmstate_size_mib,
            vm_hash_material,
            gdbstub: self.gdbstub,
            qmp: self.qmp,
            plugin_coverage: self.plugin.coverage(),
            plugin_fault_node_hash: self.plugin.fault_node_hash(),
            fault_capability_requirement,
            resource_requirements,
            plugin_setup_plan,
            plugin_setup_plan_digest,
            fingerprint_projection_manifest,
        })
    }
}

fn replace_option_value(
    args: &mut [String],
    option: &'static str,
    replacement: &str,
) -> Result<(), QemuLaunchCommandError> {
    let Some(index) = args.iter().position(|argument| argument == option) else {
        return Err(QemuLaunchCommandError::InvalidLaunchText { field: option });
    };
    let Some(value) = args.get_mut(index.saturating_add(1)) else {
        return Err(QemuLaunchCommandError::InvalidLaunchText { field: option });
    };
    *value = replacement.to_owned();
    Ok(())
}

fn remove_option_with_value(
    args: &mut Vec<String>,
    option: &'static str,
) -> Result<(), QemuLaunchCommandError> {
    let Some(index) = args.iter().position(|argument| argument == option) else {
        return Err(QemuLaunchCommandError::InvalidLaunchText { field: option });
    };
    if index.saturating_add(1) >= args.len() {
        return Err(QemuLaunchCommandError::InvalidLaunchText { field: option });
    }
    args.drain(index..=index + 1);
    Ok(())
}
