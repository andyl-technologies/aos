//! Control worker teardown loops, resource manifests, and install capabilities.

use super::*;

#[cfg(unix)]
pub(super) struct PluginSetupWriter<'a, S>(pub(super) &'a mut ControlLifecycleStream<S>);

#[cfg(unix)]
impl<S> std::io::Write for PluginSetupWriter<'_, S>
where
    S: std::io::Write,
{
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0
            .plugin_setup_io_mut()
            .map_err(io::Error::other)?
            .write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0
            .plugin_setup_io_mut()
            .map_err(io::Error::other)?
            .flush()
    }
}

#[cfg(unix)]
pub(super) struct LiveControlTeardownHandle {
    pub(super) quiescence: Arc<LiveCallbackQuiescence>,
    pub(super) header_address: usize,
    pub(super) slot_address: usize,
    pub(super) wake_fd: i32,
    pub(super) control_callback_witness: Option<Arc<live_callbacks::ControlCallbackWitness>>,
    pub(super) region_identity: crucible_qemu_shmem::SetupRegionBackingIdentity,
    pub(super) slot_index: u32,
    pub(super) process_generation: u64,
}

#[cfg(unix)]
impl LiveControlTeardownHandle {
    pub(super) fn quiesce(&self) -> &NodeSlot {
        self.quiescence.close();
        let header = self.header();
        let slot = self.slot();
        if let Err(error) = header.request_shutdown([slot]) {
            emit_control_worker_diagnostic(&format!("shared-memory teardown wake failed: {error}"));
        }
        if let Err(error) = signal_teardown_wake_fd(self.wake_fd) {
            emit_control_worker_diagnostic(&format!("QEMU teardown wake failed: {error}"));
        }
        self.quiescence.wait_until_drained();
        slot
    }

    pub(super) fn header(&self) -> &RegionHeader {
        // SAFETY: the active runtime owns the mapping and its `Drop` joins the
        // control worker before dropping callback state. Production leaks that
        // owner for QEMU's process lifetime.
        unsafe { &*(self.header_address as *const RegionHeader) }
    }

    pub(super) fn slot(&self) -> &NodeSlot {
        // SAFETY: construction validated this slot in the same mapping whose
        // owner is retained until after the worker joins.
        unsafe { &*(self.slot_address as *const NodeSlot) }
    }

    pub(super) fn report_final_control_callback(&self, teardown: &'static str) {
        if let Some(witness) = &self.control_callback_witness
            && witness.is_enabled()
        {
            // crucible-lint: allow direct-diagnostic -- This fixed final witness is advisory and uses the original joined teardown owner.
            let _result = witness.write_final_to(
                &mut std::io::stderr().lock(),
                self.region_identity,
                self.slot_index,
                self.process_generation,
                teardown,
                self.slot().control_boundary_token(),
            );
        }
    }
}

#[cfg(unix)]
pub(super) fn read_run_control_trigger(
    mut control: ControlLifecycleStream<UnixStream>,
) -> LiveRuntimeTeardownTrigger {
    match PluginHostQuit::read_from_run_control(&mut control) {
        Ok(host_quit) => LiveRuntimeTeardownTrigger::HostQuit(host_quit),
        Err(error) => LiveRuntimeTeardownTrigger::RunControlFault {
            diagnostic: error.to_string(),
        },
    }
}

#[cfg(unix)]
pub(super) fn run_control_reader(
    control: ControlLifecycleStream<UnixStream>,
    teardown_sender: mpsc::Sender<LiveRuntimeTeardownTrigger>,
    workers: Arc<LiveWorkerQuiescence>,
) -> bool {
    let idle = workers.idle(WORKER_RUN_CONTROL);
    let trigger = read_run_control_trigger(control);
    let pending = idle.received();
    let _operation = pending.enter();
    // A send failure means the sole teardown worker already selected another
    // concurrently delivered proof and returned. No second shutdown may run.
    teardown_sender.send(trigger).is_ok()
}

#[cfg(unix)]
pub(super) fn run_teardown_worker(
    teardown_receiver: mpsc::Receiver<LiveRuntimeTeardownTrigger>,
    teardown_handle: LiveControlTeardownHandle,
    request_shutdown: QemuRequestShutdownFn,
    workers: Arc<LiveWorkerQuiescence>,
) {
    let idle = workers.idle(WORKER_TEARDOWN);
    let trigger = match teardown_receiver.recv() {
        Ok(trigger) => trigger,
        Err(error) => {
            emit_control_worker_diagnostic(&format!(
                "all teardown signalers disconnected before selecting a trigger: {error}"
            ));
            std::process::abort();
        }
    };
    let pending = idle.received();
    let _operation = pending.enter();
    complete_live_teardown(trigger, teardown_handle, request_shutdown);
}

#[cfg(unix)]
pub(super) fn complete_live_teardown(
    trigger: LiveRuntimeTeardownTrigger,
    teardown_handle: LiveControlTeardownHandle,
    request_shutdown: QemuRequestShutdownFn,
) {
    let slot = teardown_handle.quiesce();
    let teardown_class = match &trigger {
        LiveRuntimeTeardownTrigger::HostQuit(_) => "host-quit",
        LiveRuntimeTeardownTrigger::SharedShutdown(_) => "shared-shutdown",
        LiveRuntimeTeardownTrigger::RunControlFault { .. } => "run-control-fault",
    };
    teardown_handle.report_final_control_callback(teardown_class);
    let mut teardown = PluginTeardown::new();
    let failure = matches!(trigger, LiveRuntimeTeardownTrigger::RunControlFault { .. });
    if let LiveRuntimeTeardownTrigger::RunControlFault { diagnostic } = &trigger {
        emit_control_worker_diagnostic(&format!(
            "rejected run control and selected fail-loud shutdown: {diagnostic}"
        ));
    }
    let mut shutdown = LiveQemuShutdown {
        request_shutdown,
        failure,
    };
    let result = match trigger {
        LiveRuntimeTeardownTrigger::HostQuit(host_quit) => {
            teardown.teardown_after_host_quit(host_quit, slot, &mut shutdown)
        }
        LiveRuntimeTeardownTrigger::SharedShutdown(shutdown_requested) => {
            teardown.teardown_after_shutdown_requested(shutdown_requested, slot, &mut shutdown)
        }
        LiveRuntimeTeardownTrigger::RunControlFault { .. } => {
            teardown.teardown_after_run_control_fault(slot, &mut shutdown)
        }
    };
    if let Err(error) = result {
        emit_control_worker_diagnostic(&format!("control teardown failed: {error}"));
        std::process::abort();
    }
}

#[cfg(all(unix, test))]
pub(super) fn run_control_worker(
    control: ControlLifecycleStream<UnixStream>,
    teardown_handle: LiveControlTeardownHandle,
    request_shutdown: QemuRequestShutdownFn,
) {
    complete_live_teardown(
        read_run_control_trigger(control),
        teardown_handle,
        request_shutdown,
    );
}

#[cfg(unix)]
pub(super) struct LiveQemuShutdown {
    request_shutdown: QemuRequestShutdownFn,
    failure: bool,
}

#[cfg(unix)]
impl crate::PluginQemuShutdown for LiveQemuShutdown {
    fn initiate_orderly_qemu_shutdown(&mut self) -> Result<(), PluginQemuShutdownError> {
        (self.request_shutdown)(i32::from(self.failure));
        Ok(())
    }
}

#[cfg(unix)]
pub(super) fn emit_control_worker_diagnostic(message: &str) {
    use std::io::Write as _;

    let _write_result = writeln!(std::io::stderr().lock(), "crucible-qemu-plugin: {message}");
}

#[cfg(unix)]
pub(super) fn run_runtime_thread_fail_loud<F>(role: &'static str, task: F)
where
    F: FnOnce(),
{
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(task)).is_err() {
        emit_control_worker_diagnostic(&format!("{role} panicked; aborting QEMU process"));
        std::process::abort();
    }
}

/// QEMU functions needed by the live registration sequence.
#[derive(Clone, Copy)]
pub(crate) struct LiveInstallCapabilities {
    pub(crate) icount_raw: crate::QemuIcountRawFn,
    pub(crate) force_vcpu_exit: crate::QemuForceVcpuExitFn,
    pub(crate) force_vcpu_tb_exit: Option<crate::QemuForceVcpuTbExitFn>,
    pub(crate) idle_wake_wait: crate::QemuIdleWakeWait,
    pub(crate) request_vmstop: crate::QemuRequestVmstopFn,
    pub(crate) inject_preemption: Option<crate::QemuInjectPreemptionFn>,
    pub(crate) request_time_control: Option<QemuRequestTimeControlFn>,
    pub(crate) clock_deadline_ps: Option<QemuClockDeadlineFn>,
    pub(crate) advance_time_ticks: Option<QemuAdvanceTimeTicksFn>,
    pub(crate) register_time_advance_cb: Option<crate::QemuRegisterTimeAdvanceCbFn>,
    pub(crate) arm_virtual_timer_witness: Option<crate::QemuArmVirtualTimerWitnessFn>,
    pub(crate) query_virtual_timer_witness: Option<crate::QemuQueryVirtualTimerWitnessFn>,
    pub(crate) register_wake_fd: QemuRegisterWakeFdFn,
    pub(crate) register_resource_manifest: crate::QemuRegisterResourceManifestFn,
    pub(crate) register_hot_fork_barrier: crate::QemuRegisterHotForkBarrierFn,
    pub(crate) register_hot_fork_child_runtime: crate::QemuRegisterHotForkChildRuntimeFn,
    pub(crate) request_shutdown: QemuRequestShutdownFn,
    pub(crate) basic_block_coverage: Option<QemuBasicBlockCoverageApis>,
    pub(crate) register_vcpu_init: Option<crate::QemuRegisterVcpuInitCbFn>,
    pub(crate) register_vcpu_idle_resume: Option<crate::QemuRegisterVcpuIdleResumeCbFn>,
    pub(crate) register_control_boundary: Option<crate::QemuRegisterControlBoundaryCbFn>,
    pub(crate) register_control_boundary_needed:
        Option<crate::QemuRegisterControlBoundaryNeededCbFn>,
    pub(crate) register_sim_shmem_dispatch: Option<crate::QemuRegisterSimShmemDispatchCbFn>,
    pub(crate) register_sim_shmem_settlement: Option<crate::QemuRegisterSimShmemSettlementCbFn>,
    pub(crate) register_net_tx: Option<crate::QemuRegisterNetTxCbFn>,
    pub(crate) net_inject: Option<crate::QemuPluginNetInjectFn>,
    pub(crate) register_block: Option<crate::QemuRegisterBlkCbFn>,
    pub(crate) register_block_event: Option<crate::QemuRegisterBlkEventCbFn>,
    pub(crate) register_block_wait: Option<crate::QemuRegisterBlkWaitCbFn>,
    pub(crate) register_ninep: Option<crate::QemuRegisterNinePCbFn>,
    pub(crate) register_accelerator: Option<crate::QemuRegisterAcceleratorCbFn>,
    pub(crate) fault_commands: crate::fault_command::QemuFaultCommandApis,
}

pub(super) const PLUGIN_RESOURCE_MANIFEST_VERSION: u32 = 3;
pub(super) const PLUGIN_RESOURCE_REQUIRED: u64 = (1_u64 << 10) - 1;
pub(super) const PLUGIN_RESOURCE_COVERAGE: u64 = 1_u64 << 10;
pub(super) const PLUGIN_RESOURCE_WHITEBOX: u64 = 1_u64 << 11;
pub(super) const PLUGIN_RESOURCE_FINGERPRINT: u64 = 1_u64 << 12;
pub(super) const PLUGIN_RESOURCE_APP_RANDOM: u64 = 1_u64 << 14;
pub(super) const PLUGIN_CALLBACK_REQUIRED: u64 = ((1_u64 << 12) - 1) & !(1_u64 << 1);
pub(super) const PLUGIN_CALLBACK_TB_TRANSLATION: u64 = 1_u64 << 12;
pub(super) const PLUGIN_CALLBACK_FLUSH: u64 = 1_u64 << 13;
pub(super) fn plugin_worker_mask(args: &PluginArgs) -> u64 {
    WORKER_REQUIRED | (u64::from(args.fingerprint().is_on()) * WORKER_FINGERPRINT)
}

pub(super) fn plugin_resource_manifest(
    plugin_id: QemuPluginId,
    args: &PluginArgs,
    callbacks: &RequiredOwnedCallbacksRegistered,
) -> Result<crate::QemuPluginResourceManifest, PluginRuntimeInstallError> {
    let setup = callbacks.setup();
    let node_count = setup.mapped_region().header_snapshot().node_count;
    let wake_fd = setup
        .registered_wake_fd()
        .ok_or(PluginRuntimeInstallError::ResourceManifestShape)?
        .as_raw_fd();
    let struct_size = u32::try_from(std::mem::size_of::<crate::QemuPluginResourceManifest>())
        .map_err(|_error| PluginRuntimeInstallError::ResourceManifestShape)?;

    let mut resource_mask = PLUGIN_RESOURCE_REQUIRED;
    let mut callback_mask = PLUGIN_CALLBACK_REQUIRED;
    let worker_mask = callbacks.state.as_ref().get_ref().workers.worker_mask();
    if args.coverage().is_on() {
        resource_mask |= PLUGIN_RESOURCE_COVERAGE;
        callback_mask |= PLUGIN_CALLBACK_TB_TRANSLATION | PLUGIN_CALLBACK_FLUSH;
    }
    if args.whitebox().is_on() {
        resource_mask |= PLUGIN_RESOURCE_WHITEBOX;
        callback_mask |= PLUGIN_CALLBACK_TB_TRANSLATION;
    }
    if args.fingerprint().is_on() {
        resource_mask |= PLUGIN_RESOURCE_FINGERPRINT;
    }
    if args.app_random().is_some() {
        resource_mask |= PLUGIN_RESOURCE_APP_RANDOM;
    }

    Ok(crate::QemuPluginResourceManifest {
        schema_version: PLUGIN_RESOURCE_MANIFEST_VERSION,
        struct_size,
        process_generation: args.process_generation(),
        plugin_id,
        resource_mask,
        callback_mask,
        worker_mask,
        shmem_device: setup.shared_memory_device(),
        shmem_inode: setup.shared_memory_inode(),
        shmem_length: setup.mapped_region().region_len(),
        slot_index: args.slot(),
        node_count,
        control_fd: args.sim_fd(),
        wake_fd,
    })
}

/// Registers the callback families whose C adapters own live device behavior.
///
/// `preflight` must not register callbacks or perform another irreversible QEMU
/// action because its failures return as ordinary install errors. Once
/// `register` is entered, QEMU may store a callback immediately, so every later
/// failure or panic is routed through [`PostRegistrationFatalPolicy`].
pub(crate) trait OwnedCallbackRegistrar {
    fn preflight(&self, args: &PluginArgs) -> Result<(), OwnedCallbackRegistrationError>;

    fn register(
        &self,
        args: &PluginArgs,
        state: Pin<&mut OwnedCallbackRuntimeState>,
    ) -> Result<OwnedCallbackRegistrationMask, OwnedCallbackRegistrationError>;
}

/// Terminates the process after callback installation may have begun.
///
/// Returning a nonzero value from `qemu_plugin_install` asks QEMU to uninstall
/// and unload the plugin. Crucible's custom QEMU callback slots are not yet
/// transactionally tied to that uninstall path, so no Rust function pointer may
/// have been stored before an ordinary install error returns.
pub(super) trait PostRegistrationFatalPolicy {
    fn terminate(&self, error: PluginRuntimeInstallError) -> !;
}

pub(super) struct AbortPostRegistrationFailure;

impl PostRegistrationFatalPolicy for AbortPostRegistrationFailure {
    fn terminate(&self, error: PluginRuntimeInstallError) -> ! {
        use std::io::Write as _;

        let _write_result = writeln!(
            std::io::stderr().lock(),
            "crucible-qemu-plugin: fatal failure after callback registration began: {error}"
        );
        std::process::abort();
    }
}
