//! Live callback capabilities, selectable vmstop handoff, and registrar implementation.

use super::*;

/// QEMU capabilities for the joined production callback families.
#[derive(Clone, Copy)]
pub(crate) struct LiveVcpuTimeCallbackCapabilities {
    pub(crate) icount_raw: QemuIcountRawFn,
    pub(crate) force_vcpu_exit: QemuForceVcpuExitFn,
    pub(crate) force_vcpu_tb_exit: Option<crate::QemuForceVcpuTbExitFn>,
    pub(crate) idle_wake_wait: QemuIdleWakeWait,
    pub(crate) request_vmstop: crate::QemuRequestVmstopFn,
    pub(crate) inject_preemption: Option<crate::QemuInjectPreemptionFn>,
    pub(crate) clock_deadline_ps: Option<QemuClockDeadlineFn>,
    pub(crate) advance_time_ticks: Option<QemuAdvanceTimeTicksFn>,
    pub(crate) register_vcpu_init: Option<QemuRegisterVcpuInitCbFn>,
    pub(crate) register_vcpu_idle_resume: Option<QemuRegisterVcpuIdleResumeCbFn>,
    pub(crate) register_control_boundary: Option<QemuRegisterControlBoundaryCbFn>,
    pub(crate) register_control_boundary_needed: Option<QemuRegisterControlBoundaryNeededCbFn>,
    pub(crate) register_sim_shmem_dispatch: Option<QemuRegisterSimShmemDispatchCbFn>,
    pub(crate) register_sim_shmem_settlement: Option<QemuRegisterSimShmemSettlementCbFn>,
    pub(crate) register_time_advance_cb: Option<QemuRegisterTimeAdvanceCbFn>,
    pub(crate) arm_virtual_timer_witness: Option<crate::QemuArmVirtualTimerWitnessFn>,
    pub(crate) query_virtual_timer_witness: Option<crate::QemuQueryVirtualTimerWitnessFn>,
    pub(crate) register_net_tx: Option<QemuRegisterNetTxCbFn>,
    pub(crate) net_inject: Option<QemuPluginNetInjectFn>,
    pub(crate) register_block: Option<QemuRegisterBlkCbFn>,
    pub(crate) register_block_event: Option<QemuRegisterBlkEventCbFn>,
    pub(crate) register_block_wait: Option<QemuRegisterBlkWaitCbFn>,
    pub(crate) register_ninep: Option<QemuRegisterNinePCbFn>,
    pub(crate) register_accelerator: Option<crate::QemuRegisterAcceleratorCbFn>,
    pub(crate) fault_commands: QemuFaultCommandApis,
    pub(crate) request_shutdown: crate::QemuRequestShutdownFn,
}

/// One exact handoff from a selectable doorbell to the sim-publication scope.
///
/// The guest doorbell runs in an instruction callback, where QEMU deliberately
/// rejects native VMStop requests. It may force the current vCPU out of its TB,
/// then this shared handoff lets the exact post-TCG callback admit the stop only
/// after the pending request and current instruction count are published.
pub(crate) struct SelectableVmstopHandoff {
    pending: AtomicU8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DeferredVmstopKind {
    Selectable,
    CampaignMarker,
}

impl SelectableVmstopHandoff {
    pub(crate) fn new() -> Self {
        Self {
            pending: AtomicU8::new(0),
        }
    }

    /// Reserves the sole deferred stop and forces the current TB to finish.
    pub(crate) fn defer(
        &self,
        force_vcpu_tb_exit: super::super::live_whitebox::QemuForceVcpuTbExitFn,
    ) -> Result<bool, i32> {
        self.defer_kind(DeferredVmstopKind::Selectable, force_vcpu_tb_exit)
    }

    pub(crate) fn defer_campaign_marker(
        &self,
        force_vcpu_tb_exit: super::super::live_whitebox::QemuForceVcpuTbExitFn,
    ) -> Result<bool, i32> {
        self.defer_kind(DeferredVmstopKind::CampaignMarker, force_vcpu_tb_exit)
    }

    fn defer_kind(
        &self,
        kind: DeferredVmstopKind,
        force_vcpu_tb_exit: super::super::live_whitebox::QemuForceVcpuTbExitFn,
    ) -> Result<bool, i32> {
        let tag = match kind {
            DeferredVmstopKind::Selectable => 1,
            DeferredVmstopKind::CampaignMarker => 2,
        };
        if self
            .pending
            .compare_exchange(0, tag, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(false);
        }
        let status = force_vcpu_tb_exit();
        if status != 0 {
            self.pending.store(0, Ordering::Release);
            return Err(status);
        }
        Ok(true)
    }

    pub(super) fn claim(&self) -> Option<DeferredVmstopKind> {
        match self.pending.swap(0, Ordering::AcqRel) {
            1 => Some(DeferredVmstopKind::Selectable),
            2 => Some(DeferredVmstopKind::CampaignMarker),
            _ => None,
        }
    }

    pub(super) fn restore(&self, kind: DeferredVmstopKind) {
        let tag = match kind {
            DeferredVmstopKind::Selectable => 1,
            DeferredVmstopKind::CampaignMarker => 2,
        };
        self.pending.store(tag, Ordering::Release);
    }

    pub(crate) fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire) != 0
    }
}

/// Registrar for the joined live vCPU, time, network, block, and 9p callbacks.
pub(crate) struct LiveVcpuTimeCallbackRegistrar {
    plugin_id: QemuPluginId,
    execution_model: QemuPluginExecutionModel,
    target_architecture: QemuPluginTargetArchitecture,
    pub(super) capabilities: LiveVcpuTimeCallbackCapabilities,
}

impl LiveVcpuTimeCallbackRegistrar {
    pub(crate) const fn new(
        plugin_id: QemuPluginId,
        execution_model: QemuPluginExecutionModel,
        target_architecture: QemuPluginTargetArchitecture,
        capabilities: LiveVcpuTimeCallbackCapabilities,
    ) -> Self {
        Self {
            plugin_id,
            execution_model,
            target_architecture,
            capabilities,
        }
    }

    fn required_capabilities(
        &self,
        args: &PluginArgs,
    ) -> Result<RequiredLiveVcpuTimeCapabilities, LiveVcpuTimeCallbackError> {
        let exact_deadline = ExactDeadlineReader::require(self.capabilities.clock_deadline_ps)
            .map_err(|source| LiveVcpuTimeCallbackError::ExactDeadlineCapability { source })?;
        let preemption_injector =
            PluginPreemptionInjector::require(self.capabilities.inject_preemption)
                .map_err(|source| LiveVcpuTimeCallbackError::Preemption { source })?;
        let queued_idle_advance = QueuedIdleAdvance::require(self.capabilities.advance_time_ticks)
            .map_err(|source| LiveVcpuTimeCallbackError::QueuedIdleAdvance { source })?;
        let virtual_timer_witness = crate::QemuVirtualTimerWitness::require(
            self.capabilities.arm_virtual_timer_witness,
            self.capabilities.query_virtual_timer_witness,
        )
        .map_err(|source| LiveVcpuTimeCallbackError::VirtualTimerWitness { source })?;
        let register_vcpu_init = self.capabilities.register_vcpu_init.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_VCPU_INIT_CB_SYMBOL,
            },
        )?;
        let register_vcpu_idle_resume = self.capabilities.register_vcpu_idle_resume.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_VCPU_IDLE_RESUME_CB_SYMBOL,
            },
        )?;
        let register_control_boundary = self.capabilities.register_control_boundary.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_CB_SYMBOL,
            },
        )?;
        let register_sim_shmem_dispatch = self.capabilities.register_sim_shmem_dispatch.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_SIM_SHMEM_DISPATCH_CB_SYMBOL,
            },
        )?;
        let register_sim_shmem_settlement = self.capabilities.register_sim_shmem_settlement.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_SIM_SHMEM_SETTLEMENT_CB_SYMBOL,
            },
        )?;
        let register_time_advance_cb = self.capabilities.register_time_advance_cb.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_TIME_ADVANCE_CB_SYMBOL,
            },
        )?;
        let register_net_tx = self.capabilities.register_net_tx.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_NET_TX_CB_SYMBOL,
            },
        )?;
        let network_rx = QemuCanonicalNetworkRx::require(self.capabilities.net_inject)
            .map_err(|source| LiveVcpuTimeCallbackError::NetworkRx { source })?;
        let register_block = self.capabilities.register_block.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_BLK_CB_SYMBOL,
            },
        )?;
        let register_block_event = self.capabilities.register_block_event.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_BLK_EVENT_CB_SYMBOL,
            },
        )?;
        let register_block_wait = self.capabilities.register_block_wait.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_BLK_WAIT_CB_SYMBOL,
            },
        )?;
        let register_ninep = self.capabilities.register_ninep.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_9P_CB_SYMBOL,
            },
        )?;
        let register_accelerator = self.capabilities.register_accelerator.ok_or(
            LiveVcpuTimeCallbackError::CapabilityUnavailable {
                symbol: crate::QEMU_PLUGIN_REGISTER_ACCELERATOR_CB_SYMBOL,
            },
        )?;
        let whitebox = if args.whitebox().is_on() {
            Some(LiveWhiteboxApis::resolve().map_err(|source| {
                LiveVcpuTimeCallbackError::WhiteboxCallback {
                    message: source.to_string(),
                }
            })?)
        } else {
            None
        };
        Ok(RequiredLiveVcpuTimeCapabilities {
            icount_raw: self.capabilities.icount_raw,
            force_vcpu_exit: self.capabilities.force_vcpu_exit,
            force_vcpu_tb_exit: self.capabilities.force_vcpu_tb_exit,
            idle_wake_wait: self.capabilities.idle_wake_wait,
            request_vmstop: self.capabilities.request_vmstop,
            preemption_injector,
            exact_deadline,
            queued_idle_advance,
            virtual_timer_witness,
            register_vcpu_init,
            register_vcpu_idle_resume,
            register_control_boundary,
            register_control_boundary_needed: self.capabilities.register_control_boundary_needed,
            register_sim_shmem_dispatch,
            register_sim_shmem_settlement,
            register_time_advance_cb,
            register_net_tx,
            network_rx,
            register_block,
            register_block_event,
            register_block_wait,
            register_ninep,
            register_accelerator,
            fault_commands: self.capabilities.fault_commands,
            request_shutdown: self.capabilities.request_shutdown,
            whitebox,
        })
    }
}

impl OwnedCallbackRegistrar for LiveVcpuTimeCallbackRegistrar {
    fn preflight(&self, args: &PluginArgs) -> Result<(), OwnedCallbackRegistrationError> {
        self.required_capabilities(args)
            .map(|_capabilities| ())
            .map_err(live_callback_registration_error)
    }

    fn register(
        &self,
        args: &PluginArgs,
        mut state: Pin<&mut OwnedCallbackRuntimeState>,
    ) -> Result<OwnedCallbackRegistrationMask, OwnedCallbackRegistrationError> {
        let capabilities = self
            .required_capabilities(args)
            .map_err(live_callback_registration_error)?;
        let fingerprint = if args.fingerprint().is_on() {
            Some(PluginFingerprintSampling::resolve().ok_or_else(|| {
                live_callback_registration_error(
                    LiveVcpuTimeCallbackError::FingerprintCapabilityUnavailable,
                )
            })?)
        } else {
            None
        };
        let callback_state = state
            .as_mut()
            .prepare_live_vcpu_time_state(
                self.execution_model.smp_vcpus(),
                args.slot(),
                args.fault_node_hash(),
                capabilities.icount_raw,
                capabilities.force_vcpu_exit,
                capabilities.force_vcpu_tb_exit,
                capabilities.request_vmstop,
                capabilities.preemption_injector,
                (capabilities.icount_raw)(),
                capabilities.exact_deadline,
                capabilities.queued_idle_advance,
                capabilities.virtual_timer_witness,
                capabilities.idle_wake_wait,
                capabilities.network_rx,
                args.network_tx_next_seq(),
                args.ninep_next_request_id(),
                args.storage_history_limits(),
                args.process_generation(),
                capabilities.fault_commands,
                fingerprint,
            )
            .map_err(live_callback_registration_error)?;
        LIVE_VCPU_TIME_STATE
            .compare_exchange(
                std::ptr::null_mut(),
                callback_state,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_existing| {
                live_callback_registration_error(
                    LiveVcpuTimeCallbackError::CallbackStateAlreadyPublished,
                )
            })?;

        (capabilities.register_vcpu_idle_resume)(
            Some(crucible_qemu_plugin_live_vcpu_idle_cb),
            Some(crucible_qemu_plugin_live_vcpu_resume_cb),
            callback_state.cast(),
        );
        (capabilities.register_control_boundary)(
            Some(crucible_qemu_plugin_live_control_boundary_cb),
            callback_state.cast(),
        );
        if let Some(register_control_boundary_needed) =
            capabilities.register_control_boundary_needed
        {
            register_control_boundary_needed(
                Some(crucible_qemu_plugin_live_control_boundary_needed_cb),
                callback_state.cast(),
            );
        }
        (capabilities.register_sim_shmem_dispatch)(
            Some(crucible_qemu_plugin_live_publish_icount_cb),
            Some(crucible_qemu_plugin_live_max_advance_icount_cb),
            Some(crucible_qemu_plugin_live_logical_ceiling_cb),
            callback_state.cast(),
        );
        (capabilities.register_sim_shmem_settlement)(
            Some(settlement::crucible_qemu_plugin_live_publish_settled_cb),
            Some(settlement::crucible_qemu_plugin_live_exact_event_tick_cb),
            callback_state.cast(),
        );
        let completion_status = (capabilities.register_time_advance_cb)(
            Some(crucible_qemu_plugin_live_time_advance_completion_cb),
            callback_state.cast(),
        );
        if completion_status != 0 {
            return Err(live_callback_registration_error(
                LiveVcpuTimeCallbackError::TimeAdvanceCompletionRegistrationRejected {
                    status: completion_status,
                },
            ));
        }
        (capabilities.register_net_tx)(
            Some(crucible_qemu_plugin_live_network_tx_cb),
            callback_state.cast(),
        );
        (capabilities.register_block)(
            Some(devices::crucible_qemu_plugin_live_block_submit_cb),
            Some(devices::crucible_qemu_plugin_live_block_poll_cb),
            callback_state.cast(),
        );
        (capabilities.register_block_event)(
            Some(devices::crucible_qemu_plugin_live_block_event_poll_cb),
            Some(devices::crucible_qemu_plugin_live_block_event_commit_cb),
            Some(devices::crucible_qemu_plugin_live_block_transport_save_cb),
            Some(devices::crucible_qemu_plugin_live_block_transport_restore_cb),
            callback_state.cast(),
        );
        (capabilities.register_block_wait)(
            Some(crucible_qemu_plugin_live_block_wait_cb),
            callback_state.cast(),
        );
        (capabilities.register_ninep)(
            Some(devices::crucible_qemu_plugin_live_ninep_burst_start_cb),
            Some(devices::crucible_qemu_plugin_live_ninep_submit_cb),
            Some(devices::crucible_qemu_plugin_live_ninep_poll_cb),
            Some(devices::crucible_qemu_plugin_live_ninep_burst_done_cb),
            callback_state.cast(),
        );
        (capabilities.register_accelerator)(
            Some(devices::crucible_qemu_plugin_live_accelerator_submit_cb),
            Some(devices::crucible_qemu_plugin_live_accelerator_poll_cb),
            Some(devices::crucible_qemu_plugin_live_accelerator_wait_cb),
            Some(devices::crucible_qemu_plugin_live_accelerator_restore_begin_cb),
            Some(devices::crucible_qemu_plugin_live_accelerator_restore_cb),
            Some(devices::crucible_qemu_plugin_live_accelerator_restore_commit_cb),
            Some(devices::crucible_qemu_plugin_live_accelerator_restore_abort_cb),
            Some(devices::crucible_qemu_plugin_live_accelerator_cancel_cb),
            callback_state.cast(),
        );
        let mut mask = OwnedCallbackRegistrationMask::base_required();
        let mut vcpu_init_callback: crate::QemuVcpuSimpleCbFn =
            crucible_qemu_plugin_live_vcpu_init_cb;
        if let Some(whitebox_apis) = capabilities.whitebox {
            let whitebox_state = state
                .as_mut()
                .prepare_live_whitebox_state(
                    whitebox_apis,
                    args,
                    self.target_architecture,
                    self.execution_model.smp_vcpus(),
                    capabilities.request_shutdown,
                )
                .map_err(|source| {
                    live_callback_registration_error(LiveVcpuTimeCallbackError::WhiteboxCallback {
                        message: source.to_string(),
                    })
                })?;
            whitebox_state
                .register(self.plugin_id, !args.coverage().is_on())
                .map_err(|source| {
                    live_callback_registration_error(LiveVcpuTimeCallbackError::WhiteboxCallback {
                        message: source.to_string(),
                    })
                })?;
            vcpu_init_callback = crucible_qemu_plugin_live_vcpu_and_whitebox_init_cb;
            mask = mask.with_whitebox();
        }
        (capabilities.register_vcpu_init)(
            self.plugin_id,
            vcpu_init_callback,
            callback_state.cast(),
        );
        Ok(mask)
    }
}

#[derive(Clone, Copy)]
pub(super) struct RequiredLiveVcpuTimeCapabilities {
    icount_raw: QemuIcountRawFn,
    force_vcpu_exit: QemuForceVcpuExitFn,
    force_vcpu_tb_exit: Option<crate::QemuForceVcpuTbExitFn>,
    idle_wake_wait: QemuIdleWakeWait,
    request_vmstop: crate::QemuRequestVmstopFn,
    preemption_injector: PluginPreemptionInjector,
    exact_deadline: ExactDeadlineReader,
    queued_idle_advance: QueuedIdleAdvance,
    virtual_timer_witness: crate::QemuVirtualTimerWitness,
    register_vcpu_init: QemuRegisterVcpuInitCbFn,
    register_vcpu_idle_resume: QemuRegisterVcpuIdleResumeCbFn,
    register_control_boundary: QemuRegisterControlBoundaryCbFn,
    register_control_boundary_needed: Option<QemuRegisterControlBoundaryNeededCbFn>,
    register_sim_shmem_dispatch: QemuRegisterSimShmemDispatchCbFn,
    register_sim_shmem_settlement: QemuRegisterSimShmemSettlementCbFn,
    register_time_advance_cb: QemuRegisterTimeAdvanceCbFn,
    register_net_tx: QemuRegisterNetTxCbFn,
    network_rx: QemuCanonicalNetworkRx,
    register_block: QemuRegisterBlkCbFn,
    register_block_event: QemuRegisterBlkEventCbFn,
    register_block_wait: QemuRegisterBlkWaitCbFn,
    register_ninep: QemuRegisterNinePCbFn,
    register_accelerator: crate::QemuRegisterAcceleratorCbFn,
    fault_commands: QemuFaultCommandApis,
    request_shutdown: crate::QemuRequestShutdownFn,
    whitebox: Option<LiveWhiteboxApis>,
}
