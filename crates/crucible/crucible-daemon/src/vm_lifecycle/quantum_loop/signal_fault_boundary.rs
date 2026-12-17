//! Signal-fault boundary evaluation and lifecycle work application.

use super::*;

/// Returns the targeted node ID when `action` is an `Apply` lifecycle action
/// (`PowerCycle`, `Crash`, or `PowerOff`) with `coupled_volatile_cache_loss = true`.
pub(in crate::vm_lifecycle) fn coupled_volatile_cache_loss_target_node(
    action: &crucible_engine::model::ResolvedBindingAction,
) -> Option<&crucible_engine::model::FaultObjectId> {
    if action.kind != crucible_engine::model::BindingActionKind::Apply {
        return None;
    }
    let crucible_engine::model::EffectSpecification::Node(
        crucible_engine::model::NodeEffectSpecification::Lifecycle {
            transition:
                crucible_engine::model::NodeLifecycleTransition::PowerCycle
                | crucible_engine::model::NodeLifecycleTransition::Crash
                | crucible_engine::model::NodeLifecycleTransition::PowerOff,
            coupled_volatile_cache_loss: true,
            ..
        },
    ) = action.effect.specification()
    else {
        return None;
    };
    let crucible_engine::model::ResolvedFaultTarget::Node { node } = &action.target else {
        return None;
    };
    Some(node)
}

/// Collects every boundary lifecycle action that requires atomic coupled
/// volatile-cache loss on the target node's attached block devices.
pub(in crate::vm_lifecycle) fn collect_coupled_volatile_cache_loss_actions(
    actions: &[crucible_engine::model::ResolvedBindingAction],
) -> Vec<crucible_engine::model::ResolvedBindingAction> {
    actions
        .iter()
        .filter(|action| coupled_volatile_cache_loss_target_node(action).is_some())
        .cloned()
        .collect()
}

/// Selects all uncommitted volatile block-cache sequences eligible for
/// power-loss discard (all non-power-loss-protected volatile entries).
pub(in crate::vm_lifecycle) fn select_coupled_volatile_cache_loss_sequences(
    state: &crucible_device::block::BlockFaultState,
) -> Vec<u64> {
    state
        .volatile_entries()
        .iter()
        .filter_map(|(sequence, entry)| (!entry.power_loss_protected).then_some(*sequence))
        .collect()
}

/// Computes canonical observation evidence for a coupled lifecycle volatile-cache loss.
pub(in crate::vm_lifecycle) fn coupled_volatile_cache_loss_evidence(
    action: &crucible_engine::model::ResolvedBindingAction,
    target: &crucible_engine::model::ResolvedFaultTarget,
    entry_set_digest: [u8; 32],
    selected_sequences: &[u64],
    durable_frontier_before: u64,
    durable_frontier_after: u64,
) -> ContentHash {
    let material = format!(
        "action={};entry_set={};selected={selected_sequences:?};before={durable_frontier_before};after={durable_frontier_after};target={target:?}",
        action.committed_state_id().to_hex(),
        ContentHash {
            bytes: entry_set_digest,
        }
        .to_hex(),
    );
    ContentHash::from_canonical_material("crucible.coupled-volatile-cache-loss.v1", &material)
}

/// Atomically discards uncommitted non-protected volatile cache entries on
/// `device` when `actions` contains a coupled `PowerCycle` / `Crash` / `PowerOff`
/// action targeting `node`.
///
/// # Errors
///
/// Returns [`crucible_device::DeviceError`] if volatile-cache discard fails on
/// the block device; the device state remains unchanged on error.
#[cfg(test)]
pub(in crate::vm_lifecycle) fn apply_coupled_volatile_cache_loss_to_block_device(
    device: &mut crucible_device::block::BlockDevice,
    node: &NodeId,
    actions: &[crucible_engine::model::ResolvedBindingAction],
) -> Result<Vec<u64>, crucible_device::DeviceError> {
    let has_coupled_cut = actions.iter().any(|action| {
        coupled_volatile_cache_loss_target_node(action)
            .is_some_and(|target_node| target_node.as_str() == node.name)
    });
    if !has_coupled_cut {
        return Ok(Vec::new());
    }
    let selected = select_coupled_volatile_cache_loss_sequences(device.storage_fault_state());
    if selected.is_empty() {
        return Ok(selected);
    }
    device.lose_storage_volatile(&selected)?;
    Ok(selected)
}

/// Updates `node`'s signed physical-minus-virtual fault offset at `coordinate`.
///
/// A halted (powered-off) node's physical QEMU icount stays frozen while the
/// scheduler frontier advances across inactive time, so its fault commands
/// (such as `Boot`) target its retained physical counter rather than its stale
/// pre-power-off linear mapping.
pub(in crate::vm_lifecycle) fn sync_node_fault_time_offset(
    scheduler: &SingleScheduler,
    backend: &mut QemuNodeSet,
    node: &NodeId,
    coordinate: u64,
) {
    let offset = if scheduler.vm_node_activity(node) == Ok(SchedulerNodeActivity::Halted) {
        // A powered-off node's scheduler counter may have been idle-projected
        // ahead of QEMU's actual paused icount. Target the live backend's
        // observed physical boundary so reactivation (`Boot`) matches
        // `QemuNode::fault_command_tick`.
        crucible_engine::SimulationBackend::node_now(backend, node)
            .ok()
            .map(|now| now.ticks)
            .or_else(|| {
                scheduler
                    .scheduler_counter_for_node(node)
                    .ok()
                    .map(|counter| counter.ticks)
            })
            .map(|physical| i128::from(physical) - i128::from(coordinate))
    } else if let Ok(physical_at_coordinate) =
        QuantumLoop::backend_effect_time(scheduler, node, VirtualTime { ticks: coordinate })
    {
        Some(i128::from(physical_at_coordinate.ticks) - i128::from(coordinate))
    } else {
        QuantumLoop::backend_effect_time(scheduler, node, VirtualTime { ticks: 0 })
            .ok()
            .map(|physical_origin| i128::from(physical_origin.ticks))
    };
    if let Some(offset) = offset {
        backend.set_node_fault_time_offset(node.clone(), offset);
    }
}

impl ProductionVmLifecycleLoop {
    /// Evaluates the signal program exactly once in the ordered sequence of
    /// scheduler visits to the current virtual-time coordinate.
    pub(in crate::vm_lifecycle) fn evaluate_signal_fault_boundary(
        &mut self,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let scheduler = self.authority.inner.loop_impl();
        // Evaluate signal-fault boundaries at the conservative global frontier
        // so every active node has reached `coordinate` before node-targeted
        // boundary actions prepare against `fault_command_tick`.
        let coordinate = scheduler.frontier().ticks;
        let fault_coordinate = FaultCoordinate {
            virtual_ticks: coordinate,
            retired_instructions: None,
        };
        let lifecycle_intents = {
            let (_scheduler, backend, interceptor, _pending_outputs) =
                self.authority.inner.network_transaction_parts_mut();
            interceptor.preview_node_lifecycle_intents(fault_coordinate, backend)?
        };
        let (resource_limits, runtime_event_records, runtime_event_log_bytes) =
            {
                let runtime = self.arena.fault_runtime.lock().map_err(|_| {
                    SchedulerError::BoundaryViolation {
                        message: String::from("production fault runtime lock is poisoned"),
                    }
                })?;
                let (event_records, event_log_bytes) = runtime
                    .lifecycle_journal_resource_usage()
                    .map_err(|error| match error {
                    crucible_qemu_host::ProductionFaultRuntimeError::ResourceLimit(error) => {
                        map_journal_limit(error, runtime.resource_limits())
                    }
                    error => SchedulerError::BoundaryViolation {
                        message: format!("measure lifecycle journal resource base: {error}"),
                    },
                })?;
                (runtime.resource_limits(), event_records, event_log_bytes)
            };
        let mut lifecycle_precommit = if lifecycle_intents.is_empty() {
            None
        } else {
            let scheduler_checkpoint =
                self.authority
                    .inner
                    .loop_impl()
                    .checkpoint()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("capture lifecycle scheduler continuation: {error}"),
                    })?;
            Some(self.begin_terminal_lifecycle_intent(
                &lifecycle_intents,
                &scheduler_checkpoint,
                resource_limits,
                runtime_event_records,
                runtime_event_log_bytes,
            )?)
        };
        let (reserved_event_records, reserved_event_log_bytes) =
            lifecycle_precommit.as_ref().map_or((0, 0), |precommit| {
                (
                    precommit.reserved_event_records,
                    precommit.reserved_event_log_bytes,
                )
            });
        let evaluation = {
            let (scheduler, backend, interceptor, pending_outputs) =
                self.authority.inner.network_transaction_parts_mut();
            for node in self.inputs.source.world().vm_nodes() {
                sync_node_fault_time_offset(scheduler, backend, &node.id, coordinate);
            }
            interceptor.evaluate_boundary_with_event_reservation(
                fault_coordinate,
                scheduler,
                backend,
                pending_outputs,
                (reserved_event_records, reserved_event_log_bytes),
            )
        };
        let mut append = match evaluation {
            Ok(append) => append,
            Err(error) if lifecycle_intents.is_empty() => return Err(error),
            Err(error) => {
                if let Ok(mut runtime) = self.arena.fault_runtime.lock() {
                    runtime.poison();
                }
                return Err(self.quarantine_precommit_lifecycle_intent(&lifecycle_intents, error));
            }
        };
        if !lifecycle_intents.is_empty()
            && let Err(error) = self.persist_lifecycle_state()
        {
            if let Ok(mut runtime) = self.arena.fault_runtime.lock() {
                runtime.poison();
            }
            return Err(self.quarantine_precommit_lifecycle_intent(&lifecycle_intents, error));
        }
        let lifecycle_work = self
            .arena
            .fault_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?
            .take_node_lifecycle_work()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("take production lifecycle work: {error}"),
            })?;
        if let Err(error) = self.authenticate_terminal_lifecycle_intent(
            lifecycle_work.decisions(),
            lifecycle_work.boot_requests(),
        ) {
            self.arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?
                .poison();
            return Err(if lifecycle_intents.is_empty() {
                self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_work.decisions(),
                    lifecycle_work.boot_requests(),
                    error,
                )
            } else {
                self.quarantine_precommit_lifecycle_intent(&lifecycle_intents, error)
            });
        }
        if let Err(error) =
            self.apply_signal_fault_lifecycle_work(&lifecycle_work, lifecycle_precommit.as_mut())
        {
            self.arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?
                .poison();
            return Err(error);
        }
        let fault_runtime = Arc::clone(&self.arena.fault_runtime);
        let mut release_runtime = match fault_runtime.lock() {
            Ok(runtime) => runtime,
            Err(_) => {
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_work.decisions(),
                    lifecycle_work.boot_requests(),
                    SchedulerError::BoundaryViolation {
                        message: String::from("production fault runtime lock is poisoned"),
                    },
                ));
            }
        };
        let lifecycle_release =
            match release_runtime.acknowledge_node_lifecycle_work(lifecycle_work) {
                Ok(release) => release,
                Err(work) => {
                    release_runtime.poison();
                    drop(release_runtime);
                    return Err(self.quarantine_terminal_lifecycle_transaction(
                        work.decisions(),
                        work.boot_requests(),
                        SchedulerError::BoundaryViolation {
                            message: String::from(
                                "acknowledge production lifecycle work: lifecycle owner mismatch",
                            ),
                        },
                    ));
                }
            };
        // Hold this same guard from acknowledgement through release completion.
        // A newly resumed generation can immediately enter a block or 9p
        // coordinator on another host thread; that callback waits here until
        // the barrier is cleared instead of interleaving canonical fault state.
        for decision in lifecycle_release.decisions() {
            let service_state = match decision.effective_transition {
                crucible_engine::model::NodeLifecycleTransition::Crash => {
                    ProductionNodeServiceState::Running
                }
                crucible_engine::model::NodeLifecycleTransition::PowerOff => {
                    ProductionNodeServiceState::PoweredOff
                }
                crucible_engine::model::NodeLifecycleTransition::PermanentFailure => {
                    ProductionNodeServiceState::PermanentlyFailed
                }
                _ => continue,
            };
            if let Err(error) = release_restored_generation_after_scheduler_publication(
                self,
                &decision.node,
                service_state,
            ) {
                release_runtime.poison();
                drop(release_runtime);
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_release.decisions(),
                    lifecycle_release.boot_requests(),
                    error,
                ));
            }
        }
        for node in lifecycle_release.boot_requests() {
            if let Err(error) = release_restored_generation_after_scheduler_publication(
                self,
                node,
                ProductionNodeServiceState::Running,
            ) {
                release_runtime.poison();
                drop(release_runtime);
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_release.decisions(),
                    lifecycle_release.boot_requests(),
                    error,
                ));
            }
        }
        let (lifecycle_at, lifecycle_events, extra_lifecycle_traces) = {
            let scheduler = self.authority.inner.loop_impl();
            let at = scheduler.frontier();
            let events = super::super::runtime::lifecycle_transition_node_state_events(
                lifecycle_release.decisions(),
                lifecycle_release.boot_requests(),
                at,
            );
            // `lifecycle_transition_node_state_events` covers `Crash`,
            // `PermanentFailure`, and `Boot` via `NodeState` observations.
            // Emit `NodeLifecycleObserved` directly for `PowerOff`,
            // `PowerCycle`, and `Reset` transitions so every lifecycle phase
            // reaches formal oracles without duplicating `NodeState` events.
            let extra = if scheduler
                .formal_sink_slot()
                .is_enabled(crucible_engine::TraceChannel::LIFECYCLE)
            {
                lifecycle_release
                    .decisions()
                    .iter()
                    .filter_map(|decision| {
                        let phase = match decision.effective_transition {
                            crucible_engine::model::NodeLifecycleTransition::PowerOff => {
                                "power_off"
                            }
                            crucible_engine::model::NodeLifecycleTransition::PowerCycle => {
                                "power_cycle"
                            }
                            crucible_engine::model::NodeLifecycleTransition::Reset => "restart",
                            _ => return None,
                        };
                        Some((decision.node.name.clone(), phase))
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            (at, events, extra)
        };
        if let Err(release) = release_runtime.complete_node_lifecycle_release(lifecycle_release) {
            release_runtime.poison();
            drop(release_runtime);
            return Err(self.quarantine_terminal_lifecycle_transaction(
                release.decisions(),
                release.boot_requests(),
                SchedulerError::BoundaryViolation {
                    message: String::from(
                        "complete production lifecycle release: lifecycle owner mismatch",
                    ),
                },
            ));
        }
        drop(release_runtime);
        if !extra_lifecycle_traces.is_empty() {
            let sink = self.authority.inner.loop_impl().formal_sink_slot();
            for (node_id, phase) in extra_lifecycle_traces {
                sink.emit(crucible_engine::TraceChannel::LIFECYCLE, || {
                    crucible_engine::FormalTraceEvent::NodeLifecycleObserved {
                        virtual_time_ticks: lifecycle_at.ticks,
                        node_id,
                        phase: phase.to_owned(),
                    }
                });
            }
        }
        if !lifecycle_events.is_empty() {
            self.invalidate_settled_trigger_graph_cache();
            // Stamp black-box NodeState observations at the conservative
            // frontier and close with a monotonic evaluation boundary when the
            // condition prefix is already ahead of frontier.
            let boundary_at = lifecycle_at.max(
                self.authority
                    .inner
                    .loop_impl()
                    .condition_event_log_prefix()
                    .point()
                    .at(),
            );
            let lifecycle_append = self
                .authority
                .inner
                .loop_impl_mut()
                .append_observations_at_boundary(
                    lifecycle_events,
                    boundary_at,
                    crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
                )?;
            append.entries.extend(lifecycle_append.entries);
            append.segment_bytes = lifecycle_append.segment_bytes;
            append.segment_text = lifecycle_append.segment_text;
            append.segment_hash = lifecycle_append.segment_hash;
            append.offset = lifecycle_append.offset;
        }
        Ok(append)
    }

    fn apply_signal_fault_lifecycle_work(
        &mut self,
        lifecycle_work: &crucible_qemu_host::QemuNodeLifecycleWork,
        mut lifecycle_precommit: Option<&mut PreparedLifecyclePrecommit>,
    ) -> Result<(), SchedulerError> {
        let decisions = lifecycle_work.decisions();
        let boot_requests = lifecycle_work.boot_requests();
        let has_lifecycle = !decisions.is_empty();
        let needs_terminal_v9_capture = decisions.iter().any(|decision| {
            matches!(
                decision.effective_transition,
                crucible_engine::model::NodeLifecycleTransition::Crash
                    | crucible_engine::model::NodeLifecycleTransition::PowerOff
            )
        });
        // A mixed Boot/terminal batch must capture the pre-Boot scheduler
        // state recorded in its precommit checkpoint. Other batches retain
        // the existing Boot-before-prepare order.
        if !needs_terminal_v9_capture
            && let Err(error) = self.commit_node_boot_requests(boot_requests)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction(
                decisions,
                boot_requests,
                error,
            ));
        }
        let mut prepared = match self.prepare_terminal_replacements(
            decisions,
            lifecycle_work,
            lifecycle_precommit.as_deref_mut(),
        ) {
            Ok(prepared) => prepared,
            Err(capture_error) => {
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    decisions,
                    boot_requests,
                    capture_error,
                ));
            }
        };
        if needs_terminal_v9_capture
            && let Err(error) = self.commit_node_boot_requests(boot_requests)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                decisions,
                boot_requests,
                &mut prepared,
                error,
            ));
        }
        if has_lifecycle && let Err(error) = self.record_prepared_lifecycle_processes(&mut prepared)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                decisions,
                boot_requests,
                &mut prepared,
                error,
            ));
        }
        if !prepared.is_empty() {
            let precommit = lifecycle_precommit.as_deref_mut().ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: String::from(
                        "terminal lifecycle supervision lost its precommit storage",
                    ),
                }
            })?;
            if let Err(error) = self.supervise_terminal_lifecycle_exits(
                &mut prepared,
                &mut precommit.observed_exit_codes,
            ) {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        for replacement in &prepared {
            if let Err(error) = self
                .authority
                .inner
                .backend()
                .validate_terminal_exits_reaped(std::slice::from_ref(&replacement.decision.node))
            {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        if has_lifecycle
            && let Err(error) =
                self.advance_lifecycle_journal(ProductionLifecycleJournalPhase::ExitsReaped)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                decisions,
                boot_requests,
                &mut prepared,
                error,
            ));
        }
        for replacement in &prepared {
            if let Err(error) =
                self.finish_reaped_node_leases(std::slice::from_ref(&replacement.decision.node))
            {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        if !prepared.is_empty() {
            let precommit = lifecycle_precommit.as_deref_mut().ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: String::from("terminal lifecycle commit lost its precommit storage"),
                }
            })?;
            if let Err(error) = self.commit_terminal_replacements(&mut prepared, precommit) {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        if has_lifecycle
            && let Err(error) = self.retain_completed_lifecycle_exits(
                decisions,
                lifecycle_precommit
                    .as_deref()
                    .map_or(&[], |precommit| precommit.observed_exit_codes.as_slice()),
            )
        {
            return Err(self.quarantine_terminal_lifecycle_transaction(
                decisions,
                boot_requests,
                error,
            ));
        }
        if !has_lifecycle && !self.authority.lifecycle_journal.nodes.is_empty() {
            self.authority.lifecycle_journal.nodes.clear();
            self.authority.lifecycle_journal.phase = ProductionLifecycleJournalPhase::Committed;
            self.persist_lifecycle_state()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crucible_device::block::{
        BaseImage, BlockCompletionDurability, BlockDevice, BlockDiscardSemantics,
        BlockDurabilityConfig, BlockLatency, BlockRequest, BlockStatus,
    };
    use crucible_device::subnode::IoCore;
    use crucible_engine::ContentHash;
    use crucible_engine::model::{
        BindingActionCause, BindingActionKind, EFFECT_SEMANTIC_VERSION, EffectLifetime,
        EffectRequest, EffectSpecification, FaultCoordinate, FaultObjectId, FaultPhase,
        NodeBootPolicy, NodeEffectSpecification, NodeId, NodeLifecycleTransition, NodeStatePolicy,
        ResolvedBindingAction, ResolvedFaultTarget, ResolvedMappingOutput,
    };

    use super::{
        apply_coupled_volatile_cache_loss_to_block_device,
        collect_coupled_volatile_cache_loss_actions, coupled_volatile_cache_loss_target_node,
    };

    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, context: &str) -> T {
        result.unwrap_or_else(|error| panic!("{context}: {error:?}"))
    }

    fn volatile_cache_block_device() -> BlockDevice {
        let core = ok(IoCore::new(0, 16, 16), "valid IoCore");
        let base = BaseImage::new(vec![0u8; 64]);
        let mut device = BlockDevice::new(core, base, BlockLatency::new(10, 10, 10, 10, 0));
        ok(
            device.configure_storage_faults(
                BlockDurabilityConfig {
                    length_bytes: 64,
                    atomic_write_bytes: 1,
                    maximum_request_bytes: 64,
                    discard_granularity_bytes: 0,
                    discard_semantics: BlockDiscardSemantics::DeterministicZero,
                    volatile_cache_bytes: 256,
                    cache_entries: 64,
                    controller_buffer_bytes: 256,
                    controller_entries: 64,
                    persistence_dependencies: 256,
                    retained_versions: 8,
                    completion_durability: BlockCompletionDurability::VolatileCacheAccepted,
                },
                false,
            ),
            "configure volatile-cache durability",
        );
        device
    }

    fn execute_block_request(
        device: &mut BlockDevice,
        request: &BlockRequest,
    ) -> crucible_device::block::BlockResponse {
        let submit_icount = device.core().current_icount();
        ok(
            device.submit(submit_icount, request),
            "submit block request",
        );
        let Some(delivery_icount) = device.next_exact_local_event() else {
            panic!("expected scheduled block completion");
        };
        ok(device.advance_to(delivery_icount), "advance block device");
        let Some(response) = ok(device.next_response(), "decode block response") else {
            panic!("expected completed block response");
        };
        assert_eq!(response.status, BlockStatus::Ok);
        response
    }

    fn prepare_durable_and_dirty_volatile(device: &mut BlockDevice) {
        // Durable write + flush commits `[0xAA; 8]` at offset 0.
        execute_block_request(device, &BlockRequest::write(1, 0, vec![0xAA; 8]));
        execute_block_request(device, &BlockRequest::flush(2));

        // Subsequent un-flushed write places `[0xBB; 8]` into volatile cache only.
        execute_block_request(device, &BlockRequest::write(3, 0, vec![0xBB; 8]));

        // Before power cut, guest reads see the uncommitted volatile cache bytes.
        let pre_cut = execute_block_request(device, &BlockRequest::read(4, 0, 8));
        assert_eq!(pre_cut.data, vec![0xBB; 8]);
        assert!(
            !device.storage_fault_state().volatile_entries().is_empty(),
            "unflushed write must populate volatile cache"
        );
    }

    fn lifecycle_action(
        kind: BindingActionKind,
        node: &str,
        transition: NodeLifecycleTransition,
        coupled_volatile_cache_loss: bool,
    ) -> ResolvedBindingAction {
        let effect = ok(
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Impulse,
                EffectSpecification::Node(NodeEffectSpecification::Lifecycle {
                    transition,
                    downtime_nanos: 0,
                    boot_policy: NodeBootPolicy::Immediate,
                    volatile_state_policy: NodeStatePolicy::Clear,
                    device_state_policy: NodeStatePolicy::DeviceReset,
                    coupled_volatile_cache_loss,
                }),
            ),
            "valid lifecycle effect",
        );
        let mapping_output = Arc::new(ResolvedMappingOutput::Hazard {
            probability_millionths: 1_000_000,
            fired: true,
        });
        let mapped_digest = ContentHash::from_canonical_material(
            "crucible.test.coupled-lifecycle",
            &format!("{node}:{transition:?}:{coupled_volatile_cache_loss}"),
        );
        ResolvedBindingAction {
            kind,
            binding: ok(FaultObjectId::parse("bind-node-lifecycle"), "binding id"),
            target: ResolvedFaultTarget::Node {
                node: ok(FaultObjectId::parse(node), "node id"),
            },
            phase: FaultPhase::Boundary,
            effect: Arc::new(effect),
            mapping_output,
            mapped_digest,
            transition_sequence: 1,
            opportunity: None,
            coordinate: FaultCoordinate {
                virtual_ticks: 4_000,
                retired_instructions: None,
            },
            cause: BindingActionCause::Signal,
            expected_precondition: None,
        }
    }

    #[test]
    fn coupled_power_cycle_atomically_wipes_uncommitted_volatile_cache_to_durable_frontier() {
        let mut device = volatile_cache_block_device();
        prepare_durable_and_dirty_volatile(&mut device);

        let action = lifecycle_action(
            BindingActionKind::Apply,
            "node-a",
            NodeLifecycleTransition::PowerCycle,
            true,
        );
        assert_eq!(
            coupled_volatile_cache_loss_target_node(&action).map(FaultObjectId::as_str),
            Some("node-a")
        );
        assert_eq!(
            collect_coupled_volatile_cache_loss_actions(std::slice::from_ref(&action)).len(),
            1
        );

        let lost = ok(
            apply_coupled_volatile_cache_loss_to_block_device(
                &mut device,
                &NodeId {
                    name: String::from("node-a"),
                },
                &[action],
            ),
            "coupled volatile-cache loss succeeds",
        );
        assert!(!lost.is_empty(), "dirty volatile entry must be discarded");
        assert!(
            device.storage_fault_state().volatile_entries().is_empty(),
            "volatile cache must be empty after coupled power cycle"
        );

        let post_crash = execute_block_request(&mut device, &BlockRequest::read(5, 0, 8));
        assert_eq!(
            post_crash.data,
            vec![0xAA; 8],
            "post-crash read must observe only the durable frontier"
        );
    }

    #[test]
    fn coupled_crash_and_power_off_also_wipe_uncommitted_volatile_cache() {
        for transition in [
            NodeLifecycleTransition::Crash,
            NodeLifecycleTransition::PowerOff,
        ] {
            let mut device = volatile_cache_block_device();
            prepare_durable_and_dirty_volatile(&mut device);

            let action = lifecycle_action(BindingActionKind::Apply, "node-a", transition, true);
            let lost = ok(
                apply_coupled_volatile_cache_loss_to_block_device(
                    &mut device,
                    &NodeId {
                        name: String::from("node-a"),
                    },
                    &[action],
                ),
                "coupled volatile-cache loss succeeds",
            );
            assert!(
                !lost.is_empty(),
                "{transition:?} with coupled cache loss must discard dirty volatile entries"
            );
            assert!(device.storage_fault_state().volatile_entries().is_empty());

            let post_crash = execute_block_request(&mut device, &BlockRequest::read(5, 0, 8));
            assert_eq!(post_crash.data, vec![0xAA; 8]);
        }
    }

    #[test]
    fn uncoupled_power_cycle_preserves_volatile_cache_for_backward_compatibility() {
        let mut device = volatile_cache_block_device();
        prepare_durable_and_dirty_volatile(&mut device);

        let action = lifecycle_action(
            BindingActionKind::Apply,
            "node-a",
            NodeLifecycleTransition::PowerCycle,
            false,
        );
        assert!(coupled_volatile_cache_loss_target_node(&action).is_none());
        assert!(
            collect_coupled_volatile_cache_loss_actions(std::slice::from_ref(&action)).is_empty()
        );

        let lost = ok(
            apply_coupled_volatile_cache_loss_to_block_device(
                &mut device,
                &NodeId {
                    name: String::from("node-a"),
                },
                &[action],
            ),
            "uncoupled power cycle succeeds",
        );
        assert!(lost.is_empty());
        assert!(
            !device.storage_fault_state().volatile_entries().is_empty(),
            "uncoupled power cycle must leave volatile cache untouched"
        );

        let post_cycle = execute_block_request(&mut device, &BlockRequest::read(5, 0, 8));
        assert_eq!(post_cycle.data, vec![0xBB; 8]);
    }

    #[test]
    fn coupled_power_cycle_isolates_peer_nodes_and_ignores_clear_or_noop() {
        let mut device_a = volatile_cache_block_device();
        let mut device_b = volatile_cache_block_device();
        prepare_durable_and_dirty_volatile(&mut device_a);
        prepare_durable_and_dirty_volatile(&mut device_b);

        let coupled_a = lifecycle_action(
            BindingActionKind::Apply,
            "node-a",
            NodeLifecycleTransition::PowerCycle,
            true,
        );
        let clear_b = lifecycle_action(
            BindingActionKind::RemovePersistent,
            "node-b",
            NodeLifecycleTransition::PowerCycle,
            true,
        );
        let noop_b = lifecycle_action(
            BindingActionKind::Apply,
            "node-b",
            NodeLifecycleTransition::NoOp,
            false,
        );
        let actions = vec![coupled_a, clear_b, noop_b];
        assert_eq!(
            collect_coupled_volatile_cache_loss_actions(&actions).len(),
            1
        );

        let lost_a = ok(
            apply_coupled_volatile_cache_loss_to_block_device(
                &mut device_a,
                &NodeId {
                    name: String::from("node-a"),
                },
                &actions,
            ),
            "coupled wipe on node-a succeeds",
        );
        let lost_b = ok(
            apply_coupled_volatile_cache_loss_to_block_device(
                &mut device_b,
                &NodeId {
                    name: String::from("node-b"),
                },
                &actions,
            ),
            "non-targeted node-b succeeds",
        );

        assert!(!lost_a.is_empty());
        assert!(lost_b.is_empty());
        assert!(device_a.storage_fault_state().volatile_entries().is_empty());
        assert!(!device_b.storage_fault_state().volatile_entries().is_empty());

        let read_a = execute_block_request(&mut device_a, &BlockRequest::read(5, 0, 8));
        let read_b = execute_block_request(&mut device_b, &BlockRequest::read(5, 0, 8));
        assert_eq!(read_a.data, vec![0xAA; 8]);
        assert_eq!(read_b.data, vec![0xBB; 8]);
    }
}
