//! `QuantumLoop` delegation for the production VM lifecycle.

use super::checkpoint_store::{
    PersistExactCheckpointError, prepare_exact_checkpoint_set_replacing_with_boundary,
    stage_open_checkpoint_artifact_chunks_with_sha256_and_boundary,
    stage_sparse_checkpoint_artifact_chunks_with_boundary,
};
use super::*;

mod attempt_boundary;
mod checkpoint_capture;
mod debug_policy;
mod diagnostics;
mod exact_capture;
mod host_concurrent;
mod lifecycle;
mod live_network_preselection;
mod signal_fault_boundary;
mod signal_fault_campaign;
mod terminal_lifecycle;
mod trait_impl;
use attempt_boundary::{attempt_boundary_scheduler_error, combine_attempt_quantum_boundary};
pub(super) use checkpoint_capture::ExactCheckpointPublicationState;
use checkpoint_capture::{
    ExactCaptureDisposition, ExactCheckpointTransactionError, PendingExactCapture,
    PendingExactCheckpointCandidate, PreparedExactCheckpointTarget,
    combine_exact_checkpoint_transaction, exact_ram_capture_kind_for_parent,
    prepare_exact_checkpoint_targets, retained_exact_ram_parent_for_committed,
};
use crucible_engine::BackendRngEvidence;
use debug_policy::private_gateway_listener_request;
#[cfg(test)]
use debug_policy::trusted_debug_listener;
use host_concurrent::merge_host_concurrent_outcomes;
pub(super) use signal_fault_boundary::{
    collect_coupled_volatile_cache_loss_actions, coupled_volatile_cache_loss_evidence,
    coupled_volatile_cache_loss_target_node, select_coupled_volatile_cache_loss_sequences,
    sync_node_fault_time_offset,
};
pub(super) const DEFAULT_PRODUCTION_QEMU_HOST_WORKERS: usize = 64;

pub(super) struct PendingHeldHostOutcomes {
    pub(super) released_configuration: Configuration,
    pub(super) outcomes: Vec<QuantumOutcome>,
    pub(super) publication_started: bool,
}

pub(super) struct PendingLiveNetworkPrefix {
    decisions: Vec<Decision>,
    appends: Vec<SchedulerEventLogAppend>,
    pub(super) discoveries: Vec<crucible_engine::campaign::ChoiceDiscovery>,
    signal_fault_frontier_start: usize,
    quantum_start_frontier: VirtualTime,
}

#[cfg(test)]
impl PendingLiveNetworkPrefix {
    pub(super) fn empty_for_test(signal_fault_frontier_start: usize) -> Self {
        Self {
            decisions: Vec::new(),
            appends: Vec::new(),
            discoveries: Vec::new(),
            signal_fault_frontier_start,
            quantum_start_frontier: VirtualTime::default(),
        }
    }
}
pub(in crate::vm_lifecycle) use lifecycle::map_journal_limit;
pub(super) use lifecycle::{
    DurableRunStateError, LifecycleStatePersistence, PRODUCTION_RUN_STATE_FILE,
    decode_prior_run_state_with_max_bytes, decode_run_json_bounded, persist_run_state_atomic,
};
#[cfg(test)]
pub(super) use lifecycle::{
    HARD_RUN_STATE_JSON_BYTES, decode_prior_run_state, validate_recovered_lifecycle_journal,
};
use lifecycle::{
    PreparedLifecyclePrecommit, PreparedLifecycleTerminal, PreparedTerminalReplacement,
    release_restored_generation_after_scheduler_publication, select_preowned_terminal_generation,
};

fn validate_terminal_v9_checkpoint(
    checkpoint: &ProductionVmExactCheckpointSet,
    configuration: &Configuration,
    precommit: &Checkpoint,
    terminal_nodes: &BTreeSet<NodeId>,
) -> Result<(), SchedulerError> {
    if &checkpoint.configuration != configuration
        || precommit.configuration != configuration.id()
        || checkpoint.scheduler.frontier() != precommit.virtual_time
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from(
                "terminal v9 checkpoint differs from the precommit scheduler boundary",
            ),
        });
    }
    for node in terminal_nodes {
        let target =
            checkpoint
                .targets
                .get(node)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!("terminal v9 checkpoint has no target for `{}`", node.name),
                })?;
        let expected_counter = precommit
            .node_icounts
            .get(node)
            .map(|counter| counter.retired);
        if target.snapshot.checkpoint().id != precommit.id
            || Some(target.counter) != expected_counter
            || target.scheduler_time != precommit.virtual_time
        {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "terminal v9 target for `{}` differs from the precommit boundary",
                    node.name
                ),
            });
        }
    }
    Ok(())
}

impl ProductionVmLifecycleLoop {
    fn drive_quantum_runtime(
        &mut self,
        mut request: QuantumRequest,
    ) -> Result<QuantumOutcome, SchedulerError> {
        // These are already completed physical RUNs, not another scheduler RUN.
        // Publish them before any boundary mutation or new control admission.
        if let Some(pending) = &self.transients.pending_held_host_outcomes {
            if pending.publication_started {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "held peer publication failed after effects; retirement is required",
                    ),
                });
            }
            if request.configuration != pending.released_configuration
                || !request.control.is_empty()
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "held peer publication changed its released parent or control",
                    ),
                });
            }
            self.authority
                .node_launcher
                .check_operational_boundary()
                .map_err(|error| {
                    attempt_boundary_scheduler_error("publish retained physical outcomes", error)
                })?;
            let outcomes = pending.outcomes.clone();
            if let Some(pending) = &mut self.transients.pending_held_host_outcomes {
                pending.publication_started = true;
            }
            let operation = (|| {
                let quantum_start_frontier = self.authority.inner.loop_impl().frontier();
                let outcome = merge_host_concurrent_outcomes(outcomes)?;
                let prefix = PendingLiveNetworkPrefix {
                    decisions: Vec::new(),
                    appends: Vec::new(),
                    discoveries: Vec::new(),
                    signal_fault_frontier_start: self
                        .authority
                        .inner
                        .loop_impl()
                        .search_frontiers_len(),
                    quantum_start_frontier,
                };
                if self.authority.inner.live_network_preselection().is_some() {
                    self.transients.pending_live_network_prefix = Some(prefix);
                    self.capture_debug_runtime_evidence()?;
                    Ok(outcome)
                } else {
                    self.finish_quantum_after_backend(outcome, prefix)
                }
            })();
            let boundary = self.authority.node_launcher.check_operational_boundary();
            diagnostics::observe_owned_node_diagnostics(&mut self.authority.node_leases);
            let result = combine_attempt_quantum_boundary(operation, boundary);
            if result.is_ok() {
                self.transients.pending_held_host_outcomes.take();
            }
            return result;
        }
        if self.authority.inner.selected_live_network_preselection() {
            if request.configuration != *self.authority.inner.loop_impl().configuration()
                || !request.control.is_empty()
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "selected network replay continuation changed its exact parent",
                    ),
                });
            }
            return self.settle_live_network_preselection();
        }
        self.authority
            .node_launcher
            .begin_execution_quantum()
            .map_err(|error| {
                attempt_boundary_scheduler_error(
                    "admit production attempt scheduler quantum",
                    error,
                )
            })?;
        let operation = (|| {
            self.reconcile_indeterminate_debug_ownership()?;
            let signal_fault_frontier_start =
                self.authority.inner.loop_impl().search_frontiers_len();
            let quantum_start_frontier = self.authority.inner.loop_impl().frontier();
            let mut pre_quantum_appends = Vec::new();
            if let Some(append) = self.settle_genesis_entrypoints()? {
                pre_quantum_appends.push(append);
            }
            let fault_append = self.evaluate_signal_fault_boundary()?;
            if !fault_append.entries.is_empty() {
                pre_quantum_appends.push(fault_append);
            }
            pre_quantum_appends.extend(self.settle_trigger_graph()?);
            let network_settlement = self
                .authority
                .inner
                .settle_pending_network_outputs_at_current_frontier()?;
            let reserved_network_outcome = network_settlement.reservation().cloned();
            let (mut pre_quantum_decisions, settled_configuration, network_appends) =
                network_settlement.into_parts();
            if let Some(mut outcome) = reserved_network_outcome {
                if self.authority.inner.choice_free_parallel_boot() {
                    self.authority.inner.abort_live_network_preselection();
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "choice-free parallel boot reached a queued network choice before readiness",
                        ),
                    });
                }
                if settled_configuration.as_ref() != Some(&outcome.configuration)
                    || pre_quantum_decisions != outcome.decisions
                {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "queued network reservation disagrees with its settled prefix",
                        ),
                    });
                }
                let pending_search_choices = self
                    .arena
                    .fault_runtime
                    .lock()
                    .map_err(|_| SchedulerError::BoundaryViolation {
                        message: String::from("production fault runtime lock is poisoned"),
                    })?
                    .drain_search_choices();
                self.authority
                    .inner
                    .loop_impl_mut()
                    .record_pending_signal_fault_search_frontiers(pending_search_choices)?;
                let mut discoveries = self.signal_fault_campaign_discoveries_in_window_since(
                    signal_fault_frontier_start,
                    quantum_start_frontier,
                )?;
                outcome
                    .discovered_choices
                    .splice(0..0, discoveries.iter().cloned());
                self.transients.pending_live_network_prefix = Some(PendingLiveNetworkPrefix {
                    decisions: Vec::new(),
                    appends: pre_quantum_appends.clone(),
                    discoveries: std::mem::take(&mut discoveries),
                    signal_fault_frontier_start: self
                        .authority
                        .inner
                        .loop_impl()
                        .search_frontiers_len(),
                    quantum_start_frontier: self.authority.inner.loop_impl().frontier(),
                });
                prepend_event_log_appends(&mut outcome, pre_quantum_appends);
                outcome.scheduler_quiescence = Some(self.authority.inner.loop_impl().quiescence()?);
                self.capture_debug_runtime_evidence()?;
                return Ok(outcome);
            }
            pre_quantum_appends.extend(network_appends);
            if let Some(configuration) = settled_configuration {
                request.configuration = configuration;
            }
            if request.configuration != *self.authority.inner.loop_impl().configuration() {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "quantum request configuration is not the scheduler frontier",
                    ),
                });
            }
            let boundary_search_choices = self
                .arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?
                .drain_search_choices();
            self.authority
                .inner
                .loop_impl_mut()
                .record_pending_signal_fault_search_frontiers(boundary_search_choices)?;
            let live_signal_fault_discoveries = self
                .signal_fault_campaign_discoveries_in_window_since(
                    signal_fault_frontier_start,
                    quantum_start_frontier,
                )?;
            let replaying_current_signal_fault_branch = self
                .arena
                .signal_fault_branches
                .front()
                .is_some_and(|branch| {
                    branch.parent() == self.authority.inner.loop_impl().configuration()
                        && branch.frontier() == self.authority.inner.loop_impl().frontier()
                });
            if !live_signal_fault_discoveries.is_empty() && !replaying_current_signal_fault_branch {
                let scheduler = self.authority.inner.loop_impl();
                let mut outcome = QuantumOutcome {
                    configuration: scheduler.configuration().clone(),
                    frontier: scheduler.frontier(),
                    advanced_node: None,
                    resolved_events: Vec::new(),
                    decisions: pre_quantum_decisions,
                    discovered_choices: live_signal_fault_discoveries,
                    event_log_entries: Vec::new(),
                    event_log_segment_bytes: Vec::new(),
                    event_log_segment_text: String::new(),
                    event_log_segment_hash: None,
                    event_log_offset: scheduler.event_log_offset(),
                    scheduler_quiescence: Some(scheduler.quiescence()?),
                };
                prepend_event_log_appends(&mut outcome, pre_quantum_appends);
                self.capture_debug_runtime_evidence()?;
                return Ok(outcome);
            }
            if self.terminal_stop_ready() {
                let scheduler = self.authority.inner.loop_impl();
                let mut outcome = QuantumOutcome {
                    configuration: scheduler.configuration().clone(),
                    frontier: scheduler.frontier(),
                    advanced_node: None,
                    resolved_events: Vec::new(),
                    decisions: Vec::new(),
                    discovered_choices: Vec::new(),
                    event_log_entries: Vec::new(),
                    event_log_segment_bytes: Vec::new(),
                    event_log_segment_text: String::new(),
                    event_log_segment_hash: None,
                    event_log_offset: scheduler.event_log_offset(),
                    scheduler_quiescence: Some(scheduler.quiescence()?),
                };
                prepend_event_log_appends(&mut outcome, pre_quantum_appends);
                self.append_live_signal_fault_campaign_discoveries(
                    signal_fault_frontier_start,
                    quantum_start_frontier,
                    &mut outcome,
                )?;
                self.capture_debug_runtime_evidence()?;
                return Ok(outcome);
            }
            if self.arena.branch.as_ref().is_some_and(|branch| {
                branch.base == request.configuration && !request.control.is_empty()
            }) {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "branch-prefix admission cannot discard simultaneous control",
                    ),
                });
            }
            if self
                .arena
                .signal_fault_branches
                .front()
                .is_some_and(|branch| {
                    branch.parent() == &request.configuration && !request.control.is_empty()
                })
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "signal-fault branch admission cannot discard simultaneous control",
                    ),
                });
            }
            if !request.control.is_empty() {
                let mut node_times = BTreeMap::new();
                for node in self.inputs.source.world().vm_nodes() {
                    if self.authority.inner.backend().node_now(&node.id).is_err() {
                        continue;
                    }
                    let at = self
                        .authority
                        .inner
                        .loop_impl()
                        .scheduler_time_for_node(&node.id)?;
                    node_times.insert(node.id.clone(), at);
                }
                Arc::make_mut(&mut self.arena.recorded_controls).push(
                    ProductionVmRecordedControl {
                        configuration: request.configuration.clone(),
                        node_times,
                        control: request.control.clone(),
                    },
                );
            }
            if let Some(branch) = self.arena.signal_fault_branches.front().cloned() {
                let frontier = self.authority.inner.loop_impl().frontier();
                if frontier > branch.frontier() {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "signal-fault branch frontier {} was passed at {}",
                            branch.frontier().ticks,
                            frontier.ticks
                        ),
                    });
                }
                if frontier == branch.frontier() && request.configuration != *branch.parent() {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "signal-fault branch reached frontier {} with configuration {}, expected {}",
                            frontier.ticks,
                            request.configuration.id().to_hex(),
                            branch.parent().id().to_hex(),
                        ),
                    });
                }
                if frontier == branch.frontier() && request.configuration == *branch.parent() {
                    if !request.control.is_empty() {
                        return Err(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "signal-fault branch admission cannot discard simultaneous control",
                            ),
                        });
                    }
                    self.authenticate_signal_fault_campaign_branch(&branch)?;
                    let branch_decisions = branch.decisions().to_vec();
                    let (configuration, append) = self
                        .authority
                        .inner
                        .loop_impl_mut()
                        .append_signal_fault_campaign_branch(&branch)?;
                    let consumed = self.arena.signal_fault_branches.pop_front();
                    if consumed.as_ref() != Some(&branch) {
                        return Err(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "signal-fault branch queue changed during exact injection",
                            ),
                        });
                    }
                    if let Some(next) = self.arena.signal_fault_branches.front() {
                        self.authority
                            .inner
                            .loop_impl_mut()
                            .set_branch_frontier_cap(next.frontier())?;
                    } else {
                        self.authority
                            .inner
                            .loop_impl_mut()
                            .clear_branch_frontier_cap();
                    }
                    let frontier = self.authority.inner.loop_impl().frontier();
                    let scheduler_quiescence = Some(self.authority.inner.loop_impl().quiescence()?);
                    let mut decisions = pre_quantum_decisions;
                    decisions.extend(branch_decisions);
                    let mut outcome = QuantumOutcome {
                        configuration,
                        frontier,
                        advanced_node: None,
                        resolved_events: Vec::new(),
                        decisions,
                        discovered_choices: Vec::new(),
                        event_log_entries: append.entries,
                        event_log_segment_bytes: append.segment_bytes,
                        event_log_segment_text: append.segment_text,
                        event_log_segment_hash: append.segment_hash,
                        event_log_offset: append.offset,
                        scheduler_quiescence,
                    };
                    prepend_event_log_appends(&mut outcome, pre_quantum_appends);
                    for append in self.settle_trigger_graph()? {
                        merge_event_log_append(&mut outcome, append);
                    }
                    self.append_live_signal_fault_campaign_discoveries(
                        signal_fault_frontier_start,
                        quantum_start_frontier,
                        &mut outcome,
                    )?;
                    self.capture_debug_runtime_evidence()?;
                    return Ok(outcome);
                }
                if request.configuration.schedule.len() > branch.parent().schedule.len()
                    || (request.configuration.schedule.len() == branch.parent().schedule.len()
                        && request.configuration != *branch.parent())
                {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "signal-fault replay bypassed parent configuration {}",
                            branch.parent().id().to_hex()
                        ),
                    });
                }
            }
            if let Some(branch) = self.arena.branch.as_ref() {
                let frontier = self.authority.inner.loop_impl().frontier();
                if frontier > branch.frontier {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "production branch frontier {} was passed at {}",
                            branch.frontier.ticks, frontier.ticks
                        ),
                    });
                }
                if frontier == branch.frontier && request.configuration != branch.base {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "production branch reached frontier {} with configuration {}, expected {}",
                            frontier.ticks,
                            request.configuration.id().to_hex(),
                            branch.base.id().to_hex(),
                        ),
                    });
                }
                if frontier == branch.frontier && request.configuration == branch.base {
                    if !request.control.is_empty() {
                        return Err(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "branch-prefix admission cannot discard simultaneous control",
                            ),
                        });
                    }
                    let configuration = self.authority.inner.loop_impl().configuration().clone();
                    let append = self
                        .authority
                        .inner
                        .loop_impl_mut()
                        .append_branch_boundary()?;
                    if let Some(seed) = branch.seed {
                        self.authority
                            .inner
                            .loop_impl_mut()
                            .reseed_future_decisions(seed)?;
                    }
                    self.arena.branch = self.arena.continuation_branches.pop_front();
                    if let Some(next) = &self.arena.branch {
                        self.authority
                            .inner
                            .loop_impl_mut()
                            .set_branch_frontier_cap(next.frontier)?;
                    } else {
                        self.authority
                            .inner
                            .loop_impl_mut()
                            .clear_branch_frontier_cap();
                    }
                    let frontier = self.authority.inner.loop_impl().frontier();
                    let scheduler_quiescence = Some(self.authority.inner.loop_impl().quiescence()?);
                    let decisions = pre_quantum_decisions;
                    let mut outcome = QuantumOutcome {
                        configuration,
                        frontier,
                        advanced_node: None,
                        resolved_events: Vec::new(),
                        decisions,
                        discovered_choices: Vec::new(),
                        event_log_entries: append.entries,
                        event_log_segment_bytes: append.segment_bytes,
                        event_log_segment_text: append.segment_text,
                        event_log_segment_hash: append.segment_hash,
                        event_log_offset: append.offset,
                        scheduler_quiescence,
                    };
                    prepend_event_log_appends(&mut outcome, pre_quantum_appends);
                    for append in self.settle_trigger_graph()? {
                        merge_event_log_append(&mut outcome, append);
                    }
                    self.append_live_signal_fault_campaign_discoveries(
                        signal_fault_frontier_start,
                        quantum_start_frontier,
                        &mut outcome,
                    )?;
                    self.capture_debug_runtime_evidence()?;
                    return Ok(outcome);
                }
                if request.configuration.schedule.len() > branch.base.schedule.len()
                    || (request.configuration.schedule.len() == branch.base.schedule.len()
                        && request.configuration != branch.base)
                {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "branch-prefix replay bypassed base configuration {}",
                            branch.base.id().to_hex()
                        ),
                    });
                }
            }
            let shared_fault_coordinators =
                construction::shared_multi_node_fault_coordinators_active(
                    self.authority.inner.backend().len(),
                    &self.inputs.block_bindings,
                    &self.inputs.ninep_bindings,
                    &self.arena.node_service_states,
                    self.inputs.source.world().fault_topology(),
                );
            let effective_max_host_workers = if shared_fault_coordinators {
                // Cross-node block/9p coordinators and storage arrays share
                // mutex-guarded fault runtime, cursor, journal, and device state.
                // Serializing host workers in canonical node order eliminates
                // OS-thread lock-arrival races.
                1
            } else {
                self.authority
                    .inner
                    .backend()
                    .len()
                    .min(self.inputs.config.maximum_host_workers)
                    .max(1)
            };
            // Dispatch one node RUN per quantum when shared multi-node fault
            // coordinators or an active signal fault plan are present, or when
            // host workers are serialized with selectables active, so verify
            // and replay execute identical per-node signal boundaries without
            // outrunning siblings or leaving unpublished held_runs.
            let signal_plan_active = !self
                .inputs
                .source
                .plan()
                .fault_signals()
                .programs()
                .is_empty();
            let serial_dispatch = shared_fault_coordinators
                || signal_plan_active
                || (effective_max_host_workers == 1
                    && !self.inputs.source.selectables().declarations().is_empty());
            self.authority
                .inner
                .set_serial_run_dispatch(serial_dispatch);
            let concurrent = crucible_session::drive_engine_concurrent_quantum(
                &mut self.authority.inner,
                request,
                effective_max_host_workers,
            )?;
            let mut outcome = merge_host_concurrent_outcomes(concurrent.outcomes)?;
            if self.authority.inner.live_network_preselection().is_some() {
                self.transients.pending_live_network_prefix = Some(PendingLiveNetworkPrefix {
                    decisions: pre_quantum_decisions.clone(),
                    appends: pre_quantum_appends.clone(),
                    discoveries: Vec::new(),
                    signal_fault_frontier_start,
                    quantum_start_frontier,
                });
                pre_quantum_decisions.extend(std::mem::take(&mut outcome.decisions));
                outcome.decisions = pre_quantum_decisions;
                prepend_event_log_appends(&mut outcome, pre_quantum_appends);
                self.capture_debug_runtime_evidence()?;
                return Ok(outcome);
            }
            self.finish_quantum_after_backend(
                outcome,
                PendingLiveNetworkPrefix {
                    decisions: pre_quantum_decisions,
                    appends: pre_quantum_appends,
                    discoveries: Vec::new(),
                    signal_fault_frontier_start,
                    quantum_start_frontier,
                },
            )
        })();
        let boundary = self.authority.node_launcher.check_operational_boundary();
        diagnostics::observe_owned_node_diagnostics(&mut self.authority.node_leases);
        if operation.is_err() || boundary.is_err() {
            if self.authority.inner.live_network_preselection().is_some() {
                self.authority.inner.abort_live_network_preselection();
                self.transients.pending_live_network_prefix.take();
            }
            self.transients.storage_choice_pause.clear_pending();
        }
        combine_attempt_quantum_boundary(operation, boundary)
    }
}

#[cfg(test)]
#[path = "quantum_loop/tests.rs"]
mod tests;
