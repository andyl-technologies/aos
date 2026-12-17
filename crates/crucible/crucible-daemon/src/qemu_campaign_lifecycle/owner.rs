//! Runner-owned and driver-visible fresh QEMU attempt lifecycle traits and facades.

use super::*;

/// Runner-owned fresh lifecycle operations hidden from modeled drivers.
///
/// The owner includes shutdown because the campaign runner, rather than the
/// modeled driver, must perform the final event drain and resource teardown.
/// Drivers receive only [`QemuFreshAttemptLifecycle`], which deliberately does
/// not expose this terminal capability.
pub trait QemuFreshAttemptLifecycleOwner {
    /// Enables exact live signal-fault promotion from the current boundary.
    ///
    /// The fresh runner calls this only after the admitted start configuration
    /// has been materialized. Previously retained signal-fault frontiers remain
    /// replay-only evidence and cannot become discoveries retroactively.
    fn enable_signal_fault_campaign_promotion(&mut self);

    /// Installs an exact nonterminal scheduler frontier for this attempt.
    ///
    /// Passing `None` clears the prior attempt's frontier.
    ///
    /// Deterministic fixture lifecycles whose outcomes are already bounded may
    /// accept the frontier without additional work.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the lifecycle cannot install the
    /// frontier without crossing its current scheduler boundary.
    fn set_attempt_stop_frontier(
        &mut self,
        frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError>;

    /// Enables a one-RUN preselection pause for live-network choice attempts.
    fn set_live_network_choice_pause(&mut self, _enabled: bool) {}

    /// Enables pre-commit pauses on un-overridden searchable storage `WRITE`
    /// and `FLUSH` opportunities at their exact device completion tick.
    fn set_live_storage_choice_pause(&mut self, _enabled: bool) {}

    /// Enables concurrent execution until the audited choice-free boot marker.
    fn set_choice_free_parallel_boot(&mut self, _enabled: bool) {}

    /// Returns the exact unresolved network choice at this boundary.
    fn live_network_preselection(&self) -> Option<crucible_engine::LiveNetworkPreselection> {
        None
    }

    /// Returns the exact unresolved pre-commit storage choice at this boundary.
    fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
        None
    }

    /// Commits an exact live-network branch selection while retaining its
    /// physical output suffix for the following replay quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if no matching choice is reserved.
    fn select_live_network_preselection(
        &mut self,
        _selection: SelectionDecision,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("lifecycle has no selectable live-network reservation"),
        })
    }

    /// Resolves a reserved network choice through its default.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no reservation is available.
    fn settle_live_network_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("lifecycle has no live-network preselection"),
        })
    }

    /// Resolves a paused storage choice through its ordinary default outcome.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no storage preselection is pending.
    fn settle_live_storage_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("lifecycle has no live-storage preselection"),
        })
    }

    /// Hands an exact network choice to the observation owner.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no matching reservation is available.
    fn handoff_live_network_preselection(
        &mut self,
        _expected: &crucible_engine::LiveNetworkPreselection,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("lifecycle has no live-network preselection"),
        })
    }

    /// Hands an exact pre-commit storage choice to the observation owner.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no matching storage preselection is pending.
    fn handoff_live_storage_preselection(
        &mut self,
        _expected: &crucible_engine::LiveStoragePreselection,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("lifecycle has no live-storage preselection"),
        })
    }

    /// Advances one scheduler quantum under the attempt resource guard.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the scheduler or guarded backend cannot
    /// complete the exact quantum.
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError>;

    /// Returns the absolute scheduler-quantum coordinate at the current boundary.
    #[must_use]
    fn completed_quanta(&self) -> u64;

    /// Returns the segmented event-log offset retained by the live scheduler.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when this lifecycle cannot expose an exact
    /// replay boundary.
    fn event_log_offset(&self) -> Result<crucible_engine::EventLogOffset, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("lifecycle has no exact event-log offset"),
        })
    }

    /// Observes the terminal verdict without consuming checkpoint ownership.
    #[must_use]
    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict>;

    /// Retains the semantic terminal cause in the exact checkpoint continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when `cause` conflicts with terminal evidence
    /// already retained by the lifecycle.
    fn prepare_terminal_checkpoint(
        &mut self,
        cause: CheckpointTerminalCause,
    ) -> Result<(), SchedulerError>;

    /// Returns whether every live node can enter an exact checkpoint now.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when live-node or host-I/O state cannot be
    /// inspected consistently.
    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError>;

    /// Names why the current boundary cannot enter an exact checkpoint.
    ///
    /// Returns `None` exactly when [`Self::exact_checkpoint_ready`] would
    /// report ready. The default can only report an unnamed refusal.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when live-node or host-I/O state cannot be
    /// inspected consistently.
    fn exact_checkpoint_refusal(
        &mut self,
    ) -> Result<Option<QemuExactCheckpointRefusal>, SchedulerError> {
        Ok(QemuExactCheckpointRefusal::from_ready(
            self.exact_checkpoint_ready()?,
        ))
    }

    /// Reads an exact physical park for a declared campaign phase marker.
    ///
    /// # Errors
    ///
    /// Returns an error when the live VM's physical stop cannot be verified.
    fn parked_campaign_marker(
        &mut self,
        _node: &NodeId,
    ) -> Result<Option<QemuParkedCampaignMarker>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("campaign marker proof is unavailable"),
        })
    }

    /// Releases a parked VM after the atomic environment choice is applied.
    ///
    /// # Errors
    ///
    /// Returns an error when no matching physical marker park exists.
    fn release_parked_campaign_marker(
        &mut self,
        _node: &NodeId,
        _marker: &str,
        _selected: ContentHash,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("campaign marker release is unavailable"),
        })
    }

    /// Authenticates a previously released physical marker on this selected branch.
    ///
    /// # Errors
    ///
    /// Returns an error when the owner cannot inspect its exact release ledger.
    fn campaign_marker_release_committed(
        &self,
        _node: &NodeId,
        _marker: &str,
        _selected: ContentHash,
    ) -> Result<bool, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("campaign marker release proof is unavailable"),
        })
    }

    /// Reports whether adapter-owned network queues are empty at activation.
    ///
    /// # Errors
    ///
    /// Returns an error when network queue state cannot be authenticated.
    fn campaign_network_queues_empty(&self) -> Result<bool, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("campaign network queue proof is unavailable"),
        })
    }

    /// Drains node-qualified guest selectable requests at the paused boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a live node's request stream is malformed
    /// or violates its single-pending-request contract.
    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, SchedulerError>;

    /// Reports whether a canonical committed guest stop awaits explicit release.
    fn has_held_host_stop(&self) -> bool {
        false
    }

    /// Projects a retained guest pause into the shared scheduler clock.
    ///
    /// # Errors
    ///
    /// Returns an error when the pause overflows or its admitted mapping is absent.
    fn pending_selectable_request_time(
        &self,
        pending: &QemuNodeSelectablePendingRequest,
    ) -> Result<VirtualTime, SchedulerError> {
        let ticks = pending
            .pending()
            .trap_tick_ps()
            .checked_add(
                crucible_qemu_protocol::selectable_catalog_plan::SELECTABLE_NATIVE_HANDOFF_TICKS_PS,
            )
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("guest selectable pause boundary overflowed"),
            })?;
        Ok(VirtualTime { ticks })
    }

    /// Applies one exact semantic reply at the authoritative scheduler frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the request is stale, names another node
    /// generation, or the reply violates the retained reservation.
    fn apply_selectable_reply(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
        pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError>;

    /// Commits one replayed atomic network-fault selection on the scheduler frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the lifecycle cannot advance its
    /// scheduler frontier to `selected`.
    fn apply_network_fault_selection(
        &mut self,
        _parent: &Configuration,
        _decision: SelectionDecision,
        _selected: &Configuration,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("network-fault selection replay is unavailable"),
        })
    }

    /// Commits one default atomic network-fault branch at a parked all-VM barrier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the lifecycle cannot install the default
    /// branch, release every parked VM, and advance its scheduler frontier.
    fn apply_default_network_fault_branch(
        &mut self,
        _branch: &crucible_engine::NetworkFaultCampaignBranch,
        _nodes: &std::collections::BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("default network-fault selection is unavailable"),
        })
    }

    /// Captures the exact current attempt continuation without CAS publication.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the current boundary is unsafe or the
    /// complete production continuation cannot be durably captured and reopened.
    fn capture_attempt_checkpoint(
        &mut self,
        context: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError>;

    /// Copies immutable node launch profiles for independent background replay.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when replay launch profiles are unavailable
    /// or inconsistent with the live lifecycle.
    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<ProductionVmNodeReplayLaunchProfile>, SchedulerError>;

    /// Captures read-only production fault evidence at the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a fault adapter or retained trace cannot
    /// be inspected consistently.
    fn fault_evidence_snapshot(&self) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError>;

    /// Returns the number of guest frames not yet globally committed.
    #[must_use]
    fn pending_network_output_count(&self) -> usize;

    /// Returns the number of retained pending network outputs not yet admitted
    /// and deferred beyond the committed frontier by the fault adapter.
    #[must_use]
    fn unadmitted_pending_network_output_count(&self) -> usize {
        self.pending_network_output_count()
    }

    /// Reports whether the authoritative scheduler has reached its virtual-time run ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when live scheduler clocks cannot be read consistently.
    fn reached_time_limit(&self) -> Result<bool, SchedulerError> {
        Ok(false)
    }

    /// Samples one node's concrete execution fingerprint at the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the node is absent or its live state cannot
    /// be read consistently.
    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError>;

    /// Prepares exact terminal fingerprints before lifecycle teardown.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when any authenticated scenario node cannot
    /// be sampled at the terminal boundary.
    fn prepare_terminal_fingerprints(&mut self) -> Result<(), SchedulerError>;

    /// Copies the exact resolved-effect trace retained by the live fault runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when retained effect evidence cannot be encoded.
    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, SchedulerError>;

    /// Performs final drain, process reap, lease release, and aggregate release.
    ///
    /// Returned entries are the only scheduler observations produced during
    /// teardown and must be supplied to modeled result sealing.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when final drain or resource cleanup cannot
    /// be attested. The implementation must retain unfinished authority in
    /// quarantine on failure.
    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError>;
}

impl QemuFreshAttemptLifecycleOwner for ProductionVmLifecycleLoop {
    fn enable_signal_fault_campaign_promotion(&mut self) {
        ProductionVmLifecycleLoop::enable_signal_fault_campaign_promotion(self);
    }

    fn set_attempt_stop_frontier(
        &mut self,
        frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        ProductionVmLifecycleLoop::set_attempt_stop_frontier(self, frontier)
    }

    fn set_live_network_choice_pause(&mut self, enabled: bool) {
        ProductionVmLifecycleLoop::set_live_network_choice_pause(self, enabled);
    }

    fn set_live_storage_choice_pause(&mut self, enabled: bool) {
        ProductionVmLifecycleLoop::set_live_storage_choice_pause(self, enabled);
    }

    fn set_choice_free_parallel_boot(&mut self, enabled: bool) {
        ProductionVmLifecycleLoop::set_choice_free_parallel_boot(self, enabled);
    }

    fn live_network_preselection(&self) -> Option<crucible_engine::LiveNetworkPreselection> {
        ProductionVmLifecycleLoop::live_network_preselection(self)
    }

    fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
        ProductionVmLifecycleLoop::live_storage_preselection(self)
    }

    fn select_live_network_preselection(
        &mut self,
        selection: SelectionDecision,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        ProductionVmLifecycleLoop::select_live_network_preselection(self, selection)
    }

    fn settle_live_network_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        ProductionVmLifecycleLoop::settle_live_network_preselection(self)
    }

    fn settle_live_storage_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        ProductionVmLifecycleLoop::settle_live_storage_preselection(self)
    }

    fn handoff_live_network_preselection(
        &mut self,
        expected: &crucible_engine::LiveNetworkPreselection,
    ) -> Result<(), SchedulerError> {
        ProductionVmLifecycleLoop::handoff_live_network_preselection(self, expected)
    }

    fn handoff_live_storage_preselection(
        &mut self,
        expected: &crucible_engine::LiveStoragePreselection,
    ) -> Result<(), SchedulerError> {
        ProductionVmLifecycleLoop::handoff_live_storage_preselection(self, expected)
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        QuantumLoop::drive_quantum(self, request)
    }

    fn completed_quanta(&self) -> u64 {
        ProductionVmLifecycleLoop::completed_quanta(self)
    }

    fn event_log_offset(&self) -> Result<crucible_engine::EventLogOffset, SchedulerError> {
        Ok(ProductionVmLifecycleLoop::event_log_offset(self))
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        QuantumLoop::terminal_verdict_for_stop(self)
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        cause: CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        QuantumLoop::prepare_terminal_checkpoint(self, cause)
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        ProductionVmLifecycleLoop::exact_checkpoint_ready(self)
    }

    fn exact_checkpoint_refusal(
        &mut self,
    ) -> Result<Option<QemuExactCheckpointRefusal>, SchedulerError> {
        Ok(QemuExactCheckpointRefusal::from_production(
            ProductionVmLifecycleLoop::exact_checkpoint_refusal(self)?,
        ))
    }

    fn parked_campaign_marker(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<QemuParkedCampaignMarker>, SchedulerError> {
        ProductionVmLifecycleLoop::parked_campaign_marker(self, node)
    }

    fn release_parked_campaign_marker(
        &mut self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<(), SchedulerError> {
        ProductionVmLifecycleLoop::release_parked_campaign_marker(self, node, marker, selected)
    }

    fn apply_network_fault_selection(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        ProductionVmLifecycleLoop::apply_network_fault_selection(self, parent, decision, selected)
    }

    fn apply_default_network_fault_branch(
        &mut self,
        branch: &crucible_engine::NetworkFaultCampaignBranch,
        nodes: &std::collections::BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        ProductionVmLifecycleLoop::apply_default_network_fault_branch(self, branch, nodes)
    }

    fn campaign_marker_release_committed(
        &self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<bool, SchedulerError> {
        Ok(
            ProductionVmLifecycleLoop::campaign_marker_release_committed(
                self, node, marker, selected,
            ),
        )
    }

    fn campaign_network_queues_empty(&self) -> Result<bool, SchedulerError> {
        ProductionVmLifecycleLoop::campaign_network_queues_empty(self)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, SchedulerError> {
        ProductionVmLifecycleLoop::drain_pending_selectable_requests(self)
    }

    fn has_held_host_stop(&self) -> bool {
        ProductionVmLifecycleLoop::has_held_host_stop(self)
    }

    fn pending_selectable_request_time(
        &self,
        pending: &QemuNodeSelectablePendingRequest,
    ) -> Result<VirtualTime, SchedulerError> {
        ProductionVmLifecycleLoop::pending_selectable_request_time(self, pending)
    }

    fn apply_selectable_reply(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
        pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        ProductionVmLifecycleLoop::apply_selectable_reply(
            self, parent, decision, selected, pending, reply,
        )
    }

    fn capture_attempt_checkpoint(
        &mut self,
        context: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError> {
        self.capture_portable_exact_checkpoint_with_boundary(&mut || {
            if context.cancellation().is_canceled() {
                return Err(SchedulerError::OperationalBoundary {
                    class: SchedulerOperationalFailureClass::Canceled,
                    message: String::from("checkpoint capture canceled"),
                });
            }
            Ok(())
        })
        .map(CapturedAttemptCheckpoint::from_production_closure)
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        ProductionVmLifecycleLoop::replay_launch_profiles(self).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("derive production replay launch profiles: {error}"),
            }
        })
    }

    fn fault_evidence_snapshot(&self) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        ProductionVmLifecycleLoop::fault_evidence_snapshot(self)
    }

    fn pending_network_output_count(&self) -> usize {
        ProductionVmLifecycleLoop::pending_network_output_count(self)
    }

    fn unadmitted_pending_network_output_count(&self) -> usize {
        ProductionVmLifecycleLoop::unadmitted_pending_network_output_count(self)
    }

    fn reached_time_limit(&self) -> Result<bool, SchedulerError> {
        ProductionVmLifecycleLoop::reached_time_limit(self)
    }

    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        // crucible-lint: allow host-nondeterminism-state -- this delegates a read-only fingerprint sample to the scheduler-owned lifecycle.
        QuantumLoop::sample_fingerprint(self, node)
    }

    fn prepare_terminal_fingerprints(&mut self) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, SchedulerError> {
        // crucible-lint: allow host-nondeterminism-state -- this copies scheduler-retained replay evidence without feeding it into execution.
        QuantumLoop::resolved_effect_trace(self)
    }

    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        // crucible-lint: allow host-nondeterminism-state -- scheduler shutdown returns authoritative final evidence and does not synthesize modeled state.
        QuantumLoop::shutdown(self)
    }
}

struct PreFailureRetentionState<'a> {
    source: &'a dyn crate::automatic_finding_runner::FindingExactRetentionSource,
    input: &'a CrucibleAttemptExecution,
    context: &'a AttemptExecutionContext,
    attempted_selection_count: usize,
    native_retirement: &'a mut Option<crate::ProductionExactCheckpointRetirement>,
}

/// Narrow modeled-execution view of one guarded fresh QEMU lifecycle.
///
/// This facade exposes bounded scheduler progress and read-only evidence but no
/// shutdown or raw node-launch authority. The runner therefore remains the
/// unique owner of final drain and resource release.
pub struct QemuFreshAttemptLifecycle<'a> {
    owner: &'a mut dyn QemuFreshAttemptLifecycleOwner,
    pre_failure_retention: Option<PreFailureRetentionState<'a>>,
}

impl<'a> QemuFreshAttemptLifecycle<'a> {
    pub(crate) fn new(
        owner: &'a mut dyn QemuFreshAttemptLifecycleOwner,
    ) -> QemuFreshAttemptLifecycle<'a> {
        QemuFreshAttemptLifecycle {
            owner,
            pre_failure_retention: None,
        }
    }

    pub(crate) fn with_pre_failure_retention(
        mut self,
        source: &'a dyn crate::automatic_finding_runner::FindingExactRetentionSource,
        input: &'a CrucibleAttemptExecution,
        context: &'a AttemptExecutionContext,
        attempted_selection_count: usize,
        native_retirement: &'a mut Option<crate::ProductionExactCheckpointRetirement>,
    ) -> Self {
        self.pre_failure_retention = Some(PreFailureRetentionState {
            source,
            input,
            context,
            attempted_selection_count,
            native_retirement,
        });
        self
    }

    pub(crate) fn observe_pre_failure_checkpoint_boundary(
        &mut self,
        configuration: &Configuration,
        discoveries: &BTreeMap<crucible_campaign::ChoiceOpportunityId, ChoiceDiscovery>,
        event_count: u64,
    ) {
        let Some(state) = &mut self.pre_failure_retention else {
            return;
        };
        // Only capture once per newly applied campaign selection so routine
        // DeliveryOrder or RngDraw decisions (and zero-selection genesis
        // discovery runs) never trigger repeated exact checkpoint captures.
        let selection_count = configuration.schedule.selection_count();
        if selection_count <= state.attempted_selection_count
            || self.owner.terminal_verdict_for_stop().is_some()
        {
            return;
        }
        if !self.owner.exact_checkpoint_ready().ok().unwrap_or(false) {
            return;
        }
        // Record this selection depth regardless of store/capacity refusal so
        // refused captures never re-trigger on every subsequent quantum.
        let _captured = super::continuation::retain_pre_failure_checkpoint(
            state.source,
            self.owner,
            configuration,
            discoveries,
            event_count,
            state.input,
            state.context,
            state.native_retirement,
        );
        state.attempted_selection_count = selection_count;
    }

    /// Advances exactly one scheduler quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the guarded lifecycle rejects or cannot
    /// complete the quantum.
    pub fn drive_quantum(
        &mut self,
        request: QuantumRequest,
    ) -> Result<QuantumOutcome, SchedulerError> {
        self.owner.drive_quantum(request)
    }

    /// Installs the exact nonterminal frontier for the current attempt.
    ///
    /// Passing `None` clears the prior attempt's frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the lifecycle cannot install the
    /// frontier without crossing its current scheduler boundary.
    pub fn set_attempt_stop_frontier(
        &mut self,
        frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        self.owner.set_attempt_stop_frontier(frontier)
    }

    /// Enables exact preselection pauses for the current choice-search attempt.
    pub fn set_live_network_choice_pause(&mut self, enabled: bool) {
        self.owner.set_live_network_choice_pause(enabled);
    }

    /// Enables pre-commit pauses on un-overridden searchable storage `WRITE`
    /// and `FLUSH` opportunities.
    pub fn set_live_storage_choice_pause(&mut self, enabled: bool) {
        self.owner.set_live_storage_choice_pause(enabled);
    }

    /// Enables concurrent execution through an audited choice-free boot epoch.
    pub fn set_choice_free_parallel_boot(&mut self, enabled: bool) {
        self.owner.set_choice_free_parallel_boot(enabled);
    }

    /// Returns the exact unresolved live-network choice, if present.
    #[must_use]
    pub fn live_network_preselection(&self) -> Option<crucible_engine::LiveNetworkPreselection> {
        self.owner.live_network_preselection()
    }

    /// Returns the exact unresolved pre-commit storage choice, if present.
    #[must_use]
    pub fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
        self.owner.live_storage_preselection()
    }

    /// Commits a replayed live-network selection at its reserved boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the reservation or selection differs.
    pub fn select_live_network_preselection(
        &mut self,
        selection: SelectionDecision,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        self.owner.select_live_network_preselection(selection)
    }

    /// Resolves a reservation through its ordinary default decision.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the reservation cannot be settled.
    pub fn settle_live_network_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        self.owner.settle_live_network_preselection()
    }

    /// Resolves a paused storage choice through its ordinary default decision.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the storage preselection cannot be settled.
    pub fn settle_live_storage_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        self.owner.settle_live_storage_preselection()
    }

    /// Hands the exact reservation to a NextChoice observation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the reservation does not match.
    pub fn handoff_live_network_preselection(
        &mut self,
        expected: &crucible_engine::LiveNetworkPreselection,
    ) -> Result<(), SchedulerError> {
        self.owner.handoff_live_network_preselection(expected)
    }

    /// Hands the exact pre-commit storage choice to a NextChoice observation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the storage preselection does not match.
    pub fn handoff_live_storage_preselection(
        &mut self,
        expected: &crucible_engine::LiveStoragePreselection,
    ) -> Result<(), SchedulerError> {
        self.owner.handoff_live_storage_preselection(expected)
    }

    /// Returns the absolute scheduler-quantum coordinate at the current boundary.
    #[must_use]
    pub fn completed_quanta(&self) -> u64 {
        self.owner.completed_quanta()
    }

    /// Observes the terminal verdict without consuming checkpoint ownership.
    #[must_use]
    pub fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        self.owner.terminal_verdict_for_stop()
    }

    /// Returns whether every live node can enter an exact checkpoint now.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the live checkpoint boundary cannot be
    /// inspected consistently.
    pub fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        self.owner.exact_checkpoint_ready()
    }

    /// Names why the current boundary cannot enter an exact checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the live checkpoint boundary cannot be
    /// inspected consistently.
    pub fn exact_checkpoint_refusal(
        &mut self,
    ) -> Result<Option<QemuExactCheckpointRefusal>, SchedulerError> {
        self.owner.exact_checkpoint_refusal()
    }

    /// Reads the parked physical marker proof for one VM.
    ///
    /// # Errors
    ///
    /// Returns an error when the live proof cannot be authenticated.
    pub fn parked_campaign_marker(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<QemuParkedCampaignMarker>, SchedulerError> {
        self.owner.parked_campaign_marker(node)
    }

    /// Releases one parked VM after its network fault selection commits.
    ///
    /// # Errors
    ///
    /// Returns an error when the retained park is absent or stale.
    pub fn release_parked_campaign_marker(
        &mut self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<(), SchedulerError> {
        self.owner
            .release_parked_campaign_marker(node, marker, selected)
    }

    /// Commits one default atomic network-fault branch at a parked all-VM barrier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the default branch cannot be installed,
    /// released across all parked VMs, and applied to the scheduler frontier.
    pub fn apply_default_network_fault_branch(
        &mut self,
        branch: &crucible_engine::NetworkFaultCampaignBranch,
        nodes: &std::collections::BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        self.owner.apply_default_network_fault_branch(branch, nodes)
    }

    /// Authenticates a prior release of one selected physical marker park.
    ///
    /// # Errors
    ///
    /// Returns an error when the owner cannot inspect its exact release ledger.
    pub fn campaign_marker_release_committed(
        &self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<bool, SchedulerError> {
        self.owner
            .campaign_marker_release_committed(node, marker, selected)
    }

    /// Reports whether network effect queues are empty at activation.
    ///
    /// # Errors
    ///
    /// Returns an error when queue state cannot be authenticated.
    pub fn campaign_network_queues_empty(&self) -> Result<bool, SchedulerError> {
        self.owner.campaign_network_queues_empty()
    }

    /// Drains node-qualified guest selectable requests at the paused boundary.
    ///
    /// The result remains untrusted guest input until the modeled driver binds
    /// it to the scenario declaration and selects a legal value.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the live request stream is malformed.
    pub fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, SchedulerError> {
        self.owner.drain_pending_selectable_requests()
    }

    /// Reports whether a canonical committed guest stop awaits explicit release.
    #[must_use]
    pub fn has_held_host_stop(&self) -> bool {
        self.owner.has_held_host_stop()
    }

    /// Projects a retained guest pause into the shared scheduler clock.
    ///
    /// # Errors
    ///
    /// Returns an error when the pause overflows or its admitted mapping is absent.
    pub fn pending_selectable_request_time(
        &self,
        pending: &QemuNodeSelectablePendingRequest,
    ) -> Result<VirtualTime, SchedulerError> {
        self.owner.pending_selectable_request_time(pending)
    }

    /// Applies one exact semantic reply at the authoritative scheduler frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the live request/reply binding fails.
    pub fn apply_selectable_reply(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
        pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        self.owner
            .apply_selectable_reply(parent, decision, selected, pending, reply)
    }

    /// Captures read-only production fault evidence at the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when retained production evidence cannot be
    /// inspected consistently.
    pub fn fault_evidence_snapshot(
        &self,
    ) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        self.owner.fault_evidence_snapshot()
    }

    /// Returns the number of guest frames not yet globally committed.
    #[must_use]
    pub fn pending_network_output_count(&self) -> usize {
        self.owner.pending_network_output_count()
    }

    /// Returns the number of retained pending network outputs not yet admitted
    /// and deferred beyond the committed frontier by the fault adapter.
    #[must_use]
    pub fn unadmitted_pending_network_output_count(&self) -> usize {
        self.owner.unadmitted_pending_network_output_count()
    }

    /// Reports whether the authoritative scheduler has reached its virtual-time run ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when live scheduler clocks cannot be read consistently.
    pub fn reached_time_limit(&self) -> Result<bool, SchedulerError> {
        self.owner.reached_time_limit()
    }

    /// Samples one node's concrete execution fingerprint at the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the node is absent or its stopped state
    /// cannot be read consistently.
    pub fn sample_fingerprint(
        &mut self,
        node: NodeId,
    ) -> Result<FingerprintSample, SchedulerError> {
        self.owner.sample_fingerprint(node)
    }
}

/// Validated modeled control for one selected continuation boundary.
#[derive(Clone, Copy, Debug)]
pub struct QemuAttemptContinuation<'a> {
    pub(super) input: &'a AttemptContinuationInput,
    pub(super) source: &'a Configuration,
}

impl<'a> QemuAttemptContinuation<'a> {
    /// Returns the modeled control applied after the source boundary.
    #[must_use]
    pub const fn input(self) -> &'a AttemptContinuationInput {
        self.input
    }

    /// Returns the authenticated configuration at the source boundary.
    #[must_use]
    pub const fn source(self) -> &'a Configuration {
        self.source
    }
}

/// Disposition after attempting to promote a settled `NextChoice` lifecycle
/// into a campaign hot-fork source world instead of shutting it down.
pub(crate) enum QemuDecisionPointPromotion<L> {
    /// The lifecycle was consumed and staged as a retained hot-fork source world.
    Promoted,
    /// Promotion was declined or ineligible; the unchanged lifecycle must shut down normally.
    Declined(L),
}

/// Factory for one guarded scenario-genesis lifecycle used by the campaign runner.
pub(crate) trait QemuFreshAttemptLifecycleFactory {
    /// Exact lifecycle owner created for one attempt.
    type Lifecycle: QemuFreshAttemptLifecycleOwner;
    /// Factory-specific admission or construction failure.
    type Error;

    /// Selects modeled continuation control for the next semantic attempt.
    ///
    /// The default rejects a present input. Supporting factories must retain
    /// the exact value and consume it before allocating guest resources.
    fn configure_attempt_continuation(
        &mut self,
        continuation: Option<QemuAttemptContinuation<'_>>,
    ) -> bool {
        continuation.is_none()
    }

    /// Selects every controlled continuation needed by one cold replay.
    ///
    /// The sequence is ordered from the oldest source boundary through the
    /// current attempt. Factories supporting only one generation retain their
    /// existing behavior through the default implementation.
    fn configure_attempt_continuations(
        &mut self,
        continuations: &[QemuAttemptContinuation<'_>],
    ) -> bool {
        match continuations {
            [] => self.configure_attempt_continuation(None),
            [continuation] => self.configure_attempt_continuation(Some(*continuation)),
            _ => false,
        }
    }

    /// Supplies the repository-authenticated producer for this fresh start.
    fn configure_authenticated_start(&mut self, _start: &CrucibleResolvedAttemptStart) {}

    /// Starts one scenario-genesis lifecycle under the admitted attempt context.
    ///
    /// # Errors
    ///
    /// Returns a classified failure for invalid semantic input, canceled or
    /// unavailable resource installation, or lifecycle construction failure.
    fn start_fresh_lifecycle(
        &mut self,
        scenario: &ScenarioDef,
        source: &ScenarioDefForm,
        start: &Configuration,
        signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>>;

    /// Attempts to promote a settled `NextChoice` lifecycle into a retained
    /// hot-fork source world instead of tearing down its QEMU processes.
    ///
    /// Default implementations decline and return `lifecycle` unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if evidence completion fails after promotion.
    fn try_promote_decision_point(
        &mut self,
        lifecycle: Self::Lifecycle,
        _input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        _configuration: &Configuration,
    ) -> Result<QemuDecisionPointPromotion<Self::Lifecycle>, SchedulerError> {
        Ok(QemuDecisionPointPromotion::Declined(lifecycle))
    }

    /// Reconciles any staged decision-point promotion after durable publication.
    fn reconcile_promoted_decision_point(
        &mut self,
        _disposition: crate::AttemptExecutionDisposition,
    ) {
    }

    /// Retires any un-reconciled staged decision-point promotion on quarantine or drop.
    fn quarantine_promoted_decision_point(&mut self) {}
}
