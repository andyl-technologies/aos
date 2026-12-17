//! Owner-neutral modeled lifecycle trait and driver trait implementations.

use super::*;

/// Scheduler progress needed by the materialization-independent modeled core.
///
/// Fresh execution and exact resume have different process and checkpoint
/// owners, but they must interpret an admitted attempt and project its result
/// identically. This narrow boundary keeps that semantic loop independent of
/// how the live scheduler was materialized while exposing no shutdown,
/// checkpoint-publication, or resource-release authority.
/// Process-owner-neutral scheduler operations required by modeled campaign execution.
///
/// Implementations expose semantic progress, selectable delivery, quiescence,
/// and network settlement without exposing process termination, resource
/// release, VMState restore, or template recovery authority. Fresh, exact, and
/// hot materialization must implement this same boundary before the common
/// modeled driver can produce campaign evidence.
pub trait QemuModeledAttemptLifecycle {
    /// Installs the exact nonterminal scheduler frontier for this attempt.
    ///
    /// Passing `None` clears the prior attempt's frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the lifecycle cannot install the
    /// frontier without crossing its current scheduler boundary.
    fn set_attempt_stop_frontier(
        &mut self,
        frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError>;

    /// Enables a preselection pause for a choice-search attempt.
    fn set_live_network_choice_pause(&mut self, _enabled: bool) {}

    /// Enables pre-commit pauses on un-overridden searchable storage `WRITE`
    /// and `FLUSH` opportunities.
    fn set_live_storage_choice_pause(&mut self, _enabled: bool) {}

    /// Uses concurrent RUNs only within a caller-proven choice-free boot epoch.
    fn set_choice_free_parallel_boot(&mut self, _enabled: bool) {}

    /// Returns the unresolved World-network choice at this boundary.
    fn live_network_preselection(&self) -> Option<crucible_engine::LiveNetworkPreselection> {
        None
    }

    /// Returns the unresolved pre-commit storage choice at this boundary.
    fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
        None
    }

    /// Settles a reserved choice through its default before a higher-priority stop.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when there is no valid reservation.
    fn settle_live_network_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("modeled lifecycle has no live-network preselection"),
        })
    }

    /// Settles a paused storage choice through its default before a higher-priority stop.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when there is no valid storage preselection.
    fn settle_live_storage_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("modeled lifecycle has no live-storage preselection"),
        })
    }

    /// Hands an exact unresolved choice to a NextChoice observation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the reservation does not match.
    fn handoff_live_network_preselection(
        &mut self,
        _expected: &crucible_engine::LiveNetworkPreselection,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("modeled lifecycle has no live-network preselection"),
        })
    }

    /// Hands an exact unresolved pre-commit storage choice to a NextChoice observation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the storage preselection does not match.
    fn handoff_live_storage_preselection(
        &mut self,
        _expected: &crucible_engine::LiveStoragePreselection,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("modeled lifecycle has no live-storage preselection"),
        })
    }

    /// Advances exactly one scheduler quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the guarded scheduler cannot complete
    /// the requested quantum.
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError>;

    /// Returns the absolute scheduler-quantum coordinate at the current boundary.
    #[must_use]
    fn completed_quanta(&self) -> u64;

    /// Observes the current modeled terminal verdict, if any.
    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict>;

    /// Returns whether every live node is at an exact checkpoint boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when quiescence cannot be authenticated.
    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError>;

    /// Names why the current boundary is not an exact checkpoint boundary.
    ///
    /// Returns `None` exactly when [`Self::exact_checkpoint_ready`] would
    /// report ready. The default can only report an unnamed refusal.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when quiescence cannot be authenticated.
    fn exact_checkpoint_refusal(
        &mut self,
    ) -> Result<Option<QemuExactCheckpointRefusal>, SchedulerError> {
        Ok(QemuExactCheckpointRefusal::from_ready(
            self.exact_checkpoint_ready()?,
        ))
    }

    /// Notifies the lifecycle owner of a non-terminal quantum boundary so
    /// optional pre-failure exact retention can capture once quiescence holds.
    fn observe_pre_failure_checkpoint_boundary(
        &mut self,
        _configuration: &Configuration,
        _discoveries: &BTreeMap<crucible_campaign::ChoiceOpportunityId, ChoiceDiscovery>,
        _event_count: u64,
    ) {
    }

    /// Reads one live VM's exact marker park, if present.
    ///
    /// # Errors
    ///
    /// Returns an error when its physical stop cannot be authenticated.
    fn parked_campaign_marker(
        &mut self,
        _node: &NodeId,
    ) -> Result<Option<QemuParkedCampaignMarker>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("campaign marker proof is unavailable"),
        })
    }

    /// Releases one parked VM after atomic selection replay.
    ///
    /// # Errors
    ///
    /// Returns an error when the park is absent or stale.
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

    /// Commits one default atomic network-fault branch at a parked all-VM barrier.
    ///
    /// # Errors
    ///
    /// Returns an error when the default branch cannot be installed, released,
    /// and applied to the scheduler frontier.
    fn apply_default_network_fault_branch(
        &mut self,
        _branch: &crucible_engine::NetworkFaultCampaignBranch,
        _nodes: &BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("default network-fault selection is unavailable"),
        })
    }

    /// Authenticates a released park against the selected branch continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the lifecycle cannot authenticate the
    /// release against its current scheduler state.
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
    /// Returns an error when their state cannot be authenticated.
    fn campaign_network_queues_empty(&self) -> Result<bool, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("campaign network queue proof is unavailable"),
        })
    }

    /// Drains node-qualified guest selectable requests at the paused boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the selectable transport is malformed.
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

    /// Applies one exact host-authorized selectable reply at the scheduler frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the request is stale or the reply is
    /// incompatible with its retained reservation.
    fn apply_selectable_reply(
        &mut self,
        parent: &crucible_engine::Configuration,
        decision: SelectionDecision,
        selected: &crucible_engine::Configuration,
        pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError>;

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

    /// Samples one node's concrete execution fingerprint for diagnostics.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the stopped node's live state cannot be
    /// read consistently.
    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError>;
}

impl QemuModeledAttemptLifecycle for QemuFreshAttemptLifecycle<'_> {
    fn set_attempt_stop_frontier(
        &mut self,
        frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        QemuFreshAttemptLifecycle::set_attempt_stop_frontier(self, frontier)
    }

    fn set_live_network_choice_pause(&mut self, enabled: bool) {
        QemuFreshAttemptLifecycle::set_live_network_choice_pause(self, enabled);
    }

    fn set_live_storage_choice_pause(&mut self, enabled: bool) {
        QemuFreshAttemptLifecycle::set_live_storage_choice_pause(self, enabled);
    }

    fn set_choice_free_parallel_boot(&mut self, enabled: bool) {
        QemuFreshAttemptLifecycle::set_choice_free_parallel_boot(self, enabled);
    }

    fn live_network_preselection(&self) -> Option<crucible_engine::LiveNetworkPreselection> {
        QemuFreshAttemptLifecycle::live_network_preselection(self)
    }

    fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
        QemuFreshAttemptLifecycle::live_storage_preselection(self)
    }

    fn settle_live_network_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        QemuFreshAttemptLifecycle::settle_live_network_preselection(self)
    }

    fn settle_live_storage_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        QemuFreshAttemptLifecycle::settle_live_storage_preselection(self)
    }

    fn handoff_live_network_preselection(
        &mut self,
        expected: &crucible_engine::LiveNetworkPreselection,
    ) -> Result<(), SchedulerError> {
        QemuFreshAttemptLifecycle::handoff_live_network_preselection(self, expected)
    }

    fn handoff_live_storage_preselection(
        &mut self,
        expected: &crucible_engine::LiveStoragePreselection,
    ) -> Result<(), SchedulerError> {
        QemuFreshAttemptLifecycle::handoff_live_storage_preselection(self, expected)
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        QemuFreshAttemptLifecycle::drive_quantum(self, request)
    }

    fn completed_quanta(&self) -> u64 {
        QemuFreshAttemptLifecycle::completed_quanta(self)
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        QemuFreshAttemptLifecycle::terminal_verdict_for_stop(self)
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        QemuFreshAttemptLifecycle::exact_checkpoint_ready(self)
    }

    fn exact_checkpoint_refusal(
        &mut self,
    ) -> Result<Option<QemuExactCheckpointRefusal>, SchedulerError> {
        QemuFreshAttemptLifecycle::exact_checkpoint_refusal(self)
    }

    fn observe_pre_failure_checkpoint_boundary(
        &mut self,
        configuration: &Configuration,
        discoveries: &BTreeMap<crucible_campaign::ChoiceOpportunityId, ChoiceDiscovery>,
        event_count: u64,
    ) {
        QemuFreshAttemptLifecycle::observe_pre_failure_checkpoint_boundary(
            self,
            configuration,
            discoveries,
            event_count,
        );
    }

    fn parked_campaign_marker(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<QemuParkedCampaignMarker>, SchedulerError> {
        QemuFreshAttemptLifecycle::parked_campaign_marker(self, node)
    }

    fn release_parked_campaign_marker(
        &mut self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<(), SchedulerError> {
        QemuFreshAttemptLifecycle::release_parked_campaign_marker(self, node, marker, selected)
    }

    fn apply_default_network_fault_branch(
        &mut self,
        branch: &crucible_engine::NetworkFaultCampaignBranch,
        nodes: &BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        QemuFreshAttemptLifecycle::apply_default_network_fault_branch(self, branch, nodes)
    }

    fn campaign_marker_release_committed(
        &self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<bool, SchedulerError> {
        QemuFreshAttemptLifecycle::campaign_marker_release_committed(self, node, marker, selected)
    }

    fn campaign_network_queues_empty(&self) -> Result<bool, SchedulerError> {
        QemuFreshAttemptLifecycle::campaign_network_queues_empty(self)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, SchedulerError> {
        QemuFreshAttemptLifecycle::drain_pending_selectable_requests(self)
    }

    fn has_held_host_stop(&self) -> bool {
        QemuFreshAttemptLifecycle::has_held_host_stop(self)
    }

    fn pending_selectable_request_time(
        &self,
        pending: &QemuNodeSelectablePendingRequest,
    ) -> Result<VirtualTime, SchedulerError> {
        QemuFreshAttemptLifecycle::pending_selectable_request_time(self, pending)
    }

    fn apply_selectable_reply(
        &mut self,
        parent: &crucible_engine::Configuration,
        decision: SelectionDecision,
        selected: &crucible_engine::Configuration,
        pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        QemuFreshAttemptLifecycle::apply_selectable_reply(
            self, parent, decision, selected, pending, reply,
        )
    }

    fn pending_network_output_count(&self) -> usize {
        QemuFreshAttemptLifecycle::pending_network_output_count(self)
    }

    fn unadmitted_pending_network_output_count(&self) -> usize {
        QemuFreshAttemptLifecycle::unadmitted_pending_network_output_count(self)
    }

    fn reached_time_limit(&self) -> Result<bool, SchedulerError> {
        QemuFreshAttemptLifecycle::reached_time_limit(self)
    }

    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        QemuFreshAttemptLifecycle::sample_fingerprint(self, node)
    }
}

impl QemuFreshAttemptDriver for QemuFreshModeledDriver {
    type Pending = QemuFreshPendingObservation;
    type Error = QemuFreshModeledDriverError;

    fn terminal_checkpoint_choices(
        &self,
        pending: &Self::Pending,
    ) -> Option<(QemuCheckpointChoiceProvenance, u64)> {
        pending.terminal_checkpoint_choices()
    }

    fn has_terminal_assertion_failure(&self, pending: &Self::Pending) -> Result<bool, Self::Error> {
        pending.has_terminal_assertion_failure()
    }

    fn promotable_decision_point<'a>(
        &self,
        pending: &'a Self::Pending,
    ) -> Option<&'a crucible_engine::Configuration> {
        pending.promotable_decision_point()
    }

    fn drive(
        &mut self,
        lifecycle: &mut QemuFreshAttemptLifecycle<'_>,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        materialization: QemuFreshStartMaterialization,
    ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>> {
        drive_modeled_attempt(lifecycle, input, context, materialization)
    }

    fn seal(
        &mut self,
        pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        self.seal_with_trace(pending, final_events, None)
    }

    fn seal_with_trace(
        &mut self,
        mut pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
        resolved_effect_trace: Option<Vec<u8>>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        append_event_entries(
            &mut pending.event_log,
            &mut pending.event_log_bytes,
            final_events,
        )
        .map_err(AttemptWorkerFailure::Terminal)?;
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-input",
            format_args!(
                "events={} retained_canonical_bytes={} quanta={} frontier_ps={}",
                pending.event_log.len(),
                pending.event_log_bytes,
                pending.completed_quanta,
                pending.terminal_at.ticks
            ),
        );
        build_observation_candidate(pending, resolved_effect_trace)
            .map_err(AttemptWorkerFailure::Terminal)
    }
}

impl QemuFindingReplayDriver for QemuFreshModeledDriver {
    fn build_finding_candidate_boundary_evidence(
        &self,
        pending: QemuFreshPendingObservation,
        candidate: &ConfigurationArtifact,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<QemuFindingCandidateBoundaryEvidence, QemuFreshModeledDriverError> {
        build_finding_candidate_boundary_evidence(pending, candidate, final_events, None)
    }
}

impl QemuFreshAttemptDriver for QemuFreshSupplementalModeledDriver {
    type Pending = QemuFreshPendingObservation;
    type Error = QemuFreshModeledDriverError;

    fn terminal_checkpoint_choices(
        &self,
        pending: &Self::Pending,
    ) -> Option<(QemuCheckpointChoiceProvenance, u64)> {
        pending.terminal_checkpoint_choices()
    }

    fn has_terminal_assertion_failure(&self, pending: &Self::Pending) -> Result<bool, Self::Error> {
        pending.has_terminal_assertion_failure()
    }

    fn promotable_decision_point<'a>(
        &self,
        pending: &'a Self::Pending,
    ) -> Option<&'a crucible_engine::Configuration> {
        pending.promotable_decision_point()
    }

    fn drive(
        &mut self,
        lifecycle: &mut QemuFreshAttemptLifecycle<'_>,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        materialization: QemuFreshStartMaterialization,
    ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>> {
        drive_modeled_attempt(lifecycle, input, context, materialization)
    }

    fn seal(
        &mut self,
        pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        self.seal_with_trace(pending, final_events, None)
    }

    fn seal_with_trace(
        &mut self,
        mut pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
        resolved_effect_trace: Option<Vec<u8>>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        append_event_entries(
            &mut pending.event_log,
            &mut pending.event_log_bytes,
            final_events,
        )
        .map_err(AttemptWorkerFailure::Terminal)?;
        match (self.oracle.as_deref(), self.source) {
            (Some(oracle), Some(source)) => build_observation_candidate_with_supplemental(
                pending,
                oracle,
                source,
                resolved_effect_trace,
            ),
            (None, None) => build_observation_candidate(pending, resolved_effect_trace),
            (Some(_), None) | (None, Some(_)) => Err(QemuFreshModeledDriverError::ScenarioMismatch),
        }
        .map_err(AttemptWorkerFailure::Terminal)
    }
}

impl QemuFindingReplayDriver for QemuFreshSupplementalModeledDriver {
    fn build_finding_candidate_boundary_evidence(
        &self,
        pending: QemuFreshPendingObservation,
        candidate: &ConfigurationArtifact,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<QemuFindingCandidateBoundaryEvidence, QemuFreshModeledDriverError> {
        match (self.oracle.as_deref(), self.source) {
            (Some(oracle), Some(source)) => build_finding_candidate_boundary_evidence(
                pending,
                candidate,
                final_events,
                Some((oracle, source)),
            ),
            (None, None) => {
                build_finding_candidate_boundary_evidence(pending, candidate, final_events, None)
            }
            (Some(_), None) | (None, Some(_)) => Err(QemuFreshModeledDriverError::ScenarioMismatch),
        }
    }
}

impl QemuFreshAttemptDriver for QemuSavepointReplayProbe {
    type Pending = QemuFreshPendingObservation;
    type Error = QemuFreshModeledDriverError;

    fn drive(
        &mut self,
        lifecycle: &mut QemuFreshAttemptLifecycle<'_>,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        materialization: QemuFreshStartMaterialization,
    ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>> {
        let outcome = drive_modeled_attempt(lifecycle, input, context, materialization)?;
        if let QemuFreshDriveOutcome::Observation(pending) = &outcome {
            let proof = QemuSavepointReplayProof::from_reached_boundary(
                &pending.configuration,
                lifecycle.completed_quanta(),
                pending.terminal_at,
                &pending.event_log,
            )
            .map_err(AttemptWorkerFailure::Terminal)?;
            let mut slot = self.proof.lock().map_err(|_| {
                AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::SavepointReplayProof)
            })?;
            if slot.replace(proof).is_some() {
                return Err(AttemptWorkerFailure::Terminal(
                    QemuFreshModeledDriverError::SavepointReplayProof,
                ));
            }
        }
        Ok(outcome)
    }

    fn seal(
        &mut self,
        pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        QemuFreshModeledDriver.seal(pending, final_events)
    }
}

pub(super) fn savepoint_event_prefix_digest(entries: &[SchedulerEventLogEntry]) -> [u8; 32] {
    savepoint_event_prefix_digest_iter(entries.len(), entries.iter())
}

pub(super) fn savepoint_event_prefix_digest_iter<'a>(
    count: usize,
    entries: impl Iterator<Item = &'a SchedulerEventLogEntry>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.savepoint-replay-event-prefix.v1\0");
    hasher.update(&(count as u64).to_be_bytes());
    for entry in entries {
        hasher.update(&entry.sequence().to_be_bytes());
        hasher.update(&entry.content_hash().bytes);
    }
    *hasher.finalize().as_bytes()
}
