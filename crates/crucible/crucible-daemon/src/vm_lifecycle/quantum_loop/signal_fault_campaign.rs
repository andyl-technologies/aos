//! Live signal-fault campaign admission and discovery at quantum boundaries.

use super::*;

impl ProductionVmLifecycleLoop {
    /// Enables one-RUN live-network choice pauses for a choice-search attempt.
    pub fn set_live_network_choice_pause(&mut self, enabled: bool) {
        self.authority.inner.set_live_network_choice_pause(enabled);
    }

    /// Enables pre-commit pauses on un-overridden searchable storage `WRITE`
    /// and `FLUSH` opportunities at their exact device completion tick `T_op`.
    pub fn set_live_storage_choice_pause(&mut self, enabled: bool) {
        self.transients.storage_choice_pause.set_enabled(enabled);
    }

    /// Returns the exact unresolved pre-commit storage choice paused at `T_op`, if any.
    #[must_use]
    pub fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
        let cutpoint = self.transients.storage_choice_pause.pending()?;
        let parent = self.authority.inner.loop_impl().configuration();
        let selectable = crucible_engine::SignalFaultSelectable::from_binding_choice(
            parent,
            cutpoint.at,
            &cutpoint.choice,
        )
        .ok()?;
        let discovery = selectable.discovery().ok()?;
        let frontier = crucible_engine::SignalFaultSelectable::runtime_frontier(
            parent,
            cutpoint.at,
            &cutpoint.choice,
        )
        .ok()?;
        Some(crucible_engine::LiveStoragePreselection {
            parent: parent.clone(),
            at: cutpoint.at,
            discovery,
            frontier,
            node: cutpoint.node,
            target: cutpoint.target,
            operation: cutpoint.operation,
            phase: cutpoint.phase,
            request_sequence: cutpoint.request_sequence,
            choice: cutpoint.choice,
        })
    }

    /// Hands an exact pre-commit storage choice to the campaign observation owner.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no matching storage preselection is pending.
    pub fn handoff_live_storage_preselection(
        &mut self,
        expected: &crucible_engine::LiveStoragePreselection,
    ) -> Result<(), SchedulerError> {
        let parent = self.authority.inner.loop_impl().configuration();
        if *parent != expected.parent {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "live-storage preselection handoff disagrees with the current parent",
                ),
            });
        }
        self.transients
            .storage_choice_pause
            .handoff(
                &expected.node,
                expected.request_sequence,
                expected.phase,
                expected.at,
                expected.choice.id,
            )
            .map_err(|message| SchedulerError::BoundaryViolation {
                message: String::from(message),
            })
    }

    /// Resolves a paused storage choice through its ordinary default outcome.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no storage preselection is pending or
    /// committing its default quantum fails.
    pub fn settle_live_storage_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        let _pending = self
            .transients
            .storage_choice_pause
            .take_for_default_settlement()
            .map_err(|message| SchedulerError::BoundaryViolation {
                message: String::from(message),
            })?;
        let configuration = self.authority.inner.loop_impl().configuration().clone();
        QuantumLoop::drive_quantum(
            self,
            QuantumRequest {
                configuration,
                control: Vec::new(),
            },
        )
    }

    /// Allows choice-free boot RUNs to use the host-concurrent scheduler.
    ///
    /// An unexpected selectable poisons the unpublished parallel batch. The
    /// campaign owner disables this mode at its authenticated readiness marker.
    pub fn set_choice_free_parallel_boot(&mut self, enabled: bool) {
        self.authority.inner.set_choice_free_parallel_boot(enabled);
    }

    /// Returns the exact unresolved World-network choice at this boundary.
    #[must_use]
    pub fn live_network_preselection(&self) -> Option<crucible_engine::LiveNetworkPreselection> {
        self.authority.inner.live_network_preselection().cloned()
    }

    /// Commits an authenticated branch selection while keeping the live frame
    /// and RUN suffix reserved for the next quantum request.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the selection differs from the exact
    /// offered branch or the production prefix is missing.
    pub fn select_live_network_preselection(
        &mut self,
        selection: crucible_engine::SelectionDecision,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        let prefix = self
            .transients
            .pending_live_network_prefix
            .as_mut()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("selected network replay has no production prefix"),
            })?;
        let append = self
            .authority
            .inner
            .select_live_network_preselection(selection)?;
        prefix.decisions.clear();
        prefix.appends.clear();
        prefix.discoveries.clear();
        Ok(append.entries)
    }

    /// Resolves a reserved choice through its normal default decision.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if the reservation or its causal suffix is invalid.
    pub fn settle_live_network_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        let prefix = self
            .transients
            .pending_live_network_prefix
            .take()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("live-network preselection has no production prefix"),
            })?;
        let outcomes = self
            .authority
            .inner
            .settle_host_live_network_preselection()?;
        let mut outcome = merge_host_concurrent_outcomes(outcomes)?;
        if self.authority.inner.live_network_preselection().is_some() {
            // Publishing held peer RUNs after settling one choice can expose a
            // second live-network preselection. Emit the prior prefix once now
            // and keep only the frontier start for the chained settlement.
            self.transients.pending_live_network_prefix = Some(PendingLiveNetworkPrefix {
                decisions: Vec::new(),
                appends: Vec::new(),
                discoveries: Vec::new(),
                signal_fault_frontier_start: prefix.signal_fault_frontier_start,
                quantum_start_frontier: prefix.quantum_start_frontier,
            });
            if !prefix.decisions.is_empty() {
                let mut prefix_decisions = prefix.decisions;
                prefix_decisions.extend(std::mem::take(&mut outcome.decisions));
                outcome.decisions = prefix_decisions;
            }
            if !prefix.discoveries.is_empty() {
                let mut prefix_discoveries = prefix.discoveries;
                prefix_discoveries.extend(std::mem::take(&mut outcome.discovered_choices));
                outcome.discovered_choices = prefix_discoveries;
            }
            prepend_event_log_appends(&mut outcome, prefix.appends);
            self.capture_debug_runtime_evidence()?;
            return Ok(outcome);
        }
        self.finish_quantum_after_backend(outcome, prefix)
    }

    /// Hands an exact unresolved choice to the campaign observation owner.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the reservation or parent disagrees.
    pub fn handoff_live_network_preselection(
        &mut self,
        expected: &crucible_engine::LiveNetworkPreselection,
    ) -> Result<(), SchedulerError> {
        self.authority
            .inner
            .handoff_live_network_preselection(expected)?;
        self.transients.pending_live_network_prefix.take();
        Ok(())
    }

    /// Enables exact live signal-fault campaign promotion from this boundary.
    ///
    /// Callers activate promotion only after deterministic prefix
    /// materialization reaches the attempt's admitted start. Previously
    /// retained search frontiers remain replay evidence and are not emitted.
    pub fn enable_signal_fault_campaign_promotion(&mut self) {
        self.arena.promote_signal_fault_campaign_choices = true;
    }

    /// Installs the exact nonterminal frontier for the active modeled attempt.
    ///
    /// The scheduler composes this caller-owned frontier with its trigger,
    /// branch, topology, and rendezvous horizons before it advances a backend.
    /// Passing `None` clears the prior attempt's frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when `frontier` precedes
    /// the scheduler's committed frontier.
    pub fn set_attempt_stop_frontier(
        &mut self,
        frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        self.authority
            .inner
            .loop_impl_mut()
            .set_attempt_stop_frontier(frontier)
    }

    pub(super) fn authenticate_signal_fault_campaign_branch(
        &self,
        branch: &crucible_engine::SignalFaultCampaignBranch,
    ) -> Result<(), SchedulerError> {
        let authenticated = if let Some((choice, expected)) = branch.expected_search_override() {
            self.arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?
                .search_override_consumed(choice, &expected)
        } else {
            self.authority
                .inner
                .loop_impl()
                .search_frontiers_iter()
                .any(|frontier| branch.matches_runtime_frontier(frontier))
        };
        if !authenticated {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "signal-fault campaign branch has no exact observed producer choice",
                ),
            });
        }
        Ok(())
    }

    /// Normalizes only signal-fault frontiers first observed by this quantum
    /// across the inclusive virtual-time window `[quantum_start_frontier, at]`.
    ///
    /// Storage and other mid-quantum device opportunities commit at exact
    /// coordinates `quantum_start_frontier <= T_op <= at`, where `T_op` may lie
    /// strictly inside the quantum (`T_op < at`). Filtering over the newly
    /// appended cursor slice `first..total_frontiers` guarantees every
    /// mid-quantum opportunity is captured with its exact `frontier.at = T_op`
    /// preserved while preventing any frontier at a prior quantum's closing
    /// boundary from being double-reported in the next quantum.
    pub(in crate::vm_lifecycle) fn signal_fault_campaign_discoveries_in_window_since(
        &self,
        first: usize,
        quantum_start_frontier: VirtualTime,
    ) -> Result<Vec<crucible_engine::campaign::ChoiceDiscovery>, SchedulerError> {
        if !self.arena.promote_signal_fault_campaign_choices {
            return Ok(Vec::new());
        }
        let loop_impl = self.authority.inner.loop_impl();
        let total_frontiers = loop_impl.search_frontiers_len();
        let current_len = total_frontiers.checked_sub(first).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("signal-fault frontier history shrank during one quantum"),
            }
        })?;
        if current_len > crucible_engine::MAX_SIGNAL_FAULT_CAMPAIGN_BRANCHES {
            return Err(SchedulerError::ResourceLimit {
                field: "signal-fault campaign discoveries",
                current: 0,
                requested: u64::try_from(current_len).unwrap_or(u64::MAX),
                configured: u64::try_from(crucible_engine::MAX_SIGNAL_FAULT_CAMPAIGN_BRANCHES)
                    .unwrap_or(u64::MAX),
                hard: u64::try_from(crucible_engine::MAX_SIGNAL_FAULT_CAMPAIGN_BRANCHES)
                    .unwrap_or(u64::MAX),
            });
        }

        let mut charged_records = BTreeSet::new();
        let mut charged_bytes = 0usize;
        let mut discoveries = Vec::with_capacity(current_len);
        let configuration = loop_impl.configuration();
        let at = loop_impl.frontier();
        for frontier in (first..total_frontiers)
            .filter_map(|index| loop_impl.search_frontier(index))
            .filter(|frontier| {
                frontier.configuration == *configuration
                    && frontier.at >= quantum_start_frontier
                    && frontier.at <= at
            })
        {
            let discovery = crucible_engine::SignalFaultSelectable::from_frontier(frontier)
                .and_then(|selectable| selectable.discovery())
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("normalize live signal-fault campaign discovery: {error}"),
                })?;
            for (id, bytes) in [
                (
                    discovery.opportunity().declaration().content_id(),
                    discovery.declaration().canonical_bytes().len(),
                ),
                (
                    discovery.opportunity().domain().content_id(),
                    discovery.domain().canonical_bytes().len(),
                ),
                (
                    discovery
                        .opportunity()
                        .id()
                        .map_err(|error| SchedulerError::BoundaryViolation {
                            message: format!(
                                "identify live signal-fault campaign discovery: {error}"
                            ),
                        })?
                        .content_id(),
                    discovery.opportunity().canonical_bytes().len(),
                ),
            ] {
                if !charged_records.insert(id) {
                    continue;
                }
                charged_bytes = charged_bytes.checked_add(bytes).ok_or_else(|| {
                    SchedulerError::ResourceLimit {
                        field: "signal-fault campaign discovery bytes",
                        current: 0,
                        requested: u64::MAX,
                        configured: u64::try_from(
                            crucible_engine::campaign::MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES,
                        )
                        .unwrap_or(u64::MAX),
                        hard: u64::try_from(
                            crucible_engine::campaign::MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES,
                        )
                        .unwrap_or(u64::MAX),
                    }
                })?;
                if charged_bytes > crucible_engine::campaign::MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES
                {
                    return Err(SchedulerError::ResourceLimit {
                        field: "signal-fault campaign discovery bytes",
                        current: 0,
                        requested: u64::try_from(charged_bytes).unwrap_or(u64::MAX),
                        configured: u64::try_from(
                            crucible_engine::campaign::MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES,
                        )
                        .unwrap_or(u64::MAX),
                        hard: u64::try_from(
                            crucible_engine::campaign::MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES,
                        )
                        .unwrap_or(u64::MAX),
                    });
                }
            }
            discoveries.push(discovery);
        }
        Ok(discoveries)
    }

    pub(super) fn append_live_signal_fault_campaign_discoveries(
        &self,
        first: usize,
        quantum_start_frontier: VirtualTime,
        outcome: &mut QuantumOutcome,
    ) -> Result<(), SchedulerError> {
        outcome.discovered_choices.extend(
            self.signal_fault_campaign_discoveries_in_window_since(first, quantum_start_frontier)?,
        );
        Ok(())
    }
}
