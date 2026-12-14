//! Named reasons a production lifecycle boundary is not exact-checkpoint ready.
//!
//! Readiness and capture must agree: every state that portable capture or
//! hot-fork continuation capture refuses is also reported here as not ready,
//! so callers that poll readiness keep driving instead of attempting a capture
//! that fails closed.

use std::fmt;

use super::*;

/// Names the first condition that keeps the current boundary from an exact checkpoint.
///
/// Conditions are checked in a fixed order, so the reported reason is
/// deterministic for a given lifecycle state. Every reason is transient from
/// the caller's view: driving further ordinary quanta may settle it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProductionExactCheckpointNotReady {
    /// Host RUN outcomes are retained after a failed canonical publication.
    HeldHostOutcomes,
    /// A committed stop is still held as an unsettled host continuation.
    ///
    /// Held peer outcomes and the stopping RUN are host state that no exact
    /// checkpoint carries.
    UnsettledHostContinuation,
    /// A World-network preselection withholds a TX suffix published by replay.
    LiveNetworkPreselection,
    /// Branch-effect choices are pending at this boundary.
    BranchEffectChoices,
    /// Signal-fault replay branches are not yet applied.
    SignalFaultBranches,
    /// Emitted network output is still ahead of the shared frontier.
    PendingNetworkOutputs,
    /// A selectable catalog outside the initial execution boundary has not frozen.
    SelectableCatalogs,
    /// An admitted device coroutine on this node crosses the boundary.
    DeviceIo {
        /// Node whose device I/O is not quiescent.
        node: NodeId,
    },
    /// A selectable reply on this node is not checkpoint quiescent.
    SelectableReply {
        /// Node whose selectable reply is still in flight.
        node: NodeId,
    },
}

impl ProductionExactCheckpointNotReady {
    /// Returns the stable kebab-case token naming this reason in diagnostics.
    ///
    /// Node-scoped reasons share one token; the node is reported separately.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::HeldHostOutcomes => "held-host-outcomes",
            Self::UnsettledHostContinuation => "unsettled-host-continuation",
            Self::LiveNetworkPreselection => "live-network-preselection",
            Self::BranchEffectChoices => "branch-effect-choices",
            Self::SignalFaultBranches => "signal-fault-branches",
            Self::PendingNetworkOutputs => "pending-network-outputs",
            Self::SelectableCatalogs => "selectable-catalogs",
            Self::DeviceIo { .. } => "device-io",
            Self::SelectableReply { .. } => "selectable-reply",
        }
    }

    /// Returns the node a node-scoped reason names, if any.
    #[must_use]
    pub const fn node(&self) -> Option<&NodeId> {
        match self {
            Self::DeviceIo { node } | Self::SelectableReply { node } => Some(node),
            _ => None,
        }
    }
}

impl fmt::Display for ProductionExactCheckpointNotReady {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeldHostOutcomes => {
                formatter.write_str("host RUN outcomes are held after a failed publication")
            }
            Self::UnsettledHostContinuation => formatter.write_str(
                "physical checkpoint cannot retain held or unpublished host RUN outcomes",
            ),
            Self::LiveNetworkPreselection => {
                formatter.write_str("a World-network preselection withholds a TX suffix")
            }
            Self::BranchEffectChoices => {
                formatter.write_str("branch-effect choices are still pending")
            }
            Self::SignalFaultBranches => {
                formatter.write_str("signal-fault replay branches are still pending")
            }
            Self::PendingNetworkOutputs => {
                formatter.write_str("emitted network output is ahead of the shared frontier")
            }
            Self::SelectableCatalogs => formatter.write_str("a selectable catalog has not frozen"),
            Self::DeviceIo { node } => {
                write!(
                    formatter,
                    "device I/O on node {} is not quiescent",
                    node.name
                )
            }
            Self::SelectableReply { node } => {
                write!(
                    formatter,
                    "selectable reply on node {} is not quiescent",
                    node.name
                )
            }
        }
    }
}

impl ProductionVmLifecycleLoop {
    /// Names the first unsettled condition blocking `purpose`, if any.
    ///
    /// Conditions are checked in a deterministic order shared across exact
    /// checkpointing, hot-fork capture, graceful drain pause, and StateRoot v0
    /// probes. Returning `Ok(None)` guarantees [`Self::settle`] will accept
    /// the current boundary for the same `purpose`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a live node is missing from the backend
    /// set or its shared device-I/O state cannot be inspected consistently.
    pub fn unsettled(
        &mut self,
        purpose: SettlePurpose,
    ) -> Result<Option<UnsettledBoundary>, SchedulerError> {
        if let Some(refusal) = self.host_state_checkpoint_refusal() {
            return Ok(Some(UnsettledBoundary::CheckpointNotReady(refusal)));
        }

        if purpose == SettlePurpose::StateRootProbe {
            return Ok(None);
        }

        let _pending = self
            .authority
            .inner
            .backend_mut()
            .drain_pending_selectable_requests()?;
        let configuration = self.authority.inner.loop_impl().configuration().clone();
        let event_log_events = self.authority.inner.loop_impl().event_log().offset().events;
        let selectable_catalog_plans = self.authority.inner.backend().selectable_catalog_plans();
        let live_nodes = self
            .inputs
            .source
            .world()
            .vm_nodes()
            .iter()
            .filter(|node| {
                self.arena.node_service_states.get(&node.id)
                    == Some(&ProductionNodeServiceState::Running)
            })
            .map(|node| node.id.clone())
            .collect::<Vec<_>>();
        if !selectable_catalogs_checkpoint_ready(
            &configuration,
            self.arena.initial_lifecycle_observations_pending,
            event_log_events,
            &live_nodes,
            &selectable_catalog_plans,
        ) {
            return Ok(Some(UnsettledBoundary::CheckpointNotReady(
                ProductionExactCheckpointNotReady::SelectableCatalogs,
            )));
        }

        for node in live_nodes {
            if !self
                .authority
                .inner
                .backend_mut()
                .checkpoint_device_io_is_quiescent(&node)?
            {
                return Ok(Some(UnsettledBoundary::CheckpointNotReady(
                    ProductionExactCheckpointNotReady::DeviceIo { node },
                )));
            }
            if !self
                .authority
                .inner
                .backend_mut()
                .selectable_reply_is_checkpoint_quiescent(&node)?
            {
                return Ok(Some(UnsettledBoundary::CheckpointNotReady(
                    ProductionExactCheckpointNotReady::SelectableReply { node },
                )));
            }
        }

        if matches!(purpose, SettlePurpose::HotFork | SettlePurpose::DrainPause)
            && !self.arena.continuation_branches.is_empty()
        {
            return Ok(Some(UnsettledBoundary::UnappliedContinuationBranches));
        }

        if purpose == SettlePurpose::HotFork {
            if self.authority.debug_gateway.is_some()
                || self.authority.debug_attach.is_some()
                || self.authority.debug_gateway_teardown_required
                || self.authority.indeterminate_debug_candidate.is_some()
                || self.caches.checkpoint_targets.values().any(|state| {
                    !matches!(
                        state,
                        quantum_loop::ExactCheckpointPublicationState::Published(_)
                    )
                })
            {
                return Ok(Some(UnsettledBoundary::MutableDebugOrCheckpointOwnership));
            }
            if self.authority.node_lease_cleanup_failed
                || !self.authority.lifecycle_journal.nodes.is_empty()
                || !self.authority.run_manifest.staged_processes.is_empty()
                || !matches!(
                    self.authority.lifecycle_journal.phase,
                    ProductionLifecycleJournalPhase::Idle
                        | ProductionLifecycleJournalPhase::Committed
                )
            {
                return Ok(Some(UnsettledBoundary::UnsettledLifecycleJournal));
            }
        }

        Ok(None)
    }

    /// Verifies that the current lifecycle boundary is settled for `purpose`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] naming the first unsettled
    /// blocker, or propagates backend inspection errors.
    pub fn settle(&mut self, purpose: SettlePurpose) -> Result<(), SchedulerError> {
        if let Some(reason) = self.unsettled(purpose)? {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "production lifecycle is not settled for {}: {reason}",
                    purpose.label()
                ),
            });
        }
        Ok(())
    }

    /// Builds a [`crucible_engine::GuestTapeHeader`] capturing this lifecycle's
    /// current scheduler seed, nodes, lookahead edges, and modeled links.
    #[must_use]
    pub fn guest_tape_header(
        &self,
        scenario_name: impl Into<String>,
    ) -> crucible_engine::GuestTapeHeader {
        self.authority
            .inner
            .loop_impl()
            .guest_tape_header(scenario_name)
    }

    /// Snapshots the lifecycle's current canonical `EventLog` and `RunJournal`
    /// digests as a final [`crucible_engine::GuestTapeExpectedCheckpoint`].
    ///
    /// `state_root_v0_hex` is left as `None` because serialized `GuestTape`
    /// documents do not embed `StateRootWorldConfig`; callers comparing against
    /// `crucible-model diff-run` verify every cryptographic `EventLog` and
    /// `RunJournal` digest field byte-for-byte.
    #[must_use]
    pub fn guest_tape_expected_final(&mut self) -> crucible_engine::GuestTapeExpectedCheckpoint {
        self.authority.inner.loop_impl().guest_tape_expected_final()
    }

    /// Computes the non-gating StateRoot v0 verification digest at a settled boundary.
    ///
    /// Covers modeled `RunArena` state, scheduler continuation, and `JournalPosition`
    /// while excluding host paths, process generations, and live OS handles so thin,
    /// exact, and hot realizations at the same boundary yield the same digest.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if the boundary is unsettled for
    /// [`SettlePurpose::StateRootProbe`] or canonical continuation encoding fails.
    pub fn compute_state_root_v0(&mut self) -> Result<StateRootV0, SchedulerError> {
        self.settle(SettlePurpose::StateRootProbe)?;
        let scheduler = self
            .authority
            .inner
            .loop_impl()
            .checkpoint()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("capture scheduler continuation for state-root v0: {error}"),
            })?;
        let journal_position = self
            .authority
            .inner
            .loop_impl()
            .event_log()
            .journal_position();
        let configuration = self.authority.inner.loop_impl().configuration().clone();
        let assertion_state = self.arena.assertion_evaluator.checkpoint();
        let selectable_catalog_plans = self.authority.inner.backend().selectable_catalog_plans();
        let network_committed_frontier = self.authority.inner.committed_frontier();
        let fault_checkpoint_id = {
            let (sched, backend, interceptor, pending_outputs) =
                self.authority.inner.network_transaction_parts_mut();
            interceptor
                .checkpoint(sched, network_committed_frontier, pending_outputs, backend)
                .ok()
                .map(|checkpoint| checkpoint.id())
        };
        compute_state_root_v0(&StateRootV0Inputs {
            configuration: &configuration,
            scheduler: &scheduler,
            journal_position: &journal_position,
            trigger_state: &self.arena.trigger_state,
            assertion_state: &assertion_state,
            terminal_verdict: self.arena.terminal_verdict.as_ref(),
            terminal_cause: self.arena.checkpoint_terminal_cause.as_ref(),
            initial_lifecycle_observations_pending: self
                .arena
                .initial_lifecycle_observations_pending,
            node_service_states: &self.arena.node_service_states,
            failed_host_io: &self.arena.failed_host_io,
            selectable_catalog_plans: &selectable_catalog_plans,
            fault_checkpoint_id,
            recorded_controls: &self.arena.recorded_controls,
        })
    }

    /// Reports whether every live node can enter an exact checkpoint now.
    ///
    /// A false result means an already-admitted device coroutine crosses the
    /// current scheduler boundary, a selectable catalog outside the initial
    /// execution boundary has not frozen, emitted network output is still
    /// ahead of the shared frontier, or another condition named by
    /// [`ProductionExactCheckpointNotReady`] holds. The caller may drive
    /// another ordinary quantum and retry; checkpoint capture itself never
    /// advances through the deterministic completion coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a live node is missing from the backend
    /// set or its shared device-I/O state cannot be inspected consistently.
    pub fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(self.exact_checkpoint_refusal()?.is_none())
    }

    /// Names the first condition that keeps the current boundary from an exact checkpoint.
    ///
    /// Returns `None` exactly when [`Self::exact_checkpoint_ready`] reports
    /// true. Conditions are checked in a fixed order, so the named reason is
    /// deterministic for a given lifecycle state.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a live node is missing from the backend
    /// set or its shared device-I/O state cannot be inspected consistently.
    pub fn exact_checkpoint_refusal(
        &mut self,
    ) -> Result<Option<ProductionExactCheckpointNotReady>, SchedulerError> {
        Ok(self
            .unsettled(SettlePurpose::ExactCheckpoint)?
            .and_then(UnsettledBoundary::into_exact_checkpoint_not_ready))
    }

    // Host-side conditions need no backend inspection, so they are checked
    // before draining selectable requests or querying any live node.
    fn host_state_checkpoint_refusal(&self) -> Option<ProductionExactCheckpointNotReady> {
        use ProductionExactCheckpointNotReady as NotReady;

        if self.transients.pending_held_host_outcomes.is_some() {
            return Some(NotReady::HeldHostOutcomes);
        }
        // Capture refuses a held stop with unpublished peer RUNs or a poisoned
        // continuation; clean zero-peer GuestSelectable stops are faithfully
        // carried by VMState + shmem, and campaign marker parks hold no
        // continuation.
        if self
            .authority
            .inner
            .has_non_checkpointable_host_continuation()
        {
            return Some(NotReady::UnsettledHostContinuation);
        }
        // A World-network preselection is published by thin replay from an
        // earlier admitted ancestor; its withheld TX suffix is not snapshot state.
        if self.authority.inner.live_network_preselection().is_some() {
            return Some(NotReady::LiveNetworkPreselection);
        }
        if self
            .authority
            .inner
            .loop_impl()
            .pending_branch_effect_choice_count()
            != 0
        {
            return Some(NotReady::BranchEffectChoices);
        }
        if !self.arena.signal_fault_branches.is_empty() {
            return Some(NotReady::SignalFaultBranches);
        }
        if self
            .authority
            .inner
            .has_unadmitted_pending_network_outputs()
        {
            return Some(NotReady::PendingNetworkOutputs);
        }
        None
    }
}
