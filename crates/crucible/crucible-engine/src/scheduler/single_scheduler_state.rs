//! Scheduler construction, World/device attachment, materialization, faults, and lifecycle.

use super::*;
use crate::IoEventKind;

impl SingleScheduler {
    /// Builds a scheduler from a finite generated liveness scenario.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the fixed timeline shift cannot be
    /// represented or when an initial node counter cannot be projected onto the
    /// shared virtual timeline.
    pub fn new(scenario: SchedulerLivenessScenario) -> Result<Self, SchedulerError> {
        Self::new_with_event_log(scenario, EventLog::new())
    }

    /// Builds a production scheduler from a logical World and artifact store.
    ///
    /// This consumes every static topology product: VM participants must match
    /// the runtime scenario, LinkDefs become the effective lookahead graph and
    /// first-class network scheduling identities, and block/9p declarations are
    /// resolved from `store` into concrete [`DeviceSchedulingSubNode`](crate::DeviceSchedulingSubNode)
    /// values. Physical ring capacities and source numbers come from `policy` at
    /// this boundary and do not affect World/scenario identity. The per-device
    /// RNG uses the scenario's authoritative seed.
    ///
    /// The resulting scheduler implements [`QuantumLoop`], so it can be handed
    /// directly to the L4 session engine; trigger/control faults then update the
    /// attached live devices through the normal scheduler fault path.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerWorldInstantiationError::VmTopologyMismatch`] when the
    /// scenario's VM nodes do not exactly match the World, an I/O-instantiation
    /// error when an artifact cannot be resolved/validated, or a scheduler error
    /// when initial active faults or device horizons cannot be installed.
    pub fn from_world(
        scenario: SchedulerLivenessScenario,
        world: &World,
        store: &dyn DagStore,
        policy: WorldIoLayoutPolicy,
    ) -> Result<Self, SchedulerWorldInstantiationError> {
        let seed = scenario.configuration.def.seed();
        let mut scheduler = Self::new(scenario.with_world(world))?;
        scheduler.inventory_world = Some(Arc::new(world.clone()));
        let expected = scheduler
            .world_scheduling_nodes
            .iter()
            .filter(|node| node.kind == SchedulingNodeKind::Vm)
            .cloned()
            .collect::<Vec<_>>();
        let actual = scheduler
            .nodes
            .iter()
            .map(|node| node.id.clone())
            .collect::<Vec<_>>();
        if actual != expected {
            return Err(SchedulerWorldInstantiationError::VmTopologyMismatch { expected, actual });
        }

        for sub_node in instantiate_world_io_sub_nodes(world, store, seed, policy)? {
            scheduler
                .device_sub_nodes
                .entry(sub_node.target().clone())
                .or_default()
                .push(sub_node);
        }
        for sub_nodes in scheduler.device_sub_nodes.values_mut() {
            sub_nodes.sort_by(|left, right| left.sub_node().cmp(right.sub_node()));
        }
        scheduler.world_network_links = instantiate_world_network_links(world)?;
        scheduler.world_network_rng_positions = scheduler
            .world_network_links
            .keys()
            .map(|(link, _direction)| (link.clone(), 0))
            .collect();
        Ok(scheduler)
    }

    /// Builds a scheduler whose event log writes segments into `store`.
    ///
    /// Use this constructor when the scheduler and temporal graph share one
    /// content-addressed store: every non-empty EMIT appends canonical binary
    /// segment bytes at their BLAKE3 key before the quantum outcome is returned.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the fixed timeline shift cannot be
    /// represented or when an initial node counter cannot be projected onto the
    /// shared virtual timeline.
    pub fn new_with_event_log_segment_store(
        scenario: SchedulerLivenessScenario,
        store: Arc<dyn DagStore>,
    ) -> Result<Self, SchedulerError> {
        Self::new_with_event_log(scenario, EventLog::with_segment_store(store))
    }

    /// Builds a scheduler whose event log writes DAG segments into
    /// `segment_store` and seals Run Journal segments into `journal_store`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the fixed timeline shift cannot be
    /// represented or when an initial node counter cannot be projected onto the
    /// shared virtual timeline.
    pub fn new_with_event_log_and_journal_stores(
        scenario: SchedulerLivenessScenario,
        segment_store: Arc<dyn DagStore>,
        journal_store: Arc<dyn RunJournalSegmentStore>,
    ) -> Result<Self, SchedulerError> {
        Self::new_with_event_log(
            scenario,
            EventLog::with_segment_and_journal_stores(segment_store, journal_store),
        )
    }

    pub(super) fn new_with_event_log(
        scenario: SchedulerLivenessScenario,
        event_log: EventLog,
    ) -> Result<Self, SchedulerError> {
        let timeline = SharedTimeline::new();
        let configuration = scenario.canonical_configuration();
        let ready_point_counters = scenario.ready_point_counters;
        let mut nodes = scenario
            .nodes
            .into_iter()
            .map(RuntimeSchedulerNode::from)
            .collect::<Vec<_>>();
        for (node, counter) in ready_point_counters {
            let runtime = nodes
                .iter_mut()
                .find(|runtime| runtime.id == node)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "ready-point counter references unknown scheduler node {}:{:?}",
                        node.node.name, node.kind
                    ),
                })?;
            runtime.time_mapping.anchor_counter = counter;
            runtime.time_mapping.anchor_time = SimInstant::EPOCH;
        }
        nodes.sort_by(|left, right| left.id.cmp(&right.id));
        let mut run_subdivision_policies = scenario.run_subdivision_policies;
        run_subdivision_policies.sort();
        let mut preemption_requests = scenario.preemption_requests;
        preemption_requests.sort_by(preemption_decision_order);
        let mut vcpu_idle_snapshots = scenario.vcpu_idle_snapshots;
        assign_vcpu_idle_snapshots(
            &mut nodes,
            &mut vcpu_idle_snapshots,
            &run_subdivision_policies,
        )?;

        let frontier = frontier_for(&nodes, None)?;
        let trigger_actions = Arc::new(TriggerActionState::default());

        let world_scheduling_nodes = Arc::new(
            scenario
                .trigger_static_topology
                .as_ref()
                .map(|topology| topology.scheduling_nodes.iter().cloned().collect())
                .unwrap_or_default(),
        );
        let decision_seed = configuration.def.seed();
        let scheduler = Self {
            configuration,
            timeline,
            quantum_budget: scenario.quantum_budget,
            time_limit: scenario.time_limit,
            max_quantum_ticks: None,
            branch_frontier_cap: None,
            attempt_stop_frontier_cap: None,
            rendezvous: scenario.rendezvous,
            effective_topology: scenario.effective_topology,
            nodes,
            topology_changes: scenario.topology_changes,
            run_subdivision_policies,
            run_subdivision_records: Vec::new(),
            preemption_requests,
            preemption_applications: Vec::new(),
            control_admissions: Vec::new(),
            control_applications: Vec::new(),
            pending_events: scenario.pending_events,
            imported_io: Arc::new(BTreeMap::new()),
            inventory_world: None,
            fixed_input_generation: 0,
            fixed_input_in_progress: false,
            settled_fixed_input_events: Vec::new(),
            event_sequences: scenario.event_sequences,
            device_sub_nodes: BTreeMap::new(),
            world_network_links: BTreeMap::new(),
            world_network_rng_positions: BTreeMap::new(),
            world_network_decisions: Vec::new(),
            device_horizons: BTreeMap::new(),
            signal_fault_wakeup: None,
            trigger_wakeup: None,
            trigger_activation: None,
            #[cfg(test)]
            broken_device_delivery_stamp: false,
            control_inbox: Vec::new(),
            decision_seed,
            decision_rng_cursor: DecisionRngState::empty(),
            branch_network_choices: Vec::new(),
            app_random_branch_selections: BTreeMap::new(),
            search_frontiers: crate::chunked_vec::ChunkedVec::new(),
            event_log,
            trigger_actions,
            trigger_static_topology: scenario.trigger_static_topology.map(Arc::new),
            world_scheduling_nodes,
            frontier,
            quanta: 0,
            topology_epoch: 0,
            topology_change_applications: Vec::new(),
            rendezvous_records: crate::chunked_vec::ChunkedVec::new(),
            boundary_yields: 0,
            ceiling_publications: crate::chunked_vec::ChunkedVec::new(),
            lock_held: false,
            last_advance: None,
            last_topology_recompute: false,
            formal_sink: crate::formal_trace::FormalSinkSlot::none(),
            stream_tap: None,
            guest_tape_slot: crate::guest_tape::GuestTapeSlot::none(),
            guest_tape_storage: crate::guest_tape::GuestTapeStorageBuffer::new(),
        };
        Ok(scheduler)
    }

    /// Attaches an observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// to this scheduler and its underlying [`RunJournal`].
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn crate::formal_trace::FormalEventSink>) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// attached to this scheduler and its underlying [`RunJournal`].
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn crate::formal_trace::FormalEventSink>>) {
        self.event_log
            .set_formal_sink(sink.as_ref().map(Arc::clone));
        self.formal_sink.set(sink);
        if !self
            .formal_sink
            .is_enabled(crate::formal_trace::TraceChannel::NET_STREAM)
        {
            self.stream_tap = None;
        }
    }

    /// Attaches a zero-perturbation [`GuestTapeSink`](crate::guest_tape::GuestTapeSink)
    /// observer to this scheduler.
    #[must_use]
    pub fn with_guest_tape_sink(mut self, sink: Arc<dyn crate::guest_tape::GuestTapeSink>) -> Self {
        self.set_guest_tape_sink(Some(sink));
        self
    }

    /// Replaces or clears the zero-perturbation
    /// [`GuestTapeSink`](crate::guest_tape::GuestTapeSink) attached to this scheduler.
    pub fn set_guest_tape_sink(&mut self, sink: Option<Arc<dyn crate::guest_tape::GuestTapeSink>>) {
        if sink.is_none() {
            self.guest_tape_storage.clear();
        }
        self.guest_tape_slot.set(sink);
    }

    /// Reports whether a guest-tape observer sink is currently attached.
    #[inline]
    #[must_use]
    pub const fn has_guest_tape_sink(&self) -> bool {
        self.guest_tape_slot.is_attached()
    }

    /// Lazily stages one observed block operation for the next recorded
    /// [`GuestTapeStepRecord`](crate::guest_tape::GuestTapeStepRecord).
    ///
    /// Performs zero work and zero allocation when no guest-tape sink is attached.
    #[inline]
    pub fn observe_guest_tape_block_op(
        &mut self,
        make: impl FnOnce() -> crate::guest_tape::GuestTapeBlockOp,
    ) {
        if self.guest_tape_slot.is_attached() {
            self.guest_tape_storage.push_block_op(make());
        }
    }

    /// Lazily stages one observed 9P2000.L operation for the next recorded
    /// [`GuestTapeStepRecord`](crate::guest_tape::GuestTapeStepRecord).
    ///
    /// Performs zero work and zero allocation when no guest-tape sink is attached.
    #[inline]
    pub fn observe_guest_tape_ninep_op(
        &mut self,
        make: impl FnOnce() -> crate::guest_tape::GuestTapeNinepOp,
    ) {
        if self.guest_tape_slot.is_attached() {
            self.guest_tape_storage.push_ninep_op(make());
        }
    }

    /// Drains any storage operations staged for the current quantum.
    #[inline]
    pub(super) fn drain_staged_guest_tape_storage_ops(
        &mut self,
    ) -> (
        Vec<crate::guest_tape::GuestTapeBlockOp>,
        Vec<crate::guest_tape::GuestTapeNinepOp>,
    ) {
        if !self.guest_tape_slot.is_attached() {
            return (Vec::new(), Vec::new());
        }
        self.guest_tape_storage.drain()
    }

    /// Builds a [`GuestTapeHeader`](crate::guest_tape::GuestTapeHeader) capturing
    /// this scheduler's current seed, nodes, lookahead edges, and modeled links.
    #[must_use]
    pub fn guest_tape_header(
        &self,
        scenario_name: impl Into<String>,
    ) -> crate::guest_tape::GuestTapeHeader {
        let ticks_per_instruction = NodeCounter { ticks: 1 }.to_virtual().ticks;
        let nodes = self
            .nodes
            .iter()
            .map(|runtime| {
                let activity = match runtime.activity {
                    SchedulerNodeActivity::Runnable => "runnable",
                    SchedulerNodeActivity::Idle => "idle",
                    SchedulerNodeActivity::Halted => "halted",
                    SchedulerNodeActivity::Done => "done",
                };
                crate::guest_tape::GuestTapeNodeInit {
                    node_id: runtime.id.node.name.clone(),
                    initial_icount: runtime.counter.ticks,
                    ticks_per_instruction,
                    activity: Some(String::from(activity)),
                    local_deadline_ticks: None,
                    white_box_policy: None,
                }
            })
            .collect();
        let edges = self
            .effective_topology
            .edges
            .iter()
            .map(|edge| crate::guest_tape::GuestTapeEdgeInit {
                from_node: edge.from.node.name.clone(),
                to_node: edge.to.node.name.clone(),
                min_latency_ticks: edge.minimum_latency.ticks,
            })
            .collect();
        let links = self
            .world_network_links
            .values()
            .map(|runtime| crate::guest_tape::GuestTapeLinkInit {
                link_id: runtime.canonical_id.name.clone(),
                src_node: runtime.source().name.clone(),
                dst_node: runtime.target().name.clone(),
                base_latency_ticks: runtime.link.base_latency_ticks(),
                floor_ticks: Some(runtime.link.floor_ticks()),
                faults: None,
            })
            .collect();

        crate::guest_tape::GuestTapeHeader {
            scenario_name: scenario_name.into(),
            root_seed: self.decision_seed.decision_rng_root_seed(),
            nodes,
            edges,
            links,
            time_limit_ticks: Some(self.time_limit.ticks),
            seal_target_bytes: None,
            blocks: Vec::new(),
            nineps: Vec::new(),
            event_graph: Vec::new(),
            assertions: Vec::new(),
            signal_program: None,
        }
    }

    /// Snapshots the scheduler's current canonical `EventLog` and `RunJournal`
    /// digests as a final [`GuestTapeExpectedCheckpoint`](crate::guest_tape::GuestTapeExpectedCheckpoint).
    #[must_use]
    pub fn guest_tape_expected_final(&self) -> crate::guest_tape::GuestTapeExpectedCheckpoint {
        let offset = self.event_log.offset();
        let entry_prefix = self.event_log.entry_prefix_digest();
        let causal_prefix = self.event_log.causal_prefix_digest();
        crate::guest_tape::GuestTapeExpectedCheckpoint {
            frontier_ticks: Some(self.frontier.ticks),
            offset_prefix_hex: self.event_log.offset_prefix().to_hex(),
            offset_bytes: Some(offset.bytes),
            offset_events: Some(offset.events),
            entry_prefix_digest_hex: entry_prefix.digest().to_hex(),
            entry_prefix_count: Some(entry_prefix.entry_count()),
            causal_prefix_digest_hex: causal_prefix.digest().to_hex(),
            causal_prefix_count: Some(causal_prefix.causal_count()),
            elogseg_hex: None,
            segment_chain_digest_hex: Some(self.event_log.segment_chain_digest().digest().to_hex()),
            state_root_v0_hex: None,
        }
    }

    /// Projects one post-commit scheduler state and segment into a
    /// [`GuestTapeExpectedCheckpoint`](crate::guest_tape::GuestTapeExpectedCheckpoint).
    pub(super) fn guest_tape_step_checkpoint(
        &self,
        segment_bytes: &[u8],
    ) -> crate::guest_tape::GuestTapeExpectedCheckpoint {
        let mut checkpoint = self.guest_tape_expected_final();
        checkpoint.elogseg_hex =
            (!segment_bytes.is_empty()).then(|| crate::guest_tape::encode_lower_hex(segment_bytes));
        checkpoint
    }

    /// Projects one observed [`BackendNetworkOutput`] into a pure observer
    /// [`GuestTapeTxFrame`](crate::guest_tape::GuestTapeTxFrame) without mutating
    /// scheduler or link state.
    pub(super) fn guest_tape_tx_frame_for_output(
        &self,
        output: &BackendNetworkOutput,
    ) -> crate::guest_tape::GuestTapeTxFrame {
        let link_id = output
            .route
            .as_ref()
            .map(|route| route.link.name.clone())
            .or_else(|| {
                self.world_network_links
                    .values()
                    .find(|runtime| {
                        runtime.source() == &output.source
                            && runtime.target() == &output.destination
                    })
                    .map(|runtime| runtime.canonical_id.name.clone())
            })
            .or_else(|| {
                let mut matching = self
                    .world_network_links
                    .values()
                    .filter(|runtime| runtime.source() == &output.source);
                let first = matching.next()?;
                matching
                    .next()
                    .is_none()
                    .then(|| first.canonical_id.name.clone())
            })
            .unwrap_or_else(|| {
                crate::LinkId::for_endpoints(&output.source, &output.destination).name
            });

        crate::guest_tape::GuestTapeTxFrame {
            frame_id: output.sequence,
            link_id,
            payload_hex: crate::guest_tape::encode_lower_hex(&output.payload),
        }
    }

    /// Records one committed guest-boundary step to the attached guest-tape
    /// observer without perturbing simulation state or propagating panics.
    #[inline]
    pub(super) fn record_guest_tape_step(
        &self,
        make: impl FnOnce() -> crate::guest_tape::GuestTapeStepRecord,
    ) {
        self.guest_tape_slot.record_step(make);
    }

    /// Emits a channel-gated scheduler formal trace event without perturbing
    /// simulation state or propagating observer panics.
    #[inline]
    pub(super) fn emit_scheduler_formal_event(
        &self,
        make: impl FnOnce() -> crate::formal_trace::FormalTraceEvent,
    ) {
        self.formal_sink
            .emit(crate::formal_trace::TraceChannel::SCHEDULER, make);
    }

    /// Returns the current scheduler configuration.
    #[must_use]
    pub fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// Sets or clears the deterministic per-RUN virtual-time step cap.
    ///
    /// When `Some(step)` with `step > 0`, each individual node RUN is capped at
    /// `current_time + step` without lowering `time_limit` or prematurely
    /// parking the node `Idle`. `None` or `Some(0)` disables the cap.
    #[must_use]
    pub fn with_max_quantum_ticks(mut self, max_quantum_ticks: Option<u64>) -> Self {
        self.set_max_quantum_ticks(max_quantum_ticks);
        self
    }

    /// Replaces or clears the deterministic per-RUN virtual-time step cap.
    ///
    /// `None` or `Some(0)` disables the cap.
    pub fn set_max_quantum_ticks(&mut self, max_quantum_ticks: Option<u64>) {
        self.max_quantum_ticks = max_quantum_ticks.filter(|step| *step > 0);
    }

    /// Returns the active deterministic per-RUN virtual-time step cap, if set.
    #[must_use]
    pub const fn max_quantum_ticks(&self) -> Option<u64> {
        self.max_quantum_ticks
    }

    /// Replaces the exact global wakeup requested by signal-driven bindings.
    ///
    /// The wakeup is folded into every live node's effective exact horizon so
    /// the shared frontier reaches the evaluation coordinate without polling.
    /// `None` disarms the wakeup when no cadence or residence transition is due.
    /// A nanosecond coordinate between representable icounts is rounded upward,
    /// so a modeled delay is never shortened by the machine time scale.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when the requested wakeup
    /// is not strictly after the current shared frontier or upward alignment
    /// overflows the virtual-time representation.
    pub fn set_signal_fault_wakeup(
        &mut self,
        wakeup_ticks: Option<u64>,
    ) -> Result<(), SchedulerError> {
        if let Some(wakeup_ticks) = wakeup_ticks
            && wakeup_ticks <= self.frontier.ticks
        {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "signal fault wakeup {wakeup_ticks} must be after scheduler frontier {}",
                    self.frontier.ticks
                ),
            });
        }
        self.signal_fault_wakeup = wakeup_ticks.map(|ticks| SimInstant { ticks });
        Ok(())
    }

    /// Returns the armed exact signal-fault evaluation boundary.
    #[must_use]
    pub const fn signal_fault_wakeup(&self) -> Option<SimInstant> {
        self.signal_fault_wakeup
    }

    /// Installs the next exact event-graph transition before advancing any node.
    ///
    /// This derived deadline is independent of signal-fault cadence. It caps
    /// running and idle nodes, and is recomputed by the lifecycle owner after
    /// trigger settlement or restoration of durable trigger state. `None`
    /// disarms it without changing other exact horizons. `activation` names
    /// the next possible time-driven activation; a bookkeeping wakeup alone must
    /// not prevent a `Quiescent` predicate from observing an idle system.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if the deadline is not
    /// strictly after the shared frontier. An activation without a
    /// wakeup, or preceding that wakeup, is also rejected. No live node may
    /// already have advanced beyond the new global deadline.
    pub fn set_trigger_wakeup(
        &mut self,
        wakeup: Option<VirtualTime>,
        activation: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        if activation.is_some_and(|at| wakeup.is_none_or(|wake| at < wake)) {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "trigger activation must have an equal or earlier evaluation wakeup",
                ),
            });
        }
        for wakeup in [wakeup, activation].into_iter().flatten() {
            if wakeup.ticks <= self.frontier.ticks {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "trigger deadline {} must be after frontier {}",
                        wakeup.ticks, self.frontier.ticks
                    ),
                });
            }
            for node in &self.nodes {
                if !matches!(
                    self.effective_node_activity(node),
                    SchedulerNodeActivity::Halted | SchedulerNodeActivity::Done
                ) && self.node_current_time(node)?.ticks > wakeup.ticks
                {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "trigger deadline {} is behind live node {}",
                            wakeup.ticks, node.id.node.name
                        ),
                    });
                }
            }
        }
        self.trigger_wakeup = wakeup.map(|at| SimInstant { ticks: at.ticks });
        self.trigger_activation = activation.map(|at| SimInstant { ticks: at.ticks });
        Ok(())
    }

    /// Returns the derived exact event-graph evaluation boundary.
    #[must_use]
    pub const fn trigger_wakeup(&self) -> Option<SimInstant> {
        self.trigger_wakeup
    }

    /// Installs a deterministic exact-completion I/O sub-node (disk/9p) on its target VM node.
    ///
    /// The sub-node's in-flight head delivery icount is the **real** source of the
    /// owning node's exact I/O-completion horizon term, so an otherwise-idle
    /// requester is fast-forwarded to the scheduler-time projection of its next
    /// exact I/O completion, and
    /// [`SingleScheduler::resolve_device_completions`] delivers the completion at
    /// that exact delivery icount's scheduler-time projection in the canonical
    /// `(delivery_icount, src_node, seq)` order. Several sub-nodes
    /// may target one VM node; their horizon terms are folded with `min`.
    ///
    /// Submit requests through the returned sub-node before driving the scheduler;
    /// fold the device's live in-flight head into the node's horizon with
    /// [`SingleScheduler::refresh_device_horizons`].
    #[must_use]
    pub fn with_device_sub_node(
        mut self,
        sub_node: crate::device_subnode::DeviceSchedulingSubNode,
    ) -> Self {
        self.device_sub_nodes
            .entry(sub_node.target().clone())
            .or_default()
            .push(sub_node);
        self
    }

    /// Projects a resolved World network delivery into host-observed trigger input.
    ///
    /// Routing resolved deliveries through the frontier-gated observation queue
    /// keeps black-box timestamps bounded by the conservative frontier, so a
    /// leading node's `BackendInput` cannot commit ahead of earlier buffered
    /// observations from lagging siblings.
    pub(super) fn resolved_network_observation(
        &self,
        event: &ScheduledEvent,
    ) -> Option<ObservableEvent> {
        let ScheduledEventPayload::BackendInput(input) = &event.payload else {
            return None;
        };
        let link = self
            .world_network_links
            .values()
            .find(|runtime| &runtime.scheduler_node == event.key.producer())
            .map(|runtime| runtime.canonical_id.clone())?;
        Some(ObservableEvent::network_delivered(
            event.key.virtual_time(),
            Some(link),
            input.payload.clone(),
        ))
    }

    /// Projects a resolved World I/O delivery into host-observed trigger input.
    ///
    /// The scheduled completion is already authoritative for its exact time,
    /// owner, and producer sub-node. A 9p producer has an exact public event
    /// class. Block operations retain the generic completion class because the
    /// current scheduled-event payload does not carry the original operation.
    pub(super) fn resolved_io_observation(
        &self,
        event: &ScheduledEvent,
    ) -> Result<Option<ObservableEvent>, SchedulerError> {
        let ScheduledEventPayload::IoCompletion(completion) = &event.payload else {
            return Ok(None);
        };
        let (owner, device) = self
            .device_sub_nodes
            .iter()
            .flat_map(|(owner, devices)| devices.iter().map(move |device| (owner, device)))
            .find(|(_owner, device)| device.sub_node() == &completion.sub_node)
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!(
                    "resolved I/O completion names unknown sub-node `{}`",
                    completion.sub_node.node.name,
                ),
            })?;
        if owner != &completion.target || device.target() != &completion.target {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "resolved I/O completion from sub-node `{}` targets `{}` instead of owner `{}`",
                    completion.sub_node.node.name, completion.target.name, owner.name,
                ),
            });
        }
        let kind = if device.ninep_device().is_some() {
            IoEventKind::NineP
        } else {
            IoEventKind::Any
        };
        Ok(Some(ObservableEvent::io_completion(
            event.key.virtual_time(),
            completion.target.clone(),
            kind,
            completion.payload.clone(),
        )))
    }

    /// **Test-only.** Forces I/O completions to be stamped at the consumer's
    /// frontier icount instead of their exact `delivery_icount`, modeling the
    /// freeze-time bug.
    ///
    /// Exists solely to prove the determinism gates are falsifiable: with this
    /// set, a scenario whose requester reaches a completion at a frontier
    /// *different* from the completion's exact icount produces a different
    /// resolved order, so the gate goes red. Never used in production.
    #[cfg(test)]
    pub(crate) fn with_broken_device_delivery_stamp(mut self) -> Self {
        self.broken_device_delivery_stamp = true;
        self
    }

    /// Returns whether any device sub-node holds an undelivered completion.
    ///
    /// While any I/O completion is still in flight the system is not quiescent,
    /// even when every node is parked `Idle`.
    #[must_use]
    pub fn has_undelivered_device_completion(&self) -> bool {
        self.device_sub_nodes
            .values()
            .flatten()
            .any(|sub_node| sub_node.next_exact_local_event().is_some())
            || self
                .world_network_links
                .values()
                .any(|runtime| runtime.link.next_exact_local_event().is_some())
    }

    /// Returns the earliest undelivered device completion for `node` due
    /// **strictly after** `instant`, if any.
    ///
    /// Scans every targeting sub-node's next exact local event; used to keep a
    /// requester `Runnable` when it still owes a later completion, so an idle park
    /// can never strand a sequential read.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::TimeConversion`] when a completion delivery
    /// icount cannot be converted under the timeline shift.
    pub fn device_completion_due_after(
        &self,
        node: &SchedulerNodeId,
        instant: SimInstant,
    ) -> Result<Option<SimInstant>, SchedulerError> {
        let mut earliest: Option<SimInstant> = None;
        if let Some(sub_nodes) = self.device_sub_nodes.get(&node.node) {
            for sub_node in sub_nodes {
                if let Some(delivery_icount) = sub_node.next_exact_local_event() {
                    let due = self.vm_delivery_time_for_tick(
                        &node.node,
                        SimInstant {
                            ticks: delivery_icount,
                        },
                    )?;
                    if due > instant {
                        earliest = Some(match earliest {
                            Some(current) => current.min(due),
                            None => due,
                        });
                    }
                }
            }
        }
        for runtime in self
            .world_network_links
            .values()
            .filter(|runtime| runtime.target() == &node.node)
        {
            if let Some(delivery_icount) = runtime.link.next_exact_local_event() {
                let due = self.network_time_for_tick(delivery_icount);
                if due > instant {
                    earliest = Some(earliest.map_or(due, |current| current.min(due)));
                }
            }
        }
        Ok(earliest)
    }

    /// Folds every device sub-node's in-flight head into its target node's exact
    /// I/O-completion horizon term and re-activates a parked target that still
    /// owes a completion.
    ///
    /// Called at the start of each quantum so the horizon the scheduler reads is
    /// the device's *current* next completion — the real exact local event with no
    /// conservative slack. The earliest undelivered completion per target is
    /// recorded in `device_horizons`, which `effective_exact_local_event` mins into
    /// the node's effective horizon. No deliverable event is injected, so delivery
    /// stays solely on the RESOLVE path through
    /// [`resolve_device_completions`](Self::resolve_device_completions) and is
    /// never double-counted; the term is recomputed from scratch so a refresh is
    /// idempotent.
    ///
    /// # Re-activation of an idle requester
    ///
    /// A node parks `Idle` at one completion's exact icount; its *next* sequential
    /// completion is a fresh exact local event it must still advance to. So
    /// whenever a targeting sub-node has an undelivered completion this flips the
    /// node back to `Runnable`, so it is re-PICKed and advanced to the next
    /// completion — without this an idle requester would silently drop a normal
    /// sequential read.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::TimeConversion`] when a completion delivery
    /// icount cannot be converted under the timeline shift.
    pub fn refresh_device_horizons(&mut self) -> Result<(), SchedulerError> {
        // Fast path: when no device sub-nodes are installed and no directed
        // network link has an in-flight frame, avoid allocating or rebuilding
        // the horizon table.
        if self.device_sub_nodes.is_empty()
            && self
                .world_network_links
                .values()
                .all(|runtime| runtime.link.next_exact_local_event().is_none())
        {
            if !self.device_horizons.is_empty() {
                self.device_horizons.clear();
            }
            return Ok(());
        }

        let horizons = self.compute_device_horizons()?;
        if horizons.is_empty() {
            if !self.device_horizons.is_empty() {
                self.device_horizons.clear();
            }
            return Ok(());
        }
        self.device_horizons = horizons;
        for target in self.device_horizons.keys() {
            // Re-activate a parked requester so the next sequential completion is
            // observed; a `Runnable` node is left as-is.
            if let Some(runtime) = self
                .nodes
                .iter_mut()
                .find(|runtime| &runtime.id.node == target)
                && runtime.activity == SchedulerNodeActivity::Idle
            {
                runtime.activity = SchedulerNodeActivity::Runnable;
            }
        }
        Ok(())
    }

    /// Computes the earliest undelivered completion virtual time per target node
    /// without mutating scheduler state.
    pub(super) fn compute_device_horizons(
        &self,
    ) -> Result<BTreeMap<NodeId, SimInstant>, SchedulerError> {
        if self.device_sub_nodes.is_empty()
            && self
                .world_network_links
                .values()
                .all(|runtime| runtime.link.next_exact_local_event().is_none())
        {
            return Ok(BTreeMap::new());
        }

        // Recompute the earliest undelivered completion per target; the in-flight
        // queues are the single source of truth. Ordered by `NodeId` (BTreeMap
        // iteration) so the refresh is deterministic.
        let mut horizons: BTreeMap<NodeId, SimInstant> = BTreeMap::new();
        for (target, sub_nodes) in &self.device_sub_nodes {
            let mut earliest: Option<SimInstant> = None;
            for sub_node in sub_nodes {
                if let Some(delivery_icount) = sub_node.next_exact_local_event() {
                    let instant = self.vm_delivery_time_for_tick(
                        target,
                        SimInstant {
                            ticks: delivery_icount,
                        },
                    )?;
                    earliest = Some(earliest.map_or(instant, |current| current.min(instant)));
                }
            }
            if let Some(instant) = earliest {
                horizons.insert(target.clone(), instant);
            }
        }
        for runtime in self.world_network_links.values() {
            let target = runtime.target();
            let Some(delivery_icount) = runtime.link.next_exact_local_event() else {
                continue;
            };
            let instant = self.network_time_for_tick(delivery_icount);
            horizons
                .entry(target.clone())
                .and_modify(|current| *current = (*current).min(instant))
                .or_insert(instant);
        }
        Ok(horizons)
    }

    /// Drops every resolved network frame on one exact directed World route.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when the endpoint pair is
    /// not exactly one admitted directed World link, a frame count overflows,
    /// or recomputing exact device horizons fails.
    pub fn drop_network_inflight_for_route(
        &mut self,
        source: &NodeId,
        destination: &NodeId,
    ) -> Result<NetworkInFlightDropEvidence, SchedulerError> {
        let keys = self
            .world_network_links
            .iter()
            .filter(|(_key, runtime)| runtime.source() == source && runtime.target() == destination)
            .map(|(key, _runtime)| key.clone())
            .collect::<Vec<_>>();
        let [key] = keys.as_slice() else {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "network transition route `{}` to `{}` resolves to {} directed World links",
                    source.name,
                    destination.name,
                    keys.len()
                ),
            });
        };
        let runtime = self.world_network_links.get_mut(key).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from(
                    "network transition route disappeared after exact resolution",
                ),
            }
        })?;
        let dropped = runtime.link.drop_inflight();
        let frame_count =
            u64::try_from(dropped.len()).map_err(|_error| SchedulerError::BoundaryViolation {
                message: String::from("dropped network frame count exceeds the evidence width"),
            })?;
        let direction = match runtime.direction {
            NetworkLinkDirection::EndpointAToEndpointB => "a-to-b",
            NetworkLinkDirection::EndpointBToEndpointA => "b-to-a",
        };
        let frames = dropped
            .into_iter()
            .map(|delivery| NetworkDroppedFrameEvidence {
                delivery_icount: delivery.key.delivery_icount,
                source_slot: delivery.key.src_node,
                delivery_sequence: delivery.key.seq,
                frame_id: delivery.frame_id,
                payload: delivery.payload,
            })
            .collect::<Vec<_>>();
        let mut material = Vec::new();
        append_len_prefixed(&mut material, runtime.canonical_id.name.as_bytes())?;
        append_len_prefixed(&mut material, direction.as_bytes())?;
        material.extend_from_slice(&frame_count.to_be_bytes());
        for frame in &frames {
            material.extend_from_slice(&frame.delivery_icount.to_be_bytes());
            material.extend_from_slice(&frame.source_slot.to_be_bytes());
            material.extend_from_slice(&frame.delivery_sequence.to_be_bytes());
            material.extend_from_slice(&frame.frame_id.to_be_bytes());
            append_len_prefixed(&mut material, &frame.payload)?;
        }
        let evidence = ContentHash::from_bytes(&material);
        let result = NetworkInFlightDropEvidence {
            link: runtime.canonical_id.clone(),
            direction: runtime.direction,
            frame_count,
            frames,
            evidence,
        };
        self.refresh_device_horizons()?;
        Ok(result)
    }

    /// Returns a canonical identity for scheduler-owned network continuation state.
    ///
    /// The digest covers every directed link, its mutable sequencing cursors,
    /// and every full in-flight response. It deliberately excludes process-local
    /// addresses and map allocation details.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if any variable-width field
    /// cannot be represented by the canonical length prefix.
    pub fn network_continuation_digest(&self) -> Result<ContentHash, SchedulerError> {
        // Link timing fields switched from whole nanoseconds to exact ticks.
        let mut material = b"crucible.network-continuation.v2\0".to_vec();
        for ((link, direction), runtime) in &self.world_network_links {
            append_len_prefixed(&mut material, link.name.as_bytes())?;
            material.push(match direction {
                NetworkLinkDirection::EndpointAToEndpointB => 1,
                NetworkLinkDirection::EndpointBToEndpointA => 2,
            });
            let snapshot = runtime.link.snapshot();
            material.extend_from_slice(&snapshot.current_icount.to_be_bytes());
            material.extend_from_slice(&snapshot.ticks_per_ns.to_be_bytes());
            material.extend_from_slice(&snapshot.src_node.to_be_bytes());
            material.extend_from_slice(&snapshot.base_latency_ticks.to_be_bytes());
            material.extend_from_slice(&snapshot.floor_ticks.to_be_bytes());
            material.extend_from_slice(&snapshot.next_seq.to_be_bytes());
            material.push(u8::from(snapshot.lookahead_recompute_pending));
            material.extend_from_slice(&snapshot.rng_position.to_be_bytes());
            let inflight_count = u64::try_from(snapshot.inflight.len()).map_err(|_error| {
                SchedulerError::BoundaryViolation {
                    message: String::from(
                        "network continuation frame count exceeds the canonical width",
                    ),
                }
            })?;
            material.extend_from_slice(&inflight_count.to_be_bytes());
            for pending in &snapshot.inflight {
                material.extend_from_slice(&pending.key.delivery_icount.to_be_bytes());
                material.extend_from_slice(&pending.key.src_node.to_be_bytes());
                material.extend_from_slice(&pending.key.seq.to_be_bytes());
                material.extend_from_slice(&pending.response.request_id.to_be_bytes());
                material.push(match pending.response.status {
                    crucible_device::ResponseStatus::Ok => 1,
                    crucible_device::ResponseStatus::Error => 2,
                });
                append_len_prefixed(&mut material, &pending.response.payload)?;
            }
        }
        for (link, position) in &self.world_network_rng_positions {
            append_len_prefixed(&mut material, link.name.as_bytes())?;
            material.extend_from_slice(&position.to_be_bytes());
        }
        Ok(ContentHash::from_bytes(&material))
    }

    /// RESOLVEs every device completion for `node` due at or before
    /// `consumer_icount`.
    ///
    /// Drains each targeting sub-node's due completions in the canonical
    /// `(delivery_icount, src_node, seq)` order, mints each event's `sequence`
    /// from the live [`EventSequenceState`] for its `(sub_node, target)` pair,
    /// and returns the [`IoCompletion`] events plus the fault [`Decision`]s they
    /// drew, all in delivery order. The completion is made visible at the
    /// scheduler-time projection of **exactly** its `delivery_icount`, never the
    /// consumer's `consumer_icount` frontier.
    ///
    /// # Errors
    ///
    /// This currently never returns an error; the `Result` is kept for forward
    /// compatibility with sequence-exhaustion guards.
    pub fn resolve_device_completions(
        &mut self,
        node: &SchedulerNodeId,
        consumer_icount: u64,
    ) -> Result<(Vec<ScheduledEvent>, Vec<Decision>), SchedulerError> {
        let mut events = Vec::new();
        let mut decisions = Vec::new();
        // Collect every due completion across this node's sub-nodes first (the
        // borrow of `sub_nodes` ends here), then mint sequences against the
        // scheduler-owned counter on the live RESOLVE path.
        let mut due: Vec<crate::device_subnode::DeviceDelivery> = Vec::new();
        if let Some(sub_nodes) = self.device_sub_nodes.get_mut(&node.node) {
            for sub_node in sub_nodes.iter_mut() {
                due.extend(sub_node.deliver_due(consumer_icount));
            }
        }
        // Canonical (delivery_icount, then producer sub-node id) order so the
        // resolved order is a pure function of the keys, not host iteration.
        due.sort_by(|left, right| {
            (
                left.delivery_icount,
                &left.sub_node,
                left.source_node,
                left.sequence,
            )
                .cmp(&(
                    right.delivery_icount,
                    &right.sub_node,
                    right.source_node,
                    right.sequence,
                ))
        });
        for delivery in due {
            let completion_decisions =
                self.project_device_decisions_for_vm_time(&node.node, delivery.decisions)?;
            decisions.extend(completion_decisions);

            let Some(mut completion) = delivery.completion else {
                continue;
            };
            let producer = completion.sub_node.clone();
            let consumer = SchedulerNodeId {
                node: completion.target.clone(),
                kind: SchedulingNodeKind::Vm,
            };
            // On the LIVE path the sequence comes from the owned counter.
            let sequence = self.event_sequences.next_sequence(&producer, &consumer);
            self.event_sequences.set_next_sequence(
                producer.clone(),
                consumer.clone(),
                sequence + 1,
            );
            // The completion is made visible at the scheduler-time projection of
            // EXACTLY its delivery icount — never the consumer's frontier. The test-only broken stamp models the
            // freeze-time bug to prove the gates catch it.
            let stamp_icount = completion.delivery_tick.ticks;
            #[cfg(test)]
            let stamp_icount = if self.broken_device_delivery_stamp {
                consumer_icount
            } else {
                stamp_icount
            };
            let instant = self.vm_delivery_time_for_tick(
                &completion.target,
                SimInstant {
                    ticks: stamp_icount,
                },
            )?;
            completion.delivery_tick = instant;
            let key = ScheduledEventKey::new(
                SharedTimelineKey {
                    virtual_time: instant,
                    node: consumer,
                    sequence,
                },
                producer,
            );
            events.push(ScheduledEvent {
                key,
                payload: ScheduledEventPayload::IoCompletion(completion),
            });
        }

        let consumer_time = self.node_time_for_counter(
            &self.nodes[self.vm_node_index(&node.node)?],
            NodeCounter {
                ticks: consumer_icount,
            },
        )?;
        let network_consumer_tick = self.network_tick_for_time(consumer_time);
        let mut network_due = Vec::new();
        for runtime in self
            .world_network_links
            .values_mut()
            .filter(|runtime| runtime.target() == &node.node)
        {
            let deliveries = runtime
                .link
                .advance_to(network_consumer_tick)
                .map_err(|source| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "World network link {:?} ({:?}) could not advance to logical consumer tick {network_consumer_tick}: {source}",
                        runtime.canonical_id.name, runtime.direction
                    ),
                }
            })?;
            for delivery in deliveries {
                network_due.push((
                    delivery,
                    runtime.scheduler_node.clone(),
                    runtime.source().clone(),
                    runtime.target().clone(),
                ));
            }
        }
        network_due.sort_by(|left, right| {
            (&left.0.key, &left.1, &left.2, &left.3).cmp(&(
                &right.0.key,
                &right.1,
                &right.2,
                &right.3,
            ))
        });
        for (delivery, producer, _source, target) in network_due {
            let consumer = SchedulerNodeId {
                node: target.clone(),
                kind: SchedulingNodeKind::Vm,
            };
            let sequence = self.event_sequences.next_sequence(&producer, &consumer);
            self.event_sequences.set_next_sequence(
                producer.clone(),
                consumer.clone(),
                sequence.saturating_add(1),
            );
            let instant = self.network_time_for_tick(delivery.delivery_icount());
            let key = ScheduledEventKey::new(
                SharedTimelineKey {
                    virtual_time: instant,
                    node: consumer,
                    sequence,
                },
                producer,
            );
            events.push(ScheduledEvent {
                key,
                payload: ScheduledEventPayload::BackendInput(BackendInput {
                    node: target,
                    payload: delivery.payload,
                }),
            });
        }
        events.sort_by(|left, right| left.key.cmp(&right.key));
        // Reconcile the cached device horizon term with the in-flight queues now
        // that this target's due completions have drained: a delivered head is no
        // longer a future exact local event, so the term must drop or fall back to
        // the next in-flight head IMMEDIATELY (not wait for the next pre-PICK
        // refresh). Otherwise a stale term would keep the node non-quiescent and
        // distort its effective horizon after the completion was already resolved.
        let mut next_head: Option<SimInstant> = None;
        if let Some(sub_nodes) = self.device_sub_nodes.get(&node.node) {
            for sub_node in sub_nodes {
                if let Some(delivery_icount) = sub_node.next_exact_local_event() {
                    let instant = self.vm_delivery_time_for_tick(
                        &node.node,
                        SimInstant {
                            ticks: delivery_icount,
                        },
                    )?;
                    next_head = Some(next_head.map_or(instant, |current| current.min(instant)));
                }
            }
        }
        for runtime in self
            .world_network_links
            .values()
            .filter(|runtime| runtime.target() == &node.node)
        {
            if let Some(delivery_tick) = runtime.link.next_exact_local_event() {
                let instant = self.network_time_for_tick(delivery_tick);
                next_head = Some(next_head.map_or(instant, |current| current.min(instant)));
            }
        }
        match next_head {
            Some(instant) => {
                self.device_horizons.insert(node.node.clone(), instant);
            }
            None => {
                self.device_horizons.remove(&node.node);
            }
        }
        Ok((events, decisions))
    }

    /// Returns the current shared-timeline frontier.
    #[must_use]
    pub fn frontier(&self) -> VirtualTime {
        self.frontier
    }

    /// Returns the number of quanta already driven.
    #[must_use]
    pub fn quanta(&self) -> u64 {
        self.quanta
    }

    /// Returns the event-log offset reached by completed scheduler EMIT phases.
    #[must_use]
    pub fn event_log_offset(&self) -> EventLogOffset {
        self.event_log.offset()
    }

    /// Returns the scheduler-owned unified event log.
    ///
    /// The returned capability is read-only. Live backend adapters append
    /// through [`QuantumLoop`] so dense sequencing and condition-prefix
    /// validation remain scheduler-owned.
    #[must_use]
    pub const fn event_log(&self) -> &EventLog {
        &self.event_log
    }

    /// Returns a cheap `Send + Sync` reader handle over the scheduler's unified Run Journal.
    #[must_use]
    pub fn run_journal_handle(&self) -> RunJournalHandle {
        self.event_log.run_journal_handle()
    }

    /// Captures the scheduler's current [`JournalPosition`] without forcing a segment seal.
    #[must_use]
    pub fn journal_position(&self) -> JournalPosition {
        self.event_log.journal_position()
    }

    /// Returns the running O(1) entry-prefix digest of the scheduler's event stream.
    #[must_use]
    pub const fn entry_prefix_digest(&self) -> EntryPrefixDigest {
        self.event_log.entry_prefix_digest()
    }

    /// Returns the running O(1) causal-prefix digest of the scheduler's event stream.
    #[must_use]
    pub const fn causal_prefix_digest(&self) -> CausalPrefixDigest {
        self.event_log.causal_prefix_digest()
    }

    /// Returns the scheduler-owned condition-evaluation prefix.
    #[must_use]
    pub fn condition_event_log_prefix(&self) -> &ConditionEventLogPrefix {
        self.event_log.condition_prefix()
    }

    /// Returns the scheduler-owned trigger action state.
    #[must_use]
    pub fn trigger_actions(&self) -> &TriggerActionState {
        &self.trigger_actions
    }

    /// Captures the scheduler-owned state that must survive a materialized checkpoint.
    #[must_use]
    pub fn materialized_scheduler_state(&self) -> SchedulerState {
        match self.materialized_scheduler_state_with_payload_refs(|payload| {
            Ok::<_, std::convert::Infallible>(ContentHash::from_bytes(payload))
        }) {
            Ok(state) => state,
            Err(never) => match never {},
        }
    }

    pub(super) fn materialized_scheduler_state_with_payload_refs<E>(
        &self,
        mut payload_ref: impl FnMut(&[u8]) -> Result<ContentHash, E>,
    ) -> Result<SchedulerState, E> {
        let mut state = SchedulerState::empty();
        state.pending_frames = pending_frames_from_scheduled_events(&self.pending_events);
        state
            .horizons
            .extend(self.device_horizons.iter().map(|(node, horizon)| {
                (
                    node.clone(),
                    VirtualTime {
                        ticks: horizon.ticks,
                    },
                )
            }));
        for runtime in self.world_network_links.values() {
            let snapshot = runtime.link.snapshot();
            let inflight = snapshot
                .inflight
                .iter()
                .map(|pending| {
                    Ok(NetworkLinkPendingFrame {
                        sequence: pending.key.seq,
                        delivery_icount: Icount {
                            retired: pending.key.delivery_icount,
                        },
                        frame_id: pending.response.request_id,
                        payload: payload_ref(&pending.response.payload)?,
                    })
                })
                .collect::<Result<Vec<_>, E>>()?;
            state.network_link_cursors.insert(
                runtime.fault_id.clone(),
                crate::NetworkLinkRuntimeCursor {
                    current_icount: snapshot.current_icount,
                    next_sequence: snapshot.next_seq,
                    rng_position: self
                        .world_network_rng_positions
                        .get(&runtime.canonical_id)
                        .copied()
                        .unwrap_or(snapshot.rng_position),
                    inflight: inflight.clone(),
                },
            );
            if !inflight.is_empty() {
                let frames = state
                    .pending_frames
                    .entry(runtime.target().clone())
                    .or_default();
                frames.extend(inflight.iter().map(|pending| PendingFrame {
                    source: runtime.source().clone(),
                    sequence: u64::from(pending.sequence),
                    delivery_icount: pending.delivery_icount,
                    payload: pending.payload,
                }));
                frames.sort_by(|left, right| {
                    (left.delivery_icount, &left.source, left.sequence).cmp(&(
                        right.delivery_icount,
                        &right.source,
                        right.sequence,
                    ))
                });
            }
        }
        state.event_sequences = self.event_sequences.clone();
        state.topology_epoch = self.topology_epoch;
        state.effective_topology_edges = self.effective_topology.edges().to_vec();
        state.pending_topology_changes = self.topology_changes.clone();
        state.pending_device_decisions = self.world_network_decisions.clone();
        state.search_frontier = SearchFrontierChoices::empty();
        Ok(state)
    }

    /// Returns the world-derived static topology used for trigger action validation.
    #[must_use]
    pub fn trigger_static_topology(&self) -> Option<&WorldStaticTopology> {
        self.trigger_static_topology.as_deref()
    }

    /// Returns the canonical World scheduler identities consumed at instantiation.
    ///
    /// The set includes every VM, concrete block/9p sub-node, and one
    /// content-derived network scheduling node per logical LinkDef.
    #[must_use]
    pub fn world_scheduling_nodes(&self) -> &BTreeSet<SchedulerNodeId> {
        &self.world_scheduling_nodes
    }

    /// Returns a scheduler-owned directed World network link.
    ///
    /// `link` must be the structured identity returned by
    /// [`LinkId::for_endpoints`].
    #[must_use]
    pub fn world_network_link(
        &self,
        link: &LinkId,
        direction: NetworkLinkDirection,
    ) -> Option<&crucible_device::NetLink> {
        self.world_network_links
            .values()
            .find(|candidate| candidate.matches(link, direction))
            .map(|candidate| &candidate.link)
    }

    /// Appends black-box observable condition facts to the scheduler event log.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning dense event-log sequences or
    /// appending the event-log segment would overflow the scheduler offsets, or
    /// when the resulting condition prefix is invalid.
    pub fn append_observable_events(
        &mut self,
        events: impl IntoIterator<Item = ObservableEvent>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let needs_formal = self
            .formal_sink
            .is_enabled(crate::formal_trace::TraceChannel::NET_FRAMES)
            || self
                .formal_sink
                .is_enabled(crate::formal_trace::TraceChannel::NET_STREAM)
            || self
                .formal_sink
                .is_enabled(crate::formal_trace::TraceChannel::GUEST_MARKERS)
            || self
                .formal_sink
                .is_enabled(crate::formal_trace::TraceChannel::LIFECYCLE);
        if !needs_formal {
            return self.event_log.append_observable_events(events);
        }
        let collected: Vec<ObservableEvent> = events.into_iter().collect();
        let append = self
            .event_log
            .append_observable_events(collected.iter().cloned())?;
        self.emit_formal_trace_for_observable_events(&collected);
        Ok(append)
    }

    /// Appends typed signal-driven fault evidence to the unified event log.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning dense event-log sequences or
    /// appending the canonical segment would overflow scheduler offsets.
    pub fn append_fault_observations(
        &mut self,
        observations: impl IntoIterator<Item = crate::model::FaultObservation>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        if !self
            .formal_sink
            .is_enabled(crate::formal_trace::TraceChannel::FAULT_SIGNAL)
        {
            return self.event_log.append_fault_observations(observations);
        }
        let collected: Vec<crate::model::FaultObservation> = observations.into_iter().collect();
        let append = self
            .event_log
            .append_fault_observations(collected.iter().cloned())?;
        self.emit_formal_trace_for_fault_observations(&collected);
        Ok(append)
    }

    /// Appends causal `message_dropped` entries for modeled network frame drops.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning dense event-log sequences or
    /// appending the canonical segment would overflow scheduler offsets.
    pub fn append_message_dropped_events(
        &mut self,
        drops: impl IntoIterator<Item = NetworkMessageDrop>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        if !self
            .formal_sink
            .is_enabled(crate::formal_trace::TraceChannel::NET_FRAMES)
        {
            return self.event_log.append_message_dropped_events(drops);
        }
        let collected: Vec<NetworkMessageDrop> = drops.into_iter().collect();
        let append = self
            .event_log
            .append_message_dropped_events(collected.iter().cloned())?;
        self.emit_formal_trace_for_message_drops(&collected);
        Ok(append)
    }

    /// Appends a deterministic trigger/assertion evaluation boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning the dense event-log sequence or
    /// appending the event-log segment would overflow the scheduler offsets, or
    /// when the boundary would make the checked condition prefix invalid.
    pub fn append_evaluation_boundary(
        &mut self,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.event_log.append_evaluation_boundary(at, kind)
    }

    /// Evaluates an event graph over this scheduler's current condition prefix.
    ///
    /// Armed trigger timers are made visible to `Timer` leaves from the
    /// scheduler-owned [`TriggerActionState`], so a timer fires exactly at the
    /// virtual time produced by the `ArmTimer` action that armed it.
    pub fn evaluate_event_graph<O>(
        &self,
        graph: &EventGraph,
        state: &mut EventGraphState,
        oracle: O,
    ) -> EventFirings
    where
        O: ConditionLeafOracle,
    {
        let mut pass =
            ConditionEvaluationPass::from_log_prefix_ref(self.event_log.condition_prefix(), oracle)
                .with_timer_fires(self.trigger_actions.armed_timers.clone());
        pass.evaluate_event_graph(graph, state)
    }

    /// Applies deterministic trigger firings and their action effects atomically.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the firings were computed at a different
    /// condition prefix than the scheduler's current prefix, when a timer action
    /// would overflow virtual time, when a node scheduling action references a
    /// node outside the scheduler's world-derived static topology, or when
    /// appending the event-log segment would overflow the event-log offsets.
    pub fn apply_trigger_firings(
        &mut self,
        firings: &EventFirings,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.validate_trigger_firings(firings)?;
        let mut entries = self.trigger_firing_entries(firings)?;
        let mut trigger_actions = Arc::clone(&self.trigger_actions);
        let mut action_entries = Vec::new();
        for firing in firings.iter() {
            let mut path = Vec::new();
            apply_trigger_action(
                Arc::make_mut(&mut trigger_actions),
                self.trigger_static_topology.as_deref(),
                firing,
                firing.action(),
                &mut path,
                &mut action_entries,
            )?;
        }
        for application in action_entries {
            let sequence = self.event_log.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                application.at,
                SchedulerEventLogPayload::TriggerActionApplied(application),
            ));
        }
        let append = self.event_log.append_entries(entries)?;
        self.trigger_actions = trigger_actions;
        Ok(append)
    }

    pub(super) fn validate_trigger_firings(
        &self,
        firings: &EventFirings,
    ) -> Result<(), SchedulerError> {
        let current_point = self.event_log.condition_prefix().point();
        let current_offset = self.event_log_offset();
        if firings.point() != current_point {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "trigger firings were evaluated at {:?}, but scheduler condition prefix is {:?}",
                    firings.point(),
                    current_point
                ),
            });
        }
        if firings.event_log_offset() != current_offset {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "trigger firings were evaluated at event-log offset {:?}, but scheduler offset is {:?}",
                    firings.event_log_offset(),
                    current_offset
                ),
            });
        }
        if firings.timer_fires() != &self.trigger_actions.armed_timers {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "trigger firings were evaluated with timer state that does not match scheduler trigger action state",
                ),
            });
        }
        Ok(())
    }

    pub(super) fn trigger_firing_entries(
        &self,
        firings: &EventFirings,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let mut entries = Vec::with_capacity(firings.len());
        for firing in firings.iter() {
            let sequence = self.event_log.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                firing.at(),
                SchedulerEventLogPayload::TriggerFired(firing.clone()),
            ));
        }
        Ok(entries)
    }

    /// Returns the RUN max-advance ceilings published by this scheduler.
    #[must_use]
    pub fn run_ceiling_publications(&self) -> &[SchedulerRunCeilingPublication] {
        self.ceiling_publications.as_slice()
    }

    /// Returns plugin-internal RR subdivision evidence for completed RUNs.
    #[must_use]
    pub fn run_subdivision_records(&self) -> &[SchedulerRunSubdivisionRecord] {
        &self.run_subdivision_records
    }

    /// Returns explorer-supplied preemptions applied by completed RESOLVE phases.
    #[must_use]
    pub fn preemption_applications(&self) -> &[SchedulerPreemptionApplication] {
        &self.preemption_applications
    }

    /// Returns topology changes applied at completed scheduler boundaries.
    #[must_use]
    pub fn topology_change_applications(&self) -> &[SchedulerTopologyChangeApplication] {
        &self.topology_change_applications
    }

    /// Returns allowed rendezvous records completed at scheduler boundaries.
    #[must_use]
    pub fn rendezvous_records(&self) -> &[SchedulerRendezvousRecord] {
        self.rendezvous_records.as_slice()
    }

    /// Returns scheduler-side control applications completed at boundaries.
    #[must_use]
    pub fn control_applications(&self) -> &[SchedulerControlApplication] {
        &self.control_applications
    }

    /// Authorizes one cross-node frame emission under the current topology.
    ///
    /// Backends use this as the scheduler-side send freeze: when a topology
    /// change is pending, no new cross-node frame may be emitted until the next
    /// boundary recomputes lookahead. The authorization also proves the
    /// producer-to-consumer edge is live in the current effective edge set.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when a topology change is
    /// waiting for the boundary recompute, or when the producer-to-consumer edge
    /// is absent from the current effective topology.
    pub fn authorize_cross_node_send(
        &self,
        producer: &SchedulerNodeId,
        consumer: &SchedulerNodeId,
    ) -> Result<SchedulerSendAuthorization, SchedulerError> {
        if !self.topology_changes.is_empty() {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "cross-node sends frozen while topology change is pending: producer={}:{:?} consumer={}:{:?}",
                    producer.node.name, producer.kind, consumer.node.name, consumer.kind
                ),
            });
        }
        if !self.effective_topology.has_edge(producer, consumer) {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "cross-node send has no effective topology edge: producer={}:{:?} consumer={}:{:?}",
                    producer.node.name, producer.kind, consumer.node.name, consumer.kind
                ),
            });
        }

        Ok(SchedulerSendAuthorization {
            producer: producer.clone(),
            consumer: consumer.clone(),
            topology_epoch: self.topology_epoch,
        })
    }

    /// Returns per-node effective clocks in canonical scheduler-node order.
    ///
    /// Runnable, halted, and done nodes use their current virtual time. Idle nodes
    /// with a finite exact wake project to that wake time, so they do not hold
    /// back peers whose clocks are still behind the wake.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when projecting a node counter or reducing an
    /// idle wake discovers inconsistent scheduler state.
    pub fn effective_clocks(&self) -> Result<Vec<SchedulerEffectiveClock>, SchedulerError> {
        self.nodes
            .iter()
            .map(|node| self.effective_clock_for_node(node))
            .collect()
    }

    /// Computes terminal quiescence from authoritative scheduler state only.
    ///
    /// The predicate is independent of host wall-clock time. A system is
    /// quiescent only when no node is runnable, no exact local wakeup remains
    /// armed, no scheduler event remains queued, and no control operation is
    /// waiting at the boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when exact local event projection discovers
    /// inconsistent scheduler state, such as a scheduled I/O completion whose
    /// key and payload disagree.
    pub fn quiescence(&self) -> Result<SchedulerQuiescence, SchedulerError> {
        let mut blockers = Vec::new();

        let mut control = self.control_inbox.clone();
        control.sort();
        blockers.extend(
            control
                .into_iter()
                .map(|operation| SchedulerQuiescenceBlocker::PendingControl { operation }),
        );

        let mut preemptions = self.preemption_requests.clone();
        preemptions.sort_by(preemption_decision_order);
        blockers.extend(
            preemptions
                .into_iter()
                .map(|decision| SchedulerQuiescenceBlocker::PendingPreemption { decision }),
        );

        let mut topology_changes = self.topology_changes.clone();
        topology_changes.sort_by(topology_change_order);
        blockers.extend(topology_changes.into_iter().map(|change| {
            SchedulerQuiescenceBlocker::PendingTopologyChange {
                sequence: change.sequence,
                trigger: change.trigger,
                activation_time: change.activation_time,
            }
        }));

        blockers.extend(
            ordered_scheduled_events(&self.pending_events)
                .into_iter()
                .map(|event| SchedulerQuiescenceBlocker::PendingEvent {
                    key: event.key.clone(),
                }),
        );

        // An in-flight device completion is a future happening; the
        // system is not quiescent while one is undelivered, even when every node
        // is parked `Idle`. Ordered by target `NodeId` (BTreeMap iteration).
        for (target, sub_nodes) in &self.device_sub_nodes {
            if sub_nodes
                .iter()
                .any(|sub_node| sub_node.next_exact_local_event().is_some())
            {
                blockers.push(SchedulerQuiescenceBlocker::DeviceCompletionInFlight {
                    target: target.clone(),
                });
            }
        }
        let mut network_targets = self
            .world_network_links
            .values()
            .filter(|runtime| runtime.link.next_exact_local_event().is_some())
            .map(|runtime| runtime.target().clone())
            .collect::<Vec<_>>();
        network_targets.sort();
        network_targets.dedup();
        blockers.extend(
            network_targets
                .into_iter()
                .map(|target| SchedulerQuiescenceBlocker::DeviceCompletionInFlight { target }),
        );

        for node in &self.nodes {
            match self.effective_node_activity(node) {
                SchedulerNodeActivity::Runnable => {
                    blockers.push(SchedulerQuiescenceBlocker::RunnableNode {
                        node: node.id.clone(),
                    });
                }
                SchedulerNodeActivity::Idle => {}
                SchedulerNodeActivity::Halted | SchedulerNodeActivity::Done => continue,
            }
            blockers.extend(self.vcpu_quiescence_blockers(node));

            let exact_local_event =
                self.effective_exact_local_event_with_trigger(node, self.trigger_activation)?;
            if !matches!(exact_local_event, ExactLocalEvent::NoArmedTimer) {
                blockers.push(SchedulerQuiescenceBlocker::PendingExactLocalEvent {
                    node: node.id.clone(),
                    event: exact_local_event,
                });
            }
        }

        if self.all_nodes_inactive() {
            for at in [self.trigger_activation, self.signal_fault_wakeup]
                .into_iter()
                .flatten()
            {
                if at.ticks > self.frontier.ticks {
                    blockers.push(SchedulerQuiescenceBlocker::PendingGlobalEvaluation { at });
                }
            }
        }

        Ok(SchedulerQuiescence { blockers })
    }
}

fn append_len_prefixed(output: &mut Vec<u8>, value: &[u8]) -> Result<(), SchedulerError> {
    let length =
        u64::try_from(value.len()).map_err(|_error| SchedulerError::BoundaryViolation {
            message: String::from("network transition evidence value exceeds the canonical width"),
        })?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}
