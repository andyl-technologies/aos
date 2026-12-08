//! Quantum-loop trait boundaries, request/outcome contracts, and network admission.

use super::*;

/// Terminal verdict emitted by a scenario trigger at a quantum boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuantumTerminalVerdict {
    /// The scenario's trigger graph reached its passing condition.
    Passed,
    /// The trigger graph produced one or more deterministic violations.
    Failed(Vec<String>),
}

/// Engine-owned terminal cause retained in an exact production checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointTerminalCause {
    /// The scenario reached its passing condition.
    Passed,
    /// The scenario produced deterministic property violations.
    Failed(Vec<String>),
    /// The configured execution budget was exhausted.
    BudgetExhausted,
    /// A live backend failed while driving a scheduler boundary.
    BackendCrash(String),
    /// The operator explicitly stopped the session.
    OperatorStop,
}

/// Advances the system by one scheduler quantum.
///
/// Implementations own the PICK/RUN/RESOLVE/EMIT/STEP boundary: callers may ask
/// for one quantum, but they do not advance backend clocks or deliver
/// cross-node inputs directly.
pub trait QuantumLoop {
    /// Drives exactly one scheduler quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the quantum cannot be driven or when the
    /// scheduler detects an invalid boundary condition.
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError>;

    /// Returns the loop's current scheduler event-log offset.
    ///
    /// Restored concrete loops (such as exact QEMU checkpoints resumed from a
    /// recorded model checkpoint) may carry non-zero scheduler event-log
    /// history that the model graph does not duplicate. Default returns the
    /// genesis offset for pure loops.
    fn current_event_log_offset(&self) -> EventLogOffset {
        EventLogOffset::default()
    }

    /// Returns the selected node's exact backend counter ceiling.
    ///
    /// The global frontier is expressed on the shared virtual timeline and is
    /// not generally interchangeable with a node-local retired-instruction
    /// counter. Pure loops inherit the frontier default; schedulers
    /// with an explicit RUN plan override this with the selected node's exact
    /// post-RUN counter.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when `outcome` is inconsistent with the
    /// loop's most recently completed RUN.
    fn backend_step_ceiling(
        &self,
        outcome: &QuantumOutcome,
    ) -> Result<VirtualTime, SchedulerError> {
        Ok(outcome.frontier)
    }

    /// Converts a scheduler event time into one node's backend counter.
    ///
    /// Pure loops use the shared virtual time directly. Schedulers
    /// that admit a VM at a nonzero ready-point counter override this conversion
    /// so backend effects retain the node's physical counter coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when `at` cannot be represented in the target
    /// node's backend counter coordinate.
    fn backend_effect_time(
        &self,
        node: &NodeId,
        at: VirtualTime,
    ) -> Result<VirtualTime, SchedulerError> {
        let _ = node;
        Ok(at)
    }

    /// Projects one guest network emission onto the shared scheduler timeline.
    ///
    /// Live adapters use this projection to retain frames produced beyond the
    /// conservative frontier until their source-local emission coordinate is
    /// globally committed. Pure loops use the raw instruction count
    /// as their virtual-time coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when `at` cannot be represented on the
    /// scheduler timeline for `node`.
    fn backend_network_output_time(
        &self,
        node: &NodeId,
        at: Icount,
    ) -> Result<VirtualTime, SchedulerError> {
        let _ = node;
        Ok(VirtualTime { ticks: at.retired })
    }

    /// Counts World routes represented by one intercepted backend frame.
    ///
    /// Pure loops decline exact preselection because they cannot authenticate
    /// whether one frame expands to several directed routes.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the frame cannot be routed exactly.
    fn backend_network_route_count(
        &self,
        _output: &BackendNetworkOutput,
    ) -> Result<usize, SchedulerError> {
        Ok(0)
    }

    /// Expands one physical emission into its canonical directed World routes.
    ///
    /// The backend loop presents each route separately to an interceptor while
    /// pausing for a choice, so effects on a later route cannot cross an
    /// unresolved choice on an earlier route. Pure loops retain their opaque
    /// emission and continue to decline route-specific preselection.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the emission cannot be routed exactly.
    fn backend_network_routes(
        &self,
        output: BackendNetworkOutput,
    ) -> Result<Vec<BackendNetworkOutput>, SchedulerError> {
        Ok(vec![output])
    }

    /// Projects a backend observation's physical counter onto scheduler time.
    ///
    /// Backends whose counters share the scheduler origin use the identity
    /// projection. Production VM schedulers override this for ready-point and
    /// restart counter origins.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the node is unknown or the physical
    /// counter cannot be projected onto the scheduler timeline.
    fn backend_observation_time(
        &self,
        node: &NodeId,
        at: VirtualTime,
    ) -> Result<VirtualTime, SchedulerError> {
        let _ = node;
        Ok(at)
    }

    /// Returns the causal boundary where a backend poll became observable.
    ///
    /// The shared frontier is sufficient for loops that collect evidence at
    /// the scheduler boundary. Production loops may already have emitted a
    /// later node-local causal entry before they poll the backend.
    fn backend_observation_poll_boundary(&self, frontier: VirtualTime) -> VirtualTime {
        frontier
    }

    /// Projects a scheduler-resolved event into host-observed trigger input.
    ///
    /// Pure loops do not expose resolved events as observations.
    /// Production schedulers override this hook for scheduler-owned events,
    /// such as deterministic World I/O completions, that cannot originate in
    /// the live backend's observation queue.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the resolved event refers to invalid or
    /// inconsistent scheduler-owned state.
    fn resolved_event_observation(
        &self,
        event: &ScheduledEvent,
    ) -> Result<Option<ObservableEvent>, SchedulerError> {
        let _ = event;
        Ok(None)
    }

    /// Samples a deterministic execution fingerprint for `node`.
    ///
    /// Backends that do not own concrete VM state use the default unsupported
    /// implementation. Backend-backed loops should delegate to their
    /// [`SimulationBackend`] so control-plane verification compares real
    /// icount/register/memory evidence rather than API observation summaries.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the wrapped backend cannot sample the
    /// requested node or does not support execution fingerprints.
    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        let _ = node;
        Err(BackendError::Unsupported {
            capability: "sample_fingerprint",
        }
        .into())
    }

    /// Binds the completed backend boundary to its exact graph runtime identity.
    ///
    /// Live debugger implementations use this post-materialization hook to seal
    /// backend fingerprints to the content-addressed node blobs and runtime ID
    /// produced by the temporal graph. Pure loops may retain the no-op default.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the supplied runtime does not describe
    /// the loop's most recently completed boundary.
    fn bind_debug_runtime_evidence(
        &mut self,
        configuration: &Configuration,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        let _ = configuration;
        Ok(runtime.clone())
    }

    /// Resolves graph materialization to a previously bound backend boundary.
    ///
    /// Live debugger implementations use this hook before a runtime
    /// reposition so production-only scheduler and event-log state remains
    /// part of the replay oracle. Pure loops retain the graph runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no unique backend boundary matches the
    /// supplied graph runtime.
    fn resolve_debug_runtime_evidence(
        &self,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        Ok(runtime.clone())
    }

    /// Resolves production evidence for one requested debugger coordinate.
    ///
    /// Event-log coordinates may identify distinct live boundaries whose graph
    /// configuration is identical. Backends that retain boundary-indexed
    /// evidence override this hook; pure loops retain graph runtime state.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no recorded backend boundary can satisfy
    /// the coordinate and graph runtime together.
    fn resolve_debug_coordinate_runtime_evidence(
        &self,
        coordinate: &DebugCoordinate,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        let _ = coordinate;
        self.resolve_debug_runtime_evidence(runtime)
    }

    /// Resolves the scheduler-owned frontier for a debugger coordinate.
    ///
    /// Production loops may retain logical VM clocks that are not represented
    /// by temporal-graph configuration changes. Pure loops keep the graph
    /// frontier supplied by the caller.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no recorded backend boundary matches
    /// the resolved coordinate runtime.
    fn resolve_debug_coordinate_frontier(
        &self,
        coordinate: &DebugCoordinate,
        runtime: &RuntimeState,
        graph_fallback: VirtualTime,
    ) -> Result<VirtualTime, SchedulerError> {
        let _ = (coordinate, runtime);
        Ok(graph_fallback)
    }

    /// Returns the next GDB run-control packet awaiting scheduler admission.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the mediated gateway cannot be polled.
    fn poll_gdb_run_control(&mut self) -> Result<Option<Vec<u8>>, SchedulerError> {
        Ok(None)
    }

    /// Delivers the scheduler's RSP completion to the mediated GDB connection.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the gateway cannot deliver the response.
    fn complete_gdb_run_control(&mut self, response: &[u8]) -> Result<(), SchedulerError> {
        let _ = response;
        Err(BackendError::Unsupported {
            capability: "complete_gdb_run_control",
        }
        .into())
    }

    /// Acquires debugger-gateway ownership for an internal scheduler run.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when operator RSP state cannot be suspended
    /// at a clean packet boundary.
    fn acquire_internal_debug_run(&mut self) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Releases debugger-gateway ownership after an internal scheduler run.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when operator RSP state cannot be restored.
    fn release_internal_debug_run(&mut self) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Applies scheduler-owned control at the current boundary.
    ///
    /// This hook is for control operations that must take effect without
    /// advancing another scheduler quantum, such as interactive fault injection
    /// acknowledged at a session boundary. Pure model loops can use the default
    /// implementation when they have no scheduler-owned control state.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a control operation cannot be admitted or
    /// applied at the boundary.
    fn apply_control_at_boundary(
        &mut self,
        control: Vec<ControlOperation>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let _ = control;
        Ok(Vec::new())
    }

    /// Captures concrete backend state for a graph checkpoint at this boundary.
    ///
    /// Pure model loops have no out-of-graph state and use the no-op default.
    /// Production backends override this hook to atomically retain every
    /// execution component needed to restore `configuration`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when concrete checkpoint capture fails or the
    /// backend is not at the supplied configuration boundary.
    fn capture_checkpoint(
        &mut self,
        configuration: &Configuration,
    ) -> Result<Option<ContentHash>, SchedulerError> {
        let _ = configuration;
        Ok(None)
    }

    /// Appends non-canonical debugger metadata to the scheduler-owned log.
    ///
    /// The session and scheduler must advance from the same dense offset before
    /// fork-time guest activation is allowed to drive another quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the entries are not dense at the current
    /// scheduler offset or fail event-log validation.
    fn append_noncanonical_debug_event_log_entries(
        &mut self,
        entries: Vec<SchedulerEventLogEntry>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Ok(entries)
    }

    /// Unlocks guest-write RSP packets after a noncanonical guest-edit fork.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when no private production debugger gateway
    /// is attached or it rejects the owner-only access transition.
    fn authorize_noncanonical_guest_write(&mut self) -> Result<(), SchedulerError> {
        Err(BackendError::Unsupported {
            capability: "authorize_noncanonical_guest_write",
        }
        .into())
    }

    /// Opens the optional backend gdbstub channel outside scheduler order.
    ///
    /// Pure loops and backends without a real mediated gdbstub use the default
    /// unsupported capability error.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the wrapped backend rejects or does not
    /// support the gdbstub capability.
    fn open_gdbstub(
        &mut self,
        node: NodeId,
        listen: GdbListen,
    ) -> Result<GdbAttachInfo, SchedulerError> {
        let _ = node;
        let _ = listen;
        Err(BackendError::Unsupported {
            capability: "open_gdbstub",
        }
        .into())
    }

    /// Activates a node's dormant debug guest agent after a non-canonical fork.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the backend does not provide the fixed
    /// activation transport or rejects the request.
    fn activate_debug_guest(&mut self, node: NodeId) -> Result<(), SchedulerError> {
        let _ = node;
        Err(BackendError::Unsupported {
            capability: "activate_debug_guest",
        }
        .into())
    }

    /// Sends one request to a node's out-of-band debug guest agent.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the backend does not support guest
    /// introspection or rejects the bounded request.
    fn send_guest_introspection(
        &mut self,
        node: NodeId,
        record: GuestIntrospectionRecord,
    ) -> Result<(), SchedulerError> {
        let _ = node;
        let _ = record;
        Err(BackendError::Unsupported {
            capability: "send_guest_introspection",
        }
        .into())
    }

    /// Receives one available response from a node's out-of-band debug guest agent.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the backend does not support guest
    /// introspection or the bounded response is malformed.
    fn receive_guest_introspection(
        &mut self,
        node: NodeId,
    ) -> Result<Option<GuestIntrospectionRecord>, SchedulerError> {
        let _ = node;
        Err(BackendError::Unsupported {
            capability: "receive_guest_introspection",
        }
        .into())
    }

    /// Returns the attached node's current retired-instruction count when a live backend owns it.
    ///
    /// Pure/in-memory loops return `Ok(None)`, allowing the temporal graph to
    /// fall back to its modeled runtime `node_icounts`. Production QEMU loops
    /// return the exact retired instruction counter from the live guest.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the backend cannot observe `node`.
    fn debug_node_icount(&self, _node: &NodeId) -> Result<Option<Icount>, SchedulerError> {
        Ok(None)
    }

    /// Atomically replaces the live runtime at a resolved debugger coordinate.
    ///
    /// Implementations must leave the current runtime usable when candidate
    /// instantiation, replay, verification, or replacement fails. A successful
    /// return means the old runtime has been replaced and the new runtime is
    /// paused at the requested target.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the candidate runtime cannot be built,
    /// replayed, verified, or installed. Loops without an owned live runtime
    /// return an unsupported-capability error.
    fn reposition_debug_runtime(
        &mut self,
        request: DebugRuntimeRepositionRequest,
    ) -> Result<DebugRuntimeRepositionReport, SchedulerError> {
        let _ = request;
        Err(BackendError::Unsupported {
            capability: "reposition_debug_runtime",
        }
        .into())
    }

    /// Appends backend observations at the current completed boundary.
    ///
    /// Live backend adapters call this only after the scheduler quantum and the
    /// corresponding backend step have both completed. Pure loops may retain
    /// the default fail-loud implementation because they never produce backend
    /// observations.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when this loop has no unified event-log owner
    /// or when the observational append violates the log boundary.
    fn append_backend_observable_events(
        &mut self,
        _events: Vec<ObservableEvent>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from(
                "quantum loop cannot append backend observations to a unified event log",
            ),
        })
    }

    /// Appends the evaluation boundary following live backend observations.
    ///
    /// Backend observations may describe execution earlier in the completed
    /// quantum while being appended after its causal scheduler segment. Live
    /// adapters call this after the observational batch so condition evaluation
    /// ends at the completed scheduler frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when this loop has no unified event-log owner
    /// or the trailing boundary cannot be appended.
    fn append_backend_evaluation_boundary(
        &mut self,
        _at: VirtualTime,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("quantum loop cannot append a live-backend evaluation boundary"),
        })
    }

    /// Atomically appends normalized backend observations and their evaluation boundary.
    ///
    /// A live node may advance ahead of the shared conservative frontier. The
    /// adapter stamps each observation at its original poll boundary and
    /// buffers it until `at` commits that coordinate, then appends the
    /// observations and boundary in one checked event-log segment so no
    /// intermediate prefix is evaluated at an earlier point.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when this loop has no unified event-log owner
    /// or the observational boundary batch is invalid.
    fn append_backend_observations_at_boundary(
        &mut self,
        _events: Vec<ObservableEvent>,
        _at: VirtualTime,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from(
                "quantum loop cannot append a live-backend observational boundary batch",
            ),
        })
    }

    /// Validates and appends causal decisions completed by a live backend.
    ///
    /// The returned tuple contains the canonical decisions actually appended,
    /// self-contained records for choices discovered while normalizing them,
    /// the updated frontier configuration, and their unified event-log append.
    /// Live application randomness is returned as a seeded RNG draw followed
    /// by a typed selection rather than the backend's transport record.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when this loop cannot admit backend decisions
    /// or when the values differ from the scenario-seeded decision source.
    fn append_backend_rng_evidence(
        &mut self,
        _evidence: Vec<BackendRngEvidence>,
    ) -> Result<
        (
            Vec<Decision>,
            Vec<ChoiceDiscovery>,
            Configuration,
            SchedulerEventLogAppend,
        ),
        SchedulerError,
    > {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("quantum loop cannot append causal backend decisions"),
        })
    }

    /// Routes guest-originated frames through scheduler-owned World links.
    ///
    /// The returned tuple contains the canonical network fault decisions
    /// appended while admitting the frames, the updated configuration, and the
    /// corresponding unified event-log append. `emission_times` preserves the
    /// original logical timestamp of frames held across a VM counter rebase.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when an output names an undeclared or
    /// ambiguous route, violates its source boundary, or cannot be admitted by
    /// the modeled link.
    fn append_backend_network_outputs(
        &mut self,
        _outputs: Vec<BackendNetworkOutput>,
        _emission_times: &BTreeMap<(NodeId, u64), VirtualTime>,
    ) -> Result<
        (
            Vec<Decision>,
            Vec<ChoiceDiscovery>,
            Configuration,
            SchedulerEventLogAppend,
        ),
        SchedulerError,
    > {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("quantum loop cannot route live-backend network outputs"),
        })
    }

    /// Resolves a reserved frame after its exact campaign selection has
    /// already been recorded at the paused boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if this loop lacks selected network replay
    /// or the emitted frame differs from the authenticated reservation.
    fn append_backend_network_outputs_after_selection(
        &mut self,
        _outputs: Vec<BackendNetworkOutput>,
        _parent: &Configuration,
        _selection: &SelectionDecision,
        _emission_times: &BTreeMap<(NodeId, u64), VirtualTime>,
    ) -> Result<
        (
            Vec<Decision>,
            Vec<ChoiceDiscovery>,
            Configuration,
            SchedulerEventLogAppend,
        ),
        SchedulerError,
    > {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("quantum loop cannot resolve a selected network reservation"),
        })
    }

    /// Admits due outputs until the first unselected live-network choice.
    ///
    /// Loops without a preselection boundary resolve the full batch normally.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when routing or modeled link admission fails.
    fn append_backend_network_outputs_until_choice(
        &mut self,
        outputs: Vec<BackendNetworkOutput>,
        emission_times: &BTreeMap<(NodeId, u64), VirtualTime>,
    ) -> Result<BackendNetworkAdmission, SchedulerError> {
        let (decisions, discoveries, configuration, append) =
            self.append_backend_network_outputs(outputs, emission_times)?;
        Ok(BackendNetworkAdmission::Settled {
            decisions,
            discoveries,
            configuration,
            append,
        })
    }

    /// Returns the scheduler-derived choices available at the current boundary.
    ///
    /// Loops without state-space exploration support return an empty frontier.
    /// Live scheduler adapters override this with the same materialized frontier
    /// used by temporal-graph search.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the loop cannot materialize its current
    /// search frontier.
    fn search_frontiers(&self) -> Result<Vec<SearchRuntimeFrontier>, SchedulerError> {
        Ok(Vec::new())
    }

    /// Returns the number of explorer-forced branch choices not yet consumed.
    ///
    /// Loops without externally installed runtime choices return zero.
    #[must_use]
    fn pending_search_branch_choices(&self) -> usize {
        0
    }

    /// Returns the exact resolved-effect trace retained by a live fault runtime.
    ///
    /// Loops without a signal-driven fault runtime return `None`. Production
    /// loops return an unconsumed trace suitable for a reproduction artifact.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the runtime cannot encode a valid trace.
    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, SchedulerError> {
        Ok(None)
    }

    /// Takes a terminal verdict emitted while driving the previous quantum.
    ///
    /// Live scenario loops override this when trigger evaluation can complete
    /// or fail a run independently of scheduler quiescence. The verdict is
    /// consumed exactly once by the session engine.
    fn take_terminal_verdict(&mut self) -> Option<QuantumTerminalVerdict> {
        None
    }

    /// Observes a terminal verdict while preserving checkpoint ownership.
    ///
    /// The default consumes the verdict for loops whose checkpoint state does
    /// not own terminal-trigger continuation. Production loops override this
    /// hook to retain the verdict until the terminal checkpoint is captured.
    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        self.take_terminal_verdict()
    }

    /// Retains the engine-owned terminal cause before concrete checkpoint capture.
    ///
    /// Pure loops do not own out-of-graph terminal state. Production loops
    /// override this hook so timeout, crash, and operator-stop savepoints carry
    /// the same terminal evidence as pass/fail savepoints.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the cause conflicts with already
    /// retained terminal state.
    fn prepare_terminal_checkpoint(
        &mut self,
        cause: CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        let _ = cause;
        Ok(())
    }

    /// Shuts down scheduler/backend resources and returns final log entries.
    ///
    /// Implementations that own live backends should override this hook and
    /// perform idempotent cleanup. Any observation drained during teardown must
    /// be returned so the session can publish the same canonical entries. The
    /// returned entries must continue the unified log's dense sequence in
    /// causal append order. Pure model loops can use the default empty result.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when shutdown cannot complete cleanly.
    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Ok(Vec::new())
    }
}

/// Advances one bounded host-concurrent scheduler round.
///
/// Implementations may dispatch multiple independent RUN phases before
/// serializing their RESOLVE/EMIT/STEP completions through the scheduler.
pub trait ConcurrentQuantumLoop: QuantumLoop {
    /// Drives one bounded host-concurrent scheduler round.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the round cannot be driven or when the
    /// scheduler detects an invalid boundary condition.
    fn drive_concurrent_quantum(
        &mut self,
        request: QuantumRequest,
        max_host_workers: usize,
    ) -> Result<SchedulerConcurrentQuantumOutcome, SchedulerError>;
}

/// Input supplied by the session actor at a quantum boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuantumRequest {
    /// The configuration to advance from.
    pub configuration: Configuration,
    /// Control operations admitted at this boundary before the next PICK.
    pub control: Vec<ControlOperation>,
}

/// Output produced by one scheduler quantum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuantumOutcome {
    /// The configuration after all decisions from this quantum have been
    /// appended.
    pub configuration: Configuration,
    /// The virtual-time frontier reached by the quantum.
    pub frontier: VirtualTime,
    /// The node selected by PICK, if any node was runnable.
    pub advanced_node: Option<SchedulerNodeId>,
    /// The events resolved by RESOLVE in canonical total order.
    pub resolved_events: Vec<ScheduledEvent>,
    /// Decisions appended by STEP in canonical order.
    pub decisions: Vec<Decision>,
    /// Self-contained choice records discovered while normalizing live decisions.
    pub discovered_choices: Vec<ChoiceDiscovery>,
    /// Event-log entries appended by EMIT in deterministic order.
    pub event_log_entries: Vec<SchedulerEventLogEntry>,
    /// Canonical bytes of the final event-log segment appended by this quantum.
    ///
    /// A live backend may contribute a follow-up observational segment after
    /// the scheduler's causal segment; [`QuantumOutcome::event_log_entries`]
    /// contains entries from both in their canonical order.
    pub event_log_segment_bytes: Vec<u8>,
    /// Human-readable text projection of the final appended segment.
    pub event_log_segment_text: String,
    /// Content address of the final appended segment, when one was emitted.
    pub event_log_segment_hash: Option<ContentHash>,
    /// Event-log offset after this quantum's EMIT segment.
    pub event_log_offset: EventLogOffset,
    /// Scheduler-owned quiescence evidence at this quantum boundary, when available.
    pub scheduler_quiescence: Option<SchedulerQuiescence>,
}

/// Result of admitting due live-network outputs at an exact choice boundary.
#[derive(Clone, Debug)]
pub enum BackendNetworkAdmission {
    /// Every due output was resolved through its selected or default outcome.
    Settled {
        /// Decisions committed by the network admission.
        decisions: Vec<Decision>,
        /// Choices found while resolving the outputs.
        discoveries: Vec<ChoiceDiscovery>,
        /// Configuration after all admitted outputs.
        configuration: Configuration,
        /// Matching event-log append.
        append: SchedulerEventLogAppend,
    },
    /// A newly offered choice remains unresolved at its exact parent.
    Preselection {
        /// Decisions committed before this choice in canonical output order.
        decisions: Vec<Decision>,
        /// Choices discovered before and at the pending boundary.
        discoveries: Vec<ChoiceDiscovery>,
        /// Configuration before the offered choice.
        configuration: Configuration,
        /// Matching event-log append for the committed prefix.
        append: SchedulerEventLogAppend,
        /// The unselected frame and route at this boundary.
        reservation: Box<LiveNetworkPreselection>,
        /// Current and later outputs, after route expansion, awaiting resolution.
        remaining: Vec<BackendNetworkOutput>,
    },
}
