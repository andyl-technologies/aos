//! Actor-owned engine state, lifecycle transitions, and command execution.

use super::*;

#[path = "engine/boundaries.rs"]
mod boundaries;
#[path = "engine/control_replay.rs"]
mod control_replay;
#[path = "engine/execution.rs"]
mod execution;
#[path = "engine/guest_introspection.rs"]
mod guest_introspection;
#[path = "engine/terminal.rs"]
mod terminal;

use terminal::*;

const GUEST_RESPONSE_BROKER_CAPACITY: usize = 64;
// A forked production guest may still be cold-booting when activation begins.
// Keep negotiation bounded while allowing the portable TCG fixtures enough
// scheduler turns to reach their blocking activation reader.
const GUEST_ACTIVATION_QUANTUM_LIMIT: u64 = 1024;

struct PendingGuestActivation {
    node: NodeId,
    started_quanta: u64,
    report: DebugNonCanonicalBranchReport,
    reply: CommandReply<DebugNonCanonicalBranchReport>,
}

impl PendingGuestActivation {
    fn record_guest_activation_failure(&mut self, reason: String) {
        self.report.guest_introspection_activation_failure = Some(reason);
    }
}

/// Host-side engine state machine owned by the session actor.
///
/// The engine owns the source-of-truth [`Configuration`], a rebuildable runtime
/// cache, the temporal graph used for instantiation and checkpoints, the
/// breakpoint registry, and the single [`QuantumLoop`] boundary that performs
/// virtual-time advancement.
///
/// `Engine` is a lower-level state-machine value. Once it is moved into a
/// [`SessionActor`], the actor's private field ownership prevents external
/// mutable access; live session interaction goes through the actor mailbox.
pub struct Engine<L> {
    pub(super) configuration: Configuration,
    pub(super) runtime: Option<RuntimeState>,
    pub(super) runtime_instantiated: bool,
    pub(super) state: EngineState,
    pub(super) terminal_savepoint: Option<Checkpoint>,
    pub(super) active_step: Option<ActiveStep>,
    pub(super) graph: TemporalGraph,
    pub(super) breakpoints: BreakpointSet,
    pub(super) quantum_loop: L,
    pub(super) frontier: VirtualTime,
    pub(super) event_log_floor: usize,
    pub(super) event_log_len: usize,
    pub(super) quanta: u64,
    pub(super) pending_control: Vec<ControlOperation>,
    pub(super) pending_event_log_entries: Vec<SchedulerEventLogEntry>,
    pub(super) debug_attach: Option<DebugAttachReport>,
    pub(super) debug_coordinator: DebugCoordinator,
    pub(super) debug_branch_required: bool,
    pub(super) debug_event_cursor: Option<u64>,
    pub(super) guest_responses: BTreeMap<(NodeId, u64), VecDeque<GuestIntrospectionRecord>>,
    pub(super) guest_channels: BTreeSet<(NodeId, u64)>,
    pub(super) guest_features: BTreeMap<NodeId, GuestIntrospectionFeatures>,
    pending_guest_activation: Option<PendingGuestActivation>,
    guest_channel_run_active: bool,
    pub(super) next_control_sequence: u64,
    pub(super) boundary_control_log: Vec<SessionControlLogEntry>,
    pub(super) next_boundary_control_sequence: u64,
    pub(super) next_boundary_control_batch: u64,
    pub(super) scheduler_quiescence: Option<SchedulerQuiescence>,
    pub(super) breakpoint_firings: Vec<BreakpointFiring>,
    pub(super) next_breakpoint_firing_sequence: u64,
    pub(super) white_box_policies: BTreeMap<NodeId, WhiteBoxPolicy>,
    pub(super) breakpoint_host_metadata: BreakpointHostMetadata,
}

impl<L> Engine<L> {
    /// Creates a loaded engine from a configuration, temporal graph, and quantum loop.
    #[must_use]
    pub fn new(configuration: Configuration, graph: TemporalGraph, quantum_loop: L) -> Self {
        Self {
            configuration,
            runtime: None,
            runtime_instantiated: false,
            state: EngineState::Loaded,
            terminal_savepoint: None,
            active_step: None,
            graph,
            breakpoints: BreakpointSet::new(),
            quantum_loop,
            frontier: VirtualTime::default(),
            event_log_floor: 0,
            event_log_len: 0,
            quanta: 0,
            pending_control: Vec::new(),
            pending_event_log_entries: Vec::new(),
            debug_attach: None,
            debug_coordinator: DebugCoordinator::new(),
            debug_branch_required: false,
            debug_event_cursor: None,
            guest_responses: BTreeMap::new(),
            guest_channels: BTreeSet::new(),
            guest_features: BTreeMap::new(),
            pending_guest_activation: None,
            guest_channel_run_active: false,
            next_control_sequence: 0,
            boundary_control_log: Vec::new(),
            next_boundary_control_sequence: 0,
            next_boundary_control_batch: 0,
            scheduler_quiescence: None,
            breakpoint_firings: Vec::new(),
            next_breakpoint_firing_sequence: 0,
            white_box_policies: BTreeMap::new(),
            breakpoint_host_metadata: BreakpointHostMetadata::new(),
        }
    }

    /// Adds authoritative white-box opt-in policies for guest-marker breakpoints.
    #[must_use]
    pub fn with_white_box_policies(
        mut self,
        policies: impl IntoIterator<Item = (NodeId, WhiteBoxPolicy)>,
    ) -> Self {
        self.white_box_policies = policies.into_iter().collect();
        self
    }

    /// Adds authoritative white-box opt-in policies from a world definition.
    #[must_use]
    pub fn with_world_white_box_policies(self, world: &World) -> Self {
        self.with_white_box_policies(
            world
                .vm_nodes()
                .iter()
                .map(|node| (node.id.clone(), node.white_box)),
        )
    }

    fn from_realized_checkpoint(
        configuration: Configuration,
        graph: TemporalGraph,
        quantum_loop: L,
        runtime: RuntimeState,
        checkpoint: &Checkpoint,
    ) -> Self {
        Self {
            configuration,
            runtime: Some(runtime.clone()),
            runtime_instantiated: true,
            state: EngineState::Paused {
                reason: PauseReason::Instantiated,
            },
            terminal_savepoint: None,
            active_step: None,
            graph,
            breakpoints: BreakpointSet::new(),
            quantum_loop,
            frontier: checkpoint.virtual_time,
            event_log_floor: u64_to_usize(runtime.event_log.events),
            event_log_len: u64_to_usize(runtime.event_log.events),
            quanta: 0,
            pending_control: Vec::new(),
            pending_event_log_entries: Vec::new(),
            debug_attach: None,
            debug_coordinator: DebugCoordinator::new(),
            debug_branch_required: false,
            debug_event_cursor: None,
            guest_responses: BTreeMap::new(),
            guest_channels: BTreeSet::new(),
            guest_features: BTreeMap::new(),
            pending_guest_activation: None,
            guest_channel_run_active: false,
            next_control_sequence: 0,
            boundary_control_log: Vec::new(),
            next_boundary_control_sequence: 0,
            next_boundary_control_batch: 0,
            scheduler_quiescence: None,
            breakpoint_firings: Vec::new(),
            next_breakpoint_firing_sequence: 0,
            white_box_policies: BTreeMap::new(),
            breakpoint_host_metadata: BreakpointHostMetadata::new(),
        }
    }

    /// Builds a paused engine from one checkpoint already recorded in `graph`.
    ///
    /// The temporal graph remains the authority for reconstructing the model
    /// runtime. `quantum_loop` must already own the corresponding concrete
    /// backend continuation; this constructor does not replay or instantiate a
    /// second execution backend.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Engine`] when `checkpoint` or its configuration
    /// is absent from `graph`, or when the graph cannot realize its runtime.
    pub fn from_recorded_checkpoint(
        mut graph: TemporalGraph,
        quantum_loop: L,
        checkpoint: ContentHash,
    ) -> Result<Self, SessionError>
    where
        L: QuantumLoop,
    {
        let checkpoint_record =
            graph
                .checkpoint_record(checkpoint)
                .cloned()
                .ok_or(SessionError::Engine(EngineError::CheckpointNotRecorded {
                    checkpoint,
                }))?;
        let configuration =
            graph
                .checkpoint_configuration(checkpoint)
                .cloned()
                .ok_or(SessionError::Engine(EngineError::CheckpointNotRecorded {
                    checkpoint,
                }))?;
        let mut resumed = graph.resume_checkpoint(checkpoint)?;
        let loop_offset = quantum_loop.current_event_log_offset();
        if resumed.runtime.event_log.events == 0 && loop_offset.events > 0 {
            resumed.runtime.event_log = loop_offset;
        }
        Ok(Self::from_realized_checkpoint(
            configuration,
            graph,
            quantum_loop,
            resumed.runtime,
            &checkpoint_record,
        ))
    }

    /// Returns the current engine state.
    #[must_use]
    pub fn state(&self) -> &EngineState {
        &self.state
    }

    /// Returns the source-of-truth configuration.
    #[must_use]
    pub fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// Returns the cached runtime, if instantiated.
    #[must_use]
    pub fn runtime(&self) -> Option<&RuntimeState> {
        self.runtime.as_ref()
    }

    /// Returns the actor-owned breakpoint registry.
    #[must_use]
    pub fn breakpoints(&self) -> &BreakpointSet {
        &self.breakpoints
    }

    /// Returns the current scheduler frontier.
    #[must_use]
    pub fn frontier(&self) -> VirtualTime {
        self.frontier
    }

    /// Returns the canonical event-log length observed so far.
    #[must_use]
    pub fn event_log_len(&self) -> usize {
        self.event_log_len
    }

    /// Returns the deterministic boundary-control log.
    #[must_use]
    pub fn boundary_control_log(&self) -> &[SessionControlLogEntry] {
        &self.boundary_control_log
    }

    /// Captures a replay artifact for deterministic session control operations.
    ///
    /// The caller supplies the initial configuration because sessions may start
    /// from genesis, a resumed checkpoint, or a forked prefix. The captured
    /// artifact is sufficient to replay the recorded scheduler-control payloads
    /// at their original virtual-time/quanta boundaries with a fresh
    /// [`QuantumLoop`].
    #[must_use]
    pub fn control_replay_artifact(
        &self,
        initial_configuration: Configuration,
    ) -> SessionControlReplayArtifact {
        SessionControlReplayArtifact {
            initial_configuration,
            final_snapshot: self.snapshot(),
            control_log: self.boundary_control_log.clone(),
        }
    }

    /// Returns the deterministic breakpoint-firing log.
    #[must_use]
    pub fn breakpoint_firings(&self) -> &[BreakpointFiring] {
        &self.breakpoint_firings
    }

    /// Returns the active debug attach, if one is open.
    #[must_use]
    pub fn debug_attach(&self) -> Option<&DebugAttachReport> {
        self.debug_attach.as_ref()
    }

    /// Returns the session-owned debugger lifecycle and lease coordinator.
    #[must_use]
    pub const fn debug_coordinator(&self) -> &DebugCoordinator {
        &self.debug_coordinator
    }

    /// Returns whether forward or mutating use must first mark a debug branch.
    #[must_use]
    pub const fn debug_branch_required(&self) -> bool {
        self.debug_branch_required
    }

    /// Returns the exact event-log cursor established by a debugger reposition.
    #[must_use]
    pub const fn debug_event_cursor(&self) -> Option<u64> {
        self.debug_event_cursor
    }

    /// Returns the number of scheduler quanta driven by this engine.
    #[must_use]
    pub fn quanta(&self) -> u64 {
        self.quanta
    }

    /// Creates an independent child session from `base` plus divergent decisions.
    ///
    /// The fork is recorded through [`TemporalGraph::fork`], which realizes
    /// `base` via `instantiate`, appends the supplied [`Decision`] values with
    /// the execution-model step operation, and records the branch as a thin
    /// checkpoint. The returned child is a normal paused [`SessionActor`] with
    /// its own mailbox and live snapshot; continuing it advances from the
    /// branch checkpoint through the same path as resume.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidEngineState`] when called while the parent
    /// is loaded or running. A running parent must first pause at a quantum
    /// boundary. Returns [`SessionError::Engine`] when the temporal graph cannot
    /// realize `base` or record the fork branch.
    pub fn fork_child<C, I>(
        &mut self,
        base: &Configuration,
        decisions: I,
        child_quantum_loop: C,
    ) -> Result<SessionFork<C>, SessionError>
    where
        I: IntoIterator<Item = Decision>,
    {
        let parent_state = self.state.clone();
        if !matches!(
            parent_state,
            EngineState::Paused { .. } | EngineState::Stopped { .. }
        ) {
            return Err(SessionError::InvalidEngineState {
                state: parent_state,
                operation: "fork_child",
            });
        }

        let fork = self.graph.fork(base, decisions)?;
        let branch_configuration = fork.branch.clone();
        let branch_checkpoint = fork.branch_checkpoint.clone();
        let runtime = self.graph.resume_checkpoint(branch_checkpoint.id)?.runtime;
        let child_graph = self.graph.clone();
        let record = SessionForkRecord {
            from_checkpoint: fork.base.checkpoint,
            branch_checkpoint: branch_checkpoint.id,
            schedule_delta: branch_checkpoint.schedule_delta.clone(),
        };
        let child_engine = Engine::from_realized_checkpoint(
            branch_configuration.clone(),
            child_graph,
            child_quantum_loop,
            runtime,
            &branch_checkpoint,
        )
        .with_white_box_policies(self.white_box_policies.clone())
        .with_breakpoint_host_metadata(self.breakpoint_host_metadata.clone());
        let (child_sender, receiver) = mpsc::channel(SESSION_FORK_MAILBOX_CAPACITY);
        let child_actor = SessionActor::new(child_engine, receiver);

        Ok(SessionFork {
            parent_state,
            base_configuration: fork.base.configuration,
            branch_configuration,
            branch_checkpoint,
            record,
            child_sender,
            child_actor,
        })
    }

    /// Resumes an independent session actor from a recorded graph checkpoint.
    ///
    /// The checkpoint is resolved to its recorded [`Configuration`] and realized
    /// through [`TemporalGraph::resume_checkpoint`]. The returned actor is a
    /// normal paused session with its own mailbox and live mirror; continuing it
    /// advances from the resumed configuration.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Engine`] when the checkpoint or its configuration
    /// is not recorded, or when temporal-graph resume cannot instantiate it.
    pub fn resume_session_from_checkpoint<C>(
        &mut self,
        checkpoint: ContentHash,
        session_quantum_loop: C,
    ) -> Result<SessionResume<C>, SessionError> {
        let checkpoint_record =
            self.graph
                .checkpoint_record(checkpoint)
                .cloned()
                .ok_or(SessionError::Engine(EngineError::CheckpointNotRecorded {
                    checkpoint,
                }))?;
        let configuration = self
            .graph
            .checkpoint_configuration(checkpoint)
            .cloned()
            .ok_or(SessionError::Engine(EngineError::CheckpointNotRecorded {
                checkpoint,
            }))?;
        let resumed = self.graph.resume_checkpoint(checkpoint)?;
        let runtime = resumed.runtime;
        let session_graph = self.graph.clone();
        let session_engine = Engine::from_realized_checkpoint(
            configuration.clone(),
            session_graph,
            session_quantum_loop,
            runtime.clone(),
            &checkpoint_record,
        )
        .with_white_box_policies(self.white_box_policies.clone())
        .with_breakpoint_host_metadata(self.breakpoint_host_metadata.clone());
        let (session_sender, receiver) = mpsc::channel(SESSION_FORK_MAILBOX_CAPACITY);
        let session_actor = SessionActor::new(session_engine, receiver);

        Ok(SessionResume {
            checkpoint: resumed.checkpoint,
            configuration,
            runtime,
            session_sender,
            session_actor,
        })
    }

    /// Forks an independent child actor from a recorded checkpoint prefix.
    ///
    /// The parent must already be at a forkable boundary. `from` is resolved to a
    /// checkpoint-backed prefix, then recorded through [`TemporalGraph::fork`]
    /// with an empty decision delta. The returned child actor is independently
    /// paused at [`PauseReason::Instantiated`] and can diverge through subsequent
    /// scheduler decisions without mutating the parent.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidEngineState`] when called while the parent
    /// is loaded or running. A running parent must first pause at a quantum
    /// boundary. Returns [`SessionError::Engine`] when the checkpoint cannot be
    /// resolved or the graph cannot instantiate the prefix.
    pub fn fork_child_from_checkpoint<C>(
        &mut self,
        from: CheckpointRef,
        child_quantum_loop: C,
    ) -> Result<SessionFork<C>, SessionError>
    where
        L: QuantumLoop,
    {
        let parent_state = self.state.clone();
        if !matches!(
            parent_state,
            EngineState::Paused { .. } | EngineState::Stopped { .. }
        ) {
            return Err(SessionError::InvalidEngineState {
                state: parent_state,
                operation: "fork_child_from_checkpoint",
            });
        }

        let checkpoint = self.resolve_fork_checkpoint(from)?;
        self.build_checkpoint_child(parent_state, checkpoint.id, child_quantum_loop)
    }

    pub(super) fn build_checkpoint_child<C>(
        &mut self,
        parent_state: EngineState,
        checkpoint: ContentHash,
        child_quantum_loop: C,
    ) -> Result<SessionFork<C>, SessionError> {
        let base = self
            .graph
            .checkpoint_configuration(checkpoint)
            .cloned()
            .ok_or(SessionError::Engine(EngineError::CheckpointNotRecorded {
                checkpoint,
            }))?;
        let fork = self.graph.fork(&base, std::iter::empty::<Decision>())?;
        let child_graph = self.graph.clone();
        let branch_configuration = fork.branch.clone();
        let branch_checkpoint = fork.branch_checkpoint.clone();
        let runtime = fork.base.runtime;
        let record = SessionForkRecord {
            from_checkpoint: fork.base.checkpoint,
            branch_checkpoint: branch_checkpoint.id,
            schedule_delta: Schedule::empty(),
        };
        let child_engine = Engine::from_realized_checkpoint(
            branch_configuration.clone(),
            child_graph,
            child_quantum_loop,
            runtime,
            &branch_checkpoint,
        )
        .with_white_box_policies(self.white_box_policies.clone())
        .with_breakpoint_host_metadata(self.breakpoint_host_metadata.clone());
        let (child_sender, receiver) = mpsc::channel(SESSION_FORK_MAILBOX_CAPACITY);
        let child_actor = SessionActor::new(child_engine, receiver);

        Ok(SessionFork {
            parent_state,
            base_configuration: fork.base.configuration,
            branch_configuration,
            branch_checkpoint,
            record,
            child_sender,
            child_actor,
        })
    }

    /// Returns a boundary snapshot of the engine state.
    #[must_use]
    pub fn snapshot(&self) -> EngineSnapshot {
        EngineSnapshot {
            state: self.state.clone(),
            configuration: self.configuration.clone(),
            terminal_savepoint: self.terminal_savepoint.clone(),
            frontier: self.frontier,
            event_log_len: self.event_log_len,
            quanta: self.quanta,
        }
    }

    /// Consumes the engine and returns the wrapped quantum loop.
    #[must_use]
    pub fn into_quantum_loop(self) -> L {
        self.quantum_loop
    }

    pub(super) fn invalid_transition(&self, command: SessionCommand) -> SessionError {
        SessionError::InvalidTransition {
            state: Box::new(self.state.clone()),
            command: Box::new(command),
        }
    }

    fn invalid_engine_state(&self, operation: &'static str) -> SessionError {
        SessionError::InvalidEngineState {
            state: self.state.clone(),
            operation,
        }
    }
}
