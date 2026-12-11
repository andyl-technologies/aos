//! Session error taxonomy, run reports, boundary control records, and breakpoint firings.

use super::*;

/// Error returned by the session actor or engine state machine.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    /// The command mailbox closed before the actor reached a terminal state.
    #[error("session command mailbox closed")]
    ChannelClosed,
    /// A command was not valid in the current state.
    #[error("session command is invalid in the current engine state")]
    InvalidTransition {
        /// The state that rejected the command.
        state: Box<EngineState>,
        /// The command that was rejected.
        command: Box<SessionCommand>,
    },
    /// A direct engine operation was called in the wrong state.
    #[error("engine operation {operation} is invalid in the current state")]
    InvalidEngineState {
        /// The state that rejected the operation.
        state: EngineState,
        /// The rejected engine operation.
        operation: &'static str,
    },
    /// The execution model failed while instantiating or replaying state.
    #[error("execution model failed under session control: {0}")]
    Engine(#[from] EngineError),
    /// The scheduler boundary failed while driving a bounded quantum.
    #[error("scheduler failed under session control: {0}")]
    Scheduler(#[from] SchedulerError),
    /// The scheduler returned an event-log offset older than the current session mirror.
    #[error("scheduler event-log offset regressed from {current} to {next}")]
    EventLogOffsetRegression {
        /// Current session event-log entry count.
        current: u64,
        /// Event-log entry count returned by the scheduler.
        next: u64,
    },
    /// The scheduler returned an event-log offset that does not match its emitted entries.
    #[error("scheduler event-log offset mismatch: current={current} emitted={emitted} next={next}")]
    EventLogOffsetMismatch {
        /// Current session event-log entry count.
        current: u64,
        /// Number of entries emitted by the scheduler outcome.
        emitted: u64,
        /// Event-log entry count returned by the scheduler.
        next: u64,
    },
    /// A replay artifact named a control boundary before the replay position.
    #[error(
        "control replay boundary mismatch: current quanta={current_quanta} recorded quanta={recorded_quanta}"
    )]
    ControlReplayBoundaryMismatch {
        /// Current replay quantum boundary.
        current_quanta: u64,
        /// Quantum boundary recorded in the replay artifact.
        recorded_quanta: u64,
    },
    /// A replay artifact control entry did not match the current frontier.
    #[error("control replay frontier mismatch: current={current:?} recorded={recorded:?}")]
    ControlReplayFrontierMismatch {
        /// Current replay virtual-time frontier.
        current: VirtualTime,
        /// Virtual-time frontier recorded in the replay artifact.
        recorded: VirtualTime,
    },
    /// A replay artifact has an invalid scheduler-control batch shape.
    #[error("control replay batch mismatch: sequence={sequence} scheduler_batch={scheduler_batch}")]
    ControlReplayBatchMismatch {
        /// Control-log sequence where the invalid batch shape was observed.
        sequence: u64,
        /// Scheduler batch identifier recorded on the invalid entry.
        scheduler_batch: u64,
    },
    /// Replay reached a different final boundary snapshot than the artifact recorded.
    #[error("control replay final snapshot mismatch: expected={expected:?} actual={actual:?}")]
    ControlReplayFinalSnapshotMismatch {
        /// Final boundary snapshot recorded in the replay artifact.
        expected: Box<EngineSnapshot>,
        /// Final boundary snapshot produced by replay.
        actual: Box<EngineSnapshot>,
    },
    /// Replay was requested from a different initial configuration.
    #[error(
        "control replay initial configuration mismatch: expected={expected:?} actual={actual:?}"
    )]
    ControlReplayInitialConfigurationMismatch {
        /// Initial configuration recorded in the replay artifact.
        expected: ContentHash,
        /// Initial configuration owned by the replay engine.
        actual: ContentHash,
    },
    /// A replay control record is internally inconsistent.
    #[error("control replay record {sequence} is invalid: {reason}")]
    ControlReplayRecordInvalid {
        /// Session-local sequence of the invalid record.
        sequence: u64,
        /// Stable validation failure detail.
        reason: String,
    },
    /// Terminal replay sampling failed and the recorded Stop also failed cleanup.
    #[error(
        "terminal replay fingerprint sampling failed: {sampling}; recorded Stop cleanup failed: {shutdown}"
    )]
    ControlReplayTerminalSamplingCleanup {
        /// Original authenticated sampling failure.
        sampling: Box<SessionError>,
        /// Failure while executing the original recorded Stop.
        shutdown: Box<SessionError>,
    },
    /// Breakpoint condition evaluation could not build a checked log prefix.
    #[error("breakpoint condition prefix is invalid: {reason}")]
    BreakpointConditionPrefix {
        /// Stable debug description of the prefix validation failure.
        reason: String,
    },
    /// A breakpoint action used an event-graph action variant the session does not support.
    #[error("unsupported breakpoint action {action}")]
    UnsupportedBreakpointAction {
        /// Stable action kind label.
        action: &'static str,
    },
    /// A breakpoint fault action cannot be mapped into a boundary scheduler control.
    #[error("unsupported breakpoint fault for action {action}: {reason}")]
    UnsupportedBreakpointFault {
        /// Stable action kind label.
        action: &'static str,
        /// Stable reason for rejecting the fault action.
        reason: &'static str,
    },
    /// A command referenced a breakpoint id that is not registered.
    #[error("breakpoint {id} is not registered")]
    BreakpointNotFound {
        /// Missing breakpoint id.
        id: BreakpointId,
    },
    /// A debug command that needs an active gdb attach was issued before attach.
    #[error("debug operation {operation} requires an active gdb attach")]
    DebugAttachRequired {
        /// Debug operation that requires an attach.
        operation: &'static str,
    },
    /// A command would advance or mutate from a repositioned debug coordinate.
    #[error("debug operation {operation} requires a NON-CANONICAL debug branch first")]
    DebugNonCanonicalBranchRequired {
        /// Operation blocked until branch metadata is recorded.
        operation: &'static str,
    },
    /// Guest introspection targeted a node without explicit white-box opt-in.
    #[error("guest introspection is not authorized for node `{node}`")]
    GuestIntrospectionNotAuthorized {
        /// Node whose authored policy did not enable white-box access.
        node: String,
    },
    /// Fork-time activation did not produce a valid feature advertisement.
    #[error("guest introspection activation failed for node `{node}`: {reason}")]
    GuestIntrospectionActivation {
        /// Node whose dormant agent was activated.
        node: String,
        /// Stable activation or negotiation failure detail.
        reason: String,
    },
    /// A guest request requires a capability that the activated agent did not advertise.
    #[error("guest introspection capability `{capability}` is unavailable for node `{node}`")]
    GuestIntrospectionCapabilityUnavailable {
        /// Target guest node.
        node: String,
        /// Stable protocol capability label.
        capability: &'static str,
    },
    /// Opening another guest channel would exceed the negotiated per-node limit.
    #[error("guest introspection channel limit {max_channels} is exhausted for node `{node}`")]
    GuestIntrospectionChannelLimit {
        /// Target guest node.
        node: String,
        /// Agent-advertised maximum concurrent channels.
        max_channels: u16,
    },
    /// A resumed session does not carry event history before its checkpoint boundary.
    #[error(
        "debug operation {operation} reached the resumed event-history floor at sequence {floor}"
    )]
    DebugHistoryUnavailable {
        /// Debug operation that requires unavailable pre-resume history.
        operation: &'static str,
        /// First scheduler event sequence observable by this actor.
        floor: u64,
    },
    /// The runtime reported success for a different debug target than requested.
    #[error("debug runtime reposition evidence mismatch: {0}")]
    DebugRuntimeRepositionMismatch(Box<DebugRuntimeRepositionEvidenceMismatch>),
    /// An attached formal oracle failed closed due to an infrastructure,
    /// protocol, capability, or timeout error.
    #[error("formal oracle infrastructure failure: {0}")]
    FormalOracle(#[from] FormalOracleError),
}

/// Expected and actual identities from a mismatched runtime replacement report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugRuntimeRepositionEvidenceMismatch {
    /// Node required by the session transaction.
    pub expected_node: NodeId,
    /// Current configuration required by the session transaction.
    pub expected_previous_configuration: ContentHash,
    /// Target configuration required by the session transaction.
    pub expected_configuration: ContentHash,
    /// Target checkpoint required by the session transaction.
    pub expected_checkpoint: ContentHash,
    /// Previous private QEMU endpoint that must not remain selected.
    pub expected_previous_qemu_gdbstub: DebugGdbEndpoint,
    /// Node claimed by the backend.
    pub actual_node: NodeId,
    /// Current configuration claimed by the backend.
    pub actual_previous_configuration: ContentHash,
    /// Target configuration claimed by the backend.
    pub actual_configuration: ContentHash,
    /// Checkpoint claimed by the backend.
    pub actual_checkpoint: ContentHash,
    /// Private QEMU endpoint claimed by the backend.
    pub actual_qemu_gdbstub: DebugGdbEndpoint,
    /// Gateway generation claimed by the backend.
    pub actual_gateway_generation: u64,
}

impl fmt::Display for DebugRuntimeRepositionEvidenceMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "expected node={:?} previous={:?} configuration={:?} checkpoint={:?} previous_qemu_gdbstub={:?}, actual node={:?} previous={:?} configuration={:?} checkpoint={:?} qemu_gdbstub={:?} gateway_generation={}",
            self.expected_node,
            self.expected_previous_configuration,
            self.expected_configuration,
            self.expected_checkpoint,
            self.expected_previous_qemu_gdbstub,
            self.actual_node,
            self.actual_previous_configuration,
            self.actual_configuration,
            self.actual_checkpoint,
            self.actual_qemu_gdbstub,
            self.actual_gateway_generation,
        )
    }
}

/// Evidence returned when a session actor exits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRunReport {
    /// Final boundary snapshot.
    pub final_snapshot: EngineSnapshot,
    /// Number of commands the actor applied successfully.
    pub commands_applied: u64,
    /// Number of scheduler quanta driven.
    pub quanta: u64,
    /// Number of quanta after which the actor yielded cooperatively.
    pub yielded_after_quanta: u64,
}

/// Deterministic record of a command applied at a session boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionControlLogEntry {
    /// Monotone session-local control-log sequence.
    pub sequence: u64,
    /// Payload-free command kind applied at the boundary.
    pub command: SessionCommandKind,
    /// Command payload admitted at the boundary, excluding reply routes.
    pub payload: SessionControlPayload,
    /// Virtual-time frontier where the command was applied.
    pub frontier: VirtualTime,
    /// Number of scheduler quanta completed before the command was applied.
    pub quanta: u64,
    /// Event-log sequence immediately after the causal prefix visible to the command.
    pub event_log_sequence_before: u64,
    /// Terminal result recorded for the boundary-control entry.
    pub result: SessionControlResult,
    /// Scheduler-control batch identifier, or zero when no scheduler payload was applied.
    pub scheduler_batch: u64,
    /// Scheduler control payload admitted by this command, when any.
    pub scheduler_control: Option<ControlOperationKind>,
}

/// Result recorded for a deterministic boundary-control log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionControlResult {
    /// The command was accepted and included in the deterministic reproduction stream.
    Accepted,
}

/// Reply-free command payload recorded in the deterministic control log.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SessionControlPayload {
    /// A command kind without additional stable payload.
    CommandKind {
        /// Recorded command kind.
        command: SessionCommandKind,
    },
    /// Fork payload naming the source checkpoint selection.
    Fork {
        /// Fork source checkpoint.
        from: CheckpointRef,
    },
    /// Breakpoint registration payload.
    SetBreakpoint {
        /// Breakpoint specification.
        spec: BreakpointSpec,
    },
    /// Breakpoint removal payload.
    RemoveBreakpoint {
        /// Breakpoint id to remove.
        id: BreakpointId,
    },
    /// Savepoint creation payload.
    CreateSavepoint {
        /// Stable operator label.
        label: String,
    },
}

impl SessionControlPayload {
    pub(crate) fn from(command: &SessionCommand) -> Self {
        match command {
            SessionCommand::Acknowledge { command, .. } => Self::from(command),
            SessionCommand::Fork { from, .. } => Self::Fork { from: *from },
            SessionCommand::SetBreakpoint { spec, .. } => {
                Self::SetBreakpoint { spec: spec.clone() }
            }
            SessionCommand::RemoveBreakpoint { id, .. } => Self::RemoveBreakpoint { id: *id },
            SessionCommand::CreateSavepoint { label, .. } => Self::CreateSavepoint {
                label: label.clone(),
            },
            command => Self::CommandKind {
                command: SessionCommandKind::from(command),
            },
        }
    }

    pub(crate) fn from_control_or_kind(
        command: SessionCommandKind,
        _control: Option<&ControlOperationKind>,
    ) -> Self {
        Self::CommandKind { command }
    }
}

/// Deterministic record of one breakpoint firing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakpointFiring {
    /// Monotone session-local breakpoint-firing sequence.
    pub sequence: u64,
    /// Actor-owned breakpoint identifier that fired.
    pub id: BreakpointId,
    /// Shared 17a condition that evaluated true.
    pub predicate: Condition,
    /// Disposition applied at the boundary.
    pub disposition: BreakpointDisposition,
    /// Virtual-time frontier where the breakpoint fired.
    pub frontier: VirtualTime,
    /// Number of scheduler quanta completed before the firing was applied.
    pub quanta: u64,
    /// Scheduler control payloads applied by an action disposition, when any.
    pub scheduler_controls: Vec<ControlOperationKind>,
}
