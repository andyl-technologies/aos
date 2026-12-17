//! Debug time travel, reverse stepping, and checkpoint cadence contracts.

use super::*;

/// Request to move a debug session to another temporal-graph coordinate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugGotoRequest {
    /// Configuration where the debug session currently sits.
    pub current: Configuration,
    /// Coordinate to resolve and realize through restore-plus-replay.
    pub target: DebugCoordinate,
    /// Mapping from event-log sequence to temporal-graph coordinate.
    pub event_coordinates: BTreeMap<u64, Configuration>,
}

impl DebugGotoRequest {
    /// Builds a debug `goto` request.
    #[must_use]
    pub fn new(current: Configuration, target: DebugCoordinate) -> Self {
        Self {
            current,
            target,
            event_coordinates: BTreeMap::new(),
        }
    }

    /// Builds a debug `goto` request for an already-resolved configuration.
    #[must_use]
    pub fn at_configuration(current: Configuration, target: Configuration) -> Self {
        Self::new(current, DebugCoordinate::configuration(target))
    }

    /// Adds an event-log sequence to configuration mapping.
    #[must_use]
    pub fn with_event_coordinate(mut self, sequence: u64, configuration: Configuration) -> Self {
        self.event_coordinates.insert(sequence, configuration);
        self
    }
}

/// Replay-oracle bisection coordinates for a failed debug `goto`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReplayOracleBisectionRequest {
    /// Configuration where the debug session started.
    pub current_configuration: ContentHash,
    /// Configuration the debugger attempted to reach.
    pub target_configuration: ContentHash,
    /// Restore configuration selected before replay.
    pub restore_configuration: ContentHash,
    /// Restore checkpoint selected before replay.
    pub restore_checkpoint: ContentHash,
    /// Last matching schedule prefix length, when one was found.
    pub last_matching_schedule_prefix_len: Option<usize>,
    /// First differing schedule prefix length found by bisection.
    pub first_different_schedule_prefix_len: usize,
}

/// Report proving a debug `goto` used restore-plus-replay.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugGotoReport {
    /// Configuration where the debug session started.
    pub current_configuration: ContentHash,
    /// Coordinate requested by the operator.
    pub target_coordinate: DebugCoordinate,
    /// Configuration reached by the operation.
    pub target_configuration: ContentHash,
    /// Scheduler virtual time at the landed runtime boundary.
    pub landed_virtual_time: VirtualTime,
    /// Number of schedule decisions in the landed runtime prefix.
    pub landed_schedule_prefix_len: usize,
    /// Configuration restored before forward replay.
    pub restore_configuration: ContentHash,
    /// Checkpoint restored before forward replay.
    pub restore_checkpoint: ContentHash,
    /// Number of schedule decisions replayed after restoring.
    pub replay_suffix_decisions: usize,
    /// Runtime realized at the target coordinate.
    pub runtime: TemporalGraphRuntime,
    /// Fat checkpoint materialized from the target runtime for oracle checking.
    pub target_checkpoint: ContentHash,
    /// Replay-oracle proof that the rewound coordinate matches forward replay.
    pub replay_oracle: ReplayOracleCheck,
    /// Production gateway-promotion evidence, when a live backend was replaced.
    pub live_reposition: Option<DebugRuntimeRepositionReport>,
}

impl DebugGotoReport {
    /// Returns whether this report proves an exact content-addressed target.
    #[must_use]
    pub fn proves_replay_oracle(&self) -> bool {
        self.runtime.configuration == self.target_configuration
            && self.runtime.checkpoint == self.target_configuration
            && self.replay_oracle.configuration == self.target_configuration
            && self.replay_oracle.fat_checkpoint == self.target_checkpoint
            && self.replay_oracle.thin_checkpoint == self.target_checkpoint
    }

    /// Returns whether this `goto` restored a checkpoint then replayed to target.
    #[must_use]
    pub fn used_restore_then_replay(&self) -> bool {
        self.restore_configuration != self.target_configuration && self.replay_suffix_decisions > 0
    }
}

/// Backend request to replace the live debug runtime at a resolved graph coordinate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugRuntimeRepositionRequest {
    /// Node whose live QEMU process and gateway backend are replaced.
    pub node: NodeId,
    /// Configuration currently owned by the live runtime.
    pub current_configuration: ContentHash,
    /// Private QEMU endpoint currently selected by the debugger gateway.
    pub current_qemu_gdbstub: DebugGdbEndpoint,
    /// Complete target configuration the backend must instantiate.
    pub target: Configuration,
    /// Configuration whose checkpoint must be restored before replay.
    pub restore_configuration: ContentHash,
    /// Fat checkpoint the backend must restore before replay.
    pub restore_checkpoint: ContentHash,
    /// Fat checkpoint expected after replay reaches the target.
    pub target_checkpoint: ContentHash,
    /// Runtime state whose scheduler, event-log, and node coordinates must be realized.
    pub target_runtime: RuntimeState,
    /// Fat/thin replay-oracle proof binding the target checkpoint to the target configuration.
    pub replay_oracle: ReplayOracleCheck,
    /// Exact retired-instruction target for `reverse-step instruction` or `goto icount`.
    ///
    /// When `Some`, the backend restores from the nearest exact checkpoint at or
    /// before this counter (or genesis if none) and replays deterministically to
    /// this exact per-node instruction count.
    pub target_node_icount: Option<Icount>,
}

impl DebugRuntimeRepositionRequest {
    /// Builds a backend request from a graph-level `goto` plan and its target configuration.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::CheckpointConfigurationMismatch`] when `target`
    /// does not match the configuration named by `goto`.
    pub fn from_goto(
        target: Configuration,
        goto: &DebugGotoReport,
        node: NodeId,
        current_qemu_gdbstub: DebugGdbEndpoint,
    ) -> Result<Self, EngineError> {
        if target.id() != goto.target_configuration {
            return Err(EngineError::CheckpointConfigurationMismatch {
                checkpoint: goto.target_checkpoint,
                expected: goto.target_configuration,
                actual: target.id(),
            });
        }
        if !goto.proves_replay_oracle() {
            return Err(EngineError::ReplayOracleMismatch {
                checkpoint: goto.target_checkpoint,
                expected: goto.replay_oracle.thin_checkpoint,
                actual: goto.replay_oracle.fat_checkpoint,
            });
        }
        let target_node_icount = match &goto.target_coordinate {
            DebugCoordinate::NodeIcount {
                node: coord_node,
                icount,
            } if *coord_node == node => Some(*icount),
            _ => None,
        };
        Ok(Self {
            node,
            current_configuration: goto.current_configuration,
            current_qemu_gdbstub,
            target,
            restore_configuration: goto.restore_configuration,
            restore_checkpoint: goto.restore_checkpoint,
            target_checkpoint: goto.target_checkpoint,
            target_runtime: goto.runtime.runtime.clone(),
            replay_oracle: goto.replay_oracle.clone(),
            target_node_icount,
        })
    }

    /// Returns whether the request carries a complete target replay-oracle proof.
    #[must_use]
    pub fn proves_target_oracle(&self) -> bool {
        self.target_runtime.configuration == self.target.id()
            && self.replay_oracle.configuration == self.target.id()
            && self.replay_oracle.fat_checkpoint == self.target_checkpoint
            && self.replay_oracle.thin_checkpoint == self.target_checkpoint
    }
}

/// Backend evidence that an atomic live-runtime replacement completed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugRuntimeRepositionReport {
    /// Node whose replacement was promoted by the debugger gateway.
    pub node: NodeId,
    /// Configuration replaced by the operation.
    pub previous_configuration: ContentHash,
    /// Configuration now owned by the live runtime.
    pub target_configuration: ContentHash,
    /// Fat checkpoint verified after replay reached the target.
    pub target_checkpoint: ContentHash,
    /// Private QEMU endpoint promoted by the debugger gateway.
    pub qemu_gdbstub: DebugGdbEndpoint,
    /// Nonzero gateway generation returned by the committed prepare transaction.
    pub gateway_generation: u64,
    /// How the replaced world was deauthorized after gateway promotion.
    pub retired_world_cleanup: DebugRetiredWorldCleanup,
}

/// Teardown evidence for a world retired by debugger runtime replacement.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DebugRetiredWorldCleanup {
    /// Every old QEMU child completed the normal shutdown and reap ladder.
    Reaped,
    /// Runtime authority was detached, but process cleanup was not observed.
    DetachedCleanupPending {
        /// Bounded diagnostic from the failed observed shutdown ladder.
        diagnostic: String,
    },
}

impl DebugRetiredWorldCleanup {
    /// Returns whether the retired world no longer has scheduler or gateway authority.
    ///
    /// This proof concerns Crucible control authority only. A
    /// [`Self::DetachedCleanupPending`] result deliberately makes no claim that
    /// every operating-system process has exited or been reaped.
    #[must_use]
    pub const fn proves_deauthorization(&self) -> bool {
        true
    }
}

impl DebugRuntimeRepositionReport {
    /// Builds a success report for a gateway promotion.
    #[must_use]
    pub fn completed(
        request: &DebugRuntimeRepositionRequest,
        qemu_gdbstub: DebugGdbEndpoint,
        gateway_generation: u64,
    ) -> Self {
        Self::completed_with_cleanup(
            request,
            qemu_gdbstub,
            gateway_generation,
            DebugRetiredWorldCleanup::Reaped,
        )
    }

    /// Builds a success report with explicit retired-world cleanup evidence.
    #[must_use]
    pub fn completed_with_cleanup(
        request: &DebugRuntimeRepositionRequest,
        qemu_gdbstub: DebugGdbEndpoint,
        gateway_generation: u64,
        retired_world_cleanup: DebugRetiredWorldCleanup,
    ) -> Self {
        Self {
            node: request.node.clone(),
            previous_configuration: request.current_configuration,
            target_configuration: request.target.id(),
            target_checkpoint: request.target_checkpoint,
            qemu_gdbstub,
            gateway_generation,
            retired_world_cleanup,
        }
    }

    /// Returns whether this report proves completion of exactly `request`.
    #[must_use]
    pub fn proves(&self, request: &DebugRuntimeRepositionRequest) -> bool {
        request.proves_target_oracle()
            && self.node == request.node
            && self.previous_configuration == request.current_configuration
            && self.target_configuration == request.target.id()
            && self.target_checkpoint == request.target_checkpoint
            && self.qemu_gdbstub != request.current_qemu_gdbstub
            && self.gateway_generation != 0
            && self.retired_world_cleanup.proves_deauthorization()
    }
}

/// Reverse-step grain mirrored from the forward debugger step surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebugReverseStepGrain {
    /// Step backward by one retired guest instruction (`icount -> icount - 1`).
    Instruction,
    /// Step backward by one recorded schedule decision (`schedule.len() - 1`).
    Decision,
    /// Mirror of forward quantum stepping.
    Quantum,
    /// Mirror of forward event stepping.
    Event,
    /// Mirror of forward assertion-state stepping.
    Assertion,
    /// Mirror of forward timer stepping.
    Timer,
}

impl DebugReverseStepGrain {
    /// The closed reverse-step set expected by the debug CLI.
    pub const ALL: [Self; 6] = [
        Self::Instruction,
        Self::Decision,
        Self::Quantum,
        Self::Event,
        Self::Assertion,
        Self::Timer,
    ];
}

/// Request to reverse-step from one debug coordinate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReverseStepRequest {
    /// Configuration where the debug session currently sits.
    pub current: Configuration,
    /// Reverse-step grain requested by the operator.
    pub grain: DebugReverseStepGrain,
    /// Event-log entries available for event-like grains.
    pub event_log: Vec<SchedulerEventLogEntry>,
    /// Mapping from event-log sequence to temporal-graph coordinate.
    pub event_coordinates: BTreeMap<u64, Configuration>,
    /// Exclusive upper bound for event-log entries considered current.
    pub current_event_sequence: Option<u64>,
    /// Live retired-instruction count of the attached node for `Instruction` stepping.
    pub current_node_icount: Option<Icount>,
}

impl DebugReverseStepRequest {
    /// Builds a reverse-step request.
    #[must_use]
    pub fn new(
        current: Configuration,
        grain: DebugReverseStepGrain,
        event_log: Vec<SchedulerEventLogEntry>,
    ) -> Self {
        Self {
            current,
            grain,
            event_log,
            event_coordinates: BTreeMap::new(),
            current_event_sequence: None,
            current_node_icount: None,
        }
    }

    /// Adds an event-log sequence to configuration mapping.
    #[must_use]
    pub fn with_event_coordinate(mut self, sequence: u64, configuration: Configuration) -> Self {
        self.event_coordinates.insert(sequence, configuration);
        self
    }

    /// Sets the exclusive current event-log sequence limit.
    #[must_use]
    pub const fn with_current_event_sequence(mut self, sequence: u64) -> Self {
        self.current_event_sequence = Some(sequence);
        self
    }

    /// Supplies the live retired-instruction count of the attached node.
    #[must_use]
    pub const fn with_current_node_icount(mut self, icount: Icount) -> Self {
        self.current_node_icount = Some(icount);
        self
    }

    pub(in crate::model) fn current_event_sequence_limit(&self) -> u64 {
        self.current_event_sequence.unwrap_or(u64::MAX)
    }
}

/// Report for a completed reverse-step operation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReverseStepReport {
    /// Reverse-step grain that was resolved.
    pub grain: DebugReverseStepGrain,
    /// Event-log sequence selected for event-like grains.
    pub target_event_sequence: Option<u64>,
    /// Exact retired-instruction target resolved for [`DebugReverseStepGrain::Instruction`].
    pub target_node_icount: Option<Icount>,
    /// Configuration selected as the target coordinate.
    pub target_configuration: ContentHash,
    /// Delegated `goto` report for the resolved coordinate.
    pub goto: DebugGotoReport,
}

impl DebugReverseStepReport {
    /// Returns whether reverse-step resolved to a `goto`.
    #[must_use]
    pub fn realized_by_goto(&self) -> bool {
        self.goto.target_configuration == self.target_configuration
            && self.goto.proves_replay_oracle()
    }
}

/// Request to reverse-continue to the latest prior matching condition.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReverseContinueRequest {
    /// Configuration where the debug session currently sits.
    pub current: Configuration,
    /// Condition evaluated over checked event-log prefixes.
    pub condition: Condition,
    /// Event-log entries available for the backward scan.
    pub event_log: Vec<SchedulerEventLogEntry>,
    /// Mapping from event-log sequence to temporal-graph coordinate.
    pub event_coordinates: BTreeMap<u64, Configuration>,
    /// Inclusive upper bound for event-log entries considered current.
    pub current_event_sequence: Option<u64>,
    /// Authoritative white-box policies for nodes observed in `event_log`.
    pub white_box_policies: BTreeMap<NodeId, WhiteBoxPolicy>,
}

impl DebugReverseContinueRequest {
    /// Builds a reverse-continue request.
    #[must_use]
    pub fn new(
        current: Configuration,
        condition: Condition,
        event_log: Vec<SchedulerEventLogEntry>,
    ) -> Self {
        Self {
            current,
            condition,
            event_log,
            event_coordinates: BTreeMap::new(),
            current_event_sequence: None,
            white_box_policies: BTreeMap::new(),
        }
    }

    /// Adds an event-log sequence to configuration mapping.
    #[must_use]
    pub fn with_event_coordinate(mut self, sequence: u64, configuration: Configuration) -> Self {
        self.event_coordinates.insert(sequence, configuration);
        self
    }

    /// Sets the inclusive current event-log sequence limit.
    #[must_use]
    pub const fn with_current_event_sequence(mut self, sequence: u64) -> Self {
        self.current_event_sequence = Some(sequence);
        self
    }

    /// Installs authoritative per-node white-box opt-in policies for marker evaluation.
    #[must_use]
    pub fn with_white_box_policies(mut self, policies: BTreeMap<NodeId, WhiteBoxPolicy>) -> Self {
        self.white_box_policies = policies;
        self
    }

    pub(in crate::model) fn current_event_sequence_limit(&self) -> u64 {
        self.current_event_sequence.unwrap_or(u64::MAX)
    }

    pub(in crate::model) fn searched_entries_before(&self, matching_index: usize) -> usize {
        self.event_log.len().saturating_sub(matching_index)
    }
}

/// Matching coordinate selected by reverse-continue.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReverseContinueMatch {
    /// Event-log sequence whose prefix made the condition true.
    pub event_sequence: u64,
    /// Configuration selected for the matching coordinate.
    pub target_configuration: ContentHash,
    /// Delegated `goto` report for the selected coordinate.
    pub goto: DebugGotoReport,
}

/// Report for a reverse-continue scan.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReverseContinueReport {
    /// Condition used for the backward scan.
    pub condition: Condition,
    /// Candidate event-log prefixes inspected before completion.
    pub searched_entries: usize,
    /// Matching coordinate, or `None` when the condition never held.
    pub matched: Option<DebugReverseContinueMatch>,
}

impl DebugReverseContinueReport {
    /// Returns whether reverse-continue found and realized a matching coordinate.
    #[must_use]
    pub fn realized_by_goto(&self) -> bool {
        self.matched
            .as_ref()
            .is_some_and(|matched| matched.goto.proves_replay_oracle())
    }
}

/// Request to move one node to a node-icount debug coordinate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugPerNodeTimeTravelRequest {
    /// Configuration where the debug session currently sits.
    pub current: Configuration,
    /// Node whose debugger-visible machine state should move.
    pub node: NodeId,
    /// Per-node retired-instruction coordinate to land at.
    pub icount: Icount,
}

impl DebugPerNodeTimeTravelRequest {
    /// Builds a per-node time-travel request.
    #[must_use]
    pub fn new(current: Configuration, node: NodeId, icount: Icount) -> Self {
        Self {
            current,
            node,
            icount,
        }
    }
}

/// Evidence for scoped per-node goto over one node's checkpoint material.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugPerNodeGotoReport {
    /// Configuration where the debug session started.
    pub current_configuration: ContentHash,
    /// Exact per-node coordinate requested by the operator.
    pub target_coordinate: DebugCoordinate,
    /// Configuration that supplies the target node material.
    pub target_configuration: ContentHash,
    /// Restore point used as the source of target node material.
    pub restore_configuration: ContentHash,
    /// Checkpoint id loaded for the scoped node restore.
    pub restore_checkpoint: ContentHash,
    /// Number of schedule decisions replayed to derive the target node blob.
    pub replay_suffix_decisions: usize,
    /// Replay-oracle admission for an exact cached target snapshot, when present.
    pub replay_oracle: Option<ReplayOracleCheck>,
    /// Nodes whose material was derived for the scoped landing.
    pub materialized_nodes: BTreeSet<NodeId>,
}

impl DebugPerNodeGotoReport {
    /// Returns whether this goto derived material only for `node`.
    #[must_use]
    pub fn proves_scoped_to_node(&self, node: &NodeId) -> bool {
        self.materialized_nodes.len() == 1 && self.materialized_nodes.contains(node)
    }

    /// Returns whether any exact cached target snapshot passed replay-oracle admission.
    #[must_use]
    pub fn proves_replay_oracle_or_thin_source(&self) -> bool {
        self.replay_oracle.as_ref().is_none_or(|check| {
            check.configuration == self.target_configuration
                && check.fat_checkpoint == self.target_configuration
                && check.thin_checkpoint == self.target_configuration
        })
    }
}

/// Report proving scoped per-node time travel left other nodes untouched.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugPerNodeTimeTravelReport {
    /// Configuration where the debug session started.
    pub current_configuration: ContentHash,
    /// Node moved by the scoped time-travel operation.
    pub node: NodeId,
    /// Icount requested for `node`.
    pub requested_icount: Icount,
    /// Configuration that supplied the moved node's checkpoint material.
    pub target_configuration: ContentHash,
    /// Node icount before scoped travel.
    pub current_node_icount: Icount,
    /// Node icount after scoped travel.
    pub landed_node_icount: Icount,
    /// Node material before scoped travel.
    pub current_node_blob: NodeBlobRef,
    /// Node material after scoped travel.
    pub landed_node_blob: NodeBlobRef,
    /// Attached runtime's per-node icount map.
    pub current_node_icounts: BTreeMap<NodeId, Icount>,
    /// Debugger-visible per-node icount map after scoped travel.
    pub final_node_icounts: BTreeMap<NodeId, Icount>,
    /// Attached runtime's per-node material map.
    pub current_node_blobs: BTreeMap<NodeId, NodeBlobRef>,
    /// Debugger-visible per-node material map after scoped travel.
    pub final_node_blobs: BTreeMap<NodeId, NodeBlobRef>,
    /// Scoped node `goto` evidence used to realize the node material.
    pub node_goto: DebugPerNodeGotoReport,
}

impl DebugPerNodeTimeTravelReport {
    /// Returns whether the operation was realized by a scoped node `goto`.
    #[must_use]
    pub fn realized_by_goto(&self) -> bool {
        self.node_goto.target_configuration == self.target_configuration
            && self.node_goto.proves_replay_oracle_or_thin_source()
            && self.node_goto.proves_scoped_to_node(&self.node)
    }

    /// Returns whether every non-target node retained its attached material.
    #[must_use]
    pub fn leaves_other_nodes_unreinstantiated(&self) -> bool {
        maps_equal_except_key(
            &self.current_node_icounts,
            &self.final_node_icounts,
            &self.node,
        ) && maps_equal_except_key(&self.current_node_blobs, &self.final_node_blobs, &self.node)
    }

    /// Returns whether the target node landed at one coherent node icount.
    #[must_use]
    pub fn lands_node_coherently(&self) -> bool {
        self.landed_node_icount == self.requested_icount
            && self.final_node_icounts.get(&self.node) == Some(&self.landed_node_icount)
            && self.final_node_blobs.get(&self.node) == Some(&self.landed_node_blob)
    }
}

/// Non-zero opportunistic checkpoint stride for debug time travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugCheckpointStride {
    every: NonZeroUsize,
}

impl DebugCheckpointStride {
    /// Builds a non-zero checkpoint stride.
    #[must_use]
    pub fn new(every: usize) -> Option<Self> {
        NonZeroUsize::new(every).map(|every| Self { every })
    }

    /// Returns the stride interval.
    #[must_use]
    pub const fn every(self) -> usize {
        self.every.get()
    }

    pub(in crate::model) fn includes_prefix(self, prefix_len: usize) -> bool {
        prefix_len > 0 && prefix_len.is_multiple_of(self.every())
    }
}

/// Request to apply an opportunistic checkpoint cadence.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugCheckpointCadenceRequest {
    /// Configuration whose prefix region should receive cadence checkpoints.
    pub current: Configuration,
    /// Non-zero checkpoint stride.
    pub stride: DebugCheckpointStride,
    /// Advisory cache budget used for selected cadence points.
    pub policy: MaterializationPolicy,
}

impl DebugCheckpointCadenceRequest {
    /// Builds a checkpoint-cadence request with an explicit cache policy.
    #[must_use]
    pub fn with_policy(
        current: Configuration,
        stride: DebugCheckpointStride,
        policy: MaterializationPolicy,
    ) -> Self {
        Self {
            current,
            stride,
            policy,
        }
    }

    /// Builds a cadence request that retains every selected point as thin.
    #[must_use]
    pub fn thin_only(current: Configuration, stride: DebugCheckpointStride) -> Self {
        Self::with_policy(current, stride, MaterializationPolicy::thin_only())
    }
}

/// Report for opportunistic checkpoint cadence application.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugCheckpointCadenceReport {
    /// Configuration whose prefix region was considered.
    pub current_configuration: ContentHash,
    /// Non-zero stride that selected candidate prefixes.
    pub stride: DebugCheckpointStride,
    /// Cache policy used for every candidate prefix.
    pub policy: MaterializationPolicy,
    /// Candidate prefix configuration ids selected by the stride.
    pub candidate_configurations: Vec<ContentHash>,
    /// Candidate ids cached as fat checkpoints.
    pub fat_checkpoints: Vec<ContentHash>,
    /// Candidate ids kept as thin replay checkpoints.
    pub thin_checkpoints: Vec<ContentHash>,
    /// Fat cache count before applying the cadence.
    pub cached_snapshots_before: usize,
    /// Fat cache count after applying the cadence.
    pub cached_snapshots_after: usize,
}

impl DebugCheckpointCadenceReport {
    /// Returns whether the cache policy kept every cadence point thin.
    #[must_use]
    pub fn kept_all_thin(&self) -> bool {
        self.fat_checkpoints.is_empty()
            && self.thin_checkpoints.len() == self.candidate_configurations.len()
    }

    /// Returns whether checkpoint cadence only changed cache materialization.
    #[must_use]
    pub fn is_performance_only_cache_decision(&self) -> bool {
        let classified = self
            .fat_checkpoints
            .iter()
            .chain(self.thin_checkpoints.iter())
            .copied()
            .collect::<BTreeSet<_>>();
        let candidates = self
            .candidate_configurations
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        classified == candidates
    }
}
