//! Debug coordinates, target resolution, and operator surface policies.

use super::*;

/// Coordinate accepted by the debug `goto` resolver.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DebugCoordinate {
    /// An already-resolved configuration.
    Configuration(Configuration),
    /// A checkpoint/configuration content address.
    Checkpoint(ContentHash),
    /// A unified event-log sequence with a caller-supplied coordinate mapping.
    EventSequence(u64),
    /// The latest checkpoint coordinate at or before a virtual-time point.
    VirtualTime(VirtualTime),
    /// The latest checkpoint coordinate where `node` is at or before `icount`.
    NodeIcount {
        /// Node whose retired-instruction coordinate is requested.
        node: NodeId,
        /// Maximum retired-instruction count.
        icount: Icount,
    },
}

impl DebugCoordinate {
    /// Builds a configuration coordinate.
    #[must_use]
    pub fn configuration(configuration: Configuration) -> Self {
        Self::Configuration(configuration)
    }

    /// Builds a checkpoint coordinate.
    #[must_use]
    pub const fn checkpoint(checkpoint: ContentHash) -> Self {
        Self::Checkpoint(checkpoint)
    }

    /// Builds an event-log coordinate.
    #[must_use]
    pub const fn event_sequence(sequence: u64) -> Self {
        Self::EventSequence(sequence)
    }

    /// Builds a virtual-time coordinate.
    #[must_use]
    pub const fn virtual_time(time: VirtualTime) -> Self {
        Self::VirtualTime(time)
    }

    /// Builds a node icount coordinate.
    #[must_use]
    pub fn node_icount(node: NodeId, icount: Icount) -> Self {
        Self::NodeIcount { node, icount }
    }
}

/// Divergence-bisection coordinate accepted directly as a debug target.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugDivergenceCoordinate {
    /// Node pinned by the divergence bisection.
    pub node: NodeId,
    /// Retired-instruction count pinned by the divergence bisection.
    pub icount: Icount,
    /// Open-set event kind reported by the divergence bisection.
    pub kind: String,
}

impl DebugDivergenceCoordinate {
    /// Builds a node-local divergence coordinate.
    #[must_use]
    pub fn new(node: NodeId, icount: Icount, kind: impl Into<String>) -> Self {
        Self {
            node,
            icount,
            kind: kind.into(),
        }
    }

    /// Converts an event-log causal divergence point when it is node-local.
    #[must_use]
    pub fn from_event_log_causal_divergence(point: &EventLogCausalDivergencePoint) -> Option<Self> {
        Some(Self {
            node: point.at.node.clone()?,
            icount: point.at.retired?,
            kind: point.kind.clone(),
        })
    }
}

/// Operator-facing target selector accepted by the debug target resolver.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DebugTargetSelector {
    /// Direct `--at` coordinate.
    At(DebugCoordinate),
    /// `--at-event <seq>` event-log coordinate.
    AtEvent(u64),
    /// `--at-failure`, the first assertion-violation event.
    AtFailure,
    /// `--at-checkpoint <hash>` checkpoint coordinate.
    AtCheckpoint(ContentHash),
    /// Divergence-bisection `(node, icount, kind)` coordinate.
    Divergence(DebugDivergenceCoordinate),
}

impl DebugTargetSelector {
    /// Builds a direct `--at` virtual-time selector.
    #[must_use]
    pub const fn at_virtual_time(time: VirtualTime) -> Self {
        Self::At(DebugCoordinate::virtual_time(time))
    }

    /// Builds a direct `--at` node-icount selector.
    #[must_use]
    pub fn at_node_icount(node: NodeId, icount: Icount) -> Self {
        Self::At(DebugCoordinate::node_icount(node, icount))
    }

    /// Builds an `--at-event` selector.
    #[must_use]
    pub const fn at_event(sequence: u64) -> Self {
        Self::AtEvent(sequence)
    }

    /// Builds an `--at-failure` selector.
    #[must_use]
    pub const fn at_failure() -> Self {
        Self::AtFailure
    }

    /// Builds an `--at-checkpoint` selector.
    #[must_use]
    pub const fn at_checkpoint(checkpoint: ContentHash) -> Self {
        Self::AtCheckpoint(checkpoint)
    }

    /// Builds a divergence-bisection selector.
    #[must_use]
    pub fn divergence(coordinate: DebugDivergenceCoordinate) -> Self {
        Self::Divergence(coordinate)
    }
}

/// Request to resolve an operator-facing debug target.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugTargetResolverRequest {
    /// Configuration where the debug session currently sits.
    pub current: Configuration,
    /// Operator-facing target selector.
    pub selector: DebugTargetSelector,
    /// Mapping from event-log sequence to temporal-graph coordinate.
    pub event_coordinates: BTreeMap<u64, Configuration>,
}

impl DebugTargetResolverRequest {
    /// Builds a debug target resolver request.
    #[must_use]
    pub fn new(current: Configuration, selector: DebugTargetSelector) -> Self {
        Self {
            current,
            selector,
            event_coordinates: BTreeMap::new(),
        }
    }

    /// Adds an event-log sequence to configuration mapping.
    #[must_use]
    pub fn with_event_coordinate(mut self, sequence: u64, configuration: Configuration) -> Self {
        self.event_coordinates.insert(sequence, configuration);
        self
    }
}

/// Result of resolving an operator-facing debug target.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugTargetResolverReport {
    /// Target selector supplied by the operator.
    pub selector: DebugTargetSelector,
    /// Concrete coordinate delegated to `debug goto`.
    pub resolved_coordinate: DebugCoordinate,
    /// Resolved configuration content address.
    pub target_configuration: ContentHash,
    /// `goto` request that can realize the resolved target.
    pub goto_request: DebugGotoRequest,
    /// Event sequence selected by `--at-failure`, when that selector was used.
    pub failure_event_sequence: Option<u64>,
    /// Divergence coordinate consumed directly by the resolver, when present.
    pub divergence: Option<DebugDivergenceCoordinate>,
}

impl DebugTargetResolverReport {
    /// Returns whether the report delegates the resolved coordinate to `goto`.
    #[must_use]
    pub fn delegates_to_goto(&self) -> bool {
        self.goto_request.target == self.resolved_coordinate
            && self.goto_request.current.id() != ContentHash::default()
            && self.target_configuration != ContentHash::default()
    }

    /// Returns whether this report satisfies the target resolver contract.
    #[must_use]
    pub fn proves_debug_target_resolution(&self) -> bool {
        self.delegates_to_goto()
            && (!matches!(self.selector, DebugTargetSelector::AtFailure)
                || self.failure_event_sequence.is_some())
            && (!matches!(self.selector, DebugTargetSelector::Divergence(_))
                || self.divergence.is_some())
    }
}

/// Contract for source-level debug-info ownership.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugSymbolResolutionPolicy {
    /// Whether Crucible provides an in-process or networked symbol server.
    pub crucible_symbol_server: bool,
    /// Whether Crucible parses local operator-supplied DWARF or maps source locations itself.
    pub crucible_dwarf_resolution: bool,
    /// Whether source mapping is delegated to the operator's gdb-protocol client.
    pub operator_gdb_client_resolves_symbols: bool,
    /// Whether debug info is supplied by the operator instead of fetched by the engine.
    pub operator_supplied_debug_info: bool,
    /// Whether host-side debug-info parsing is strictly read-only and guest-execution-inert.
    pub guest_execution_inert: bool,
}

impl DebugSymbolResolutionPolicy {
    /// Builds the default interactive-GDB no-symbol-server policy.
    #[must_use]
    pub const fn no_symbol_server() -> Self {
        Self {
            crucible_symbol_server: false,
            crucible_dwarf_resolution: false,
            operator_gdb_client_resolves_symbols: true,
            operator_supplied_debug_info: true,
            guest_execution_inert: true,
        }
    }

    /// Builds the explicit opt-in policy admitting local, read-only, host-side DWARF
    /// resolution over operator-supplied debug artifacts with zero guest perturbation.
    #[must_use]
    pub const fn host_read_only_debuginfo() -> Self {
        Self {
            crucible_symbol_server: false,
            crucible_dwarf_resolution: true,
            operator_gdb_client_resolves_symbols: true,
            operator_supplied_debug_info: true,
            guest_execution_inert: true,
        }
    }

    /// Returns whether Crucible stays completely out of source mapping (default GDB mode).
    #[must_use]
    pub const fn proves_no_crucible_symbol_server(&self) -> bool {
        !self.crucible_symbol_server
            && !self.crucible_dwarf_resolution
            && self.operator_gdb_client_resolves_symbols
            && self.operator_supplied_debug_info
            && self.guest_execution_inert
    }

    /// Returns whether local read-only host DWARF resolution is explicitly configured
    /// without any Crucible symbol server or guest execution perturbation.
    #[must_use]
    pub const fn proves_host_read_only_debuginfo(&self) -> bool {
        !self.crucible_symbol_server
            && self.crucible_dwarf_resolution
            && self.operator_supplied_debug_info
            && self.guest_execution_inert
    }

    /// Returns whether the policy satisfies the debug symbol-resolution boundary:
    /// no Crucible symbol server, operator-supplied debug info, guest-execution-inert,
    /// and either pure GDB delegation or explicit read-only host DWARF resolution.
    #[must_use]
    pub const fn satisfies_symbol_resolution_boundary(&self) -> bool {
        self.proves_no_crucible_symbol_server() || self.proves_host_read_only_debuginfo()
    }
}

/// Contract for multi-vCPU debugger behavior.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugMultiVcpuPolicy {
    /// Whether each vCPU is exposed as a distinct gdb thread.
    pub exposes_vcpus_as_gdb_threads: bool,
    /// Whether the node model is deterministic single-threaded round-robin TCG.
    pub deterministic_round_robin_icount: bool,
    /// Whether an affected node lands every vCPU at one coordinate.
    pub lands_affected_vcpus_at_one_coordinate: bool,
    /// Whether whole-world `goto` lands every node and vCPU coherently.
    pub whole_world_lands_every_vcpu: bool,
    /// Whether reads, breakpoints, and reverse operations observe one coherent state.
    pub coherent_reads_breakpoints_and_reverse: bool,
}

impl DebugMultiVcpuPolicy {
    /// Builds the multi-vCPU debug policy.
    #[must_use]
    pub const fn coherent_round_robin_threads() -> Self {
        Self {
            exposes_vcpus_as_gdb_threads: true,
            deterministic_round_robin_icount: true,
            lands_affected_vcpus_at_one_coordinate: true,
            whole_world_lands_every_vcpu: true,
            coherent_reads_breakpoints_and_reverse: true,
        }
    }

    /// Returns whether multi-vCPU debugging satisfies the coherence contract.
    #[must_use]
    pub const fn proves_multi_vcpu_coherence(&self) -> bool {
        self.exposes_vcpus_as_gdb_threads
            && self.deterministic_round_robin_icount
            && self.lands_affected_vcpus_at_one_coordinate
            && self.whole_world_lands_every_vcpu
            && self.coherent_reads_breakpoints_and_reverse
    }
}

/// Contract for the read-only versus mutating debug boundary.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReadMutationBoundaryPolicy {
    /// Whether read-only mode is the default.
    pub read_only_default: bool,
    /// Whether read-only mode must leave canonical execution bit-identical.
    pub canonical_bit_identical_required: bool,
    /// Whether mutation requires a non-canonical debug branch.
    pub allow_mutate_forks_non_canonical_branch: bool,
    /// Whether the branch must be visibly labelled non-canonical.
    pub non_canonical_branch_label_required: bool,
    /// Whether tests must gate-enforce the boundary.
    pub gate_enforced: bool,
}

impl DebugReadMutationBoundaryPolicy {
    /// Builds the read/mutate boundary policy.
    #[must_use]
    pub const fn read_only_default_with_explicit_branching() -> Self {
        Self {
            read_only_default: true,
            canonical_bit_identical_required: true,
            allow_mutate_forks_non_canonical_branch: true,
            non_canonical_branch_label_required: true,
            gate_enforced: true,
        }
    }

    /// Returns whether the read/mutate boundary is explicit and gate-enforced.
    #[must_use]
    pub const fn proves_read_mutate_boundary(&self) -> bool {
        self.read_only_default
            && self.canonical_bit_identical_required
            && self.allow_mutate_forks_non_canonical_branch
            && self.non_canonical_branch_label_required
            && self.gate_enforced
    }
}

/// Contract for debug reverse-latency and snapshot-completeness risks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReverseLatencyPolicy {
    /// Whether `--checkpoint-stride` is exposed as a reverse-latency tuning knob.
    pub checkpoint_stride_supported: bool,
    /// Whether correctness is independent of opportunistic fat checkpoints.
    pub correctness_independent_of_fat_checkpoints: bool,
    /// Whether thin/replay remains the default until snapshot completeness is green.
    pub thin_replay_until_snapshot_completeness: bool,
}

impl DebugReverseLatencyPolicy {
    /// Builds the reverse-latency risk policy.
    #[must_use]
    pub const fn performance_only_checkpoint_cadence() -> Self {
        Self {
            checkpoint_stride_supported: true,
            correctness_independent_of_fat_checkpoints: true,
            thin_replay_until_snapshot_completeness: true,
        }
    }

    /// Returns whether reverse-latency tuning cannot affect correctness.
    #[must_use]
    pub const fn proves_reverse_latency_policy(&self) -> bool {
        self.checkpoint_stride_supported
            && self.correctness_independent_of_fat_checkpoints
            && self.thin_replay_until_snapshot_completeness
    }
}

/// Contract for the `crucible debug` CLI surface.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugCliSurfaceContract {
    /// Accepted coordinate flags.
    pub coordinate_flags: Vec<&'static str>,
    /// Accepted debug-control flags.
    pub control_flags: Vec<&'static str>,
    /// Accepted interactive verbs.
    pub interactive_verbs: Vec<&'static str>,
    /// Whether the CLI stores no debugger state of its own.
    pub cli_holds_debug_state: bool,
    /// Whether the CLI delegates to existing session operations.
    pub delegates_to_session_commands: bool,
    /// Whether GDB traffic is exposed only through the mediated debug gateway.
    pub delegates_to_debug_gateway: bool,
    /// Source-level debug-info ownership policy.
    pub symbol_resolution: DebugSymbolResolutionPolicy,
    /// Multi-vCPU debugger coherence policy.
    pub multi_vcpu: DebugMultiVcpuPolicy,
    /// Read-only versus mutating debug boundary policy.
    pub read_mutate_boundary: DebugReadMutationBoundaryPolicy,
    /// Reverse-latency and snapshot-completeness policy.
    pub reverse_latency: DebugReverseLatencyPolicy,
}

impl DebugCliSurfaceContract {
    /// Builds the canonical `crucible debug` surface contract.
    #[must_use]
    pub fn canonical() -> Self {
        Self {
            coordinate_flags: vec!["--at", "--at-event", "--at-failure", "--at-checkpoint"],
            control_flags: vec![
                "--node",
                "--gdb-listen",
                "--read-only",
                "--allow-mutate",
                "--checkpoint-stride",
            ],
            interactive_verbs: vec![
                "attach-gdb",
                "fork-debug",
                "goto",
                "reverse-step",
                "reverse-continue",
                "exec",
                "pty",
                "ssh",
            ],
            cli_holds_debug_state: false,
            delegates_to_session_commands: true,
            delegates_to_debug_gateway: true,
            symbol_resolution: DebugSymbolResolutionPolicy::no_symbol_server(),
            multi_vcpu: DebugMultiVcpuPolicy::coherent_round_robin_threads(),
            read_mutate_boundary:
                DebugReadMutationBoundaryPolicy::read_only_default_with_explicit_branching(),
            reverse_latency: DebugReverseLatencyPolicy::performance_only_checkpoint_cadence(),
        }
    }

    /// Returns whether the CLI exposes every required coordinate flag.
    #[must_use]
    pub fn has_required_coordinate_flags(&self) -> bool {
        debug_labels_contain_all(
            &self.coordinate_flags,
            &["--at", "--at-event", "--at-failure", "--at-checkpoint"],
        )
    }

    /// Returns whether the CLI exposes every required debug-control flag.
    #[must_use]
    pub fn has_required_control_flags(&self) -> bool {
        debug_labels_contain_all(
            &self.control_flags,
            &[
                "--node",
                "--gdb-listen",
                "--read-only",
                "--allow-mutate",
                "--checkpoint-stride",
            ],
        )
    }

    /// Returns whether the CLI exposes every required interactive verb.
    #[must_use]
    pub fn has_required_interactive_verbs(&self) -> bool {
        debug_labels_contain_all(
            &self.interactive_verbs,
            &[
                "attach-gdb",
                "fork-debug",
                "goto",
                "reverse-step",
                "reverse-continue",
                "exec",
                "pty",
                "ssh",
            ],
        )
    }

    /// Configures this surface contract to opt into local read-only host DWARF resolution.
    #[must_use]
    pub const fn with_host_read_only_debuginfo(mut self) -> Self {
        self.symbol_resolution = DebugSymbolResolutionPolicy::host_read_only_debuginfo();
        self
    }

    /// Returns whether this surface satisfies its contract.
    #[must_use]
    pub fn satisfies_debug_surface_contract(&self) -> bool {
        self.has_required_coordinate_flags()
            && self.has_required_control_flags()
            && self.has_required_interactive_verbs()
            && !self.cli_holds_debug_state
            && self.delegates_to_session_commands
            && self.delegates_to_debug_gateway
            && self
                .symbol_resolution
                .satisfies_symbol_resolution_boundary()
            && self.multi_vcpu.proves_multi_vcpu_coherence()
            && self.read_mutate_boundary.proves_read_mutate_boundary()
            && self.reverse_latency.proves_reverse_latency_policy()
    }
}
