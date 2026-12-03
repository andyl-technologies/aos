//! Debug attach, inspection, breakpoints, non-canonical branching, and time travel.

use super::*;

mod non_canonical;
mod policies;
mod time_travel;

pub use non_canonical::{
    DebugEditScript, DebugEditScriptEntry, DebugGuestEdit, DebugGuestEditKind,
    DebugNonCanonicalBranch, DebugNonCanonicalBranchAction, DebugNonCanonicalBranchReport,
    DebugNonCanonicalBranchRequest, DebugNonCanonicalBranchTrigger, DebugNonCanonicalForkMarker,
    DebugNonCanonicalLiveStatus, DebugOperatorControlKind,
};
pub(super) use non_canonical::{
    canonical_run_event_log_projection_without_debug_branches, debug_event_log_contains_sequence,
    debug_first_assertion_violation_sequence, debug_labels_contain_all, next_event_log_sequence,
};
pub use policies::*;
pub use time_travel::*;

/// Result of a graph-level runtime realization.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TemporalGraphRuntime {
    /// Configuration realized by [`instantiate`].
    pub configuration: ContentHash,
    /// Checkpoint identity used as the graph operation target.
    pub checkpoint: ContentHash,
    /// Runtime state returned by [`instantiate`].
    pub runtime: RuntimeState,
}

/// A gdb-protocol endpoint used by the debug attach boundary.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugGdbEndpoint {
    pub(super) value: String,
}

impl DebugGdbEndpoint {
    /// Builds a validated endpoint string.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::DebugGdbEndpointInvalid`] when `value` is empty or
    /// contains a newline or NUL byte.
    pub fn new(field: &'static str, value: impl Into<String>) -> Result<Self, EngineError> {
        let value = value.into();
        validate_debug_gdb_endpoint(field, &value)?;
        Ok(Self { value })
    }

    /// Returns the stable endpoint text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

/// A request to attach the time-travel debugger to one checkpoint configuration.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugAttachRequest {
    /// Checkpoint configuration resolved from the operator coordinate.
    pub configuration: Configuration,
    /// Node whose QEMU gdbstub is exposed to the operator.
    pub node: NodeId,
    /// Host-side endpoint where QEMU exposes its raw gdbstub.
    pub qemu_gdbstub: DebugGdbEndpoint,
    /// Operator-facing `--gdb-listen` endpoint served by Crucible's proxy.
    pub gdb_listen: DebugGdbEndpoint,
}

impl DebugAttachRequest {
    /// Builds a debug attach request from a resolved checkpoint configuration.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::DebugGdbEndpointInvalid`] when either endpoint is
    /// empty or cannot be represented as stable launch/proxy text.
    pub fn new(
        configuration: Configuration,
        node: NodeId,
        qemu_gdbstub: impl Into<String>,
        gdb_listen: impl Into<String>,
    ) -> Result<Self, EngineError> {
        Ok(Self {
            configuration,
            node,
            qemu_gdbstub: DebugGdbEndpoint::new("qemu_gdbstub", qemu_gdbstub)?,
            gdb_listen: DebugGdbEndpoint::new("gdb_listen", gdb_listen)?,
        })
    }
}

/// One channel role in the QEMU child boundary during a debug session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebugAttachChannelKind {
    /// Plugin IPC control carries setup and teardown messages only.
    PluginIpcControl,
    /// Shared memory carries the per-quantum hot path.
    SharedMemoryHotPath,
    /// QMP carries out-of-band machine-control commands.
    QmpMachineControl,
    /// The gdbstub carries out-of-band debugger protocol packets.
    Gdbstub,
}

/// The complete QEMU child channel set while a debugger is attached.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugAttachChannelSet {
    /// Stable channel roles owned by the debug-attached node.
    pub channels: BTreeSet<DebugAttachChannelKind>,
}

impl DebugAttachChannelSet {
    /// Builds the required four-channel debug-session boundary.
    #[must_use]
    pub fn four_channel_debug_session() -> Self {
        Self {
            channels: BTreeSet::from([
                DebugAttachChannelKind::PluginIpcControl,
                DebugAttachChannelKind::SharedMemoryHotPath,
                DebugAttachChannelKind::QmpMachineControl,
                DebugAttachChannelKind::Gdbstub,
            ]),
        }
    }

    /// Returns whether the set contains exactly the four required channel roles.
    #[must_use]
    pub fn is_four_channel_debug_session(&self) -> bool {
        self == &Self::four_channel_debug_session()
    }
}

/// The mediated QEMU gdbstub channel exposed during a debug attach.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugGdbstubChannel {
    /// Node whose QEMU child owns the gdbstub.
    pub node: NodeId,
    /// Host-side endpoint where QEMU exposes the raw gdbstub.
    pub qemu_endpoint: DebugGdbEndpoint,
    /// Operator-facing gdb-protocol endpoint served by Crucible's proxy.
    pub operator_listen: DebugGdbEndpoint,
    /// Whether Crucible mediates the raw QEMU gdbstub.
    pub mediated_by_crucible: bool,
    /// Whether the channel is outside scheduler delivery order.
    pub out_of_band: bool,
    /// Whether debugger traffic carries per-quantum timing data.
    pub carries_per_quantum_timing: bool,
    /// Whether debugger traffic carries guest frame data.
    pub carries_frame_data: bool,
}

impl DebugGdbstubChannel {
    /// Returns whether this channel satisfies the out-of-band debug contract.
    #[must_use]
    pub const fn is_out_of_band_debug_proxy(&self) -> bool {
        self.mediated_by_crucible
            && self.out_of_band
            && !self.carries_per_quantum_timing
            && !self.carries_frame_data
    }
}

/// Result of attaching a debugger to an instantiated checkpoint configuration.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugAttachReport {
    /// Configuration realized for the debugger attach.
    pub configuration: ContentHash,
    /// Checkpoint identity used as the attach target.
    pub checkpoint: ContentHash,
    /// Ordinary runtime produced by [`TemporalGraph::resume`].
    pub runtime: TemporalGraphRuntime,
    /// Reduced state denoted by the attached configuration.
    pub reduced_state: ContentHash,
    /// Complete child-channel set visible during the debug session.
    pub channel_set: DebugAttachChannelSet,
    /// The out-of-band mediated gdbstub channel.
    pub gdbstub: DebugGdbstubChannel,
}

impl DebugAttachReport {
    /// Returns whether the attach report proves the ordinary instantiate path.
    #[must_use]
    pub fn uses_instantiated_runtime(&self) -> bool {
        self.runtime.configuration == self.configuration
            && self.runtime.checkpoint == self.checkpoint
            && self.runtime.runtime.configuration == self.configuration
            && self.runtime.runtime.id == self.reduced_state
    }

    /// Returns whether the report carries the required four-channel debug boundary.
    #[must_use]
    pub fn has_four_channel_debug_boundary(&self) -> bool {
        self.channel_set.is_four_channel_debug_session()
            && self.gdbstub.is_out_of_band_debug_proxy()
    }
}

/// One read-only debugger inspection operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DebugReadOnlyInspectionKind {
    /// Reads architectural registers from the attached node.
    RegisterRead,
    /// Reads guest memory from the attached node.
    MemoryRead,
    /// Walks the guest stack or backtrace without changing execution.
    Backtrace,
    /// Enumerates threads or vCPUs visible to the debugger.
    ThreadEnumeration,
    /// Reads a watchpoint value without arming a deterministic trigger.
    WatchpointValueRead,
}

impl DebugReadOnlyInspectionKind {
    /// Returns the stable diagnostic suffix for this inspection kind.
    #[must_use]
    pub const fn diagnostic_suffix(self) -> &'static str {
        match self {
            Self::RegisterRead => "register_read",
            Self::MemoryRead => "memory_read",
            Self::Backtrace => "backtrace",
            Self::ThreadEnumeration => "thread_enumeration",
            Self::WatchpointValueRead => "watchpoint_value_read",
        }
    }
}

/// A batch of read-only debugger inspections at one virtual-time coordinate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReadOnlyInspectionRequest {
    /// Virtual-time coordinate reported for the read-only debugger observations.
    pub virtual_time: VirtualTime,
    /// Ordered read-only debugger operations performed during the attach.
    pub inspections: Vec<DebugReadOnlyInspectionKind>,
}

impl DebugReadOnlyInspectionRequest {
    /// Builds a read-only debugger inspection request.
    #[must_use]
    pub fn new<I>(virtual_time: VirtualTime, inspections: I) -> Self
    where
        I: IntoIterator<Item = DebugReadOnlyInspectionKind>,
    {
        Self {
            virtual_time,
            inspections: inspections.into_iter().collect(),
        }
    }
}

/// Checkpoint fields captured before and after read-only debugger inspection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReadOnlyCheckpointFootprint {
    /// Checkpoint identity.
    pub id: ContentHash,
    /// Configuration denoted by the checkpoint.
    pub configuration: ContentHash,
    /// Whether the checkpoint is loadable or thin/replay-only.
    pub kind: CheckpointKind,
    /// Virtual-time coordinate recorded for the checkpoint.
    pub virtual_time: VirtualTime,
    /// Event-log offset retained by a materialized checkpoint, when present.
    pub event_log: EventLogOffset,
}

/// Graph/runtime footprint captured around read-only debugger inspection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugReadOnlyInspectionFootprint {
    /// Temporal graph identity.
    pub graph: ContentHash,
    /// Recorded configuration identities in stable order.
    pub recorded_configurations: Vec<ContentHash>,
    /// Recorded checkpoint-node identities and non-identity state in stable order.
    pub checkpoint_nodes: Vec<DebugReadOnlyCheckpointFootprint>,
    /// Cached loadable snapshot identities and non-identity state in stable order.
    pub cached_snapshots: Vec<DebugReadOnlyCheckpointFootprint>,
    /// Baked genesis scenario identities in stable order.
    pub baked_genesis: Vec<ContentHash>,
    /// Configuration realized by the attached debugger session.
    pub attached_configuration: ContentHash,
    /// Checkpoint realized by the attached debugger session.
    pub attached_checkpoint: ContentHash,
    /// Whether the attached checkpoint exists in the graph footprint.
    pub attached_checkpoint_recorded: bool,
    /// Runtime-state identity realized by the attached debugger session.
    pub attached_runtime: ContentHash,
    /// Runtime state's configuration identity.
    pub attached_runtime_configuration: ContentHash,
    /// Runtime node icounts at the attached checkpoint.
    pub attached_runtime_node_icounts: BTreeMap<NodeId, Icount>,
    /// Runtime node blob references at the attached checkpoint.
    pub attached_runtime_node_blobs: BTreeMap<NodeId, NodeBlobRef>,
    /// Scheduler-owned state reconstructed at the attached checkpoint.
    pub attached_runtime_scheduler: SchedulerState,
    /// Runtime event-log offset from which deterministic execution would resume.
    pub attached_runtime_event_log: EventLogOffset,
    /// Graph-derived virtual time at the attached checkpoint.
    pub virtual_time: VirtualTime,
}

impl DebugReadOnlyInspectionFootprint {
    pub(super) fn capture(
        graph: &TemporalGraph,
        attach: &DebugAttachReport,
        fallback_virtual_time: VirtualTime,
    ) -> Self {
        let checkpoint = graph
            .checkpoint_nodes
            .get(&attach.checkpoint)
            .or_else(|| graph.cached_snapshots.get(&attach.checkpoint));
        Self {
            graph: graph.id,
            recorded_configurations: graph.recorded_configurations.keys().copied().collect(),
            checkpoint_nodes: checkpoint_footprints(&graph.checkpoint_nodes),
            cached_snapshots: checkpoint_footprints(&graph.cached_snapshots),
            baked_genesis: graph.baked_genesis.keys().copied().collect(),
            attached_configuration: attach.configuration,
            attached_checkpoint: attach.checkpoint,
            attached_checkpoint_recorded: checkpoint.is_some(),
            attached_runtime: attach.runtime.runtime.id,
            attached_runtime_configuration: attach.runtime.runtime.configuration,
            attached_runtime_node_icounts: attach.runtime.runtime.node_icounts.clone(),
            attached_runtime_node_blobs: attach.runtime.runtime.node_blobs.clone(),
            attached_runtime_scheduler: attach.runtime.runtime.scheduler.clone(),
            attached_runtime_event_log: attach.runtime.runtime.event_log,
            virtual_time: checkpoint
                .map(|checkpoint| checkpoint.virtual_time)
                .unwrap_or(fallback_virtual_time),
        }
    }
}

/// Evidence that debugger inspection preserved deterministic execution state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugReadOnlyInspectionReport {
    /// Graph/runtime footprint before emitting debugger observations.
    pub footprint_before: DebugReadOnlyInspectionFootprint,
    /// Graph/runtime footprint after emitting debugger observations.
    pub footprint_after: DebugReadOnlyInspectionFootprint,
    /// Virtual-time coordinate requested by the debugger operation.
    pub requested_virtual_time: VirtualTime,
    /// Canonical causal event-log projection without debugger observations.
    pub causal_event_log_before: EventLogCausalProjection,
    /// Canonical causal event-log projection with debugger observations.
    pub causal_event_log_after: EventLogCausalProjection,
    /// Observational diagnostics generated for attach, read-only reads, and detach.
    pub observational_entries: Vec<SchedulerEventLogEntry>,
    /// Full event-log view after appending read-only debugger observations.
    pub event_log_with_observations: Vec<SchedulerEventLogEntry>,
}

impl DebugReadOnlyInspectionReport {
    /// Returns whether the temporal graph footprint is unchanged.
    #[must_use]
    pub fn graph_unchanged(&self) -> bool {
        self.footprint_before == self.footprint_after
    }

    /// Returns whether the inspected configuration identity is unchanged.
    #[must_use]
    pub fn configuration_unchanged(&self) -> bool {
        self.footprint_before.attached_configuration == self.footprint_after.attached_configuration
    }

    /// Returns whether the inspected checkpoint identity is unchanged.
    #[must_use]
    pub fn checkpoint_unchanged(&self) -> bool {
        self.footprint_before.attached_checkpoint == self.footprint_after.attached_checkpoint
            && self.footprint_before.attached_checkpoint_recorded
            && self.footprint_after.attached_checkpoint_recorded
    }

    /// Returns whether the inspected runtime-state identity is unchanged.
    #[must_use]
    pub fn runtime_unchanged(&self) -> bool {
        self.footprint_before.attached_runtime == self.footprint_after.attached_runtime
            && self.footprint_before.attached_runtime_configuration
                == self.footprint_after.attached_runtime_configuration
            && self.footprint_before.attached_runtime_node_icounts
                == self.footprint_after.attached_runtime_node_icounts
            && self.footprint_before.attached_runtime_node_blobs
                == self.footprint_after.attached_runtime_node_blobs
            && self.footprint_before.attached_runtime_scheduler
                == self.footprint_after.attached_runtime_scheduler
            && self.footprint_before.attached_runtime_event_log
                == self.footprint_after.attached_runtime_event_log
    }

    /// Returns whether the requested inspection time is the attached checkpoint time.
    #[must_use]
    pub fn requested_virtual_time_matches_checkpoint(&self) -> bool {
        self.requested_virtual_time == self.footprint_before.virtual_time
            && self.requested_virtual_time == self.footprint_after.virtual_time
    }

    /// Returns whether the read-only inspection advanced no virtual time.
    #[must_use]
    pub fn virtual_time_unchanged(&self) -> bool {
        self.footprint_before.virtual_time == self.footprint_after.virtual_time
    }

    /// Returns whether the before/after causal projections are byte-identical.
    #[must_use]
    pub fn causal_subsequence_byte_identical(&self) -> bool {
        self.causal_event_log_before.canonical_bytes()
            == self.causal_event_log_after.canonical_bytes()
    }

    /// Returns whether every generated debugger entry is observational.
    #[must_use]
    pub fn observational_entries_are_non_causal(&self) -> bool {
        self.observational_entries
            .iter()
            .all(|entry| entry.class() == SchedulerEventLogClass::Observational)
    }

    /// Returns whether this report satisfies the full read-only debugger contract.
    #[must_use]
    pub fn proves_read_only(&self) -> bool {
        self.graph_unchanged()
            && self.configuration_unchanged()
            && self.checkpoint_unchanged()
            && self.runtime_unchanged()
            && self.requested_virtual_time_matches_checkpoint()
            && self.virtual_time_unchanged()
            && self.causal_subsequence_byte_identical()
            && self.observational_entries_are_non_causal()
    }
}

pub(super) fn checkpoint_footprints(
    checkpoints: &BTreeMap<ContentHash, Checkpoint>,
) -> Vec<DebugReadOnlyCheckpointFootprint> {
    checkpoints
        .values()
        .map(|checkpoint| DebugReadOnlyCheckpointFootprint {
            id: checkpoint.id,
            configuration: checkpoint.configuration,
            kind: checkpoint.kind,
            virtual_time: checkpoint.virtual_time,
            event_log: checkpoint
                .state
                .as_ref()
                .map(|state| state.event_log)
                .unwrap_or_default(),
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum DebugReadOnlyInspectionEvent {
    Attach,
    Inspect(DebugReadOnlyInspectionKind),
    Detach,
}

impl DebugReadOnlyInspectionEvent {
    fn diagnostic_name(self) -> String {
        match self {
            Self::Attach => String::from("debug.attach"),
            Self::Inspect(kind) => format!("debug.inspect.{}", kind.diagnostic_suffix()),
            Self::Detach => String::from("debug.detach"),
        }
    }

    const fn phase(self) -> &'static str {
        match self {
            Self::Attach => "attach",
            Self::Inspect(_) => "inspect",
            Self::Detach => "detach",
        }
    }
}

pub(super) fn debug_read_only_observation_entry(
    sequence: u64,
    at: VirtualTime,
    event: DebugReadOnlyInspectionEvent,
    attach: &DebugAttachReport,
) -> SchedulerEventLogEntry {
    let mut details = BTreeMap::new();
    details.insert(
        String::from("phase"),
        EventAttributeValue::String(String::from(event.phase())),
    );
    details.insert(
        String::from("configuration"),
        EventAttributeValue::String(attach.configuration.to_hex()),
    );
    details.insert(
        String::from("checkpoint"),
        EventAttributeValue::String(attach.checkpoint.to_hex()),
    );
    details.insert(
        String::from("runtime_state"),
        EventAttributeValue::String(attach.runtime.runtime.id.to_hex()),
    );
    details.insert(
        String::from("node"),
        EventAttributeValue::Node(attach.gdbstub.node.clone()),
    );
    details.insert(String::from("read_only"), EventAttributeValue::Bool(true));
    details.insert(String::from("causal"), EventAttributeValue::Bool(false));
    SchedulerEventLogEntry::diagnostic(
        sequence,
        at,
        EventDiagnosticPayload::new(event.diagnostic_name(), EventLevel::Debug, details),
    )
}

/// Client-visible breakpoint request flavor at the debug protocol boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebugBreakpointClientKind {
    /// A gdb-protocol software-breakpoint request.
    Software,
    /// A gdb-protocol hardware-breakpoint request.
    Hardware,
    /// A Crucible event-graph condition breakpoint request.
    EngineCondition,
}

/// Canonical out-of-band breakpoint mechanism available to a debug session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebugBreakpointMechanism {
    /// A 17a condition evaluated by Crucible at deterministic boundaries.
    EngineCondition,
    /// A QEMU/gdbstub hardware breakpoint or debug-register trap.
    QemuHardwareBreakpoint,
}

/// Breakpoint target requested by the operator or gdb-protocol client.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebugBreakpointTarget {
    /// Guest instruction address for a PC breakpoint.
    GuestAddress {
        /// Guest virtual or physical address as interpreted by the backend.
        address: u64,
    },
    /// Guest address that has no hardware/out-of-band mechanism in this session.
    GuestMemoryPatchOnly {
        /// Guest virtual or physical address that would require a trap patch.
        address: u64,
    },
    /// Named 17a condition breakpoint.
    EngineCondition {
        /// Stable condition identifier or predicate label.
        condition: String,
    },
}

/// A canonical breakpoint request on an attached debug session.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugBreakpointRequest {
    /// Node where the breakpoint should be installed.
    pub node: NodeId,
    /// Breakpoint kind requested by the client.
    pub client_kind: DebugBreakpointClientKind,
    /// Target being broken on.
    pub target: DebugBreakpointTarget,
}

impl DebugBreakpointRequest {
    /// Builds a canonical breakpoint request.
    #[must_use]
    pub fn new(
        node: NodeId,
        client_kind: DebugBreakpointClientKind,
        target: DebugBreakpointTarget,
    ) -> Self {
        Self {
            node,
            client_kind,
            target,
        }
    }

    /// Builds a gdb software-breakpoint request for a guest address.
    #[must_use]
    pub fn software_guest_address(node: NodeId, address: u64) -> Self {
        Self::new(
            node,
            DebugBreakpointClientKind::Software,
            DebugBreakpointTarget::GuestAddress { address },
        )
    }

    /// Builds a software breakpoint request known to require a guest-memory patch.
    #[must_use]
    pub fn software_memory_patch_only_guest_address(node: NodeId, address: u64) -> Self {
        Self::new(
            node,
            DebugBreakpointClientKind::Software,
            DebugBreakpointTarget::GuestMemoryPatchOnly { address },
        )
    }

    pub(super) fn canonical_mechanism(&self) -> Option<DebugBreakpointMechanism> {
        match &self.target {
            DebugBreakpointTarget::EngineCondition { .. } => {
                Some(DebugBreakpointMechanism::EngineCondition)
            }
            DebugBreakpointTarget::GuestAddress { .. } => {
                Some(DebugBreakpointMechanism::QemuHardwareBreakpoint)
            }
            DebugBreakpointTarget::GuestMemoryPatchOnly { .. } => None,
        }
    }
}

/// Resolution of a canonical breakpoint request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugBreakpointReport {
    /// Configuration being debugged.
    pub configuration: ContentHash,
    /// Checkpoint being debugged.
    pub checkpoint: ContentHash,
    /// Node where the breakpoint is installed.
    pub node: NodeId,
    /// Breakpoint kind requested by the client.
    pub requested_client_kind: DebugBreakpointClientKind,
    /// Target being broken on.
    pub target: DebugBreakpointTarget,
    /// Canonical out-of-band mechanism used.
    pub mechanism: DebugBreakpointMechanism,
    /// Whether the breakpoint remains on the canonical branch.
    pub canonical: bool,
    /// Whether the resolution mutates guest-visible memory.
    pub mutates_guest_memory: bool,
    /// Whether a guest-memory trap patch was used.
    pub memory_patch_used: bool,
    /// Whether the operator must opt into a non-canonical mutation branch.
    pub requires_allow_mutate: bool,
}

impl DebugBreakpointReport {
    /// Returns whether this breakpoint satisfies the canonical out-of-band contract.
    #[must_use]
    pub const fn is_canonical_out_of_band(&self) -> bool {
        self.canonical
            && !self.mutates_guest_memory
            && !self.memory_patch_used
            && !self.requires_allow_mutate
    }

    /// Returns whether a software-breakpoint client request was transparently satisfied.
    #[must_use]
    pub const fn transparently_satisfies_software_request(&self) -> bool {
        matches!(
            self.requested_client_kind,
            DebugBreakpointClientKind::Software
        ) && self.is_canonical_out_of_band()
    }
}
