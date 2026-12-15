//! Rust scenario to `crucible-model run-autonomous` JSON exporter.
//!
//! This module compiles typed Crucible engine values — [`World`] topologies
//! (VM nodes, [`LinkDef`] network links, and deterministic I/O sub-nodes),
//! validated [`SignalProgram`] graphs and [`SignalBoundarySnapshot`] telemetry,
//! closed-catalog [`EffectKind`] fault bindings, and deterministic
//! `AutomatonGuest` node programs — directly into the canonical JSON schema
//! consumed by `crucible-model run-autonomous` (`Reference/AutonomousWorld.lean`).
//!
//! Every export fails closed before emitting JSON when:
//! - `resolution` is `"instruction"` (reserved for future ISA-execution layers)
//!   or any unrecognized value outside `"event"` and `"fault-boundary"`,
//! - the world contains zero nodes or duplicate node identifiers,
//! - any link references an undeclared source or destination node,
//! - any fault binding names an unknown [`EffectKind`] key, unknown node
//!   subsystem, zero rational trigger denominator, or an adapter/subsystem
//!   mismatch against the closed 71-effect routing table, or
//! - any guest program or fault binding targets an undeclared node.
//!
//! # Wire Format (`crucible-model run-autonomous`)
//!
//! ```json
//! {
//!   "resolution": "fault-boundary",
//!   "max_quanta": 4,
//!   "stop_on_assertion_violation": false,
//!   "verify_replay": true,
//!   "initial_state": {
//!     "world": {
//!       "seed": 101,
//!       "time_limit_ticks": 10000,
//!       "nodes": [{"node_id": "node-a", "counter": 0, "ticks_per_counter": 50, "activity": "runnable"}],
//!       "edges": [{"from_node": "node-a", "to_node": "node-b", "latency_ticks": 50}],
//!       "links": [{"link_id": "link-a-b", "src_node": "node-a", "latency_ticks": 50, "floor_ticks": 50}]
//!     },
//!     "submachines": {
//!       "architecture": "x86_64",
//!       "vcpu_count": 2,
//!       "rr_switch_quantum": 16,
//!       "memory_pages": 2
//!     }
//!   },
//!   "link_destinations": [{"link_id": "link-a-b", "destination_node": "node-b"}],
//!   "fault_bindings": [],
//!   "automaton_guest": {"default_advance_icount": 1, "programs": []}
//! }
//! ```

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::guest_tape::{
    ClosedWorldStepSubmachineEvents, ClosedWorldSubmachinesConfig, GuestTapeBlockInit,
    GuestTapeBlockOp, GuestTapeEdgeInit, GuestTapeLinkInit, GuestTapeNinepInit, GuestTapeNinepOp,
    GuestTapeNodeInit, GuestTapeTxFrame,
};
use crate::model::{
    EffectKind, FaultPhase, FaultTargetKind, SIM_TICKS_PER_INSTRUCTION, SignalBoundarySnapshot,
    SignalId, SignalProgram, SignalValue, VmArchitecture, WhiteBoxPolicy, World, WorldIoNodeKind,
};

/// Canonical closed-world telemetry adapter identifier used by Lean's
/// `ClosedWorld.stepSignalProgram`.
const LEAN_CLOSED_WORLD_TELEMETRY_ADAPTER: &str = "closed_world";

/// Hyphenated Rust [`SignalId`] spelling accepted for closed-world telemetry
/// sources and normalized to [`LEAN_CLOSED_WORLD_TELEMETRY_ADAPTER`] on export.
const RUST_CLOSED_WORLD_TELEMETRY_ADAPTER: &str = "closed-world";

/// Closed 10-element executable subsystem partition owning all 71 canonical
/// [`EffectKind`]s in `Crucible.Engine.ClosedWorld.routeEffectKind`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomousEffectSubsystem {
    /// Host-side `NetworkAdapter` + `NetLinkExec` (31 effects).
    NetworkExec,
    /// Host-side `StorageAdapter` + `BlockExec` (18 effects).
    BlockExec,
    /// Host-side `StorageAdapter` + `NinepExec` (2 effects).
    NinepExec,
    /// Co-simulated `AcceleratorExec` device (4 effects).
    AcceleratorExec,
    /// QEMU `FaultEngine` + `RrMachine` node/vCPU/RR engine (4 effects).
    RrMachine,
    /// QEMU `FaultEngine` + `ClockModel` virtual clock/timer engine (2 effects).
    ClockModel,
    /// QEMU `FaultEngine` + `MemoryFaultBus` sparse 4 KiB RAM bus (5 effects).
    MemoryFaultBus,
    /// QEMU `FaultEngine` + `RegisterFile` architectural register engine (1 effect).
    RegisterFile,
    /// QEMU `FaultEngine` + `InterruptModel` 13-family interrupt pipeline (3 effects).
    InterruptModel,
    /// QEMU `FaultEngine` + `InstructionBoundary` instruction/TB engine (1 effect).
    InstructionBoundary,
}

impl AutonomousEffectSubsystem {
    /// Returns the canonical `snake_case` subsystem name matching Lean's
    /// `EffectSubsystem.asStr`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkExec => "network_exec",
            Self::BlockExec => "block_exec",
            Self::NinepExec => "ninep_exec",
            Self::AcceleratorExec => "accelerator_exec",
            Self::RrMachine => "rr_machine",
            Self::ClockModel => "clock_model",
            Self::MemoryFaultBus => "memory_fault_bus",
            Self::RegisterFile => "register_file",
            Self::InterruptModel => "interrupt_model",
            Self::InstructionBoundary => "instruction_boundary",
        }
    }

    /// Parses a node-dispatch subsystem label accepted by
    /// `Reference/AutonomousWorld.lean::parseNodeFaultDispatch`.
    #[must_use]
    pub fn parse_node_dispatch(label: &str) -> Option<Self> {
        match label {
            "rr" | "rr_machine" => Some(Self::RrMachine),
            "clock" | "clock_model" => Some(Self::ClockModel),
            "memory" | "memory_fault_bus" => Some(Self::MemoryFaultBus),
            "register" | "register_file" => Some(Self::RegisterFile),
            "interrupt" | "interrupt_model" => Some(Self::InterruptModel),
            "instruction" | "instruction_boundary" => Some(Self::InstructionBoundary),
            "accelerator" | "accelerator_exec" => Some(Self::AcceleratorExec),
            _ => None,
        }
    }
}

/// Deterministic total routing from every canonical [`EffectKind`] (all 71) to
/// its owning [`AutonomousEffectSubsystem`], matching
/// `Crucible.Engine.ClosedWorld.routeEffectKind`.
#[must_use]
pub const fn route_effect_kind_subsystem(kind: EffectKind) -> AutonomousEffectSubsystem {
    match kind {
        EffectKind::NetworkAvailability
        | EffectKind::NetworkFlap
        | EffectKind::NetworkNegotiatedMode
        | EffectKind::NetworkProfileDelta
        | EffectKind::NetworkPropagationDelay
        | EffectKind::NetworkAccessDelay
        | EffectKind::NetworkJitter
        | EffectKind::NetworkServiceCurve
        | EffectKind::NetworkTokenBucket
        | EffectKind::NetworkQueuePolicy
        | EffectKind::NetworkFrameLoss
        | EffectKind::NetworkBurstErrorState
        | EffectKind::NetworkDuplicate
        | EffectKind::NetworkReorder
        | EffectKind::NetworkPayloadTransform
        | EffectKind::NetworkDetectedFrameError
        | EffectKind::NetworkMtu
        | EffectKind::NetworkPauseBackpressure
        | EffectKind::NetworkRecipientSubset
        | EffectKind::NetworkForwarderLifecycle
        | EffectKind::NetworkForwardingMutation
        | EffectKind::NetworkRouteTransition
        | EffectKind::NetworkControlPlaneService
        | EffectKind::NetworkFirewallDisposition
        | EffectKind::NetworkConnectionState
        | EffectKind::NetworkSharedMedium
        | EffectKind::NetworkRfChannel
        | EffectKind::NetworkAssociation
        | EffectKind::NetworkControlResultTransform
        | EffectKind::NetworkContact
        | EffectKind::NetworkCustodyQueue => AutonomousEffectSubsystem::NetworkExec,

        EffectKind::StorageAvailability
        | EffectKind::StorageReportedCapacity
        | EffectKind::StorageLatency
        | EffectKind::StorageService
        | EffectKind::StorageOperationFailure
        | EffectKind::StorageStallTimeout
        | EffectKind::StorageCompletionReorder
        | EffectKind::StorageDuplicateCompletion
        | EffectKind::StorageReadTransform
        | EffectKind::StorageWriteDisposition
        | EffectKind::StoragePersistenceOrder
        | EffectKind::StorageVolatileCache
        | EffectKind::StorageVolatileCacheLoss
        | EffectKind::StorageFlushDisposition
        | EffectKind::StorageMediaRange
        | EffectKind::StorageFlashState
        | EffectKind::StorageControllerLifecycle
        | EffectKind::StorageArrayState => AutonomousEffectSubsystem::BlockExec,

        EffectKind::NinePResult | EffectKind::NinePVisibility => {
            AutonomousEffectSubsystem::NinepExec
        }

        EffectKind::AcceleratorLifecycle
        | EffectKind::AcceleratorResultTransform
        | EffectKind::AcceleratorMemoryEvent
        | EffectKind::AcceleratorService => AutonomousEffectSubsystem::AcceleratorExec,

        EffectKind::NodeLifecycle
        | EffectKind::NodeHang
        | EffectKind::CpuService
        | EffectKind::CpuVcpuState => AutonomousEffectSubsystem::RrMachine,

        EffectKind::ClockTransform | EffectKind::ClockSourceState => {
            AutonomousEffectSubsystem::ClockModel
        }

        EffectKind::MemoryMutation
        | EffectKind::MemoryAccessTransform
        | EffectKind::MemoryEccEvent
        | EffectKind::MemoryRegionState
        | EffectKind::MemoryService => AutonomousEffectSubsystem::MemoryFaultBus,

        EffectKind::CpuRegisterTransform => AutonomousEffectSubsystem::RegisterFile,

        EffectKind::CpuException
        | EffectKind::InterruptDisposition
        | EffectKind::InterruptStorm => AutonomousEffectSubsystem::InterruptModel,

        EffectKind::CpuInstructionTransform => AutonomousEffectSubsystem::InstructionBoundary,
    }
}

/// Fail-closed validation and serialization error returned by
/// [`export_autonomous_world_scenario`].
#[derive(Debug, thiserror::Error)]
pub enum AutonomousExportError {
    /// Requested resolution is `"instruction"` or unrecognized.
    #[error("unsupported autonomous resolution `{resolution}`: {detail}")]
    UnsupportedResolution {
        /// Raw resolution value supplied by the caller.
        resolution: String,
        /// Explanation of why the resolution was rejected.
        detail: String,
    },

    /// The scenario declared zero world nodes.
    #[error("autonomous scenario requires at least one node")]
    EmptyNodes,

    /// Two nodes shared the same identifier or a node identifier was empty.
    #[error("invalid or duplicate node identifier `{node_id}`")]
    InvalidNodeId {
        /// Offending node identifier.
        node_id: String,
    },

    /// A link declared an empty ID, duplicate ID, or undeclared source/destination node.
    #[error("invalid link `{link_id}`: {detail}")]
    InvalidLink {
        /// Identifier of the offending link.
        link_id: String,
        /// Explanation of the topology violation.
        detail: String,
    },

    /// A fault binding referenced an unknown [`EffectKind`] key.
    #[error("fault binding `{rule_id}` references unknown EffectKind `{effect_key}`")]
    UnknownEffectKind {
        /// Rule identifier carrying the invalid key.
        rule_id: String,
        /// Unrecognized effect key string.
        effect_key: String,
    },

    /// A node fault binding referenced an unrecognized dispatch subsystem.
    #[error("fault binding `{rule_id}` references unknown node subsystem `{subsystem}`")]
    UnknownNodeSubsystem {
        /// Rule identifier carrying the invalid subsystem.
        rule_id: String,
        /// Unrecognized subsystem label.
        subsystem: String,
    },

    /// A fault binding's adapter kind or dispatch subsystem disagreed with the
    /// closed 71-effect routing table.
    #[error(
        "fault binding `{rule_id}` routes effect `{effect_key}` to `{expected_subsystem}`, \
         which mismatches `{actual_target}`"
    )]
    AdapterSubsystemMismatch {
        /// Rule identifier carrying the mismatched binding.
        rule_id: String,
        /// Canonical effect key.
        effect_key: String,
        /// Owning subsystem according to [`route_effect_kind_subsystem`].
        expected_subsystem: &'static str,
        /// Adapter kind or dispatch subsystem requested by the binding.
        actual_target: String,
    },

    /// A fault binding trigger or metadata field failed validation.
    #[error("invalid fault binding `{rule_id}`: {detail}")]
    InvalidFaultBinding {
        /// Offending binding rule identifier.
        rule_id: String,
        /// Explanation of the validation failure.
        detail: String,
    },

    /// A guest program referenced an undeclared node identifier.
    #[error("guest program references undeclared node `{node_id}`")]
    UnknownGuestProgramNode {
        /// Undeclared node identifier.
        node_id: String,
    },

    /// Submachine configuration violated an invariant (for example zero vCPUs).
    #[error("invalid submachine configuration: {0}")]
    InvalidSubmachines(String),

    /// Serializing a nested Rust model value to JSON failed.
    #[error("failed to serialize autonomous scenario component: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Trigger predicate gating one [`AutonomousFaultBindingExport`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutonomousBindingTrigger {
    /// Fires unconditionally at every matching boundary.
    #[default]
    AlwaysActive,
    /// Fires when the referenced signal output evaluates to `bool(true)`.
    BoolTrue,
    /// Fires when the referenced `u64` signal output is at least `value`.
    Uint64AtLeast {
        /// Inclusive lower threshold.
        value: u64,
    },
    /// Fires when the referenced `i64` signal output is at least `value`.
    Int64AtLeast {
        /// Inclusive lower threshold.
        value: i64,
    },
    /// Fires when the referenced rational signal output is at least `num / den`.
    RationalAtLeast {
        /// Signed numerator.
        num: i64,
        /// Strictly positive denominator.
        den: u64,
    },
}

/// Typed adapter action dispatched when an [`AutonomousFaultBindingExport`] fires.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutonomousFaultBindingAction {
    /// Host-side network adapter action routed to `network_exec`.
    Network {
        /// Canonical effect key from the 71-effect catalog.
        effect_key: String,
        /// Optional explicit target kind override.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_kind: Option<FaultTargetKind>,
        /// Optional explicit fault phase override.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<FaultPhase>,
        /// Effect-specific parameters matching `Reference/FaultAdaptersAbi.lean::parseNetworkSpec`.
        params: Value,
    },
    /// Host-side storage/9P adapter action routed to `block_exec` or `ninep_exec`.
    Storage {
        /// Canonical effect key from the 71-effect catalog.
        effect_key: String,
        /// Optional explicit target kind override.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_kind: Option<FaultTargetKind>,
        /// Optional explicit fault phase override.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<FaultPhase>,
        /// Effect-specific parameters matching `Reference/FaultAdaptersAbi.lean::parseStorageSpec`.
        params: Value,
    },
    /// Node/QEMU/accelerator hardware fault action routed to one of the 7 node submachines.
    Node {
        /// Canonical effect key from the 71-effect catalog.
        effect_key: String,
        /// Numeric fault boundary phase tag (default `1`).
        phase: u16,
        /// Target submachine dispatch label (`"rr"`, `"clock"`, `"memory"`,
        /// `"register"`, `"interrupt"`, `"instruction"`, or `"accelerator"`).
        subsystem: String,
        /// Optional accelerator device identifier when `subsystem` is `"accelerator"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        /// Concrete submachine event JSON parsed by the target subsystem's parser.
        event: Value,
    },
}

impl AutonomousFaultBindingAction {
    /// Constructs a network fault binding action from a typed [`EffectKind`].
    #[must_use]
    pub fn network(effect: EffectKind, params: Value) -> Self {
        Self::Network {
            effect_key: effect.as_str().to_owned(),
            target_kind: None,
            phase: None,
            params,
        }
    }

    /// Constructs a storage/9P fault binding action from a typed [`EffectKind`].
    #[must_use]
    pub fn storage(effect: EffectKind, params: Value) -> Self {
        Self::Storage {
            effect_key: effect.as_str().to_owned(),
            target_kind: None,
            phase: None,
            params,
        }
    }

    /// Constructs a node hardware fault binding action from a typed [`EffectKind`].
    #[must_use]
    pub fn node(
        effect: EffectKind,
        phase: u16,
        subsystem: impl Into<String>,
        event: Value,
    ) -> Self {
        Self::Node {
            effect_key: effect.as_str().to_owned(),
            phase,
            subsystem: subsystem.into(),
            device_id: None,
            event,
        }
    }

    /// Constructs a co-simulated accelerator fault binding action from a typed
    /// [`EffectKind`].
    #[must_use]
    pub fn accelerator(
        effect: EffectKind,
        phase: u16,
        device_id: impl Into<String>,
        event: Value,
    ) -> Self {
        Self::Node {
            effect_key: effect.as_str().to_owned(),
            phase,
            subsystem: String::from("accelerator"),
            device_id: Some(device_id.into()),
            event,
        }
    }
}

/// One signal-to-effect fault binding rule exported into `"fault_bindings"`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutonomousFaultBindingExport {
    /// Unique identifier for this fault binding rule.
    pub rule_id: String,
    /// Exported signal output name evaluated by `trigger` (may be empty for
    /// [`AutonomousBindingTrigger::AlwaysActive`]).
    #[serde(default)]
    pub signal_output: String,
    /// Optional target node identifier restricting this binding to one node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node: Option<String>,
    /// Condition on `signal_output` gating rule activation.
    #[serde(default)]
    pub trigger: AutonomousBindingTrigger,
    /// Adapter action dispatched when the binding fires.
    pub action: AutonomousFaultBindingAction,
    /// Whether this rule should fire at most once across the scenario run.
    #[serde(default)]
    pub fire_once: bool,
}

/// Activation condition for one deterministic `AutomatonGuest` rule.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutonomousGuestTrigger {
    /// Matches every quantum scheduled for the owning node.
    #[default]
    Always,
    /// Matches when the owning node's zero-based per-node step index equals `step_index`.
    StepIndexEquals {
        /// Zero-based per-node step index.
        step_index: u64,
    },
    /// Matches when the owning node has at least one received network frame
    /// (optionally filtered to `link_id`).
    HasRxFrame {
        /// Optional logical link identifier filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link_id: Option<String>,
    },
    /// Matches once the node's virtual clock reaches at least `min_nanos`.
    MinClockNanos {
        /// Minimum virtual clock reading in nanoseconds.
        min_nanos: u64,
    },
}

/// One deterministic transition rule executed by an [`AutonomousGuestProgramExport`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutonomousGuestRuleExport {
    /// Human-readable rule identifier recorded in diagnostics.
    pub rule_id: String,
    /// Activation predicate for this rule.
    #[serde(default)]
    pub trigger: AutonomousGuestTrigger,
    /// Retired-instruction advance proposed when this rule fires.
    pub advance_icount: u64,
    /// When `true`, intentionally allows proposing an advance beyond the
    /// scheduler ceiling (for negative ceiling-overrun controls).
    #[serde(default)]
    pub allow_overrun: bool,
    /// When `true`, this rule fires at most once per run.
    #[serde(default)]
    pub fire_once: bool,
    /// Network frames emitted by the guest during this step.
    #[serde(default)]
    pub emitted_frames: Vec<GuestTapeTxFrame>,
    /// Block device operations submitted during this step.
    #[serde(default)]
    pub block_ops: Vec<GuestTapeBlockOp>,
    /// 9P2000.L filesystem operations submitted during this step.
    #[serde(default)]
    pub ninep_ops: Vec<GuestTapeNinepOp>,
    /// Sub-quantum machine events proposed directly by the guest rule.
    #[serde(default)]
    pub submachine_events: ClosedWorldStepSubmachineEvents,
    /// Optional UTF-8 console output emitted during this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_utf8: Option<String>,
    /// Optional lowercase hex console output emitted during this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_hex: Option<String>,
    /// Named boundary telemetry updates published to the inline signal evaluator.
    #[serde(default)]
    pub telemetry: Vec<(String, SignalValue)>,
    /// Optional physical stop label (for example `"halted"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_stop: Option<String>,
}

/// Per-node deterministic `AutomatonGuest` program exported into
/// `"automaton_guest.programs"`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutonomousGuestProgramExport {
    /// Target node identifier owned by this program.
    pub node_id: String,
    /// Optional fallback retired-instruction advance when no rule matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_advance_icount: Option<u64>,
    /// Ordered transition rules evaluated on each quantum for `node_id`.
    #[serde(default)]
    pub rules: Vec<AutonomousGuestRuleExport>,
}

/// Complete Rust scenario description compiled into a standalone
/// `crucible-model run-autonomous` JSON document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutonomousScenarioExport {
    /// Execution resolution (`"fault-boundary"` or `"event"`; `"instruction"`
    /// fails closed).
    pub resolution: String,
    /// Deterministic root seed for `WorldState` and RNG streams.
    pub seed: u64,
    /// Virtual-time ceiling in ticks.
    pub time_limit_ticks: u64,
    /// Maximum number of scheduler quanta executed by `runAutonomousWorld`.
    pub max_quanta: u64,
    /// Whether to stop immediately when a host assertion is violated.
    pub stop_on_assertion_violation: bool,
    /// Whether `run-autonomous` should verify round-trip `diffClosedWorld`
    /// replay equivalence over its own recorded tape.
    pub verify_replay: bool,
    /// Initial world nodes in canonical order.
    pub nodes: Vec<GuestTapeNodeInit>,
    /// Conservative lookahead edges between world nodes.
    pub edges: Vec<GuestTapeEdgeInit>,
    /// Directed modeled network links (source and destination validated against `nodes`).
    pub links: Vec<GuestTapeLinkInit>,
    /// Modeled block devices.
    pub blocks: Vec<GuestTapeBlockInit>,
    /// Modeled 9P2000.L filesystem devices.
    pub nineps: Vec<GuestTapeNinepInit>,
    /// Per-node submachine and accelerator initialization settings.
    pub submachines: ClosedWorldSubmachinesConfig,
    /// Optional validated Rust [`SignalProgram`] compiled into
    /// `initial_state.submachines.signal_program`.
    pub signal_program: Option<SignalProgram>,
    /// Optional initial [`SignalBoundarySnapshot`] telemetry attached to `signal_program`.
    pub signal_boundary: Option<SignalBoundarySnapshot>,
    /// Signal-driven network, storage, and hardware fault binding rules.
    pub fault_bindings: Vec<AutonomousFaultBindingExport>,
    /// Default fallback retired-instruction advance across all `AutomatonGuest` programs.
    pub default_advance_icount: u64,
    /// Per-node `AutomatonGuest` programs.
    pub guest_programs: Vec<AutonomousGuestProgramExport>,
}

impl Default for AutonomousScenarioExport {
    fn default() -> Self {
        Self {
            resolution: String::from("fault-boundary"),
            seed: 1,
            time_limit_ticks: 100_000,
            max_quanta: 32,
            stop_on_assertion_violation: false,
            verify_replay: true,
            nodes: Vec::new(),
            edges: Vec::new(),
            links: Vec::new(),
            blocks: Vec::new(),
            nineps: Vec::new(),
            submachines: ClosedWorldSubmachinesConfig::default(),
            signal_program: None,
            signal_boundary: None,
            fault_bindings: Vec::new(),
            default_advance_icount: 1,
            guest_programs: Vec::new(),
        }
    }
}

impl AutonomousScenarioExport {
    /// Initializes an [`AutonomousScenarioExport`] directly from a validated
    /// Crucible [`World`] topology (VM nodes, symmetric [`crate::LinkDef`] links
    /// expanded into canonical directed links and lookahead edges, and
    /// deterministic block / 9P I/O sub-nodes).
    #[must_use]
    pub fn from_world(world: &World, seed: u64) -> Self {
        let mut nodes = Vec::new();
        let mut max_vcpus: u32 = 1;
        let mut architecture = String::from("x86_64");
        let mut saw_vm = false;

        for vm in world.vm_nodes().iter() {
            if !saw_vm {
                architecture = match vm.arch {
                    VmArchitecture::X86_64 => String::from("x86_64"),
                    VmArchitecture::Aarch64 => String::from("aarch64"),
                };
                saw_vm = true;
            }
            max_vcpus = max_vcpus.max(u32::from(vm.smp_vcpus.max(1)));
            let white_box_policy = match vm.white_box {
                WhiteBoxPolicy::Enabled => Some(String::from("enabled")),
                WhiteBoxPolicy::Disabled => Some(String::from("disabled")),
            };
            nodes.push(GuestTapeNodeInit {
                node_id: vm.id.name.clone(),
                initial_icount: 0,
                ticks_per_instruction: SIM_TICKS_PER_INSTRUCTION,
                activity: Some(String::from("runnable")),
                local_deadline_ticks: None,
                white_box_policy,
            });
        }

        let mut edges = Vec::new();
        let mut links = Vec::new();
        for link in world.links() {
            let (left, right) = link.endpoints();
            let base_latency = link.latency().ticks.max(1);
            let floor_latency = base_latency.saturating_sub(link.jitter().ticks).max(1);

            edges.push(GuestTapeEdgeInit {
                from_node: left.name.clone(),
                to_node: right.name.clone(),
                min_latency_ticks: floor_latency,
            });
            edges.push(GuestTapeEdgeInit {
                from_node: right.name.clone(),
                to_node: left.name.clone(),
                min_latency_ticks: floor_latency,
            });

            links.push(GuestTapeLinkInit {
                link_id: format!("link-{}-to-{}", left.name, right.name),
                src_node: left.name.clone(),
                dst_node: right.name.clone(),
                base_latency_ticks: base_latency,
                floor_ticks: Some(floor_latency),
                faults: None,
            });
            links.push(GuestTapeLinkInit {
                link_id: format!("link-{}-to-{}", right.name, left.name),
                src_node: right.name.clone(),
                dst_node: left.name.clone(),
                base_latency_ticks: base_latency,
                floor_ticks: Some(floor_latency),
                faults: None,
            });
        }

        let mut blocks = Vec::new();
        let mut nineps = Vec::new();
        for io_node in world.io_nodes() {
            match &io_node.kind {
                WorldIoNodeKind::Block { base_length, .. } => {
                    blocks.push(GuestTapeBlockInit {
                        device_id: io_node.id.name.clone(),
                        length_bytes: *base_length,
                        base_hex: None,
                        durability: None,
                    });
                }
                WorldIoNodeKind::NineP { .. } => {
                    nineps.push(GuestTapeNinepInit {
                        device_id: io_node.id.name.clone(),
                        msize: None,
                        tree: None,
                    });
                }
            }
        }

        Self {
            seed,
            nodes,
            edges,
            links,
            blocks,
            nineps,
            submachines: ClosedWorldSubmachinesConfig {
                architecture,
                vcpu_count: max_vcpus,
                ..ClosedWorldSubmachinesConfig::default()
            },
            ..Self::default()
        }
    }
}

/// Validates and exports an [`AutonomousScenarioExport`] into the exact JSON
/// object accepted by `crucible-model run-autonomous`.
///
/// # Errors
///
/// Fails closed and returns [`AutonomousExportError`] if:
/// - `scenario.resolution` is `"instruction"` or any value outside `"event"`,
///   `"fault-boundary"`, and `"fault_boundary"`,
/// - `scenario.nodes` is empty or contains empty/duplicate node identifiers,
/// - `scenario.submachines` specifies zero `vcpu_count` or `rr_switch_quantum`,
/// - any link or lookahead edge references an undeclared node or duplicates a
///   `link_id`,
/// - any fault binding references an unknown [`EffectKind`] key, unknown node
///   subsystem, mismatched adapter/subsystem, undeclared `target_node`, or
///   zero denominator in `RationalAtLeast`, or
/// - any guest program references an undeclared node.
pub fn export_autonomous_world_scenario(
    scenario: &AutonomousScenarioExport,
) -> Result<Value, AutonomousExportError> {
    let resolution = validate_resolution(&scenario.resolution)?;
    let node_ids = validate_nodes(&scenario.nodes)?;
    validate_submachines(&scenario.submachines)?;
    validate_edges(&scenario.edges, &node_ids)?;
    validate_links(&scenario.links, &node_ids)?;

    let world_json = encode_world_json(scenario)?;
    let submachines_json = encode_submachines_json(scenario)?;
    let link_destinations_json = encode_link_destinations(&scenario.links);
    let fault_bindings_json = encode_fault_bindings(&scenario.fault_bindings, &node_ids)?;
    let automaton_guest_json = encode_automaton_guest(scenario, &node_ids)?;

    let mut root = Map::new();
    root.insert(String::from("resolution"), json!(resolution));
    root.insert(String::from("max_quanta"), json!(scenario.max_quanta));
    root.insert(
        String::from("stop_on_assertion_violation"),
        json!(scenario.stop_on_assertion_violation),
    );
    root.insert(String::from("verify_replay"), json!(scenario.verify_replay));
    root.insert(
        String::from("initial_state"),
        json!({
            "world": world_json,
            "submachines": submachines_json,
        }),
    );
    if !link_destinations_json.is_empty() {
        root.insert(
            String::from("link_destinations"),
            Value::Array(link_destinations_json),
        );
    }
    if !fault_bindings_json.is_empty() {
        root.insert(
            String::from("fault_bindings"),
            Value::Array(fault_bindings_json),
        );
    }
    root.insert(String::from("automaton_guest"), automaton_guest_json);

    Ok(Value::Object(root))
}

fn validate_resolution(raw: &str) -> Result<&'static str, AutonomousExportError> {
    match raw {
        "event" => Ok("event"),
        "fault-boundary" | "fault_boundary" => Ok("fault-boundary"),
        "instruction" => Err(AutonomousExportError::UnsupportedResolution {
            resolution: String::from("instruction"),
            detail: String::from(
                "instruction-level execution is reserved for future ISA-execution layers \
                 (Layers 4-5); use `event` or `fault-boundary`",
            ),
        }),
        other => Err(AutonomousExportError::UnsupportedResolution {
            resolution: other.to_owned(),
            detail: String::from("expected `event` or `fault-boundary`"),
        }),
    }
}

fn validate_nodes(nodes: &[GuestTapeNodeInit]) -> Result<BTreeSet<String>, AutonomousExportError> {
    if nodes.is_empty() {
        return Err(AutonomousExportError::EmptyNodes);
    }

    let mut ids = BTreeSet::new();
    for node in nodes {
        if node.node_id.is_empty() || !ids.insert(node.node_id.clone()) {
            return Err(AutonomousExportError::InvalidNodeId {
                node_id: node.node_id.clone(),
            });
        }
    }
    Ok(ids)
}

fn validate_submachines(
    submachines: &ClosedWorldSubmachinesConfig,
) -> Result<(), AutonomousExportError> {
    if submachines.vcpu_count == 0 {
        return Err(AutonomousExportError::InvalidSubmachines(String::from(
            "vcpu_count must be > 0",
        )));
    }
    if submachines.rr_switch_quantum == 0 {
        return Err(AutonomousExportError::InvalidSubmachines(String::from(
            "rr_switch_quantum must be > 0",
        )));
    }
    if !matches!(
        submachines.architecture.as_str(),
        "all" | "x86_64" | "aarch64" | "virtio" | "device" | "accelerator"
    ) {
        return Err(AutonomousExportError::InvalidSubmachines(format!(
            "unknown architecture `{}`",
            submachines.architecture
        )));
    }
    Ok(())
}

fn validate_edges(
    edges: &[GuestTapeEdgeInit],
    node_ids: &BTreeSet<String>,
) -> Result<(), AutonomousExportError> {
    for edge in edges {
        if !node_ids.contains(&edge.from_node) {
            return Err(AutonomousExportError::InvalidLink {
                link_id: format!("{}->{}", edge.from_node, edge.to_node),
                detail: format!("edge source node `{}` is not declared", edge.from_node),
            });
        }
        if !node_ids.contains(&edge.to_node) {
            return Err(AutonomousExportError::InvalidLink {
                link_id: format!("{}->{}", edge.from_node, edge.to_node),
                detail: format!("edge destination node `{}` is not declared", edge.to_node),
            });
        }
    }
    Ok(())
}

fn validate_links(
    links: &[GuestTapeLinkInit],
    node_ids: &BTreeSet<String>,
) -> Result<(), AutonomousExportError> {
    let mut seen_link_ids = BTreeSet::new();
    for link in links {
        if link.link_id.is_empty() {
            return Err(AutonomousExportError::InvalidLink {
                link_id: String::new(),
                detail: String::from("link_id must not be empty"),
            });
        }
        if !seen_link_ids.insert(link.link_id.as_str()) {
            return Err(AutonomousExportError::InvalidLink {
                link_id: link.link_id.clone(),
                detail: String::from("duplicate link_id"),
            });
        }
        if !node_ids.contains(&link.src_node) {
            return Err(AutonomousExportError::InvalidLink {
                link_id: link.link_id.clone(),
                detail: format!("source node `{}` is not declared", link.src_node),
            });
        }
        if !node_ids.contains(&link.dst_node) {
            return Err(AutonomousExportError::InvalidLink {
                link_id: link.link_id.clone(),
                detail: format!("destination node `{}` is not declared", link.dst_node),
            });
        }
        if link.base_latency_ticks == 0 {
            return Err(AutonomousExportError::InvalidLink {
                link_id: link.link_id.clone(),
                detail: String::from("base_latency_ticks must be > 0"),
            });
        }
    }
    Ok(())
}

fn encode_world_json(scenario: &AutonomousScenarioExport) -> Result<Value, AutonomousExportError> {
    let nodes: Vec<Value> = scenario
        .nodes
        .iter()
        .map(|node| {
            let mut obj = Map::new();
            obj.insert(String::from("node_id"), json!(node.node_id));
            obj.insert(String::from("counter"), json!(node.initial_icount));
            let ticks_per_counter = if node.ticks_per_instruction == 0 {
                SIM_TICKS_PER_INSTRUCTION
            } else {
                node.ticks_per_instruction
            };
            obj.insert(String::from("ticks_per_counter"), json!(ticks_per_counter));
            obj.insert(
                String::from("activity"),
                json!(node.activity.as_deref().unwrap_or("runnable")),
            );
            if let Some(deadline) = node.local_deadline_ticks {
                obj.insert(String::from("local_deadline_ticks"), json!(deadline));
            }
            if let Some(policy) = &node.white_box_policy {
                obj.insert(String::from("white_box_policy"), json!(policy));
            }
            Value::Object(obj)
        })
        .collect();

    let mut world = Map::new();
    world.insert(String::from("seed"), json!(scenario.seed));
    world.insert(
        String::from("time_limit_ticks"),
        json!(scenario.time_limit_ticks),
    );
    world.insert(String::from("nodes"), Value::Array(nodes));

    if !scenario.edges.is_empty() {
        let edges: Vec<Value> = scenario
            .edges
            .iter()
            .map(|edge| {
                json!({
                    "from_node": edge.from_node,
                    "to_node": edge.to_node,
                    "latency_ticks": edge.min_latency_ticks,
                })
            })
            .collect();
        world.insert(String::from("edges"), Value::Array(edges));
    }

    if !scenario.links.is_empty() {
        let links: Vec<Value> = scenario
            .links
            .iter()
            .map(|link| {
                let mut obj = Map::new();
                obj.insert(String::from("link_id"), json!(link.link_id));
                obj.insert(String::from("src_node"), json!(link.src_node));
                obj.insert(
                    String::from("latency_ticks"),
                    json!(link.base_latency_ticks),
                );
                obj.insert(
                    String::from("floor_ticks"),
                    json!(link.floor_ticks.unwrap_or(link.base_latency_ticks)),
                );
                if let Some(faults) = &link.faults {
                    obj.insert(String::from("faults"), faults.clone());
                }
                Value::Object(obj)
            })
            .collect();
        world.insert(String::from("links"), Value::Array(links));
    }

    if !scenario.blocks.is_empty() {
        world.insert(
            String::from("blocks"),
            serde_json::to_value(&scenario.blocks)?,
        );
    }

    if !scenario.nineps.is_empty() {
        world.insert(
            String::from("nineps"),
            serde_json::to_value(&scenario.nineps)?,
        );
    }

    Ok(Value::Object(world))
}

fn encode_submachines_json(
    scenario: &AutonomousScenarioExport,
) -> Result<Value, AutonomousExportError> {
    let mut submachines = scenario.submachines.clone();

    if let Some(program) = &scenario.signal_program {
        if submachines.signal_program.is_some() {
            return Err(AutonomousExportError::InvalidSubmachines(String::from(
                "cannot specify both `signal_program` and `submachines.signal_program`",
            )));
        }
        submachines.signal_program = Some(encode_signal_program(
            program,
            scenario.signal_boundary.as_ref(),
        )?);
    }

    Ok(serde_json::to_value(submachines)?)
}

fn encode_signal_program(
    program: &SignalProgram,
    boundary: Option<&SignalBoundarySnapshot>,
) -> Result<Value, AutonomousExportError> {
    let mut encoded_nodes = Vec::with_capacity(program.nodes().len());
    for node in program.nodes() {
        let mut val = serde_json::to_value(node)?;
        normalize_closed_world_telemetry_adapter(&mut val);
        encoded_nodes.push(val);
    }

    let exported_outputs: Vec<&str> = program
        .exported_outputs()
        .iter()
        .map(SignalId::as_str)
        .collect();

    let mut obj = Map::new();
    obj.insert(String::from("nodes"), Value::Array(encoded_nodes));
    obj.insert(String::from("exported_outputs"), json!(exported_outputs));

    if let Some(snapshot) = boundary {
        let mut entries = Vec::with_capacity(snapshot.telemetry.len());
        for (key, value) in &snapshot.telemetry {
            let adapter = normalize_adapter_label(key.adapter.as_str());
            entries.push(json!({
                "adapter": adapter,
                "target": key.target.as_str(),
                "field": key.field.as_str(),
                "value": serde_json::to_value(value)?,
            }));
        }
        obj.insert(String::from("boundary"), json!({ "telemetry": entries }));
    }

    Ok(Value::Object(obj))
}

fn normalize_adapter_label(raw: &str) -> &str {
    if raw == RUST_CLOSED_WORLD_TELEMETRY_ADAPTER {
        LEAN_CLOSED_WORLD_TELEMETRY_ADAPTER
    } else {
        raw
    }
}

/// Rewrites `kind.parameters.parameters.adapter = "closed-world"` to
/// `"closed_world"` for Rust `SignalSourceSpecification::Telemetry` nodes so
/// validated hyphenated [`SignalId`]s align with Lean's `stepSignalProgram`.
fn normalize_closed_world_telemetry_adapter(node_json: &mut Value) {
    let Some(kind_obj) = node_json.get_mut("kind").and_then(Value::as_object_mut) else {
        return;
    };
    if kind_obj.get("kind").and_then(Value::as_str) != Some("source") {
        return;
    }
    let Some(src_obj) = kind_obj
        .get_mut("parameters")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    if src_obj.get("kind").and_then(Value::as_str) != Some("telemetry") {
        return;
    }
    let Some(params_obj) = src_obj.get_mut("parameters").and_then(Value::as_object_mut) else {
        return;
    };
    if params_obj.get("adapter").and_then(Value::as_str)
        == Some(RUST_CLOSED_WORLD_TELEMETRY_ADAPTER)
    {
        params_obj.insert(
            String::from("adapter"),
            Value::String(String::from(LEAN_CLOSED_WORLD_TELEMETRY_ADAPTER)),
        );
    }
}

fn encode_link_destinations(links: &[GuestTapeLinkInit]) -> Vec<Value> {
    links
        .iter()
        .map(|link| {
            json!({
                "link_id": link.link_id,
                "destination_node": link.dst_node,
            })
        })
        .collect()
}

fn encode_fault_bindings(
    bindings: &[AutonomousFaultBindingExport],
    node_ids: &BTreeSet<String>,
) -> Result<Vec<Value>, AutonomousExportError> {
    let mut encoded = Vec::with_capacity(bindings.len());
    for binding in bindings {
        if binding.rule_id.is_empty() {
            return Err(AutonomousExportError::InvalidFaultBinding {
                rule_id: String::new(),
                detail: String::from("rule_id must not be empty"),
            });
        }
        if let Some(target_node) = &binding.target_node
            && !node_ids.contains(target_node)
        {
            return Err(AutonomousExportError::InvalidFaultBinding {
                rule_id: binding.rule_id.clone(),
                detail: format!("target_node `{target_node}` is not declared"),
            });
        }
        if let AutonomousBindingTrigger::RationalAtLeast { den: 0, .. } = binding.trigger {
            return Err(AutonomousExportError::InvalidFaultBinding {
                rule_id: binding.rule_id.clone(),
                detail: String::from("rational_at_least denominator must be > 0"),
            });
        }

        let action_json = encode_fault_binding_action(&binding.rule_id, &binding.action)?;
        let mut obj = Map::new();
        obj.insert(String::from("rule_id"), json!(binding.rule_id));
        obj.insert(String::from("signal_output"), json!(binding.signal_output));
        if let Some(target_node) = &binding.target_node {
            obj.insert(String::from("target_node"), json!(target_node));
        }
        obj.insert(
            String::from("trigger"),
            serde_json::to_value(&binding.trigger)?,
        );
        obj.insert(String::from("action"), action_json);
        if binding.fire_once {
            obj.insert(String::from("fire_once"), json!(true));
        }
        encoded.push(Value::Object(obj));
    }
    Ok(encoded)
}

fn encode_fault_binding_action(
    rule_id: &str,
    action: &AutonomousFaultBindingAction,
) -> Result<Value, AutonomousExportError> {
    match action {
        AutonomousFaultBindingAction::Network {
            effect_key,
            target_kind,
            phase,
            params,
        } => {
            let kind = parse_effect_kind(rule_id, effect_key)?;
            let routed = route_effect_kind_subsystem(kind);
            if routed != AutonomousEffectSubsystem::NetworkExec {
                return Err(AutonomousExportError::AdapterSubsystemMismatch {
                    rule_id: rule_id.to_owned(),
                    effect_key: effect_key.clone(),
                    expected_subsystem: routed.as_str(),
                    actual_target: String::from("network"),
                });
            }
            let mut obj = Map::new();
            obj.insert(String::from("kind"), json!("network"));
            obj.insert(String::from("effect_key"), json!(effect_key));
            if let Some(tk) = target_kind {
                obj.insert(String::from("target_kind"), json!(tk.as_str()));
            }
            if let Some(ph) = phase {
                obj.insert(String::from("phase"), json!(ph.as_str()));
            }
            obj.insert(String::from("params"), params.clone());
            Ok(Value::Object(obj))
        }

        AutonomousFaultBindingAction::Storage {
            effect_key,
            target_kind,
            phase,
            params,
        } => {
            let kind = parse_effect_kind(rule_id, effect_key)?;
            let routed = route_effect_kind_subsystem(kind);
            if !matches!(
                routed,
                AutonomousEffectSubsystem::BlockExec | AutonomousEffectSubsystem::NinepExec
            ) {
                return Err(AutonomousExportError::AdapterSubsystemMismatch {
                    rule_id: rule_id.to_owned(),
                    effect_key: effect_key.clone(),
                    expected_subsystem: routed.as_str(),
                    actual_target: String::from("storage"),
                });
            }
            let mut obj = Map::new();
            obj.insert(String::from("kind"), json!("storage"));
            obj.insert(String::from("effect_key"), json!(effect_key));
            if let Some(tk) = target_kind {
                obj.insert(String::from("target_kind"), json!(tk.as_str()));
            }
            if let Some(ph) = phase {
                obj.insert(String::from("phase"), json!(ph.as_str()));
            }
            obj.insert(String::from("params"), params.clone());
            Ok(Value::Object(obj))
        }

        AutonomousFaultBindingAction::Node {
            effect_key,
            phase,
            subsystem,
            device_id,
            event,
        } => {
            let kind = parse_effect_kind(rule_id, effect_key)?;
            let routed = route_effect_kind_subsystem(kind);
            let target_sub =
                AutonomousEffectSubsystem::parse_node_dispatch(subsystem).ok_or_else(|| {
                    AutonomousExportError::UnknownNodeSubsystem {
                        rule_id: rule_id.to_owned(),
                        subsystem: subsystem.clone(),
                    }
                })?;
            if routed != target_sub {
                return Err(AutonomousExportError::AdapterSubsystemMismatch {
                    rule_id: rule_id.to_owned(),
                    effect_key: effect_key.clone(),
                    expected_subsystem: routed.as_str(),
                    actual_target: target_sub.as_str().to_owned(),
                });
            }
            let mut dispatch = Map::new();
            dispatch.insert(String::from("subsystem"), json!(subsystem));
            if let Some(dev_id) = device_id {
                dispatch.insert(String::from("device_id"), json!(dev_id));
            }
            dispatch.insert(String::from("event"), event.clone());

            Ok(json!({
                "kind": "node",
                "effect_key": effect_key,
                "phase": phase,
                "dispatch": Value::Object(dispatch),
            }))
        }
    }
}

fn parse_effect_kind(rule_id: &str, effect_key: &str) -> Result<EffectKind, AutonomousExportError> {
    EffectKind::from_key(effect_key).ok_or_else(|| AutonomousExportError::UnknownEffectKind {
        rule_id: rule_id.to_owned(),
        effect_key: effect_key.to_owned(),
    })
}

fn encode_automaton_guest(
    scenario: &AutonomousScenarioExport,
    node_ids: &BTreeSet<String>,
) -> Result<Value, AutonomousExportError> {
    let mut programs = Vec::with_capacity(scenario.guest_programs.len());
    for program in &scenario.guest_programs {
        if !node_ids.contains(&program.node_id) {
            return Err(AutonomousExportError::UnknownGuestProgramNode {
                node_id: program.node_id.clone(),
            });
        }
        let mut rules = Vec::with_capacity(program.rules.len());
        for rule in &program.rules {
            rules.push(encode_guest_rule(rule)?);
        }
        let mut prog_obj = Map::new();
        prog_obj.insert(String::from("node_id"), json!(program.node_id));
        if let Some(default_adv) = program.default_advance_icount {
            prog_obj.insert(String::from("default_advance_icount"), json!(default_adv));
        }
        prog_obj.insert(String::from("rules"), Value::Array(rules));
        programs.push(Value::Object(prog_obj));
    }

    Ok(json!({
        "default_advance_icount": scenario.default_advance_icount,
        "programs": programs,
    }))
}

fn encode_guest_rule(rule: &AutonomousGuestRuleExport) -> Result<Value, AutonomousExportError> {
    let mut obj = Map::new();
    obj.insert(String::from("rule_id"), json!(rule.rule_id));
    obj.insert(
        String::from("trigger"),
        serde_json::to_value(&rule.trigger)?,
    );
    obj.insert(String::from("advance_icount"), json!(rule.advance_icount));
    if rule.allow_overrun {
        obj.insert(String::from("allow_overrun"), json!(true));
    }
    if rule.fire_once {
        obj.insert(String::from("fire_once"), json!(true));
    }
    if !rule.emitted_frames.is_empty() {
        obj.insert(
            String::from("emitted_frames"),
            serde_json::to_value(&rule.emitted_frames)?,
        );
    }
    if !rule.block_ops.is_empty() {
        obj.insert(
            String::from("block_ops"),
            serde_json::to_value(&rule.block_ops)?,
        );
    }
    if !rule.ninep_ops.is_empty() {
        obj.insert(
            String::from("ninep_ops"),
            serde_json::to_value(&rule.ninep_ops)?,
        );
    }
    insert_non_empty_events(&mut obj, "rr_events", &rule.submachine_events.rr_events);
    insert_non_empty_events(
        &mut obj,
        "clock_events",
        &rule.submachine_events.clock_events,
    );
    insert_non_empty_events(
        &mut obj,
        "memory_events",
        &rule.submachine_events.memory_events,
    );
    insert_non_empty_events(
        &mut obj,
        "register_events",
        &rule.submachine_events.register_events,
    );
    insert_non_empty_events(
        &mut obj,
        "interrupt_events",
        &rule.submachine_events.interrupt_events,
    );
    insert_non_empty_events(
        &mut obj,
        "instruction_events",
        &rule.submachine_events.instruction_events,
    );
    insert_non_empty_events(
        &mut obj,
        "accelerator_events",
        &rule.submachine_events.accelerator_events,
    );
    if let Some(utf8) = &rule.console_utf8 {
        obj.insert(String::from("console_utf8"), json!(utf8));
    }
    if let Some(hex) = &rule.console_hex {
        obj.insert(String::from("console_hex"), json!(hex));
    }
    if !rule.telemetry.is_empty() {
        let mut telemetry = Vec::with_capacity(rule.telemetry.len());
        for (name, val) in &rule.telemetry {
            telemetry.push(json!({
                "name": name,
                "value": serde_json::to_value(val)?,
            }));
        }
        obj.insert(String::from("telemetry"), Value::Array(telemetry));
    }
    if let Some(stop) = &rule.physical_stop {
        obj.insert(String::from("physical_stop"), json!(stop));
    }
    Ok(Value::Object(obj))
}

fn insert_non_empty_events(obj: &mut Map<String, Value>, key: &str, events: &[Value]) {
    if !events.is_empty() {
        obj.insert(key.to_owned(), Value::Array(events.to_vec()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Icount, LinkDef, LinkLossProbability, NodeId, ReadyPoint, SignalDomain, SignalNode,
        SignalNodeKind, SignalResourceLimits, SignalShape, SignalSourceSpecification,
        SignalTelemetryKey, SignalUnit, SignalValueType, SimDuration, WorldNode,
    };
    use std::collections::BTreeMap;

    fn sample_world() -> Result<World, Box<dyn std::error::Error>> {
        let node_a = WorldNode {
            id: NodeId {
                name: String::from("node-a"),
            },
            arch: VmArchitecture::X86_64,
            memory_mib: 64,
            cmdline: String::new(),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 0 },
            },
            white_box: WhiteBoxPolicy::Disabled,
            smp_vcpus: 2,
            kernel: None,
            root_image: None,
            initrd: None,
        };
        let node_b = WorldNode {
            id: NodeId {
                name: String::from("node-b"),
            },
            ..node_a.clone()
        };
        let link = LinkDef::with_transport(
            node_a.id.clone(),
            node_b.id.clone(),
            SimDuration { ticks: 1_000 },
            SimDuration { ticks: 0 },
            LinkLossProbability::ZERO,
            None,
        )?;
        Ok(World::from_nodes_and_links(
            vec![node_a, node_b],
            vec![link],
        )?)
    }

    #[test]
    fn routing_table_partitions_all_71_effects() {
        assert_eq!(EffectKind::all().len(), 71);
        let mut counts: BTreeMap<AutonomousEffectSubsystem, usize> = BTreeMap::new();
        for &kind in EffectKind::all() {
            *counts.entry(route_effect_kind_subsystem(kind)).or_default() += 1;
        }
        assert_eq!(counts[&AutonomousEffectSubsystem::NetworkExec], 31);
        assert_eq!(counts[&AutonomousEffectSubsystem::BlockExec], 18);
        assert_eq!(counts[&AutonomousEffectSubsystem::NinepExec], 2);
        assert_eq!(counts[&AutonomousEffectSubsystem::AcceleratorExec], 4);
        assert_eq!(counts[&AutonomousEffectSubsystem::RrMachine], 4);
        assert_eq!(counts[&AutonomousEffectSubsystem::ClockModel], 2);
        assert_eq!(counts[&AutonomousEffectSubsystem::MemoryFaultBus], 5);
        assert_eq!(counts[&AutonomousEffectSubsystem::RegisterFile], 1);
        assert_eq!(counts[&AutonomousEffectSubsystem::InterruptModel], 3);
        assert_eq!(counts[&AutonomousEffectSubsystem::InstructionBoundary], 1);
    }

    #[test]
    fn exports_world_with_signal_program_and_fails_closed_on_invalid_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let world = sample_world()?;
        let signal_id = SignalId::parse("net-stress")?;
        let program = SignalProgram::new(
            vec![SignalNode {
                id: signal_id.clone(),
                domain: SignalDomain::VirtualTime,
                output: SignalShape::new(SignalValueType::U64, SignalUnit::Dimensionless, 0)?,
                inputs: Vec::new(),
                kind: SignalNodeKind::Source(SignalSourceSpecification::Telemetry {
                    adapter: SignalId::parse("closed-world")?,
                    target: SignalId::parse("node-a")?,
                    field: SignalId::parse("tx-stress")?,
                    boundary_delay: 1,
                }),
            }],
            vec![signal_id],
            SignalResourceLimits::default(),
        )?;

        let mut boundary = SignalBoundarySnapshot::default();
        boundary.telemetry.insert(
            SignalTelemetryKey {
                adapter: SignalId::parse("closed-world")?,
                target: SignalId::parse("node-a")?,
                field: SignalId::parse("tx-stress")?,
            },
            SignalValue::U64(0),
        );

        let mut scenario = AutonomousScenarioExport::from_world(&world, 101);
        scenario.signal_program = Some(program);
        scenario.signal_boundary = Some(boundary);

        let exported = export_autonomous_world_scenario(&scenario)?;
        assert_eq!(exported["resolution"], json!("fault-boundary"));
        assert_eq!(
            exported["initial_state"]["submachines"]["signal_program"]["nodes"][0]["kind"]["parameters"]
                ["parameters"]["adapter"],
            json!("closed_world")
        );
        assert_eq!(
            exported["initial_state"]["submachines"]["signal_program"]["boundary"]["telemetry"][0]
                ["adapter"],
            json!("closed_world")
        );
        assert_eq!(
            exported["link_destinations"].as_array().map(Vec::len),
            Some(2)
        );

        // Fail closed on instruction resolution.
        let mut bad_res = scenario.clone();
        bad_res.resolution = String::from("instruction");
        assert!(matches!(
            export_autonomous_world_scenario(&bad_res),
            Err(AutonomousExportError::UnsupportedResolution { .. })
        ));

        // Fail closed on empty nodes.
        let empty = AutonomousScenarioExport::default();
        assert!(matches!(
            export_autonomous_world_scenario(&empty),
            Err(AutonomousExportError::EmptyNodes)
        ));

        // Fail closed on unknown EffectKind key.
        let mut bad_effect = scenario.clone();
        bad_effect
            .fault_bindings
            .push(AutonomousFaultBindingExport {
                rule_id: String::from("bad-key"),
                signal_output: String::new(),
                target_node: Some(String::from("node-a")),
                trigger: AutonomousBindingTrigger::AlwaysActive,
                action: AutonomousFaultBindingAction::Network {
                    effect_key: String::from("network.does_not_exist"),
                    target_kind: None,
                    phase: None,
                    params: json!({}),
                },
                fire_once: false,
            });
        assert!(matches!(
            export_autonomous_world_scenario(&bad_effect),
            Err(AutonomousExportError::UnknownEffectKind { .. })
        ));

        // Fail closed on mismatched node subsystem (clock.transform -> memory).
        let mut bad_sub = scenario.clone();
        bad_sub.fault_bindings.push(AutonomousFaultBindingExport {
            rule_id: String::from("clock-to-memory"),
            signal_output: String::new(),
            target_node: Some(String::from("node-a")),
            trigger: AutonomousBindingTrigger::AlwaysActive,
            action: AutonomousFaultBindingAction::node(
                EffectKind::ClockTransform,
                1,
                "memory",
                json!({ "op": "sync_merkle" }),
            ),
            fire_once: false,
        });
        assert!(matches!(
            export_autonomous_world_scenario(&bad_sub),
            Err(AutonomousExportError::AdapterSubsystemMismatch { .. })
        ));

        // Fail closed on invalid link destination.
        let mut bad_link = scenario;
        bad_link.links[0].dst_node = String::from("node-missing");
        assert!(matches!(
            export_autonomous_world_scenario(&bad_link),
            Err(AutonomousExportError::InvalidLink { .. })
        ));

        Ok(())
    }
}
