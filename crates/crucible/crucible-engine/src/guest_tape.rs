//! Pure, zero-perturbation `crucible.guest-tape.v1` observer and tape codec.
//!
//! This module records bounded per-quantum guest execution steps alongside the
//! scheduler's authoritative canonical [`EventLog`](crate::EventLog) and
//! [`RunJournal`](crate::scheduler::RunJournal) digests so external formal
//! differential checkers (such as `crucible-model diff-run`) can replay the
//! exact same guest-boundary tape and verify zero-byte divergence.
//!
//! Like [`crate::formal_trace`], guest-tape recording sits strictly at the
//! observation edge:
//!
//! - Default state is `None` (zero allocation on the hot path).
//! - Every observer invocation is isolated with `std::panic::catch_unwind`.
//! - [`GuestTapeSlot`] is transparent to `PartialEq`, `Eq`, and checkpoints.
//!
//! # Wire Format (`crucible.guest-tape.v1`)
//!
//! ```json
//! {
//!   "schema": "crucible.guest-tape.v1",
//!   "header": {
//!     "scenario_name": "spatial-network-workload",
//!     "root_seed": 42,
//!     "nodes": [{"node_id": "sat-tx", "initial_icount": 0, "ticks_per_instruction": 50}],
//!     "edges": [{"from_node": "sat-tx", "to_node": "ground-rx", "min_latency_ticks": 1000}],
//!     "links": [{"link_id": "sat-to-ground", "src_node": "sat-tx", "dst_node": "ground-rx", "base_latency_ticks": 1000}]
//!   },
//!   "steps": [
//!     {
//!       "quantum_index": 0,
//!       "node_id": "sat-tx",
//!       "run_seq": 0,
//!       "before_icount": 0,
//!       "published_ceiling_icount": 20,
//!       "reached_icount": 20,
//!       "physical_stop": "horizon",
//!       "tx_frames": [{"frame_id": 1, "link_id": "sat-to-ground", "payload_hex": "deadbeef"}],
//!       "events": [{"kind": "node_started", "class": "causal", "node": "sat-tx", "virtual_time": 1000, "body_kind": "diagnostic", "detail": "boot"}],
//!       "expected_checkpoint": {
//!         "offset_prefix_hex": "...",
//!         "entry_prefix_digest_hex": "...",
//!         "causal_prefix_digest_hex": "...",
//!         "elogseg_hex": "...",
//!         "state_root_v0_hex": "..."
//!       }
//!     }
//!   ],
//!   "expected_final": {
//!     "offset_prefix_hex": "...",
//!     "entry_prefix_digest_hex": "...",
//!     "causal_prefix_digest_hex": "...",
//!     "segment_chain_digest_hex": "...",
//!     "state_root_v0_hex": "..."
//!   }
//! }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::backend::BackendPhysicalStop;
use crate::model::{AssertionPhase, IoEventKind, NodeLifecycle};
use crate::scheduler::{
    EventAttributeValue, EventDiagnosticPayload, EventLevel, EventLogTime, EventPayload,
    EventSource, SchedulerError, SchedulerEvaluationBoundaryKind, SchedulerEventLogClass,
    SchedulerEventLogEntry, SchedulerEventLogPayload, scheduler_event_log_entry_with_material,
    scheduler_event_log_payload_raw_material,
};
use crate::trigger::{GuestAssertionKind, ObservableEventPayload, ResolvedMemPlace};
use crate::{EventId, Icount, NodeId, VirtualTime};

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Stable schema identifier for serialized guest-boundary differential tapes.
pub const GUEST_TAPE_SCHEMA_VERSION: &str = "crucible.guest-tape.v1";

/// Error returned when serializing, projecting, or writing a [`GuestTape`] or
/// [`ClosedWorldTape`].
#[derive(Debug, thiserror::Error)]
pub enum GuestTapeError {
    /// JSON serialization of the guest tape failed.
    #[error("failed to serialize guest tape as JSON: {0}")]
    Serialize(#[from] serde_json::Error),
    /// Writing the serialized guest tape to disk failed.
    #[error("failed to write guest tape: {0}")]
    Io(#[from] std::io::Error),
    /// Projecting a formal trace event into a closed-world tape step failed.
    #[error("closed-world tape projection error: {0}")]
    Projection(String),
}

#[path = "guest_tape/closed_world.rs"]
mod closed_world;

pub use closed_world::{
    CLOSED_WORLD_TAPE_SCHEMA, ClosedWorldRamMerkleDigest, ClosedWorldSignalInput,
    ClosedWorldStepSubmachineEvents, ClosedWorldSubmachinesConfig, ClosedWorldTape,
    ClosedWorldTapeStep, ClosedWorldTraceProjector, DEFAULT_CLOSED_WORLD_RESOLUTION,
    project_formal_trace_events_for_step,
};

/// Authenticated physical reason a recorded guest RUN returned control.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GuestTapePhysicalStop {
    /// The guest reached its published instruction horizon.
    #[default]
    Horizon,
    /// The guest parked idle with a proven wake beyond the ceiling.
    Idle,
    /// A fresh guest network transmission ended the RUN.
    NetworkOutput,
    /// A guest selectable request paused execution for an explicit reply.
    GuestSelectable,
    /// A campaign marker paused the guest at an exact physical boundary.
    CampaignMarker,
    /// The backend returned an unclassified pause before the horizon.
    UnclassifiedPause,
}

impl GuestTapePhysicalStop {
    /// Returns the canonical `snake_case` wire representation of this stop kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Horizon => "horizon",
            Self::Idle => "idle",
            Self::NetworkOutput => "network_output",
            Self::GuestSelectable => "guest_selectable",
            Self::CampaignMarker => "campaign_marker",
            Self::UnclassifiedPause => "unclassified_pause",
        }
    }
}

impl fmt::Display for GuestTapePhysicalStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<BackendPhysicalStop> for GuestTapePhysicalStop {
    fn from(stop: BackendPhysicalStop) -> Self {
        match stop {
            BackendPhysicalStop::Horizon => Self::Horizon,
            BackendPhysicalStop::Idle => Self::Idle,
            BackendPhysicalStop::NetworkOutput => Self::NetworkOutput,
            BackendPhysicalStop::GuestSelectable => Self::GuestSelectable,
            BackendPhysicalStop::CampaignMarker => Self::CampaignMarker,
            BackendPhysicalStop::UnclassifiedPause => Self::UnclassifiedPause,
        }
    }
}

/// Initial per-node state recorded in [`GuestTapeHeader`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeNodeInit {
    /// Stable node identifier within the scenario.
    pub node_id: String,
    /// Initial retired-instruction counter at tape genesis.
    pub initial_icount: u64,
    /// Virtual-time ticks elapsed per retired instruction.
    pub ticks_per_instruction: u64,
    /// Optional initial scheduler activity (`"runnable"`, `"idle"`, `"halted"`, or `"done"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<String>,
    /// Optional local timer or I/O deadline in virtual-time ticks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_deadline_ticks: Option<u64>,
    /// Optional white-box observation policy (`"enabled"` or `"disabled"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub white_box_policy: Option<String>,
}

/// Directed conservative lookahead edge recorded in [`GuestTapeHeader`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeEdgeInit {
    /// Producer node identifier.
    pub from_node: String,
    /// Consumer node identifier.
    pub to_node: String,
    /// Minimum one-way latency in virtual-time ticks.
    pub min_latency_ticks: u64,
}

/// Modeled directed network link recorded in [`GuestTapeHeader`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeLinkInit {
    /// Canonical logical link identifier.
    pub link_id: String,
    /// Source node identifier for this directed link.
    pub src_node: String,
    /// Destination node identifier for this directed link.
    pub dst_node: String,
    /// Base one-way propagation latency in virtual-time ticks.
    pub base_latency_ticks: u64,
    /// Optional minimum delivery latency floor in virtual-time ticks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor_ticks: Option<u64>,
    /// Optional static link-fault configuration matching `NetLinkState` faults JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub faults: Option<Value>,
}

/// Modeled block device genesis definition recorded in [`GuestTapeHeader`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeBlockInit {
    /// Canonical block device identifier.
    pub device_id: String,
    /// Total block device capacity in bytes.
    pub length_bytes: u64,
    /// Optional lowercase hexadecimal encoding of the initial disk base image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_hex: Option<String>,
    /// Optional durability configuration object for the block device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durability: Option<Value>,
}

/// Modeled 9P2000.L filesystem device genesis definition recorded in [`GuestTapeHeader`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeNinepInit {
    /// Canonical 9P device identifier.
    pub device_id: String,
    /// Optional negotiated 9P2000.L maximum message size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msize: Option<u32>,
    /// Optional initial filesystem tree descriptor for the 9P device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<Value>,
}

/// Genesis topology and seed metadata for a [`GuestTape`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeHeader {
    /// Human-readable or canonical scenario identifier.
    pub scenario_name: String,
    /// Deterministic root seed for the recorded run.
    pub root_seed: u64,
    /// Initial scheduler nodes in canonical order.
    #[serde(default)]
    pub nodes: Vec<GuestTapeNodeInit>,
    /// Directed conservative lookahead edges in canonical order.
    #[serde(default)]
    pub edges: Vec<GuestTapeEdgeInit>,
    /// Directed modeled network links in canonical order.
    #[serde(default)]
    pub links: Vec<GuestTapeLinkInit>,
    /// Optional virtual-time budget ceiling in ticks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_limit_ticks: Option<u64>,
    /// Optional Run Journal segment seal target in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_target_bytes: Option<u64>,
    /// Initial modeled block devices in canonical order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<GuestTapeBlockInit>,
    /// Initial modeled 9P filesystem devices in canonical order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nineps: Vec<GuestTapeNinepInit>,
    /// Optional authored event-graph definitions evaluated at quantum boundaries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_graph: Vec<Value>,
    /// Optional authored host assertion definitions evaluated at quantum boundaries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertions: Vec<Value>,
    /// Optional authored fault-signal program evaluated at quantum boundaries in
    /// closed-world differential tapes (`crucible.closed-world-tape.v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_program: Option<Value>,
}

/// One network frame emitted by a guest during a recorded quantum.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeTxFrame {
    /// Producer-assigned correlation frame identifier.
    pub frame_id: u64,
    /// Canonical link identifier over which the frame was transmitted.
    pub link_id: String,
    /// Lowercase hexadecimal encoding of the raw frame payload bytes.
    pub payload_hex: String,
}

/// One guest-submitted block operation recorded in a [`GuestTapeStepRecord`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeBlockOp {
    /// Canonical block operation kind (`read`, `write`, `flush`, `discard`,
    /// `write_zeroes`, `identify`, or `power_loss`).
    pub op_kind: String,
    /// Optional target block device identifier when multiple devices exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Byte offset within the block device.
    #[serde(default)]
    pub offset: u64,
    /// Transfer or range length in bytes.
    #[serde(default)]
    pub length: u32,
    /// Optional lowercase hexadecimal encoding of operation payload bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    /// Optional UTF-8 string encoding of operation payload bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utf8: Option<String>,
    /// Whether Force Unit Access was requested on the block operation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fua: bool,
}

/// One guest-submitted 9P2000.L operation recorded in a [`GuestTapeStepRecord`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeNinepOp {
    /// Canonical 9P2000.L operation kind (for example `"read"` or `"write"`).
    pub op_kind: String,
    /// Optional target 9P device identifier when multiple devices exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Target path within the exported 9P tree.
    #[serde(default)]
    pub path: String,
    /// Byte offset within the target file when applicable.
    #[serde(default)]
    pub offset: u64,
    /// Optional lowercase hexadecimal encoding of raw 9P request or payload bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    /// Optional UTF-8 string encoding of payload bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utf8: Option<String>,
}

/// One closed-catalog fault effect applied during a [`GuestTapeStepRecord`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeFaultEffect {
    /// Canonical fault effect key from the 71-effect catalog.
    pub effect_key: String,
    /// Optional concrete network-adapter action descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_action: Option<Value>,
    /// Optional concrete storage-adapter action descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_action: Option<Value>,
}

/// Terminal scenario verdict carried by [`GuestTapeStateRootConfig`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestTapeTerminalVerdict {
    /// Scenario satisfied all terminal obligations.
    #[serde(alias = "Passed")]
    Passed,
    /// Scenario failed with one or more diagnostic reasons.
    #[serde(alias = "Failed")]
    Failed {
        /// Ordered failure reasons hashed into Part 5 of `StateRootV0`.
        #[serde(default)]
        reasons: Vec<String>,
    },
}

/// Engine-owned terminal cause carried by [`GuestTapeStateRootConfig`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestTapeTerminalCause {
    /// Run ended cleanly with a passing verdict.
    #[serde(alias = "Passed")]
    Passed,
    /// Run ended with a failing verdict.
    #[serde(alias = "Failed")]
    Failed {
        /// Ordered failure reasons hashed into Part 5 of `StateRootV0`.
        #[serde(default)]
        reasons: Vec<String>,
    },
    /// Run reached its virtual-time or quantum budget ceiling.
    #[serde(alias = "BudgetExhausted")]
    BudgetExhausted,
    /// A live backend process crashed or violated its boundary contract.
    #[serde(alias = "BackendCrash")]
    BackendCrash {
        /// Canonical crash detail hashed into Part 5 of `StateRootV0`.
        detail: String,
    },
    /// An operator explicitly stopped the run.
    #[serde(alias = "OperatorStop")]
    OperatorStop,
}

/// Modeled service state for one node in Part 6 of `StateRootV0`.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GuestTapeNodeServiceStateKind {
    /// Node is actively running (wire tag `1`).
    #[default]
    #[serde(alias = "Running")]
    Running,
    /// Node is powered off (wire tag `2`).
    #[serde(alias = "PoweredOff")]
    PoweredOff,
    /// Node has permanently failed (wire tag `3`).
    #[serde(alias = "PermanentlyFailed")]
    PermanentlyFailed,
}

/// One node service-state entry in [`GuestTapeStateRootConfig`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeNodeServiceState {
    /// Node identifier.
    pub node: String,
    /// Modeled service state (`running`, `powered_off`, or `permanently_failed`).
    pub state: GuestTapeNodeServiceStateKind,
}

/// One failed host-I/O continuation entry in [`GuestTapeStateRootConfig`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeFailedHostIo {
    /// Node identifier that owns the failed host-I/O continuation.
    pub node: String,
    /// 64-character lowercase hex digest of the canonical host-I/O identity.
    pub host_io_canonical_id_hex: String,
    /// Virtual-time tick at which the failed-node fingerprint was captured.
    pub fingerprint_at_ticks: u64,
    /// 64-character lowercase hex digest of the execution fingerprint.
    pub fingerprint_hash_hex: String,
}

/// One encoded selectable catalog plan entry in [`GuestTapeStateRootConfig`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeSelectableCatalogPlan {
    /// Node identifier that owns the catalog plan.
    pub node: String,
    /// Lowercase hexadecimal encoding of the serialized `SelectableCatalogPlan`.
    pub encoded_bytes_hex: String,
}

/// Per-node virtual-time coordinate recorded inside a [`GuestTapeRecordedControl`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeRecordedControlNodeTime {
    /// Node identifier.
    pub node: String,
    /// Node virtual time in ticks at the recorded control boundary.
    pub ticks: u64,
}

/// One recorded boundary control entry in Part 10 of [`GuestTapeStateRootConfig`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeRecordedControl {
    /// 64-character lowercase hex digest of the configuration identity at the boundary.
    pub configuration_id_hex: String,
    /// Per-node virtual times at the recorded control boundary.
    #[serde(default)]
    pub node_times: Vec<GuestTapeRecordedControlNodeTime>,
    /// Optional lowercase hexadecimal encoding of the canonical control JSON bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_json_hex: Option<String>,
    /// Optional UTF-8 string encoding of the canonical control JSON bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_json_utf8: Option<String>,
}

/// Auxiliary `StateRootV0` world context matching `Reference/DiffRun.lean::parseStateRootWorldConfig`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeStateRootConfig {
    /// Optional 64-character lowercase hex digest of the modeled configuration identity
    /// (defaults to the 32-byte zero digest when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_id_hex: Option<String>,
    /// Optional lowercase hexadecimal override for canonical scheduler continuation bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduler_bytes_hex: Option<String>,
    /// First dense event-log sequence number covered by the journal position.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub base_sequence: u64,
    /// Optional terminal scenario verdict for Part 5 of `StateRootV0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_verdict: Option<GuestTapeTerminalVerdict>,
    /// Optional engine-owned terminal cause for Part 5 of `StateRootV0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_cause: Option<GuestTapeTerminalCause>,
    /// Whether initial lifecycle observations remain pending at this boundary.
    #[serde(default, skip_serializing_if = "is_false")]
    pub initial_lifecycle_observations_pending: bool,
    /// Modeled node service states for Part 6 of `StateRootV0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_service_states: Vec<GuestTapeNodeServiceState>,
    /// Failed host-I/O continuations for Part 7 of `StateRootV0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_host_io: Vec<GuestTapeFailedHostIo>,
    /// Encoded selectable catalog plans for Part 8 of `StateRootV0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selectable_catalog_plans: Vec<GuestTapeSelectableCatalogPlan>,
    /// Optional 64-character lowercase hex digest of the fault runtime checkpoint identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_checkpoint_id_hex: Option<String>,
    /// Ordered recorded boundary controls for Part 10 of `StateRootV0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recorded_controls: Vec<GuestTapeRecordedControl>,
}

/// Summary and full-fidelity projection of one canonical [`SchedulerEventLogEntry`]
/// emitted during a quantum.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeEventRecord {
    /// Closed-catalog event kind name (for example `"evaluation_boundary"`).
    pub kind: String,
    /// Determinism class (`"causal"` or `"observational"`).
    pub class: String,
    /// Node associated with the event when node-local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Scheduler virtual-time coordinate in ticks.
    pub virtual_time: u64,
    /// Canonical payload body discriminator (for example `"diagnostic"`).
    pub body_kind: String,
    /// Stable human-readable detail tag extracted from the payload body.
    #[serde(default)]
    pub detail: String,
    /// Optional full-fidelity event source matching `DiffRun.lean::parseEventSource`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Value>,
    /// Optional verbosity level matching `DiffRun.lean::parseEventLevel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    /// Optional full-fidelity typed attributes matching `DiffRun.lean::parseEventAttrValue`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<Value>,
    /// Optional full-fidelity payload body matching `DiffRun.lean::parseEntryPayloadBody`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    /// Optional full-fidelity observable payload matching `WorldReducer.lean::parseObservablePayload`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observable: Option<Value>,
}

impl GuestTapeEventRecord {
    /// Projects one canonical [`SchedulerEventLogEntry`] into its tape record.
    #[must_use]
    pub fn from_scheduler_entry(entry: &SchedulerEventLogEntry) -> Self {
        let class = match entry.class() {
            SchedulerEventLogClass::Causal => "causal",
            SchedulerEventLogClass::Observational => "observational",
        };
        let node = entry
            .time()
            .stamp
            .node
            .as_ref()
            .map(|id| id.name.clone())
            .or_else(|| match entry.source() {
                EventSource::Node { node } | EventSource::Guest { node } => Some(node.name.clone()),
                EventSource::Engine
                | EventSource::Scenario { .. }
                | EventSource::Command { .. } => None,
            });
        let (body_kind, detail) = payload_body_summary(entry.payload());
        let source = Some(encode_event_source(entry.source()));
        let level = Some(String::from(event_level_str(entry.level())));
        let attributes = encode_event_attributes(entry.event_payload().attributes());
        let body = Some(encode_entry_payload_body(entry.payload()));
        let observable = match entry.payload() {
            SchedulerEventLogPayload::Observable(obs) => encode_observable_payload(obs),
            _ => None,
        };

        Self {
            kind: entry.event_payload().kind().to_owned(),
            class: class.to_owned(),
            node,
            virtual_time: entry.at().ticks,
            body_kind: body_kind.to_owned(),
            detail,
            source,
            level,
            attributes,
            body,
            observable,
        }
    }

    /// Reports whether this record represents a default quantum evaluation
    /// boundary entry matching `Reference/GuestTape.lean::isRecordedQuantumBoundary`.
    #[must_use]
    pub fn is_recorded_quantum_boundary(&self) -> bool {
        if self.kind != "evaluation_boundary" {
            return false;
        }
        match self.body.as_ref() {
            None => self.body_kind == "evaluation_boundary" && self.detail == "quantum",
            Some(body) => {
                let default_attrs = self.attributes.is_empty()
                    || matches!(
                        self.attributes.as_slice(),
                        [attr]
                            if attr.get("key").and_then(Value::as_str) == Some("boundary")
                                && attr.get("type").and_then(Value::as_str) == Some("string")
                                && attr.get("value").and_then(Value::as_str) == Some("quantum")
                    );
                let boundary_kind = body.get("kind").and_then(Value::as_str);
                let boundary = body.get("boundary").and_then(Value::as_str).unwrap_or("");
                boundary_kind == Some("evaluation_boundary")
                    && (boundary == "quantum" || boundary == "Quantum")
                    && default_attrs
            }
        }
    }

    /// Reconstructs one non-boundary recorded tape event into an authoritative
    /// [`SchedulerEventLogEntry`] at `(sequence, at)` matching
    /// `WorldReducer.applyGuestStep`.
    ///
    /// Returns `Ok(None)` for default quantum evaluation boundaries (which are
    /// appended once at the end of the step) and for `raw_material`-only
    /// scheduler-internal entries that have no typed replay constructor.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if the event kind is not
    /// in the closed event-kind catalog or any source, level, attribute, hex
    /// payload, or body field is malformed.
    pub fn to_proposed_scheduler_entry(
        &self,
        sequence: u64,
        at: VirtualTime,
    ) -> Result<Option<SchedulerEventLogEntry>, SchedulerError> {
        if self.is_recorded_quantum_boundary() {
            return Ok(None);
        }

        let source = match self.source.as_ref() {
            Some(value) => decode_event_source(value)?,
            None => EventSource::Engine,
        };
        let level = match self.level.as_deref() {
            Some(raw) => decode_event_level(raw)?,
            None => EventLevel::Info,
        };
        let attributes = decode_event_attributes(&self.attributes)?;
        let event_payload = EventPayload::new(self.kind.clone(), attributes);
        let class = crate::event_catalog::event_kind_catalog_class(event_payload.kind())
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!(
                    "guest tape event kind `{}` is not in the closed event-kind catalog",
                    self.kind
                ),
            })?;
        let Some(payload) = decode_entry_payload_body(self, level)? else {
            return Ok(None);
        };

        let event_time = match &payload {
            SchedulerEventLogPayload::Observable(
                ObservableEventPayload::ConsoleOutput { node, .. }
                | ObservableEventPayload::NodeState { node, .. },
            ) => EventLogTime {
                virtual_time: at,
                stamp: crate::scheduler::EventLogTickStamp {
                    node: Some(node.clone()),
                    tick: crate::SimInstant { ticks: at.ticks },
                    retired: None,
                },
            },
            _ => EventLogTime::from_virtual_time(at),
        };

        Ok(Some(scheduler_event_log_entry_with_material(
            sequence,
            event_time,
            source,
            level,
            class,
            event_payload,
            payload,
        )))
    }
}

/// Expected cryptographic digest checkpoint at a quantum boundary or run end.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeExpectedCheckpoint {
    /// Optional monotonic scheduler frontier virtual time in ticks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontier_ticks: Option<u64>,
    /// Hex-encoded rolling `EventLogOffset` prefix hash after applying this step.
    pub offset_prefix_hex: String,
    /// Optional cumulative `CRUCIBLE-ELOGSEG` v6 byte length in `EventLogOffset`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset_bytes: Option<u64>,
    /// Optional cumulative dense event count in `EventLogOffset`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset_events: Option<u64>,
    /// Hex-encoded O(1) `RunJournal` `EntryPrefixDigest`.
    pub entry_prefix_digest_hex: String,
    /// Optional dense entry count covered by `EntryPrefixDigest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_prefix_count: Option<u64>,
    /// Hex-encoded O(1) `RunJournal` `CausalPrefixDigest`.
    pub causal_prefix_digest_hex: String,
    /// Optional causal entry count covered by `CausalPrefixDigest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_prefix_count: Option<u64>,
    /// Optional hex-encoded `CRUCIBLE-ELOGSEG` v6 binary segment bytes for this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elogseg_hex: Option<String>,
    /// Optional hex-encoded `RunJournal` `SegmentChainDigest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_chain_digest_hex: Option<String>,
    /// Optional hex-encoded cross-tier `StateRootV0` digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root_v0_hex: Option<String>,
}

/// One recorded scheduler quantum and its guest-boundary inputs and digests.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeStepRecord {
    /// Zero-based scheduler quantum index committed by this step.
    pub quantum_index: u64,
    /// Identifier of the VM node that executed this RUN.
    pub node_id: String,
    /// Monotone scheduler ceiling publication sequence for this RUN.
    pub run_seq: u64,
    /// Node instruction counter before the RUN began.
    pub before_icount: u64,
    /// Scheduler-published `max_advance_icount` ceiling for the RUN.
    pub published_ceiling_icount: u64,
    /// Actual instruction counter reached when the RUN returned.
    pub reached_icount: u64,
    /// Authenticated physical stop classification for the RUN.
    pub physical_stop: GuestTapePhysicalStop,
    /// Guest network frames transmitted during this RUN.
    #[serde(default)]
    pub tx_frames: Vec<GuestTapeTxFrame>,
    /// Guest block-device operations executed during this RUN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_ops: Vec<GuestTapeBlockOp>,
    /// Guest 9P2000.L filesystem operations executed during this RUN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ninep_ops: Vec<GuestTapeNinepOp>,
    /// Canonical `EventLog` entries committed by this quantum.
    #[serde(default)]
    pub events: Vec<GuestTapeEventRecord>,
    /// Closed-catalog fault effects applied during this quantum.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_effects: Vec<GuestTapeFaultEffect>,
    /// Optional lowercase hexadecimal encoding of console bytes observed during this RUN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_hex: Option<String>,
    /// Optional UTF-8 string encoding of console bytes observed during this RUN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_utf8: Option<String>,
    /// Optional per-step lowercase hexadecimal override for canonical scheduler continuation bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduler_bytes_hex: Option<String>,
    /// Optional per-step `StateRootV0` world configuration override taking effect from this step onward.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root_override: Option<GuestTapeStateRootConfig>,
    /// Expected post-step cryptographic digests and encoded segment bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_checkpoint: Option<GuestTapeExpectedCheckpoint>,
}

/// Complete `crucible.guest-tape.v1` recording for differential verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTape {
    /// Wire schema identifier; always [`GUEST_TAPE_SCHEMA_VERSION`].
    pub schema: String,
    /// Scenario genesis header (seed, nodes, lookahead edges, links, and devices).
    pub header: GuestTapeHeader,
    /// Optional auxiliary `StateRootV0` world configuration for cross-tier verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root_config: Option<GuestTapeStateRootConfig>,
    /// Ordered sequence of committed per-quantum step records.
    #[serde(default)]
    pub steps: Vec<GuestTapeStepRecord>,
    /// Optional expected final run digests after all steps complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_final: Option<GuestTapeExpectedCheckpoint>,
}

impl GuestTape {
    /// Creates a new [`GuestTape`] tagged with [`GUEST_TAPE_SCHEMA_VERSION`].
    #[must_use]
    pub fn new(
        header: GuestTapeHeader,
        steps: Vec<GuestTapeStepRecord>,
        expected_final: Option<GuestTapeExpectedCheckpoint>,
    ) -> Self {
        Self {
            schema: String::from(GUEST_TAPE_SCHEMA_VERSION),
            header,
            state_root_config: None,
            steps,
            expected_final,
        }
    }

    /// Attaches auxiliary [`GuestTapeStateRootConfig`] context to this tape.
    #[must_use]
    pub fn with_state_root_config(mut self, config: GuestTapeStateRootConfig) -> Self {
        self.state_root_config = Some(config);
        self
    }

    /// Serializes this tape as canonical pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserializes a [`GuestTape`] from a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if the JSON does not conform to the tape schema.
    pub fn from_json_str(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serializes and writes this tape to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`GuestTapeError::Serialize`] if JSON encoding fails or
    /// [`GuestTapeError::Io`] if writing the file fails.
    pub fn write_to_path(&self, path: impl AsRef<Path>) -> Result<(), GuestTapeError> {
        let mut json = self.to_json_string()?;
        json.push('\n');
        std::fs::write(path, json)?;
        Ok(())
    }
}

/// Infallible observer sink receiving per-quantum [`GuestTapeStepRecord`] values.
///
/// Sinks sit strictly at the observation edge: [`Self::record_step`] returns
/// `()` so recording can never alter simulation control flow, state, or
/// cryptographic digests.
pub trait GuestTapeSink: Send + Sync {
    /// Records one committed guest-boundary step.
    fn record_step(&self, step: GuestTapeStepRecord);
}

/// Zero-cost no-op [`GuestTapeSink`] that discards every recorded step.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NoopGuestTapeSink;

impl GuestTapeSink for NoopGuestTapeSink {
    fn record_step(&self, _step: GuestTapeStepRecord) {}
}

/// In-memory [`GuestTapeSink`] collecting recorded steps into a [`GuestTape`].
///
/// Safe to share across threads via `Arc<VecGuestTapeSink>` and recovers
/// transparently from poisoned locks so observer failures never perturb the
/// simulation.
#[derive(Debug, Default)]
pub struct VecGuestTapeSink {
    header: Mutex<GuestTapeHeader>,
    steps: Mutex<Vec<GuestTapeStepRecord>>,
    expected_final: Mutex<Option<GuestTapeExpectedCheckpoint>>,
}

impl VecGuestTapeSink {
    /// Creates an empty in-memory collector initialized with `header`.
    #[must_use]
    pub fn new(header: GuestTapeHeader) -> Self {
        Self {
            header: Mutex::new(header),
            steps: Mutex::new(Vec::new()),
            expected_final: Mutex::new(None),
        }
    }

    /// Creates an empty in-memory collector with a default header.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Replaces the stored [`GuestTapeHeader`].
    pub fn set_header(&self, header: GuestTapeHeader) {
        let mut guard = self.header.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = header;
    }

    /// Sets or clears the explicit `expected_final` checkpoint for built tapes.
    pub fn set_expected_final(&self, expected_final: Option<GuestTapeExpectedCheckpoint>) {
        let mut guard = self
            .expected_final
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = expected_final;
    }

    /// Returns a cloned snapshot of all recorded steps in commit order.
    #[must_use]
    pub fn snapshot_steps(&self) -> Vec<GuestTapeStepRecord> {
        let guard = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }

    /// Drains and returns all recorded steps in commit order.
    #[must_use]
    pub fn drain_steps(&self) -> Vec<GuestTapeStepRecord> {
        let mut guard = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }

    /// Returns the number of recorded steps currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }

    /// Reports whether no steps are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all buffered steps.
    pub fn clear(&self) {
        let mut guard = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }

    /// Builds a complete [`GuestTape`] from the current header, steps, and final
    /// checkpoint.
    ///
    /// When no explicit `expected_final` has been set via
    /// [`Self::set_expected_final`], the final digests are projected from the
    /// last recorded step's `expected_checkpoint` (omitting per-step
    /// `elogseg_hex`).
    #[must_use]
    pub fn build_tape(&self) -> GuestTape {
        let header = self
            .header
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let steps = self.snapshot_steps();
        let explicit_final = self
            .expected_final
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let expected_final = explicit_final.or_else(|| {
            steps
                .last()
                .and_then(|step| step.expected_checkpoint.clone())
                .map(|mut checkpoint| {
                    checkpoint.elogseg_hex = None;
                    checkpoint
                })
        });
        GuestTape::new(header, steps, expected_final)
    }

    /// Builds a complete [`GuestTape`] overriding `expected_final`.
    #[must_use]
    pub fn build_tape_with_final(
        &self,
        expected_final: Option<GuestTapeExpectedCheckpoint>,
    ) -> GuestTape {
        let header = self
            .header
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let steps = self.snapshot_steps();
        GuestTape::new(header, steps, expected_final)
    }
}

impl GuestTapeSink for VecGuestTapeSink {
    fn record_step(&self, step: GuestTapeStepRecord) {
        let mut guard = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(step);
    }
}

/// High-level convenience recorder wrapping a shared [`VecGuestTapeSink`].
///
/// Attach [`Self::sink`] to [`crate::SingleScheduler::with_guest_tape_sink`],
/// run the scheduler to completion, and export the recorded [`GuestTape`] via
/// [`Self::snapshot_tape`] or [`Self::write_to_path`].
#[derive(Clone, Debug, Default)]
pub struct GuestTapeRecorder {
    sink: Arc<VecGuestTapeSink>,
}

impl GuestTapeRecorder {
    /// Creates a new recorder initialized with `header`.
    #[must_use]
    pub fn new(header: GuestTapeHeader) -> Self {
        Self {
            sink: Arc::new(VecGuestTapeSink::new(header)),
        }
    }

    /// Returns the underlying [`GuestTapeSink`] handle for scheduler attachment.
    #[must_use]
    pub fn sink(&self) -> Arc<dyn GuestTapeSink> {
        Arc::clone(&self.sink) as Arc<dyn GuestTapeSink>
    }

    /// Returns a reference to the backing [`VecGuestTapeSink`].
    #[must_use]
    pub fn vec_sink(&self) -> &Arc<VecGuestTapeSink> {
        &self.sink
    }

    /// Snapshots the recorded [`GuestTape`] without clearing buffered steps.
    #[must_use]
    pub fn snapshot_tape(&self) -> GuestTape {
        self.sink.build_tape()
    }

    /// Snapshots and writes the recorded [`GuestTape`] to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`GuestTapeError`] if serialization or file output fails.
    pub fn write_to_path(&self, path: impl AsRef<Path>) -> Result<(), GuestTapeError> {
        self.snapshot_tape().write_to_path(path)
    }
}

/// Cloneable, panic-isolated slot holding an optional [`GuestTapeSink`].
///
/// Matches [`crate::formal_trace::FormalSinkSlot`] discipline:
/// - Default is `None` (no observer attached).
/// - [`Self::record_step`] returns immediately with zero allocation when `None`.
/// - Observer panics are caught with `catch_unwind` and never escape.
/// - [`PartialEq`] and [`Eq`] intentionally ignore the attached observer so
///   comparing engine states with or without a recorder attached is invariant.
#[derive(Clone, Default)]
pub struct GuestTapeSlot {
    sink: Option<Arc<dyn GuestTapeSink>>,
}

impl fmt::Debug for GuestTapeSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.sink {
            Some(_) => f.write_str("GuestTapeSlot(Some(<sink>))"),
            None => f.write_str("GuestTapeSlot(None)"),
        }
    }
}

impl PartialEq for GuestTapeSlot {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for GuestTapeSlot {}

impl GuestTapeSlot {
    /// Creates an empty slot with no attached guest-tape sink.
    #[must_use]
    pub const fn none() -> Self {
        Self { sink: None }
    }

    /// Creates a slot populated with `sink`.
    #[must_use]
    pub fn new(sink: Arc<dyn GuestTapeSink>) -> Self {
        Self { sink: Some(sink) }
    }

    /// Replaces or clears the attached guest-tape sink.
    pub fn set(&mut self, sink: Option<Arc<dyn GuestTapeSink>>) {
        self.sink = sink;
    }

    /// Returns a cloned handle to the attached sink, if any.
    #[must_use]
    pub fn cloned_sink(&self) -> Option<Arc<dyn GuestTapeSink>> {
        self.sink.as_ref().map(Arc::clone)
    }

    /// Reports whether a guest-tape sink is currently attached.
    #[inline]
    #[must_use]
    pub const fn is_attached(&self) -> bool {
        self.sink.is_some()
    }

    /// Lazily constructs and records one [`GuestTapeStepRecord`] when a sink is
    /// attached, isolating any panic via `catch_unwind`.
    #[inline]
    pub fn record_step(&self, make: impl FnOnce() -> GuestTapeStepRecord) {
        let Some(sink) = &self.sink else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let step = make();
            sink.record_step(step);
        }));
    }
}

/// Encodes `bytes` as lowercase hexadecimal without external dependencies.
#[must_use]
pub fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Canonical domain separator for `WorldState.blocks` overlay commitments
/// appended to `canonical_world_scheduler_bytes_for_tape_with_blocks`, matching
/// `Crucible.Engine.StateRootV0.WORLD_BLOCKS_SUMMARY_DOMAIN` byte-for-byte.
pub const WORLD_BLOCKS_SUMMARY_DOMAIN: &[u8] = b"crucible.world-blocks.v1\0";

/// Canonical deterministic commitment inputs for one modeled block device,
/// matching `Crucible.Engine.StateRootV0.encodeWorldBlockOverlaySummary`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuestTapeBlockOverlayCommitment {
    /// Canonical block device identifier (`device_id`).
    pub device_id: String,
    /// Base disk image length in bytes.
    pub base_len: u64,
    /// BLAKE3-256 content hash of the immutable base image.
    pub base_hash: [u8; 32],
    /// Dirty durable 4 KiB `CowOverlay` pages `(page_base, blake3(page))` in
    /// ascending page-base order.
    pub dirty_page_hashes: Vec<(u64, [u8; 32])>,
    /// Unpersisted controller/volatile/media-queue fragments
    /// `(sequence, offset, blake3(bytes))` in ascending sequence order.
    pub unpersisted_fragments: Vec<(u64, u64, [u8; 32])>,
}

/// Zero-overhead observer staging buffer for per-quantum storage operations.
///
/// Mirrors [`GuestTapeSlot`] equality semantics: [`PartialEq`] and [`Eq`] always
/// return `true` so comparing scheduler states with or without guest-tape
/// recording attached remains invariant.
#[derive(Clone, Debug, Default)]
pub(crate) struct GuestTapeStorageBuffer {
    inner: Option<Box<(Vec<GuestTapeBlockOp>, Vec<GuestTapeNinepOp>)>>,
}

impl PartialEq for GuestTapeStorageBuffer {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for GuestTapeStorageBuffer {}

impl GuestTapeStorageBuffer {
    /// Creates an empty staging buffer with zero heap allocation.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self { inner: None }
    }

    /// Appends one observed block operation to the current quantum buffer.
    pub(crate) fn push_block_op(&mut self, op: GuestTapeBlockOp) {
        self.inner
            .get_or_insert_with(|| Box::new((Vec::new(), Vec::new())))
            .0
            .push(op);
    }

    /// Appends one observed 9P2000.L operation to the current quantum buffer.
    pub(crate) fn push_ninep_op(&mut self, op: GuestTapeNinepOp) {
        self.inner
            .get_or_insert_with(|| Box::new((Vec::new(), Vec::new())))
            .1
            .push(op);
    }

    /// Drains all staged storage operations for the completed quantum.
    pub(crate) fn drain(&mut self) -> (Vec<GuestTapeBlockOp>, Vec<GuestTapeNinepOp>) {
        match self.inner.take() {
            Some(boxed) => *boxed,
            None => (Vec::new(), Vec::new()),
        }
    }

    /// Clears any staged operations without retaining capacity when recording is disabled.
    pub(crate) fn clear(&mut self) {
        self.inner = None;
    }
}

/// Encodes the canonical deterministic block-overlay commitment bytes matching
/// `Crucible.Engine.StateRootV0.encodeWorldBlockOverlaySummary` byte-for-byte.
///
/// Devices are sorted and deduplicated by `device_id` in lexicographic UTF-8
/// byte order (last entry wins on duplicate key, matching Lean's `sortUniqueBy`).
#[must_use]
pub fn encode_world_block_overlay_summary(blocks: &[GuestTapeBlockOverlayCommitment]) -> Vec<u8> {
    let mut sorted = BTreeMap::new();
    for block in blocks {
        sorted.insert(block.device_id.as_str(), block);
    }

    let mut bytes = Vec::with_capacity(WORLD_BLOCKS_SUMMARY_DOMAIN.len() + 8 + sorted.len() * 64);
    bytes.extend_from_slice(WORLD_BLOCKS_SUMMARY_DOMAIN);
    let dev_count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
    bytes.extend_from_slice(&dev_count.to_be_bytes());
    for (device_id, block) in sorted {
        let id_bytes = device_id.as_bytes();
        let id_len = u64::try_from(id_bytes.len()).unwrap_or(u64::MAX);
        bytes.extend_from_slice(&id_len.to_be_bytes());
        bytes.extend_from_slice(id_bytes);
        bytes.extend_from_slice(&block.base_len.to_be_bytes());
        bytes.extend_from_slice(&block.base_hash);
        let dirty_count = u64::try_from(block.dirty_page_hashes.len()).unwrap_or(u64::MAX);
        bytes.extend_from_slice(&dirty_count.to_be_bytes());
        for &(page_base, digest) in &block.dirty_page_hashes {
            bytes.extend_from_slice(&page_base.to_be_bytes());
            bytes.extend_from_slice(&digest);
        }
        let unpersisted_count =
            u64::try_from(block.unpersisted_fragments.len()).unwrap_or(u64::MAX);
        bytes.extend_from_slice(&unpersisted_count.to_be_bytes());
        for &(seq, offset, digest) in &block.unpersisted_fragments {
            bytes.extend_from_slice(&seq.to_be_bytes());
            bytes.extend_from_slice(&offset.to_be_bytes());
            bytes.extend_from_slice(&digest);
        }
    }
    bytes
}

/// Encodes the canonical deterministic fallback scheduler continuation bytes
/// matching `Crucible.Engine.StateRootV0.canonicalWorldSchedulerBytes` byte-for-byte
/// for a scheduler-only world (no modeled block devices).
///
/// Nodes are sorted and deduplicated by `node_id` in lexicographic UTF-8 order.
/// Each node contributes `len_prefixed_be(node_id) || u64be(initial_icount)
/// || u64be(ticks_per_instruction) || u8(activity_tag)` where `runnable = 1`,
/// `idle = 2`, `halted = 3`, and `done = 4`.
#[must_use]
pub fn canonical_world_scheduler_bytes_for_tape(
    quanta: u64,
    frontier_ticks: u64,
    nodes: &[GuestTapeNodeInit],
) -> Vec<u8> {
    canonical_world_scheduler_bytes_for_tape_with_blocks(quanta, frontier_ticks, nodes, &[])
}

/// Encodes the canonical deterministic fallback scheduler continuation bytes
/// matching `Crucible.Engine.StateRootV0.canonicalWorldSchedulerBytes` byte-for-byte,
/// appending [`encode_world_block_overlay_summary`] when `blocks` is non-empty.
#[must_use]
pub fn canonical_world_scheduler_bytes_for_tape_with_blocks(
    quanta: u64,
    frontier_ticks: u64,
    nodes: &[GuestTapeNodeInit],
    blocks: &[GuestTapeBlockOverlayCommitment],
) -> Vec<u8> {
    let mut sorted = BTreeMap::new();
    for node in nodes {
        sorted.entry(node.node_id.as_str()).or_insert(node);
    }

    let mut bytes = Vec::with_capacity(24 + sorted.len().saturating_mul(32));
    bytes.extend_from_slice(&quanta.to_be_bytes());
    bytes.extend_from_slice(&frontier_ticks.to_be_bytes());
    let count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
    bytes.extend_from_slice(&count.to_be_bytes());
    for (node_id, node) in sorted {
        let name_bytes = node_id.as_bytes();
        let name_len = u64::try_from(name_bytes.len()).unwrap_or(u64::MAX);
        bytes.extend_from_slice(&name_len.to_be_bytes());
        bytes.extend_from_slice(name_bytes);
        bytes.extend_from_slice(&node.initial_icount.to_be_bytes());
        bytes.extend_from_slice(&node.ticks_per_instruction.to_be_bytes());
        bytes.push(node_activity_wire_tag(node.activity.as_deref()));
    }
    if !blocks.is_empty() {
        bytes.extend_from_slice(&encode_world_block_overlay_summary(blocks));
    }
    bytes
}

fn node_activity_wire_tag(activity: Option<&str>) -> u8 {
    match activity {
        Some("idle") => 2,
        Some("halted") => 3,
        Some("done") => 4,
        _ => 1,
    }
}

fn event_level_str(level: EventLevel) -> &'static str {
    match level {
        EventLevel::Trace => "trace",
        EventLevel::Debug => "debug",
        EventLevel::Info => "info",
        EventLevel::Warn => "warn",
        EventLevel::Error => "error",
    }
}

fn node_lifecycle_str(state: NodeLifecycle) -> &'static str {
    match state {
        NodeLifecycle::Started => "started",
        NodeLifecycle::Crashed => "crashed",
        NodeLifecycle::Hung => "hung",
        NodeLifecycle::Exited => "exited",
    }
}

fn assertion_phase_str(phase: AssertionPhase) -> &'static str {
    match phase {
        AssertionPhase::Satisfied => "satisfied",
        AssertionPhase::Violated => "violated",
    }
}

fn io_event_kind_str(kind: IoEventKind) -> &'static str {
    match kind {
        IoEventKind::Any => "any",
        IoEventKind::BlockRead => "block_read",
        IoEventKind::BlockWrite => "block_write",
        IoEventKind::Fsync => "fsync",
        IoEventKind::NineP => "ninep",
        IoEventKind::Network => "network",
    }
}

fn guest_assertion_kind_str(kind: GuestAssertionKind) -> &'static str {
    match kind {
        GuestAssertionKind::Always => "always",
        GuestAssertionKind::Sometimes => "sometimes",
        GuestAssertionKind::Reachable => "reachable",
        GuestAssertionKind::Unreachable => "unreachable",
    }
}

fn encode_event_source(source: &EventSource) -> Value {
    match source {
        EventSource::Engine => json!({ "kind": "engine" }),
        EventSource::Scenario { event } => json!({ "kind": "scenario", "event": event.name }),
        EventSource::Node { node } => json!({ "kind": "node", "node": node.name }),
        EventSource::Guest { node } => json!({ "kind": "guest", "node": node.name }),
        EventSource::Command { command_id } => {
            json!({ "kind": "command", "command_id": command_id })
        }
    }
}

fn encode_event_attribute(key: &str, value: &EventAttributeValue) -> Value {
    match value {
        EventAttributeValue::Bool(v) => json!({ "key": key, "type": "bool", "value": v }),
        EventAttributeValue::U64(v) => json!({ "key": key, "type": "u64", "value": v }),
        EventAttributeValue::U128(v) => match u64::try_from(*v) {
            Ok(narrow) => json!({ "key": key, "type": "u128", "value": narrow }),
            Err(_) => json!({ "key": key, "type": "u128", "value": v.to_string() }),
        },
        EventAttributeValue::String(v) => json!({ "key": key, "type": "string", "value": v }),
        EventAttributeValue::Bytes(v) => {
            json!({ "key": key, "type": "bytes", "hex": encode_lower_hex(v) })
        }
        EventAttributeValue::Node(v) => json!({ "key": key, "type": "node", "value": v.name }),
        EventAttributeValue::Event(v) => json!({ "key": key, "type": "event", "value": v.name }),
        EventAttributeValue::VirtualTime(v) => {
            json!({ "key": key, "type": "virtual_time", "value": v.ticks })
        }
        EventAttributeValue::Icount(v) => {
            json!({ "key": key, "type": "icount", "value": v.retired })
        }
        EventAttributeValue::Level(v) => {
            json!({ "key": key, "type": "level", "value": event_level_str(*v) })
        }
    }
}

fn encode_event_attributes(attributes: &BTreeMap<String, EventAttributeValue>) -> Vec<Value> {
    attributes
        .iter()
        .map(|(key, value)| encode_event_attribute(key, value))
        .collect()
}

fn encode_entry_payload_body(payload: &SchedulerEventLogPayload) -> Value {
    match payload {
        SchedulerEventLogPayload::EvaluationBoundary(kind) => {
            let boundary = match kind {
                SchedulerEvaluationBoundaryKind::Quantum => "quantum",
                SchedulerEvaluationBoundaryKind::Rendezvous => "rendezvous",
            };
            json!({ "kind": "evaluation_boundary", "boundary": boundary })
        }
        SchedulerEventLogPayload::Diagnostic(diagnostic) => json!({
            "kind": "diagnostic",
            "name": diagnostic.name,
            "level": event_level_str(diagnostic.level),
            "details": encode_event_attributes(&diagnostic.details),
        }),
        SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput {
            node,
            bytes,
        }) => json!({
            "kind": "observable_console_output",
            "node": node.name,
            "hex": encode_lower_hex(bytes),
        }),
        SchedulerEventLogPayload::Observable(ObservableEventPayload::NodeState { node, state }) => {
            json!({
                "kind": "observable_node_state",
                "node": node.name,
                "state": node_lifecycle_str(*state),
            })
        }
        SchedulerEventLogPayload::Observable(ObservableEventPayload::AssertionStateChanged {
            name,
            state,
        }) => json!({
            "kind": "observable_assertion_state_changed",
            "name": name.name,
            "state": assertion_phase_str(*state),
        }),
        other => {
            let (tag, lines) = scheduler_event_log_payload_raw_material(other);
            json!({ "kind": "raw_material", "tag": tag, "lines": lines })
        }
    }
}

fn encode_observable_payload(observable: &ObservableEventPayload) -> Option<Value> {
    match observable {
        ObservableEventPayload::NetworkDelivered { link, payload } => {
            let mut obj = Map::new();
            obj.insert(
                String::from("kind"),
                Value::String(String::from("network_delivered")),
            );
            if let Some(link) = link {
                obj.insert(String::from("link"), Value::String(link.name.clone()));
            }
            obj.insert(
                String::from("payload_hex"),
                Value::String(encode_lower_hex(payload)),
            );
            Some(Value::Object(obj))
        }
        ObservableEventPayload::ConsoleOutput { node, bytes } => Some(json!({
            "kind": "console_output",
            "node": node.name,
            "bytes_hex": encode_lower_hex(bytes),
        })),
        ObservableEventPayload::CoverageBlock {
            execution_icount,
            node,
            guest_pc,
            block_len,
        } => Some(json!({
            "kind": "coverage_block",
            "icount": execution_icount.retired,
            "node": node.name,
            "guest_pc": guest_pc,
            "block_len": block_len,
        })),
        ObservableEventPayload::CoverageMarker {
            retired_icount,
            node,
            marker,
        } => Some(json!({
            "kind": "coverage_marker",
            "icount": retired_icount.retired,
            "node": node.name,
            "marker": marker.name,
        })),
        ObservableEventPayload::MemorySample {
            sample_icount,
            node,
            place,
            value,
        } => {
            let encoded_place = match place {
                ResolvedMemPlace::PhysicalAddress { address, bytes } => json!({
                    "kind": "physical_address",
                    "address": address,
                    "width_bytes": bytes,
                }),
                ResolvedMemPlace::Register { name, bytes } => json!({
                    "kind": "register",
                    "name": name,
                    "width_bytes": bytes,
                }),
                ResolvedMemPlace::VirtualAddress { .. } => return None,
            };
            Some(json!({
                "kind": "memory_sample",
                "icount": sample_icount.retired,
                "node": node.name,
                "place": encoded_place,
                "value": value,
            }))
        }
        ObservableEventPayload::IoCompletion {
            node,
            kind,
            payload,
        } => Some(json!({
            "kind": "io_completion",
            "node": node.name,
            "io_kind": io_event_kind_str(*kind),
            "payload_hex": encode_lower_hex(payload),
        })),
        ObservableEventPayload::NodeState { node, state } => Some(json!({
            "kind": "node_state",
            "node": node.name,
            "state": node_lifecycle_str(*state),
        })),
        ObservableEventPayload::AssertionStateChanged { name, state } => Some(json!({
            "kind": "assertion_state_changed",
            "name": name.name,
            "state": assertion_phase_str(*state),
        })),
        ObservableEventPayload::GuestMarker {
            retired_icount,
            node,
            marker,
        } => Some(json!({
            "kind": "guest_marker",
            "icount": retired_icount.retired,
            "node": node.name,
            "marker": marker.name,
        })),
        ObservableEventPayload::GuestSemanticMarker {
            retired_icount,
            node,
            marker,
            instance,
            ..
        } => Some(json!({
            "kind": "guest_semantic_marker",
            "icount": retired_icount.retired,
            "node": node.name,
            "marker": marker,
            "instance_key": instance,
        })),
        ObservableEventPayload::GuestAssertionMarker {
            retired_icount,
            node,
            marker,
        } => Some(json!({
            "kind": "guest_assertion_marker",
            "icount": retired_icount.retired,
            "node": node.name,
            "id": marker.id.name,
            "message": marker.message,
            "assertion_kind": guest_assertion_kind_str(marker.kind),
            "condition": marker.condition,
            "must_hit": marker.must_hit,
            "location": marker.location,
        })),
        ObservableEventPayload::AssertionProximity { .. }
        | ObservableEventPayload::AssertionEvaluated { .. }
        | ObservableEventPayload::GuestMeasurement { .. } => None,
    }
}

fn boundary_violation(message: impl Into<String>) -> SchedulerError {
    SchedulerError::BoundaryViolation {
        message: message.into(),
    }
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_bytes(hex: &str, field: &str) -> Result<Vec<u8>, SchedulerError> {
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(boundary_violation(format!(
            "invalid odd-length hex in `{field}`"
        )));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let (Some(hi), Some(lo)) = (decode_hex_nibble(pair[0]), decode_hex_nibble(pair[1])) else {
            return Err(boundary_violation(format!("invalid hex byte in `{field}`")));
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_bytes_or_utf8(
    obj: &Value,
    hex_key: &str,
    utf8_key: &str,
) -> Result<Vec<u8>, SchedulerError> {
    if let Some(hex) = obj.get(hex_key).and_then(Value::as_str) {
        return decode_hex_bytes(hex, hex_key);
    }
    if let Some(utf8) = obj.get(utf8_key).and_then(Value::as_str) {
        return Ok(utf8.as_bytes().to_vec());
    }
    Ok(Vec::new())
}

fn decode_event_level(raw: &str) -> Result<EventLevel, SchedulerError> {
    match raw {
        "trace" | "Trace" => Ok(EventLevel::Trace),
        "debug" | "Debug" => Ok(EventLevel::Debug),
        "info" | "Info" => Ok(EventLevel::Info),
        "warn" | "Warn" => Ok(EventLevel::Warn),
        "error" | "Error" => Ok(EventLevel::Error),
        other => Err(boundary_violation(format!(
            "unknown guest tape EventLevel `{other}`"
        ))),
    }
}

fn decode_node_lifecycle(raw: &str) -> Result<NodeLifecycle, SchedulerError> {
    match raw {
        "started" | "Started" => Ok(NodeLifecycle::Started),
        "crashed" | "Crashed" => Ok(NodeLifecycle::Crashed),
        "hung" | "Hung" => Ok(NodeLifecycle::Hung),
        "exited" | "Exited" => Ok(NodeLifecycle::Exited),
        other => Err(boundary_violation(format!(
            "unknown guest tape NodeLifecycle `{other}`"
        ))),
    }
}

fn decode_assertion_phase(raw: &str) -> Result<AssertionPhase, SchedulerError> {
    match raw {
        "satisfied" | "Satisfied" => Ok(AssertionPhase::Satisfied),
        "violated" | "Violated" => Ok(AssertionPhase::Violated),
        other => Err(boundary_violation(format!(
            "unknown guest tape AssertionPhase `{other}`"
        ))),
    }
}

fn decode_event_source(value: &Value) -> Result<EventSource, SchedulerError> {
    let kind = value
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("engine");
    match kind {
        "engine" => Ok(EventSource::Engine),
        "scenario" => {
            let name = value
                .get("event")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("scenario event source missing `event`"))?;
            Ok(EventSource::Scenario {
                event: EventId {
                    name: name.to_owned(),
                },
            })
        }
        "node" => {
            let name = value
                .get("node")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("node event source missing `node`"))?;
            Ok(EventSource::Node {
                node: NodeId {
                    name: name.to_owned(),
                },
            })
        }
        "guest" => {
            let name = value
                .get("node")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("guest event source missing `node`"))?;
            Ok(EventSource::Guest {
                node: NodeId {
                    name: name.to_owned(),
                },
            })
        }
        "command" => {
            let command_id = value.get("command_id").and_then(Value::as_u64).unwrap_or(0);
            Ok(EventSource::Command { command_id })
        }
        other => Err(boundary_violation(format!(
            "unknown guest tape EventSource kind `{other}`"
        ))),
    }
}

fn decode_event_attribute_value(value: &Value) -> Result<EventAttributeValue, SchedulerError> {
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| boundary_violation("guest tape event attribute missing `type`"))?;
    match kind {
        "bool" => Ok(EventAttributeValue::Bool(
            value.get("value").and_then(Value::as_bool).unwrap_or(false),
        )),
        "u64" => Ok(EventAttributeValue::U64(
            value.get("value").and_then(Value::as_u64).unwrap_or(0),
        )),
        "u128" => {
            let parsed = if let Some(n) = value.get("value").and_then(Value::as_u64) {
                u128::from(n)
            } else if let Some(s) = value.get("value").and_then(Value::as_str) {
                s.parse::<u128>()
                    .map_err(|_| boundary_violation("invalid u128 attribute string"))?
            } else {
                0
            };
            Ok(EventAttributeValue::U128(parsed))
        }
        "string" => {
            let s = value
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("string attribute missing `value`"))?;
            Ok(EventAttributeValue::String(s.to_owned()))
        }
        "bytes" => Ok(EventAttributeValue::Bytes(decode_bytes_or_utf8(
            value, "hex", "utf8",
        )?)),
        "node" => {
            let s = value
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("node attribute missing `value`"))?;
            Ok(EventAttributeValue::Node(NodeId { name: s.to_owned() }))
        }
        "event" => {
            let s = value
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("event attribute missing `value`"))?;
            Ok(EventAttributeValue::Event(EventId { name: s.to_owned() }))
        }
        "virtual_time" => Ok(EventAttributeValue::VirtualTime(VirtualTime {
            ticks: value.get("value").and_then(Value::as_u64).unwrap_or(0),
        })),
        "icount" => Ok(EventAttributeValue::Icount(Icount {
            retired: value.get("value").and_then(Value::as_u64).unwrap_or(0),
        })),
        "level" => {
            let s = value
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("level attribute missing `value`"))?;
            Ok(EventAttributeValue::Level(decode_event_level(s)?))
        }
        other => Err(boundary_violation(format!(
            "unknown guest tape EventAttributeValue type `{other}`"
        ))),
    }
}

fn decode_event_attributes(
    items: &[Value],
) -> Result<BTreeMap<String, EventAttributeValue>, SchedulerError> {
    let mut attributes = BTreeMap::new();
    for item in items {
        let key = item
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| boundary_violation("guest tape event attribute missing `key`"))?;
        let value = decode_event_attribute_value(item)?;
        attributes.insert(key.to_owned(), value);
    }
    Ok(attributes)
}

fn decode_entry_payload_body(
    record: &GuestTapeEventRecord,
    default_level: EventLevel,
) -> Result<Option<SchedulerEventLogPayload>, SchedulerError> {
    let Some(body) = record.body.as_ref() else {
        return match record.body_kind.as_str() {
            "diagnostic" => Ok(Some(SchedulerEventLogPayload::Diagnostic(
                EventDiagnosticPayload::new(record.detail.clone(), default_level, BTreeMap::new()),
            ))),
            "evaluation_boundary" => {
                let boundary = match record.detail.as_str() {
                    "rendezvous" | "Rendezvous" => SchedulerEvaluationBoundaryKind::Rendezvous,
                    _ => SchedulerEvaluationBoundaryKind::Quantum,
                };
                Ok(Some(SchedulerEventLogPayload::EvaluationBoundary(boundary)))
            }
            _ => Ok(None),
        };
    };

    let kind = body
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("evaluation_boundary");
    match kind {
        "evaluation_boundary" => {
            let boundary = match body
                .get("boundary")
                .and_then(Value::as_str)
                .unwrap_or("quantum")
            {
                "quantum" | "Quantum" => SchedulerEvaluationBoundaryKind::Quantum,
                "rendezvous" | "Rendezvous" => SchedulerEvaluationBoundaryKind::Rendezvous,
                other => {
                    return Err(boundary_violation(format!(
                        "unknown guest tape EvaluationBoundaryKind `{other}`"
                    )));
                }
            };
            Ok(Some(SchedulerEventLogPayload::EvaluationBoundary(boundary)))
        }
        "diagnostic" => {
            let name = body
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("diagnostic body missing `name`"))?;
            let level = match body.get("level").and_then(Value::as_str) {
                Some(raw) => decode_event_level(raw)?,
                None => default_level,
            };
            let detail_items = body
                .get("details")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            let details = decode_event_attributes(detail_items)?;
            Ok(Some(SchedulerEventLogPayload::Diagnostic(
                EventDiagnosticPayload::new(name.to_owned(), level, details),
            )))
        }
        "observable_console_output" => {
            let node = body
                .get("node")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("observable_console_output missing `node`"))?;
            let bytes = decode_bytes_or_utf8(body, "hex", "utf8")?;
            Ok(Some(SchedulerEventLogPayload::Observable(
                ObservableEventPayload::ConsoleOutput {
                    node: NodeId {
                        name: node.to_owned(),
                    },
                    bytes,
                },
            )))
        }
        "observable_node_state" => {
            let node = body
                .get("node")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("observable_node_state missing `node`"))?;
            let state_raw = body
                .get("state")
                .and_then(Value::as_str)
                .ok_or_else(|| boundary_violation("observable_node_state missing `state`"))?;
            let state = decode_node_lifecycle(state_raw)?;
            Ok(Some(SchedulerEventLogPayload::Observable(
                ObservableEventPayload::NodeState {
                    node: NodeId {
                        name: node.to_owned(),
                    },
                    state,
                },
            )))
        }
        "observable_assertion_state_changed" => {
            let name = body.get("name").and_then(Value::as_str).ok_or_else(|| {
                boundary_violation("observable_assertion_state_changed missing `name`")
            })?;
            let state_raw = body.get("state").and_then(Value::as_str).ok_or_else(|| {
                boundary_violation("observable_assertion_state_changed missing `state`")
            })?;
            let state = decode_assertion_phase(state_raw)?;
            Ok(Some(SchedulerEventLogPayload::Observable(
                ObservableEventPayload::AssertionStateChanged {
                    name: crate::model::AssertionId {
                        name: name.to_owned(),
                    },
                    state,
                },
            )))
        }
        // Scheduler-internal raw_material bodies (such as Decision or
        // ResolvedHappening) have no generic replay constructor in
        // SchedulerEventLogPayload and are skipped when sealing live tapes.
        "raw_material" => Ok(None),
        other => Err(boundary_violation(format!(
            "unknown guest tape EntryPayloadBody kind `{other}`"
        ))),
    }
}

fn payload_body_summary(payload: &SchedulerEventLogPayload) -> (&'static str, String) {
    match payload {
        SchedulerEventLogPayload::EvaluationBoundary(kind) => {
            let detail = match kind {
                SchedulerEvaluationBoundaryKind::Quantum => "quantum",
                SchedulerEvaluationBoundaryKind::Rendezvous => "rendezvous",
            };
            ("evaluation_boundary", String::from(detail))
        }
        SchedulerEventLogPayload::Diagnostic(diagnostic) => ("diagnostic", diagnostic.name.clone()),
        SchedulerEventLogPayload::ResolvedHappening(event) => (
            "resolved_happening",
            format!(
                "{}->{}:seq={}",
                event.key.producer().node.name,
                event.key.consumer().node.name,
                event.key.sequence()
            ),
        ),
        SchedulerEventLogPayload::Decision(decision) => {
            let detail = match decision {
                crate::Decision::DeliveryOrder(_) => "delivery_order",
                crate::Decision::Preemption(_) => "preemption",
                crate::Decision::RngDraw(_) => "rng_draw",
                crate::Decision::Override(_) => "override",
                crate::Decision::Selection(_) => "selection",
            };
            ("decision", String::from(detail))
        }
        SchedulerEventLogPayload::Observable(observable) => {
            let detail = match observable {
                crate::ObservableEventPayload::NetworkDelivered { .. } => "network_delivered",
                crate::ObservableEventPayload::ConsoleOutput { .. } => "console_output",
                crate::ObservableEventPayload::CoverageBlock { .. } => "coverage_block",
                crate::ObservableEventPayload::CoverageMarker { .. } => "coverage_marker",
                crate::ObservableEventPayload::AssertionProximity { .. } => "assertion_proximity",
                crate::ObservableEventPayload::MemorySample { .. } => "memory_sample",
                crate::ObservableEventPayload::IoCompletion { .. } => "io_completion",
                crate::ObservableEventPayload::NodeState { .. } => "node_state",
                crate::ObservableEventPayload::AssertionStateChanged { .. } => {
                    "assertion_state_changed"
                }
                crate::ObservableEventPayload::AssertionEvaluated { .. } => "assertion_evaluated",
                crate::ObservableEventPayload::GuestMarker { .. } => "guest_marker",
                crate::ObservableEventPayload::GuestMeasurement { .. } => "guest_measurement",
                crate::ObservableEventPayload::GuestSemanticMarker { .. } => {
                    "guest_semantic_marker"
                }
                crate::ObservableEventPayload::GuestAssertionMarker { .. } => {
                    "guest_assertion_marker"
                }
            };
            ("observable", String::from(detail))
        }
        SchedulerEventLogPayload::TriggerFired(firing) => {
            ("trigger_fired", firing.event().name.clone())
        }
        SchedulerEventLogPayload::TriggerActionApplied(application) => {
            ("trigger_action_applied", application.event.name.clone())
        }
        SchedulerEventLogPayload::FaultObservation(observation) => {
            ("fault_observation", format!("{:?}", observation.kind))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::{
        ExactLocalEvent, NetworkLookahead, NodeCounter, NodeId, QuantumLoop, QuantumRequest,
        SchedulerLivenessScenario, SchedulerNodeActivity, SchedulerNodeId, SchedulerScenarioNode,
        SchedulingNodeKind, SimDuration, SimInstant, SingleScheduler,
    };

    type TestResult = Result<(), Box<dyn Error>>;

    struct PanickingGuestTapeSink {
        calls: AtomicUsize,
    }

    impl PanickingGuestTapeSink {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl GuestTapeSink for PanickingGuestTapeSink {
        fn record_step(&self, _step: GuestTapeStepRecord) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            panic!("guest tape observer panic must never escape into scheduler");
        }
    }

    fn two_node_scheduler_scenario() -> SchedulerLivenessScenario {
        let sat_tx = SchedulerNodeId {
            node: NodeId {
                name: String::from("sat-tx"),
            },
            kind: SchedulingNodeKind::Vm,
        };
        let ground_rx = SchedulerNodeId {
            node: NodeId {
                name: String::from("ground-rx"),
            },
            kind: SchedulingNodeKind::Vm,
        };

        let nodes = vec![
            SchedulerScenarioNode {
                id: sat_tx,
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Finite(SimDuration { ticks: 1_000 }),
                exact_local_event: ExactLocalEvent::TimerDeadline {
                    virtual_time: SimInstant { ticks: 2_000 },
                },
            },
            SchedulerScenarioNode {
                id: ground_rx,
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Finite(SimDuration { ticks: 1_500 }),
                exact_local_event: ExactLocalEvent::TimerDeadline {
                    virtual_time: SimInstant { ticks: 3_000 },
                },
            },
        ];

        let mut scenario = SchedulerLivenessScenario::from_canonical_material(
            "guest-tape-non-perturbation-v1",
            16,
            SimInstant { ticks: 10_000 },
            nodes,
            Vec::new(),
        );
        scenario.effective_topology =
            crate::SchedulerLookaheadGraph::from_edges(vec![crate::SchedulerLookaheadEdge::new(
                SchedulerNodeId {
                    node: NodeId {
                        name: String::from("sat-tx"),
                    },
                    kind: SchedulingNodeKind::Vm,
                },
                SchedulerNodeId {
                    node: NodeId {
                        name: String::from("ground-rx"),
                    },
                    kind: SchedulingNodeKind::Vm,
                },
                SimDuration { ticks: 1_000 },
            )]);
        scenario
    }

    struct SchedulerRunDigest {
        segment_bytes: Vec<Vec<u8>>,
        offset_prefixes: Vec<String>,
        final_offset_prefix: String,
        final_entry_prefix: String,
        final_causal_prefix: String,
        final_segment_chain: String,
        final_frontier: u64,
        final_quanta: u64,
    }

    fn drive_scheduler_to_completion(
        mut scheduler: SingleScheduler,
    ) -> Result<(SingleScheduler, SchedulerRunDigest), Box<dyn Error>> {
        let mut segment_bytes = Vec::new();
        let mut offset_prefixes = Vec::new();

        while !scheduler.quiescence()?.is_quiescent()
            && !scheduler.reached_time_limit()?
            && scheduler.quanta() < 16
        {
            let request = QuantumRequest {
                configuration: scheduler.configuration().clone(),
                control: Vec::new(),
            };
            let outcome = scheduler.drive_quantum(request)?;
            segment_bytes.push(outcome.event_log_segment_bytes);
            offset_prefixes.push(scheduler.event_log().offset_prefix().to_hex());
        }

        let digest = SchedulerRunDigest {
            segment_bytes,
            offset_prefixes,
            final_offset_prefix: scheduler.event_log().offset_prefix().to_hex(),
            final_entry_prefix: scheduler
                .event_log()
                .entry_prefix_digest()
                .digest()
                .to_hex(),
            final_causal_prefix: scheduler
                .event_log()
                .causal_prefix_digest()
                .digest()
                .to_hex(),
            final_segment_chain: scheduler
                .event_log()
                .segment_chain_digest()
                .digest()
                .to_hex(),
            final_frontier: scheduler.frontier().ticks,
            final_quanta: scheduler.quanta(),
        };
        Ok((scheduler, digest))
    }

    #[test]
    fn guest_tape_schema_roundtrips_and_writes_to_path() -> TestResult {
        let tape = GuestTape::new(
            GuestTapeHeader {
                scenario_name: String::from("spatial-network-workload"),
                root_seed: 42,
                nodes: vec![GuestTapeNodeInit {
                    node_id: String::from("sat-tx"),
                    initial_icount: 0,
                    ticks_per_instruction: 50,
                    ..GuestTapeNodeInit::default()
                }],
                edges: vec![GuestTapeEdgeInit {
                    from_node: String::from("sat-tx"),
                    to_node: String::from("ground-rx"),
                    min_latency_ticks: 1_000,
                }],
                links: vec![GuestTapeLinkInit {
                    link_id: String::from("sat-to-ground"),
                    src_node: String::from("sat-tx"),
                    dst_node: String::from("ground-rx"),
                    base_latency_ticks: 1_000,
                    ..GuestTapeLinkInit::default()
                }],
                ..GuestTapeHeader::default()
            },
            vec![GuestTapeStepRecord {
                quantum_index: 0,
                node_id: String::from("sat-tx"),
                run_seq: 0,
                before_icount: 0,
                published_ceiling_icount: 20,
                reached_icount: 20,
                physical_stop: GuestTapePhysicalStop::Horizon,
                tx_frames: vec![GuestTapeTxFrame {
                    frame_id: 1,
                    link_id: String::from("sat-to-ground"),
                    payload_hex: String::from("deadbeef"),
                }],
                events: vec![GuestTapeEventRecord {
                    kind: String::from("node_started"),
                    class: String::from("causal"),
                    node: Some(String::from("sat-tx")),
                    virtual_time: 1_000,
                    body_kind: String::from("diagnostic"),
                    detail: String::from("boot"),
                    ..GuestTapeEventRecord::default()
                }],
                expected_checkpoint: Some(GuestTapeExpectedCheckpoint {
                    frontier_ticks: Some(1_000),
                    offset_prefix_hex: String::from("aa"),
                    offset_bytes: Some(128),
                    offset_events: Some(1),
                    entry_prefix_digest_hex: String::from("bb"),
                    entry_prefix_count: Some(1),
                    causal_prefix_digest_hex: String::from("cc"),
                    causal_prefix_count: Some(1),
                    elogseg_hex: Some(String::from("dd")),
                    segment_chain_digest_hex: None,
                    state_root_v0_hex: Some(String::from("ee")),
                }),
                ..GuestTapeStepRecord::default()
            }],
            Some(GuestTapeExpectedCheckpoint {
                frontier_ticks: Some(1_000),
                offset_prefix_hex: String::from("aa"),
                offset_bytes: Some(128),
                offset_events: Some(1),
                entry_prefix_digest_hex: String::from("bb"),
                entry_prefix_count: Some(1),
                causal_prefix_digest_hex: String::from("cc"),
                causal_prefix_count: Some(1),
                elogseg_hex: None,
                segment_chain_digest_hex: Some(String::from("ff")),
                state_root_v0_hex: Some(String::from("ee")),
            }),
        );

        let json = tape.to_json_string()?;
        let value: serde_json::Value = serde_json::from_str(&json)?;
        assert_eq!(value["schema"], GUEST_TAPE_SCHEMA_VERSION);
        assert_eq!(value["steps"][0]["physical_stop"], "horizon");

        let decoded = GuestTape::from_json_str(&json)?;
        assert_eq!(decoded, tape);

        let path = std::env::temp_dir().join(format!(
            "crucible-guest-tape-roundtrip-{}.json",
            std::process::id()
        ));
        tape.write_to_path(&path)?;
        let from_disk = GuestTape::from_json_str(&std::fs::read_to_string(&path)?)?;
        let _ = std::fs::remove_file(&path);
        assert_eq!(from_disk, tape);
        Ok(())
    }

    #[test]
    fn guest_tape_stage1_extended_fields_and_state_root_config_roundtrip() -> TestResult {
        let state_root_cfg = GuestTapeStateRootConfig {
            configuration_id_hex: Some("11".repeat(32)),
            scheduler_bytes_hex: Some(String::from("01020304")),
            base_sequence: 7,
            terminal_verdict: Some(GuestTapeTerminalVerdict::Failed {
                reasons: vec![String::from("timeout")],
            }),
            terminal_cause: Some(GuestTapeTerminalCause::BackendCrash {
                detail: String::from("sigkill"),
            }),
            initial_lifecycle_observations_pending: true,
            node_service_states: vec![
                GuestTapeNodeServiceState {
                    node: String::from("ground-rx"),
                    state: GuestTapeNodeServiceStateKind::PoweredOff,
                },
                GuestTapeNodeServiceState {
                    node: String::from("sat-tx"),
                    state: GuestTapeNodeServiceStateKind::Running,
                },
            ],
            failed_host_io: vec![GuestTapeFailedHostIo {
                node: String::from("sat-tx"),
                host_io_canonical_id_hex: "22".repeat(32),
                fingerprint_at_ticks: 5_000,
                fingerprint_hash_hex: "33".repeat(32),
            }],
            selectable_catalog_plans: vec![GuestTapeSelectableCatalogPlan {
                node: String::from("sat-tx"),
                encoded_bytes_hex: String::from("cafebabe"),
            }],
            fault_checkpoint_id_hex: Some("44".repeat(32)),
            recorded_controls: vec![GuestTapeRecordedControl {
                configuration_id_hex: "55".repeat(32),
                node_times: vec![GuestTapeRecordedControlNodeTime {
                    node: String::from("sat-tx"),
                    ticks: 2_500,
                }],
                control_json_hex: None,
                control_json_utf8: Some(String::from("{\"op\":\"pause\"}")),
            }],
        };

        let header = GuestTapeHeader {
            scenario_name: String::from("stage1-full-closure"),
            root_seed: 99,
            nodes: vec![GuestTapeNodeInit {
                node_id: String::from("sat-tx"),
                initial_icount: 10,
                ticks_per_instruction: 50,
                activity: Some(String::from("runnable")),
                local_deadline_ticks: Some(5_000),
                white_box_policy: Some(String::from("enabled")),
            }],
            edges: vec![GuestTapeEdgeInit {
                from_node: String::from("sat-tx"),
                to_node: String::from("ground-rx"),
                min_latency_ticks: 500,
            }],
            links: vec![GuestTapeLinkInit {
                link_id: String::from("sat-to-ground"),
                src_node: String::from("sat-tx"),
                dst_node: String::from("ground-rx"),
                base_latency_ticks: 500,
                floor_ticks: Some(250),
                faults: Some(json!({ "loss_ppm": 0 })),
            }],
            time_limit_ticks: Some(1_000_000),
            seal_target_bytes: Some(8 * 1024 * 1024),
            blocks: vec![GuestTapeBlockInit {
                device_id: String::from("blk0"),
                length_bytes: 4096,
                base_hex: Some(String::from("00112233")),
                durability: Some(json!({ "completion_durability": "durable" })),
            }],
            nineps: vec![GuestTapeNinepInit {
                device_id: String::from("fs0"),
                msize: Some(65_536),
                tree: Some(json!({ "entries": [] })),
            }],
            event_graph: vec![
                json!({ "name": "boot", "condition": { "kind": "at", "ticks": 100 } }),
            ],
            assertions: vec![json!({ "id": "ok", "kind": "always" })],
            signal_program: Some(json!({ "nodes": [], "exported_outputs": [] })),
        };

        let step = GuestTapeStepRecord {
            quantum_index: 0,
            node_id: String::from("sat-tx"),
            run_seq: 1,
            before_icount: 10,
            published_ceiling_icount: 50,
            reached_icount: 40,
            physical_stop: GuestTapePhysicalStop::NetworkOutput,
            tx_frames: vec![GuestTapeTxFrame {
                frame_id: 0,
                link_id: String::from("sat-to-ground"),
                payload_hex: String::from("deadbeef"),
            }],
            block_ops: vec![GuestTapeBlockOp {
                op_kind: String::from("write"),
                device_id: Some(String::from("blk0")),
                offset: 512,
                length: 4,
                hex: Some(String::from("01020304")),
                utf8: None,
                fua: true,
            }],
            ninep_ops: vec![GuestTapeNinepOp {
                op_kind: String::from("write"),
                device_id: Some(String::from("fs0")),
                path: String::from("/hello.txt"),
                offset: 0,
                hex: None,
                utf8: Some(String::from("hello")),
            }],
            events: Vec::new(),
            fault_effects: vec![GuestTapeFaultEffect {
                effect_key: String::from("net.packet_drop"),
                network_action: Some(json!({ "effect_key": "net.packet_drop" })),
                storage_action: None,
            }],
            console_hex: Some(String::from("68690a")),
            console_utf8: None,
            scheduler_bytes_hex: Some(String::from("aabbccdd")),
            state_root_override: Some(GuestTapeStateRootConfig {
                terminal_verdict: Some(GuestTapeTerminalVerdict::Passed),
                terminal_cause: Some(GuestTapeTerminalCause::OperatorStop),
                ..GuestTapeStateRootConfig::default()
            }),
            expected_checkpoint: Some(GuestTapeExpectedCheckpoint {
                frontier_ticks: Some(2_000),
                offset_prefix_hex: "aa".repeat(32),
                offset_bytes: Some(256),
                offset_events: Some(2),
                entry_prefix_digest_hex: "bb".repeat(32),
                entry_prefix_count: Some(2),
                causal_prefix_digest_hex: "cc".repeat(32),
                causal_prefix_count: Some(1),
                elogseg_hex: Some(String::from("dd")),
                segment_chain_digest_hex: Some("ee".repeat(32)),
                state_root_v0_hex: Some("ff".repeat(32)),
            }),
        };

        let tape = GuestTape::new(header, vec![step], None).with_state_root_config(state_root_cfg);
        let encoded = tape.to_json_string()?;
        let raw: Value = serde_json::from_str(&encoded)?;
        assert_eq!(
            raw["state_root_config"]["terminal_verdict"]["kind"],
            "failed"
        );
        assert_eq!(
            raw["state_root_config"]["terminal_cause"]["kind"],
            "backend_crash"
        );
        assert_eq!(
            raw["state_root_config"]["node_service_states"][0]["state"],
            "powered_off"
        );
        assert_eq!(raw["steps"][0]["block_ops"][0]["fua"], true);
        assert_eq!(raw["steps"][0]["ninep_ops"][0]["path"], "/hello.txt");
        assert_eq!(raw["steps"][0]["console_hex"], "68690a");
        assert_eq!(
            raw["steps"][0]["state_root_override"]["terminal_cause"]["kind"],
            "operator_stop"
        );

        let decoded = GuestTape::from_json_str(&encoded)?;
        assert_eq!(decoded, tape);

        // Verify legacy minimal JSON without any Stage 1 fields still deserializes cleanly.
        let legacy_json = r#"{
            "schema": "crucible.guest-tape.v1",
            "header": {
                "scenario_name": "legacy",
                "root_seed": 1,
                "nodes": [{"node_id": "n0", "initial_icount": 0, "ticks_per_instruction": 50}]
            },
            "steps": [{
                "quantum_index": 0,
                "node_id": "n0",
                "run_seq": 0,
                "before_icount": 0,
                "published_ceiling_icount": 10,
                "reached_icount": 10,
                "physical_stop": "horizon"
            }]
        }"#;
        let legacy = GuestTape::from_json_str(legacy_json)?;
        assert_eq!(legacy.state_root_config, None);
        assert!(legacy.header.blocks.is_empty());
        assert!(legacy.steps[0].block_ops.is_empty());
        assert_eq!(legacy.steps[0].console_hex, None);
        Ok(())
    }

    #[test]
    fn guest_tape_event_record_from_scheduler_entry_captures_full_fidelity() -> TestResult {
        use crate::{
            AssertionId, EventDiagnosticPayload, EventId, GuestAssertionMarker, Icount, LinkId,
            MarkerId, ObservableEvent, VirtualTime,
        };

        // 1. Quantum & Rendezvous evaluation boundaries.
        let quantum_entry = SchedulerEventLogEntry::evaluation_boundary(
            0,
            VirtualTime { ticks: 500 },
            SchedulerEvaluationBoundaryKind::Quantum,
        );
        let quantum_rec = GuestTapeEventRecord::from_scheduler_entry(&quantum_entry);
        assert_eq!(quantum_rec.kind, "evaluation_boundary");
        assert_eq!(quantum_rec.source, Some(json!({ "kind": "engine" })));
        assert_eq!(quantum_rec.level.as_deref(), Some("trace"));
        assert_eq!(
            quantum_rec.attributes,
            vec![json!({ "key": "boundary", "type": "string", "value": "quantum" })]
        );
        assert_eq!(
            quantum_rec.body,
            Some(json!({ "kind": "evaluation_boundary", "boundary": "quantum" }))
        );
        assert_eq!(quantum_rec.observable, None);

        let rendezvous_entry = SchedulerEventLogEntry::evaluation_boundary(
            1,
            VirtualTime { ticks: 600 },
            SchedulerEvaluationBoundaryKind::Rendezvous,
        );
        let rendezvous_rec = GuestTapeEventRecord::from_scheduler_entry(&rendezvous_entry);
        assert_eq!(
            rendezvous_rec.body,
            Some(json!({ "kind": "evaluation_boundary", "boundary": "rendezvous" }))
        );

        // 2. Diagnostic entry with typed attributes.
        let mut details = BTreeMap::new();
        details.insert(String::from("flag"), EventAttributeValue::Bool(true));
        details.insert(String::from("count"), EventAttributeValue::U64(42));
        details.insert(String::from("wide"), EventAttributeValue::U128(1024));
        details.insert(
            String::from("raw"),
            EventAttributeValue::Bytes(vec![0xde, 0xad]),
        );
        details.insert(
            String::from("node"),
            EventAttributeValue::Node(NodeId {
                name: String::from("sat-tx"),
            }),
        );
        details.insert(
            String::from("ev"),
            EventAttributeValue::Event(EventId::from_name("boot")),
        );
        details.insert(
            String::from("vt"),
            EventAttributeValue::VirtualTime(VirtualTime { ticks: 700 }),
        );
        details.insert(
            String::from("ic"),
            EventAttributeValue::Icount(Icount { retired: 14 }),
        );
        details.insert(
            String::from("lvl"),
            EventAttributeValue::Level(EventLevel::Warn),
        );
        let diag_entry = SchedulerEventLogEntry::diagnostic(
            2,
            VirtualTime { ticks: 700 },
            EventDiagnosticPayload::new("custom.diag", EventLevel::Warn, details),
        );
        let diag_rec = GuestTapeEventRecord::from_scheduler_entry(&diag_entry);
        assert_eq!(diag_rec.kind, "diagnostic");
        assert_eq!(diag_rec.level.as_deref(), Some("warn"));
        assert_eq!(
            diag_rec.body.as_ref().and_then(|b| b["kind"].as_str()),
            Some("diagnostic")
        );
        assert_eq!(
            diag_rec.body.as_ref().and_then(|b| b["name"].as_str()),
            Some("custom.diag")
        );
        assert_eq!(
            diag_rec.body.as_ref().and_then(|b| b["level"].as_str()),
            Some("warn")
        );
        assert!(
            diag_rec.attributes.iter().any(|attr| attr["key"] == "raw"
                && attr["type"] == "bytes"
                && attr["hex"] == "dead")
        );

        // 3. ConsoleOutput observable entry.
        let console_obs = ObservableEvent::console_output(
            VirtualTime { ticks: 800 },
            NodeId {
                name: String::from("sat-tx"),
            },
            b"hi".to_vec(),
        );
        let console_entry =
            crate::test_support::condition_observation_entry_for_test(3, &console_obs);
        let console_rec = GuestTapeEventRecord::from_scheduler_entry(&console_entry);
        assert_eq!(console_rec.kind, "console_output");
        assert_eq!(
            console_rec.source,
            Some(json!({ "kind": "node", "node": "sat-tx" }))
        );
        assert_eq!(
            console_rec.body,
            Some(json!({ "kind": "observable_console_output", "node": "sat-tx", "hex": "6869" }))
        );
        assert_eq!(
            console_rec.observable,
            Some(json!({ "kind": "console_output", "node": "sat-tx", "bytes_hex": "6869" }))
        );

        // 4. NetworkDelivered observable entry (raw_material body + structured observable).
        let net_obs = ObservableEvent::network_delivered(
            VirtualTime { ticks: 900 },
            Some(LinkId {
                name: String::from("link-a"),
            }),
            vec![0xbe, 0xef],
        );
        let net_entry = crate::test_support::condition_observation_entry_for_test(4, &net_obs);
        let net_rec = GuestTapeEventRecord::from_scheduler_entry(&net_entry);
        assert_eq!(
            net_rec.body.as_ref().and_then(|b| b["kind"].as_str()),
            Some("raw_material")
        );
        assert_eq!(
            net_rec.body.as_ref().and_then(|b| b["tag"].as_str()),
            Some("observable")
        );
        assert_eq!(
            net_rec.observable,
            Some(json!({
                "kind": "network_delivered",
                "link": "link-a",
                "payload_hex": "beef"
            }))
        );

        // 5. GuestAssertionMarker & NodeState & AssertionStateChanged observables.
        let marker_obs = ObservableEvent::guest_assertion_marker(
            Icount { retired: 19 },
            NodeId {
                name: String::from("sat-tx"),
            },
            GuestAssertionMarker::new(
                AssertionId {
                    name: String::from("inv-1"),
                },
                "must hold",
                GuestAssertionKind::Always,
                true,
                true,
                Vec::new(),
                "main.c:42",
            ),
        );
        let marker_entry =
            crate::test_support::condition_observation_entry_for_test(5, &marker_obs);
        let marker_rec = GuestTapeEventRecord::from_scheduler_entry(&marker_entry);
        assert_eq!(
            marker_rec.observable,
            Some(json!({
                "kind": "guest_assertion_marker",
                "icount": 19,
                "node": "sat-tx",
                "id": "inv-1",
                "message": "must hold",
                "assertion_kind": "always",
                "condition": true,
                "must_hit": true,
                "location": "main.c:42"
            }))
        );

        let cov_obs = ObservableEvent::coverage_marker(
            Icount { retired: 20 },
            NodeId {
                name: String::from("sat-tx"),
            },
            MarkerId {
                name: String::from("boot-done"),
            },
        );
        let cov_entry = crate::test_support::condition_observation_entry_for_test(6, &cov_obs);
        let cov_rec = GuestTapeEventRecord::from_scheduler_entry(&cov_entry);
        assert_eq!(
            cov_rec.observable,
            Some(json!({
                "kind": "coverage_marker",
                "icount": 20,
                "node": "sat-tx",
                "marker": "boot-done"
            }))
        );
        Ok(())
    }

    #[test]
    fn canonical_world_scheduler_bytes_sorts_deduplicates_and_encodes_activity_tags() {
        let nodes = vec![
            GuestTapeNodeInit {
                node_id: String::from("node-b"),
                initial_icount: 20,
                ticks_per_instruction: 50,
                activity: Some(String::from("idle")),
                ..GuestTapeNodeInit::default()
            },
            GuestTapeNodeInit {
                node_id: String::from("node-a"),
                initial_icount: 10,
                ticks_per_instruction: 50,
                activity: None,
                ..GuestTapeNodeInit::default()
            },
            GuestTapeNodeInit {
                node_id: String::from("node-c"),
                initial_icount: 30,
                ticks_per_instruction: 100,
                activity: Some(String::from("halted")),
                ..GuestTapeNodeInit::default()
            },
            GuestTapeNodeInit {
                node_id: String::from("node-d"),
                initial_icount: 40,
                ticks_per_instruction: 25,
                activity: Some(String::from("done")),
                ..GuestTapeNodeInit::default()
            },
        ];

        let encoded = canonical_world_scheduler_bytes_for_tape(3, 500, &nodes);
        let mut expected = Vec::new();
        expected.extend_from_slice(&3_u64.to_be_bytes());
        expected.extend_from_slice(&500_u64.to_be_bytes());
        expected.extend_from_slice(&4_u64.to_be_bytes());
        for (name, counter, tpi, tag) in [
            ("node-a", 10_u64, 50_u64, 1_u8),
            ("node-b", 20_u64, 50_u64, 2_u8),
            ("node-c", 30_u64, 100_u64, 3_u8),
            ("node-d", 40_u64, 25_u64, 4_u8),
        ] {
            expected.extend_from_slice(&(name.len() as u64).to_be_bytes());
            expected.extend_from_slice(name.as_bytes());
            expected.extend_from_slice(&counter.to_be_bytes());
            expected.extend_from_slice(&tpi.to_be_bytes());
            expected.push(tag);
        }
        assert_eq!(encoded, expected);
    }

    #[test]
    fn physical_stop_wire_names_cover_all_six_variants() -> TestResult {
        let cases = [
            (
                BackendPhysicalStop::Horizon,
                GuestTapePhysicalStop::Horizon,
                "horizon",
            ),
            (
                BackendPhysicalStop::Idle,
                GuestTapePhysicalStop::Idle,
                "idle",
            ),
            (
                BackendPhysicalStop::NetworkOutput,
                GuestTapePhysicalStop::NetworkOutput,
                "network_output",
            ),
            (
                BackendPhysicalStop::GuestSelectable,
                GuestTapePhysicalStop::GuestSelectable,
                "guest_selectable",
            ),
            (
                BackendPhysicalStop::CampaignMarker,
                GuestTapePhysicalStop::CampaignMarker,
                "campaign_marker",
            ),
            (
                BackendPhysicalStop::UnclassifiedPause,
                GuestTapePhysicalStop::UnclassifiedPause,
                "unclassified_pause",
            ),
        ];

        for (backend_stop, expected_stop, expected_wire) in cases {
            let mapped = GuestTapePhysicalStop::from(backend_stop);
            assert_eq!(mapped, expected_stop);
            assert_eq!(mapped.as_str(), expected_wire);
            assert_eq!(mapped.to_string(), expected_wire);
            let encoded = serde_json::to_string(&mapped)?;
            assert_eq!(encoded, format!("\"{expected_wire}\""));
            let decoded: GuestTapePhysicalStop = serde_json::from_str(&encoded)?;
            assert_eq!(decoded, mapped);
        }
        Ok(())
    }

    #[test]
    fn guest_tape_slot_is_default_none_partial_eq_invariant_and_panic_isolated() {
        let empty = GuestTapeSlot::default();
        assert!(!empty.is_attached());

        let mut called = false;
        empty.record_step(|| {
            called = true;
            GuestTapeStepRecord::default()
        });
        assert!(!called, "None slot must not invoke lazy step builder");

        let noop_slot = GuestTapeSlot::new(Arc::new(NoopGuestTapeSink));
        assert!(noop_slot.is_attached());
        assert_eq!(
            empty, noop_slot,
            "GuestTapeSlot must be ignored by PartialEq"
        );

        let panicking = Arc::new(PanickingGuestTapeSink::new());
        let panicking_slot = GuestTapeSlot::new(Arc::clone(&panicking) as Arc<dyn GuestTapeSink>);
        assert_eq!(empty, panicking_slot);
        panicking_slot.record_step(GuestTapeStepRecord::default);
        assert_eq!(panicking.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn single_scheduler_guest_tape_observer_is_zero_perturbation_even_on_panic() -> TestResult {
        // 1. Baseline: GuestTapeSink = None.
        let baseline_scheduler = SingleScheduler::new(two_node_scheduler_scenario())?;
        let (_, baseline) = drive_scheduler_to_completion(baseline_scheduler)?;
        assert!(baseline.final_quanta > 0, "scenario must execute quanta");

        // 2. Active VecGuestTapeSink attached via builder.
        let mut recorded_scheduler = SingleScheduler::new(two_node_scheduler_scenario())?;
        let header = recorded_scheduler.guest_tape_header("guest-tape-non-perturbation");
        let recorder = GuestTapeRecorder::new(header);
        recorded_scheduler = recorded_scheduler.with_guest_tape_sink(recorder.sink());
        let (recorded_scheduler, recorded) = drive_scheduler_to_completion(recorded_scheduler)?;

        // 3. Panicking GuestTapeSink attached via setter.
        let mut panicking_scheduler = SingleScheduler::new(two_node_scheduler_scenario())?;
        let panicking_sink = Arc::new(PanickingGuestTapeSink::new());
        panicking_scheduler
            .set_guest_tape_sink(Some(Arc::clone(&panicking_sink) as Arc<dyn GuestTapeSink>));
        let (_, panicked) = drive_scheduler_to_completion(panicking_scheduler)?;

        // Prove bit-identical EventLog bytes, EventLogOffset prefix digests,
        // and RunJournal digests across all three runs.
        for other in [&recorded, &panicked] {
            assert_eq!(baseline.segment_bytes, other.segment_bytes);
            assert_eq!(baseline.offset_prefixes, other.offset_prefixes);
            assert_eq!(baseline.final_offset_prefix, other.final_offset_prefix);
            assert_eq!(baseline.final_entry_prefix, other.final_entry_prefix);
            assert_eq!(baseline.final_causal_prefix, other.final_causal_prefix);
            assert_eq!(baseline.final_segment_chain, other.final_segment_chain);
            assert_eq!(baseline.final_frontier, other.final_frontier);
            assert_eq!(baseline.final_quanta, other.final_quanta);
        }

        // Verify the panicking sink was actually invoked on every quantum.
        assert_eq!(
            panicking_sink.calls.load(Ordering::SeqCst),
            usize::try_from(baseline.final_quanta)?
        );

        // Verify recorded tape steps carry exact EventLog and RunJournal digests.
        let tape = recorder
            .vec_sink()
            .build_tape_with_final(Some(recorded_scheduler.guest_tape_expected_final()));
        assert_eq!(tape.schema, GUEST_TAPE_SCHEMA_VERSION);
        assert_eq!(tape.header.nodes.len(), 2);
        assert_eq!(tape.header.edges.len(), 1);
        assert_eq!(tape.steps.len(), usize::try_from(baseline.final_quanta)?);

        for (idx, step) in tape.steps.iter().enumerate() {
            assert_eq!(step.quantum_index, u64::try_from(idx)?);
            assert!(step.reached_icount >= step.before_icount);
            assert!(step.reached_icount <= step.published_ceiling_icount);
            assert!(!step.events.is_empty());
            let ckpt = step
                .expected_checkpoint
                .as_ref()
                .ok_or("missing expected_checkpoint on recorded step")?;
            assert_eq!(ckpt.offset_prefix_hex, baseline.offset_prefixes[idx]);
            assert_eq!(ckpt.entry_prefix_digest_hex.len(), 64);
            assert_eq!(ckpt.causal_prefix_digest_hex.len(), 64);
            assert_eq!(
                ckpt.elogseg_hex.as_deref(),
                Some(encode_lower_hex(&baseline.segment_bytes[idx]).as_str())
            );
        }

        let final_ckpt = tape
            .expected_final
            .as_ref()
            .ok_or("missing expected_final on recorded tape")?;
        assert_eq!(final_ckpt.offset_prefix_hex, baseline.final_offset_prefix);
        assert_eq!(
            final_ckpt.entry_prefix_digest_hex,
            baseline.final_entry_prefix
        );
        assert_eq!(
            final_ckpt.causal_prefix_digest_hex,
            baseline.final_causal_prefix
        );
        assert_eq!(
            final_ckpt.segment_chain_digest_hex.as_deref(),
            Some(baseline.final_segment_chain.as_str())
        );

        // Verify JSON roundtrip of the live-recorded tape.
        let json = tape.to_json_string()?;
        assert_eq!(GuestTape::from_json_str(&json)?, tape);
        Ok(())
    }

    #[test]
    fn guest_tape_slot_does_not_perturb_concurrent_quanta_or_checkpoints() -> TestResult {
        use crate::ConcurrentQuantumLoop;

        let mut baseline = SingleScheduler::new(two_node_scheduler_scenario())?;
        let mut recorded = SingleScheduler::new(two_node_scheduler_scenario())?;
        let recorder = GuestTapeRecorder::new(recorded.guest_tape_header("concurrent-check"));
        recorded = recorded.with_guest_tape_sink(recorder.sink());

        // Checkpoint canonical bytes before running must be bit-identical.
        let base_ckpt_0 = baseline.checkpoint()?.canonical_bytes();
        let rec_ckpt_0 = recorded.checkpoint()?.canonical_bytes();
        assert_eq!(base_ckpt_0, rec_ckpt_0);

        let base_out = baseline.drive_concurrent_quantum(
            QuantumRequest {
                configuration: baseline.configuration().clone(),
                control: Vec::new(),
            },
            2,
        )?;
        let rec_out = recorded.drive_concurrent_quantum(
            QuantumRequest {
                configuration: recorded.configuration().clone(),
                control: Vec::new(),
            },
            2,
        )?;

        assert_eq!(base_out.outcomes.len(), rec_out.outcomes.len());
        for (b, r) in base_out.outcomes.iter().zip(&rec_out.outcomes) {
            assert_eq!(b.event_log_segment_bytes, r.event_log_segment_bytes);
            assert_eq!(b.event_log_offset, r.event_log_offset);
        }
        assert_eq!(
            baseline.event_log().offset_prefix(),
            recorded.event_log().offset_prefix()
        );
        assert_eq!(
            baseline.event_log().entry_prefix_digest(),
            recorded.event_log().entry_prefix_digest()
        );
        assert_eq!(
            baseline.event_log().causal_prefix_digest(),
            recorded.event_log().causal_prefix_digest()
        );

        // Checkpoint canonical bytes after concurrent quantum must remain bit-identical.
        let base_ckpt_1 = baseline.checkpoint()?.canonical_bytes();
        let rec_ckpt_1 = recorded.checkpoint()?.canonical_bytes();
        assert_eq!(base_ckpt_1, rec_ckpt_1);

        // Recorded tape captured every concurrent commit.
        let steps = recorder.vec_sink().snapshot_steps();
        assert_eq!(steps.len(), base_out.outcomes.len());
        assert!(!steps.is_empty());
        Ok(())
    }

    #[test]
    fn guest_tape_recorder_populates_block_ops_and_ninep_ops_when_enabled() -> TestResult {
        use crate::{
            AdvanceOutcome, BackendEffect, BackendError, BackendNetworkOutput, BackendPhysicalStop,
            BackendQuantumLoop, BackendRngEvidence, BackendSnapshot, ConcurrentBackendRun,
            ConcurrentBackendRunOutcome, ConcurrentBackendRunResult, ConcurrentSimulationBackend,
            FingerprintSample, Icount, ObservableEvent, SimulationBackend, StepObservation,
            VirtualTime,
        };
        use std::collections::BTreeMap;

        struct StorageRecordingTestBackend {
            recording_enabled: bool,
            toggles: Vec<bool>,
            times: BTreeMap<NodeId, VirtualTime>,
            queued_block_ops: Vec<GuestTapeBlockOp>,
            queued_ninep_ops: Vec<GuestTapeNinepOp>,
        }

        impl SimulationBackend for StorageRecordingTestBackend {
            fn dispatch_contract(&self) -> crate::BackendDispatchContract {
                crate::BackendDispatchContract::ControlV3
            }

            fn step_to(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
                Ok(StepObservation {
                    requested_ceiling: ceiling,
                    reached: ceiling,
                    outcome: AdvanceOutcome::ReachedHorizon,
                    physical_stop: BackendPhysicalStop::Horizon,
                    applied_preemptions: Vec::new(),
                })
            }

            fn drain_observable_events(&mut self) -> Result<Vec<ObservableEvent>, BackendError> {
                Ok(Vec::new())
            }

            fn drain_rng_evidence(&mut self) -> Result<Vec<BackendRngEvidence>, BackendError> {
                Ok(Vec::new())
            }

            fn drain_network_outputs(&mut self) -> Result<Vec<BackendNetworkOutput>, BackendError> {
                Ok(Vec::new())
            }

            fn set_guest_tape_storage_recording(&mut self, enabled: bool) {
                self.recording_enabled = enabled;
                self.toggles.push(enabled);
                if !enabled {
                    self.queued_block_ops.clear();
                    self.queued_ninep_ops.clear();
                }
            }

            fn drain_guest_tape_block_ops(
                &mut self,
            ) -> Result<Vec<GuestTapeBlockOp>, BackendError> {
                if !self.recording_enabled {
                    return Ok(Vec::new());
                }
                Ok(std::mem::take(&mut self.queued_block_ops))
            }

            fn drain_guest_tape_ninep_ops(
                &mut self,
            ) -> Result<Vec<GuestTapeNinepOp>, BackendError> {
                if !self.recording_enabled {
                    return Ok(Vec::new());
                }
                Ok(std::mem::take(&mut self.queued_ninep_ops))
            }

            fn apply(
                &mut self,
                _effect: &BackendEffect,
                _at: VirtualTime,
            ) -> Result<(), BackendError> {
                Ok(())
            }

            fn snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
                Err(BackendError::Unsupported {
                    capability: "snapshot",
                })
            }

            fn restore(&mut self, _snapshot: &BackendSnapshot) -> Result<(), BackendError> {
                Err(BackendError::Unsupported {
                    capability: "restore",
                })
            }

            fn now(&self) -> VirtualTime {
                self.times.values().copied().min().unwrap_or_default()
            }

            fn node_now(&self, node: &NodeId) -> Result<VirtualTime, BackendError> {
                Ok(self.times.get(node).copied().unwrap_or_default())
            }

            fn fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, BackendError> {
                Ok(FingerprintSample {
                    node,
                    at: VirtualTime { ticks: 0 },
                    fingerprint: crate::ExecutionFingerprint {
                        hash: crate::ContentHash::from_bytes(b"storage-test"),
                    },
                })
            }

            fn shutdown(&mut self) -> Result<(), BackendError> {
                Ok(())
            }
        }

        impl ConcurrentSimulationBackend for StorageRecordingTestBackend {
            fn execute_concurrent_runs(
                &mut self,
                runs: Vec<ConcurrentBackendRun>,
                _max_host_workers: usize,
            ) -> Result<Vec<ConcurrentBackendRunResult>, BackendError> {
                let mut results = Vec::with_capacity(runs.len());
                for run in &runs {
                    self.times.insert(run.node().clone(), run.ceiling());
                    let block_ops = self.drain_guest_tape_block_ops()?;
                    let ninep_ops = self.drain_guest_tape_ninep_ops()?;
                    results.push(ConcurrentBackendRunResult::Completed(
                        ConcurrentBackendRunOutcome {
                            node: run.node().clone(),
                            step: StepObservation {
                                requested_ceiling: run.ceiling(),
                                reached: run.ceiling(),
                                outcome: AdvanceOutcome::ReachedHorizon,
                                physical_stop: BackendPhysicalStop::Horizon,
                                applied_preemptions: Vec::new(),
                            },
                            rng_evidence: Vec::new(),
                            network_outputs: Vec::new(),
                            observations: Vec::new(),
                            block_ops,
                            ninep_ops,
                        },
                    ));
                }
                Ok(results)
            }
        }

        let write_op = GuestTapeBlockOp {
            op_kind: String::from("write"),
            device_id: Some(String::from("disk0")),
            offset: 0,
            length: 4,
            hex: Some(String::from("44415441")),
            utf8: None,
            fua: false,
        };
        let flush_op = GuestTapeBlockOp {
            op_kind: String::from("flush"),
            device_id: Some(String::from("disk0")),
            offset: 0,
            length: 0,
            hex: None,
            utf8: None,
            fua: false,
        };
        let ninep_op = GuestTapeNinepOp {
            op_kind: String::from("read"),
            device_id: Some(String::from("fs0")),
            path: String::from("hello"),
            offset: 0,
            hex: Some(String::from("deadbeef")),
            utf8: None,
        };

        // 1. Concurrent backend loop path (`commit_prepared_host_run_with_stop_and_observations`).
        let scheduler = SingleScheduler::new(two_node_scheduler_scenario())?;
        let header = scheduler.guest_tape_header("storage-ops-concurrent");
        let recorder = GuestTapeRecorder::new(header);
        let backend = StorageRecordingTestBackend {
            recording_enabled: false,
            toggles: Vec::new(),
            times: BTreeMap::new(),
            queued_block_ops: vec![write_op.clone(), flush_op.clone()],
            queued_ninep_ops: vec![ninep_op.clone()],
        };
        let mut backend_loop =
            BackendQuantumLoop::new(scheduler, backend).with_guest_tape_sink(recorder.sink());
        assert_eq!(backend_loop.backend().toggles, vec![true]);

        let _ = backend_loop.drive_quantum(QuantumRequest {
            configuration: backend_loop.loop_impl().configuration().clone(),
            control: Vec::new(),
        })?;
        let steps = recorder.vec_sink().snapshot_steps();
        let recorded_count = steps.len();
        assert!(recorded_count >= 1);
        assert_eq!(steps[0].block_ops, vec![write_op.clone(), flush_op.clone()]);
        assert_eq!(steps[0].ninep_ops, vec![ninep_op.clone()]);

        // Detaching the sink turns off backend recording and emits zero records.
        backend_loop.set_guest_tape_sink(None);
        assert_eq!(backend_loop.backend().toggles, vec![true, false]);
        backend_loop
            .backend_mut()
            .queued_block_ops
            .push(write_op.clone());
        let _ = backend_loop.drive_quantum(QuantumRequest {
            configuration: backend_loop.loop_impl().configuration().clone(),
            control: Vec::new(),
        })?;
        assert_eq!(recorder.vec_sink().snapshot_steps().len(), recorded_count);

        // 2. Direct scheduler path (`drive_authoritative_quantum`).
        let mut direct = SingleScheduler::new(two_node_scheduler_scenario())?;
        // Observations before attaching a sink never invoke their lazy builders.
        let mut invoked_when_disabled = false;
        direct.observe_guest_tape_block_op(|| {
            invoked_when_disabled = true;
            write_op.clone()
        });
        direct.observe_guest_tape_ninep_op(|| {
            invoked_when_disabled = true;
            ninep_op.clone()
        });
        assert!(!invoked_when_disabled);
        let direct_recorder =
            GuestTapeRecorder::new(direct.guest_tape_header("storage-ops-direct"));
        direct = direct.with_guest_tape_sink(direct_recorder.sink());
        direct.observe_guest_tape_block_op(|| flush_op.clone());
        direct.observe_guest_tape_ninep_op(|| ninep_op.clone());
        let _ = direct.drive_quantum(QuantumRequest {
            configuration: direct.configuration().clone(),
            control: Vec::new(),
        })?;
        let direct_steps = direct_recorder.vec_sink().snapshot_steps();
        assert_eq!(direct_steps.len(), 1);
        assert_eq!(direct_steps[0].block_ops, vec![flush_op]);
        assert_eq!(direct_steps[0].ninep_ops, vec![ninep_op]);
        let _ = Icount { retired: 0 };
        Ok(())
    }
}
