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

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use crate::backend::BackendPhysicalStop;
use crate::scheduler::{
    EventSource, SchedulerEvaluationBoundaryKind, SchedulerEventLogClass, SchedulerEventLogEntry,
    SchedulerEventLogPayload,
};

/// Stable schema identifier for serialized guest-boundary differential tapes.
pub const GUEST_TAPE_SCHEMA_VERSION: &str = "crucible.guest-tape.v1";

/// Error returned when serializing or writing a [`GuestTape`].
#[derive(Debug, thiserror::Error)]
pub enum GuestTapeError {
    /// JSON serialization of the guest tape failed.
    #[error("failed to serialize guest tape as JSON: {0}")]
    Serialize(#[from] serde_json::Error),
    /// Writing the serialized guest tape to disk failed.
    #[error("failed to write guest tape: {0}")]
    Io(#[from] std::io::Error),
}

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

/// Summary of one canonical [`SchedulerEventLogEntry`] emitted during a quantum.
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

        Self {
            kind: entry.event_payload().kind().to_owned(),
            class: class.to_owned(),
            node,
            virtual_time: entry.at().ticks,
            body_kind: body_kind.to_owned(),
            detail,
        }
    }
}

/// Expected cryptographic digest checkpoint at a quantum boundary or run end.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTapeExpectedCheckpoint {
    /// Hex-encoded rolling `EventLogOffset` prefix hash after applying this step.
    pub offset_prefix_hex: String,
    /// Hex-encoded O(1) `RunJournal` `EntryPrefixDigest`.
    pub entry_prefix_digest_hex: String,
    /// Hex-encoded O(1) `RunJournal` `CausalPrefixDigest`.
    pub causal_prefix_digest_hex: String,
    /// Optional hex-encoded `CRUCIBLE-ELOGSEG` v6 binary segment bytes for this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elogseg_hex: Option<String>,
    /// Optional hex-encoded `RunJournal` `SegmentChainDigest` (typically populated on `expected_final`).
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
    /// Canonical `EventLog` entries committed by this quantum.
    #[serde(default)]
    pub events: Vec<GuestTapeEventRecord>,
    /// Expected post-step cryptographic digests and encoded segment bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_checkpoint: Option<GuestTapeExpectedCheckpoint>,
}

/// Complete `crucible.guest-tape.v1` recording for differential verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestTape {
    /// Wire schema identifier; always [`GUEST_TAPE_SCHEMA_VERSION`].
    pub schema: String,
    /// Scenario genesis header (seed, nodes, lookahead edges, and links).
    pub header: GuestTapeHeader,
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
            steps,
            expected_final,
        }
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
pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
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
                }],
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
                }],
                expected_checkpoint: Some(GuestTapeExpectedCheckpoint {
                    offset_prefix_hex: String::from("aa"),
                    entry_prefix_digest_hex: String::from("bb"),
                    causal_prefix_digest_hex: String::from("cc"),
                    elogseg_hex: Some(String::from("dd")),
                    segment_chain_digest_hex: None,
                    state_root_v0_hex: Some(String::from("ee")),
                }),
            }],
            Some(GuestTapeExpectedCheckpoint {
                offset_prefix_hex: String::from("aa"),
                entry_prefix_digest_hex: String::from("bb"),
                causal_prefix_digest_hex: String::from("cc"),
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
}
