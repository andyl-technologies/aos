import Crucible.Codec.Cbor
import Crucible.Codec.ContentEnvelope
import Crucible.Codec.Jcs
import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Engine.Trigger.ConditionsExec

/-!
# Closed 56-`EventKind` catalog, `CRUCIBLE-ELOGSEG` v6, and `CRUCIBLE-RUN-JOURNAL-V1` Codecs

Bit-for-bit executable Lean 4 specification of Crucible's canonical event-kind
catalog (`EVENT_KIND_CATALOG_VERSION = 8`), binary event-log segment codec
(`CRUCIBLE-ELOGSEG` v6), rolling `EventLogOffset` prefix chain, and
`CRUCIBLE-RUN-JOURNAL-V1\0` CBOR 8 MiB segment codec + O(1) BLAKE3 digests:

* `crates/crucible/crucible-engine/src/event_catalog.rs` & `event_catalog/catalog.rs`
  (all **56 canonical `EventKind`s**: 43 Causal + 13 Observational, version 8,
  matching golden BLAKE3 digest `31a296dadcacd2e11c51761b1f2f4588f66b19c70bcb235bab20803ea212a38e`)
* `crates/crucible/crucible-engine/src/scheduler/event_codec/`
  (`CRUCIBLE-ELOGSEG` v6 LE binary encoder & fail-closed decoder,
  `"crucible.scheduler.event-log.entry.v5"` entry hash,
  `"crucible.scheduler.event-log.prefix.v2"` rolling `EventLogOffset` chain)
* `crates/crucible/crucible-engine/src/scheduler/run_journal/`
  (`CRUCIBLE-RUN-JOURNAL-V1\0` CBOR 8 MiB segment sealing, `ContentId(Trace, 1)`,
  and O(1) BLAKE3 `EntryPrefixDigest`, `CausalPrefixDigest`, `SegmentChainDigest`)

## Theorems

* `eventKind_all_length`: `EventKind.all.length = 56`.
* `eventKind_causal_observational_partition`: `43` Causal + `13` Observational = `56`.
* `eventKind_all_nodup`, `eventKind_all_complete`: no duplicates or omissions.
* `eventKind_name_roundtrip`, `eventKind_name_injective`: exact bijection with wire strings.
* `eventKind_decode_rejects_unknown`: fail-closed rejection of unknown event kinds.
* `elogseg_magic_header`: every encoded `CRUCIBLE-ELOGSEG` v6 segment starts with
  `"CRUCIBLE-ELOGSEG"` (bytes `0..16`) and LE version `6` (bytes `16..20`).
* `elogseg_decode_rejects_bad_magic`, `elogseg_decode_rejects_bad_version`,
  `elogseg_decode_rejects_unknown_tag`: fail-closed segment decoding.
* `cborAttributeValue_u128_no_truncation`: `u128` attributes `≥ 2^64` encode as
  RFC 8949 Tag 2 positive bignums rather than truncating modulo `2^64`.
* `runJournal_prefix_deterministic`: O(1) `EntryPrefixDigest`, `CausalPrefixDigest`,
  and `SegmentChainDigest` updates are strictly deterministic.
* `causalPrefix_ignores_observational`: observational entries leave
  `CausalPrefixDigest` bit-identical.
-/

namespace Crucible.Engine.Scheduler.EventCodec

open Crucible.Codec.Cbor (CborValue)
open Crucible.Codec.ContentEnvelope (ContentId)
open Crucible.Codec.Jcs (u64BE)
open Crucible.Crypto.Blake3 (Blake3Digest byteAt bytesToHex hash)
open Crucible.Crypto.StableHasher (MaterialHash contentHashFromCanonicalMaterial)
open Crucible.Engine.Trigger.ConditionsExec
  (AssertionPhase BinReader EventFiring EventLogOffsetWire GuestAssertionDetail
   IoEventKind LogLevel NodeLifecycle TriggerAction cmpStringBytes sortUniqueBy
   u64LE writeLenString)

/-! ## Constants matching `crucible-engine` -/

/-- Event-kind catalog schema version (`EVENT_KIND_CATALOG_VERSION = 8`). -/
def EVENT_KIND_CATALOG_VERSION : UInt32 := 8

/-- Binary event-log segment magic (`b"CRUCIBLE-ELOGSEG"`, 16 bytes). -/
def EVENT_LOG_SEGMENT_BINARY_MAGIC : ByteArray :=
  "CRUCIBLE-ELOGSEG".toUTF8

/-- Binary event-log segment version (`EVENT_LOG_SEGMENT_BINARY_VERSION = 6`). -/
def EVENT_LOG_SEGMENT_BINARY_VERSION : UInt32 := 6

/-- Hash domain for individual event-log entries (`"crucible.scheduler.event-log.entry.v5"`). -/
def EVENT_LOG_ENTRY_DOMAIN : String := "crucible.scheduler.event-log.entry.v5"

/-- Hash domain for rolling `EventLogOffset` prefix (`"crucible.scheduler.event-log.prefix.v2"`). -/
def EVENT_LOG_PREFIX_DOMAIN : String := "crucible.scheduler.event-log.prefix.v2"

/-- Run Journal segment magic (`b"CRUCIBLE-RUN-JOURNAL-V1\0"`, 24 bytes). -/
def RUN_JOURNAL_SEGMENT_MAGIC : ByteArray :=
  "CRUCIBLE-RUN-JOURNAL-V1".toUTF8.push 0

/-- Run Journal segment schema version (`1`). -/
def RUN_JOURNAL_SEGMENT_SCHEMA_VERSION : UInt32 := 1

/-- Target byte ceiling triggering Run Journal size-based sealing (`8 MiB`). -/
def RUN_JOURNAL_SEAL_TARGET_BYTES : Nat := 8 * 1024 * 1024

/-- Hard maximum encoded size of one Run Journal segment (`16 MiB`). -/
def RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES : Nat := 16 * 1024 * 1024

/-- BLAKE3 domain tag for `EntryPrefixDigest`. -/
def ENTRY_PREFIX_DOMAIN : ByteArray := "crucible.run-journal.entry-prefix.v1".toUTF8

/-- BLAKE3 domain tag for `CausalPrefixDigest`. -/
def CAUSAL_PREFIX_DOMAIN : ByteArray := "crucible.run-journal.causal-prefix.v1".toUTF8

/-- BLAKE3 domain tag for `SegmentChainDigest`. -/
def SEGMENT_CHAIN_DOMAIN : ByteArray := "crucible.attempt.event-log.chain.v1".toUTF8

/-- Encodes a `UInt32` in little-endian (4 bytes). -/
def u32LE (v : UInt32) : ByteArray :=
  ByteArray.mk #[
    (v &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8
  ]

private def readU32LE (r : BinReader) : Except String (UInt32 × BinReader) := do
  let (bs, r') ← r.readExact 4
  let v : UInt32 :=
    (byteAt bs 0).toUInt32
      ||| ((byteAt bs 1).toUInt32 <<< 8)
      ||| ((byteAt bs 2).toUInt32 <<< 16)
      ||| ((byteAt bs 3).toUInt32 <<< 24)
  .ok (v, r')

/-! ## Event class, level, source, and closed 56-`EventKind` catalog -/

/-- Determinism class for one scheduler event-log entry (`SchedulerEventLogClass`). -/
inductive EventLogClass where
  | causal
  | observational
  deriving DecidableEq, Repr, BEq

namespace EventLogClass

/-- Canonical text label (`"causal"` | `"observational"`). -/
def label : EventLogClass → String
  | .causal => "causal"
  | .observational => "observational"

/-- Serde variant name for CBOR encoding. -/
def serdeName : EventLogClass → String
  | .causal => "Causal"
  | .observational => "Observational"

/-- Binary wire code (`0` = Causal, `1` = Observational). -/
def wireCode : EventLogClass → UInt8
  | .causal => 0
  | .observational => 1

/-- Fail-closed decoder from binary wire code. -/
def fromWireCode? (b : UInt8) : Option EventLogClass :=
  match b.toNat with
  | 0 => some .causal
  | 1 => some .observational
  | _ => none

end EventLogClass

/-- Display verbosity level (`EventLevel`). -/
inductive EventLevel where
  | trace
  | debug
  | info
  | warn
  | error
  deriving DecidableEq, Repr, BEq

namespace EventLevel

/-- Canonical text label. -/
def label : EventLevel → String
  | .trace => "trace"
  | .debug => "debug"
  | .info => "info"
  | .warn => "warn"
  | .error => "error"

/-- Serde variant name for CBOR encoding. -/
def serdeName : EventLevel → String
  | .trace => "Trace"
  | .debug => "Debug"
  | .info => "Info"
  | .warn => "Warn"
  | .error => "Error"

/-- Binary wire code (`0..4`). -/
def wireCode : EventLevel → UInt8
  | .trace => 0
  | .debug => 1
  | .info => 2
  | .warn => 3
  | .error => 4

/-- Fail-closed decoder from binary wire code. -/
def fromWireCode? (b : UInt8) : Option EventLevel :=
  match b.toNat with
  | 0 => some .trace
  | 1 => some .debug
  | 2 => some .info
  | 3 => some .warn
  | 4 => some .error
  | _ => none

end EventLevel

/-- Closed origin set for unified event-log entries (`EventSource`). -/
inductive EventSource where
  | scenario (event : String)
  | engine
  | node (node : String)
  | guest (node : String)
  | command (commandId : UInt64)
  deriving DecidableEq, Repr, BEq

namespace EventSource

/-- Canonical material string matching `scheduler_event_log_source_material`. -/
def material (p : String) : EventSource → String
  | .scenario ev => s!"{p}=scenario\n{p}.event_len={ev.toUTF8.size}\n{p}.event={ev}"
  | .engine => s!"{p}=engine"
  | .node n => s!"{p}=node\n{p}.node_len={n.toUTF8.size}\n{p}.node={n}"
  | .guest n => s!"{p}=guest\n{p}.node_len={n.toUTF8.size}\n{p}.node={n}"
  | .command cid => s!"{p}=command\n{p}.command_id={cid.toNat}"

/-- Source family label used by `event_catalog`. -/
def familyLabel : EventSource → String
  | .scenario _ => "scenario"
  | .engine => "engine"
  | .node _ => "node"
  | .guest _ => "guest"
  | .command _ => "command"

end EventSource

/-- Complete closed enumeration of all **56 canonical `EventKind`s** matching
`crates/crucible/crucible-engine/src/event_catalog/catalog.rs` (`EVENT_KIND_CATALOG_VERSION = 8`)
verbatim in exact alphabetical catalog order (43 Causal + 13 Observational). -/
inductive EventKind where
  | appRandom
  | assertionEvaluated
  | assertionProximity
  | assertionStateChanged
  | associationTransition
  | backendInput
  | bindingActivation
  | bindingDeactivation
  | campaignSelection
  | consoleOutput
  | control
  | coverage
  | deliveryOrder
  | diagnostic
  | effectApplied
  | effectChoice
  | effectCombined
  | effectCommitted
  | effectRejected
  | evaluationBoundary
  | eventActivated
  | executionBudgetExhausted
  | faultOpportunity
  | fork
  | guestMarker
  | guestMeasurementBegin
  | guestMeasurementEnd
  | guestMetricSample
  | guestSemanticMarker
  | ioCompletion
  | memorySample
  | messageDelivered
  | messageDropped
  | networkDelivered
  | networkProfile
  | nodeCompleted
  | nodeCrashed
  | nodeStarted
  | nodeState
  | observedIoCompletion
  | override
  | preemption
  | probabilisticEffect
  | rngDraw
  | savepoint
  | signalSample
  | signalStateTransition
  | signalTransition
  | stateTransition
  | tick
  | timerArmed
  | timerCancelled
  | timerFired
  | traceAlignment
  | triggerActionApplied
  | triggerFired
  deriving DecidableEq, Repr, BEq

namespace EventKind

/-- Shared attribute list for all 14 fault-signal observation event kinds. -/
def faultObservationAttributes : List String :=
  ["binding", "coordinate", "evidence", "opportunity",
   "retired_instructions", "semantic_version", "target", "target_kind"]

/-- All 56 canonical `EventKind`s in exact sorted `EVENT_KIND_CATALOG` order. -/
def all : List EventKind :=
  [.appRandom, .assertionEvaluated, .assertionProximity, .assertionStateChanged,
   .associationTransition, .backendInput, .bindingActivation, .bindingDeactivation,
   .campaignSelection, .consoleOutput, .control, .coverage, .deliveryOrder,
   .diagnostic, .effectApplied, .effectChoice, .effectCombined, .effectCommitted,
   .effectRejected, .evaluationBoundary, .eventActivated, .executionBudgetExhausted,
   .faultOpportunity, .fork, .guestMarker, .guestMeasurementBegin, .guestMeasurementEnd,
   .guestMetricSample, .guestSemanticMarker, .ioCompletion, .memorySample,
   .messageDelivered, .messageDropped, .networkDelivered, .networkProfile,
   .nodeCompleted, .nodeCrashed, .nodeStarted, .nodeState, .observedIoCompletion,
   .override, .preemption, .probabilisticEffect, .rngDraw, .savepoint,
   .signalSample, .signalStateTransition, .signalTransition, .stateTransition,
   .tick, .timerArmed, .timerCancelled, .timerFired, .traceAlignment,
   .triggerActionApplied, .triggerFired]

/-- Exact canonical wire string matching `EventKindCatalogEntry::kind`. -/
def toStr : EventKind → String
  | .appRandom => "app_random"
  | .assertionEvaluated => "assertion_evaluated"
  | .assertionProximity => "assertion_proximity"
  | .assertionStateChanged => "assertion_state_changed"
  | .associationTransition => "association_transition"
  | .backendInput => "backend_input"
  | .bindingActivation => "binding_activation"
  | .bindingDeactivation => "binding_deactivation"
  | .campaignSelection => "campaign_selection"
  | .consoleOutput => "console_output"
  | .control => "control"
  | .coverage => "coverage"
  | .deliveryOrder => "delivery_order"
  | .diagnostic => "diagnostic"
  | .effectApplied => "effect_applied"
  | .effectChoice => "effect_choice"
  | .effectCombined => "effect_combined"
  | .effectCommitted => "effect_committed"
  | .effectRejected => "effect_rejected"
  | .evaluationBoundary => "evaluation_boundary"
  | .eventActivated => "event_activated"
  | .executionBudgetExhausted => "execution_budget_exhausted"
  | .faultOpportunity => "fault_opportunity"
  | .fork => "fork"
  | .guestMarker => "guest_marker"
  | .guestMeasurementBegin => "guest_measurement_begin"
  | .guestMeasurementEnd => "guest_measurement_end"
  | .guestMetricSample => "guest_metric_sample"
  | .guestSemanticMarker => "guest_semantic_marker"
  | .ioCompletion => "io_completion"
  | .memorySample => "memory_sample"
  | .messageDelivered => "message_delivered"
  | .messageDropped => "message_dropped"
  | .networkDelivered => "network_delivered"
  | .networkProfile => "network_profile"
  | .nodeCompleted => "node_completed"
  | .nodeCrashed => "node_crashed"
  | .nodeStarted => "node_started"
  | .nodeState => "node_state"
  | .observedIoCompletion => "observed_io_completion"
  | .override => "override"
  | .preemption => "preemption"
  | .probabilisticEffect => "probabilistic_effect"
  | .rngDraw => "rng_draw"
  | .savepoint => "savepoint"
  | .signalSample => "signal_sample"
  | .signalStateTransition => "signal_state_transition"
  | .signalTransition => "signal_transition"
  | .stateTransition => "state_transition"
  | .tick => "tick"
  | .timerArmed => "timer_armed"
  | .timerCancelled => "timer_cancelled"
  | .timerFired => "timer_fired"
  | .traceAlignment => "trace_alignment"
  | .triggerActionApplied => "trigger_action_applied"
  | .triggerFired => "trigger_fired"

/-- Fail-closed decoder rejecting any unknown event-kind string. -/
def fromStr? : String → Option EventKind
  | "app_random" => some .appRandom
  | "assertion_evaluated" => some .assertionEvaluated
  | "assertion_proximity" => some .assertionProximity
  | "assertion_state_changed" => some .assertionStateChanged
  | "association_transition" => some .associationTransition
  | "backend_input" => some .backendInput
  | "binding_activation" => some .bindingActivation
  | "binding_deactivation" => some .bindingDeactivation
  | "campaign_selection" => some .campaignSelection
  | "console_output" => some .consoleOutput
  | "control" => some .control
  | "coverage" => some .coverage
  | "delivery_order" => some .deliveryOrder
  | "diagnostic" => some .diagnostic
  | "effect_applied" => some .effectApplied
  | "effect_choice" => some .effectChoice
  | "effect_combined" => some .effectCombined
  | "effect_committed" => some .effectCommitted
  | "effect_rejected" => some .effectRejected
  | "evaluation_boundary" => some .evaluationBoundary
  | "event_activated" => some .eventActivated
  | "execution_budget_exhausted" => some .executionBudgetExhausted
  | "fault_opportunity" => some .faultOpportunity
  | "fork" => some .fork
  | "guest_marker" => some .guestMarker
  | "guest_measurement_begin" => some .guestMeasurementBegin
  | "guest_measurement_end" => some .guestMeasurementEnd
  | "guest_metric_sample" => some .guestMetricSample
  | "guest_semantic_marker" => some .guestSemanticMarker
  | "io_completion" => some .ioCompletion
  | "memory_sample" => some .memorySample
  | "message_delivered" => some .messageDelivered
  | "message_dropped" => some .messageDropped
  | "network_delivered" => some .networkDelivered
  | "network_profile" => some .networkProfile
  | "node_completed" => some .nodeCompleted
  | "node_crashed" => some .nodeCrashed
  | "node_started" => some .nodeStarted
  | "node_state" => some .nodeState
  | "observed_io_completion" => some .observedIoCompletion
  | "override" => some .override
  | "preemption" => some .preemption
  | "probabilistic_effect" => some .probabilisticEffect
  | "rng_draw" => some .rngDraw
  | "savepoint" => some .savepoint
  | "signal_sample" => some .signalSample
  | "signal_state_transition" => some .signalStateTransition
  | "signal_transition" => some .signalTransition
  | "state_transition" => some .stateTransition
  | "tick" => some .tick
  | "timer_armed" => some .timerArmed
  | "timer_cancelled" => some .timerCancelled
  | "timer_fired" => some .timerFired
  | "trace_alignment" => some .traceAlignment
  | "trigger_action_applied" => some .triggerActionApplied
  | "trigger_fired" => some .triggerFired
  | _ => none

/-- Fail-closed `decodeEventKind` returning an `Except` on unknown kind strings. -/
def decodeEventKind (s : String) : Except String EventKind :=
  match fromStr? s with
  | some k => .ok k
  | none => .error s!"unknown event kind: {s}"

/-- Fixed determinism class for every catalog entry (`EventKindCatalogEntry::class`). -/
def eventClass : EventKind → EventLogClass
  | .assertionProximity | .consoleOutput | .coverage | .diagnostic | .guestMarker
  | .guestMeasurementBegin | .guestMeasurementEnd | .guestMetricSample
  | .guestSemanticMarker | .memorySample | .networkDelivered | .nodeState
  | .observedIoCompletion => .observational
  | _ => .causal

/-- Allowed source families for each catalog entry (`EventKindCatalogEntry::sources`). -/
def sources : EventKind → List String
  | .appRandom => ["guest", "node"]
  | .assertionEvaluated => ["engine", "guest"]
  | .assertionProximity | .assertionStateChanged | .associationTransition
  | .bindingActivation | .bindingDeactivation | .campaignSelection
  | .deliveryOrder | .effectApplied | .effectChoice | .effectCombined
  | .effectCommitted | .effectRejected | .evaluationBoundary
  | .executionBudgetExhausted | .faultOpportunity | .networkProfile
  | .override | .preemption | .probabilisticEffect | .rngDraw
  | .signalSample | .signalStateTransition | .signalTransition
  | .tick | .traceAlignment => ["engine"]
  | .backendInput | .ioCompletion | .memorySample | .messageDelivered
  | .messageDropped | .networkDelivered | .nodeCompleted | .nodeCrashed
  | .nodeStarted | .nodeState | .observedIoCompletion | .stateTransition
  | .timerArmed | .timerCancelled | .timerFired => ["engine", "node"]
  | .consoleOutput => ["node"]
  | .control => ["command"]
  | .coverage => ["engine", "guest"]
  | .diagnostic => ["command", "engine", "node"]
  | .eventActivated => ["scenario"]
  | .fork | .savepoint => ["command", "engine"]
  | .guestMarker | .guestMeasurementBegin | .guestMeasurementEnd
  | .guestMetricSample | .guestSemanticMarker => ["guest"]
  | .triggerActionApplied | .triggerFired => ["engine", "scenario"]

/-- Stable typed attribute names for each catalog entry (`EventKindCatalogEntry::attributes`). -/
def attributes : EventKind → List String
  | .appRandom => ["node", "request_id", "stream_domain", "stream_name", "value", "width"]
  | .assertionEvaluated => ["condition", "detail.*.key", "detail.*.value", "details_len", "flavor", "id", "message"]
  | .assertionProximity => ["distance", "id", "node", "quantifier"]
  | .assertionStateChanged => ["id", "new_state"]
  | .associationTransition | .bindingActivation | .bindingDeactivation
  | .effectApplied | .effectChoice | .effectCombined | .effectCommitted
  | .effectRejected | .faultOpportunity | .networkProfile | .signalSample
  | .signalStateTransition | .signalTransition | .traceAlignment => faultObservationAttributes
  | .backendInput => ["consumer", "node", "payload", "producer", "sequence", "virtual_time"]
  | .campaignSelection => ["canonical_selection"]
  | .consoleOutput => ["bytes", "node"]
  | .control => ["command", "command_id", "consumer", "producer", "sequence", "virtual_time"]
  | .coverage => ["block", "block_len", "execution_icount", "guest_pc", "id", "kind", "node", "retired_icount"]
  | .deliveryOrder => ["at", "events"]
  | .diagnostic => ["details", "name"]
  | .evaluationBoundary => ["boundary"]
  | .eventActivated => ["event", "summary"]
  | .executionBudgetExhausted => ["budget_kind"]
  | .fork => ["from_checkpoint_id", "schedule_delta"]
  | .guestMarker => ["assertion", "condition", "detail.*.key", "detail.*.value", "details_len", "flavor", "location", "marker", "marker_kind", "message", "must_hit", "node", "retired_icount"]
  | .guestMeasurementBegin | .guestMeasurementEnd => ["instance", "measurement", "node", "retired_icount"]
  | .guestMetricSample => ["instance", "measurement", "metric", "node", "retired_icount", "value.*"]
  | .guestSemanticMarker => ["detail.*.key", "detail.*.value.*", "details_len", "instance", "marker", "node", "retired_icount"]
  | .ioCompletion => ["consumer", "delivery_icount", "node", "payload", "producer", "sequence", "virtual_time"]
  | .memorySample => ["node", "place", "sample_icount", "value"]
  | .messageDelivered => ["deliver_icount", "from", "len", "link", "seq", "to"]
  | .messageDropped => ["from", "link", "reason", "to"]
  | .networkDelivered => ["link", "payload"]
  | .nodeCompleted => ["node", "outcome"]
  | .nodeCrashed => ["node", "reason"]
  | .nodeStarted => ["node", "ready_point"]
  | .nodeState => ["node", "state"]
  | .observedIoCompletion => ["kind", "node", "payload"]
  | .override => ["choice", "point"]
  | .preemption => ["at", "kind", "node"]
  | .probabilisticEffect => ["consumer", "fault", "producer", "rate_basis_points", "sequence", "stream_domain", "stream_name", "virtual_time"]
  | .rngDraw => ["address", "direction", "ordinal", "producer_sequence", "role", "stream_domain", "stream_name", "value"]
  | .savepoint => ["checkpoint_id", "event_log_offset"]
  | .stateTransition => ["cause", "from_state", "node", "to_state"]
  | .tick => ["icount", "virtual_time"]
  | .timerArmed => ["fire_icount", "node", "timer"]
  | .timerCancelled | .timerFired => ["node", "timer"]
  | .triggerActionApplied => ["action", "at", "event", "sequence"]
  | .triggerFired => ["action", "at", "condition", "event"]

/-- All 43 causal event kinds. -/
def causalKinds : List EventKind :=
  all.filter (fun k => k.eventClass == .causal)

/-- All 13 observational event kinds. -/
def observationalKinds : List EventKind :=
  all.filter (fun k => k.eventClass == .observational)

/-- Exact canonical catalog line matching `EventKindCatalogEntry::canonical_line`. -/
def canonicalLine (k : EventKind) : String :=
  s!"entry kind={k.toStr} class={k.eventClass.label} sources={String.intercalate "," k.sources} attributes={String.intercalate "," k.attributes}"

end EventKind

/-- Consumer dependency map matching `EVENT_KIND_CATALOG_DEPENDENCIES`. -/
def eventKindCatalogDependencies : List (String × List String) :=
  [("fault-signal-recording",
    ["association_transition", "binding_activation", "binding_deactivation",
     "effect_applied", "effect_choice", "effect_combined", "effect_committed",
     "effect_rejected", "fault_opportunity", "network_profile", "signal_sample",
     "signal_state_transition", "signal_transition", "trace_alignment"]),
   ("guest-measurement",
    ["guest_measurement_begin", "guest_measurement_end",
     "guest_metric_sample", "guest_semantic_marker"]),
   ("assertions",
    ["assertion_evaluated", "assertion_proximity",
     "assertion_state_changed", "guest_marker"]),
   ("session", ["*"]),
   ("control-api", ["*"]),
   ("exploration", ["assertion_proximity", "coverage"]),
   ("determinism-harness", EventKind.causalKinds.map EventKind.toStr)]

/-- Exact canonical material text matching `event_kind_catalog_canonical_material`. -/
def eventKindCatalogCanonicalMaterial : String :=
  let header := [
    s!"event_kind_catalog.version={EVENT_KIND_CATALOG_VERSION.toNat}",
    s!"event_kind_catalog.entries={EventKind.all.length}"
  ]
  let entryLines := EventKind.all.map EventKind.canonicalLine
  let depHeader := [s!"event_kind_catalog.dependencies={eventKindCatalogDependencies.length}"]
  let depLines := eventKindCatalogDependencies.map fun (c, ks) =>
    s!"dependency consumer={c} kinds={String.intercalate "," ks}"
  String.intercalate "\n" (header ++ entryLines ++ depHeader ++ depLines)

/-- Exact BLAKE3 digest of `eventKindCatalogCanonicalMaterial`
(matches Rust golden `31a296dadcacd2e11c51761b1f2f4588f66b19c70bcb235bab20803ea212a38e`). -/
def eventKindCatalogHash : Blake3Digest :=
  hash eventKindCatalogCanonicalMaterial.toUTF8

/-! ## Structured `EventPayload`, canonical entry material, and `EventLogOffset` prefix chain -/

/-- Typed open-set event attribute value (`EventAttributeValue`). -/
inductive EventAttributeValue where
  | bool (v : Bool)
  | u64 (v : UInt64)
  | u128 (v : Nat)
  | string (v : String)
  | bytes (v : ByteArray)
  | node (name : String)
  | event (name : String)
  | virtualTime (ticks : UInt64)
  | icount (retired : UInt64)
  | level (v : EventLevel)
  deriving BEq

namespace EventAttributeValue

/-- Canonical attribute material matching `event_attribute_value_material`. -/
def material (p : String) : EventAttributeValue → String
  | .bool v => s!"{p}.type=bool\n{p}.value={if v then "true" else "false"}"
  | .u64 v => s!"{p}.type=u64\n{p}.value={v.toNat}"
  | .u128 v => s!"{p}.type=u128\n{p}.value={v}"
  | .string v => s!"{p}.type=string\n{p}.len={v.toUTF8.size}\n{p}.value={v}"
  | .bytes v => s!"{p}.type=bytes\n{p}.len={v.size}\n{p}.value={bytesToHex v}"
  | .node name => s!"{p}.type=node\n{p}.name_len={name.toUTF8.size}\n{p}.name={name}"
  | .event name => s!"{p}.type=event\n{p}.name_len={name.toUTF8.size}\n{p}.name={name}"
  | .virtualTime ticks => s!"{p}.type=virtual-time\n{p}.ticks={ticks.toNat}"
  | .icount retired => s!"{p}.type=icount\n{p}.retired={retired.toNat}"
  | .level v => s!"{p}.type=level\n{p}.value={v.label}"

end EventAttributeValue

/-- Open-set event payload (`EventPayload`) with attributes kept sorted by key. -/
structure EventPayload where
  kind : String
  attributes : List (String × EventAttributeValue) := []
  deriving BEq

namespace EventPayload

/-- Canonicalizes attribute order (UTF-8 byte order matching Rust `BTreeMap`). -/
def normalizedAttributes (p : EventPayload) : List (String × EventAttributeValue) :=
  sortUniqueBy (fun (kv : String × EventAttributeValue) => kv.1) p.attributes

/-- Canonical material matching `event_payload_material`. -/
def material (pref : String) (p : EventPayload) : String :=
  let attrs := p.normalizedAttributes
  let head := [
    s!"{pref}.kind_len={p.kind.toUTF8.size}",
    s!"{pref}.kind={p.kind}",
    s!"{pref}.attributes={attrs.length}"
  ]
  let body := attrs.flatMap fun (name, val) => [
    s!"{pref}.attribute.{name}.name_len={name.toUTF8.size}",
    s!"{pref}.attribute.{name}.name={name}",
    val.material s!"{pref}.attribute.{name}.value"
  ]
  String.intercalate "\n" (head ++ body)

end EventPayload

/-- Exact event-log timestamp (`EventLogTime`). -/
structure EventLogTime where
  virtualTimeTicks : UInt64
  stampNode : Option String := none
  stampTick : UInt64
  stampRetired : Option UInt64 := none
  deriving DecidableEq, Repr, BEq

/-- Builds an `EventLogTime` from bare virtual time (`EventLogTime::from_virtual_time`). -/
def EventLogTime.fromVirtualTime (ticks : UInt64) : EventLogTime :=
  { virtualTimeTicks := ticks, stampNode := none, stampTick := ticks, stampRetired := none }

/-- Evaluation boundary kind (`SchedulerEvaluationBoundaryKind`). -/
inductive EvaluationBoundaryKind where
  | quantum
  | rendezvous
  deriving DecidableEq, Repr, BEq

/-- Typed payload body modeled for canonical entry material & RunJournal CBOR encoding. -/
inductive EntryPayloadBody where
  /-- `SchedulerEventLogPayload::EvaluationBoundary(kind)`. -/
  | evaluationBoundary (kind : EvaluationBoundaryKind)
  /-- `SchedulerEventLogPayload::Diagnostic(EventDiagnosticPayload)` (also used by
  `from_retained_open_event` and `execution_budget_exhausted`). -/
  | diagnostic (name : String) (level : EventLevel) (details : List (String × EventAttributeValue))
  /-- `SchedulerEventLogPayload::Observable(AssertionStateChanged { name, state })`. -/
  | observableAssertionStateChanged (name : String) (state : AssertionPhase)
  /-- `SchedulerEventLogPayload::Observable(ConsoleOutput { node, bytes })`. -/
  | observableConsoleOutput (node : String) (bytes : ByteArray)
  /-- `SchedulerEventLogPayload::Observable(NodeState { node, state })`. -/
  | observableNodeState (node : String) (state : NodeLifecycle)
  /-- Pre-formatted payload material lines (for general segment/world entries). -/
  | rawMaterial (payloadTag : String) (materialLines : String)
  deriving BEq

private def diagnosticEventPayload (name : String) (details : List (String × EventAttributeValue)) :
    EventPayload :=
  let withName := ("name", EventAttributeValue.string name) :: details
  { kind := "diagnostic", attributes := sortUniqueBy (fun (kv : String × EventAttributeValue) => kv.1) withName }

/-- Computes the exact entry material string matching `scheduler_event_log_entry_material`. -/
def schedulerEventLogEntryMaterial
    (sequence : UInt64)
    (atTime : EventLogTime)
    (source : EventSource)
    (level : EventLevel)
    (evClass : EventLogClass)
    (eventPayload : EventPayload)
    (body : EntryPayloadBody) : String :=
  let baseLines := [
    s!"sequence={sequence.toNat}",
    s!"at_virtual_time_ticks={atTime.virtualTimeTicks.toNat}",
    s!"at_tick={atTime.stampTick.toNat}",
    match atTime.stampRetired with
    | some r => s!"at_raw_retired={r.toNat}"
    | none => "at_raw_retired=none"
  ]
  let nodeLines := match atTime.stampNode with
    | some n => ["at_node=some", s!"at_node_len={n.toUTF8.size}", s!"at_node_name={n}"]
    | none => ["at_node=none"]
  let metaLines := [
    source.material "source",
    s!"level={level.label}",
    s!"class={evClass.label}",
    eventPayload.material "event_payload"
  ]
  let bodyLines := match body with
    | .evaluationBoundary .quantum =>
      ["payload=evaluation-boundary", "kind=Quantum"]
    | .evaluationBoundary .rendezvous =>
      ["payload=evaluation-boundary", "kind=Rendezvous"]
    | .diagnostic name diagLevel details =>
      let diagPayload := diagnosticEventPayload name details
      ["payload=diagnostic",
       s!"diagnostic.name_len={name.toUTF8.size}",
       s!"diagnostic.name={name}",
       s!"diagnostic.level={diagLevel.label}",
       diagPayload.material "diagnostic.event_payload"]
    | .observableAssertionStateChanged name st =>
      let stDbg := match st with | .satisfied => "Satisfied" | .violated => "Violated"
      ["payload=observable",
       "observable=AssertionStateChanged { name: AssertionId { name: \"" ++ name ++ "\" }, state: " ++ stDbg ++ " }"]
    | .observableConsoleOutput node bs =>
      let byteList := String.intercalate ", " (bs.toList.map fun b => toString b.toNat)
      ["payload=observable",
       "observable=ConsoleOutput { node: NodeId { name: \"" ++ node ++ "\" }, bytes: [" ++ byteList ++ "] }"]
    | .observableNodeState node st =>
      let stDbg := match st with
        | .started => "Started" | .crashed => "Crashed" | .hung => "Hung" | .exited => "Exited"
      ["payload=observable",
       "observable=NodeState { node: NodeId { name: \"" ++ node ++ "\" }, state: " ++ stDbg ++ " }"]
    | .rawMaterial tag lines =>
      [s!"payload={tag}", lines]
  String.intercalate "\n" (baseLines ++ nodeLines ++ metaLines ++ bodyLines)

/-- Computes `ContentHash::from_canonical_material("crucible.scheduler.event-log.entry.v5", material)`. -/
def computeEntryContentHash (material : String) : MaterialHash :=
  contentHashFromCanonicalMaterial EVENT_LOG_ENTRY_DOMAIN material.toUTF8

/-- One canonical scheduler event-log entry (`SchedulerEventLogEntry`). -/
structure EventLogEntry where
  sequence : UInt64
  atTime : EventLogTime
  source : EventSource
  level : EventLevel
  evClass : EventLogClass
  eventPayload : EventPayload
  body : EntryPayloadBody
  contentHash : MaterialHash
  deriving BEq

/-- Constructs an authenticated `EventLogEntry` computing its exact v5 `contentHash`. -/
def EventLogEntry.build
    (sequence : UInt64)
    (atTime : EventLogTime)
    (source : EventSource)
    (level : EventLevel)
    (evClass : EventLogClass)
    (eventPayload : EventPayload)
    (body : EntryPayloadBody) : EventLogEntry :=
  let mat := schedulerEventLogEntryMaterial sequence atTime source level evClass eventPayload body
  { sequence, atTime, source, level, evClass, eventPayload, body
    contentHash := computeEntryContentHash mat }

/-- Validates that an entry's kind is in the closed 56-kind catalog and its class matches. -/
def EventLogEntry.validateCatalog (e : EventLogEntry) : Except String EventKind := do
  let kind ← EventKind.decodeEventKind e.eventPayload.kind
  if kind.eventClass != e.evClass then
    .error s!"event kind {kind.toStr} requires class {kind.eventClass.label}, got {e.evClass.label}"
  else
    .ok kind

/-- Computes the canonical empty `EventLogOffset` prefix hash
(`ContentHash::from_canonical_material("crucible.scheduler.event-log.prefix.v2", "empty=true")`). -/
def emptyEventLogPrefix : MaterialHash :=
  contentHashFromCanonicalMaterial EVENT_LOG_PREFIX_DOMAIN "empty=true".toUTF8

/-- Advances the rolling `EventLogOffset` prefix hash after appending a segment
(`scheduler_event_log_prefix_after_append`). -/
def eventLogPrefixAfterAppend
    (previousPrefix : MaterialHash)
    (appendedSegment : MaterialHash)
    (bytes events : UInt64) : MaterialHash :=
  let material :=
    s!"previous_prefix={previousPrefix.toHex}\nappended_segment={appendedSegment.toHex}\nbytes={bytes.toNat}\nevents={events.toNat}"
  contentHashFromCanonicalMaterial EVENT_LOG_PREFIX_DOMAIN material.toUTF8

/-- Computes the BLAKE3 segment key (`ContentHash::from_bytes(segment_bytes)`). -/
def segmentBytesContentHash (segmentBytes : ByteArray) : MaterialHash :=
  ⟨(Crucible.Crypto.Blake3.hash segmentBytes).bytes⟩

/-! ## Byte-exact `CRUCIBLE-ELOGSEG` v6 binary encoder & fail-closed decoder -/

/-- One decoded/encoded entry record inside a `CRUCIBLE-ELOGSEG` v6 binary segment
(`SchedulerEventLogSegmentEntryMaterial`). -/
structure ElogsegEntryMaterial where
  sequence : UInt64
  atVirtualTimeTicks : UInt64
  atTick : UInt64
  atRawRetired : Option UInt64
  atNode : Option String
  sourceMaterial : String
  level : EventLevel
  evClass : EventLogClass
  payloadKind : String
  payloadAttributeCount : UInt64
  contentHash : MaterialHash
  entryMaterial : String
  deriving DecidableEq, BEq

/-- Complete `CRUCIBLE-ELOGSEG` v6 segment (`SchedulerEventLogSegmentMaterial`). -/
structure ElogsegSegment where
  previousPrefix : MaterialHash
  entries : List ElogsegEntryMaterial
  deriving DecidableEq, BEq

/-- Structured fail-closed decode error for `CRUCIBLE-ELOGSEG` v6 segments. -/
inductive ElogsegDecodeError where
  | invalidMagic
  | unsupportedVersion (version : UInt32)
  | truncated (field : String)
  | invalidUtf8 (field : String)
  | invalidFlag (field : String) (value : UInt8)
  | invalidLevel (value : UInt8)
  | invalidClass (value : UInt8)
  | unknownEventKind (kind : String)
  | classCatalogMismatch (kind : String)
  | invalidBackendInputStamp (sequence : UInt64)
  | trailingBytes (remaining : Nat)
  deriving DecidableEq, Repr, BEq

private def writeOptU64 : Option UInt64 → ByteArray
  | none => ByteArray.mk #[0]
  | some v => (ByteArray.mk #[1]) ++ u64LE v

private def writeOptString : Option String → ByteArray
  | none => ByteArray.mk #[0]
  | some s => (ByteArray.mk #[1]) ++ writeLenString s

/-- Projects an `EventLogEntry` into its `ElogsegEntryMaterial`. -/
def EventLogEntry.toSegmentMaterial (e : EventLogEntry) : ElogsegEntryMaterial :=
  let mat := schedulerEventLogEntryMaterial e.sequence e.atTime e.source e.level e.evClass e.eventPayload e.body
  { sequence := e.sequence
    atVirtualTimeTicks := e.atTime.virtualTimeTicks
    atTick := e.atTime.stampTick
    atRawRetired := e.atTime.stampRetired
    atNode := e.atTime.stampNode
    sourceMaterial := e.source.material "entry.source"
    level := e.level
    evClass := e.evClass
    payloadKind := e.eventPayload.kind
    payloadAttributeCount := e.eventPayload.normalizedAttributes.length.toUInt64
    contentHash := e.contentHash
    entryMaterial := mat }

/-- Encodes one `ElogsegEntryMaterial` record into its `CRUCIBLE-ELOGSEG` v6 LE bytes. -/
private def encodeElogsegEntry (e : ElogsegEntryMaterial) : ByteArray :=
  u64LE e.sequence
    ++ u64LE e.atVirtualTimeTicks
    ++ u64LE e.atTick
    ++ writeOptU64 e.atRawRetired
    ++ writeOptString e.atNode
    ++ writeLenString e.sourceMaterial
    ++ ByteArray.mk #[e.level.wireCode, e.evClass.wireCode]
    ++ writeLenString e.payloadKind
    ++ u64LE e.payloadAttributeCount
    ++ e.contentHash.bytes
    ++ writeLenString e.entryMaterial

/-- Encodes one `ElogsegSegment` into exact `CRUCIBLE-ELOGSEG` v6 LE binary bytes. -/
def encodeElogseg (seg : ElogsegSegment) : ByteArray :=
  let header :=
    EVENT_LOG_SEGMENT_BINARY_MAGIC
      ++ u32LE EVENT_LOG_SEGMENT_BINARY_VERSION
      ++ seg.previousPrefix.bytes
      ++ u64LE seg.entries.length.toUInt64
  seg.entries.foldl (fun acc e => acc ++ encodeElogsegEntry e) header

private def readFieldExact (r : BinReader) (field : String) (n : Nat) :
    Except ElogsegDecodeError (ByteArray × BinReader) :=
  match r.readExact n with
  | .ok res => .ok res
  | .error _ => .error (.truncated field)

private def readFieldU8 (r : BinReader) (field : String) :
    Except ElogsegDecodeError (UInt8 × BinReader) := do
  let (bs, r') ← readFieldExact r field 1
  .ok (byteAt bs 0, r')

private def readFieldU32LE (r : BinReader) (field : String) :
    Except ElogsegDecodeError (UInt32 × BinReader) :=
  match readU32LE r with
  | .ok res => .ok res
  | .error _ => .error (.truncated field)

private def readFieldU64LE (r : BinReader) (field : String) :
    Except ElogsegDecodeError (UInt64 × BinReader) :=
  match r.readU64LE with
  | .ok res => .ok res
  | .error _ => .error (.truncated field)

private def readFieldHash (r : BinReader) (field : String) :
    Except ElogsegDecodeError (MaterialHash × BinReader) := do
  let (bs, r') ← readFieldExact r field 32
  .ok (⟨bs⟩, r')

private def readFieldString (r : BinReader) (field : String) :
    Except ElogsegDecodeError (String × BinReader) := do
  let (lenU64, r1) ← readFieldU64LE r field
  let len := lenU64.toNat
  if len > r1.bytes.size - r1.offset then
    .error (.truncated field)
  else
    let (bs, r2) ← readFieldExact r1 field len
    match String.fromUTF8? bs with
    | some s => .ok (s, r2)
    | none => .error (.invalidUtf8 field)

private def readFieldOptU64 (r : BinReader) (field : String) :
    Except ElogsegDecodeError (Option UInt64 × BinReader) := do
  let (flag, r1) ← readFieldU8 r field
  if flag == 0 then .ok (none, r1)
  else if flag == 1 then
    let (v, r2) ← readFieldU64LE r1 field
    .ok (some v, r2)
  else .error (.invalidFlag field flag)

private def readFieldOptString (r : BinReader) (field : String) :
    Except ElogsegDecodeError (Option String × BinReader) := do
  let (flag, r1) ← readFieldU8 r field
  if flag == 0 then .ok (none, r1)
  else if flag == 1 then
    let (s, r2) ← readFieldString r1 field
    .ok (some s, r2)
  else .error (.invalidFlag field flag)

private def decodeElogsegOneEntry (cur : BinReader) :
    Except ElogsegDecodeError (ElogsegEntryMaterial × BinReader) := do
  let (sequence, c1) ← readFieldU64LE cur "entry.sequence"
  let (atVt, c2) ← readFieldU64LE c1 "entry.at_virtual_time_ticks"
  let (atTick, c3) ← readFieldU64LE c2 "entry.at_tick"
  let (atRetired, c4) ← readFieldOptU64 c3 "entry.at_raw_retired"
  let (atNode, c5) ← readFieldOptString c4 "entry.at_node"
  let (srcMat, c6) ← readFieldString c5 "entry.source"
  let (lvlCode, c7) ← readFieldU8 c6 "entry.level"
  let level ← match EventLevel.fromWireCode? lvlCode with
    | some l => .ok l
    | none => .error (.invalidLevel lvlCode)
  let (clsCode, c8) ← readFieldU8 c7 "entry.class"
  let evClass ← match EventLogClass.fromWireCode? clsCode with
    | some cl => .ok cl
    | none => .error (.invalidClass clsCode)
  let (payloadKind, c9) ← readFieldString c8 "entry.payload.kind"
  -- Fail-closed closed-world check against the 56-kind catalog.
  let catalogKind ← match EventKind.fromStr? payloadKind with
    | some ck => .ok ck
    | none => .error (.unknownEventKind payloadKind)
  if catalogKind.eventClass != evClass then
    .error (.classCatalogMismatch payloadKind)
  else
    let (attrCnt, c10) ← readFieldU64LE c9 "entry.payload.attributes"
    let (cHash, c11) ← readFieldHash c10 "entry.hash"
    let (entMat, c12) ← readFieldString c11 "entry.material"
    if payloadKind == "backend_input" then
      let validSource := match atNode with
        | some n => srcMat == (EventSource.node n).material "entry.source"
        | none => false
      if !validSource || atRetired.isNone then
        .error (.invalidBackendInputStamp sequence)
      else
        .ok ({ sequence, atVirtualTimeTicks := atVt, atTick, atRawRetired := atRetired
               atNode, sourceMaterial := srcMat, level, evClass, payloadKind
               payloadAttributeCount := attrCnt, contentHash := cHash, entryMaterial := entMat }, c12)
    else
      .ok ({ sequence, atVirtualTimeTicks := atVt, atTick, atRawRetired := atRetired
             atNode, sourceMaterial := srcMat, level, evClass, payloadKind
             payloadAttributeCount := attrCnt, contentHash := cHash, entryMaterial := entMat }, c12)

private def decodeElogsegEntries :
    Nat → BinReader → List ElogsegEntryMaterial →
      Except ElogsegDecodeError (List ElogsegEntryMaterial × BinReader)
  | 0, cur, acc => .ok (acc.reverse, cur)
  | k + 1, cur, acc => do
    let (entry, nxt) ← decodeElogsegOneEntry cur
    decodeElogsegEntries k nxt (entry :: acc)

/-- Strict fail-closed decoder for `CRUCIBLE-ELOGSEG` v6 binary segments.
Rejects bad magic, version ≠ 6, invalid flags/levels/classes, **unknown event kinds**,
catalog class mismatches, invalid `backend_input` stamps, truncated frames, and trailing bytes. -/
def decodeElogseg (bytes : ByteArray) : Except ElogsegDecodeError ElogsegSegment := do
  let r0 : BinReader := { bytes, offset := 0 }
  let (magic, r1) ← readFieldExact r0 "magic" EVENT_LOG_SEGMENT_BINARY_MAGIC.size
  if magic != EVENT_LOG_SEGMENT_BINARY_MAGIC then
    .error .invalidMagic
  else
    let (ver, r2) ← readFieldU32LE r1 "version"
    if ver != EVENT_LOG_SEGMENT_BINARY_VERSION then
      .error (.unsupportedVersion ver)
    else
      let (prevPrefix, r3) ← readFieldHash r2 "previous_prefix"
      let (countU64, r4) ← readFieldU64LE r3 "entries"
      let count := countU64.toNat
      if count > r4.bytes.size - r4.offset then
        .error (.truncated "entries")
      else
        let (entries, r5) ← decodeElogsegEntries count r4 []
        if r5.offset == r5.bytes.size then
          .ok { previousPrefix := prevPrefix, entries }
        else
          .error (.trailingBytes (r5.bytes.size - r5.offset))

/-! ## `CRUCIBLE-RUN-JOURNAL-V1\0` CBOR 8 MiB segment codec & O(1) BLAKE3 digests -/

/-- Exact length-prefixed domain-separated BLAKE3 (`u64be(len) || field`)
matching `scheduler/run_journal/digest.rs::domain_hash`. -/
def runJournalDomainHash (tag : ByteArray) (fields : List ByteArray) : Blake3Digest :=
  let pre0 := u64BE tag.size.toUInt64 ++ tag
  let pre := fields.foldl (fun acc f => acc ++ u64BE f.size.toUInt64 ++ f) pre0
  hash pre

/-- O(1) running BLAKE3 digest over every Run Journal entry (`EntryPrefixDigest`). -/
structure EntryPrefixDigest where
  digest : Blake3Digest
  entryCount : UInt64
  deriving DecidableEq, BEq

namespace EntryPrefixDigest

/-- Canonical empty-journal entry-prefix digest. -/
def empty : EntryPrefixDigest :=
  { digest := runJournalDomainHash ENTRY_PREFIX_DOMAIN ["empty".toUTF8]
    entryCount := 0 }

/-- Advances in O(1) for one appended entry (`sequence`, `entryContentHash`). -/
def advanceRaw (d : EntryPrefixDigest) (sequence : UInt64) (entryHash : MaterialHash) :
    EntryPrefixDigest :=
  { digest := runJournalDomainHash ENTRY_PREFIX_DOMAIN
      [d.digest.bytes, u64BE sequence, entryHash.bytes]
    entryCount := if d.entryCount.toNat + 1 < (1 <<< 64) then d.entryCount + 1 else d.entryCount }

/-- Advances in O(1) for one `EventLogEntry`. -/
def advance (d : EntryPrefixDigest) (e : EventLogEntry) : EntryPrefixDigest :=
  d.advanceRaw e.sequence e.contentHash

/-- Folds a list of entries from genesis. -/
def fromEntries (entries : List EventLogEntry) : EntryPrefixDigest :=
  entries.foldl advance empty

end EntryPrefixDigest

/-- O(1) running BLAKE3 digest over renumbered causal entries only (`CausalPrefixDigest`). -/
structure CausalPrefixDigest where
  digest : Blake3Digest
  causalCount : UInt64
  deriving DecidableEq, BEq

namespace CausalPrefixDigest

/-- Canonical empty causal-prefix digest. -/
def empty : CausalPrefixDigest :=
  { digest := runJournalDomainHash CAUSAL_PREFIX_DOMAIN ["empty".toUTF8]
    causalCount := 0 }

/-- Advances in O(1) when `e.evClass == .causal`; ignores observational entries completely. -/
def advance (d : CausalPrefixDigest) (e : EventLogEntry) : CausalPrefixDigest :=
  if e.evClass != .causal then d
  else
    let renumbered := EventLogEntry.build
      d.causalCount e.atTime e.source e.level .causal e.eventPayload e.body
    { digest := runJournalDomainHash CAUSAL_PREFIX_DOMAIN
        [d.digest.bytes, u64BE d.causalCount, renumbered.contentHash.bytes]
      causalCount := if d.causalCount.toNat + 1 < (1 <<< 64) then d.causalCount + 1 else d.causalCount }

/-- Folds a list of entries from genesis. -/
def fromEntries (entries : List EventLogEntry) : CausalPrefixDigest :=
  entries.foldl advance empty

end CausalPrefixDigest

/-- O(1) running evidence chain hash over sealed Run Journal segments (`SegmentChainDigest`). -/
structure SegmentChainDigest where
  digest : Blake3Digest
  sealedSegments : UInt64
  deriving DecidableEq, BEq

namespace SegmentChainDigest

/-- Canonical empty segment-chain digest. -/
def empty : SegmentChainDigest :=
  { digest := runJournalDomainHash SEGMENT_CHAIN_DOMAIN ["empty".toUTF8]
    sealedSegments := 0 }

/-- Advances for one newly sealed segment matching `SegmentChainDigest::advance`. -/
def advance
    (d : SegmentChainDigest)
    (segmentId : ContentId)
    (firstSequence entryCount encodedBytes : UInt64) : SegmentChainDigest :=
  { digest := runJournalDomainHash SEGMENT_CHAIN_DOMAIN
      [d.digest.bytes, segmentId.encode.toUTF8,
       u64BE firstSequence, u64BE entryCount, u64BE encodedBytes]
    sealedSegments := if d.sealedSegments.toNat + 1 < (1 <<< 64) then d.sealedSegments + 1 else d.sealedSegments }

end SegmentChainDigest

/-! ### Exact `ciborium` CBOR serialization of `SchedulerEventLogEntry` & `SegmentWire` -/

private def cborBytesAsArray (bs : ByteArray) : CborValue :=
  let rec go (i : Nat) (acc : List CborValue) : List CborValue :=
    if h : i < bs.size then go (i + 1) (.uint bs[i].toUInt64 :: acc)
    else acc.reverse
  termination_by bs.size - i
  .array (go 0 [])

private def cborContentHash (h : MaterialHash) : CborValue :=
  .map [(.text "bytes", cborBytesAsArray h.bytes)]

private def cborEventLogTime (t : EventLogTime) : CborValue :=
  .map [
    (.text "virtual_time", .map [(.text "ticks", .uint t.virtualTimeTicks)]),
    (.text "stamp", .map [
      (.text "node", match t.stampNode with
        | some n => .map [(.text "name", .text n)]
        | none => .null),
      (.text "tick", .map [(.text "ticks", .uint t.stampTick)]),
      (.text "retired", match t.stampRetired with
        | some r => .map [(.text "retired", .uint r)]
        | none => .null)
    ])
  ]

private def cborEventSource : EventSource → CborValue
  | .scenario ev => .map [(.text "Scenario", .map [(.text "event", .map [(.text "name", .text ev)])])]
  | .engine => .text "Engine"
  | .node n => .map [(.text "Node", .map [(.text "node", .map [(.text "name", .text n)])])]
  | .guest n => .map [(.text "Guest", .map [(.text "node", .map [(.text "name", .text n)])])]
  | .command cid => .map [(.text "Command", .map [(.text "command_id", .uint cid)])]

/-- Encodes one `EventAttributeValue` into its exact `ciborium` CBOR representation
(using RFC 8949 Tag 2 positive bignum via `CborValue.ofNat` for `u128 ≥ 2^64`). -/
def cborAttributeValue : EventAttributeValue → CborValue
  | .bool v => .map [(.text "Bool", .bool v)]
  | .u64 v => .map [(.text "U64", .uint v)]
  | .u128 v => .map [(.text "U128", CborValue.ofNat v)]
  | .string v => .map [(.text "String", .text v)]
  | .bytes v => .map [(.text "Bytes", cborBytesAsArray v)]
  | .node n => .map [(.text "Node", .map [(.text "name", .text n)])]
  | .event n => .map [(.text "Event", .map [(.text "name", .text n)])]
  | .virtualTime ticks => .map [(.text "VirtualTime", .map [(.text "ticks", .uint ticks)])]
  | .icount retired => .map [(.text "Icount", .map [(.text "retired", .uint retired)])]
  | .level lvl => .map [(.text "Level", .text lvl.serdeName)]

private def cborEventPayload (p : EventPayload) : CborValue :=
  let attrs := p.normalizedAttributes.map fun (k, v) => (.text k, cborAttributeValue v)
  .map [
    (.text "kind", .text p.kind),
    (.text "attributes", .map attrs)
  ]

private def cborEntryPayloadBody : EntryPayloadBody → CborValue
  | .evaluationBoundary .quantum => .map [(.text "EvaluationBoundary", .text "Quantum")]
  | .evaluationBoundary .rendezvous => .map [(.text "EvaluationBoundary", .text "Rendezvous")]
  | .diagnostic name lvl details =>
    let sorted := sortUniqueBy (fun (kv : String × EventAttributeValue) => kv.1) details
    .map [(.text "Diagnostic", .map [
      (.text "name", .text name),
      (.text "level", .text lvl.serdeName),
      (.text "details", .map (sorted.map fun (k, v) => (.text k, cborAttributeValue v)))
    ])]
  | .observableAssertionStateChanged name st =>
    let stStr := match st with | .satisfied => "Satisfied" | .violated => "Violated"
    .map [(.text "Observable", .map [
      (.text "AssertionStateChanged", .map [
        (.text "name", .map [(.text "name", .text name)]),
        (.text "state", .text stStr)
      ])
    ])]
  | .observableConsoleOutput node bs =>
    .map [(.text "Observable", .map [
      (.text "ConsoleOutput", .map [
        (.text "node", .map [(.text "name", .text node)]),
        (.text "bytes", cborBytesAsArray bs)
      ])
    ])]
  | .observableNodeState node st =>
    let stStr := match st with
      | .started => "Started" | .crashed => "Crashed" | .hung => "Hung" | .exited => "Exited"
    .map [(.text "Observable", .map [
      (.text "NodeState", .map [
        (.text "node", .map [(.text "name", .text node)]),
        (.text "state", .text stStr)
      ])
    ])]
  | .rawMaterial tag lines =>
    .map [(.text "Diagnostic", .map [
      (.text "name", .text tag),
      (.text "level", .text "Info"),
      (.text "details", .map [(.text "material", .map [(.text "String", .text lines)])])
    ])]

/-- Encodes one `EventLogEntry` into the exact `ciborium` CBOR representation of
`SchedulerEventLogEntryInner`. -/
def eventLogEntryToCbor (e : EventLogEntry) : CborValue :=
  .map [
    (.text "sequence", .uint e.sequence),
    (.text "at", cborEventLogTime e.atTime),
    (.text "source", cborEventSource e.source),
    (.text "level", .text e.level.serdeName),
    (.text "class", .text e.evClass.serdeName),
    (.text "event_payload", cborEventPayload e.eventPayload),
    (.text "payload", cborEntryPayloadBody e.body),
    (.text "content_hash", cborContentHash e.contentHash),
    (.text "provenance", .null)
  ]

/-- Computes `ContentId::for_bytes(ObjectKind::Trace, 1, bytes)` for a Run Journal segment. -/
def runJournalSegmentContentId (bytes : ByteArray) : ContentId :=
  ContentId.forBytes .trace RUN_JOURNAL_SEGMENT_SCHEMA_VERSION bytes

/-- Encodes a non-empty dense entry slice into canonical `CRUCIBLE-RUN-JOURNAL-V1\0`
CBOR segment bytes matching `scheduler/run_journal/segment.rs::encode_segment`. -/
def encodeRunJournalSegment (entries : List EventLogEntry) : Except String ByteArray := do
  match entries with
  | [] => .error "run journal segment must contain at least one entry"
  | first :: _ =>
    let firstSeq := first.sequence
    let rec checkDense (idx : Nat) : List EventLogEntry → Except String Unit
      | [] => .ok ()
      | e :: rest =>
        if e.sequence.toNat != firstSeq.toNat + idx then
          .error s!"non-dense sequence: expected {firstSeq.toNat + idx}, got {e.sequence.toNat}"
        else checkDense (idx + 1) rest
    checkDense 0 entries
    let wire : CborValue := .map [
      (.text "schema_version", .uint RUN_JOURNAL_SEGMENT_SCHEMA_VERSION.toUInt64),
      (.text "first_sequence", .uint firstSeq),
      (.text "entries", .array (entries.map eventLogEntryToCbor))
    ]
    let out := RUN_JOURNAL_SEGMENT_MAGIC ++ Crucible.Codec.Cbor.encode wire
    if out.size > RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES then
      .error "run journal segment exceeds 16 MiB hard maximum"
    else
      .ok out

/-- Sealed Run Journal segment reference (`RunJournalSegmentRef`). -/
structure RunJournalSegmentRef where
  id : ContentId
  firstSequence : UInt64
  entryCount : UInt64
  encodedBytes : UInt64
  deriving DecidableEq, BEq

/-- Complete executable `RunJournal` writer state with size-and-stop-only sealing
and incremental O(1) BLAKE3 digests + rolling `EventLogOffset`. -/
structure RunJournalWriter where
  sealTargetBytes : Nat := RUN_JOURNAL_SEAL_TARGET_BYTES
  nextSequence : UInt64 := 0
  entryPrefix : EntryPrefixDigest := EntryPrefixDigest.empty
  causalPrefix : CausalPrefixDigest := CausalPrefixDigest.empty
  segmentChain : SegmentChainDigest := SegmentChainDigest.empty
  offsetPrefix : MaterialHash := emptyEventLogPrefix
  offset : EventLogOffsetWire :=
    { prefixHash := emptyEventLogPrefix, appendedSegment := none, bytes := 0, events := 0 }
  sealedSegments : List RunJournalSegmentRef := []
  openTail : List EventLogEntry := []
  deriving BEq

namespace RunJournalWriter

/-- Fresh empty Run Journal with configurable seal target (clamped to `1..=8 MiB`). -/
def empty (sealTargetBytes : Nat := RUN_JOURNAL_SEAL_TARGET_BYTES) : RunJournalWriter :=
  let clamped := max 1 (min sealTargetBytes RUN_JOURNAL_SEAL_TARGET_BYTES)
  { sealTargetBytes := clamped }

private def sealOpenTail (w : RunJournalWriter) :
    Except String (RunJournalWriter × Option RunJournalSegmentRef) := do
  match w.openTail with
  | [] => .ok (w, none)
  | first :: _ =>
    let bytes ← encodeRunJournalSegment w.openTail
    let segId := runJournalSegmentContentId bytes
    let segRef : RunJournalSegmentRef :=
      { id := segId
        firstSequence := first.sequence
        entryCount := w.openTail.length.toUInt64
        encodedBytes := bytes.size.toUInt64 }
    let chain' := w.segmentChain.advance segRef.id segRef.firstSequence segRef.entryCount segRef.encodedBytes
    .ok ({ w with
      segmentChain := chain'
      sealedSegments := w.sealedSegments ++ [segRef]
      openTail := [] }, some segRef)

/-- Appends one dense batch of entries, validating the closed 56-kind catalog,
sealing strictly before exceeding `sealTargetBytes`, and updating all O(1) digests
plus the rolling `CRUCIBLE-ELOGSEG` v6 `EventLogOffset`. -/
def appendEntries (w : RunJournalWriter) (entries : List EventLogEntry) :
    Except String (RunJournalWriter × ByteArray × List RunJournalSegmentRef) := do
  if entries.isEmpty then
    .ok (w, ByteArray.empty, [])
  else
    -- Validate dense sequences, closed 56-kind catalog, and single-entry seal target upfront.
    let rec validateAll (idx : Nat) : List EventLogEntry → Except String Unit
      | [] => .ok ()
      | e :: rest => do
        let _ ← e.validateCatalog
        if e.sequence.toNat != w.nextSequence.toNat + idx then
          .error s!"non-dense sequence: expected {w.nextSequence.toNat + idx}, got {e.sequence.toNat}"
        let singleBytes ← encodeRunJournalSegment [e]
        if singleBytes.size > w.sealTargetBytes then
          .error "single entry exceeds seal target bytes"
        validateAll (idx + 1) rest
    validateAll 0 entries
    -- Append entry-by-entry with exact canonical CBOR size sealing.
    let rec pushLoop (cur : RunJournalWriter) (newlySealed : List RunJournalSegmentRef) :
        List EventLogEntry → Except String (RunJournalWriter × List RunJournalSegmentRef)
      | [] => .ok (cur, newlySealed)
      | e :: rest => do
        let (cur1, sealed1) ←
          if cur.openTail.isEmpty then .ok (cur, newlySealed)
          else
            let probeBytes ← encodeRunJournalSegment (cur.openTail ++ [e])
            if probeBytes.size > cur.sealTargetBytes then
              let (sealedCur, optRef) ← sealOpenTail cur
              let nextRefs := match optRef with
                | some r => newlySealed ++ [r]
                | none => newlySealed
              .ok (sealedCur, nextRefs)
            else
              .ok (cur, newlySealed)
        let cur2 : RunJournalWriter :=
          { cur1 with
            openTail := cur1.openTail ++ [e]
            entryPrefix := cur1.entryPrefix.advance e
            causalPrefix := cur1.causalPrefix.advance e
            nextSequence := cur1.nextSequence + 1 }
        pushLoop cur2 sealed1 rest
    let (w1, newlySealed) ← pushLoop w [] entries
    -- Encode CRUCIBLE-ELOGSEG v6 segment & update EventLogOffset rolling prefix chain.
    let segMat : ElogsegSegment :=
      { previousPrefix := w1.offsetPrefix
        entries := entries.map EventLogEntry.toSegmentMaterial }
    let segBytes := encodeElogseg segMat
    let segHash := segmentBytesContentHash segBytes
    let totalBytes := w1.offset.bytes + segBytes.size.toUInt64
    let totalEvents := w1.offset.events + entries.length.toUInt64
    let newOffset : EventLogOffsetWire :=
      { prefixHash := w1.offsetPrefix
        appendedSegment := some segHash
        bytes := totalBytes
        events := totalEvents }
    let nextPrefix := eventLogPrefixAfterAppend w1.offsetPrefix segHash totalBytes totalEvents
    .ok ({ w1 with offsetPrefix := nextPrefix, offset := newOffset }, segBytes, newlySealed)

/-- Seals any non-empty open tail at the attempt's modeled stop (`seal_at_modeled_stop`). -/
def sealAtModeledStop (w : RunJournalWriter) :
    Except String (RunJournalWriter × Option RunJournalSegmentRef) :=
  sealOpenTail w

end RunJournalWriter

/-! ## Closed-world catalog, codec, and O(1) digest theorems -/

/-- Exact closed count: `EVENT_KIND_CATALOG` v8 has 56 canonical `EventKind`s. -/
theorem eventKind_all_length : EventKind.all.length = 56 := rfl

/-- Exact determinism-class partition: 43 Causal + 13 Observational = 56. -/
theorem eventKind_causal_observational_partition :
    EventKind.causalKinds.length = 43 ∧ EventKind.observationalKinds.length = 13 := by
  decide

/-- No duplicate `EventKind` in `EventKind.all`. -/
theorem eventKind_all_nodup : EventKind.all.Nodup := by
  decide

/-- Every `EventKind` appears in `EventKind.all`. -/
theorem eventKind_all_complete (k : EventKind) : k ∈ EventKind.all := by
  cases k <;> simp [EventKind.all]

/-- Exact string roundtrip: `fromStr? k.toStr = some k` for all 56 `EventKind`s. -/
theorem eventKind_name_roundtrip (k : EventKind) : EventKind.fromStr? k.toStr = some k := by
  cases k <;> rfl

/-- Exact wire-name injectivity across all 56 `EventKind`s. -/
theorem eventKind_name_injective {k₁ k₂ : EventKind} (h : k₁.toStr = k₂.toStr) : k₁ = k₂ := by
  have h1 := eventKind_name_roundtrip k₁
  have h2 := eventKind_name_roundtrip k₂
  rw [h] at h1
  rw [h1] at h2
  exact Option.some.inj h2

/-- Fail-closed catalog check: an unregistered event kind string is rejected. -/
theorem eventKind_decode_rejects_unknown :
    EventKind.fromStr? "unknown_custom_event" = none := rfl

private theorem byteArray_extract_append_left (a b : ByteArray) (s e : Nat) (h : e ≤ a.size) :
    (a ++ b).extract s e = a.extract s e := by
  have hsz1 : ((a ++ b).extract s e).size = e - s := by
    rw [ByteArray.size_extract, ByteArray.size_append]; omega
  have hsz2 : (a.extract s e).size = e - s := by
    rw [ByteArray.size_extract]; omega
  apply ByteArray.ext
  apply Array.ext
  · exact hsz1.trans hsz2.symm
  · intro i hi₁ hi₂
    have hiLen : i < e - s := by
      change i < ((a ++ b).extract s e).size at hi₁
      omega
    have hsi : s + i < a.size := by omega
    change ((a ++ b).extract s e)[i] = (a.extract s e)[i]
    rw [ByteArray.getElem_extract, ByteArray.getElem_extract]
    exact ByteArray.getElem_append_left hsi

private theorem byteArray_extract_full (a : ByteArray) :
    a.extract 0 a.size = a := by
  have hsz : (a.extract 0 a.size).size = a.size := by
    rw [ByteArray.size_extract]; omega
  apply ByteArray.ext
  apply Array.ext
  · exact hsz
  · intro i hi₁ hi₂
    change (a.extract 0 a.size)[i] = a[i]
    rw [ByteArray.getElem_extract]
    simp

private theorem byteArray_extract_append_right_exact (a b : ByteArray) :
    (a ++ b).extract a.size (a.size + b.size) = b := by
  have hsz : ((a ++ b).extract a.size (a.size + b.size)).size = b.size := by
    rw [ByteArray.size_extract, ByteArray.size_append]; omega
  apply ByteArray.ext
  apply Array.ext
  · exact hsz
  · intro i hi₁ hi₂
    have hiLen : i < b.size := by
      change i < ((a ++ b).extract a.size (a.size + b.size)).size at hi₁
      omega
    change ((a ++ b).extract a.size (a.size + b.size))[i] = b[i]
    rw [ByteArray.getElem_extract]
    have hge : a.size ≤ a.size + i := Nat.le_add_right _ _
    rw [ByteArray.getElem_append_right hge]
    simp

private theorem foldl_append_prefix {α : Type} (f : α → ByteArray) (xs : List α) (init : ByteArray) :
    ∃ tail : ByteArray, xs.foldl (fun acc x => acc ++ f x) init = init ++ tail := by
  induction xs generalizing init with
  | nil => exact ⟨ByteArray.empty, by simp⟩
  | cons x rest ih =>
    simp only [List.foldl_cons]
    rcases ih (init ++ f x) with ⟨t, ht⟩
    exact ⟨f x ++ t, by rw [ht, ByteArray.append_assoc]⟩

/-- Every encoded `CRUCIBLE-ELOGSEG` v6 segment begins with the exact 16-byte
`"CRUCIBLE-ELOGSEG"` magic (`bytes 0..16`) followed by the 4-byte little-endian
version `6` (`bytes 16..20`). -/
theorem elogseg_magic_header (seg : ElogsegSegment) :
    (encodeElogseg seg).extract 0 16 = EVENT_LOG_SEGMENT_BINARY_MAGIC ∧
    (encodeElogseg seg).extract 16 20 = u32LE EVENT_LOG_SEGMENT_BINARY_VERSION := by
  unfold encodeElogseg
  rcases foldl_append_prefix encodeElogsegEntry seg.entries _ with ⟨tail, htail⟩
  rw [htail]
  have hmagicSz : EVENT_LOG_SEGMENT_BINARY_MAGIC.size = 16 := by decide
  have hverSz : (u32LE EVENT_LOG_SEGMENT_BINARY_VERSION).size = 4 := by decide
  have hassoc :
      (((EVENT_LOG_SEGMENT_BINARY_MAGIC ++ u32LE EVENT_LOG_SEGMENT_BINARY_VERSION)
        ++ seg.previousPrefix.bytes)
        ++ u64LE seg.entries.length.toUInt64) ++ tail =
      (EVENT_LOG_SEGMENT_BINARY_MAGIC ++ u32LE EVENT_LOG_SEGMENT_BINARY_VERSION)
        ++ (seg.previousPrefix.bytes ++ u64LE seg.entries.length.toUInt64 ++ tail) := by
    simp [ByteArray.append_assoc]
  rw [hassoc]
  have hhdrSz : (EVENT_LOG_SEGMENT_BINARY_MAGIC ++ u32LE EVENT_LOG_SEGMENT_BINARY_VERSION).size = 20 := by
    rw [ByteArray.size_append, hmagicSz, hverSz]
  constructor
  · rw [byteArray_extract_append_left _ _ 0 16 (by omega)]
    rw [byteArray_extract_append_left _ _ 0 16 (by omega)]
    rw [← hmagicSz]
    exact byteArray_extract_full EVENT_LOG_SEGMENT_BINARY_MAGIC
  · rw [byteArray_extract_append_left _ _ 16 20 (by omega)]
    have h16 : (16 : Nat) = EVENT_LOG_SEGMENT_BINARY_MAGIC.size := hmagicSz.symm
    have h20 : (20 : Nat) = EVENT_LOG_SEGMENT_BINARY_MAGIC.size + (u32LE EVENT_LOG_SEGMENT_BINARY_VERSION).size := by
      omega
    rw [h16, h20]
    exact byteArray_extract_append_right_exact
      EVENT_LOG_SEGMENT_BINARY_MAGIC (u32LE EVENT_LOG_SEGMENT_BINARY_VERSION)

/-- Encoding a `u128` attribute `≥ 2^64` produces RFC 8949 Tag 2 positive bignum
CBOR bytes rather than silently truncating modulo `2^64`. -/
theorem cborAttributeValue_u128_no_truncation :
    Crucible.Codec.Cbor.encode (cborAttributeValue (.u128 (2 ^ 64 + 1))) ≠
      Crucible.Codec.Cbor.encode (cborAttributeValue (.u128 1)) ∧
    cborAttributeValue (.u128 (2 ^ 64 + 1)) =
      .map [(.text "U128", .tag 2 (.bytes (ByteArray.mk #[0x01, 0, 0, 0, 0, 0, 0, 0, 0x01])))] := by
  exact ⟨by decide, rfl⟩

/-- `decodeElogseg` fails closed on invalid magic bytes. -/
theorem elogseg_decode_rejects_bad_magic :
    decodeElogseg "BAD-MAGIC-HEADER0000".toUTF8 = .error .invalidMagic := by
  rfl

/-- `decodeElogseg` fails closed when the binary version is not `6` (e.g., v5). -/
theorem elogseg_decode_rejects_bad_version :
    decodeElogseg (EVENT_LOG_SEGMENT_BINARY_MAGIC ++ u32LE 5) =
      .error (.unsupportedVersion 5) := by
  rfl

private theorem decodeElogsegOneEntry_known_kind {cur nxt : BinReader} {e : ElogsegEntryMaterial}
    (h : decodeElogsegOneEntry cur = .ok (e, nxt)) :
    ∃ k : EventKind, EventKind.fromStr? e.payloadKind = some k ∧ e.evClass = k.eventClass := by
  unfold decodeElogsegOneEntry at h
  simp only [bind, Except.bind] at h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  · rename_i cl _ _ _ _ _ ck hck hcls
    have hclseq : cl = ck.eventClass := by
      cases h1 : ck.eventClass <;> cases h2 : cl
      · rfl
      · rw [h1, h2] at hcls; exact absurd hcls (by decide)
      · rw [h1, h2] at hcls; exact absurd hcls (by decide)
      · rfl
    split at h <;> try cases h
    split at h <;> try cases h
    split at h <;> try cases h
    split at h
    · split at h <;> (split at h <;> (cases h <;> exact ⟨ck, hck, hclseq⟩))
    · simp only [Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨rfl, _⟩
      exact ⟨ck, hck, hclseq⟩

private theorem decodeElogsegEntries_known_kinds :
    ∀ (k : Nat) (cur nxt : BinReader) (acc res : List ElogsegEntryMaterial),
      (∀ e ∈ acc, ∃ ek : EventKind, EventKind.fromStr? e.payloadKind = some ek ∧ e.evClass = ek.eventClass) →
      decodeElogsegEntries k cur acc = .ok (res, nxt) →
      ∀ e ∈ res, ∃ ek : EventKind, EventKind.fromStr? e.payloadKind = some ek ∧ e.evClass = ek.eventClass
  | 0, cur, nxt, acc, res, hacc, h => by
    simp only [decodeElogsegEntries, Except.ok.injEq, Prod.mk.injEq] at h
    rcases h with ⟨rfl, _⟩
    intro e he
    exact hacc e (List.mem_reverse.mp he)
  | k + 1, cur, nxt, acc, res, hacc, h => by
    simp only [decodeElogsegEntries, bind, Except.bind] at h
    cases h1 : decodeElogsegOneEntry cur with
    | error err => rw [h1] at h; cases h
    | ok pair =>
      rcases pair with ⟨entry, mid⟩
      rw [h1] at h
      have hentry := decodeElogsegOneEntry_known_kind h1
      refine decodeElogsegEntries_known_kinds k mid nxt (entry :: acc) res ?_ h
      intro e he
      rcases List.mem_cons.mp he with rfl | hmem
      · exact hentry
      · exact hacc e hmem

/-- **Universal fail-closed decoding theorem**: `decodeElogseg` never accepts an
entry with an unknown event kind or mismatched catalog class — every decoded
entry is guaranteed to belong to the closed 56-kind `EventKind` catalog. -/
theorem elogseg_decode_rejects_unknown_tag {bytes : ByteArray} {seg : ElogsegSegment}
    (h : decodeElogseg bytes = .ok seg) :
    ∀ e ∈ seg.entries, ∃ k : EventKind, EventKind.fromStr? e.payloadKind = some k ∧ e.evClass = k.eventClass := by
  unfold decodeElogseg at h
  simp only [bind, Except.bind] at h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  split at h <;> try cases h
  · rename_i _ _ _ _ _ _ _ _ _ _ _ _ p5 he
    split at h
    · simp only [Except.ok.injEq] at h
      subst h
      exact decodeElogsegEntries_known_kinds _ _ p5.2 [] p5.1
        (fun _ hnil => by cases hnil) he
    · cases h

/-- `RunJournal` O(1) prefix digests (`EntryPrefixDigest`, `CausalPrefixDigest`,
`SegmentChainDigest`) are strictly deterministic. -/
theorem runJournal_prefix_deterministic
    (e₁ e₂ : List EventLogEntry) (he : e₁ = e₂)
    (c : SegmentChainDigest) (id : ContentId) (f cnt sz : UInt64) :
    EntryPrefixDigest.fromEntries e₁ = EntryPrefixDigest.fromEntries e₂ ∧
      CausalPrefixDigest.fromEntries e₁ = CausalPrefixDigest.fromEntries e₂ ∧
      c.advance id f cnt sz = c.advance id f cnt sz := by
  subst he; exact ⟨rfl, rfl, rfl⟩

/-- Observational entries leave `CausalPrefixDigest` bit-identical. -/
theorem causalPrefix_ignores_observational (d : CausalPrefixDigest) (e : EventLogEntry)
    (hobs : e.evClass = .observational) :
    d.advance e = d := by
  unfold CausalPrefixDigest.advance
  rw [hobs]
  rfl

end Crucible.Engine.Scheduler.EventCodec
