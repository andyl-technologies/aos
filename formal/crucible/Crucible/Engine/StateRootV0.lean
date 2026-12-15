import Crucible.Codec.Jcs
import Crucible.Crypto.Blake3
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.Scheduler.EventCodec
import Crucible.Engine.Scheduler.WorldReducer
import Crucible.Engine.TemporalGraph.Bisection
import Crucible.Engine.Trigger.ConditionsExec

/-!
# Canonical `StateRootV0` and closed-world `crucible.guest-tape.v1` `diffRun` evaluator

Bit-for-bit executable Lean 4 specification of Crucible's non-gating 10-part
BLAKE3 `StateRootV0` verification digest and closed-world `diffRun` differential
replay evaluator:

* `crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs`
  (`STATE_ROOT_V0_DOMAIN = b"crucible.state-root.v0\0"`, `update_len_prefixed`
  using `u64be(len) || bytes`, and `compute_state_root_v0` across all 10
  canonical input sections in exact order).
* `Crucible.Engine.Scheduler.WorldReducer` (M11 authoritative
  `PICK → RUN → RESOLVE → EMIT → STEP` reducer, closed 56-kind `EventKind`
  catalog, closed 71-effect `EffectKind` catalog, `CRUCIBLE-ELOGSEG` v6, and
  O(1) `RunJournal` BLAKE3 digests).
* `Crucible.Engine.TemporalGraph.Bisection` (M5 verified `O(log n)` binary
  search bisection pinpointing the exact first divergent quantum).

## `computeStateRootV0` byte layout

```text
b"crucible.state-root.v0\0"
  || 1. configuration_id[32]
  || 2. len_prefixed_be(scheduler_canonical_bytes)
  || 3. journal_position:
        u64be(base_sequence)
        || u64be(entry_count) || entry_prefix_digest[32]
        || u64be(causal_count) || causal_prefix_digest[32]
        || segment_chain_digest[32]
        || u64be(offset.events) || u64be(offset.bytes) || offset.prefix[32]
        || u64be(sealed_segments.len)
           || (id_digest[32] || u64be(first_seq) || u64be(entry_count) || u64be(encoded_bytes))*
        || u64be(open_tail.len)
           || (u64be(sequence) || content_hash[32])*
  || 4. len_prefixed_be(trigger_state_compact_binary)
        || len_prefixed_be(assertion_canonical_bytes)
  || 5. terminal_verdict (tag 0 | 1 | 2 || u64be(n) || len_prefixed_be(r)*)
        || terminal_cause (tag 0 | 1 | 2 || u64be(n) || len_prefixed_be(r)* | 3 | 4 || len_prefixed_be(d) | 5)
        || u8(initial_lifecycle_observations_pending)
  || 6. u64be(node_service_states.len)
        || (len_prefixed_be(node_name) || u8(1|2|3))*           (BTreeMap order)
  || 7. u64be(failed_host_io.len)
        || (len_prefixed_be(node_name) || io_id[32] || u64be(at_ticks) || fp_hash[32])*
  || 8. u64be(selectable_catalog_plans.len)
        || (len_prefixed_be(node_name) || len_prefixed_be(plan_bytes))*
  || 9. fault_checkpoint_id (0 | 1 || id[32])
  || 10. u64be(recorded_controls.len)
         || (config_id[32]
             || u64be(node_times.len) || (len_prefixed_be(node_name) || u64be(ticks))*
             || len_prefixed_be(control_json_bytes))*
```

## Theorems

* `stateRootV0_domain_size`: `STATE_ROOT_V0_DOMAIN.size = 23`.
* `stateRootV0_size`: `(computeStateRootV0 inp).bytes.size = 32`.
* `stateRootV0_deterministic`: `computeStateRootV0` is strictly deterministic.
* `physicalStop_all_length`, `physicalStop_all_nodup`,
  `physicalStop_str_roundtrip`: exact 6-variant closed `PhysicalStop` catalog.
* `diffRun_deterministic`: `diffRun` is strictly deterministic.
* `evalTapeStep_uses_stateRootOverride`, `diffRun_stateRootOverride_deterministic`:
  a per-step `stateRootOverride` deterministically replaces and carries forward
  the active `StateRootWorldConfig` independent of the prior config.
* `diffRun_rejects_unknown_schema`: any schema `≠ "crucible.guest-tape.v1"` is
  rejected fail-closed.
* `diffRun_rejects_unknown_physical_stop`: any unregistered `physical_stop` is
  rejected fail-closed.
* `diffRun_rejects_unknown_event_kind`: any event kind outside the 56 canonical
  kinds is rejected fail-closed.
* `diffRun_rejects_unknown_effect_kind`: any fault effect outside the 71
  canonical effects is rejected fail-closed.
* `diffRun_rejects_ceiling_overrun`: any `reached_icount > published_ceiling_icount`
  is rejected fail-closed.
* `diffRun_rejects_digest_mismatch`: any 1-byte mismatch in an expected digest
  (`offset_prefix_hex`, `state_root_v0_hex`, etc.) is rejected fail-closed.
* `prefixMatches_monotone`, `diffRun_bisect_finds_first_divergence`: M5
  `Bisection.bisect` locates the exact unique first divergent step index.
-/

namespace Crucible.Engine.StateRootV0

open Crucible.Codec.Jcs (u64BE)
open Crucible.Crypto.Blake3 (Blake3Digest bytesToHex hash hash_size)
open Crucible.Engine.FaultSignal.Catalog (EffectKind)
open Crucible.Engine.Scheduler.EventCodec (EventKind RunJournalWriter)
open Crucible.Engine.Scheduler.WorldReducer
  (GuestEmittedFrame GuestTapeStep ProposedFaultEffect ProposedWorldEvent
   WorldNodeState WorldReducerError WorldState applyGuestStep)
open Crucible.Engine.TemporalGraph.Bisection
  (bisect bisect_unique_first_divergent_of_monotone)
open Crucible.Engine.Trigger.ConditionsExec (sortUniqueBy)

/-! ## Part 1: Exact 10-part BLAKE3 `StateRootV0` -/

/-- Exact domain separator (`b"crucible.state-root.v0\0"`, 23 bytes) matching
`crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs`. -/
def STATE_ROOT_V0_DOMAIN : ByteArray :=
  "crucible.state-root.v0".toUTF8.push 0

/-- Canonical 32-byte zero digest used as a neutral default when an optional
digest field is omitted. -/
def zeroDigest : Blake3Digest :=
  ⟨ByteArray.mk (Array.replicate 32 0)⟩

/-- Exact big-endian length-prefixed framing (`u64be(len) || bytes`) matching
`run_state.rs::update_len_prefixed`. -/
def updateLenPrefixed (bs : ByteArray) : ByteArray :=
  u64BE bs.size.toUInt64 ++ bs

/-- One sealed Run Journal segment reference contributing to Part 3 of `StateRootV0`. -/
structure SealedSegmentV0 where
  /-- Raw 32-byte digest from `RunJournalSegmentRef.id.digest()`. -/
  idDigest : Blake3Digest
  /-- First dense sequence number in the sealed segment. -/
  firstSequence : UInt64
  /-- Number of dense entries in the sealed segment. -/
  entryCount : UInt64
  /-- Exact encoded byte length of the sealed segment payload. -/
  encodedBytes : UInt64
  deriving DecidableEq, BEq

/-- One unsealed open-tail entry contributing to Part 3 of `StateRootV0`. -/
structure OpenTailEntryV0 where
  /-- Dense event-log sequence number. -/
  sequence : UInt64
  /-- Canonical 32-byte `entry.content_hash().bytes`. -/
  contentHash : Blake3Digest
  deriving DecidableEq, BEq

/-- Exact Run Journal position inputs matching `JournalPosition` in Part 3 of `StateRootV0`. -/
structure JournalPositionV0 where
  baseSequence : UInt64 := 0
  entryCount : UInt64 := 0
  entryPrefixDigest : Blake3Digest := zeroDigest
  causalCount : UInt64 := 0
  causalPrefixDigest : Blake3Digest := zeroDigest
  segmentChainDigest : Blake3Digest := zeroDigest
  offsetEvents : UInt64 := 0
  offsetBytes : UInt64 := 0
  offsetPrefix : Blake3Digest := zeroDigest
  sealedSegments : List SealedSegmentV0 := []
  openTail : List OpenTailEntryV0 := []
  deriving DecidableEq, BEq

namespace JournalPositionV0

/-- Projects a live `RunJournalWriter` into its exact `JournalPositionV0`. -/
def fromWriter (w : RunJournalWriter) (baseSequence : UInt64 := 0) : JournalPositionV0 :=
  { baseSequence
    entryCount := w.entryPrefix.entryCount
    entryPrefixDigest := w.entryPrefix.digest
    causalCount := w.causalPrefix.causalCount
    causalPrefixDigest := w.causalPrefix.digest
    segmentChainDigest := w.segmentChain.digest
    offsetEvents := w.offset.events
    offsetBytes := w.offset.bytes
    offsetPrefix := ⟨w.offset.prefixHash.bytes⟩
    sealedSegments := w.sealedSegments.map fun s =>
      { idDigest := s.id.digest
        firstSequence := s.firstSequence
        entryCount := s.entryCount
        encodedBytes := s.encodedBytes }
    openTail := w.openTail.map fun e =>
      { sequence := e.sequence
        contentHash := ⟨e.contentHash.bytes⟩ } }

end JournalPositionV0

/-- Terminal scenario verdict (`QuantumTerminalVerdict`) for Part 5 of `StateRootV0`. -/
inductive TerminalVerdictV0 where
  | passed
  | failed (reasons : List String)
  deriving DecidableEq, Repr, BEq

/-- Engine-owned terminal cause (`CheckpointTerminalCause`) for Part 5 of `StateRootV0`. -/
inductive TerminalCauseV0 where
  | passed
  | failed (reasons : List String)
  | budgetExhausted
  | backendCrash (detail : String)
  | operatorStop
  deriving DecidableEq, Repr, BEq

/-- Modeled node service state (`ProductionNodeServiceState`) for Part 6 of `StateRootV0`. -/
inductive NodeServiceStateV0 where
  | running
  | poweredOff
  | permanentlyFailed
  deriving DecidableEq, Repr, BEq

namespace NodeServiceStateV0

/-- Exact wire tag (`1 = Running`, `2 = PoweredOff`, `3 = PermanentlyFailed`). -/
def wireTag : NodeServiceStateV0 → UInt8
  | .running => 1
  | .poweredOff => 2
  | .permanentlyFailed => 3

end NodeServiceStateV0

/-- Failed host-I/O continuation (`ProductionFailedNodeState`) for Part 7 of `StateRootV0`. -/
structure FailedHostIoV0 where
  node : String
  hostIoCanonicalId : Blake3Digest
  fingerprintAtTicks : UInt64
  fingerprintHash : Blake3Digest
  deriving DecidableEq, BEq

/-- Selectable catalog plan entry (`SelectableCatalogPlan::encode`) for Part 8 of `StateRootV0`. -/
structure SelectableCatalogPlanV0 where
  node : String
  encodedBytes : ByteArray
  deriving DecidableEq, BEq

/-- Recorded boundary control (`ProductionVmRecordedControl`) for Part 10 of `StateRootV0`. -/
structure RecordedControlV0 where
  /-- Canonical 32-byte `record.configuration.id().bytes`. -/
  configurationId : Blake3Digest
  /-- Per-node virtual times (`BTreeMap<NodeId, VirtualTime>`, canonically sorted by node name). -/
  nodeTimes : List (String × UInt64)
  /-- Exact `serde_json::to_vec(&record.control)` bytes. -/
  controlJsonBytes : ByteArray
  deriving DecidableEq, BEq

/-- Complete 10-part input bundle matching `StateRootV0Inputs` in
`crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs`. -/
structure StateRootV0Inputs where
  /-- Part 1: modeled configuration identity (`configuration.id().bytes`, 32 bytes). -/
  configurationId : Blake3Digest := zeroDigest
  /-- Part 2: canonical scheduler continuation bytes (`scheduler.canonical_bytes()`). -/
  schedulerBytes : ByteArray := ByteArray.empty
  /-- Part 3: exact Run Journal position. -/
  journalPosition : JournalPositionV0 := {}
  /-- Part 4a: compact binary trigger state (`trigger_state.to_compact_binary()`). -/
  triggerStateBytes : ByteArray := ByteArray.empty
  /-- Part 4b: canonical assertion evaluator bytes (`assertion_state.canonical_bytes()`). -/
  assertionBytes : ByteArray := ByteArray.empty
  /-- Part 5a: optional terminal verdict. -/
  terminalVerdict : Option TerminalVerdictV0 := none
  /-- Part 5b: optional terminal cause. -/
  terminalCause : Option TerminalCauseV0 := none
  /-- Part 5c: initial lifecycle observation pending flag. -/
  initialLifecycleObservationsPending : Bool := false
  /-- Part 6: node service states (`BTreeMap<NodeId, ProductionNodeServiceState>`). -/
  nodeServiceStates : List (String × NodeServiceStateV0) := []
  /-- Part 7: failed host-I/O continuations (`BTreeMap<NodeId, ProductionFailedNodeState>`). -/
  failedHostIo : List FailedHostIoV0 := []
  /-- Part 8: selectable catalog plans (`BTreeMap<NodeId, SelectableCatalogPlan>`). -/
  selectableCatalogPlans : List SelectableCatalogPlanV0 := []
  /-- Part 9: optional modeled fault runtime checkpoint identity. -/
  faultCheckpointId : Option Blake3Digest := none
  /-- Part 10: ordered recorded boundary controls (`&[ProductionVmRecordedControl]`). -/
  recordedControls : List RecordedControlV0 := []
  deriving DecidableEq, BEq

private def encodeTerminalVerdict : Option TerminalVerdictV0 → ByteArray
  | none => ByteArray.mk #[0]
  | some .passed => ByteArray.mk #[1]
  | some (.failed reasons) =>
    let head := (ByteArray.mk #[2]) ++ u64BE reasons.length.toUInt64
    reasons.foldl (fun acc r => acc ++ updateLenPrefixed r.toUTF8) head

private def encodeTerminalCause : Option TerminalCauseV0 → ByteArray
  | none => ByteArray.mk #[0]
  | some .passed => ByteArray.mk #[1]
  | some (.failed reasons) =>
    let head := (ByteArray.mk #[2]) ++ u64BE reasons.length.toUInt64
    reasons.foldl (fun acc r => acc ++ updateLenPrefixed r.toUTF8) head
  | some .budgetExhausted => ByteArray.mk #[3]
  | some (.backendCrash detail) =>
    (ByteArray.mk #[4]) ++ updateLenPrefixed detail.toUTF8
  | some .operatorStop => ByteArray.mk #[5]

private def encodeJournalPosition (jp : JournalPositionV0) : ByteArray :=
  let base :=
    u64BE jp.baseSequence
      ++ u64BE jp.entryCount
      ++ jp.entryPrefixDigest.bytes
      ++ u64BE jp.causalCount
      ++ jp.causalPrefixDigest.bytes
      ++ jp.segmentChainDigest.bytes
      ++ u64BE jp.offsetEvents
      ++ u64BE jp.offsetBytes
      ++ jp.offsetPrefix.bytes
      ++ u64BE jp.sealedSegments.length.toUInt64
  let withSealed := jp.sealedSegments.foldl (fun acc seg =>
    acc
      ++ seg.idDigest.bytes
      ++ u64BE seg.firstSequence
      ++ u64BE seg.entryCount
      ++ u64BE seg.encodedBytes) base
  let withTailLen := withSealed ++ u64BE jp.openTail.length.toUInt64
  jp.openTail.foldl (fun acc entry =>
    acc ++ u64BE entry.sequence ++ entry.contentHash.bytes) withTailLen

private def encodeNodeServiceStates (states : List (String × NodeServiceStateV0)) : ByteArray :=
  let sorted := sortUniqueBy (fun (kv : String × NodeServiceStateV0) => kv.1) states
  sorted.foldl (fun acc (node, st) =>
    acc ++ updateLenPrefixed node.toUTF8 ++ ByteArray.mk #[st.wireTag])
    (u64BE sorted.length.toUInt64)

private def encodeFailedHostIo (entries : List FailedHostIoV0) : ByteArray :=
  let sorted := sortUniqueBy (fun (f : FailedHostIoV0) => f.node) entries
  sorted.foldl (fun acc f =>
    acc
      ++ updateLenPrefixed f.node.toUTF8
      ++ f.hostIoCanonicalId.bytes
      ++ u64BE f.fingerprintAtTicks
      ++ f.fingerprintHash.bytes)
    (u64BE sorted.length.toUInt64)

private def encodeSelectableCatalogPlans (plans : List SelectableCatalogPlanV0) : ByteArray :=
  let sorted := sortUniqueBy (fun (p : SelectableCatalogPlanV0) => p.node) plans
  sorted.foldl (fun acc p =>
    acc ++ updateLenPrefixed p.node.toUTF8 ++ updateLenPrefixed p.encodedBytes)
    (u64BE sorted.length.toUInt64)

private def encodeFaultCheckpointId : Option Blake3Digest → ByteArray
  | none => ByteArray.mk #[0]
  | some id => (ByteArray.mk #[1]) ++ id.bytes

private def encodeRecordedControls (controls : List RecordedControlV0) : ByteArray :=
  controls.foldl (fun acc rec =>
    let sortedTimes := sortUniqueBy (fun (kv : String × UInt64) => kv.1) rec.nodeTimes
    let withCfgAndLen := acc ++ rec.configurationId.bytes ++ u64BE sortedTimes.length.toUInt64
    let withTimes := sortedTimes.foldl (fun a (node, ticks) =>
      a ++ updateLenPrefixed node.toUTF8 ++ u64BE ticks) withCfgAndLen
    withTimes ++ updateLenPrefixed rec.controlJsonBytes)
    (u64BE controls.length.toUInt64)

/-- Assembles the exact byte-for-byte BLAKE3 preimage fed into
`compute_state_root_v0` across all 10 canonical sections. -/
def stateRootV0Preimage (inp : StateRootV0Inputs) : ByteArray :=
  -- Domain separator
  STATE_ROOT_V0_DOMAIN
    -- 1. Modeled configuration identity.
    ++ inp.configurationId.bytes
    -- 2. Canonical scheduler continuation bytes.
    ++ updateLenPrefixed inp.schedulerBytes
    -- 3. Run Journal position.
    ++ encodeJournalPosition inp.journalPosition
    -- 4. Trigger and assertion evaluator folds.
    ++ updateLenPrefixed inp.triggerStateBytes
    ++ updateLenPrefixed inp.assertionBytes
    -- 5. Terminal verdict, terminal cause, and initial lifecycle observations pending flag.
    ++ encodeTerminalVerdict inp.terminalVerdict
    ++ encodeTerminalCause inp.terminalCause
    ++ ByteArray.mk #[if inp.initialLifecycleObservationsPending then 1 else 0]
    -- 6. Node service states (process generations explicitly excluded).
    ++ encodeNodeServiceStates inp.nodeServiceStates
    -- 7. Failed host-I/O continuations.
    ++ encodeFailedHostIo inp.failedHostIo
    -- 8. Selectable catalog plans.
    ++ encodeSelectableCatalogPlans inp.selectableCatalogPlans
    -- 9. Modeled fault runtime checkpoint identity.
    ++ encodeFaultCheckpointId inp.faultCheckpointId
    -- 10. Recorded boundary controls.
    ++ encodeRecordedControls inp.recordedControls

/-- Computes the canonical 32-byte BLAKE3 `StateRootV0` digest matching
`crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs::compute_state_root_v0`
byte-for-byte. -/
def computeStateRootV0 (inp : StateRootV0Inputs) : Blake3Digest :=
  hash (stateRootV0Preimage inp)

/-! ## Part 2: Closed-world `GuestTape` (`crucible.guest-tape.v1`) structures -/

/-- Exact required schema identifier for closed-world guest tapes. -/
def GUEST_TAPE_SCHEMA : String := "crucible.guest-tape.v1"

/-- Closed 6-variant enumeration of canonical QEMU physical stop reasons. -/
inductive PhysicalStop where
  | horizon
  | idle
  | networkOutput
  | guestSelectable
  | campaignMarker
  | unclassifiedPause
  deriving DecidableEq, Repr, BEq

namespace PhysicalStop

/-- All 6 canonical `PhysicalStop` values. -/
def all : List PhysicalStop :=
  [.horizon, .idle, .networkOutput, .guestSelectable, .campaignMarker, .unclassifiedPause]

/-- Wire string for each canonical `PhysicalStop`. -/
def toStr : PhysicalStop → String
  | .horizon => "horizon"
  | .idle => "idle"
  | .networkOutput => "network_output"
  | .guestSelectable => "guest_selectable"
  | .campaignMarker => "campaign_marker"
  | .unclassifiedPause => "unclassified_pause"

/-- Fail-closed parser for `PhysicalStop` wire strings. -/
def fromStr? : String → Option PhysicalStop
  | "horizon" => some .horizon
  | "idle" => some .idle
  | "network_output" => some .networkOutput
  | "guest_selectable" => some .guestSelectable
  | "campaign_marker" => some .campaignMarker
  | "unclassified_pause" => some .unclassifiedPause
  | _ => none

end PhysicalStop

/-- Closed list of recognized block operation kinds in a guest tape. -/
def BLOCK_OP_KINDS : List String :=
  ["read", "write", "flush", "discard", "write_zeroes", "identify", "power_loss"]

/-- Closed list of recognized 9P operation kinds in a guest tape. -/
def NINEP_OP_KINDS : List String :=
  ["version", "attach", "walk", "lopen", "lcreate", "read", "write", "clunk",
   "getattr", "setattr", "readdir", "mkdir", "unlinkat", "renameat", "fsync", "statfs"]

/-- Re-export of `WorldReducer.GuestBlockOp` for `crucible.guest-tape.v1` step records. -/
abbrev GuestBlockOp := Crucible.Engine.Scheduler.WorldReducer.GuestBlockOp

/-- Re-export of `WorldReducer.GuestNinepOp` for `crucible.guest-tape.v1` step records. -/
abbrev GuestNinepOp := Crucible.Engine.Scheduler.WorldReducer.GuestNinepOp

/-- Expected digest/offset checkpoint for differential comparison (any present
field is checked byte-for-byte; any 1-byte mismatch fails closed). -/
structure ExpectedDigestSnapshot where
  frontierTicks : Option UInt64 := none
  offsetPrefixHex : Option String := none
  offsetBytes : Option UInt64 := none
  offsetEvents : Option UInt64 := none
  entryPrefixDigestHex : Option String := none
  entryPrefixCount : Option UInt64 := none
  causalPrefixDigestHex : Option String := none
  causalPrefixCount : Option UInt64 := none
  segmentChainDigestHex : Option String := none
  elogsegHex : Option String := none
  stateRootV0Hex : Option String := none
  submachineDigestHex : Option String := none
  deriving DecidableEq, Repr, BEq

/-- Auxiliary `StateRootV0` context carried by a `GuestTape` header. -/
structure StateRootWorldConfig where
  configurationId : Blake3Digest := zeroDigest
  schedulerBytes : Option ByteArray := none
  baseSequence : UInt64 := 0
  terminalVerdict : Option TerminalVerdictV0 := none
  terminalCause : Option TerminalCauseV0 := none
  initialLifecycleObservationsPending : Bool := false
  nodeServiceStates : List (String × NodeServiceStateV0) := []
  failedHostIo : List FailedHostIoV0 := []
  selectableCatalogPlans : List SelectableCatalogPlanV0 := []
  faultCheckpointId : Option Blake3Digest := none
  recordedControls : List RecordedControlV0 := []
  deriving DecidableEq, BEq

/-- One quantum record in a `crucible.guest-tape.v1` closed-world tape. -/
structure GuestStepRecord where
  quantumIndex : UInt64
  nodeId : String
  runSeq : UInt64 := 0
  beforeIcount : UInt64
  publishedCeilingIcount : UInt64
  reachedIcount : UInt64
  physicalStop : String := "horizon"
  txFrames : List GuestEmittedFrame := []
  blockOps : List GuestBlockOp := []
  ninepOps : List GuestNinepOp := []
  events : List ProposedWorldEvent := []
  faultEffects : List ProposedFaultEffect := []
  consoleOutput : Option ByteArray := none
  schedulerBytes : Option ByteArray := none
  stateRootOverride : Option StateRootWorldConfig := none
  expectedCheckpoint : Option ExpectedDigestSnapshot := none

/-- Complete closed-world `crucible.guest-tape.v1` differential replay tape. -/
structure GuestTape where
  schema : String := GUEST_TAPE_SCHEMA
  world : WorldState := {}
  stateRootConfig : StateRootWorldConfig := {}
  steps : List GuestStepRecord := []
  expectedFinal : Option ExpectedDigestSnapshot := none

/-- Verification mode for `diffRun` / `crucible-model diff-run`. -/
inductive DiffRunMode where
  | verifyEveryQuantum
  | verifyCheckpoints
  | bisect
  deriving DecidableEq, Repr, BEq

namespace DiffRunMode

/-- Canonical snake_case mode label. -/
def label : DiffRunMode → String
  | .verifyEveryQuantum => "verify_every_quantum"
  | .verifyCheckpoints => "verify_checkpoints"
  | .bisect => "bisect"

end DiffRunMode

/-- Actual computed digests at a settled quantum boundary. -/
structure QuantumDigestSnapshot where
  quantumIndex : UInt64
  quanta : UInt64
  frontierTicks : UInt64
  offsetPrefixHex : String
  offsetBytes : UInt64
  offsetEvents : UInt64
  entryPrefixDigestHex : String
  entryPrefixCount : UInt64
  causalPrefixDigestHex : String
  causalPrefixCount : UInt64
  segmentChainDigestHex : String
  elogsegHex : String
  stateRootV0Hex : String
  submachineDigestHex : Option String := none
  signalOutputs : Option (List (String × String)) := none
  deriving DecidableEq, Repr, BEq

/-- Structured divergence report pinpointing the exact first mismatched field
(and optional sub-quantum coordinates when a closed-world submachine fails). -/
structure DivergenceReport where
  quantumIndex : UInt64
  subsystem : String
  field : String
  expected : String
  actual : String
  bisected : Bool := false
  lastMatchingQuantum : Option UInt64 := none
  commandSequence : Option UInt64 := none
  icount : Option UInt64 := none
  phase : Option String := none
  deriving DecidableEq, Repr, BEq

/-- Verdict returned by `diffRun`. -/
inductive DiffRunOutcome where
  | ok (quanta : UInt64) (finalSnapshot : QuantumDigestSnapshot)
       (checkpointsVerified : Nat) (quantumSnapshots : List QuantumDigestSnapshot)
  | diverged (divergence : DivergenceReport) (quantaProcessed : UInt64)
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Pure `WorldState → StateRootV0` projection and `diffRun` evaluator -/

/-- Canonical deterministic fallback scheduler bytes derived from `WorldState`
when an explicit `scheduler_bytes_hex` override is not provided. -/
def canonicalWorldSchedulerBytes (w : WorldState) : ByteArray :=
  let sortedNodes := sortUniqueBy (fun (n : WorldNodeState) => n.nodeId) w.nodes
  let head := u64BE w.quanta ++ u64BE w.frontierTicks ++ u64BE sortedNodes.length.toUInt64
  sortedNodes.foldl (fun acc n =>
    let actTag : UInt8 := match n.activity with
      | .runnable => 1
      | .idle => 2
      | .halted => 3
      | .done => 4
    acc
      ++ updateLenPrefixed n.nodeId.toUTF8
      ++ u64BE n.counter
      ++ u64BE n.ticksPerCounter
      ++ ByteArray.mk #[actTag]) head

/-- Projects a `WorldState` plus `StateRootWorldConfig` into `StateRootV0Inputs`
and computes its exact 32-byte BLAKE3 `StateRootV0`. -/
def computeWorldStateRootV0
    (cfg : StateRootWorldConfig)
    (w : WorldState)
    (stepSchedulerBytes : Option ByteArray := none) : Blake3Digest :=
  let schedBytes :=
    match stepSchedulerBytes with
    | some bs => bs
    | none =>
      match cfg.schedulerBytes with
      | some bs => bs
      | none => canonicalWorldSchedulerBytes w
  let nodeStates : List (String × NodeServiceStateV0) :=
    if !cfg.nodeServiceStates.isEmpty then cfg.nodeServiceStates
    else w.nodes.map fun n =>
      let st : NodeServiceStateV0 := match n.activity with
        | .runnable | .idle => .running
        | .halted | .done => .poweredOff
      (n.nodeId, st)
  computeStateRootV0
    { configurationId := cfg.configurationId
      schedulerBytes := schedBytes
      journalPosition := JournalPositionV0.fromWriter w.journal cfg.baseSequence
      triggerStateBytes := w.eventGraphState.toCompactBinary
      assertionBytes := w.assertionEvaluator.canonicalBytes
      terminalVerdict := cfg.terminalVerdict
      terminalCause := cfg.terminalCause
      initialLifecycleObservationsPending := cfg.initialLifecycleObservationsPending
      nodeServiceStates := nodeStates
      failedHostIo := cfg.failedHostIo
      selectableCatalogPlans := cfg.selectableCatalogPlans
      faultCheckpointId := cfg.faultCheckpointId
      recordedControls := cfg.recordedControls }

/-- Builds the `QuantumDigestSnapshot` for a `WorldState` at `quantumIndex`. -/
def snapshotOfWorld
    (cfg : StateRootWorldConfig)
    (w : WorldState)
    (quantumIndex : UInt64)
    (stepSchedulerBytes : Option ByteArray := none) : QuantumDigestSnapshot :=
  let root := computeWorldStateRootV0 cfg w stepSchedulerBytes
  { quantumIndex
    quanta := w.quanta
    frontierTicks := w.frontierTicks
    offsetPrefixHex := w.journal.offsetPrefix.toHex
    offsetBytes := w.journal.offset.bytes
    offsetEvents := w.journal.offset.events
    entryPrefixDigestHex := w.journal.entryPrefix.digest.toHex
    entryPrefixCount := w.journal.entryPrefix.entryCount
    causalPrefixDigestHex := w.journal.causalPrefix.digest.toHex
    causalPrefixCount := w.journal.causalPrefix.causalCount
    segmentChainDigestHex := w.journal.segmentChain.digest.toHex
    elogsegHex := bytesToHex w.lastSegmentBytes
    stateRootV0Hex := root.toHex }

private def checkOptStr (q : UInt64) (subsystem field : String)
    (exp : Option String) (act : String) : Option DivergenceReport :=
  match exp with
  | none => none
  | some e =>
    if e == act then none
    else some { quantumIndex := q, subsystem, field, expected := e, actual := act }

private def checkOptU64 (q : UInt64) (subsystem field : String)
    (exp : Option UInt64) (act : UInt64) : Option DivergenceReport :=
  match exp with
  | none => none
  | some e =>
    if e == act then none
    else some
      { quantumIndex := q
        subsystem
        field
        expected := toString e.toNat
        actual := toString act.toNat }

/-- Checks every present field of `exp` against `actual` byte-for-byte, returning
the first divergence in deterministic order (failing closed on any 1-byte diff). -/
def checkExpectedSnapshot
    (quantumIndex : UInt64)
    (actual : QuantumDigestSnapshot)
    (exp : ExpectedDigestSnapshot) : Option DivergenceReport :=
  checkOptU64 quantumIndex "scheduler" "frontier_ticks" exp.frontierTicks actual.frontierTicks
    |>.orElse (fun _ => checkOptStr quantumIndex "event_log" "offset_prefix_hex" exp.offsetPrefixHex actual.offsetPrefixHex)
    |>.orElse (fun _ => checkOptU64 quantumIndex "event_log" "offset_bytes" exp.offsetBytes actual.offsetBytes)
    |>.orElse (fun _ => checkOptU64 quantumIndex "event_log" "offset_events" exp.offsetEvents actual.offsetEvents)
    |>.orElse (fun _ => checkOptStr quantumIndex "run_journal" "entry_prefix_digest_hex" exp.entryPrefixDigestHex actual.entryPrefixDigestHex)
    |>.orElse (fun _ => checkOptU64 quantumIndex "run_journal" "entry_prefix_count" exp.entryPrefixCount actual.entryPrefixCount)
    |>.orElse (fun _ => checkOptStr quantumIndex "run_journal" "causal_prefix_digest_hex" exp.causalPrefixDigestHex actual.causalPrefixDigestHex)
    |>.orElse (fun _ => checkOptU64 quantumIndex "run_journal" "causal_prefix_count" exp.causalPrefixCount actual.causalPrefixCount)
    |>.orElse (fun _ => checkOptStr quantumIndex "run_journal" "segment_chain_digest_hex" exp.segmentChainDigestHex actual.segmentChainDigestHex)
    |>.orElse (fun _ => checkOptStr quantumIndex "event_log" "elogseg_hex" exp.elogsegHex actual.elogsegHex)
    |>.orElse (fun _ => checkOptStr quantumIndex "state_root_v0" "state_root_v0_hex" exp.stateRootV0Hex actual.stateRootV0Hex)
    |>.orElse (fun _ => checkOptStr quantumIndex "closed_world" "submachine_digest_hex" exp.submachineDigestHex (actual.submachineDigestHex.getD ""))

/-- Validates all block ops in a step against the closed `BLOCK_OP_KINDS` set. -/
def validateBlockOps (quantumIndex : UInt64) : List GuestBlockOp → Option DivergenceReport
  | [] => none
  | op :: rest =>
    if BLOCK_OP_KINDS.contains op.opKind then
      validateBlockOps quantumIndex rest
    else
      some
        { quantumIndex
          subsystem := "device_block"
          field := "block_op"
          expected := "read|write|flush|discard|write_zeroes|identify|power_loss"
          actual := op.opKind }

/-- Validates all 9P ops in a step against the closed `NINEP_OP_KINDS` set. -/
def validateNinepOps (quantumIndex : UInt64) : List GuestNinepOp → Option DivergenceReport
  | [] => none
  | op :: rest =>
    if NINEP_OP_KINDS.contains op.opKind then
      validateNinepOps quantumIndex rest
    else
      some
        { quantumIndex
          subsystem := "device_ninep"
          field := "ninep_op"
          expected := "known 9P2000.L op"
          actual := op.opKind }

/-- Maps a `WorldReducerError` to a structured `DivergenceReport`. -/
def reducerErrorToDivergence (quantumIndex : UInt64) : WorldReducerError → DivergenceReport
  | .unknownNode n =>
    { quantumIndex, subsystem := "scheduler", field := "node_id",
      expected := "configured node", actual := n }
  | .counterMismatch _ exp act =>
    { quantumIndex, subsystem := "scheduler", field := "before_icount",
      expected := toString exp.toNat, actual := toString act.toNat }
  | .ceilingOverrun _ reached ceiling =>
    { quantumIndex, subsystem := "scheduler", field := "reached_icount",
      expected := s!"<= {ceiling.toNat}", actual := toString reached.toNat }
  | .icountRegression _ before reached =>
    { quantumIndex, subsystem := "scheduler", field := "reached_icount",
      expected := s!">= {before.toNat}", actual := toString reached.toNat }
  | .unknownEventKind k =>
    { quantumIndex, subsystem := "event_catalog", field := "event_kind",
      expected := "known EventKind (56 canonical kinds)", actual := k }
  | .unknownEffectKind k =>
    { quantumIndex, subsystem := "fault_catalog", field := "effect_key",
      expected := "known EffectKind (71 canonical effects)", actual := k }
  | .invalidEffectAdapter k reason =>
    { quantumIndex, subsystem := "fault_catalog", field := "effect_adapter",
      expected := "valid adapter action", actual := s!"{k}: {reason}" }
  | .netLinkError linkId reason =>
    { quantumIndex, subsystem := "device_netlink", field := "tx_frames",
      expected := "valid netlink delivery", actual := s!"{linkId}: {reason}" }
  | .blockDeviceError devId reason =>
    { quantumIndex, subsystem := "device_block", field := "block_ops",
      expected := "valid block execution", actual := s!"{devId}: {reason}" }
  | .ninepDeviceError devId reason =>
    { quantumIndex, subsystem := "device_ninep", field := "ninep_ops",
      expected := "valid 9P execution", actual := s!"{devId}: {reason}" }
  | .journalError msg =>
    { quantumIndex, subsystem := "run_journal", field := "journal",
      expected := "valid journal append", actual := msg }
  | .duplicateConcurrentNode n =>
    { quantumIndex, subsystem := "scheduler", field := "node_id",
      expected := "unique concurrent node", actual := n }

/-- Evaluates a single `GuestStepRecord` against `WorldState`, enforcing all
closed-world boundary checks before delegating to M11's `WorldReducer.applyGuestStep`. -/
def evalTapeStep
    (cfg : StateRootWorldConfig)
    (w : WorldState)
    (step : GuestStepRecord) :
    Except DivergenceReport (WorldState × QuantumDigestSnapshot) := do
  match PhysicalStop.fromStr? step.physicalStop with
  | none =>
    .error
      { quantumIndex := step.quantumIndex
        subsystem := "physical_stop"
        field := "physical_stop"
        expected := "horizon|idle|network_output|guest_selectable|campaign_marker|unclassified_pause"
        actual := step.physicalStop }
  | some _ =>
    match validateBlockOps step.quantumIndex step.blockOps with
    | some div => .error div
    | none =>
      match validateNinepOps step.quantumIndex step.ninepOps with
      | some div => .error div
      | none =>
        let reducerStep : GuestTapeStep :=
          { nodeId := step.nodeId
            beforeIcount := step.beforeIcount
            publishedCeiling := step.publishedCeilingIcount
            reachedIcount := step.reachedIcount
            proposedEvents := step.events
            emittedFrames := step.txFrames
            faultEffects := step.faultEffects
            consoleOutput := step.consoleOutput
            blockOps := step.blockOps
            ninepOps := step.ninepOps
            physicalStop := some step.physicalStop
            runSeq := some step.runSeq }
        match applyGuestStep w reducerStep with
        | .error err => .error (reducerErrorToDivergence step.quantumIndex err)
        | .ok res =>
          let activeCfg := step.stateRootOverride.getD cfg
          let snap := snapshotOfWorld activeCfg res.state step.quantumIndex step.schedulerBytes
          .ok (res.state, snap)

/-- Prefix-closed matching predicate over per-step divergence outcomes,
compatible with M5's `Crucible.Engine.TemporalGraph.Bisection.bisect`. -/
def prefixMatches (divs : List (Option DivergenceReport)) (k : Nat) : Bool :=
  (divs.take k).all Option.isNone

private def simulateTapeSteps
    (cfg : StateRootWorldConfig)
    (w : WorldState) :
    List GuestStepRecord →
      List (Option DivergenceReport) × WorldState × List QuantumDigestSnapshot × Nat
  | [] => ([], w, [], 0)
  | s :: rest =>
    match evalTapeStep cfg w s with
    | .error div =>
      -- Hard reducer/vocabulary violation: every remaining prefix fails with this error.
      let tailDivs := List.replicate (rest.length + 1) (some div)
      (tailDivs, w, [], 0)
    | .ok (w', snap) =>
      let activeCfg := s.stateRootOverride.getD cfg
      let (stepDiv, ckInc) :=
        match s.expectedCheckpoint with
        | none => (none, 0)
        | some exp =>
          match checkExpectedSnapshot s.quantumIndex snap exp with
          | none => (none, 1)
          | some div => (some div, 0)
      let (restDivs, finalW, restSnaps, restCk) := simulateTapeSteps activeCfg w' rest
      (stepDiv :: restDivs, finalW, snap :: restSnaps, ckInc + restCk)

/-- Pure closed-world differential replay evaluator driving M11's `WorldReducer`
and M5's verified `Bisection.bisect` over a `crucible.guest-tape.v1` `GuestTape`.

Fails closed on:
* any unrecognized `schema ≠ "crucible.guest-tape.v1"`,
* any unknown `physical_stop`, `EventKind` (outside the 56 canonical kinds),
  `EffectKind` (outside the 71 canonical effects), `block_op`, or `ninep_op`,
* any `reached_icount > published_ceiling_icount` or `reached_icount < before_icount`,
* any 1-byte mismatch in `offset_prefix_hex`, `entry_prefix_digest_hex`,
  `causal_prefix_digest_hex`, `segment_chain_digest_hex`, `elogseg_hex`, or
  `state_root_v0_hex`.

When any step fails or mismatches its checkpoint, invokes M5's verified
`Bisection.bisect` to pinpoint the exact first divergent quantum. -/
def diffRun (tape : GuestTape) (mode : DiffRunMode := .verifyCheckpoints) : DiffRunOutcome :=
  if tape.schema != GUEST_TAPE_SCHEMA then
    .diverged
      { quantumIndex := 0
        subsystem := "schema"
        field := "schema"
        expected := GUEST_TAPE_SCHEMA
        actual := tape.schema
        bisected := false
        lastMatchingQuantum := none }
      0
  else
    let (divs, finalW, snaps, ckCount) := simulateTapeSteps tape.stateRootConfig tape.world tape.steps
    let n := divs.length
    if !prefixMatches divs n then
      let k := bisect (prefixMatches divs) 0 n
      let lastMatchQ : Option UInt64 :=
        if k == 0 then none
        else (tape.steps[k - 1]?).map (·.quantumIndex)
      let rawDiv : DivergenceReport :=
        match divs[k]? with
        | some (some d) => d
        | _ =>
          { quantumIndex := k.toUInt64
            subsystem := "bisection"
            field := "quantum"
            expected := "matching quantum"
            actual := "diverged" }
      .diverged
        { rawDiv with
          bisected := true
          lastMatchingQuantum := lastMatchQ }
        k.toUInt64
    else
      let finalSnap : QuantumDigestSnapshot :=
        match snaps.reverse with
        | last :: _ => last
        | [] => snapshotOfWorld tape.stateRootConfig finalW 0 none
      let lastMatchQ : Option UInt64 :=
        (snaps.reverse.head?).map (·.quantumIndex)
      match tape.expectedFinal with
      | none =>
        let outSnaps := if mode == .verifyEveryQuantum then snaps else []
        .ok finalW.quanta finalSnap ckCount outSnaps
      | some expFinal =>
        match checkExpectedSnapshot finalSnap.quantumIndex finalSnap expFinal with
        | some div =>
          .diverged
            { div with
              bisected := (mode == .bisect)
              lastMatchingQuantum := lastMatchQ }
            finalW.quanta
        | none =>
          let outSnaps := if mode == .verifyEveryQuantum then snaps else []
          .ok finalW.quanta finalSnap (ckCount + 1) outSnaps

/-! ## Part 4: Structural, fail-closed, and bisection theorems -/

/-- `STATE_ROOT_V0_DOMAIN` is exactly 23 bytes (`"crucible.state-root.v0\0"`). -/
theorem stateRootV0_domain_size : STATE_ROOT_V0_DOMAIN.size = 23 := by
  decide

/-- Every `computeStateRootV0` digest is guaranteed to be exactly 32 bytes. -/
theorem stateRootV0_size (inp : StateRootV0Inputs) :
    (computeStateRootV0 inp).bytes.size = 32 :=
  hash_size (stateRootV0Preimage inp)

/-- `computeStateRootV0` is strictly deterministic in its 10-part input bundle. -/
theorem stateRootV0_deterministic (a b : StateRootV0Inputs) (h : a = b) :
    computeStateRootV0 a = computeStateRootV0 b := by
  subst h; rfl

/-- Closed `PhysicalStop` catalog has exact cardinality 6. -/
theorem physicalStop_all_length : PhysicalStop.all.length = 6 := rfl

/-- Closed `PhysicalStop` catalog has no duplicates. -/
theorem physicalStop_all_nodup : PhysicalStop.all.Nodup := by
  decide

/-- Exact wire-string roundtrip across all 6 canonical `PhysicalStop` variants. -/
theorem physicalStop_str_roundtrip (p : PhysicalStop) :
    PhysicalStop.fromStr? p.toStr = some p := by
  cases p <;> rfl

/-- `diffRun` is strictly deterministic in `(tape, mode)`. -/
theorem diffRun_deterministic
    (t₁ t₂ : GuestTape) (ht : t₁ = t₂)
    (m₁ m₂ : DiffRunMode) (hm : m₁ = m₂) :
    diffRun t₁ m₁ = diffRun t₂ m₂ := by
  subst ht; subst hm; rfl

/-- When a step carries `stateRootOverride = some ov`, `evalTapeStep` uses `ov`
deterministically and independently of the incoming `StateRootWorldConfig`. -/
theorem evalTapeStep_uses_stateRootOverride
    (cfg₁ cfg₂ ov : StateRootWorldConfig) (w : WorldState) (step : GuestStepRecord)
    (hov : step.stateRootOverride = some ov) :
    evalTapeStep cfg₁ w step = evalTapeStep cfg₂ w step := by
  unfold evalTapeStep
  simp only [hov, Option.getD_some]

/-- **Fail-closed schema check**: any `GuestTape` whose `schema` is not
`"crucible.guest-tape.v1"` is unconditionally rejected before running any step. -/
theorem diffRun_rejects_unknown_schema (tape : GuestTape) (mode : DiffRunMode)
    (hbad : tape.schema ≠ GUEST_TAPE_SCHEMA) :
    diffRun tape mode =
      .diverged
        { quantumIndex := 0
          subsystem := "schema"
          field := "schema"
          expected := GUEST_TAPE_SCHEMA
          actual := tape.schema
          bisected := false
          lastMatchingQuantum := none }
        0 := by
  unfold diffRun
  have hne : (tape.schema != GUEST_TAPE_SCHEMA) = true := by
    simp [bne, beq_false_of_ne hbad]
  simp [hne]

private theorem bisect_all_some_zero (d : DivergenceReport) (m : Nat) :
    bisect (prefixMatches (List.replicate (m + 1) (some d))) 0 (m + 1) = 0 := by
  have hspec :=
    Crucible.Engine.TemporalGraph.Bisection.bisect_finds_first_divergent_index
      (prefixMatches (List.replicate (m + 1) (some d))) (m + 1) (Nat.succ_pos m)
      rfl (by simp [prefixMatches, List.replicate_succ, List.take_succ_cons])
  have hk := hspec.2.1
  cases hval : bisect (prefixMatches (List.replicate (m + 1) (some d))) 0 (m + 1) with
  | zero => rfl
  | succ k' =>
    rw [hval] at hk
    simp [prefixMatches, List.replicate_succ, List.take_succ_cons] at hk

private theorem diffRun_of_first_step_error
    (w : WorldState) (cfg : StateRootWorldConfig) (step : GuestStepRecord)
    (rest : List GuestStepRecord) (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode) (div : DivergenceReport)
    (heval : evalTapeStep cfg w step = .error div) :
    diffRun { schema := GUEST_TAPE_SCHEMA, world := w, stateRootConfig := cfg,
              steps := step :: rest, expectedFinal := expFinal } mode =
      .diverged { div with bisected := true, lastMatchingQuantum := none } 0 := by
  unfold diffRun
  have hpm : prefixMatches (List.replicate (rest.length + 1) (some div)) (rest.length + 1) = false := by
    simp [prefixMatches, List.replicate_succ, List.take_succ_cons]
  have hbis := bisect_all_some_zero div rest.length
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, simulateTapeSteps, heval,
    List.length_replicate, hpm, Bool.not_false, hbis, beq_self_eq_true]
  simp [List.replicate_succ]

/-- **Deterministic `stateRootOverride` carry-forward**: when the first step of a
tape specifies `stateRootOverride = some ov`, `diffRun` evaluates that step and
all subsequent steps (including the final snapshot) under `ov`, independently of
the header `stateRootConfig`. -/
theorem diffRun_stateRootOverride_deterministic
    (cfg₁ cfg₂ ov : StateRootWorldConfig) (w : WorldState)
    (step : GuestStepRecord) (rest : List GuestStepRecord)
    (expFinal : Option ExpectedDigestSnapshot) (mode : DiffRunMode)
    (hov : step.stateRootOverride = some ov) :
    diffRun
      { schema := GUEST_TAPE_SCHEMA, world := w, stateRootConfig := cfg₁,
        steps := step :: rest, expectedFinal := expFinal } mode =
    diffRun
      { schema := GUEST_TAPE_SCHEMA, world := w, stateRootConfig := cfg₂,
        steps := step :: rest, expectedFinal := expFinal } mode := by
  have heval : evalTapeStep cfg₁ w step = evalTapeStep cfg₂ w step :=
    evalTapeStep_uses_stateRootOverride cfg₁ cfg₂ ov w step hov
  cases hstep : evalTapeStep cfg₁ w step with
  | error div =>
    have hstep2 : evalTapeStep cfg₂ w step = .error div := by rw [← heval, hstep]
    rw [diffRun_of_first_step_error w cfg₁ step rest expFinal mode div hstep,
        diffRun_of_first_step_error w cfg₂ step rest expFinal mode div hstep2]
  | ok pair =>
    rcases pair with ⟨w', snap⟩
    have hstep2 : evalTapeStep cfg₂ w step = .ok (w', snap) := by rw [← heval, hstep]
    unfold diffRun
    simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, simulateTapeSteps,
      hstep, hstep2, hov, Option.getD_some, List.reverse_cons]
    cases hr : (simulateTapeSteps ov w' rest).2.2.1.reverse <;> rfl

/-- **Fail-closed physical stop check**: a step with an unrecognized `physical_stop`
is unconditionally rejected by `evalTapeStep` and `diffRun`. -/
theorem diffRun_rejects_unknown_physical_stop
    (w : WorldState) (cfg : StateRootWorldConfig) (step : GuestStepRecord)
    (rest : List GuestStepRecord) (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode)
    (hbad : PhysicalStop.fromStr? step.physicalStop = none) :
    diffRun { schema := GUEST_TAPE_SCHEMA, world := w, stateRootConfig := cfg,
              steps := step :: rest, expectedFinal := expFinal } mode =
      .diverged
        { quantumIndex := step.quantumIndex
          subsystem := "physical_stop"
          field := "physical_stop"
          expected := "horizon|idle|network_output|guest_selectable|campaign_marker|unclassified_pause"
          actual := step.physicalStop
          bisected := true
          lastMatchingQuantum := none }
        0 := by
  let d : DivergenceReport :=
    { quantumIndex := step.quantumIndex
      subsystem := "physical_stop"
      field := "physical_stop"
      expected := "horizon|idle|network_output|guest_selectable|campaign_marker|unclassified_pause"
      actual := step.physicalStop }
  refine diffRun_of_first_step_error w cfg step rest expFinal mode d ?_
  unfold evalTapeStep
  simp [hbad, d]

/-- **Fail-closed ceiling enforcement**: any step with
`reachedIcount > publishedCeilingIcount` is unconditionally rejected by `diffRun`. -/
theorem diffRun_rejects_ceiling_overrun
    (w : WorldState) (cfg : StateRootWorldConfig) (step : GuestStepRecord)
    (rest : List GuestStepRecord) (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode)
    (hp : ∃ ps, PhysicalStop.fromStr? step.physicalStop = some ps)
    (hblk : validateBlockOps step.quantumIndex step.blockOps = none)
    (hninep : validateNinepOps step.quantumIndex step.ninepOps = none)
    (hover : step.reachedIcount > step.publishedCeilingIcount) :
    diffRun { schema := GUEST_TAPE_SCHEMA, world := w, stateRootConfig := cfg,
              steps := step :: rest, expectedFinal := expFinal } mode =
      .diverged
        { quantumIndex := step.quantumIndex
          subsystem := "scheduler"
          field := "reached_icount"
          expected := s!"<= {step.publishedCeilingIcount.toNat}"
          actual := toString step.reachedIcount.toNat
          bisected := true
          lastMatchingQuantum := none }
        0 := by
  rcases hp with ⟨ps, hps⟩
  let d : DivergenceReport :=
    { quantumIndex := step.quantumIndex
      subsystem := "scheduler"
      field := "reached_icount"
      expected := s!"<= {step.publishedCeilingIcount.toNat}"
      actual := toString step.reachedIcount.toNat }
  refine diffRun_of_first_step_error w cfg step rest expFinal mode d ?_
  unfold evalTapeStep
  simp only [hps, hblk, hninep]
  rw [Crucible.Engine.Scheduler.WorldReducer.worldReducer_rejects_ceiling_overrun w _ hover]
  rfl

/-- **Fail-closed closed-world `EventKind` enforcement**: any step carrying an
unknown event kind outside the 56 canonical kinds is unconditionally rejected by `diffRun`. -/
theorem diffRun_rejects_unknown_event_kind
    (w : WorldState) (cfg : StateRootWorldConfig) (step : GuestStepRecord)
    (ev : ProposedWorldEvent) (evRest : List ProposedWorldEvent)
    (rest : List GuestStepRecord) (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode)
    (hp : ∃ ps, PhysicalStop.fromStr? step.physicalStop = some ps)
    (hblk : validateBlockOps step.quantumIndex step.blockOps = none)
    (hninep : validateNinepOps step.quantumIndex step.ninepOps = none)
    (hwin : ¬ step.reachedIcount > step.publishedCeilingIcount)
    (hreg : ¬ step.reachedIcount < step.beforeIcount)
    (hevs : step.events = ev :: evRest)
    (hunk : EventKind.fromStr? ev.eventKind = none) :
    diffRun { schema := GUEST_TAPE_SCHEMA, world := w, stateRootConfig := cfg,
              steps := step :: rest, expectedFinal := expFinal } mode =
      .diverged
        { quantumIndex := step.quantumIndex
          subsystem := "event_catalog"
          field := "event_kind"
          expected := "known EventKind (56 canonical kinds)"
          actual := ev.eventKind
          bisected := true
          lastMatchingQuantum := none }
        0 := by
  rcases hp with ⟨ps, hps⟩
  let d : DivergenceReport :=
    { quantumIndex := step.quantumIndex
      subsystem := "event_catalog"
      field := "event_kind"
      expected := "known EventKind (56 canonical kinds)"
      actual := ev.eventKind }
  refine diffRun_of_first_step_error w cfg step rest expFinal mode d ?_
  unfold evalTapeStep
  simp only [hps, hblk, hninep]
  rw [Crucible.Engine.Scheduler.WorldReducer.worldReducer_rejects_unknown_event_kind
    w _ ev evRest hwin hreg hevs hunk]
  rfl

/-- **Fail-closed closed-world `EffectKind` enforcement**: any step carrying an
unknown fault effect outside the 71 canonical effects is unconditionally rejected by `diffRun`. -/
theorem diffRun_rejects_unknown_effect_kind
    (w : WorldState) (cfg : StateRootWorldConfig) (step : GuestStepRecord)
    (ef : ProposedFaultEffect) (efRest : List ProposedFaultEffect)
    (rest : List GuestStepRecord) (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode)
    (hp : ∃ ps, PhysicalStop.fromStr? step.physicalStop = some ps)
    (hblk : validateBlockOps step.quantumIndex step.blockOps = none)
    (hninep : validateNinepOps step.quantumIndex step.ninepOps = none)
    (hwin : ¬ step.reachedIcount > step.publishedCeilingIcount)
    (hreg : ¬ step.reachedIcount < step.beforeIcount)
    (hnoev : step.events = [])
    (hefs : step.faultEffects = ef :: efRest)
    (hunk : EffectKind.fromKey? ef.effectKey = none) :
    diffRun { schema := GUEST_TAPE_SCHEMA, world := w, stateRootConfig := cfg,
              steps := step :: rest, expectedFinal := expFinal } mode =
      .diverged
        { quantumIndex := step.quantumIndex
          subsystem := "fault_catalog"
          field := "effect_key"
          expected := "known EffectKind (71 canonical effects)"
          actual := ef.effectKey
          bisected := true
          lastMatchingQuantum := none }
        0 := by
  rcases hp with ⟨ps, hps⟩
  let d : DivergenceReport :=
    { quantumIndex := step.quantumIndex
      subsystem := "fault_catalog"
      field := "effect_key"
      expected := "known EffectKind (71 canonical effects)"
      actual := ef.effectKey }
  refine diffRun_of_first_step_error w cfg step rest expFinal mode d ?_
  unfold evalTapeStep
  simp only [hps, hblk, hninep]
  rw [Crucible.Engine.Scheduler.WorldReducer.worldReducer_rejects_unknown_effect_kind
    w _ ef efRest hwin hreg hnoev hefs hunk]
  rfl

/-- **Fail-closed 1-byte digest mismatch**: any mismatch between an expected
`state_root_v0_hex` (or any other digest field in `expected_final`) and the
computed snapshot causes `diffRun` to return `.diverged`. -/
theorem diffRun_rejects_digest_mismatch
    (w : WorldState) (cfg : StateRootWorldConfig) (badHex : String) (mode : DiffRunMode)
    (hne : badHex ≠ (snapshotOfWorld cfg w 0 none).stateRootV0Hex) :
    diffRun
      { schema := GUEST_TAPE_SCHEMA
        world := w
        stateRootConfig := cfg
        steps := []
        expectedFinal := some { stateRootV0Hex := some badHex } }
      mode =
      .diverged
        { quantumIndex := 0
          subsystem := "state_root_v0"
          field := "state_root_v0_hex"
          expected := badHex
          actual := (snapshotOfWorld cfg w 0 none).stateRootV0Hex
          bisected := (mode == .bisect)
          lastMatchingQuantum := none }
        w.quanta := by
  unfold diffRun
  have hbeq : (badHex == (snapshotOfWorld cfg w 0 none).stateRootV0Hex) = false :=
    beq_false_of_ne hne
  have hq : (snapshotOfWorld cfg w 0 none).quantumIndex = 0 := rfl
  simp [simulateTapeSteps, prefixMatches, checkExpectedSnapshot, checkOptU64, checkOptStr, hbeq, hq]

/-- `prefixMatches` is prefix-closed (monotone), satisfying the precondition of
M5's `Crucible.Engine.TemporalGraph.Bisection.bisect_unique_first_divergent_of_monotone`. -/
theorem prefixMatches_monotone (divs : List (Option DivergenceReport)) :
    ∀ i j, i ≤ j → prefixMatches divs j = true → prefixMatches divs i = true := by
  intro i j hij hj
  unfold prefixMatches at hj ⊢
  rw [List.all_eq_true] at hj ⊢
  intro x hx
  have hsub : divs.take i = (divs.take j).take i := by
    rw [List.take_take, Nat.min_eq_left hij]
  rw [hsub] at hx
  exact hj x (List.mem_of_mem_take hx)

/-- **Verified bisection completeness for `diffRun`**: whenever a multi-quantum
tape diverges (`prefixMatches divs n = false` with `n > 0`), M5's
`Bisection.bisect` locates the unique first divergent step index `k < n` where
every prefix `≤ k` matches and every prefix `≥ k + 1` diverges. -/
theorem diffRun_bisect_finds_first_divergence
    (divs : List (Option DivergenceReport)) (hpos : 0 < divs.length)
    (hfail : prefixMatches divs divs.length = false) :
    let k := bisect (prefixMatches divs) 0 divs.length
    k < divs.length ∧
      (∀ i, i ≤ k → prefixMatches divs i = true) ∧
      (∀ j, k + 1 ≤ j → prefixMatches divs j = false) := by
  have h0 : prefixMatches divs 0 = true := rfl
  have huniq := bisect_unique_first_divergent_of_monotone (prefixMatches divs) divs.length
    hpos h0 hfail (prefixMatches_monotone divs)
  have hlt :=
    (Crucible.Engine.TemporalGraph.Bisection.bisect_finds_first_divergent_index
      (prefixMatches divs) divs.length hpos h0 hfail).1
  exact ⟨hlt, huniq.1, huniq.2⟩

end Crucible.Engine.StateRootV0
