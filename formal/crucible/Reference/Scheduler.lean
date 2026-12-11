import Crucible.Engine.Scheduler.Admission
import Crucible.Engine.Scheduler.Concurrent
import Crucible.Engine.Scheduler.HeldStop
import Crucible.Engine.Scheduler.Horizon
import Crucible.Engine.Scheduler.RunJournal
import Reference.Core
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command and oracle backend for the Scheduler Spine

Provides:
* Vector command `"scheduler"` covering all 5 scheduler spine modules via
  `"mode"`: `"horizon"`, `"concurrent"`, `"admission"`, `"held_stop"`, and
  `"run_journal"`.
* Stateful `OracleModel` (`"scheduler"`, required channel `scheduler`) for
  `crucible-model serve` and `crucible-model check-trace`, accepting both
  abstract `"op"` records and live `FormalTraceEvent` JSON records with
  `"kind": "scheduler_..."`.
-/

open Lean

namespace Reference.Scheduler

/-! ## Horizon codecs -/

private def parseRounding : String → Except String Crucible.Engine.Scheduler.Horizon.IcountRounding
  | "conservative_floor" => .ok .conservativeFloor
  | "exact_ceil" => .ok .exactCeil
  | other => .error s!"unknown rounding '{other}'"

private def horizonRefusalName : Crucible.Engine.Scheduler.Horizon.Refusal → String
  | .invalidScale => "invalid_scale"
  | .unsafeCeilingRounding => "unsafe_ceiling_rounding"
  | .pendingBehindCeiling => "pending_behind_ceiling"
  | .controlAlreadyQueued => "control_already_queued"
  | .noControlQueued => "no_control_queued"
  | .controlResponseBoundExceeded => "control_response_bound_exceeded"

private def parseHorizonEvent (j : Json) : Except String Crucible.Engine.Scheduler.Horizon.Event := do
  let op ← field String j "op"
  match op with
  | "publish_ceiling" =>
    let r ← parseRounding (fieldOr String j "rounding" "conservative_floor")
    return .publishCeiling r
  | "update_min_pending" =>
    let mp ← field Nat j "min_pending_delivery"
    return .updateMinPending mp
  | "queue_control" => return .queueControl
  | "apply_control" => return .applyControl
  | "advance_quantum" => return .advanceQuantum
  | other => .error s!"unknown horizon op '{other}'"

private def horizonStateJson (s : Crucible.Engine.Scheduler.Horizon.State) : Json :=
  Json.mkObj
    [("ticks_per_counter", Json.num s.ticksPerCounter),
     ("current_quantum", Json.num s.currentQuantum),
     ("min_pending_delivery", Json.num s.minPendingDelivery),
     ("published_ceiling", Json.num s.publishedCeiling),
     ("ceiling_safe", Json.bool (s.publishedCeiling ≤ s.minPendingDelivery)),
     ("pending_control_queued_at", optJson (fun (n : Nat) => Json.num n) s.pendingControlQueuedAt),
     ("max_observed_control_lag", Json.num s.maxObservedControlLag),
     ("control_response_bound_quanta", Json.num Crucible.Engine.Scheduler.Horizon.SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA)]

private def horizonVerdictJson : Option Crucible.Engine.Scheduler.Horizon.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (horizonRefusalName r))]

/-! ## Concurrent codecs -/

private def parseDeliveryKey (j : Json) : Except String Crucible.Core.Order.DeliveryKey := do
  let virtualTime ← field Nat j "virtual_time"
  let consumer ← field Nat j "consumer"
  let producer ← field Nat j "producer"
  let seq ← field Nat j "seq"
  return { virtualTime, consumer, producer, seq }

private def deliveryKeyJson (k : Crucible.Core.Order.DeliveryKey) : Json :=
  Json.mkObj
    [("virtual_time", Json.num k.virtualTime),
     ("consumer", Json.num k.consumer),
     ("producer", Json.num k.producer),
     ("seq", Json.num k.seq)]

private def parseDeliveryEvent (j : Json) :
    Except String Crucible.Engine.Scheduler.Concurrent.DeliveryEvent := do
  let key ←
    match j.getObjVal? "key" with
    | .ok kj => parseDeliveryKey kj
    | .error _ => parseDeliveryKey j
  let payloadTag := fieldOr Nat j "payload_tag" 0
  return { key, payloadTag }

private def parseRunCandidate (j : Json) :
    Except String Crucible.Engine.Scheduler.Concurrent.RunCandidate := do
  let nodeId ← field Nat j "node_id"
  let beforeTick ← field Nat j "before_tick"
  let ceilingTick ← field Nat j "ceiling_tick"
  return { nodeId, beforeTick, ceilingTick }

private def parseWorkerOutcome (j : Json) :
    Except String Crucible.Engine.Scheduler.Concurrent.WorkerOutcome := do
  let nodeId ← field Nat j "node_id"
  let reachedTick ← field Nat j "reached_tick"
  let emittedEvents ← (items j "emitted_events").mapM parseDeliveryEvent
  return { nodeId, reachedTick, emittedEvents }

private def deliveryEventJson (e : Crucible.Engine.Scheduler.Concurrent.DeliveryEvent) : Json :=
  Json.mkObj
    [("key", deliveryKeyJson e.key),
     ("payload_tag", Json.num e.payloadTag)]

private def worldStateJson (w : Crucible.Engine.Scheduler.Concurrent.WorldState) : Json :=
  Json.mkObj
    [("node_counters", listJson (fun p => Json.mkObj [("node_id", Json.num p.1), ("tick", Json.num p.2)]) w.nodeCounters),
     ("committed_log", listJson deliveryEventJson w.committedLog)]

private def concurrentRefusalName : Crucible.Engine.Scheduler.Concurrent.Refusal → String
  | .roundInProgress => "round_in_progress"
  | .invalidRunSet => "invalid_run_set"
  | .unexpectedWorkerOutcome => "unexpected_worker_outcome"
  | .incompleteRound => "incomplete_round"

private def parseConcurrentEvent (j : Json) :
    Except String Crucible.Engine.Scheduler.Concurrent.Event := do
  let op ← field String j "op"
  match op with
  | "prepare_run_set" =>
    let cs ← (items j "candidates").mapM parseRunCandidate
    return .prepareRunSet cs
  | "worker_complete" =>
    let o ← parseWorkerOutcome j
    return .workerComplete o
  | "commit_round" => return .commitRound
  | other => .error s!"unknown concurrent op '{other}'"

private def concurrentStateJson (s : Crucible.Engine.Scheduler.Concurrent.RoundState) : Json :=
  Json.mkObj
    [("world", worldStateJson s.world),
     ("pending_candidates", Json.num s.pendingCandidates.length),
     ("buffered_completions", Json.num s.completedBuffer.length),
     ("rounds_committed", Json.num s.roundsCommitted)]

private def concurrentVerdictJson : Option Crucible.Engine.Scheduler.Concurrent.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (concurrentRefusalName r))]

/-! ## Admission codecs -/

private def admissionRefusalName : Crucible.Engine.Scheduler.Admission.Refusal → String
  | .admissionAlreadyActive => "admission_already_active"
  | .noActiveAdmission => "no_active_admission"
  | .nonPositiveWindow => "non_positive_window"
  | .exceedsSemanticHorizon => "exceeds_semantic_horizon"
  | .reachedOutOfBounds => "reached_out_of_bounds"
  | .revisionMismatch => "revision_mismatch"
  | .staleTopologyEpoch => "stale_topology_epoch"
  | .staleConfigDigest => "stale_config_digest"
  | .staleEventLogOffset => "stale_event_log_offset"

private def parseAdmissionEvent (j : Json) :
    Except String Crucible.Engine.Scheduler.Admission.Event := do
  let op ← field String j "op"
  match op with
  | "seal_admission" =>
    let nodeId ← field Nat j "node_id"
    let beforeTick ← field Nat j "before_tick"
    let sem ← field Nat j "semantic_horizon"
    let ceil ← field Nat j "dispatch_ceiling"
    return .sealAdmission nodeId beforeTick sem ceil
  | "replan_admission" =>
    let rev ← field Nat j "revision"
    let ep ← field Nat j "topology_epoch"
    let cfg ← field Nat j "config_digest"
    let off ← field Nat j "event_log_offset"
    let reached ← field Nat j "reached_tick"
    let newCeil ← field Nat j "new_ceiling"
    return .replanAdmission rev ep cfg off reached newCeil
  | "complete_admission" =>
    let rev ← field Nat j "revision"
    return .completeAdmission rev
  | "cancel_admission" => return .cancelAdmission
  | "advance_topology_epoch" => return .advanceTopologyEpoch
  | "change_config" =>
    let d ← field Nat j "config_digest"
    return .changeConfig d
  | "advance_event_log" =>
    let d ← field Nat j "delta"
    return .advanceEventLog d
  | other => .error s!"unknown admission op '{other}'"

private def admissionPlanJson (a : Crucible.Engine.Scheduler.Admission.AdmissionPlan) : Json :=
  Json.mkObj
    [("node_id", Json.num a.nodeId),
     ("revision", Json.num a.revision),
     ("topology_epoch", Json.num a.topologyEpoch),
     ("config_digest", Json.num a.configDigest),
     ("event_log_offset", Json.num a.eventLogOffset),
     ("before_tick", Json.num a.beforeTick),
     ("semantic_horizon", Json.num a.semanticHorizon),
     ("dispatch_ceiling", Json.num a.dispatchCeiling)]

private def admissionStateJson (s : Crucible.Engine.Scheduler.Admission.State) : Json :=
  Json.mkObj
    [("topology_epoch", Json.num s.topologyEpoch),
     ("config_digest", Json.num s.configDigest),
     ("event_log_offset", Json.num s.eventLogOffset),
     ("next_revision", Json.num s.nextRevision),
     ("active_admission", optJson admissionPlanJson s.activeAdmission),
     ("stale_replans_accepted", Json.num s.staleReplansAccepted)]

private def admissionVerdictJson : Option Crucible.Engine.Scheduler.Admission.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (admissionRefusalName r))]

/-! ## HeldStop codecs -/

private def heldStopRefusalName : Crucible.Engine.Scheduler.HeldStop.Refusal → String
  | .continuationPoisoned => "continuation_poisoned"
  | .unsettledHold => "unsettled_hold"
  | .noHeldStop => "no_held_stop"
  | .staleWitness => "stale_witness"

private def holdStateJson : Crucible.Engine.Scheduler.HeldStop.HoldState → Json
  | .clear => Json.mkObj [("status", Json.str "clear")]
  | .held nid gen pt off pc =>
    Json.mkObj
      [("status", Json.str "held"),
       ("node_id", Json.num nid),
       ("controller_gen", Json.num gen),
       ("pause_tick", Json.num pt),
       ("offer_offset", Json.num off),
       ("peer_count", Json.num pc)]
  | .poisoned => Json.mkObj [("status", Json.str "poisoned")]

private def parseHeldStopEvent (j : Json) :
    Except String Crucible.Engine.Scheduler.HeldStop.Event := do
  let op ← field String j "op"
  match op with
  | "hold_guest_selectable" =>
    let nid ← field Nat j "node_id"
    let pt ← field Nat j "pause_tick"
    let pc := fieldOr Nat j "peer_count" 0
    return .holdGuestSelectable nid pt pc
  | "poison_hold" => return .poisonHold
  | "settle_stop" =>
    let nid ← field Nat j "node_id"
    let gen ← field Nat j "controller_gen"
    let off ← field Nat j "offer_offset"
    let ok ← field Bool j "release_ok"
    let mutPrefix := flag j "prefix_mutated"
    return .settleStop nid gen off ok mutPrefix
  | "attempt_resume" => return .attemptResume
  | "teardown_world" => return .teardownWorld
  | other => .error s!"unknown held_stop op '{other}'"

private def heldStopStateJson (s : Crucible.Engine.Scheduler.HeldStop.State) : Json :=
  Json.mkObj
    [("hold", holdStateJson s.hold),
     ("controller_gen", Json.num s.controllerGen),
     ("log_offset", Json.num s.logOffset),
     ("resumed_count", Json.num s.resumedCount),
     ("poisoned_resume_count", Json.num s.poisonedResumeCount),
     ("checkpointable", Json.bool s.isCheckpointable)]

private def heldStopVerdictJson : Option Crucible.Engine.Scheduler.HeldStop.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (heldStopRefusalName r))]

/-! ## RunJournal codecs -/

private def journalRefusalName : Crucible.Engine.Scheduler.RunJournal.Refusal → String
  | .invalidSealTarget => "invalid_seal_target"
  | .alreadyStopped => "already_stopped"
  | .emptyEntry => "empty_entry"
  | .entryExceedsSealTarget => "entry_exceeds_seal_target"
  | .segmentManifestLimitExceeded => "segment_manifest_limit_exceeded"

private def parseJournalEvent (j : Json) :
    Except String Crucible.Engine.Scheduler.RunJournal.Event := do
  let op ← field String j "op"
  match op with
  | "append_entry" =>
    let b ← field Nat j "encoded_bytes"
    let tag := fieldOr Nat j "payload_tag" 0
    return .appendEntry b tag
  | "checkpoint" => return .checkpoint
  | "pause" => return .pause
  | "fork" => return .fork
  | "wall_clock_tick" =>
    let ns := fieldOr Nat j "host_ns" 0
    return .wallClockTick ns
  | "worker_count_change" =>
    let w := fieldOr Nat j "worker_count" 1
    return .workerCountChange w
  | "seal_at_modeled_stop" => return .sealAtModeledStop
  | other => .error s!"unknown run_journal op '{other}'"

private def sealedSegmentJson (seg : Crucible.Engine.Scheduler.RunJournal.SealedSegment) : Json :=
  Json.mkObj
    [("first_seq", Json.num seg.firstSeq),
     ("entry_count", Json.num seg.entryCount),
     ("encoded_bytes", Json.num seg.encodedBytes)]

private def journalStateJson (s : Crucible.Engine.Scheduler.RunJournal.State) : Json :=
  Json.mkObj
    [("seal_target_bytes", Json.num s.sealTargetBytes),
     ("next_seq", Json.num s.nextSeq),
     ("sealed_segments", listJson sealedSegmentJson s.sealedSegments),
     ("open_tail_len", Json.num s.openTail.length),
     ("open_tail_bytes", Json.num s.openTailBytes),
     ("stopped", Json.bool s.stopped)]

private def journalVerdictJson : Option Crucible.Engine.Scheduler.RunJournal.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (journalRefusalName r))]

/-! ## Unified `"scheduler"` vector command -/

/-- Vector command runner for `"scheduler"`, dispatching across all 5 spine modules. -/
def run (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "horizon" =>
    let scale := fieldOr Nat input "ticks_per_counter" 50
    let minPending := fieldOr Nat input "min_pending_delivery" 1000
    let rules : Crucible.Engine.Scheduler.Horizon.Rules :=
      { requireConservativeFloor := fieldOr Bool input "require_conservative_floor" true }
    let events ← (items input "steps").mapM parseHorizonEvent
    let m := Crucible.Engine.Scheduler.Horizon.machineWith rules
    let (verdicts, finalState) :=
      m.replay (Crucible.Engine.Scheduler.Horizon.State.init scale minPending) events
    return Json.mkObj
      [("mode", Json.str "horizon"),
       ("steps", listJson horizonVerdictJson verdicts),
       ("state", horizonStateJson finalState)]
  | "concurrent" =>
    let rules : Crucible.Engine.Scheduler.Concurrent.Rules :=
      { canonicalCommit := fieldOr Bool input "canonical_commit" true }
    let events ← (items input "steps").mapM parseConcurrentEvent
    let m := Crucible.Engine.Scheduler.Concurrent.machineWith rules
    let (verdicts, finalState) :=
      m.replay Crucible.Engine.Scheduler.Concurrent.RoundState.init events
    return Json.mkObj
      [("mode", Json.str "concurrent"),
       ("steps", listJson concurrentVerdictJson verdicts),
       ("state", concurrentStateJson finalState)]
  | "admission" =>
    let cfgDigest := fieldOr Nat input "config_digest" 1
    let rules : Crucible.Engine.Scheduler.Admission.Rules :=
      { checkEpochAndContext := fieldOr Bool input "check_epoch_and_context" true }
    let events ← (items input "steps").mapM parseAdmissionEvent
    let m := Crucible.Engine.Scheduler.Admission.machineWith rules
    let (verdicts, finalState) :=
      m.replay (Crucible.Engine.Scheduler.Admission.State.init cfgDigest) events
    return Json.mkObj
      [("mode", Json.str "admission"),
       ("steps", listJson admissionVerdictJson verdicts),
       ("state", admissionStateJson finalState)]
  | "held_stop" =>
    let rules : Crucible.Engine.Scheduler.HeldStop.Rules :=
      { failClosedOnPoison := fieldOr Bool input "fail_closed_on_poison" true }
    let events ← (items input "steps").mapM parseHeldStopEvent
    let m := Crucible.Engine.Scheduler.HeldStop.machineWith rules
    let (verdicts, finalState) :=
      m.replay Crucible.Engine.Scheduler.HeldStop.State.init events
    return Json.mkObj
      [("mode", Json.str "held_stop"),
       ("steps", listJson heldStopVerdictJson verdicts),
       ("state", heldStopStateJson finalState)]
  | "run_journal" =>
    let target := fieldOr Nat input "seal_target_bytes"
      Crucible.Engine.Scheduler.RunJournal.RUN_JOURNAL_SEAL_TARGET_BYTES
    let rules : Crucible.Engine.Scheduler.RunJournal.Rules :=
      { sealOnOperationalPause := flag input "seal_on_operational_pause" }
    let events ← (items input "steps").mapM parseJournalEvent
    let m := Crucible.Engine.Scheduler.RunJournal.machineWith rules
    let (verdicts, finalState) :=
      m.replay (Crucible.Engine.Scheduler.RunJournal.State.init target) events
    return Json.mkObj
      [("mode", Json.str "run_journal"),
       ("steps", listJson journalVerdictJson verdicts),
       ("state", journalStateJson finalState)]
  | other => .error s!"unknown scheduler vector mode '{other}'"

/-- Vector commands exported by `Reference.Scheduler`. -/
def commands : List Reference.Command :=
  [("scheduler", run)]

/-! ## Composite live `"scheduler"` `OracleModel` -/

private structure LiveSchedulerState where
  horizonRules : Crucible.Engine.Scheduler.Horizon.Rules
  concurrentRules : Crucible.Engine.Scheduler.Concurrent.Rules
  admissionRules : Crucible.Engine.Scheduler.Admission.Rules
  heldStopRules : Crucible.Engine.Scheduler.HeldStop.Rules
  journalRules : Crucible.Engine.Scheduler.RunJournal.Rules
  horizon : Crucible.Engine.Scheduler.Horizon.State
  concurrent : Crucible.Engine.Scheduler.Concurrent.RoundState
  admission : Crucible.Engine.Scheduler.Admission.State
  heldStop : Crucible.Engine.Scheduler.HeldStop.State
  journal : Crucible.Engine.Scheduler.RunJournal.State

private def LiveSchedulerState.init (cfg : Json) : LiveSchedulerState :=
  let scale := fieldOr Nat cfg "ticks_per_counter" 50
  let minPending := fieldOr Nat cfg "min_pending_delivery" 1000
  let cfgDigest := fieldOr Nat cfg "config_digest" 1
  let target := fieldOr Nat cfg "seal_target_bytes"
    Crucible.Engine.Scheduler.RunJournal.RUN_JOURNAL_SEAL_TARGET_BYTES
  { horizonRules := { requireConservativeFloor := fieldOr Bool cfg "require_conservative_floor" true }
    concurrentRules := { canonicalCommit := fieldOr Bool cfg "canonical_commit" true }
    admissionRules := { checkEpochAndContext := fieldOr Bool cfg "check_epoch_and_context" true }
    heldStopRules := { failClosedOnPoison := fieldOr Bool cfg "fail_closed_on_poison" true }
    journalRules := { sealOnOperationalPause := flag cfg "seal_on_operational_pause" }
    horizon := Crucible.Engine.Scheduler.Horizon.State.init scale minPending
    concurrent := Crucible.Engine.Scheduler.Concurrent.RoundState.init
    admission := Crucible.Engine.Scheduler.Admission.State.init cfgDigest
    heldStop := Crucible.Engine.Scheduler.HeldStop.State.init
    journal := Crucible.Engine.Scheduler.RunJournal.State.init target }

private def LiveSchedulerState.toJson (s : LiveSchedulerState) : Json :=
  Json.mkObj
    [("horizon", horizonStateJson s.horizon),
     ("concurrent", concurrentStateJson s.concurrent),
     ("admission", admissionStateJson s.admission),
     ("held_stop", heldStopStateJson s.heldStop),
     ("run_journal", journalStateJson s.journal)]

/-- Validates one live `FormalTraceEvent` (`"kind": "scheduler_..."`) against
the composite Scheduler Spine state. -/
private def stepLiveScheduler (s : LiveSchedulerState) (ev : Json) :
    Except String (Bool × Option String × LiveSchedulerState) := do
  let kind ← field String ev "kind"
  let horizonM := Crucible.Engine.Scheduler.Horizon.machineWith s.horizonRules
  let concM := Crucible.Engine.Scheduler.Concurrent.machineWith s.concurrentRules
  let admM := Crucible.Engine.Scheduler.Admission.machineWith s.admissionRules
  let holdM := Crucible.Engine.Scheduler.HeldStop.machineWith s.heldStopRules
  let jrnM := Crucible.Engine.Scheduler.RunJournal.machineWith s.journalRules
  match kind with
  | "scheduler_pick" =>
    let qIdx ← field Nat ev "quantum_index"
    let floorTicks ← field Nat ev "floor_ticks"
    let horizonTicks ← field Nat ev "horizon_ticks"
    let _nodeCount ← field Nat ev "node_count"
    if s.heldStop.hold == .poisoned then
      return (false, some "continuation_poisoned", s)
    if floorTicks > horizonTicks then
      return (false, some "horizon_below_floor", s)
    if qIdx < s.horizon.currentQuantum then
      return (false, some "quantum_regression", s)
    let nextH :=
      { s.horizon with
        currentQuantum := qIdx
        minPendingDelivery := max s.horizon.minPendingDelivery horizonTicks
        publishedCeiling := horizonTicks }
    return (true, none, { s with horizon := nextH })
  | "scheduler_commit" =>
    let qIdx ← field Nat ev "quantum_index"
    let committedTicks ← field Nat ev "committed_ticks"
    let _workerCount ← field Nat ev "worker_count"
    let eventCount ← field Nat ev "event_count"
    if s.heldStop.hold == .poisoned then
      return (false, some "continuation_poisoned", s)
    if s.horizon.publishedCeiling > 0 && committedTicks > s.horizon.publishedCeiling then
      return (false, some "committed_past_horizon", s)
    let nextH := { s.horizon with currentQuantum := max s.horizon.currentQuantum qIdx }
    let nextC := { s.concurrent with roundsCommitted := s.concurrent.roundsCommitted + 1 }
    let nextA := { s.admission with eventLogOffset := s.admission.eventLogOffset + eventCount }
    return (true, none, { s with horizon := nextH, concurrent := nextC, admission := nextA })
  | "scheduler_admission_replan" =>
    let _qIdx ← field Nat ev "quantum_index"
    let epoch ← field Nat ev "epoch"
    let _reason ← field String ev "reason"
    if epoch < s.admission.topologyEpoch then
      return (false, some "stale_topology_epoch", s)
    let nextA := { s.admission with topologyEpoch := epoch }
    return (true, none, { s with admission := nextA })
  | "scheduler_held_stop" =>
    let _nodeId ← field String ev "node_id"
    let _reason ← field String ev "reason"
    let poisoned ← field Bool ev "poisoned"
    if poisoned then
      match holdM.attempt s.heldStop .poisonHold with
      | (none, nextH) => return (true, none, { s with heldStop := nextH })
      | (some ref, _) => return (false, some (heldStopRefusalName ref), s)
    else if s.heldStop.hold == .poisoned then
      return (false, some "continuation_poisoned", s)
    else
      match holdM.attempt s.heldStop (.holdGuestSelectable 0 0 0) with
      | (none, nextH) => return (true, none, { s with heldStop := nextH })
      | (some _, _) => return (true, none, s)
  | "scheduler_run_journal_sealed" =>
    let segIdx ← field Nat ev "segment_index"
    let byteLen ← field Nat ev "byte_len"
    let stopReason ← field String ev "stop_reason"
    if segIdx != s.journal.sealedSegments.length then
      return (false, some "segment_index_mismatch", s)
    if stopReason != "size_threshold" && stopReason != "modeled_stop" then
      return (false, some "illegal_seal_reason", s)
    if byteLen == 0 || byteLen > Crucible.Engine.Scheduler.RunJournal.RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES then
      return (false, some "segment_size_out_of_bounds", s)
    let seg : Crucible.Engine.Scheduler.RunJournal.SealedSegment :=
      { firstSeq := s.journal.nextSeq, entryCount := 1, encodedBytes := byteLen,
        entries := [{ seq := s.journal.nextSeq, encodedBytes := byteLen, payloadTag := segIdx }] }
    let nextJ :=
      { s.journal with
        nextSeq := s.journal.nextSeq + 1
        sealedSegments := s.journal.sealedSegments ++ [seg]
        openTail := []
        openTailBytes := 0
        stopped := stopReason == "modeled_stop" }
    return (true, none, { s with journal := nextJ })
  | "scheduler_ceiling_published" =>
    let r ← parseRounding (fieldOr String ev "rounding" "conservative_floor")
    let hBase ←
      match fieldOpt Nat ev "min_pending_delivery" with
      | some mp =>
        match horizonM.attempt s.horizon (.updateMinPending mp) with
        | (none, nextH) => pure nextH
        | (some ref, _) => return (false, some (horizonRefusalName ref), s)
      | none => pure s.horizon
    match horizonM.attempt hBase (.publishCeiling r) with
    | (none, nextH) =>
      match fieldOpt Nat ev "published_ceiling" with
      | some obs =>
        if obs > nextH.minPendingDelivery then
          return (false, some "ceiling_overshoot", s)
        else
          return (true, none, { s with horizon := nextH })
      | none => return (true, none, { s with horizon := nextH })
    | (some ref, _) => return (false, some (horizonRefusalName ref), s)
  | "scheduler_min_pending_updated" =>
    let mp ← field Nat ev "min_pending_delivery"
    match horizonM.attempt s.horizon (.updateMinPending mp) with
    | (none, nextH) => return (true, none, { s with horizon := nextH })
    | (some ref, _) => return (false, some (horizonRefusalName ref), s)
  | "scheduler_control_queued" =>
    match horizonM.attempt s.horizon .queueControl with
    | (none, nextH) => return (true, none, { s with horizon := nextH })
    | (some ref, _) => return (false, some (horizonRefusalName ref), s)
  | "scheduler_control_applied" =>
    match horizonM.attempt s.horizon .applyControl with
    | (none, nextH) => return (true, none, { s with horizon := nextH })
    | (some ref, _) => return (false, some (horizonRefusalName ref), s)
  | "scheduler_quantum_advanced" =>
    match horizonM.attempt s.horizon .advanceQuantum with
    | (none, nextH) => return (true, none, { s with horizon := nextH })
    | (some ref, _) => return (false, some (horizonRefusalName ref), s)
  | "scheduler_run_set_prepared" =>
    let cs ← (items ev "candidates").mapM parseRunCandidate
    match concM.attempt s.concurrent (.prepareRunSet cs) with
    | (none, nextC) => return (true, none, { s with concurrent := nextC })
    | (some ref, _) => return (false, some (concurrentRefusalName ref), s)
  | "scheduler_worker_completed" =>
    let o ← parseWorkerOutcome ev
    match concM.attempt s.concurrent (.workerComplete o) with
    | (none, nextC) => return (true, none, { s with concurrent := nextC })
    | (some ref, _) => return (false, some (concurrentRefusalName ref), s)
  | "scheduler_round_committed" =>
    match concM.attempt s.concurrent .commitRound with
    | (none, nextC) => return (true, none, { s with concurrent := nextC })
    | (some ref, _) => return (false, some (concurrentRefusalName ref), s)
  | "scheduler_admission_sealed" =>
    let nid ← field Nat ev "node_id"
    let bef ← field Nat ev "before_tick"
    let sem ← field Nat ev "semantic_horizon"
    let ceil ← field Nat ev "dispatch_ceiling"
    match admM.attempt s.admission (.sealAdmission nid bef sem ceil) with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "scheduler_admission_replanned" =>
    let rev ← field Nat ev "revision"
    let ep ← field Nat ev "topology_epoch"
    let cfg ← field Nat ev "config_digest"
    let off ← field Nat ev "event_log_offset"
    let reached ← field Nat ev "reached_tick"
    let newCeil ← field Nat ev "new_ceiling"
    match admM.attempt s.admission (.replanAdmission rev ep cfg off reached newCeil) with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "scheduler_admission_completed" =>
    let rev ← field Nat ev "revision"
    match admM.attempt s.admission (.completeAdmission rev) with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "scheduler_admission_cancelled" =>
    match admM.attempt s.admission .cancelAdmission with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "scheduler_topology_epoch_advanced" =>
    match admM.attempt s.admission .advanceTopologyEpoch with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "scheduler_config_changed" =>
    let d ← field Nat ev "config_digest"
    match admM.attempt s.admission (.changeConfig d) with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "scheduler_event_log_advanced" =>
    let d ← field Nat ev "delta"
    match admM.attempt s.admission (.advanceEventLog d) with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "scheduler_held_stop_recorded" =>
    let nid ← field Nat ev "node_id"
    let pt ← field Nat ev "pause_tick"
    let pc := fieldOr Nat ev "peer_count" 0
    match holdM.attempt s.heldStop (.holdGuestSelectable nid pt pc) with
    | (none, nextH) => return (true, none, { s with heldStop := nextH })
    | (some ref, _) => return (false, some (heldStopRefusalName ref), s)
  | "scheduler_held_stop_poisoned" =>
    match holdM.attempt s.heldStop .poisonHold with
    | (none, nextH) => return (true, none, { s with heldStop := nextH })
    | (some ref, _) => return (false, some (heldStopRefusalName ref), s)
  | "scheduler_held_stop_settled" =>
    let nid ← field Nat ev "node_id"
    let gen ← field Nat ev "controller_gen"
    let off ← field Nat ev "offer_offset"
    let ok ← field Bool ev "release_ok"
    let mutPrefix := flag ev "prefix_mutated"
    match holdM.attempt s.heldStop (.settleStop nid gen off ok mutPrefix) with
    | (none, nextH) => return (true, none, { s with heldStop := nextH })
    | (some ref, _) => return (false, some (heldStopRefusalName ref), s)
  | "scheduler_resume_attempted" =>
    match holdM.attempt s.heldStop .attemptResume with
    | (none, nextH) => return (true, none, { s with heldStop := nextH })
    | (some ref, _) => return (false, some (heldStopRefusalName ref), s)
  | "scheduler_world_torn_down" =>
    match holdM.attempt s.heldStop .teardownWorld with
    | (none, nextH) => return (true, none, { s with heldStop := nextH })
    | (some ref, _) => return (false, some (heldStopRefusalName ref), s)
  | "scheduler_journal_appended" =>
    let b ← field Nat ev "encoded_bytes"
    let tag := fieldOr Nat ev "payload_tag" 0
    match jrnM.attempt s.journal (.appendEntry b tag) with
    | (none, nextJ) => return (true, none, { s with journal := nextJ })
    | (some ref, _) => return (false, some (journalRefusalName ref), s)
  | "scheduler_journal_non_sealing_op" =>
    let opName ← field String ev "op"
    let jEv ←
      match opName with
      | "checkpoint" => .ok Crucible.Engine.Scheduler.RunJournal.Event.checkpoint
      | "pause" => .ok Crucible.Engine.Scheduler.RunJournal.Event.pause
      | "fork" => .ok Crucible.Engine.Scheduler.RunJournal.Event.fork
      | "wall_clock_tick" => .ok (.wallClockTick (fieldOr Nat ev "value" 0))
      | "worker_count_change" => .ok (.workerCountChange (fieldOr Nat ev "value" 1))
      | other => .error s!"unknown scheduler_journal_non_sealing_op '{other}'"
    match jrnM.attempt s.journal jEv with
    | (none, nextJ) => return (true, none, { s with journal := nextJ })
    | (some ref, _) => return (false, some (journalRefusalName ref), s)
  | "scheduler_journal_stopped" =>
    match jrnM.attempt s.journal .sealAtModeledStop with
    | (none, nextJ) => return (true, none, { s with journal := nextJ })
    | (some ref, _) => return (false, some (journalRefusalName ref), s)
  | other => .error s!"unknown live scheduler event kind '{other}'"

/-- Steps one abstract `"op"` event against `LiveSchedulerState`. -/
private def stepAbstractScheduler (s : LiveSchedulerState) (ev : Json) :
    Except String (Bool × Option String × LiveSchedulerState) := do
  let op ← field String ev "op"
  match op with
  | "publish_ceiling" | "update_min_pending" | "queue_control" | "apply_control" | "advance_quantum" =>
    let e ← parseHorizonEvent ev
    let m := Crucible.Engine.Scheduler.Horizon.machineWith s.horizonRules
    match m.attempt s.horizon e with
    | (none, nextH) => return (true, none, { s with horizon := nextH })
    | (some ref, _) => return (false, some (horizonRefusalName ref), s)
  | "prepare_run_set" | "worker_complete" | "commit_round" =>
    let e ← parseConcurrentEvent ev
    let m := Crucible.Engine.Scheduler.Concurrent.machineWith s.concurrentRules
    match m.attempt s.concurrent e with
    | (none, nextC) => return (true, none, { s with concurrent := nextC })
    | (some ref, _) => return (false, some (concurrentRefusalName ref), s)
  | "seal_admission" | "replan_admission" | "complete_admission" | "cancel_admission"
  | "advance_topology_epoch" | "change_config" | "advance_event_log" =>
    let e ← parseAdmissionEvent ev
    let m := Crucible.Engine.Scheduler.Admission.machineWith s.admissionRules
    match m.attempt s.admission e with
    | (none, nextA) => return (true, none, { s with admission := nextA })
    | (some ref, _) => return (false, some (admissionRefusalName ref), s)
  | "hold_guest_selectable" | "poison_hold" | "settle_stop" | "attempt_resume" | "teardown_world" =>
    let e ← parseHeldStopEvent ev
    let m := Crucible.Engine.Scheduler.HeldStop.machineWith s.heldStopRules
    match m.attempt s.heldStop e with
    | (none, nextH) => return (true, none, { s with heldStop := nextH })
    | (some ref, _) => return (false, some (heldStopRefusalName ref), s)
  | _ =>
    let e ← parseJournalEvent ev
    let m := Crucible.Engine.Scheduler.RunJournal.machineWith s.journalRules
    match m.attempt s.journal e with
    | (none, nextJ) => return (true, none, { s with journal := nextJ })
    | (some ref, _) => return (false, some (journalRefusalName ref), s)

/-- Stateful oracle backend for `"scheduler"`. -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "scheduler"
  oracleId := "crucible-model/scheduler"
  oracleDigest := "crucible-model:v1:scheduler"
  requiredChannels := [{ channel := .scheduler, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveSchedulerState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveSchedulerState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveScheduler st evJson
            else
              stepAbstractScheduler st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Scheduler
