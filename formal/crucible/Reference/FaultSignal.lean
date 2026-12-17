import Crucible.Engine.FaultSignal.Binding2PC
import Crucible.Engine.FaultSignal.Evaluator
import Crucible.Engine.FaultSignal.FutureOverrides
import Crucible.Engine.FaultSignal.MirroredSink
import Crucible.Engine.FaultSignal.ReplayMode
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"fault-signal"` and live oracle `"fault-signal"`

Provides:
* Vector command `"fault-signal"` covering all 4 FaultSignal modules via
  `"mode"`: `"evaluator"`, `"binding_2pc"`, `"mirrored_sink"`, and `"replay_mode"`.
* Live stateful `OracleModel` (`"fault-signal"`, required channel `fault_signal`)
  accepting abstract `"op"` commands and live `FormalTraceEvent` records:
  - `"kind": "fault_binding_2pc_transition"` `{ binding_id, phase, effect_count, poisoned }`
  - `"kind": "fault_mirror_action_synced"` `{ sink_id, action_seq, mirrored }`
  - `"kind": "storage_opportunity_evaluated"` `{ virtual_ticks, guest_icount_snapshot,
    request_icount, effective_icount, same_coordinate_sequence, request_sequence,
    phase, opportunity_id }`
-/

open Lean

namespace Reference.FaultSignal

private def idToString (j : Json) (key : String) : Except String String :=
  match j.getObjVal? key with
  | .ok (.str s) => .ok s
  | .ok (.num n) => .ok (toString n)
  | .ok other => .error s!"field '{key}' expected string or number, got {other.compress}"
  | .error e => .error e

/-! ## Evaluator codecs -/

private def parseRat (j : Json) : Except String Crucible.Engine.FaultSignal.Evaluator.Rat := do
  let num ← field Int j "num"
  let den := fieldOr Nat j "den" 1
  if h : 0 < den then
    return { num, den, denPos := h }
  else
    .error "rational denominator must be > 0"

private def ratJson (r : Crucible.Engine.FaultSignal.Evaluator.Rat) : Json :=
  Json.mkObj [("num", Json.num r.num), ("den", Json.num r.den)]

private def parseSignalOp (j : Json) : Except String Crucible.Engine.FaultSignal.Evaluator.SignalOp := do
  let op ← field String j "op"
  match op with
  | "const" =>
    let v ← parseRat j
    return .const v
  | "input" =>
    let slot ← field Nat j "slot"
    return .input slot
  | "add" =>
    let l ← field Nat j "lhs"
    let r ← field Nat j "rhs"
    return .add l r
  | "sub" =>
    let l ← field Nat j "lhs"
    let r ← field Nat j "rhs"
    return .sub l r
  | "mul" =>
    let l ← field Nat j "lhs"
    let r ← field Nat j "rhs"
    return .mul l r
  | "clamp_non_neg" =>
    let s ← field Nat j "src"
    return .clampNonNeg s
  | other => .error s!"unknown signal op '{other}'"

private def parseRouteBinding (j : Json) :
    Except String Crucible.Engine.FaultSignal.Evaluator.RouteBinding := do
  let routeId ← field Nat j "route_id"
  let active ← field Bool j "active"
  let signalIdx ← field Nat j "signal_idx"
  let thrJson ← j.getObjVal? "threshold"
  let threshold ← parseRat thrJson
  return { routeId, active, signalIdx, threshold }

private def resolvedEffectJson (e : Crucible.Engine.FaultSignal.Evaluator.ResolvedEffect) : Json :=
  Json.mkObj
    [("route_id", Json.num e.routeId),
     ("applied", Json.bool e.applied),
     ("magnitude", ratJson e.magnitude)]

/-! ## Binding2PC codecs -/

private def phaseName : Crucible.Engine.FaultSignal.Binding2PC.Phase → String
  | .idle => "idle"
  | .prepared => "prepared"
  | .committed => "committed"
  | .rolledBack => "rolled_back"
  | .poisoned => "poisoned"

private def b2pcRefusalName : Crucible.Engine.FaultSignal.Binding2PC.Refusal → String
  | .bindingPoisoned => "binding_poisoned"
  | .transactionAlreadyPrepared => "transaction_already_prepared"
  | .emptyBatch => "empty_batch"
  | .noPreparedTransaction => "no_prepared_transaction"
  | .cannotResetFromPhase => "cannot_reset_from_phase"

private def parseB2pcEvent (j : Json) : Except String Crucible.Engine.FaultSignal.Binding2PC.Event := do
  let op ← field String j "op"
  match op with
  | "prepare" => return .prepare (nat j "effect_count")
  | "prepare_fail" => return .prepareFail
  | "commit" => return .commit
  | "rollback" => return .rollback
  | "poison" => return .poison
  | "reset_idle" => return .resetIdle
  | other => .error s!"unknown binding_2pc op '{other}'"

private def b2pcStateJson (s : Crucible.Engine.FaultSignal.Binding2PC.State) : Json :=
  Json.mkObj
    [("phase", Json.str (phaseName s.phase)),
     ("staged_effects", Json.num s.stagedEffects),
     ("committed_effects", Json.num s.committedEffects),
     ("commit_count", Json.num s.commitCount),
     ("rollback_count", Json.num s.rollbackCount),
     ("partial_effect_leaks", Json.num s.partialEffectLeaks),
     ("poisoned_commits", Json.num s.poisonedCommits)]

/-! ## MirroredSink codecs -/

private def mirrorRefusalName : Crucible.Engine.FaultSignal.MirroredSink.Refusal → String
  | .transactionPending => "transaction_pending"
  | .emptyBatch => "empty_batch"
  | .noPreparedTransaction => "no_prepared_transaction"

private def parseMirrorEvent (j : Json) :
    Except String Crucible.Engine.FaultSignal.MirroredSink.Event := do
  let op ← field String j "op"
  match op with
  | "prepare_batch" =>
    let actions := fieldOr (List Nat) j "actions" []
    return .prepareBatch actions
  | "commit_batch" => return .commitBatch
  | "abort_batch" => return .abortBatch
  | other => .error s!"unknown mirrored_sink op '{other}'"

private def mirrorStateJson (s : Crucible.Engine.FaultSignal.MirroredSink.State) : Json :=
  Json.mkObj
    [("prepared", Json.bool s.preparedBatch.isSome),
     ("live_effects", listJson (fun (n : Nat) => Json.num n) s.liveEffects),
     ("shadow_effects", listJson (fun (n : Nat) => Json.num n) s.shadowEffects),
     ("mirrored_equal", Json.bool (s.liveEffects == s.shadowEffects)),
     ("commit_count", Json.num s.commitCount),
     ("abort_count", Json.num s.abortCount)]

/-! ## ReplayMode codecs -/

private def parseReplayMode : String → Except String Crucible.Engine.FaultSignal.ReplayMode.Mode
  | "locked_effect" => .ok .lockedEffect
  | "recomputed_cause" => .ok .recomputedCause
  | other => .error s!"unknown replay mode '{other}'"

private def parseActionRecord (j : Json) :
    Except String Crucible.Engine.FaultSignal.ReplayMode.ActionRecord := do
  let bindingId ← field Nat j "binding_id"
  let effectTag ← field Nat j "effect_tag"
  let preconditionDigest := fieldOr Nat j "precondition_digest" 0
  return { bindingId, effectTag, preconditionDigest }

private def parseReplayEvent (j : Json) :
    Except String Crucible.Engine.FaultSignal.ReplayMode.Event := do
  let recorded ← (items j "recorded").mapM parseActionRecord
  let recomputed ← (items j "recomputed").mapM parseActionRecord
  let recordedFp ← field Nat j "recorded_fp"
  let recomputedFp ← field Nat j "recomputed_fp"
  return .stepWorkItem recorded recomputed recordedFp recomputedFp

private def replayStateJson (s : Crucible.Engine.FaultSignal.ReplayMode.State) : Json :=
  Json.mkObj
    [("mode", Json.str (match s.mode with | .lockedEffect => "locked_effect" | .recomputedCause => "recomputed_cause")),
     ("cursor", Json.num s.cursor),
     ("accepted_actions", Json.num s.acceptedActions),
     ("divergent_accepted", Json.num s.divergentAccepted)]

/-! ## Storage opportunity ordering checker -/

private structure StorageRequestProgress where
  requestSequence : Nat
  admitTick : Nat
  maxPhaseRank : Nat
  deriving DecidableEq, Repr, BEq

private structure StorageOpportunityState where
  requests : List StorageRequestProgress := []
  checkedCount : Nat := 0
  deriving DecidableEq, Repr, BEq

private def storagePhaseRank? : String → Option Nat
  | "admit" => some 0
  | "queue" => some 1
  | "resolve" => some 2
  | "persist" => some 3
  | "deliver" => some 4
  | _ => none

private def upsertStorageRequest (entry : StorageRequestProgress) :
    List StorageRequestProgress → List StorageRequestProgress
  | [] => [entry]
  | cur :: rest =>
    if cur.requestSequence == entry.requestSequence then
      entry :: rest
    else
      cur :: upsertStorageRequest entry rest

private def stepStorageOpportunity (st : StorageOpportunityState) (ev : Json) :
    Except String (Bool × Option String × StorageOpportunityState) := do
  let virtualTicks ← field Nat ev "virtual_ticks"
  let _guestIcountSnapshot ← field Nat ev "guest_icount_snapshot"
  let requestIcount ← field Nat ev "request_icount"
  let effectiveIcount ← field Nat ev "effective_icount"
  let _sameCoordinateSeq ← field Nat ev "same_coordinate_sequence"
  let requestSeq ← field Nat ev "request_sequence"
  let phase ← field String ev "phase"
  let opportunityId ← field String ev "opportunity_id"
  let some phaseRank := storagePhaseRank? phase
    | return (false, some s!"unknown_storage_phase:{phase}", st)
  if opportunityId.isEmpty then
    return (false, some "empty_opportunity_id", st)
  if effectiveIcount < requestIcount then
    return (false, some "effective_icount_below_request_icount", st)
  if virtualTicks < requestIcount then
    return (false, some "opportunity_before_request_icount", st)
  if virtualTicks > effectiveIcount then
    return (false, some "opportunity_beyond_effective_icount", st)
  let existing? := st.requests.find? (fun r => r.requestSequence == requestSeq)
  if phase == "admit" then
    if virtualTicks != requestIcount then
      return (false, some "admit_tick_mismatch", st)
    match existing? with
    | some prev =>
      if prev.maxPhaseRank > 0 then
        return (false, some "storage_phase_out_of_order", st)
      if prev.admitTick != requestIcount then
        return (false, some "request_icount_mismatch", st)
      return (true, none, { st with checkedCount := st.checkedCount + 1 })
    | none =>
      let entry : StorageRequestProgress :=
        { requestSequence := requestSeq, admitTick := requestIcount, maxPhaseRank := 0 }
      let nextReqs := upsertStorageRequest entry st.requests
      return (true, none, { requests := nextReqs, checkedCount := st.checkedCount + 1 })
  else
    let some prev := existing?
      | return (false, some "storage_phase_without_admit", st)
    if prev.admitTick != requestIcount then
      return (false, some "request_icount_mismatch", st)
    if phaseRank < prev.maxPhaseRank then
      return (false, some "storage_phase_out_of_order", st)
    let interleaved :=
      phaseRank >= 2 &&
      virtualTicks <= requestIcount &&
      st.requests.any (fun other =>
        other.requestSequence > requestSeq && other.admitTick >= virtualTicks)
    if interleaved then
      return (false, some "equal_tick_settlement_interleaved", st)
    let updated : StorageRequestProgress :=
      { prev with maxPhaseRank := max prev.maxPhaseRank phaseRank }
    let nextReqs := upsertStorageRequest updated st.requests
    return (true, none, { requests := nextReqs, checkedCount := st.checkedCount + 1 })

private def storageOpportunityStateJson (st : StorageOpportunityState) : Json :=
  Json.mkObj
    [("tracked_requests", Json.num st.requests.length),
     ("checked_opportunities", Json.num st.checkedCount)]

/-! ## Unified `"fault-signal"` vector command -/

/-- Vector command runner for `"fault-signal"`. -/
def run (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "evaluator" =>
    let inputs ← (items input "inputs").mapM parseRat
    let env : Nat → Crucible.Engine.FaultSignal.Evaluator.Rat :=
      fun idx => inputs.getD idx Crucible.Engine.FaultSignal.Evaluator.Rat.zero
    let nodes ← (items input "nodes").mapM parseSignalOp
    let bindings ← (items input "bindings").mapM parseRouteBinding
    let acyclic := Crucible.Engine.FaultSignal.Evaluator.isAcyclic nodes
    let dagOut := (Crucible.Engine.FaultSignal.Evaluator.evalDag env nodes).toList
    let fullEffects := bindings.map (Crucible.Engine.FaultSignal.Evaluator.evalRouteFull env nodes)
    let fastEffects := bindings.map (Crucible.Engine.FaultSignal.Evaluator.evalRouteFast env nodes)
    return Json.mkObj
      [("mode", Json.str "evaluator"),
       ("acyclic", Json.bool acyclic),
       ("dag_values", listJson ratJson dagOut),
       ("full_effects", listJson resolvedEffectJson fullEffects),
       ("fast_effects", listJson resolvedEffectJson fastEffects),
       ("fast_equals_full", Json.bool (fastEffects == fullEffects))]
  | "binding_2pc" =>
    let rules : Crucible.Engine.FaultSignal.Binding2PC.Rules :=
      { requirePrepareBeforeCommit := fieldOr Bool input "require_prepare_before_commit" true
        rejectCommitsWhenPoisoned := fieldOr Bool input "reject_commits_when_poisoned" true }
    let events ← (items input "steps").mapM parseB2pcEvent
    let m := Crucible.Engine.FaultSignal.Binding2PC.machineWith rules
    let (verdicts, finalState) := m.replay Crucible.Engine.FaultSignal.Binding2PC.State.init events
    let vJson : Option Crucible.Engine.FaultSignal.Binding2PC.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (b2pcRefusalName r))]
    return Json.mkObj
      [("mode", Json.str "binding_2pc"),
       ("steps", listJson vJson verdicts),
       ("state", b2pcStateJson finalState)]
  | "mirrored_sink" =>
    let rules : Crucible.Engine.FaultSignal.MirroredSink.Rules :=
      { mirrorShadowOnCommit := fieldOr Bool input "mirror_shadow_on_commit" true }
    let events ← (items input "steps").mapM parseMirrorEvent
    let m := Crucible.Engine.FaultSignal.MirroredSink.machineWith rules
    let (verdicts, finalState) := m.replay Crucible.Engine.FaultSignal.MirroredSink.State.init events
    let vJson : Option Crucible.Engine.FaultSignal.MirroredSink.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (mirrorRefusalName r))]
    return Json.mkObj
      [("mode", Json.str "mirrored_sink"),
       ("steps", listJson vJson verdicts),
       ("state", mirrorStateJson finalState)]
  | "replay_mode" =>
    let rm ← parseReplayMode (fieldOr String input "replay_mode" "recomputed_cause")
    let rules : Crucible.Engine.FaultSignal.ReplayMode.Rules :=
      { failClosedOnMismatch := fieldOr Bool input "fail_closed_on_mismatch" true }
    let events ← (items input "steps").mapM parseReplayEvent
    let m := Crucible.Engine.FaultSignal.ReplayMode.machineWith rules
    let (verdicts, finalState) :=
      m.replay (Crucible.Engine.FaultSignal.ReplayMode.State.init rm) events
    let vJson : Option Crucible.Engine.FaultSignal.ReplayMode.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some .replayMismatch =>
        Json.mkObj [("accepted", Json.bool false), ("reason", Json.str "replay_mismatch")]
    return Json.mkObj
      [("mode", Json.str "replay_mode"),
       ("steps", listJson vJson verdicts),
       ("state", replayStateJson finalState)]
  | "storage_opportunity" =>
    let steps := items input "steps"
    let mut st : StorageOpportunityState := {}
    let mut verdicts : Array Json := #[]
    for step in steps do
      let (accepted, reason?, nextSt) ← stepStorageOpportunity st step
      st := nextSt
      let verdict :=
        match reason? with
        | none => Json.mkObj [("accepted", Json.bool accepted)]
        | some r => Json.mkObj [("accepted", Json.bool accepted), ("reason", Json.str r)]
      verdicts := verdicts.push verdict
    return Json.mkObj
      [("mode", Json.str "storage_opportunity"),
       ("steps", Json.arr verdicts),
       ("state", storageOpportunityStateJson st)]
  | other => .error s!"unknown fault-signal vector mode '{other}'"

private def parseOverrideEntry (j : Json) :
    Except String Crucible.Engine.FaultSignal.FutureOverrides.OverrideEntry := do
  let choiceId ← field Nat j "choice_id"
  let candidate ← field Nat j "candidate"
  let frontier ← field Nat j "frontier"
  return { choiceId, candidate, frontier }

private def parseOpportunityStep (j : Json) :
    Except String Crucible.Engine.FaultSignal.FutureOverrides.OpportunityStep := do
  let choiceId ← field Nat j "choice_id"
  let defaultCandidate ← field Nat j "default_candidate"
  let frontier ← field Nat j "frontier"
  return { choiceId, defaultCandidate, frontier }

private def spliceRefusalName :
    Crucible.Engine.FaultSignal.FutureOverrides.SpliceRefusal → String
  | .poisoned => "poisoned"
  | .duplicateChoiceId => "duplicate_choice_id"
  | .collidesWithConsumed => "collides_with_consumed"
  | .retroactiveFrontier => "retroactive_frontier"
  | .resourceLimitExceeded => "resource_limit_exceeded"
  | .prefixMismatch => "prefix_mismatch"

private def traceEntryJson (entry : Nat × Nat) : Json :=
  Json.mkObj [("choice_id", Json.num entry.1), ("candidate", Json.num entry.2)]

/-- Vector command runner for `"future-overrides"`. -/
def runFutureOverrides (input : Json) : Except String Json := do
  let maxOverrides := fieldOr Nat input "max_overrides" 8
  let anchorOverrides ← (items input "anchor_overrides").mapM parseOverrideEntry
  let prefixOps ← (items input "prefix_ops").mapM parseOpportunityStep
  let suffixOps ← (items input "suffix_ops").mapM parseOpportunityStep
  let targetOverrides ← (items input "target_overrides").mapM parseOverrideEntry
  let mode := fieldOr String input "mode" "validate_and_splice"
  let poisonAnchor := fieldOr Bool input "poison_anchor" false
  let baseAnchor :=
    Crucible.Engine.FaultSignal.FutureOverrides.snapshot
      (Crucible.Engine.FaultSignal.FutureOverrides.runColdGenesis
        maxOverrides anchorOverrides prefixOps)
  let restoredAnchor :=
    let r := Crucible.Engine.FaultSignal.FutureOverrides.restore baseAnchor
    if poisonAnchor then { r with poisoned := true } else r
  let coldRun :=
    Crucible.Engine.FaultSignal.FutureOverrides.runColdGenesis
      maxOverrides targetOverrides (prefixOps ++ suffixOps)
  match mode with
  | "install_future" =>
    match Crucible.Engine.FaultSignal.FutureOverrides.installFutureOverrides
        restoredAnchor targetOverrides with
    | .error refusal =>
      return Json.mkObj
        [("accepted", Json.bool false),
         ("reason", Json.str (spliceRefusalName refusal))]
    | .ok spliced =>
      let restoredRun :=
        Crucible.Engine.FaultSignal.FutureOverrides.runFrom spliced suffixOps
      return Json.mkObj
        [("accepted", Json.bool true),
         ("cached_checkpoint_valid_after_splice", Json.bool spliced.cachedCheckpointValid),
         ("consumed_after_splice", listJson (fun (n : Nat) => Json.num n) spliced.consumed),
         ("restored_trace", listJson traceEntryJson restoredRun.trace),
         ("cold_trace", listJson traceEntryJson coldRun.trace),
         ("restored_equals_cold", Json.bool (restoredRun.trace == coldRun.trace))]
  | "validate_and_splice" =>
    match Crucible.Engine.FaultSignal.FutureOverrides.validateAndSpliceRestored
        restoredAnchor targetOverrides with
    | .error refusal =>
      return Json.mkObj
        [("accepted", Json.bool false),
         ("reason", Json.str (spliceRefusalName refusal))]
    | .ok spliced =>
      let restoredRun :=
        Crucible.Engine.FaultSignal.FutureOverrides.runFrom spliced suffixOps
      return Json.mkObj
        [("accepted", Json.bool true),
         ("cached_checkpoint_valid_after_splice", Json.bool spliced.cachedCheckpointValid),
         ("consumed_after_splice", listJson (fun (n : Nat) => Json.num n) spliced.consumed),
         ("restored_trace", listJson traceEntryJson restoredRun.trace),
         ("cold_trace", listJson traceEntryJson coldRun.trace),
         ("restored_equals_cold", Json.bool (restoredRun == coldRun))]
  | "unchecked_counterexample" =>
    let spliced :=
      Crucible.Engine.FaultSignal.FutureOverrides.installOverridesUnchecked
        restoredAnchor targetOverrides
    let restoredRun :=
      Crucible.Engine.FaultSignal.FutureOverrides.runFrom spliced suffixOps
    return Json.mkObj
      [("accepted", Json.bool true),
       ("restored_trace", listJson traceEntryJson restoredRun.trace),
       ("cold_trace", listJson traceEntryJson coldRun.trace),
       ("restored_equals_cold", Json.bool (restoredRun.trace == coldRun.trace))]
  | other => .error s!"unknown future-overrides mode '{other}'"

/-- Vector commands exported by `Reference.FaultSignal`. -/
def commands : List Reference.Command :=
  [("fault-signal", run), ("future-overrides", runFutureOverrides)]

/-! ## Live stateful `"fault-signal"` `OracleModel` -/

private structure LiveFaultState where
  b2pcRules : Crucible.Engine.FaultSignal.Binding2PC.Rules
  mirrorRules : Crucible.Engine.FaultSignal.MirroredSink.Rules
  bindings : List (String × Crucible.Engine.FaultSignal.Binding2PC.State)
  sinks : List (String × Crucible.Engine.FaultSignal.MirroredSink.State)
  defaultBinding : Crucible.Engine.FaultSignal.Binding2PC.State
  defaultSink : Crucible.Engine.FaultSignal.MirroredSink.State
  storageOpportunities : StorageOpportunityState

private def LiveFaultState.init (cfg : Json) : LiveFaultState where
  b2pcRules :=
    { requirePrepareBeforeCommit := fieldOr Bool cfg "require_prepare_before_commit" true
      rejectCommitsWhenPoisoned := fieldOr Bool cfg "reject_commits_when_poisoned" true }
  mirrorRules :=
    { mirrorShadowOnCommit := fieldOr Bool cfg "mirror_shadow_on_commit" true }
  bindings := []
  sinks := []
  defaultBinding := Crucible.Engine.FaultSignal.Binding2PC.State.init
  defaultSink := Crucible.Engine.FaultSignal.MirroredSink.State.init
  storageOpportunities := {}

private def setAssoc {α : Type} (key : String) (val : α) : List (String × α) → List (String × α)
  | [] => [(key, val)]
  | (k, v) :: rest => if k == key then (key, val) :: rest else (k, v) :: setAssoc key val rest

private def LiveFaultState.toJson (s : LiveFaultState) : Json :=
  Json.mkObj
    [("default_binding", b2pcStateJson s.defaultBinding),
     ("default_sink", mirrorStateJson s.defaultSink),
     ("tracked_bindings", Json.num s.bindings.length),
     ("tracked_sinks", Json.num s.sinks.length),
     ("tracked_storage_requests", Json.num s.storageOpportunities.requests.length),
     ("checked_storage_opportunities", Json.num s.storageOpportunities.checkedCount)]

private def stepLiveFaultEvent (s : LiveFaultState) (ev : Json) :
    Except String (Bool × Option String × LiveFaultState) := do
  let kind ← field String ev "kind"
  let b2pcM := Crucible.Engine.FaultSignal.Binding2PC.machineWith s.b2pcRules
  let mirrorM := Crucible.Engine.FaultSignal.MirroredSink.machineWith s.mirrorRules
  match kind with
  | "fault_binding_2pc_transition" =>
    let bindingId ← idToString ev "binding_id"
    let phase ← field String ev "phase"
    let effectCount ← field Nat ev "effect_count"
    let poisoned ← field Bool ev "poisoned"
    let cur := (s.bindings.lookup bindingId).getD Crucible.Engine.FaultSignal.Binding2PC.State.init
    if cur.phase == .poisoned then
      return (false, some "binding_poisoned", s)
    let eventResult : Except String (Option Crucible.Engine.FaultSignal.Binding2PC.Event) :=
      match phase with
      | "prepare" | "prepared" =>
        if poisoned then .ok (some .poison)
        else .ok (some (.prepare effectCount))
      | "prepare_fail" | "prepare_failed" =>
        if effectCount > 0 then .error "failed_prepare_nonzero_effects"
        else .ok (some .prepareFail)
      | "commit" | "committed" =>
        if poisoned then .error "binding_poisoned"
        else .ok (some .commit)
      | "rollback" | "rolled_back" =>
        if cur.phase == .prepared then .ok (some .rollback)
        else .ok (some .prepareFail)
      | "poison" | "poisoned" => .ok (some .poison)
      | "idle" =>
        if cur.phase == .idle then .ok none else .ok (some .resetIdle)
      | other => .error s!"unknown_phase:{other}"
    match eventResult with
    | .error "failed_prepare_nonzero_effects" =>
      return (false, some "failed_prepare_nonzero_effects", s)
    | .error "binding_poisoned" =>
      return (false, some "binding_poisoned", s)
    | .error msg => .error msg
    | .ok none => return (true, none, s)
    | .ok (some bEv) =>
      match b2pcM.attempt cur bEv with
      | (some r, _) => return (false, some (b2pcRefusalName r), s)
      | (none, nextB) =>
        let nextBindings := setAssoc bindingId nextB s.bindings
        return (true, none, { s with bindings := nextBindings, defaultBinding := nextB })
  | "fault_mirror_action_synced" =>
    let sinkId ← idToString ev "sink_id"
    let actionSeq ← field Nat ev "action_seq"
    let mirrored ← field Bool ev "mirrored"
    if !mirrored then
      return (false, some "mirror_diverged", s)
    let cur := (s.sinks.lookup sinkId).getD Crucible.Engine.FaultSignal.MirroredSink.State.init
    match mirrorM.attempt cur (.prepareBatch [actionSeq]) with
    | (some r, _) => return (false, some (mirrorRefusalName r), s)
    | (none, prepared) =>
      match mirrorM.attempt prepared .commitBatch with
      | (some r, _) => return (false, some (mirrorRefusalName r), s)
      | (none, committed) =>
        let nextSinks := setAssoc sinkId committed s.sinks
        return (true, none, { s with sinks := nextSinks, defaultSink := committed })
  | "storage_opportunity_evaluated" =>
    let (accepted, reason?, nextStorage) ← stepStorageOpportunity s.storageOpportunities ev
    return (accepted, reason?, { s with storageOpportunities := nextStorage })
  | other =>
    if Reference.Protocol.faultSignalSiblingKinds.contains other then
      return (true, none, s)
    else
      .error s!"unknown live fault-signal event kind '{other}'"

private def stepAbstractFaultEvent (s : LiveFaultState) (ev : Json) :
    Except String (Bool × Option String × LiveFaultState) := do
  let op ← field String ev "op"
  match op with
  | "prepare" | "prepare_fail" | "commit" | "rollback" | "poison" | "reset_idle" =>
    let e ← parseB2pcEvent ev
    let m := Crucible.Engine.FaultSignal.Binding2PC.machineWith s.b2pcRules
    match m.attempt s.defaultBinding e with
    | (none, nextB) => return (true, none, { s with defaultBinding := nextB })
    | (some r, _) => return (false, some (b2pcRefusalName r), s)
  | "prepare_batch" | "commit_batch" | "abort_batch" =>
    let e ← parseMirrorEvent ev
    let m := Crucible.Engine.FaultSignal.MirroredSink.machineWith s.mirrorRules
    match m.attempt s.defaultSink e with
    | (none, nextS) => return (true, none, { s with defaultSink := nextS })
    | (some r, _) => return (false, some (mirrorRefusalName r), s)
  | other => .error s!"unknown abstract fault-signal op '{other}'"

/-- Stateful oracle backend for `"fault-signal"` (`required_channels: [fault_signal]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "fault-signal"
  oracleId := "crucible-model/fault-signal"
  oracleDigest := "crucible-model:v1:fault-signal"
  requiredChannels := [{ channel := .faultSignal, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveFaultState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveFaultState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveFaultEvent st evJson
            else
              stepAbstractFaultEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.FaultSignal
