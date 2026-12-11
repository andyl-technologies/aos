import Crucible.NodeContract
import Reference.Core
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command and oracle backend for `Crucible.NodeContract`

Provides:

* Vector command `"node-contract"` replaying a list of barrier events against
  `Crucible.NodeContract.machineWith rules` (defaulting to fail-closed rules,
  or weakened `skipReverseRollback` when `"rollback_on_activation_failure": false`).
* Stateful `OracleModel` (`"node-contract"`) for `crucible-model serve` and
  `crucible-model check-trace`.
-/

open Lean
open Crucible.Core.Time
open Crucible.NodeContract

namespace Reference.NodeContract

/-- Renders `BarrierState` as a canonical snake_case string. -/
def barrierStateName : BarrierState → String
  | .pending => "pending"
  | .active => "active"
  | .rolledBack => "rolled_back"
  | .shutDown => "shut_down"

/-- Renders a `Refusal` as a stable machine-readable reason tag. -/
def refusalName : Refusal → String
  | .notPending => "not_pending"
  | .duplicateNode _ => "duplicate_node"
  | .emptyWorld => "empty_world"
  | .notActive => "not_active"
  | .unknownNode _ => "unknown_node"
  | .timingViolation _ => "timing_violation"
  | .unknownCheckpoint _ _ => "unknown_checkpoint"
  | .alreadyShutDown => "already_shut_down"

/-- Parses one `NodeContract.Event` from JSON. -/
def parseEvent (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "register_node" =>
    let nodeId ← field Nat j "node_id"
    let timing ←
      match j.getObjVal? "timing" with
      | .ok tj => Reference.Core.parseTimingModel tj
      | .error _ => .ok (.exact {})
    let activateOk := fieldOr Bool j "activate_ok" true
    return .registerNode nodeId timing activateOk
  | "activate_all" =>
    let initialPos ←
      match j.getObjVal? "initial_position" with
      | .ok pj => Reference.Core.parsePosition pj
      | .error _ =>
        match fieldOpt Nat j "time_ps" with
        | some t => .ok { timePs := t, microstep := 0, phase := .boundaryControl }
        | none => .ok Position.zero
    return .activateAll initialPos
  | "step_node" =>
    let nodeId ← field Nat j "node_id"
    let targetPos ←
      match j.getObjVal? "target_ceiling" with
      | .ok pj => Reference.Core.parsePosition pj
      | .error _ => do
        let t ← field Nat j "target_ps"
        pure { timePs := t, microstep := 0, phase := .reaction }
    return .stepNode nodeId targetPos
  | "pause_node" =>
    let nodeId ← field Nat j "node_id"
    return .pauseNode nodeId
  | "capture_checkpoint" =>
    let nodeId ← field Nat j "node_id"
    let checkpointId ← field Nat j "checkpoint_id"
    return .captureCheckpoint nodeId checkpointId
  | "restore_checkpoint" =>
    let nodeId ← field Nat j "node_id"
    let checkpointId ← field Nat j "checkpoint_id"
    return .restoreCheckpoint nodeId checkpointId
  | "shutdown_all" =>
    return .shutdownAll
  | other => .error s!"unknown node-contract event op '{other}'"

/-- Renders one `NodeEntry` as JSON. -/
def nodeEntryJson (n : NodeEntry) : Json :=
  Json.mkObj
    [("node_id", Json.num n.nodeId),
     ("timing_kind", Json.str (if n.timing.isExact then "exact" else "quantized")),
     ("active", Json.bool n.active),
     ("paused", Json.bool n.paused),
     ("position", Reference.Core.positionJson n.position),
     ("checkpoint_ids", listJson (fun p => Json.num p.1) n.checkpoints)]

/-- Renders the full `NodeContract.State` as JSON. -/
def stateJson (s : State) : Json :=
  let activeCount := (s.nodes.filter (·.active)).length
  Json.mkObj
    [("world_id", Json.num s.worldId),
     ("barrier_epoch", Json.num s.barrierEpoch),
     ("barrier_state", Json.str (barrierStateName s.barrierState)),
     ("active_count", Json.num activeCount),
     ("nodes", listJson nodeEntryJson s.nodes),
     ("last_activation_order", listJson (fun (n : Nat) => Json.num n) s.lastActivationOrder),
     ("last_rollback_order", listJson (fun (n : Nat) => Json.num n) s.lastRollbackOrder),
     ("last_shutdown_order", listJson (fun (n : Nat) => Json.num n) s.lastShutdownOrder)]

private def parseRules (j : Json) : Rules :=
  { rollbackOnActivationFailure := fieldOr Bool j "rollback_on_activation_failure" true }

private def verdictJson : Option Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName r))]

/-- Vector command runner for `"node-contract"`. -/
def run (input : Json) : Except String Json := do
  let worldId := fieldOr Nat input "world_id" 1
  let barrierEpoch := fieldOr Nat input "barrier_epoch" 1
  let rules := parseRules input
  let events ← (items input "steps").mapM parseEvent
  let m := machineWith rules
  let (verdicts, finalState) := m.replay (State.init worldId barrierEpoch) events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", stateJson finalState)]

/-- Vector commands exported by `Reference.NodeContract`. -/
def commands : List Reference.Command :=
  [("node-contract", run)]

/-! ## Stateful `OracleModel` for `serve` and `check-trace`

Accepts both abstract `NodeContract.Event` JSON records (`"op": ...`) and live
`FormalTraceEvent` barrier records (`"kind": "barrier_..."`) emitted directly
by `crucible-engine`'s `WorldActivationBarrier` observer sink. -/

/-- Live trace observer state bridging string-keyed `FormalTraceEvent` barrier
streams onto the proven `Crucible.NodeContract` state machine. -/
private structure LiveBarrierTracker where
  /-- Deterministic insertion-ordered string node IDs mapped to `Nat` IDs. -/
  nodeNames : List (String × Nat) := []
  /-- Registered string node IDs sorted in ascending lexicographical order. -/
  sortedNames : List String := []
  /-- Whether `barrier_activation_started` is currently in progress. -/
  activating : Bool := false
  /-- Requested activation virtual time in picoseconds. -/
  activationTimePs : Nat := 0
  /-- Expected remaining nodes to activate in ascending order. -/
  remainingToActivate : List String := []
  /-- Nodes already activated during the current activation attempt (ascending). -/
  activatedSoFar : List String := []
  /-- Node that failed activation during the current attempt, if any. -/
  failedNode : Option String := none
  /-- Monotonic synthetic checkpoint counter for live traces. -/
  nextCheckpointId : Nat := 1
  /-- Last checkpoint ID captured per string node ID. -/
  lastCheckpoint : List (String × Nat) := []

private def insertSortedStr (s : String) : List String → List String
  | [] => [s]
  | x :: xs => if s ≤ x then s :: x :: xs else x :: insertSortedStr s xs

private def lookupNameId (table : List (String × Nat)) (name : String) : Option Nat :=
  (table.find? (fun p => p.1 == name)).map (·.2)

private def setLastCheckpoint (table : List (String × Nat)) (name : String) (cid : Nat) :
    List (String × Nat) :=
  (name, cid) :: table.filter (fun p => p.1 != name)

/-- Translates and validates one live `FormalTraceEvent` (`"kind": "barrier_..."`)
against both live ordering invariants and the proven `NodeContract` machine. -/
private def stepLiveTraceEvent (rules : Rules) (st : State) (tr : LiveBarrierTracker) (ev : Json) :
    Except String (Bool × Option String × State × LiveBarrierTracker) := do
  let kind ← field String ev "kind"
  let m := machineWith rules
  match kind with
  | "barrier_node_registered" =>
    let nodeName ← field String ev "node_id"
    let isExact := fieldOr Bool ev "is_exact" true
    if (lookupNameId tr.nodeNames nodeName).isSome then
      return (false, some "duplicate_node", st, tr)
    let nid := tr.nodeNames.length + 1
    let timing : TimingModel :=
      if isExact then .exact {}
      else .quantized { grid := { quantumPs := 1, phasePs := 0, quantum_pos := by omega, phase_lt := by omega } }
    match m.attempt st (.registerNode nid timing true) with
    | (none, nextSt) =>
      let nextTr :=
        { tr with
          nodeNames := tr.nodeNames ++ [(nodeName, nid)]
          sortedNames := insertSortedStr nodeName tr.sortedNames }
      return (true, none, nextSt, nextTr)
    | (some refusal, sameSt) =>
      return (false, some (refusalName refusal), sameSt, tr)
  | "barrier_activation_started" =>
    let timePs ← field Nat ev "time_ps"
    let nodeOrder ← field (List String) ev "node_order"
    if st.barrierState != .pending || tr.activating then
      return (false, some "not_pending", st, tr)
    if tr.sortedNames.isEmpty then
      return (false, some "empty_world", st, tr)
    if nodeOrder != tr.sortedNames then
      return (false, some "activation_order_mismatch", st, tr)
    let nextTr :=
      { tr with
        activating := true
        activationTimePs := timePs
        remainingToActivate := nodeOrder
        activatedSoFar := []
        failedNode := none }
    return (true, none, st, nextTr)
  | "barrier_node_activated" =>
    let nodeName ← field String ev "node_id"
    if !tr.activating || tr.failedNode.isSome then
      return (false, some "unexpected_node_activation", st, tr)
    match tr.remainingToActivate with
    | expected :: rest =>
      if expected != nodeName then
        return (false, some "activation_order_mismatch", st, tr)
      let nextTr :=
        { tr with
          remainingToActivate := rest
          activatedSoFar := tr.activatedSoFar ++ [nodeName] }
      return (true, none, st, nextTr)
    | [] =>
      return (false, some "unexpected_node_activation", st, tr)
  | "barrier_node_activation_failed" =>
    let nodeName ← field String ev "node_id"
    if !tr.activating || tr.failedNode.isSome then
      return (false, some "unexpected_activation_failure", st, tr)
    match tr.remainingToActivate with
    | expected :: _ =>
      if expected != nodeName then
        return (false, some "activation_order_mismatch", st, tr)
      let nextTr := { tr with failedNode := some nodeName }
      return (true, none, st, nextTr)
    | [] =>
      return (false, some "unexpected_activation_failure", st, tr)
  | "barrier_rollback_completed" =>
    let rolledBack ← field (List String) ev "rolled_back_nodes"
    if !tr.activating || tr.failedNode.isNone then
      return (false, some "unexpected_rollback", st, tr)
    if rolledBack != tr.activatedSoFar.reverse then
      return (false, some "rollback_order_mismatch", st, tr)
    let failedName := tr.failedNode.getD ""
    let failedId := (lookupNameId tr.nodeNames failedName).getD 0
    -- Mark the failing node in `State` so `machineWith.attempt (.activateAll _)`
    -- executes the exact proven reverse-rollback transition into `.rolledBack`.
    let patchedNodes := st.nodes.map fun n =>
      if n.nodeId == failedId then { n with activateOk := false } else n
    let patchedSt := { st with nodes := patchedNodes }
    let initPos : Position := { timePs := tr.activationTimePs, microstep := 0, phase := .boundaryControl }
    match m.attempt patchedSt (.activateAll initPos) with
    | (none, nextSt) =>
      let nextTr := { tr with activating := false, remainingToActivate := [], activatedSoFar := [], failedNode := none }
      return (true, none, nextSt, nextTr)
    | (some refusal, sameSt) =>
      return (false, some (refusalName refusal), sameSt, tr)
  | "barrier_activated" =>
    let nodeCount ← field Nat ev "node_count"
    if !tr.activating || tr.failedNode.isSome || !tr.remainingToActivate.isEmpty then
      return (false, some "incomplete_activation", st, tr)
    if nodeCount != tr.sortedNames.length then
      return (false, some "node_count_mismatch", st, tr)
    let initPos : Position := { timePs := tr.activationTimePs, microstep := 0, phase := .boundaryControl }
    match m.attempt st (.activateAll initPos) with
    | (none, nextSt) =>
      let nextTr := { tr with activating := false, remainingToActivate := [], activatedSoFar := [], failedNode := none }
      return (true, none, nextSt, nextTr)
    | (some refusal, sameSt) =>
      return (false, some (refusalName refusal), sameSt, tr)
  | "barrier_node_stepped" =>
    let nodeName ← field String ev "node_id"
    let ceilingPs ← field Nat ev "ceiling_ps"
    let reachedPs ← field Nat ev "reached_ps"
    if reachedPs > ceilingPs then
      return (false, some "ceiling_overrun", st, tr)
    match lookupNameId tr.nodeNames nodeName with
    | none => return (false, some "unknown_node", st, tr)
    | some nid =>
      let targetPos : Position := { timePs := ceilingPs, microstep := 0, phase := .reaction }
      match m.attempt st (.stepNode nid targetPos) with
      | (none, nextSt) => return (true, none, nextSt, tr)
      | (some refusal, sameSt) => return (false, some (refusalName refusal), sameSt, tr)
  | "barrier_node_paused" =>
    let nodeName ← field String ev "node_id"
    match lookupNameId tr.nodeNames nodeName with
    | none => return (false, some "unknown_node", st, tr)
    | some nid =>
      match m.attempt st (.pauseNode nid) with
      | (none, nextSt) => return (true, none, nextSt, tr)
      | (some refusal, sameSt) => return (false, some (refusalName refusal), sameSt, tr)
  | "barrier_node_checkpoint_captured" =>
    let nodeName ← field String ev "node_id"
    match lookupNameId tr.nodeNames nodeName with
    | none => return (false, some "unknown_node", st, tr)
    | some nid =>
      let cid := tr.nextCheckpointId
      match m.attempt st (.captureCheckpoint nid cid) with
      | (none, nextSt) =>
        let nextTr :=
          { tr with
            nextCheckpointId := cid + 1
            lastCheckpoint := setLastCheckpoint tr.lastCheckpoint nodeName cid }
        return (true, none, nextSt, nextTr)
      | (some refusal, sameSt) => return (false, some (refusalName refusal), sameSt, tr)
  | "barrier_node_checkpoint_restored" =>
    let nodeName ← field String ev "node_id"
    match lookupNameId tr.nodeNames nodeName with
    | none => return (false, some "unknown_node", st, tr)
    | some nid =>
      let cid := (lookupNameId tr.lastCheckpoint nodeName).getD 0
      match m.attempt st (.restoreCheckpoint nid cid) with
      | (none, nextSt) => return (true, none, nextSt, tr)
      | (some refusal, sameSt) => return (false, some (refusalName refusal), sameSt, tr)
  | "barrier_shut_down" =>
    let shutdownOrder ← field (List String) ev "shutdown_order"
    if shutdownOrder != tr.sortedNames.reverse then
      return (false, some "shutdown_order_mismatch", st, tr)
    match m.attempt st .shutdownAll with
    | (none, nextSt) =>
      let nextTr := { tr with activating := false }
      return (true, none, nextSt, nextTr)
    | (some refusal, sameSt) => return (false, some (refusalName refusal), sameSt, tr)
  | other => .error s!"unknown live barrier event kind '{other}'"

/-- Stateful oracle backend for `"node-contract"`. -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "node-contract"
  oracleId := "crucible-model/node-contract"
  oracleDigest := "crucible-model:v1:node-contract"
  requiredChannels := [{ channel := .barrier, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let w := fieldOr Nat cfg "world_id" 1
    let e := fieldOr Nat cfg "barrier_epoch" 1
    let r := parseRules cfg
    let ref ← IO.mkRef (r, State.init w e, ({} : LiveBarrierTracker), (0 : Nat))
    return .ok
      { stepCount := do
          let (_, _, _, c) ← ref.get
          return c
        reset := fun rcfg => do
          let rw := fieldOr Nat rcfg "world_id" 1
          let re := fieldOr Nat rcfg "barrier_epoch" 1
          let rr := parseRules rcfg
          ref.set (rr, State.init rw re, {}, 0)
          return .ok ()
        step := fun evJson => do
          let (rules, st, tr, count) ← ref.get
          if (fieldOpt String evJson "kind").isSome then
            match stepLiveTraceEvent rules st tr evJson with
            | .error msg => return .error msg
            | .ok (accepted, refusal?, nextSt, nextTr) =>
              let nextCount := if accepted then count + 1 else count
              ref.set (rules, nextSt, nextTr, nextCount)
              return .ok (accepted, refusal?)
          else
            match parseEvent evJson with
            | .error msg => return .error msg
            | .ok ev =>
              let m := machineWith rules
              match m.attempt st ev with
              | (none, nextState) =>
                ref.set (rules, nextState, tr, count + 1)
                return .ok (true, none)
              | (some refusal, sameState) =>
                ref.set (rules, sameState, tr, count)
                return .ok (false, some (refusalName refusal))
        stateJson := do
          let (_, st, _, _) ← ref.get
          return stateJson st }

end Reference.NodeContract
