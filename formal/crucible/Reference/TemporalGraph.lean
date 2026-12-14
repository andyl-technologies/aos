import Crucible.Engine.TemporalGraph.Bisection
import Crucible.Engine.TemporalGraph.Dag
import Crucible.Engine.TemporalGraph.Minimization
import Crucible.Engine.TemporalGraph.Por
import Crucible.Engine.TemporalGraph.ReplayOracle
import Crucible.Engine.TemporalGraph.Symmetry
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"temporal-graph"` and live oracle `"temporal-graph"`

Provides:
* Vector command `"temporal-graph"` covering all 6 TemporalGraph modules via
  `"mode"`: `"dag"`, `"replay_oracle"`, `"por"`, `"symmetry"`,
  `"minimization"`, and `"bisection"`.
* Live stateful `OracleModel` (`"temporal-graph"`, required channel
  `search_graph`) accepting abstract `"op"` commands and live `FormalTraceEvent`
  records with `"kind": "search_graph_frontier_event"`
  `{ node_id, parent_id, reduction_kind, pruned }`.
-/

open Lean

namespace Reference.TemporalGraph

private def idToString (j : Json) (key : String) : Except String String :=
  match j.getObjVal? key with
  | .ok (.str s) => .ok s
  | .ok (.num n) => .ok (toString n)
  | .ok other => .error s!"field '{key}' expected string or number, got {other.compress}"
  | .error e => .error e

private def optIdToString (j : Json) (key : String) : Option String :=
  match j.getObjVal? key with
  | .ok (.str s) => if s.isEmpty then none else some s
  | .ok (.num n) => some (toString n)
  | _ => none

/-! ## DAG codecs -/

private def parseDagEvent (j : Json) : Except String Crucible.Engine.TemporalGraph.Dag.Event := do
  let op ← field String j "op"
  match op with
  | "add_child" =>
    let parentId ← field Nat j "parent_id"
    let pruned := flag j "pruned"
    return .addChild parentId pruned
  | other => .error s!"unknown dag op '{other}'"

private def dagNodeJson (n : Crucible.Engine.TemporalGraph.Dag.GraphNode) : Json :=
  Json.mkObj
    [("id", Json.num n.id),
     ("parent_id", optJson Json.num n.parentId),
     ("depth", Json.num n.depth),
     ("pruned", Json.bool n.pruned)]

private def dagStateJson (s : Crucible.Engine.TemporalGraph.Dag.State) : Json :=
  Json.mkObj
    [("next_id", Json.num s.nextId),
     ("node_count", Json.num s.nodes.length),
     ("nodes", listJson dagNodeJson s.nodes)]

/-! ## ReplayOracle codecs -/

private def parseReplayOracleEvent (j : Json) :
    Except String Crucible.Engine.TemporalGraph.ReplayOracle.Event := do
  let pref := fieldOr (List Nat) j "prefix" []
  let digest ← field Nat j "state_digest"
  let suffix := fieldOr (List Nat) j "suffix" []
  return .loadAndReplay { prefixSched := pref, stateDigest := digest } suffix

/-! ## POR codecs -/

private def parsePorDecision (j : Json) : Except String Crucible.Engine.TemporalGraph.Por.Decision := do
  let kind ← field String j "kind"
  match kind with
  | "selection" =>
    return .selection (nat j "group_id") (nat j "node_id")
  | "preemption" =>
    return .preemption (nat j "node_id") (nat j "order_key")
  | "barrier" =>
    return .barrier (nat j "tag")
  | other => .error s!"unknown por decision kind '{other}'"

private def porDecisionJson : Crucible.Engine.TemporalGraph.Por.Decision → Json
  | .selection g n =>
    Json.mkObj [("kind", Json.str "selection"), ("group_id", Json.num g), ("node_id", Json.num n)]
  | .preemption n k =>
    Json.mkObj [("kind", Json.str "preemption"), ("node_id", Json.num n), ("order_key", Json.num k)]
  | .barrier tag =>
    Json.mkObj [("kind", Json.str "barrier"), ("tag", Json.num tag)]

/-! ## Minimization codecs -/

private def parseMinDecisionKind :
    String → Except String Crucible.Engine.TemporalGraph.Minimization.DecisionKind
  | "preemption" => .ok .preemption
  | "override" => .ok .override
  | "branch" => .ok .branch
  | "delivery_order" => .ok .deliveryOrder
  | "rng_draw" => .ok .rngDraw
  | other => .error s!"unknown minimization decision kind '{other}'"

private def minDecisionKindName :
    Crucible.Engine.TemporalGraph.Minimization.DecisionKind → String
  | .preemption => "preemption"
  | .override => "override"
  | .branch => "branch"
  | .deliveryOrder => "delivery_order"
  | .rngDraw => "rng_draw"

private def parseMinDecision (j : Json) :
    Except String Crucible.Engine.TemporalGraph.Minimization.Decision := do
  let kind ← parseMinDecisionKind (← field String j "kind")
  let payload := nat j "payload"
  return { kind, payload }

private def minDecisionJson (d : Crucible.Engine.TemporalGraph.Minimization.Decision) : Json :=
  Json.mkObj
    [("kind", Json.str (minDecisionKindName d.kind)),
     ("payload", Json.num d.payload),
     ("controllable", Json.bool d.isControllable)]

/-! ## Unified `"temporal-graph"` vector command -/

/-- Vector command runner for `"temporal-graph"`. -/
def run (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "dag" =>
    let rules : Crucible.Engine.TemporalGraph.Dag.Rules :=
      { requireOlderParent := fieldOr Bool input "require_older_parent" true }
    let events ← (items input "steps").mapM parseDagEvent
    let m := Crucible.Engine.TemporalGraph.Dag.machineWith rules
    let (verdicts, finalState) :=
      m.replay Crucible.Engine.TemporalGraph.Dag.State.init events
    let vJson : Option Crucible.Engine.TemporalGraph.Dag.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some .invalidParent =>
        Json.mkObj [("accepted", Json.bool false), ("reason", Json.str "invalid_parent")]
    return Json.mkObj
      [("mode", Json.str "dag"),
       ("steps", listJson vJson verdicts),
       ("state", dagStateJson finalState)]
  | "replay_oracle" =>
    let rootDigest := fieldOr Nat input "root_digest" 1
    let rules : Crucible.Engine.TemporalGraph.ReplayOracle.Rules :=
      { verifyOracleMatch := fieldOr Bool input "verify_oracle_match" true }
    let events ← (items input "steps").mapM parseReplayOracleEvent
    let m := Crucible.Engine.TemporalGraph.ReplayOracle.machineWith rules
    let (verdicts, finalState) :=
      m.replay (Crucible.Engine.TemporalGraph.ReplayOracle.State.init rootDigest) events
    let vJson : Option Crucible.Engine.TemporalGraph.ReplayOracle.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some .replayOracleMismatch =>
        Json.mkObj [("accepted", Json.bool false), ("reason", Json.str "replay_oracle_mismatch")]
    return Json.mkObj
      [("mode", Json.str "replay_oracle"),
       ("steps", listJson vJson verdicts),
       ("state", Json.mkObj
         [("root_digest", Json.num finalState.rootDigest),
          ("verified_loads", Json.num finalState.verifiedLoads),
          ("divergent_loads", Json.num finalState.divergentLoads)])]
  | "por" =>
    let sched ← (items input "schedule").mapM parsePorDecision
    let canon := Crucible.Engine.TemporalGraph.Por.canonicalize sched
    let canon2 := Crucible.Engine.TemporalGraph.Por.canonicalize canon
    return Json.mkObj
      [("mode", Json.str "por"),
       ("canonical", listJson porDecisionJson canon),
       ("idempotent", Json.bool (canon == canon2))]
  | "symmetry" =>
    let ids := fieldOr (List Nat) input "ids" []
    let classes := fieldOr (List Nat) input "classes" []
    let sigs := fieldOr (List Nat) input "sigs" []
    let permList := fieldOr (List Nat) input "perm" []
    let classOf : Nat → Nat := fun i => classes.getD i 0
    let sigOf : Nat → Nat := fun i => sigs.getD i 0
    let permFn : Nat → Nat := fun i => permList.getD i i
    let isAuto := Crucible.Engine.TemporalGraph.Symmetry.checkAutomorphism ids classOf permFn
    let keyBefore := Crucible.Engine.TemporalGraph.Symmetry.canonicalKey ids classOf sigOf
    let keyAfter :=
      Crucible.Engine.TemporalGraph.Symmetry.canonicalKey ids classOf (fun i => sigOf (permFn i))
    let pairJson (p : Nat × Nat) : Json :=
      Json.mkObj [("class", Json.num p.1), ("sig", Json.num p.2)]
    return Json.mkObj
      [("mode", Json.str "symmetry"),
       ("is_automorphism", Json.bool isAuto),
       ("key_before", listJson pairJson keyBefore),
       ("key_after", listJson pairJson keyAfter),
       ("keys_equal", Json.bool (keyBefore == keyAfter))]
  | "minimization" =>
    let sched ← (items input "schedule").mapM parseMinDecision
    let requiredPayloads := fieldOr (List Nat) input "required_payloads" []
    let fails : List Crucible.Engine.TemporalGraph.Minimization.Decision → Bool :=
      fun s => requiredPayloads.all (fun p => s.any (fun d => d.payload == p))
    let minSched := Crucible.Engine.TemporalGraph.Minimization.minimizeSchedule fails sched
    let origUnctrl := sched.filter (fun d => !d.isControllable)
    let minUnctrl := minSched.filter (fun d => !d.isControllable)
    return Json.mkObj
      [("mode", Json.str "minimization"),
       ("original_len", Json.num sched.length),
       ("minimized_len", Json.num minSched.length),
       ("preserves_failure", Json.bool (fails minSched)),
       ("uncontrollable_preserved", Json.bool (origUnctrl == minUnctrl)),
       ("minimized", listJson minDecisionJson minSched)]
  | "bisection" =>
    let n ← field Nat input "n"
    let firstDiv ← field Nat input "first_divergent"
    let matchFn : Nat → Bool := fun i => decide (i < firstDiv)
    let k := Crucible.Engine.TemporalGraph.Bisection.bisect matchFn 0 n
    let firstFound : Nat := k + 1
    return Json.mkObj
      [("mode", Json.str "bisection"),
       ("last_matching", Json.num k),
       ("first_divergent_found", Json.num firstFound),
       ("boundary_valid", Json.bool (matchFn k && !matchFn (k + 1)))]
  | other => .error s!"unknown temporal-graph vector mode '{other}'"

/-- Vector commands exported by `Reference.TemporalGraph`. -/
def commands : List Reference.Command :=
  [("temporal-graph", run)]

/-! ## Live stateful `"temporal-graph"` `OracleModel` -/

private structure LiveGraphState where
  dagRules : Crucible.Engine.TemporalGraph.Dag.Rules
  dag : Crucible.Engine.TemporalGraph.Dag.State
  nodeIds : List (String × Nat)
  hasRoot : Bool
  prunedCount : Nat

private def LiveGraphState.init (cfg : Json) : LiveGraphState where
  dagRules := { requireOlderParent := fieldOr Bool cfg "require_older_parent" true }
  dag := Crucible.Engine.TemporalGraph.Dag.State.init
  nodeIds := []
  hasRoot := false
  prunedCount := 0

private def LiveGraphState.toJson (s : LiveGraphState) : Json :=
  Json.mkObj
    [("dag", dagStateJson s.dag),
     ("tracked_nodes", Json.num s.nodeIds.length),
     ("has_root", Json.bool s.hasRoot),
     ("pruned_count", Json.num s.prunedCount)]

private def validReductionKind : String → Bool
  | "none" | "por" | "partial_order" | "symmetry" | "minimization"
  | "bisection" | "replay_oracle" => true
  | _ => false

private def stepLiveGraphEvent (s : LiveGraphState) (ev : Json) :
    Except String (Bool × Option String × LiveGraphState) := do
  let kind ← field String ev "kind"
  let dagM := Crucible.Engine.TemporalGraph.Dag.machineWith s.dagRules
  match kind with
  | "search_graph_frontier_event" =>
    let nodeId ← idToString ev "node_id"
    let parentId? := optIdToString ev "parent_id"
    let reductionKind ← field String ev "reduction_kind"
    let pruned ← field Bool ev "pruned"
    if !validReductionKind reductionKind then
      return (false, some "unknown_reduction_kind", s)
    if (s.nodeIds.lookup nodeId).isSome then
      return (false, some "duplicate_node_id", s)
    match parentId? with
    | none =>
      if s.hasRoot then
        return (false, some "multiple_roots", s)
      return (true, none,
        { s with
          nodeIds := (nodeId, 0) :: s.nodeIds
          hasRoot := true
          prunedCount := s.prunedCount + (if pruned then 1 else 0) })
    | some parentId =>
      if parentId == nodeId then
        return (false, some "self_parent_cycle", s)
      match s.nodeIds.lookup parentId with
      | none =>
        return (false, some "invalid_parent", s)
      | some parentIdx =>
        let newIdx := s.dag.nextId
        match dagM.attempt s.dag (.addChild parentIdx pruned) with
        | (some .invalidParent, _) => return (false, some "invalid_parent", s)
        | (none, nextDag) =>
          return (true, none,
            { s with
              dag := nextDag
              nodeIds := (nodeId, newIdx) :: s.nodeIds
              prunedCount := s.prunedCount + (if pruned then 1 else 0) })
  | other => .error s!"unknown live temporal-graph event kind '{other}'"

private def stepAbstractGraphEvent (s : LiveGraphState) (ev : Json) :
    Except String (Bool × Option String × LiveGraphState) := do
  let e ← parseDagEvent ev
  let dagM := Crucible.Engine.TemporalGraph.Dag.machineWith s.dagRules
  match dagM.attempt s.dag e with
  | (none, nextDag) => return (true, none, { s with dag := nextDag })
  | (some .invalidParent, _) => return (false, some "invalid_parent", s)

/-- Stateful oracle backend for `"temporal-graph"` (`required_channels: [search_graph]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "temporal-graph"
  oracleId := "crucible-model/temporal-graph"
  oracleDigest := "crucible-model:v1:temporal-graph"
  requiredChannels := [{ channel := .searchGraph, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveGraphState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveGraphState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveGraphEvent st evJson
            else
              stepAbstractGraphEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.TemporalGraph
