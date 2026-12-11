import Crucible.Core.Machine

/-!
# Acyclic temporal graph DAG (`parent_strictly_older` and `no_self_parent`)

Formal model of Crucible's content-addressed temporal search graph DAG matching
`crates/crucible/crucible-engine/src/model/temporal_graph/core.rs`.

## Theorems

* `Inv.reach`: every reachable temporal graph satisfies strict parent ordering
  (`pid < n.id`), unique monotonic node allocation (`n.id < nextId`), and
  zero self-parent cycles.
* `parent_strictly_older`: for every node in a reachable graph, if
  `n.parentId = some pid` then `pid < n.id` (guaranteeing acyclicity).
* `no_self_parent`: no node in a reachable graph can be its own parent.
* `can_reach_child`: from the genesis graph, adding child nodes is reachable.
* `allowSelfParent_creates_cycle`: weakened-rules counterexample showing that
  dropping the older-parent guard permits a self-parent cycle violating `Inv`.
-/

namespace Crucible.Engine.TemporalGraph.Dag

open Crucible

/-! ## Part 1: Node representation, rules, and lookup helpers -/

/-- One node in the temporal exploration DAG. -/
structure GraphNode where
  /-- Unique monotonically allocated node identifier (`0` = genesis root). -/
  id : Nat
  /-- Parent node identifier (`none` only for genesis root `0`). -/
  parentId : Option Nat
  /-- Distance from the genesis root. -/
  depth : Nat
  /-- Whether this node was pruned by frontier reduction (POR / symmetry). -/
  pruned : Bool := false
  deriving DecidableEq, Repr

/-- Policy knobs for temporal graph DAG insertion. -/
structure Rules where
  /-- Require every inserted child to reference an already-allocated older parent (`pid < nextId`). -/
  requireOlderParent : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting self-parenting on node insertion. -/
def allowSelfParent : Rules := { requireOlderParent := false }

/-- Looks up a node by its identifier. -/
def findNode (nodes : List GraphNode) (nid : Nat) : Option GraphNode :=
  nodes.find? (fun n => n.id == nid)

/-- If `findNode nodes nid = some n`, then `n ∈ nodes` and `n.id = nid`. -/
theorem findNode_spec {nodes : List GraphNode} {nid : Nat} {n : GraphNode}
    (h : findNode nodes nid = some n) : n ∈ nodes ∧ n.id = nid := by
  refine ⟨List.mem_of_find?_eq_some h, ?_⟩
  have hpred := List.find?_some h
  exact beq_iff_eq.mp hpred

/-! ## Part 2: Temporal graph DAG step machine -/

/-- State of the temporal graph DAG. -/
structure State where
  /-- All nodes recorded in the graph. -/
  nodes : List GraphNode
  /-- Next fresh node identifier to allocate. -/
  nextId : Nat
  deriving DecidableEq, Repr

/-- Initial temporal graph containing the genesis root node `0`. -/
def State.init : State where
  nodes := [{ id := 0, parentId := none, depth := 0, pruned := false }]
  nextId := 1

/-- Events mutating the temporal graph DAG. -/
inductive Event where
  /-- Append a fresh child node under `parentId`. -/
  | addChild (parentId : Nat) (pruned : Bool := false)
  deriving DecidableEq, Repr

/-- Structured refusals for DAG insertions. -/
inductive Refusal where
  /-- Parent identifier does not exist or is not strictly older than the new node. -/
  | invalidParent
  deriving DecidableEq, Repr

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .addChild parentId _ =>
    rules.requireOlderParent = false ∨
      ∃ parent, findNode s.nodes parentId = some parent ∧ parentId < s.nextId

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .addChild parentId _ =>
    if !rules.requireOlderParent then
      .ok ()
    else
      match findNode s.nodes parentId with
      | some _ =>
        if parentId < s.nextId then .ok () else .error .invalidParent
      | none => .error .invalidParent

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | addChild parentId pruned =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hr : rules.requireOlderParent with
    | false => exact .inl rfl
    | true =>
      simp only [hr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : findNode s.nodes parentId with
      | none => simp [hf] at h
      | some parent =>
        simp only [hf] at h
        split at h
        · rename_i hlt
          exact .inr ⟨parent, rfl, hlt⟩
        · cases h

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .addChild parentId pruned =>
    let depth :=
      match findNode s.nodes parentId with
      | some parent => parent.depth + 1
      | none => 0
    let child : GraphNode :=
      { id := s.nextId, parentId := some parentId, depth, pruned }
    { nodes := s.nodes ++ [child], nextId := s.nextId + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production temporal graph DAG step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 3: Acyclicity invariant & theorems -/

/-- Inductive invariant guaranteeing strict topological age ordering (acyclicity). -/
structure Inv (s : State) : Prop where
  /-- Every allocated node ID is strictly below `nextId`. -/
  idsBounded : ∀ n ∈ s.nodes, n.id < s.nextId
  /-- Every node's parent is strictly older (`pid < n.id`). -/
  parentOlder : ∀ n ∈ s.nodes, ∀ pid, n.parentId = some pid → pid < n.id

/-- Initial genesis graph satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  idsBounded := by
    intro n hn
    simp only [State.init, List.mem_singleton] at hn
    subst hn
    exact Nat.zero_lt_one
  parentOlder := by
    intro n hn pid hpid
    simp only [State.init, List.mem_singleton] at hn
    subst hn
    cases hpid

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Dag.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | addChild parentId pruned =>
    rcases hallow with hfalse | ⟨parent, _, hlt⟩
    · cases hfalse
    · dsimp only [applyWith]
      refine
        { idsBounded := ?_
          parentOlder := ?_ }
      · intro n hn
        dsimp only at hn ⊢
        rcases List.mem_append.mp hn with hold | hnew
        · have hb := hinv.idsBounded n hold
          omega
        · simp only [List.mem_singleton] at hnew
          subst hnew
          dsimp only
          omega
      · intro n hn pid hpid
        rcases List.mem_append.mp hn with hold | hnew
        · exact hinv.parentOlder n hold pid hpid
        · simp only [List.mem_singleton] at hnew
          subst hnew
          dsimp only at hpid ⊢
          injection hpid with heq
          subst heq
          exact hlt

/-- Every reachable temporal graph satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Dag.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Every parent link in a reachable temporal graph points to a strictly older node. -/
theorem parent_strictly_older {s : State} (r : Star Dag.step State.init s)
    {n : GraphNode} (hn : n ∈ s.nodes) {pid : Nat} (hpid : n.parentId = some pid) :
    pid < n.id :=
  (Inv.reach r).parentOlder n hn pid hpid

/-- No node in a reachable temporal graph can be its own parent. -/
theorem no_self_parent {s : State} (r : Star Dag.step State.init s)
    {n : GraphNode} (hn : n ∈ s.nodes) :
    n.parentId ≠ some n.id := by
  intro hself
  have hlt := parent_strictly_older r hn hself
  omega

/-- Liveness: adding a child under genesis root `0` is reachable. -/
theorem can_reach_child :
    CanReach Dag.step (fun s => s.nextId = 2) State.init := by
  let s1 := apply State.init (.addChild 0 false)
  have h1 : Dag.step State.init s1 :=
    ⟨.addChild 0 false, .inr ⟨{ id := 0, parentId := none, depth := 0, pruned := false }, rfl, Nat.zero_lt_one⟩, rfl⟩
  exact CanReach.after h1 (CanReach.now rfl)

/-! ## Part 4: Weakened-rules counterexample -/

/-- Under `allowSelfParent`, inserting a node with `parentId = nextId` creates a
self-parent cycle (`n.parentId = some n.id`), violating `Inv`. -/
theorem allowSelfParent_creates_cycle :
    ∃ s, Star (stepWith allowSelfParent) State.init s ∧
      (∃ n ∈ s.nodes, n.parentId = some n.id) ∧ ¬ Inv s := by
  let s0 := State.init
  let s1 := applyWith allowSelfParent s0 (.addChild 1 false)
  have h1 : stepWith allowSelfParent s0 s1 := ⟨.addChild 1 false, .inl rfl, rfl⟩
  let bad : GraphNode := { id := 1, parentId := some 1, depth := 0, pruned := false }
  have hmem : bad ∈ s1.nodes := by
    simp [s1, s0, applyWith, State.init, findNode, bad]
  refine ⟨s1, Star.single h1, ⟨bad, hmem, rfl⟩, ?_⟩
  intro hinv
  have hlt := hinv.parentOlder bad hmem 1 rfl
  dsimp only [bad] at hlt
  omega

end Crucible.Engine.TemporalGraph.Dag
