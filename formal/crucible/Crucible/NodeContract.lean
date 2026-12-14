import Crucible.Core.Machine
import Crucible.Core.Time

/-!
# Whole-world node activation barrier (CNP/1)

Formal 6-part model of `WorldActivationBarrier` matching
`crates/crucible/crucible-engine/src/node_contract/barrier.rs`:

1. **State & Rules**: `BarrierState` (`pending | active | rolledBack | shutDown`),
   registered `NodeEntry` records kept in strict ascending `nodeId` order,
   last activation/rollback/shutdown orders, and `Rules` (with weakened
   `skipReverseRollback` counterexample knob).
2. **Events & Refusals**: `registerNode`, `activateAll`, `stepNode`,
   `pauseNode`, `captureCheckpoint`, `restoreCheckpoint`, `shutdownAll`.
3. **Guards & Transitions**: `Allowed`, `applyWith`, `check`, and the
   reusable `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: node IDs strictly ascending, active-flag
   coherence across all four barrier states, and rollback/shutdown orders
   strictly descending.
5. **Safety & Reachability Theorems**: `Inv.reach`, `no_active_after_rollback`,
   `no_step_outside_active`, `can_reach_active`, `can_reach_rolledBack`,
   `can_reach_shutDown`, and `can_reach_shutDown_from_any`.
6. **Weakened-Rules Counterexample**: `skipReverseRollback_leaks_active_node`
   proves that omitting reverse rollback on partial activation failure leaves
   a leaked active node in a `rolledBack` barrier.
-/

namespace Crucible.NodeContract

open Crucible
open Crucible.Core.Time

/-! ## Strict ordering helpers -/

/-- Strict ascending order on a list of natural numbers. -/
def SortedLt : List Nat → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => a < b ∧ SortedLt (b :: rest)

/-- Strict descending order on a list of natural numbers. -/
def SortedGt : List Nat → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => b < a ∧ SortedGt (b :: rest)

private theorem sortedLt_append_singleton {xs : List Nat} {x : Nat}
    (hxs : SortedLt xs) (hlt : ∀ y ∈ xs, y < x) : SortedLt (xs ++ [x]) := by
  induction xs with
  | nil => trivial
  | cons a rest ih =>
    cases rest with
    | nil =>
      exact ⟨hlt a List.mem_cons_self, trivial⟩
    | cons b tail =>
      rcases hxs with ⟨hab, htail⟩
      refine ⟨hab, ih htail ?_⟩
      intro y hy
      exact hlt y (List.mem_cons_of_mem a hy)

private theorem sortedGt_append_singleton {xs : List Nat} {x : Nat}
    (hxs : SortedGt xs) (hgt : ∀ y ∈ xs, x < y) : SortedGt (xs ++ [x]) := by
  induction xs with
  | nil => trivial
  | cons a rest ih =>
    cases rest with
    | nil =>
      exact ⟨hgt a List.mem_cons_self, trivial⟩
    | cons b tail =>
      rcases hxs with ⟨hba, htail⟩
      refine ⟨hba, ih htail ?_⟩
      intro y hy
      exact hgt y (List.mem_cons_of_mem a hy)

private theorem sortedLt_head_lt_mem {a : Nat} {rest : List Nat}
    (h : SortedLt (a :: rest)) : ∀ y ∈ rest, a < y := by
  induction rest generalizing a with
  | nil => intro y hy; cases hy
  | cons b tail ih =>
    rcases h with ⟨hab, htail⟩
    intro y hy
    rcases List.mem_cons.mp hy with rfl | hmem
    · exact hab
    · exact Nat.lt_trans hab (ih htail y hmem)

/-- Reversing a strictly ascending list yields a strictly descending list. -/
theorem SortedLt.reverse_sortedGt {xs : List Nat} (h : SortedLt xs) : SortedGt xs.reverse := by
  induction xs with
  | nil => trivial
  | cons a rest ih =>
    rw [List.reverse_cons]
    have hrest : SortedLt rest := by
      cases rest with
      | nil => trivial
      | cons b tail => exact h.2
    refine sortedGt_append_singleton (ih hrest) ?_
    intro y hy
    exact sortedLt_head_lt_mem h y (List.mem_reverse.mp hy)

/-! ## Part 1: State, node entries, and rules -/

/-- Explicit lifecycle state of a `WorldActivationBarrier`. -/
inductive BarrierState where
  /-- Nodes may be registered; activation has not yet executed. -/
  | pending
  /-- Every registered node activated cleanly and stepping is permitted. -/
  | active
  /-- Activation failed on some node and previously activated nodes were rolled back. -/
  | rolledBack
  /-- The world has been shut down cleanly. -/
  | shutDown
  deriving DecidableEq, Repr, BEq

/-- Tracked state of one registered simulation node inside the barrier. -/
structure NodeEntry where
  /-- Unique numeric node identifier. -/
  nodeId : Nat
  /-- Node timing capability (exact or quantized grid). -/
  timing : TimingModel
  /-- Whether this node's `activate()` call succeeds when invoked. -/
  activateOk : Bool
  /-- Whether this node is currently live/active. -/
  active : Bool
  /-- Whether this node is currently paused. -/
  paused : Bool
  /-- Current superdense timeline position. -/
  position : Position
  /-- Captured checkpoints `(checkpointId, position)`. -/
  checkpoints : List (Nat × Position)
  deriving DecidableEq, Repr

/-- Policy knobs for the barrier transition function. The default rules match
production fail-closed semantics; `skipReverseRollback` models the bug of
forgetting to shut down already-activated nodes on activation failure. -/
structure Rules where
  /-- Roll back previously activated nodes in reverse order on activation failure. -/
  rollbackOnActivationFailure : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that omits reverse rollback on activation failure. -/
def skipReverseRollback : Rules := { rollbackOnActivationFailure := false }

/-- Complete state of a `WorldActivationBarrier`. -/
structure State where
  /-- World identifier bound to this barrier. -/
  worldId : Nat
  /-- Barrier epoch. -/
  barrierEpoch : Nat
  /-- Current barrier lifecycle state. -/
  barrierState : BarrierState
  /-- Registered nodes, maintained in strict ascending `nodeId` order. -/
  nodes : List NodeEntry
  /-- Ascending `nodeId` order of the last successful activation. -/
  lastActivationOrder : List Nat
  /-- Descending `nodeId` order of the last activation rollback. -/
  lastRollbackOrder : List Nat
  /-- Descending `nodeId` order of the last shutdown. -/
  lastShutdownOrder : List Nat
  deriving DecidableEq, Repr

/-- Initial pending barrier with zero registered nodes. -/
def State.init (worldId barrierEpoch : Nat) : State where
  worldId := worldId
  barrierEpoch := barrierEpoch
  barrierState := .pending
  nodes := []
  lastActivationOrder := []
  lastRollbackOrder := []
  lastShutdownOrder := []

/-- Looks up a registered node by `nodeId`. -/
def findNode (nodes : List NodeEntry) (nodeId : Nat) : Option NodeEntry :=
  nodes.find? (fun n => n.nodeId == nodeId)

/-- Inserts a node while maintaining strict ascending `nodeId` order. -/
def insertSorted (entry : NodeEntry) : List NodeEntry → List NodeEntry
  | [] => [entry]
  | n :: rest =>
    if entry.nodeId < n.nodeId then
      entry :: n :: rest
    else
      n :: insertSorted entry rest

/-- Updates the node matching `nodeId` in place, preserving list order and IDs. -/
def updateNode (nodeId : Nat) (f : NodeEntry → NodeEntry) : List NodeEntry → List NodeEntry
  | [] => []
  | n :: rest =>
    if n.nodeId == nodeId then
      f n :: rest
    else
      n :: updateNode nodeId f rest

/-- Whether a node's ceiling check and activation hook both succeed at `pos`. -/
def nodeCanActivate (n : NodeEntry) (pos : Position) : Bool :=
  (n.timing.verifyCeiling pos.timePs).isOk && n.activateOk

/-- Walks nodes in strict ascending order, accumulating activated IDs until
either all succeed (`none`) or one node fails (`some (failedId, activatedPrefix)`). -/
def scanActivation : List NodeEntry → Position → List Nat → Option (Nat × List Nat)
  | [], _, _ => none
  | n :: rest, pos, acc =>
    if nodeCanActivate n pos then
      scanActivation rest pos (acc ++ [n.nodeId])
    else
      some (n.nodeId, acc)

/-! ## Part 2: Events and refusal reasons -/

/-- Events accepted by `WorldActivationBarrier`. -/
inductive Event where
  /-- Register one simulation node before activation begins. -/
  | registerNode (nodeId : Nat) (timing : TimingModel) (activateOk : Bool)
  /-- Attempt whole-world activation at `initialPos` in ascending `nodeId` order. -/
  | activateAll (initialPos : Position)
  /-- Advance one node to `targetCeiling` (only when `active`). -/
  | stepNode (nodeId : Nat) (targetCeiling : Position)
  /-- Pause one node (only when `active`). -/
  | pauseNode (nodeId : Nat)
  /-- Capture a checkpoint on one node (only when `active`). -/
  | captureCheckpoint (nodeId : Nat) (checkpointId : Nat)
  /-- Restore a previously captured checkpoint on one node (only when `active`). -/
  | restoreCheckpoint (nodeId : Nat) (checkpointId : Nat)
  /-- Shut down all registered nodes in strict descending `nodeId` order. -/
  | shutdownAll
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Operation requires `pending` barrier state. -/
  | notPending
  /-- A node with this `nodeId` is already registered. -/
  | duplicateNode (nodeId : Nat)
  /-- Cannot activate a world with zero registered nodes. -/
  | emptyWorld
  /-- Operation requires `active` barrier state. -/
  | notActive
  /-- Referenced `nodeId` is not registered. -/
  | unknownNode (nodeId : Nat)
  /-- Target ceiling violates the node's timing model. -/
  | timingViolation (nodeId : Nat)
  /-- Referenced checkpoint was never captured on this node. -/
  | unknownCheckpoint (nodeId : Nat) (checkpointId : Nat)
  /-- Barrier is already shut down. -/
  | alreadyShutDown
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate specifying when an event is permitted in state `s`. -/
def Allowed (s : State) : Event → Prop
  | .registerNode nodeId _ _ =>
    s.barrierState = .pending ∧ findNode s.nodes nodeId = none
  | .activateAll _ =>
    s.barrierState = .pending ∧ s.nodes ≠ []
  | .stepNode nodeId targetCeiling =>
    s.barrierState = .active ∧
      ∃ n, findNode s.nodes nodeId = some n ∧ (n.timing.verifyCeiling targetCeiling.timePs).isOk = true
  | .pauseNode nodeId =>
    s.barrierState = .active ∧ (findNode s.nodes nodeId).isSome = true
  | .captureCheckpoint nodeId _ =>
    s.barrierState = .active ∧ (findNode s.nodes nodeId).isSome = true
  | .restoreCheckpoint nodeId checkpointId =>
    s.barrierState = .active ∧
      ∃ n pos, findNode s.nodes nodeId = some n ∧
        n.checkpoints.lookup checkpointId = some pos ∧
        (n.timing.verifyCeiling pos.timePs).isOk = true
  | .shutdownAll =>
    s.barrierState ≠ .shutDown

/-- Executable guard check returning a structured `Refusal` on rejection. -/
def check (s : State) : Event → Except Refusal Unit
  | .registerNode nodeId _ _ =>
    if s.barrierState ≠ .pending then
      .error .notPending
    else if (findNode s.nodes nodeId).isSome then
      .error (.duplicateNode nodeId)
    else
      .ok ()
  | .activateAll _ =>
    if s.barrierState ≠ .pending then
      .error .notPending
    else if s.nodes.isEmpty then
      .error .emptyWorld
    else
      .ok ()
  | .stepNode nodeId targetCeiling =>
    if s.barrierState ≠ .active then
      .error .notActive
    else
      match findNode s.nodes nodeId with
      | none => .error (.unknownNode nodeId)
      | some n =>
        if (n.timing.verifyCeiling targetCeiling.timePs).isOk then
          .ok ()
        else
          .error (.timingViolation nodeId)
  | .pauseNode nodeId =>
    if s.barrierState ≠ .active then
      .error .notActive
    else
      match findNode s.nodes nodeId with
      | none => .error (.unknownNode nodeId)
      | some _ => .ok ()
  | .captureCheckpoint nodeId _ =>
    if s.barrierState ≠ .active then
      .error .notActive
    else
      match findNode s.nodes nodeId with
      | none => .error (.unknownNode nodeId)
      | some _ => .ok ()
  | .restoreCheckpoint nodeId checkpointId =>
    if s.barrierState ≠ .active then
      .error .notActive
    else
      match findNode s.nodes nodeId with
      | none => .error (.unknownNode nodeId)
      | some n =>
        match n.checkpoints.lookup checkpointId with
        | none => .error (.unknownCheckpoint nodeId checkpointId)
        | some pos =>
          if (n.timing.verifyCeiling pos.timePs).isOk then
            .ok ()
          else
            .error (.timingViolation nodeId)
  | .shutdownAll =>
    if s.barrierState = .shutDown then
      .error .alreadyShutDown
    else
      .ok ()

/-- Soundness of `check`: every accepted event satisfies `Allowed`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e := by
  cases e with
  | registerNode nodeId timing activateOk =>
    simp only [check] at h
    simp only [Allowed]
    split at h
    · cases h
    · rename_i hpend
      have hpeq : s.barrierState = .pending := Classical.byContradiction hpend
      split at h
      · cases h
      · rename_i hdup
        cases hf : findNode s.nodes nodeId with
        | none => exact ⟨hpeq, rfl⟩
        | some _ => simp [hf] at hdup
  | activateAll initialPos =>
    simp only [check] at h
    simp only [Allowed]
    split at h
    · cases h
    · rename_i hpend
      have hpeq : s.barrierState = .pending := Classical.byContradiction hpend
      split at h
      · cases h
      · rename_i hne
        refine ⟨hpeq, ?_⟩
        cases hns : s.nodes with
        | nil => simp [hns] at hne
        | cons _ _ => intro hcontra; cases hcontra
  | stepNode nodeId targetCeiling =>
    simp only [check] at h
    simp only [Allowed]
    split at h
    · cases h
    · rename_i hact
      have haeq : s.barrierState = .active := Classical.byContradiction hact
      cases hf : findNode s.nodes nodeId with
      | none => simp [hf] at h
      | some n =>
        simp only [hf] at h
        split at h
        · rename_i hok
          exact ⟨haeq, n, rfl, hok⟩
        · cases h
  | pauseNode nodeId =>
    simp only [check] at h
    simp only [Allowed]
    split at h
    · cases h
    · rename_i hact
      have haeq : s.barrierState = .active := Classical.byContradiction hact
      cases hf : findNode s.nodes nodeId with
      | none => simp [hf] at h
      | some n => exact ⟨haeq, by simp⟩
  | captureCheckpoint nodeId checkpointId =>
    simp only [check] at h
    simp only [Allowed]
    split at h
    · cases h
    · rename_i hact
      have haeq : s.barrierState = .active := Classical.byContradiction hact
      cases hf : findNode s.nodes nodeId with
      | none => simp [hf] at h
      | some n => exact ⟨haeq, by simp⟩
  | restoreCheckpoint nodeId checkpointId =>
    simp only [check] at h
    simp only [Allowed]
    split at h
    · cases h
    · rename_i hact
      have haeq : s.barrierState = .active := Classical.byContradiction hact
      cases hf : findNode s.nodes nodeId with
      | none => simp [hf] at h
      | some n =>
        simp only [hf] at h
        cases hlk : n.checkpoints.lookup checkpointId with
        | none => simp [hlk] at h
        | some pos =>
          simp only [hlk] at h
          split at h
          · rename_i hok
            exact ⟨haeq, n, pos, rfl, hlk, hok⟩
          · cases h
  | shutdownAll =>
    simp only [check] at h
    simp only [Allowed]
    split at h
    · cases h
    · rename_i hne
      exact hne

/-- Total transition function parameterized by `Rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .registerNode nodeId timing activateOk =>
    let entry : NodeEntry :=
      { nodeId, timing, activateOk, active := false, paused := false,
        position := Position.zero, checkpoints := [] }
    { s with nodes := insertSorted entry s.nodes }
  | .activateAll initialPos =>
    match scanActivation s.nodes initialPos [] with
    | none =>
      let activatedNodes := s.nodes.map fun n =>
        { n with active := true, paused := false, position := initialPos }
      { s with
        barrierState := .active
        nodes := activatedNodes
        lastActivationOrder := s.nodes.map (·.nodeId)
        lastRollbackOrder := [] }
    | some (_, activatedPrefix) =>
      let finalNodes :=
        if rules.rollbackOnActivationFailure then
          s.nodes.map fun n => { n with active := false, paused := false }
        else
          s.nodes.map fun n =>
            if activatedPrefix.contains n.nodeId then
              { n with active := true, paused := false, position := initialPos }
            else
              { n with active := false, paused := false }
      { s with
        barrierState := .rolledBack
        nodes := finalNodes
        lastRollbackOrder := activatedPrefix.reverse }
  | .stepNode nodeId targetCeiling =>
    { s with
      nodes := updateNode nodeId (fun n => { n with position := targetCeiling, paused := false }) s.nodes }
  | .pauseNode nodeId =>
    { s with
      nodes := updateNode nodeId (fun n => { n with paused := true }) s.nodes }
  | .captureCheckpoint nodeId checkpointId =>
    { s with
      nodes := updateNode nodeId
        (fun n => { n with checkpoints := (checkpointId, n.position) :: n.checkpoints }) s.nodes }
  | .restoreCheckpoint nodeId checkpointId =>
    { s with
      nodes := updateNode nodeId
        (fun n =>
          match n.checkpoints.lookup checkpointId with
          | some pos => { n with position := pos }
          | none => n) s.nodes }
  | .shutdownAll =>
    let order := (s.nodes.map (·.nodeId)).reverse
    { s with
      barrierState := .shutDown
      nodes := s.nodes.map fun n => { n with active := false, paused := false }
      lastShutdownOrder := order }

/-- Production transition function using fail-closed default rules. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` for a given `Rules` policy. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := Allowed
  apply := applyWith rules
  check := check
  check_sound := check_sound

/-- Production `WorldActivationBarrier` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of a well-formed `WorldActivationBarrier`. -/
structure Inv (s : State) : Prop where
  /-- Registered nodes remain in strict ascending `nodeId` order. -/
  nodesSorted : SortedLt (s.nodes.map (·.nodeId))
  /-- While `pending`, no node is active. -/
  pendingInactive : s.barrierState = .pending → ∀ n ∈ s.nodes, n.active = false
  /-- While `active`, the world is non-empty and every node is active. -/
  activeAllLive : s.barrierState = .active → s.nodes ≠ [] ∧ ∀ n ∈ s.nodes, n.active = true
  /-- After `rolledBack`, zero nodes remain active. -/
  rolledBackInactive : s.barrierState = .rolledBack → ∀ n ∈ s.nodes, n.active = false
  /-- After `shutDown`, zero nodes remain active. -/
  shutDownInactive : s.barrierState = .shutDown → ∀ n ∈ s.nodes, n.active = false
  /-- Rollback order is strictly descending. -/
  rollbackDescending : SortedGt s.lastRollbackOrder
  /-- Shutdown order is strictly descending. -/
  shutdownDescending : SortedGt s.lastShutdownOrder

/-! ### Helper lemmas for `Inv` preservation -/

private theorem findNode_none_not_mem {nodes : List NodeEntry} {id : Nat}
    (h : findNode nodes id = none) : ∀ n ∈ nodes, n.nodeId ≠ id := by
  induction nodes with
  | nil => intro n hn; cases hn
  | cons a rest ih =>
    unfold findNode at h
    simp only [List.find?_cons] at h
    cases heq : (a.nodeId == id) with
    | true =>
      rw [heq] at h
      cases h
    | false =>
      rw [heq] at h
      intro n hn
      rcases List.mem_cons.mp hn with rfl | hmem
      · intro he; subst he; simp at heq
      · exact ih h n hmem

private theorem insertSorted_mem {entry : NodeEntry} {nodes : List NodeEntry} {x : NodeEntry}
    (h : x ∈ insertSorted entry nodes) : x = entry ∨ x ∈ nodes := by
  induction nodes with
  | nil =>
    simp only [insertSorted, List.mem_singleton] at h
    exact .inl h
  | cons a rest ih =>
    unfold insertSorted at h
    split at h
    · rcases List.mem_cons.mp h with rfl | hmem
      · exact .inl rfl
      · exact .inr hmem
    · rcases List.mem_cons.mp h with rfl | hmem
      · exact .inr List.mem_cons_self
      · rcases ih hmem with rfl | hmem2
        · exact .inl rfl
        · exact .inr (List.mem_cons_of_mem a hmem2)

private theorem insertSorted_sortedLt {entry : NodeEntry} {nodes : List NodeEntry}
    (hsorted : SortedLt (nodes.map (·.nodeId)))
    (hfresh : ∀ n ∈ nodes, n.nodeId ≠ entry.nodeId) :
    SortedLt ((insertSorted entry nodes).map (·.nodeId)) := by
  induction nodes with
  | nil => trivial
  | cons a rest ih =>
    unfold insertSorted
    split
    · rename_i hlt
      simp only [List.map_cons]
      exact ⟨hlt, hsorted⟩
    · rename_i hge
      have hne : a.nodeId ≠ entry.nodeId := hfresh a List.mem_cons_self
      have hgt : a.nodeId < entry.nodeId := by omega
      cases rest with
      | nil =>
        simp only [insertSorted, List.map_cons, List.map_nil]
        exact ⟨hgt, trivial⟩
      | cons b tail =>
        rcases hsorted with ⟨hab, htail⟩
        have hih := ih htail (fun n hn => hfresh n (List.mem_cons_of_mem a hn))
        unfold insertSorted at hih ⊢
        by_cases hlt' : entry.nodeId < b.nodeId
        · simp only [hlt', ↓reduceIte, List.map_cons] at hih ⊢
          exact ⟨hgt, hih⟩
        · simp only [hlt', ↓reduceIte, List.map_cons] at hih ⊢
          exact ⟨hab, hih⟩

private theorem updateNode_ids {nodeId : Nat} {f : NodeEntry → NodeEntry}
    (hf : ∀ n, (f n).nodeId = n.nodeId) (nodes : List NodeEntry) :
    (updateNode nodeId f nodes).map (·.nodeId) = nodes.map (·.nodeId) := by
  induction nodes with
  | nil => rfl
  | cons a rest ih =>
    unfold updateNode
    split
    · simp only [List.map_cons, hf]
    · simp only [List.map_cons, ih]

private theorem updateNode_preserves_active {nodeId : Nat} {f : NodeEntry → NodeEntry}
    (hf : ∀ n, (f n).active = n.active) {nodes : List NodeEntry}
    (hall : ∀ n ∈ nodes, n.active = true) :
    ∀ n ∈ updateNode nodeId f nodes, n.active = true := by
  induction nodes with
  | nil => intro n hn; cases hn
  | cons a rest ih =>
    unfold updateNode
    split
    · intro n hn
      rcases List.mem_cons.mp hn with rfl | hmem
      · rw [hf]
        exact hall a List.mem_cons_self
      · exact hall n (List.mem_cons_of_mem a hmem)
    · intro n hn
      rcases List.mem_cons.mp hn with rfl | hmem
      · exact hall n List.mem_cons_self
      · exact ih (fun m hm => hall m (List.mem_cons_of_mem a hm)) n hmem

private theorem updateNode_ne_nil {nodeId : Nat} {f : NodeEntry → NodeEntry}
    {nodes : List NodeEntry} (hne : nodes ≠ []) : updateNode nodeId f nodes ≠ [] := by
  cases nodes with
  | nil => exact absurd rfl hne
  | cons a rest =>
    unfold updateNode
    split <;> intro h <;> cases h

private theorem scanActivation_prefix_sortedLt {nodes : List NodeEntry} {pos : Position}
    {acc : List Nat} {failedId : Nat} {pref : List Nat}
    (hacc : SortedLt acc)
    (hnodes : SortedLt (nodes.map (·.nodeId)))
    (hbetween : ∀ a ∈ acc, ∀ n ∈ nodes, a < n.nodeId)
    (hscan : scanActivation nodes pos acc = some (failedId, pref)) :
    SortedLt pref := by
  induction nodes generalizing acc with
  | nil =>
    unfold scanActivation at hscan
    cases hscan
  | cons a rest ih =>
    unfold scanActivation at hscan
    split at hscan
    · have hacc' : SortedLt (acc ++ [a.nodeId]) :=
        sortedLt_append_singleton hacc (fun y hy => hbetween y hy a List.mem_cons_self)
      have hrest : SortedLt (rest.map (·.nodeId)) := by
        cases rest with
        | nil => trivial
        | cons b tail => exact hnodes.2
      have hbetween' : ∀ y ∈ acc ++ [a.nodeId], ∀ n ∈ rest, y < n.nodeId := by
        intro y hy n hn
        rcases List.mem_append.mp hy with hya | hys
        · exact hbetween y hya n (List.mem_cons_of_mem a hn)
        · simp only [List.mem_singleton] at hys
          subst hys
          exact sortedLt_head_lt_mem hnodes n.nodeId (List.mem_map_of_mem hn)
      exact ih hacc' hrest hbetween' hscan
    · cases hscan
      exact hacc

/-! ## Part 5: Safety and reachability theorems -/

/-- The initial pending barrier satisfies `Inv`. -/
theorem Inv.init (worldId barrierEpoch : Nat) : Inv (State.init worldId barrierEpoch) where
  nodesSorted := trivial
  pendingInactive := by intro _ n hn; cases hn
  activeAllLive := by intro h; cases h
  rolledBackInactive := by intro h; cases h
  shutDownInactive := by intro h; cases h
  rollbackDescending := trivial
  shutdownDescending := trivial

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | registerNode nodeId timing activateOk =>
    rcases hallow with ⟨hpend, hfresh⟩
    have hnotmem := findNode_none_not_mem hfresh
    dsimp only [applyWith]
    refine
      { nodesSorted := insertSorted_sortedLt hinv.nodesSorted hnotmem
        pendingInactive := ?_
        activeAllLive := by intro h; rw [hpend] at h; cases h
        rolledBackInactive := by intro h; rw [hpend] at h; cases h
        shutDownInactive := by intro h; rw [hpend] at h; cases h
        rollbackDescending := hinv.rollbackDescending
        shutdownDescending := hinv.shutdownDescending }
    intro _ n hn
    rcases insertSorted_mem hn with rfl | hmem
    · rfl
    · exact hinv.pendingInactive hpend n hmem
  | activateAll initialPos =>
    rcases hallow with ⟨hpend, hne⟩
    dsimp only [applyWith]
    cases hscan : scanActivation s.nodes initialPos [] with
    | none =>
      refine
        { nodesSorted := by
            have hmap : (s.nodes.map fun n =>
                { n with active := true, paused := false, position := initialPos }).map (·.nodeId) =
                s.nodes.map (·.nodeId) := by
              rw [List.map_map]
              rfl
            rw [hmap]
            exact hinv.nodesSorted
          pendingInactive := by intro h; cases h
          activeAllLive := ?_
          rolledBackInactive := by intro h; cases h
          shutDownInactive := by intro h; cases h
          rollbackDescending := trivial
          shutdownDescending := hinv.shutdownDescending }
      intro _
      refine ⟨?_, ?_⟩
      · cases hns : s.nodes with
        | nil => exact absurd hns hne
        | cons _ _ => intro h; cases h
      · intro n hn
        rcases List.mem_map.mp hn with ⟨m, _, rfl⟩
        rfl
    | some pair =>
      rcases pair with ⟨failedId, pref⟩
      have hprefSorted : SortedLt pref :=
        @scanActivation_prefix_sortedLt s.nodes initialPos [] failedId pref trivial hinv.nodesSorted
          (fun a ha => by cases ha) hscan
      dsimp only
      refine
        { nodesSorted := by
            dsimp only
            simp only [↓reduceIte]
            have hmap : (s.nodes.map fun n => { n with active := false, paused := false }).map
                (·.nodeId) = s.nodes.map (·.nodeId) := by
              rw [List.map_map]
              rfl
            rw [hmap]
            exact hinv.nodesSorted
          pendingInactive := by intro h; cases h
          activeAllLive := by intro h; cases h
          rolledBackInactive := ?_
          shutDownInactive := by intro h; cases h
          rollbackDescending := hprefSorted.reverse_sortedGt
          shutdownDescending := hinv.shutdownDescending }
      intro _ n hn
      dsimp only at hn
      simp only [↓reduceIte] at hn
      rcases List.mem_map.mp hn with ⟨m, _, rfl⟩
      rfl
  | stepNode nodeId targetCeiling =>
    rcases hallow with ⟨hact, _⟩
    rcases hinv.activeAllLive hact with ⟨hne, hall⟩
    dsimp only [applyWith]
    refine
      { nodesSorted := by
          dsimp only
          rw [@updateNode_ids nodeId
            (fun n => { n with position := targetCeiling, paused := false }) (fun _ => rfl)]
          exact hinv.nodesSorted
        pendingInactive := by intro h; rw [hact] at h; cases h
        activeAllLive := by
          intro _
          exact ⟨updateNode_ne_nil hne,
            @updateNode_preserves_active nodeId
              (fun n => { n with position := targetCeiling, paused := false }) (fun _ => rfl) _ hall⟩
        rolledBackInactive := by intro h; rw [hact] at h; cases h
        shutDownInactive := by intro h; rw [hact] at h; cases h
        rollbackDescending := hinv.rollbackDescending
        shutdownDescending := hinv.shutdownDescending }
  | pauseNode nodeId =>
    rcases hallow with ⟨hact, _⟩
    rcases hinv.activeAllLive hact with ⟨hne, hall⟩
    dsimp only [applyWith]
    refine
      { nodesSorted := by
          dsimp only
          rw [@updateNode_ids nodeId (fun n => { n with paused := true }) (fun _ => rfl)]
          exact hinv.nodesSorted
        pendingInactive := by intro h; rw [hact] at h; cases h
        activeAllLive := by
          intro _
          exact ⟨updateNode_ne_nil hne,
            @updateNode_preserves_active nodeId (fun n => { n with paused := true }) (fun _ => rfl) _ hall⟩
        rolledBackInactive := by intro h; rw [hact] at h; cases h
        shutDownInactive := by intro h; rw [hact] at h; cases h
        rollbackDescending := hinv.rollbackDescending
        shutdownDescending := hinv.shutdownDescending }
  | captureCheckpoint nodeId checkpointId =>
    rcases hallow with ⟨hact, _⟩
    rcases hinv.activeAllLive hact with ⟨hne, hall⟩
    dsimp only [applyWith]
    refine
      { nodesSorted := by
          dsimp only
          rw [@updateNode_ids nodeId
            (fun n => { n with checkpoints := (checkpointId, n.position) :: n.checkpoints })
            (fun _ => rfl)]
          exact hinv.nodesSorted
        pendingInactive := by intro h; rw [hact] at h; cases h
        activeAllLive := by
          intro _
          exact ⟨updateNode_ne_nil hne,
            @updateNode_preserves_active nodeId
              (fun n => { n with checkpoints := (checkpointId, n.position) :: n.checkpoints })
              (fun _ => rfl) _ hall⟩
        rolledBackInactive := by intro h; rw [hact] at h; cases h
        shutDownInactive := by intro h; rw [hact] at h; cases h
        rollbackDescending := hinv.rollbackDescending
        shutdownDescending := hinv.shutdownDescending }
  | restoreCheckpoint nodeId checkpointId =>
    rcases hallow with ⟨hact, _⟩
    rcases hinv.activeAllLive hact with ⟨hne, hall⟩
    dsimp only [applyWith]
    have hfId : ∀ n : NodeEntry,
        (match n.checkpoints.lookup checkpointId with | some pos => { n with position := pos } | none => n).nodeId =
          n.nodeId := by
      intro n; cases n.checkpoints.lookup checkpointId <;> rfl
    have hfAct : ∀ n : NodeEntry,
        (match n.checkpoints.lookup checkpointId with | some pos => { n with position := pos } | none => n).active =
          n.active := by
      intro n; cases n.checkpoints.lookup checkpointId <;> rfl
    refine
      { nodesSorted := by
          dsimp only
          rw [updateNode_ids hfId]
          exact hinv.nodesSorted
        pendingInactive := by intro h; rw [hact] at h; cases h
        activeAllLive := by
          intro _
          exact ⟨updateNode_ne_nil hne, updateNode_preserves_active hfAct hall⟩
        rolledBackInactive := by intro h; rw [hact] at h; cases h
        shutDownInactive := by intro h; rw [hact] at h; cases h
        rollbackDescending := hinv.rollbackDescending
        shutdownDescending := hinv.shutdownDescending }
  | shutdownAll =>
    dsimp only [applyWith]
    refine
      { nodesSorted := by
          have hmap : (s.nodes.map fun n => { n with active := false, paused := false }).map
              (·.nodeId) = s.nodes.map (·.nodeId) := by
            rw [List.map_map]
            rfl
          simpa [hmap] using hinv.nodesSorted
        pendingInactive := by intro h; cases h
        activeAllLive := by intro h; cases h
        rolledBackInactive := by intro h; cases h
        shutDownInactive := by
          intro _ n hn
          rcases List.mem_map.mp hn with ⟨m, _, rfl⟩
          rfl
        rollbackDescending := hinv.rollbackDescending
        shutdownDescending := hinv.nodesSorted.reverse_sortedGt }

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {worldId barrierEpoch : Nat} {s : State}
    (h : Star NodeContract.step (State.init worldId barrierEpoch) s) : Inv s :=
  Star.invariant (fun a b hinv hst => @Inv.step a b hinv hst) h (Inv.init worldId barrierEpoch)

/-- After an activation failure rolls the barrier back, zero registered nodes
remain active. -/
theorem no_active_after_rollback {worldId barrierEpoch : Nat} {s : State}
    (h : Star NodeContract.step (State.init worldId barrierEpoch) s)
    (hrb : s.barrierState = .rolledBack) :
    ∀ n ∈ s.nodes, n.active = false :=
  (Inv.reach h).rolledBackInactive hrb

/-- Stepping a node is impossible outside the `active` barrier state. -/
theorem no_step_outside_active {s : State} {nodeId : Nat} {pos : Position}
    (h : Allowed s (.stepNode nodeId pos)) :
    s.barrierState = .active :=
  h.1

/-- An initial barrier can reach `active`. -/
theorem can_reach_active (worldId barrierEpoch : Nat) :
    CanReach step (fun s => s.barrierState = .active) (State.init worldId barrierEpoch) := by
  let s0 := State.init worldId barrierEpoch
  let e1 := Event.registerNode 1 (.exact {}) true
  let s1 := apply s0 e1
  let e2 := Event.activateAll Position.zero
  let s2 := apply s1 e2
  have h1 : step s0 s1 := ⟨e1, ⟨rfl, rfl⟩, rfl⟩
  have h2 : step s1 s2 := ⟨e2, ⟨rfl, by intro h; cases h⟩, rfl⟩
  refine ⟨s2, Star.head h1 (Star.single h2), ?_⟩
  rfl

/-- An initial barrier can reach `rolledBack` (when a node refuses activation). -/
theorem can_reach_rolledBack (worldId barrierEpoch : Nat) :
    CanReach step (fun s => s.barrierState = .rolledBack) (State.init worldId barrierEpoch) := by
  let s0 := State.init worldId barrierEpoch
  let e1 := Event.registerNode 1 (.exact {}) true
  let s1 := apply s0 e1
  let e2 := Event.registerNode 2 (.exact {}) false
  let s2 := apply s1 e2
  let e3 := Event.activateAll Position.zero
  let s3 := apply s2 e3
  have h1 : step s0 s1 := ⟨e1, ⟨rfl, rfl⟩, rfl⟩
  have h2 : step s1 s2 := ⟨e2, ⟨rfl, rfl⟩, rfl⟩
  have h3 : step s2 s3 := ⟨e3, ⟨rfl, by intro h; cases h⟩, rfl⟩
  refine ⟨s3, Star.head h1 (Star.head h2 (Star.single h3)), ?_⟩
  rfl

/-- From any state, the barrier can always reach `shutDown` in at most one step. -/
theorem can_reach_shutDown_from_any (s : State) :
    CanReach step (fun t => t.barrierState = .shutDown) s := by
  by_cases hsd : s.barrierState = .shutDown
  · exact CanReach.now hsd
  · exact CanReach.after ⟨.shutdownAll, hsd, rfl⟩ (CanReach.now rfl)

/-- An initial barrier can reach `shutDown`. -/
theorem can_reach_shutDown (worldId barrierEpoch : Nat) :
    CanReach step (fun s => s.barrierState = .shutDown) (State.init worldId barrierEpoch) :=
  can_reach_shutDown_from_any (State.init worldId barrierEpoch)

/-! ## Part 6: Weakened rules counterexample -/

/-- Counterexample: under `skipReverseRollback`, failing activation on node 2
after node 1 activated leaves node 1 leaked as `active = true` inside a
`rolledBack` barrier, violating `no_active_after_rollback`. -/
theorem skipReverseRollback_leaks_active_node :
    ∃ s, Star (stepWith skipReverseRollback) (State.init 1 1) s ∧
      s.barrierState = .rolledBack ∧
      ∃ n ∈ s.nodes, n.nodeId = 1 ∧ n.active = true := by
  let s0 := State.init 1 1
  let e1 := Event.registerNode 1 (.exact {}) true
  let s1 := applyWith skipReverseRollback s0 e1
  let e2 := Event.registerNode 2 (.exact {}) false
  let s2 := applyWith skipReverseRollback s1 e2
  let e3 := Event.activateAll Position.zero
  let s3 := applyWith skipReverseRollback s2 e3
  have h1 : stepWith skipReverseRollback s0 s1 := ⟨e1, ⟨rfl, rfl⟩, rfl⟩
  have h2 : stepWith skipReverseRollback s1 s2 := ⟨e2, ⟨rfl, rfl⟩, rfl⟩
  have h3 : stepWith skipReverseRollback s2 s3 := ⟨e3, ⟨rfl, by intro h; cases h⟩, rfl⟩
  refine ⟨s3, Star.head h1 (Star.head h2 (Star.single h3)), rfl, ?_⟩
  refine ⟨{ nodeId := 1, timing := .exact {}, activateOk := true, active := true,
            paused := false, position := Position.zero, checkpoints := [] }, ?_, rfl, rfl⟩
  decide

end Crucible.NodeContract
