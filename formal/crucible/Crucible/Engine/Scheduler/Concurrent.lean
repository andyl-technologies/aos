import Crucible.Core.Machine
import Crucible.Core.Order

/-!
# Concurrent host workers & confluence (`SchedulerConcurrentRunSet`)

Formal model of parallel host-worker execution vs serial 1-worker execution
matching:
* `crates/crucible/crucible-engine/src/scheduler/concurrent_prepare.rs`
  (`SchedulerConcurrentRunSet`, `SchedulerConcurrentRunCandidate`)
* `crates/crucible/crucible-engine/src/scheduler/event_log/backend_loop/host_concurrent.rs`

## Key Theorem (`host_worker_confluence`)

When a concurrent run set dispatches independent node RUNs across any number of
parallel host workers, each worker completes with a `WorkerOutcome` carrying its
distinct `nodeId`, reached virtual counter, and emitted cross-node delivery
events tagged with unique canonical `DeliveryKey`s.

Because canonical commit updates node counters in ascending `nodeId` order and
merges emitted events in strict canonical `DeliveryKey` order, **any permutation
of independent worker completions produces a bit-identical committed
`WorldState`** (`host_worker_confluence`), equal to 1-worker serial execution
(`parallel_equals_serial`).

A weakened-rules counterexample (`commitInArrivalOrder_diverges`) proves that
committing outcomes in raw worker arrival order breaks determinism across
permutations.
-/

namespace Crucible.Engine.Scheduler.Concurrent

open Crucible
open Crucible.Core.Order

/-! ## Part 1: Canonical world state, worker outcomes, and sorted commit -/

/-- One cross-node delivery event emitted by a host worker during a RUN. -/
structure DeliveryEvent where
  /-- Canonical cross-node delivery key `(virtualTime, consumer, producer, seq)`. -/
  key : DeliveryKey
  /-- Opaque deterministic payload digest/tag. -/
  payloadTag : Nat
  deriving DecidableEq, Repr

/-- One node RUN candidate in a `SchedulerConcurrentRunSet`. -/
structure RunCandidate where
  /-- Distinct logical node identifier. -/
  nodeId : Nat
  /-- Node counter before RUN. -/
  beforeTick : Nat
  /-- Conservative ceiling published before host dispatch. -/
  ceilingTick : Nat
  deriving DecidableEq, Repr

/-- Completed execution outcome produced by one host worker. -/
structure WorkerOutcome where
  /-- Logical node executed by this worker. -/
  nodeId : Nat
  /-- Final reached counter (`beforeTick ≤ reachedTick ≤ ceilingTick`). -/
  reachedTick : Nat
  /-- Cross-node events emitted during this worker's RUN. -/
  emittedEvents : List DeliveryEvent
  deriving DecidableEq, Repr

/-- Committed canonical world state (node counters + canonical event log). -/
structure WorldState where
  /-- Per-node counters maintained in strict ascending `nodeId` order. -/
  nodeCounters : List (Nat × Nat)
  /-- Committed cross-node events maintained in strict ascending `DeliveryKey` order. -/
  committedLog : List DeliveryEvent
  deriving DecidableEq, Repr

/-- Empty initial world state. -/
def WorldState.empty : WorldState where
  nodeCounters := []
  committedLog := []

/-- Inserts or updates `(nodeId, tick)` in strict ascending `nodeId` order. -/
def upsertNodeCounter (nodeId tick : Nat) : List (Nat × Nat) → List (Nat × Nat)
  | [] => [(nodeId, tick)]
  | (k, v) :: rest =>
    if nodeId < k then
      (nodeId, tick) :: (k, v) :: rest
    else if nodeId = k then
      (nodeId, tick) :: rest
    else
      (k, v) :: upsertNodeCounter nodeId tick rest

/-- Inserts a `DeliveryEvent` into a list ordered by `DeliveryKey.lt`. -/
def insertEventCanonical (ev : DeliveryEvent) : List DeliveryEvent → List DeliveryEvent
  | [] => [ev]
  | head :: rest =>
    if ev.key.lt head.key then
      ev :: head :: rest
    else
      head :: insertEventCanonical ev rest

/-- Inserts a list of `DeliveryEvent`s in canonical `DeliveryKey` order. -/
def mergeEventsCanonical (log : List DeliveryEvent) (evs : List DeliveryEvent) :
    List DeliveryEvent :=
  evs.foldl (fun acc ev => insertEventCanonical ev acc) log

/-- Applies one `WorkerOutcome` into `WorldState` canonically. -/
def applyOutcomeCanonical (w : WorldState) (o : WorkerOutcome) : WorldState where
  nodeCounters := upsertNodeCounter o.nodeId o.reachedTick w.nodeCounters
  committedLog := mergeEventsCanonical w.committedLog o.emittedEvents

/-- Canonical commit of a batch of completed worker outcomes (independent of
worker arrival order). -/
def commitOutcomes (w : WorldState) (outcomes : List WorkerOutcome) : WorldState :=
  outcomes.foldl applyOutcomeCanonical w

/-- Weakened buggy commit: appends node counters and events in raw worker arrival order. -/
def commitOutcomesArrivalOrder (w : WorldState) (outcomes : List WorkerOutcome) : WorldState :=
  outcomes.foldl
    (fun acc o =>
      { nodeCounters := acc.nodeCounters ++ [(o.nodeId, o.reachedTick)]
        committedLog := acc.committedLog ++ o.emittedEvents })
    w

/-! ## Part 2: Commutativity & confluence proofs -/

/-- Updating two distinct `nodeId`s commutes on `nodeCounters`. -/
theorem upsertNodeCounter_comm {id1 t1 id2 t2 : Nat} (hne : id1 ≠ id2)
    (xs : List (Nat × Nat)) :
    upsertNodeCounter id1 t1 (upsertNodeCounter id2 t2 xs) =
      upsertNodeCounter id2 t2 (upsertNodeCounter id1 t1 xs) := by
  induction xs with
  | nil =>
    by_cases h12 : id1 < id2
    · have h21 : ¬ (id2 < id1) := by omega
      simp [upsertNodeCounter, h12, h21, hne.symm]
    · have h21 : id2 < id1 := by omega
      simp [upsertNodeCounter, h12, h21, hne]
  | cons pair rest ih =>
    rcases pair with ⟨k, v⟩
    by_cases h1k : id1 < k <;> by_cases h2k : id2 < k
    · by_cases h12 : id1 < id2
      · have h21 : ¬ (id2 < id1) := by omega
        simp [upsertNodeCounter, h1k, h2k, h12, h21, hne.symm]
      · have h21 : id2 < id1 := by omega
        simp [upsertNodeCounter, h1k, h2k, h12, h21, hne]
    · by_cases heq2 : id2 = k
      · subst heq2
        have h21 : ¬ (id2 < id1) := by omega
        simp [upsertNodeCounter, h1k, h2k, h21, hne.symm]
      · have h21 : ¬ (id2 < id1) := by omega
        simp [upsertNodeCounter, h1k, h2k, heq2, h21, hne.symm]
    · by_cases heq1 : id1 = k
      · subst heq1
        have h12 : ¬ (id1 < id2) := by omega
        simp [upsertNodeCounter, h1k, h2k, h12, hne]
      · have h12 : ¬ (id1 < id2) := by omega
        simp [upsertNodeCounter, h1k, h2k, heq1, h12, hne]
    · by_cases heq1 : id1 = k <;> by_cases heq2 : id2 = k
      · omega
      · subst heq1
        simp [upsertNodeCounter, h1k, h2k, heq2]
      · subst heq2
        simp [upsertNodeCounter, h1k, h2k, heq1]
      · simp [upsertNodeCounter, h1k, h2k, heq1, heq2, ih]

/-- Inserting two `DeliveryEvent`s with distinct `DeliveryKey`s commutes. -/
theorem insertEventCanonical_comm {e1 e2 : DeliveryEvent} (hne : e1.key ≠ e2.key)
    (xs : List DeliveryEvent) :
    insertEventCanonical e1 (insertEventCanonical e2 xs) =
      insertEventCanonical e2 (insertEventCanonical e1 xs) := by
  induction xs with
  | nil =>
    rcases DeliveryKey.lt_trichotomy e1.key e2.key with h12 | heq | h21
    · have hnot21 : ¬ e2.key.lt e1.key := DeliveryKey.lt_asymm h12
      simp [insertEventCanonical, h12, hnot21]
    · exact absurd heq hne
    · have hnot12 : ¬ e1.key.lt e2.key := DeliveryKey.lt_asymm h21
      simp [insertEventCanonical, h21, hnot12]
  | cons h rest ih =>
    by_cases h1h : e1.key.lt h.key <;> by_cases h2h : e2.key.lt h.key
    · rcases DeliveryKey.lt_trichotomy e1.key e2.key with h12 | heq | h21
      · have hnot21 : ¬ e2.key.lt e1.key := DeliveryKey.lt_asymm h12
        simp [insertEventCanonical, h1h, h2h, h12, hnot21]
      · exact absurd heq hne
      · have hnot12 : ¬ e1.key.lt e2.key := DeliveryKey.lt_asymm h21
        simp [insertEventCanonical, h1h, h2h, h21, hnot12]
    · have h12 : e1.key.lt e2.key := by
        rcases DeliveryKey.lt_trichotomy h.key e2.key with hlt | heq | hgt
        · exact DeliveryKey.lt_trans h1h hlt
        · rw [← heq]; exact h1h
        · exact absurd hgt h2h
      have hnot21 : ¬ e2.key.lt e1.key := DeliveryKey.lt_asymm h12
      simp [insertEventCanonical, h1h, h2h, hnot21]
    · have h21 : e2.key.lt e1.key := by
        rcases DeliveryKey.lt_trichotomy h.key e1.key with hlt | heq | hgt
        · exact DeliveryKey.lt_trans h2h hlt
        · rw [← heq]; exact h2h
        · exact absurd hgt h1h
      have hnot12 : ¬ e1.key.lt e2.key := DeliveryKey.lt_asymm h21
      simp [insertEventCanonical, h1h, h2h, hnot12]
    · simp [insertEventCanonical, h1h, h2h, ih]

/-- Inserting one event commutes with merging a list of events with disjoint keys. -/
private theorem mergeEventsCanonical_insert_comm {e : DeliveryEvent} {ys : List DeliveryEvent}
    (hdisj : ∀ y ∈ ys, e.key ≠ y.key) (log : List DeliveryEvent) :
    mergeEventsCanonical (insertEventCanonical e log) ys =
      insertEventCanonical e (mergeEventsCanonical log ys) := by
  induction ys generalizing log with
  | nil => rfl
  | cons y rest ih =>
    simp only [mergeEventsCanonical, List.foldl_cons]
    have hne : e.key ≠ y.key := hdisj y List.mem_cons_self
    rw [← insertEventCanonical_comm hne log]
    exact ih (fun z hz => hdisj z (List.mem_cons_of_mem y hz)) (insertEventCanonical y log)

/-- Merging two lists of events with mutually disjoint `DeliveryKey`s commutes. -/
theorem mergeEventsCanonical_comm {xs ys : List DeliveryEvent}
    (hdisj : ∀ x ∈ xs, ∀ y ∈ ys, x.key ≠ y.key) (log : List DeliveryEvent) :
    mergeEventsCanonical (mergeEventsCanonical log xs) ys =
      mergeEventsCanonical (mergeEventsCanonical log ys) xs := by
  induction xs generalizing log with
  | nil => rfl
  | cons x rest ih =>
    simp only [mergeEventsCanonical, List.foldl_cons] at *
    have h1 := ih (fun a ha y hy => hdisj a (List.mem_cons_of_mem x ha) y hy)
      (insertEventCanonical x log)
    rw [h1]
    have h2 := mergeEventsCanonical_insert_comm (fun y hy => hdisj x List.mem_cons_self y hy) log
    unfold mergeEventsCanonical at h2
    rw [h2]

/-- Two worker outcomes are independent when they target distinct nodes and emit
events with disjoint `DeliveryKey`s (guaranteed by distinct producer tags). -/
def IndependentOutcomes (a b : WorkerOutcome) : Prop :=
  a.nodeId ≠ b.nodeId ∧
    ∀ ea ∈ a.emittedEvents, ∀ eb ∈ b.emittedEvents, ea.key ≠ eb.key

/-- Applying two independent worker outcomes commutes on `WorldState`. -/
theorem applyOutcomeCanonical_comm {a b : WorkerOutcome} (hind : IndependentOutcomes a b)
    (w : WorldState) :
    applyOutcomeCanonical (applyOutcomeCanonical w a) b =
      applyOutcomeCanonical (applyOutcomeCanonical w b) a := by
  cases w with
  | mk counters log =>
    unfold applyOutcomeCanonical
    congr 1
    · exact upsertNodeCounter_comm hind.1.symm counters
    · exact mergeEventsCanonical_comm hind.2 log

/-- Pairwise independence across a list of concurrent worker outcomes. -/
def PairwiseIndependent : List WorkerOutcome → Prop
  | [] => True
  | o :: rest => (∀ r ∈ rest, IndependentOutcomes o r) ∧ PairwiseIndependent rest

private theorem pairwiseIndependent_of_perm {xs ys : List WorkerOutcome}
    (hp : xs.Perm ys) (hxs : PairwiseIndependent xs) : PairwiseIndependent ys := by
  induction hp with
  | nil => trivial
  | cons x _ ih =>
    rcases hxs with ⟨hx, hrest⟩
    refine ⟨?_, ih hrest⟩
    intro r hr
    exact hx r (‹List.Perm _ _›.symm.subset hr)
  | swap x y rest =>
    rcases hxs with ⟨hy, hx, hrest⟩
    refine ⟨?_, ?_, hrest⟩
    · intro r hr
      rcases List.mem_cons.mp hr with rfl | hmem
      · have hxy := hy x List.mem_cons_self
        exact ⟨hxy.1.symm, fun ea hea eb heb => (hxy.2 eb heb ea hea).symm⟩
      · exact hx r hmem
    · intro r hr
      exact hy r (List.mem_cons_of_mem x hr)
  | trans _ _ ih1 ih2 =>
    exact ih2 (ih1 hxs)

/-- **Host-worker confluence**: any permutation of independent parallel worker
completions produces a bit-identical committed `WorldState`. -/
theorem host_worker_confluence {xs ys : List WorkerOutcome}
    (hp : xs.Perm ys) (hind : PairwiseIndependent xs) (w : WorldState) :
    commitOutcomes w xs = commitOutcomes w ys := by
  induction hp generalizing w with
  | nil => rfl
  | cons x _ ih =>
    rcases hind with ⟨_, hrest⟩
    simp only [commitOutcomes, List.foldl_cons]
    exact ih hrest (applyOutcomeCanonical w x)
  | swap x y rest =>
    rcases hind with ⟨hy, _, _⟩
    have hyx : IndependentOutcomes y x := hy x List.mem_cons_self
    simp only [commitOutcomes, List.foldl_cons]
    rw [applyOutcomeCanonical_comm hyx w]
  | trans hp1 _ ih1 ih2 =>
    have hindMid := pairwiseIndependent_of_perm hp1 hind
    rw [ih1 hind w, ih2 hindMid w]

/-- Corollary: parallel host-worker execution in any arrival permutation equals
serial 1-worker execution in canonical order. -/
theorem parallel_equals_serial {serial parallel : List WorkerOutcome}
    (hp : parallel.Perm serial) (hind : PairwiseIndependent serial) (w : WorldState) :
    commitOutcomes w parallel = commitOutcomes w serial :=
  host_worker_confluence hp (pairwiseIndependent_of_perm hp.symm hind) w

/-! ## Part 3: Guarded concurrent-round `StepMachine` -/

/-- Policy knobs for the concurrent round machine. -/
structure Rules where
  /-- Commit worker completions canonically (sorted) rather than in arrival order. -/
  canonicalCommit : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that commits in raw worker arrival order. -/
def arrivalOrderCommit : Rules := { canonicalCommit := false }

/-- Lifecycle state of one bounded host-concurrent scheduler round. -/
structure RoundState where
  /-- Current committed world state. -/
  world : WorldState
  /-- Pending prepared candidates awaiting worker completions. -/
  pendingCandidates : List RunCandidate
  /-- Completed worker outcomes buffered before canonical barrier commit. -/
  completedBuffer : List WorkerOutcome
  /-- Number of committed rounds. -/
  roundsCommitted : Nat
  deriving DecidableEq, Repr

/-- Initial idle concurrent-round state. -/
def RoundState.init : RoundState where
  world := WorldState.empty
  pendingCandidates := []
  completedBuffer := []
  roundsCommitted := 0

/-- Events driving a bounded concurrent scheduler round. -/
inductive Event where
  /-- Prepare a new `SchedulerConcurrentRunSet` (must have no unsettled candidates). -/
  | prepareRunSet (candidates : List RunCandidate)
  /-- Record one host worker completion (in any arrival order). -/
  | workerComplete (outcome : WorkerOutcome)
  /-- Commit the completed round once all prepared workers have reported. -/
  | commitRound
  deriving DecidableEq, Repr

/-- Refusal reasons for concurrent round transitions. -/
inductive Refusal where
  /-- Previous round still has pending or buffered completions. -/
  | roundInProgress
  /-- Candidate list is empty or has duplicate `nodeId`s. -/
  | invalidRunSet
  /-- Worker completed for a node not pending in the active run set, or out of ceiling bounds. -/
  | unexpectedWorkerOutcome
  /-- Cannot commit until every prepared candidate has completed. -/
  | incompleteRound
  deriving DecidableEq, Repr, BEq

private def findCandidate (cs : List RunCandidate) (nid : Nat) : Option RunCandidate :=
  cs.find? (fun c => c.nodeId == nid)

private def removeCandidate (cs : List RunCandidate) (nid : Nat) : List RunCandidate :=
  cs.filter (fun c => c.nodeId != nid)

/-- Executable guard check for concurrent round transitions. -/
def check (s : RoundState) : Event → Except Refusal Unit
  | .prepareRunSet cs =>
    if !s.pendingCandidates.isEmpty || !s.completedBuffer.isEmpty then
      .error .roundInProgress
    else if cs.isEmpty || !(cs.map (·.nodeId)).eraseDups.length == cs.length then
      .error .invalidRunSet
    else
      .ok ()
  | .workerComplete o =>
    match findCandidate s.pendingCandidates o.nodeId with
    | none => .error .unexpectedWorkerOutcome
    | some c =>
      if c.beforeTick ≤ o.reachedTick && o.reachedTick ≤ c.ceilingTick then .ok ()
      else .error .unexpectedWorkerOutcome
  | .commitRound =>
    if !s.pendingCandidates.isEmpty || s.completedBuffer.isEmpty then
      .error .incompleteRound
    else
      .ok ()

/-- Guard proposition matching `check`. -/
def Allowed (s : RoundState) (e : Event) : Prop :=
  check s e = .ok ()

/-- Transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : RoundState) : Event → RoundState
  | .prepareRunSet cs =>
    { s with pendingCandidates := cs, completedBuffer := [] }
  | .workerComplete o =>
    { s with
      pendingCandidates := removeCandidate s.pendingCandidates o.nodeId
      completedBuffer := s.completedBuffer ++ [o] }
  | .commitRound =>
    let nextWorld :=
      if rules.canonicalCommit then
        commitOutcomes s.world s.completedBuffer
      else
        commitOutcomesArrivalOrder s.world s.completedBuffer
    { world := nextWorld
      pendingCandidates := []
      completedBuffer := []
      roundsCommitted := s.roundsCommitted + 1 }

/-- `StepMachine` for a concurrent scheduler round. -/
def machineWith (rules : Rules) : StepMachine RoundState Event Refusal where
  Allowed := Allowed
  apply := applyWith rules
  check := check
  check_sound := fun _ _ h => h

/-- Production concurrent round step machine. -/
def machine : StepMachine RoundState Event Refusal :=
  machineWith {}

/-! ## Part 4: Weakened-rules counterexample -/

/-- Under raw arrival-order commit (`commitOutcomesArrivalOrder`), completing
worker 2 before worker 1 produces a different `WorldState` than completing
worker 1 before worker 2 — proving canonical sorting is required for confluence. -/
theorem commitInArrivalOrder_diverges :
    ∃ (o1 o2 : WorkerOutcome),
      IndependentOutcomes o1 o2 ∧
      commitOutcomes WorldState.empty [o1, o2] = commitOutcomes WorldState.empty [o2, o1] ∧
      commitOutcomesArrivalOrder WorldState.empty [o1, o2] ≠
        commitOutcomesArrivalOrder WorldState.empty [o2, o1] := by
  let e1 : DeliveryEvent := { key := { virtualTime := 100, consumer := 2, producer := 1, seq := 1 }, payloadTag := 11 }
  let e2 : DeliveryEvent := { key := { virtualTime := 100, consumer := 1, producer := 2, seq := 1 }, payloadTag := 22 }
  let o1 : WorkerOutcome := { nodeId := 1, reachedTick := 100, emittedEvents := [e1] }
  let o2 : WorkerOutcome := { nodeId := 2, reachedTick := 100, emittedEvents := [e2] }
  refine ⟨o1, o2, ?_, by decide, by decide⟩
  refine ⟨by decide, ?_⟩
  intro ea hea eb heb
  simp only [o1, o2, List.mem_singleton] at hea heb
  subst hea; subst heb
  decide

end Crucible.Engine.Scheduler.Concurrent
