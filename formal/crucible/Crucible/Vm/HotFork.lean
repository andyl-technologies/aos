import Crucible.Core.Machine

/-!
# Hot-fork 8-phase template setup and reverse-order unwind

Formal 6-part model of QEMU's retained hot-fork template transaction from
`crates/crucible/crucible-qemu-host/src/qmp/hot_fork/template.rs` and
`crates/crucible/crucible-qemu-host/src/qmp/hot_fork.rs`:

1. **State & Rules**: 8 sequential template preparation phases (`0..7`),
   `TemplateOutcome` (`idle`, `draining`, `prepared`, `blocked`, `aborted`,
   `childAdopted`), monotonically increasing `generation`, `acquiredPhases`,
   `lastUnwindOrder`, and `Rules` (with weakened `skipUnwindOnFailure` knob).
2. **Events & Refusals**: `beginPrepare`, `advancePhase`, `failAtPhase`,
   `abortTemplate`, `adoptChild`, `resetToIdle`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `acquiredPhases` is always a contiguous
   prefix `List.range acquiredPhases.length` of at most 8 phases; `blocked`,
   `aborted`, `idle`, and `childAdopted` hold zero acquired phases; `prepared`
   holds all 8 phases; `leakedResources = 0`; and `lastUnwindOrder` is the exact
   reverse of the unwound prefix.
5. **Safety & Reachability Theorems**: `Inv.reach`,
   `failed_template_leaves_zero_leaks`, `prepared_has_all_eight_phases`,
   `can_reach_prepared`, `can_reach_blocked_clean`.
6. **Weakened-Rules Counterexample**: `skipUnwindOnFailure_leaks_resources`
   proves that failing without reverse-order unwinding enters `blocked` with
   leaked resources still held, violating `Inv`.
-/

namespace Crucible.Vm.HotFork

open Crucible

/-! ## Part 1: 8-phase template preparation model and rules -/

/-- The 8 ordered acquisition phases of hot-fork template preparation. -/
inductive TemplatePhase where
  /-- Phase 0: precise icount, single-threaded RR, and exact paused boundary. -/
  | quiescePausedBoundary
  /-- Phase 1: AIO contexts, bottom halves, and virtual timers drained (`AIO_PROOF`). -/
  | quiesceAioAndTimers
  /-- Phase 2: RCU callbacks and read-side sections quiescent (`RCU_PROOF`). -/
  | quiesceRcu
  /-- Phase 3: block barrier held and writable source snapshots frozen (`BLOCK_PROOF`). -/
  | freezeBlockSnapshots
  /-- Phase 4: plugin callback & shared-memory ring barrier held (`PLUGIN_RING_PROOF`). -/
  | holdPluginRings
  /-- Phase 5: branch-private rings and plugin endpoints staged. -/
  | stagePrivateRings
  /-- Phase 6: branch-private child diagnostics, QMP, and console streams staged. -/
  | stageChildChannels
  /-- Phase 7: worker dispositions, child plan, and readiness proofs sealed. -/
  | sealChildPlan
  deriving DecidableEq, Repr, BEq

namespace TemplatePhase

/-- Zero-based index (`0..7`) of a template preparation phase. -/
def index : TemplatePhase → Nat
  | .quiescePausedBoundary => 0
  | .quiesceAioAndTimers => 1
  | .quiesceRcu => 2
  | .freezeBlockSnapshots => 3
  | .holdPluginRings => 4
  | .stagePrivateRings => 5
  | .stageChildChannels => 6
  | .sealChildPlan => 7

/-- Total number of preparation phases (`8`). -/
def totalPhases : Nat := 8

/-- All 8 phase indices are injective. -/
theorem index_injective {a b : TemplatePhase} (h : a.index = b.index) : a = b := by
  cases a <;> cases b <;> simp [index] at h <;> rfl

end TemplatePhase

/-- Outcome of the retained hot-fork template coordinator (`QmpHotForkTemplateOutcome`). -/
inductive TemplateOutcome where
  | idle
  | draining
  | blocked
  | prepared
  | childAdopted
  | aborted
  deriving DecidableEq, Repr, BEq

/-- Policy knobs for hot-fork template rollback behavior. -/
structure Rules where
  /-- Reverse-unwind every acquired phase on failure or abort. -/
  unwindReverseOnFailure : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that skips unwinding on failure, leaking held barriers. -/
def skipUnwindOnFailure : Rules := { unwindReverseOnFailure := false }

/-- State of the 8-phase hot-fork template coordinator. -/
structure State where
  /-- Current coordinator outcome. -/
  outcome : TemplateOutcome
  /-- Monotonic template transaction generation. -/
  generation : Nat
  /-- Acquired phase indices in ascending acquisition order (`0..k-1`). -/
  acquiredPhases : List Nat
  /-- Exact reverse-order unwind sequence recorded by the last rollback/abort. -/
  lastUnwindOrder : List Nat
  /-- Number of leaked resources left acquired in a failed/aborted state (must be 0). -/
  leakedResources : Nat
  deriving DecidableEq, Repr

/-- Initial idle template state. -/
def State.init : State where
  outcome := .idle
  generation := 0
  acquiredPhases := []
  lastUnwindOrder := []
  leakedResources := 0

/-! ## Part 2: Events and refusals -/

/-- Transitions of the hot-fork template machine. -/
inductive Event where
  /-- Start a fresh template preparation generation from `idle`, `blocked`, `aborted`, or `childAdopted`. -/
  | beginPrepare
  /-- Acquire the next phase `phase` (`0..7`) sequentially during `draining`. -/
  | advancePhase (phase : TemplatePhase)
  /-- Fail while attempting `phase`, triggering reverse-order unwind of all acquired phases. -/
  | failAtPhase (phase : TemplatePhase)
  /-- Explicitly abort an active `draining` or `prepared` transaction with reverse-order unwind. -/
  | abortTemplate
  /-- Adopt a reconstructed child from a `prepared` template as a fresh source. -/
  | adoptChild
  /-- Return a terminal non-active outcome (`blocked`, `aborted`, `childAdopted`) to `idle`. -/
  | resetToIdle
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- A template transaction is already active (`draining` or `prepared`). -/
  | transactionAlreadyActive
  /-- Operation requires an active `draining` transaction. -/
  | notDraining
  /-- Attempted phase index does not match the next sequential phase. -/
  | phaseOutOfOrder
  /-- Operation requires an active `draining` or `prepared` transaction. -/
  | noActiveTransaction
  /-- Adopting a child requires a `prepared` template with all 8 phases acquired. -/
  | notPrepared
  /-- Cannot reset to `idle` while a transaction is active or already idle. -/
  | cannotReset
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .beginPrepare =>
    s.outcome = .idle ∨ s.outcome = .blocked ∨ s.outcome = .aborted ∨ s.outcome = .childAdopted
  | .advancePhase phase =>
    s.outcome = .draining ∧
      s.acquiredPhases.length < TemplatePhase.totalPhases ∧
      phase.index = s.acquiredPhases.length
  | .failAtPhase phase =>
    s.outcome = .draining ∧ phase.index = s.acquiredPhases.length
  | .abortTemplate =>
    s.outcome = .draining ∨ s.outcome = .prepared
  | .adoptChild =>
    s.outcome = .prepared ∧ s.acquiredPhases.length = TemplatePhase.totalPhases
  | .resetToIdle =>
    s.outcome = .blocked ∨ s.outcome = .aborted ∨ s.outcome = .childAdopted

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .beginPrepare =>
    match s.outcome with
    | .idle | .blocked | .aborted | .childAdopted => .ok ()
    | .draining | .prepared => .error .transactionAlreadyActive
  | .advancePhase phase =>
    if s.outcome ≠ .draining then .error .notDraining
    else if s.acquiredPhases.length ≥ TemplatePhase.totalPhases then .error .phaseOutOfOrder
    else if phase.index ≠ s.acquiredPhases.length then .error .phaseOutOfOrder
    else .ok ()
  | .failAtPhase phase =>
    if s.outcome ≠ .draining then .error .notDraining
    else if phase.index ≠ s.acquiredPhases.length then .error .phaseOutOfOrder
    else .ok ()
  | .abortTemplate =>
    match s.outcome with
    | .draining | .prepared => .ok ()
    | _ => .error .noActiveTransaction
  | .adoptChild =>
    if s.outcome = .prepared ∧ s.acquiredPhases.length = TemplatePhase.totalPhases then .ok ()
    else .error .notPrepared
  | .resetToIdle =>
    match s.outcome with
    | .blocked | .aborted | .childAdopted => .ok ()
    | _ => .error .cannotReset

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | beginPrepare =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ho : s.outcome <;> simp [ho] at h ⊢
  | advancePhase phase =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ho : s.outcome <;> simp [ho] at h
    by_cases hge : s.acquiredPhases.length ≥ TemplatePhase.totalPhases
    · simp [hge] at h
    · simp only [hge, ↓reduceIte] at h
      by_cases hi : phase.index = s.acquiredPhases.length
      · exact ⟨rfl, by omega, hi⟩
      · simp [hi] at h
  | failAtPhase phase =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ho : s.outcome <;> simp [ho] at h
    by_cases hi : phase.index = s.acquiredPhases.length
    · exact ⟨rfl, hi⟩
    · simp [hi] at h
  | abortTemplate =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ho : s.outcome <;> simp [ho] at h ⊢
  | adoptChild =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | resetToIdle =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ho : s.outcome <;> simp [ho] at h ⊢

/-- Total transition function of the 8-phase hot-fork template machine. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .beginPrepare =>
    { outcome := .draining
      generation := s.generation + 1
      acquiredPhases := []
      lastUnwindOrder := s.lastUnwindOrder
      leakedResources := s.leakedResources }
  | .advancePhase phase =>
    let nextAcquired := s.acquiredPhases ++ [phase.index]
    let nextOutcome :=
      if nextAcquired.length == TemplatePhase.totalPhases then TemplateOutcome.prepared
      else TemplateOutcome.draining
    { s with
      outcome := nextOutcome
      acquiredPhases := nextAcquired }
  | .failAtPhase _ =>
    if rules.unwindReverseOnFailure then
      { s with
        outcome := .blocked
        acquiredPhases := []
        lastUnwindOrder := s.acquiredPhases.reverse }
    else
      { s with
        outcome := .blocked
        lastUnwindOrder := []
        leakedResources := s.leakedResources + s.acquiredPhases.length }
  | .abortTemplate =>
    if rules.unwindReverseOnFailure then
      { s with
        outcome := .aborted
        acquiredPhases := []
        lastUnwindOrder := s.acquiredPhases.reverse }
    else
      { s with
        outcome := .aborted
        lastUnwindOrder := []
        leakedResources := s.leakedResources + s.acquiredPhases.length }
  | .adoptChild =>
    { s with
      outcome := .childAdopted
      acquiredPhases := []
      lastUnwindOrder := s.acquiredPhases.reverse }
  | .resetToIdle =>
    { s with outcome := .idle }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production hot-fork template step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Strictly descending list predicate (used to verify reverse-order unwind). -/
def StrictlyDescending : List Nat → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => b < a ∧ StrictlyDescending (b :: rest)

/-- Inductive invariant of the 8-phase hot-fork template machine. -/
structure Inv (s : State) : Prop where
  /-- Acquired phase count never exceeds 8. -/
  phasesLeTotal : s.acquiredPhases.length ≤ TemplatePhase.totalPhases
  /-- Acquired phases always form the exact contiguous prefix `0 .. k-1`. -/
  contiguousPrefix : s.acquiredPhases = List.range s.acquiredPhases.length
  /-- Non-active outcomes hold zero acquired resources. -/
  nonActiveEmpty :
    (s.outcome = .idle ∨ s.outcome = .blocked ∨ s.outcome = .aborted ∨
      s.outcome = .childAdopted) → s.acquiredPhases = []
  /-- A `prepared` template holds all 8 phases. -/
  preparedFull : s.outcome = .prepared → s.acquiredPhases.length = TemplatePhase.totalPhases
  /-- Zero leaked resources. -/
  zeroLeaks : s.leakedResources = 0
  /-- Every recorded unwind order is strictly descending (reverse acquisition order). -/
  unwindDescending : StrictlyDescending s.lastUnwindOrder

private theorem reverse_range_strictlyDescending (n : Nat) :
    StrictlyDescending (List.range n).reverse := by
  induction n with
  | zero => trivial
  | succ k ih =>
    rw [List.range_succ, List.reverse_append]
    simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.singleton_append]
    cases k with
    | zero => trivial
    | succ m =>
      rw [List.range_succ, List.reverse_append] at ih ⊢
      simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.singleton_append] at ih ⊢
      exact ⟨Nat.lt_succ_self m, ih⟩

/-! ## Part 5: Safety and reachability theorems -/

/-- The initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  phasesLeTotal := Nat.zero_le _
  contiguousPrefix := rfl
  nonActiveEmpty := fun _ => rfl
  preparedFull := fun h => by cases h
  zeroLeaks := rfl
  unwindDescending := trivial

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | beginPrepare =>
    exact
      { phasesLeTotal := Nat.zero_le _
        contiguousPrefix := rfl
        nonActiveEmpty := fun h => by rcases h with h | h | h | h <;> cases h
        preparedFull := fun h => by cases h
        zeroLeaks := hinv.zeroLeaks
        unwindDescending := hinv.unwindDescending }
  | advancePhase phase =>
    rcases hallow with ⟨_, hlt, hidx⟩
    have hlen : (s.acquiredPhases ++ [phase.index]).length = s.acquiredPhases.length + 1 := by
      simp
    have hpref : s.acquiredPhases ++ [phase.index] = List.range (s.acquiredPhases.length + 1) := by
      rw [hidx, List.range_succ]
      exact congrArg (· ++ [s.acquiredPhases.length]) hinv.contiguousPrefix
    refine
      { phasesLeTotal := by dsimp only [applyWith]; omega
        contiguousPrefix := by dsimp only [applyWith]; rw [hlen]; exact hpref
        nonActiveEmpty := fun h => by
          dsimp only [applyWith] at h
          split at h <;> (rcases h with h | h | h | h <;> cases h)
        preparedFull := fun h => by
          dsimp only [applyWith] at h ⊢
          split at h
          · rename_i heq
            simp only [beq_iff_eq] at heq
            exact heq
          · cases h
        zeroLeaks := hinv.zeroLeaks
        unwindDescending := hinv.unwindDescending }
  | failAtPhase _ =>
    refine
      { phasesLeTotal := Nat.zero_le _
        contiguousPrefix := rfl
        nonActiveEmpty := fun _ => rfl
        preparedFull := fun h => by cases h
        zeroLeaks := hinv.zeroLeaks
        unwindDescending := by
          dsimp only [applyWith]
          rw [hinv.contiguousPrefix]
          exact reverse_range_strictlyDescending s.acquiredPhases.length }
  | abortTemplate =>
    refine
      { phasesLeTotal := Nat.zero_le _
        contiguousPrefix := rfl
        nonActiveEmpty := fun _ => rfl
        preparedFull := fun h => by cases h
        zeroLeaks := hinv.zeroLeaks
        unwindDescending := by
          dsimp only [applyWith]
          rw [hinv.contiguousPrefix]
          exact reverse_range_strictlyDescending s.acquiredPhases.length }
  | adoptChild =>
    refine
      { phasesLeTotal := Nat.zero_le _
        contiguousPrefix := rfl
        nonActiveEmpty := fun _ => rfl
        preparedFull := fun h => by cases h
        zeroLeaks := hinv.zeroLeaks
        unwindDescending := by
          dsimp only [applyWith]
          rw [hinv.contiguousPrefix]
          exact reverse_range_strictlyDescending s.acquiredPhases.length }
  | resetToIdle =>
    have hempty := hinv.nonActiveEmpty (Or.inr hallow)
    exact
      { phasesLeTotal := by dsimp only [applyWith]; rw [hempty]; exact Nat.zero_le _
        contiguousPrefix := by dsimp only [applyWith]; rw [hempty]; rfl
        nonActiveEmpty := fun _ => hempty
        preparedFull := fun h => by cases h
        zeroLeaks := hinv.zeroLeaks
        unwindDescending := hinv.unwindDescending }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star HotFork.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Any failed (`blocked`) or `aborted` template leaves zero leaked resources
and zero acquired phases. -/
theorem failed_template_leaves_zero_leaks {s : State} (r : Star step State.init s)
    (hfail : s.outcome = .blocked ∨ s.outcome = .aborted) :
    s.acquiredPhases = [] ∧ s.leakedResources = 0 := by
  have hinv := Inv.reach r
  have hna : s.outcome = .idle ∨ s.outcome = .blocked ∨ s.outcome = .aborted ∨
      s.outcome = .childAdopted := by
    rcases hfail with hb | ha
    · exact .inr (.inl hb)
    · exact .inr (.inr (.inl ha))
  exact ⟨hinv.nonActiveEmpty hna, hinv.zeroLeaks⟩

/-- Every `prepared` template holds all 8 preparation phases. -/
theorem prepared_has_all_eight_phases {s : State} (r : Star step State.init s)
    (hprep : s.outcome = .prepared) :
    s.acquiredPhases.length = 8 :=
  (Inv.reach r).preparedFull hprep

/-- A fully `prepared` 8-phase template is reachable from `State.init`. -/
theorem can_reach_prepared :
    CanReach step (fun s => s.outcome = .prepared ∧ s.acquiredPhases.length = 8) State.init := by
  let events : List Event :=
    [.beginPrepare,
     .advancePhase .quiescePausedBoundary,
     .advancePhase .quiesceAioAndTimers,
     .advancePhase .quiesceRcu,
     .advancePhase .freezeBlockSnapshots,
     .advancePhase .holdPluginRings,
     .advancePhase .stagePrivateRings,
     .advancePhase .stageChildChannels,
     .advancePhase .sealChildPlan]
  let sf := run apply State.init events
  have hok : machine.replayStrict 0 State.init events = .ok sf := rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-- Failing mid-setup cleanly unwinds all acquired phases in reverse order. -/
theorem can_reach_blocked_clean :
    CanReach step
      (fun s => s.outcome = .blocked ∧ s.acquiredPhases = [] ∧
        s.lastUnwindOrder = [2, 1, 0] ∧ s.leakedResources = 0)
      State.init := by
  let events : List Event :=
    [.beginPrepare,
     .advancePhase .quiescePausedBoundary,
     .advancePhase .quiesceAioAndTimers,
     .advancePhase .quiesceRcu,
     .failAtPhase .freezeBlockSnapshots]
  let sf := run apply State.init events
  have hok : machine.replayStrict 0 State.init events = .ok sf := rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `skipUnwindOnFailure`, failing at phase 3 after acquiring phases
`[0, 1, 2]` enters `blocked` with 3 leaked resources still acquired, violating `Inv`. -/
theorem skipUnwindOnFailure_leaks_resources :
    ∃ s, Star (stepWith skipUnwindOnFailure) State.init s ∧
      s.outcome = .blocked ∧ s.leakedResources = 3 ∧ ¬ Inv s := by
  let events : List Event :=
    [.beginPrepare,
     .advancePhase .quiescePausedBoundary,
     .advancePhase .quiesceAioAndTimers,
     .advancePhase .quiesceRcu,
     .failAtPhase .freezeBlockSnapshots]
  let sf := run (applyWith skipUnwindOnFailure) State.init events
  have hok : (machineWith skipUnwindOnFailure).replayStrict 0 State.init events = .ok sf := rfl
  refine ⟨sf, StepMachine.replayStrict_reaches (machineWith skipUnwindOnFailure) hok, rfl, rfl, ?_⟩
  intro hinv
  have hzero := hinv.zeroLeaks
  simp [sf, events, run, applyWith, skipUnwindOnFailure, State.init, TemplatePhase.index] at hzero

end Crucible.Vm.HotFork
