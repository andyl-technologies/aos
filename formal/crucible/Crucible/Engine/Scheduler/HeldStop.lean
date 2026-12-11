import Crucible.Core.Machine

/-!
# Held host stop & fail-closed poisoning (`HeldHostStop`)

Formal 6-part model of committed guest-stop settlement and continuation
poisoning matching:
* `crates/crucible/crucible-engine/src/scheduler/event_log/backend_loop/held_stop.rs`
  (`HeldHostStopKind`, `HeldHostStopWitness`, `abort_host_stop_settlement`,
  `settle_held_host_stop`, `has_non_checkpointable_host_continuation`)

1. **State & Rules**: `HoldState` (`clear | held | poisoned`), controller
   generation, log offset, resumed/poisoned-resume counters, and `Rules` (with
   weakened `allowResumeWhenPoisoned` knob).
2. **Events & Refusals**: `holdGuestSelectable`, `poisonHold`, `settleStop`,
   `attemptResume`, `teardownWorld`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: zero silent resumes while poisoned
   (`poisonedResumeCount = 0`), and held witnesses always carry current
   `controllerGen`.
5. **Safety & Reachability Theorems**: `Inv.reach`, `poisoned_blocks_resume`,
   `poisoned_blocks_settle`, `poisoned_is_non_checkpointable`,
   `failed_release_with_mutation_poisons`, `can_reach_clear_via_teardown`.
6. **Weakened-Rules Counterexample**: `allowResumeWhenPoisoned_resumes_poisoned_stop`
   proves that disabling fail-closed poisoning lets a poisoned stop silently
   resume execution, violating `Inv`.
-/

namespace Crucible.Engine.Scheduler.HeldStop

open Crucible

/-! ## Part 1: Hold state and rules -/

/-- Policy knobs for `HeldHostStop`. Default rules fail closed once poisoned;
`allowResumeWhenPoisoned` models silently resuming a poisoned stop. -/
structure Rules where
  /-- Fail closed on every resume/settle attempt while poisoned. -/
  failClosedOnPoison : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting resume from a poisoned continuation. -/
def allowResumeWhenPoisoned : Rules := { failClosedOnPoison := false }

/-- Explicit continuation hold state (`held_host_continuation` + `continuation_poisoned`). -/
inductive HoldState where
  /-- No held guest stop; normal scheduling and checkpointing permitted. -/
  | clear
  /-- A committed `GuestSelectable` stop awaits explicit authenticated settlement. -/
  | held (nodeId controllerGen pauseTick offerLogOffset peerCount : Nat)
  /-- Logical settlement failed or mutated prefix; continuation is poisoned until teardown. -/
  | poisoned
  deriving DecidableEq, Repr, BEq

/-- Complete state of the `HeldHostStop` controller. -/
structure State where
  /-- Current hold/poison status. -/
  hold : HoldState
  /-- Monotonic controller generation incremented on whole-world teardown. -/
  controllerGen : Nat
  /-- Authoritative event-log offset. -/
  logOffset : Nat
  /-- Count of clean resumes executed. -/
  resumedCount : Nat
  /-- Count of illegal silent resumes executed while poisoned (must remain 0). -/
  poisonedResumeCount : Nat
  deriving DecidableEq, Repr

/-- Initial clean host-stop controller state. -/
def State.init : State where
  hold := .clear
  controllerGen := 1
  logOffset := 0
  resumedCount := 0
  poisonedResumeCount := 0

/-- Matches `has_non_checkpointable_host_continuation`: only `clear` or a clean
zero-peer `GuestSelectable` hold is checkpointable; poisoned holds and holds
with unpublished peers are never checkpointable. -/
def State.isCheckpointable (s : State) : Bool :=
  match s.hold with
  | .clear => true
  | .held _ _ _ _ peerCount => peerCount == 0
  | .poisoned => false

/-! ## Part 2: Events and refusals -/

/-- Events on the `HeldHostStop` controller. -/
inductive Event where
  /-- Commit a `GuestSelectable` stop holding `peerCount` peers. -/
  | holdGuestSelectable (nodeId pauseTick peerCount : Nat)
  /-- Explicitly poison the continuation (`abort_host_stop_settlement`). -/
  | poisonHold
  /-- Attempt authenticated settlement (`settle_held_host_stop`). -/
  | settleStop (nodeId witnessGen offerOffset : Nat) (releaseOk prefixMutated : Bool)
  /-- Attempt to resume normal scheduler PICK/RUN execution. -/
  | attemptResume
  /-- Explicit whole-world teardown (the ONLY valid exit from `poisoned`). -/
  | teardownWorld
  deriving DecidableEq, Repr

/-- Structured refusal reasons matching `HeldHostStop` boundary violations. -/
inductive Refusal where
  /-- Continuation is poisoned and cannot settle, resume, or checkpoint. -/
  | continuationPoisoned
  /-- An unsettled guest stop is already held. -/
  | unsettledHold
  /-- No committed guest stop is currently held. -/
  | noHeldStop
  /-- Presented witness does not match the held node, controller generation, or offer offset. -/
  | staleWitness
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .holdGuestSelectable _ _ _ =>
    s.hold = .clear
  | .poisonHold =>
    True
  | .settleStop nodeId witnessGen offerOffset _ _ =>
    ∃ pauseTick peerCount,
      s.hold = .held nodeId witnessGen pauseTick offerOffset peerCount ∧
      witnessGen = s.controllerGen ∧
      offerOffset = s.logOffset
  | .attemptResume =>
    s.hold = .clear ∨ (rules.failClosedOnPoison = false ∧ s.hold = .poisoned)
  | .teardownWorld =>
    True

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .holdGuestSelectable _ _ _ =>
    match s.hold with
    | .clear => .ok ()
    | .held _ _ _ _ _ => .error .unsettledHold
    | .poisoned => .error .continuationPoisoned
  | .poisonHold => .ok ()
  | .settleStop nodeId witnessGen offerOffset _ _ =>
    match s.hold with
    | .poisoned => .error .continuationPoisoned
    | .clear => .error .noHeldStop
    | .held hNode hGen _ hOff _ =>
      if hNode == nodeId && hGen == witnessGen && witnessGen == s.controllerGen &&
          hOff == offerOffset && offerOffset == s.logOffset then
        .ok ()
      else
        .error .staleWitness
  | .attemptResume =>
    match s.hold with
    | .clear => .ok ()
    | .held _ _ _ _ _ => .error .unsettledHold
    | .poisoned =>
      if rules.failClosedOnPoison then .error .continuationPoisoned
      else .ok ()
  | .teardownWorld => .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | holdGuestSelectable nodeId pauseTick peerCount =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hh : s.hold <;> simp [hh] at h ⊢
  | poisonHold => trivial
  | settleStop nodeId witnessGen offerOffset releaseOk prefixMutated =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hh : s.hold with
    | poisoned => simp [hh] at h
    | clear => simp [hh] at h
    | held hNode hGen hPause hOff hPeers =>
      simp only [hh] at h
      split at h
      · rename_i hcond
        simp only [Bool.and_eq_true, beq_iff_eq] at hcond
        rcases hcond with ⟨⟨⟨⟨hn, hg1⟩, hg2⟩, ho1⟩, ho2⟩
        subst hn; subst hg1; subst ho1
        exact ⟨hPause, hPeers, rfl, hg2, ho2⟩
      · cases h
  | attemptResume =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hh : s.hold with
    | clear => exact .inl rfl
    | held _ _ _ _ _ => simp [hh] at h
    | poisoned =>
      simp only [hh] at h
      split at h
      · cases h
      · rename_i hnf
        have hfalse : rules.failClosedOnPoison = false := by
          cases hf : rules.failClosedOnPoison <;> simp_all
        exact .inr ⟨hfalse, rfl⟩
  | teardownWorld => trivial

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .holdGuestSelectable nodeId pauseTick peerCount =>
    { s with hold := .held nodeId s.controllerGen pauseTick s.logOffset peerCount }
  | .poisonHold =>
    { s with hold := .poisoned }
  | .settleStop _ _ _ releaseOk prefixMutated =>
    if releaseOk then
      { s with
        hold := .clear
        logOffset := s.logOffset + 1
        resumedCount := s.resumedCount + 1 }
    else if prefixMutated then
      -- Matches `held_stop.rs`: failed release after prefix mutation poisons continuation.
      { s with hold := .poisoned }
    else
      -- Failed release without prefix mutation retains all held evidence safely.
      s
  | .attemptResume =>
    match s.hold with
    | .clear => { s with resumedCount := s.resumedCount + 1 }
    | .poisoned =>
      -- Buggy weakened path: silently resumes a poisoned stop.
      { s with
        hold := .clear
        resumedCount := s.resumedCount + 1
        poisonedResumeCount := s.poisonedResumeCount + 1 }
    | .held _ _ _ _ _ => s
  | .teardownWorld =>
    { s with
      hold := .clear
      controllerGen := s.controllerGen + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `HeldHostStop` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant proving fail-closed poisoning. -/
structure Inv (s : State) : Prop where
  /-- Zero silent resumes were ever executed from a poisoned stop. -/
  neverResumedWhilePoisoned : s.poisonedResumeCount = 0
  /-- Any held witness carries the live controller generation and log offset. -/
  heldWitnessCurrent :
    ∀ nid gen pt off pc, s.hold = .held nid gen pt off pc →
      gen = s.controllerGen ∧ off = s.logOffset

/-! ## Part 5: Safety and reachability theorems -/

/-- Initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  neverResumedWhilePoisoned := rfl
  heldWitnessCurrent := by intro _ _ _ _ _ h; cases h

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : HeldStop.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | holdGuestSelectable nodeId pauseTick peerCount =>
    refine
      { neverResumedWhilePoisoned := hinv.neverResumedWhilePoisoned
        heldWitnessCurrent := ?_ }
    intro nid gen pt off pc hh
    dsimp only [applyWith] at hh
    cases hh
    exact ⟨rfl, rfl⟩
  | poisonHold =>
    exact
      { neverResumedWhilePoisoned := hinv.neverResumedWhilePoisoned
        heldWitnessCurrent := by intro _ _ _ _ _ hh; cases hh }
  | settleStop nodeId witnessGen offerOffset releaseOk prefixMutated =>
    by_cases hok : releaseOk = true
    · simp only [applyWith, hok, ↓reduceIte]
      exact
        { neverResumedWhilePoisoned := hinv.neverResumedWhilePoisoned
          heldWitnessCurrent := by intro _ _ _ _ _ hh; cases hh }
    · by_cases hmut : prefixMutated = true
      · simp only [applyWith, hok, hmut, ↓reduceIte]
        exact
          { neverResumedWhilePoisoned := hinv.neverResumedWhilePoisoned
            heldWitnessCurrent := by intro _ _ _ _ _ hh; cases hh }
      · simp only [applyWith, hok, hmut]
        exact hinv
  | attemptResume =>
    rcases hallow with hclear | ⟨hfalse, _⟩
    · simp only [applyWith, hclear]
      exact
        { neverResumedWhilePoisoned := hinv.neverResumedWhilePoisoned
          heldWitnessCurrent := by intro _ _ _ _ _ hh; cases hh }
    · cases hfalse
  | teardownWorld =>
    exact
      { neverResumedWhilePoisoned := hinv.neverResumedWhilePoisoned
        heldWitnessCurrent := by intro _ _ _ _ _ hh; cases hh }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star HeldStop.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- A poisoned stop always blocks silent resume with `.continuationPoisoned`. -/
theorem poisoned_blocks_resume (s : State) (hp : s.hold = .poisoned) :
    machine.check s .attemptResume = .error .continuationPoisoned := by
  simp [machine, machineWith, checkWith, hp]

/-- A poisoned stop always blocks settlement with `.continuationPoisoned`. -/
theorem poisoned_blocks_settle (s : State) (hp : s.hold = .poisoned)
    (nid gen off : Nat) (ok prefixMut : Bool) :
    machine.check s (.settleStop nid gen off ok prefixMut) = .error .continuationPoisoned := by
  simp [machine, machineWith, checkWith, hp]

/-- A poisoned stop is never checkpointable. -/
theorem poisoned_is_non_checkpointable (s : State) (hp : s.hold = .poisoned) :
    s.isCheckpointable = false := by
  simp [State.isCheckpointable, hp]

/-- A failed release that mutated the prefix poisons the continuation. -/
theorem failed_release_with_mutation_poisons (s : State) (nid gen off : Nat) :
    (apply s (.settleStop nid gen off false true)).hold = .poisoned := rfl

/-- Liveness: explicit whole-world teardown can always clear any state (including poisoned). -/
theorem can_reach_clear_via_teardown (s : State) :
    CanReach HeldStop.step (fun t => t.hold = .clear) s := by
  let s1 := apply s .teardownWorld
  have h1 : HeldStop.step s s1 := ⟨.teardownWorld, trivial, rfl⟩
  exact CanReach.after h1 (CanReach.now rfl)

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `allowResumeWhenPoisoned`, a poisoned stop can silently resume
execution, incrementing `poisonedResumeCount` and violating `Inv`. -/
theorem allowResumeWhenPoisoned_resumes_poisoned_stop :
    ∃ s, Star (stepWith allowResumeWhenPoisoned) State.init s ∧ ¬ Inv s := by
  let s1 := applyWith allowResumeWhenPoisoned State.init .poisonHold
  let s2 := applyWith allowResumeWhenPoisoned s1 .attemptResume
  have h1 : stepWith allowResumeWhenPoisoned State.init s1 := ⟨.poisonHold, trivial, rfl⟩
  have h2 : stepWith allowResumeWhenPoisoned s1 s2 :=
    ⟨.attemptResume, .inr ⟨rfl, rfl⟩, rfl⟩
  refine ⟨s2, Star.head h1 (Star.single h2), ?_⟩
  intro hinv
  have hzero := hinv.neverResumedWhilePoisoned
  simp [s2, s1, applyWith, State.init] at hzero

end Crucible.Engine.Scheduler.HeldStop
