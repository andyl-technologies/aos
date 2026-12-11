import Crucible.Core.Machine

/-!
# 3-valued `TriggerDeadlineProjection` & `EventuallyObligation` fail-closed expiry

Formal model of Crucible's 3-valued temporal deadline projection
(`certainPass | certainFail | pending`) and `EventuallyObligation`
arm/satisfy/expire lifecycle matching
`crates/crucible/crucible-engine/src/trigger/deadlines.rs` and
`crates/crucible/crucible-engine/src/trigger/assertions/state_machine.rs`.

## Theorems

* `DeadlineProjection.not_involutive`: Kleene 3-valued negation is involutive.
* `DeadlineProjection.and_certainFail_left`, `or_certainPass_left`: absorbing
  laws of 3-valued projection logic.
* `expired_obligation_fails_closed`: advancing virtual time to or past an armed
  obligation's deadline transitions it fail-closed to `.expired` with projection
  `.certainFail`.
* `Inv.reach`: every reachable state keeps any armed obligation strictly before
  its deadline (`currentTicks < deadlineTicks`) and zero missed expirations.
* `can_reach_satisfied`, `can_reach_expired`: reachability of both terminal
  obligation outcomes.
* `ignoreDeadlineExpiry_leaves_obligation_pending`: weakened-rules
  counterexample showing that skipping expiry leaves an overdue obligation
  armed and violates `Inv`.
-/

namespace Crucible.Engine.Trigger.Deadlines

open Crucible

/-! ## Part 1: 3-valued `TriggerDeadlineProjection` -/

/-- Three-valued projection of whether a time-bounded trigger or obligation
can still be satisfied. -/
inductive DeadlineProjection where
  /-- Guaranteed satisfied regardless of future events. -/
  | certainPass
  /-- Guaranteed violated (e.g., deadline passed without satisfaction). -/
  | certainFail
  /-- Outcome remains undecided before the deadline. -/
  | pending
  deriving DecidableEq, Repr

namespace DeadlineProjection

/-- Kleene 3-valued negation. -/
def not : DeadlineProjection → DeadlineProjection
  | .certainPass => .certainFail
  | .certainFail => .certainPass
  | .pending => .pending

/-- Kleene 3-valued conjunction. -/
def and : DeadlineProjection → DeadlineProjection → DeadlineProjection
  | .certainFail, _ => .certainFail
  | _, .certainFail => .certainFail
  | .certainPass, b => b
  | a, .certainPass => a
  | .pending, .pending => .pending

/-- Kleene 3-valued disjunction. -/
def or : DeadlineProjection → DeadlineProjection → DeadlineProjection
  | .certainPass, _ => .certainPass
  | _, .certainPass => .certainPass
  | .certainFail, b => b
  | a, .certainFail => a
  | .pending, .pending => .pending

/-- 3-valued negation is involutive. -/
theorem not_involutive (p : DeadlineProjection) : p.not.not = p := by
  cases p <;> rfl

/-- `certainFail` absorbs left conjunction. -/
theorem and_certainFail_left (p : DeadlineProjection) :
    and .certainFail p = .certainFail := rfl

/-- `certainPass` absorbs left disjunction. -/
theorem or_certainPass_left (p : DeadlineProjection) :
    or .certainPass p = .certainPass := rfl

end DeadlineProjection

/-! ## Part 2: `EventuallyObligation` state machine -/

/-- Lifecycle status of one `EventuallyObligation`. -/
inductive ObligationStatus where
  /-- Not yet armed by a trigger. -/
  | idle
  /-- Trigger fired; waiting for satisfaction strictly before `deadlineTicks`. -/
  | armed
  /-- Satisfied before deadline expiry. -/
  | satisfied
  /-- Deadline reached or passed without satisfaction (fail-closed violation). -/
  | expired
  deriving DecidableEq, Repr

/-- Policy knobs for obligation expiry enforcement. -/
structure Rules where
  /-- Automatically transition armed obligations to `expired` when `deadlineTicks ≤ newTicks`. -/
  failClosedOnExpiry : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that fails to expire overdue obligations on clock advance. -/
def ignoreDeadlineExpiry : Rules := { failClosedOnExpiry := false }

/-- State of one `EventuallyObligation` tracker. -/
structure State where
  /-- Current obligation lifecycle status. -/
  status : ObligationStatus
  /-- Virtual time when the obligation was armed. -/
  triggeredAt : Nat
  /-- Virtual-time deadline for satisfying the obligation. -/
  deadlineTicks : Nat
  /-- Current observed virtual-time clock. -/
  currentTicks : Nat
  /-- Count of overdue ticks ignored without expiring (must be 0). -/
  missedExpirations : Nat
  deriving DecidableEq, Repr

/-- Initial idle obligation state at virtual time 0. -/
def State.init : State where
  status := .idle
  triggeredAt := 0
  deadlineTicks := 0
  currentTicks := 0
  missedExpirations := 0

/-- Projects an obligation state onto 3-valued `DeadlineProjection`. -/
def projectState (s : State) : DeadlineProjection :=
  match s.status with
  | .idle => .pending
  | .satisfied => .certainPass
  | .expired => .certainFail
  | .armed =>
    if s.deadlineTicks ≤ s.currentTicks then .certainFail else .pending

/-- Events on the `EventuallyObligation` state machine. -/
inductive Event where
  /-- Arm the obligation with a strictly positive deadline offset. -/
  | arm (deadlineOffset : Nat)
  /-- Satisfy an armed obligation before its deadline. -/
  | satisfy
  /-- Advance the virtual clock to `newTicks` (`≥ currentTicks`). -/
  | advanceClock (newTicks : Nat)
  deriving DecidableEq, Repr

/-- Structured refusals for obligation transitions. -/
inductive Refusal where
  /-- Obligation is not idle and cannot be re-armed. -/
  | notIdle
  /-- Deadline offset must be strictly positive when arming. -/
  | nonPositiveDeadline
  /-- Obligation is not armed and cannot be satisfied. -/
  | notArmed
  /-- Deadline has already expired; obligation cannot be satisfied late. -/
  | deadlineExpired
  /-- Virtual clock cannot move backward. -/
  | clockRegression
  deriving DecidableEq, Repr

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .arm deadlineOffset => s.status = .idle ∧ 0 < deadlineOffset
  | .satisfy => s.status = .armed ∧ s.currentTicks < s.deadlineTicks
  | .advanceClock newTicks => s.currentTicks ≤ newTicks

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .arm deadlineOffset =>
    if s.status != .idle then .error .notIdle
    else if deadlineOffset == 0 then .error .nonPositiveDeadline
    else .ok ()
  | .satisfy =>
    if s.status != .armed then .error .notArmed
    else if s.deadlineTicks ≤ s.currentTicks then .error .deadlineExpired
    else .ok ()
  | .advanceClock newTicks =>
    if newTicks < s.currentTicks then .error .clockRegression
    else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | arm deadlineOffset =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hs : s.status <;> simp [hs] at h
    cases deadlineOffset with
    | zero => simp at h
    | succ n => exact ⟨rfl, Nat.succ_pos n⟩
  | satisfy =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hs : s.status <;> simp [hs] at h
    exact ⟨rfl, h⟩
  | advanceClock newTicks =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hge; omega

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .arm deadlineOffset =>
    { s with
      status := .armed
      triggeredAt := s.currentTicks
      deadlineTicks := s.currentTicks + deadlineOffset }
  | .satisfy =>
    { s with status := .satisfied }
  | .advanceClock newTicks =>
    if s.status == .armed && s.deadlineTicks ≤ newTicks then
      if rules.failClosedOnExpiry then
        { s with status := .expired, currentTicks := newTicks }
      else
        { s with
          currentTicks := newTicks
          missedExpirations := s.missedExpirations + 1 }
    else
      { s with currentTicks := newTicks }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `EventuallyObligation` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 3: Safety invariant, fail-closed expiry, and reachability -/

/-- Inductive invariant of `EventuallyObligation`. -/
structure Inv (s : State) : Prop where
  /-- Any armed obligation is strictly before its deadline. -/
  armedBeforeDeadline : s.status = .armed → s.currentTicks < s.deadlineTicks
  /-- Zero overdue expirations were missed. -/
  noMissedExpirations : s.missedExpirations = 0

/-- Initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  armedBeforeDeadline := by intro h; cases h
  noMissedExpirations := rfl

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Deadlines.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | arm deadlineOffset =>
    dsimp only [applyWith]
    exact
      { armedBeforeDeadline := by intro _; dsimp only; have := hallow.2; omega
        noMissedExpirations := hinv.noMissedExpirations }
  | satisfy =>
    dsimp only [applyWith]
    exact
      { armedBeforeDeadline := by intro h; cases h
        noMissedExpirations := hinv.noMissedExpirations }
  | advanceClock newTicks =>
    dsimp only [applyWith]
    by_cases hexp : (s.status == .armed && decide (s.deadlineTicks ≤ newTicks)) = true
    · simp only [hexp, ↓reduceIte]
      exact
        { armedBeforeDeadline := by intro h; cases h
          noMissedExpirations := hinv.noMissedExpirations }
    · simp only [hexp, Bool.false_eq_true, ↓reduceIte]
      refine
        { armedBeforeDeadline := ?_
          noMissedExpirations := hinv.noMissedExpirations }
      intro harm
      dsimp only at harm ⊢
      rw [harm] at hexp
      simp only [beq_self_eq_true, Bool.true_and, decide_eq_true_eq] at hexp
      omega

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Deadlines.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Fail-closed expiry: advancing virtual time to or past an armed obligation's
deadline transitions it directly to `.expired` and projects `.certainFail`. -/
theorem expired_obligation_fails_closed (s : State) (newTicks : Nat)
    (harm : s.status = .armed) (hoverdue : s.deadlineTicks ≤ newTicks) :
    (apply s (.advanceClock newTicks)).status = .expired ∧
      projectState (apply s (.advanceClock newTicks)) = .certainFail := by
  unfold apply applyWith
  have hcond : (s.status == .armed && decide (s.deadlineTicks ≤ newTicks)) = true := by
    simp [harm, hoverdue]
  simp [hcond, projectState]

/-- Liveness: an armed obligation can reach `.satisfied` before expiry. -/
theorem can_reach_satisfied :
    CanReach Deadlines.step (fun s => s.status = .satisfied) State.init := by
  let s1 := apply State.init (.arm 100)
  let s2 := apply s1 .satisfy
  have h1 : Deadlines.step State.init s1 := ⟨.arm 100, ⟨rfl, by decide⟩, rfl⟩
  have h2 : Deadlines.step s1 s2 := ⟨.satisfy, ⟨rfl, by decide⟩, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now rfl))

/-- Liveness: an armed obligation reaches `.expired` when the clock reaches its deadline. -/
theorem can_reach_expired :
    CanReach Deadlines.step (fun s => s.status = .expired) State.init := by
  let s1 := apply State.init (.arm 100)
  let s2 := apply s1 (.advanceClock 100)
  have h1 : Deadlines.step State.init s1 := ⟨.arm 100, ⟨rfl, by decide⟩, rfl⟩
  have h2 : Deadlines.step s1 s2 := ⟨.advanceClock 100, Nat.zero_le 100, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now rfl))

/-! ## Part 4: Weakened-rules counterexample -/

/-- Under `ignoreDeadlineExpiry`, advancing virtual time past the deadline leaves
the obligation still `armed` with `currentTicks ≥ deadlineTicks`, violating `Inv`. -/
theorem ignoreDeadlineExpiry_leaves_obligation_pending :
    ∃ s, Star (stepWith ignoreDeadlineExpiry) State.init s ∧
      s.status = .armed ∧ s.deadlineTicks ≤ s.currentTicks ∧ ¬ Inv s := by
  let s0 := State.init
  let s1 := applyWith ignoreDeadlineExpiry s0 (.arm 50)
  let s2 := applyWith ignoreDeadlineExpiry s1 (.advanceClock 75)
  have h1 : stepWith ignoreDeadlineExpiry s0 s1 := ⟨.arm 50, ⟨rfl, by decide⟩, rfl⟩
  have h2 : stepWith ignoreDeadlineExpiry s1 s2 := ⟨.advanceClock 75, Nat.zero_le 75, rfl⟩
  refine ⟨s2, Star.head h1 (Star.single h2), rfl, by decide, ?_⟩
  intro hinv
  have hlt := hinv.armedBeforeDeadline rfl
  simp [s2, s1, s0, applyWith, State.init, ignoreDeadlineExpiry] at hlt

end Crucible.Engine.Trigger.Deadlines
