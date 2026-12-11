import Crucible.Core.Machine

/-!
# Scheduler conservative horizon & control response bound

Formal model of `SchedulerIcountRounding::ConservativeFloor` and
`SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1` matching:
* `crates/crucible/crucible-engine/src/scheduler/liveness.rs`
* `crates/crucible/crucible-engine/src/scheduler/single_scheduler_drive/horizon.rs`
* `crates/crucible/crucible-engine/src/scheduler/single_scheduler_drive/run_plan.rs`
* `crates/crucible/crucible-engine/src/scheduler/topology.rs`

## Theorems

* `conservativeFloor_le_target`: `logicalTime m (counterForTimeFloor m t) ≤ t`.
* `conservativeFloor_ceiling_safe`: under `ConservativeFloor`, the published
  virtual-time ceiling never overshoots `minPendingDelivery`.
* `restrictedWith_conservative_absorbs_left` / `_right`: combining any rounding
  mode with `ConservativeFloor` always yields `ConservativeFloor`.
* `control_response_bound_is_one`: `SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1`.
* `Inv.reach`: reachable scheduler horizon states always keep
  `publishedCeiling ≤ minPendingDelivery` and control response latency `≤ 1`.
* `exactCeil_can_overshoot_pending_delivery`: weakened-rules counterexample
  showing `ExactCeil` overshoots a non-aligned pending delivery deadline.
-/

namespace Crucible.Engine.Scheduler.Horizon

open Crucible

/-! ## Part 1: Rounding modes, time mapping, and constants -/

/-- Maximum quantum lag permitted between queueing a control operation and
applying it at an authoritative scheduler boundary
(`SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1`). -/
def SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA : Nat := 1

/-- Icount projection rounding policy (`SchedulerIcountRounding`). -/
inductive IcountRounding where
  /-- Floor division: guarantees `projected_target_time ≤ target_time`. -/
  | conservativeFloor
  /-- Ceiling division: allowed only when no cross-node/trigger boundary caps the step. -/
  | exactCeil
  deriving DecidableEq, Repr, BEq

namespace IcountRounding

/-- Combines two rounding requirements (`SchedulerIcountRounding::restricted_with`). -/
def restrictedWith : IcountRounding → IcountRounding → IcountRounding
  | .exactCeil, .exactCeil => .exactCeil
  | _, _ => .conservativeFloor

/-- `ConservativeFloor` absorbs on the left. -/
theorem restrictedWith_conservative_absorbs_left (r : IcountRounding) :
    restrictedWith .conservativeFloor r = .conservativeFloor := by
  cases r <;> rfl

/-- `ConservativeFloor` absorbs on the right. -/
theorem restrictedWith_conservative_absorbs_right (r : IcountRounding) :
    restrictedWith r .conservativeFloor = .conservativeFloor := by
  cases r <;> rfl

end IcountRounding

/-- Linear virtual-time mapping for one node (`ticksPerCounter > 0`, e.g. 50 ps/inst). -/
structure TimeMapping where
  /-- Picoseconds (or ticks) per retired instruction counter tick. -/
  ticksPerCounter : Nat
  /-- Scale is strictly positive. -/
  ticksPerCounterPos : 0 < ticksPerCounter
  deriving DecidableEq, Repr

/-- Default instruction-count mapping (`50` picoseconds per instruction). -/
def defaultTimeMapping : TimeMapping where
  ticksPerCounter := 50
  ticksPerCounterPos := by decide

/-- Logical virtual time at counter `c`. -/
def logicalTime (m : TimeMapping) (c : Nat) : Nat :=
  c * m.ticksPerCounter

/-- Floor counter projection (`counter_for_logical_time_floor`). -/
def counterForTimeFloor (m : TimeMapping) (targetTime : Nat) : Nat :=
  targetTime / m.ticksPerCounter

/-- Ceiling counter projection (`counter_for_logical_time_ceil`). -/
def counterForTimeCeil (m : TimeMapping) (targetTime : Nat) : Nat :=
  (targetTime + m.ticksPerCounter - 1) / m.ticksPerCounter

/-- Projects a target virtual time under `rounding`. -/
def projectCounter (m : TimeMapping) (rounding : IcountRounding) (targetTime : Nat) : Nat :=
  match rounding with
  | .conservativeFloor => counterForTimeFloor m targetTime
  | .exactCeil => counterForTimeCeil m targetTime

/-- Published virtual-time ceiling resulting from `projectCounter`. -/
def publishedCeilingTime (m : TimeMapping) (rounding : IcountRounding) (targetTime : Nat) : Nat :=
  logicalTime m (projectCounter m rounding targetTime)

/-- Floor projection never overshoots its target time. -/
theorem conservativeFloor_le_target (m : TimeMapping) (targetTime : Nat) :
    logicalTime m (counterForTimeFloor m targetTime) ≤ targetTime := by
  unfold logicalTime counterForTimeFloor
  rw [Nat.mul_comm]
  exact Nat.mul_div_le targetTime m.ticksPerCounter

/-- `ConservativeFloor` guarantees `publishedCeilingTime ≤ minPendingDelivery`. -/
theorem conservativeFloor_ceiling_safe (m : TimeMapping) (minPendingDelivery : Nat) :
    publishedCeilingTime m .conservativeFloor minPendingDelivery ≤ minPendingDelivery :=
  conservativeFloor_le_target m minPendingDelivery

/-- `SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA` equals `1`. -/
theorem control_response_bound_is_one : SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1 := rfl

/-! ## Part 2: Horizon & control-response step machine -/

/-- Policy knobs for horizon publication. Default rules require
`ConservativeFloor` whenever a pending delivery caps the window;
`allowExactCeilOnPending` weakens that guard. -/
structure Rules where
  /-- Require `ConservativeFloor` whenever a pending delivery bounds the window. -/
  requireConservativeFloor : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting `ExactCeil` against pending delivery deadlines. -/
def allowExactCeilOnPending : Rules := { requireConservativeFloor := false }

/-- State of the scheduler's horizon & control-response boundary tracker. -/
structure State where
  /-- Node virtual-time scale (ticks per instruction counter). -/
  ticksPerCounter : Nat
  /-- Current authoritative scheduler quantum index. -/
  currentQuantum : Nat
  /-- Earliest pending cross-node delivery or trigger deadline. -/
  minPendingDelivery : Nat
  /-- Most recently published virtual-time ceiling. -/
  publishedCeiling : Nat
  /-- Quantum at which a pending control op was queued (`none` if none queued). -/
  pendingControlQueuedAt : Option Nat
  /-- Maximum observed control application lag in quanta. -/
  maxObservedControlLag : Nat
  deriving DecidableEq, Repr

/-- Initial horizon state at quantum 0 with given scale (`ticksPerCounter > 0`). -/
def State.init (ticksPerCounter : Nat := 50) (minPendingDelivery : Nat := 1000) : State where
  ticksPerCounter := ticksPerCounter
  currentQuantum := 0
  minPendingDelivery := minPendingDelivery
  publishedCeiling := 0
  pendingControlQueuedAt := none
  maxObservedControlLag := 0

/-- Events on the horizon & control-response boundary machine. -/
inductive Event where
  /-- Publish a ceiling computed from `minPendingDelivery` using `rounding`. -/
  | publishCeiling (rounding : IcountRounding)
  /-- Update the earliest pending delivery deadline (must be ≥ current publishedCeiling). -/
  | updateMinPending (newMinPending : Nat)
  /-- Enqueue a control operation at `currentQuantum`. -/
  | queueControl
  /-- Apply the pending control operation at the next boundary. -/
  | applyControl
  /-- Advance to the next quantum (forbidden if a control op would exceed the 1-quantum bound). -/
  | advanceQuantum
  deriving DecidableEq, Repr

/-- Structured refusals for horizon & control-response checks. -/
inductive Refusal where
  /-- Time-mapping scale must be strictly positive. -/
  | invalidScale
  /-- `ExactCeil` is forbidden against a pending delivery bound under production rules. -/
  | unsafeCeilingRounding
  /-- New pending delivery cannot fall behind an already-published ceiling. -/
  | pendingBehindCeiling
  /-- A control operation is already queued. -/
  | controlAlreadyQueued
  /-- No control operation is queued to apply. -/
  | noControlQueued
  /-- Advancing another quantum without applying a queued control op violates the 1-quantum bound. -/
  | controlResponseBoundExceeded
  deriving DecidableEq, Repr, BEq

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .publishCeiling rounding =>
    0 < s.ticksPerCounter ∧
      (rules.requireConservativeFloor = false ∨ rounding = .conservativeFloor)
  | .updateMinPending newMinPending =>
    s.publishedCeiling ≤ newMinPending
  | .queueControl =>
    s.pendingControlQueuedAt = none
  | .applyControl =>
    ∃ q, s.pendingControlQueuedAt = some q ∧
      q ≤ s.currentQuantum ∧
      s.currentQuantum - q ≤ SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA
  | .advanceQuantum =>
    match s.pendingControlQueuedAt with
    | none => True
    | some q => s.currentQuantum + 1 - q ≤ SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .publishCeiling rounding =>
    if s.ticksPerCounter = 0 then .error .invalidScale
    else if rules.requireConservativeFloor && rounding != .conservativeFloor then
      .error .unsafeCeilingRounding
    else
      .ok ()
  | .updateMinPending newMinPending =>
    if newMinPending < s.publishedCeiling then .error .pendingBehindCeiling
    else .ok ()
  | .queueControl =>
    if s.pendingControlQueuedAt.isSome then .error .controlAlreadyQueued
    else .ok ()
  | .applyControl =>
    match s.pendingControlQueuedAt with
    | none => .error .noControlQueued
    | some q =>
      if q ≤ s.currentQuantum && s.currentQuantum - q ≤ SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA then
        .ok ()
      else
        .error .controlResponseBoundExceeded
  | .advanceQuantum =>
    match s.pendingControlQueuedAt with
    | none => .ok ()
    | some q =>
      if s.currentQuantum + 1 - q ≤ SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA then .ok ()
      else .error .controlResponseBoundExceeded

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | publishCeiling rounding =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hpos
      split at h
      · cases h
      · rename_i hcond
        refine ⟨by omega, ?_⟩
        cases hr : rules.requireConservativeFloor with
        | false => exact .inl rfl
        | true =>
          cases rounding with
          | conservativeFloor => exact .inr rfl
          | exactCeil =>
            exfalso
            have hne : (IcountRounding.exactCeil != IcountRounding.conservativeFloor) = true := rfl
            simp [hr, hne] at hcond
  | updateMinPending newMinPending =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hge; omega
  | queueControl =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hq : s.pendingControlQueuedAt with
    | none => rfl
    | some q => simp [hq] at h
  | applyControl =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hq : s.pendingControlQueuedAt with
    | none => simp [hq] at h
    | some q =>
      simp only [hq] at h
      split at h
      · rename_i hok
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
        exact ⟨q, rfl, hok.1, hok.2⟩
      · cases h
  | advanceQuantum =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hq : s.pendingControlQueuedAt with
    | none => trivial
    | some q =>
      simp only [hq] at h
      split at h
      · assumption
      · cases h

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .publishCeiling rounding =>
    let counter :=
      match rounding with
      | .conservativeFloor => s.minPendingDelivery / s.ticksPerCounter
      | .exactCeil => (s.minPendingDelivery + s.ticksPerCounter - 1) / s.ticksPerCounter
    { s with publishedCeiling := counter * s.ticksPerCounter }
  | .updateMinPending newMinPending =>
    { s with minPendingDelivery := newMinPending }
  | .queueControl =>
    { s with pendingControlQueuedAt := some s.currentQuantum }
  | .applyControl =>
    let lag :=
      match s.pendingControlQueuedAt with
      | some q => s.currentQuantum - q
      | none => 0
    { s with
      pendingControlQueuedAt := none
      maxObservedControlLag := max s.maxObservedControlLag lag }
  | .advanceQuantum =>
    { s with currentQuantum := s.currentQuantum + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production horizon step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 3: Inductive invariant & safety theorems -/

/-- Inductive invariant of the scheduler horizon & control response tracker. -/
structure Inv (s : State) : Prop where
  /-- Time-mapping scale is positive. -/
  scalePos : 0 < s.ticksPerCounter
  /-- Published ceiling never overshoots the earliest pending delivery. -/
  ceilingSafe : s.publishedCeiling ≤ s.minPendingDelivery
  /-- Any queued control operation is within `SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1`. -/
  queuedWithinBound :
    ∀ q, s.pendingControlQueuedAt = some q →
      q ≤ s.currentQuantum ∧ s.currentQuantum - q ≤ SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA
  /-- Every applied control operation met the 1-quantum response bound. -/
  maxLagWithinBound : s.maxObservedControlLag ≤ SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA

/-- Initial state with positive scale satisfies `Inv`. -/
theorem Inv.init {scale minPending : Nat} (hpos : 0 < scale) :
    Inv (State.init scale minPending) where
  scalePos := hpos
  ceilingSafe := Nat.zero_le _
  queuedWithinBound := by intro q hq; cases hq
  maxLagWithinBound := by dsimp [State.init, SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA]; omega

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Horizon.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | publishCeiling rounding =>
    rcases hallow with ⟨hpos, hrule⟩
    have hfloor : rounding = .conservativeFloor := by
      rcases hrule with hfalse | heq
      · cases hfalse
      · exact heq
    subst hfloor
    refine
      { scalePos := hinv.scalePos
        ceilingSafe := by
          dsimp only [applyWith]
          rw [Nat.mul_comm]
          exact Nat.mul_div_le s.minPendingDelivery s.ticksPerCounter
        queuedWithinBound := hinv.queuedWithinBound
        maxLagWithinBound := hinv.maxLagWithinBound }
  | updateMinPending newMinPending =>
    exact
      { scalePos := hinv.scalePos
        ceilingSafe := hallow
        queuedWithinBound := hinv.queuedWithinBound
        maxLagWithinBound := hinv.maxLagWithinBound }
  | queueControl =>
    exact
      { scalePos := hinv.scalePos
        ceilingSafe := hinv.ceilingSafe
        queuedWithinBound := by
          intro q hq
          dsimp only [applyWith] at hq ⊢
          cases hq
          exact ⟨Nat.le_refl _, by dsimp [SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA]; omega⟩
        maxLagWithinBound := hinv.maxLagWithinBound }
  | applyControl =>
    rcases hallow with ⟨q, hq, hle, hbound⟩
    refine
      { scalePos := hinv.scalePos
        ceilingSafe := hinv.ceilingSafe
        queuedWithinBound := by intro q' hq'; cases hq'
        maxLagWithinBound := by
          dsimp only [applyWith]
          rw [hq]
          dsimp only
          have hm := hinv.maxLagWithinBound
          omega }
  | advanceQuantum =>
    refine
      { scalePos := hinv.scalePos
        ceilingSafe := hinv.ceilingSafe
        queuedWithinBound := ?_
        maxLagWithinBound := hinv.maxLagWithinBound }
    intro q hq
    dsimp only [applyWith] at hq ⊢
    dsimp only [AllowedWith] at hallow
    have hprev := hinv.queuedWithinBound q hq
    rw [hq] at hallow
    exact ⟨by omega, hallow⟩

/-- Every state reachable from `State.init scale minPending` satisfies `Inv`. -/
theorem Inv.reach {scale minPending : Nat} (hpos : 0 < scale) {s : State}
    (r : Star Horizon.step (State.init scale minPending) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init hpos)

/-- Every reachable state satisfies `publishedCeiling ≤ minPendingDelivery`. -/
theorem published_ceiling_le_min_pending {scale minPending : Nat} (hpos : 0 < scale) {s : State}
    (r : Star Horizon.step (State.init scale minPending) s) :
    s.publishedCeiling ≤ s.minPendingDelivery :=
  (Inv.reach hpos r).ceilingSafe

/-- Liveness: any queued control operation can be applied cleanly within the 1-quantum bound. -/
theorem can_reach_control_applied {scale minPending : Nat} (hpos : 0 < scale) {s : State}
    (r : Star Horizon.step (State.init scale minPending) s) :
    CanReach Horizon.step (fun t => t.pendingControlQueuedAt = none) s := by
  have hinv := Inv.reach hpos r
  cases hq : s.pendingControlQueuedAt with
  | none => exact CanReach.now hq
  | some q =>
    have ⟨hle, hbound⟩ := hinv.queuedWithinBound q hq
    let s1 := apply s .applyControl
    have h1 : Horizon.step s s1 := ⟨.applyControl, ⟨q, hq, hle, hbound⟩, rfl⟩
    exact CanReach.after h1 (CanReach.now rfl)

/-! ## Part 4: Weakened-rules counterexample -/

/-- Under `allowExactCeilOnPending`, publishing with `ExactCeil` on scale 50
and pending delivery deadline 75 publishes `publishedCeiling = 100 > 75`,
overshooting the earliest pending delivery and violating `Inv.ceilingSafe`. -/
theorem exactCeil_can_overshoot_pending_delivery :
    ∃ s, Star (stepWith allowExactCeilOnPending) (State.init 50 75) s ∧
      s.minPendingDelivery < s.publishedCeiling ∧ ¬ Inv s := by
  let s0 := State.init 50 75
  let s1 := applyWith allowExactCeilOnPending s0 (.publishCeiling .exactCeil)
  have h1 : stepWith allowExactCeilOnPending s0 s1 :=
    ⟨.publishCeiling .exactCeil, ⟨by decide, .inl rfl⟩, rfl⟩
  refine ⟨s1, Star.single h1, by decide, ?_⟩
  intro hinv
  have hle := hinv.ceilingSafe
  simp [s1, s0, applyWith, State.init] at hle

end Crucible.Engine.Scheduler.Horizon
