import Crucible.Core.Machine

/-!
# Dynamic network topology, monotonic `TopologyEpoch`, and route-valid frame queueing

Formal model of dynamic scheduler topology transitions and route-validated frame
queueing matching `crates/crucible/crucible-engine/src/scheduler/topology.rs`.

## Theorems

* `epoch_monotonic`: every production step preserves `s.epoch ≤ t.epoch`.
* `epoch_monotonic_star`: `TopologyEpoch` is monotonic across arbitrary runs.
* `Inv.reach`: every reachable topology state keeps all up-routes at strictly
  positive minimum latency, all queued frames stamped at or before `s.epoch`,
  and zero frames queued onto invalid/down routes.
* `can_reach_epoch`: from any reachable state at epoch `e`, any target epoch
  `target ≥ e` is reachable.
* `allowEpochRegression_breaks_monotonicity`: weakened-rules counterexample
  showing that dropping the strict epoch-advance guard allows epoch regression.
* `allowInvalidRouteQueue_queues_on_down_link`: weakened-rules counterexample
  showing that dropping the route-validity guard queues a frame onto a down
  or nonexistent route.
-/

namespace Crucible.Engine.Topology

open Crucible

/-! ## Part 1: Types and policy rules -/

/-- One directed link route in the effective topology graph. -/
structure Route where
  /-- Source node identifier. -/
  src : Nat
  /-- Destination node identifier. -/
  dst : Nat
  /-- Minimum one-way propagation latency in ticks (must be > 0 when up). -/
  minLatency : Nat
  /-- Whether this route is operationally up. -/
  up : Bool
  deriving DecidableEq, Repr, BEq

/-- One frame queued onto a topology route. -/
structure QueuedFrame where
  /-- Source node identifier. -/
  src : Nat
  /-- Destination node identifier. -/
  dst : Nat
  /-- `TopologyEpoch` active when the frame was queued. -/
  epoch : Nat
  /-- Scheduled delivery tick (`sendTick + minLatency`). -/
  deliverAt : Nat
  /-- Monotonic frame sequence number. -/
  seq : Nat
  deriving DecidableEq, Repr, BEq

/-- Policy knobs for topology transitions and route-checked frame queueing. -/
structure Rules where
  /-- Require strictly monotonic `TopologyEpoch` advances (`s.epoch < newEpoch`). -/
  requireMonotonicEpoch : Bool := true
  /-- Require an active (`up = true`, `minLatency > 0`) route before queueing a frame. -/
  requireValidRouteForQueue : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting `TopologyEpoch` regression. -/
def allowEpochRegression : Rules := { requireMonotonicEpoch := false }

/-- Weakened rule set permitting frames to be queued onto down or absent routes. -/
def allowInvalidRouteQueue : Rules := { requireValidRouteForQueue := false }

/-- Looks up a route matching `(src, dst)`. -/
def findRoute (routes : List Route) (src dst : Nat) : Option Route :=
  routes.find? (fun r => r.src == src && r.dst == dst)

/-- Replaces or inserts a route for `(r.src, r.dst)`. -/
def upsertRoute (routes : List Route) (r : Route) : List Route :=
  match routes with
  | [] => [r]
  | head :: tail =>
    if head.src == r.src && head.dst == r.dst then
      r :: tail
    else
      head :: upsertRoute tail r

/-- Every element in `upsertRoute routes r` is either `r` or already in `routes`. -/
theorem mem_upsertRoute {routes : List Route} {r x : Route}
    (h : x ∈ upsertRoute routes r) : x = r ∨ x ∈ routes := by
  induction routes with
  | nil =>
    simp only [upsertRoute, List.mem_singleton] at h
    exact .inl h
  | cons head tail ih =>
    simp only [upsertRoute] at h
    split at h
    · rcases List.mem_cons.mp h with rfl | hmem
      · exact .inl rfl
      · exact .inr (List.mem_cons_of_mem head hmem)
    · rcases List.mem_cons.mp h with rfl | hmem
      · exact .inr List.mem_cons_self
      · rcases ih hmem with rfl | htail
        · exact .inl rfl
        · exact .inr (List.mem_cons_of_mem head htail)

/-- If `findRoute routes src dst = some r`, then `r ∈ routes`. -/
theorem findRoute_mem {routes : List Route} {src dst : Nat} {r : Route}
    (h : findRoute routes src dst = some r) : r ∈ routes := by
  exact List.mem_of_find?_eq_some h

/-! ## Part 2: Topology step machine -/

/-- State of the dynamic topology and frame queue tracker. -/
structure State where
  /-- Current `TopologyEpoch` (monotonically non-decreasing). -/
  epoch : Nat
  /-- Highest `TopologyEpoch` ever observed (detects epoch regression under weakened rules). -/
  maxObservedEpoch : Nat
  /-- Effective directed routes in the topology graph. -/
  routes : List Route
  /-- Frames currently queued for delivery. -/
  queuedFrames : List QueuedFrame
  /-- Next monotonic frame sequence number. -/
  nextSeq : Nat
  /-- Count of frames queued onto down or absent routes (0 under production rules). -/
  invalidRouteQueues : Nat
  deriving DecidableEq, Repr

/-- Initial topology state at epoch 0 with no routes or queued frames. -/
def State.init : State where
  epoch := 0
  maxObservedEpoch := 0
  routes := []
  queuedFrames := []
  nextSeq := 0
  invalidRouteQueues := 0

/-- Events on the topology state machine. -/
inductive Event where
  /-- Advance `TopologyEpoch` explicitly to `newEpoch`. -/
  | advanceEpoch (newEpoch : Nat)
  /-- Update or insert a directed route (advances `TopologyEpoch` by 1). -/
  | setRoute (src dst minLatency : Nat) (up : Bool)
  /-- Queue a frame from `src` to `dst` sent at `sendTick`. -/
  | queueFrame (src dst sendTick : Nat)
  /-- Deliver (dequeue) the head queued frame. -/
  | deliverNext
  deriving DecidableEq, Repr

/-- Structured refusals for topology operations. -/
inductive Refusal where
  /-- Target epoch does not strictly exceed the current `TopologyEpoch`. -/
  | epochNotMonotonic
  /-- An operationally up route must have strictly positive minimum latency. -/
  | zeroLatencyRoute
  /-- No operationally up route exists between `src` and `dst`. -/
  | invalidRoute
  /-- No queued frame is available to deliver. -/
  | queueEmpty
  deriving DecidableEq, Repr, BEq

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .advanceEpoch newEpoch =>
    rules.requireMonotonicEpoch = false ∨ s.epoch < newEpoch
  | .setRoute _ _ minLatency up =>
    up = false ∨ 0 < minLatency
  | .queueFrame src dst _ =>
    rules.requireValidRouteForQueue = false ∨
      ∃ r, findRoute s.routes src dst = some r ∧ r.up = true ∧ 0 < r.minLatency
  | .deliverNext =>
    s.queuedFrames ≠ []

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .advanceEpoch newEpoch =>
    if rules.requireMonotonicEpoch && !(s.epoch < newEpoch) then
      .error .epochNotMonotonic
    else
      .ok ()
  | .setRoute _ _ minLatency up =>
    if up && minLatency == 0 then
      .error .zeroLatencyRoute
    else
      .ok ()
  | .queueFrame src dst _ =>
    if !rules.requireValidRouteForQueue then
      .ok ()
    else
      match findRoute s.routes src dst with
      | some r =>
        if r.up && 0 < r.minLatency then .ok () else .error .invalidRoute
      | none => .error .invalidRoute
  | .deliverNext =>
    if s.queuedFrames.isEmpty then .error .queueEmpty else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | advanceEpoch newEpoch =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hr : rules.requireMonotonicEpoch with
    | false => exact .inl rfl
    | true =>
      simp only [hr, Bool.true_and] at h
      split at h
      · cases h
      · rename_i hnot
        right
        by_cases hlt : s.epoch < newEpoch
        · exact hlt
        · simp [hlt] at hnot
  | setRoute src dst minLatency up =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases up with
    | false => exact .inl rfl
    | true =>
      simp only [Bool.true_and] at h
      split at h
      · cases h
      · rename_i hne
        right
        cases minLatency with
        | zero => simp at hne
        | succ n => exact Nat.succ_pos n
  | queueFrame src dst sendTick =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hr : rules.requireValidRouteForQueue with
    | false => exact .inl rfl
    | true =>
      simp only [hr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : findRoute s.routes src dst with
      | none => simp [hf] at h
      | some r =>
        simp only [hf] at h
        split at h
        · rename_i hok
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
          exact .inr ⟨r, rfl, hok.1, hok.2⟩
        · cases h
  | deliverNext =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hq : s.queuedFrames with
    | nil => simp [hq] at h
    | cons _ _ => intro hnil; cases hnil

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .advanceEpoch newEpoch =>
    { s with
      epoch := newEpoch
      maxObservedEpoch := max s.maxObservedEpoch newEpoch }
  | .setRoute src dst minLatency up =>
    let nextEpoch := s.epoch + 1
    { s with
      epoch := nextEpoch
      maxObservedEpoch := max s.maxObservedEpoch nextEpoch
      routes := upsertRoute s.routes { src, dst, minLatency, up } }
  | .queueFrame src dst sendTick =>
    match findRoute s.routes src dst with
    | some r =>
      if r.up && 0 < r.minLatency then
        let frame : QueuedFrame :=
          { src, dst, epoch := s.epoch, deliverAt := sendTick + r.minLatency, seq := s.nextSeq }
        { s with
          queuedFrames := s.queuedFrames ++ [frame]
          nextSeq := s.nextSeq + 1 }
      else
        let frame : QueuedFrame :=
          { src, dst, epoch := s.epoch, deliverAt := sendTick, seq := s.nextSeq }
        { s with
          queuedFrames := s.queuedFrames ++ [frame]
          nextSeq := s.nextSeq + 1
          invalidRouteQueues := s.invalidRouteQueues + 1 }
    | none =>
      let frame : QueuedFrame :=
        { src, dst, epoch := s.epoch, deliverAt := sendTick, seq := s.nextSeq }
      { s with
        queuedFrames := s.queuedFrames ++ [frame]
        nextSeq := s.nextSeq + 1
        invalidRouteQueues := s.invalidRouteQueues + 1 }
  | .deliverNext =>
    match s.queuedFrames with
    | [] => s
    | _ :: rest => { s with queuedFrames := rest }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production topology step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 3: Inductive invariant, monotonicity, and liveness -/

/-- Inductive invariant of the topology tracker. -/
structure Inv (s : State) : Prop where
  /-- Current epoch always equals the maximum epoch ever observed (no regressions). -/
  epochAtMax : s.epoch = s.maxObservedEpoch
  /-- Every operationally up route has strictly positive minimum latency. -/
  upRoutesPositive : ∀ r ∈ s.routes, r.up = true → 0 < r.minLatency
  /-- Every queued frame carries an epoch at or below the current `TopologyEpoch`. -/
  framesEpochLe : ∀ f ∈ s.queuedFrames, f.epoch ≤ s.epoch
  /-- Zero frames were queued onto down or absent routes. -/
  noInvalidQueues : s.invalidRouteQueues = 0

/-- Initial topology state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  epochAtMax := rfl
  upRoutesPositive := by intro r hr; cases hr
  framesEpochLe := by intro f hf; cases hf
  noInvalidQueues := rfl

/-- Every production step preserves `s.epoch ≤ t.epoch`. -/
theorem epoch_monotonic {s t : State} (hstep : Topology.step s t) : s.epoch ≤ t.epoch := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | advanceEpoch newEpoch =>
    rcases hallow with hfalse | hlt
    · cases hfalse
    · dsimp only [applyWith]; omega
  | setRoute _ _ _ _ =>
    dsimp only [applyWith]; omega
  | queueFrame src dst sendTick =>
    dsimp only [applyWith]
    cases findRoute s.routes src dst with
    | none => exact Nat.le_refl _
    | some r =>
      by_cases hc : (r.up && decide (0 < r.minLatency)) = true <;> simp [hc]
  | deliverNext =>
    dsimp only [applyWith]
    cases s.queuedFrames <;> exact Nat.le_refl _

/-- `TopologyEpoch` is monotonic across any multi-step production run. -/
theorem epoch_monotonic_star {s t : State} (r : Star Topology.step s t) : s.epoch ≤ t.epoch := by
  induction r with
  | refl => exact Nat.le_refl _
  | tail _ hstep ih => exact Nat.le_trans ih (epoch_monotonic hstep)

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Topology.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | advanceEpoch newEpoch =>
    rcases hallow with hfalse | hlt
    · cases hfalse
    · refine
        { epochAtMax := by
            dsimp only [applyWith]
            have hmax := hinv.epochAtMax
            omega
          upRoutesPositive := hinv.upRoutesPositive
          framesEpochLe := by
            intro f hf
            dsimp only [applyWith] at hf ⊢
            have hle := hinv.framesEpochLe f hf
            omega
          noInvalidQueues := hinv.noInvalidQueues }
  | setRoute src dst minLatency up =>
    refine
      { epochAtMax := by
          dsimp only [applyWith]
          have hmax := hinv.epochAtMax
          omega
        upRoutesPositive := by
          intro r hr hup
          dsimp only [applyWith] at hr
          rcases mem_upsertRoute hr with rfl | hold
          · rcases hallow with hfalse | hpos
            · rw [hfalse] at hup; cases hup
            · exact hpos
          · exact hinv.upRoutesPositive r hold hup
        framesEpochLe := by
          intro f hf
          dsimp only [applyWith] at hf ⊢
          have hle := hinv.framesEpochLe f hf
          omega
        noInvalidQueues := hinv.noInvalidQueues }
  | queueFrame src dst sendTick =>
    rcases hallow with hfalse | ⟨r, hfind, hup, hpos⟩
    · cases hfalse
    · dsimp only [applyWith]
      rw [hfind]
      have hcond : (r.up && decide (0 < r.minLatency)) = true := by
        simp [hup, hpos]
      simp only [hcond, ↓reduceIte]
      refine
        { epochAtMax := hinv.epochAtMax
          upRoutesPositive := hinv.upRoutesPositive
          framesEpochLe := by
            intro f hf
            rcases List.mem_append.mp hf with hold | hnew
            · exact hinv.framesEpochLe f hold
            · simp only [List.mem_singleton] at hnew
              subst hnew
              exact Nat.le_refl _
          noInvalidQueues := hinv.noInvalidQueues }
  | deliverNext =>
    dsimp only [applyWith]
    cases hq : s.queuedFrames with
    | nil => exact absurd hq hallow
    | cons head rest =>
      refine
        { epochAtMax := hinv.epochAtMax
          upRoutesPositive := hinv.upRoutesPositive
          framesEpochLe := by
            intro f hf
            exact hinv.framesEpochLe f (by rw [hq]; exact List.mem_cons_of_mem head hf)
          noInvalidQueues := hinv.noInvalidQueues }

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Topology.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Liveness: from any state `s`, any target epoch `target ≥ s.epoch` is reachable. -/
theorem can_reach_epoch (s : State) (target : Nat) (hle : s.epoch ≤ target) :
    CanReach Topology.step (fun t => t.epoch = target) s := by
  by_cases heq : s.epoch = target
  · exact CanReach.now heq
  · have hlt : s.epoch < target := by omega
    let s1 := apply s (.advanceEpoch target)
    have h1 : Topology.step s s1 := ⟨.advanceEpoch target, .inr hlt, rfl⟩
    exact CanReach.after h1 (CanReach.now rfl)

/-! ## Part 4: Weakened-rules counterexamples -/

/-- Under `allowEpochRegression`, advancing to epoch 5 and then transitioning to
epoch 2 regresses `TopologyEpoch` (`epoch < maxObservedEpoch`), violating `Inv`. -/
theorem allowEpochRegression_breaks_monotonicity :
    ∃ s, Star (stepWith allowEpochRegression) State.init s ∧
      s.epoch < s.maxObservedEpoch ∧ ¬ Inv s := by
  let s0 := State.init
  let s1 := applyWith allowEpochRegression s0 (.advanceEpoch 5)
  let s2 := applyWith allowEpochRegression s1 (.advanceEpoch 2)
  have h1 : stepWith allowEpochRegression s0 s1 := ⟨.advanceEpoch 5, .inl rfl, rfl⟩
  have h2 : stepWith allowEpochRegression s1 s2 := ⟨.advanceEpoch 2, .inl rfl, rfl⟩
  refine ⟨s2, Star.head h1 (Star.single h2), by decide, ?_⟩
  intro hinv
  have hmax := hinv.epochAtMax
  simp [s2, s1, s0, applyWith, State.init] at hmax

/-- Under `allowInvalidRouteQueue`, queueing a frame on an absent route succeeds
and increments `invalidRouteQueues`, violating `Inv.noInvalidQueues`. -/
theorem allowInvalidRouteQueue_queues_on_down_link :
    ∃ s, Star (stepWith allowInvalidRouteQueue) State.init s ∧
      0 < s.invalidRouteQueues ∧ ¬ Inv s := by
  let s0 := State.init
  let s1 := applyWith allowInvalidRouteQueue s0 (.queueFrame 1 2 100)
  have h1 : stepWith allowInvalidRouteQueue s0 s1 := ⟨.queueFrame 1 2 100, .inl rfl, rfl⟩
  refine ⟨s1, Star.single h1, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noInvalidQueues
  simp [s1, s0, applyWith, State.init, findRoute] at hzero

end Crucible.Engine.Topology
