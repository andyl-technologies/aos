import Crucible.Core.Machine

/-!
# Idle wake planning (`compute_idle_wake_plan`) and `PluginDeviceIoFreeze`

Formal 6-part model of:
* `compute_idle_wake_plan` from
  `crates/crucible/crucible-qemu-plugin/src/idle_loop/planning.rs` (precedence
  between device-I/O completion, virtual timer deadline, inbound network frame,
  device-I/O freeze, and scheduler ceiling).
* `PluginDeviceIoFreeze` from
  `crates/crucible/crucible-qemu-plugin/src/device_io.rs` (pending request and
  burst counters synchronized with shared-memory `device_io_active` flag).

## Theorems

* `computeIdleWakePlan_rejects_ceiling_behind`: fails closed when
  `ceilingIcount < currentIcount`.
* `computeIdleWakePlan_frozen_suppresses_timer_and_inbound`: holding device I/O
  without a completion deadline freezes at `.deviceIoFreeze`.
* `computeIdleWakePlan_tie_breaks_device_first`: equal deadlines resolve in
  strict `deviceIoCompletion` < `timerDeadline` < `inboundFrame` precedence.
* `computeIdleWakePlan_no_stuck_freeze_when_wake_due`: when no device-I/O hold
  is active and a timer or inbound deadline is present, the plan never stalls
  in `.deviceIoFreeze` and selects a concrete wake tick.
* `Inv.reach`, `freeze_released_when_idle`, `can_reach_unfrozen`: once every
  submitted request completes and any burst finishes, `shmemDeviceIoActive` is
  guaranteed false.
* `leakShmemFlagOnRelease_causes_stuck_freeze`: weakened counterexample showing
  that failing to clear `shmemDeviceIoActive` on the final release leaves the
  node stuck frozen even with zero pending requests and no active burst.
-/

namespace Crucible.Vm.IdlePlan

open Crucible

/-! ## Part 1: Pure `compute_idle_wake_plan` and `PluginDeviceIoFreeze` state -/

/-- Exact wake cause matching `IdleWakeCause` in `crucible-qemu-plugin`. -/
inductive IdleWakeCause where
  /-- Host-published device-I/O completion deadline. -/
  | deviceIoCompletion
  /-- Guest virtual timer deadline. -/
  | timerDeadline
  /-- Inbound network frame delivery deadline. -/
  | inboundFrame
  /-- Halted under device-I/O hold with no completion deadline yet. -/
  | deviceIoFreeze
  /-- Halted with no armed wake target; parked at the scheduler ceiling. -/
  | schedulerCeiling
  deriving DecidableEq, Repr, BEq

/-- Input snapshot passed to `computeIdleWakePlan`. -/
structure PlanInput where
  /-- Node's current aggregate icount. -/
  currentIcount : Nat
  /-- Optional armed virtual timer deadline (ticks). -/
  timerDeadline : Option Nat
  /-- Optional next inbound frame delivery tick. -/
  inboundDeadline : Option Nat
  /-- Scheduler-published upper ceiling (ticks). -/
  ceilingIcount : Nat
  /-- Whether `PluginDeviceIoFreeze::is_tick_hold_active` is true. -/
  deviceIoHoldingTicks : Bool
  /-- Optional host-published device completion deadline (0 means unset). -/
  deviceCompletionDeadline : Option Nat
  deriving DecidableEq, Repr

/-- Output plan returned by `computeIdleWakePlan`. -/
structure IdleWakePlan where
  /-- Desired wake icount (`none` corresponds to `IDLE_WAKE_NONE`). -/
  desiredWake : Option Nat
  /-- Winning wake or parking cause. -/
  cause : IdleWakeCause
  /-- Effective clamped device completion deadline. -/
  effectiveDeviceDeadline : Option Nat
  /-- Effective clamped timer deadline. -/
  effectiveTimerDeadline : Option Nat
  /-- Effective inbound delivery deadline. -/
  effectiveInboundDeadline : Option Nat
  deriving DecidableEq, Repr

/-- Errors returned by `computeIdleWakePlan`. -/
inductive PlanError where
  /-- Observed scheduler ceiling is strictly behind `currentIcount`. -/
  | ceilingBehindCurrent (currentIcount ceilingIcount : Nat)
  deriving DecidableEq, Repr, BEq

/-- Helper matching Rust `merge_earlier_wake`: replaces `earliest` only on
strict `<`, so earlier calls win ties. -/
def mergeEarlierWake (earliest : Option (Nat × IdleWakeCause)) (candidate : Option Nat)
    (cause : IdleWakeCause) : Option (Nat × IdleWakeCause) :=
  match candidate, earliest with
  | none, _ => earliest
  | some tick, none => some (tick, cause)
  | some tick, some (cur, curCause) =>
    if tick < cur then some (tick, cause) else some (cur, curCause)

/-- Pure deterministic model of `compute_idle_wake_plan`. -/
def computeIdleWakePlan (inp : PlanInput) : Except PlanError IdleWakePlan :=
  if inp.ceilingIcount < inp.currentIcount then
    .error (.ceilingBehindCurrent inp.currentIcount inp.ceilingIcount)
  else
    let timerClamped := inp.timerDeadline.map (fun d => max d inp.currentIcount)
    let devClamped :=
      if inp.deviceIoHoldingTicks then
        match inp.deviceCompletionDeadline with
        | some d => if d == 0 then none else some (max d inp.currentIcount)
        | none => none
      else
        none
    let deviceIoFrozen := inp.deviceIoHoldingTicks && devClamped.isNone
    let effTimer := if deviceIoFrozen then none else timerClamped
    let effInbound := if deviceIoFrozen then none else inp.inboundDeadline
    let e1 := mergeEarlierWake none devClamped .deviceIoCompletion
    let e2 := mergeEarlierWake e1 effTimer .timerDeadline
    let e3 := mergeEarlierWake e2 effInbound .inboundFrame
    let parkedCause :=
      if inp.deviceIoHoldingTicks then IdleWakeCause.deviceIoFreeze
      else IdleWakeCause.schedulerCeiling
    let (desiredWake, cause) :=
      match e3 with
      | some (t, c) => (some t, c)
      | none => (none, parkedCause)
    .ok
      { desiredWake
        cause
        effectiveDeviceDeadline := devClamped
        effectiveTimerDeadline := effTimer
        effectiveInboundDeadline := effInbound }

/-- Policy knobs for `PluginDeviceIoFreeze` release safety. -/
structure Rules where
  /-- Clear shared-memory `device_io_active` when `pendingRequests = 0` and `!burstActive`. -/
  clearShmemOnLastRelease : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that forgets to clear `shmemDeviceIoActive` on final release. -/
def leakShmemFlagOnRelease : Rules := { clearShmemOnLastRelease := false }

/-- State of `PluginDeviceIoFreeze` paired with the shared-memory `device_io_active` flag. -/
structure State where
  /-- Total in-flight device requests (burst + independent). -/
  pendingRequests : Nat
  /-- Subset of in-flight requests belonging to the active burst. -/
  burstPendingRequests : Nat
  /-- Whether a multi-request burst is currently open. -/
  burstActive : Bool
  /-- Shared-memory `NodeSlot.device_io_active` flag observed by the idle loop. -/
  shmemDeviceIoActive : Bool
  /-- Count of releases that left a stuck freeze flag (must remain 0). -/
  stuckFreezeCount : Nat
  deriving DecidableEq, Repr

/-- Initial idle freeze state (`PluginDeviceIoFreeze::new()`). -/
def State.init : State where
  pendingRequests := 0
  burstPendingRequests := 0
  burstActive := false
  shmemDeviceIoActive := false
  stuckFreezeCount := 0

/-- Matches `PluginDeviceIoFreeze::is_tick_hold_active`. -/
def State.isTickHoldActive (s : State) : Bool :=
  s.pendingRequests != 0 || s.burstActive || s.shmemDeviceIoActive

/-! ## Part 2: Events and refusals -/

/-- Transitions of `PluginDeviceIoFreeze`. -/
inductive Event where
  /-- Begin a multi-request burst (`begin_burst`). -/
  | beginBurst
  /-- Submit a request participating in the current burst if active (`begin_submit`). -/
  | beginSubmit
  /-- Submit an independent request outside any burst (`begin_independent_submit`). -/
  | beginIndependentSubmit
  /-- Complete a previously submitted request (`complete_request`). -/
  | completeRequest (burstMember : Bool)
  /-- Fail a previously submitted request (`fail_request`). -/
  | failRequest (burstMember : Bool)
  /-- End the active burst once all burst requests finished (`burst_done`). -/
  | burstDone
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- A burst is already active (`BurstAlreadyActive`). -/
  | burstAlreadyActive
  /-- Cannot finish a request when no matching request is pending. -/
  | noPendingRequest
  /-- Cannot end a burst when no burst is active (`BurstDoneWithoutActiveBurst`). -/
  | burstNotActive
  /-- Cannot end a burst while burst requests remain pending (`BurstDoneWithPendingRequests`). -/
  | burstHasPendingRequests
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .beginBurst => s.burstActive = false
  | .beginSubmit => True
  | .beginIndependentSubmit => True
  | .completeRequest burstMember =>
    if burstMember then 0 < s.burstPendingRequests ∧ 0 < s.pendingRequests
    else s.burstPendingRequests < s.pendingRequests
  | .failRequest burstMember =>
    if burstMember then 0 < s.burstPendingRequests ∧ 0 < s.pendingRequests
    else s.burstPendingRequests < s.pendingRequests
  | .burstDone => s.burstActive = true ∧ s.burstPendingRequests = 0

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .beginBurst =>
    if s.burstActive then .error .burstAlreadyActive else .ok ()
  | .beginSubmit => .ok ()
  | .beginIndependentSubmit => .ok ()
  | .completeRequest burstMember =>
    if burstMember then
      if 0 < s.burstPendingRequests && 0 < s.pendingRequests then .ok ()
      else .error .noPendingRequest
    else
      if s.burstPendingRequests < s.pendingRequests then .ok ()
      else .error .noPendingRequest
  | .failRequest burstMember =>
    if burstMember then
      if 0 < s.burstPendingRequests && 0 < s.pendingRequests then .ok ()
      else .error .noPendingRequest
    else
      if s.burstPendingRequests < s.pendingRequests then .ok ()
      else .error .noPendingRequest
  | .burstDone =>
    if !s.burstActive then .error .burstNotActive
    else if s.burstPendingRequests != 0 then .error .burstHasPendingRequests
    else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | beginBurst =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hb : s.burstActive <;> simp_all
  | beginSubmit => trivial
  | beginIndependentSubmit => trivial
  | completeRequest bm =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases bm with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at h ⊢
      split at h
      · assumption
      · cases h
    | true =>
      simp only [↓reduceIte] at h ⊢
      split at h
      · rename_i hc
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        exact hc
      · cases h
  | failRequest bm =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases bm with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at h ⊢
      split at h
      · assumption
      · cases h
    | true =>
      simp only [↓reduceIte] at h ⊢
      split at h
      · rename_i hc
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        exact hc
      · cases h
  | burstDone =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hb : s.burstActive with
    | false => simp [hb] at h
    | true =>
      simp only [hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hp : s.burstPendingRequests = 0
      · exact ⟨rfl, hp⟩
      · simp [hp] at h

/-- Helper updating the shared-memory flag on release according to `rules`. -/
private def finishRequestState (rules : Rules) (s : State) (burstMember : Bool) : State :=
  let nextPending := s.pendingRequests - 1
  let nextBurstPending := if burstMember then s.burstPendingRequests - 1 else s.burstPendingRequests
  let shouldHold := nextPending != 0 || s.burstActive
  let nextShmem := if rules.clearShmemOnLastRelease then shouldHold else s.shmemDeviceIoActive
  let stuck := if !shouldHold && nextShmem then s.stuckFreezeCount + 1 else s.stuckFreezeCount
  { pendingRequests := nextPending
    burstPendingRequests := nextBurstPending
    burstActive := s.burstActive
    shmemDeviceIoActive := nextShmem
    stuckFreezeCount := stuck }

/-- Total transition function of `PluginDeviceIoFreeze`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .beginBurst =>
    { s with burstActive := true, shmemDeviceIoActive := true }
  | .beginSubmit =>
    { s with
      pendingRequests := s.pendingRequests + 1
      burstPendingRequests := if s.burstActive then s.burstPendingRequests + 1 else s.burstPendingRequests
      shmemDeviceIoActive := true }
  | .beginIndependentSubmit =>
    { s with
      pendingRequests := s.pendingRequests + 1
      shmemDeviceIoActive := true }
  | .completeRequest burstMember =>
    finishRequestState rules s burstMember
  | .failRequest burstMember =>
    finishRequestState rules s burstMember
  | .burstDone =>
    let shouldHold := s.pendingRequests != 0
    let nextShmem := if rules.clearShmemOnLastRelease then shouldHold else s.shmemDeviceIoActive
    let stuck := if !shouldHold && nextShmem then s.stuckFreezeCount + 1 else s.stuckFreezeCount
    { s with
      burstActive := false
      shmemDeviceIoActive := nextShmem
      stuckFreezeCount := stuck }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `PluginDeviceIoFreeze` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant synchronizing pending counts, burst state, and `device_io_active`. -/
structure Inv (s : State) : Prop where
  /-- Burst-pending requests never exceed total pending requests. -/
  burstLePending : s.burstPendingRequests ≤ s.pendingRequests
  /-- Inactive burst has zero burst-pending requests. -/
  inactiveZeroBurst : s.burstActive = false → s.burstPendingRequests = 0
  /-- Shared-memory `device_io_active` exactly reflects whether any hold is live. -/
  shmemMatchesHold : s.shmemDeviceIoActive = (s.pendingRequests != 0 || s.burstActive)
  /-- Zero stuck freeze releases. -/
  noStuckFreeze : s.stuckFreezeCount = 0

/-! ## Part 5: Precedence, safety, and release theorems -/

/-- `computeIdleWakePlan` fails closed when `ceilingIcount < currentIcount`. -/
theorem computeIdleWakePlan_rejects_ceiling_behind (inp : PlanInput)
    (hlt : inp.ceilingIcount < inp.currentIcount) :
    computeIdleWakePlan inp = .error (.ceilingBehindCurrent inp.currentIcount inp.ceilingIcount) := by
  simp [computeIdleWakePlan, hlt]

/-- When device I/O holds ticks without a completion deadline, timer and inbound
deadlines are suppressed and the plan parks at `.deviceIoFreeze`. -/
theorem computeIdleWakePlan_frozen_suppresses_timer_and_inbound (inp : PlanInput)
    (hceil : inp.currentIcount ≤ inp.ceilingIcount)
    (hhold : inp.deviceIoHoldingTicks = true)
    (hnodev : inp.deviceCompletionDeadline = none) :
    ∃ plan, computeIdleWakePlan inp = .ok plan ∧
      plan.cause = .deviceIoFreeze ∧ plan.desiredWake = none := by
  have hnotlt : ¬ inp.ceilingIcount < inp.currentIcount := by omega
  have heq : computeIdleWakePlan inp =
      .ok
        { desiredWake := none
          cause := .deviceIoFreeze
          effectiveDeviceDeadline := none
          effectiveTimerDeadline := none
          effectiveInboundDeadline := none } := by
    simp [computeIdleWakePlan, hnotlt, hhold, hnodev, mergeEarlierWake]
  exact ⟨_, heq, rfl, rfl⟩

/-- Equal deadlines resolve in strict `deviceIoCompletion` > `timerDeadline` >
`inboundFrame` precedence order. -/
theorem computeIdleWakePlan_tie_breaks_device_first (cur ceil d : Nat)
    (hceil : cur ≤ ceil) (hpos : d > 0) (hd : cur ≤ d) :
    ∃ plan,
      computeIdleWakePlan
        { currentIcount := cur
          timerDeadline := some d
          inboundDeadline := some d
          ceilingIcount := ceil
          deviceIoHoldingTicks := true
          deviceCompletionDeadline := some d } = .ok plan ∧
      plan.cause = .deviceIoCompletion ∧
      plan.desiredWake = some d := by
  have hnotlt : ¬ ceil < cur := by omega
  have hne0 : (d == 0) = false := by
    cases d with
    | zero => omega
    | succ _ => rfl
  have hmax : max d cur = d := Nat.max_eq_left hd
  have hnotltdd : ¬ d < d := Nat.lt_irrefl d
  have heq : computeIdleWakePlan
        { currentIcount := cur
          timerDeadline := some d
          inboundDeadline := some d
          ceilingIcount := ceil
          deviceIoHoldingTicks := true
          deviceCompletionDeadline := some d } =
      .ok
        { desiredWake := some d
          cause := .deviceIoCompletion
          effectiveDeviceDeadline := some d
          effectiveTimerDeadline := some d
          effectiveInboundDeadline := some d } := by
    simp [computeIdleWakePlan, hnotlt, hne0, hmax, mergeEarlierWake, hnotltdd]
  exact ⟨_, heq, rfl, rfl⟩

/-- No stuck freeze when wake is due: whenever device I/O is NOT holding ticks
and a timer deadline is armed, `computeIdleWakePlan` never returns
`.deviceIoFreeze` and always produces a concrete wake tick. -/
theorem computeIdleWakePlan_no_stuck_freeze_when_wake_due (inp : PlanInput) (t : Nat)
    (hceil : inp.currentIcount ≤ inp.ceilingIcount)
    (hnohold : inp.deviceIoHoldingTicks = false)
    (htimer : inp.timerDeadline = some t) :
    ∃ plan, computeIdleWakePlan inp = .ok plan ∧
      plan.cause ≠ .deviceIoFreeze ∧ plan.desiredWake.isSome = true := by
  have hnotlt : ¬ inp.ceilingIcount < inp.currentIcount := by omega
  cases hinb : inp.inboundDeadline with
  | none =>
    have heq : computeIdleWakePlan inp =
        .ok
          { desiredWake := some (max t inp.currentIcount)
            cause := .timerDeadline
            effectiveDeviceDeadline := none
            effectiveTimerDeadline := some (max t inp.currentIcount)
            effectiveInboundDeadline := none } := by
      simp [computeIdleWakePlan, hnotlt, hnohold, htimer, hinb, mergeEarlierWake]
    exact ⟨_, heq, (fun h => by cases h), rfl⟩
  | some ib =>
    by_cases hlt : ib < max t inp.currentIcount
    · have heq : computeIdleWakePlan inp =
          .ok
            { desiredWake := some ib
              cause := .inboundFrame
              effectiveDeviceDeadline := none
              effectiveTimerDeadline := some (max t inp.currentIcount)
              effectiveInboundDeadline := some ib } := by
        simp [computeIdleWakePlan, hnotlt, hnohold, htimer, hinb, mergeEarlierWake, hlt]
      exact ⟨_, heq, (fun h => by cases h), rfl⟩
    · have heq : computeIdleWakePlan inp =
          .ok
            { desiredWake := some (max t inp.currentIcount)
              cause := .timerDeadline
              effectiveDeviceDeadline := none
              effectiveTimerDeadline := some (max t inp.currentIcount)
              effectiveInboundDeadline := some ib } := by
        simp [computeIdleWakePlan, hnotlt, hnohold, htimer, hinb, mergeEarlierWake, hlt]
      exact ⟨_, heq, (fun h => by cases h), rfl⟩

/-- The initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  burstLePending := Nat.le_refl 0
  inactiveZeroBurst := fun _ => rfl
  shmemMatchesHold := rfl
  noStuckFreeze := rfl

private theorem inv_finishRequest {s : State} (hinv : Inv s) (bm : Bool)
    (hallow : AllowedWith {} s (.completeRequest bm)) :
    Inv (finishRequestState {} s bm) := by
  cases bm with
  | false =>
    simp only [AllowedWith, Bool.false_eq_true, ↓reduceIte] at hallow
    refine
      { burstLePending := by dsimp only [finishRequestState]; simp; omega
        inactiveZeroBurst := fun hb => hinv.inactiveZeroBurst hb
        shmemMatchesHold := by dsimp only [finishRequestState]; rfl
        noStuckFreeze := by
          dsimp only [finishRequestState]
          cases (s.pendingRequests - 1 != 0 || s.burstActive) <;> simp [hinv.noStuckFreeze] }
  | true =>
    simp only [AllowedWith, ↓reduceIte] at hallow
    refine
      { burstLePending := by
          dsimp only [finishRequestState]
          simp only [↓reduceIte]
          have := hinv.burstLePending
          omega
        inactiveZeroBurst := fun hb => by
          dsimp only [finishRequestState]
          have := hinv.inactiveZeroBurst hb
          omega
        shmemMatchesHold := by dsimp only [finishRequestState]; rfl
        noStuckFreeze := by
          dsimp only [finishRequestState]
          cases (s.pendingRequests - 1 != 0 || s.burstActive) <;> simp [hinv.noStuckFreeze] }

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | beginBurst =>
    exact
      { burstLePending := hinv.burstLePending
        inactiveZeroBurst := fun hb => by simp [applyWith] at hb
        shmemMatchesHold := by simp [applyWith]
        noStuckFreeze := hinv.noStuckFreeze }
  | beginSubmit =>
    refine
      { burstLePending := by
          dsimp only [applyWith]
          have := hinv.burstLePending
          split <;> omega
        inactiveZeroBurst := fun hb => by
          dsimp only [applyWith] at hb ⊢
          simp [hb, hinv.inactiveZeroBurst hb]
        shmemMatchesHold := by
          dsimp only [applyWith]
          simp
        noStuckFreeze := hinv.noStuckFreeze }
  | beginIndependentSubmit =>
    exact
      { burstLePending := by dsimp only [applyWith]; have := hinv.burstLePending; omega
        inactiveZeroBurst := fun hb => hinv.inactiveZeroBurst hb
        shmemMatchesHold := by simp [applyWith]
        noStuckFreeze := hinv.noStuckFreeze }
  | completeRequest bm =>
    exact inv_finishRequest hinv bm hallow
  | failRequest bm =>
    exact inv_finishRequest hinv bm hallow
  | burstDone =>
    rcases hallow with ⟨_, hbz⟩
    exact
      { burstLePending := by dsimp only [applyWith]; omega
        inactiveZeroBurst := fun _ => hbz
        shmemMatchesHold := by simp [applyWith]
        noStuckFreeze := by
          dsimp only [applyWith]
          cases (s.pendingRequests != 0) <;> simp [hinv.noStuckFreeze] }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star IdlePlan.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- When no requests are pending and no burst is active, `isTickHoldActive` is
guaranteed `false` (release safety — no stuck freeze). -/
theorem freeze_released_when_idle {s : State} (r : Star step State.init s)
    (hpend : s.pendingRequests = 0) (hburst : s.burstActive = false) :
    s.isTickHoldActive = false := by
  have hsh := (Inv.reach r).shmemMatchesHold
  simp [State.isTickHoldActive, hsh, hpend, hburst]

private theorem drain_burst_requests (n : Nat) :
    ∀ s : State, Inv s → s.burstPendingRequests = n →
      CanReach step (fun t => Inv t ∧ t.burstPendingRequests = 0) s := by
  induction n with
  | zero =>
    intro s hinv hz
    exact CanReach.now ⟨hinv, hz⟩
  | succ k ih =>
    intro s hinv hbp
    have hle := hinv.burstLePending
    have hallow : Allowed s (.completeRequest true) := by
      simp only [Allowed, AllowedWith, ↓reduceIte]
      omega
    let s1 := apply s (.completeRequest true)
    have hstep : step s s1 := ⟨.completeRequest true, hallow, rfl⟩
    have hinv1 := hinv.step hstep
    have hbp1 : s1.burstPendingRequests = k := by
      change s.burstPendingRequests - 1 = k
      omega
    exact CanReach.after hstep (ih s1 hinv1 hbp1)

private theorem drain_indep_requests (n : Nat) :
    ∀ s : State, Inv s → s.burstPendingRequests = 0 → s.pendingRequests = n →
      CanReach step (fun t => Inv t ∧ t.pendingRequests = 0 ∧ t.burstPendingRequests = 0) s := by
  induction n with
  | zero =>
    intro s hinv hbp hp
    exact CanReach.now ⟨hinv, hp, hbp⟩
  | succ k ih =>
    intro s hinv hbp hp
    have hallow : Allowed s (.completeRequest false) := by
      simp only [Allowed, AllowedWith, Bool.false_eq_true, ↓reduceIte]
      omega
    let s1 := apply s (.completeRequest false)
    have hstep : step s s1 := ⟨.completeRequest false, hallow, rfl⟩
    have hinv1 := hinv.step hstep
    have hbp1 : s1.burstPendingRequests = 0 := hbp
    have hp1 : s1.pendingRequests = k := by
      change s.pendingRequests - 1 = k
      omega
    exact CanReach.after hstep (ih s1 hinv1 hbp1 hp1)

/-- From any reachable state, completing pending requests and ending any active
burst releases the device-I/O freeze completely (`isTickHoldActive = false`). -/
theorem can_reach_unfrozen {s : State} (r : Star step State.init s) :
    CanReach step (fun t => t.isTickHoldActive = false) s := by
  have hinv := Inv.reach r
  obtain ⟨u, r1, hinvU, hbpU⟩ := drain_burst_requests s.burstPendingRequests s hinv rfl
  obtain ⟨v, r2, hinvV, hpV, hbpV⟩ := drain_indep_requests u.pendingRequests u hinvU hbpU rfl
  refine CanReach.extend (r1.trans r2) ?_
  cases hb : v.burstActive with
  | false =>
    have hsh := hinvV.shmemMatchesHold
    exact CanReach.now (by simp [State.isTickHoldActive, hsh, hpV, hb])
  | true =>
    have hallow : Allowed v .burstDone := ⟨hb, hbpV⟩
    let v1 := apply v .burstDone
    have hstep : step v v1 := ⟨.burstDone, hallow, rfl⟩
    have hinv1 := hinvV.step hstep
    have hsh1 := hinv1.shmemMatchesHold
    exact CanReach.after hstep (CanReach.now (by
      simp [State.isTickHoldActive, v1, apply, applyWith, hpV]))

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `leakShmemFlagOnRelease`, submitting and completing one request leaves
`pendingRequests = 0` and `burstActive = false`, yet `shmemDeviceIoActive = true`,
causing a stuck freeze and violating `Inv`. -/
theorem leakShmemFlagOnRelease_causes_stuck_freeze :
    ∃ s, Star (stepWith leakShmemFlagOnRelease) State.init s ∧
      s.pendingRequests = 0 ∧ s.burstActive = false ∧
      s.isTickHoldActive = true ∧ ¬ Inv s := by
  let s1 := applyWith leakShmemFlagOnRelease State.init .beginIndependentSubmit
  let s2 := applyWith leakShmemFlagOnRelease s1 (.completeRequest false)
  have h1 : stepWith leakShmemFlagOnRelease State.init s1 :=
    ⟨.beginIndependentSubmit, trivial, rfl⟩
  have h2 : stepWith leakShmemFlagOnRelease s1 s2 :=
    ⟨.completeRequest false, by simp [machineWith, AllowedWith, s1, applyWith, State.init], rfl⟩
  refine ⟨s2, Star.head h1 (Star.single h2), rfl, rfl, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noStuckFreeze
  simp [s2, s1, applyWith, finishRequestState, leakShmemFlagOnRelease, State.init] at hzero

end Crucible.Vm.IdlePlan
