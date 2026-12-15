/-
Copyright 2026 Andyl, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-/
import Crucible.Core.Machine
import Crucible.Core.Time

/-!
# Guest-visible clock projections and deterministic clock-fault model (`ClockModel`)

Formal 6-part model of Crucible's guest-visible clock projections, closed clock
fault specifications, bounded wander evolution, monotonicity policies, overdue
timer resolution, and clock-source transitions:

1. **Architectural Guest Clock Projections & Closed Specification Types**:
   - Exact picosecond-to-counter projections for the `4 GHz` x86 virtual TSC
     (`TICKS_PER_TSC := 250`, `x86VirtualTsc`) and the AArch64 architectural
     generic counter (`armGenericTimerCntvct`, with `pmu = off` invariant).
   - Closed 9-variant `ClockSourceKind` matching the `1..=9` capability wire
     encoding across `x86_64` and `aarch64`
     (`crates/crucible/crucible-qemu-shmem/src/shmem/fault_target_manifest/clock.rs`).
   - Closed fault-specification schemas (`ClockFreezeRelease`,
     `ClockWanderProcess`, `ClockMutation`, `ClockMonotonicityPolicy`,
     `ClockOverdueTimerPolicy`, `ClockFailureBehavior`,
     `ClockSourceTransition`, `ClockSyncPolicy`) matching
     `crates/crucible/crucible-engine/src/model/fault_signal/node_effect.rs`.
2. **Pure Exact Evaluators**: `evalClockTransform`, `applyMonotonicity`,
   `stepWander`, and `resolveOverdueTimer`.
3. **Events, Refusals, Guards & `StepMachine`**: `Rules` (with weakened knob
   `skipMonotonicClamp`), `State`, `Event`, `Refusal`, `Allowed`, `check`,
   `check_sound`, `apply`, and `machine`.
4. **Inductive Invariant (`Inv`)**: strict rules active, valid clock mutation
   and synchronization parameters, nonempty fallback source identity, and
   bounded wander rate and offset.
5. **Safety & Liveness Theorems**: `Inv.reach`,
   `clampMonotonic_never_regresses`, `faultOnBackward_rejects_regression`,
   `wander_rate_and_offset_bounded`, `clock_eval_deterministic`,
   `x86VirtualTsc_monotone`, `armGenericTimer_monotone`, and
   `can_reach_clock_read_and_timer_fired`.
6. **Weakened-Rules Counterexample**: `skipMonotonicClamp_regresses_clock`.
-/

namespace Crucible.Vm.ClockModel

open Crucible
open Crucible.Core.Time

/-! ## Part 1: Architectural guest clock projections and closed specification types -/

/-- Picosecond logical ticks per `4 GHz` x86 virtual TSC tick (`1000 ps/ns ÷ 4 = 250 ps`). -/
def TICKS_PER_TSC : Nat := 250

/-- Picosecond logical ticks in one virtual second (`10^12 ps/s`). -/
def TICKS_PER_SECOND : Nat := 1_000_000_000_000

/-- Virtual nanoseconds in one virtual second (`10^9 ns/s`, also the ppb denominator). -/
def NANOS_PER_SECOND : Nat := 1_000_000_000

/-- Maximum admitted length of a clock jitter or wander increment lookup table. -/
def MAX_CLOCK_TABLE_LEN : Nat := 4096

/-- Deterministic AArch64 simulation profile invariant: PMU retirement counters remain disabled (`pmu=off`). -/
def AARCH64_PMU_ENABLED : Bool := false

/-- Projects exact picosecond logical ticks to virtual nanoseconds. -/
def logicalTicksToNanos (logicalTicks : Nat) : Nat :=
  logicalTicks / TICKS_PER_NS

/-- Projects exact picosecond logical ticks to the `4 GHz` x86 virtual TSC counter. -/
def x86VirtualTsc (logicalTicks : Nat) : Nat :=
  logicalTicks / TICKS_PER_TSC

/-- Projects exact picosecond logical ticks to the AArch64 generic virtual counter
`CNTVCT_EL0` at exact frequency `freqHz` (under the `pmu = off` launch invariant). -/
def armGenericTimerCntvct (logicalTicks : Nat) (freqHz : Nat) : Nat :=
  (logicalTicks * freqHz) / TICKS_PER_SECOND

/-- Closed 9-variant guest-visible clock source family matching wire codes `1..=9`. -/
inductive ClockSourceKind where
  /-- Wire code `1`: x86 timestamp counter (`x86_64`). -/
  | x86Tsc
  /-- Wire code `2`: x86 MC146818-compatible real-time clock (`x86_64`). -/
  | x86Rtc
  /-- Wire code `3`: x86 i8254 programmable interval timer (`x86_64`). -/
  | x86Pit
  /-- Wire code `4`: x86 high precision event timer (`x86_64`). -/
  | x86Hpet
  /-- Wire code `5`: x86 local APIC timer (`x86_64`). -/
  | x86ApicTimer
  /-- Wire code `6`: x86 ACPI power-management timer (`x86_64`). -/
  | x86AcpiPmTimer
  /-- Wire code `7`: AArch64 architectural generic counter (`aarch64`). -/
  | armCounter
  /-- Wire code `8`: AArch64 PL031-compatible real-time clock (`aarch64`). -/
  | armRtc
  /-- Wire code `9`: registered device-specific clock (`x86_64` and `aarch64`). -/
  | device
  deriving DecidableEq, Repr, BEq

namespace ClockSourceKind

/-- Canonical wire discriminant (`1..=9`) for a guest clock source kind. -/
def wireCode : ClockSourceKind → Nat
  | .x86Tsc => 1
  | .x86Rtc => 2
  | .x86Pit => 3
  | .x86Hpet => 4
  | .x86ApicTimer => 5
  | .x86AcpiPmTimer => 6
  | .armCounter => 7
  | .armRtc => 8
  | .device => 9

/-- Decodes a wire discriminant (`1..=9`) into a `ClockSourceKind`. -/
def ofWireCode? : Nat → Option ClockSourceKind
  | 1 => some .x86Tsc
  | 2 => some .x86Rtc
  | 3 => some .x86Pit
  | 4 => some .x86Hpet
  | 5 => some .x86ApicTimer
  | 6 => some .x86AcpiPmTimer
  | 7 => some .armCounter
  | 8 => some .armRtc
  | 9 => some .device
  | _ => none

/-- Whether this source kind is valid on an `x86_64` machine (`1..=6` or `9`). -/
def supportsX86_64 : ClockSourceKind → Bool
  | .x86Tsc | .x86Rtc | .x86Pit | .x86Hpet | .x86ApicTimer | .x86AcpiPmTimer | .device => true
  | .armCounter | .armRtc => false

/-- Whether this source kind is valid on an `aarch64` machine (`7..=9`). -/
def supportsAarch64 : ClockSourceKind → Bool
  | .armCounter | .armRtc | .device => true
  | .x86Tsc | .x86Rtc | .x86Pit | .x86Hpet | .x86ApicTimer | .x86AcpiPmTimer => false

/-- Whether this source kind is a calendar RTC source (`2` or `8`). -/
def isCalendarRtc : ClockSourceKind → Bool
  | .x86Rtc | .armRtc => true
  | _ => false

/-- Wire encoding round-trips through `ofWireCode?`. -/
theorem ofWireCode?_wireCode (k : ClockSourceKind) : ofWireCode? k.wireCode = some k := by
  cases k <;> rfl

/-- Every `ClockSourceKind` wire code lies in `1..=9`. -/
theorem wireCode_bounds (k : ClockSourceKind) : 1 ≤ k.wireCode ∧ k.wireCode ≤ 9 := by
  cases k <;> simp [wireCode]

end ClockSourceKind

/-- Clock value behavior when a freeze contribution is removed. -/
inductive ClockFreezeRelease where
  /-- Reanchors progression at the frozen value without a discontinuity. -/
  | resumeFromFrozen
  /-- Exposes the current unfrozen source value as an explicit jump. -/
  | catchUpJump
  deriving DecidableEq, Repr, BEq

/-- Bounded deterministic clock-wander state evolution parameters. -/
structure ClockWanderProcess where
  /-- Positive virtual interval between state updates, in nanoseconds. -/
  stepNanos : Nat
  /-- Positive maximum absolute offset from the transform anchor, in nanoseconds. -/
  maximumOffsetNanos : Nat
  /-- Positive maximum absolute rate adjustment, in parts per billion. -/
  maximumRatePpb : Nat
  /-- Nonempty ordered signed rate increments (`1 ≤ len ≤ 4096`), in parts per billion. -/
  incrementsPpb : List Int
  deriving DecidableEq, Repr, BEq

namespace ClockWanderProcess

/-- Propositional validity contract for a `ClockWanderProcess`. -/
def valid (p : ClockWanderProcess) : Prop :=
  0 < p.stepNanos ∧
  0 < p.maximumOffsetNanos ∧
  0 < p.maximumRatePpb ∧
  1 ≤ p.incrementsPpb.length ∧
  p.incrementsPpb.length ≤ MAX_CLOCK_TABLE_LEN ∧
  ∀ inc ∈ p.incrementsPpb, inc.natAbs ≤ p.maximumRatePpb

/-- Executable validity check for a `ClockWanderProcess`. -/
def isValid (p : ClockWanderProcess) : Bool :=
  decide (0 < p.stepNanos) &&
  decide (0 < p.maximumOffsetNanos) &&
  decide (0 < p.maximumRatePpb) &&
  decide (1 ≤ p.incrementsPpb.length) &&
  decide (p.incrementsPpb.length ≤ MAX_CLOCK_TABLE_LEN) &&
  p.incrementsPpb.all (fun inc => decide (inc.natAbs ≤ p.maximumRatePpb))

/-- `isValid` is equivalent to `valid`. -/
theorem isValid_eq_true_iff (p : ClockWanderProcess) : p.isValid = true ↔ p.valid := by
  simp only [isValid, valid, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, and_assoc]

end ClockWanderProcess

/-- Closed clock transform mutation family. -/
inductive ClockMutation where
  /-- Identity transform (no active fault mutation). -/
  | none
  /-- Adds a signed nanosecond offset. -/
  | offset (offsetNanos : Int)
  /-- Multiplies elapsed time by an exact positive rational ratio `num / den`. -/
  | drift (num : Nat) (den : Nat)
  /-- Applies a signed discontinuous jump in nanoseconds. -/
  | jump (deltaNanos : Int)
  /-- Holds reads at one declared frozen value with an explicit release policy. -/
  | freeze (valueNanos : Nat) (release : ClockFreezeRelease)
  /-- Adds keyed bounded per-read jitter from a lookup table (`1 ≤ len ≤ 4096`). -/
  | jitter (maximumNanos : Nat) (distributionNanos : List Int)
  /-- Evolves correlated bounded rate and offset wander. -/
  | wander (proc : ClockWanderProcess)
  deriving DecidableEq, Repr, BEq

namespace ClockMutation

/-- Propositional validity contract for a `ClockMutation`. -/
def valid : ClockMutation → Prop
  | .none => True
  | .offset _ => True
  | .drift num den => 0 < num ∧ 0 < den
  | .jump _ => True
  | .freeze _ _ => True
  | .jitter maximumNanos distributionNanos =>
    0 < maximumNanos ∧
    1 ≤ distributionNanos.length ∧
    distributionNanos.length ≤ MAX_CLOCK_TABLE_LEN ∧
    ∀ d ∈ distributionNanos, d.natAbs ≤ maximumNanos
  | .wander proc => proc.valid

/-- Executable validity check for a `ClockMutation`. -/
def isValid : ClockMutation → Bool
  | .none => true
  | .offset _ => true
  | .drift num den => decide (0 < num) && decide (0 < den)
  | .jump _ => true
  | .freeze _ _ => true
  | .jitter maximumNanos distributionNanos =>
    decide (0 < maximumNanos) &&
    decide (1 ≤ distributionNanos.length) &&
    decide (distributionNanos.length ≤ MAX_CLOCK_TABLE_LEN) &&
    distributionNanos.all (fun d => decide (d.natAbs ≤ maximumNanos))
  | .wander proc => proc.isValid

/-- `isValid` is equivalent to `valid`. -/
theorem isValid_eq_true_iff (m : ClockMutation) : m.isValid = true ↔ m.valid := by
  cases m with
  | none => simp [isValid, valid]
  | offset _ => simp [isValid, valid]
  | drift num den => simp [isValid, valid]
  | jump _ => simp [isValid, valid]
  | freeze _ _ => simp [isValid, valid]
  | jitter maximumNanos distributionNanos =>
    simp only [isValid, valid, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, and_assoc]
  | wander proc =>
    exact proc.isValid_eq_true_iff

end ClockMutation

/-- Handling of a transformed clock value that moves backward. -/
inductive ClockMonotonicityPolicy where
  /-- Exposes backward values (floored at zero for unsigned counters). -/
  | allowBackward
  /-- Clamps backward values to the last exposed reading. -/
  | clampMonotonic
  /-- Terminally faults the clock source on a backward value. -/
  | faultOnBackward
  deriving DecidableEq, Repr, BEq

/-- Disposition of a timer made overdue by a clock transform. -/
inductive ClockOverdueTimerPolicy where
  /-- Fires once at the transform boundary. -/
  | fireAtBoundary
  /-- Drops the overdue occurrence. -/
  | drop
  /-- Advances a periodic timer to its first future source-domain deadline. -/
  | reschedulePeriodic
  deriving DecidableEq, Repr, BEq

/-- Guest-visible behavior of a failed clock source. -/
inductive ClockFailureBehavior where
  /-- Holds the source at its last exposed value. -/
  | stop
  /-- Returns the source's architecture-defined read error. -/
  | readError
  deriving DecidableEq, Repr, BEq

/-- Guest clock source state transition. -/
inductive ClockSourceTransition where
  /-- Returns the source to its normal healthy state. -/
  | healthy
  /-- Marks the source degraded but still readable. -/
  | degraded
  /-- Stops or errors the source without fallback. -/
  | failed (behavior : ClockFailureBehavior)
  /-- Replaces the source with a named realized fallback source. -/
  | fallback (source : String)
  deriving DecidableEq, Repr, BEq

/-- Clock synchronization correction policy applied during source transitions. -/
inductive ClockSyncPolicy where
  /-- Applies the complete correction as one explicit step. -/
  | step
  /-- Slews at a positive rate in parts per billion until within `thresholdNanos`. -/
  | slew (ratePpb : Nat) (thresholdNanos : Nat)
  deriving DecidableEq, Repr, BEq

namespace ClockSyncPolicy

/-- Propositional validity contract for a `ClockSyncPolicy`. -/
def valid : ClockSyncPolicy → Prop
  | .step => True
  | .slew ratePpb thresholdNanos => 0 < ratePpb ∧ 0 < thresholdNanos

/-- Executable validity check for a `ClockSyncPolicy`. -/
def isValid : ClockSyncPolicy → Bool
  | .step => true
  | .slew ratePpb thresholdNanos => decide (0 < ratePpb) && decide (0 < thresholdNanos)

/-- `isValid` is equivalent to `valid`. -/
theorem isValid_eq_true_iff (p : ClockSyncPolicy) : p.isValid = true ↔ p.valid := by
  cases p with
  | step => simp [isValid, valid]
  | slew _ _ => simp [isValid, valid]

end ClockSyncPolicy

/-! ## Part 2: Pure exact evaluators -/

/-- Clamps an integer `x` into the closed interval `[lo, hi]`. -/
def clampInt (lo hi x : Int) : Int :=
  if x < lo then lo
  else if hi < x then hi
  else x

private theorem clampInt_bounds {lo hi : Int} (hle : lo ≤ hi) (x : Int) :
    lo ≤ clampInt lo hi x ∧ clampInt lo hi x ≤ hi := by
  unfold clampInt
  split
  · omega
  · split <;> omega

/-- Deterministic modulo-indexed lookup into a lookup table (returns `0` if empty). -/
def tableLookup (table : List Int) (sampleIdx : Nat) : Int :=
  match table with
  | [] => 0
  | _ :: _ => table.getD (sampleIdx % table.length) 0

/-- Evaluates a `ClockMutation` against `baseNanos`, `sampleIdx`, and the current
`wanderOffset` using exact integer arithmetic. -/
def evalClockTransform (baseNanos : Nat) (mutation : ClockMutation) (sampleIdx : Nat)
    (wanderOffset : Int) : Int :=
  match mutation with
  | .none => (baseNanos : Int)
  | .offset offsetNanos => (baseNanos : Int) + offsetNanos
  | .drift num den =>
    if den = 0 then (baseNanos : Int) else (((baseNanos * num) / den : Nat) : Int)
  | .jump deltaNanos => (baseNanos : Int) + deltaNanos
  | .freeze valueNanos _ => (valueNanos : Int)
  | .jitter _ distributionNanos => (baseNanos : Int) + tableLookup distributionNanos sampleIdx
  | .wander _ => (baseNanos : Int) + wanderOffset

/-- Applies a `ClockMonotonicityPolicy` to a transformed `candidate` reading given
the previous exposed reading `lastRead`. -/
def applyMonotonicity (lastRead : Nat) (candidate : Int) (policy : ClockMonotonicityPolicy) :
    Except String Nat :=
  match policy with
  | .allowBackward => .ok candidate.toNat
  | .clampMonotonic =>
    if candidate < (lastRead : Int) then
      .ok lastRead
    else
      .ok candidate.toNat
  | .faultOnBackward =>
    if candidate < (lastRead : Int) then
      .error "clock value regressed below last observed reading"
    else
      .ok candidate.toNat

/-- Advances bounded deterministic clock wander by one step, returning
`(nextOffsetNanos, nextRatePpb)` with rate clamped to `[-maximumRatePpb, maximumRatePpb]`
and offset clamped to `[-maximumOffsetNanos, maximumOffsetNanos]`. -/
def stepWander (proc : ClockWanderProcess) (currentOffset : Int) (currentRatePpb : Int)
    (sampleIdx : Nat) : Int × Int :=
  let inc := tableLookup proc.incrementsPpb sampleIdx
  let maxRate : Int := (proc.maximumRatePpb : Int)
  let nextRate := clampInt (-maxRate) maxRate (currentRatePpb + inc)
  let deltaOffset := (nextRate * (proc.stepNanos : Int)) / (NANOS_PER_SECOND : Int)
  let maxOffset : Int := (proc.maximumOffsetNanos : Int)
  let nextOffset := clampInt (-maxOffset) maxOffset (currentOffset + deltaOffset)
  (nextOffset, nextRate)

/-- Computes the first future periodic deadline strictly greater than `nowNanos`
for a timer anchored at `deadlineNanos ≤ nowNanos` with positive `periodNanos`. -/
def nextPeriodicDeadline (nowNanos deadlineNanos periodNanos : Nat) : Nat :=
  let missed := (nowNanos - deadlineNanos) / periodNanos
  deadlineNanos + (missed + 1) * periodNanos

/-- Resolves a timer armed at `deadlineNanos` (with `periodNanos = 0` for one-shot)
against observed time `nowNanos` under `policy`, returning `(nextDeadline?, fired)`. -/
def resolveOverdueTimer (nowNanos deadlineNanos periodNanos : Nat)
    (policy : ClockOverdueTimerPolicy) : Option Nat × Bool :=
  if nowNanos < deadlineNanos then
    (some deadlineNanos, false)
  else
    let nextPeriodic? : Option Nat :=
      if periodNanos = 0 then
        none
      else
        some (nextPeriodicDeadline nowNanos deadlineNanos periodNanos)
    match policy with
    | .fireAtBoundary => (nextPeriodic?, true)
    | .drop => (nextPeriodic?, false)
    | .reschedulePeriodic => (nextPeriodic?, false)

/-- Every periodic reschedule strictly exceeds `nowNanos` when `0 < periodNanos`
and `deadlineNanos ≤ nowNanos`. -/
theorem nextPeriodicDeadline_gt {nowNanos deadlineNanos periodNanos : Nat}
    (hoverdue : deadlineNanos ≤ nowNanos) (hpos : 0 < periodNanos) :
    nowNanos < nextPeriodicDeadline nowNanos deadlineNanos periodNanos := by
  unfold nextPeriodicDeadline
  dsimp only
  have hdm := Nat.div_add_mod (nowNanos - deadlineNanos) periodNanos
  have hmod : (nowNanos - deadlineNanos) % periodNanos < periodNanos := Nat.mod_lt _ hpos
  have hcomm : periodNanos * ((nowNanos - deadlineNanos) / periodNanos) =
      ((nowNanos - deadlineNanos) / periodNanos) * periodNanos := Nat.mul_comm _ _
  rw [Nat.add_mul, Nat.one_mul]
  omega

/-! ## Part 3: Rules, state, events, refusals, guards, and `StepMachine` -/

/-- Policy knobs for the clock-fault state machine; all weakened flags are `false`
in `Rules.strict`. -/
structure Rules where
  /-- Weakened knob: skips monotonic clamping when `monotonicity = .clampMonotonic`. -/
  skipMonotonicClamp : Bool := false
  deriving DecidableEq, Repr, BEq

namespace Rules

/-- Production strict rule set with all weakened flags disabled. -/
def strict : Rules := {}

/-- Weakened rule set that bypasses monotonic clamping on backward reads. -/
def withSkipMonotonicClamp : Rules :=
  { skipMonotonicClamp := true }

end Rules

/-- Resolves the effective monotonicity policy under `rules`. -/
def effectiveMonotonicity (rules : Rules) (policy : ClockMonotonicityPolicy) :
    ClockMonotonicityPolicy :=
  match policy with
  | .clampMonotonic => if rules.skipMonotonicClamp then .allowBackward else .clampMonotonic
  | other => other

/-- Complete state of a single modeled guest clock source and its timer relationship. -/
structure State where
  /-- Active policy rules governing transitions. -/
  rules : Rules
  /-- Closed architecture or device clock family. -/
  sourceKind : ClockSourceKind
  /-- Underlying deterministic logical time in picoseconds. -/
  baseLogicalTicks : Nat
  /-- Most recent guest-visible nanosecond reading exposed by this source. -/
  lastObservedNanos : Nat
  /-- Active clock fault mutation. -/
  mutation : ClockMutation
  /-- Active monotonicity policy for transformed readings. -/
  monotonicity : ClockMonotonicityPolicy
  /-- Active disposition policy for timers made overdue by transforms. -/
  overduePolicy : ClockOverdueTimerPolicy
  /-- Current clock source health, failure, or fallback state. -/
  sourceState : ClockSourceTransition
  /-- Synchronization correction policy for source transitions. -/
  syncPolicy : ClockSyncPolicy
  /-- Current accumulated wander offset in nanoseconds. -/
  wanderOffsetNanos : Int
  /-- Current accumulated wander rate adjustment in parts per billion. -/
  wanderRatePpb : Int
  /-- Number of clock read samples evaluated on this source. -/
  sampleCount : Nat
  /-- Optional armed guest timer deadline in the source's nanosecond domain. -/
  armedTimerDeadlineNanos? : Option Nat
  /-- Period of the armed timer in nanoseconds (`0` for one-shot). -/
  timerPeriodNanos : Nat
  /-- Cumulative count of timer firings observed on this source. -/
  timersFired : Nat
  /-- Latch set when a backward reading triggers `.faultOnBackward`. -/
  faultedOnBackward : Bool
  deriving DecidableEq, Repr

/-- Initial clock-source state parameterized by `rules` and `sourceKind`. -/
def State.initWith (rules : Rules) (sourceKind : ClockSourceKind := .x86Tsc) : State where
  rules := rules
  sourceKind := sourceKind
  baseLogicalTicks := 0
  lastObservedNanos := 0
  mutation := .none
  monotonicity := .clampMonotonic
  overduePolicy := .fireAtBoundary
  sourceState := .healthy
  syncPolicy := .step
  wanderOffsetNanos := 0
  wanderRatePpb := 0
  sampleCount := 0
  armedTimerDeadlineNanos? := none
  timerPeriodNanos := 0
  timersFired := 0
  faultedOnBackward := false

/-- Production initial clock-source state under `Rules.strict`. -/
def State.init : State :=
  State.initWith Rules.strict .x86Tsc

/-- Transitions of the guest clock-fault state machine. -/
inductive Event where
  /-- Advance underlying deterministic picosecond ticks by a positive delta. -/
  | advanceBase (deltaTicks : Nat)
  /-- Install a validated clock transform, monotonicity policy, and overdue-timer policy. -/
  | setTransform (mutation : ClockMutation) (mono : ClockMonotonicityPolicy)
      (overdue : ClockOverdueTimerPolicy)
  /-- Sample a guest-visible clock reading from the source. -/
  | readClock
  /-- Transition source health/failure/fallback state with a validated sync policy. -/
  | transitionSource (tr : ClockSourceTransition) (sync : ClockSyncPolicy)
  /-- Arm a one-shot (`periodNanos = 0`) or periodic guest timer at `deadlineNanos`. -/
  | armTimer (deadlineNanos periodNanos : Nat)
  /-- Evaluate the currently armed timer against `lastObservedNanos`. -/
  | checkOverdueTimer
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Logical time advances must be strictly positive. -/
  | zeroTickAdvance
  /-- Clock mutation parameters failed contract validation. -/
  | invalidMutation
  /-- Clock source is failed with `readError` and cannot return a reading. -/
  | sourceReadError
  /-- Clock source previously faulted on a backward reading under `faultOnBackward`. -/
  | sourceFaultedOnBackward
  /-- Synchronization policy parameters failed contract validation. -/
  | invalidSyncPolicy
  /-- Fallback transition requires a nonempty fallback source identity. -/
  | emptyFallbackSource
  /-- No guest timer is currently armed on this clock source. -/
  | noTimerArmed
  deriving DecidableEq, Repr, BEq

/-- Guard predicate governing when an event is permitted in state `s`. -/
def Allowed (s : State) : Event → Prop
  | .advanceBase deltaTicks => 0 < deltaTicks
  | .setTransform mutation _ _ => mutation.valid
  | .readClock =>
    s.faultedOnBackward = false ∧ s.sourceState ≠ .failed .readError
  | .transitionSource tr sync =>
    sync.valid ∧ (∀ src, tr = .fallback src → src ≠ "")
  | .armTimer _ _ =>
    s.faultedOnBackward = false
  | .checkOverdueTimer =>
    s.armedTimerDeadlineNanos?.isSome = true

/-- Executable guard check returning a structured `Refusal` on rejection. -/
def check (s : State) : Event → Except Refusal Unit
  | .advanceBase deltaTicks =>
    if 0 < deltaTicks then .ok () else .error .zeroTickAdvance
  | .setTransform mutation _ _ =>
    if mutation.isValid then .ok () else .error .invalidMutation
  | .readClock =>
    if s.faultedOnBackward then
      .error .sourceFaultedOnBackward
    else
      match s.sourceState with
      | .failed .readError => .error .sourceReadError
      | _ => .ok ()
  | .transitionSource tr sync =>
    if !sync.isValid then
      .error .invalidSyncPolicy
    else
      match tr with
      | .fallback src =>
        if src == "" then .error .emptyFallbackSource else .ok ()
      | _ => .ok ()
  | .armTimer _ _ =>
    if s.faultedOnBackward then .error .sourceFaultedOnBackward else .ok ()
  | .checkOverdueTimer =>
    match s.armedTimerDeadlineNanos? with
    | some _ => .ok ()
    | none => .error .noTimerArmed

/-- Soundness of `check`: every accepted event satisfies `Allowed`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e := by
  cases e with
  | advanceBase deltaTicks =>
    simp only [check, Allowed] at h ⊢
    split at h
    · assumption
    · cases h
  | setTransform mutation mono overdue =>
    simp only [check, Allowed] at h ⊢
    split at h
    · rename_i hval
      exact (ClockMutation.isValid_eq_true_iff mutation).mp hval
    · cases h
  | readClock =>
    simp only [check, Allowed] at h ⊢
    cases hf : s.faultedOnBackward with
    | true => simp [hf] at h
    | false =>
      simp only [hf, Bool.false_eq_true, ↓reduceIte] at h
      refine ⟨rfl, ?_⟩
      cases hs : s.sourceState with
      | healthy => intro heq; cases heq
      | degraded => intro heq; cases heq
      | fallback _ => intro heq; cases heq
      | failed beh =>
        cases beh with
        | stop => intro heq; cases heq
        | readError => simp [hs] at h
  | transitionSource tr sync =>
    simp only [check, Allowed] at h ⊢
    cases hsync : sync.isValid with
    | false => simp [hsync] at h
    | true =>
      simp only [hsync, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      refine ⟨(ClockSyncPolicy.isValid_eq_true_iff sync).mp hsync, ?_⟩
      cases tr with
      | healthy => intro _ heq; cases heq
      | degraded => intro _ heq; cases heq
      | failed _ => intro _ heq; cases heq
      | fallback src =>
        simp only at h
        split at h
        · cases h
        · rename_i hne
          intro src' heq
          injection heq with hsrc
          subst hsrc
          intro hempty
          simp [hempty] at hne
  | armTimer _ _ =>
    simp only [check, Allowed] at h ⊢
    cases hf : s.faultedOnBackward with
    | true => simp [hf] at h
    | false => rfl
  | checkOverdueTimer =>
    simp only [check, Allowed] at h ⊢
    cases ht : s.armedTimerDeadlineNanos? with
    | none => simp [ht] at h
    | some _ => rfl

/-- Evaluates one readable clock sample on `s`, stepping wander if active and
applying the effective monotonicity policy. -/
def applyReadClockReadable (s : State) : State :=
  let nextWander : Int × Int :=
    match s.mutation with
    | .wander proc => stepWander proc s.wanderOffsetNanos s.wanderRatePpb s.sampleCount
    | _ => (s.wanderOffsetNanos, s.wanderRatePpb)
  let baseNanos := logicalTicksToNanos s.baseLogicalTicks
  let candidate := evalClockTransform baseNanos s.mutation s.sampleCount nextWander.1
  let effPolicy := effectiveMonotonicity s.rules s.monotonicity
  match applyMonotonicity s.lastObservedNanos candidate effPolicy with
  | .ok observed =>
    { s with
      lastObservedNanos := observed
      wanderOffsetNanos := nextWander.1
      wanderRatePpb := nextWander.2
      sampleCount := s.sampleCount + 1 }
  | .error _ =>
    { s with
      faultedOnBackward := true
      wanderOffsetNanos := nextWander.1
      wanderRatePpb := nextWander.2
      sampleCount := s.sampleCount + 1 }

/-- Total transition function of the guest clock-fault state machine. -/
def apply (s : State) : Event → State
  | .advanceBase deltaTicks =>
    { s with baseLogicalTicks := s.baseLogicalTicks + deltaTicks }
  | .setTransform mutation mono overdue =>
    { s with
      mutation := mutation
      monotonicity := mono
      overduePolicy := overdue
      wanderOffsetNanos := 0
      wanderRatePpb := 0 }
  | .readClock =>
    match s.sourceState with
    | .failed .readError => s
    | .failed .stop =>
      { s with sampleCount := s.sampleCount + 1 }
    | .healthy | .degraded | .fallback _ =>
      applyReadClockReadable s
  | .transitionSource tr sync =>
    let nextFaulted :=
      match tr with
      | .healthy => false
      | _ => s.faultedOnBackward
    { s with
      sourceState := tr
      syncPolicy := sync
      faultedOnBackward := nextFaulted }
  | .armTimer deadlineNanos periodNanos =>
    { s with
      armedTimerDeadlineNanos? := some deadlineNanos
      timerPeriodNanos := periodNanos }
  | .checkOverdueTimer =>
    match s.armedTimerDeadlineNanos? with
    | none => s
    | some deadline =>
      let (nextDeadline?, fired) :=
        resolveOverdueTimer s.lastObservedNanos deadline s.timerPeriodNanos s.overduePolicy
      { s with
        armedTimerDeadlineNanos? := nextDeadline?
        timersFired := if fired then s.timersFired + 1 else s.timersFired }

/-- Guest clock-fault `StepMachine`. -/
def machine : StepMachine State Event Refusal where
  Allowed := Allowed
  apply := apply
  check := check
  check_sound := check_sound

/-- One-step relation of the guest clock-fault state machine. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive safety invariant of the strict guest clock-fault state machine. -/
structure Inv (s : State) : Prop where
  /-- Production strict policy rules remain active. -/
  strictRules : s.rules = Rules.strict
  /-- Active clock mutation satisfies its closed validation contract. -/
  mutationValid : s.mutation.valid
  /-- Active synchronization policy satisfies its closed validation contract. -/
  syncPolicyValid : s.syncPolicy.valid
  /-- Any active fallback clock source carries a nonempty identity. -/
  fallbackNonEmpty : ∀ src, s.sourceState = .fallback src → src ≠ ""
  /-- Whenever wander is active, both offset and rate remain within their declared bounds. -/
  wanderBounded :
    ∀ proc, s.mutation = .wander proc →
      -(proc.maximumOffsetNanos : Int) ≤ s.wanderOffsetNanos ∧
      s.wanderOffsetNanos ≤ (proc.maximumOffsetNanos : Int) ∧
      -(proc.maximumRatePpb : Int) ≤ s.wanderRatePpb ∧
      s.wanderRatePpb ≤ (proc.maximumRatePpb : Int)

/-! ## Part 5: Safety and liveness theorems -/

/-- `stepWander` always clamps both offset and rate into their declared symmetric bounds. -/
theorem wander_rate_and_offset_bounded (proc : ClockWanderProcess)
    (currentOffset currentRatePpb : Int) (sampleIdx : Nat) :
    -(proc.maximumOffsetNanos : Int) ≤
      (stepWander proc currentOffset currentRatePpb sampleIdx).1 ∧
    (stepWander proc currentOffset currentRatePpb sampleIdx).1 ≤
      (proc.maximumOffsetNanos : Int) ∧
    -(proc.maximumRatePpb : Int) ≤
      (stepWander proc currentOffset currentRatePpb sampleIdx).2 ∧
    (stepWander proc currentOffset currentRatePpb sampleIdx).2 ≤
      (proc.maximumRatePpb : Int) := by
  unfold stepWander
  dsimp only
  have hrate := clampInt_bounds (lo := -(proc.maximumRatePpb : Int))
    (hi := (proc.maximumRatePpb : Int)) (by omega)
    (currentRatePpb + tableLookup proc.incrementsPpb sampleIdx)
  have hoff := clampInt_bounds (lo := -(proc.maximumOffsetNanos : Int))
    (hi := (proc.maximumOffsetNanos : Int)) (by omega)
    (currentOffset +
      clampInt (-(proc.maximumRatePpb : Int)) (proc.maximumRatePpb : Int)
        (currentRatePpb + tableLookup proc.incrementsPpb sampleIdx) *
      (proc.stepNanos : Int) / (NANOS_PER_SECOND : Int))
  exact ⟨hoff.1, hoff.2, hrate.1, hrate.2⟩

private theorem inv_applyReadClockReadable {s : State} (hinv : Inv s) :
    Inv (applyReadClockReadable s) := by
  unfold applyReadClockReadable
  dsimp only
  split
  · refine
      { strictRules := hinv.strictRules
        mutationValid := hinv.mutationValid
        syncPolicyValid := hinv.syncPolicyValid
        fallbackNonEmpty := hinv.fallbackNonEmpty
        wanderBounded := ?_ }
    intro proc hm
    rw [hm]
    exact wander_rate_and_offset_bounded proc s.wanderOffsetNanos s.wanderRatePpb s.sampleCount
  · refine
      { strictRules := hinv.strictRules
        mutationValid := hinv.mutationValid
        syncPolicyValid := hinv.syncPolicyValid
        fallbackNonEmpty := hinv.fallbackNonEmpty
        wanderBounded := ?_ }
    intro proc hm
    rw [hm]
    exact wander_rate_and_offset_bounded proc s.wanderOffsetNanos s.wanderRatePpb s.sampleCount

/-- The production initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  strictRules := rfl
  mutationValid := trivial
  syncPolicyValid := trivial
  fallbackNonEmpty := fun _ h => by cases h
  wanderBounded := fun _ h => by cases h

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine] at hallow ⊢
  cases e with
  | advanceBase _ =>
    exact
      { strictRules := hinv.strictRules
        mutationValid := hinv.mutationValid
        syncPolicyValid := hinv.syncPolicyValid
        fallbackNonEmpty := hinv.fallbackNonEmpty
        wanderBounded := hinv.wanderBounded }
  | setTransform _ _ _ =>
    exact
      { strictRules := hinv.strictRules
        mutationValid := hallow
        syncPolicyValid := hinv.syncPolicyValid
        fallbackNonEmpty := hinv.fallbackNonEmpty
        wanderBounded := fun proc _ => by
          dsimp only [apply]
          omega }
  | readClock =>
    cases hs : s.sourceState with
    | failed beh =>
      cases beh with
      | readError =>
        exfalso
        exact hallow.2 hs
      | stop =>
        simp only [apply, hs]
        exact
          { strictRules := hinv.strictRules
            mutationValid := hinv.mutationValid
            syncPolicyValid := hinv.syncPolicyValid
            fallbackNonEmpty := fun src hfb => hinv.fallbackNonEmpty src (hs ▸ hfb)
            wanderBounded := hinv.wanderBounded }
    | healthy | degraded | fallback _ =>
      simp only [apply, hs]
      exact inv_applyReadClockReadable hinv
  | transitionSource tr sync =>
    exact
      { strictRules := hinv.strictRules
        mutationValid := hinv.mutationValid
        syncPolicyValid := hallow.1
        fallbackNonEmpty := fun src hfb => hallow.2 src hfb
        wanderBounded := hinv.wanderBounded }
  | armTimer _ _ =>
    exact
      { strictRules := hinv.strictRules
        mutationValid := hinv.mutationValid
        syncPolicyValid := hinv.syncPolicyValid
        fallbackNonEmpty := hinv.fallbackNonEmpty
        wanderBounded := hinv.wanderBounded }
  | checkOverdueTimer =>
    cases ht : s.armedTimerDeadlineNanos? with
    | none =>
      simp only [apply, ht]
      exact hinv
    | some _ =>
      simp only [apply, ht]
      exact
        { strictRules := hinv.strictRules
          mutationValid := hinv.mutationValid
          syncPolicyValid := hinv.syncPolicyValid
          fallbackNonEmpty := hinv.fallbackNonEmpty
          wanderBounded := hinv.wanderBounded }

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star ClockModel.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Under `.clampMonotonic`, `applyMonotonicity` never returns a reading smaller than `lastRead`. -/
theorem clampMonotonic_never_regresses (lastRead : Nat) (candidate : Int) (observed : Nat)
    (h : applyMonotonicity lastRead candidate .clampMonotonic = .ok observed) :
    lastRead ≤ observed := by
  simp only [applyMonotonicity] at h
  split at h
  · injection h with heq
    omega
  · injection h with heq
    omega

/-- Under `Rules.strict` and `.clampMonotonic`, `readClock` never regresses `lastObservedNanos`. -/
theorem readClock_clampMonotonic_never_regresses {s : State}
    (hrules : s.rules = Rules.strict)
    (hmono : s.monotonicity = .clampMonotonic) :
    s.lastObservedNanos ≤ (apply s .readClock).lastObservedNanos := by
  cases hs : s.sourceState with
  | failed beh =>
    cases beh <;> simp [apply, hs]
  | healthy | degraded | fallback _ =>
    simp only [apply, hs, applyReadClockReadable, hrules, hmono, effectiveMonotonicity, Rules.strict,
      Bool.false_eq_true, ↓reduceIte]
    split
    · rename_i obs hres
      exact clampMonotonic_never_regresses s.lastObservedNanos _ obs hres
    · exact Nat.le_refl _

/-- Under `.faultOnBackward`, any candidate strictly below `lastRead` is rejected with an error. -/
theorem faultOnBackward_rejects_regression (lastRead : Nat) (candidate : Int)
    (hreg : candidate < (lastRead : Int)) :
    ∃ msg, applyMonotonicity lastRead candidate .faultOnBackward = .error msg := by
  refine ⟨"clock value regressed below last observed reading", ?_⟩
  simp [applyMonotonicity, hreg]

/-- `evalClockTransform` is a pure deterministic function of its exact inputs. -/
theorem clock_eval_deterministic
    (base₁ base₂ : Nat) (mut₁ mut₂ : ClockMutation)
    (idx₁ idx₂ : Nat) (wander₁ wander₂ : Int)
    (hb : base₁ = base₂) (hm : mut₁ = mut₂) (hi : idx₁ = idx₂) (hw : wander₁ = wander₂) :
    evalClockTransform base₁ mut₁ idx₁ wander₁ =
      evalClockTransform base₂ mut₂ idx₂ wander₂ := by
  subst hb; subst hm; subst hi; subst hw
  rfl

/-- The `4 GHz` x86 virtual TSC projection is monotone in picosecond logical ticks. -/
theorem x86VirtualTsc_monotone {t₁ t₂ : Nat} (h : t₁ ≤ t₂) :
    x86VirtualTsc t₁ ≤ x86VirtualTsc t₂ :=
  Nat.div_le_div_right h

/-- The AArch64 `CNTVCT_EL0` generic timer projection is monotone in picosecond logical ticks. -/
theorem armGenericTimer_monotone {t₁ t₂ freqHz : Nat} (h : t₁ ≤ t₂) :
    armGenericTimerCntvct t₁ freqHz ≤ armGenericTimerCntvct t₂ freqHz :=
  Nat.div_le_div_right (Nat.mul_le_mul_right freqHz h)

/-- Liveness witness: from `State.init`, a guest clock can arm a timer, advance logical time,
observe a positive clock reading, and fire the overdue timer at the boundary. -/
theorem can_reach_clock_read_and_timer_fired :
    CanReach step
      (fun s =>
        0 < s.sampleCount ∧
        0 < s.lastObservedNanos ∧
        0 < s.timersFired ∧
        s.armedTimerDeadlineNanos? = none)
      State.init := by
  let e1 := Event.armTimer 1000 0
  let e2 := Event.advanceBase 2_000_000
  let e3 := Event.readClock
  let e4 := Event.checkOverdueTimer
  let s1 := apply State.init e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  have h1 : step State.init s1 := ⟨e1, check_sound State.init e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 rfl, rfl⟩
  refine ⟨s4, Star.head h1 (Star.head h2 (Star.head h3 (Star.single h4))), ?_⟩
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `skipMonotonicClamp`, a clock configured with `.clampMonotonic` regresses
backward on a negative offset read — whereas the identical strict-rules state clamps
and preserves monotonicity. -/
theorem skipMonotonicClamp_regresses_clock :
    ∃ s₁ s₂,
      Star step (State.initWith Rules.withSkipMonotonicClamp) s₁ ∧
      step s₁ s₂ ∧
      s₁.monotonicity = .clampMonotonic ∧
      s₂.lastObservedNanos < s₁.lastObservedNanos ∧
      s₁.lastObservedNanos ≤
        (apply { s₁ with rules := Rules.strict } .readClock).lastObservedNanos ∧
      ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withSkipMonotonicClamp
  let e1 := Event.advanceBase 10_000_000
  let e2 := Event.readClock
  let e3 := Event.setTransform (.offset (-6_000)) .clampMonotonic .fireAtBoundary
  let e4 := Event.readClock
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 rfl, rfl⟩
  refine ⟨s3, s4,
    Star.head h1 (Star.head h2 (Star.single h3)),
    h4, rfl, ?_, ?_, ?_⟩
  · decide
  · exact readClock_clampMonotonic_never_regresses (s := { s3 with rules := Rules.strict }) rfl rfl
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules

end Crucible.Vm.ClockModel
