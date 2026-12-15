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
# Deterministic round-robin vCPU machine, preemption mailbox, and node CPU faults (`RrMachine`)

Formal 6-part model of the host/protocol-visible deterministic round-robin (RR)
multi-vCPU execution model, scheduler-to-plugin preemption mailbox, deterministic
inter-vCPU interrupt (IPI) delivery boundary arithmetic, rational CPU service
capacity discipline, vCPU execution states, progress hangs with watchdog
policies, and node lifecycle state policies:

1. **Deterministic IPI Delivery, Preemption Mailbox & Fault State**:
   `deterministicIpiDeliveryIcount` matching
   `crates/crucible/crucible-qemu-protocol/src/preemption.rs`,
   `PreemptionKind` and `PreemptionMailbox` matching
   `crates/crucible/crucible-qemu-shmem/src/shmem/frame_node/preemption_mailbox.rs`,
   and `VcpuExecState`, `CpuServiceDiscipline`, `CpuServiceConfig`,
   `NodeLifecycleTransition`, `NodeStatePolicy`, `NodeHangScope`, and
   `NodeWatchdogPolicy` matching
   `crates/crucible/crucible-engine/src/model/fault_signal/node_effect.rs`.
2. **Rules, State, Events & Refusals**: `Rules` (with weakened knobs
   `clampOutOfWindowPreemption` and `allowExceedStrictCap`), 16-field `State`,
   exact `logicalTick s := s.rawRetired * 50 + s.idleBias`, 12 `Event`
   transitions, and structured `Refusal` errors.
3. **Guards & Transitions**: `Allowed`, `check`, `check_sound`, `apply`, and
   `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: strict rules active, positive vCPU count
   and RR quantum within `u64`, `vcpuStates.length = vcpuCount`, valid
   `rrCurrentVcpu`, at-most-one-outstanding preemption mailbox with valid
   authorization window (`deadlineTick ≤ atTick ≤ ceilingTick`), valid CPU
   service configuration and strict-cap budget enforcement, and aligned
   non-premature pending IPIs.
5. **Safety & Liveness Theorems**: `deterministicIpiDelivery_none_of_zero_quantum`,
   `deterministicIpiDelivery_ge_sum`, `deterministicIpiDelivery_aligned`,
   `Inv.reach`, `mailbox_at_most_one_inflight`,
   `preemption_outside_window_rejected`, `strictCap_never_exceeds_budget`,
   `volatile_forbids_deviceReset`, `logicalTick_monotone_on_retire`, and
   `can_reach_rr_switch_and_ipi_delivered`.
6. **Weakened-Rules Counterexamples**:
   `clampOutOfWindowPreemption_violates_auth_window` and
   `exceedStrictCapServiceRatio_violates_cap`.
-/

namespace Crucible.Vm.RrMachine

open Crucible
open Crucible.Core.Time

/-! ## Part 1: Deterministic IPI delivery, preemption mailbox, and fault-state types -/

/-- Checked unsigned 64-bit addition failing closed (`none`) on overflow. -/
def checkedAddU64 (a b : UInt64) : Option UInt64 :=
  if a.toNat + b.toNat < UInt64.size then
    some (UInt64.ofNat (a.toNat + b.toNat))
  else
    none

private theorem checkedAddU64_eq_some_iff {a b c : UInt64} :
    checkedAddU64 a b = some c ↔
      a.toNat + b.toNat < UInt64.size ∧ c.toNat = a.toNat + b.toNat := by
  unfold checkedAddU64
  constructor
  · intro h
    split at h
    · rename_i hlt
      injection h with hc
      subst hc
      exact ⟨hlt, by simp [Nat.mod_eq_of_lt hlt]⟩
    · cases h
  · rintro ⟨hlt, hnat⟩
    simp only [hlt, ↓reduceIte, Option.some.injEq]
    apply UInt64.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    simpa [Nat.mod_eq_of_lt hlt] using hnat.symm

/-- Rounds an inter-vCPU interrupt to its deterministic RR delivery boundary,
matching `crucible_qemu_protocol::preemption::deterministic_ipi_delivery_icount`.

Computes `sendIcount + fixedLatency` rounded up to the next multiple of
`rrSwitchQuantum`. Returns `none` when `rrSwitchQuantum == 0` or when either
addition overflows `UInt64`. -/
def deterministicIpiDeliveryIcount (sendIcount fixedLatency rrSwitchQuantum : UInt64) :
    Option UInt64 :=
  if rrSwitchQuantum == 0 then
    none
  else
    match checkedAddU64 sendIcount fixedLatency with
    | none => none
    | some earliest =>
      let remainder := earliest % rrSwitchQuantum
      if remainder == 0 then
        some earliest
      else
        checkedAddU64 earliest (rrSwitchQuantum - remainder)

/-- A zero RR switch quantum always fails closed with `none`. -/
theorem deterministicIpiDelivery_none_of_zero_quantum (sendIcount fixedLatency : UInt64) :
    deterministicIpiDeliveryIcount sendIcount fixedLatency 0 = none := by
  simp [deterministicIpiDeliveryIcount]

private theorem uint64_toNat_pos_of_ne_zero {x : UInt64} (h : (x == 0) = false) :
    0 < x.toNat := by
  match Nat.eq_zero_or_pos x.toNat with
  | .inr hpos => exact hpos
  | .inl hz =>
    have hx : x = 0 := by
      apply UInt64.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      exact hz
    subst hx
    simp at h

private theorem uint64_toNat_sub_of_lt {a b : UInt64} (h : b.toNat < a.toNat) :
    (a - b).toNat = a.toNat - b.toNat := by
  have hle : b ≤ a := UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt h)
  exact UInt64.toNat_sub_of_le a b hle

/-- Every admitted deterministic IPI delivery icount is at least `sendIcount + fixedLatency`. -/
theorem deterministicIpiDelivery_ge_sum
    {sendIcount fixedLatency rrSwitchQuantum delivery : UInt64}
    (h : deterministicIpiDeliveryIcount sendIcount fixedLatency rrSwitchQuantum = some delivery) :
    sendIcount.toNat + fixedLatency.toNat ≤ delivery.toNat := by
  unfold deterministicIpiDeliveryIcount at h
  cases hq : (rrSwitchQuantum == 0) with
  | true => simp [hq] at h
  | false =>
    simp only [hq, Bool.false_eq_true, ↓reduceIte] at h
    cases hadd : checkedAddU64 sendIcount fixedLatency with
    | none => simp [hadd] at h
    | some earliest =>
      simp only [hadd] at h
      have ⟨_, hearliest⟩ := checkedAddU64_eq_some_iff.mp hadd
      split at h
      · injection h with hdel
        subst hdel
        omega
      · have ⟨_, hdel⟩ := checkedAddU64_eq_some_iff.mp h
        omega

/-- Every admitted deterministic IPI delivery icount is an exact multiple of `rrSwitchQuantum`. -/
theorem deterministicIpiDelivery_aligned
    {sendIcount fixedLatency rrSwitchQuantum delivery : UInt64}
    (h : deterministicIpiDeliveryIcount sendIcount fixedLatency rrSwitchQuantum = some delivery) :
    delivery.toNat % rrSwitchQuantum.toNat = 0 := by
  unfold deterministicIpiDeliveryIcount at h
  cases hq : (rrSwitchQuantum == 0) with
  | true => simp [hq] at h
  | false =>
    have hqpos : 0 < rrSwitchQuantum.toNat := uint64_toNat_pos_of_ne_zero hq
    simp only [hq, Bool.false_eq_true, ↓reduceIte] at h
    cases hadd : checkedAddU64 sendIcount fixedLatency with
    | none => simp [hadd] at h
    | some earliest =>
      simp only [hadd] at h
      cases hrem : (earliest % rrSwitchQuantum == 0) with
      | true =>
        simp only [hrem, ↓reduceIte, Option.some.injEq] at h
        subst h
        have hrem0 : earliest % rrSwitchQuantum = 0 := beq_iff_eq.mp hrem
        have hmod : (earliest % rrSwitchQuantum).toNat = earliest.toNat % rrSwitchQuantum.toNat :=
          UInt64.toNat_mod earliest rrSwitchQuantum
        rw [hrem0] at hmod
        exact hmod.symm
      | false =>
        simp only [hrem, Bool.false_eq_true, ↓reduceIte] at h
        have ⟨_, hdel⟩ := checkedAddU64_eq_some_iff.mp h
        have hrem_nat : (earliest % rrSwitchQuantum).toNat =
            earliest.toNat % rrSwitchQuantum.toNat :=
          UInt64.toNat_mod earliest rrSwitchQuantum
        have hrem_lt : (earliest % rrSwitchQuantum).toNat < rrSwitchQuantum.toNat := by
          rw [hrem_nat]
          exact Nat.mod_lt _ hqpos
        have hsub : (rrSwitchQuantum - earliest % rrSwitchQuantum).toNat =
            rrSwitchQuantum.toNat - earliest.toNat % rrSwitchQuantum.toNat := by
          rw [uint64_toNat_sub_of_lt hrem_lt, hrem_nat]
        have hdiv := Nat.div_add_mod earliest.toNat rrSwitchQuantum.toNat
        have hmod_le : earliest.toNat % rrSwitchQuantum.toNat ≤ rrSwitchQuantum.toNat :=
          Nat.le_of_lt (Nat.mod_lt _ hqpos)
        have hsum : delivery.toNat =
            (earliest.toNat / rrSwitchQuantum.toNat + 1) * rrSwitchQuantum.toNat := by
          rw [hdel, hsub, Nat.add_mul, Nat.one_mul, Nat.mul_comm (earliest.toNat / rrSwitchQuantum.toNat)]
          omega
        rw [hsum]
        exact Nat.mul_mod_left _ _

/-! ### Preemption mailbox -/

/-- Kind-specific payload carried by the scheduler-to-plugin preemption mailbox. -/
inductive PreemptionKind where
  /-- Empty mailbox slot with no active command. -/
  | none
  /-- Commanded vCPU switch from `fromVcpu` to `toVcpu`. -/
  | vcpuSwitch (fromVcpu toVcpu : Nat)
  /-- Commanded interrupt delivery of `irq` to `targetVcpu`. -/
  | interruptAt (targetVcpu irq : Nat)
  deriving DecidableEq, Repr, BEq

instance : LawfulBEq PreemptionKind where
  eq_of_beq {a b} h := by
    cases a <;> cases b <;> simp only [BEq.beq] at h
    · rfl
    · cases h
    · cases h
    · cases h
    · rcases Bool.and_eq_true_iff.mp h with ⟨h1, h2⟩
      rw [beq_iff_eq.mp h1, beq_iff_eq.mp h2]
    · cases h
    · cases h
    · cases h
    · rcases Bool.and_eq_true_iff.mp h with ⟨h1, h2⟩
      rw [beq_iff_eq.mp h1, beq_iff_eq.mp h2]
  rfl {a} := by
    cases a
    · rfl
    · simp [BEq.beq, instBEqPreemptionKind.beq]
    · simp [BEq.beq, instBEqPreemptionKind.beq]

/-- Shared-memory scheduler-to-plugin preemption mailbox state.

Maintains at most one outstanding command (`consumedSeq ≤ publishedSeq ≤ consumedSeq + 1`)
and an inclusive authorization window `deadlineTick ≤ atTick ≤ ceilingTick`. -/
structure PreemptionMailbox where
  /-- Exact logical tick at which the commanded preemption must take effect. -/
  atTick : Nat
  /-- Inclusive lower bound authorized by the scheduler. -/
  deadlineTick : Nat
  /-- Inclusive upper bound authorized by the scheduler. -/
  ceilingTick : Nat
  /-- Monotonic sequence number published by the host scheduler. -/
  publishedSeq : Nat
  /-- Monotonic sequence number acknowledged by the plugin. -/
  consumedSeq : Nat
  /-- Command payload (`.none` when idle). -/
  kind : PreemptionKind
  deriving DecidableEq, Repr, BEq

/-- Initial quiescent preemption mailbox. -/
def PreemptionMailbox.init : PreemptionMailbox where
  atTick := 0
  deadlineTick := 0
  ceilingTick := 0
  publishedSeq := 0
  consumedSeq := 0
  kind := .none

/-! ### vCPU execution state, CPU service capacity, lifecycle, and hang policies -/

/-- Execution state of a single guest vCPU. -/
inductive VcpuExecState where
  /-- The vCPU participates in deterministic RR scheduling. -/
  | online
  /-- The vCPU is removed from scheduling. -/
  | offline
  /-- The vCPU remains present but makes no progress (for example under a hang). -/
  | stalled
  /-- The vCPU is halted following a crash, power-off, or permanent failure. -/
  | halted
  deriving DecidableEq, Repr, BEq

instance : LawfulBEq VcpuExecState where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-- Deterministic vCPU capacity accounting discipline. -/
inductive CpuServiceDiscipline where
  /-- Unused capacity may be consumed by another eligible selected vCPU. -/
  | workConserving
  /-- Each scheduling window enforces its capacity cap independently without borrowing. -/
  | strictCap
  deriving DecidableEq, Repr, BEq

instance : LawfulBEq CpuServiceDiscipline where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-- Rational CPU service capacity configuration corresponding to `ExactRatio`
(`0 < capacityNum ≤ capacityDen`) over a positive scheduling quantum. -/
structure CpuServiceConfig where
  /-- Positive capacity ratio numerator (`0 < capacityNum`). -/
  capacityNum : Nat
  /-- Positive capacity ratio denominator (`capacityNum ≤ capacityDen`). -/
  capacityDen : Nat
  /-- Positive scheduling quantum in retired instructions (`0 < quantumInstructions`). -/
  quantumInstructions : Nat
  /-- Capacity accounting discipline (`workConserving` or `strictCap`). -/
  discipline : CpuServiceDiscipline
  deriving DecidableEq, Repr, BEq

namespace CpuServiceConfig

/-- Validates `0 < capacityNum ≤ capacityDen` and `0 < quantumInstructions`. -/
def isValid (cfg : CpuServiceConfig) : Bool :=
  decide (0 < cfg.capacityNum ∧ cfg.capacityNum ≤ cfg.capacityDen ∧ 0 < cfg.quantumInstructions)

/-- Exact floor instruction budget per scheduling window. -/
def windowBudget (cfg : CpuServiceConfig) : Nat :=
  (cfg.quantumInstructions * cfg.capacityNum) / cfg.capacityDen

end CpuServiceConfig

/-- Closed node lifecycle transitions matching `NodeLifecycleTransition`. -/
inductive NodeLifecycleTransition where
  /-- Begin or retry boot. -/
  | boot
  /-- Crash the running node. -/
  | crash
  /-- Reset the node. -/
  | reset
  /-- Remove power. -/
  | powerOff
  /-- Restore power and boot. -/
  | powerCycle
  /-- Enter a permanent failed state. -/
  | permanentFailure
  deriving DecidableEq, Repr, BEq

instance : LawfulBEq NodeLifecycleTransition where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

namespace NodeLifecycleTransition

/-- Whether a node in this lifecycle state may execute guest instructions. -/
def isRunnable : NodeLifecycleTransition → Bool
  | .boot => true
  | .reset => true
  | .powerCycle => true
  | .crash => false
  | .powerOff => false
  | .permanentFailure => false

end NodeLifecycleTransition

/-- Retention policy for volatile node or device state across a lifecycle transition. -/
inductive NodeStatePolicy where
  /-- Preserve the named state. -/
  | preserve
  /-- Clear the named state. -/
  | clear
  /-- Reinitialize through the production device's reset semantics (forbidden for volatile state). -/
  | deviceReset
  deriving DecidableEq, Repr, BEq

instance : LawfulBEq NodeStatePolicy where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-- Scope of a deterministic progress hang. -/
inductive NodeHangScope where
  /-- Stop progress across every vCPU and device scheduler on the node. -/
  | node
  /-- Stop progress on the named vCPU indices. -/
  | vcpus (ids : List Nat)
  /-- Stop progress in the named production device. -/
  | device (name : String)
  deriving DecidableEq, Repr, BEq

namespace NodeHangScope

/-- Checks that any vCPU scope names a nonempty list of valid vCPU indices. -/
def isValid (scope : NodeHangScope) (vcpuCount : Nat) : Bool :=
  match scope with
  | .node => true
  | .vcpus ids => !ids.isEmpty && ids.all (fun id => decide (id < vcpuCount))
  | .device _ => true

end NodeHangScope

/-- Deterministic watchdog behavior while a node or subcomponent is hung. -/
inductive NodeWatchdogPolicy where
  /-- Leave recovery entirely to an explicit recovery event. -/
  | disabled
  /-- Schedule a lifecycle transition after a positive virtual timeout in nanoseconds. -/
  | transitionAfter (timeoutNanos : Nat) (transition : NodeLifecycleTransition)
  deriving DecidableEq, Repr, BEq

namespace NodeWatchdogPolicy

/-- Checks that a `transitionAfter` policy has a strictly positive virtual timeout. -/
def isValid : NodeWatchdogPolicy → Bool
  | .disabled => true
  | .transitionAfter timeoutNanos _ => decide (0 < timeoutNanos)

end NodeWatchdogPolicy

/-- Tracked inter-vCPU interrupt scheduled on a deterministic RR delivery boundary. -/
structure PendingIpi where
  /-- Sending vCPU index. -/
  fromVcpu : Nat
  /-- Destination vCPU index. -/
  toVcpu : Nat
  /-- Node retired-instruction coordinate at send time. -/
  sendIcount : Nat
  /-- Deterministic RR-aligned delivery coordinate. -/
  deliveryIcount : Nat
  /-- Whether the IPI has been delivered at or after `deliveryIcount`. -/
  delivered : Bool
  deriving DecidableEq, Repr, BEq

/-! ## Part 2: Rules, state, events, and refusals -/

/-- Policy knobs for the RR machine; all weakened flags are `false` in `Rules.strict`. -/
structure Rules where
  /-- Weakened knob: silently clamp out-of-window preemptions into `[deadline, ceiling]` instead of rejecting. -/
  clampOutOfWindowPreemption : Bool := false
  /-- Weakened knob: allow retiring instructions past `serviceWindowBudget` under `strictCap`. -/
  allowExceedStrictCap : Bool := false
  deriving DecidableEq, Repr, BEq

namespace Rules

/-- Production strict rule set with all weakened flags disabled. -/
def strict : Rules := {}

/-- Weakened rule set that clamps out-of-window preemption commands instead of rejecting them. -/
def withClampOutOfWindowPreemption : Rules :=
  { clampOutOfWindowPreemption := true }

/-- Weakened rule set that allows `retire` to exceed `serviceWindowBudget` under `strictCap`. -/
def withAllowExceedStrictCap : Rules :=
  { allowExceedStrictCap := true }

end Rules

/-- Complete state of the deterministic round-robin vCPU machine and node fault state. -/
structure State where
  /-- Active policy rules governing transitions. -/
  rules : Rules
  /-- Total configured vCPU count (`> 0`). -/
  vcpuCount : Nat
  /-- Per-vCPU execution states (length equals `vcpuCount`). -/
  vcpuStates : List VcpuExecState
  /-- Currently scheduled RR vCPU index (`< vcpuCount`). -/
  rrCurrentVcpu : Nat
  /-- Monotonic RR cursor position counting completed switches. -/
  rrCursorPosition : Nat
  /-- Positive deterministic RR switch quantum in retired instructions. -/
  rrSwitchQuantum : Nat
  /-- Total raw retired guest instructions across the node. -/
  rawRetired : Nat
  /-- Accumulated virtual-time idle bias in picosecond logical ticks. -/
  idleBias : Nat
  /-- Shared-memory scheduler-to-plugin preemption mailbox. -/
  mailbox : PreemptionMailbox
  /-- Optional active CPU service capacity configuration. -/
  serviceConfig? : Option CpuServiceConfig
  /-- Instructions retired in the current CPU service scheduling window. -/
  serviceExecutedInWindow : Nat
  /-- Instruction budget for the current CPU service scheduling window. -/
  serviceWindowBudget : Nat
  /-- Whether a progress hang is currently active on the node. -/
  hangActive : Bool
  /-- Optional watchdog deadline in logical ticks while hung. -/
  watchdogDeadlineTicks? : Option Nat
  /-- Current node lifecycle state. -/
  lifecycleState : NodeLifecycleTransition
  /-- Inter-vCPU interrupts scheduled on deterministic RR delivery boundaries. -/
  pendingIpis : List PendingIpi
  deriving DecidableEq, Repr

/-- Exact node logical tick: `rawRetired * 50 + idleBias` (`TICKS_PER_INSTRUCTION = 50`). -/
def logicalTick (s : State) : Nat :=
  s.rawRetired * TICKS_PER_INSTRUCTION + s.idleBias

/-- Initial 2-vCPU RR machine state parameterized by `rules` (`rrSwitchQuantum = 8`). -/
def State.initWith (rules : Rules) : State where
  rules := rules
  vcpuCount := 2
  vcpuStates := [.online, .online]
  rrCurrentVcpu := 0
  rrCursorPosition := 0
  rrSwitchQuantum := 8
  rawRetired := 0
  idleBias := 0
  mailbox := PreemptionMailbox.init
  serviceConfig? := none
  serviceExecutedInWindow := 0
  serviceWindowBudget := 0
  hangActive := false
  watchdogDeadlineTicks? := none
  lifecycleState := .boot
  pendingIpis := []

/-- Production initial RR machine state under `Rules.strict`. -/
def State.init : State :=
  State.initWith Rules.strict

/-- Transitions of the deterministic RR vCPU and node fault machine. -/
inductive Event where
  /-- Retire `insns` guest instructions on the active vCPU. -/
  | retire (insns : Nat)
  /-- Perform a deterministic RR vCPU switch to `toVcpu` at a quantum boundary. -/
  | rrSwitch (toVcpu : Nat)
  /-- Advance virtual idle time by `biasTicks` logical ticks without retiring instructions. -/
  | advanceIdle (biasTicks : Nat)
  /-- Publish a preemption command into the shared-memory mailbox. -/
  | publishPreemption (kind : PreemptionKind) (atTick deadline ceiling : Nat)
  /-- Acknowledge consumption of the currently outstanding preemption sequence `seq`. -/
  | consumePreemption (seq : Nat)
  /-- Send an inter-vCPU interrupt from `fromVcpu` to `toVcpu` with `fixedLatency` icount. -/
  | sendIpi (fromVcpu toVcpu fixedLatency : Nat)
  /-- Deliver all pending IPIs whose deterministic delivery boundary has been reached. -/
  | deliverDueIpis
  /-- Install a rational CPU service capacity configuration. -/
  | configureCpuService (cfg : CpuServiceConfig)
  /-- Transition a specific vCPU to a new execution state. -/
  | setVcpuState (vcpu : Nat) (st : VcpuExecState)
  /-- Trigger a deterministic node, vCPU, or device hang with watchdog policy. -/
  | triggerHang (scope : NodeHangScope) (watchdog : NodeWatchdogPolicy)
  /-- Recover from an active progress hang. -/
  | recoverHang
  /-- Apply a node lifecycle transition with explicit volatile and device state policies. -/
  | applyLifecycle (tr : NodeLifecycleTransition) (volatilePol devicePol : NodeStatePolicy)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Requested instruction or tick delta must be strictly positive. -/
  | nonPositiveDelta
  /-- Operation is blocked while a node hang is active. -/
  | hangActive
  /-- Operation requires an active hang to recover from. -/
  | notHung
  /-- Node lifecycle state is not runnable (`crash`, `powerOff`, or `permanentFailure`). -/
  | nodeNotRunnable
  /-- vCPU index is out of range (`≥ vcpuCount`). -/
  | invalidVcpu
  /-- Target or current vCPU is not in `.online` execution state. -/
  | vcpuNotOnline
  /-- RR switch attempted off the deterministic `rrSwitchQuantum` boundary. -/
  | offQuantumBoundary
  /-- Retiring instructions would exceed `serviceWindowBudget` under `strictCap`. -/
  | strictCapExceeded
  /-- Preemption command kind cannot be `.none`. -/
  | invalidPreemptionKind
  /-- Prior preemption command has not been consumed yet. -/
  | preemptionOutstanding
  /-- Preemption authorization window is reversed (`deadline > ceiling`). -/
  | invalidPreemptionWindow
  /-- Preemption `atTick` lies outside `[deadline, ceiling]`. -/
  | preemptionOutsideWindow
  /-- Preemption consumption sequence does not match an outstanding published command. -/
  | preemptionConsumeMismatch
  /-- Deterministic IPI delivery arithmetic overflowed `u64` or quantum was zero. -/
  | ipiDeliveryOverflow
  /-- No undelivered pending IPI is due at the current `rawRetired`. -/
  | noDueIpis
  /-- CPU service configuration violated `0 < capacityNum ≤ capacityDen` or `0 < quantumInstructions`. -/
  | invalidServiceConfig
  /-- Hang scope named an empty or out-of-range vCPU set. -/
  | invalidHangScope
  /-- Watchdog `transitionAfter` timeout must be positive. -/
  | invalidWatchdogPolicy
  /-- Volatile node state policy forbids `deviceReset`. -/
  | volatileForbidsDeviceReset
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate governing when an event is permitted in state `s`. -/
def Allowed (s : State) : Event → Prop
  | .retire insns =>
    0 < insns ∧
    s.hangActive = false ∧
    s.lifecycleState.isRunnable = true ∧
    s.vcpuStates[s.rrCurrentVcpu]? = some .online ∧
    (match s.serviceConfig? with
      | some cfg =>
        cfg.discipline ≠ .strictCap ∨
          s.rules.allowExceedStrictCap = true ∨
          s.serviceExecutedInWindow + insns ≤ s.serviceWindowBudget
      | none => True)
  | .rrSwitch toVcpu =>
    s.hangActive = false ∧
    s.lifecycleState.isRunnable = true ∧
    toVcpu < s.vcpuCount ∧
    s.vcpuStates[toVcpu]? = some .online ∧
    s.rawRetired % s.rrSwitchQuantum = 0
  | .advanceIdle biasTicks =>
    0 < biasTicks ∧
    s.hangActive = false ∧
    s.lifecycleState.isRunnable = true
  | .publishPreemption kind atTick deadline ceiling =>
    kind ≠ .none ∧
    s.mailbox.publishedSeq = s.mailbox.consumedSeq ∧
    deadline ≤ ceiling ∧
    (s.rules.clampOutOfWindowPreemption = true ∨ (deadline ≤ atTick ∧ atTick ≤ ceiling))
  | .consumePreemption seq =>
    s.mailbox.consumedSeq < s.mailbox.publishedSeq ∧
    seq = s.mailbox.publishedSeq
  | .sendIpi fromVcpu toVcpu fixedLatency =>
    s.hangActive = false ∧
    s.lifecycleState.isRunnable = true ∧
    fromVcpu < s.vcpuCount ∧
    toVcpu < s.vcpuCount ∧
    s.rawRetired < UInt64.size ∧
    fixedLatency < UInt64.size ∧
    s.rrSwitchQuantum < UInt64.size ∧
    (deterministicIpiDeliveryIcount
      (UInt64.ofNat s.rawRetired)
      (UInt64.ofNat fixedLatency)
      (UInt64.ofNat s.rrSwitchQuantum)).isSome = true
  | .deliverDueIpis =>
    s.hangActive = false ∧
    s.lifecycleState.isRunnable = true ∧
    ∃ ipi ∈ s.pendingIpis, ipi.delivered = false ∧ ipi.deliveryIcount ≤ s.rawRetired
  | .configureCpuService cfg =>
    0 < cfg.capacityNum ∧
    cfg.capacityNum ≤ cfg.capacityDen ∧
    0 < cfg.quantumInstructions
  | .setVcpuState vcpu _ =>
    vcpu < s.vcpuCount
  | .triggerHang scope watchdog =>
    s.hangActive = false ∧
    scope.isValid s.vcpuCount = true ∧
    watchdog.isValid = true
  | .recoverHang =>
    s.hangActive = true
  | .applyLifecycle _ volatilePol _ =>
    volatilePol ≠ .deviceReset

/-- Executable guard check returning a structured `Refusal` on rejection. -/
def check (s : State) : Event → Except Refusal Unit
  | .retire insns =>
    if insns == 0 then .error .nonPositiveDelta
    else if s.hangActive then .error .hangActive
    else if !s.lifecycleState.isRunnable then .error .nodeNotRunnable
    else if s.vcpuStates[s.rrCurrentVcpu]? != some .online then .error .vcpuNotOnline
    else
      match s.serviceConfig? with
      | some cfg =>
        if cfg.discipline == .strictCap && !s.rules.allowExceedStrictCap &&
            !(s.serviceExecutedInWindow + insns ≤ s.serviceWindowBudget) then
          .error .strictCapExceeded
        else
          .ok ()
      | none => .ok ()
  | .rrSwitch toVcpu =>
    if s.hangActive then .error .hangActive
    else if !s.lifecycleState.isRunnable then .error .nodeNotRunnable
    else if !(toVcpu < s.vcpuCount) then .error .invalidVcpu
    else if s.vcpuStates[toVcpu]? != some .online then .error .vcpuNotOnline
    else if s.rawRetired % s.rrSwitchQuantum != 0 then .error .offQuantumBoundary
    else .ok ()
  | .advanceIdle biasTicks =>
    if biasTicks == 0 then .error .nonPositiveDelta
    else if s.hangActive then .error .hangActive
    else if !s.lifecycleState.isRunnable then .error .nodeNotRunnable
    else .ok ()
  | .publishPreemption kind atTick deadline ceiling =>
    if kind == .none then .error .invalidPreemptionKind
    else if s.mailbox.publishedSeq != s.mailbox.consumedSeq then .error .preemptionOutstanding
    else if !(deadline ≤ ceiling) then .error .invalidPreemptionWindow
    else if !(deadline ≤ atTick && atTick ≤ ceiling) && !s.rules.clampOutOfWindowPreemption then
      .error .preemptionOutsideWindow
    else
      .ok ()
  | .consumePreemption seq =>
    if s.mailbox.consumedSeq < s.mailbox.publishedSeq && seq == s.mailbox.publishedSeq then
      .ok ()
    else
      .error .preemptionConsumeMismatch
  | .sendIpi fromVcpu toVcpu fixedLatency =>
    if s.hangActive then .error .hangActive
    else if !s.lifecycleState.isRunnable then .error .nodeNotRunnable
    else if !(fromVcpu < s.vcpuCount && toVcpu < s.vcpuCount) then .error .invalidVcpu
    else if !(s.rawRetired < UInt64.size && fixedLatency < UInt64.size &&
        s.rrSwitchQuantum < UInt64.size) then
      .error .ipiDeliveryOverflow
    else if (deterministicIpiDeliveryIcount
        (UInt64.ofNat s.rawRetired)
        (UInt64.ofNat fixedLatency)
        (UInt64.ofNat s.rrSwitchQuantum)).isSome then
      .ok ()
    else
      .error .ipiDeliveryOverflow
  | .deliverDueIpis =>
    if s.hangActive then .error .hangActive
    else if !s.lifecycleState.isRunnable then .error .nodeNotRunnable
    else if s.pendingIpis.any (fun ipi => !ipi.delivered && decide (ipi.deliveryIcount ≤ s.rawRetired)) then
      .ok ()
    else
      .error .noDueIpis
  | .configureCpuService cfg =>
    if cfg.isValid then .ok () else .error .invalidServiceConfig
  | .setVcpuState vcpu _ =>
    if vcpu < s.vcpuCount then .ok () else .error .invalidVcpu
  | .triggerHang scope watchdog =>
    if s.hangActive then .error .hangActive
    else if !scope.isValid s.vcpuCount then .error .invalidHangScope
    else if !watchdog.isValid then .error .invalidWatchdogPolicy
    else .ok ()
  | .recoverHang =>
    if s.hangActive then .ok () else .error .notHung
  | .applyLifecycle _ volatilePol _ =>
    if volatilePol == .deviceReset then .error .volatileForbidsDeviceReset else .ok ()

/-- Soundness of `check`: every accepted event satisfies `Allowed`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e := by
  cases e with
  | retire insns =>
    simp only [check, Allowed] at h ⊢
    cases h0 : (insns == 0) with
    | true => simp [h0] at h
    | false =>
      cases hhang : s.hangActive with
      | true => simp [h0, hhang] at h
      | false =>
        cases hrun : s.lifecycleState.isRunnable with
        | false => simp [h0, hhang, hrun] at h
        | true =>
          simp only [h0, hhang, hrun, Bool.false_eq_true, Bool.not_true, ↓reduceIte] at h
          cases hv : (s.vcpuStates[s.rrCurrentVcpu]? != some .online) with
          | true => simp [hv] at h
          | false =>
            simp only [hv, Bool.false_eq_true, ↓reduceIte] at h
            have hpos : 0 < insns := by
              have hne : insns ≠ 0 := by
                intro heq; subst heq; simp at h0
              omega
            have honline : s.vcpuStates[s.rrCurrentVcpu]? = some .online := by
              by_cases heq : s.vcpuStates[s.rrCurrentVcpu]? = some .online
              · exact heq
              · simp [heq] at hv
            refine ⟨hpos, rfl, rfl, honline, ?_⟩
            cases hcfg : s.serviceConfig? with
            | none => trivial
            | some cfg =>
              simp only [hcfg] at h
              cases hdisc : cfg.discipline with
              | workConserving =>
                left
                intro heq
                rw [hdisc] at heq
                cases heq
              | strictCap =>
                cases hrule : s.rules.allowExceedStrictCap with
                | true => exact .inr (.inl rfl)
                | false =>
                  right; right
                  by_cases hle : s.serviceExecutedInWindow + insns ≤ s.serviceWindowBudget
                  · exact hle
                  · simp [hdisc, hrule, hle] at h
  | rrSwitch toVcpu =>
    simp only [check, Allowed] at h ⊢
    cases hhang : s.hangActive with
    | true => simp [hhang] at h
    | false =>
      cases hrun : s.lifecycleState.isRunnable with
      | false => simp [hhang, hrun] at h
      | true =>
        simp only [hhang, hrun, Bool.false_eq_true, Bool.not_true, ↓reduceIte] at h
        split at h
        · cases h
        · rename_i hlt
          simp only [Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not] at hlt
          cases hv : (s.vcpuStates[toVcpu]? != some .online) with
          | true => simp [hv] at h
          | false =>
            simp only [hv, Bool.false_eq_true, ↓reduceIte] at h
            cases hmod : (s.rawRetired % s.rrSwitchQuantum != 0) with
            | true => simp [hmod] at h
            | false =>
              have honline : s.vcpuStates[toVcpu]? = some .online := by
                by_cases heq : s.vcpuStates[toVcpu]? = some .online
                · exact heq
                · simp [heq] at hv
              have hmod0 : s.rawRetired % s.rrSwitchQuantum = 0 := by
                by_cases heq : s.rawRetired % s.rrSwitchQuantum = 0
                · exact heq
                · simp [heq] at hmod
              exact ⟨rfl, rfl, hlt, honline, hmod0⟩
  | advanceIdle biasTicks =>
    simp only [check, Allowed] at h ⊢
    cases h0 : (biasTicks == 0) with
    | true => simp [h0] at h
    | false =>
      cases hhang : s.hangActive with
      | true => simp [h0, hhang] at h
      | false =>
        cases hrun : s.lifecycleState.isRunnable with
        | false => simp [h0, hhang, hrun] at h
        | true =>
          have hpos : 0 < biasTicks := by
            have hne : biasTicks ≠ 0 := by
              intro heq; subst heq; simp at h0
            omega
          exact ⟨hpos, rfl, rfl⟩
  | publishPreemption kind atTick deadline ceiling =>
    simp only [check, Allowed] at h ⊢
    cases hk : (kind == .none) with
    | true => simp [hk] at h
    | false =>
      have hkne : kind ≠ .none := fun heq => by simp [heq] at hk
      simp only [hk, Bool.false_eq_true, ↓reduceIte] at h
      cases hseq : (s.mailbox.publishedSeq != s.mailbox.consumedSeq) with
      | true => simp [hseq] at h
      | false =>
        have hseqeq : s.mailbox.publishedSeq = s.mailbox.consumedSeq := by
          by_cases heq : s.mailbox.publishedSeq = s.mailbox.consumedSeq
          · exact heq
          · simp [heq] at hseq
        simp only [hseq, Bool.false_eq_true, ↓reduceIte] at h
        split at h
        · cases h
        · rename_i hwin
          simp only [Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not] at hwin
          refine ⟨hkne, hseqeq, hwin, ?_⟩
          cases hclamp : s.rules.clampOutOfWindowPreemption with
          | true => exact .inl rfl
          | false =>
            right
            simp only [hclamp, Bool.not_false, Bool.and_true] at h
            split at h
            · cases h
            · rename_i hnotout
              simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not,
                not_or, Decidable.not_not] at hnotout
              exact hnotout
  | consumePreemption seq =>
    simp only [check, Allowed] at h ⊢
    split at h
    · rename_i hboth
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hboth
      exact hboth
    · cases h
  | sendIpi fromVcpu toVcpu fixedLatency =>
    simp only [check, Allowed] at h ⊢
    cases hhang : s.hangActive with
    | true => simp [hhang] at h
    | false =>
      cases hrun : s.lifecycleState.isRunnable with
      | false => simp [hhang, hrun] at h
      | true =>
        simp only [hhang, hrun, Bool.false_eq_true, Bool.not_true, ↓reduceIte] at h
        split at h
        · cases h
        · rename_i hvcpus
          simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not,
            not_or, Decidable.not_not] at hvcpus
          split at h
          · cases h
          · rename_i hu64
            simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not,
              not_or, Decidable.not_not] at hu64
            split at h
            · rename_i hsome
              exact ⟨rfl, rfl, hvcpus.1, hvcpus.2, hu64.1.1, hu64.1.2, hu64.2, hsome⟩
            · cases h
  | deliverDueIpis =>
    simp only [check, Allowed] at h ⊢
    cases hhang : s.hangActive with
    | true => simp [hhang] at h
    | false =>
      cases hrun : s.lifecycleState.isRunnable with
      | false => simp [hhang, hrun] at h
      | true =>
        simp only [hhang, hrun, Bool.false_eq_true, Bool.not_true, ↓reduceIte] at h
        split at h
        · rename_i hany
          rcases List.any_eq_true.mp hany with ⟨ipi, hmem, hcond⟩
          simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hcond
          exact ⟨rfl, rfl, ipi, hmem, hcond.1, hcond.2⟩
        · cases h
  | configureCpuService cfg =>
    simp only [check, Allowed] at h ⊢
    split at h
    · rename_i hval
      unfold CpuServiceConfig.isValid at hval
      simp only [decide_eq_true_eq] at hval
      exact hval
    · cases h
  | setVcpuState vcpu st =>
    simp only [check, Allowed] at h ⊢
    split at h
    · assumption
    · cases h
  | triggerHang scope watchdog =>
    simp only [check, Allowed] at h ⊢
    cases hhang : s.hangActive with
    | true => simp [hhang] at h
    | false =>
      simp only [hhang, Bool.false_eq_true, ↓reduceIte] at h
      cases hsc : scope.isValid s.vcpuCount with
      | false => simp [hsc] at h
      | true =>
        cases hwd : watchdog.isValid with
        | false => simp [hsc, hwd] at h
        | true => exact ⟨rfl, rfl, rfl⟩
  | recoverHang =>
    simp only [check, Allowed] at h ⊢
    cases hhang : s.hangActive with
    | true => rfl
    | false => simp [hhang] at h
  | applyLifecycle tr volatilePol devicePol =>
    simp only [check, Allowed] at h ⊢
    cases hv : (volatilePol == .deviceReset) with
    | true => simp [hv] at h
    | false =>
      intro heq
      subst heq
      simp at hv

/-- Total transition function of the deterministic RR vCPU and node fault machine. -/
def apply (s : State) : Event → State
  | .retire insns =>
    { s with
      rawRetired := s.rawRetired + insns
      serviceExecutedInWindow := s.serviceExecutedInWindow + insns }
  | .rrSwitch toVcpu =>
    { s with
      rrCurrentVcpu := toVcpu
      rrCursorPosition := s.rrCursorPosition + 1
      serviceExecutedInWindow := 0 }
  | .advanceIdle biasTicks =>
    { s with idleBias := s.idleBias + biasTicks }
  | .publishPreemption kind atTick deadline ceiling =>
    let effectiveAtTick :=
      if s.rules.clampOutOfWindowPreemption then
        if atTick < deadline then deadline
        else if ceiling < atTick then ceiling
        else atTick
      else
        atTick
    { s with
      mailbox :=
        { atTick := effectiveAtTick
          deadlineTick := deadline
          ceilingTick := ceiling
          publishedSeq := s.mailbox.publishedSeq + 1
          consumedSeq := s.mailbox.consumedSeq
          kind := kind } }
  | .consumePreemption seq =>
    { s with
      mailbox :=
        { s.mailbox with
          consumedSeq := seq
          kind := .none } }
  | .sendIpi fromVcpu toVcpu fixedLatency =>
    match deterministicIpiDeliveryIcount
        (UInt64.ofNat s.rawRetired)
        (UInt64.ofNat fixedLatency)
        (UInt64.ofNat s.rrSwitchQuantum) with
    | some delivery =>
      let ipi : PendingIpi :=
        { fromVcpu := fromVcpu
          toVcpu := toVcpu
          sendIcount := s.rawRetired
          deliveryIcount := delivery.toNat
          delivered := false }
      { s with pendingIpis := ipi :: s.pendingIpis }
    | none => s
  | .deliverDueIpis =>
    { s with
      pendingIpis := s.pendingIpis.map (fun ipi =>
        if !ipi.delivered && decide (ipi.deliveryIcount ≤ s.rawRetired) then
          { ipi with delivered := true }
        else
          ipi) }
  | .configureCpuService cfg =>
    { s with
      serviceConfig? := some cfg
      serviceExecutedInWindow := 0
      serviceWindowBudget := cfg.windowBudget }
  | .setVcpuState vcpu st =>
    { s with vcpuStates := s.vcpuStates.set vcpu st }
  | .triggerHang scope watchdog =>
    let nextVcpus :=
      match scope with
      | .node => s.vcpuStates.map (fun st => if st == .online then .stalled else st)
      | .vcpus ids =>
        s.vcpuStates.mapIdx (fun idx st =>
          if decide (idx ∈ ids) && st == .online then .stalled else st)
      | .device _ => s.vcpuStates
    let deadline? :=
      match watchdog with
      | .disabled => none
      | .transitionAfter timeoutNanos _ =>
        some (logicalTick s + timeoutNanos * TICKS_PER_NS)
    { s with
      vcpuStates := nextVcpus
      hangActive := true
      watchdogDeadlineTicks? := deadline? }
  | .recoverHang =>
    { s with
      vcpuStates := s.vcpuStates.map (fun st => if st == .stalled then .online else st)
      hangActive := false
      watchdogDeadlineTicks? := none }
  | .applyLifecycle tr volatilePol _ =>
    let nextVcpus :=
      if tr.isRunnable then
        List.replicate s.vcpuCount .online
      else
        List.replicate s.vcpuCount .halted
    let nextIpis :=
      if volatilePol == .clear then [] else s.pendingIpis
    { s with
      vcpuStates := nextVcpus
      rrCurrentVcpu := 0
      rrCursorPosition := if tr.isRunnable then 0 else s.rrCursorPosition
      serviceExecutedInWindow := 0
      hangActive := false
      watchdogDeadlineTicks? := none
      lifecycleState := tr
      pendingIpis := nextIpis }

/-- RR vCPU and node fault `StepMachine`. -/
def machine : StepMachine State Event Refusal where
  Allowed := Allowed
  apply := apply
  check := check
  check_sound := check_sound

/-- One-step relation of the RR machine. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive safety invariant of the strict deterministic RR machine. -/
structure Inv (s : State) : Prop where
  /-- Production strict policy rules remain active. -/
  strictRules : s.rules = Rules.strict
  /-- At least one guest vCPU is configured. -/
  vcpuCountPos : 0 < s.vcpuCount
  /-- Per-vCPU state list matches `vcpuCount`. -/
  vcpuStatesLen : s.vcpuStates.length = s.vcpuCount
  /-- Active RR vCPU index is in bounds. -/
  rrCurrentValid : s.rrCurrentVcpu < s.vcpuCount
  /-- RR switch quantum is strictly positive and fits in `u64`. -/
  rrQuantumValid : 0 < s.rrSwitchQuantum ∧ s.rrSwitchQuantum < UInt64.size
  /-- Preemption mailbox enforces at-most-one-outstanding command. -/
  mailboxAtMostOne :
    s.mailbox.consumedSeq ≤ s.mailbox.publishedSeq ∧
    s.mailbox.publishedSeq ≤ s.mailbox.consumedSeq + 1
  /-- Preemption mailbox command tick lies within its inclusive authorization window. -/
  mailboxWindowValid :
    s.mailbox.deadlineTick ≤ s.mailbox.atTick ∧
    s.mailbox.atTick ≤ s.mailbox.ceilingTick
  /-- Any configured CPU service policy has valid positive capacity ratio and quantum. -/
  serviceConfigValid :
    ∀ cfg, s.serviceConfig? = some cfg →
      0 < cfg.capacityNum ∧ cfg.capacityNum ≤ cfg.capacityDen ∧
      0 < cfg.quantumInstructions ∧ s.serviceWindowBudget = cfg.windowBudget
  /-- Under `strictCap`, retired instructions in the current window never exceed the budget. -/
  strictCapBudget :
    ∀ cfg, s.serviceConfig? = some cfg → cfg.discipline = .strictCap →
      s.serviceExecutedInWindow ≤ s.serviceWindowBudget
  /-- Every tracked IPI has valid endpoints, RR-aligned non-retroactive delivery, and no premature delivery. -/
  pendingIpisValid :
    ∀ ipi ∈ s.pendingIpis,
      ipi.fromVcpu < s.vcpuCount ∧
      ipi.toVcpu < s.vcpuCount ∧
      ipi.sendIcount ≤ ipi.deliveryIcount ∧
      ipi.deliveryIcount % s.rrSwitchQuantum = 0 ∧
      (ipi.delivered = true → ipi.deliveryIcount ≤ s.rawRetired)

/-! ## Part 5: Safety and liveness theorems -/

/-- The production initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  strictRules := rfl
  vcpuCountPos := by decide
  vcpuStatesLen := rfl
  rrCurrentValid := by decide
  rrQuantumValid := by decide
  mailboxAtMostOne := by decide
  mailboxWindowValid := by decide
  serviceConfigValid := fun _ h => by cases h
  strictCapBudget := fun _ h _ => by cases h
  pendingIpisValid := fun _ h => nomatch h

/-- Every valid transition of `RrMachine` preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : RrMachine.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine] at hallow ⊢
  cases e with
  | retire insns =>
    rcases hallow with ⟨_, _, _, _, hcap⟩
    refine
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := hinv.vcpuStatesLen
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := ?_
        pendingIpisValid := ?_ }
    · intro cfg hcfg hdisc
      simp only [apply] at hcfg ⊢
      rw [hcfg] at hcap
      rcases hcap with hne | hflag | hle
      · exact absurd hdisc hne
      · simp [hinv.strictRules, Rules.strict] at hflag
      · exact hle
    · intro ipi hmem
      have hv := hinv.pendingIpisValid ipi hmem
      refine ⟨hv.1, hv.2.1, hv.2.2.1, hv.2.2.2.1, fun hdel => ?_⟩
      have hle := hv.2.2.2.2 hdel
      simp only [apply]
      omega
  | rrSwitch toVcpu =>
    rcases hallow with ⟨_, _, hlt, _, _⟩
    exact
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := hinv.vcpuStatesLen
        rrCurrentValid := hlt
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := fun _ _ _ => Nat.zero_le _
        pendingIpisValid := hinv.pendingIpisValid }
  | advanceIdle biasTicks =>
    exact
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := hinv.vcpuStatesLen
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := hinv.strictCapBudget
        pendingIpisValid := hinv.pendingIpisValid }
  | publishPreemption kind atTick deadline ceiling =>
    rcases hallow with ⟨_, hseq, _, hwin⟩
    have hclamp : s.rules.clampOutOfWindowPreemption = false := by
      simp [hinv.strictRules, Rules.strict]
    have hbounds : deadline ≤ atTick ∧ atTick ≤ ceiling := by
      rcases hwin with hflag | hb
      · rw [hclamp] at hflag
        cases hflag
      · exact hb
    exact
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := hinv.vcpuStatesLen
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := by
          simp only [apply, hseq]
          omega
        mailboxWindowValid := by
          simp only [apply, hclamp, Bool.false_eq_true, ↓reduceIte]
          exact hbounds
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := hinv.strictCapBudget
        pendingIpisValid := hinv.pendingIpisValid }
  | consumePreemption seq =>
    rcases hallow with ⟨_, hseq⟩
    exact
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := hinv.vcpuStatesLen
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := by
          simp only [apply, hseq]
          omega
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := hinv.strictCapBudget
        pendingIpisValid := hinv.pendingIpisValid }
  | sendIpi fromVcpu toVcpu fixedLatency =>
    rcases hallow with ⟨_, _, hfrom, hto, hraw, hlat, hqlt, hsome⟩
    cases hdel : deterministicIpiDeliveryIcount
        (UInt64.ofNat s.rawRetired)
        (UInt64.ofNat fixedLatency)
        (UInt64.ofNat s.rrSwitchQuantum) with
    | none => simp [hdel] at hsome
    | some delivery =>
      have hge := deterministicIpiDelivery_ge_sum hdel
      have halign := deterministicIpiDelivery_aligned hdel
      have hraw_eq : (UInt64.ofNat s.rawRetired).toNat = s.rawRetired := by
        simp [Nat.mod_eq_of_lt hraw]
      have hq_eq : (UInt64.ofNat s.rrSwitchQuantum).toNat = s.rrSwitchQuantum := by
        simp [Nat.mod_eq_of_lt hqlt]
      rw [hraw_eq] at hge
      rw [hq_eq] at halign
      refine
        { strictRules := by simp [apply, hdel, hinv.strictRules]
          vcpuCountPos := by simp [apply, hdel, hinv.vcpuCountPos]
          vcpuStatesLen := by simp [apply, hdel, hinv.vcpuStatesLen]
          rrCurrentValid := by simp [apply, hdel, hinv.rrCurrentValid]
          rrQuantumValid := by simp [apply, hdel, hinv.rrQuantumValid]
          mailboxAtMostOne := by simp [apply, hdel, hinv.mailboxAtMostOne]
          mailboxWindowValid := by simp [apply, hdel, hinv.mailboxWindowValid]
          serviceConfigValid := by
            simp only [apply, hdel]
            exact hinv.serviceConfigValid
          strictCapBudget := by
            simp only [apply, hdel]
            exact hinv.strictCapBudget
          pendingIpisValid := ?_ }
      intro ipi hmem
      simp only [apply, hdel, List.mem_cons] at hmem ⊢
      rcases hmem with rfl | hrest
      · refine ⟨hfrom, hto, by dsimp only; omega, halign, fun hf => by cases hf⟩
      · exact hinv.pendingIpisValid ipi hrest
  | deliverDueIpis =>
    refine
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := hinv.vcpuStatesLen
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := hinv.strictCapBudget
        pendingIpisValid := ?_ }
    intro ipi' hmem
    simp only [apply, List.mem_map] at hmem
    rcases hmem with ⟨ipi, hmem0, rfl⟩
    have hv := hinv.pendingIpisValid ipi hmem0
    split
    · rename_i hdue
      simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hdue
      exact ⟨hv.1, hv.2.1, hv.2.2.1, hv.2.2.2.1, fun _ => hdue.2⟩
    · exact hv
  | configureCpuService cfg =>
    rcases hallow with ⟨hnum, hle, hq⟩
    refine
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := hinv.vcpuStatesLen
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := ?_
        strictCapBudget := fun _ _ _ => Nat.zero_le _
        pendingIpisValid := hinv.pendingIpisValid }
    intro cfg' hcfg'
    simp only [apply, Option.some.injEq] at hcfg'
    subst hcfg'
    exact ⟨hnum, hle, hq, rfl⟩
  | setVcpuState vcpu st =>
    exact
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := by simp [apply, hinv.vcpuStatesLen]
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := hinv.strictCapBudget
        pendingIpisValid := hinv.pendingIpisValid }
  | triggerHang scope watchdog =>
    refine
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := ?_
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := hinv.strictCapBudget
        pendingIpisValid := hinv.pendingIpisValid }
    simp only [apply]
    cases scope with
    | node => simp [hinv.vcpuStatesLen]
    | vcpus ids => simp [hinv.vcpuStatesLen]
    | device name => exact hinv.vcpuStatesLen
  | recoverHang =>
    exact
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := by simp [apply, hinv.vcpuStatesLen]
        rrCurrentValid := hinv.rrCurrentValid
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := hinv.strictCapBudget
        pendingIpisValid := hinv.pendingIpisValid }
  | applyLifecycle tr volatilePol devicePol =>
    refine
      { strictRules := hinv.strictRules
        vcpuCountPos := hinv.vcpuCountPos
        vcpuStatesLen := ?_
        rrCurrentValid := hinv.vcpuCountPos
        rrQuantumValid := hinv.rrQuantumValid
        mailboxAtMostOne := hinv.mailboxAtMostOne
        mailboxWindowValid := hinv.mailboxWindowValid
        serviceConfigValid := hinv.serviceConfigValid
        strictCapBudget := fun _ _ _ => Nat.zero_le _
        pendingIpisValid := ?_ }
    · simp only [apply]
      split <;> simp
    · intro ipi hmem
      simp only [apply] at hmem
      split at hmem
      · cases hmem
      · exact hinv.pendingIpisValid ipi hmem

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star RrMachine.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Under `Inv`, the preemption mailbox holds at most one in-flight command
(`consumedSeq ≤ publishedSeq ≤ consumedSeq + 1`). -/
theorem mailbox_at_most_one_inflight {s : State} (hinv : Inv s) :
    s.mailbox.consumedSeq ≤ s.mailbox.publishedSeq ∧
    s.mailbox.publishedSeq ≤ s.mailbox.consumedSeq + 1 :=
  hinv.mailboxAtMostOne

/-- Under `Rules.strict`, publishing a preemption whose `atTick` falls outside
`[deadline, ceiling]` is loudly rejected with `preemptionOutsideWindow` (never clamped). -/
theorem preemption_outside_window_rejected {s : State}
    {kind : PreemptionKind} {atTick deadline ceiling : Nat}
    (hrules : s.rules = Rules.strict)
    (hkind : kind ≠ .none)
    (hfree : s.mailbox.publishedSeq = s.mailbox.consumedSeq)
    (hwin : deadline ≤ ceiling)
    (hout : atTick < deadline ∨ ceiling < atTick) :
    check s (.publishPreemption kind atTick deadline ceiling) = .error .preemptionOutsideWindow ∧
    ¬ Allowed s (.publishPreemption kind atTick deadline ceiling) := by
  have hk : (kind == .none) = false := beq_false_of_ne hkind
  have hseq : (s.mailbox.publishedSeq != s.mailbox.consumedSeq) = false := by
    simp [hfree]
  have hnotwin : ¬ (deadline ≤ atTick ∧ atTick ≤ ceiling) := by omega
  constructor
  · simp only [check, hk, hseq, hrules, Rules.strict, hwin, Bool.false_eq_true, ↓reduceIte,
      Bool.not_false, Bool.and_true]
    have hbool : (decide (deadline ≤ atTick) && decide (atTick ≤ ceiling)) = false := by
      rcases hout with h1 | h2
      · have h1' : ¬ deadline ≤ atTick := by omega
        simp [h1']
      · have h2' : ¬ atTick ≤ ceiling := by omega
        simp [h2']
    simp [hbool]
  · intro hallow
    rcases hallow with ⟨_, _, _, hflag | hbounds⟩
    · simp [hrules, Rules.strict] at hflag
    · exact hnotwin hbounds

/-- Under `Inv`, an active `strictCap` CPU service policy never exceeds its window budget. -/
theorem strictCap_never_exceeds_budget {s : State} (hinv : Inv s)
    {cfg : CpuServiceConfig} (hcfg : s.serviceConfig? = some cfg)
    (hstrict : cfg.discipline = .strictCap) :
    s.serviceExecutedInWindow ≤ s.serviceWindowBudget :=
  hinv.strictCapBudget cfg hcfg hstrict

/-- Applying a lifecycle transition with `volatilePol = .deviceReset` is always
rejected, matching `NodeEffectSpecification::validate`. -/
theorem volatile_forbids_deviceReset (s : State) (tr : NodeLifecycleTransition)
    (devicePol : NodeStatePolicy) :
    check s (.applyLifecycle tr .deviceReset devicePol) = .error .volatileForbidsDeviceReset ∧
    ¬ Allowed s (.applyLifecycle tr .deviceReset devicePol) := by
  constructor
  · simp [check]
  · intro hallow
    exact hallow rfl

/-- Retiring instructions never decreases `logicalTick`. -/
theorem logicalTick_monotone_on_retire (s : State) (insns : Nat) :
    logicalTick s ≤ logicalTick (apply s (.retire insns)) := by
  simp only [logicalTick, apply, TICKS_PER_INSTRUCTION]
  rw [Nat.add_mul]
  omega

/-- Liveness witness: from `State.init`, the machine can retire instructions,
schedule an aligned deterministic IPI from vCPU 0 to vCPU 1, switch to vCPU 1
at the RR quantum boundary, and deliver the due IPI. -/
theorem can_reach_rr_switch_and_ipi_delivered :
    CanReach step
      (fun s =>
        s.rrCurrentVcpu = 1 ∧
        s.rrCursorPosition = 1 ∧
        s.rawRetired = 8 ∧
        logicalTick s = 400 ∧
        ∃ ipi ∈ s.pendingIpis,
          ipi.fromVcpu = 0 ∧
          ipi.toVcpu = 1 ∧
          ipi.deliveryIcount = 8 ∧
          ipi.delivered = true)
      State.init := by
  let e1 := Event.retire 2
  let e2 := Event.sendIpi 0 1 3
  let e3 := Event.retire 6
  let e4 := Event.rrSwitch 1
  let e5 := Event.deliverDueIpis
  let s1 := apply State.init e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  let s5 := apply s4 e5
  have hdel : deterministicIpiDeliveryIcount 2 3 8 = some 8 := by decide
  have h1 : step State.init s1 := ⟨e1, check_sound State.init e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 (by
    simp [check, s1, e1, e2, apply, State.init, State.initWith,
      NodeLifecycleTransition.isRunnable, UInt64.size, hdel]), rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 (by
    simp [check, s2, s1, e2, e1, e3, apply, State.init, State.initWith,
      NodeLifecycleTransition.isRunnable, hdel]), rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 (by
    simp [check, s3, s2, s1, e3, e2, e1, e4, apply, State.init, State.initWith,
      NodeLifecycleTransition.isRunnable, hdel]), rfl⟩
  have h5 : step s4 s5 := ⟨e5, check_sound s4 e5 (by
    simp [check, s4, s3, s2, s1, e4, e3, e2, e1, e5, apply, State.init, State.initWith,
      NodeLifecycleTransition.isRunnable, hdel]), rfl⟩
  refine ⟨s5,
    Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.single h5)))),
    ?_, ?_, ?_, ?_, ?_⟩
  · simp [s5, s4, s3, s2, s1, e5, e4, e3, e2, e1, apply, State.init, State.initWith, hdel]
  · simp [s5, s4, s3, s2, s1, e5, e4, e3, e2, e1, apply, State.init, State.initWith, hdel]
  · simp [s5, s4, s3, s2, s1, e5, e4, e3, e2, e1, apply, State.init, State.initWith, hdel]
  · simp [s5, s4, s3, s2, s1, e5, e4, e3, e2, e1, apply, State.init, State.initWith,
      logicalTick, TICKS_PER_INSTRUCTION, hdel]
  · refine ⟨{ fromVcpu := 0
              toVcpu := 1
              sendIcount := 2
              deliveryIcount := 8
              delivered := true }, ?_, rfl, rfl, rfl, rfl⟩
    simp [s5, s4, s3, s2, s1, e5, e4, e3, e2, e1, apply, State.init, State.initWith, hdel]

/-! ## Part 6: Weakened-rules counterexamples -/

/-- Under `clampOutOfWindowPreemption`, an out-of-window preemption command
(`atTick = 150` outside `[50, 100]`) is silently accepted and clamped to `100`
instead of being loudly rejected — violating the strict authorization window guard. -/
theorem clampOutOfWindowPreemption_violates_auth_window :
    ∃ s₁ s₂,
      Star step (State.initWith Rules.withClampOutOfWindowPreemption) s₁ ∧
      step s₁ s₂ ∧
      s₂.mailbox.publishedSeq = 1 ∧
      s₂.mailbox.atTick = 100 ∧
      s₂.mailbox.atTick ≠ 150 ∧
      ¬ Allowed { s₁ with rules := Rules.strict }
        (.publishPreemption (.interruptAt 0 41) 150 50 100) ∧
      ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withClampOutOfWindowPreemption
  let e := Event.publishPreemption (.interruptAt 0 41) 150 50 100
  let s1 := apply s0 e
  have h1 : step s0 s1 := ⟨e, check_sound s0 e rfl, rfl⟩
  refine ⟨s0, s1, Star.refl s0, h1, rfl, rfl, by decide, ?_, ?_⟩
  · exact (preemption_outside_window_rejected (s := { s0 with rules := Rules.strict })
      rfl (fun h => by cases h) rfl (by decide) (.inr (by decide))).2
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules

/-- Under `allowExceedStrictCap`, retiring 60 instructions against a `1/2` capacity
ratio over a 100-instruction quantum (`serviceWindowBudget = 50`) exceeds the
strict cap — a transition strictly forbidden under `Rules.strict`. -/
theorem exceedStrictCapServiceRatio_violates_cap :
    ∃ s₁ s₂,
      Star step (State.initWith Rules.withAllowExceedStrictCap) s₁ ∧
      step s₁ s₂ ∧
      s₂.serviceWindowBudget = 50 ∧
      s₂.serviceExecutedInWindow = 60 ∧
      s₂.serviceWindowBudget < s₂.serviceExecutedInWindow ∧
      ¬ Allowed { s₁ with rules := Rules.strict } (.retire 60) ∧
      ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withAllowExceedStrictCap
  let cfg : CpuServiceConfig :=
    { capacityNum := 1
      capacityDen := 2
      quantumInstructions := 100
      discipline := .strictCap }
  let e1 := Event.configureCpuService cfg
  let e2 := Event.retire 60
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  refine ⟨s1, s2, Star.single h1, h2, ?_, rfl, ?_, ?_, ?_⟩
  · simp [s2, s1, e2, e1, apply, cfg, CpuServiceConfig.windowBudget]
  · simp [s2, s1, e2, e1, apply, cfg, CpuServiceConfig.windowBudget]
  · intro hallow
    rcases hallow with ⟨_, _, _, _, hcap⟩
    simp only [s1, e1, apply, cfg, Rules.strict] at hcap
    rcases hcap with hne | hflag | hle
    · exact hne rfl
    · cases hflag
    · simp [CpuServiceConfig.windowBudget] at hle
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules

end Crucible.Vm.RrMachine
