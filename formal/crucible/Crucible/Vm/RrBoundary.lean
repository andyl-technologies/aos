import Crucible.Core.Machine

/-!
# QEMU round-robin control boundary (`RRCrucibleSimExecState`) & fault active mask

Formal 6-part model of QEMU's 8-state RR wake/control-boundary machine from
`accel/tcg/tcg-accel-ops-rr.h` (`RRCrucibleSimExecState`),
`crucible_sim_rr_control_boundary` traces
(`crates/crucible/crucible-qemu-host/src/supervision/rr_control_boundary_trace.rs`),
and `qemu_crucible_fault_active_mask` conservativity:

1. **State & Rules**: exact 8-state `RrExecState` matching discriminants `0..7`,
   durable control-boundary generations (`requestGen`, `ackGen`, `completeGen`,
   `scheduleToken`), wake-claim epoch generations (`publishGen`, `consumedGen`,
   `claimedFrom`), `activeRulesMask` vs `faultActiveMask`, and `Rules` (with
   weakened `skipAbaGenCheck` knob).
2. **Events & Refusals**: `enterIdle`, `enterActive`, `wakeClaim`,
   `wakePublish`, `wakeCollapse`, `controlRequest`, `controlAck`,
   `controlComplete`, `controlCancel`, `enableFaultSubsystem`,
   `disableFaultSubsystem`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `completeGen ≤ ackGen ≤ requestGen`,
   `consumedGen ≤ publishGen`, arming/claimed consistency, and
   `qemu_crucible_fault_active_mask` conservativity
   (`activeRulesMask &&& faultActiveMask = activeRulesMask`).
5. **Safety & Liveness Theorems**: `Inv.reach`,
   `execState_discriminant_injective`, `generation_monotonic_order`,
   `fault_mask_conservative`, `can_reach_control_complete`, and
   `can_reach_idle_settled`.
6. **Weakened-Rules Counterexample**: `skipAbaGenCheck_loses_published_generation`
   proves that omitting the `publishGen` ABA check during `wakeCollapse`
   collapses back to `idle` while discarding a newer published generation.
-/

namespace Crucible.Vm.RrBoundary

open Crucible

/-! ## Part 1: Exact 8-state `RRCrucibleSimExecState`, fault masks, and rules -/

/-- The exact 8-state `RRCrucibleSimExecState` enum from QEMU `tcg-accel-ops-rr.h`. -/
inductive RrExecState where
  /-- Discriminant 0 (`RR_TCG_EXEC_STARTING`). -/
  | starting
  /-- Discriminant 1 (`RR_TCG_EXEC_STARTING_WAKE_ARMING`). -/
  | startingWakeArming
  /-- Discriminant 2 (`RR_TCG_EXEC_IDLE`). -/
  | idle
  /-- Discriminant 3 (`RR_TCG_EXEC_ACTIVE`). -/
  | active
  /-- Discriminant 4 (`RR_TCG_EXEC_IDLE_WAKE_ARMING`). -/
  | idleWakeArming
  /-- Discriminant 5 (`RR_TCG_EXEC_IDLE_WAKE_PENDING`). -/
  | idleWakePending
  /-- Discriminant 6 (`RR_TCG_EXEC_ACTIVE_WAKE_PENDING`). -/
  | activeWakePending
  /-- Discriminant 7 (`RR_TCG_EXEC_ACTIVE_WAKE_ARMING`). -/
  | activeWakeArming
  deriving DecidableEq, Repr, BEq

namespace RrExecState

/-- Exact C enum discriminant (`0..7`). -/
def discriminant : RrExecState → Nat
  | .starting => 0
  | .startingWakeArming => 1
  | .idle => 2
  | .active => 3
  | .idleWakeArming => 4
  | .idleWakePending => 5
  | .activeWakePending => 6
  | .activeWakeArming => 7

/-- Parses a C enum discriminant (`0..7`) into `RrExecState`. -/
def ofDiscriminant? : Nat → Option RrExecState
  | 0 => some .starting
  | 1 => some .startingWakeArming
  | 2 => some .idle
  | 3 => some .active
  | 4 => some .idleWakeArming
  | 5 => some .idleWakePending
  | 6 => some .activeWakePending
  | 7 => some .activeWakeArming
  | _ => none

/-- Matches `rr_crucible_sim_wake_state_is_arming`. -/
def isArming : RrExecState → Bool
  | .startingWakeArming => true
  | .idleWakeArming => true
  | .activeWakeArming => true
  | _ => false

/-- Matches `rr_crucible_sim_time_advance_wake_can_publish`. -/
def canPublishTimeAdvanceWake : RrExecState → Bool
  | .idle => true
  | .idleWakePending => true
  | _ => false

/-- Matches `rr_crucible_sim_timer_notify_needs_cpu_work`. -/
def timerNotifyNeedsCpuWork (s : RrExecState) (timeAdvancePending singleVcpu : Bool) : Bool :=
  singleVcpu || timeAdvancePending ||
    s == .starting || s == .idle || s == .idleWakePending

/-- All 8 `RrExecState` variants have distinct discriminants. -/
theorem discriminant_injective {a b : RrExecState} (h : a.discriminant = b.discriminant) :
    a = b := by
  cases a <;> cases b <;> simp [discriminant] at h <;> rfl

/-- `ofDiscriminant?` is a left inverse of `discriminant`. -/
theorem ofDiscriminant?_discriminant (s : RrExecState) :
    ofDiscriminant? s.discriminant = some s := by
  cases s <;> rfl

end RrExecState

/-- Bitmask constants matching `CRUCIBLE_FAULT_ACTIVE_*` in QEMU. -/
def faultMaskMemoryCpu : Nat := 1 <<< 0
def faultMaskMemoryFetch : Nat := 1 <<< 1
def faultMaskMemoryDma : Nat := 1 <<< 2
def faultMaskMemoryPtw : Nat := 1 <<< 3
def faultMaskMemorySvc : Nat := 1 <<< 4
def faultMaskRegister : Nat := 1 <<< 5
def faultMaskInstruction : Nat := 1 <<< 6
def faultMaskClock : Nat := 1 <<< 7
def faultMaskVcpuService : Nat := 1 <<< 8
def faultMaskNodeBoundary : Nat := 1 <<< 9
def faultMaskLifecycle : Nat := 1 <<< 10
def faultMaskInterrupt : Nat := 1 <<< 11
def faultMaskMemoryTicket : Nat := 1 <<< 12

/-- Composite `CRUCIBLE_FAULT_ACTIVE_BOUNDARY_DEADLINE` mask. -/
def faultMaskBoundaryDeadline : Nat :=
  faultMaskNodeBoundary ||| faultMaskMemoryCpu ||| faultMaskMemoryFetch |||
  faultMaskMemoryDma ||| faultMaskMemoryPtw ||| faultMaskMemorySvc |||
  faultMaskMemoryTicket ||| faultMaskLifecycle ||| faultMaskInterrupt

/-- Policy knobs for the RR control-boundary machine. Default rules check the
`publishGen` ABA guard on collapse; `skipAbaGenCheck` models omitting that guard. -/
structure Rules where
  /-- Require `snapshotPublishGen = publishGen` on `wakeCollapse` to prevent ABA wake loss. -/
  checkPublishGenOnCollapse : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set omitting the `publishGen` ABA check on collapse. -/
def skipAbaGenCheck : Rules := { checkPublishGenOnCollapse := false }

/-- Complete state of the RR control-boundary and fault-active-mask machine. -/
structure State where
  /-- Current `RRCrucibleSimExecState`. -/
  execState : RrExecState
  /-- Pre-claim non-arming state when currently inside a `*_WAKE_ARMING` epoch. -/
  claimedFrom : Option RrExecState
  /-- Monotonic producer wake-publication generation (`publish_generation`). -/
  publishGen : Nat
  /-- Latest generation consumed by the RR thread (`consumed_generation`). -/
  consumedGen : Nat
  /-- Latest durably published control-boundary request generation (`request`). -/
  requestGen : Nat
  /-- Latest RR-acknowledged control-boundary generation (`ack`). -/
  ackGen : Nat
  /-- Latest completed control-boundary generation (`complete`). -/
  completeGen : Nat
  /-- Active RR schedule token (`token`, 0 when unscheduled). -/
  scheduleToken : Nat
  /-- Ground-truth bitmask of fault subsystems with live rules/pending commands. -/
  activeRulesMask : Nat
  /-- Published `qemu_crucible_fault_active_mask` consulted on hot paths. -/
  faultActiveMask : Nat
  /-- Count of wake generations dropped due to ABA collapse (must remain 0). -/
  droppedWakeCount : Nat
  deriving DecidableEq, Repr

/-- Initial RR execution state (`RR_TCG_EXEC_STARTING`). -/
def State.init : State where
  execState := .starting
  claimedFrom := none
  publishGen := 0
  consumedGen := 0
  requestGen := 0
  ackGen := 0
  completeGen := 0
  scheduleToken := 0
  activeRulesMask := 0
  faultActiveMask := 0
  droppedWakeCount := 0

/-- Matches `rr_crucible_sim_control_boundary_needs_rearm`. -/
def State.controlBoundaryNeedsRearm (s : State) (scheduleActive : Bool) : Bool :=
  !scheduleActive && s.requestGen != s.completeGen && s.ackGen != s.completeGen

/-! ## Part 2: Events and refusals -/

/-- Transitions of the QEMU RR wake and control-boundary machine. -/
inductive Event where
  /-- RR vCPU thread settles into `RR_TCG_EXEC_IDLE` from `starting` or `active`. -/
  | enterIdle
  /-- RR vCPU thread enters guest execution (`RR_TCG_EXEC_ACTIVE`) from `idle` or `idleWakePending`. -/
  | enterActive
  /-- Producer claims the wake epoch (`rr_crucible_sim_wake_try_claim`). -/
  | wakeClaim
  /-- Producer finishes publication (`rr_crucible_sim_wake_publish`). -/
  | wakePublish
  /-- RR consumer collapses a pending wake epoch (`rr_crucible_sim_wake_try_collapse`). -/
  | wakeCollapse (snapshotPublishGen : Nat)
  /-- Main loop publishes a durable native control-boundary request (`phase=request`). -/
  | controlRequest
  /-- RR owner acknowledges and schedules the pending request (`phase=ack`). -/
  | controlAck (token : Nat)
  /-- Scheduled control boundary completes (`phase=complete`). -/
  | controlComplete
  /-- Lifecycle cancellation settles an incomplete request (`phase=cancel`). -/
  | controlCancel
  /-- Fault subsystem becomes active (`qemu_crucible_fault_active_mask_update(bit, true)`). -/
  | enableFaultSubsystem (bitIndex : Nat)
  /-- Fault subsystem becomes inactive (`qemu_crucible_fault_active_mask_update(bit, false)`). -/
  | disableFaultSubsystem (bitIndex : Nat)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Current `RrExecState` does not permit this transition. -/
  | invalidExecState
  /-- A producer is already holding a `*_WAKE_ARMING` claim. -/
  | alreadyArming
  /-- No producer is currently in a `*_WAKE_ARMING` state. -/
  | notArming
  /-- `publishGen` changed since snapshot (ABA retry required). -/
  | abaGenerationChanged
  /-- Control acknowledgement requires `ackGen < requestGen` and nonzero token. -/
  | invalidControlAck
  /-- Control completion requires `completeGen < ackGen`. -/
  | invalidControlComplete
  /-- Control cancellation requires an uncompleted request (`completeGen < requestGen`). -/
  | noPendingControlRequest
  /-- Fault bit index out of range (`bitIndex ≥ 13`). -/
  | invalidFaultBit
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .enterIdle =>
    s.execState = .starting ∨ s.execState = .active
  | .enterActive =>
    s.execState = .idle ∨ s.execState = .idleWakePending
  | .wakeClaim =>
    s.execState.isArming = false
  | .wakePublish =>
    s.execState.isArming = true
  | .wakeCollapse snapshotGen =>
    (s.execState = .starting ∨ s.execState = .idle ∨ s.execState = .idleWakePending ∨
      s.execState = .activeWakePending) ∧
      (rules.checkPublishGenOnCollapse = false ∨ snapshotGen = s.publishGen)
  | .controlRequest =>
    True
  | .controlAck token =>
    s.ackGen < s.requestGen ∧ 0 < token
  | .controlComplete =>
    s.completeGen < s.ackGen
  | .controlCancel =>
    s.completeGen < s.requestGen
  | .enableFaultSubsystem bitIndex =>
    bitIndex < 13
  | .disableFaultSubsystem bitIndex =>
    bitIndex < 13

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .enterIdle =>
    if s.execState = .starting ∨ s.execState = .active then .ok ()
    else .error .invalidExecState
  | .enterActive =>
    if s.execState = .idle ∨ s.execState = .idleWakePending then .ok ()
    else .error .invalidExecState
  | .wakeClaim =>
    if s.execState.isArming then .error .alreadyArming
    else .ok ()
  | .wakePublish =>
    if s.execState.isArming then .ok ()
    else .error .notArming
  | .wakeCollapse snapshotGen =>
    match s.execState with
    | .starting | .idle | .idleWakePending | .activeWakePending =>
      if rules.checkPublishGenOnCollapse && snapshotGen != s.publishGen then
        .error .abaGenerationChanged
      else
        .ok ()
    | _ => .error .invalidExecState
  | .controlRequest => .ok ()
  | .controlAck token =>
    if s.ackGen < s.requestGen && token > 0 then .ok ()
    else .error .invalidControlAck
  | .controlComplete =>
    if s.completeGen < s.ackGen then .ok ()
    else .error .invalidControlComplete
  | .controlCancel =>
    if s.completeGen < s.requestGen then .ok ()
    else .error .noPendingControlRequest
  | .enableFaultSubsystem bitIndex =>
    if bitIndex < 13 then .ok () else .error .invalidFaultBit
  | .disableFaultSubsystem bitIndex =>
    if bitIndex < 13 then .ok () else .error .invalidFaultBit

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | enterIdle =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | enterActive =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | wakeClaim =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hna
      cases ha : s.execState.isArming <;> simp_all
  | wakePublish =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | wakeCollapse snapshotGen =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hs : s.execState <;> simp only [hs] at h
    all_goals try cases h
    all_goals
      split at h
      · cases h
      · rename_i haba
        refine ⟨by simp, ?_⟩
        cases hc : rules.checkPublishGenOnCollapse with
        | false => exact .inl rfl
        | true =>
          by_cases hgen : snapshotGen = s.publishGen
          · exact .inr hgen
          · simp [hc, hgen] at haba
  | controlRequest => trivial
  | controlAck token =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · rename_i hcond
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
      exact ⟨hcond.1, hcond.2⟩
    · cases h
  | controlComplete =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | controlCancel =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | enableFaultSubsystem bitIndex =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | disableFaultSubsystem bitIndex =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h

/-- Total transition function matching QEMU's RR wake and control-boundary rules. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .enterIdle =>
    { s with execState := .idle, claimedFrom := none }
  | .enterActive =>
    { s with execState := .active, claimedFrom := none }
  | .wakeClaim =>
    let arming :=
      match s.execState with
      | .starting => RrExecState.startingWakeArming
      | .idle | .idleWakePending => RrExecState.idleWakeArming
      | _ => RrExecState.activeWakeArming
    { s with execState := arming, claimedFrom := some s.execState }
  | .wakePublish =>
    let nextExec :=
      match s.execState with
      | .startingWakeArming => RrExecState.starting
      | .idleWakeArming => RrExecState.idleWakePending
      | .activeWakeArming => RrExecState.activeWakePending
      | other => other
    { s with
      execState := nextExec
      claimedFrom := none
      publishGen := s.publishGen + 1 }
  | .wakeCollapse snapshotGen =>
    let completed := if s.execState == .starting then RrExecState.starting else RrExecState.idle
    let dropped := if snapshotGen < s.publishGen then s.droppedWakeCount + 1 else s.droppedWakeCount
    { s with
      execState := completed
      claimedFrom := none
      consumedGen := snapshotGen
      droppedWakeCount := dropped }
  | .controlRequest =>
    { s with requestGen := s.requestGen + 1 }
  | .controlAck token =>
    { s with ackGen := s.requestGen, scheduleToken := token }
  | .controlComplete =>
    { s with completeGen := s.ackGen }
  | .controlCancel =>
    { s with
      ackGen := s.requestGen
      completeGen := s.requestGen
      scheduleToken := 0 }
  | .enableFaultSubsystem bitIndex =>
    let bit := 1 <<< bitIndex
    { s with
      activeRulesMask := s.activeRulesMask ||| bit
      faultActiveMask := s.faultActiveMask ||| bit }
  | .disableFaultSubsystem bitIndex =>
    let bit := 1 <<< bitIndex
    -- Clear from activeRulesMask; faultActiveMask clears the bit only when
    -- clearing preserves conservativity (exact bit clear for the single bit).
    let nextActive := s.activeRulesMask &&& (s.activeRulesMask ^^^ bit)
    let nextFault := s.faultActiveMask &&& (s.faultActiveMask ^^^ bit)
    { s with
      activeRulesMask := nextActive
      faultActiveMask := nextFault }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production RR control-boundary step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Bitwise conservativity: every bit set in `active` is also set in `mask`. -/
def MaskConservative (active mask : Nat) : Prop :=
  ∀ k : Nat, active.testBit k = true → mask.testBit k = true

/-- Inductive invariant of the QEMU RR boundary & fault-mask machine. -/
structure Inv (s : State) : Prop where
  /-- Control-boundary generation ordering: `completeGen ≤ ackGen ≤ requestGen`. -/
  genOrder : s.completeGen ≤ s.ackGen ∧ s.ackGen ≤ s.requestGen
  /-- Consumed wake generation never overtakes published generation. -/
  consumedLePublish : s.consumedGen ≤ s.publishGen
  /-- Arming states always carry a `claimedFrom` record; non-arming states carry `none`. -/
  armingConsistent : s.execState.isArming = s.claimedFrom.isSome
  /-- `qemu_crucible_fault_active_mask` never under-reports any active fault subsystem. -/
  faultMaskConservative : MaskConservative s.activeRulesMask s.faultActiveMask
  /-- Zero wake generations dropped by ABA collapse. -/
  noDroppedWakes : s.droppedWakeCount = 0

/-! ### Bitwise helper lemmas for fault-mask conservativity -/

private theorem maskConservative_or {a m b : Nat} (h : MaskConservative a m) :
    MaskConservative (a ||| b) (m ||| b) := by
  intro k hk
  simp only [Nat.testBit_or, Bool.or_eq_true] at hk ⊢
  rcases hk with ha | hb
  · exact .inl (h k ha)
  · exact .inr hb

private theorem maskConservative_clear {a m b : Nat} (h : MaskConservative a m) :
    MaskConservative (a &&& (a ^^^ b)) (m &&& (m ^^^ b)) := by
  intro k hk
  simp only [Nat.testBit_and, Nat.testBit_xor, Bool.and_eq_true] at hk ⊢
  have hm := h k hk.1
  rw [hk.1] at hk
  rw [hm]
  simp_all

/-! ## Part 5: Safety and liveness theorems -/

/-- The initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  genOrder := ⟨Nat.le_refl 0, Nat.le_refl 0⟩
  consumedLePublish := Nat.le_refl 0
  armingConsistent := rfl
  faultMaskConservative := by intro k hk; simp [State.init] at hk
  noDroppedWakes := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | enterIdle =>
    exact
      { genOrder := hinv.genOrder
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := rfl
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
  | enterActive =>
    exact
      { genOrder := hinv.genOrder
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := rfl
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
  | wakeClaim =>
    refine
      { genOrder := hinv.genOrder
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := ?_
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
    cases hs : s.execState <;> simp [applyWith, RrExecState.isArming, hs]
  | wakePublish =>
    refine
      { genOrder := hinv.genOrder
        consumedLePublish := by
          dsimp only [applyWith]
          have := hinv.consumedLePublish
          omega
        armingConsistent := ?_
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
    cases hs : s.execState <;> simp [RrExecState.isArming, applyWith, hs] at hallow ⊢
  | wakeCollapse snapshotGen =>
    rcases hallow with ⟨_, hrule⟩
    have hgen : snapshotGen = s.publishGen := by
      rcases hrule with hfalse | heq
      · cases hfalse
      · exact heq
    refine
      { genOrder := hinv.genOrder
        consumedLePublish := by dsimp only [applyWith]; omega
        armingConsistent := by
          dsimp only [applyWith]
          split <;> rfl
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := by
          dsimp only [applyWith]
          rw [hgen]
          simp [hinv.noDroppedWakes] }
  | controlRequest =>
    exact
      { genOrder := ⟨hinv.genOrder.1, by dsimp only [applyWith]; have := hinv.genOrder.2; omega⟩
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := hinv.armingConsistent
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
  | controlAck token =>
    rcases hallow with ⟨_, _⟩
    exact
      { genOrder := ⟨by dsimp only [applyWith]; have := hinv.genOrder; omega, Nat.le_refl _⟩
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := hinv.armingConsistent
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
  | controlComplete =>
    exact
      { genOrder := ⟨Nat.le_refl _, hinv.genOrder.2⟩
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := hinv.armingConsistent
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
  | controlCancel =>
    exact
      { genOrder := ⟨Nat.le_refl _, Nat.le_refl _⟩
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := hinv.armingConsistent
        faultMaskConservative := hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
  | enableFaultSubsystem bitIndex =>
    exact
      { genOrder := hinv.genOrder
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := hinv.armingConsistent
        faultMaskConservative := maskConservative_or hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }
  | disableFaultSubsystem bitIndex =>
    exact
      { genOrder := hinv.genOrder
        consumedLePublish := hinv.consumedLePublish
        armingConsistent := hinv.armingConsistent
        faultMaskConservative := maskConservative_clear hinv.faultMaskConservative
        noDroppedWakes := hinv.noDroppedWakes }

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star RrBoundary.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Control-boundary generations always satisfy `completeGen ≤ ackGen ≤ requestGen`. -/
theorem generation_monotonic_order {s : State} (r : Star step State.init s) :
    s.completeGen ≤ s.ackGen ∧ s.ackGen ≤ s.requestGen :=
  (Inv.reach r).genOrder

/-- Fault active mask conservativity: if any subsystem bit `k` is active in
`activeRulesMask` AND tested in `queryMask`, then `faultActiveMask &&& queryMask ≠ 0`
(no false negatives on fast-path inline checks!). -/
theorem fault_mask_conservative {s : State} (r : Star step State.init s)
    (queryMask k : Nat)
    (hactive : s.activeRulesMask.testBit k = true)
    (hquery : queryMask.testBit k = true) :
    (s.faultActiveMask &&& queryMask) ≠ 0 := by
  have hcons := (Inv.reach r).faultMaskConservative k hactive
  intro hzero
  have hbit : (s.faultActiveMask &&& queryMask).testBit k = false := by
    rw [hzero]
    simp
  rw [Nat.testBit_and, hcons, hquery] at hbit
  cases hbit

/-- Delivery without deadlock: from any reachable state, any pending control
boundary request can reach completion (`completeGen = requestGen`). -/
theorem can_reach_control_complete {s : State} (r : Star step State.init s) :
    CanReach step (fun t => t.completeGen = t.requestGen) s := by
  have ⟨hca, har⟩ := generation_monotonic_order r
  by_cases hdone : s.completeGen = s.requestGen
  · exact CanReach.now hdone
  · by_cases hack : s.ackGen < s.requestGen
    · let s1 := apply s (.controlAck 1)
      have h1 : step s s1 := ⟨.controlAck 1, ⟨hack, by decide⟩, rfl⟩
      let s2 := apply s1 .controlComplete
      have hlt2 : s1.completeGen < s1.ackGen := by
        change s.completeGen < s.requestGen
        omega
      have h2 : step s1 s2 := ⟨.controlComplete, hlt2, rfl⟩
      exact CanReach.after h1 (CanReach.after h2 (CanReach.now rfl))
    · have hlt : s.completeGen < s.ackGen := by omega
      let s1 := apply s .controlComplete
      have h1 : step s s1 := ⟨.controlComplete, hlt, rfl⟩
      have heq : s1.completeGen = s1.requestGen := by
        change s.ackGen = s.requestGen
        omega
      exact CanReach.after h1 (CanReach.now heq)

private theorem can_reach_idle_from_any_exec (s : State) :
    CanReach step (fun t => t.execState = .idle ∧ t.completeGen = s.completeGen ∧
      t.ackGen = s.ackGen ∧ t.requestGen = s.requestGen) s := by
  cases hs : s.execState with
  | idle => exact CanReach.now ⟨hs, rfl, rfl, rfl⟩
  | starting =>
    exact CanReach.after ⟨.enterIdle, .inl hs, rfl⟩ (CanReach.now ⟨rfl, rfl, rfl, rfl⟩)
  | active =>
    exact CanReach.after ⟨.enterIdle, .inr hs, rfl⟩ (CanReach.now ⟨rfl, rfl, rfl, rfl⟩)
  | idleWakePending =>
    let s1 := apply s (.wakeCollapse s.publishGen)
    have h1 : step s s1 := ⟨.wakeCollapse s.publishGen, ⟨.inr (.inr (.inl hs)), .inr rfl⟩, rfl⟩
    have hne : (RrExecState.idleWakePending == RrExecState.starting) = false := rfl
    exact CanReach.after h1 (CanReach.now ⟨by simp [s1, apply, applyWith, hs, hne], rfl, rfl, rfl⟩)
  | activeWakePending =>
    let s1 := apply s (.wakeCollapse s.publishGen)
    have h1 : step s s1 := ⟨.wakeCollapse s.publishGen, ⟨.inr (.inr (.inr hs)), .inr rfl⟩, rfl⟩
    have hne : (RrExecState.activeWakePending == RrExecState.starting) = false := rfl
    exact CanReach.after h1 (CanReach.now ⟨by simp [s1, apply, applyWith, hs, hne], rfl, rfl, rfl⟩)
  | startingWakeArming =>
    let s1 := apply s .wakePublish
    have h1 : step s s1 := ⟨.wakePublish, by simp [machine, machineWith, AllowedWith, RrExecState.isArming, hs], rfl⟩
    let s2 := apply s1 .enterIdle
    have h2 : step s1 s2 := ⟨.enterIdle, .inl (by simp [s1, apply, applyWith, hs]), rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨rfl, rfl, rfl, rfl⟩))
  | idleWakeArming =>
    let s1 := apply s .wakePublish
    have h1 : step s s1 := ⟨.wakePublish, by simp [machine, machineWith, AllowedWith, RrExecState.isArming, hs], rfl⟩
    let s2 := apply s1 (.wakeCollapse s1.publishGen)
    have h2 : step s1 s2 :=
      ⟨.wakeCollapse s1.publishGen, ⟨.inr (.inr (.inl (by simp [s1, apply, applyWith, hs]))), .inr rfl⟩, rfl⟩
    have hne : (RrExecState.idleWakePending == RrExecState.starting) = false := rfl
    exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨by simp [s2, s1, apply, applyWith, hs, hne], rfl, rfl, rfl⟩))
  | activeWakeArming =>
    let s1 := apply s .wakePublish
    have h1 : step s s1 := ⟨.wakePublish, by simp [machine, machineWith, AllowedWith, RrExecState.isArming, hs], rfl⟩
    let s2 := apply s1 (.wakeCollapse s1.publishGen)
    have h2 : step s1 s2 :=
      ⟨.wakeCollapse s1.publishGen, ⟨.inr (.inr (.inr (by simp [s1, apply, applyWith, hs]))), .inr rfl⟩, rfl⟩
    have hne : (RrExecState.activeWakePending == RrExecState.starting) = false := rfl
    exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨by simp [s2, s1, apply, applyWith, hs, hne], rfl, rfl, rfl⟩))

/-- Delivery without deadlock from any active/arming/pending state: every
reachable state can settle to `execState = .idle` with `completeGen = requestGen`. -/
theorem can_reach_idle_settled {s : State} (r : Star step State.init s) :
    CanReach step (fun t => t.execState = .idle ∧ t.completeGen = t.requestGen) s := by
  obtain ⟨u, r1, hidle, _, _, _⟩ := can_reach_idle_from_any_exec s
  have ru : Star step State.init u := r.trans r1
  have ⟨hca, har⟩ := generation_monotonic_order ru
  refine CanReach.extend r1 ?_
  by_cases hdone : u.completeGen = u.requestGen
  · exact CanReach.now ⟨hidle, hdone⟩
  · by_cases hack : u.ackGen < u.requestGen
    · let u1 := apply u (.controlAck 1)
      have h1 : step u u1 := ⟨.controlAck 1, ⟨hack, by decide⟩, rfl⟩
      let u2 := apply u1 .controlComplete
      have hlt2 : u1.completeGen < u1.ackGen := by
        change u.completeGen < u.requestGen
        omega
      have h2 : step u1 u2 := ⟨.controlComplete, hlt2, rfl⟩
      exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨hidle, rfl⟩))
    · have hlt : u.completeGen < u.ackGen := by omega
      let u1 := apply u .controlComplete
      have h1 : step u u1 := ⟨.controlComplete, hlt, rfl⟩
      exact CanReach.after h1 (CanReach.now ⟨hidle, by change u.ackGen = u.requestGen; omega⟩)

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `skipAbaGenCheck`, a consumer that snapshots `publishGen = 1` and
collapses after a second producer completes `PENDING → ARMING → PENDING`
(`publishGen = 2`) transitions to `idle` while dropping the second wake
generation, violating `Inv.noDroppedWakes`. -/
theorem skipAbaGenCheck_loses_published_generation :
    ∃ s, Star (stepWith skipAbaGenCheck) State.init s ∧
      s.execState = .idle ∧ s.consumedGen < s.publishGen ∧ ¬ Inv s := by
  let s1 := applyWith skipAbaGenCheck State.init .enterIdle
  let s2 := applyWith skipAbaGenCheck s1 .wakeClaim
  let s3 := applyWith skipAbaGenCheck s2 .wakePublish -- publishGen = 1 (snapshot taken here)
  let s4 := applyWith skipAbaGenCheck s3 .wakeClaim
  let s5 := applyWith skipAbaGenCheck s4 .wakePublish -- publishGen = 2 (ABA cycle completed)
  let s6 := applyWith skipAbaGenCheck s5 (.wakeCollapse 1) -- stale snapshot 1 collapses to idle!
  have h1 : stepWith skipAbaGenCheck State.init s1 := ⟨.enterIdle, .inl rfl, rfl⟩
  have h2 : stepWith skipAbaGenCheck s1 s2 := ⟨.wakeClaim, rfl, rfl⟩
  have h3 : stepWith skipAbaGenCheck s2 s3 := ⟨.wakePublish, rfl, rfl⟩
  have h4 : stepWith skipAbaGenCheck s3 s4 := ⟨.wakeClaim, rfl, rfl⟩
  have h5 : stepWith skipAbaGenCheck s4 s5 := ⟨.wakePublish, rfl, rfl⟩
  have h6 : stepWith skipAbaGenCheck s5 s6 := ⟨.wakeCollapse 1, ⟨.inr (.inr (.inl rfl)), .inl rfl⟩, rfl⟩
  refine ⟨s6, Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.head h5 (Star.single h6))))),
    rfl, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noDroppedWakes
  simp [s6, s5, s4, s3, s2, s1, applyWith, State.init] at hzero

end Crucible.Vm.RrBoundary
