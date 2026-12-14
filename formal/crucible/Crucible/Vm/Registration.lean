import Crucible.Core.Machine

/-!
# QEMU plugin 10-step registration order (`PluginRegistrationStep`)

Formal 6-part model of the fixed 10-step QEMU plugin registration sequence from
`crates/crucible/crucible-qemu-plugin/src/time_control.rs`:

1. **State & Rules**: exact 10-step `RegistrationStep` enum (`0..9`),
   monotonic prefix progress (`completedCount`), failure latch, and `Rules`
   (with weakened `allowOutOfOrder` knob).
2. **Events & Refusals**: `record step` and `fail`, with structured refusals.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `completedCount ≤ 10`, `recorded` equals
   the exact canonical prefix `canonicalOrder.take completedCount`, and zero
   out-of-order steps (`outOfOrderCount = 0`).
5. **Safety & Reachability Theorems**: `RegistrationStep.index_injective`,
   `Inv.reach`, `exact_sequential_order`, `setupAck_requires_callbacks_registered`,
   and `can_reach_registered`.
6. **Weakened-Rules Counterexample**: `allowOutOfOrder_skips_callbacks` proves
   that relaxing exact sequential ordering lets `sendSetupAck` execute before
   `registerCallbacks`, violating `Inv`.
-/

namespace Crucible.Vm.Registration

open Crucible

/-! ## Part 1: Exact 10-step `RegistrationStep` and rules -/

/-- The 10 ordered milestones of `PluginRegistrationStep` in `crucible-qemu-plugin`. -/
inductive RegistrationStep where
  /-- Step 0: parse plugin arguments before any side effect. -/
  | parseArguments
  /-- Step 1: host control-socket `Hello`/`HelloAck` handshake. -/
  | controlHandshake
  /-- Step 2: request QEMU virtual-time control ownership. -/
  | requestTimeControl
  /-- Step 3: receive setup file descriptors and node metadata. -/
  | receiveSetup
  /-- Step 4: map and validate the shared-memory ABI region. -/
  | mapSharedMemory
  /-- Step 5: arm the setup wake fd before acknowledging readiness. -/
  | armWakeFd
  /-- Step 6: register deterministic device, coverage, and white-box callbacks. -/
  | registerCallbacks
  /-- Step 7: send `SetupAck(0)` only after callback registration completes. -/
  | sendSetupAck
  /-- Step 8: wait at the initial ceiling boot barrier. -/
  | waitBootBarrier
  /-- Step 9: execute the first architecturally visible guest instruction. -/
  | firstVisibleInstruction
  deriving DecidableEq, Repr, BEq

namespace RegistrationStep

/-- Zero-based sequential index (`0..9`) of each registration step. -/
def index : RegistrationStep → Nat
  | .parseArguments => 0
  | .controlHandshake => 1
  | .requestTimeControl => 2
  | .receiveSetup => 3
  | .mapSharedMemory => 4
  | .armWakeFd => 5
  | .registerCallbacks => 6
  | .sendSetupAck => 7
  | .waitBootBarrier => 8
  | .firstVisibleInstruction => 9

/-- Looks up the registration step at a zero-based index (`0..9`). -/
def ofIndex? : Nat → Option RegistrationStep
  | 0 => some .parseArguments
  | 1 => some .controlHandshake
  | 2 => some .requestTimeControl
  | 3 => some .receiveSetup
  | 4 => some .mapSharedMemory
  | 5 => some .armWakeFd
  | 6 => some .registerCallbacks
  | 7 => some .sendSetupAck
  | 8 => some .waitBootBarrier
  | 9 => some .firstVisibleInstruction
  | _ => none

/-- Canonical 10-step registration sequence. -/
def canonicalOrder : List RegistrationStep :=
  [.parseArguments, .controlHandshake, .requestTimeControl, .receiveSetup,
   .mapSharedMemory, .armWakeFd, .registerCallbacks, .sendSetupAck,
   .waitBootBarrier, .firstVisibleInstruction]

/-- Total number of registration steps. -/
def totalSteps : Nat := 10

/-- All 10 registration steps have distinct indices. -/
theorem index_injective {a b : RegistrationStep} (h : a.index = b.index) : a = b := by
  cases a <;> cases b <;> simp [index] at h <;> rfl

/-- `ofIndex?` is a left inverse of `index`. -/
theorem ofIndex?_index (s : RegistrationStep) : ofIndex? s.index = some s := by
  cases s <;> rfl

/-- `canonicalOrder` has length 10. -/
theorem canonicalOrder_length : canonicalOrder.length = totalSteps := rfl

end RegistrationStep

/-- Policy knobs for the plugin registration state machine. -/
structure Rules where
  /-- Require every recorded step to match `ofIndex? completedCount`. -/
  enforceExactOrder : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set allowing out-of-order step recording. -/
def allowOutOfOrder : Rules := { enforceExactOrder := false }

/-- State of the plugin registration sequencer. -/
structure State where
  /-- Number of milestones recorded so far (`0..10`). -/
  completedCount : Nat
  /-- Whether registration failed closed and halted further progress. -/
  failed : Bool
  /-- Exact sequence of milestones recorded so far. -/
  recorded : List RegistrationStep
  /-- Count of out-of-order recordings admitted (must remain 0). -/
  outOfOrderCount : Nat
  deriving DecidableEq, Repr

/-- Initial pre-registration state. -/
def State.init : State where
  completedCount := 0
  failed := false
  recorded := []
  outOfOrderCount := 0

/-- Reports whether all 10 milestones have completed without failure. -/
def State.isRegistered (s : State) : Bool :=
  !s.failed && s.completedCount == RegistrationStep.totalSteps

/-! ## Part 2: Events and refusals -/

/-- Transitions of the registration sequencer. -/
inductive Event where
  /-- Record completion of milestone `step`. -/
  | record (step : RegistrationStep)
  /-- Fail closed during registration before full publication. -/
  | fail
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Registration already failed closed. -/
  | alreadyFailed
  /-- All 10 registration milestones have already completed. -/
  | alreadyCompleted
  /-- Recorded step did not match the next required canonical milestone. -/
  | outOfOrder (expected actual : RegistrationStep)
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .record step =>
    s.failed = false ∧
      s.completedCount < RegistrationStep.totalSteps ∧
      (rules.enforceExactOrder = false ∨ step.index = s.completedCount)
  | .fail =>
    s.failed = false ∧ s.completedCount < RegistrationStep.totalSteps

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .record step =>
    if s.failed then
      .error .alreadyFailed
    else if s.completedCount ≥ RegistrationStep.totalSteps then
      .error .alreadyCompleted
    else if rules.enforceExactOrder && step.index != s.completedCount then
      let expected := (RegistrationStep.ofIndex? s.completedCount).getD .parseArguments
      .error (.outOfOrder expected step)
    else
      .ok ()
  | .fail =>
    if s.failed then
      .error .alreadyFailed
    else if s.completedCount ≥ RegistrationStep.totalSteps then
      .error .alreadyCompleted
    else
      .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | record step =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hf : s.failed = true
    · simp [hf] at h
    · have hff : s.failed = false := by cases h' : s.failed <;> simp_all
      simp only [hff, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hge : s.completedCount ≥ RegistrationStep.totalSteps
      · simp [hge] at h
      · simp only [hge, ↓reduceIte] at h
        refine ⟨hff, by omega, ?_⟩
        cases he : rules.enforceExactOrder with
        | false => exact .inl rfl
        | true =>
          by_cases hi : step.index = s.completedCount
          · exact .inr hi
          · simp [he, hi] at h
  | fail =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hf : s.failed = true
    · simp [hf] at h
    · have hff : s.failed = false := by cases h' : s.failed <;> simp_all
      simp only [hff, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hge : s.completedCount ≥ RegistrationStep.totalSteps
      · simp [hge] at h
      · exact ⟨hff, by omega⟩

/-- Total transition function of the registration sequencer. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .record step =>
    let bad := if step.index != s.completedCount then 1 else 0
    { s with
      completedCount := s.completedCount + 1
      recorded := s.recorded ++ [step]
      outOfOrderCount := s.outOfOrderCount + bad }
  | .fail =>
    { s with failed := true }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production registration step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant enforcing exact 10-step sequential registration. -/
structure Inv (s : State) : Prop where
  /-- Recorded count never exceeds 10. -/
  countLeTotal : s.completedCount ≤ RegistrationStep.totalSteps
  /-- Recorded milestones equal the exact canonical prefix of length `completedCount`. -/
  exactPrefix : s.recorded = RegistrationStep.canonicalOrder.take s.completedCount
  /-- Zero out-of-order steps were admitted. -/
  noOutOfOrder : s.outOfOrderCount = 0

private theorem canonicalOrder_take_succ (n : Nat) (step : RegistrationStep)
    (hlt : n < RegistrationStep.totalSteps) (hidx : step.index = n) :
    RegistrationStep.canonicalOrder.take n ++ [step] =
      RegistrationStep.canonicalOrder.take (n + 1) := by
  cases step <;> simp [RegistrationStep.index] at hidx <;> subst hidx <;> rfl

/-! ## Part 5: Safety and reachability theorems -/

/-- The initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  countLeTotal := Nat.zero_le _
  exactPrefix := rfl
  noOutOfOrder := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | record st =>
    rcases hallow with ⟨_, hlt, hord⟩
    have hidx : st.index = s.completedCount := by
      rcases hord with hfalse | heq
      · cases hfalse
      · exact heq
    refine
      { countLeTotal := by dsimp only [applyWith]; omega
        exactPrefix := by
          dsimp only [applyWith]
          rw [hinv.exactPrefix]
          exact canonicalOrder_take_succ s.completedCount st hlt hidx
        noOutOfOrder := by
          dsimp only [applyWith]
          simp [hidx, hinv.noOutOfOrder] }
  | fail =>
    exact
      { countLeTotal := hinv.countLeTotal
        exactPrefix := hinv.exactPrefix
        noOutOfOrder := hinv.noOutOfOrder }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Registration.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Every reachable state records the exact sequential prefix of the 10-step order. -/
theorem exact_sequential_order {s : State} (r : Star step State.init s) :
    s.recorded = RegistrationStep.canonicalOrder.take s.completedCount :=
  (Inv.reach r).exactPrefix

/-- Reaching `sendSetupAck` guarantees `registerCallbacks` was already recorded. -/
theorem setupAck_requires_callbacks_registered {s : State} (r : Star step State.init s)
    (hack : RegistrationStep.sendSetupAck ∈ s.recorded) :
    RegistrationStep.registerCallbacks ∈ s.recorded := by
  have hinv := Inv.reach r
  rw [hinv.exactPrefix] at hack ⊢
  have hle : s.completedCount ≤ 10 := hinv.countLeTotal
  cases hc : s.completedCount with
  | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
  | succ n1 =>
    cases n1 with
    | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
    | succ n2 =>
      cases n2 with
      | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
      | succ n3 =>
        cases n3 with
        | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
        | succ n4 =>
          cases n4 with
          | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
          | succ n5 =>
            cases n5 with
            | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
            | succ n6 =>
              cases n6 with
              | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
              | succ n7 =>
                cases n7 with
                | zero => rw [hc] at hack; simp [RegistrationStep.canonicalOrder] at hack
                | succ n8 =>
                  cases n8 with
                  | zero => simp [RegistrationStep.canonicalOrder]
                  | succ n9 =>
                    cases n9 with
                    | zero => simp [RegistrationStep.canonicalOrder]
                    | succ n10 =>
                      cases n10 with
                      | zero => simp [RegistrationStep.canonicalOrder]
                      | succ _ => omega

/-- Complete 10-step registration is reachable from `State.init`. -/
theorem can_reach_registered :
    CanReach step (fun s => s.isRegistered = true ∧ s.recorded = RegistrationStep.canonicalOrder)
      State.init := by
  let events : List Event := RegistrationStep.canonicalOrder.map Event.record
  let sf := run apply State.init events
  have hok : machine.replayStrict 0 State.init events = .ok sf := rfl
  have hstar : Star step State.init sf := StepMachine.replayStrict_reaches machine hok
  exact ⟨sf, hstar, by decide⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `allowOutOfOrder`, `sendSetupAck` can be recorded at step 0 before
`registerCallbacks`, violating `Inv`. -/
theorem allowOutOfOrder_skips_callbacks :
    ∃ s, Star (stepWith allowOutOfOrder) State.init s ∧
      RegistrationStep.sendSetupAck ∈ s.recorded ∧
      RegistrationStep.registerCallbacks ∉ s.recorded ∧
      ¬ Inv s := by
  let s1 := applyWith allowOutOfOrder State.init (.record .sendSetupAck)
  have h1 : stepWith allowOutOfOrder State.init s1 :=
    ⟨.record .sendSetupAck, ⟨rfl, by decide, .inl rfl⟩, rfl⟩
  refine ⟨s1, Star.single h1, List.mem_singleton.mpr rfl, ?_, ?_⟩
  · intro hm
    simp [s1, applyWith, State.init] at hm
  · intro hinv
    have hzero := hinv.noOutOfOrder
    simp [s1, applyWith, State.init, RegistrationStep.index] at hzero

end Crucible.Vm.Registration
