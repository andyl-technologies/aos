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

/-!
# QEMU single-threaded RR quantum-wake and `halt_cond` rendezvous (`RrQuantumWake`)

Formal small-step model of the single-threaded round-robin (RR) wake protocol
between the Crucible host (`write_wake_doorbell()`), QEMU's main-loop
`wake_fd` handler (`qemu_plugin_wake_fd_read()`), the plugin's
`control_boundary_needed_cb()` predicate, `rr_crucible_sim_notify_quantum_wake()`,
`qemu_plugin_request_rr_control_boundary()`, and the RR vCPU thread's three
sleep primitives:

* `rr_dispatch_ceiling_event` (`RrWaitPrimitive.dispatchCeilingEvent`)
* `first_cpu->halt_cond` (`RrWaitPrimitive.haltCond`, entered via
  `qemu_plugin_crucible_idle_wait_for_control_boundary()`)
* `idle_wait` futex (`RrWaitPrimitive.idleWait`, entered via
  `qemu_plugin_crucible_idle_wait_once()`)

## Configurable policy knobs (`Rules`)

* `wakeBroadcastsHaltCondAndIdleWait`: models broadcasting
  `first_cpu->halt_cond` and kicking `qemu_plugin_crucible_kick_idle_wait(first_cpu)`
  inside `rr_crucible_sim_notify_quantum_wake()` in addition to signaling
  `rr_dispatch_ceiling_event`.
* `fastPathChecksPendingControlBoundary`: models guarding the bare quantum-wake
  fast path in `qemu_plugin_wake_fd_read()` with
  `!qemu_plugin_crucible_rr_control_boundary_pending()`.

## Positive safety and liveness theorems (under `defaultRules`)

* `Inv.reach` / `no_pending_control_bypass_reach`: `wakeFdRead` never bypasses
  an active pending RR control boundary across any reachable execution, and no
  sleep primitive ever misses a wake signal.
* `defaultRules_wakeCycle_wakes_all_primitives`,
  `defaultRules_wakes_dispatchCeilingEvent`, `defaultRules_wakes_haltCond`,
  `defaultRules_wakes_idleWait`: for every parked RR sleep primitive
  (`dispatchCeilingEvent`, `haltCond`, `idleWait`) and both values of
  `controlBoundaryNeeded`, a single host `writeWakeDoorbell` + main-loop
  `wakeFdRead` cycle transitions the RR thread to `.runnable` with `.rrResume`
  enabled.
* `defaultRules_can_reach_rrResume`: deadlock-free RR resume progress from any
  state.
* `defaultRules_pendingControlBoundary_always_routes_to_request` and
  `defaultRules_pendingControlBoundary_can_complete`: whenever
  `rrControlBoundaryPending = true`, `wakeFdRead` unconditionally routes to
  `requestRrControlBoundary` and the pending control boundary can complete.

## Negative counterexamples (pre-fix rules)

* `preFixNoHaltCondWake_stranded_after_k_cycles` and
  `preFixNoHaltCondWake_idleWait_race_stranded_after_k_cycles`: under
  `preFixNoHaltCondWakeRules`, starting from the `idle_wait_for_control_boundary`
  parked-on-`halt_cond` state, even after any `k : Nat` host
  `writeWakeDoorbell` + main-loop `wakeFdRead` cycles, the RR thread remains
  permanently stranded on `.haltCond` with no RR thread step enabled.
* `preFixNoHaltCondWake_idleWait_stranded_after_k_cycles`: the same unbounded
  stranding holds when parked on the `idle_wait` futex.
* `preFixBypassPendingControl_wakeFdRead_bypasses` and
  `preFixBypassPendingControl_bypasses_pending_control_boundary`: under
  `preFixBypassPendingControlRules`, starting with
  `rrControlBoundaryPending = true` and `controlBoundaryNeeded = false`,
  `wakeFdRead` bypasses `requestRrControlBoundary` via the fast path instead of
  re-kicking the pending control boundary, violating `Inv`.
* `preFixUnpatched_pendingControl_haltCond_stranded_after_k_cycles`: with both
  fixes disabled, an RR thread parked on `.haltCond` while a control boundary is
  pending stays permanently stranded across any `k : Nat` doorbell cycles while
  repeatedly bypassing `requestRrControlBoundary`.
-/

namespace Crucible.Vm.RrQuantumWake

open Crucible

/-! ## Sleep primitives, routing observations, rules, and state -/

/-- Active wait primitive blocking QEMU's single-threaded RR vCPU thread. -/
inductive RrWaitPrimitive where
  /-- RR thread is woken/runnable and not blocked on any sleep primitive. -/
  | runnable
  /-- RR thread is parked outside the BQL on `rr_dispatch_ceiling_event`. -/
  | dispatchCeilingEvent
  /-- RR thread is parked under the BQL in `qemu_cond_wait_bql(first_cpu->halt_cond)`
  (for example inside `qemu_plugin_crucible_idle_wait_for_control_boundary()`). -/
  | haltCond
  /-- RR thread is parked in the `qemu_plugin_crucible_idle_wait_once()` futex wait. -/
  | idleWait
  deriving DecidableEq, Repr, BEq

instance : LawfulBEq RrWaitPrimitive where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

namespace RrWaitPrimitive

/-- Whether the RR thread is currently parked on one of the three sleep primitives. -/
def isParked : RrWaitPrimitive → Bool
  | .runnable => false
  | .dispatchCeilingEvent => true
  | .haltCond => true
  | .idleWait => true

end RrWaitPrimitive

/-- Dispatch branch taken by `qemu_plugin_wake_fd_read()` in single-threaded RR mode. -/
inductive WakeFdRoute where
  /-- No `wake_fd` read has run yet. -/
  | none
  /-- Fast path: `rr_crucible_sim_notify_quantum_wake()`. -/
  | quantumWakeFastPath
  /-- Control-boundary path: `qemu_plugin_request_rr_control_boundary()`. -/
  | requestRrControlBoundary
  deriving DecidableEq, Repr, BEq

/-- Policy knobs toggling the two QEMU RR quantum-wake fixes. -/
structure Rules where
  /-- Broadcast `first_cpu->halt_cond` and kick `qemu_plugin_crucible_kick_idle_wait`
  in `rr_crucible_sim_notify_quantum_wake()` in addition to signaling
  `rr_dispatch_ceiling_event`. -/
  wakeBroadcastsHaltCondAndIdleWait : Bool := true
  /-- Guard the bare quantum-wake fast path in `qemu_plugin_wake_fd_read()` with
  `!qemu_plugin_crucible_rr_control_boundary_pending()`. -/
  fastPathChecksPendingControlBoundary : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Patched production rules (`true, true`). -/
def defaultRules : Rules :=
  { wakeBroadcastsHaltCondAndIdleWait := true
    fastPathChecksPendingControlBoundary := true }

/-- Pre-fix rules where `rr_crucible_sim_notify_quantum_wake()` only signals
`rr_dispatch_ceiling_event` and never broadcasts `first_cpu->halt_cond` or kicks
`idle_wait` (`false, true`). -/
def preFixNoHaltCondWakeRules : Rules :=
  { wakeBroadcastsHaltCondAndIdleWait := false
    fastPathChecksPendingControlBoundary := true }

/-- Pre-fix rules where `qemu_plugin_wake_fd_read()` omits the
`!qemu_plugin_crucible_rr_control_boundary_pending()` guard on the fast path
(`true, false`). -/
def preFixBypassPendingControlRules : Rules :=
  { wakeBroadcastsHaltCondAndIdleWait := true
    fastPathChecksPendingControlBoundary := false }

/-- Combined pre-fix rules with both fixes disabled (`false, false`). -/
def preFixUnpatchedRules : Rules :=
  { wakeBroadcastsHaltCondAndIdleWait := false
    fastPathChecksPendingControlBoundary := false }

/-- Coupled host, main-loop `wake_fd`, and RR thread sleep/wake state. -/
structure State where
  /-- Sleep primitive currently blocking the RR thread, or `.runnable` when awake. -/
  rrWaitPrimitive : RrWaitPrimitive
  /-- Whether an RR control boundary is pending
  (`qemu_plugin_crucible_rr_control_boundary_pending()`). -/
  rrControlBoundaryPending : Bool
  /-- Current value of `control_boundary_needed_cb()` for the shared-memory slot
  (`false` once the host publishes `max_advance_icount > current_icount` with
  `device_io_active == 0` and an odd `control_boundary_ack`). -/
  controlBoundaryNeeded : Bool
  /-- Whether unread wake doorbell bytes are queued in `wake_fd`. -/
  wakeFdPending : Bool
  /-- Sticky `rr_quantum_wake_pending` flag set by
  `rr_crucible_sim_notify_quantum_wake()`. -/
  quantumWakePending : Bool
  /-- Whether `rr_dispatch_ceiling_event` was signaled since the last park. -/
  dispatchCeilingEventSignaled : Bool
  /-- Whether `first_cpu->halt_cond` was broadcast since the last park. -/
  haltCondBroadcasted : Bool
  /-- Whether `qemu_plugin_crucible_kick_idle_wait(first_cpu)` was called since
  the last park. -/
  idleWaitKicked : Bool
  /-- Dispatch branch selected by the most recent `wakeFdRead`. -/
  lastWakeRoute : WakeFdRoute
  /-- Cumulative count of `qemu_plugin_request_rr_control_boundary()` calls
  (both initial requests and coalesced re-kicks). -/
  controlBoundaryKickCount : Nat
  /-- Cumulative count of `wakeFdRead` calls that took the bare quantum-wake
  fast path while `rrControlBoundaryPending = true` (must remain `0`). -/
  bypassedPendingControlCount : Nat
  /-- Cumulative count of RR resumes executed after waking. -/
  rrResumeCount : Nat
  deriving DecidableEq, Repr

/-- Initial runnable quiescent RR quantum-wake state. -/
def State.init : State where
  rrWaitPrimitive := .runnable
  rrControlBoundaryPending := false
  controlBoundaryNeeded := false
  wakeFdPending := false
  quantumWakePending := false
  dispatchCeilingEventSignaled := false
  haltCondBroadcasted := false
  idleWaitKicked := false
  lastWakeRoute := .none
  controlBoundaryKickCount := 0
  bypassedPendingControlCount := 0
  rrResumeCount := 0

/-! ## Events, refusals, guards, and transitions -/

/-- Small-step transitions of the coupled RR quantum-wake protocol. -/
inductive Event where
  /-- RR thread parks on one of the three sleep primitives (`dispatchCeilingEvent`,
  `haltCond`, or `idleWait`). -/
  | rrPark (primitive : RrWaitPrimitive)
  /-- Host updates shared-memory slot state, changing `control_boundary_needed_cb()`. -/
  | hostSetControlBoundaryNeeded (needed : Bool)
  /-- Host writes a wake byte to `wake_fd` (`write_wake_doorbell()`). -/
  | writeWakeDoorbell
  /-- Main loop drains `wake_fd` (`qemu_plugin_wake_fd_read()`). -/
  | wakeFdRead
  /-- RR thread resumes execution after waking and consumes any pending quantum wake. -/
  | rrResume
  /-- RR thread acknowledges and completes a pending RR control boundary once runnable. -/
  | rrCompleteControlBoundary
  deriving DecidableEq, Repr

/-- Whether an event is executed by the RR vCPU thread. -/
def isRrThreadEvent : Event → Bool
  | .rrPark _ => true
  | .rrResume => true
  | .rrCompleteControlBoundary => true
  | _ => false

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Parking requires the RR thread to be `.runnable` and a parked sleep primitive target. -/
  | invalidParkTarget
  /-- Draining `wake_fd` requires pending doorbell bytes (`wakeFdPending = true`). -/
  | wakeFdEmpty
  /-- RR resume or control-boundary completion requires the RR thread to be `.runnable`. -/
  | rrThreadParked
  /-- Completing an RR control boundary requires `rrControlBoundaryPending = true`. -/
  | noPendingControlBoundary
  deriving DecidableEq, Repr, BEq

/-- Whether `qemu_plugin_wake_fd_read()` takes the bare quantum-wake fast path
under `rules` from state `s`. -/
def takesQuantumWakeFastPath (rules : Rules) (s : State) : Bool :=
  !s.controlBoundaryNeeded &&
    (!rules.fastPathChecksPendingControlBoundary || !s.rrControlBoundaryPending)

/-- Transition for `rr_crucible_sim_notify_quantum_wake()` under `rules`. -/
def applyNotifyQuantumWake (rules : Rules) (s : State) : State :=
  let wakesCurrent :=
    match s.rrWaitPrimitive with
    | .runnable => true
    | .dispatchCeilingEvent => true
    | .haltCond => rules.wakeBroadcastsHaltCondAndIdleWait
    | .idleWait => rules.wakeBroadcastsHaltCondAndIdleWait
  let nextPrimitive :=
    if wakesCurrent then .runnable else s.rrWaitPrimitive
  let bypassed :=
    if s.rrControlBoundaryPending then
      s.bypassedPendingControlCount + 1
    else
      s.bypassedPendingControlCount
  { s with
    rrWaitPrimitive := nextPrimitive
    wakeFdPending := false
    quantumWakePending := true
    dispatchCeilingEventSignaled := true
    haltCondBroadcasted := s.haltCondBroadcasted || rules.wakeBroadcastsHaltCondAndIdleWait
    idleWaitKicked := s.idleWaitKicked || rules.wakeBroadcastsHaltCondAndIdleWait
    lastWakeRoute := .quantumWakeFastPath
    bypassedPendingControlCount := bypassed }

/-- Transition for `qemu_plugin_request_rr_control_boundary()`, which publishes
or coalesces the durable RR control boundary and kicks all three RR sleep
primitives (`rr_dispatch_ceiling_event`, `first_cpu->halt_cond`, `idle_wait`). -/
def applyRequestRrControlBoundary (s : State) : State :=
  { s with
    rrWaitPrimitive := .runnable
    rrControlBoundaryPending := true
    wakeFdPending := false
    dispatchCeilingEventSignaled := true
    haltCondBroadcasted := true
    idleWaitKicked := true
    lastWakeRoute := .requestRrControlBoundary
    controlBoundaryKickCount := s.controlBoundaryKickCount + 1 }

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .rrPark primitive =>
    s.rrWaitPrimitive = .runnable ∧ primitive.isParked = true
  | .hostSetControlBoundaryNeeded _ =>
    True
  | .writeWakeDoorbell =>
    True
  | .wakeFdRead =>
    s.wakeFdPending = true
  | .rrResume =>
    s.rrWaitPrimitive = .runnable
  | .rrCompleteControlBoundary =>
    s.rrWaitPrimitive = .runnable ∧ s.rrControlBoundaryPending = true

/-- Production guard predicate under `defaultRules`. -/
abbrev Allowed : State → Event → Prop := AllowedWith defaultRules

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .rrPark primitive =>
    if s.rrWaitPrimitive == .runnable && primitive.isParked then
      .ok ()
    else
      .error .invalidParkTarget
  | .hostSetControlBoundaryNeeded _ =>
    .ok ()
  | .writeWakeDoorbell =>
    .ok ()
  | .wakeFdRead =>
    if s.wakeFdPending then .ok () else .error .wakeFdEmpty
  | .rrResume =>
    if s.rrWaitPrimitive == .runnable then .ok () else .error .rrThreadParked
  | .rrCompleteControlBoundary =>
    if s.rrWaitPrimitive != .runnable then .error .rrThreadParked
    else if !s.rrControlBoundaryPending then .error .noPendingControlBoundary
    else .ok ()

/-- Soundness of `checkWith`: every accepted event satisfies `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | rrPark primitive =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · rename_i hcond
      simp only [Bool.and_eq_true, beq_iff_eq] at hcond
      exact hcond
    · cases h
  | hostSetControlBoundaryNeeded _ => trivial
  | writeWakeDoorbell => trivial
  | wakeFdRead =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | rrResume =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · rename_i hcond
      exact beq_iff_eq.mp hcond
    · cases h
  | rrCompleteControlBoundary =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hw : s.rrWaitPrimitive with
    | runnable =>
      cases hp : s.rrControlBoundaryPending with
      | true => exact ⟨rfl, rfl⟩
      | false =>
        simp [hw, hp] at h
    | dispatchCeilingEvent =>
      simp [hw] at h
    | haltCond =>
      simp [hw] at h
    | idleWait =>
      simp [hw] at h

/-- Total small-step transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .rrPark primitive =>
    { s with
      rrWaitPrimitive := primitive
      dispatchCeilingEventSignaled := false
      haltCondBroadcasted := false
      idleWaitKicked := false }
  | .hostSetControlBoundaryNeeded needed =>
    { s with controlBoundaryNeeded := needed }
  | .writeWakeDoorbell =>
    { s with wakeFdPending := true }
  | .wakeFdRead =>
    if takesQuantumWakeFastPath rules s then
      applyNotifyQuantumWake rules s
    else
      applyRequestRrControlBoundary s
  | .rrResume =>
    { s with
      quantumWakePending := false
      rrResumeCount := s.rrResumeCount + 1 }
  | .rrCompleteControlBoundary =>
    { s with rrControlBoundaryPending := false }

/-- Production transition function under `defaultRules`. -/
def apply (s : State) (e : Event) : State :=
  applyWith defaultRules s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production RR quantum-wake step machine (`defaultRules`). -/
def machine : StepMachine State Event Refusal :=
  machineWith defaultRules

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation (`defaultRules`). -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Repeated host-doorbell + main-loop drain cycles -/

/-- One host `writeWakeDoorbell` followed by main-loop `wakeFdRead`. -/
def wakeCycle (rules : Rules) (s : State) : State :=
  applyWith rules (applyWith rules s .writeWakeDoorbell) .wakeFdRead

/-- `k` consecutive host `writeWakeDoorbell` + main-loop `wakeFdRead` cycles. -/
def repeatWakeCycles (rules : Rules) : Nat → State → State
  | 0, s => s
  | k + 1, s => wakeCycle rules (repeatWakeCycles rules k s)

/-- Every `wakeCycle` is a valid 2-step execution under `stepWith rules`. -/
theorem wakeCycle_star (rules : Rules) (s : State) :
    Star (stepWith rules) s (wakeCycle rules s) := by
  let s1 := applyWith rules s .writeWakeDoorbell
  have h1 : stepWith rules s s1 := ⟨.writeWakeDoorbell, trivial, rfl⟩
  have h2 : stepWith rules s1 (wakeCycle rules s) := ⟨.wakeFdRead, rfl, rfl⟩
  exact Star.head h1 (Star.single h2)

/-- `k` repeated `wakeCycle`s form a valid multi-step execution under `stepWith rules`. -/
theorem repeatWakeCycles_star (rules : Rules) (k : Nat) (s : State) :
    Star (stepWith rules) s (repeatWakeCycles rules k s) := by
  induction k with
  | zero => exact Star.refl s
  | succ n ih => exact ih.trans (wakeCycle_star rules _)

/-! ## Inductive invariant and safety theorems -/

/-- Inductive invariant of the patched RR quantum-wake protocol (`defaultRules`). -/
structure Inv (s : State) : Prop where
  /-- `wakeFdRead` has never bypassed a pending RR control boundary via the fast path. -/
  noPendingControlBypass : s.bypassedPendingControlCount = 0
  /-- Routing `wakeFdRead` to `requestRrControlBoundary` always records a kick. -/
  controlRouteRecordsKick :
    s.lastWakeRoute = .requestRrControlBoundary → 0 < s.controlBoundaryKickCount
  /-- An active pending RR control boundary always has a recorded kick. -/
  pendingControlHasKick :
    s.rrControlBoundaryPending = true → 0 < s.controlBoundaryKickCount
  /-- No `halt_cond` broadcast was missed while parked on `.haltCond`. -/
  noMissedHaltCondWake :
    s.rrWaitPrimitive = .haltCond → s.haltCondBroadcasted = false
  /-- No `idle_wait` kick was missed while parked on `.idleWait`. -/
  noMissedIdleWaitWake :
    s.rrWaitPrimitive = .idleWait → s.idleWaitKicked = false
  /-- No `rr_dispatch_ceiling_event` signal was missed while parked on `.dispatchCeilingEvent`. -/
  noMissedDispatchCeilingWake :
    s.rrWaitPrimitive = .dispatchCeilingEvent → s.dispatchCeilingEventSignaled = false

/-- The initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  noPendingControlBypass := rfl
  controlRouteRecordsKick h := by cases h
  pendingControlHasKick h := by cases h
  noMissedHaltCondWake h := by cases h
  noMissedIdleWaitWake h := by cases h
  noMissedDispatchCeilingWake h := by cases h

/-- Under `defaultRules`, taking the quantum-wake fast path implies no RR control
boundary is pending. -/
theorem takesQuantumWakeFastPath_default_implies_not_pending {s : State}
    (h : takesQuantumWakeFastPath defaultRules s = true) :
    s.rrControlBoundaryPending = false := by
  cases hp : s.rrControlBoundaryPending with
  | false => rfl
  | true =>
    simp [takesQuantumWakeFastPath, defaultRules, hp] at h

/-- Under `defaultRules`, `applyNotifyQuantumWake` always wakes any wait primitive
to `.runnable`. -/
theorem applyNotifyQuantumWake_default_runnable (s : State) :
    (applyNotifyQuantumWake defaultRules s).rrWaitPrimitive = .runnable := by
  cases hs : s.rrWaitPrimitive <;> simp [applyNotifyQuantumWake, defaultRules, hs]

/-- Every allowed production step (`defaultRules`) preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | rrPark primitive =>
    exact
      { noPendingControlBypass := hinv.noPendingControlBypass
        controlRouteRecordsKick := hinv.controlRouteRecordsKick
        pendingControlHasKick := hinv.pendingControlHasKick
        noMissedHaltCondWake := fun _ => rfl
        noMissedIdleWaitWake := fun _ => rfl
        noMissedDispatchCeilingWake := fun _ => rfl }
  | hostSetControlBoundaryNeeded needed =>
    exact
      { noPendingControlBypass := hinv.noPendingControlBypass
        controlRouteRecordsKick := hinv.controlRouteRecordsKick
        pendingControlHasKick := hinv.pendingControlHasKick
        noMissedHaltCondWake := hinv.noMissedHaltCondWake
        noMissedIdleWaitWake := hinv.noMissedIdleWaitWake
        noMissedDispatchCeilingWake := hinv.noMissedDispatchCeilingWake }
  | writeWakeDoorbell =>
    exact
      { noPendingControlBypass := hinv.noPendingControlBypass
        controlRouteRecordsKick := hinv.controlRouteRecordsKick
        pendingControlHasKick := hinv.pendingControlHasKick
        noMissedHaltCondWake := hinv.noMissedHaltCondWake
        noMissedIdleWaitWake := hinv.noMissedIdleWaitWake
        noMissedDispatchCeilingWake := hinv.noMissedDispatchCeilingWake }
  | wakeFdRead =>
    dsimp only [applyWith]
    cases hfast : takesQuantumWakeFastPath defaultRules s with
    | true =>
      have hnotPending : s.rrControlBoundaryPending = false :=
        takesQuantumWakeFastPath_default_implies_not_pending hfast
      have hrun : (applyNotifyQuantumWake defaultRules s).rrWaitPrimitive = .runnable :=
        applyNotifyQuantumWake_default_runnable s
      simp only [↓reduceIte]
      refine
        { noPendingControlBypass := by
            simp [applyNotifyQuantumWake, hnotPending, hinv.noPendingControlBypass]
          controlRouteRecordsKick := by
            intro hroute
            simp [applyNotifyQuantumWake] at hroute
          pendingControlHasKick := by
            intro hp
            simp [applyNotifyQuantumWake, hnotPending] at hp
          noMissedHaltCondWake := by intro h; rw [hrun] at h; cases h
          noMissedIdleWaitWake := by intro h; rw [hrun] at h; cases h
          noMissedDispatchCeilingWake := by intro h; rw [hrun] at h; cases h }
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact
        { noPendingControlBypass := hinv.noPendingControlBypass
          controlRouteRecordsKick := fun _ => Nat.succ_pos _
          pendingControlHasKick := fun _ => Nat.succ_pos _
          noMissedHaltCondWake := fun h => by cases h
          noMissedIdleWaitWake := fun h => by cases h
          noMissedDispatchCeilingWake := fun h => by cases h }
  | rrResume =>
    exact
      { noPendingControlBypass := hinv.noPendingControlBypass
        controlRouteRecordsKick := hinv.controlRouteRecordsKick
        pendingControlHasKick := hinv.pendingControlHasKick
        noMissedHaltCondWake := hinv.noMissedHaltCondWake
        noMissedIdleWaitWake := hinv.noMissedIdleWaitWake
        noMissedDispatchCeilingWake := hinv.noMissedDispatchCeilingWake }
  | rrCompleteControlBoundary =>
    exact
      { noPendingControlBypass := hinv.noPendingControlBypass
        controlRouteRecordsKick := hinv.controlRouteRecordsKick
        pendingControlHasKick := fun h => by cases h
        noMissedHaltCondWake := hinv.noMissedHaltCondWake
        noMissedIdleWaitWake := hinv.noMissedIdleWaitWake
        noMissedDispatchCeilingWake := hinv.noMissedDispatchCeilingWake }

/-- Every state reachable from `State.init` under `defaultRules` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star RrQuantumWake.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Under `defaultRules`, no reachable execution ever bypasses a pending RR
control boundary. -/
theorem no_pending_control_bypass_reach {s : State} (r : Star step State.init s) :
    s.bypassedPendingControlCount = 0 :=
  (Inv.reach r).noPendingControlBypass

/-! ## Positive liveness and progress theorems (`defaultRules`) -/

/-- Under `defaultRules`, for every state (covering all three parked sleep
primitives `dispatchCeilingEvent`, `haltCond`, and `idleWait`, and both values
of `controlBoundaryNeeded` and `rrControlBoundaryPending`), a single host
`writeWakeDoorbell` + main-loop `wakeFdRead` cycle transitions the RR thread to
`.runnable` with `.rrResume` enabled. -/
theorem defaultRules_wakeCycle_wakes_all_primitives (s : State) :
    Star step s (wakeCycle defaultRules s) ∧
      (wakeCycle defaultRules s).rrWaitPrimitive = .runnable ∧
      Allowed (wakeCycle defaultRules s) .rrResume := by
  have hstar : Star step s (wakeCycle defaultRules s) := wakeCycle_star defaultRules s
  have hrun : (wakeCycle defaultRules s).rrWaitPrimitive = .runnable := by
    unfold wakeCycle
    dsimp only [applyWith]
    cases hfast : takesQuantumWakeFastPath defaultRules { s with wakeFdPending := true } with
    | true =>
      simp only [↓reduceIte]
      exact applyNotifyQuantumWake_default_runnable _
    | false =>
      simp [applyRequestRrControlBoundary]
  exact ⟨hstar, hrun, hrun⟩

/-- Corollary for `rr_dispatch_ceiling_event`: a single `writeWakeDoorbell` +
`wakeFdRead` cycle wakes an RR thread parked on `.dispatchCeilingEvent` to
`.runnable` regardless of `controlBoundaryNeeded` or `rrControlBoundaryPending`. -/
theorem defaultRules_wakes_dispatchCeilingEvent (s : State)
    (_hp : s.rrWaitPrimitive = .dispatchCeilingEvent) :
    Star step s (wakeCycle defaultRules s) ∧
      (wakeCycle defaultRules s).rrWaitPrimitive = .runnable ∧
      Allowed (wakeCycle defaultRules s) .rrResume :=
  defaultRules_wakeCycle_wakes_all_primitives s

/-- Corollary for `first_cpu->halt_cond`: a single `writeWakeDoorbell` +
`wakeFdRead` cycle wakes an RR thread parked on `.haltCond` to `.runnable`
regardless of `controlBoundaryNeeded` or `rrControlBoundaryPending`. -/
theorem defaultRules_wakes_haltCond (s : State)
    (_hp : s.rrWaitPrimitive = .haltCond) :
    Star step s (wakeCycle defaultRules s) ∧
      (wakeCycle defaultRules s).rrWaitPrimitive = .runnable ∧
      Allowed (wakeCycle defaultRules s) .rrResume :=
  defaultRules_wakeCycle_wakes_all_primitives s

/-- Corollary for the `idle_wait` futex: a single `writeWakeDoorbell` +
`wakeFdRead` cycle wakes an RR thread parked on `.idleWait` to `.runnable`
regardless of `controlBoundaryNeeded` or `rrControlBoundaryPending`. -/
theorem defaultRules_wakes_idleWait (s : State)
    (_hp : s.rrWaitPrimitive = .idleWait) :
    Star step s (wakeCycle defaultRules s) ∧
      (wakeCycle defaultRules s).rrWaitPrimitive = .runnable ∧
      Allowed (wakeCycle defaultRules s) .rrResume :=
  defaultRules_wakeCycle_wakes_all_primitives s

/-- Universal deadlock-freedom under `defaultRules`: from any state (whether
parked on any primitive or already runnable, and for any `controlBoundaryNeeded`),
the RR thread can reach `.runnable` and complete a new `.rrResume`. -/
theorem defaultRules_can_reach_rrResume (s : State) :
    CanReach step (fun t => t.rrWaitPrimitive = .runnable ∧ s.rrResumeCount < t.rrResumeCount) s := by
  obtain ⟨hstar, hrun, hallow⟩ := defaultRules_wakeCycle_wakes_all_primitives s
  let w := wakeCycle defaultRules s
  have hcount : w.rrResumeCount = s.rrResumeCount := by
    dsimp only [w, wakeCycle, applyWith]
    by_cases hfast : takesQuantumWakeFastPath defaultRules { s with wakeFdPending := true } = true <;>
      simp [hfast, applyNotifyQuantumWake, applyRequestRrControlBoundary]
  let r := apply w .rrResume
  have hr : step w r := ⟨.rrResume, hallow, rfl⟩
  have hgoal : r.rrWaitPrimitive = .runnable ∧ s.rrResumeCount < r.rrResumeCount := by
    refine ⟨hrun, ?_⟩
    change s.rrResumeCount < w.rrResumeCount + 1
    omega
  exact CanReach.extend hstar (CanReach.after hr (CanReach.now hgoal))

/-- Under `defaultRules`, whenever `rrControlBoundaryPending = true`,
`wakeFdRead` unconditionally routes to `requestRrControlBoundary` (never
bypassed by the fast path), preserves `rrControlBoundaryPending = true`,
increments `controlBoundaryKickCount`, leaves `bypassedPendingControlCount`
unchanged, and wakes the RR thread to `.runnable`. -/
theorem defaultRules_pendingControlBoundary_always_routes_to_request (s : State)
    (hpending : s.rrControlBoundaryPending = true)
    (hwake : s.wakeFdPending = true) :
    step s (applyWith defaultRules s .wakeFdRead) ∧
      takesQuantumWakeFastPath defaultRules s = false ∧
      (applyWith defaultRules s .wakeFdRead).lastWakeRoute = .requestRrControlBoundary ∧
      (applyWith defaultRules s .wakeFdRead).rrControlBoundaryPending = true ∧
      (applyWith defaultRules s .wakeFdRead).controlBoundaryKickCount =
        s.controlBoundaryKickCount + 1 ∧
      (applyWith defaultRules s .wakeFdRead).bypassedPendingControlCount =
        s.bypassedPendingControlCount ∧
      (applyWith defaultRules s .wakeFdRead).rrWaitPrimitive = .runnable := by
  have hfast : takesQuantumWakeFastPath defaultRules s = false := by
    simp [takesQuantumWakeFastPath, defaultRules, hpending]
  have hstep : step s (applyWith defaultRules s .wakeFdRead) :=
    ⟨.wakeFdRead, hwake, rfl⟩
  refine ⟨hstep, hfast, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [applyWith, hfast, applyRequestRrControlBoundary]

/-- Under `defaultRules`, whenever `rrControlBoundaryPending = true`, a single
wake cycle followed by `rrCompleteControlBoundary` settles the pending control
boundary with the RR thread runnable. -/
theorem defaultRules_pendingControlBoundary_can_complete (s : State)
    (hpending : s.rrControlBoundaryPending = true) :
    CanReach step
      (fun t => t.rrControlBoundaryPending = false ∧ t.rrWaitPrimitive = .runnable) s := by
  let s1 := applyWith defaultRules s .writeWakeDoorbell
  have h1 : step s s1 := ⟨.writeWakeDoorbell, trivial, rfl⟩
  have hres := defaultRules_pendingControlBoundary_always_routes_to_request s1 hpending rfl
  let s2 := applyWith defaultRules s1 .wakeFdRead
  have h2 : step s1 s2 := hres.1
  have h2Pending : s2.rrControlBoundaryPending = true := hres.2.2.2.1
  have h2Run : s2.rrWaitPrimitive = .runnable := hres.2.2.2.2.2.2
  let s3 := applyWith defaultRules s2 .rrCompleteControlBoundary
  have h3 : step s2 s3 := ⟨.rrCompleteControlBoundary, ⟨h2Run, h2Pending⟩, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3 (CanReach.now ⟨rfl, h2Run⟩)))

/-! ## Negative counterexamples (pre-fix bug variants) -/

/-- State where the RR thread returned from `qemu_plugin_crucible_idle_wait_once()`
and entered `qemu_plugin_crucible_idle_wait_for_control_boundary()`, parking on
`first_cpu->halt_cond` while the host has already published a new advance
(`controlBoundaryNeeded = false`) and no RR control boundary is pending. -/
def idleWaitForControlBoundaryParkedState : State :=
  applyWith preFixNoHaltCondWakeRules State.init (.rrPark .haltCond)

/-- `idleWaitForControlBoundaryParkedState` is reachable in one step from `State.init`. -/
theorem idleWaitForControlBoundaryParkedState_reachable :
    Star (stepWith preFixNoHaltCondWakeRules) State.init idleWaitForControlBoundaryParkedState :=
  Star.single ⟨.rrPark .haltCond, ⟨rfl, rfl⟩, rfl⟩

private theorem preFixNoHaltCondWake_wakeCycle_preserves_stranded
    (s : State)
    (hprim : s.rrWaitPrimitive = .haltCond)
    (hctrl : s.rrControlBoundaryPending = false)
    (hneed : s.controlBoundaryNeeded = false)
    (hhalt : s.haltCondBroadcasted = false) :
    let t := wakeCycle preFixNoHaltCondWakeRules s
    t.rrWaitPrimitive = .haltCond ∧
      t.rrControlBoundaryPending = false ∧
      t.controlBoundaryNeeded = false ∧
      t.haltCondBroadcasted = false ∧
      t.quantumWakePending = true ∧
      t.lastWakeRoute = .quantumWakeFastPath := by
  simp [wakeCycle, applyWith, takesQuantumWakeFastPath, applyNotifyQuantumWake,
    preFixNoHaltCondWakeRules, hprim, hctrl, hneed, hhalt]

/-- Negative counterexample 1 (`preFixNoHaltCondWakeRules`): starting from the
`idle_wait_for_control_boundary` parked-on-`halt_cond` state, even after any
`k : Nat` repeated host `writeWakeDoorbell` + main-loop `wakeFdRead` cycles, the
RR thread remains permanently stranded on `.haltCond`, `first_cpu->halt_cond` is
never broadcast, and no RR thread step (including `.rrResume`) is enabled. -/
theorem preFixNoHaltCondWake_stranded_after_k_cycles (k : Nat) :
    let sk := repeatWakeCycles preFixNoHaltCondWakeRules k idleWaitForControlBoundaryParkedState
    Star (stepWith preFixNoHaltCondWakeRules) State.init sk ∧
      sk.rrWaitPrimitive = .haltCond ∧
      sk.haltCondBroadcasted = false ∧
      ¬ AllowedWith preFixNoHaltCondWakeRules sk .rrResume ∧
      (∀ e, isRrThreadEvent e = true → ¬ AllowedWith preFixNoHaltCondWakeRules sk e) := by
  have hinv :
      ∀ n : Nat,
        let sn := repeatWakeCycles preFixNoHaltCondWakeRules n idleWaitForControlBoundaryParkedState
        sn.rrWaitPrimitive = .haltCond ∧
          sn.rrControlBoundaryPending = false ∧
          sn.controlBoundaryNeeded = false ∧
          sn.haltCondBroadcasted = false := by
    intro n
    induction n with
    | zero =>
      simp [repeatWakeCycles, idleWaitForControlBoundaryParkedState, applyWith, State.init]
    | succ m ih =>
      rcases ih with ⟨hprim, hctrl, hneed, hhalt⟩
      have hstep := preFixNoHaltCondWake_wakeCycle_preserves_stranded _ hprim hctrl hneed hhalt
      exact ⟨hstep.1, hstep.2.1, hstep.2.2.1, hstep.2.2.2.1⟩
  rcases hinv k with ⟨hprim, _, _, hhalt⟩
  refine ⟨idleWaitForControlBoundaryParkedState_reachable.trans (repeatWakeCycles_star _ k _),
    hprim, hhalt, ?_, ?_⟩
  · intro hallow
    change (repeatWakeCycles preFixNoHaltCondWakeRules k
      idleWaitForControlBoundaryParkedState).rrWaitPrimitive = .runnable at hallow
    rw [hprim] at hallow
    cases hallow
  · intro e herr hallow
    cases e with
    | rrPark _ =>
      have hrun := hallow.1
      rw [hprim] at hrun
      cases hrun
    | rrResume =>
      change (repeatWakeCycles preFixNoHaltCondWakeRules k
        idleWaitForControlBoundaryParkedState).rrWaitPrimitive = .runnable at hallow
      rw [hprim] at hallow
      cases hallow
    | rrCompleteControlBoundary =>
      have hrun := hallow.1
      rw [hprim] at hrun
      cases hrun
    | hostSetControlBoundaryNeeded _ | writeWakeDoorbell | wakeFdRead =>
      cases herr

/-- Exact race interleaving from the production stall under
`preFixNoHaltCondWakeRules`: the host publishes a new advance and rings
`wake_fd` *before* the RR thread parks in `qemu_cond_wait_bql(first_cpu->halt_cond)`
inside `qemu_plugin_crucible_idle_wait_for_control_boundary()`, the main loop
drains `wake_fd` via the quantum-wake fast path, and any `k : Nat` subsequent
backstop `writeWakeDoorbell` + `wakeFdRead` cycles leave the RR thread
permanently stranded on `.haltCond`. -/
theorem preFixNoHaltCondWake_idleWait_race_stranded_after_k_cycles (k : Nat) :
    let s1 := applyWith preFixNoHaltCondWakeRules State.init .writeWakeDoorbell
    let s2 := applyWith preFixNoHaltCondWakeRules s1 (.rrPark .haltCond)
    let s3 := applyWith preFixNoHaltCondWakeRules s2 .wakeFdRead
    let sk := repeatWakeCycles preFixNoHaltCondWakeRules k s3
    Star (stepWith preFixNoHaltCondWakeRules) State.init sk ∧
      sk.rrWaitPrimitive = .haltCond ∧
      sk.quantumWakePending = true ∧
      sk.lastWakeRoute = .quantumWakeFastPath ∧
      ¬ AllowedWith preFixNoHaltCondWakeRules sk .rrResume := by
  let s1 := applyWith preFixNoHaltCondWakeRules State.init .writeWakeDoorbell
  let s2 := applyWith preFixNoHaltCondWakeRules s1 (.rrPark .haltCond)
  let s3 := applyWith preFixNoHaltCondWakeRules s2 .wakeFdRead
  have h1 : stepWith preFixNoHaltCondWakeRules State.init s1 := ⟨.writeWakeDoorbell, trivial, rfl⟩
  have h2 : stepWith preFixNoHaltCondWakeRules s1 s2 := ⟨.rrPark .haltCond, ⟨rfl, rfl⟩, rfl⟩
  have h3 : stepWith preFixNoHaltCondWakeRules s2 s3 := ⟨.wakeFdRead, rfl, rfl⟩
  have hreach3 : Star (stepWith preFixNoHaltCondWakeRules) State.init s3 :=
    Star.head h1 (Star.head h2 (Star.single h3))
  have hinv :
      ∀ n : Nat,
        let sn := repeatWakeCycles preFixNoHaltCondWakeRules n s3
        sn.rrWaitPrimitive = .haltCond ∧
          sn.rrControlBoundaryPending = false ∧
          sn.controlBoundaryNeeded = false ∧
          sn.haltCondBroadcasted = false ∧
          sn.quantumWakePending = true ∧
          sn.lastWakeRoute = .quantumWakeFastPath := by
    intro n
    induction n with
    | zero =>
      simp [repeatWakeCycles, s3, s2, s1, applyWith, takesQuantumWakeFastPath,
        applyNotifyQuantumWake, preFixNoHaltCondWakeRules, State.init]
    | succ m ih =>
      rcases ih with ⟨hprim, hctrl, hneed, hhalt, _, _⟩
      exact preFixNoHaltCondWake_wakeCycle_preserves_stranded _ hprim hctrl hneed hhalt
  rcases hinv k with ⟨hprim, _, _, _, hq, hroute⟩
  refine ⟨hreach3.trans (repeatWakeCycles_star _ k _), hprim, hq, hroute, ?_⟩
  intro hallow
  change (repeatWakeCycles preFixNoHaltCondWakeRules k s3).rrWaitPrimitive = .runnable at hallow
  rw [hprim] at hallow
  cases hallow

private theorem preFixNoHaltCondWake_idleWait_wakeCycle_preserves
    (s : State)
    (hprim : s.rrWaitPrimitive = .idleWait)
    (hctrl : s.rrControlBoundaryPending = false)
    (hneed : s.controlBoundaryNeeded = false)
    (hkick : s.idleWaitKicked = false) :
    let t := wakeCycle preFixNoHaltCondWakeRules s
    t.rrWaitPrimitive = .idleWait ∧
      t.rrControlBoundaryPending = false ∧
      t.controlBoundaryNeeded = false ∧
      t.idleWaitKicked = false := by
  simp [wakeCycle, applyWith, takesQuantumWakeFastPath, applyNotifyQuantumWake,
    preFixNoHaltCondWakeRules, hprim, hctrl, hneed, hkick]

/-- Companion counterexample under `preFixNoHaltCondWakeRules` for the
`idle_wait` futex primitive: parking on `.idleWait` is likewise permanently
stranded across any `k : Nat` host doorbell + `wakeFdRead` cycles. -/
theorem preFixNoHaltCondWake_idleWait_stranded_after_k_cycles (k : Nat) :
    let s0 := applyWith preFixNoHaltCondWakeRules State.init (.rrPark .idleWait)
    let sk := repeatWakeCycles preFixNoHaltCondWakeRules k s0
    Star (stepWith preFixNoHaltCondWakeRules) State.init sk ∧
      sk.rrWaitPrimitive = .idleWait ∧
      sk.idleWaitKicked = false ∧
      ¬ AllowedWith preFixNoHaltCondWakeRules sk .rrResume := by
  let s0 := applyWith preFixNoHaltCondWakeRules State.init (.rrPark .idleWait)
  have h0 : Star (stepWith preFixNoHaltCondWakeRules) State.init s0 :=
    Star.single ⟨.rrPark .idleWait, ⟨rfl, rfl⟩, rfl⟩
  have hinv :
      ∀ n : Nat,
        let sn := repeatWakeCycles preFixNoHaltCondWakeRules n s0
        sn.rrWaitPrimitive = .idleWait ∧
          sn.rrControlBoundaryPending = false ∧
          sn.controlBoundaryNeeded = false ∧
          sn.idleWaitKicked = false := by
    intro n
    induction n with
    | zero =>
      simp [repeatWakeCycles, s0, applyWith, State.init]
    | succ m ih =>
      rcases ih with ⟨hprim, hctrl, hneed, hkick⟩
      exact preFixNoHaltCondWake_idleWait_wakeCycle_preserves _ hprim hctrl hneed hkick
  rcases hinv k with ⟨hprim, _, _, hkick⟩
  refine ⟨h0.trans (repeatWakeCycles_star _ k _), hprim, hkick, ?_⟩
  intro hallow
  change (repeatWakeCycles preFixNoHaltCondWakeRules k s0).rrWaitPrimitive = .runnable at hallow
  rw [hprim] at hallow
  cases hallow

/-- Negative counterexample 2 (`preFixBypassPendingControlRules`, general form):
from any state with `rrControlBoundaryPending = true`, `controlBoundaryNeeded = false`,
and `wakeFdPending = true`, `wakeFdRead` takes the bare quantum-wake fast path
and bypasses `requestRrControlBoundary` instead of re-kicking the pending
control boundary. -/
theorem preFixBypassPendingControl_wakeFdRead_bypasses (s : State)
    (hpending : s.rrControlBoundaryPending = true)
    (hneeded : s.controlBoundaryNeeded = false)
    (hwake : s.wakeFdPending = true) :
    stepWith preFixBypassPendingControlRules s
        (applyWith preFixBypassPendingControlRules s .wakeFdRead) ∧
      takesQuantumWakeFastPath preFixBypassPendingControlRules s = true ∧
      (applyWith preFixBypassPendingControlRules s .wakeFdRead).lastWakeRoute =
        .quantumWakeFastPath ∧
      (applyWith preFixBypassPendingControlRules s .wakeFdRead).controlBoundaryKickCount =
        s.controlBoundaryKickCount ∧
      (applyWith preFixBypassPendingControlRules s .wakeFdRead).bypassedPendingControlCount =
        s.bypassedPendingControlCount + 1 := by
  have hfast : takesQuantumWakeFastPath preFixBypassPendingControlRules s = true := by
    simp [takesQuantumWakeFastPath, preFixBypassPendingControlRules, hneeded]
  have hstep :
      stepWith preFixBypassPendingControlRules s
        (applyWith preFixBypassPendingControlRules s .wakeFdRead) :=
    ⟨.wakeFdRead, hwake, rfl⟩
  refine ⟨hstep, hfast, ?_, ?_, ?_⟩ <;>
    simp [applyWith, hfast, applyNotifyQuantumWake, hpending]

/-- Negative counterexample 2 (`preFixBypassPendingControlRules`, reachable from
`State.init`): after an earlier `wakeFdRead` requests a pending RR control
boundary and the host subsequently makes `controlBoundaryNeeded = false`, a
second `writeWakeDoorbell` + `wakeFdRead` bypasses `requestRrControlBoundary`
instead of re-kicking the pending control boundary, violating `Inv`. -/
theorem preFixBypassPendingControl_bypasses_pending_control_boundary :
    ∃ s, Star (stepWith preFixBypassPendingControlRules) State.init s ∧
      s.rrControlBoundaryPending = true ∧
      s.controlBoundaryNeeded = false ∧
      s.lastWakeRoute = .quantumWakeFastPath ∧
      s.controlBoundaryKickCount = 1 ∧
      0 < s.bypassedPendingControlCount ∧
      ¬ Inv s := by
  let s1 := applyWith preFixBypassPendingControlRules State.init (.hostSetControlBoundaryNeeded true)
  let s2 := applyWith preFixBypassPendingControlRules s1 .writeWakeDoorbell
  let s3 := applyWith preFixBypassPendingControlRules s2 .wakeFdRead
  let s4 := applyWith preFixBypassPendingControlRules s3 (.hostSetControlBoundaryNeeded false)
  let s5 := applyWith preFixBypassPendingControlRules s4 .writeWakeDoorbell
  let s6 := applyWith preFixBypassPendingControlRules s5 .wakeFdRead
  have h1 : stepWith preFixBypassPendingControlRules State.init s1 :=
    ⟨.hostSetControlBoundaryNeeded true, trivial, rfl⟩
  have h2 : stepWith preFixBypassPendingControlRules s1 s2 :=
    ⟨.writeWakeDoorbell, trivial, rfl⟩
  have h3 : stepWith preFixBypassPendingControlRules s2 s3 :=
    ⟨.wakeFdRead, rfl, rfl⟩
  have h4 : stepWith preFixBypassPendingControlRules s3 s4 :=
    ⟨.hostSetControlBoundaryNeeded false, trivial, rfl⟩
  have h5 : stepWith preFixBypassPendingControlRules s4 s5 :=
    ⟨.writeWakeDoorbell, trivial, rfl⟩
  have h6 : stepWith preFixBypassPendingControlRules s5 s6 :=
    ⟨.wakeFdRead, rfl, rfl⟩
  refine ⟨s6, Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.head h5 (Star.single h6))))),
    rfl, rfl, rfl, rfl, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noPendingControlBypass
  simp [s6, s5, s4, s3, s2, s1, applyWith, takesQuantumWakeFastPath,
    applyNotifyQuantumWake, applyRequestRrControlBoundary,
    preFixBypassPendingControlRules, State.init] at hzero

private theorem preFixUnpatched_wakeCycle_preserves
    (s : State) (m : Nat)
    (hprim : s.rrWaitPrimitive = .haltCond)
    (hctrl : s.rrControlBoundaryPending = true)
    (hneed : s.controlBoundaryNeeded = false)
    (hkick : s.controlBoundaryKickCount = 1)
    (hbyp : s.bypassedPendingControlCount = m) :
    let t := wakeCycle preFixUnpatchedRules s
    t.rrWaitPrimitive = .haltCond ∧
      t.rrControlBoundaryPending = true ∧
      t.controlBoundaryNeeded = false ∧
      t.controlBoundaryKickCount = 1 ∧
      t.bypassedPendingControlCount = m + 1 := by
  simp [wakeCycle, applyWith, takesQuantumWakeFastPath, applyNotifyQuantumWake,
    preFixUnpatchedRules, hprim, hctrl, hneed, hkick, hbyp]

/-- Combined pre-fix counterexample (`preFixUnpatchedRules`, both fixes
disabled): when an RR control boundary is already pending and the RR thread is
parked on `.haltCond` while `controlBoundaryNeeded = false`, any `k : Nat`
repeated `writeWakeDoorbell` + `wakeFdRead` cycles both bypass
`requestRrControlBoundary` on every cycle and leave the RR thread permanently
stranded on `.haltCond` with no RR resume step enabled. -/
theorem preFixUnpatched_pendingControl_haltCond_stranded_after_k_cycles (k : Nat) :
    let s1 := applyWith preFixUnpatchedRules State.init (.hostSetControlBoundaryNeeded true)
    let s2 := applyWith preFixUnpatchedRules s1 .writeWakeDoorbell
    let s3 := applyWith preFixUnpatchedRules s2 .wakeFdRead
    let s4 := applyWith preFixUnpatchedRules s3 (.hostSetControlBoundaryNeeded false)
    let s5 := applyWith preFixUnpatchedRules s4 (.rrPark .haltCond)
    let sk := repeatWakeCycles preFixUnpatchedRules k s5
    Star (stepWith preFixUnpatchedRules) State.init sk ∧
      sk.rrWaitPrimitive = .haltCond ∧
      sk.rrControlBoundaryPending = true ∧
      sk.controlBoundaryKickCount = 1 ∧
      sk.bypassedPendingControlCount = k ∧
      ¬ AllowedWith preFixUnpatchedRules sk .rrResume := by
  let s1 := applyWith preFixUnpatchedRules State.init (.hostSetControlBoundaryNeeded true)
  let s2 := applyWith preFixUnpatchedRules s1 .writeWakeDoorbell
  let s3 := applyWith preFixUnpatchedRules s2 .wakeFdRead
  let s4 := applyWith preFixUnpatchedRules s3 (.hostSetControlBoundaryNeeded false)
  let s5 := applyWith preFixUnpatchedRules s4 (.rrPark .haltCond)
  have h1 : stepWith preFixUnpatchedRules State.init s1 :=
    ⟨.hostSetControlBoundaryNeeded true, trivial, rfl⟩
  have h2 : stepWith preFixUnpatchedRules s1 s2 :=
    ⟨.writeWakeDoorbell, trivial, rfl⟩
  have h3 : stepWith preFixUnpatchedRules s2 s3 :=
    ⟨.wakeFdRead, rfl, rfl⟩
  have h4 : stepWith preFixUnpatchedRules s3 s4 :=
    ⟨.hostSetControlBoundaryNeeded false, trivial, rfl⟩
  have h5 : stepWith preFixUnpatchedRules s4 s5 :=
    ⟨.rrPark .haltCond, ⟨rfl, rfl⟩, rfl⟩
  have hreach5 : Star (stepWith preFixUnpatchedRules) State.init s5 :=
    Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.single h5))))
  have hinv :
      ∀ n : Nat,
        let sn := repeatWakeCycles preFixUnpatchedRules n s5
        sn.rrWaitPrimitive = .haltCond ∧
          sn.rrControlBoundaryPending = true ∧
          sn.controlBoundaryNeeded = false ∧
          sn.controlBoundaryKickCount = 1 ∧
          sn.bypassedPendingControlCount = n := by
    intro n
    induction n with
    | zero =>
      simp [repeatWakeCycles, s5, s4, s3, s2, s1, applyWith, takesQuantumWakeFastPath,
        applyRequestRrControlBoundary, preFixUnpatchedRules, State.init]
    | succ m ih =>
      rcases ih with ⟨hprim, hctrl, hneed, hkick, hbyp⟩
      exact preFixUnpatched_wakeCycle_preserves _ m hprim hctrl hneed hkick hbyp
  rcases hinv k with ⟨hprim, hctrl, _, hkick, hbyp⟩
  refine ⟨hreach5.trans (repeatWakeCycles_star _ k _), hprim, hctrl, hkick, hbyp, ?_⟩
  intro hallow
  change (repeatWakeCycles preFixUnpatchedRules k s5).rrWaitPrimitive = .runnable at hallow
  rw [hprim] at hallow
  cases hallow

end Crucible.Vm.RrQuantumWake
