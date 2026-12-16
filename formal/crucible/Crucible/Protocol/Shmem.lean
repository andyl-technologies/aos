import Crucible.Core.Machine

/-!
# Shared-memory `NodeSlot` rendezvous protocol

Formal 6-part model of the host/plugin shared-memory rendezvous in
`crates/crucible/crucible-qemu-shmem/src/shmem/frame_node/{layout,runtime,snapshot,futex}.rs`:

1. **State & Rules**: `NodeStatus` (`running | idle | paused | stopped`),
   `AdvanceStopCondition` (`ceiling | nextAuthenticatedIdle`), `WaitState`
   (`awake | parked`), `NodeSlot` fields (`ceiling`, `reached`, `idleWake`,
   `wakeSignal`, `hostPublicationSignal`, `publishGen`, `advanceSequence`,
   `settledCeiling`, `answeredAdvanceSequence`), and `Rules` (with weakened
   `clearWakeBeforeCheckRules` knob).
2. **Events & Refusals**: `publishAdvance`, `publishReached`,
   `publishReachedRetainingIdle`, `publishIdle`, `publishPause`, `publishDone`,
   `pluginPark`, `pluginObserveWake`, `hostPark`, `hostObservePublication`.
3. **Guards & Transitions**: `Allowed`, `check`, `check_sound`, `applyWith`,
   and the `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: ceiling non-overrun (`reached ≤ ceiling`),
   idle wake monotonicity (`reached ≤ wakeAt`), even `publishGen` outside
   writes, no lost plugin or host wakeups, and awake waiters once stopped.
5. **Safety & Liveness Theorems**: `Inv.reach`, `ceiling_non_overrun`,
   `idle_status_preserved_on_retain`, `no_lost_wakeup_plugin`,
   `no_lost_wakeup_host`, `can_reach_running_from_parked`, and
   `can_reach_stopped`.
6. **Weakened-Rules Counterexample**: `clearWakeBeforeCheck_loses_wakeup`
   proves that clearing `pendingWake` before checking slot state allows the
   plugin to park while `reached < ceiling` and a host wake was already
   published.
-/

namespace Crucible.Protocol.Shmem

open Crucible

/-! ## Part 1: State and rules -/

/-- Execution status published in `NodeSlot.status`. -/
inductive NodeStatus where
  /-- Actively retiring instructions or processing an I/O burst (`STATUS_RUNNING = 0`). -/
  | running
  /-- Parked at an idle boundary waiting for a wake or raised ceiling (`STATUS_IDLE = 1`). -/
  | idle
  /-- Quiesced at an explicit pause boundary. -/
  | paused
  /-- Terminal shutdown complete (`STATUS_DONE = 2`). -/
  | stopped
  deriving DecidableEq, Repr, BEq

/-- Selects the boundary that completes one scheduler advance (`AdvanceStopCondition`). -/
inductive AdvanceStopCondition where
  /-- Completes at the ceiling or an idle park that cannot reach it. -/
  | ceiling
  /-- Publishes the next all-vCPU idle state without authorizing its deadline. -/
  | nextAuthenticatedIdle
  deriving DecidableEq, Repr, BEq

/-- Futex wait state of a peer (plugin on `wake_signal`, host on `host_publication_signal`). -/
inductive WaitState where
  /-- Peer is not parked in `FUTEX_WAIT`. -/
  | awake
  /-- Peer is parked in `FUTEX_WAIT` expecting `expectedSignal`. -/
  | parked (expectedSignal : Nat)
  deriving DecidableEq, Repr, BEq

/-- Policy knobs for the shared-memory rendezvous. Default rules enforce the
race-free futex check (`futex_wait_still_valid`); `clearWakeBeforeCheckRules`
models the lost-wakeup bug of clearing pending wake state before checking
runnability. -/
structure Rules where
  /-- Weakened bug knob: if `true`, `pluginPark` clears `pendingWake` before checking state. -/
  clearWakeBeforeCheck : Bool := false
  deriving DecidableEq, Repr

/-- Weakened rule set that clears wake state before checking slot state. -/
def clearWakeBeforeCheckRules : Rules := { clearWakeBeforeCheck := true }

/-- Abstract state of a single `NodeSlot` and its host/plugin futex rendezvous. -/
structure State where
  /-- Scheduler-published maximum advance icount (`max_advance_icount`). -/
  ceiling : Nat
  /-- Node-published current icount (`current_icount`). -/
  reached : Nat
  /-- Plugin-published idle wake icount (`none` = `IDLE_WAKE_NONE`). -/
  idleWake : Option Nat
  /-- Published node lifecycle status (`status`). -/
  status : NodeStatus
  /-- Active advance stop condition (`advance_stop_condition`). -/
  stopCondition : AdvanceStopCondition
  /-- Monotonic host-to-plugin futex wake word (`wake_signal`). -/
  wakeSignal : Nat
  /-- Monotonic plugin-to-host publication futex word (`host_publication_signal`). -/
  hostPublicationSignal : Nat
  /-- Seqlock publish generation (`publish_gen`, always even at rest). -/
  publishGen : Nat
  /-- Monotonic scheduler advance publication sequence (`advance_publication_sequence`). -/
  advanceSequence : Nat
  /-- Plugin-attested settled ceiling tick (`settled_ceiling_tick`). -/
  settledCeiling : Nat
  /-- Advance publication sequence answered by settlement (`answered_advance_sequence`). -/
  answeredAdvanceSequence : Nat
  /-- Plugin futex wait state on `wake_signal`. -/
  pluginWait : WaitState
  /-- Host futex wait state on `host_publication_signal`. -/
  hostWait : WaitState
  /-- Unconsumed host-to-plugin wake publication. -/
  pendingWake : Bool
  /-- Unconsumed plugin-to-host publication notification. -/
  pendingHostPub : Bool
  /-- Plugin-published device-I/O tick-hold flag (`NodeSlot.device_io_active`). -/
  deviceIoActive : Bool := false
  /-- Host-published device completion deadline (`NodeSlot.device_completion_deadline_tick`;
  `0` means unset or frozen). -/
  deviceCompletionDeadlineTick : Nat := 0
  deriving DecidableEq, Repr

/-- Projection of the `NodeSlot` fields coupled to mid-quantum device I/O. -/
structure DeviceIoSlotView where
  /-- Node-published current icount (`current_icount`). -/
  currentIcount : Nat
  /-- Scheduler-published maximum advance icount (`max_advance_icount`). -/
  maxAdvanceIcount : Nat
  /-- Plugin-published `device_io_active` flag. -/
  deviceIoActive : Bool
  /-- Host-published `device_completion_deadline_tick` (`0` = unset / frozen). -/
  deviceCompletionDeadlineTick : Nat
  deriving DecidableEq, Repr

/-- Projects a `NodeSlot` state onto its device-I/O rendezvous fields. -/
def State.deviceIoView (s : State) : DeviceIoSlotView where
  currentIcount := s.reached
  maxAdvanceIcount := s.ceiling
  deviceIoActive := s.deviceIoActive
  deviceCompletionDeadlineTick := s.deviceCompletionDeadlineTick

/-- Initial boot-barrier `NodeSlot` state (`NodeSlot::new`). -/
def State.init : State where
  ceiling := 0
  reached := 0
  idleWake := some 0
  status := .idle
  stopCondition := .ceiling
  wakeSignal := 0
  hostPublicationSignal := 0
  publishGen := 0
  advanceSequence := 0
  settledCeiling := 0
  answeredAdvanceSequence := 0
  pluginWait := .awake
  hostWait := .awake
  pendingWake := false
  pendingHostPub := false
  deviceIoActive := false
  deviceCompletionDeadlineTick := 0

/-- Whether the plugin is runnable at its current idle boundary (`is_runnable_after_idle_publish`). -/
def State.isRunnableAfterIdle (s : State) : Bool :=
  match s.stopCondition with
  | .nextAuthenticatedIdle => false
  | .ceiling =>
    if s.status != .idle then
      true
    else
      match s.idleWake with
      | none => false
      | some w => s.ceiling ≥ w

/-! ## Part 2: Events and refusals -/

/-- Rendezvous operations across the host/plugin shared-memory boundary. -/
inductive Event where
  /-- Host publishes a new advance ceiling (`publish_scheduler_advance`). -/
  | publishAdvance (newCeiling : Nat) (stopCondition : AdvanceStopCondition)
  /-- Plugin publishes progress while running (`publish_reached_icount`). -/
  | publishReached (newReached : Nat)
  /-- Plugin republishes reached icount without demoting an idle boundary at the same coordinate. -/
  | publishReachedRetainingIdle (newReached : Nat)
  /-- Plugin publishes idle status and wake deadline (`publish_idle`). -/
  | publishIdle (newReached : Nat) (wakeAt : Option Nat)
  /-- Plugin publishes pause-quiesced boundary (`publish_pause_quiesced`). -/
  | publishPause (newReached : Nat)
  /-- Plugin marks terminal shutdown (`mark_done`). -/
  | publishDone
  /-- Plugin parks on `wake_signal` after preparing futex wait (`futex_wait_nonprivate`). -/
  | pluginPark (expectedSignal : Nat)
  /-- Plugin observes a pending host wake and resumes execution. -/
  | pluginObserveWake
  /-- Host parks on `host_publication_signal` (`wait_host_publication`). -/
  | hostPark (expectedPubSignal : Nat)
  /-- Host observes a pending plugin publication. -/
  | hostObservePublication
  /-- Plugin publishes `NodeSlot.device_io_active` (`set_device_io_active`). -/
  | publishDeviceIoActive (active : Bool)
  /-- Host publishes `NodeSlot.device_completion_deadline_tick` (`set_device_completion_deadline_tick`). -/
  | publishDeviceCompletionDeadline (deadlineTick : Nat)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Host tried to publish a ceiling behind `reached`. -/
  | ceilingBeforeReached
  /-- Plugin tried to publish a reached coordinate behind `reached`. -/
  | reachedRegression
  /-- Plugin tried to advance past the published `ceiling`. -/
  | advancePastCeiling
  /-- Plugin published an `idleWake` strictly behind `newReached`. -/
  | idleWakeBeforeReached
  /-- Operation is not permitted after `status = .stopped`. -/
  | nodeStopped
  /-- Plugin can only park while `idle` or `paused`. -/
  | pluginNotParkable
  /-- Expected futex signal word changed before parking (`EAGAIN` / `ValueChanged`). -/
  | signalChanged
  /-- A pending wake/publication already exists; peer must not park. -/
  | pendingSignalExists
  /-- No pending wake or publication exists to consume. -/
  | noPendingSignal
  /-- Peer is currently parked and must be woken before observing. -/
  | peerParked
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .publishAdvance newCeiling _ =>
    s.status ≠ .stopped ∧ s.reached ≤ newCeiling
  | .publishReached newReached =>
    s.status ≠ .stopped ∧ s.pluginWait = .awake ∧ s.reached ≤ newReached ∧ newReached ≤ s.ceiling
  | .publishReachedRetainingIdle newReached =>
    s.status ≠ .stopped ∧ s.pluginWait = .awake ∧ s.reached ≤ newReached ∧ newReached ≤ s.ceiling
  | .publishIdle newReached wakeAt =>
    s.status ≠ .stopped ∧ s.pluginWait = .awake ∧ s.reached ≤ newReached ∧ newReached ≤ s.ceiling ∧
      (∀ w, wakeAt = some w → newReached ≤ w)
  | .publishPause newReached =>
    s.status ≠ .stopped ∧ s.pluginWait = .awake ∧ s.reached ≤ newReached ∧ newReached ≤ s.ceiling
  | .publishDone =>
    s.status ≠ .stopped ∧ s.pluginWait = .awake
  | .pluginPark expectedSignal =>
    (s.status = .idle ∨ s.status = .paused) ∧
      s.pluginWait = .awake ∧
      expectedSignal = s.wakeSignal ∧
      (rules.clearWakeBeforeCheck = true ∨ s.pendingWake = false)
  | .pluginObserveWake =>
    s.status ≠ .stopped ∧ s.pluginWait = .awake ∧ s.pendingWake = true
  | .hostPark expectedPubSignal =>
    s.status ≠ .stopped ∧ s.hostWait = .awake ∧ expectedPubSignal = s.hostPublicationSignal ∧
      s.pendingHostPub = false
  | .hostObservePublication =>
    s.hostWait = .awake ∧ s.pendingHostPub = true
  | .publishDeviceIoActive _ =>
    s.status ≠ .stopped ∧ s.pluginWait = .awake
  | .publishDeviceCompletionDeadline _ =>
    s.status ≠ .stopped

/-- Production guard predicate using race-free rules. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .publishAdvance newCeiling _ =>
    if s.status = .stopped then .error .nodeStopped
    else if newCeiling < s.reached then .error .ceilingBeforeReached
    else .ok ()
  | .publishReached newReached =>
    if s.status = .stopped then .error .nodeStopped
    else if s.pluginWait ≠ .awake then .error .peerParked
    else if newReached < s.reached then .error .reachedRegression
    else if newReached > s.ceiling then .error .advancePastCeiling
    else .ok ()
  | .publishReachedRetainingIdle newReached =>
    if s.status = .stopped then .error .nodeStopped
    else if s.pluginWait ≠ .awake then .error .peerParked
    else if newReached < s.reached then .error .reachedRegression
    else if newReached > s.ceiling then .error .advancePastCeiling
    else .ok ()
  | .publishIdle newReached wakeAt =>
    if s.status = .stopped then .error .nodeStopped
    else if s.pluginWait ≠ .awake then .error .peerParked
    else if newReached < s.reached then .error .reachedRegression
    else if newReached > s.ceiling then .error .advancePastCeiling
    else
      match wakeAt with
      | some w => if w < newReached then .error .idleWakeBeforeReached else .ok ()
      | none => .ok ()
  | .publishPause newReached =>
    if s.status = .stopped then .error .nodeStopped
    else if s.pluginWait ≠ .awake then .error .peerParked
    else if newReached < s.reached then .error .reachedRegression
    else if newReached > s.ceiling then .error .advancePastCeiling
    else .ok ()
  | .publishDone =>
    if s.status = .stopped then .error .nodeStopped
    else if s.pluginWait ≠ .awake then .error .peerParked
    else .ok ()
  | .pluginPark expectedSignal =>
    if s.status ≠ .idle ∧ s.status ≠ .paused then .error .pluginNotParkable
    else if s.pluginWait ≠ .awake then .error .peerParked
    else if expectedSignal ≠ s.wakeSignal then .error .signalChanged
    else if !rules.clearWakeBeforeCheck && s.pendingWake then .error .pendingSignalExists
    else .ok ()
  | .pluginObserveWake =>
    if s.status = .stopped then .error .nodeStopped
    else if s.pluginWait ≠ .awake then .error .peerParked
    else if !s.pendingWake then .error .noPendingSignal
    else .ok ()
  | .hostPark expectedPubSignal =>
    if s.status = .stopped then .error .nodeStopped
    else if s.hostWait ≠ .awake then .error .peerParked
    else if expectedPubSignal ≠ s.hostPublicationSignal then .error .signalChanged
    else if s.pendingHostPub then .error .pendingSignalExists
    else .ok ()
  | .hostObservePublication =>
    if s.hostWait ≠ .awake then .error .peerParked
    else if !s.pendingHostPub then .error .noPendingSignal
    else .ok ()
  | .publishDeviceIoActive _ =>
    if s.status = .stopped then .error .nodeStopped
    else if s.pluginWait ≠ .awake then .error .peerParked
    else .ok ()
  | .publishDeviceCompletionDeadline _ =>
    if s.status = .stopped then .error .nodeStopped
    else .ok ()

/-- Soundness of `checkWith`: every accepted event satisfies `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | publishAdvance newCeiling stopCondition =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i hge
        exact ⟨hns, by omega⟩
  | publishReached newReached =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        have haw' : s.pluginWait = .awake := Classical.byContradiction haw
        split at h
        · cases h
        · rename_i hge
          split at h
          · cases h
          · rename_i hle
            exact ⟨hns, haw', by omega, by omega⟩
  | publishReachedRetainingIdle newReached =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        have haw' : s.pluginWait = .awake := Classical.byContradiction haw
        split at h
        · cases h
        · rename_i hge
          split at h
          · cases h
          · rename_i hle
            exact ⟨hns, haw', by omega, by omega⟩
  | publishIdle newReached wakeAt =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        have haw' : s.pluginWait = .awake := Classical.byContradiction haw
        split at h
        · cases h
        · rename_i hge
          split at h
          · cases h
          · rename_i hle
            cases wakeAt with
            | none =>
              refine ⟨hns, haw', by omega, by omega, ?_⟩
              intro w hw; cases hw
            | some w0 =>
              simp only at h
              split at h
              · cases h
              · rename_i hwle
                refine ⟨hns, haw', by omega, by omega, ?_⟩
                intro w hw
                cases hw
                omega
  | publishPause newReached =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        have haw' : s.pluginWait = .awake := Classical.byContradiction haw
        split at h
        · cases h
        · rename_i hge
          split at h
          · cases h
          · rename_i hle
            exact ⟨hns, haw', by omega, by omega⟩
  | publishDone =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        exact ⟨hns, Classical.byContradiction haw⟩
  | pluginPark expectedSignal =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hst
      have hst' : s.status = .idle ∨ s.status = .paused := by
        cases hs : s.status with
        | idle => exact .inl rfl
        | paused => exact .inr rfl
        | running => exfalso; exact hst ⟨by rw [hs]; decide, by rw [hs]; decide⟩
        | stopped => exfalso; exact hst ⟨by rw [hs]; decide, by rw [hs]; decide⟩
      split at h
      · cases h
      · rename_i haw
        have haw' : s.pluginWait = .awake := Classical.byContradiction haw
        split at h
        · cases h
        · rename_i hsig
          have hsig' : expectedSignal = s.wakeSignal := Classical.byContradiction hsig
          split at h
          · cases h
          · rename_i hpend
            refine ⟨hst', haw', hsig', ?_⟩
            cases hc : rules.clearWakeBeforeCheck with
            | true => exact .inl rfl
            | false =>
              cases hp : s.pendingWake with
              | false => exact .inr rfl
              | true =>
                simp [hc, hp] at hpend
  | pluginObserveWake =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        have haw' : s.pluginWait = .awake := Classical.byContradiction haw
        split at h
        · cases h
        · rename_i hpend
          cases hp : s.pendingWake with
          | true => exact ⟨hns, haw', rfl⟩
          | false => simp [hp] at hpend
  | hostPark expectedPubSignal =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        have haw' : s.hostWait = .awake := Classical.byContradiction haw
        split at h
        · cases h
        · rename_i hsig
          have hsig' : expectedPubSignal = s.hostPublicationSignal := Classical.byContradiction hsig
          split at h
          · cases h
          · rename_i hpend
            cases hp : s.pendingHostPub with
            | false => exact ⟨hns, haw', hsig', rfl⟩
            | true => simp [hp] at hpend
  | hostObservePublication =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i haw
      have haw' : s.hostWait = .awake := Classical.byContradiction haw
      split at h
      · cases h
      · rename_i hpend
        cases hp : s.pendingHostPub with
        | true => exact ⟨haw', rfl⟩
        | false => simp [hp] at hpend
  | publishDeviceIoActive _ =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      split at h
      · cases h
      · rename_i haw
        exact ⟨hns, Classical.byContradiction haw⟩
  | publishDeviceCompletionDeadline _ =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hns
      exact hns

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .publishAdvance newCeiling stopCondition =>
    { s with
      ceiling := newCeiling
      stopCondition := stopCondition
      advanceSequence := s.advanceSequence + 2
      wakeSignal := s.wakeSignal + 1
      pluginWait := .awake
      pendingWake := true }
  | .publishReached newReached =>
    let newIdleWake :=
      match s.idleWake with
      | none => none
      | some w => if w < newReached then some newReached else some w
    { s with
      reached := newReached
      idleWake := newIdleWake
      status := .running
      publishGen := s.publishGen + 2
      hostPublicationSignal := s.hostPublicationSignal + 1
      hostWait := .awake
      pendingHostPub := true }
  | .publishReachedRetainingIdle newReached =>
    let keepIdle := s.status == .idle && s.reached == newReached
    let nextStatus := if keepIdle then .idle else .running
    let newIdleWake :=
      if keepIdle then
        s.idleWake
      else
        match s.idleWake with
        | none => none
        | some w => if w < newReached then some newReached else some w
    { s with
      reached := newReached
      idleWake := newIdleWake
      status := nextStatus
      publishGen := s.publishGen + 2
      hostPublicationSignal := s.hostPublicationSignal + 1
      hostWait := .awake
      pendingHostPub := true }
  | .publishIdle newReached wakeAt =>
    { s with
      reached := newReached
      idleWake := wakeAt
      status := .idle
      publishGen := s.publishGen + 2
      hostPublicationSignal := s.hostPublicationSignal + 1
      hostWait := .awake
      pendingHostPub := true }
  | .publishPause newReached =>
    { s with
      reached := newReached
      idleWake := some newReached
      status := .paused
      publishGen := s.publishGen + 2
      hostPublicationSignal := s.hostPublicationSignal + 1
      hostWait := .awake
      pendingHostPub := true }
  | .publishDone =>
    { s with
      status := .stopped
      publishGen := s.publishGen + 2
      hostPublicationSignal := s.hostPublicationSignal + 1
      pluginWait := .awake
      hostWait := .awake
      pendingHostPub := true }
  | .pluginPark expectedSignal =>
    if rules.clearWakeBeforeCheck then
      -- Buggy path: clears pendingWake before verifying no wake raced with parking.
      { s with
        pluginWait := .parked expectedSignal
        pendingWake := false }
    else
      { s with
        pluginWait := .parked expectedSignal }
  | .pluginObserveWake =>
    { s with
      status := .running
      pendingWake := false }
  | .hostPark expectedPubSignal =>
    { s with
      hostWait := .parked expectedPubSignal }
  | .hostObservePublication =>
    { s with
      pendingHostPub := false }
  | .publishDeviceIoActive active =>
    { s with
      deviceIoActive := active
      publishGen := s.publishGen + 2
      hostPublicationSignal := s.hostPublicationSignal + 1
      hostWait := .awake
      pendingHostPub := true }
  | .publishDeviceCompletionDeadline deadlineTick =>
    { s with
      deviceCompletionDeadlineTick := deadlineTick
      wakeSignal := s.wakeSignal + 1
      pluginWait := .awake
      pendingWake := true }

/-- Production transition function using race-free rules. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` for a given `Rules` policy. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `NodeSlot` rendezvous step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of a well-formed `NodeSlot` shared-memory rendezvous. -/
structure Inv (s : State) : Prop where
  /-- Plugin never advances past the host-published ceiling. -/
  reachedLeCeiling : s.reached ≤ s.ceiling
  /-- Any published idle-wake deadline is at or ahead of `reached`. -/
  idleWakeGeReached : ∀ w, s.idleWake = some w → s.reached ≤ w
  /-- Seqlock generation is always even outside active writes. -/
  publishGenEven : s.publishGen % 2 = 0
  /-- A parked plugin always holds the current `wakeSignal` and has no unconsumed wake. -/
  noLostPluginWake : ∀ exp, s.pluginWait = .parked exp → exp = s.wakeSignal ∧ s.pendingWake = false
  /-- A parked host always holds the current `hostPublicationSignal` and has no unconsumed publication. -/
  noLostHostWake : ∀ exp, s.hostWait = .parked exp → exp = s.hostPublicationSignal ∧ s.pendingHostPub = false
  /-- Once stopped, neither peer remains parked. -/
  stoppedAwake : s.status = .stopped → s.pluginWait = .awake ∧ s.hostWait = .awake

/-! ## Part 5: Safety and liveness theorems -/

/-- The initial boot-barrier state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  reachedLeCeiling := by decide
  idleWakeGeReached := by intro w hw; cases hw; exact Nat.le_refl 0
  publishGenEven := by decide
  noLostPluginWake := by intro exp h; cases h
  noLostHostWake := by intro exp h; cases h
  stoppedAwake := by intro h; cases h

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | publishAdvance newCeiling stopCondition =>
    rcases hallow with ⟨hns, hle⟩
    refine
      { reachedLeCeiling := hle
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := hinv.publishGenEven
        noLostPluginWake := by intro exp h; cases h
        noLostHostWake := hinv.noLostHostWake
        stoppedAwake := by intro h; exact absurd h hns }
  | publishReached newReached =>
    rcases hallow with ⟨_, haw, hge, hle⟩
    refine
      { reachedLeCeiling := hle
        idleWakeGeReached := by
          intro w hw
          dsimp only [applyWith] at hw ⊢
          cases hiw : s.idleWake with
          | none => rw [hiw] at hw; cases hw
          | some w0 =>
            rw [hiw] at hw
            by_cases hlt : w0 < newReached
            · simp only [hlt, ↓reduceIte, Option.some.injEq] at hw
              omega
            · simp only [hlt, ↓reduceIte, Option.some.injEq] at hw
              omega
        publishGenEven := by
          dsimp only [applyWith]
          have := hinv.publishGenEven
          omega
        noLostPluginWake := by
          intro exp h
          dsimp only [applyWith] at h
          rw [haw] at h
          cases h
        noLostHostWake := by intro exp h; cases h
        stoppedAwake := by intro h; cases h }
  | publishReachedRetainingIdle newReached =>
    rcases hallow with ⟨_, haw, hge, hle⟩
    refine
      { reachedLeCeiling := hle
        idleWakeGeReached := by
          intro w hw
          dsimp only [applyWith] at hw ⊢
          split at hw
          · rename_i hkeep
            simp only [Bool.and_eq_true, beq_iff_eq] at hkeep
            rw [← hkeep.2]
            exact hinv.idleWakeGeReached w hw
          · cases hiw : s.idleWake with
            | none => rw [hiw] at hw; cases hw
            | some w0 =>
              rw [hiw] at hw
              by_cases hlt : w0 < newReached
              · simp only [hlt, ↓reduceIte, Option.some.injEq] at hw
                omega
              · simp only [hlt, ↓reduceIte, Option.some.injEq] at hw
                omega
        publishGenEven := by
          dsimp only [applyWith]
          have := hinv.publishGenEven
          omega
        noLostPluginWake := by
          intro exp h
          dsimp only [applyWith] at h
          rw [haw] at h
          cases h
        noLostHostWake := by intro exp h; cases h
        stoppedAwake := by
          intro h
          dsimp only [applyWith] at h
          split at h <;> cases h }
  | publishIdle newReached wakeAt =>
    rcases hallow with ⟨_, haw, hge, hle, hwake⟩
    refine
      { reachedLeCeiling := hle
        idleWakeGeReached := hwake
        publishGenEven := by
          dsimp only [applyWith]
          have := hinv.publishGenEven
          omega
        noLostPluginWake := by
          intro exp h
          dsimp only [applyWith] at h
          rw [haw] at h
          cases h
        noLostHostWake := by intro exp h; cases h
        stoppedAwake := by intro h; cases h }
  | publishPause newReached =>
    rcases hallow with ⟨_, haw, hge, hle⟩
    refine
      { reachedLeCeiling := hle
        idleWakeGeReached := by intro w hw; cases hw; exact Nat.le_refl newReached
        publishGenEven := by
          dsimp only [applyWith]
          have := hinv.publishGenEven
          omega
        noLostPluginWake := by
          intro exp h
          dsimp only [applyWith] at h
          rw [haw] at h
          cases h
        noLostHostWake := by intro exp h; cases h
        stoppedAwake := by intro h; cases h }
  | publishDone =>
    rcases hallow with ⟨_, _⟩
    refine
      { reachedLeCeiling := hinv.reachedLeCeiling
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := by
          dsimp only [applyWith]
          have := hinv.publishGenEven
          omega
        noLostPluginWake := by intro exp h; cases h
        noLostHostWake := by intro exp h; cases h
        stoppedAwake := by intro _; exact ⟨rfl, rfl⟩ }
  | pluginPark expectedSignal =>
    rcases hallow with ⟨hst, _, hsig, hrule⟩
    have hpend : s.pendingWake = false := by
      rcases hrule with hfalse | hp
      · cases hfalse
      · exact hp
    refine
      { reachedLeCeiling := hinv.reachedLeCeiling
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := hinv.publishGenEven
        noLostPluginWake := by
          intro exp h
          dsimp only [applyWith] at h
          cases h
          exact ⟨hsig, hpend⟩
        noLostHostWake := hinv.noLostHostWake
        stoppedAwake := by
          intro h
          dsimp only [applyWith] at h
          rcases hst with hidle | hpaused
          · rw [hidle] at h; cases h
          · rw [hpaused] at h; cases h }
  | pluginObserveWake =>
    rcases hallow with ⟨_, haw, _⟩
    refine
      { reachedLeCeiling := hinv.reachedLeCeiling
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := hinv.publishGenEven
        noLostPluginWake := by
          intro exp h
          dsimp only [applyWith] at h
          rw [haw] at h
          cases h
        noLostHostWake := hinv.noLostHostWake
        stoppedAwake := by intro h; cases h }
  | hostPark expectedPubSignal =>
    rcases hallow with ⟨hns, _, hsig, hpend⟩
    refine
      { reachedLeCeiling := hinv.reachedLeCeiling
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := hinv.publishGenEven
        noLostPluginWake := hinv.noLostPluginWake
        noLostHostWake := by
          intro exp h
          dsimp only [applyWith] at h
          cases h
          exact ⟨hsig, hpend⟩
        stoppedAwake := by intro h; exact absurd h hns }
  | hostObservePublication =>
    rcases hallow with ⟨haw, _⟩
    refine
      { reachedLeCeiling := hinv.reachedLeCeiling
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := hinv.publishGenEven
        noLostPluginWake := hinv.noLostPluginWake
        noLostHostWake := by
          intro exp h
          dsimp only [applyWith] at h
          rw [haw] at h
          cases h
        stoppedAwake := hinv.stoppedAwake }
  | publishDeviceIoActive _ =>
    rcases hallow with ⟨hns, haw⟩
    refine
      { reachedLeCeiling := hinv.reachedLeCeiling
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := by
          dsimp only [applyWith]
          have := hinv.publishGenEven
          omega
        noLostPluginWake := by
          intro exp h
          dsimp only [applyWith] at h
          rw [haw] at h
          cases h
        noLostHostWake := by intro exp h; cases h
        stoppedAwake := by intro h; exact absurd h hns }
  | publishDeviceCompletionDeadline _ =>
    have hns : s.status ≠ .stopped := hallow
    refine
      { reachedLeCeiling := hinv.reachedLeCeiling
        idleWakeGeReached := hinv.idleWakeGeReached
        publishGenEven := hinv.publishGenEven
        noLostPluginWake := by intro exp h; cases h
        noLostHostWake := hinv.noLostHostWake
        stoppedAwake := by intro h; exact absurd h hns }

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Shmem.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Ceiling non-overrun: no reachable state ever has `reached > ceiling`. -/
theorem ceiling_non_overrun {s : State} (r : Star step State.init s) :
    s.reached ≤ s.ceiling :=
  (Inv.reach r).reachedLeCeiling

/-- Idle-status preservation: `publishReachedRetainingIdle` at the node's
current coordinate preserves `status = .idle` and its `idleWake` deadline. -/
theorem idle_status_preserved_on_retain (s : State) (hidle : s.status = .idle) :
    let next := apply s (.publishReachedRetainingIdle s.reached)
    next.status = .idle ∧ next.idleWake = s.idleWake := by
  have hbeq : (NodeStatus.idle == NodeStatus.idle) = true := rfl
  simp [apply, applyWith, hidle, hbeq]

/-- Lost-wakeup impossibility (plugin): whenever a host wake is pending, the
plugin is awake (never stuck parked in `FUTEX_WAIT`). -/
theorem no_lost_wakeup_plugin {s : State} (r : Star step State.init s)
    (hpending : s.pendingWake = true) : s.pluginWait = .awake := by
  have hinv := Inv.reach r
  cases hw : s.pluginWait with
  | awake => rfl
  | parked exp =>
    have hcontra := (hinv.noLostPluginWake exp hw).2
    rw [hpending] at hcontra
    cases hcontra

/-- Lost-wakeup impossibility (host): whenever a plugin publication is pending,
the host is awake (never stuck parked in `FUTEX_WAIT`). -/
theorem no_lost_wakeup_host {s : State} (r : Star step State.init s)
    (hpending : s.pendingHostPub = true) : s.hostWait = .awake := by
  have hinv := Inv.reach r
  cases hw : s.hostWait with
  | awake => rfl
  | parked exp =>
    have hcontra := (hinv.noLostHostWake exp hw).2
    rw [hpending] at hcontra
    cases hcontra

/-- Liveness: from any non-stopped reachable state (even with a parked plugin),
a host advance + wake observation reaches `status = .running` and `pluginWait = .awake`. -/
theorem can_reach_running_from_any_live {s : State} (hns : s.status ≠ .stopped) :
    CanReach step (fun t => t.status = .running ∧ t.pluginWait = .awake) s := by
  let s1 := apply s (.publishAdvance s.reached .ceiling)
  have h1 : step s s1 :=
    ⟨.publishAdvance s.reached .ceiling, ⟨hns, Nat.le_refl _⟩, rfl⟩
  let s2 := apply s1 .pluginObserveWake
  have h2 : step s1 s2 :=
    ⟨.pluginObserveWake, ⟨hns, rfl, rfl⟩, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨rfl, rfl⟩))

/-- Liveness: from any state, the rendezvous can cleanly reach `status = .stopped`. -/
theorem can_reach_stopped (s : State) :
    CanReach step (fun t => t.status = .stopped) s := by
  by_cases hs : s.status = .stopped
  · exact CanReach.now hs
  · let s1 := apply s (.publishAdvance s.reached .ceiling)
    have h1 : step s s1 :=
      ⟨.publishAdvance s.reached .ceiling, ⟨hs, Nat.le_refl _⟩, rfl⟩
    let s2 := apply s1 .publishDone
    have h2 : step s1 s2 :=
      ⟨.publishDone, ⟨hs, rfl⟩, rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.now rfl))

/-- Publishing `device_io_active` updates the shared-memory flag, preserves
`deviceCompletionDeadlineTick`, and wakes any parked host. -/
theorem publishDeviceIoActive_updates_flag_and_wakes_host (s : State) (active : Bool) :
    let next := apply s (.publishDeviceIoActive active)
    next.deviceIoActive = active ∧
      next.deviceCompletionDeadlineTick = s.deviceCompletionDeadlineTick ∧
      next.hostWait = .awake ∧
      next.pendingHostPub = true := by
  simp [apply, applyWith]

/-- Publishing `device_completion_deadline_tick` updates the shared-memory
deadline word, preserves `deviceIoActive`, and wakes any parked plugin. -/
theorem publishDeviceCompletionDeadline_updates_deadline_and_wakes_plugin
    (s : State) (deadlineTick : Nat) :
    let next := apply s (.publishDeviceCompletionDeadline deadlineTick)
    next.deviceCompletionDeadlineTick = deadlineTick ∧
      next.deviceIoActive = s.deviceIoActive ∧
      next.pluginWait = .awake ∧
      next.pendingWake = true := by
  simp [apply, applyWith]

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `clearWakeBeforeCheckRules`, clearing `pendingWake` before checking
slot state allows the plugin to park in `FUTEX_WAIT` even though the host
already published a higher ceiling (`reached < ceiling`) and incremented
`wakeSignal` — demonstrating a real lost wakeup. -/
theorem clearWakeBeforeCheck_loses_wakeup :
    ∃ s, Star (stepWith clearWakeBeforeCheckRules) State.init s ∧
      s.reached < s.ceiling ∧
      s.pluginWait = .parked s.wakeSignal ∧
      s.pendingWake = false := by
  let s1 := applyWith clearWakeBeforeCheckRules State.init (.publishAdvance 100 .ceiling)
  have h1 : stepWith clearWakeBeforeCheckRules State.init s1 :=
    ⟨.publishAdvance 100 .ceiling, ⟨by decide, by decide⟩, rfl⟩
  let s2 := applyWith clearWakeBeforeCheckRules s1 (.pluginPark 1)
  have h2 : stepWith clearWakeBeforeCheckRules s1 s2 :=
    ⟨.pluginPark 1, ⟨.inl rfl, rfl, rfl, .inl rfl⟩, rfl⟩
  exact ⟨s2, Star.head h1 (Star.single h2), by decide, rfl, rfl⟩

end Crucible.Protocol.Shmem
