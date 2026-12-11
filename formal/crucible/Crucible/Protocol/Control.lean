import Crucible.Core.Machine

/-!
# Host/plugin control-socket lifecycle (`ControlLifecycle`)

Formal 6-part model of `ControlLifecycle` matching
`crates/crucible/crucible-qemu-protocol/src/lifecycle.rs`:

1. **State & Rules**: all 8 `LifecycleState` values (`disconnected` through
   `quitSent`), `ControlTag`, `ControlDirection`, `SETUP_ACK_STATUS_READY = 0`,
   and `Rules` (with weakened `allowControlFrameDuringRun` knob).
2. **Events & Refusals**: all 7 `Event` variants (`connectUnixStreamSocketPair`,
   `pluginHello`, `hostHelloAck`, `hostSetup`, `pluginSetupAck`,
   `runViaSharedMemory`, `hostQuit`) and structured `Refusal` reasons matching
   `ControlLifecycleError` (`unexpectedEvent`, `nonReadySetupAck`,
   `controlFrameDuringRun`).
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: zero illegal control frames observed during
   the shared-memory run phase, and run-phase frames observed only in or after
   `runningViaSharedMemory`.
5. **Safety & Reachability Theorems**: `Inv.reach`,
   `control_frame_during_run_rejected`, `non_ready_setup_ack_rejected`,
   `quit_is_terminal`, `normal_lifecycle_reaches_quit`, and
   `can_reach_quit_from_any`.
6. **Weakened-Rules Counterexample**: `allowControlFrameDuringRun_corrupts_run_phase`
   proves that disabling `ControlFrameDuringRun` separation lets a `hostSetup`
   frame slip through during `runningViaSharedMemory`, violating `Inv`.
-/

namespace Crucible.Protocol.Control

open Crucible

/-! ## Part 1: State, tags, and rules -/

/-- `SetupAck.status` byte indicating successful setup (`SETUP_ACK_STATUS_READY = 0`). -/
def SETUP_ACK_STATUS_READY : Nat := 0

/-- Protocol lifecycle state for one host/plugin control socket (`ControlLifecycleState`). -/
inductive LifecycleState where
  /-- No per-node control socket has been connected yet. -/
  | disconnected
  /-- A connected Unix stream socket pair exists for this node. -/
  | connected
  /-- The plugin has sent `Hello`. -/
  | helloSent
  /-- The host has replied with `HelloAck`. -/
  | helloAcknowledged
  /-- The host has sent `Setup` with the shmem and wake descriptors. -/
  | setupSent
  /-- The plugin has replied with `SetupAck(status = 0)`. -/
  | setupAcknowledged
  /-- Runtime synchronization is flowing through shared memory, not control frames. -/
  | runningViaSharedMemory
  /-- The host has sent `Quit` to end the run (terminal). -/
  | quitSent
  deriving DecidableEq, Repr, BEq

/-- Control frame tag (`ControlTag`). -/
inductive ControlTag where
  | hello
  | helloAck
  | setup
  | setupAck
  | quit
  deriving DecidableEq, Repr, BEq

/-- Control frame direction (`ControlDirection`). -/
inductive ControlDirection where
  | pluginToHost
  | hostToPlugin
  deriving DecidableEq, Repr, BEq

/-- Wire direction registered for each `ControlTag`. -/
def ControlTag.direction : ControlTag → ControlDirection
  | .hello => .pluginToHost
  | .helloAck => .hostToPlugin
  | .setup => .hostToPlugin
  | .setupAck => .pluginToHost
  | .quit => .hostToPlugin

/-- Policy knobs for the control lifecycle validator. Default rules reject any
non-`Quit` control frame during `runningViaSharedMemory`;
`allowControlFrameDuringRun` disables that separation. -/
structure Rules where
  /-- Reject non-`Quit` control frames while in `runningViaSharedMemory`. -/
  rejectControlFramesDuringRun : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that permits non-`Quit` control frames during run. -/
def allowControlFrameDuringRun : Rules := { rejectControlFramesDuringRun := false }

/-- Tracked state of one `ControlLifecycle` validator. -/
structure State where
  /-- Current lifecycle state. -/
  lifecycle : LifecycleState
  /-- Count of shared-memory run ticks observed. -/
  runPhaseTicks : Nat
  /-- Count of illegal non-`Quit` control frames accepted during run (must stay 0). -/
  illegalRunFrames : Nat
  deriving DecidableEq, Repr

/-- Initial disconnected control lifecycle (`ControlLifecycle::new`). -/
def State.init : State where
  lifecycle := .disconnected
  runPhaseTicks := 0
  illegalRunFrames := 0

/-- Restored hot-fork child lifecycle (`ControlLifecycleStream::restored_run_via_shared_memory`). -/
def State.restoredRun : State where
  lifecycle := .runningViaSharedMemory
  runPhaseTicks := 0
  illegalRunFrames := 0

/-! ## Part 2: Events and refusals -/

/-- Lifecycle events matching `ControlLifecycleEvent`. -/
inductive Event where
  /-- Host connected an `AF_UNIX`/`SOCK_STREAM` socket pair. -/
  | connectUnixStreamSocketPair
  /-- Plugin sent `Hello`. -/
  | pluginHello
  /-- Host sent `HelloAck`. -/
  | hostHelloAck
  /-- Host sent `Setup` with shmem and wake descriptors. -/
  | hostSetup
  /-- Plugin sent `SetupAck { status }`. -/
  | pluginSetupAck (status : Nat)
  /-- Node performed runtime synchronization via shared memory. -/
  | runViaSharedMemory
  /-- Host sent `Quit`. -/
  | hostQuit
  deriving DecidableEq, Repr

/-- Control frame tag carried by an event, when it is a control frame. -/
def Event.controlTag : Event → Option ControlTag
  | .connectUnixStreamSocketPair => none
  | .pluginHello => some .hello
  | .hostHelloAck => some .helloAck
  | .hostSetup => some .setup
  | .pluginSetupAck _ => some .setupAck
  | .runViaSharedMemory => none
  | .hostQuit => some .quit

/-- Canonical normal 7-step lifecycle (`NORMAL_CONTROL_LIFECYCLE`). -/
def normalControlLifecycle : List Event :=
  [.connectUnixStreamSocketPair,
   .pluginHello,
   .hostHelloAck,
   .hostSetup,
   .pluginSetupAck SETUP_ACK_STATUS_READY,
   .runViaSharedMemory,
   .hostQuit]

/-- Typed refusals matching `ControlLifecycleError`. -/
inductive Refusal where
  /-- Event was observed out of lifecycle order. -/
  | unexpectedEvent (state : LifecycleState)
  /-- Nonzero `SetupAck.status` tried to enter the run lifecycle. -/
  | nonReadySetupAck (status : Nat)
  /-- A non-`Quit` control frame was observed during `runningViaSharedMemory`. -/
  | controlFrameDuringRun (tag : ControlTag) (direction : ControlDirection)
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate matching `next_lifecycle_state`, parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) (e : Event) : Prop :=
  match s.lifecycle, e with
  | .disconnected, .connectUnixStreamSocketPair => True
  | .connected, .pluginHello => True
  | .helloSent, .hostHelloAck => True
  | .helloAcknowledged, .hostSetup => True
  | .setupSent, .pluginSetupAck status => status = SETUP_ACK_STATUS_READY
  | .setupAcknowledged, .runViaSharedMemory => True
  | .runningViaSharedMemory, .runViaSharedMemory => True
  | .runningViaSharedMemory, .hostQuit => True
  | .runningViaSharedMemory, other =>
    rules.rejectControlFramesDuringRun = false ∧ other.controlTag.isSome = true
  | _, _ => False

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check matching `next_lifecycle_state`. -/
def checkWith (rules : Rules) (s : State) (e : Event) : Except Refusal Unit :=
  if s.lifecycle = .runningViaSharedMemory then
    match e with
    | .runViaSharedMemory => .ok ()
    | .hostQuit => .ok ()
    | other =>
      match other.controlTag with
      | some tag =>
        if rules.rejectControlFramesDuringRun then
          .error (.controlFrameDuringRun tag tag.direction)
        else
          .ok ()
      | none => .error (.unexpectedEvent s.lifecycle)
  else
    match s.lifecycle, e with
    | .disconnected, .connectUnixStreamSocketPair => .ok ()
    | .connected, .pluginHello => .ok ()
    | .helloSent, .hostHelloAck => .ok ()
    | .helloAcknowledged, .hostSetup => .ok ()
    | .setupSent, .pluginSetupAck status =>
      if status = SETUP_ACK_STATUS_READY then .ok ()
      else .error (.nonReadySetupAck status)
    | .setupAcknowledged, .runViaSharedMemory => .ok ()
    | st, _ => .error (.unexpectedEvent st)

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases hs : s.lifecycle <;> cases e <;> simp [checkWith, AllowedWith, Event.controlTag, hs] at h ⊢
  · exact h
  all_goals
    cases hrule : rules.rejectControlFramesDuringRun with
    | false => exact rfl
    | true => simp [hrule] at h

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) (e : Event) : State :=
  match s.lifecycle, e with
  | .disconnected, .connectUnixStreamSocketPair => { s with lifecycle := .connected }
  | .connected, .pluginHello => { s with lifecycle := .helloSent }
  | .helloSent, .hostHelloAck => { s with lifecycle := .helloAcknowledged }
  | .helloAcknowledged, .hostSetup => { s with lifecycle := .setupSent }
  | .setupSent, .pluginSetupAck _ => { s with lifecycle := .setupAcknowledged }
  | .setupAcknowledged, .runViaSharedMemory =>
    { s with lifecycle := .runningViaSharedMemory, runPhaseTicks := s.runPhaseTicks + 1 }
  | .runningViaSharedMemory, .runViaSharedMemory =>
    { s with runPhaseTicks := s.runPhaseTicks + 1 }
  | .runningViaSharedMemory, .hostQuit =>
    { s with lifecycle := .quitSent }
  | .runningViaSharedMemory, other =>
    if other.controlTag.isSome then
      { s with illegalRunFrames := s.illegalRunFrames + 1 }
    else
      s
  | _, _ => s

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `ControlLifecycle` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant enforcing run-phase control-frame separation. -/
structure Inv (s : State) : Prop where
  /-- Zero non-`Quit` control frames were ever accepted during `runningViaSharedMemory`. -/
  noIllegalRunFrames : s.illegalRunFrames = 0
  /-- Run-phase ticks are positive only once `runningViaSharedMemory` has been entered. -/
  runTicksOnlyInOrAfterRun :
    s.runPhaseTicks > 0 → s.lifecycle = .runningViaSharedMemory ∨ s.lifecycle = .quitSent

/-! ## Part 5: Safety and reachability theorems -/

/-- The initial disconnected state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  noIllegalRunFrames := rfl
  runTicksOnlyInOrAfterRun := by intro h; simp [State.init] at h

/-- A restored hot-fork child state satisfies `Inv`. -/
theorem Inv.restoredRun : Inv State.restoredRun where
  noIllegalRunFrames := rfl
  runTicksOnlyInOrAfterRun := by intro h; simp [State.restoredRun] at h

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases hs : s.lifecycle <;> cases e <;>
    simp [AllowedWith, applyWith, hs] at hallow ⊢
  all_goals
    refine ⟨hinv.noIllegalRunFrames, ?_⟩
    intro ht
  · have hcontra := hinv.runTicksOnlyInOrAfterRun ht
    rw [hs] at hcontra; rcases hcontra with h | h <;> cases h
  · have hcontra := hinv.runTicksOnlyInOrAfterRun ht
    rw [hs] at hcontra; rcases hcontra with h | h <;> cases h
  · have hcontra := hinv.runTicksOnlyInOrAfterRun ht
    rw [hs] at hcontra; rcases hcontra with h | h <;> cases h
  · have hcontra := hinv.runTicksOnlyInOrAfterRun ht
    rw [hs] at hcontra; rcases hcontra with h | h <;> cases h
  · have hcontra := hinv.runTicksOnlyInOrAfterRun ht
    rw [hs] at hcontra; rcases hcontra with h | h <;> cases h
  · exact .inl rfl
  · exact .inl rfl
  · exact .inr rfl

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Control.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Every non-`Quit` control frame is rejected with `controlFrameDuringRun`
while in `runningViaSharedMemory`. -/
theorem control_frame_during_run_rejected (s : State) (hrun : s.lifecycle = .runningViaSharedMemory)
    (e : Event) (tag : ControlTag) (htag : e.controlTag = some tag) (hne : tag ≠ .quit) :
    machine.check s e = .error (.controlFrameDuringRun tag tag.direction) := by
  cases e <;> simp [Event.controlTag] at htag
  all_goals
    subst htag
    simp [machine, machineWith, checkWith, hrun, Event.controlTag] at hne ⊢

/-- A nonzero `SetupAck.status` in `setupSent` is rejected with `nonReadySetupAck`. -/
theorem non_ready_setup_ack_rejected (s : State) (hsetup : s.lifecycle = .setupSent)
    (status : Nat) (hnonzero : status ≠ SETUP_ACK_STATUS_READY) :
    machine.check s (.pluginSetupAck status) = .error (.nonReadySetupAck status) := by
  simp [machine, machineWith, checkWith, hsetup, hnonzero]

/-- `quitSent` is strictly terminal: no event is allowed after `Quit`. -/
theorem quit_is_terminal (s : State) (hquit : s.lifecycle = .quitSent) (e : Event) :
    ¬ Allowed s e := by
  cases e <;> simp [Allowed, AllowedWith, hquit]

/-- From any lifecycle state, `quitSent` is reachable via valid transitions. -/
theorem can_reach_quit_from_any (s : State) :
    CanReach step (fun t => t.lifecycle = .quitSent) s := by
  cases hs : s.lifecycle with
  | quitSent => exact CanReach.now hs
  | runningViaSharedMemory =>
    let s1 := apply s .hostQuit
    have h1 : step s s1 := ⟨.hostQuit, by simp [machine, machineWith, AllowedWith, hs], rfl⟩
    exact CanReach.after h1 (CanReach.now (by simp [s1, apply, applyWith, hs]))
  | setupAcknowledged =>
    let s1 := apply s .runViaSharedMemory
    let s2 := apply s1 .hostQuit
    have h1 : step s s1 := ⟨.runViaSharedMemory, by simp [machine, machineWith, AllowedWith, hs], rfl⟩
    have h2 : step s1 s2 := ⟨.hostQuit, by simp [s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.now (by simp [s2, s1, apply, applyWith, hs])))
  | setupSent =>
    let s1 := apply s (.pluginSetupAck SETUP_ACK_STATUS_READY)
    let s2 := apply s1 .runViaSharedMemory
    let s3 := apply s2 .hostQuit
    have h1 : step s s1 := ⟨.pluginSetupAck SETUP_ACK_STATUS_READY, by simp [machine, machineWith, AllowedWith, hs], rfl⟩
    have h2 : step s1 s2 := ⟨.runViaSharedMemory, by simp [s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h3 : step s2 s3 := ⟨.hostQuit, by simp [s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3 (CanReach.now (by simp [s3, s2, s1, apply, applyWith, hs]))))
  | helloAcknowledged =>
    let s1 := apply s .hostSetup
    let s2 := apply s1 (.pluginSetupAck SETUP_ACK_STATUS_READY)
    let s3 := apply s2 .runViaSharedMemory
    let s4 := apply s3 .hostQuit
    have h1 : step s s1 := ⟨.hostSetup, by simp [machine, machineWith, AllowedWith, hs], rfl⟩
    have h2 : step s1 s2 := ⟨.pluginSetupAck SETUP_ACK_STATUS_READY, by simp [s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h3 : step s2 s3 := ⟨.runViaSharedMemory, by simp [s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h4 : step s3 s4 := ⟨.hostQuit, by simp [s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3 (CanReach.after h4 (CanReach.now (by simp [s4, s3, s2, s1, apply, applyWith, hs])))))
  | helloSent =>
    let s1 := apply s .hostHelloAck
    let s2 := apply s1 .hostSetup
    let s3 := apply s2 (.pluginSetupAck SETUP_ACK_STATUS_READY)
    let s4 := apply s3 .runViaSharedMemory
    let s5 := apply s4 .hostQuit
    have h1 : step s s1 := ⟨.hostHelloAck, by simp [machine, machineWith, AllowedWith, hs], rfl⟩
    have h2 : step s1 s2 := ⟨.hostSetup, by simp [s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h3 : step s2 s3 := ⟨.pluginSetupAck SETUP_ACK_STATUS_READY, by simp [s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h4 : step s3 s4 := ⟨.runViaSharedMemory, by simp [s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h5 : step s4 s5 := ⟨.hostQuit, by simp [s4, s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3 (CanReach.after h4 (CanReach.after h5 (CanReach.now (by simp [s5, s4, s3, s2, s1, apply, applyWith, hs]))))))
  | connected =>
    let s1 := apply s .pluginHello
    let s2 := apply s1 .hostHelloAck
    let s3 := apply s2 .hostSetup
    let s4 := apply s3 (.pluginSetupAck SETUP_ACK_STATUS_READY)
    let s5 := apply s4 .runViaSharedMemory
    let s6 := apply s5 .hostQuit
    have h1 : step s s1 := ⟨.pluginHello, by simp [machine, machineWith, AllowedWith, hs], rfl⟩
    have h2 : step s1 s2 := ⟨.hostHelloAck, by simp [s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h3 : step s2 s3 := ⟨.hostSetup, by simp [s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h4 : step s3 s4 := ⟨.pluginSetupAck SETUP_ACK_STATUS_READY, by simp [s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h5 : step s4 s5 := ⟨.runViaSharedMemory, by simp [s4, s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h6 : step s5 s6 := ⟨.hostQuit, by simp [s5, s4, s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3 (CanReach.after h4 (CanReach.after h5 (CanReach.after h6 (CanReach.now (by simp [s6, s5, s4, s3, s2, s1, apply, applyWith, hs])))))))
  | disconnected =>
    let s1 := apply s .connectUnixStreamSocketPair
    let s2 := apply s1 .pluginHello
    let s3 := apply s2 .hostHelloAck
    let s4 := apply s3 .hostSetup
    let s5 := apply s4 (.pluginSetupAck SETUP_ACK_STATUS_READY)
    let s6 := apply s5 .runViaSharedMemory
    let s7 := apply s6 .hostQuit
    have h1 : step s s1 := ⟨.connectUnixStreamSocketPair, by simp [machine, machineWith, AllowedWith, hs], rfl⟩
    have h2 : step s1 s2 := ⟨.pluginHello, by simp [s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h3 : step s2 s3 := ⟨.hostHelloAck, by simp [s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h4 : step s3 s4 := ⟨.hostSetup, by simp [s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h5 : step s4 s5 := ⟨.pluginSetupAck SETUP_ACK_STATUS_READY, by simp [s4, s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h6 : step s5 s6 := ⟨.runViaSharedMemory, by simp [s5, s4, s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    have h7 : step s6 s7 := ⟨.hostQuit, by simp [s6, s5, s4, s3, s2, s1, apply, applyWith, machine, machineWith, AllowedWith, hs], rfl⟩
    exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3 (CanReach.after h4 (CanReach.after h5 (CanReach.after h6 (CanReach.after h7 (CanReach.now (by simp [s7, s6, s5, s4, s3, s2, s1, apply, applyWith, hs]))))))))

/-- Replaying `normalControlLifecycle` from `State.init` succeeds cleanly and reaches `quitSent`. -/
theorem normal_lifecycle_reaches_quit :
    (machine.replayStrict 0 State.init normalControlLifecycle).toOption.map (·.lifecycle) = some .quitSent := by
  decide

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `allowControlFrameDuringRun`, sending a `hostSetup` control frame
while in `runningViaSharedMemory` is accepted and corrupts `illegalRunFrames`,
violating `Inv`. -/
theorem allowControlFrameDuringRun_corrupts_run_phase :
    ∃ s, Star (stepWith allowControlFrameDuringRun) State.restoredRun s ∧ ¬ Inv s := by
  let s1 := applyWith allowControlFrameDuringRun State.restoredRun .hostSetup
  have h1 : stepWith allowControlFrameDuringRun State.restoredRun s1 :=
    ⟨.hostSetup, ⟨rfl, rfl⟩, rfl⟩
  refine ⟨s1, Star.single h1, ?_⟩
  intro hinv
  have hzero := hinv.noIllegalRunFrames
  simp [s1, applyWith, State.restoredRun, Event.controlTag] at hzero

end Crucible.Protocol.Control
