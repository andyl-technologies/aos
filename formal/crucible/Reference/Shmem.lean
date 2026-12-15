import Crucible.Protocol.Control
import Crucible.Protocol.Shmem
import Crucible.Protocol.SpscRing
import Crucible.Vm.RrBoundary
import Reference.Json
import Reference.Protocol
import Reference.RrBoundary
import Reference.Run

/-!
# Reference commands and `"shmem-rr"` oracle backend

Provides:
* Vector command `"shmem"` replaying `Crucible.Protocol.Shmem` events.
* Vector command `"spsc-ring"` replaying `Crucible.Protocol.SpscRing` events.
* Vector command `"control-lifecycle"` replaying `Crucible.Protocol.Control` events.
* Stateful `OracleModel` (`"shmem-rr"`, required channel `shmem_rr`) combining
  `Shmem`, `SpscRing`, `Control`, and `RrBoundary` for live verification over
  both abstract `"op"` records and live `FormalTraceEvent` JSON records with
  `"kind": "shmem_..."` / `"rr_boundary_..."` / `"crucible_sim_rr_control_boundary"`.
-/

open Lean

namespace Reference.Shmem

/-! ## `Crucible.Protocol.Shmem` codecs and vector command -/

private def nodeStatusName : Crucible.Protocol.Shmem.NodeStatus → String
  | .running => "running"
  | .idle => "idle"
  | .paused => "paused"
  | .stopped => "stopped"

private def stopConditionName : Crucible.Protocol.Shmem.AdvanceStopCondition → String
  | .ceiling => "ceiling"
  | .nextAuthenticatedIdle => "next_authenticated_idle"

private def parseStopCondition : String → Except String Crucible.Protocol.Shmem.AdvanceStopCondition
  | "ceiling" => .ok .ceiling
  | "next_authenticated_idle" => .ok .nextAuthenticatedIdle
  | other => .error s!"unknown stop_condition '{other}'"

private def waitStateJson : Crucible.Protocol.Shmem.WaitState → Json
  | .awake => Json.mkObj [("state", Json.str "awake")]
  | .parked exp => Json.mkObj [("state", Json.str "parked"), ("expected_signal", Json.num exp)]

private def shmemRefusalName : Crucible.Protocol.Shmem.Refusal → String
  | .ceilingBeforeReached => "ceiling_before_reached"
  | .reachedRegression => "reached_regression"
  | .advancePastCeiling => "advance_past_ceiling"
  | .idleWakeBeforeReached => "idle_wake_before_reached"
  | .nodeStopped => "node_stopped"
  | .pluginNotParkable => "plugin_not_parkable"
  | .signalChanged => "signal_changed"
  | .pendingSignalExists => "pending_signal_exists"
  | .noPendingSignal => "no_pending_signal"
  | .peerParked => "peer_parked"

private def parseShmemEvent (j : Json) : Except String Crucible.Protocol.Shmem.Event := do
  let op ← field String j "op"
  match op with
  | "publish_advance" =>
    let newCeiling ← field Nat j "ceiling"
    let sc ← parseStopCondition (fieldOr String j "stop_condition" "ceiling")
    return .publishAdvance newCeiling sc
  | "publish_reached" =>
    let r ← field Nat j "reached"
    return .publishReached r
  | "publish_reached_retaining_idle" =>
    let r ← field Nat j "reached"
    return .publishReachedRetainingIdle r
  | "publish_idle" =>
    let r ← field Nat j "reached"
    let wake := fieldOpt Nat j "idle_wake"
    return .publishIdle r wake
  | "publish_pause" =>
    let r ← field Nat j "reached"
    return .publishPause r
  | "publish_done" => return .publishDone
  | "plugin_park" =>
    let exp ← field Nat j "expected_signal"
    return .pluginPark exp
  | "plugin_observe_wake" => return .pluginObserveWake
  | "host_park" =>
    let exp ← field Nat j "expected_signal"
    return .hostPark exp
  | "host_observe_publication" => return .hostObservePublication
  | other => .error s!"unknown shmem event op '{other}'"

private def shmemStateJson (s : Crucible.Protocol.Shmem.State) : Json :=
  Json.mkObj
    [("ceiling", Json.num s.ceiling),
     ("reached", Json.num s.reached),
     ("idle_wake", optJson (fun (n : Nat) => Json.num n) s.idleWake),
     ("status", Json.str (nodeStatusName s.status)),
     ("stop_condition", Json.str (stopConditionName s.stopCondition)),
     ("wake_signal", Json.num s.wakeSignal),
     ("host_publication_signal", Json.num s.hostPublicationSignal),
     ("publish_gen", Json.num s.publishGen),
     ("advance_sequence", Json.num s.advanceSequence),
     ("plugin_wait", waitStateJson s.pluginWait),
     ("host_wait", waitStateJson s.hostWait),
     ("pending_wake", Json.bool s.pendingWake),
     ("pending_host_pub", Json.bool s.pendingHostPub)]

private def parseShmemRules (j : Json) : Crucible.Protocol.Shmem.Rules :=
  { clearWakeBeforeCheck := fieldOr Bool j "clear_wake_before_check" false }

private def shmemVerdictJson : Option Crucible.Protocol.Shmem.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (shmemRefusalName r))]

/-- Vector command runner for `"shmem"`. -/
def runShmem (input : Json) : Except String Json := do
  let rules := parseShmemRules input
  let events ← (items input "steps").mapM parseShmemEvent
  let m := Crucible.Protocol.Shmem.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.Protocol.Shmem.State.init events
  return Json.mkObj
    [("steps", listJson shmemVerdictJson verdicts),
     ("state", shmemStateJson finalState)]

/-! ## `Crucible.Protocol.SpscRing` codecs and vector command -/

private def ringRefusalName : Crucible.Protocol.SpscRing.Refusal → String
  | .invalidCapacity => "invalid_capacity"
  | .producerBarrierHeld => "producer_barrier_held"
  | .consumerBarrierHeld => "consumer_barrier_held"
  | .queueFull => "queue_full"
  | .queueEmpty => "queue_empty"

private def parseRingEvent (j : Json) : Except String Crucible.Protocol.SpscRing.Event := do
  let op ← field String j "op"
  match op with
  | "enqueue" =>
    let v ← field Nat j "value"
    return .enqueue v
  | "dequeue" => return .dequeue
  | "hold_producer" => return .holdProducer
  | "release_producer" => return .releaseProducer
  | "hold_consumer" => return .holdConsumer
  | "release_consumer" => return .releaseConsumer
  | other => .error s!"unknown spsc-ring event op '{other}'"

private def ringStateJson (s : Crucible.Protocol.SpscRing.State) : Json :=
  Json.mkObj
    [("capacity", Json.num s.capacity),
     ("head", Json.num s.head),
     ("tail", Json.num s.tail),
     ("live_len", Json.num s.liveLen),
     ("producer_held", Json.bool s.producerHeld),
     ("consumer_held", Json.bool s.consumerHeld),
     ("pushed", listJson (fun (n : Nat) => Json.num n) s.pushed),
     ("popped", listJson (fun (n : Nat) => Json.num n) s.popped),
     ("fifo_matches", Json.bool (s.popped == s.pushed.take s.head))]

private def parseRingRules (j : Json) : Crucible.Protocol.SpscRing.Rules :=
  { checkCapacity := fieldOr Bool j "check_capacity" true }

private def ringVerdictJson : Option Crucible.Protocol.SpscRing.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (ringRefusalName r))]

/-- Vector command runner for `"spsc-ring"`. -/
def runSpscRing (input : Json) : Except String Json := do
  let cap := fieldOr Nat input "capacity" 4
  let rules := parseRingRules input
  let events ← (items input "steps").mapM parseRingEvent
  let m := Crucible.Protocol.SpscRing.machineWith rules
  let (verdicts, finalState) := m.replay (Crucible.Protocol.SpscRing.State.init cap) events
  return Json.mkObj
    [("steps", listJson ringVerdictJson verdicts),
     ("state", ringStateJson finalState)]

/-! ## `Crucible.Protocol.Control` codecs and vector command -/

private def lifecycleStateName : Crucible.Protocol.Control.LifecycleState → String
  | .disconnected => "disconnected"
  | .connected => "connected"
  | .helloSent => "hello_sent"
  | .helloAcknowledged => "hello_acknowledged"
  | .setupSent => "setup_sent"
  | .setupAcknowledged => "setup_acknowledged"
  | .runningViaSharedMemory => "running_via_shared_memory"
  | .quitSent => "quit_sent"

private def controlRefusalName : Crucible.Protocol.Control.Refusal → String
  | .unexpectedEvent _ => "unexpected_event"
  | .nonReadySetupAck _ => "non_ready_setup_ack"
  | .controlFrameDuringRun _ _ => "control_frame_during_run"

private def parseControlEventName (name : String) (status : Nat) :
    Except String Crucible.Protocol.Control.Event :=
  match name with
  | "connect" | "connect_unix_stream_socket_pair" => .ok .connectUnixStreamSocketPair
  | "hello" | "plugin_hello" => .ok .pluginHello
  | "hello_ack" | "host_hello_ack" => .ok .hostHelloAck
  | "setup" | "host_setup" => .ok .hostSetup
  | "setup_ack" | "plugin_setup_ack" => .ok (.pluginSetupAck status)
  | "run_via_shmem" | "run_via_shared_memory" => .ok .runViaSharedMemory
  | "quit" | "host_quit" => .ok .hostQuit
  | other => .error s!"unknown control lifecycle event '{other}'"

private def parseControlEvent (j : Json) : Except String Crucible.Protocol.Control.Event := do
  let op ← field String j "op"
  let status := fieldOr Nat j "status" 0
  parseControlEventName op status

private def controlStateJson (s : Crucible.Protocol.Control.State) : Json :=
  Json.mkObj
    [("lifecycle", Json.str (lifecycleStateName s.lifecycle)),
     ("run_phase_ticks", Json.num s.runPhaseTicks),
     ("illegal_run_frames", Json.num s.illegalRunFrames)]

private def parseControlRules (j : Json) : Crucible.Protocol.Control.Rules :=
  { rejectControlFramesDuringRun := fieldOr Bool j "reject_control_frames_during_run" true }

private def controlVerdictJson : Option Crucible.Protocol.Control.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (controlRefusalName r))]

/-- Vector command runner for `"control-lifecycle"`. -/
def runControl (input : Json) : Except String Json := do
  let restored := flag input "restored_run"
  let rules := parseControlRules input
  let events ← (items input "steps").mapM parseControlEvent
  let initState :=
    if restored then Crucible.Protocol.Control.State.restoredRun
    else Crucible.Protocol.Control.State.init
  let m := Crucible.Protocol.Control.machineWith rules
  let (verdicts, finalState) := m.replay initState events
  return Json.mkObj
    [("steps", listJson controlVerdictJson verdicts),
     ("state", controlStateJson finalState)]

/-- Vector commands exported by `Reference.Shmem`. -/
def commands : List Reference.Command :=
  [("shmem", runShmem),
   ("spsc-ring", runSpscRing),
   ("control-lifecycle", runControl)]

/-! ## Composite live `"shmem-rr"` `OracleModel` -/

/-- Composite session state for `"shmem-rr"` live verification. -/
private structure ShmemRrState where
  shmemRules : Crucible.Protocol.Shmem.Rules
  ringRules : Crucible.Protocol.SpscRing.Rules
  controlRules : Crucible.Protocol.Control.Rules
  rrRules : Crucible.Vm.RrBoundary.Rules
  shmem : Crucible.Protocol.Shmem.State
  ring : Crucible.Protocol.SpscRing.State
  control : Crucible.Protocol.Control.State
  rr : Crucible.Vm.RrBoundary.State

private def ShmemRrState.init (cfg : Json) : ShmemRrState :=
  let cap := fieldOr Nat cfg "ring_capacity" (fieldOr Nat cfg "capacity" 64)
  { shmemRules := parseShmemRules cfg
    ringRules := parseRingRules cfg
    controlRules := parseControlRules cfg
    rrRules := Reference.RrBoundary.parseRules cfg
    shmem := Crucible.Protocol.Shmem.State.init
    ring := Crucible.Protocol.SpscRing.State.init cap
    control :=
      if flag cfg "restored_run" then Crucible.Protocol.Control.State.restoredRun
      else Crucible.Protocol.Control.State.init
    rr := Crucible.Vm.RrBoundary.State.init }

private def ShmemRrState.toJson (s : ShmemRrState) : Json :=
  Json.mkObj
    [("shmem", shmemStateJson s.shmem),
     ("ring", ringStateJson s.ring),
     ("control", controlStateJson s.control),
     ("rr_boundary", Reference.RrBoundary.stateJson s.rr)]

private def parseNodeStatus? : String → Option Crucible.Protocol.Shmem.NodeStatus
  | "running" => some .running
  | "idle" => some .idle
  | "paused" => some .paused
  | "stopped" | "done" => some .stopped
  | _ => none

private def parseLifecycleStateName? : String → Option Crucible.Protocol.Control.LifecycleState
  | "disconnected" | "Disconnected" => some .disconnected
  | "connected" | "Connected" => some .connected
  | "hello_sent" | "HelloSent" => some .helloSent
  | "hello_acknowledged" | "HelloAcknowledged" => some .helloAcknowledged
  | "setup_sent" | "SetupSent" => some .setupSent
  | "setup_acknowledged" | "SetupAcknowledged" => some .setupAcknowledged
  | "running_via_shared_memory" | "RunningViaSharedMemory" => some .runningViaSharedMemory
  | "quit_sent" | "QuitSent" => some .quitSent
  | _ => none

/-- Steps one live `FormalTraceEvent` (`"kind": "shmem_..."` / `"control_lifecycle_transition"` /
`"rr_boundary_..."` / `"crucible_sim_rr_control_boundary"`) against `ShmemRrState`. -/
private def stepLiveShmemRr (s : ShmemRrState) (ev : Json) :
    Except String (Bool × Option String × ShmemRrState) := do
  let kind ← field String ev "kind"
  let shmemM := Crucible.Protocol.Shmem.machineWith s.shmemRules
  let ringM := Crucible.Protocol.SpscRing.machineWith s.ringRules
  let ctrlM := Crucible.Protocol.Control.machineWith s.controlRules
  match kind with
  | "shmem_slot_snapshot" =>
    let ceiling ← field Nat ev "ceiling_ticks"
    let reached ← field Nat ev "reached_ticks"
    let wakeSig ← field Nat ev "wake_signal"
    let hostPubSig ← field Nat ev "host_publication_signal"
    let statusStr ← field String ev "status"
    let some status := parseNodeStatus? statusStr
      | return (false, some "invalid_status", s)
    if reached > ceiling then
      return (false, some "advance_past_ceiling", s)
    if reached < s.shmem.reached then
      return (false, some "reached_regression", s)
    if wakeSig < s.shmem.wakeSignal || hostPubSig < s.shmem.hostPublicationSignal then
      return (false, some "signal_regression", s)
    let shAfterCeiling :=
      if ceiling != s.shmem.ceiling then
        match shmemM.attempt s.shmem (.publishAdvance ceiling .ceiling) with
        | (none, nextSh) => { nextSh with pendingWake := false }
        | (some _, _) => s.shmem
      else
        s.shmem
    let nextSh :=
      { shAfterCeiling with
        ceiling := ceiling
        reached := reached
        status := status
        wakeSignal := wakeSig
        hostPublicationSignal := hostPubSig
        publishGen := shAfterCeiling.publishGen + 2 }
    return (true, none, { s with shmem := nextSh })
  | "control_lifecycle_transition" =>
    let fromStr ← field String ev "from_state"
    let toStr ← field String ev "to_state"
    let frameKind ← field String ev "frame_kind"
    let status := fieldOr Nat ev "status" 0
    let some fromSt := parseLifecycleStateName? fromStr
      | return (false, some "invalid_lifecycle_state", s)
    let some toSt := parseLifecycleStateName? toStr
      | return (false, some "invalid_lifecycle_state", s)
    let ctrlEv ← parseControlEventName frameKind status
    let baseCtrl :=
      if s.control.lifecycle == .disconnected && fromSt == .runningViaSharedMemory then
        Crucible.Protocol.Control.State.restoredRun
      else
        s.control
    if baseCtrl.lifecycle != fromSt then
      return (false, some "lifecycle_state_mismatch", s)
    match ctrlM.attempt baseCtrl ctrlEv with
    | (none, nextC) =>
      if nextC.lifecycle != toSt then
        return (false, some "lifecycle_state_mismatch", s)
      else
        return (true, none, { s with control := nextC })
    | (some r, _) => return (false, some (controlRefusalName r), s)
  | "shmem_advance_published" =>
    let ceiling ← field Nat ev "ceiling"
    let sc ← parseStopCondition (fieldOr String ev "stop_condition" "ceiling")
    match shmemM.attempt s.shmem (.publishAdvance ceiling sc) with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_reached_published" =>
    let reached ← field Nat ev "reached"
    let retainIdle := flag ev "retain_idle"
    let evModel :=
      if retainIdle then Crucible.Protocol.Shmem.Event.publishReachedRetainingIdle reached
      else Crucible.Protocol.Shmem.Event.publishReached reached
    match shmemM.attempt s.shmem evModel with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_idle_published" =>
    let reached ← field Nat ev "reached"
    let wake := fieldOpt Nat ev "idle_wake"
    match shmemM.attempt s.shmem (.publishIdle reached wake) with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_pause_published" =>
    let reached ← field Nat ev "reached"
    match shmemM.attempt s.shmem (.publishPause reached) with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_done_published" =>
    match shmemM.attempt s.shmem .publishDone with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_plugin_parked" =>
    let exp ← field Nat ev "expected_signal"
    match shmemM.attempt s.shmem (.pluginPark exp) with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_plugin_wake_observed" =>
    match shmemM.attempt s.shmem .pluginObserveWake with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_host_parked" =>
    let exp ← field Nat ev "expected_signal"
    match shmemM.attempt s.shmem (.hostPark exp) with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_host_publication_observed" =>
    match shmemM.attempt s.shmem .hostObservePublication with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "shmem_ring_enqueued" =>
    let v ← field Nat ev "value"
    match ringM.attempt s.ring (.enqueue v) with
    | (none, nextR) => return (true, none, { s with ring := nextR })
    | (some r, _) => return (false, some (ringRefusalName r), s)
  | "shmem_ring_dequeued" =>
    match ringM.attempt s.ring .dequeue with
    | (none, nextR) =>
      match fieldOpt Nat ev "value" with
      | some observed =>
        if nextR.popped.getLast? != some observed then
          return (false, some "fifo_value_mismatch", s)
        else
          return (true, none, { s with ring := nextR })
      | none => return (true, none, { s with ring := nextR })
    | (some r, _) => return (false, some (ringRefusalName r), s)
  | "shmem_control_event" =>
    let evName ←
      match fieldOpt String ev "frame_kind" with
      | some name => pure name
      | none => field String ev "event"
    let status := fieldOr Nat ev "status" 0
    let ctrlEv ← parseControlEventName evName status
    match ctrlM.attempt s.control ctrlEv with
    | (none, nextC) => return (true, none, { s with control := nextC })
    | (some r, _) => return (false, some (controlRefusalName r), s)
  | "crucible_sim_rr_control_boundary" | "rr_boundary_transition"
  | "rr_boundary_exec_state" | "rr_boundary_fault_mask" =>
    let (accepted, refusal?, nextRr) ← Reference.RrBoundary.stepLiveTraceEvent s.rrRules s.rr ev
    return (accepted, refusal?, { s with rr := nextRr })
  | other =>
    if Reference.Protocol.shmemRrSiblingKinds.contains other then
      return (true, none, s)
    else
      .error s!"unknown live shmem-rr event kind '{other}'"

/-- Steps one abstract `"op"` event against `ShmemRrState`. -/
private def stepAbstractShmemRr (s : ShmemRrState) (ev : Json) :
    Except String (Bool × Option String × ShmemRrState) := do
  let op ← field String ev "op"
  match op with
  | "publish_advance" | "publish_reached" | "publish_reached_retaining_idle"
  | "publish_idle" | "publish_pause" | "publish_done"
  | "plugin_park" | "plugin_observe_wake" | "host_park" | "host_observe_publication" =>
    let e ← parseShmemEvent ev
    let m := Crucible.Protocol.Shmem.machineWith s.shmemRules
    match m.attempt s.shmem e with
    | (none, nextSh) => return (true, none, { s with shmem := nextSh })
    | (some r, _) => return (false, some (shmemRefusalName r), s)
  | "enqueue" | "dequeue" | "hold_producer" | "release_producer"
  | "hold_consumer" | "release_consumer" =>
    let e ← parseRingEvent ev
    let m := Crucible.Protocol.SpscRing.machineWith s.ringRules
    match m.attempt s.ring e with
    | (none, nextR) => return (true, none, { s with ring := nextR })
    | (some r, _) => return (false, some (ringRefusalName r), s)
  | "connect" | "connect_unix_stream_socket_pair" | "hello" | "plugin_hello"
  | "hello_ack" | "host_hello_ack" | "setup" | "host_setup"
  | "setup_ack" | "plugin_setup_ack" | "run_via_shmem" | "run_via_shared_memory"
  | "quit" | "host_quit" =>
    let e ← parseControlEvent ev
    let m := Crucible.Protocol.Control.machineWith s.controlRules
    match m.attempt s.control e with
    | (none, nextC) => return (true, none, { s with control := nextC })
    | (some r, _) => return (false, some (controlRefusalName r), s)
  | _ =>
    let e ← Reference.RrBoundary.parseEvent ev
    let m := Crucible.Vm.RrBoundary.machineWith s.rrRules
    match m.attempt s.rr e with
    | (none, nextRr) => return (true, none, { s with rr := nextRr })
    | (some r, _) => return (false, some (Reference.RrBoundary.refusalName r), s)

/-- Stateful oracle backend for `"shmem-rr"`. -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "shmem-rr"
  oracleId := "crucible-model/shmem-rr"
  oracleDigest := "crucible-model:v1:shmem-rr"
  requiredChannels := [{ channel := .shmemRr, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (ShmemRrState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (ShmemRrState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveShmemRr st evJson
            else
              stepAbstractShmemRr st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Shmem
