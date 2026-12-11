import Crucible.Vm.Checkpoint
import Crucible.Vm.Guest
import Crucible.Vm.HotFork
import Crucible.Vm.IdlePlan
import Crucible.Vm.Registration
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"vm-lifecycle"` and live oracle `"hot-fork"`

Provides:
* Vector command `"vm-lifecycle"` covering all five VM lifecycle modules via
  `"mode"`:
  - `"registration"` (`Crucible.Vm.Registration`)
  - `"idle_plan"` (pure `Crucible.Vm.IdlePlan.computeIdleWakePlan`)
  - `"idle_freeze"` (`Crucible.Vm.IdlePlan` `PluginDeviceIoFreeze` machine)
  - `"checkpoint"` (`Crucible.Vm.Checkpoint`)
  - `"hot_fork"` (`Crucible.Vm.HotFork`)
  - `"guest"` (`Crucible.Vm.Guest`)
* Live stateful `OracleModel` (`"hot-fork"`, required channel `hot_fork_ckpt`)
  accepting abstract `"op"` commands for `HotFork` and `Checkpoint` as well as
  live `FormalTraceEvent` records `"hot_fork_phase_transition"` and
  `"checkpoint_epoch_transition"`.
-/

open Lean

namespace Reference.VmLifecycle

/-! ## Registration codecs -/

private def parseRegStep : String → Except String Crucible.Vm.Registration.RegistrationStep
  | "parse_arguments" => .ok .parseArguments
  | "control_handshake" => .ok .controlHandshake
  | "request_time_control" => .ok .requestTimeControl
  | "receive_setup" => .ok .receiveSetup
  | "map_shared_memory" => .ok .mapSharedMemory
  | "arm_wake_fd" => .ok .armWakeFd
  | "register_callbacks" => .ok .registerCallbacks
  | "send_setup_ack" => .ok .sendSetupAck
  | "wait_boot_barrier" => .ok .waitBootBarrier
  | "first_visible_instruction" => .ok .firstVisibleInstruction
  | other => .error s!"unknown registration step '{other}'"

private def regStepName : Crucible.Vm.Registration.RegistrationStep → String
  | .parseArguments => "parse_arguments"
  | .controlHandshake => "control_handshake"
  | .requestTimeControl => "request_time_control"
  | .receiveSetup => "receive_setup"
  | .mapSharedMemory => "map_shared_memory"
  | .armWakeFd => "arm_wake_fd"
  | .registerCallbacks => "register_callbacks"
  | .sendSetupAck => "send_setup_ack"
  | .waitBootBarrier => "wait_boot_barrier"
  | .firstVisibleInstruction => "first_visible_instruction"

private def regRefusalName : Crucible.Vm.Registration.Refusal → String
  | .alreadyFailed => "already_failed"
  | .alreadyCompleted => "already_completed"
  | .outOfOrder _ _ => "out_of_order"

private def parseRegEvent (j : Json) : Except String Crucible.Vm.Registration.Event := do
  let op ← field String j "op"
  match op with
  | "record" =>
    let stepName ← field String j "step"
    let st ← parseRegStep stepName
    return .record st
  | "fail" => return .fail
  | other => .error s!"unknown registration op '{other}'"

private def runRegistration (input : Json) : Except String Json := do
  let rules : Crucible.Vm.Registration.Rules :=
    { enforceExactOrder := fieldOr Bool input "enforce_exact_order" true }
  let events ← (items input "steps").mapM parseRegEvent
  let m := Crucible.Vm.Registration.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.Vm.Registration.State.init events
  let verdictJson : Option Crucible.Vm.Registration.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (regRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("completed_count", Json.num finalState.completedCount),
        ("failed", Json.bool finalState.failed),
        ("is_registered", Json.bool finalState.isRegistered),
        ("recorded", listJson (fun s => Json.str (regStepName s)) finalState.recorded),
        ("out_of_order_count", Json.num finalState.outOfOrderCount)])]

/-! ## IdlePlan & PluginDeviceIoFreeze codecs -/

private def wakeCauseName : Crucible.Vm.IdlePlan.IdleWakeCause → String
  | .deviceIoCompletion => "device_io_completion"
  | .timerDeadline => "timer_deadline"
  | .inboundFrame => "inbound_frame"
  | .deviceIoFreeze => "device_io_freeze"
  | .schedulerCeiling => "scheduler_ceiling"

private def runIdlePlan (input : Json) : Except String Json := do
  let inp : Crucible.Vm.IdlePlan.PlanInput :=
    { currentIcount := nat input "current_icount"
      timerDeadline := fieldOpt Nat input "timer_deadline"
      inboundDeadline := fieldOpt Nat input "inbound_deadline"
      ceilingIcount := nat input "ceiling_icount"
      deviceIoHoldingTicks := flag input "device_io_holding_ticks"
      deviceCompletionDeadline := fieldOpt Nat input "device_completion_deadline" }
  match Crucible.Vm.IdlePlan.computeIdleWakePlan inp with
  | .error (.ceilingBehindCurrent cur ceil) =>
    return Json.mkObj
      [("ok", Json.bool false),
       ("reason", Json.str "ceiling_behind_current"),
       ("current_icount", Json.num cur),
       ("ceiling_icount", Json.num ceil)]
  | .ok plan =>
    return Json.mkObj
      [("ok", Json.bool true),
       ("desired_wake", optJson (fun (n : Nat) => Json.num n) plan.desiredWake),
       ("cause", Json.str (wakeCauseName plan.cause))]

private def freezeRefusalName : Crucible.Vm.IdlePlan.Refusal → String
  | .burstAlreadyActive => "burst_already_active"
  | .noPendingRequest => "no_pending_request"
  | .burstNotActive => "burst_not_active"
  | .burstHasPendingRequests => "burst_has_pending_requests"

private def parseFreezeEvent (j : Json) : Except String Crucible.Vm.IdlePlan.Event := do
  let op ← field String j "op"
  match op with
  | "begin_burst" => return .beginBurst
  | "begin_submit" => return .beginSubmit
  | "begin_independent_submit" => return .beginIndependentSubmit
  | "complete_request" => return .completeRequest (flag j "burst_member")
  | "fail_request" => return .failRequest (flag j "burst_member")
  | "burst_done" => return .burstDone
  | other => .error s!"unknown idle_freeze op '{other}'"

private def runIdleFreeze (input : Json) : Except String Json := do
  let rules : Crucible.Vm.IdlePlan.Rules :=
    { clearShmemOnLastRelease := fieldOr Bool input "clear_shmem_on_last_release" true }
  let events ← (items input "steps").mapM parseFreezeEvent
  let m := Crucible.Vm.IdlePlan.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.Vm.IdlePlan.State.init events
  let verdictJson : Option Crucible.Vm.IdlePlan.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (freezeRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("pending_requests", Json.num finalState.pendingRequests),
        ("burst_pending_requests", Json.num finalState.burstPendingRequests),
        ("burst_active", Json.bool finalState.burstActive),
        ("shmem_device_io_active", Json.bool finalState.shmemDeviceIoActive),
        ("is_tick_hold_active", Json.bool finalState.isTickHoldActive),
        ("stuck_freeze_count", Json.num finalState.stuckFreezeCount)])]

/-! ## Checkpoint codecs -/

def parseRunState : String → Except String Crucible.Vm.Checkpoint.VmRunState
  | "paused" | "PAUSED" => .ok .paused
  | "running" | "RUNNING" => .ok .running
  | "inmigrate" | "INMIGRATE" => .ok .inmigrate
  | "shutdown" | "SHUTDOWN" => .ok .shutdown
  | "internal_error" | "INTERNAL_ERROR" => .ok .internalError
  | other => .error s!"unknown VM run state '{other}'"

def runStateName : Crucible.Vm.Checkpoint.VmRunState → String
  | .paused => "paused"
  | .running => "running"
  | .inmigrate => "inmigrate"
  | .shutdown => "shutdown"
  | .internalError => "internal_error"

def ckptRefusalName : Crucible.Vm.Checkpoint.Refusal → String
  | .notPaused => "not_paused"
  | .candidateAlreadyActive => "candidate_already_active"
  | .noActiveCandidate => "no_active_candidate"

def parseCkptEvent (j : Json) : Except String Crucible.Vm.Checkpoint.Event := do
  let op ← field String j "op"
  match op with
  | "set_run_state" =>
    let rs ← parseRunState (← field String j "run_state")
    return .setRunState rs
  | "begin_capture" =>
    return .beginCapture (fieldOr Nat j "candidate_id" 1)
  | "commit_candidate" => return .commitCandidate
  | "abort_candidate" => return .abortCandidate
  | other => .error s!"unknown checkpoint op '{other}'"

def ckptStateJson (s : Crucible.Vm.Checkpoint.State) : Json :=
  Json.mkObj
    [("run_state", Json.str (runStateName s.runState)),
     ("epoch_generation", Json.num s.epochGeneration),
     ("committed_id", optJson (fun (n : Nat) => Json.num n) s.committedId),
     ("candidate_id", optJson (fun (n : Nat) => Json.num n) s.candidateId),
     ("invalidated_count", Json.num s.invalidatedCount),
     ("unpaused_commit_count", Json.num s.unpausedCommitCount)]

private def runCheckpoint (input : Json) : Except String Json := do
  let rules : Crucible.Vm.Checkpoint.Rules :=
    { invalidateOnNonPaused := fieldOr Bool input "invalidate_on_non_paused" true }
  let events ← (items input "steps").mapM parseCkptEvent
  let m := Crucible.Vm.Checkpoint.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.Vm.Checkpoint.State.init events
  let verdictJson : Option Crucible.Vm.Checkpoint.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (ckptRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", ckptStateJson finalState)]

/-! ## HotFork codecs -/

def parseTemplatePhase : String → Except String Crucible.Vm.HotFork.TemplatePhase
  | "quiesce_paused_boundary" | "phase_0" | "0" => .ok .quiescePausedBoundary
  | "quiesce_aio_and_timers" | "phase_1" | "1" => .ok .quiesceAioAndTimers
  | "quiesce_rcu" | "phase_2" | "2" => .ok .quiesceRcu
  | "freeze_block_snapshots" | "phase_3" | "3" => .ok .freezeBlockSnapshots
  | "hold_plugin_rings" | "phase_4" | "4" => .ok .holdPluginRings
  | "stage_private_rings" | "phase_5" | "5" => .ok .stagePrivateRings
  | "stage_child_channels" | "phase_6" | "6" => .ok .stageChildChannels
  | "seal_child_plan" | "phase_7" | "7" => .ok .sealChildPlan
  | other => .error s!"unknown hot-fork template phase '{other}'"

def parseTemplatePhaseNat : Nat → Except String Crucible.Vm.HotFork.TemplatePhase
  | 0 => .ok .quiescePausedBoundary
  | 1 => .ok .quiesceAioAndTimers
  | 2 => .ok .quiesceRcu
  | 3 => .ok .freezeBlockSnapshots
  | 4 => .ok .holdPluginRings
  | 5 => .ok .stagePrivateRings
  | 6 => .ok .stageChildChannels
  | 7 => .ok .sealChildPlan
  | other => .error s!"unknown hot-fork template phase index {other}"

def parseTemplatePhaseJson (j : Json) (key : String) :
    Except String Crucible.Vm.HotFork.TemplatePhase :=
  match fieldOpt Nat j key with
  | some idx => parseTemplatePhaseNat idx
  | none => do
    let name ← field String j key
    parseTemplatePhase name

def outcomeName : Crucible.Vm.HotFork.TemplateOutcome → String
  | .idle => "idle"
  | .draining => "draining"
  | .blocked => "blocked"
  | .prepared => "prepared"
  | .childAdopted => "child_adopted"
  | .aborted => "aborted"

def hotForkRefusalName : Crucible.Vm.HotFork.Refusal → String
  | .transactionAlreadyActive => "transaction_already_active"
  | .notDraining => "not_draining"
  | .phaseOutOfOrder => "phase_out_of_order"
  | .noActiveTransaction => "no_active_transaction"
  | .notPrepared => "not_prepared"
  | .cannotReset => "cannot_reset"

def parseHotForkEvent (j : Json) : Except String Crucible.Vm.HotFork.Event := do
  let op ← field String j "op"
  match op with
  | "begin_prepare" => return .beginPrepare
  | "advance_phase" =>
    let ph ← parseTemplatePhaseJson j "phase"
    return .advancePhase ph
  | "fail_at_phase" =>
    let ph ← parseTemplatePhaseJson j "phase"
    return .failAtPhase ph
  | "abort_template" => return .abortTemplate
  | "adopt_child" => return .adoptChild
  | "reset_to_idle" => return .resetToIdle
  | other => .error s!"unknown hot-fork op '{other}'"

def hotForkStateJson (s : Crucible.Vm.HotFork.State) : Json :=
  Json.mkObj
    [("outcome", Json.str (outcomeName s.outcome)),
     ("generation", Json.num s.generation),
     ("acquired_phases", listJson (fun (n : Nat) => Json.num n) s.acquiredPhases),
     ("last_unwind_order", listJson (fun (n : Nat) => Json.num n) s.lastUnwindOrder),
     ("leaked_resources", Json.num s.leakedResources)]

private def runHotFork (input : Json) : Except String Json := do
  let rules : Crucible.Vm.HotFork.Rules :=
    { unwindReverseOnFailure := fieldOr Bool input "unwind_reverse_on_failure" true }
  let events ← (items input "steps").mapM parseHotForkEvent
  let m := Crucible.Vm.HotFork.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.Vm.HotFork.State.init events
  let verdictJson : Option Crucible.Vm.HotFork.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (hotForkRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", hotForkStateJson finalState)]

/-! ## Guest doorbell codecs -/

private def parseMarkerKind : String → Except String Crucible.Vm.Guest.MarkerKind
  | "assertion" => .ok .assertion
  | "lifecycle" => .ok .lifecycle
  | "event" => .ok .event
  | "coverage" => .ok .coverage
  | "measurement_begin" => .ok .measurementBegin
  | "metric_sample" => .ok .metricSample
  | "measurement_end" => .ok .measurementEnd
  | "semantic_marker" => .ok .semanticMarker
  | "random_request" => .ok .randomRequest
  | other => .error s!"unknown guest marker kind '{other}'"

private def guestRefusalName : Crucible.Vm.Guest.Refusal → String
  | .payloadTooLarge _ _ => "payload_too_large"
  | .readOnlyViolation => "read_only_violation"

private def parseGuestEvent (j : Json) : Except String Crucible.Vm.Guest.Event := do
  let op ← field String j "op"
  match op with
  | "emit_marker" =>
    let k ← parseMarkerKind (fieldOr String j "marker_kind" "event")
    let len ← field Nat j "payload_bytes"
    return .emitMarker k len
  | "attempt_canonical_write" =>
    return .attemptCanonicalWrite (fieldOr Nat j "new_hash" 1)
  | other => .error s!"unknown guest op '{other}'"

private def runGuest (input : Json) : Except String Json := do
  let rules : Crucible.Vm.Guest.Rules :=
    { enforceMaxBytes := fieldOr Bool input "enforce_max_bytes" true
      enforceReadOnly := fieldOr Bool input "enforce_read_only" true }
  let initHash := fieldOr Nat input "initial_canonical_hash" 0
  let events ← (items input "steps").mapM parseGuestEvent
  let m := Crucible.Vm.Guest.machineWith rules
  let (verdicts, finalState) := m.replay (Crucible.Vm.Guest.State.init initHash) events
  let verdictJson : Option Crucible.Vm.Guest.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (guestRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("next_seq", Json.num finalState.nextSeq),
        ("canonical_state_hash", Json.num finalState.canonicalStateHash),
        ("oversized_count", Json.num finalState.oversizedCount),
        ("canonical_mutation_count", Json.num finalState.canonicalMutationCount),
        ("max_doorbell_bytes", Json.num Crucible.Vm.Guest.maxDoorbellBytes)])]

/-! ## Top-level `"vm-lifecycle"` vector command -/

/-- Dispatches `"vm-lifecycle"` vector cases by `"mode"`. -/
def run (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "registration" => runRegistration input
  | "idle_plan" => runIdlePlan input
  | "idle_freeze" => runIdleFreeze input
  | "checkpoint" => runCheckpoint input
  | "hot_fork" => runHotFork input
  | "guest" => runGuest input
  | other => .error s!"unknown vm-lifecycle mode '{other}'"

/-- Vector commands exported by `Reference.VmLifecycle`. -/
def commands : List Reference.Command :=
  [("vm-lifecycle", run)]

/-! ## Live `"hot-fork"` OracleModel (`required_channels: [hot_fork_ckpt]`) -/

private structure HotForkOracleState where
  hotFork : Crucible.Vm.HotFork.State
  checkpoint : Crucible.Vm.Checkpoint.State
  hfRules : Crucible.Vm.HotFork.Rules
  ckptRules : Crucible.Vm.Checkpoint.Rules

private def HotForkOracleState.init (cfg : Json) : HotForkOracleState where
  hotFork := Crucible.Vm.HotFork.State.init
  checkpoint := Crucible.Vm.Checkpoint.State.init
  hfRules := { unwindReverseOnFailure := fieldOr Bool cfg "unwind_reverse_on_failure" true }
  ckptRules := { invalidateOnNonPaused := fieldOr Bool cfg "invalidate_on_non_paused" true }

private def HotForkOracleState.toJson (s : HotForkOracleState) : Json :=
  Json.mkObj
    [("hot_fork", hotForkStateJson s.hotFork),
     ("checkpoint", ckptStateJson s.checkpoint)]

private def stepLiveHotForkPhase (st : HotForkOracleState) (ev : Json) :
    Except String (Bool × Option String × HotForkOracleState) := do
  let m := Crucible.Vm.HotFork.machineWith st.hfRules
  -- Check optional leaked_resources assertion on blocked/aborted live trace records.
  if (flag ev "failed" || fieldOpt Bool ev "succeeded" == some false ||
      fieldOpt String ev "outcome" == some "blocked" ||
      fieldOpt String ev "outcome" == some "aborted") &&
      nat ev "leaked_resources" > 0 then
    return (false, some "leaked_resources_on_unwind", st)
  -- Support `FormalTraceEvent::HotForkPhaseTransition`:
  -- `{ world_id, phase, succeeded, unwound_phases }`.
  match fieldOpt Bool ev "succeeded" with
  | some succeeded =>
    let phaseStr ← field String ev "phase"
    let unwound := nat ev "unwound_phases"
    if !succeeded then
      -- Fail closed if unwind omitted acquired phases.
      if unwound < st.hotFork.acquiredPhases.length then
        return (false, some "incomplete_reverse_unwind", st)
      let nextHf : Crucible.Vm.HotFork.State :=
        { st.hotFork with
          outcome := .blocked
          acquiredPhases := []
          lastUnwindOrder := st.hotFork.acquiredPhases.reverse }
      return (true, none, { st with hotFork := nextHf })
    else if phaseStr == "adopt" || phaseStr == "adopt_child" then
      let nextHf : Crucible.Vm.HotFork.State :=
        { st.hotFork with
          outcome := .childAdopted
          generation := if st.hotFork.generation == 0 then 1 else st.hotFork.generation
          acquiredPhases := []
          lastUnwindOrder := st.hotFork.acquiredPhases.reverse }
      return (true, none, { st with hotFork := nextHf })
    else
      match parseTemplatePhase phaseStr with
      | .ok ph =>
        let stBase :=
          if st.hotFork.outcome != .draining && ph.index == 0 then
            { st with hotFork := m.apply st.hotFork .beginPrepare }
          else
            st
        match m.attempt stBase.hotFork (.advancePhase ph) with
        | (none, nextHf) => return (true, none, { stBase with hotFork := nextHf })
        | (some r, _) => return (false, some (hotForkRefusalName r), st)
      | .error _ =>
        -- Generic named lifecycle phase in live host trace (e.g. "prepare", "quiesce"):
        -- advance draining generation monotonically without leaking resources.
        let nextHf : Crucible.Vm.HotFork.State :=
          if st.hotFork.outcome != .draining then
            m.apply st.hotFork .beginPrepare
          else
            st.hotFork
        return (true, none, { st with hotFork := nextHf })
  | none =>
    let action := fieldOr String ev "action" (fieldOr String ev "transition" "")
    let hfEvent? : Except String Crucible.Vm.HotFork.Event :=
      match action with
      | "begin_prepare" => .ok .beginPrepare
      | "advance_phase" => do
        let ph ← parseTemplatePhaseJson ev "phase"
        return .advancePhase ph
      | "fail_at_phase" => do
        let ph ← parseTemplatePhaseJson ev "phase"
        return .failAtPhase ph
      | "abort_template" | "abort" => .ok .abortTemplate
      | "adopt_child" => .ok .adoptChild
      | "reset_to_idle" | "reset" => .ok .resetToIdle
      | "" =>
        if flag ev "failed" || fieldOpt String ev "outcome" == some "blocked" then do
          let ph ←
            match fieldOpt Nat ev "phase" with
            | some idx => parseTemplatePhaseNat idx
            | none =>
              match fieldOpt String ev "phase" with
              | some name => parseTemplatePhase name
              | none => parseTemplatePhaseNat st.hotFork.acquiredPhases.length
          return .failAtPhase ph
        else if fieldOpt String ev "outcome" == some "aborted" then
          .ok .abortTemplate
        else if fieldOpt String ev "outcome" == some "child_adopted" then
          .ok .adoptChild
        else if fieldOpt String ev "outcome" == some "idle" then
          .ok .resetToIdle
        else if st.hotFork.outcome != .draining &&
            (fieldOpt Nat ev "phase" == some 0 || fieldOpt String ev "to_phase" == some "quiesce_paused_boundary" ||
              fieldOpt String ev "phase" == some "begin_prepare") then
          .ok .beginPrepare
        else
          match fieldOpt Nat ev "phase" with
          | some idx => do return .advancePhase (← parseTemplatePhaseNat idx)
          | none =>
            match fieldOpt String ev "to_phase" with
            | some name => do return .advancePhase (← parseTemplatePhase name)
            | none =>
              match fieldOpt String ev "phase" with
              | some name => do return .advancePhase (← parseTemplatePhase name)
              | none => .ok .beginPrepare
      | other => .error s!"unknown hot_fork_phase_transition action '{other}'"
    let stBase :=
      if st.hotFork.outcome != .draining && action == "" &&
          (fieldOpt Nat ev "phase" == some 0 ||
            fieldOpt String ev "to_phase" == some "quiesce_paused_boundary") then
        { st with hotFork := m.apply st.hotFork .beginPrepare }
      else
        st
    let evParsed ←
      if st.hotFork.outcome != .draining && action == "" &&
          (fieldOpt Nat ev "phase" == some 0 ||
            fieldOpt String ev "to_phase" == some "quiesce_paused_boundary") then
        .ok (Crucible.Vm.HotFork.Event.advancePhase .quiescePausedBoundary)
      else
        hfEvent?
    match m.attempt stBase.hotFork evParsed with
    | (none, nextHf) => return (true, none, { stBase with hotFork := nextHf })
    | (some r, _) => return (false, some (hotForkRefusalName r), st)

private def stepLiveCheckpointEpoch (st : HotForkOracleState) (ev : Json) :
    Except String (Bool × Option String × HotForkOracleState) := do
  let m := Crucible.Vm.Checkpoint.machineWith st.ckptRules
  -- Support `FormalTraceEvent::CheckpointEpochTransition`:
  -- `{ node_id, epoch, vm_state, valid }`.
  match fieldOpt String ev "vm_state" with
  | some vmStateStr =>
    let rs ← parseRunState vmStateStr
    let ep ← field Nat ev "epoch"
    let valid := fieldOr Bool ev "valid" true
    if !valid then
      return (false, some "checkpoint_epoch_invalid", st)
    if ep < st.checkpoint.epochGeneration then
      return (false, some "epoch_generation_regression", st)
    if rs ≠ .paused && ep > st.checkpoint.epochGeneration then
      return (false, some "not_paused", st)
    let (_, ckpt1) := m.attempt st.checkpoint (.setRunState rs)
    let nextCkpt : Crucible.Vm.Checkpoint.State :=
      if ep > ckpt1.epochGeneration then
        { ckpt1 with
          epochGeneration := ep
          committedId := some ep
          candidateId := none }
      else
        ckpt1
    return (true, none, { st with checkpoint := nextCkpt })
  | none =>
    -- Fail closed on explicit epoch regression reported by live trace.
    match fieldOpt Nat ev "epoch_generation" with
    | some eg =>
      if eg < st.checkpoint.epochGeneration then
        return (false, some "epoch_generation_regression", st)
    | none => pure ()
    let action := fieldOr String ev "action" (fieldOr String ev "transition" "")
    match action with
    | "set_run_state" | "run_state_changed" =>
      let rs ← parseRunState (← field String ev "run_state")
      if rs ≠ .paused && flag ev "candidate_active" then
        return (false, some "candidate_not_invalidated_on_non_paused", st)
      match m.attempt st.checkpoint (.setRunState rs) with
      | (none, nextCkpt) => return (true, none, { st with checkpoint := nextCkpt })
      | (some r, _) => return (false, some (ckptRefusalName r), st)
    | "begin_capture" | "capture" =>
      let cid := fieldOr Nat ev "candidate_id" 1
      match m.attempt st.checkpoint (.beginCapture cid) with
      | (none, nextCkpt) => return (true, none, { st with checkpoint := nextCkpt })
      | (some r, _) => return (false, some (ckptRefusalName r), st)
    | "commit" | "commit_candidate" =>
      if let some rsStr := fieldOpt String ev "run_state" then
        let rs ← parseRunState rsStr
        if rs ≠ .paused then
          return (false, some "not_paused", st)
      match m.attempt st.checkpoint .commitCandidate with
      | (none, nextCkpt) => return (true, none, { st with checkpoint := nextCkpt })
      | (some r, _) => return (false, some (ckptRefusalName r), st)
    | "abort" | "abort_candidate" =>
      match m.attempt st.checkpoint .abortCandidate with
      | (none, nextCkpt) => return (true, none, { st with checkpoint := nextCkpt })
      | (some r, _) => return (false, some (ckptRefusalName r), st)
    | "" =>
      let rs ←
        match fieldOpt String ev "run_state" with
        | some s => parseRunState s
        | none => .ok st.checkpoint.runState
      if rs ≠ .paused && flag ev "candidate_active" then
        return (false, some "candidate_not_invalidated_on_non_paused", st)
      if rs ≠ .paused && flag ev "committed" then
        return (false, some "not_paused", st)
      let (_, ckpt1) := m.attempt st.checkpoint (.setRunState rs)
      if flag ev "committed" then
        let ckpt2 :=
          if ckpt1.candidateId.isNone then m.apply ckpt1 (.beginCapture (ckpt1.epochGeneration + 1))
          else ckpt1
        match m.attempt ckpt2 .commitCandidate with
        | (none, nextCkpt) => return (true, none, { st with checkpoint := nextCkpt })
        | (some r, _) => return (false, some (ckptRefusalName r), st)
      else if flag ev "candidate_active" && ckpt1.candidateId.isNone then
        match m.attempt ckpt1 (.beginCapture (ckpt1.epochGeneration + 1)) with
        | (none, nextCkpt) => return (true, none, { st with checkpoint := nextCkpt })
        | (some r, _) => return (false, some (ckptRefusalName r), st)
      else
        return (true, none, { st with checkpoint := ckpt1 })
    | other => .error s!"unknown checkpoint_epoch_transition action '{other}'"

/-- Stateful oracle backend for `"hot-fork"` (`required_channels: [hot_fork_ckpt]`). -/
def hotForkOracleModel : Reference.Protocol.OracleModel where
  name := "hot-fork"
  oracleId := "crucible-model/hot-fork"
  oracleDigest := "crucible-model:v1:hot-fork"
  requiredChannels := [{ channel := .hotForkCkpt, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (HotForkOracleState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (HotForkOracleState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          match fieldOpt String evJson "kind" with
          | some "hot_fork_phase_transition" =>
            match stepLiveHotForkPhase st evJson with
            | .error msg => return .error msg
            | .ok (ok, r?, nextSt) =>
              ref.set (nextSt, if ok then count + 1 else count)
              return .ok (ok, r?)
          | some "checkpoint_epoch_transition" =>
            match stepLiveCheckpointEpoch st evJson with
            | .error msg => return .error msg
            | .ok (ok, r?, nextSt) =>
              ref.set (nextSt, if ok then count + 1 else count)
              return .ok (ok, r?)
          | some other => return .error s!"unknown live hot-fork event kind '{other}'"
          | none =>
            let op ←
              match field String evJson "op" with
              | .ok o => pure o
              | .error msg => return .error msg
            if op == "set_run_state" || op == "begin_capture" ||
                op == "commit_candidate" || op == "abort_candidate" then
              match parseCkptEvent evJson with
              | .error msg => return .error msg
              | .ok ev =>
                let m := Crucible.Vm.Checkpoint.machineWith st.ckptRules
                match m.attempt st.checkpoint ev with
                | (none, nextCkpt) =>
                  ref.set ({ st with checkpoint := nextCkpt }, count + 1)
                  return .ok (true, none)
                | (some r, _) =>
                  return .ok (false, some (ckptRefusalName r))
            else
              match parseHotForkEvent evJson with
              | .error msg => return .error msg
              | .ok ev =>
                let m := Crucible.Vm.HotFork.machineWith st.hfRules
                match m.attempt st.hotFork ev with
                | (none, nextHf) =>
                  ref.set ({ st with hotFork := nextHf }, count + 1)
                  return .ok (true, none)
                | (some r, _) =>
                  return .ok (false, some (hotForkRefusalName r))
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.VmLifecycle
