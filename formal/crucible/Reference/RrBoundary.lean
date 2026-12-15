import Crucible.Vm.RrBoundary
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command and oracle backend for `Crucible.Vm.RrBoundary`

Provides:
* Vector command `"rr-boundary"` replaying events against
  `Crucible.Vm.RrBoundary.machineWith rules` (defaulting to fail-closed ABA
  generation checks, or weakened `skipAbaGenCheck` when
  `"check_publish_gen_on_collapse": false`).
* Stateful `OracleModel` (`"rr-boundary"`, required channel `shmem_rr`) for
  `crucible-model serve` and `crucible-model check-trace`, accepting:
  - Abstract `"op"` events (`enter_idle`, `enter_active`, `wake_claim`,
    `wake_publish`, `wake_collapse`, `control_request`, `control_ack`,
    `control_complete`, `control_cancel`, `enable_fault_subsystem`,
    `disable_fault_subsystem`).
  - Live `FormalTraceEvent::RrBoundaryTransition` JSON records
    (`"kind": "rr_boundary_transition"` with `node_id`, `from_state`,
    `to_state`, `reason`, `virtual_time_ticks`).
  - Raw QEMU `crucible_sim_rr_control_boundary` JSON records
    (`"kind": "crucible_sim_rr_control_boundary"` or `"rr_boundary_transition"`
    with `phase`, `request`, `ack`, `complete`, `token`/`schedule_token`, `state`).
  - Live `rr_boundary_exec_state` and `rr_boundary_fault_mask` records.
-/

open Lean
open Crucible.Vm.RrBoundary

namespace Reference.RrBoundary

/-- Canonical snake_case name of an 8-state `RrExecState`. -/
def execStateName : RrExecState → String
  | .starting => "starting"
  | .startingWakeArming => "starting_wake_arming"
  | .idle => "idle"
  | .active => "active"
  | .idleWakeArming => "idle_wake_arming"
  | .idleWakePending => "idle_wake_pending"
  | .activeWakePending => "active_wake_pending"
  | .activeWakeArming => "active_wake_arming"

/-- Parses a canonical snake_case `RrExecState` name. -/
def parseExecStateName? : String → Option RrExecState
  | "starting" => some .starting
  | "starting_wake_arming" => some .startingWakeArming
  | "idle" => some .idle
  | "active" => some .active
  | "idle_wake_arming" => some .idleWakeArming
  | "idle_wake_pending" => some .idleWakePending
  | "active_wake_pending" => some .activeWakePending
  | "active_wake_arming" => some .activeWakeArming
  | _ => none

/-- Canonical machine-readable refusal tag. -/
def refusalName : Refusal → String
  | .invalidExecState => "invalid_exec_state"
  | .alreadyArming => "already_arming"
  | .notArming => "not_arming"
  | .abaGenerationChanged => "aba_generation_changed"
  | .invalidControlAck => "invalid_control_ack"
  | .invalidControlComplete => "invalid_control_complete"
  | .noPendingControlRequest => "no_pending_control_request"
  | .invalidFaultBit => "invalid_fault_bit"

/-- Parses one abstract `RrBoundary.Event` from JSON. -/
def parseEvent (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "enter_idle" => return .enterIdle
  | "enter_active" => return .enterActive
  | "wake_claim" => return .wakeClaim
  | "wake_publish" => return .wakePublish
  | "wake_collapse" =>
    let snap ← field Nat j "snapshot_publish_gen"
    return .wakeCollapse snap
  | "control_request" => return .controlRequest
  | "control_ack" =>
    let tok := fieldOr Nat j "token" (fieldOr Nat j "schedule_token" 1)
    return .controlAck tok
  | "control_complete" => return .controlComplete
  | "control_cancel" => return .controlCancel
  | "enable_fault_subsystem" =>
    let bit ← field Nat j "bit_index"
    return .enableFaultSubsystem bit
  | "disable_fault_subsystem" =>
    let bit ← field Nat j "bit_index"
    return .disableFaultSubsystem bit
  | other => .error s!"unknown rr-boundary event op '{other}'"

/-- Renders `RrBoundary.State` as JSON. -/
def stateJson (s : State) : Json :=
  Json.mkObj
    [("exec_state", Json.str (execStateName s.execState)),
     ("exec_state_discriminant", Json.num s.execState.discriminant),
     ("claimed_from", optJson (fun st => Json.str (execStateName st)) s.claimedFrom),
     ("publish_gen", Json.num s.publishGen),
     ("consumed_gen", Json.num s.consumedGen),
     ("request_gen", Json.num s.requestGen),
     ("ack_gen", Json.num s.ackGen),
     ("complete_gen", Json.num s.completeGen),
     ("schedule_token", Json.num s.scheduleToken),
     ("active_rules_mask", Json.num s.activeRulesMask),
     ("fault_active_mask", Json.num s.faultActiveMask),
     ("dropped_wake_count", Json.num s.droppedWakeCount)]

/-- Parses `RrBoundary.Rules` from config JSON. -/
def parseRules (j : Json) : Rules :=
  { checkPublishGenOnCollapse := fieldOr Bool j "check_publish_gen_on_collapse" true }

private def verdictJson : Option Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName r))]

/-- Vector command runner for `"rr-boundary"`. -/
def run (input : Json) : Except String Json := do
  let rules := parseRules input
  let events ← (items input "steps").mapM parseEvent
  let m := machineWith rules
  let (verdicts, finalState) := m.replay State.init events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", stateJson finalState)]

/-- Vector commands exported by `Reference.RrBoundary`. -/
def commands : List Reference.Command :=
  [("rr-boundary", run)]

/-! ## Live trace translation (`crucible_sim_rr_control_boundary` / `rr_boundary_*`) -/

private def stepFormalRrTransition (m : Crucible.StepMachine State Event Refusal)
    (st : State) (ev : Json) : Except String (Bool × Option String × State) := do
  let fromName ← field String ev "from_state"
  let toName ← field String ev "to_state"
  let reason ← field String ev "reason"
  let some _fromExec := parseExecStateName? fromName
    | return (false, some "invalid_exec_state", st)
  let some toExec := parseExecStateName? toName
    | return (false, some "invalid_exec_state", st)
  let stAligned :=
    { st with
      execState := toExec
      claimedFrom := if toExec.isArming then some st.execState else none }
  match reason with
  | "request" =>
    match m.attempt stAligned .controlRequest with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "ack" =>
    let tok := fieldOr Nat ev "schedule_token" (fieldOr Nat ev "token" 1)
    let tokSafe := if tok == 0 then 1 else tok
    match m.attempt stAligned (.controlAck tokSafe) with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "complete" =>
    match m.attempt stAligned .controlComplete with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "cancel" =>
    match m.attempt stAligned .controlCancel with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "wake-drain" | "coalesce" | "idle-arm" | "idle-wake" | "idle-return" | "callback-enter" =>
    return (true, none, stAligned)
  | _ => return (false, some "invalid_phase", st)

private def stepQemuRrRecord (m : Crucible.StepMachine State Event Refusal)
    (st : State) (ev : Json) : Except String (Bool × Option String × State) := do
  let phase ← field String ev "phase"
  let req ← field Nat ev "request"
  let ack ← field Nat ev "ack"
  let comp ← field Nat ev "complete"
  let tok := fieldOr Nat ev "schedule_token" (fieldOr Nat ev "token" 0)
  let rawState ← field Nat ev "state"
  let some execSt := RrExecState.ofDiscriminant? rawState
    | return (false, some "invalid_exec_state", st)
  if comp > ack || ack > req then
    return (false, some "generation_order_violation", st)
  let stAligned :=
    { st with
      execState := execSt
      claimedFrom := if execSt.isArming then some st.execState else none }
  match phase with
  | "request" =>
    if req != st.requestGen + 1 || ack != st.ackGen || comp != st.completeGen then
      return (false, some "request_generation_mismatch", st)
    match m.attempt stAligned .controlRequest with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "ack" =>
    if req != st.requestGen || ack != req || comp != st.completeGen then
      return (false, some "ack_generation_mismatch", st)
    match m.attempt stAligned (.controlAck tok) with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "complete" =>
    if req != st.requestGen || ack != st.ackGen || comp != ack then
      return (false, some "complete_generation_mismatch", st)
    match m.attempt stAligned .controlComplete with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "cancel" =>
    if req != st.requestGen || ack != req || comp != req then
      return (false, some "cancel_generation_mismatch", st)
    match m.attempt stAligned .controlCancel with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "wake-drain" | "coalesce" | "idle-arm" | "idle-wake" | "idle-return" | "callback-enter" =>
    if req < st.requestGen || ack < st.ackGen || comp < st.completeGen then
      return (false, some "diagnostic_generation_regression", st)
    return (true, none, stAligned)
  | other => .error s!"unknown rr_boundary phase '{other}'"

/-- Validates and applies one live QEMU RR boundary trace record onto `RrBoundary.State`. -/
def stepLiveTraceEvent (rules : Rules) (st : State) (ev : Json) :
    Except String (Bool × Option String × State) := do
  let kind ← field String ev "kind"
  let m := machineWith rules
  match kind with
  | "crucible_sim_rr_control_boundary" =>
    stepQemuRrRecord m st ev
  | "rr_boundary_transition" =>
    if (fieldOpt String ev "from_state").isSome then
      stepFormalRrTransition m st ev
    else
      stepQemuRrRecord m st ev
  | "rr_boundary_exec_state" =>
    let op ← field String ev "op"
    let innerEvent ←
      match op with
      | "enter_idle" => .ok Event.enterIdle
      | "enter_active" => .ok Event.enterActive
      | "wake_claim" => .ok Event.wakeClaim
      | "wake_publish" => .ok Event.wakePublish
      | "wake_collapse" =>
        let snap := fieldOr Nat ev "snapshot_publish_gen" st.publishGen
        .ok (Event.wakeCollapse snap)
      | other => .error s!"unknown rr_boundary_exec_state op '{other}'"
    match m.attempt st innerEvent with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | "rr_boundary_fault_mask" =>
    let bit ← field Nat ev "bit_index"
    let active ← field Bool ev "active"
    let innerEvent := if active then Event.enableFaultSubsystem bit else Event.disableFaultSubsystem bit
    match m.attempt st innerEvent with
    | (none, nextSt) => return (true, none, nextSt)
    | (some r, sameSt) => return (false, some (refusalName r), sameSt)
  | other =>
    if Reference.Protocol.shmemRrSiblingKinds.contains other then
      return (true, none, st)
    else
      .error s!"unknown live rr-boundary event kind '{other}'"

/-- Stateful oracle backend for `"rr-boundary"`. -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "rr-boundary"
  oracleId := "crucible-model/rr-boundary"
  oracleDigest := "crucible-model:v1:rr-boundary"
  requiredChannels := [{ channel := .shmemRr, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let r := parseRules cfg
    let ref ← IO.mkRef (r, State.init, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, _, c) ← ref.get
          return c
        reset := fun rcfg => do
          let rr := parseRules rcfg
          ref.set (rr, State.init, 0)
          return .ok ()
        step := fun evJson => do
          let (rules, st, count) ← ref.get
          if (fieldOpt String evJson "kind").isSome then
            match stepLiveTraceEvent rules st evJson with
            | .error msg => return .error msg
            | .ok (accepted, refusal?, nextSt) =>
              ref.set (rules, nextSt, if accepted then count + 1 else count)
              return .ok (accepted, refusal?)
          else
            match parseEvent evJson with
            | .error msg => return .error msg
            | .ok ev =>
              let m := machineWith rules
              match m.attempt st ev with
              | (none, nextSt) =>
                ref.set (rules, nextSt, count + 1)
                return .ok (true, none)
              | (some r, sameSt) =>
                ref.set (rules, sameSt, count)
                return .ok (false, some (refusalName r))
        stateJson := do
          let (_, st, _) ← ref.get
          return stateJson st }

end Reference.RrBoundary
