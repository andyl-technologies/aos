import Crucible.Control
import Crucible.DebugGateway
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference commands `"control"`, `"debug-gateway"`, and live oracle `"control-session"`

Provides:
* Vector command `"control"` covering `Crucible.Control` (total
  `SessionLifecycle` transition table, read-only observer non-interference,
  multi-holder `DebugController` lease exclusivity, and strict
  `ReadOnlyGdbFilter` allowlist).
* Vector command `"debug-gateway"` covering `Crucible.DebugGateway` (GPL
  two-phase atomic backend swap, monotonic generation, rollback safety, and
  weakened counterexample).
* Live stateful `OracleModel` (`"control-session"`, required channel `lifecycle`)
  accepting abstract `"op"` commands and live `FormalTraceEvent` records:
  - `"kind": "session_lifecycle_transition"` `{ session_id, from_state, to_state, read_only }`
  - `"kind": "debug_gateway_swap"` `{ gateway_id, phase, generation, atomic }`
-/

open Lean

namespace Reference.Control

private def idToString (j : Json) (key : String) : Except String String :=
  match j.getObjVal? key with
  | .ok (.str s) => .ok s
  | .ok (.num n) => .ok (toString n)
  | .ok other => .error s!"field '{key}' expected string or number, got {other.compress}"
  | .error e => .error e

private def setAssoc {α : Type} (key : String) (val : α) : List (String × α) → List (String × α)
  | [] => [(key, val)]
  | (k, v) :: rest => if k == key then (key, val) :: rest else (k, v) :: setAssoc key val rest

/-! ## `Crucible.Control` codecs -/

private def parseLifecycle : String → Except String Crucible.Control.SessionLifecycle
  | "loaded" => .ok .loaded
  | "running" => .ok .running
  | "paused" => .ok .paused
  | "stopped" => .ok .stopped
  | other => .error s!"unknown session lifecycle state '{other}'"

private def lifecycleName : Crucible.Control.SessionLifecycle → String
  | .loaded => "loaded"
  | .running => "running"
  | .paused => "paused"
  | .stopped => "stopped"

private def parseCommandKind : String → Except String Crucible.Control.SessionCommandKind
  | "start" => .ok .start
  | "continue" => .ok .continueRun
  | "pause" => .ok .pause
  | "step_quantum" => .ok .stepQuantum
  | "step_event" => .ok .stepEvent
  | "step_assertion" => .ok .stepAssertion
  | "step_timer" => .ok .stepTimer
  | "step_duration" => .ok .stepDuration
  | "set_breakpoint" => .ok .setBreakpoint
  | "remove_breakpoint" => .ok .removeBreakpoint
  | "create_savepoint" => .ok .createSavepoint
  | "fork" => .ok .fork
  | "query" => .ok .query
  | "stop" => .ok .stop
  | "exhaust_budget" => .ok .exhaustBudget
  | "attach_gdb" => .ok .attachGdb
  | "debug_goto" => .ok .debugGoto
  | "debug_reverse_step" => .ok .debugReverseStep
  | "debug_reverse_continue" => .ok .debugReverseContinue
  | "debug_fork_non_canonical" => .ok .debugForkNonCanonical
  | "guest_introspection" => .ok .guestIntrospection
  | other => .error s!"unknown session command kind '{other}'"

private def controlRefusalName : Crucible.Control.Refusal → String
  | .lifecycleCommandRejected => "lifecycle_command_rejected"
  | .readOnlyObserverForbidden => "read_only_observer_forbidden"
  | .releasedHolderReused => "released_holder_reused"
  | .leaseHeldByAnotherClient => "lease_held_by_another_client"
  | .unknownLeaseOrHolder => "unknown_lease_or_holder"
  | .mutatingGdbPacketRejected => "mutating_gdb_packet_rejected"

private def parseControlEvent (j : Json) : Except String Crucible.Control.Event := do
  let op ← field String j "op"
  match op with
  | "session_command" =>
    let cmd ← parseCommandKind (← field String j "command")
    let ro := flag j "read_only"
    return .sessionCommand cmd ro
  | "register_debug_holder" =>
    return .registerDebugHolder (nat j "client_id") (nat j "generation") (nat j "holder_id")
  | "release_debug_holder" =>
    return .releaseDebugHolder (nat j "client_id") (nat j "generation") (nat j "holder_id")
  | "relay_read_only_gdb" =>
    let payload ← field String j "payload"
    return .relayReadOnlyGdb payload
  | other => .error s!"unknown control op '{other}'"

private def controlStateJson (s : Crucible.Control.State) : Json :=
  Json.mkObj
    [("lifecycle", Json.str (lifecycleName s.lifecycle)),
     ("canonical_state_version", Json.num s.canonicalStateVersion),
     ("active_lease_count", Json.num s.activeLeases.length),
     ("forwarded_read_only_packets", Json.num s.forwardedReadOnlyPackets),
     ("read_only_gdb_violations", Json.num s.readOnlyGdbViolations),
     ("observer_mutation_violations", Json.num s.observerMutationViolations)]

/-! ## `Crucible.DebugGateway` codecs -/

private def swapPhaseName : Crucible.DebugGateway.SwapPhase → String
  | .idle => "idle"
  | .staging => "staging"
  | .verified => "verified"
  | .releasePending => "release_pending"

private def gatewayRefusalName : Crucible.DebugGateway.Refusal → String
  | .candidateAlreadyPrepared => "candidate_already_prepared"
  | .oldBackendStillPendingRelease => "old_backend_still_pending_release"
  | .noPreparedCandidate => "no_prepared_candidate"
  | .candidateNotVerified => "candidate_not_verified"
  | .replacementBoundaryDirty => "replacement_boundary_dirty"
  | .unknownPreparedGeneration => "unknown_prepared_generation"
  | .noOldBackendToRelease => "no_old_backend_to_release"

private def parseGatewayEvent (j : Json) : Except String Crucible.DebugGateway.Event := do
  let op ← field String j "op"
  match op with
  | "prepare_backend" => return .prepareBackend (nat j "endpoint_id")
  | "verify_candidate" => return .verifyCandidate
  | "commit_swap" => return .commitSwap (nat j "generation")
  | "release_old_backend" => return .releaseOldBackend
  | "abort_prepared" => return .abortPrepared (nat j "generation")
  | "set_boundary_clean" => return .setBoundaryClean (fieldOr Bool j "clean" true)
  | "client_observe_active" => return .clientObserveActive
  | other => .error s!"unknown debug-gateway op '{other}'"

private def slotJson (slot : Crucible.DebugGateway.BackendSlot) : Json :=
  Json.mkObj
    [("generation", Json.num slot.generation),
     ("endpoint_id", Json.num slot.endpointId),
     ("verified", Json.bool slot.verified)]

private def gatewayStateJson (s : Crucible.DebugGateway.State) : Json :=
  Json.mkObj
    [("phase", Json.str (swapPhaseName s.phase)),
     ("next_generation", Json.num s.nextGeneration),
     ("active", optJson slotJson s.active),
     ("prepared", optJson slotJson s.prepared),
     ("old_pending_release", optJson slotJson s.oldPendingRelease),
     ("boundary_clean", Json.bool s.boundaryClean),
     ("swaps_completed", Json.num s.swapsCompleted),
     ("rollbacks_completed", Json.num s.rollbacksCompleted),
     ("half_swapped_observations", Json.num s.halfSwappedObservations)]

/-! ## Vector commands `"control"` and `"debug-gateway"` -/

/-- Vector command runner for `"control"`. -/
def runControl (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "machine"
  match mode with
  | "gdb_filter" =>
    let packets := fieldOr (List String) input "packets" []
    let results := packets.map (fun p =>
      Json.mkObj [("payload", Json.str p), ("allowed", Json.bool (Crucible.Control.isReadOnlyGdbPacket p))])
    return Json.mkObj
      [("mode", Json.str "gdb_filter"),
       ("results", listJson id results)]
  | "machine" =>
    let initLc ← parseLifecycle (fieldOr String input "initial_lifecycle" "loaded")
    let rules : Crucible.Control.Rules :=
      { enforceLeaseExclusivity := fieldOr Bool input "enforce_lease_exclusivity" true
        enforceReadOnlyGdbFilter := fieldOr Bool input "enforce_read_only_gdb_filter" true
        enforceObserverReadOnly := fieldOr Bool input "enforce_observer_read_only" true }
    let events ← (items input "steps").mapM parseControlEvent
    let m := Crucible.Control.machineWith rules
    let (verdicts, finalState) := m.replay (Crucible.Control.State.init initLc) events
    let vJson : Option Crucible.Control.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (controlRefusalName r))]
    return Json.mkObj
      [("mode", Json.str "machine"),
       ("steps", listJson vJson verdicts),
       ("state", controlStateJson finalState)]
  | other => .error s!"unknown control vector mode '{other}'"

/-- Vector command runner for `"debug-gateway"`. -/
def runDebugGateway (input : Json) : Except String Json := do
  let rules : Crucible.DebugGateway.Rules :=
    { requireVerifiedBeforeSwap := fieldOr Bool input "require_verified_before_swap" true
      requireOldReleasedBeforeStage := fieldOr Bool input "require_old_released_before_stage" true }
  let events ← (items input "steps").mapM parseGatewayEvent
  let m := Crucible.DebugGateway.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.DebugGateway.State.init events
  let vJson : Option Crucible.DebugGateway.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (gatewayRefusalName r))]
  return Json.mkObj
    [("steps", listJson vJson verdicts),
     ("state", gatewayStateJson finalState)]

/-- Vector commands exported by `Reference.Control`. -/
def commands : List Reference.Command :=
  [("control", runControl), ("debug-gateway", runDebugGateway)]

/-! ## Live stateful `"control-session"` `OracleModel` -/

private def allSessionCommands : List Crucible.Control.SessionCommandKind :=
  [.start, .continueRun, .pause, .stepQuantum, .stepEvent, .stepAssertion,
   .stepTimer, .stepDuration, .setBreakpoint, .removeBreakpoint, .createSavepoint,
   .fork, .query, .stop, .exhaustBudget, .attachGdb, .debugGoto,
   .debugReverseStep, .debugReverseContinue, .debugForkNonCanonical, .guestIntrospection]

private def findCommandConnecting (fromSt toSt : Crucible.Control.SessionLifecycle)
    (readOnly : Bool) : Option Crucible.Control.SessionCommandKind :=
  allSessionCommands.find? fun cmd =>
    (!readOnly || Crucible.Control.isReadOnlyCommand cmd) &&
      Crucible.Control.lifecycle_transition fromSt cmd == .accepted toSt

private structure LiveControlState where
  controlRules : Crucible.Control.Rules
  gatewayRules : Crucible.DebugGateway.Rules
  sessions : List (String × Crucible.Control.State)
  gateways : List (String × Crucible.DebugGateway.State)
  defaultControl : Crucible.Control.State
  defaultGateway : Crucible.DebugGateway.State

private def LiveControlState.init (cfg : Json) : LiveControlState where
  controlRules :=
    { enforceLeaseExclusivity := fieldOr Bool cfg "enforce_lease_exclusivity" true
      enforceReadOnlyGdbFilter := fieldOr Bool cfg "enforce_read_only_gdb_filter" true
      enforceObserverReadOnly := fieldOr Bool cfg "enforce_observer_read_only" true }
  gatewayRules :=
    { requireVerifiedBeforeSwap := fieldOr Bool cfg "require_verified_before_swap" true
      requireOldReleasedBeforeStage := fieldOr Bool cfg "require_old_released_before_stage" true }
  sessions := []
  gateways := []
  defaultControl := Crucible.Control.State.init .loaded
  defaultGateway := Crucible.DebugGateway.State.init

private def LiveControlState.toJson (s : LiveControlState) : Json :=
  Json.mkObj
    [("default_control", controlStateJson s.defaultControl),
     ("default_gateway", gatewayStateJson s.defaultGateway),
     ("tracked_sessions", Json.num s.sessions.length),
     ("tracked_gateways", Json.num s.gateways.length)]

private def stepLiveControlEvent (s : LiveControlState) (ev : Json) :
    Except String (Bool × Option String × LiveControlState) := do
  let kind ← field String ev "kind"
  let ctrlM := Crucible.Control.machineWith s.controlRules
  let gwM := Crucible.DebugGateway.machineWith s.gatewayRules
  match kind with
  | "session_lifecycle_transition" =>
    let sessionId ← idToString ev "session_id"
    let fromSt ← parseLifecycle (← field String ev "from_state")
    let toSt ← parseLifecycle (← field String ev "to_state")
    let readOnly ← field Bool ev "read_only"
    let cur := (s.sessions.lookup sessionId).getD (Crucible.Control.State.init fromSt)
    if cur.lifecycle != fromSt then
      return (false, some "session_state_mismatch", s)
    if readOnly && fromSt != toSt then
      return (false, some "read_only_observer_forbidden", s)
    match findCommandConnecting fromSt toSt readOnly with
    | none =>
      return (false, some "invalid_lifecycle_transition", s)
    | some cmd =>
      match ctrlM.attempt cur (.sessionCommand cmd readOnly) with
      | (some r, _) => return (false, some (controlRefusalName r), s)
      | (none, nextC) =>
        let nextSessions := setAssoc sessionId nextC s.sessions
        return (true, none, { s with sessions := nextSessions, defaultControl := nextC })
  | "debug_gateway_swap" =>
    let gatewayId ← idToString ev "gateway_id"
    let phase ← field String ev "phase"
    let generation ← field Nat ev "generation"
    let atomic ← field Bool ev "atomic"
    if !atomic then
      return (false, some "non_atomic_swap", s)
    let cur := (s.gateways.lookup gatewayId).getD Crucible.DebugGateway.State.init
    if generation < cur.nextGeneration && phase != "release_old" && phase != "released" then
      return (false, some "generation_regression", s)
    match phase with
    | "staging" =>
      match gwM.attempt cur (.prepareBackend generation) with
      | (some r, _) => return (false, some (gatewayRefusalName r), s)
      | (none, nextG) =>
        let nextGws := setAssoc gatewayId nextG s.gateways
        return (true, none, { s with gateways := nextGws, defaultGateway := nextG })
    | "prepared" | "prepare" =>
      -- `DebugGateway::prepare_backend_observed` registers an already-validated candidate.
      let baseCur :=
        if cur.phase == .releasePending then (gwM.attempt cur .releaseOldBackend).2 else cur
      match gwM.attempt baseCur (.prepareBackend generation) with
      | (some r, _) => return (false, some (gatewayRefusalName r), s)
      | (none, stagedG) =>
        match gwM.attempt stagedG .verifyCandidate with
        | (some r, _) => return (false, some (gatewayRefusalName r), s)
        | (none, nextG) =>
          let nextGws := setAssoc gatewayId nextG s.gateways
          return (true, none, { s with gateways := nextGws, defaultGateway := nextG })
    | "verified" | "hydrated" | "verify" =>
      if cur.phase == .verified then
        return (true, none, s)
      match gwM.attempt cur .verifyCandidate with
      | (some r, _) => return (false, some (gatewayRefusalName r), s)
      | (none, nextG) =>
        let nextGws := setAssoc gatewayId nextG s.gateways
        return (true, none, { s with gateways := nextGws, defaultGateway := nextG })
    | "swapped" | "committed" | "commit" =>
      match gwM.attempt cur (.commitSwap generation) with
      | (some r, _) => return (false, some (gatewayRefusalName r), s)
      | (none, nextG) =>
        let nextGws := setAssoc gatewayId nextG s.gateways
        return (true, none, { s with gateways := nextGws, defaultGateway := nextG })
    | "released" | "release_old" | "idle" =>
      if cur.phase == .releasePending then
        match gwM.attempt cur .releaseOldBackend with
        | (some r, _) => return (false, some (gatewayRefusalName r), s)
        | (none, nextG) =>
          let nextGws := setAssoc gatewayId nextG s.gateways
          return (true, none, { s with gateways := nextGws, defaultGateway := nextG })
      else if cur.active.isSome then
        let nextG := { cur with active := none }
        let nextGws := setAssoc gatewayId nextG s.gateways
        return (true, none, { s with gateways := nextGws, defaultGateway := nextG })
      else
        return (false, some "no_old_backend_to_release", s)
    | "aborted" | "rolled_back" | "abort" =>
      match gwM.attempt cur (.abortPrepared generation) with
      | (some r, _) => return (false, some (gatewayRefusalName r), s)
      | (none, nextG) =>
        let nextGws := setAssoc gatewayId nextG s.gateways
        return (true, none, { s with gateways := nextGws, defaultGateway := nextG })
    | other => .error s!"unknown debug_gateway_swap phase '{other}'"
  | other => .error s!"unknown live control-session event kind '{other}'"

private def stepAbstractControlEvent (s : LiveControlState) (ev : Json) :
    Except String (Bool × Option String × LiveControlState) := do
  let op ← field String ev "op"
  match op with
  | "session_command" | "register_debug_holder" | "release_debug_holder" | "relay_read_only_gdb" =>
    let e ← parseControlEvent ev
    let m := Crucible.Control.machineWith s.controlRules
    match m.attempt s.defaultControl e with
    | (none, nextC) => return (true, none, { s with defaultControl := nextC })
    | (some r, _) => return (false, some (controlRefusalName r), s)
  | "prepare_backend" | "verify_candidate" | "commit_swap" | "release_old_backend"
  | "abort_prepared" | "set_boundary_clean" | "client_observe_active" =>
    let e ← parseGatewayEvent ev
    let m := Crucible.DebugGateway.machineWith s.gatewayRules
    match m.attempt s.defaultGateway e with
    | (none, nextG) => return (true, none, { s with defaultGateway := nextG })
    | (some r, _) => return (false, some (gatewayRefusalName r), s)
  | other => .error s!"unknown abstract control-session op '{other}'"

/-- Stateful oracle backend for `"control-session"` (`required_channels: [lifecycle]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "control-session"
  oracleId := "crucible-model/control-session"
  oracleDigest := "crucible-model:v1:control-session"
  requiredChannels := [{ channel := .lifecycle, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveControlState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveControlState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveControlEvent st evJson
            else
              stepAbstractControlEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Control
