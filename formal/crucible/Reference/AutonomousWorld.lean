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
import Crucible.Crypto.Blake3
import Crucible.Device.AcceleratorExec
import Crucible.Engine.AutonomousWorld
import Crucible.Engine.ClosedWorld
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.NetworkAdapter
import Crucible.Engine.FaultSignal.StorageAdapter
import Crucible.Engine.FaultSignal.Values
import Crucible.Engine.Scheduler.WorldReducer
import Crucible.Engine.StateRootV0
import Reference.Accelerator
import Reference.CpuFaultSlices
import Reference.FaultAdaptersAbi
import Reference.GuestTape
import Reference.Json
import Reference.RrClock
import Reference.Run
import Reference.SignalEval

/-!
# Reference command `"autonomous-world"` and CLI `crucible-model run-autonomous`

Exposes:

1. Vector command `"autonomous-world"` executing standalone closed-world
   scenarios via `Crucible.Engine.AutonomousWorld.runAutonomousWorld` with zero
   pre-recorded guest tape, plus optional round-trip replay equivalence checking
   through `Crucible.Engine.ClosedWorld.diffClosedWorld`.
2. Direct CLI subcommand:
   `crucible-model run-autonomous <scenario.json> [--resolution event|fault-boundary] [--verify-replay]`
   printing a canonical JSON summary and exiting `0` on success, `1` on
   simulation divergence or replay mismatch, and `2` on CLI usage errors.
-/

open Lean
open Crucible.Engine.AutonomousWorld
open Crucible.Engine.ClosedWorld
  (ClosedWorldResolution ClosedWorldState ClosedWorldTape CLOSED_WORLD_TAPE_SCHEMA
   assocLookup diffClosedWorld enrichClosedWorldSnapshot routeEffectKind)
open Crucible.Engine.FaultSignal.Catalog (EffectKind FaultPhase FaultTargetKind)
open Crucible.Engine.FaultSignal.NetworkAdapter (NetworkAction)
open Crucible.Engine.FaultSignal.StorageAdapter (StorageAction)
open Crucible.Engine.FaultSignal.Values (SignalValue)
open Crucible.Engine.StateRootV0
  (DiffRunMode DiffRunOutcome DivergenceReport QuantumDigestSnapshot snapshotOfWorld)

namespace Reference.AutonomousWorld

/-! ## JSON helper utilities -/

private def parseU64 (j : Json) (key : String) (default : UInt64 := 0) : UInt64 :=
  UInt64.ofNat (fieldOr Nat j key default.toNat)

private def mergeJsonObj (base : Json) (overrides : List (String × Json)) : Json :=
  match base with
  | .obj m =>
    let merged := overrides.foldl (fun acc (k, v) => acc.insert k v) m
    .obj merged
  | _ => Json.mkObj overrides

private def parseLinkDestinations (j : Json) : Except String (List (String × String)) := do
  match Reference.GuestTape.fieldOptObj j "link_destinations" with
  | none => return []
  | some (.arr arr) =>
    arr.toList.mapM fun entry => do
      let linkId ← field String entry "link_id"
      let dst ←
        match fieldOpt String entry "destination_node" with
        | some s => pure s
        | none =>
          match fieldOpt String entry "to_node" with
          | some s => pure s
          | none =>
            match fieldOpt String entry "target_node" with
            | some s => pure s
            | none => field String entry "node_id"
      return (linkId, dst)
  | some (.obj m) =>
    let pairs := m.foldl (fun (acc : List (String × Json)) k v => acc ++ [(k, v)]) []
    pairs.mapM fun (linkId, v) => do
      match v with
      | .str dst => return (linkId, dst)
      | _ => throw s!"link_destinations['{linkId}'] must be a string node_id"
  | some _ => throw "'link_destinations' must be a JSON array or object"

private def parseFaultTargetKindOpt (primary fallback : Json) :
    Except String (Option FaultTargetKind) :=
  let raw :=
    (fieldOpt String primary "target_kind").orElse
      (fun _ => fieldOpt String fallback "target_kind")
  match raw with
  | none => .ok none
  | some s =>
    match FaultTargetKind.fromStr? s with
    | some tk => .ok (some tk)
    | none => .error s!"unknown target_kind '{s}'"

private def parseFaultPhaseOpt (primary fallback : Json) :
    Except String (Option FaultPhase) :=
  let raw :=
    (fieldOpt String primary "phase").orElse
      (fun _ => fieldOpt String fallback "phase")
  match raw with
  | none => .ok none
  | some s =>
    match FaultPhase.fromStr? s with
    | some ph => .ok (some ph)
    | none => .error s!"unknown phase '{s}'"

/-! ## Fault-binding JSON parsers -/

private def parseBindingTrigger (j : Json) : Except String BindingTrigger := do
  let kind := fieldOr String j "kind" "always_active"
  match kind with
  | "always_active" | "always" => return .alwaysActive
  | "bool_true" => return .boolTrue
  | "uint64_at_least" | "u64_at_least" =>
    let v ← field Nat j "value"
    return .uint64AtLeast (UInt64.ofNat v)
  | "int64_at_least" | "i64_at_least" =>
    let v ← field Int j "value"
    return .int64AtLeast (Int64.ofInt v)
  | "rational_at_least" =>
    let num ← field Int j "num"
    let den ← field Nat j "den"
    return .rationalAtLeast num den
  | other => .error s!"unknown binding trigger kind '{other}'"

private def parseNodeFaultDispatch (j : Json) : Except String NodeFaultDispatch := do
  let sub ← field String j "subsystem"
  let evJson := (Reference.GuestTape.fieldOptObj j "event").getD j
  match sub with
  | "rr" | "rr_machine" =>
    return .rr (← Reference.RrClock.parseRrEvent evJson)
  | "clock" | "clock_model" =>
    return .clock (← Reference.RrClock.parseClockEvent evJson)
  | "memory" | "memory_fault_bus" =>
    return .memory (← Reference.CpuFaultSlices.parseMemoryBusEvent evJson)
  | "register" | "register_file" =>
    return .register (← Reference.CpuFaultSlices.parseRegisterEvent evJson)
  | "interrupt" | "interrupt_model" =>
    return .interrupt (← Reference.CpuFaultSlices.parseInterruptEvent evJson)
  | "instruction" | "instruction_boundary" =>
    return .instruction (← Reference.CpuFaultSlices.parseInstructionEvent evJson)
  | "accelerator" | "accelerator_exec" =>
    let devId :=
      match fieldOpt String j "device_id" with
      | some s => s
      | none => fieldOr String j "accelerator_id" "accelerator-0"
    return .accelerator devId (← Reference.Accelerator.parseAcceleratorEvent evJson none)
  | other => .error s!"unknown node fault dispatch subsystem '{other}'"

private def parseFaultBindingAction (j : Json) : Except String FaultBindingAction := do
  let kind ← field String j "kind"
  let effectKey ←
    match fieldOpt String j "effect_key" with
    | some s => pure s
    | none => field String j "effect"
  let effectKind ←
    match EffectKind.fromKey? effectKey with
    | some k => pure k
    | none => throw s!"unknown EffectKind '{effectKey}'"
  let paramsJson := (Reference.GuestTape.fieldOptObj j "params").getD j
  match kind with
  | "network" =>
    let tk ← parseFaultTargetKindOpt j paramsJson
    let ph ← parseFaultPhaseOpt j paramsJson
    if routeEffectKind effectKind != .networkExec then
      -- Defer subsystem mismatch to `validateFaultBindingAction` so execution
      -- reports a structured fail-closed `invalid_binding_action` divergence.
      let dummy : NetworkAction :=
        { effectKind, targetKind := tk, phase := ph, spec := .availability .up true .preserve }
      return .network effectKind dummy
    else
      let spec ← Reference.FaultAdaptersAbi.parseNetworkSpec effectKind paramsJson
      return .network effectKind { effectKind, targetKind := tk, phase := ph, spec }
  | "storage" =>
    let tk ← parseFaultTargetKindOpt j paramsJson
    let ph ← parseFaultPhaseOpt j paramsJson
    let sub := routeEffectKind effectKind
    if sub != .blockExec && sub != .ninepExec then
      let dummy : StorageAction :=
        { effectKind, targetKind := tk, phase := ph, spec := .availability .online }
      return .storage effectKind dummy
    else
      let spec ← Reference.FaultAdaptersAbi.parseStorageSpec effectKind paramsJson
      return .storage effectKind { effectKind, targetKind := tk, phase := ph, spec }
  | "node" =>
    let phase := fieldOr Nat j "phase" 1
    let dispJson := (Reference.GuestTape.fieldOptObj j "dispatch").getD j
    let dispatch ← parseNodeFaultDispatch dispJson
    return .node effectKind phase dispatch
  | other => .error s!"unknown fault binding action kind '{other}'"

private def parseFaultBindingRule (j : Json) : Except String FaultBindingRule := do
  let ruleId ← field String j "rule_id"
  let signalOutput := fieldOr String j "signal_output" ""
  let targetNode? := fieldOpt String j "target_node"
  let trigger ←
    match Reference.GuestTape.fieldOptObj j "trigger" with
    | some tj => parseBindingTrigger tj
    | none => pure .alwaysActive
  let actionJson ←
    match Reference.GuestTape.fieldOptObj j "action" with
    | some aj => pure aj
    | none => throw s!"missing 'action' in fault binding rule '{ruleId}'"
  let action ← parseFaultBindingAction actionJson
  let fireOnce := fieldOr Bool j "fire_once" false
  return { ruleId, signalOutput, targetNode?, trigger, action, fireOnce }

/-! ## `AutomatonGuest` JSON parsers -/

private def parseAutomatonTrigger (j : Json) : Except String AutomatonTrigger := do
  let kind := fieldOr String j "kind" "always"
  match kind with
  | "always" => return .always
  | "step_index_equals" =>
    let idx :=
      match fieldOpt Nat j "step_index" with
      | some n => n
      | none => fieldOr Nat j "index" 0
    return .stepIndexEquals idx
  | "has_rx_frame" =>
    return .hasRxFrame (fieldOpt String j "link_id")
  | "min_clock_nanos" =>
    let ns ←
      match fieldOpt Nat j "min_nanos" with
      | some n => pure n
      | none => field Nat j "value"
    return .minClockNanos ns
  | other => .error s!"unknown automaton trigger kind '{other}'"

private def parseTelemetryItems (j : Json) : Except String (List (String × SignalValue)) := do
  let raw :=
    let t := items j "telemetry"
    if t.isEmpty then items j "signal_inputs" else t
  raw.mapM fun sj => do
    let name ← field String sj "name"
    let valJson ← sj.getObjVal? "value"
    let val ← Reference.SignalEval.parseSignalValue valJson
    return (name, val)

private def parseAutomatonRule (nodeId : String) (j : Json) : Except String AutomatonRule := do
  let ruleId := fieldOr String j "rule_id" ""
  let trigger ←
    match Reference.GuestTape.fieldOptObj j "trigger" with
    | some tj => parseAutomatonTrigger tj
    | none => pure .always
  let advanceIcount := parseU64 j "advance_icount" 1
  let allowOverrun := fieldOr Bool j "allow_overrun" false
  let fireOnce := fieldOr Bool j "fire_once" false
  -- Reuse `Reference.GuestTape.parseGuestStepRecord` for frames, block ops, 9P ops,
  -- proposed events, and console output.
  let txAlias :=
    match Reference.GuestTape.fieldOptObj j "tx_frames" with
    | some v => v
    | none => (Reference.GuestTape.fieldOptObj j "emitted_frames").getD (Json.arr #[])
  let evAlias :=
    match Reference.GuestTape.fieldOptObj j "events" with
    | some v => v
    | none => (Reference.GuestTape.fieldOptObj j "proposed_events").getD (Json.arr #[])
  let normalized := mergeJsonObj j
    [("node_id", Json.str nodeId),
     ("tx_frames", txAlias),
     ("events", evAlias)]
  let parsedBase ← Reference.GuestTape.parseGuestStepRecord 0 normalized
  let acceleratorEvents ← (items j "accelerator_events").mapM fun aj => do
    let accelId :=
      match fieldOpt String aj "accelerator_id" with
      | some id => id
      | none =>
        match fieldOpt String aj "device_id" with
        | some id => id
        | none => fieldOr String aj "device" "accelerator-0"
    let evJson :=
      if (fieldOpt String aj "op").isSome then aj
      else (Reference.GuestTape.fieldOptObj aj "event").getD aj
    let ev ← Reference.Accelerator.parseAcceleratorEvent evJson none
    return (accelId, ev)
  let rrEvents ← (items j "rr_events").mapM Reference.RrClock.parseRrEvent
  let clockEvents ← (items j "clock_events").mapM Reference.RrClock.parseClockEvent
  let memoryEvents ← (items j "memory_events").mapM Reference.CpuFaultSlices.parseMemoryBusEvent
  let registerEvents ← (items j "register_events").mapM Reference.CpuFaultSlices.parseRegisterEvent
  let interruptEvents ← (items j "interrupt_events").mapM Reference.CpuFaultSlices.parseInterruptEvent
  let instructionEvents ← (items j "instruction_events").mapM Reference.CpuFaultSlices.parseInstructionEvent
  let telemetry ← parseTelemetryItems j
  let physicalStop := fieldOpt String j "physical_stop"
  return {
    ruleId
    trigger
    advanceIcount
    allowOverrun
    emittedFrames := parsedBase.txFrames
    blockOps := parsedBase.blockOps
    ninepOps := parsedBase.ninepOps
    acceleratorEvents
    rrEvents
    clockEvents
    memoryEvents
    registerEvents
    interruptEvents
    instructionEvents
    consoleOutput := parsedBase.consoleOutput
    proposedEvents := parsedBase.events
    telemetry
    physicalStop
    fireOnce
  }

private def parseAutomatonGuest (j : Json) : Except String AutomatonGuest := do
  let defaultAdvance := parseU64 j "default_advance_icount" 1
  let programs ← (items j "programs").mapM fun pj => do
    let nodeId ← field String pj "node_id"
    let nodeDefault := parseU64 pj "default_advance_icount" defaultAdvance
    let rules ← (items pj "rules").mapM (parseAutomatonRule nodeId)
    return { nodeId, rules, defaultAdvanceIcount := nodeDefault }
  return { programs, defaultAdvanceIcount := defaultAdvance }

/-! ## Scenario runner and replay equivalence verifier -/

private def hydrateInitialClosedWorldState
    (scenario : Json)
    (resolution : ClosedWorldResolution) : Except String ClosedWorldState := do
  let initObj := (Reference.GuestTape.fieldOptObj scenario "initial_state").getD scenario
  let wrapped := mergeJsonObj initObj
    [("schema", Json.str CLOSED_WORLD_TAPE_SCHEMA),
     ("steps", Json.arr #[])]
  let tape ← Reference.Accelerator.parseClosedWorldTape wrapped (some resolution)
  return tape.initialState

private def finalSnapshotOfRun (res : AutonomousRunResult AutomatonGuest) : QuantumDigestSnapshot :=
  match res.snapshots.reverse with
  | last :: _ => last
  | [] =>
    let st := res.finalState.closed
    enrichClosedWorldSnapshot st (snapshotOfWorld st.stateRootConfig st.world 0 none)

private def renderNodeCounters (st : ClosedWorldState) : Json :=
  listJson (fun n =>
    let hangActive :=
      match assocLookup n.nodeId st.rrMachines with
      | some rr => rr.hangActive
      | none => false
    let lifecycleRunnable :=
      match assocLookup n.nodeId st.rrMachines with
      | some rr => rr.lifecycleState.isRunnable
      | none => true
    Json.mkObj
      [("node_id", Json.str n.nodeId),
       ("counter", Json.num n.counter.toNat),
       ("hang_active", Json.bool hangActive),
       ("lifecycle_runnable", Json.bool lifecycleRunnable)])
    st.world.nodes

private def renderFiredBindings (bindings : List (UInt64 × String)) : Json :=
  listJson (fun (q, rid) =>
    Json.mkObj [("quantum_index", Json.num q.toNat), ("rule_id", Json.str rid)])
    bindings

private def verifyRecordedTapeReplay
    (res : AutonomousRunResult AutomatonGuest)
    (finalSnap : QuantumDigestSnapshot) : Bool × Json :=
  match diffClosedWorld res.recordedTape .verifyCheckpoints with
  | .diverged div processed =>
    (false, Json.mkObj
      [("ok", Json.bool false),
       ("quanta_processed", Json.num processed.toNat),
       ("divergence", Reference.GuestTape.renderDivergence div)])
  | .ok replayQuanta replayFinal _ _ =>
    let quantaMatched := replayQuanta.toNat == res.quantaExecuted
    let rootMatched := replayFinal.stateRootV0Hex == finalSnap.stateRootV0Hex
    let subMatched := replayFinal.submachineDigestHex == finalSnap.submachineDigestHex
    let allOk := quantaMatched && rootMatched && subMatched
    (allOk, Json.mkObj
      [("ok", Json.bool allOk),
       ("quanta_matched", Json.bool quantaMatched),
       ("state_root_v0_matched", Json.bool rootMatched),
       ("submachine_digest_matched", Json.bool subMatched),
       ("replay_quanta", Json.num replayQuanta.toNat),
       ("replay_state_root_v0_hex", Json.str replayFinal.stateRootV0Hex),
       ("replay_submachine_digest_hex",
         optJson Json.str replayFinal.submachineDigestHex)])

/-- Evaluates one autonomous closed-world scenario JSON document, returning
`(okFlag, renderedJson)`. Fails closed on unsupported resolutions (including
`"instruction"`), invalid fault bindings, guest ceiling overruns, submachine
guard refusals, or replay verification mismatches. -/
def runAutonomousScenario
    (input : Json)
    (resolutionOverride? : Option ClosedWorldResolution := none)
    (verifyReplayOverride? : Option Bool := none) : Except String (Bool × Json) := do
  let scenario := (Reference.GuestTape.fieldOptObj input "scenario").getD input
  let resResult : Except String ClosedWorldResolution :=
    match resolutionOverride? with
    | some r => .ok r
    | none =>
      let resStr := fieldOr String scenario "resolution" "fault-boundary"
      Reference.Accelerator.parseClosedWorldResolution resStr
  match resResult with
  | .error resErr =>
    let div : DivergenceReport :=
      { quantumIndex := 0
        subsystem := "resolution"
        field := "resolution"
        expected := "event | fault-boundary"
        actual := resErr }
    return (false, Json.mkObj
      [("ok", Json.bool false),
       ("stop_reason", Json.str "diverged"),
       ("quanta_executed", Json.num 0),
       ("divergence", Reference.GuestTape.renderDivergence div)])
  | .ok resolution =>
    let initClosed ← hydrateInitialClosedWorldState scenario resolution
    let linkDestinations ← parseLinkDestinations scenario
    let faultBindings ← (items scenario "fault_bindings").mapM parseFaultBindingRule
    let maxQuanta := fieldOr Nat scenario "max_quanta" 32
    let stopOnAssertionViolation := fieldOr Bool scenario "stop_on_assertion_violation" false
    let verifyReplay :=
      match verifyReplayOverride? with
      | some b => b
      | none => fieldOr Bool scenario "verify_replay" false
    let guest ←
      match Reference.GuestTape.fieldOptObj scenario "automaton_guest" with
      | some gj => parseAutomatonGuest gj
      | none => pure {}
    let cfg : AutonomousWorldConfig :=
      { resolution
        linkDestinations
        faultBindings
        maxQuanta
        stopOnAssertionViolation }
    let initRt : AutonomousRuntimeState AutomatonGuest :=
      { closed := initClosed, guest }
    let res := runAutonomousWorld cfg AutomatonGuest.model initRt
    let finalSnap := finalSnapshotOfRun res
    match res.stopReason with
    | .diverged div =>
      return (false, Json.mkObj
        [("ok", Json.bool false),
         ("resolution", Json.str resolution.label),
         ("stop_reason", Json.str res.stopReason.label),
         ("quanta_executed", Json.num res.quantaExecuted),
         ("fired_bindings", renderFiredBindings res.firedBindings),
         ("node_counters", renderNodeCounters res.finalState.closed),
         ("divergence", Reference.GuestTape.renderDivergence div)])
    | _ =>
      let (replayOk, replayFields) :=
        if verifyReplay then
          let (rok, rj) := verifyRecordedTapeReplay res finalSnap
          (rok, [("replay_verification", rj)])
        else
          (true, [])
      let baseFields : List (String × Json) :=
        [("ok", Json.bool replayOk),
         ("resolution", Json.str resolution.label),
         ("stop_reason", Json.str res.stopReason.label),
         ("quanta_executed", Json.num res.quantaExecuted),
         ("fired_bindings", renderFiredBindings res.firedBindings),
         ("node_counters", renderNodeCounters res.finalState.closed),
         ("final", Reference.GuestTape.renderSnapshot finalSnap)]
      return (replayOk, Json.mkObj (baseFields ++ replayFields))

/-- Vector command runner for `"autonomous-world"`. -/
def runAutonomousWorldCommand (input : Json) : Except String Json := do
  let (_, j) ← runAutonomousScenario input none none
  return j

/-- Vector commands contributed by `Reference.AutonomousWorld`. -/
def commands : List Command :=
  [("autonomous-world", runAutonomousWorldCommand)]

/-! ## Direct CLI `crucible-model run-autonomous` -/

private partial def readAllStdin : IO String := do
  let stdin ← IO.getStdin
  let rec loop (acc : ByteArray) : IO ByteArray := do
    let chunk ← stdin.read 65536
    if chunk.size == 0 then
      return acc
    loop (acc ++ chunk)
  let bytes ← loop ByteArray.empty
  match String.fromUTF8? bytes with
  | some s => return s
  | none => throw <| IO.userError "stdin is not valid UTF-8"

private def parseCliArgs :
    List String → Option ClosedWorldResolution → Option Bool → Option String →
    Except String (Option ClosedWorldResolution × Option Bool × String)
  | [], _, _, none => .error "missing <SCENARIO_FILE | ->"
  | [], res?, verify?, some path => .ok (res?, verify?, path)
  | "--verify-replay" :: rest, res?, _, path =>
    parseCliArgs rest res? (some true) path
  | "--resolution" :: val :: rest, _, verify?, path => do
    let res ← Reference.Accelerator.parseClosedWorldResolution val
    parseCliArgs rest (some res) verify? path
  | "--formal-resolution" :: val :: rest, _, verify?, path => do
    let res ← Reference.Accelerator.parseClosedWorldResolution val
    parseCliArgs rest (some res) verify? path
  | ["--resolution"], _, _, _ =>
    .error "missing value for '--resolution' (expected 'event' or 'fault-boundary')"
  | ["--formal-resolution"], _, _, _ =>
    .error "missing value for '--formal-resolution' (expected 'event' or 'fault-boundary')"
  | arg :: rest, res?, verify?, path =>
    if arg.startsWith "--resolution=" then do
      let val := (arg.drop 13).toString
      let res ← Reference.Accelerator.parseClosedWorldResolution val
      parseCliArgs rest (some res) verify? path
    else if arg.startsWith "--formal-resolution=" then do
      let val := (arg.drop 20).toString
      let res ← Reference.Accelerator.parseClosedWorldResolution val
      parseCliArgs rest (some res) verify? path
    else if arg.startsWith "--" then
      .error s!"unknown run-autonomous flag '{arg}'"
    else
      match path with
      | none => parseCliArgs rest res? verify? (some arg)
      | some _ => .error s!"unexpected extra argument '{arg}'"

/-- Entry point for
`crucible-model run-autonomous <scenario.json> [--resolution event|fault-boundary] [--verify-replay]`.
Exits `0` on success, `1` on divergence/replay mismatch/invalid scenario, and `2` on CLI usage error. -/
def runAutonomousCli (args : List String) : IO UInt32 := do
  match parseCliArgs args none none none with
  | .error msg =>
    IO.eprintln s!"usage: crucible-model run-autonomous <scenario.json | -> [--resolution event|fault-boundary] [--verify-replay]\nerror: {msg}"
    return 2
  | .ok (resOverride?, verifyOverride?, path) =>
    let text ←
      if path == "-" then
        readAllStdin
      else
        IO.FS.readFile path
    match Json.parse text with
    | .error errMsg =>
      IO.eprintln s!"invalid scenario JSON: {errMsg}"
      return 1
    | .ok j =>
      match runAutonomousScenario j resOverride? verifyOverride? with
      | .error errMsg =>
        IO.eprintln s!"autonomous scenario parse error: {errMsg}"
        return 1
      | .ok (okFlag, rendered) =>
        IO.println (Layout.render rendered)
        return if okFlag then 0 else 1

end Reference.AutonomousWorld
