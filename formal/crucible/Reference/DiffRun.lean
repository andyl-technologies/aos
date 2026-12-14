import Crucible.Core.RngExec
import Crucible.Crypto.Blake3
import Crucible.Device.NetLinkExec
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.NetworkAdapter
import Crucible.Engine.FaultSignal.StorageAdapter
import Crucible.Engine.Scheduler.EventCodec
import Crucible.Engine.Scheduler.WorldReducer
import Crucible.Engine.StateRootV0
import Crucible.Engine.Trigger.ConditionsExec
import Reference.DeviceExec
import Reference.FaultAdaptersAbi
import Reference.Json
import Reference.Run
import Reference.WorldReducer

/-!
# Reference command `"state-root-diff-run"` and CLI `crucible-model diff-run`

Exposes:

1. Vector command `"state-root-diff-run"` dispatching on `"mode"`:
   * `"state_root_v0"` — computes the exact 10-part BLAKE3 `StateRootV0`
     matching `crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs`
     byte-for-byte.
   * `"diff_run"` — evaluates a closed-world `crucible.guest-tape.v1`
     `GuestTape` through M11's `WorldReducer` and M5's verified
     `Bisection.bisect`.
2. Direct CLI subcommand:
   `crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] <TAPE_FILE | ->`
   reading a `crucible.guest-tape.v1` JSON tape from `<TAPE_FILE>` or `stdin`
   (`-`), printing a structured JSON verdict, and exiting `0` on zero-byte
   divergence or `1` on any unknown event/op or 1-byte mismatch.
-/

open Lean
open Crucible.Core.RngExec (DecisionRng)
open Crucible.Crypto.Blake3 (Blake3Digest bytesOfHex? bytesToHex)
open Crucible.Device.NetLinkExec (LinkFaults NetLinkState)
open Crucible.Engine.FaultSignal.Catalog (EffectKind FaultPhase FaultTargetKind)
open Crucible.Engine.FaultSignal.NetworkAdapter (NetworkAction)
open Crucible.Engine.FaultSignal.StorageAdapter (StorageAction)
open Crucible.Engine.Scheduler.EventCodec
open Crucible.Engine.Scheduler.WorldReducer
open Crucible.Engine.StateRootV0
open Crucible.Engine.Trigger.ConditionsExec

namespace Reference.DiffRun

/-! ## JSON parsing helpers -/

private def fieldOptObj (j : Json) (key : String) : Option Json :=
  match j.getObjVal? key with
  | .ok Json.null => none
  | .ok v => some v
  | .error _ => none

private def parseU64 (j : Json) (key : String) (default : UInt64 := 0) : UInt64 :=
  UInt64.ofNat (fieldOr Nat j key default.toNat)

private def parseU32 (j : Json) (key : String) (default : UInt32 := 0) : UInt32 :=
  UInt32.ofNat (fieldOr Nat j key default.toNat)

private def parseOptU64 (j : Json) (key : String) : Option UInt64 :=
  (fieldOpt Nat j key).map UInt64.ofNat

private def parseU64Alt (j : Json) (primary fallback : String) (default : UInt64 := 0) : UInt64 :=
  match parseOptU64 j primary with
  | some v => v
  | none => parseU64 j fallback default

private def fieldAlt (j : Json) (primary fallback : String) : Except String String :=
  match fieldOpt String j primary with
  | some v => .ok v
  | none => field String j fallback

private def parseHex (j : Json) (key : String) (default : ByteArray := ByteArray.empty) :
    Except String ByteArray := do
  match fieldOpt String j key with
  | none => return default
  | some s =>
    match bytesOfHex? s with
    | some bs => return bs
    | none => throw s!"invalid hex in '{key}'"

private def parseBytesOrUtf8 (j : Json) (hexKey utf8Key : String) : Except String ByteArray := do
  match fieldOpt String j hexKey with
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{hexKey}'"
  | none =>
    match fieldOpt String j utf8Key with
    | some s => return s.toUTF8
    | none => return ByteArray.empty

private def parseTxPayload (j : Json) : Except String ByteArray := do
  match fieldOpt String j "payload_hex" with
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw "invalid hex in 'payload_hex'"
  | none => parseBytesOrUtf8 j "hex" "utf8"

private def parseOpDataBytes (j : Json) : Except String ByteArray := do
  match fieldOpt String j "hex" with
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw "invalid hex in 'hex'"
  | none =>
    match fieldOpt String j "data_hex" with
    | some h =>
      match bytesOfHex? h with
      | some bs => return bs
      | none => throw "invalid hex in 'data_hex'"
    | none =>
      match fieldOpt String j "utf8" with
      | some s => return s.toUTF8
      | none =>
        match fieldOpt String j "data_utf8" with
        | some s => return s.toUTF8
        | none => return ByteArray.empty

private def parseDigest (j : Json) (key : String) (default : Blake3Digest := zeroDigest) :
    Except String Blake3Digest := do
  match fieldOpt String j key with
  | none => return default
  | some s =>
    match Blake3Digest.ofHex? s with
    | some d => return d
    | none => throw s!"invalid 32-byte hex digest in '{key}'"

private def parseOptDigest (j : Json) (key : String) : Except String (Option Blake3Digest) := do
  match fieldOpt String j key with
  | none => return none
  | some s =>
    match Blake3Digest.ofHex? s with
    | some d => return some d
    | none => throw s!"invalid 32-byte hex digest in '{key}'"

/-! ## `StateRootV0Inputs` JSON parser -/

private def parseTerminalVerdict (j : Json) : Except String TerminalVerdictV0 := do
  let kind ← field String j "kind"
  match kind with
  | "passed" | "Passed" => .ok .passed
  | "failed" | "Failed" => .ok (.failed (fieldOr (List String) j "reasons" []))
  | _ => .error s!"unknown TerminalVerdictV0 kind '{kind}'"

private def parseTerminalCause (j : Json) : Except String TerminalCauseV0 := do
  let kind ← field String j "kind"
  match kind with
  | "passed" | "Passed" => .ok .passed
  | "failed" | "Failed" => .ok (.failed (fieldOr (List String) j "reasons" []))
  | "budget_exhausted" | "BudgetExhausted" => .ok .budgetExhausted
  | "backend_crash" | "BackendCrash" => .ok (.backendCrash (← field String j "detail"))
  | "operator_stop" | "OperatorStop" => .ok .operatorStop
  | _ => .error s!"unknown TerminalCauseV0 kind '{kind}'"

private def parseNodeServiceState (s : String) : Except String NodeServiceStateV0 :=
  match s with
  | "running" | "Running" => .ok .running
  | "powered_off" | "PoweredOff" => .ok .poweredOff
  | "permanently_failed" | "PermanentlyFailed" => .ok .permanentlyFailed
  | _ => .error s!"unknown NodeServiceStateV0 '{s}'"

private def parseJournalPosition (j : Json) : Except String JournalPositionV0 := do
  let sealed ← (items j "sealed_segments").mapM fun sj => do
    .ok
      { idDigest := ← parseDigest sj "id_digest_hex"
        firstSequence := parseU64 sj "first_sequence"
        entryCount := parseU64 sj "entry_count"
        encodedBytes := parseU64 sj "encoded_bytes" }
  let openTail ← (items j "open_tail").mapM fun tj => do
    .ok
      { sequence := parseU64 tj "sequence"
        contentHash := ← parseDigest tj "content_hash_hex" }
  .ok
    { baseSequence := parseU64 j "base_sequence"
      entryCount := parseU64 j "entry_count"
      entryPrefixDigest := ← parseDigest j "entry_prefix_digest_hex"
      causalCount := parseU64 j "causal_count"
      causalPrefixDigest := ← parseDigest j "causal_prefix_digest_hex"
      segmentChainDigest := ← parseDigest j "segment_chain_digest_hex"
      offsetEvents := parseU64 j "offset_events"
      offsetBytes := parseU64 j "offset_bytes"
      offsetPrefix := ← parseDigest j "offset_prefix_hex"
      sealedSegments := sealed
      openTail }

private def parseStateRootV0Inputs (j : Json) : Except String StateRootV0Inputs := do
  let cfgId ← parseDigest j "configuration_id_hex"
  let schedBytes ← parseHex j "scheduler_bytes_hex"
  let jp ← match fieldOptObj j "journal_position" with
    | some jpj => parseJournalPosition jpj
    | none => .ok {}
  let trigBytes ← parseHex j "trigger_state_bytes_hex"
  let assertBytes ← parseHex j "assertion_bytes_hex"
  let verdict ← match fieldOptObj j "terminal_verdict" with
    | some vj => .ok (some (← parseTerminalVerdict vj))
    | none => .ok none
  let cause ← match fieldOptObj j "terminal_cause" with
    | some cj => .ok (some (← parseTerminalCause cj))
    | none => .ok none
  let pending := flag j "initial_lifecycle_observations_pending"
  let nodeStates ← (items j "node_service_states").mapM fun nj => do
    let node ← field String nj "node"
    let st ← parseNodeServiceState (← field String nj "state")
    .ok (node, st)
  let failedIo ← (items j "failed_host_io").mapM fun fj => do
    .ok
      { node := ← field String fj "node"
        hostIoCanonicalId := ← parseDigest fj "host_io_canonical_id_hex"
        fingerprintAtTicks := parseU64 fj "fingerprint_at_ticks"
        fingerprintHash := ← parseDigest fj "fingerprint_hash_hex" }
  let plans ← (items j "selectable_catalog_plans").mapM fun pj => do
    .ok
      { node := ← field String pj "node"
        encodedBytes := ← parseHex pj "encoded_bytes_hex" }
  let faultId ← parseOptDigest j "fault_checkpoint_id_hex"
  let controls ← (items j "recorded_controls").mapM fun cj => do
    let rcCfg ← parseDigest cj "configuration_id_hex"
    let times ← (items cj "node_times").mapM fun tj => do
      .ok (← field String tj "node", parseU64 tj "ticks")
    let ctrlBytes ← parseBytesOrUtf8 cj "control_json_hex" "control_json_utf8"
    .ok { configurationId := rcCfg, nodeTimes := times, controlJsonBytes := ctrlBytes }
  .ok
    { configurationId := cfgId
      schedulerBytes := schedBytes
      journalPosition := jp
      triggerStateBytes := trigBytes
      assertionBytes := assertBytes
      terminalVerdict := verdict
      terminalCause := cause
      initialLifecycleObservationsPending := pending
      nodeServiceStates := nodeStates
      failedHostIo := failedIo
      selectableCatalogPlans := plans
      faultCheckpointId := faultId
      recordedControls := controls }

private def parseStateRootWorldConfig (j : Json) : Except String StateRootWorldConfig := do
  let cfgId ← parseDigest j "configuration_id_hex"
  let schedBytes ← match fieldOpt String j "scheduler_bytes_hex" with
    | some h =>
      match bytesOfHex? h with
      | some bs => .ok (some bs)
      | none => .error "invalid hex in 'scheduler_bytes_hex'"
    | none => .ok none
  let baseSeq := parseU64 j "base_sequence"
  let verdict ← match fieldOptObj j "terminal_verdict" with
    | some vj => .ok (some (← parseTerminalVerdict vj))
    | none => .ok none
  let cause ← match fieldOptObj j "terminal_cause" with
    | some cj => .ok (some (← parseTerminalCause cj))
    | none => .ok none
  let pending := flag j "initial_lifecycle_observations_pending"
  let nodeStates ← (items j "node_service_states").mapM fun nj => do
    let node ← field String nj "node"
    let st ← parseNodeServiceState (← field String nj "state")
    .ok (node, st)
  let failedIo ← (items j "failed_host_io").mapM fun fj => do
    .ok
      { node := ← field String fj "node"
        hostIoCanonicalId := ← parseDigest fj "host_io_canonical_id_hex"
        fingerprintAtTicks := parseU64 fj "fingerprint_at_ticks"
        fingerprintHash := ← parseDigest fj "fingerprint_hash_hex" }
  let plans ← (items j "selectable_catalog_plans").mapM fun pj => do
    .ok
      { node := ← field String pj "node"
        encodedBytes := ← parseHex pj "encoded_bytes_hex" }
  let faultId ← parseOptDigest j "fault_checkpoint_id_hex"
  let controls ← (items j "recorded_controls").mapM fun cj => do
    let rcCfg ← parseDigest cj "configuration_id_hex"
    let times ← (items cj "node_times").mapM fun tj => do
      .ok (← field String tj "node", parseU64 tj "ticks")
    let ctrlBytes ← parseBytesOrUtf8 cj "control_json_hex" "control_json_utf8"
    .ok { configurationId := rcCfg, nodeTimes := times, controlJsonBytes := ctrlBytes }
  .ok
    { configurationId := cfgId
      schedulerBytes := schedBytes
      baseSequence := baseSeq
      terminalVerdict := verdict
      terminalCause := cause
      initialLifecycleObservationsPending := pending
      nodeServiceStates := nodeStates
      failedHostIo := failedIo
      selectableCatalogPlans := plans
      faultCheckpointId := faultId
      recordedControls := controls }

/-! ## `GuestTape` (`crucible.guest-tape.v1`) JSON parser -/

private def parseNodeActivity (s : String) : Except String NodeActivity :=
  match s with
  | "runnable" => .ok .runnable
  | "idle" => .ok .idle
  | "halted" => .ok .halted
  | "done" => .ok .done
  | _ => .error s!"unknown NodeActivity '{s}'"

private def parseWhiteBoxPolicy (s : String) : Except String WhiteBoxPolicy :=
  match s with
  | "enabled" | "Enabled" => .ok .enabled
  | "disabled" | "Disabled" => .ok .disabled
  | _ => .error s!"unknown WhiteBoxPolicy '{s}'"

private def parseEventSource (j : Json) : Except String EventSource := do
  let kind := fieldOr String j "kind" "engine"
  match kind with
  | "engine" => .ok .engine
  | "scenario" => .ok (.scenario (← field String j "event"))
  | "node" => .ok (.node (← field String j "node"))
  | "guest" => .ok (.guest (← field String j "node"))
  | "command" => .ok (.command (parseU64 j "command_id"))
  | _ => .error s!"unknown EventSource kind '{kind}'"

private def parseEventLevel (s : String) : Except String EventLevel :=
  match s with
  | "trace" | "Trace" => .ok .trace
  | "debug" | "Debug" => .ok .debug
  | "info" | "Info" => .ok .info
  | "warn" | "Warn" => .ok .warn
  | "error" | "Error" => .ok .error
  | _ => .error s!"unknown EventLevel '{s}'"

private def parseEventAttrValue (j : Json) : Except String EventAttributeValue := do
  let t ← field String j "type"
  match t with
  | "bool" => .ok (.bool (flag j "value"))
  | "u64" => .ok (.u64 (parseU64 j "value"))
  | "u128" => .ok (.u128 (nat j "value"))
  | "string" => .ok (.string (← field String j "value"))
  | "bytes" => .ok (.bytes (← parseBytesOrUtf8 j "hex" "utf8"))
  | "node" => .ok (.node (← field String j "value"))
  | "event" => .ok (.event (← field String j "value"))
  | "virtual_time" => .ok (.virtualTime (parseU64 j "value"))
  | "icount" => .ok (.icount (parseU64 j "value"))
  | "level" => .ok (.level (← parseEventLevel (← field String j "value")))
  | _ => .error s!"unknown EventAttributeValue type '{t}'"

private def parseNodeLifecycle (s : String) : Except String NodeLifecycle :=
  match s with
  | "started" | "Started" => .ok .started
  | "crashed" | "Crashed" => .ok .crashed
  | "hung" | "Hung" => .ok .hung
  | "exited" | "Exited" => .ok .exited
  | _ => .error s!"unknown NodeLifecycle '{s}'"

private def parseAssertionPhase (s : String) : Except String AssertionPhase :=
  match s with
  | "satisfied" | "Satisfied" => .ok .satisfied
  | "violated" | "Violated" => .ok .violated
  | _ => .error s!"unknown AssertionPhase '{s}'"

private def parseEntryPayloadBody (j : Json) : Except String EntryPayloadBody := do
  let kind := fieldOr String j "kind" "evaluation_boundary"
  match kind with
  | "evaluation_boundary" =>
    match fieldOr String j "boundary" "quantum" with
    | "quantum" | "Quantum" => .ok (.evaluationBoundary .quantum)
    | "rendezvous" | "Rendezvous" => .ok (.evaluationBoundary .rendezvous)
    | other => .error s!"unknown EvaluationBoundaryKind '{other}'"
  | "diagnostic" =>
    let name ← field String j "name"
    let lvl ← parseEventLevel (fieldOr String j "level" "info")
    let details ← (items j "details").mapM fun kv => do
      .ok (← field String kv "key", ← parseEventAttrValue kv)
    .ok (.diagnostic name lvl details)
  | "observable_console_output" =>
    .ok (.observableConsoleOutput (← field String j "node") (← parseBytesOrUtf8 j "hex" "utf8"))
  | "observable_node_state" =>
    .ok (.observableNodeState (← field String j "node") (← parseNodeLifecycle (← field String j "state")))
  | "observable_assertion_state_changed" =>
    .ok (.observableAssertionStateChanged (← field String j "name")
      (← parseAssertionPhase (← field String j "state")))
  | "raw_material" =>
    .ok (.rawMaterial (← field String j "tag") (← field String j "lines"))
  | _ => .error s!"unknown EntryPayloadBody kind '{kind}'"

private def isRecordedQuantumBoundary (j : Json) : Bool :=
  if fieldOpt String j "kind" != some "evaluation_boundary" then
    false
  else
    match fieldOptObj j "body" with
    | none =>
      fieldOpt String j "body_kind" == some "evaluation_boundary"
        && fieldOr String j "detail" "" == "quantum"
    | some bj =>
      let attrs := items j "attributes"
      let isDefaultQuantumAttrs :=
        attrs.isEmpty ||
        match attrs with
        | [kv] =>
          fieldOpt String kv "key" == some "boundary"
            && fieldOpt String kv "type" == some "string"
            && fieldOpt String kv "value" == some "quantum"
        | _ => false
      let boundaryStr := fieldOr String bj "boundary" ""
      fieldOpt String bj "kind" == some "evaluation_boundary"
        && (boundaryStr == "quantum" || boundaryStr == "Quantum")
        && isDefaultQuantumAttrs

private def parseProposedEvent (j : Json) : Except String ProposedWorldEvent := do
  let kind ← field String j "kind"
  let source ← match fieldOptObj j "source" with
    | some sj => parseEventSource sj
    | none => .ok .engine
  let level ← parseEventLevel (fieldOr String j "level" "info")
  let attrs ← (items j "attributes").mapM fun kv => do
    .ok (← field String kv "key", ← parseEventAttrValue kv)
  let body ← match fieldOptObj j "body" with
    | some bj => parseEntryPayloadBody bj
    | none =>
      match fieldOpt String j "body_kind" with
      | some "diagnostic" => .ok (.diagnostic (fieldOr String j "detail" "") level [])
      | _ => .ok (.evaluationBoundary .quantum)
  let observable ← match fieldOptObj j "observable" with
    | some oj => .ok (some (← Reference.WorldReducer.parseObservablePayload oj))
    | none => .ok none
  .ok { eventKind := kind, source, level, attributes := attrs, body, observable }

private def parseWorldNode (j : Json) : Except String WorldNodeState := do
  .ok
    { nodeId := ← field String j "node_id"
      counter := parseU64Alt j "counter" "initial_icount" 0
      ticksPerCounter := parseU64Alt j "ticks_per_counter" "ticks_per_instruction" 50
      activity := ← parseNodeActivity (fieldOr String j "activity" "runnable")
      localDeadlineTicks := parseOptU64 j "local_deadline_ticks"
      whiteBoxPolicy := ← parseWhiteBoxPolicy (fieldOr String j "white_box_policy" "disabled") }

private def parseWorldEdge (j : Json) : Except String WorldLookaheadEdge := do
  .ok
    { fromNode := ← fieldAlt j "from" "from_node"
      toNode := ← fieldAlt j "to" "to_node"
      latencyTicks := parseU64Alt j "latency_ticks" "min_latency_ticks" 100 }

private def resolveSrcNode (sortedNodes : List WorldNodeState) (j : Json) : UInt32 :=
  match j.getObjVal? "src_node" with
  | .ok (.num _) => parseU32 j "src_node" 0
  | .ok (.str name) =>
    match sortedNodes.zipIdx.find? (fun (n, _) => n.nodeId == name) with
    | some (_, idx) => UInt32.ofNat idx
    | none => 0
  | _ => 0

private def parseWorldLink (sortedNodes : List WorldNodeState) (j : Json) :
    Except String WorldLinkState := do
  let linkId ← field String j "link_id"
  let srcNode := resolveSrcNode sortedNodes j
  let latencyTicks := parseU64Alt j "latency_ticks" "base_latency_ticks" 50
  let floorTicks := parseU64 j "floor_ticks" (if latencyTicks == 0 then 1 else latencyTicks)
  let faults ← match fieldOptObj j "faults" with
    | some fj => Reference.DeviceExec.parseLinkFaults fj
    | none => .ok LinkFaults.none
  match NetLinkState.new srcNode latencyTicks floorTicks faults with
  | .ok link => .ok { linkId, link }
  | .error _ => .error s!"invalid NetLinkState parameters for link '{linkId}'"

private def parseWorldBlock (j : Json) : Except String WorldBlockState := do
  let deviceId ← field String j "device_id"
  let device ← Reference.DeviceExec.parseBlockDeviceExec j
  .ok
    { deviceId
      device
      nextRequestId := parseU32 j "next_request_id" 1
      epoch := parseU64 j "epoch" 0 }

private def parseWorldNinep (j : Json) : Except String WorldNinepState := do
  let deviceId ← field String j "device_id"
  let device ← Reference.DeviceExec.parseNinepDeviceExec j
  .ok { deviceId, device }

private def parseWorldState (j : Json) : Except String WorldState := do
  let nodes ← (items j "nodes").mapM parseWorldNode
  let sortedNodes := sortUniqueBy (fun (n : WorldNodeState) => n.nodeId) nodes
  let edges ← (items j "edges").mapM parseWorldEdge
  let links ← (items j "links").mapM (parseWorldLink sortedNodes)
  let blocks ← (items j "blocks").mapM parseWorldBlock
  let nineps ← (items j "nineps").mapM parseWorldNinep
  let eventGraph ← (items j "event_graph").mapM Reference.WorldReducer.parseGraphEvent
  let assertions ← (items j "assertions").mapM Reference.WorldReducer.parseHostAssertionDef
  let seed := parseU64Alt j "seed" "root_seed" 0
  let timeLimitTicks := parseU64 j "time_limit_ticks" 1_000_000
  let sealTarget := fieldOr Nat j "seal_target_bytes" RUN_JOURNAL_SEAL_TARGET_BYTES
  .ok
    { timeLimitTicks
      nodes
      edges
      links
      blocks
      nineps
      rng := DecisionRng.new seed
      eventGraph
      assertionEvaluator := HostAssertionEvaluator.new assertions
      journal := RunJournalWriter.empty sealTarget }

private def parseFaultTargetKindOpt (primary fallback : Json) :
    Except String (Option FaultTargetKind) :=
  let raw := (fieldOpt String primary "target_kind").orElse (fun _ => fieldOpt String fallback "target_kind")
  match raw with
  | none => .ok none
  | some s =>
    match FaultTargetKind.fromStr? s with
    | some tk => .ok (some tk)
    | none => .error s!"unknown target_kind '{s}'"

private def parseFaultPhaseOpt (primary fallback : Json) :
    Except String (Option FaultPhase) :=
  let raw := (fieldOpt String primary "phase").orElse (fun _ => fieldOpt String fallback "phase")
  match raw with
  | none => .ok none
  | some s =>
    match FaultPhase.fromStr? s with
    | some ph => .ok (some ph)
    | none => .error s!"unknown phase '{s}'"

private def parseNetworkAction (defaultKey : String) (j : Json) : Except String NetworkAction := do
  let key :=
    match fieldOpt String j "effect_key" with
    | some s => s
    | none => fieldOr String j "effect" defaultKey
  let k ← match EffectKind.fromKey? key with
    | some e => .ok e
    | none => .error s!"unknown network_action EffectKind '{key}'"
  let specJson := (fieldOptObj j "params").getD j
  let tk ← parseFaultTargetKindOpt j specJson
  let ph ← parseFaultPhaseOpt j specJson
  let spec ← Reference.FaultAdaptersAbi.parseNetworkSpec k specJson
  .ok { effectKind := k, targetKind := tk, phase := ph, spec }

private def parseStorageAction (defaultKey : String) (j : Json) : Except String StorageAction := do
  let key :=
    match fieldOpt String j "effect_key" with
    | some s => s
    | none => fieldOr String j "effect" defaultKey
  let k ← match EffectKind.fromKey? key with
    | some e => .ok e
    | none => .error s!"unknown storage_action EffectKind '{key}'"
  let specJson := (fieldOptObj j "params").getD j
  let tk ← parseFaultTargetKindOpt j specJson
  let ph ← parseFaultPhaseOpt j specJson
  let spec ← Reference.FaultAdaptersAbi.parseStorageSpec k specJson
  .ok { effectKind := k, targetKind := tk, phase := ph, spec }

private def parseProposedFaultEffect (j : Json) : Except String ProposedFaultEffect := do
  let effectKey ← fieldAlt j "effect_key" "effect"
  let networkAction ← match fieldOptObj j "network_action" with
    | some naj => .ok (some (← parseNetworkAction effectKey naj))
    | none => .ok none
  let storageAction ← match fieldOptObj j "storage_action" with
    | some saj => .ok (some (← parseStorageAction effectKey saj))
    | none => .ok none
  .ok { effectKey, networkAction, storageAction }

private def parseExpectedSnapshot (j : Json) : ExpectedDigestSnapshot :=
  { frontierTicks := parseOptU64 j "frontier_ticks"
    offsetPrefixHex := fieldOpt String j "offset_prefix_hex"
    offsetBytes := parseOptU64 j "offset_bytes"
    offsetEvents := parseOptU64 j "offset_events"
    entryPrefixDigestHex := fieldOpt String j "entry_prefix_digest_hex"
    entryPrefixCount := parseOptU64 j "entry_prefix_count"
    causalPrefixDigestHex := fieldOpt String j "causal_prefix_digest_hex"
    causalPrefixCount := parseOptU64 j "causal_prefix_count"
    segmentChainDigestHex := fieldOpt String j "segment_chain_digest_hex"
    elogsegHex := fieldOpt String j "elogseg_hex"
    stateRootV0Hex := fieldOpt String j "state_root_v0_hex" }

private def parseGuestStepRecord (defaultIdx : Nat) (j : Json) : Except String GuestStepRecord := do
  let quantumIndex := parseU64 j "quantum_index" defaultIdx.toUInt64
  let nodeId ← field String j "node_id"
  let runSeq := parseU64 j "run_seq" 0
  let beforeIcount := parseU64 j "before_icount" 0
  let publishedCeilingIcount :=
    match fieldOpt Nat j "published_ceiling_icount" with
    | some v => UInt64.ofNat v
    | none => parseU64 j "published_ceiling" 0
  let reachedIcount := parseU64 j "reached_icount" 0
  let physicalStop := fieldOr String j "physical_stop" "horizon"
  let txFrames ← (items j "tx_frames").mapM fun fj => do
    .ok { linkId := ← field String fj "link_id", payload := ← parseTxPayload fj }
  let blockOps ← (items j "block_ops").mapM fun bj => do
    let opKind := match fieldOpt String bj "op_kind" with
      | some k => k
      | none => fieldOr String bj "kind" ""
    .ok
      { opKind
        deviceId := fieldOpt String bj "device_id"
        offset := parseU64 bj "offset" 0
        length := parseU32 bj "length" 0
        data := ← parseOpDataBytes bj
        fua := flag bj "fua" }
  let ninepOps ← (items j "ninep_ops").mapM fun nj => do
    let opKind := match fieldOpt String nj "op_kind" with
      | some k => k
      | none => fieldOr String nj "kind" ""
    .ok
      { opKind
        deviceId := fieldOpt String nj "device_id"
        path := fieldOr String nj "path" ""
        offset := parseU64 nj "offset" 0
        data := ← parseOpDataBytes nj }
  let rawEvents := (items j "events").filter (fun ej => !isRecordedQuantumBoundary ej)
  let events ← rawEvents.mapM parseProposedEvent
  let faultEffects ← (items j "fault_effects").mapM parseProposedFaultEffect
  let consoleOutput ← match fieldOpt String j "console_utf8" with
    | some s => .ok (some s.toUTF8)
    | none =>
      match fieldOpt String j "console_hex" with
      | some h =>
        match bytesOfHex? h with
        | some bs => .ok (some bs)
        | none => .error "invalid console_hex"
      | none => .ok none
  let schedBytes ← match fieldOpt String j "scheduler_bytes_hex" with
    | some h =>
      match bytesOfHex? h with
      | some bs => .ok (some bs)
      | none => .error "invalid scheduler_bytes_hex"
    | none => .ok none
  let stateRootOverride ← match fieldOptObj j "state_root_override" with
    | some sj => .ok (some (← parseStateRootWorldConfig sj))
    | none => .ok none
  let expectedCheckpoint := (fieldOptObj j "expected_checkpoint").map parseExpectedSnapshot
  .ok
    { quantumIndex, nodeId, runSeq, beforeIcount, publishedCeilingIcount, reachedIcount
      physicalStop, txFrames, blockOps, ninepOps, events, faultEffects, consoleOutput
      schedulerBytes := schedBytes, stateRootOverride, expectedCheckpoint }

/-- Parses a `crucible.guest-tape.v1` JSON document into a `GuestTape`. -/
def parseGuestTape (j : Json) : Except String GuestTape := do
  let schema := fieldOr String j "schema" ""
  let world ← match fieldOptObj j "world" with
    | some wj => parseWorldState wj
    | none =>
      match fieldOptObj j "header" with
      | some hj => parseWorldState hj
      | none => parseWorldState j
  let srCfg ← match fieldOptObj j "state_root_config" with
    | some sj => parseStateRootWorldConfig sj
    | none => .ok {}
  let rawSteps := items j "steps"
  let steps ← (rawSteps.zipIdx).mapM fun (sj, idx) => parseGuestStepRecord idx sj
  let expectedFinal := (fieldOptObj j "expected_final").map parseExpectedSnapshot
  .ok { schema, world, stateRootConfig := srCfg, steps, expectedFinal }

/-- Parses a `DiffRunMode` name (`verify_checkpoints`, `verify_every_quantum`, or `bisect`). -/
def parseDiffRunMode (s : String) : Except String DiffRunMode :=
  match s with
  | "verify_checkpoints" | "verify-checkpoints" => .ok .verifyCheckpoints
  | "verify_every_quantum" | "verify-every-quantum" => .ok .verifyEveryQuantum
  | "bisect" => .ok .bisect
  | _ => .error s!"unknown DiffRunMode '{s}'"

/-! ## JSON rendering -/

private def renderSnapshot (s : QuantumDigestSnapshot) : Json :=
  Json.mkObj [
    ("quantum_index", toJson s.quantumIndex.toNat),
    ("quanta", toJson s.quanta.toNat),
    ("frontier_ticks", toJson s.frontierTicks.toNat),
    ("offset_prefix_hex", toJson s.offsetPrefixHex),
    ("offset_bytes", toJson s.offsetBytes.toNat),
    ("offset_events", toJson s.offsetEvents.toNat),
    ("entry_prefix_digest_hex", toJson s.entryPrefixDigestHex),
    ("entry_prefix_count", toJson s.entryPrefixCount.toNat),
    ("causal_prefix_digest_hex", toJson s.causalPrefixDigestHex),
    ("causal_prefix_count", toJson s.causalPrefixCount.toNat),
    ("segment_chain_digest_hex", toJson s.segmentChainDigestHex),
    ("elogseg_hex", toJson s.elogsegHex),
    ("state_root_v0_hex", toJson s.stateRootV0Hex)
  ]

private def renderDivergence (d : DivergenceReport) : Json :=
  Json.mkObj [
    ("quantum_index", toJson d.quantumIndex.toNat),
    ("subsystem", toJson d.subsystem),
    ("field", toJson d.field),
    ("expected", toJson d.expected),
    ("actual", toJson d.actual),
    ("bisected", toJson d.bisected),
    ("last_matching_quantum", optJson (fun q => toJson q.toNat) d.lastMatchingQuantum)
  ]

private def renderDiffRunOutcome (mode : DiffRunMode) : DiffRunOutcome → Json
  | .ok quanta finalSnap ckVerified snaps =>
    let base : List (String × Json) := [
      ("ok", toJson true),
      ("schema", toJson GUEST_TAPE_SCHEMA),
      ("mode", toJson mode.label),
      ("quanta", toJson quanta.toNat),
      ("checkpoints_verified", toJson ckVerified),
      ("final", renderSnapshot finalSnap)
    ]
    let withSnaps :=
      if mode == .verifyEveryQuantum then
        base ++ [("quantum_snapshots", listJson renderSnapshot snaps)]
      else base
    Json.mkObj withSnaps
  | .diverged div processed =>
    Json.mkObj [
      ("ok", toJson false),
      ("schema", toJson GUEST_TAPE_SCHEMA),
      ("mode", toJson mode.label),
      ("quanta_processed", toJson processed.toNat),
      ("divergence", renderDivergence div)
    ]

/-! ## Vector command `"state-root-diff-run"` -/

private def runStateRootDiffRun (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "state_root_v0" =>
    let inp ← parseStateRootV0Inputs input
    let pre := stateRootV0Preimage inp
    let digest := computeStateRootV0 inp
    let includePreimage := flag input "include_preimage_hex"
    let base : List (String × Json) := [
      ("domain_len", toJson STATE_ROOT_V0_DOMAIN.size),
      ("preimage_len", toJson pre.size),
      ("state_root_v0_hex", toJson digest.toHex)
    ]
    .ok (Json.mkObj (if includePreimage then base ++ [("preimage_hex", toJson (bytesToHex pre))] else base))
  | "diff_run" =>
    let tapeJson := (fieldOptObj input "tape").getD input
    let diffMode ← parseDiffRunMode (fieldOr String input "diff_mode" "verify_checkpoints")
    let tape ← parseGuestTape tapeJson
    .ok (renderDiffRunOutcome diffMode (diffRun tape diffMode))
  | _ => .error s!"unknown state-root-diff-run mode '{mode}'"

/-- Vector commands contributed by `Reference.DiffRun`. -/
def commands : List Command :=
  [("state-root-diff-run", runStateRootDiffRun)]

/-! ## Direct CLI `crucible-model diff-run` -/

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

private def parseCliArgs : List String → DiffRunMode → Option String →
    Except String (DiffRunMode × String)
  | [], _, none => .error "missing <TAPE_FILE | ->"
  | [], mode, some path => .ok (mode, path)
  | "--verify-every-quantum" :: rest, _, path => parseCliArgs rest .verifyEveryQuantum path
  | "--verify-checkpoints" :: rest, _, path => parseCliArgs rest .verifyCheckpoints path
  | "--bisect" :: rest, _, path => parseCliArgs rest .bisect path
  | arg :: rest, mode, none =>
    if arg.startsWith "--" then .error s!"unknown diff-run flag '{arg}'"
    else parseCliArgs rest mode (some arg)
  | extra :: _, _, some _ => .error s!"unexpected extra argument '{extra}'"

/-- Entry point for `crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] <TAPE_FILE | ->`.
Exits `0` on zero-byte divergence, `1` on any unknown event/op or 1-byte mismatch,
and `2` on CLI usage errors. -/
def runDiffRunCli (args : List String) : IO UInt32 := do
  match parseCliArgs args .verifyCheckpoints none with
  | .error msg =>
    IO.eprintln s!"usage: crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] <TAPE_FILE | ->\nerror: {msg}"
    return 2
  | .ok (mode, path) =>
    let text ←
      if path == "-" then
        readAllStdin
      else
        IO.FS.readFile path
    let parsed : Except String GuestTape := do
      let j ← Json.parse text
      parseGuestTape j
    match parsed with
    | .error errMsg =>
      let div : DivergenceReport :=
        { quantumIndex := 0
          subsystem := "tape_json"
          field := "input"
          expected := "valid crucible.guest-tape.v1 JSON"
          actual := errMsg
          bisected := false
          lastMatchingQuantum := none }
      IO.println (Layout.render (renderDiffRunOutcome mode (.diverged div 0)))
      return 1
    | .ok tape =>
      let outcome := diffRun tape mode
      IO.println (Layout.render (renderDiffRunOutcome mode outcome))
      match outcome with
      | .ok _ _ _ _ => return 0
      | .diverged _ _ => return 1

end Reference.DiffRun
