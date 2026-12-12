import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Device.BlockExec
import Crucible.Device.NetLinkExec
import Crucible.Device.NinepExec
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.NetworkAdapter
import Crucible.Engine.FaultSignal.StorageAdapter
import Crucible.Protocol.FaultCommandAbi
import Reference.Json
import Reference.Run

/-!
# Reference command `"fault-adapters-abi"`

Exposes the `"fault-adapters-abi"` vector command dispatching on `"mode"`:

* `"catalog_manifest"` — emits the complete closed 71-effect catalog (31 Network
  + 20 Storage/9p + 20 Node/QEMU), all 20 `FaultTargetKind`s, 37 `FaultPhase`s,
  67 `FaultOperation`s, 23 `FaultCommandKind` tags (`1..3`, `16..35`), 7
  `FaultBoundaryPhase` tags, 14 `FaultResultStatus` tags, 6 `FaultCapabilityScope`
  tags, `x86_64` + `aarch64` target-manifest & evidence vocabularies, and exact
  byte sizes/offsets of `FaultCommandHeaderV1` (216B), `FaultCommandSlotV1`
  (256B), `FaultResultHeaderV2` (196B), `FaultResultSlotV2` (256B), and
  `FaultCapabilityRowV1` (60B).
* `"opportunity_id"` — validates `ResolvedFaultTarget` + `OpportunityPayload`
  and computes the exact `"crucible.fault-opportunity.v2"` `MaterialHash`.
* `"network_adapter"` — evaluates host-side Network adapter rules across all
  31 `PRODUCTION_NETWORK_EFFECTS` into M8's `ResolvedNetworkFrameEffects` and
  `LinkFaults`.
* `"storage_adapter"` — evaluates host-side Storage/9p adapter rules across all
  20 `PRODUCTION_STORAGE_EFFECTS` into M8's `ResolvedBlockFaultDirective` and
  `NinepResultDirective`.
* `"fault_command_abi"` — encodes, decodes, and BLAKE3-authenticates 216B/256B
  `FaultCommandHeaderV1`/`SlotV1`, 196B/256B `FaultResultHeaderV2`/`SlotV2`,
  60B `FaultCapabilityRowV1` manifests, and `x86_64`/`aarch64` identity hashes.
-/

open Lean
open Crucible.Crypto.Blake3 (bytesToHex bytesOfHex?)
open Crucible.Crypto.StableHasher (MaterialHash)
open Crucible.Device.BlockExec
  (BlockOp BlockErrorCode BlockFaultAvailability BlockFaultReadTransform
   BlockFaultWriteDisposition BlockFaultFlushDisposition BlockFaultCacheEviction
   BlockFaultDirtyEviction BlockMediaRangeState BlockServiceDiscipline
   ResolvedBlockFlashRule)
open Crucible.Device.NinepExec
  (NinepObjectVersion NinepResultDirective NinepVisibilityScope NinepVisibilityPolicy)
open Crucible.Engine.FaultSignal.Catalog
open Crucible.Engine.FaultSignal.NetworkAdapter
open Crucible.Engine.FaultSignal.StorageAdapter
open Crucible.Protocol.FaultCommandAbi

namespace Reference.FaultAdaptersAbi

/-! ## Hex & hash parsing helpers -/

private def parseHex (j : Json) (key : String) (default : ByteArray := ByteArray.empty) :
    Except String ByteArray := do
  match fieldOpt String j key with
  | none => return default
  | some s =>
    match bytesOfHex? s with
    | some bs => return bs
    | none => throw s!"invalid hex in '{key}'"

private def parseHash32 (j : Json) (key : String)
    (default : ByteArray := zeroBytes 32) : Except String ByteArray := do
  let bs ← parseHex j key default
  if bs.size == 32 then return bs
  else throw s!"'{key}' must be 32 bytes, got {bs.size}"

private def parseMaterialHash (j : Json) (key : String) : Except String MaterialHash := do
  let s ← field String j key
  match MaterialHash.ofHex? s with
  | some h => return h
  | none => throw s!"invalid 64-hex MaterialHash in '{key}'"

private def parseOptMaterialHash (j : Json) (key : String) : Except String (Option MaterialHash) := do
  match fieldOpt String j key with
  | none => return none
  | some s =>
    match MaterialHash.ofHex? s with
    | some h => return some h
    | none => throw s!"invalid 64-hex MaterialHash in '{key}'"

private def renderFieldOffset (entry : String × Nat × Nat) : Json :=
  let (name, off, sz) := entry
  Json.mkObj [("field", toJson name), ("offset", toJson off), ("size", toJson sz)]

/-! ## Mode 1: `catalog_manifest` -/

private def renderEffectDescriptor (k : EffectKind) : Json :=
  let d := k.descriptor
  let cmdTag : Json := match nodeEffectToCommandKind k with
    | some cmd => toJson cmd.toU16.toNat
    | none => Json.null
  Json.mkObj [
    ("key", toJson k.asStr),
    ("semantic_version", toJson d.semanticVersion.toNat),
    ("adapter", toJson d.adapter.asStr),
    ("targets", listJson (fun t => toJson t.asStr) d.targets),
    ("phases", listJson (fun p => toJson p.asStr) d.phases),
    ("lifetimes", listJson (fun l => toJson l.asStr) d.lifetimes),
    ("composition", toJson d.composition.asStr),
    ("capability", toJson d.capability),
    ("replay_evidence", listJson toJson d.replayEvidence),
    ("command_kind_tag", cmdTag)
  ]

private def runCatalogManifest : Json :=
  Json.mkObj [
    ("effect_count", toJson EffectKind.all.length),
    ("network_effect_count", toJson EffectKind.networkEffects.length),
    ("storage_effect_count", toJson EffectKind.storageEffects.length),
    ("node_effect_count", toJson EffectKind.nodeEffects.length),
    ("target_kind_count", toJson FaultTargetKind.all.length),
    ("phase_count", toJson FaultPhase.all.length),
    ("operation_count", toJson FaultOperation.all.length),
    ("command_kind_count", toJson FaultCommandKind.all.length),
    ("boundary_phase_count", toJson FaultBoundaryPhase.all.length),
    ("result_status_count", toJson FaultResultStatus.all.length),
    ("effects", listJson renderEffectDescriptor EffectKind.all),
    ("target_kinds", listJson (fun t => Json.mkObj [
        ("key", toJson t.asStr), ("adapter", toJson t.adapter.asStr)
      ]) FaultTargetKind.all),
    ("phases", listJson (fun p => Json.mkObj [
        ("key", toJson p.asStr),
        ("ordinal", toJson p.ordinal),
        ("model_phase_bit", toJson p.modelPhaseBit.toNat)
      ]) FaultPhase.all),
    ("operations", listJson (fun op => Json.mkObj [
        ("key", toJson op.asStr), ("adapter", toJson op.adapter.asStr)
      ]) FaultOperation.all),
    ("directions", listJson (fun d => toJson d.asStr) FaultDirection.all),
    ("command_kinds", listJson (fun c => Json.mkObj [
        ("name", toJson c.asStr),
        ("tag", toJson c.toU16.toNat),
        ("node_effect_key", optJson (fun e => toJson e.asStr) (commandKindToNodeEffect c))
      ]) FaultCommandKind.all),
    ("boundary_phases", listJson (fun p => Json.mkObj [
        ("name", toJson p.asStr),
        ("tag", toJson p.toU16.toNat),
        ("bit", toJson p.bit.toNat)
      ]) FaultBoundaryPhase.all),
    ("result_statuses", listJson (fun s => Json.mkObj [
        ("name", toJson s.asStr), ("tag", toJson s.toU16.toNat)
      ]) FaultResultStatus.all),
    ("capability_scopes", listJson (fun s => Json.mkObj [
        ("name", toJson s.asStr), ("tag", toJson s.toU16.toNat)
      ]) FaultCapabilityScope.allScopes),
    ("target_manifest_vocabularies", Json.mkObj [
      ("manifest_kinds", listJson (fun k => Json.mkObj [
          ("name", toJson k.asStr), ("tag", toJson k.toU16.toNat)
        ]) FaultTargetManifestKind.all),
      ("register_groups", listJson (fun g => Json.mkObj [
          ("name", toJson g.asStr), ("tag", toJson g.toU16.toNat)
        ]) FaultRegisterGroupV1.all),
      ("register_mutation_kinds", listJson (fun m => Json.mkObj [
          ("name", toJson m.asStr), ("tag", toJson m.toU32.toNat)
        ]) FaultRegisterMutationKindV1.all),
      ("instruction_mutation_kinds", listJson (fun m => Json.mkObj [
          ("name", toJson m.asStr), ("tag", toJson m.toU32.toNat)
        ]) FaultInstructionMutationKindV1.all),
      ("instruction_outcomes", listJson (fun o => Json.mkObj [
          ("name", toJson o.asStr), ("tag", toJson o.toU32.toNat)
        ]) FaultInstructionEvidenceOutcomeV1.all),
      ("port_io_directions", listJson (fun d => Json.mkObj [
          ("name", toJson d.asStr), ("tag", toJson d.toU8.toNat)
        ]) FaultInstructionPortIoDirectionV1.all),
      ("hardware_error_record_kinds", listJson (fun k => Json.mkObj [
          ("name", toJson k.asStr), ("tag", toJson k.toU16.toNat)
        ]) FaultHardwareErrorRecordKindV1.all),
      ("hardware_error_classes", listJson (fun c => Json.mkObj [
          ("name", toJson c.asStr), ("tag", toJson c.toU16.toNat)
        ]) FaultHardwareErrorClassV1.all),
      ("hardware_error_mechanisms", listJson (fun m => Json.mkObj [
          ("name", toJson m.asStr),
          ("tag", toJson m.toU16.toNat),
          ("architecture", toJson m.architecture.asStr)
        ]) FaultHardwareErrorMechanismV1.all),
      ("interrupt_families", listJson (fun f => Json.mkObj [
          ("name", toJson f.asStr),
          ("tag", toJson f.toU16.toNat),
          ("architecture", toJson f.architecture.asStr)
        ]) FaultInterruptFamilyV1.all)
    ]),
    ("abi_layout", Json.mkObj [
      ("abi_major", toJson FAULT_COMMAND_ABI_MAJOR.toNat),
      ("abi_minor", toJson FAULT_COMMAND_ABI_MINOR.toNat),
      ("semantic_version", toJson FAULT_COMMAND_SEMANTIC_VERSION.toNat),
      ("default_payload_bytes", toJson DEFAULT_FAULT_PAYLOAD_BYTES.toNat),
      ("hard_payload_bytes", toJson HARD_FAULT_PAYLOAD_BYTES.toNat),
      ("command_header_v1_bytes", toJson FAULT_COMMAND_HEADER_V1_BYTES),
      ("command_header_v1_offsets", listJson renderFieldOffset commandHeaderFieldOffsets),
      ("command_slot_v1_bytes", toJson FAULT_COMMAND_SLOT_V1_BYTES),
      ("command_slot_v1_offsets", listJson renderFieldOffset commandSlotFieldOffsets),
      ("result_header_v2_bytes", toJson FAULT_RESULT_HEADER_V2_BYTES),
      ("result_header_v2_offsets", listJson renderFieldOffset resultHeaderFieldOffsets),
      ("result_slot_v2_bytes", toJson FAULT_RESULT_SLOT_V2_BYTES),
      ("result_slot_v2_offsets", listJson renderFieldOffset resultSlotFieldOffsets),
      ("capability_row_v1_bytes", toJson FAULT_CAPABILITY_ROW_V1_BYTES),
      ("capability_row_v1_offsets", listJson renderFieldOffset capabilityRowFieldOffsets),
      ("payload_arena_header_bytes", toJson FAULT_PAYLOAD_ARENA_HEADER_BYTES)
    ])
  ]

/-! ## Mode 2: `opportunity_id` -/

private def parseDirection (s : String) : Except String FaultDirection :=
  match FaultDirection.fromStr? s with
  | some d => .ok d
  | none => .error s!"unknown direction '{s}'"

private def parseTarget (j : Json) : Except String ResolvedFaultTarget := do
  let kind ← field String j "kind"
  match kind with
  | "network_interface" =>
    return .networkInterface (← field String j "endpoint") (← field String j "interface")
  | "network_segment" =>
    return .networkSegment (← field String j "segment") (← parseDirection (← field String j "direction"))
  | "network_medium" =>
    return .networkMedium (← field String j "medium") (← field String j "resource")
  | "network_queue" =>
    return .networkQueue (← field String j "owner") (← field String j "queue")
  | "network_forwarder" =>
    return .networkForwarder (← field String j "forwarder")
  | "network_path" =>
    return .networkPath (← field String j "path_version") (← parseDirection (← field String j "direction"))
  | "network_attachment" =>
    return .networkAttachment (← field String j "endpoint") (← field String j "interface")
      (← field String j "attachment")
  | "network_contact" =>
    return .networkContact (← field String j "plan") (← field String j "endpoint_a")
      (← field String j "endpoint_b") (← field String j "contact")
  | "block_device" =>
    return .blockDevice (← parseMaterialHash j "device")
  | "block_range" =>
    return .blockRange (← parseMaterialHash j "device")
      (UInt64.ofNat (← field Nat j "start_byte")) (UInt64.ofNat (← field Nat j "length_bytes"))
  | "storage_controller" =>
    return .storageController (← field String j "controller") (← field String j "namespace_or_path")
  | "storage_array" =>
    return .storageArray (← field String j "array") (← field String j "member_or_path")
  | "ninep_device" =>
    return .ninePDevice (← parseMaterialHash j "device")
  | "node" =>
    return .node (← field String j "node")
  | "vcpu" =>
    return .vcpu (← field String j "node") (UInt32.ofNat (← field Nat j "vcpu"))
  | "register" =>
    return .register (← field String j "node") (UInt32.ofNat (← field Nat j "vcpu"))
      (← field String j "architecture") (← field String j "register")
      (UInt16.ofNat (← field Nat j "first_bit")) (UInt16.ofNat (← field Nat j "bit_count"))
  | "memory_range" =>
    let vcpuOpt := (fieldOpt Nat j "vcpu").map UInt32.ofNat
    return .memoryRange (← field String j "node") (← field String j "address_space")
      (UInt64.ofNat (← field Nat j "guest_address")) vcpuOpt
      (UInt64.ofNat (← field Nat j "length_bytes"))
  | "interrupt" =>
    return .interrupt (← field String j "node") (← field String j "controller")
      (← field String j "source") (UInt32.ofNat (← field Nat j "target_vcpu"))
      (UInt32.ofNat (← field Nat j "vector"))
  | "clock_source" =>
    return .clockSource (← field String j "node") (← field String j "source")
  | "accelerator" =>
    return .accelerator (← field String j "node") (← field String j "device")
  | other => throw s!"unknown ResolvedFaultTarget kind '{other}'"

private def parsePayload (j : Json) : Except String OpportunityPayload := do
  let kind := fieldOr String j "kind" "none"
  match kind with
  | "none" => return .none
  | "network_frame" =>
    let expPath := (fieldOr (List Nat) j "protocol_expansion_path" []).map UInt16.ofNat
    let respCause ← parseOptMaterialHash j "generated_response_cause"
    let mutPath ← (fieldOr (List String) j "forwarding_mutation_path" []).mapM fun s =>
      match MaterialHash.ofHex? s with
      | some h => Except.ok h
      | none => Except.error s!"invalid forwarding_mutation_path hash '{s}'"
    return .networkFrame
      (← field String j "producer")
      (← field String j "destination")
      (UInt64.ofNat (← field Nat j "producer_sequence"))
      expPath
      (UInt8.ofNat (fieldOr Nat j "generated_response_depth" 0))
      respCause
      mutPath
      (UInt64.ofNat (← field Nat j "length_bytes"))
      (← parseMaterialHash j "payload_digest")
  | "network_control" =>
    return .networkControl
      (← field String j "technology")
      (UInt64.ofNat (← field Nat j "event_sequence"))
      (← parseMaterialHash j "request_digest")
      (← field String j "result_schema")
      (← parseMaterialHash j "result_digest")
  | "storage_request" =>
    return .storageRequest
      (UInt64.ofNat (← field Nat j "request_sequence"))
      ((fieldOpt Nat j "start_byte").map UInt64.ofNat)
      ((fieldOpt Nat j "length_bytes").map UInt64.ofNat)
      (← parseMaterialHash j "request_digest")
  | "storage_completion" =>
    return .storageCompletion
      (UInt64.ofNat (← field Nat j "request_sequence"))
      ((fieldOpt Nat j "start_byte").map UInt64.ofNat)
      ((fieldOpt Nat j "length_bytes").map UInt64.ofNat)
      (← parseMaterialHash j "request_digest")
      (UInt8.ofNat (← field Nat j "response_status"))
      (← parseMaterialHash j "response_digest")
  | "instruction" =>
    return .instruction
      (UInt64.ofNat (← field Nat j "program_counter"))
      (← parseMaterialHash j "translated_block")
      (← parseMaterialHash j "instruction_digest")
  | "memory_access" =>
    return .memoryAccess
      (UInt64.ofNat (← field Nat j "guest_physical_address"))
      (UInt32.ofNat (← field Nat j "width_bytes"))
  | "interrupt" =>
    return .interrupt
      (← field String j "source")
      (UInt32.ofNat (← field Nat j "target_vcpu"))
      (UInt32.ofNat (← field Nat j "vector"))
  | "accelerator_job" =>
    return .acceleratorJob
      (UInt64.ofNat (← field Nat j "job_sequence"))
      (← parseMaterialHash j "job_digest")
  | other => throw s!"unknown OpportunityPayload kind '{other}'"

private def runOpportunityId (input : Json) : Except String Json := do
  let targetJson ← field Json input "target"
  let target ← parseTarget targetJson
  let opStr ← field String input "operation"
  let op ← match FaultOperation.fromStr? opStr with
    | some o => .ok o
    | none => .error s!"unknown operation '{opStr}'"
  let phaseStr ← field String input "phase"
  let phase ← match FaultPhase.fromStr? phaseStr with
    | some p => .ok p
    | none => .error s!"unknown phase '{phaseStr}'"
  let coord : FaultCoordinate :=
    { virtualTicks := UInt64.ofNat (fieldOr Nat input "virtual_ticks" 0)
      retiredInstructions := (fieldOpt Nat input "retired_instructions").map UInt64.ofNat }
  let seq := UInt64.ofNat (fieldOr Nat input "sequence" 0)
  let dir ← match fieldOpt String input "direction" with
    | none => Except.ok none
    | some d => (parseDirection d).map some
  let payload ← match fieldOpt Json input "payload" with
    | none => .ok OpportunityPayload.none
    | some pj => parsePayload pj
  match FaultOpportunity.create target op phase coord seq dir payload with
  | .ok opp =>
    return Json.mkObj [
      ("ok", toJson true),
      ("adapter", toJson opp.adapter.asStr),
      ("target_canonical_material", toJson opp.target.canonicalMaterial),
      ("opportunity_id", toJson opp.id.toHex),
      ("network_frame_key", optJson (fun h => toJson h.toHex) opp.networkFrameKey),
      ("network_producer_direction_key", optJson (fun h => toJson h.toHex) opp.networkProducerDirectionKey)
    ]
  | .error e =>
    let errTag := match e with
      | .invalidId _ => "invalid_id"
      | .invalidTarget _ => "invalid_target"
      | .adapterMismatch _ _ => "adapter_mismatch"
      | .invalidPayload => "invalid_payload"
    return Json.mkObj [("ok", toJson false), ("error", toJson errTag)]

/-! ## Mode 3: `network_adapter` -/

private def parseNetworkSpec (k : EffectKind) (j : Json) : Except String NetworkEffectSpec := do
  match k with
  | .networkAvailability =>
    let st := match fieldOr String j "state" "up" with
      | "down" => NetworkAvailabilityState.down
      | "receive_only" => .receiveOnly
      | "transmit_only" => .transmitOnly
      | _ => .up
    let pol := match fieldOr String j "in_flight_policy" "preserve" with
      | "reevaluate" => NetworkInFlightPolicy.reevaluate
      | "drop" => .drop
      | "typed_error" => .typedError
      | _ => .preserve
    return .availability st (fieldOr Bool j "is_transmit" true) pol
  | .networkFlap =>
    return .flap (UInt64.ofNat (fieldOr Nat j "down_nanos" 100))
      (UInt64.ofNat (fieldOr Nat j "training_nanos" 100))
      (UInt64.ofNat (fieldOr Nat j "recovery_nanos" 100))
      (UInt64.ofNat (fieldOr Nat j "elapsed_nanos" 0))
  | .networkNegotiatedMode =>
    return .negotiatedMode (UInt64.ofNat (fieldOr Nat j "rate_bps" 1_000_000))
      (if fieldOr String j "duplex" "full" == "half" then .half else .full)
      (UInt32.ofNat (fieldOr Nat j "lanes" 1))
      .none (fieldOr Bool j "in_training" false)
  | .networkProfileDelta =>
    return .profileDelta (fieldOpt Int j "latency_nanos")
      ((fieldOpt Nat j "rate_cap_bps").map UInt64.ofNat)
      ((fieldOpt Nat j "loss_millionths").map UInt32.ofNat)
      ((fieldOpt Nat j "corrupt_millionths").map UInt32.ofNat)
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .networkPropagationDelay =>
    return .propagationDelay (UInt64.ofNat (fieldOr Nat j "delay_nanos" 10))
  | .networkAccessDelay =>
    return .accessDelay (UInt64.ofNat (fieldOr Nat j "delay_nanos" 10))
      (fieldOr String j "cause" "arbitration")
  | .networkJitter =>
    return .jitter (UInt64.ofNat (fieldOr Nat j "maximum_nanos" 10))
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .networkServiceCurve =>
    let segs := (items j "segments").map fun s =>
      (UInt64.ofNat (nat s "at_nanos"), UInt64.ofNat (nat s "rate_bps"))
    let segs := if segs.isEmpty then [(0, 1_000_000)] else segs
    return .serviceCurve segs (UInt64.ofNat (fieldOr Nat j "elapsed_nanos" 0))
  | .networkTokenBucket =>
    return .tokenBucket (UInt64.ofNat (fieldOr Nat j "rate_bps" 1_000_000))
      (UInt64.ofNat (fieldOr Nat j "burst_bits" 8192))
      (UInt64.ofNat (fieldOr Nat j "available_bits" 8192))
  | .networkQueuePolicy =>
    let ov := match fieldOr String j "overflow" "tail_drop" with
      | "head_drop" => NetworkQueueOverflow.headDrop
      | "keyed_drop" => .keyedDrop
      | "typed_error" => .typedError
      | _ => .tailDrop
    return .queuePolicy (UInt64.ofNat (fieldOr Nat j "capacity_bytes" 65536))
      (UInt32.ofNat (fieldOr Nat j "capacity_frames" 64))
      (UInt64.ofNat (fieldOr Nat j "occupied_bytes" 0))
      (UInt32.ofNat (fieldOr Nat j "occupied_frames" 0))
      .fifo ov (fieldOpt String j "typed_error")
  | .networkFrameLoss =>
    return .frameLoss ((fieldOpt Nat j "probability_millionths").map UInt32.ofNat)
      (fieldOpt Bool j "explicit_drop") (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .networkBurstErrorState =>
    return .burstErrorState (fieldOr Bool j "in_bad_state" false)
      (UInt32.ofNat (fieldOr Nat j "good_to_bad" 0))
      (UInt32.ofNat (fieldOr Nat j "bad_to_good" 1_000_000))
      (UInt32.ofNat (fieldOr Nat j "bad_loss" 0))
      (UInt64.ofNat (fieldOr Nat j "transition_draw" 0))
      (UInt64.ofNat (fieldOr Nat j "loss_draw" 0))
  | .networkDuplicate =>
    return .duplicate (UInt32.ofNat (fieldOr Nat j "probability_millionths" 1_000_000))
      (UInt64.ofNat (fieldOr Nat j "gap_nanos" 10))
      (UInt32.ofNat (fieldOr Nat j "copies" 1))
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .networkReorder =>
    return .reorder (UInt64.ofNat (fieldOr Nat j "window_nanos" 50))
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .networkPayloadTransform =>
    match fieldOr String j "mutation" "bit_flip" with
    | "truncate" => return .payloadTransform (.truncate (UInt64.ofNat (fieldOr Nat j "length_bytes" 0)))
    | "field_mutation" =>
      return .payloadTransform (.fieldMutation (UInt64.ofNat (fieldOr Nat j "offset_bytes" 0))
        (UInt8.ofNat (fieldOr Nat j "mask" 0x80)))
    | _ =>
      return .payloadTransform (.bitFlip (UInt64.ofNat (fieldOr Nat j "offset_bytes" 0))
        (UInt64.ofNat (fieldOr Nat j "length_bytes" 1))
        (UInt8.ofNat (fieldOr Nat j "mask" 0xFF)))
  | .networkDetectedFrameError =>
    let act := match fieldOr String j "receiver_action" "drop" with
      | "corrected" => DetectedFrameErrorAction.corrected
      | "retry" => .retry
      | "link_reset" => .linkReset
      | _ => .drop
    return .detectedFrameError .crc act
      (UInt64.ofNat (fieldOr Nat j "retry_delay_nanos" 10))
      (UInt32.ofNat (fieldOr Nat j "retry_attempts" 1))
      (fieldOr Bool j "retry_succeeds" true)
      (UInt64.ofNat (fieldOr Nat j "reset_nanos" 100))
  | .networkMtu =>
    let ov := match fieldOr String j "oversize" "drop" with
      | "fragment" => NetworkOversizeDisposition.fragment
      | "typed_error" => .typedError
      | _ => .drop
    return .mtu (UInt64.ofNat (fieldOr Nat j "mtu_bytes" 1500)) ov (fieldOpt String j "typed_error")
  | .networkPauseBackpressure =>
    return .pauseBackpressure (fieldOr String j "class" "default")
      ((fieldOpt Nat j "pause_nanos").map UInt64.ofNat) (fieldOr Bool j "active" true)
  | .networkRecipientSubset =>
    return .recipientSubset (fieldOr (List String) j "drop_members" [])
      (fieldOpt Nat j "retain_count")
  | .networkForwarderLifecycle =>
    return .forwarderLifecycle .restart (UInt64.ofNat (fieldOr Nat j "downtime_nanos" 100))
      (UInt64.ofNat (fieldOr Nat j "elapsed_nanos" 0))
  | .networkForwardingMutation =>
    let mutation := match fieldOr String j "mutation" "blackhole" with
      | "wrong_port" => NetworkForwardingMutation.wrongPort (fieldOr String j "recipient" "node-c")
      | "flood" => .flood (fieldOr (List String) j "recipients" ["node-b", "node-c"])
      | "loop" => .loop (fieldOr String j "next_hop" "node-a") (UInt64.ofNat (fieldOr Nat j "hop_limit" 4))
      | _ => .blackhole
    return .forwardingMutation mutation (UInt64.ofNat (fieldOr Nat j "current_hops" 0))
  | .networkRouteTransition =>
    let pol := if fieldOr String j "in_flight_policy" "drop" == "preserve" then .preserve else .drop
    return .routeTransition (fieldOr String j "old_route" "r1") (fieldOr String j "new_route" "r2")
      pol (fieldOr Bool j "converged" false)
  | .networkControlPlaneService =>
    return .controlPlaneService (UInt64.ofNat (fieldOr Nat j "rate_bps" 1_000_000))
      (UInt32.ofNat (fieldOr Nat j "queue_bound" 16))
      (UInt32.ofNat (fieldOr Nat j "queued_events" 0))
      (UInt64.ofNat (fieldOr Nat j "event_work_bits" 64))
  | .networkFirewallDisposition =>
    let act := match fieldOr String j "action" "accept" with
      | "drop" => NetworkFirewallAction.drop
      | "reject" => .reject
      | _ => .accept
    return .firewallDisposition act (fieldOpt String j "typed_reject")
  | .networkConnectionState =>
    let ov := match fieldOr String j "overflow" "drop_newest" with
      | "evict_oldest" => NetworkConnectionOverflow.evictOldest
      | "typed_error" => .typedError (fieldOr String j "response" "conn_full")
      | _ => .dropNewest
    return .connectionState (UInt32.ofNat (fieldOr Nat j "table_bound" 64))
      (UInt32.ofNat (fieldOr Nat j "table_size" 0))
      (fieldOr Bool j "flow_present" false) ov
  | .networkSharedMedium =>
    return .sharedMedium (UInt32.ofNat (fieldOr Nat j "contenders" 1))
      (fieldOr Bool j "collision" false) (fieldOr Bool j "captured" false)
      (UInt64.ofNat (fieldOr Nat j "backoff_nanos" 0))
      (fieldOr Bool j "duty_cycle_exceeded" false)
  | .networkRfChannel =>
    return .rfChannel (UInt64.ofNat (fieldOr Nat j "carrier_hz" 2_400_000_000))
      (UInt64.ofNat (fieldOr Nat j "bandwidth_hz" 20_000_000))
      (UInt64.ofNat (fieldOr Nat j "tx_power_fw" 1_000_000))
      (UInt64.ofNat (fieldOr Nat j "noise_power_fw" 1_000))
      (UInt64.ofNat (fieldOr Nat j "resolved_delay_nanos" 0))
      ((fieldOpt Nat j "resolved_rate_bps").map UInt64.ofNat)
      (UInt32.ofNat (fieldOr Nat j "resolved_loss_millionths" 0))
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .networkAssociation =>
    return .association (fieldOr Bool j "associated" true)
      (fieldOr Bool j "handoff_pending" false) (fieldOr Bool j "drop_unassociated" true)
  | .networkControlResultTransform =>
    let kind := match fieldOr String j "kind" "replace" with
      | "drop" => NetworkControlResultKind.drop
      | "stale" => .stale
      | "bias" => .bias
      | "error" => .error
      | _ => .replace
    return .controlResultTransform kind (fieldOr Int j "bias_nanos" 0) (fieldOpt String j "error_code")
  | .networkContact =>
    return .contact (fieldOr Bool j "in_contact_window" true)
      (UInt64.ofNat (fieldOr Nat j "range_delay_nanos" 0))
      (fieldOr String j "beam" "beam-1") (fieldOr String j "gateway" "gw-1")
  | .networkCustodyQueue =>
    return .custodyQueue (UInt64.ofNat (fieldOr Nat j "capacity_bytes" 65536))
      (UInt32.ofNat (fieldOr Nat j "capacity_bundles" 32))
      (UInt64.ofNat (fieldOr Nat j "occupied_bytes" 0))
      (UInt32.ofNat (fieldOr Nat j "occupied_bundles" 0))
      (fieldOr Bool j "expired" false)
      (UInt32.ofNat (fieldOr Nat j "visited_hops" 0))
      (UInt32.ofNat (fieldOr Nat j "max_visited_hops" 8))
  | _ => return .availability .up true .preserve

private def runNetworkAdapter (input : Json) : Except String Json := do
  let ctx : NetworkFrameContext :=
    { nowTicks := UInt64.ofNat (fieldOr Nat input "now_ticks" 0)
      payload := ← parseHex input "payload_hex"
      recipients := fieldOr (List String) input "recipients" [] }
  let actions ← (items input "actions").mapM fun aj => do
    let key ← field String aj "effect"
    let k ← match EffectKind.fromKey? key with
      | some e => .ok e
      | none => .error s!"unknown EffectKind '{key}'"
    let tk ← match fieldOpt String aj "target_kind" with
      | none => .ok none
      | some s => match FaultTargetKind.fromStr? s with
        | some t => .ok (some t)
        | none => .error s!"unknown target_kind '{s}'"
    let ph ← match fieldOpt String aj "phase" with
      | none => .ok none
      | some s => match FaultPhase.fromStr? s with
        | some p => .ok (some p)
        | none => .error s!"unknown phase '{s}'"
    let spec ← parseNetworkSpec k aj
    return { effectKind := k, targetKind := tk, phase := ph, spec := spec : NetworkAction }
  match NetworkAdapter.resolveBatch ctx actions with
  | .ok res =>
    return Json.mkObj [
      ("ok", toJson true),
      ("frame_effects", Json.mkObj [
        ("latency_delta_ticks", toJson res.frameEffects.latencyDeltaTicks),
        ("additional_delay_ticks", toJson res.frameEffects.additionalDelayTicks.toNat),
        ("serialization_rate_cap_bps", optJson (fun v => toJson v.toNat) res.frameEffects.serializationRateCapBps),
        ("drop", toJson res.frameEffects.drop),
        ("duplicate_gaps_ticks", listJson (fun g => toJson g.toNat) res.frameEffects.duplicateGapsTicks)
      ]),
      ("link_faults", Json.mkObj [
        ("partitioned", toJson res.linkFaults.partitioned),
        ("added_latency_ticks", toJson res.linkFaults.addedLatencyTicks.toNat),
        ("jitter_window_ticks", toJson res.linkFaults.jitterWindowTicks.toNat),
        ("reorder_window_ticks", toJson res.linkFaults.reorderWindowTicks.toNat)
      ]),
      ("transformed_payload_hex", toJson (bytesToHex res.transformedPayload)),
      ("selected_recipients", listJson toJson res.selectedRecipients),
      ("defer_until_ticks", optJson (fun v => toJson v.toNat) res.deferUntilTicks),
      ("typed_error", optJson toJson res.typedError),
      ("next_bad_state", optJson toJson res.nextBadState),
      ("handled_effects", listJson (fun e => toJson e.asStr) res.handledEffects)
    ]
  | .error e =>
    let tag := match e with
      | .nonNetworkEffect _ => "non_network_effect"
      | .specKindMismatch _ _ => "spec_kind_mismatch"
      | .invalidTargetOrPhase _ _ _ => "invalid_target_or_phase"
      | .invalidParameters _ _ => "invalid_parameters"
      | .arithmeticOverflow _ _ => "arithmetic_overflow"
    return Json.mkObj [("ok", toJson false), ("error", toJson tag)]

/-! ## Mode 4: `storage_adapter` -/

private def parseBlockOp (s : String) : BlockOp :=
  match s with
  | "write" => .write | "flush" => .flush | "get_length" => .getLength
  | "discard" => .discard | _ => .read

private def parseBlockErrorCode (s : String) : BlockErrorCode :=
  match s with
  | "offline" => .offline | "read_only" => .readOnly | "invalid_range" => .invalidRange
  | "busy" => .busy | "timeout" => .timeout | "medium_error" => .mediumError
  | "integrity_error" => .integrityError | "no_space" => .noSpace | "not_found" => .notFound
  | "stale" => .stale
  | _ => .ioError

private def renderBlockErrorCode : BlockErrorCode → String
  | .offline => "offline" | .readOnly => "read_only" | .invalidRange => "invalid_range"
  | .busy => "busy" | .timeout => "timeout" | .mediumError => "medium_error"
  | .integrityError => "integrity_error" | .ioError => "io_error"
  | .noSpace => "no_space" | .notFound => "not_found" | .stale => "stale"

private def renderAvailability : BlockFaultAvailability → String
  | .online => "online" | .offline => "offline" | .readOnly => "read_only" | .degraded => "degraded"

private def renderNinepDirective : NinepResultDirective → Json
  | .normal => Json.mkObj [("kind", toJson "normal")]
  | .errno c => Json.mkObj [("kind", toJson "errno"), ("errno", toJson c.toNat)]
  | .stale obj => Json.mkObj [("kind", toJson "stale"), ("path", toJson obj.path), ("version", toJson obj.version.toNat)]
  | .misdirected obj => Json.mkObj [("kind", toJson "misdirected"), ("path", toJson obj.path), ("version", toJson obj.version.toNat)]

private def parseStorageSpec (k : EffectKind) (j : Json) : Except String StorageEffectSpec := do
  match k with
  | .storageAvailability =>
    let st := match fieldOr String j "state" "online" with
      | "offline" => BlockFaultAvailability.offline
      | "read_only" => .readOnly
      | "degraded" => .degraded
      | _ => .online
    return .availability st
  | .storageReportedCapacity =>
    return .reportedCapacity (UInt64.ofNat (fieldOr Nat j "length_bytes" 65536))
  | .storageLatency =>
    let ops := (fieldOr (List String) j "operations" ["storage_read"]).filterMap FaultOperation.fromStr?
    return .latency ops (UInt64.ofNat (fieldOr Nat j "extra_nanos" 10))
      (UInt64.ofNat (fieldOr Nat j "jitter_nanos" 0))
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .storageService =>
    return .service (ByteArray.mk #[1]) (UInt64.ofNat (fieldOr Nat j "bytes_per_second" 1_000_000))
      ((fieldOpt Nat j "iops").map UInt64.ofNat)
      (UInt32.ofNat (fieldOr Nat j "queue_depth" 32)) .fifo
      (fieldOr Bool j "rebuild_shares_service" false)
  | .storageOperationFailure =>
    let ops := (fieldOr (List String) j "operations" ["storage_read"]).filterMap FaultOperation.fromStr?
    return .operationFailure ops (UInt32.ofNat (fieldOr Nat j "probability_millionths" 1_000_000))
      (parseBlockErrorCode (fieldOr String j "error_code" "io_error"))
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .storageStallTimeout =>
    return .stallTimeout (UInt64.ofNat (fieldOr Nat j "stall_nanos" 100))
      (fieldOpt String j "recovery_event")
      (parseBlockErrorCode (fieldOr String j "timeout_error" "timeout"))
  | .storageCompletionReorder =>
    let sel := match fieldOr String j "selection" "keyed_uniform" with
      | "canonical_first" => StorageSelection.canonicalFirst
      | "canonical_last" => .canonicalLast
      | "all" => .all
      | _ => .keyedUniform
    return .completionReorder (UInt64.ofNat (fieldOr Nat j "window_nanos" 50)) sel
      (UInt64.ofNat (fieldOr Nat j "draw" 0))
  | .storageDuplicateCompletion =>
    return .duplicateCompletion (UInt32.ofNat (fieldOr Nat j "copies" 1))
      (UInt64.ofNat (fieldOr Nat j "gap_nanos" 10))
      ((fieldOpt String j "protocol_error").map parseBlockErrorCode)
  | .storageReadTransform =>
    match fieldOr String j "kind" "xor" with
    | "replace" => return .readTransform (.replace (← parseHex j "bytes_hex"))
    | _ => return .readTransform (.xor (UInt64.ofNat (fieldOr Nat j "offset" 0))
        (← parseHex j "mask_hex" (ByteArray.mk #[0xFF])))
  | .storageWriteDisposition =>
    let disp := match fieldOr String j "disposition" "apply" with
      | "lost" => BlockFaultWriteDisposition.lost
      | "misdirected" => .misdirected (UInt64.ofNat (fieldOr Nat j "destination_offset" 0))
      | _ => .apply
    return .writeDisposition disp
  | .storagePersistenceOrder =>
    return .persistenceOrder (fieldOr String j "ordering_group" "group-a")
      .preserve (UInt64.ofNat (fieldOr Nat j "delay_nanos" 0))
      (fieldOr Bool j "preserve_barriers" true)
  | .storageVolatileCache =>
    return .volatileCache (UInt64.ofNat (fieldOr Nat j "capacity_bytes" 4096))
      .fifo .persist (fieldOr Bool j "power_loss_protected" false)
  | .storageVolatileCacheLoss =>
    let lk := if fieldOr String j "loss_kind" "power_loss" == "protection_failure"
      then StorageVolatileCacheLossKind.protectionFailure else .powerLoss
    return .volatileCacheLoss .all lk
  | .storageFlushDisposition =>
    let kind := match fieldOr String j "kind" "honest" with
      | "error" => BlockFaultFlushDisposition.error (parseBlockErrorCode (fieldOr String j "error_code" "io_error"))
      | "lie" => .lie
      | "stall" => .stall
      | _ => .honest
    return .flushDisposition kind ((fieldOpt Nat j "stall_nanos").map UInt64.ofNat)
      (fieldOpt String j "recovery_event")
      ((fieldOpt String j "timeout_error").map parseBlockErrorCode)
  | .storageMediaRange =>
    let st := match fieldOr String j "state" "bad" with
      | "latent" => BlockMediaRangeState.latent
      | "poisoned" => .poisoned
      | "read_only" => .readOnly
      | _ => .bad
    let ops := (fieldOr (List String) j "operations" ["read"]).map parseBlockOp
    return .mediaRange (ByteArray.mk #[1]) (UInt64.ofNat (fieldOr Nat j "start" 0))
      (UInt64.ofNat (fieldOr Nat j "length" 512)) st ops
      ((fieldOpt Nat j "count_threshold").map UInt64.ofNat)
      ((fieldOpt Nat j "time_threshold_nanos").map UInt64.ofNat)
  | .storageFlashState =>
    let rule : ResolvedBlockFlashRule :=
      { contributor := ByteArray.mk #[1], choiceKey := ByteArray.mk #[2]
        eraseBlockBytes := UInt64.ofNat (fieldOr Nat j "erase_block_bytes" 4096)
        programPageBytes := UInt64.ofNat (fieldOr Nat j "program_page_bytes" 512)
        enduranceCycles := UInt64.ofNat (fieldOr Nat j "endurance_cycles" 1000)
        retention := { minimumAgeNanos := 0, wearAgeNanos := 0, bitProbabilityMillionths := 0, maximumChangedBits := 0 }
        readDisturb := { readThreshold := 1000, neighborPages := 1, bitProbabilityMillionths := 0, maximumChangedBits := 0 }
        programErase := { programProbabilityMillionths := 0, eraseProbabilityMillionths := 0, wornProbabilityMillionths := 0, partialProgram := false, partialErase := false } }
    return .flashState rule
  | .storageControllerLifecycle =>
    return .controllerLifecycle .reset (UInt64.ofNat (fieldOr Nat j "recovery_nanos" 100))
      (fieldOr (List String) j "namespaces" ["ns-1"])
      (fieldOr (List String) j "paths" ["path-1"])
      (parseBlockErrorCode (fieldOr String j "failure_result" "io_error"))
  | .storageArrayState =>
    return .arrayState (UInt32.ofNat (fieldOr Nat j "healthy_members" 3))
      (UInt32.ofNat (fieldOr Nat j "required_quorum" 2))
      (fieldOr Bool j "rebuilding" false)
      (parseBlockErrorCode (fieldOr String j "failure_result" "io_error"))
  | .ninePResult =>
    let ops := (fieldOr (List String) j "operations" ["storage_read"]).filterMap FaultOperation.fromStr?
    let dir := match fieldOr String j "kind" "errno" with
      | "stale" =>
        NinepResultDirective.stale
          { path := fieldOr String j "path" "/old", version := UInt32.ofNat (fieldOr Nat j "version" 1),
            mode := 0o100555, data := ByteArray.empty, deleted := false }
      | "misdirected" =>
        .misdirected
          { path := fieldOr String j "path" "/other", version := UInt32.ofNat (fieldOr Nat j "version" 1),
            mode := 0o100555, data := ByteArray.empty, deleted := false }
      | _ => .errno (UInt32.ofNat (fieldOr Nat j "errno" 5))
    return .ninePResult ops dir
  | .ninePVisibility =>
    return .ninePVisibility (fieldOr String j "update_path" "/data")
      ((fieldOpt Nat j "delay_nanos").map UInt64.ofNat)
      (fieldOpt String j "visibility_event") {}
  | _ => return .availability .online

private def runStorageAdapter (input : Json) : Except String Json := do
  let blockOp := parseBlockOp (fieldOr String input "block_op" "read")
  let fop := match fieldOpt String input "fault_operation" with
    | some s => (FaultOperation.fromStr? s).getD (blockOpToFaultOperation blockOp)
    | none => blockOpToFaultOperation blockOp
  let ctx : StorageRequestContext :=
    { requestId := UInt32.ofNat (fieldOr Nat input "request_id" 1)
      blockOp := blockOp
      faultOperation := fop
      offset := UInt64.ofNat (fieldOr Nat input "offset" 0)
      count := UInt32.ofNat (fieldOr Nat input "count" 512)
      capacityBytes := UInt64.ofNat (fieldOr Nat input "capacity_bytes" 65536)
      nowTicks := UInt64.ofNat (fieldOr Nat input "now_ticks" 0) }
  let actions ← (items input "actions").mapM fun aj => do
    let key ← field String aj "effect"
    let k ← match EffectKind.fromKey? key with
      | some e => .ok e
      | none => .error s!"unknown EffectKind '{key}'"
    let tk ← match fieldOpt String aj "target_kind" with
      | none => .ok none
      | some s => match FaultTargetKind.fromStr? s with
        | some t => .ok (some t)
        | none => .error s!"unknown target_kind '{s}'"
    let ph ← match fieldOpt String aj "phase" with
      | none => .ok none
      | some s => match FaultPhase.fromStr? s with
        | some p => .ok (some p)
        | none => .error s!"unknown phase '{s}'"
    let spec ← parseStorageSpec k aj
    return { effectKind := k, targetKind := tk, phase := ph, spec := spec : StorageAction }
  match StorageAdapter.resolveBatch ctx actions with
  | .ok res =>
    return Json.mkObj [
      ("ok", toJson true),
      ("block_directive", Json.mkObj [
        ("availability", toJson (renderAvailability res.blockDirective.availability)),
        ("reported_capacity_bytes", toJson res.blockDirective.reportedCapacityBytes.toNat),
        ("error_result", optJson (fun c => toJson (renderBlockErrorCode c)) res.blockDirective.errorResult),
        ("additional_latency_nanos", toJson res.blockDirective.additionalLatencyNanos.toNat),
        ("read_transform_count", toJson res.blockDirective.readTransforms.length),
        ("media_rule_count", toJson res.blockDirective.mediaRules.length),
        ("flash_rule_count", toJson res.blockDirective.flashRules.length),
        ("duplicate_completion_count", toJson res.blockDirective.duplicateCompletions.length),
        ("has_cache_policy", toJson res.blockDirective.cachePolicy.isSome)
      ]),
      ("service_rule_count", toJson res.serviceRules.length),
      ("ninep_directive", renderNinepDirective res.ninepDirective),
      ("retain_completion", toJson res.retainCompletion),
      ("retention_timeout_ticks", optJson (fun v => toJson v.toNat) res.retentionTimeoutTicks),
      ("handled_effects", listJson (fun e => toJson e.asStr) res.handledEffects)
    ]
  | .error e =>
    let tag := match e with
      | .nonStorageEffect _ => "non_storage_effect"
      | .specKindMismatch _ _ => "spec_kind_mismatch"
      | .invalidTargetOrPhase _ _ _ => "invalid_target_or_phase"
      | .invalidParameters _ _ => "invalid_parameters"
      | .arithmeticOverflow _ _ => "arithmetic_overflow"
      | .policyConflict _ _ => "policy_conflict"
    return Json.mkObj [("ok", toJson false), ("error", toJson tag)]

/-! ## Mode 5: `fault_command_abi` -/

private def runFaultCommandAbi (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "encode_command" =>
    let kindTag := UInt16.ofNat (← field Nat input "command_kind")
    let kind ← match FaultCommandKind.fromU16 kindTag with
      | .ok k => .ok k
      | .error e => .error s!"invalid command_kind: {e.asStr}"
    let phaseTag := UInt16.ofNat (← field Nat input "phase")
    let phase ← match FaultBoundaryPhase.fromU16 phaseTag with
      | .ok p => .ok p
      | .error e => .error s!"invalid phase: {e.asStr}"
    let payload ← parseHex input "payload_hex"
    let computedHash := (Crucible.Crypto.Blake3.hash payload).bytes
    let payloadHash ← parseHash32 input "payload_hash_hex" computedHash
    let hdr : FaultCommandHeaderV1 :=
      { abiMajor := UInt16.ofNat (fieldOr Nat input "abi_major" FAULT_COMMAND_ABI_MAJOR.toNat)
        abiMinor := UInt16.ofNat (fieldOr Nat input "abi_minor" FAULT_COMMAND_ABI_MINOR.toNat)
        commandKind := kind
        commandFlags := UInt16.ofNat (fieldOr Nat input "command_flags" 0)
        phase := phase
        semanticVersion := UInt32.ofNat (fieldOr Nat input "semantic_version" FAULT_COMMAND_SEMANTIC_VERSION.toNat)
        commandSequence := UInt64.ofNat (fieldOr Nat input "command_sequence" 1)
        targetNodeHash := ← parseHash32 input "target_node_hash_hex"
        targetIcount := UInt64.ofNat (fieldOr Nat input "target_icount" 0)
        authorizationCeilingIcount := UInt64.ofNat (fieldOr Nat input "authorization_ceiling_icount" 0)
        bindingHash := ← parseHash32 input "binding_hash_hex"
        opportunityHash := ← parseHash32 input "opportunity_hash_hex"
        expectedPreconditionHash := ← parseHash32 input "expected_precondition_hash_hex"
        payloadHash := payloadHash
        payloadOffset := UInt64.ofNat (fieldOr Nat input "payload_offset" 0)
        payloadLength := UInt32.ofNat (fieldOr Nat input "payload_length" payload.size) }
    let hdrBytes := hdr.encode
    let slot : FaultCommandSlotV1 :=
      { reservationStart := UInt64.ofNat (fieldOr Nat input "reservation_start" 0)
        payloadStart := UInt64.ofNat (fieldOr Nat input "payload_start" 0)
        reservationEnd := UInt64.ofNat (fieldOr Nat input "reservation_end" payload.size)
        header := hdrBytes }
    let slotBytes := slot.encode
    let hdrRoundtrip := match FaultCommandHeaderV1.decodeHeader hdrBytes with
      | .ok d => d == hdr | .error _ => false
    let slotRoundtrip := match FaultCommandSlotV1.decode slotBytes with
      | .ok d => d == slot | .error _ => false
    let roundtripOk := hdrRoundtrip && slotRoundtrip
    return Json.mkObj [
      ("ok", toJson true),
      ("header_len", toJson hdrBytes.size),
      ("header_hex", toJson (bytesToHex hdrBytes)),
      ("slot_len", toJson slotBytes.size),
      ("slot_hex", toJson (bytesToHex slotBytes)),
      ("payload_hash_hex", toJson (bytesToHex payloadHash)),
      ("roundtrip_ok", toJson roundtripOk)
    ]
  | "decode_command" =>
    let hdrBytes ← parseHex input "header_hex"
    let region ← parseHex input "payload_region_hex"
    match FaultCommandHeaderV1.decode hdrBytes region with
    | .ok (hdr, payload) =>
      return Json.mkObj [
        ("ok", toJson true),
        ("command_kind", toJson hdr.commandKind.toU16.toNat),
        ("command_kind_name", toJson hdr.commandKind.asStr),
        ("phase", toJson hdr.phase.toU16.toNat),
        ("command_sequence", toJson hdr.commandSequence.toNat),
        ("target_icount", toJson hdr.targetIcount.toNat),
        ("authorization_ceiling_icount", toJson hdr.authorizationCeilingIcount.toNat),
        ("payload_hex", toJson (bytesToHex payload)),
        ("payload_hash_hex", toJson (bytesToHex hdr.payloadHash))
      ]
    | .error e =>
      return Json.mkObj [("ok", toJson false), ("error", toJson e.asStr)]
  | "encode_result" =>
    let statusTag := UInt16.ofNat (← field Nat input "status")
    let status ← match FaultResultStatus.fromU16 statusTag with
      | .ok s => .ok s
      | .error e => .error s!"invalid status: {e.asStr}"
    let phaseTag := UInt16.ofNat (← field Nat input "phase")
    let phase ← match FaultBoundaryPhase.fromU16 phaseTag with
      | .ok p => .ok p
      | .error e => .error s!"invalid phase: {e.asStr}"
    let payload ← parseHex input "payload_hex"
    let computedHash := (Crucible.Crypto.Blake3.hash payload).bytes
    let payloadHash ← parseHash32 input "result_payload_hash_hex" computedHash
    let hdr : FaultResultHeaderV2 :=
      { abiMajor := UInt16.ofNat (fieldOr Nat input "abi_major" FAULT_COMMAND_ABI_MAJOR.toNat)
        abiMinor := UInt16.ofNat (fieldOr Nat input "abi_minor" FAULT_COMMAND_ABI_MINOR.toNat)
        commandKind := UInt16.ofNat (← field Nat input "command_kind")
        status := status
        semanticVersion := UInt32.ofNat (fieldOr Nat input "semantic_version" FAULT_COMMAND_SEMANTIC_VERSION.toNat)
        commandSequence := UInt64.ofNat (fieldOr Nat input "command_sequence" 1)
        observedIcount := UInt64.ofNat (fieldOr Nat input "observed_icount" 0)
        appliedIcount := UInt64.ofNat (fieldOr Nat input "applied_icount" 0)
        emittedTick := UInt64.ofNat (fieldOr Nat input "emitted_tick" 0)
        capabilityVersion := UInt32.ofNat (fieldOr Nat input "capability_version" 1)
        phase := phase
        beforeHash := ← parseHash32 input "before_hash_hex"
        afterHash := ← parseHash32 input "after_hash_hex"
        evidenceHash := ← parseHash32 input "evidence_hash_hex"
        resultPayloadHash := payloadHash
        resultOffset := UInt64.ofNat (fieldOr Nat input "result_offset" 0)
        resultLength := UInt32.ofNat (fieldOr Nat input "result_length" payload.size) }
    let hdrBytes := hdr.encode
    let slot : FaultResultSlotV2 :=
      { reservationStart := UInt64.ofNat (fieldOr Nat input "reservation_start" 0)
        payloadStart := UInt64.ofNat (fieldOr Nat input "payload_start" 0)
        reservationEnd := UInt64.ofNat (fieldOr Nat input "reservation_end" payload.size)
        header := hdrBytes }
    let slotBytes := slot.encode
    let hdrRoundtrip := match FaultResultHeaderV2.decodeHeader hdrBytes with
      | .ok d => d == hdr | .error _ => false
    let slotRoundtrip := match FaultResultSlotV2.decode slotBytes with
      | .ok d => d == slot | .error _ => false
    let roundtripOk := hdrRoundtrip && slotRoundtrip
    return Json.mkObj [
      ("ok", toJson true),
      ("header_len", toJson hdrBytes.size),
      ("header_hex", toJson (bytesToHex hdrBytes)),
      ("slot_len", toJson slotBytes.size),
      ("slot_hex", toJson (bytesToHex slotBytes)),
      ("result_payload_hash_hex", toJson (bytesToHex payloadHash)),
      ("roundtrip_ok", toJson roundtripOk)
    ]
  | "decode_result" =>
    let hdrBytes ← parseHex input "header_hex"
    let region ← parseHex input "payload_region_hex"
    match FaultResultHeaderV2.decode hdrBytes region with
    | .ok (hdr, payload) =>
      return Json.mkObj [
        ("ok", toJson true),
        ("command_kind", toJson hdr.commandKind.toNat),
        ("status", toJson hdr.status.toU16.toNat),
        ("status_name", toJson hdr.status.asStr),
        ("phase", toJson hdr.phase.toU16.toNat),
        ("command_sequence", toJson hdr.commandSequence.toNat),
        ("observed_icount", toJson hdr.observedIcount.toNat),
        ("applied_icount", toJson hdr.appliedIcount.toNat),
        ("emitted_tick", toJson hdr.emittedTick.toNat),
        ("payload_hex", toJson (bytesToHex payload)),
        ("result_payload_hash_hex", toJson (bytesToHex hdr.resultPayloadHash))
      ]
    | .error e =>
      return Json.mkObj [("ok", toJson false), ("error", toJson e.asStr)]
  | "capability_manifest" =>
    let rows ← (items input "rows").mapM fun rj => do
      let kind ← match FaultCommandKind.fromU16 (UInt16.ofNat (← field Nat rj "command_kind")) with
        | .ok k => .ok k | .error e => .error e.asStr
      let scope ← match FaultCapabilityScope.fromU16 (UInt16.ofNat (← field Nat rj "scope")) with
        | .ok s => .ok s | .error e => .error e.asStr
      return {
        commandKind := kind, scope := scope,
        semanticVersion := UInt32.ofNat (fieldOr Nat rj "semantic_version" 1),
        phaseMask := UInt32.ofNat (fieldOr Nat rj "phase_mask" 1),
        maximumPayloadBytes := UInt32.ofNat (fieldOr Nat rj "maximum_payload_bytes" DEFAULT_FAULT_PAYLOAD_BYTES.toNat),
        maximumPendingCommands := UInt32.ofNat (fieldOr Nat rj "maximum_pending_commands" DEFAULT_FAULT_COMMAND_CAPACITY.toNat),
        requiredFeatureBits := UInt64.ofNat (fieldOr Nat rj "required_feature_bits" 0),
        capabilityHash := ← parseHash32 rj "capability_hash_hex"
      : FaultCapabilityRowV1 }
    match faultCapabilityManifestDigest rows with
    | .ok dig =>
      return Json.mkObj [
        ("ok", toJson true),
        ("row_count", toJson rows.length),
        ("row_bytes", toJson FAULT_CAPABILITY_ROW_V1_BYTES),
        ("manifest_digest_hex", toJson dig.toHex)
      ]
    | .error e =>
      return Json.mkObj [("ok", toJson false), ("error", toJson e.asStr)]
  | "identity_hashes" =>
    let objName := fieldOr String input "object_name" "node-a"
    let archTag := UInt16.ofNat (fieldOr Nat input "architecture_tag" 2)
    let arch ← match FaultCapabilityScope.fromU16 archTag with
      | .ok a => .ok a | .error e => .error e.asStr
    let cpuModel := fieldOr String input "cpu_model" "qemu64-x86_64-cpu"
    return Json.mkObj [
      ("ok", toJson true),
      ("object_id_hash_hex", toJson (faultObjectIdHashV1 objName).toHex),
      ("architecture", toJson arch.asStr),
      ("cpu_model_digest_hex", toJson (faultRegisterCpuModelDigestV1 arch cpuModel).toHex)
    ]
  | other => throw s!"unknown fault_command_abi op '{other}'"

/-! ## Top-level command dispatcher -/

private def runFaultAdaptersAbi (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "catalog_manifest" => .ok runCatalogManifest
  | "opportunity_id" => runOpportunityId input
  | "network_adapter" => runNetworkAdapter input
  | "storage_adapter" => runStorageAdapter input
  | "fault_command_abi" => runFaultCommandAbi input
  | other => throw s!"unknown fault-adapters-abi mode '{other}'"

/-- Vector commands contributed by this reference module. -/
def commands : List Command :=
  [("fault-adapters-abi", runFaultAdaptersAbi)]

end Reference.FaultAdaptersAbi
