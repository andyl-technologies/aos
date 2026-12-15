import Crucible.Cpu.InstructionBoundary
import Crucible.Cpu.InterruptModel
import Crucible.Cpu.MemoryFaultBus
import Crucible.Cpu.RegisterFile
import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Device.AcceleratorExec
import Crucible.Engine.ClosedWorld
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.Stateful
import Crucible.Engine.StateRootV0
import Crucible.Protocol.FaultCommandAbi
import Crucible.Vm.ClockModel
import Crucible.Vm.FaultEngine
import Crucible.Vm.RrMachine
import Reference.CpuFaultSlices
import Reference.GuestTape
import Reference.Json
import Reference.Protocol
import Reference.RrClock
import Reference.Run
import Reference.SignalEval

/-!
# Co-Simulated Accelerator, Closed-World Composition, and Live `accelerator` Oracle

Provides:
* `accelerator-exec` (`acceleratorExecCommand`): executable vector replay and
  codec driver for `Crucible.Device.AcceleratorExec` (exact 4,736-byte
  `AcceleratorEntry` wire encode/decode/roundtrip, padding-independent
  `"crucible.accelerator-entry.v1\0"` durable bytes and BLAKE3 digest,
  `"crucible.accelerator-job.v1\0"` job identity material and digest,
  cancellation envelope verification, deterministic integer-only 3-schema
  servicer execution, all four `accelerator.*` fault effects, and weakened
  `allow_both_ecc_and_transform`).
* `closed-world` (`closedWorldCommand`): executable vector command driving
  `Crucible.Engine.ClosedWorld` across `"effect_routing_manifest"` (the closed
  71-effect routing partition across all 10 subsystems) and `"diff_closed_world"`
  (dual-resolution `.event` / `.faultBoundary` differential evaluation composing
  inline `SignalEvaluator`, `FaultEngine`, `RrMachine`, `ClockModel`,
  `MemoryFaultBus` + live 4 KiB RAM Merkle verification, `RegisterFile`,
  `InterruptModel`, `InstructionBoundary`, `AcceleratorExec`, `WorldReducer`,
  `StateRootV0`, and verified `Bisection.bisect`).
* `acceleratorOracle`: live stateful `crucible.formal-oracle.v1` oracle
  (`"accelerator"`, required channel `fault_signal`), accepting both abstract
  `"op"` commands and live `"accelerator_transition"` events with strict
  fail-closed negative controls.
-/

open Lean
open Crucible.Crypto.Blake3 (Blake3Digest bytesToHex bytesOfHex?)
open Crucible.Device.AcceleratorExec
open Crucible.Engine.ClosedWorld
open Crucible.Engine.FaultSignal.Catalog (EffectKind)
open Crucible.Engine.FaultSignal.Stateful (SignalProgram SignalEvaluatorState)
open Crucible.Engine.StateRootV0
  (DiffRunMode DiffRunOutcome GUEST_TAPE_SCHEMA)
open Crucible.Protocol.FaultCommandAbi (FaultCapabilityScope)

namespace Reference.Accelerator

/-! ## Shared JSON and hex helpers -/

private def parseOptHex (j : Json) (key : String) (default : ByteArray := ByteArray.empty) :
    Except String ByteArray := do
  match fieldOpt String j key with
  | none => return default
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{key}'"

private def parseReqHex (j : Json) (key : String) : Except String ByteArray := do
  let h ← field String j key
  match bytesOfHex? h with
  | some bs => return bs
  | none => throw s!"invalid hex in '{key}'"

private def parseU64 (j : Json) (key : String) (default : UInt64 := 0) : UInt64 :=
  UInt64.ofNat (fieldOr Nat j key default.toNat)

private def parseU32 (j : Json) (key : String) (default : UInt32 := 0) : UInt32 :=
  UInt32.ofNat (fieldOr Nat j key default.toNat)

private def parseU16 (j : Json) (key : String) (default : UInt16 := 0) : UInt16 :=
  UInt16.ofNat (fieldOr Nat j key default.toNat)

private def defaultDeviceId : ByteArray :=
  mkBytes ACCELERATOR_DEVICE_ID_BYTES fun _ => (0x11 : UInt8)

/-- Computes the exact 32-byte `fault_object_id_hash_v1(name)` matching
`crates/crucible/crucible-qemu-shmem/src/shmem/fault_target_manifest.rs`. -/
private def faultObjectIdHashV1 (name : String) : ByteArray :=
  (Crucible.Crypto.StableHasher.contentHashFromCanonicalMaterial
    "crucible.fault-object.v1" name.toUTF8).bytes

private def parseDeviceId (j : Json) : Except String ByteArray := do
  match fieldOpt String j "device_id_hex" with
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw "invalid hex in 'device_id_hex'"
  | none =>
    match fieldOpt String j "device_id" with
    | some s =>
      match bytesOfHex? s with
      | some bs =>
        if bs.size == ACCELERATOR_DEVICE_ID_BYTES then return bs
        else return faultObjectIdHashV1 s
      | none =>
        return faultObjectIdHashV1 s
    | none => return defaultDeviceId

private def parseAccelClass (j : Json) : Except String AcceleratorClass := do
  let raw? := (j.getObjVal? "class").toOption.orElse (fun _ => (j.getObjVal? "accel_class").toOption)
  match raw? with
  | none => throw "missing accelerator class"
  | some (.str s) =>
    match s with
    | "gpu" | "Gpu" | "GPU" => .ok .gpu
    | "tpu" | "Tpu" | "TPU" => .ok .tpu
    | "fpga" | "Fpga" | "FPGA" => .ok .fpga
    | other => .error s!"unknown accelerator class '{other}'"
  | some (.num n) =>
    match n.toString with
    | "1" => .ok .gpu
    | "2" => .ok .tpu
    | "3" => .ok .fpga
    | other => .error s!"unknown accelerator class tag '{other}'"
  | some _ => .error "accelerator class must be string or integer"

private def accelClassName : AcceleratorClass → String
  | .gpu => "gpu"
  | .tpu => "tpu"
  | .fpga => "fpga"

private def parseAccelTransition (s : String) : Except String AcceleratorTransition :=
  match s with
  | "disappear" => .ok .disappear
  | "reset" => .ok .reset
  | "reconnect" => .ok .reconnect
  | other => .error s!"unknown accelerator transition '{other}'"

private def parseAccelStatePolicy (s : String) : Except String AcceleratorStatePolicy :=
  match s with
  | "preserve" => .ok .preserve
  | "clear" => .ok .clear
  | "device_reset" => .ok .deviceReset
  | other => .error s!"unknown accelerator state policy '{other}'"

private def parseAccelEccKind (s : String) : Except String AcceleratorEccKind :=
  match s with
  | "corrected" => .ok .corrected
  | "uncorrectable" => .ok .uncorrectable
  | other => .error s!"unknown accelerator ecc kind '{other}'"

private def entryErrorName : AcceleratorEntryError → String
  | .entryLength _ => "entry_length"
  | .badProtocolVersion _ => "bad_protocol_version"
  | .invalidIdentity => "invalid_identity"
  | .unknownClass _ => "unknown_class"
  | .invalidJob => "invalid_job"
  | .dataTooLarge _ _ => "data_too_large"
  | .nonzeroReservedBytes => "nonzero_reserved_bytes"

private def accelRefusalName : Crucible.Device.AcceleratorExec.Refusal → String
  | .deviceAbsent => "device_absent"
  | .invalidEntry => "invalid_entry"
  | .notARequest => "not_a_request"
  | .notACancellation => "not_a_cancellation"
  | .queueFull => "queue_full"
  | .duplicateJobKey => "duplicate_job_key"
  | .unknownJobKey => "unknown_job_key"
  | .cancellationMismatch => "cancellation_mismatch"
  | .noDueJob => "no_due_job"
  | .invalidDeviceId => "invalid_device_id"
  | .invalidResultTransform => "invalid_result_transform"
  | .invalidMemoryRange => "invalid_memory_range"
  | .memoryEventNotExclusive => "memory_event_not_exclusive"
  | .invalidServiceConfig => "invalid_service_config"

/-! ## Section 1: `AcceleratorEntry` codec & `"accelerator-exec"` vector command -/

private def parseAcceleratorEntry (j : Json) (defaultFlags : UInt16 := 0) :
    Except String AcceleratorEntry := do
  let sequence := parseU64 j "sequence" 0
  let generation := parseU64 j "generation" 1
  let deviceId ← parseDeviceId j
  let accelClass ← parseAccelClass j
  let jobKind := parseU16 j "job_kind" 0
  let queueId := parseU16 j "queue_id" 0
  let status := parseU16 j "status" 0
  let protocolVersion := parseU16 j "protocol_version" ACCELERATOR_PROTOCOL_VERSION
  let flags := parseU16 j "flags" defaultFlags
  let serviceUnits := parseU64 j "service_units" 0
  let submitIcount := parseU64 j "submit_icount" 0
  let outputCapacity := parseU32 j "output_capacity" 0
  let data ← parseOptHex j "data_hex" ByteArray.empty
  return {
    sequence
    generation
    deviceId
    accelClass
    jobKind
    queueId
    status
    protocolVersion
    flags
    serviceUnits
    submitIcount
    outputCapacity
    data
  }

/-- Fail-closed decoder for the padding-independent `"crucible.accelerator-entry.v1\0"`
canonical durable byte format matching `ring_accelerator.rs::from_canonical_bytes`. -/
private def decodeDurableEntry (bs : ByteArray) : Except String AcceleratorEntry := do
  let prefixLen := ACCELERATOR_ENTRY_DOMAIN.size
  let headerLen := prefixLen + 8 + 8 + 32 + 2 + 2 + 2 + 2 + 2 + 8 + 8 + 4 + 4
  if bs.size < headerLen then
    throw "canonical_decode"
  if readFixed bs 0 prefixLen != ACCELERATOR_ENTRY_DOMAIN then
    throw "canonical_decode"
  let sequence := readU64LE bs prefixLen
  let generation := readU64LE bs (prefixLen + 8)
  let deviceId := readFixed bs (prefixLen + 16) ACCELERATOR_DEVICE_ID_BYTES
  let accelClass ←
    match AcceleratorClass.fromU16 (readU16LE bs (prefixLen + 48)) with
    | .ok c => .ok c
    | .error _ => .error "canonical_decode"
  let jobKind := readU16LE bs (prefixLen + 50)
  let queueId := readU16LE bs (prefixLen + 52)
  let status := readU16LE bs (prefixLen + 54)
  let flags := readU16LE bs (prefixLen + 56)
  let serviceUnits := readU64LE bs (prefixLen + 58)
  let submitIcount := readU64LE bs (prefixLen + 66)
  let outputCapacity := readU32LE bs (prefixLen + 74)
  let dataLen := (readU32LE bs (prefixLen + 78)).toNat
  if dataLen > ACCELERATOR_MAX_DATA || bs.size != headerLen + dataLen then
    throw "canonical_decode"
  let data := readFixed bs headerLen dataLen
  let entry : AcceleratorEntry := {
    sequence
    generation
    deviceId
    accelClass
    jobKind
    queueId
    status
    protocolVersion := ACCELERATOR_PROTOCOL_VERSION
    flags
    serviceUnits
    submitIcount
    outputCapacity
    data
  }
  if !entry.isValid then
    throw "canonical_decode"
  return entry

private def entrySummaryJson (e : AcceleratorEntry) : Json :=
  Json.mkObj
    [("sequence", Json.num e.sequence.toNat),
     ("generation", Json.num e.generation.toNat),
     ("class", Json.str (accelClassName e.accelClass)),
     ("job_kind", Json.num e.jobKind.toNat),
     ("queue_id", Json.num e.queueId.toNat),
     ("status", Json.num e.status.toNat),
     ("flags", Json.num e.flags.toNat),
     ("service_units", Json.num e.serviceUnits.toNat),
     ("submit_icount", Json.num e.submitIcount.toNat),
     ("output_capacity", Json.num e.outputCapacity.toNat),
     ("data_hex", Json.str (bytesToHex e.data))]

private def serviceConfigJson (cfg : AcceleratorServiceConfig) : Json :=
  Json.mkObj
    [("capacity_numerator", Json.num cfg.capacityNum.toNat),
     ("capacity_denominator", Json.num cfg.capacityDen.toNat),
     ("memory_bps", optJson (fun n => Json.num n.toNat) cfg.memoryBps),
     ("jobs_per_sec", optJson (fun n => Json.num n.toNat) cfg.jobsPerSec),
     ("temperature_millikelvin", Json.num cfg.temperatureMillikelvin.toNat),
     ("power_milliwatts", Json.num cfg.powerMilliwatts.toNat)]

def acceleratorStateJson (s : Crucible.Device.AcceleratorExec.State) : Json :=
  Json.mkObj
    [("device_present", Json.bool s.devicePresent),
     ("pending_count", Json.num s.servicer.pending.length),
     ("completed_count", Json.num s.servicer.completedCount),
     ("cancelled_count", Json.num s.servicer.cancelledCount),
     ("completions", listJson entrySummaryJson s.servicer.completions.reverse),
     ("result_transform_count", Json.num s.resultTransforms.length),
     ("device_memory_bytes", Json.num s.deviceMemory.length),
     ("memory_event_count", Json.num s.memoryEvents.length),
     ("lifecycle_transitions", Json.num s.lifecycleTransitions),
     ("exclusivity_violations", Json.num s.exclusivityViolations),
     ("service_config", serviceConfigJson s.serviceConfig)]

/-- Parses one `Crucible.Device.AcceleratorExec.Event` from JSON. When
`currentState?` is provided and `cancel_job` omits both `target_job_digest_hex`
and `target_data_hex`, resolves the queued job's digest from `currentState?`. -/
def parseAcceleratorEvent (step : Json)
    (currentState? : Option Crucible.Device.AcceleratorExec.State := none) :
    Except String Crucible.Device.AcceleratorExec.Event := do
  let op ← field String step "op"
  match op with
  | "submit_job" | "submit" =>
    let entryJson := (Reference.GuestTape.fieldOptObj step "entry").getD step
    let entry ← parseAcceleratorEntry entryJson ACCELERATOR_FLAG_REQUEST
    return .submitJob entry
  | "complete_next_job" | "complete" =>
    let guestIcount := parseU64 step "guest_icount" (parseU64 step "icount" 0)
    return .completeNextJob guestIcount
  | "cancel_job" | "cancel" =>
    let cancelJson :=
      (Reference.GuestTape.fieldOptObj step "cancellation")
        |>.orElse (fun _ => Reference.GuestTape.fieldOptObj step "entry")
        |>.getD step
    let cancel ← parseAcceleratorEntry cancelJson ACCELERATOR_FLAG_CANCELLATION
    let targetDigest ←
      match fieldOpt String step "target_job_digest_hex" with
      | some h =>
        match Blake3Digest.ofHex? h with
        | some d => pure d
        | none => throw "invalid 32-byte hex in 'target_job_digest_hex'"
      | none =>
        match fieldOpt String step "target_data_hex" with
        | some h =>
          match bytesOfHex? h with
          | some bs =>
            pure (Crucible.Crypto.Blake3.hash
              (jobIdentityMaterial cancel.accelClass cancel.jobKind cancel.queueId
                cancel.serviceUnits cancel.outputCapacity bs))
          | none => throw "invalid hex in 'target_data_hex'"
        | none =>
          match currentState? with
          | some st =>
            let key : JobKey := { generation := cancel.generation, sequence := cancel.sequence }
            match findPendingByKey st.servicer.pending key with
            | some p => pure p.jobDigest
            | none => pure (jobIdentityDigest cancel)
          | none => pure (jobIdentityDigest cancel)
    return .cancelJob cancel targetDigest
  | "apply_lifecycle" | "lifecycle" =>
    let effJson := (Reference.GuestTape.fieldOptObj step "effect").getD step
    let deviceId ← parseDeviceId effJson
    let trStr ← field String effJson "transition"
    let transition ← parseAccelTransition trStr
    let qpStr := fieldOr String effJson "queue_policy" "preserve"
    let mpStr := fieldOr String effJson "memory_policy" "preserve"
    let queuePolicy ← parseAccelStatePolicy qpStr
    let memoryPolicy ← parseAccelStatePolicy mpStr
    return .applyLifecycle { deviceId, transition, queuePolicy, memoryPolicy }
  | "arm_result_transform" | "result_transform" =>
    let trJson := (Reference.GuestTape.fieldOptObj step "transform").getD step
    let jobKind := parseU16 trJson "job_kind" 0
    let queue := (fieldOpt Nat trJson "queue").map UInt16.ofNat
    let offset := parseU64 trJson "offset" 0
    let mask ← parseOptHex trJson "mask_hex" ByteArray.empty
    let value ← parseOptHex trJson "value_hex" ByteArray.empty
    return .armResultTransform { jobKind, queue, offset, mask, value }
  | "apply_memory_event" | "memory_event" =>
    let evJson := (Reference.GuestTape.fieldOptObj step "event").getD step
    let offset := parseU64 evJson "offset" 0
    let length := parseU64 evJson "length" 0
    let ecc ←
      match fieldOpt String evJson "ecc" with
      | none => pure none
      | some s => pure (some (← parseAccelEccKind s))
    let syndrome := (fieldOpt Nat evJson "syndrome").map UInt64.ofNat
    let transformHex? :=
      (fieldOpt String evJson "transform_hex").orElse (fun _ => fieldOpt String evJson "transform")
    let transform ←
      match transformHex? with
      | none => pure none
      | some h =>
        match bytesOfHex? h with
        | some bs => pure (some bs)
        | none => throw "invalid hex in memory event transform"
    return .applyMemoryEvent { offset, length, ecc, syndrome, transform }
  | "configure_service" | "service" =>
    let cfgJson := (Reference.GuestTape.fieldOptObj step "config").getD step
    let capacityNum :=
      match fieldOpt Nat cfgJson "capacity_numerator" with
      | some n => UInt64.ofNat n
      | none => parseU64 cfgJson "capacity_num" 1
    let capacityDen :=
      match fieldOpt Nat cfgJson "capacity_denominator" with
      | some n => UInt64.ofNat n
      | none => parseU64 cfgJson "capacity_den" 1
    let memoryBps := (fieldOpt Nat cfgJson "memory_bps").map UInt64.ofNat
    let jobsPerSec := (fieldOpt Nat cfgJson "jobs_per_sec").map UInt64.ofNat
    let temperatureMillikelvin := parseU64 cfgJson "temperature_millikelvin" 300_000
    let powerMilliwatts := parseU64 cfgJson "power_milliwatts" 150_000
    return .configureService
      { capacityNum, capacityDen, memoryBps, jobsPerSec, temperatureMillikelvin, powerMilliwatts }
  | other => .error s!"unknown accelerator-exec op '{other}'"

private def runAcceleratorCodec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "encode_entry" | "roundtrip_entry" | "durable_entry" =>
    let entryJson := (Reference.GuestTape.fieldOptObj input "entry").getD input
    match parseAcceleratorEntry entryJson 0 with
    | .error msg =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str msg)]
    | .ok entry =>
      let wire := encodeEntry entry
      if !entry.isValid then
        let errTag :=
          match decodeEntry wire with
          | .error e => entryErrorName e
          | .ok _ => "invalid_entry"
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str errTag)]
      match decodeEntry wire with
      | .error e =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (entryErrorName e))]
      | .ok decoded =>
        let durable := durableEntryMaterial entry
        let durableDigest := durableEntryDigest entry
        let jobMat :=
          jobIdentityMaterial entry.accelClass entry.jobKind entry.queueId
            entry.serviceUnits entry.outputCapacity entry.data
        let jobDigest := jobIdentityDigest entry
        let envDigest := jobEnvelopeDigest entry
        let cancel := mkCancellation entry
        let cancelMatches :=
          sameJobEnvelope entry cancel &&
          decide (jobEnvelopeDigest cancel = envDigest) &&
          cancel.isCancellation &&
          cancel.data.size == 0 &&
          cancel.status == 0
        let base : List (String × Json) :=
          [("ok", Json.bool true),
           ("wire_size", Json.num wire.size),
           ("roundtrip_ok", Json.bool (decoded == entry)),
           ("durable_len", Json.num durable.size),
           ("durable_hex", Json.str (bytesToHex durable)),
           ("durable_digest_hex", Json.str durableDigest.toHex),
           ("job_material_len", Json.num jobMat.size),
           ("job_material_hex", Json.str (bytesToHex jobMat)),
           ("job_digest_hex", Json.str jobDigest.toHex),
           ("job_envelope_digest_hex", Json.str envDigest.toHex),
           ("cancellation_envelope_matches", Json.bool cancelMatches),
           ("is_completion", Json.bool entry.isCompletion),
           ("is_cancellation", Json.bool entry.isCancellation)]
        return Json.mkObj base
  | "decode_entry" =>
    if let some _ := fieldOpt String input "wire_hex" then
      let wire ← parseReqHex input "wire_hex"
      match decodeEntry wire with
      | .error e =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (entryErrorName e))]
      | .ok entry =>
        return Json.mkObj
          [("ok", Json.bool true),
           ("wire_size", Json.num wire.size),
           ("entry", entrySummaryJson entry)]
    else if let some h :=
        (fieldOpt String input "durable_hex").orElse (fun _ => fieldOpt String input "canonical_hex") then
      let bs ←
        match bytesOfHex? h with
        | some b => pure b
        | none => throw "invalid hex in durable_hex"
      match decodeDurableEntry bs with
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str err)]
      | .ok entry =>
        return Json.mkObj
          [("ok", Json.bool true),
           ("durable_len", Json.num bs.size),
           ("durable_digest_hex", Json.str (durableEntryDigest entry).toHex),
           ("entry", entrySummaryJson entry)]
    else
      throw "decode_entry requires 'wire_hex' or 'durable_hex'"
  | other => .error s!"unknown accelerator-exec codec op '{other}'"

private def accelVerdictJson : Option Crucible.Device.AcceleratorExec.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (accelRefusalName r))]

/-- Vector command runner for `"accelerator-exec"`. -/
def runAcceleratorExec (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "machine"
  match mode with
  | "codec" => runAcceleratorCodec input
  | "machine" =>
    let rules : Crucible.Device.AcceleratorExec.Rules :=
      { allowBothEccAndTransform := fieldOr Bool input "allow_both_ecc_and_transform" false }
    let m := Crucible.Device.AcceleratorExec.machineWith rules
    let mut st := Crucible.Device.AcceleratorExec.State.init
    let mut verdicts : Array Json := #[]
    for step in items input "steps" do
      let ev ← parseAcceleratorEvent step (some st)
      let (refusal?, nextSt) := m.attempt st ev
      st := nextSt
      verdicts := verdicts.push (accelVerdictJson refusal?)
    return Json.mkObj
      [("steps", Json.arr verdicts),
       ("state", acceleratorStateJson st)]
  | other => .error s!"unknown accelerator-exec mode '{other}'"

/-- Vector command `"accelerator-exec"`. -/
def acceleratorExecCommand : Reference.Command :=
  ("accelerator-exec", runAcceleratorExec)

/-! ## Section 2: `ClosedWorldTape` hydration and `"closed-world"` vector command -/

/-- Parses a closed-world resolution name (`event` or `fault-boundary` / `fault_boundary`).
Fails closed on `instruction` (reserved for future ISA-execution layers 4-5) and any unknown name. -/
def parseClosedWorldResolution (s : String) : Except String ClosedWorldResolution :=
  match s with
  | "event" => .ok .event
  | "fault-boundary" | "fault_boundary" => .ok .faultBoundary
  | "instruction" =>
    .error "--resolution instruction is not yet supported: instruction-level execution is reserved for future ISA-execution layers (Layers 4-5); use `event` or `fault-boundary`"
  | other => .error s!"unknown closed-world resolution '{other}'"

private def parseArchScope (s : String) : Except String FaultCapabilityScope :=
  match s with
  | "all" => .ok .all
  | "x86_64" => .ok .x86_64
  | "aarch64" => .ok .aarch64
  | "virtio" => .ok .virtio
  | "device" => .ok .device
  | "accelerator" => .ok .accelerator
  | other => .error s!"unknown architecture '{other}'"

private def parseFeTerminal (s : String) : Except String Crucible.Vm.FaultEngine.CommandState :=
  match s with
  | "not_applicable" => .ok .notApplicable
  | "past_boundary" => .ok .pastBoundary
  | "rejected" => .ok .rejected
  | other => .error s!"unknown fault_engine refusal terminal '{other}'"

/-- Parses one `Crucible.Vm.FaultEngine.Event` from JSON for closed-world sub-quantum replay. -/
def parseFaultEngineEvent (step : Json) : Except String Crucible.Vm.FaultEngine.Event := do
  let op ← field String step "op"
  match op with
  | "receive" | "enqueue" | "submit" =>
    let seq ← field Nat step "sequence"
    let kind := fieldOr Nat step "command_kind" 20
    let phase := fieldOr Nat step "phase" 1
    let prepareOnly := fieldOr Bool step "prepare_only" false
    let target := fieldOr Nat step "target_icount" 0
    let ceiling := fieldOr Nat step "ceiling_icount" target
    let bindingHash := fieldOr String step "binding_hash" ""
    let oppHash := fieldOr String step "opportunity_hash" ""
    let beforeHash := fieldOr String step "before_hash" "h0"
    return .receive seq kind phase prepareOnly target ceiling bindingHash oppHash beforeHash
  | "validate" =>
    return .validate (← field Nat step "sequence")
  | "arm" =>
    return .arm (← field Nat step "sequence")
  | "reach" =>
    return .reach (← field Nat step "sequence") (← field Nat step "at_icount")
  | "begin_apply" =>
    return .beginApply (← field Nat step "sequence")
  | "finish_apply" =>
    let seq ← field Nat step "sequence"
    let appliedIcount ← field Nat step "applied_icount"
    let afterHash := fieldOr String step "after_hash" "h1"
    let ruleKey := fieldOr Nat step "rule_key" seq
    let ruleGen := fieldOr Nat step "rule_gen" 1
    return .finishApply seq appliedIcount afterHash ruleKey ruleGen
  | "finish_prepare" =>
    return .finishPrepare (← field Nat step "sequence")
  | "refuse" =>
    let seq ← field Nat step "sequence"
    let term ← parseFeTerminal (← field String step "terminal")
    return .refuse seq term
  | "cancel" =>
    return .cancel (← field Nat step "sequence")
  | "acknowledge" =>
    return .acknowledge (← field Nat step "sequence")
  | "commit_boundary_batch" | "commit_batch" | "dispatch_boundary" =>
    return .commitBoundaryBatch (fieldOr (List Nat) step "sequences" [])
  | "record_fatal" =>
    return .recordFatal (fieldOr String step "reason" "fatal")
  | "capture_snapshot" | "vmstate_snapshot" | "vmstate_save" =>
    return .captureSnapshot
  | "restore_from_ledger" | "vmstate_restore" =>
    return .restoreFromLedger
  | other => .error s!"unknown fault_engine event op '{other}'"

private def parseSignalProgramInit (j : Json) :
    Except String (Option SignalProgram × Crucible.Engine.FaultSignal.SourcesAndPure.SignalArtifactBundle × SignalEvaluatorState) := do
  match Reference.GuestTape.fieldOptObj j "signal_program" with
  | none => return (none, {}, {})
  | some pj =>
    let nodes ← (items pj "nodes").mapM Reference.SignalEval.parseSignalNode
    let exported := fieldOr (List String) pj "exported_outputs" []
    let prog : SignalProgram := { nodes, exportedOutputs := exported }
    let artifacts ← Reference.SignalEval.parseArtifacts pj
    let initBoundary ←
      match Reference.GuestTape.fieldOptObj pj "boundary" with
      | some bj => Reference.SignalEval.parseBoundarySnapshot bj
      | none => pure {}
    match SignalEvaluatorState.init prog initBoundary with
    | .ok st => return (some prog, artifacts, st)
    | .error err => throw s!"signal_program init failed: {err.code}"

private def parseSignalInputs (j : Json) :
    Except String (List (String × Crucible.Engine.FaultSignal.Values.SignalValue)) :=
  (items j "signal_inputs").mapM fun sj => do
    let name ← field String sj "name"
    let valJson ← sj.getObjVal? "value"
    let val ← Reference.SignalEval.parseSignalValue valJson
    return (name, val)

private def parseExpectedRamMerkleDigests (j : Json) :
    Except String (Option (List (Nat × Blake3Digest))) := do
  match Reference.GuestTape.fieldOptObj j "expected_ram_merkle_digests" with
  | none => return none
  | some (.arr arr) =>
    let parsed ← arr.toList.mapM fun entry => do
      let page ← field Nat entry "page"
      let hex ← field String entry "digest_hex"
      match Blake3Digest.ofHex? hex with
      | some d => return (page, d)
      | none => throw s!"invalid 32-byte digest_hex for RAM Merkle page {page}"
    return some parsed
  | some _ => throw "'expected_ram_merkle_digests' must be a JSON array"

private def parseClosedWorldStep (defaultIdx : Nat) (j : Json)
    (accelStates : List (String × Crucible.Device.AcceleratorExec.State)) :
    Except String (ClosedWorldStep × List (String × Crucible.Device.AcceleratorExec.State)) := do
  let base ← Reference.GuestTape.parseGuestStepRecord defaultIdx j
  let signalInputs ← parseSignalInputs j
  let faultEngineEvents ← (items j "fault_engine_events").mapM parseFaultEngineEvent
  let rrEvents ← (items j "rr_events").mapM Reference.RrClock.parseRrEvent
  let clockEvents ← (items j "clock_events").mapM Reference.RrClock.parseClockEvent
  let memoryEvents ← (items j "memory_events").mapM Reference.CpuFaultSlices.parseMemoryBusEvent
  let registerEvents ← (items j "register_events").mapM Reference.CpuFaultSlices.parseRegisterEvent
  let interruptEvents ← (items j "interrupt_events").mapM Reference.CpuFaultSlices.parseInterruptEvent
  let instructionEvents ← (items j "instruction_events").mapM Reference.CpuFaultSlices.parseInstructionEvent
  let mut curAccels := accelStates
  let mut accelEventsRev : List (String × Crucible.Device.AcceleratorExec.Event) := []
  for aj in items j "accelerator_events" do
    let accelId :=
      match fieldOpt String aj "accelerator_id" with
      | some id => id
      | none => fieldOr String aj "device" "accelerator-0"
    let evJson :=
      if (fieldOpt String aj "op").isSome then aj
      else (Reference.GuestTape.fieldOptObj aj "event").getD aj
    let curSt := (assocLookup accelId curAccels).getD Crucible.Device.AcceleratorExec.State.init
    let ev ← parseAcceleratorEvent evJson (some curSt)
    let (_, nextSt) := Crucible.Device.AcceleratorExec.machine.attempt curSt ev
    curAccels := assocUpdate accelId nextSt curAccels
    accelEventsRev := (accelId, ev) :: accelEventsRev
  let acceleratorEvents := accelEventsRev.reverse
  let expectedRamMerkleDigests? ← parseExpectedRamMerkleDigests j
  return ({
    base
    signalInputs
    faultEngineEvents
    rrEvents
    clockEvents
    memoryEvents
    registerEvents
    interruptEvents
    instructionEvents
    acceleratorEvents
    expectedRamMerkleDigests?
  }, curAccels)

/-- Parses a `crucible.closed-world-tape.v1` (or upgraded `crucible.guest-tape.v1`)
JSON document into a `ClosedWorldTape`, hydrating any configured inline
`SignalProgram`, per-node submachines (`FaultEngine`, `RrMachine`, `ClockModel`,
`MemoryFaultBus`, `RegisterFile`, `InterruptModel`, `InstructionBoundary`), and
co-simulated `AcceleratorExec` devices. -/
def parseClosedWorldTape (j : Json)
    (resolutionOverride? : Option ClosedWorldResolution := none) :
    Except String ClosedWorldTape := do
  let rawSchema := fieldOr String j "schema" ""
  let schema :=
    if rawSchema == GUEST_TAPE_SCHEMA && resolutionOverride?.isSome then
      CLOSED_WORLD_TAPE_SCHEMA
    else
      rawSchema
  let resolution ←
    match resolutionOverride? with
    | some r => pure r
    | none =>
      match fieldOpt String j "resolution" with
      | some rStr => parseClosedWorldResolution rStr
      | none =>
        if rawSchema == GUEST_TAPE_SCHEMA then pure .event
        else pure .faultBoundary
  let world ←
    match Reference.GuestTape.fieldOptObj j "world" with
    | some wj => Reference.GuestTape.parseWorldState wj
    | none =>
      match Reference.GuestTape.fieldOptObj j "header" with
      | some hj => Reference.GuestTape.parseWorldState hj
      | none => Reference.GuestTape.parseWorldState j
  let srCfg ←
    match Reference.GuestTape.fieldOptObj j "state_root_config" with
    | some sj => Reference.GuestTape.parseStateRootWorldConfig sj
    | none => .ok {}
  let subCfg := (Reference.GuestTape.fieldOptObj j "submachines").getD j
  let (signalProgram?, signalArtifacts, signalState) ← parseSignalProgramInit subCfg
  let autoInit := fieldOr Bool subCfg "auto_init_node_submachines" true
  let defaultPages := fieldOr Nat subCfg "memory_pages" 4
  let defaultVcpus := fieldOr Nat subCfg "vcpu_count" 2
  let defaultQuantum := fieldOr Nat subCfg "rr_switch_quantum" 16
  let defaultArch ← parseArchScope (fieldOr String subCfg "architecture" "x86_64")
  let defaultStartPc := parseU64 subCfg "start_pc" 0x1000
  let mkRrInit (vcpus quantum : Nat) : Except String Crucible.Vm.RrMachine.State := do
    if vcpus == 0 then
      throw "vcpu_count must be > 0"
    if quantum == 0 then
      throw "rr_switch_quantum must be > 0"
    let base := Crucible.Vm.RrMachine.State.init
    return { base with
      vcpuCount := vcpus
      vcpuStates := List.replicate vcpus .online
      rrSwitchQuantum := quantum }
  let defaultRrInit ← mkRrInit defaultVcpus defaultQuantum
  let mut faultEngines : List (String × Crucible.Vm.FaultEngine.State) := []
  let mut rrMachines : List (String × Crucible.Vm.RrMachine.State) := []
  let mut clocks : List (String × Crucible.Vm.ClockModel.State) := []
  let mut memoryBuses : List (String × Crucible.Cpu.MemoryFaultBus.State) := []
  let mut registerFiles : List (String × Crucible.Cpu.RegisterFile.State) := []
  let mut interruptModels : List (String × Crucible.Cpu.InterruptModel.State) := []
  let mut instructionBoundaries : List (String × Crucible.Cpu.InstructionBoundary.State) := []
  if autoInit then
    for n in world.nodes do
      faultEngines := assocUpdate n.nodeId Crucible.Vm.FaultEngine.State.init faultEngines
      rrMachines := assocUpdate n.nodeId defaultRrInit rrMachines
      clocks := assocUpdate n.nodeId Crucible.Vm.ClockModel.State.init clocks
      memoryBuses := assocUpdate n.nodeId (Crucible.Cpu.MemoryFaultBus.State.init defaultPages) memoryBuses
      registerFiles := assocUpdate n.nodeId
        (Crucible.Cpu.RegisterFile.State.initWith .strict defaultArch) registerFiles
      interruptModels := assocUpdate n.nodeId Crucible.Cpu.InterruptModel.State.init interruptModels
      instructionBoundaries := assocUpdate n.nodeId
        (Crucible.Cpu.InstructionBoundary.State.initWith .strict defaultStartPc) instructionBoundaries
  for nj in items subCfg "node_submachines" do
    let nodeId ← field String nj "node_id"
    let pages := fieldOr Nat nj "memory_pages" defaultPages
    let vcpus := fieldOr Nat nj "vcpu_count" defaultVcpus
    let quantum := fieldOr Nat nj "rr_switch_quantum" defaultQuantum
    let arch ← parseArchScope (fieldOr String nj "architecture" "x86_64")
    let startPc := parseU64 nj "start_pc" defaultStartPc
    let rrInit ← mkRrInit vcpus quantum
    faultEngines := assocUpdate nodeId Crucible.Vm.FaultEngine.State.init faultEngines
    rrMachines := assocUpdate nodeId rrInit rrMachines
    clocks := assocUpdate nodeId Crucible.Vm.ClockModel.State.init clocks
    memoryBuses := assocUpdate nodeId (Crucible.Cpu.MemoryFaultBus.State.init pages) memoryBuses
    registerFiles := assocUpdate nodeId
      (Crucible.Cpu.RegisterFile.State.initWith .strict arch) registerFiles
    interruptModels := assocUpdate nodeId Crucible.Cpu.InterruptModel.State.init interruptModels
    instructionBoundaries := assocUpdate nodeId
      (Crucible.Cpu.InstructionBoundary.State.initWith .strict startPc) instructionBoundaries
  let mut accelerators : List (String × Crucible.Device.AcceleratorExec.State) := []
  match Reference.GuestTape.fieldOptObj subCfg "accelerators" with
  | some (.arr arr) =>
    for aj in arr do
      match aj with
      | .str id =>
        accelerators := assocUpdate id Crucible.Device.AcceleratorExec.State.init accelerators
      | .obj _ =>
        let id :=
          match fieldOpt String aj "accelerator_id" with
          | some s => s
          | none => fieldOr String aj "device_id" "accelerator-0"
        let present := fieldOr Bool aj "device_present" true
        accelerators := assocUpdate id
          { Crucible.Device.AcceleratorExec.State.init with devicePresent := present } accelerators
      | _ => throw "each element of 'accelerators' must be a string or object"
  | _ => pure ()
  let rawSteps := items j "steps"
  let mut parsedStepsRev : List ClosedWorldStep := []
  let mut runningAccels := accelerators
  for (sj, idx) in rawSteps.zipIdx do
    let (step, nextAccels) ← parseClosedWorldStep idx sj runningAccels
    parsedStepsRev := step :: parsedStepsRev
    runningAccels := nextAccels
  let steps := parsedStepsRev.reverse
  let expectedFinal := (Reference.GuestTape.fieldOptObj j "expected_final").map
    Reference.GuestTape.parseExpectedSnapshot
  return {
    schema
    resolution
    initialState := {
      world
      stateRootConfig := srCfg
      signalProgram?
      signalArtifacts
      signalState
      accelerators
      faultEngines
      rrMachines
      clocks
      memoryBuses
      registerFiles
      interruptModels
      instructionBoundaries
    }
    steps
    expectedFinal
  }

/-- Renders a `ClosedWorld.diffClosedWorld` verdict as canonical JSON,
including `"resolution": "event"` or `"resolution": "fault_boundary"`. -/
def renderClosedWorldOutcome (schema : String) (resolution : ClosedWorldResolution)
    (mode : DiffRunMode) : DiffRunOutcome → Json
  | .ok quanta finalSnap ckVerified snaps =>
    let base : List (String × Json) := [
      ("ok", toJson true),
      ("schema", toJson schema),
      ("resolution", toJson resolution.label),
      ("mode", toJson mode.label),
      ("quanta", toJson quanta.toNat),
      ("checkpoints_verified", toJson ckVerified),
      ("final", Reference.GuestTape.renderSnapshot finalSnap)
    ]
    let withSnaps :=
      if mode == .verifyEveryQuantum then
        base ++ [("quantum_snapshots", listJson Reference.GuestTape.renderSnapshot snaps)]
      else base
    Json.mkObj withSnaps
  | .diverged div processed =>
    Json.mkObj [
      ("ok", toJson false),
      ("schema", toJson schema),
      ("resolution", toJson resolution.label),
      ("mode", toJson mode.label),
      ("quanta_processed", toJson processed.toNat),
      ("divergence", Reference.GuestTape.renderDivergence div)
    ]

private def runEffectRoutingManifest : Json :=
  let counts := EffectSubsystem.all.map fun sub => (sub.asStr, Json.num (countRoutedTo sub))
  let totalRouted := EffectSubsystem.all.foldl (fun acc sub => acc + countRoutedTo sub) 0
  let aligned := EffectKind.all.all fun k => (routeEffectKind k).adapter == k.descriptor.adapter
  let routes := EffectKind.all.map fun k =>
    let sub := routeEffectKind k
    Json.mkObj
      [("effect_key", Json.str k.asStr),
       ("subsystem", Json.str sub.asStr),
       ("adapter", Json.str sub.adapter.asStr)]
  Json.mkObj
    [("total_effects", Json.num EffectKind.all.length),
     ("subsystem_count", Json.num EffectSubsystem.all.length),
     ("sum_partition_counts", Json.num totalRouted),
     ("all_adapter_aligned", Json.bool aligned),
     ("partition_counts", Json.mkObj counts),
     ("routes", Json.arr routes.toArray)]

/-- Vector command runner for `"closed-world"`. -/
def runClosedWorld (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "effect_routing_manifest" =>
    return runEffectRoutingManifest
  | "diff_closed_world" =>
    let tapeJson := (Reference.GuestTape.fieldOptObj input "tape").getD input
    let diffMode ← Reference.GuestTape.parseDiffRunMode
      (fieldOr String input "diff_mode" "verify_checkpoints")
    let resOverride? ←
      match fieldOpt String input "resolution" with
      | some s => pure (some (← parseClosedWorldResolution s))
      | none => pure none
    let tape ← parseClosedWorldTape tapeJson resOverride?
    let outcome := diffClosedWorld tape diffMode
    return renderClosedWorldOutcome tape.schema tape.resolution diffMode outcome
  | other => .error s!"unknown closed-world mode '{other}'"

/-- Vector command `"closed-world"`. -/
def closedWorldCommand : Reference.Command :=
  ("closed-world", runClosedWorld)

/-- All vector commands exported by `Reference.Accelerator`. -/
def commands : List Reference.Command :=
  [acceleratorExecCommand, closedWorldCommand]

/-! ## Section 3: Live stateful `"accelerator"` `OracleModel` -/

private structure LiveAcceleratorState where
  devices : List (String × Crucible.Device.AcceleratorExec.State)
  defaultDevice : Crucible.Device.AcceleratorExec.State

private def LiveAcceleratorState.init : LiveAcceleratorState where
  devices := []
  defaultDevice := Crucible.Device.AcceleratorExec.State.init

private def getDeviceState (s : LiveAcceleratorState) (key : String) :
    Crucible.Device.AcceleratorExec.State :=
  (assocLookup key s.devices).getD Crucible.Device.AcceleratorExec.State.init

private def mergeJsonFields (base : Json) (extra : List (String × Json)) : Json :=
  match base with
  | .obj m =>
    let merged := extra.foldl (fun acc (k, v) =>
      if (acc.get? k).isSome then acc else acc.insert k v) m
    .obj merged
  | _ => Json.mkObj extra

private def stepLiveAcceleratorTransition (s : LiveAcceleratorState) (ev : Json) :
    Except String (Bool × Option String × LiveAcceleratorState) := do
  let node ← field String ev "node"
  let device ← field String ev "device"
  let op ← field String ev "op"
  let sequence ← field Nat ev "sequence"
  let jobKind ← field Nat ev "job_kind"
  let status ← field Nat ev "status"
  let detail ← field String ev "detail"
  if node.isEmpty then
    return (false, some "empty_node", s)
  if device.isEmpty then
    return (false, some "empty_device", s)
  if op.isEmpty then
    return (false, some "empty_op", s)
  let detailJson ←
    if detail.isEmpty then
      pure (Json.mkObj [])
    else
      match Json.parse detail with
      | .ok obj@(.obj _) => pure obj
      | .ok _ => return (false, some "detail_must_be_json_object", s)
      | .error _ => return (false, some "invalid_detail_json", s)
  let devKey := s!"{node}:{device}"
  let cur := getDeviceState s devKey
  let payload := mergeJsonFields detailJson
    [("op", Json.str op),
     ("sequence", Json.num sequence),
     ("job_kind", Json.num jobKind),
     ("status", Json.num status)]
  match parseAcceleratorEvent payload (some cur) with
  | .error msg =>
    return (false, some s!"invalid_accelerator_event:{msg}", s)
  | .ok accelEv =>
    match Crucible.Device.AcceleratorExec.machine.attempt cur accelEv with
    | (none, next) =>
      return (true, none,
        { devices := assocUpdate devKey next s.devices
          defaultDevice := next })
    | (some r, _) =>
      return (false, some (accelRefusalName r), s)

private def stepLiveTraceEvent (s : LiveAcceleratorState) (ev : Json) :
    Except String (Bool × Option String × LiveAcceleratorState) := do
  let kind ← field String ev "kind"
  match kind with
  | "accelerator_transition" => stepLiveAcceleratorTransition s ev
  | other =>
    if Reference.Protocol.faultSignalSiblingKinds.contains other then
      return (true, none, s)
    else
      .error s!"unknown live accelerator event kind '{other}'"

private def stepAbstractEvent (s : LiveAcceleratorState) (evJson : Json) :
    Except String (Bool × Option String × LiveAcceleratorState) := do
  match parseAcceleratorEvent evJson (some s.defaultDevice) with
  | .error msg => return (false, some s!"invalid_accelerator_event:{msg}", s)
  | .ok ev =>
    match Crucible.Device.AcceleratorExec.machine.attempt s.defaultDevice ev with
    | (none, next) => return (true, none, { s with defaultDevice := next })
    | (some r, _) => return (false, some (accelRefusalName r), s)

private def LiveAcceleratorState.toJson (s : LiveAcceleratorState) : Json :=
  Json.mkObj
    [("tracked_devices", Json.num s.devices.length),
     ("device_present", Json.bool s.defaultDevice.devicePresent),
     ("pending_count", Json.num s.defaultDevice.servicer.pending.length),
     ("completed_count", Json.num s.defaultDevice.servicer.completedCount),
     ("cancelled_count", Json.num s.defaultDevice.servicer.cancelledCount),
     ("memory_event_count", Json.num s.defaultDevice.memoryEvents.length),
     ("lifecycle_transitions", Json.num s.defaultDevice.lifecycleTransitions),
     ("exclusivity_violations", Json.num s.defaultDevice.exclusivityViolations)]

/-- Stateful oracle backend for `"accelerator"`
(`required_channels: [fault_signal]`). -/
def acceleratorOracle : Reference.Protocol.OracleModel where
  name := "accelerator"
  oracleId := "crucible-model/accelerator"
  oracleDigest := "crucible-model:v1:accelerator"
  requiredChannels :=
    [{ channel := .faultSignal, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun _cfg => do
    let ref ← IO.mkRef (LiveAcceleratorState.init, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun _rcfg => do
          ref.set (LiveAcceleratorState.init, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveTraceEvent st evJson
            else
              stepAbstractEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Accelerator
