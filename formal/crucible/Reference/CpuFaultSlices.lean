import Crucible.Cpu.InstructionBoundary
import Crucible.Cpu.InterruptModel
import Crucible.Cpu.MemoryFaultBus
import Crucible.Cpu.RegisterFile
import Crucible.Crypto.Blake3
import Crucible.Crypto.Sha256
import Crucible.Protocol.FaultCommandAbi
import Crucible.Ram.MerkleExec
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Stage 4 reference commands and live `cpu-fault-slices` oracle

Provides:
* `memory-fault-bus` (`memoryFaultBusCommand`): executable vector replay driving
  `Crucible.Cpu.MemoryFaultBus` (atomic `AllOrNothing` `memory.mutation` batches,
  read-only rollback, 6-phase access-class rejection, retention decay,
  deterministic DRAM rowhammer, `memory.service` ledger, `memory.ecc_event`,
  Merkle page digest determinism, and weakened `allow_partial_batch_commit`).
* `register-file` (`registerFileCommand`): executable vector replay and codec
  driver for `Crucible.Cpu.RegisterFile` (exact 256-byte `CRUCREG1` wire
  encode/decode, bit-transform re-execution, bad-magic / mismatched-after
  rejection, manifest 4-way bit preservation, non-target non-interference, and
  weakened `allow_mutate_read_only_bits`).
* `interrupt-model` (`interruptModelCommand`): executable vector replay and codec
  driver for `Crucible.Cpu.InterruptModel` (exact 192-byte `CRUCEEV1` wire
  encode/decode, bad-magic / early-delivery rejection, all 13 interrupt
  families, edge vs level drop repending, bounded interrupt storms, x86 MCA
  vector 18 & AArch64 RAS validation, and weakened `drop_level_without_repend`).
* `instruction-boundary` (`instructionBoundaryCommand`): executable vector replay
  and codec driver for `Crucible.Cpu.InstructionBoundary` (exact 608-byte
  `CRUCIEV1` + 56-byte `CRUCIOP1` + 24-byte port-I/O entry codecs, bad-magic /
  non-applied state-change rejection, `skip`/`replay`/`result_corrupt`,
  `CRUCIBLE_FAULT_ACTIVE_INSTRUCTION` TB-chaining prohibition, and weakened
  `allow_chain_tb_past_armed_pc`).
* `cpuFaultSlicesOracle`: live stateful `crucible.formal-oracle.v1` oracle
  (`"cpu-fault-slices"`, required channels `fault_signal` and `shmem_rr`),
  accepting both abstract `"op"` commands and live `"cpu_fault_slice_transition"`
  events with strict fail-closed negative controls.
-/

open Lean
open Crucible.Crypto.Blake3 (bytesToHex bytesOfHex?)
open Crucible.Protocol.FaultCommandAbi
  (FaultAbiError FaultCapabilityScope FaultRegisterGroupV1 FaultRegisterMutationKindV1
   FaultInstructionMutationKindV1 FaultInstructionEvidenceOutcomeV1
   FaultInstructionPortIoDirectionV1 FaultInterruptFamilyV1 FaultInterruptTriggerV1
   FaultHardwareErrorRecordKindV1 FaultHardwareErrorClassV1 FaultHardwareErrorMechanismV1
   zeroBytes)

namespace Reference.CpuFaultSlices

/-! ## Shared JSON / hex / wire-vocabulary helpers -/

private def parseReqHex (j : Json) (key : String) : Except String ByteArray := do
  let h ← field String j key
  match bytesOfHex? h with
  | some bs => return bs
  | none => throw s!"invalid hex in '{key}'"

private def parseOptHex (j : Json) (key : String) (default : ByteArray := ByteArray.empty) :
    Except String ByteArray := do
  match fieldOpt String j key with
  | none => return default
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{key}'"

private def parseHash32 (j : Json) (key : String)
    (default : ByteArray := zeroBytes 32) : Except String ByteArray := do
  let bs ← parseOptHex j key default
  if bs.size == 32 then return bs
  else throw s!"'{key}' must be 32 bytes, got {bs.size}"

private def parseArchitecture (s : String) : Except String FaultCapabilityScope :=
  match s with
  | "all" => .ok .all
  | "x86_64" => .ok .x86_64
  | "aarch64" => .ok .aarch64
  | "virtio" => .ok .virtio
  | "device" => .ok .device
  | "accelerator" => .ok .accelerator
  | other => .error s!"unknown architecture '{other}'"

private def architectureName : FaultCapabilityScope → String
  | .all => "all"
  | .x86_64 => "x86_64"
  | .aarch64 => "aarch64"
  | .virtio => "virtio"
  | .device => "device"
  | .accelerator => "accelerator"

private def parseRegGroup (s : String) : Except String FaultRegisterGroupV1 :=
  match s with
  | "general_purpose" => .ok .generalPurpose
  | "control_flow" => .ok .controlFlow
  | "flags" => .ok .flags
  | "segment" => .ok .segment
  | "control" => .ok .control
  | "system" => .ok .system
  | "debug" => .ok .debug
  | "floating_point" => .ok .floatingPoint
  | "vector" => .ok .vector
  | "error" => .ok .error
  | other => .error s!"unknown register group '{other}'"

private def parseRegMutationKind (s : String) : Except String FaultRegisterMutationKindV1 :=
  match s with
  | "bit_flip" => .ok .bitFlip
  | "stuck" => .ok .stuck
  | "replace" => .ok .replace
  | other => .error s!"unknown register mutation kind '{other}'"

private def regMutationKindName : FaultRegisterMutationKindV1 → String
  | .bitFlip => "bit_flip"
  | .stuck => "stuck"
  | .replace => "replace"

private def parseInsnMutationKind (s : String) : Except String FaultInstructionMutationKindV1 :=
  match s with
  | "result_corrupt" => .ok .resultCorrupt
  | "skip" => .ok .skip
  | "replay" => .ok .replay
  | other => .error s!"unknown instruction mutation kind '{other}'"

private def insnMutationKindName : FaultInstructionMutationKindV1 → String
  | .resultCorrupt => "result_corrupt"
  | .skip => "skip"
  | .replay => "replay"

private def parseInsnOutcome (s : String) : Except String FaultInstructionEvidenceOutcomeV1 :=
  match s with
  | "applied" => .ok .applied
  | "suppressed" => .ok .suppressed
  | "error" => .ok .error
  | other => .error s!"unknown instruction outcome '{other}'"

private def insnOutcomeName : FaultInstructionEvidenceOutcomeV1 → String
  | .applied => "applied"
  | .suppressed => "suppressed"
  | .error => "error"

private def parsePortIoDirection (s : String) : Except String FaultInstructionPortIoDirectionV1 :=
  match s with
  | "read" => .ok .read
  | "write" => .ok .write
  | other => .error s!"unknown port_io direction '{other}'"

private def portIoDirectionName : FaultInstructionPortIoDirectionV1 → String
  | .read => "read"
  | .write => "write"

private def parseInterruptFamily (s : String) : Except String FaultInterruptFamilyV1 :=
  match s with
  | "x86_local_apic_fixed" => .ok .x86LocalApicFixed
  | "x86_ipi" => .ok .x86Ipi
  | "x86_io_apic" => .ok .x86IoApic
  | "x86_pic" => .ok .x86Pic
  | "x86_msi" => .ok .x86Msi
  | "x86_msi_x" => .ok .x86MsiX
  | "x86_nmi" => .ok .x86Nmi
  | "x86_timer" => .ok .x86Timer
  | "arm_gic_sgi" => .ok .armGicSgi
  | "arm_gic_ppi" => .ok .armGicPpi
  | "arm_gic_spi" => .ok .armGicSpi
  | "arm_gic_lpi" => .ok .armGicLpi
  | "arm_timer" => .ok .armTimer
  | other => .error s!"unknown interrupt family '{other}'"

private def interruptFamilyName : FaultInterruptFamilyV1 → String
  | .x86LocalApicFixed => "x86_local_apic_fixed"
  | .x86Ipi => "x86_ipi"
  | .x86IoApic => "x86_io_apic"
  | .x86Pic => "x86_pic"
  | .x86Msi => "x86_msi"
  | .x86MsiX => "x86_msi_x"
  | .x86Nmi => "x86_nmi"
  | .x86Timer => "x86_timer"
  | .armGicSgi => "arm_gic_sgi"
  | .armGicPpi => "arm_gic_ppi"
  | .armGicSpi => "arm_gic_spi"
  | .armGicLpi => "arm_gic_lpi"
  | .armTimer => "arm_timer"

private def parseTriggerMode (s : String) : Except String FaultInterruptTriggerV1 :=
  match s with
  | "edge" => .ok .edge
  | "level" => .ok .level
  | other => .error s!"unknown interrupt trigger '{other}'"

private def triggerModeName : FaultInterruptTriggerV1 → String
  | .edge => "edge"
  | .level => "level"

private def parseHwRecordKind (s : String) : Except String FaultHardwareErrorRecordKindV1 :=
  match s with
  | "x86_machine_check" => .ok .x86MachineCheck
  | "aarch64_ras" => .ok .aarch64Ras
  | "memory_ecc" => .ok .memoryEcc
  | other => .error s!"unknown hardware_error record_kind '{other}'"

private def parseHwClass (s : String) : Except String FaultHardwareErrorClassV1 :=
  match s with
  | "corrected" => .ok .corrected
  | "recoverable" => .ok .recoverable
  | "fatal" => .ok .fatal
  | "synchronous" => .ok .synchronous
  | "asynchronous" => .ok .asynchronous
  | other => .error s!"unknown hardware_error class '{other}'"

private def parseHwMechanism (s : String) : Except String FaultHardwareErrorMechanismV1 :=
  match s with
  | "x86_mca" => .ok .x86Mca
  | "acpi_ghes" => .ok .acpiGhes
  | "aarch64_ras" => .ok .aarch64Ras
  | other => .error s!"unknown hardware_error mechanism '{other}'"

/-! ## Section 1: `memory-fault-bus` (`Crucible.Cpu.MemoryFaultBus`) -/

private def parseMemoryPhase (s : String) : Except String Crucible.Cpu.MemoryFaultBus.MemoryAccessPhase :=
  match s with
  | "fetch" => .ok .fetch
  | "cpu_load" => .ok .cpuLoad
  | "cpu_store" => .ok .cpuStore
  | "dma_read" => .ok .dmaRead
  | "dma_write" => .ok .dmaWrite
  | "page_table_walk" => .ok .pageTableWalk
  | other => .error s!"unknown memory access phase '{other}'"

private def parsePoisonPolicy (j : Json) :
    Except String Crucible.Cpu.MemoryFaultBus.MemoryPoisonPolicy := do
  match j with
  | .str "access_error" => return .accessError
  | .str other => throw s!"unknown poison policy '{other}'"
  | .obj _ =>
    let kind ← field String j "kind"
    match kind with
    | "access_error" => return .accessError
    | "corrected" =>
      let mask ← parseReqHex j "mask_hex"
      return .corrected mask
    | "exception" =>
      let vec ← field Nat j "vector"
      return .exception vec
    | other => throw s!"unknown poison policy kind '{other}'"
  | _ => throw "poison policy must be string or object"

private def parseAccessMutation (j : Json) :
    Except String Crucible.Cpu.MemoryFaultBus.MemoryAccessMutation := do
  match j with
  | .str "lost_write" => return .lostWrite
  | .str other => throw s!"unknown access mutation '{other}'"
  | .obj _ =>
    let kind ← field String j "kind"
    match kind with
    | "stuck" =>
      let mask ← parseReqHex j "mask_hex"
      let value ← parseReqHex j "value_hex"
      return .stuck mask value
    | "read_corrupt" =>
      let mask ← parseReqHex j "mask_hex"
      return .readCorrupt mask
    | "lost_write" => return .lostWrite
    | "torn_write" =>
      let kept ← field Nat j "kept_prefix_bytes"
      return .tornWrite kept
    | "poison" =>
      let polJson ← j.getObjVal? "policy"
      let pol ← parsePoisonPolicy polJson
      return .poison pol
    | other => throw s!"unknown access mutation kind '{other}'"
  | _ => throw "access mutation must be string or object"

private def parseRegionStateKind (j : Json) :
    Except String Crucible.Cpu.MemoryFaultBus.MemoryRegionStateKind := do
  let kind ← field String j "kind"
  match kind with
  | "failed" =>
    match j.getObjVal? "policy" with
    | .ok polJson =>
      let pol ← parsePoisonPolicy polJson
      return .failed pol
    | .error _ => return .failed .accessError
  | "retention" =>
    let intervalNanos ← field Nat j "interval_nanos"
    let decayMask ← parseReqHex j "decay_mask_hex"
    return .retention intervalNanos decayMask
  | "rowhammer" =>
    let rowBytes ← field Nat j "row_bytes"
    let threshold ← field Nat j "threshold"
    let victimDistance ← field Nat j "victim_distance"
    let flipMask ← parseReqHex j "flip_mask_hex"
    return .rowhammer rowBytes threshold victimDistance flipMask
  | other => throw s!"unknown region_state kind '{other}'"

private def parseMemoryAction (j : Json) :
    Except String Crucible.Cpu.MemoryFaultBus.MemoryActionSpec := do
  let address ← field Nat j "address"
  let length ← field Nat j "length"
  let isGva := fieldOr Bool j "is_gva" false
  let isExecutable := fieldOr Bool j "is_executable" false
  let writable := fieldOr Bool j "writable" true
  let trObj ← j.getObjVal? "transform"
  let trKind ← field String trObj "kind"
  let transform : Crucible.Cpu.MemoryFaultBus.MemoryMutationTransform ←
    match trKind with
    | "bit_flip" =>
      let mask ← parseReqHex trObj "mask_hex"
      pure (.bitFlip mask)
    | "replace" =>
      let mask ← parseReqHex trObj "mask_hex"
      let values ← parseReqHex trObj "values_hex"
      pure (.replace mask values)
    | other => throw s!"unknown memory mutation transform '{other}'"
  return { address, length, isGva, isExecutable, transform, writable }

private def parseMemoryServiceScope (j : Json) :
    Except String Crucible.Cpu.MemoryFaultBus.MemoryServiceScope := do
  match j.getObjVal? "scope" with
  | .error _ => return .node
  | .ok (.str "node") => return .node
  | .ok (.str other) => throw s!"unknown memory service scope '{other}'"
  | .ok obj@(.obj _) =>
    let kind ← field String obj "kind"
    match kind with
    | "node" => return .node
    | "range" =>
      let startAddr ← field Nat obj "start_addr"
      let length ← field Nat obj "length"
      return .range startAddr length
    | "controller" =>
      let cid ← field Nat obj "controller_id"
      return .controller cid
    | other => throw s!"unknown memory service scope kind '{other}'"
  | .ok _ => throw "memory service scope must be string or object"

private def parseMemoryEccVisibility (j : Json) :
    Except String Crucible.Cpu.MemoryFaultBus.MemoryEccVisibility := do
  match j with
  | .str "telemetry_only" => return .telemetryOnly
  | .str other => throw s!"unknown memory ecc visibility '{other}'"
  | .obj _ =>
    let kind ← field String j "kind"
    match kind with
    | "telemetry_only" => return .telemetryOnly
    | "corrected_interrupt" =>
      let vec ← field Nat j "vector"
      return .correctedInterrupt vec
    | "exception" =>
      let vec ← field Nat j "vector"
      return .exception vec
    | other => throw s!"unknown memory ecc visibility kind '{other}'"
  | _ => throw "memory ecc visibility must be string or object"

private def batchValidationErrorName : Crucible.Cpu.MemoryFaultBus.BatchValidationError → String
  | .emptyBatch => "empty_batch"
  | .tooManyActions => "too_many_actions"
  | .zeroLength idx => s!"zero_length:{idx}"
  | .outOfBounds idx => s!"out_of_bounds:{idx}"
  | .readOnlyTarget idx => s!"read_only_target:{idx}"
  | .maskLengthMismatch idx => s!"mask_length_mismatch:{idx}"
  | .valuesLengthMismatch idx => s!"values_length_mismatch:{idx}"

private def memRefusalName : Crucible.Cpu.MemoryFaultBus.Refusal → String
  | .invalidBatch err => s!"invalid_batch:{batchValidationErrorName err}"
  | .emptyRegionOrOutOfBounds => "empty_region_or_out_of_bounds"
  | .incompatibleAccessClass => "incompatible_access_class"
  | .invalidAccessMutationParams => "invalid_access_mutation_params"
  | .invalidRegionRuleParams => "invalid_region_rule_params"
  | .invalidServiceConfig => "invalid_service_config"
  | .invalidEccRecord => "invalid_ecc_record"
  | .invalidAccessBounds => "invalid_access_bounds"
  | .writeDataLengthMismatch => "write_data_length_mismatch"

/-- Parses one `Crucible.Cpu.MemoryFaultBus.Event` from JSON. -/
def parseMemoryBusEvent (step : Json) : Except String Crucible.Cpu.MemoryFaultBus.Event := do
  let op ← field String step "op"
  match op with
  | "commit_batch" =>
    let actions ← (items step "actions").mapM parseMemoryAction
    return .commitBatch actions
  | "install_access_rule" =>
    let ruleId := fieldOr Nat step "rule_id" 1
    let startAddr ← field Nat step "start_addr"
    let length ← field Nat step "length"
    let phaseStr ← field String step "phase"
    let phase ← parseMemoryPhase phaseStr
    let mutJson ← step.getObjVal? "mutation"
    let mutation ← parseAccessMutation mutJson
    return .installAccessRule { ruleId, startAddr, length, phase, mutation }
  | "install_region_rule" =>
    let regionId := fieldOr Nat step "region_id" 1
    let startAddr ← field Nat step "start_addr"
    let length ← field Nat step "length"
    let kindJson ← step.getObjVal? "region_kind"
    let kind ← parseRegionStateKind kindJson
    return .installRegionRule { regionId, startAddr, length, kind }
  | "configure_service" =>
    let latencyPs := fieldOr Nat step "latency_ps" 0
    let bandwidthBps := fieldOpt Nat step "bandwidth_bps"
    let opsPerSec := fieldOpt Nat step "ops_per_sec"
    let scope ← parseMemoryServiceScope step
    return .configureService { latencyPs, bandwidthBps, opsPerSec, scope }
  | "record_ecc" =>
    let kindStr ← field String step "kind"
    let kind : Crucible.Cpu.MemoryFaultBus.MemoryEccKind ←
      match kindStr with
      | "corrected" => pure .corrected
      | "uncorrectable" => pure .uncorrectable
      | other => throw s!"unknown memory ecc kind '{other}'"
    let address ← field Nat step "address"
    let syndrome := fieldOr Nat step "syndrome" 0
    let visJson ← step.getObjVal? "visibility"
    let visibility ← parseMemoryEccVisibility visJson
    return .recordEcc { kind, address, syndrome, visibility }
  | "memory_access" =>
    let phaseStr ← field String step "phase"
    let phase ← parseMemoryPhase phaseStr
    let addr ← field Nat step "addr"
    let len ← field Nat step "len"
    let writeData ← parseOptHex step "write_data_hex"
    return .memoryAccess phase addr len writeData
  | "advance_time" =>
    let deltaNanos ← field Nat step "delta_nanos"
    return .advanceTime deltaNanos
  | "sync_merkle" =>
    return .syncMerkle
  | other => throw s!"unknown memory-fault-bus op '{other}'"

private def accessOutcomeJson : Crucible.Cpu.MemoryFaultBus.MemoryAccessOutcome → Json
  | .readData bs =>
    Json.mkObj [("kind", Json.str "read_data"), ("bytes_hex", Json.str (bytesToHex bs))]
  | .writeAck n =>
    Json.mkObj [("kind", Json.str "write_ack"), ("committed_bytes", Json.num n)]
  | .accessError =>
    Json.mkObj [("kind", Json.str "access_error")]
  | .exception vec =>
    Json.mkObj [("kind", Json.str "exception"), ("vector", Json.num vec)]

private def batchOutcomeJson (b : Crucible.Cpu.MemoryFaultBus.MemoryBatchOutcome) : Json :=
  Json.mkObj
    [("action_count", Json.num b.actionOutcomes.length),
     ("before_sha256_hex", Json.str b.beforeSha256.toHex),
     ("after_sha256_hex", Json.str b.afterSha256.toHex),
     ("dirty_pages", listJson (fun (p : Nat) => Json.num p) b.dirtyPages),
     ("tb_invalidation_required", Json.bool b.tbInvalidationRequired)]

private def memoryStateJson (s : Crucible.Cpu.MemoryFaultBus.State)
    (probes : List Json := []) : Except String Json := do
  let pageDigests ← s.ram.toMerklePageDigests.mapM fun res =>
    match res with
    | .ok d => pure (Json.str d.toHex)
    | .error _ => throw "failed to compute Merkle page digest"
  let rootHex ←
    match s.ram.toMerkleRegionTree with
    | .ok tree => pure (Json.str tree.rootDigest.toHex)
    | .error _ => throw "failed to build Merkle region tree"
  let probeReads ← probes.mapM fun p => do
    let addr ← field Nat p "addr"
    let len ← field Nat p "len"
    let bs := s.ram.readBytes addr len
    return Json.mkObj
      [("addr", Json.num addr),
       ("len", Json.num len),
       ("bytes_hex", Json.str (bytesToHex bs))]
  let baseFields : List (String × Json) :=
    [("total_pages", Json.num s.ram.totalPages),
     ("size_bytes", Json.num s.ram.sizeBytes),
     ("dirty_pages", listJson (fun (p : Nat) => Json.num p) s.ram.dirtyPages),
     ("now_nanos", Json.num s.nowNanos),
     ("committed_batches", Json.num s.committedBatches),
     ("rowhammer_flips", Json.num s.rowhammerFlips),
     ("merkle_epoch", Json.num s.merkleEpoch),
     ("merkle_synced", Json.bool s.merkleSynced),
     ("partial_commit_violations", Json.num s.partialCommitViolations),
     ("service_queued_delay_ps", Json.num s.serviceLedger.queuedDelayPs),
     ("service_ticket_count", Json.num s.serviceLedger.tickets.length),
     ("ecc_count", Json.num s.eccLog.length),
     ("last_batch", optJson batchOutcomeJson s.lastBatch),
     ("last_access_outcome", optJson accessOutcomeJson s.lastAccessOutcome),
     ("page_digests_hex", Json.arr pageDigests.toArray),
     ("merkle_root_hex", rootHex)]
  return Json.mkObj (if probes.isEmpty then baseFields else baseFields ++ [("probe_reads", Json.arr probeReads.toArray)])

private def memVerdictJson : Option Crucible.Cpu.MemoryFaultBus.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (memRefusalName r))]

/-- Vector command runner for `"memory-fault-bus"`. -/
def runMemoryFaultBus (input : Json) : Except String Json := do
  let rules : Crucible.Cpu.MemoryFaultBus.Rules :=
    { allowPartialBatchCommit := fieldOr Bool input "allow_partial_batch_commit" false }
  let totalPages := fieldOr Nat input "total_pages" 4
  let init := Crucible.Cpu.MemoryFaultBus.State.init totalPages
  let events ← (items input "steps").mapM parseMemoryBusEvent
  let (verdicts, finalState) := (Crucible.Cpu.MemoryFaultBus.machineWith rules).replay init events
  let stJson ← memoryStateJson finalState (items input "probes")
  return Json.mkObj
    [("steps", listJson memVerdictJson verdicts),
     ("state", stJson)]

/-- Vector command `"memory-fault-bus"`. -/
def memoryFaultBusCommand : Reference.Command :=
  ("memory-fault-bus", runMemoryFaultBus)

/-! ## Section 2: `register-file` (`Crucible.Cpu.RegisterFile`) -/

private def parseRegisterEvidence (j : Json) :
    Except String Crucible.Cpu.RegisterFile.FaultRegisterMutationEvidenceV1 := do
  let archStr ← field String j "architecture"
  let architecture ← parseArchitecture archStr
  let modelPhase := UInt16.ofNat (fieldOr Nat j "model_phase" 11)
  let vcpuIndex := UInt32.ofNat (fieldOr Nat j "vcpu_index" 0)
  let numericId := UInt32.ofNat (fieldOr Nat j "numeric_id" 1)
  let mutStr ← field String j "mutation_kind"
  let mutationKind ← parseRegMutationKind mutStr
  let declaredSideEffects := UInt32.ofNat (fieldOr Nat j "declared_side_effects" 0)
  let performedSideEffects := UInt32.ofNat (fieldOr Nat j "performed_side_effects" declaredSideEffects.toNat)
  let firstBit := UInt32.ofNat (fieldOr Nat j "first_bit" 0)
  let bitCount := UInt32.ofNat (fieldOr Nat j "bit_count" 1)
  let observedIcount := UInt64.ofNat (fieldOr Nat j "observed_icount" 0)
  let rrCurrentVcpu := UInt64.ofNat (fieldOr Nat j "rr_current_vcpu" vcpuIndex.toNat)
  let rrCursorPosition := UInt64.ofNat (fieldOr Nat j "rr_cursor_position" 0)
  let rrSwitchQuantum := UInt64.ofNat (fieldOr Nat j "rr_switch_quantum" 100)
  let before ← parseReqHex j "before_hex"
  let after ← parseReqHex j "after_hex"
  let mask ← parseReqHex j "mask_hex"
  let defaultVal := if mutationKind == .bitFlip then ByteArray.mk #[0] else zeroBytes mask.size
  let value ← parseOptHex j "value_hex" defaultVal
  let manifestDigest ← parseHash32 j "manifest_digest_hex" (ByteArray.mk (Array.replicate 32 (3 : UInt8)))
  let cpuModelDigest ← parseHash32 j "cpu_model_digest_hex" (ByteArray.mk (Array.replicate 32 (4 : UInt8)))
  let beforeSha256 ← parseHash32 j "before_sha256_hex" (Crucible.Crypto.Sha256.hash before).bytes
  let afterSha256 ← parseHash32 j "after_sha256_hex" (Crucible.Crypto.Sha256.hash after).bytes
  let executionFingerprintSha256 ← parseHash32 j "execution_fingerprint_sha256_hex"
    (ByteArray.mk (Array.replicate 32 (5 : UInt8)))
  return {
    architecture, modelPhase, vcpuIndex, numericId, mutationKind,
    declaredSideEffects, performedSideEffects, firstBit, bitCount,
    observedIcount, rrCurrentVcpu, rrCursorPosition, rrSwitchQuantum,
    manifestDigest, cpuModelDigest, beforeSha256, afterSha256,
    executionFingerprintSha256, before, after, mask, value
  }

private def parseRegisterDescriptor (j : Json) :
    Except String Crucible.Cpu.RegisterFile.RegisterDescriptor := do
  let numericId ← field Nat j "numeric_id"
  let name ← field String j "name"
  let groupStr ← field String j "group"
  let group ← parseRegGroup groupStr
  let widthBits := UInt32.ofNat (← field Nat j "width_bits")
  let writableMask ← parseReqHex j "writable_mask_hex"
  let reservedMask ← parseReqHex j "reserved_mask_hex"
  let ignoredMask ← parseReqHex j "ignored_mask_hex"
  let readOnlyMask ← parseReqHex j "read_only_mask_hex"
  return { numericId, name, group, widthBits, writableMask, reservedMask, ignoredMask, readOnlyMask }

private def regRefusalName : Crucible.Cpu.RegisterFile.Refusal → String
  | .invalidDescriptor => "invalid_descriptor"
  | .duplicateDescriptor => "duplicate_descriptor"
  | .unknownRegister => "unknown_register"
  | .invalidModelPhase => "invalid_model_phase"
  | .invalidRrCursor => "invalid_rr_cursor"
  | .invalidMaskOrValueLength => "invalid_mask_or_value_length"
  | .nonWritableBitMutation => "non_writable_bit_mutation"
  | .invalidEvidence err => s!"invalid_evidence:{err.asStr}"
  | .evidenceArchitectureMismatch => "evidence_architecture_mismatch"
  | .evidenceRegisterLengthMismatch => "evidence_register_length_mismatch"

/-- Parses one `Crucible.Cpu.RegisterFile.Event` from JSON. -/
def parseRegisterEvent (step : Json) : Except String Crucible.Cpu.RegisterFile.Event := do
  let op ← field String step "op"
  match op with
  | "register_descriptor" =>
    let desc ← parseRegisterDescriptor step
    return .registerDescriptor desc
  | "apply_transform" =>
    let vcpu := fieldOr Nat step "vcpu" 0
    let regId ← field Nat step "reg_id"
    let phase := fieldOr Nat step "phase" 11
    let kindStr ← field String step "kind"
    let kind ← parseRegMutationKind kindStr
    let mask ← parseReqHex step "mask_hex"
    let value ← parseOptHex step "value_hex" (zeroBytes mask.size)
    let rrCurrentVcpu := fieldOr Nat step "rr_current_vcpu" vcpu
    let rrCursor := fieldOr Nat step "rr_cursor" 0
    let rrQuantum := fieldOr Nat step "rr_quantum" 100
    return .applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum
  | "reapply_stuck_rules" =>
    let vcpu := fieldOr Nat step "vcpu" 0
    return .reapplyStuckRules vcpu
  | "verify_evidence" =>
    let evJson := (step.getObjVal? "evidence").toOption.getD step
    let ev ← parseRegisterEvidence evJson
    return .verifyEvidence ev
  | other => throw s!"unknown register-file op '{other}'"

private def regSlotJson (sl : Crucible.Cpu.RegisterFile.RegisterSlot) : Json :=
  Json.mkObj
    [("vcpu", Json.num sl.vcpu),
     ("reg_id", Json.num sl.regId),
     ("baseline_hex", Json.str (bytesToHex sl.baseline)),
     ("bytes_hex", Json.str (bytesToHex sl.bytes))]

private def registerStateJson (s : Crucible.Cpu.RegisterFile.State) : Json :=
  let lastWire? :=
    s.lastVerifiedEvidence.bind fun ev =>
      (Crucible.Cpu.RegisterFile.encodeRegisterEvidence ev).toOption.map bytesToHex
  Json.mkObj
    [("architecture", Json.str (architectureName s.regFile.archFile.architecture)),
     ("descriptor_count", Json.num s.regFile.archFile.descriptors.length),
     ("stuck_rule_count", Json.num s.regFile.stuckRules.length),
     ("verified_count", Json.num s.verifiedCount),
     ("slots", listJson regSlotJson s.regFile.values),
     ("last_verified_wire_hex", optJson Json.str lastWire?)]

private def regVerdictJson : Option Crucible.Cpu.RegisterFile.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (regRefusalName r))]

private def runRegisterCodec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "encode_evidence" =>
    let ev ← parseRegisterEvidence input
    let transformed := Crucible.Cpu.RegisterFile.applyEvidenceBitTransform ev
    match Crucible.Cpu.RegisterFile.encodeRegisterEvidence ev with
    | .ok wire =>
      let roundtripOk :=
        match Crucible.Cpu.RegisterFile.decodeRegisterEvidence wire with
        | .ok dec => dec == ev
        | .error _ => false
      return Json.mkObj
        [("ok", Json.bool true),
         ("header_len", Json.num Crucible.Cpu.RegisterFile.FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES),
         ("wire_len", Json.num wire.size),
         ("wire_hex", Json.str (bytesToHex wire)),
         ("before_sha256_hex", Json.str (bytesToHex ev.beforeSha256)),
         ("after_sha256_hex", Json.str (bytesToHex ev.afterSha256)),
         ("transformed_after_hex", Json.str (bytesToHex transformed)),
         ("roundtrip_ok", Json.bool roundtripOk)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str err.asStr),
         ("transformed_after_hex", Json.str (bytesToHex transformed))]
  | "decode_evidence" =>
    let wire ← parseReqHex input "wire_hex"
    match Crucible.Cpu.RegisterFile.decodeRegisterEvidence wire with
    | .ok ev =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("architecture", Json.str (architectureName ev.architecture)),
         ("model_phase", Json.num ev.modelPhase.toNat),
         ("vcpu_index", Json.num ev.vcpuIndex.toNat),
         ("numeric_id", Json.num ev.numericId.toNat),
         ("mutation_kind", Json.str (regMutationKindName ev.mutationKind)),
         ("before_hex", Json.str (bytesToHex ev.before)),
         ("after_hex", Json.str (bytesToHex ev.after)),
         ("mask_hex", Json.str (bytesToHex ev.mask)),
         ("value_hex", Json.str (bytesToHex ev.value))]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str err.asStr)]
  | other => throw s!"unknown register-file codec op '{other}'"

/-- Vector command runner for `"register-file"`. -/
def runRegisterFile (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "machine"
  match mode with
  | "codec" => runRegisterCodec input
  | "machine" =>
    let archStr := fieldOr String input "architecture" "x86_64"
    let arch ← parseArchitecture archStr
    let rules : Crucible.Cpu.RegisterFile.Rules :=
      { allowMutateReadOnlyBits := fieldOr Bool input "allow_mutate_read_only_bits" false }
    let init := Crucible.Cpu.RegisterFile.State.initWith rules arch
    let events ← (items input "steps").mapM parseRegisterEvent
    let (verdicts, finalState) := Crucible.Cpu.RegisterFile.machine.replay init events
    return Json.mkObj
      [("steps", listJson regVerdictJson verdicts),
       ("state", registerStateJson finalState)]
  | other => throw s!"unknown register-file mode '{other}'"

/-- Vector command `"register-file"`. -/
def registerFileCommand : Reference.Command :=
  ("register-file", runRegisterFile)

/-! ## Section 3: `interrupt-model` (`Crucible.Cpu.InterruptModel`) -/

private def parseNodeExceptionArch (s : String) :
    Except String Crucible.Cpu.InterruptModel.NodeExceptionArchitecture :=
  match s with
  | "x86_64" => .ok .x86_64
  | "aarch64" => .ok .aarch64
  | other => .error s!"unknown exception architecture '{other}'"

private def parseExceptionRecord (j : Json) :
    Except String Crucible.Cpu.InterruptModel.NodeExceptionRecord := do
  match j.getObjVal? "record" with
  | .error _ => return .architectureDefault
  | .ok (.str "architecture_default") => return .architectureDefault
  | .ok (.str other) => throw s!"unknown exception record '{other}'"
  | .ok obj@(.obj _) =>
    let kind ← field String obj "kind"
    match kind with
    | "architecture_default" => return .architectureDefault
    | "x86_machine_check" =>
      let bank := fieldOr Nat obj "bank" 0
      let status := UInt64.ofNat (← field Nat obj "status")
      let globalStatus := UInt64.ofNat (fieldOr Nat obj "global_status" 0)
      let addr := UInt64.ofNat (fieldOr Nat obj "addr" 0)
      let misc := UInt64.ofNat (fieldOr Nat obj "misc" 0)
      let corrected := fieldOr Bool obj "corrected" false
      return .x86MachineCheck bank status globalStatus addr misc corrected
    | "aarch64_ras" =>
      let esr := UInt64.ofNat (← field Nat obj "esr")
      let far := UInt64.ofNat (fieldOr Nat obj "far" 0)
      let disr := (fieldOpt Nat obj "disr").map UInt64.ofNat
      let asynchronous := fieldOr Bool obj "asynchronous" false
      let corrected := fieldOr Bool obj "corrected" false
      let fatal := fieldOr Bool obj "fatal" false
      return .aarch64Ras esr far disr asynchronous corrected fatal
    | other => throw s!"unknown exception record kind '{other}'"
  | .ok _ => throw "exception record must be string or object"

private def parseNodeException (j : Json) :
    Except String Crucible.Cpu.InterruptModel.NodeException := do
  let archStr ← field String j "architecture"
  let architecture ← parseNodeExceptionArch archStr
  let vector ← field Nat j "vector"
  let syndrome := UInt64.ofNat (fieldOr Nat j "syndrome" 0)
  let faultAddress := (fieldOpt Nat j "fault_address").map UInt64.ofNat
  let beforeInstruction := fieldOr Bool j "before_instruction" true
  let maskable := fieldOr Bool j "maskable" false
  let record ← parseExceptionRecord j
  return { architecture, vector, syndrome, faultAddress, beforeInstruction, maskable, record }

private def parseExceptionEvidence (j : Json) :
    Except String Crucible.Cpu.InterruptModel.FaultExceptionEvidenceV1 := do
  let archStr ← field String j "architecture"
  let architecture ← parseArchitecture archStr
  let modelPhase := UInt16.ofNat (fieldOr Nat j "model_phase" 2)
  let vcpuIndex := UInt32.ofNat (fieldOr Nat j "vcpu_index" 0)
  let vector := UInt32.ofNat (← field Nat j "vector")
  let syndrome := UInt64.ofNat (fieldOr Nat j "syndrome" 0)
  let faultAddress := (fieldOpt Nat j "fault_address").map UInt64.ofNat
  let beforeInstruction := fieldOr Bool j "before_instruction" (modelPhase == 2)
  let commandIcount := UInt64.ofNat (fieldOr Nat j "command_icount" 0)
  let deliveredIcount := UInt64.ofNat (fieldOr Nat j "delivered_icount" commandIcount.toNat)
  let entryPc := UInt64.ofNat (fieldOr Nat j "entry_pc" 0x800)
  let beforeSha256 ← parseHash32 j "before_sha256_hex" (ByteArray.mk (Array.replicate 32 (1 : UInt8)))
  let afterSha256 ← parseHash32 j "after_sha256_hex" (ByteArray.mk (Array.replicate 32 (2 : UInt8)))
  return {
    architecture, modelPhase, vcpuIndex, vector, syndrome, faultAddress,
    beforeInstruction, commandIcount, deliveredIcount, entryPc,
    beforeSha256, afterSha256
  }

private def parseInterruptMutation (j : Json) :
    Except String Crucible.Cpu.InterruptModel.InterruptMutation := do
  match j with
  | .str "drop" => return .drop
  | .str other => throw s!"unknown interrupt mutation '{other}'"
  | .obj _ =>
    let kind ← field String j "kind"
    match kind with
    | "drop" => return .drop
    | "delay" =>
      let delayNanos ← field Nat j "delay_nanos"
      return .delay delayNanos
    | "duplicate" =>
      let copies ← field Nat j "copies"
      let gapNanos := fieldOr Nat j "gap_nanos" 0
      return .duplicate copies gapNanos
    | "replace" =>
      let vec ← field Nat j "vector"
      return .replace vec
    | other => throw s!"unknown interrupt mutation kind '{other}'"
  | _ => throw "interrupt mutation must be string or object"

private def irqRefusalName : Crucible.Cpu.InterruptModel.Refusal → String
  | .duplicateLineId => "duplicate_line_id"
  | .invalidLineConfig => "invalid_line_config"
  | .unknownLine => "unknown_line"
  | .lineNotPending => "line_not_pending"
  | .invalidDisposition => "invalid_disposition"
  | .invalidReplacementVector => "invalid_replacement_vector"
  | .lineNotRaised => "line_not_raised"
  | .invalidTargetVcpu => "invalid_target_vcpu"
  | .lineNotRouted => "line_not_routed"
  | .invalidStormConfig => "invalid_storm_config"
  | .noActiveStorm => "no_active_storm"
  | .stormExhausted => "storm_exhausted"
  | .invalidException => "invalid_exception"
  | .invalidEvidence => "invalid_evidence"
  | .evidenceMismatch => "evidence_mismatch"

/-- Parses one `Crucible.Cpu.InterruptModel.Event` from JSON. -/
def parseInterruptEvent (step : Json) : Except String Crucible.Cpu.InterruptModel.Event := do
  let op ← field String step "op"
  match op with
  | "register_line" =>
    let lineId ← field Nat step "line_id"
    let source ← field String step "source"
    let famStr ← field String step "family"
    let family ← parseInterruptFamily famStr
    let vector ← field Nat step "vector"
    let trigStr ← field String step "trigger"
    let trigger ← parseTriggerMode trigStr
    let targetVcpus ← field (List Nat) step "target_vcpus"
    let priority := fieldOr Nat step "priority" 0
    return .registerLine lineId source family vector trigger targetVcpus priority
  | "raise_irq" =>
    let lineId ← field Nat step "line_id"
    return .raiseIrq lineId
  | "apply_disposition" =>
    let lineId ← field Nat step "line_id"
    let mutJson ← step.getObjVal? "mutation"
    let mutation ← parseInterruptMutation mutJson
    return .applyDisposition lineId mutation
  | "route_irq" =>
    let lineId ← field Nat step "line_id"
    let targetVcpu ← field Nat step "target_vcpu"
    return .routeIrq lineId targetVcpu
  | "deliver_irq" =>
    let lineId ← field Nat step "line_id"
    return .deliverIrq lineId
  | "arm_storm" =>
    let source ← field String step "source"
    let famStr := fieldOr String step "family" "x86_io_apic"
    let family ← parseInterruptFamily famStr
    let vector ← field Nat step "vector"
    let periodNanos ← field Nat step "period_nanos"
    let burst ← field Nat step "burst"
    let count ← field Nat step "count"
    let targetVcpus ← field (List Nat) step "target_vcpus"
    let priority := fieldOr Nat step "priority" 0
    let retainPending := fieldOr Bool step "retain_pending" false
    return .armStorm { source, family, vector, periodNanos, burst, count, targetVcpus, priority, retainPending }
  | "step_storm" =>
    return .stepStorm
  | "inject_exception" =>
    let exJson ← step.getObjVal? "exception"
    let evJson ← step.getObjVal? "evidence"
    let ex ← parseNodeException exJson
    let ev ← parseExceptionEvidence evJson
    return .injectException ex ev
  | other => throw s!"unknown interrupt-model op '{other}'"

private def irqStageName : Crucible.Cpu.InterruptModel.InterruptStage → String
  | .idle => "idle"
  | .raised => "raised"
  | .routed => "routed"

private def irqLineJson (l : Crucible.Cpu.InterruptModel.InterruptLine) : Json :=
  Json.mkObj
    [("line_id", Json.num l.lineId),
     ("family", Json.str (interruptFamilyName l.family)),
     ("vector", Json.num l.vector),
     ("active_vector", Json.num l.activeVector),
     ("trigger", Json.str (triggerModeName l.trigger)),
     ("line_asserted", Json.bool l.lineAsserted),
     ("pending", Json.bool l.pending),
     ("stage", Json.str (irqStageName l.stage)),
     ("routed_vcpu", optJson Json.num l.routedVcpu?),
     ("delayed_nanos", Json.num l.delayedNanos),
     ("queued_copies", Json.num l.queuedCopies)]

private def interruptStateJson (s : Crucible.Cpu.InterruptModel.State) : Json :=
  Json.mkObj
    [("raised_count", Json.num s.raisedCount),
     ("routed_count", Json.num s.routedCount),
     ("delivered_count", Json.num s.deliveredCount),
     ("dropped_count", Json.num s.droppedCount),
     ("repended_level_count", Json.num s.rependedLevelCount),
     ("storm_emitted", Json.num s.stormEmitted),
     ("storm_max_count", Json.num s.stormMaxCount),
     ("storm_delivered_total", Json.num s.stormDeliveredTotal),
     ("virtual_time_nanos", Json.num s.virtualTimeNanos),
     ("exceptions_injected", Json.num s.exceptionsInjected),
     ("lines", listJson irqLineJson s.lines),
     ("last_evidence_wire_hex", optJson (fun bs => Json.str (bytesToHex bs)) s.lastEvidenceBytes?)]

private def irqVerdictJson : Option Crucible.Cpu.InterruptModel.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (irqRefusalName r))]

private def runInterruptCodec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "encode_evidence" =>
    let ev ← parseExceptionEvidence input
    match Crucible.Cpu.InterruptModel.encodeExceptionEvidenceChecked ev with
    | .ok wire =>
      let roundtripOk :=
        match Crucible.Cpu.InterruptModel.decodeExceptionEvidence wire with
        | .ok dec => dec == ev
        | .error _ => false
      return Json.mkObj
        [("ok", Json.bool true),
         ("wire_len", Json.num wire.size),
         ("wire_hex", Json.str (bytesToHex wire)),
         ("roundtrip_ok", Json.bool roundtripOk)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str err.asStr)]
  | "decode_evidence" =>
    let wire ← parseReqHex input "wire_hex"
    match Crucible.Cpu.InterruptModel.decodeExceptionEvidence wire with
    | .ok ev =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("architecture", Json.str (architectureName ev.architecture)),
         ("model_phase", Json.num ev.modelPhase.toNat),
         ("vcpu_index", Json.num ev.vcpuIndex.toNat),
         ("vector", Json.num ev.vector.toNat),
         ("syndrome", Json.num ev.syndrome.toNat),
         ("fault_address", optJson (fun a => Json.num a.toNat) ev.faultAddress),
         ("before_instruction", Json.bool ev.beforeInstruction),
         ("command_icount", Json.num ev.commandIcount.toNat),
         ("delivered_icount", Json.num ev.deliveredIcount.toNat),
         ("entry_pc", Json.num ev.entryPc.toNat)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str err.asStr)]
  | "hardware_error_compatibility" =>
    let arch ← parseNodeExceptionArch (← field String input "architecture")
    let recKind ← parseHwRecordKind (← field String input "record_kind")
    let errClass ← parseHwClass (← field String input "error_class")
    let mech ← parseHwMechanism (← field String input "mechanism")
    let compat := Crucible.Cpu.InterruptModel.hardwareErrorRowCompatible arch recKind errClass mech
    return Json.mkObj [("compatible", Json.bool compat)]
  | other => throw s!"unknown interrupt-model codec op '{other}'"

/-- Vector command runner for `"interrupt-model"`. -/
def runInterruptModel (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "machine"
  match mode with
  | "codec" => runInterruptCodec input
  | "machine" =>
    let rules : Crucible.Cpu.InterruptModel.Rules :=
      { dropLevelWithoutRepend := fieldOr Bool input "drop_level_without_repend" false }
    let init := Crucible.Cpu.InterruptModel.State.initWith rules
    let events ← (items input "steps").mapM parseInterruptEvent
    let (verdicts, finalState) := Crucible.Cpu.InterruptModel.machine.replay init events
    return Json.mkObj
      [("steps", listJson irqVerdictJson verdicts),
       ("state", interruptStateJson finalState)]
  | other => throw s!"unknown interrupt-model mode '{other}'"

/-- Vector command `"interrupt-model"`. -/
def interruptModelCommand : Reference.Command :=
  ("interrupt-model", runInterruptModel)

/-! ## Section 4: `instruction-boundary` (`Crucible.Cpu.InstructionBoundary`) -/

private def parsePortIoEntry (j : Json) :
    Except String Crucible.Cpu.InstructionBoundary.FaultInstructionPortIoEntryV1 := do
  let dirStr ← field String j "direction"
  let direction ← parsePortIoDirection dirStr
  let port := UInt32.ofNat (← field Nat j "port")
  let value ← parseReqHex j "value_hex"
  let completed := fieldOr Bool j "completed" true
  return { direction, port, value, completed }

private def parsePortIoEvidence (j : Json) :
    Except String Crucible.Cpu.InstructionBoundary.FaultInstructionPortIoEvidenceV1 := do
  let entries ← (items j "entries").mapM parsePortIoEntry
  return { entries }

private def portIoEntryJson (e : Crucible.Cpu.InstructionBoundary.FaultInstructionPortIoEntryV1) : Json :=
  Json.mkObj
    [("direction", Json.str (portIoDirectionName e.direction)),
     ("port", Json.num e.port.toNat),
     ("value_hex", Json.str (bytesToHex e.value)),
     ("completed", Json.bool e.completed)]

private def parseInstructionEvidence (j : Json) :
    Except String Crucible.Cpu.InstructionBoundary.FaultInstructionEvidenceV1 := do
  let archStr ← field String j "architecture"
  let architecture ← parseArchitecture archStr
  let mutStr ← field String j "mutation_kind"
  let mutationKind ← parseInsnMutationKind mutStr
  let outStr ← field String j "outcome"
  let outcome ← parseInsnOutcome outStr
  let replayOrdinal := UInt32.ofNat (fieldOr Nat j "replay_ordinal" 0)
  let replayTotal := UInt32.ofNat (fieldOr Nat j "replay_total" 0)
  let opcodeClass := UInt32.ofNat (fieldOr Nat j "opcode_class" 0x0100_0001)
  let flags := UInt32.ofNat (fieldOr Nat j "flags" 0)
  let pc := UInt64.ofNat (fieldOr Nat j "pc" 0x1000)
  let physicalAddress := UInt64.ofNat (fieldOr Nat j "physical_address" 0x2000)
  let observedIcount := UInt64.ofNat (fieldOr Nat j "observed_icount" 17)
  let vcpuIndex := UInt32.ofNat (fieldOr Nat j "vcpu_index" 0)
  let dests := fieldOr (List Nat) j "destinations" []
  let destAt (i : Nat) : UInt32 := UInt32.ofNat ((dests.getD i 0))
  let instructionBytes ← parseReqHex j "instruction_bytes_hex"
  let detail ←
    if let .ok regEvJson := j.getObjVal? "detail_register_evidence" then
      let regEv ← parseRegisterEvidence regEvJson
      match Crucible.Cpu.RegisterFile.encodeRegisterEvidence regEv with
      | .ok bs => pure bs
      | .error err => throw s!"nested detail_register_evidence invalid: {err.asStr}"
    else if let .ok pioJson := j.getObjVal? "detail_port_io" then
      let pio ← parsePortIoEvidence pioJson
      match Crucible.Cpu.InstructionBoundary.encodePortIoEvidence pio with
      | .ok bs => pure bs
      | .error err => throw s!"nested detail_port_io invalid: {err.asStr}"
    else
      parseOptHex j "detail_hex"
  let beforeCpu ← parseHash32 j "before_cpu_sha256_hex" (ByteArray.mk (Array.replicate 32 (1 : UInt8)))
  let afterCpu ← parseHash32 j "after_cpu_sha256_hex" (ByteArray.mk (Array.replicate 32 (2 : UInt8)))
  let beforeRam ← parseHash32 j "before_ram_sha256_hex" (ByteArray.mk (Array.replicate 32 (5 : UInt8)))
  let afterRam ← parseHash32 j "after_ram_sha256_hex" (ByteArray.mk (Array.replicate 32 (6 : UInt8)))
  let beforeDev ← parseHash32 j "before_device_sha256_hex" (ByteArray.mk (Array.replicate 32 (7 : UInt8)))
  let afterDev ← parseHash32 j "after_device_sha256_hex" (ByteArray.mk (Array.replicate 32 (8 : UInt8)))
  let beforeRamBytes := UInt64.ofNat (fieldOr Nat j "before_ram_bytes" 4096)
  let afterRamBytes := UInt64.ofNat (fieldOr Nat j "after_ram_bytes" 4096)
  let beforeDevBytes := UInt64.ofNat (fieldOr Nat j "before_device_bytes" 128)
  let afterDevBytes := UInt64.ofNat (fieldOr Nat j "after_device_bytes" 128)
  let calcBeforeState :=
    Crucible.Cpu.InstructionBoundary.instructionSystemDigest
      beforeCpu beforeRam beforeDev beforeRamBytes beforeDevBytes
  let calcAfterState :=
    Crucible.Cpu.InstructionBoundary.instructionSystemDigest
      afterCpu afterRam afterDev afterRamBytes afterDevBytes
  let beforeState ← parseHash32 j "before_state_sha256_hex" calcBeforeState
  let afterState ← parseHash32 j "after_state_sha256_hex" calcAfterState
  let insnSha ← parseHash32 j "instruction_sha256_hex"
    (Crucible.Crypto.Sha256.hash instructionBytes).bytes
  let manifestSha ← parseHash32 j "manifest_sha256_hex" (ByteArray.mk (Array.replicate 32 (3 : UInt8)))
  let codePage0Sha ← parseHash32 j "code_page_0_sha256_hex" (ByteArray.mk (Array.replicate 32 (4 : UInt8)))
  let codePage1Sha ← parseHash32 j "code_page_1_sha256_hex" (zeroBytes 32)
  let codePage0Base := UInt64.ofNat (fieldOr Nat j "code_page_0_base" 0x2000)
  let codePage1Base := UInt64.ofNat (fieldOr Nat j "code_page_1_base" 0)
  let codePageCount := UInt32.ofNat (fieldOr Nat j "code_page_count" 1)
  let (hasInputState, inputStateSha) ←
    match fieldOpt String j "input_state_sha256_hex" with
    | none => pure (false, zeroBytes 32)
    | some _ =>
      let h ← parseHash32 j "input_state_sha256_hex"
      pure (true, h)
  let matchedInputSha ← parseHash32 j "matched_input_state_sha256_hex" beforeState
  let header : Crucible.Cpu.InstructionBoundary.FaultInstructionEvidenceHeaderV1 :=
    { version := 1
      architecture
      mutationKind
      replayOrdinal
      replayTotal
      opcodeClass
      flags
      pc
      physicalAddress
      observedIcount
      instructionLen := UInt32.ofNat instructionBytes.size
      detailLen := UInt32.ofNat detail.size
      instructionSha256 := insnSha
      beforeStateSha256 := beforeState
      afterStateSha256 := afterState
      vcpuIndex
      destinationCount := UInt32.ofNat dests.length
      dest0 := destAt 0
      dest1 := destAt 1
      dest2 := destAt 2
      dest3 := destAt 3
      manifestSha256 := manifestSha
      codePage0Sha256 := codePage0Sha
      codePage1Sha256 := codePage1Sha
      beforeRamSha256 := beforeRam
      afterRamSha256 := afterRam
      beforeDeviceSha256 := beforeDev
      afterDeviceSha256 := afterDev
      beforeCpuSha256 := beforeCpu
      afterCpuSha256 := afterCpu
      beforeRamBytes
      afterRamBytes
      beforeDeviceBytes := beforeDevBytes
      afterDeviceBytes := afterDevBytes
      codePage0Base
      codePage1Base
      codePageCount
      hasInputStateSha256 := hasInputState
      inputStateSha256 := inputStateSha
      matchedInputStateSha256 := matchedInputSha
      outcome }
  return { header, instructionBytes, detail }

private def parseInsnRuleMutation (j : Json) :
    Except String Crucible.Cpu.InstructionBoundary.InstructionRuleMutation := do
  match j with
  | .str "skip" => return .skip
  | .str other => throw s!"unknown instruction rule mutation '{other}'"
  | .obj _ =>
    let kind ← field String j "kind"
    match kind with
    | "skip" => return .skip
    | "replay" =>
      let count ← field Nat j "count"
      return .replay count
    | "result_corrupt" =>
      let destReg ← field Nat j "dest_reg"
      return .resultCorrupt destReg
    | other => throw s!"unknown instruction rule mutation kind '{other}'"
  | _ => throw "instruction rule mutation must be string or object"

private def insnRefusalName : Crucible.Cpu.InstructionBoundary.Refusal → String
  | .invalidRule => "invalid_rule"
  | .duplicateRuleId => "duplicate_rule_id"
  | .unknownRuleId => "unknown_rule_id"
  | .invalidTbRange => "invalid_tb_range"
  | .tbChainPastArmedRule => "tb_chain_past_armed_rule"
  | .invalidInstructionMetadata => "invalid_instruction_metadata"
  | .pcMismatch => "pc_mismatch"
  | .unexpectedTransform => "unexpected_transform"
  | .missingTransformForArmedRule => "missing_transform_for_armed_rule"
  | .transformKindMismatch => "transform_kind_mismatch"
  | .invalidReplayCount => "invalid_replay_count"
  | .invalidDestinationRegister => "invalid_destination_register"
  | .invalidEvidence => "invalid_evidence"

/-- Parses one `Crucible.Cpu.InstructionBoundary.Event` from JSON. -/
def parseInstructionEvent (step : Json) :
    Except String Crucible.Cpu.InstructionBoundary.Event := do
  let op ← field String step "op"
  match op with
  | "arm_rule" =>
    let ruleId ← field Nat step "rule_id"
    let pcStart := UInt64.ofNat (← field Nat step "pc_start")
    let pcLength := UInt64.ofNat (← field Nat step "pc_length")
    let mutJson ← step.getObjVal? "mutation"
    let mutation ← parseInsnRuleMutation mutJson
    return .armRule { ruleId, pcStart, pcLength, mutation }
  | "disarm_rule" =>
    let ruleId ← field Nat step "rule_id"
    return .disarmRule ruleId
  | "translate_tb" =>
    let startPc := UInt64.ofNat (← field Nat step "start_pc")
    let endPc := UInt64.ofNat (← field Nat step "end_pc")
    let enableGotoTb ← field Bool step "enable_goto_tb"
    return .translateTb startPc endPc enableGotoTb
  | "execute_step" =>
    let pc := UInt64.ofNat (← field Nat step "pc")
    let insnBytes ← parseOptHex step "insn_bytes_hex" (ByteArray.mk #[0x90])
    let insnLen := fieldOr Nat step "insn_len" insnBytes.size
    let opcodeClass := UInt32.ofNat (fieldOr Nat step "opcode_class" 0x0100_0001)
    let destRegs := fieldOr (List Nat) step "dest_regs" []
    let codePageSha ← parseHash32 step "code_page_sha256_hex"
      (ByteArray.mk (Array.replicate 32 (4 : UInt8)))
    let appliedTransform? ←
      match step.getObjVal? "applied_transform" with
      | .error _ | .ok .null => pure none
      | .ok (.str s) =>
        let k ← parseInsnMutationKind s
        pure (some k)
      | .ok _ => throw "applied_transform must be string or null"
    let replayCount := fieldOr Nat step "replay_count" 0
    return .executeStep
      { pc, insnLen, insnBytes, opcodeClass, destRegs, codePageSha256 := codePageSha }
      appliedTransform? replayCount
  | "record_evidence" =>
    let evJson := (step.getObjVal? "evidence").toOption.getD step
    let ev ← parseInstructionEvidence evJson
    return .recordEvidence ev
  | other => throw s!"unknown instruction-boundary op '{other}'"

private def tbPlanJson (p : Crucible.Cpu.InstructionBoundary.TbBoundaryPlan) : Json :=
  Json.mkObj
    [("tb_start_pc", Json.num p.tbStartPc.toNat),
     ("tb_end_pc", Json.num p.tbEndPc.toNat),
     ("goto_tb_enabled", Json.bool p.gotoTbEnabled),
     ("fault_active_mask", Json.num p.faultActiveMask.toNat)]

private def instructionStateJson (s : Crucible.Cpu.InstructionBoundary.State) : Json :=
  let lastWire? :=
    s.evidenceLog.head?.bind fun ev =>
      (Crucible.Cpu.InstructionBoundary.encodeInstructionEvidence ev).toOption.map bytesToHex
  Json.mkObj
    [("current_pc", Json.num s.currentPc.toNat),
     ("current_icount", Json.num s.currentIcount),
     ("armed_rule_count", Json.num s.armedRules.length),
     ("tb_plan_count", Json.num s.tbPlans.length),
     ("tb_plans", listJson tbPlanJson s.tbPlans.reverse),
     ("skips_applied", Json.num s.skipsApplied),
     ("replays_applied", Json.num s.replaysApplied),
     ("result_corrupts_applied", Json.num s.resultCorruptsApplied),
     ("last_replay_count", Json.num s.lastReplayCount),
     ("missed_transforms", Json.num s.missedTransforms),
     ("evidence_count", Json.num s.evidenceLog.length),
     ("last_evidence_wire_hex", optJson Json.str lastWire?)]

private def insnVerdictJson : Option Crucible.Cpu.InstructionBoundary.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (insnRefusalName r))]

private def runInstructionCodec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "encode_port_io" =>
    let ev ← parsePortIoEvidence input
    match Crucible.Cpu.InstructionBoundary.encodePortIoEvidence ev with
    | .ok wire =>
      let roundtripOk :=
        match Crucible.Cpu.InstructionBoundary.decodePortIoEvidence wire with
        | .ok dec => dec == ev
        | .error _ => false
      return Json.mkObj
        [("ok", Json.bool true),
         ("header_len", Json.num Crucible.Cpu.InstructionBoundary.FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES),
         ("entry_len", Json.num Crucible.Cpu.InstructionBoundary.FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES),
         ("wire_len", Json.num wire.size),
         ("wire_hex", Json.str (bytesToHex wire)),
         ("roundtrip_ok", Json.bool roundtripOk)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_port_io" =>
    let wire ← parseReqHex input "wire_hex"
    match Crucible.Cpu.InstructionBoundary.decodePortIoEvidence wire with
    | .ok ev =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("entry_count", Json.num ev.entries.length),
         ("entries", listJson portIoEntryJson ev.entries)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "encode_instruction_evidence" =>
    let ev ← parseInstructionEvidence input
    match Crucible.Cpu.InstructionBoundary.encodeInstructionEvidence ev with
    | .ok wire =>
      let roundtripOk :=
        match Crucible.Cpu.InstructionBoundary.decodeInstructionEvidence wire with
        | .ok dec => dec == ev
        | .error _ => false
      return Json.mkObj
        [("ok", Json.bool true),
         ("header_len", Json.num Crucible.Cpu.InstructionBoundary.FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES),
         ("wire_len", Json.num wire.size),
         ("wire_hex", Json.str (bytesToHex wire)),
         ("detail_len", Json.num ev.detail.size),
         ("detail_hex", Json.str (bytesToHex ev.detail)),
         ("before_state_sha256_hex", Json.str (bytesToHex ev.header.beforeStateSha256)),
         ("after_state_sha256_hex", Json.str (bytesToHex ev.header.afterStateSha256)),
         ("roundtrip_ok", Json.bool roundtripOk)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_instruction_evidence" =>
    let wire ← parseReqHex input "wire_hex"
    match Crucible.Cpu.InstructionBoundary.decodeInstructionEvidence wire with
    | .ok ev =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("architecture", Json.str (architectureName ev.header.architecture)),
         ("mutation_kind", Json.str (insnMutationKindName ev.header.mutationKind)),
         ("outcome", Json.str (insnOutcomeName ev.header.outcome)),
         ("replay_ordinal", Json.num ev.header.replayOrdinal.toNat),
         ("replay_total", Json.num ev.header.replayTotal.toNat),
         ("opcode_class", Json.num ev.header.opcodeClass.toNat),
         ("flags", Json.num ev.header.flags.toNat),
         ("pc", Json.num ev.header.pc.toNat),
         ("physical_address", Json.num ev.header.physicalAddress.toNat),
         ("observed_icount", Json.num ev.header.observedIcount.toNat),
         ("vcpu_index", Json.num ev.header.vcpuIndex.toNat),
         ("destinations", listJson (fun d => Json.num d.toNat) ev.header.destinations),
         ("instruction_hex", Json.str (bytesToHex ev.instructionBytes)),
         ("detail_len", Json.num ev.detail.size)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | other => throw s!"unknown instruction-boundary codec op '{other}'"

/-- Vector command runner for `"instruction-boundary"`. -/
def runInstructionBoundary (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "machine"
  match mode with
  | "codec" => runInstructionCodec input
  | "machine" =>
    let rules : Crucible.Cpu.InstructionBoundary.Rules :=
      { allowChainTbPastArmedPc := fieldOr Bool input "allow_chain_tb_past_armed_pc" false }
    let startPc := UInt64.ofNat (fieldOr Nat input "start_pc" 0x1000)
    let init := Crucible.Cpu.InstructionBoundary.State.initWith rules startPc
    let events ← (items input "steps").mapM parseInstructionEvent
    let (verdicts, finalState) := Crucible.Cpu.InstructionBoundary.machine.replay init events
    return Json.mkObj
      [("steps", listJson insnVerdictJson verdicts),
       ("state", instructionStateJson finalState)]
  | other => throw s!"unknown instruction-boundary mode '{other}'"

/-- Vector command `"instruction-boundary"`. -/
def instructionBoundaryCommand : Reference.Command :=
  ("instruction-boundary", runInstructionBoundary)

/-- All Stage 4 vector commands exported by `Reference.CpuFaultSlices`. -/
def commands : List Reference.Command :=
  [memoryFaultBusCommand, registerFileCommand, interruptModelCommand, instructionBoundaryCommand]

/-! ## Section 5: Live stateful `"cpu-fault-slices"` `OracleModel` -/

private structure NodeSlicesState where
  lastIcount : Nat
  memory : Crucible.Cpu.MemoryFaultBus.State
  register : Crucible.Cpu.RegisterFile.State
  interrupt : Crucible.Cpu.InterruptModel.State
  instruction : Crucible.Cpu.InstructionBoundary.State

private structure LiveCpuSlicesState where
  totalPages : Nat
  arch : FaultCapabilityScope
  startPc : UInt64
  nodes : List (String × NodeSlicesState)
  defaultNode : NodeSlicesState

private def NodeSlicesState.init (totalPages : Nat) (arch : FaultCapabilityScope) (startPc : UInt64) :
    NodeSlicesState where
  lastIcount := 0
  memory := Crucible.Cpu.MemoryFaultBus.State.init totalPages
  register := Crucible.Cpu.RegisterFile.State.initWith .strict arch
  interrupt := Crucible.Cpu.InterruptModel.State.init
  instruction := Crucible.Cpu.InstructionBoundary.State.initWith .strict startPc

private def LiveCpuSlicesState.init (cfg : Json) : Except String LiveCpuSlicesState := do
  let totalPages := fieldOr Nat cfg "total_pages" 4
  let archStr := fieldOr String cfg "architecture" "x86_64"
  let arch ← parseArchitecture archStr
  let startPc := UInt64.ofNat (fieldOr Nat cfg "start_pc" 0x1000)
  return {
    totalPages
    arch
    startPc
    nodes := []
    defaultNode := NodeSlicesState.init totalPages arch startPc
  }

private def setAssoc {α : Type} (key : String) (val : α) : List (String × α) → List (String × α)
  | [] => [(key, val)]
  | (k, v) :: rest => if k == key then (key, val) :: rest else (k, v) :: setAssoc key val rest

private def getNodeState (s : LiveCpuSlicesState) (node : String) : NodeSlicesState :=
  (s.nodes.lookup node).getD (NodeSlicesState.init s.totalPages s.arch s.startPc)

private def mergeJsonFields (base : Json) (extra : List (String × Json)) : Json :=
  match base with
  | .obj m =>
    let merged := extra.foldl (fun acc (k, v) =>
      if (acc.get? k).isSome then acc else acc.insert k v) m
    .obj merged
  | _ => Json.mkObj extra

private def stepNodeSlice (ns : NodeSlicesState) (slice : String) (payload : Json) :
    Except String (Bool × Option String × NodeSlicesState) := do
  match slice with
  | "memory" =>
    match parseMemoryBusEvent payload with
    | .error msg => return (false, some s!"invalid_memory_event:{msg}", ns)
    | .ok ev =>
      match Crucible.Cpu.MemoryFaultBus.machine.attempt ns.memory ev with
      | (none, nextMem) => return (true, none, { ns with memory := nextMem })
      | (some r, _) => return (false, some (memRefusalName r), ns)
  | "register" =>
    match parseRegisterEvent payload with
    | .error msg => return (false, some s!"invalid_register_event:{msg}", ns)
    | .ok ev =>
      match Crucible.Cpu.RegisterFile.machine.attempt ns.register ev with
      | (none, nextReg) => return (true, none, { ns with register := nextReg })
      | (some r, _) => return (false, some (regRefusalName r), ns)
  | "interrupt" =>
    match parseInterruptEvent payload with
    | .error msg => return (false, some s!"invalid_interrupt_event:{msg}", ns)
    | .ok ev =>
      match Crucible.Cpu.InterruptModel.machine.attempt ns.interrupt ev with
      | (none, nextIrq) => return (true, none, { ns with interrupt := nextIrq })
      | (some r, _) => return (false, some (irqRefusalName r), ns)
  | "instruction" =>
    match parseInstructionEvent payload with
    | .error msg => return (false, some s!"invalid_instruction_event:{msg}", ns)
    | .ok ev =>
      match Crucible.Cpu.InstructionBoundary.machine.attempt ns.instruction ev with
      | (none, nextInsn) => return (true, none, { ns with instruction := nextInsn })
      | (some r, _) => return (false, some (insnRefusalName r), ns)
  | other =>
    return (false, some s!"unknown_slice:{other}", ns)

private def stepLiveCpuSliceTransition (s : LiveCpuSlicesState) (ev : Json) :
    Except String (Bool × Option String × LiveCpuSlicesState) := do
  let node ← field String ev "node"
  let slice ← field String ev "slice"
  let op ← field String ev "op"
  let vcpu ← field Nat ev "vcpu"
  let icount ← field Nat ev "icount"
  let detail ← field String ev "detail"
  if node.isEmpty then
    return (false, some "empty_node", s)
  if op.isEmpty then
    return (false, some "empty_op", s)
  let ns0 := getNodeState s node
  if icount < ns0.lastIcount then
    return (false, some "icount_regression", s)
  let detailJson ←
    if detail.isEmpty then
      pure (Json.mkObj [])
    else
      match Json.parse detail with
      | .ok obj@(.obj _) => pure obj
      | .ok _ => return (false, some "detail_must_be_json_object", s)
      | .error _ => return (false, some "invalid_detail_json", s)
  let payload := mergeJsonFields detailJson [("op", Json.str op), ("vcpu", Json.num vcpu)]
  let (accepted, refusal?, ns1) ← stepNodeSlice ns0 slice payload
  if accepted then
    let ns2 := { ns1 with lastIcount := icount }
    return (true, none, { s with nodes := setAssoc node ns2 s.nodes, defaultNode := ns2 })
  else
    return (false, refusal?, s)

private def inferSliceFromOp : String → Option String
  | "commit_batch" | "install_access_rule" | "install_region_rule"
  | "configure_service" | "record_ecc" | "memory_access"
  | "advance_time" | "sync_merkle" => some "memory"
  | "register_descriptor" | "apply_transform" | "reapply_stuck_rules"
  | "verify_evidence" => some "register"
  | "register_line" | "raise_irq" | "apply_disposition" | "route_irq"
  | "deliver_irq" | "arm_storm" | "step_storm" | "inject_exception" => some "interrupt"
  | "arm_rule" | "disarm_rule" | "translate_tb" | "execute_step"
  | "record_evidence" => some "instruction"
  | _ => none

private def stepLiveTraceEvent (s : LiveCpuSlicesState) (ev : Json) :
    Except String (Bool × Option String × LiveCpuSlicesState) := do
  let kind ← field String ev "kind"
  match kind with
  | "cpu_fault_slice_transition" => stepLiveCpuSliceTransition s ev
  | other =>
    if Reference.Protocol.faultSignalSiblingKinds.contains other ||
        Reference.Protocol.shmemRrSiblingKinds.contains other then
      return (true, none, s)
    else
      .error s!"unknown live cpu-fault-slices event kind '{other}'"

private def stepAbstractEvent (s : LiveCpuSlicesState) (evJson : Json) :
    Except String (Bool × Option String × LiveCpuSlicesState) := do
  let op ← field String evJson "op"
  let slice ←
    match fieldOpt String evJson "slice" with
    | some sl => pure sl
    | none =>
      match inferSliceFromOp op with
      | some sl => pure sl
      | none => throw s!"unknown cpu-fault-slices op '{op}'"
  let (accepted, refusal?, nextDefault) ← stepNodeSlice s.defaultNode slice evJson
  if accepted then
    return (true, none, { s with defaultNode := nextDefault })
  else
    return (false, refusal?, s)

private def LiveCpuSlicesState.toJson (s : LiveCpuSlicesState) : Json :=
  Json.mkObj
    [("tracked_nodes", Json.num s.nodes.length),
     ("last_icount", Json.num s.defaultNode.lastIcount),
     ("memory_committed_batches", Json.num s.defaultNode.memory.committedBatches),
     ("memory_merkle_epoch", Json.num s.defaultNode.memory.merkleEpoch),
     ("register_verified_count", Json.num s.defaultNode.register.verifiedCount),
     ("interrupt_delivered_count", Json.num s.defaultNode.interrupt.deliveredCount),
     ("interrupt_exceptions_injected", Json.num s.defaultNode.interrupt.exceptionsInjected),
     ("instruction_current_pc", Json.num s.defaultNode.instruction.currentPc.toNat),
     ("instruction_missed_transforms", Json.num s.defaultNode.instruction.missedTransforms)]

/-- Stateful oracle backend for `"cpu-fault-slices"`
(`required_channels: [fault_signal, shmem_rr]`). -/
def cpuFaultSlicesOracle : Reference.Protocol.OracleModel where
  name := "cpu-fault-slices"
  oracleId := "crucible-model/cpu-fault-slices"
  oracleDigest := "crucible-model:v1:cpu-fault-slices"
  requiredChannels :=
    [{ channel := .faultSignal, minPayloadCapBytes := 0 },
     { channel := .shmemRr, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    match LiveCpuSlicesState.init cfg with
    | .error msg => return .error msg
    | .ok initSt =>
      let ref ← IO.mkRef (initSt, (0 : Nat))
      return .ok
        { stepCount := do
            let (_, c) ← ref.get
            return c
          reset := fun rcfg => do
            match LiveCpuSlicesState.init rcfg with
            | .error msg => return .error msg
            | .ok nextSt =>
              ref.set (nextSt, 0)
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

end Reference.CpuFaultSlices
