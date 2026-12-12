import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Engine.FaultSignal.Catalog

/-!
# QEMU shared-memory fault command ABI v1 (`x86_64` and `aarch64`)

Byte-exact Lean 4 specification of the permissive Apache-2.0 QEMU shared-memory
fault command ABI strictly modeled from:

* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_command/{vocabulary,layout,envelope,codec,capability,errors,transport}.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_target_manifest{,/register,/hardware}.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_{register,instruction}_evidence*.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/effect_registry.rs`

This module contains **zero** GPL QEMU code or private QEMU layouts; it
specifies only the public, pointer-free, versioned binary shared-memory
protocol across the Apache-2.0 / GPL-2.0-only process boundary.

## Scope

* Exact little-endian wire layouts and field offsets:
  - `FaultCommandHeaderV1` (**216 bytes**) & `FaultCommandSlotV1` (**256 bytes**, 64B aligned)
  - `FaultResultHeaderV2` (**196 bytes**) & `FaultResultSlotV2` (**256 bytes**, 64B aligned)
  - `FaultCapabilityRowV1` (**60 bytes**) & `faultCapabilityManifestDigest`
  - `FaultPayloadArenaHeader` (**128 bytes**, 128B aligned)
* BLAKE3 payload authentication (`authenticatePayload`) and `payloadSlice`
  bounds checks failing closed on any truncation, reserved-byte nonzero,
  version mismatch, invalid tag, sequence zero, coordinate inversion, result
  status invariant violation, or digest mismatch.
* Closed enumerations covering **both `x86_64` and `aarch64`**:
  - `FaultCommandKind` (23 tags: `1..3` control + `16..35` Node effects)
  - `FaultBoundaryPhase` (7 tags: `1..7`)
  - `FaultResultStatus` (14 tags: `1..14`)
  - `FaultCapabilityScope` (6 tags: `1..6`, including `x86_64 = 2`, `aarch64 = 3`)
  - `FaultTargetManifestKind` (6 tags: `1..6`)
  - `FaultRegisterGroupV1` (10 tags: `1..10`)
  - `FaultRegisterMutationKindV1` (`u32`, `1..3`)
  - `FaultInstructionMutationKindV1` (`u32`, `1..3`)
  - `FaultInstructionEvidenceOutcomeV1` (`u32`, `1, 2, 4`)
  - `FaultInstructionPortIoDirectionV1` (`u8`, `0, 1`)
  - `FaultHardwareErrorRecordKindV1` (`u16`, `1..3`)
  - `FaultHardwareErrorClassV1` (`u16`, `1..5`)
  - `FaultHardwareErrorMechanismV1` (`u16`, `1..3`)
  - `FaultInterruptFamilyV1` (`u16`, `1..8` `x86_64` + `9..13` `aarch64`)
  - `FaultInterruptTriggerV1`, `FaultInterruptPolarityV1`, `FaultInterruptDeliveryDropV1`
* Exact 1-to-1 bijection between the 20 Node `EffectKind`s and
  `FaultCommandKind` `16..35`.

## Theorems

* `commandHeader_encode_size` (`= 216`), `commandSlot_encode_size` (`= 256`),
  `resultHeader_encode_size` (`= 196`), `resultSlot_encode_size` (`= 256`),
  `capabilityRow_encode_size` (`= 60`).
* `commandHeader_roundtrip`, `resultHeader_roundtrip`,
  `commandSlot_roundtrip`, `resultSlot_roundtrip`, `capabilityRow_roundtrip`.
* `commandKind_wire_roundtrip`, `boundaryPhase_wire_roundtrip`,
  `resultStatus_wire_roundtrip`, `capabilityScope_wire_roundtrip`,
  `registerGroup_wire_roundtrip`, `registerMutationKind_wire_roundtrip`,
  `instructionMutationKind_wire_roundtrip`, `portIoDirection_wire_roundtrip`,
  `hardwareErrorRecordKind_wire_roundtrip`, `hardwareErrorClass_wire_roundtrip`,
  `hardwareErrorMechanism_wire_roundtrip`, `interruptFamily_wire_roundtrip`.
* `nodeEffect_maps_bijectively_to_commandKind`.
* `commandHeader_rejects_bad_digest`,
  `resultHeader_rejects_non_applied_mutation`.
-/

namespace Crucible.Protocol.FaultCommandAbi

open Crucible.Crypto.Blake3 (Blake3Digest byteAt)
open Crucible.Crypto.StableHasher (MaterialHash contentHashFromCanonicalMaterial)
open Crucible.Engine.FaultSignal.Catalog (EffectKind)

/-! ## ABI constants and byte offsets (`fault_command/layout.rs`) -/

def FAULT_COMMAND_ABI_MAJOR : UInt16 := 1
def FAULT_COMMAND_ABI_MINOR : UInt16 := 3
def FAULT_COMMAND_SEMANTIC_VERSION : UInt32 := 1

def DEFAULT_FAULT_PAYLOAD_BYTES : UInt32 := 2_106_448
def HARD_FAULT_PAYLOAD_BYTES : UInt32 := 33_563_728
def DEFAULT_FAULT_COMMAND_CAPACITY : UInt32 := 4_096
def HARD_FAULT_COMMAND_CAPACITY : UInt32 := 65_536

def FAULT_COMMAND_FLAG_NONE : UInt16 := 0
def FAULT_COMMAND_FLAG_PREPARE_ONLY : UInt16 := 1
def FAULT_COMMAND_FLAGS_V1_MASK : UInt16 := 1

def FAULT_CAPABILITY_FEATURES_V1_MASK : UInt64 := ((1 : UInt64) <<< 11) - 1
def FAULT_MODEL_PHASES_V1_MASK : UInt64 := ((1 : UInt64) <<< 37) - 1

def FAULT_COMMAND_HEADER_V1_BYTES : Nat := 216
def FAULT_COMMAND_SLOT_V1_BYTES : Nat := 256
def FAULT_RESULT_HEADER_V2_BYTES : Nat := 196
def FAULT_RESULT_SLOT_V2_BYTES : Nat := 256
def FAULT_CAPABILITY_ROW_V1_BYTES : Nat := 60
def FAULT_PAYLOAD_ARENA_HEADER_BYTES : Nat := 128

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
216-byte `FaultCommandHeaderV1` (matches `fault_command/layout.rs`). -/
def commandHeaderFieldOffsets : List (String × Nat × Nat) :=
  [ ("abi_major", 0, 2),
    ("abi_minor", 2, 2),
    ("command_kind", 4, 2),
    ("command_flags", 6, 2),
    ("phase", 8, 2),
    ("reserved0", 10, 2),
    ("semantic_version", 12, 4),
    ("command_sequence", 16, 8),
    ("target_node_hash", 24, 32),
    ("target_icount", 56, 8),
    ("authorization_ceiling_icount", 64, 8),
    ("binding_hash", 72, 32),
    ("opportunity_hash", 104, 32),
    ("expected_precondition_hash", 136, 32),
    ("payload_hash", 168, 32),
    ("payload_offset", 200, 8),
    ("payload_length", 208, 4),
    ("reserved1", 212, 4) ]

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
256-byte `FaultCommandSlotV1` (`#[repr(C, align(64))]`). -/
def commandSlotFieldOffsets : List (String × Nat × Nat) :=
  [ ("reservation_start", 0, 8),
    ("payload_start", 8, 8),
    ("reservation_end", 16, 8),
    ("header", 24, 216),
    ("_reserved", 240, 16) ]

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
196-byte `FaultResultHeaderV2` (matches `fault_command/layout.rs`). -/
def resultHeaderFieldOffsets : List (String × Nat × Nat) :=
  [ ("abi_major", 0, 2),
    ("abi_minor", 2, 2),
    ("command_kind", 4, 2),
    ("status", 6, 2),
    ("semantic_version", 8, 4),
    ("command_sequence", 12, 8),
    ("observed_icount", 20, 8),
    ("applied_icount", 28, 8),
    ("emitted_tick", 36, 8),
    ("capability_version", 44, 4),
    ("phase", 48, 2),
    ("reserved0", 50, 2),
    ("before_hash", 52, 32),
    ("after_hash", 84, 32),
    ("evidence_hash", 116, 32),
    ("result_payload_hash", 148, 32),
    ("result_offset", 180, 8),
    ("result_length", 188, 4),
    ("reserved1", 192, 4) ]

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
256-byte `FaultResultSlotV2` (`#[repr(C, align(64))]`). -/
def resultSlotFieldOffsets : List (String × Nat × Nat) :=
  [ ("reservation_start", 0, 8),
    ("payload_start", 8, 8),
    ("reservation_end", 16, 8),
    ("header", 24, 196),
    ("_reserved", 220, 36) ]

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
60-byte `FaultCapabilityRowV1`. -/
def capabilityRowFieldOffsets : List (String × Nat × Nat) :=
  [ ("command_kind", 0, 2),
    ("scope", 2, 2),
    ("semantic_version", 4, 4),
    ("phase_mask", 8, 4),
    ("maximum_payload_bytes", 12, 4),
    ("maximum_pending_commands", 16, 4),
    ("required_feature_bits", 20, 8),
    ("capability_hash", 28, 32) ]

/-! ## Closed ABI errors (`fault_command/errors.rs`) -/

/-- Byte-level fault ABI validation failure matching `FaultAbiError`. -/
inductive FaultAbiError where
  | headerLength
  | version
  | unknownCommandKind (tag : UInt16)
  | unknownResultStatus (tag : UInt16)
  | unknownBoundaryPhase (tag : UInt16)
  | flags
  | sequence
  | coordinate
  | reservedNonzero
  | payloadLimit
  | payloadBounds
  | payloadDigest
  | resultInvariant
  | capabilityInvariant
  deriving BEq, DecidableEq, Repr

namespace FaultAbiError

/-- Canonical error tag string for JSON diagnostics. -/
def asStr : FaultAbiError → String
  | .headerLength => "header_length"
  | .version => "version"
  | .unknownCommandKind _ => "unknown_command_kind"
  | .unknownResultStatus _ => "unknown_result_status"
  | .unknownBoundaryPhase _ => "unknown_boundary_phase"
  | .flags => "flags"
  | .sequence => "sequence"
  | .coordinate => "coordinate"
  | .reservedNonzero => "reserved_nonzero"
  | .payloadLimit => "payload_limit"
  | .payloadBounds => "payload_bounds"
  | .payloadDigest => "payload_digest"
  | .resultInvariant => "result_invariant"
  | .capabilityInvariant => "capability_invariant"

end FaultAbiError

/-! ## Closed wire vocabularies (`x86_64` and `aarch64`) -/

/-- Closed capability scope (`#[repr(u16)]`, `fault_command/vocabulary.rs`). -/
inductive FaultCapabilityScope where
  | all
  | x86_64
  | aarch64
  | virtio
  | device
  | accelerator
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultCapabilityScope

def allScopes : List FaultCapabilityScope :=
  [.all, .x86_64, .aarch64, .virtio, .device, .accelerator]

def toU16 : FaultCapabilityScope → UInt16
  | .all => 1
  | .x86_64 => 2
  | .aarch64 => 3
  | .virtio => 4
  | .device => 5
  | .accelerator => 6

def fromU16 : UInt16 → Except FaultAbiError FaultCapabilityScope
  | 1 => .ok .all
  | 2 => .ok .x86_64
  | 3 => .ok .aarch64
  | 4 => .ok .virtio
  | 5 => .ok .device
  | 6 => .ok .accelerator
  | _ => .error .capabilityInvariant

def asStr : FaultCapabilityScope → String
  | .all => "all"
  | .x86_64 => "x86_64"
  | .aarch64 => "aarch64"
  | .virtio => "virtio"
  | .device => "device"
  | .accelerator => "accelerator"

end FaultCapabilityScope

/-- Closed 23-element command kind registry (`1..3`, `16..35`, `#[repr(u16)]`).
Matches `FaultCommandKind` in `fault_command/vocabulary.rs`. -/
inductive FaultCommandKind where
  | queryCapabilities
  | boundaryProbe
  | queryTargetManifest
  | nodeLifecycle
  | nodeHang
  | cpuService
  | cpuVcpuState
  | cpuRegisterTransform
  | cpuInstructionTransform
  | cpuException
  | interruptDisposition
  | interruptStorm
  | memoryMutation
  | memoryAccessTransform
  | memoryEccEvent
  | memoryRegionState
  | memoryService
  | clockTransform
  | clockSourceState
  | acceleratorLifecycle
  | acceleratorResultTransform
  | acceleratorMemoryEvent
  | acceleratorService
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultCommandKind

/-- All 23 command kinds in exact wire-tag order. -/
def all : List FaultCommandKind :=
  [ .queryCapabilities, .boundaryProbe, .queryTargetManifest,
    .nodeLifecycle, .nodeHang, .cpuService, .cpuVcpuState, .cpuRegisterTransform,
    .cpuInstructionTransform, .cpuException, .interruptDisposition, .interruptStorm,
    .memoryMutation, .memoryAccessTransform, .memoryEccEvent, .memoryRegionState,
    .memoryService, .clockTransform, .clockSourceState, .acceleratorLifecycle,
    .acceleratorResultTransform, .acceleratorMemoryEvent, .acceleratorService ]

/-- Exact `u16` wire tag matching `#[repr(u16)]`. -/
def toU16 : FaultCommandKind → UInt16
  | .queryCapabilities => 1
  | .boundaryProbe => 2
  | .queryTargetManifest => 3
  | .nodeLifecycle => 16
  | .nodeHang => 17
  | .cpuService => 18
  | .cpuVcpuState => 19
  | .cpuRegisterTransform => 20
  | .cpuInstructionTransform => 21
  | .cpuException => 22
  | .interruptDisposition => 23
  | .interruptStorm => 24
  | .memoryMutation => 25
  | .memoryAccessTransform => 26
  | .memoryEccEvent => 27
  | .memoryRegionState => 28
  | .memoryService => 29
  | .clockTransform => 30
  | .clockSourceState => 31
  | .acceleratorLifecycle => 32
  | .acceleratorResultTransform => 33
  | .acceleratorMemoryEvent => 34
  | .acceleratorService => 35

/-- Decodes one exact registered `u16` wire tag. -/
def fromU16 (v : UInt16) : Except FaultAbiError FaultCommandKind :=
  match v with
  | 1 => .ok .queryCapabilities
  | 2 => .ok .boundaryProbe
  | 3 => .ok .queryTargetManifest
  | 16 => .ok .nodeLifecycle
  | 17 => .ok .nodeHang
  | 18 => .ok .cpuService
  | 19 => .ok .cpuVcpuState
  | 20 => .ok .cpuRegisterTransform
  | 21 => .ok .cpuInstructionTransform
  | 22 => .ok .cpuException
  | 23 => .ok .interruptDisposition
  | 24 => .ok .interruptStorm
  | 25 => .ok .memoryMutation
  | 26 => .ok .memoryAccessTransform
  | 27 => .ok .memoryEccEvent
  | 28 => .ok .memoryRegionState
  | 29 => .ok .memoryService
  | 30 => .ok .clockTransform
  | 31 => .ok .clockSourceState
  | 32 => .ok .acceleratorLifecycle
  | 33 => .ok .acceleratorResultTransform
  | 34 => .ok .acceleratorMemoryEvent
  | 35 => .ok .acceleratorService
  | other => .error (.unknownCommandKind other)

/-- Canonical variant name. -/
def asStr : FaultCommandKind → String
  | .queryCapabilities => "query_capabilities"
  | .boundaryProbe => "boundary_probe"
  | .queryTargetManifest => "query_target_manifest"
  | .nodeLifecycle => "node_lifecycle"
  | .nodeHang => "node_hang"
  | .cpuService => "cpu_service"
  | .cpuVcpuState => "cpu_vcpu_state"
  | .cpuRegisterTransform => "cpu_register_transform"
  | .cpuInstructionTransform => "cpu_instruction_transform"
  | .cpuException => "cpu_exception"
  | .interruptDisposition => "interrupt_disposition"
  | .interruptStorm => "interrupt_storm"
  | .memoryMutation => "memory_mutation"
  | .memoryAccessTransform => "memory_access_transform"
  | .memoryEccEvent => "memory_ecc_event"
  | .memoryRegionState => "memory_region_state"
  | .memoryService => "memory_service"
  | .clockTransform => "clock_transform"
  | .clockSourceState => "clock_source_state"
  | .acceleratorLifecycle => "accelerator_lifecycle"
  | .acceleratorResultTransform => "accelerator_result_transform"
  | .acceleratorMemoryEvent => "accelerator_memory_event"
  | .acceleratorService => "accelerator_service"

end FaultCommandKind

/-- Exact 1-to-1 map from the 20 Node `EffectKind`s to `FaultCommandKind` `16..35`. -/
def nodeEffectToCommandKind : EffectKind → Option FaultCommandKind
  | .nodeLifecycle => some .nodeLifecycle
  | .nodeHang => some .nodeHang
  | .cpuService => some .cpuService
  | .cpuVcpuState => some .cpuVcpuState
  | .cpuRegisterTransform => some .cpuRegisterTransform
  | .cpuInstructionTransform => some .cpuInstructionTransform
  | .cpuException => some .cpuException
  | .interruptDisposition => some .interruptDisposition
  | .interruptStorm => some .interruptStorm
  | .memoryMutation => some .memoryMutation
  | .memoryAccessTransform => some .memoryAccessTransform
  | .memoryEccEvent => some .memoryEccEvent
  | .memoryRegionState => some .memoryRegionState
  | .memoryService => some .memoryService
  | .clockTransform => some .clockTransform
  | .clockSourceState => some .clockSourceState
  | .acceleratorLifecycle => some .acceleratorLifecycle
  | .acceleratorResultTransform => some .acceleratorResultTransform
  | .acceleratorMemoryEvent => some .acceleratorMemoryEvent
  | .acceleratorService => some .acceleratorService
  | _ => none

/-- Exact inverse map from `FaultCommandKind` `16..35` back to Node `EffectKind`s. -/
def commandKindToNodeEffect : FaultCommandKind → Option EffectKind
  | .queryCapabilities | .boundaryProbe | .queryTargetManifest => none
  | .nodeLifecycle => some .nodeLifecycle
  | .nodeHang => some .nodeHang
  | .cpuService => some .cpuService
  | .cpuVcpuState => some .cpuVcpuState
  | .cpuRegisterTransform => some .cpuRegisterTransform
  | .cpuInstructionTransform => some .cpuInstructionTransform
  | .cpuException => some .cpuException
  | .interruptDisposition => some .interruptDisposition
  | .interruptStorm => some .interruptStorm
  | .memoryMutation => some .memoryMutation
  | .memoryAccessTransform => some .memoryAccessTransform
  | .memoryEccEvent => some .memoryEccEvent
  | .memoryRegionState => some .memoryRegionState
  | .memoryService => some .memoryService
  | .clockTransform => some .clockTransform
  | .clockSourceState => some .clockSourceState
  | .acceleratorLifecycle => some .acceleratorLifecycle
  | .acceleratorResultTransform => some .acceleratorResultTransform
  | .acceleratorMemoryEvent => some .acceleratorMemoryEvent
  | .acceleratorService => some .acceleratorService

/-- Closed 7-element QEMU safe-boundary phase (`#[repr(u16)]`, `1..7`).
Matches `FaultBoundaryPhase` in `fault_command/vocabulary.rs`. -/
inductive FaultBoundaryPhase where
  | nodeBoundary
  | beforeInstruction
  | afterInstruction
  | beforeMemoryAccess
  | afterMemoryAccess
  | interrupt
  | device
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultBoundaryPhase

def all : List FaultBoundaryPhase :=
  [ .nodeBoundary, .beforeInstruction, .afterInstruction,
    .beforeMemoryAccess, .afterMemoryAccess, .interrupt, .device ]

def toU16 : FaultBoundaryPhase → UInt16
  | .nodeBoundary => 1
  | .beforeInstruction => 2
  | .afterInstruction => 3
  | .beforeMemoryAccess => 4
  | .afterMemoryAccess => 5
  | .interrupt => 6
  | .device => 7

def fromU16 (v : UInt16) : Except FaultAbiError FaultBoundaryPhase :=
  match v with
  | 1 => .ok .nodeBoundary
  | 2 => .ok .beforeInstruction
  | 3 => .ok .afterInstruction
  | 4 => .ok .beforeMemoryAccess
  | 5 => .ok .afterMemoryAccess
  | 6 => .ok .interrupt
  | 7 => .ok .device
  | other => .error (.unknownBoundaryPhase other)

/-- Phase bit in `FaultCapabilityRowV1.phase_mask` (`1 << (tag - 1)`). -/
def bit (p : FaultBoundaryPhase) : UInt32 :=
  (1 : UInt32) <<< (p.toU16.toUInt32 - 1)

def asStr : FaultBoundaryPhase → String
  | .nodeBoundary => "node_boundary"
  | .beforeInstruction => "before_instruction"
  | .afterInstruction => "after_instruction"
  | .beforeMemoryAccess => "before_memory_access"
  | .afterMemoryAccess => "after_memory_access"
  | .interrupt => "interrupt"
  | .device => "device"

end FaultBoundaryPhase

/-- Closed 14-element canonical result status (`#[repr(u16)]`, `1..14`).
Matches `FaultResultStatus` in `fault_command/vocabulary.rs`. -/
inductive FaultResultStatus where
  | applied
  | notApplicable
  | preconditionMismatch
  | invalidTarget
  | invalidPhase
  | unsupportedCapability
  | pastBoundary
  | resourceLimit
  | guestRejected
  | internalError
  | malformedCommand
  | duplicateSequence
  | authenticationFailed
  | prepared
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultResultStatus

def all : List FaultResultStatus :=
  [ .applied, .notApplicable, .preconditionMismatch, .invalidTarget,
    .invalidPhase, .unsupportedCapability, .pastBoundary, .resourceLimit,
    .guestRejected, .internalError, .malformedCommand, .duplicateSequence,
    .authenticationFailed, .prepared ]

def toU16 : FaultResultStatus → UInt16
  | .applied => 1
  | .notApplicable => 2
  | .preconditionMismatch => 3
  | .invalidTarget => 4
  | .invalidPhase => 5
  | .unsupportedCapability => 6
  | .pastBoundary => 7
  | .resourceLimit => 8
  | .guestRejected => 9
  | .internalError => 10
  | .malformedCommand => 11
  | .duplicateSequence => 12
  | .authenticationFailed => 13
  | .prepared => 14

def fromU16 (v : UInt16) : Except FaultAbiError FaultResultStatus :=
  match v with
  | 1 => .ok .applied
  | 2 => .ok .notApplicable
  | 3 => .ok .preconditionMismatch
  | 4 => .ok .invalidTarget
  | 5 => .ok .invalidPhase
  | 6 => .ok .unsupportedCapability
  | 7 => .ok .pastBoundary
  | 8 => .ok .resourceLimit
  | 9 => .ok .guestRejected
  | 10 => .ok .internalError
  | 11 => .ok .malformedCommand
  | 12 => .ok .duplicateSequence
  | 13 => .ok .authenticationFailed
  | 14 => .ok .prepared
  | other => .error (.unknownResultStatus other)

def asStr : FaultResultStatus → String
  | .applied => "applied"
  | .notApplicable => "not_applicable"
  | .preconditionMismatch => "precondition_mismatch"
  | .invalidTarget => "invalid_target"
  | .invalidPhase => "invalid_phase"
  | .unsupportedCapability => "unsupported_capability"
  | .pastBoundary => "past_boundary"
  | .resourceLimit => "resource_limit"
  | .guestRejected => "guest_rejected"
  | .internalError => "internal_error"
  | .malformedCommand => "malformed_command"
  | .duplicateSequence => "duplicate_sequence"
  | .authenticationFailed => "authentication_failed"
  | .prepared => "prepared"

end FaultResultStatus

/-- Closed target-manifest family (`#[repr(u16)]`, `1..6`). -/
inductive FaultTargetManifestKind where
  | register | interrupt | hardwareError | clock | accelerator | system
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultTargetManifestKind

def all : List FaultTargetManifestKind :=
  [.register, .interrupt, .hardwareError, .clock, .accelerator, .system]

def toU16 : FaultTargetManifestKind → UInt16
  | .register => 1 | .interrupt => 2 | .hardwareError => 3
  | .clock => 4 | .accelerator => 5 | .system => 6

def fromU16 : UInt16 → Except FaultAbiError FaultTargetManifestKind
  | 1 => .ok .register | 2 => .ok .interrupt | 3 => .ok .hardwareError
  | 4 => .ok .clock | 5 => .ok .accelerator | 6 => .ok .system
  | _ => .error .capabilityInvariant

def asStr : FaultTargetManifestKind → String
  | .register => "register" | .interrupt => "interrupt"
  | .hardwareError => "hardware_error" | .clock => "clock"
  | .accelerator => "accelerator" | .system => "system"

end FaultTargetManifestKind

/-- Closed 10-element register group covering both `x86_64` and `aarch64`
(`#[repr(u16)]`, `1..10`, `fault_target_manifest/register.rs`). -/
inductive FaultRegisterGroupV1 where
  | generalPurpose
  | controlFlow
  | flags
  | segment
  | control
  | system
  | debug
  | floatingPoint
  | vector
  | error
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultRegisterGroupV1

def all : List FaultRegisterGroupV1 :=
  [ .generalPurpose, .controlFlow, .flags, .segment, .control,
    .system, .debug, .floatingPoint, .vector, .error ]

def toU16 : FaultRegisterGroupV1 → UInt16
  | .generalPurpose => 1 | .controlFlow => 2 | .flags => 3 | .segment => 4
  | .control => 5 | .system => 6 | .debug => 7 | .floatingPoint => 8
  | .vector => 9 | .error => 10

def fromU16 : UInt16 → Except FaultAbiError FaultRegisterGroupV1
  | 1 => .ok .generalPurpose | 2 => .ok .controlFlow | 3 => .ok .flags
  | 4 => .ok .segment | 5 => .ok .control | 6 => .ok .system | 7 => .ok .debug
  | 8 => .ok .floatingPoint | 9 => .ok .vector | 10 => .ok .error
  | _ => .error .capabilityInvariant

def asStr : FaultRegisterGroupV1 → String
  | .generalPurpose => "general_purpose" | .controlFlow => "control_flow"
  | .flags => "flags" | .segment => "segment" | .control => "control"
  | .system => "system" | .debug => "debug" | .floatingPoint => "floating_point"
  | .vector => "vector" | .error => "error"

end FaultRegisterGroupV1

/-- Closed register mutation kind (`#[repr(u32)]`, `1..3`, `fault_register_evidence.rs`). -/
inductive FaultRegisterMutationKindV1 where
  | bitFlip | stuck | replace
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultRegisterMutationKindV1

def all : List FaultRegisterMutationKindV1 := [.bitFlip, .stuck, .replace]

def toU32 : FaultRegisterMutationKindV1 → UInt32
  | .bitFlip => 1 | .stuck => 2 | .replace => 3

def fromU32 : UInt32 → Except FaultAbiError FaultRegisterMutationKindV1
  | 1 => .ok .bitFlip | 2 => .ok .stuck | 3 => .ok .replace
  | _ => .error .capabilityInvariant

def asStr : FaultRegisterMutationKindV1 → String
  | .bitFlip => "bit_flip" | .stuck => "stuck" | .replace => "replace"

end FaultRegisterMutationKindV1

/-- Closed instruction mutation kind (`#[repr(u32)]`, `1..3`, `fault_instruction_evidence.rs`). -/
inductive FaultInstructionMutationKindV1 where
  | resultCorrupt | skip | replay
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultInstructionMutationKindV1

def all : List FaultInstructionMutationKindV1 := [.resultCorrupt, .skip, .replay]

def toU32 : FaultInstructionMutationKindV1 → UInt32
  | .resultCorrupt => 1 | .skip => 2 | .replay => 3

def fromU32 : UInt32 → Except FaultAbiError FaultInstructionMutationKindV1
  | 1 => .ok .resultCorrupt | 2 => .ok .skip | 3 => .ok .replay
  | _ => .error .capabilityInvariant

def asStr : FaultInstructionMutationKindV1 → String
  | .resultCorrupt => "result_corrupt" | .skip => "skip" | .replay => "replay"

end FaultInstructionMutationKindV1

/-- Closed instruction evidence outcome (`#[repr(u32)]`, `1, 2, 4`). -/
inductive FaultInstructionEvidenceOutcomeV1 where
  | applied | suppressed | error
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultInstructionEvidenceOutcomeV1

def all : List FaultInstructionEvidenceOutcomeV1 := [.applied, .suppressed, .error]

def toU32 : FaultInstructionEvidenceOutcomeV1 → UInt32
  | .applied => 1 | .suppressed => 2 | .error => 4

def fromU32 : UInt32 → Except FaultAbiError FaultInstructionEvidenceOutcomeV1
  | 1 => .ok .applied | 2 => .ok .suppressed | 4 => .ok .error
  | _ => .error .capabilityInvariant

def asStr : FaultInstructionEvidenceOutcomeV1 → String
  | .applied => "applied" | .suppressed => "suppressed" | .error => "error"

end FaultInstructionEvidenceOutcomeV1

/-- Closed x86 port-I/O direction (`#[repr(u8)]`, `0, 1`, `fault_instruction_evidence/port_io.rs`). -/
inductive FaultInstructionPortIoDirectionV1 where
  | read | write
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultInstructionPortIoDirectionV1

def all : List FaultInstructionPortIoDirectionV1 := [.read, .write]

def toU8 : FaultInstructionPortIoDirectionV1 → UInt8
  | .read => 0 | .write => 1

def fromU8 : UInt8 → Except FaultAbiError FaultInstructionPortIoDirectionV1
  | 0 => .ok .read | 1 => .ok .write
  | _ => .error .capabilityInvariant

def asStr : FaultInstructionPortIoDirectionV1 → String
  | .read => "read" | .write => "write"

end FaultInstructionPortIoDirectionV1

/-- Closed hardware-error record family (`#[repr(u16)]`, `1..3`, `fault_target_manifest/hardware.rs`). -/
inductive FaultHardwareErrorRecordKindV1 where
  | x86MachineCheck | aarch64Ras | memoryEcc
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultHardwareErrorRecordKindV1

def all : List FaultHardwareErrorRecordKindV1 := [.x86MachineCheck, .aarch64Ras, .memoryEcc]

def toU16 : FaultHardwareErrorRecordKindV1 → UInt16
  | .x86MachineCheck => 1 | .aarch64Ras => 2 | .memoryEcc => 3

def fromU16 : UInt16 → Except FaultAbiError FaultHardwareErrorRecordKindV1
  | 1 => .ok .x86MachineCheck | 2 => .ok .aarch64Ras | 3 => .ok .memoryEcc
  | _ => .error .capabilityInvariant

def asStr : FaultHardwareErrorRecordKindV1 → String
  | .x86MachineCheck => "x86_machine_check"
  | .aarch64Ras => "aarch64_ras"
  | .memoryEcc => "memory_ecc"

end FaultHardwareErrorRecordKindV1

/-- Closed hardware-error severity/delivery class (`#[repr(u16)]`, `1..5`). -/
inductive FaultHardwareErrorClassV1 where
  | corrected | recoverable | fatal | synchronous | asynchronous
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultHardwareErrorClassV1

def all : List FaultHardwareErrorClassV1 :=
  [.corrected, .recoverable, .fatal, .synchronous, .asynchronous]

def toU16 : FaultHardwareErrorClassV1 → UInt16
  | .corrected => 1 | .recoverable => 2 | .fatal => 3
  | .synchronous => 4 | .asynchronous => 5

def fromU16 : UInt16 → Except FaultAbiError FaultHardwareErrorClassV1
  | 1 => .ok .corrected | 2 => .ok .recoverable | 3 => .ok .fatal
  | 4 => .ok .synchronous | 5 => .ok .asynchronous
  | _ => .error .capabilityInvariant

def asStr : FaultHardwareErrorClassV1 → String
  | .corrected => "corrected" | .recoverable => "recoverable"
  | .fatal => "fatal" | .synchronous => "synchronous" | .asynchronous => "asynchronous"

end FaultHardwareErrorClassV1

/-- Closed hardware-error publication mechanism (`#[repr(u16)]`, `1..3`). -/
inductive FaultHardwareErrorMechanismV1 where
  | x86Mca | acpiGhes | aarch64Ras
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultHardwareErrorMechanismV1

def all : List FaultHardwareErrorMechanismV1 := [.x86Mca, .acpiGhes, .aarch64Ras]

def toU16 : FaultHardwareErrorMechanismV1 → UInt16
  | .x86Mca => 1 | .acpiGhes => 2 | .aarch64Ras => 3

def fromU16 : UInt16 → Except FaultAbiError FaultHardwareErrorMechanismV1
  | 1 => .ok .x86Mca | 2 => .ok .acpiGhes | 3 => .ok .aarch64Ras
  | _ => .error .capabilityInvariant

def asStr : FaultHardwareErrorMechanismV1 → String
  | .x86Mca => "x86_mca" | .acpiGhes => "acpi_ghes" | .aarch64Ras => "aarch64_ras"

/-- Architecture owning this delivery mechanism (`x86_64` vs `aarch64`). -/
def architecture : FaultHardwareErrorMechanismV1 → FaultCapabilityScope
  | .x86Mca => .x86_64
  | .acpiGhes | .aarch64Ras => .aarch64

end FaultHardwareErrorMechanismV1

/-- Closed 13-element interrupt family covering both `x86_64` (`1..8`) and
`aarch64` (`9..13`) (`fault_target_manifest.rs`). -/
inductive FaultInterruptFamilyV1 where
  | x86LocalApicFixed
  | x86Ipi
  | x86IoApic
  | x86Pic
  | x86Msi
  | x86MsiX
  | x86Nmi
  | x86Timer
  | armGicSgi
  | armGicPpi
  | armGicSpi
  | armGicLpi
  | armTimer
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultInterruptFamilyV1

def all : List FaultInterruptFamilyV1 :=
  [ .x86LocalApicFixed, .x86Ipi, .x86IoApic, .x86Pic, .x86Msi, .x86MsiX,
    .x86Nmi, .x86Timer, .armGicSgi, .armGicPpi, .armGicSpi, .armGicLpi, .armTimer ]

def toU16 : FaultInterruptFamilyV1 → UInt16
  | .x86LocalApicFixed => 1 | .x86Ipi => 2 | .x86IoApic => 3 | .x86Pic => 4
  | .x86Msi => 5 | .x86MsiX => 6 | .x86Nmi => 7 | .x86Timer => 8
  | .armGicSgi => 9 | .armGicPpi => 10 | .armGicSpi => 11 | .armGicLpi => 12
  | .armTimer => 13

def fromU16 : UInt16 → Except FaultAbiError FaultInterruptFamilyV1
  | 1 => .ok .x86LocalApicFixed | 2 => .ok .x86Ipi | 3 => .ok .x86IoApic
  | 4 => .ok .x86Pic | 5 => .ok .x86Msi | 6 => .ok .x86MsiX | 7 => .ok .x86Nmi
  | 8 => .ok .x86Timer | 9 => .ok .armGicSgi | 10 => .ok .armGicPpi
  | 11 => .ok .armGicSpi | 12 => .ok .armGicLpi | 13 => .ok .armTimer
  | _ => .error .capabilityInvariant

def asStr : FaultInterruptFamilyV1 → String
  | .x86LocalApicFixed => "x86_local_apic_fixed" | .x86Ipi => "x86_ipi"
  | .x86IoApic => "x86_io_apic" | .x86Pic => "x86_pic" | .x86Msi => "x86_msi"
  | .x86MsiX => "x86_msi_x" | .x86Nmi => "x86_nmi" | .x86Timer => "x86_timer"
  | .armGicSgi => "arm_gic_sgi" | .armGicPpi => "arm_gic_ppi"
  | .armGicSpi => "arm_gic_spi" | .armGicLpi => "arm_gic_lpi" | .armTimer => "arm_timer"

def architecture : FaultInterruptFamilyV1 → FaultCapabilityScope
  | .x86LocalApicFixed | .x86Ipi | .x86IoApic | .x86Pic
  | .x86Msi | .x86MsiX | .x86Nmi | .x86Timer => .x86_64
  | .armGicSgi | .armGicPpi | .armGicSpi | .armGicLpi | .armTimer => .aarch64

def vectorValid (fam : FaultInterruptFamilyV1) (vec : UInt32) : Bool :=
  match fam with
  | .x86Nmi => vec == 2
  | .x86Pic => vec <= 255
  | .x86LocalApicFixed | .x86Ipi | .x86IoApic | .x86Msi | .x86MsiX | .x86Timer =>
    16 <= vec && vec <= 255
  | .armGicSgi => vec <= 15
  | .armGicPpi | .armTimer => 16 <= vec && vec <= 31
  | .armGicSpi => 32 <= vec && vec <= 1_019
  | .armGicLpi => 8_192 <= vec && vec <= 16_777_215

end FaultInterruptFamilyV1

/-- Interrupt electrical trigger mode (`#[repr(u16)]`, `1..2`). -/
inductive FaultInterruptTriggerV1 where | edge | level
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultInterruptTriggerV1
def toU16 : FaultInterruptTriggerV1 → UInt16 | .edge => 1 | .level => 2
def fromU16 : UInt16 → Except FaultAbiError FaultInterruptTriggerV1
  | 1 => .ok .edge | 2 => .ok .level | _ => .error .capabilityInvariant
end FaultInterruptTriggerV1

/-- Interrupt active polarity (`#[repr(u16)]`, `1..2`). -/
inductive FaultInterruptPolarityV1 where | activeHigh | activeLow
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultInterruptPolarityV1
def toU16 : FaultInterruptPolarityV1 → UInt16 | .activeHigh => 1 | .activeLow => 2
def fromU16 : UInt16 → Except FaultAbiError FaultInterruptPolarityV1
  | 1 => .ok .activeHigh | 2 => .ok .activeLow | _ => .error .capabilityInvariant
end FaultInterruptPolarityV1

/-- Controller transition for dropped interrupt delivery (`#[repr(u16)]`, `1..2`). -/
inductive FaultInterruptDeliveryDropV1 where | consumeEdge | rependAssertedLevel
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultInterruptDeliveryDropV1
def toU16 : FaultInterruptDeliveryDropV1 → UInt16 | .consumeEdge => 1 | .rependAssertedLevel => 2
def fromU16 : UInt16 → Except FaultAbiError FaultInterruptDeliveryDropV1
  | 1 => .ok .consumeEdge | 2 => .ok .rependAssertedLevel | _ => .error .capabilityInvariant
end FaultInterruptDeliveryDropV1

/-! ## Exact little-endian byte codec primitives -/

def u16LE (v : UInt16) : ByteArray :=
  ByteArray.mk #[(v &&& 0xFF).toUInt8, ((v >>> 8) &&& 0xFF).toUInt8]

def u32LE (v : UInt32) : ByteArray :=
  ByteArray.mk #[
    (v &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8
  ]

def u64LE (v : UInt64) : ByteArray :=
  ByteArray.mk #[
    (v &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 32) &&& 0xFF).toUInt8,
    ((v >>> 40) &&& 0xFF).toUInt8,
    ((v >>> 48) &&& 0xFF).toUInt8,
    ((v >>> 56) &&& 0xFF).toUInt8
  ]

/-- Normalizes any `ByteArray` to exact length `n` (zero-padding or truncating). -/
def fixedBytes (n : Nat) (bs : ByteArray) : ByteArray :=
  ByteArray.mk (Array.ofFn (n := n) fun ⟨i, _⟩ => byteAt bs i)

/-- Zero byte array of exact length `n`. -/
def zeroBytes (n : Nat) : ByteArray :=
  ByteArray.mk (Array.replicate n (0 : UInt8))

def readU16LE (bs : ByteArray) (off : Nat) : UInt16 :=
  (byteAt bs off).toUInt16 ||| ((byteAt bs (off + 1)).toUInt16 <<< 8)

def readU32LE (bs : ByteArray) (off : Nat) : UInt32 :=
  (byteAt bs off).toUInt32
    ||| ((byteAt bs (off + 1)).toUInt32 <<< 8)
    ||| ((byteAt bs (off + 2)).toUInt32 <<< 16)
    ||| ((byteAt bs (off + 3)).toUInt32 <<< 24)

def readU64LE (bs : ByteArray) (off : Nat) : UInt64 :=
  (byteAt bs off).toUInt64
    ||| ((byteAt bs (off + 1)).toUInt64 <<< 8)
    ||| ((byteAt bs (off + 2)).toUInt64 <<< 16)
    ||| ((byteAt bs (off + 3)).toUInt64 <<< 24)
    ||| ((byteAt bs (off + 4)).toUInt64 <<< 32)
    ||| ((byteAt bs (off + 5)).toUInt64 <<< 40)
    ||| ((byteAt bs (off + 6)).toUInt64 <<< 48)
    ||| ((byteAt bs (off + 7)).toUInt64 <<< 56)

def readFixed (bs : ByteArray) (off n : Nat) : ByteArray :=
  ByteArray.mk (Array.ofFn (n := n) fun ⟨i, _⟩ => byteAt bs (off + i))

def allZeroRange (bs : ByteArray) (off n : Nat) : Bool :=
  (List.range n).all fun i => byteAt bs (off + i) == 0

/-- Bounds-checked payload region slice matching `fault_command/transport.rs::payload_slice`. -/
def payloadSlice (region : ByteArray) (offset : UInt64) (length : UInt32) :
    Except FaultAbiError ByteArray :=
  let start := offset.toNat
  let len := length.toNat
  if start + len <= region.size then
    .ok (region.extract start (start + len))
  else
    .error .payloadBounds

/-! ## Protocol identity helpers -/

/-- Computes `fault_object_id_hash_v1(name)` matching `fault_target_manifest.rs`. -/
def faultObjectIdHashV1 (name : String) : MaterialHash :=
  contentHashFromCanonicalMaterial "crucible.fault-object.v1" name.toUTF8

/-- Computes `fault_register_cpu_model_digest_v1(architecture, cpu_model)` matching
`fault_register_evidence.rs`. -/
def faultRegisterCpuModelDigestV1 (arch : FaultCapabilityScope) (cpuModel : String) :
    Blake3Digest :=
  let preimage :=
    "crucible.qemu-realized-cpu-model.v1".toUTF8
      ++ ByteArray.mk #[0]
      ++ u16LE arch.toU16
      ++ cpuModel.toUTF8
  Crucible.Crypto.Blake3.hash preimage

/-! ## 216-byte `FaultCommandHeaderV1` and 256-byte `FaultCommandSlotV1` -/

/-- Decoded command envelope matching `FaultCommandHeaderV1` (exact 216 bytes). -/
structure FaultCommandHeaderV1 where
  abiMajor : UInt16 := FAULT_COMMAND_ABI_MAJOR
  abiMinor : UInt16 := FAULT_COMMAND_ABI_MINOR
  commandKind : FaultCommandKind
  commandFlags : UInt16 := FAULT_COMMAND_FLAG_NONE
  phase : FaultBoundaryPhase
  semanticVersion : UInt32 := FAULT_COMMAND_SEMANTIC_VERSION
  commandSequence : UInt64
  targetNodeHash : ByteArray := zeroBytes 32
  targetIcount : UInt64 := 0
  authorizationCeilingIcount : UInt64 := 0
  bindingHash : ByteArray := zeroBytes 32
  opportunityHash : ByteArray := zeroBytes 32
  expectedPreconditionHash : ByteArray := zeroBytes 32
  payloadHash : ByteArray := (Crucible.Crypto.Blake3.hash ByteArray.empty).bytes
  payloadOffset : UInt64 := 0
  payloadLength : UInt32 := 0
  deriving BEq, DecidableEq

namespace FaultCommandHeaderV1

/-- Validates version, flags, sequence, coordinate, and payload bounds matching
`FaultCommandHeaderV1::validate`. -/
def validate (h : FaultCommandHeaderV1) : Except FaultAbiError Unit :=
  if h.abiMajor != FAULT_COMMAND_ABI_MAJOR ||
      h.abiMinor != FAULT_COMMAND_ABI_MINOR ||
      h.semanticVersion != FAULT_COMMAND_SEMANTIC_VERSION then
    .error .version
  else if (h.commandFlags &&& (~~~FAULT_COMMAND_FLAGS_V1_MASK)) != 0 then
    .error .flags
  else if h.commandSequence == 0 then
    .error .sequence
  else if h.targetIcount > h.authorizationCeilingIcount then
    .error .coordinate
  else if h.payloadLength > HARD_FAULT_PAYLOAD_BYTES then
    .error .payloadLimit
  else if h.payloadLength == 0 && h.payloadOffset != 0 then
    .error .payloadBounds
  else
    .ok ()

/-- Structural well-formedness predicate for roundtrip theorems. -/
def WellFormed (h : FaultCommandHeaderV1) : Prop :=
  h.validate = .ok () ∧
  h.targetNodeHash.size = 32 ∧
  h.bindingHash.size = 32 ∧
  h.opportunityHash.size = 32 ∧
  h.expectedPreconditionHash.size = 32 ∧
  h.payloadHash.size = 32

/-- Encodes `FaultCommandHeaderV1` into an exact 216-byte little-endian array. -/
def encode (h : FaultCommandHeaderV1) : ByteArray :=
  u16LE h.abiMajor
    ++ u16LE h.abiMinor
    ++ u16LE h.commandKind.toU16
    ++ u16LE h.commandFlags
    ++ u16LE h.phase.toU16
    ++ u16LE 0
    ++ u32LE h.semanticVersion
    ++ u64LE h.commandSequence
    ++ fixedBytes 32 h.targetNodeHash
    ++ u64LE h.targetIcount
    ++ u64LE h.authorizationCeilingIcount
    ++ fixedBytes 32 h.bindingHash
    ++ fixedBytes 32 h.opportunityHash
    ++ fixedBytes 32 h.expectedPreconditionHash
    ++ fixedBytes 32 h.payloadHash
    ++ u64LE h.payloadOffset
    ++ u32LE h.payloadLength
    ++ u32LE 0

/-- Authenticates `payload` against `h.payloadHash` using BLAKE3. -/
def authenticatePayload (h : FaultCommandHeaderV1) (payload : ByteArray) :
    Except FaultAbiError Unit :=
  if (Crucible.Crypto.Blake3.hash payload).bytes = h.payloadHash then
    .ok ()
  else
    .error .payloadDigest

/-- Decodes and validates a 216-byte `FaultCommandHeaderV1` matching
`FaultCommandHeaderV1::decode_header`. -/
def decodeHeader (bytes : ByteArray) : Except FaultAbiError FaultCommandHeaderV1 := do
  if bytes.size != FAULT_COMMAND_HEADER_V1_BYTES then
    throw .headerLength
  let abiMajor := readU16LE bytes 0
  let abiMinor := readU16LE bytes 2
  let commandKind ← FaultCommandKind.fromU16 (readU16LE bytes 4)
  let commandFlags := readU16LE bytes 6
  let phase ← FaultBoundaryPhase.fromU16 (readU16LE bytes 8)
  if readU16LE bytes 10 != 0 then
    throw .reservedNonzero
  let semanticVersion := readU32LE bytes 12
  let commandSequence := readU64LE bytes 16
  let targetNodeHash := readFixed bytes 24 32
  let targetIcount := readU64LE bytes 56
  let authorizationCeilingIcount := readU64LE bytes 64
  let bindingHash := readFixed bytes 72 32
  let opportunityHash := readFixed bytes 104 32
  let expectedPreconditionHash := readFixed bytes 136 32
  let payloadHash := readFixed bytes 168 32
  let payloadOffset := readU64LE bytes 200
  let payloadLength := readU32LE bytes 208
  if readU32LE bytes 212 != 0 then
    throw .reservedNonzero
  let value : FaultCommandHeaderV1 :=
    { abiMajor, abiMinor, commandKind, commandFlags, phase, semanticVersion,
      commandSequence, targetNodeHash, targetIcount, authorizationCeilingIcount,
      bindingHash, opportunityHash, expectedPreconditionHash, payloadHash,
      payloadOffset, payloadLength }
  value.validate
  return value

/-- Decodes header, slices payload out of `payloadRegion`, and authenticates its
BLAKE3 digest (`FaultCommandHeaderV1::decode`). -/
def decode (bytes payloadRegion : ByteArray) :
    Except FaultAbiError (FaultCommandHeaderV1 × ByteArray) := do
  let hdr ← decodeHeader bytes
  let payload ← payloadSlice payloadRegion hdr.payloadOffset hdr.payloadLength
  hdr.authenticatePayload payload
  return (hdr, payload)

end FaultCommandHeaderV1

/-- Transport command slot matching `FaultCommandSlotV1` (exact 256 bytes). -/
structure FaultCommandSlotV1 where
  reservationStart : UInt64 := 0
  payloadStart : UInt64 := 0
  reservationEnd : UInt64 := 0
  header : ByteArray := zeroBytes FAULT_COMMAND_HEADER_V1_BYTES
  deriving BEq, DecidableEq

namespace FaultCommandSlotV1

/-- Encodes `FaultCommandSlotV1` into an exact 256-byte little-endian array. -/
def encode (s : FaultCommandSlotV1) : ByteArray :=
  u64LE s.reservationStart
    ++ u64LE s.payloadStart
    ++ u64LE s.reservationEnd
    ++ fixedBytes FAULT_COMMAND_HEADER_V1_BYTES s.header
    ++ zeroBytes 16

/-- Decodes a 256-byte `FaultCommandSlotV1`, checking length and zero reserved tail. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultCommandSlotV1 := do
  if bytes.size != FAULT_COMMAND_SLOT_V1_BYTES then
    throw .headerLength
  if !allZeroRange bytes 240 16 then
    throw .reservedNonzero
  return {
    reservationStart := readU64LE bytes 0
    payloadStart := readU64LE bytes 8
    reservationEnd := readU64LE bytes 16
    header := readFixed bytes 24 FAULT_COMMAND_HEADER_V1_BYTES
  }

end FaultCommandSlotV1

/-! ## 196-byte `FaultResultHeaderV2` and 256-byte `FaultResultSlotV2` -/

/-- Decoded result envelope matching `FaultResultHeaderV2` (exact 196 bytes). -/
structure FaultResultHeaderV2 where
  abiMajor : UInt16 := FAULT_COMMAND_ABI_MAJOR
  abiMinor : UInt16 := FAULT_COMMAND_ABI_MINOR
  commandKind : UInt16
  status : FaultResultStatus
  semanticVersion : UInt32 := FAULT_COMMAND_SEMANTIC_VERSION
  commandSequence : UInt64
  observedIcount : UInt64 := 0
  appliedIcount : UInt64 := 0
  emittedTick : UInt64 := 0
  capabilityVersion : UInt32 := 1
  phase : FaultBoundaryPhase
  beforeHash : ByteArray := zeroBytes 32
  afterHash : ByteArray := zeroBytes 32
  evidenceHash : ByteArray := zeroBytes 32
  resultPayloadHash : ByteArray := (Crucible.Crypto.Blake3.hash ByteArray.empty).bytes
  resultOffset : UInt64 := 0
  resultLength : UInt32 := 0
  deriving BEq, DecidableEq

namespace FaultResultHeaderV2

/-- Validates result invariants matching `FaultResultHeaderV2::decode_header`. -/
def validate (r : FaultResultHeaderV2) : Except FaultAbiError Unit := do
  if r.abiMajor != FAULT_COMMAND_ABI_MAJOR ||
      r.abiMinor != FAULT_COMMAND_ABI_MINOR ||
      r.semanticVersion != FAULT_COMMAND_SEMANTIC_VERSION then
    throw .version
  if r.commandSequence == 0 || r.capabilityVersion == 0 then
    throw .sequence
  if r.resultLength > HARD_FAULT_PAYLOAD_BYTES then
    throw .payloadLimit
  if r.resultLength == 0 && r.resultOffset != 0 then
    throw .payloadBounds
  if r.status != .applied && (r.appliedIcount != 0 || r.afterHash ≠ r.beforeHash) then
    throw .resultInvariant
  if r.status == .applied then
    let _ ← FaultCommandKind.fromU16 r.commandKind
    pure ()
  return ()

/-- Structural well-formedness predicate for roundtrip theorems. -/
def WellFormed (r : FaultResultHeaderV2) : Prop :=
  r.validate = .ok () ∧
  r.beforeHash.size = 32 ∧
  r.afterHash.size = 32 ∧
  r.evidenceHash.size = 32 ∧
  r.resultPayloadHash.size = 32

/-- Encodes `FaultResultHeaderV2` into an exact 196-byte little-endian array. -/
def encode (r : FaultResultHeaderV2) : ByteArray :=
  u16LE r.abiMajor
    ++ u16LE r.abiMinor
    ++ u16LE r.commandKind
    ++ u16LE r.status.toU16
    ++ u32LE r.semanticVersion
    ++ u64LE r.commandSequence
    ++ u64LE r.observedIcount
    ++ u64LE r.appliedIcount
    ++ u64LE r.emittedTick
    ++ u32LE r.capabilityVersion
    ++ u16LE r.phase.toU16
    ++ u16LE 0
    ++ fixedBytes 32 r.beforeHash
    ++ fixedBytes 32 r.afterHash
    ++ fixedBytes 32 r.evidenceHash
    ++ fixedBytes 32 r.resultPayloadHash
    ++ u64LE r.resultOffset
    ++ u32LE r.resultLength
    ++ u32LE 0

/-- Authenticates `payload` against `r.resultPayloadHash` using BLAKE3. -/
def authenticatePayload (r : FaultResultHeaderV2) (payload : ByteArray) :
    Except FaultAbiError Unit :=
  if (Crucible.Crypto.Blake3.hash payload).bytes == r.resultPayloadHash then
    .ok ()
  else
    .error .payloadDigest

/-- Decodes and validates a 196-byte `FaultResultHeaderV2`. -/
def decodeHeader (bytes : ByteArray) : Except FaultAbiError FaultResultHeaderV2 := do
  if bytes.size != FAULT_RESULT_HEADER_V2_BYTES then
    throw .headerLength
  let abiMajor := readU16LE bytes 0
  let abiMinor := readU16LE bytes 2
  let commandKind := readU16LE bytes 4
  let status ← FaultResultStatus.fromU16 (readU16LE bytes 6)
  let semanticVersion := readU32LE bytes 8
  let commandSequence := readU64LE bytes 12
  let observedIcount := readU64LE bytes 20
  let appliedIcount := readU64LE bytes 28
  let emittedTick := readU64LE bytes 36
  let capabilityVersion := readU32LE bytes 44
  let phase ← FaultBoundaryPhase.fromU16 (readU16LE bytes 48)
  if readU16LE bytes 50 != 0 then
    throw .reservedNonzero
  let beforeHash := readFixed bytes 52 32
  let afterHash := readFixed bytes 84 32
  let evidenceHash := readFixed bytes 116 32
  let resultPayloadHash := readFixed bytes 148 32
  let resultOffset := readU64LE bytes 180
  let resultLength := readU32LE bytes 188
  if readU32LE bytes 192 != 0 then
    throw .reservedNonzero
  let value : FaultResultHeaderV2 :=
    { abiMajor, abiMinor, commandKind, status, semanticVersion, commandSequence,
      observedIcount, appliedIcount, emittedTick, capabilityVersion, phase,
      beforeHash, afterHash, evidenceHash, resultPayloadHash, resultOffset,
      resultLength }
  value.validate
  return value

/-- Decodes header, slices result payload out of `payloadRegion`, and
authenticates its BLAKE3 digest (`FaultResultHeaderV2::decode`). -/
def decode (bytes payloadRegion : ByteArray) :
    Except FaultAbiError (FaultResultHeaderV2 × ByteArray) := do
  let hdr ← decodeHeader bytes
  let payload ← payloadSlice payloadRegion hdr.resultOffset hdr.resultLength
  hdr.authenticatePayload payload
  return (hdr, payload)

end FaultResultHeaderV2

/-- Transport result slot matching `FaultResultSlotV2` (exact 256 bytes). -/
structure FaultResultSlotV2 where
  reservationStart : UInt64 := 0
  payloadStart : UInt64 := 0
  reservationEnd : UInt64 := 0
  header : ByteArray := zeroBytes FAULT_RESULT_HEADER_V2_BYTES
  deriving BEq, DecidableEq

namespace FaultResultSlotV2

/-- Encodes `FaultResultSlotV2` into an exact 256-byte little-endian array. -/
def encode (s : FaultResultSlotV2) : ByteArray :=
  u64LE s.reservationStart
    ++ u64LE s.payloadStart
    ++ u64LE s.reservationEnd
    ++ fixedBytes FAULT_RESULT_HEADER_V2_BYTES s.header
    ++ zeroBytes 36

/-- Decodes a 256-byte `FaultResultSlotV2`, checking length and zero reserved tail. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultResultSlotV2 := do
  if bytes.size != FAULT_RESULT_SLOT_V2_BYTES then
    throw .headerLength
  if !allZeroRange bytes 220 36 then
    throw .reservedNonzero
  return {
    reservationStart := readU64LE bytes 0
    payloadStart := readU64LE bytes 8
    reservationEnd := readU64LE bytes 16
    header := readFixed bytes 24 FAULT_RESULT_HEADER_V2_BYTES
  }

end FaultResultSlotV2

/-! ## 60-byte `FaultCapabilityRowV1` and manifest digest -/

/-- One canonically sorted QEMU command capability row (exact 60 bytes). -/
structure FaultCapabilityRowV1 where
  commandKind : FaultCommandKind
  scope : FaultCapabilityScope
  semanticVersion : UInt32 := FAULT_COMMAND_SEMANTIC_VERSION
  phaseMask : UInt32
  maximumPayloadBytes : UInt32 := DEFAULT_FAULT_PAYLOAD_BYTES
  maximumPendingCommands : UInt32 := DEFAULT_FAULT_COMMAND_CAPACITY
  requiredFeatureBits : UInt64 := 0
  capabilityHash : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace FaultCapabilityRowV1

def encode (r : FaultCapabilityRowV1) : ByteArray :=
  u16LE r.commandKind.toU16
    ++ u16LE r.scope.toU16
    ++ u32LE r.semanticVersion
    ++ u32LE r.phaseMask
    ++ u32LE r.maximumPayloadBytes
    ++ u32LE r.maximumPendingCommands
    ++ u64LE r.requiredFeatureBits
    ++ fixedBytes 32 r.capabilityHash

def validate (r : FaultCapabilityRowV1) : Except FaultAbiError Unit :=
  if r.semanticVersion != FAULT_COMMAND_SEMANTIC_VERSION ||
      r.phaseMask == 0 ||
      (r.phaseMask &&& (~~~0x7F)) != 0 ||
      r.maximumPayloadBytes > HARD_FAULT_PAYLOAD_BYTES ||
      r.maximumPendingCommands == 0 ||
      r.maximumPendingCommands > HARD_FAULT_COMMAND_CAPACITY ||
      (r.requiredFeatureBits &&& (~~~FAULT_CAPABILITY_FEATURES_V1_MASK)) != 0 then
    .error .capabilityInvariant
  else
    .ok ()

def decode (bytes : ByteArray) : Except FaultAbiError FaultCapabilityRowV1 := do
  if bytes.size != FAULT_CAPABILITY_ROW_V1_BYTES then
    throw .headerLength
  let commandKind ← FaultCommandKind.fromU16 (readU16LE bytes 0)
  let scope ← FaultCapabilityScope.fromU16 (readU16LE bytes 2)
  let semanticVersion := readU32LE bytes 4
  let phaseMask := readU32LE bytes 8
  let maximumPayloadBytes := readU32LE bytes 12
  let maximumPendingCommands := readU32LE bytes 16
  let requiredFeatureBits := readU64LE bytes 20
  let capabilityHash := readFixed bytes 28 32
  let row : FaultCapabilityRowV1 :=
    { commandKind, scope, semanticVersion, phaseMask, maximumPayloadBytes,
      maximumPendingCommands, requiredFeatureBits, capabilityHash }
  row.validate
  return row

end FaultCapabilityRowV1

/-- Computes `fault_capability_manifest_digest` matching `fault_command/capability.rs`. -/
def faultCapabilityManifestDigest (rows : List FaultCapabilityRowV1) :
    Except FaultAbiError Blake3Digest := do
  if rows.isEmpty then
    throw .capabilityInvariant
  let rowKey (r : FaultCapabilityRowV1) : UInt16 × UInt32 × UInt16 :=
    (r.commandKind.toU16, r.semanticVersion, r.scope.toU16)
  let rec checkSorted : List FaultCapabilityRowV1 → Bool
    | [] | [_] => true
    | a :: b :: rest =>
      let (ak, av, asc) := rowKey a
      let (bk, bv, bsc) := rowKey b
      let lt :=
        if ak != bk then ak < bk
        else if av != bv then av < bv
        else asc < bsc
      lt && checkSorted (b :: rest)
  if !checkSorted rows then
    throw .capabilityInvariant
  let mut buf := "crucible.qemu-fault-capabilities.v1".toUTF8 ++ ByteArray.mk #[0]
  for r in rows do
    r.validate
    buf := buf ++ r.encode
  return Crucible.Crypto.Blake3.hash buf

/-! ## Binary codec helper lemmas (pure standard axioms) -/

private theorem fixedBytes_size (n : Nat) (bs : ByteArray) :
    (fixedBytes n bs).size = n := by
  simp [fixedBytes, ByteArray.size]

private theorem zeroBytes_size (n : Nat) : (zeroBytes n).size = n := by
  simp [zeroBytes, ByteArray.size]

private theorem u16LE_size (v : UInt16) : (u16LE v).size = 2 := rfl
private theorem u32LE_size (v : UInt32) : (u32LE v).size = 4 := rfl
private theorem u64LE_size (v : UInt64) : (u64LE v).size = 8 := rfl

private theorem byteAt_append_left (a b : ByteArray) (i : Nat) (h : i < a.size) :
    byteAt (a ++ b) i = byteAt a i := by
  have h1 : i < (a ++ b).size := by rw [ByteArray.size_append]; omega
  unfold byteAt
  simp only [h, h1, ↓reduceDIte]
  exact ByteArray.getElem_append_left h

private theorem byteAt_append_right (a b : ByteArray) (i : Nat) (h : a.size <= i) :
    byteAt (a ++ b) i = byteAt b (i - a.size) := by
  unfold byteAt
  by_cases h1 : i < (a ++ b).size
  · have h2 : i - a.size < b.size := by rw [ByteArray.size_append] at h1; omega
    simp only [h1, h2, ↓reduceDIte]
    exact ByteArray.getElem_append_right h
  · have h2 : ¬ (i - a.size < b.size) := by rw [ByteArray.size_append] at h1; omega
    simp only [h1, h2, ↓reduceDIte]

private theorem byteAt_chunk (pre mid post : ByteArray) (i : Nat) (hi : i < mid.size) :
    byteAt (pre ++ mid ++ post) (pre.size + i) = byteAt mid i := by
  have hlt : pre.size + i < (pre ++ mid).size := by rw [ByteArray.size_append]; omega
  rw [byteAt_append_left (pre ++ mid) post (pre.size + i) hlt]
  rw [byteAt_append_right pre mid (pre.size + i) (Nat.le_add_right _ _)]
  simp

private theorem readFixed_chunk (pre mid post : ByteArray) (off n : Nat)
    (hoff : pre.size = off) (hmid : mid.size = n) :
    readFixed (pre ++ mid ++ post) off n = mid := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed, hmid]
  · intro i hi1 hi2
    have hi : i < n := by simpa [readFixed] using hi1
    have hmidLt : i < mid.size := by rw [hmid]; exact hi
    simp only [readFixed, Array.getElem_ofFn]
    rw [← hoff, byteAt_chunk pre mid post i hmidLt]
    unfold byteAt
    simp only [hmidLt, ↓reduceDIte]
    rfl

private theorem nat_shiftLeft_or_of_lt (a b k : Nat) (hb : b < 2 ^ k) :
    (a <<< k) ||| b = a * 2 ^ k + b := by
  rw [Nat.shiftLeft_eq]
  induction k generalizing a b with
  | zero =>
    have hb0 : b = 0 := by omega
    subst hb0; simp
  | succ k ih =>
    have hb2 : b / 2 < 2 ^ k := by omega
    have := ih a (b / 2) hb2
    apply Nat.eq_of_testBit_eq
    intro j
    rw [Nat.testBit_or]
    cases j with
    | zero =>
      simp only [Nat.testBit_zero, Nat.pow_succ, ← Nat.mul_assoc]
      have hmul : (a * 2 ^ k * 2) % 2 = 0 := by omega
      have hadd : (a * 2 ^ k * 2 + b) % 2 = b % 2 := by omega
      simp [hmul, hadd]
    | succ j' =>
      rw [Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
      have hdiv1 : (a * 2 ^ (k + 1)) / 2 = a * 2 ^ k := by
        rw [Nat.pow_succ, ← Nat.mul_assoc, Nat.mul_div_cancel _ (by decide)]
      have hdiv2 : (a * 2 ^ (k + 1) + b) / 2 = a * 2 ^ k + b / 2 := by
        rw [Nat.pow_succ, ← Nat.mul_assoc]; omega
      rw [hdiv1, hdiv2, ← this, Nat.testBit_or]

private theorem u16_of_le_bytes (v : UInt16) :
    (v &&& 0xFF).toUInt8.toUInt16 ||| (((v >>> 8) &&& 0xFF).toUInt8.toUInt16 <<< 8) = v := by
  apply UInt16.toNat_inj.mp
  have hv : v.toNat < 2 ^ 16 := v.toNat_lt
  have b0 : (v &&& 0xFF).toUInt8.toUInt16.toNat = v.toNat % 256 := by
    simp only [UInt8.toNat_toUInt16, UInt16.toNat_toUInt8, UInt16.toNat_and]
    have hff : (0xFF : UInt16).toNat = 2 ^ 8 - 1 := by decide
    rw [hff, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have b1 : ((v >>> 8) &&& 0xFF).toUInt8.toUInt16.toNat = v.toNat / 256 := by
    simp only [UInt8.toNat_toUInt16, UInt16.toNat_toUInt8, UInt16.toNat_and, UInt16.toNat_shiftRight]
    have hff : (0xFF : UInt16).toNat = 2 ^ 8 - 1 := by decide
    have h8 : (8 : UInt16).toNat % 16 = 8 := by decide
    rw [h8, Nat.shiftRight_eq_div_pow, hff, Nat.and_two_pow_sub_one_eq_mod]
    have hlt : v.toNat / 2 ^ 8 < 2 ^ 8 := by omega
    rw [Nat.mod_eq_of_lt hlt, Nat.mod_eq_of_lt hlt]
  simp only [UInt16.toNat_or, UInt16.toNat_shiftLeft, b0, b1]
  have s8 : (8 : UInt16).toNat % 16 = 8 := by decide
  rw [s8]
  have hsh : ((v.toNat / 256) <<< 8) % 2 ^ 16 = (v.toNat / 256) <<< 8 := by
    rw [Nat.shiftLeft_eq]; exact Nat.mod_eq_of_lt (by omega)
  rw [hsh, Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 8 (Nat.mod_lt _ (by decide))]
  omega

private theorem u32_of_le_bytes (v : UInt32) :
    (v &&& 0xFF).toUInt8.toUInt32
      ||| (((v >>> 8) &&& 0xFF).toUInt8.toUInt32 <<< 8)
      ||| (((v >>> 16) &&& 0xFF).toUInt8.toUInt32 <<< 16)
      ||| (((v >>> 24) &&& 0xFF).toUInt8.toUInt32 <<< 24) = v := by
  apply UInt32.toNat_inj.mp
  have hv : v.toNat < 2 ^ 32 := v.toNat_lt
  have hb : ∀ (k : UInt32), k.toNat < 32 →
      (((v >>> k) &&& 0xFF).toUInt8.toUInt32).toNat = (v.toNat / 2 ^ k.toNat) % 256 := by
    intro k hk
    simp only [UInt8.toNat_toUInt32, UInt32.toNat_toUInt8, UInt32.toNat_and, UInt32.toNat_shiftRight]
    have hff : (0xFF : UInt32).toNat = 2 ^ 8 - 1 := by decide
    rw [Nat.mod_eq_of_lt hk, Nat.shiftRight_eq_div_pow, hff, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have b0 : (v &&& 0xFF).toUInt8.toUInt32.toNat = v.toNat % 2 ^ 8 := by
    have := hb 0 (by decide); simpa using this
  have b1 : ((v >>> 8) &&& 0xFF).toUInt8.toUInt32.toNat = (v.toNat / 2 ^ 8) % 2 ^ 8 := by
    have := hb 8 (by decide); simpa using this
  have b2 : ((v >>> 16) &&& 0xFF).toUInt8.toUInt32.toNat = (v.toNat / 2 ^ 16) % 2 ^ 8 := by
    have := hb 16 (by decide); simpa using this
  have b3 : ((v >>> 24) &&& 0xFF).toUInt8.toUInt32.toNat = v.toNat / 2 ^ 24 := by
    have := hb 24 (by decide)
    change ((v >>> 24) &&& 0xFF).toUInt8.toUInt32.toNat = (v.toNat / 2 ^ 24) % 256 at this
    rw [Nat.mod_eq_of_lt (by omega)] at this; exact this
  simp only [UInt32.toNat_or, UInt32.toNat_shiftLeft, b0, b1, b2, b3]
  have s8 : (8 : UInt32).toNat % 32 = 8 := by decide
  have s16 : (16 : UInt32).toNat % 32 = 16 := by decide
  have s24 : (24 : UInt32).toNat % 32 = 24 := by decide
  rw [s8, s16, s24]
  have modSh : ∀ (x sh : Nat), x < 2 ^ 8 → sh <= 24 → (x <<< sh) % 2 ^ 32 = x <<< sh := by
    intro x sh hx hsh
    rw [Nat.shiftLeft_eq]
    have hle : 2 ^ sh <= 2 ^ 24 := Nat.pow_le_pow_right (by decide) hsh
    have hlt : x * 2 ^ sh < 2 ^ 32 := by
      calc x * 2 ^ sh < 2 ^ 8 * 2 ^ sh := Nat.mul_lt_mul_of_pos_right hx (Nat.two_pow_pos sh)
        _ <= 2 ^ 8 * 2 ^ 24 := Nat.mul_le_mul_left _ hle
        _ = 2 ^ 32 := by decide
    exact Nat.mod_eq_of_lt hlt
  rw [modSh _ 8 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 16 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 24 (by omega) (by decide)]
  have combine : ∀ (k : Nat), (v.toNat % 2 ^ k) ||| (((v.toNat / 2 ^ k) % 2 ^ 8) <<< k) = v.toNat % 2 ^ (k + 8) := by
    intro k
    rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ k (Nat.mod_lt _ (Nat.two_pow_pos k))]
    have hpow : 2 ^ (k + 8) = 2 ^ k * 2 ^ 8 := Nat.pow_add 2 k 8
    rw [hpow, Nat.mod_mul, Nat.mul_comm, Nat.add_comm]
  rw [combine 8, combine 16]
  rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 24 (Nat.mod_lt _ (by decide))]
  have := Nat.div_add_mod v.toNat (2 ^ 24)
  omega

private theorem u64_of_le_bytes (v : UInt64) :
    (v &&& 0xFF).toUInt8.toUInt64
      ||| (((v >>> 8) &&& 0xFF).toUInt8.toUInt64 <<< 8)
      ||| (((v >>> 16) &&& 0xFF).toUInt8.toUInt64 <<< 16)
      ||| (((v >>> 24) &&& 0xFF).toUInt8.toUInt64 <<< 24)
      ||| (((v >>> 32) &&& 0xFF).toUInt8.toUInt64 <<< 32)
      ||| (((v >>> 40) &&& 0xFF).toUInt8.toUInt64 <<< 40)
      ||| (((v >>> 48) &&& 0xFF).toUInt8.toUInt64 <<< 48)
      ||| (((v >>> 56) &&& 0xFF).toUInt8.toUInt64 <<< 56) = v := by
  apply UInt64.toNat_inj.mp
  have hv : v.toNat < 2 ^ 64 := v.toNat_lt
  have hb : ∀ (k : UInt64), k.toNat < 64 →
      (((v >>> k) &&& 0xFF).toUInt8.toUInt64).toNat = (v.toNat / 2 ^ k.toNat) % 256 := by
    intro k hk
    simp only [UInt8.toNat_toUInt64, UInt64.toNat_toUInt8, UInt64.toNat_and, UInt64.toNat_shiftRight]
    have hff : (0xFF : UInt64).toNat = 2 ^ 8 - 1 := by decide
    rw [Nat.mod_eq_of_lt hk, Nat.shiftRight_eq_div_pow, hff, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have b0 : (v &&& 0xFF).toUInt8.toUInt64.toNat = v.toNat % 2 ^ 8 := by
    have := hb 0 (by decide); simpa using this
  have b1 : ((v >>> 8) &&& 0xFF).toUInt8.toUInt64.toNat = (v.toNat / 2 ^ 8) % 2 ^ 8 := by
    have := hb 8 (by decide); simpa using this
  have b2 : ((v >>> 16) &&& 0xFF).toUInt8.toUInt64.toNat = (v.toNat / 2 ^ 16) % 2 ^ 8 := by
    have := hb 16 (by decide); simpa using this
  have b3 : ((v >>> 24) &&& 0xFF).toUInt8.toUInt64.toNat = (v.toNat / 2 ^ 24) % 2 ^ 8 := by
    have := hb 24 (by decide); simpa using this
  have b4 : ((v >>> 32) &&& 0xFF).toUInt8.toUInt64.toNat = (v.toNat / 2 ^ 32) % 2 ^ 8 := by
    have := hb 32 (by decide); simpa using this
  have b5 : ((v >>> 40) &&& 0xFF).toUInt8.toUInt64.toNat = (v.toNat / 2 ^ 40) % 2 ^ 8 := by
    have := hb 40 (by decide); simpa using this
  have b6 : ((v >>> 48) &&& 0xFF).toUInt8.toUInt64.toNat = (v.toNat / 2 ^ 48) % 2 ^ 8 := by
    have := hb 48 (by decide); simpa using this
  have b7 : ((v >>> 56) &&& 0xFF).toUInt8.toUInt64.toNat = v.toNat / 2 ^ 56 := by
    have := hb 56 (by decide)
    change ((v >>> 56) &&& 0xFF).toUInt8.toUInt64.toNat = (v.toNat / 2 ^ 56) % 256 at this
    rw [Nat.mod_eq_of_lt (by omega)] at this; exact this
  simp only [UInt64.toNat_or, UInt64.toNat_shiftLeft, b0, b1, b2, b3, b4, b5, b6, b7]
  have s8 : (8 : UInt64).toNat % 64 = 8 := by decide
  have s16 : (16 : UInt64).toNat % 64 = 16 := by decide
  have s24 : (24 : UInt64).toNat % 64 = 24 := by decide
  have s32 : (32 : UInt64).toNat % 64 = 32 := by decide
  have s40 : (40 : UInt64).toNat % 64 = 40 := by decide
  have s48 : (48 : UInt64).toNat % 64 = 48 := by decide
  have s56 : (56 : UInt64).toNat % 64 = 56 := by decide
  rw [s8, s16, s24, s32, s40, s48, s56]
  have modSh : ∀ (x sh : Nat), x < 2 ^ 8 → sh <= 56 → (x <<< sh) % 2 ^ 64 = x <<< sh := by
    intro x sh hx hsh
    rw [Nat.shiftLeft_eq]
    have hle : 2 ^ sh <= 2 ^ 56 := Nat.pow_le_pow_right (by decide) hsh
    have hlt : x * 2 ^ sh < 2 ^ 64 := by
      calc x * 2 ^ sh < 2 ^ 8 * 2 ^ sh := Nat.mul_lt_mul_of_pos_right hx (Nat.two_pow_pos sh)
        _ <= 2 ^ 8 * 2 ^ 56 := Nat.mul_le_mul_left _ hle
        _ = 2 ^ 64 := by decide
    exact Nat.mod_eq_of_lt hlt
  rw [modSh _ 8 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 16 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 24 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 32 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 40 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 48 (Nat.mod_lt _ (by decide)) (by decide),
      modSh _ 56 (by omega) (by decide)]
  have combine : ∀ (k : Nat), (v.toNat % 2 ^ k) ||| (((v.toNat / 2 ^ k) % 2 ^ 8) <<< k) = v.toNat % 2 ^ (k + 8) := by
    intro k
    rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ k (Nat.mod_lt _ (Nat.two_pow_pos k))]
    have hpow : 2 ^ (k + 8) = 2 ^ k * 2 ^ 8 := Nat.pow_add 2 k 8
    rw [hpow, Nat.mod_mul, Nat.mul_comm, Nat.add_comm]
  rw [combine 8, combine 16, combine 24, combine 32, combine 40, combine 48]
  rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 56 (Nat.mod_lt _ (by decide))]
  have := Nat.div_add_mod v.toNat (2 ^ 56)
  omega

private theorem readU16LE_chunk (pre post : ByteArray) (v : UInt16) (off : Nat)
    (hoff : pre.size = off) :
    readU16LE (pre ++ u16LE v ++ post) off = v := by
  unfold readU16LE
  have h0 : byteAt (pre ++ u16LE v ++ post) off = byteAt (u16LE v) 0 := by
    simpa [hoff] using byteAt_chunk pre (u16LE v) post 0 (by rw [u16LE_size]; omega)
  have h1 : byteAt (pre ++ u16LE v ++ post) (off + 1) = byteAt (u16LE v) 1 := by
    simpa [hoff] using byteAt_chunk pre (u16LE v) post 1 (by rw [u16LE_size]; omega)
  rw [h0, h1]
  exact u16_of_le_bytes v

private theorem readU32LE_chunk (pre post : ByteArray) (v : UInt32) (off : Nat)
    (hoff : pre.size = off) :
    readU32LE (pre ++ u32LE v ++ post) off = v := by
  unfold readU32LE
  have h0 : byteAt (pre ++ u32LE v ++ post) off = byteAt (u32LE v) 0 := by
    simpa [hoff] using byteAt_chunk pre (u32LE v) post 0 (by rw [u32LE_size]; omega)
  have h1 : byteAt (pre ++ u32LE v ++ post) (off + 1) = byteAt (u32LE v) 1 := by
    simpa [hoff] using byteAt_chunk pre (u32LE v) post 1 (by rw [u32LE_size]; omega)
  have h2 : byteAt (pre ++ u32LE v ++ post) (off + 2) = byteAt (u32LE v) 2 := by
    simpa [hoff] using byteAt_chunk pre (u32LE v) post 2 (by rw [u32LE_size]; omega)
  have h3 : byteAt (pre ++ u32LE v ++ post) (off + 3) = byteAt (u32LE v) 3 := by
    simpa [hoff] using byteAt_chunk pre (u32LE v) post 3 (by rw [u32LE_size]; omega)
  rw [h0, h1, h2, h3]
  exact u32_of_le_bytes v

private theorem readU64LE_chunk (pre post : ByteArray) (v : UInt64) (off : Nat)
    (hoff : pre.size = off) :
    readU64LE (pre ++ u64LE v ++ post) off = v := by
  unfold readU64LE
  have h0 : byteAt (pre ++ u64LE v ++ post) off = byteAt (u64LE v) 0 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 0 (by rw [u64LE_size]; omega)
  have h1 : byteAt (pre ++ u64LE v ++ post) (off + 1) = byteAt (u64LE v) 1 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 1 (by rw [u64LE_size]; omega)
  have h2 : byteAt (pre ++ u64LE v ++ post) (off + 2) = byteAt (u64LE v) 2 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 2 (by rw [u64LE_size]; omega)
  have h3 : byteAt (pre ++ u64LE v ++ post) (off + 3) = byteAt (u64LE v) 3 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 3 (by rw [u64LE_size]; omega)
  have h4 : byteAt (pre ++ u64LE v ++ post) (off + 4) = byteAt (u64LE v) 4 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 4 (by rw [u64LE_size]; omega)
  have h5 : byteAt (pre ++ u64LE v ++ post) (off + 5) = byteAt (u64LE v) 5 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 5 (by rw [u64LE_size]; omega)
  have h6 : byteAt (pre ++ u64LE v ++ post) (off + 6) = byteAt (u64LE v) 6 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 6 (by rw [u64LE_size]; omega)
  have h7 : byteAt (pre ++ u64LE v ++ post) (off + 7) = byteAt (u64LE v) 7 := by
    simpa [hoff] using byteAt_chunk pre (u64LE v) post 7 (by rw [u64LE_size]; omega)
  rw [h0, h1, h2, h3, h4, h5, h6, h7]
  exact u64_of_le_bytes v

private theorem fixedBytes_eq_self (n : Nat) (bs : ByteArray) (h : bs.size = n) :
    fixedBytes n bs = bs := by
  apply ByteArray.ext
  apply Array.ext
  · simp [fixedBytes, h]
  · intro i hi1 hi2
    have hi : i < n := by simpa [fixedBytes] using hi1
    have hlt : i < bs.size := by rw [h]; exact hi
    simp only [fixedBytes, Array.getElem_ofFn]
    unfold byteAt
    simp only [hlt, ↓reduceDIte]
    rfl

private theorem allZeroRange_zeroBytes (pre : ByteArray) (off n : Nat) (hoff : pre.size = off) :
    allZeroRange (pre ++ zeroBytes n) off n = true := by
  unfold allZeroRange
  rw [List.all_eq_true]
  intro i hi
  rw [List.mem_range] at hi
  rw [← hoff, byteAt_append_right pre (zeroBytes n) (pre.size + i) (Nat.le_add_right _ _)]
  simp only [Nat.add_sub_cancel_left]
  unfold zeroBytes byteAt
  have hsz : (ByteArray.mk (Array.replicate n (0 : UInt8))).size = n := by simp [ByteArray.size]
  have hlt : i < (ByteArray.mk (Array.replicate n (0 : UInt8))).size := by rw [hsz]; exact hi
  simp only [hlt, ↓reduceDIte]
  change (Array.replicate n (0 : UInt8))[i]'_ == 0
  simp

/-! ## Structural size, roundtrip, bijection, and fail-closed theorems -/

/-- `FaultCommandHeaderV1.encode` always produces an exact 216-byte header. -/
theorem commandHeader_encode_size (h : FaultCommandHeaderV1) :
    h.encode.size = 216 := by
  simp [FaultCommandHeaderV1.encode, ByteArray.size_append,
        u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]

/-- `FaultCommandSlotV1.encode` always produces an exact 256-byte slot. -/
theorem commandSlot_encode_size (s : FaultCommandSlotV1) :
    s.encode.size = 256 := by
  simp [FaultCommandSlotV1.encode, ByteArray.size_append,
        u64LE_size, fixedBytes_size, zeroBytes_size, FAULT_COMMAND_HEADER_V1_BYTES]

/-- `FaultResultHeaderV2.encode` always produces an exact 196-byte header. -/
theorem resultHeader_encode_size (r : FaultResultHeaderV2) :
    r.encode.size = 196 := by
  simp [FaultResultHeaderV2.encode, ByteArray.size_append,
        u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]

/-- `FaultResultSlotV2.encode` always produces an exact 256-byte slot. -/
theorem resultSlot_encode_size (s : FaultResultSlotV2) :
    s.encode.size = 256 := by
  simp [FaultResultSlotV2.encode, ByteArray.size_append,
        u64LE_size, fixedBytes_size, zeroBytes_size, FAULT_RESULT_HEADER_V2_BYTES]

/-- `FaultCapabilityRowV1.encode` always produces an exact 60-byte row. -/
theorem capabilityRow_encode_size (r : FaultCapabilityRowV1) :
    r.encode.size = 60 := by
  simp [FaultCapabilityRowV1.encode, ByteArray.size_append,
        u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]

/-- Wire enum roundtrip proofs for every closed ABI vocabulary. -/
theorem commandKind_wire_roundtrip (k : FaultCommandKind) :
    FaultCommandKind.fromU16 k.toU16 = .ok k := by cases k <;> rfl

theorem boundaryPhase_wire_roundtrip (p : FaultBoundaryPhase) :
    FaultBoundaryPhase.fromU16 p.toU16 = .ok p := by cases p <;> rfl

theorem resultStatus_wire_roundtrip (s : FaultResultStatus) :
    FaultResultStatus.fromU16 s.toU16 = .ok s := by cases s <;> rfl

theorem capabilityScope_wire_roundtrip (s : FaultCapabilityScope) :
    FaultCapabilityScope.fromU16 s.toU16 = .ok s := by cases s <;> rfl

theorem targetManifestKind_wire_roundtrip (k : FaultTargetManifestKind) :
    FaultTargetManifestKind.fromU16 k.toU16 = .ok k := by cases k <;> rfl

theorem registerGroup_wire_roundtrip (g : FaultRegisterGroupV1) :
    FaultRegisterGroupV1.fromU16 g.toU16 = .ok g := by cases g <;> rfl

theorem registerMutationKind_wire_roundtrip (k : FaultRegisterMutationKindV1) :
    FaultRegisterMutationKindV1.fromU32 k.toU32 = .ok k := by cases k <;> rfl

theorem instructionMutationKind_wire_roundtrip (k : FaultInstructionMutationKindV1) :
    FaultInstructionMutationKindV1.fromU32 k.toU32 = .ok k := by cases k <;> rfl

theorem instructionOutcome_wire_roundtrip (o : FaultInstructionEvidenceOutcomeV1) :
    FaultInstructionEvidenceOutcomeV1.fromU32 o.toU32 = .ok o := by cases o <;> rfl

theorem portIoDirection_wire_roundtrip (d : FaultInstructionPortIoDirectionV1) :
    FaultInstructionPortIoDirectionV1.fromU8 d.toU8 = .ok d := by cases d <;> rfl

theorem hardwareErrorRecordKind_wire_roundtrip (k : FaultHardwareErrorRecordKindV1) :
    FaultHardwareErrorRecordKindV1.fromU16 k.toU16 = .ok k := by cases k <;> rfl

theorem hardwareErrorClass_wire_roundtrip (c : FaultHardwareErrorClassV1) :
    FaultHardwareErrorClassV1.fromU16 c.toU16 = .ok c := by cases c <;> rfl

theorem hardwareErrorMechanism_wire_roundtrip (m : FaultHardwareErrorMechanismV1) :
    FaultHardwareErrorMechanismV1.fromU16 m.toU16 = .ok m := by cases m <;> rfl

theorem interruptFamily_wire_roundtrip (f : FaultInterruptFamilyV1) :
    FaultInterruptFamilyV1.fromU16 f.toU16 = .ok f := by cases f <;> rfl

/-- Exact 1-to-1 bijection between the 20 Node `EffectKind`s and
`FaultCommandKind` tags `16..35` (with control commands `1..3` disjoint). -/
theorem nodeEffect_maps_bijectively_to_commandKind :
    (∀ k : EffectKind,
      (k ∈ EffectKind.nodeEffects ↔ (nodeEffectToCommandKind k).isSome = true)) ∧
    (∀ k : EffectKind, ∀ cmd : FaultCommandKind,
      nodeEffectToCommandKind k = some cmd →
        commandKindToNodeEffect cmd = some k ∧ 16 <= cmd.toU16.toNat ∧ cmd.toU16.toNat <= 35) ∧
    (∀ cmd : FaultCommandKind, ∀ k : EffectKind,
      commandKindToNodeEffect cmd = some k →
        nodeEffectToCommandKind k = some cmd ∧ k ∈ EffectKind.nodeEffects) ∧
    FaultCommandKind.all.length = 23 ∧
    FaultBoundaryPhase.all.length = 7 ∧
    FaultResultStatus.all.length = 14 := by
  refine ⟨?_, ?_, ?_, by decide +kernel, by decide +kernel, by decide +kernel⟩
  · intro k; cases k <;> simp [EffectKind.nodeEffects, nodeEffectToCommandKind]
  · intro k cmd h
    cases k <;> simp [nodeEffectToCommandKind] at h
    all_goals subst h; simp [commandKindToNodeEffect, FaultCommandKind.toU16]
  · intro cmd k h
    cases cmd <;> simp [commandKindToNodeEffect] at h
    all_goals subst h; simp [nodeEffectToCommandKind, EffectKind.nodeEffects]

/-- Lossless 216-byte `FaultCommandHeaderV1` encode/decode roundtrip. -/
theorem commandHeader_roundtrip (h : FaultCommandHeaderV1) (hwf : h.WellFormed) :
    FaultCommandHeaderV1.decodeHeader h.encode = .ok h := by
  rcases hwf with ⟨hval, htn, hbh, hoh, hph, hpay⟩
  have hsz : h.encode.size = FAULT_COMMAND_HEADER_V1_BYTES := commandHeader_encode_size h
  -- Split `h.encode` around each field via associativity
  have f0 : readU16LE h.encode 0 = h.abiMajor := by
    have he : h.encode = ByteArray.empty ++ u16LE h.abiMajor ++
        (u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++
         u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++
         fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 0 rfl
  have f2 : readU16LE h.encode 2 = h.abiMinor := by
    have he : h.encode = u16LE h.abiMajor ++ u16LE h.abiMinor ++
        (u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++
         u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++
         fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 2 (by simp [u16LE_size])
  have f4 : readU16LE h.encode 4 = h.commandKind.toU16 := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor) ++ u16LE h.commandKind.toU16 ++
        (u16LE h.commandFlags ++
         u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++
         fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 4 (by simp [ByteArray.size_append, u16LE_size])
  have f6 : readU16LE h.encode 6 = h.commandFlags := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16) ++ u16LE h.commandFlags ++
        (u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++
         fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 6 (by simp [ByteArray.size_append, u16LE_size])
  have f8 : readU16LE h.encode 8 = h.phase.toU16 := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags) ++ u16LE h.phase.toU16 ++
        (u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++
         fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 8 (by simp [ByteArray.size_append, u16LE_size])
  have f10 : readU16LE h.encode 10 = 0 := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16) ++ u16LE 0 ++
        (u32LE h.semanticVersion ++ u64LE h.commandSequence ++
         fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 10 (by simp [ByteArray.size_append, u16LE_size])
  have f12 : readU32LE h.encode 12 = h.semanticVersion := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0) ++ u32LE h.semanticVersion ++
        (u64LE h.commandSequence ++
         fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 12 (by simp [ByteArray.size_append, u16LE_size])
  have f16 : readU64LE h.encode 16 = h.commandSequence := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion) ++ u64LE h.commandSequence ++
        (fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 16 (by simp [ByteArray.size_append, u16LE_size, u32LE_size])
  have f24 : readFixed h.encode 24 32 = h.targetNodeHash := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence) ++ fixedBytes 32 h.targetNodeHash ++
        (u64LE h.targetIcount ++
         u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ htn]
    exact readFixed_chunk _ _ _ 24 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size]) htn
  have f56 : readU64LE h.encode 56 = h.targetIcount := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash) ++ u64LE h.targetIcount ++
        (u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 56 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  have f64 : readU64LE h.encode 64 = h.authorizationCeilingIcount := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount) ++ u64LE h.authorizationCeilingIcount ++
        (fixedBytes 32 h.bindingHash ++
         fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 64 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  have f72 : readFixed h.encode 72 32 = h.bindingHash := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++ u64LE h.authorizationCeilingIcount) ++ fixedBytes 32 h.bindingHash ++
        (fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ hbh]
    exact readFixed_chunk _ _ _ 72 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]) hbh
  have f104 : readFixed h.encode 104 32 = h.opportunityHash := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++ u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash) ++ fixedBytes 32 h.opportunityHash ++
        (fixedBytes 32 h.expectedPreconditionHash ++
         fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ hoh]
    exact readFixed_chunk _ _ _ 104 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]) hoh
  have f136 : readFixed h.encode 136 32 = h.expectedPreconditionHash := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++ u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++ fixedBytes 32 h.opportunityHash) ++ fixedBytes 32 h.expectedPreconditionHash ++
        (fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ hph]
    exact readFixed_chunk _ _ _ 136 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]) hph
  have f168 : readFixed h.encode 168 32 = h.payloadHash := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++ u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++ fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash) ++ fixedBytes 32 h.payloadHash ++
        (u64LE h.payloadOffset ++ u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ hpay]
    exact readFixed_chunk _ _ _ 168 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]) hpay
  have f200 : readU64LE h.encode 200 = h.payloadOffset := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++ u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++ fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++ fixedBytes 32 h.payloadHash) ++ u64LE h.payloadOffset ++
        (u32LE h.payloadLength ++ u32LE 0) := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 200 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  have f208 : readU32LE h.encode 208 = h.payloadLength := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++ u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++ fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++ fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset) ++ u32LE h.payloadLength ++
        u32LE 0 := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 208 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  have f212 : readU32LE h.encode 212 = 0 := by
    have he : h.encode = (u16LE h.abiMajor ++ u16LE h.abiMinor ++ u16LE h.commandKind.toU16 ++ u16LE h.commandFlags ++ u16LE h.phase.toU16 ++ u16LE 0 ++ u32LE h.semanticVersion ++ u64LE h.commandSequence ++ fixedBytes 32 h.targetNodeHash ++ u64LE h.targetIcount ++ u64LE h.authorizationCeilingIcount ++ fixedBytes 32 h.bindingHash ++ fixedBytes 32 h.opportunityHash ++ fixedBytes 32 h.expectedPreconditionHash ++ fixedBytes 32 h.payloadHash ++ u64LE h.payloadOffset ++ u32LE h.payloadLength) ++ u32LE 0 ++ ByteArray.empty := by
      simp [FaultCommandHeaderV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 212 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  unfold FaultCommandHeaderV1.decodeHeader
  simp only [hsz, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
    f0, f2, f4, f6, f8, f10, f12, f16, f24, f56, f64, f72, f104, f136, f168, f200, f208, f212,
    commandKind_wire_roundtrip, boundaryPhase_wire_roundtrip,
    bind, Except.bind, pure, Except.pure, hval]

/-- Lossless 196-byte `FaultResultHeaderV2` encode/decode roundtrip. -/
theorem resultHeader_roundtrip (r : FaultResultHeaderV2) (hwf : r.WellFormed) :
    FaultResultHeaderV2.decodeHeader r.encode = .ok r := by
  rcases hwf with ⟨hval, hbh, hah, heh, hph⟩
  have hsz : r.encode.size = FAULT_RESULT_HEADER_V2_BYTES := resultHeader_encode_size r
  have f0 : readU16LE r.encode 0 = r.abiMajor := by
    have he : r.encode = ByteArray.empty ++ u16LE r.abiMajor ++
        (u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++
         u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++
         u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 0 rfl
  have f2 : readU16LE r.encode 2 = r.abiMinor := by
    have he : r.encode = u16LE r.abiMajor ++ u16LE r.abiMinor ++
        (u16LE r.commandKind ++ u16LE r.status.toU16 ++
         u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++
         u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 2 (by simp [u16LE_size])
  have f4 : readU16LE r.encode 4 = r.commandKind := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor) ++ u16LE r.commandKind ++
        (u16LE r.status.toU16 ++
         u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++
         u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 4 (by simp [ByteArray.size_append, u16LE_size])
  have f6 : readU16LE r.encode 6 = r.status.toU16 := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind) ++ u16LE r.status.toU16 ++
        (u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++
         u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 6 (by simp [ByteArray.size_append, u16LE_size])
  have f8 : readU32LE r.encode 8 = r.semanticVersion := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16) ++ u32LE r.semanticVersion ++
        (u64LE r.commandSequence ++ u64LE r.observedIcount ++
         u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 8 (by simp [ByteArray.size_append, u16LE_size])
  have f12 : readU64LE r.encode 12 = r.commandSequence := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion) ++ u64LE r.commandSequence ++
        (u64LE r.observedIcount ++
         u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 12 (by simp [ByteArray.size_append, u16LE_size, u32LE_size])
  have f20 : readU64LE r.encode 20 = r.observedIcount := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence) ++ u64LE r.observedIcount ++
        (u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 20 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size])
  have f28 : readU64LE r.encode 28 = r.appliedIcount := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount) ++ u64LE r.appliedIcount ++
        (u64LE r.emittedTick ++ u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 28 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size])
  have f36 : readU64LE r.encode 36 = r.emittedTick := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount) ++ u64LE r.emittedTick ++
        (u32LE r.capabilityVersion ++
         u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 36 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size])
  have f44 : readU32LE r.encode 44 = r.capabilityVersion := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick) ++ u32LE r.capabilityVersion ++
        (u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 44 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size])
  have f48 : readU16LE r.encode 48 = r.phase.toU16 := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion) ++ u16LE r.phase.toU16 ++
        (u16LE 0 ++ fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 48 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size])
  have f50 : readU16LE r.encode 50 = 0 := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16) ++ u16LE 0 ++
        (fixedBytes 32 r.beforeHash ++
         fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 50 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size])
  have f52 : readFixed r.encode 52 32 = r.beforeHash := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16 ++ u16LE 0) ++ fixedBytes 32 r.beforeHash ++
        (fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ hbh]
    exact readFixed_chunk _ _ _ 52 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size]) hbh
  have f84 : readFixed r.encode 84 32 = r.afterHash := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash) ++ fixedBytes 32 r.afterHash ++
        (fixedBytes 32 r.evidenceHash ++
         fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ hah]
    exact readFixed_chunk _ _ _ 84 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]) hah
  have f116 : readFixed r.encode 116 32 = r.evidenceHash := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++ fixedBytes 32 r.afterHash) ++ fixedBytes 32 r.evidenceHash ++
        (fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++
         u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ heh]
    exact readFixed_chunk _ _ _ 116 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]) heh
  have f148 : readFixed r.encode 148 32 = r.resultPayloadHash := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++ fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash) ++ fixedBytes 32 r.resultPayloadHash ++
        (u64LE r.resultOffset ++ u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self 32 _ hph]
    exact readFixed_chunk _ _ _ 148 32 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]) hph
  have f180 : readU64LE r.encode 180 = r.resultOffset := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++ fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++ fixedBytes 32 r.resultPayloadHash) ++ u64LE r.resultOffset ++
        (u32LE r.resultLength ++ u32LE 0) := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 180 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  have f188 : readU32LE r.encode 188 = r.resultLength := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++ fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++ fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset) ++ u32LE r.resultLength ++
        u32LE 0 := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 188 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  have f192 : readU32LE r.encode 192 = 0 := by
    have he : r.encode = (u16LE r.abiMajor ++ u16LE r.abiMinor ++ u16LE r.commandKind ++ u16LE r.status.toU16 ++ u32LE r.semanticVersion ++ u64LE r.commandSequence ++ u64LE r.observedIcount ++ u64LE r.appliedIcount ++ u64LE r.emittedTick ++ u32LE r.capabilityVersion ++ u16LE r.phase.toU16 ++ u16LE 0 ++ fixedBytes 32 r.beforeHash ++ fixedBytes 32 r.afterHash ++ fixedBytes 32 r.evidenceHash ++ fixedBytes 32 r.resultPayloadHash ++ u64LE r.resultOffset ++ u32LE r.resultLength) ++ u32LE 0 ++ ByteArray.empty := by
      simp [FaultResultHeaderV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 192 (by simp [ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size])
  unfold FaultResultHeaderV2.decodeHeader
  simp only [hsz, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
    f0, f2, f4, f6, f8, f12, f20, f28, f36, f44, f48, f50, f52, f84, f116, f148, f180, f188, f192,
    resultStatus_wire_roundtrip, boundaryPhase_wire_roundtrip,
    bind, Except.bind, pure, Except.pure, hval]

/-- Lossless 256-byte `FaultCommandSlotV1` encode/decode roundtrip. -/
theorem commandSlot_roundtrip (s : FaultCommandSlotV1)
    (hhdr : s.header.size = FAULT_COMMAND_HEADER_V1_BYTES) :
    FaultCommandSlotV1.decode s.encode = .ok s := by
  have hsz : s.encode.size = FAULT_COMMAND_SLOT_V1_BYTES := commandSlot_encode_size s
  have hzero : allZeroRange s.encode 240 16 = true := by
    unfold FaultCommandSlotV1.encode
    exact allZeroRange_zeroBytes _ 240 16
      (by simp [ByteArray.size_append, u64LE_size, fixedBytes_size, FAULT_COMMAND_HEADER_V1_BYTES])
  have f0 : readU64LE s.encode 0 = s.reservationStart := by
    have he : s.encode = ByteArray.empty ++ u64LE s.reservationStart ++
        (u64LE s.payloadStart ++ u64LE s.reservationEnd ++
         fixedBytes FAULT_COMMAND_HEADER_V1_BYTES s.header ++ zeroBytes 16) := by
      simp [FaultCommandSlotV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 0 rfl
  have f8 : readU64LE s.encode 8 = s.payloadStart := by
    have he : s.encode = u64LE s.reservationStart ++ u64LE s.payloadStart ++
        (u64LE s.reservationEnd ++
         fixedBytes FAULT_COMMAND_HEADER_V1_BYTES s.header ++ zeroBytes 16) := by
      simp [FaultCommandSlotV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 8 (by simp [u64LE_size])
  have f16 : readU64LE s.encode 16 = s.reservationEnd := by
    have he : s.encode = (u64LE s.reservationStart ++ u64LE s.payloadStart) ++ u64LE s.reservationEnd ++
        (fixedBytes FAULT_COMMAND_HEADER_V1_BYTES s.header ++ zeroBytes 16) := by
      simp [FaultCommandSlotV1.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 16 (by simp [ByteArray.size_append, u64LE_size])
  have f24 : readFixed s.encode 24 FAULT_COMMAND_HEADER_V1_BYTES = s.header := by
    have he : s.encode = (u64LE s.reservationStart ++ u64LE s.payloadStart ++ u64LE s.reservationEnd) ++
        fixedBytes FAULT_COMMAND_HEADER_V1_BYTES s.header ++ zeroBytes 16 := by
      simp [FaultCommandSlotV1.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self FAULT_COMMAND_HEADER_V1_BYTES _ hhdr]
    exact readFixed_chunk _ _ _ 24 FAULT_COMMAND_HEADER_V1_BYTES
      (by simp [ByteArray.size_append, u64LE_size]) hhdr
  unfold FaultCommandSlotV1.decode
  simp only [hsz, hzero, bne_self_eq_false, Bool.false_eq_true, Bool.not_true, ↓reduceIte,
    f0, f8, f16, f24, pure, Except.pure]

/-- Lossless 256-byte `FaultResultSlotV2` encode/decode roundtrip. -/
theorem resultSlot_roundtrip (s : FaultResultSlotV2)
    (hhdr : s.header.size = FAULT_RESULT_HEADER_V2_BYTES) :
    FaultResultSlotV2.decode s.encode = .ok s := by
  have hsz : s.encode.size = FAULT_RESULT_SLOT_V2_BYTES := resultSlot_encode_size s
  have hzero : allZeroRange s.encode 220 36 = true := by
    unfold FaultResultSlotV2.encode
    exact allZeroRange_zeroBytes _ 220 36
      (by simp [ByteArray.size_append, u64LE_size, fixedBytes_size, FAULT_RESULT_HEADER_V2_BYTES])
  have f0 : readU64LE s.encode 0 = s.reservationStart := by
    have he : s.encode = ByteArray.empty ++ u64LE s.reservationStart ++
        (u64LE s.payloadStart ++ u64LE s.reservationEnd ++
         fixedBytes FAULT_RESULT_HEADER_V2_BYTES s.header ++ zeroBytes 36) := by
      simp [FaultResultSlotV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 0 rfl
  have f8 : readU64LE s.encode 8 = s.payloadStart := by
    have he : s.encode = u64LE s.reservationStart ++ u64LE s.payloadStart ++
        (u64LE s.reservationEnd ++
         fixedBytes FAULT_RESULT_HEADER_V2_BYTES s.header ++ zeroBytes 36) := by
      simp [FaultResultSlotV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 8 (by simp [u64LE_size])
  have f16 : readU64LE s.encode 16 = s.reservationEnd := by
    have he : s.encode = (u64LE s.reservationStart ++ u64LE s.payloadStart) ++ u64LE s.reservationEnd ++
        (fixedBytes FAULT_RESULT_HEADER_V2_BYTES s.header ++ zeroBytes 36) := by
      simp [FaultResultSlotV2.encode, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 16 (by simp [ByteArray.size_append, u64LE_size])
  have f24 : readFixed s.encode 24 FAULT_RESULT_HEADER_V2_BYTES = s.header := by
    have he : s.encode = (u64LE s.reservationStart ++ u64LE s.payloadStart ++ u64LE s.reservationEnd) ++
        fixedBytes FAULT_RESULT_HEADER_V2_BYTES s.header ++ zeroBytes 36 := by
      simp [FaultResultSlotV2.encode, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self FAULT_RESULT_HEADER_V2_BYTES _ hhdr]
    exact readFixed_chunk _ _ _ 24 FAULT_RESULT_HEADER_V2_BYTES
      (by simp [ByteArray.size_append, u64LE_size]) hhdr
  unfold FaultResultSlotV2.decode
  simp only [hsz, hzero, bne_self_eq_false, Bool.false_eq_true, Bool.not_true, ↓reduceIte,
    f0, f8, f16, f24, pure, Except.pure]

/-- Any mismatched BLAKE3 payload digest fails closed with `FaultAbiError.payloadDigest`. -/
theorem commandHeader_rejects_bad_digest
    (h : FaultCommandHeaderV1) (payload : ByteArray)
    (hbad : (Crucible.Crypto.Blake3.hash payload).bytes ≠ h.payloadHash) :
    h.authenticatePayload payload = .error .payloadDigest := by
  unfold FaultCommandHeaderV1.authenticatePayload
  simp [hbad]

/-- A non-applied result that reports a nonzero `appliedIcount` or mutated
`afterHash` fails closed with `FaultAbiError.resultInvariant`. -/
theorem resultHeader_rejects_non_applied_mutation
    (r : FaultResultHeaderV2)
    (hmaj : r.abiMajor = FAULT_COMMAND_ABI_MAJOR)
    (hmin : r.abiMinor = FAULT_COMMAND_ABI_MINOR)
    (hsem : r.semanticVersion = FAULT_COMMAND_SEMANTIC_VERSION)
    (hseq : r.commandSequence ≠ 0)
    (hcap : r.capabilityVersion ≠ 0)
    (hlen : r.resultLength <= HARD_FAULT_PAYLOAD_BYTES)
    (hzero : r.resultLength = 0 → r.resultOffset = 0)
    (hnot : r.status ≠ .applied)
    (hmut : r.appliedIcount ≠ 0 ∨ r.afterHash ≠ r.beforeHash) :
    r.validate = .error .resultInvariant := by
  unfold FaultResultHeaderV2.validate
  have hseqB : (r.commandSequence == 0) = false := beq_false_of_ne hseq
  have hcapB : (r.capabilityVersion == 0) = false := beq_false_of_ne hcap
  have hlenB : ¬ (r.resultLength > HARD_FAULT_PAYLOAD_BYTES) := by
    change ¬ (HARD_FAULT_PAYLOAD_BYTES.toNat < r.resultLength.toNat)
    change r.resultLength.toNat <= HARD_FAULT_PAYLOAD_BYTES.toNat at hlen
    omega
  have hzeroB : (r.resultLength == 0 && r.resultOffset != 0) = false := by
    by_cases hl : r.resultLength = 0
    · have ho := hzero hl; simp [hl, ho]
    · simp [beq_false_of_ne hl]
  have hnotB : (r.status != .applied) = true := by
    cases h : r.status <;> first | exact False.elim (hnot h) | rfl
  simp only [hmaj, hmin, hsem, hseqB, hcapB, hlenB, hzeroB, hnotB,
        bne_self_eq_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
        throw, throwThe, MonadExceptOf.throw, bind, Except.bind]
  split
  · rfl
  · rename_i hneg
    rcases hmut with ha | hb
    · exact False.elim (hneg (by simp [bne_iff_ne.mpr ha]))
    · exact False.elim (hneg (by simp [hb]))

end Crucible.Protocol.FaultCommandAbi
