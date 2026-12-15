import Crucible.Crypto.Blake3
import Crucible.Crypto.Sha256
import Crucible.Protocol.FaultCommandAbi

/-!
# Node-fault payload, memory mutation, event stream, and target manifest codecs

Byte-exact Lean 4 specification of the permissive `MIT OR Apache-2.0` QEMU
shared-memory fault wire formats modeled directly from:

* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_node/{field,payload_codec,payload_validation,evidence}.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_memory.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_memory_batch.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_memory_evidence/{translation,mapping,evidence}.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_event.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_terminal_evidence.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_target_manifest.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_target_manifest/{register,interrupt,hardware,clock,accelerator}.rs`

This module contains **zero** GPL QEMU code or private QEMU layouts; it
specifies only the public, pointer-free, versioned binary shared-memory
protocol across the Apache-2.0 / GPL-2.0-only process boundary.

## Scope

1. Typed node-fault commands and evidence:
   - `CRUCNOD1` (`NodeFaultPayloadV1`, 128 B header + 8 B field headers)
   - `CRUCNEV1` (`NodeFaultEvidenceV1`, 228 B fixed)
2. Memory mutation commands and evidence:
   - `CRUCMEM1` (`MemoryMutationPayloadV1`, 104 B header + mask + values)
   - `CRUMBAT1` (`MemoryMutationBatchV1`, 80 B header + 40 B record headers)
   - `CRUCMER1` (`MemoryMutationEvidenceV1`, 304 B header + 32 B / 104 B / 104 B / 48 B records)
   - `CRUMBAV1` (`MemoryMutationBatchEvidenceV1`, 80 B header + SHA-256 batch aggregates)
3. Fault event stream and terminal evidence:
   - `FaultEventHeaderV1` (320 B) & `FaultEventSlotV1` (384 B) with dual BLAKE3 + SHA-256
   - `FaultTerminalEvidenceV1` (128 B, `CRUCQFL1` / `CRUCLIM1`)
4. All 6 Target Manifests:
   - `CRUCRGM1` (register manifest: 56 B header + 42 B row header + disjoint bit partition)
   - `CRUCIRM1` (interrupt manifest: 56 B header + 52 B row header)
   - `CRUCHWM1` (hardware error manifest: 56 B header + 88 B row header + completeness rows)
   - `CRUCCLM2` (clock manifest v2: 56 B header + 64 B row header)
   - `CRUCACM1` (accelerator manifest: 56 B header + 64 B row header)
   - `CRUCFSM1` (`FaultSystemCapabilityManifestV1`, 160 B fixed)
-/

namespace Crucible.Protocol.NodeFaultCodec

open Crucible.Crypto.Blake3 (byteAt)
open Crucible.Crypto.Sha256 (Sha256Digest)
open Crucible.Protocol.FaultCommandAbi
  (FAULT_COMMAND_ABI_MAJOR FAULT_COMMAND_ABI_MINOR FAULT_COMMAND_SEMANTIC_VERSION
   FAULT_MODEL_PHASES_V1_MASK HARD_FAULT_PAYLOAD_BYTES
   FaultAbiError FaultCapabilityScope FaultCommandKind
   FaultHardwareErrorClassV1 FaultHardwareErrorMechanismV1 FaultHardwareErrorRecordKindV1
   FaultInterruptDeliveryDropV1 FaultInterruptFamilyV1 FaultInterruptPolarityV1
   FaultInterruptTriggerV1 FaultRegisterGroupV1 FaultTargetManifestKind
   u16LE u32LE u64LE fixedBytes zeroBytes
   readU16LE readU32LE readU64LE readFixed allZeroRange payloadSlice)

/-! ## Shared byte helpers -/

/-- Encodes an 8-byte ASCII magic tag as a `ByteArray`. -/
def magicBytes (s : String) : ByteArray :=
  s.toUTF8

/-- Single-byte `ByteArray`. -/
def u8Byte (v : UInt8) : ByteArray :=
  ByteArray.mk #[v]

/-- Right-associated concatenation of byte chunks for clean offset proofs. -/
def concatBytes : List ByteArray → ByteArray
  | [] => ByteArray.empty
  | b :: rest => b ++ concatBytes rest

/-- Returns `true` when `bs` is an all-zero 32-byte digest (or all-zero array). -/
def isAllZero (bs : ByteArray) : Bool :=
  allZeroRange bs 0 bs.size

/-- Returns `true` when `bs` is exactly 32 bytes and not all zero. -/
def isNonzeroHash32 (bs : ByteArray) : Bool :=
  bs.size == 32 && !isAllZero bs

/-- Returns `true` when `bs` is exactly 32 zero bytes. -/
def isZeroHash32 (bs : ByteArray) : Bool :=
  bs.size == 32 && isAllZero bs

/-- Lexicographic `<` on byte arrays of equal length (used for canonical hash sets). -/
def byteArrayLt (a b : ByteArray) : Bool :=
  let n := min a.size b.size
  let rec go (i : Nat) : Bool :=
    if i >= n then a.size < b.size
    else
      let x := byteAt a i
      let y := byteAt b i
      if x == y then go (i + 1) else x < y
  go 0

/-- Returns `true` iff `xs` is strictly increasing under `lt`. -/
def isStrictlyIncreasing {α : Type} (lt : α → α → Bool) : List α → Bool
  | [] | [_] => true
  | a :: b :: rest => lt a b && isStrictlyIncreasing lt (b :: rest)

/-- Returns `true` iff `xs` contains no duplicate elements. -/
def allDistinct {α : Type} [BEq α] : List α → Bool
  | [] => true
  | x :: rest => !(rest.any (· == x)) && allDistinct rest

/-- Splits a `ByteArray` into fixed-size chunks of length `chunkSize`. -/
def splitChunks (bs : ByteArray) (offset count chunkSize : Nat) : List ByteArray :=
  match count with
  | 0 => []
  | c + 1 => readFixed bs offset chunkSize :: splitChunks bs (offset + chunkSize) c chunkSize

/-- Returns `true` when `v` is a power of two (`v > 0` and `v &&& (v - 1) == 0`). -/
def isPowerOfTwoU64 (v : UInt64) : Bool :=
  v != 0 && (v &&& (v - 1)) == 0

/-- Checked `UInt64` addition returning `none` on overflow. -/
def checkedAddU64 (a b : UInt64) : Option UInt64 :=
  if a.toNat + b.toNat < 2 ^ 64 then some (a + b) else none

/-- Checked `UInt32` addition returning `none` on overflow. -/
def checkedAddU32 (a b : UInt32) : Option UInt32 :=
  if a.toNat + b.toNat < 2 ^ 32 then some (a + b) else none

/-- Validates an ASCII lowercase/digit/hyphen identifier (`valid_identity` in `helpers.rs`). -/
def validTargetIdentity (s : String) (maxBytes : Nat := 96) : Bool :=
  let bs := s.toUTF8
  if bs.size == 0 || bs.size > maxBytes then false
  else
    let isLower (c : UInt8) : Bool := 97 <= c && c <= 122
    let isDigit (c : UInt8) : Bool := 48 <= c && c <= 57
    let first := byteAt bs 0
    let last := byteAt bs (bs.size - 1)
    let charsOk := (List.range bs.size).all fun i =>
      let c := byteAt bs i
      isLower c || isDigit c || c == 45
    let noDoubleHyphen := (List.range (bs.size - 1)).all fun i =>
      !(byteAt bs i == 45 && byteAt bs (i + 1) == 45)
    isLower first && (isLower last || isDigit last) && charsOk && noDoubleHyphen

/-- Validates a dot-separated hardware identity (`valid_hardware_identity` in `helpers.rs`). -/
def validHardwareIdentity (s : String) (maxBytes : Nat := 96) : Bool :=
  !s.isEmpty && (s.splitOn ".").all (fun part => validTargetIdentity part maxBytes)

/-- Validates a printable non-whitespace ASCII model string (`valid_cpu_model` in `helpers.rs`). -/
def validCpuModel (s : String) (maxBytes : Nat := 96) : Bool :=
  let bs := s.toUTF8
  bs.size > 0 && bs.size <= maxBytes &&
    (List.range bs.size).all fun i =>
      let c := byteAt bs i
      0x21 <= c && c <= 0x7e

/-! ## Section 1: `CRUCNOD1` (`NodeFaultPayloadV1`) & `CRUCNEV1` (`NodeFaultEvidenceV1`) -/

def NODE_FAULT_PAYLOAD_MAGIC_V1 : ByteArray := magicBytes "CRUCNOD1"
def NODE_FAULT_PAYLOAD_VERSION_V1 : UInt16 := 1
def NODE_FAULT_PAYLOAD_HEADER_V1_BYTES : Nat := 128
def NODE_FAULT_FIELD_HEADER_V1_BYTES : Nat := 8
def NODE_FAULT_MAX_FIELDS_V1 : Nat := 128
def NODE_FAULT_MAX_HASH_SET_V1 : Nat := 4_096
def NODE_FAULT_POLICY_JSON_MAGIC_V1 : ByteArray := magicBytes "CRUCJSN1"
def NODE_FAULT_EVIDENCE_MAGIC_V1 : ByteArray := magicBytes "CRUCNEV1"
def NODE_FAULT_EVIDENCE_V1_BYTES : Nat := 228

/-- Shared node-fault parameter and target field tags (`node_fault_field`). -/
def NODE_FIELD_P1 : UInt16 := 1
def NODE_FIELD_P2 : UInt16 := 2
def NODE_FIELD_P3 : UInt16 := 3
def NODE_FIELD_P4 : UInt16 := 4
def NODE_FIELD_P5 : UInt16 := 5
def NODE_FIELD_P6 : UInt16 := 6
def NODE_FIELD_P7 : UInt16 := 7
def NODE_FIELD_P8 : UInt16 := 8
def NODE_FIELD_P9 : UInt16 := 9
def NODE_FIELD_P10 : UInt16 := 10
def NODE_FIELD_P11 : UInt16 := 11
def NODE_FIELD_T1 : UInt16 := 100
def NODE_FIELD_T2 : UInt16 := 101
def NODE_FIELD_T3 : UInt16 := 102
def NODE_FIELD_T4 : UInt16 := 103
def NODE_FIELD_T5 : UInt16 := 104

/-- Failure decoding or validating a typed node-fault payload or evidence record. -/
inductive NodeFaultPayloadError where
  | length
  | versionOrReserved
  | commandKind (tag : UInt16)
  | operation (tag : UInt16)
  | targetKind (tag : UInt16)
  | fieldType (tag : UInt16)
  | fieldCount
  | fieldTag
  | fieldOrder
  | fieldValue (tag : UInt16)
  | headerValue
  | targetSchema (commandKind targetKind : UInt16)
  | removeFields
  | policyJson (tag : UInt16)
  | schema (commandKind : UInt16)
  deriving BEq, DecidableEq, Repr

/-- Mutation of a persistent QEMU rule or one exact impulse (`#[repr(u16)]`, `1..3`). -/
inductive NodeFaultOperationV1 where
  | upsert
  | remove
  | apply
  deriving BEq, DecidableEq, Repr, Ord

namespace NodeFaultOperationV1

def toU16 : NodeFaultOperationV1 → UInt16
  | .upsert => 1
  | .remove => 2
  | .apply => 3

def fromU16 : UInt16 → Except NodeFaultPayloadError NodeFaultOperationV1
  | 1 => .ok .upsert
  | 2 => .ok .remove
  | 3 => .ok .apply
  | v => .error (.operation v)

end NodeFaultOperationV1

/-- Stable category of a resolved node-fault command target (`#[repr(u16)]`, `1..7`). -/
inductive NodeFaultTargetKindV1 where
  | node
  | vcpu
  | register
  | memory
  | interrupt
  | clock
  | accelerator
  deriving BEq, DecidableEq, Repr, Ord

namespace NodeFaultTargetKindV1

def toU16 : NodeFaultTargetKindV1 → UInt16
  | .node => 1
  | .vcpu => 2
  | .register => 3
  | .memory => 4
  | .interrupt => 5
  | .clock => 6
  | .accelerator => 7

def fromU16 : UInt16 → Except NodeFaultPayloadError NodeFaultTargetKindV1
  | 1 => .ok .node
  | 2 => .ok .vcpu
  | 3 => .ok .register
  | 4 => .ok .memory
  | 5 => .ok .interrupt
  | 6 => .ok .clock
  | 7 => .ok .accelerator
  | v => .error (.targetKind v)

end NodeFaultTargetKindV1

/-- Closed scalar or bounded-vector type for one named field (`#[repr(u16)]`, `1..8`). -/
inductive NodeFaultFieldTypeV1 where
  | u32
  | u64
  | i64
  | bool
  | ratio
  | hash
  | bytes
  | hashSet
  deriving BEq, DecidableEq, Repr, Ord

namespace NodeFaultFieldTypeV1

def toU16 : NodeFaultFieldTypeV1 → UInt16
  | .u32 => 1
  | .u64 => 2
  | .i64 => 3
  | .bool => 4
  | .ratio => 5
  | .hash => 6
  | .bytes => 7
  | .hashSet => 8

def fromU16 : UInt16 → Except NodeFaultPayloadError NodeFaultFieldTypeV1
  | 1 => .ok .u32
  | 2 => .ok .u64
  | 3 => .ok .i64
  | 4 => .ok .bool
  | 5 => .ok .ratio
  | 6 => .ok .hash
  | 7 => .ok .bytes
  | 8 => .ok .hashSet
  | v => .error (.fieldType v)

end NodeFaultFieldTypeV1

/-- One schema-named typed field (`8 B` header `[tag: u16, field_type: u16, len: u32]` + value). -/
structure NodeFaultFieldV1 where
  tag : UInt16
  fieldType : NodeFaultFieldTypeV1
  value : ByteArray
  deriving BEq, DecidableEq

namespace NodeFaultFieldV1

/-- Encodes the exact 8-byte field header. -/
def encodeHeader (f : NodeFaultFieldV1) : ByteArray :=
  concatBytes [u16LE f.tag, u16LE f.fieldType.toU16, u32LE (UInt32.ofNat f.value.size)]

/-- Encodes the 8-byte field header followed by its canonical value bytes. -/
def encode (f : NodeFaultFieldV1) : ByteArray :=
  f.encodeHeader ++ f.value

/-- Validates field tag and type-specific value invariants (`NodeFaultFieldV1::validate`). -/
def validate (f : NodeFaultFieldV1) : Except NodeFaultPayloadError Unit :=
  if f.tag == 0 then
    .error .fieldTag
  else
    let ok := match f.fieldType with
      | .u32 => f.value.size == 4
      | .u64 | .i64 => f.value.size == 8
      | .bool => f.value.size == 1 && (byteAt f.value 0 == 0 || byteAt f.value 0 == 1)
      | .ratio =>
        if f.value.size != 16 then false
        else
          let numU64 := readU64LE f.value 0
          let denU64 := readU64LE f.value 8
          -- Positive signed 64-bit numerator: nonzero and top sign bit clear.
          numU64 != 0 && (numU64 >>> 63) == 0 && denU64 != 0
      | .hash => f.value.size == 32
      | .bytes => f.value.size > 0
      | .hashSet =>
        let count := f.value.size / 32
        f.value.size > 0 &&
          f.value.size % 32 == 0 &&
          count <= NODE_FAULT_MAX_HASH_SET_V1 &&
          isStrictlyIncreasing byteArrayLt (splitChunks f.value 0 count 32)
    if ok then .ok () else .error (.fieldValue f.tag)

end NodeFaultFieldV1

/-- Checks the 8-byte `CRUCJSN1` canonical-policy prefix followed by non-empty JSON bytes. -/
def hasPolicyJsonPrefix (bs : ByteArray) : Bool :=
  bs.size > 8 && readFixed bs 0 8 == NODE_FAULT_POLICY_JSON_MAGIC_V1

/-- Returns `true` iff `commandKind` is one of the 19 typed node-fault schemas. -/
def isTypedNodeCommandKind : FaultCommandKind → Bool
  | .queryCapabilities | .boundaryProbe | .queryTargetManifest | .memoryMutation => false
  | _ => true

/-- Valid `(commandKind, targetKind)` pairs matching `NodeFaultPayloadV1::command_target_pair_is_valid`. -/
def nodeCommandTargetPairValid : FaultCommandKind → NodeFaultTargetKindV1 → Bool
  | .nodeLifecycle, .node => true
  | .nodeHang, .node | .nodeHang, .vcpu | .nodeHang, .accelerator => true
  | .cpuService, .node | .cpuService, .vcpu => true
  | .cpuVcpuState, .vcpu => true
  | .cpuRegisterTransform, .register => true
  | .cpuInstructionTransform, .vcpu | .cpuException, .vcpu => true
  | .interruptDisposition, .interrupt | .interruptStorm, .interrupt => true
  | .memoryAccessTransform, .memory | .memoryEccEvent, .memory
  | .memoryRegionState, .memory | .memoryService, .memory => true
  | .clockTransform, .clock | .clockSourceState, .clock => true
  | .acceleratorLifecycle, .accelerator | .acceleratorResultTransform, .accelerator
  | .acceleratorMemoryEvent, .accelerator | .acceleratorService, .accelerator => true
  | _, _ => false

/-- Required `CRUCJSN1` policy field tags per command kind (`validate_policy_fields`). -/
def requiredPolicyJsonTags : FaultCommandKind → List UInt16
  | .nodeLifecycle => [NODE_FIELD_P3]
  | .nodeHang => [NODE_FIELD_P2, NODE_FIELD_P4]
  | .cpuService => [NODE_FIELD_P1]
  | .cpuRegisterTransform => [NODE_FIELD_P8]
  | .cpuInstructionTransform => [NODE_FIELD_P1]
  | .cpuException => [NODE_FIELD_P1]
  | .interruptStorm => [NODE_FIELD_P6]
  | .memoryAccessTransform => [NODE_FIELD_P7]
  | .memoryEccEvent => [NODE_FIELD_P7]
  | .memoryRegionState => [NODE_FIELD_P4]
  | .memoryService => [NODE_FIELD_P6]
  | .clockSourceState => [NODE_FIELD_P2, NODE_FIELD_P3]
  | .acceleratorResultTransform => [NODE_FIELD_P1, NODE_FIELD_P2]
  | .acceleratorService => [NODE_FIELD_P6]
  | _ => []

/-- Checks that `fields` have strictly ascending nonzero tags. -/
def fieldsStrictlyAscending (fields : List NodeFaultFieldV1) : Bool :=
  let rec go (prev : UInt16) : List NodeFaultFieldV1 → Bool
    | [] => true
    | f :: rest => prev < f.tag && go f.tag rest
  go 0 fields

/-- One closed-schema node rule or impulse payload (`CRUCNOD1`, 128 B fixed header + fields). -/
structure NodeFaultPayloadV1 where
  commandKind : FaultCommandKind
  operation : NodeFaultOperationV1
  targetKind : NodeFaultTargetKindV1
  modelPhase : UInt16
  generation : UInt64
  actionHash : ByteArray := zeroBytes 32
  targetHash : ByteArray := zeroBytes 32
  schemaHash : ByteArray := zeroBytes 32
  fields : List NodeFaultFieldV1 := []
  deriving BEq, DecidableEq

namespace NodeFaultPayloadV1

/-- Encodes the exact 128-byte fixed `CRUCNOD1` payload header. -/
def encodeHeader (p : NodeFaultPayloadV1) : ByteArray :=
  concatBytes [
    NODE_FAULT_PAYLOAD_MAGIC_V1,
    u16LE NODE_FAULT_PAYLOAD_VERSION_V1,
    u16LE p.commandKind.toU16,
    u16LE p.operation.toU16,
    u16LE p.targetKind.toU16,
    u16LE p.modelPhase,
    u16LE 0,
    u64LE p.generation,
    fixedBytes 32 p.actionHash,
    fixedBytes 32 p.targetHash,
    fixedBytes 32 p.schemaHash,
    u16LE (UInt16.ofNat p.fields.length),
    u16LE 0
  ]

/-- Closed target-field schema `(tag, fieldType)` per `NodeFaultTargetKindV1`
(`fault_node/payload_validation.rs::validate_closed_schema`). -/
def targetSchemaFields : NodeFaultTargetKindV1 → List (UInt16 × NodeFaultFieldTypeV1)
  | .node => []
  | .vcpu => [(NODE_FIELD_T1, .u32)]
  | .register =>
    [(NODE_FIELD_T1, .u32), (NODE_FIELD_T2, .hash), (NODE_FIELD_T3, .hash),
     (NODE_FIELD_T4, .u32), (NODE_FIELD_T5, .u32)]
  | .memory =>
    [(NODE_FIELD_T1, .hash), (NODE_FIELD_T2, .u64), (NODE_FIELD_T3, .bool),
     (NODE_FIELD_T4, .u32), (NODE_FIELD_T5, .u64)]
  | .interrupt =>
    [(NODE_FIELD_T1, .hash), (NODE_FIELD_T2, .hash), (NODE_FIELD_T3, .u32),
     (NODE_FIELD_T4, .u32)]
  | .clock => [(NODE_FIELD_T1, .hash)]
  | .accelerator => [(NODE_FIELD_T1, .hash)]

/-- Closed parameter-field schema `(tag, fieldType)` per typed `FaultCommandKind`
(`fault_node/payload_validation.rs::validate_closed_schema`). -/
def commandSchemaFields : FaultCommandKind → Option (List (UInt16 × NodeFaultFieldTypeV1))
  | .nodeLifecycle => some
    [(NODE_FIELD_P1, .u32), (NODE_FIELD_P2, .u64), (NODE_FIELD_P3, .bytes),
     (NODE_FIELD_P4, .u32), (NODE_FIELD_P5, .u32)]
  | .nodeHang => some
    [(NODE_FIELD_P1, .u32), (NODE_FIELD_P2, .bytes), (NODE_FIELD_P3, .hash),
     (NODE_FIELD_P4, .bytes)]
  | .cpuService => some
    [(NODE_FIELD_P1, .bytes), (NODE_FIELD_P2, .ratio), (NODE_FIELD_P3, .u64),
     (NODE_FIELD_P4, .u32)]
  | .cpuVcpuState => some
    [(NODE_FIELD_P1, .u32), (NODE_FIELD_P2, .bool), (NODE_FIELD_P3, .hash)]
  | .cpuRegisterTransform => some
    [(NODE_FIELD_P1, .hash), (NODE_FIELD_P2, .u32), (NODE_FIELD_P3, .u32),
     (NODE_FIELD_P4, .u32), (NODE_FIELD_P5, .bytes), (NODE_FIELD_P6, .bool),
     (NODE_FIELD_P7, .bytes), (NODE_FIELD_P8, .bytes)]
  | .cpuInstructionTransform => some
    [(NODE_FIELD_P1, .bytes), (NODE_FIELD_P2, .u32), (NODE_FIELD_P3, .hash),
     (NODE_FIELD_P4, .bytes), (NODE_FIELD_P5, .u32)]
  | .cpuException => some [(NODE_FIELD_P1, .bytes)]
  | .interruptDisposition => some
    [(NODE_FIELD_P1, .u32), (NODE_FIELD_P2, .u64), (NODE_FIELD_P3, .u32),
     (NODE_FIELD_P4, .u64), (NODE_FIELD_P5, .u32)]
  | .interruptStorm => some
    [(NODE_FIELD_P1, .hash), (NODE_FIELD_P2, .u32), (NODE_FIELD_P3, .u64),
     (NODE_FIELD_P4, .u32), (NODE_FIELD_P5, .u32), (NODE_FIELD_P6, .bytes)]
  | .memoryAccessTransform => some
    [(NODE_FIELD_P1, .u64), (NODE_FIELD_P2, .u64), (NODE_FIELD_P3, .u32),
     (NODE_FIELD_P4, .bytes), (NODE_FIELD_P5, .bool), (NODE_FIELD_P6, .bytes),
     (NODE_FIELD_P7, .bytes), (NODE_FIELD_P8, .u32), (NODE_FIELD_P9, .bool),
     (NODE_FIELD_P10, .bool), (NODE_FIELD_P11, .hash)]
  | .memoryEccEvent => some
    [(NODE_FIELD_P1, .u32), (NODE_FIELD_P2, .u64), (NODE_FIELD_P3, .u64),
     (NODE_FIELD_P4, .hash), (NODE_FIELD_P5, .hash), (NODE_FIELD_P6, .hash),
     (NODE_FIELD_P7, .bytes), (NODE_FIELD_P8, .u32)]
  | .memoryRegionState => some
    [(NODE_FIELD_P1, .u64), (NODE_FIELD_P2, .u64), (NODE_FIELD_P3, .u32),
     (NODE_FIELD_P4, .bytes)]
  | .memoryService => some
    [(NODE_FIELD_P1, .u64), (NODE_FIELD_P2, .bool), (NODE_FIELD_P3, .u64),
     (NODE_FIELD_P4, .bool), (NODE_FIELD_P5, .u64), (NODE_FIELD_P6, .bytes)]
  | .clockTransform => some
    [(NODE_FIELD_P1, .hash), (NODE_FIELD_P2, .u32), (NODE_FIELD_P3, .i64),
     (NODE_FIELD_P4, .ratio), (NODE_FIELD_P5, .u64), (NODE_FIELD_P6, .bytes),
     (NODE_FIELD_P7, .u32), (NODE_FIELD_P8, .u32)]
  | .clockSourceState => some
    [(NODE_FIELD_P1, .hashSet), (NODE_FIELD_P2, .bytes), (NODE_FIELD_P3, .bytes)]
  | .acceleratorLifecycle => some
    [(NODE_FIELD_P1, .hash), (NODE_FIELD_P2, .u32), (NODE_FIELD_P3, .u32),
     (NODE_FIELD_P4, .u32)]
  | .acceleratorResultTransform => some
    [(NODE_FIELD_P1, .bytes), (NODE_FIELD_P2, .bytes), (NODE_FIELD_P3, .u64),
     (NODE_FIELD_P4, .hash)]
  | .acceleratorMemoryEvent => some
    [(NODE_FIELD_P1, .u64), (NODE_FIELD_P2, .u64), (NODE_FIELD_P3, .bool),
     (NODE_FIELD_P4, .u32), (NODE_FIELD_P5, .bool), (NODE_FIELD_P6, .u64),
     (NODE_FIELD_P7, .bool), (NODE_FIELD_P8, .bytes)]
  | .acceleratorService => some
    [(NODE_FIELD_P1, .ratio), (NODE_FIELD_P2, .bool), (NODE_FIELD_P3, .u64),
     (NODE_FIELD_P4, .bool), (NODE_FIELD_P5, .u64), (NODE_FIELD_P6, .bytes)]
  | _ => none

/-- Allowed `u32` discriminant value sets per `(commandKind, tag)`
(`fault_node/payload_validation.rs::validate_discriminants`). -/
def allowedU32Discriminants : FaultCommandKind → List (UInt16 × List UInt32)
  | .nodeLifecycle =>
    [(NODE_FIELD_P1, [1, 2, 3, 4, 5, 6]),
     (NODE_FIELD_P4, [1, 2, 3]),
     (NODE_FIELD_P5, [1, 2, 3])]
  | .nodeHang => [(NODE_FIELD_P1, [1, 2, 3])]
  | .cpuService => [(NODE_FIELD_P4, [1, 2])]
  | .cpuVcpuState => [(NODE_FIELD_P1, [1, 2, 3])]
  | .cpuRegisterTransform => [(NODE_FIELD_P4, [1, 2, 3])]
  | .cpuInstructionTransform => [(NODE_FIELD_P2, [1, 2, 3])]
  | .interruptDisposition => [(NODE_FIELD_P1, [1, 2, 3, 4])]
  | .memoryAccessTransform => [(NODE_FIELD_P3, [1, 2, 3, 4, 5])]
  | .memoryEccEvent => [(NODE_FIELD_P1, [1, 2])]
  | .memoryRegionState => [(NODE_FIELD_P3, [1, 2, 3])]
  | .clockTransform =>
    [(NODE_FIELD_P2, [1, 2, 3, 4, 5, 6]),
     (NODE_FIELD_P7, [1, 2, 3]),
     (NODE_FIELD_P8, [1, 2, 3])]
  | .acceleratorLifecycle =>
    [(NODE_FIELD_P2, [1, 2, 3]),
     (NODE_FIELD_P3, [1, 2, 3]),
     (NODE_FIELD_P4, [1, 2, 3])]
  | _ => []

/-- Looks up a field by tag. -/
def findField (p : NodeFaultPayloadV1) (tag : UInt16) : Option NodeFaultFieldV1 :=
  p.fields.find? (fun f => f.tag == tag)

/-- Reads a required field by tag, failing with `.schema` if absent. -/
def fieldWithTag (p : NodeFaultPayloadV1) (tag : UInt16) :
    Except NodeFaultPayloadError NodeFaultFieldV1 :=
  match p.findField tag with
  | some f => .ok f
  | none => .error (.schema p.commandKind.toU16)

/-- Reads a little-endian `UInt32` field value. -/
def u32Field (p : NodeFaultPayloadV1) (tag : UInt16) : Except NodeFaultPayloadError UInt32 := do
  let f ← p.fieldWithTag tag
  if f.value.size == 4 then return readU32LE f.value 0
  else throw (.fieldValue tag)

/-- Reads a little-endian `UInt64` field value. -/
def u64Field (p : NodeFaultPayloadV1) (tag : UInt16) : Except NodeFaultPayloadError UInt64 := do
  let f ← p.fieldWithTag tag
  if f.value.size == 8 then return readU64LE f.value 0
  else throw (.fieldValue tag)

/-- Reads a 1-byte boolean field value (`0 => false`, `1 => true`). -/
def boolField (p : NodeFaultPayloadV1) (tag : UInt16) : Except NodeFaultPayloadError Bool := do
  let f ← p.fieldWithTag tag
  if f.value.size == 1 && byteAt f.value 0 == 0 then return false
  else if f.value.size == 1 && byteAt f.value 0 == 1 then return true
  else throw (.fieldValue tag)

/-- Returns `true` iff the 32-byte hash field at `tag` is all zero. -/
def hashIsZero (p : NodeFaultPayloadV1) (tag : UInt16) : Except NodeFaultPayloadError Bool := do
  let f ← p.fieldWithTag tag
  if f.value.size == 32 then return isAllZero f.value
  else throw (.fieldValue tag)

/-- Validates that `tag` holds the exact 1-byte `[0]` sentinel. -/
def validateSentinel (p : NodeFaultPayloadV1) (tag : UInt16) :
    Except NodeFaultPayloadError Unit := do
  let f ← p.fieldWithTag tag
  if f.value == ByteArray.mk #[0] then return ()
  else throw (.fieldValue tag)

/-- Validates that `tag` holds a `CRUCJSN1`-prefixed policy JSON field. -/
def validatePolicyJson (p : NodeFaultPayloadV1) (tag : UInt16) :
    Except NodeFaultPayloadError Unit := do
  let f ← p.fieldWithTag tag
  if f.fieldType != .bytes || !hasPolicyJsonPrefix f.value then
    throw (.policyJson tag)
  return ()

/-- Validates required and conditional `CRUCJSN1` policy JSON / `[0]` sentinel fields
(`fault_node/payload_validation.rs::validate_policy_fields`). -/
def validatePolicyFields (p : NodeFaultPayloadV1) : Except NodeFaultPayloadError Unit := do
  for tag in requiredPolicyJsonTags p.commandKind do
    p.validatePolicyJson tag
  if p.commandKind == .cpuInstructionTransform then
    if (← p.u32Field NODE_FIELD_P2) == 1 then
      p.validatePolicyJson NODE_FIELD_P4
    else
      p.validateSentinel NODE_FIELD_P4
  if p.commandKind == .memoryAccessTransform then
    if (← p.u32Field NODE_FIELD_P3) == 5 then
      p.validatePolicyJson NODE_FIELD_P6
  if p.commandKind == .clockTransform then
    let kind ← p.u32Field NODE_FIELD_P2
    if 4 <= kind && kind <= 6 then
      p.validatePolicyJson NODE_FIELD_P6
    else
      p.validateSentinel NODE_FIELD_P6
  return ()

/-- Validates closed `u32` enum ranges and `MemoryAccessTransform` `P8` access-class mask
(`0x3f`) matching `fault_node/payload_validation.rs::validate_discriminants`. -/
def validateDiscriminants (p : NodeFaultPayloadV1) : Except NodeFaultPayloadError Unit := do
  for (tag, allowed) in allowedU32Discriminants p.commandKind do
    let v ← p.u32Field tag
    if !allowed.contains v then
      throw (.fieldValue tag)
  if p.commandKind == .memoryAccessTransform then
    let classes ← p.u32Field NODE_FIELD_P8
    if classes == 0 || (classes &&& (~~~(0x3f : UInt32))) != 0 then
      throw (.fieldValue NODE_FIELD_P8)
  return ()

/-- Validates cross-field invariants matching
`fault_node/payload_validation.rs::validate_cross_fields`. -/
def validateCrossFields (p : NodeFaultPayloadV1) : Except NodeFaultPayloadError Unit := do
  let sentinel := ByteArray.mk #[0]
  match p.commandKind with
  | .cpuInstructionTransform =>
    let kind ← p.u32Field NODE_FIELD_P2
    let p3Zero ← p.hashIsZero NODE_FIELD_P3
    let p5 ← p.u32Field NODE_FIELD_P5
    if kind == 1 && (p3Zero || p5 != 0) then
      throw (.fieldValue NODE_FIELD_P3)
    if kind == 2 && (!p3Zero || p5 != 0) then
      throw (.fieldValue NODE_FIELD_P5)
    if kind == 3 && (!p3Zero || p5 < 1 || p5 > 256) then
      throw (.fieldValue NODE_FIELD_P5)
  | .memoryAccessTransform =>
    if (← p.u64Field NODE_FIELD_P2) == 0 then
      throw (.fieldValue NODE_FIELD_P2)
    let kind ← p.u32Field NODE_FIELD_P3
    let hasValue ← p.boolField NODE_FIELD_P5
    let violateAtomicity ← p.boolField NODE_FIELD_P9
    let hasDmaDevice ← p.boolField NODE_FIELD_P10
    let p11Zero ← p.hashIsZero NODE_FIELD_P11
    let p8 ← p.u32Field NODE_FIELD_P8
    let t3 ← p.boolField NODE_FIELD_T3
    let dmaDeviceValid :=
      if hasDmaDevice then
        !p11Zero && (p8 &&& (~~~(0x18 : UInt32))) == 0 && !t3
      else
        p11Zero
    let mask := (← p.fieldWithTag NODE_FIELD_P4).value
    let value := (← p.fieldWithTag NODE_FIELD_P6).value
    let maskHasOne := !isAllZero mask
    let valueHasOne := !isAllZero value
    let valueHasNonFF := (List.range value.size).any fun i => byteAt value i != 0xff
    let valid :=
      match kind with
      | 1 => hasValue && !violateAtomicity && maskHasOne && mask.size == value.size
      | 2 => !hasValue && !violateAtomicity && maskHasOne && value == sentinel
      | 3 => !hasValue && !violateAtomicity && mask == sentinel && value == sentinel
      | 4 => hasValue && mask == sentinel && valueHasOne && valueHasNonFF
      | 5 => hasValue && !violateAtomicity && mask == sentinel
      | _ => false
    if !(valid && dmaDeviceValid) then
      throw (.fieldValue NODE_FIELD_P3)
  | .clockTransform =>
    let kind ← p.u32Field NODE_FIELD_P2
    let processIsSentinel := (← p.fieldWithTag NODE_FIELD_P6).value == sentinel
    if (4 <= kind && kind <= 6) == processIsSentinel then
      throw (.fieldValue NODE_FIELD_P6)
  | .acceleratorMemoryEvent =>
    let hasEcc ← p.boolField NODE_FIELD_P3
    let hasSyndrome ← p.boolField NODE_FIELD_P5
    let hasTransform ← p.boolField NODE_FIELD_P7
    let transform := (← p.fieldWithTag NODE_FIELD_P8).value
    let ok :=
      (hasEcc && hasSyndrome && !hasTransform && transform == sentinel) ||
      (!hasEcc && !hasSyndrome && hasTransform && transform != sentinel)
    if !ok then
      throw (.fieldValue NODE_FIELD_P7)
  | _ => pure ()
  return ()

/-- Validates the closed per-`(commandKind, targetKind)` field schema, policy fields,
discriminants, and cross-field constraints matching
`fault_node/payload_validation.rs::validate_closed_schema`. -/
def validateClosedSchema (p : NodeFaultPayloadV1) : Except NodeFaultPayloadError Unit := do
  let target := targetSchemaFields p.targetKind
  let some parameters := commandSchemaFields p.commandKind
    | throw (.commandKind p.commandKind.toU16)
  let expected := parameters ++ target
  if p.fields.length != expected.length ||
      !expected.all (fun (tag, ft) =>
        match p.findField tag with
        | some f => f.fieldType == ft
        | none => false) then
    throw (.schema p.commandKind.toU16)
  p.validatePolicyFields
  p.validateDiscriminants
  p.validateCrossFields
  return ()

/-- Structural, ordering, `Remove`, closed-schema, discriminant, cross-field,
and `CRUCJSN1` policy-prefix validation matching `fault_node/payload_validation.rs`. -/
def validate (p : NodeFaultPayloadV1) : Except NodeFaultPayloadError Unit := do
  if !isTypedNodeCommandKind p.commandKind then
    throw (.commandKind p.commandKind.toU16)
  if p.modelPhase == 0 || p.generation == 0 ||
      !isNonzeroHash32 p.actionHash || !isNonzeroHash32 p.targetHash ||
      !isNonzeroHash32 p.schemaHash || p.fields.length > NODE_FAULT_MAX_FIELDS_V1 then
    throw .headerValue
  if !nodeCommandTargetPairValid p.commandKind p.targetKind then
    throw (.targetSchema p.commandKind.toU16 p.targetKind.toU16)
  if p.operation == .remove then
    if !p.fields.isEmpty then
      throw .removeFields
    return ()
  if p.fields.isEmpty then
    throw .fieldCount
  if !fieldsStrictlyAscending p.fields then
    throw .fieldOrder
  for f in p.fields do
    f.validate
  p.validateClosedSchema
  return ()

/-- Encodes a validated `NodeFaultPayloadV1`. -/
def encode (p : NodeFaultPayloadV1) : Except NodeFaultPayloadError ByteArray := do
  p.validate
  let body := p.fields.foldl (fun acc f => acc ++ f.encode) ByteArray.empty
  let total := NODE_FAULT_PAYLOAD_HEADER_V1_BYTES + body.size
  if total > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  return p.encodeHeader ++ body

/-- Decodes and validates a `CRUCNOD1` payload from bytes. -/
def decode (bytes : ByteArray) : Except NodeFaultPayloadError NodeFaultPayloadV1 := do
  if bytes.size < NODE_FAULT_PAYLOAD_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != NODE_FAULT_PAYLOAD_MAGIC_V1 then
    throw .length
  if readU16LE bytes 8 != NODE_FAULT_PAYLOAD_VERSION_V1 ||
      readU16LE bytes 18 != 0 || readU16LE bytes 126 != 0 then
    throw .versionOrReserved
  let cmdTag := readU16LE bytes 10
  let commandKind ← match FaultCommandKind.fromU16 cmdTag with
    | .ok k => .ok k
    | .error _ => .error (.commandKind cmdTag)
  let operation ← NodeFaultOperationV1.fromU16 (readU16LE bytes 12)
  let targetKind ← NodeFaultTargetKindV1.fromU16 (readU16LE bytes 14)
  let modelPhase := readU16LE bytes 16
  let generation := readU64LE bytes 20
  let actionHash := readFixed bytes 28 32
  let targetHash := readFixed bytes 60 32
  let schemaHash := readFixed bytes 92 32
  let count := (readU16LE bytes 124).toNat
  if count > NODE_FAULT_MAX_FIELDS_V1 then
    throw .fieldCount
  let rec parseFields (rem offset : Nat) (acc : List NodeFaultFieldV1) :
      Except NodeFaultPayloadError (List NodeFaultFieldV1 × Nat) :=
    match rem with
    | 0 => .ok (acc.reverse, offset)
    | r + 1 => do
      let headerEnd := offset + NODE_FAULT_FIELD_HEADER_V1_BYTES
      if headerEnd > bytes.size then
        throw .length
      let tag := readU16LE bytes offset
      let fieldType ← NodeFaultFieldTypeV1.fromU16 (readU16LE bytes (offset + 2))
      let len := (readU32LE bytes (offset + 4)).toNat
      let valEnd := headerEnd + len
      if valEnd > bytes.size then
        throw .length
      let f : NodeFaultFieldV1 := { tag, fieldType, value := readFixed bytes headerEnd len }
      parseFields r valEnd (f :: acc)
  let (fields, endOff) ← parseFields count NODE_FAULT_PAYLOAD_HEADER_V1_BYTES []
  if endOff != bytes.size then
    throw .length
  let value : NodeFaultPayloadV1 :=
    { commandKind, operation, targetKind, modelPhase, generation,
      actionHash, targetHash, schemaHash, fields }
  value.validate
  return value

end NodeFaultPayloadV1

/-- Typed acknowledgement of a prepared or committed node rule transaction (`CRUCNEV1`, exact 228 B). -/
structure NodeFaultEvidenceV1 where
  commandKind : FaultCommandKind
  operation : NodeFaultOperationV1
  targetKind : NodeFaultTargetKindV1
  modelPhase : UInt16
  generation : UInt64
  priorGeneration : UInt64
  actionHash : ByteArray := zeroBytes 32
  targetHash : ByteArray := zeroBytes 32
  schemaHash : ByteArray := zeroBytes 32
  requestSha256 : ByteArray := zeroBytes 32
  beforeSha256 : ByteArray := zeroBytes 32
  afterSha256 : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace NodeFaultEvidenceV1

/-- Validates `NodeFaultEvidenceV1` invariants (`evidence.rs::validate`). -/
def validate (e : NodeFaultEvidenceV1) : Except NodeFaultPayloadError Unit :=
  if !isTypedNodeCommandKind e.commandKind ||
      e.modelPhase == 0 ||
      e.generation == 0 ||
      !isNonzeroHash32 e.actionHash ||
      !isNonzeroHash32 e.targetHash ||
      !isNonzeroHash32 e.schemaHash ||
      !isNonzeroHash32 e.requestSha256 ||
      !isNonzeroHash32 e.beforeSha256 ||
      !isNonzeroHash32 e.afterSha256 then
    .error .headerValue
  else
    .ok ()

/-- Well-formedness predicate for `NodeFaultEvidenceV1` roundtrip proofs. -/
def WellFormed (e : NodeFaultEvidenceV1) : Prop :=
  e.validate = .ok () ∧
  e.actionHash.size = 32 ∧
  e.targetHash.size = 32 ∧
  e.schemaHash.size = 32 ∧
  e.requestSha256.size = 32 ∧
  e.beforeSha256.size = 32 ∧
  e.afterSha256.size = 32

/-- Encodes `NodeFaultEvidenceV1` into an exact 228-byte little-endian array. -/
def encode (e : NodeFaultEvidenceV1) : ByteArray :=
  concatBytes [
    NODE_FAULT_EVIDENCE_MAGIC_V1,
    u16LE NODE_FAULT_PAYLOAD_VERSION_V1,
    u16LE e.commandKind.toU16,
    u16LE e.operation.toU16,
    u16LE e.targetKind.toU16,
    u16LE e.modelPhase,
    u16LE 0,
    u64LE e.generation,
    u64LE e.priorGeneration,
    fixedBytes 32 e.actionHash,
    fixedBytes 32 e.targetHash,
    fixedBytes 32 e.schemaHash,
    fixedBytes 32 e.requestSha256,
    fixedBytes 32 e.beforeSha256,
    fixedBytes 32 e.afterSha256
  ]

/-- Decodes and validates a 228-byte `CRUCNEV1` evidence record. -/
def decode (bytes : ByteArray) : Except NodeFaultPayloadError NodeFaultEvidenceV1 := do
  if bytes.size != NODE_FAULT_EVIDENCE_V1_BYTES ||
      readFixed bytes 0 8 != NODE_FAULT_EVIDENCE_MAGIC_V1 ||
      readU16LE bytes 8 != NODE_FAULT_PAYLOAD_VERSION_V1 ||
      readU16LE bytes 18 != 0 then
    throw .versionOrReserved
  let cmdTag := readU16LE bytes 10
  let commandKind ← match FaultCommandKind.fromU16 cmdTag with
    | .ok k => .ok k
    | .error _ => .error (.commandKind cmdTag)
  let operation ← NodeFaultOperationV1.fromU16 (readU16LE bytes 12)
  let targetKind ← NodeFaultTargetKindV1.fromU16 (readU16LE bytes 14)
  let value : NodeFaultEvidenceV1 := {
    commandKind
    operation
    targetKind
    modelPhase := readU16LE bytes 16
    generation := readU64LE bytes 20
    priorGeneration := readU64LE bytes 28
    actionHash := readFixed bytes 36 32
    targetHash := readFixed bytes 68 32
    schemaHash := readFixed bytes 100 32
    requestSha256 := readFixed bytes 132 32
    beforeSha256 := readFixed bytes 164 32
    afterSha256 := readFixed bytes 196 32
  }
  value.validate
  return value

end NodeFaultEvidenceV1

/-! ## Section 2: Memory mutation codecs (`CRUCMEM1`, `CRUMBAT1`, `CRUCMER1`, `CRUMBAV1`) -/

def MEMORY_MUTATION_PAYLOAD_MAGIC_V1 : ByteArray := magicBytes "CRUCMEM1"
def MEMORY_MUTATION_PAYLOAD_VERSION_V1 : UInt16 := 1
def MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES : Nat := 104
def HARD_MEMORY_MUTATION_BYTES : UInt32 := 16_777_216
def MEMORY_MUTATION_NO_VCPU : UInt32 := 0xFFFFFFFF

def MEMORY_MUTATION_BATCH_MAGIC_V1 : ByteArray := magicBytes "CRUMBAT1"
def MEMORY_MUTATION_BATCH_VERSION_V1 : UInt16 := 1
def MEMORY_MUTATION_BATCH_HEADER_V1_BYTES : Nat := 80
def MEMORY_MUTATION_BATCH_RECORD_V1_BYTES : Nat := 40
def MEMORY_MUTATION_BATCH_MAX_ACTIONS : Nat := 64
def MEMORY_MUTATION_BATCH_MAX_CHANGED_BYTES : Nat := 16_777_216

def MEMORY_MUTATION_EVIDENCE_MAGIC_V1 : ByteArray := magicBytes "CRUCMER1"
def MEMORY_MUTATION_EVIDENCE_VERSION_V1 : UInt16 := 1
def MEMORY_MUTATION_EVIDENCE_HEADER_V1_BYTES : Nat := 304
def MEMORY_TRANSLATION_RECORD_V1_BYTES : Nat := 32
def MEMORY_MUTATION_FRAGMENT_V1_BYTES : Nat := 104
def MEMORY_MAPPING_RECORD_V1_BYTES : Nat := 104
def MEMORY_DIRTY_RANGE_V1_BYTES : Nat := 48
def MEMORY_DIRTY_PAGE_BYTES_V1 : UInt32 := 4_096
def HARD_MEMORY_MAPPING_RECORDS : Nat := 16_384
def MEMORY_MUTATION_EVIDENCE_INLINE_BYTES : Nat := 65_536

def MEMORY_TRANSLATION_PERMISSION_READ : UInt16 := 1
def MEMORY_TRANSLATION_PERMISSION_WRITE : UInt16 := 2
def MEMORY_TRANSLATION_PERMISSION_EXECUTE : UInt16 := 4
def MEMORY_TRANSLATION_PERMISSIONS_V1_MASK : UInt16 := 0xF
def MEMORY_TRANSLATION_ATTRIBUTES_V1_MASK : UInt16 := 0x3
def MEMORY_MUTATION_FRAGMENT_TB_INVALIDATED : UInt32 := 1
def MEMORY_MUTATION_FRAGMENT_FLAGS_V1_MASK : UInt32 := 1
def MEMORY_MAPPING_FLAGS_V1_MASK : UInt32 := 0
def MEMORY_MUTATION_EVIDENCE_FLAG_INLINE_BYTES : UInt16 := 1
def MEMORY_MUTATION_EVIDENCE_FLAG_TB_INVALIDATED : UInt16 := 2
def MEMORY_MUTATION_EVIDENCE_FLAGS_V1_MASK : UInt16 := 3

def MEMORY_MUTATION_BATCH_EVIDENCE_MAGIC_V1 : ByteArray := magicBytes "CRUMBAV1"
def MEMORY_MUTATION_BATCH_EVIDENCE_VERSION_V1 : UInt16 := 1
def MEMORY_MUTATION_BATCH_EVIDENCE_HEADER_V1_BYTES : Nat := 80
def MEMORY_MUTATION_BATCH_EVIDENCE_RECORD_V1_BYTES : Nat := 40

def MEMORY_MUTATION_PRECONDITION_DOMAIN : ByteArray :=
  "crucible.memory-mutation-precondition.v1".toUTF8.push 0

/-- Address space selected by one memory mutation (`#[repr(u16)]`, `1..2`). -/
inductive MemoryMutationAddressSpace where
  | guestPhysical
  | guestVirtual
  deriving BEq, DecidableEq, Repr, Ord

namespace MemoryMutationAddressSpace

def toU16 : MemoryMutationAddressSpace → UInt16
  | .guestPhysical => 1
  | .guestVirtual => 2

def fromU16 : UInt16 → Option MemoryMutationAddressSpace
  | 1 => some .guestPhysical
  | 2 => some .guestVirtual
  | _ => none

end MemoryMutationAddressSpace

/-- Byte transform kind (`#[repr(u16)]`, `1..2`). -/
inductive MemoryMutationTransformKind where
  | bitFlip
  | replace
  deriving BEq, DecidableEq, Repr, Ord

namespace MemoryMutationTransformKind

def toU16 : MemoryMutationTransformKind → UInt16
  | .bitFlip => 1
  | .replace => 2

def fromU16 : UInt16 → Option MemoryMutationTransformKind
  | 1 => some .bitFlip
  | 2 => some .replace
  | _ => none

end MemoryMutationTransformKind

/-- Atomicity contract (`#[repr(u16)]`, `1`). -/
inductive MemoryMutationAtomicity where
  | allOrNothing
  deriving BEq, DecidableEq, Repr, Ord

namespace MemoryMutationAtomicity

def toU16 : MemoryMutationAtomicity → UInt16
  | .allOrNothing => 1

def fromU16 : UInt16 → Option MemoryMutationAtomicity
  | 1 => some .allOrNothing
  | _ => none

end MemoryMutationAtomicity

/-- Error decoding or validating memory mutation payloads, batches, or evidence. -/
inductive MemoryMutationError where
  | framing
  | version
  | addressSpace (tag : UInt16)
  | transform (tag : UInt16)
  | atomicity (tag : UInt16)
  | length
  | addressOverflow
  | addressContext
  | transformBody
  | reserved
  | count
  | actionIdentity
  | precondition
  | translation
  | fragment
  | mapping
  | dirtyRange
  | digest
  | invalidation
  deriving BEq, DecidableEq, Repr

/-- One exact-boundary RAM mutation command payload (`CRUCMEM1`, 104 B header + mask + values). -/
structure MemoryMutationPayloadV1 where
  addressSpace : MemoryMutationAddressSpace
  transform : MemoryMutationTransformKind
  atomicity : MemoryMutationAtomicity := .allOrNothing
  vcpuIndex : UInt32 := MEMORY_MUTATION_NO_VCPU
  address : UInt64
  mask : ByteArray
  values : ByteArray := ByteArray.empty
  expectedTranslationSha256 : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace MemoryMutationPayloadV1

/-- Encodes the exact 104-byte fixed `CRUCMEM1` header. -/
def encodeHeader (p : MemoryMutationPayloadV1) : ByteArray :=
  let len := UInt32.ofNat p.mask.size
  let valsLen := UInt32.ofNat p.values.size
  concatBytes [
    MEMORY_MUTATION_PAYLOAD_MAGIC_V1,
    u16LE MEMORY_MUTATION_PAYLOAD_VERSION_V1,
    u16LE p.addressSpace.toU16,
    u16LE p.transform.toU16,
    u16LE p.atomicity.toU16,
    u32LE p.vcpuIndex,
    u32LE len,
    u64LE p.address,
    u32LE len,
    u32LE valsLen,
    fixedBytes 32 p.expectedTranslationSha256,
    zeroBytes 32
  ]

/-- Validates `CRUCMEM1` invariants (`fault_memory.rs::validate`). -/
def validate (p : MemoryMutationPayloadV1) (allowUnresolvedTranslation : Bool := false) :
    Except MemoryMutationError Unit := do
  if p.mask.size == 0 || p.mask.size > HARD_MEMORY_MUTATION_BYTES.toNat then
    throw .length
  if p.address.toNat + (p.mask.size - 1) >= 2 ^ 64 then
    throw .addressOverflow
  match p.transform with
  | .bitFlip =>
    if p.values.size != 0 then throw .transformBody
  | .replace =>
    if p.values.size != p.mask.size then throw .transformBody
  match p.addressSpace with
  | .guestPhysical =>
    if p.vcpuIndex != MEMORY_MUTATION_NO_VCPU || !isZeroHash32 p.expectedTranslationSha256 then
      throw .addressContext
  | .guestVirtual =>
    if p.vcpuIndex == MEMORY_MUTATION_NO_VCPU then
      throw .addressContext
    if allowUnresolvedTranslation && !isZeroHash32 p.expectedTranslationSha256 then
      throw .addressContext
    if !allowUnresolvedTranslation && !isNonzeroHash32 p.expectedTranslationSha256 then
      throw .addressContext
  return ()

/-- Encodes a validated `CRUCMEM1` payload. -/
def encode (p : MemoryMutationPayloadV1) (allowUnresolvedTranslation : Bool := false) :
    Except MemoryMutationError ByteArray := do
  p.validate allowUnresolvedTranslation
  let total := MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES + p.mask.size + p.values.size
  if total > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  return p.encodeHeader ++ p.mask ++ p.values

/-- Decodes and validates a `CRUCMEM1` payload from bytes. -/
def decode (bytes : ByteArray) (allowUnresolvedTranslation : Bool := false) :
    Except MemoryMutationError MemoryMutationPayloadV1 := do
  if bytes.size < MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != MEMORY_MUTATION_PAYLOAD_MAGIC_V1 then
    throw .framing
  if readU16LE bytes 8 != MEMORY_MUTATION_PAYLOAD_VERSION_V1 then
    throw .version
  if !allZeroRange bytes 72 32 then
    throw .reserved
  let length := (readU32LE bytes 20).toNat
  let maskLen := (readU32LE bytes 32).toNat
  let valuesLen := (readU32LE bytes 36).toNat
  let expectedLen := MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES + maskLen + valuesLen
  if length != maskLen || expectedLen > HARD_FAULT_PAYLOAD_BYTES.toNat || bytes.size != expectedLen then
    throw .length
  let asTag := readU16LE bytes 10
  let addressSpace ← match MemoryMutationAddressSpace.fromU16 asTag with
    | some v => .ok v
    | none => .error (.addressSpace asTag)
  let trTag := readU16LE bytes 12
  let transform ← match MemoryMutationTransformKind.fromU16 trTag with
    | some v => .ok v
    | none => .error (.transform trTag)
  let atTag := readU16LE bytes 14
  let atomicity ← match MemoryMutationAtomicity.fromU16 atTag with
    | some v => .ok v
    | none => .error (.atomicity atTag)
  let valStart := MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES + maskLen
  let payload : MemoryMutationPayloadV1 := {
    addressSpace
    transform
    atomicity
    vcpuIndex := readU32LE bytes 16
    address := readU64LE bytes 24
    mask := readFixed bytes MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES maskLen
    values := readFixed bytes valStart valuesLen
    expectedTranslationSha256 := readFixed bytes 40 32
  }
  payload.validate allowUnresolvedTranslation
  return payload

end MemoryMutationPayloadV1

/-- One content-addressed action inside an atomic memory batch (`40 B` record header + `CRUCMEM1`). -/
structure MemoryMutationBatchActionV1 where
  actionHash : ByteArray := zeroBytes 32
  mutation : MemoryMutationPayloadV1
  deriving BEq, DecidableEq

/-- Encodes the exact 40-byte batch record header (`action_hash 32 + payload_len 4 + reserved 4`). -/
def encodeBatchRecordHeader (actionHash : ByteArray) (payloadLen : UInt32) : ByteArray :=
  concatBytes [fixedBytes 32 actionHash, u32LE payloadLen, u32LE 0]

/-- Atomic ordered memory-mutation batch (`CRUMBAT1`, 80 B header + `1..=64` records). -/
structure MemoryMutationBatchV1 where
  actions : List MemoryMutationBatchActionV1
  expectedPreconditionSha256 : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace MemoryMutationBatchV1

/-- Encodes the exact 80-byte fixed `CRUMBAT1` batch header. -/
def encodeHeader (b : MemoryMutationBatchV1) (recordsLen : UInt32) (preparation : Bool := false) :
    ByteArray :=
  let precond := if preparation then zeroBytes 32 else fixedBytes 32 b.expectedPreconditionSha256
  concatBytes [
    MEMORY_MUTATION_BATCH_MAGIC_V1,
    u16LE MEMORY_MUTATION_BATCH_VERSION_V1,
    u16LE 0,
    u32LE (UInt32.ofNat b.actions.length),
    precond,
    u32LE recordsLen,
    zeroBytes 28
  ]

/-- Validates batch action count (`1..=64`), unique nonzero `actionHash`, and cumulative `<= 16 MiB`. -/
def validateActionSet (actions : List MemoryMutationBatchActionV1) :
    Except MemoryMutationError Unit := do
  if actions.isEmpty || actions.length > MEMORY_MUTATION_BATCH_MAX_ACTIONS then
    throw .count
  let hashes := actions.map (·.actionHash)
  if !hashes.all isNonzeroHash32 || !allDistinct hashes then
    throw .actionIdentity
  let totalBytes := actions.foldl (fun acc a => acc + a.mutation.mask.size) 0
  if totalBytes > MEMORY_MUTATION_BATCH_MAX_CHANGED_BYTES then
    throw .length
  return ()

/-- Encodes a validated preparation or commit `CRUMBAT1` batch. -/
def encode (b : MemoryMutationBatchV1) (preparation : Bool := false) :
    Except MemoryMutationError ByteArray := do
  if preparation && !isZeroHash32 b.expectedPreconditionSha256 then
    throw .precondition
  if !preparation && !isNonzeroHash32 b.expectedPreconditionSha256 then
    throw .precondition
  validateActionSet b.actions
  let mut records := ByteArray.empty
  for a in b.actions do
    let nested ← a.mutation.encode true
    records := records ++ encodeBatchRecordHeader a.actionHash (UInt32.ofNat nested.size) ++ nested
  let total := MEMORY_MUTATION_BATCH_HEADER_V1_BYTES + records.size
  if total > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  return b.encodeHeader (UInt32.ofNat records.size) preparation ++ records

/-- Decodes and validates a `CRUMBAT1` batch payload. -/
def decode (bytes : ByteArray) (preparation : Bool := false) :
    Except MemoryMutationError MemoryMutationBatchV1 := do
  if bytes.size < MEMORY_MUTATION_BATCH_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != MEMORY_MUTATION_BATCH_MAGIC_V1 ||
      readU16LE bytes 8 != MEMORY_MUTATION_BATCH_VERSION_V1 ||
      readU16LE bytes 10 != 0 ||
      !allZeroRange bytes 52 28 then
    throw .framing
  let count := (readU32LE bytes 12).toNat
  let expectedPreconditionSha256 := readFixed bytes 16 32
  if preparation && !isZeroHash32 expectedPreconditionSha256 then
    throw .precondition
  if !preparation && !isNonzeroHash32 expectedPreconditionSha256 then
    throw .precondition
  let recordsLen := (readU32LE bytes 48).toNat
  if count == 0 || count > MEMORY_MUTATION_BATCH_MAX_ACTIONS ||
      MEMORY_MUTATION_BATCH_HEADER_V1_BYTES + recordsLen != bytes.size ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  let rec parseActions (rem offset : Nat) (acc : List MemoryMutationBatchActionV1) :
      Except MemoryMutationError (List MemoryMutationBatchActionV1 × Nat) :=
    match rem with
    | 0 => .ok (acc.reverse, offset)
    | r + 1 => do
      let hdrEnd := offset + MEMORY_MUTATION_BATCH_RECORD_V1_BYTES
      if hdrEnd > bytes.size then throw .length
      if !allZeroRange bytes (offset + 36) 4 then throw .framing
      let actionHash := readFixed bytes offset 32
      let payloadLen := (readU32LE bytes (offset + 32)).toNat
      let payEnd := hdrEnd + payloadLen
      if payEnd > bytes.size then throw .length
      let mutation ← MemoryMutationPayloadV1.decode (readFixed bytes hdrEnd payloadLen) true
      parseActions r payEnd ({ actionHash, mutation } :: acc)
  let (actions, endOff) ← parseActions count MEMORY_MUTATION_BATCH_HEADER_V1_BYTES []
  if endOff != bytes.size then throw .length
  validateActionSet actions
  return { actions, expectedPreconditionSha256 }

end MemoryMutationBatchV1

/-- One page-table translation record (`32 B` fixed). -/
structure MemoryTranslationRecordV1 where
  virtualPageStart : UInt64
  physicalPageStart : UInt64
  pageSize : UInt64
  permissions : UInt16
  attributes : UInt16
  coveredBytes : UInt32
  deriving BEq, DecidableEq

namespace MemoryTranslationRecordV1

def validate (r : MemoryTranslationRecordV1) : Except MemoryMutationError Unit :=
  if r.pageSize < 4_096 || !isPowerOfTwoU64 r.pageSize ||
      r.virtualPageStart % r.pageSize != 0 ||
      r.physicalPageStart % r.pageSize != 0 ||
      r.permissions == 0 ||
      (r.permissions &&& (~~~MEMORY_TRANSLATION_PERMISSIONS_V1_MASK)) != 0 ||
      (r.attributes &&& (~~~MEMORY_TRANSLATION_ATTRIBUTES_V1_MASK)) != 0 ||
      r.coveredBytes == 0 ||
      r.coveredBytes.toUInt64 > r.pageSize then
    .error .translation
  else
    .ok ()

def encode (r : MemoryTranslationRecordV1) : ByteArray :=
  concatBytes [
    u64LE r.virtualPageStart,
    u64LE r.physicalPageStart,
    u64LE r.pageSize,
    u16LE r.permissions,
    u16LE r.attributes,
    u32LE r.coveredBytes
  ]

def decode (bytes : ByteArray) : Except MemoryMutationError MemoryTranslationRecordV1 := do
  if bytes.size != MEMORY_TRANSLATION_RECORD_V1_BYTES then throw .translation
  let r : MemoryTranslationRecordV1 := {
    virtualPageStart := readU64LE bytes 0
    physicalPageStart := readU64LE bytes 8
    pageSize := readU64LE bytes 16
    permissions := readU16LE bytes 24
    attributes := readU16LE bytes 26
    coveredBytes := readU32LE bytes 28
  }
  r.validate
  return r

end MemoryTranslationRecordV1

/-- One resolved normal-RAM fragment record (`104 B` fixed). -/
structure MemoryMutationFragmentV1 where
  guestPhysicalStart : UInt64
  requestOffset : UInt32
  length : UInt32
  flags : UInt32
  memoryRegionOffset : UInt64
  ramBlockOffset : UInt64
  memoryRegionIdentitySha256 : ByteArray := zeroBytes 32
  ramBlockIdentitySha256 : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace MemoryMutationFragmentV1

def validate (f : MemoryMutationFragmentV1) : Except MemoryMutationError Unit :=
  if f.length == 0 ||
      (checkedAddU64 f.guestPhysicalStart (f.length.toUInt64 - 1)).isNone ||
      (checkedAddU32 f.requestOffset f.length).isNone ||
      (checkedAddU64 f.memoryRegionOffset (f.length.toUInt64 - 1)).isNone ||
      (checkedAddU64 f.ramBlockOffset (f.length.toUInt64 - 1)).isNone ||
      (f.flags &&& (~~~MEMORY_MUTATION_FRAGMENT_FLAGS_V1_MASK)) != 0 ||
      !isNonzeroHash32 f.memoryRegionIdentitySha256 ||
      !isNonzeroHash32 f.ramBlockIdentitySha256 then
    .error .fragment
  else
    .ok ()

def encode (f : MemoryMutationFragmentV1) : ByteArray :=
  concatBytes [
    u64LE f.guestPhysicalStart,
    u32LE f.requestOffset,
    u32LE f.length,
    u32LE f.flags,
    u32LE 0,
    u64LE f.memoryRegionOffset,
    u64LE f.ramBlockOffset,
    fixedBytes 32 f.memoryRegionIdentitySha256,
    fixedBytes 32 f.ramBlockIdentitySha256
  ]

def decode (bytes : ByteArray) : Except MemoryMutationError MemoryMutationFragmentV1 := do
  if bytes.size != MEMORY_MUTATION_FRAGMENT_V1_BYTES || !allZeroRange bytes 20 4 then
    throw .fragment
  let f : MemoryMutationFragmentV1 := {
    guestPhysicalStart := readU64LE bytes 0
    requestOffset := readU32LE bytes 8
    length := readU32LE bytes 12
    flags := readU32LE bytes 16
    memoryRegionOffset := readU64LE bytes 24
    ramBlockOffset := readU64LE bytes 32
    memoryRegionIdentitySha256 := readFixed bytes 40 32
    ramBlockIdentitySha256 := readFixed bytes 72 32
  }
  f.validate
  return f

end MemoryMutationFragmentV1

/-- One flattened writable-RAM mapping record (`104 B` fixed). -/
structure MemoryMappingRecordV1 where
  guestPhysicalStart : UInt64
  length : UInt64
  memoryRegionOffset : UInt64
  ramBlockOffset : UInt64
  flags : UInt32 := 0
  memoryRegionIdentitySha256 : ByteArray := zeroBytes 32
  ramBlockIdentitySha256 : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace MemoryMappingRecordV1

def validate (m : MemoryMappingRecordV1) : Except MemoryMutationError Unit :=
  if m.length == 0 ||
      (checkedAddU64 m.guestPhysicalStart (m.length - 1)).isNone ||
      (checkedAddU64 m.memoryRegionOffset (m.length - 1)).isNone ||
      (checkedAddU64 m.ramBlockOffset (m.length - 1)).isNone ||
      (m.flags &&& (~~~MEMORY_MAPPING_FLAGS_V1_MASK)) != 0 ||
      !isNonzeroHash32 m.memoryRegionIdentitySha256 ||
      !isNonzeroHash32 m.ramBlockIdentitySha256 then
    .error .mapping
  else
    .ok ()

def encode (m : MemoryMappingRecordV1) : ByteArray :=
  concatBytes [
    u64LE m.guestPhysicalStart,
    u64LE m.length,
    u64LE m.memoryRegionOffset,
    u64LE m.ramBlockOffset,
    u32LE m.flags,
    u32LE 0,
    fixedBytes 32 m.memoryRegionIdentitySha256,
    fixedBytes 32 m.ramBlockIdentitySha256
  ]

def decode (bytes : ByteArray) : Except MemoryMutationError MemoryMappingRecordV1 := do
  if bytes.size != MEMORY_MAPPING_RECORD_V1_BYTES || !allZeroRange bytes 36 4 then
    throw .mapping
  let m : MemoryMappingRecordV1 := {
    guestPhysicalStart := readU64LE bytes 0
    length := readU64LE bytes 8
    memoryRegionOffset := readU64LE bytes 16
    ramBlockOffset := readU64LE bytes 24
    flags := readU32LE bytes 32
    memoryRegionIdentitySha256 := readFixed bytes 40 32
    ramBlockIdentitySha256 := readFixed bytes 72 32
  }
  m.validate
  return m

end MemoryMappingRecordV1

/-- One contiguous dirty-page range within a RAMBlock (`48 B` fixed). -/
structure MemoryDirtyRangeV1 where
  ramBlockIdentitySha256 : ByteArray := zeroBytes 32
  ramBlockOffset : UInt64
  pageCount : UInt32
  pageSize : UInt32 := MEMORY_DIRTY_PAGE_BYTES_V1
  deriving BEq, DecidableEq

namespace MemoryDirtyRangeV1

def validate (d : MemoryDirtyRangeV1) : Except MemoryMutationError Unit :=
  let lenNat := d.pageCount.toNat * d.pageSize.toNat
  if !isNonzeroHash32 d.ramBlockIdentitySha256 ||
      d.pageSize != MEMORY_DIRTY_PAGE_BYTES_V1 ||
      d.ramBlockOffset % d.pageSize.toUInt64 != 0 ||
      lenNat == 0 ||
      d.ramBlockOffset.toNat + (lenNat - 1) >= 2 ^ 64 then
    .error .dirtyRange
  else
    .ok ()

def encode (d : MemoryDirtyRangeV1) : ByteArray :=
  concatBytes [
    fixedBytes 32 d.ramBlockIdentitySha256,
    u64LE d.ramBlockOffset,
    u32LE d.pageCount,
    u32LE d.pageSize
  ]

def decode (bytes : ByteArray) : Except MemoryMutationError MemoryDirtyRangeV1 := do
  if bytes.size != MEMORY_DIRTY_RANGE_V1_BYTES then throw .dirtyRange
  let d : MemoryDirtyRangeV1 := {
    ramBlockIdentitySha256 := readFixed bytes 0 32
    ramBlockOffset := readU64LE bytes 32
    pageCount := readU32LE bytes 40
    pageSize := readU32LE bytes 44
  }
  d.validate
  return d

end MemoryDirtyRangeV1

/-- Canonical SHA-256 precondition digest binding before/after/translation/mapping. -/
def memoryMutationPreconditionSha256
    (beforeSha afterSha translationSha mappingSha : ByteArray) : Sha256Digest :=
  Crucible.Crypto.Sha256.hashDomain MEMORY_MUTATION_PRECONDITION_DOMAIN
    (concatBytes [
      fixedBytes 32 beforeSha,
      fixedBytes 32 afterSha,
      fixedBytes 32 translationSha,
      fixedBytes 32 mappingSha
    ])

/-- Canonical SHA-256 of ascending non-overlapping GVA translation records. -/
def memoryTranslationSha256 (vcpuIndex : UInt32) (records : List MemoryTranslationRecordV1) :
    Except MemoryMutationError Sha256Digest := do
  if records.isEmpty then throw .translation
  let mut priorEnd : Option UInt64 := none
  let mut payload := u32LE vcpuIndex ++ u32LE (UInt32.ofNat records.length)
  for r in records do
    r.validate
    if let some pe := priorEnd then
      if r.virtualPageStart < pe then throw .translation
    match checkedAddU64 r.virtualPageStart r.pageSize with
    | none => throw .translation
    | some nextEnd => priorEnd := some nextEnd
    payload := payload ++ r.encode
  return Crucible.Crypto.Sha256.hashDomain Crucible.Crypto.Sha256.MEMORY_TRANSLATION_DOMAIN payload

/-- Canonical SHA-256 of ascending non-overlapping writable-RAM mappings. -/
def memoryMappingSha256 (records : List MemoryMappingRecordV1) :
    Except MemoryMutationError Sha256Digest := do
  if records.isEmpty || records.length > HARD_MEMORY_MAPPING_RECORDS then throw .mapping
  let mut priorEnd : Option UInt64 := none
  let mut payload := u32LE (UInt32.ofNat records.length)
  for r in records do
    r.validate
    if let some pe := priorEnd then
      if r.guestPhysicalStart < pe then throw .mapping
    match checkedAddU64 r.guestPhysicalStart r.length with
    | none => throw .mapping
    | some nextEnd => priorEnd := some nextEnd
    payload := payload ++ r.encode
  return Crucible.Crypto.Sha256.hashDomain Crucible.Crypto.Sha256.MEMORY_MAPPING_DOMAIN payload

/-- Canonical SHA-256 of strictly sorted, coalesced dirty-page ranges. -/
def memoryDirtyRangesSha256 (records : List MemoryDirtyRangeV1) :
    Except MemoryMutationError Sha256Digest := do
  if records.isEmpty then throw .dirtyRange
  let mut prior : Option MemoryDirtyRangeV1 := none
  let mut payload := u32LE (UInt32.ofNat records.length)
  for r in records do
    r.validate
    if let some prev := prior then
      let prevLen := prev.pageCount.toNat * prev.pageSize.toNat
      if prev.ramBlockOffset.toNat + prevLen >= 2 ^ 64 then throw .dirtyRange
      let prevEnd := UInt64.ofNat (prev.ramBlockOffset.toNat + prevLen)
      let idEq := r.ramBlockIdentitySha256 == prev.ramBlockIdentitySha256
      if idEq then
        if r.ramBlockOffset <= prevEnd then throw .dirtyRange
      else
        if !byteArrayLt prev.ramBlockIdentitySha256 r.ramBlockIdentitySha256 then
          throw .dirtyRange
    prior := some r
    payload := payload ++ r.encode
  return Crucible.Crypto.Sha256.hashDomain Crucible.Crypto.Sha256.MEMORY_DIRTY_PAGES_DOMAIN payload

/-- Complete verifiable memory-mutation evidence (`CRUCMER1`, 304 B header + records + inline bytes). -/
structure MemoryMutationEvidenceV1 where
  addressSpace : MemoryMutationAddressSpace
  transform : MemoryMutationTransformKind
  vcpuIndex : UInt32
  address : UInt64
  length : UInt32
  observedIcount : UInt64
  translations : List MemoryTranslationRecordV1 := []
  fragments : List MemoryMutationFragmentV1 := []
  mappings : List MemoryMappingRecordV1 := []
  dirtyRanges : List MemoryDirtyRangeV1 := []
  beforeSha256 : ByteArray := zeroBytes 32
  afterSha256 : ByteArray := zeroBytes 32
  mappingGenerationSha256 : ByteArray := zeroBytes 32
  dirtyPagesSha256 : ByteArray := zeroBytes 32
  invalidatedStart : Option UInt64 := none
  invalidatedEnd : Option UInt64 := none
  targetNodeHash : ByteArray := zeroBytes 32
  nodeFingerprint : ByteArray := zeroBytes 32
  beforeBytes : ByteArray := ByteArray.empty
  afterBytes : ByteArray := ByteArray.empty
  deriving BEq, DecidableEq

namespace MemoryMutationEvidenceV1

/-- Returns the canonical translation SHA-256, or 32 zero bytes for GPA evidence. -/
def translationSha256 (e : MemoryMutationEvidenceV1) : Except MemoryMutationError ByteArray :=
  if e.translations.isEmpty then .ok (zeroBytes 32)
  else return (← memoryTranslationSha256 e.vcpuIndex e.translations).bytes

/-- Computes the canonical post-mutation boundary fingerprint (`expected_node_fingerprint`). -/
def expectedNodeFingerprint (e : MemoryMutationEvidenceV1) :
    Except MemoryMutationError Sha256Digest := do
  let transSha ← e.translationSha256
  let hasInv : UInt8 := if e.invalidatedStart.isSome then 1 else 0
  let payload := concatBytes [
    fixedBytes 32 e.targetNodeHash,
    u64LE e.observedIcount,
    u16LE e.addressSpace.toU16,
    u16LE e.transform.toU16,
    u32LE e.vcpuIndex,
    u64LE e.address,
    u32LE e.length,
    fixedBytes 32 e.beforeSha256,
    fixedBytes 32 e.afterSha256,
    fixedBytes 32 transSha,
    fixedBytes 32 e.mappingGenerationSha256,
    fixedBytes 32 e.dirtyPagesSha256,
    u8Byte hasInv,
    u64LE (e.invalidatedStart.getD 0),
    u64LE (e.invalidatedEnd.getD 0)
  ]
  return Crucible.Crypto.Sha256.hashDomain
    Crucible.Crypto.Sha256.MEMORY_BOUNDARY_FINGERPRINT_DOMAIN payload

/-- Validates TB-invalidation flags and `[invalidatedStart, invalidatedEnd]` bounds. -/
def validateTbInvalidation (e : MemoryMutationEvidenceV1) : Except MemoryMutationError Unit := do
  let mut expectedStart : Option UInt64 := none
  let mut expectedEnd : Option UInt64 := none
  for frag in e.fragments do
    let invalidated := (frag.flags &&& MEMORY_MUTATION_FRAGMENT_TB_INVALIDATED) != 0
    let requiresInv ← match e.addressSpace with
      | .guestPhysical => pure true
      | .guestVirtual => do
        let some vStart := checkedAddU64 e.address frag.requestOffset.toUInt64
          | throw .invalidation
        let some vEnd := checkedAddU64 vStart frag.length.toUInt64
          | throw .invalidation
        let execHit := e.translations.any fun r =>
          match checkedAddU64 r.virtualPageStart r.pageSize with
          | none => false
          | some pEnd =>
            vStart >= r.virtualPageStart && vEnd <= pEnd &&
              (r.permissions &&& MEMORY_TRANSLATION_PERMISSION_EXECUTE) != 0
        pure execHit
    if requiresInv && !invalidated then
      throw .invalidation
    if invalidated then
      if frag.length == 0 then throw .invalidation
      let some fragEnd := checkedAddU64 frag.guestPhysicalStart (frag.length.toUInt64 - 1)
        | throw .invalidation
      expectedStart := some (match expectedStart with
        | none => frag.guestPhysicalStart
        | some s => min s frag.guestPhysicalStart)
      expectedEnd := some (match expectedEnd with
        | none => fragEnd
        | some p => max p fragEnd)
  if e.invalidatedStart != expectedStart || e.invalidatedEnd != expectedEnd then
    throw .invalidation
  return ()

/-- Encodes the exact 304-byte fixed `CRUCMER1` evidence header. -/
def encodeHeader (e : MemoryMutationEvidenceV1) (translationSha : ByteArray) : ByteArray :=
  let fInline : UInt16 := if e.beforeBytes.size != 0 then MEMORY_MUTATION_EVIDENCE_FLAG_INLINE_BYTES else 0
  let fTb : UInt16 := if e.invalidatedStart.isSome then MEMORY_MUTATION_EVIDENCE_FLAG_TB_INVALIDATED else 0
  let flags : UInt16 := fInline ||| fTb
  concatBytes [
    MEMORY_MUTATION_EVIDENCE_MAGIC_V1,
    u16LE MEMORY_MUTATION_EVIDENCE_VERSION_V1,
    u16LE flags,
    u16LE e.addressSpace.toU16,
    u16LE e.transform.toU16,
    u32LE e.vcpuIndex,
    u32LE e.length,
    u64LE e.address,
    u64LE e.observedIcount,
    u32LE (UInt32.ofNat e.translations.length),
    u32LE (UInt32.ofNat e.fragments.length),
    u32LE (UInt32.ofNat e.mappings.length),
    u32LE (UInt32.ofNat e.dirtyRanges.length),
    u32LE (UInt32.ofNat e.beforeBytes.size),
    u32LE 0,
    fixedBytes 32 e.beforeSha256,
    fixedBytes 32 e.afterSha256,
    fixedBytes 32 translationSha,
    fixedBytes 32 e.mappingGenerationSha256,
    fixedBytes 32 e.dirtyPagesSha256,
    u64LE (e.invalidatedStart.getD 0),
    u64LE (e.invalidatedEnd.getD 0),
    fixedBytes 32 e.targetNodeHash,
    fixedBytes 32 e.nodeFingerprint
  ]

/-- Lexicographic order on raw dirty-page intervals `(ramBlockId, start, end)`. -/
private def dirtyIntervalLt (a b : ByteArray × UInt64 × UInt64) : Bool :=
  if a.1 != b.1 then byteArrayLt a.1 b.1
  else if a.2.1 != b.2.1 then a.2.1 < b.2.1
  else a.2.2 < b.2.2

/-- Deterministic insertion sort for dirty-page intervals. -/
private def sortDirtyIntervals :
    List (ByteArray × UInt64 × UInt64) → List (ByteArray × UInt64 × UInt64)
  | [] => []
  | x :: xs =>
    let rec ins (y : ByteArray × UInt64 × UInt64) :
        List (ByteArray × UInt64 × UInt64) → List (ByteArray × UInt64 × UInt64)
      | [] => [y]
      | z :: zs => if dirtyIntervalLt y z then y :: z :: zs else z :: ins y zs
    ins x (sortDirtyIntervals xs)

/-- Derives the exact sorted, coalesced 4 KiB dirty-page ranges for RAM fragments
matching `fault_memory_evidence/mapping.rs::memory_dirty_ranges_for_fragments`. -/
def memoryDirtyRangesForFragments (fragments : List MemoryMutationFragmentV1) :
    Except MemoryMutationError (List MemoryDirtyRangeV1) := do
  let pageSize : Nat := MEMORY_DIRTY_PAGE_BYTES_V1.toNat
  let mut rawRev : List (ByteArray × UInt64 × UInt64) := []
  for frag in fragments do
    frag.validate
    let lastNat := frag.ramBlockOffset.toNat + (frag.length.toNat - 1)
    if lastNat >= 2 ^ 64 then throw .dirtyRange
    let startNat := (frag.ramBlockOffset.toNat / pageSize) * pageSize
    let endNat := (lastNat / pageSize + 1) * pageSize
    if endNat >= 2 ^ 64 then throw .dirtyRange
    rawRev := (frag.ramBlockIdentitySha256, UInt64.ofNat startNat, UInt64.ofNat endNat) :: rawRev
  let sorted := sortDirtyIntervals rawRev.reverse
  let rec coalesce (acc : List (ByteArray × UInt64 × UInt64)) :
      List (ByteArray × UInt64 × UInt64) → List (ByteArray × UInt64 × UInt64)
    | [] => acc.reverse
    | (id, s, e) :: rest =>
      match acc with
      | (prevId, prevS, prevE) :: tail =>
        if prevId == id && s <= prevE then
          coalesce ((prevId, prevS, max prevE e) :: tail) rest
        else
          coalesce ((id, s, e) :: acc) rest
      | [] => coalesce [(id, s, e)] rest
  let merged := coalesce [] sorted
  let mut outRev : List MemoryDirtyRangeV1 := []
  for (id, s, e) in merged do
    let pagesNat := (e.toNat - s.toNat) / pageSize
    if pagesNat >= 2 ^ 32 then throw .dirtyRange
    let range : MemoryDirtyRangeV1 := {
      ramBlockIdentitySha256 := id
      ramBlockOffset := s
      pageCount := UInt32.ofNat pagesNat
      pageSize := MEMORY_DIRTY_PAGE_BYTES_V1
    }
    range.validate
    outRev := range :: outRev
  return outRev.reverse

/-- Validates digests, fragment coverage, coalesced 4 KiB dirty ranges,
fragment-to-mapping containment, GPA/GVA address-space context and translation
coverage, and TB invalidation matching `fault_memory_evidence/evidence.rs`. -/
def validate (e : MemoryMutationEvidenceV1) : Except MemoryMutationError Unit := do
  let len := e.length.toNat
  let inline := e.beforeBytes.size != 0 || e.afterBytes.size != 0
  if len == 0 || !isNonzeroHash32 e.targetNodeHash then throw .digest
  if inline then
    if len > MEMORY_MUTATION_EVIDENCE_INLINE_BYTES ||
        e.beforeBytes.size != len || e.afterBytes.size != len ||
        (Crucible.Crypto.Sha256.hash e.beforeBytes).bytes != e.beforeSha256 ||
        (Crucible.Crypto.Sha256.hash e.afterBytes).bytes != e.afterSha256 then
      throw .digest
  else
    if !isNonzeroHash32 e.beforeSha256 || !isNonzeroHash32 e.afterSha256 then
      throw .digest
  let mapSha ← memoryMappingSha256 e.mappings
  let dirtySha ← memoryDirtyRangesSha256 e.dirtyRanges
  let fp ← e.expectedNodeFingerprint
  if mapSha.bytes != e.mappingGenerationSha256 ||
      dirtySha.bytes != e.dirtyPagesSha256 ||
      fp.bytes != e.nodeFingerprint then
    throw .digest
  if e.fragments.isEmpty then throw .fragment
  let mut expectedOff : UInt32 := 0
  for frag in e.fragments do
    frag.validate
    if frag.requestOffset != expectedOff then throw .fragment
    match checkedAddU32 expectedOff frag.length with
    | none => throw .fragment
    | some next => expectedOff := next
  if expectedOff != e.length then throw .fragment
  -- Dirty ranges must match the exact coalesced 4 KiB pages of `fragments`.
  let derivedDirty ← memoryDirtyRangesForFragments e.fragments
  if derivedDirty != e.dirtyRanges then
    throw .dirtyRange
  -- Every fragment must be contained within a matching mapping record.
  let allMapped := e.fragments.all fun frag =>
    e.mappings.any fun m =>
      frag.guestPhysicalStart >= m.guestPhysicalStart &&
      (match checkedAddU64 frag.guestPhysicalStart frag.length.toUInt64,
             checkedAddU64 m.guestPhysicalStart m.length with
       | some fEnd, some mEnd => fEnd <= mEnd
       | _, _ => false) &&
      frag.memoryRegionIdentitySha256 == m.memoryRegionIdentitySha256 &&
      frag.ramBlockIdentitySha256 == m.ramBlockIdentitySha256 &&
      frag.memoryRegionOffset ==
        m.memoryRegionOffset + (frag.guestPhysicalStart - m.guestPhysicalStart) &&
      frag.ramBlockOffset ==
        m.ramBlockOffset + (frag.guestPhysicalStart - m.guestPhysicalStart)
  if !allMapped then
    throw .mapping
  match e.addressSpace with
  | .guestPhysical =>
    if e.vcpuIndex != MEMORY_MUTATION_NO_VCPU || !e.translations.isEmpty then
      throw .translation
    let gpaOk := e.fragments.all fun frag =>
      checkedAddU64 e.address frag.requestOffset.toUInt64 == some frag.guestPhysicalStart
    if !gpaOk then
      throw .fragment
  | .guestVirtual =>
    if e.vcpuIndex == MEMORY_MUTATION_NO_VCPU || e.translations.isEmpty then
      throw .translation
  if !e.translations.isEmpty then
    let rwMask := MEMORY_TRANSLATION_PERMISSION_READ ||| MEMORY_TRANSLATION_PERMISSION_WRITE
    let mut reqOff : UInt32 := 0
    for rec in e.translations do
      rec.validate
      let some vAddr := checkedAddU64 e.address reqOff.toUInt64
        | throw .translation
      let some pEnd := checkedAddU64 rec.virtualPageStart rec.pageSize
        | throw .translation
      let remaining := e.length.toNat - reqOff.toNat
      if vAddr < rec.virtualPageStart then
        throw .translation
      let avail := pEnd.toNat - vAddr.toNat
      let expectedCovered := min avail remaining
      if expectedCovered != rec.coveredBytes.toNat ||
          (rec.permissions &&& rwMask) != rwMask then
        throw .translation
      let some nextOff := checkedAddU32 reqOff rec.coveredBytes
        | throw .translation
      reqOff := nextOff
    if reqOff != e.length then
      throw .translation
    let fragsCovered := e.fragments.all fun frag =>
      match checkedAddU64 e.address frag.requestOffset.toUInt64 with
      | none => false
      | some vAddr =>
        e.translations.any fun rec =>
          match checkedAddU64 rec.virtualPageStart rec.pageSize,
                checkedAddU64 vAddr frag.length.toUInt64,
                checkedAddU64 rec.physicalPageStart (vAddr - rec.virtualPageStart) with
          | some pEnd, some vEnd, some gpa =>
            vAddr >= rec.virtualPageStart && vAddr < pEnd && vEnd <= pEnd &&
              gpa == frag.guestPhysicalStart
          | _, _, _ => false
    if !fragsCovered then
      throw .translation
  e.validateTbInvalidation
  return ()

/-- Encodes validated `CRUCMER1` memory-mutation evidence. -/
def encode (e : MemoryMutationEvidenceV1) : Except MemoryMutationError ByteArray := do
  e.validate
  let transSha ← e.translationSha256
  let body :=
    e.translations.foldl (fun acc r => acc ++ r.encode) ByteArray.empty ++
    e.fragments.foldl (fun acc r => acc ++ r.encode) ByteArray.empty ++
    e.mappings.foldl (fun acc r => acc ++ r.encode) ByteArray.empty ++
    e.dirtyRanges.foldl (fun acc r => acc ++ r.encode) ByteArray.empty ++
    e.beforeBytes ++ e.afterBytes
  if MEMORY_MUTATION_EVIDENCE_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  return e.encodeHeader transSha ++ body

/-- Decodes and validates a `CRUCMER1` evidence payload. -/
def decode (bytes : ByteArray) : Except MemoryMutationError MemoryMutationEvidenceV1 := do
  if bytes.size < MEMORY_MUTATION_EVIDENCE_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != MEMORY_MUTATION_EVIDENCE_MAGIC_V1 ||
      readU16LE bytes 8 != MEMORY_MUTATION_EVIDENCE_VERSION_V1 ||
      !allZeroRange bytes 60 4 then
    throw .framing
  let flags := readU16LE bytes 10
  if (flags &&& (~~~MEMORY_MUTATION_EVIDENCE_FLAGS_V1_MASK)) != 0 then
    throw .framing
  let tCount := (readU32LE bytes 40).toNat
  let fCount := (readU32LE bytes 44).toNat
  let mCount := (readU32LE bytes 48).toNat
  let dCount := (readU32LE bytes 52).toNat
  let inlineLen := (readU32LE bytes 56).toNat
  let hasInline := (flags &&& MEMORY_MUTATION_EVIDENCE_FLAG_INLINE_BYTES) != 0
  let hasTb := (flags &&& MEMORY_MUTATION_EVIDENCE_FLAG_TB_INVALIDATED) != 0
  if hasInline != (inlineLen != 0) || (!hasTb && !allZeroRange bytes 224 16) then
    throw .invalidation
  let tEnd := MEMORY_MUTATION_EVIDENCE_HEADER_V1_BYTES + tCount * MEMORY_TRANSLATION_RECORD_V1_BYTES
  let fEnd := tEnd + fCount * MEMORY_MUTATION_FRAGMENT_V1_BYTES
  let mEnd := fEnd + mCount * MEMORY_MAPPING_RECORD_V1_BYTES
  let dEnd := mEnd + dCount * MEMORY_DIRTY_RANGE_V1_BYTES
  let expected := dEnd + inlineLen * 2
  if expected != bytes.size || expected > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  let translations ← (splitChunks bytes MEMORY_MUTATION_EVIDENCE_HEADER_V1_BYTES tCount
    MEMORY_TRANSLATION_RECORD_V1_BYTES).mapM MemoryTranslationRecordV1.decode
  let fragments ← (splitChunks bytes tEnd fCount
    MEMORY_MUTATION_FRAGMENT_V1_BYTES).mapM MemoryMutationFragmentV1.decode
  let mappings ← (splitChunks bytes fEnd mCount
    MEMORY_MAPPING_RECORD_V1_BYTES).mapM MemoryMappingRecordV1.decode
  let dirtyRanges ← (splitChunks bytes mEnd dCount
    MEMORY_DIRTY_RANGE_V1_BYTES).mapM MemoryDirtyRangeV1.decode
  let asTag := readU16LE bytes 12
  let addressSpace ← match MemoryMutationAddressSpace.fromU16 asTag with
    | some v => .ok v
    | none => .error (.addressSpace asTag)
  let trTag := readU16LE bytes 14
  let transform ← match MemoryMutationTransformKind.fromU16 trTag with
    | some v => .ok v
    | none => .error (.transform trTag)
  let ev : MemoryMutationEvidenceV1 := {
    addressSpace
    transform
    vcpuIndex := readU32LE bytes 16
    length := readU32LE bytes 20
    address := readU64LE bytes 24
    observedIcount := readU64LE bytes 32
    translations
    fragments
    mappings
    dirtyRanges
    beforeSha256 := readFixed bytes 64 32
    afterSha256 := readFixed bytes 96 32
    mappingGenerationSha256 := readFixed bytes 160 32
    dirtyPagesSha256 := readFixed bytes 192 32
    invalidatedStart := if hasTb then some (readU64LE bytes 224) else none
    invalidatedEnd := if hasTb then some (readU64LE bytes 232) else none
    targetNodeHash := readFixed bytes 240 32
    nodeFingerprint := readFixed bytes 272 32
    beforeBytes := readFixed bytes dEnd inlineLen
    afterBytes := readFixed bytes (dEnd + inlineLen) inlineLen
  }
  let expectedTransSha ← ev.translationSha256
  if readFixed bytes 128 32 != expectedTransSha then
    throw .digest
  ev.validate
  return ev

end MemoryMutationEvidenceV1

/-- One action and its evidence inside an atomic batch (`CRUMBAV1`). -/
structure MemoryMutationBatchEvidenceActionV1 where
  actionHash : ByteArray := zeroBytes 32
  evidence : MemoryMutationEvidenceV1
  deriving BEq, DecidableEq

/-- Canonical evidence for a prepared or applied atomic batch (`CRUMBAV1`, 80 B header). -/
structure MemoryMutationBatchEvidenceV1 where
  actions : List MemoryMutationBatchEvidenceActionV1
  preconditionSha256 : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace MemoryMutationBatchEvidenceV1

/-- Validates action count, unique nonzero identities, and cumulative `<= 16 MiB`. -/
def validateEvidenceSet (actions : List MemoryMutationBatchEvidenceActionV1) :
    Except MemoryMutationError Unit := do
  if actions.isEmpty || actions.length > MEMORY_MUTATION_BATCH_MAX_ACTIONS then
    throw .count
  let hashes := actions.map (·.actionHash)
  if !hashes.all isNonzeroHash32 || !allDistinct hashes then
    throw .actionIdentity
  let totalBytes := actions.foldl (fun acc a => acc + a.evidence.length.toNat) 0
  if totalBytes > MEMORY_MUTATION_BATCH_MAX_CHANGED_BYTES then
    throw .length
  return ()

/-- Ordered SHA-256 aggregate of per-action before-state (`after = false`) or after-state (`after = true`). -/
def stateSha256 (b : MemoryMutationBatchEvidenceV1) (after : Bool) :
    Except MemoryMutationError Sha256Digest := do
  validateEvidenceSet b.actions
  let domain := if after then Crucible.Crypto.Sha256.MEMORY_BATCH_AFTER_DOMAIN
                else Crucible.Crypto.Sha256.MEMORY_BATCH_BEFORE_DOMAIN
  let mut payload := u32LE (UInt32.ofNat b.actions.length)
  for a in b.actions do
    let stateDigest := if after then a.evidence.afterSha256 else a.evidence.beforeSha256
    payload := payload ++ fixedBytes 32 a.actionHash ++ fixedBytes 32 stateDigest
  return Crucible.Crypto.Sha256.hashDomain domain payload

/-- Ordered SHA-256 aggregate of all per-action before-state digests. -/
def beforeSha256 (b : MemoryMutationBatchEvidenceV1) : Except MemoryMutationError Sha256Digest :=
  b.stateSha256 false

/-- Ordered SHA-256 aggregate of all per-action after-state digests. -/
def afterSha256 (b : MemoryMutationBatchEvidenceV1) : Except MemoryMutationError Sha256Digest :=
  b.stateSha256 true

/-- Computes the SHA-256 batch precondition authorization digest (`expected_precondition_sha256`). -/
def expectedPreconditionSha256 (b : MemoryMutationBatchEvidenceV1) :
    Except MemoryMutationError Sha256Digest := do
  validateEvidenceSet b.actions
  let mut payload := u32LE (UInt32.ofNat b.actions.length)
  for a in b.actions do
    let transSha ← a.evidence.translationSha256
    let precond := memoryMutationPreconditionSha256
      a.evidence.beforeSha256 a.evidence.afterSha256 transSha a.evidence.mappingGenerationSha256
    payload := payload ++ fixedBytes 32 a.actionHash ++ precond.bytes
  return Crucible.Crypto.Sha256.hashDomain
    Crucible.Crypto.Sha256.MEMORY_BATCH_PRECONDITION_DOMAIN payload

/-- Encodes the exact 80-byte fixed `CRUMBAV1` batch-evidence header. -/
def encodeHeader (b : MemoryMutationBatchEvidenceV1) (recordsLen : UInt32) : ByteArray :=
  concatBytes [
    MEMORY_MUTATION_BATCH_EVIDENCE_MAGIC_V1,
    u16LE MEMORY_MUTATION_BATCH_EVIDENCE_VERSION_V1,
    u16LE 0,
    u32LE (UInt32.ofNat b.actions.length),
    fixedBytes 32 b.preconditionSha256,
    u32LE recordsLen,
    zeroBytes 28
  ]

/-- Encodes validated `CRUMBAV1` batch evidence. -/
def encode (b : MemoryMutationBatchEvidenceV1) : Except MemoryMutationError ByteArray := do
  let expected ← b.expectedPreconditionSha256
  if b.preconditionSha256 != expected.bytes then
    throw .precondition
  let mut records := ByteArray.empty
  for a in b.actions do
    let ev ← a.evidence.encode
    records := records ++ encodeBatchRecordHeader a.actionHash (UInt32.ofNat ev.size) ++ ev
  let total := MEMORY_MUTATION_BATCH_EVIDENCE_HEADER_V1_BYTES + records.size
  if total > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  return b.encodeHeader (UInt32.ofNat records.size) ++ records

/-- Decodes and validates a `CRUMBAV1` batch evidence payload. -/
def decode (bytes : ByteArray) : Except MemoryMutationError MemoryMutationBatchEvidenceV1 := do
  if bytes.size < MEMORY_MUTATION_BATCH_EVIDENCE_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != MEMORY_MUTATION_BATCH_EVIDENCE_MAGIC_V1 ||
      readU16LE bytes 8 != MEMORY_MUTATION_BATCH_EVIDENCE_VERSION_V1 ||
      readU16LE bytes 10 != 0 ||
      !allZeroRange bytes 52 28 then
    throw .framing
  let count := (readU32LE bytes 12).toNat
  let recordsLen := (readU32LE bytes 48).toNat
  if count == 0 || count > MEMORY_MUTATION_BATCH_MAX_ACTIONS ||
      MEMORY_MUTATION_BATCH_EVIDENCE_HEADER_V1_BYTES + recordsLen != bytes.size ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .length
  let rec parseRecords (rem offset : Nat) (acc : List MemoryMutationBatchEvidenceActionV1) :
      Except MemoryMutationError (List MemoryMutationBatchEvidenceActionV1 × Nat) :=
    match rem with
    | 0 => .ok (acc.reverse, offset)
    | r + 1 => do
      let hdrEnd := offset + MEMORY_MUTATION_BATCH_EVIDENCE_RECORD_V1_BYTES
      if hdrEnd > bytes.size then throw .length
      if !allZeroRange bytes (offset + 36) 4 then throw .framing
      let actionHash := readFixed bytes offset 32
      let evLen := (readU32LE bytes (offset + 32)).toNat
      let evEnd := hdrEnd + evLen
      if evEnd > bytes.size then throw .length
      let evidence ← MemoryMutationEvidenceV1.decode (readFixed bytes hdrEnd evLen)
      parseRecords r evEnd ({ actionHash, evidence } :: acc)
  let (actions, endOff) ← parseRecords count MEMORY_MUTATION_BATCH_EVIDENCE_HEADER_V1_BYTES []
  if endOff != bytes.size then throw .length
  let value : MemoryMutationBatchEvidenceV1 := {
    actions
    preconditionSha256 := readFixed bytes 16 32
  }
  let expected ← value.expectedPreconditionSha256
  if !isNonzeroHash32 value.preconditionSha256 || expected.bytes != value.preconditionSha256 then
    throw .precondition
  return value

end MemoryMutationBatchEvidenceV1

/-! ## Section 3: Fault event stream (`FaultEventHeaderV1`, `FaultEventSlotV1`) & terminal evidence -/

def FAULT_EVENT_HEADER_V1_BYTES : Nat := 320
def FAULT_EVENT_SLOT_V1_BYTES : Nat := 384
def FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1 : ByteArray := magicBytes "CRUCQFL1"
def FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1 : ByteArray := magicBytes "CRUCLIM1"
def FAULT_TERMINAL_EVIDENCE_V1_BYTES : Nat := 128

/-- Error decoding or authenticating a fault event header or slot (`FaultEventError`). -/
inductive FaultEventError where
  | headerLength
  | version
  | commandKind
  | outcome (tag : UInt16)
  | reserved
  | bounds
  | payloadDigest
  | evidenceDigest
  | invariant
  deriving BEq, DecidableEq, Repr

/-- Architecture/device disposition proved by one event (`#[repr(u16)]`, `1..6`). -/
inductive FaultEventOutcomeV1 where
  | applied
  | suppressed
  | corrected
  | error
  | passed
  | recovered
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultEventOutcomeV1

def toU16 : FaultEventOutcomeV1 → UInt16
  | .applied => 1
  | .suppressed => 2
  | .corrected => 3
  | .error => 4
  | .passed => 5
  | .recovered => 6

def fromU16 : UInt16 → Except FaultEventError FaultEventOutcomeV1
  | 1 => .ok .applied
  | 2 => .ok .suppressed
  | 3 => .ok .corrected
  | 4 => .ok .error
  | 5 => .ok .passed
  | 6 => .ok .recovered
  | v => .error (.outcome v)

end FaultEventOutcomeV1

/-- Returns `true` iff `k` is a non-control command kind allowed to emit events. -/
def isEventCommandKind : FaultCommandKind → Bool
  | .queryCapabilities | .boundaryProbe | .queryTargetManifest => false
  | _ => true

/-- Authenticated fixed envelope for one QEMU fault-rule event (exact 320 B). -/
structure FaultEventHeaderV1 where
  commandKind : FaultCommandKind
  outcome : FaultEventOutcomeV1
  eventSequence : UInt64
  ruleCommandSequence : UInt64
  observedIcount : UInt64 := 0
  modelPhase : UInt16
  targetKind : UInt16
  generation : UInt64
  bindingHash : ByteArray := zeroBytes 32
  opportunityHash : ByteArray := zeroBytes 32
  actionHash : ByteArray := zeroBytes 32
  targetHash : ByteArray := zeroBytes 32
  beforeHash : ByteArray := zeroBytes 32
  afterHash : ByteArray := zeroBytes 32
  evidenceHash : ByteArray := zeroBytes 32
  payloadHash : ByteArray := (Crucible.Crypto.Blake3.hash ByteArray.empty).bytes
  payloadOffset : UInt64 := 0
  payloadLength : UInt32 := 0
  deriving BEq, DecidableEq

namespace FaultEventHeaderV1

/-- Validates event header invariants, including `Passed → beforeHash == afterHash`. -/
def validate (h : FaultEventHeaderV1) : Except FaultEventError Unit :=
  if !isEventCommandKind h.commandKind then
    .error .commandKind
  else if h.eventSequence == 0 ||
      h.ruleCommandSequence == 0 ||
      h.modelPhase == 0 ||
      h.targetKind == 0 ||
      h.generation == 0 ||
      !isNonzeroHash32 h.bindingHash ||
      !isNonzeroHash32 h.actionHash ||
      !isNonzeroHash32 h.targetHash ||
      h.payloadLength > HARD_FAULT_PAYLOAD_BYTES ||
      (h.payloadLength == 0 && h.payloadOffset != 0) then
    .error .invariant
  else if h.outcome == .passed && h.beforeHash != h.afterHash then
    .error .invariant
  else
    .ok ()

/-- Structural well-formedness predicate for `FaultEventHeaderV1` roundtrip proofs. -/
def WellFormed (h : FaultEventHeaderV1) : Prop :=
  h.validate = .ok () ∧
  h.bindingHash.size = 32 ∧
  h.opportunityHash.size = 32 ∧
  h.actionHash.size = 32 ∧
  h.targetHash.size = 32 ∧
  h.beforeHash.size = 32 ∧
  h.afterHash.size = 32 ∧
  h.evidenceHash.size = 32 ∧
  h.payloadHash.size = 32

/-- Dual-digest payload authentication: BLAKE3 (`payloadHash`) and SHA-256 (`evidenceHash`). -/
def authenticatePayload (h : FaultEventHeaderV1) (payload : ByteArray) :
    Except FaultEventError Unit :=
  if (Crucible.Crypto.Blake3.hash payload).bytes != h.payloadHash then
    .error .payloadDigest
  else if (Crucible.Crypto.Sha256.hash payload).bytes != h.evidenceHash then
    .error .evidenceDigest
  else
    .ok ()

/-- Encodes `FaultEventHeaderV1` into an exact 320-byte little-endian array. -/
def encode (h : FaultEventHeaderV1) : ByteArray :=
  concatBytes [
    u16LE FAULT_COMMAND_ABI_MAJOR,
    u16LE FAULT_COMMAND_ABI_MINOR,
    u16LE h.commandKind.toU16,
    u16LE h.outcome.toU16,
    u32LE FAULT_COMMAND_SEMANTIC_VERSION,
    u64LE h.eventSequence,
    u64LE h.ruleCommandSequence,
    u64LE h.observedIcount,
    u16LE h.modelPhase,
    u16LE h.targetKind,
    u64LE h.generation,
    fixedBytes 32 h.bindingHash,
    fixedBytes 32 h.opportunityHash,
    fixedBytes 32 h.actionHash,
    fixedBytes 32 h.targetHash,
    fixedBytes 32 h.beforeHash,
    fixedBytes 32 h.afterHash,
    fixedBytes 32 h.evidenceHash,
    fixedBytes 32 h.payloadHash,
    u64LE h.payloadOffset,
    u32LE h.payloadLength,
    u32LE 0
  ]

/-- Decodes and validates a 320-byte `FaultEventHeaderV1`. -/
def decodeHeader (bytes : ByteArray) : Except FaultEventError FaultEventHeaderV1 := do
  if bytes.size != FAULT_EVENT_HEADER_V1_BYTES then
    throw .headerLength
  if readU16LE bytes 0 != FAULT_COMMAND_ABI_MAJOR ||
      readU16LE bytes 2 != FAULT_COMMAND_ABI_MINOR then
    throw .version
  let commandKind ← match FaultCommandKind.fromU16 (readU16LE bytes 4) with
    | .ok k => .ok k
    | .error _ => .error .commandKind
  if !isEventCommandKind commandKind then
    throw .commandKind
  let outcome ← FaultEventOutcomeV1.fromU16 (readU16LE bytes 6)
  if readU32LE bytes 8 != FAULT_COMMAND_SEMANTIC_VERSION then
    throw .version
  if readU32LE bytes 316 != 0 then
    throw .reserved
  let value : FaultEventHeaderV1 := {
    commandKind
    outcome
    eventSequence := readU64LE bytes 12
    ruleCommandSequence := readU64LE bytes 20
    observedIcount := readU64LE bytes 28
    modelPhase := readU16LE bytes 36
    targetKind := readU16LE bytes 38
    generation := readU64LE bytes 40
    bindingHash := readFixed bytes 48 32
    opportunityHash := readFixed bytes 80 32
    actionHash := readFixed bytes 112 32
    targetHash := readFixed bytes 144 32
    beforeHash := readFixed bytes 176 32
    afterHash := readFixed bytes 208 32
    evidenceHash := readFixed bytes 240 32
    payloadHash := readFixed bytes 272 32
    payloadOffset := readU64LE bytes 304
    payloadLength := readU32LE bytes 312
  }
  value.validate
  return value

/-- Decodes a 320-byte event header, slices its arena payload, and checks both digests. -/
def decode (bytes payloadRegion : ByteArray) :
    Except FaultEventError (FaultEventHeaderV1 × ByteArray) := do
  let hdr ← decodeHeader bytes
  let payload ← match payloadSlice payloadRegion hdr.payloadOffset hdr.payloadLength with
    | .ok p => .ok p
    | .error _ => .error .bounds
  hdr.authenticatePayload payload
  return (hdr, payload)

end FaultEventHeaderV1

/-- One event slot with arena reservation cursors (`384 B = 24 B + 320 B + 40 B reserved`). -/
structure FaultEventSlotV1 where
  reservationStart : UInt64 := 0
  payloadStart : UInt64 := 0
  reservationEnd : UInt64 := 0
  header : ByteArray := zeroBytes FAULT_EVENT_HEADER_V1_BYTES
  deriving BEq, DecidableEq

namespace FaultEventSlotV1

/-- Encodes `FaultEventSlotV1` into an exact 384-byte little-endian array. -/
def encode (s : FaultEventSlotV1) : ByteArray :=
  concatBytes [
    u64LE s.reservationStart,
    u64LE s.payloadStart,
    u64LE s.reservationEnd,
    fixedBytes FAULT_EVENT_HEADER_V1_BYTES s.header,
    zeroBytes 40
  ]

/-- Decodes a 384-byte `FaultEventSlotV1`, failing closed on nonzero reserved tail. -/
def decode (bytes : ByteArray) : Except FaultEventError FaultEventSlotV1 := do
  if bytes.size != FAULT_EVENT_SLOT_V1_BYTES then
    throw .headerLength
  if !allZeroRange bytes 344 40 then
    throw .reserved
  return {
    reservationStart := readU64LE bytes 0
    payloadStart := readU64LE bytes 8
    reservationEnd := readU64LE bytes 16
    header := readFixed bytes 24 FAULT_EVENT_HEADER_V1_BYTES
  }

end FaultEventSlotV1

/-- Closed cause for replacement of an effect-specific event payload (`#[repr(u32)]`, `1..3`). -/
inductive FaultTerminalReasonV1 where
  | eventCapacity
  | evidenceLength
  | resourceLimit
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultTerminalReasonV1

def toU32 : FaultTerminalReasonV1 → UInt32
  | .eventCapacity => 1
  | .evidenceLength => 2
  | .resourceLimit => 3

def fromU32 : UInt32 → Except FaultAbiError FaultTerminalReasonV1
  | 1 => .ok .eventCapacity
  | 2 => .ok .evidenceLength
  | 3 => .ok .resourceLimit
  | _ => .error .capabilityInvariant

end FaultTerminalReasonV1

/-- Closed implementation resource reported by a resource-limit record (`#[repr(u16)]`, `1..8`). -/
inductive FaultTerminalResourceV1 where
  | eventSlots
  | arithmeticComposition
  | monotonicCounter
  | serviceRuleSlots
  | accumulatedServiceBytes
  | virtualTimeCoordinate
  | persistentSparseCells
  | exactEvidenceBytes
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultTerminalResourceV1

def toU16 : FaultTerminalResourceV1 → UInt16
  | .eventSlots => 1
  | .arithmeticComposition => 2
  | .monotonicCounter => 3
  | .serviceRuleSlots => 4
  | .accumulatedServiceBytes => 5
  | .virtualTimeCoordinate => 6
  | .persistentSparseCells => 7
  | .exactEvidenceBytes => 8

def fromU16Opt : UInt16 → Except FaultAbiError (Option FaultTerminalResourceV1)
  | 0 => .ok none
  | 1 => .ok (some .eventSlots)
  | 2 => .ok (some .arithmeticComposition)
  | 3 => .ok (some .monotonicCounter)
  | 4 => .ok (some .serviceRuleSlots)
  | 5 => .ok (some .accumulatedServiceBytes)
  | 6 => .ok (some .virtualTimeCoordinate)
  | 7 => .ok (some .persistentSparseCells)
  | 8 => .ok (some .exactEvidenceBytes)
  | _ => .error .capabilityInvariant

end FaultTerminalResourceV1

/-- Canonical terminal evidence for a fault-event transport failure (`128 B`, `CRUCQFL1` or `CRUCLIM1`). -/
structure FaultTerminalEvidenceV1 where
  reason : FaultTerminalReasonV1
  eventOccupancy : UInt32
  eventCapacity : UInt32
  attemptedOutcome : UInt16
  attemptedPayloadLength : UInt64 := 0
  attemptedPayloadSha256 : ByteArray := zeroBytes 32
  resource : Option FaultTerminalResourceV1 := none
  current : UInt64 := 0
  requested : UInt64 := 0
  configured : UInt64 := 0
  hard : UInt64 := 0
  deriving BEq, DecidableEq

namespace FaultTerminalEvidenceV1

/-- Returns the canonical 8-byte magic for `reason` (`CRUCLIM1` for `resourceLimit`, else `CRUCQFL1`). -/
def expectedMagic (r : FaultTerminalReasonV1) : ByteArray :=
  match r with
  | .resourceLimit => FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1
  | _ => FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1

/-- Returns `true` when `bytes` begins with `CRUCQFL1` or `CRUCLIM1`. -/
def hasMagic (bytes : ByteArray) : Bool :=
  bytes.size >= 8 &&
    (readFixed bytes 0 8 == FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1 ||
     readFixed bytes 0 8 == FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1)

/-- Validates terminal evidence invariants (`fault_terminal_evidence.rs::decode`). -/
def validate (t : FaultTerminalEvidenceV1) : Except FaultAbiError Unit :=
  let isRes := t.reason == .resourceLimit
  if isRes != t.resource.isSome ||
      t.eventCapacity < 2 ||
      t.attemptedOutcome < 1 || t.attemptedOutcome > 6 ||
      (t.reason == .eventCapacity && t.eventOccupancy < t.eventCapacity - 1) then
    .error .capabilityInvariant
  else
    .ok ()

/-- Structural well-formedness predicate for `FaultTerminalEvidenceV1` roundtrip proofs. -/
def WellFormed (t : FaultTerminalEvidenceV1) : Prop :=
  t.validate = .ok () ∧ t.attemptedPayloadSha256.size = 32

/-- Encodes `FaultTerminalEvidenceV1` into an exact 128-byte little-endian array. -/
def encode (t : FaultTerminalEvidenceV1) : ByteArray :=
  let resTag : UInt16 := match t.resource with
    | none => 0
    | some r => r.toU16
  concatBytes [
    expectedMagic t.reason,
    u32LE t.reason.toU32,
    u32LE t.eventOccupancy,
    u32LE t.eventCapacity,
    u16LE t.attemptedOutcome,
    u16LE 0,
    u64LE t.attemptedPayloadLength,
    fixedBytes 32 t.attemptedPayloadSha256,
    u16LE resTag,
    u16LE 1,
    u32LE 0,
    u64LE t.current,
    u64LE t.requested,
    u64LE t.configured,
    u64LE t.hard,
    zeroBytes 24
  ]

/-- Decodes and validates a 128-byte `CRUCQFL1` / `CRUCLIM1` terminal evidence record. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultTerminalEvidenceV1 := do
  if bytes.size != FAULT_TERMINAL_EVIDENCE_V1_BYTES then
    throw .headerLength
  if !allZeroRange bytes 22 2 || !allZeroRange bytes 68 4 || !allZeroRange bytes 104 24 then
    throw .reservedNonzero
  if readU16LE bytes 66 != 1 then
    throw .version
  let magic := readFixed bytes 0 8
  if magic != FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1 &&
      magic != FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1 then
    throw .capabilityInvariant
  let reason ← FaultTerminalReasonV1.fromU32 (readU32LE bytes 8)
  let resource ← FaultTerminalResourceV1.fromU16Opt (readU16LE bytes 64)
  if magic != expectedMagic reason then
    throw .capabilityInvariant
  let value : FaultTerminalEvidenceV1 := {
    reason
    eventOccupancy := readU32LE bytes 12
    eventCapacity := readU32LE bytes 16
    attemptedOutcome := readU16LE bytes 20
    attemptedPayloadLength := readU64LE bytes 24
    attemptedPayloadSha256 := readFixed bytes 32 32
    resource
    current := readU64LE bytes 72
    requested := readU64LE bytes 80
    configured := readU64LE bytes 88
    hard := readU64LE bytes 96
  }
  value.validate
  return value

end FaultTerminalEvidenceV1

/-! ## Section 4: All 6 Target Manifests (`CRUCRGM1`, `CRUCIRM1`, `CRUCHWM1`, `CRUCCLM2`, `CRUCACM1`, `CRUCFSM1`) -/

def FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1 : ByteArray := magicBytes "CRUCFTQ1"
def FAULT_TARGET_MANIFEST_QUERY_VERSION_V1 : UInt16 := 1
def FAULT_TARGET_MANIFEST_QUERY_V1_BYTES : Nat := 16

def FAULT_REGISTER_MANIFEST_MAGIC_V1 : ByteArray := magicBytes "CRUCRGM1"
def FAULT_REGISTER_MANIFEST_VERSION_V1 : UInt16 := 1
def FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES : Nat := 56
def FAULT_REGISTER_ROW_HEADER_V1_BYTES : Nat := 42

def FAULT_INTERRUPT_MANIFEST_MAGIC_V1 : ByteArray := magicBytes "CRUCIRM1"
def FAULT_INTERRUPT_MANIFEST_VERSION_V1 : UInt16 := 1
def FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES : Nat := 56
def FAULT_INTERRUPT_ROW_HEADER_V1_BYTES : Nat := 52

def FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1 : ByteArray := magicBytes "CRUCHWM1"
def FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1 : UInt16 := 1
def FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES : Nat := 56
def FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES : Nat := 88

def FAULT_CLOCK_MANIFEST_MAGIC_V2 : ByteArray := magicBytes "CRUCCLM2"
def FAULT_CLOCK_MANIFEST_VERSION_V2 : UInt16 := 2
def FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES : Nat := 56
def FAULT_CLOCK_ROW_HEADER_V2_BYTES : Nat := 64

def FAULT_ACCELERATOR_MANIFEST_MAGIC_V1 : ByteArray := magicBytes "CRUCACM1"
def FAULT_ACCELERATOR_MANIFEST_VERSION_V1 : UInt16 := 1
def FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES : Nat := 56
def FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES : Nat := 64

def FAULT_SYSTEM_MANIFEST_MAGIC_V1 : ByteArray := magicBytes "CRUCFSM1"
def FAULT_SYSTEM_MANIFEST_VERSION_V1 : UInt16 := 1
def FAULT_SYSTEM_MANIFEST_V1_BYTES : Nat := 160

def HARD_FAULT_TARGET_MANIFEST_ROWS : Nat := 4_096
def HARD_FAULT_TARGET_NAME_BYTES : Nat := 96
def HARD_FAULT_REGISTER_WIDTH_BITS : UInt32 := 65_536

def FAULT_REGISTER_CAPABILITY_IMPULSE : UInt32 := 1
def FAULT_REGISTER_CAPABILITY_PERSISTENT : UInt32 := 2
def FAULT_REGISTER_CAPABILITY_VMSTATE : UInt32 := 4
def FAULT_REGISTER_CAPABILITIES_V1_MASK : UInt32 := 7
def FAULT_REGISTER_SIDE_EFFECTS_V1_MASK : UInt32 := 0x3F

def INTERRUPT_PHASE_MASK_V1 : UInt64 :=
  ((1 : UInt64) <<< 22) ||| ((1 : UInt64) <<< 23) ||| ((1 : UInt64) <<< 25)

def CLOCK_PHASE_READ_BIT : UInt64 := (1 : UInt64) <<< 27
def CLOCK_PHASE_ARM_BIT : UInt64 := (1 : UInt64) <<< 28
def CLOCK_PHASE_FIRE_BIT : UInt64 := (1 : UInt64) <<< 29

def FAULT_HARDWARE_ERROR_VISIBILITY_TELEMETRY : UInt16 := 1
def FAULT_HARDWARE_ERROR_VISIBILITY_INTERRUPT : UInt16 := 2
def FAULT_HARDWARE_ERROR_VISIBILITY_EXCEPTION : UInt16 := 4
def FAULT_HARDWARE_ERROR_VISIBILITY_V1_MASK : UInt16 := 7
def FAULT_HARDWARE_ERROR_PRIVILEGE_V1_MASK : UInt16 := 0xF

/-- Decodes a UTF-8 slice of length `len` at `offset`, failing closed on bounds or invalid UTF-8. -/
def takeManifestUtf8 (bs : ByteArray) (offset len : Nat) : Except FaultAbiError String := do
  if offset + len > bs.size then
    throw .headerLength
  let slice := readFixed bs offset len
  match String.fromUTF8? slice with
  | some s => return s
  | none => throw .capabilityInvariant

/-- Decodes a 1-byte wire boolean (`0 => false`, `1 => true`). -/
def decodeManifestBool (bs : ByteArray) (offset : Nat) : Except FaultAbiError Bool :=
  match byteAt bs offset with
  | 0 => .ok false
  | 1 => .ok true
  | _ => .error .capabilityInvariant

/-- Lexicographic UTF-8 byte ordering on manifest row identifiers. -/
def stringBytesLt (a b : String) : Bool :=
  byteArrayLt a.toUTF8 b.toUTF8

/-! ### 4.0 `CRUCFTQ1` Target-Manifest Query (exact 16 B fixed) -/

/-- Canonical query payload requesting one closed target-manifest family (`CRUCFTQ1`, 16 B). -/
structure FaultTargetManifestQueryV1 where
  kind : FaultTargetManifestKind
  deriving BEq, DecidableEq, Repr

namespace FaultTargetManifestQueryV1

/-- Encodes a `CRUCFTQ1` target-manifest query into an exact 16-byte little-endian array. -/
def encode (q : FaultTargetManifestQueryV1) : ByteArray :=
  concatBytes [
    FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1,
    u16LE FAULT_TARGET_MANIFEST_QUERY_VERSION_V1,
    u16LE q.kind.toU16,
    zeroBytes 4
  ]

/-- Decodes and validates a 16-byte `CRUCFTQ1` target-manifest query. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultTargetManifestQueryV1 := do
  if bytes.size != FAULT_TARGET_MANIFEST_QUERY_V1_BYTES ||
      readFixed bytes 0 8 != FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_TARGET_MANIFEST_QUERY_VERSION_V1 then
    throw .version
  if !allZeroRange bytes 12 4 then
    throw .reservedNonzero
  let kind ← FaultTargetManifestKind.fromU16 (readU16LE bytes 10)
  return { kind }

end FaultTargetManifestQueryV1

/-! ### 4.1 `CRUCRGM1` Register Capability Manifest -/

/-- Checks that the 4 register bitmasks partition `0..widthBits` disjointly and
exhaustively with zero trailing bits beyond `widthBits`. -/
def registerMasksPartitionBits (widthBits : UInt32)
    (writable reserved ignored readOnly : ByteArray) : Bool :=
  let w := widthBits.toNat
  let maskLen := (w + 7) / 8
  if writable.size != maskLen || reserved.size != maskLen ||
      ignored.size != maskLen || readOnly.size != maskLen then
    false
  else
    let bitCount (bit : Nat) : Nat :=
      let bIdx := bit / 8
      let m : UInt8 := (1 : UInt8) <<< UInt8.ofNat (bit % 8)
      (if (byteAt writable bIdx &&& m) != 0 then 1 else 0) +
      (if (byteAt reserved bIdx &&& m) != 0 then 1 else 0) +
      (if (byteAt ignored bIdx &&& m) != 0 then 1 else 0) +
      (if (byteAt readOnly bIdx &&& m) != 0 then 1 else 0)
    let bitsOk := (List.range w).all fun bit => bitCount bit == 1
    let trailing := w % 8
    let trailingOk :=
      if trailing == 0 then true
      else
        let invalid : UInt8 := ~~~(((1 : UInt8) <<< UInt8.ofNat trailing) - 1)
        let last := maskLen - 1
        (byteAt writable last &&& invalid) == 0 &&
        (byteAt reserved last &&& invalid) == 0 &&
        (byteAt ignored last &&& invalid) == 0 &&
        (byteAt readOnly last &&& invalid) == 0
    bitsOk && trailingOk

/-- One architecture register capability row (`42 B` row header + name + 4 masks). -/
structure FaultRegisterCapabilityRowV1 where
  numericId : UInt32
  name : String
  widthBits : UInt32
  group : FaultRegisterGroupV1
  modelPhaseMask : UInt64
  sideEffects : UInt32
  capabilities : UInt32
  writableMask : ByteArray
  reservedMask : ByteArray
  ignoredMask : ByteArray
  readOnlyMask : ByteArray
  deriving BEq, DecidableEq

namespace FaultRegisterCapabilityRowV1

/-- Validates register identity, bit-partition disjointness, and VMState/mutability contract. -/
def validate (r : FaultRegisterCapabilityRowV1) : Except FaultAbiError Unit :=
  if r.numericId == 0 ||
      !validTargetIdentity r.name HARD_FAULT_TARGET_NAME_BYTES ||
      r.widthBits == 0 ||
      r.widthBits > HARD_FAULT_REGISTER_WIDTH_BITS ||
      (r.modelPhaseMask &&& (~~~FAULT_MODEL_PHASES_V1_MASK)) != 0 ||
      (r.sideEffects &&& (~~~FAULT_REGISTER_SIDE_EFFECTS_V1_MASK)) != 0 ||
      (r.capabilities &&& (~~~FAULT_REGISTER_CAPABILITIES_V1_MASK)) != 0 ||
      !registerMasksPartitionBits r.widthBits r.writableMask r.reservedMask
        r.ignoredMask r.readOnlyMask then
    .error .capabilityInvariant
  else
    let writable := !isAllZero r.writableMask
    let mutable := (r.capabilities &&&
      (FAULT_REGISTER_CAPABILITY_IMPULSE ||| FAULT_REGISTER_CAPABILITY_PERSISTENT)) != 0
    if writable != mutable ||
        (mutable && (r.modelPhaseMask == 0 ||
          (r.capabilities &&& FAULT_REGISTER_CAPABILITY_VMSTATE) == 0)) ||
        (!mutable && (r.modelPhaseMask != 0 || r.sideEffects != 0)) then
      .error .capabilityInvariant
    else
      .ok ()

/-- Encodes the exact 42-byte register row header. -/
def encodeHeader (r : FaultRegisterCapabilityRowV1) : ByteArray :=
  let nameBytes := r.name.toUTF8
  let maskLen := UInt16.ofNat r.writableMask.size
  let rowLen := UInt32.ofNat (FAULT_REGISTER_ROW_HEADER_V1_BYTES + nameBytes.size + r.writableMask.size * 4)
  concatBytes [
    u32LE r.numericId,
    u16LE r.group.toU16,
    u16LE 0,
    u32LE r.widthBits,
    u64LE r.modelPhaseMask,
    u32LE r.sideEffects,
    u32LE r.capabilities,
    u16LE (UInt16.ofNat nameBytes.size),
    u16LE maskLen,
    u16LE maskLen,
    u16LE maskLen,
    u16LE maskLen,
    u32LE rowLen
  ]

/-- Encodes the 42-byte row header followed by name and 4 masks. -/
def encode (r : FaultRegisterCapabilityRowV1) : Except FaultAbiError ByteArray := do
  r.validate
  return r.encodeHeader ++ r.name.toUTF8 ++
    r.writableMask ++ r.reservedMask ++ r.ignoredMask ++ r.readOnlyMask

end FaultRegisterCapabilityRowV1

/-- Exact register manifest for one realized architecture and CPU model (`CRUCRGM1`, 56 B header). -/
structure FaultRegisterCapabilityManifestV1 where
  architecture : FaultCapabilityScope
  cpuModel : String
  rows : List FaultRegisterCapabilityRowV1
  deriving BEq, DecidableEq

namespace FaultRegisterCapabilityManifestV1

/-- Encodes the exact 56-byte `CRUCRGM1` manifest header. -/
def encodeHeader (m : FaultRegisterCapabilityManifestV1) (body : ByteArray) : ByteArray :=
  concatBytes [
    FAULT_REGISTER_MANIFEST_MAGIC_V1,
    u16LE FAULT_REGISTER_MANIFEST_VERSION_V1,
    u16LE m.architecture.toU16,
    u16LE (UInt16.ofNat m.cpuModel.toUTF8.size),
    u16LE 0,
    u32LE (UInt32.ofNat m.rows.length),
    u32LE (UInt32.ofNat body.size),
    (Crucible.Crypto.Blake3.hash body).bytes
  ]

/-- Encodes a canonical self-authenticating `CRUCRGM1` register manifest. -/
def encode (m : FaultRegisterCapabilityManifestV1) : Except FaultAbiError ByteArray := do
  if (m.architecture != .x86_64 && m.architecture != .aarch64) ||
      !validCpuModel m.cpuModel HARD_FAULT_TARGET_NAME_BYTES ||
      m.rows.isEmpty ||
      m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => a.numericId < b.numericId) m.rows ||
      !allDistinct (m.rows.map (·.name)) then
    throw .capabilityInvariant
  let mut body := m.cpuModel.toUTF8
  for row in m.rows do
    let enc ← row.encode
    body := body ++ enc
  if FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

/-- Decodes and authenticates a canonical `CRUCRGM1` register capability manifest. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultRegisterCapabilityManifestV1 := do
  if bytes.size < FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_REGISTER_MANIFEST_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_REGISTER_MANIFEST_VERSION_V1 || readU16LE bytes 14 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let modelLen := (readU16LE bytes 12).toNat
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS then
    throw .capabilityInvariant
  if bytes.size != FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES + bodyLen ||
      modelLen > bodyLen || modelLen > HARD_FAULT_TARGET_NAME_BYTES then
    throw .headerLength
  let body := readFixed bytes FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let cpuModel ← takeManifestUtf8 body 0 modelLen
  let mut offset := modelLen
  let mut rowsRev : List FaultRegisterCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_REGISTER_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_REGISTER_ROW_HEADER_V1_BYTES
    let numericId := readU32LE hdr 0
    let group ← FaultRegisterGroupV1.fromU16 (readU16LE hdr 4)
    if readU16LE hdr 6 != 0 then
      throw .reservedNonzero
    let widthBits := readU32LE hdr 8
    let modelPhaseMask := readU64LE hdr 12
    let sideEffects := readU32LE hdr 20
    let capabilities := readU32LE hdr 24
    let nameLen := (readU16LE hdr 28).toNat
    let wLen := (readU16LE hdr 30).toNat
    let rLen := (readU16LE hdr 32).toNat
    let iLen := (readU16LE hdr 34).toNat
    let roLen := (readU16LE hdr 36).toNat
    let rowLen := (readU32LE hdr 38).toNat
    let calcLen := FAULT_REGISTER_ROW_HEADER_V1_BYTES + nameLen + wLen + rLen + iLen + roLen
    if rowLen != calcLen || body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_REGISTER_ROW_HEADER_V1_BYTES
    let name ← takeManifestUtf8 body c0 nameLen
    let c1 := c0 + nameLen
    let writableMask := readFixed body c1 wLen
    let c2 := c1 + wLen
    let reservedMask := readFixed body c2 rLen
    let c3 := c2 + rLen
    let ignoredMask := readFixed body c3 iLen
    let c4 := c3 + iLen
    let readOnlyMask := readFixed body c4 roLen
    let row : FaultRegisterCapabilityRowV1 :=
      { numericId, name, widthBits, group, modelPhaseMask, sideEffects, capabilities,
        writableMask, reservedMask, ignoredMask, readOnlyMask }
    row.validate
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultRegisterCapabilityManifestV1 :=
    { architecture, cpuModel, rows := rowsRev.reverse }
  let reencoded ← manifest.encode
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

end FaultRegisterCapabilityManifestV1

/-! ### 4.2 `CRUCIRM1` Interrupt Capability Manifest -/

/-- Returns `true` for interrupt families that are architecturally fixed-edge. -/
def interruptFamilyFixedEdge : FaultInterruptFamilyV1 → Bool
  | .x86Ipi | .x86Msi | .x86MsiX | .x86Nmi | .armGicSgi | .armGicLpi => true
  | _ => false

/-- One immutable interrupt-controller capability row (`52 B` row header + strings + targets). -/
structure FaultInterruptCapabilityRowV1 where
  id : String
  controller : String
  source : String
  controllerVersion : String
  family : FaultInterruptFamilyV1
  vectorStart : UInt32
  vectorEnd : UInt32
  replacementVectorStart : UInt32
  replacementVectorEnd : UInt32
  trigger : FaultInterruptTriggerV1
  polarity : FaultInterruptPolarityV1
  targetVcpus : List UInt32
  modelPhaseMask : UInt64
  priority : UInt16
  deliveryDrop : FaultInterruptDeliveryDropV1
  vmstate : Bool
  deriving BEq, DecidableEq

namespace FaultInterruptCapabilityRowV1

/-- Validates `Edge → ConsumeEdge`, `Level → RependAssertedLevel`, `vmstate == true`,
vector bounds, and target vCPU sorting. -/
def validate (r : FaultInterruptCapabilityRowV1) (arch : FaultCapabilityScope) :
    Except FaultAbiError Unit :=
  let dropMatches := match r.trigger, r.deliveryDrop with
    | .edge, .consumeEdge => true
    | .level, .rependAssertedLevel => true
    | _, _ => false
  if !validTargetIdentity r.id HARD_FAULT_TARGET_NAME_BYTES ||
      !validTargetIdentity r.controller HARD_FAULT_TARGET_NAME_BYTES ||
      !validTargetIdentity r.source HARD_FAULT_TARGET_NAME_BYTES ||
      !validCpuModel r.controllerVersion HARD_FAULT_TARGET_NAME_BYTES ||
      r.family.architecture != arch ||
      !r.family.vectorValid r.vectorStart ||
      !r.family.vectorValid r.vectorEnd ||
      !r.family.vectorValid r.replacementVectorStart ||
      !r.family.vectorValid r.replacementVectorEnd ||
      r.vectorStart > r.vectorEnd ||
      r.replacementVectorStart > r.replacementVectorEnd ||
      r.targetVcpus.isEmpty ||
      r.targetVcpus.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (· < ·) r.targetVcpus ||
      r.modelPhaseMask == 0 ||
      (r.modelPhaseMask &&& (~~~INTERRUPT_PHASE_MASK_V1)) != 0 ||
      r.priority > 255 ||
      !r.vmstate ||
      (interruptFamilyFixedEdge r.family && r.trigger != .edge) ||
      !dropMatches then
    .error .capabilityInvariant
  else
    .ok ()

/-- Encodes the exact 52-byte interrupt row header. -/
def encodeHeader (r : FaultInterruptCapabilityRowV1) : ByteArray :=
  let idLen := r.id.toUTF8.size
  let ctrlLen := r.controller.toUTF8.size
  let srcLen := r.source.toUTF8.size
  let verLen := r.controllerVersion.toUTF8.size
  let rowLen := FAULT_INTERRUPT_ROW_HEADER_V1_BYTES + idLen + ctrlLen + srcLen + verLen +
    r.targetVcpus.length * 4
  concatBytes [
    u16LE r.family.toU16,
    u16LE r.trigger.toU16,
    u16LE r.polarity.toU16,
    u16LE r.deliveryDrop.toU16,
    u32LE r.vectorStart,
    u32LE r.vectorEnd,
    u32LE r.replacementVectorStart,
    u32LE r.replacementVectorEnd,
    u16LE r.priority,
    u8Byte (if r.vmstate then 1 else 0),
    u8Byte 0,
    u64LE r.modelPhaseMask,
    u16LE (UInt16.ofNat r.targetVcpus.length),
    u16LE (UInt16.ofNat idLen),
    u16LE (UInt16.ofNat ctrlLen),
    u16LE (UInt16.ofNat srcLen),
    u16LE (UInt16.ofNat verLen),
    u16LE 0,
    u32LE (UInt32.ofNat rowLen)
  ]

/-- Validates and encodes one interrupt capability row (header + strings + target vCPUs). -/
def encode (r : FaultInterruptCapabilityRowV1) (arch : FaultCapabilityScope) :
    Except FaultAbiError ByteArray := do
  r.validate arch
  let targets := r.targetVcpus.foldl (fun acc v => acc ++ u32LE v) ByteArray.empty
  return r.encodeHeader ++ r.id.toUTF8 ++ r.controller.toUTF8 ++
    r.source.toUTF8 ++ r.controllerVersion.toUTF8 ++ targets

end FaultInterruptCapabilityRowV1

/-- Exact interrupt manifest (`CRUCIRM1`, 56 B header). -/
structure FaultInterruptCapabilityManifestV1 where
  architecture : FaultCapabilityScope
  rows : List FaultInterruptCapabilityRowV1
  deriving BEq, DecidableEq

namespace FaultInterruptCapabilityManifestV1

/-- Encodes the exact 56-byte `CRUCIRM1` manifest header. -/
def encodeHeader (m : FaultInterruptCapabilityManifestV1) (body : ByteArray) : ByteArray :=
  concatBytes [
    FAULT_INTERRUPT_MANIFEST_MAGIC_V1,
    u16LE FAULT_INTERRUPT_MANIFEST_VERSION_V1,
    u16LE m.architecture.toU16,
    u32LE 0,
    u32LE (UInt32.ofNat m.rows.length),
    u32LE (UInt32.ofNat body.size),
    (Crucible.Crypto.Blake3.hash body).bytes
  ]

/-- Encodes a canonical self-authenticating `CRUCIRM1` interrupt manifest. -/
def encode (m : FaultInterruptCapabilityManifestV1) : Except FaultAbiError ByteArray := do
  if (m.architecture != .x86_64 && m.architecture != .aarch64) ||
      m.rows.isEmpty || m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  let mut body := ByteArray.empty
  for row in m.rows do
    let enc ← row.encode m.architecture
    body := body ++ enc
  if FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

/-- Decodes and authenticates a canonical `CRUCIRM1` interrupt manifest. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultInterruptCapabilityManifestV1 := do
  if bytes.size < FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_INTERRUPT_MANIFEST_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_INTERRUPT_MANIFEST_VERSION_V1 || readU32LE bytes 12 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS then
    throw .capabilityInvariant
  if bytes.size != FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultInterruptCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_INTERRUPT_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_INTERRUPT_ROW_HEADER_V1_BYTES
    let family ← FaultInterruptFamilyV1.fromU16 (readU16LE hdr 0)
    let trigger ← FaultInterruptTriggerV1.fromU16 (readU16LE hdr 2)
    let polarity ← FaultInterruptPolarityV1.fromU16 (readU16LE hdr 4)
    let deliveryDrop ← FaultInterruptDeliveryDropV1.fromU16 (readU16LE hdr 6)
    let vectorStart := readU32LE hdr 8
    let vectorEnd := readU32LE hdr 12
    let replacementVectorStart := readU32LE hdr 16
    let replacementVectorEnd := readU32LE hdr 20
    let priority := readU16LE hdr 24
    let vmstate ← decodeManifestBool hdr 26
    if byteAt hdr 27 != 0 || readU16LE hdr 46 != 0 then
      throw .reservedNonzero
    let modelPhaseMask := readU64LE hdr 28
    let targetCount := (readU16LE hdr 36).toNat
    let idLen := (readU16LE hdr 38).toNat
    let ctrlLen := (readU16LE hdr 40).toNat
    let srcLen := (readU16LE hdr 42).toNat
    let verLen := (readU16LE hdr 44).toNat
    let rowLen := (readU32LE hdr 48).toNat
    let calcLen :=
      FAULT_INTERRUPT_ROW_HEADER_V1_BYTES + idLen + ctrlLen + srcLen + verLen + targetCount * 4
    if rowLen != calcLen || body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_INTERRUPT_ROW_HEADER_V1_BYTES
    let id ← takeManifestUtf8 body c0 idLen
    let c1 := c0 + idLen
    let controller ← takeManifestUtf8 body c1 ctrlLen
    let c2 := c1 + ctrlLen
    let source ← takeManifestUtf8 body c2 srcLen
    let c3 := c2 + srcLen
    let controllerVersion ← takeManifestUtf8 body c3 verLen
    let c4 := c3 + verLen
    let mut targetsRev : List UInt32 := []
    for t in [:targetCount] do
      targetsRev := readU32LE body (c4 + t * 4) :: targetsRev
    let row : FaultInterruptCapabilityRowV1 :=
      { id, controller, source, controllerVersion, family, vectorStart, vectorEnd,
        replacementVectorStart, replacementVectorEnd, trigger, polarity,
        targetVcpus := targetsRev.reverse, modelPhaseMask, priority, deliveryDrop, vmstate }
    row.validate architecture
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultInterruptCapabilityManifestV1 := { architecture, rows := rowsRev.reverse }
  let reencoded ← manifest.encode
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

end FaultInterruptCapabilityManifestV1

/-! ### 4.3 `CRUCHWM1` Hardware-Error Capability Manifest -/

/-- One immutable architecture/platform hardware-error row (`88 B` row header + 6 identities). -/
structure FaultHardwareErrorCapabilityRowV1 where
  id : String
  bank : String
  channel : String
  rank : String
  firmware : String
  state : String
  recordKind : FaultHardwareErrorRecordKindV1
  errorClass : FaultHardwareErrorClassV1
  mechanism : FaultHardwareErrorMechanismV1
  visibilityMask : UInt16
  bankNumber : UInt32
  bankCount : UInt32
  vector : UInt32
  statusRequired : UInt64
  statusAllowed : UInt64
  syndromeRequired : UInt64
  syndromeAllowed : UInt64
  modelPhaseMask : UInt64
  privilegeMask : UInt16
  corrected : Bool
  maskable : Bool
  vmstate : Bool
  deriving BEq, DecidableEq

namespace FaultHardwareErrorCapabilityRowV1

/-- Validates one hardware-error row against `architecture` (`hardware.rs::validate`). -/
def validate (r : FaultHardwareErrorCapabilityRowV1) (arch : FaultCapabilityScope) :
    Except FaultAbiError Unit :=
  let ids := [r.id, r.bank, r.channel, r.rank, r.firmware, r.state]
  let x86 := arch == .x86_64
  let arm := arch == .aarch64
  let mechOk := match r.mechanism with
    | .x86Mca => x86
    | .acpiGhes | .aarch64Ras => arm
  let recOk := match r.recordKind with
    | .x86MachineCheck => x86 && r.mechanism == .x86Mca
    | .aarch64Ras => arm && r.mechanism == .aarch64Ras
    | .memoryEcc => r.mechanism == .x86Mca || r.mechanism == .acpiGhes
  let classOk := match r.mechanism with
    | .x86Mca => r.errorClass == .corrected || r.errorClass == .recoverable || r.errorClass == .fatal
    | .acpiGhes => r.errorClass == .corrected || r.errorClass == .recoverable
    | .aarch64Ras => r.errorClass == .synchronous || r.errorClass == .asynchronous || r.errorClass == .fatal
  let visOk :=
    r.visibilityMask != 0 &&
    (r.visibilityMask &&& (~~~FAULT_HARDWARE_ERROR_VISIBILITY_V1_MASK)) == 0 &&
    if r.corrected then
      (r.visibilityMask &&&
        (FAULT_HARDWARE_ERROR_VISIBILITY_TELEMETRY ||| FAULT_HARDWARE_ERROR_VISIBILITY_INTERRUPT)) != 0 &&
      (r.visibilityMask &&& FAULT_HARDWARE_ERROR_VISIBILITY_EXCEPTION) == 0
    else
      r.visibilityMask == FAULT_HARDWARE_ERROR_VISIBILITY_EXCEPTION
  let expectedArmVec : UInt32 := if r.maskable then 47 else 3
  if !ids.all (fun s => validHardwareIdentity s HARD_FAULT_TARGET_NAME_BYTES &&
        s.toUTF8.size <= HARD_FAULT_TARGET_NAME_BYTES) ||
      !mechOk || !recOk || !classOk ||
      r.bankCount == 0 ||
      (checkedAddU32 r.bankNumber r.bankCount).isNone ||
      (r.statusRequired &&& (~~~r.statusAllowed)) != 0 ||
      (r.syndromeRequired &&& (~~~r.syndromeAllowed)) != 0 ||
      r.modelPhaseMask == 0 ||
      (r.modelPhaseMask &&& (~~~FAULT_MODEL_PHASES_V1_MASK)) != 0 ||
      r.privilegeMask == 0 ||
      (r.privilegeMask &&& (~~~FAULT_HARDWARE_ERROR_PRIVILEGE_V1_MASK)) != 0 ||
      !visOk ||
      r.corrected != (r.errorClass == .corrected) ||
      (x86 && r.vector != 18) ||
      (arm && r.vector != expectedArmVec) ||
      (r.maskable && r.mechanism != .aarch64Ras) ||
      (r.errorClass == .asynchronous && !r.maskable) ||
      (r.errorClass == .synchronous && r.maskable) then
    .error .capabilityInvariant
  else
    .ok ()

/-- Encodes the exact 88-byte hardware-error row header. -/
def encodeHeader (r : FaultHardwareErrorCapabilityRowV1) : ByteArray :=
  let l0 := r.id.toUTF8.size
  let l1 := r.bank.toUTF8.size
  let l2 := r.channel.toUTF8.size
  let l3 := r.rank.toUTF8.size
  let l4 := r.firmware.toUTF8.size
  let l5 := r.state.toUTF8.size
  let rowLen := FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES + l0 + l1 + l2 + l3 + l4 + l5
  concatBytes [
    u16LE r.recordKind.toU16,
    u16LE r.errorClass.toU16,
    u16LE r.mechanism.toU16,
    u16LE r.visibilityMask,
    u32LE r.bankNumber,
    u32LE r.bankCount,
    u32LE r.vector,
    u32LE 0,
    u64LE r.statusRequired,
    u64LE r.statusAllowed,
    u64LE r.syndromeRequired,
    u64LE r.syndromeAllowed,
    u64LE r.modelPhaseMask,
    u16LE r.privilegeMask,
    u8Byte (if r.corrected then 1 else 0),
    u8Byte (if r.maskable then 1 else 0),
    u8Byte (if r.vmstate then 1 else 0),
    u8Byte 0,
    u16LE (UInt16.ofNat l0),
    u16LE (UInt16.ofNat l1),
    u16LE (UInt16.ofNat l2),
    u16LE (UInt16.ofNat l3),
    u16LE (UInt16.ofNat l4),
    u16LE (UInt16.ofNat l5),
    u16LE 0,
    u32LE (UInt32.ofNat rowLen)
  ]

/-- Validates and encodes one hardware-error capability row. -/
def encode (r : FaultHardwareErrorCapabilityRowV1) (arch : FaultCapabilityScope) :
    Except FaultAbiError ByteArray := do
  r.validate arch
  return r.encodeHeader ++ r.id.toUTF8 ++ r.bank.toUTF8 ++ r.channel.toUTF8 ++
    r.rank.toUTF8 ++ r.firmware.toUTF8 ++ r.state.toUTF8

end FaultHardwareErrorCapabilityRowV1

/-- Exact hardware-error manifest (`CRUCHWM1`, 56 B header). -/
structure FaultHardwareErrorCapabilityManifestV1 where
  architecture : FaultCapabilityScope
  rows : List FaultHardwareErrorCapabilityRowV1
  deriving BEq, DecidableEq

namespace FaultHardwareErrorCapabilityManifestV1

/-- Required completeness row IDs for `x86_64` and `aarch64` (`validate_completeness`). -/
def requiredRowIds : FaultCapabilityScope → Option (List String)
  | .x86_64 => some [
      "x86.machine-check.corrected",
      "x86.machine-check.recoverable",
      "x86.machine-check.fatal"
    ]
  | .aarch64 => some [
      "aarch64.ras.synchronous",
      "aarch64.ras.synchronous-fatal",
      "aarch64.ras.asynchronous",
      "aarch64.ras.asynchronous-fatal"
    ]
  | _ => none

/-- Validates required architecture rows and paired `memory.ecc.{corrected,uncorrectable}` rows. -/
def validateCompleteness (m : FaultHardwareErrorCapabilityManifestV1) :
    Except FaultAbiError Unit :=
  if m.rows.isEmpty then .ok ()
  else
    let has (id : String) : Bool := m.rows.any (fun r => r.id == id)
    match requiredRowIds m.architecture with
    | none => .error .capabilityInvariant
    | some req =>
      if !req.all has then
        .error .capabilityInvariant
      else if has "memory.ecc.corrected" != has "memory.ecc.uncorrectable" then
        .error .capabilityInvariant
      else
        .ok ()

/-- Encodes the exact 56-byte `CRUCHWM1` manifest header. -/
def encodeHeader (m : FaultHardwareErrorCapabilityManifestV1) (body : ByteArray) : ByteArray :=
  concatBytes [
    FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1,
    u16LE FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1,
    u16LE m.architecture.toU16,
    u32LE 0,
    u32LE (UInt32.ofNat m.rows.length),
    u32LE (UInt32.ofNat body.size),
    (Crucible.Crypto.Blake3.hash body).bytes
  ]

/-- Encodes a canonical self-authenticating `CRUCHWM1` hardware-error manifest
(accepting empty `rows = []` per `fault_target_manifest/hardware.rs:317`). -/
def encode (m : FaultHardwareErrorCapabilityManifestV1) : Except FaultAbiError ByteArray := do
  if (m.architecture != .x86_64 && m.architecture != .aarch64) ||
      m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  m.validateCompleteness
  let mut body := ByteArray.empty
  for row in m.rows do
    let enc ← row.encode m.architecture
    body := body ++ enc
  if FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

/-- Decodes and authenticates a canonical `CRUCHWM1` hardware-error manifest
(accepting `rowCount == 0` matching `fault_target_manifest/hardware.rs:317, 416`). -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultHardwareErrorCapabilityManifestV1 := do
  if bytes.size < FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1 || readU32LE bytes 12 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS then
    throw .capabilityInvariant
  if bytes.size != FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultHardwareErrorCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES
    let recordKind ← FaultHardwareErrorRecordKindV1.fromU16 (readU16LE hdr 0)
    let errorClass ← FaultHardwareErrorClassV1.fromU16 (readU16LE hdr 2)
    let mechanism ← FaultHardwareErrorMechanismV1.fromU16 (readU16LE hdr 4)
    let visibilityMask := readU16LE hdr 6
    let bankNumber := readU32LE hdr 8
    let bankCount := readU32LE hdr 12
    let vector := readU32LE hdr 16
    if readU32LE hdr 20 != 0 || byteAt hdr 69 != 0 || readU16LE hdr 82 != 0 then
      throw .reservedNonzero
    let statusRequired := readU64LE hdr 24
    let statusAllowed := readU64LE hdr 32
    let syndromeRequired := readU64LE hdr 40
    let syndromeAllowed := readU64LE hdr 48
    let modelPhaseMask := readU64LE hdr 56
    let privilegeMask := readU16LE hdr 64
    let corrected ← decodeManifestBool hdr 66
    let maskable ← decodeManifestBool hdr 67
    let vmstate ← decodeManifestBool hdr 68
    let l0 := (readU16LE hdr 70).toNat
    let l1 := (readU16LE hdr 72).toNat
    let l2 := (readU16LE hdr 74).toNat
    let l3 := (readU16LE hdr 76).toNat
    let l4 := (readU16LE hdr 78).toNat
    let l5 := (readU16LE hdr 80).toNat
    let rowLen := (readU32LE hdr 84).toNat
    let calcLen := FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES + l0 + l1 + l2 + l3 + l4 + l5
    if rowLen != calcLen || body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES
    let id ← takeManifestUtf8 body c0 l0
    let c1 := c0 + l0
    let bank ← takeManifestUtf8 body c1 l1
    let c2 := c1 + l1
    let channel ← takeManifestUtf8 body c2 l2
    let c3 := c2 + l2
    let rank ← takeManifestUtf8 body c3 l3
    let c4 := c3 + l3
    let firmware ← takeManifestUtf8 body c4 l4
    let c5 := c4 + l4
    let state ← takeManifestUtf8 body c5 l5
    let row : FaultHardwareErrorCapabilityRowV1 :=
      { id, bank, channel, rank, firmware, state, recordKind, errorClass, mechanism,
        visibilityMask, bankNumber, bankCount, vector, statusRequired, statusAllowed,
        syndromeRequired, syndromeAllowed, modelPhaseMask, privilegeMask,
        corrected, maskable, vmstate }
    row.validate architecture
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultHardwareErrorCapabilityManifestV1 := { architecture, rows := rowsRev.reverse }
  let reencoded ← manifest.encode
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

end FaultHardwareErrorCapabilityManifestV1

/-! ### 4.4 `CRUCCLM2` Clock Capability Manifest v2 -/

/-- One immutable guest-visible clock source (`64 B` row header + identities). -/
structure FaultClockCapabilityRowV2 where
  id : String
  implementation : String
  sourceKind : UInt16
  baseDomain : UInt16
  timerRelationship : UInt16
  widthBits : UInt32
  flags : UInt32
  frequencyNumerator : UInt64
  frequencyDenominator : UInt64
  modelPhaseMask : UInt64
  vmstate : Bool
  monotonicity : UInt8
  epochNs : UInt64 := 0
  deriving BEq, DecidableEq

namespace FaultClockCapabilityRowV2

/-- Validates `ClockRead` phase bit, `timerRelationship=1 ↔ Arm ∧ Fire`, and `vmstate == true`. -/
def validate (r : FaultClockCapabilityRowV2) : Except FaultAbiError Unit :=
  let hasRead := (r.modelPhaseMask &&& CLOCK_PHASE_READ_BIT) != 0
  let hasArmFire := (r.modelPhaseMask &&& CLOCK_PHASE_ARM_BIT) != 0 &&
                    (r.modelPhaseMask &&& CLOCK_PHASE_FIRE_BIT) != 0
  let isRtc := r.sourceKind == 2 || r.sourceKind == 8
  if !validTargetIdentity r.id HARD_FAULT_TARGET_NAME_BYTES ||
      !validCpuModel r.implementation HARD_FAULT_TARGET_NAME_BYTES ||
      r.sourceKind < 1 || r.sourceKind > 9 ||
      r.baseDomain < 1 || r.baseDomain > 2 ||
      r.timerRelationship > 1 ||
      r.widthBits == 0 || r.widthBits > 64 ||
      (r.flags &&& (~~~0x3)) != 0 ||
      r.frequencyNumerator == 0 ||
      r.frequencyDenominator == 0 ||
      r.modelPhaseMask == 0 ||
      (r.modelPhaseMask &&& (~~~FAULT_MODEL_PHASES_V1_MASK)) != 0 ||
      !hasRead ||
      (r.timerRelationship == 1) != hasArmFire ||
      !r.vmstate ||
      r.monotonicity < 1 || r.monotonicity > 3 ||
      (!isRtc && r.epochNs != 0) then
    .error .capabilityInvariant
  else
    .ok ()

/-- Encodes the exact 64-byte clock v2 row header. -/
def encodeHeader (r : FaultClockCapabilityRowV2) : ByteArray :=
  let idLen := r.id.toUTF8.size
  let implLen := r.implementation.toUTF8.size
  let rowLen := FAULT_CLOCK_ROW_HEADER_V2_BYTES + idLen + implLen
  concatBytes [
    u16LE r.sourceKind,
    u16LE r.baseDomain,
    u16LE r.timerRelationship,
    u16LE 0,
    u32LE r.widthBits,
    u32LE r.flags,
    u64LE r.frequencyNumerator,
    u64LE r.frequencyDenominator,
    u64LE r.modelPhaseMask,
    u8Byte (if r.vmstate then 1 else 0),
    u8Byte r.monotonicity,
    zeroBytes 6,
    u16LE (UInt16.ofNat idLen),
    u16LE (UInt16.ofNat implLen),
    u32LE (UInt32.ofNat rowLen),
    u64LE r.epochNs
  ]

end FaultClockCapabilityRowV2

/-- Exact guest-clock manifest v2 (`CRUCCLM2`, 56 B header). -/
structure FaultClockCapabilityManifestV2 where
  architecture : FaultCapabilityScope
  rows : List FaultClockCapabilityRowV2
  deriving BEq, DecidableEq

namespace FaultClockCapabilityManifestV2

/-- Encodes the exact 56-byte `CRUCCLM2` manifest header. -/
def encodeHeader (m : FaultClockCapabilityManifestV2) (body : ByteArray) : ByteArray :=
  concatBytes [
    FAULT_CLOCK_MANIFEST_MAGIC_V2,
    u16LE FAULT_CLOCK_MANIFEST_VERSION_V2,
    u16LE m.architecture.toU16,
    u32LE 0,
    u32LE (UInt32.ofNat m.rows.length),
    u32LE (UInt32.ofNat body.size),
    (Crucible.Crypto.Blake3.hash body).bytes
  ]

/-- Checks whether clock `sourceKind` is valid for target architecture `arch`. -/
def clockArchMatches (arch : FaultCapabilityScope) (sourceKind : UInt16) : Bool :=
  match arch with
  | .x86_64 => (1 <= sourceKind && sourceKind <= 6) || sourceKind == 9
  | .aarch64 => 7 <= sourceKind && sourceKind <= 9
  | _ => false

/-- Encodes a canonical self-authenticating `CRUCCLM2` clock manifest v2. -/
def encode (m : FaultClockCapabilityManifestV2) : Except FaultAbiError ByteArray := do
  if (m.architecture != .x86_64 && m.architecture != .aarch64) ||
      m.rows.isEmpty || m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  let mut body := ByteArray.empty
  for row in m.rows do
    if !clockArchMatches m.architecture row.sourceKind then
      throw .capabilityInvariant
    row.validate
    body := body ++ row.encodeHeader ++ row.id.toUTF8 ++ row.implementation.toUTF8
  if FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

/-- Decodes and authenticates a canonical `CRUCCLM2` clock manifest v2. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultClockCapabilityManifestV2 := do
  if bytes.size < FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_CLOCK_MANIFEST_MAGIC_V2 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_CLOCK_MANIFEST_VERSION_V2 || readU32LE bytes 12 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      bytes.size != FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultClockCapabilityRowV2 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_CLOCK_ROW_HEADER_V2_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_CLOCK_ROW_HEADER_V2_BYTES
    if readU16LE hdr 6 != 0 || !allZeroRange hdr 42 6 then
      throw .reservedNonzero
    let idLen := (readU16LE hdr 48).toNat
    let implLen := (readU16LE hdr 50).toNat
    let rowLen := (readU32LE hdr 52).toNat
    if rowLen != FAULT_CLOCK_ROW_HEADER_V2_BYTES + idLen + implLen ||
        body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_CLOCK_ROW_HEADER_V2_BYTES
    let id ← takeManifestUtf8 body c0 idLen
    let implementation ← takeManifestUtf8 body (c0 + idLen) implLen
    let vmstate ← decodeManifestBool hdr 40
    let row : FaultClockCapabilityRowV2 :=
      { id, implementation,
        sourceKind := readU16LE hdr 0,
        baseDomain := readU16LE hdr 2,
        timerRelationship := readU16LE hdr 4,
        widthBits := readU32LE hdr 8,
        flags := readU32LE hdr 12,
        frequencyNumerator := readU64LE hdr 16,
        frequencyDenominator := readU64LE hdr 24,
        modelPhaseMask := readU64LE hdr 32,
        vmstate,
        monotonicity := byteAt hdr 41,
        epochNs := readU64LE hdr 56 }
    row.validate
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultClockCapabilityManifestV2 := { architecture, rows := rowsRev.reverse }
  let reencoded ← manifest.encode
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

end FaultClockCapabilityManifestV2

/-! ### 4.5 `CRUCACM1` Accelerator Capability Manifest -/

/-- One realized accelerator device row (`64 B` row header + identities). -/
structure FaultAcceleratorCapabilityRowV1 where
  id : String
  implementation : String
  classMask : UInt16
  faultFamilyMask : UInt16
  queueStart : UInt16
  queueEnd : UInt16
  queueDepth : UInt32
  maximumInputBytes : UInt32
  maximumOutputBytes : UInt32
  deviceMemoryBytes : UInt64
  eccModeMask : UInt32
  jobKindCount : UInt32
  vmstate : Bool
  deriving BEq, DecidableEq

namespace FaultAcceleratorCapabilityRowV1

/-- Validates `faultFamilyMask == 0xf`, `eccModeMask == 0x3`, `vmstate == true`, and bounds. -/
def validate (r : FaultAcceleratorCapabilityRowV1) : Except FaultAbiError Unit :=
  if !validHardwareIdentity r.id HARD_FAULT_TARGET_NAME_BYTES ||
      !validCpuModel r.implementation HARD_FAULT_TARGET_NAME_BYTES ||
      r.classMask == 0 ||
      (r.classMask &&& (~~~0x7)) != 0 ||
      r.faultFamilyMask != 0xF ||
      r.queueStart > r.queueEnd ||
      r.queueDepth == 0 ||
      r.maximumInputBytes == 0 ||
      r.maximumOutputBytes == 0 ||
      r.deviceMemoryBytes == 0 ||
      r.eccModeMask != 0x3 ||
      r.jobKindCount == 0 ||
      !r.vmstate then
    .error .capabilityInvariant
  else
    .ok ()

/-- Encodes the exact 64-byte accelerator row header. -/
def encodeHeader (r : FaultAcceleratorCapabilityRowV1) : ByteArray :=
  let idLen := r.id.toUTF8.size
  let implLen := r.implementation.toUTF8.size
  let rowLen := FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES + idLen + implLen
  concatBytes [
    u16LE r.classMask,
    u16LE r.faultFamilyMask,
    u16LE r.queueStart,
    u16LE r.queueEnd,
    u32LE r.queueDepth,
    u32LE r.maximumInputBytes,
    u32LE r.maximumOutputBytes,
    u32LE 0,
    u64LE r.deviceMemoryBytes,
    u32LE r.eccModeMask,
    u32LE r.jobKindCount,
    u8Byte (if r.vmstate then 1 else 0),
    zeroBytes 7,
    u16LE (UInt16.ofNat idLen),
    u16LE (UInt16.ofNat implLen),
    u32LE (UInt32.ofNat rowLen),
    zeroBytes 8
  ]

end FaultAcceleratorCapabilityRowV1

/-- Exact accelerator manifest (`CRUCACM1`, 56 B header). -/
structure FaultAcceleratorCapabilityManifestV1 where
  rows : List FaultAcceleratorCapabilityRowV1
  deriving BEq, DecidableEq

namespace FaultAcceleratorCapabilityManifestV1

/-- Encodes the exact 56-byte `CRUCACM1` manifest header. -/
def encodeHeader (m : FaultAcceleratorCapabilityManifestV1) (body : ByteArray) : ByteArray :=
  concatBytes [
    FAULT_ACCELERATOR_MANIFEST_MAGIC_V1,
    u16LE FAULT_ACCELERATOR_MANIFEST_VERSION_V1,
    u16LE 0,
    u32LE 0,
    u32LE (UInt32.ofNat m.rows.length),
    u32LE (UInt32.ofNat body.size),
    (Crucible.Crypto.Blake3.hash body).bytes
  ]

/-- Encodes a canonical self-authenticating `CRUCACM1` accelerator manifest. -/
def encode (m : FaultAcceleratorCapabilityManifestV1) : Except FaultAbiError ByteArray := do
  if m.rows.isEmpty || m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  let mut body := ByteArray.empty
  for row in m.rows do
    row.validate
    body := body ++ row.encodeHeader ++ row.id.toUTF8 ++ row.implementation.toUTF8
  if FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

/-- Decodes and authenticates a canonical `CRUCACM1` accelerator manifest. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultAcceleratorCapabilityManifestV1 := do
  if bytes.size < FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_ACCELERATOR_MANIFEST_MAGIC_V1 ||
      readU16LE bytes 8 != FAULT_ACCELERATOR_MANIFEST_VERSION_V1 ||
      readU16LE bytes 10 != 0 || readU32LE bytes 12 != 0 then
    throw .headerLength
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      bytes.size != FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultAcceleratorCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES
    if readU32LE hdr 20 != 0 || !allZeroRange hdr 41 7 || !allZeroRange hdr 56 8 then
      throw .reservedNonzero
    let idLen := (readU16LE hdr 48).toNat
    let implLen := (readU16LE hdr 50).toNat
    let rowLen := (readU32LE hdr 52).toNat
    if rowLen != FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES + idLen + implLen ||
        body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES
    let id ← takeManifestUtf8 body c0 idLen
    let implementation ← takeManifestUtf8 body (c0 + idLen) implLen
    let vmstate ← decodeManifestBool hdr 40
    let row : FaultAcceleratorCapabilityRowV1 :=
      { id, implementation,
        classMask := readU16LE hdr 0,
        faultFamilyMask := readU16LE hdr 2,
        queueStart := readU16LE hdr 4,
        queueEnd := readU16LE hdr 6,
        queueDepth := readU32LE hdr 8,
        maximumInputBytes := readU32LE hdr 12,
        maximumOutputBytes := readU32LE hdr 16,
        deviceMemoryBytes := readU64LE hdr 24,
        eccModeMask := readU32LE hdr 32,
        jobKindCount := readU32LE hdr 36,
        vmstate }
    row.validate
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultAcceleratorCapabilityManifestV1 := { rows := rowsRev.reverse }
  let reencoded ← manifest.encode
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

end FaultAcceleratorCapabilityManifestV1

/-! ### 4.6 `CRUCFSM1` Fault-System Capability Manifest (exact 160 B fixed) -/

/-- Immutable identity of one realized QEMU fault system (`CRUCFSM1`, exact 160 B). -/
structure FaultSystemCapabilityManifestV1 where
  semanticVersion : UInt32 := 1
  vmstateFormatVersion : UInt32 := 2
  vmstateSectionCount : UInt32 := 11
  vmstateSectionsSha256 : ByteArray := zeroBytes 32
  emulatorBuildId : ByteArray := zeroBytes 32
  emulatorAtomicPatchHash : ByteArray := zeroBytes 32
  shmemHeaderHash : ByteArray := zeroBytes 32
  deriving BEq, DecidableEq

namespace FaultSystemCapabilityManifestV1

/-- Validates `semanticVersion == 1`, `vmstateFormatVersion == 2`,
`11 <= vmstateSectionCount <= 12`, and 4 nonzero SHA-256 digests. -/
def validate (m : FaultSystemCapabilityManifestV1) : Except FaultAbiError Unit :=
  if m.semanticVersion != 1 ||
      m.vmstateFormatVersion != 2 ||
      m.vmstateSectionCount < 11 ||
      m.vmstateSectionCount > 12 ||
      !isNonzeroHash32 m.vmstateSectionsSha256 ||
      !isNonzeroHash32 m.emulatorBuildId ||
      !isNonzeroHash32 m.emulatorAtomicPatchHash ||
      !isNonzeroHash32 m.shmemHeaderHash then
    .error .capabilityInvariant
  else
    .ok ()

/-- Structural well-formedness predicate for `FaultSystemCapabilityManifestV1` roundtrip proofs. -/
def WellFormed (m : FaultSystemCapabilityManifestV1) : Prop :=
  m.validate = .ok () ∧
  m.vmstateSectionsSha256.size = 32 ∧
  m.emulatorBuildId.size = 32 ∧
  m.emulatorAtomicPatchHash.size = 32 ∧
  m.shmemHeaderHash.size = 32

/-- Encodes `FaultSystemCapabilityManifestV1` into an exact 160-byte little-endian array. -/
def encode (m : FaultSystemCapabilityManifestV1) : ByteArray :=
  concatBytes [
    FAULT_SYSTEM_MANIFEST_MAGIC_V1,
    u16LE FAULT_SYSTEM_MANIFEST_VERSION_V1,
    u16LE 0,
    u32LE (UInt32.ofNat FAULT_SYSTEM_MANIFEST_V1_BYTES),
    u32LE m.semanticVersion,
    u32LE m.vmstateFormatVersion,
    u32LE m.vmstateSectionCount,
    u32LE 0,
    fixedBytes 32 m.vmstateSectionsSha256,
    fixedBytes 32 m.emulatorBuildId,
    fixedBytes 32 m.emulatorAtomicPatchHash,
    fixedBytes 32 m.shmemHeaderHash
  ]

/-- Decodes and validates a 160-byte `CRUCFSM1` system capability manifest. -/
def decode (bytes : ByteArray) : Except FaultAbiError FaultSystemCapabilityManifestV1 := do
  if bytes.size != FAULT_SYSTEM_MANIFEST_V1_BYTES ||
      readFixed bytes 0 8 != FAULT_SYSTEM_MANIFEST_MAGIC_V1 ||
      readU16LE bytes 8 != FAULT_SYSTEM_MANIFEST_VERSION_V1 ||
      readU16LE bytes 10 != 0 ||
      readU32LE bytes 12 != UInt32.ofNat FAULT_SYSTEM_MANIFEST_V1_BYTES ||
      readU32LE bytes 28 != 0 then
    throw .headerLength
  let manifest : FaultSystemCapabilityManifestV1 := {
    semanticVersion := readU32LE bytes 16
    vmstateFormatVersion := readU32LE bytes 20
    vmstateSectionCount := readU32LE bytes 24
    vmstateSectionsSha256 := readFixed bytes 32 32
    emulatorBuildId := readFixed bytes 64 32
    emulatorAtomicPatchHash := readFixed bytes 96 32
    shmemHeaderHash := readFixed bytes 128 32
  }
  manifest.validate
  return manifest

end FaultSystemCapabilityManifestV1

/-! ## Section 5: Binary codec lemmas and public theorems (standard axioms only) -/

private theorem u8Byte_size (v : UInt8) : (u8Byte v).size = 1 := rfl
private theorem u16LE_size (v : UInt16) : (u16LE v).size = 2 := rfl
private theorem u32LE_size (v : UInt32) : (u32LE v).size = 4 := rfl
private theorem u64LE_size (v : UInt64) : (u64LE v).size = 8 := rfl
private theorem fixedBytes_size (n : Nat) (bs : ByteArray) : (fixedBytes n bs).size = n := by
  simp [fixedBytes, ByteArray.size]
private theorem zeroBytes_size (n : Nat) : (zeroBytes n).size = n := by
  simp [zeroBytes, ByteArray.size]

private theorem nodePayloadMagic_size : NODE_FAULT_PAYLOAD_MAGIC_V1.size = 8 := by decide
private theorem nodeEvidenceMagic_size : NODE_FAULT_EVIDENCE_MAGIC_V1.size = 8 := by decide
private theorem memPayloadMagic_size : MEMORY_MUTATION_PAYLOAD_MAGIC_V1.size = 8 := by decide
private theorem memBatchMagic_size : MEMORY_MUTATION_BATCH_MAGIC_V1.size = 8 := by decide
private theorem memEvidenceMagic_size : MEMORY_MUTATION_EVIDENCE_MAGIC_V1.size = 8 := by decide
private theorem memBatchEvMagic_size : MEMORY_MUTATION_BATCH_EVIDENCE_MAGIC_V1.size = 8 := by decide
private theorem termQueueMagic_size : FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1.size = 8 := by decide
private theorem termResMagic_size : FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1.size = 8 := by decide
private theorem targetManifestQueryMagic_size : FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1.size = 8 := by decide
private theorem regManifestMagic_size : FAULT_REGISTER_MANIFEST_MAGIC_V1.size = 8 := by decide
private theorem irqManifestMagic_size : FAULT_INTERRUPT_MANIFEST_MAGIC_V1.size = 8 := by decide
private theorem hwManifestMagic_size : FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1.size = 8 := by decide
private theorem clkManifestMagic_size : FAULT_CLOCK_MANIFEST_MAGIC_V2.size = 8 := by decide
private theorem accManifestMagic_size : FAULT_ACCELERATOR_MANIFEST_MAGIC_V1.size = 8 := by decide
private theorem sysManifestMagic_size : FAULT_SYSTEM_MANIFEST_MAGIC_V1.size = 8 := by decide

private theorem expectedTerminalMagic_size (r : FaultTerminalReasonV1) :
    (FaultTerminalEvidenceV1.expectedMagic r).size = 8 := by
  cases r <;> simp [FaultTerminalEvidenceV1.expectedMagic, termQueueMagic_size, termResMagic_size]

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

private theorem readU16LE_skip (a b : ByteArray) (off : Nat) (h : a.size <= off) :
    readU16LE (a ++ b) off = readU16LE b (off - a.size) := by
  unfold readU16LE
  have h1 : a.size <= off + 1 := by omega
  rw [byteAt_append_right a b off h, byteAt_append_right a b (off + 1) h1]
  have heq : off + 1 - a.size = off - a.size + 1 := by omega
  rw [heq]

private theorem readU16LE_head (v : UInt16) (rest : ByteArray) :
    readU16LE (u16LE v ++ rest) 0 = v := by
  unfold readU16LE
  rw [byteAt_append_left (u16LE v) rest 0 (by rw [u16LE_size]; decide),
      byteAt_append_left (u16LE v) rest 1 (by rw [u16LE_size]; decide)]
  exact u16_of_le_bytes v

private theorem readU32LE_skip (a b : ByteArray) (off : Nat) (h : a.size <= off) :
    readU32LE (a ++ b) off = readU32LE b (off - a.size) := by
  unfold readU32LE
  rw [byteAt_append_right a b off h,
      byteAt_append_right a b (off + 1) (by omega),
      byteAt_append_right a b (off + 2) (by omega),
      byteAt_append_right a b (off + 3) (by omega)]
  have e1 : off + 1 - a.size = off - a.size + 1 := by omega
  have e2 : off + 2 - a.size = off - a.size + 2 := by omega
  have e3 : off + 3 - a.size = off - a.size + 3 := by omega
  rw [e1, e2, e3]

private theorem readU32LE_head (v : UInt32) (rest : ByteArray) :
    readU32LE (u32LE v ++ rest) 0 = v := by
  unfold readU32LE
  rw [byteAt_append_left (u32LE v) rest 0 (by rw [u32LE_size]; decide),
      byteAt_append_left (u32LE v) rest 1 (by rw [u32LE_size]; decide),
      byteAt_append_left (u32LE v) rest 2 (by rw [u32LE_size]; decide),
      byteAt_append_left (u32LE v) rest 3 (by rw [u32LE_size]; decide)]
  exact u32_of_le_bytes v

private theorem readU64LE_skip (a b : ByteArray) (off : Nat) (h : a.size <= off) :
    readU64LE (a ++ b) off = readU64LE b (off - a.size) := by
  unfold readU64LE
  rw [byteAt_append_right a b off h,
      byteAt_append_right a b (off + 1) (by omega),
      byteAt_append_right a b (off + 2) (by omega),
      byteAt_append_right a b (off + 3) (by omega),
      byteAt_append_right a b (off + 4) (by omega),
      byteAt_append_right a b (off + 5) (by omega),
      byteAt_append_right a b (off + 6) (by omega),
      byteAt_append_right a b (off + 7) (by omega)]
  have e1 : off + 1 - a.size = off - a.size + 1 := by omega
  have e2 : off + 2 - a.size = off - a.size + 2 := by omega
  have e3 : off + 3 - a.size = off - a.size + 3 := by omega
  have e4 : off + 4 - a.size = off - a.size + 4 := by omega
  have e5 : off + 5 - a.size = off - a.size + 5 := by omega
  have e6 : off + 6 - a.size = off - a.size + 6 := by omega
  have e7 : off + 7 - a.size = off - a.size + 7 := by omega
  rw [e1, e2, e3, e4, e5, e6, e7]

private theorem readU64LE_head (v : UInt64) (rest : ByteArray) :
    readU64LE (u64LE v ++ rest) 0 = v := by
  unfold readU64LE
  rw [byteAt_append_left (u64LE v) rest 0 (by rw [u64LE_size]; decide),
      byteAt_append_left (u64LE v) rest 1 (by rw [u64LE_size]; decide),
      byteAt_append_left (u64LE v) rest 2 (by rw [u64LE_size]; decide),
      byteAt_append_left (u64LE v) rest 3 (by rw [u64LE_size]; decide),
      byteAt_append_left (u64LE v) rest 4 (by rw [u64LE_size]; decide),
      byteAt_append_left (u64LE v) rest 5 (by rw [u64LE_size]; decide),
      byteAt_append_left (u64LE v) rest 6 (by rw [u64LE_size]; decide),
      byteAt_append_left (u64LE v) rest 7 (by rw [u64LE_size]; decide)]
  exact u64_of_le_bytes v

private theorem readFixed_skip (a b : ByteArray) (off n : Nat) (h : a.size <= off) :
    readFixed (a ++ b) off n = readFixed b (off - a.size) n := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed]
  · intro i hi1 _
    simp only [readFixed, Array.getElem_ofFn]
    rw [byteAt_append_right a b (off + i) (by omega)]
    have heq : off + i - a.size = off - a.size + i := by omega
    rw [heq]

private theorem readFixed_head (a b : ByteArray) (n : Nat) (h : a.size = n) :
    readFixed (a ++ b) 0 n = a := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed, h]
  · intro i hi1 _
    have hi : i < n := by simpa [readFixed] using hi1
    have hlt : i < a.size := by rw [h]; exact hi
    simp only [readFixed, Array.getElem_ofFn, Nat.zero_add]
    rw [byteAt_append_left a b i hlt]
    unfold byteAt
    simp only [hlt, ↓reduceDIte]
    rfl

private theorem allZeroRange_skip (a b : ByteArray) (off n : Nat) (h : a.size <= off) :
    allZeroRange (a ++ b) off n = allZeroRange b (off - a.size) n := by
  unfold allZeroRange
  congr 1
  funext i
  rw [byteAt_append_right a b (off + i) (by omega)]
  have heq : off + i - a.size = off - a.size + i := by omega
  rw [heq]

private theorem allZeroRange_zeroBytes_head (n : Nat) (rest : ByteArray) :
    allZeroRange (zeroBytes n ++ rest) 0 n = true := by
  unfold allZeroRange
  rw [List.all_eq_true]
  intro i hi
  rw [List.mem_range] at hi
  simp only [Nat.zero_add]
  have hlt : i < (zeroBytes n).size := by rw [zeroBytes_size]; exact hi
  rw [byteAt_append_left (zeroBytes n) rest i hlt]
  have hlt' : i < (ByteArray.mk (Array.replicate n (0 : UInt8))).size := by
    simpa [zeroBytes] using hlt
  unfold zeroBytes byteAt
  simp only [hlt', ↓reduceDIte]
  change (Array.replicate n (0 : UInt8))[i]'_ == 0
  simp

private theorem allZeroRange_u16_zero_head (rest : ByteArray) :
    allZeroRange (u16LE 0 ++ rest) 0 2 = true := by
  unfold allZeroRange
  have h0 : byteAt (u16LE 0 ++ rest) 0 = 0 := by
    rw [byteAt_append_left (u16LE 0) rest 0 (by decide)]; rfl
  have h1 : byteAt (u16LE 0 ++ rest) 1 = 0 := by
    rw [byteAt_append_left (u16LE 0) rest 1 (by decide)]; rfl
  simp [List.range, List.range.loop, h0, h1]

private theorem allZeroRange_u32_zero_head (rest : ByteArray) :
    allZeroRange (u32LE 0 ++ rest) 0 4 = true := by
  unfold allZeroRange
  have h0 : byteAt (u32LE 0 ++ rest) 0 = 0 := by
    rw [byteAt_append_left (u32LE 0) rest 0 (by decide)]; rfl
  have h1 : byteAt (u32LE 0 ++ rest) 1 = 0 := by
    rw [byteAt_append_left (u32LE 0) rest 1 (by decide)]; rfl
  have h2 : byteAt (u32LE 0 ++ rest) 2 = 0 := by
    rw [byteAt_append_left (u32LE 0) rest 2 (by decide)]; rfl
  have h3 : byteAt (u32LE 0 ++ rest) 3 = 0 := by
    rw [byteAt_append_left (u32LE 0) rest 3 (by decide)]; rfl
  simp [List.range, List.range.loop, h0, h1, h2, h3]

/-! ### Exact header and fixed-record size theorems -/

/-- `NodeFaultPayloadV1.encodeHeader` always produces an exact 128-byte header. -/
theorem nodeFaultPayloadHeader_size (p : NodeFaultPayloadV1) :
    p.encodeHeader.size = 128 := by
  simp [NodeFaultPayloadV1.encodeHeader, concatBytes, ByteArray.size_append,
        nodePayloadMagic_size, u16LE_size, u64LE_size, fixedBytes_size]

/-- `NodeFaultFieldV1.encodeHeader` always produces an exact 8-byte field header. -/
theorem nodeFaultFieldHeader_size (f : NodeFaultFieldV1) :
    f.encodeHeader.size = 8 := by
  simp [NodeFaultFieldV1.encodeHeader, concatBytes, ByteArray.size_append,
        u16LE_size, u32LE_size]

/-- `NodeFaultEvidenceV1.encode` always produces an exact 228-byte record. -/
theorem nodeFaultEvidence_size (e : NodeFaultEvidenceV1) :
    e.encode.size = 228 := by
  simp [NodeFaultEvidenceV1.encode, concatBytes, ByteArray.size_append,
        nodeEvidenceMagic_size, u16LE_size, u64LE_size, fixedBytes_size]

/-- `MemoryMutationPayloadV1.encodeHeader` always produces an exact 104-byte header. -/
theorem memoryMutationHeader_size (p : MemoryMutationPayloadV1) :
    p.encodeHeader.size = 104 := by
  simp [MemoryMutationPayloadV1.encodeHeader, concatBytes, ByteArray.size_append,
        memPayloadMagic_size, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size, zeroBytes_size]

/-- `MemoryMutationBatchV1.encodeHeader` always produces an exact 80-byte header. -/
theorem memoryBatchHeader_size (b : MemoryMutationBatchV1) (n : UInt32) (prep : Bool) :
    (b.encodeHeader n prep).size = 80 := by
  cases prep <;>
    simp [MemoryMutationBatchV1.encodeHeader, concatBytes, ByteArray.size_append,
          memBatchMagic_size, u16LE_size, u32LE_size, fixedBytes_size, zeroBytes_size]

/-- `encodeBatchRecordHeader` always produces an exact 40-byte record header. -/
theorem memoryBatchRecordHeader_size (h : ByteArray) (n : UInt32) :
    (encodeBatchRecordHeader h n).size = 40 := by
  simp [encodeBatchRecordHeader, concatBytes, ByteArray.size_append, fixedBytes_size, u32LE_size]

/-- `MemoryMutationEvidenceV1.encodeHeader` always produces an exact 304-byte header. -/
theorem memoryEvidenceHeader_size (e : MemoryMutationEvidenceV1) (ts : ByteArray) :
    (e.encodeHeader ts).size = 304 := by
  simp [MemoryMutationEvidenceV1.encodeHeader, concatBytes, ByteArray.size_append,
        memEvidenceMagic_size, u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]

/-- `MemoryMutationBatchEvidenceV1.encodeHeader` always produces an exact 80-byte header. -/
theorem memoryBatchEvidenceHeader_size (b : MemoryMutationBatchEvidenceV1) (n : UInt32) :
    (b.encodeHeader n).size = 80 := by
  simp [MemoryMutationBatchEvidenceV1.encodeHeader, concatBytes, ByteArray.size_append,
        memBatchEvMagic_size, u16LE_size, u32LE_size, fixedBytes_size, zeroBytes_size]

/-- Fixed memory evidence sub-record sizes (`32 B`, `104 B`, `104 B`, `48 B`). -/
theorem memoryTranslationRecord_size (r : MemoryTranslationRecordV1) : r.encode.size = 32 := by
  simp [MemoryTranslationRecordV1.encode, concatBytes, ByteArray.size_append,
        u16LE_size, u32LE_size, u64LE_size]

theorem memoryMutationFragment_size (f : MemoryMutationFragmentV1) : f.encode.size = 104 := by
  simp [MemoryMutationFragmentV1.encode, concatBytes, ByteArray.size_append,
        u32LE_size, u64LE_size, fixedBytes_size]

theorem memoryMappingRecord_size (m : MemoryMappingRecordV1) : m.encode.size = 104 := by
  simp [MemoryMappingRecordV1.encode, concatBytes, ByteArray.size_append,
        u32LE_size, u64LE_size, fixedBytes_size]

theorem memoryDirtyRange_size (d : MemoryDirtyRangeV1) : d.encode.size = 48 := by
  simp [MemoryDirtyRangeV1.encode, concatBytes, ByteArray.size_append,
        u32LE_size, u64LE_size, fixedBytes_size]

/-- `FaultEventHeaderV1.encode` always produces an exact 320-byte header. -/
theorem faultEventHeader_size (h : FaultEventHeaderV1) :
    h.encode.size = 320 := by
  simp [FaultEventHeaderV1.encode, concatBytes, ByteArray.size_append,
        u16LE_size, u32LE_size, u64LE_size, fixedBytes_size]

/-- `FaultEventSlotV1.encode` always produces an exact 384-byte slot. -/
theorem faultEventSlot_size (s : FaultEventSlotV1) :
    s.encode.size = 384 := by
  simp [FaultEventSlotV1.encode, concatBytes, ByteArray.size_append,
        u64LE_size, fixedBytes_size, zeroBytes_size, FAULT_EVENT_HEADER_V1_BYTES]

/-- `FaultTerminalEvidenceV1.encode` always produces an exact 128-byte record. -/
theorem terminalEvidence_size (t : FaultTerminalEvidenceV1) :
    t.encode.size = 128 := by
  simp [FaultTerminalEvidenceV1.encode, concatBytes, ByteArray.size_append,
        expectedTerminalMagic_size, u16LE_size, u32LE_size, u64LE_size,
        fixedBytes_size, zeroBytes_size]

/-- `FaultSystemCapabilityManifestV1.encode` always produces an exact 160-byte manifest. -/
theorem systemManifest_size (m : FaultSystemCapabilityManifestV1) :
    m.encode.size = 160 := by
  simp [FaultSystemCapabilityManifestV1.encode, concatBytes, ByteArray.size_append,
        sysManifestMagic_size, u16LE_size, u32LE_size, fixedBytes_size]

/-- Manifest header and row header sizes (`56 B` headers; `42 / 52 / 88 / 64 / 64 B` row headers). -/
theorem registerManifestHeader_size (m : FaultRegisterCapabilityManifestV1) (body : ByteArray) :
    (m.encodeHeader body).size = 56 := by
  simp [FaultRegisterCapabilityManifestV1.encodeHeader, concatBytes, ByteArray.size_append,
        regManifestMagic_size, u16LE_size, u32LE_size, Crucible.Crypto.Blake3.hash_size,
        Crucible.Crypto.Blake3.OUT_LEN]

theorem registerRowHeader_size (r : FaultRegisterCapabilityRowV1) : r.encodeHeader.size = 42 := by
  simp [FaultRegisterCapabilityRowV1.encodeHeader, concatBytes, ByteArray.size_append,
        u16LE_size, u32LE_size, u64LE_size]

theorem interruptManifestHeader_size (m : FaultInterruptCapabilityManifestV1) (body : ByteArray) :
    (m.encodeHeader body).size = 56 := by
  simp [FaultInterruptCapabilityManifestV1.encodeHeader, concatBytes, ByteArray.size_append,
        irqManifestMagic_size, u16LE_size, u32LE_size, Crucible.Crypto.Blake3.hash_size,
        Crucible.Crypto.Blake3.OUT_LEN]

theorem interruptRowHeader_size (r : FaultInterruptCapabilityRowV1) : r.encodeHeader.size = 52 := by
  simp [FaultInterruptCapabilityRowV1.encodeHeader, concatBytes, ByteArray.size_append,
        u8Byte_size, u16LE_size, u32LE_size, u64LE_size]

theorem hardwareManifestHeader_size (m : FaultHardwareErrorCapabilityManifestV1) (body : ByteArray) :
    (m.encodeHeader body).size = 56 := by
  simp [FaultHardwareErrorCapabilityManifestV1.encodeHeader, concatBytes, ByteArray.size_append,
        hwManifestMagic_size, u16LE_size, u32LE_size, Crucible.Crypto.Blake3.hash_size,
        Crucible.Crypto.Blake3.OUT_LEN]

theorem hardwareRowHeader_size (r : FaultHardwareErrorCapabilityRowV1) : r.encodeHeader.size = 88 := by
  simp [FaultHardwareErrorCapabilityRowV1.encodeHeader, concatBytes, ByteArray.size_append,
        u8Byte_size, u16LE_size, u32LE_size, u64LE_size]

theorem clockManifestHeader_size (m : FaultClockCapabilityManifestV2) (body : ByteArray) :
    (m.encodeHeader body).size = 56 := by
  simp [FaultClockCapabilityManifestV2.encodeHeader, concatBytes, ByteArray.size_append,
        clkManifestMagic_size, u16LE_size, u32LE_size, Crucible.Crypto.Blake3.hash_size,
        Crucible.Crypto.Blake3.OUT_LEN]

theorem clockRowHeader_size (r : FaultClockCapabilityRowV2) : r.encodeHeader.size = 64 := by
  simp [FaultClockCapabilityRowV2.encodeHeader, concatBytes, ByteArray.size_append,
        u8Byte_size, u16LE_size, u32LE_size, u64LE_size, zeroBytes_size]

theorem acceleratorManifestHeader_size (m : FaultAcceleratorCapabilityManifestV1) (body : ByteArray) :
    (m.encodeHeader body).size = 56 := by
  simp [FaultAcceleratorCapabilityManifestV1.encodeHeader, concatBytes, ByteArray.size_append,
        accManifestMagic_size, u16LE_size, u32LE_size, Crucible.Crypto.Blake3.hash_size,
        Crucible.Crypto.Blake3.OUT_LEN]

theorem acceleratorRowHeader_size (r : FaultAcceleratorCapabilityRowV1) : r.encodeHeader.size = 64 := by
  simp [FaultAcceleratorCapabilityRowV1.encodeHeader, concatBytes, ByteArray.size_append,
        u8Byte_size, u16LE_size, u32LE_size, u64LE_size, zeroBytes_size]

/-! ### Enum wire roundtrips -/

theorem nodeOperation_wire_roundtrip (o : NodeFaultOperationV1) :
    NodeFaultOperationV1.fromU16 o.toU16 = .ok o := by cases o <;> rfl

theorem nodeTargetKind_wire_roundtrip (t : NodeFaultTargetKindV1) :
    NodeFaultTargetKindV1.fromU16 t.toU16 = .ok t := by cases t <;> rfl

theorem nodeFieldType_wire_roundtrip (t : NodeFaultFieldTypeV1) :
    NodeFaultFieldTypeV1.fromU16 t.toU16 = .ok t := by cases t <;> rfl

theorem faultEventOutcome_wire_roundtrip (o : FaultEventOutcomeV1) :
    FaultEventOutcomeV1.fromU16 o.toU16 = .ok o := by cases o <;> rfl

theorem faultTerminalReason_wire_roundtrip (r : FaultTerminalReasonV1) :
    FaultTerminalReasonV1.fromU32 r.toU32 = .ok r := by cases r <;> rfl

theorem faultTerminalResource_wire_roundtrip (r : Option FaultTerminalResourceV1) :
    FaultTerminalResourceV1.fromU16Opt (match r with | none => 0 | some x => x.toU16) = .ok r := by
  cases r with
  | none => rfl
  | some x => cases x <;> rfl

/-! ### Exact roundtrip theorems -/

private theorem concatBytes_append (xs ys : List ByteArray) :
    concatBytes (xs ++ ys) = concatBytes xs ++ concatBytes ys := by
  induction xs with
  | nil => simp [concatBytes]
  | cons x xs ih => simp [concatBytes, ih, ByteArray.append_assoc]

private theorem readU16LE_of_chunks (pre post : List ByteArray) (v : UInt16) (off : Nat)
    (hoff : (concatBytes pre).size = off) :
    readU16LE (concatBytes (pre ++ u16LE v :: post)) off = v := by
  rw [concatBytes_append, concatBytes, readU16LE_skip _ _ _ (by omega), hoff, Nat.sub_self]
  exact readU16LE_head v (concatBytes post)

private theorem readU32LE_of_chunks (pre post : List ByteArray) (v : UInt32) (off : Nat)
    (hoff : (concatBytes pre).size = off) :
    readU32LE (concatBytes (pre ++ u32LE v :: post)) off = v := by
  rw [concatBytes_append, concatBytes, readU32LE_skip _ _ _ (by omega), hoff, Nat.sub_self]
  exact readU32LE_head v (concatBytes post)

private theorem readU64LE_of_chunks (pre post : List ByteArray) (v : UInt64) (off : Nat)
    (hoff : (concatBytes pre).size = off) :
    readU64LE (concatBytes (pre ++ u64LE v :: post)) off = v := by
  rw [concatBytes_append, concatBytes, readU64LE_skip _ _ _ (by omega), hoff, Nat.sub_self]
  exact readU64LE_head v (concatBytes post)

private theorem readFixed_of_chunks (pre post : List ByteArray) (bs : ByteArray) (off n : Nat)
    (hoff : (concatBytes pre).size = off) (hbs : bs.size = n) :
    readFixed (concatBytes (pre ++ fixedBytes n bs :: post)) off n = bs := by
  rw [concatBytes_append, concatBytes, readFixed_skip _ _ _ _ (by omega), hoff, Nat.sub_self,
      fixedBytes_eq_self n bs hbs]
  exact readFixed_head bs (concatBytes post) n hbs

private theorem allZeroRange_zeroBytes_of_chunks (pre post : List ByteArray) (off n : Nat)
    (hoff : (concatBytes pre).size = off) :
    allZeroRange (concatBytes (pre ++ zeroBytes n :: post)) off n = true := by
  rw [concatBytes_append, concatBytes, allZeroRange_skip _ _ _ _ (by omega), hoff, Nat.sub_self]
  exact allZeroRange_zeroBytes_head n (concatBytes post)

private theorem allZeroRange_u16_of_chunks (pre post : List ByteArray) (off : Nat)
    (hoff : (concatBytes pre).size = off) :
    allZeroRange (concatBytes (pre ++ u16LE 0 :: post)) off 2 = true := by
  rw [concatBytes_append, concatBytes, allZeroRange_skip _ _ _ _ (by omega), hoff, Nat.sub_self]
  exact allZeroRange_u16_zero_head (concatBytes post)

private theorem allZeroRange_u32_of_chunks (pre post : List ByteArray) (off : Nat)
    (hoff : (concatBytes pre).size = off) :
    allZeroRange (concatBytes (pre ++ u32LE 0 :: post)) off 4 = true := by
  rw [concatBytes_append, concatBytes, allZeroRange_skip _ _ _ _ (by omega), hoff, Nat.sub_self]
  exact allZeroRange_u32_zero_head (concatBytes post)

local instance : LawfulBEq ByteArray where
  eq_of_beq {a b} h := by
    cases a with | mk da =>
    cases b with | mk db =>
    change (da == db) = true at h
    exact congrArg ByteArray.mk (eq_of_beq h)
  rfl {a} := by
    cases a with | mk da =>
    exact beq_self_eq_true da

section RoundtripProofs

attribute [local simp]
  concatBytes ByteArray.size_append
  u8Byte_size u16LE_size u32LE_size u64LE_size
  fixedBytes_size zeroBytes_size
  nodeEvidenceMagic_size expectedTerminalMagic_size sysManifestMagic_size
  FAULT_EVENT_HEADER_V1_BYTES

/-- Lossless 228-byte `NodeFaultEvidenceV1` (`CRUCNEV1`) encode/decode roundtrip. -/
theorem nodeFaultEvidence_roundtrip (e : NodeFaultEvidenceV1) (hwf : e.WellFormed) :
    NodeFaultEvidenceV1.decode e.encode = .ok e := by
  rcases hwf with ⟨hval, hah, hth, hsh, hreq, hbef, haft⟩
  have hsz : e.encode.size = NODE_FAULT_EVIDENCE_V1_BYTES := nodeFaultEvidence_size e
  have hmagic : readFixed e.encode 0 8 = NODE_FAULT_EVIDENCE_MAGIC_V1 :=
    readFixed_head _ _ 8 nodeEvidenceMagic_size
  have f8 : readU16LE e.encode 8 = NODE_FAULT_PAYLOAD_VERSION_V1 :=
    readU16LE_of_chunks [_] _ _ 8 (by simp)
  have f10 : readU16LE e.encode 10 = e.commandKind.toU16 :=
    readU16LE_of_chunks [_, _] _ _ 10 (by simp)
  have f12 : readU16LE e.encode 12 = e.operation.toU16 :=
    readU16LE_of_chunks [_, _, _] _ _ 12 (by simp)
  have f14 : readU16LE e.encode 14 = e.targetKind.toU16 :=
    readU16LE_of_chunks [_, _, _, _] _ _ 14 (by simp)
  have f16 : readU16LE e.encode 16 = e.modelPhase :=
    readU16LE_of_chunks [_, _, _, _, _] _ _ 16 (by simp)
  have f18 : readU16LE e.encode 18 = 0 :=
    readU16LE_of_chunks [_, _, _, _, _, _] _ _ 18 (by simp)
  have f20 : readU64LE e.encode 20 = e.generation :=
    readU64LE_of_chunks [_, _, _, _, _, _, _] _ _ 20 (by simp)
  have f28 : readU64LE e.encode 28 = e.priorGeneration :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _] _ _ 28 (by simp)
  have f36 : readFixed e.encode 36 32 = e.actionHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _] _ _ 36 32 (by simp) hah
  have f68 : readFixed e.encode 68 32 = e.targetHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _] _ _ 68 32 (by simp) hth
  have f100 : readFixed e.encode 100 32 = e.schemaHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _] _ _ 100 32 (by simp) hsh
  have f132 : readFixed e.encode 132 32 = e.requestSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _] _ _ 132 32 (by simp) hreq
  have f164 : readFixed e.encode 164 32 = e.beforeSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 164 32 (by simp) hbef
  have f196 : readFixed e.encode 196 32 = e.afterSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 196 32 (by simp) haft
  unfold NodeFaultEvidenceV1.decode
  simp only [hsz, hmagic, f8, f10, f12, f14, f16, f18, f20, f28,
    f36, f68, f100, f132, f164, f196,
    bne_self_eq_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    Crucible.Protocol.FaultCommandAbi.commandKind_wire_roundtrip,
    nodeOperation_wire_roundtrip, nodeTargetKind_wire_roundtrip,
    bind, Except.bind, pure, Except.pure, hval]

/-- Lossless 320-byte `FaultEventHeaderV1` encode/decode roundtrip. -/
theorem faultEventHeader_roundtrip (h : FaultEventHeaderV1) (hwf : h.WellFormed) :
    FaultEventHeaderV1.decodeHeader h.encode = .ok h := by
  rcases hwf with ⟨hval, hbh, hoh, hah, hth, hbef, haft, hev, hpay⟩
  have hsz : h.encode.size = FAULT_EVENT_HEADER_V1_BYTES := faultEventHeader_size h
  have hcmd : isEventCommandKind h.commandKind = true := by
    unfold FaultEventHeaderV1.validate at hval
    cases hk : isEventCommandKind h.commandKind
    · simp [hk] at hval
    · rfl
  have f0 : readU16LE h.encode 0 = FAULT_COMMAND_ABI_MAJOR :=
    readU16LE_of_chunks [] _ _ 0 (by simp)
  have f2 : readU16LE h.encode 2 = FAULT_COMMAND_ABI_MINOR :=
    readU16LE_of_chunks [_] _ _ 2 (by simp)
  have f4 : readU16LE h.encode 4 = h.commandKind.toU16 :=
    readU16LE_of_chunks [_, _] _ _ 4 (by simp)
  have f6 : readU16LE h.encode 6 = h.outcome.toU16 :=
    readU16LE_of_chunks [_, _, _] _ _ 6 (by simp)
  have f8 : readU32LE h.encode 8 = FAULT_COMMAND_SEMANTIC_VERSION :=
    readU32LE_of_chunks [_, _, _, _] _ _ 8 (by simp)
  have f12 : readU64LE h.encode 12 = h.eventSequence :=
    readU64LE_of_chunks [_, _, _, _, _] _ _ 12 (by simp)
  have f20 : readU64LE h.encode 20 = h.ruleCommandSequence :=
    readU64LE_of_chunks [_, _, _, _, _, _] _ _ 20 (by simp)
  have f28 : readU64LE h.encode 28 = h.observedIcount :=
    readU64LE_of_chunks [_, _, _, _, _, _, _] _ _ 28 (by simp)
  have f36 : readU16LE h.encode 36 = h.modelPhase :=
    readU16LE_of_chunks [_, _, _, _, _, _, _, _] _ _ 36 (by simp)
  have f38 : readU16LE h.encode 38 = h.targetKind :=
    readU16LE_of_chunks [_, _, _, _, _, _, _, _, _] _ _ 38 (by simp)
  have f40 : readU64LE h.encode 40 = h.generation :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _] _ _ 40 (by simp)
  have f48 : readFixed h.encode 48 32 = h.bindingHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _] _ _ 48 32 (by simp) hbh
  have f80 : readFixed h.encode 80 32 = h.opportunityHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _] _ _ 80 32 (by simp) hoh
  have f112 : readFixed h.encode 112 32 = h.actionHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 112 32 (by simp) hah
  have f144 : readFixed h.encode 144 32 = h.targetHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 144 32 (by simp) hth
  have f176 : readFixed h.encode 176 32 = h.beforeHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 176 32 (by simp) hbef
  have f208 : readFixed h.encode 208 32 = h.afterHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 208 32 (by simp) haft
  have f240 : readFixed h.encode 240 32 = h.evidenceHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 240 32 (by simp) hev
  have f272 : readFixed h.encode 272 32 = h.payloadHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 272 32 (by simp) hpay
  have f304 : readU64LE h.encode 304 = h.payloadOffset :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 304 (by simp)
  have f312 : readU32LE h.encode 312 = h.payloadLength :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 312 (by simp)
  have f316 : readU32LE h.encode 316 = 0 :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 316 (by simp)
  unfold FaultEventHeaderV1.decodeHeader
  simp only [hsz, f0, f2, f4, f6, f8, f12, f20, f28, f36, f38, f40,
    f48, f80, f112, f144, f176, f208, f240, f272, f304, f312, f316, hcmd,
    bne_self_eq_false, Bool.false_or, Bool.false_eq_true, Bool.not_true, ↓reduceIte,
    Crucible.Protocol.FaultCommandAbi.commandKind_wire_roundtrip,
    faultEventOutcome_wire_roundtrip,
    bind, Except.bind, pure, Except.pure, hval]

/-- Lossless 384-byte `FaultEventSlotV1` encode/decode roundtrip. -/
theorem faultEventSlot_roundtrip (s : FaultEventSlotV1)
    (hhdr : s.header.size = FAULT_EVENT_HEADER_V1_BYTES) :
    FaultEventSlotV1.decode s.encode = .ok s := by
  have hsz : s.encode.size = FAULT_EVENT_SLOT_V1_BYTES := faultEventSlot_size s
  have hzero : allZeroRange s.encode 344 40 = true :=
    allZeroRange_zeroBytes_of_chunks [_, _, _, _] _ 344 40 (by simp)
  have f0 : readU64LE s.encode 0 = s.reservationStart :=
    readU64LE_of_chunks [] _ _ 0 (by simp)
  have f8 : readU64LE s.encode 8 = s.payloadStart :=
    readU64LE_of_chunks [_] _ _ 8 (by simp)
  have f16 : readU64LE s.encode 16 = s.reservationEnd :=
    readU64LE_of_chunks [_, _] _ _ 16 (by simp)
  have f24 : readFixed s.encode 24 FAULT_EVENT_HEADER_V1_BYTES = s.header :=
    readFixed_of_chunks [_, _, _] _ _ 24 FAULT_EVENT_HEADER_V1_BYTES (by simp) hhdr
  unfold FaultEventSlotV1.decode
  simp only [hsz, hzero, f0, f8, f16, f24,
    bne_self_eq_false, Bool.false_eq_true, Bool.not_true, ↓reduceIte, pure, Except.pure]

/-- Lossless 128-byte `FaultTerminalEvidenceV1` encode/decode roundtrip. -/
theorem terminalEvidence_roundtrip (t : FaultTerminalEvidenceV1) (hwf : t.WellFormed) :
    FaultTerminalEvidenceV1.decode t.encode = .ok t := by
  rcases hwf with ⟨hval, hsha⟩
  have hsz : t.encode.size = FAULT_TERMINAL_EVIDENCE_V1_BYTES := terminalEvidence_size t
  have hmagic : readFixed t.encode 0 8 = FaultTerminalEvidenceV1.expectedMagic t.reason :=
    readFixed_head _ _ 8 (expectedTerminalMagic_size t.reason)
  have hmagicOk : (FaultTerminalEvidenceV1.expectedMagic t.reason != FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1 &&
      FaultTerminalEvidenceV1.expectedMagic t.reason != FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1) = false := by
    cases t.reason <;> simp [FaultTerminalEvidenceV1.expectedMagic]
  have hz22 : allZeroRange t.encode 22 2 = true :=
    allZeroRange_u16_of_chunks [_, _, _, _, _] _ 22 (by simp)
  have hz68 : allZeroRange t.encode 68 4 = true :=
    allZeroRange_u32_of_chunks [_, _, _, _, _, _, _, _, _, _] _ 68 (by simp)
  have hz104 : allZeroRange t.encode 104 24 = true :=
    allZeroRange_zeroBytes_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ 104 24 (by simp)
  have f8 : readU32LE t.encode 8 = t.reason.toU32 :=
    readU32LE_of_chunks [_] _ _ 8 (by simp)
  have f12 : readU32LE t.encode 12 = t.eventOccupancy :=
    readU32LE_of_chunks [_, _] _ _ 12 (by simp)
  have f16 : readU32LE t.encode 16 = t.eventCapacity :=
    readU32LE_of_chunks [_, _, _] _ _ 16 (by simp)
  have f20 : readU16LE t.encode 20 = t.attemptedOutcome :=
    readU16LE_of_chunks [_, _, _, _] _ _ 20 (by simp)
  have f24 : readU64LE t.encode 24 = t.attemptedPayloadLength :=
    readU64LE_of_chunks [_, _, _, _, _, _] _ _ 24 (by simp)
  have f32 : readFixed t.encode 32 32 = t.attemptedPayloadSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _] _ _ 32 32 (by simp) hsha
  have f64 : readU16LE t.encode 64 = (match t.resource with | none => 0 | some r => r.toU16) :=
    readU16LE_of_chunks [_, _, _, _, _, _, _, _] _ _ 64 (by simp)
  have f66 : readU16LE t.encode 66 = 1 :=
    readU16LE_of_chunks [_, _, _, _, _, _, _, _, _] _ _ 66 (by simp)
  have f72 : readU64LE t.encode 72 = t.current :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _] _ _ 72 (by simp)
  have f80 : readU64LE t.encode 80 = t.requested :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _] _ _ 80 (by simp)
  have f88 : readU64LE t.encode 88 = t.configured :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 88 (by simp)
  have f96 : readU64LE t.encode 96 = t.hard :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 96 (by simp)
  unfold FaultTerminalEvidenceV1.decode
  simp only [hsz, hmagic, hmagicOk, hz22, hz68, hz104,
    f8, f12, f16, f20, f24, f32, f64, f66, f72, f80, f88, f96,
    bne_self_eq_false, Bool.false_or, Bool.false_eq_true, Bool.not_true, ↓reduceIte,
    faultTerminalReason_wire_roundtrip, faultTerminalResource_wire_roundtrip,
    bind, Except.bind, pure, Except.pure, hval]

/-- Lossless 160-byte `FaultSystemCapabilityManifestV1` (`CRUCFSM1`) encode/decode roundtrip. -/
theorem systemManifest_roundtrip (m : FaultSystemCapabilityManifestV1) (hwf : m.WellFormed) :
    FaultSystemCapabilityManifestV1.decode m.encode = .ok m := by
  rcases hwf with ⟨hval, h1, h2, h3, h4⟩
  have hsz : m.encode.size = FAULT_SYSTEM_MANIFEST_V1_BYTES := systemManifest_size m
  have hmagic : readFixed m.encode 0 8 = FAULT_SYSTEM_MANIFEST_MAGIC_V1 :=
    readFixed_head _ _ 8 sysManifestMagic_size
  have f8 : readU16LE m.encode 8 = FAULT_SYSTEM_MANIFEST_VERSION_V1 :=
    readU16LE_of_chunks [_] _ _ 8 (by simp)
  have f10 : readU16LE m.encode 10 = 0 :=
    readU16LE_of_chunks [_, _] _ _ 10 (by simp)
  have f12 : readU32LE m.encode 12 = UInt32.ofNat FAULT_SYSTEM_MANIFEST_V1_BYTES :=
    readU32LE_of_chunks [_, _, _] _ _ 12 (by simp)
  have f16 : readU32LE m.encode 16 = m.semanticVersion :=
    readU32LE_of_chunks [_, _, _, _] _ _ 16 (by simp)
  have f20 : readU32LE m.encode 20 = m.vmstateFormatVersion :=
    readU32LE_of_chunks [_, _, _, _, _] _ _ 20 (by simp)
  have f24 : readU32LE m.encode 24 = m.vmstateSectionCount :=
    readU32LE_of_chunks [_, _, _, _, _, _] _ _ 24 (by simp)
  have f28 : readU32LE m.encode 28 = 0 :=
    readU32LE_of_chunks [_, _, _, _, _, _, _] _ _ 28 (by simp)
  have f32 : readFixed m.encode 32 32 = m.vmstateSectionsSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _] _ _ 32 32 (by simp) h1
  have f64 : readFixed m.encode 64 32 = m.emulatorBuildId :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _] _ _ 64 32 (by simp) h2
  have f96 : readFixed m.encode 96 32 = m.emulatorAtomicPatchHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _] _ _ 96 32 (by simp) h3
  have f128 : readFixed m.encode 128 32 = m.shmemHeaderHash :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _] _ _ 128 32 (by simp) h4
  unfold FaultSystemCapabilityManifestV1.decode
  simp only [hsz, hmagic, f8, f10, f12, f16, f20, f24, f28, f32, f64, f96, f128,
    bne_self_eq_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure, hval]

/-- `CRUCFTQ1` target-manifest query encodes to exact 16 bytes. -/
theorem targetManifestQuery_size (q : FaultTargetManifestQueryV1) :
    q.encode.size = FAULT_TARGET_MANIFEST_QUERY_V1_BYTES := by
  simp [FaultTargetManifestQueryV1.encode, concatBytes, ByteArray.size_append,
    targetManifestQueryMagic_size, u16LE_size, zeroBytes_size, FAULT_TARGET_MANIFEST_QUERY_V1_BYTES]

/-- Wire-tag roundtrip for all 6 closed `FaultTargetManifestKind` variants. -/
theorem targetManifestKind_wire_roundtrip (k : FaultTargetManifestKind) :
    FaultTargetManifestKind.fromU16 k.toU16 = .ok k := by
  cases k <;> rfl

/-- Lossless 16-byte `FaultTargetManifestQueryV1` (`CRUCFTQ1`) encode/decode roundtrip. -/
theorem targetManifestQuery_roundtrip (q : FaultTargetManifestQueryV1) :
    FaultTargetManifestQueryV1.decode q.encode = .ok q := by
  have hsz : q.encode.size = FAULT_TARGET_MANIFEST_QUERY_V1_BYTES := targetManifestQuery_size q
  have hmagic : readFixed q.encode 0 8 = FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1 :=
    readFixed_head _ _ 8 targetManifestQueryMagic_size
  have f8 : readU16LE q.encode 8 = FAULT_TARGET_MANIFEST_QUERY_VERSION_V1 :=
    readU16LE_of_chunks [_] _ _ 8 (by simp [targetManifestQueryMagic_size])
  have f10 : readU16LE q.encode 10 = q.kind.toU16 :=
    readU16LE_of_chunks [_, _] _ _ 10 (by simp [targetManifestQueryMagic_size, u16LE_size])
  have hz12 : allZeroRange q.encode 12 4 = true :=
    allZeroRange_zeroBytes_of_chunks [_, _, _] _ 12 4 (by simp [targetManifestQueryMagic_size, u16LE_size])
  unfold FaultTargetManifestQueryV1.decode
  simp only [hsz, hmagic, f8, f10, hz12, targetManifestKind_wire_roundtrip,
    bne_self_eq_false, Bool.false_or, Bool.false_eq_true, Bool.not_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure]

private theorem readFixed_raw_of_chunks (pre post : List ByteArray) (bs : ByteArray) (off n : Nat)
    (hoff : (concatBytes pre).size = off) (hbs : bs.size = n) :
    readFixed (concatBytes (pre ++ bs :: post)) off n = bs := by
  rw [concatBytes_append, concatBytes, readFixed_skip _ _ _ _ (by omega), hoff, Nat.sub_self]
  exact readFixed_head bs (concatBytes post) n hbs

private theorem readFixed_zero (bs : ByteArray) (off : Nat) :
    readFixed bs off 0 = ByteArray.empty := by
  rfl

/-- Helper isolating the 56-byte `CRUCHWM1` empty-manifest header layout from
`Blake3.hash` reduction during kernel checking. -/
private theorem hardwareManifest_empty_header_fields (arch : FaultCapabilityScope)
    (hDigest : ByteArray) (hDigestSz : hDigest.size = 32) :
    let bs := concatBytes [
      FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1,
      u16LE FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1,
      u16LE arch.toU16,
      u32LE 0,
      u32LE 0,
      u32LE 0,
      hDigest
    ]
    bs.size = FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES ∧
    readFixed bs 0 8 = FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1 ∧
    readU16LE bs 8 = FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1 ∧
    readU16LE bs 10 = arch.toU16 ∧
    readU32LE bs 12 = 0 ∧
    readU32LE bs 16 = 0 ∧
    readU32LE bs 20 = 0 ∧
    readFixed bs 24 32 = hDigest := by
  have hmagicSz : FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1.size = 8 := by decide
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp [concatBytes, ByteArray.size_append, hmagicSz, u16LE_size, u32LE_size, hDigestSz,
      FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES]
  · exact readFixed_head _ _ 8 hmagicSz
  · exact readU16LE_of_chunks [_] _ _ 8 (by simp [hmagicSz])
  · exact readU16LE_of_chunks [_, _] _ _ 10 (by simp [hmagicSz, u16LE_size])
  · exact readU32LE_of_chunks [_, _, _] _ _ 12 (by simp [hmagicSz, u16LE_size])
  · exact readU32LE_of_chunks [_, _, _, _] _ _ 16 (by simp [hmagicSz, u16LE_size, u32LE_size])
  · exact readU32LE_of_chunks [_, _, _, _, _] _ _ 20 (by simp [hmagicSz, u16LE_size, u32LE_size])
  · exact readFixed_raw_of_chunks [_, _, _, _, _, _] [] hDigest 24 32
      (by simp [hmagicSz, u16LE_size, u32LE_size]) hDigestSz

/-- An empty `CRUCHWM1` hardware-error manifest (`rowCount = 0`) for `x86_64`
or `aarch64` encodes to its exact 56-byte header and decodes losslessly,
matching `fault_target_manifest/hardware.rs:317, 416`. -/
theorem hardwareManifest_empty_roundtrip (arch : FaultCapabilityScope)
    (harch : arch = .x86_64 ∨ arch = .aarch64) :
    let m : FaultHardwareErrorCapabilityManifestV1 := { architecture := arch, rows := [] }
    (m.encode >>= FaultHardwareErrorCapabilityManifestV1.decode) = .ok m := by
  intro m
  have hm_enc : m.encode = .ok (m.encodeHeader ByteArray.empty) := by
    have harchOk : (arch != .x86_64 && arch != .aarch64) = false := by
      rcases harch with rfl | rfl <;> decide
    unfold FaultHardwareErrorCapabilityManifestV1.encode
    simp [m, harchOk, FaultHardwareErrorCapabilityManifestV1.validateCompleteness,
      isStrictlyIncreasing, HARD_FAULT_TARGET_MANIFEST_ROWS,
      FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES, HARD_FAULT_PAYLOAD_BYTES,
      ByteArray.append_empty, pure, Except.pure, bind, Except.bind]
  have hb3Sz : (Crucible.Crypto.Blake3.hash ByteArray.empty).bytes.size = 32 :=
    Crucible.Crypto.Blake3.hash_size ByteArray.empty
  have ⟨hsz, hmagic, f8, f10, f12, f16, f20, f24⟩ :=
    hardwareManifest_empty_header_fields arch (Crucible.Crypto.Blake3.hash ByteArray.empty).bytes hb3Sz
  have hbsEq : m.encodeHeader ByteArray.empty =
      concatBytes [
        FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1,
        u16LE FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1,
        u16LE arch.toU16,
        u32LE 0,
        u32LE 0,
        u32LE 0,
        (Crucible.Crypto.Blake3.hash ByteArray.empty).bytes
      ] := rfl
  have hscope : FaultCapabilityScope.fromU16 arch.toU16 = .ok arch := by
    rcases harch with rfl | rfl <;> rfl
  rw [hm_enc]
  simp only [bind, Except.bind]
  unfold FaultHardwareErrorCapabilityManifestV1.decode
  rw [hbsEq]
  have hreenc : (FaultHardwareErrorCapabilityManifestV1.mk arch []).encode =
      .ok (concatBytes [
        FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1,
        u16LE FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1,
        u16LE arch.toU16,
        u32LE 0,
        u32LE 0,
        u32LE 0,
        (Crucible.Crypto.Blake3.hash ByteArray.empty).bytes
      ]) := by
    simpa [m, hbsEq] using hm_enc
  have hszLt : (56 < 56) = False := by decide
  have hszGt : (HARD_FAULT_PAYLOAD_BYTES.toNat < 56) = False := by decide
  have hrowGt : (HARD_FAULT_TARGET_MANIFEST_ROWS < 0) = False := by decide
  have hzeroToNat : (0 : UInt32).toNat = 0 := rfl
  have hrange0 : ([:0] : Std.Legacy.Range).size = 0 := rfl
  simp only [hsz, hmagic, f8, f10, f12, f16, f20, f24, hscope, hzeroToNat,
    FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES, Nat.add_zero,
    hszLt, hszGt, hrowGt, readFixed_zero, ByteArray.size_empty,
    decide_false, bne_self_eq_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure, Std.Legacy.Range.forIn_eq_forIn_range',
    hrange0, List.range'_zero, List.forIn_nil, List.reverse_nil, hreenc, m]

end RoundtripProofs

/-! ### Fail-closed rejection theorems -/

/-- Bad magic on `CRUCNEV1` evidence fails closed with `.versionOrReserved`. -/
theorem nodeFaultEvidence_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ NODE_FAULT_EVIDENCE_MAGIC_V1) :
    NodeFaultEvidenceV1.decode bytes = .error .versionOrReserved := by
  unfold NodeFaultEvidenceV1.decode
  have hne : (readFixed bytes 0 8 != NODE_FAULT_EVIDENCE_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `CRUCFSM1` system manifest fails closed with `.headerLength`. -/
theorem systemManifest_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_SYSTEM_MANIFEST_MAGIC_V1) :
    FaultSystemCapabilityManifestV1.decode bytes = .error .headerLength := by
  unfold FaultSystemCapabilityManifestV1.decode
  have hne : (readFixed bytes 0 8 != FAULT_SYSTEM_MANIFEST_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `CRUCNOD1` payload fails closed with `.length`. -/
theorem nodeFaultPayload_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ NODE_FAULT_PAYLOAD_MAGIC_V1) :
    NodeFaultPayloadV1.decode bytes = .error .length := by
  unfold NodeFaultPayloadV1.decode
  have hne : (readFixed bytes 0 8 != NODE_FAULT_PAYLOAD_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `FaultTerminalEvidenceV1` fails closed with `.capabilityInvariant`. -/
theorem terminalEvidence_rejects_bad_magic (bytes : ByteArray)
    (hsz : bytes.size = FAULT_TERMINAL_EVIDENCE_V1_BYTES)
    (hz22 : allZeroRange bytes 22 2 = true)
    (hz68 : allZeroRange bytes 68 4 = true)
    (hz104 : allZeroRange bytes 104 24 = true)
    (hver : readU16LE bytes 66 = 1)
    (hnotQ : readFixed bytes 0 8 ≠ FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1)
    (hnotR : readFixed bytes 0 8 ≠ FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1) :
    FaultTerminalEvidenceV1.decode bytes = .error .capabilityInvariant := by
  unfold FaultTerminalEvidenceV1.decode
  have hq : (readFixed bytes 0 8 != FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1) = true := bne_iff_ne.mpr hnotQ
  have hr : (readFixed bytes 0 8 != FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1) = true := bne_iff_ne.mpr hnotR
  simp [hsz, hz22, hz68, hz104, hver, hq, hr, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Any non-ascending adjacent tag pair in `CRUCNOD1` causes `fieldsStrictlyAscending` to return `false`. -/
theorem fieldsStrictlyAscending_false_of_inversion
    (pre suf : List NodeFaultFieldV1) (a b : NodeFaultFieldV1) (hinv : ¬ (a.tag < b.tag)) :
    fieldsStrictlyAscending (pre ++ a :: b :: suf) = false := by
  unfold fieldsStrictlyAscending
  suffices ∀ (prev : UInt16), fieldsStrictlyAscending.go prev (pre ++ a :: b :: suf) = false from this 0
  induction pre with
  | nil =>
    intro prev
    simp only [List.nil_append, fieldsStrictlyAscending.go]
    have hba : decide (a.tag < b.tag) = false := decide_eq_false hinv
    simp [hba]
  | cons x xs ih =>
    intro prev
    simp only [List.cons_append, fieldsStrictlyAscending.go]
    rw [ih x.tag]
    simp

/-- A non-`Remove` `CRUCNOD1` payload with unsorted tags fails closed with `.fieldOrder`. -/
theorem nodeFaultPayload_rejects_unsorted_tags (p : NodeFaultPayloadV1)
    (hcmd : isTypedNodeCommandKind p.commandKind = true)
    (hph : p.modelPhase ≠ 0)
    (hgen : p.generation ≠ 0)
    (hah : isNonzeroHash32 p.actionHash = true)
    (hth : isNonzeroHash32 p.targetHash = true)
    (hsh : isNonzeroHash32 p.schemaHash = true)
    (hlen : p.fields.length <= NODE_FAULT_MAX_FIELDS_V1)
    (hpair : nodeCommandTargetPairValid p.commandKind p.targetKind = true)
    (hnotRem : p.operation ≠ .remove)
    (hne : p.fields ≠ [])
    (hunsorted : fieldsStrictlyAscending p.fields = false) :
    p.validate = .error .fieldOrder := by
  unfold NodeFaultPayloadV1.validate
  have hphB : (p.modelPhase == 0) = false := beq_false_of_ne hph
  have hgenB : (p.generation == 0) = false := beq_false_of_ne hgen
  have hlenB : ¬ (p.fields.length > NODE_FAULT_MAX_FIELDS_V1) := by omega
  have hremB : (p.operation == .remove) = false := by
    cases h : p.operation <;> first | exact absurd h hnotRem | rfl
  have hemptyB : p.fields.isEmpty = false := by
    cases hf : p.fields with | nil => exact absurd hf hne | cons _ _ => rfl
  simp only [hcmd, hphB, hgenB, hah, hth, hsh, hlenB, hpair, hremB, hemptyB, hunsorted,
    Bool.not_true, Bool.not_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    decide_false, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Two overlapping register bitmasks (sharing a bit `< widthBits`) fail `registerMasksPartitionBits`
and therefore fail `FaultRegisterCapabilityRowV1.validate` closed with `.capabilityInvariant`. -/
theorem registerRow_rejects_overlapping_masks (r : FaultRegisterCapabilityRowV1)
    (bit : Nat) (hbit : bit < r.widthBits.toNat)
    (hw : (byteAt r.writableMask (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8))) != 0)
    (hr : (byteAt r.reservedMask (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8))) != 0) :
    r.validate = .error .capabilityInvariant := by
  have hpart : registerMasksPartitionBits r.widthBits r.writableMask r.reservedMask
      r.ignoredMask r.readOnlyMask = false := by
    unfold registerMasksPartitionBits
    dsimp only
    split
    · rfl
    · simp only [Bool.and_eq_false_iff]
      left
      rw [List.all_eq_false]
      refine ⟨bit, List.mem_range.mpr hbit, ?_⟩
      simp only [hw, hr, ↓reduceIte]
      have hge :
          1 + 1 +
            (if (byteAt r.ignoredMask (bit / 8) &&& (1 : UInt8) <<< UInt8.ofNat (bit % 8) != 0) = true then 1 else 0) +
            (if (byteAt r.readOnlyMask (bit / 8) &&& (1 : UInt8) <<< UInt8.ofNat (bit % 8) != 0) = true then 1 else 0) ≠ 1 := by
        split <;> split <;> omega
      simp only [beq_iff_eq]
      exact hge
  unfold FaultRegisterCapabilityRowV1.validate
  simp [hpart]

/-- A `FaultEventHeaderV1` with outcome `.passed` and `beforeHash ≠ afterHash` fails closed
with `.invariant`. -/
theorem faultEventHeader_rejects_passed_mutation (h : FaultEventHeaderV1)
    (hcmd : isEventCommandKind h.commandKind = true)
    (hev : h.eventSequence ≠ 0)
    (hrule : h.ruleCommandSequence ≠ 0)
    (hph : h.modelPhase ≠ 0)
    (htk : h.targetKind ≠ 0)
    (hgen : h.generation ≠ 0)
    (hbh : isNonzeroHash32 h.bindingHash = true)
    (hah : isNonzeroHash32 h.actionHash = true)
    (hth : isNonzeroHash32 h.targetHash = true)
    (hlen : h.payloadLength <= HARD_FAULT_PAYLOAD_BYTES)
    (hoff : h.payloadLength = 0 → h.payloadOffset = 0)
    (hpass : h.outcome = .passed)
    (hmut : h.beforeHash ≠ h.afterHash) :
    h.validate = .error .invariant := by
  unfold FaultEventHeaderV1.validate
  have hevB : (h.eventSequence == 0) = false := beq_false_of_ne hev
  have hruleB : (h.ruleCommandSequence == 0) = false := beq_false_of_ne hrule
  have hphB : (h.modelPhase == 0) = false := beq_false_of_ne hph
  have htkB : (h.targetKind == 0) = false := beq_false_of_ne htk
  have hgenB : (h.generation == 0) = false := beq_false_of_ne hgen
  have hlenB : ¬ (h.payloadLength > HARD_FAULT_PAYLOAD_BYTES) := by
    change ¬ (HARD_FAULT_PAYLOAD_BYTES.toNat < h.payloadLength.toNat)
    change h.payloadLength.toNat <= HARD_FAULT_PAYLOAD_BYTES.toNat at hlen
    omega
  have hoffB : (h.payloadLength == 0 && h.payloadOffset != 0) = false := by
    by_cases hl : h.payloadLength = 0
    · simp [hl, hoff hl]
    · simp [beq_false_of_ne hl]
  have hpassB : (h.outcome == .passed) = true := by rw [hpass]; rfl
  have hmutB : (h.beforeHash != h.afterHash) = true := bne_iff_ne.mpr hmut
  simp [hcmd, hevB, hruleB, hphB, htkB, hgenB, hbh, hah, hth, hlenB, hoffB, hpassB, hmutB]

/-- Dual-digest authentication rejects a mismatched BLAKE3 `payloadHash`. -/
theorem faultEventHeader_rejects_bad_blake3_digest (h : FaultEventHeaderV1) (payload : ByteArray)
    (hbad : (Crucible.Crypto.Blake3.hash payload).bytes ≠ h.payloadHash) :
    h.authenticatePayload payload = .error .payloadDigest := by
  unfold FaultEventHeaderV1.authenticatePayload
  simp [bne_iff_ne.mpr hbad]

/-- Dual-digest authentication rejects a mismatched SHA-256 `evidenceHash` even when BLAKE3 matches. -/
theorem faultEventHeader_rejects_bad_sha256_digest (h : FaultEventHeaderV1) (payload : ByteArray)
    (hgoodB3 : (Crucible.Crypto.Blake3.hash payload).bytes = h.payloadHash)
    (hbadSha : (Crucible.Crypto.Sha256.hash payload).bytes ≠ h.evidenceHash) :
    h.authenticatePayload payload = .error .evidenceDigest := by
  unfold FaultEventHeaderV1.authenticatePayload
  simp [hgoodB3, bne_iff_ne.mpr hbadSha]

/-- Bad magic on `CRUCFTQ1` target-manifest query fails closed with `.headerLength`. -/
theorem targetManifestQuery_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1) :
    FaultTargetManifestQueryV1.decode bytes = .error .headerLength := by
  unfold FaultTargetManifestQueryV1.decode
  have hne : (readFixed bytes 0 8 != FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `CRUCRGM1` register manifest fails closed with `.headerLength`. -/
theorem registerManifest_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_REGISTER_MANIFEST_MAGIC_V1) :
    FaultRegisterCapabilityManifestV1.decode bytes = .error .headerLength := by
  unfold FaultRegisterCapabilityManifestV1.decode
  have hne : (readFixed bytes 0 8 != FAULT_REGISTER_MANIFEST_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `CRUCIRM1` interrupt manifest fails closed with `.headerLength`. -/
theorem interruptManifest_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_INTERRUPT_MANIFEST_MAGIC_V1) :
    FaultInterruptCapabilityManifestV1.decode bytes = .error .headerLength := by
  unfold FaultInterruptCapabilityManifestV1.decode
  have hne : (readFixed bytes 0 8 != FAULT_INTERRUPT_MANIFEST_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `CRUCHWM1` hardware-error manifest fails closed with `.headerLength`. -/
theorem hardwareManifest_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1) :
    FaultHardwareErrorCapabilityManifestV1.decode bytes = .error .headerLength := by
  unfold FaultHardwareErrorCapabilityManifestV1.decode
  have hne : (readFixed bytes 0 8 != FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `CRUCCLM2` clock manifest v2 fails closed with `.headerLength`. -/
theorem clockManifest_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_CLOCK_MANIFEST_MAGIC_V2) :
    FaultClockCapabilityManifestV2.decode bytes = .error .headerLength := by
  unfold FaultClockCapabilityManifestV2.decode
  have hne : (readFixed bytes 0 8 != FAULT_CLOCK_MANIFEST_MAGIC_V2) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Bad magic on `CRUCACM1` accelerator manifest fails closed with `.headerLength`. -/
theorem acceleratorManifest_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_ACCELERATOR_MANIFEST_MAGIC_V1) :
    FaultAcceleratorCapabilityManifestV1.decode bytes = .error .headerLength := by
  unfold FaultAcceleratorCapabilityManifestV1.decode
  have hne : (readFixed bytes 0 8 != FAULT_ACCELERATOR_MANIFEST_MAGIC_V1) = true := bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

end Crucible.Protocol.NodeFaultCodec
