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
import Crucible.Core.Machine
import Crucible.Crypto.Blake3
import Crucible.Crypto.Sha256
import Crucible.Protocol.FaultCommandAbi
import Crucible.Protocol.NodeFaultCodec

/-!
# Architectural register-file fault model and `CRUCREG1` evidence codec

Formal specification of manifest-parameterized CPU register-file fault
injection (`x86_64` and `aarch64`) and the bit-exact 256-byte `CRUCREG1`
register-mutation evidence wire format modeled strictly from the permissive
Apache-2.0 shared-memory boundary:

* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_register_evidence.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_target_manifest/register.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/node_effect.rs`

This module contains **zero** GPL QEMU code or private QEMU layouts; it
specifies only the public, pointer-free, versioned shared-memory protocol and
manifest-driven architectural register-file semantics.

## Scope

1. **Bit-exact `CRUCREG1` (`FaultRegisterMutationEvidenceV1`) codec**:
   - Exact 256-byte fixed little-endian header (`CRUCREG1`, version `1`) plus
     trailing `before`, `after`, `mask`, and `value` byte vectors.
   - `applyRegisterBitTransform` (`bitFlip`, `stuck`, `replace`) and relative
     `(firstBit, bitCount)` evidence transform `applyEvidenceBitTransform`.
   - Fail-closed validator `validateRegisterEvidence` checking architecture,
     model phase, 6-bit side-effect parity, RR scheduler cursor proof
     (terminal quantum equality permitted only on `modelPhase = 12`), SHA-256
     before/after digests, zero trailing mask/value bits, and bit-exact
     re-execution of the register transform.
2. **Manifest-parameterized architectural register file (`ArchRegisterFile`)**:
   - `RegisterDescriptor` with disjoint 4-way bit partition validated by
     `registerMasksPartitionBits`.
   - `OccurrencePolicy` (`every | periodic`) with pure `occurrenceFires`.
   - `RegisterFileState` storing per-`(vcpu, regId)` values and baselines,
     active persistent stuck-bit rules, and occurrence hit counters.
3. **6-part `StepMachine`**:
   - `Rules` (with weakened knob `allowMutateReadOnlyBits`), `State`, `Event`,
     `Refusal`, `Allowed`, `check`, `check_sound`, `apply`, `machine`, `Inv`,
     `Inv.reach`, and `CanReach`.
4. **Public theorems**:
   - `registerEvidenceHeader_size`, `registerEvidenceHeader_roundtrip`,
     `registerEvidence_rejects_bad_magic`,
     `registerEvidence_rejects_mismatched_after`.
   - `Inv.reach`, `readOnly_and_reserved_bits_preserved`,
     `nonTarget_registers_unchanged`, `can_reach_register_transform_verified`.
   - Weakened counterexample: `mutateReadOnlyBit_violates_manifest`.
-/

namespace Crucible.Cpu.RegisterFile

open Crucible
open Crucible.Crypto.Blake3 (byteAt)
open Crucible.Protocol.FaultCommandAbi
  (FAULT_MODEL_PHASES_V1_MASK FaultAbiError FaultCapabilityScope
   FaultRegisterGroupV1 FaultRegisterMutationKindV1
   u16LE u32LE u64LE fixedBytes zeroBytes
   readU16LE readU32LE readU64LE readFixed
   capabilityScope_wire_roundtrip registerMutationKind_wire_roundtrip)
open Crucible.Protocol.NodeFaultCodec
  (FAULT_REGISTER_SIDE_EFFECTS_V1_MASK HARD_FAULT_REGISTER_WIDTH_BITS
   magicBytes concatBytes isNonzeroHash32 registerMasksPartitionBits)

/-! ## Section 1: Bit-exact `CRUCREG1` (`FaultRegisterMutationEvidenceV1`) codec -/

/-- 8-byte ASCII magic prefix for version-1 register-mutation evidence (`CRUCREG1`). -/
def FAULT_REGISTER_EVIDENCE_MAGIC_V1 : ByteArray :=
  magicBytes "CRUCREG1"

/-- Wire version for `CRUCREG1` evidence headers (`1`). -/
def FAULT_REGISTER_EVIDENCE_VERSION_V1 : UInt16 := 1

/-- Exact fixed byte length of the `CRUCREG1` header before variable value vectors. -/
def FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES : Nat := 256

/-- Signal-model phase tag for a mutation captured after an instruction retires (`12`). -/
def AFTER_INSTRUCTION_MODEL_PHASE_V1 : UInt16 := 12

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
256-byte `CRUCREG1` header (matches `fault_register_evidence.rs`). -/
def registerEvidenceHeaderFieldOffsets : List (String × Nat × Nat) :=
  [ ("magic", 0, 8),
    ("version", 8, 2),
    ("architecture", 10, 2),
    ("model_phase", 12, 2),
    ("reserved0", 14, 2),
    ("vcpu_index", 16, 4),
    ("numeric_id", 20, 4),
    ("mutation_kind", 24, 4),
    ("declared_side_effects", 28, 4),
    ("performed_side_effects", 32, 4),
    ("first_bit", 36, 4),
    ("bit_count", 40, 4),
    ("before_length", 44, 4),
    ("after_length", 48, 4),
    ("mask_length", 52, 4),
    ("observed_icount", 56, 8),
    ("rr_current_vcpu", 64, 8),
    ("rr_cursor_position", 72, 8),
    ("rr_switch_quantum", 80, 8),
    ("manifest_digest", 88, 32),
    ("cpu_model_digest", 120, 32),
    ("before_sha256", 152, 32),
    ("after_sha256", 184, 32),
    ("execution_fingerprint_sha256", 216, 32),
    ("value_length", 248, 4),
    ("reserved2", 252, 4) ]

/-- Tests whether little-endian bit `bit` is set in `bytes` (0 outside bounds). -/
def bitIsSet (bytes : ByteArray) (bit : Nat) : Bool :=
  (byteAt bytes (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8))) != 0

/-- Bytewise register bit transformation matching `FaultRegisterMutationKindV1`:
* `bitFlip`: `before[i] ^^^ mask[i]`
* `stuck` / `replace`: `(before[i] &&& ~~~mask[i]) ||| (value[i] &&& mask[i])` -/
def applyRegisterBitTransform (kind : FaultRegisterMutationKindV1)
    (before mask value : ByteArray) : ByteArray :=
  ByteArray.mk (Array.ofFn (n := before.size) fun i =>
    let b := byteAt before i.val
    let m := byteAt mask i.val
    let v := byteAt value i.val
    match kind with
    | .bitFlip => b ^^^ m
    | .stuck | .replace => (b &&& (~~~m)) ||| (v &&& m))

/-- Assembles one byte of an expanded register-aligned bitmask from a
`firstBit`-relative bit array `rel` of length `bitCount` bits. -/
private def expandByteAt (firstBit bitCount byteIdx : Nat) (rel : ByteArray) : UInt8 :=
  let bitVal (k : Nat) : UInt8 :=
    let target := byteIdx * 8 + k
    if firstBit <= target && target < firstBit + bitCount && bitIsSet rel (target - firstBit) then
      (1 : UInt8) <<< UInt8.ofNat k
    else
      0
  bitVal 0 ||| bitVal 1 ||| bitVal 2 ||| bitVal 3 |||
    bitVal 4 ||| bitVal 5 ||| bitVal 6 ||| bitVal 7

/-- Expands a `firstBit`-relative bit vector (`bitCount` bits) into a full
`regBytes`-byte register-aligned bit vector. -/
def expandRelativeBits (regBytes firstBit bitCount : Nat) (rel : ByteArray) : ByteArray :=
  ByteArray.mk (Array.ofFn (n := regBytes) fun i => expandByteAt firstBit bitCount i.val rel)

/-- Fixed 256-byte `CRUCREG1` register-mutation evidence header. -/
structure FaultRegisterMutationEvidenceHeaderV1 where
  /-- Architecture owning the register target (`x86_64` or `aarch64`). -/
  architecture : FaultCapabilityScope
  /-- Signal-model phase tag (`1..64`, bit in `FAULT_MODEL_PHASES_V1_MASK`). -/
  modelPhase : UInt16
  /-- Mutated vCPU index. -/
  vcpuIndex : UInt32
  /-- Positive process-private numeric ID from the admitted register manifest. -/
  numericId : UInt32
  /-- Closed register mutation kind (`1..3`). -/
  mutationKind : FaultRegisterMutationKindV1
  /-- Side-effect bitmask declared by the admitted register manifest row. -/
  declaredSideEffects : UInt32
  /-- Side-effect bitmask completed prior to acknowledgement. -/
  performedSideEffects : UInt32
  /-- First selected register bit. -/
  firstBit : UInt32
  /-- Positive count of selected bits. -/
  bitCount : UInt32
  /-- Byte length of the trailing `before` register value. -/
  beforeLength : UInt32
  /-- Byte length of the trailing `after` register value. -/
  afterLength : UInt32
  /-- Byte length of the trailing `firstBit`-relative `mask` vector. -/
  maskLength : UInt32
  /-- Scheduler-logical retired-instruction coordinate. -/
  observedIcount : UInt64
  /-- Active vCPU selected by the deterministic round-robin scheduler. -/
  rrCurrentVcpu : UInt64
  /-- Retired-instruction position inside the active RR quantum. -/
  rrCursorPosition : UInt64
  /-- Pinned RR switch quantum length. -/
  rrSwitchQuantum : UInt64
  /-- 32-byte BLAKE3 digest of the admitted register manifest. -/
  manifestDigest : ByteArray := zeroBytes 32
  /-- 32-byte BLAKE3 digest of the realized CPU model identity. -/
  cpuModelDigest : ByteArray := zeroBytes 32
  /-- 32-byte SHA-256 digest of `before`. -/
  beforeSha256 : ByteArray := zeroBytes 32
  /-- 32-byte SHA-256 digest of `after`. -/
  afterSha256 : ByteArray := zeroBytes 32
  /-- 32-byte SHA-256 post-mutation CPU execution fingerprint. -/
  executionFingerprintSha256 : ByteArray := zeroBytes 32
  /-- Byte length of the trailing `value` vector. -/
  valueLength : UInt32
  deriving BEq, DecidableEq

namespace FaultRegisterMutationEvidenceHeaderV1

/-- Well-formedness predicate ensuring all five fixed digest fields are 32 bytes. -/
def WellFormed (h : FaultRegisterMutationEvidenceHeaderV1) : Prop :=
  h.manifestDigest.size = 32 ∧
  h.cpuModelDigest.size = 32 ∧
  h.beforeSha256.size = 32 ∧
  h.afterSha256.size = 32 ∧
  h.executionFingerprintSha256.size = 32

end FaultRegisterMutationEvidenceHeaderV1

/-- Encodes the exact 256-byte `CRUCREG1` fixed header in little-endian order. -/
def encodeRegisterEvidenceHeader (h : FaultRegisterMutationEvidenceHeaderV1) : ByteArray :=
  concatBytes [
    FAULT_REGISTER_EVIDENCE_MAGIC_V1,
    u16LE FAULT_REGISTER_EVIDENCE_VERSION_V1,
    u16LE h.architecture.toU16,
    u16LE h.modelPhase,
    u16LE 0,
    u32LE h.vcpuIndex,
    u32LE h.numericId,
    u32LE h.mutationKind.toU32,
    u32LE h.declaredSideEffects,
    u32LE h.performedSideEffects,
    u32LE h.firstBit,
    u32LE h.bitCount,
    u32LE h.beforeLength,
    u32LE h.afterLength,
    u32LE h.maskLength,
    u64LE h.observedIcount,
    u64LE h.rrCurrentVcpu,
    u64LE h.rrCursorPosition,
    u64LE h.rrSwitchQuantum,
    fixedBytes 32 h.manifestDigest,
    fixedBytes 32 h.cpuModelDigest,
    fixedBytes 32 h.beforeSha256,
    fixedBytes 32 h.afterSha256,
    fixedBytes 32 h.executionFingerprintSha256,
    u32LE h.valueLength,
    u32LE 0
  ]

/-- Decodes the fixed 256-byte `CRUCREG1` header, failing closed on bad length,
magic, version, nonzero reserved bytes, or unknown enum tags. -/
def decodeRegisterEvidenceHeader (bytes : ByteArray) :
    Except FaultAbiError FaultRegisterMutationEvidenceHeaderV1 := do
  if bytes.size != FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != FAULT_REGISTER_EVIDENCE_MAGIC_V1 ||
      readU16LE bytes 8 != FAULT_REGISTER_EVIDENCE_VERSION_V1 ||
      readU16LE bytes 14 != 0 ||
      readU32LE bytes 252 != 0 then
    throw .headerLength
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let mutationKind ← FaultRegisterMutationKindV1.fromU32 (readU32LE bytes 24)
  return {
    architecture
    modelPhase := readU16LE bytes 12
    vcpuIndex := readU32LE bytes 16
    numericId := readU32LE bytes 20
    mutationKind
    declaredSideEffects := readU32LE bytes 28
    performedSideEffects := readU32LE bytes 32
    firstBit := readU32LE bytes 36
    bitCount := readU32LE bytes 40
    beforeLength := readU32LE bytes 44
    afterLength := readU32LE bytes 48
    maskLength := readU32LE bytes 52
    observedIcount := readU64LE bytes 56
    rrCurrentVcpu := readU64LE bytes 64
    rrCursorPosition := readU64LE bytes 72
    rrSwitchQuantum := readU64LE bytes 80
    manifestDigest := readFixed bytes 88 32
    cpuModelDigest := readFixed bytes 120 32
    beforeSha256 := readFixed bytes 152 32
    afterSha256 := readFixed bytes 184 32
    executionFingerprintSha256 := readFixed bytes 216 32
    valueLength := readU32LE bytes 248
  }

/-- Complete independently verifiable `CRUCREG1` record of one register mutation
(256-byte fixed header + `before` + `after` + `mask` + `value`). -/
structure FaultRegisterMutationEvidenceV1 where
  architecture : FaultCapabilityScope
  modelPhase : UInt16
  vcpuIndex : UInt32
  numericId : UInt32
  mutationKind : FaultRegisterMutationKindV1
  declaredSideEffects : UInt32
  performedSideEffects : UInt32
  firstBit : UInt32
  bitCount : UInt32
  observedIcount : UInt64
  rrCurrentVcpu : UInt64
  rrCursorPosition : UInt64
  rrSwitchQuantum : UInt64
  manifestDigest : ByteArray := zeroBytes 32
  cpuModelDigest : ByteArray := zeroBytes 32
  beforeSha256 : ByteArray := zeroBytes 32
  afterSha256 : ByteArray := zeroBytes 32
  executionFingerprintSha256 : ByteArray := zeroBytes 32
  before : ByteArray
  after : ByteArray
  mask : ByteArray
  value : ByteArray
  deriving BEq, DecidableEq

namespace FaultRegisterMutationEvidenceV1

/-- Projects `FaultRegisterMutationEvidenceV1` to its 256-byte wire header. -/
def toHeader (ev : FaultRegisterMutationEvidenceV1) :
    FaultRegisterMutationEvidenceHeaderV1 :=
  { architecture := ev.architecture
    modelPhase := ev.modelPhase
    vcpuIndex := ev.vcpuIndex
    numericId := ev.numericId
    mutationKind := ev.mutationKind
    declaredSideEffects := ev.declaredSideEffects
    performedSideEffects := ev.performedSideEffects
    firstBit := ev.firstBit
    bitCount := ev.bitCount
    beforeLength := UInt32.ofNat ev.before.size
    afterLength := UInt32.ofNat ev.after.size
    maskLength := UInt32.ofNat ev.mask.size
    observedIcount := ev.observedIcount
    rrCurrentVcpu := ev.rrCurrentVcpu
    rrCursorPosition := ev.rrCursorPosition
    rrSwitchQuantum := ev.rrSwitchQuantum
    manifestDigest := ev.manifestDigest
    cpuModelDigest := ev.cpuModelDigest
    beforeSha256 := ev.beforeSha256
    afterSha256 := ev.afterSha256
    executionFingerprintSha256 := ev.executionFingerprintSha256
    valueLength := UInt32.ofNat ev.value.size }

end FaultRegisterMutationEvidenceV1

/-- Re-executes the register bit transformation specified by `ev` on `ev.before`
using `applyRegisterBitTransform` over the expanded `(firstBit, bitCount)` mask
and value vectors. -/
def applyEvidenceBitTransform (ev : FaultRegisterMutationEvidenceV1) : ByteArray :=
  let fullMask :=
    expandRelativeBits ev.before.size ev.firstBit.toNat ev.bitCount.toNat ev.mask
  let fullValue :=
    if ev.mutationKind == .bitFlip then
      zeroBytes ev.before.size
    else
      expandRelativeBits ev.before.size ev.firstBit.toNat ev.bitCount.toNat ev.value
  applyRegisterBitTransform ev.mutationKind ev.before fullMask fullValue

/-- Checks whether a signal-model phase tag is an admitted v1 model phase. -/
def validModelPhaseNat (phase : Nat) : Bool :=
  phase != 0 && phase <= 64 &&
    (((1 : UInt64) <<< UInt64.ofNat (phase - 1)) &&& FAULT_MODEL_PHASES_V1_MASK) != 0

/-- Checks that all unused trailing bits in `ev.mask` (and `ev.value` for
`stuck`/`replace`) beyond `ev.bitCount` are zero. -/
def trailingEvidenceBitsZero (ev : FaultRegisterMutationEvidenceV1) : Bool :=
  let totalBits := ev.mask.size * 8
  let bc := ev.bitCount.toNat
  (List.range (totalBits - bc)).all fun offset =>
    let bit := bc + offset
    !bitIsSet ev.mask bit &&
      (ev.mutationKind == .bitFlip || !bitIsSet ev.value bit)

/-- Strict fail-closed validator for `FaultRegisterMutationEvidenceV1` matching
`FaultRegisterMutationEvidenceV1::validate` in `fault_register_evidence.rs`:
verifies architecture (`x86_64` or `aarch64`), model phase, 6-bit side-effect
parity, RR cursor proof (terminal equality only on `modelPhase = 12`), SHA-256
digests of `before` and `after`, zero trailing bits, and exact equality between
`applyEvidenceBitTransform ev` and `ev.after`. -/
def validateRegisterEvidence (ev : FaultRegisterMutationEvidenceV1) :
    Except FaultAbiError Unit :=
  let validArch := ev.architecture == .x86_64 || ev.architecture == .aarch64
  let widthBits := ev.before.size * 8
  let mutationBytes := (ev.bitCount.toNat + 7) / 8
  let expectedValueLen := if ev.mutationKind == .bitFlip then 1 else ev.mask.size
  if !validArch ||
      !validModelPhaseNat ev.modelPhase.toNat ||
      ev.numericId == 0 ||
      (ev.declaredSideEffects &&& (~~~FAULT_REGISTER_SIDE_EFFECTS_V1_MASK)) != 0 ||
      ev.performedSideEffects != ev.declaredSideEffects ||
      ev.bitCount == 0 ||
      ev.before.size == 0 ||
      ev.before.size != ev.after.size ||
      mutationBytes != ev.mask.size ||
      ev.value.size != expectedValueLen ||
      (ev.mutationKind == .bitFlip && byteAt ev.value 0 != 0) ||
      widthBits > HARD_FAULT_REGISTER_WIDTH_BITS.toNat ||
      ev.firstBit.toNat + ev.bitCount.toNat > widthBits ||
      ev.rrCurrentVcpu != ev.vcpuIndex.toUInt64 ||
      ev.rrSwitchQuantum == 0 ||
      ev.rrCursorPosition > ev.rrSwitchQuantum ||
      (ev.rrCursorPosition == ev.rrSwitchQuantum &&
        ev.modelPhase != AFTER_INSTRUCTION_MODEL_PHASE_V1) ||
      !isNonzeroHash32 ev.manifestDigest ||
      !isNonzeroHash32 ev.cpuModelDigest ||
      !isNonzeroHash32 ev.executionFingerprintSha256 ||
      ev.beforeSha256 != (Crucible.Crypto.Sha256.hash ev.before).bytes ||
      ev.afterSha256 != (Crucible.Crypto.Sha256.hash ev.after).bytes ||
      !trailingEvidenceBitsZero ev ||
      applyEvidenceBitTransform ev != ev.after then
    .error .capabilityInvariant
  else
    .ok ()

/-- Encodes a validated `CRUCREG1` evidence record (`256 B` header + `before` +
`after` + `mask` + `value`). -/
def encodeRegisterEvidence (ev : FaultRegisterMutationEvidenceV1) :
    Except FaultAbiError ByteArray := do
  validateRegisterEvidence ev
  if ev.before.size >= 2 ^ 32 || ev.after.size >= 2 ^ 32 ||
      ev.mask.size >= 2 ^ 32 || ev.value.size >= 2 ^ 32 then
    throw .capabilityInvariant
  return encodeRegisterEvidenceHeader ev.toHeader ++
    ev.before ++ ev.after ++ ev.mask ++ ev.value

/-- Decodes and strictly validates a `CRUCREG1` byte buffer. -/
def decodeRegisterEvidence (bytes : ByteArray) :
    Except FaultAbiError FaultRegisterMutationEvidenceV1 := do
  if bytes.size < FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != FAULT_REGISTER_EVIDENCE_MAGIC_V1 then
    throw .headerLength
  let hdr ← decodeRegisterEvidenceHeader (readFixed bytes 0 FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES)
  let beforeLen := hdr.beforeLength.toNat
  let afterLen := hdr.afterLength.toNat
  let maskLen := hdr.maskLength.toNat
  let valueLen := hdr.valueLength.toNat
  let totalLen := FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES + beforeLen + afterLen + maskLen + valueLen
  if bytes.size != totalLen then
    throw .headerLength
  let beforeStart := FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES
  let afterStart := beforeStart + beforeLen
  let maskStart := afterStart + afterLen
  let valueStart := maskStart + maskLen
  let ev : FaultRegisterMutationEvidenceV1 := {
    architecture := hdr.architecture
    modelPhase := hdr.modelPhase
    vcpuIndex := hdr.vcpuIndex
    numericId := hdr.numericId
    mutationKind := hdr.mutationKind
    declaredSideEffects := hdr.declaredSideEffects
    performedSideEffects := hdr.performedSideEffects
    firstBit := hdr.firstBit
    bitCount := hdr.bitCount
    observedIcount := hdr.observedIcount
    rrCurrentVcpu := hdr.rrCurrentVcpu
    rrCursorPosition := hdr.rrCursorPosition
    rrSwitchQuantum := hdr.rrSwitchQuantum
    manifestDigest := hdr.manifestDigest
    cpuModelDigest := hdr.cpuModelDigest
    beforeSha256 := hdr.beforeSha256
    afterSha256 := hdr.afterSha256
    executionFingerprintSha256 := hdr.executionFingerprintSha256
    before := readFixed bytes beforeStart beforeLen
    after := readFixed bytes afterStart afterLen
    mask := readFixed bytes maskStart maskLen
    value := readFixed bytes valueStart valueLen
  }
  validateRegisterEvidence ev
  return ev

/-! ## Section 2: Manifest-parameterized architectural register file (`ArchRegisterFile`) -/

/-- One manifest-admitted architectural register descriptor (`CRUCRGM1` row). -/
structure RegisterDescriptor where
  /-- Positive process-private numeric register ID from the admitted manifest. -/
  numericId : Nat
  /-- Canonical lowercase ASCII register name (`rax`, `rflags`, `x0`, `nzcv`, ...). -/
  name : String
  /-- Closed architectural register group (`1..10`). -/
  group : FaultRegisterGroupV1
  /-- Architectural width in bits (`1..65536`). -/
  widthBits : UInt32
  /-- Byte-aligned bitmask of writable bits. -/
  writableMask : ByteArray
  /-- Byte-aligned bitmask of architectural reserved bits. -/
  reservedMask : ByteArray
  /-- Byte-aligned bitmask of architectural ignored bits. -/
  ignoredMask : ByteArray
  /-- Byte-aligned bitmask of read-only bits. -/
  readOnlyMask : ByteArray
  deriving BEq, DecidableEq

namespace RegisterDescriptor

/-- Byte width of the register value and each of its four bitmasks. -/
def byteLen (d : RegisterDescriptor) : Nat :=
  (d.widthBits.toNat + 7) / 8

/-- Validates that `widthBits` is within bounds and that the four masks form a
disjoint exhaustive partition of `0..widthBits` with zero trailing bits. -/
def masksValid (d : RegisterDescriptor) : Bool :=
  d.widthBits != 0 &&
  d.widthBits <= HARD_FAULT_REGISTER_WIDTH_BITS &&
  registerMasksPartitionBits d.widthBits d.writableMask d.reservedMask
    d.ignoredMask d.readOnlyMask

/-- Returns `true` iff `mask` has length `d.byteLen` and sets no bit outside
`d.writableMask`. -/
def maskWithinWritable (d : RegisterDescriptor) (mask : ByteArray) : Bool :=
  mask.size == d.byteLen &&
    (List.range d.byteLen).all fun i =>
      (byteAt mask i &&& (~~~(byteAt d.writableMask i))) == 0

end RegisterDescriptor

/-- Manifest-parameterized architectural register file schema (`x86_64` or `aarch64`). -/
structure ArchRegisterFile where
  /-- Target CPU architecture (`x86_64` or `aarch64`). -/
  architecture : FaultCapabilityScope := .x86_64
  /-- Admitted manifest register descriptors. -/
  descriptors : List RegisterDescriptor := []
  deriving BEq, DecidableEq

/-- Looks up a register descriptor by its numeric ID. -/
def findDescriptor : List RegisterDescriptor → Nat → Option RegisterDescriptor
  | [], _ => none
  | d :: rest, regId =>
    if d.numericId == regId then some d else findDescriptor rest regId

/-- Closed opportunity-selection policy for persistent register rules. -/
inductive OccurrencePolicy where
  /-- Fires on every matching opportunity. -/
  | every
  /-- Fires on arithmetic sequence `first, first + period, ...` up to `count` times. -/
  | periodic (first period count : Nat)
  deriving BEq, DecidableEq, Repr

/-- Pure occurrence predicate deciding whether `pol` fires on `hitIndex`. -/
def occurrenceFires (pol : OccurrencePolicy) (hitIndex : Nat) : Bool :=
  match pol with
  | .every => true
  | .periodic first period count =>
    if period == 0 || count == 0 || hitIndex < first then
      false
    else
      let delta := hitIndex - first
      delta % period == 0 && delta / period < count

/-- Persistent stuck-bit rule installed on one `(vcpu, regId)` target. -/
structure StuckBitRule where
  vcpu : Nat
  regId : Nat
  mask : ByteArray
  value : ByteArray
  policy : OccurrencePolicy := .every
  deriving BEq, DecidableEq

/-- Per-`(vcpu, regId)` architectural register slot tracking current bytes and
initial baseline bytes (for non-writable bit preservation). -/
structure RegisterSlot where
  vcpu : Nat
  regId : Nat
  baseline : ByteArray
  bytes : ByteArray
  deriving BEq, DecidableEq

/-- Per-`(vcpu, regId)` occurrence hit counter. -/
structure OccurrenceCounter where
  vcpu : Nat
  regId : Nat
  hits : Nat
  deriving BEq, DecidableEq

/-- Runtime state of the manifest-parameterized architectural register file. -/
structure RegisterFileState where
  archFile : ArchRegisterFile := {}
  values : List RegisterSlot := []
  stuckRules : List StuckBitRule := []
  hitCounters : List OccurrenceCounter := []
  deriving BEq, DecidableEq

/-- Looks up a register slot for `(vcpu, regId)`. -/
def findSlot : List RegisterSlot → Nat → Nat → Option RegisterSlot
  | [], _, _ => none
  | sl :: rest, vcpu, regId =>
    if sl.vcpu == vcpu && sl.regId == regId then some sl else findSlot rest vcpu regId

/-- Updates the existing `(vcpu, regId)` slot or appends a new one without
modifying any other slot. -/
def upsertSlot : List RegisterSlot → RegisterSlot → List RegisterSlot
  | [], target => [target]
  | sl :: rest, target =>
    if sl.vcpu == target.vcpu && sl.regId == target.regId then
      target :: rest
    else
      sl :: upsertSlot rest target

/-- Reads current register bytes for `(vcpu, d)`, defaulting to all-zero bytes
of width `d.byteLen` when uninitialized. -/
def readRegisterBytes (rf : RegisterFileState) (vcpu : Nat) (d : RegisterDescriptor) : ByteArray :=
  match findSlot rf.values vcpu d.numericId with
  | some sl => sl.bytes
  | none => zeroBytes d.byteLen

/-- Reads the baseline initial bytes for `(vcpu, d)`, defaulting to all-zero
bytes of width `d.byteLen` when uninitialized. -/
def readRegisterBaseline (rf : RegisterFileState) (vcpu : Nat) (d : RegisterDescriptor) : ByteArray :=
  match findSlot rf.values vcpu d.numericId with
  | some sl => sl.baseline
  | none => zeroBytes d.byteLen

/-- Increments the one-based occurrence hit counter for `(vcpu, regId)` and
returns the updated counter list together with the new hit ordinal. -/
def bumpHitCounter : List OccurrenceCounter → Nat → Nat → List OccurrenceCounter × Nat
  | [], vcpu, regId => ([{ vcpu, regId, hits := 1 }], 1)
  | c :: rest, vcpu, regId =>
    if c.vcpu == vcpu && c.regId == regId then
      let next := c.hits + 1
      ({ c with hits := next } :: rest, next)
    else
      let (rest', hit) := bumpHitCounter rest vcpu regId
      (c :: rest', hit)

/-- Installs or replaces a persistent stuck-bit rule for `(target.vcpu, target.regId)`. -/
def upsertStuckRule : List StuckBitRule → StuckBitRule → List StuckBitRule
  | [], target => [target]
  | r :: rest, target =>
    if r.vcpu == target.vcpu && r.regId == target.regId then
      target :: rest
    else
      r :: upsertStuckRule rest target

/-- Reapplies all active stuck-bit rules targeting `vcpu` whose occurrence policy
fires on the incremented hit ordinal. -/
def reapplyRuleList (arch : ArchRegisterFile) (vcpu : Nat) :
    List StuckBitRule → List RegisterSlot → List OccurrenceCounter →
    List RegisterSlot × List OccurrenceCounter
  | [], slots, counters => (slots, counters)
  | r :: rest, slots, counters =>
    if r.vcpu == vcpu then
      match findDescriptor arch.descriptors r.regId with
      | none => reapplyRuleList arch vcpu rest slots counters
      | some d =>
        let (counters', hit) := bumpHitCounter counters vcpu r.regId
        let slots' :=
          if occurrenceFires r.policy hit then
            let before := match findSlot slots vcpu d.numericId with
              | some sl => sl.bytes
              | none => zeroBytes d.byteLen
            let baseline := match findSlot slots vcpu d.numericId with
              | some sl => sl.baseline
              | none => zeroBytes d.byteLen
            let after := applyRegisterBitTransform .stuck before r.mask r.value
            upsertSlot slots { vcpu, regId := d.numericId, baseline, bytes := after }
          else
            slots
        reapplyRuleList arch vcpu rest slots' counters'
    else
      reapplyRuleList arch vcpu rest slots counters

/-! ## Section 3: 6-part `StepMachine` -/

/-! ### Part 1: Rules and State -/

/-- Policy knobs for the register-file fault machine. Strict rules enforce the
manifest `writableMask` boundary on every mutation and evidence record. -/
structure Rules where
  /-- Weakened knob: when `true`, skips the `writableMask` containment guard,
  allowing read-only, reserved, or ignored register bits to be mutated. -/
  allowMutateReadOnlyBits : Bool := false
  deriving BEq, DecidableEq, Repr

/-- Production strict rules. -/
def Rules.strict : Rules := { allowMutateReadOnlyBits := false }

/-- Weakened rules permitting non-writable bit mutations. -/
def Rules.withAllowMutateReadOnlyBits : Rules := { allowMutateReadOnlyBits := true }

/-- Complete state of the architectural register-file fault machine. -/
structure State where
  /-- Active policy rules. -/
  rules : Rules := Rules.strict
  /-- Manifest-parameterized architectural register file runtime state. -/
  regFile : RegisterFileState := {}
  /-- Total number of `CRUCREG1` evidence records verified in this run. -/
  verifiedCount : Nat := 0
  /-- Most recently verified `CRUCREG1` evidence record, if any. -/
  lastVerifiedEvidence : Option FaultRegisterMutationEvidenceV1 := none
  deriving BEq, DecidableEq

/-- Initial state parameterized by policy rules and target architecture. -/
def State.initWith (rules : Rules) (arch : FaultCapabilityScope := .x86_64) : State where
  rules := rules
  regFile := { archFile := { architecture := arch, descriptors := [] } }
  verifiedCount := 0
  lastVerifiedEvidence := none

/-- Production initial state (`x86_64`, strict manifest enforcement). -/
def State.init : State := State.initWith Rules.strict .x86_64

/-! ### Part 2: Events and Refusals -/

/-- Transitions of the architectural register-file fault machine. -/
inductive Event where
  /-- Admits a manifest register descriptor into `ArchRegisterFile`. -/
  | registerDescriptor (desc : RegisterDescriptor)
  /-- Applies a register bit transformation at a verified RR boundary. -/
  | applyTransform
      (vcpu regId : Nat) (phase : Nat) (kind : FaultRegisterMutationKindV1)
      (mask value : ByteArray) (rrCurrentVcpu rrCursor rrQuantum : Nat)
  /-- Reapplies all active persistent stuck-bit rules targeting `vcpu`. -/
  | reapplyStuckRules (vcpu : Nat)
  /-- Verifies a canonical `CRUCREG1` evidence record against the manifest. -/
  | verifyEvidence (ev : FaultRegisterMutationEvidenceV1)
  deriving BEq, DecidableEq

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Descriptor ID is zero or its 4 bitmasks do not partition `widthBits`. -/
  | invalidDescriptor
  /-- A descriptor with the same `numericId` is already admitted. -/
  | duplicateDescriptor
  /-- Target `regId` is not admitted in the register manifest. -/
  | unknownRegister
  /-- `phase` is outside the closed v1 model-phase mask. -/
  | invalidModelPhase
  /-- RR scheduler cursor violates ownership or terminal quantum phase rules. -/
  | invalidRrCursor
  /-- `mask` or `value` byte length does not match `d.byteLen`. -/
  | invalidMaskOrValueLength
  /-- Selected bits include at least one bit outside `d.writableMask`. -/
  | nonWritableBitMutation
  /-- `CRUCREG1` evidence failed canonical validation. -/
  | invalidEvidence (err : FaultAbiError)
  /-- Evidence architecture does not match the register file architecture. -/
  | evidenceArchitectureMismatch
  /-- Evidence register byte width does not match the admitted descriptor. -/
  | evidenceRegisterLengthMismatch
  deriving BEq, DecidableEq, Repr

/-! ### Part 3: Guards, Transition Function, and `StepMachine` -/

/-- Validates deterministic round-robin cursor coordinates for a register mutation.
Equality `rrCursor = rrQuantum` is valid only when `phase = 12` (`AfterInstruction`). -/
def validRrCursor (vcpu phase rrCurrentVcpu rrCursor rrQuantum : Nat) : Bool :=
  rrCurrentVcpu == vcpu &&
  rrQuantum != 0 &&
  rrCursor <= rrQuantum &&
  !(rrCursor == rrQuantum && phase != AFTER_INSTRUCTION_MODEL_PHASE_V1.toNat)

/-- Guard predicate defining permitted events in state `s`. -/
def Allowed (s : State) : Event → Prop
  | .registerDescriptor desc =>
    desc.numericId ≠ 0 ∧
    desc.masksValid = true ∧
    findDescriptor s.regFile.archFile.descriptors desc.numericId = none
  | .applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum =>
    ∃ d,
      findDescriptor s.regFile.archFile.descriptors regId = some d ∧
      validModelPhaseNat phase = true ∧
      validRrCursor vcpu phase rrCurrentVcpu rrCursor rrQuantum = true ∧
      mask.size = d.byteLen ∧
      (kind = .bitFlip ∨ value.size = d.byteLen) ∧
      (s.rules.allowMutateReadOnlyBits = true ∨ d.maskWithinWritable mask = true)
  | .reapplyStuckRules _ =>
    True
  | .verifyEvidence ev =>
    validateRegisterEvidence ev = .ok () ∧
    ev.architecture = s.regFile.archFile.architecture ∧
    ∃ d,
      findDescriptor s.regFile.archFile.descriptors ev.numericId.toNat = some d ∧
      ev.before.size = d.byteLen ∧
      (s.rules.allowMutateReadOnlyBits = true ∨
        d.maskWithinWritable
          (expandRelativeBits ev.before.size ev.firstBit.toNat ev.bitCount.toNat ev.mask) = true)

/-- Executable guard checker returning a structured `Refusal` on rejection. -/
def check (s : State) : Event → Except Refusal Unit
  | .registerDescriptor desc =>
    if desc.numericId == 0 || !desc.masksValid then
      .error .invalidDescriptor
    else if (findDescriptor s.regFile.archFile.descriptors desc.numericId).isSome then
      .error .duplicateDescriptor
    else
      .ok ()
  | .applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum =>
    match findDescriptor s.regFile.archFile.descriptors regId with
    | none => .error .unknownRegister
    | some d =>
      if !validModelPhaseNat phase then
        .error .invalidModelPhase
      else if !validRrCursor vcpu phase rrCurrentVcpu rrCursor rrQuantum then
        .error .invalidRrCursor
      else if mask.size != d.byteLen || (kind != .bitFlip && value.size != d.byteLen) then
        .error .invalidMaskOrValueLength
      else if !s.rules.allowMutateReadOnlyBits && !d.maskWithinWritable mask then
        .error .nonWritableBitMutation
      else
        .ok ()
  | .reapplyStuckRules _ => .ok ()
  | .verifyEvidence ev =>
    match validateRegisterEvidence ev with
    | .error err => .error (.invalidEvidence err)
    | .ok () =>
      if ev.architecture != s.regFile.archFile.architecture then
        .error .evidenceArchitectureMismatch
      else
        match findDescriptor s.regFile.archFile.descriptors ev.numericId.toNat with
        | none => .error .unknownRegister
        | some d =>
          if ev.before.size != d.byteLen then
            .error .evidenceRegisterLengthMismatch
          else
            let fullMask :=
              expandRelativeBits ev.before.size ev.firstBit.toNat ev.bitCount.toNat ev.mask
            if !s.rules.allowMutateReadOnlyBits && !d.maskWithinWritable fullMask then
              .error .nonWritableBitMutation
            else
              .ok ()

private local instance : LawfulBEq FaultCapabilityScope where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

private local instance : LawfulBEq FaultRegisterMutationKindV1 where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-- Every event accepted by `check` satisfies `Allowed`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e := by
  cases e with
  | registerDescriptor desc =>
    simp only [check, Allowed] at h ⊢
    split at h
    · cases h
    · rename_i hvalid
      split at h
      · cases h
      · rename_i hdup
        simp only [Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true'] at hvalid
        have hnz : desc.numericId ≠ 0 := fun hz => hvalid (.inl hz)
        have hmv : desc.masksValid = true := by
          cases hm : desc.masksValid
          · exact False.elim (hvalid (.inr hm))
          · rfl
        have hnone : findDescriptor s.regFile.archFile.descriptors desc.numericId = none := by
          cases hf : findDescriptor s.regFile.archFile.descriptors desc.numericId
          · rfl
          · simp [hf] at hdup
        exact ⟨hnz, hmv, hnone⟩
  | applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum =>
    simp only [check, Allowed] at h ⊢
    cases hf : findDescriptor s.regFile.archFile.descriptors regId with
    | none => simp [hf] at h
    | some d =>
      simp only [hf] at h
      split at h
      · cases h
      · rename_i hph
        split at h
        · cases h
        · rename_i hrr
          split at h
          · cases h
          · rename_i hlen
            split at h
            · cases h
            · rename_i hwr
              have hphT : validModelPhaseNat phase = true := by
                cases hp : validModelPhaseNat phase <;> simp_all
              have hrrT : validRrCursor vcpu phase rrCurrentVcpu rrCursor rrQuantum = true := by
                cases hr : validRrCursor vcpu phase rrCurrentVcpu rrCursor rrQuantum <;> simp_all
              have hmsz : mask.size = d.byteLen := by
                by_cases hne : mask.size = d.byteLen
                · exact hne
                · exact False.elim (hlen (by simp [bne_iff_ne.mpr hne]))
              have hvsz : kind = .bitFlip ∨ value.size = d.byteLen := by
                cases hk : kind with
                | bitFlip => exact .inl rfl
                | stuck =>
                  right
                  by_cases hne : value.size = d.byteLen
                  · exact hne
                  · have hkb : (FaultRegisterMutationKindV1.stuck != .bitFlip) = true := rfl
                    exact False.elim (hlen (by simp [hk, hkb, bne_iff_ne.mpr hne]))
                | replace =>
                  right
                  by_cases hne : value.size = d.byteLen
                  · exact hne
                  · have hkb : (FaultRegisterMutationKindV1.replace != .bitFlip) = true := rfl
                    exact False.elim (hlen (by simp [hk, hkb, bne_iff_ne.mpr hne]))
              have hwrOr : s.rules.allowMutateReadOnlyBits = true ∨ d.maskWithinWritable mask = true := by
                cases ha : s.rules.allowMutateReadOnlyBits with
                | true => exact .inl rfl
                | false =>
                  right
                  cases hm : d.maskWithinWritable mask with
                  | true => rfl
                  | false => exact False.elim (hwr (by simp [ha, hm]))
              exact ⟨d, rfl, hphT, hrrT, hmsz, hvsz, hwrOr⟩
  | reapplyStuckRules _ => trivial
  | verifyEvidence ev =>
    simp only [check, Allowed] at h ⊢
    cases hv : validateRegisterEvidence ev with
    | error err => simp [hv] at h
    | ok u =>
      cases u
      simp only [hv] at h
      split at h
      · cases h
      · rename_i harch
        have harchEq : ev.architecture = s.regFile.archFile.architecture := by
          by_cases hne : ev.architecture = s.regFile.archFile.architecture
          · exact hne
          · exact False.elim (harch (bne_iff_ne.mpr hne))
        cases hf : findDescriptor s.regFile.archFile.descriptors ev.numericId.toNat with
        | none => simp [hf] at h
        | some d =>
          simp only [hf] at h
          split at h
          · cases h
          · rename_i hblen
            have hblenEq : ev.before.size = d.byteLen := by
              by_cases hne : ev.before.size = d.byteLen
              · exact hne
              · exact False.elim (hblen (bne_iff_ne.mpr hne))
            split at h
            · cases h
            · rename_i hwr
              have hwrOr :
                  s.rules.allowMutateReadOnlyBits = true ∨
                    d.maskWithinWritable
                      (expandRelativeBits ev.before.size ev.firstBit.toNat ev.bitCount.toNat ev.mask) = true := by
                cases ha : s.rules.allowMutateReadOnlyBits with
                | true => exact .inl rfl
                | false =>
                  right
                  cases hm : d.maskWithinWritable
                      (expandRelativeBits ev.before.size ev.firstBit.toNat ev.bitCount.toNat ev.mask) with
                  | true => rfl
                  | false => exact False.elim (hwr (by simp [ha, hm]))
              exact ⟨rfl, harchEq, d, rfl, hblenEq, hwrOr⟩

/-- Total deterministic transition function for the register-file fault machine. -/
def apply (s : State) : Event → State
  | .registerDescriptor desc =>
    let arch' := { s.regFile.archFile with descriptors := desc :: s.regFile.archFile.descriptors }
    { s with regFile := { s.regFile with archFile := arch' } }
  | .applyTransform vcpu regId _phase kind mask value _rrCurrentVcpu _rrCursor _rrQuantum =>
    match findDescriptor s.regFile.archFile.descriptors regId with
    | none => s
    | some d =>
      let before := readRegisterBytes s.regFile vcpu d
      let baseline := readRegisterBaseline s.regFile vcpu d
      let after := applyRegisterBitTransform kind before mask value
      let values' := upsertSlot s.regFile.values { vcpu, regId := d.numericId, baseline, bytes := after }
      let (counters', _hit) := bumpHitCounter s.regFile.hitCounters vcpu d.numericId
      let stuckRules' :=
        if kind == .stuck then
          upsertStuckRule s.regFile.stuckRules
            { vcpu, regId := d.numericId, mask, value, policy := .every }
        else
          s.regFile.stuckRules
      { s with
        regFile := { s.regFile with
          values := values'
          stuckRules := stuckRules'
          hitCounters := counters' } }
  | .reapplyStuckRules vcpu =>
    let (values', counters') :=
      reapplyRuleList s.regFile.archFile vcpu s.regFile.stuckRules
        s.regFile.values s.regFile.hitCounters
    { s with
      regFile := { s.regFile with
        values := values'
        hitCounters := counters' } }
  | .verifyEvidence ev =>
    { s with
      verifiedCount := s.verifiedCount + 1
      lastVerifiedEvidence := some ev }

/-- Guarded `StepMachine` instance for the architectural register file. -/
def machine : StepMachine State Event Refusal where
  Allowed := Allowed
  apply := apply
  check := check
  check_sound := check_sound

/-- One-step transition relation of `machine`. -/
abbrev step : State → State → Prop := machine.step

/-! ## Section 4: Binary codec helper lemmas and `CRUCREG1` theorems -/

private local instance : LawfulBEq ByteArray where
  eq_of_beq {a b} h := by
    cases a with | mk da =>
    cases b with | mk db =>
    change (da == db) = true at h
    exact congrArg ByteArray.mk (eq_of_beq h)
  rfl {a} := by
    cases a with | mk da =>
    exact beq_self_eq_true da

private theorem regEvidenceMagic_size : FAULT_REGISTER_EVIDENCE_MAGIC_V1.size = 8 := by decide
private theorem u16LE_size (v : UInt16) : (u16LE v).size = 2 := rfl
private theorem u32LE_size (v : UInt32) : (u32LE v).size = 4 := rfl
private theorem u64LE_size (v : UInt64) : (u64LE v).size = 8 := rfl
private theorem fixedBytes_size (n : Nat) (bs : ByteArray) : (fixedBytes n bs).size = n := by
  simp [fixedBytes, ByteArray.size]
private theorem zeroBytes_size (n : Nat) : (zeroBytes n).size = n := by
  simp [zeroBytes, ByteArray.size]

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

private theorem fixedBytes_eq_self (n : Nat) (bs : ByteArray) (h : bs.size = n) :
    fixedBytes n bs = bs := by
  apply ByteArray.ext
  apply Array.ext
  · simp [fixedBytes, h]
  · intro i hi1 _
    have hi : i < n := by simpa [fixedBytes] using hi1
    have hlt : i < bs.size := by rw [h]; exact hi
    simp only [fixedBytes, Array.getElem_ofFn]
    unfold byteAt
    simp only [hlt, ↓reduceDIte]
    rfl

private theorem concatBytes_append (xs ys : List ByteArray) :
    concatBytes (xs ++ ys) = concatBytes xs ++ concatBytes ys := by
  induction xs with
  | nil => simp [concatBytes]
  | cons x xs ih => simp [concatBytes, ih, ByteArray.append_assoc]

private theorem readU16LE_skip (a b : ByteArray) (off : Nat) (h : a.size <= off) :
    readU16LE (a ++ b) off = readU16LE b (off - a.size) := by
  unfold readU16LE
  rw [byteAt_append_right a b off h, byteAt_append_right a b (off + 1) (by omega)]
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
  · intro i _ _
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

section CodecProofs

attribute [local simp]
  concatBytes ByteArray.size_append
  regEvidenceMagic_size u16LE_size u32LE_size u64LE_size fixedBytes_size

/-- `encodeRegisterEvidenceHeader` always produces an exact 256-byte `CRUCREG1` header. -/
theorem registerEvidenceHeader_size (h : FaultRegisterMutationEvidenceHeaderV1) :
    (encodeRegisterEvidenceHeader h).size = 256 := by
  simp [encodeRegisterEvidenceHeader]

/-- Lossless 256-byte `CRUCREG1` header encode/decode roundtrip. -/
theorem registerEvidenceHeader_roundtrip (h : FaultRegisterMutationEvidenceHeaderV1)
    (hwf : h.WellFormed) :
    decodeRegisterEvidenceHeader (encodeRegisterEvidenceHeader h) = .ok h := by
  rcases hwf with ⟨hm, hc, hb, ha, hf⟩
  have hsz : (encodeRegisterEvidenceHeader h).size = FAULT_REGISTER_EVIDENCE_HEADER_V1_BYTES :=
    registerEvidenceHeader_size h
  have f0 : readFixed (encodeRegisterEvidenceHeader h) 0 8 = FAULT_REGISTER_EVIDENCE_MAGIC_V1 :=
    readFixed_head _ _ 8 regEvidenceMagic_size
  have f8 : readU16LE (encodeRegisterEvidenceHeader h) 8 = FAULT_REGISTER_EVIDENCE_VERSION_V1 :=
    readU16LE_of_chunks [_] _ _ 8 (by simp)
  have f10 : readU16LE (encodeRegisterEvidenceHeader h) 10 = h.architecture.toU16 :=
    readU16LE_of_chunks [_, _] _ _ 10 (by simp)
  have f12 : readU16LE (encodeRegisterEvidenceHeader h) 12 = h.modelPhase :=
    readU16LE_of_chunks [_, _, _] _ _ 12 (by simp)
  have f14 : readU16LE (encodeRegisterEvidenceHeader h) 14 = 0 :=
    readU16LE_of_chunks [_, _, _, _] _ _ 14 (by simp)
  have f16 : readU32LE (encodeRegisterEvidenceHeader h) 16 = h.vcpuIndex :=
    readU32LE_of_chunks [_, _, _, _, _] _ _ 16 (by simp)
  have f20 : readU32LE (encodeRegisterEvidenceHeader h) 20 = h.numericId :=
    readU32LE_of_chunks [_, _, _, _, _, _] _ _ 20 (by simp)
  have f24 : readU32LE (encodeRegisterEvidenceHeader h) 24 = h.mutationKind.toU32 :=
    readU32LE_of_chunks [_, _, _, _, _, _, _] _ _ 24 (by simp)
  have f28 : readU32LE (encodeRegisterEvidenceHeader h) 28 = h.declaredSideEffects :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _] _ _ 28 (by simp)
  have f32 : readU32LE (encodeRegisterEvidenceHeader h) 32 = h.performedSideEffects :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _] _ _ 32 (by simp)
  have f36 : readU32LE (encodeRegisterEvidenceHeader h) 36 = h.firstBit :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _] _ _ 36 (by simp)
  have f40 : readU32LE (encodeRegisterEvidenceHeader h) 40 = h.bitCount :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _] _ _ 40 (by simp)
  have f44 : readU32LE (encodeRegisterEvidenceHeader h) 44 = h.beforeLength :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _] _ _ 44 (by simp)
  have f48 : readU32LE (encodeRegisterEvidenceHeader h) 48 = h.afterLength :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 48 (by simp)
  have f52 : readU32LE (encodeRegisterEvidenceHeader h) 52 = h.maskLength :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 52 (by simp)
  have f56 : readU64LE (encodeRegisterEvidenceHeader h) 56 = h.observedIcount :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 56 (by simp)
  have f64 : readU64LE (encodeRegisterEvidenceHeader h) 64 = h.rrCurrentVcpu :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 64 (by simp)
  have f72 : readU64LE (encodeRegisterEvidenceHeader h) 72 = h.rrCursorPosition :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 72 (by simp)
  have f80 : readU64LE (encodeRegisterEvidenceHeader h) 80 = h.rrSwitchQuantum :=
    readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 80 (by simp)
  have f88 : readFixed (encodeRegisterEvidenceHeader h) 88 32 = h.manifestDigest :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 88 32 (by simp) hm
  have f120 : readFixed (encodeRegisterEvidenceHeader h) 120 32 = h.cpuModelDigest :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 120 32 (by simp) hc
  have f152 : readFixed (encodeRegisterEvidenceHeader h) 152 32 = h.beforeSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 152 32 (by simp) hb
  have f184 : readFixed (encodeRegisterEvidenceHeader h) 184 32 = h.afterSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 184 32 (by simp) ha
  have f216 : readFixed (encodeRegisterEvidenceHeader h) 216 32 = h.executionFingerprintSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 216 32 (by simp) hf
  have f248 : readU32LE (encodeRegisterEvidenceHeader h) 248 = h.valueLength :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 248 (by simp)
  have f252 : readU32LE (encodeRegisterEvidenceHeader h) 252 = 0 :=
    readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] _ _ 252 (by simp)
  unfold decodeRegisterEvidenceHeader
  simp only [hsz, f0, f8, f10, f12, f14, f16, f20, f24, f28, f32, f36, f40,
    f44, f48, f52, f56, f64, f72, f80, f88, f120, f152, f184, f216, f248, f252,
    bne_self_eq_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    capabilityScope_wire_roundtrip, registerMutationKind_wire_roundtrip,
    bind, Except.bind, pure, Except.pure]

end CodecProofs

/-- Any `CRUCREG1` buffer whose first 8 bytes do not match `CRUCREG1` fails
closed with `FaultAbiError.headerLength`. -/
theorem registerEvidence_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_REGISTER_EVIDENCE_MAGIC_V1) :
    decodeRegisterEvidence bytes = .error .headerLength := by
  unfold decodeRegisterEvidence
  have hne : (readFixed bytes 0 8 != FAULT_REGISTER_EVIDENCE_MAGIC_V1) = true :=
    bne_iff_ne.mpr hbad
  simp [hne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Any `CRUCREG1` evidence whose re-executed bit transform disagrees with `after`
fails closed with `FaultAbiError.capabilityInvariant`. -/
theorem registerEvidence_rejects_mismatched_after (ev : FaultRegisterMutationEvidenceV1)
    (hmismatch : applyEvidenceBitTransform ev ≠ ev.after) :
    validateRegisterEvidence ev = .error .capabilityInvariant := by
  unfold validateRegisterEvidence
  have hne : (applyEvidenceBitTransform ev != ev.after) = true :=
    bne_iff_ne.mpr hmismatch
  simp [hne]

/-! ## Section 5: Bitwise preservation, inductive invariant (`Inv`), and safety theorems -/

/-- Bytewise bitwise identity: when `m` clears every bit outside `w` (`m &&& ~~~w = 0`),
neither `bitFlip` (`b ^^^ m`) nor `stuck`/`replace` (`(b &&& ~~~m) ||| (v &&& m)`)
can alter any bit outside `w`. -/
private theorem uint8_transform_preserves_nonWritable
    (kind : FaultRegisterMutationKindV1) (b m v w : UInt8)
    (hm : m &&& (~~~w) = 0) :
    (match kind with
      | .bitFlip => b ^^^ m
      | .stuck | .replace => (b &&& (~~~m)) ||| (v &&& m)) &&& (~~~w) =
    b &&& (~~~w) := by
  apply UInt8.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have hmi : (m.toBitVec.getLsbD i && !w.toBitVec.getLsbD i) = false := by
    have hbv : (m &&& ~~~w).toBitVec = (0 : UInt8).toBitVec := congrArg UInt8.toBitVec hm
    have hbi := congrArg (fun x => x.getLsbD i) hbv
    simp only [UInt8.toBitVec_and, UInt8.toBitVec_not, UInt8.toBitVec_zero,
      BitVec.getLsbD_and, BitVec.getLsbD_not, BitVec.getLsbD_zero,
      hi, decide_true, Bool.true_and] at hbi
    exact hbi
  cases kind with
  | bitFlip =>
    simp only [UInt8.toBitVec_and, UInt8.toBitVec_xor, UInt8.toBitVec_not,
      BitVec.getLsbD_and, BitVec.getLsbD_xor, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
    cases hm' : m.toBitVec.getLsbD i <;> cases hw' : w.toBitVec.getLsbD i <;>
      cases hb' : b.toBitVec.getLsbD i <;> simp_all
  | stuck | replace =>
    simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, UInt8.toBitVec_not,
      BitVec.getLsbD_and, BitVec.getLsbD_or, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
    cases hm' : m.toBitVec.getLsbD i <;> cases hw' : w.toBitVec.getLsbD i <;>
      cases hb' : b.toBitVec.getLsbD i <;> cases hv' : v.toBitVec.getLsbD i <;> simp_all

/-- If `a` and `b` agree on every bit outside `w`, and mask `q` is disjoint
from `w` (`q &&& w = 0`), then `a` and `b` agree on every bit of `q`. -/
private theorem uint8_eq_on_disjoint_mask (a b w q : UInt8)
    (heq : a &&& (~~~w) = b &&& (~~~w)) (hdisj : q &&& w = 0) :
    a &&& q = b &&& q := by
  apply UInt8.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have heqi := congrArg (fun x => x.toBitVec.getLsbD i) heq
  have hdi := congrArg (fun x => x.toBitVec.getLsbD i) hdisj
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_not, UInt8.toBitVec_zero,
    BitVec.getLsbD_and, BitVec.getLsbD_not, BitVec.getLsbD_zero,
    hi, decide_true, Bool.true_and] at heqi hdi ⊢
  cases hq' : q.toBitVec.getLsbD i <;> cases hw' : w.toBitVec.getLsbD i <;>
    cases ha' : a.toBitVec.getLsbD i <;> cases hb' : b.toBitVec.getLsbD i <;> simp_all

/-- Size of `applyRegisterBitTransform` always equals `before.size`. -/
theorem applyRegisterBitTransform_size (kind : FaultRegisterMutationKindV1)
    (before mask value : ByteArray) :
    (applyRegisterBitTransform kind before mask value).size = before.size :=
  Array.size_ofFn

/-- Bytewise specification of `applyRegisterBitTransform` for `i < before.size`. -/
private theorem byteAt_applyRegisterBitTransform (kind : FaultRegisterMutationKindV1)
    (before mask value : ByteArray) (i : Nat) (hi : i < before.size) :
    byteAt (applyRegisterBitTransform kind before mask value) i =
      match kind with
      | .bitFlip => byteAt before i ^^^ byteAt mask i
      | .stuck | .replace =>
        (byteAt before i &&& (~~~(byteAt mask i))) ||| (byteAt value i &&& byteAt mask i) := by
  have hsz : i < (applyRegisterBitTransform kind before mask value).size := by
    rw [applyRegisterBitTransform_size]; exact hi
  unfold byteAt
  simp only [hsz, ↓reduceDIte]
  simp only [applyRegisterBitTransform, ByteArray.getElem_eq_getElem_data, Array.getElem_ofFn]
  rfl

/-- Predicate stating that two byte arrays agree on every bit outside
`d.writableMask` across all `d.byteLen` bytes of `d`. -/
def nonWritableBitsMatch (d : RegisterDescriptor) (a b : ByteArray) : Prop :=
  ∀ i, i < d.byteLen →
    (byteAt a i &&& (~~~(byteAt d.writableMask i))) =
      (byteAt b i &&& (~~~(byteAt d.writableMask i)))

private theorem nonWritableBitsMatch_refl (d : RegisterDescriptor) (a : ByteArray) :
    nonWritableBitsMatch d a a := fun _ _ => rfl

private theorem nonWritableBitsMatch_trans {d : RegisterDescriptor} {a b c : ByteArray}
    (hab : nonWritableBitsMatch d a b) (hbc : nonWritableBitsMatch d b c) :
    nonWritableBitsMatch d a c :=
  fun i hi => (hab i hi).trans (hbc i hi)

/-- Applying any register transform whose mask lies within `d.writableMask`
preserves every bit outside `d.writableMask`. -/
theorem applyRegisterBitTransform_preserves_nonWritable
    (d : RegisterDescriptor) (kind : FaultRegisterMutationKindV1)
    (before mask value : ByteArray)
    (hbefore : before.size = d.byteLen)
    (hmask : d.maskWithinWritable mask = true) :
    nonWritableBitsMatch d (applyRegisterBitTransform kind before mask value) before := by
  intro i hi
  have hiB : i < before.size := by rw [hbefore]; exact hi
  rw [byteAt_applyRegisterBitTransform kind before mask value i hiB]
  unfold RegisterDescriptor.maskWithinWritable at hmask
  simp only [Bool.and_eq_true, beq_iff_eq, List.all_eq_true, List.mem_range] at hmask
  exact uint8_transform_preserves_nonWritable kind
    (byteAt before i) (byteAt mask i) (byteAt value i) (byteAt d.writableMask i)
    (hmask.2 i hi)

/-- Helper connecting `((byteAt bs (bit / 8) &&& (1 <<< (bit % 8))) != 0)` to
`BitVec.getLsbD`. -/
private theorem byte_bit_nonzero_iff_getLsbD (x : UInt8) (k : Nat) (hk : k < 8) :
    ((x &&& ((1 : UInt8) <<< UInt8.ofNat k)) != 0) = x.toBitVec.getLsbD k := by
  have h1 : ((1 : UInt8) <<< UInt8.ofNat k).toBitVec = (1#8) <<< k := by
    apply BitVec.eq_of_getLsbD_eq
    intro j hj
    have hkn : (UInt8.ofNat k).toNat = k := by
      simp [Nat.mod_eq_of_lt (by omega : k < 256)]
    simp [UInt8.toBitVec_shiftLeft, hkn, Nat.mod_eq_of_lt hk]
  cases hx : x.toBitVec.getLsbD k with
  | true =>
    have hne : (x &&& ((1 : UInt8) <<< UInt8.ofNat k)) ≠ 0 := by
      intro hz
      have hbv := congrArg (fun y => y.toBitVec.getLsbD k) hz
      simp only [UInt8.toBitVec_and, h1, UInt8.toBitVec_zero, BitVec.getLsbD_and,
        BitVec.getLsbD_shiftLeft, BitVec.getLsbD_zero, hk, decide_true, Bool.true_and,
        Nat.sub_self, hx] at hbv
      simp at hbv
    exact bne_iff_ne.mpr hne
  | false =>
    have heq : (x &&& ((1 : UInt8) <<< UInt8.ofNat k)) = 0 := by
      apply UInt8.toBitVec_inj.mp
      apply BitVec.eq_of_getLsbD_eq
      intro j hj
      simp only [UInt8.toBitVec_and, h1, UInt8.toBitVec_zero, BitVec.getLsbD_and,
        BitVec.getLsbD_shiftLeft, BitVec.getLsbD_zero]
      by_cases hjk : j = k
      · subst hjk; simp [hx]
      · by_cases hlt : j < k
        · have hnot : ¬ (k ≤ j) := by omega
          simp [hnot]
        · have hpos : j - k ≠ 0 := by omega
          have hbit : (1#8).getLsbD (j - k) = false := by
            cases hsub : j - k with
            | zero => exact False.elim (hpos hsub)
            | succ m =>
              simp [BitVec.getLsbD, Nat.testBit_succ]
          simp [hbit]
    simp [heq]

/-- Helper extracting trailing-bit zeroing from `registerMasksPartitionBits`. -/
private theorem trailing_mask_bit_false (x : UInt8) (t k : Nat)
    (_ht : 0 < t) (ht8 : t < 8) (hk : t ≤ k) (hk8 : k < 8)
    (hz : (x &&& (~~~(((1 : UInt8) <<< UInt8.ofNat t) - 1))) = 0) :
    x.toBitVec.getLsbD k = false := by
  have hbv := congrArg (fun y => y.toBitVec.getLsbD k) hz
  have htn : (UInt8.ofNat t).toNat = t := by
    simp [Nat.mod_eq_of_lt (by omega : t < 256)]
  have hlow : ((((1 : UInt8) <<< UInt8.ofNat t) - 1).toBitVec).getLsbD k = false := by
    have hpow : (((1 : UInt8) <<< UInt8.ofNat t) - 1).toNat = 2 ^ t - 1 := by
      have hsh : ((1 : UInt8) <<< UInt8.ofNat t).toNat = 2 ^ t := by
        simp only [UInt8.toNat_shiftLeft, htn, Nat.mod_eq_of_lt ht8, Nat.shiftLeft_eq]
        have hlt : 1 * 2 ^ t < 2 ^ 8 := by
          have := Nat.pow_lt_pow_right (by decide : 1 < 2) ht8
          omega
        simpa using Nat.mod_eq_of_lt hlt
      have hge1 : 1 ≤ ((1 : UInt8) <<< UInt8.ofNat t).toNat := by
        rw [hsh]; exact Nat.one_le_two_pow
      rw [UInt8.toNat_sub_of_le _ _ hge1, hsh]
      rfl
    change Nat.testBit ((((1 : UInt8) <<< UInt8.ofNat t) - 1).toNat) k = false
    rw [hpow, Nat.testBit_two_pow_sub_one]
    exact decide_eq_false (by omega)
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_not, UInt8.toBitVec_zero,
    BitVec.getLsbD_and, BitVec.getLsbD_not, BitVec.getLsbD_zero,
    hk8, decide_true, hlow, Bool.not_false, Bool.and_true] at hbv
  exact hbv

/-- A valid 4-way bitmask partition guarantees that `readOnlyMask`,
`reservedMask`, and `ignoredMask` are each bytewise disjoint from `writableMask`. -/
theorem masksValid_nonWritable_disjoint (d : RegisterDescriptor) (hv : d.masksValid = true) :
    ∀ i, i < d.byteLen →
      (byteAt d.readOnlyMask i &&& byteAt d.writableMask i) = 0 ∧
      (byteAt d.reservedMask i &&& byteAt d.writableMask i) = 0 ∧
      (byteAt d.ignoredMask i &&& byteAt d.writableMask i) = 0 := by
  unfold RegisterDescriptor.masksValid at hv
  simp only [Bool.and_eq_true] at hv
  have hpart := hv.2
  unfold registerMasksPartitionBits at hpart
  dsimp only at hpart
  split at hpart
  · cases hpart
  · simp only [Bool.and_eq_true, List.all_eq_true, List.mem_range, beq_iff_eq] at hpart
    rcases hpart with ⟨hbits, htrail⟩
    intro i hi
    have hdisjAt : ∀ (q : ByteArray),
        (∀ bit, bit < d.widthBits.toNat →
          (byteAt q (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8)) != 0) = true →
          (byteAt d.writableMask (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8)) != 0) = false) →
        (d.widthBits.toNat % 8 ≠ 0 →
          (byteAt q (d.byteLen - 1) &&& (~~~(((1 : UInt8) <<< UInt8.ofNat (d.widthBits.toNat % 8)) - 1))) = 0) →
        (byteAt q i &&& byteAt d.writableMask i) = 0 := by
      intro q hqIn hqTrail
      apply UInt8.toBitVec_inj.mp
      apply BitVec.eq_of_getLsbD_eq
      intro k hk
      simp only [UInt8.toBitVec_and, UInt8.toBitVec_zero, BitVec.getLsbD_and, BitVec.getLsbD_zero]
      let bit := i * 8 + k
      have hdiv : bit / 8 = i := by omega
      have hmod : bit % 8 = k := by omega
      by_cases hlt : bit < d.widthBits.toNat
      · cases hqk : (byteAt q i).toBitVec.getLsbD k with
        | false => simp
        | true =>
          have hqb : (byteAt q (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8)) != 0) = true := by
            rw [hdiv, hmod, byte_bit_nonzero_iff_getLsbD _ k hk, hqk]
          have hwb := hqIn bit hlt hqb
          rw [hdiv, hmod, byte_bit_nonzero_iff_getLsbD _ k hk] at hwb
          simp [hwb]
      · have hmodNz : d.widthBits.toNat % 8 ≠ 0 := by
          unfold RegisterDescriptor.byteLen at hi
          omega
        have hiLast : i = d.byteLen - 1 := by
          unfold RegisterDescriptor.byteLen at hi ⊢
          omega
        have hkt : d.widthBits.toNat % 8 ≤ k := by
          unfold RegisterDescriptor.byteLen at hiLast
          omega
        have hqFalse : (byteAt q i).toBitVec.getLsbD k = false := by
          rw [hiLast]
          exact trailing_mask_bit_false (byteAt q (d.byteLen - 1)) (d.widthBits.toNat % 8) k
            (by omega) (Nat.mod_lt _ (by decide)) hkt hk (hqTrail hmodNz)
        simp [hqFalse]
    refine ⟨?_, ?_, ?_⟩
    · apply hdisjAt d.readOnlyMask
      · intro bit hlt hro
        have hc := hbits bit hlt
        rw [hro] at hc
        cases hw : (byteAt d.writableMask (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8)) != 0)
        · rfl
        · rw [hw] at hc; simp only [↓reduceIte] at hc; split at hc <;> split at hc <;> omega
      · intro hmodNz
        simp only [hmodNz, ↓reduceIte, Bool.and_eq_true, beq_iff_eq] at htrail
        exact htrail.2
    · apply hdisjAt d.reservedMask
      · intro bit hlt hres
        have hc := hbits bit hlt
        rw [hres] at hc
        cases hw : (byteAt d.writableMask (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8)) != 0)
        · rfl
        · rw [hw] at hc; simp only [↓reduceIte] at hc; split at hc <;> split at hc <;> omega
      · intro hmodNz
        simp only [hmodNz, ↓reduceIte, Bool.and_eq_true, beq_iff_eq] at htrail
        exact htrail.1.1.2
    · apply hdisjAt d.ignoredMask
      · intro bit hlt hign
        have hc := hbits bit hlt
        rw [hign] at hc
        cases hw : (byteAt d.writableMask (bit / 8) &&& ((1 : UInt8) <<< UInt8.ofNat (bit % 8)) != 0)
        · rfl
        · rw [hw] at hc; simp only [↓reduceIte] at hc; split at hc <;> split at hc <;> omega
      · intro hmodNz
        simp only [hmodNz, ↓reduceIte, Bool.and_eq_true, beq_iff_eq] at htrail
        exact htrail.1.2

/-! ### Association-list lookup and update lemmas -/

private theorem findDescriptor_mem {ds : List RegisterDescriptor} {regId : Nat}
    {d : RegisterDescriptor} (h : findDescriptor ds regId = some d) :
    d ∈ ds ∧ d.numericId = regId := by
  induction ds with
  | nil => cases h
  | cons x xs ih =>
    unfold findDescriptor at h
    split at h
    · rename_i heq
      cases h
      exact ⟨List.mem_cons_self, beq_iff_eq.mp heq⟩
    · rcases ih h with ⟨hmem, hid⟩
      exact ⟨List.mem_cons_of_mem x hmem, hid⟩

private theorem findDescriptor_cons_ne (d : RegisterDescriptor) (ds : List RegisterDescriptor)
    (regId : Nat) (hne : regId ≠ d.numericId) :
    findDescriptor (d :: ds) regId = findDescriptor ds regId := by
  have hne' : (d.numericId == regId) = false := beq_false_of_ne (Ne.symm hne)
  simp [findDescriptor, hne']

private theorem findSlot_mem {slots : List RegisterSlot} {vcpu regId : Nat}
    {sl : RegisterSlot} (h : findSlot slots vcpu regId = some sl) :
    sl ∈ slots ∧ sl.vcpu = vcpu ∧ sl.regId = regId := by
  induction slots with
  | nil => cases h
  | cons x xs ih =>
    unfold findSlot at h
    split at h
    · rename_i heq
      cases h
      simp only [Bool.and_eq_true, beq_iff_eq] at heq
      exact ⟨List.mem_cons_self, heq.1, heq.2⟩
    · rcases ih h with ⟨hmem, hv, hr⟩
      exact ⟨List.mem_cons_of_mem x hmem, hv, hr⟩

private theorem findSlot_upsertSlot_same (slots : List RegisterSlot) (target : RegisterSlot) :
    findSlot (upsertSlot slots target) target.vcpu target.regId = some target := by
  induction slots with
  | nil =>
    simp [upsertSlot, findSlot]
  | cons sl rest ih =>
    unfold upsertSlot
    split
    · simp [findSlot]
    · rename_i hne
      unfold findSlot
      simp only [hne, Bool.false_eq_true, ↓reduceIte]
      exact ih

private theorem findSlot_upsertSlot_ne (slots : List RegisterSlot) (target : RegisterSlot)
    (vcpu regId : Nat) (hne : vcpu ≠ target.vcpu ∨ regId ≠ target.regId) :
    findSlot (upsertSlot slots target) vcpu regId = findSlot slots vcpu regId := by
  induction slots with
  | nil =>
    have hnot : (target.vcpu == vcpu && target.regId == regId) = false := by
      rcases hne with hv | hr
      · simp [beq_false_of_ne (Ne.symm hv)]
      · simp [beq_false_of_ne (Ne.symm hr)]
    simp [upsertSlot, findSlot, hnot]
  | cons sl rest ih =>
    unfold upsertSlot
    split
    · rename_i hmatch
      simp only [Bool.and_eq_true, beq_iff_eq] at hmatch
      unfold findSlot
      have hnot1 : (target.vcpu == vcpu && target.regId == regId) = false := by
        rcases hne with hv | hr
        · simp [beq_false_of_ne (Ne.symm hv)]
        · simp [beq_false_of_ne (Ne.symm hr)]
      have hnot2 : (sl.vcpu == vcpu && sl.regId == regId) = false := by
        rw [hmatch.1, hmatch.2]; exact hnot1
      simp [hnot1, hnot2]
    · unfold findSlot
      split
      · rfl
      · exact ih

private theorem mem_upsertSlot {slots : List RegisterSlot} {target slot : RegisterSlot}
    (h : slot ∈ upsertSlot slots target) : slot = target ∨ slot ∈ slots := by
  induction slots with
  | nil =>
    simp only [upsertSlot, List.mem_singleton] at h
    exact .inl h
  | cons sl rest ih =>
    unfold upsertSlot at h
    split at h
    · simp only [List.mem_cons] at h
      rcases h with rfl | hrest
      · exact .inl rfl
      · exact .inr (List.mem_cons_of_mem sl hrest)
    · simp only [List.mem_cons] at h
      rcases h with rfl | hrest
      · exact .inr List.mem_cons_self
      · rcases ih hrest with rfl | hmem
        · exact .inl rfl
        · exact .inr (List.mem_cons_of_mem sl hmem)

private theorem mem_upsertStuckRule {rules : List StuckBitRule} {target r : StuckBitRule}
    (h : r ∈ upsertStuckRule rules target) : r = target ∨ r ∈ rules := by
  induction rules with
  | nil =>
    simp only [upsertStuckRule, List.mem_singleton] at h
    exact .inl h
  | cons x rest ih =>
    unfold upsertStuckRule at h
    split at h
    · simp only [List.mem_cons] at h
      rcases h with rfl | hrest
      · exact .inl rfl
      · exact .inr (List.mem_cons_of_mem x hrest)
    · simp only [List.mem_cons] at h
      rcases h with rfl | hrest
      · exact .inr List.mem_cons_self
      · rcases ih hrest with rfl | hmem
        · exact .inl rfl
        · exact .inr (List.mem_cons_of_mem x hmem)

/-! ### Part 4: Inductive Invariant (`Inv`) -/

/-- Inductive safety invariant of the strict architectural register-file machine:
1. Strict manifest rules are active (`allowMutateReadOnlyBits = false`).
2. Target architecture is `x86_64` or `aarch64`.
3. Every admitted descriptor has nonzero ID and a valid 4-way bit partition.
4. Admitted descriptors have unique `numericId`s.
5. Every register slot matches an admitted descriptor's byte width and
   preserves every non-writable bit against its initial baseline.
6. Every active stuck-bit rule targets an admitted descriptor within
   `writableMask`.
7. Any recorded verified evidence satisfies `validateRegisterEvidence`. -/
structure Inv (s : State) : Prop where
  strictRules : s.rules = Rules.strict
  archValid :
    s.regFile.archFile.architecture = .x86_64 ∨
      s.regFile.archFile.architecture = .aarch64
  descriptorsValid :
    ∀ d ∈ s.regFile.archFile.descriptors, d.numericId ≠ 0 ∧ d.masksValid = true
  descriptorsUnique :
    ∀ d₁ d₂,
      d₁ ∈ s.regFile.archFile.descriptors →
      d₂ ∈ s.regFile.archFile.descriptors →
      d₁.numericId = d₂.numericId →
      d₁ = d₂
  slotsConform :
    ∀ slot ∈ s.regFile.values,
      ∃ d,
        findDescriptor s.regFile.archFile.descriptors slot.regId = some d ∧
        slot.bytes.size = d.byteLen ∧
        slot.baseline.size = d.byteLen ∧
        nonWritableBitsMatch d slot.bytes slot.baseline
  stuckRulesConform :
    ∀ r ∈ s.regFile.stuckRules,
      ∃ d,
        findDescriptor s.regFile.archFile.descriptors r.regId = some d ∧
        d.maskWithinWritable r.mask = true ∧
        r.value.size = d.byteLen
  lastVerifiedValid :
    ∀ ev, s.lastVerifiedEvidence = some ev → validateRegisterEvidence ev = .ok ()

/-- `State.init` satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  strictRules := rfl
  archValid := .inl rfl
  descriptorsValid := by intro d hd; cases hd
  descriptorsUnique := by intro d₁ _ hd₁; cases hd₁
  slotsConform := by intro sl hsl; cases hsl
  stuckRulesConform := by intro r hr; cases hr
  lastVerifiedValid := by intro ev hev; cases hev

private theorem reapplyRuleList_preserves_slotsConform
    (arch : ArchRegisterFile) (vcpu : Nat)
    (rules : List StuckBitRule)
    (slots : List RegisterSlot) (counters : List OccurrenceCounter)
    (hrules : ∀ r ∈ rules,
      ∃ d, findDescriptor arch.descriptors r.regId = some d ∧
        d.maskWithinWritable r.mask = true ∧ r.value.size = d.byteLen)
    (hslots : ∀ slot ∈ slots,
      ∃ d, findDescriptor arch.descriptors slot.regId = some d ∧
        slot.bytes.size = d.byteLen ∧ slot.baseline.size = d.byteLen ∧
        nonWritableBitsMatch d slot.bytes slot.baseline) :
    ∀ slot ∈ (reapplyRuleList arch vcpu rules slots counters).1,
      ∃ d, findDescriptor arch.descriptors slot.regId = some d ∧
        slot.bytes.size = d.byteLen ∧ slot.baseline.size = d.byteLen ∧
        nonWritableBitsMatch d slot.bytes slot.baseline := by
  induction rules generalizing slots counters with
  | nil => exact hslots
  | cons r rest ih =>
    unfold reapplyRuleList
    have hrest : ∀ r' ∈ rest,
        ∃ d, findDescriptor arch.descriptors r'.regId = some d ∧
          d.maskWithinWritable r'.mask = true ∧ r'.value.size = d.byteLen :=
      fun r' hr' => hrules r' (List.mem_cons_of_mem r hr')
    split
    · cases hf : findDescriptor arch.descriptors r.regId with
      | none => exact ih slots counters hrest hslots
      | some d =>
        dsimp only
        apply ih _ _ hrest
        intro slot hmem
        split at hmem
        · rcases mem_upsertSlot hmem with rfl | hold
          · obtain ⟨d', hf', hmask', _⟩ := hrules r List.mem_cons_self
            rw [hf] at hf'
            cases hf'
            have hdid : d.numericId = r.regId := (findDescriptor_mem hf).2
            have hfd : findDescriptor arch.descriptors d.numericId = some d := by
              rw [hdid]; exact hf
            refine ⟨d, hfd, ?_, ?_, ?_⟩
            · cases hfs : findSlot slots vcpu d.numericId with
              | none =>
                simp only [applyRegisterBitTransform_size, zeroBytes_size]
              | some sl =>
                obtain ⟨hslMem, _, hslReg⟩ := findSlot_mem hfs
                obtain ⟨d0, hfd0, hbsz, _, _⟩ := hslots sl hslMem
                rw [hslReg, hfd] at hfd0
                cases hfd0
                simp only [applyRegisterBitTransform_size, hbsz]
            · cases hfs : findSlot slots vcpu d.numericId with
              | none => simp [zeroBytes_size]
              | some sl =>
                obtain ⟨hslMem, _, hslReg⟩ := findSlot_mem hfs
                obtain ⟨d0, hfd0, _, hblsz, _⟩ := hslots sl hslMem
                rw [hslReg, hfd] at hfd0
                cases hfd0
                exact hblsz
            · cases hfs : findSlot slots vcpu d.numericId with
              | none =>
                exact applyRegisterBitTransform_preserves_nonWritable d .stuck
                  (zeroBytes d.byteLen) r.mask r.value (zeroBytes_size d.byteLen) hmask'
              | some sl =>
                obtain ⟨hslMem, _, hslReg⟩ := findSlot_mem hfs
                obtain ⟨d0, hfd0, hbsz, _, hmatch⟩ := hslots sl hslMem
                rw [hslReg, hfd] at hfd0
                cases hfd0
                exact nonWritableBitsMatch_trans
                  (applyRegisterBitTransform_preserves_nonWritable d .stuck
                    sl.bytes r.mask r.value hbsz hmask')
                  hmatch
          · exact hslots slot hold
        · exact hslots slot hmem
    · exact ih slots counters hrest hslots

private theorem findDescriptor_some_of_mem {ds : List RegisterDescriptor} {d : RegisterDescriptor}
    (h : d ∈ ds) : ∃ x, findDescriptor ds d.numericId = some x := by
  induction ds with
  | nil => cases h
  | cons y ys ih =>
    simp only [List.mem_cons] at h
    unfold findDescriptor
    split
    · exact ⟨y, rfl⟩
    · rename_i hne
      rcases h with rfl | hy
      · simp at hne
      · exact ih hy

/-- Every valid step of `machine` preserves `Inv`. -/
theorem Inv.step {s t : State} (hs : Inv s) (hstep : RegisterFile.step s t) : Inv t := by
  rcases hstep with ⟨e, hall, rfl⟩
  dsimp only [machine]
  cases e with
  | registerDescriptor desc =>
    rcases hall with ⟨hnz, hmv, hnone⟩
    refine
      { strictRules := hs.strictRules
        archValid := hs.archValid
        descriptorsValid := ?_
        descriptorsUnique := ?_
        slotsConform := ?_
        stuckRulesConform := ?_
        lastVerifiedValid := hs.lastVerifiedValid }
    · intro d hd
      simp only [apply, List.mem_cons] at hd
      rcases hd with rfl | hold
      · exact ⟨hnz, hmv⟩
      · exact hs.descriptorsValid d hold
    · intro d₁ d₂ h1 h2 hid
      simp only [apply, List.mem_cons] at h1 h2
      rcases h1 with rfl | h1' <;> rcases h2 with rfl | h2'
      · rfl
      · exfalso
        have hfound := findDescriptor_some_of_mem h2'
        rw [← hid, hnone] at hfound
        rcases hfound with ⟨_, hcontra⟩
        cases hcontra
      · exfalso
        have hfound := findDescriptor_some_of_mem h1'
        rw [hid, hnone] at hfound
        rcases hfound with ⟨_, hcontra⟩
        cases hcontra
      · exact hs.descriptorsUnique d₁ d₂ h1' h2' hid
    · intro slot hsl
      obtain ⟨d, hfd, hbsz, hblsz, hnw⟩ := hs.slotsConform slot hsl
      have hne : slot.regId ≠ desc.numericId := by
        intro heq; rw [heq, hnone] at hfd; cases hfd
      refine ⟨d, ?_, hbsz, hblsz, hnw⟩
      simp only [apply]
      rw [findDescriptor_cons_ne desc s.regFile.archFile.descriptors slot.regId hne]
      exact hfd
    · intro r hr
      obtain ⟨d, hfd, hmw, hvsz⟩ := hs.stuckRulesConform r hr
      have hne : r.regId ≠ desc.numericId := by
        intro heq; rw [heq, hnone] at hfd; cases hfd
      refine ⟨d, ?_, hmw, hvsz⟩
      simp only [apply]
      rw [findDescriptor_cons_ne desc s.regFile.archFile.descriptors r.regId hne]
      exact hfd
  | applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum =>
    rcases hall with ⟨d, hfd, _hph, _hrr, _hmsz, hvsz, hwrOr⟩
    have hmaskW : d.maskWithinWritable mask = true := by
      rcases hwrOr with hallW | hmw
      · rw [hs.strictRules] at hallW; cases hallW
      · exact hmw
    have hdid : d.numericId = regId := (findDescriptor_mem hfd).2
    have hfdOwn : findDescriptor s.regFile.archFile.descriptors d.numericId = some d := by
      rw [hdid]; exact hfd
    refine
      { strictRules := by simp only [apply, hfd]; exact hs.strictRules
        archValid := by simp only [apply, hfd]; exact hs.archValid
        descriptorsValid := by simp only [apply, hfd]; exact hs.descriptorsValid
        descriptorsUnique := by simp only [apply, hfd]; exact hs.descriptorsUnique
        slotsConform := ?_
        stuckRulesConform := ?_
        lastVerifiedValid := by simp only [apply, hfd]; exact hs.lastVerifiedValid }
    · intro slot hsl
      simp only [apply, hfd] at hsl ⊢
      rcases mem_upsertSlot hsl with rfl | hold
      · refine ⟨d, hfdOwn, ?_, ?_, ?_⟩
        · unfold readRegisterBytes
          cases hfs : findSlot s.regFile.values vcpu d.numericId with
          | none => simp [applyRegisterBitTransform_size, zeroBytes_size]
          | some sl =>
            obtain ⟨hslMem, _, hslReg⟩ := findSlot_mem hfs
            obtain ⟨d0, hfd0, hbsz, _, _⟩ := hs.slotsConform sl hslMem
            rw [hslReg, hfdOwn] at hfd0
            cases hfd0
            simp [applyRegisterBitTransform_size, hbsz]
        · unfold readRegisterBaseline
          cases hfs : findSlot s.regFile.values vcpu d.numericId with
          | none => simp [zeroBytes_size]
          | some sl =>
            obtain ⟨hslMem, _, hslReg⟩ := findSlot_mem hfs
            obtain ⟨d0, hfd0, _, hblsz, _⟩ := hs.slotsConform sl hslMem
            rw [hslReg, hfdOwn] at hfd0
            cases hfd0
            exact hblsz
        · unfold readRegisterBytes readRegisterBaseline
          cases hfs : findSlot s.regFile.values vcpu d.numericId with
          | none =>
            exact applyRegisterBitTransform_preserves_nonWritable d kind
              (zeroBytes d.byteLen) mask value (zeroBytes_size d.byteLen) hmaskW
          | some sl =>
            obtain ⟨hslMem, _, hslReg⟩ := findSlot_mem hfs
            obtain ⟨d0, hfd0, hbsz, _, hmatch⟩ := hs.slotsConform sl hslMem
            rw [hslReg, hfdOwn] at hfd0
            cases hfd0
            exact nonWritableBitsMatch_trans
              (applyRegisterBitTransform_preserves_nonWritable d kind sl.bytes mask value hbsz hmaskW)
              hmatch
      · exact hs.slotsConform slot hold
    · intro r hr
      simp only [apply, hfd] at hr ⊢
      split at hr
      · rename_i hst
        have hkind : kind = .stuck := beq_iff_eq.mp hst
        rcases mem_upsertStuckRule hr with rfl | hold
        · have hvlen : value.size = d.byteLen := by
            rcases hvsz with hbf | hveq
            · rw [hkind] at hbf; cases hbf
            · exact hveq
          exact ⟨d, hfdOwn, hmaskW, hvlen⟩
        · exact hs.stuckRulesConform r hold
      · exact hs.stuckRulesConform r hr
  | reapplyStuckRules vcpu =>
    refine
      { strictRules := hs.strictRules
        archValid := hs.archValid
        descriptorsValid := hs.descriptorsValid
        descriptorsUnique := hs.descriptorsUnique
        slotsConform :=
          reapplyRuleList_preserves_slotsConform s.regFile.archFile vcpu
            s.regFile.stuckRules s.regFile.values s.regFile.hitCounters
            hs.stuckRulesConform hs.slotsConform
        stuckRulesConform := hs.stuckRulesConform
        lastVerifiedValid := hs.lastVerifiedValid }
  | verifyEvidence ev =>
    rcases hall with ⟨hval, _, _⟩
    refine
      { strictRules := hs.strictRules
        archValid := hs.archValid
        descriptorsValid := hs.descriptorsValid
        descriptorsUnique := hs.descriptorsUnique
        slotsConform := hs.slotsConform
        stuckRulesConform := hs.stuckRulesConform
        lastVerifiedValid := ?_ }
    intro ev' hev'
    simp only [apply, Option.some.injEq] at hev'
    subst hev'
    exact hval

/-- `Inv` holds in every state reachable from any state satisfying `Inv`. -/
theorem Inv.reach {s t : State} (hr : Star RegisterFile.step s t) (hs : Inv s) : Inv t :=
  Star.invariant (fun (a b : State) (hInv : Inv a) (hStep : RegisterFile.step a b) =>
    @Inv.step a b hInv hStep) hr hs

/-! ### Part 5: Safety and liveness theorems -/

/-- Under strict rules (`Inv s`), `applyTransform` never alters any bit outside
`d.writableMask` — and in particular strictly preserves every bit in
`d.readOnlyMask`, `d.reservedMask`, and `d.ignoredMask`. -/
theorem readOnly_and_reserved_bits_preserved
    {s : State} (hs : Inv s)
    {vcpu regId phase : Nat} {kind : FaultRegisterMutationKindV1}
    {mask value : ByteArray} {rrCurrentVcpu rrCursor rrQuantum : Nat}
    (hall : Allowed s (.applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum))
    {d : RegisterDescriptor}
    (hfd : findDescriptor s.regFile.archFile.descriptors regId = some d) :
    let s' := apply s (.applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum)
    let before := readRegisterBytes s.regFile vcpu d
    let after := readRegisterBytes s'.regFile vcpu d
    nonWritableBitsMatch d after before ∧
    (∀ i, i < d.byteLen →
      (byteAt after i &&& byteAt d.readOnlyMask i) = (byteAt before i &&& byteAt d.readOnlyMask i) ∧
      (byteAt after i &&& byteAt d.reservedMask i) = (byteAt before i &&& byteAt d.reservedMask i) ∧
      (byteAt after i &&& byteAt d.ignoredMask i) = (byteAt before i &&& byteAt d.ignoredMask i)) := by
  dsimp only
  rcases hall with ⟨d0, hfd0, _hph, _hrr, _hmsz, _hvsz, hwrOr⟩
  rw [hfd] at hfd0
  cases hfd0
  have hmaskW : d.maskWithinWritable mask = true := by
    rcases hwrOr with hallW | hmw
    · rw [hs.strictRules] at hallW; cases hallW
    · exact hmw
  have hdid : d.numericId = regId := (findDescriptor_mem hfd).2
  have hfdOwn : findDescriptor s.regFile.archFile.descriptors d.numericId = some d := by
    rw [hdid]; exact hfd
  have hbeforeSz : (readRegisterBytes s.regFile vcpu d).size = d.byteLen := by
    unfold readRegisterBytes
    cases hfs : findSlot s.regFile.values vcpu d.numericId with
    | none => exact zeroBytes_size d.byteLen
    | some sl =>
      obtain ⟨hslMem, _, hslReg⟩ := findSlot_mem hfs
      obtain ⟨d1, hfd1, hbsz, _, _⟩ := hs.slotsConform sl hslMem
      rw [hslReg, hfdOwn] at hfd1
      cases hfd1
      exact hbsz
  have hafterEq :
      readRegisterBytes
        (apply s (.applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum)).regFile
        vcpu d =
      applyRegisterBitTransform kind (readRegisterBytes s.regFile vcpu d) mask value := by
    change (match findSlot
        (apply s (.applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum)).regFile.values
        vcpu d.numericId with
      | some sl => sl.bytes
      | none => zeroBytes d.byteLen) = _
    simp only [apply, hfd]
    have hslot := findSlot_upsertSlot_same s.regFile.values
      { vcpu := vcpu
        regId := d.numericId
        baseline := readRegisterBaseline s.regFile vcpu d
        bytes := applyRegisterBitTransform kind (readRegisterBytes s.regFile vcpu d) mask value }
    rw [hslot]
  have hnw :
      nonWritableBitsMatch d
        (readRegisterBytes
          (apply s (.applyTransform vcpu regId phase kind mask value rrCurrentVcpu rrCursor rrQuantum)).regFile
          vcpu d)
        (readRegisterBytes s.regFile vcpu d) := by
    rw [hafterEq]
    exact applyRegisterBitTransform_preserves_nonWritable d kind
      (readRegisterBytes s.regFile vcpu d) mask value hbeforeSz hmaskW
  have hdValid : d.masksValid = true :=
    (hs.descriptorsValid d (findDescriptor_mem hfd).1).2
  have hdisj := masksValid_nonWritable_disjoint d hdValid
  refine ⟨hnw, ?_⟩
  intro i hi
  rcases hdisj i hi with ⟨hro, hres, hign⟩
  exact ⟨uint8_eq_on_disjoint_mask _ _ _ _ (hnw i hi) hro,
         uint8_eq_on_disjoint_mask _ _ _ _ (hnw i hi) hres,
         uint8_eq_on_disjoint_mask _ _ _ _ (hnw i hi) hign⟩

/-- Mutating register `regId₁` leaves every other register `regId₂ ≠ regId₁`
(on any vCPU) completely untouched. -/
theorem nonTarget_registers_unchanged
    (s : State)
    (vcpu₁ vcpu₂ regId₁ regId₂ phase : Nat)
    (kind : FaultRegisterMutationKindV1)
    (mask value : ByteArray)
    (rrCurrentVcpu rrCursor rrQuantum : Nat)
    (hne : regId₂ ≠ regId₁) :
    let s' := apply s (.applyTransform vcpu₁ regId₁ phase kind mask value rrCurrentVcpu rrCursor rrQuantum)
    findSlot s'.regFile.values vcpu₂ regId₂ = findSlot s.regFile.values vcpu₂ regId₂ := by
  dsimp only
  cases hfd : findDescriptor s.regFile.archFile.descriptors regId₁ with
  | none =>
    simp only [apply, hfd]
  | some d =>
    simp only [apply, hfd]
    have hdid : d.numericId = regId₁ := (findDescriptor_mem hfd).2
    have hne' : regId₂ ≠ d.numericId := by rw [hdid]; exact hne
    exact findSlot_upsertSlot_ne s.regFile.values
      { vcpu := vcpu₁
        regId := d.numericId
        baseline := readRegisterBaseline s.regFile vcpu₁ d
        bytes := applyRegisterBitTransform kind (readRegisterBytes s.regFile vcpu₁ d) mask value }
      vcpu₂ regId₂ (.inr hne')

/-- Sample 8-bit `x86_64` flags descriptor whose 4 masks partition bits `0..7`:
* bits `0..3` (`0x0F`): writable
* bit `4` (`0x10`): reserved
* bit `5` (`0x20`): ignored
* bits `6..7` (`0xC0`): read-only -/
private def sampleFlagsDescriptor : RegisterDescriptor where
  numericId := 7
  name := "rflags"
  group := .flags
  widthBits := 8
  writableMask := ByteArray.mk #[0x0F]
  reservedMask := ByteArray.mk #[0x10]
  ignoredMask := ByteArray.mk #[0x20]
  readOnlyMask := ByteArray.mk #[0xC0]

private local instance {ε α : Type} [DecidableEq ε] [DecidableEq α] : DecidableEq (Except ε α)
  | .ok a, .ok b => if h : a = b then isTrue (by rw [h]) else isFalse (by intro h'; cases h'; exact h rfl)
  | .error a, .error b => if h : a = b then isTrue (by rw [h]) else isFalse (by intro h'; cases h'; exact h rfl)
  | .ok _, .error _ => isFalse (by intro h; cases h)
  | .error _, .ok _ => isFalse (by intro h; cases h)

/-- Liveness: from `State.init`, the strict machine can register a descriptor,
apply a valid bit-flip on a writable bit, and verify its matching `CRUCREG1`
evidence record (including SHA-256 digests and transform re-execution) while
preserving `Inv`. -/
theorem can_reach_register_transform_verified :
    CanReach step
      (fun s =>
        s.verifiedCount = 1 ∧
        s.lastVerifiedEvidence.isSome = true ∧
        readRegisterBytes s.regFile 0 sampleFlagsDescriptor = ByteArray.mk #[0x01] ∧
        Inv s)
      State.init := by
  let d := sampleFlagsDescriptor
  let before := ByteArray.mk #[0x00]
  let after := ByteArray.mk #[0x01]
  let ev : FaultRegisterMutationEvidenceV1 := {
    architecture := .x86_64
    modelPhase := AFTER_INSTRUCTION_MODEL_PHASE_V1
    vcpuIndex := 0
    numericId := 7
    mutationKind := .bitFlip
    declaredSideEffects := 2
    performedSideEffects := 2
    firstBit := 0
    bitCount := 1
    observedIcount := 32
    rrCurrentVcpu := 0
    rrCursorPosition := 16
    rrSwitchQuantum := 16
    manifestDigest := ByteArray.mk (Array.replicate 32 0x03)
    cpuModelDigest := ByteArray.mk (Array.replicate 32 0x04)
    beforeSha256 := (Crucible.Crypto.Sha256.hash before).bytes
    afterSha256 := (Crucible.Crypto.Sha256.hash after).bytes
    executionFingerprintSha256 := ByteArray.mk (Array.replicate 32 0x05)
    before := before
    after := after
    mask := ByteArray.mk #[0x01]
    value := ByteArray.mk #[0x00]
  }
  let e1 := Event.registerDescriptor d
  let e2 := Event.applyTransform 0 7 12 .bitFlip (ByteArray.mk #[0x01]) (ByteArray.mk #[0x00]) 0 16 16
  let e3 := Event.verifyEvidence ev
  let s1 := apply State.init e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  have hvalEv : validateRegisterEvidence ev = .ok () := by
    unfold validateRegisterEvidence
    -- Avoid unfolding `Sha256.hash` in the kernel: digests match syntactically.
    have hbSha : (ev.beforeSha256 != (Crucible.Crypto.Sha256.hash ev.before).bytes) = false :=
      bne_self_eq_false _
    have haSha : (ev.afterSha256 != (Crucible.Crypto.Sha256.hash ev.after).bytes) = false :=
      bne_self_eq_false _
    have harch : (ev.architecture == .x86_64 || ev.architecture == .aarch64) = true := by decide
    have hph : validModelPhaseNat ev.modelPhase.toNat = true := by decide
    have hmd : isNonzeroHash32 ev.manifestDigest = true := by decide
    have hcd : isNonzeroHash32 ev.cpuModelDigest = true := by decide
    have hfd : isNonzeroHash32 ev.executionFingerprintSha256 = true := by decide
    have htr : trailingEvidenceBitsZero ev = true := by decide
    have htx : (applyEvidenceBitTransform ev != ev.after) = false := by decide
    simp only [hbSha, haSha, harch, hph, hmd, hcd, hfd, htr, htx]
    dsimp only [ev, before, after]
    decide
  have h1 : step State.init s1 := ⟨e1, check_sound State.init e1 (by decide), rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 (by decide), rfl⟩
  have h3check : check s2 e3 = .ok () := by
    unfold check
    dsimp only [e3]
    rw [hvalEv]
    decide
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 h3check, rfl⟩
  have hrun : Star step State.init s3 := Star.head h1 (Star.head h2 (Star.single h3))
  exact ⟨s3, hrun, rfl, rfl, by decide, Inv.reach hrun Inv.init⟩

/-! ### Part 6: Weakened-rules counterexample -/

/-- Under weakened rules (`allowMutateReadOnlyBits = true`), `applyTransform` can
flip a bit in `readOnlyMask` (`0x40`), altering a manifest read-only bit from its
baseline — a transition strictly refused under `Rules.strict` and violating `Inv`. -/
theorem mutateReadOnlyBit_violates_manifest :
    ∃ s₁ s₂,
      Star step (State.initWith Rules.withAllowMutateReadOnlyBits) s₁ ∧
      step s₁ s₂ ∧
      let d := sampleFlagsDescriptor
      let before := readRegisterBytes s₁.regFile 0 d
      let after := readRegisterBytes s₂.regFile 0 d
      (byteAt after 0 &&& byteAt d.readOnlyMask 0) ≠
        (byteAt before 0 &&& byteAt d.readOnlyMask 0) ∧
      ¬ Allowed { s₁ with rules := Rules.strict }
          (.applyTransform 0 7 12 .bitFlip (ByteArray.mk #[0x40]) (ByteArray.mk #[0x00]) 0 1 16) ∧
      ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withAllowMutateReadOnlyBits
  let e1 := Event.registerDescriptor sampleFlagsDescriptor
  let e2 := Event.applyTransform 0 7 12 .bitFlip (ByteArray.mk #[0x40]) (ByteArray.mk #[0x00]) 0 1 16
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 (by decide), rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 (by decide), rfl⟩
  refine ⟨s1, s2, Star.single h1, h2, ?_, ?_, ?_⟩
  · decide
  · rintro ⟨d, hfd, _, _, _, _, hwrOr⟩
    have hfind : findDescriptor s1.regFile.archFile.descriptors 7 = some sampleFlagsDescriptor := rfl
    rw [hfind] at hfd
    cases hfd
    rcases hwrOr with hallW | hmw
    · cases hallW
    · revert hmw; decide
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules

end Crucible.Cpu.RegisterFile
