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
import Crucible.Protocol.FaultCommandAbi

/-!
# Architectural Interrupt, Hardware-Error, and Exception Model (`InterruptModel`)

Formal 6-part model of Crucible's guest-visible CPU interrupt delivery pipeline,
hardware-error and exception validation, and bit-exact 192-byte `CRUCEEV1`
delivered-exception evidence codec across both `x86_64` and `aarch64`.

This module contains **zero** GPL QEMU code or private emulator layouts; it
specifies only the permissive Apache-2.0 protocol contracts and host-side model
from:

* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_instruction_evidence/exception.rs`
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_target_manifest/{interrupt,hardware}.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/node_effect.rs`

## Structure

1. **Bit-Exact `CRUCEEV1` (`FaultExceptionEvidenceV1`) Codec**:
   - Exact 192-byte little-endian encoder (`encodeExceptionEvidence`) and
     fail-closed decoder (`decodeExceptionEvidence`) matching `exception.rs`
     byte-for-byte.
   - Enforces magic `"CRUCEEV1"`, version `1`, `modelPhase ∈ {2, 3}` aligned
     with `beforeInstruction`, nonzero `vector` and `entryPc`, nonzero 32-byte
     before/after SHA-256 fingerprints, `deliveredIcount ≥ commandIcount`, zero
     reserved ranges, and exact requested/delivered agreement on `vector`,
     `syndrome`, and `faultAddress`.
2. **Architectural Hardware-Error & Exception Validation**:
   - `NodeExceptionArchitecture`, `NodeExceptionRecord` (`architectureDefault`,
     `x86MachineCheck`, `aarch64Ras`), `NodeException`, and `MemoryEccEvent`.
   - Enforces x86 vector `≤ 255`, AArch64 vector `≤ 0x3ff`, x86 MCE `vector = 18`
     with `status ≠ 0`, and AArch64 RAS `¬(corrected ∧ fatal)`, `esr = syndrome`,
     `far = faultAddress.getD 0`, and `asynchronous → disr.isSome`.
   - Hardware-error manifest compatibility across `FaultHardwareErrorRecordKindV1`,
     `FaultHardwareErrorClassV1`, and `FaultHardwareErrorMechanismV1`.
3. **Interrupt Pipeline (`raise → route → deliver`) for all 13 `FaultInterruptFamilyV1`s**:
   - Covers all 8 `x86_64` families (`x86LocalApicFixed`, `x86Ipi`, `x86IoApic`,
     `x86Pic`, `x86Msi`, `x86MsiX`, `x86Nmi`, `x86Timer`) and all 5 `aarch64`
     families (`armGicSgi`, `armGicPpi`, `armGicSpi`, `armGicLpi`, `armTimer`).
   - `InterruptMutation` (`drop`, `delay`, `duplicate` with `copies ≤ 256`,
     `replace`), `InterruptStormConfig` (bounded positive `periodNanos`,
     `burst`, `count`, nonempty strictly sorted `targetVcpus ≤ 4096`), and
     `TriggerMode` (`edge → consumeEdge`, `level → rependAssertedLevel` while
     line asserted).
4. **6-Part `StepMachine`**: `Rules` (with weakened counterexample flag
   `dropLevelWithoutRepend`), `State`, `Event`, `Refusal`, `Allowed`, `check`,
   `check_sound`, `apply`, `machine`, and `Inv`.
5. **Safety & Liveness Theorems**: `exceptionEvidence_size`,
   `exceptionEvidence_roundtrip`, `exceptionEvidence_rejects_bad_magic`,
   `exceptionEvidence_rejects_early_delivery`, `ras_never_corrected_and_fatal`,
   `x86_mce_requires_vector_18`, `Inv.reach`, `level_drop_repends_asserted`,
   `storm_emitted_bounded`, and `can_reach_irq_delivered_and_exception_injected`.
6. **Weakened-Rules Counterexample**: `dropLevelWithoutRepend_loses_level_irq`.
-/

namespace Crucible.Cpu.InterruptModel

open Crucible
open Crucible.Crypto.Blake3 (byteAt)
open Crucible.Protocol.FaultCommandAbi
  (FaultAbiError FaultCapabilityScope FaultInterruptFamilyV1 FaultInterruptTriggerV1
   FaultInterruptPolarityV1 FaultInterruptDeliveryDropV1
   FaultHardwareErrorRecordKindV1 FaultHardwareErrorClassV1 FaultHardwareErrorMechanismV1
   u16LE u32LE u64LE fixedBytes zeroBytes readU16LE readU32LE readU64LE readFixed allZeroRange
   capabilityScope_wire_roundtrip)

/-! ## Part 1: Bit-exact 192-byte `CRUCEEV1` (`FaultExceptionEvidenceV1`) codec -/

/-- ASCII magic prefix `"CRUCEEV1"` for version-1 delivered-exception evidence. -/
def FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 : ByteArray :=
  ByteArray.mk #[0x43, 0x52, 0x55, 0x43, 0x45, 0x45, 0x56, 0x31]

/-- Wire version number for `FaultExceptionEvidenceV1`. -/
def FAULT_EXCEPTION_EVIDENCE_VERSION_V1 : UInt16 := 1

/-- Exact fixed encoded size of `FaultExceptionEvidenceV1` in bytes. -/
def FAULT_EXCEPTION_EVIDENCE_V1_BYTES : Nat := 192

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
192-byte `FaultExceptionEvidenceV1` (`fault_instruction_evidence/exception.rs`). -/
def exceptionEvidenceFieldOffsets : List (String × Nat × Nat) :=
  [ ("magic", 0, 8),
    ("version", 8, 2),
    ("architecture", 10, 2),
    ("model_phase", 12, 2),
    ("reserved0", 14, 2),
    ("vcpu_index", 16, 4),
    ("requested_vector", 20, 4),
    ("requested_syndrome", 24, 8),
    ("requested_fault_address", 32, 8),
    ("command_icount", 40, 8),
    ("requested_has_address", 48, 1),
    ("before_instruction", 49, 1),
    ("reserved1", 50, 1),
    ("delivered_flag", 51, 1),
    ("reserved2", 52, 4),
    ("delivered_icount", 56, 8),
    ("entry_pc", 64, 8),
    ("delivered_vector", 72, 4),
    ("delivered_has_address", 76, 1),
    ("reserved3", 77, 3),
    ("delivered_syndrome", 80, 8),
    ("delivered_fault_address", 88, 8),
    ("before_sha256", 96, 32),
    ("after_sha256", 128, 32),
    ("reserved4", 160, 32) ]

/-- Encodes a single byte as a 1-byte `ByteArray`. -/
def u8Byte (b : UInt8) : ByteArray :=
  ByteArray.mk #[b]

/-- Encodes a boolean as `0x00` or `0x01`. -/
def boolByte (b : Bool) : ByteArray :=
  u8Byte (if b then 1 else 0)

/-- Decodes a strict canonical boolean byte (`0` or `1`), rejecting any other value. -/
def boolAt (bs : ByteArray) (off : Nat) : Except FaultAbiError Bool :=
  match byteAt bs off with
  | 0 => .ok false
  | 1 => .ok true
  | _ => .error .capabilityInvariant

/-- Complete record proving requested and actual architectural exception entry,
matching `FaultExceptionEvidenceV1` in `fault_instruction_evidence/exception.rs`. -/
structure FaultExceptionEvidenceV1 where
  /-- Architecture that delivered the exception (`x86_64` or `aarch64`). -/
  architecture : FaultCapabilityScope
  /-- Requested model phase (`2` = before instruction, `3` = after instruction). -/
  modelPhase : UInt16
  /-- Target vCPU index. -/
  vcpuIndex : UInt32
  /-- Requested and delivered architecture vector. -/
  vector : UInt32
  /-- Requested and delivered architecture syndrome or error code. -/
  syndrome : UInt64
  /-- Requested and delivered fault address, when present. -/
  faultAddress : Option UInt64 := none
  /-- Whether delivery was requested before (`true`) rather than after (`false`) the instruction. -/
  beforeInstruction : Bool
  /-- Scheduler-translated instruction coordinate at command application. -/
  commandIcount : UInt64
  /-- Scheduler-logical coordinate after architectural handler entry completed. -/
  deliveredIcount : UInt64
  /-- Guest PC of the entered exception handler. -/
  entryPc : UInt64
  /-- Nonzero 32-byte SHA-256 execution fingerprint before injection. -/
  beforeSha256 : ByteArray
  /-- Nonzero 32-byte SHA-256 execution fingerprint after handler entry. -/
  afterSha256 : ByteArray
  deriving BEq, DecidableEq

namespace FaultExceptionEvidenceV1

/-- Returns true when `arch` is a supported CPU exception architecture (`x86_64` or `aarch64`). -/
def isCpuArchitecture : FaultCapabilityScope → Bool
  | .x86_64 | .aarch64 => true
  | _ => false

/-- Validates all semantic invariants matching `FaultExceptionEvidenceV1::validate`. -/
def validate (e : FaultExceptionEvidenceV1) : Except FaultAbiError Unit :=
  if !isCpuArchitecture e.architecture ||
      !(e.modelPhase == 2 || e.modelPhase == 3) ||
      e.beforeInstruction != (e.modelPhase == 2) ||
      e.vector == 0 ||
      e.entryPc == 0 ||
      e.deliveredIcount < e.commandIcount ||
      e.beforeSha256.size != 32 ||
      decide (e.beforeSha256 = zeroBytes 32) ||
      e.afterSha256.size != 32 ||
      decide (e.afterSha256 = zeroBytes 32) then
    .error .capabilityInvariant
  else
    .ok ()

/-- Structural well-formedness predicate for lossless 192-byte codec roundtrip. -/
def WellFormed (e : FaultExceptionEvidenceV1) : Prop :=
  e.validate = .ok () ∧
  e.beforeSha256.size = 32 ∧
  e.afterSha256.size = 32

/-- Executable well-formedness check equivalent to `WellFormed`. -/
def isWellFormed (e : FaultExceptionEvidenceV1) : Bool :=
  (match e.validate with | .ok () => true | .error _ => false) &&
  decide (e.beforeSha256.size = 32) &&
  decide (e.afterSha256.size = 32)

/-- `isWellFormed` is equivalent to `WellFormed`. -/
theorem isWellFormed_eq_true_iff (e : FaultExceptionEvidenceV1) :
    e.isWellFormed = true ↔ e.WellFormed := by
  unfold isWellFormed WellFormed
  cases hv : e.validate with
  | ok u =>
    cases u
    simp [Bool.and_eq_true]
  | error err =>
    simp

end FaultExceptionEvidenceV1

/-- Header chunk `[0..16]` (16 bytes) of `FaultExceptionEvidenceV1`:
magic, version, architecture, model phase, and 2-byte reserved pad. -/
def encodeExceptionHeaderChunk (e : FaultExceptionEvidenceV1) : ByteArray :=
  FAULT_EXCEPTION_EVIDENCE_MAGIC_V1
    ++ u16LE FAULT_EXCEPTION_EVIDENCE_VERSION_V1
    ++ u16LE e.architecture.toU16
    ++ u16LE e.modelPhase
    ++ zeroBytes 2

/-- Request chunk `[16..56]` (40 bytes) of `FaultExceptionEvidenceV1`:
vCPU index, requested vector/syndrome/fault address, command icount, flags, and reserved pad. -/
def encodeExceptionRequestChunk (e : FaultExceptionEvidenceV1) : ByteArray :=
  u32LE e.vcpuIndex
    ++ u32LE e.vector
    ++ u64LE e.syndrome
    ++ u64LE (e.faultAddress.getD 0)
    ++ u64LE e.commandIcount
    ++ boolByte e.faultAddress.isSome
    ++ boolByte e.beforeInstruction
    ++ u8Byte 0
    ++ u8Byte 1
    ++ zeroBytes 4

/-- Delivered chunk `[56..96]` (40 bytes) of `FaultExceptionEvidenceV1`:
delivered icount, handler entry PC, delivered vector/has_address/syndrome/fault address, and pad. -/
def encodeExceptionDeliveredChunk (e : FaultExceptionEvidenceV1) : ByteArray :=
  u64LE e.deliveredIcount
    ++ u64LE e.entryPc
    ++ u32LE e.vector
    ++ boolByte e.faultAddress.isSome
    ++ zeroBytes 3
    ++ u64LE e.syndrome
    ++ u64LE (e.faultAddress.getD 0)

/-- Digest and trailing reserved chunk `[96..192]` (96 bytes) of `FaultExceptionEvidenceV1`. -/
def encodeExceptionDigestChunk (e : FaultExceptionEvidenceV1) : ByteArray :=
  fixedBytes 32 e.beforeSha256
    ++ fixedBytes 32 e.afterSha256
    ++ zeroBytes 32

/-- Encodes `FaultExceptionEvidenceV1` into an exact 192-byte little-endian `CRUCEEV1`
wire frame matching `FaultExceptionEvidenceV1::encode`. -/
def encodeExceptionEvidence (e : FaultExceptionEvidenceV1) : ByteArray :=
  encodeExceptionHeaderChunk e
    ++ encodeExceptionRequestChunk e
    ++ encodeExceptionDeliveredChunk e
    ++ encodeExceptionDigestChunk e

/-- Validates and encodes `FaultExceptionEvidenceV1`, failing closed on invariant violation. -/
def encodeExceptionEvidenceChecked (e : FaultExceptionEvidenceV1) :
    Except FaultAbiError ByteArray := do
  e.validate
  return encodeExceptionEvidence e

/-- Decodes and validates a 192-byte `CRUCEEV1` wire frame matching
`FaultExceptionEvidenceV1::decode`. -/
def decodeExceptionEvidence (bytes : ByteArray) :
    Except FaultAbiError FaultExceptionEvidenceV1 := do
  if bytes.size != FAULT_EXCEPTION_EVIDENCE_V1_BYTES ||
      decide (readFixed bytes 0 8 ≠ FAULT_EXCEPTION_EVIDENCE_MAGIC_V1) ||
      readU16LE bytes 8 != FAULT_EXCEPTION_EVIDENCE_VERSION_V1 ||
      !allZeroRange bytes 14 2 ||
      byteAt bytes 50 != 0 ||
      byteAt bytes 51 != 1 ||
      !allZeroRange bytes 52 4 ||
      !allZeroRange bytes 77 3 ||
      !allZeroRange bytes 160 32 then
    throw .capabilityInvariant
  let hasAddress ← boolAt bytes 48
  let deliveredHasAddress ← boolAt bytes 76
  let reqVector := readU32LE bytes 20
  let reqSyndrome := readU64LE bytes 24
  let rawAddress := readU64LE bytes 32
  if deliveredHasAddress != hasAddress ||
      readU32LE bytes 72 != reqVector ||
      readU64LE bytes 80 != reqSyndrome ||
      readU64LE bytes 88 != rawAddress then
    throw .capabilityInvariant
  if !hasAddress && rawAddress != 0 then
    throw .capabilityInvariant
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let beforeInstruction ← boolAt bytes 49
  let value : FaultExceptionEvidenceV1 := {
    architecture := architecture
    modelPhase := readU16LE bytes 12
    vcpuIndex := readU32LE bytes 16
    vector := reqVector
    syndrome := reqSyndrome
    faultAddress := if hasAddress then some rawAddress else none
    beforeInstruction := beforeInstruction
    commandIcount := readU64LE bytes 40
    deliveredIcount := readU64LE bytes 56
    entryPc := readU64LE bytes 64
    beforeSha256 := readFixed bytes 96 32
    afterSha256 := readFixed bytes 128 32
  }
  value.validate
  return value

/-! ### Private byte-codec proof helpers (pure standard axioms) -/

private theorem magic_size : FAULT_EXCEPTION_EVIDENCE_MAGIC_V1.size = 8 := rfl
private theorem u8Byte_size (b : UInt8) : (u8Byte b).size = 1 := rfl
private theorem boolByte_size (b : Bool) : (boolByte b).size = 1 := rfl
private theorem u16LE_size (v : UInt16) : (u16LE v).size = 2 := rfl
private theorem u32LE_size (v : UInt32) : (u32LE v).size = 4 := rfl
private theorem u64LE_size (v : UInt64) : (u64LE v).size = 8 := rfl

private theorem fixedBytes_size (n : Nat) (bs : ByteArray) :
    (fixedBytes n bs).size = n := by
  simp [fixedBytes, ByteArray.size]

private theorem zeroBytes_size (n : Nat) : (zeroBytes n).size = n := by
  simp [zeroBytes, ByteArray.size]

private theorem byteAt_append_left (a b : ByteArray) (i : Nat) (h : i < a.size) :
    byteAt (a ++ b) i = byteAt a i := by
  have h1 : i < (a ++ b).size := by rw [ByteArray.size_append]; omega
  unfold byteAt
  simp only [h, h1, ↓reduceDIte]
  exact ByteArray.getElem_append_left h

private theorem byteAt_append_right (a b : ByteArray) (i : Nat) (h : a.size ≤ i) :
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
  · intro i hi1 _
    have hi : i < n := by simpa [readFixed] using hi1
    have hmidLt : i < mid.size := by rw [hmid]; exact hi
    simp only [readFixed, Array.getElem_ofFn]
    rw [← hoff, byteAt_chunk pre mid post i hmidLt]
    unfold byteAt
    simp only [hmidLt, ↓reduceDIte]
    rfl

private theorem byteAt_u8Byte_chunk (pre post : ByteArray) (b : UInt8) (off : Nat)
    (hoff : pre.size = off) :
    byteAt (pre ++ u8Byte b ++ post) off = b := by
  have h : byteAt (pre ++ u8Byte b ++ post) off = byteAt (u8Byte b) 0 := by
    simpa [hoff] using byteAt_chunk pre (u8Byte b) post 0 (by rw [u8Byte_size]; omega)
  rw [h]
  rfl

private theorem boolAt_boolByte_chunk (pre post : ByteArray) (b : Bool) (off : Nat)
    (hoff : pre.size = off) :
    boolAt (pre ++ boolByte b ++ post) off = .ok b := by
  unfold boolAt boolByte
  rw [byteAt_u8Byte_chunk pre post (if b then 1 else 0) off hoff]
  cases b <;> rfl

private theorem allZeroRange_chunk (pre post : ByteArray) (off n : Nat)
    (hoff : pre.size = off) :
    allZeroRange (pre ++ zeroBytes n ++ post) off n = true := by
  unfold allZeroRange
  rw [List.all_eq_true]
  intro i hi
  rw [List.mem_range] at hi
  rw [← hoff, byteAt_chunk pre (zeroBytes n) post i (by rw [zeroBytes_size]; exact hi)]
  unfold zeroBytes byteAt
  have hsz : (ByteArray.mk (Array.replicate n (0 : UInt8))).size = n := by simp [ByteArray.size]
  have hlt : i < (ByteArray.mk (Array.replicate n (0 : UInt8))).size := by rw [hsz]; exact hi
  simp only [hlt, ↓reduceDIte]
  change (Array.replicate n (0 : UInt8))[i]'_ == 0
  simp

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
  have modSh : ∀ (x sh : Nat), x < 2 ^ 8 → sh ≤ 24 → (x <<< sh) % 2 ^ 32 = x <<< sh := by
    intro x sh hx hsh
    rw [Nat.shiftLeft_eq]
    have hle : 2 ^ sh ≤ 2 ^ 24 := Nat.pow_le_pow_right (by decide) hsh
    have hlt : x * 2 ^ sh < 2 ^ 32 := by
      calc x * 2 ^ sh < 2 ^ 8 * 2 ^ sh := Nat.mul_lt_mul_of_pos_right hx (Nat.two_pow_pos sh)
        _ ≤ 2 ^ 8 * 2 ^ 24 := Nat.mul_le_mul_left _ hle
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
  have modSh : ∀ (x sh : Nat), x < 2 ^ 8 → sh ≤ 56 → (x <<< sh) % 2 ^ 64 = x <<< sh := by
    intro x sh hx hsh
    rw [Nat.shiftLeft_eq]
    have hle : 2 ^ sh ≤ 2 ^ 56 := Nat.pow_le_pow_right (by decide) hsh
    have hlt : x * 2 ^ sh < 2 ^ 64 := by
      calc x * 2 ^ sh < 2 ^ 8 * 2 ^ sh := Nat.mul_lt_mul_of_pos_right hx (Nat.two_pow_pos sh)
        _ ≤ 2 ^ 8 * 2 ^ 56 := Nat.mul_le_mul_left _ hle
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
  · intro i hi1 _
    have hi : i < n := by simpa [fixedBytes] using hi1
    have hlt : i < bs.size := by rw [h]; exact hi
    simp only [fixedBytes, Array.getElem_ofFn]
    unfold byteAt
    simp only [hlt, ↓reduceDIte]
    rfl

/-! ### `CRUCEEV1` codec size, roundtrip, and fail-closed theorems -/

private theorem headerChunk_size (e : FaultExceptionEvidenceV1) :
    (encodeExceptionHeaderChunk e).size = 16 := by
  simp only [encodeExceptionHeaderChunk, ByteArray.size_append,
             magic_size, u16LE_size, zeroBytes_size]

private theorem requestChunk_size (e : FaultExceptionEvidenceV1) :
    (encodeExceptionRequestChunk e).size = 40 := by
  simp only [encodeExceptionRequestChunk, ByteArray.size_append,
             u32LE_size, u64LE_size, boolByte_size, u8Byte_size, zeroBytes_size]

private theorem deliveredChunk_size (e : FaultExceptionEvidenceV1) :
    (encodeExceptionDeliveredChunk e).size = 40 := by
  simp only [encodeExceptionDeliveredChunk, ByteArray.size_append,
             u64LE_size, u32LE_size, boolByte_size, zeroBytes_size]

private theorem digestChunk_size (e : FaultExceptionEvidenceV1) :
    (encodeExceptionDigestChunk e).size = 96 := by
  simp only [encodeExceptionDigestChunk, ByteArray.size_append,
             fixedBytes_size, zeroBytes_size]

/-- The encoded `CRUCEEV1` magic bytes equal `"CRUCEEV1".toUTF8`. -/
theorem exceptionEvidence_magic_utf8 :
    FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 = "CRUCEEV1".toUTF8 := by
  decide

/-- `encodeExceptionEvidence` always produces an exact 192-byte record. -/
theorem exceptionEvidence_size (e : FaultExceptionEvidenceV1) :
    (encodeExceptionEvidence e).size = 192 := by
  simp only [encodeExceptionEvidence, ByteArray.size_append,
             headerChunk_size, requestChunk_size, deliveredChunk_size, digestChunk_size]

private theorem decode_encode_reduces (e : FaultExceptionEvidenceV1) :
    decodeExceptionEvidence (encodeExceptionEvidence e) =
      (do
        let value : FaultExceptionEvidenceV1 := {
          architecture := e.architecture
          modelPhase := e.modelPhase
          vcpuIndex := e.vcpuIndex
          vector := e.vector
          syndrome := e.syndrome
          faultAddress := e.faultAddress
          beforeInstruction := e.beforeInstruction
          commandIcount := e.commandIcount
          deliveredIcount := e.deliveredIcount
          entryPc := e.entryPc
          beforeSha256 := fixedBytes 32 e.beforeSha256
          afterSha256 := fixedBytes 32 e.afterSha256
        }
        value.validate
        return value) := by
  let H := encodeExceptionHeaderChunk e
  let R := encodeExceptionRequestChunk e
  let D := encodeExceptionDeliveredChunk e
  let G := encodeExceptionDigestChunk e
  have hH : H.size = 16 := headerChunk_size e
  have hR : R.size = 40 := requestChunk_size e
  have hD : D.size = 40 := deliveredChunk_size e
  have hsz : (encodeExceptionEvidence e).size = FAULT_EXCEPTION_EVIDENCE_V1_BYTES :=
    exceptionEvidence_size e
  -- Header chunk [0..16]
  have f0 : readFixed (encodeExceptionEvidence e) 0 8 = FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 := by
    have he : encodeExceptionEvidence e = ByteArray.empty ++ FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 ++
        (u16LE FAULT_EXCEPTION_EVIDENCE_VERSION_V1 ++ u16LE e.architecture.toU16 ++
         u16LE e.modelPhase ++ zeroBytes 2 ++ R ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionHeaderChunk, R, D, G,
                 ByteArray.empty_append, ByteArray.append_assoc]
    rw [he]; exact readFixed_chunk _ _ _ 0 8 rfl magic_size
  have f8 : readU16LE (encodeExceptionEvidence e) 8 = FAULT_EXCEPTION_EVIDENCE_VERSION_V1 := by
    have he : encodeExceptionEvidence e = FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 ++
        u16LE FAULT_EXCEPTION_EVIDENCE_VERSION_V1 ++
        (u16LE e.architecture.toU16 ++ u16LE e.modelPhase ++ zeroBytes 2 ++ R ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionHeaderChunk, R, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 8 magic_size
  have f10 : readU16LE (encodeExceptionEvidence e) 10 = e.architecture.toU16 := by
    have he : encodeExceptionEvidence e =
        (FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 ++ u16LE FAULT_EXCEPTION_EVIDENCE_VERSION_V1) ++
        u16LE e.architecture.toU16 ++
        (u16LE e.modelPhase ++ zeroBytes 2 ++ R ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionHeaderChunk, R, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 10
      (by simp only [ByteArray.size_append, magic_size, u16LE_size])
  have f12 : readU16LE (encodeExceptionEvidence e) 12 = e.modelPhase := by
    have he : encodeExceptionEvidence e =
        (FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 ++ u16LE FAULT_EXCEPTION_EVIDENCE_VERSION_V1 ++
         u16LE e.architecture.toU16) ++
        u16LE e.modelPhase ++
        (zeroBytes 2 ++ R ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionHeaderChunk, R, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 12
      (by simp only [ByteArray.size_append, magic_size, u16LE_size])
  have f14 : allZeroRange (encodeExceptionEvidence e) 14 2 = true := by
    have he : encodeExceptionEvidence e =
        (FAULT_EXCEPTION_EVIDENCE_MAGIC_V1 ++ u16LE FAULT_EXCEPTION_EVIDENCE_VERSION_V1 ++
         u16LE e.architecture.toU16 ++ u16LE e.modelPhase) ++
        zeroBytes 2 ++ (R ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionHeaderChunk, R, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact allZeroRange_chunk _ _ 14 2
      (by simp only [ByteArray.size_append, magic_size, u16LE_size])
  -- Request chunk [16..56]
  have f16 : readU32LE (encodeExceptionEvidence e) 16 = e.vcpuIndex := by
    have he : encodeExceptionEvidence e = H ++ u32LE e.vcpuIndex ++
        (u32LE e.vector ++ u64LE e.syndrome ++ u64LE (e.faultAddress.getD 0) ++
         u64LE e.commandIcount ++ boolByte e.faultAddress.isSome ++
         boolByte e.beforeInstruction ++ u8Byte 0 ++ u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 16 hH
  have f20 : readU32LE (encodeExceptionEvidence e) 20 = e.vector := by
    have he : encodeExceptionEvidence e = (H ++ u32LE e.vcpuIndex) ++ u32LE e.vector ++
        (u64LE e.syndrome ++ u64LE (e.faultAddress.getD 0) ++
         u64LE e.commandIcount ++ boolByte e.faultAddress.isSome ++
         boolByte e.beforeInstruction ++ u8Byte 0 ++ u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 20 (by simp only [ByteArray.size_append, hH, u32LE_size])
  have f24 : readU64LE (encodeExceptionEvidence e) 24 = e.syndrome := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector) ++ u64LE e.syndrome ++
        (u64LE (e.faultAddress.getD 0) ++ u64LE e.commandIcount ++
         boolByte e.faultAddress.isSome ++ boolByte e.beforeInstruction ++
         u8Byte 0 ++ u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 24 (by simp only [ByteArray.size_append, hH, u32LE_size])
  have f32 : readU64LE (encodeExceptionEvidence e) 32 = e.faultAddress.getD 0 := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector ++ u64LE e.syndrome) ++
        u64LE (e.faultAddress.getD 0) ++
        (u64LE e.commandIcount ++ boolByte e.faultAddress.isSome ++
         boolByte e.beforeInstruction ++ u8Byte 0 ++ u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 32
      (by simp only [ByteArray.size_append, hH, u32LE_size, u64LE_size])
  have f40 : readU64LE (encodeExceptionEvidence e) 40 = e.commandIcount := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector ++ u64LE e.syndrome ++
         u64LE (e.faultAddress.getD 0)) ++ u64LE e.commandIcount ++
        (boolByte e.faultAddress.isSome ++ boolByte e.beforeInstruction ++
         u8Byte 0 ++ u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 40
      (by simp only [ByteArray.size_append, hH, u32LE_size, u64LE_size])
  have f48 : boolAt (encodeExceptionEvidence e) 48 = .ok e.faultAddress.isSome := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector ++ u64LE e.syndrome ++
         u64LE (e.faultAddress.getD 0) ++ u64LE e.commandIcount) ++
        boolByte e.faultAddress.isSome ++
        (boolByte e.beforeInstruction ++ u8Byte 0 ++ u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact boolAt_boolByte_chunk _ _ e.faultAddress.isSome 48
      (by simp only [ByteArray.size_append, hH, u32LE_size, u64LE_size])
  have f49 : boolAt (encodeExceptionEvidence e) 49 = .ok e.beforeInstruction := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector ++ u64LE e.syndrome ++
         u64LE (e.faultAddress.getD 0) ++ u64LE e.commandIcount ++
         boolByte e.faultAddress.isSome) ++
        boolByte e.beforeInstruction ++
        (u8Byte 0 ++ u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact boolAt_boolByte_chunk _ _ e.beforeInstruction 49
      (by simp only [ByteArray.size_append, hH, u32LE_size, u64LE_size, boolByte_size])
  have f50 : byteAt (encodeExceptionEvidence e) 50 = 0 := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector ++ u64LE e.syndrome ++
         u64LE (e.faultAddress.getD 0) ++ u64LE e.commandIcount ++
         boolByte e.faultAddress.isSome ++ boolByte e.beforeInstruction) ++
        u8Byte 0 ++ (u8Byte 1 ++ zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact byteAt_u8Byte_chunk _ _ 0 50
      (by simp only [ByteArray.size_append, hH, u32LE_size, u64LE_size, boolByte_size])
  have f51 : byteAt (encodeExceptionEvidence e) 51 = 1 := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector ++ u64LE e.syndrome ++
         u64LE (e.faultAddress.getD 0) ++ u64LE e.commandIcount ++
         boolByte e.faultAddress.isSome ++ boolByte e.beforeInstruction ++ u8Byte 0) ++
        u8Byte 1 ++ (zeroBytes 4 ++ D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact byteAt_u8Byte_chunk _ _ 1 51
      (by simp only [ByteArray.size_append, hH, u32LE_size, u64LE_size, boolByte_size, u8Byte_size])
  have f52 : allZeroRange (encodeExceptionEvidence e) 52 4 = true := by
    have he : encodeExceptionEvidence e =
        (H ++ u32LE e.vcpuIndex ++ u32LE e.vector ++ u64LE e.syndrome ++
         u64LE (e.faultAddress.getD 0) ++ u64LE e.commandIcount ++
         boolByte e.faultAddress.isSome ++ boolByte e.beforeInstruction ++ u8Byte 0 ++ u8Byte 1) ++
        zeroBytes 4 ++ (D ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionRequestChunk, H, D, G,
                 ByteArray.append_assoc]
    rw [he]; exact allZeroRange_chunk _ _ 52 4
      (by simp only [ByteArray.size_append, hH, u32LE_size, u64LE_size, boolByte_size, u8Byte_size])
  -- Delivered chunk [56..96]
  have f56 : readU64LE (encodeExceptionEvidence e) 56 = e.deliveredIcount := by
    have he : encodeExceptionEvidence e = (H ++ R) ++ u64LE e.deliveredIcount ++
        (u64LE e.entryPc ++ u32LE e.vector ++ boolByte e.faultAddress.isSome ++
         zeroBytes 3 ++ u64LE e.syndrome ++ u64LE (e.faultAddress.getD 0) ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionDeliveredChunk, H, R, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 56 (by simp only [ByteArray.size_append, hH, hR])
  have f64 : readU64LE (encodeExceptionEvidence e) 64 = e.entryPc := by
    have he : encodeExceptionEvidence e = (H ++ R ++ u64LE e.deliveredIcount) ++ u64LE e.entryPc ++
        (u32LE e.vector ++ boolByte e.faultAddress.isSome ++
         zeroBytes 3 ++ u64LE e.syndrome ++ u64LE (e.faultAddress.getD 0) ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionDeliveredChunk, H, R, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 64
      (by simp only [ByteArray.size_append, hH, hR, u64LE_size])
  have f72 : readU32LE (encodeExceptionEvidence e) 72 = e.vector := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ u64LE e.deliveredIcount ++ u64LE e.entryPc) ++ u32LE e.vector ++
        (boolByte e.faultAddress.isSome ++ zeroBytes 3 ++ u64LE e.syndrome ++
         u64LE (e.faultAddress.getD 0) ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionDeliveredChunk, H, R, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 72
      (by simp only [ByteArray.size_append, hH, hR, u64LE_size])
  have f76 : boolAt (encodeExceptionEvidence e) 76 = .ok e.faultAddress.isSome := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ u64LE e.deliveredIcount ++ u64LE e.entryPc ++ u32LE e.vector) ++
        boolByte e.faultAddress.isSome ++
        (zeroBytes 3 ++ u64LE e.syndrome ++ u64LE (e.faultAddress.getD 0) ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionDeliveredChunk, H, R, G,
                 ByteArray.append_assoc]
    rw [he]; exact boolAt_boolByte_chunk _ _ e.faultAddress.isSome 76
      (by simp only [ByteArray.size_append, hH, hR, u64LE_size, u32LE_size])
  have f77 : allZeroRange (encodeExceptionEvidence e) 77 3 = true := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ u64LE e.deliveredIcount ++ u64LE e.entryPc ++ u32LE e.vector ++
         boolByte e.faultAddress.isSome) ++
        zeroBytes 3 ++ (u64LE e.syndrome ++ u64LE (e.faultAddress.getD 0) ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionDeliveredChunk, H, R, G,
                 ByteArray.append_assoc]
    rw [he]; exact allZeroRange_chunk _ _ 77 3
      (by simp only [ByteArray.size_append, hH, hR, u64LE_size, u32LE_size, boolByte_size])
  have f80 : readU64LE (encodeExceptionEvidence e) 80 = e.syndrome := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ u64LE e.deliveredIcount ++ u64LE e.entryPc ++ u32LE e.vector ++
         boolByte e.faultAddress.isSome ++ zeroBytes 3) ++
        u64LE e.syndrome ++ (u64LE (e.faultAddress.getD 0) ++ G) := by
      simp only [encodeExceptionEvidence, encodeExceptionDeliveredChunk, H, R, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 80
      (by simp only [ByteArray.size_append, hH, hR, u64LE_size, u32LE_size,
                     boolByte_size, zeroBytes_size])
  have f88 : readU64LE (encodeExceptionEvidence e) 88 = e.faultAddress.getD 0 := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ u64LE e.deliveredIcount ++ u64LE e.entryPc ++ u32LE e.vector ++
         boolByte e.faultAddress.isSome ++ zeroBytes 3 ++ u64LE e.syndrome) ++
        u64LE (e.faultAddress.getD 0) ++ G := by
      simp only [encodeExceptionEvidence, encodeExceptionDeliveredChunk, H, R, G,
                 ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 88
      (by simp only [ByteArray.size_append, hH, hR, u64LE_size, u32LE_size,
                     boolByte_size, zeroBytes_size])
  -- Digest chunk [96..192]
  have f96 : readFixed (encodeExceptionEvidence e) 96 32 = fixedBytes 32 e.beforeSha256 := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ D) ++ fixedBytes 32 e.beforeSha256 ++
        (fixedBytes 32 e.afterSha256 ++ zeroBytes 32) := by
      simp only [encodeExceptionEvidence, encodeExceptionDigestChunk, H, R, D,
                 ByteArray.append_assoc]
    rw [he]; exact readFixed_chunk _ _ _ 96 32
      (by simp only [ByteArray.size_append, hH, hR, hD])
      (fixedBytes_size 32 e.beforeSha256)
  have f128 : readFixed (encodeExceptionEvidence e) 128 32 = fixedBytes 32 e.afterSha256 := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ D ++ fixedBytes 32 e.beforeSha256) ++ fixedBytes 32 e.afterSha256 ++
        zeroBytes 32 := by
      simp only [encodeExceptionEvidence, encodeExceptionDigestChunk, H, R, D,
                 ByteArray.append_assoc]
    rw [he]; exact readFixed_chunk _ _ _ 128 32
      (by simp only [ByteArray.size_append, hH, hR, hD, fixedBytes_size])
      (fixedBytes_size 32 e.afterSha256)
  have f160 : allZeroRange (encodeExceptionEvidence e) 160 32 = true := by
    have he : encodeExceptionEvidence e =
        (H ++ R ++ D ++ fixedBytes 32 e.beforeSha256 ++ fixedBytes 32 e.afterSha256) ++
        zeroBytes 32 ++ ByteArray.empty := by
      simp only [encodeExceptionEvidence, encodeExceptionDigestChunk, H, R, D,
                 ByteArray.append_empty, ByteArray.append_assoc]
    rw [he]; exact allZeroRange_chunk _ _ 160 32
      (by simp only [ByteArray.size_append, hH, hR, hD, fixedBytes_size])
  have haddrZero : (!e.faultAddress.isSome && e.faultAddress.getD 0 != 0) = false := by
    cases e.faultAddress <;> simp
  have haddrEq : (if e.faultAddress.isSome then some (e.faultAddress.getD 0) else none) =
      e.faultAddress := by
    cases e.faultAddress <;> rfl
  unfold decodeExceptionEvidence
  simp only [hsz, f0, f8, f10, f12, f14, f16, f20, f24, f32, f40, f48, f49, f50, f51, f52,
    f56, f64, f72, f76, f77, f80, f88, f96, f128, f160,
    haddrZero, haddrEq, capabilityScope_wire_roundtrip,
    ne_eq, not_true_eq_false, decide_false,
    bne_self_eq_false, Bool.or_false, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure]

/-- Lossless 192-byte `CRUCEEV1` encode/decode roundtrip for every well-formed evidence record. -/
theorem exceptionEvidence_roundtrip (e : FaultExceptionEvidenceV1) (hwf : e.WellFormed) :
    decodeExceptionEvidence (encodeExceptionEvidence e) = .ok e := by
  rcases hwf with ⟨hval, hb, ha⟩
  rw [decode_encode_reduces e, fixedBytes_eq_self 32 e.beforeSha256 hb,
      fixedBytes_eq_self 32 e.afterSha256 ha]
  simp only [bind, Except.bind, pure, Except.pure, hval]

/-- Any wire buffer whose leading 8-byte magic differs from `"CRUCEEV1"` fails closed. -/
theorem exceptionEvidence_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_EXCEPTION_EVIDENCE_MAGIC_V1) :
    decodeExceptionEvidence bytes = .error .capabilityInvariant := by
  unfold decodeExceptionEvidence
  have hdec : decide (readFixed bytes 0 8 ≠ FAULT_EXCEPTION_EVIDENCE_MAGIC_V1) = true :=
    decide_eq_true hbad
  simp [hdec, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- Any evidence record with `deliveredIcount < commandIcount` fails closed in both
validation and 192-byte decoding. -/
theorem exceptionEvidence_rejects_early_delivery (e : FaultExceptionEvidenceV1)
    (hearly : e.deliveredIcount < e.commandIcount) :
    e.validate = .error .capabilityInvariant ∧
    decodeExceptionEvidence (encodeExceptionEvidence e) = .error .capabilityInvariant := by
  have hdec : decide (e.deliveredIcount < e.commandIcount) = true := decide_eq_true hearly
  constructor
  · unfold FaultExceptionEvidenceV1.validate
    simp [hdec]
  · rw [decode_encode_reduces e]
    have hv : FaultExceptionEvidenceV1.validate
        { architecture := e.architecture
          modelPhase := e.modelPhase
          vcpuIndex := e.vcpuIndex
          vector := e.vector
          syndrome := e.syndrome
          faultAddress := e.faultAddress
          beforeInstruction := e.beforeInstruction
          commandIcount := e.commandIcount
          deliveredIcount := e.deliveredIcount
          entryPc := e.entryPc
          beforeSha256 := fixedBytes 32 e.beforeSha256
          afterSha256 := fixedBytes 32 e.afterSha256 } = .error .capabilityInvariant := by
      unfold FaultExceptionEvidenceV1.validate
      simp [hdec]
    simp only [bind, Except.bind, hv]

/-! ## Part 2: Architectural hardware-error and exception validation -/

/-- Architecture family for an injected CPU exception (`node_effect.rs`). -/
inductive NodeExceptionArchitecture where
  | x86_64
  | aarch64
  deriving BEq, DecidableEq, Repr

namespace NodeExceptionArchitecture

/-- Maps a `NodeExceptionArchitecture` to its wire `FaultCapabilityScope`. -/
def toScope : NodeExceptionArchitecture → FaultCapabilityScope
  | .x86_64 => .x86_64
  | .aarch64 => .aarch64

/-- Maximum legal exception vector for the architecture (`255` on x86_64, `0x3ff` on aarch64). -/
def maxVector : NodeExceptionArchitecture → Nat
  | .x86_64 => 255
  | .aarch64 => 0x3ff

end NodeExceptionArchitecture

/-- Architecture-specific hardware-error record accompanying a `NodeException`. -/
inductive NodeExceptionRecord where
  /-- Ordinary architectural exception entry without a hardware-error record. -/
  | architectureDefault
  /-- Complete x86 machine-check bank and global status (`IA32_MCi_*`, `IA32_MCG_STATUS`). -/
  | x86MachineCheck
      (bank : Nat)
      (status globalStatus addr misc : UInt64)
      (corrected : Bool)
  /-- Complete AArch64 RAS syndrome and delivery state (`ESR_ELx`, `FAR_ELx`, `DISR_EL1`). -/
  | aarch64Ras
      (esr far : UInt64)
      (disr : Option UInt64)
      (asynchronous corrected fatal : Bool)
  deriving BEq, DecidableEq, Repr

/-- Exact architectural CPU exception injected before or after an instruction. -/
structure NodeException where
  /-- Architecture validating the vector and record fields. -/
  architecture : NodeExceptionArchitecture
  /-- Architecture vector or exception class number. -/
  vector : Nat
  /-- Architecture syndrome or error code. -/
  syndrome : UInt64 := 0
  /-- Optional guest fault address. -/
  faultAddress : Option UInt64 := none
  /-- Injects before the selected instruction when true, after it otherwise. -/
  beforeInstruction : Bool := true
  /-- Whether ordinary architectural masking may defer delivery. -/
  maskable : Bool := false
  /-- Hardware-error record state, or ordinary architectural entry. -/
  record : NodeExceptionRecord := .architectureDefault
  deriving BEq, DecidableEq, Repr

namespace NodeException

/-- Propositional validation contract matching `node_effect.rs::exception_valid`. -/
def valid (ex : NodeException) : Prop :=
  (match ex.architecture with
   | .x86_64 => ex.vector ≤ 255
   | .aarch64 => ex.vector ≤ 0x3ff) ∧
  (match ex.architecture, ex.record with
   | _, .architectureDefault => True
   | .x86_64, .x86MachineCheck _ status _ _ _ _ =>
     ex.vector = 18 ∧ status ≠ 0
   | .aarch64, .aarch64Ras esr far disr asynchronous corrected fatal =>
     ¬ (corrected = true ∧ fatal = true) ∧
     esr = ex.syndrome ∧
     far = ex.faultAddress.getD 0 ∧
     (asynchronous = true → disr.isSome = true)
   | _, _ => False)

/-- Executable validation check equivalent to `NodeException.valid`. -/
def isValid (ex : NodeException) : Bool :=
  let vectorOk :=
    match ex.architecture with
    | .x86_64 => decide (ex.vector ≤ 255)
    | .aarch64 => decide (ex.vector ≤ 0x3ff)
  let recordOk :=
    match ex.architecture, ex.record with
    | _, .architectureDefault => true
    | .x86_64, .x86MachineCheck _ status _ _ _ _ =>
      decide (ex.vector = 18) && decide (status ≠ 0)
    | .aarch64, .aarch64Ras esr far disr asynchronous corrected fatal =>
      !(corrected && fatal) &&
      decide (esr = ex.syndrome) &&
      decide (far = ex.faultAddress.getD 0) &&
      (!asynchronous || disr.isSome)
    | _, _ => false
  vectorOk && recordOk

/-- `isValid` is equivalent to `valid`. -/
theorem isValid_eq_true_iff (ex : NodeException) : ex.isValid = true ↔ ex.valid := by
  unfold isValid valid
  cases ex.architecture <;> cases ex.record with
  | architectureDefault => simp
  | x86MachineCheck bank status gstatus addr misc corr =>
    simp [Bool.and_eq_true]
  | aarch64Ras esr far disr async corr fat =>
    cases async <;> cases corr <;> cases fat <;> simp [Bool.and_eq_true, and_assoc]

end NodeException

/-- A validated AArch64 RAS exception record is never simultaneously corrected and fatal. -/
theorem ras_never_corrected_and_fatal (ex : NodeException)
    (esr far : UInt64) (disr : Option UInt64) (asynchronous corrected fatal : Bool)
    (hrec : ex.record = .aarch64Ras esr far disr asynchronous corrected fatal)
    (hval : ex.valid) :
    ¬ (corrected = true ∧ fatal = true) := by
  unfold NodeException.valid at hval
  rw [hrec] at hval
  cases ha : ex.architecture with
  | x86_64 =>
    rw [ha] at hval
    exact False.elim hval.2
  | aarch64 =>
    rw [ha] at hval
    exact hval.2.1

/-- A validated x86 machine-check exception must target architectural vector `18` (`#MC`)
on `x86_64` with nonzero `IA32_MCi_STATUS`. -/
theorem x86_mce_requires_vector_18 (ex : NodeException)
    (bank : Nat) (status globalStatus addr misc : UInt64) (corrected : Bool)
    (hrec : ex.record = .x86MachineCheck bank status globalStatus addr misc corrected)
    (hval : ex.valid) :
    ex.architecture = .x86_64 ∧ ex.vector = 18 ∧ status ≠ 0 := by
  unfold NodeException.valid at hval
  rw [hrec] at hval
  cases ha : ex.architecture with
  | aarch64 =>
    rw [ha] at hval
    exact False.elim hval.2
  | x86_64 =>
    rw [ha] at hval
    exact ⟨rfl, hval.2.1, hval.2.2⟩

/-- Memory ECC result class (`node_effect.rs::MemoryEccKind`). -/
inductive MemoryEccKind where
  | corrected
  | uncorrectable
  deriving BEq, DecidableEq, Repr

/-- Guest-visible reporting mechanism for one ECC event (`node_effect.rs::MemoryEccVisibility`). -/
inductive MemoryEccVisibility where
  | telemetryOnly
  | correctedInterrupt (vector : Nat)
  | exception (ex : NodeException)
  deriving BEq, DecidableEq, Repr

/-- Complete memory ECC fault event (`node_effect.rs::MemoryEccEvent`). -/
structure MemoryEccEvent where
  targetVcpu : Nat
  kind : MemoryEccKind
  address : UInt64
  syndrome : UInt64
  bank : String
  channel : String
  rank : String
  visibility : MemoryEccVisibility
  deriving BEq, DecidableEq, Repr

namespace MemoryEccEvent

/-- Validates a `MemoryEccEvent`, ensuring non-empty hardware location identifiers
and valid embedded exception contracts. -/
def valid (ev : MemoryEccEvent) : Prop :=
  ev.bank ≠ "" ∧
  ev.channel ≠ "" ∧
  ev.rank ≠ "" ∧
  match ev.kind, ev.visibility with
  | .corrected, .telemetryOnly => True
  | .corrected, .correctedInterrupt _ => True
  | .corrected, .exception ex => ex.valid
  | .uncorrectable, .exception ex => ex.valid
  | .uncorrectable, _ => False

end MemoryEccEvent

/-- Architectural compatibility check between `(architecture, recordKind, errorClass, mechanism)`
matching `fault_target_manifest/hardware.rs` lines 167-202. -/
def hardwareErrorRowCompatible
    (arch : NodeExceptionArchitecture)
    (recordKind : FaultHardwareErrorRecordKindV1)
    (errClass : FaultHardwareErrorClassV1)
    (mechanism : FaultHardwareErrorMechanismV1) : Bool :=
  let mechanismMatches :=
    match mechanism, arch with
    | .x86Mca, .x86_64 => true
    | .acpiGhes, .aarch64 | .aarch64Ras, .aarch64 => true
    | _, _ => false
  let recordMatches :=
    match recordKind, arch, mechanism with
    | .x86MachineCheck, .x86_64, .x86Mca => true
    | .aarch64Ras, .aarch64, .aarch64Ras => true
    | .memoryEcc, _, .x86Mca | .memoryEcc, _, .acpiGhes => true
    | _, _, _ => false
  let classMatches :=
    match mechanism, errClass with
    | .x86Mca, .corrected | .x86Mca, .recoverable | .x86Mca, .fatal => true
    | .acpiGhes, .corrected | .acpiGhes, .recoverable => true
    | .aarch64Ras, .synchronous | .aarch64Ras, .asynchronous | .aarch64Ras, .fatal => true
    | _, _ => false
  mechanismMatches && recordMatches && classMatches

/-! ## Part 3: Interrupt pipeline (`raise → route → deliver`) for all 13 families -/

/-- Maximum additional copies permitted in a `duplicate` interrupt disposition. -/
def MAX_DUPLICATE_COPIES : Nat := 256

/-- Maximum number of unique sorted target vCPUs in a route or storm. -/
def MAX_TARGET_VCPUS : Nat := 4096

/-- Interrupt electrical trigger mode (`edge` vs `level`), alias of wire `FaultInterruptTriggerV1`. -/
abbrev TriggerMode := FaultInterruptTriggerV1

/-- Canonical controller drop transition dictated by electrical trigger mode
(`fault_target_manifest/interrupt.rs`). -/
def dropTransitionFor : TriggerMode → FaultInterruptDeliveryDropV1
  | .edge => .consumeEdge
  | .level => .rependAssertedLevel

/-- Returns true for interrupt families that are architecturally fixed edge-triggered
(`fault_target_manifest.rs::FaultInterruptFamilyV1::fixed_edge`). -/
def familyFixedEdge : FaultInterruptFamilyV1 → Bool
  | .x86Ipi | .x86Msi | .x86MsiX | .x86Nmi | .armGicSgi | .armGicLpi => true
  | .x86LocalApicFixed | .x86IoApic | .x86Pic | .x86Timer
  | .armGicPpi | .armGicSpi | .armTimer => false

/-- Architectural vector/INTID range check for all 13 `FaultInterruptFamilyV1`s
(`fault_target_manifest.rs::FaultInterruptFamilyV1::vector_valid`). -/
def familyVectorValidNat (fam : FaultInterruptFamilyV1) (vec : Nat) : Bool :=
  match fam with
  | .x86Nmi => vec == 2
  | .x86Pic => decide (vec ≤ 255)
  | .x86LocalApicFixed | .x86Ipi | .x86IoApic | .x86Msi | .x86MsiX | .x86Timer =>
    decide (16 ≤ vec) && decide (vec ≤ 255)
  | .armGicSgi => decide (vec ≤ 15)
  | .armGicPpi | .armTimer => decide (16 ≤ vec) && decide (vec ≤ 31)
  | .armGicSpi => decide (32 ≤ vec) && decide (vec ≤ 1_019)
  | .armGicLpi => decide (8_192 ≤ vec) && decide (vec ≤ 16_777_215)

/-- The closed interrupt family registry covers exactly 13 families: 8 `x86_64` and 5 `aarch64`. -/
theorem interruptFamilies_partition :
    FaultInterruptFamilyV1.all.length = 13 ∧
    (FaultInterruptFamilyV1.all.filter (fun f => f.architecture == .x86_64)).length = 8 ∧
    (FaultInterruptFamilyV1.all.filter (fun f => f.architecture == .aarch64)).length = 5 := by
  decide

/-- Strictly ascending uniqueness check for target vCPU lists. -/
def strictlySorted : List Nat → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => decide (a < b) && strictlySorted (b :: rest)

/-- Interrupt-delivery fault mutation (`node_effect.rs::InterruptMutation`). -/
inductive InterruptMutation where
  /-- Suppresses the selected delivery (consuming edge or re-pending asserted level). -/
  | drop
  /-- Delays delivery by a positive virtual nanosecond duration. -/
  | delay (delayNanos : Nat)
  /-- Produces bounded (`1 ≤ copies ≤ 256`) additional deliveries separated by `gapNanos`. -/
  | duplicate (copies : Nat) (gapNanos : Nat)
  /-- Replaces the delivered architecture vector or INTID. -/
  | replace (vector : Nat)
  deriving BEq, DecidableEq, Repr

namespace InterruptMutation

/-- Propositional validity contract for an `InterruptMutation`. -/
def valid : InterruptMutation → Prop
  | .drop => True
  | .delay delayNanos => 0 < delayNanos
  | .duplicate copies _ => 0 < copies ∧ copies ≤ MAX_DUPLICATE_COPIES
  | .replace _ => True

/-- Executable validity check equivalent to `InterruptMutation.valid`. -/
def isValid : InterruptMutation → Bool
  | .drop => true
  | .delay delayNanos => decide (0 < delayNanos)
  | .duplicate copies _ => decide (0 < copies) && decide (copies ≤ MAX_DUPLICATE_COPIES)
  | .replace _ => true

/-- `isValid` is equivalent to `valid`. -/
theorem isValid_eq_true_iff (m : InterruptMutation) : m.isValid = true ↔ m.valid := by
  cases m with
  | drop => simp [isValid, valid]
  | delay _ => simp [isValid, valid]
  | duplicate _ _ => simp [isValid, valid, Bool.and_eq_true]
  | replace _ => simp [isValid, valid]

end InterruptMutation

/-- Bounded deterministic interrupt storm configuration (`node_effect.rs::InterruptStorm`). -/
structure InterruptStormConfig where
  /-- Stable interrupt-source identity. -/
  source : String
  /-- Architectural interrupt family of the storm source. -/
  family : FaultInterruptFamilyV1 := .x86IoApic
  /-- Architecture vector or INTID emitted by the storm. -/
  vector : Nat
  /-- Positive virtual period between storm bursts in nanoseconds. -/
  periodNanos : Nat
  /-- Positive number of interrupts emitted per burst. -/
  burst : Nat
  /-- Positive total bound on storm interrupts emitted. -/
  count : Nat
  /-- Nonempty strictly sorted target vCPU IDs (`1 ≤ len ≤ 4096`). -/
  targetVcpus : List Nat
  /-- Controller priority (`0..=255`). -/
  priority : Nat := 0
  /-- Whether suppressed deliveries retain controller pending state. -/
  retainPending : Bool := false
  deriving BEq, DecidableEq, Repr

namespace InterruptStormConfig

/-- Propositional validity contract for an `InterruptStormConfig`. -/
def valid (cfg : InterruptStormConfig) : Prop :=
  cfg.source ≠ "" ∧
  familyVectorValidNat cfg.family cfg.vector = true ∧
  0 < cfg.periodNanos ∧
  0 < cfg.burst ∧
  0 < cfg.count ∧
  1 ≤ cfg.targetVcpus.length ∧
  cfg.targetVcpus.length ≤ MAX_TARGET_VCPUS ∧
  strictlySorted cfg.targetVcpus = true ∧
  cfg.priority ≤ 255

/-- Executable validity check equivalent to `InterruptStormConfig.valid`. -/
def isValid (cfg : InterruptStormConfig) : Bool :=
  decide (cfg.source ≠ "") &&
  familyVectorValidNat cfg.family cfg.vector &&
  decide (0 < cfg.periodNanos) &&
  decide (0 < cfg.burst) &&
  decide (0 < cfg.count) &&
  decide (1 ≤ cfg.targetVcpus.length) &&
  decide (cfg.targetVcpus.length ≤ MAX_TARGET_VCPUS) &&
  strictlySorted cfg.targetVcpus &&
  decide (cfg.priority ≤ 255)

/-- `isValid` is equivalent to `valid`. -/
theorem isValid_eq_true_iff (cfg : InterruptStormConfig) : cfg.isValid = true ↔ cfg.valid := by
  simp only [isValid, valid, Bool.and_eq_true, decide_eq_true_eq, and_assoc]

end InterruptStormConfig

/-- Stage of an interrupt line along the `raise → route → deliver` pipeline. -/
inductive InterruptStage where
  /-- No interrupt active in the pipeline. -/
  | idle
  /-- Raised and latched pending in the controller, awaiting routing. -/
  | raised
  /-- Routed to a concrete target vCPU, awaiting architectural delivery. -/
  | routed
  deriving BEq, DecidableEq, Repr

/-- One realized interrupt-controller line participating in `raise → route → deliver`. -/
structure InterruptLine where
  /-- Unique controller line identifier. -/
  lineId : Nat
  /-- Stable source identity. -/
  source : String
  /-- Architectural interrupt family (one of the 13 `FaultInterruptFamilyV1`s). -/
  family : FaultInterruptFamilyV1
  /-- Baseline configured architecture vector or INTID. -/
  vector : Nat
  /-- Electrical trigger mode (`edge` or `level`). -/
  trigger : TriggerMode
  /-- Active electrical polarity. -/
  polarity : FaultInterruptPolarityV1 := .activeHigh
  /-- Controller transition on dropped delivery (`consumeEdge` or `rependAssertedLevel`). -/
  deliveryDrop : FaultInterruptDeliveryDropV1 := dropTransitionFor trigger
  /-- Nonempty strictly sorted routable target vCPUs (`1 ≤ len ≤ 4096`). -/
  targetVcpus : List Nat
  /-- Controller priority (`0..=255`). -/
  priority : Nat := 0
  /-- Electrical line assertion state (asserted while a level-triggered source holds the line). -/
  lineAsserted : Bool := false
  /-- Controller pending bit. -/
  pending : Bool := false
  /-- Current pipeline stage (`idle`, `raised`, or `routed`). -/
  stage : InterruptStage := .idle
  /-- Active delivery vector (may differ from `vector` after a `replace` disposition). -/
  activeVector : Nat := vector
  /-- Routed destination vCPU when `stage = .routed`. -/
  routedVcpu? : Option Nat := none
  /-- Accumulated delivery delay in virtual nanoseconds from `delay` dispositions. -/
  delayedNanos : Nat := 0
  /-- Queued additional copies from `duplicate` dispositions. -/
  queuedCopies : Nat := 0
  /-- Virtual gap in nanoseconds between duplicate copies. -/
  copyGapNanos : Nat := 0
  deriving BEq, DecidableEq, Repr

namespace InterruptLine

/-- Static and dynamic architectural validity contract of an `InterruptLine`. -/
def valid (l : InterruptLine) : Prop :=
  l.source ≠ "" ∧
  familyVectorValidNat l.family l.vector = true ∧
  familyVectorValidNat l.family l.activeVector = true ∧
  (familyFixedEdge l.family = true → l.trigger = .edge) ∧
  l.deliveryDrop = dropTransitionFor l.trigger ∧
  1 ≤ l.targetVcpus.length ∧
  l.targetVcpus.length ≤ MAX_TARGET_VCPUS ∧
  strictlySorted l.targetVcpus = true ∧
  l.priority ≤ 255 ∧
  (∀ v, l.routedVcpu? = some v → v ∈ l.targetVcpus)

end InterruptLine

/-- Finds a registered interrupt line by `lineId`. -/
def findLine? (lines : List InterruptLine) (lineId : Nat) : Option InterruptLine :=
  lines.find? (fun l => l.lineId == lineId)

/-- Transforms the line matching `lineId`, leaving all other lines unchanged. -/
def updateLine (lines : List InterruptLine) (lineId : Nat)
    (f : InterruptLine → InterruptLine) : List InterruptLine :=
  lines.map (fun l => if l.lineId == lineId then f l else l)

private theorem findLine?_updateLine (lines : List InterruptLine) (lid : Nat)
    (f : InterruptLine → InterruptLine)
    (hid : ∀ l, (f l).lineId = l.lineId) :
    findLine? (updateLine lines lid f) lid = (findLine? lines lid).map f := by
  induction lines with
  | nil => rfl
  | cons x xs ih =>
    simp only [findLine?, updateLine, List.map_cons, List.find?_cons]
    by_cases hx : (x.lineId == lid) = true
    · simp only [hx, ↓reduceIte, hid, Option.map_some]
    · simp only [hx, Bool.false_eq_true, ↓reduceIte]
      exact ih

private theorem findLine?_eq_none_of_mem {lines : List InterruptLine} {lid : Nat}
    (hnone : findLine? lines lid = none) {l : InterruptLine} (hl : l ∈ lines) :
    l.lineId ≠ lid := by
  have h := List.find?_eq_none.mp hnone l hl
  intro heq
  exact h (beq_iff_eq.mpr heq)

private theorem findLine?_eq_some_mem_and_id {lines : List InterruptLine} {lid : Nat}
    {l : InterruptLine} (hsome : findLine? lines lid = some l) :
    l ∈ lines ∧ l.lineId = lid := by
  have hmem := List.mem_of_find?_eq_some hsome
  have hpred : (l.lineId == lid) = true :=
    List.find?_some (p := fun (x : InterruptLine) => x.lineId == lid) hsome
  exact ⟨hmem, beq_iff_eq.mp hpred⟩

private theorem uniqueLineIds_updateLine {lines : List InterruptLine} {lid : Nat}
    {f : InterruptLine → InterruptLine}
    (huniq : ∀ l₁ ∈ lines, ∀ l₂ ∈ lines, l₁.lineId = l₂.lineId → l₁ = l₂)
    (hid : ∀ l, (f l).lineId = l.lineId) :
    ∀ l₁ ∈ updateLine lines lid f, ∀ l₂ ∈ updateLine lines lid f,
      l₁.lineId = l₂.lineId → l₁ = l₂ := by
  intro l₁ hl₁ l₂ hl₂ heq
  simp only [updateLine, List.mem_map] at hl₁ hl₂
  rcases hl₁ with ⟨a, ha, rfl⟩
  rcases hl₂ with ⟨b, hb, rfl⟩
  have hida : (if (a.lineId == lid) = true then f a else a).lineId = a.lineId := by
    split <;> simp [hid]
  have hidb : (if (b.lineId == lid) = true then f b else b).lineId = b.lineId := by
    split <;> simp [hid]
  rw [hida, hidb] at heq
  have hab : a = b := huniq a ha b hb heq
  subst hab
  rfl

/-! ## Part 4: 6-part `StepMachine` -/

/-- Configurable policy rules for the interrupt/exception state machine, including
the weakened counterexample knob `dropLevelWithoutRepend`. -/
structure Rules where
  /-- Weakened counterexample flag: when true, dropping an asserted level-triggered
  interrupt clears `pending` instead of re-pending it under `rependAssertedLevel`. -/
  dropLevelWithoutRepend : Bool := false
  deriving BEq, DecidableEq, Repr

namespace Rules

/-- Production strict ruleset enforcing `rependAssertedLevel` on asserted level IRQs. -/
def strict : Rules := { dropLevelWithoutRepend := false }

/-- Weakened ruleset that drops asserted level-triggered IRQs without re-pending. -/
def withDropLevelWithoutRepend : Rules := { dropLevelWithoutRepend := true }

end Rules

/-- Complete state of the interrupt pipeline, storm controller, and exception injector. -/
structure State where
  /-- Active policy rules. -/
  rules : Rules := Rules.strict
  /-- Registered interrupt-controller lines. -/
  lines : List InterruptLine := []
  /-- Total `raiseIrq` transitions observed. -/
  raisedCount : Nat := 0
  /-- Total `routeIrq` transitions observed. -/
  routedCount : Nat := 0
  /-- Total `deliverIrq` transitions observed. -/
  deliveredCount : Nat := 0
  /-- Total `drop` dispositions observed. -/
  droppedCount : Nat := 0
  /-- Total level-triggered interrupts re-pended on drop while line asserted. -/
  rependedLevelCount : Nat := 0
  /-- Optional active or completed interrupt storm configuration. -/
  storm? : Option InterruptStormConfig := none
  /-- Number of interrupts emitted by the current storm. -/
  stormEmitted : Nat := 0
  /-- Maximum interrupt bound of the current storm (`cfg.count`). -/
  stormMaxCount : Nat := 0
  /-- Cumulative storm interrupts delivered across all storms. -/
  stormDeliveredTotal : Nat := 0
  /-- Virtual clock coordinate advanced by storm periods (nanoseconds). -/
  virtualTimeNanos : Nat := 0
  /-- Total validated architectural exceptions injected with `CRUCEEV1` evidence. -/
  exceptionsInjected : Nat := 0
  /-- Most recently injected validated `NodeException`. -/
  lastException? : Option NodeException := none
  /-- Most recent validated `FaultExceptionEvidenceV1` record. -/
  lastEvidence? : Option FaultExceptionEvidenceV1 := none
  /-- Most recent encoded 192-byte `CRUCEEV1` wire evidence. -/
  lastEvidenceBytes? : Option ByteArray := none
  deriving BEq, DecidableEq

namespace State

/-- Production initial state under `Rules.strict`. -/
def init : State := {}

/-- Initial state parameterized by explicit `Rules` (for counterexample runs). -/
def initWith (rules : Rules) : State := { rules := rules }

end State

/-- Events driving the interrupt pipeline, storm generator, and exception injector. -/
inductive Event where
  /-- Registers a new interrupt line on one of the 13 architectural families. -/
  | registerLine
      (lineId : Nat)
      (source : String)
      (family : FaultInterruptFamilyV1)
      (vector : Nat)
      (trigger : TriggerMode)
      (targetVcpus : List Nat)
      (priority : Nat)
  /-- Raises an interrupt on a registered line (asserting level lines). -/
  | raiseIrq (lineId : Nat)
  /-- Applies a fault disposition (`drop`, `delay`, `duplicate`, `replace`) to a pending line. -/
  | applyDisposition (lineId : Nat) (mutation : InterruptMutation)
  /-- Routes a raised pending interrupt to an admitted target vCPU. -/
  | routeIrq (lineId : Nat) (targetVcpu : Nat)
  /-- Delivers a routed interrupt to its target vCPU. -/
  | deliverIrq (lineId : Nat)
  /-- Arms a bounded deterministic interrupt storm. -/
  | armStorm (cfg : InterruptStormConfig)
  /-- Emits the next bounded burst of the armed interrupt storm. -/
  | stepStorm
  /-- Injects an architectural CPU exception paired with 192-byte `CRUCEEV1` evidence. -/
  | injectException (ex : NodeException) (ev : FaultExceptionEvidenceV1)
  deriving BEq, DecidableEq

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  | duplicateLineId
  | invalidLineConfig
  | unknownLine
  | lineNotPending
  | invalidDisposition
  | invalidReplacementVector
  | lineNotRaised
  | invalidTargetVcpu
  | lineNotRouted
  | invalidStormConfig
  | noActiveStorm
  | stormExhausted
  | invalidException
  | invalidEvidence
  | evidenceMismatch
  deriving BEq, DecidableEq, Repr

/-- Executable validation helper for registering an interrupt line. -/
def lineConfigIsValid
    (source : String) (family : FaultInterruptFamilyV1) (vector : Nat)
    (trigger : TriggerMode) (targetVcpus : List Nat) (priority : Nat) : Bool :=
  decide (source ≠ "") &&
  familyVectorValidNat family vector &&
  (!familyFixedEdge family || decide (trigger = .edge)) &&
  decide (1 ≤ targetVcpus.length) &&
  decide (targetVcpus.length ≤ MAX_TARGET_VCPUS) &&
  strictlySorted targetVcpus &&
  decide (priority ≤ 255)

/-- Propositional validation contract for registering an interrupt line. -/
def lineConfigValid
    (source : String) (family : FaultInterruptFamilyV1) (vector : Nat)
    (trigger : TriggerMode) (targetVcpus : List Nat) (priority : Nat) : Prop :=
  source ≠ "" ∧
  familyVectorValidNat family vector = true ∧
  (familyFixedEdge family = true → trigger = .edge) ∧
  1 ≤ targetVcpus.length ∧
  targetVcpus.length ≤ MAX_TARGET_VCPUS ∧
  strictlySorted targetVcpus = true ∧
  priority ≤ 255

private theorem lineConfigIsValid_iff
    (source : String) (family : FaultInterruptFamilyV1) (vector : Nat)
    (trigger : TriggerMode) (targetVcpus : List Nat) (priority : Nat) :
    lineConfigIsValid source family vector trigger targetVcpus priority = true ↔
      lineConfigValid source family vector trigger targetVcpus priority := by
  unfold lineConfigIsValid lineConfigValid
  cases hfe : familyFixedEdge family <;> cases trigger <;>
    simp [Bool.and_eq_true, and_assoc]

/-- Consistency contract binding a `NodeException` request to its `CRUCEEV1` evidence. -/
def exceptionMatchesEvidence (ex : NodeException) (ev : FaultExceptionEvidenceV1) : Prop :=
  ev.architecture = ex.architecture.toScope ∧
  ev.vector.toNat = ex.vector ∧
  ev.syndrome = ex.syndrome ∧
  ev.faultAddress = ex.faultAddress ∧
  ev.beforeInstruction = ex.beforeInstruction

/-- Executable consistency check equivalent to `exceptionMatchesEvidence`. -/
def exceptionMatchesEvidenceBool (ex : NodeException) (ev : FaultExceptionEvidenceV1) : Bool :=
  decide (ev.architecture = ex.architecture.toScope) &&
  decide (ev.vector.toNat = ex.vector) &&
  decide (ev.syndrome = ex.syndrome) &&
  decide (ev.faultAddress = ex.faultAddress) &&
  decide (ev.beforeInstruction = ex.beforeInstruction)

private theorem exceptionMatchesEvidenceBool_iff
    (ex : NodeException) (ev : FaultExceptionEvidenceV1) :
    exceptionMatchesEvidenceBool ex ev = true ↔ exceptionMatchesEvidence ex ev := by
  simp only [exceptionMatchesEvidenceBool, exceptionMatchesEvidence,
             Bool.and_eq_true, decide_eq_true_eq, and_assoc]

/-- Guard predicate governing when an `Event` is permitted in `State`. -/
def Allowed (s : State) : Event → Prop
  | .registerLine lineId source family vector trigger targetVcpus priority =>
    findLine? s.lines lineId = none ∧
    lineConfigValid source family vector trigger targetVcpus priority
  | .raiseIrq lineId =>
    (findLine? s.lines lineId).isSome = true
  | .applyDisposition lineId mutation =>
    ∃ line,
      findLine? s.lines lineId = some line ∧
      line.pending = true ∧
      mutation.valid ∧
      (∀ v, mutation = .replace v → familyVectorValidNat line.family v = true)
  | .routeIrq lineId targetVcpu =>
    ∃ line,
      findLine? s.lines lineId = some line ∧
      line.pending = true ∧
      line.stage = .raised ∧
      targetVcpu ∈ line.targetVcpus
  | .deliverIrq lineId =>
    ∃ line,
      findLine? s.lines lineId = some line ∧
      line.pending = true ∧
      line.stage = .routed ∧
      line.routedVcpu?.isSome = true
  | .armStorm cfg =>
    cfg.valid
  | .stepStorm =>
    ∃ cfg, s.storm? = some cfg ∧ s.stormEmitted < s.stormMaxCount
  | .injectException ex ev =>
    ex.valid ∧ ev.WellFormed ∧ exceptionMatchesEvidence ex ev

/-- Executable guard check returning a structured `Refusal` on rejection. -/
def check (s : State) : Event → Except Refusal Unit
  | .registerLine lineId source family vector trigger targetVcpus priority =>
    if (findLine? s.lines lineId).isSome then
      .error .duplicateLineId
    else if !lineConfigIsValid source family vector trigger targetVcpus priority then
      .error .invalidLineConfig
    else
      .ok ()
  | .raiseIrq lineId =>
    match findLine? s.lines lineId with
    | some _ => .ok ()
    | none => .error .unknownLine
  | .applyDisposition lineId mutation =>
    match findLine? s.lines lineId with
    | none => .error .unknownLine
    | some line =>
      if !line.pending then
        .error .lineNotPending
      else if !mutation.isValid then
        .error .invalidDisposition
      else
        match mutation with
        | .replace v =>
          if familyVectorValidNat line.family v then .ok () else .error .invalidReplacementVector
        | _ => .ok ()
  | .routeIrq lineId targetVcpu =>
    match findLine? s.lines lineId with
    | none => .error .unknownLine
    | some line =>
      if !line.pending then
        .error .lineNotPending
      else if line.stage ≠ .raised then
        .error .lineNotRaised
      else if !(targetVcpu ∈ line.targetVcpus) then
        .error .invalidTargetVcpu
      else
        .ok ()
  | .deliverIrq lineId =>
    match findLine? s.lines lineId with
    | none => .error .unknownLine
    | some line =>
      if !line.pending then
        .error .lineNotPending
      else if line.stage ≠ .routed || !line.routedVcpu?.isSome then
        .error .lineNotRouted
      else
        .ok ()
  | .armStorm cfg =>
    if cfg.isValid then .ok () else .error .invalidStormConfig
  | .stepStorm =>
    match s.storm? with
    | none => .error .noActiveStorm
    | some _ =>
      if s.stormEmitted < s.stormMaxCount then .ok () else .error .stormExhausted
  | .injectException ex ev =>
    if !ex.isValid then
      .error .invalidException
    else if !ev.isWellFormed then
      .error .invalidEvidence
    else if !exceptionMatchesEvidenceBool ex ev then
      .error .evidenceMismatch
    else
      .ok ()

/-- Soundness of `check`: every accepted event satisfies `Allowed`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e := by
  cases e with
  | registerLine lineId source family vector trigger targetVcpus priority =>
    simp only [check, Allowed] at h ⊢
    cases hf : findLine? s.lines lineId with
    | some _ => simp [hf] at h
    | none =>
      simp only [hf, Option.isSome_none, Bool.false_eq_true, ↓reduceIte] at h
      cases hv : lineConfigIsValid source family vector trigger targetVcpus priority with
      | false => simp [hv] at h
      | true =>
        exact ⟨rfl, (lineConfigIsValid_iff _ _ _ _ _ _).mp hv⟩
  | raiseIrq lineId =>
    simp only [check, Allowed] at h ⊢
    cases hf : findLine? s.lines lineId with
    | none => simp [hf] at h
    | some _ => rfl
  | applyDisposition lineId mutation =>
    simp only [check, Allowed] at h ⊢
    cases hf : findLine? s.lines lineId with
    | none => simp [hf] at h
    | some line =>
      simp only [hf] at h
      cases hp : line.pending with
      | false => simp [hp] at h
      | true =>
        simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        cases hm : mutation.isValid with
        | false => simp [hm] at h
        | true =>
          simp only [hm, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
          refine ⟨line, rfl, hp, (InterruptMutation.isValid_eq_true_iff mutation).mp hm, ?_⟩
          cases mutation with
          | drop => intro _ heq; cases heq
          | delay _ => intro _ heq; cases heq
          | duplicate _ _ => intro _ heq; cases heq
          | replace v =>
            intro v' heq
            injection heq with hveq
            subst hveq
            simp only at h
            cases hfv : familyVectorValidNat line.family v with
            | false => simp [hfv] at h
            | true => rfl
  | routeIrq lineId targetVcpu =>
    simp only [check, Allowed] at h ⊢
    cases hf : findLine? s.lines lineId with
    | none => simp [hf] at h
    | some line =>
      simp only [hf] at h
      cases hp : line.pending with
      | false => simp [hp] at h
      | true =>
        simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        cases hst : line.stage with
        | idle => simp [hst] at h
        | routed => simp [hst] at h
        | raised =>
          simp only [hst, ne_eq, not_true_eq_false, ↓reduceIte] at h
          by_cases hmem : targetVcpu ∈ line.targetVcpus
          · exact ⟨line, rfl, hp, hst, hmem⟩
          · simp [hmem] at h
  | deliverIrq lineId =>
    simp only [check, Allowed] at h ⊢
    cases hf : findLine? s.lines lineId with
    | none => simp [hf] at h
    | some line =>
      simp only [hf] at h
      cases hp : line.pending with
      | false => simp [hp] at h
      | true =>
        simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        cases hst : line.stage with
        | idle => simp [hst] at h
        | raised => simp [hst] at h
        | routed =>
          cases hr : line.routedVcpu?.isSome with
          | false => simp [hst, hr] at h
          | true => exact ⟨line, rfl, hp, hst, hr⟩
  | armStorm cfg =>
    simp only [check, Allowed] at h ⊢
    cases hc : cfg.isValid with
    | false => simp [hc] at h
    | true => exact (InterruptStormConfig.isValid_eq_true_iff cfg).mp hc
  | stepStorm =>
    simp only [check, Allowed] at h ⊢
    cases hs : s.storm? with
    | none => simp [hs] at h
    | some cfg =>
      simp only [hs] at h
      split at h
      · rename_i hlt
        exact ⟨cfg, rfl, hlt⟩
      · cases h
  | injectException ex ev =>
    simp only [check, Allowed] at h ⊢
    cases hex : ex.isValid with
    | false => simp [hex] at h
    | true =>
      simp only [hex, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hev : ev.isWellFormed with
      | false => simp [hev] at h
      | true =>
        simp only [hev, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        cases hmatch : exceptionMatchesEvidenceBool ex ev with
        | false => simp [hmatch] at h
        | true =>
          exact ⟨(NodeException.isValid_eq_true_iff ex).mp hex,
                 (FaultExceptionEvidenceV1.isWellFormed_eq_true_iff ev).mp hev,
                 (exceptionMatchesEvidenceBool_iff ex ev).mp hmatch⟩

/-- Applies a `drop` disposition to one `InterruptLine` under `rules`:
- Edge-triggered (`consumeEdge`): consumes the edge (popping a queued duplicate if present).
- Level-triggered (`rependAssertedLevel`): while `lineAsserted = true`, re-pends the
  interrupt under strict rules; under weakened `dropLevelWithoutRepend`, clears `pending`
  even though the line remains electrically asserted. -/
def applyDropLine (rules : Rules) (line : InterruptLine) : InterruptLine :=
  match line.trigger with
  | .edge =>
    if 0 < line.queuedCopies then
      { line with
        queuedCopies := line.queuedCopies - 1
        pending := true
        stage := .raised
        routedVcpu? := none
        delayedNanos := line.copyGapNanos }
    else
      { line with
        pending := false
        stage := .idle
        routedVcpu? := none
        delayedNanos := 0 }
  | .level =>
    if line.lineAsserted then
      if rules.dropLevelWithoutRepend then
        { line with
          pending := false
          stage := .idle
          routedVcpu? := none
          delayedNanos := 0 }
      else
        { line with
          pending := true
          lineAsserted := true
          stage := .raised
          routedVcpu? := none
          delayedNanos := 0 }
    else
      { line with
        pending := false
        stage := .idle
        routedVcpu? := none
        delayedNanos := 0 }

/-- Applies a non-drop or drop disposition to one `InterruptLine`. -/
def applyDispositionLine (rules : Rules) (mutation : InterruptMutation) (line : InterruptLine) :
    InterruptLine :=
  match mutation with
  | .drop => applyDropLine rules line
  | .delay delayNanos =>
    { line with delayedNanos := line.delayedNanos + delayNanos }
  | .duplicate copies gapNanos =>
    { line with
      queuedCopies := line.queuedCopies + copies
      copyGapNanos := gapNanos }
  | .replace newVector =>
    { line with activeVector := newVector }

/-- Applies a `deliverIrq` transition to one `InterruptLine`. -/
def applyDeliverLine (line : InterruptLine) : InterruptLine :=
  if 0 < line.queuedCopies then
    { line with
      queuedCopies := line.queuedCopies - 1
      pending := true
      stage := .raised
      routedVcpu? := none
      delayedNanos := line.copyGapNanos }
  else
    { line with
      pending := false
      lineAsserted := false
      stage := .idle
      routedVcpu? := none
      delayedNanos := 0 }

/-- Helper transition for `.applyDisposition`, keeping `apply`'s equational lemmas clean. -/
def applyDispositionState (s : State) (lineId : Nat) (mutation : InterruptMutation) : State :=
  let nextLines := updateLine s.lines lineId (applyDispositionLine s.rules mutation)
  match mutation with
  | .drop =>
    let rependInc : Nat :=
      match findLine? s.lines lineId with
      | some l =>
        if decide (l.trigger = .level) && l.lineAsserted && !s.rules.dropLevelWithoutRepend then
          1
        else
          0
      | none => 0
    { s with
      lines := nextLines
      droppedCount := s.droppedCount + 1
      rependedLevelCount := s.rependedLevelCount + rependInc }
  | .delay _ | .duplicate _ _ | .replace _ =>
    { s with lines := nextLines }

/-- Total transition function of the interrupt and exception state machine. -/
def apply (s : State) : Event → State
  | .registerLine lineId source family vector trigger targetVcpus priority =>
    let newLine : InterruptLine := {
      lineId := lineId
      source := source
      family := family
      vector := vector
      trigger := trigger
      deliveryDrop := dropTransitionFor trigger
      targetVcpus := targetVcpus
      priority := priority
      activeVector := vector
    }
    { s with lines := s.lines ++ [newLine] }
  | .raiseIrq lineId =>
    let f (l : InterruptLine) : InterruptLine :=
      { l with
        pending := true
        lineAsserted := decide (l.trigger = .level)
        activeVector := l.vector
        stage := if l.stage = .idle then .raised else l.stage }
    { s with
      lines := updateLine s.lines lineId f
      raisedCount := s.raisedCount + 1 }
  | .applyDisposition lineId mutation =>
    applyDispositionState s lineId mutation
  | .routeIrq lineId targetVcpu =>
    let f (l : InterruptLine) : InterruptLine :=
      { l with
        stage := .routed
        routedVcpu? := some targetVcpu }
    { s with
      lines := updateLine s.lines lineId f
      routedCount := s.routedCount + 1 }
  | .deliverIrq lineId =>
    { s with
      lines := updateLine s.lines lineId applyDeliverLine
      deliveredCount := s.deliveredCount + 1 }
  | .armStorm cfg =>
    { s with
      storm? := some cfg
      stormEmitted := 0
      stormMaxCount := cfg.count }
  | .stepStorm =>
    match s.storm? with
    | none => s
    | some cfg =>
      let remaining := s.stormMaxCount - s.stormEmitted
      let batch := Nat.min cfg.burst remaining
      { s with
        stormEmitted := s.stormEmitted + batch
        stormDeliveredTotal := s.stormDeliveredTotal + batch
        virtualTimeNanos := s.virtualTimeNanos + cfg.periodNanos }
  | .injectException ex ev =>
    { s with
      exceptionsInjected := s.exceptionsInjected + 1
      lastException? := some ex
      lastEvidence? := some ev
      lastEvidenceBytes? := some (encodeExceptionEvidence ev) }

/-- Interrupt, storm, and exception `StepMachine`. -/
def machine : StepMachine State Event Refusal where
  Allowed := Allowed
  apply := apply
  check := check
  check_sound := check_sound

/-- One-step relation of the interrupt and exception state machine. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Inductive safety invariant (`Inv`) -/

/-- Inductive safety invariant of the strict interrupt and exception state machine. -/
structure Inv (s : State) : Prop where
  /-- Production strict policy rules remain active. -/
  strictRules : s.rules = Rules.strict
  /-- Registered interrupt line identifiers are unique. -/
  uniqueLineIds : ∀ l₁ ∈ s.lines, ∀ l₂ ∈ s.lines, l₁.lineId = l₂.lineId → l₁ = l₂
  /-- Every registered interrupt line satisfies its architectural contract. -/
  linesValid : ∀ line ∈ s.lines, line.valid
  /-- Every asserted level-triggered interrupt line remains pending (never silently lost). -/
  assertedLevelPending :
    ∀ line ∈ s.lines, line.trigger = .level → line.lineAsserted = true → line.pending = true
  /-- Any armed storm has a valid configuration matching `stormMaxCount`. -/
  stormConfigValid :
    ∀ cfg, s.storm? = some cfg → cfg.valid ∧ s.stormMaxCount = cfg.count
  /-- Emitted storm interrupts never exceed the declared storm bound. -/
  stormBounded : s.stormEmitted ≤ s.stormMaxCount
  /-- Any recorded injected exception satisfies architectural validation. -/
  lastExceptionValid : ∀ ex, s.lastException? = some ex → ex.valid
  /-- Any recorded exception evidence is well-formed for the 192-byte `CRUCEEV1` codec. -/
  lastEvidenceValid : ∀ ev, s.lastEvidence? = some ev → ev.WellFormed

/-! ## Part 5: Safety and liveness theorems -/

/-- The production initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  strictRules := rfl
  uniqueLineIds := fun _ h => by cases h
  linesValid := fun _ h => by cases h
  assertedLevelPending := fun _ h => by cases h
  stormConfigValid := fun _ h => by cases h
  stormBounded := Nat.le_refl 0
  lastExceptionValid := fun _ h => by cases h
  lastEvidenceValid := fun _ h => by cases h

private theorem applyDropLine_lineId (rules : Rules) (l : InterruptLine) :
    (applyDropLine rules l).lineId = l.lineId := by
  unfold applyDropLine
  cases l.trigger with
  | edge =>
    dsimp only
    split <;> rfl
  | level =>
    dsimp only
    split
    · split <;> rfl
    · rfl

private theorem applyDispositionLine_lineId (rules : Rules) (m : InterruptMutation)
    (l : InterruptLine) :
    (applyDispositionLine rules m l).lineId = l.lineId := by
  cases m with
  | drop => exact applyDropLine_lineId rules l
  | delay _ => rfl
  | duplicate _ _ => rfl
  | replace _ => rfl

private theorem applyDeliverLine_lineId (l : InterruptLine) :
    (applyDeliverLine l).lineId = l.lineId := by
  unfold applyDeliverLine
  split <;> rfl

private theorem applyDropLine_valid {rules : Rules} {l : InterruptLine} (hl : l.valid) :
    (applyDropLine rules l).valid := by
  rcases hl with ⟨hsrc, hvec, hact, hfe, hdrop, hlen1, hlen2, hsort, hprio, _⟩
  unfold applyDropLine
  cases ht : l.trigger with
  | edge =>
    dsimp only
    rw [ht] at hdrop
    split <;> exact ⟨hsrc, hvec, hact, fun _ => rfl,
      hdrop, hlen1, hlen2, hsort, hprio, fun _ hv => by cases hv⟩
  | level =>
    dsimp only
    rw [ht] at hfe hdrop
    split
    · split <;> exact ⟨hsrc, hvec, hact, hfe,
        hdrop, hlen1, hlen2, hsort, hprio, fun _ hv => by cases hv⟩
    · exact ⟨hsrc, hvec, hact, hfe,
        hdrop, hlen1, hlen2, hsort, hprio, fun _ hv => by cases hv⟩

private theorem applyDropLine_strict_level_pending {l : InterruptLine}
    (hlevel : l.trigger = .level) (hassert : l.lineAsserted = true) :
    (applyDropLine Rules.strict l).pending = true ∧
    (applyDropLine Rules.strict l).lineAsserted = true ∧
    (applyDropLine Rules.strict l).stage = .raised := by
  simp [applyDropLine, hlevel, hassert, Rules.strict]

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine] at hallow ⊢
  cases e with
  | registerLine lineId source family vector trigger targetVcpus priority =>
    rcases hallow with ⟨hnone, hsrc, hvec, hfe, hlen1, hlen2, hsort, hprio⟩
    simp only [apply]
    refine
      { strictRules := hinv.strictRules
        uniqueLineIds := ?_
        linesValid := ?_
        assertedLevelPending := ?_
        stormConfigValid := hinv.stormConfigValid
        stormBounded := hinv.stormBounded
        lastExceptionValid := hinv.lastExceptionValid
        lastEvidenceValid := hinv.lastEvidenceValid }
    · intro l₁ hl₁ l₂ hl₂ heq
      simp only [List.mem_append, List.mem_singleton] at hl₁ hl₂
      rcases hl₁ with hl₁ | rfl <;> rcases hl₂ with hl₂ | rfl
      · exact hinv.uniqueLineIds l₁ hl₁ l₂ hl₂ heq
      · exact False.elim (findLine?_eq_none_of_mem hnone hl₁ heq)
      · exact False.elim (findLine?_eq_none_of_mem hnone hl₂ heq.symm)
      · rfl
    · intro l hl
      simp only [List.mem_append, List.mem_singleton] at hl
      rcases hl with hl | rfl
      · exact hinv.linesValid l hl
      · exact ⟨hsrc, hvec, hvec, hfe, rfl, hlen1, hlen2, hsort, hprio, fun _ hv => by cases hv⟩
    · intro l hl htrig hassert
      simp only [List.mem_append, List.mem_singleton] at hl
      rcases hl with hl | rfl
      · exact hinv.assertedLevelPending l hl htrig hassert
      · cases hassert
  | raiseIrq lineId =>
    simp only [apply]
    refine
      { strictRules := hinv.strictRules
        uniqueLineIds := uniqueLineIds_updateLine hinv.uniqueLineIds (fun _ => rfl)
        linesValid := ?_
        assertedLevelPending := ?_
        stormConfigValid := hinv.stormConfigValid
        stormBounded := hinv.stormBounded
        lastExceptionValid := hinv.lastExceptionValid
        lastEvidenceValid := hinv.lastEvidenceValid }
    · intro l hl
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      split
      · rcases hinv.linesValid l0 hl0 with ⟨h1, h2, _, h4, h5, h6, h7, h8, h9, h10⟩
        exact ⟨h1, h2, h2, h4, h5, h6, h7, h8, h9, h10⟩
      · exact hinv.linesValid l0 hl0
    · intro l hl htrig hassert
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      by_cases hid : (l0.lineId == lineId) = true
      · simp only [hid, ↓reduceIte]
      · simp only [hid, Bool.false_eq_true, ↓reduceIte] at htrig hassert ⊢
        exact hinv.assertedLevelPending l0 hl0 htrig hassert
  | applyDisposition lineId mutation =>
    rcases hallow with ⟨targetLine, hfind, _, _, hrep⟩
    have ⟨htMem, htId⟩ := findLine?_eq_some_mem_and_id hfind
    have hlinesEq : (apply s (.applyDisposition lineId mutation)).lines =
        updateLine s.lines lineId (applyDispositionLine s.rules mutation) := by
      cases mutation <;> rfl
    have hrulesEq : (apply s (.applyDisposition lineId mutation)).rules = s.rules := by
      cases mutation <;> rfl
    have hstormEq : (apply s (.applyDisposition lineId mutation)).storm? = s.storm? := by
      cases mutation <;> rfl
    have hseEq : (apply s (.applyDisposition lineId mutation)).stormEmitted = s.stormEmitted := by
      cases mutation <;> rfl
    have hsmEq : (apply s (.applyDisposition lineId mutation)).stormMaxCount = s.stormMaxCount := by
      cases mutation <;> rfl
    have hleEq : (apply s (.applyDisposition lineId mutation)).lastException? = s.lastException? := by
      cases mutation <;> rfl
    have hlvEq : (apply s (.applyDisposition lineId mutation)).lastEvidence? = s.lastEvidence? := by
      cases mutation <;> rfl
    refine
      { strictRules := by rw [hrulesEq]; exact hinv.strictRules
        uniqueLineIds := by
          rw [hlinesEq]
          exact uniqueLineIds_updateLine hinv.uniqueLineIds
            (applyDispositionLine_lineId s.rules mutation)
        linesValid := ?_
        assertedLevelPending := ?_
        stormConfigValid := by rw [hstormEq, hsmEq]; exact hinv.stormConfigValid
        stormBounded := by rw [hseEq, hsmEq]; exact hinv.stormBounded
        lastExceptionValid := by rw [hleEq]; exact hinv.lastExceptionValid
        lastEvidenceValid := by rw [hlvEq]; exact hinv.lastEvidenceValid }
    · intro l hl
      rw [hlinesEq] at hl
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      by_cases hid : (l0.lineId == lineId) = true
      · simp only [hid, ↓reduceIte]
        have hl0Eq : l0 = targetLine :=
          hinv.uniqueLineIds l0 hl0 targetLine htMem ((beq_iff_eq.mp hid).trans htId.symm)
        subst hl0Eq
        have hl0v := hinv.linesValid l0 hl0
        cases mutation with
        | drop => exact applyDropLine_valid hl0v
        | delay _ =>
          rcases hl0v with ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10⟩
          exact ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10⟩
        | duplicate _ _ =>
          rcases hl0v with ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10⟩
          exact ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10⟩
        | replace v =>
          rcases hl0v with ⟨h1, h2, _, h4, h5, h6, h7, h8, h9, h10⟩
          exact ⟨h1, h2, hrep v rfl, h4, h5, h6, h7, h8, h9, h10⟩
      · simp only [hid, Bool.false_eq_true, ↓reduceIte]
        exact hinv.linesValid l0 hl0
    · intro l hl htrig hassert
      rw [hlinesEq] at hl
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      by_cases hid : (l0.lineId == lineId) = true
      · simp only [hid, ↓reduceIte] at htrig hassert ⊢
        cases mutation with
        | drop =>
          simp only [applyDispositionLine, hinv.strictRules] at htrig hassert ⊢
          have hlt0 : l0.trigger = .level := by
            unfold applyDropLine at htrig
            cases h0 : l0.trigger with
            | edge =>
              rw [h0] at htrig
              dsimp only at htrig
              split at htrig <;> cases htrig
            | level => rfl
          have hla0 : l0.lineAsserted = true := by
            unfold applyDropLine at hassert
            rw [hlt0] at hassert
            dsimp only at hassert
            cases h1 : l0.lineAsserted with
            | false => simp [h1] at hassert
            | true => rfl
          exact (applyDropLine_strict_level_pending hlt0 hla0).1
        | delay _ =>
          exact hinv.assertedLevelPending l0 hl0 htrig hassert
        | duplicate _ _ =>
          exact hinv.assertedLevelPending l0 hl0 htrig hassert
        | replace _ =>
          exact hinv.assertedLevelPending l0 hl0 htrig hassert
      · simp only [hid, Bool.false_eq_true, ↓reduceIte] at htrig hassert ⊢
        exact hinv.assertedLevelPending l0 hl0 htrig hassert
  | routeIrq lineId targetVcpu =>
    rcases hallow with ⟨targetLine, hfind, _, _, hmem⟩
    have ⟨htMem, htId⟩ := findLine?_eq_some_mem_and_id hfind
    simp only [apply]
    refine
      { strictRules := hinv.strictRules
        uniqueLineIds := uniqueLineIds_updateLine hinv.uniqueLineIds (fun _ => rfl)
        linesValid := ?_
        assertedLevelPending := ?_
        stormConfigValid := hinv.stormConfigValid
        stormBounded := hinv.stormBounded
        lastExceptionValid := hinv.lastExceptionValid
        lastEvidenceValid := hinv.lastEvidenceValid }
    · intro l hl
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      by_cases hid : (l0.lineId == lineId) = true
      · simp only [hid, ↓reduceIte]
        have hl0Eq : l0 = targetLine :=
          hinv.uniqueLineIds l0 hl0 targetLine htMem ((beq_iff_eq.mp hid).trans htId.symm)
        subst hl0Eq
        rcases hinv.linesValid l0 hl0 with ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, _⟩
        refine ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, ?_⟩
        intro v hv
        injection hv with hveq
        subst hveq
        exact hmem
      · simp only [hid, Bool.false_eq_true, ↓reduceIte]
        exact hinv.linesValid l0 hl0
    · intro l hl htrig hassert
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      by_cases hid : (l0.lineId == lineId) = true
      · simp only [hid, ↓reduceIte] at htrig hassert ⊢
        exact hinv.assertedLevelPending l0 hl0 htrig hassert
      · simp only [hid, Bool.false_eq_true, ↓reduceIte] at htrig hassert ⊢
        exact hinv.assertedLevelPending l0 hl0 htrig hassert
  | deliverIrq lineId =>
    simp only [apply]
    refine
      { strictRules := hinv.strictRules
        uniqueLineIds := uniqueLineIds_updateLine hinv.uniqueLineIds applyDeliverLine_lineId
        linesValid := ?_
        assertedLevelPending := ?_
        stormConfigValid := hinv.stormConfigValid
        stormBounded := hinv.stormBounded
        lastExceptionValid := hinv.lastExceptionValid
        lastEvidenceValid := hinv.lastEvidenceValid }
    · intro l hl
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      split
      · rcases hinv.linesValid l0 hl0 with ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, _⟩
        unfold applyDeliverLine
        split <;> exact ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, fun _ hv => by cases hv⟩
      · exact hinv.linesValid l0 hl0
    · intro l hl htrig hassert
      simp only [updateLine, List.mem_map] at hl
      rcases hl with ⟨l0, hl0, rfl⟩
      by_cases hid : (l0.lineId == lineId) = true
      · simp only [hid, ↓reduceIte] at htrig hassert ⊢
        unfold applyDeliverLine at hassert ⊢
        by_cases hq : 0 < l0.queuedCopies
        · simp only [hq, ↓reduceIte]
        · simp only [hq, ↓reduceIte] at hassert
          cases hassert
      · simp only [hid, Bool.false_eq_true, ↓reduceIte] at htrig hassert ⊢
        exact hinv.assertedLevelPending l0 hl0 htrig hassert
  | armStorm cfg =>
    simp only [apply]
    exact
      { strictRules := hinv.strictRules
        uniqueLineIds := hinv.uniqueLineIds
        linesValid := hinv.linesValid
        assertedLevelPending := hinv.assertedLevelPending
        stormConfigValid := fun cfg' h => by
          simp only [Option.some.injEq] at h
          subst h
          exact ⟨hallow, rfl⟩
        stormBounded := Nat.zero_le cfg.count
        lastExceptionValid := hinv.lastExceptionValid
        lastEvidenceValid := hinv.lastEvidenceValid }
  | stepStorm =>
    rcases hallow with ⟨cfg, hcfg, hlt⟩
    simp only [apply, hcfg]
    exact
      { strictRules := hinv.strictRules
        uniqueLineIds := hinv.uniqueLineIds
        linesValid := hinv.linesValid
        assertedLevelPending := hinv.assertedLevelPending
        stormConfigValid := fun cfg' h => by
          dsimp only at h
          rw [← hcfg] at h
          exact hinv.stormConfigValid cfg' h
        stormBounded := by
          dsimp only
          have hmin : Nat.min cfg.burst (s.stormMaxCount - s.stormEmitted) ≤
              s.stormMaxCount - s.stormEmitted := Nat.min_le_right _ _
          omega
        lastExceptionValid := hinv.lastExceptionValid
        lastEvidenceValid := hinv.lastEvidenceValid }
  | injectException ex ev =>
    rcases hallow with ⟨hex, hev, _⟩
    simp only [apply]
    exact
      { strictRules := hinv.strictRules
        uniqueLineIds := hinv.uniqueLineIds
        linesValid := hinv.linesValid
        assertedLevelPending := hinv.assertedLevelPending
        stormConfigValid := hinv.stormConfigValid
        stormBounded := hinv.stormBounded
        lastExceptionValid := fun ex' h => by
          simp only [Option.some.injEq] at h
          subst h
          exact hex
        lastEvidenceValid := fun ev' h => by
          simp only [Option.some.injEq] at h
          subst h
          exact hev }

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star InterruptModel.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Under strict rules (`Inv s`), dropping an asserted level-triggered interrupt
re-pends it under `rependAssertedLevel`, keeping `pending = true`, `lineAsserted = true`,
and `stage = .raised`. -/
theorem level_drop_repends_asserted {s : State} {lineId : Nat} {line : InterruptLine}
    (hinv : Inv s)
    (hfind : findLine? s.lines lineId = some line)
    (hlevel : line.trigger = .level)
    (hassert : line.lineAsserted = true) :
    ∃ line',
      findLine? (apply s (.applyDisposition lineId .drop)).lines lineId = some line' ∧
      line'.trigger = .level ∧
      line'.lineAsserted = true ∧
      line'.pending = true ∧
      line'.stage = .raised ∧
      line'.deliveryDrop = .rependAssertedLevel := by
  have hlMem := List.mem_of_find?_eq_some hfind
  have hlValid := hinv.linesValid line hlMem
  have hdrop : line.deliveryDrop = .rependAssertedLevel := by
    rw [hlValid.2.2.2.2.1, hlevel]
    rfl
  refine ⟨applyDropLine Rules.strict line, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · have hlines : (apply s (.applyDisposition lineId .drop)).lines =
        updateLine s.lines lineId (applyDropLine Rules.strict) := by
      change updateLine s.lines lineId (applyDropLine s.rules) = _
      rw [hinv.strictRules]
    rw [hlines, findLine?_updateLine s.lines lineId (applyDropLine Rules.strict)
      (applyDropLine_lineId Rules.strict), hfind]
    rfl
  · simp [applyDropLine, hlevel, hassert, Rules.strict]
  · exact (applyDropLine_strict_level_pending hlevel hassert).2.1
  · exact (applyDropLine_strict_level_pending hlevel hassert).1
  · exact (applyDropLine_strict_level_pending hlevel hassert).2.2
  · simp [applyDropLine, hlevel, hassert, Rules.strict, hdrop]

/-- In every reachable state, the emitted storm interrupt count never exceeds `stormMaxCount`. -/
theorem storm_emitted_bounded {s : State} (r : Star InterruptModel.step State.init s) :
    s.stormEmitted ≤ s.stormMaxCount :=
  (Inv.reach r).stormBounded

private def witnessBeforeSha : ByteArray :=
  ByteArray.mk (Array.replicate 32 (0xA5 : UInt8))

private def witnessAfterSha : ByteArray :=
  ByteArray.mk (Array.replicate 32 (0x5A : UInt8))

private def witnessMceException : NodeException := {
  architecture := .x86_64
  vector := 18
  syndrome := 0x0000_0000_0000_0001
  faultAddress := some 0x0000_0000_0010_0000
  beforeInstruction := true
  maskable := false
  record := .x86MachineCheck 0 0xB200_0000_0000_0001 0x5 0x0000_0000_0010_0000 0x0 false
}

private def witnessMceEvidence : FaultExceptionEvidenceV1 := {
  architecture := .x86_64
  modelPhase := 2
  vcpuIndex := 0
  vector := 18
  syndrome := 0x0000_0000_0000_0001
  faultAddress := some 0x0000_0000_0010_0000
  beforeInstruction := true
  commandIcount := 100
  deliveredIcount := 100
  entryPc := 0xFFFF_FFFF_8100_0200
  beforeSha256 := witnessBeforeSha
  afterSha256 := witnessAfterSha
}

/-- Liveness witness: from `State.init`, an asserted level-triggered interrupt can be
registered, raised, dropped (re-pending as asserted level), routed, and delivered,
followed by an architectural x86 `#MC` exception injection with 192-byte `CRUCEEV1`
evidence. -/
theorem can_reach_irq_delivered_and_exception_injected :
    CanReach step
      (fun s =>
        0 < s.deliveredCount ∧
        0 < s.rependedLevelCount ∧
        0 < s.exceptionsInjected ∧
        s.lastException? = some witnessMceException ∧
        s.lastEvidence? = some witnessMceEvidence ∧
        ∃ bs, s.lastEvidenceBytes? = some bs ∧ bs.size = 192)
      State.init := by
  let e1 := Event.registerLine 1 "ioapic.irq24" .x86IoApic 24 .level [0, 1] 16
  let e2 := Event.raiseIrq 1
  let e3 := Event.applyDisposition 1 .drop
  let e4 := Event.routeIrq 1 0
  let e5 := Event.deliverIrq 1
  let e6 := Event.injectException witnessMceException witnessMceEvidence
  let s1 := apply State.init e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  let s5 := apply s4 e5
  let s6 := apply s5 e6
  have h1 : step State.init s1 := ⟨e1, check_sound State.init e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 rfl, rfl⟩
  have h5 : step s4 s5 := ⟨e5, check_sound s4 e5 rfl, rfl⟩
  have h6 : step s5 s6 := ⟨e6, check_sound s5 e6 rfl, rfl⟩
  refine ⟨s6,
    Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.head h5 (Star.single h6))))),
    ?_⟩
  refine ⟨by decide, by decide, by decide, rfl, rfl,
    encodeExceptionEvidence witnessMceEvidence, rfl, exceptionEvidence_size witnessMceEvidence⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under the weakened flag `dropLevelWithoutRepend`, dropping an asserted level-triggered
interrupt clears `pending` while the electrical line remains asserted — losing the level IRQ
and violating `Inv` — whereas the identical state under `Rules.strict` re-pends the line. -/
theorem dropLevelWithoutRepend_loses_level_irq :
    ∃ s₁ s₂ lineLost lineKept,
      Star step (State.initWith Rules.withDropLevelWithoutRepend) s₁ ∧
      step s₁ s₂ ∧
      findLine? s₂.lines 1 = some lineLost ∧
      lineLost.trigger = .level ∧
      lineLost.lineAsserted = true ∧
      lineLost.pending = false ∧
      findLine? (apply { s₁ with rules := Rules.strict } (.applyDisposition 1 .drop)).lines 1 =
        some lineKept ∧
      lineKept.lineAsserted = true ∧
      lineKept.pending = true ∧
      ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withDropLevelWithoutRepend
  let e1 := Event.registerLine 1 "ioapic.irq24" .x86IoApic 24 .level [0] 16
  let e2 := Event.raiseIrq 1
  let e3 := Event.applyDisposition 1 .drop
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  let lineLost : InterruptLine := {
    lineId := 1
    source := "ioapic.irq24"
    family := .x86IoApic
    vector := 24
    trigger := .level
    deliveryDrop := .rependAssertedLevel
    targetVcpus := [0]
    priority := 16
    lineAsserted := true
    pending := false
    stage := .idle
    activeVector := 24
    routedVcpu? := none
    delayedNanos := 0
    queuedCopies := 0
    copyGapNanos := 0
  }
  let lineKept : InterruptLine := {
    lineLost with
    pending := true
    stage := .raised
  }
  refine ⟨s2, s3, lineLost, lineKept,
    Star.head h1 (Star.single h2), h3,
    rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
  intro hinv
  have hrules := hinv.strictRules
  cases hrules

end Crucible.Cpu.InterruptModel
