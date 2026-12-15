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
import Crucible.Cpu.RegisterFile
import Crucible.Crypto.Blake3
import Crucible.Crypto.Sha256
import Crucible.Protocol.FaultCommandAbi

/-!
# Instruction-boundary fault transforms, TB-split safety, and `CRUCIEV1` / `CRUCIOP1` codecs

Zero-dependency Lean 4 specification of the permissive Apache-2.0 instruction-boundary
fault evidence wire formats and translation-block (TB) split safety model:

* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_instruction_evidence.rs`
  (608-byte `CRUCIEV1` fixed header + `1..=32` instruction bytes + typed detail)
* `crates/crucible/crucible-qemu-shmem/src/shmem/fault_instruction_evidence/port_io.rs`
  (56-byte `CRUCIOP1` fixed header + `1..=8` 24-byte entries + `crucible.port-io.v1\0` SHA-256)

This module contains **zero** GPL QEMU code or private QEMU layouts; it models
only the public pointer-free shared-memory protocol and the abstract TB-split
safety contract across the Apache-2.0 / GPL-2.0-only process boundary.

## Scope

1. **Bit-exact `CRUCIOP1` (`FaultInstructionPortIoEvidenceV1`) codec**:
   56-byte fixed header + `1..=8` 24-byte port-I/O transaction entries with
   FIPS 180-4 SHA-256 authentication under `PORT_IO_DOMAIN` (`"crucible.port-io.v1\0"`).
2. **Bit-exact `CRUCIEV1` (`FaultInstructionEvidenceV1`) codec**:
   608-byte fixed header + `1..=32`-byte instruction encoding + validated detail
   (full `CRUCREG1` register-evidence validation via
   `RegisterFile.decodeRegisterEvidence` for applied `resultCorrupt`, `CRUCIOP1`
   transcript for applied x86 port-I/O `replay` with `opcodeClass = 0x0100_0008`,
   `≤ 32 B` for `error`, empty otherwise, and
   `outcome = .suppressed → afterStateSha256 = beforeStateSha256`).
3. **Instruction-boundary transform & TB-split safety model**:
   `InstructionMetadata`, `ArmedInstructionRule`, and `TbBoundaryPlan` modeling
   `CRUCIBLE_FAULT_ACTIVE_INSTRUCTION` forcing single-instruction TB split and
   forbidding `goto_tb` chaining across armed PC ranges.
4. **6-part `StepMachine`**:
   `Rules` (with weakened knob `allowChainTbPastArmedPc`), `State`, `Event`,
   `Refusal`, `Allowed`, `check`, `check_sound`, `apply`, `machine`, `Inv`,
   `Inv.reach`, `CanReach`, and weakened-rule counterexample
   `chainTbPastArmedPc_misses_transform`.

## Public theorems

* `portIoHeader_size` (`= 56`), `portIoEntry_size` (`= 24`),
  `instructionEvidenceHeader_size` (`= 608`)
* `portIoHeader_roundtrip`, `portIoEntry_roundtrip`,
  `instructionEvidenceHeader_roundtrip`
* `instructionEvidence_rejects_bad_magic`,
  `instructionEvidence_rejects_non_applied_state_change`
* `skip_advances_pc_by_insn_len`, `replay_count_bounded_256`
* `Inv.reach`, `armed_rule_forbids_tb_chain`,
  `can_reach_skip_replay_and_result_corrupt`,
  `chainTbPastArmedPc_misses_transform`
-/

namespace Crucible.Cpu.InstructionBoundary

open Crucible
open Crucible.Crypto.Blake3 (byteAt)
open Crucible.Crypto.Sha256 (INSTRUCTION_STATE_DOMAIN PORT_IO_DOMAIN)
open Crucible.Protocol.FaultCommandAbi
  (FaultAbiError FaultCapabilityScope
   FaultInstructionMutationKindV1 FaultInstructionEvidenceOutcomeV1
   FaultInstructionPortIoDirectionV1
   u16LE u32LE u64LE fixedBytes zeroBytes
   readU16LE readU32LE readU64LE readFixed allZeroRange
   capabilityScope_wire_roundtrip instructionMutationKind_wire_roundtrip
   instructionOutcome_wire_roundtrip portIoDirection_wire_roundtrip)

/-! ## Protocol constants and shared byte helpers -/

/-- Magic prefix for version-1 canonical instruction evidence (`"CRUCIEV1"`). -/
def FAULT_INSTRUCTION_EVIDENCE_MAGIC_V1 : ByteArray :=
  "CRUCIEV1".toUTF8

/-- Fixed header bytes before instruction bytes and detail (`608 B`). -/
def FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES : Nat := 608

/-- Magic prefix for version-1 canonical x86 port-I/O evidence (`"CRUCIOP1"`). -/
def FAULT_INSTRUCTION_PORT_IO_EVIDENCE_MAGIC_V1 : ByteArray :=
  "CRUCIOP1".toUTF8

/-- Fixed header bytes before canonical x86 port-I/O entries (`56 B`). -/
def FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES : Nat := 56

/-- Fixed byte size of one canonical x86 port-I/O entry (`24 B`). -/
def FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES : Nat := 24

/-- Maximum number of entries in one canonical x86 port-I/O transcript (`8`). -/
def FAULT_INSTRUCTION_PORT_IO_MAX_ENTRIES : Nat := 8

/-- Magic prefix for nested version-1 register-mutation evidence (`"CRUCREG1"`). -/
def FAULT_REGISTER_EVIDENCE_MAGIC_V1 : ByteArray :=
  "CRUCREG1".toUTF8

/-- Maximum instruction encoding width in bytes (`32`). -/
def FAULT_INSTRUCTION_MAX_INSN_BYTES : Nat := 32

/-- Maximum replay count excluding the original execution (`256`). -/
def FAULT_INSTRUCTION_MAX_REPLAY_COUNT : Nat := 256

/-- Maximum decoded destination register IDs in one evidence header (`4`). -/
def FAULT_INSTRUCTION_MAX_DESTINATIONS : Nat := 4

/-- Maximum code pages spanned by one instruction encoding (`2`). -/
def FAULT_INSTRUCTION_MAX_CODE_PAGES : Nat := 2

/-- Maximum error detail length in bytes (`32`). -/
def FAULT_INSTRUCTION_MAX_ERROR_DETAIL_BYTES : Nat := 32

/-- Admitted instruction-decoder flags bitmask (`0x3f`). -/
def FAULT_INSTRUCTION_FLAGS_V1_MASK : UInt32 := 0x3f

/-- Admitted decoder opcode class identifying x86 port-I/O instructions (`0x0100_0008`). -/
def X86_PORT_IO_OPCODE_CLASS : UInt32 := 0x0100_0008

/-- Abstract TB-split fault-active bit requiring single-instruction TB split and
disabling `goto_tb` chaining when an armed instruction rule overlaps a TB. -/
def CRUCIBLE_FAULT_ACTIVE_INSTRUCTION : UInt64 := 1

/-- Single-byte `ByteArray`. -/
def u8Byte (v : UInt8) : ByteArray :=
  ByteArray.mk #[v]

/-- Right-associated concatenation of byte chunks for clean offset proofs. -/
def concatBytes : List ByteArray → ByteArray
  | [] => ByteArray.empty
  | b :: rest => b ++ concatBytes rest

/-- Returns `true` when every byte of `bs` is zero. -/
def isAllZero (bs : ByteArray) : Bool :=
  allZeroRange bs 0 bs.size

/-- Returns `true` when `bs` is exactly 32 bytes and not all zero. -/
def isNonzeroHash32 (bs : ByteArray) : Bool :=
  bs.size == 32 && !isAllZero bs

/-- Returns `true` when `bs` is exactly 32 zero bytes. -/
def isZeroHash32 (bs : ByteArray) : Bool :=
  bs.size == 32 && isAllZero bs

/-- Computes the canonical `crucible.instruction-state.v1\0` system-state SHA-256
digest matching `fault_instruction_evidence.rs::instruction_system_digest`. -/
def instructionSystemDigest (cpuSha256 ramSha256 deviceSha256 : ByteArray)
    (ramBytes deviceBytes : UInt64) : ByteArray :=
  let payload := concatBytes
    [ fixedBytes 32 cpuSha256,
      fixedBytes 32 ramSha256,
      fixedBytes 32 deviceSha256,
      u64LE ramBytes,
      u64LE deviceBytes ]
  (Crucible.Crypto.Sha256.hashDomain INSTRUCTION_STATE_DOMAIN payload).bytes

/-! ## Section 1: Bit-exact `CRUCIOP1` (`FaultInstructionPortIoEvidenceV1`) codec -/

/-- Canonical `(field_name, byte_offset, byte_size)` layout for the 56-byte
`CRUCIOP1` header (`fault_instruction_evidence/port_io.rs`). -/
def portIoHeaderFieldOffsets : List (String × Nat × Nat) :=
  [ ("magic", 0, 8),
    ("version", 8, 2),
    ("entry_size", 10, 2),
    ("entry_count", 12, 4),
    ("byte_count", 16, 4),
    ("reserved", 20, 4),
    ("entries_sha256", 24, 32) ]

/-- Canonical `(field_name, byte_offset, byte_size)` layout for one 24-byte
`CRUCIOP1` transaction entry (`fault_instruction_evidence/port_io.rs`). -/
def portIoEntryFieldOffsets : List (String × Nat × Nat) :=
  [ ("direction", 0, 1),
    ("size", 1, 1),
    ("completed", 2, 1),
    ("reserved", 3, 1),
    ("port", 4, 4),
    ("value_padded", 8, 16) ]

/-- Fixed 56-byte `CRUCIOP1` header preceding `1..=8` 24-byte port-I/O entries. -/
structure FaultInstructionPortIoHeaderV1 where
  /-- Wire format version (must be `1`). -/
  version : UInt16 := 1
  /-- Fixed entry size in bytes (must be `24`). -/
  entrySize : UInt16 := 24
  /-- Number of 24-byte transaction entries (`1..=8`). -/
  entryCount : UInt32
  /-- Total transferred byte count across all entries. -/
  byteCount : UInt32
  /-- `SHA-256("crucible.port-io.v1\0" || raw_entries)` (32 bytes). -/
  entriesSha256 : ByteArray
  deriving BEq, DecidableEq

namespace FaultInstructionPortIoHeaderV1

/-- Validates version, entry size, entry count bounds (`1..=8`), and digest length. -/
def validate (h : FaultInstructionPortIoHeaderV1) : Except FaultAbiError Unit :=
  if h.version != 1 ||
      h.entrySize.toNat != FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES ||
      h.entryCount.toNat < 1 ||
      h.entryCount.toNat > FAULT_INSTRUCTION_PORT_IO_MAX_ENTRIES ||
      h.entriesSha256.size != 32 then
    .error .capabilityInvariant
  else
    .ok ()

/-- Structural well-formedness predicate for header roundtrip proofs. -/
def WellFormed (h : FaultInstructionPortIoHeaderV1) : Prop :=
  h.validate = .ok () ∧ h.entriesSha256.size = 32

end FaultInstructionPortIoHeaderV1

/-- Encodes a `CRUCIOP1` header into an exact 56-byte little-endian array. -/
def encodePortIoHeader (h : FaultInstructionPortIoHeaderV1) : ByteArray :=
  concatBytes
    [ FAULT_INSTRUCTION_PORT_IO_EVIDENCE_MAGIC_V1,
      u16LE h.version,
      u16LE h.entrySize,
      u32LE h.entryCount,
      u32LE h.byteCount,
      u32LE 0,
      fixedBytes 32 h.entriesSha256 ]

/-- Decodes and validates a 56-byte `CRUCIOP1` header. -/
def decodePortIoHeader (bytes : ByteArray) : Except FaultAbiError FaultInstructionPortIoHeaderV1 := do
  if bytes.size != FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != FAULT_INSTRUCTION_PORT_IO_EVIDENCE_MAGIC_V1 ||
      !allZeroRange bytes 20 4 then
    throw .capabilityInvariant
  let hdr : FaultInstructionPortIoHeaderV1 :=
    { version := readU16LE bytes 8
      entrySize := readU16LE bytes 10
      entryCount := readU32LE bytes 12
      byteCount := readU32LE bytes 16
      entriesSha256 := readFixed bytes 24 32 }
  hdr.validate
  return hdr

/-- One canonical x86 port-I/O transaction entry (exact 24 bytes on the wire). -/
structure FaultInstructionPortIoEntryV1 where
  /-- Transaction direction (`read = 0`, `write = 1`). -/
  direction : FaultInstructionPortIoDirectionV1
  /-- I/O port address. -/
  port : UInt32
  /-- Exact 1-, 2-, or 4-byte value read or written. -/
  value : ByteArray
  /-- Whether dispatch completed without a transaction error. -/
  completed : Bool
  deriving BEq, DecidableEq

namespace FaultInstructionPortIoEntryV1

/-- Supported x86 port-I/O transaction widths (`1`, `2`, or `4` bytes). -/
def validSize (n : Nat) : Bool :=
  n == 1 || n == 2 || n == 4

/-- Structural well-formedness predicate for entry roundtrip proofs. -/
def WellFormed (e : FaultInstructionPortIoEntryV1) : Prop :=
  e.value.size = 1 ∨ e.value.size = 2 ∨ e.value.size = 4

end FaultInstructionPortIoEntryV1

/-- Encodes one x86 port-I/O entry into an exact 24-byte little-endian array. -/
def encodePortIoEntry (e : FaultInstructionPortIoEntryV1) : ByteArray :=
  concatBytes
    [ u8Byte e.direction.toU8,
      u8Byte (UInt8.ofNat e.value.size),
      u8Byte (if e.completed then 1 else 0),
      u8Byte 0,
      u32LE e.port,
      fixedBytes 16 e.value ]

/-- Decodes and validates one 24-byte x86 port-I/O entry. -/
def decodePortIoEntry (bytes : ByteArray) : Except FaultAbiError FaultInstructionPortIoEntryV1 := do
  if bytes.size != FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES then
    throw .capabilityInvariant
  let direction ← FaultInstructionPortIoDirectionV1.fromU8 (byteAt bytes 0)
  let sz := (byteAt bytes 1).toNat
  let completedByte := byteAt bytes 2
  if !FaultInstructionPortIoEntryV1.validSize sz ||
      completedByte > 1 ||
      byteAt bytes 3 != 0 ||
      !allZeroRange bytes (8 + sz) (16 - sz) then
    throw .capabilityInvariant
  return {
    direction := direction
    port := readU32LE bytes 4
    value := readFixed bytes 8 sz
    completed := completedByte == 1
  }

/-- Canonical x86 port-I/O transaction transcript (`CRUCIOP1`). -/
structure FaultInstructionPortIoEvidenceV1 where
  /-- Transactions in dispatch order (`1..=8` entries). -/
  entries : List FaultInstructionPortIoEntryV1
  deriving BEq, DecidableEq

/-- Encodes and SHA-256-authenticates a complete `CRUCIOP1` transcript under
`PORT_IO_DOMAIN` (`"crucible.port-io.v1\0"`). -/
def encodePortIoEvidence (ev : FaultInstructionPortIoEvidenceV1) :
    Except FaultAbiError ByteArray := do
  let count := ev.entries.length
  if count < 1 || count > FAULT_INSTRUCTION_PORT_IO_MAX_ENTRIES then
    throw .capabilityInvariant
  if !ev.entries.all (fun e => FaultInstructionPortIoEntryV1.validSize e.value.size) then
    throw .capabilityInvariant
  let byteCount := ev.entries.foldl (fun acc e => acc + e.value.size) 0
  let rawEntries := concatBytes (ev.entries.map encodePortIoEntry)
  let digest := (Crucible.Crypto.Sha256.hashDomain PORT_IO_DOMAIN rawEntries).bytes
  let hdr : FaultInstructionPortIoHeaderV1 :=
    { version := 1
      entrySize := UInt16.ofNat FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES
      entryCount := UInt32.ofNat count
      byteCount := UInt32.ofNat byteCount
      entriesSha256 := digest }
  return encodePortIoHeader hdr ++ rawEntries

/-- Decodes and SHA-256-verifies a complete `CRUCIOP1` transcript matching
`FaultInstructionPortIoEvidenceV1::decode` byte-for-byte. -/
def decodePortIoEvidence (bytes : ByteArray) :
    Except FaultAbiError FaultInstructionPortIoEvidenceV1 := do
  if bytes.size < FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES then
    throw .capabilityInvariant
  let hdr ← decodePortIoHeader (readFixed bytes 0 FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES)
  let count := hdr.entryCount.toNat
  let entriesLen := count * FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES
  if bytes.size != FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES + entriesLen then
    throw .capabilityInvariant
  let rawEntries := readFixed bytes FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES entriesLen
  let expected := (Crucible.Crypto.Sha256.hashDomain PORT_IO_DOMAIN rawEntries).bytes
  if expected != hdr.entriesSha256 then
    throw .capabilityInvariant
  let rec decodeLoop (idx : Nat) (rem : Nat) (acc : List FaultInstructionPortIoEntryV1)
      (byteSum : Nat) : Except FaultAbiError (List FaultInstructionPortIoEntryV1 × Nat) :=
    match rem with
    | 0 => .ok (acc.reverse, byteSum)
    | r + 1 => do
      let off := idx * FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES
      let entry ← decodePortIoEntry
        (readFixed rawEntries off FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES)
      decodeLoop (idx + 1) r (entry :: acc) (byteSum + entry.value.size)
  let (entries, byteSum) ← decodeLoop 0 count [] 0
  if byteSum != hdr.byteCount.toNat then
    throw .capabilityInvariant
  return { entries }

/-! ## Section 2: Bit-exact `CRUCIEV1` (`FaultInstructionEvidenceV1`) codec -/

/-- Canonical `(field_name, byte_offset, byte_size)` layout for the 608-byte
`CRUCIEV1` header (`fault_instruction_evidence.rs`). -/
def instructionEvidenceHeaderFieldOffsets : List (String × Nat × Nat) :=
  [ ("magic", 0, 8),
    ("version", 8, 2),
    ("architecture", 10, 2),
    ("mutation_kind", 12, 4),
    ("replay_ordinal", 16, 4),
    ("replay_total", 20, 4),
    ("opcode_class", 24, 4),
    ("flags", 28, 4),
    ("pc", 32, 8),
    ("physical_address", 40, 8),
    ("observed_icount", 48, 8),
    ("instruction_len", 56, 4),
    ("detail_len", 60, 4),
    ("instruction_sha256", 64, 32),
    ("before_state_sha256", 96, 32),
    ("after_state_sha256", 128, 32),
    ("vcpu_index", 160, 4),
    ("destination_count", 164, 4),
    ("destinations", 168, 16),
    ("reserved0", 184, 8),
    ("manifest_sha256", 192, 32),
    ("code_page_sha256_0", 224, 32),
    ("code_page_sha256_1", 256, 32),
    ("before_ram_sha256", 288, 32),
    ("after_ram_sha256", 320, 32),
    ("before_device_sha256", 352, 32),
    ("after_device_sha256", 384, 32),
    ("before_cpu_sha256", 416, 32),
    ("after_cpu_sha256", 448, 32),
    ("before_ram_bytes", 480, 8),
    ("after_ram_bytes", 488, 8),
    ("before_device_bytes", 496, 8),
    ("after_device_bytes", 504, 8),
    ("code_page_base_0", 512, 8),
    ("code_page_base_1", 520, 8),
    ("code_page_count", 528, 4),
    ("has_input_state_sha256", 532, 4),
    ("input_state_sha256", 536, 32),
    ("matched_input_state_sha256", 568, 32),
    ("outcome", 600, 4),
    ("reserved1", 604, 4) ]

/-- Fixed 608-byte `CRUCIEV1` header preceding exact instruction bytes and
optional mutation detail (`fault_instruction_evidence.rs`). -/
structure FaultInstructionEvidenceHeaderV1 where
  /-- Wire format version (must be `1`). -/
  version : UInt16 := 1
  /-- Target CPU architecture (`x86_64` or `aarch64`). -/
  architecture : FaultCapabilityScope
  /-- Instruction mutation operation (`resultCorrupt`, `skip`, or `replay`). -/
  mutationKind : FaultInstructionMutationKindV1
  /-- Zero-based replay ordinal (`0` is the original execution). -/
  replayOrdinal : UInt32 := 0
  /-- Requested replay count excluding original execution (`1..=256` for `replay`, `0` otherwise). -/
  replayTotal : UInt32 := 0
  /-- Stable opcode class from the admitted decoder manifest. -/
  opcodeClass : UInt32
  /-- Decoder flags (`flags &&& ~~~0x3f = 0`). -/
  flags : UInt32 := 0
  /-- Guest virtual address of the instruction. -/
  pc : UInt64
  /-- Guest physical address of the first instruction byte. -/
  physicalAddress : UInt64
  /-- Scheduler-logical retired-instruction coordinate. -/
  observedIcount : UInt64
  /-- Length of trailing exact instruction bytes (`1..=32`). -/
  instructionLen : UInt32
  /-- Length of trailing mutation detail bytes. -/
  detailLen : UInt32 := 0
  /-- SHA-256 digest of the trailing instruction bytes. -/
  instructionSha256 : ByteArray
  /-- SHA-256 digest of the complete system state before execution. -/
  beforeStateSha256 : ByteArray
  /-- SHA-256 digest of the complete system state after execution. -/
  afterStateSha256 : ByteArray
  /-- Mutated vCPU index. -/
  vcpuIndex : UInt32 := 0
  /-- Number of active destination register IDs (`0..=4`). -/
  destinationCount : UInt32 := 0
  /-- Destination register slot 0 (`0` if unused). -/
  dest0 : UInt32 := 0
  /-- Destination register slot 1 (`0` if unused). -/
  dest1 : UInt32 := 0
  /-- Destination register slot 2 (`0` if unused). -/
  dest2 : UInt32 := 0
  /-- Destination register slot 3 (`0` if unused). -/
  dest3 : UInt32 := 0
  /-- SHA-256 digest of the immutable decoder manifest. -/
  manifestSha256 : ByteArray
  /-- SHA-256 digest of code page 0. -/
  codePage0Sha256 : ByteArray
  /-- SHA-256 digest of code page 1 (32 zero bytes when `codePageCount = 1`). -/
  codePage1Sha256 : ByteArray := zeroBytes 32
  /-- SHA-256 digest of writable guest RAM before execution. -/
  beforeRamSha256 : ByteArray
  /-- SHA-256 digest of writable guest RAM after execution. -/
  afterRamSha256 : ByteArray
  /-- SHA-256 digest of non-RAM device VMState before execution. -/
  beforeDeviceSha256 : ByteArray
  /-- SHA-256 digest of non-RAM device VMState after execution. -/
  afterDeviceSha256 : ByteArray
  /-- SHA-256 execution fingerprint of CPU state before execution. -/
  beforeCpuSha256 : ByteArray
  /-- SHA-256 execution fingerprint of CPU state after execution. -/
  afterCpuSha256 : ByteArray
  /-- Guest RAM byte count included in `beforeRamSha256`. -/
  beforeRamBytes : UInt64
  /-- Guest RAM byte count included in `afterRamSha256`. -/
  afterRamBytes : UInt64
  /-- Non-RAM device VMState byte count included in `beforeDeviceSha256`. -/
  beforeDeviceBytes : UInt64
  /-- Non-RAM device VMState byte count included in `afterDeviceSha256`. -/
  afterDeviceBytes : UInt64
  /-- Guest-physical base of code page 0. -/
  codePage0Base : UInt64
  /-- Guest-physical base of code page 1 (`0` when `codePageCount = 1`). -/
  codePage1Base : UInt64 := 0
  /-- Number of spanned code pages (`1` or `2`). -/
  codePageCount : UInt32 := 1
  /-- Whether an optional selector input-state digest was supplied. -/
  hasInputStateSha256 : Bool := false
  /-- Optional selector input-state digest (32 zero bytes when absent). -/
  inputStateSha256 : ByteArray := zeroBytes 32
  /-- Actual complete input-state digest evaluated against the selector. -/
  matchedInputStateSha256 : ByteArray
  /-- Outcome of this mutation opportunity (`applied`, `suppressed`, or `error`). -/
  outcome : FaultInstructionEvidenceOutcomeV1
  deriving BEq, DecidableEq

namespace FaultInstructionEvidenceHeaderV1

/-- Active destination register IDs extracted from slots `0..destinationCount`. -/
def destinations (h : FaultInstructionEvidenceHeaderV1) : List UInt32 :=
  [h.dest0, h.dest1, h.dest2, h.dest3].take h.destinationCount.toNat

/-- Validates destination slot occupancy: active slots are nonzero, inactive slots are zero. -/
def destinationsValid (h : FaultInstructionEvidenceHeaderV1) : Bool :=
  let n := h.destinationCount.toNat
  n <= FAULT_INSTRUCTION_MAX_DESTINATIONS &&
    (if 0 < n then h.dest0 != 0 else h.dest0 == 0) &&
    (if 1 < n then h.dest1 != 0 else h.dest1 == 0) &&
    (if 2 < n then h.dest2 != 0 else h.dest2 == 0) &&
    (if 3 < n then h.dest3 != 0 else h.dest3 == 0)

/-- Validates code page count (`1..=2`), active digests nonzero, and unused slot 1 zeroed. -/
def codePagesValid (h : FaultInstructionEvidenceHeaderV1) : Bool :=
  let n := h.codePageCount.toNat
  (n == 1 && isNonzeroHash32 h.codePage0Sha256 &&
      isZeroHash32 h.codePage1Sha256 && h.codePage1Base == 0) ||
  (n == 2 && isNonzeroHash32 h.codePage0Sha256 &&
      isNonzeroHash32 h.codePage1Sha256)

/-- Validates replay ordinal and bounded replay total (`1..=256` for `replay`, `0` otherwise). -/
def replayValid (h : FaultInstructionEvidenceHeaderV1) : Bool :=
  match h.mutationKind with
  | .resultCorrupt | .skip => h.replayOrdinal == 0 && h.replayTotal == 0
  | .replay =>
    1 <= h.replayTotal.toNat &&
      h.replayTotal.toNat <= FAULT_INSTRUCTION_MAX_REPLAY_COUNT &&
      h.replayOrdinal <= h.replayTotal

/-- Validates optional input-state precondition match against outcome. -/
def inputMatchValid (h : FaultInstructionEvidenceHeaderV1) : Bool :=
  let presenceOk :=
    if h.hasInputStateSha256 then isNonzeroHash32 h.inputStateSha256
    else isZeroHash32 h.inputStateSha256
  let matchOk :=
    match h.outcome, h.hasInputStateSha256 with
    | .applied, true => h.inputStateSha256 == h.matchedInputStateSha256
    | .suppressed, true => h.inputStateSha256 != h.matchedInputStateSha256
    | .suppressed, false => false
    | _, _ => true
  presenceOk && matchOk

/-- Validates all header invariants including suppressed state-hash preservation
(`outcome = .suppressed → afterStateSha256 = beforeStateSha256`; `.error` may
carry a post-revalidation failure state hash) and system-state SHA-256
consistency. -/
def validate (h : FaultInstructionEvidenceHeaderV1) : Except FaultAbiError Unit :=
  if h.outcome == .suppressed && h.afterStateSha256 != h.beforeStateSha256 then
    .error .capabilityInvariant
  else if h.version != 1 ||
      !(h.architecture == .x86_64 || h.architecture == .aarch64) ||
      !h.replayValid ||
      (h.opcodeClass == 0 && h.outcome != .error) ||
      (h.flags &&& (~~~FAULT_INSTRUCTION_FLAGS_V1_MASK)) != 0 ||
      h.instructionLen.toNat < 1 ||
      h.instructionLen.toNat > FAULT_INSTRUCTION_MAX_INSN_BYTES ||
      !h.destinationsValid ||
      !h.codePagesValid ||
      h.beforeRamBytes == 0 ||
      h.afterRamBytes == 0 ||
      h.beforeDeviceBytes == 0 ||
      h.afterDeviceBytes == 0 ||
      !h.inputMatchValid ||
      h.instructionSha256.size != 32 ||
      !isNonzeroHash32 h.beforeStateSha256 ||
      !isNonzeroHash32 h.afterStateSha256 ||
      !isNonzeroHash32 h.manifestSha256 ||
      !isNonzeroHash32 h.beforeCpuSha256 ||
      !isNonzeroHash32 h.afterCpuSha256 ||
      !isNonzeroHash32 h.beforeRamSha256 ||
      !isNonzeroHash32 h.afterRamSha256 ||
      !isNonzeroHash32 h.beforeDeviceSha256 ||
      !isNonzeroHash32 h.afterDeviceSha256 ||
      !isNonzeroHash32 h.matchedInputStateSha256 ||
      instructionSystemDigest h.beforeCpuSha256 h.beforeRamSha256 h.beforeDeviceSha256
        h.beforeRamBytes h.beforeDeviceBytes != h.beforeStateSha256 ||
      instructionSystemDigest h.afterCpuSha256 h.afterRamSha256 h.afterDeviceSha256
        h.afterRamBytes h.afterDeviceBytes != h.afterStateSha256 then
    .error .capabilityInvariant
  else
    .ok ()

/-- Structural well-formedness predicate for 608-byte header roundtrip proofs. -/
def WellFormed (h : FaultInstructionEvidenceHeaderV1) : Prop :=
  h.validate = .ok () ∧
  h.instructionSha256.size = 32 ∧
  h.beforeStateSha256.size = 32 ∧
  h.afterStateSha256.size = 32 ∧
  h.manifestSha256.size = 32 ∧
  h.codePage0Sha256.size = 32 ∧
  h.codePage1Sha256.size = 32 ∧
  h.beforeRamSha256.size = 32 ∧
  h.afterRamSha256.size = 32 ∧
  h.beforeDeviceSha256.size = 32 ∧
  h.afterDeviceSha256.size = 32 ∧
  h.beforeCpuSha256.size = 32 ∧
  h.afterCpuSha256.size = 32 ∧
  h.inputStateSha256.size = 32 ∧
  h.matchedInputStateSha256.size = 32

end FaultInstructionEvidenceHeaderV1

/-- Sub-block 0 of `CRUCIEV1` header (bytes `0..64`, exact 64 bytes). -/
private def encodeHdrBlock0 (h : FaultInstructionEvidenceHeaderV1) : ByteArray :=
  concatBytes
    [ FAULT_INSTRUCTION_EVIDENCE_MAGIC_V1,
      u16LE h.version,
      u16LE h.architecture.toU16,
      u32LE h.mutationKind.toU32,
      u32LE h.replayOrdinal,
      u32LE h.replayTotal,
      u32LE h.opcodeClass,
      u32LE h.flags,
      u64LE h.pc,
      u64LE h.physicalAddress,
      u64LE h.observedIcount,
      u32LE h.instructionLen,
      u32LE h.detailLen ]

/-- Sub-block 1 of `CRUCIEV1` header (bytes `64..192`, exact 128 bytes). -/
private def encodeHdrBlock1 (h : FaultInstructionEvidenceHeaderV1) : ByteArray :=
  concatBytes
    [ fixedBytes 32 h.instructionSha256,
      fixedBytes 32 h.beforeStateSha256,
      fixedBytes 32 h.afterStateSha256,
      u32LE h.vcpuIndex,
      u32LE h.destinationCount,
      u32LE h.dest0,
      u32LE h.dest1,
      u32LE h.dest2,
      u32LE h.dest3,
      zeroBytes 8 ]

/-- Sub-block 2 of `CRUCIEV1` header (bytes `192..480`, exact 288 bytes). -/
private def encodeHdrBlock2 (h : FaultInstructionEvidenceHeaderV1) : ByteArray :=
  concatBytes
    [ fixedBytes 32 h.manifestSha256,
      fixedBytes 32 h.codePage0Sha256,
      fixedBytes 32 h.codePage1Sha256,
      fixedBytes 32 h.beforeRamSha256,
      fixedBytes 32 h.afterRamSha256,
      fixedBytes 32 h.beforeDeviceSha256,
      fixedBytes 32 h.afterDeviceSha256,
      fixedBytes 32 h.beforeCpuSha256,
      fixedBytes 32 h.afterCpuSha256 ]

/-- Sub-block 3 of `CRUCIEV1` header (bytes `480..528`, exact 48 bytes). -/
private def encodeHdrBlock3 (h : FaultInstructionEvidenceHeaderV1) : ByteArray :=
  concatBytes
    [ u64LE h.beforeRamBytes,
      u64LE h.afterRamBytes,
      u64LE h.beforeDeviceBytes,
      u64LE h.afterDeviceBytes,
      u64LE h.codePage0Base,
      u64LE h.codePage1Base ]

/-- Sub-block 4 of `CRUCIEV1` header (bytes `528..608`, exact 80 bytes). -/
private def encodeHdrBlock4 (h : FaultInstructionEvidenceHeaderV1) : ByteArray :=
  concatBytes
    [ u32LE h.codePageCount,
      u32LE (if h.hasInputStateSha256 then 1 else 0),
      fixedBytes 32 h.inputStateSha256,
      fixedBytes 32 h.matchedInputStateSha256,
      u32LE h.outcome.toU32,
      u32LE 0 ]

/-- Encodes a `CRUCIEV1` header into an exact 608-byte little-endian array. -/
def encodeInstructionEvidenceHeader (h : FaultInstructionEvidenceHeaderV1) : ByteArray :=
  concatBytes
    [ encodeHdrBlock0 h,
      encodeHdrBlock1 h,
      encodeHdrBlock2 h,
      encodeHdrBlock3 h,
      encodeHdrBlock4 h ]

/-- Decodes the 4-byte `has_input_state_sha256` wire flag (`0 => false`, `1 => true`). -/
def decodeHasInputFlag : UInt32 → Except FaultAbiError Bool
  | 0 => .ok false
  | 1 => .ok true
  | _ => .error .capabilityInvariant

/-- Decodes and validates a 608-byte `CRUCIEV1` header. -/
def decodeInstructionEvidenceHeader (bytes : ByteArray) :
    Except FaultAbiError FaultInstructionEvidenceHeaderV1 := do
  if bytes.size != FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES ||
      readFixed bytes 0 8 != FAULT_INSTRUCTION_EVIDENCE_MAGIC_V1 ||
      !allZeroRange bytes 184 8 ||
      !allZeroRange bytes 604 4 then
    throw .capabilityInvariant
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let mutationKind ← FaultInstructionMutationKindV1.fromU32 (readU32LE bytes 12)
  let outcome ← FaultInstructionEvidenceOutcomeV1.fromU32 (readU32LE bytes 600)
  let hasInputStateSha256 ← decodeHasInputFlag (readU32LE bytes 532)
  let hdr : FaultInstructionEvidenceHeaderV1 :=
    { version := readU16LE bytes 8
      architecture := architecture
      mutationKind := mutationKind
      replayOrdinal := readU32LE bytes 16
      replayTotal := readU32LE bytes 20
      opcodeClass := readU32LE bytes 24
      flags := readU32LE bytes 28
      pc := readU64LE bytes 32
      physicalAddress := readU64LE bytes 40
      observedIcount := readU64LE bytes 48
      instructionLen := readU32LE bytes 56
      detailLen := readU32LE bytes 60
      instructionSha256 := readFixed bytes 64 32
      beforeStateSha256 := readFixed bytes 96 32
      afterStateSha256 := readFixed bytes 128 32
      vcpuIndex := readU32LE bytes 160
      destinationCount := readU32LE bytes 164
      dest0 := readU32LE bytes 168
      dest1 := readU32LE bytes 172
      dest2 := readU32LE bytes 176
      dest3 := readU32LE bytes 180
      manifestSha256 := readFixed bytes 192 32
      codePage0Sha256 := readFixed bytes 224 32
      codePage1Sha256 := readFixed bytes 256 32
      beforeRamSha256 := readFixed bytes 288 32
      afterRamSha256 := readFixed bytes 320 32
      beforeDeviceSha256 := readFixed bytes 352 32
      afterDeviceSha256 := readFixed bytes 384 32
      beforeCpuSha256 := readFixed bytes 416 32
      afterCpuSha256 := readFixed bytes 448 32
      beforeRamBytes := readU64LE bytes 480
      afterRamBytes := readU64LE bytes 488
      beforeDeviceBytes := readU64LE bytes 496
      afterDeviceBytes := readU64LE bytes 504
      codePage0Base := readU64LE bytes 512
      codePage1Base := readU64LE bytes 520
      codePageCount := readU32LE bytes 528
      hasInputStateSha256 := hasInputStateSha256
      inputStateSha256 := readFixed bytes 536 32
      matchedInputStateSha256 := readFixed bytes 568 32
      outcome := outcome }
  hdr.validate
  return hdr

/-- Complete canonical instruction-mutation evidence record (`CRUCIEV1`). -/
structure FaultInstructionEvidenceV1 where
  /-- Fixed 608-byte `CRUCIEV1` header. -/
  header : FaultInstructionEvidenceHeaderV1
  /-- Exact `1..=32` instruction encoding bytes observed at execution. -/
  instructionBytes : ByteArray
  /-- Nested evidence (`CRUCREG1` for applied `resultCorrupt`, `CRUCIOP1` for
  applied x86 port-I/O `replay`, `≤ 32 B` for `error`, empty otherwise). -/
  detail : ByteArray
  deriving BEq, DecidableEq

namespace FaultInstructionEvidenceV1

/-- Validates detail payload format according to `(outcome, mutationKind, opcodeClass)`. -/
def detailValid (ev : FaultInstructionEvidenceV1) : Bool :=
  match ev.header.outcome, ev.header.mutationKind with
  | .suppressed, _ => ev.detail.size == 0
  | .applied, .resultCorrupt =>
    (Crucible.Cpu.RegisterFile.decodeRegisterEvidence ev.detail).isOk
  | .applied, .replay =>
    if ev.header.opcodeClass == X86_PORT_IO_OPCODE_CLASS then
      ev.detail.size >= 8 &&
        readFixed ev.detail 0 8 == FAULT_INSTRUCTION_PORT_IO_EVIDENCE_MAGIC_V1 &&
        (decodePortIoEvidence ev.detail).isOk
    else
      ev.detail.size == 0
  | .applied, .skip => ev.detail.size == 0
  | .error, _ => ev.detail.size <= FAULT_INSTRUCTION_MAX_ERROR_DETAIL_BYTES

/-- Validates the complete `CRUCIEV1` record (header, instruction hash, lengths, detail). -/
def validate (ev : FaultInstructionEvidenceV1) : Except FaultAbiError Unit := do
  ev.header.validate
  if ev.instructionBytes.size != ev.header.instructionLen.toNat ||
      ev.detail.size != ev.header.detailLen.toNat ||
      (Crucible.Crypto.Sha256.hash ev.instructionBytes).bytes != ev.header.instructionSha256 ||
      !ev.detailValid then
    throw .capabilityInvariant
  return ()

end FaultInstructionEvidenceV1

/-- Encodes a validated `CRUCIEV1` instruction evidence record. -/
def encodeInstructionEvidence (ev : FaultInstructionEvidenceV1) :
    Except FaultAbiError ByteArray := do
  ev.validate
  return encodeInstructionEvidenceHeader ev.header ++ ev.instructionBytes ++ ev.detail

/-- Decodes and validates a complete `CRUCIEV1` instruction evidence record. -/
def decodeInstructionEvidence (bytes : ByteArray) :
    Except FaultAbiError FaultInstructionEvidenceV1 := do
  if bytes.size < FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES then
    throw .capabilityInvariant
  let hdr ← decodeInstructionEvidenceHeader
    (readFixed bytes 0 FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES)
  let insnLen := hdr.instructionLen.toNat
  let detailLen := hdr.detailLen.toNat
  if bytes.size != FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES + insnLen + detailLen then
    throw .capabilityInvariant
  let instructionBytes := readFixed bytes FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES insnLen
  let detail := readFixed bytes (FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES + insnLen) detailLen
  let ev : FaultInstructionEvidenceV1 :=
    { header := hdr
      instructionBytes := instructionBytes
      detail := detail }
  ev.validate
  return ev

/-! ## Section 3: Instruction-boundary transform & TB-split safety model -/

/-- Decoded metadata for one guest instruction at an execution boundary. -/
structure InstructionMetadata where
  /-- Guest virtual PC of the instruction. -/
  pc : UInt64
  /-- Instruction encoding length in bytes (`1..=32`). -/
  insnLen : Nat
  /-- Exact instruction encoding bytes (`insnBytes.size = insnLen`). -/
  insnBytes : ByteArray
  /-- Admitted decoder opcode class. -/
  opcodeClass : UInt32
  /-- Decoded destination register IDs bound by the admitted manifest. -/
  destRegs : List Nat
  /-- 32-byte SHA-256 digest of the backing code page. -/
  codePageSha256 : ByteArray
  deriving BEq, DecidableEq

namespace InstructionMetadata

/-- Executable validity check (`1 ≤ insnLen ≤ 32`, exact byte length, 32-byte page digest). -/
def isValid (m : InstructionMetadata) : Bool :=
  1 <= m.insnLen &&
    m.insnLen <= FAULT_INSTRUCTION_MAX_INSN_BYTES &&
    m.insnBytes.size == m.insnLen &&
    m.codePageSha256.size == 32

/-- Propositional validity predicate matching `isValid`. -/
def Valid (m : InstructionMetadata) : Prop :=
  1 ≤ m.insnLen ∧
    m.insnLen ≤ FAULT_INSTRUCTION_MAX_INSN_BYTES ∧
    m.insnBytes.size = m.insnLen ∧
    m.codePageSha256.size = 32

theorem isValid_iff (m : InstructionMetadata) : m.isValid = true ↔ m.Valid := by
  unfold isValid Valid
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
  exact ⟨fun ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ => ⟨h1, h2, h3, h4⟩,
         fun ⟨h1, h2, h3, h4⟩ => ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩⟩

end InstructionMetadata

/-- Mutation action carried by an armed instruction-boundary rule. -/
inductive InstructionRuleMutation where
  /-- Skip the sequential instruction and advance PC by `insnLen`. -/
  | skip
  /-- Reexecute the non-control-flow instruction `count` extra times (`1..=256`). -/
  | replay (count : Nat)
  /-- Corrupt destination register `destReg` (`destReg ≠ 0`) after retirement. -/
  | resultCorrupt (destReg : Nat)
  deriving BEq, DecidableEq, Repr

namespace InstructionRuleMutation

/-- Maps an armed rule's mutation payload to its wire `FaultInstructionMutationKindV1` tag. -/
def kind : InstructionRuleMutation → FaultInstructionMutationKindV1
  | .skip => .skip
  | .replay _ => .replay
  | .resultCorrupt _ => .resultCorrupt

/-- Executable validity predicate (`1 ≤ count ≤ 256` for replay; nonzero destReg). -/
def isValid : InstructionRuleMutation → Bool
  | .skip => true
  | .replay count => 1 <= count && count <= FAULT_INSTRUCTION_MAX_REPLAY_COUNT
  | .resultCorrupt destReg => destReg != 0

/-- Propositional validity predicate matching `isValid`. -/
def Valid : InstructionRuleMutation → Prop
  | .skip => True
  | .replay count => 1 ≤ count ∧ count ≤ FAULT_INSTRUCTION_MAX_REPLAY_COUNT
  | .resultCorrupt destReg => destReg ≠ 0

theorem isValid_iff (m : InstructionRuleMutation) : m.isValid = true ↔ m.Valid := by
  cases m with
  | skip => simp [isValid, Valid]
  | replay count =>
    simp [isValid, Valid]
  | resultCorrupt destReg =>
    simp [isValid, Valid]

end InstructionRuleMutation

/-- One armed instruction-boundary fault rule covering `[pcStart, pcStart + pcLength)`. -/
structure ArmedInstructionRule where
  /-- Unique identifier for arming/disarming. -/
  ruleId : Nat
  /-- Inclusive start guest virtual PC. -/
  pcStart : UInt64
  /-- Positive byte length of the armed PC range. -/
  pcLength : UInt64
  /-- Mutation to perform when execution reaches a covered PC. -/
  mutation : InstructionRuleMutation
  deriving BEq, DecidableEq, Repr

namespace ArmedInstructionRule

/-- Executable validity check: positive non-wrapping PC range and valid mutation. -/
def isValid (r : ArmedInstructionRule) : Bool :=
  0 < r.pcLength.toNat &&
    r.pcStart.toNat + r.pcLength.toNat < 2 ^ 64 &&
    r.mutation.isValid

/-- Propositional validity predicate matching `isValid`. -/
def Valid (r : ArmedInstructionRule) : Prop :=
  0 < r.pcLength.toNat ∧
    r.pcStart.toNat + r.pcLength.toNat < 2 ^ 64 ∧
    r.mutation.Valid

theorem isValid_iff (r : ArmedInstructionRule) : r.isValid = true ↔ r.Valid := by
  unfold isValid Valid
  simp only [Bool.and_eq_true, decide_eq_true_eq, InstructionRuleMutation.isValid_iff]
  exact ⟨fun ⟨⟨h1, h2⟩, h3⟩ => ⟨h1, h2, h3⟩, fun ⟨h1, h2, h3⟩ => ⟨⟨h1, h2⟩, h3⟩⟩

/-- Returns `true` when `pc` falls inside `[r.pcStart, r.pcStart + r.pcLength)`. -/
def coversPc (r : ArmedInstructionRule) (pc : UInt64) : Bool :=
  r.pcStart.toNat <= pc.toNat && pc.toNat < r.pcStart.toNat + r.pcLength.toNat

/-- Returns `true` when half-open TB range `[startPc, endPc)` overlaps
`[r.pcStart, r.pcStart + r.pcLength)`. -/
def overlapsRange (r : ArmedInstructionRule) (startPc endPc : UInt64) : Bool :=
  startPc.toNat < r.pcStart.toNat + r.pcLength.toNat &&
    r.pcStart.toNat < endPc.toNat

end ArmedInstructionRule

/-- Translation-block boundary plan emitted by `translateTb`. When any armed rule
overlaps `[tbStartPc, tbEndPc)`, strict policy sets `CRUCIBLE_FAULT_ACTIVE_INSTRUCTION`
in `faultActiveMask`, forces single-instruction splitting, and disables `goto_tb`. -/
structure TbBoundaryPlan where
  /-- Inclusive start PC of the translated block. -/
  tbStartPc : UInt64
  /-- Exclusive end PC of the translated block (`tbStartPc < tbEndPc`). -/
  tbEndPc : UInt64
  /-- Whether direct `goto_tb` block chaining is enabled for this TB. -/
  gotoTbEnabled : Bool
  /-- Active fault-hook mask (carries `CRUCIBLE_FAULT_ACTIVE_INSTRUCTION` on split). -/
  faultActiveMask : UInt64
  deriving BEq, DecidableEq, Repr

namespace TbBoundaryPlan

/-- Returns `true` when `pc` lies inside `[plan.tbStartPc, plan.tbEndPc)`. -/
def coversPc (plan : TbBoundaryPlan) (pc : UInt64) : Bool :=
  plan.tbStartPc.toNat <= pc.toNat && pc.toNat < plan.tbEndPc.toNat

end TbBoundaryPlan

/-- Returns `true` when any armed rule overlaps `[startPc, endPc)`. -/
def anyRuleOverlaps (rules : List ArmedInstructionRule) (startPc endPc : UInt64) : Bool :=
  rules.any (fun r => r.overlapsRange startPc endPc)

/-- Finds the first armed rule covering `pc`, if any. -/
def findMatchingRule (rules : List ArmedInstructionRule) (pc : UInt64) :
    Option ArmedInstructionRule :=
  rules.find? (fun r => r.coversPc pc)

/-- Returns `true` when any rule in `rules` already has identifier `ruleId`. -/
def hasRuleId (rules : List ArmedInstructionRule) (ruleId : Nat) : Bool :=
  rules.any (fun r => r.ruleId == ruleId)

/-- Returns `true` when a `goto_tb`-chained TB covers `pc`. -/
def hasChainedTbCovering (plans : List TbBoundaryPlan) (pc : UInt64) : Bool :=
  plans.any (fun p => p.gotoTbEnabled && p.coversPc pc)

/-! ## Section 4: 6-part `StepMachine` -/

/-! ### Part 1: Policy rules and state -/

/-- Policy rules governing instruction-boundary fault handling. All weakened flags
are `false` in `Rules.strict`. -/
structure Rules where
  /-- Weakened knob: allow translating a `goto_tb`-chained TB across an armed PC,
  which lets execution bypass the instruction-boundary fault hook. -/
  allowChainTbPastArmedPc : Bool := false
  deriving BEq, DecidableEq, Repr

namespace Rules

/-- Strict production ruleset forbidding TB chaining across armed PCs. -/
def strict : Rules := {}

/-- Weakened ruleset allowing TB chaining past armed PCs (counterexample model). -/
def withAllowChainTbPastArmedPc : Rules :=
  { allowChainTbPastArmedPc := true }

end Rules

/-- State of the instruction-boundary transform and TB-split safety machine. -/
structure State where
  /-- Active policy rules. -/
  rules : Rules
  /-- Current guest virtual PC. -/
  currentPc : UInt64
  /-- Monotonic retired-instruction counter. -/
  currentIcount : Nat
  /-- Currently armed instruction-boundary rules. -/
  armedRules : List ArmedInstructionRule
  /-- Active translated-block boundary plans. -/
  tbPlans : List TbBoundaryPlan
  /-- Count of applied `skip` transforms. -/
  skipsApplied : Nat
  /-- Count of applied `replay` transforms. -/
  replaysApplied : Nat
  /-- Count of applied `resultCorrupt` transforms. -/
  resultCorruptsApplied : Nat
  /-- Most recent applied replay count (`≤ 256` under `Inv`). -/
  lastReplayCount : Nat
  /-- Count of armed rules missed due to weakened TB chaining (`0` under `Inv`). -/
  missedTransforms : Nat
  /-- Authenticated `CRUCIEV1` evidence records emitted by execution. -/
  evidenceLog : List FaultInstructionEvidenceV1
  deriving BEq, DecidableEq

/-- Initial state parameterized by policy `rules` and starting guest PC. -/
def State.initWith (rules : Rules) (startPc : UInt64 := 0x1000) : State where
  rules := rules
  currentPc := startPc
  currentIcount := 0
  armedRules := []
  tbPlans := []
  skipsApplied := 0
  replaysApplied := 0
  resultCorruptsApplied := 0
  lastReplayCount := 0
  missedTransforms := 0
  evidenceLog := []

/-- Production initial state under `Rules.strict`. -/
def State.init : State :=
  State.initWith Rules.strict

/-! ### Part 2: Events and structured refusals -/

/-- Transitions of the instruction-boundary safety machine. -/
inductive Event where
  /-- Arm a new instruction-boundary fault rule and invalidate overlapping TBs. -/
  | armRule (rule : ArmedInstructionRule)
  /-- Disarm an armed rule by `ruleId`. -/
  | disarmRule (ruleId : Nat)
  /-- Translate a guest code block `[startPc, endPc)` with optional `goto_tb` chaining. -/
  | translateTb (startPc endPc : UInt64) (enableGotoTb : Bool)
  /-- Execute one instruction at `insn.pc`, applying an optional boundary transform. -/
  | executeStep (insn : InstructionMetadata)
      (appliedTransform? : Option FaultInstructionMutationKindV1) (replayCount : Nat)
  /-- Record one validated canonical `CRUCIEV1` evidence payload. -/
  | recordEvidence (ev : FaultInstructionEvidenceV1)
  deriving BEq, DecidableEq

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Armed rule has empty/wrapping PC range or invalid mutation parameters. -/
  | invalidRule
  /-- A rule with the same `ruleId` is already armed. -/
  | duplicateRuleId
  /-- No armed rule matches the requested `ruleId`. -/
  | unknownRuleId
  /-- Translated block has empty or inverted PC range (`endPc ≤ startPc`). -/
  | invalidTbRange
  /-- Under strict rules, `goto_tb` chaining is forbidden across an armed PC range. -/
  | tbChainPastArmedRule
  /-- Instruction metadata violates length (`1..=32`) or code-page hash invariants. -/
  | invalidInstructionMetadata
  /-- Instruction PC does not match `state.currentPc`. -/
  | pcMismatch
  /-- A transform or nonzero replay count was supplied where no armed rule matched. -/
  | unexpectedTransform
  /-- An armed rule covers `meta.pc`, so omitting the transform is forbidden. -/
  | missingTransformForArmedRule
  /-- Applied transform kind disagrees with the armed rule's mutation. -/
  | transformKindMismatch
  /-- Replay count violates `1 ≤ count ≤ 256` or disagrees with the armed rule. -/
  | invalidReplayCount
  /-- Target destination register is not in `meta.destRegs`. -/
  | invalidDestinationRegister
  /-- Evidence record failed `CRUCIEV1` validation. -/
  | invalidEvidence
  deriving BEq, DecidableEq, Repr

/-! ### Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate governing when an event is permitted in state `s`. -/
def Allowed (s : State) : Event → Prop
  | .armRule rule =>
    rule.Valid ∧ hasRuleId s.armedRules rule.ruleId = false
  | .disarmRule ruleId =>
    hasRuleId s.armedRules ruleId = true
  | .translateTb startPc endPc enableGotoTb =>
    startPc.toNat < endPc.toNat ∧
      (anyRuleOverlaps s.armedRules startPc endPc = true →
        enableGotoTb = false ∨ s.rules.allowChainTbPastArmedPc = true)
  | .executeStep insn appliedTransform? replayCount =>
    insn.Valid ∧
      insn.pc = s.currentPc ∧
      match findMatchingRule s.armedRules insn.pc with
      | none => appliedTransform? = none ∧ replayCount = 0
      | some r =>
        match appliedTransform? with
        | none =>
          s.rules.allowChainTbPastArmedPc = true ∧
            hasChainedTbCovering s.tbPlans insn.pc = true ∧
            replayCount = 0
        | some k =>
          k = r.mutation.kind ∧
            match r.mutation with
            | .skip => replayCount = 0
            | .replay count =>
              replayCount = count ∧
                1 ≤ replayCount ∧
                replayCount ≤ FAULT_INSTRUCTION_MAX_REPLAY_COUNT
            | .resultCorrupt destReg =>
              replayCount = 0 ∧ destReg ∈ insn.destRegs
  | .recordEvidence ev =>
    ev.validate = .ok ()

/-- Executable guard check returning a structured `Refusal` on rejection. -/
def check (s : State) : Event → Except Refusal Unit
  | .armRule rule =>
    if !rule.isValid then .error .invalidRule
    else if hasRuleId s.armedRules rule.ruleId then .error .duplicateRuleId
    else .ok ()
  | .disarmRule ruleId =>
    if hasRuleId s.armedRules ruleId then .ok ()
    else .error .unknownRuleId
  | .translateTb startPc endPc enableGotoTb =>
    if !(startPc.toNat < endPc.toNat) then .error .invalidTbRange
    else if anyRuleOverlaps s.armedRules startPc endPc &&
        enableGotoTb && !s.rules.allowChainTbPastArmedPc then
      .error .tbChainPastArmedRule
    else
      .ok ()
  | .executeStep insn appliedTransform? replayCount =>
    if !insn.isValid then .error .invalidInstructionMetadata
    else if insn.pc != s.currentPc then .error .pcMismatch
    else
      match findMatchingRule s.armedRules insn.pc with
      | none =>
        if appliedTransform?.isNone && replayCount == 0 then .ok ()
        else .error .unexpectedTransform
      | some r =>
        match appliedTransform? with
        | none =>
          if s.rules.allowChainTbPastArmedPc &&
              hasChainedTbCovering s.tbPlans insn.pc &&
              replayCount == 0 then
            .ok ()
          else
            .error .missingTransformForArmedRule
        | some k =>
          if k != r.mutation.kind then .error .transformKindMismatch
          else
            match r.mutation with
            | .skip =>
              if replayCount == 0 then .ok () else .error .invalidReplayCount
            | .replay count =>
              if replayCount == count &&
                  1 <= replayCount &&
                  replayCount <= FAULT_INSTRUCTION_MAX_REPLAY_COUNT then
                .ok ()
              else
                .error .invalidReplayCount
            | .resultCorrupt destReg =>
              if replayCount != 0 then .error .invalidReplayCount
              else if destReg ∈ insn.destRegs then .ok ()
              else .error .invalidDestinationRegister
  | .recordEvidence ev =>
    match ev.validate with
    | .ok () => .ok ()
    | .error _ => .error .invalidEvidence

local instance : LawfulBEq FaultInstructionMutationKindV1 where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

local instance : LawfulBEq FaultInstructionEvidenceOutcomeV1 where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-- Soundness of `check`: every accepted event satisfies `Allowed`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e := by
  cases e with
  | armRule rule =>
    simp only [check, Allowed] at h ⊢
    cases hv : rule.isValid with
    | false => simp [hv] at h
    | true =>
      cases hd : hasRuleId s.armedRules rule.ruleId with
      | true => simp [hv, hd] at h
      | false =>
        exact ⟨(ArmedInstructionRule.isValid_iff rule).mp hv, rfl⟩
  | disarmRule ruleId =>
    simp only [check, Allowed] at h ⊢
    cases hd : hasRuleId s.armedRules ruleId with
    | true => rfl
    | false => simp [hd] at h
  | translateTb startPc endPc enableGotoTb =>
    simp only [check, Allowed] at h ⊢
    by_cases hlt : startPc.toNat < endPc.toNat
    · simp only [hlt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      refine ⟨hlt, ?_⟩
      intro hov
      cases hen : enableGotoTb with
      | false => exact .inl rfl
      | true =>
        cases hall : s.rules.allowChainTbPastArmedPc with
        | true => exact .inr rfl
        | false => simp [hov, hen, hall] at h
    · simp [hlt] at h
  | executeStep insn appliedTransform? replayCount =>
    simp only [check, Allowed] at h ⊢
    cases hmv : insn.isValid with
    | false => simp [hmv] at h
    | true =>
      simp only [hmv, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hpc : insn.pc = s.currentPc
      · simp only [hpc, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at h
        refine ⟨(InstructionMetadata.isValid_iff insn).mp hmv, hpc, ?_⟩
        rw [hpc]
        cases hfind : findMatchingRule s.armedRules s.currentPc with
        | none =>
          simp only [hfind] at h ⊢
          cases appliedTransform? with
          | none =>
            simp only [Option.isNone_none, Bool.true_and] at h
            split at h
            · rename_i hr0
              exact ⟨rfl, beq_iff_eq.mp hr0⟩
            · cases h
          | some _ => simp at h
        | some r =>
          simp only [hfind] at h ⊢
          cases appliedTransform? with
          | none =>
            simp only at h ⊢
            split at h
            · rename_i hcond
              simp only [Bool.and_eq_true, beq_iff_eq] at hcond
              exact ⟨hcond.1.1, hcond.1.2, hcond.2⟩
            · cases h
          | some k =>
            simp only at h ⊢
            by_cases hk : k = r.mutation.kind
            · simp only [hk, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at h
              refine ⟨hk, ?_⟩
              cases hmut : r.mutation with
              | skip =>
                simp only [hmut] at h ⊢
                split at h
                · rename_i hr0; exact beq_iff_eq.mp hr0
                · cases h
              | replay count =>
                simp only [hmut] at h ⊢
                split at h
                · rename_i hcond
                  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hcond
                  exact ⟨hcond.1.1, hcond.1.2, hcond.2⟩
                · cases h
              | resultCorrupt destReg =>
                simp only [hmut] at h ⊢
                split at h
                · cases h
                · rename_i hr0
                  split at h
                  · rename_i hmem
                    exact ⟨by simpa [bne_iff_ne] using hr0, hmem⟩
                  · cases h
            · have hbne : (k != r.mutation.kind) = true := bne_iff_ne.mpr hk
              simp [hbne] at h
      · have hbne : (insn.pc != s.currentPc) = true := bne_iff_ne.mpr hpc
        simp [hbne] at h
  | recordEvidence ev =>
    simp only [check, Allowed] at h ⊢
    cases hv : ev.validate with
    | ok u => cases u; rfl
    | error _ => simp [hv] at h

/-- Total transition function of the instruction-boundary safety machine. -/
def apply (s : State) : Event → State
  | .armRule rule =>
    -- Arming a rule invalidates any cached TB overlapping the newly armed PC range.
    let keptPlans := s.tbPlans.filter (fun p => !rule.overlapsRange p.tbStartPc p.tbEndPc)
    { s with
      armedRules := rule :: s.armedRules
      tbPlans := keptPlans }
  | .disarmRule ruleId =>
    { s with armedRules := s.armedRules.filter (fun r => r.ruleId != ruleId) }
  | .translateTb startPc endPc enableGotoTb =>
    let armedOverlap := anyRuleOverlaps s.armedRules startPc endPc
    let plan : TbBoundaryPlan :=
      { tbStartPc := startPc
        tbEndPc := endPc
        gotoTbEnabled := enableGotoTb
        faultActiveMask :=
          if armedOverlap && !enableGotoTb then CRUCIBLE_FAULT_ACTIVE_INSTRUCTION else 0 }
    { s with tbPlans := plan :: s.tbPlans }
  | .executeStep insn appliedTransform? replayCount =>
    let nextPc := s.currentPc + UInt64.ofNat insn.insnLen
    let nextIcount := s.currentIcount + 1
    match appliedTransform? with
    | none =>
      let missed :=
        if (findMatchingRule s.armedRules insn.pc).isSome then s.missedTransforms + 1
        else s.missedTransforms
      { s with
        currentPc := nextPc
        currentIcount := nextIcount
        missedTransforms := missed }
    | some .skip =>
      { s with
        currentPc := nextPc
        currentIcount := nextIcount
        skipsApplied := s.skipsApplied + 1 }
    | some .replay =>
      { s with
        currentPc := nextPc
        currentIcount := nextIcount
        replaysApplied := s.replaysApplied + 1
        lastReplayCount := replayCount }
    | some .resultCorrupt =>
      { s with
        currentPc := nextPc
        currentIcount := nextIcount
        resultCorruptsApplied := s.resultCorruptsApplied + 1 }
  | .recordEvidence ev =>
    { s with evidenceLog := ev :: s.evidenceLog }

/-- Executable `StepMachine` packaging `Allowed`, `apply`, `check`, and `check_sound`. -/
def machine : StepMachine State Event Refusal where
  Allowed := Allowed
  apply := apply
  check := check
  check_sound := check_sound

/-- One-step transition relation of `machine`. -/
abbrev step (s t : State) : Prop :=
  machine.step s t

/-! ### Part 4: Inductive invariant (`Inv`) -/

/-- Inductive safety invariant holding in every state reachable from `State.init`. -/
structure Inv (s : State) : Prop where
  /-- Production strict rules are active. -/
  strictRules : s.rules = Rules.strict
  /-- Every armed rule has valid non-wrapping bounds and valid mutation parameters. -/
  rulesValid : ∀ r ∈ s.armedRules, r.Valid
  /-- No translated block covering an armed rule has `goto_tb` enabled, and every
  such block carries `CRUCIBLE_FAULT_ACTIVE_INSTRUCTION` in its fault mask. -/
  noChainedTbOverArmed :
    ∀ plan ∈ s.tbPlans, ∀ r ∈ s.armedRules,
      r.overlapsRange plan.tbStartPc plan.tbEndPc = true →
        plan.gotoTbEnabled = false ∧
          (plan.faultActiveMask &&& CRUCIBLE_FAULT_ACTIVE_INSTRUCTION) =
            CRUCIBLE_FAULT_ACTIVE_INSTRUCTION
  /-- Under strict rules, zero armed transforms are ever missed. -/
  noMissedTransforms : s.missedTransforms = 0
  /-- The most recent applied replay count never exceeds 256. -/
  lastReplayBounded : s.lastReplayCount ≤ FAULT_INSTRUCTION_MAX_REPLAY_COUNT
  /-- Every recorded `CRUCIEV1` evidence item satisfies full validation. -/
  evidenceValid : ∀ ev ∈ s.evidenceLog, ev.validate = .ok ()

/-- `Inv` holds in the initial state `State.init`. -/
theorem Inv.init : Inv State.init where
  strictRules := rfl
  rulesValid := by intro _ h; cases h
  noChainedTbOverArmed := by intro _ h; cases h
  noMissedTransforms := rfl
  lastReplayBounded := by decide
  evidenceValid := by intro _ h; cases h

/-- Every valid step of `machine` preserves `Inv`. -/
theorem Inv.preserve {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  dsimp only [step, StepMachine.step, StepOf, machine] at hstep
  rcases hstep with ⟨e, hall, rfl⟩
  cases e with
  | armRule rule =>
    rcases hall with ⟨hvalid, _⟩
    refine
      { strictRules := hinv.strictRules
        rulesValid := ?_
        noChainedTbOverArmed := ?_
        noMissedTransforms := hinv.noMissedTransforms
        lastReplayBounded := hinv.lastReplayBounded
        evidenceValid := hinv.evidenceValid }
    · intro r hr
      simp only [apply, List.mem_cons] at hr
      rcases hr with rfl | hr'
      · exact hvalid
      · exact hinv.rulesValid r hr'
    · intro plan hplan r hr hov
      simp only [apply, List.mem_filter, List.mem_cons, Bool.not_eq_true'] at hplan hr
      rcases hplan with ⟨hplanMem, hnotOvRule⟩
      rcases hr with rfl | hr'
      · rw [hov] at hnotOvRule
        cases hnotOvRule
      · exact hinv.noChainedTbOverArmed plan hplanMem r hr' hov
  | disarmRule ruleId =>
    refine
      { strictRules := hinv.strictRules
        rulesValid := ?_
        noChainedTbOverArmed := ?_
        noMissedTransforms := hinv.noMissedTransforms
        lastReplayBounded := hinv.lastReplayBounded
        evidenceValid := hinv.evidenceValid }
    · intro r hr
      simp only [apply, List.mem_filter] at hr
      exact hinv.rulesValid r hr.1
    · intro plan hplan r hr hov
      simp only [apply, List.mem_filter] at hr
      exact hinv.noChainedTbOverArmed plan hplan r hr.1 hov
  | translateTb startPc endPc enableGotoTb =>
    rcases hall with ⟨_, hguard⟩
    refine
      { strictRules := hinv.strictRules
        rulesValid := hinv.rulesValid
        noChainedTbOverArmed := ?_
        noMissedTransforms := hinv.noMissedTransforms
        lastReplayBounded := hinv.lastReplayBounded
        evidenceValid := hinv.evidenceValid }
    · intro plan hplan r hr hov
      simp only [apply, List.mem_cons] at hplan
      rcases hplan with rfl | hplanOld
      · have hany : anyRuleOverlaps s.armedRules startPc endPc = true := by
          unfold anyRuleOverlaps
          exact List.any_eq_true.mpr ⟨r, hr, hov⟩
        have hdis := hguard hany
        have hgotoFalse : enableGotoTb = false := by
          rcases hdis with hfalse | hweak
          · exact hfalse
          · rw [hinv.strictRules] at hweak
            cases hweak
        refine ⟨hgotoFalse, ?_⟩
        simp [hany, hgotoFalse, CRUCIBLE_FAULT_ACTIVE_INSTRUCTION]
      · exact hinv.noChainedTbOverArmed plan hplanOld r hr hov
  | executeStep insn appliedTransform? replayCount =>
    rcases hall with ⟨_, _, hmatch⟩
    cases appliedTransform? with
    | none =>
      have hnotMissed : (findMatchingRule s.armedRules insn.pc).isSome = false := by
        cases hf : findMatchingRule s.armedRules insn.pc with
        | none => rfl
        | some r =>
          simp only [hf] at hmatch
          have hweak := hmatch.1
          rw [hinv.strictRules] at hweak
          cases hweak
      refine
        { strictRules := hinv.strictRules
          rulesValid := hinv.rulesValid
          noChainedTbOverArmed := hinv.noChainedTbOverArmed
          noMissedTransforms := by
            simp only [apply, hnotMissed, Bool.false_eq_true, ↓reduceIte]
            exact hinv.noMissedTransforms
          lastReplayBounded := hinv.lastReplayBounded
          evidenceValid := hinv.evidenceValid }
    | some k =>
      cases k with
      | skip =>
        exact
          { strictRules := hinv.strictRules
            rulesValid := hinv.rulesValid
            noChainedTbOverArmed := hinv.noChainedTbOverArmed
            noMissedTransforms := hinv.noMissedTransforms
            lastReplayBounded := hinv.lastReplayBounded
            evidenceValid := hinv.evidenceValid }
      | replay =>
        have hbound : replayCount ≤ FAULT_INSTRUCTION_MAX_REPLAY_COUNT := by
          cases hf : findMatchingRule s.armedRules insn.pc with
          | none =>
            simp only [hf] at hmatch
            cases hmatch.1
          | some r =>
            simp only [hf] at hmatch
            rcases hmatch with ⟨hkind, hbody⟩
            cases hmut : r.mutation with
            | skip => simp [hmut, InstructionRuleMutation.kind] at hkind
            | resultCorrupt _ => simp [hmut, InstructionRuleMutation.kind] at hkind
            | replay count =>
              simp only [hmut] at hbody
              exact hbody.2.2
        exact
          { strictRules := hinv.strictRules
            rulesValid := hinv.rulesValid
            noChainedTbOverArmed := hinv.noChainedTbOverArmed
            noMissedTransforms := hinv.noMissedTransforms
            lastReplayBounded := hbound
            evidenceValid := hinv.evidenceValid }
      | resultCorrupt =>
        exact
          { strictRules := hinv.strictRules
            rulesValid := hinv.rulesValid
            noChainedTbOverArmed := hinv.noChainedTbOverArmed
            noMissedTransforms := hinv.noMissedTransforms
            lastReplayBounded := hinv.lastReplayBounded
            evidenceValid := hinv.evidenceValid }
  | recordEvidence ev =>
    refine
      { strictRules := hinv.strictRules
        rulesValid := hinv.rulesValid
        noChainedTbOverArmed := hinv.noChainedTbOverArmed
        noMissedTransforms := hinv.noMissedTransforms
        lastReplayBounded := hinv.lastReplayBounded
        evidenceValid := ?_ }
    intro x hx
    simp only [apply, List.mem_cons] at hx
    rcases hx with rfl | hx'
    · exact hall
    · exact hinv.evidenceValid x hx'

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (h : Star step State.init s) : Inv s :=
  Star.invariant (fun a b hi hs => @Inv.preserve a b hi hs) h Inv.init

/-! ## Section 5: Binary codec helper lemmas (pure standard axioms) -/

private theorem u8Byte_size (v : UInt8) : (u8Byte v).size = 1 := rfl
private theorem u16LE_size (v : UInt16) : (u16LE v).size = 2 := rfl
private theorem u32LE_size (v : UInt32) : (u32LE v).size = 4 := rfl
private theorem u64LE_size (v : UInt64) : (u64LE v).size = 8 := rfl

private theorem fixedBytes_size (n : Nat) (bs : ByteArray) : (fixedBytes n bs).size = n := by
  simp [fixedBytes, ByteArray.size]

private theorem zeroBytes_size (n : Nat) : (zeroBytes n).size = n := by
  simp [zeroBytes, ByteArray.size]

private theorem portIoMagic_size : FAULT_INSTRUCTION_PORT_IO_EVIDENCE_MAGIC_V1.size = 8 := rfl
private theorem insnEvMagic_size : FAULT_INSTRUCTION_EVIDENCE_MAGIC_V1.size = 8 := rfl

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
  have combine : ∀ (k : Nat),
      (v.toNat % 2 ^ k) ||| (((v.toNat / 2 ^ k) % 2 ^ 8) <<< k) = v.toNat % 2 ^ (k + 8) := by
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
  have combine : ∀ (k : Nat),
      (v.toNat % 2 ^ k) ||| (((v.toNat / 2 ^ k) % 2 ^ 8) <<< k) = v.toNat % 2 ^ (k + 8) := by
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

private theorem byteAt_u8_head (v : UInt8) (rest : ByteArray) :
    byteAt (u8Byte v ++ rest) 0 = v := by
  rw [byteAt_append_left (u8Byte v) rest 0 (by rw [u8Byte_size]; decide)]
  rfl

private theorem readU16LE_skip (a b : ByteArray) (off : Nat) (h : a.size <= off) :
    readU16LE (a ++ b) off = readU16LE b (off - a.size) := by
  unfold readU16LE
  rw [byteAt_append_right a b off h, byteAt_append_right a b (off + 1) (by omega)]
  have e1 : off + 1 - a.size = off - a.size + 1 := by omega
  rw [e1]

private theorem readU16LE_head (v : UInt16) (rest : ByteArray) :
    readU16LE (u16LE v ++ rest) 0 = v := by
  unfold readU16LE
  rw [byteAt_append_left (u16LE v) rest 0 (by rw [u16LE_size]; decide),
      byteAt_append_left (u16LE v) rest 1 (by rw [u16LE_size]; decide)]
  exact u16_of_le_bytes v

private theorem readU16LE_left (a b : ByteArray) (off : Nat) (h : off + 2 <= a.size) :
    readU16LE (a ++ b) off = readU16LE a off := by
  unfold readU16LE
  rw [byteAt_append_left a b off (by omega),
      byteAt_append_left a b (off + 1) (by omega)]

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

private theorem readU32LE_left (a b : ByteArray) (off : Nat) (h : off + 4 <= a.size) :
    readU32LE (a ++ b) off = readU32LE a off := by
  unfold readU32LE
  rw [byteAt_append_left a b off (by omega),
      byteAt_append_left a b (off + 1) (by omega),
      byteAt_append_left a b (off + 2) (by omega),
      byteAt_append_left a b (off + 3) (by omega)]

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

private theorem readU64LE_left (a b : ByteArray) (off : Nat) (h : off + 8 <= a.size) :
    readU64LE (a ++ b) off = readU64LE a off := by
  unfold readU64LE
  rw [byteAt_append_left a b off (by omega),
      byteAt_append_left a b (off + 1) (by omega),
      byteAt_append_left a b (off + 2) (by omega),
      byteAt_append_left a b (off + 3) (by omega),
      byteAt_append_left a b (off + 4) (by omega),
      byteAt_append_left a b (off + 5) (by omega),
      byteAt_append_left a b (off + 6) (by omega),
      byteAt_append_left a b (off + 7) (by omega)]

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

private theorem readFixed_left (a b : ByteArray) (off n : Nat) (h : off + n <= a.size) :
    readFixed (a ++ b) off n = readFixed a off n := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed]
  · intro i hi1 _
    have hi : i < n := by simpa [readFixed] using hi1
    simp only [readFixed, Array.getElem_ofFn]
    rw [byteAt_append_left a b (off + i) (by omega)]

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

private theorem allZeroRange_left (a b : ByteArray) (off n : Nat) (h : off + n <= a.size) :
    allZeroRange (a ++ b) off n = allZeroRange a off n := by
  apply Bool.eq_iff_iff.mpr
  simp only [allZeroRange, List.all_eq_true, List.mem_range]
  constructor
  · intro hall i hi
    rw [← byteAt_append_left a b (off + i) (by omega)]
    exact hall i hi
  · intro hall i hi
    rw [byteAt_append_left a b (off + i) (by omega)]
    exact hall i hi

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

private theorem byteAt_u8_of_chunks (pre post : List ByteArray) (v : UInt8) (off : Nat)
    (hoff : (concatBytes pre).size = off) :
    byteAt (concatBytes (pre ++ u8Byte v :: post)) off = v := by
  rw [concatBytes_append, concatBytes, byteAt_append_right _ _ _ (by omega), hoff, Nat.sub_self]
  exact byteAt_u8_head v (concatBytes post)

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

private theorem allZeroRange_u32_of_chunks (pre post : List ByteArray) (off : Nat)
    (hoff : (concatBytes pre).size = off) :
    allZeroRange (concatBytes (pre ++ u32LE 0 :: post)) off 4 = true := by
  rw [concatBytes_append, concatBytes, allZeroRange_skip _ _ _ _ (by omega), hoff, Nat.sub_self]
  exact allZeroRange_u32_zero_head (concatBytes post)

private theorem readFixed_fixedBytes_prefix (bs : ByteArray) (k n : Nat)
    (hsz : bs.size = k) (hle : k <= n) :
    readFixed (fixedBytes n bs) 0 k = bs := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed, hsz]
  · intro i hi1 _
    have hi : i < k := by simpa [readFixed] using hi1
    have hltN : i < (fixedBytes n bs).size := by rw [fixedBytes_size]; omega
    have hltBs : i < bs.size := by rw [hsz]; exact hi
    simp only [readFixed, Array.getElem_ofFn, Nat.zero_add]
    unfold byteAt
    simp only [hltN, ↓reduceDIte]
    change (Array.ofFn (n := n) fun ⟨j, _⟩ => byteAt bs j)[i]'(by simp; omega) = bs.data[i]'hltBs
    simp only [Array.getElem_ofFn]
    unfold byteAt
    simp only [hltBs, ↓reduceDIte]
    rfl

private theorem allZeroRange_fixedBytes_tail (bs : ByteArray) (k n : Nat)
    (hsz : bs.size = k) (hle : k <= n) :
    allZeroRange (fixedBytes n bs) k (n - k) = true := by
  unfold allZeroRange
  rw [List.all_eq_true]
  intro i hi
  rw [List.mem_range] at hi
  have hltN : k + i < (fixedBytes n bs).size := by rw [fixedBytes_size]; omega
  have hgeBs : ¬ (k + i < bs.size) := by rw [hsz]; omega
  unfold byteAt
  simp only [hltN, ↓reduceDIte]
  change (Array.ofFn (n := n) fun ⟨j, _⟩ => byteAt bs j)[k + i]'(by simp; omega) == 0
  simp only [Array.getElem_ofFn]
  unfold byteAt
  simp only [hgeBs, ↓reduceDIte, beq_self_eq_true]

private theorem readFixed_readFixed_prefix (bs : ByteArray) (m n : Nat) (hle : n <= m) :
    readFixed (readFixed bs 0 m) 0 n = readFixed bs 0 n := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed]
  · intro i hi1 _
    have hi : i < n := by simpa [readFixed] using hi1
    have hltM : i < (readFixed bs 0 m).size := by simp [readFixed, ByteArray.size]; omega
    have h1 : (readFixed (readFixed bs 0 m) 0 n).data[i]'hi1 =
        byteAt (readFixed bs 0 m) i := by
      simp [readFixed]
    have h2 : (readFixed bs 0 n).data[i]'(by simpa [readFixed] using hi1) = byteAt bs i := by
      simp [readFixed]
    rw [h1, h2]
    unfold byteAt
    simp only [hltM, ↓reduceDIte]
    change (Array.ofFn (n := m) fun ⟨j, _⟩ => byteAt bs (0 + j))[i]'(by simp; omega) =
      byteAt bs i
    simp [Array.getElem_ofFn]

local instance : LawfulBEq ByteArray where
  eq_of_beq {a b} h := by
    cases a with | mk da =>
    cases b with | mk db =>
    change (da == db) = true at h
    exact congrArg ByteArray.mk (eq_of_beq h)
  rfl {a} := by
    cases a with | mk da =>
    exact beq_self_eq_true da

/-! ## Section 6: Public size, roundtrip, fail-closed, safety, liveness, and counterexample theorems -/

private theorem encodeHdrBlock0_size (h : FaultInstructionEvidenceHeaderV1) :
    (encodeHdrBlock0 h).size = 64 := by
  simp [encodeHdrBlock0, concatBytes, ByteArray.size_append,
        insnEvMagic_size, u16LE_size, u32LE_size, u64LE_size]

private theorem encodeHdrBlock1_size (h : FaultInstructionEvidenceHeaderV1) :
    (encodeHdrBlock1 h).size = 128 := by
  simp [encodeHdrBlock1, concatBytes, ByteArray.size_append,
        u32LE_size, fixedBytes_size, zeroBytes_size]

private theorem encodeHdrBlock2_size (h : FaultInstructionEvidenceHeaderV1) :
    (encodeHdrBlock2 h).size = 288 := by
  simp [encodeHdrBlock2, concatBytes, ByteArray.size_append, fixedBytes_size]

private theorem encodeHdrBlock3_size (h : FaultInstructionEvidenceHeaderV1) :
    (encodeHdrBlock3 h).size = 48 := by
  simp [encodeHdrBlock3, concatBytes, ByteArray.size_append, u64LE_size]

private theorem encodeHdrBlock4_size (h : FaultInstructionEvidenceHeaderV1) :
    (encodeHdrBlock4 h).size = 80 := by
  simp [encodeHdrBlock4, concatBytes, ByteArray.size_append, u32LE_size, fixedBytes_size]

/-- `encodePortIoHeader` always produces an exact 56-byte `CRUCIOP1` header. -/
theorem portIoHeader_size (h : FaultInstructionPortIoHeaderV1) :
    (encodePortIoHeader h).size = 56 := by
  simp [encodePortIoHeader, concatBytes, ByteArray.size_append,
        portIoMagic_size, u16LE_size, u32LE_size, fixedBytes_size]

/-- `encodePortIoEntry` always produces an exact 24-byte `CRUCIOP1` entry. -/
theorem portIoEntry_size (e : FaultInstructionPortIoEntryV1) :
    (encodePortIoEntry e).size = 24 := by
  simp [encodePortIoEntry, concatBytes, ByteArray.size_append,
        u8Byte_size, u32LE_size, fixedBytes_size]

/-- `encodeInstructionEvidenceHeader` always produces an exact 608-byte `CRUCIEV1` header. -/
theorem instructionEvidenceHeader_size (h : FaultInstructionEvidenceHeaderV1) :
    (encodeInstructionEvidenceHeader h).size = 608 := by
  simp [encodeInstructionEvidenceHeader, concatBytes, ByteArray.size_append,
        encodeHdrBlock0_size, encodeHdrBlock1_size, encodeHdrBlock2_size,
        encodeHdrBlock3_size, encodeHdrBlock4_size]

section RoundtripProofs

attribute [local simp]
  concatBytes ByteArray.size_append
  u8Byte_size u16LE_size u32LE_size u64LE_size
  fixedBytes_size zeroBytes_size
  portIoMagic_size insnEvMagic_size
  encodeHdrBlock0_size encodeHdrBlock1_size encodeHdrBlock2_size
  encodeHdrBlock3_size encodeHdrBlock4_size

/-- Lossless 56-byte `CRUCIOP1` header encode/decode roundtrip. -/
theorem portIoHeader_roundtrip (h : FaultInstructionPortIoHeaderV1) (hwf : h.WellFormed) :
    decodePortIoHeader (encodePortIoHeader h) = .ok h := by
  rcases hwf with ⟨hval, hsha⟩
  have hsz : (encodePortIoHeader h).size = FAULT_INSTRUCTION_PORT_IO_EVIDENCE_HEADER_V1_BYTES :=
    portIoHeader_size h
  have hmagic : readFixed (encodePortIoHeader h) 0 8 =
      FAULT_INSTRUCTION_PORT_IO_EVIDENCE_MAGIC_V1 :=
    readFixed_head _ _ 8 portIoMagic_size
  have f8 : readU16LE (encodePortIoHeader h) 8 = h.version :=
    readU16LE_of_chunks [_] _ _ 8 (by simp)
  have f10 : readU16LE (encodePortIoHeader h) 10 = h.entrySize :=
    readU16LE_of_chunks [_, _] _ _ 10 (by simp)
  have f12 : readU32LE (encodePortIoHeader h) 12 = h.entryCount :=
    readU32LE_of_chunks [_, _, _] _ _ 12 (by simp)
  have f16 : readU32LE (encodePortIoHeader h) 16 = h.byteCount :=
    readU32LE_of_chunks [_, _, _, _] _ _ 16 (by simp)
  have f20 : allZeroRange (encodePortIoHeader h) 20 4 = true :=
    allZeroRange_u32_of_chunks [_, _, _, _, _] _ 20 (by simp)
  have f24 : readFixed (encodePortIoHeader h) 24 32 = h.entriesSha256 :=
    readFixed_of_chunks [_, _, _, _, _, _] _ _ 24 32 (by simp) hsha
  unfold decodePortIoHeader
  simp only [hsz, hmagic, f8, f10, f12, f16, f20, f24,
    bne_self_eq_false, Bool.not_true, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure, hval]

/-- Lossless 24-byte `CRUCIOP1` entry encode/decode roundtrip. -/
theorem portIoEntry_roundtrip (e : FaultInstructionPortIoEntryV1) (hwf : e.WellFormed) :
    decodePortIoEntry (encodePortIoEntry e) = .ok e := by
  have hsz : (encodePortIoEntry e).size = FAULT_INSTRUCTION_PORT_IO_EVIDENCE_ENTRY_V1_BYTES :=
    portIoEntry_size e
  have hle16 : e.value.size ≤ 16 := by rcases hwf with h | h | h <;> omega
  have hvalidSz : FaultInstructionPortIoEntryV1.validSize e.value.size = true := by
    rcases hwf with h | h | h <;> simp [FaultInstructionPortIoEntryV1.validSize, h]
  have hnatMod : (UInt8.ofNat e.value.size).toNat = e.value.size := by
    rcases hwf with h | h | h <;> simp [h]
  have f0 : byteAt (encodePortIoEntry e) 0 = e.direction.toU8 :=
    byteAt_u8_of_chunks [] _ _ 0 (by simp)
  have f1 : byteAt (encodePortIoEntry e) 1 = UInt8.ofNat e.value.size :=
    byteAt_u8_of_chunks [_] _ _ 1 (by simp)
  have f2 : byteAt (encodePortIoEntry e) 2 = (if e.completed then 1 else 0) :=
    byteAt_u8_of_chunks [_, _] _ _ 2 (by simp)
  have f3 : byteAt (encodePortIoEntry e) 3 = 0 :=
    byteAt_u8_of_chunks [_, _, _] _ _ 3 (by simp)
  have f4 : readU32LE (encodePortIoEntry e) 4 = e.port :=
    readU32LE_of_chunks [_, _, _, _] _ _ 4 (by simp)
  have f8 : readFixed (encodePortIoEntry e) 8 e.value.size = e.value := by
    unfold encodePortIoEntry
    have heq : concatBytes
        [u8Byte e.direction.toU8, u8Byte (UInt8.ofNat e.value.size),
         u8Byte (if e.completed then 1 else 0), u8Byte 0, u32LE e.port,
         fixedBytes 16 e.value] =
        concatBytes [u8Byte e.direction.toU8, u8Byte (UInt8.ofNat e.value.size),
          u8Byte (if e.completed then 1 else 0), u8Byte 0, u32LE e.port] ++
        (fixedBytes 16 e.value ++ ByteArray.empty) := by
      simp [ByteArray.append_assoc]
    rw [heq, readFixed_skip _ _ 8 e.value.size (by simp)]
    have hpre : (concatBytes [u8Byte e.direction.toU8, u8Byte (UInt8.ofNat e.value.size),
        u8Byte (if e.completed then 1 else 0), u8Byte 0, u32LE e.port]).size = 8 := by simp
    rw [hpre, Nat.sub_self, ByteArray.append_empty]
    exact readFixed_fixedBytes_prefix e.value e.value.size 16 rfl hle16
  have ftail : allZeroRange (encodePortIoEntry e) (8 + e.value.size) (16 - e.value.size) = true := by
    unfold encodePortIoEntry
    have heq : concatBytes
        [u8Byte e.direction.toU8, u8Byte (UInt8.ofNat e.value.size),
         u8Byte (if e.completed then 1 else 0), u8Byte 0, u32LE e.port,
         fixedBytes 16 e.value] =
        concatBytes [u8Byte e.direction.toU8, u8Byte (UInt8.ofNat e.value.size),
          u8Byte (if e.completed then 1 else 0), u8Byte 0, u32LE e.port] ++
        (fixedBytes 16 e.value ++ ByteArray.empty) := by
      simp [ByteArray.append_assoc]
    rw [heq, allZeroRange_skip _ _ (8 + e.value.size) (16 - e.value.size) (by simp)]
    have hpre : (concatBytes [u8Byte e.direction.toU8, u8Byte (UInt8.ofNat e.value.size),
        u8Byte (if e.completed then 1 else 0), u8Byte 0, u32LE e.port]).size = 8 := by simp
    rw [hpre, Nat.add_sub_cancel_left, ByteArray.append_empty]
    exact allZeroRange_fixedBytes_tail e.value e.value.size 16 rfl hle16
  have hcompLe : ¬ ((if e.completed then (1 : UInt8) else 0) > 1) := by
    cases e.completed <;> decide
  have hcompEq : ((if e.completed then (1 : UInt8) else 0) == 1) = e.completed := by
    cases e.completed <;> decide
  unfold decodePortIoEntry
  simp only [hsz, f0, f1, f2, f3, f4, hnatMod, f8, ftail, hvalidSz, hcompLe, hcompEq,
    portIoDirection_wire_roundtrip, bne_self_eq_false, Bool.not_true,
    Bool.false_or, Bool.false_eq_true, decide_false, ↓reduceIte,
    bind, Except.bind, pure, Except.pure]

/-! ### Block projection helpers for 608-byte `CRUCIEV1` header roundtrip -/

private theorem hdr_block0_readU16 (h : FaultInstructionEvidenceHeaderV1) (off : Nat)
    (hoff : off + 2 <= 64) :
    readU16LE (encodeInstructionEvidenceHeader h) off = readU16LE (encodeHdrBlock0 h) off := by
  unfold encodeInstructionEvidenceHeader concatBytes
  exact readU16LE_left _ _ off (by rw [encodeHdrBlock0_size]; exact hoff)

private theorem hdr_block0_readU32 (h : FaultInstructionEvidenceHeaderV1) (off : Nat)
    (hoff : off + 4 <= 64) :
    readU32LE (encodeInstructionEvidenceHeader h) off = readU32LE (encodeHdrBlock0 h) off := by
  unfold encodeInstructionEvidenceHeader concatBytes
  exact readU32LE_left _ _ off (by rw [encodeHdrBlock0_size]; exact hoff)

private theorem hdr_block0_readU64 (h : FaultInstructionEvidenceHeaderV1) (off : Nat)
    (hoff : off + 8 <= 64) :
    readU64LE (encodeInstructionEvidenceHeader h) off = readU64LE (encodeHdrBlock0 h) off := by
  unfold encodeInstructionEvidenceHeader concatBytes
  exact readU64LE_left _ _ off (by rw [encodeHdrBlock0_size]; exact hoff)

private theorem hdr_block0_readFixed (h : FaultInstructionEvidenceHeaderV1) (off n : Nat)
    (hoff : off + n <= 64) :
    readFixed (encodeInstructionEvidenceHeader h) off n = readFixed (encodeHdrBlock0 h) off n := by
  unfold encodeInstructionEvidenceHeader concatBytes
  exact readFixed_left _ _ off n (by rw [encodeHdrBlock0_size]; exact hoff)

private theorem hdr_block1_readU32 (h : FaultInstructionEvidenceHeaderV1) (off : Nat)
    (hoff : off + 4 <= 128) :
    readU32LE (encodeInstructionEvidenceHeader h) (64 + off) =
      readU32LE (encodeHdrBlock1 h) off := by
  unfold encodeInstructionEvidenceHeader concatBytes
  rw [readU32LE_skip _ _ (64 + off) (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size, Nat.add_sub_cancel_left]
  exact readU32LE_left _ _ off (by rw [encodeHdrBlock1_size]; exact hoff)

private theorem hdr_block1_readFixed (h : FaultInstructionEvidenceHeaderV1) (off n : Nat)
    (hoff : off + n <= 128) :
    readFixed (encodeInstructionEvidenceHeader h) (64 + off) n =
      readFixed (encodeHdrBlock1 h) off n := by
  unfold encodeInstructionEvidenceHeader concatBytes
  rw [readFixed_skip _ _ (64 + off) n (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size, Nat.add_sub_cancel_left]
  exact readFixed_left _ _ off n (by rw [encodeHdrBlock1_size]; exact hoff)

private theorem hdr_block1_allZero (h : FaultInstructionEvidenceHeaderV1) (off n : Nat)
    (hoff : off + n <= 128) :
    allZeroRange (encodeInstructionEvidenceHeader h) (64 + off) n =
      allZeroRange (encodeHdrBlock1 h) off n := by
  unfold encodeInstructionEvidenceHeader concatBytes
  rw [allZeroRange_skip _ _ (64 + off) n (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size, Nat.add_sub_cancel_left]
  exact allZeroRange_left _ _ off n (by rw [encodeHdrBlock1_size]; exact hoff)

private theorem hdr_block2_readFixed (h : FaultInstructionEvidenceHeaderV1) (off n : Nat)
    (hoff : off + n <= 288) :
    readFixed (encodeInstructionEvidenceHeader h) (192 + off) n =
      readFixed (encodeHdrBlock2 h) off n := by
  simp only [encodeInstructionEvidenceHeader, concatBytes]
  rw [readFixed_skip _ _ (192 + off) n (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size]
  have h1 : 192 + off - 64 = 128 + off := by omega
  rw [h1, readFixed_skip _ _ (128 + off) n (by rw [encodeHdrBlock1_size]; omega),
      encodeHdrBlock1_size, Nat.add_sub_cancel_left]
  exact readFixed_left _ _ off n (by rw [encodeHdrBlock2_size]; exact hoff)

private theorem hdr_block3_readU64 (h : FaultInstructionEvidenceHeaderV1) (off : Nat)
    (hoff : off + 8 <= 48) :
    readU64LE (encodeInstructionEvidenceHeader h) (480 + off) =
      readU64LE (encodeHdrBlock3 h) off := by
  simp only [encodeInstructionEvidenceHeader, concatBytes]
  rw [readU64LE_skip _ _ (480 + off) (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size]
  have h1 : 480 + off - 64 = 416 + off := by omega
  rw [h1, readU64LE_skip _ _ (416 + off) (by rw [encodeHdrBlock1_size]; omega),
      encodeHdrBlock1_size]
  have h2 : 416 + off - 128 = 288 + off := by omega
  rw [h2, readU64LE_skip _ _ (288 + off) (by rw [encodeHdrBlock2_size]; omega),
      encodeHdrBlock2_size, Nat.add_sub_cancel_left]
  exact readU64LE_left _ _ off (by rw [encodeHdrBlock3_size]; exact hoff)

private theorem hdr_block4_readU32 (h : FaultInstructionEvidenceHeaderV1) (off : Nat)
    (hoff : off + 4 <= 80) :
    readU32LE (encodeInstructionEvidenceHeader h) (528 + off) =
      readU32LE (encodeHdrBlock4 h) off := by
  simp only [encodeInstructionEvidenceHeader, concatBytes]
  rw [readU32LE_skip _ _ (528 + off) (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size]
  have h1 : 528 + off - 64 = 464 + off := by omega
  rw [h1, readU32LE_skip _ _ (464 + off) (by rw [encodeHdrBlock1_size]; omega),
      encodeHdrBlock1_size]
  have h2 : 464 + off - 128 = 336 + off := by omega
  rw [h2, readU32LE_skip _ _ (336 + off) (by rw [encodeHdrBlock2_size]; omega),
      encodeHdrBlock2_size]
  have h3 : 336 + off - 288 = 48 + off := by omega
  rw [h3, readU32LE_skip _ _ (48 + off) (by rw [encodeHdrBlock3_size]; omega),
      encodeHdrBlock3_size, Nat.add_sub_cancel_left]
  exact readU32LE_left _ _ off (by rw [encodeHdrBlock4_size]; exact hoff)

private theorem hdr_block4_readFixed (h : FaultInstructionEvidenceHeaderV1) (off n : Nat)
    (hoff : off + n <= 80) :
    readFixed (encodeInstructionEvidenceHeader h) (528 + off) n =
      readFixed (encodeHdrBlock4 h) off n := by
  simp only [encodeInstructionEvidenceHeader, concatBytes]
  rw [readFixed_skip _ _ (528 + off) n (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size]
  have h1 : 528 + off - 64 = 464 + off := by omega
  rw [h1, readFixed_skip _ _ (464 + off) n (by rw [encodeHdrBlock1_size]; omega),
      encodeHdrBlock1_size]
  have h2 : 464 + off - 128 = 336 + off := by omega
  rw [h2, readFixed_skip _ _ (336 + off) n (by rw [encodeHdrBlock2_size]; omega),
      encodeHdrBlock2_size]
  have h3 : 336 + off - 288 = 48 + off := by omega
  rw [h3, readFixed_skip _ _ (48 + off) n (by rw [encodeHdrBlock3_size]; omega),
      encodeHdrBlock3_size, Nat.add_sub_cancel_left]
  exact readFixed_left _ _ off n (by rw [encodeHdrBlock4_size]; exact hoff)

private theorem hdr_block4_allZero (h : FaultInstructionEvidenceHeaderV1) (off n : Nat)
    (hoff : off + n <= 80) :
    allZeroRange (encodeInstructionEvidenceHeader h) (528 + off) n =
      allZeroRange (encodeHdrBlock4 h) off n := by
  simp only [encodeInstructionEvidenceHeader, concatBytes]
  rw [allZeroRange_skip _ _ (528 + off) n (by rw [encodeHdrBlock0_size]; omega),
      encodeHdrBlock0_size]
  have h1 : 528 + off - 64 = 464 + off := by omega
  rw [h1, allZeroRange_skip _ _ (464 + off) n (by rw [encodeHdrBlock1_size]; omega),
      encodeHdrBlock1_size]
  have h2 : 464 + off - 128 = 336 + off := by omega
  rw [h2, allZeroRange_skip _ _ (336 + off) n (by rw [encodeHdrBlock2_size]; omega),
      encodeHdrBlock2_size]
  have h3 : 336 + off - 288 = 48 + off := by omega
  rw [h3, allZeroRange_skip _ _ (48 + off) n (by rw [encodeHdrBlock3_size]; omega),
      encodeHdrBlock3_size, Nat.add_sub_cancel_left]
  exact allZeroRange_left _ _ off n (by rw [encodeHdrBlock4_size]; exact hoff)

/-- Lossless 608-byte `CRUCIEV1` header encode/decode roundtrip. -/
theorem instructionEvidenceHeader_roundtrip (h : FaultInstructionEvidenceHeaderV1)
    (hwf : h.WellFormed) :
    decodeInstructionEvidenceHeader (encodeInstructionEvidenceHeader h) = .ok h := by
  rcases hwf with
    ⟨hval, hins, hbef, haft, hman, hcp0, hcp1, hbram, haram, hbdev, hadev, hbcpu, hacpu, hinp, hmat⟩
  have hsz : (encodeInstructionEvidenceHeader h).size =
      FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES := instructionEvidenceHeader_size h
  -- Block 0 (`0..64`)
  have f0 : readFixed (encodeInstructionEvidenceHeader h) 0 8 =
      FAULT_INSTRUCTION_EVIDENCE_MAGIC_V1 := by
    rw [hdr_block0_readFixed h 0 8 (by decide)]
    exact readFixed_head _ _ 8 insnEvMagic_size
  have f8 : readU16LE (encodeInstructionEvidenceHeader h) 8 = h.version := by
    rw [hdr_block0_readU16 h 8 (by decide)]
    exact readU16LE_of_chunks [_] _ _ 8 (by simp)
  have f10 : readU16LE (encodeInstructionEvidenceHeader h) 10 = h.architecture.toU16 := by
    rw [hdr_block0_readU16 h 10 (by decide)]
    exact readU16LE_of_chunks [_, _] _ _ 10 (by simp)
  have f12 : readU32LE (encodeInstructionEvidenceHeader h) 12 = h.mutationKind.toU32 := by
    rw [hdr_block0_readU32 h 12 (by decide)]
    exact readU32LE_of_chunks [_, _, _] _ _ 12 (by simp)
  have f16 : readU32LE (encodeInstructionEvidenceHeader h) 16 = h.replayOrdinal := by
    rw [hdr_block0_readU32 h 16 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _] _ _ 16 (by simp)
  have f20 : readU32LE (encodeInstructionEvidenceHeader h) 20 = h.replayTotal := by
    rw [hdr_block0_readU32 h 20 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _] _ _ 20 (by simp)
  have f24 : readU32LE (encodeInstructionEvidenceHeader h) 24 = h.opcodeClass := by
    rw [hdr_block0_readU32 h 24 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _, _] _ _ 24 (by simp)
  have f28 : readU32LE (encodeInstructionEvidenceHeader h) 28 = h.flags := by
    rw [hdr_block0_readU32 h 28 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _, _, _] _ _ 28 (by simp)
  have f32 : readU64LE (encodeInstructionEvidenceHeader h) 32 = h.pc := by
    rw [hdr_block0_readU64 h 32 (by decide)]
    exact readU64LE_of_chunks [_, _, _, _, _, _, _, _] _ _ 32 (by simp)
  have f40 : readU64LE (encodeInstructionEvidenceHeader h) 40 = h.physicalAddress := by
    rw [hdr_block0_readU64 h 40 (by decide)]
    exact readU64LE_of_chunks [_, _, _, _, _, _, _, _, _] _ _ 40 (by simp)
  have f48 : readU64LE (encodeInstructionEvidenceHeader h) 48 = h.observedIcount := by
    rw [hdr_block0_readU64 h 48 (by decide)]
    exact readU64LE_of_chunks [_, _, _, _, _, _, _, _, _, _] _ _ 48 (by simp)
  have f56 : readU32LE (encodeInstructionEvidenceHeader h) 56 = h.instructionLen := by
    rw [hdr_block0_readU32 h 56 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _] _ _ 56 (by simp)
  have f60 : readU32LE (encodeInstructionEvidenceHeader h) 60 = h.detailLen := by
    rw [hdr_block0_readU32 h 60 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _, _, _, _, _, _, _, _] _ _ 60 (by simp)
  -- Block 1 (`64..192`)
  have f64 : readFixed (encodeInstructionEvidenceHeader h) 64 32 = h.instructionSha256 := by
    rw [hdr_block1_readFixed h 0 32 (by decide)]
    exact readFixed_of_chunks [] _ _ 0 32 (by simp) hins
  have f96 : readFixed (encodeInstructionEvidenceHeader h) 96 32 = h.beforeStateSha256 := by
    rw [hdr_block1_readFixed h 32 32 (by decide)]
    exact readFixed_of_chunks [_] _ _ 32 32 (by simp) hbef
  have f128 : readFixed (encodeInstructionEvidenceHeader h) 128 32 = h.afterStateSha256 := by
    rw [hdr_block1_readFixed h 64 32 (by decide)]
    exact readFixed_of_chunks [_, _] _ _ 64 32 (by simp) haft
  have f160 : readU32LE (encodeInstructionEvidenceHeader h) 160 = h.vcpuIndex := by
    rw [hdr_block1_readU32 h 96 (by decide)]
    exact readU32LE_of_chunks [_, _, _] _ _ 96 (by simp)
  have f164 : readU32LE (encodeInstructionEvidenceHeader h) 164 = h.destinationCount := by
    rw [hdr_block1_readU32 h 100 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _] _ _ 100 (by simp)
  have f168 : readU32LE (encodeInstructionEvidenceHeader h) 168 = h.dest0 := by
    rw [hdr_block1_readU32 h 104 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _] _ _ 104 (by simp)
  have f172 : readU32LE (encodeInstructionEvidenceHeader h) 172 = h.dest1 := by
    rw [hdr_block1_readU32 h 108 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _, _] _ _ 108 (by simp)
  have f176 : readU32LE (encodeInstructionEvidenceHeader h) 176 = h.dest2 := by
    rw [hdr_block1_readU32 h 112 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _, _, _] _ _ 112 (by simp)
  have f180 : readU32LE (encodeInstructionEvidenceHeader h) 180 = h.dest3 := by
    rw [hdr_block1_readU32 h 116 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _, _, _, _, _] _ _ 116 (by simp)
  have f184 : allZeroRange (encodeInstructionEvidenceHeader h) 184 8 = true := by
    rw [hdr_block1_allZero h 120 8 (by decide)]
    exact allZeroRange_zeroBytes_of_chunks [_, _, _, _, _, _, _, _, _] _ 120 8 (by simp)
  -- Block 2 (`192..480`)
  have f192 : readFixed (encodeInstructionEvidenceHeader h) 192 32 = h.manifestSha256 := by
    rw [hdr_block2_readFixed h 0 32 (by decide)]
    exact readFixed_of_chunks [] _ _ 0 32 (by simp) hman
  have f224 : readFixed (encodeInstructionEvidenceHeader h) 224 32 = h.codePage0Sha256 := by
    rw [hdr_block2_readFixed h 32 32 (by decide)]
    exact readFixed_of_chunks [_] _ _ 32 32 (by simp) hcp0
  have f256 : readFixed (encodeInstructionEvidenceHeader h) 256 32 = h.codePage1Sha256 := by
    rw [hdr_block2_readFixed h 64 32 (by decide)]
    exact readFixed_of_chunks [_, _] _ _ 64 32 (by simp) hcp1
  have f288 : readFixed (encodeInstructionEvidenceHeader h) 288 32 = h.beforeRamSha256 := by
    rw [hdr_block2_readFixed h 96 32 (by decide)]
    exact readFixed_of_chunks [_, _, _] _ _ 96 32 (by simp) hbram
  have f320 : readFixed (encodeInstructionEvidenceHeader h) 320 32 = h.afterRamSha256 := by
    rw [hdr_block2_readFixed h 128 32 (by decide)]
    exact readFixed_of_chunks [_, _, _, _] _ _ 128 32 (by simp) haram
  have f352 : readFixed (encodeInstructionEvidenceHeader h) 352 32 = h.beforeDeviceSha256 := by
    rw [hdr_block2_readFixed h 160 32 (by decide)]
    exact readFixed_of_chunks [_, _, _, _, _] _ _ 160 32 (by simp) hbdev
  have f384 : readFixed (encodeInstructionEvidenceHeader h) 384 32 = h.afterDeviceSha256 := by
    rw [hdr_block2_readFixed h 192 32 (by decide)]
    exact readFixed_of_chunks [_, _, _, _, _, _] _ _ 192 32 (by simp) hadev
  have f416 : readFixed (encodeInstructionEvidenceHeader h) 416 32 = h.beforeCpuSha256 := by
    rw [hdr_block2_readFixed h 224 32 (by decide)]
    exact readFixed_of_chunks [_, _, _, _, _, _, _] _ _ 224 32 (by simp) hbcpu
  have f448 : readFixed (encodeInstructionEvidenceHeader h) 448 32 = h.afterCpuSha256 := by
    rw [hdr_block2_readFixed h 256 32 (by decide)]
    exact readFixed_of_chunks [_, _, _, _, _, _, _, _] _ _ 256 32 (by simp) hacpu
  -- Block 3 (`480..528`)
  have f480 : readU64LE (encodeInstructionEvidenceHeader h) 480 = h.beforeRamBytes := by
    rw [hdr_block3_readU64 h 0 (by decide)]
    exact readU64LE_of_chunks [] _ _ 0 (by simp)
  have f488 : readU64LE (encodeInstructionEvidenceHeader h) 488 = h.afterRamBytes := by
    rw [hdr_block3_readU64 h 8 (by decide)]
    exact readU64LE_of_chunks [_] _ _ 8 (by simp)
  have f496 : readU64LE (encodeInstructionEvidenceHeader h) 496 = h.beforeDeviceBytes := by
    rw [hdr_block3_readU64 h 16 (by decide)]
    exact readU64LE_of_chunks [_, _] _ _ 16 (by simp)
  have f504 : readU64LE (encodeInstructionEvidenceHeader h) 504 = h.afterDeviceBytes := by
    rw [hdr_block3_readU64 h 24 (by decide)]
    exact readU64LE_of_chunks [_, _, _] _ _ 24 (by simp)
  have f512 : readU64LE (encodeInstructionEvidenceHeader h) 512 = h.codePage0Base := by
    rw [hdr_block3_readU64 h 32 (by decide)]
    exact readU64LE_of_chunks [_, _, _, _] _ _ 32 (by simp)
  have f520 : readU64LE (encodeInstructionEvidenceHeader h) 520 = h.codePage1Base := by
    rw [hdr_block3_readU64 h 40 (by decide)]
    exact readU64LE_of_chunks [_, _, _, _, _] _ _ 40 (by simp)
  -- Block 4 (`528..608`)
  have f528 : readU32LE (encodeInstructionEvidenceHeader h) 528 = h.codePageCount := by
    rw [hdr_block4_readU32 h 0 (by decide)]
    exact readU32LE_of_chunks [] _ _ 0 (by simp)
  have f532 : readU32LE (encodeInstructionEvidenceHeader h) 532 =
      (if h.hasInputStateSha256 then 1 else 0) := by
    rw [hdr_block4_readU32 h 4 (by decide)]
    exact readU32LE_of_chunks [_] _ _ 4 (by simp)
  have f536 : readFixed (encodeInstructionEvidenceHeader h) 536 32 = h.inputStateSha256 := by
    rw [hdr_block4_readFixed h 8 32 (by decide)]
    exact readFixed_of_chunks [_, _] _ _ 8 32 (by simp) hinp
  have f568 : readFixed (encodeInstructionEvidenceHeader h) 568 32 = h.matchedInputStateSha256 := by
    rw [hdr_block4_readFixed h 40 32 (by decide)]
    exact readFixed_of_chunks [_, _, _] _ _ 40 32 (by simp) hmat
  have f600 : readU32LE (encodeInstructionEvidenceHeader h) 600 = h.outcome.toU32 := by
    rw [hdr_block4_readU32 h 72 (by decide)]
    exact readU32LE_of_chunks [_, _, _, _] _ _ 72 (by simp)
  have f604 : allZeroRange (encodeInstructionEvidenceHeader h) 604 4 = true := by
    rw [hdr_block4_allZero h 76 4 (by decide)]
    exact allZeroRange_u32_of_chunks [_, _, _, _, _] _ 76 (by simp)
  have hhas : decodeHasInputFlag (if h.hasInputStateSha256 then 1 else 0) =
      .ok h.hasInputStateSha256 := by
    cases h.hasInputStateSha256 <;> rfl
  unfold decodeInstructionEvidenceHeader
  simp only [hsz, f0, f8, f10, f12, f16, f20, f24, f28, f32, f40, f48, f56, f60,
    f64, f96, f128, f160, f164, f168, f172, f176, f180, f184,
    f192, f224, f256, f288, f320, f352, f384, f416, f448,
    f480, f488, f496, f504, f512, f520,
    f528, f532, f536, f568, f600, f604, hhas,
    capabilityScope_wire_roundtrip, instructionMutationKind_wire_roundtrip,
    instructionOutcome_wire_roundtrip,
    bne_self_eq_false, Bool.not_true, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure, hval]

end RoundtripProofs

/-! ### Fail-closed codec rejection theorems -/

/-- Any byte array whose 8-byte prefix is not `"CRUCIEV1"` is rejected by both
header and full instruction-evidence decoders. -/
theorem instructionEvidence_rejects_bad_magic (bytes : ByteArray)
    (hbad : readFixed bytes 0 8 ≠ FAULT_INSTRUCTION_EVIDENCE_MAGIC_V1) :
    decodeInstructionEvidenceHeader bytes = .error .capabilityInvariant ∧
      decodeInstructionEvidence bytes = .error .capabilityInvariant := by
  have hbne : (readFixed bytes 0 8 != FAULT_INSTRUCTION_EVIDENCE_MAGIC_V1) = true :=
    bne_iff_ne.mpr hbad
  constructor
  · unfold decodeInstructionEvidenceHeader
    simp [hbne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]
  · unfold decodeInstructionEvidence
    by_cases hlt : bytes.size < FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES
    · simp [hlt, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]
    · simp only [hlt, ↓reduceIte]
      have hpre : readFixed (readFixed bytes 0 FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES) 0 8 =
          readFixed bytes 0 8 :=
        readFixed_readFixed_prefix bytes FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES 8 (by decide)
      have hhdr : decodeInstructionEvidenceHeader
          (readFixed bytes 0 FAULT_INSTRUCTION_EVIDENCE_HEADER_V1_BYTES) =
          .error .capabilityInvariant := by
        unfold decodeInstructionEvidenceHeader
        simp [hpre, hbne, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]
      simp [hhdr, bind, Except.bind]

/-- Any suppressed instruction evidence record whose `afterStateSha256` differs
from `beforeStateSha256` fails validation and encoding. -/
theorem instructionEvidence_rejects_non_applied_state_change (ev : FaultInstructionEvidenceV1)
    (hsup : ev.header.outcome = .suppressed)
    (hdiff : ev.header.afterStateSha256 ≠ ev.header.beforeStateSha256) :
    ev.header.validate = .error .capabilityInvariant ∧
      ev.validate = .error .capabilityInvariant ∧
      encodeInstructionEvidence ev = .error .capabilityInvariant := by
  have h1 : (ev.header.outcome == .suppressed) = true := by
    rw [hsup]; rfl
  have h2 : (ev.header.afterStateSha256 != ev.header.beforeStateSha256) = true :=
    bne_iff_ne.mpr hdiff
  have hhdr : ev.header.validate = .error .capabilityInvariant := by
    unfold FaultInstructionEvidenceHeaderV1.validate
    simp [h1, h2]
  have hval : ev.validate = .error .capabilityInvariant := by
    unfold FaultInstructionEvidenceV1.validate
    simp [hhdr, bind, Except.bind]
  have henc : encodeInstructionEvidence ev = .error .capabilityInvariant := by
    unfold encodeInstructionEvidence
    simp [hval, bind, Except.bind]
  exact ⟨hhdr, hval, henc⟩

/-- Any applied `resultCorrupt` instruction evidence record whose detail bytes
fail full `CRUCREG1` register-evidence decoding fails validation and encoding. -/
theorem instructionEvidence_rejects_malformed_register_detail (ev : FaultInstructionEvidenceV1)
    (hout : ev.header.outcome = .applied)
    (hkind : ev.header.mutationKind = .resultCorrupt)
    (hbad : (Crucible.Cpu.RegisterFile.decodeRegisterEvidence ev.detail).isOk = false) :
    ev.validate = .error .capabilityInvariant ∧
      encodeInstructionEvidence ev = .error .capabilityInvariant := by
  have hdet : ev.detailValid = false := by
    unfold FaultInstructionEvidenceV1.detailValid
    simp [hout, hkind, hbad]
  have hval : ev.validate = .error .capabilityInvariant := by
    unfold FaultInstructionEvidenceV1.validate
    cases hhdr : ev.header.validate with
    | error err =>
      -- `FaultInstructionEvidenceHeaderV1.validate` only returns `.capabilityInvariant`.
      have herr : err = .capabilityInvariant := by
        unfold FaultInstructionEvidenceHeaderV1.validate at hhdr
        split at hhdr
        · injection hhdr with heq; exact heq.symm
        · split at hhdr
          · injection hhdr with heq; exact heq.symm
          · cases hhdr
      subst herr
      simp [bind, Except.bind]
    | ok _ =>
      simp [hdet, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]
  have henc : encodeInstructionEvidence ev = .error .capabilityInvariant := by
    unfold encodeInstructionEvidence
    simp [hval, bind, Except.bind]
  exact ⟨hval, henc⟩

/-! ### Instruction-boundary safety and liveness theorems -/

/-- Applying an allowed `skip` instruction transform advances `currentPc` by
the exact instruction encoding length `insn.insnLen` (`1..=32`) and increments
`skipsApplied`. -/
theorem skip_advances_pc_by_insn_len (s : State) (insn : InstructionMetadata)
    (hall : Allowed s (.executeStep insn (some .skip) 0)) :
    let s' := apply s (.executeStep insn (some .skip) 0)
    insn.pc = s.currentPc ∧
      1 ≤ insn.insnLen ∧
      insn.insnLen ≤ FAULT_INSTRUCTION_MAX_INSN_BYTES ∧
      s'.currentPc = s.currentPc + UInt64.ofNat insn.insnLen ∧
      s'.skipsApplied = s.skipsApplied + 1 := by
  rcases hall with ⟨⟨hlo, hhi, _, _⟩, hpc, _⟩
  exact ⟨hpc, hlo, hhi, rfl, rfl⟩

/-- Replay execution counts are strictly bounded by `256`: both on any allowed
`executeStep` applying `.replay` and across every reachable state's armed rules,
last applied replay count, and recorded `CRUCIEV1` evidence. -/
theorem replay_count_bounded_256 :
    (∀ s insn replayCount,
      Allowed s (.executeStep insn (some .replay) replayCount) →
        1 ≤ replayCount ∧ replayCount ≤ 256) ∧
    (∀ s, Star step State.init s →
      s.lastReplayCount ≤ 256 ∧
      (∀ r ∈ s.armedRules, ∀ count, r.mutation = .replay count → 1 ≤ count ∧ count ≤ 256) ∧
      (∀ ev ∈ s.evidenceLog, ev.header.mutationKind = .replay →
        1 ≤ ev.header.replayTotal.toNat ∧ ev.header.replayTotal.toNat ≤ 256 ∧
        ev.header.replayOrdinal ≤ ev.header.replayTotal)) := by
  constructor
  · intro s insn replayCount hall
    rcases hall with ⟨_, _, hmatch⟩
    cases hf : findMatchingRule s.armedRules insn.pc with
    | none =>
      simp only [hf] at hmatch
      cases hmatch.1
    | some r =>
      simp only [hf] at hmatch
      rcases hmatch with ⟨hkind, hbody⟩
      cases hmut : r.mutation with
      | skip => simp [hmut, InstructionRuleMutation.kind] at hkind
      | resultCorrupt _ => simp [hmut, InstructionRuleMutation.kind] at hkind
      | replay count =>
        simp only [hmut] at hbody
        exact ⟨hbody.2.1, hbody.2.2⟩
  · intro s hreach
    have hinv := Inv.reach hreach
    refine ⟨hinv.lastReplayBounded, ?_, ?_⟩
    · intro r hr count hmut
      have hv := hinv.rulesValid r hr
      rcases hv with ⟨_, _, hmv⟩
      rw [hmut] at hmv
      exact hmv
    · intro ev hev hmk
      have hv := hinv.evidenceValid ev hev
      unfold FaultInstructionEvidenceV1.validate at hv
      cases hhv : ev.header.validate with
      | error _ => simp [hhv, bind, Except.bind] at hv
      | ok _ =>
        unfold FaultInstructionEvidenceHeaderV1.validate at hhv
        have hr : ev.header.replayValid = true := by
          cases hrv : ev.header.replayValid with
          | true => rfl
          | false =>
            split at hhv
            · cases hhv
            · simp [hrv] at hhv
        unfold FaultInstructionEvidenceHeaderV1.replayValid at hr
        rw [hmk] at hr
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hr
        exact ⟨hr.1.1, hr.1.2, hr.2⟩

/-- Under strict rules (`Rules.strict`), translating a block `[startPc, endPc)`
that overlaps any armed rule strictly refuses `enableGotoTb = true`. -/
theorem armed_rule_forbids_tb_chain (s : State) (r : ArmedInstructionRule)
    (startPc endPc : UInt64)
    (hstrict : s.rules = Rules.strict)
    (hlt : startPc.toNat < endPc.toNat)
    (hr : r ∈ s.armedRules)
    (hov : r.overlapsRange startPc endPc = true) :
    check s (.translateTb startPc endPc true) = .error .tbChainPastArmedRule ∧
      ¬ Allowed s (.translateTb startPc endPc true) := by
  have hany : anyRuleOverlaps s.armedRules startPc endPc = true := by
    unfold anyRuleOverlaps
    exact List.any_eq_true.mpr ⟨r, hr, hov⟩
  constructor
  · unfold check
    simp [hlt, hany, hstrict, Rules.strict]
  · intro hall
    rcases hall with ⟨_, hguard⟩
    rcases hguard hany with hfalse | hweak
    · cases hfalse
    · rw [hstrict] at hweak
      cases hweak

/-- Liveness: from `State.init`, a valid strict run reaches a state in which
`skip`, `replay`, and `resultCorrupt` have all been applied while preserving `Inv`. -/
theorem can_reach_skip_replay_and_result_corrupt :
    CanReach step
      (fun s => s.skipsApplied ≥ 1 ∧ s.replaysApplied ≥ 1 ∧ s.resultCorruptsApplied ≥ 1 ∧ Inv s)
      State.init := by
  let pageHash := ByteArray.mk (Array.replicate 32 0xAA)
  let rSkip : ArmedInstructionRule :=
    { ruleId := 1, pcStart := 0x1000, pcLength := 4, mutation := .skip }
  let rReplay : ArmedInstructionRule :=
    { ruleId := 2, pcStart := 0x1004, pcLength := 4, mutation := .replay 3 }
  let rCorrupt : ArmedInstructionRule :=
    { ruleId := 3, pcStart := 0x1008, pcLength := 4, mutation := .resultCorrupt 7 }
  let mSkip : InstructionMetadata :=
    { pc := 0x1000
      insnLen := 4
      insnBytes := ByteArray.mk #[0x90, 0x90, 0x90, 0x90]
      opcodeClass := 0x0100_0001
      destRegs := [1]
      codePageSha256 := pageHash }
  let mReplay : InstructionMetadata :=
    { pc := 0x1004
      insnLen := 4
      insnBytes := ByteArray.mk #[0x01, 0xd8, 0x90, 0x90]
      opcodeClass := 0x0100_0002
      destRegs := [1]
      codePageSha256 := pageHash }
  let mCorrupt : InstructionMetadata :=
    { pc := 0x1008
      insnLen := 4
      insnBytes := ByteArray.mk #[0x48, 0x89, 0xc7, 0x90]
      opcodeClass := 0x0100_0003
      destRegs := [7]
      codePageSha256 := pageHash }
  let e1 := Event.armRule rSkip
  let e2 := Event.translateTb 0x1000 0x1004 false
  let e3 := Event.executeStep mSkip (some .skip) 0
  let e4 := Event.armRule rReplay
  let e5 := Event.translateTb 0x1004 0x1008 false
  let e6 := Event.executeStep mReplay (some .replay) 3
  let e7 := Event.armRule rCorrupt
  let e8 := Event.translateTb 0x1008 0x100c false
  let e9 := Event.executeStep mCorrupt (some .resultCorrupt) 0
  let s1 := apply State.init e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  let s5 := apply s4 e5
  let s6 := apply s5 e6
  let s7 := apply s6 e7
  let s8 := apply s7 e8
  let s9 := apply s8 e9
  have h1 : step State.init s1 := ⟨e1, check_sound State.init e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 rfl, rfl⟩
  have h5 : step s4 s5 := ⟨e5, check_sound s4 e5 rfl, rfl⟩
  have h6 : step s5 s6 := ⟨e6, check_sound s5 e6 rfl, rfl⟩
  have h7 : step s6 s7 := ⟨e7, check_sound s6 e7 rfl, rfl⟩
  have h8 : step s7 s8 := ⟨e8, check_sound s7 e8 rfl, rfl⟩
  have h9 : step s8 s9 := ⟨e9, check_sound s8 e9 rfl, rfl⟩
  have hrun : Star step State.init s9 :=
    Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4
      (Star.head h5 (Star.head h6 (Star.head h7 (Star.head h8 (Star.single h9))))))))
  exact ⟨s9, hrun, Nat.le_refl 1, Nat.le_refl 1, Nat.le_refl 1, Inv.reach hrun⟩

/-! ### Part 6: Weakened-rules counterexample -/

/-- Under the weakened knob `allowChainTbPastArmedPc`, translating a chained TB
across an armed PC is accepted and allows subsequent execution at that PC to
bypass the armed transform completely (`missedTransforms = 1`, `skipsApplied = 0`),
violating `Inv` and taking a transition forbidden under `Rules.strict`. -/
theorem chainTbPastArmedPc_misses_transform :
    ∃ s₁ s₂ s₃,
      Star step (State.initWith Rules.withAllowChainTbPastArmedPc) s₁ ∧
      step s₁ s₂ ∧
      step s₂ s₃ ∧
      ¬ Allowed { s₁ with rules := Rules.strict } (.translateTb 0x1000 0x1020 true) ∧
      hasChainedTbCovering s₂.tbPlans 0x1000 = true ∧
      s₃.missedTransforms = 1 ∧
      s₃.skipsApplied = 0 ∧
      ¬ Inv s₃ := by
  let s0 := State.initWith Rules.withAllowChainTbPastArmedPc
  let pageHash := ByteArray.mk (Array.replicate 32 0xBB)
  let rSkip : ArmedInstructionRule :=
    { ruleId := 1, pcStart := 0x1000, pcLength := 4, mutation := .skip }
  let mSkip : InstructionMetadata :=
    { pc := 0x1000
      insnLen := 4
      insnBytes := ByteArray.mk #[0x90, 0x90, 0x90, 0x90]
      opcodeClass := 0x0100_0001
      destRegs := [1]
      codePageSha256 := pageHash }
  let e1 := Event.armRule rSkip
  let e2 := Event.translateTb 0x1000 0x1020 true
  let e3 := Event.executeStep mSkip none 0
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  refine ⟨s1, s2, s3, Star.single h1, h2, h3, ?_, by decide, rfl, rfl, ?_⟩
  · exact (armed_rule_forbids_tb_chain { s1 with rules := Rules.strict } rSkip 0x1000 0x1020
      rfl (by decide) List.mem_cons_self (by decide)).2
  · intro hinv
    have hm := hinv.noMissedTransforms
    cases hm

end Crucible.Cpu.InstructionBoundary
