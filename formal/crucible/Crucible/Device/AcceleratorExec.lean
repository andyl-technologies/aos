import Crucible.Core.Machine
import Crucible.Crypto.Blake3

/-!
# Bit-exact executable `Accelerator` co-simulation and fault engine

Apache-2.0 formal model of Crucible's deterministic accelerator shared-memory
transport, integer-only host servicer, and all four `accelerator.*` node fault
effects, corresponding to:

* `crates/crucible/crucible-qemu-shmem/src/shmem/ring_accelerator.rs`
  (exact 4,736-byte `#[repr(C, align(64))]` `AcceleratorEntry` layout,
  `ACCELERATOR_QUEUE_CAPACITY = 128`, `ACCELERATOR_STATUS_CANCELLED = 6`,
  `ACCELERATOR_ENTRY_FLAG_CANCELLATION = 2`, durable encoding prefix
  `"crucible.accelerator-entry.v1\0"`, and job identity prefix
  `"crucible.accelerator-job.v1\0"`),
* `crates/crucible/crucible-qemu-host/src/supervision/accelerator_io_servicer.rs`
  (`QemuLiveAcceleratorServicer` deterministic integer-only 3-schema execution:
  GPU `i32` vector add, TPU `i8` matrix multiply, FPGA 256-byte LUT, plus
  envelope-verified cancellation),
* `crates/crucible/crucible-engine/src/model/fault_signal/node_effect.rs`
  (all four `accelerator.*` effects: `AcceleratorLifecycle`,
  `AcceleratorResultTransform`, `AcceleratorMemoryEvent`, and
  `AcceleratorService`).

This module contains **zero** GPL QEMU code or private QEMU layouts; it models
only the public, pointer-free, versioned shared-memory protocol and host-side
Apache-2.0 co-simulation semantics across the Apache-2.0 / GPL-2.0-only process
boundary.

## Scope

1. **Bit-exact 4,736-byte `AcceleratorEntry` codec**:
   `AcceleratorClass` (`gpu = 1`, `tpu = 2`, `fpga = 3`), `encodeEntry`,
   fail-closed `decodeEntry`, and exact BLAKE3 domain helpers
   `durableEntryDigest` (`"crucible.accelerator-entry.v1\0"`) and
   `jobIdentityDigest` (`"crucible.accelerator-job.v1\0"`, excluding transport
   identity `sequence`, `generation`, and `deviceId`).
2. **Deterministic integer-only `AcceleratorServicer`**:
   exact checked-integer GPU vector add, TPU `i8` matmul, and FPGA 256-byte LUT
   execution, completion publication with bit-exact result transforms, and
   job-identity-matched cancellation.
3. **All four `accelerator.*` fault effects**:
   `AcceleratorLifecycle` (`disappear | reset | reconnect` with
   `preserve | clear | deviceReset` queue and memory policies),
   `AcceleratorResultTransform` (bit-exact masked output mutation),
   `AcceleratorMemoryEvent` (strict ECC-vs-transform mutual exclusivity), and
   `AcceleratorServiceConfig` (rational capacity `0 < num ≤ den`, positive
   optional rates, positive thermal/power metadata).
4. **6-part `StepMachine`** with `Rules` (weakened flag
   `allowBothEccAndTransform : Bool := false`), `State`, `Event`, `Refusal`,
   `check`, `check_sound`, `apply`, `machine`, `Inv`, `Inv.reach`, `CanReach`,
   and the weakened counterexample `allowBothEccAndTransform_violates_exclusivity`.

## Theorems

* `entry_encode_size_4736`: every encoded `AcceleratorEntry` is exactly 4,736 B.
* `entry_roundtrip`: lossless encode/decode roundtrip for well-formed entries.
* `entry_rejects_bad_protocol_version`: fail-closed rejection when
  `protocolVersion ≠ 1`.
* `cancellation_repeats_job_identity`: canonical cancellation repeats the
  immutable job envelope with empty payload and zero status.
* `memory_event_ecc_or_transform_exclusive`: strict memory events enforce
  mutual exclusivity between ECC reporting and byte transforms.
* `accelerator_exec_deterministic`: pure functional determinism of job
  execution, result transforms, transitions, and trace replay.
* `Inv.reach`: every reachable strict state preserves the inductive invariant.
* `can_reach_job_completed_and_cancelled`: concrete reachable run executing one
  GPU vector-add job to completion and cancelling a second queued job.
* `allowBothEccAndTransform_violates_exclusivity`: weakened counterexample
  proving that enabling `allowBothEccAndTransform` admits a memory event with
  both ECC and transform fields and violates `Inv`.
-/

namespace Crucible.Device.AcceleratorExec

open Crucible
open Crucible.Crypto.Blake3 (Blake3Digest byteAt)

/-! ## Section 1: Specification constants and binary codec primitives -/

/-- Exact wire size of one `AcceleratorEntry` in bytes (`#[repr(C, align(64))]`). -/
def ACCELERATOR_ENTRY_BYTES : Nat := 4736

/-- Maximum payload bytes carried by one `AcceleratorEntry` (`MAX_FRAME_DATA`). -/
def ACCELERATOR_MAX_DATA : Nat := 4608

/-- Reserved zero tail bytes in one `AcceleratorEntry`. -/
def ACCELERATOR_RESERVED_BYTES : Nat := 44

/-- Fixed SPSC queue capacity per accelerator direction. -/
def ACCELERATOR_QUEUE_CAPACITY : Nat := 128

/-- Byte length of the stable device identity digest. -/
def ACCELERATOR_DEVICE_ID_BYTES : Nat := 32

/-- Accelerator shared-memory entry protocol version. -/
def ACCELERATOR_PROTOCOL_VERSION : UInt16 := 1

/-- Completion status indicating normal successful job execution. -/
def ACCELERATOR_STATUS_OK : UInt16 := 0

/-- Completion status indicating a malformed job payload or coordinate overflow. -/
def ACCELERATOR_STATUS_MALFORMED_JOB : UInt16 := 1

/-- Completion status indicating an unsupported `(class, job_kind)` pair. -/
def ACCELERATOR_STATUS_UNSUPPORTED_JOB : UInt16 := 2

/-- Completion status indicating checked signed 32-bit integer overflow. -/
def ACCELERATOR_STATUS_ARITHMETIC_OVERFLOW : UInt16 := 3

/-- Completion status acknowledging host-side cancellation of a queued sequence. -/
def ACCELERATOR_STATUS_CANCELLED : UInt16 := 6

/-- Entry flag identifying a guest-to-host job submission request. -/
def ACCELERATOR_FLAG_REQUEST : UInt16 := 0

/-- Entry flag identifying a host-to-guest job completion. -/
def ACCELERATOR_FLAG_COMPLETION : UInt16 := 1

/-- Entry flag identifying a cancellation request for an earlier sequence. -/
def ACCELERATOR_FLAG_CANCELLATION : UInt16 := 2

/-- Canonical `(field_name, byte_offset, byte_size)` layout table for the
4,736-byte `AcceleratorEntry` matching `ring_accelerator.rs`. -/
def acceleratorEntryFieldOffsets : List (String × Nat × Nat) :=
  [ ("sequence", 0, 8),
    ("generation", 8, 8),
    ("device_id", 16, 32),
    ("class", 48, 2),
    ("job_kind", 50, 2),
    ("queue_id", 52, 2),
    ("status", 54, 2),
    ("protocol_version", 56, 2),
    ("flags", 58, 2),
    ("data_len", 60, 4),
    ("service_units", 64, 8),
    ("submit_icount", 72, 8),
    ("output_capacity", 80, 4),
    ("data", 84, 4608),
    ("_reserved", 4692, 44) ]

/-- Encodes a `UInt16` in little-endian (2 bytes). -/
def u16LE (v : UInt16) : ByteArray :=
  ByteArray.mk #[(v &&& 0xFF).toUInt8, ((v >>> 8) &&& 0xFF).toUInt8]

/-- Encodes a `UInt32` in little-endian (4 bytes). -/
def u32LE (v : UInt32) : ByteArray :=
  ByteArray.mk #[
    (v &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8
  ]

/-- Encodes a `UInt64` in little-endian (8 bytes). -/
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

/-- Constructs a `ByteArray` of exact length `n` from a byte generator `f`. -/
def mkBytes (n : Nat) (f : Nat → UInt8) : ByteArray :=
  ByteArray.mk (Array.ofFn (n := n) fun i => f i.val)

/-- Normalizes any `ByteArray` to exact length `n` (zero-padding or truncating). -/
def fixedBytes (n : Nat) (bs : ByteArray) : ByteArray :=
  mkBytes n (byteAt bs)

/-- All-zero `ByteArray` of exact length `n`. -/
def zeroBytes (n : Nat) : ByteArray :=
  ByteArray.mk (Array.replicate n (0 : UInt8))

/-- Reads a little-endian `UInt16` at byte offset `off`. -/
def readU16LE (bs : ByteArray) (off : Nat) : UInt16 :=
  (byteAt bs off).toUInt16 ||| ((byteAt bs (off + 1)).toUInt16 <<< 8)

/-- Reads a little-endian `UInt32` at byte offset `off`. -/
def readU32LE (bs : ByteArray) (off : Nat) : UInt32 :=
  (byteAt bs off).toUInt32
    ||| ((byteAt bs (off + 1)).toUInt32 <<< 8)
    ||| ((byteAt bs (off + 2)).toUInt32 <<< 16)
    ||| ((byteAt bs (off + 3)).toUInt32 <<< 24)

/-- Reads a little-endian `UInt64` at byte offset `off`. -/
def readU64LE (bs : ByteArray) (off : Nat) : UInt64 :=
  (byteAt bs off).toUInt64
    ||| ((byteAt bs (off + 1)).toUInt64 <<< 8)
    ||| ((byteAt bs (off + 2)).toUInt64 <<< 16)
    ||| ((byteAt bs (off + 3)).toUInt64 <<< 24)
    ||| ((byteAt bs (off + 4)).toUInt64 <<< 32)
    ||| ((byteAt bs (off + 5)).toUInt64 <<< 40)
    ||| ((byteAt bs (off + 6)).toUInt64 <<< 48)
    ||| ((byteAt bs (off + 7)).toUInt64 <<< 56)

/-- Reads `n` bytes starting at `off`, zero-filling past the end of `bs`. -/
def readFixed (bs : ByteArray) (off n : Nat) : ByteArray :=
  mkBytes n fun i => byteAt bs (off + i)

/-- Returns `true` iff every byte in `[off, off + n)` is zero. -/
def allZeroRange (bs : ByteArray) (off n : Nat) : Bool :=
  (List.range n).all fun i => byteAt bs (off + i) == 0

/-- Returns `true` iff every byte of `bs` is zero. -/
def isAllZero (bs : ByteArray) : Bool :=
  allZeroRange bs 0 bs.size

/-- Returns `true` iff `bs` contains at least one nonzero byte. -/
def hasNonzeroByte (bs : ByteArray) : Bool :=
  (List.range bs.size).any fun i => byteAt bs i != 0

/-- Checked `UInt64` addition returning `none` on 64-bit unsigned overflow. -/
def checkedAddU64 (a b : UInt64) : Option UInt64 :=
  if a.toNat + b.toNat < 2 ^ 64 then some (a + b) else none

/-! ### Private byte-codec size and indexing lemmas -/

private theorem u16LE_size (v : UInt16) : (u16LE v).size = 2 := rfl

private theorem u32LE_size (v : UInt32) : (u32LE v).size = 4 := rfl

private theorem u64LE_size (v : UInt64) : (u64LE v).size = 8 := rfl

private theorem mkBytes_size (n : Nat) (f : Nat → UInt8) : (mkBytes n f).size = n := by
  simp [mkBytes, ByteArray.size]

private theorem fixedBytes_size (n : Nat) (bs : ByteArray) : (fixedBytes n bs).size = n :=
  mkBytes_size n (byteAt bs)

private theorem zeroBytes_size (n : Nat) : (zeroBytes n).size = n := by
  simp [zeroBytes, ByteArray.size]

private theorem byteAt_mkBytes {n i : Nat} {f : Nat → UInt8} (hi : i < n) :
    byteAt (mkBytes n f) i = f i := by
  unfold byteAt
  have hlt : i < (mkBytes n f).size := by rw [mkBytes_size]; exact hi
  simp only [hlt, ↓reduceDIte]
  change (Array.ofFn (n := n) fun j => f j.val)[i]'(by simpa using hi) = f i
  simp

private theorem byteAt_append_left (a b : ByteArray) (i : Nat) (hi : i < a.size) :
    byteAt (a ++ b) i = byteAt a i := by
  have hlt : i < (a ++ b).size := by rw [ByteArray.size_append]; omega
  unfold byteAt
  simp only [hlt, hi, ↓reduceDIte]
  exact ByteArray.getElem_append_left hi

private theorem byteAt_append_right (a b : ByteArray) (i : Nat) (hi : a.size ≤ i) :
    byteAt (a ++ b) i = byteAt b (i - a.size) := by
  unfold byteAt
  by_cases hlt : i < (a ++ b).size
  · have hlt' : i - a.size < b.size := by rw [ByteArray.size_append] at hlt; omega
    simp only [hlt, hlt', ↓reduceDIte]
    exact ByteArray.getElem_append_right hi
  · have hge : ¬ (i - a.size < b.size) := by rw [ByteArray.size_append] at hlt; omega
    simp only [hlt, hge, ↓reduceDIte]

private theorem byteAt_chunk (pre mid post : ByteArray) (k : Nat) (hk : k < mid.size) :
    byteAt (pre ++ mid ++ post) (pre.size + k) = byteAt mid k := by
  have hlt : pre.size + k < (pre ++ mid).size := by rw [ByteArray.size_append]; omega
  rw [byteAt_append_left (pre ++ mid) post (pre.size + k) hlt]
  rw [byteAt_append_right pre mid (pre.size + k) (Nat.le_add_right _ _)]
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
  have hb : ∀ (k : UInt16), k.toNat < 16 →
      (((v >>> k) &&& 0xFF).toUInt8.toUInt16).toNat = (v.toNat / 2 ^ k.toNat) % 256 := by
    intro k hk
    simp only [UInt8.toNat_toUInt16, UInt16.toNat_toUInt8, UInt16.toNat_and, UInt16.toNat_shiftRight]
    have hff : (0xFF : UInt16).toNat = 2 ^ 8 - 1 := by decide
    rw [Nat.mod_eq_of_lt hk, Nat.shiftRight_eq_div_pow, hff, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have b0 : (v &&& 0xFF).toUInt8.toUInt16.toNat = v.toNat % 2 ^ 8 := by
    have := hb 0 (by decide); simpa using this
  have b1 : ((v >>> 8) &&& 0xFF).toUInt8.toUInt16.toNat = v.toNat / 2 ^ 8 := by
    have := hb 8 (by decide)
    change ((v >>> 8) &&& 0xFF).toUInt8.toUInt16.toNat = (v.toNat / 2 ^ 8) % 256 at this
    rw [Nat.mod_eq_of_lt (by omega)] at this
    exact this
  simp only [UInt16.toNat_or, UInt16.toNat_shiftLeft, b0, b1]
  have s8 : (8 : UInt16).toNat % 16 = 8 := by decide
  rw [s8]
  have hsh : ((v.toNat / 2 ^ 8) <<< 8) % 2 ^ 16 = (v.toNat / 2 ^ 8) <<< 8 := by
    rw [Nat.shiftLeft_eq]
    exact Nat.mod_eq_of_lt (by omega)
  rw [hsh, Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 8 (Nat.mod_lt _ (by decide))]
  have := Nat.div_add_mod v.toNat (2 ^ 8)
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
    rw [Nat.mod_eq_of_lt (by omega)] at this
    exact this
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
    rw [Nat.mod_eq_of_lt (by omega)] at this
    exact this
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

private theorem readFixed_chunk (pre mid post : ByteArray) (off n : Nat)
    (hoff : pre.size = off) (hmid : mid.size = n) :
    readFixed (pre ++ mid ++ post) off n = mid := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed, mkBytes, hmid]
  · intro i hi1 hi2
    have hi : i < n := by simpa [readFixed, mkBytes] using hi1
    have hlt : i < mid.size := by rw [hmid]; exact hi
    simp only [readFixed, mkBytes, Array.getElem_ofFn]
    have hch : byteAt (pre ++ mid ++ post) (off + i) = byteAt mid i := by
      simpa [hoff] using byteAt_chunk pre mid post i hlt
    rw [hch]
    unfold byteAt
    simp only [hlt, ↓reduceDIte]
    rfl

private theorem fixedBytes_eq_self (n : Nat) (bs : ByteArray) (h : bs.size = n) :
    fixedBytes n bs = bs := by
  apply ByteArray.ext
  apply Array.ext
  · simp [fixedBytes, mkBytes, h]
  · intro i hi1 hi2
    have hi : i < n := by simpa [fixedBytes, mkBytes] using hi1
    have hlt : i < bs.size := by rw [h]; exact hi
    simp only [fixedBytes, mkBytes, Array.getElem_ofFn]
    unfold byteAt
    simp only [hlt, ↓reduceDIte]
    rfl

private theorem readFixed_prefix_of_fixedBytes (pre bs post : ByteArray) (off cap : Nat)
    (hoff : pre.size = off) (hle : bs.size ≤ cap) :
    readFixed (pre ++ fixedBytes cap bs ++ post) off bs.size = bs := by
  apply ByteArray.ext
  apply Array.ext
  · simp [readFixed, mkBytes]
  · intro i hi1 hi2
    have hi : i < bs.size := by simpa [readFixed, mkBytes] using hi1
    have hcap : i < (fixedBytes cap bs).size := by rw [fixedBytes_size]; omega
    simp only [readFixed, mkBytes, Array.getElem_ofFn]
    have hch : byteAt (pre ++ fixedBytes cap bs ++ post) (off + i) =
        byteAt (fixedBytes cap bs) i := by
      simpa [hoff] using byteAt_chunk pre (fixedBytes cap bs) post i hcap
    rw [hch]
    unfold fixedBytes
    rw [byteAt_mkBytes (Nat.lt_of_lt_of_le hi hle)]
    unfold byteAt
    simp only [hi, ↓reduceDIte]
    rfl

private theorem allZeroRange_fixedBytes_tail (pre bs post : ByteArray) (off cap : Nat)
    (hoff : pre.size = off) (hle : bs.size ≤ cap) :
    allZeroRange (pre ++ fixedBytes cap bs ++ post) (off + bs.size) (cap - bs.size) = true := by
  unfold allZeroRange
  rw [List.all_eq_true]
  intro i hi
  rw [List.mem_range] at hi
  have hk : bs.size + i < cap := by omega
  have hcap : bs.size + i < (fixedBytes cap bs).size := by rw [fixedBytes_size]; exact hk
  have hidx : off + bs.size + i = pre.size + (bs.size + i) := by omega
  rw [hidx, byteAt_chunk pre (fixedBytes cap bs) post (bs.size + i) hcap]
  unfold fixedBytes
  rw [byteAt_mkBytes hk]
  unfold byteAt
  have hge : ¬ (bs.size + i < bs.size) := by omega
  simp [hge]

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

private theorem hasNonzeroByte_imp_size_pos {bs : ByteArray} (h : hasNonzeroByte bs = true) :
    bs.size > 0 := by
  unfold hasNonzeroByte at h
  rw [List.any_eq_true] at h
  rcases h with ⟨i, hi, _⟩
  rw [List.mem_range] at hi
  omega

/-! ## Section 2: Bit-exact 4,736-byte `AcceleratorEntry` codec and BLAKE3 digests -/

/-- Closed accelerator class encoded on the public shared-memory boundary
(`ring_accelerator.rs::AcceleratorClass`, `#[repr(u16)]`). -/
inductive AcceleratorClass where
  /-- Integer vector compute representing a GPU compute queue (`1`). -/
  | gpu
  /-- Integer matrix compute representing a tensor processor (`2`). -/
  | tpu
  /-- Deterministic bitstream/LUT compute representing an FPGA job queue (`3`). -/
  | fpga
  deriving DecidableEq, Repr, Ord

/-- Fail-closed validation error returned by `decodeEntry`. -/
inductive AcceleratorEntryError where
  /-- Encoded byte length was not exactly `ACCELERATOR_ENTRY_BYTES` (4,736). -/
  | entryLength (actual : Nat)
  /-- `protocolVersion` was not `ACCELERATOR_PROTOCOL_VERSION` (`1`). -/
  | badProtocolVersion (version : UInt16)
  /-- `sequence`, `generation`, or `deviceId` was all-zero. -/
  | invalidIdentity
  /-- `class` tag was not in `{1, 2, 3}`. -/
  | unknownClass (tag : UInt16)
  /-- `jobKind`, `serviceUnits`, `outputCapacity`, `flags`, or `status` was invalid. -/
  | invalidJob
  /-- `dataLen` exceeded `ACCELERATOR_MAX_DATA` (4,608). -/
  | dataTooLarge (len : Nat) (capacity : Nat)
  /-- Unused `data[dataLen..]` or `_reserved[0..44]` contained a nonzero byte. -/
  | nonzeroReservedBytes
  deriving BEq, DecidableEq, Repr

namespace AcceleratorClass

/-- Encodes `AcceleratorClass` to its wire `u16` tag (`gpu = 1`, `tpu = 2`, `fpga = 3`). -/
def toU16 : AcceleratorClass → UInt16
  | .gpu => 1
  | .tpu => 2
  | .fpga => 3

/-- Fail-closed decoder for wire `AcceleratorClass` `u16` tags. -/
def fromU16 : UInt16 → Except AcceleratorEntryError AcceleratorClass
  | 1 => .ok .gpu
  | 2 => .ok .tpu
  | 3 => .ok .fpga
  | tag => .error (.unknownClass tag)

/-- Lossless wire roundtrip for `AcceleratorClass`. -/
theorem wire_roundtrip (c : AcceleratorClass) : fromU16 c.toU16 = .ok c := by
  cases c <;> rfl

end AcceleratorClass

/-- One owned accelerator request, completion, or cancellation record matching
`ring_accelerator.rs::AcceleratorEntry` (`4,736` bytes on the wire). -/
structure AcceleratorEntry where
  /-- Nonzero publication sequence within `generation`. -/
  sequence : UInt64
  /-- Nonzero immutable VM process generation. -/
  generation : UInt64
  /-- Stable nonzero 32-byte device identity digest. -/
  deviceId : ByteArray
  /-- Closed accelerator class (`gpu = 1`, `tpu = 2`, `fpga = 3`). -/
  accelClass : AcceleratorClass
  /-- Nonzero class-specific job schema kind. -/
  jobKind : UInt16
  /-- Device queue identifier. -/
  queueId : UInt16
  /-- Completion status (`0` for requests and cancellations). -/
  status : UInt16
  /-- Wire protocol version (must equal `ACCELERATOR_PROTOCOL_VERSION = 1`). -/
  protocolVersion : UInt16 := ACCELERATOR_PROTOCOL_VERSION
  /-- Record role flag (`0` = request, `1` = completion, `2` = cancellation). -/
  flags : UInt16
  /-- Nonzero deterministic service units charged in guest instruction time. -/
  serviceUnits : UInt64
  /-- Guest instruction count recorded when the request was submitted. -/
  submitIcount : UInt64
  /-- Maximum result bytes accepted by the submitter (`1..=4608`). -/
  outputCapacity : UInt32
  /-- Active job input or result payload bytes (`0..=4608` bytes). -/
  data : ByteArray
  deriving DecidableEq

namespace AcceleratorEntry

/-- Executable canonicality predicate matching `ring_accelerator.rs::validate_ref`. -/
def isValid (e : AcceleratorEntry) : Bool :=
  e.protocolVersion == ACCELERATOR_PROTOCOL_VERSION
    && e.sequence != 0
    && e.generation != 0
    && e.deviceId.size == ACCELERATOR_DEVICE_ID_BYTES
    && !isAllZero e.deviceId
    && e.jobKind != 0
    && e.serviceUnits != 0
    && e.outputCapacity != 0
    && e.outputCapacity.toNat ≤ ACCELERATOR_MAX_DATA
    && e.flags ≤ ACCELERATOR_FLAG_CANCELLATION
    && (e.flags == ACCELERATOR_FLAG_COMPLETION || e.status == 0)
    && e.data.size ≤ ACCELERATOR_MAX_DATA
    && (e.flags != ACCELERATOR_FLAG_COMPLETION || e.data.size ≤ e.outputCapacity.toNat)
    && (e.flags != ACCELERATOR_FLAG_CANCELLATION || (e.data.size == 0 && e.status == 0))

/-- Propositional well-formedness contract for an `AcceleratorEntry`. -/
structure WellFormed (e : AcceleratorEntry) : Prop where
  protocolVersionEq : e.protocolVersion = ACCELERATOR_PROTOCOL_VERSION
  sequenceNeZero : e.sequence ≠ 0
  generationNeZero : e.generation ≠ 0
  deviceIdSize : e.deviceId.size = ACCELERATOR_DEVICE_ID_BYTES
  deviceIdNonzero : isAllZero e.deviceId = false
  jobKindNeZero : e.jobKind ≠ 0
  serviceUnitsNeZero : e.serviceUnits ≠ 0
  outputCapacityNeZero : e.outputCapacity ≠ 0
  outputCapacityLeMax : e.outputCapacity.toNat ≤ ACCELERATOR_MAX_DATA
  flagsLeMax : e.flags ≤ ACCELERATOR_FLAG_CANCELLATION
  statusZeroUnlessCompletion : e.flags ≠ ACCELERATOR_FLAG_COMPLETION → e.status = 0
  dataSizeLeMax : e.data.size ≤ ACCELERATOR_MAX_DATA
  completionDataFitsCapacity :
    e.flags = ACCELERATOR_FLAG_COMPLETION → e.data.size ≤ e.outputCapacity.toNat
  cancellationInvariant :
    e.flags = ACCELERATOR_FLAG_CANCELLATION → e.data.size = 0 ∧ e.status = 0

/-- `e.isValid = true` implies `e.WellFormed`. -/
theorem wellFormed_of_isValid {e : AcceleratorEntry} (h : e.isValid = true) : e.WellFormed := by
  unfold isValid at h
  simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true',
    beq_iff_eq, bne_iff_ne, decide_eq_true_eq] at h
  rcases h with
    ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hpv, hseq⟩, hgen⟩, hdsz⟩, hdnz⟩, hjk⟩, hsu⟩, hoc0⟩, hocle⟩, hfl⟩, hst⟩, hdle⟩, hcomp⟩, hcan⟩
  refine ⟨hpv, hseq, hgen, hdsz, hdnz, hjk, hsu, hoc0, hocle, hfl, ?_, hdle, ?_, ?_⟩
  · intro hne
    rcases hst with hc | hz
    · exact absurd hc hne
    · exact hz
  · intro hc
    rcases hcomp with hne | hle
    · exact absurd hc hne
    · exact hle
  · intro hc
    rcases hcan with hne | ⟨hd0, hs0⟩
    · exact absurd hc hne
    · exact ⟨hd0, hs0⟩

/-- `e.WellFormed` implies `e.isValid = true`. -/
theorem isValid_of_wellFormed {e : AcceleratorEntry} (h : e.WellFormed) : e.isValid = true := by
  unfold isValid
  simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true',
    beq_iff_eq, bne_iff_ne, decide_eq_true_eq]
  refine ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h.protocolVersionEq, h.sequenceNeZero⟩, h.generationNeZero⟩,
    h.deviceIdSize⟩, h.deviceIdNonzero⟩, h.jobKindNeZero⟩, h.serviceUnitsNeZero⟩,
    h.outputCapacityNeZero⟩, h.outputCapacityLeMax⟩, h.flagsLeMax⟩, ?_⟩,
    h.dataSizeLeMax⟩, ?_⟩, ?_⟩
  · by_cases hc : e.flags = ACCELERATOR_FLAG_COMPLETION
    · exact .inl hc
    · exact .inr (h.statusZeroUnlessCompletion hc)
  · by_cases hc : e.flags = ACCELERATOR_FLAG_COMPLETION
    · exact .inr (h.completionDataFitsCapacity hc)
    · exact .inl hc
  · by_cases hc : e.flags = ACCELERATOR_FLAG_CANCELLATION
    · exact .inr (h.cancellationInvariant hc)
    · exact .inl hc

/-- Returns `true` iff `e` is a completion entry (`flags == 1`). -/
def isCompletion (e : AcceleratorEntry) : Bool :=
  e.flags == ACCELERATOR_FLAG_COMPLETION

/-- Returns `true` iff `e` is a cancellation entry (`flags == 2`). -/
def isCancellation (e : AcceleratorEntry) : Bool :=
  e.flags == ACCELERATOR_FLAG_CANCELLATION

end AcceleratorEntry

/-- Constructs the canonical cancellation request for an earlier job `req`,
repeating its immutable envelope with `flags = 2`, `status = 0`, and empty data
(matching `ring_accelerator.rs::AcceleratorEntry::cancellation`). -/
def mkCancellation (req : AcceleratorEntry) : AcceleratorEntry where
  sequence := req.sequence
  generation := req.generation
  deviceId := req.deviceId
  accelClass := req.accelClass
  jobKind := req.jobKind
  queueId := req.queueId
  status := 0
  protocolVersion := ACCELERATOR_PROTOCOL_VERSION
  flags := ACCELERATOR_FLAG_CANCELLATION
  serviceUnits := req.serviceUnits
  submitIcount := req.submitIcount
  outputCapacity := req.outputCapacity
  data := ByteArray.empty

/-- Checks whether two entries carry the exact same immutable job envelope
(matching `accelerator_io_servicer.rs::same_job_envelope`). -/
def sameJobEnvelope (a b : AcceleratorEntry) : Bool :=
  decide (a.deviceId = b.deviceId)
    && decide (a.accelClass = b.accelClass)
    && a.jobKind == b.jobKind
    && a.queueId == b.queueId
    && a.serviceUnits == b.serviceUnits
    && a.outputCapacity == b.outputCapacity

/-- Exact 4,736-byte little-endian wire encoder for `AcceleratorEntry`
matching `#[repr(C, align(64))]` in `ring_accelerator.rs`. -/
def encodeEntry (e : AcceleratorEntry) : ByteArray :=
  u64LE e.sequence
    ++ u64LE e.generation
    ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
    ++ u16LE e.accelClass.toU16
    ++ u16LE e.jobKind
    ++ u16LE e.queueId
    ++ u16LE e.status
    ++ u16LE e.protocolVersion
    ++ u16LE e.flags
    ++ u32LE e.data.size.toUInt32
    ++ u64LE e.serviceUnits
    ++ u64LE e.submitIcount
    ++ u32LE e.outputCapacity
    ++ fixedBytes ACCELERATOR_MAX_DATA e.data
    ++ zeroBytes ACCELERATOR_RESERVED_BYTES

/-- Fail-closed 4,736-byte wire decoder for `AcceleratorEntry`.

Enforces exact 4,736-byte length, `protocolVersion == 1`, nonzero
`sequence`/`generation`/`deviceId`, valid `AcceleratorClass`, nonzero
`jobKind`/`serviceUnits`/`outputCapacity`, `outputCapacity ≤ 4608`,
`dataLen ≤ 4608`, completion output bound, cancellation invariant
(`flags == 2 → dataLen == 0 ∧ status == 0`), and all-zero unused `data[dataLen..]`
and `_reserved[0..44]` tails. -/
def decodeEntry (bs : ByteArray) : Except AcceleratorEntryError AcceleratorEntry :=
  if bs.size != ACCELERATOR_ENTRY_BYTES then
    .error (.entryLength bs.size)
  else
    let protocolVersion := readU16LE bs 56
    if protocolVersion != ACCELERATOR_PROTOCOL_VERSION then
      .error (.badProtocolVersion protocolVersion)
    else
      let sequence := readU64LE bs 0
      let generation := readU64LE bs 8
      let deviceId := readFixed bs 16 ACCELERATOR_DEVICE_ID_BYTES
      if sequence == 0 || generation == 0 || isAllZero deviceId then
        .error .invalidIdentity
      else
        match AcceleratorClass.fromU16 (readU16LE bs 48) with
        | .error err => .error err
        | .ok accelClass =>
          let jobKind := readU16LE bs 50
          let queueId := readU16LE bs 52
          let status := readU16LE bs 54
          let flags := readU16LE bs 58
          let dataLen := readU32LE bs 60
          let serviceUnits := readU64LE bs 64
          let submitIcount := readU64LE bs 72
          let outputCapacity := readU32LE bs 80
          if jobKind == 0
              || serviceUnits == 0
              || outputCapacity == 0
              || outputCapacity.toNat > ACCELERATOR_MAX_DATA
              || flags > ACCELERATOR_FLAG_CANCELLATION
              || (flags != ACCELERATOR_FLAG_COMPLETION && status != 0) then
            .error .invalidJob
          else
            let len := dataLen.toNat
            if len > ACCELERATOR_MAX_DATA then
              .error (.dataTooLarge len ACCELERATOR_MAX_DATA)
            else if (flags == ACCELERATOR_FLAG_COMPLETION && len > outputCapacity.toNat)
                || (flags == ACCELERATOR_FLAG_CANCELLATION && (len != 0 || status != 0)) then
              .error .invalidJob
            else if !allZeroRange bs (84 + len) (ACCELERATOR_MAX_DATA - len)
                || !allZeroRange bs 4692 ACCELERATOR_RESERVED_BYTES then
              .error .nonzeroReservedBytes
            else
              .ok {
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
                data := readFixed bs 84 len
              }

/-! ### Exact BLAKE3 domain helpers (`ring_accelerator.rs`) -/

/-- Padding-independent durable entry encoding prefix `"crucible.accelerator-entry.v1\0"`. -/
def ACCELERATOR_ENTRY_DOMAIN : ByteArray :=
  "crucible.accelerator-entry.v1".toUTF8 ++ ByteArray.mk #[0]

/-- Immutable job identity encoding prefix `"crucible.accelerator-job.v1\0"`. -/
def ACCELERATOR_JOB_DOMAIN : ByteArray :=
  "crucible.accelerator-job.v1".toUTF8 ++ ByteArray.mk #[0]

/-- Padding-independent canonical byte encoding matching
`ring_accelerator.rs::AcceleratorEntry::canonical_bytes`. -/
def durableEntryMaterial (e : AcceleratorEntry) : ByteArray :=
  ACCELERATOR_ENTRY_DOMAIN
    ++ u64LE e.sequence
    ++ u64LE e.generation
    ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
    ++ u16LE e.accelClass.toU16
    ++ u16LE e.jobKind
    ++ u16LE e.queueId
    ++ u16LE e.status
    ++ u16LE e.flags
    ++ u64LE e.serviceUnits
    ++ u64LE e.submitIcount
    ++ u32LE e.outputCapacity
    ++ u32LE e.data.size.toUInt32
    ++ e.data

/-- Exact BLAKE3 digest of the durable entry encoding (`"crucible.accelerator-entry.v1\0"`). -/
def durableEntryDigest (e : AcceleratorEntry) : Blake3Digest :=
  Crucible.Crypto.Blake3.hash (durableEntryMaterial e)

/-- Immutable job content material matching
`ring_accelerator.rs::canonical_accelerator_job_material`.

Deliberately excludes transport identity (`sequence`, `generation`, `deviceId`),
`status`, `flags`, `protocolVersion`, and `submitIcount`. -/
def jobIdentityMaterial (accelClass : AcceleratorClass) (jobKind queueId : UInt16)
    (serviceUnits : UInt64) (outputCapacity : UInt32) (data : ByteArray) : ByteArray :=
  ACCELERATOR_JOB_DOMAIN
    ++ u16LE accelClass.toU16
    ++ u16LE jobKind
    ++ u16LE queueId
    ++ u64LE serviceUnits
    ++ u32LE outputCapacity
    ++ u32LE data.size.toUInt32
    ++ data

/-- Exact BLAKE3 job identity digest (`"crucible.accelerator-job.v1\0"`), excluding
`sequence`, `generation`, and `deviceId`. -/
def jobIdentityDigest (e : AcceleratorEntry) : Blake3Digest :=
  Crucible.Crypto.Blake3.hash
    (jobIdentityMaterial e.accelClass e.jobKind e.queueId e.serviceUnits e.outputCapacity e.data)

/-- Exact BLAKE3 digest of the payload-free job envelope carried identically by a
request and its canonical cancellation (`"crucible.accelerator-job.v1\0"` with empty data). -/
def jobEnvelopeDigest (e : AcceleratorEntry) : Blake3Digest :=
  Crucible.Crypto.Blake3.hash
    (jobIdentityMaterial e.accelClass e.jobKind e.queueId e.serviceUnits e.outputCapacity ByteArray.empty)

/-! ## Section 3: All four `accelerator.*` fault effects (`node_effect.rs`) -/

/-- Accelerator lifecycle transition matching `node_effect.rs::AcceleratorTransition`. -/
inductive AcceleratorTransition where
  /-- Remove the device from enumeration. -/
  | disappear
  /-- Reset device, queues, and declared memory. -/
  | reset
  /-- Restore enumeration and initialize the device. -/
  | reconnect
  deriving BEq, DecidableEq, Repr

/-- Retention policy for volatile accelerator queues or attached memory, matching
`node_effect.rs::NodeStatePolicy`. -/
inductive AcceleratorStatePolicy where
  /-- Preserve the named state. -/
  | preserve
  /-- Clear the named state. -/
  | clear
  /-- Reinitialize through the production device's reset semantics. -/
  | deviceReset
  deriving BEq, DecidableEq, Repr

/-- `accelerator.lifecycle` fault effect parameters. -/
structure AcceleratorLifecycle where
  /-- Nonzero 32-byte target accelerator device identity digest. -/
  deviceId : ByteArray
  /-- Requested lifecycle transition (`disappear`, `reset`, `reconnect`). -/
  transition : AcceleratorTransition
  /-- Pending queue retention policy. -/
  queuePolicy : AcceleratorStatePolicy
  /-- Attached device memory retention policy. -/
  memoryPolicy : AcceleratorStatePolicy
  deriving DecidableEq

/-- `accelerator.result_transform` fault effect parameters. -/
structure AcceleratorResultTransform where
  /-- Target manifest job kind (`≠ 0`). -/
  jobKind : UInt16
  /-- Optional exact queue identifier (`none` matches every queue). -/
  queue : Option UInt16
  /-- Starting byte offset within the completion output buffer. -/
  offset : UInt64
  /-- Nonempty selected-bit mask containing at least one nonzero byte. -/
  mask : ByteArray
  /-- Replacement bit values under `mask` (same byte length as `mask`). -/
  value : ByteArray
  deriving DecidableEq

namespace AcceleratorResultTransform

/-- Validates `AcceleratorResultTransform` matching `node_effect.rs::validate`. -/
def isValid (t : AcceleratorResultTransform) : Bool :=
  t.jobKind != 0
    && t.mask.size > 0
    && hasNonzeroByte t.mask
    && t.mask.size == t.value.size

/-- Returns `true` iff `t` selects a completion with `(jobKind, queueId)`. -/
def matchesJob (t : AcceleratorResultTransform) (jobKind queueId : UInt16) : Bool :=
  t.jobKind == jobKind && match t.queue with
    | none => true
    | some q => q == queueId

end AcceleratorResultTransform

/-- Applies one `AcceleratorResultTransform` bit-exact to completion output bytes.

Bytes before `t.offset` are preserved verbatim; from `t.offset` onward, the
selected bits of `t.mask` (cycled across the tail) are replaced with the
corresponding bits of `t.value`, leaving unmasked bits untouched. -/
def applyResultTransform (output : ByteArray) (t : AcceleratorResultTransform) : ByteArray :=
  if t.mask.size == 0 || t.value.size == 0 then
    output
  else
    mkBytes output.size fun i =>
      if i < t.offset.toNat then
        byteAt output i
      else
        let j := i - t.offset.toNat
        let o := byteAt output i
        let m := byteAt t.mask (j % t.mask.size)
        let v := byteAt t.value (j % t.value.size)
        (o &&& (~~~m)) ||| (v &&& m)

/-- Applies every matching armed `AcceleratorResultTransform` in order. -/
def applyResultTransforms (jobKind queueId : UInt16) (transforms : List AcceleratorResultTransform)
    (output : ByteArray) : ByteArray :=
  transforms.foldl (fun acc t =>
    if t.matchesJob jobKind queueId then applyResultTransform acc t else acc) output

/-- `applyResultTransform` preserves output byte length. -/
theorem applyResultTransform_size (output : ByteArray) (t : AcceleratorResultTransform) :
    (applyResultTransform output t).size = output.size := by
  unfold applyResultTransform
  split
  · rfl
  · exact mkBytes_size _ _

/-- `applyResultTransforms` preserves output byte length. -/
theorem applyResultTransforms_size (jobKind queueId : UInt16)
    (transforms : List AcceleratorResultTransform) (output : ByteArray) :
    (applyResultTransforms jobKind queueId transforms output).size = output.size := by
  unfold applyResultTransforms
  induction transforms generalizing output with
  | nil => rfl
  | cons t rest ih =>
    simp only [List.foldl_cons]
    rw [ih]
    split
    · exact applyResultTransform_size output t
    · rfl

/-- Accelerator-memory ECC classification matching `node_effect.rs::MemoryEccKind`. -/
inductive AcceleratorEccKind where
  /-- Platform reports and corrects the ECC error. -/
  | corrected
  /-- Platform reports an uncorrectable ECC error. -/
  | uncorrectable
  deriving BEq, DecidableEq, Repr

/-- `accelerator.memory_event` fault effect parameters. -/
structure AcceleratorMemoryEvent where
  /-- Device-memory byte offset. -/
  offset : UInt64
  /-- Positive byte length of the targeted device-memory range. -/
  length : UInt64
  /-- Optional ECC report class. -/
  ecc : Option AcceleratorEccKind
  /-- Optional architecture/device ECC syndrome. -/
  syndrome : Option UInt64
  /-- Optional exact XOR/data transform mask bytes. -/
  transform : Option ByteArray
  deriving DecidableEq

namespace AcceleratorMemoryEvent

/-- Strict mutual exclusivity invariant between ECC reporting and data transforms
matching `node_effect.rs::validate`:
`(ecc.isSome ∧ syndrome.isSome ∧ transform.isNone) ∨
 (ecc.isNone ∧ syndrome.isNone ∧ transform.isSome ∧ transformLen > 0)`. -/
def exclusivityHolds (ev : AcceleratorMemoryEvent) : Prop :=
  (ev.ecc.isSome = true ∧ ev.syndrome.isSome = true ∧ ev.transform.isNone = true) ∨
  (ev.ecc.isNone = true ∧ ev.syndrome.isNone = true ∧
    ∃ bs, ev.transform = some bs ∧ bs.size > 0)

/-- Executable validator for strict ECC-vs-transform mutual exclusivity. -/
def isExclusive (ev : AcceleratorMemoryEvent) : Bool :=
  let eccBranch := ev.ecc.isSome && ev.syndrome.isSome && ev.transform.isNone
  let transformBranch :=
    ev.ecc.isNone && ev.syndrome.isNone &&
    match ev.transform with
    | some bs => bs.size > 0 && hasNonzeroByte bs
    | none => false
  eccBranch || transformBranch

/-- Predicate detecting a combined ECC + transform event (permitted only under the
weakened `allowBothEccAndTransform` rule). -/
def isBothEccAndTransform (ev : AcceleratorMemoryEvent) : Bool :=
  ev.ecc.isSome && ev.syndrome.isSome &&
  match ev.transform with
  | some bs => bs.size > 0 && hasNonzeroByte bs
  | none => false

/-- Validates that `[offset, offset + length)` is nonempty and does not overflow `u64`. -/
def rangeValid (ev : AcceleratorMemoryEvent) : Bool :=
  ev.length != 0 && (checkedAddU64 ev.offset ev.length).isSome

/-- `ev.isExclusive = true` implies `ev.exclusivityHolds`. -/
theorem exclusivityHolds_of_isExclusive {ev : AcceleratorMemoryEvent}
    (h : ev.isExclusive = true) : ev.exclusivityHolds := by
  unfold isExclusive at h
  simp only [Bool.or_eq_true, Bool.and_eq_true] at h
  rcases h with ⟨⟨hecc, hsyn⟩, htr⟩ | ⟨⟨hecc, hsyn⟩, htr⟩
  · exact .inl ⟨hecc, hsyn, htr⟩
  · cases htv : ev.transform with
    | none => simp [htv] at htr
    | some bs =>
      simp only [htv, Bool.and_eq_true, decide_eq_true_eq] at htr
      exact .inr ⟨hecc, hsyn, bs, htv, htr.1⟩

/-- Every exclusive memory event cannot carry both `ecc` and `transform`. -/
theorem not_both_of_exclusivityHolds {ev : AcceleratorMemoryEvent}
    (h : ev.exclusivityHolds) :
    ¬ (ev.ecc.isSome = true ∧ ev.transform.isSome = true) := by
  intro ⟨hecc, htr⟩
  rcases h with ⟨_, _, hnone⟩ | ⟨hnone, _, _⟩
  · cases htv : ev.transform with
    | none => simp [htv] at htr
    | some _ => simp [htv] at hnone
  · cases hev : ev.ecc with
    | none => simp [hev] at hecc
    | some _ => simp [hev] at hnone

end AcceleratorMemoryEvent

/-- `accelerator.service` capacity, rate, thermal, and power configuration
matching `node_effect.rs::NodeEffectSpecification::AcceleratorService`. -/
structure AcceleratorServiceConfig where
  /-- Exact positive compute-capacity numerator (`0 < capacityNum ≤ capacityDen`). -/
  capacityNum : UInt64
  /-- Exact positive compute-capacity denominator (`capacityNum ≤ capacityDen`). -/
  capacityDen : UInt64
  /-- Optional positive memory bandwidth cap in bytes per second. -/
  memoryBps : Option UInt64
  /-- Optional positive job service-rate cap in jobs per second. -/
  jobsPerSec : Option UInt64
  /-- Modeled temperature in millikelvin (`> 0`). -/
  temperatureMillikelvin : UInt64
  /-- Modeled power draw in milliwatts (`> 0`). -/
  powerMilliwatts : UInt64
  deriving BEq, DecidableEq, Repr

namespace AcceleratorServiceConfig

/-- Healthy default 1:1 service configuration (300 K, 150 W, uncapped rates). -/
def default : AcceleratorServiceConfig where
  capacityNum := 1
  capacityDen := 1
  memoryBps := none
  jobsPerSec := none
  temperatureMillikelvin := 300_000
  powerMilliwatts := 150_000

/-- Executable validator enforcing `0 < num ≤ den`, positive optional rates,
`temperatureMillikelvin > 0`, and `powerMilliwatts > 0`. -/
def isValid (cfg : AcceleratorServiceConfig) : Bool :=
  0 < cfg.capacityNum.toNat
    && cfg.capacityNum.toNat ≤ cfg.capacityDen.toNat
    && (match cfg.memoryBps with | none => true | some bps => bps != 0)
    && (match cfg.jobsPerSec with | none => true | some jps => jps != 0)
    && cfg.temperatureMillikelvin != 0
    && cfg.powerMilliwatts != 0

/-- Exact integer ceiling-scaled service units under `capacityNum / capacityDen`:
`ceil(units * capacityDen / capacityNum)`, or `none` on division by zero or
64-bit unsigned overflow. -/
def effectiveServiceUnits (cfg : AcceleratorServiceConfig) (units : UInt64) : Option UInt64 :=
  let num := cfg.capacityNum.toNat
  let den := cfg.capacityDen.toNat
  if num == 0 then
    none
  else
    let scaled := (units.toNat * den + num - 1) / num
    if scaled < 2 ^ 64 then some (UInt64.ofNat scaled) else none

end AcceleratorServiceConfig

/-! ## Section 4: Deterministic integer-only `AcceleratorServicer` -/

/-- Minimum signed 32-bit two's-complement integer (`-2^31`). -/
def I32_MIN : Int := -2147483648

/-- Maximum signed 32-bit two's-complement integer (`2^31 - 1`). -/
def I32_MAX : Int := 2147483647

/-- Interprets one unsigned byte as signed `i8` (`-128..127`). -/
def u8ToI8Int (b : UInt8) : Int :=
  if b.toNat < 128 then Int.ofNat b.toNat else Int.ofNat b.toNat - 256

/-- Interprets a little-endian `UInt32` as signed `i32` (`-2^31..2^31-1`). -/
def u32ToI32Int (v : UInt32) : Int :=
  if v.toNat < 2 ^ 31 then Int.ofNat v.toNat else Int.ofNat v.toNat - 2 ^ 32

/-- Reads a little-endian signed 32-bit integer at byte offset `off`. -/
def readI32LE (bs : ByteArray) (off : Nat) : Int :=
  u32ToI32Int (readU32LE bs off)

/-- Checked signed 32-bit integer addition returning `none` on overflow. -/
def checkedAddI32 (a b : Int) : Option Int :=
  let s := a + b
  if I32_MIN ≤ s && s ≤ I32_MAX then some s else none

/-- Encodes a signed 32-bit integer as 4 little-endian two's-complement bytes. -/
def i32LE (v : Int) : ByteArray :=
  let u : UInt32 :=
    if v ≥ 0 then UInt32.ofNat v.toNat
    else UInt32.ofNat (2 ^ 32 - (-v).toNat)
  u32LE u

private theorem i32LE_size (v : Int) : (i32LE v).size = 4 := rfl

/-- GPU schema 1: checked signed `i32` elementwise vector addition, matching
`accelerator_io_servicer.rs::execute_gpu_vector_add`. -/
def executeGpuVectorAdd (input : ByteArray) (capacity : Nat) : UInt16 × ByteArray :=
  if input.size < 4 then
    (ACCELERATOR_STATUS_MALFORMED_JOB, ByteArray.empty)
  else
    let count := (readU32LE input 0).toNat
    if input.size != 4 + count * 8 || count * 4 > capacity then
      (ACCELERATOR_STATUS_MALFORMED_JOB, ByteArray.empty)
    else
      let rec loop (idx : Nat) : Nat → ByteArray → UInt16 × ByteArray
        | 0, acc => (ACCELERATOR_STATUS_OK, acc)
        | rem + 1, acc =>
          let lhs := readI32LE input (4 + idx * 4)
          let rhs := readI32LE input (4 + count * 4 + idx * 4)
          match checkedAddI32 lhs rhs with
          | none => (ACCELERATOR_STATUS_ARITHMETIC_OVERFLOW, ByteArray.empty)
          | some sum => loop (idx + 1) rem (acc ++ i32LE sum)
      loop 0 count ByteArray.empty

/-- TPU schema 1: checked signed `i8 × i8 → i32` matrix multiplication, matching
`accelerator_io_servicer.rs::execute_tpu_i8_matmul`. -/
def executeTpuI8Matmul (input : ByteArray) (capacity : Nat) : UInt16 × ByteArray :=
  if input.size < 6 then
    (ACCELERATOR_STATUS_MALFORMED_JOB, ByteArray.empty)
  else
    let m := (readU16LE input 0).toNat
    let k := (readU16LE input 2).toNat
    let n := (readU16LE input 4).toNat
    let lhsLen := m * k
    let rhsLen := k * n
    let expected := 6 + lhsLen + rhsLen
    let outputLen := m * n * 4
    if m == 0 || k == 0 || n == 0 || input.size != expected || outputLen > capacity then
      (ACCELERATOR_STATUS_MALFORMED_JOB, ByteArray.empty)
    else
      let rec dotLoop (row col inner : Nat) : Nat → Int → Option Int
        | 0, sum => some sum
        | rem + 1, sum =>
          let a := u8ToI8Int (byteAt input (6 + row * k + inner))
          let b := u8ToI8Int (byteAt input (6 + lhsLen + inner * n + col))
          match checkedAddI32 sum (a * b) with
          | none => none
          | some next => dotLoop row col (inner + 1) rem next
      let rec cellLoop (cell : Nat) : Nat → ByteArray → UInt16 × ByteArray
        | 0, acc => (ACCELERATOR_STATUS_OK, acc)
        | rem + 1, acc =>
          let row := cell / n
          let col := cell % n
          match dotLoop row col 0 k 0 with
          | none => (ACCELERATOR_STATUS_ARITHMETIC_OVERFLOW, ByteArray.empty)
          | some sum => cellLoop (cell + 1) rem (acc ++ i32LE sum)
      cellLoop 0 (m * n) ByteArray.empty

/-- FPGA schema 1: deterministic 256-byte lookup table mapping, matching
`accelerator_io_servicer.rs::execute_fpga_lut`. -/
def executeFpgaLut (input : ByteArray) (capacity : Nat) : UInt16 × ByteArray :=
  if input.size < 256 then
    (ACCELERATOR_STATUS_MALFORMED_JOB, ByteArray.empty)
  else
    let valLen := input.size - 256
    if valLen > capacity then
      (ACCELERATOR_STATUS_MALFORMED_JOB, ByteArray.empty)
    else
      let output := mkBytes valLen fun i =>
        let idx := (byteAt input (256 + i)).toNat
        byteAt input idx
      (ACCELERATOR_STATUS_OK, output)

/-- Dispatches one deterministic integer-only accelerator job across the three
closed schemas (`gpu`/`tpu`/`fpga` with `jobKind = 1`), matching
`accelerator_io_servicer.rs::execute_request`. -/
def executeJob (accelClass : AcceleratorClass) (jobKind : UInt16)
    (input : ByteArray) (capacity : Nat) : UInt16 × ByteArray :=
  if jobKind != 1 then
    (ACCELERATOR_STATUS_UNSUPPORTED_JOB, ByteArray.empty)
  else
    match accelClass with
    | .gpu => executeGpuVectorAdd input capacity
    | .tpu => executeTpuI8Matmul input capacity
    | .fpga => executeFpgaLut input capacity

private theorem executeGpuVectorAdd_loop_size (input : ByteArray) (count idx rem : Nat)
    (acc : ByteArray) (hacc : acc.size = idx * 4) :
    (executeGpuVectorAdd.loop input count idx rem acc).2.size ≤ (idx + rem) * 4 := by
  induction rem generalizing idx acc with
  | zero =>
    simp [executeGpuVectorAdd.loop, hacc]
  | succ r ih =>
    unfold executeGpuVectorAdd.loop
    dsimp only
    cases checkedAddI32 (readI32LE input (4 + idx * 4))
        (readI32LE input (4 + count * 4 + idx * 4)) with
    | none => simp [ByteArray.size]
    | some sum =>
      have hsz : (acc ++ i32LE sum).size = (idx + 1) * 4 := by
        rw [ByteArray.size_append, hacc, i32LE_size]; omega
      have h := ih (idx + 1) (acc ++ i32LE sum) hsz
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using h

private theorem executeTpuI8Matmul_cellLoop_size (input : ByteArray)
    (k n lhsLen cell rem : Nat) (acc : ByteArray) (hacc : acc.size = cell * 4) :
    (executeTpuI8Matmul.cellLoop input k n lhsLen cell rem acc).2.size ≤ (cell + rem) * 4 := by
  induction rem generalizing cell acc with
  | zero =>
    simp [executeTpuI8Matmul.cellLoop, hacc]
  | succ r ih =>
    unfold executeTpuI8Matmul.cellLoop
    dsimp only
    cases executeTpuI8Matmul.dotLoop input k n lhsLen (cell / n) (cell % n) 0 k 0 with
    | none => simp [ByteArray.size]
    | some sum =>
      have hsz : (acc ++ i32LE sum).size = (cell + 1) * 4 := by
        rw [ByteArray.size_append, hacc, i32LE_size]; omega
      have h := ih (cell + 1) (acc ++ i32LE sum) hsz
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using h

/-- Every deterministic job execution produces an output fitting within `capacity`. -/
theorem executeJob_output_le_capacity (accelClass : AcceleratorClass) (jobKind : UInt16)
    (input : ByteArray) (capacity : Nat) :
    (executeJob accelClass jobKind input capacity).2.size ≤ capacity := by
  unfold executeJob
  split
  · simp [ByteArray.size]
  · cases accelClass with
    | gpu =>
      dsimp only
      unfold executeGpuVectorAdd
      split
      · simp [ByteArray.size]
      · dsimp only
        split
        · simp [ByteArray.size]
        · rename_i _ hcond
          simp only [Bool.or_eq_true, bne_iff_ne, decide_eq_true_eq, not_or] at hcond
          have hcap : (readU32LE input 0).toNat * 4 ≤ capacity := Nat.le_of_not_lt hcond.2
          have hloop := executeGpuVectorAdd_loop_size input (readU32LE input 0).toNat 0
            (readU32LE input 0).toNat ByteArray.empty rfl
          rw [Nat.zero_add] at hloop
          exact Nat.le_trans hloop hcap
    | tpu =>
      dsimp only
      unfold executeTpuI8Matmul
      split
      · simp [ByteArray.size]
      · dsimp only
        split
        · simp [ByteArray.size]
        · rename_i _ hcond
          simp only [Bool.or_eq_true, beq_iff_eq, bne_iff_ne, decide_eq_true_eq, not_or] at hcond
          have hcap :
              (readU16LE input 0).toNat * (readU16LE input 4).toNat * 4 ≤ capacity :=
            Nat.le_of_not_lt hcond.2
          have hloop := executeTpuI8Matmul_cellLoop_size input
            (readU16LE input 2).toNat (readU16LE input 4).toNat
            ((readU16LE input 0).toNat * (readU16LE input 2).toNat)
            0 ((readU16LE input 0).toNat * (readU16LE input 4).toNat) ByteArray.empty rfl
          rw [Nat.zero_add] at hloop
          exact Nat.le_trans hloop hcap
    | fpga =>
      dsimp only
      unfold executeFpgaLut
      split
      · simp [ByteArray.size]
      · dsimp only
        split
        · simp [ByteArray.size]
        · rename_i _ hle
          dsimp only
          rw [mkBytes_size]
          exact Nat.le_of_not_lt hle

/-- Transport identity key `(generation, sequence)` of a queued accelerator request. -/
structure JobKey where
  generation : UInt64
  sequence : UInt64
  deriving DecidableEq, Repr, Ord

/-- One queued accelerator request held by `AcceleratorServicer`. -/
structure PendingJob where
  /-- Unique `(generation, sequence)` key. -/
  key : JobKey
  /-- Original validated request entry (`flags = 0`). -/
  request : AcceleratorEntry
  /-- Exact BLAKE3 `jobIdentityDigest` of `request`. -/
  jobDigest : Blake3Digest
  /-- Guest instruction coordinate at which the completion becomes due. -/
  dueIcount : UInt64
  /-- `true` if `submitIcount + effectiveServiceUnits` overflowed `u64`. -/
  dueOverflow : Bool
  deriving DecidableEq

/-- Deterministic integer-only host accelerator servicer state, modeling
`QemuLiveAcceleratorServicer`. -/
structure AcceleratorServicer where
  /-- Queued jobs awaiting completion or cancellation (`length ≤ 128`). -/
  pending : List PendingJob
  /-- Published completion entries (`flags = 1`). -/
  completions : List AcceleratorEntry
  /-- Count of normally completed jobs. -/
  completedCount : Nat
  /-- Count of cancelled jobs (`status = ACCELERATOR_STATUS_CANCELLED`). -/
  cancelledCount : Nat
  deriving DecidableEq

namespace AcceleratorServicer

/-- Empty initial servicer with no queued jobs or completions. -/
def empty : AcceleratorServicer where
  pending := []
  completions := []
  completedCount := 0
  cancelledCount := 0

end AcceleratorServicer

/-- Builds a canonical completion `AcceleratorEntry` from a source entry, status,
and output payload (matching `accelerator_io_servicer.rs::completion_for`). -/
def buildCompletion (src : AcceleratorEntry) (status : UInt16)
    (output : ByteArray) : AcceleratorEntry where
  sequence := src.sequence
  generation := src.generation
  deviceId := src.deviceId
  accelClass := src.accelClass
  jobKind := src.jobKind
  queueId := src.queueId
  status := status
  protocolVersion := ACCELERATOR_PROTOCOL_VERSION
  flags := ACCELERATOR_FLAG_COMPLETION
  serviceUnits := src.serviceUnits
  submitIcount := src.submitIcount
  outputCapacity := src.outputCapacity
  data := output

/-- Every completion built from a valid source entry with `output.size ≤ outputCapacity`
is itself a valid completion entry. -/
theorem buildCompletion_isValid (src : AcceleratorEntry) (status : UInt16) (output : ByteArray)
    (hsrc : src.isValid = true) (hfit : output.size ≤ src.outputCapacity.toNat) :
    (buildCompletion src status output).isValid = true ∧
    (buildCompletion src status output).flags = ACCELERATOR_FLAG_COMPLETION := by
  have hwf := AcceleratorEntry.wellFormed_of_isValid hsrc
  have hleMax : output.size ≤ ACCELERATOR_MAX_DATA := Nat.le_trans hfit hwf.outputCapacityLeMax
  refine ⟨AcceleratorEntry.isValid_of_wellFormed ?_, rfl⟩
  refine {
    protocolVersionEq := rfl
    sequenceNeZero := hwf.sequenceNeZero
    generationNeZero := hwf.generationNeZero
    deviceIdSize := hwf.deviceIdSize
    deviceIdNonzero := hwf.deviceIdNonzero
    jobKindNeZero := hwf.jobKindNeZero
    serviceUnitsNeZero := hwf.serviceUnitsNeZero
    outputCapacityNeZero := hwf.outputCapacityNeZero
    outputCapacityLeMax := hwf.outputCapacityLeMax
    flagsLeMax := show ACCELERATOR_FLAG_COMPLETION ≤ ACCELERATOR_FLAG_CANCELLATION by decide
    statusZeroUnlessCompletion := fun hne => absurd rfl hne
    dataSizeLeMax := hleMax
    completionDataFitsCapacity := fun _ => hfit
    cancellationInvariant := fun h => by
      exfalso
      exact (by decide : ACCELERATOR_FLAG_COMPLETION ≠ ACCELERATOR_FLAG_CANCELLATION) h
  }

/-- Looks up a pending job by transport key `(generation, sequence)`. -/
def findPendingByKey (pending : List PendingJob) (key : JobKey) : Option PendingJob :=
  pending.find? fun p => p.key == key

/-- Finds the first pending job whose `dueIcount ≤ guestIcount`. -/
def findNextDueJob (pending : List PendingJob) (guestIcount : UInt64) : Option PendingJob :=
  pending.find? fun p => p.dueIcount ≤ guestIcount

/-- Removes the first pending job with key `key`. -/
def removePendingByKey (pending : List PendingJob) (key : JobKey) : List PendingJob :=
  match pending with
  | [] => []
  | p :: rest => if p.key == key then rest else p :: removePendingByKey rest key

private theorem removePendingByKey_length_le (pending : List PendingJob) (key : JobKey) :
    (removePendingByKey pending key).length ≤ pending.length := by
  induction pending with
  | nil => simp [removePendingByKey]
  | cons p rest ih =>
    unfold removePendingByKey
    split
    · exact Nat.le_succ _
    · simp only [List.length_cons]
      omega

private theorem mem_removePendingByKey {pending : List PendingJob} {key : JobKey} {x : PendingJob}
    (h : x ∈ removePendingByKey pending key) : x ∈ pending := by
  induction pending with
  | nil => simp [removePendingByKey] at h
  | cons p rest ih =>
    unfold removePendingByKey at h
    split at h
    · exact List.mem_cons_of_mem p h
    · cases List.mem_cons.mp h with
      | inl heq => exact heq ▸ List.mem_cons_self
      | inr hrest => exact List.mem_cons_of_mem p (ih hrest)

private theorem removePendingByKey_nodup {pending : List PendingJob} {key : JobKey}
    (hnd : (pending.map (·.key)).Nodup) :
    ((removePendingByKey pending key).map (·.key)).Nodup := by
  induction pending with
  | nil => simp [removePendingByKey]
  | cons p rest ih =>
    simp only [List.map_cons, List.nodup_cons] at hnd
    unfold removePendingByKey
    split
    · exact hnd.2
    · simp only [List.map_cons, List.nodup_cons]
      refine ⟨?_, ih hnd.2⟩
      intro hmem
      rw [List.mem_map] at hmem
      rcases hmem with ⟨q, hq, hqk⟩
      have hq' : q ∈ rest := mem_removePendingByKey hq
      exact hnd.1 (List.mem_map.mpr ⟨q, hq', hqk⟩)

/-- Computes the completion entry for one queued `PendingJob` under armed
`resultTransforms`, matching `QemuLiveAcceleratorServicer::service`. -/
def completePendingJob (transforms : List AcceleratorResultTransform)
    (job : PendingJob) : AcceleratorEntry :=
  if job.dueOverflow then
    buildCompletion job.request ACCELERATOR_STATUS_MALFORMED_JOB ByteArray.empty
  else
    let (status, rawOutput) :=
      executeJob job.request.accelClass job.request.jobKind
        job.request.data job.request.outputCapacity.toNat
    let finalOutput :=
      if status == ACCELERATOR_STATUS_OK then
        applyResultTransforms job.request.jobKind job.request.queueId transforms rawOutput
      else
        rawOutput
    buildCompletion job.request status finalOutput

/-- Every completion produced by `completePendingJob` from a valid pending job
is a valid completion entry (`flags = 1`). -/
theorem completePendingJob_isValid (transforms : List AcceleratorResultTransform)
    (job : PendingJob) (hvalid : job.request.isValid = true) :
    (completePendingJob transforms job).isValid = true ∧
    (completePendingJob transforms job).flags = ACCELERATOR_FLAG_COMPLETION := by
  unfold completePendingJob
  split
  · exact buildCompletion_isValid job.request ACCELERATOR_STATUS_MALFORMED_JOB ByteArray.empty
      hvalid (Nat.zero_le _)
  · have hle : (executeJob job.request.accelClass job.request.jobKind
        job.request.data job.request.outputCapacity.toNat).2.size ≤
        job.request.outputCapacity.toNat :=
      executeJob_output_le_capacity _ _ _ _
    have hfit :
        (if (executeJob job.request.accelClass job.request.jobKind
              job.request.data job.request.outputCapacity.toNat).1 == ACCELERATOR_STATUS_OK then
          applyResultTransforms job.request.jobKind job.request.queueId transforms
            (executeJob job.request.accelClass job.request.jobKind
              job.request.data job.request.outputCapacity.toNat).2
        else
          (executeJob job.request.accelClass job.request.jobKind
            job.request.data job.request.outputCapacity.toNat).2).size ≤
        job.request.outputCapacity.toNat := by
      split
      · rw [applyResultTransforms_size]; exact hle
      · exact hle
    exact buildCompletion_isValid job.request _ _ hvalid hfit

/-- Applies a sparse byte-XOR memory transform across `[offset, offset + length)`
to `mem` (bounded to the transform mask length for deterministic updates). -/
def applyDeviceMemoryTransform (mem : List (UInt64 × UInt8))
    (offset : UInt64) (mask : ByteArray) : List (UInt64 × UInt8) :=
  let rec setByte (addr : UInt64) (val : UInt8) : List (UInt64 × UInt8) → List (UInt64 × UInt8)
    | [] => [(addr, val)]
    | (k, v) :: rest => if k == addr then (k, val) :: rest else (k, v) :: setByte addr val rest
  let rec getByte (addr : UInt64) : List (UInt64 × UInt8) → UInt8
    | [] => 0
    | (k, v) :: rest => if k == addr then v else getByte addr rest
  (List.range mask.size).foldl (fun acc i =>
    let addr := offset + UInt64.ofNat i
    let cur := getByte addr acc
    setByte addr (cur ^^^ byteAt mask i) acc) mem

/-! ## Section 5: 6-Part `StepMachine` -/

/-! ### Part 1: Rules and State -/

/-- Policy knobs for the accelerator co-simulation machine. -/
structure Rules where
  /-- Weakened rule (`false` in production): when `true`, allows an
  `AcceleratorMemoryEvent` to carry both an ECC report and a byte transform
  simultaneously, violating `node_effect.rs` mutual exclusivity. -/
  allowBothEccAndTransform : Bool := false
  deriving BEq, DecidableEq, Repr

/-- Production strict rule set (`allowBothEccAndTransform = false`). -/
def strictRules : Rules := {}

/-- Weakened rule set permitting simultaneous ECC and byte transform on one memory event. -/
def bothEccAndTransformRules : Rules := { allowBothEccAndTransform := true }

/-- Complete state of the deterministic accelerator co-simulation and fault machine. -/
structure State where
  /-- Whether the accelerator device is enumerated and accepting requests. -/
  devicePresent : Bool
  /-- Deterministic integer-only host servicer (queue + completions). -/
  servicer : AcceleratorServicer
  /-- Armed `accelerator.result_transform` rules applied on completion. -/
  resultTransforms : List AcceleratorResultTransform
  /-- Sparse attached device-memory image (`offset ↦ byte`). -/
  deviceMemory : List (UInt64 × UInt8)
  /-- Recorded `accelerator.memory_event` history. -/
  memoryEvents : List AcceleratorMemoryEvent
  /-- Active `accelerator.service` capacity/thermal/power configuration. -/
  serviceConfig : AcceleratorServiceConfig
  /-- Total `accelerator.lifecycle` transitions applied. -/
  lifecycleTransitions : Nat
  /-- Count of memory-event exclusivity violations (must remain `0` under strict rules). -/
  exclusivityViolations : Nat
  deriving DecidableEq

/-- Clean initial accelerator state: device present, empty queue, healthy 1:1 service. -/
def State.init : State where
  devicePresent := true
  servicer := AcceleratorServicer.empty
  resultTransforms := []
  deviceMemory := []
  memoryEvents := []
  serviceConfig := AcceleratorServiceConfig.default
  lifecycleTransitions := 0
  exclusivityViolations := 0

/-! ### Part 2: Events and Refusals -/

/-- Transitions of the accelerator co-simulation and fault machine. -/
inductive Event where
  /-- Submit a canonical request entry (`flags = 0`) into the host servicer queue. -/
  | submitJob (entry : AcceleratorEntry)
  /-- Execute and publish the next pending job due at `guestIcount`. -/
  | completeNextJob (guestIcount : UInt64)
  /-- Cancel a queued job matching both its canonical envelope and exact `jobIdentityDigest`. -/
  | cancelJob (cancellation : AcceleratorEntry) (targetJobDigest : Blake3Digest)
  /-- Apply an `accelerator.lifecycle` transition (`disappear | reset | reconnect`). -/
  | applyLifecycle (effect : AcceleratorLifecycle)
  /-- Arm an `accelerator.result_transform` rule for matching completions. -/
  | armResultTransform (transform : AcceleratorResultTransform)
  /-- Apply an `accelerator.memory_event` (strictly ECC OR transform). -/
  | applyMemoryEvent (event : AcceleratorMemoryEvent)
  /-- Install an `accelerator.service` capacity, rate, thermal, and power configuration. -/
  | configureService (config : AcceleratorServiceConfig)
  deriving DecidableEq

/-- Structured refusal reasons returned by `checkWith` / `check`. -/
inductive Refusal where
  /-- Device is currently absent (`disappear`ed). -/
  | deviceAbsent
  /-- Shared-memory `AcceleratorEntry` failed canonical validation. -/
  | invalidEntry
  /-- `submitJob` received a non-request entry (`flags ≠ 0`). -/
  | notARequest
  /-- `cancelJob` received a non-cancellation entry (`flags ≠ 2`). -/
  | notACancellation
  /-- Pending queue has reached `ACCELERATOR_QUEUE_CAPACITY` (128). -/
  | queueFull
  /-- Duplicate `(generation, sequence)` identity already pending. -/
  | duplicateJobKey
  /-- Target `(generation, sequence)` is not queued for cancellation. -/
  | unknownJobKey
  /-- Cancellation envelope or `jobIdentityDigest` did not match the queued job. -/
  | cancellationMismatch
  /-- No pending job is due at `guestIcount`. -/
  | noDueJob
  /-- Lifecycle device identity was not a nonzero 32-byte digest. -/
  | invalidDeviceId
  /-- `AcceleratorResultTransform` failed mask/value validation. -/
  | invalidResultTransform
  /-- `AcceleratorMemoryEvent` byte range was empty or overflowed `u64`. -/
  | invalidMemoryRange
  /-- `AcceleratorMemoryEvent` violated ECC-vs-transform mutual exclusivity. -/
  | memoryEventNotExclusive
  /-- `AcceleratorServiceConfig` violated ratio, rate, thermal, or power bounds. -/
  | invalidServiceConfig
  deriving BEq, DecidableEq, Repr

/-! ### Part 3: Guards, Executable Checker, Soundness, and Transition Function -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .submitJob entry =>
    s.devicePresent = true ∧
    entry.isValid = true ∧
    entry.flags = ACCELERATOR_FLAG_REQUEST ∧
    s.servicer.pending.length < ACCELERATOR_QUEUE_CAPACITY ∧
    (s.servicer.pending.any fun p =>
      p.key == { generation := entry.generation, sequence := entry.sequence }) = false
  | .completeNextJob guestIcount =>
    s.devicePresent = true ∧
    ∃ p, findNextDueJob s.servicer.pending guestIcount = some p
  | .cancelJob cancel targetJobDigest =>
    s.devicePresent = true ∧
    cancel.isValid = true ∧
    cancel.flags = ACCELERATOR_FLAG_CANCELLATION ∧
    ∃ p,
      findPendingByKey s.servicer.pending
        { generation := cancel.generation, sequence := cancel.sequence } = some p ∧
      sameJobEnvelope cancel p.request = true ∧
      jobEnvelopeDigest cancel = jobEnvelopeDigest p.request ∧
      targetJobDigest = p.jobDigest
  | .applyLifecycle eff =>
    eff.deviceId.size = ACCELERATOR_DEVICE_ID_BYTES ∧
    isAllZero eff.deviceId = false
  | .armResultTransform tr =>
    tr.isValid = true
  | .applyMemoryEvent ev =>
    ev.rangeValid = true ∧
    (if rules.allowBothEccAndTransform then
      ev.isExclusive = true ∨ ev.isBothEccAndTransform = true
    else
      ev.isExclusive = true)
  | .configureService cfg =>
    cfg.isValid = true

/-- Production strict guard predicate (`rules = strictRules`). -/
abbrev Allowed (s : State) (e : Event) : Prop :=
  AllowedWith strictRules s e

/-- Executable event checker parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .submitJob entry =>
    if !s.devicePresent then .error .deviceAbsent
    else if !entry.isValid then .error .invalidEntry
    else if entry.flags != ACCELERATOR_FLAG_REQUEST then .error .notARequest
    else if s.servicer.pending.length ≥ ACCELERATOR_QUEUE_CAPACITY then .error .queueFull
    else if s.servicer.pending.any (fun p =>
        p.key == { generation := entry.generation, sequence := entry.sequence }) then
      .error .duplicateJobKey
    else .ok ()
  | .completeNextJob guestIcount =>
    if !s.devicePresent then .error .deviceAbsent
    else match findNextDueJob s.servicer.pending guestIcount with
      | some _ => .ok ()
      | none => .error .noDueJob
  | .cancelJob cancel targetJobDigest =>
    if !s.devicePresent then .error .deviceAbsent
    else if !cancel.isValid then .error .invalidEntry
    else if cancel.flags != ACCELERATOR_FLAG_CANCELLATION then .error .notACancellation
    else
      let key : JobKey := { generation := cancel.generation, sequence := cancel.sequence }
      match findPendingByKey s.servicer.pending key with
      | none => .error .unknownJobKey
      | some p =>
        if sameJobEnvelope cancel p.request
            && decide (jobEnvelopeDigest cancel = jobEnvelopeDigest p.request)
            && decide (targetJobDigest = p.jobDigest) then
          .ok ()
        else
          .error .cancellationMismatch
  | .applyLifecycle eff =>
    if eff.deviceId.size != ACCELERATOR_DEVICE_ID_BYTES || isAllZero eff.deviceId then
      .error .invalidDeviceId
    else .ok ()
  | .armResultTransform tr =>
    if tr.isValid then .ok () else .error .invalidResultTransform
  | .applyMemoryEvent ev =>
    if !ev.rangeValid then .error .invalidMemoryRange
    else if rules.allowBothEccAndTransform then
      if ev.isExclusive || ev.isBothEccAndTransform then .ok ()
      else .error .memoryEventNotExclusive
    else
      if ev.isExclusive then .ok ()
      else .error .memoryEventNotExclusive
  | .configureService cfg =>
    if cfg.isValid then .ok () else .error .invalidServiceConfig

/-- Production strict executable event checker. -/
abbrev check (s : State) (e : Event) : Except Refusal Unit :=
  checkWith strictRules s e

/-- Soundness of `checkWith`: every accepted event satisfies `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | submitJob entry =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hpres : s.devicePresent with
    | false => simp [hpres] at h
    | true =>
      simp only [hpres, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hval : entry.isValid with
      | false => simp [hval] at h
      | true =>
        simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        by_cases hfl : (entry.flags != ACCELERATOR_FLAG_REQUEST) = true
        · simp [hfl] at h
        · simp only [hfl, Bool.false_eq_true, ↓reduceIte] at h
          have hflEq : entry.flags = ACCELERATOR_FLAG_REQUEST := by
            simp only [bne_iff_ne, ne_eq] at hfl
            exact Decidable.of_not_not hfl
          by_cases hcap : s.servicer.pending.length ≥ ACCELERATOR_QUEUE_CAPACITY
          · simp [hcap] at h
          · simp only [hcap, ↓reduceIte] at h
            cases hdup : (s.servicer.pending.any fun p =>
                p.key == { generation := entry.generation, sequence := entry.sequence }) with
            | true => simp [hdup] at h
            | false =>
              exact ⟨rfl, rfl, hflEq, Nat.lt_of_not_ge hcap, rfl⟩
  | completeNextJob guestIcount =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hpres : s.devicePresent with
    | false => simp [hpres] at h
    | true =>
      simp only [hpres, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hdue : findNextDueJob s.servicer.pending guestIcount with
      | none => simp [hdue] at h
      | some p => exact ⟨rfl, p, rfl⟩
  | cancelJob cancel targetJobDigest =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hpres : s.devicePresent with
    | false => simp [hpres] at h
    | true =>
      simp only [hpres, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hval : cancel.isValid with
      | false => simp [hval] at h
      | true =>
        simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        by_cases hfl : (cancel.flags != ACCELERATOR_FLAG_CANCELLATION) = true
        · simp [hfl] at h
        · simp only [hfl, Bool.false_eq_true, ↓reduceIte] at h
          have hflEq : cancel.flags = ACCELERATOR_FLAG_CANCELLATION := by
            simp only [bne_iff_ne, ne_eq] at hfl
            exact Decidable.of_not_not hfl
          cases hfind : findPendingByKey s.servicer.pending
              { generation := cancel.generation, sequence := cancel.sequence } with
          | none => simp [hfind] at h
          | some p =>
            simp only [hfind] at h
            by_cases hm : (sameJobEnvelope cancel p.request
                && decide (jobEnvelopeDigest cancel = jobEnvelopeDigest p.request)
                && decide (targetJobDigest = p.jobDigest)) = true
            · simp only [Bool.and_eq_true, decide_eq_true_eq] at hm
              exact ⟨rfl, rfl, hflEq, p, rfl, hm.1.1, hm.1.2, hm.2⟩
            · simp [hm] at h
  | applyLifecycle eff =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hbad : (eff.deviceId.size != ACCELERATOR_DEVICE_ID_BYTES || isAllZero eff.deviceId) = true
    · simp [hbad] at h
    · simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, not_or] at hbad
      refine ⟨Decidable.of_not_not hbad.1, ?_⟩
      cases hz : isAllZero eff.deviceId with
      | false => rfl
      | true => exact absurd hz hbad.2
  | armResultTransform tr =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases htr : tr.isValid with
    | true => rfl
    | false => simp [htr] at h
  | applyMemoryEvent ev =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hr : ev.rangeValid with
    | false => simp [hr] at h
    | true =>
      simp only [hr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hrule : rules.allowBothEccAndTransform with
      | true =>
        simp only [hrule, ↓reduceIte] at h ⊢
        by_cases hok : (ev.isExclusive || ev.isBothEccAndTransform) = true
        · simp only [Bool.or_eq_true] at hok
          exact ⟨trivial, hok⟩
        · simp [hok] at h
      | false =>
        simp only [hrule, Bool.false_eq_true, ↓reduceIte] at h ⊢
        cases hex : ev.isExclusive with
        | true => exact ⟨trivial, rfl⟩
        | false => simp [hex] at h
  | configureService cfg =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hcfg : cfg.isValid with
    | true => rfl
    | false => simp [hcfg] at h

/-- Production strict soundness of `check`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e :=
  checkWith_sound strictRules s e h

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .submitJob entry =>
    let key : JobKey := { generation := entry.generation, sequence := entry.sequence }
    let (dueIcount, dueOverflow) :=
      match s.serviceConfig.effectiveServiceUnits entry.serviceUnits with
      | some scaled =>
        match checkedAddU64 entry.submitIcount scaled with
        | some due => (due, false)
        | none => (entry.submitIcount, true)
      | none => (entry.submitIcount, true)
    let job : PendingJob := {
      key
      request := entry
      jobDigest := jobIdentityDigest entry
      dueIcount
      dueOverflow
    }
    { s with
      servicer := { s.servicer with pending := job :: s.servicer.pending } }
  | .completeNextJob guestIcount =>
    match findNextDueJob s.servicer.pending guestIcount with
    | none => s
    | some job =>
      let completion := completePendingJob s.resultTransforms job
      { s with
        servicer := {
          pending := removePendingByKey s.servicer.pending job.key
          completions := completion :: s.servicer.completions
          completedCount := s.servicer.completedCount + 1
          cancelledCount := s.servicer.cancelledCount
        } }
  | .cancelJob cancel _ =>
    let key : JobKey := { generation := cancel.generation, sequence := cancel.sequence }
    match findPendingByKey s.servicer.pending key with
    | none => s
    | some _ =>
      let completion := buildCompletion cancel ACCELERATOR_STATUS_CANCELLED ByteArray.empty
      { s with
        servicer := {
          pending := removePendingByKey s.servicer.pending key
          completions := completion :: s.servicer.completions
          completedCount := s.servicer.completedCount
          cancelledCount := s.servicer.cancelledCount + 1
        } }
  | .applyLifecycle eff =>
    let nextPresent := match eff.transition with
      | .disappear => false
      | .reset => true
      | .reconnect => true
    let nextPending := match eff.queuePolicy with
      | .preserve => s.servicer.pending
      | .clear | .deviceReset => []
    let nextTransforms := match eff.queuePolicy with
      | .deviceReset => []
      | .preserve | .clear => s.resultTransforms
    let nextMemory := match eff.memoryPolicy with
      | .preserve => s.deviceMemory
      | .clear | .deviceReset => []
    { s with
      devicePresent := nextPresent
      servicer := { s.servicer with pending := nextPending }
      resultTransforms := nextTransforms
      deviceMemory := nextMemory
      lifecycleTransitions := s.lifecycleTransitions + 1 }
  | .armResultTransform tr =>
    { s with resultTransforms := tr :: s.resultTransforms }
  | .applyMemoryEvent ev =>
    let nextMemory := match ev.transform with
      | some mask => applyDeviceMemoryTransform s.deviceMemory ev.offset mask
      | none => s.deviceMemory
    let violation := if ev.isExclusive then 0 else 1
    { s with
      deviceMemory := nextMemory
      memoryEvents := ev :: s.memoryEvents
      exclusivityViolations := s.exclusivityViolations + violation }
  | .configureService cfg =>
    { s with serviceConfig := cfg }

/-- Production strict transition function. -/
abbrev apply (s : State) (e : Event) : State :=
  applyWith strictRules s e

/-- Parameterized guarded `StepMachine` for the accelerator engine. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production strict `StepMachine`. -/
def machine : StepMachine State Event Refusal :=
  machineWith strictRules

/-- Parameterized one-step relation. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production strict one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ### Part 4: Inductive Invariant and `Inv.reach` -/

/-- Inductive safety invariant preserved across every reachable strict state. -/
structure Inv (s : State) : Prop where
  /-- Pending queue depth never exceeds `ACCELERATOR_QUEUE_CAPACITY` (128). -/
  queueBounded : s.servicer.pending.length ≤ ACCELERATOR_QUEUE_CAPACITY
  /-- Every queued job holds a valid request entry with exact key and `jobIdentityDigest`. -/
  pendingValid : ∀ p ∈ s.servicer.pending,
    p.request.isValid = true ∧
    p.request.flags = ACCELERATOR_FLAG_REQUEST ∧
    p.key = { generation := p.request.generation, sequence := p.request.sequence } ∧
    p.jobDigest = jobIdentityDigest p.request
  /-- Queued `(generation, sequence)` identities are pairwise distinct. -/
  pendingDistinctKeys : (s.servicer.pending.map (·.key)).Nodup
  /-- Every published completion is a valid completion entry (`flags = 1`). -/
  completionsValid : ∀ c ∈ s.servicer.completions,
    c.isValid = true ∧ c.flags = ACCELERATOR_FLAG_COMPLETION
  /-- Every armed result transform satisfies mask/value invariants. -/
  resultTransformsValid : ∀ t ∈ s.resultTransforms, t.isValid = true
  /-- Every recorded `accelerator.memory_event` satisfies strict ECC-vs-transform exclusivity. -/
  memoryEventsExclusive : ∀ ev ∈ s.memoryEvents, ev.exclusivityHolds
  /-- Active `accelerator.service` configuration is valid. -/
  serviceConfigValid : s.serviceConfig.isValid = true
  /-- Zero exclusivity violations occurred under strict rules. -/
  noExclusivityViolations : s.exclusivityViolations = 0

/-- `State.init` satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  queueBounded := by decide
  pendingValid := by intro p hp; cases hp
  pendingDistinctKeys := List.nodup_nil
  completionsValid := by intro c hc; cases hc
  resultTransformsValid := by intro t ht; cases ht
  memoryEventsExclusive := by intro ev hev; cases hev
  serviceConfigValid := by decide
  noExclusivityViolations := rfl

/-- Every strict step preserves `Inv`. -/
theorem Inv.preserve {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨ev, hall, rfl⟩
  cases ev with
  | submitJob entry =>
    rcases hall with ⟨_, hval, hfl, hlt, hnodup⟩
    let key : JobKey := { generation := entry.generation, sequence := entry.sequence }
    have hnotMem : key ∉ s.servicer.pending.map (·.key) := by
      intro hmem
      rw [List.mem_map] at hmem
      rcases hmem with ⟨q, hq, hqk⟩
      have hany : (s.servicer.pending.any fun p => p.key == key) = true := by
        rw [List.any_eq_true]
        exact ⟨q, hq, by simp [hqk]⟩
      rw [hany] at hnodup
      cases hnodup
    refine {
      queueBounded := by
        simp only [machine, machineWith, applyWith, List.length_cons]
        omega
      pendingValid := by
        intro p hp
        simp only [machine, machineWith, applyWith, List.mem_cons] at hp
        rcases hp with rfl | hrest
        · exact ⟨hval, hfl, rfl, rfl⟩
        · exact hinv.pendingValid p hrest
      pendingDistinctKeys := by
        simp only [machine, machineWith, applyWith, List.map_cons, List.nodup_cons]
        exact ⟨hnotMem, hinv.pendingDistinctKeys⟩
      completionsValid := hinv.completionsValid
      resultTransformsValid := hinv.resultTransformsValid
      memoryEventsExclusive := hinv.memoryEventsExclusive
      serviceConfigValid := hinv.serviceConfigValid
      noExclusivityViolations := hinv.noExclusivityViolations
    }
  | completeNextJob guestIcount =>
    rcases hall with ⟨_, job, hdue⟩
    have hjobMem : job ∈ s.servicer.pending := List.mem_of_find?_eq_some hdue
    have hjobValid : job.request.isValid = true := (hinv.pendingValid job hjobMem).1
    have hcomp := completePendingJob_isValid s.resultTransforms job hjobValid
    refine {
      queueBounded := by
        simp only [machine, machineWith, applyWith, hdue]
        exact Nat.le_trans (removePendingByKey_length_le _ _) hinv.queueBounded
      pendingValid := by
        intro p hp
        simp only [machine, machineWith, applyWith, hdue] at hp
        exact hinv.pendingValid p (mem_removePendingByKey hp)
      pendingDistinctKeys := by
        simp only [machine, machineWith, applyWith, hdue]
        exact removePendingByKey_nodup hinv.pendingDistinctKeys
      completionsValid := by
        intro c hc
        simp only [machine, machineWith, applyWith, hdue, List.mem_cons] at hc
        rcases hc with rfl | hrest
        · exact hcomp
        · exact hinv.completionsValid c hrest
      resultTransformsValid := by
        simp only [machine, machineWith, applyWith, hdue]
        exact hinv.resultTransformsValid
      memoryEventsExclusive := by
        simp only [machine, machineWith, applyWith, hdue]
        exact hinv.memoryEventsExclusive
      serviceConfigValid := by
        simp only [machine, machineWith, applyWith, hdue]
        exact hinv.serviceConfigValid
      noExclusivityViolations := by
        simp only [machine, machineWith, applyWith, hdue]
        exact hinv.noExclusivityViolations
    }
  | cancelJob cancel targetJobDigest =>
    rcases hall with ⟨_, hval, _, p, hfind, _, _, _⟩
    have hcomp := buildCompletion_isValid cancel ACCELERATOR_STATUS_CANCELLED ByteArray.empty
      hval (Nat.zero_le _)
    refine {
      queueBounded := by
        simp only [machine, machineWith, applyWith, hfind]
        exact Nat.le_trans (removePendingByKey_length_le _ _) hinv.queueBounded
      pendingValid := by
        intro q hq
        simp only [machine, machineWith, applyWith, hfind] at hq
        exact hinv.pendingValid q (mem_removePendingByKey hq)
      pendingDistinctKeys := by
        simp only [machine, machineWith, applyWith, hfind]
        exact removePendingByKey_nodup hinv.pendingDistinctKeys
      completionsValid := by
        intro c hc
        simp only [machine, machineWith, applyWith, hfind, List.mem_cons] at hc
        rcases hc with rfl | hrest
        · exact hcomp
        · exact hinv.completionsValid c hrest
      resultTransformsValid := by
        simp only [machine, machineWith, applyWith, hfind]
        exact hinv.resultTransformsValid
      memoryEventsExclusive := by
        simp only [machine, machineWith, applyWith, hfind]
        exact hinv.memoryEventsExclusive
      serviceConfigValid := by
        simp only [machine, machineWith, applyWith, hfind]
        exact hinv.serviceConfigValid
      noExclusivityViolations := by
        simp only [machine, machineWith, applyWith, hfind]
        exact hinv.noExclusivityViolations
    }
  | applyLifecycle eff =>
    refine {
      queueBounded := by
        simp only [machine, machineWith, applyWith]
        cases eff.queuePolicy with
        | preserve => exact hinv.queueBounded
        | clear | deviceReset => exact Nat.zero_le _
      pendingValid := by
        intro p hp
        simp only [machine, machineWith, applyWith] at hp
        cases hqp : eff.queuePolicy with
        | preserve =>
          simp only [hqp] at hp
          exact hinv.pendingValid p hp
        | clear | deviceReset =>
          simp only [hqp] at hp
          cases hp
      pendingDistinctKeys := by
        simp only [machine, machineWith, applyWith]
        cases eff.queuePolicy with
        | preserve => exact hinv.pendingDistinctKeys
        | clear | deviceReset => exact List.nodup_nil
      completionsValid := hinv.completionsValid
      resultTransformsValid := by
        intro tr htr
        simp only [machine, machineWith, applyWith] at htr
        cases hqp : eff.queuePolicy with
        | preserve | clear =>
          simp only [hqp] at htr
          exact hinv.resultTransformsValid tr htr
        | deviceReset =>
          simp only [hqp] at htr
          cases htr
      memoryEventsExclusive := hinv.memoryEventsExclusive
      serviceConfigValid := hinv.serviceConfigValid
      noExclusivityViolations := hinv.noExclusivityViolations
    }
  | armResultTransform tr =>
    refine {
      queueBounded := hinv.queueBounded
      pendingValid := hinv.pendingValid
      pendingDistinctKeys := hinv.pendingDistinctKeys
      completionsValid := hinv.completionsValid
      resultTransformsValid := by
        intro x hx
        simp only [machine, machineWith, applyWith, List.mem_cons] at hx
        rcases hx with rfl | hrest
        · exact hall
        · exact hinv.resultTransformsValid x hrest
      memoryEventsExclusive := hinv.memoryEventsExclusive
      serviceConfigValid := hinv.serviceConfigValid
      noExclusivityViolations := hinv.noExclusivityViolations
    }
  | applyMemoryEvent memEv =>
    rcases hall with ⟨_, hex⟩
    have hexTrue : memEv.isExclusive = true := hex
    have hholds := AcceleratorMemoryEvent.exclusivityHolds_of_isExclusive hexTrue
    refine {
      queueBounded := hinv.queueBounded
      pendingValid := hinv.pendingValid
      pendingDistinctKeys := hinv.pendingDistinctKeys
      completionsValid := hinv.completionsValid
      resultTransformsValid := hinv.resultTransformsValid
      memoryEventsExclusive := by
        intro x hx
        simp only [machine, machineWith, applyWith, List.mem_cons] at hx
        rcases hx with rfl | hrest
        · exact hholds
        · exact hinv.memoryEventsExclusive x hrest
      serviceConfigValid := hinv.serviceConfigValid
      noExclusivityViolations := by
        change s.exclusivityViolations + (if memEv.isExclusive then 0 else 1) = 0
        rw [hexTrue]
        simpa using hinv.noExclusivityViolations
    }
  | configureService cfg =>
    refine {
      queueBounded := hinv.queueBounded
      pendingValid := hinv.pendingValid
      pendingDistinctKeys := hinv.pendingDistinctKeys
      completionsValid := hinv.completionsValid
      resultTransformsValid := hinv.resultTransformsValid
      memoryEventsExclusive := hinv.memoryEventsExclusive
      serviceConfigValid := hall
      noExclusivityViolations := hinv.noExclusivityViolations
    }

/-- Every state reachable from `State.init` under strict `step` satisfies `Inv`. -/
theorem Inv.reach {s : State} (h : Star step State.init s) : Inv s :=
  Star.invariant (fun a b hinv hst => Inv.preserve (s := a) (t := b) hinv hst) h Inv.init

/-! ## Section 6: Public Codec, Safety, Determinism, Reachability, and Counterexample Theorems -/

/-- Every encoded `AcceleratorEntry` has exact wire length 4,736 bytes. -/
theorem entry_encode_size_4736 (e : AcceleratorEntry) :
    (encodeEntry e).size = 4736 := by
  simp [encodeEntry, ByteArray.size_append, u16LE_size, u32LE_size, u64LE_size,
    fixedBytes_size, zeroBytes_size,
    ACCELERATOR_DEVICE_ID_BYTES, ACCELERATOR_MAX_DATA, ACCELERATOR_RESERVED_BYTES]

/-- Fail-closed rejection: any `AcceleratorEntry` whose `protocolVersion ≠ 1`
is rejected by `decodeEntry` with `.badProtocolVersion`. -/
theorem entry_rejects_bad_protocol_version (e : AcceleratorEntry)
    (hbad : e.protocolVersion ≠ ACCELERATOR_PROTOCOL_VERSION) :
    decodeEntry (encodeEntry e) = .error (.badProtocolVersion e.protocolVersion) := by
  have hsz : (encodeEntry e).size = ACCELERATOR_ENTRY_BYTES := entry_encode_size_4736 e
  have f56 : readU16LE (encodeEntry e) 56 = e.protocolVersion := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status)
        ++ u16LE e.protocolVersion
        ++ (u16LE e.flags ++ u32LE e.data.size.toUInt32 ++ u64LE e.serviceUnits
          ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]
    exact readU16LE_chunk _ _ _ 56 (by
      simp [ByteArray.size_append, u64LE_size, u16LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have hbne : (e.protocolVersion != ACCELERATOR_PROTOCOL_VERSION) = true := by
    simp [bne_iff_ne, hbad]
  unfold decodeEntry
  simp [hsz, f56, hbne]

private theorem acceleratorEntry_mk_eq_self (e : AcceleratorEntry)
    (hpv : e.protocolVersion = ACCELERATOR_PROTOCOL_VERSION) :
    ({
      sequence := e.sequence
      generation := e.generation
      deviceId := e.deviceId
      accelClass := e.accelClass
      jobKind := e.jobKind
      queueId := e.queueId
      status := e.status
      protocolVersion := ACCELERATOR_PROTOCOL_VERSION
      flags := e.flags
      serviceUnits := e.serviceUnits
      submitIcount := e.submitIcount
      outputCapacity := e.outputCapacity
      data := e.data
    } : AcceleratorEntry) = e := by
  cases e
  simp only at hpv
  subst hpv
  rfl

/-- Lossless 4,736-byte `AcceleratorEntry` encode/decode roundtrip for every
well-formed entry. -/
theorem entry_roundtrip (e : AcceleratorEntry) (hwf : e.WellFormed) :
    decodeEntry (encodeEntry e) = .ok e := by
  have hsz : (encodeEntry e).size = ACCELERATOR_ENTRY_BYTES := entry_encode_size_4736 e
  have f0 : readU64LE (encodeEntry e) 0 = e.sequence := by
    have he : encodeEntry e = ByteArray.empty ++ u64LE e.sequence ++
        (u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 0 rfl
  have f8 : readU64LE (encodeEntry e) 8 = e.generation := by
    have he : encodeEntry e = u64LE e.sequence ++ u64LE e.generation ++
        (fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 8 (by simp [u64LE_size])
  have f16 : readFixed (encodeEntry e) 16 ACCELERATOR_DEVICE_ID_BYTES = e.deviceId := by
    have he : encodeEntry e = (u64LE e.sequence ++ u64LE e.generation)
        ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId ++
        (u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he, fixedBytes_eq_self ACCELERATOR_DEVICE_ID_BYTES e.deviceId hwf.deviceIdSize]
    exact readFixed_chunk _ _ _ 16 ACCELERATOR_DEVICE_ID_BYTES
      (by simp [ByteArray.size_append, u64LE_size]) hwf.deviceIdSize
  have f48 : readU16LE (encodeEntry e) 48 = e.accelClass.toU16 := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId)
        ++ u16LE e.accelClass.toU16 ++
        (u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 48
      (by simp [ByteArray.size_append, u64LE_size, fixedBytes_size, ACCELERATOR_DEVICE_ID_BYTES])
  have f50 : readU16LE (encodeEntry e) 50 = e.jobKind := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16)
        ++ u16LE e.jobKind ++
        (u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 50
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f52 : readU16LE (encodeEntry e) 52 = e.queueId := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind)
        ++ u16LE e.queueId ++
        (u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 52
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f54 : readU16LE (encodeEntry e) 54 = e.status := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId)
        ++ u16LE e.status ++
        (u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 54
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f56 : readU16LE (encodeEntry e) 56 = e.protocolVersion := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status)
        ++ u16LE e.protocolVersion ++
        (u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 56
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f58 : readU16LE (encodeEntry e) 58 = e.flags := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion)
        ++ u16LE e.flags ++
        (u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU16LE_chunk _ _ _ 58
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f60 : readU32LE (encodeEntry e) 60 = e.data.size.toUInt32 := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags)
        ++ u32LE e.data.size.toUInt32 ++
        (u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 60
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f64 : readU64LE (encodeEntry e) 64 = e.serviceUnits := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32)
        ++ u64LE e.serviceUnits ++
        (u64LE e.submitIcount ++ u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 64
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, u32LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f72 : readU64LE (encodeEntry e) 72 = e.submitIcount := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits)
        ++ u64LE e.submitIcount ++
        (u32LE e.outputCapacity
          ++ fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU64LE_chunk _ _ _ 72
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, u32LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have f80 : readU32LE (encodeEntry e) 80 = e.outputCapacity := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount)
        ++ u32LE e.outputCapacity ++
        (fixedBytes ACCELERATOR_MAX_DATA e.data ++ zeroBytes ACCELERATOR_RESERVED_BYTES) := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]; exact readU32LE_chunk _ _ _ 80
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, u32LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
  have hlenNat : e.data.size.toUInt32.toNat = e.data.size := by
    have hlt : e.data.size < 2 ^ 32 := Nat.lt_of_le_of_lt hwf.dataSizeLeMax (by decide)
    simpa [Nat.toUInt32] using Nat.mod_eq_of_lt hlt
  have f84 : readFixed (encodeEntry e) 84 e.data.size = e.data := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity)
        ++ fixedBytes ACCELERATOR_MAX_DATA e.data
        ++ zeroBytes ACCELERATOR_RESERVED_BYTES := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]
    exact readFixed_prefix_of_fixedBytes _ _ _ 84 ACCELERATOR_MAX_DATA
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, u32LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
      hwf.dataSizeLeMax
  have htailZero :
      allZeroRange (encodeEntry e) (84 + e.data.size) (ACCELERATOR_MAX_DATA - e.data.size) = true := by
    have he : encodeEntry e =
        (u64LE e.sequence ++ u64LE e.generation ++ fixedBytes ACCELERATOR_DEVICE_ID_BYTES e.deviceId
          ++ u16LE e.accelClass.toU16 ++ u16LE e.jobKind ++ u16LE e.queueId ++ u16LE e.status
          ++ u16LE e.protocolVersion ++ u16LE e.flags ++ u32LE e.data.size.toUInt32
          ++ u64LE e.serviceUnits ++ u64LE e.submitIcount ++ u32LE e.outputCapacity)
        ++ fixedBytes ACCELERATOR_MAX_DATA e.data
        ++ zeroBytes ACCELERATOR_RESERVED_BYTES := by
      simp [encodeEntry, ByteArray.append_assoc]
    rw [he]
    exact allZeroRange_fixedBytes_tail _ _ _ 84 ACCELERATOR_MAX_DATA
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, u32LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES])
      hwf.dataSizeLeMax
  have hresZero : allZeroRange (encodeEntry e) 4692 ACCELERATOR_RESERVED_BYTES = true := by
    unfold encodeEntry
    exact allZeroRange_zeroBytes _ 4692 ACCELERATOR_RESERVED_BYTES
      (by simp [ByteArray.size_append, u64LE_size, u16LE_size, u32LE_size, fixedBytes_size,
        ACCELERATOR_DEVICE_ID_BYTES, ACCELERATOR_MAX_DATA])
  have hseq0 : (e.sequence == 0) = false := beq_false_of_ne hwf.sequenceNeZero
  have hgen0 : (e.generation == 0) = false := beq_false_of_ne hwf.generationNeZero
  have hjk0 : (e.jobKind == 0) = false := beq_false_of_ne hwf.jobKindNeZero
  have hsu0 : (e.serviceUnits == 0) = false := beq_false_of_ne hwf.serviceUnitsNeZero
  have hoc0 : (e.outputCapacity == 0) = false := beq_false_of_ne hwf.outputCapacityNeZero
  have hocGt : decide (e.outputCapacity.toNat > ACCELERATOR_MAX_DATA) = false :=
    decide_eq_false (Nat.not_lt.mpr hwf.outputCapacityLeMax)
  have hflGt : decide (e.flags > ACCELERATOR_FLAG_CANCELLATION) = false := by
    apply decide_eq_false
    exact Nat.not_lt.mpr (UInt16.le_iff_toNat_le.mp hwf.flagsLeMax)
  have hstBad : (e.flags != ACCELERATOR_FLAG_COMPLETION && e.status != 0) = false := by
    by_cases hc : e.flags = ACCELERATOR_FLAG_COMPLETION
    · simp [hc]
    · simp [hwf.statusZeroUnlessCompletion hc]
  have hdGt : ¬ (e.data.size > ACCELERATOR_MAX_DATA) :=
    Nat.not_lt.mpr hwf.dataSizeLeMax
  have hcompBad :
      (e.flags == ACCELERATOR_FLAG_COMPLETION && decide (e.data.size > e.outputCapacity.toNat)) = false := by
    by_cases hc : e.flags = ACCELERATOR_FLAG_COMPLETION
    · simp [hc, Nat.not_lt.mpr (hwf.completionDataFitsCapacity hc)]
    · simp [beq_false_of_ne hc]
  have hcanBad :
      (e.flags == ACCELERATOR_FLAG_CANCELLATION && (e.data.size != 0 || e.status != 0)) = false := by
    by_cases hc : e.flags = ACCELERATOR_FLAG_CANCELLATION
    · have ⟨hd0, hs0⟩ := hwf.cancellationInvariant hc
      simp [hc, hd0, hs0]
    · simp [beq_false_of_ne hc]
  unfold decodeEntry
  simp only [hsz, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
    f0, f8, f16, f48, f50, f52, f54, f56, f58, f60, f64, f72, f80,
    hwf.protocolVersionEq, hseq0, hgen0, hwf.deviceIdNonzero, Bool.or_false,
    AcceleratorClass.wire_roundtrip, hjk0, hsu0, hoc0, hocGt, hflGt, hstBad,
    hlenNat, hdGt, hcompBad, hcanBad, htailZero, hresZero, Bool.not_true, f84]
  exact congrArg Except.ok (acceleratorEntry_mk_eq_self e hwf.protocolVersionEq)

/-- `jobIdentityDigest` deliberately excludes transport identity (`sequence`,
`generation`, `deviceId`), `status`, `protocolVersion`, `flags`, and
`submitIcount`. -/
theorem jobIdentityDigest_excludes_transport_identity (a b : AcceleratorEntry)
    (hcls : a.accelClass = b.accelClass)
    (hkind : a.jobKind = b.jobKind)
    (hq : a.queueId = b.queueId)
    (hsu : a.serviceUnits = b.serviceUnits)
    (hoc : a.outputCapacity = b.outputCapacity)
    (hdata : a.data = b.data) :
    jobIdentityDigest a = jobIdentityDigest b := by
  unfold jobIdentityDigest
  rw [hcls, hkind, hq, hsu, hoc, hdata]

/-- A canonical cancellation repeats the immutable job envelope (`sameJobEnvelope`,
`jobEnvelopeDigest`) with `flags = 2`, empty payload (`data.size = 0`), and
zero status (`status = 0`); when the request itself has empty data, their full
`jobIdentityDigest` values also coincide identically. -/
theorem cancellation_repeats_job_identity (req : AcceleratorEntry) :
    let cancel := mkCancellation req
    cancel.flags = ACCELERATOR_FLAG_CANCELLATION ∧
    cancel.data.size = 0 ∧
    cancel.status = 0 ∧
    sameJobEnvelope req cancel = true ∧
    jobEnvelopeDigest cancel = jobEnvelopeDigest req ∧
    jobIdentityDigest cancel = jobEnvelopeDigest req ∧
    (req.data.size = 0 → jobIdentityDigest cancel = jobIdentityDigest req) := by
  refine ⟨rfl, rfl, rfl, ?_, rfl, rfl, ?_⟩
  · simp [mkCancellation, sameJobEnvelope]
  · intro hzero
    have hemp : req.data = ByteArray.empty := by
      apply ByteArray.ext
      apply Array.ext
      · change req.data.size = 0
        exact hzero
      · intro i hi
        have : i < req.data.size := hi
        omega
    simp [mkCancellation, jobIdentityDigest, hemp]

/-- Strict `accelerator.memory_event` validation enforces mutual exclusivity
between ECC reporting and byte transforms, both on every accepted event and
across every strictly reachable state. -/
theorem memory_event_ecc_or_transform_exclusive :
    (∀ s ev, check s (.applyMemoryEvent ev) = .ok () →
      ev.exclusivityHolds ∧ ¬ (ev.ecc.isSome = true ∧ ev.transform.isSome = true)) ∧
    (∀ s, Star step State.init s → ∀ ev ∈ s.memoryEvents,
      ev.exclusivityHolds ∧ ¬ (ev.ecc.isSome = true ∧ ev.transform.isSome = true)) := by
  constructor
  · intro s ev hok
    have hall := check_sound s (.applyMemoryEvent ev) hok
    have hholds := AcceleratorMemoryEvent.exclusivityHolds_of_isExclusive hall.2
    exact ⟨hholds, AcceleratorMemoryEvent.not_both_of_exclusivityHolds hholds⟩
  · intro s hreach ev hmem
    have hholds := (Inv.reach hreach).memoryEventsExclusive ev hmem
    exact ⟨hholds, AcceleratorMemoryEvent.not_both_of_exclusivityHolds hholds⟩

/-- Pure functional determinism of the accelerator job executor, bit-exact
result transforms, transition function, and trace replay. -/
theorem accelerator_exec_deterministic :
    (∀ c₁ c₂ k₁ k₂ in₁ in₂ cap₁ cap₂,
      c₁ = c₂ → k₁ = k₂ → in₁ = in₂ → cap₁ = cap₂ →
      executeJob c₁ k₁ in₁ cap₁ = executeJob c₂ k₂ in₂ cap₂) ∧
    (∀ out₁ out₂ tr₁ tr₂,
      out₁ = out₂ → tr₁ = tr₂ →
      applyResultTransform out₁ tr₁ = applyResultTransform out₂ tr₂) ∧
    (∀ s₁ s₂ e₁ e₂,
      s₁ = s₂ → e₁ = e₂ →
      apply s₁ e₁ = apply s₂ e₂) ∧
    (∀ s₁ s₂ evs₁ evs₂,
      s₁ = s₂ → evs₁ = evs₂ →
      machine.replay s₁ evs₁ = machine.replay s₂ evs₂) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro c₁ c₂ k₁ k₂ in₁ in₂ cap₁ cap₂ hc hk hi hcap
    subst hc; subst hk; subst hi; subst hcap; rfl
  · intro out₁ out₂ tr₁ tr₂ ho ht
    subst ho; subst ht; rfl
  · intro s₁ s₂ e₁ e₂ hs he
    subst hs; subst he; rfl
  · intro s₁ s₂ evs₁ evs₂ hs he
    subst hs; subst he; rfl

/-! ### Part 5: Reachability Witness (`CanReach`) -/

/-- Sample nonzero 32-byte accelerator device identity for concrete witnesses. -/
private def sampleDeviceId : ByteArray :=
  mkBytes ACCELERATOR_DEVICE_ID_BYTES fun i => UInt8.ofNat (i + 1)

/-- Sample GPU vector-add request: adds 1-element vectors `[10] + [32] = [42]`. -/
private def sampleGpuRequest : AcceleratorEntry where
  sequence := 1
  generation := 1
  deviceId := sampleDeviceId
  accelClass := .gpu
  jobKind := 1
  queueId := 0
  status := 0
  protocolVersion := ACCELERATOR_PROTOCOL_VERSION
  flags := ACCELERATOR_FLAG_REQUEST
  serviceUnits := 10
  submitIcount := 100
  outputCapacity := 4
  data := ByteArray.mk #[1, 0, 0, 0, 10, 0, 0, 0, 32, 0, 0, 0]

/-- Sample TPU `i8` matmul request submitted on sequence 2 and cancelled before completion. -/
private def sampleTpuRequest : AcceleratorEntry where
  sequence := 2
  generation := 1
  deviceId := sampleDeviceId
  accelClass := .tpu
  jobKind := 1
  queueId := 0
  status := 0
  protocolVersion := ACCELERATOR_PROTOCOL_VERSION
  flags := ACCELERATOR_FLAG_REQUEST
  serviceUnits := 50
  submitIcount := 120
  outputCapacity := 4
  data := ByteArray.mk #[1, 0, 1, 0, 1, 0, 3, 4]

private theorem sampleGpuRequest_isValid : sampleGpuRequest.isValid = true := by
  decide

private theorem sampleTpuRequest_isValid : sampleTpuRequest.isValid = true := by
  decide

private theorem sampleTpuCancel_isValid : (mkCancellation sampleTpuRequest).isValid = true := by
  decide

private theorem sampleGpu_execute_result :
    executeJob sampleGpuRequest.accelClass sampleGpuRequest.jobKind
      sampleGpuRequest.data sampleGpuRequest.outputCapacity.toNat =
    (ACCELERATOR_STATUS_OK, ByteArray.mk #[42, 0, 0, 0]) := by
  decide

/-- Reachability witness: from `State.init`, the strict machine reaches a state
where GPU job 1 executed deterministically to completion (`10 + 32 = 42`,
`status = 0`, `completedCount = 1`) and TPU job 2 was cancelled with matching
`jobIdentityDigest` (`status = ACCELERATOR_STATUS_CANCELLED`,
`cancelledCount = 1`), leaving the pending queue empty. -/
theorem can_reach_job_completed_and_cancelled :
    CanReach step
      (fun s =>
        s.servicer.completedCount = 1 ∧
        s.servicer.cancelledCount = 1 ∧
        s.servicer.pending = [] ∧
        s.servicer.completions.length = 2 ∧
        (∃ c ∈ s.servicer.completions,
          c.status = ACCELERATOR_STATUS_OK ∧ c.data = ByteArray.mk #[42, 0, 0, 0]) ∧
        (∃ c ∈ s.servicer.completions,
          c.status = ACCELERATOR_STATUS_CANCELLED ∧ c.data = ByteArray.empty))
      State.init := by
  let e1 : Event := .submitJob sampleGpuRequest
  let e2 : Event := .completeNextJob 110
  let e3 : Event := .submitJob sampleTpuRequest
  let cancel2 : AcceleratorEntry := mkCancellation sampleTpuRequest
  let e4 : Event := .cancelJob cancel2 (jobIdentityDigest sampleTpuRequest)
  have h1 : Allowed State.init e1 := by
    refine ⟨rfl, sampleGpuRequest_isValid, rfl, by decide, rfl⟩
  let s1 := apply State.init e1
  have hs1 : step State.init s1 := ⟨e1, h1, rfl⟩
  have hs1Pending : s1.servicer.pending = [{
      key := { generation := 1, sequence := 1 }
      request := sampleGpuRequest
      jobDigest := jobIdentityDigest sampleGpuRequest
      dueIcount := 110
      dueOverflow := false
    }] := by
    simp [s1, e1, applyWith, State.init, AcceleratorServicer.empty,
      AcceleratorServiceConfig.default, AcceleratorServiceConfig.effectiveServiceUnits,
      checkedAddU64, sampleGpuRequest]
  have hdue1 : findNextDueJob s1.servicer.pending 110 = some {
      key := { generation := 1, sequence := 1 }
      request := sampleGpuRequest
      jobDigest := jobIdentityDigest sampleGpuRequest
      dueIcount := 110
      dueOverflow := false
    } := by
    rw [hs1Pending]
    simp [findNextDueJob]
  have h2 : Allowed s1 e2 := ⟨rfl, _, hdue1⟩
  let s2 := apply s1 e2
  have hs2 : step s1 s2 := ⟨e2, h2, rfl⟩
  have hs2Pending : s2.servicer.pending = [] := by
    simp only [s2, e2, applyWith, hs1Pending, removePendingByKey]
    decide
  have hs2Present : s2.devicePresent = true := by
    simp only [s2, e2, applyWith, hdue1]
    rfl
  have hs2Cfg : s2.serviceConfig = AcceleratorServiceConfig.default := by
    simp only [s2, e2, applyWith, hdue1]
    rfl
  have h3 : Allowed s2 e3 := by
    refine ⟨hs2Present, sampleTpuRequest_isValid, rfl, ?_, ?_⟩
    · rw [hs2Pending]; decide
    · rw [hs2Pending]; rfl
  let s3 := apply s2 e3
  have hs3 : step s2 s3 := ⟨e3, h3, rfl⟩
  have hs3Pending : s3.servicer.pending = [{
      key := { generation := 1, sequence := 2 }
      request := sampleTpuRequest
      jobDigest := jobIdentityDigest sampleTpuRequest
      dueIcount := 170
      dueOverflow := false
    }] := by
    simp [s3, e3, applyWith, hs2Pending, hs2Cfg, AcceleratorServiceConfig.default,
      AcceleratorServiceConfig.effectiveServiceUnits, checkedAddU64, sampleTpuRequest]
  have hfind2 : findPendingByKey s3.servicer.pending
      { generation := cancel2.generation, sequence := cancel2.sequence } = some {
        key := { generation := 1, sequence := 2 }
        request := sampleTpuRequest
        jobDigest := jobIdentityDigest sampleTpuRequest
        dueIcount := 170
        dueOverflow := false
      } := by
    rw [hs3Pending]
    simp [findPendingByKey, cancel2, mkCancellation, sampleTpuRequest]
  have hs3Present : s3.devicePresent = true := by
    simp only [s3, e3, applyWith]
    exact hs2Present
  have h4 : Allowed s3 e4 := by
    refine ⟨hs3Present, sampleTpuCancel_isValid, rfl, _, hfind2, ?_, rfl, rfl⟩
    simp [cancel2, mkCancellation, sameJobEnvelope]
  let s4 := apply s3 e4
  have hs4 : step s3 s4 := ⟨e4, h4, rfl⟩
  have hreach : Star step State.init s4 :=
    Star.tail (Star.tail (Star.tail (Star.single hs1) hs2) hs3) hs4
  have hs2Comp : s2.servicer.completions =
      [buildCompletion sampleGpuRequest ACCELERATOR_STATUS_OK (ByteArray.mk #[42, 0, 0, 0])] := by
    simp only [s2, e2, applyWith, hdue1, completePendingJob, Bool.false_eq_true, ↓reduceIte,
      sampleGpu_execute_result]
    simp [s1, e1, applyWith, State.init, AcceleratorServicer.empty, applyResultTransforms]
  have hs2Counts : s2.servicer.completedCount = 1 ∧ s2.servicer.cancelledCount = 0 := by
    simp only [s2, e2, applyWith, hdue1]
    exact ⟨rfl, rfl⟩
  have hs4Comps : s4.servicer.completions =
      [buildCompletion cancel2 ACCELERATOR_STATUS_CANCELLED ByteArray.empty,
       buildCompletion sampleGpuRequest ACCELERATOR_STATUS_OK (ByteArray.mk #[42, 0, 0, 0])] := by
    simp only [s4, e4, applyWith, hfind2]
    change buildCompletion cancel2 ACCELERATOR_STATUS_CANCELLED ByteArray.empty ::
        s2.servicer.completions = _
    rw [hs2Comp]
  refine ⟨s4, hreach, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp only [s4, e4, applyWith, hfind2]
    exact hs2Counts.1
  · simp only [s4, e4, applyWith, hfind2]
    change s2.servicer.cancelledCount + 1 = 1
    rw [hs2Counts.2]
  · simp only [s4, e4, applyWith, hs3Pending, removePendingByKey,
      cancel2, mkCancellation, sampleTpuRequest]
    decide
  · simp [hs4Comps]
  · refine ⟨buildCompletion sampleGpuRequest ACCELERATOR_STATUS_OK (ByteArray.mk #[42, 0, 0, 0]),
      ?_, rfl, rfl⟩
    simp [hs4Comps]
  · refine ⟨buildCompletion cancel2 ACCELERATOR_STATUS_CANCELLED ByteArray.empty,
      ?_, rfl, rfl⟩
    simp [hs4Comps]

/-! ### Part 6: Weakened-Rules Counterexample -/

/-- Under `bothEccAndTransformRules` (`allowBothEccAndTransform = true`), an
`AcceleratorMemoryEvent` carrying BOTH an ECC error (`corrected`, syndrome `0x42`)
AND a nonzero byte transform (`#[0xFF]`) is accepted in one step, leaves
`exclusivityViolations = 1`, records a non-exclusive event in `memoryEvents`,
and violates `Inv`. -/
theorem allowBothEccAndTransform_violates_exclusivity :
    ∃ s, Star (stepWith bothEccAndTransformRules) State.init s ∧
      (∃ ev ∈ s.memoryEvents,
        ev.ecc.isSome = true ∧
        ev.syndrome.isSome = true ∧
        ev.transform.isSome = true ∧
        ¬ ev.exclusivityHolds) ∧
      s.exclusivityViolations = 1 ∧
      ¬ Inv s := by
  let badEv : AcceleratorMemoryEvent := {
    offset := 0
    length := 4
    ecc := some .corrected
    syndrome := some 0x42
    transform := some (ByteArray.mk #[0xFF])
  }
  let e : Event := .applyMemoryEvent badEv
  have hchk : checkWith bothEccAndTransformRules State.init e = .ok () := rfl
  have hall : AllowedWith bothEccAndTransformRules State.init e :=
    checkWith_sound bothEccAndTransformRules State.init e hchk
  let sf := applyWith bothEccAndTransformRules State.init e
  have hreach : Star (stepWith bothEccAndTransformRules) State.init sf :=
    Star.single ⟨e, hall, rfl⟩
  have hnotExcl : ¬ badEv.exclusivityHolds := by
    intro hholds
    exact AcceleratorMemoryEvent.not_both_of_exclusivityHolds hholds ⟨rfl, rfl⟩
  have hbadMem : badEv ∈ sf.memoryEvents := by
    simp [sf, e, applyWith]
  have hviol : sf.exclusivityViolations = 1 := rfl
  refine ⟨sf, hreach, ⟨badEv, hbadMem, rfl, rfl, rfl, hnotExcl⟩, hviol, ?_⟩
  intro hinv
  have hzero := hinv.noExclusivityViolations
  omega

end Crucible.Device.AcceleratorExec
