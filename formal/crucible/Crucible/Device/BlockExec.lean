import Std.Data.TreeMap
import Crucible.Crypto.Blake3
import Crucible.Core.RngExec

/-!
# Byte-exact executable `BlockDevice` reference engine

Concrete, bit-identical Lean 4 reference model of Crucible's deterministic block
device (`crates/crucible/crucible-device/src/block/`):

* 4 KiB `BaseImage` + sparse `CowOverlay` (`Std.TreeMap UInt64 ByteArray` for
  O(log N) page lookup/update, BLAKE3 base and dirty-page digests),
* Exact binary wire codec (`BlockRequest` 28-byte LE header, `BlockResponse`
  20-byte LE header, ABI v4, `BlockOp`, `BlockStatus`, `BlockErrorCode`,
  `BlockTransportReset`),
* `BlockDurabilityConfig` (`ControllerAccepted` / `VolatileCacheAccepted` /
  `Durable`, `DeterministicZero` / `ReadsOldData` / `UndefinedKeyed` discard),
* `BlockFaultState` (controller buffer, volatile cache with FIFO/LRU eviction,
  media queue, torn/lost/misdirected writes, retained versions, read XOR/replace
  transforms, duplicate completions, honest/lie/error/stall flush, and
  `loseStorageVolatile` / `loseStorageController`),
* `BlockServiceState` (`Fifo` / `StrictPriority` / `WeightedRoundRobin`
  non-preemptive busy-epoch accounting with exact `u128` ceiling division),
* `BlockMediaState` (Bad/Latent/Poisoned/ReadOnly overlays, count/time
  thresholds, severity composition, BLAKE3 state digest) and `BlockFlashState`
  (sparse wear/program/erase/retention/read-disturb keyed by BLAKE3).

## Theorems

* `block_op_wire_roundtrip`, `block_status_wire_roundtrip`,
  `block_error_code_wire_roundtrip`: wire enum codecs are lossless.
* `block_request_encode_size`, `block_response_encode_size`: exact frame sizes.
* `read_after_write_durable`: writing a byte slice within a 4 KiB page on a
  durable `CowOverlay` and reading it back yields the exact written bytes.
* `power_loss_preserves_flushed_pages`: `loseStorageVolatile` leaves the durable
  `CowOverlay` untouched and preserves flushed reads.
* `power_loss_drops_unflushed_volatile`: dropping all unflushed volatile entries
  reverts `readVisible` to the durable `CowOverlay`.
* `block_exec_deterministic`, `block_service_deterministic`: pure functional
  determinism.
-/

namespace Crucible.Device.BlockExec

open Crucible.Crypto.Blake3 (Blake3Digest byteAt)
open Crucible.Core.RngExec (u64LE)

/-! ## Specification constants and binary helpers -/

/-- Copy-on-write page size in bytes (4 KiB). -/
def PAGE_SIZE : Nat := 4096

/-- Block wire ABI version (`BLOCK_ABI_VERSION = 4`). -/
def BLOCK_ABI_VERSION : UInt8 := 4

/-- Encoded `BlockRequest` fixed header length (28 bytes). -/
def REQUEST_HEADER_LEN : Nat := 28

/-- Encoded `BlockResponse` fixed header length (20 bytes). -/
def RESPONSE_HEADER_LEN : Nat := 20

/-- Maximum shmem frame payload capacity (`crucible_qemu_shmem::MAX_FRAME_DATA`). -/
def MAX_FRAME_DATA : Nat := 4608

/-- Maximum read payload fitting one shmem frame (`4608 - 20 = 4588`). -/
def MAX_READ_BYTES : Nat := MAX_FRAME_DATA - RESPONSE_HEADER_LEN

/-- Logical ticks per virtual nanosecond (`crucible_qemu_shmem::TICKS_PER_NS`). -/
def TICKS_PER_NS : UInt64 := 1000

/-- Maximum `UInt64` value (`2^64 - 1`). -/
def U64_MAX_NAT : Nat := (1 <<< 64) - 1

/-- Maximum `UInt32` value (`2^32 - 1`). -/
def U32_MAX_NAT : Nat := (1 <<< 32) - 1

/-- Maximum `UInt128` value (`2^128 - 1`). -/
def U128_MAX_NAT : Nat := (1 <<< 128) - 1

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

/-- Encodes a `UInt32` in big-endian (4 bytes). -/
def u32BE (v : UInt32) : ByteArray :=
  ByteArray.mk #[
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    (v &&& 0xFF).toUInt8
  ]

/-- Encodes a `UInt64` in big-endian (8 bytes). -/
def u64BE (v : UInt64) : ByteArray :=
  ByteArray.mk #[
    ((v >>> 56) &&& 0xFF).toUInt8,
    ((v >>> 48) &&& 0xFF).toUInt8,
    ((v >>> 40) &&& 0xFF).toUInt8,
    ((v >>> 32) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    (v &&& 0xFF).toUInt8
  ]

/-- Reads a little-endian `UInt16` at `off`. -/
def readU16LE (bs : ByteArray) (off : Nat) : UInt16 :=
  (byteAt bs off).toUInt16 ||| ((byteAt bs (off + 1)).toUInt16 <<< 8)

/-- Reads a little-endian `UInt32` at `off`. -/
def readU32LE (bs : ByteArray) (off : Nat) : UInt32 :=
  (byteAt bs off).toUInt32
    ||| ((byteAt bs (off + 1)).toUInt32 <<< 8)
    ||| ((byteAt bs (off + 2)).toUInt32 <<< 16)
    ||| ((byteAt bs (off + 3)).toUInt32 <<< 24)

/-- Reads a little-endian `UInt64` at `off`. -/
def readU64LE (bs : ByteArray) (off : Nat) : UInt64 :=
  (byteAt bs off).toUInt64
    ||| ((byteAt bs (off + 1)).toUInt64 <<< 8)
    ||| ((byteAt bs (off + 2)).toUInt64 <<< 16)
    ||| ((byteAt bs (off + 3)).toUInt64 <<< 24)
    ||| ((byteAt bs (off + 4)).toUInt64 <<< 32)
    ||| ((byteAt bs (off + 5)).toUInt64 <<< 40)
    ||| ((byteAt bs (off + 6)).toUInt64 <<< 48)
    ||| ((byteAt bs (off + 7)).toUInt64 <<< 56)

/-- Reads a big-endian `UInt64` at `off`. -/
def readU64BE (bs : ByteArray) (off : Nat) : UInt64 :=
  ((byteAt bs off).toUInt64 <<< 56)
    ||| ((byteAt bs (off + 1)).toUInt64 <<< 48)
    ||| ((byteAt bs (off + 2)).toUInt64 <<< 40)
    ||| ((byteAt bs (off + 3)).toUInt64 <<< 32)
    ||| ((byteAt bs (off + 4)).toUInt64 <<< 24)
    ||| ((byteAt bs (off + 5)).toUInt64 <<< 16)
    ||| ((byteAt bs (off + 6)).toUInt64 <<< 8)
    ||| (byteAt bs (off + 7)).toUInt64

/-- Lexicographical comparison on `ByteArray` matching Rust `[u8; 32]::cmp`. -/
def cmpByteArray (a b : ByteArray) : Ordering :=
  let n := min a.size b.size
  let rec go (i : Nat) : Ordering :=
    if i < n then
      let ca := byteAt a i
      let cb := byteAt b i
      if ca < cb then .lt
      else if ca > cb then .gt
      else go (i + 1)
    else
      compare a.size b.size
  termination_by n - i
  go 0

/-- Overwrites `dst[dstOff .. dstOff + len)` with `src[srcOff .. srcOff + len)`. -/
def copySlice (dst : ByteArray) (dstOff : Nat) (src : ByteArray) (srcOff len : Nat) : ByteArray :=
  ByteArray.mk <| Array.ofFn (n := dst.size) fun ⟨i, _⟩ =>
    if dstOff ≤ i && i < dstOff + len then
      byteAt src (srcOff + (i - dstOff))
    else
      byteAt dst i

/-- Checked `UInt64` addition. -/
def u64CheckedAdd (a b : UInt64) : Option UInt64 :=
  if a.toNat + b.toNat ≤ U64_MAX_NAT then
    some (UInt64.ofNat (a.toNat + b.toNat))
  else
    none

/-! ## Errors -/

/-- Malformed-message failures of the block wire codec (`BlockCodecError`). -/
inductive BlockCodecError where
  | shortHeader (needed got : Nat)
  | unknownOp (op : UInt8)
  | unknownStatus (status : UInt8)
  | unknownErrorCode (code : UInt8)
  | invalidErrorPayload (status : UInt8) (len : Nat)
  | invalidResetPayload (len : Nat)
  | versionMismatch (expected found : UInt8)
  | nonZeroReserved (reserved : UInt16)
  | countExceedsPayload (count : UInt32) (available : Nat)
  | countOverflow (len : Nat)
  deriving BEq, DecidableEq, Repr

/-- Operational errors returned by `BlockDeviceExec`, `CowOverlay`, and subsystems. -/
inductive BlockError where
  | outOfRange (offset len deviceLen : UInt64)
  | codec (err : BlockCodecError)
  | invalidDirective (reason : String)
  | cacheFull (requestedBytes availableBytes : UInt64)
  | serviceQueueFull (contributor : ByteArray) (depth : UInt32)
  deriving BEq, DecidableEq

/-! ## Binary Wire Codec (`BlockOp`, `BlockStatus`, `BlockErrorCode`, Request, Response) -/

/-- Epoch-scoped block request identity. -/
structure BlockRequestIdentity where
  epoch : UInt64 := 0
  requestId : UInt32 := 0
  deriving BEq, DecidableEq, Repr

/-- Block operation code (`BlockOp`). -/
inductive BlockOp where
  | read
  | write
  | flush
  | getLength
  | discard
  deriving BEq, DecidableEq, Repr

namespace BlockOp

/-- Wire byte for `BlockOp` (`0..=4`). -/
def toWire : BlockOp → UInt8
  | .read => 0
  | .write => 1
  | .flush => 2
  | .getLength => 3
  | .discard => 4

/-- Decodes `BlockOp` from its wire byte. -/
def fromWire : UInt8 → Except BlockCodecError BlockOp
  | 0 => .ok .read
  | 1 => .ok .write
  | 2 => .ok .flush
  | 3 => .ok .getLength
  | 4 => .ok .discard
  | other => .error (.unknownOp other)

end BlockOp

/-- Terminal or transport-control status byte of a `BlockResponse`. -/
inductive BlockStatus where
  | ok
  | error
  | transportReset
  | duplicateIgnored
  | duplicateProtocolError
  | retryPreserveId
  | retryNewId
  | dropCompletion
  deriving BEq, DecidableEq, Repr

namespace BlockStatus

/-- Wire byte for `BlockStatus` (`0..=7`). -/
def toWire : BlockStatus → UInt8
  | .ok => 0
  | .error => 1
  | .transportReset => 2
  | .duplicateIgnored => 3
  | .duplicateProtocolError => 4
  | .retryPreserveId => 5
  | .retryNewId => 6
  | .dropCompletion => 7

/-- Decodes `BlockStatus` from its wire byte. -/
def fromWire : UInt8 → Except BlockCodecError BlockStatus
  | 0 => .ok .ok
  | 1 => .ok .error
  | 2 => .ok .transportReset
  | 3 => .ok .duplicateIgnored
  | 4 => .ok .duplicateProtocolError
  | 5 => .ok .retryPreserveId
  | 6 => .ok .retryNewId
  | 7 => .ok .dropCompletion
  | other => .error (.unknownStatus other)

end BlockStatus

/-- Closed protocol-neutral block error byte (`BlockErrorCode`). -/
inductive BlockErrorCode where
  | offline
  | readOnly
  | invalidRange
  | busy
  | timeout
  | mediumError
  | integrityError
  | ioError
  | noSpace
  | notFound
  | stale
  deriving BEq, DecidableEq, Repr

namespace BlockErrorCode

/-- Stable wire byte (`1..=11`). -/
def toWire : BlockErrorCode → UInt8
  | .offline => 1
  | .readOnly => 2
  | .invalidRange => 3
  | .busy => 4
  | .timeout => 5
  | .mediumError => 6
  | .integrityError => 7
  | .ioError => 8
  | .noSpace => 9
  | .notFound => 10
  | .stale => 11

/-- Decodes `BlockErrorCode` from its wire byte. -/
def fromWire : UInt8 → Except BlockCodecError BlockErrorCode
  | 1 => .ok .offline
  | 2 => .ok .readOnly
  | 3 => .ok .invalidRange
  | 4 => .ok .busy
  | 5 => .ok .timeout
  | 6 => .ok .mediumError
  | 7 => .ok .integrityError
  | 8 => .ok .ioError
  | 9 => .ok .noSpace
  | 10 => .ok .notFound
  | 11 => .ok .stale
  | other => .error (.unknownErrorCode other)

end BlockErrorCode

/-- Decoded, validated block request matching `crucible_device::block::codec::BlockRequest`. -/
structure BlockRequest where
  op : BlockOp
  epoch : UInt64 := 0
  requestId : UInt32
  offset : UInt64 := 0
  count : UInt32 := 0
  data : ByteArray := ByteArray.empty
  deriving BEq, DecidableEq

namespace BlockRequest

def read (requestId : UInt32) (offset : UInt64) (count : UInt32) : BlockRequest :=
  { op := .read, requestId, offset, count }

def write (requestId : UInt32) (offset : UInt64) (data : ByteArray) : BlockRequest :=
  { op := .write, requestId, offset, count := UInt32.ofNat (min data.size U32_MAX_NAT), data }

def flush (requestId : UInt32) : BlockRequest :=
  { op := .flush, requestId }

def getLength (requestId : UInt32) : BlockRequest :=
  { op := .getLength, requestId }

def discard (requestId : UInt32) (offset : UInt64) (count : UInt32) : BlockRequest :=
  { op := .discard, requestId, offset, count }

def identity (req : BlockRequest) : BlockRequestIdentity :=
  { epoch := req.epoch, requestId := req.requestId }

/-- Encodes `BlockRequest` into its exact little-endian wire bytes (28-byte header + optional write payload). -/
def encode (req : BlockRequest) : Except BlockCodecError ByteArray := do
  let count ←
    if req.op == .write then
      if req.data.size ≤ U32_MAX_NAT then
        .ok (UInt32.ofNat req.data.size)
      else
        .error (.countOverflow req.data.size)
    else
      .ok req.count
  let hdr :=
    ByteArray.mk #[req.op.toWire, BLOCK_ABI_VERSION, 0, 0]
      ++ u64LE req.epoch
      ++ u32LE req.requestId
      ++ u64LE req.offset
      ++ u32LE count
  if req.op == .write then
    .ok (hdr ++ req.data)
  else
    .ok hdr

/-- Decodes `BlockRequest` from arbitrary bytes, fully bounds-checked. -/
def decode (bytes : ByteArray) : Except BlockCodecError BlockRequest := do
  if bytes.size < REQUEST_HEADER_LEN then
    throw (.shortHeader REQUEST_HEADER_LEN bytes.size)
  let op ← BlockOp.fromWire (byteAt bytes 0)
  let version := byteAt bytes 1
  if version != BLOCK_ABI_VERSION then
    throw (.versionMismatch BLOCK_ABI_VERSION version)
  let reserved := readU16LE bytes 2
  if reserved != 0 then
    throw (.nonZeroReserved reserved)
  let epoch := readU64LE bytes 4
  let requestId := readU32LE bytes 12
  let offset := readU64LE bytes 16
  let count := readU32LE bytes 24
  let data ←
    if op == .write then
      let available := bytes.size - REQUEST_HEADER_LEN
      if available < count.toNat then
        throw (.countExceedsPayload count available)
      else
        .ok (bytes.extract REQUEST_HEADER_LEN (REQUEST_HEADER_LEN + count.toNat))
    else
      .ok ByteArray.empty
  .ok { op, epoch, requestId, offset, count, data }

end BlockRequest

/-- Decoded, validated block response matching `crucible_device::block::codec::BlockResponse`. -/
structure BlockResponse where
  status : BlockStatus
  epoch : UInt64 := 0
  requestId : UInt32
  data : ByteArray := ByteArray.empty
  deriving BEq, DecidableEq

namespace BlockResponse

def ok (requestId : UInt32) (data : ByteArray) : BlockResponse :=
  { status := .ok, requestId, data }

def okFor (id : BlockRequestIdentity) (data : ByteArray) : BlockResponse :=
  { status := .ok, epoch := id.epoch, requestId := id.requestId, data }

def errorFor (id : BlockRequestIdentity) (code : BlockErrorCode) : BlockResponse :=
  { status := .error, epoch := id.epoch, requestId := id.requestId,
    data := ByteArray.mk #[code.toWire] }

def ignoredDuplicate (id : BlockRequestIdentity) : BlockResponse :=
  { status := .duplicateIgnored, epoch := id.epoch, requestId := id.requestId }

def duplicateProtocolError (resp : BlockResponse) : BlockResponse :=
  { resp with status := .duplicateProtocolError }

/-- Validates the single error-code byte on `Error` / `DuplicateProtocolError` responses. -/
def errorCode (resp : BlockResponse) : Except BlockCodecError BlockErrorCode :=
  if (resp.status == .error || resp.status == .duplicateProtocolError) && resp.data.size == 1 then
    BlockErrorCode.fromWire (byteAt resp.data 0)
  else
    .error (.invalidErrorPayload resp.status.toWire resp.data.size)

/-- Validates the 32-byte closed `TransportReset` payload layout. -/
def validateResetPayload (payload : ByteArray) : Except BlockCodecError Unit := do
  if payload.size != 32 then
    throw (.invalidResetPayload payload.size)
  for i in [27:32] do
    if byteAt payload i != 0 then
      throw (.invalidResetPayload payload.size)
  if byteAt payload 16 > 1 || byteAt payload 17 > 1 || byteAt payload 18 > 1 then
    throw (.invalidResetPayload payload.size)
  let _ ← BlockErrorCode.fromWire (byteAt payload 19)
  if byteAt payload 20 > 1 || byteAt payload 21 > 2 || byteAt payload 22 > 2 ||
     byteAt payload 23 > 3 || byteAt payload 24 > 4 || byteAt payload 25 > 1 ||
     byteAt payload 26 > 1 then
    throw (.invalidResetPayload payload.size)
  .ok ()

/-- Encodes `BlockResponse` into its exact little-endian wire bytes (20-byte header + payload). -/
def encode (resp : BlockResponse) : Except BlockCodecError ByteArray := do
  if resp.data.size > U32_MAX_NAT then
    throw (.countOverflow resp.data.size)
  let count := UInt32.ofNat resp.data.size
  let hdr :=
    ByteArray.mk #[resp.status.toWire, BLOCK_ABI_VERSION, 0, 0]
      ++ u64LE resp.epoch
      ++ u32LE resp.requestId
      ++ u32LE count
  .ok (hdr ++ resp.data)

/-- Decodes `BlockResponse` from arbitrary bytes, fully bounds-checked. -/
def decode (bytes : ByteArray) : Except BlockCodecError BlockResponse := do
  if bytes.size < RESPONSE_HEADER_LEN then
    throw (.shortHeader RESPONSE_HEADER_LEN bytes.size)
  let status ← BlockStatus.fromWire (byteAt bytes 0)
  let version := byteAt bytes 1
  if version != BLOCK_ABI_VERSION then
    throw (.versionMismatch BLOCK_ABI_VERSION version)
  let reserved := readU16LE bytes 2
  if reserved != 0 then
    throw (.nonZeroReserved reserved)
  let epoch := readU64LE bytes 4
  let requestId := readU32LE bytes 12
  let count := readU32LE bytes 16
  let available := bytes.size - RESPONSE_HEADER_LEN
  if available < count.toNat then
    throw (.countExceedsPayload count available)
  let data := bytes.extract RESPONSE_HEADER_LEN (RESPONSE_HEADER_LEN + count.toNat)
  let resp : BlockResponse := { status, epoch, requestId, data }
  if status == .error || status == .duplicateProtocolError then
    let _ ← resp.errorCode
    .ok resp
  else if status == .transportReset then
    let _ ← validateResetPayload data
    .ok resp
  else
    .ok resp

end BlockResponse

/-! ## 4 KiB `BaseImage` and sparse `CowOverlay` -/

/-- Read-only content-addressed base disk image.
Matches `crucible_device::block::overlay::BaseImage`. -/
structure BaseImage where
  bytes : ByteArray
  hash : Blake3Digest
  deriving BEq, DecidableEq

namespace BaseImage

/-- Wraps `bytes` as a read-only base image with its BLAKE3 content hash. -/
def new (bytes : ByteArray) : BaseImage :=
  { bytes, hash := Crucible.Crypto.Blake3.hash bytes }

/-- Length of the base image in bytes. -/
def len (base : BaseImage) : UInt64 :=
  UInt64.ofNat base.bytes.size

/-- Reads one page-aligned 4 KiB page from `base`, zero-padded past the end. -/
def readPage (base : BaseImage) (pageBase : UInt64) : ByteArray :=
  let start := pageBase.toNat
  ByteArray.mk <| Array.ofFn (n := PAGE_SIZE) fun ⟨i, _⟩ =>
    if start + i < base.bytes.size then
      byteAt base.bytes (start + i)
    else
      0

end BaseImage

/-- Page-aligned base offset containing `offset` (`offset - offset % 4096`). -/
def pageBaseOf (offset : UInt64) : UInt64 :=
  offset - (offset % UInt64.ofNat PAGE_SIZE)

/-- Range-checked exclusive end `offset + len ≤ deviceLen`. -/
def checkedRangeEnd (offset len deviceLen : UInt64) : Except BlockError UInt64 :=
  match u64CheckedAdd offset len with
  | none => .error (.outOfRange offset len deviceLen)
  | some endOff =>
    if endOff > deviceLen then
      .error (.outOfRange offset len deviceLen)
    else
      .ok endOff

/-- Sparse in-memory 4 KiB copy-on-write page overlay over a `BaseImage`.
Uses `Std.TreeMap UInt64 ByteArray` for O(log N) lookup and update in ascending
page-base order. Matches `crucible_device::block::overlay::CowOverlay`. -/
structure CowOverlay where
  pages : Std.TreeMap UInt64 ByteArray := {}
  dirty : Std.TreeMap UInt64 Unit := {}

namespace CowOverlay

/-- Empty overlay (all reads fall through to base). -/
def empty : CowOverlay := {}

/-- Number of copied-up pages in the overlay. -/
def pageCount (ov : CowOverlay) : Nat := ov.pages.size

/-- Returns page bytes for `pageBase`, resolving from overlay if present else base. -/
def getPage (ov : CowOverlay) (base : BaseImage) (pageBase : UInt64) : ByteArray :=
  match ov.pages.get? pageBase with
  | some page => page
  | none => base.readPage pageBase

/-- Reads `len` bytes at `offset`, overlay page over base page.
Matches `CowOverlay::read`. -/
def read (ov : CowOverlay) (base : BaseImage) (offset len : UInt64) :
    Except BlockError ByteArray := do
  let endOff ← checkedRangeEnd offset len base.len
  let rec go (cursor : UInt64) (acc : ByteArray) (fuel : Nat) : ByteArray :=
    match fuel with
    | 0 => acc
    | fuel' + 1 =>
      if cursor < endOff then
        let pb := pageBaseOf cursor
        let pageOff := (cursor - pb).toNat
        let take := min (PAGE_SIZE - pageOff) (endOff - cursor).toNat
        let page := ov.getPage base pb
        let chunk := page.extract pageOff (pageOff + take)
        go (cursor + UInt64.ofNat take) (acc ++ chunk) fuel'
      else
        acc
  .ok (go offset ByteArray.empty (len.toNat + 1))

/-- Writes `data` at `offset`, copying affected 4 KiB pages up on first touch.
Matches `CowOverlay::write`. -/
def write (ov : CowOverlay) (base : BaseImage) (offset : UInt64) (data : ByteArray) :
    Except BlockError CowOverlay := do
  let len := UInt64.ofNat data.size
  let endOff ← checkedRangeEnd offset len base.len
  let rec go (cursor : UInt64) (src : Nat) (cur : CowOverlay) (fuel : Nat) : CowOverlay :=
    match fuel with
    | 0 => cur
    | fuel' + 1 =>
      if cursor < endOff then
        let pb := pageBaseOf cursor
        let pageOff := (cursor - pb).toNat
        let take := min (PAGE_SIZE - pageOff) (endOff - cursor).toNat
        let existing := cur.getPage base pb
        let patched := copySlice existing pageOff data src take
        let next : CowOverlay := {
          pages := cur.pages.insert pb patched
          dirty := cur.dirty.insert pb ()
        }
        go (cursor + UInt64.ofNat take) (src + take) next fuel'
      else
        cur
  .ok (go offset 0 ov (data.size + 1))

/-- Clears dirty bookkeeping while retaining copied-up pages. -/
def clearDirty (ov : CowOverlay) : CowOverlay :=
  { ov with dirty := {} }

/-- Materializes the complete raw disk image (base overwritten by all overlay pages). -/
def materialize (ov : CowOverlay) (base : BaseImage) : ByteArray :=
  ov.pages.foldl
    (fun img pb page =>
      let start := pb.toNat
      if start >= img.size then
        img
      else
        let span := min (img.size - start) PAGE_SIZE
        copySlice img start page 0 span)
    base.bytes

/-- Returns `(pageBase, blake3(page))` for every dirty page in ascending page-base order. -/
def dirtyPageHashes (ov : CowOverlay) : List (UInt64 × Blake3Digest) :=
  ov.dirty.toList.filterMap fun (pb, _) =>
    (ov.pages.get? pb).map fun page => (pb, Crucible.Crypto.Blake3.hash page)

end CowOverlay

/-! ## `BlockServiceState` (FIFO / StrictPriority / WeightedRoundRobin) -/

/-- Queue selection discipline for one storage service contributor. -/
inductive BlockServiceDiscipline where
  | fifo
  | strictPriority
  | weightedRoundRobin
  deriving BEq, DecidableEq, Repr

/-- One operation class in a storage service policy. -/
structure ResolvedBlockServiceClass where
  classId : ByteArray
  operations : List BlockOp
  priority : UInt16
  weight : UInt64
  deriving BEq, DecidableEq

/-- Service rule sampled from one active binding at request admission. -/
structure ResolvedBlockServiceRule where
  contributor : ByteArray
  bytesPerSecond : UInt64
  iops : Option UInt64 := none
  queueDepth : UInt32
  discipline : BlockServiceDiscipline := .fifo
  classes : List ResolvedBlockServiceClass := []
  rebuildSharesService : Bool := false
  deriving BEq, DecidableEq

namespace ResolvedBlockServiceRule

private def isSortedClassIds : List ResolvedBlockServiceClass → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest =>
    (cmpByteArray a.classId b.classId == .lt) && isSortedClassIds (b :: rest)

private def isSortedOps : List BlockOp → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => (a.toWire < b.toWire) && isSortedOps (b :: rest)

/-- Validates rates, queue depth, canonical class ordering, and disjoint operations. -/
def validate (r : ResolvedBlockServiceRule) : Except BlockError Unit := do
  if r.bytesPerSecond == 0 || r.iops == some 0 || r.queueDepth == 0 ||
     !isSortedClassIds r.classes || (r.discipline != .fifo && r.classes.isEmpty) then
    throw (.invalidDirective "invalid block service rule")
  let mut seen : List UInt8 := []
  for cls in r.classes do
    if cls.weight == 0 || !isSortedOps cls.operations then
      throw (.invalidDirective "invalid block service class")
    for op in cls.operations do
      if seen.contains op.toWire then
        throw (.invalidDirective "invalid block service class")
      seen := op.toWire :: seen
  .ok ()

/-- Finds the class index assigned to `op`. -/
def classIndex (r : ResolvedBlockServiceRule) (op : BlockOp) : Except BlockError (Option Nat) :=
  let rec go (i : Nat) : List ResolvedBlockServiceClass → Option Nat
    | [] => none
    | c :: rest => if c.operations.contains op then some i else go (i + 1) rest
  match go 0 r.classes with
  | none =>
    if r.discipline != .fifo then
      .error (.invalidDirective "block operation has no service class")
    else
      .ok none
  | some idx => .ok (some idx)

end ResolvedBlockServiceRule

/-- Stable identity and work size for one service-queued block request. -/
structure BlockServiceJob where
  sequence : UInt64
  operation : BlockOp
  bytes : UInt64
  admittedTicks : UInt64
  deriving BEq, DecidableEq, Repr

/-- Evidence emitted when one contributor finishes one request. -/
structure BlockServiceCompletion where
  contributor : ByteArray
  sequence : UInt64
  startedTicks : UInt64
  finishedTicks : UInt64
  busyEpochBytes : Nat
  busyEpochOperations : Nat
  deriving BEq, DecidableEq

structure QueuedServiceJob where
  job : BlockServiceJob
  classIndex : Option Nat
  deriving BEq, DecidableEq

structure ActiveServiceJob where
  queued : QueuedServiceJob
  startedTicks : UInt64
  finishedTicks : UInt64
  deriving BEq, DecidableEq

/-- Checkpointed continuation for one storage service contributor. -/
structure BlockServiceContinuation where
  rule : ResolvedBlockServiceRule
  pending : Std.TreeMap UInt64 QueuedServiceJob := {}
  active : Option ActiveServiceJob := none
  busyOriginTicks : UInt64 := 0
  busyEpochBytes : Nat := 0
  busyEpochOperations : Nat := 0
  weightedCursor : Nat := 0
  weightedUsed : UInt64 := 0

namespace BlockServiceContinuation

def isIdle (c : BlockServiceContinuation) : Bool :=
  c.active.isNone && c.pending.isEmpty

private def ceilRatioU128 (num denom : Nat) : Except BlockError Nat :=
  let rounded := num + (denom - 1)
  if rounded > U128_MAX_NAT then
    .error (.invalidDirective "block service ratio rounding overflow")
  else
    .ok (rounded / denom)

/-- Exact cumulative busy-epoch completion deadline.
Matches `block/service.rs::BlockServiceContinuation::cumulative_deadline`. -/
def cumulativeDeadline (c : BlockServiceContinuation) : Except BlockError UInt64 := do
  let scale : Nat := 1000000000 * TICKS_PER_NS.toNat
  let byteProd := c.busyEpochBytes * scale
  if byteProd > U128_MAX_NAT then
    throw (.invalidDirective "block service byte-time product overflow")
  let byteOffset ← ceilRatioU128 byteProd c.rule.bytesPerSecond.toNat
  let opOffset ←
    match c.rule.iops with
    | none => .ok 0
    | some iops =>
      let opProd := c.busyEpochOperations * scale
      if opProd > U128_MAX_NAT then
        throw (.invalidDirective "block service IOPS-time product overflow")
      ceilRatioU128 opProd iops.toNat
  let offset := max byteOffset opOffset
  if offset > U64_MAX_NAT then
    throw (.invalidDirective "block service completion exceeds virtual-time width")
  match u64CheckedAdd c.busyOriginTicks (UInt64.ofNat offset) with
  | none => throw (.invalidDirective "block service completion coordinate overflow")
  | some deadline => .ok deadline

/-- Starts `queued` non-preemptively at `startTicks`. -/
def startJob
    (c : BlockServiceContinuation)
    (queued : QueuedServiceJob)
    (startTicks : UInt64) : Except BlockError BlockServiceContinuation := do
  let origin :=
    if c.busyEpochBytes == 0 && c.busyEpochOperations == 0 then
      startTicks
    else
      c.busyOriginTicks
  let nextBytes := c.busyEpochBytes + queued.job.bytes.toNat
  let nextOps := c.busyEpochOperations + 1
  if nextBytes > U128_MAX_NAT || nextOps > U128_MAX_NAT then
    throw (.invalidDirective "block service ledger overflow")
  let staged : BlockServiceContinuation := {
    c with
    busyOriginTicks := origin
    busyEpochBytes := nextBytes
    busyEpochOperations := nextOps
  }
  let finishedTicks ← staged.cumulativeDeadline
  if finishedTicks < startTicks then
    throw (.invalidDirective "block service cumulative deadline precedes its start")
  .ok { staged with active := some { queued, startedTicks := startTicks, finishedTicks } }

/-- Admits one job into this contributor's queue. -/
def admit (c : BlockServiceContinuation) (job : BlockServiceJob) :
    Except BlockError BlockServiceContinuation := do
  let depth := c.pending.size + (if c.active.isSome then 1 else 0)
  if depth >= c.rule.queueDepth.toNat then
    throw (.serviceQueueFull c.rule.contributor c.rule.queueDepth)
  let dupActive :=
    match c.active with
    | some a => a.queued.job.sequence == job.sequence
    | none => false
  if c.pending.contains job.sequence || dupActive then
    throw (.invalidDirective "duplicate block service request sequence")
  let clsIdx ← c.rule.classIndex job.operation
  let queued : QueuedServiceJob := { job, classIndex := clsIdx }
  if c.active.isNone then
    c.startJob queued job.admittedTicks
  else
    .ok { c with pending := c.pending.insert job.sequence queued }

private def minByAdmit (entries : List QueuedServiceJob) : Option QueuedServiceJob :=
  entries.foldl
    (fun best q =>
      match best with
      | none => some q
      | some b =>
        if q.job.admittedTicks < b.job.admittedTicks ||
           (q.job.admittedTicks == b.job.admittedTicks && q.job.sequence < b.job.sequence) then
          some q
        else
          some b)
    none

private def classPriority (r : ResolvedBlockServiceRule) (idx : Option Nat) : UInt16 :=
  match idx with
  | none => UInt16.ofNat 0xFFFF
  | some i =>
    match r.classes[i]? with
    | some c => c.priority
    | none => UInt16.ofNat 0xFFFF

private def minByStrictPriority (r : ResolvedBlockServiceRule) (entries : List QueuedServiceJob) :
    Option QueuedServiceJob :=
  entries.foldl
    (fun best q =>
      match best with
      | none => some q
      | some b =>
        let pq := classPriority r q.classIndex
        let pb := classPriority r b.classIndex
        let better :=
          if pq != pb then pq < pb
          else if q.job.admittedTicks != b.job.admittedTicks then
            q.job.admittedTicks < b.job.admittedTicks
          else
            q.job.sequence < b.job.sequence
        if better then some q else some b)
    none

private def selectWeighted (c : BlockServiceContinuation) :
    Option (QueuedServiceJob × BlockServiceContinuation) :=
  let classCount := c.rule.classes.length
  if classCount == 0 || c.pending.isEmpty then
    none
  else
    let allPending := c.pending.toList.map (·.2)
    let rec go (steps : Nat) (cursor : Nat) (used : UInt64) :
        Option (QueuedServiceJob × Nat × UInt64) :=
      match steps with
      | 0 => none
      | steps' + 1 =>
        let weight :=
          match c.rule.classes[cursor]? with
          | some cls => cls.weight
          | none => 0
        let eligible := allPending.filter (fun q => q.classIndex == some cursor)
        match minByAdmit eligible with
        | some q =>
          if used < weight then
            let nextUsed := used + 1
            if nextUsed == weight then
              some (q, (cursor + 1) % classCount, 0)
            else
              some (q, cursor, nextUsed)
          else
            go steps' ((cursor + 1) % classCount) 0
        | none =>
          go steps' ((cursor + 1) % classCount) 0
    match go (classCount + 1) c.weightedCursor c.weightedUsed with
    | none => none
    | some (q, nextCursor, nextUsed) =>
      some (q, {
        c with
        pending := c.pending.erase q.job.sequence
        weightedCursor := nextCursor
        weightedUsed := nextUsed
      })

/-- Selects and pops the next queued job per `rule.discipline`. -/
def selectNext (c : BlockServiceContinuation) :
    Option (QueuedServiceJob × BlockServiceContinuation) :=
  let allPending := c.pending.toList.map (·.2)
  match c.rule.discipline with
  | .fifo =>
    (minByAdmit allPending).map fun q =>
      (q, { c with pending := c.pending.erase q.job.sequence })
  | .strictPriority =>
    (minByStrictPriority c.rule allPending).map fun q =>
      (q, { c with pending := c.pending.erase q.job.sequence })
  | .weightedRoundRobin =>
    c.selectWeighted

/-- Advances this contributor through all completions at or before `nowTicks`. -/
def advanceTo (c : BlockServiceContinuation) (nowTicks : UInt64) :
    Except BlockError (List BlockServiceCompletion × BlockServiceContinuation) :=
  let rec go (cur : BlockServiceContinuation) (acc : List BlockServiceCompletion) (fuel : Nat) :
      Except BlockError (List BlockServiceCompletion × BlockServiceContinuation) :=
    match fuel with
    | 0 => .ok (acc.reverse, cur)
    | fuel' + 1 =>
      match cur.active with
      | none => .ok (acc.reverse, cur)
      | some act =>
        if act.finishedTicks > nowTicks then
          .ok (acc.reverse, cur)
        else
          let comp : BlockServiceCompletion := {
            contributor := cur.rule.contributor
            sequence := act.queued.job.sequence
            startedTicks := act.startedTicks
            finishedTicks := act.finishedTicks
            busyEpochBytes := cur.busyEpochBytes
            busyEpochOperations := cur.busyEpochOperations
          }
          let cleared := { cur with active := none }
          match cleared.selectNext with
          | some (nextJob, afterSelect) =>
            match afterSelect.startJob nextJob act.finishedTicks with
            | .error e => .error e
            | .ok started => go started (comp :: acc) fuel'
          | none =>
            let idle : BlockServiceContinuation := {
              cleared with
              busyEpochBytes := 0
              busyEpochOperations := 0
              weightedUsed := 0
            }
            .ok ((comp :: acc).reverse, idle)
  go c [] (c.pending.size + 2)

end BlockServiceContinuation

/-- Canonical storage service state across all active contributors.
Matches `crucible_device::block::service::BlockServiceState`. -/
structure BlockServiceState where
  continuations : List (ByteArray × BlockServiceContinuation) := []

namespace BlockServiceState

def empty : BlockServiceState := {}

private def lookup (xs : List (ByteArray × BlockServiceContinuation)) (k : ByteArray) :
    Option BlockServiceContinuation :=
  (xs.find? fun p => p.1 == k).map (·.2)

private def upsert (xs : List (ByteArray × BlockServiceContinuation))
    (k : ByteArray) (v : BlockServiceContinuation) :
    List (ByteArray × BlockServiceContinuation) :=
  match xs with
  | [] => [(k, v)]
  | (k0, v0) :: rest =>
    match cmpByteArray k k0 with
    | .lt => (k, v) :: (k0, v0) :: rest
    | .eq => (k, v) :: rest
    | .gt => (k0, v0) :: upsert rest k v

private def isSortedContributors : List ResolvedBlockServiceRule → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest =>
    (cmpByteArray a.contributor b.contributor == .lt) && isSortedContributors (b :: rest)

private def cmpCompletion (a b : BlockServiceCompletion) : Bool :=
  if a.finishedTicks != b.finishedTicks then
    a.finishedTicks < b.finishedTicks
  else
    match cmpByteArray a.contributor b.contributor with
    | .lt => true
    | .gt => false
    | .eq => a.sequence <= b.sequence

private def sortCompletions (xs : List BlockServiceCompletion) : List BlockServiceCompletion :=
  xs.foldl
    (fun sorted item =>
      let rec ins : List BlockServiceCompletion → List BlockServiceCompletion
        | [] => [item]
        | y :: ys => if cmpCompletion item y then item :: y :: ys else y :: ins ys
      ins sorted)
    []

/-- Atomically admits `job` to every supplied service rule. -/
def admit
    (st : BlockServiceState)
    (job : BlockServiceJob)
    (rules : List ResolvedBlockServiceRule) : Except BlockError BlockServiceState := do
  if !isSortedContributors rules then
    throw (.invalidDirective "block service contributors are not canonical")
  let mut nextConts := st.continuations
  for rule in rules do
    rule.validate
    let existing :=
      match lookup nextConts rule.contributor with
      | some cont => cont
      | none => { rule }
    if existing.rule != rule then
      throw (.invalidDirective "block service contributor changed immutable rule")
    let updated ← existing.admit job
    nextConts := upsert nextConts rule.contributor updated
  .ok { continuations := nextConts }

/-- Advances every contributor through completions at or before `nowTicks`,
removing idle contributors and sorting evidence by `(finishedTicks, contributor, sequence)`. -/
def advanceTo
    (st : BlockServiceState)
    (nowTicks : UInt64) :
    Except BlockError (List BlockServiceCompletion × BlockServiceState) := do
  let mut completed : List BlockServiceCompletion := []
  let mut remaining : List (ByteArray × BlockServiceContinuation) := []
  for (contrib, cont) in st.continuations do
    let (done, nextCont) ← cont.advanceTo nowTicks
    completed := completed ++ done
    if !nextCont.isIdle then
      remaining := remaining ++ [(contrib, nextCont)]
  .ok (sortCompletions completed, { continuations := remaining })

/-- Earliest active service completion coordinate across all contributors. -/
def nextCompletionTicks (st : BlockServiceState) : Option UInt64 :=
  st.continuations.foldl
    (fun best (_, cont) =>
      match cont.active with
      | none => best
      | some act =>
        match best with
        | none => some act.finishedTicks
        | some b => some (min b act.finishedTicks))
    none

end BlockServiceState

/-! ## `BlockMediaState` and `BlockFlashState` -/

/-- Physical-media state applied to one logical byte range. -/
inductive BlockMediaRangeState where
  | bad
  | latent
  | poisoned
  | readOnly
  deriving BEq, DecidableEq, Repr

/-- Resolved stateful media-range rule. -/
structure ResolvedBlockMediaRule where
  contributor : ByteArray
  start : UInt64
  length : UInt64
  state : BlockMediaRangeState
  operations : List BlockOp
  countThreshold : Option UInt64 := none
  timeThresholdNanos : Option UInt64 := none
  deriving BEq, DecidableEq

namespace ResolvedBlockMediaRule

private def opOrder : BlockOp → Nat
  | .read => 0
  | .write => 1
  | .flush => 2
  | .getLength => 3
  | .discard => 4

private def isSortedOps : List BlockOp → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => (opOrder a < opOrder b) && isSortedOps (b :: rest)

def validate (r : ResolvedBlockMediaRule) (deviceLength : UInt64) : Except BlockError Unit := do
  let endOff ←
    match u64CheckedAdd r.start r.length with
    | some v => .ok v
    | none => .error (.invalidDirective "invalid stateful block-media rule")
  if r.length == 0 || endOff > deviceLength || r.operations.isEmpty || !isSortedOps r.operations ||
     r.countThreshold == some 0 || r.timeThresholdNanos == some 0 ||
     (r.state != .latent && (r.countThreshold.isSome || r.timeThresholdNanos.isSome)) then
    throw (.invalidDirective "invalid stateful block-media rule")
  .ok ()

def appliesTo (r : ResolvedBlockMediaRule) (req : BlockRequest) : Bool :=
  if !r.operations.contains req.op then
    false
  else
    match req.op with
    | .read | .write | .discard =>
      match u64CheckedAdd req.offset req.count.toUInt64, u64CheckedAdd r.start r.length with
      | some reqEnd, some ruleEnd => req.offset < ruleEnd && r.start < reqEnd
      | _, _ => false
    | .flush | .getLength => true

end ResolvedBlockMediaRule

structure BlockMediaRuleContinuation where
  rule : ResolvedBlockMediaRule
  accessCount : UInt64 := 0
  deriving BEq, DecidableEq

/-- Canonical checkpointed media overlay and activation counters. -/
structure BlockMediaState where
  rules : List (ByteArray × BlockMediaRuleContinuation) := []
  deriving BEq, DecidableEq

namespace BlockMediaState

def empty : BlockMediaState := {}

private def lookup (xs : List (ByteArray × BlockMediaRuleContinuation)) (k : ByteArray) :
    Option BlockMediaRuleContinuation :=
  (xs.find? fun p => p.1 == k).map (·.2)

private def upsert (xs : List (ByteArray × BlockMediaRuleContinuation))
    (k : ByteArray) (v : BlockMediaRuleContinuation) :
    List (ByteArray × BlockMediaRuleContinuation) :=
  match xs with
  | [] => [(k, v)]
  | (k0, v0) :: rest =>
    match cmpByteArray k k0 with
    | .lt => (k, v) :: (k0, v0) :: rest
    | .eq => (k, v) :: rest
    | .gt => (k0, v0) :: upsert rest k v

private def ruleActive (r : ResolvedBlockMediaRule) (accessCount nowTicks : UInt64) : Bool :=
  if r.state != .latent then
    true
  else
    let countOk :=
      match r.countThreshold with
      | none => true
      | some t => accessCount >= t
    let timeOk :=
      match r.timeThresholdNanos with
      | none => true
      | some t => (nowTicks / TICKS_PER_NS) >= t
    countOk && timeOk

private def outcome : BlockMediaRangeState → BlockOp → Option BlockErrorCode
  | .bad, _ => some .mediumError
  | .latent, _ => some .mediumError
  | .poisoned, .read => some .integrityError
  | .readOnly, .write => some .readOnly
  | .readOnly, .discard => some .readOnly
  | .poisoned, _ => none
  | .readOnly, _ => none

private def severity : BlockErrorCode → Nat
  | .readOnly => 1
  | .mediumError => 2
  | .integrityError => 3
  | _ => 0

private def mostSevere (a b : Option BlockErrorCode) : Option BlockErrorCode :=
  match a, b with
  | some l, some r => if severity l >= severity r then some l else some r
  | some l, none => some l
  | none, r => r

private def stateTag : BlockMediaRangeState → UInt8
  | .bad => 1
  | .latent => 2
  | .poisoned => 3
  | .readOnly => 4

private def opTag : BlockOp → UInt8
  | .read => 1
  | .write => 2
  | .flush => 3
  | .getLength => 4
  | .discard => 5

/-- Canonical BLAKE3 digest of all media-rule state (`"crucible.block-media-state.v1\0"`). -/
def digest (st : BlockMediaState) : Blake3Digest :=
  let body := st.rules.foldl
    (fun acc (contrib, cont) =>
      let r := cont.rule
      let optEnc (o : Option UInt64) : ByteArray :=
        match o with
        | some v => ByteArray.mk #[1] ++ u64BE v
        | none => ByteArray.mk #[0]
      let opsEnc := ByteArray.mk (r.operations.map opTag).toArray
      acc ++ contrib ++ u64BE r.start ++ u64BE r.length ++ ByteArray.mk #[stateTag r.state]
        ++ u64BE cont.accessCount ++ optEnc r.countThreshold ++ optEnc r.timeThresholdNanos
        ++ opsEnc ++ ByteArray.mk #[0xFF])
    ("crucible.block-media-state.v1".toUTF8 ++ ByteArray.mk #[0])
  Crucible.Crypto.Blake3.hash body

/-- Applies resolved media rules transactionally, advancing access counters on matching rules. -/
def apply
    (st : BlockMediaState)
    (req : BlockRequest)
    (nowTicks deviceLength : UInt64)
    (resolved : List ResolvedBlockMediaRule) :
    Except BlockError (Option BlockErrorCode × BlockMediaState) := do
  let mut seen : List ByteArray := []
  for r in resolved do
    r.validate deviceLength
    if seen.contains r.contributor then
      throw (.invalidDirective "invalid stateful block-media rule")
    seen := r.contributor :: seen
    match lookup st.rules r.contributor with
    | some existing =>
      if existing.rule != r then
        throw (.invalidDirective "invalid stateful block-media rule")
    | none => pure ()
  let mut nextRules := st.rules
  let mut result : Option BlockErrorCode := none
  for r in resolved do
    let existing :=
      match lookup nextRules r.contributor with
      | some c => c
      | none => { rule := r, accessCount := 0 }
    if r.appliesTo req then
      let nextCount ←
        match u64CheckedAdd existing.accessCount 1 with
        | some v => .ok v
        | none => .error (.invalidDirective "invalid stateful block-media rule")
      let updated := { existing with accessCount := nextCount }
      nextRules := upsert nextRules r.contributor updated
      if ruleActive r nextCount nowTicks then
        result := mostSevere result (outcome r.state req.op)
    else
      nextRules := upsert nextRules r.contributor existing
  .ok (result, { rules := nextRules })

end BlockMediaState

/-- One half-open request-relative byte span. -/
structure BlockFaultByteSpan where
  start : UInt64
  length : UInt64
  deriving BEq, DecidableEq, Repr

/-- Resolved flash retention policy. -/
structure ResolvedBlockFlashRetention where
  minimumAgeNanos : UInt64
  wearAgeNanos : UInt64
  bitProbabilityMillionths : UInt32
  maximumChangedBits : UInt32
  deriving BEq, DecidableEq, Repr

/-- Resolved flash read-disturb policy. -/
structure ResolvedBlockFlashReadDisturb where
  readThreshold : UInt64
  neighborPages : UInt32
  bitProbabilityMillionths : UInt32
  maximumChangedBits : UInt32
  deriving BEq, DecidableEq, Repr

/-- Resolved flash program/erase failure policy. -/
structure ResolvedBlockFlashProgramErase where
  programProbabilityMillionths : UInt32
  eraseProbabilityMillionths : UInt32
  wornProbabilityMillionths : UInt32
  partialProgram : Bool
  partialErase : Bool
  deriving BEq, DecidableEq, Repr

/-- Complete resolved flash contribution. -/
structure ResolvedBlockFlashRule where
  contributor : ByteArray
  choiceKey : ByteArray
  eraseBlockBytes : UInt64
  programPageBytes : UInt64
  enduranceCycles : UInt64
  retention : ResolvedBlockFlashRetention
  readDisturb : ResolvedBlockFlashReadDisturb
  programErase : ResolvedBlockFlashProgramErase
  deriving BEq, DecidableEq

namespace ResolvedBlockFlashRule

def validate (r : ResolvedBlockFlashRule) (deviceLength : UInt64) : Except BlockError Unit :=
  if r.eraseBlockBytes == 0 || r.programPageBytes == 0 || r.enduranceCycles == 0 ||
     r.eraseBlockBytes % r.programPageBytes != 0 ||
     deviceLength % r.eraseBlockBytes != 0 ||
     r.retention.minimumAgeNanos == 0 || r.readDisturb.readThreshold == 0 ||
     r.retention.maximumChangedBits == 0 || r.readDisturb.maximumChangedBits == 0 ||
     r.retention.bitProbabilityMillionths > 1000000 ||
     r.readDisturb.bitProbabilityMillionths > 1000000 ||
     r.programErase.programProbabilityMillionths > 1000000 ||
     r.programErase.eraseProbabilityMillionths > 1000000 ||
     r.programErase.wornProbabilityMillionths > 1000000 then
    .error (.invalidDirective "invalid flash geometry or probability")
  else
    .ok ()

/-- Keyed BLAKE3 word for deterministic flash choices (`"crucible.block-flash-choice.v1\0"`). -/
def keyedWord (r : ResolvedBlockFlashRule) (domain : String) (page transition item : UInt64) :
    UInt64 :=
  let preimage :=
    "crucible.block-flash-choice.v1".toUTF8
      ++ ByteArray.mk #[0]
      ++ domain.toUTF8
      ++ ByteArray.mk #[0]
      ++ r.choiceKey
      ++ r.contributor
      ++ u64BE page
      ++ u64BE transition
      ++ u64BE item
  let d := Crucible.Crypto.Blake3.hash preimage
  readU64BE d.bytes 0

/-- Exact millionths threshold check matching `block/flash/helpers.rs::chosen`. -/
def chosen
    (r : ResolvedBlockFlashRule)
    (domain : String)
    (page transition item : UInt64)
    (probability : UInt32) : Bool :=
  probability >= 1000000 ||
    (probability != 0 && (r.keyedWord domain page transition item % 1000000) < probability.toUInt64)

/-- Non-empty prefix length `1..=length` for partial program/erase. -/
def keyedNonemptyPrefix
    (r : ResolvedBlockFlashRule)
    (domain : String)
    (page transition length : UInt64) : UInt64 :=
  (r.keyedWord domain page transition 0 % length) + 1

end ResolvedBlockFlashRule

structure BlockFlashEraseBlockState where
  eraseCount : UInt64 := 0
  lastEraseTicks : UInt64 := 0
  deriving BEq, DecidableEq

structure BlockFlashPageState where
  programmedTicks : UInt64 := 0
  readsSinceDisturb : UInt64 := 0
  deriving BEq, DecidableEq

structure BlockFlashContinuation where
  rule : ResolvedBlockFlashRule
  eraseBlocks : Std.TreeMap UInt64 BlockFlashEraseBlockState := {}
  pages : Std.TreeMap UInt64 BlockFlashPageState := {}
  changedBytes : Std.TreeMap UInt64 UInt8 := {}
  transitionSequence : UInt64 := 0

structure BlockFlashMutationOutcome where
  spans : List BlockFaultByteSpan
  failed : Bool
  deriving BEq, DecidableEq

/-- Sparse flash wear and cell-state continuation (`BlockFlashState`). -/
structure BlockFlashState where
  continuations : List (ByteArray × BlockFlashContinuation) := []

namespace BlockFlashState

def empty : BlockFlashState := {}

private def lookup (xs : List (ByteArray × BlockFlashContinuation)) (k : ByteArray) :
    Option BlockFlashContinuation :=
  (xs.find? fun p => p.1 == k).map (·.2)

private def upsert (xs : List (ByteArray × BlockFlashContinuation))
    (k : ByteArray) (v : BlockFlashContinuation) :
    List (ByteArray × BlockFlashContinuation) :=
  match xs with
  | [] => [(k, v)]
  | (k0, v0) :: rest =>
    match cmpByteArray k k0 with
    | .lt => (k, v) :: (k0, v0) :: rest
    | .eq => (k, v) :: rest
    | .gt => (k0, v0) :: upsert rest k v

/-- Registers immutable flash rules. -/
def registerRules
    (st : BlockFlashState)
    (deviceLength : UInt64)
    (rules : List ResolvedBlockFlashRule) : Except BlockError BlockFlashState := do
  let mut seen : List ByteArray := []
  let mut next := st.continuations
  for r in rules do
    r.validate deviceLength
    if seen.contains r.contributor then
      throw (.invalidDirective "duplicate flash contributor")
    seen := r.contributor :: seen
    match lookup next r.contributor with
    | some existing =>
      if existing.rule != r then
        throw (.invalidDirective "flash contributor changed immutable rule")
    | none =>
      next := upsert next r.contributor { rule := r }
  .ok { continuations := next }

/-- Evaluates a flash program opportunity and updates sparse programmed page state. -/
def program
    (st : BlockFlashState)
    (req : BlockRequest)
    (nowTicks deviceLength : UInt64)
    (rules : List ResolvedBlockFlashRule) :
    Except BlockError (BlockFlashMutationOutcome × BlockFlashState) := do
  if req.op != .write || req.count == 0 then
    throw (.invalidDirective "flash program requires a nonempty write")
  let reg ← st.registerRules deviceLength rules
  let mut nextConts := reg.continuations
  let reqEnd ←
    match u64CheckedAdd req.offset req.count.toUInt64 with
    | some v => .ok v
    | none => .error (.invalidDirective "flash program range overflow")
  let mut selectedEnd : UInt64 := req.count.toUInt64
  let mut failed : Bool := false
  for r in rules do
    let mut cont ←
      match lookup nextConts r.contributor with
      | some c => .ok c
      | none => .error (.invalidDirective "registered flash rule disappeared")
    let firstPage := req.offset / r.programPageBytes
    let lastPage := (reqEnd - 1) / r.programPageBytes
    let mut page := firstPage
    let mut hitFail := false
    while page <= lastPage && !hitFail do
      let eraseBlock := (page * r.programPageBytes) / r.eraseBlockBytes
      let eraseCount :=
        match cont.eraseBlocks.get? eraseBlock with
        | some eb => eb.eraseCount
        | none => 0
      let prob :=
        if eraseCount >= r.enduranceCycles then
          r.programErase.wornProbabilityMillionths
        else
          r.programErase.programProbabilityMillionths
      let transition := cont.transitionSequence
      cont := { cont with transitionSequence := transition + 1 }
      if r.chosen "program" page transition 0 prob then
        failed := true
        hitFail := true
        let absPageStart := page * r.programPageBytes
        let selStart := max absPageStart req.offset
        let selLen := min (absPageStart + r.programPageBytes) reqEnd - selStart
        let relStart := selStart - req.offset
        let candEnd :=
          if r.programErase.partialProgram then
            relStart + r.keyedNonemptyPrefix "partial-program" page transition selLen
          else
            relStart
        selectedEnd := min selectedEnd candEnd
      page := page + 1
    nextConts := upsert nextConts r.contributor cont
  for r in rules do
    let mut cont ←
      match lookup nextConts r.contributor with
      | some c => .ok c
      | none => .error (.invalidDirective "registered flash rule disappeared")
    let programmedEnd := req.offset + selectedEnd
    if programmedEnd > req.offset then
      let firstPage := req.offset / r.programPageBytes
      let lastPage := (programmedEnd - 1) / r.programPageBytes
      let mut page := firstPage
      while page <= lastPage do
        cont := {
          cont with
          pages := cont.pages.insert page { programmedTicks := nowTicks, readsSinceDisturb := 0 }
        }
        let pageStart := page * r.programPageBytes
        let clearStart := max pageStart req.offset
        let clearEnd := min (pageStart + r.programPageBytes) programmedEnd
        let mut changed := cont.changedBytes
        for (off, _) in cont.changedBytes.toList do
          if off >= clearStart && off < clearEnd then
            changed := changed.erase off
        cont := { cont with changedBytes := changed }
        page := page + 1
    nextConts := upsert nextConts r.contributor cont
  let spans :=
    if selectedEnd != 0 then
      [{ start := 0, length := selectedEnd }]
    else
      []
  .ok ({ spans, failed }, { continuations := nextConts })

/-- Applies persistent physical-cell XOR mutations to read bytes. -/
def applyPersistentRead (st : BlockFlashState) (requestOffset : UInt64) (bytes : ByteArray) :
    ByteArray :=
  let endOff := requestOffset.toNat + bytes.size
  st.continuations.foldl
    (fun out (_, cont) =>
      cont.changedBytes.foldl
        (fun cur off mask =>
          let offNat := off.toNat
          if offNat >= requestOffset.toNat && offNat < endOff then
            let idx := offNat - requestOffset.toNat
            if h : idx < cur.size then
              ByteArray.mk (cur.data.set idx (cur.data[idx] ^^^ mask))
            else
              cur
          else
            cur)
        out)
    bytes

end BlockFlashState

/-! ## `BlockDurabilityConfig` and `BlockFaultState` -/

/-- Durability level reached before an ordinary successful write completion. -/
inductive BlockCompletionDurability where
  | controllerAccepted
  | volatileCacheAccepted
  | durable
  deriving BEq, DecidableEq, Repr

/-- Guest-visible readback semantics after a successful discard. -/
inductive BlockDiscardSemantics where
  | deterministicZero
  | readsOldData
  | undefinedKeyed
  deriving BEq, DecidableEq, Repr

/-- Availability presented by the block controller. -/
inductive BlockFaultAvailability where
  | online
  | offline
  | readOnly
  | degraded
  deriving BEq, DecidableEq, Repr

/-- Read data transform applied to an ordinary read result. -/
inductive BlockFaultReadTransform where
  | xor (offset : UInt64) (mask : ByteArray)
  | replace (bytes : ByteArray)
  deriving BEq, DecidableEq

/-- Physical write disposition for one admitted write. -/
inductive BlockFaultWriteDisposition where
  | apply
  | lost
  | torn (spans : List BlockFaultByteSpan)
  | misdirected (destinationOffset : UInt64)
  | programFailure (spans : List BlockFaultByteSpan)
  deriving BEq, DecidableEq

/-- Flush disposition for one admitted flush. -/
inductive BlockFaultFlushDisposition where
  | honest
  | error (code : BlockErrorCode)
  | lie
  | stall
  deriving BEq, DecidableEq, Repr

/-- Volatile-cache victim selection order. -/
inductive BlockFaultCacheEviction where
  | fifo
  | lru
  | writebackSequence
  deriving BEq, DecidableEq, Repr

/-- Treatment of a dirty victim selected for cache eviction. -/
inductive BlockFaultDirtyEviction where
  | persist
  | fail (code : BlockErrorCode)
  deriving BEq, DecidableEq, Repr

/-- Resolved volatile-cache admission policy. -/
structure ResolvedBlockCachePolicy where
  capacityBytes : UInt64
  eviction : BlockFaultCacheEviction := .fifo
  dirtyEviction : BlockFaultDirtyEviction := .persist
  powerLossProtected : Bool := false
  deriving BEq, DecidableEq, Repr

/-- Resolved additional duplicate completion. -/
inductive BlockDuplicateCompletion where
  | ignore (gapNanos : UInt64)
  | protocolError (gapNanos : UInt64) (response : BlockResponse)
  deriving BEq, DecidableEq

/-- Immutable geometry and durability bounds for one block device.
Matches `crucible_device::block::fault::BlockDurabilityConfig`. -/
structure BlockDurabilityConfig where
  lengthBytes : UInt64
  atomicWriteBytes : UInt32 := 1
  maximumRequestBytes : UInt64 := 1
  discardGranularityBytes : UInt32 := 0
  discardSemantics : BlockDiscardSemantics := .deterministicZero
  volatileCacheBytes : UInt64 := 0
  cacheEntries : UInt32 := 0
  controllerBufferBytes : UInt64 := 0
  controllerEntries : UInt32 := 0
  retainedVersions : UInt32 := 1
  completionDurability : BlockCompletionDurability := .durable
  deriving BEq, DecidableEq, Repr

namespace BlockDurabilityConfig

/-- Fault-free write-through configuration for a device of `lengthBytes`. -/
def writeThrough (lengthBytes : UInt64) : BlockDurabilityConfig :=
  { lengthBytes
    atomicWriteBytes := 1
    maximumRequestBytes := if lengthBytes == 0 then 1 else lengthBytes
    discardGranularityBytes := 0
    discardSemantics := .deterministicZero
    volatileCacheBytes := 0
    cacheEntries := 0
    controllerBufferBytes := 0
    controllerEntries := 0
    retainedVersions := 1
    completionDurability := .durable }

private def isPow2 (n : Nat) : Bool :=
  n != 0 && (n &&& (n - 1)) == 0

/-- Validates geometry and durability bounds matching `durability_config.rs::validate`. -/
def validate (cfg : BlockDurabilityConfig) : Except BlockError Unit :=
  if cfg.atomicWriteBytes == 0 ||
     cfg.maximumRequestBytes == 0 ||
     (cfg.lengthBytes > 0 && cfg.maximumRequestBytes > cfg.lengthBytes) ||
     (cfg.discardGranularityBytes != 0 && !isPow2 cfg.discardGranularityBytes.toNat) ||
     cfg.retainedVersions == 0 ||
     (cfg.volatileCacheBytes == 0) != (cfg.cacheEntries == 0) ||
     (cfg.controllerBufferBytes == 0) != (cfg.controllerEntries == 0) ||
     (cfg.completionDurability == .volatileCacheAccepted && cfg.volatileCacheBytes == 0) ||
     (cfg.completionDurability == .controllerAccepted && cfg.controllerBufferBytes == 0) then
    .error (.invalidDirective "invalid block durability configuration")
  else
    .ok ()

end BlockDurabilityConfig

/-- Volatile cache fragment entry. -/
structure BlockVolatileEntry where
  sequence : UInt64
  requestId : UInt32
  offset : UInt64
  bytes : ByteArray
  lastAccessSequence : UInt64
  powerLossProtected : Bool := false
  deriving BEq, DecidableEq

/-- Controller-accepted or media-queue fragment entry. -/
structure BlockControllerEntry where
  sequence : UInt64
  requestId : UInt32
  offset : UInt64
  bytes : ByteArray
  deriving BEq, DecidableEq

/-- Retained pre-write byte snapshot for stale-read / history inspection. -/
structure BlockRetainedVersion where
  sequence : UInt64
  offset : UInt64
  bytes : ByteArray
  deriving BEq, DecidableEq

/-- Resolved per-request fault directive. -/
structure ResolvedBlockFaultDirective where
  availability : BlockFaultAvailability := .online
  reportedCapacityBytes : UInt64
  errorResult : Option BlockErrorCode := none
  additionalLatencyNanos : UInt64 := 0
  executionTicks : UInt64 := 0
  readTransforms : List BlockFaultReadTransform := []
  mediaRules : List ResolvedBlockMediaRule := []
  writeDisposition : BlockFaultWriteDisposition := .apply
  flushDisposition : BlockFaultFlushDisposition := .honest
  cachePolicy : Option ResolvedBlockCachePolicy := none
  duplicateCompletions : List BlockDuplicateCompletion := []
  flashRules : List ResolvedBlockFlashRule := []
  deriving BEq, DecidableEq

namespace ResolvedBlockFaultDirective

/-- Fault-free directive for `capacity` bytes. -/
def faultFree (capacity : UInt64) (executionTicks : UInt64 := 0) :
    ResolvedBlockFaultDirective :=
  { reportedCapacityBytes := capacity, executionTicks }

end ResolvedBlockFaultDirective

/-- Splits `[requestOffset, requestOffset + requestLength)` into canonical
atomic-write fragments matching `block/fault/helpers.rs::canonical_atomic_spans`. -/
def canonicalAtomicSpans (requestOffset requestLength atomicWriteBytes : UInt64) :
    Except BlockError (List BlockFaultByteSpan) := do
  if atomicWriteBytes == 0 then
    throw (.invalidDirective "atomic-write size is zero")
  let reqEnd ←
    match u64CheckedAdd requestOffset requestLength with
    | some v => .ok v
    | none => .error (.invalidDirective "request range overflow while splitting atomic writes")
  let rec go (absolute : UInt64) (acc : List BlockFaultByteSpan) (fuel : Nat) :
      List BlockFaultByteSpan :=
    match fuel with
    | 0 => acc.reverse
    | fuel' + 1 =>
      if absolute < reqEnd then
        let rem := absolute % atomicWriteBytes
        let step := if rem == 0 then atomicWriteBytes else atomicWriteBytes - rem
        let nextAbs :=
          match u64CheckedAdd absolute step with
          | some v => min v reqEnd
          | none => reqEnd
        let span : BlockFaultByteSpan := {
          start := absolute - requestOffset
          length := nextAbs - absolute
        }
        go nextAbs (span :: acc) fuel'
      else
        acc.reverse
  .ok (go requestOffset [] (requestLength.toNat + 1))

/-- Exact keyed discard bytes matching `block/fault/helpers.rs::keyed_discard_bytes`. -/
def keyedDiscardBytes (baseHash : Blake3Digest) (req : BlockRequest) (count : Nat) : ByteArray :=
  let rec go (block : UInt64) (acc : ByteArray) (fuel : Nat) : ByteArray :=
    match fuel with
    | 0 => acc
    | fuel' + 1 =>
      if acc.size < count then
        let preimage :=
          "crucible.block-discard-undefined.v1".toUTF8
            ++ ByteArray.mk #[0]
            ++ baseHash.bytes
            ++ u32BE req.requestId
            ++ u64BE req.offset
            ++ u32BE req.count
            ++ u64BE block
        let d := Crucible.Crypto.Blake3.hash preimage
        let remaining := count - acc.size
        let take := min remaining d.bytes.size
        go (block + 1) (acc ++ d.bytes.extract 0 take) fuel'
      else
        acc
  go 0 ByteArray.empty (count / 32 + 2)

/-- Applies read transforms in order (`Xor` or `Replace`). -/
def applyReadTransforms (bytes : ByteArray) (transforms : List BlockFaultReadTransform) :
    Except BlockError ByteArray :=
  transforms.foldlM
    (fun cur t =>
      match t with
      | .xor off mask =>
        if mask.isEmpty then
          .error (.invalidDirective "read transform mask is empty")
        else if off.toNat + mask.size > cur.size then
          .error (.invalidDirective "read transform exceeds response")
        else
          let next := ByteArray.mk <| Array.ofFn (n := cur.size) fun ⟨i, _⟩ =>
            if off.toNat ≤ i && i < off.toNat + mask.size then
              byteAt cur i ^^^ byteAt mask (i - off.toNat)
            else
              byteAt cur i
          .ok next
      | .replace replacement =>
        if replacement.size != cur.size then
          .error (.invalidDirective "replacement read length differs")
        else
          .ok replacement)
    bytes

/-- Checks whether `request` lies within `capacity` bytes. -/
def requestInCapacity (req : BlockRequest) (capacity : UInt64) : Bool :=
  match req.op with
  | .read | .write | .discard =>
    match u64CheckedAdd req.offset req.count.toUInt64 with
    | some endOff => endOff <= capacity
    | none => false
  | .flush | .getLength => true

/-- Evaluates admission errors (Offline, ReadOnly, InvalidRange) matching `block_admission_error`. -/
def blockAdmissionError
    (req : BlockRequest)
    (directive : ResolvedBlockFaultDirective)
    (cfg : BlockDurabilityConfig) : Option BlockErrorCode :=
  if directive.availability == .offline then
    some .offline
  else if directive.availability == .readOnly && (req.op == .write || req.op == .discard) then
    some .readOnly
  else if !requestInCapacity req directive.reportedCapacityBytes ||
          req.count.toUInt64 > cfg.maximumRequestBytes ||
          (req.op == .read && req.count.toNat > MAX_READ_BYTES) then
    some .invalidRange
  else
    none

/-- Complete durability and fault state for one block device (`BlockFaultState`). -/
structure BlockFaultState where
  config : BlockDurabilityConfig
  controller : Std.TreeMap UInt64 BlockControllerEntry := {}
  controllerBytes : UInt64 := 0
  volatile : Std.TreeMap UInt64 BlockVolatileEntry := {}
  volatileBytes : UInt64 := 0
  mediaQueue : Std.TreeMap UInt64 BlockControllerEntry := {}
  mediaQueueBytes : UInt64 := 0
  retained : Std.TreeMap UInt64 BlockRetainedVersion := {}
  media : BlockMediaState := BlockMediaState.empty
  flash : BlockFlashState := BlockFlashState.empty
  service : BlockServiceState := BlockServiceState.empty
  nextCacheSequence : UInt64 := 0
  nextCacheAccessSequence : UInt64 := 0
  nextVersionSequence : UInt64 := 0
  firstLostSequence : Option UInt64 := none
  actualDurableFrontier : UInt64 := 0
  reportedDurableFrontier : UInt64 := 0

namespace BlockFaultState

/-- Creates fault-free write-through state for `lengthBytes`. -/
def writeThrough (lengthBytes : UInt64) : BlockFaultState :=
  { config := BlockDurabilityConfig.writeThrough lengthBytes }

/-- Creates validated fault state from `config`. -/
def new (config : BlockDurabilityConfig) : Except BlockError BlockFaultState := do
  config.validate
  .ok { config }

/-- Recomputes `actualDurableFrontier` as the minimum unpersisted/lost sequence
(or `nextCacheSequence` when all sequences are durable). -/
def recomputeActualDurableFrontier (st : BlockFaultState) : BlockFaultState :=
  let cMin := st.controller.toList.head?.map (·.1)
  let vMin := st.volatile.toList.head?.map (·.1)
  let mMin := st.mediaQueue.toList.head?.map (·.1)
  let candidates : List UInt64 :=
    [cMin, vMin, mMin, st.firstLostSequence].filterMap id
  let frontier :=
    candidates.foldl min st.nextCacheSequence
  { st with actualDurableFrontier := frontier }

/-- Collects all unpersisted fragments across controller, volatile, and mediaQueue
sorted ascending by global sequence. -/
def visibleUnpersisted (st : BlockFaultState) : List (UInt64 × UInt64 × ByteArray × Bool) :=
  let merged : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool) :=
    let m1 := st.controller.foldl (fun acc seq e => acc.insert seq (e.offset, e.bytes, false)) {}
    let m2 := st.volatile.foldl (fun acc seq e => acc.insert seq (e.offset, e.bytes, true)) m1
    st.mediaQueue.foldl (fun acc seq e => acc.insert seq (e.offset, e.bytes, false)) m2
  merged.toList.map fun (seq, v) => (seq, v)

/-- Reads guest-visible bytes `[offset, offset + count)` layering unpersisted
fragments over durable `CowOverlay` in ascending sequence order.
Matches `block/fault/state_execution/payload.rs::read_visible_untracked`. -/
def readVisible
    (st : BlockFaultState)
    (base : BaseImage)
    (durable : CowOverlay)
    (offset : UInt64)
    (count : UInt32)
    (recordAccess : Bool) : Except BlockError (ByteArray × BlockFaultState) := do
  let baseBytes ← durable.read base offset count.toUInt64
  let endOff ←
    match u64CheckedAdd offset count.toUInt64 with
    | some v => .ok v
    | none => .error (.invalidDirective "read range overflow")
  let entries := st.visibleUnpersisted
  let mut out := baseBytes
  let mut accessed : List UInt64 := []
  for (seq, entryOff, entryBytes, isVolatile) in entries do
    let entryEnd := entryOff + UInt64.ofNat entryBytes.size
    let ovStart := max offset entryOff
    let ovEnd := min endOff entryEnd
    if ovStart < ovEnd then
      let dstOff := (ovStart - offset).toNat
      let srcOff := (ovStart - entryOff).toNat
      let len := (ovEnd - ovStart).toNat
      out := copySlice out dstOff entryBytes srcOff len
      if recordAccess && isVolatile then
        accessed := accessed ++ [seq]
  let mut cur := st
  for seq in accessed do
    let accSeq := cur.nextCacheAccessSequence
    match cur.volatile.get? seq with
    | some e =>
      cur := {
        cur with
        nextCacheAccessSequence := accSeq + 1
        volatile := cur.volatile.insert seq { e with lastAccessSequence := accSeq }
      }
    | none => pure ()
  .ok (out, cur)

/-- Retains prior visible bytes before overwriting `[offset, offset + len)`. -/
def retainPrior
    (st : BlockFaultState)
    (base : BaseImage)
    (durable : CowOverlay)
    (offset len : UInt64) : Except BlockError BlockFaultState := do
  let mut cur := st
  if cur.retained.size == cur.config.retainedVersions.toNat then
    match cur.retained.toList.head? with
    | some (oldest, _) =>
      cur := { cur with retained := cur.retained.erase oldest }
    | none =>
      throw (.invalidDirective "retained-version accounting is empty at capacity")
  let (bytes, cur2) ← cur.readVisible base durable offset (UInt32.ofNat len.toNat) false
  let seq := cur2.nextVersionSequence
  .ok {
    cur2 with
    nextVersionSequence := seq + 1
    retained := cur2.retained.insert seq { sequence := seq, offset, bytes }
  }

/-- Flushes every fragment in `controller`, `volatile`, and `mediaQueue` with
`sequence < frontier` directly into `durable : CowOverlay` in ascending sequence order. -/
def persistThrough
    (st : BlockFaultState)
    (base : BaseImage)
    (durable : CowOverlay)
    (frontier : UInt64) : Except BlockError (BlockFaultState × CowOverlay) := do
  if frontier > st.nextCacheSequence then
    throw (.invalidDirective "flush persistence frontier exceeds issued storage sequence")
  let allEntries := st.visibleUnpersisted.filter (fun p => p.1 < frontier)
  let mut curDur := durable
  let mut curSt := st
  for (seq, off, bytes, _) in allEntries do
    curDur ← curDur.write base off bytes
    let byteLen := UInt64.ofNat bytes.size
    if curSt.controller.contains seq then
      curSt := {
        curSt with
        controller := curSt.controller.erase seq
        controllerBytes := curSt.controllerBytes - byteLen
      }
    else if curSt.volatile.contains seq then
      curSt := {
        curSt with
        volatile := curSt.volatile.erase seq
        volatileBytes := curSt.volatileBytes - byteLen
      }
    else if curSt.mediaQueue.contains seq then
      curSt := {
        curSt with
        mediaQueue := curSt.mediaQueue.erase seq
        mediaQueueBytes := curSt.mediaQueueBytes - byteLen
      }
  let finalSt := curSt.recomputeActualDurableFrontier
  .ok (finalSt, curDur)

/-- Persists all unpersisted fragments into `durable` and updates `reportedDurableFrontier`. -/
def persistAll
    (st : BlockFaultState)
    (base : BaseImage)
    (durable : CowOverlay) : Except BlockError (BlockFaultState × CowOverlay) := do
  let (st1, dur1) ← st.persistThrough base durable st.nextCacheSequence
  .ok ({ st1 with reportedDurableFrontier := st1.actualDurableFrontier }, dur1)

/-- Selects and persists volatile victims until `incomingEntries` / `incomingBytes` fit
under `policy`. Matches `prepare_cache_admission`. -/
private def prepareCacheAdmission
    (st : BlockFaultState)
    (base : BaseImage)
    (durable : CowOverlay)
    (incomingEntries : Nat)
    (incomingBytes : UInt64)
    (policy : ResolvedBlockCachePolicy) :
    Except BlockError (Option BlockErrorCode × BlockFaultState × CowOverlay) := do
  let entryCap := st.config.cacheEntries.toNat
  if incomingEntries > entryCap || incomingBytes > policy.capacityBytes then
    return (some .busy, st, durable)
  let rec go (curSt : BlockFaultState) (curDur : CowOverlay) (fuel : Nat) :
      Except BlockError (Option BlockErrorCode × BlockFaultState × CowOverlay) :=
    match fuel with
    | 0 => .ok (some .busy, curSt, curDur)
    | fuel' + 1 =>
      if curSt.volatile.size + incomingEntries <= entryCap &&
         curSt.volatileBytes.toNat + incomingBytes.toNat <= policy.capacityBytes.toNat then
        .ok (none, curSt, curDur)
      else
        match policy.dirtyEviction with
        | .fail code => .ok (some code, curSt, curDur)
        | .persist =>
          let victimOpt : Option BlockVolatileEntry :=
            match policy.eviction with
            | .fifo | .writebackSequence =>
              curSt.volatile.toList.head?.map (·.2)
            | .lru =>
              curSt.volatile.toList.foldl
                (fun best (_, e) =>
                  match best with
                  | none => some e
                  | some b =>
                    if e.lastAccessSequence < b.lastAccessSequence ||
                       (e.lastAccessSequence == b.lastAccessSequence && e.sequence < b.sequence) then
                      some e
                    else
                      some b)
                none
          match victimOpt with
          | none => .ok (some .busy, curSt, curDur)
          | some v =>
            match curDur.write base v.offset v.bytes with
            | .error e => .error e
            | .ok nextDur =>
              let nextSt := ({
                curSt with
                volatile := curSt.volatile.erase v.sequence
                volatileBytes := curSt.volatileBytes - UInt64.ofNat v.bytes.size
              }).recomputeActualDurableFrontier
              go nextSt nextDur fuel'
  go st durable (st.volatile.size + 1)

/-- Drops exact volatile-cache entries selected by global sequence (simulating power loss).
Matches `block/fault/state_admission/transport_recovery.rs::lose_volatile_untracked`. -/
def loseStorageVolatile (st : BlockFaultState) (sequences : List UInt64) :
    Except BlockError BlockFaultState := do
  let mut seen : List UInt64 := []
  for seq in sequences do
    if seen.contains seq || !st.volatile.contains seq then
      throw (.invalidDirective "volatile loss selection is not an exact live subset")
    seen := seq :: seen
  let mut cur := st
  for seq in sequences do
    match cur.volatile.get? seq with
    | some entry =>
      let nextLost :=
        match cur.firstLostSequence with
        | none => some seq
        | some existing => some (min existing seq)
      cur := {
        cur with
        volatile := cur.volatile.erase seq
        volatileBytes := cur.volatileBytes - UInt64.ofNat entry.bytes.size
        firstLostSequence := nextLost
      }
    | none => pure ()
  .ok cur.recomputeActualDurableFrontier

/-- Drops exact controller-buffer entries selected by global sequence. -/
def loseStorageController (st : BlockFaultState) (sequences : List UInt64) :
    Except BlockError BlockFaultState := do
  let mut seen : List UInt64 := []
  for seq in sequences do
    if seen.contains seq || !st.controller.contains seq then
      throw (.invalidDirective "controller loss selection is not an exact live subset")
    seen := seq :: seen
  let mut cur := st
  for seq in sequences do
    match cur.controller.get? seq with
    | some entry =>
      let nextLost :=
        match cur.firstLostSequence with
        | none => some seq
        | some existing => some (min existing seq)
      cur := {
        cur with
        controller := cur.controller.erase seq
        controllerBytes := cur.controllerBytes - UInt64.ofNat entry.bytes.size
        firstLostSequence := nextLost
      }
    | none => pure ()
  .ok cur.recomputeActualDurableFrontier

/-- Returns canonical cache-loss candidates (`includeProtected = false` excludes power-loss-protected entries). -/
def volatileLossCandidates (st : BlockFaultState) (includeProtected : Bool) : List UInt64 :=
  st.volatile.toList.filterMap fun (seq, entry) =>
    if includeProtected || !entry.powerLossProtected then some seq else none

/-- Applies a write or discard payload according to `directive.writeDisposition` and durability tier. -/
def applyWrite
    (st : BlockFaultState)
    (base : BaseImage)
    (durable : CowOverlay)
    (req : BlockRequest)
    (directive : ResolvedBlockFaultDirective) :
    Except BlockError (Option BlockErrorCode × BlockFaultState × CowOverlay) := do
  let intendedSpans ←
    canonicalAtomicSpans req.offset req.count.toUInt64 st.config.atomicWriteBytes.toUInt64
  let (destination, selectedSpans) :=
    match directive.writeDisposition with
    | .apply => (req.offset, intendedSpans)
    | .lost => (req.offset, [])
    | .torn spans => (req.offset, spans)
    | .programFailure spans => (req.offset, spans)
    | .misdirected dstOff => (dstOff, intendedSpans)

  let mut resolved : List (Nat × UInt64 × ByteArray) := []
  let mut admittedBytes : UInt64 := 0
  let mut fragIdx : Nat := 0
  for span in intendedSpans do
    let covered := selectedSpans.any fun sel =>
      sel.start <= span.start &&
        (sel.start.toNat + sel.length.toNat) >= (span.start.toNat + span.length.toNat)
    if covered then
      let sOff := span.start.toNat
      let sEnd := sOff + span.length.toNat
      if sEnd > req.data.size then
        throw (.invalidDirective "write span exceeds request data")
      let dst ←
        match u64CheckedAdd destination span.start with
        | some v => .ok v
        | none => .error (.invalidDirective "write destination overflow")
      let dstEnd ←
        match u64CheckedAdd dst span.length with
        | some v => .ok v
        | none => .error (.invalidDirective "write destination range overflow")
      if dstEnd > st.config.lengthBytes then
        throw (.invalidDirective "write destination exceeds the physical device")
      let bytes := req.data.extract sOff sEnd
      admittedBytes := admittedBytes + span.length
      resolved := resolved ++ [(fragIdx, dst, bytes)]
    fragIdx := fragIdx + 1

  let useController :=
    directive.cachePolicy.isNone && st.config.completionDurability == .controllerAccepted
  let useCache :=
    directive.cachePolicy.isSome || st.config.completionDurability == .volatileCacheAccepted

  let mut curSt := st
  let mut curDur := durable
  if useController then
    let availEntries := curSt.config.controllerEntries.toNat - curSt.controller.size
    let availBytes := curSt.config.controllerBufferBytes - curSt.controllerBytes
    if resolved.length > availEntries || admittedBytes > availBytes then
      return (some .busy, st, durable)
  else if useCache then
    match directive.cachePolicy with
    | some policy =>
      let (rej, st1, dur1) ←
        curSt.prepareCacheAdmission base curDur resolved.length admittedBytes policy
      match rej with
      | some code => return (some code, st, durable)
      | none =>
        curSt := st1
        curDur := dur1
    | none =>
      let availEntries := curSt.config.cacheEntries.toNat - curSt.volatile.size
      let availBytes := curSt.config.volatileCacheBytes - curSt.volatileBytes
      if resolved.length > availEntries || admittedBytes > availBytes then
        return (some .busy, st, durable)

  let firstSeq := curSt.nextCacheSequence
  curSt := { curSt with nextCacheSequence := firstSeq + UInt64.ofNat intendedSpans.length }

  let appliedIndices := resolved.map (·.1)
  for idx in [:intendedSpans.length] do
    if !appliedIndices.contains idx then
      let lostSeq := firstSeq + UInt64.ofNat idx
      let nextLost :=
        match curSt.firstLostSequence with
        | none => some lostSeq
        | some existing => some (min existing lostSeq)
      curSt := { curSt with firstLostSequence := nextLost }

  for (idx, off, bytes) in resolved do
    let seq := firstSeq + UInt64.ofNat idx
    curSt ← curSt.retainPrior base curDur off (UInt64.ofNat bytes.size)
    if useController then
      curSt := {
        curSt with
        controller := curSt.controller.insert seq { sequence := seq, requestId := req.requestId, offset := off, bytes }
        controllerBytes := curSt.controllerBytes + UInt64.ofNat bytes.size
      }
    else if useCache then
      let accSeq := curSt.nextCacheAccessSequence
      let plp :=
        match directive.cachePolicy with
        | some p => p.powerLossProtected
        | none => false
      curSt := {
        curSt with
        nextCacheAccessSequence := accSeq + 1
        volatile := curSt.volatile.insert seq {
          sequence := seq
          requestId := req.requestId
          offset := off
          bytes
          lastAccessSequence := accSeq
          powerLossProtected := plp
        }
        volatileBytes := curSt.volatileBytes + UInt64.ofNat bytes.size
      }
    else
      curSt := {
        curSt with
        mediaQueue := curSt.mediaQueue.insert seq { sequence := seq, requestId := req.requestId, offset := off, bytes }
        mediaQueueBytes := curSt.mediaQueueBytes + UInt64.ofNat bytes.size
      }

  if !useCache && !useController then
    let (stPersisted, durPersisted) ← curSt.persistThrough base curDur curSt.nextCacheSequence
    curSt := { stPersisted with reportedDurableFrontier := stPersisted.actualDurableFrontier }
    curDur := durPersisted
  else
    curSt := curSt.recomputeActualDurableFrontier

  .ok (none, curSt, curDur)

end BlockFaultState

/-! ## Complete `BlockDeviceExec` -/

/-- Complete executable block device combining read-only `BaseImage`, durable
4 KiB `CowOverlay`, and `BlockFaultState`. -/
structure BlockDeviceExec where
  base : BaseImage
  durable : CowOverlay := CowOverlay.empty
  faults : BlockFaultState

namespace BlockDeviceExec

/-- Builds a write-through block device over `base`. -/
def writeThrough (base : BaseImage) : BlockDeviceExec :=
  { base, durable := CowOverlay.empty, faults := BlockFaultState.writeThrough base.len }

/-- Builds a block device with custom `BlockDurabilityConfig`. -/
def withConfig (base : BaseImage) (cfg : BlockDurabilityConfig) :
    Except BlockError BlockDeviceExec := do
  if cfg.lengthBytes != base.len then
    throw (.invalidDirective "storage durability length must match base image")
  let faults ← BlockFaultState.new cfg
  .ok { base, durable := CowOverlay.empty, faults }

/-- Executes one `BlockRequest` under `directive`, returning
`(primaryResponse, duplicateCompletionsWithGapTicks, nextDeviceState)`. -/
def executeRequest
    (dev : BlockDeviceExec)
    (req : BlockRequest)
    (directive : ResolvedBlockFaultDirective := ResolvedBlockFaultDirective.faultFree dev.base.len) :
    Except BlockError (BlockResponse × List (UInt64 × BlockResponse) × BlockDeviceExec) := do
  let admErr := blockAdmissionError req directive dev.faults.config
  let (mediaErr, nextMedia) ←
    if admErr.isNone && directive.errorResult.isNone then
      dev.faults.media.apply req directive.executionTicks dev.faults.config.lengthBytes
        directive.mediaRules
    else
      .ok (none, dev.faults.media)
  let faultsAfterMedia := { dev.faults with media := nextMedia }
  let buildDups (dups : List BlockDuplicateCompletion) : List (UInt64 × BlockResponse) :=
    dups.map fun dup =>
      match dup with
      | .ignore gapNanos => (gapNanos * TICKS_PER_NS, BlockResponse.ignoredDuplicate req.identity)
      | .protocolError gapNanos resp =>
        (gapNanos * TICKS_PER_NS, BlockResponse.duplicateProtocolError resp)
  let dups := buildDups directive.duplicateCompletions
  let firstErr := admErr.orElse (fun _ => directive.errorResult.orElse (fun _ => mediaErr))
  match firstErr with
  | some code =>
    .ok (BlockResponse.errorFor req.identity code, dups, { dev with faults := faultsAfterMedia })
  | none =>
    match req.op with
    | .read =>
      let (rawBytes, faultsAfterRead) ←
        faultsAfterMedia.readVisible dev.base dev.durable req.offset req.count true
      let afterFlash := faultsAfterRead.flash.applyPersistentRead req.offset rawBytes
      let finalBytes ← applyReadTransforms afterFlash directive.readTransforms
      .ok (BlockResponse.okFor req.identity finalBytes, dups, { dev with faults := faultsAfterRead })
    | .write =>
      let (rej, nextFaults, nextDur) ←
        faultsAfterMedia.applyWrite dev.base dev.durable req directive
      let resp :=
        match rej with
        | none => BlockResponse.okFor req.identity ByteArray.empty
        | some code => BlockResponse.errorFor req.identity code
      .ok (resp, dups, { dev with durable := nextDur, faults := nextFaults })
    | .discard =>
      let gran := faultsAfterMedia.config.discardGranularityBytes.toUInt64
      if gran == 0 || req.count == 0 ||
         req.offset % gran != 0 || req.count.toUInt64 % gran != 0 then
        .ok (BlockResponse.errorFor req.identity .invalidRange, dups,
             { dev with faults := faultsAfterMedia })
      else if faultsAfterMedia.config.discardSemantics == .readsOldData &&
              directive.flashRules.isEmpty then
        .ok (BlockResponse.okFor req.identity ByteArray.empty, dups,
             { dev with faults := faultsAfterMedia })
      else
        let count := req.count.toNat
        let fillBytes :=
          if !directive.flashRules.isEmpty then
            ByteArray.mk (Array.replicate count (0xFF : UInt8))
          else
            match faultsAfterMedia.config.discardSemantics with
            | .deterministicZero => ByteArray.mk (Array.replicate count (0 : UInt8))
            | .readsOldData => ByteArray.empty
            | .undefinedKeyed => keyedDiscardBytes dev.base.hash req count
        let writeReq := { req with data := fillBytes }
        let (rej, nextFaults, nextDur) ←
          faultsAfterMedia.applyWrite dev.base dev.durable writeReq directive
        let resp :=
          match rej with
          | none => BlockResponse.okFor req.identity ByteArray.empty
          | some code => BlockResponse.errorFor req.identity code
        .ok (resp, dups, { dev with durable := nextDur, faults := nextFaults })
    | .flush =>
      match directive.flushDisposition with
      | .honest =>
        let (nextFaults, nextDur) ← faultsAfterMedia.persistAll dev.base dev.durable
        .ok (BlockResponse.okFor req.identity ByteArray.empty, dups,
             { dev with durable := nextDur, faults := nextFaults })
      | .error code =>
        .ok (BlockResponse.errorFor req.identity code, dups, { dev with faults := faultsAfterMedia })
      | .lie =>
        let nextFaults := {
          faultsAfterMedia with
          reportedDurableFrontier := faultsAfterMedia.nextCacheSequence
        }
        .ok (BlockResponse.okFor req.identity ByteArray.empty, dups, { dev with faults := nextFaults })
      | .stall =>
        .ok (BlockResponse.okFor req.identity ByteArray.empty, dups,
             { dev with faults := faultsAfterMedia })
    | .getLength =>
      .ok (BlockResponse.okFor req.identity (u64LE directive.reportedCapacityBytes), dups,
           { dev with faults := faultsAfterMedia })

/-- Simulates power loss of selected volatile-cache entries. -/
def loseStorageVolatile (dev : BlockDeviceExec) (sequences : List UInt64) :
    Except BlockError BlockDeviceExec := do
  let nextFaults ← dev.faults.loseStorageVolatile sequences
  .ok { dev with faults := nextFaults }

/-- Simulates power loss of selected controller-buffer entries. -/
def loseStorageController (dev : BlockDeviceExec) (sequences : List UInt64) :
    Except BlockError BlockDeviceExec := do
  let nextFaults ← dev.faults.loseStorageController sequences
  .ok { dev with faults := nextFaults }

/-- Flushes all unpersisted fragments into durable `CowOverlay`. -/
def flushAll (dev : BlockDeviceExec) : Except BlockError BlockDeviceExec := do
  let (nextFaults, nextDur) ← dev.faults.persistAll dev.base dev.durable
  .ok { dev with durable := nextDur, faults := nextFaults }

end BlockDeviceExec

/-! ## Refinement and safety theorems -/

/-- `BlockOp` wire encoding round-trips losslessly. -/
theorem block_op_wire_roundtrip (op : BlockOp) :
    BlockOp.fromWire op.toWire = .ok op := by
  cases op <;> rfl

/-- `BlockStatus` wire encoding round-trips losslessly. -/
theorem block_status_wire_roundtrip (s : BlockStatus) :
    BlockStatus.fromWire s.toWire = .ok s := by
  cases s <;> rfl

/-- `BlockErrorCode` wire encoding round-trips losslessly. -/
theorem block_error_code_wire_roundtrip (e : BlockErrorCode) :
    BlockErrorCode.fromWire e.toWire = .ok e := by
  cases e <;> rfl

/-- Every non-write `BlockRequest` encodes to exactly 28 bytes. -/
theorem block_request_encode_nonwrite_size (req : BlockRequest) (h : req.op ≠ .write) :
    ∃ bs, req.encode = .ok bs ∧ bs.size = REQUEST_HEADER_LEN := by
  have hneq : (req.op == .write) = false := by
    cases hOp : req.op
    · rfl
    · exact absurd hOp h
    · rfl
    · rfl
    · rfl
  let bs :=
    ByteArray.mk #[req.op.toWire, BLOCK_ABI_VERSION, 0, 0]
      ++ u64LE req.epoch
      ++ u32LE req.requestId
      ++ u64LE req.offset
      ++ u32LE req.count
  refine ⟨bs, ?_, ?_⟩
  · simp [BlockRequest.encode, hneq, bs, bind, Except.bind]
  · simp [bs, REQUEST_HEADER_LEN, u64LE, u32LE, ByteArray.size]

/-- Every `BlockResponse` with `data.size ≤ U32_MAX_NAT` encodes to `20 + data.size` bytes. -/
theorem block_response_encode_size (resp : BlockResponse) (h : resp.data.size ≤ U32_MAX_NAT) :
    ∃ bs, resp.encode = .ok bs ∧ bs.size = RESPONSE_HEADER_LEN + resp.data.size := by
  have hnot : ¬ (resp.data.size > U32_MAX_NAT) := by omega
  let bs :=
    (ByteArray.mk #[resp.status.toWire, BLOCK_ABI_VERSION, 0, 0]
      ++ u64LE resp.epoch
      ++ u32LE resp.requestId
      ++ u32LE (UInt32.ofNat resp.data.size)) ++ resp.data
  refine ⟨bs, ?_, ?_⟩
  · simp [BlockResponse.encode, hnot, bs]
  · simp only [bs, RESPONSE_HEADER_LEN, u64LE, u32LE, ByteArray.size_append]
    change 4 + 8 + 4 + 4 + resp.data.size = 20 + resp.data.size
    omega

/-- `copySlice` preserves destination buffer length. -/
theorem copySlice_size (dst src : ByteArray) (dstOff srcOff len : Nat) :
    (copySlice dst dstOff src srcOff len).size = dst.size := by
  unfold copySlice
  exact Array.size_ofFn

/-- Reading back the overwritten range from `copySlice` yields the exact source bytes
when `dstOff + len ≤ dst.size` and `srcOff + len ≤ src.size`. -/
theorem extract_copySlice_eq
    (dst src : ByteArray) (dstOff srcOff len : Nat)
    (hdst : dstOff + len ≤ dst.size)
    (hsrc : srcOff + len ≤ src.size) :
    (copySlice dst dstOff src srcOff len).extract dstOff (dstOff + len) =
      src.extract srcOff (srcOff + len) := by
  have hsz1 : ((copySlice dst dstOff src srcOff len).extract dstOff (dstOff + len)).size = len := by
    rw [ByteArray.size_extract, copySlice_size]
    omega
  have hsz2 : (src.extract srcOff (srcOff + len)).size = len := by
    rw [ByteArray.size_extract]
    omega
  apply ByteArray.ext
  apply Array.ext
  · exact hsz1.trans hsz2.symm
  · intro i hi₁ hi₂
    have hiLen : i < len := by
      change i < ((copySlice dst dstOff src srcOff len).extract dstOff (dstOff + len)).size at hi₁
      omega
    have hiDst : dstOff + i < (copySlice dst dstOff src srcOff len).size := by
      rw [copySlice_size]; omega
    have hiSrc : srcOff + i < src.size := by omega
    change ((copySlice dst dstOff src srcOff len).extract dstOff (dstOff + len))[i] =
      (src.extract srcOff (srcOff + len))[i]
    rw [ByteArray.getElem_extract, ByteArray.getElem_extract]
    change (copySlice dst dstOff src srcOff len).data[dstOff + i] = src.data[srcOff + i]
    simp only [copySlice, Array.getElem_ofFn, byteAt]
    have hcond : (dstOff ≤ dstOff + i && dstOff + i < dstOff + len) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      omega
    simp only [hcond, ↓reduceIte]
    have hsub : dstOff + i - dstOff = i := Nat.add_sub_cancel_left dstOff i
    rw [hsub]
    simp only [hiSrc, ↓reduceDIte]
    rfl

/-- Well-formedness invariant: every copied-up page in a `CowOverlay` has exact size 4 KiB. -/
def CowOverlay.wellFormed (ov : CowOverlay) : Prop :=
  ∀ pb p, ov.pages.get? pb = some p → p.size = PAGE_SIZE

/-- The empty `CowOverlay` is trivially well-formed. -/
theorem CowOverlay.empty_wellFormed : CowOverlay.empty.wellFormed := by
  intro pb p h
  simp [CowOverlay.empty] at h

private theorem byteArray_extract_full (bs : ByteArray) :
    bs.extract 0 bs.size = bs := by
  have hsz : (bs.extract 0 bs.size).size = bs.size := by
    rw [ByteArray.size_extract]; omega
  apply ByteArray.ext
  apply Array.ext
  · exact hsz
  · intro i hi₁ hi₂
    change (bs.extract 0 bs.size)[i] = bs[i]
    rw [ByteArray.getElem_extract]
    simp

/-- Reading back a single-page durable write from a well-formed `CowOverlay`
returns the exact written bytes (`read_after_write_durable`). -/
theorem read_after_write_durable
    (base : BaseImage) (ov : CowOverlay) (offset : UInt64) (data : ByteArray)
    (hov : ov.wellFormed)
    (hnonempty : 0 < data.size)
    (hwithinPage : (offset - pageBaseOf offset).toNat + data.size ≤ PAGE_SIZE)
    (hfits : offset.toNat + data.size ≤ base.bytes.size)
    (hbaseU64 : base.bytes.size ≤ U64_MAX_NAT) :
    ∃ ov', ov.write base offset data = .ok ov' ∧
      ov'.read base offset (UInt64.ofNat data.size) = .ok data := by
  have hdataU64 : data.size ≤ U64_MAX_NAT := Nat.le_trans (by omega) hbaseU64
  have hdataLt : data.size < 2 ^ 64 := by unfold U64_MAX_NAT at hdataU64; omega
  have hbaseLt : base.bytes.size < 2 ^ 64 := by unfold U64_MAX_NAT at hbaseU64; omega
  have hendLt : offset.toNat + data.size < 2 ^ 64 := by
    unfold U64_MAX_NAT at hbaseU64; omega
  have hdataToNat : (UInt64.ofNat data.size).toNat = data.size := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hdataLt]
  have hbaseToNat : base.len.toNat = base.bytes.size := by
    unfold BaseImage.len
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hbaseLt]
  let endOff := UInt64.ofNat (offset.toNat + data.size)
  have hendToNat : endOff.toNat = offset.toNat + data.size := by
    dsimp [endOff]
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hendLt]
  have hchecked : checkedRangeEnd offset (UInt64.ofNat data.size) base.len = .ok endOff := by
    unfold checkedRangeEnd u64CheckedAdd
    rw [hdataToNat]
    have h1 : offset.toNat + data.size ≤ U64_MAX_NAT := by omega
    simp only [h1, ↓reduceIte]
    have hnotGt : ¬ (endOff > base.len) := by
      change ¬ (base.len.toNat < endOff.toNat)
      rw [hbaseToNat, hendToNat]
      omega
    split
    · rename_i hgt; exact absurd hgt hnotGt
    · rfl
  have hltEnd : offset < endOff := by
    change offset.toNat < endOff.toNat
    rw [hendToNat]; omega
  have hsubEnd : (endOff - offset).toNat = data.size := by
    rw [UInt64.toNat_sub_of_le endOff offset (by change offset.toNat ≤ endOff.toNat; rw [hendToNat]; omega),
      hendToNat]
    omega
  have htake : min (PAGE_SIZE - (offset - pageBaseOf offset).toNat) (endOff - offset).toNat = data.size := by
    rw [hsubEnd]; omega
  have hstepEnd : offset + UInt64.ofNat data.size = endOff := by
    apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_add, hdataToNat, hendToNat, Nat.mod_eq_of_lt hendLt]
  have hnotLtSelf : ¬ (endOff < endOff) := Nat.lt_irrefl _
  let pb := pageBaseOf offset
  let pageOff := (offset - pb).toNat
  let existing := ov.getPage base pb
  have hexistSize : existing.size = PAGE_SIZE := by
    unfold existing CowOverlay.getPage
    cases hget : ov.pages.get? pb with
    | none => unfold BaseImage.readPage; exact Array.size_ofFn
    | some p => exact hov pb p hget
  let patched := copySlice existing pageOff data 0 data.size
  let ov' : CowOverlay := {
    pages := ov.pages.insert pb patched
    dirty := ov.dirty.insert pb ()
  }
  have hwrite : ov.write base offset data = .ok ov' := by
    unfold CowOverlay.write
    dsimp only
    rw [hchecked]
    simp only [bind, Except.bind]
    have hgo :
        CowOverlay.write.go base data endOff offset 0 ov (data.size + 1) = ov' := by
      unfold CowOverlay.write.go
      simp only [hltEnd, ↓reduceIte, htake, hstepEnd]
      cases hsz : data.size with
      | zero => omega
      | succ k =>
        unfold CowOverlay.write.go
        simp [hnotLtSelf, ov', patched, existing, pb, pageOff, hsz]
    exact congrArg Except.ok hgo
  have hread : ov'.read base offset (UInt64.ofNat data.size) = .ok data := by
    unfold CowOverlay.read
    rw [hchecked, hdataToNat]
    simp only [bind, Except.bind]
    have hgetPatched : ov'.getPage base pb = patched := by
      unfold CowOverlay.getPage
      dsimp only [ov']
      rw [Std.TreeMap.get?_eq_getElem?, Std.TreeMap.getElem?_insert_self]
    have hextr : patched.extract pageOff (pageOff + data.size) = data := by
      have h1 := extract_copySlice_eq existing data pageOff 0 data.size
        (by rw [hexistSize]; exact hwithinPage) (by omega)
      simpa [patched, byteArray_extract_full] using h1
    have hgo :
        CowOverlay.read.go ov' base endOff offset ByteArray.empty (data.size + 1) = data := by
      unfold CowOverlay.read.go
      simp only [hltEnd, ↓reduceIte, htake, hstepEnd]
      have hchunk :
          (ov'.getPage base (pageBaseOf offset)).extract (offset - pageBaseOf offset).toNat
            ((offset - pageBaseOf offset).toNat + data.size) = data := by
        change (ov'.getPage base pb).extract pageOff (pageOff + data.size) = data
        rw [hgetPatched]
        exact hextr
      rw [hchunk, ByteArray.empty_append]
      cases hsz : data.size with
      | zero => omega
      | succ k =>
        unfold CowOverlay.read.go
        simp [hnotLtSelf]
    exact congrArg Except.ok hgo
  exact ⟨ov', hwrite, hread⟩

private theorem treeMap_toList_eq_nil_of_isEmpty {α β : Type} [Ord α] [Std.TransOrd α]
    (m : Std.TreeMap α β) (h : m.isEmpty = true) : m.toList = [] := by
  have hs : m.size = 0 := by
    rw [Std.TreeMap.isEmpty_eq_size_eq_zero] at h
    exact beq_iff_eq.mp h
  have hlen : m.toList.length = 0 := by
    rw [Std.TreeMap.length_toList, hs]
  exact List.eq_nil_of_length_eq_zero hlen

private theorem readVisible_empty_unpersisted
    (st : BlockFaultState) (base : BaseImage) (durable : CowOverlay)
    (offset : UInt64) (count : UInt32) (recordAccess : Bool)
    (hc : st.controller.isEmpty = true)
    (hv : st.volatile.isEmpty = true)
    (hm : st.mediaQueue.isEmpty = true)
    (bytes : ByteArray)
    (hread : durable.read base offset count.toUInt64 = .ok bytes)
    (hend : u64CheckedAdd offset count.toUInt64 ≠ none) :
    st.readVisible base durable offset count recordAccess = .ok (bytes, st) := by
  have hunp : st.visibleUnpersisted = [] := by
    unfold BlockFaultState.visibleUnpersisted
    have h1 : st.controller.foldl (fun (acc : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) seq e =>
        acc.insert seq (e.offset, e.bytes, false)) {} = ({} : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) := by
      rw [Std.TreeMap.foldl_eq_foldl_toList, treeMap_toList_eq_nil_of_isEmpty _ hc]
      rfl
    have h2 : st.volatile.foldl (fun (acc : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) seq e =>
        acc.insert seq (e.offset, e.bytes, true)) {} = ({} : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) := by
      rw [Std.TreeMap.foldl_eq_foldl_toList, treeMap_toList_eq_nil_of_isEmpty _ hv]
      rfl
    have h3 : st.mediaQueue.foldl (fun (acc : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) seq e =>
        acc.insert seq (e.offset, e.bytes, false)) {} = ({} : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) := by
      rw [Std.TreeMap.foldl_eq_foldl_toList, treeMap_toList_eq_nil_of_isEmpty _ hm]
      rfl
    have hm :
        st.mediaQueue.foldl (fun (acc : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) seq e =>
          acc.insert seq (e.offset, e.bytes, false))
          (st.volatile.foldl (fun (acc : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) seq e =>
            acc.insert seq (e.offset, e.bytes, true))
            (st.controller.foldl (fun (acc : Std.TreeMap UInt64 (UInt64 × ByteArray × Bool)) seq e =>
              acc.insert seq (e.offset, e.bytes, false)) {})) = {} := by
      rw [h1, h2, h3]
    simp only [h1, h2, h3]
    rfl
  unfold BlockFaultState.readVisible
  rw [hread]
  cases hadd : u64CheckedAdd offset count.toUInt64 with
  | none => exact absurd hadd hend
  | some endOff =>
    simp [hunp, bind, Except.bind, pure, Except.pure]

/-- `loseStorageVolatile` never modifies the durable `CowOverlay` — every flushed
page remains intact across power loss (`power_loss_preserves_flushed_pages`). -/
theorem power_loss_preserves_flushed_pages
    (dev dev' : BlockDeviceExec) (seqs : List UInt64)
    (h : dev.loseStorageVolatile seqs = .ok dev') :
    dev'.durable = dev.durable ∧ dev'.base = dev.base := by
  unfold BlockDeviceExec.loseStorageVolatile at h
  cases hlose : dev.faults.loseStorageVolatile seqs with
  | error e => simp [hlose, bind, Except.bind] at h
  | ok nf =>
    simp only [hlose, bind, Except.bind, Except.ok.injEq] at h
    subst h
    exact ⟨rfl, rfl⟩

/-- When all unflushed volatile entries are dropped by `loseStorageVolatile` (with
empty controller and media queues), `readVisible` reverts to the durable
`CowOverlay` bytes (`power_loss_drops_unflushed_volatile`). -/
theorem power_loss_drops_unflushed_volatile
    (dev dev' : BlockDeviceExec) (seqs : List UInt64)
    (offset : UInt64) (count : UInt32) (bytes : ByteArray)
    (hlose : dev.loseStorageVolatile seqs = .ok dev')
    (hc : dev'.faults.controller.isEmpty = true)
    (hv : dev'.faults.volatile.isEmpty = true)
    (hm : dev'.faults.mediaQueue.isEmpty = true)
    (hdur : dev.durable.read dev.base offset count.toUInt64 = .ok bytes)
    (hend : u64CheckedAdd offset count.toUInt64 ≠ none) :
    dev'.faults.readVisible dev'.base dev'.durable offset count false =
      .ok (bytes, dev'.faults) := by
  have ⟨hdurEq, hbaseEq⟩ := power_loss_preserves_flushed_pages dev dev' seqs hlose
  rw [hdurEq, hbaseEq]
  exact readVisible_empty_unpersisted dev'.faults dev.base dev.durable offset count false
    hc hv hm bytes hdur hend

/-- Pure functional determinism of `BlockDeviceExec.executeRequest`. -/
theorem block_exec_deterministic
    (dev₁ dev₂ : BlockDeviceExec) (r₁ r₂ : BlockRequest) (d₁ d₂ : ResolvedBlockFaultDirective)
    (hdev : dev₁ = dev₂) (hr : r₁ = r₂) (hd : d₁ = d₂) :
    dev₁.executeRequest r₁ d₁ = dev₂.executeRequest r₂ d₂ := by
  subst hdev; subst hr; subst hd; rfl

/-- Pure functional determinism of `BlockServiceState.advanceTo`. -/
theorem block_service_deterministic
    (s₁ s₂ : BlockServiceState) (t₁ t₂ : UInt64)
    (hs : s₁ = s₂) (ht : t₁ = t₂) :
    s₁.advanceTo t₁ = s₂.advanceTo t₂ := by
  subst hs; subst ht; rfl

end Crucible.Device.BlockExec
