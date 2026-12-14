import Std.Data.TreeMap
import Crucible.Crypto.Blake3
import Crucible.Core.RngExec

/-!
# Byte-exact executable `NinepDevice` reference engine

Concrete, bit-identical Lean 4 reference model of Crucible's deterministic
9P2000.L filesystem device (`crates/crucible/crucible-device/src/ninep/`):

* Exact 9P2000.L binary wire codec (`Tversion`/`Rversion`, `Tattach`/`Rattach`,
  `Twalk`/`Rwalk`, `Tlopen`/`Rlopen`, `Tread`/`Rread`, `Treaddir`/`Rreaddir`,
  `Tgetattr`/`Rgetattr`, `Treadlink`/`Rreadlink`, `Tstatfs`/`Rstatfs`,
  `Twrite`/`Rwrite`, `Tclunk`/`Rclunk`, `Tflush`/`Rflush`,
  `Txattrwalk`/`Rxattrwalk`, `Tfsync`/`Rfsync`, `Rlerror`),
* `msize` clamping (`MIN_MSIZE = 290`, `MAX_MSIZE = 4608`),
* `FsTree` with canonical `BTreeMap`-ordered children, `qidPath` BLAKE3 path
  hash, fixed synthetic `getattr` / `statfs`, and canonical artifact hashing
  (`"crucible.device.ninep.fs-tree.v1\0"`),
* `NinepServer` with `Std.TreeMap UInt32 FidEntry` fid table and read-only
  `EROFS` / `ENOSYS` / `EINVAL` / `EBADF` / `ENOENT` / `EISDIR` / `ENOTDIR` /
  `EMSGSIZE` boundaries,
* `NinepVisibilityState` concrete byte versions, BLAKE3 compacted update
  digests (`"crucible.ninep.visibility-update.v1\0"`), `compact()`, and
  `ResolvedNinepRequestDirective` (`Normal` / `Errno` / `Stale` / `Misdirected`).

## Theorems

* `qidType_wire_roundtrip`: `QidType` wire codec round-trips losslessly.
* `qid_encode_decode_roundtrip`: 13-byte `Qid` wire codec round-trips losslessly.
* `ninep_wire_roundtrip_header`: every framed 9P2000.L message decodes back to
  its exact `(size, msgType, tag)` header.
* `msize_clamped_in_bounds`: negotiated `msize` always lies in `[MIN_MSIZE, MAX_MSIZE]`.
* `compact_preserves_visible_bytes`: compacting concrete byte updates in
  `NinepVisibilityState` preserves `lookupObject` byte-for-byte for every
  retained session and every path.
* `ninep_exec_deterministic`: pure functional determinism of `NinepServer.handle`
  and `NinepDeviceExec.handleRequest`.
-/

namespace Crucible.Device.NinepExec

open Crucible.Crypto.Blake3 (Blake3Digest byteAt)
open Crucible.Core.RngExec (u64LE lowU64)

/-! ## Constants, errnos, and message types -/

/-- Fixed 9P2000.L frame header length (`size[4] type[1] tag[2]`). -/
def HEADER_LEN : Nat := 7

/-- Fixed 9P2000.L QID length (`type[1] version[4] path[8]`). -/
def QID_LEN : Nat := 13

/-- Fixed protocol version string negotiated by the server. -/
def PROTOCOL_VERSION : String := "9P2000.L"

/-- Maximum path components in a single `Twalk`. -/
def MAX_WALK_NAMES : Nat := 16

/-- 9P `NOTAG` sentinel (`0xFFFF`). -/
def NOTAG : UInt16 := 0xFFFF

/-- Maximum shmem frame payload capacity (`crucible_qemu_shmem::MAX_FRAME_DATA`). -/
def MAX_MSIZE : UInt32 := 4608

/-- Fixed maximum filename length reported by `statfs`. -/
def STATFS_NAMELEN : UInt32 := 255

/-- Encoded size of the largest single `Rreaddir` entry (`13 + 8 + 1 + 2 + 255 = 279`). -/
def MAX_DIRENT_LEN : Nat := QID_LEN + 8 + 1 + 2 + STATFS_NAMELEN.toNat

/-- Minimum negotiated `msize` (`HEADER_LEN + 4 + MAX_DIRENT_LEN = 290`). -/
def MIN_MSIZE : UInt32 := UInt32.ofNat (HEADER_LEN + 4 + MAX_DIRENT_LEN)

/-- Fixed preferred block size reported by `getattr` / `statfs`. -/
def BLOCK_SIZE : UInt64 := 4096

/-- POSIX `st_blocks` unit (512 bytes). -/
def STAT_BLOCK_UNIT : UInt64 := 512

/-- Synthetic filesystem magic (`"9PFS"` little-endian). -/
def STATFS_MAGIC : UInt32 := 0x53465039

/-- Logical ticks per virtual nanosecond (`crucible_qemu_shmem::TICKS_PER_NS`). -/
def TICKS_PER_NS : UInt64 := 1000

/-- Maximum `UInt32` value (`2^32 - 1`). -/
def U32_MAX_NAT : Nat := (1 <<< 32) - 1

/-- Maximum `UInt64` value (`2^64 - 1`). -/
def U64_MAX_NAT : Nat := (1 <<< 64) - 1

-- Canonical Linux x86-64 errno constants (`ninep/errno.rs`).
def ERRNO_ENOENT : UInt32 := 2
def ERRNO_EIO : UInt32 := 5
def ERRNO_EBADF : UInt32 := 9
def ERRNO_ENOTDIR : UInt32 := 20
def ERRNO_EISDIR : UInt32 := 21
def ERRNO_EINVAL : UInt32 := 22
def ERRNO_EROFS : UInt32 := 30
def ERRNO_ENOSYS : UInt32 := 38
def ERRNO_EMSGSIZE : UInt32 := 90

-- 9P2000.L message type codes (`ninep/codec.rs`).
def TLERROR : UInt8 := 6
def RLERROR : UInt8 := 7
def TSTATFS : UInt8 := 8
def RSTATFS : UInt8 := 9
def TLOPEN : UInt8 := 12
def RLOPEN : UInt8 := 13
def TLCREATE : UInt8 := 14
def RLCREATE : UInt8 := 15
def TSYMLINK : UInt8 := 16
def TMKNOD : UInt8 := 18
def TRENAME : UInt8 := 20
def TREADLINK : UInt8 := 22
def RREADLINK : UInt8 := 23
def TGETATTR : UInt8 := 24
def RGETATTR : UInt8 := 25
def TSETATTR : UInt8 := 26
def TXATTRWALK : UInt8 := 30
def RXATTRWALK : UInt8 := 31
def TXATTRCREATE : UInt8 := 32
def TREADDIR : UInt8 := 40
def RREADDIR : UInt8 := 41
def TFSYNC : UInt8 := 50
def RFSYNC : UInt8 := 51
def TLOCK : UInt8 := 52
def TGETLOCK : UInt8 := 54
def TLINK : UInt8 := 70
def TMKDIR : UInt8 := 72
def TRENAMEAT : UInt8 := 74
def TUNLINKAT : UInt8 := 76
def TVERSION : UInt8 := 100
def RVERSION : UInt8 := 101
def TAUTH : UInt8 := 102
def TATTACH : UInt8 := 104
def RATTACH : UInt8 := 105
def TFLUSH : UInt8 := 108
def RFLUSH : UInt8 := 109
def TWALK : UInt8 := 110
def RWALK : UInt8 := 111
def TREAD : UInt8 := 116
def RREAD : UInt8 := 117
def TWRITE : UInt8 := 118
def RWRITE : UInt8 := 119
def TCLUNK : UInt8 := 120
def RCLUNK : UInt8 := 121
def TREMOVE : UInt8 := 122

-- POSIX mode bits (`ninep/tree.rs`).
def S_IFDIR : UInt32 := 0o040000
def S_IFREG : UInt32 := 0o100000
def S_IFLNK : UInt32 := 0o120000
def S_IFMT : UInt32 := 0o170000
def FIXED_PERMS : UInt32 := 0o555

/-! ## Binary encoding/decoding helpers -/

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

/-- Encodes a 9P string (`u16le(len) || utf8_bytes`). -/
def encodeNinepString (s : String) : ByteArray :=
  let raw := s.toUTF8
  u16LE (UInt16.ofNat raw.size) ++ raw

/-- Clamps a client-proposed `msize` into `[MIN_MSIZE, MAX_MSIZE]`. -/
def clampMsize (clientMsize : UInt32) : UInt32 :=
  if clientMsize < MIN_MSIZE then MIN_MSIZE
  else if clientMsize > MAX_MSIZE then MAX_MSIZE
  else clientMsize

/-! ## Errors and QID -/

/-- Malformed-message errors of the 9P2000.L wire codec (`NinepCodecError`). -/
inductive NinepCodecError where
  | truncated (needed got : Nat)
  | sizeMismatch (declared : UInt32) (actual : Nat)
  | badString (declared available : Nat)
  | tooManyNames (nwname : UInt16)
  | frameTooLarge (len : Nat)
  deriving BEq, DecidableEq, Repr

/-- Operational errors returned by visibility / directive validation. -/
inductive NinepError where
  | invalidDirective (reason : String)
  | codec (err : NinepCodecError)
  deriving BEq, DecidableEq, Repr

/-- Plan 9 QID type byte (`QTFILE=0x00`, `QTDIR=0x80`, `QTSYMLINK=0x02`). -/
inductive QidType where
  | file
  | dir
  | symlink
  deriving BEq, DecidableEq, Repr

namespace QidType

def toWire : QidType → UInt8
  | .file => 0x00
  | .dir => 0x80
  | .symlink => 0x02

def fromWire (b : UInt8) : QidType :=
  if (b &&& 0x80) != 0 then .dir
  else if (b &&& 0x02) != 0 then .symlink
  else .file

end QidType

/-- 9P2000.L QID (`type[1] version[4] path[8]`, 13 bytes LE). -/
structure Qid where
  kind : QidType
  version : UInt32 := 1
  path : UInt64
  deriving BEq, DecidableEq, Repr

namespace Qid

def FIXED_VERSION : UInt32 := 1

def new (kind : QidType) (path : UInt64) : Qid :=
  { kind, version := FIXED_VERSION, path }

def encode (q : Qid) : ByteArray :=
  ByteArray.mk #[q.kind.toWire] ++ u32LE q.version ++ u64LE q.path

def decode (bytes : ByteArray) : Except NinepCodecError Qid :=
  if bytes.size < QID_LEN then
    .error (.truncated QID_LEN bytes.size)
  else
    .ok {
      kind := QidType.fromWire (byteAt bytes 0)
      version := readU32LE bytes 1
      path := readU64LE bytes 5
    }

end Qid

/-! ## 9P2000.L Framing and Message Codec -/

/-- Wraps `msgType`, `tag`, and `body` into a framed 9P2000.L message:
`u32le(7 + body.size) || msgType || u16le(tag) || body`. -/
def finishFrame (msgType : UInt8) (tag : UInt16) (body : ByteArray) : ByteArray :=
  let total := HEADER_LEN + body.size
  u32LE (UInt32.ofNat total) ++ ByteArray.mk #[msgType] ++ u16LE tag ++ body

/-- Decodes the 7-byte 9P2000.L header `(size, msgType, tag)`, validating `size == bytes.size`. -/
def decodeHeader (bytes : ByteArray) : Except NinepCodecError (UInt32 × UInt8 × UInt16) :=
  if bytes.size < HEADER_LEN then
    .error (.truncated HEADER_LEN bytes.size)
  else
    let sz := readU32LE bytes 0
    if sz.toNat != bytes.size then
      .error (.sizeMismatch sz bytes.size)
    else
      .ok (sz, byteAt bytes 4, readU16LE bytes 5)

/-- Decoded 9P2000.L T-message body matching `ninep/codec.rs::TMessage`. -/
inductive TMessage where
  | version (msize : UInt32) (version : String)
  | attach (fid : UInt32)
  | walk (fid newfid : UInt32) (wnames : List String)
  | lopen (fid flags : UInt32)
  | read (fid : UInt32) (offset : UInt64) (count : UInt32)
  | readdir (fid : UInt32) (offset : UInt64) (count : UInt32)
  | getattr (fid : UInt32) (requestMask : UInt64)
  | readlink (fid : UInt32)
  | statfs (fid : UInt32)
  | clunk (fid : UInt32)
  | flush (oldtag : UInt16)
  | xattrwalk (fid newfid : UInt32)
  | fsync (fid : UInt32)
  | mutating (msgType : UInt8)
  | unknown (msgType : UInt8)
  deriving BEq, DecidableEq, Repr

/-- Decoded 9P2000.L request message (`tag` + `body`). -/
structure Message where
  tag : UInt16
  body : TMessage
  deriving BEq, DecidableEq, Repr

private def readCursorU16 (bs : ByteArray) (pos : Nat) : Except NinepCodecError (UInt16 × Nat) :=
  if pos + 2 > bs.size then
    .error (.truncated 2 (bs.size - pos))
  else
    .ok (readU16LE bs pos, pos + 2)

private def readCursorU32 (bs : ByteArray) (pos : Nat) : Except NinepCodecError (UInt32 × Nat) :=
  if pos + 4 > bs.size then
    .error (.truncated 4 (bs.size - pos))
  else
    .ok (readU32LE bs pos, pos + 4)

private def readCursorU64 (bs : ByteArray) (pos : Nat) : Except NinepCodecError (UInt64 × Nat) :=
  if pos + 8 > bs.size then
    .error (.truncated 8 (bs.size - pos))
  else
    .ok (readU64LE bs pos, pos + 8)

private def readCursorString (bs : ByteArray) (pos : Nat) : Except NinepCodecError (String × Nat) := do
  let (len16, pos1) ← readCursorU16 bs pos
  let len := len16.toNat
  if pos1 + len > bs.size then
    throw (.badString len (bs.size - pos1))
  let raw := bs.extract pos1 (pos1 + len)
  match String.fromUTF8? raw with
  | some s => .ok (s, pos1 + len)
  | none => .error (.badString len raw.size)

private def readWalkNames (bs : ByteArray) (pos : Nat) :
    Nat → List String → Except NinepCodecError (List String × Nat)
  | 0, acc => .ok (acc.reverse, pos)
  | k + 1, acc => do
    let (name, pos1) ← readCursorString bs pos
    readWalkNames bs pos1 k (name :: acc)

private def isMutatingType (t : UInt8) : Bool :=
  t == TLCREATE || t == TWRITE || t == TMKDIR || t == TUNLINKAT || t == TRENAMEAT ||
  t == TRENAME || t == TSETATTR || t == TSYMLINK || t == TLINK || t == TMKNOD ||
  t == TREMOVE || t == TXATTRCREATE || t == TLOCK || t == TGETLOCK

/-- Decodes a complete 9P2000.L request frame from arbitrary bytes, fully bounds-checked.
Matches `ninep/codec.rs::Message::decode`. -/
def Message.decode (bytes : ByteArray) : Except NinepCodecError Message := do
  let (_, msgType, tag) ← decodeHeader bytes
  let pos := HEADER_LEN
  let body ←
    if msgType == TVERSION then do
      let (msize, p1) ← readCursorU32 bytes pos
      let (version, _) ← readCursorString bytes p1
      .ok (.version msize version)
    else if msgType == TATTACH then do
      let (fid, p1) ← readCursorU32 bytes pos
      let (_, p2) ← readCursorU32 bytes p1
      let (_, p3) ← readCursorString bytes p2
      let (_, _) ← readCursorString bytes p3
      .ok (.attach fid)
    else if msgType == TWALK then do
      let (fid, p1) ← readCursorU32 bytes pos
      let (newfid, p2) ← readCursorU32 bytes p1
      let (nwname, p3) ← readCursorU16 bytes p2
      if nwname.toNat > MAX_WALK_NAMES then
        throw (.tooManyNames nwname)
      let (wnames, _) ← readWalkNames bytes p3 nwname.toNat []
      .ok (.walk fid newfid wnames)
    else if msgType == TLOPEN then do
      let (fid, p1) ← readCursorU32 bytes pos
      let (flags, _) ← readCursorU32 bytes p1
      .ok (.lopen fid flags)
    else if msgType == TREAD then do
      let (fid, p1) ← readCursorU32 bytes pos
      let (offset, p2) ← readCursorU64 bytes p1
      let (count, _) ← readCursorU32 bytes p2
      .ok (.read fid offset count)
    else if msgType == TREADDIR then do
      let (fid, p1) ← readCursorU32 bytes pos
      let (offset, p2) ← readCursorU64 bytes p1
      let (count, _) ← readCursorU32 bytes p2
      .ok (.readdir fid offset count)
    else if msgType == TGETATTR then do
      let (fid, p1) ← readCursorU32 bytes pos
      let (mask, _) ← readCursorU64 bytes p1
      .ok (.getattr fid mask)
    else if msgType == TREADLINK then do
      let (fid, _) ← readCursorU32 bytes pos
      .ok (.readlink fid)
    else if msgType == TSTATFS then do
      let (fid, _) ← readCursorU32 bytes pos
      .ok (.statfs fid)
    else if msgType == TCLUNK then do
      let (fid, _) ← readCursorU32 bytes pos
      .ok (.clunk fid)
    else if msgType == TFLUSH then do
      let (oldtag, _) ← readCursorU16 bytes pos
      .ok (.flush oldtag)
    else if msgType == TXATTRWALK then do
      let (fid, p1) ← readCursorU32 bytes pos
      let (newfid, p2) ← readCursorU32 bytes p1
      let (_, _) ← readCursorString bytes p2
      .ok (.xattrwalk fid newfid)
    else if msgType == TFSYNC then do
      let (fid, _) ← readCursorU32 bytes pos
      .ok (.fsync fid)
    else if isMutatingType msgType then
      .ok (.mutating msgType)
    else
      .ok (.unknown msgType)
  .ok { tag, body }

-- Request encoders (exact 9P2000.L wire bytes).
def encodeTversion (tag : UInt16) (msize : UInt32) (version : String) : ByteArray :=
  finishFrame TVERSION tag (u32LE msize ++ encodeNinepString version)

def encodeTattach (tag : UInt16) (fid afid : UInt32) (uname aname : String) (nUname : UInt32 := 0) :
    ByteArray :=
  finishFrame TATTACH tag
    (u32LE fid ++ u32LE afid ++ encodeNinepString uname ++ encodeNinepString aname ++ u32LE nUname)

def encodeTwalk (tag : UInt16) (fid newfid : UInt32) (wnames : List String) : ByteArray :=
  let namesEnc := wnames.foldl (fun acc w => acc ++ encodeNinepString w) ByteArray.empty
  finishFrame TWALK tag (u32LE fid ++ u32LE newfid ++ u16LE (UInt16.ofNat wnames.length) ++ namesEnc)

def encodeTlopen (tag : UInt16) (fid flags : UInt32) : ByteArray :=
  finishFrame TLOPEN tag (u32LE fid ++ u32LE flags)

def encodeTread (tag : UInt16) (fid : UInt32) (offset : UInt64) (count : UInt32) : ByteArray :=
  finishFrame TREAD tag (u32LE fid ++ u64LE offset ++ u32LE count)

def encodeTreaddir (tag : UInt16) (fid : UInt32) (offset : UInt64) (count : UInt32) : ByteArray :=
  finishFrame TREADDIR tag (u32LE fid ++ u64LE offset ++ u32LE count)

def encodeTgetattr (tag : UInt16) (fid : UInt32) (requestMask : UInt64) : ByteArray :=
  finishFrame TGETATTR tag (u32LE fid ++ u64LE requestMask)

def encodeTreadlink (tag : UInt16) (fid : UInt32) : ByteArray :=
  finishFrame TREADLINK tag (u32LE fid)

def encodeTstatfs (tag : UInt16) (fid : UInt32) : ByteArray :=
  finishFrame TSTATFS tag (u32LE fid)

def encodeTwrite (tag : UInt16) (fid : UInt32) (offset : UInt64) (data : ByteArray) : ByteArray :=
  finishFrame TWRITE tag (u32LE fid ++ u64LE offset ++ u32LE (UInt32.ofNat data.size) ++ data)

def encodeTclunk (tag : UInt16) (fid : UInt32) : ByteArray :=
  finishFrame TCLUNK tag (u32LE fid)

def encodeTflush (tag oldtag : UInt16) : ByteArray :=
  finishFrame TFLUSH tag (u16LE oldtag)

def encodeTfsync (tag : UInt16) (fid : UInt32) : ByteArray :=
  finishFrame TFSYNC tag (u32LE fid)

-- Reply encoders (exact 9P2000.L wire bytes matching `ninep/codec.rs`).
def encodeRversion (tag : UInt16) (msize : UInt32) (version : String) : ByteArray :=
  finishFrame RVERSION tag (u32LE msize ++ encodeNinepString version)

def encodeRattach (tag : UInt16) (qid : Qid) : ByteArray :=
  finishFrame RATTACH tag qid.encode

def encodeRwalk (tag : UInt16) (qids : List Qid) : ByteArray :=
  let body := qids.foldl (fun acc q => acc ++ q.encode) (u16LE (UInt16.ofNat qids.length))
  finishFrame RWALK tag body

def encodeRlopen (tag : UInt16) (qid : Qid) (iounit : UInt32) : ByteArray :=
  finishFrame RLOPEN tag (qid.encode ++ u32LE iounit)

def encodeRread (tag : UInt16) (data : ByteArray) : ByteArray :=
  finishFrame RREAD tag (u32LE (UInt32.ofNat data.size) ++ data)

def encodeRreaddir (tag : UInt16) (data : ByteArray) : ByteArray :=
  finishFrame RREADDIR tag (u32LE (UInt32.ofNat data.size) ++ data)

def encodeRwrite (tag : UInt16) (count : UInt32) : ByteArray :=
  finishFrame RWRITE tag (u32LE count)

def encodeRreadlink (tag : UInt16) (target : String) : ByteArray :=
  finishFrame RREADLINK tag (encodeNinepString target)

def encodeRclunk (tag : UInt16) : ByteArray :=
  finishFrame RCLUNK tag ByteArray.empty

def encodeRflush (tag : UInt16) : ByteArray :=
  finishFrame RFLUSH tag ByteArray.empty

def encodeRfsync (tag : UInt16) : ByteArray :=
  finishFrame RFSYNC tag ByteArray.empty

def encodeRxattrwalk (tag : UInt16) (size : UInt64) : ByteArray :=
  finishFrame RXATTRWALK tag (u64LE size)

def encodeRlerror (tag : UInt16) (ecode : UInt32) : ByteArray :=
  finishFrame RLERROR tag (u32LE ecode)

/-- Packs one `Rreaddir` entry (`qid[13] offset[8] type[1] name[s]`). -/
def encodeDirent (qid : Qid) (offset : UInt64) (dtype : UInt8) (name : String) : ByteArray :=
  qid.encode ++ u64LE offset ++ ByteArray.mk #[dtype] ++ encodeNinepString name

/-- Fixed attributes carried in an `Rgetattr` reply (`160` bytes total). -/
structure GetattrReply where
  valid : UInt64
  qid : Qid
  mode : UInt32
  uid : UInt32 := 0
  gid : UInt32 := 0
  nlink : UInt64 := 1
  rdev : UInt64 := 0
  size : UInt64
  blksize : UInt64 := BLOCK_SIZE
  blocks : UInt64
  deriving BEq, DecidableEq, Repr

def GetattrReply.encode (r : GetattrReply) (tag : UInt16) : ByteArray :=
  let zeros80 := ByteArray.mk (Array.replicate 80 (0 : UInt8))
  let body :=
    u64LE r.valid ++ r.qid.encode ++ u32LE r.mode ++ u32LE r.uid ++ u32LE r.gid
      ++ u64LE r.nlink ++ u64LE r.rdev ++ u64LE r.size ++ u64LE r.blksize
      ++ u64LE r.blocks ++ zeros80
  finishFrame RGETATTR tag body

/-- Fixed synthetic `Rstatfs` reply. -/
structure StatfsReply where
  fsType : UInt32 := STATFS_MAGIC
  bsize : UInt32 := UInt32.ofNat BLOCK_SIZE.toNat
  blocks : UInt64 := 0
  bfree : UInt64 := 0
  bavail : UInt64 := 0
  files : UInt64 := 0
  ffree : UInt64 := 0
  fsid : UInt64 := 0
  namelen : UInt32 := STATFS_NAMELEN
  deriving BEq, DecidableEq, Repr

def StatfsReply.encode (r : StatfsReply) (tag : UInt16) : ByteArray :=
  let body :=
    u32LE r.fsType ++ u32LE r.bsize ++ u64LE r.blocks ++ u64LE r.bfree
      ++ u64LE r.bavail ++ u64LE r.files ++ u64LE r.ffree ++ u64LE r.fsid
      ++ u32LE r.namelen
  finishFrame RSTATFS tag body

/-! ## `FsTree` and path-hashed QIDs -/

/-- Validates one stored path component (non-empty, not `.` / `..`, no `/` or NUL). -/
def validateComponent (name : String) : Bool :=
  !name.isEmpty && name != "." && name != ".." &&
    !name.toList.any (fun c => c == '/' || c == '\x00')

/-- Stable QID `path` hash: low 64 bits LE of BLAKE3 over
`u64le(path.length) || concat(u64le(c.utf8ByteSize) || c.toUTF8)`.
Matches `ninep/tree.rs::qid_path` byte-for-byte. -/
def qidPath (path : List String) : UInt64 :=
  let preimage := path.foldl
    (fun acc comp =>
      let raw := comp.toUTF8
      acc ++ u64LE (UInt64.ofNat raw.size) ++ raw)
    (u64LE (UInt64.ofNat path.length))
  lowU64 (Crucible.Crypto.Blake3.hash preimage)

/-- Immutable node in the read-only 9P filesystem tree. -/
inductive FsNode where
  /-- Directory with children kept in ascending lexicographic name order. -/
  | directory (children : List (String × FsNode))
  /-- Regular file holding raw bytes. -/
  | file (content : ByteArray)
  /-- Symbolic link holding target string. -/
  | symlink (target : String)
  deriving BEq

namespace FsNode

def qidType : FsNode → QidType
  | .directory _ => .dir
  | .file _ => .file
  | .symlink _ => .symlink

def size : FsNode → UInt64
  | .directory _ => BLOCK_SIZE
  | .file content => UInt64.ofNat content.size
  | .symlink target => UInt64.ofNat target.toUTF8.size

def mode : FsNode → UInt32
  | .directory _ => S_IFDIR ||| FIXED_PERMS
  | .file _ => S_IFREG ||| FIXED_PERMS
  | .symlink _ => S_IFLNK ||| FIXED_PERMS

def direntType : FsNode → UInt8
  | .directory _ => 4
  | .file _ => 8
  | .symlink _ => 10

private def insertSorted (name : String) (child : FsNode) :
    List (String × FsNode) → List (String × FsNode)
  | [] => [(name, child)]
  | (k, v) :: rest =>
    if name < k then (name, child) :: (k, v) :: rest
    else if name == k then (name, child) :: rest
    else (k, v) :: insertSorted name child rest

/-- Builds a directory node with children canonically sorted by name. -/
def mkDirectory (entries : List (String × FsNode)) : FsNode :=
  .directory (entries.foldl (fun acc (k, v) => insertSorted k v acc) [])

end FsNode

structure DirEntry where
  name : String
  qid : Qid
  dtype : UInt8
  deriving BEq, DecidableEq, Repr

/-- Read-only content-addressed 9P filesystem tree (`FsTree`). -/
structure FsTree where
  root : FsNode
  deriving BEq

namespace FsTree

def empty : FsTree := { root := .directory [] }

/-- Resolves a component path from root. -/
def resolve (tree : FsTree) (path : List String) : Option FsNode :=
  let rec go (node : FsNode) : List String → Option FsNode
    | [] => some node
    | comp :: rest =>
      match node with
      | .directory children =>
        match children.find? (fun p => p.1 == comp) with
        | some (_, child) => go child rest
        | none => none
      | _ => none
  go tree.root path

def qid (tree : FsTree) (path : List String) : Option Qid :=
  (tree.resolve path).map fun n => Qid.new n.qidType (qidPath path)

def children (tree : FsTree) (path : List String) : Option (List DirEntry) :=
  match tree.resolve path with
  | some (.directory kids) =>
    some <| kids.map fun (name, child) =>
      { name
        qid := Qid.new child.qidType (qidPath (path ++ [name]))
        dtype := child.direntType }
  | _ => none

def getattr (tree : FsTree) (path : List String) (requestMask : UInt64) : Option GetattrReply :=
  (tree.resolve path).map fun node =>
    let sz := node.size
    let blocks := (sz + STAT_BLOCK_UNIT - 1) / STAT_BLOCK_UNIT
    { valid := requestMask
      qid := Qid.new node.qidType (qidPath path)
      mode := node.mode
      size := sz
      blocks }

def statfs (_tree : FsTree) : StatfsReply := {}

mutual
private def writeCanonicalNode : FsNode → ByteArray
  | .directory kids =>
    ByteArray.mk #[0] ++ u64LE (UInt64.ofNat kids.length) ++ writeCanonicalChildren kids
  | .file content =>
    ByteArray.mk #[1] ++ u64LE (UInt64.ofNat content.size) ++ content
  | .symlink target =>
    let raw := target.toUTF8
    ByteArray.mk #[2] ++ u64LE (UInt64.ofNat raw.size) ++ raw

private def writeCanonicalChildren : List (String × FsNode) → ByteArray
  | [] => ByteArray.empty
  | (name, child) :: rest =>
    let raw := name.toUTF8
    u64LE (UInt64.ofNat raw.size) ++ raw ++ writeCanonicalNode child ++ writeCanonicalChildren rest
end

/-- Canonical artifact encoding (`"crucible.device.ninep.fs-tree.v1\0"`). -/
def canonicalBytes (tree : FsTree) : ByteArray :=
  "crucible.device.ninep.fs-tree.v1".toUTF8 ++ ByteArray.mk #[0] ++ writeCanonicalNode tree.root

/-- BLAKE3 content hash of `tree.canonicalBytes`. -/
def contentHash (tree : FsTree) : Blake3Digest :=
  Crucible.Crypto.Blake3.hash tree.canonicalBytes

end FsTree

/-! ## `NinepServer` and fid table -/

/-- Open state of one 9P fid. -/
inductive FidState where
  | clunked
  | open
  deriving BEq, DecidableEq, Repr

/-- Live fid binding mapping a fid to its canonical component path and open state. -/
structure FidEntry where
  path : List String
  state : FidState
  deriving BEq, DecidableEq, Repr

/-- Deterministic 9P2000.L protocol engine over a read-only `FsTree`.
Matches `ninep/server.rs::NinepServer`. -/
structure NinepServer where
  tree : FsTree
  msize : UInt32 := MAX_MSIZE
  negotiated : Bool := false
  fids : Std.TreeMap UInt32 FidEntry := {}

namespace NinepServer

def new (tree : FsTree) : NinepServer := { tree }

def maxPayload (srv : NinepServer) : Nat :=
  srv.msize.toNat - (HEADER_LEN + 4)

private def sliceAt (content : ByteArray) (offset : UInt64) (count : UInt32) (budget : Nat) :
    ByteArray :=
  let start := offset.toNat
  if start > content.size then
    ByteArray.empty
  else
    let want := min count.toNat budget
    let endIdx := min (start + want) content.size
    content.extract start endIdx

private def handleVersion (srv : NinepServer) (tag : UInt16) (clientMsize : UInt32)
    (clientVersion : String) : ByteArray × NinepServer :=
  let negotiated := clampMsize clientMsize
  if clientVersion == PROTOCOL_VERSION then
    (encodeRversion tag negotiated PROTOCOL_VERSION,
     { srv with msize := negotiated, fids := {}, negotiated := true })
  else
    (encodeRversion tag negotiated "unknown",
     { srv with negotiated := false })

private def handleAttach (srv : NinepServer) (tag : UInt16) (fid : UInt32) :
    ByteArray × NinepServer :=
  let qid := Qid.new srv.tree.root.qidType (qidPath [])
  let nextFids := srv.fids.insert fid { path := [], state := .clunked }
  (encodeRattach tag qid, { srv with fids := nextFids })

private def handleWalk (srv : NinepServer) (tag : UInt16) (fid newfid : UInt32)
    (wnames : List String) : ByteArray × NinepServer :=
  match srv.fids.get? fid with
  | none => (encodeRlerror tag ERRNO_EBADF, srv)
  | some entry =>
    let rec walkStep (path : List String) (qids : List Qid) : List String → ByteArray × NinepServer
      | [] =>
        let nextFids := srv.fids.insert newfid { path, state := .clunked }
        (encodeRwalk tag qids.reverse, { srv with fids := nextFids })
      | name :: rest =>
        if name == ".." then
          let nextPath := path.dropLast
          match srv.tree.qid nextPath with
          | some q => walkStep nextPath (q :: qids) rest
          | none =>
            if qids.isEmpty then (encodeRlerror tag ERRNO_ENOENT, srv)
            else (encodeRwalk tag qids.reverse, srv)
        else if name == "." then
          match srv.tree.qid path with
          | some q => walkStep path (q :: qids) rest
          | none =>
            if qids.isEmpty then (encodeRlerror tag ERRNO_ENOENT, srv)
            else (encodeRwalk tag qids.reverse, srv)
        else if !validateComponent name then
          (encodeRlerror tag ERRNO_EINVAL, srv)
        else
          let nextPath := path ++ [name]
          match srv.tree.qid nextPath with
          | some q => walkStep nextPath (q :: qids) rest
          | none =>
            if qids.isEmpty then (encodeRlerror tag ERRNO_ENOENT, srv)
            else (encodeRwalk tag qids.reverse, srv)
    walkStep entry.path [] wnames

private def handleLopen (srv : NinepServer) (tag : UInt16) (fid : UInt32) :
    ByteArray × NinepServer :=
  match srv.fids.get? fid with
  | none => (encodeRlerror tag ERRNO_EBADF, srv)
  | some entry =>
    match srv.tree.qid entry.path with
    | none => (encodeRlerror tag ERRNO_ENOENT, srv)
    | some qid =>
      let nextFids := srv.fids.insert fid { entry with state := .open }
      (encodeRlopen tag qid 0, { srv with fids := nextFids })

private def handleRead (srv : NinepServer) (tag : UInt16) (fid : UInt32)
    (offset : UInt64) (count : UInt32) : ByteArray × NinepServer :=
  match srv.fids.get? fid with
  | none => (encodeRlerror tag ERRNO_EBADF, srv)
  | some entry =>
    match srv.tree.resolve entry.path with
    | none => (encodeRlerror tag ERRNO_ENOENT, srv)
    | some (.file content) =>
      (encodeRread tag (sliceAt content offset count srv.maxPayload), srv)
    | some (.directory _) => (encodeRlerror tag ERRNO_EISDIR, srv)
    | some (.symlink _) => (encodeRlerror tag ERRNO_EINVAL, srv)

private def handleReaddir (srv : NinepServer) (tag : UInt16) (fid : UInt32)
    (offset : UInt64) (count : UInt32) : ByteArray × NinepServer :=
  match srv.fids.get? fid with
  | none => (encodeRlerror tag ERRNO_EBADF, srv)
  | some entry =>
    match srv.tree.children entry.path with
    | none => (encodeRlerror tag ERRNO_ENOTDIR, srv)
    | some kids =>
      let selfQid := (srv.tree.qid entry.path).getD (Qid.new .dir (qidPath entry.path))
      let parentPath := entry.path.dropLast
      let parentQid := (srv.tree.qid parentPath).getD selfQid
      let rec numberKids (i : Nat) : List DirEntry → List (UInt64 × Qid × UInt8 × String)
        | [] => []
        | k :: rest => (UInt64.ofNat (i + 3), k.qid, k.dtype, k.name) :: numberKids (i + 1) rest
      let entries : List (UInt64 × Qid × UInt8 × String) :=
        (1, selfQid, 4, ".") :: (2, parentQid, 4, "..") :: numberKids 0 kids
      let budget := min count.toNat srv.maxPayload
      let rec pack (data : ByteArray) : List (UInt64 × Qid × UInt8 × String) → ByteArray
        | [] => encodeRreaddir tag data
        | (cookie, qid, dtype, name) :: rest =>
          if cookie <= offset then
            pack data rest
          else
            let probe := encodeDirent qid cookie dtype name
            if data.size + probe.size > budget then
              if data.isEmpty then encodeRlerror tag ERRNO_EMSGSIZE
              else encodeRreaddir tag data
            else
              pack (data ++ probe) rest
      (pack ByteArray.empty entries, srv)

private def handleGetattr (srv : NinepServer) (tag : UInt16) (fid : UInt32)
    (requestMask : UInt64) : ByteArray × NinepServer :=
  match srv.fids.get? fid with
  | none => (encodeRlerror tag ERRNO_EBADF, srv)
  | some entry =>
    match srv.tree.getattr entry.path requestMask with
    | none => (encodeRlerror tag ERRNO_ENOENT, srv)
    | some rep => (rep.encode tag, srv)

private def handleReadlink (srv : NinepServer) (tag : UInt16) (fid : UInt32) :
    ByteArray × NinepServer :=
  match srv.fids.get? fid with
  | none => (encodeRlerror tag ERRNO_EBADF, srv)
  | some entry =>
    match srv.tree.resolve entry.path with
    | none => (encodeRlerror tag ERRNO_ENOENT, srv)
    | some (.symlink target) => (encodeRreadlink tag target, srv)
    | some _ => (encodeRlerror tag ERRNO_EINVAL, srv)

private def handleStatfs (srv : NinepServer) (tag : UInt16) (fid : UInt32) :
    ByteArray × NinepServer :=
  if srv.fids.contains fid then
    (srv.tree.statfs.encode tag, srv)
  else
    (encodeRlerror tag ERRNO_EBADF, srv)

private def handleClunk (srv : NinepServer) (tag : UInt16) (fid : UInt32) :
    ByteArray × NinepServer :=
  if srv.fids.contains fid then
    (encodeRclunk tag, { srv with fids := srv.fids.erase fid })
  else
    (encodeRlerror tag ERRNO_EBADF, srv)

private def handleXattrwalk (srv : NinepServer) (tag : UInt16) (fid newfid : UInt32) :
    ByteArray × NinepServer :=
  match srv.fids.get? fid with
  | none => (encodeRlerror tag ERRNO_EBADF, srv)
  | some entry =>
    let nextFids := srv.fids.insert newfid { path := entry.path, state := .open }
    (encodeRxattrwalk tag 0, { srv with fids := nextFids })

private def handleFsync (srv : NinepServer) (tag : UInt16) (fid : UInt32) :
    ByteArray × NinepServer :=
  if srv.fids.contains fid then
    (encodeRfsync tag, srv)
  else
    (encodeRlerror tag ERRNO_EBADF, srv)

/-- Dispatches one raw 9P2000.L request frame, enforcing inbound & outbound `msize`.
Matches `ninep/server.rs::NinepServer::handle` byte-for-byte. -/
def handle (srv : NinepServer) (requestBytes : ByteArray) : ByteArray × NinepServer :=
  if requestBytes.size > srv.msize.toNat then
    (encodeRlerror NOTAG ERRNO_EMSGSIZE, srv)
  else
    match Message.decode requestBytes with
    | .error _ =>
      let tag := if requestBytes.size >= 7 then readU16LE requestBytes 5 else NOTAG
      (encodeRlerror tag ERRNO_EINVAL, srv)
    | .ok msg =>
      let tag := msg.tag
      let (reply, nextSrv) :=
        match msg.body with
        | .version msize version => srv.handleVersion tag msize version
        | .attach fid => srv.handleAttach tag fid
        | .walk fid newfid wnames => srv.handleWalk tag fid newfid wnames
        | .lopen fid _ => srv.handleLopen tag fid
        | .read fid offset count => srv.handleRead tag fid offset count
        | .readdir fid offset count => srv.handleReaddir tag fid offset count
        | .getattr fid mask => srv.handleGetattr tag fid mask
        | .readlink fid => srv.handleReadlink tag fid
        | .statfs fid => srv.handleStatfs tag fid
        | .clunk fid => srv.handleClunk tag fid
        | .flush _ => (encodeRflush tag, srv)
        | .xattrwalk fid newfid => srv.handleXattrwalk tag fid newfid
        | .fsync fid => srv.handleFsync tag fid
        | .mutating _ => (encodeRlerror tag ERRNO_EROFS, srv)
        | .unknown _ => (encodeRlerror tag ERRNO_ENOSYS, srv)
      if reply.size > nextSrv.msize.toNat then
        (encodeRlerror tag ERRNO_EMSGSIZE, nextSrv)
      else
        (reply, nextSrv)

end NinepServer

/-! ## `NinepVisibilityState`, compaction, and `ResolvedNinepRequestDirective` -/

/-- One immutable concrete object version (`NinepObjectVersion`). -/
structure NinepObjectVersion where
  path : String
  version : UInt32
  mode : UInt32
  data : ByteArray
  deleted : Bool
  deriving BEq, DecidableEq

namespace NinepObjectVersion

/-- Splits an absolute canonical path into components (`"/"` -> `[]`). -/
def components (obj : NinepObjectVersion) : List String :=
  if obj.path == "/" then
    []
  else
    let trimmed := if obj.path.startsWith "/" then (obj.path.drop 1).toString else obj.path
    trimmed.splitOn "/"

/-- Computes the QID of an object version (`object_qid`). -/
def objectQid (obj : NinepObjectVersion) : Qid :=
  let kind :=
    let k := obj.mode &&& S_IFMT
    if k == S_IFDIR then QidType.dir
    else if k == S_IFLNK then QidType.symlink
    else QidType.file
  { kind, version := obj.version, path := qidPath obj.components }

/-- Validates canonical absolute path, kind bits, and content invariants. -/
def validate (obj : NinepObjectVersion) : Except NinepError Unit :=
  if !obj.path.startsWith "/" ||
     (obj.path.splitOn "//").length > 1 ||
     (obj.path.splitOn "/").any (fun c => c == "." || c == "..") then
    .error (.invalidDirective "9p object path is not absolute and canonical")
  else if obj.deleted then
    if obj.mode != 0 || !obj.data.isEmpty then
      .error (.invalidDirective "9p deleted object must have zero mode and empty data")
    else
      .ok ()
  else
    let k := obj.mode &&& S_IFMT
    if k != S_IFDIR && k != S_IFREG && k != S_IFLNK then
      .error (.invalidDirective "9p object mode has an unsupported file kind")
    else if k == S_IFDIR && !obj.data.isEmpty then
      .error (.invalidDirective "9p directory object carries data bytes")
    else if k == S_IFLNK && (String.fromUTF8? obj.data).isNone then
      .error (.invalidDirective "9p symlink target is not UTF-8")
    else
      .ok ()

end NinepObjectVersion

/-- Visibility scope for a committed update. -/
inductive NinepVisibilityScope where
  | global
  | perSession
  | writerImmediate
  deriving BEq, DecidableEq, Repr

/-- Namespace/data visibility policy. -/
structure NinepVisibilityPolicy where
  scope : NinepVisibilityScope := .global
  atomicMetadataAndData : Bool := true
  retainDeletedObjects : Bool := true
  deriving BEq, DecidableEq, Repr

/-- Release condition for one committed update. -/
inductive NinepVisibilityRelease where
  | atNanos (nanos : UInt64)
  | atTicks (ticks : UInt64)
  | onEvent (eventId : ByteArray)
  deriving BEq, DecidableEq

/-- One committed object update retained in `NinepVisibilityState`. -/
structure NinepVisibilityUpdate where
  updateId : ByteArray
  sequence : UInt64
  object : NinepObjectVersion
  policy : NinepVisibilityPolicy
  release : NinepVisibilityRelease
  writerSession : UInt64
  dataLagNanos : UInt64
  deriving BEq, DecidableEq

/-- BLAKE3 digest of one visibility update matching `visibility_update_digest`. -/
def visibilityUpdateDigest (u : NinepVisibilityUpdate) : Blake3Digest :=
  let pathBytes := u.object.path.toUTF8
  let scopeByte : UInt8 :=
    match u.policy.scope with
    | .global => 0
    | .perSession => 1
    | .writerImmediate => 2
  let relEnc : ByteArray :=
    match u.release with
    | .atNanos v => ByteArray.mk #[0] ++ u64BE v
    | .atTicks v => ByteArray.mk #[1] ++ u64BE v
    | .onEvent id => ByteArray.mk #[2] ++ id
  let preimage :=
    "crucible.ninep.visibility-update.v1".toUTF8
      ++ ByteArray.mk #[0]
      ++ u.updateId
      ++ u64BE u.sequence
      ++ u64BE (UInt64.ofNat pathBytes.size)
      ++ pathBytes
      ++ u64BE (UInt64.ofNat u.object.data.size)
      ++ u.object.data
      ++ ByteArray.mk #[if u.object.deleted then 1 else 0]
      ++ u32BE u.object.mode
      ++ u32BE u.object.version
      ++ ByteArray.mk #[
           scopeByte,
           if u.policy.atomicMetadataAndData then 1 else 0,
           if u.policy.retainDeletedObjects then 1 else 0
         ]
      ++ relEnc
      ++ u64BE u.writerSession
      ++ u64BE u.dataLagNanos
  Crucible.Crypto.Blake3.hash preimage

/-- Folded per-path residue for committed updates strictly below `compactionFloor`. -/
structure CompactedPathResidue where
  latest : NinepObjectVersion
  latestLiveData : ByteArray
  deriving BEq, DecidableEq

/-- Layered visibility lookup result for one canonical path. -/
inductive NinepVisibilityLookup where
  | base
  | deleted
  | object (obj : NinepObjectVersion)
  deriving BEq, DecidableEq

/-- Concrete committed-versus-visible 9P object state.
Matches `ninep/fault/visibility.rs::NinepVisibilityState`. -/
structure NinepVisibilityState where
  nextSequence : UInt64 := 0
  sessionMetadataFrontiers : Std.TreeMap UInt64 UInt64 := {}
  sessionDataFrontiers : Std.TreeMap UInt64 UInt64 := {}
  updates : Std.TreeMap UInt64 NinepVisibilityUpdate := {}
  identities : List (ByteArray × UInt64) := []
  compactionFloor : UInt64 := 0
  compactedResidue : Std.TreeMap String CompactedPathResidue := {}
  compactedIdentities : Std.TreeMap UInt64 Blake3Digest := {}

namespace NinepVisibilityState

def empty : NinepVisibilityState := {}

private def lookupIdentity (ids : List (ByteArray × UInt64)) (id : ByteArray) : Option UInt64 :=
  (ids.find? fun p => p.1 == id).map (·.2)

/-- Minimum data frontier across all retained sessions, if any session is retained. -/
def minDataFrontier (st : NinepVisibilityState) : Option UInt64 :=
  st.sessionDataFrontiers.toList.foldl
    (fun acc (_, f) =>
      match acc with
      | none => some f
      | some m => some (min m f))
    none

/-- Whether an update at `seq = compactionFloor` is eligible for folding into residue. -/
def isCompactable (u : NinepVisibilityUpdate) : Bool :=
  let writerImm := u.policy.scope == .writerImmediate
  let laggedEv :=
    match u.release with
    | .onEvent _ => u.dataLagNanos > 0
    | _ => false
  !writerImm && !laggedEv

/-- Folds the single update at `st.compactionFloor` into `compactedResidue` and
advances `compactionFloor` by 1. -/
def compactStep (st : NinepVisibilityState) (u : NinepVisibilityUpdate) : NinepVisibilityState :=
  let seq := st.compactionFloor
  let prevLiveData :=
    match st.compactedResidue.get? u.object.path with
    | some entry => entry.latestLiveData
    | none => ByteArray.empty
  let nextLiveData := if !u.object.deleted then u.object.data else prevLiveData
  let nextResidue : CompactedPathResidue := { latest := u.object, latestLiveData := nextLiveData }
  { st with
    updates := st.updates.erase seq
    compactedIdentities := st.compactedIdentities.insert seq (visibilityUpdateDigest u)
    compactedResidue := st.compactedResidue.insert u.object.path nextResidue
    compactionFloor := seq + 1 }

/-- Folds universally visible updates strictly below every retained session's data
frontier into bounded per-path residue, returning `(compactedCount, nextState)`.
Matches `ninep/fault/visibility.rs::NinepVisibilityState::compact`. -/
def compact (st : NinepVisibilityState) : Nat × NinepVisibilityState :=
  match st.minDataFrontier with
  | none => (0, st)
  | some minDf =>
    if minDf <= st.compactionFloor then
      (0, st)
    else
      let limit := minDf.toNat - st.compactionFloor.toNat
      let rec go (cur : NinepVisibilityState) (count : Nat) : Nat → Nat × NinepVisibilityState
        | 0 => (count, cur)
        | fuel + 1 =>
          if cur.compactionFloor < minDf then
            match cur.updates.get? cur.compactionFloor with
            | none => (count, cur)
            | some u =>
              if isCompactable u then
                go (cur.compactStep u) (count + 1) fuel
              else
                (count, cur)
          else
            (count, cur)
      go st 0 limit

/-- Retires all retained session frontiers other than `activeSession`. -/
def retireSessionsExcept (st : NinepVisibilityState) (activeSession : UInt64) :
    NinepVisibilityState :=
  let nextMeta :=
    match st.sessionMetadataFrontiers.get? activeSession with
    | some v => ({} : Std.TreeMap UInt64 UInt64).insert activeSession v
    | none => {}
  let nextData :=
    match st.sessionDataFrontiers.get? activeSession with
    | some v => ({} : Std.TreeMap UInt64 UInt64).insert activeSession v
    | none => {}
  { st with sessionMetadataFrontiers := nextMeta, sessionDataFrontiers := nextData }

/-- Commits one authenticated update idempotently (`NinepVisibilityState::commit`). -/
def commit
    (st : NinepVisibilityState)
    (updateId : ByteArray)
    (object : NinepObjectVersion)
    (policy : NinepVisibilityPolicy)
    (release : NinepVisibilityRelease)
    (writerSession : UInt64)
    (dataLagNanos : UInt64) : Except NinepError (UInt64 × NinepVisibilityState) := do
  object.validate
  if policy.atomicMetadataAndData != (dataLagNanos == 0) then
    throw (.invalidDirective "9p metadata/data atomicity disagrees with data lag")
  match lookupIdentity st.identities updateId with
  | some seq =>
    match st.updates.get? seq with
    | some existing =>
      if existing.object == object && existing.policy == policy &&
         existing.release == release && existing.writerSession == writerSession &&
         existing.dataLagNanos == dataLagNanos then
        .ok (seq, st)
      else
        .error (.invalidDirective "9p visibility update identity was reused")
    | none =>
      match st.compactedIdentities.get? seq with
      | some expectedDigest =>
        let cand : NinepVisibilityUpdate := {
          updateId, sequence := seq, object, policy, release, writerSession, dataLagNanos
        }
        if visibilityUpdateDigest cand == expectedDigest then
          .ok (seq, st)
        else
          .error (.invalidDirective "9p visibility update identity was reused")
      | none =>
        .error (.invalidDirective "9p visibility identity index is inconsistent")
  | none =>
    if st.nextSequence.toNat == U64_MAX_NAT then
      throw (.invalidDirective "9p visibility sequence overflow")
    let seq := st.nextSequence
    let upd : NinepVisibilityUpdate := {
      updateId, sequence := seq, object, policy, release, writerSession, dataLagNanos
    }
    let nextMeta :=
      if st.sessionMetadataFrontiers.contains writerSession then
        st.sessionMetadataFrontiers
      else
        st.sessionMetadataFrontiers.insert writerSession 0
    let nextData :=
      if st.sessionDataFrontiers.contains writerSession then
        st.sessionDataFrontiers
      else
        st.sessionDataFrontiers.insert writerSession 0
    .ok (seq, {
      st with
      nextSequence := seq + 1
      identities := (updateId, seq) :: st.identities
      updates := st.updates.insert seq upd
      sessionMetadataFrontiers := nextMeta
      sessionDataFrontiers := nextData
    })

private def releaseCoordinate (rel : NinepVisibilityRelease)
    (observedEvents : List (ByteArray × UInt64)) : Except NinepError (Option UInt64) :=
  match rel with
  | .atNanos nanos =>
    if nanos.toNat * TICKS_PER_NS.toNat > U64_MAX_NAT then
      .error (.invalidDirective "9p visibility deadline overflow")
    else
      .ok (some (nanos * TICKS_PER_NS))
  | .atTicks ticks => .ok (some ticks)
  | .onEvent evId => .ok ((observedEvents.find? fun p => p.1 == evId).map (·.2))

/-- Advances `session`'s metadata and data frontiers at `nowTick`, first compacting
the previously observed universal prefix. Matches `advance_visibility`. -/
def advanceVisibility
    (st : NinepVisibilityState)
    (session nowTick : UInt64)
    (observedEvents : List (ByteArray × UInt64) := []) :
    Except NinepError ((UInt64 × UInt64) × NinepVisibilityState) := do
  let (_, compacted) := st.compact
  let startMeta := max ((compacted.sessionMetadataFrontiers.get? session).getD compacted.compactionFloor)
                       compacted.compactionFloor
  let rec advanceMeta (cur : UInt64) (fuel : Nat) : Except NinepError UInt64 :=
    match fuel with
    | 0 => .ok cur
    | fuel' + 1 =>
      if cur < compacted.nextSequence then
        match compacted.updates.get? cur with
        | none => .error (.invalidDirective "9p visibility frontier references a missing update")
        | some u =>
          if u.policy.scope == .writerImmediate && u.writerSession == session then
            advanceMeta (cur + 1) fuel'
          else do
            let coord? ← releaseCoordinate u.release observedEvents
            match coord? with
            | some coord =>
              if nowTick >= coord then advanceMeta (cur + 1) fuel' else .ok cur
            | none => .ok cur
      else
        .ok cur
  let metaFrontier ← advanceMeta startMeta (compacted.nextSequence.toNat - startMeta.toNat + 1)

  let startData := max ((compacted.sessionDataFrontiers.get? session).getD compacted.compactionFloor)
                       compacted.compactionFloor
  let rec advanceData (cur : UInt64) (fuel : Nat) : Except NinepError UInt64 :=
    match fuel with
    | 0 => .ok cur
    | fuel' + 1 =>
      if cur < compacted.nextSequence then
        match compacted.updates.get? cur with
        | none => .error (.invalidDirective "9p data frontier references a missing update")
        | some u =>
          if u.policy.scope == .writerImmediate && u.writerSession == session then
            advanceData (cur + 1) fuel'
          else do
            let coord? ← releaseCoordinate u.release observedEvents
            match coord? with
            | some coord =>
              let lagNat := u.dataLagNanos.toNat * TICKS_PER_NS.toNat
              if lagNat > U64_MAX_NAT || coord.toNat + lagNat > U64_MAX_NAT then
                throw (.invalidDirective "9p data visibility deadline overflow")
              let deadline := UInt64.ofNat (coord.toNat + lagNat)
              if nowTick >= deadline then advanceData (cur + 1) fuel' else .ok cur
            | none => .ok cur
      else
        .ok cur
  let dataFrontier ← advanceData startData (compacted.nextSequence.toNat - startData.toNat + 1)

  let nextSt : NinepVisibilityState := {
    compacted with
    sessionMetadataFrontiers := compacted.sessionMetadataFrontiers.insert session metaFrontier
    sessionDataFrontiers := compacted.sessionDataFrontiers.insert session dataFrontier
  }
  .ok ((metaFrontier, dataFrontier), nextSt)

/-- Finds the newest update matching `pred` in the half-open interval `[lo, hi)`. -/
def latestInRange
    (updates : Std.TreeMap UInt64 NinepVisibilityUpdate)
    (lo hi : UInt64)
    (pred : NinepVisibilityUpdate → Bool) : Option NinepVisibilityUpdate :=
  let rec go (remaining : Nat) : Option NinepVisibilityUpdate :=
    match remaining with
    | 0 => none
    | k + 1 =>
      let seq := UInt64.ofNat (lo.toNat + k)
      match updates.get? seq with
      | some u => if pred u then some u else go k
      | none => go k
  if hi.toNat <= lo.toNat then none
  else go (hi.toNat - lo.toNat)

/-- Resolves one canonical path against the visibility overlay.
Matches `ninep/fault/visibility.rs::NinepVisibilityState::lookup_object`. -/
def lookupObject (st : NinepVisibilityState) (session : UInt64) (path : String) :
    NinepVisibilityLookup :=
  let metaFrontier := (st.sessionMetadataFrontiers.get? session).getD 0
  let newestCommitted :=
    latestInRange st.updates st.compactionFloor st.nextSequence (fun u => u.object.path == path)
  let hiddenByDelete :=
    match newestCommitted with
    | some u => u.object.deleted && !u.policy.retainDeletedObjects && u.sequence >= metaFrontier
    | none => false
  if hiddenByDelete then
    .deleted
  else
    let liveMeta :=
      (latestInRange st.updates st.compactionFloor (min metaFrontier st.nextSequence)
        (fun u => u.object.path == path)).map (·.object)
    let residueOpt :=
      if metaFrontier >= st.compactionFloor then st.compactedResidue.get? path else none
    match liveMeta.orElse (fun _ => residueOpt.map (·.latest)) with
    | none => .base
    | some metaObj =>
      if metaObj.deleted then
        .deleted
      else
        let dataFrontier := (st.sessionDataFrontiers.get? session).getD 0
        let liveData :=
          (latestInRange st.updates st.compactionFloor (min dataFrontier st.nextSequence)
            (fun u => u.object.path == path && !u.object.deleted)).map (·.object.data)
        let dataBytes :=
          (liveData.orElse (fun _ =>
            if dataFrontier >= st.compactionFloor then
              (st.compactedResidue.get? path).map (·.latestLiveData)
            else
              none)).getD ByteArray.empty
        .object { metaObj with data := dataBytes }

end NinepVisibilityState

/-! ## `ResolvedNinepRequestDirective` and `NinepDeviceExec` -/

/-- Resolved result directive for one 9P request (`NinepResultDirective`). -/
inductive NinepResultDirective where
  | normal
  | errno (code : UInt32)
  | stale (obj : NinepObjectVersion)
  | misdirected (obj : NinepObjectVersion)
  deriving BEq, DecidableEq

/-- Virtual fid binding for visibility/stale/misdirected replies. -/
inductive NinepVirtualFid where
  | visiblePath (path : String)
  | exact (obj : NinepObjectVersion)
  deriving BEq, DecidableEq

namespace NinepVirtualFid

def path : NinepVirtualFid → String
  | .visiblePath p => p
  | .exact o => o.path

end NinepVirtualFid

/-- Complete executable 9P device combining `NinepServer`, `NinepVisibilityState`,
virtual fid bindings, and session epoch.
Matches `ninep/device/request_execution.rs`. -/
structure NinepDeviceExec where
  server : NinepServer
  visibility : NinepVisibilityState := NinepVisibilityState.empty
  virtualFids : Std.TreeMap UInt32 NinepVirtualFid := {}
  sessionEpoch : UInt64 := 0

namespace NinepDeviceExec

def new (tree : FsTree) : NinepDeviceExec :=
  { server := NinepServer.new tree }

private def canonicalPath (components : List String) : String :=
  if components.isEmpty then "/"
  else "/" ++ String.intercalate "/" components

private def requestFid : TMessage → Option UInt32
  | .walk fid _ _ => some fid
  | .lopen fid _ => some fid
  | .read fid _ _ => some fid
  | .readdir fid _ _ => some fid
  | .getattr fid _ => some fid
  | .readlink fid => some fid
  | .statfs fid => some fid
  | .clunk fid => some fid
  | .xattrwalk fid _ => some fid
  | .fsync fid => some fid
  | _ => none

private def fidPath (dev : NinepDeviceExec) (fid : UInt32) : Option String :=
  match dev.virtualFids.get? fid with
  | some vf => some vf.path
  | none => (dev.server.fids.get? fid).map fun e => canonicalPath e.path

private def objectReply
    (msg : Message)
    (obj : NinepObjectVersion)
    (binding : NinepVirtualFid)
    (vfids : Std.TreeMap UInt32 NinepVirtualFid) :
    Except NinepError (ByteArray × Std.TreeMap UInt32 NinepVirtualFid) := do
  obj.validate
  let tag := msg.tag
  if obj.deleted then
    return (encodeRlerror tag ERRNO_ENOENT, vfids)
  let qid := obj.objectQid
  match msg.body with
  | .walk _ newfid wnames =>
    let qids := if wnames.isEmpty then [] else [qid]
    .ok (encodeRwalk tag qids, vfids.insert newfid binding)
  | .lopen fid _ =>
    .ok (encodeRlopen tag qid 0, vfids.insert fid binding)
  | .read _ offset count =>
    if (obj.mode &&& S_IFMT) != S_IFREG then
      let code := if (obj.mode &&& S_IFMT) == S_IFDIR then ERRNO_EISDIR else ERRNO_EINVAL
      .ok (encodeRlerror tag code, vfids)
    else
      let start := offset.toNat
      let endIdx := min (start + count.toNat) obj.data.size
      let data := if start <= obj.data.size then obj.data.extract start endIdx else ByteArray.empty
      .ok (encodeRread tag data, vfids)
  | .readdir _ offset count =>
    if (obj.mode &&& S_IFMT) != S_IFDIR then
      .ok (encodeRlerror tag ERRNO_ENOTDIR, vfids)
    else
      let entries : List (UInt64 × String) := [(1, "."), (2, "..")]
      let rec pack (data : ByteArray) : List (UInt64 × String) → ByteArray
        | [] => encodeRreaddir tag data
        | (cookie, name) :: rest =>
          if cookie <= offset then pack data rest
          else
            let probe := encodeDirent qid cookie 4 name
            if data.size + probe.size > count.toNat then
              if data.isEmpty then encodeRlerror tag ERRNO_EMSGSIZE
              else encodeRreaddir tag data
            else
              pack (data ++ probe) rest
      .ok (pack ByteArray.empty entries, vfids)
  | .getattr _ requestMask =>
    let sz := UInt64.ofNat obj.data.size
    let rep : GetattrReply := {
      valid := requestMask
      qid
      mode := obj.mode
      size := sz
      blocks := (sz + 511) / 512
    }
    .ok (rep.encode tag, vfids)
  | .readlink _ =>
    if (obj.mode &&& S_IFMT) != S_IFLNK then
      .ok (encodeRlerror tag ERRNO_EINVAL, vfids)
    else
      match String.fromUTF8? obj.data with
      | some target => .ok (encodeRreadlink tag target, vfids)
      | none => .error (.invalidDirective "9p symlink target is not UTF-8")
  | .xattrwalk _ newfid =>
    .ok (encodeRxattrwalk tag 0, vfids.insert newfid binding)
  | _ =>
    .error (.invalidDirective "9p object result does not support this request shape")

private def visibilityReply
    (dev : NinepDeviceExec)
    (msg : Message) :
    Except NinepError (Option (ByteArray × Std.TreeMap UInt32 NinepVirtualFid)) := do
  match msg.body with
  | .walk fid newfid wnames =>
    match dev.fidPath fid with
    | none => .ok none
    | some start =>
      let initComps : List String :=
        if start == "/" then [] else (start.drop 1).toString.splitOn "/"
      let rec walkVis (comps : List String) (qids : List Qid) (touched : Bool) :
          List String → Except NinepError (Option (ByteArray × Std.TreeMap UInt32 NinepVirtualFid compare))
        | [] =>
          if !touched then .ok none
          else if qids.isEmpty && !wnames.isEmpty then
            .ok (some (encodeRlerror msg.tag ERRNO_ENOENT, dev.virtualFids))
          else
            let vf := dev.virtualFids.insert newfid (.visiblePath (canonicalPath comps))
            .ok (some (encodeRwalk msg.tag qids.reverse, vf))
        | name :: rest =>
          if !validateComponent name then
            .ok (some (encodeRlerror msg.tag ERRNO_EINVAL, dev.virtualFids))
          else
            let parentPath := canonicalPath comps
            let (parentIsDir, touched1) :=
              match dev.visibility.lookupObject dev.sessionEpoch parentPath with
              | .object o => ((o.mode &&& S_IFMT) == S_IFDIR, true)
              | .deleted => (false, true)
              | .base =>
                match dev.server.tree.resolve comps with
                | some (.directory _) => (true, touched)
                | _ => (false, touched)
            if !parentIsDir then
              if qids.isEmpty then
                .ok (some (encodeRlerror msg.tag ERRNO_ENOTDIR, dev.virtualFids))
              else
                if !touched1 then .ok none
                else
                  let vf := dev.virtualFids.insert newfid (.visiblePath (canonicalPath comps))
                  .ok (some (encodeRwalk msg.tag qids.reverse, vf))
            else
              let nextComps := comps ++ [name]
              let nextPath := canonicalPath nextComps
              match dev.visibility.lookupObject dev.sessionEpoch nextPath with
              | .object o => walkVis nextComps (o.objectQid :: qids) true rest
              | .deleted =>
                if qids.isEmpty then
                  .ok (some (encodeRlerror msg.tag ERRNO_ENOENT, dev.virtualFids))
                else
                  let vf := dev.virtualFids.insert newfid (.visiblePath (canonicalPath comps))
                  .ok (some (encodeRwalk msg.tag qids.reverse, vf))
              | .base =>
                match dev.server.tree.qid nextComps with
                | some q => walkVis nextComps (q :: qids) touched1 rest
                | none =>
                  if !touched1 then .ok none
                  else if qids.isEmpty then
                    .ok (some (encodeRlerror msg.tag ERRNO_ENOENT, dev.virtualFids))
                  else
                    let vf := dev.virtualFids.insert newfid (.visiblePath (canonicalPath comps))
                    .ok (some (encodeRwalk msg.tag qids.reverse, vf))
      walkVis initComps [] (dev.virtualFids.contains fid) wnames
  | _ =>
    match requestFid msg.body with
    | none => .ok none
    | some fid =>
      if dev.virtualFids.contains fid then
        match msg.body with
        | .clunk _ => .ok (some (encodeRclunk msg.tag, dev.virtualFids.erase fid))
        | .fsync _ => .ok (some (encodeRfsync msg.tag, dev.virtualFids))
        | .statfs _ => .ok (some (dev.server.tree.statfs.encode msg.tag, dev.virtualFids))
        | _ =>
          match dev.virtualFids.get? fid with
          | some (.exact obj) =>
            let (rep, vf) ← objectReply msg obj (.exact obj) dev.virtualFids
            .ok (some (rep, vf))
          | _ =>
            match dev.fidPath fid with
            | none => .ok none
            | some path =>
              match dev.visibility.lookupObject dev.sessionEpoch path with
              | .base => .ok (some (encodeRlerror msg.tag ERRNO_ENOENT, dev.virtualFids))
              | .deleted => .ok (some (encodeRlerror msg.tag ERRNO_ENOENT, dev.virtualFids))
              | .object obj =>
                let (rep, vf) ← objectReply msg obj (.visiblePath path) dev.virtualFids
                .ok (some (rep, vf))
      else
        match dev.fidPath fid with
        | none => .ok none
        | some path =>
          match dev.visibility.lookupObject dev.sessionEpoch path with
          | .base => .ok none
          | .deleted => .ok (some (encodeRlerror msg.tag ERRNO_ENOENT, dev.virtualFids))
          | .object obj =>
            let (rep, vf) ← objectReply msg obj (.visiblePath path) dev.virtualFids
            .ok (some (rep, vf))

/-- Executes one raw 9P2000.L request frame under `directive` (`Normal` / `Errno` /
`Stale` / `Misdirected`). Matches `ninep/device/request_execution.rs`. -/
def handleRequest
    (dev : NinepDeviceExec)
    (requestBytes : ByteArray)
    (directive : NinepResultDirective := .normal) :
    Except NinepError (ByteArray × NinepDeviceExec) := do
  let decoded := (Message.decode requestBytes).toOption
  let beginsSession :=
    match decoded with
    | some m => match m.body with | .version _ _ => true | _ => false
    | none => false
  let tag :=
    match decoded with
    | some m => m.tag
    | none => if requestBytes.size >= 7 then readU16LE requestBytes 5 else 0
  let (reply, nextServer, nextVfids) ←
    match directive with
    | .errno code =>
      if code == 0 then
        throw (.invalidDirective "9p errno directive must be positive")
      .ok (encodeRlerror tag code, dev.server, dev.virtualFids)
    | .stale obj | .misdirected obj =>
      match decoded with
      | none => throw (.invalidDirective "9p object result requires a decodable request")
      | some msg =>
        let (rep, vf) ← objectReply msg obj (.exact obj) dev.virtualFids
        .ok (rep, dev.server, vf)
    | .normal =>
      let layered ←
        match decoded with
        | none => .ok none
        | some msg => dev.visibilityReply msg
      match layered with
      | some (rep, vf) => .ok (rep, dev.server, vf)
      | none =>
        let (rep, srv') := dev.server.handle requestBytes
        let vf' :=
          match decoded with
          | some m =>
            match m.body with
            | .version _ _ => {}
            | .clunk fid => dev.virtualFids.erase fid
            | _ => dev.virtualFids
          | none => dev.virtualFids
        .ok (rep, srv', vf')
  let nextEpoch := if beginsSession then dev.sessionEpoch + 1 else dev.sessionEpoch
  .ok (reply, { dev with server := nextServer, virtualFids := nextVfids, sessionEpoch := nextEpoch })

end NinepDeviceExec

/-! ## Refinement and safety theorems -/

/-- `QidType` wire codec round-trips losslessly. -/
theorem qidType_wire_roundtrip (t : QidType) :
    QidType.fromWire (QidType.toWire t) = t := by
  cases t <;> decide

private theorem nat_shiftLeft_or_of_lt (a b k : Nat) (ha : a < 2 ^ k) :
    (b <<< k) ||| a = b * 2 ^ k + a := by
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_or, Nat.testBit_shiftLeft]
  by_cases hik : i < k
  · have hge : ¬ (k ≤ i) := Nat.not_le_of_gt hik
    simp only [hge, decide_false, Bool.false_and, Bool.false_or]
    have hpow : 2 ^ k = 2 ^ i * 2 ^ (k - i) := by
      rw [← Nat.pow_add, Nat.add_sub_cancel' (Nat.le_of_lt hik)]
    have hge1 : 1 ≤ k - i := by omega
    have heven : 2 ∣ 2 ^ (k - i) := by
      obtain ⟨m, hm⟩ : ∃ m, k - i = m + 1 := ⟨k - i - 1, by omega⟩
      rw [hm, Nat.pow_succ]
      exact ⟨2 ^ m, Nat.mul_comm _ _⟩
    obtain ⟨c, hc⟩ := heven
    rw [Nat.testBit, Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
    have hdiv : (b * 2 ^ k + a) / 2 ^ i = b * 2 ^ (k - i) + a / 2 ^ i := by
      rw [hpow, ← Nat.mul_assoc, Nat.mul_comm (b * 2 ^ i) (2 ^ (k - i)),
        Nat.mul_comm b (2 ^ i), ← Nat.mul_assoc, Nat.mul_comm (2 ^ (k - i)) (2 ^ i),
        Nat.mul_assoc, Nat.mul_add_div (Nat.two_pow_pos i), Nat.mul_comm (2 ^ (k - i)) b]
    rw [hdiv, hc]
    have hmod : (b * (2 * c) + a / 2 ^ i) % 2 = (a / 2 ^ i) % 2 := by
      rw [← Nat.mul_assoc, Nat.mul_comm b 2, Nat.mul_assoc, Nat.mul_add_mod]
    simp [hmod]
  · have hge : k ≤ i := Nat.le_of_not_lt hik
    have hlt2i : a < 2 ^ i := Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by decide) hge)
    have haBit : a.testBit i = false := Nat.testBit_lt_two_pow hlt2i
    simp only [hge, decide_true, Bool.true_and, haBit, Bool.or_false]
    rw [Nat.testBit, Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
    have hpow : 2 ^ i = 2 ^ k * 2 ^ (i - k) := by
      rw [← Nat.pow_add, Nat.add_sub_cancel' hge]
    rw [hpow, ← Nat.div_div_eq_div_mul]
    have hdivk : (b * 2 ^ k + a) / 2 ^ k = b := by
      rw [Nat.mul_comm b (2 ^ k), Nat.mul_add_div (Nat.two_pow_pos k),
        Nat.div_eq_of_lt ha, Nat.add_zero]
    rw [hdivk]

private theorem u16_of_le_bytes (v : UInt16) :
    ((v &&& 0xFF).toUInt8.toUInt16 ||| (((v >>> 8) &&& 0xFF).toUInt8.toUInt16 <<< 8)) = v := by
  apply UInt16.toNat_inj.mp
  have hv : v.toNat < 2 ^ 16 := v.toNat_lt
  have h0 : (v &&& 0xFF).toUInt8.toUInt16.toNat = v.toNat % 256 := by
    simp only [UInt8.toNat_toUInt16, UInt16.toNat_toUInt8, UInt16.toNat_and]
    have hff : (0xFF : UInt16).toNat = 2 ^ 8 - 1 := by decide
    rw [hff, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have h1 : ((v >>> 8) &&& 0xFF).toUInt8.toUInt16.toNat = (v.toNat / 2 ^ 8) % 256 := by
    simp only [UInt8.toNat_toUInt16, UInt16.toNat_toUInt8, UInt16.toNat_and, UInt16.toNat_shiftRight]
    have h8 : (8 : UInt16).toNat % 16 = 8 := by decide
    have hff : (0xFF : UInt16).toNat = 2 ^ 8 - 1 := by decide
    rw [h8, Nat.shiftRight_eq_div_pow, hff, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have hshift : (((v >>> 8) &&& 0xFF).toUInt8.toUInt16 <<< 8).toNat = (v.toNat / 256) <<< 8 := by
    rw [UInt16.toNat_shiftLeft, h1]
    have h8 : (8 : UInt16).toNat % 16 = 8 := by decide
    rw [h8, show (2 ^ 8 : Nat) = 256 by decide]
    have hq : v.toNat / 256 < 256 := by omega
    rw [Nat.mod_eq_of_lt hq]
    have hlt : ((v.toNat / 256) <<< 8) < 2 ^ 16 := by rw [Nat.shiftLeft_eq]; omega
    exact Nat.mod_eq_of_lt hlt
  rw [UInt16.toNat_or, h0, hshift, Nat.or_comm]
  rw [nat_shiftLeft_or_of_lt (v.toNat % 256) (v.toNat / 256) 8 (Nat.mod_lt _ (by decide))]
  omega

private theorem u32_of_le_bytes (v : UInt32) :
    ((v &&& 0xFF).toUInt8.toUInt32
      ||| (((v >>> 8) &&& 0xFF).toUInt8.toUInt32 <<< 8)
      ||| (((v >>> 16) &&& 0xFF).toUInt8.toUInt32 <<< 16)
      ||| (((v >>> 24) &&& 0xFF).toUInt8.toUInt32 <<< 24)) = v := by
  apply UInt32.toNat_inj.mp
  have hv : v.toNat < 2 ^ 32 := v.toNat_lt
  have hb : ∀ (k : UInt32), k.toNat < 32 →
      (((v >>> k) &&& 0xFF).toUInt8.toUInt32).toNat = (v.toNat / 2 ^ k.toNat) % 256 := by
    intro k hk
    simp only [UInt8.toNat_toUInt32, UInt32.toNat_toUInt8, UInt32.toNat_and, UInt32.toNat_shiftRight]
    have hff : (0xFF : UInt32).toNat = 2 ^ 8 - 1 := by decide
    rw [Nat.mod_eq_of_lt hk, Nat.shiftRight_eq_div_pow, hff, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have b0 : (v &&& 0xFF).toUInt8.toUInt32.toNat = v.toNat % 256 := by
    have := hb 0 (by decide); simpa using this
  have b1 : ((v >>> 8) &&& 0xFF).toUInt8.toUInt32.toNat = (v.toNat / 256) % 256 := by
    have := hb 8 (by decide); simpa using this
  have b2 : ((v >>> 16) &&& 0xFF).toUInt8.toUInt32.toNat = (v.toNat / 65536) % 256 := by
    have := hb 16 (by decide); simpa using this
  have b3 : ((v >>> 24) &&& 0xFF).toUInt8.toUInt32.toNat = v.toNat / 16777216 := by
    have := hb 24 (by decide)
    change ((v >>> 24) &&& 0xFF).toUInt8.toUInt32.toNat = (v.toNat / 16777216) % 256 at this
    have hlt : v.toNat / 16777216 < 256 := by omega
    rw [Nat.mod_eq_of_lt hlt] at this
    exact this
  simp only [UInt32.toNat_or, UInt32.toNat_shiftLeft, b0, b1, b2, b3]
  have s8 : (8 : UInt32).toNat % 32 = 8 := by decide
  have s16 : (16 : UInt32).toNat % 32 = 16 := by decide
  have s24 : (24 : UInt32).toNat % 32 = 24 := by decide
  rw [s8, s16, s24]
  have m1 : (((v.toNat / 256) % 256) <<< 8) % 2 ^ 32 = ((v.toNat / 256) % 256) <<< 8 := by
    rw [Nat.mod_eq_of_lt]; rw [Nat.shiftLeft_eq]; omega
  have m2 : (((v.toNat / 65536) % 256) <<< 16) % 2 ^ 32 = ((v.toNat / 65536) % 256) <<< 16 := by
    rw [Nat.mod_eq_of_lt]; rw [Nat.shiftLeft_eq]; omega
  have m3 : ((v.toNat / 16777216) <<< 24) % 2 ^ 32 = (v.toNat / 16777216) <<< 24 := by
    rw [Nat.mod_eq_of_lt]; rw [Nat.shiftLeft_eq]; omega
  rw [m1, m2, m3]
  have step1 : (v.toNat % 256) ||| (((v.toNat / 256) % 256) <<< 8) = v.toNat % 65536 := by
    rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 8 (Nat.mod_lt _ (by decide))]; omega
  have step2 : (v.toNat % 65536) ||| (((v.toNat / 65536) % 256) <<< 16) = v.toNat % 16777216 := by
    rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 16 (Nat.mod_lt _ (by decide))]; omega
  have step3 : (v.toNat % 16777216) ||| ((v.toNat / 16777216) <<< 24) = v.toNat := by
    rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 24 (Nat.mod_lt _ (by decide))]; omega
  rw [step1, step2, step3]

private theorem u64_of_le_bytes (v : UInt64) :
    ((v &&& 0xFF).toUInt8.toUInt64
      ||| (((v >>> 8) &&& 0xFF).toUInt8.toUInt64 <<< 8)
      ||| (((v >>> 16) &&& 0xFF).toUInt8.toUInt64 <<< 16)
      ||| (((v >>> 24) &&& 0xFF).toUInt8.toUInt64 <<< 24)
      ||| (((v >>> 32) &&& 0xFF).toUInt8.toUInt64 <<< 32)
      ||| (((v >>> 40) &&& 0xFF).toUInt8.toUInt64 <<< 40)
      ||| (((v >>> 48) &&& 0xFF).toUInt8.toUInt64 <<< 48)
      ||| (((v >>> 56) &&& 0xFF).toUInt8.toUInt64 <<< 56)) = v := by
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
    have hlt : v.toNat / 2 ^ 56 < 256 := by omega
    rw [Nat.mod_eq_of_lt hlt] at this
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
  have combine : ∀ (k : Nat), (v.toNat % 2 ^ k) ||| (((v.toNat / 2 ^ k) % 2 ^ 8) <<< k) = v.toNat % 2 ^ (k + 8) := by
    intro k
    rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ k (Nat.mod_lt _ (Nat.two_pow_pos k))]
    have hpow : 2 ^ (k + 8) = 2 ^ k * 2 ^ 8 := Nat.pow_add 2 k 8
    rw [hpow, Nat.mod_mul, Nat.mul_comm, Nat.add_comm]
  rw [combine 8, combine 16, combine 24, combine 32, combine 40, combine 48]
  rw [Nat.or_comm, nat_shiftLeft_or_of_lt _ _ 56 (Nat.mod_lt _ (by decide))]
  have := Nat.div_add_mod v.toNat (2 ^ 56)
  omega

/-- Every 13-byte `Qid` encodes and decodes back losslessly (`qid_encode_decode_roundtrip`). -/
theorem qid_encode_decode_roundtrip (q : Qid) :
    Qid.decode (Qid.encode q) = .ok q := by
  cases q with
  | mk kind ver path =>
    unfold Qid.decode Qid.encode
    let bs := ByteArray.mk #[kind.toWire] ++ u32LE ver ++ u64LE path
    have hdata : bs.data =
        #[kind.toWire,
          (ver &&& 0xFF).toUInt8, ((ver >>> 8) &&& 0xFF).toUInt8,
          ((ver >>> 16) &&& 0xFF).toUInt8, ((ver >>> 24) &&& 0xFF).toUInt8,
          (path &&& 0xFF).toUInt8, ((path >>> 8) &&& 0xFF).toUInt8,
          ((path >>> 16) &&& 0xFF).toUInt8, ((path >>> 24) &&& 0xFF).toUInt8,
          ((path >>> 32) &&& 0xFF).toUInt8, ((path >>> 40) &&& 0xFF).toUInt8,
          ((path >>> 48) &&& 0xFF).toUInt8, ((path >>> 56) &&& 0xFF).toUInt8] := by
      simp [bs, u32LE, u64LE, ByteArray.data_append]
    have hsz : bs.size = QID_LEN := by
      change bs.data.size = QID_LEN
      rw [hdata]; rfl
    have hnotLt : ¬ (bs.size < QID_LEN) := by omega
    change (if bs.size < QID_LEN then Except.error (NinepCodecError.truncated QID_LEN bs.size)
      else Except.ok (Qid.mk (QidType.fromWire (byteAt bs 0)) (readU32LE bs 1) (readU64LE bs 5))) =
      Except.ok (Qid.mk kind ver path)
    simp only [hnotLt, ↓reduceIte, Except.ok.injEq]
    have hbyte : ∀ (i : Nat) (hi : i < 13), byteAt bs i = bs.data[i]'(by rw [hdata]; exact hi) := by
      intro i hi
      have h1 : i < bs.size := by rw [hsz]; exact hi
      unfold byteAt
      simp only [h1, ↓reduceDIte]
      rfl
    have hkind : QidType.fromWire (byteAt bs 0) = kind := by
      rw [hbyte 0 (by decide)]
      simp only [hdata]
      exact qidType_wire_roundtrip kind
    have hver : readU32LE bs 1 = ver := by
      unfold readU32LE
      rw [hbyte 1 (by decide), hbyte 2 (by decide), hbyte 3 (by decide), hbyte 4 (by decide)]
      simp only [hdata]
      exact u32_of_le_bytes ver
    have hpath : readU64LE bs 5 = path := by
      unfold readU64LE
      rw [hbyte 5 (by decide), hbyte 6 (by decide), hbyte 7 (by decide), hbyte 8 (by decide),
          hbyte 9 (by decide), hbyte 10 (by decide), hbyte 11 (by decide), hbyte 12 (by decide)]
      simp only [hdata]
      exact u64_of_le_bytes path
    rw [hkind, hver, hpath]

/-- Every framed 9P2000.L message (`finishFrame msgType tag body`) with total
length `≤ U32_MAX_NAT` decodes back to its exact `(size, msgType, tag)` header
(`ninep_wire_roundtrip_header`). -/
theorem ninep_wire_roundtrip_header
    (msgType : UInt8) (tag : UInt16) (body : ByteArray)
    (hfit : HEADER_LEN + body.size ≤ U32_MAX_NAT) :
    decodeHeader (finishFrame msgType tag body) =
      .ok (UInt32.ofNat (HEADER_LEN + body.size), msgType, tag) := by
  let hdr := u32LE (UInt32.ofNat (HEADER_LEN + body.size)) ++ ByteArray.mk #[msgType] ++ u16LE tag
  have hhdrData : hdr.data =
      #[((UInt32.ofNat (HEADER_LEN + body.size)) &&& 0xFF).toUInt8,
        (((UInt32.ofNat (HEADER_LEN + body.size)) >>> 8) &&& 0xFF).toUInt8,
        (((UInt32.ofNat (HEADER_LEN + body.size)) >>> 16) &&& 0xFF).toUInt8,
        (((UInt32.ofNat (HEADER_LEN + body.size)) >>> 24) &&& 0xFF).toUInt8,
        msgType,
        (tag &&& 0xFF).toUInt8,
        ((tag >>> 8) &&& 0xFF).toUInt8] := by
    simp [hdr, u32LE, u16LE, ByteArray.data_append]
  have hhdrSz : hdr.size = HEADER_LEN := by
    change hdr.data.size = HEADER_LEN
    rw [hhdrData]; rfl
  have hframeEq : finishFrame msgType tag body = hdr ++ body := rfl
  have hsz : (hdr ++ body).size = HEADER_LEN + body.size := by
    rw [ByteArray.size_append, hhdrSz]
  have hlt32 : HEADER_LEN + body.size < 2 ^ 32 := by unfold U32_MAX_NAT at hfit; omega
  have hszU32 : (UInt32.ofNat (HEADER_LEN + body.size)).toNat = HEADER_LEN + body.size := by
    rw [UInt32.toNat_ofNat', Nat.mod_eq_of_lt hlt32]
  have hbyte : ∀ (i : Nat) (hi : i < HEADER_LEN),
      byteAt (hdr ++ body) i = hdr.data[i]'(by rw [hhdrData]; exact hi) := by
    intro i hi
    have h1 : i < (hdr ++ body).size := by rw [hsz]; omega
    unfold byteAt
    simp only [h1, ↓reduceDIte]
    rw [ByteArray.getElem_append_left (by rw [hhdrSz]; exact hi)]
    rfl
  have hreadSz : readU32LE (hdr ++ body) 0 = UInt32.ofNat (HEADER_LEN + body.size) := by
    unfold readU32LE
    rw [hbyte 0 (by decide), hbyte 1 (by decide), hbyte 2 (by decide), hbyte 3 (by decide)]
    simp only [hhdrData]
    exact u32_of_le_bytes _
  have hreadType : byteAt (hdr ++ body) 4 = msgType := by
    rw [hbyte 4 (by decide)]
    simp [hhdrData]
  have hreadTag : readU16LE (hdr ++ body) 5 = tag := by
    unfold readU16LE
    rw [hbyte 5 (by decide), hbyte 6 (by decide)]
    simp only [hhdrData]
    exact u16_of_le_bytes tag
  rw [hframeEq]
  unfold decodeHeader
  have hnotShort : ¬ (HEADER_LEN + body.size < HEADER_LEN) := by omega
  rw [hsz]
  simp only [hnotShort, ↓reduceIte, hreadSz, hszU32, bne_self_eq_false,
    Bool.false_eq_true, hreadType, hreadTag]

/-- Negotiated `msize` is always clamped within `[MIN_MSIZE, MAX_MSIZE]`. -/
theorem msize_clamped_in_bounds (clientMsize : UInt32) :
    MIN_MSIZE.toNat ≤ (clampMsize clientMsize).toNat ∧
      (clampMsize clientMsize).toNat ≤ MAX_MSIZE.toNat := by
  unfold clampMsize
  have hle : MIN_MSIZE.toNat ≤ MAX_MSIZE.toNat := by decide
  by_cases h1 : clientMsize < MIN_MSIZE
  · simp [h1, hle]
  · simp only [h1, ↓reduceIte]
    by_cases h2 : clientMsize > MAX_MSIZE
    · simp [h2, hle]
    · simp only [h2, ↓reduceIte]
      have hge : MIN_MSIZE.toNat ≤ clientMsize.toNat := Nat.le_of_not_lt h1
      have hle2 : clientMsize.toNat ≤ MAX_MSIZE.toNat := Nat.le_of_not_lt h2
      exact ⟨hge, hle2⟩

/-! ## Compaction bisimulation theorem (`compact_preserves_visible_bytes`) -/

/-- Well-formedness invariant for `NinepVisibilityState`, matching
`NinepVisibilityState::validate`: every retained session has both a data and
metadata frontier with `compactionFloor ≤ dataFrontier ≤ metadataFrontier ≤ nextSequence`,
and every entry in `updates` carries its key as `u.sequence`. -/
def NinepVisibilityState.valid (st : NinepVisibilityState) : Prop :=
  st.compactionFloor.toNat ≤ st.nextSequence.toNat ∧
  (∀ s f, st.sessionDataFrontiers.get? s = some f →
    st.compactionFloor.toNat ≤ f.toNat ∧ f.toNat ≤ st.nextSequence.toNat) ∧
  (∀ s fm, st.sessionMetadataFrontiers.get? s = some fm →
    st.compactionFloor.toNat ≤ fm.toNat ∧ fm.toNat ≤ st.nextSequence.toNat ∧
    ∃ fd, st.sessionDataFrontiers.get? s = some fd ∧ fd.toNat ≤ fm.toNat) ∧
  (∀ k u, st.updates.get? k = some u → u.sequence = k)

private theorem latestInRange_go_step
    (updates : Std.TreeMap UInt64 NinepVisibilityUpdate)
    (lo : UInt64) (pred : NinepVisibilityUpdate → Bool) (k : Nat)
    (hlo : lo.toNat + 1 + k ≤ 2 ^ 64)
    (hlo1 : (lo + 1).toNat = lo.toNat + 1)
    (herase : ∀ (i : Nat), i < k →
      (updates.erase lo).get? (UInt64.ofNat (lo.toNat + 1 + i)) =
        updates.get? (UInt64.ofNat (lo.toNat + 1 + i))) :
    NinepVisibilityState.latestInRange.go updates lo pred (k + 1) =
      (NinepVisibilityState.latestInRange.go (updates.erase lo) (lo + 1) pred k).orElse
        (fun _ =>
          match updates.get? lo with
          | some u => if pred u then some u else none
          | none => none) := by
  induction k with
  | zero =>
    simp only [NinepVisibilityState.latestInRange.go, Nat.add_zero, UInt64.ofNat_toNat]
    cases updates.get? lo with
    | none => rfl
    | some u => cases pred u <;> rfl
  | succ k' ih =>
    unfold NinepVisibilityState.latestInRange.go
    dsimp only
    have hidx : lo.toNat + 1 + k' = lo.toNat + (k' + 1) := by omega
    have hgetEq :
        (updates.erase lo).get? (UInt64.ofNat ((lo + 1).toNat + k')) =
          updates.get? (UInt64.ofNat (lo.toNat + (k' + 1))) := by
      rw [hlo1, ← hidx]
      exact herase k' (Nat.lt_succ_self k')
    rw [hgetEq]
    cases updates.get? (UInt64.ofNat (lo.toNat + (k' + 1))) with
    | none =>
      exact ih (by omega) (fun i hi => herase i (Nat.lt_succ_of_lt hi))
    | some u =>
      cases hpred : pred u with
      | true => simp [hpred]
      | false =>
        simp only [hpred, Bool.false_eq_true, ↓reduceIte]
        exact ih (by omega) (fun i hi => herase i (Nat.lt_succ_of_lt hi))

private theorem latestInRange_split_lo
    (updates : Std.TreeMap UInt64 NinepVisibilityUpdate)
    (lo hi : UInt64) (pred : NinepVisibilityUpdate → Bool)
    (hloLt : lo.toNat < hi.toNat) :
    NinepVisibilityState.latestInRange updates lo hi pred =
      (NinepVisibilityState.latestInRange (updates.erase lo) (lo + 1) hi pred).orElse
        (fun _ =>
          match updates.get? lo with
          | some u => if pred u then some u else none
          | none => none) := by
  have hhiLt : hi.toNat < 2 ^ 64 := hi.toNat_lt
  have hlo1 : (lo + 1).toNat = lo.toNat + 1 := by
    rw [UInt64.toNat_add]
    have h1 : (1 : UInt64).toNat = 1 := rfl
    rw [h1, Nat.mod_eq_of_lt (by omega)]
  have herase : ∀ (i : Nat), i < hi.toNat - (lo.toNat + 1) →
      (updates.erase lo).get? (UInt64.ofNat (lo.toNat + 1 + i)) =
        updates.get? (UInt64.ofNat (lo.toNat + 1 + i)) := by
    intro i hi'
    rw [Std.TreeMap.get?_eq_getElem?, Std.TreeMap.get?_eq_getElem?, Std.TreeMap.getElem?_erase]
    have hne : lo ≠ UInt64.ofNat (lo.toNat + 1 + i) := by
      have hlt : lo.toNat + 1 + i < 2 ^ 64 := by omega
      intro heq
      have := congrArg UInt64.toNat heq
      rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hlt] at this
      omega
    have hcmp : compare lo (UInt64.ofNat (lo.toNat + 1 + i)) ≠ Ordering.eq :=
      fun h => hne (Std.LawfulEqCmp.eq_of_compare h)
    simp only [hcmp, ↓reduceIte]
  unfold NinepVisibilityState.latestInRange
  have hnotLe : ¬ (hi.toNat ≤ lo.toNat) := by omega
  simp only [hnotLe, ↓reduceIte]
  have hdiff : hi.toNat - lo.toNat = (hi.toNat - (lo.toNat + 1)) + 1 := by omega
  rw [hdiff]
  have hstep := latestInRange_go_step updates lo pred (hi.toNat - (lo.toNat + 1)) (by omega) hlo1 herase
  rw [hstep]
  by_cases heq : hi.toNat ≤ (lo + 1).toNat
  · have hzero : hi.toNat - (lo.toNat + 1) = 0 := by omega
    rw [hzero]
    simp only [heq, ↓reduceIte, NinepVisibilityState.latestInRange.go]
  · have hsub : hi.toNat - (lo + 1).toNat = hi.toNat - (lo.toNat + 1) := by omega
    rw [hsub]
    simp only [heq, ↓reduceIte]

private theorem compactStep_preserves_lookup
    (st : NinepVisibilityState) (u : NinepVisibilityUpdate) (session : UInt64) (path : String)
    (hvalid : st.valid)
    (hget : st.updates.get? st.compactionFloor = some u)
    (hdfSome : ∃ fd, st.sessionDataFrontiers.get? session = some fd ∧ st.compactionFloor.toNat < fd.toNat)
    (hmfSome : ∃ fm, st.sessionMetadataFrontiers.get? session = some fm ∧ st.compactionFloor.toNat < fm.toNat) :
    (st.compactStep u).lookupObject session path = st.lookupObject session path := by
  rcases hvalid with ⟨hflLe, hdataB, hmetaB, hseq⟩
  rcases hdfSome with ⟨fd, hfd, hflLtFd⟩
  rcases hmfSome with ⟨fm, hfm, hflLtFm⟩
  have hfdLeNext : fd.toNat ≤ st.nextSequence.toNat := (hdataB session fd hfd).2
  have hfmLeNext : fm.toNat ≤ st.nextSequence.toNat := (hmetaB session fm hfm).2.1
  have hflLtNext : st.compactionFloor.toNat < st.nextSequence.toNat := by omega
  have hfl1 : (st.compactionFloor + 1).toNat = st.compactionFloor.toNat + 1 := by
    rw [UInt64.toNat_add]
    have h1 : (1 : UInt64).toNat = 1 := rfl
    have hlt64 : st.compactionFloor.toNat + 1 < 2 ^ 64 := by
      have := fd.toNat_lt; omega
    rw [h1, Nat.mod_eq_of_lt hlt64]
  have hminFm : min fm st.nextSequence = fm := by
    change (if fm ≤ st.nextSequence then fm else st.nextSequence) = fm
    have h : fm ≤ st.nextSequence := hfmLeNext
    simp [h]
  have hminFd : min fd st.nextSequence = fd := by
    change (if fd ≤ st.nextSequence then fd else st.nextSequence) = fd
    have h : fd ≤ st.nextSequence := hfdLeNext
    simp [h]
  have huSeq : u.sequence = st.compactionFloor := hseq st.compactionFloor u hget
  have hsplitNew := latestInRange_split_lo st.updates st.compactionFloor st.nextSequence
    (fun x => x.object.path == path) hflLtNext
  have hsplitMeta := latestInRange_split_lo st.updates st.compactionFloor fm
    (fun x => x.object.path == path) hflLtFm
  have hsplitData := latestInRange_split_lo st.updates st.compactionFloor fd
    (fun x => x.object.path == path && !x.object.deleted) hflLtFd
  unfold NinepVisibilityState.lookupObject
  dsimp only [NinepVisibilityState.compactStep]
  simp only [hfm, hfd, Option.getD_some, hminFm, hminFd]
  -- 1. Check `hiddenByDelete`: the folded update at `compactionFloor` has `sequence < fm`.
  have hhidEq :
      (match NinepVisibilityState.latestInRange (st.updates.erase st.compactionFloor)
          (st.compactionFloor + 1) st.nextSequence (fun x => x.object.path == path) with
       | some x => x.object.deleted && !x.policy.retainDeletedObjects && x.sequence >= fm
       | none => false) =
      (match NinepVisibilityState.latestInRange st.updates st.compactionFloor st.nextSequence
          (fun x => x.object.path == path) with
       | some x => x.object.deleted && !x.policy.retainDeletedObjects && x.sequence >= fm
       | none => false) := by
    rw [hsplitNew]
    cases NinepVisibilityState.latestInRange (st.updates.erase st.compactionFloor)
        (st.compactionFloor + 1) st.nextSequence (fun x => x.object.path == path) with
    | some x => rfl
    | none =>
      simp only [Option.orElse, hget]
      cases (u.object.path == path) with
      | false => rfl
      | true =>
        have hnotGe : ¬ (u.sequence >= fm) := by
          rw [huSeq]
          change ¬ (fm.toNat ≤ st.compactionFloor.toNat)
          omega
        simp [hnotGe]
  rw [hhidEq]
  by_cases hhid :
      (match NinepVisibilityState.latestInRange st.updates st.compactionFloor st.nextSequence
          (fun x => x.object.path == path) with
       | some x => x.object.deleted && !x.policy.retainDeletedObjects && decide (x.sequence ≥ fm)
       | none => false) = true
  · simp [hhid]
  · simp only [hhid] -- 2. Metadata resolution:
    have hmetaRes :
        ((NinepVisibilityState.latestInRange (st.updates.erase st.compactionFloor)
            (st.compactionFloor + 1) fm (fun x => x.object.path == path)).map (·.object)).orElse
          (fun _ =>
            (if fm >= st.compactionFloor + 1 then
              (st.compactedResidue.insert u.object.path
                { latest := u.object,
                  latestLiveData := if !u.object.deleted then u.object.data
                    else match st.compactedResidue.get? u.object.path with
                         | some e => e.latestLiveData
                         | none => ByteArray.empty }).get? path
            else none).map (·.latest)) =
        ((NinepVisibilityState.latestInRange st.updates st.compactionFloor fm
            (fun x => x.object.path == path)).map (·.object)).orElse
          (fun _ =>
            (if fm >= st.compactionFloor then st.compactedResidue.get? path else none).map (·.latest)) := by
      rw [hsplitMeta]
      have hge1 : fm >= st.compactionFloor + 1 := by
        change (st.compactionFloor + 1).toNat ≤ fm.toNat; rw [hfl1]; omega
      have hge0 : fm >= st.compactionFloor := by
        change st.compactionFloor.toNat ≤ fm.toNat; omega
      simp only [hge1, hge0, ↓reduceIte]
      cases NinepVisibilityState.latestInRange (st.updates.erase st.compactionFloor)
          (st.compactionFloor + 1) fm (fun x => x.object.path == path) with
      | some x => rfl
      | none =>
        simp only [Option.map_none, Option.orElse, hget, Std.TreeMap.get?_eq_getElem?,
          Std.TreeMap.getElem?_insert]
        by_cases hp : u.object.path = path
        · subst hp; simp
        · have hbeq : (u.object.path == path) = false := beq_false_of_ne hp
          simp [hp, hbeq]
    rw [hmetaRes]
    cases ((NinepVisibilityState.latestInRange st.updates st.compactionFloor fm
            (fun x => x.object.path == path)).map (·.object)).orElse
          (fun _ =>
            (if fm >= st.compactionFloor then st.compactedResidue.get? path else none).map (·.latest)) with
    | none => rfl
    | some metaObj =>
      split
      · rfl
      · -- 3. Data resolution:
        have hdataRes :
            (((NinepVisibilityState.latestInRange (st.updates.erase st.compactionFloor)
                (st.compactionFloor + 1) fd (fun x => x.object.path == path && !x.object.deleted)).map
                  (·.object.data)).orElse
              (fun _ =>
                if fd >= st.compactionFloor + 1 then
                  ((st.compactedResidue.insert u.object.path
                    { latest := u.object,
                      latestLiveData := if !u.object.deleted then u.object.data
                        else match st.compactedResidue.get? u.object.path with
                             | some e => e.latestLiveData
                             | none => ByteArray.empty }).get? path).map (·.latestLiveData)
                else none)).getD ByteArray.empty =
            (((NinepVisibilityState.latestInRange st.updates st.compactionFloor fd
                (fun x => x.object.path == path && !x.object.deleted)).map (·.object.data)).orElse
              (fun _ =>
                if fd >= st.compactionFloor then
                  (st.compactedResidue.get? path).map (·.latestLiveData)
                else none)).getD ByteArray.empty := by
          rw [hsplitData]
          have hge1 : fd >= st.compactionFloor + 1 := by
            change (st.compactionFloor + 1).toNat ≤ fd.toNat; rw [hfl1]; omega
          have hge0 : fd >= st.compactionFloor := by
            change st.compactionFloor.toNat ≤ fd.toNat; omega
          simp only [hge1, hge0, ↓reduceIte]
          cases NinepVisibilityState.latestInRange (st.updates.erase st.compactionFloor)
              (st.compactionFloor + 1) fd (fun x => x.object.path == path && !x.object.deleted) with
          | some x => rfl
          | none =>
            simp only [Option.map_none, Option.orElse, hget, Std.TreeMap.get?_eq_getElem?,
              Std.TreeMap.getElem?_insert]
            by_cases hp : u.object.path = path
            · subst hp
              cases hdel : u.object.deleted with
              | false => simp
              | true =>
                cases st.compactedResidue[u.object.path]? with
                | none => simp
                | some _ => simp
            · have hbeq : (u.object.path == path) = false := beq_false_of_ne hp
              have hcmp : compare u.object.path path ≠ Ordering.eq :=
                fun h => hp (Std.LawfulEqCmp.eq_of_compare h)
              simp [hbeq, hcmp]
        rw [hdataRes]

private theorem minDataFrontier_le_all
    (st : NinepVisibilityState) (minDf s f : UInt64)
    (hmin : st.minDataFrontier = some minDf)
    (hf : st.sessionDataFrontiers.get? s = some f) :
    minDf.toNat ≤ f.toNat := by
  have hmem : (s, f) ∈ st.sessionDataFrontiers.toList := by
    rw [Std.TreeMap.get?_eq_getElem?] at hf
    exact Std.TreeMap.mem_toList_iff_getElem?_eq_some.mpr hf
  have hfold : ∀ (xs : List (UInt64 × UInt64)) (init : Option UInt64) (m : UInt64),
      xs.foldl (fun acc (_, v) => match acc with | none => some v | some b => some (min b v)) init = some m →
      (∀ p ∈ xs, m.toNat ≤ p.2.toNat) ∧ (∀ b, init = some b → m.toNat ≤ b.toNat) := by
    intro xs
    induction xs with
    | nil =>
      intro init m h
      constructor
      · intro p hp; cases hp
      · intro b hb; rw [hb] at h; cases h; exact Nat.le_refl _
    | cons hd tl ih =>
      intro init m h
      rcases hd with ⟨k0, v0⟩
      cases init with
      | none =>
        have ⟨htl, hinit⟩ := ih (some v0) m h
        constructor
        · intro p hp
          simp only [List.mem_cons] at hp
          rcases hp with rfl | hmem'
          · exact hinit v0 rfl
          · exact htl p hmem'
        · intro b hb; cases hb
      | some b0 =>
        have ⟨htl, hinit⟩ := ih (some (min b0 v0)) m h
        have hmLe : m.toNat ≤ (min b0 v0).toNat := hinit (min b0 v0) rfl
        have hminDef : (min b0 v0).toNat = min b0.toNat v0.toNat := by
          change (if b0 ≤ v0 then b0 else v0).toNat = min b0.toNat v0.toNat
          split <;> rename_i hcmp
          · have : b0.toNat ≤ v0.toNat := hcmp; omega
          · have : ¬ (b0.toNat ≤ v0.toNat) := hcmp; omega
        constructor
        · intro p hp
          simp only [List.mem_cons] at hp
          rcases hp with rfl | hmem'
          · dsimp only; omega
          · exact htl p hmem'
        · intro b hb; cases hb; omega
  exact (hfold st.sessionDataFrontiers.toList none minDf hmin).1 (s, f) hmem

private theorem minDataFrontier_le_next
    (st : NinepVisibilityState) (minDf : UInt64)
    (hvalid : st.valid)
    (hmin : st.minDataFrontier = some minDf) :
    minDf.toNat ≤ st.nextSequence.toNat := by
  have hnonempty : ∃ s f, (s, f) ∈ st.sessionDataFrontiers.toList := by
    cases hlist : st.sessionDataFrontiers.toList with
    | nil =>
      unfold NinepVisibilityState.minDataFrontier at hmin
      rw [hlist] at hmin
      cases hmin
    | cons hd tl =>
      exact ⟨hd.1, hd.2, by simp⟩
  rcases hnonempty with ⟨s, f, hmem⟩
  have hf : st.sessionDataFrontiers.get? s = some f := by
    rw [Std.TreeMap.get?_eq_getElem?]
    exact Std.TreeMap.mem_toList_iff_getElem?_eq_some.mp hmem
  have hle1 := minDataFrontier_le_all st minDf s f hmin hf
  have hle2 := (hvalid.2.1 s f hf).2
  omega

/-- Compacting concrete byte updates in `NinepVisibilityState` preserves
`lookupObject` byte-for-byte for every retained session and every path
(`compact_preserves_visible_bytes`). -/
theorem compact_preserves_visible_bytes
    (st : NinepVisibilityState) (session : UInt64) (path : String)
    (hvalid : st.valid)
    (hretMeta : ∃ fm, st.sessionMetadataFrontiers.get? session = some fm) :
    (st.compact.2).lookupObject session path = st.lookupObject session path := by
  unfold NinepVisibilityState.compact
  cases hmin : st.minDataFrontier with
  | none => rfl
  | some minDf =>
    dsimp only
    split
    · rfl
    · have hminLeAll : ∀ s f, st.sessionDataFrontiers.get? s = some f → minDf.toNat ≤ f.toNat :=
        fun s f hf => minDataFrontier_le_all st minDf s f hmin hf
      have hminLeNext : minDf.toNat ≤ st.nextSequence.toNat :=
        minDataFrontier_le_next st minDf hvalid hmin
      have hgo : ∀ (fuel : Nat) (cur : NinepVisibilityState) (cnt : Nat),
          cur.valid →
          cur.sessionDataFrontiers = st.sessionDataFrontiers →
          cur.sessionMetadataFrontiers = st.sessionMetadataFrontiers →
          cur.nextSequence = st.nextSequence →
          (NinepVisibilityState.compact.go minDf cur cnt fuel).2.lookupObject session path =
            cur.lookupObject session path := by
        intro fuel
        induction fuel with
        | zero => intro cur cnt _ _ _ _; rfl
        | succ fuel' ih =>
          intro cur cnt hcurV hcurD hcurM hcurN
          unfold NinepVisibilityState.compact.go
          by_cases hlt : cur.compactionFloor < minDf
          · simp only [hlt, ↓reduceIte]
            cases hget : cur.updates.get? cur.compactionFloor with
            | none => rfl
            | some u =>
              by_cases hcomp : NinepVisibilityState.isCompactable u = true
              · simp only [hcomp, ↓reduceIte]
                have hflLt : cur.compactionFloor.toNat < minDf.toNat := hlt
                rcases hretMeta with ⟨fm, hfm⟩
                have ⟨_, _, fd, hfd, hfdLeFm⟩ := hvalid.2.2.1 session fm hfm
                have hfdCur : cur.sessionDataFrontiers.get? session = some fd := by rw [hcurD]; exact hfd
                have hfmCur : cur.sessionMetadataFrontiers.get? session = some fm := by rw [hcurM]; exact hfm
                have hminLeFd : minDf.toNat ≤ fd.toNat := hminLeAll session fd hfd
                have hstepLookup := compactStep_preserves_lookup cur u session path hcurV hget
                  ⟨fd, hfdCur, by omega⟩ ⟨fm, hfmCur, by omega⟩
                have hstepValid : (cur.compactStep u).valid := by
                  rcases hcurV with ⟨hflLe, hdataB, hmetaB, hseq⟩
                  have hfl1 : (cur.compactionFloor + 1).toNat = cur.compactionFloor.toNat + 1 := by
                    rw [UInt64.toNat_add]
                    have h1 : (1 : UInt64).toNat = 1 := rfl
                    have hlt64 : cur.compactionFloor.toNat + 1 < 2 ^ 64 := by
                      have := minDf.toNat_lt; omega
                    rw [h1, Nat.mod_eq_of_lt hlt64]
                  refine ⟨?_, ?_, ?_, ?_⟩
                  · dsimp [NinepVisibilityState.compactStep]; rw [hfl1, hcurN]; omega
                  · intro s f hf
                    dsimp [NinepVisibilityState.compactStep] at hf ⊢
                    have h1 := hminLeAll s f (by rw [← hcurD]; exact hf)
                    have h2 := (hdataB s f hf).2
                    rw [hfl1]; omega
                  · intro s fm' hfm'
                    dsimp [NinepVisibilityState.compactStep] at hfm' ⊢
                    have ⟨_, hfmLe, fd', hfd', hfdLeFm'⟩ := hmetaB s fm' hfm'
                    have h1 := hminLeAll s fd' (by rw [← hcurD]; exact hfd')
                    refine ⟨by rw [hfl1]; omega, hfmLe, fd', hfd', hfdLeFm'⟩
                  · intro k u' hu'
                    dsimp [NinepVisibilityState.compactStep] at hu'
                    rw [Std.TreeMap.getElem?_erase] at hu'
                    split at hu'
                    · cases hu'
                    · rw [← Std.TreeMap.get?_eq_getElem?] at hu'
                      exact hseq k u' hu'
                rw [ih (cur.compactStep u) (cnt + 1) hstepValid hcurD hcurM hcurN, hstepLookup]
              · simp [hcomp]
          · simp [hlt]
      exact hgo _ st 0 hvalid rfl rfl rfl

/-- Pure functional determinism of `NinepServer.handle`. -/
theorem ninep_server_deterministic
    (s₁ s₂ : NinepServer) (r₁ r₂ : ByteArray)
    (hs : s₁ = s₂) (hr : r₁ = r₂) :
    s₁.handle r₁ = s₂.handle r₂ := by
  subst hs; subst hr; rfl

/-- Pure functional determinism of `NinepDeviceExec.handleRequest`. -/
theorem ninep_exec_deterministic
    (d₁ d₂ : NinepDeviceExec) (r₁ r₂ : ByteArray) (dir₁ dir₂ : NinepResultDirective)
    (hd : d₁ = d₂) (hr : r₁ = r₂) (hdir : dir₁ = dir₂) :
    d₁.handleRequest r₁ dir₁ = d₂.handleRequest r₂ dir₂ := by
  subst hd; subst hr; subst hdir; rfl

end Crucible.Device.NinepExec
