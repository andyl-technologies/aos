import Crucible.Codec.Jcs
import Crucible.Core.Digest
import Crucible.Crypto.Blake3

/-!
# `CRUCOBJE` v1 binary content-envelope codec and `ContentId::for_bytes`

Bit-for-bit executable specification of:

1. `crates/crucible/crucible-store/src/content_store.rs` (`content_hasher` and
   `ContentId::for_bytes`):

```text
u64be(26) || "crucible.content-object.v1"
|| u64be(kind.as_str().len()) || kind.as_str()
|| u32be(schema_version)
|| u64be(bytes.len())
|| bytes
```

2. `crates/crucible/crucible-store/src/content_envelope.rs` (`CRUCOBJE` v1):

```text
"CRUCOBJE" | envelope-version:u32be(=1)
schema-name-length:u16be | schema-name:utf8 | schema-version:u32be
child-count:u32be | (role-length:u16be | role:utf8 | content-id-length:u16be | content-id:utf8)*
body-length:u64be | body
```

Children are ordered identically to Rust's `BTreeSet<ContentChild>`:
unsigned UTF-8 byte order on `role`, then `ObjectKind` enum tag (`0..13`),
then `schemaVersion`, then unsigned byte order on the 32-byte digest.

## Theorems

* `magic_size`: `MAGIC` is exactly 8 bytes (`"CRUCOBJE"`).
* `envelope_version_is_one`: `ENVELOPE_VERSION = 1`.
* `contentIdForBytes_size`: every `contentIdForBytes` digest is 32 bytes.
* `encode_prefix_magic_and_version`: every encoded `ContentEnvelope` begins
  with the exact 12-byte header `"CRUCOBJE" || u32be(1)`.
* `decode_rejects_empty`: decoding empty bytes fails with `.truncated`.
* `decode_rejects_wrong_magic`: decoding bytes with wrong magic fails with
  `.incompatible`.
-/

namespace Crucible.Codec.ContentEnvelope

open Crucible.Core.Digest (ObjectKind)
open Crucible.Crypto.Blake3 (Blake3Digest hash hash_size)
open Crucible.Codec.Jcs (u32BE u64BE)

/-! ## Constants -/

/-- Domain string from `crucible-store/src/content_store.rs`. -/
def CONTENT_ID_DOMAIN : String := "crucible.content-object.v1"

/-- Exact 8-byte `CRUCOBJE` magic prefix. -/
def MAGIC : ByteArray :=
  ByteArray.mk #[0x43, 0x52, 0x55, 0x43, 0x4F, 0x42, 0x4A, 0x45]

/-- Current canonical content-envelope format version (`1`). -/
def ENVELOPE_VERSION : UInt32 := 1

/-- Exact 12-byte header prefix (`"CRUCOBJE" || u32be(1)`). -/
def HEADER_PREFIX : ByteArray :=
  ByteArray.mk #[0x43, 0x52, 0x55, 0x43, 0x4F, 0x42, 0x4A, 0x45, 0x00, 0x00, 0x00, 0x01]

/-- Maximum encoded envelope size (64 MiB). -/
def MAX_ENVELOPE_BYTES : Nat := 64 * 1024 * 1024

/-- Maximum schema-name length in bytes (128). -/
def MAX_SCHEMA_NAME_BYTES : Nat := 128

/-- Maximum child role length in bytes (256). -/
def MAX_CHILD_ROLE_BYTES : Nat := 256

/-- Maximum encoded child `ContentId` length in bytes (160). -/
def MAX_CONTENT_ID_BYTES : Nat := 160

/-- Maximum children per envelope (65536). -/
def MAX_CHILDREN : Nat := 65536

/-! ## Byte helpers -/

/-- Encodes a `UInt16` in big-endian byte order (2 bytes). -/
def u16BE (v : UInt16) : ByteArray :=
  ByteArray.mk #[((v >>> 8) &&& 0xFF).toUInt8, (v &&& 0xFF).toUInt8]

/-- Unsigned lexicographic byte-array comparison matching Rust `&[u8]::cmp`. -/
def cmpBytes (a b : ByteArray) : Ordering :=
  let rec go (i fuel : Nat) : Ordering :=
    match fuel with
    | 0 => compare a.size b.size
    | f + 1 =>
      if ha : i < a.size then
        if hb : i < b.size then
          let ba := a[i]
          let bb := b[i]
          if ba < bb then .lt
          else if bb < ba then .gt
          else go (i + 1) f
        else
          .gt
      else if i < b.size then
        .lt
      else
        .eq
  go 0 (min a.size b.size + 1)

/-- Returns the canonical `u8` tag (`0..13`) matching `ObjectKind::to_tag`. -/
def objectKindToTag : ObjectKind → UInt8
  | .campaignFact => 0
  | .campaignSnapshot => 1
  | .merkleNode => 2
  | .scenario => 3
  | .configuration => 4
  | .policy => 5
  | .exactManifest => 6
  | .ramExtent => 7
  | .diskExtent => 8
  | .deviceState => 9
  | .observation => 10
  | .finding => 11
  | .projection => 12
  | .trace => 13

/-- Parses a canonical `u8` tag (`0..13`) matching `ObjectKind::from_tag`. -/
def objectKindFromTag? : UInt8 → Option ObjectKind
  | 0 => some .campaignFact
  | 1 => some .campaignSnapshot
  | 2 => some .merkleNode
  | 3 => some .scenario
  | 4 => some .configuration
  | 5 => some .policy
  | 6 => some .exactManifest
  | 7 => some .ramExtent
  | 8 => some .diskExtent
  | 9 => some .deviceState
  | 10 => some .observation
  | 11 => some .finding
  | 12 => some .projection
  | 13 => some .trace
  | _ => none

/-- Parses a canonical wire tag string matching `ObjectKind::parse`. -/
def objectKindParse? : String → Option ObjectKind
  | "campaign-fact" => some .campaignFact
  | "campaign-snapshot" => some .campaignSnapshot
  | "merkle-node" => some .merkleNode
  | "scenario" => some .scenario
  | "configuration" => some .configuration
  | "policy" => some .policy
  | "exact-manifest" => some .exactManifest
  | "ram-extent" => some .ramExtent
  | "disk-extent" => some .diskExtent
  | "device-state" => some .deviceState
  | "observation" => some .observation
  | "finding" => some .finding
  | "projection" => some .projection
  | "trace" => some .trace
  | _ => none

/-! ## `ContentId::for_bytes` and `ContentId` codec -/

/-- Builds the exact BLAKE3 preimage from `content_store.rs::content_hasher`. -/
def contentIdPreimage (kind : ObjectKind) (schemaVersion : UInt32) (bytes : ByteArray) :
    ByteArray :=
  let domBytes := CONTENT_ID_DOMAIN.toUTF8
  let kindBytes := kind.tag.toUTF8
  u64BE domBytes.size.toUInt64
    ++ domBytes
    ++ u64BE kindBytes.size.toUInt64
    ++ kindBytes
    ++ u32BE schemaVersion
    ++ u64BE bytes.size.toUInt64
    ++ bytes

/-- Computes the exact 32-byte BLAKE3 digest for `ContentId::for_bytes`. -/
def contentIdForBytes (kind : ObjectKind) (schemaVersion : UInt32) (bytes : ByteArray) :
    Blake3Digest :=
  hash (contentIdPreimage kind schemaVersion bytes)

/-- Domain-separated logical object identity matching `crucible_store::ContentId`. -/
structure ContentId where
  kind : ObjectKind
  schemaVersion : UInt32
  digest : Blake3Digest
  deriving BEq, DecidableEq

namespace ContentId

/-- Computes `ContentId::for_bytes(kind, schemaVersion, bytes)`. -/
def forBytes (kind : ObjectKind) (schemaVersion : UInt32) (bytes : ByteArray) : ContentId :=
  { kind, schemaVersion, digest := contentIdForBytes kind schemaVersion bytes }

/-- Renders the canonical `kind.schema.digest` text representation. -/
def encode (id : ContentId) : String :=
  s!"{id.kind.tag}.{id.schemaVersion.toNat}.{id.digest.toHex}"

/-- Encodes the canonical 37-byte order-preserving key (`to_fixed_bytes`). -/
def toFixedBytes (id : ContentId) : ByteArray :=
  (ByteArray.mk #[objectKindToTag id.kind]) ++ u32BE id.schemaVersion ++ id.digest.bytes

/-- Parses a canonical `kind.schema.digest` string, enforcing exact canonical
round-trip equality (`parsed.encode == value`). -/
def parse? (value : String) : Option ContentId :=
  match value.splitOn "." with
  | [kindStr, verStr, digestStr] => do
    let kind ← objectKindParse? kindStr
    let verNat ← verStr.toNat?
    if verNat ≥ 2 ^ 32 then none
    let schemaVersion := UInt32.ofNat verNat
    let digest ← Blake3Digest.ofHex? digestStr
    let parsed : ContentId := { kind, schemaVersion, digest }
    if parsed.encode = value then some parsed else none
  | _ => none

/-- Exact `Ord` comparison matching Rust's derived `Ord` on `ContentId`
(`kind`, then `schema_version`, then `digest`). -/
def cmp (a b : ContentId) : Ordering :=
  match compare (objectKindToTag a.kind) (objectKindToTag b.kind) with
  | .eq =>
    match compare a.schemaVersion b.schemaVersion with
    | .eq => cmpBytes a.digest.bytes b.digest.bytes
    | ord => ord
  | ord => ord

end ContentId

instance : Repr ContentId where
  reprPrec id _ := s!"ContentId({id.encode})"

/-! ## `CRUCOBJE` v1 binary envelope -/

/-- Errors returned when constructing or decoding a `CRUCOBJE` envelope. -/
inductive EnvelopeError where
  | truncated
  | trailingBytes
  | incompatible
  | invalidIdentifier
  | invalidContentId
  | nonCanonicalChildren
  | limitExceeded (limit : String)
  | nonCanonical
  deriving DecidableEq, Repr, BEq

/-- Validates a schema name or child role identifier matching
`validate_identifier` in `content_envelope.rs`. -/
def validateIdentifier (value : String) (maximum : Nat) : Bool :=
  let bs := value.toUTF8
  if bs.size = 0 || bs.size > maximum then
    false
  else
    bs.data.all fun b =>
      (0x30 ≤ b && b ≤ 0x39)
        || (0x41 ≤ b && b ≤ 0x5A)
        || (0x61 ≤ b && b ≤ 0x7A)
        || b = 0x2E -- '.'
        || b = 0x5F -- '_'
        || b = 0x2D -- '-'
        || b = 0x2F -- '/'
        || b = 0x3A -- ':'

/-- One role-tagged child content reference matching `ContentChild`. -/
structure ContentChild where
  role : String
  id : ContentId
  deriving BEq, DecidableEq, Repr

namespace ContentChild

/-- Exact `Ord` comparison matching Rust's `#[derive(Ord)]` on `ContentChild`
(`role` by UTF-8 bytes, then `id`). -/
def cmp (a b : ContentChild) : Ordering :=
  match cmpBytes a.role.toUTF8 b.role.toUTF8 with
  | .eq => ContentId.cmp a.id b.id
  | ord => ord

/-- Constructs a validated `ContentChild`. -/
def new (role : String) (id : ContentId) : Except EnvelopeError ContentChild :=
  if validateIdentifier role MAX_CHILD_ROLE_BYTES then
    .ok { role, id }
  else
    .error .invalidIdentifier

end ContentChild

/-- Removes duplicate adjacent entries from an already-sorted child list. -/
def dedupSortedChildren : List ContentChild → List ContentChild
  | [] => []
  | [x] => [x]
  | x :: y :: rest =>
    if x = y then dedupSortedChildren (y :: rest)
    else x :: dedupSortedChildren (y :: rest)

/-- Sorts and deduplicates children into the canonical `BTreeSet<ContentChild>` order. -/
def canonicalizeChildren (children : List ContentChild) : List ContentChild :=
  dedupSortedChildren (children.mergeSort fun a b => ContentChild.cmp a b != .gt)

/-- Canonical generic content envelope matching `crucible_store::ContentEnvelope`. -/
structure ContentEnvelope where
  schemaName : String
  schemaVersion : UInt32
  /-- Strictly ascending, duplicate-free child table in `ContentChild.cmp` order. -/
  children : List ContentChild
  body : ByteArray
  deriving BEq, DecidableEq

namespace ContentEnvelope

/-- Encodes `u16be(bs.size) || bs`. -/
def putShortBytes (bs : ByteArray) : ByteArray :=
  u16BE bs.size.toUInt16 ++ bs

/-- Encodes the body of a `ContentEnvelope` after the 12-byte `HEADER_PREFIX`. -/
def encodePayload (env : ContentEnvelope) : ByteArray :=
  let out :=
    putShortBytes env.schemaName.toUTF8
      ++ u32BE env.schemaVersion
      ++ u32BE env.children.length.toUInt32
  let out := env.children.foldl
    (fun acc child =>
      acc ++ putShortBytes child.role.toUTF8 ++ putShortBytes child.id.encode.toUTF8)
    out
  out ++ u64BE env.body.size.toUInt64 ++ env.body

/-- Returns canonical `CRUCOBJE` v1 bytes. -/
def encode (env : ContentEnvelope) : ByteArray :=
  HEADER_PREFIX ++ env.encodePayload

/-- Constructs a validated canonical `ContentEnvelope`, sorting and
deduplicating `children` just like Rust's `BTreeSet<ContentChild>`. -/
def new
    (schemaName : String)
    (schemaVersion : UInt32)
    (children : List ContentChild)
    (body : ByteArray) : Except EnvelopeError ContentEnvelope := do
  if !validateIdentifier schemaName MAX_SCHEMA_NAME_BYTES then
    throw .invalidIdentifier
  if schemaVersion = 0 then
    throw .incompatible
  for child in children do
    if !validateIdentifier child.role MAX_CHILD_ROLE_BYTES then
      throw .invalidIdentifier
  let sorted := canonicalizeChildren children
  if sorted.length > MAX_CHILDREN then
    throw (.limitExceeded "child-count")
  let env : ContentEnvelope := { schemaName, schemaVersion, children := sorted, body }
  if env.encode.size > MAX_ENVELOPE_BYTES then
    throw (.limitExceeded "encoded-byte-count")
  return env

/-- Computes `ContentEnvelope::content_id(kind)`. -/
def contentId (env : ContentEnvelope) (kind : ObjectKind) : ContentId :=
  ContentId.forBytes kind env.schemaVersion env.encode

private def takeBytes (bs : ByteArray) (pos len : Nat) :
    Except EnvelopeError (ByteArray × Nat) :=
  if pos + len ≤ bs.size then
    .ok (bs.extract pos (pos + len), pos + len)
  else
    .error .truncated

private def readU16BE (bs : ByteArray) (pos : Nat) : Except EnvelopeError (UInt16 × Nat) := do
  let (s, pos) ← takeBytes bs pos 2
  if h : s.size = 2 then
    let b0 := (s[0]'(by omega)).toUInt16
    let b1 := (s[1]'(by omega)).toUInt16
    return ((b0 <<< 8) ||| b1, pos)
  else
    throw .truncated

private def readU32BE (bs : ByteArray) (pos : Nat) : Except EnvelopeError (UInt32 × Nat) := do
  let (s, pos) ← takeBytes bs pos 4
  if h : s.size = 4 then
    let b0 := (s[0]'(by omega)).toUInt32
    let b1 := (s[1]'(by omega)).toUInt32
    let b2 := (s[2]'(by omega)).toUInt32
    let b3 := (s[3]'(by omega)).toUInt32
    return ((b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3, pos)
  else
    throw .truncated

private def readU64BE (bs : ByteArray) (pos : Nat) : Except EnvelopeError (UInt64 × Nat) := do
  let (s, pos) ← takeBytes bs pos 8
  if h : s.size = 8 then
    let b0 := (s[0]'(by omega)).toUInt64
    let b1 := (s[1]'(by omega)).toUInt64
    let b2 := (s[2]'(by omega)).toUInt64
    let b3 := (s[3]'(by omega)).toUInt64
    let b4 := (s[4]'(by omega)).toUInt64
    let b5 := (s[5]'(by omega)).toUInt64
    let b6 := (s[6]'(by omega)).toUInt64
    let b7 := (s[7]'(by omega)).toUInt64
    return (
      (b0 <<< 56) ||| (b1 <<< 48) ||| (b2 <<< 40) ||| (b3 <<< 32)
        ||| (b4 <<< 24) ||| (b5 <<< 16) ||| (b6 <<< 8) ||| b7,
      pos
    )
  else
    throw .truncated

private def readShortString (bs : ByteArray) (pos maximum : Nat) (limitName : String) :
    Except EnvelopeError (String × Nat) := do
  let (len16, pos) ← readU16BE bs pos
  let len := len16.toNat
  if len > maximum then
    throw (.limitExceeded limitName)
  let (raw, pos) ← takeBytes bs pos len
  match String.fromUTF8? raw with
  | some s => return (s, pos)
  | none => throw .invalidIdentifier

private def decodeChildrenLoop
    (bs : ByteArray) (pos remaining : Nat) (prev : Option ContentChild)
    (acc : Array ContentChild) : Except EnvelopeError (Array ContentChild × Nat) :=
  match remaining with
  | 0 => .ok (acc, pos)
  | r + 1 => do
    let (role, pos) ← readShortString bs pos MAX_CHILD_ROLE_BYTES "child-role-bytes"
    let (encodedId, pos) ← readShortString bs pos MAX_CONTENT_ID_BYTES "content-id-bytes"
    let id ←
      match ContentId.parse? encodedId with
      | some parsed => .ok parsed
      | none => .error .invalidContentId
    let child ← ContentChild.new role id
    match prev with
    | some prior =>
      if ContentChild.cmp prior child != .lt then
        throw .nonCanonicalChildren
    | none => pure ()
    decodeChildrenLoop bs pos r (some child) (acc.push child)

/-- Decodes one strict canonical `CRUCOBJE` v1 envelope, matching
`ContentEnvelope::from_canonical_bytes`. -/
def decode (bs : ByteArray) : Except EnvelopeError ContentEnvelope := do
  if bs.size > MAX_ENVELOPE_BYTES then
    throw (.limitExceeded "encoded-byte-count")
  let (magic, pos) ← takeBytes bs 0 MAGIC.size
  let (version, pos) ← readU32BE bs pos
  if magic != MAGIC || version != ENVELOPE_VERSION then
    throw .incompatible
  let (schemaName, pos) ← readShortString bs pos MAX_SCHEMA_NAME_BYTES "schema-name-bytes"
  let (schemaVersion, pos) ← readU32BE bs pos
  let (childCount32, pos) ← readU32BE bs pos
  let childCount := childCount32.toNat
  if childCount > MAX_CHILDREN then
    throw (.limitExceeded "child-count")
  let (childrenArr, pos) ← decodeChildrenLoop bs pos childCount none #[]
  let (bodyLen64, pos) ← readU64BE bs pos
  let bodyLen := bodyLen64.toNat
  if bodyLen > bs.size - pos then
    throw .truncated
  let (body, pos) ← takeBytes bs pos bodyLen
  if pos != bs.size then
    throw .trailingBytes
  let env ← ContentEnvelope.new schemaName schemaVersion childrenArr.toList body
  if env.encode != bs then
    throw .nonCanonical
  return env

end ContentEnvelope

/-! ## Magic, version, and digest theorems -/

/-- `MAGIC` is exactly 8 bytes (`"CRUCOBJE"`). -/
theorem magic_size : MAGIC.size = 8 := rfl

/-- The canonical `CRUCOBJE` envelope version is `1`. -/
theorem envelope_version_is_one : ENVELOPE_VERSION = 1 := rfl

/-- `HEADER_PREFIX` is exactly 12 bytes (`MAGIC || u32be(1)`). -/
theorem header_prefix_eq : HEADER_PREFIX = MAGIC ++ u32BE ENVELOPE_VERSION := by
  decide

/-- `contentIdForBytes` always returns a 32-byte BLAKE3 digest. -/
theorem contentIdForBytes_size (kind : ObjectKind) (ver : UInt32) (bytes : ByteArray) :
    (contentIdForBytes kind ver bytes).bytes.size = 32 :=
  hash_size _

/-- `ContentId.forBytes` always carries a 32-byte digest. -/
theorem contentId_forBytes_digest_size (kind : ObjectKind) (ver : UInt32) (bytes : ByteArray) :
    (ContentId.forBytes kind ver bytes).digest.bytes.size = 32 :=
  hash_size _

/-- Every encoded `ContentEnvelope` is at least 12 bytes long (`HEADER_PREFIX`). -/
theorem encode_size_ge_header (env : ContentEnvelope) : 12 ≤ env.encode.size := by
  unfold ContentEnvelope.encode
  have hsz : HEADER_PREFIX.size = 12 := rfl
  rw [ByteArray.size_append, hsz]
  omega

/-- Every encoded `ContentEnvelope` begins with the exact 12-byte header
`"CRUCOBJE" || u32be(1)`. -/
theorem encode_prefix_magic_and_version (env : ContentEnvelope) (i : Nat) (hi : i < 12) :
    env.encode[i]'(by have := encode_size_ge_header env; omega) =
      HEADER_PREFIX[i]'(by change i < 12; exact hi) := by
  unfold ContentEnvelope.encode
  exact ByteArray.getElem_append_left (by change i < 12; exact hi)

/-- Decoding an empty buffer fails closed with `.truncated`. -/
theorem decode_rejects_empty :
    ContentEnvelope.decode ByteArray.empty = .error .truncated := rfl

/-- Decoding a 12-byte buffer with wrong magic fails closed with `.incompatible`. -/
theorem decode_rejects_wrong_magic :
    ContentEnvelope.decode
      (ByteArray.mk #[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]) =
        .error .incompatible := rfl

/-- Decoding a 12-byte buffer with unsupported envelope version `2` fails closed
with `.incompatible`. -/
theorem decode_rejects_wrong_version :
    ContentEnvelope.decode
      (ByteArray.mk #[0x43, 0x52, 0x55, 0x43, 0x4F, 0x42, 0x4A, 0x45, 0x00, 0x00, 0x00, 0x02]) =
        .error .incompatible := rfl

end Crucible.Codec.ContentEnvelope
