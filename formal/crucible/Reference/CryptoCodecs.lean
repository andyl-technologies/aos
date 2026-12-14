import Crucible.Codec.Cbor
import Crucible.Codec.ContentEnvelope
import Crucible.Codec.Jcs
import Crucible.Core.RngExec
import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Ram.MerkleExec
import Reference.Json
import Reference.Run

/-!
# Reference commands for Part 4A crypto, RNG, canonical codecs, and RAM Merkle

Exposes four vector commands:

* `crypto-blake3` — official BLAKE3 KAT vectors (0..65536 bytes, keyed hash,
  key derivation) and 4-lane SplitMix64 `StableHasher` / `MaterialHash`.
* `rng-exec` — concrete `keyed-blake3-v2` `DecisionRng` and `DecisionStream`
  (world key, stream key, stream seed, counter `drawAt`, event `drawAt`).
* `codecs-exec` — RFC 8785 JCS canonical JSON with UTF-16 BMP/supplementary
  sorting, `"CNP/1\0"` framing, deterministic CBOR round-trips, `CRUCOBJE` v1
  content envelopes, and `ContentId::for_bytes`.
* `ram-merkle-exec` — concrete `PageDigest`, `leafDigest`, `emptyLeafDigest`,
  `innerDigest`, `RegionTree`, `TopologyDigest`, and scoped `RamRootDigest`.
-/

open Lean
open Crucible.Crypto.Blake3
open Crucible.Crypto.StableHasher
open Crucible.Codec.Jcs
open Crucible.Codec.Cbor
open Crucible.Codec.ContentEnvelope
open Crucible.Core.RngExec
open Crucible.Ram.MerkleExec

namespace Reference.CryptoCodecs

/-! ## Shared byte/input helpers -/

/-- Generates the official BLAKE3 KAT input sequence of length `len` where
byte `i` is `(i % 251) : UInt8`. -/
private def blake3KatInput (len : Nat) : ByteArray :=
  Id.run do
    let mut arr : Array UInt8 := Array.mkEmpty len
    for i in [:len] do
      arr := arr.push (UInt8.ofNat (i % 251))
    return ByteArray.mk arr

/-- Decodes bytes from one of `*_hex`, `*_text`, `kat_len`, or `zero_len`. -/
private def parseBytesField (j : Json) (hexKey textKey : String) : Except String ByteArray := do
  if let some h := fieldOpt String j hexKey then
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{hexKey}'"
  else if let some t := fieldOpt String j textKey then
    return t.toUTF8
  else if let some katLen := fieldOpt Nat j "kat_len" then
    return blake3KatInput katLen
  else if let some zeroLen := fieldOpt Nat j "zero_len" then
    return ByteArray.mk (Array.replicate zeroLen (0 : UInt8))
  else
    return ByteArray.empty

/-- Formats a `UInt64` as 16 lowercase hexadecimal characters. -/
private def u64ToHex (v : UInt64) : String :=
  bytesToHex (u64BE v)

private def parseObjectKind (s : String) : Except String Crucible.Core.Digest.ObjectKind :=
  match objectKindParse? s with
  | some k => .ok k
  | none => .error s!"unknown object kind '{s}'"

/-! ## `crypto-blake3` command -/

private def runCryptoBlake3 (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "blake3_hash" =>
    let data ← parseBytesField input "input_hex" "input_text"
    let d := Crucible.Crypto.Blake3.hash data
    return Json.mkObj
      [("len", Json.num data.size),
       ("digest_hex", Json.str d.toHex)]
  | "blake3_keyed_hash" =>
    let key ← parseBytesField input "key_hex" "key_text"
    let data ← parseBytesField input "input_hex" "input_text"
    let d := keyedHash key data
    return Json.mkObj
      [("key_len", Json.num key.size),
       ("len", Json.num data.size),
       ("digest_hex", Json.str d.toHex)]
  | "blake3_derive_key" =>
    let ctx ← field String input "context"
    let data ← parseBytesField input "input_hex" "input_text"
    let d := deriveKey ctx data
    return Json.mkObj
      [("context", Json.str ctx),
       ("len", Json.num data.size),
       ("digest_hex", Json.str d.toHex)]
  | "stable_hasher" =>
    let ops := items input "ops"
    let mut h := StableHasher.new
    for entry in ops do
      let kind ← field String entry "kind"
      match kind with
      | "tag" =>
        let v ← field String entry "value"
        h := h.writeTag v
      | "u64" =>
        let v ← field Nat entry "value"
        h := h.writeU64 (UInt64.ofNat v)
      | "bool" =>
        let v ← field Bool entry "value"
        h := h.writeBool v
      | "bytes_text" =>
        let v ← field String entry "value"
        h := h.writeBytes v.toUTF8
      | "bytes_hex" =>
        let hex ← field String entry "value"
        match bytesOfHex? hex with
        | some bs => h := h.writeBytes bs
        | none => throw s!"invalid bytes_hex '{hex}'"
      | "hex_bytes" =>
        let hex ← field String entry "value"
        match bytesOfHex? hex with
        | some bs => h := h.writeHexBytes bs
        | none => throw s!"invalid hex_bytes '{hex}'"
      | other => throw s!"unknown stable_hasher op kind '{other}'"
    return Json.mkObj
      [("bytes_written", Json.num h.bytesWritten.toNat),
       ("stable_digest_hex", Json.str h.finish.toHex),
       ("material_hash_hex", Json.str h.finishMaterial.toHex)]
  | "material_content_hash" =>
    let domain ← field String input "domain"
    let material ← parseBytesField input "material_hex" "material_text"
    let mh := contentHashFromCanonicalMaterial domain material
    let mhex := contentHashFromCanonicalHexBytes domain material
    return Json.mkObj
      [("material_hash_hex", Json.str mh.toHex),
       ("hex_bytes_material_hash_hex", Json.str mhex.toHex)]
  | other => .error s!"unknown crypto-blake3 op '{other}'"

/-! ## `rng-exec` command -/

private def runRngExec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "rng_ops" =>
    let rootSeedNat ← field Nat input "root_seed"
    let rootSeed := UInt64.ofNat rootSeedNat
    let domain := fieldOr String input "domain" Crucible.Core.Rng.DECISION_RNG_NAME_HASH_DOMAIN
    let name ← field String input "name"
    let counterPositions := fieldOr (List Nat) input "counter_positions" [0, 1, 2]
    let eventPositions := fieldOr (List Nat) input "event_positions" []
    let rng := DecisionRng.new rootSeed
    let sKey := rng.streamKey domain name
    let sSeed := rng.streamSeedInDomain domain name
    let counterStream := rng.forkInDomain domain name
    let counterDraws := counterPositions.map fun p =>
      let pos := UInt64.ofNat p
      let v := counterStream.drawAt pos
      Json.mkObj
        [("pos", Json.num p),
         ("value", Json.num v.toNat),
         ("value_hex", Json.str (u64ToHex v))]
    let eventDraws ←
      if eventPositions.isEmpty then
        pure []
      else
        let evBytes ← parseBytesField input "event_hex" "event_text"
        let evStream := rng.eventInDomain domain name evBytes
        pure <| eventPositions.map fun p =>
          let pos := UInt64.ofNat p
          let v := evStream.drawAt pos
          Json.mkObj
            [("pos", Json.num p),
             ("value", Json.num v.toNat),
             ("value_hex", Json.str (u64ToHex v))]
    return Json.mkObj
      [("root_seed", Json.num rootSeed.toNat),
       ("domain", Json.str domain),
       ("name", Json.str name),
       ("world_key_hex", Json.str rng.worldKey.toHex),
       ("stream_key_hex", Json.str sKey.toHex),
       ("stream_seed", Json.num sSeed.toNat),
       ("stream_seed_hex", Json.str (u64ToHex sSeed)),
       ("counter_draws", Json.arr counterDraws.toArray),
       ("event_draws", Json.arr eventDraws.toArray)]
  | "advance_check" =>
    let rootSeed := UInt64.ofNat (← field Nat input "root_seed")
    let name ← field String input "name"
    let advance := UInt64.ofNat (← field Nat input "advance_by")
    let stream := (DecisionRng.new rootSeed).fork name
    let advanced := stream.advanceBy advance
    let (nextVal, nextStream) := advanced.nextU64
    let directVal := stream.drawAt advance
    return Json.mkObj
      [("advance_by", Json.num advance.toNat),
       ("direct_value", Json.num directVal.toNat),
       ("advanced_value", Json.num nextVal.toNat),
       ("matches", Json.bool (nextVal == directVal)),
       ("draws_after", Json.num nextStream.draws.toNat)]
  | other => .error s!"unknown rng-exec op '{other}'"

/-! ## `codecs-exec` command -/

private def jcsErrorName : JcsError → String
  | .depthExceeded => "depth_exceeded"
  | .arrayTooLarge => "array_too_large"
  | .objectTooLarge => "object_too_large"
  | .duplicateKey _ => "duplicate_key"
  | .invalidDomain _ => "invalid_domain"

/-- Decodes an explicit JCS AST from JSON so unsorted/duplicate keys and
non-BMP codepoints can be supplied verbatim. -/
private partial def parseJcsValue (j : Json) : Except String JcsValue :=
  match j with
  | .null => .ok .null
  | .bool b => .ok (.bool b)
  | .str s => .ok (.string s)
  | .num n =>
    if n.exponent = 0 then
      .ok (.int n.mantissa)
    else
      .error "floating-point numbers are forbidden in JCS"
  | .arr xs => do
    let items ← xs.toList.mapM parseJcsValue
    return .array items
  | .obj members =>
    -- Support explicit ordered object literal `{"$ordered_object": [[k, v], ...]}`.
    match members.get? "$ordered_object" with
    | some (.arr pairs) => do
      let entries ← pairs.toList.mapM fun pair => do
        let arr ← pair.getArr?
        if h : arr.size = 2 then
          let k ← (arr[0]'(by omega)).getStr?
          let v ← parseJcsValue (arr[1]'(by omega))
          return (k, v)
        else
          throw "expected [key, value] pair in $ordered_object"
      return .object entries
    | _ => do
      let entries ← members.toList.mapM fun (k, v) => do
        let jv ← parseJcsValue v
        return (k, jv)
      return .object entries

/-- Decodes an explicit tagged `CborValue` specification from JSON. -/
private partial def parseCborValue (j : Json) : Except String CborValue := do
  let ty ← field String j "type"
  match ty with
  | "uint" =>
    let n ← field Nat j "value"
    return .uint (UInt64.ofNat n)
  | "nint" =>
    let n ← field Nat j "neg_arg"
    return .nint (UInt64.ofNat n)
  | "bytes" =>
    let hex ← field String j "hex"
    match bytesOfHex? hex with
    | some bs => return .bytes bs
    | none => throw s!"invalid cbor bytes hex '{hex}'"
  | "text" =>
    let s ← field String j "value"
    return .text s
  | "array" =>
    let xs ← (items j "items").mapM parseCborValue
    return .array xs
  | "map" =>
    let pairs ← (items j "entries").mapM fun entry => do
      let k ← entry.getObjVal? "key" >>= parseCborValue
      let v ← entry.getObjVal? "value" >>= parseCborValue
      return (k, v)
    return .map pairs
  | "bool" =>
    let b ← field Bool j "value"
    return .bool b
  | "null" => return .null
  | other => throw s!"unknown cbor type '{other}'"

private def cborErrorName : CborError → String
  | .truncated => "truncated"
  | .trailingBytes => "trailing_bytes"
  | .nonCanonicalLength => "non_canonical_length"
  | .indefiniteLengthUnsupported => "indefinite_length_unsupported"
  | .malformedAdditionalInfo _ => "malformed_additional_info"
  | .unsupportedMajorType _ => "unsupported_major_type"
  | .unsupportedSimpleValue _ => "unsupported_simple_value"
  | .invalidUtf8 => "invalid_utf8"
  | .lengthOverflow => "length_overflow"
  | .fuelExhausted => "fuel_exhausted"

private def envelopeErrorName : EnvelopeError → String
  | .truncated => "truncated"
  | .trailingBytes => "trailing_bytes"
  | .incompatible => "incompatible"
  | .invalidIdentifier => "invalid_identifier"
  | .invalidContentId => "invalid_content_id"
  | .nonCanonicalChildren => "non_canonical_children"
  | .limitExceeded lim => s!"limit_exceeded:{lim}"
  | .nonCanonical => "non_canonical"

private def runCodecsExec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "jcs_canonical" =>
    let valJson ← input.getObjVal? "value"
    let val ← parseJcsValue valJson
    let domain := fieldOr String input "domain" "crucible.node.test.v1"
    match encodeCanonical val with
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (jcsErrorName err))]
    | .ok canonical =>
      let canonicalText := (String.fromUTF8? canonical).getD ""
      match cnpFrameChecked domain canonical, cnpHashChecked domain canonical with
      | .ok framed, .ok digest =>
        return Json.mkObj
          [("ok", Json.bool true),
           ("canonical_text", Json.str canonicalText),
           ("canonical_hex", Json.str (bytesToHex canonical)),
           ("cnp_frame_hex", Json.str (bytesToHex framed)),
           ("cnp_digest_hex", Json.str digest.toHex)]
      | .error err, _ | _, .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (jcsErrorName err))]
  | "jcs_utf16_sort" =>
    let keys := fieldOr (List String) input "keys" []
    let sorted := keys.mergeSort fun a b => leUtf16 a b
    let units := sorted.map fun s =>
      listJson (fun u => Json.num u.toNat) (utf16CodeUnits s)
    return Json.mkObj
      [("sorted_keys", listJson Json.str sorted),
       ("utf16_units", Json.arr units.toArray)]
  | "cbor_roundtrip" =>
    let valJson ← input.getObjVal? "value"
    let val ← parseCborValue valJson
    let encoded := Crucible.Codec.Cbor.encode val
    match Crucible.Codec.Cbor.decode encoded with
    | .ok decoded =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("encoded_hex", Json.str (bytesToHex encoded)),
         ("encoded_len", Json.num encoded.size),
         ("roundtrip_equal", Json.bool (decoded == val))]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("encoded_hex", Json.str (bytesToHex encoded)),
         ("error", Json.str (cborErrorName err))]
  | "cbor_decode_raw" =>
    let hex ← field String input "hex"
    match bytesOfHex? hex with
    | none => throw s!"invalid hex '{hex}'"
    | some bs =>
      match Crucible.Codec.Cbor.decode bs with
      | .ok val =>
        let reencoded := Crucible.Codec.Cbor.encode val
        return Json.mkObj
          [("ok", Json.bool true),
           ("reencoded_hex", Json.str (bytesToHex reencoded)),
           ("canonical_match", Json.bool (reencoded == bs))]
      | .error err =>
        return Json.mkObj
          [("ok", Json.bool false),
           ("error", Json.str (cborErrorName err))]
  | "content_id" =>
    let kindStr ← field String input "kind"
    let kind ← parseObjectKind kindStr
    let schemaVersion := UInt32.ofNat (← field Nat input "schema_version")
    let payload ← parseBytesField input "payload_hex" "payload_text"
    let cid := ContentId.forBytes kind schemaVersion payload
    let parsedOk := ContentId.parse? cid.encode == some cid
    return Json.mkObj
      [("kind", Json.str kind.tag),
       ("schema_version", Json.num schemaVersion.toNat),
       ("digest_hex", Json.str cid.digest.toHex),
       ("encoded", Json.str cid.encode),
       ("fixed_bytes_hex", Json.str (bytesToHex cid.toFixedBytes)),
       ("parse_roundtrip", Json.bool parsedOk)]
  | "content_envelope" =>
    let schemaName ← field String input "schema_name"
    let schemaVersion := UInt32.ofNat (← field Nat input "schema_version")
    let kindStr := fieldOr String input "kind" "campaign-fact"
    let kind ← parseObjectKind kindStr
    let body ← parseBytesField input "body_hex" "body_text"
    let childItems := items input "children"
    let mut children : Array ContentChild := #[]
    for cj in childItems do
      let role ← field String cj "role"
      let ckStr := fieldOr String cj "kind" "campaign-fact"
      let ck ← parseObjectKind ckStr
      let cv := UInt32.ofNat (fieldOr Nat cj "schema_version" 1)
      let cp ← parseBytesField cj "payload_hex" "payload_text"
      let cid := ContentId.forBytes ck cv cp
      match ContentChild.new role cid with
      | .ok ch => children := children.push ch
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (envelopeErrorName err))]
    match ContentEnvelope.new schemaName schemaVersion children.toList body with
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (envelopeErrorName err))]
    | .ok env =>
      let encoded := env.encode
      let roundtrip :=
        match ContentEnvelope.decode encoded with
        | .ok decoded => decoded == env
        | .error _ => false
      let envId := env.contentId kind
      return Json.mkObj
        [("ok", Json.bool true),
         ("encoded_len", Json.num encoded.size),
         ("encoded_hex", Json.str (bytesToHex encoded)),
         ("roundtrip_equal", Json.bool roundtrip),
         ("child_roles_sorted", listJson (fun c => Json.str c.role) env.children),
         ("content_id", Json.str envId.encode),
         ("digest_hex", Json.str envId.digest.toHex)]
  | "content_envelope_decode_raw" =>
    let hex ← field String input "hex"
    match bytesOfHex? hex with
    | none => throw s!"invalid hex '{hex}'"
    | some bs =>
      match ContentEnvelope.decode bs with
      | .ok env =>
        return Json.mkObj
          [("ok", Json.bool true),
           ("schema_name", Json.str env.schemaName),
           ("schema_version", Json.num env.schemaVersion.toNat),
           ("child_count", Json.num env.children.length)]
      | .error err =>
        return Json.mkObj
          [("ok", Json.bool false),
           ("error", Json.str (envelopeErrorName err))]
  | other => .error s!"unknown codecs-exec op '{other}'"

/-! ## `ram-merkle-exec` command -/

private def ramErrorName : RamExecError → String
  | .invalidLength => "invalid_length"
  | .outOfRange => "out_of_range"
  | .invalidRegionId => "invalid_region_id"
  | .invalidOrder => "invalid_order"
  | .resourceLimit => "resource_limit"
  | .overflow => "overflow"
  | .invalidEncoding => "invalid_encoding"

private def parseRegionClass (s : String) : Except String RegionClass :=
  match s with
  | "mutable_main" => .ok .mutableMain
  | "mutable_device" => .ok .mutableDevice
  | "immutable_image" => .ok .immutableImage
  | "continuation_private" => .ok .continuationPrivate
  | other => .error s!"unknown region class '{other}'"

private def runRamMerkleExec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "page_and_node_digests" =>
    let pageBytes ← parseBytesField input "page_hex" "page_text"
    let height := UInt32.ofNat (fieldOr Nat input "height" 1)
    match PageDigest.hash pageBytes with
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
    | .ok pd =>
      let ld := leafDigest pd
      let ed := emptyLeafDigest
      match innerDigest height ld ed with
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
      | .ok ind =>
        return Json.mkObj
          [("ok", Json.bool true),
           ("page_len", Json.num pageBytes.size),
           ("page_digest_hex", Json.str pd.toHex),
           ("leaf_digest_hex", Json.str ld.toHex),
           ("empty_leaf_digest_hex", Json.str ed.toHex),
           ("inner_digest_hex", Json.str ind.toHex)]
  | "region_tree_zeroed" =>
    let logicalLength := UInt64.ofNat (← field Nat input "logical_length")
    match RegionTree.zeroed logicalLength with
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
    | .ok tree =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("logical_length", Json.num tree.geometry.logicalLength.toNat),
         ("page_count", Json.num tree.geometry.pageCount.toNat),
         ("height", Json.num tree.geometry.height.toNat),
         ("root_node_hex", Json.str tree.rootNode.toHex),
         ("region_tree_digest_hex", Json.str tree.rootDigest.toHex)]
  | "region_tree_pages" =>
    let logicalLength := UInt64.ofNat (← field Nat input "logical_length")
    let pageJsons := items input "pages"
    let mut pageDigests : Array PageDigest := #[]
    for pj in pageJsons do
      let bytes ← parseBytesField pj "hex" "text"
      match PageDigest.hash bytes with
      | .ok pd => pageDigests := pageDigests.push pd
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
    match RegionTree.fromPageDigests logicalLength pageDigests with
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
    | .ok tree =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("logical_length", Json.num tree.geometry.logicalLength.toNat),
         ("page_count", Json.num tree.geometry.pageCount.toNat),
         ("height", Json.num tree.geometry.height.toNat),
         ("page_digests_hex", listJson (fun d => Json.str d.toHex) pageDigests.toList),
         ("root_node_hex", Json.str tree.rootNode.toHex),
         ("region_tree_digest_hex", Json.str tree.rootDigest.toHex)]
  | "topology_and_roots" =>
    let regionJsons := items input "regions"
    let mut descs : Array RegionDescriptor := #[]
    let mut treesById : Array (String × RegionTreeDigest) := #[]
    for rj in regionJsons do
      let id ← field String rj "id"
      let cls ← field String rj "class" >>= parseRegionClass
      let len := UInt64.ofNat (← field Nat rj "logical_length")
      let desc ←
        match RegionDescriptor.new id cls len with
        | .ok d => pure d
        | .error err =>
          return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
      descs := descs.push desc
      let treeRes ←
        match (rj.getObjVal? "pages").toOption with
        | some (.arr pjs) => do
          let mut pds : Array PageDigest := #[]
          for pj in pjs do
            let bs ← parseBytesField pj "hex" "text"
            match PageDigest.hash bs with
            | .ok pd => pds := pds.push pd
            | .error err => throw (ramErrorName err)
          pure (RegionTree.fromPageDigests len pds)
        | _ => pure (RegionTree.zeroed len)
      match treeRes with
      | .ok t => treesById := treesById.push (id, t.rootDigest)
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
    match Topology.new descs.toList with
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (ramErrorName err))]
    | .ok top =>
      let lookupTree (id : String) : Except String RegionTreeDigest :=
        match treesById.find? (fun p => p.1 == id) with
        | some (_, d) => .ok d
        | none => .error s!"missing tree for region '{id}'"
      let orderedRoots ← top.regions.mapM fun r => do
        let d ← lookupTree r.id
        return (r, d)
      let scopeRoot (sc : Scope) : Except String String := do
        let selected := (orderedRoots.filter fun (r, _) => sc.includes r.regionClass).map (·.2)
        match computeRamRootDigest top sc selected with
        | .ok rd => .ok rd.toHex
        | .error err => .error (ramErrorName err)
      let execHex ← scopeRoot .execution
      let exactHex ← scopeRoot .exact
      let lifeHex ← scopeRoot .lifecycle
      return Json.mkObj
        [("ok", Json.bool true),
         ("sorted_region_ids", listJson (fun r => Json.str r.id) top.regions),
         ("total_logical_bytes", Json.num top.totalLength.toNat),
         ("topology_digest_hex", Json.str top.digest.toHex),
         ("region_tree_digests",
           listJson (fun (r, d) =>
             Json.mkObj [("id", Json.str r.id), ("digest_hex", Json.str d.toHex)]) orderedRoots),
         ("ram_root_execution_hex", Json.str execHex),
         ("ram_root_exact_hex", Json.str exactHex),
         ("ram_root_lifecycle_hex", Json.str lifeHex)]
  | other => .error s!"unknown ram-merkle-exec op '{other}'"

/-- Vector commands exported by `Reference.CryptoCodecs`. -/
def commands : List Reference.Command :=
  [("crypto-blake3", runCryptoBlake3),
   ("rng-exec", runRngExec),
   ("codecs-exec", runCodecsExec),
   ("ram-merkle-exec", runRamMerkleExec)]

end Reference.CryptoCodecs
