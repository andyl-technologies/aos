import Lean.Data.Json
import Terrane.Chunker
import Terrane.Content

/-!
# Reference commands: Content

`chunk` runs the chunker and `content` stores and reads back one file. Both
take the profile as numbers, so vectors use small profiles whose chunks fit
on a line. The answers come from `Terrane.Chunker` and `Terrane.Content`;
this module only reads the JSON, builds the test inputs it describes, and
prints the result.

## Shared input shapes

```text
PROFILE: {"min": N, "target": N, "max": N, "maskSmall": WORD, "maskLarge": WORD, "gear": GEAR}
WORD:    a 64-bit word as 16 hex digits
GEAR:    {"table": [WORD, ... 256 entries]} | {"splitmix": SEED}
BYTES:   HEX
       | {"repeat": HEX, "count": N}      the pattern, N times
       | {"random": SEED, "count": N}     N pseudo-random bytes
       | {"concat": [BYTES, ...]}
```

The test generator is SplitMix64. Output `i` (from 0) of seed `s` is

```text
z = s + (i + 1) * 0x9E3779B97F4A7C15
z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
z = (z ^ (z >> 27)) * 0x94D049BB133111EB
z ^ (z >> 31)
```

with all arithmetic modulo 2^64. `{"splitmix": s}` is the gear table whose
entry for byte `b` is output `b`. `{"random": s, "count": n}` is the low
eight bits of outputs 0 to n-1. Neither is part of Terrane; they only make
vectors short.
-/

open Lean Terrane

namespace Reference.Content

/-! ## Reading inputs -/

/-- SplitMix64: output `index` of `seed`. -/
def splitmix (seed index : UInt64) : UInt64 :=
  let z := seed + (index + 1) * 0x9E3779B97F4A7C15
  let z := (z ^^^ (z >>> 30)) * 0xBF58476D1CE4E5B9
  let z := (z ^^^ (z >>> 27)) * 0x94D049BB133111EB
  z ^^^ (z >>> 31)

/-- One hex digit's value. -/
def nibble (c : Char) : Except String Nat :=
  if '0' ≤ c ∧ c ≤ '9' then pure (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then pure (c.toNat - 'a'.toNat + 10)
  else throw s!"not a lowercase hex digit: {c}"

/-- Hex text as bytes. -/
def unhex (text : String) : Except String ByteArray := do
  let rec go (chars : List Char) (acc : ByteArray) : Except String ByteArray :=
    match chars with
    | [] => pure acc
    | [_] => throw "odd number of hex digits"
    | hi :: lo :: rest => do go rest (acc.push (UInt8.ofNat ((← nibble hi) * 16 + (← nibble lo))))
  go text.toList ByteArray.empty

/-- Bytes as hex text. -/
def hex (bytes : Bytes) : String :=
  let digit (n : UInt8) : Char := "0123456789abcdef".toList.getD n.toNat '0'
  String.ofList (bytes.flatMap fun (b : UInt8) => [digit (b >>> 4), digit (b &&& 15)])

/-- A 64-bit word from 16 hex digits. -/
def word (j : Json) : Except String UInt64 := do
  let bytes ← unhex (← j.getStr?)
  if bytes.size ≠ 8 then throw "a word is 16 hex digits"
  return bytes.foldl (fun acc b => (acc <<< 8) + b.toUInt64) 0

/-- A `BYTES` description as a byte array. -/
partial def bytesOf (j : Json) : Except String ByteArray := do
  match j with
  | .str text => unhex text
  | _ =>
    if let .ok pattern := j.getObjValAs? String "repeat" then
      let unit ← unhex pattern
      let count ← j.getObjValAs? Nat "count"
      return Nat.fold count (fun _ _ acc => acc ++ unit) ByteArray.empty
    else if let .ok seed := j.getObjValAs? Nat "random" then
      let count ← j.getObjValAs? Nat "count"
      return Nat.fold count
        (fun i _ acc => acc.push (splitmix (UInt64.ofNat seed) (UInt64.ofNat i)).toUInt8)
        ByteArray.empty
    else
      let parts ← j.getObjValAs? (Array Json) "concat"
      parts.foldlM (fun acc part => return acc ++ (← bytesOf part)) ByteArray.empty

/-- A `GEAR` description as a table. -/
def gearOf (j : Json) : Except String (UInt8 → UInt64) := do
  if let .ok seed := j.getObjValAs? Nat "splitmix" then
    return fun b => splitmix (UInt64.ofNat seed) b.toUInt64
  let entries ← (← j.getObjValAs? (Array Json) "table").mapM word
  if entries.size ≠ 256 then throw "a gear table has 256 entries"
  return fun b => entries.getD b.toNat 0

/-- A `PROFILE`. A profile that is not well-formed is an error. -/
def profileOf (j : Json) : Except String Chunker.Profile := do
  let profile : Chunker.Profile := {
    min := ← j.getObjValAs? Nat "min"
    target := ← j.getObjValAs? Nat "target"
    max := ← j.getObjValAs? Nat "max"
    maskSmall := ← word (← j.getObjVal? "maskSmall")
    maskLarge := ← word (← j.getObjVal? "maskLarge")
    gear := ← gearOf (← j.getObjVal? "gear")
  }
  if decide profile.WellFormed then return profile
  else throw "profile is not well-formed: need 0 < min <= target <= max and min < max"

/-! ## `chunk`: chunk lengths

```text
input:  {"profile": PROFILE, "bytes": BYTES}
output: {"size": N, "lengths": [N, ...]}
```

`lengths` are the lengths of `Chunker.chunk profile bytes`, in order,
computed by `Chunker.chunkLengths`. -/

namespace Chunk

/-- The `chunk` command. -/
def run (j : Json) : Except String Json := do
  let profile ← profileOf (← j.getObjVal? "profile")
  let bytes ← bytesOf (← j.getObjVal? "bytes")
  return Json.mkObj [("size", toJson bytes.size),
    ("lengths", toJson (Chunker.chunkLengths profile bytes))]

end Chunk

/-! ## `content`: store a file and read it back

```text
input:  {"profile": PROFILE, "bytes": BYTES,
         "split": [N, ...],                         optional
         "tamper": {"object": I, "bytes": BYTES},   optional
         "range": {"offset": N, "length": N}}       optional
output: {"ref": {"inline": ID} | {"chunked": ID},
         "objects": [{"kind": "chunk" | "manifest", "id": ID, "length": N}, ...],
         "read": HEX | null,
         "range": HEX | null}
ID:     "chunk:" HEX | {"manifest": {"size": N, "chunks": [[ID, N], ...]}}
```

`ref` and `objects` are `Content.store`. With `split`, they are instead a
hand-made manifest whose chunks have the given lengths, the last taking what
is left: a manifest a correct writer produces only when the lengths are the
canonical ones. With `tamper`, the body of object `I` is then replaced, its
id kept. `read` is `Content.read` of `ref` from those objects, and `range`,
present when asked for, is `Content.readRange`. `null` is a refused read.

The hash is symbolic: an id is printed as the kind and the content it names,
a chunk's bytes or a manifest's fields. It is collision-free by construction,
so the output shows the structure and not a digest an implementation would
have to reproduce. -/

namespace File

/-- The tag of a kind in a symbolic digest. -/
def tag : Kind → UInt8
  | .chunk => 0 | .manifest => 1 | .node => 2 | .commit => 3 | .pack => 4 | .token => 5

/-- The symbolic hash: the kind's tag, then the bytes themselves. -/
def hash : Hash := fun kind bytes => ⟨tag kind :: bytes⟩

/-- A number as eight big-endian bytes. -/
def be8 (n : Nat) : Bytes :=
  (List.range 8).reverse.map fun i => UInt8.ofNat (n >>> (8 * i))

/-- Reads eight big-endian bytes. -/
def readBe8 (bytes : Bytes) : Option (Nat × Bytes) :=
  if bytes.length < 8 then none
  else some ((bytes.take 8).foldl (fun acc b => acc * 256 + b.toNat) 0, bytes.drop 8)

/-- Reads the entries of a stand-in manifest encoding. -/
partial def entriesOf (bytes : Bytes) (acc : Array (Digest × Nat)) : Option (List (Digest × Nat)) :=
  if bytes.isEmpty then some acc.toList
  else do
    let (length, bytes) ← readBe8 bytes
    let (idLength, bytes) ← readBe8 bytes
    if bytes.length < idLength then none
    else entriesOf (bytes.drop idLength) (acc.push (⟨bytes.take idLength⟩, length))

/-- A stand-in manifest encoding, used only to give the symbolic hash
something to name. The real encoding is the encoding module's. -/
def codec : Content.Codec where
  encode m := be8 m.size ++ m.chunks.flatMap fun (id, length) =>
    be8 length ++ be8 id.bytes.length ++ id.bytes
  decode bytes := do
    let (size, bytes) ← readBe8 bytes
    return ⟨size, ← entriesOf bytes #[]⟩

/-- A symbolic id as JSON. -/
partial def idJson (id : Digest) : Json :=
  match id.bytes with
  | 0 :: body => Json.str s!"chunk:{hex body}"
  | 1 :: body =>
    match codec.decode body with
    | some m => Json.mkObj [("manifest", Json.mkObj [("size", toJson m.size),
        ("chunks", Json.arr (m.chunks.map fun (chunk, length) =>
          Json.arr #[idJson chunk, toJson length]).toArray)])]
    | none => Json.str s!"manifest:{hex body}"
  | other => Json.str s!"other:{hex other}"

/-- Splits bytes into pieces of the given lengths; the last piece takes the
rest. -/
def pieces (bytes : Bytes) : List Nat → List Bytes
  | [] => [bytes]
  | n :: rest => bytes.take n :: pieces (bytes.drop n) rest

/-- The reference and objects of a hand-made manifest over `chunks`. -/
def handMade (chunks : List Bytes) : ContentRef × List Content.Object :=
  let manifest := codec.encode (Content.Manifest.of hash chunks)
  (.chunked (hash .manifest manifest),
    Content.Object.of hash .manifest manifest :: chunks.map (Content.Object.of hash .chunk))

/-- Bytes as hex, or `null` for a refused read. -/
def optional (bytes : Option Bytes) : Json :=
  match bytes with
  | some bytes => Json.str (hex bytes)
  | none => Json.null

/-- The `content` command. -/
def run (j : Json) : Except String Json := do
  let profile ← profileOf (← j.getObjVal? "profile")
  let bytes := (← bytesOf (← j.getObjVal? "bytes")).toList

  let (ref, objects) ← match j.getObjValAs? (List Nat) "split" with
    | .ok lengths => pure (handMade (pieces bytes lengths))
    | .error _ => pure (Content.store profile hash codec bytes)

  let objects ← match j.getObjVal? "tamper" with
    | .ok tamper => do
      let index ← tamper.getObjValAs? Nat "object"
      let body := (← bytesOf (← tamper.getObjVal? "bytes")).toList
      if index < objects.length then pure (objects.modify index fun o => { o with body })
      else throw "tamper: no such object"
    | .error _ => pure objects

  let fetch : Content.Fetch := fun id => (objects.find? (·.id == id)).map (·.body)

  let refJson := match ref with
    | .inline id => Json.mkObj [("inline", idJson id)]
    | .chunked id => Json.mkObj [("chunked", idJson id)]
  let objectsJson := objects.map fun o => Json.mkObj [
    ("kind", if o.kind == .manifest then "manifest" else "chunk"),
    ("id", idJson o.id), ("length", toJson o.body.length)]
  let fields := [("ref", refJson), ("objects", Json.arr objectsJson.toArray),
    ("read", optional (Content.read profile hash codec fetch ref))]

  match j.getObjVal? "range" with
  | .ok range =>
    let offset ← range.getObjValAs? Nat "offset"
    let length ← range.getObjValAs? Nat "length"
    return Json.mkObj (fields ++
      [("range", optional (Content.readRange profile hash codec fetch ref offset length))])
  | .error _ => return Json.mkObj fields

end File

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("chunk", Chunk.run), ("content", File.run)]

end Reference.Content
