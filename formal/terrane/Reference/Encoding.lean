import Lean.Data.Json
import Terrane.Blake3
import Terrane.Sha256
import Terrane.Cbor
import Terrane.Ident

/-!
# Reference commands: Encoding

The hash functions, the canonical encoding, and identifiers, as an
implementation must reproduce them byte for byte. Bytes cross JSON as
lowercase hexadecimal; a command that takes bytes accepts either
`{"hex": HEX}` or `{"text": STRING}` (the string's UTF-8 bytes). Malformed
input, such as hexadecimal that is not lowercase or a missing field, is an
error of the command, not an answer of the model.

A canonical value is described in JSON as one of:

```text
{"uint": N}
{"bytes": HEX}
{"text": STRING}        or {"textHex": HEX} for text that is not UTF-8
{"array": [VALUE, ...]}
{"map": [[N, VALUE], ...]}
```
-/

open Lean Terrane

namespace Reference.Encoding

/-- Bytes as lowercase hexadecimal. -/
def hex (bytes : Bytes) : String :=
  String.ofList ((Ident.hexEncode bytes).map fun b => Char.ofNat b.toNat)

/-- The bytes of a string. -/
def utf8 (s : String) : Bytes := s.toUTF8.toList

/-- The bytes a hexadecimal string denotes. -/
def unhex (s : String) : Except String Bytes :=
  match Ident.hexDecode (utf8 s) with
  | some bytes => .ok bytes
  | none => .error s!"not lowercase hexadecimal: {s}"

/-- The bytes an input names: `"hex"` or `"text"`. -/
def input (j : Json) : Except String Bytes :=
  match j.getObjValAs? String "hex" with
  | .ok s => unhex s
  | .error _ => utf8 <$> j.getObjValAs? String "text"

/-! ## Hashes -/

/-- `blake3`: the first `length` bytes of BLAKE3's extended output; 32 when
`length` is absent.

```text
input:  {"hex": HEX} or {"text": STRING}, optionally with "length": N
output: {"hex": HEX}
``` -/
def blake3 (j : Json) : Except String Json := do
  let bytes ← input j
  let length := (j.getObjValAs? Nat "length").toOption.getD 32
  return Json.mkObj [("hex", hex (Blake3.hash bytes length))]

/-- `sha256`: the SHA-256 digest.

```text
input:  {"hex": HEX} or {"text": STRING}
output: {"hex": HEX}
``` -/
def sha256 (j : Json) : Except String Json := do
  return Json.mkObj [("hex", hex (Sha256.hash (← input j)))]

/-! ## Canonical encoding -/

/-- Reads the JSON description of a value. -/
partial def parseValue (j : Json) : Except String Cbor.Value := do
  if let .ok n := j.getObjValAs? Nat "uint" then
    return .uint n
  if let .ok s := j.getObjValAs? String "bytes" then
    return .bytes (← unhex s)
  if let .ok s := j.getObjValAs? String "text" then
    return .text (utf8 s)
  if let .ok s := j.getObjValAs? String "textHex" then
    return .text (← unhex s)
  if let .ok items := j.getObjValAs? (Array Json) "array" then
    return .array (← items.toList.mapM parseValue)
  if let .ok entries := j.getObjValAs? (Array Json) "map" then
    return .map (← entries.toList.mapM fun entry => do
      match entry with
      | .arr #[key, value] => return (← key.getNat?, ← parseValue value)
      | _ => throw "a map entry is [key, value]")
  throw s!"not a value: {j.compress}"

/-- The JSON description of a value. -/
partial def valueJson : Cbor.Value → Json
  | .uint n => Json.mkObj [("uint", toJson n)]
  | .bytes b => Json.mkObj [("bytes", hex b)]
  | .text b =>
    match String.fromUTF8? ⟨b.toArray⟩ with
    | some s => Json.mkObj [("text", s)]
    | none => Json.mkObj [("textHex", hex b)]
  | .array items => Json.mkObj [("array", Json.arr (items.map valueJson).toArray)]
  | .map entries =>
    Json.mkObj [("map", Json.arr (entries.map fun (key, value) =>
      Json.arr #[toJson key, valueJson value]).toArray)]

/-- `cbor`: encodes a described value, or decodes bytes.

```text
input:  {"value": VALUE}
output: {"hex": HEX}, or {"hex": null} when the value is not well-formed

input:  {"hex": HEX}
output: {"value": VALUE}, or {"value": null} when the bytes are refused
``` -/
def cbor (j : Json) : Except String Json := do
  match j.getObjVal? "value" with
  | .ok described =>
    let value ← parseValue described
    let bytes := if value.wellFormed then Json.str (hex (Cbor.encode value)) else Json.null
    return Json.mkObj [("hex", bytes)]
  | .error _ =>
    let bytes ← unhex (← j.getObjValAs? String "hex")
    let value := match Cbor.decode bytes with
      | some value => valueJson value
      | none => Json.null
    return Json.mkObj [("value", value)]

/-! ## Identifiers -/

/-- The kind a name denotes. -/
def kind : String → Except String Kind
  | "chunk" => .ok .chunk
  | "manifest" => .ok .manifest
  | "node" => .ok .node
  | "commit" => .ok .commit
  | "pack" => .ok .pack
  | "token" => .ok .token
  | other => .error s!"unknown kind: {other}"

/-- `ident`: the identifier of bytes as an object of a kind, or the bytes of
an identifier's text.

```text
input:  {"kind": "chunk" | "manifest" | "node" | "commit" | "pack" | "token",
         "hex": HEX} or the same with "text": STRING
output: {"domain": STRING, "id": "blake3:..."}

input:  {"parse": STRING}
output: {"hex": HEX}, or {"hex": null} when the text is refused
``` -/
def ident (j : Json) : Except String Json := do
  match j.getObjValAs? String "parse" with
  | .ok text =>
    let bytes := match Ident.parse (utf8 text) with
      | some digest => Json.str (hex digest.bytes)
      | none => Json.null
    return Json.mkObj [("hex", bytes)]
  | .error _ =>
    let kind ← kind (← j.getObjValAs? String "kind")
    let digest := Ident.id kind (← input j)
    let ascii (bytes : Bytes) : String := String.ofList (bytes.map fun b => Char.ofNat b.toNat)
    return Json.mkObj [("domain", ascii (Ident.domain kind)), ("id", ascii (Ident.text digest))]

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("blake3", blake3), ("sha256", sha256), ("cbor", cbor), ("ident", ident)]

end Reference.Encoding
