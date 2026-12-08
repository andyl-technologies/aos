import Lean.Data.Json
import Terrane.Ident
import Terrane.Tree
import Terrane.Algebra
import Terrane.Prolly

/-!
# Reference commands: Tree

`diff` and `merge` answer from `Terrane.Algebra`, and `shape` from
`Terrane.Prolly`. This file only translates JSON; it decides nothing itself.

Trees cross JSON in one form, which other areas reuse through `nodeToJson`
and `nodeFromJson`:

```text
NAME: STRING            the string's UTF-8 bytes
    | {"hex": HEX}      any bytes, as lowercase hexadecimal
PATH: [NAME, ...]       from the root down; [] is the root
D:    "blake3:" followed by 64 lowercase hex digits
NODE: {"type": "file", "executable": BOOL, "size": N,
       "content": {"inline": D} | {"chunked": D}}
    | {"type": "symlink", "target": NAME}
    | {"type": "dir", "entries": [{"name": NAME, "node": NODE}, ...]}
```

Output writes a name as a string when its bytes are valid UTF-8 and as
`{"hex": HEX}` otherwise; input accepts either form for any name. A
directory's entries are an array, in stored order, so that a list that is
not canonical can be written down and refused. `"executable"` may be omitted
on input and is then false.

A command given a tree that is not canonical answers
`{"error": "notCanonical", "input": FIELD}`. Malformed JSON, such as a
missing field or uppercase hexadecimal, is an error of the command, not an
answer of the model.
-/

open Lean Terrane

namespace Reference.Tree

/-! ## Names, paths, and nodes -/

/-- The bytes of a string. -/
def utf8 (s : String) : Bytes := s.toUTF8.toList

/-- Bytes as lowercase hexadecimal. -/
def hex (bytes : Bytes) : String :=
  String.ofList ((Ident.hexEncode bytes).map fun b => Char.ofNat b.toNat)

/-- A name as JSON: a string when the bytes are UTF-8, else `{"hex": HEX}`. -/
def nameToJson (name : Bytes) : Json :=
  match String.fromUTF8? (ByteArray.mk name.toArray) with
  | some s => Json.str s
  | none => Json.mkObj [("hex", hex name)]

/-- Reads a name: a string or `{"hex": HEX}`. -/
def nameFromJson (j : Json) : Except String Bytes :=
  match j with
  | .str s => .ok (utf8 s)
  | _ => do
    let digits ← j.getObjValAs? String "hex"
    match Ident.hexDecode (utf8 digits) with
    | some bytes => pure bytes
    | none => throw s!"not lowercase hexadecimal: {digits}"

/-- A path as JSON: the array of its names. -/
def pathToJson (path : Path) : Json := Json.arr (path.map nameToJson).toArray

/-- Reads a path: an array of names. -/
def pathFromJson (j : Json) : Except String Path := do
  (← j.getArr?).toList.mapM nameFromJson

/-- A digest as JSON: its text form. -/
def digestToJson (digest : Digest) : Json :=
  Json.str (String.ofList ((Ident.text digest).map fun b => Char.ofNat b.toNat))

/-- Reads a digest from its text form. -/
def digestFromJson (j : Json) : Except String Digest := do
  let text ← j.getStr?
  match Ident.parse (utf8 text) with
  | some digest => pure digest
  | none => throw s!"not a digest: {text}"

/-- A content reference as JSON. -/
def contentToJson : ContentRef → Json
  | .inline chunk => Json.mkObj [("inline", digestToJson chunk)]
  | .chunked manifest => Json.mkObj [("chunked", digestToJson manifest)]

/-- Reads a content reference. -/
def contentFromJson (j : Json) : Except String ContentRef :=
  match j.getObjVal? "inline" with
  | .ok chunk => .inline <$> digestFromJson chunk
  | .error _ => do return .chunked (← digestFromJson (← j.getObjVal? "chunked"))

/-- A node as JSON, in the form this module documents. -/
partial def nodeToJson : Node → Json
  | .file executable size content =>
    Json.mkObj [("type", "file"), ("executable", executable), ("size", size),
      ("content", contentToJson content)]
  | .symlink target => Json.mkObj [("type", "symlink"), ("target", nameToJson target)]
  | .dir entries =>
    Json.mkObj [("type", "dir"),
      ("entries", Json.arr (entries.map fun (name, node) =>
        Json.mkObj [("name", nameToJson name), ("node", nodeToJson node)]).toArray)]

/-- Reads a node. The result is not checked for canonical form; a command
that needs it checks with `Terrane.Tree.canonical`. -/
partial def nodeFromJson (j : Json) : Except String Node := do
  match ← j.getObjValAs? String "type" with
  | "file" =>
    let executable := (j.getObjValAs? Bool "executable").toOption.getD false
    let size ← j.getObjValAs? Nat "size"
    let content ← contentFromJson (← j.getObjVal? "content")
    return .file executable size content
  | "symlink" => return .symlink (← nameFromJson (← j.getObjVal? "target"))
  | "dir" =>
    let entries ← (← j.getObjValAs? (Array Json) "entries").toList.mapM fun entry => do
      let name ← nameFromJson (← entry.getObjVal? "name")
      let node ← nodeFromJson (← entry.getObjVal? "node")
      return (name, node)
    return .dir entries
  | other => throw s!"unknown node type {other}"

/-- The answer for a tree that is not canonical. -/
def notCanonical (field : String) : Json :=
  Json.mkObj [("error", "notCanonical"), ("input", field)]

/-- Reads the canonical tree in `field`, or names the field that is not
one. -/
def canonicalField (j : Json) (field : String) : Except String (Except Json Node) := do
  let node ← nodeFromJson (← j.getObjVal? field)
  return if Tree.canonical node then .ok node else .error (notCanonical field)

/-! ## `diff`

```text
input:  {"old": NODE, "new": NODE}
output: {"changes": [{"op": "added", "path": PATH, "node": NODE}
                   | {"op": "removed", "path": PATH}
                   | {"op": "changed", "path": PATH, "node": NODE}, ...]}
     or {"error": "notCanonical", "input": "old" | "new"}
```

The changes are `Terrane.Algebra.diff old new`, in ascending path order. -/

/-- One change as JSON. -/
def changeToJson : Algebra.Change → Json
  | .added path node =>
    Json.mkObj [("op", "added"), ("path", pathToJson path), ("node", nodeToJson node)]
  | .removed path => Json.mkObj [("op", "removed"), ("path", pathToJson path)]
  | .changed path node =>
    Json.mkObj [("op", "changed"), ("path", pathToJson path), ("node", nodeToJson node)]

/-- The `diff` command. -/
def diff (j : Json) : Except String Json := do
  match ← canonicalField j "old", ← canonicalField j "new" with
  | .error refusal, _ => return refusal
  | _, .error refusal => return refusal
  | .ok old, .ok new =>
    return Json.mkObj [("changes", Json.arr ((Algebra.diff old new).map changeToJson).toArray)]

/-! ## `merge`

```text
input:  {"base": NODE, "ours": NODE, "theirs": NODE,
         "policy": "ours" | "theirs" | "fail"}
output: {"tree": NODE}
     or {"conflicts": [PATH, ...]}
     or {"error": "notCanonical", "input": "base" | "ours" | "theirs"}
```

The answer is `Terrane.Algebra.merge policy base ours theirs`. Conflicts are
returned only under policy `fail`, in ascending path order. -/

/-- Reads a merge policy by name. -/
def policyFromJson (name : String) : Except String Algebra.Policy :=
  match name with
  | "ours" => pure .ours
  | "theirs" => pure .theirs
  | "fail" => pure .fail
  | other => throw s!"unknown policy {other}"

/-- The `merge` command. -/
def merge (j : Json) : Except String Json := do
  let policy ← policyFromJson (← j.getObjValAs? String "policy")
  match ← canonicalField j "base", ← canonicalField j "ours", ← canonicalField j "theirs" with
  | .error refusal, _, _ => return refusal
  | _, .error refusal, _ => return refusal
  | _, _, .error refusal => return refusal
  | .ok base, .ok ours, .ok theirs =>
    match Algebra.merge policy base ours theirs with
    | .ok tree => return Json.mkObj [("tree", nodeToJson tree)]
    | .error paths => return Json.mkObj [("conflicts", Json.arr (paths.map pathToJson).toArray)]

/-! ## `shape`

```text
input:  {"limit": N, "naturalLevels": N,
         "items": [{"name": NAME, "boundary": [BOOL, ...]}, ...]}
output: {"levels": [[[NAME, ...], ...], ...]}
     or {"error": "notCanonical", "input": "items"}
```

`items` are the names of one directory in ascending order. `boundary` gives,
per level from 0, whether the name is a natural cut at that level; levels
beyond the list are false, and so is every name not listed (the last names
that head upper levels are always listed, being item names). The answer is
`Terrane.Prolly.build`: the levels from level 0 up, each an array of nodes,
each node the array of its item names. An upper node's item is the last name
of the child node it stands for. Names that are invalid or not strictly
ascending are refused. -/

/-- The `shape` command. -/
def shape (j : Json) : Except String Json := do
  let limit ← j.getObjValAs? Nat "limit"
  let naturalLevels ← j.getObjValAs? Nat "naturalLevels"
  let items ← (← j.getObjValAs? (Array Json) "items").toList.mapM fun item => do
    let name ← nameFromJson (← item.getObjVal? "name")
    let flags ← item.getObjValAs? (List Bool) "boundary"
    return (name, flags)
  let names := items.map (·.1)
  if !Tree.canonical (.dir (names.map fun name => (name, .dir []))) then
    return notCanonical "items"
  let profile : Prolly.Profile := {
    limit
    naturalLevels
    boundary := fun level name => ((items.lookup name).bind (·[level]?)).getD false
  }
  let levels := Prolly.build profile names
  return Json.mkObj [("levels", Json.arr (levels.map fun level =>
    Json.arr (level.map fun node => Json.arr (node.map nameToJson).toArray).toArray).toArray)]

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("diff", diff), ("merge", merge), ("shape", shape)]

end Reference.Tree
