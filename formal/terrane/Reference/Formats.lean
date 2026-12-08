import Lean.Data.Json
import Terrane.Format.Gear
import Terrane.Format.Manifest
import Terrane.Format.Node
import Terrane.Format.TreeId
import Terrane.Format.TreeLoad
import Terrane.Format.Commit
import Terrane.Format.RefRecord
import Reference.Tree
import Reference.Content

/-!
# Reference commands: Formats

The bytes of stored objects, as an implementation must reproduce them:
`gear`, `manifest`, `node`, `treeid`, `commit`, `refrecord`, and `store`.
These vectors are the byte-level conformance suite. Every identifier here is
a real BLAKE3 identifier and every `hex` is a canonical encoding. The
answers come from `Terrane.Format`; this file only translates JSON.

Shared shapes (`NAME`, `D`, and `NODE` are those of `Reference.Tree`, and
`BYTES` is that of `Reference.Content`):

```text
HEX:  lowercase hexadecimal
D:    "blake3:" followed by 64 lowercase hex digits
```

A command that encodes answers `{"error": "notRepresentable"}` for an object
with a number of 2^64 or more. A command that decodes answers `null` for
bytes that are not the canonical encoding of the object asked for.
-/

open Lean Terrane
open Terrane.Format (Layout)
open Reference.Tree (hex utf8 nameToJson nameFromJson digestToJson digestFromJson contentToJson
  contentFromJson)

namespace Reference.Formats

/-- The bytes a hexadecimal string denotes. -/
def unhex (s : String) : Except String Bytes :=
  match Ident.hexDecode (utf8 s) with
  | some bytes => pure bytes
  | none => throw s!"not lowercase hexadecimal: {s}"

/-- Structural equality on `Format.Commit.Commit` for round-trip checking in
`encoded`. -/
private instance : BEq Format.Commit.Commit where
  beq a b :=
    a.tree == b.tree && a.parents == b.parents && a.author == b.author && a.time == b.time &&
      a.message == b.message && a.token == b.token && a.signer == b.signer &&
      a.signature == b.signature

/-- The answer for an encoded object: its bytes, and more fields. An object
that cannot be written, or whose encoded bytes do not decode back to the same
object (for example `Stored.inner 0 []`), is refused. -/
def encoded {α : Type} [BEq α] (layout : Layout α) (x : α)
    (more : Bytes → List (String × Json)) : Json :=
  let bytes := layout.encode x
  if (layout.toValue x).wellFormed && (layout.decode bytes == some x) then
    Json.mkObj (("hex", Json.str (hex bytes)) :: more bytes)
  else Json.mkObj [("error", "notRepresentable")]

/-- The answer for a decoded object, or `null`. -/
def decoded {α : Type} (toJson : α → Json) (found : Option α) : Json :=
  match found with
  | some x => toJson x
  | none => Json.null

/-- The `id` field of an encoded object of a kind. -/
def idField (kind : Kind) (bytes : Bytes) : List (String × Json) :=
  [("id", digestToJson (Ident.id kind bytes))]

/-! ## `gear`: the production chunker profile

```text
input:  {"entries": [N, ...], "bytes": BYTES}        either field may be omitted
output: {"words": [WORD, ...], "size": N, "lengths": [N, ...]}
WORD:   a 64-bit word as 16 hex digits, most significant first
```

`words` are the gear table's entries at the given byte values. `lengths` are
the chunk lengths of `bytes` under `Format.Gear.profile`. -/

/-- A word as 16 hex digits. -/
def wordHex (w : UInt64) : String :=
  hex ((List.range 8).reverse.map fun i => (w >>> (8 * i.toUInt64)).toUInt8)

/-- The `gear` command. -/
def gear (j : Json) : Except String Json := do
  let words ← match j.getObjValAs? (List Nat) "entries" with
    | .ok entries =>
      if entries.any (· ≥ 256) then throw "a gear entry is a byte value"
      pure [("words", toJson (entries.map fun b => wordHex (Format.Gear.gear (UInt8.ofNat b))))]
    | .error _ => pure []
  let lengths ← match j.getObjVal? "bytes" with
    | .ok description => do
      let bytes ← Reference.Content.bytesOf description
      pure [("size", toJson bytes.size),
        ("lengths", toJson (Chunker.chunkLengths Format.Gear.profile bytes))]
    | .error _ => pure []
  return Json.mkObj (words ++ lengths)

/-! ## `manifest`: the manifest encoding

```text
input:  {"encode": MANIFEST} | {"decode": HEX}
output: {"hex": HEX, "id": D} | MANIFEST | null
MANIFEST: {"size": N, "chunks": [[D, N], ...]}
``` -/

/-- A manifest as JSON. -/
def manifestToJson (m : Content.Manifest) : Json :=
  Json.mkObj [("size", toJson m.size),
    ("chunks", Json.arr (m.chunks.map fun (id, length) =>
      Json.arr #[digestToJson id, toJson length]).toArray)]

/-- Reads a list of `[D, N]` pairs. -/
def pairsFromJson (j : Json) : Except String (List (Digest × Nat)) := do
  (← j.getArr?).toList.mapM fun pair => do
    match ← pair.getArr? with
    | #[id, n] => return (← digestFromJson id, ← fromJson? n)
    | _ => throw "expected [D, N]"

/-- Reads a manifest. -/
def manifestFromJson (j : Json) : Except String Content.Manifest := do
  return ⟨← j.getObjValAs? Nat "size", ← pairsFromJson (← j.getObjVal? "chunks")⟩

/-- The `manifest` command. -/
def manifest (j : Json) : Except String Json := do
  match j.getObjVal? "encode" with
  | .ok description =>
    return encoded Format.Manifest.layout (← manifestFromJson description) (idField .manifest)
  | .error _ =>
    return decoded manifestToJson (Format.Manifest.decode (← unhex (← j.getObjValAs? String "decode")))

/-! ## `node`: one directory node

```text
input:  {"encode": STORED} | {"decode": HEX}
output: {"hex": HEX, "id": D} | STORED | null
STORED: {"level": 0, "items": [{"name": NAME, "entry": ENTRY}, ...]}
      | {"level": L, "children": [{"lastName": NAME, "id": D, "count": N}, ...]}
ENTRY:  {"type": "file", "executable": BOOL, "size": N, "content": {"inline": D} | {"chunked": D}}
      | {"type": "symlink", "target": NAME}
      | {"type": "dir", "root": D}
``` -/

/-- A stored entry as JSON. -/
def entryToJson : Format.Node.Entry → Json
  | .file executable size content =>
    Json.mkObj [("type", "file"), ("executable", executable), ("size", size),
      ("content", contentToJson content)]
  | .symlink target => Json.mkObj [("type", "symlink"), ("target", nameToJson target)]
  | .dir root => Json.mkObj [("type", "dir"), ("root", digestToJson root)]

/-- Reads a stored entry. -/
def entryFromJson (j : Json) : Except String Format.Node.Entry := do
  match ← j.getObjValAs? String "type" with
  | "file" =>
    return .file ((j.getObjValAs? Bool "executable").toOption.getD false)
      (← j.getObjValAs? Nat "size") (← contentFromJson (← j.getObjVal? "content"))
  | "symlink" => return .symlink (← nameFromJson (← j.getObjVal? "target"))
  | "dir" => return .dir (← digestFromJson (← j.getObjVal? "root"))
  | other => throw s!"unknown entry type {other}"

/-- A node as JSON. -/
def storedToJson : Format.Node.Stored → Json
  | .leaf items =>
    Json.mkObj [("level", (0 : Nat)),
      ("items", Json.arr (items.map fun (name, entry) =>
        Json.mkObj [("name", nameToJson name), ("entry", entryToJson entry)]).toArray)]
  | .inner level children =>
    Json.mkObj [("level", level),
      ("children", Json.arr (children.map fun c =>
        Json.mkObj [("lastName", nameToJson c.lastName), ("id", digestToJson c.id),
          ("count", c.count)]).toArray)]

/-- Reads a node. A node with `"items"` is a leaf; one with `"children"` is
an inner node at its `"level"`. -/
def storedFromJson (j : Json) : Except String Format.Node.Stored := do
  match j.getObjValAs? (Array Json) "items" with
  | .ok items =>
    return .leaf (← items.toList.mapM fun item => do
      return (← nameFromJson (← item.getObjVal? "name"), ← entryFromJson (← item.getObjVal? "entry")))
  | .error _ =>
    let children ← (← j.getObjValAs? (Array Json) "children").toList.mapM fun c => do
      return (⟨← nameFromJson (← c.getObjVal? "lastName"), ← digestFromJson (← c.getObjVal? "id"),
        ← c.getObjValAs? Nat "count"⟩ : Format.Node.Child)
    return .inner (← j.getObjValAs? Nat "level") children

/-- The `node` command. -/
def node (j : Json) : Except String Json := do
  match j.getObjVal? "encode" with
  | .ok description =>
    return encoded Format.Node.layout (← storedFromJson description) (idField .node)
  | .error _ =>
    return decoded storedToJson (Format.Node.decode (← unhex (← j.getObjValAs? String "decode")))

/-! ## `store`: a file in the real content store

```text
input:  {"bytes": BYTES} | {"text": STRING}
output: {"size": N, "ref": {"inline": D} | {"chunked": D},
         "objects": [{"kind": "chunk" | "manifest", "id": D, "length": N}, ...],
         "manifest": HEX}                                 only for a chunked file
```

`ref` and `objects` are `Format.Manifest.store`: the real hash, the
production profile, the manifest encoding. -/

/-- The bytes an input names: `"text"` or `"bytes"`. -/
def fileBytes (j : Json) : Except String Bytes :=
  match j.getObjValAs? String "text" with
  | .ok text => pure (utf8 text)
  | .error _ => do return (← Reference.Content.bytesOf (← j.getObjVal? "bytes")).toList

/-- A content object as JSON, without its body. -/
def objectToJson (o : Content.Object) : Json :=
  Json.mkObj [("kind", if o.kind == .manifest then "manifest" else if o.kind == .node then "node"
      else "chunk"),
    ("id", digestToJson o.id), ("length", toJson o.body.length)]

/-- The `store` command. -/
def store (j : Json) : Except String Json := do
  let bytes ← fileBytes j
  let (ref, objects) := Format.Manifest.store bytes
  let manifest := match objects.find? (·.kind == .manifest) with
    | some o => [("manifest", Json.str (hex o.body))]
    | none => []
  return Json.mkObj ([("size", toJson bytes.length), ("ref", contentToJson ref),
    ("objects", Json.arr (objects.map objectToJson).toArray)] ++ manifest)

/-! ## `treeid`: a tree's root identifier and node objects

```text
input:  {"tree": TREE,
         "drop": I,                          optional
         "replace": {"node": I, "with": J}}  optional
output: {"root": D,
         "nodes": [{"id": D, "level": L, "items": N, "hex": HEX}, ...],
         "content": [{"kind": "chunk" | "manifest", "id": D, "length": N}, ...],
         "load": BOOL}
      | {"error": "notCanonical"} | {"error": "notRepresentable"}
TREE:   NODE, where a file may instead be
        {"type": "file", "executable": BOOL, "text": STRING}   or "bytes": BYTES
```

A file given by its content is stored with `Format.Manifest.store`; its
objects are listed in `content` and its entry holds the resulting reference.
`root` is `Format.Node.rootId` and `nodes` is `Format.Node.written`, in
order: each node after the nodes it names, the root last.

`load` is whether `Format.Node.load` returns the tree when reading from a
source that holds the written nodes. With `drop`, node `I` is missing from
the source. With `replace`, the source answers node `I`'s identifier with
node `J`'s body. Both make `load` false. -/

/-- Reads a `TREE`, storing files given by content. Returns the node and the
content objects written. -/
partial def treeFromJson (j : Json) : Except String (Terrane.Node × List Content.Object) := do
  match ← j.getObjValAs? String "type" with
  | "dir" =>
    let entries ← (← j.getObjValAs? (Array Json) "entries").toList.mapM fun entry => do
      let name ← nameFromJson (← entry.getObjVal? "name")
      let (child, objects) ← treeFromJson (← entry.getObjVal? "node")
      return ((name, child), objects)
    return (.dir (entries.map (·.1)), entries.flatMap (·.2))
  | "file" =>
    if (j.getObjVal? "text").toOption.isSome || (j.getObjVal? "bytes").toOption.isSome then
      let bytes ← fileBytes j
      let (ref, objects) := Format.Manifest.store bytes
      return (.file ((j.getObjValAs? Bool "executable").toOption.getD false) bytes.length ref,
        objects)
    else return (← Reference.Tree.nodeFromJson j, [])
  | _ => return (← Reference.Tree.nodeFromJson j, [])

/-- The `treeid` command. -/
def treeid (j : Json) : Except String Json := do
  let (tree, content) ← treeFromJson (← j.getObjVal? "tree")
  if !Tree.canonical tree then return Json.mkObj [("error", "notCanonical")]
  if !Format.Node.representable tree then return Json.mkObj [("error", "notRepresentable")]

  let root := Format.Node.rootId tree
  let nodes := Format.Node.nodesOf tree
  let written := Format.Node.written tree

  let held ← match j.getObjValAs? Nat "drop" with
    | .ok index => pure (written.eraseIdx index)
    | .error _ => pure written
  let held ← match j.getObjVal? "replace" with
    | .ok replace => do
      let index ← replace.getObjValAs? Nat "node"
      let other ← replace.getObjValAs? Nat "with"
      match written[other]? with
      | some source => pure (held.modify index fun o => { o with body := source.body })
      | none => throw "replace: no such node"
    | .error _ => pure held
  let fetch : Content.Fetch := fun id => (held.find? (·.id == id)).map (·.body)
  let loaded := Format.Node.load fetch root (Format.Node.depth tree) == some tree

  return Json.mkObj [("root", digestToJson root),
    ("nodes", Json.arr (nodes.map fun stored =>
      Json.mkObj [("id", digestToJson (Format.Node.idOf stored)), ("level", stored.level),
        ("items", stored.names.length), ("hex", hex (Format.Node.encode stored))]).toArray),
    ("content", Json.arr (content.map objectToJson).toArray),
    ("load", loaded)]

/-! ## `commit`: the commit encoding

```text
input:  {"encode": COMMIT} | {"decode": HEX}
output: {"hex": HEX, "id": D, "signed": HEX} | COMMIT | null
COMMIT: {"tree": D, "parents": [D, ...], "author": STRING, "time": N, "message": STRING,
         "token": D, "signer": HEX, "signature": HEX}
```

`signed` is `Format.Commit.preimage`: the bytes the signature covers. The
signature scheme is a parameter of the model, so no vector signs or
verifies. -/

/-- A commit as JSON. -/
def commitToJson (c : Format.Commit.Commit) : Json :=
  Json.mkObj [("tree", digestToJson c.tree),
    ("parents", Json.arr (c.parents.map digestToJson).toArray), ("author", c.author),
    ("time", c.time), ("message", c.message), ("token", digestToJson c.token),
    ("signer", hex c.signer), ("signature", hex c.signature)]

/-- Reads a commit. -/
def commitFromJson (j : Json) : Except String Format.Commit.Commit := do
  return {
    tree := ← digestFromJson (← j.getObjVal? "tree")
    parents := ← (← j.getObjValAs? (Array Json) "parents").toList.mapM digestFromJson
    author := ← j.getObjValAs? String "author"
    time := ← j.getObjValAs? Nat "time"
    message := ← j.getObjValAs? String "message"
    token := ← digestFromJson (← j.getObjVal? "token")
    signer := ← unhex (← j.getObjValAs? String "signer")
    signature := ← unhex (← j.getObjValAs? String "signature")
  }

/-- The `commit` command. -/
def commit (j : Json) : Except String Json := do
  match j.getObjVal? "encode" with
  | .ok description =>
    let c ← commitFromJson description
    return encoded Format.Commit.layout c fun bytes =>
      idField .commit bytes ++ [("signed", Json.str (hex (Format.Commit.preimage c)))]
  | .error _ =>
    return decoded commitToJson (Format.Commit.decode (← unhex (← j.getObjValAs? String "decode")))

/-! ## `refrecord`: the ref record encoding and its entity tag

```text
input:  {"encode": RECORD} | {"decode": HEX}
output: {"hex": HEX, "tag": STRING} | RECORD | null
RECORD: {"target": D | null, "seq": N, "epoch": N, "retired": [[D, N], ...]}
```

A `null` target is a deleted ref. `tag` is `Format.RefRecord.tag`, the
entity tag a gateway reports. -/

/-- A ref record as JSON. -/
def recordToJson (r : Refs.Record) : Json :=
  Json.mkObj [
    ("target", match r.target with
      | .commit id => digestToJson id
      | .deleted => Json.null),
    ("seq", r.seq), ("epoch", r.epoch),
    ("retired", Json.arr (r.retired.map fun (id, time) =>
      Json.arr #[digestToJson id, toJson time]).toArray)]

/-- Reads a ref record. -/
def recordFromJson (j : Json) : Except String Refs.Record := do
  let target ← match ← j.getObjVal? "target" with
    | .null => pure Refs.Target.deleted
    | id => Refs.Target.commit <$> digestFromJson id
  return ⟨target, ← j.getObjValAs? Nat "seq", ← j.getObjValAs? Nat "epoch",
    ← pairsFromJson (← j.getObjVal? "retired")⟩

/-- The `refrecord` command. -/
def refrecord (j : Json) : Except String Json := do
  match j.getObjVal? "encode" with
  | .ok description =>
    let record ← recordFromJson description
    return encoded Format.RefRecord.layout record fun _ =>
      [("tag", Json.str (String.ofList ((Format.RefRecord.tag record).map fun b =>
        Char.ofNat b.toNat)))]
  | .error _ =>
    return decoded recordToJson
      (Format.RefRecord.decode (← unhex (← j.getObjValAs? String "decode")))

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("gear", gear), ("manifest", manifest), ("node", node), ("treeid", treeid),
    ("commit", commit), ("refrecord", refrecord), ("store", store)]

end Reference.Formats
