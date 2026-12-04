import Lean.Data.Json
import Terrane.Surface
import Terrane.Overlay
import Terrane.Nar
import Terrane.Mount

/-!
# Reference commands: Surface

The commands `overlay`, `nar`, `mount`, and `view`. They share one JSON form
for a tree with literal file contents:

```text
TREE = {"file": {"executable": BOOL, "text": STRING}}
     | {"file": {"executable": BOOL, "hex": HEX}}
     | {"symlink": STRING}
     | {"dir": {NAME: TREE, ...}}
```

`executable` may be omitted and is then false. A directory's entries are
taken in ascending order of name, whatever order the object is written in.
Output uses `"text"` when the bytes are UTF-8 and `"hex"` otherwise. A path
is a string of names separated by `/`.

These commands have no content store. They stand in for one with the
identity: a file's reference carries the file's bytes (`put`, `read`), so
equal contents are equal references and nothing is hashed.
-/

open Lean Terrane

namespace Reference.Surface

/-! ## Bytes and trees -/

/-- The bytes of a string. -/
def utf8 (s : String) : Bytes := s.toUTF8.toList

/-- Bytes as a string, when they are UTF-8. -/
def text? (bytes : Bytes) : Option String :=
  String.fromUTF8? (ByteArray.mk bytes.toArray)

/-- Bytes that must be shown as a string. -/
def textOf (bytes : Bytes) : Except String String :=
  match text? bytes with
  | some s => .ok s
  | none => .error "bytes are not UTF-8"

/-- One lowercase hexadecimal digit. -/
def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

/-- Bytes as lowercase hexadecimal. -/
def hex (bytes : Bytes) : String :=
  String.ofList (bytes.flatMap fun b => [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)])

/-- The value of one lowercase hexadecimal digit. -/
def unhexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else none

/-- The bytes that hexadecimal digits denote. -/
def unhexChars : List Char → Option Bytes
  | [] => some []
  | high :: low :: rest => do
    let h ← unhexDigit high
    let l ← unhexDigit low
    let more ← unhexChars rest
    return UInt8.ofNat (h * 16 + l) :: more
  | [_] => none

/-- The bytes a lowercase hexadecimal string denotes. -/
def unhex (s : String) : Except String Bytes :=
  match unhexChars s.toList with
  | some bytes => .ok bytes
  | none => .error s!"not lowercase hexadecimal: {s}"

/-- The bytes an object gives as `"hex"` or `"text"`. -/
def bytesField (j : Json) : Except String Bytes :=
  match j.getObjValAs? String "hex" with
  | .ok s => unhex s
  | .error _ => utf8 <$> j.getObjValAs? String "text"

/-- Bytes as a `"text"` or `"hex"` field. -/
def bytesFields (bytes : Bytes) : List (String × Json) :=
  match text? bytes with
  | some s => [("text", s)]
  | none => [("hex", hex bytes)]

/-- Reads a `TREE`. -/
partial def litFromJson (j : Json) : Except String Nar.Lit :=
  match j.getObjVal? "file" with
  | .ok file => do
    return .file ((file.getObjValAs? Bool "executable").toOption.getD false) (← bytesField file)
  | .error _ =>
    match j.getObjValAs? String "symlink" with
    | .ok target => .ok (.symlink (utf8 target))
    | .error _ => do
      let entries ← (← (← j.getObjVal? "dir").getObj?).toList.mapM fun (name, node) => do
        return (utf8 name, ← litFromJson node)
      return .dir entries

/-- Writes a `TREE`. -/
partial def litToJson : Nar.Lit → Except String Json
  | .file executable contents =>
    .ok (Json.mkObj [("file", Json.mkObj (("executable", executable) :: bytesFields contents))])
  | .symlink target => do return Json.mkObj [("symlink", ← textOf target)]
  | .dir entries => do
    let fields ← entries.mapM fun (name, node) => do return (← textOf name, ← litToJson node)
    return Json.mkObj [("dir", Json.mkObj fields)]

/-- The stand-in for storing file bytes: the reference carries them. -/
def put (bytes : Bytes) : ContentRef := .inline ⟨bytes⟩

/-- The stand-in for reading file bytes back. -/
def read : ContentRef → Option Bytes
  | .inline chunk => some chunk.bytes
  | .chunked _ => none

/-- Reads a `TREE` as a node. -/
def nodeFromJson (j : Json) : Except String Node :=
  Nar.store put <$> litFromJson j

/-- Writes a node as a `TREE`. -/
def nodeToJson (node : Node) : Except String Json :=
  match Nar.literal read node with
  | some tree => litToJson tree
  | none => .error "a file's bytes are not in the tree"

/-- A path as a string. -/
def pathText (path : Path) : Except String String :=
  "/".intercalate <$> path.mapM textOf

/-- A string as a path of names. -/
def pathOf (s : String) : Path :=
  Surface.components (utf8 s)

/-- A number in octal with a leading zero. -/
def octal (n : Nat) : String :=
  "0" ++ String.ofList (Nat.toDigits 8 n)

/-- The number a non-empty octal string denotes. -/
def unoctal (s : String) : Except String Nat :=
  if s.isEmpty then .error "not octal: empty string"
  else
    s.toList.foldlM (init := 0) fun value c =>
      if '0' ≤ c ∧ c ≤ '7' then .ok (value * 8 + (c.toNat - 48)) else .error s!"not octal: {s}"

/-! ## `overlay`: committing an upper directory

```text
input:  {"lower": TREE, "upper": [[NAME, UPPER], ...]}
UPPER = {"file": {"mode": OCTAL, "text": STRING}}        (or "hex")
      | {"symlink": STRING}
      | {"dir": {"opaque": BOOL, "entries": [[NAME, UPPER], ...]}}
      | {"whiteout": true}
      | {"xwhiteout": true}
      | {"special": "fifo" | "socket" | {"char": [MAJOR, MINOR]} | {"block": [MAJOR, MINOR]}}
output: {"edits": [EDIT, ...], "committed": TREE}
     or {"refused": [PATH, ...]}
EDIT  = {"remove": PATH} | {"mkdir": PATH} | {"put": PATH, "node": TREE}
```

`upper` lists entries in the order the directory is read. `OCTAL` is a
string such as `"0755"`. `{"whiteout": true}` is the character device 0:0
and `{"xwhiteout": true}` is a Linux 6.7+ `user.overlay.whiteout` regular
0-byte file. -/

/-- Reads a device number pair. -/
def deviceFromJson (j : Json) : Except String (Nat × Nat) := do
  match (← j.getArr?).toList with
  | [major, minor] => return (← major.getNat?, ← minor.getNat?)
  | _ => throw "a device is [MAJOR, MINOR]"

mutual

/-- Reads an `UPPER`. -/
partial def upperFromJson (j : Json) : Except String Overlay.Upper :=
  match j.getObjVal? "file", j.getObjValAs? String "symlink", j.getObjVal? "dir", j.getObjVal? "special" with
  | .ok file, _, _, _ => do
    let contents ← bytesField file
    return .file (← unoctal (← file.getObjValAs? String "mode")) contents.length (put contents)
  | _, .ok target, _, _ => .ok (.symlink (utf8 target))
  | _, _, .ok dir, _ => do
    return .dir ((dir.getObjValAs? Bool "opaque").toOption.getD false) (← layerFromJson (← dir.getObjVal? "entries"))
  | _, _, _, .ok (.str "fifo") => .ok (.special .fifo)
  | _, _, _, .ok (.str "socket") => .ok (.special .socket)
  | _, _, _, .ok special =>
    match special.getObjVal? "char" with
    | .ok device => do
      let (major, minor) ← deviceFromJson device
      return .special (.charDevice major minor)
    | .error _ => do
      let (major, minor) ← deviceFromJson (← special.getObjVal? "block")
      return .special (.blockDevice major minor)
  | _, _, _, _ =>
    match j.getObjVal? "whiteout", j.getObjVal? "xwhiteout" with
    | .ok val, _ => do
      if ← val.getBool? then return .special .whiteout
      else throw "whiteout must be true"
    | _, .ok val => do
      if ← val.getBool? then return .xwhiteout
      else throw "xwhiteout must be true"
    | .error _, .error _ => throw "expected file, symlink, dir, special, whiteout, or xwhiteout"

/-- Reads an upper directory's entries. -/
partial def layerFromJson (j : Json) : Except String Overlay.Layer := do
  (← j.getArr?).toList.mapM fun entry => do
    match (← entry.getArr?).toList with
    | [name, node] => return (utf8 (← name.getStr?), ← upperFromJson node)
    | _ => throw "an entry is [NAME, UPPER]"

end

/-- Writes an `EDIT`. -/
def editToJson (edit : Overlay.Edit) : Except String Json := do
  let path ← pathText edit.path
  match edit.change with
  | .remove => return Json.mkObj [("remove", path)]
  | .mkdir => return Json.mkObj [("mkdir", path)]
  | .put node => return Json.mkObj [("put", path), ("node", ← nodeToJson node)]

/-- The `overlay` command. -/
def overlay (j : Json) : Except String Json := do
  let lower ← nodeFromJson (← j.getObjVal? "lower")
  let upper ← layerFromJson (← j.getObjVal? "upper")
  match Overlay.commit lower upper with
  | .ok committed =>
    return Json.mkObj [("edits", Json.arr (← (Overlay.edits upper).mapM editToJson).toArray),
      ("committed", ← nodeToJson committed)]
  | .error refused =>
    return Json.mkObj [("refused", Json.arr ((← refused.mapM pathText).map Json.str).toArray)]

/-! ## `nar`: the Nix archive of a tree

```text
input:  {"tree": TREE}
output: {"hex": HEX}        or {"hex": null} when the tree is not canonical
input:  {"hex": HEX}
output: {"tree": TREE}      or {"tree": null} when the archive is refused
``` -/

/-- The `nar` command. -/
def nar (j : Json) : Except String Json :=
  match j.getObjVal? "tree" with
  | .ok tree => do
    match Nar.serialize read (← nodeFromJson tree) with
    | some bytes => return Json.mkObj [("hex", hex bytes)]
    | none => return Json.mkObj [("hex", Json.null)]
  | .error _ => do
    match Nar.parse (← unhex (← j.getObjValAs? String "hex")) with
    | some tree => return Json.mkObj [("tree", ← litToJson tree)]
    | none => return Json.mkObj [("tree", Json.null)]

/-! ## `mount`: what the mounts present and how they are made

```text
input:  {"tree": TREE, "lookups": [PATH, ...], "list": PATH,
         "readOnly": {"fd": N, "uid": N, "gid": N},
         "image": {"image": STRING, "sealed": STRING},
         "writable": {"lower": STRING, "upper": STRING, "work": STRING}}
output: {"stats": [STAT | null, ...], "listing": [[NAME, KIND], ...],
         "readOnly": MOUNT, "image": MOUNT, "writable": MOUNT}
MOUNT = {"config": [CONFIG, ...] | null, "fallback": CALL | null}
CONFIG = {"descriptor": KEY, "path": STRING} | {"string": KEY, "value": STRING} | {"flag": KEY}
STAT  = {"ino": N, "kind": KIND, "mode": OCTAL, "uid": N, "gid": N, "nlink": N,
         "size": N, "blocks": N, "time": N}
KIND  = "regular" | "symlink" | "directory"
CALL  = {"fstype": STRING, "source": STRING, "flags": [STRING, ...],
         "options": [STRING, ...], "data": STRING}
```

Every input field is optional, and an output field is present when the
input that asks for it is. `stats` answers the lookups in order on one new
connection; `null` is a path that names nothing. `listing` is the directory
at `list`. `config` is the `fsconfig` call list and `fallback` the
`mount(2)` call for older kernels; `null` is a refusal. -/

/-- A file type's name. -/
def kindName : Mount.FileKind → String
  | .regular => "regular"
  | .symlink => "symlink"
  | .directory => "directory"

/-- Writes a `STAT`. -/
def statToJson (stat : Mount.Stat) : Json :=
  Json.mkObj [("ino", stat.ino), ("kind", kindName stat.attr.kind), ("mode", octal stat.attr.mode),
    ("uid", stat.attr.uid), ("gid", stat.attr.gid), ("nlink", stat.attr.nlink), ("size", stat.attr.size),
    ("blocks", stat.attr.blocks), ("time", stat.attr.time)]

/-- Answers lookups in order on one connection. -/
def statsJson (tree : Node) : Mount.Conn → List Path → List Json
  | _, [] => []
  | conn, path :: rest =>
    match Mount.stat conn tree path with
    | some (next, stat) => statToJson stat :: statsJson tree next rest
    | none => Json.null :: statsJson tree conn rest

/-- Writes a `CALL`. -/
def callToJson (call : Mount.MountCall) : Except String Json := do
  return Json.mkObj [("fstype", ← textOf call.fstype), ("source", ← textOf call.source),
    ("flags", Json.arr ((← call.flags.mapM fun flag => textOf flag.text).map Json.str).toArray),
    ("options", Json.arr ((← call.options.mapM textOf).map Json.str).toArray),
    ("data", ← textOf call.data)]

/-- Writes a call that may have been refused. -/
def callOptionToJson : Option Mount.MountCall → Except String Json
  | some call => callToJson call
  | none => .ok Json.null

/-- Writes a `CONFIG`. -/
def configToJson : Mount.Config → Except String Json
  | .descriptor key path => do return Json.mkObj [("descriptor", ← textOf key), ("path", ← textOf path)]
  | .string key value => do return Json.mkObj [("string", ← textOf key), ("value", ← textOf value)]
  | .flag key => do return Json.mkObj [("flag", ← textOf key)]

/-- Writes a `MOUNT`. -/
def mountToJson (config : Option (List Mount.Config)) (fallback : Option Mount.MountCall) :
    Except String Json := do
  let calls ← match config with
    | some calls => Json.arr <$> (calls.mapM configToJson).map List.toArray
    | none => pure Json.null
  return Json.mkObj [("config", calls), ("fallback", ← callOptionToJson fallback)]

/-- The `mount` command. -/
def mount (j : Json) : Except String Json := do
  let mut fields : List (String × Json) := []
  if let .ok treeJson := j.getObjVal? "tree" then
    let tree ← nodeFromJson treeJson
    if let .ok lookups := j.getObjValAs? (List String) "lookups" then
      fields := fields ++ [("stats", Json.arr (statsJson tree Mount.Conn.open (lookups.map pathOf)).toArray)]
    if let .ok list := j.getObjValAs? String "list" then
      let entries ← match Tree.lookup tree (pathOf list) with
        | some node => (Mount.listing node).mapM fun (name, kind) => do
            return Json.arr #[Json.str (← textOf name), Json.str (kindName kind)]
        | none => throw s!"nothing at {list}"
      fields := fields ++ [("listing", Json.arr entries.toArray)]
  if let .ok fuse := j.getObjVal? "readOnly" then
    let fd ← fuse.getObjValAs? Nat "fd"
    let uid ← fuse.getObjValAs? Nat "uid"
    let gid ← fuse.getObjValAs? Nat "gid"
    fields := fields ++
      [("readOnly", ← mountToJson (some (Mount.readOnlyConfig fd uid gid)) (some (Mount.readOnlyMount fd uid gid)))]
  if let .ok image := j.getObjVal? "image" then
    let layer := utf8 (← image.getObjValAs? String "image")
    let sealedDir := utf8 (← image.getObjValAs? String "sealed")
    fields := fields ++
      [("image", ← mountToJson (Mount.imageSetup layer sealedDir) (Mount.imageMount layer sealedDir))]
  if let .ok writable := j.getObjVal? "writable" then
    let lower := utf8 (← writable.getObjValAs? String "lower")
    let upper := utf8 (← writable.getObjValAs? String "upper")
    let work := utf8 (← writable.getObjValAs? String "work")
    fields := fields ++
      [("writable", ← mountToJson (Mount.writableSetup lower upper work) (Mount.writableMount lower upper work))]
  return Json.mkObj fields

/-! ## `view`: resolving a path through a view

```text
input:  {"tree": TREE, "subdir": PATH, "path": STRING}
output: {"place": PATH, "node": TREE}
     or {"refused": "notFound" | "notDirectory" | "tooManyLinks"}
```

`subdir` may be omitted and is then the tree's root. `path` is path text as
a client supplies it; it may be absolute and may hold `.` and `..`. `place`
is the node reached, as a path from the tree's root. -/

/-- A resolution failure's name. -/
def resolveErrorName : Surface.ResolveError → String
  | .notFound => "notFound"
  | .notDirectory => "notDirectory"
  | .tooManyLinks => "tooManyLinks"

/-- The `view` command. -/
def view (j : Json) : Except String Json := do
  let tree ← nodeFromJson (← j.getObjVal? "tree")
  let subdir := pathOf ((j.getObjValAs? String "subdir").toOption.getD "")
  let path ← j.getObjValAs? String "path"
  match (Surface.View.mk tree subdir).resolve (utf8 path) with
  | .ok (place, node) => return Json.mkObj [("place", ← pathText place), ("node", ← nodeToJson node)]
  | .error problem => return Json.mkObj [("refused", resolveErrorName problem)]

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("overlay", overlay), ("nar", nar), ("mount", mount), ("view", view)]

end Reference.Surface
