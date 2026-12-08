import Lean.Data.Json
import Terrane.Format.Index.Check
import Terrane.Format.Index.Limits
import Terrane.Fuse.Theorems
import Terrane.Composefs
import Terrane.Realize
import Reference.Tree
import Reference.Surface

/-!
# Reference commands: Index

The commands `index`, `fuse`, `composefs`, and `realize` answer from
`Terrane.Format.Index`, `Terrane.Fuse`, `Terrane.Composefs`, and
`Terrane.Realize`. This file only translates JSON.

Trees are written in the `NODE` form of `Reference.Tree`. A tree's files are
described beside it, keyed by the digest of the file's content reference:

```text
FILES = [FILE, ...]
FILE  = {"content": D, "bytes": NAME}     the file's bytes; its sealed-file
                                          id is computed from them
      | {"content": D, "sealed": D}       only the sealed-file id is known
        optional "verity": HEX            the sealed file's fs-verity digest
        optional "resident": BOOL         whether it is sealed on the host;
                                          true when omitted
ATTR  = {"kind": "regular" | "symlink" | "directory", "mode": OCTAL,
         "uid": N, "gid": N, "nlink": N, "size": N, "blocks": N, "time": N}
```

A file that `FILES` does not list has the sealed-file id of 32 zero bytes
and no bytes. `NAME` is a string or `{"hex": HEX}`, as in `Reference.Tree`.
-/

open Lean Terrane

namespace Reference.Index

open Reference.Tree (nameToJson nameFromJson pathFromJson pathToJson digestToJson digestFromJson nodeToJson
  nodeFromJson contentToJson hex utf8 canonicalField)
open Reference.Surface (octal kindName)

/-! ## Files -/

/-- One `FILE`. -/
structure FileSpec where
  /-- The digest of the content reference. -/
  content : Digest
  /-- The sealed-file id. -/
  sealed : Digest
  /-- The file's bytes, when given. -/
  bytes : Option Bytes
  /-- The fs-verity digest. -/
  verity : Bytes
  /-- Whether the sealed file is on the host. -/
  resident : Bool

/-- Reads one `FILE`. -/
def fileSpecFromJson (j : Json) : Except String FileSpec := do
  let content ← digestFromJson (← j.getObjVal? "content")
  let bytes ← match j.getObjVal? "bytes" with
    | .ok value => some <$> nameFromJson value
    | .error _ => pure none
  let sealed ← match bytes with
    | some value => pure (Format.Index.fileId value)
    | none => digestFromJson (← j.getObjVal? "sealed")
  let verity ← match j.getObjValAs? String "verity" with
    | .ok digits =>
      match Ident.hexDecode (utf8 digits) with
      | some value => pure value
      | none => throw s!"not lowercase hexadecimal: {digits}"
    | .error _ => pure []
  let resident := (j.getObjValAs? Bool "resident").toOption.getD true
  return { content, sealed, bytes, verity, resident }

/-- Reads `FILES` from a field; an absent field is no files. -/
def filesFromJson (j : Json) : Except String (List FileSpec) :=
  match j.getObjVal? "files" with
  | .ok value => do (← value.getArr?).toList.mapM fileSpecFromJson
  | .error _ => pure []

/-- The sealed-file id of a content reference. -/
def sealingOf (files : List FileSpec) (content : ContentRef) : Digest :=
  match files.find? fun file => file.content = Format.Index.contentDigest content with
  | some file => file.sealed
  | none => ⟨List.replicate 32 0⟩

/-- The file with a sealed-file id. -/
def fileOf (files : List FileSpec) (id : Digest) : Option FileSpec :=
  files.find? fun file => file.sealed = id

/-- Writes an `ATTR`. -/
def attrToJson (attr : Mount.Attr) : Json :=
  Json.mkObj [("kind", kindName attr.kind), ("mode", octal attr.mode), ("uid", attr.uid), ("gid", attr.gid),
    ("nlink", attr.nlink), ("size", attr.size), ("blocks", attr.blocks), ("time", attr.time)]

/-- An optional value, `null` when absent. -/
def optionToJson {α : Type} (write : α → Json) : Option α → Json
  | some value => write value
  | none => Json.null

/-! ## `index`

```text
input:  {"file": NAME}
output: {"id": D}                       the sealed-file id of those bytes

input:  {"tree": NODE, "files": FILES, "locate": [PATH, ...]}
output: {"hex": HEX, "id": D, "entries": [ENTRY, ...], "located": [N | null, ...]}
     or {"error": "notCanonical", "input": "tree"} | {"error": "tooLarge"}

input:  {"hex": HEX}
output: {"valid": true, "checks": true, "tree": NODE, "entries": [ENTRY, ...]}
     or {"valid": false, "checks": false,
         "problem": "unreadable" | "noTree" | "notCanonical" | "notExact"}

ENTRY = {"parent": N, "name": NAME, "kind": "file", "executable": BOOL,
         "size": N, "content": CONTENT, "sealed": D}
      | {"parent": N, "name": NAME, "kind": "symlink", "target": NAME}
      | {"parent": N, "name": NAME, "kind": "directory", "first": N,
         "count": N, "links": N}
```

The first form is `Format.Index.fileId`. The second is `compile`: `hex` is
the index, `id` the index's own sealed-file id, `entries` its table, and
`located` the entry `locate` finds for each path. `locate` may be omitted.
The third is `validate`, with `diagnose` naming the first failed check;
`checks` is the verdict of the direct checks (`Format.Index.checks`), which
always equals `valid`. -/

/-- One table entry as JSON. -/
def rowToJson (row : Format.Index.Row) : Json :=
  let rest : List (String × Json) :=
    match row.payload with
    | .file executable size content sealed =>
      [("kind", "file"), ("executable", executable), ("size", size), ("content", contentToJson content),
        ("sealed", digestToJson sealed)]
    | .symlink target => [("kind", "symlink"), ("target", nameToJson target)]
    | .dir first count links => [("kind", "directory"), ("first", first), ("count", count), ("links", links)]
  let common : List (String × Json) := [("parent", row.parent), ("name", nameToJson row.name)]
  Json.mkObj (common ++ rest)

/-- A problem's name. -/
def problemName : Format.Index.Problem → String
  | .unreadable => "unreadable"
  | .noTree => "noTree"
  | .notCanonical => "notCanonical"
  | .notExact => "notExact"

/-- The `index` command. -/
def index (j : Json) : Except String Json := do
  if let .ok bytes := j.getObjVal? "file" then
    return Json.mkObj [("id", digestToJson (Format.Index.fileId (← nameFromJson bytes)))]
  if let .ok digits := j.getObjValAs? String "hex" then
    let some bytes := Ident.hexDecode (utf8 digits) | throw "not lowercase hexadecimal"
    match Format.Index.validate bytes, Format.Index.diagnose bytes with
    | some valid, _ =>
      return Json.mkObj [("valid", true), ("checks", Format.Index.checks bytes), ("tree", nodeToJson valid.tree),
        ("entries", Json.arr (valid.table.map rowToJson).toArray)]
    | none, problem =>
      return Json.mkObj [("valid", false), ("checks", Format.Index.checks bytes),
        ("problem", optionToJson (fun p => Json.str (problemName p)) problem)]
  match ← canonicalField j "tree" with
  | .error refusal => return refusal
  | .ok tree =>
    let files ← filesFromJson j
    let sealing := sealingOf files
    if !Format.Index.fits sealing tree then return Json.mkObj [("error", "tooLarge")]
    let bytes := Format.Index.compile sealing tree
    let some valid := Format.Index.validate bytes | throw "the compiled index does not validate"
    let paths ← match j.getObjVal? "locate" with
      | .ok value => do (← value.getArr?).toList.mapM pathFromJson
      | .error _ => pure []
    return Json.mkObj [("hex", hex bytes), ("id", digestToJson (Format.Index.indexId sealing tree)),
      ("entries", Json.arr (valid.table.map rowToJson).toArray),
      ("located", Json.arr (paths.map fun path =>
        optionToJson (fun entry : Nat => (entry : Json)) (Format.Index.locate valid path)).toArray)]

/-! ## `fuse`

```text
input:  {"tree": NODE, "files": FILES, "mode": "pinned" | "following",
         "passthrough": BOOL, "lease": N, "requests": [REQUEST, ...]}
output: {"replies": [REPLY, ...]}
     or {"error": "notCanonical", "input": "tree"} | {"error": "tooLarge"}

REQUEST = {"op": "lookup", "parent": N, "name": NAME}
        | {"op": "forget", "ino": N, "count": N}
        | {"op": "getattr" | "readlink" | "opendir", "ino": N}
        | {"op": "readdir" | "readdirplus" | "read", "ino": N, "handle": N,
           "offset": N, "size": N}
        | {"op": "releasedir" | "release", "ino": N, "handle": N}
        | {"op": "open", "ino": N, "writing": BOOL}
        | {"op": "statfs"} | {"op": "destroy"} | {"op": "other"}
        | {"op": "write", "kind": WRITE, "ino": N}
WRITE   = "setattr" | "mknod" | "mkdir" | "unlink" | "rmdir" | "symlink"
        | "rename" | "link" | "write" | "create" | "setxattr"
        | "removexattr" | "fallocate" | "copyFileRange"
REPLY   = {"silent": true} | {"ok": true}
        | {"error": ERRNO NAME, "errno": N}
        | {"entry": {"ino": N, "attr": ATTR, "valid": "unlimited" | "zero"}}
        | {"attr": {"ino": N, "attr": ATTR, "valid": "unlimited" | "zero"}}
        | {"link": NAME}
        | {"opened": {"handle": N, "backing": N | null}}
        | {"data": NAME}
        | {"entries": [DIRENT, ...]}
        | {"entriesPlus": [DIRENT with "attr": ATTR | null, ...], "valid": ...}
        | {"statfs": {"blockSize": N, "blocks": N, "files": N, "filesFree": N, "nameMax": N}}
DIRENT  = {"ino": N, "next": N, "kind": KIND, "name": NAME}
```

The requests run in order with `Fuse.step` on one new connection over the
tree's index. The host has the files that `FILES` gives bytes for and marks
resident: the cache answers the mount's own lease with descriptor
`100 + k` for the file at position `k` of `FILES`, and nothing for any other
file or lease. `mode` is pinned, `passthrough` false, and `lease` 1 when
omitted. -/

/-- Positions paired with items. -/
def numbered {α : Type} : Nat → List α → List (Nat × α)
  | _, [] => []
  | next, item :: rest => (next, item) :: numbered (next + 1) rest

/-- The host a `FILES` list describes, for a mount holding `lease`. -/
def envOf (files : List FileSpec) (lease : Nat) : Fuse.Env :=
  let held : List (Digest × Nat × Bytes) := (numbered 100 files).filterMap fun (descriptor, file) =>
    if file.resident then file.bytes.map fun bytes => (file.sealed, descriptor, bytes) else none
  let descriptorOf (id : Digest) : Option Nat := (held.find? fun entry => entry.1 = id).map (·.2.1)
  { fs :=
      { inode := fun inode =>
          (held.find? fun entry => entry.2.1 = inode).map fun entry =>
            ⟨entry.2.2, 0, true, Host.sealedMode, true, true, some (Format.Index.fileId entry.2.2)⟩
        staging := fun _ => none
        sealed := descriptorOf
        durable := fun id => (descriptorOf id).isSome
        pending := fun _ => none }
    obtain := fun asked id => if asked = lease then descriptorOf id else none }

/-- Reads a `WRITE`. -/
def writeOpFromJson (name : String) : Except String Fuse.WriteOp :=
  match name with
  | "setattr" => pure .setattr
  | "mknod" => pure .mknod
  | "mkdir" => pure .mkdir
  | "unlink" => pure .unlink
  | "rmdir" => pure .rmdir
  | "symlink" => pure .symlink
  | "rename" => pure .rename
  | "link" => pure .link
  | "write" => pure .write
  | "create" => pure .create
  | "setxattr" => pure .setxattr
  | "removexattr" => pure .removexattr
  | "fallocate" => pure .fallocate
  | "copyFileRange" => pure .copyFileRange
  | other => throw s!"unknown write request {other}"

/-- Reads a `REQUEST`. -/
def requestFromJson (j : Json) : Except String Fuse.Request := do
  let nat (field : String) : Except String Nat := j.getObjValAs? Nat field
  match ← j.getObjValAs? String "op" with
  | "lookup" => return .lookup (← nat "parent") (← nameFromJson (← j.getObjVal? "name"))
  | "forget" => return .forget (← nat "ino") (← nat "count")
  | "getattr" => return .getattr (← nat "ino")
  | "readlink" => return .readlink (← nat "ino")
  | "opendir" => return .opendir (← nat "ino")
  | "readdir" => return .readdir (← nat "ino") (← nat "handle") (← nat "offset") (← nat "size")
  | "readdirplus" => return .readdirplus (← nat "ino") (← nat "handle") (← nat "offset") (← nat "size")
  | "releasedir" => return .releasedir (← nat "ino") (← nat "handle")
  | "open" => return .openFile (← nat "ino") (← j.getObjValAs? Bool "writing")
  | "read" => return .read (← nat "ino") (← nat "handle") (← nat "offset") (← nat "size")
  | "release" => return .release (← nat "ino") (← nat "handle")
  | "statfs" => return .statfs
  | "destroy" => return .destroy
  | "write" => return .write (← writeOpFromJson (← j.getObjValAs? String "kind")) (← nat "ino")
  | "other" => return .other
  | other => throw s!"unknown request {other}"

/-- A timeout's name. -/
def timeoutName : Fuse.Timeout → String
  | .unlimited => "unlimited"
  | .zero => "zero"

/-- The fields of a `DIRENT`. -/
def direntFields (entry : Fuse.Dirent) : List (String × Json) :=
  [("ino", entry.ino), ("next", entry.next), ("kind", kindName entry.kind), ("name", nameToJson entry.name)]

/-- Writes a `REPLY`. -/
def replyToJson : Fuse.Reply → Json
  | .silent => Json.mkObj [("silent", true)]
  | .ok => Json.mkObj [("ok", true)]
  | .error errno => Json.mkObj [("error", errno.name), ("errno", errno.code)]
  | .entry ino attr valid =>
    Json.mkObj [("entry", Json.mkObj [("ino", ino), ("attr", attrToJson attr), ("valid", timeoutName valid)])]
  | .attr ino attr valid =>
    Json.mkObj [("attr", Json.mkObj [("ino", ino), ("attr", attrToJson attr), ("valid", timeoutName valid)])]
  | .link target => Json.mkObj [("link", nameToJson target)]
  | .opened handle backing =>
    Json.mkObj [("opened", Json.mkObj [("handle", handle),
      ("backing", optionToJson (fun descriptor : Nat => (descriptor : Json)) backing)])]
  | .data bytes => Json.mkObj [("data", nameToJson bytes)]
  | .entries list => Json.mkObj [("entries", Json.arr (list.map fun entry => Json.mkObj (direntFields entry)).toArray)]
  | .entriesPlus list valid =>
    Json.mkObj [("entriesPlus", Json.arr (list.map fun (entry, attr) =>
        Json.mkObj (direntFields entry ++ [(("attr", optionToJson attrToJson attr) : String × Json)])).toArray),
      ("valid", timeoutName valid)]
  | .statfs report =>
    Json.mkObj [("statfs", Json.mkObj [("blockSize", report.blockSize), ("blocks", report.blocks),
      ("files", report.files), ("filesFree", report.filesFree), ("nameMax", report.nameMax)])]

/-- Runs requests in order. -/
def runRequests (index : Format.Index.Index) (config : Fuse.Config) (env : Fuse.Env) :
    Fuse.State → List Fuse.Request → List Fuse.Reply
  | _, [] => []
  | state, request :: rest =>
    (Fuse.step index config env state request).2 ::
      runRequests index config env (Fuse.step index config env state request).1 rest

/-- A tree's validated index, or the refusal to answer with. -/
def indexOf (j : Json) (files : List FileSpec) : Except String (Except Json Format.Index.Index) := do
  match ← canonicalField j "tree" with
  | .error refusal => return .error refusal
  | .ok tree =>
    if !Format.Index.fits (sealingOf files) tree then return .error (Json.mkObj [("error", "tooLarge")])
    let some valid := Format.Index.validate (Format.Index.compile (sealingOf files) tree)
      | throw "the compiled index does not validate"
    return .ok valid

/-- The `fuse` command. -/
def fuse (j : Json) : Except String Json := do
  let files ← filesFromJson j
  let mode : Surface.ReaderMode ← match (j.getObjValAs? String "mode").toOption.getD "pinned" with
    | "pinned" => pure .pinned
    | "following" => pure .following
    | other => throw s!"unknown mode {other}"
  let config : Fuse.Config :=
    { mode, lease := (j.getObjValAs? Nat "lease").toOption.getD 1,
      passthrough := (j.getObjValAs? Bool "passthrough").toOption.getD false }
  let requests ← (← j.getObjValAs? (Array Json) "requests").toList.mapM requestFromJson
  match ← indexOf j files with
  | .error refusal => return refusal
  | .ok valid =>
    let replies := runRequests valid config (envOf files config.lease) Fuse.State.start requests
    return Json.mkObj [("replies", Json.arr (replies.map replyToJson).toArray)]

/-! ## `composefs`

```text
input:  {"tree": NODE, "files": FILES}
output: {"dump": NAME, "lines": [NAME, ...]}
     or {"error": "notCanonical", "input": "tree"}
     or {"error": "notResident"} | {"error": "notExpressible"}
```

`dump` is `Composefs.image`: the text to give `mkcomposefs --from-file`.
`lines` are its lines without their newlines. A file's digest field is the
`verity` its `FILE` gives. -/

/-- The `composefs` command. -/
def composefs (j : Json) : Except String Json := do
  let files ← filesFromJson j
  let present (id : Digest) : Bool := ((fileOf files id).map (·.resident)).getD false
  let verity (id : Digest) : Bytes := ((fileOf files id).map (·.verity)).getD []
  match ← canonicalField j "tree" with
  | .error refusal => return refusal
  | .ok tree =>
    match Composefs.image present (sealingOf files) verity tree with
    | some text =>
      return Json.mkObj [("dump", nameToJson text),
        ("lines", Json.arr ((Composefs.lines (sealingOf files) verity tree).map fun entry =>
          nameToJson entry.text).toArray)]
    | none =>
      let reason := if Composefs.resident present (sealingOf files) verity tree then "notExpressible" else "notResident"
      return Json.mkObj [("error", reason)]

/-! ## `realize`

```text
input:  {"tree": NODE, "files": FILES, "imageSupported": BOOL, "paths": [PATH, ...]}
output: {"how": "image" | "fuse", "sees": [{"path": PATH, "fuse": SEEN | null, "image": SEEN | null}, ...]}
     or {"error": "notCanonical", "input": "tree"} | {"error": "tooLarge"}

input:  {"mounted": [STRING, ...], "new": STRING}
output: {"visible": [STRING | null, ...]}

SEEN = {"kind": KIND, "mode": OCTAL, "uid": N, "gid": N, "nlink": N, "time": N,
        "size": N | null, "target": NAME | null, "bytes": NAME | null}
```

The first form is `Realize.choose` for the tree on a host that has the
resident files, and for each path what `Realize.fuseSees` and
`Realize.imageSees` present there; `image` is what the image mount would
present whether or not it is the one chosen. `paths` may be omitted.

The second form is `Realize.replace`: `mounted` names the mounts on a mount
point, top first, each a one-entry directory holding a link of that name,
and `visible` is what a reader sees at each step. -/

/-- Writes a `SEEN`. -/
def seenToJson (seen : Realize.Seen) : Json :=
  Json.mkObj [("kind", kindName seen.attr.kind), ("mode", octal seen.attr.mode), ("uid", seen.attr.uid),
    ("gid", seen.attr.gid), ("nlink", seen.attr.nlink), ("time", seen.attr.time),
    ("size", optionToJson (fun size : Nat => (size : Json)) seen.attr.size),
    ("target", optionToJson nameToJson seen.target), ("bytes", optionToJson nameToJson seen.bytes)]

/-- The tree that stands for a named mount in a `replace` input. -/
def marker (name : String) : Node :=
  .dir [(utf8 name, .symlink (utf8 name))]

/-- The name of a marker tree. -/
def markerName : Node → Json
  | .dir [(name, _)] => nameToJson name
  | _ => Json.null

/-- The `realize` command. -/
def realize (j : Json) : Except String Json := do
  if let .ok mounted := j.getObjValAs? (List String) "mounted" then
    let new ← j.getObjValAs? String "new"
    let states := Realize.replace (marker new) (mounted.map marker)
    return Json.mkObj [("visible", Json.arr (states.map fun state =>
      optionToJson markerName (Realize.visible state)).toArray)]
  let files ← filesFromJson j
  let sealing := sealingOf files
  let store (id : Digest) : Option Bytes := (fileOf files id).bind (·.bytes)
  let sealedDir (path : Bytes) : Option Bytes :=
    (files.find? fun file => Composefs.payloadPath file.sealed = path).bind (·.bytes)
  let verity (id : Digest) : Bytes := ((fileOf files id).map (·.verity)).getD []
  let host : Realize.Host :=
    { imageSupported := (j.getObjValAs? Bool "imageSupported").toOption.getD true
      present := fun id => ((fileOf files id).map (·.resident)).getD false
      verity := verity }
  let paths ← match j.getObjVal? "paths" with
    | .ok value => do (← value.getArr?).toList.mapM pathFromJson
    | .error _ => pure []
  match ← indexOf j files with
  | .error refusal => return refusal
  | .ok valid =>
    let how := match Realize.choose host sealing valid.tree with
      | .image => "image"
      | .fuse => "fuse"
    return Json.mkObj [("how", how),
      ("sees", Json.arr (paths.map fun path =>
        Json.mkObj [("path", pathToJson path),
          ("fuse", optionToJson seenToJson (Realize.fuseSees valid store path)),
          ("image", optionToJson seenToJson
            (Realize.imageSees (Composefs.lines sealing verity valid.tree) sealedDir path))]).toArray)]

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("index", index), ("fuse", fuse), ("composefs", composefs), ("realize", realize)]

end Reference.Index
