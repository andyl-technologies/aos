import Lean.Data.Json
import Terrane.Cache.Reapi
import Terrane.Cache.Oci
import Terrane.Cache.Actions
import Terrane.Cache.Retention
import Reference.Tree

/-!
# Reference commands: Caches

Four commands: `reapi`, `oci`, and `actions` play a sequence of requests
against a cache surface and report each answer and the tree afterwards;
`retention` runs the retention job over a tree. This file only translates
JSON; every answer comes from `Terrane.Cache`.

Trees in these vectors carry file contents literally:

```text
TEXT: STRING            the string's UTF-8 bytes
    | {"hex": HEX}      any bytes, as lowercase hexadecimal
PATH: [TEXT, ...]
LIT:  {"type": "file", "contents": TEXT}
    | {"type": "symlink", "target": TEXT}
    | {"type": "dir", "entries": [{"name": TEXT, "node": LIT}, ...]}
```

The commands use a content store in which a content reference carries the
file's bytes, so nothing has to be chunked or hashed to read a vector. The
surfaces depend on the store only through `Terrane.Cache.Contents`. A file
is written back as a string when its bytes are UTF-8 and as `{"hex": HEX}`
otherwise. Every digest in a vector is a real SHA-256.

A command given a tree that is not canonical, or that its surface's check
rejects, answers `{"error": "notWellFormed"}`.
-/

open Lean Terrane Terrane.Cache
open Reference.Tree (utf8 nameToJson nameFromJson pathToJson pathFromJson)

namespace Reference.Caches

/-! ## Shared translation -/

/-- The content store of the vectors: a reference carries the bytes. -/
def contents : Contents where
  read
    | .inline chunk => some chunk.bytes
    | .chunked manifest => some manifest.bytes
  write bytes := .inline ⟨bytes⟩
  round _ := rfl

/-- Reads a literal tree. -/
partial def litFromJson (j : Json) : Except String Node := do
  match ← j.getObjValAs? String "type" with
  | "file" => return contents.file (← nameFromJson (← j.getObjVal? "contents"))
  | "symlink" => return .symlink (← nameFromJson (← j.getObjVal? "target"))
  | "dir" =>
    let entries ← (← j.getObjValAs? (Array Json) "entries").toList.mapM fun entry => do
      let name ← nameFromJson (← entry.getObjVal? "name")
      let node ← litFromJson (← entry.getObjVal? "node")
      return (name, node)
    return .dir entries
  | other => throw s!"unknown node type {other}"

/-- Writes a literal tree. -/
partial def litToJson : Node → Json
  | .file _ _ content =>
    Json.mkObj [("type", "file"), ("contents", nameToJson ((contents.read content).getD []))]
  | .symlink target => Json.mkObj [("type", "symlink"), ("target", nameToJson target)]
  | .dir entries =>
    Json.mkObj [("type", "dir"),
      ("entries", Json.arr (entries.map fun (name, node) =>
        Json.mkObj [("name", nameToJson name), ("node", litToJson node)]).toArray)]

/-- A text field. -/
def textField (j : Json) (key : String) : Except String Bytes := do
  nameFromJson (← j.getObjVal? key)

/-- An array field, each element read by `read`. -/
def listField {τ : Type} (j : Json) (key : String) (read : Json → Except String τ) :
    Except String (List τ) := do
  (← j.getObjValAs? (Array Json) key).toList.mapM read

/-- An array field that may be absent. -/
def listFieldOr {τ : Type} (j : Json) (key : String) (read : Json → Except String τ) :
    Except String (List τ) :=
  match j.getObjVal? key with
  | .ok _ => listField j key read
  | .error _ => pure []

/-- Bytes or nothing. -/
def optionToJson : Option Bytes → Json
  | some bytes => nameToJson bytes
  | none => Json.null

/-- The answer for a tree a surface cannot present. -/
def notWellFormed : Json := Json.mkObj [("error", "notWellFormed")]

/-- A verb's name. -/
def verbName : Authz.Verb → String
  | .read => "read"
  | .fork => "fork"
  | .commit => "commit"
  | .tag => "tag"
  | .admin => "admin"

/-- Plays requests in order, threading the tree. -/
def play {Request : Type} (serve : Request → Node → Json × Node) (requests : List Request)
    (tree : Node) : List Json × Node :=
  requests.foldl
    (fun (answers, current) request =>
      let (answer, next) := serve request current
      (answers ++ [answer], next))
    ([], tree)

/-- The answer of a played sequence. -/
def played (result : List Json × Node) : Json :=
  Json.mkObj [("responses", Json.arr result.1.toArray), ("tree", litToJson result.2)]

/-! ## `reapi`

```text
input:   {"tree": LIT, "outputs": [{"result": TEXT, "digests": [DIGEST, ...]}, ...],
          "requests": [REQUEST, ...]}
DIGEST:  {"hash": STRING, "size": N}       hash is 64 lowercase hex digits
REQUEST: {"call": "findMissing", "digests": [DIGEST, ...]}
       | {"call": "readBlob", "digest": DIGEST}
       | {"call": "writeBlob", "digest": DIGEST, "bytes": TEXT}
       | {"call": "getActionResult", "action": DIGEST}
       | {"call": "updateActionResult", "action": DIGEST, "result": TEXT}
output:  {"responses": [RESPONSE, ...], "tree": LIT}
      or {"error": "notWellFormed"}
RESPONSE: {"verb": VERB, "missing": [DIGEST, ...]}
        | {"verb": VERB, "blob": TEXT | null}
        | {"verb": VERB, "result": TEXT | null}
        | {"verb": VERB, "written": true}
        | {"verb": VERB, "refused": "digestMismatch" | "invalidDigest" | "notFound"}
```

`outputs` stands for the gateway's parse of `ActionResult` messages: it
lists, for a result's bytes, the digests that result names. A result not
listed names none; `outputs` may be omitted. Each request is answered by
`Terrane.Cache.Reapi.serve`; `verb` is the verb the call's token needs
(`Call.verb`). The tree is checked with `Reapi.check`. -/

namespace ReapiCommand

open Terrane.Cache.Reapi

/-- Reads a digest. -/
def digestFromJson (j : Json) : Except String BlobDigest := do
  return ⟨utf8 (← j.getObjValAs? String "hash"), ← j.getObjValAs? Nat "size"⟩

/-- Writes a digest. -/
def digestToJson (digest : BlobDigest) : Json :=
  Json.mkObj [("hash", nameToJson digest.hash), ("size", digest.size)]

/-- Reads a request. -/
def callFromJson (j : Json) : Except String Call := do
  match ← j.getObjValAs? String "call" with
  | "findMissing" => return .findMissing (← listField j "digests" digestFromJson)
  | "readBlob" => return .readBlob (← digestFromJson (← j.getObjVal? "digest"))
  | "writeBlob" =>
    return .write (.writeBlob (← digestFromJson (← j.getObjVal? "digest")) (← textField j "bytes"))
  | "getActionResult" => return .getActionResult (← digestFromJson (← j.getObjVal? "action"))
  | "updateActionResult" =>
    return .write (.updateActionResult (← digestFromJson (← j.getObjVal? "action"))
      (← textField j "result"))
  | other => throw s!"unknown call {other}"

/-- A refusal's name. -/
def errorName : Error → String
  | .digestMismatch => "digestMismatch"
  | .invalidDigest => "invalidDigest"
  | .notFound => "notFound"

/-- Writes a response. -/
def responseToJson (verb : Authz.Verb) (response : Response) : Json :=
  let body : String × Json :=
    match response with
    | .missing digests => ("missing", Json.arr (digests.map digestToJson).toArray)
    | .blob bytes => ("blob", optionToJson bytes)
    | .actionResult result => ("result", optionToJson result)
    | .written => ("written", true)
    | .refused error => ("refused", errorName error)
  Json.mkObj [("verb", verbName verb), body]

/-- The `reapi` command. -/
def run (j : Json) : Except String Json := do
  let tree ← litFromJson (← j.getObjVal? "tree")
  let table ← listFieldOr j "outputs" fun entry => do
    return (← textField entry "result", ← listField entry "digests" digestFromJson)
  let outputs := fun result => (table.lookup result).getD []
  let calls ← listField j "requests" callFromJson
  if !check contents tree then return notWellFormed
  return played <| play
    (fun call current =>
      let (response, next) := serve contents outputs call current
      (responseToJson call.verb response, next))
    calls tree

end ReapiCommand

/-! ## `oci`

```text
input:   {"tree": LIT, "requests": [REQUEST, ...]}
REQUEST: {"repo": STRING, "call": "headBlob" | "getBlob" | "deleteBlob", "digest": STRING}
       | {"repo": STRING, "call": "putBlob", "digest": STRING, "bytes": TEXT}
       | {"repo": STRING, "call": "mountBlob", "from": STRING, "digest": STRING}
       | {"repo": STRING, "call": "getManifest", "reference": REF}
       | {"repo": STRING, "call": "putManifest", "reference": REF, "bytes": TEXT,
          "refs": [STRING, ...]}
       | {"repo": STRING, "call": "listTags"}
       | {"repo": STRING, "call": "deleteManifest", "digest": STRING}
REF:     {"tag": STRING} | {"digest": STRING}
output:  {"responses": [RESPONSE, ...], "tree": LIT}
      or {"error": "notWellFormed"}
RESPONSE: {"verb": VERB, "found": N}
        | {"verb": VERB, "blob": TEXT}
        | {"verb": VERB, "manifest": TEXT, "digest": STRING}
        | {"verb": VERB, "tags": [STRING, ...]}
        | {"verb": VERB, "created": STRING}
        | {"verb": VERB, "mounted": true}
        | {"verb": VERB, "deleted": true}
        | {"verb": VERB, "refused": CODE}
CODE:    "digestInvalid" | "nameInvalid" | "tagInvalid" | "manifestBlobUnknown"
       | "manifestUnknown" | "blobUnknown" | "denied"
```

Digests are `sha256:` and 64 hexadecimal digits. `refs` lists the digests of
the blobs the manifest references, as the gateway would extract them. Each
request is answered by `Terrane.Cache.Oci.serve`. The tree must be
canonical; the model has no executable check of the registry invariant, so a
vector starts from a tree that satisfies it. -/

namespace OciCommand

open Terrane.Cache.Oci

/-- Reads a manifest reference. -/
def referenceFromJson (j : Json) : Except String Reference :=
  match j.getObjValAs? String "tag" with
  | .ok name => pure (.tag (utf8 name))
  | .error _ => do return .digest (utf8 (← j.getObjValAs? String "digest"))

/-- A string field as bytes. -/
def stringField (j : Json) (key : String) : Except String Bytes := do
  return utf8 (← j.getObjValAs? String key)

/-- Reads a request. -/
def callFromJson (j : Json) : Except String Call := do
  let repo ← stringField j "repo"
  let request : Request ←
    match ← j.getObjValAs? String "call" with
    | "headBlob" => pure (.headBlob (← stringField j "digest"))
    | "getBlob" => pure (.getBlob (← stringField j "digest"))
    | "deleteBlob" => pure (.deleteBlob (← stringField j "digest"))
    | "putBlob" => pure (.putBlob (← stringField j "digest") (← textField j "bytes"))
    | "mountBlob" => pure (.mountBlob (← stringField j "from") (← stringField j "digest"))
    | "getManifest" => pure (.getManifest (← referenceFromJson (← j.getObjVal? "reference")))
    | "putManifest" =>
      pure (.putManifest (← referenceFromJson (← j.getObjVal? "reference")) (← textField j "bytes")
        ((← j.getObjValAs? (List String) "refs").map utf8))
    | "listTags" => pure .listTags
    | "deleteManifest" => pure (.deleteManifest (← stringField j "digest"))
    | other => throw s!"unknown call {other}"
  return ⟨repo, request⟩

/-- A refusal's name. -/
def errorName : Error → String
  | .digestInvalid => "digestInvalid"
  | .nameInvalid => "nameInvalid"
  | .tagInvalid => "tagInvalid"
  | .manifestBlobUnknown => "manifestBlobUnknown"
  | .manifestUnknown => "manifestUnknown"
  | .blobUnknown => "blobUnknown"
  | .denied => "denied"

/-- Writes a response. -/
def responseToJson (verb : Authz.Verb) (response : Response) : Json :=
  let body : List (String × Json) :=
    match response with
    | .found size => [("found", size)]
    | .blob bytes => [("blob", nameToJson bytes)]
    | .manifest digest bytes => [("manifest", nameToJson bytes), ("digest", nameToJson digest)]
    | .tags names => [("tags", Json.arr (names.map nameToJson).toArray)]
    | .created digest => [("created", nameToJson digest)]
    | .mounted => [("mounted", true)]
    | .deleted => [("deleted", true)]
    | .refused error => [("refused", errorName error)]
  Json.mkObj (("verb", verbName verb) :: body)

/-- The `oci` command. -/
def run (j : Json) : Except String Json := do
  let tree ← litFromJson (← j.getObjVal? "tree")
  let calls ← listField j "requests" callFromJson
  if !Tree.canonical tree then return notWellFormed
  return played <| play
    (fun call current =>
      let (response, next) := serve contents call current
      (responseToJson call.request.verb response, next))
    calls tree

end OciCommand

/-! ## `actions`

```text
input:   {"tree": LIT, "writtenAt": [{"version": STRING, "key": STRING, "position": N}, ...],
          "requests": [REQUEST, ...]}
REQUEST: {"call": "save", "version": STRING, "key": STRING, "chunks": [TEXT, ...],
          "size": N, "position": N}
       | {"call": "lookup", "version": STRING, "key": STRING, "restoreKeys": [STRING, ...]}
       | {"call": "evict", "version": STRING, "key": STRING}
output:  {"responses": [RESPONSE, ...], "tree": LIT}
      or {"error": "notWellFormed"}
RESPONSE: {"saved": true}
        | {"hit": {"key": STRING, "archive": TEXT}}
        | {"miss": true}
        | {"evicted": true}
        | {"refused": "invalidVersion" | "invalidKey" | "alreadyExists" | "notFound"
                    | "sizeMismatch"}
```

`writtenAt` gives the history position of the commit that added each entry
of the tree; an entry not listed has position 0. A `save` is the whole
client flow: `Actions.reserve`, one `Upload.append` per chunk at the offset
where the previous chunk ended, then `Upload.commit` with the stated `size`
(`"sizeMismatch"` when it is not the size received) and `Actions.apply`. An
accepted save's entry gets the request's `position`, standing for the commit
that binds it. A `lookup` is `Terrane.Cache.Actions.lookup`. -/

namespace ActionsCommand

open Terrane.Cache.Actions

/-- A request. -/
inductive Request where
  /-- Reserve, upload the chunks, and commit with a stated size; `position`
  is the history position the entry gets when the save is accepted. -/
  | save (version key : Bytes) (chunks : List Bytes) (size position : Nat)
  /-- Look up a key with restore keys. -/
  | lookup (version key : Bytes) (restoreKeys : List Bytes)
  /-- Remove an entry. -/
  | evict (version key : Bytes)

/-- A string field as bytes. -/
def stringField (j : Json) (key : String) : Except String Bytes := do
  return utf8 (← j.getObjValAs? String key)

/-- Reads a request. -/
def requestFromJson (j : Json) : Except String Request := do
  let version ← stringField j "version"
  let key ← stringField j "key"
  match ← j.getObjValAs? String "call" with
  | "save" =>
    return .save version key (← listField j "chunks" nameFromJson) (← j.getObjValAs? Nat "size")
      (← j.getObjValAs? Nat "position")
  | "lookup" => return .lookup version key ((← j.getObjValAs? (List String) "restoreKeys").map utf8)
  | "evict" => return .evict version key
  | other => throw s!"unknown call {other}"

/-- A refusal. -/
def refused (error : Error) : Json :=
  let name :=
    match error with
    | .invalidVersion => "invalidVersion"
    | .invalidKey => "invalidKey"
    | .alreadyExists => "alreadyExists"
    | .notFound => "notFound"
  Json.mkObj [("refused", name)]

/-- The positions and the tree. -/
abbrev State := List ((Bytes × Bytes) × Nat) × Node

/-- Serves one request. -/
def serve (request : Request) (state : State) : Json × State :=
  let (positions, tree) := state
  match request with
  | .save version key chunks size position =>
    match reserve (project contents tree) version key with
    | .error error => (refused error, state)
    | .ok upload =>
      let received := chunks.foldl
        (fun (current : Option Upload) chunk =>
          current.bind fun upload => upload.append upload.received.length chunk)
        (some upload)
      match received.bind (·.commit size) with
      | none => (Json.mkObj [("refused", "sizeMismatch")], state)
      | some op =>
        match apply contents op tree with
        | .ok next => (Json.mkObj [("saved", true)], (((version, key), position) :: positions, next))
        | .error error => (refused error, state)
  | .lookup version key restoreKeys =>
    let writtenAt := fun other => (positions.lookup (version, other)).getD 0
    match lookup contents tree writtenAt version key restoreKeys with
    | some (found, archive) =>
      (Json.mkObj [("hit", Json.mkObj [("key", nameToJson found), ("archive", nameToJson archive)])],
        state)
    | none => (Json.mkObj [("miss", true)], state)
  | .evict version key =>
    match apply contents (.evict version key) tree with
    | .ok next => (Json.mkObj [("evicted", true)], (positions, next))
    | .error error => (refused error, state)

/-- The `actions` command. -/
def run (j : Json) : Except String Json := do
  let tree ← litFromJson (← j.getObjVal? "tree")
  let positions ← listFieldOr j "writtenAt" fun entry => do
    return ((← stringField entry "version", ← stringField entry "key"),
      ← entry.getObjValAs? Nat "position")
  let requests ← listField j "requests" requestFromJson
  if !Tree.canonical tree then return notWellFormed
  let (answers, final) := requests.foldl
    (fun (answers, state) request =>
      let (answer, next) := serve request state
      (answers ++ [answer], next))
    (([] : List Json), ((positions, tree) : State))
  return played (answers, final.2)

end ActionsCommand

/-! ## `retention`

```text
input:  {"surface": "reapi" | "oci" | "actions", "tree": LIT,
         "written": [{"path": PATH, "time": N}, ...],
         "marks": [{"path": PATH, "time": N}, ...], "age": N, "now": N}
output: {"removed": [PATH, ...], "tree": LIT}
     or {"error": "notWellFormed"}
```

`written` gives the commit time at which each entry was last written, as
blame over the ref's history would; `marks` is the content of
`.terrane/used`. A path not listed has time 0. The answer is
`reapiRetain`, `ociRetain`, or `actionsRetain` of
`Terrane.Cache.Retention`: the paths of the removed entries in the order
they were removed, and the tree to commit. -/

namespace RetentionCommand

open Terrane.Cache.Retention

/-- Reads a path with a time. -/
def timedFromJson (j : Json) : Except String (Path × Nat) := do
  return (← pathFromJson (← j.getObjVal? "path"), ← j.getObjValAs? Nat "time")

/-- The answer: removed paths and the tree. -/
def answer (removed : List Path) (tree : Node) : Json :=
  Json.mkObj [("removed", Json.arr (removed.map pathToJson).toArray), ("tree", litToJson tree)]

/-- The `retention` command. -/
def run (j : Json) : Except String Json := do
  let tree ← litFromJson (← j.getObjVal? "tree")
  let written ← listFieldOr j "written" timedFromJson
  let marks ← listFieldOr j "marks" timedFromJson
  let age ← j.getObjValAs? Nat "age"
  let now ← j.getObjValAs? Nat "now"
  let writtenAt := fun path => (written.lookup path).getD 0
  match ← j.getObjValAs? String "surface" with
  | "reapi" =>
    if !Reapi.check contents tree then return notWellFormed
    let (removed, final) := reapiRetain contents age now writtenAt marks tree
    return answer (removed.map (·.path)) final
  | "oci" =>
    if !Tree.canonical tree then return notWellFormed
    let (removed, final) := ociRetain contents age now writtenAt marks tree
    return answer (removed.map (·.path)) final
  | "actions" =>
    if !Tree.canonical tree then return notWellFormed
    let (removed, final) := actionsRetain contents age now writtenAt marks tree
    return answer (removed.map actionsPath) final
  | other => throw s!"unknown surface {other}"

end RetentionCommand

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("reapi", ReapiCommand.run), ("oci", OciCommand.run), ("actions", ActionsCommand.run),
    ("retention", RetentionCommand.run)]

end Reference.Caches
