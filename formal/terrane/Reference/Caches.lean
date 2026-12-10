import Lean.Data.Json
import Terrane.Cache.Reapi
import Terrane.Cache.Oci.Invariant
import Terrane.Cache.Actions
import Terrane.Cache.Retention.Oci
import Terrane.Cache.Retention.Actions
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
otherwise. Every digest in a vector is a real SHA-256 or BLAKE3.

A command given a tree that is not canonical, or that its surface's check
rejects, answers `{"error": "notWellFormed"}`. A retention run whose
`.terrane/used` side file is corrupt fails closed with `{"error": "corruptSide"}`.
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

/-- An optional text field. -/
def textFieldOr (j : Json) (key : String) (default : Bytes) : Except String Bytes :=
  match j.getObjVal? key with
  | .ok value => nameFromJson value
  | .error _ => pure default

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

/-- The answer for a corrupt `.terrane/used` side file. -/
def corruptSide : Json := Json.mkObj [("error", "corruptSide")]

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

/-! ## `reapi` -/

namespace ReapiCommand

open Terrane.Cache.Reapi

/-- Reads a digest algorithm name. Defaults to `sha256` only when `"alg"` is
omitted; rejects wrong JSON types (e.g., numbers or booleans) and unknown
algorithm names. -/
def algFromJson (j : Json) : Except String DigestAlg :=
  match j.getObjVal? "alg" with
  | .error _ => pure .sha256
  | .ok v =>
    match v.getStr? with
    | .ok "sha256" => pure .sha256
    | .ok "blake3" => pure .blake3
    | .ok other => throw s!"unknown digest algorithm {other}"
    | .error err => throw err

/-- Writes a digest algorithm name. -/
def algName : DigestAlg → String
  | .sha256 => "sha256"
  | .blake3 => "blake3"

/-- Writes a compressor name. -/
def compressorName : Compressor → String
  | .identity => "identity"
  | .zstd => "zstd"

/-- Reads a digest. -/
def digestFromJson (j : Json) : Except String BlobDigest := do
  return ⟨← algFromJson j, utf8 (← j.getObjValAs? String "hash"), ← j.getObjValAs? Nat "size"⟩

/-- Writes a digest. Omits `alg` when `sha256` for compactness; includes it
when `blake3`. -/
def digestToJson (digest : BlobDigest) : Json :=
  let fields := [("hash", nameToJson digest.hash), ("size", digest.size)]
  match digest.alg with
  | .sha256 => Json.mkObj fields
  | .blake3 => Json.mkObj (("alg", "blake3") :: fields)

/-- Reads a request. -/
def requestFromJson (j : Json) : Except String Request := do
  let instanceName ← textFieldOr j "instanceName" []
  let call : Call ←
    match ← j.getObjValAs? String "call" with
    | "getCapabilities" => pure .getCapabilities
    | "findMissing" => pure (.findMissing (← listField j "digests" digestFromJson))
    | "readBlob" => pure (.readBlob (← digestFromJson (← j.getObjVal? "digest")))
    | "writeBlob" =>
      pure (.writeBlob (← digestFromJson (← j.getObjVal? "digest")) (← textField j "bytes"))
    | "getActionResult" => pure (.getActionResult (← digestFromJson (← j.getObjVal? "action")))
    | "updateActionResult" =>
      pure (.updateActionResult (← digestFromJson (← j.getObjVal? "action"))
        (← textField j "result"))
    | "evictBlob" =>
      pure (.evictBlob (← algFromJson j) (← textField j "hash"))
    | "evictResult" =>
      pure (.evictResult (← algFromJson j) (← textField j "hash"))
    | other => throw s!"unknown call {other}"
  return ⟨instanceName, call⟩

/-- Directory name for CAS blobs in JSON vector trees. -/
def casDirName : Bytes := Ident.ascii "cas"

/-- Directory name for ActionCache results in JSON vector trees. -/
def acDirName : Bytes := Ident.ascii "ac"

/-- Parses an algorithm directory name. -/
def algOfDir (name : Bytes) : Option DigestAlg :=
  if name == DigestAlg.sha256.dir then some .sha256
  else if name == DigestAlg.blake3.dir then some .blake3
  else none

/-- Validates a REAPI vector tree and extracts its unified `CatalogState`
(`casBlobs` and `acResults`). Returns `none` if the tree is not canonical,
has unexpected layout, or contains a misnamed/empty CAS blob. -/
def parseTreeToCatalogState (tree : Node) : Option CatalogState := do
  if !Tree.canonical tree then none
  match tree with
  | .dir root =>
    let mut casBlobs : List ((DigestAlg × Bytes) × Bytes) := []
    let mut acResults : List ((DigestAlg × Bytes) × Bytes) := []
    for (topName, topNode) in root do
      if topName == casDirName then
        match topNode with
        | .dir algDirs =>
          for (algNameBytes, algNode) in algDirs do
            let alg ← algOfDir algNameBytes
            match algNode with
            | .dir files =>
              for (hashBytes, fileNode) in files do
                if !validHash hashBytes then none
                match fileNode with
                | .file false _ ref =>
                  let bs ← contents.read ref
                  if bs.isEmpty || hashHex alg bs != hashBytes then none
                  casBlobs := upsertAlgMap (alg, hashBytes) bs casBlobs
                | _ => none
            | _ => none
        | _ => none
      else if topName == acDirName then
        match topNode with
        | .dir algDirs =>
          for (algNameBytes, algNode) in algDirs do
            let alg ← algOfDir algNameBytes
            match algNode with
            | .dir files =>
              for (hashBytes, fileNode) in files do
                if !validHash hashBytes then none
                match fileNode with
                | .file false _ ref =>
                  let bs ← contents.read ref
                  acResults := upsertAlgMap (alg, hashBytes) bs acResults
                | _ => none
            | _ => none
        | _ => none
      else if topName == Retention.sideDir then
        pure ()
      else
        none
    some { casBlobs := casBlobs, acResults := acResults, batch := Wal.MicroBatch.empty 256 65536, now := 0 }
  | _ => none

/-- Inserts `top/<alg>/<hash>` into a canonical vector `Node` tree. -/
def setAlgNode (tree : Node) (top : Bytes) (alg : DigestAlg) (hash : Bytes) (node : Node) : Node :=
  setEntry tree top alg.dir (.dir (Tree.insert hash node (dirAt tree [top, alg.dir])))

/-- Removes `top/<alg>/<hash>` from a canonical vector `Node` tree. -/
def dropAlgNode (tree : Node) (top : Bytes) (alg : DigestAlg) (hash : Bytes) : Node :=
  setEntry tree top alg.dir (.dir (Tree.erase hash (dirAt tree [top, alg.dir])))

/-- Projects `CatalogState` onto `base` (updating `cas/<alg>/<hash>` and
`ac/<alg>/<hash>` in canonical order). -/
def projectCatalogState (base : Node) (st : CatalogState) : Node :=
  let withCas := st.casBlobs.foldl
    (fun t ((alg, hash), bs) => setAlgNode t casDirName alg hash (contents.file bs)) base
  st.acResults.foldl
    (fun t ((alg, hash), res) => setAlgNode t acDirName alg hash (contents.file res)) withCas

/-- A refusal's name. -/
def errorName : Error → String
  | .digestMismatch => "digestMismatch"
  | .invalidDigest => "invalidDigest"
  | .notFound => "notFound"
  | .invalidInstance => "invalidInstance"
  | .permissionDenied => "permissionDenied"

/-- Writes `Capabilities`. -/
def capabilitiesToJson (caps : Capabilities) : Json :=
  Json.mkObj [
    ("instanceName", nameToJson caps.instanceName),
    ("digestFunctions", Json.arr (caps.digestFunctions.map fun a => (algName a : Json)).toArray),
    ("supportedCompressors", Json.arr (caps.supportedCompressors.map fun c => (compressorName c : Json)).toArray),
    ("actionCacheUpdateEnabled", caps.actionCacheUpdateEnabled)
  ]

/-- Writes a response. -/
def responseToJson (verb : Authz.Verb) (response : Response) : Json :=
  let body : String × Json :=
    match response with
    | .capabilities caps => ("capabilities", capabilitiesToJson caps)
    | .missing digests => ("missing", Json.arr (digests.map digestToJson).toArray)
    | .blob bytes => ("blob", optionToJson bytes)
    | .actionResult result => ("result", optionToJson result)
    | .written => ("written", true)
    | .refused error => ("refused", errorName error)
  Json.mkObj [("verb", verbName verb), body]

/-- The `reapi` command. -/
def run (j : Json) : Except String Json := do
  let configJson ←
    match j.getObjVal? "config" with
    | .ok v =>
      let _ ← v.getObj?
      pure v
    | .error _ => pure (Json.mkObj [])
  let actionCacheUpdateEnabled ←
    match configJson.getObjVal? "actionCacheUpdateEnabled" with
    | .ok v => v.getBool?
    | .error _ => pure true
  let cfg : Config := {
    instanceName := ← textFieldOr configJson "instanceName" []
    actionCacheUpdateEnabled := actionCacheUpdateEnabled
  }
  let tree ← litFromJson (← j.getObjVal? "tree")
  let table ← listFieldOr j "outputs" fun entry => do
    return (← textField entry "result", ← listField entry "digests" digestFromJson)
  let treeOutTable ← listFieldOr j "treeOutputs" fun entry => do
    return (← textField entry "result",
      (⟨← listFieldOr entry "directBlobs" digestFromJson,
        ← listFieldOr entry "outputTrees" digestFromJson⟩ : ActionOutputs))
  let fileTable ← listFieldOr j "treeFiles" fun entry => do
    return (← textField entry "bytes", ← listField entry "digests" digestFromJson)
  let childTable ← listFieldOr j "treeChildren" fun entry => do
    return (← textField entry "bytes", ← listField entry "digests" digestFromJson)
  let corruptResults ← listFieldOr j "corruptResults" nameFromJson
  let corruptTrees ← listFieldOr j "corruptTrees" nameFromJson
  let depth ←
    match j.getObjVal? "treeDepth" with
    | .ok v => v.getNat?
    | .error _ => pure 4
  let calls ← listField j "requests" requestFromJson
  match parseTreeToCatalogState tree with
  | none => return notWellFormed
  | some initSt =>
    let (answers, finalSt) := calls.foldl
      (fun (answers, st) req =>
        let outputs : Bytes → Option (List BlobDigest) :=
          if treeOutTable.isEmpty && fileTable.isEmpty && corruptResults.isEmpty && corruptTrees.isEmpty then
            fun result => some ((table.lookup result).getD [])
          else
            let direct : Bytes → Option ActionOutputs := fun result =>
              if corruptResults.contains result then none
              else some ((treeOutTable.lookup result).getD ⟨(table.lookup result).getD [], []⟩)
            let parseDir : Bytes → Option (List BlobDigest × List BlobDigest) := fun bytes =>
              if corruptTrees.contains bytes then none
              else some ((fileTable.lookup bytes).getD [], (childTable.lookup bytes).getD [])
            transitiveOutputsChecked st.toStore direct parseDir depth
        let (response, nextSt) := serve cfg outputs req st
        (answers ++ [responseToJson req.call.verb response], nextSt))
      (([] : List Json), initSt)
    return played (answers, projectCatalogState tree finalSt)

end ReapiCommand

/-! ## `oci` -/

namespace OciCommand

open Terrane.Cache.Oci

/-- Reads a manifest reference. Checks `"tag"` before `"digest"`, rejecting
non-string `"tag"` values instead of silently falling back to `"digest"`. -/
def referenceFromJson (j : Json) : Except String Reference :=
  match j.getObjVal? "tag" with
  | .ok v => do return .tag (utf8 (← v.getStr?))
  | .error _ => do return .digest (utf8 (← j.getObjValAs? String "digest"))

/-- A string field as bytes. -/
def stringField (j : Json) (key : String) : Except String Bytes := do
  return utf8 (← j.getObjValAs? String key)

/-- An optional string field as `Option Bytes`. -/
def optStringField (j : Json) (key : String) : Except String (Option Bytes) :=
  match j.getObjVal? key with
  | .ok Json.null => pure none
  | .ok v =>
    match v.getStr? with
    | .ok s => pure (some (utf8 s))
    | .error err => throw err
  | .error _ => pure none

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
    | "headManifest" => pure (.headManifest (← referenceFromJson (← j.getObjVal? "reference")))
    | "getManifest" => pure (.getManifest (← referenceFromJson (← j.getObjVal? "reference")))
    | "putManifest" =>
      let mediaType ← textFieldOr j "mediaType" defaultMediaType
      let refs := ((← j.getObjValAs? (List String) "refs").map utf8)
      let manifestRefs ← listFieldOr j "manifestRefs" fun v => do
        match v.getStr? with
        | .ok s => pure (utf8 s)
        | .error err => throw err
      let subject ← optStringField j "subject"
      pure (.putManifest (← referenceFromJson (← j.getObjVal? "reference")) (← textField j "bytes")
        mediaType refs manifestRefs subject)
    | "listTags" => pure .listTags
    | "referrers" => pure (.referrers (← stringField j "subject"))
    | "deleteManifest" => pure (.deleteManifest (← stringField j "digest"))
    | "deleteTag" => pure (.deleteTag (← stringField j "tag"))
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

/-- Writes a referrer descriptor. -/
def referrerToJson (ref : Referrer) : Json :=
  Json.mkObj [("digest", nameToJson ref.digest), ("size", ref.size),
    ("mediaType", nameToJson ref.mediaType)]

/-- Writes a response. -/
def responseToJson (verb : Authz.Verb) (response : Response) : Json :=
  let body : List (String × Json) :=
    match response with
    | .found size => [("found", size)]
    | .blob bytes => [("blob", nameToJson bytes)]
    | .manifestHead digest size mediaType =>
      [("digest", nameToJson digest), ("size", size), ("mediaType", nameToJson mediaType)]
    | .manifest digest bytes mediaType =>
      [("manifest", nameToJson bytes), ("digest", nameToJson digest),
        ("mediaType", nameToJson mediaType)]
    | .tags names => [("tags", Json.arr (names.map nameToJson).toArray)]
    | .referrers ds => [("referrers", Json.arr (ds.map referrerToJson).toArray)]
    | .created digest => [("created", nameToJson digest)]
    | .mounted => [("mounted", true)]
    | .uploadFallback => [("uploadFallback", true)]
    | .deleted => [("deleted", true)]
    | .refused error => [("refused", errorName error)]
  Json.mkObj (("verb", verbName verb) :: body)

/-- The `oci` command. -/
def run (j : Json) : Except String Json := do
  let tree ← litFromJson (← j.getObjVal? "tree")
  let calls ← listField j "requests" callFromJson
  if !check contents tree then return notWellFormed
  return played <| play
    (fun call current =>
      let (response, next) := serve contents call current
      (responseToJson call.request.verb response, next))
    calls tree

end OciCommand

/-! ## `actions` -/

namespace ActionsCommand

open Terrane.Cache.Actions

/-- A request. -/
inductive Request where
  /-- Reserve, stage chunks as sequential blocks, and commit with stated size. -/
  | save (version key : Bytes) (chunks : List Bytes) (size time : Nat)
  /-- Reserve, stage out-of-order blocks by `blockId`, and commit in `blockList`
  order (with optional size check). -/
  | saveBlocks (version key : Bytes) (blocks : List (Bytes × Bytes)) (blockList : List Bytes)
      (size : Option Nat) (time : Nat)
  /-- Look up a key with restore keys (case-insensitive). -/
  | lookup (version key : Bytes) (restoreKeys : List Bytes)
  /-- Remove an entry. -/
  | evict (version key : Bytes)
  /-- Show an entry's path. -/
  | path (version key : Bytes)

/-- A string field as bytes. -/
def stringField (j : Json) (key : String) : Except String Bytes := do
  return utf8 (← j.getObjValAs? String key)

/-- Reads a request. -/
def requestFromJson (j : Json) : Except String Request := do
  let version ← stringField j "version"
  let key ← textField j "key"
  match ← j.getObjValAs? String "call" with
  | "save" =>
    match j.getObjVal? "blocks" with
    | .ok _ =>
      let blocks ← listField j "blocks" fun b => do
        return (← textField b "id", ← textField b "bytes")
      let blockList ← listField j "blockList" nameFromJson
      let size ←
        match j.getObjVal? "size" with
        | .ok Json.null => pure none
        | .ok v => pure (some (← v.getNat?))
        | .error _ => pure none
      let time ← j.getObjValAs? Nat "time"
      return .saveBlocks version key blocks blockList size time
    | .error _ =>
      return .save version key (← listField j "chunks" nameFromJson) (← j.getObjValAs? Nat "size")
        (← j.getObjValAs? Nat "time")
  | "lookup" => return .lookup version key (← listField j "restoreKeys" nameFromJson)
  | "evict" => return .evict version key
  | "path" => return .path version key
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

/-- History's answers and the tree. -/
abbrev State := List (Path × Nat) × Node

/-- Assigns sequential block IDs `b0`, `b1`, ... to a list of chunks. -/
def numberedBlocks : Nat → List Bytes → List (Bytes × Bytes) × List Bytes
  | _, [] => ([], [])
  | idx, chunk :: rest =>
    let bid := utf8 s!"b{idx}"
    let (moreBlocks, moreIds) := numberedBlocks (idx + 1) rest
    ((bid, chunk) :: moreBlocks, bid :: moreIds)

/-- Serves one request. -/
def serve (request : Request) (state : State) : Json × State :=
  let (added, tree) := state
  match request with
  | .save version key chunks size time =>
    match reserve (project contents tree) version key with
    | .error error => (refused error, state)
    | .ok upload =>
      let (blocks, blockList) := numberedBlocks 0 chunks
      let staged := upload.stageAll blocks
      match staged.commitBlocksSized blockList size with
      | none => (Json.mkObj [("refused", "sizeMismatch")], state)
      | some op =>
        match apply contents op tree with
        | .ok next => (Json.mkObj [("saved", true)], ((entryPath version key, time) :: added, next))
        | .error error => (refused error, state)
  | .saveBlocks version key blocks blockList size time =>
    match reserve (project contents tree) version key with
    | .error error => (refused error, state)
    | .ok upload =>
      let staged := upload.stageAll blocks
      match staged.assemble blockList with
      | none => (Json.mkObj [("refused", "missingBlock")], state)
      | some archive =>
        let commitOp :=
          match size with
          | some declared => staged.commitBlocksSized blockList declared
          | none => staged.commitBlocks blockList
        match commitOp with
        | none => (Json.mkObj [("refused", "sizeMismatch")], state)
        | some op =>
          let _ := archive
          match apply contents op tree with
          | .ok next => (Json.mkObj [("saved", true)], ((entryPath version key, time) :: added, next))
          | .error error => (refused error, state)
  | .lookup version key restoreKeys =>
    match Retention.stampOf contents tree (fun path => List.lookup path added) version with
    | none => (Json.mkObj [("refused", "corruptSide")], state)
    | some stamp =>
      match lookup contents tree stamp version key restoreKeys with
      | some (found, archive) =>
        (Json.mkObj [("hit", Json.mkObj [("key", nameToJson found), ("archive", nameToJson archive)])],
          state)
      | none => (Json.mkObj [("miss", true)], state)
  | .evict version key =>
    match apply contents (.evict version key) tree with
    | .ok next =>
      let path := entryPath version key
      (Json.mkObj [("evicted", true)], (added.filter fun item => item.1 != path, next))
    | .error error => (refused error, state)
  | .path version key =>
    (Json.mkObj [("path", pathToJson (entryPath version key)),
      ("decoded", optionToJson (decodeKey (keyPath (normalizeKey key))))], state)

/-- The `actions` command. -/
def run (j : Json) : Except String Json := do
  let tree ← litFromJson (← j.getObjVal? "tree")
  let added ← listFieldOr j "added" fun entry => do
    return (entryPath (← stringField entry "version") (← textField entry "key"),
      ← entry.getObjValAs? Nat "time")
  let requests ← listField j "requests" requestFromJson
  if !Tree.canonical tree then return notWellFormed
  let (answers, final) := requests.foldl
    (fun (answers, state) request =>
      let (answer, next) := serve request state
      (answers ++ [answer], next))
    (([] : List Json), ((added, tree) : State))
  return played (answers, final.2)

end ActionsCommand

/-! ## `retention` -/

namespace RetentionCommand

open Terrane.Cache.Retention

/-- Reads a path with a time. -/
def timedFromJson (j : Json) : Except String (Path × Nat) := do
  return (← pathFromJson (← j.getObjVal? "path"), ← j.getObjValAs? Nat "time")

/-- Writes a row of the side file. -/
def rowToJson (row : Row) : Json :=
  Json.mkObj [("kind", if row.carried then "carried" else "used"), ("path", pathToJson row.path),
    ("time", row.time)]

/-- The answer: removed paths, the tree, and its side file. -/
def answer (removed : List Path) (tree : Node) : Json :=
  Json.mkObj [("removed", Json.arr (removed.map pathToJson).toArray), ("tree", litToJson tree),
    ("side", Json.arr (((sideOf contents tree).getD []).map rowToJson).toArray)]

/-- The `retention` command. -/
def run (j : Json) : Except String Json := do
  let given ← litFromJson (← j.getObjVal? "tree")
  let added ← listFieldOr j "added" timedFromJson
  let batch ← listFieldOr j "record" timedFromJson
  let age ← j.getObjValAs? Nat "age"
  let now ← j.getObjValAs? Nat "now"
  let tree ←
    if batch.isEmpty then pure given
    else
      match recordUse contents given batch with
      | some next => pure next
      | none => return corruptSide
  match ← j.getObjValAs? String "surface" with
  | "reapi" =>
    match ReapiCommand.parseTreeToCatalogState tree with
    | none => return notWellFormed
    | some st =>
      match sideOf contents tree with
      | none => return corruptSide
      | some side =>
        let table ← listFieldOr j "outputs" fun entry => do
          return (← textField entry "result", ← listField entry "digests" ReapiCommand.digestFromJson)
        let treeOutTable ← listFieldOr j "treeOutputs" fun entry => do
          return (← textField entry "result",
            (⟨← listFieldOr entry "directBlobs" ReapiCommand.digestFromJson,
              ← listFieldOr entry "outputTrees" ReapiCommand.digestFromJson⟩ : Reapi.ActionOutputs))
        let fileTable ← listFieldOr j "treeFiles" fun entry => do
          return (← textField entry "bytes", ← listField entry "digests" ReapiCommand.digestFromJson)
        let childTable ← listFieldOr j "treeChildren" fun entry => do
          return (← textField entry "bytes", ← listField entry "digests" ReapiCommand.digestFromJson)
        let corruptResults ← listFieldOr j "corruptResults" nameFromJson
        let corruptTrees ← listFieldOr j "corruptTrees" nameFromJson
        let depth ←
          match j.getObjVal? "treeDepth" with
          | .ok v => v.getNat?
          | .error _ => pure 4
        let direct : Bytes → Option Reapi.ActionOutputs := fun result =>
          if corruptResults.contains result then none
          else some ((treeOutTable.lookup result).getD ⟨(table.lookup result).getD [], []⟩)
        let parseDir : Bytes → Option (List Reapi.BlobDigest × List Reapi.BlobDigest) := fun bytes =>
          if corruptTrees.contains bytes then none
          else some ((fileTable.lookup bytes).getD [], (childTable.lookup bytes).getD [])
        let addedFn : Path → Option Nat := fun path => List.lookup path added
        let mkAcPath (alg : Reapi.DigestAlg) (h : Bytes) : Path := [ReapiCommand.acDirName, alg.dir, h]
        let mkCasPath (alg : Reapi.DigestAlg) (h : Bytes) : Path := [ReapiCommand.casDirName, alg.dir, h]
        let mkVarId (tag : Bytes) : Digest := ⟨Blake3.hash256 tag⟩
        let acEntries := st.acResults.map fun ((alg, h), res) =>
          let path := mkAcPath alg h
          let carried := (addedFn path).getD (timeOf true side path)
          let used := timeOf false side path
          let d : Reapi.BlobDigest := ⟨alg, h, res.length⟩
          let v : Provenance.Variant := {
            ns := Reapi.reapiAcNamespace
            key := Reapi.actionKey d
            variantId := mkVarId (Reapi.reapiAcNamespace ++ 0x00 :: Reapi.actionKey d)
            contentId := Reapi.actionResultContentId res
            unsignedPayloadHash := Reapi.actionResultContentId res
            writerTokenId := mkVarId (Ident.ascii "reapi-ac-writer")
            rawSignature := []
            labels := []
            attestedAt := carried
            metadata := res
          }
          let touch : Option Multimap.Retention.AccessTouch :=
            if used == 0 then none
            else some ⟨v.ns, v.key, v.variantId, used⟩
          (v, path, alg, h, touch)
        let casEntries := st.casBlobs.map fun ((alg, h), bs) =>
          let path := mkCasPath alg h
          let carried := (addedFn path).getD (timeOf true side path)
          let used := timeOf false side path
          let d : Reapi.BlobDigest := ⟨alg, h, bs.length⟩
          let v : Provenance.Variant := {
            ns := Reapi.reapiCasNamespace
            key := Reapi.actionKey d
            variantId := mkVarId (Reapi.reapiCasNamespace ++ 0x00 :: Reapi.actionKey d)
            contentId := Reapi.casBlobContentId bs
            unsignedPayloadHash := Reapi.casBlobContentId bs
            writerTokenId := mkVarId (Ident.ascii "reapi-cas-writer")
            rawSignature := []
            labels := []
            attestedAt := carried
            metadata := bs
          }
          let touch : Option Multimap.Retention.AccessTouch :=
            if used == 0 then none
            else some ⟨v.ns, v.key, v.variantId, used⟩
          (v, path, alg, h, d, touch)
        let allVariants := acEntries.map (·.1) ++ casEntries.map (·.1)
        let touches := acEntries.filterMap (·.2.2.2.2) ++ casEntries.filterMap (·.2.2.2.2.2)
        let resultBytesOf (v : Provenance.Variant) : Option Bytes :=
          if v.ns == Reapi.reapiAcNamespace then some v.metadata else none
        let blobDigestOf (v : Provenance.Variant) : Option Reapi.BlobDigest :=
          (casEntries.find? fun e => e.1.variantId == v.variantId).map (·.2.2.2.2.1)
        let nsRet : Multimap.Retention.NsRetention := { ttl := some (age + 1), quotaBytes := none }
        let pol := Reapi.reapiRetentionPolicy st.toStore direct parseDir depth
          resultBytesOf blobDigestOf nsRet nsRet (fun _ => 0)
        let plan := Multimap.Retention.planCompactionRetention pol ⟨[]⟩ touches now allVariants
        let survived (v : Provenance.Variant) : Bool := plan.survivingVariants.contains v
        let removedAc := acEntries.filterMap fun e => if survived e.1 then none else some (e.2.1, e.2.2.1, e.2.2.2.1)
        let removedCas := casEntries.filterMap fun e => if survived e.1 then none else some (e.2.1, e.2.2.1, e.2.2.2.1)
        let removedPaths := removedAc.map (·.1) ++ removedCas.map (·.1)
        let survPaths :=
          (acEntries.filter fun e => survived e.1).map (·.2.1) ++
          (casEntries.filter fun e => survived e.1).map (·.2.1)
        let sweptAc := removedAc.foldl (fun t (_, alg, h) => ReapiCommand.dropAlgNode t ReapiCommand.acDirName alg h) tree
        let swept := removedCas.foldl (fun t (_, alg, h) => ReapiCommand.dropAlgNode t ReapiCommand.casDirName alg h) sweptAc
        let final := squashTree contents side addedFn survPaths swept
        return answer removedPaths final
  | "oci" =>
    if !Oci.check contents tree then return notWellFormed
    match ociCommit contents age now (fun path => List.lookup path added) tree with
    | some (removed, final) => return answer (removed.map (·.path)) final
    | none => return corruptSide
  | "actions" =>
    if !Tree.canonical tree then return notWellFormed
    match actionsCommit contents age now (fun path => List.lookup path added) tree with
    | some (removed, final) => return answer (removed.map actionsPath) final
    | none => return corruptSide
  | other => throw s!"unknown surface {other}"

end RetentionCommand

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("reapi", ReapiCommand.run), ("oci", OciCommand.run), ("actions", ActionsCommand.run),
    ("retention", RetentionCommand.run)]

end Reference.Caches
