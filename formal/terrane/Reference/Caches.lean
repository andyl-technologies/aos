import Lean.Data.Json
import Terrane.Cache.Reapi
import Terrane.Cache.Oci
import Terrane.Cache.Actions
import Terrane.Multimap.Retention
import Reference.Tree

/-!
# Reference commands: Caches

Four commands: `reapi`, `oci`, and `actions` play a sequence of requests
against the unified WAL/L1 cache surfaces (`Terrane.Cache.Reapi`,
`Terrane.Cache.Oci`, `Terrane.Cache.Actions`) and report each answer and the
projected state afterwards; `retention` runs `Terrane.Multimap.Retention`
(`planCompactionRetention` / `planCompactionRetentionFixpoint`) using
`Reapi.reapiRetentionPolicy`, `Oci.ociRetentionPolicy`, and
`Actions.actionsRetentionPolicy`.

This module only translates JSON vector fixtures; every protocol and retention
decision comes from `Terrane.Cache.*` and `Terrane.Multimap.Retention`.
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

/-- The answer for a corrupt `.terrane/used` fixture side file. -/
def corruptSide : Json := Json.mkObj [("error", "corruptSide")]

/-- A verb's name. -/
def verbName : Authz.Verb → String
  | .read => "read"
  | .fork => "fork"
  | .commit => "commit"
  | .tag => "tag"
  | .admin => "admin"

/-- The answer of a played sequence. -/
def played (result : List Json × Node) : Json :=
  Json.mkObj [("responses", Json.arr result.1.toArray), ("tree", litToJson result.2)]

/-! ## Vector fixture side-file & line-splitting helpers (test-vector JSON adapter only) -/

namespace FixtureSide

/-- `.terrane` fixture directory name. -/
def sideDir : Bytes := Ident.ascii ".terrane"

/-- `used` fixture file name. -/
def usedFile : Bytes := Ident.ascii "used"

/-- One parsed fixture row (`c <time> <path>` or `u <time> <path>`). -/
structure Row where
  carried : Bool
  path : Path
  time : Nat
  deriving DecidableEq, Repr

/-- Splits `bytes` at `0x0A` (newline), requiring a trailing newline when non-empty. -/
def splitLinesStrict (bytes : Bytes) : Option (List Bytes) :=
  if bytes.isEmpty then some []
  else if bytes.getLast? != some 0x0A then none
  else
    let rec go (cur : Bytes) : Bytes → List Bytes
      | [] => if cur.isEmpty then [] else [cur.reverse]
      | b :: rest =>
        if b == 0x0A then cur.reverse :: go [] rest
        else go (b :: cur) rest
    some (go [] bytes)

/-- Splits `bytes` on `0x0A` (lenient for fixture `refs/` files). -/
def splitLines (bytes : Bytes) : List Bytes :=
  let rec go (cur : Bytes) : Bytes → List Bytes
    | [] => if cur.isEmpty then [] else [cur.reverse]
    | b :: rest =>
      if b == 0x0A then cur.reverse :: go [] rest
      else go (b :: cur) rest
  go [] bytes

/-- Joins lines with trailing `0x0A`. -/
def unlines : List Bytes → Bytes
  | [] => []
  | x :: xs => x ++ 0x0A :: unlines xs

/-- Parses decimal digits into a `Nat`. -/
def parseNat (bs : Bytes) : Option Nat :=
  if bs.isEmpty then none
  else bs.foldlM (fun acc b =>
    if 0x30 ≤ b && b ≤ 0x39 then some (acc * 10 + (b.toNat - 0x30)) else none) 0

/-- Formats a `Nat` as ASCII decimal bytes. -/
def formatNat (n : Nat) : Bytes :=
  utf8 (toString n)

/-- Splits a path at `/`. -/
def splitSlash (bs : Bytes) : Option Path :=
  if bs.isEmpty then none
  else
    let rec go (cur : Bytes) : Bytes → Option Path
      | [] => if cur.isEmpty then none else some [cur.reverse]
      | b :: rest =>
        if b == 0x2F then
          if cur.isEmpty then none
          else (go [] rest).map (cur.reverse :: ·)
        else go (b :: cur) rest
    go [] bs

/-- Joins path components with `/`. -/
def joinSlash : Path → Bytes
  | [] => []
  | [x] => x
  | x :: xs => x ++ 0x2F :: joinSlash xs

/-- Parses one side-file line (`c <time> <path>` or `u <time> <path>`). -/
def parseRow (line : Bytes) : Option Row :=
  match line with
  | k :: 0x20 :: rest =>
    let carried? : Option Bool :=
      if k == 0x63 then some true
      else if k == 0x75 then some false
      else none
    carried?.bind fun carried =>
      let timeBytes := rest.takeWhile (· != 0x20)
      let afterTime := rest.drop timeBytes.length
      match afterTime with
      | 0x20 :: pathBytes =>
        (parseNat timeBytes).bind fun t =>
          (splitSlash pathBytes).map fun p => ⟨carried, p, t⟩
      | _ => none
  | _ => none

/-- Parses `.terrane/used` from a fixture tree; returns `some []` when absent,
`none` when `.terrane/used` exists and is unreadable or corrupt. -/
def sideOf (tree : Node) : Option (List Row) :=
  match Tree.lookup tree [sideDir, usedFile] with
  | none => some []
  | some node =>
    (bytesOf contents (some node)).bind fun bs =>
      (splitLinesStrict bs).bind fun ls => ls.mapM parseRow

/-- Looks up the maximum time recorded for `(carried, path)` in `side`. -/
def timeOf (carried : Bool) (side : List Row) (path : Path) : Nat :=
  side.foldl (fun acc r => if r.carried == carried && r.path == path then max acc r.time else acc) 0

/-- Formats one row as `c <time> <path>` or `u <time> <path>`. -/
def formatRow (r : Row) : Bytes :=
  (if r.carried then 0x63 else 0x75) :: 0x20 :: formatNat r.time ++ 0x20 :: joinSlash r.path

/-- Row ordering: ascending by `path`, then `carried` before `used`. -/
def rowLt (a b : Row) : Bool :=
  if a.path != b.path then decide (a.path < b.path)
  else a.carried && !b.carried

/-- Inserts a row into a sorted list, keeping the maximum timestamp on duplicate `(carried, path)`. -/
def insertRow (r : Row) : List Row → List Row
  | [] => [r]
  | hd :: tl =>
    if r.path == hd.path && r.carried == hd.carried then
      { hd with time := max hd.time r.time } :: tl
    else if rowLt r hd then r :: hd :: tl
    else hd :: insertRow r tl

/-- Sorts and deduplicates rows. -/
def normalizeRows (rows : List Row) : List Row :=
  rows.foldl (fun acc r => insertRow r acc) []

/-- Writes `.terrane/used` into a fixture tree. -/
def writeSide (tree : Node) (rows : List Row) : Node :=
  let norm := normalizeRows rows
  setEntry tree sideDir usedFile (contents.file (unlines (norm.map formatRow)))

/-- Records `(path, time)` usage rows into `.terrane/used`. -/
def recordUse (tree : Node) (batch : List (Path × Nat)) : Option Node :=
  (sideOf tree).map fun existing =>
    let added := batch.map fun (p, t) => ⟨false, p, t⟩
    writeSide tree (existing ++ added)

/-- Writes the post-retention squashed `.terrane/used` file for `survPaths`. -/
def squashTree (side : List Row) (addedFn : Path → Option Nat) (survPaths : List Path)
    (tree : Node) : Node :=
  let rows := survPaths.flatMap fun p =>
    let carried := (addedFn p).getD (timeOf true side p)
    let used := timeOf false side p
    [⟨true, p, carried⟩, ⟨false, p, used⟩]
  writeSide tree rows

end FixtureSide

/-! ## `reapi` -/

namespace ReapiCommand

open Terrane.Cache.Reapi

/-- Reads a digest algorithm name. Defaults to `sha256` only when `"alg"` is
omitted; rejects wrong JSON types and unknown algorithm names. -/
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

/-- Writes a digest. Omits `alg` when `sha256` for compactness; includes it when `blake3`. -/
def digestToJson (digest : BlobDigest) : Json :=
  let fields := [("hash", nameToJson digest.hash), ("size", digest.size)]
  match digest.alg with
  | .sha256 => Json.mkObj fields
  | .blake3 => Json.mkObj (("alg", "blake3") :: fields)

/-- One vector request (either a standard `Reapi.Request` or a checked AC write). -/
inductive VecRequest where
  | standard (req : Request)
  | checkedUpdate (instanceName : Bytes) (action : BlobDigest) (result : Bytes)

/-- Reads a request. -/
def requestFromJson (j : Json) : Except String VecRequest := do
  let instanceName ← textFieldOr j "instanceName" []
  match ← j.getObjValAs? String "call" with
  | "updateActionResultChecked" =>
    return .checkedUpdate instanceName (← digestFromJson (← j.getObjVal? "action"))
      (← textField j "result")
  | other =>
    let call : Call ←
      match other with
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
      | _ => throw s!"unknown call {other}"
    return .standard ⟨instanceName, call⟩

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
(`casBlobs` and 3-tuple-keyed `acResults`). Returns `none` if the tree is not
canonical, has unexpected layout, or contains a misnamed/empty CAS blob. -/
def parseTreeToCatalogState (tree : Node) : Option CatalogState := do
  if !Tree.canonical tree then none
  match tree with
  | .dir root =>
    let mut casBlobs : List ((DigestAlg × Bytes) × Bytes) := []
    let mut acResults : List ((DigestAlg × Bytes × Nat) × Bytes) := []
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
                  acResults := upsertAcMap (alg, hashBytes, bs.length) bs acResults
                | _ => none
            | _ => none
        | _ => none
      else if topName == FixtureSide.sideDir then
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
    (fun t ((alg, hash, _), res) => setAlgNode t acDirName alg hash (contents.file res)) withCas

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
      (fun (answers, st) vreq =>
        let direct : Bytes → Option ActionOutputs := fun result =>
          if corruptResults.contains result then none
          else some ((treeOutTable.lookup result).getD ⟨(table.lookup result).getD [], []⟩)
        let parseDir : Bytes → Option (List BlobDigest × List BlobDigest) := fun bytes =>
          if corruptTrees.contains bytes then none
          else some ((fileTable.lookup bytes).getD [], (childTable.lookup bytes).getD [])
        match vreq with
        | .standard req =>
          let outputs : Bytes → Option (List BlobDigest) :=
            if treeOutTable.isEmpty && fileTable.isEmpty && corruptResults.isEmpty && corruptTrees.isEmpty then
              fun result => some ((table.lookup result).getD [])
            else
              transitiveOutputsChecked st.toStore direct parseDir depth
          let (response, nextSt) := serve cfg outputs req st
          (answers ++ [responseToJson req.call.verb response], nextSt)
        | .checkedUpdate inst action result =>
          let (response, nextSt) :=
            if inst != cfg.instanceName then (.refused .invalidInstance, st)
            else if !cfg.actionCacheUpdateEnabled then (.refused .permissionDenied, st)
            else
              match updateActionResultChecked st direct parseDir depth action result with
              | .ok next => (.written, next)
              | .error err => (.refused err, st)
          (answers ++ [responseToJson .commit response], nextSt))
      (([] : List Json), initSt)
    return played (answers, projectCatalogState tree finalSt)

end ReapiCommand

/-! ## `oci` -/

namespace OciCommand

open Terrane.Cache.Oci

/-- Legacy vector fixture directory names for OCI trees. -/
def blobsDir : Bytes := Ident.ascii "blobs"
def sha256Dir : Bytes := Ident.ascii "sha256"
def reposDir : Bytes := Ident.ascii "repos"
def manifestRefsDir : Bytes := Ident.ascii "manifest-refs"
def manifestsDir : Bytes := Ident.ascii "manifests"
def mediaTypesDir : Bytes := Ident.ascii "media-types"
def refsDir : Bytes := Ident.ascii "refs"
def subjectsDir : Bytes := Ident.ascii "subjects"
def tagsDir : Bytes := Ident.ascii "tags"
def targetPrefix : Bytes := Ident.ascii "../manifests/"

/-- Maps repository name `/` ↔ `:` for legacy vector tree directory keys. -/
def repoToDirKey (repo : Bytes) : Bytes := repo.map fun b => if b == 0x2F then 0x3A else b
def dirKeyToRepo (key : Bytes) : Bytes := key.map fun b => if b == 0x3A then 0x2F else b

/-- Parses a legacy tag symlink target `../manifests/<digest>`. -/
def parseTagTarget (link : Bytes) : Option Bytes :=
  if targetPrefix.isPrefixOf link then some (link.drop targetPrefix.length) else none

/-- Validates a legacy OCI vector tree and extracts a sound `Oci.CatalogState`
plus the list of repository names present in the fixture tree. Returns `none`
(`notWellFormed`) if the tree is not canonical or violates any OCI invariant
(dangling tags, orphan refs/manifest-refs/subjects/media-types, missing blobs,
index-of-index, self-subject, or hash mismatch). -/
def parseTreeToCatalogState (tree : Node) : Option (CatalogState × List Bytes) := do
  if !Tree.canonical tree then none
  match tree with
  | .dir root =>
    let mut blobs : List (Bytes × Bytes) := []
    let mut manifests : List ((Bytes × Bytes) × (Bytes × ManifestMeta)) := []
    let mut tags : List ((Bytes × Bytes) × TagValue) := []
    let mut referrers : List ((Bytes × Bytes × Bytes) × ReferrerValue) := []
    let mut repoNames : List Bytes := []
    -- First pass: blobs
    for (topName, topNode) in root do
      if topName == blobsDir then
        match topNode with
        | .dir sub =>
          for (algName, algNode) in sub do
            if algName != sha256Dir then none
            match algNode with
            | .dir files =>
              for (h, fnode) in files do
                if !validHash h then none
                match fnode with
                | .file false _ ref =>
                  let bs ← contents.read ref
                  if sha256Hex bs != h then none
                  blobs := upsertAssoc h bs blobs
                | _ => none
            | _ => none
        | _ => none
      else if topName == reposDir || topName == FixtureSide.sideDir then
        pure ()
      else
        none
    -- Second pass: repos
    for (repoDirKey, repoNode) in dirAt tree [reposDir] do
      let repo := dirKeyToRepo repoDirKey
      if !validRepo repo then none
      repoNames := repoNames ++ [repo]
      match repoNode with
      | .dir subdirs =>
        for (sdName, sdNode) in subdirs do
          if sdName != manifestRefsDir && sdName != manifestsDir && sdName != mediaTypesDir &&
             sdName != refsDir && sdName != subjectsDir && sdName != tagsDir then
            none
          match sdNode with
          | .dir _ => pure ()
          | _ => none
        let manEntries := dirAt repoNode [manifestsDir]
        let mtEntries := dirAt repoNode [mediaTypesDir]
        let refEntries := dirAt repoNode [refsDir]
        let mrefEntries := dirAt repoNode [manifestRefsDir]
        let subjEntries := dirAt repoNode [subjectsDir]
        let tagEntries := dirAt repoNode [tagsDir]
        -- Collect present manifests
        let mut presentDigests : List Bytes := []
        for (d, mnode) in manEntries do
          match mnode with
          | .file false _ ref =>
            let bs ← contents.read ref
            if digestOf bs != d then none
            presentDigests := presentDigests ++ [d]
            let mt : Bytes :=
              match Tree.find d mtEntries with
              | some (.file false _ mref) => (contents.read mref).getD defaultMediaType
              | _ => defaultMediaType
            let blobRefs : List Bytes :=
              match Tree.find d refEntries with
              | some (.file false _ rref) => FixtureSide.splitLines ((contents.read rref).getD [])
              | _ => []
            for bh in blobRefs do
              if !validHash bh || (blobs.lookup bh).isNone then none
            let manRefs : List Bytes :=
              match Tree.find d mrefEntries with
              | some (.file false _ mrref) => FixtureSide.splitLines ((contents.read mrref).getD [])
              | _ => []
            let subj : Option Bytes :=
              match Tree.find d subjEntries with
              | some (.file false _ sref) => contents.read sref
              | _ => none
            match subj with
            | some s =>
              if (parseDigest s).isNone || s == d then none
              referrers := upsertAssoc (repo, s, d) (.live bs.length mt) referrers
            | none => pure ()
            manifests := upsertAssoc (repo, d) (bs, ⟨mt, blobRefs, manRefs, subj⟩) manifests
          | _ => none
        -- Reject orphan refs / manifest-refs / media-types / subjects
        for (d, _) in refEntries do
          if !presentDigests.contains d then none
        for (d, _) in mrefEntries do
          if !presentDigests.contains d then none
        for (d, _) in mtEntries do
          if !presentDigests.contains d then none
        for (d, _) in subjEntries do
          if !presentDigests.contains d then none
        -- Validate index children exist and are leaf manifests
        for ((r, _), (_, mmeta)) in manifests do
          if r == repo then
            for child in mmeta.manifestRefs do
              if (parseDigest child).isNone then none
              match manifests.lookup (repo, child) with
              | some (_, cmeta) => if !cmeta.manifestRefs.isEmpty then none
              | none => none
        -- Validate tags
        for (tname, tnode) in tagEntries do
          if !validTag tname then none
          match tnode with
          | .symlink link =>
            let target ← parseTagTarget link
            if !presentDigests.contains target then none
            tags := upsertAssoc (repo, tname) (.live target) tags
          | _ => none
      | _ => none
    some ({ blobs := blobs, manifests := manifests, tags := tags, referrers := referrers,
            batch := Wal.MicroBatch.empty 256 65536, now := 0 }, repoNames)
  | _ => none

/-- Builds a legacy repository directory node in canonical ascending subdir order. -/
def buildRepoNode (st : CatalogState) (repo : Bytes) : Node :=
  let repoMans := st.manifests.filter fun e => e.1.1 == repo
  let manRefs := repoMans.foldl (fun acc ((_, d), (_, mmeta)) =>
    if mmeta.manifestRefs.isEmpty then acc
    else Tree.insert d (contents.file (FixtureSide.unlines mmeta.manifestRefs)) acc) []
  let mans := repoMans.foldl (fun acc ((_, d), (bs, _)) =>
    Tree.insert d (contents.file bs) acc) []
  let mts := repoMans.foldl (fun acc ((_, d), (_, mmeta)) =>
    Tree.insert d (contents.file mmeta.mediaType) acc) []
  let refs := repoMans.foldl (fun acc ((_, d), (_, mmeta)) =>
    Tree.insert d (contents.file (FixtureSide.unlines mmeta.blobRefs)) acc) []
  let subjs := repoMans.foldl (fun acc ((_, d), (_, mmeta)) =>
    match mmeta.subject with
    | some s => Tree.insert d (contents.file s) acc
    | none => acc) []
  let tagEs := st.tags.foldl (fun acc ((r, t), tv) =>
    if r == repo then
      match tv with
      | .live d => Tree.insert t (.symlink (targetPrefix ++ d)) acc
      | .tombstone => acc
    else acc) []
  .dir [
    (manifestRefsDir, .dir manRefs),
    (manifestsDir, .dir mans),
    (mediaTypesDir, .dir mts),
    (refsDir, .dir refs),
    (subjectsDir, .dir subjs),
    (tagsDir, .dir tagEs)
  ]

/-- Projects `Oci.CatalogState` back onto a canonical legacy OCI vector tree. -/
def projectCatalogState (base : Node) (touchedRepos : List Bytes) (blobsTouched : Bool)
    (st : CatalogState) : Node :=
  let withBlobs :=
    if blobsTouched || !st.blobs.isEmpty then
      let entries := st.blobs.foldl (fun acc (h, bs) => Tree.insert h (contents.file bs) acc) []
      setEntry base blobsDir sha256Dir (.dir entries)
    else base
  let allRepos := touchedRepos.foldl (fun acc r => if acc.contains r then acc else acc ++ [r]) []
  allRepos.foldl (fun t repo => setEntry t reposDir (repoToDirKey repo) (buildRepoNode st repo)) withBlobs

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
  match parseTreeToCatalogState tree with
  | none => return notWellFormed
  | some (initSt, initRepos) =>
    let (answers, finalSt, touchedRepos, blobsTouched) := calls.foldl
      (fun (answers, st, repos, bTouch) call =>
        let (response, nextSt) := serve call st
        let accepted := match response with | .refused _ => false | _ => true
        let nextRepos :=
          if accepted then
            match call.request with
            | .putManifest .. | .deleteManifest _ | .deleteTag _ =>
              if repos.contains call.repo then repos else repos ++ [call.repo]
            | _ => repos
          else repos
        let nextBTouch :=
          bTouch || (accepted && match call.request with | .putBlob .. | .deleteBlob _ => true | _ => false)
        (answers ++ [responseToJson call.request.verb response], nextSt, nextRepos, nextBTouch))
      (([] : List Json), initSt, initRepos, false)
    return played (answers, projectCatalogState tree touchedRepos blobsTouched finalSt)

end OciCommand

/-! ## `actions` -/

namespace ActionsCommand

open Terrane.Cache.Actions

/-- Legacy Actions fixture path decoder (for reading initial legacy vector trees). -/
def unescapeLegacy : Bytes → Option Bytes
  | [] => some []
  | 0x25 :: 0x32 :: 0x66 :: rest => (unescapeLegacy rest).map (0x2F :: ·)
  | 0x25 :: 0x32 :: 0x35 :: rest => (unescapeLegacy rest).map (0x25 :: ·)
  | 0x25 :: 0x30 :: 0x30 :: rest => (unescapeLegacy rest).map (0x00 :: ·)
  | 0x25 :: 0x32 :: 0x65 :: rest => (unescapeLegacy rest).map (0x2E :: ·)
  | 0x25 :: 0x30 :: 0x61 :: rest => (unescapeLegacy rest).map (0x0A :: ·)
  | 0x25 :: 0x30 :: 0x64 :: rest => (unescapeLegacy rest).map (0x0D :: ·)
  | 0x25 :: _ => none
  | b :: rest => (unescapeLegacy rest).map (b :: ·)

/-- Decodes a legacy Actions vector path below `<version>/` (`...<name>.`) or a
unified flat `escNul` entry name. -/
def decodeFixtureKey (rel : Path) : Option Bytes :=
  match rel with
  | [] => none
  | [single] =>
    if single.getLast? == some 0x2E then unescapeLegacy single.dropLast
    else unescNul single
  | _ =>
    match rel.getLast? with
    | some last =>
      if last.getLast? == some 0x2E then
        let joined := (rel.dropLast.foldl (· ++ ·) []) ++ last.dropLast
        unescapeLegacy joined
      else none
    | none => none

/-- Lists all readable files under `node` with their relative paths. -/
partial def collectFiles (node : Node) (pfx : Path := []) : List (Path × Bytes) :=
  match node with
  | .file _ _ ref =>
    match contents.read ref with
    | some bs => [(pfx, bs)]
    | none => []
  | .symlink _ => []
  | .dir entries =>
    entries.flatMap fun (name, child) => collectFiles child (pfx ++ [name])

/-- Extracts `(version, normKey, archive, origPath, carriedTime)` for every
Actions entry in a fixture tree. -/
def extractFixtureEntries (tree : Node) (side : List FixtureSide.Row)
    (added : List (Bytes × Bytes × Nat)) : List (Bytes × Bytes × Bytes × Path × Nat) :=
  match tree with
  | .dir top =>
    top.flatMap fun (ver, vnode) =>
      if !validHash ver then []
      else
        (collectFiles vnode []).filterMap fun (rel, arch) =>
          (decodeFixtureKey rel).bind fun k =>
            if validKey k && decide (normalizeKey k == k) then
              let fullPath := ver :: rel
              let addT := (added.find? fun a => a.1 == ver && normalizeKey a.2.1 == k).map (·.2.2)
              let ts := addT.getD (FixtureSide.timeOf true side fullPath)
              some (ver, k, arch, fullPath, ts)
            else none
  | _ => []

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
  /-- Show an entry's unified `ns = "actions"` multimap key and decoded form. -/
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

/-- Assigns sequential block IDs `b0`, `b1`, ... to a list of chunks. -/
def numberedBlocks : Nat → List Bytes → List (Bytes × Bytes) × List Bytes
  | _, [] => ([], [])
  | idx, chunk :: rest =>
    let bid := utf8 s!"b{idx}"
    let (moreBlocks, moreIds) := numberedBlocks (idx + 1) rest
    ((bid, chunk) :: moreBlocks, bid :: moreIds)

/-- Projects `Actions.CatalogState` onto a flat canonical `<version>/<escNul normKey>` tree. -/
def projectCatalogState (base : Node) (st : CatalogState) : Node :=
  let initDir :=
    match Tree.lookup base [FixtureSide.sideDir] with
    | some sideNode => Node.dir [(FixtureSide.sideDir, sideNode)]
    | none => Node.dir []
  st.entries.foldl (fun t ((ver, normK), (arch, _)) =>
    setEntry t ver (escNul normK) (contents.file arch)) initDir

/-- Serves one request against the unified `Actions.CatalogState`. -/
def serve (corruptFixtureSide : Bool) (request : Request) (st : CatalogState) :
    Json × CatalogState :=
  match request with
  | .save version key chunks size time =>
    match reserve st version key with
    | .error error => (refused error, st)
    | .ok upload =>
      let (blocks, blockList) := numberedBlocks 0 chunks
      let staged := upload.stageAll blocks
      match staged.commitBlocksSized blockList size with
      | none => (Json.mkObj [("refused", "sizeMismatch")], st)
      | some op =>
        match apply op time st with
        | .ok next => (Json.mkObj [("saved", true)], next)
        | .error error => (refused error, st)
  | .saveBlocks version key blocks blockList size time =>
    match reserve st version key with
    | .error error => (refused error, st)
    | .ok upload =>
      let staged := upload.stageAll blocks
      match staged.assemble blockList with
      | none => (Json.mkObj [("refused", "missingBlock")], st)
      | some _ =>
        let commitOp :=
          match size with
          | some declared => staged.commitBlocksSized blockList declared
          | none => staged.commitBlocks blockList
        match commitOp with
        | none => (Json.mkObj [("refused", "sizeMismatch")], st)
        | some op =>
          match apply op time st with
          | .ok next => (Json.mkObj [("saved", true)], next)
          | .error error => (refused error, st)
  | .lookup version key restoreKeys =>
    if corruptFixtureSide then
      (Json.mkObj [("refused", "corruptSide")], st)
    else
      match lookup st version key restoreKeys with
      | some (found, archive) =>
        (Json.mkObj [("hit", Json.mkObj [("key", nameToJson found), ("archive", nameToJson archive)])],
          st)
      | none => (Json.mkObj [("miss", true)], st)
  | .evict version key =>
    match apply (.evict version key) 0 st with
    | .ok next => (Json.mkObj [("evicted", true)], next)
    | .error error => (refused error, st)
  | .path version key =>
    let mk := actionsKey version key
    let dec := (decodeActionsKey mk).map Prod.snd
    (Json.mkObj [("key", nameToJson mk), ("decoded", optionToJson dec)], st)

/-- The `actions` command. -/
def run (j : Json) : Except String Json := do
  let tree ← litFromJson (← j.getObjVal? "tree")
  let added ← listFieldOr j "added" fun entry => do
    return (← stringField entry "version", ← textField entry "key",
      ← entry.getObjValAs? Nat "time")
  let requests ← listField j "requests" requestFromJson
  if !Tree.canonical tree then return notWellFormed
  let (corruptFixtureSide, sideRows) :=
    match FixtureSide.sideOf tree with
    | some rows => (false, rows)
    | none => (true, [])
  let initEntries := (extractFixtureEntries tree sideRows added).map fun (ver, k, arch, _, ts) =>
    ((ver, k), (arch, ts))
  let initSt : CatalogState := { entries := initEntries, batch := Wal.MicroBatch.empty 256 65536 }
  let (answers, finalSt) := requests.foldl
    (fun (answers, st) request =>
      let (answer, next) := serve corruptFixtureSide request st
      (answers ++ [answer], next))
    (([] : List Json), initSt)
  return played (answers, projectCatalogState tree finalSt)

end ActionsCommand

/-! ## `retention` -/

namespace RetentionCommand

/-- Reads a path with a time. -/
def timedFromJson (j : Json) : Except String (Path × Nat) := do
  return (← pathFromJson (← j.getObjVal? "path"), ← j.getObjValAs? Nat "time")

/-- Writes a row of the side file. -/
def rowToJson (row : FixtureSide.Row) : Json :=
  Json.mkObj [("kind", if row.carried then "carried" else "used"), ("path", pathToJson row.path),
    ("time", row.time)]

/-- The answer: removed paths, the tree, and its side file. -/
def answer (removed : List Path) (tree : Node) : Json :=
  Json.mkObj [("removed", Json.arr (removed.map pathToJson).toArray), ("tree", litToJson tree),
    ("side", Json.arr (((FixtureSide.sideOf tree).getD []).map rowToJson).toArray)]

/-- Deterministic synthetic `variantId` helper for retention vector variants. -/
def mkVarId (tag : Bytes) : Digest := ⟨Blake3.hash256 tag⟩

/-- Removes an arbitrary nested path from a canonical fixture tree. -/
def removePath : Path → Node → Node
  | [], t => t
  | [name], .dir es => .dir (Tree.erase name es)
  | name :: rest, .dir es =>
    match Tree.find name es with
    | some child => .dir (Tree.insert name (removePath rest child) es)
    | none => .dir es
  | _, t => t

/-- The `retention` command: routes ALL three surfaces (`reapi`, `oci`, `actions`)
directly through `Terrane.Multimap.Retention`! -/
def run (j : Json) : Except String Json := do
  let given ← litFromJson (← j.getObjVal? "tree")
  let added ← listFieldOr j "added" timedFromJson
  let batch ← listFieldOr j "record" timedFromJson
  let age ← j.getObjValAs? Nat "age"
  let now ← j.getObjValAs? Nat "now"
  let tree ←
    if batch.isEmpty then pure given
    else
      match FixtureSide.recordUse given batch with
      | some next => pure next
      | none => return corruptSide
  let addedFn : Path → Option Nat := fun path => List.lookup path added
  let nsRet : Multimap.Retention.NsRetention := { ttl := some (age + 1), quotaBytes := none }
  match ← j.getObjValAs? String "surface" with
  | "reapi" =>
    match ReapiCommand.parseTreeToCatalogState tree with
    | none => return notWellFormed
    | some st =>
      match FixtureSide.sideOf tree with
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
        let mkAcPath (alg : Reapi.DigestAlg) (h : Bytes) : Path := [ReapiCommand.acDirName, alg.dir, h]
        let mkCasPath (alg : Reapi.DigestAlg) (h : Bytes) : Path := [ReapiCommand.casDirName, alg.dir, h]
        let acEntries := st.acResults.map fun ((alg, h, sz), res) =>
          let path := mkAcPath alg h
          let carried := (addedFn path).getD (FixtureSide.timeOf true side path)
          let used := FixtureSide.timeOf false side path
          let d : Reapi.BlobDigest := ⟨alg, h, sz⟩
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
            if used == 0 then none else some ⟨v.ns, v.key, v.variantId, used⟩
          (v, path, alg, h, touch)
        let casEntries := st.casBlobs.map fun ((alg, h), bs) =>
          let path := mkCasPath alg h
          let carried := (addedFn path).getD (FixtureSide.timeOf true side path)
          let used := FixtureSide.timeOf false side path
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
            if used == 0 then none else some ⟨v.ns, v.key, v.variantId, used⟩
          (v, path, alg, h, d, touch)
        let allVariants := acEntries.map (·.1) ++ casEntries.map (·.1)
        let touches := acEntries.filterMap (·.2.2.2.2) ++ casEntries.filterMap (·.2.2.2.2.2)
        let resultBytesOf (v : Provenance.Variant) : Option Bytes :=
          if v.ns == Reapi.reapiAcNamespace then some v.metadata else none
        let blobDigestOf (v : Provenance.Variant) : Option Reapi.BlobDigest :=
          (casEntries.find? fun e => e.1.variantId == v.variantId).map (·.2.2.2.2.1)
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
        let final := FixtureSide.squashTree side addedFn survPaths swept
        return answer removedPaths final
  | "oci" =>
    match OciCommand.parseTreeToCatalogState tree with
    | none => return notWellFormed
    | some (st, _) =>
      match FixtureSide.sideOf tree with
      | none => return corruptSide
      | some side =>
        let mkManPath (repo d : Bytes) : Path :=
          [OciCommand.reposDir, OciCommand.repoToDirKey repo, OciCommand.manifestsDir, d]
        let mkBlobPath (h : Bytes) : Path := [OciCommand.blobsDir, OciCommand.sha256Dir, h]
        let manEntries := st.manifests.map fun ((repo, d), (bs, mmeta)) =>
          let path := mkManPath repo d
          let carried := (addedFn path).getD (FixtureSide.timeOf true side path)
          let used := FixtureSide.timeOf false side path
          let k := Oci.manifestKey repo d
          let v : Provenance.Variant := {
            ns := Oci.ociNamespace
            key := k
            variantId := mkVarId (Oci.ociNamespace ++ 0x00 :: k)
            contentId := Oci.ociManifestContentId bs
            unsignedPayloadHash := Oci.ociManifestContentId bs
            writerTokenId := mkVarId (Ident.ascii "oci-writer")
            rawSignature := []
            labels := []
            attestedAt := carried
            metadata := Oci.manifestMetaLayout.encode mmeta
          }
          let touch : Option Multimap.Retention.AccessTouch :=
            if used == 0 then none else some ⟨v.ns, v.key, v.variantId, used⟩
          (v, path, repo, d, touch)
        let tagEntries := st.tags.filterMap fun ((repo, tname), tv) =>
          match tv with
          | .tombstone => none
          | .live target =>
            let mpath := mkManPath repo target
            let carried := (addedFn mpath).getD (FixtureSide.timeOf true side mpath)
            let used := FixtureSide.timeOf false side mpath
            let k := Oci.tagKey repo tname
            let payload := Oci.encodeTagValue (.live target)
            let v : Provenance.Variant := {
              ns := Oci.ociNamespace
              key := k
              variantId := mkVarId (Oci.ociNamespace ++ 0x00 :: k)
              contentId := Oci.ociTagContentId payload
              unsignedPayloadHash := Oci.ociTagContentId payload
              writerTokenId := mkVarId (Ident.ascii "oci-writer")
              rawSignature := []
              labels := []
              attestedAt := carried
              metadata := payload
            }
            let touch : Option Multimap.Retention.AccessTouch :=
              if used == 0 then none else some ⟨v.ns, v.key, v.variantId, used⟩
            some (v, touch)
        let blobEntries := st.blobs.map fun (h, bs) =>
          let path := mkBlobPath h
          let carried := (addedFn path).getD (FixtureSide.timeOf true side path)
          let used := FixtureSide.timeOf false side path
          let k := Oci.blobKey h
          let v : Provenance.Variant := {
            ns := Oci.ociNamespace
            key := k
            variantId := mkVarId (Oci.ociNamespace ++ 0x00 :: k)
            contentId := Oci.ociBlobContentId bs
            unsignedPayloadHash := Oci.ociBlobContentId bs
            writerTokenId := mkVarId (Ident.ascii "oci-writer")
            rawSignature := []
            labels := []
            attestedAt := carried
            metadata := Oci.blobMetaLayout.encode bs.length
          }
          let touch : Option Multimap.Retention.AccessTouch :=
            if used == 0 then none else some ⟨v.ns, v.key, v.variantId, used⟩
          (v, path, h, touch)
        let allVariants := tagEntries.map (·.1) ++ manEntries.map (·.1) ++ blobEntries.map (·.1)
        let touches := tagEntries.filterMap (·.2) ++ manEntries.filterMap (·.2.2.2.2) ++
          blobEntries.filterMap (·.2.2.2)
        let pol := Oci.ociRetentionPolicy nsRet (fun _ => 0)
        let plan := Multimap.Retention.planCompactionRetentionFixpoint pol ⟨[]⟩ touches now allVariants
        let survived (v : Provenance.Variant) : Bool := plan.survivingVariants.contains v
        let removedMans := manEntries.filterMap fun e => if survived e.1 then none else some (e.2.1, e.2.2.1, e.2.2.2.1)
        let removedBlobs := blobEntries.filterMap fun e => if survived e.1 then none else some (e.2.1, e.2.2.1)
        let removedPaths := removedMans.map (·.1) ++ removedBlobs.map (·.1)
        let survPaths :=
          (manEntries.filter fun e => survived e.1).map (·.2.1) ++
          (blobEntries.filter fun e => survived e.1).map (·.2.1)
        -- Apply removals cleanly via Oci.deleteManifest (indexes before leaves) and Oci.deleteBlob
        let isIdx (repo d : Bytes) : Bool :=
          match st.manifests.lookup (repo, d) with
          | some (_, mmeta) => !mmeta.manifestRefs.isEmpty
          | none => false
        let idxRem := removedMans.filter fun (_, r, d) => isIdx r d
        let leafRem := removedMans.filter fun (_, r, d) => !isIdx r d
        let orderedRem := idxRem ++ leafRem
        let sweptMans := orderedRem.foldl (fun t (_, repo, d) =>
          let rkey := OciCommand.repoToDirKey repo
          let rnode :=
            match Tree.lookup t [OciCommand.reposDir, rkey] with
            | some n => n
            | none => .dir []
          let tags' := (dirAt rnode [OciCommand.tagsDir]).filter fun (_, tn) =>
            match tn with
            | .symlink link => decide (OciCommand.parseTagTarget link != some d)
            | _ => true
          let updatedRepo : Node := .dir [
            (OciCommand.manifestRefsDir, .dir (Tree.erase d (dirAt rnode [OciCommand.manifestRefsDir]))),
            (OciCommand.manifestsDir, .dir (Tree.erase d (dirAt rnode [OciCommand.manifestsDir]))),
            (OciCommand.mediaTypesDir, .dir (Tree.erase d (dirAt rnode [OciCommand.mediaTypesDir]))),
            (OciCommand.refsDir, .dir (Tree.erase d (dirAt rnode [OciCommand.refsDir]))),
            (OciCommand.subjectsDir, .dir (Tree.erase d (dirAt rnode [OciCommand.subjectsDir]))),
            (OciCommand.tagsDir, .dir tags')
          ]
          setEntry t OciCommand.reposDir rkey updatedRepo) tree
        let swept := removedBlobs.foldl (fun t (_, h) =>
          setEntry t OciCommand.blobsDir OciCommand.sha256Dir
            (.dir (Tree.erase h (dirAt t [OciCommand.blobsDir, OciCommand.sha256Dir])))) sweptMans
        let final := FixtureSide.squashTree side addedFn survPaths swept
        return answer removedPaths final
  | "actions" =>
    if !Tree.canonical tree then return notWellFormed
    match FixtureSide.sideOf tree with
    | none => return corruptSide
    | some side =>
      let rawEntries := ActionsCommand.extractFixtureEntries tree side []
      let actEntries := rawEntries.map fun (ver, k, arch, path, _) =>
        let carried := (addedFn path).getD (FixtureSide.timeOf true side path)
        let used := FixtureSide.timeOf false side path
        let mk := Actions.actionsKey ver k
        let v : Provenance.Variant := {
          ns := Actions.actionsNamespace
          key := mk
          variantId := mkVarId (Actions.actionsNamespace ++ 0x00 :: mk)
          contentId := Actions.actionsArchiveContentId arch
          unsignedPayloadHash := Actions.actionsArchiveContentId arch
          writerTokenId := mkVarId (Ident.ascii "actions-writer")
          rawSignature := []
          labels := []
          attestedAt := carried
          metadata := []
        }
        let touch : Option Multimap.Retention.AccessTouch :=
          if used == 0 then none else some ⟨v.ns, v.key, v.variantId, used⟩
        (v, path, touch)
      let allVariants := actEntries.map (·.1)
      let touches := actEntries.filterMap (·.2.2)
      let pol := Actions.actionsRetentionPolicy nsRet (fun _ => 0)
      let plan := Multimap.Retention.planCompactionRetention pol ⟨[]⟩ touches now allVariants
      let survived (v : Provenance.Variant) : Bool := plan.survivingVariants.contains v
      let removedPaths := actEntries.filterMap fun e => if survived e.1 then none else some e.2.1
      let survPaths := (actEntries.filter fun e => survived e.1).map (·.2.1)
      let swept := removedPaths.foldl (fun t p => removePath p t) tree
      let final := FixtureSide.squashTree side addedFn survPaths swept
      return answer removedPaths final
  | other => throw s!"unknown surface {other}"

end RetentionCommand

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("reapi", ReapiCommand.run), ("oci", OciCommand.run), ("actions", ActionsCommand.run),
    ("retention", RetentionCommand.run)]

end Reference.Caches
