import Lean.Data.Json
import Terrane.Nix.Serve
import Reference.Surface
import Reference.Tree

/-!
# Reference commands: Protocols

The commands `nixbase32`, `storepath`, `narinfo`, and `nixcache` answer from
`Terrane.Nix`. This file only translates JSON; it decides nothing itself.

Byte strings cross JSON as `NAME` (see `Reference.Tree`): a string for its
UTF-8 bytes, or `{"hex": HEX}` for any bytes. Output writes a string when
the bytes are UTF-8. Trees are the `TREE` form of `Reference.Surface`, with
literal file contents: a file's reference carries the file's bytes, and
nothing is hashed to store them.
-/

open Lean Terrane Terrane.Nix

namespace Reference.Protocols

open Reference.Tree (nameToJson nameFromJson utf8)

/-- An optional byte-string field, or a default. -/
def bytesOr (j : Json) (field : String) (default : Bytes) : Except String Bytes :=
  match j.getObjVal? field with
  | .ok value => nameFromJson value
  | .error _ => .ok default

/-! ## `nixbase32`

```text
input:  {"encode": HEX}
output: {"text": STRING}
input:  {"decode": NAME, "size": N}
output: {"hex": HEX}       or {"hex": null} when the text is refused
```

`encode` is `Base32.encode` of the bytes. `decode` is `Base32.decode size`:
the digest of `size` bytes the text denotes. -/

/-- The `nixbase32` command. -/
def nixbase32 (j : Json) : Except String Json :=
  match j.getObjVal? "encode" with
  | .ok v => do
    let digits ← v.getStr?
    let digest ← Reference.Surface.unhex digits
    return Json.mkObj [("text", nameToJson (Base32.encode digest))]
  | .error _ => do
    let text ← nameFromJson (← j.getObjVal? "decode")
    let size ← j.getObjValAs? Nat "size"
    match Base32.decode size text with
    | some digest => return Json.mkObj [("hex", Reference.Tree.hex digest)]
    | none => return Json.mkObj [("hex", Json.null)]

/-! ## `storepath`

```text
input:  {"base": NAME}
     or {"path": NAME, "storeDir": NAME}
output: {"hash": NAME, "name": NAME, "base": NAME, "path": NAME, "entryName": BOOL}
     or {"refused": true}
```

`base` is read with `StorePath.parse`; `path` is a full path, read with
`StorePath.parseFull` against `storeDir`. `storeDir` may be omitted and is
then `/nix/store`. `path` in the output is the full path under `storeDir`,
and `entryName` is `validName` of the base name. -/

/-- A store path as JSON. -/
def storePathToJson (storeDir : Bytes) (path : StorePath) : Json :=
  Json.mkObj [("hash", nameToJson path.hash), ("name", nameToJson path.name), ("base", nameToJson path.base),
    ("path", nameToJson (path.full storeDir)), ("entryName", validName path.base)]

/-- The `storepath` command. -/
def storepath (j : Json) : Except String Json := do
  let storeDir ← bytesOr j "storeDir" StorePath.defaultStoreDir
  let parsed ← match j.getObjVal? "base" with
    | .ok base => StorePath.parse <$> nameFromJson base
    | .error _ => StorePath.parseFull storeDir <$> nameFromJson (← j.getObjVal? "path")
  match parsed with
  | some path => return storePathToJson storeDir path
  | none => return Json.mkObj [("refused", true)]

/-! ## `narinfo`

```text
input:  {"text": NAME, "storeDir": NAME}
output: {"problem": "malformed"}
     or {"lines": [[NAME, NAME], ...], "problem": PROBLEM}
     or {"lines": [[NAME, NAME], ...],
         "facts": {"hash": NAME, "name": NAME, "narHash": NAME, "narSize": N,
                   "references": [NAME, ...]},
         "signatures": [NAME, ...], "fingerprint": NAME, "served": NAME}
PROBLEM = "storePath" | "narHash" | "narSize"
        | {"repeated": NAME} | {"missing": NAME} | {"reference": NAME}
```

`storeDir` may be omitted and is then `/nix/store`. `lines` are the keys and
values `Narinfo.parse` reads. `facts` are `Narinfo.check`'s; `references`
are base names. `signatures` are the `Sig` values. `fingerprint` is the text
a signature covers, and `served` is `Narinfo.serve`: the text the cache
serves for this upload. -/

/-- A problem as JSON. -/
def problemToJson : Narinfo.Problem → Json
  | .malformed => "malformed"
  | .repeated key => Json.mkObj [("repeated", nameToJson key)]
  | .missing key => Json.mkObj [("missing", nameToJson key)]
  | .storePath => "storePath"
  | .narHash => "narHash"
  | .narSize => "narSize"
  | .reference word => Json.mkObj [("reference", nameToJson word)]

/-- The `narinfo` command. -/
def narinfo (j : Json) : Except String Json := do
  let storeDir ← bytesOr j "storeDir" StorePath.defaultStoreDir
  let text ← nameFromJson (← j.getObjVal? "text")
  match Narinfo.parse text with
  | none => return Json.mkObj [("problem", problemToJson .malformed)]
  | some info =>
    let lines := Json.arr (info.lines.map fun (key, value) =>
      Json.arr #[nameToJson key, nameToJson value]).toArray
    match Narinfo.check storeDir info.lines with
    | .error problem => return Json.mkObj [("lines", lines), ("problem", problemToJson problem)]
    | .ok facts =>
      let fingerprint := (Narinfo.fingerprint storeDir info.lines).getD []
      return Json.mkObj [("lines", lines),
        ("facts", Json.mkObj [("hash", nameToJson facts.path.hash), ("name", nameToJson facts.path.name),
          ("narHash", nameToJson facts.narHash), ("narSize", facts.narSize),
          ("references", Json.arr (facts.references.map fun path => nameToJson path.base).toArray)]),
        ("signatures", Json.arr ((Narinfo.values Narinfo.keySig info.lines).map nameToJson).toArray),
        ("fingerprint", nameToJson fingerprint), ("served", nameToJson (Narinfo.serve info))]

/-! ## `nixcache`

```text
input:  {"config": {"storeDir": NAME, "priority": N, "allowDangling": BOOL,
                    "maxStagedPerKey": N, "maxStagedInfos": N, "maxStagedNars": N},
         "decompress": [{"compression": "none" | "zstd" | "xz",
                         "compressed": NAME, "nar": NAME}, ...],
         "tree": TREE,
         "requests": [{"method": "GET" | "HEAD" | "PUT" | "DELETE", "path": NAME, "body": NAME,
                       "at": N}, ...]}
output: {"responses": [RESPONSE, ...], "tree": TREE,
         "staged": {"nars": [NAME, ...], "narinfos": [NAME, ...]}}
RESPONSE = {"status": N, "verb": "read" | "commit" | null, "result": "ok", "body": BODY}
         | {"status": N, "verb": ..., "result": "present" | "done" | "absent" | "unsupported"}
         | {"status": N, "verb": ..., "result": "refused", "error": ERROR}
ERROR    = "notCanonical" | "hashMismatch" | "sizeMismatch" | "wrongName" | "absent" | "referenced"
         | "badSignature" | "signaturePresent" | "badCompression" | "stagingFull"
         | {"missingReference": NAME} | {"narinfo": PROBLEM}
BODY     = STRING | {"hex": HEX}
```

A response body is written as `{"hex": HEX}` when it holds a zero byte or
is not UTF-8, as every archive is, and as a string otherwise.

Every `config` field may be omitted: `/nix/store`, priority `40`,
`allowDangling` `false`, `maxStagedPerKey` `4`, `maxStagedInfos` `1024`, and
`maxStagedNars` `1024`. Top-level `decompress` may be omitted and defaults to
an empty table (`none` compression passes bytes through verbatim; `zstd` and
`xz` look up `(compression, body)` in `decompress` and refuse with
`"badCompression"` when absent). `body` may be omitted and is then empty. `at`
is the gateway's clock in seconds when the request arrives; when present,
`Cache.tick` runs first and drops uploads staged for an hour or more, and when
omitted the clock stays where it was (0 at the start). The requests are
answered in order by `Cache.request`, starting from `tree` with nothing
staged. `verb` is the token verb the request needs (`Cache.verb`), or `null`
for a request the cache does not have. `tree` is the tree after the last
request; `staged` lists the NAR hashes of staged archives, newest first, and
the staged narinfo texts, oldest first. -/

/-- The stand-in content store: a reference carries its bytes. -/
def content : Catalog.Content :=
  ⟨Reference.Surface.read, Reference.Surface.put, fun _ => rfl⟩

/-- Reads a method. -/
def methodFromJson (name : String) : Except String Serve.Method :=
  match name with
  | "GET" => pure .get
  | "HEAD" => pure .head
  | "PUT" => pure .put
  | "DELETE" => pure .delete
  | other => throw s!"unknown method {other}"

/-- An error as JSON. -/
def errorToJson : Catalog.Error → Json
  | .narinfo problem => Json.mkObj [("narinfo", problemToJson problem)]
  | .badCompression => "badCompression"
  | .notCanonical => "notCanonical"
  | .hashMismatch => "hashMismatch"
  | .sizeMismatch => "sizeMismatch"
  | .wrongName => "wrongName"
  | .missingReference base => Json.mkObj [("missingReference", nameToJson base)]
  | .absent => "absent"
  | .referenced => "referenced"
  | .badSignature => "badSignature"
  | .signaturePresent => "signaturePresent"
  | .stagingFull => "stagingFull"
  | .recalled => "recalled"

/-- A response body as JSON: hexadecimal for binary bytes, a string for
text. -/
def bodyToJson (body : Bytes) : Json :=
  if body.contains 0 then Json.mkObj [("hex", Reference.Tree.hex body)] else nameToJson body

/-- The fields of a response beside its status and verb. -/
def responseFields : Serve.Response → List (String × Json)
  | .ok body => [("result", "ok"), ("body", bodyToJson body)]
  | .present => [("result", "present")]
  | .done => [("result", "done")]
  | .absent => [("result", "absent")]
  | .refused error => [("result", "refused"), ("error", errorToJson error)]
  | .unsupported => [("result", "unsupported")]

/-- The verb a routed request needs, as JSON. -/
def verbToJson : Option Serve.Request → Json
  | some found =>
    match Serve.verb found with
    | .read => "read"
    | .commit => "commit"
    | _ => Json.null
  | none => Json.null

/-- Reads a compression name. -/
def compressionFromJson (name : String) : Except String Serve.Compression :=
  match name with
  | "none" => pure .none
  | "zstd" => pure .zstd
  | "xz" => pure .xz
  | other => throw s!"unknown compression {other}"

/-- The `nixcache` command. Rejects malformed JSON types on optional fields
(`config`, `priority`, `allowDangling`, `maxStagedPerKey`, `maxStagedInfos`,
`maxStagedNars`, `decompress`, `at`) instead of silently falling back to
defaults. -/
def nixcache (j : Json) : Except String Json := do
  let config ←
    match j.getObjVal? "config" with
    | .ok v =>
      let _ ← v.getObj?
      pure v
    | .error _ => pure (Json.mkObj [])
  let priority ←
    match config.getObjVal? "priority" with
    | .ok v => v.getNat?
    | .error _ => pure 40
  let allowDangling ←
    match config.getObjVal? "allowDangling" with
    | .ok v => v.getBool?
    | .error _ => pure false
  let maxStagedPerKey ←
    match config.getObjVal? "maxStagedPerKey" with
    | .ok v => v.getNat?
    | .error _ => pure 4
  let maxStagedInfos ←
    match config.getObjVal? "maxStagedInfos" with
    | .ok v => v.getNat?
    | .error _ => pure 1024
  let maxStagedNars ←
    match config.getObjVal? "maxStagedNars" with
    | .ok v => v.getNat?
    | .error _ => pure 1024
  let cfg : Catalog.Config := {
    storeDir := ← bytesOr config "storeDir" StorePath.defaultStoreDir
    priority := priority
    allowDangling := allowDangling
    maxStagedPerKey := maxStagedPerKey
    maxStagedInfos := maxStagedInfos
    maxStagedNars := maxStagedNars
  }
  let decompTable : List ((Serve.Compression × Bytes) × Bytes) ←
    match j.getObjVal? "decompress" with
    | .ok v =>
      let arr ← v.getArr?
      arr.toList.mapM fun entry => do
        let comp ← compressionFromJson (← entry.getObjValAs? String "compression")
        let compressed ← nameFromJson (← entry.getObjVal? "compressed")
        let nar ← nameFromJson (← entry.getObjVal? "nar")
        return ((comp, compressed), nar)
    | .error _ => pure []
  let decompress : Serve.Compression → Bytes → Option Bytes := fun comp body =>
    match comp with
    | .none => some body
    | _ => decompTable.lookup (comp, body)
  let initTree ← Reference.Surface.nodeFromJson (← j.getObjVal? "tree")
  if initTree != .dir [] then
    throw "nixcache initial tree must be empty"
  let mut state : Serve.State := Serve.State.empty
  let mut responses : Array Json := #[]
  for item in ← j.getObjValAs? (Array Json) "requests" do
    let method ← methodFromJson (← item.getObjValAs? String "method")
    let path ← nameFromJson (← item.getObjVal? "path")
    let body ← bytesOr item "body" []
    match item.getObjVal? "at" with
    | .ok v =>
      let now ← v.getNat?
      state := Serve.tick now state
    | .error _ => pure ()
    let (response, next) := Serve.request cfg method path body state decompress
    state := next
    responses := responses.push (Json.mkObj ([("status", (response.status : Json)),
      ("verb", verbToJson (Serve.route method path body))] ++ responseFields response))
  let projectedTree := Serve.projectTree cfg content state
  return Json.mkObj [("responses", Json.arr responses), ("tree", ← Reference.Surface.nodeToJson projectedTree),
    ("staged", Json.mkObj [("nars", Json.arr (state.nars.map fun (narHash, _) => nameToJson narHash).toArray),
      ("narinfos", Json.arr (state.infos.map fun (text, _) => nameToJson text).toArray)])]

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("nixbase32", nixbase32), ("storepath", storepath), ("narinfo", narinfo), ("nixcache", nixcache)]

end Reference.Protocols
