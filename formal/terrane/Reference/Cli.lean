import Lean.Data.Json
import Reference.Tree
import Terrane.Cli
import Terrane.Config
import Terrane.Procedure
import Terrane.Checkout
import Terrane.Programs

/-!
# Reference commands: Cli

`cli` answers from `Terrane.Cli`, `config` from `Terrane.Config`,
`procedure` from `Terrane.Procedure`, `checkout` from `Terrane.Checkout`,
and `programs` from `Terrane.Programs`. This file only translates JSON; it decides nothing
itself. Trees, names, paths, and digests cross JSON in the forms
`Reference.Tree` documents.
-/

open Lean Terrane

namespace Reference.Cli

open Reference.Tree (nameToJson nameFromJson pathToJson digestToJson contentToJson
  contentFromJson nodeToJson nodeFromJson notCanonical)

/-- Text as a JSON string. -/
def textToJson (text : Cli.Text) : Json := Json.str (String.ofList text)

/-- A ref name as a JSON string, in its text form. -/
def refToJson (name : Refs.Name) : Json := nameToJson name.render

/-- Reads a ref name from its text form. -/
def refFromJson (j : Json) : Except String Refs.Name := do
  let text ← j.getStr?
  match Refs.Name.parse (Reference.Tree.utf8 text) with
  | some name => pure name
  | none => throw s!"not a ref name: {text}"

/-! ## `cli`

```text
input:  {"args": [STRING, ...]}
output: {"words": [STRING, ...], "args": [STRING, ...],
         "flags": [{"name": STRING, "value": STRING | null}, ...]}
     or {"error": CODE, "about": [STRING, ...], "status": 2}

input:  {"view": STRING}
output: {"ref": STRING, "subdir": PATH} or {"commit": D, "subdir": PATH}
     or {"error": "badView"}

input:  {"store": STRING}
output: {"kind": "file", "path": STRING}
     or {"kind": "s3" | "gs", "bucket": STRING, "prefix": STRING}
     or {"kind": "gateway", "host": STRING}
     or {"error": "badStoreUrl"}

input:  {"failure": "usage" | "refused" | "conflict" | "notFound"
                  | "unavailable" | "corrupt"}
output: {"status": N}
```

`args` is the command line without the program name; the answer is
`Terrane.Cli.parse`. `CODE` and `about` are `Terrane.Cli.Error.code`. `view`
is answered by `view?`, `store` by `storeUrl?`, and `failure` by
`Failure.status`. -/

/-- A failure class by name. -/
def failureFromJson (name : String) : Except String Cli.Failure :=
  match name with
  | "usage" => pure .usage
  | "refused" => pure .refused
  | "conflict" => pure .conflict
  | "notFound" => pure .notFound
  | "unavailable" => pure .unavailable
  | "corrupt" => pure .corrupt
  | other => throw s!"unknown failure {other}"

/-- The `cli` command. -/
def cli (j : Json) : Except String Json := do
  if let .ok view := j.getObjValAs? String "view" then
    match Cli.view? view.toList with
    | some ⟨.ref name, subdir⟩ =>
      return Json.mkObj [("ref", refToJson name), ("subdir", pathToJson subdir)]
    | some ⟨.commit id, subdir⟩ =>
      return Json.mkObj [("commit", digestToJson id), ("subdir", pathToJson subdir)]
    | none => return Json.mkObj [("error", "badView")]
  if let .ok store := j.getObjValAs? String "store" then
    match Cli.storeUrl? store.toList with
    | some (.file path) => return Json.mkObj [("kind", "file"), ("path", textToJson path)]
    | some (.s3 bucket under) =>
      return Json.mkObj
        [("kind", "s3"), ("bucket", textToJson bucket), ("prefix", textToJson under)]
    | some (.gs bucket under) =>
      return Json.mkObj
        [("kind", "gs"), ("bucket", textToJson bucket), ("prefix", textToJson under)]
    | some (.gateway host) => return Json.mkObj [("kind", "gateway"), ("host", textToJson host)]
    | none => return Json.mkObj [("error", "badStoreUrl")]
  if let .ok failure := j.getObjValAs? String "failure" then
    return Json.mkObj [("status", (← failureFromJson failure).status)]
  let args ← j.getObjValAs? (List String) "args"
  match Cli.parse (args.map String.toList) with
  | .ok invocation =>
    return Json.mkObj
      [("words", Json.arr (invocation.command.words.map textToJson).toArray),
       ("args", Json.arr (invocation.args.map textToJson).toArray),
       ("flags", Json.arr (invocation.flags.map fun (name, value) =>
          Json.mkObj [("name", textToJson name),
            ("value", match value with
              | some value => textToJson value
              | none => Json.null)]).toArray)]
  | .error error =>
    return Json.mkObj
      [("error", textToJson error.code.1),
       ("about", Json.arr (error.code.2.map textToJson).toArray),
       ("status", Cli.Failure.usage.status)]

/-! ## `config`

```text
input:  {"tiers": [{"kind": "directory" | "shared" | "bucket" | "gateway",
                    "location": STRING, "home": BOOL}, ...],
         "issuers": [HEX, ...],
         "cache": null | {"directory": STRING, "limit": N, "grace": N,
                          "tokenFile": STRING | null},
         "caches": [{"domain": STRING, "directory": STRING, "projectId": N,
                     "limit": N, "grace": N, "maxInodes": N,
                     "tokenFile": STRING | null}, ...],
         "exposures": [{"view": STRING,
                        "domain": STRING,
                        "surface": "mount" | "image" | "nix" | "reapi"
                                 | "oci" | "actions",
                        "endpoint": STRING,
                        "reader": "pinned" | "following",
                        "writer": null | "manual" | "onFsync",
                        "tokenFile": STRING,
                        "retention": N | null,
                        "selector": STRING | null,
                        "freshness": STRING | null,
                        "quotaBytes": N | null}, ...],
         "stagingAge": N,
         "timing": {"writerTtl": N, "readerTtl": N, "listLag": N,
                    "grace": N, "variantTtl": N},
         "gateway": null | {"address": STRING, "tlsCert": STRING | null,
                            "tlsKey": STRING | null, "maxPack": N,
                            "defaultSelector": STRING | null,
                            "maxScanLimit": N,
                            "accessTouchTokenFile": STRING | null},
         "ipcDir": STRING | null,
         "catalog": null | {"catalogId": HEX, "snapshotKeys": [HEX, ...],
                            "tsKeys": [HEX, ...], "compactLeaseTerm": N,
                            "compactLeaseMargin": N, "minFreshness": N | null,
                            "quorumRules": [{"labelKey": STRING, "labelValue": STRING,
                                             "authorizedEndorsers": [HEX, ...],
                                             "threshold": N}, ...],
                            "routes": [{"prefix": STRING, "cred": STRING,
                                        "bucket": STRING,
                                        "mode": "readWrite" | "createSwap"
                                              | "createOnly" | "readOnly"}, ...]},
         "compactor": null | {"holder": STRING, "snapshotKeyFile": STRING,
                              "tsKeyFile": STRING, "pollSeconds": N,
                              "timestampTtl": N, "bloomBits": N,
                              "trustedTouchWriters": [STRING, ...]},
         "gc": null | {"holder": STRING, "leaseTerm": N, "leaseMargin": N,
                       "sweepSeconds": N}}
output: {"problems": [{"problem": CODE, "about": [STRING, ...]}, ...]}
     or {"error": "unknownKey", "key": STRING}
```

The input is a `Terrane.Config` with the field names of the structure, which
are also the keys of the TOML file. The answer is `Terrane.Config.problems`
in order, each as `Problem.code`; an empty list is a valid configuration.
`domain`, `retention`, `selector`, `freshness`, `quotaBytes`, `stagingAge`,
`timing`, `caches`, `gateway`, `ipcDir`, `catalog`, `compactor`, and `gc` may
be left out and then have the structure's defaults. An unknown
key at any object level is refused with `{"error": "unknownKey", "key": ...}`.
Any other required field that is missing, or a field of the wrong JSON type,
is an error of the command, not a problem. -/

/-- Finds the first key in a JSON object that is not in `allowed`. -/
def firstUnknownKey (allowed : List String) (j : Json) : Except String (Option String) := do
  let entries := (← j.getObj?).toList
  return (entries.find? fun (k, _) => !allowed.contains k).map Prod.fst

/-- Throws when a JSON object carries any key outside `allowed`. -/
def checkKnownKeys (allowed : List String) (j : Json) : Except String Unit := do
  if let some key ← firstUnknownKey allowed j then
    throw s!"unknown key: {key}"

/-- Allowed keys at each configuration object level. -/
def configAllowedKeys : List String :=
  ["tiers", "issuers", "cache", "caches", "exposures", "stagingAge", "timing", "gateway",
    "ipcDir", "catalog", "compactor", "gc"]

def tierAllowedKeys : List String := ["kind", "location", "home"]
def cacheAllowedKeys : List String := ["directory", "limit", "grace", "tokenFile"]
def domainCacheAllowedKeys : List String :=
  ["domain", "directory", "projectId", "limit", "grace", "maxInodes", "tokenFile"]
def exposureAllowedKeys : List String :=
  ["view", "domain", "surface", "endpoint", "reader", "writer", "tokenFile", "retention",
    "selector", "freshness", "quotaBytes"]
def timingAllowedKeys : List String := ["writerTtl", "readerTtl", "listLag", "grace", "variantTtl"]
def catalogAllowedKeys : List String :=
  ["catalogId", "snapshotKeys", "tsKeys", "compactLeaseTerm", "compactLeaseMargin",
    "minFreshness", "quorumRules", "routes"]
def quorumRuleAllowedKeys : List String :=
  ["labelKey", "labelValue", "authorizedEndorsers", "threshold"]
def routeAllowedKeys : List String := ["prefix", "cred", "bucket", "mode"]
def gatewayAllowedKeys : List String :=
  ["address", "tlsCert", "tlsKey", "maxPack", "defaultSelector", "maxScanLimit",
    "accessTouchTokenFile"]
def compactorAllowedKeys : List String :=
  ["holder", "snapshotKeyFile", "tsKeyFile", "pollSeconds", "timestampTtl", "bloomBits",
    "trustedTouchWriters"]
def gcAllowedKeys : List String :=
  ["holder", "leaseTerm", "leaseMargin", "sweepSeconds"]

/-- Finds the first unknown key in a JSON object or any of its known nested
configuration tables. -/
def unknownConfigKey (j : Json) : Except String (Option String) := do
  if let some key ← firstUnknownKey configAllowedKeys j then return some key
  if let .ok tiers := j.getObjValAs? (List Json) "tiers" then
    for tier in tiers do
      if let some key ← firstUnknownKey tierAllowedKeys tier then return some key
  if let .ok cache := j.getObjVal? "cache" then
    if cache != .null then
      if let some key ← firstUnknownKey cacheAllowedKeys cache then return some key
  if let .ok caches := j.getObjValAs? (List Json) "caches" then
    for item in caches do
      if let some key ← firstUnknownKey domainCacheAllowedKeys item then return some key
  if let .ok exposures := j.getObjValAs? (List Json) "exposures" then
    for exposure in exposures do
      if let some key ← firstUnknownKey exposureAllowedKeys exposure then return some key
  if let .ok timing := j.getObjVal? "timing" then
    if timing != .null then
      if let some key ← firstUnknownKey timingAllowedKeys timing then return some key
  if let .ok gateway := j.getObjVal? "gateway" then
    if gateway != .null then
      if let some key ← firstUnknownKey gatewayAllowedKeys gateway then return some key
  if let .ok cat := j.getObjVal? "catalog" then
    if cat != .null then
      if let some key ← firstUnknownKey catalogAllowedKeys cat then return some key
      if let .ok rules := cat.getObjValAs? (List Json) "quorumRules" then
        for rule in rules do
          if let some key ← firstUnknownKey quorumRuleAllowedKeys rule then return some key
      if let .ok routes := cat.getObjValAs? (List Json) "routes" then
        for route in routes do
          if let some key ← firstUnknownKey routeAllowedKeys route then return some key
  if let .ok comp := j.getObjVal? "compactor" then
    if comp != .null then
      if let some key ← firstUnknownKey compactorAllowedKeys comp then return some key
  if let .ok gc := j.getObjVal? "gc" then
    if gc != .null then
      if let some key ← firstUnknownKey gcAllowedKeys gc then return some key
  return none

/-- Reads a disclosure domain from a JSON string (`"public"` or private name). -/
def configDomainFromJson (name : String) : Domains.Domain :=
  if name = "public" then .public else .private (Reference.Tree.utf8 name)

/-- Reads one tier. -/
def tierFromJson (j : Json) : Except String Config.Tier := do
  checkKnownKeys tierAllowedKeys j
  let kind ← match ← j.getObjValAs? String "kind" with
    | "directory" => pure Config.StoreKind.directory
    | "shared" => pure .shared
    | "bucket" => pure .bucket
    | "gateway" => pure .gateway
    | other => throw s!"unknown store kind {other}"
  return ⟨kind, (← j.getObjValAs? String "location").toList, ← j.getObjValAs? Bool "home"⟩

/-- Reads one per-domain cache. -/
def domainCacheFromJson (j : Json) : Except String Config.DomainCache := do
  checkKnownKeys domainCacheAllowedKeys j
  let maxInodes ← match j.getObjVal? "maxInodes" with
    | .ok .null | .error _ => pure 1048576
    | .ok v => v.getNat?
  let tokenFile ← match j.getObjVal? "tokenFile" with
    | .ok .null | .error _ => pure none
    | .ok v => pure (some (← v.getStr?).toList)
  return {
    domain := configDomainFromJson (← j.getObjValAs? String "domain")
    directory := (← j.getObjValAs? String "directory").toList
    projectId := ← j.getObjValAs? Nat "projectId"
    limit := ← j.getObjValAs? Nat "limit"
    grace := ← j.getObjValAs? Nat "grace"
    maxInodes
    tokenFile
  }

/-- Reads the optional gateway listener block. -/
def gatewayFromJson (j : Json) : Except String Config.GatewayListen := do
  checkKnownKeys gatewayAllowedKeys j
  let optPath (field : String) : Except String (Option Cli.Text) :=
    match j.getObjVal? field with
    | .ok .null | .error _ => pure none
    | .ok v => return some (← v.getStr?).toList
  let maxPack ← match j.getObjVal? "maxPack" with
    | .error _ => pure 134217728
    | .ok v => v.getNat?
  let maxScanLimit ← match j.getObjVal? "maxScanLimit" with
    | .ok .null | .error _ => pure 1000
    | .ok v => v.getNat?
  return {
    address := (← j.getObjValAs? String "address").toList
    tlsCert := ← optPath "tlsCert"
    tlsKey := ← optPath "tlsKey"
    maxPack
    defaultSelector := ← optPath "defaultSelector"
    maxScanLimit
    accessTouchTokenFile := ← optPath "accessTouchTokenFile"
  }

/-- Reads the optional `[compactor]` daemon block. -/
def compactorFromJson (j : Json) : Except String Config.CompactorConfig := do
  checkKnownKeys compactorAllowedKeys j
  let pollSeconds ← match j.getObjVal? "pollSeconds" with
    | .ok .null | .error _ => pure 60
    | .ok v => v.getNat?
  let timestampTtl ← match j.getObjVal? "timestampTtl" with
    | .ok .null | .error _ => pure 300
    | .ok v => v.getNat?
  let bloomBits ← match j.getObjVal? "bloomBits" with
    | .ok .null | .error _ => pure 65536
    | .ok v => v.getNat?
  let trustedTouchWriters ← match j.getObjVal? "trustedTouchWriters" with
    | .ok .null | .error _ => pure []
    | .ok arr =>
      (← arr.getArr?).toList.mapM fun v => do pure (Reference.Tree.utf8 (← v.getStr?))
  return {
    holder := (← j.getObjValAs? String "holder").toList
    snapshotKeyFile := (← j.getObjValAs? String "snapshotKeyFile").toList
    tsKeyFile := (← j.getObjValAs? String "tsKeyFile").toList
    pollSeconds
    timestampTtl
    bloomBits
    trustedTouchWriters
  }

/-- Reads the optional `[gc]` daemon block. -/
def gcFromJson (j : Json) : Except String Config.GcConfig := do
  checkKnownKeys gcAllowedKeys j
  let leaseTerm ← match j.getObjVal? "leaseTerm" with
    | .ok .null | .error _ => pure 300
    | .ok v => v.getNat?
  let leaseMargin ← match j.getObjVal? "leaseMargin" with
    | .ok .null | .error _ => pure 30
    | .ok v => v.getNat?
  let sweepSeconds ← match j.getObjVal? "sweepSeconds" with
    | .ok .null | .error _ => pure 600
    | .ok v => v.getNat?
  return {
    holder := (← j.getObjValAs? String "holder").toList
    leaseTerm
    leaseMargin
    sweepSeconds
  }

/-- Reads one exposure. -/
def exposureFromJson (j : Json) : Except String Config.Exposure := do
  checkKnownKeys exposureAllowedKeys j
  let surface ← match ← j.getObjValAs? String "surface" with
    | "mount" => pure Config.SurfaceKind.mount
    | "image" => pure .image
    | "nix" => pure .nix
    | "reapi" => pure .reapi
    | "oci" => pure .oci
    | "actions" => pure .actions
    | other => throw s!"unknown surface {other}"
  let reader ← match ← j.getObjValAs? String "reader" with
    | "pinned" => pure Surface.ReaderMode.pinned
    | "following" => pure .following
    | other => throw s!"unknown reader mode {other}"
  let writer ← match ← j.getObjVal? "writer" with
    | .null => pure none
    | .str "manual" => pure (some Surface.WriterMode.manual)
    | .str "onFsync" => pure (some .onFsync)
    | other => throw s!"unknown writer mode {other}"
  let domain ← match j.getObjVal? "domain" with
    | .ok .null | .error _ => pure Domains.Domain.public
    | .ok v => pure (configDomainFromJson (← v.getStr?))
  let optText (field : String) : Except String (Option Cli.Text) :=
    match j.getObjVal? field with
    | .ok .null | .error _ => pure none
    | .ok v => return some (← v.getStr?).toList
  return {
    view := (← j.getObjValAs? String "view").toList
    surface
    endpoint := (← j.getObjValAs? String "endpoint").toList
    reader
    writer
    tokenFile := (← j.getObjValAs? String "tokenFile").toList
    retention := ← match j.getObjVal? "retention" with
      | .ok .null | .error _ => pure none
      | .ok age => some <$> age.getNat?
    domain
    selector := ← optText "selector"
    freshness := ← optText "freshness"
    quotaBytes := ← match j.getObjVal? "quotaBytes" with
      | .ok .null | .error _ => pure none
      | .ok q => some <$> q.getNat?
  }

/-- Decodes a lowercase hexadecimal byte string. -/
def hexBytesFromJson (digits : String) : Except String Bytes :=
  match Ident.hexDecode (Reference.Tree.utf8 digits) with
  | some bytes => pure bytes
  | none => throw s!"not lowercase hexadecimal: {digits}"

/-- Reads one endorsement quorum rule from `[catalog].quorumRules`. -/
def quorumRuleFromJson (j : Json) : Except String Config.QuorumRuleConfig := do
  checkKnownKeys quorumRuleAllowedKeys j
  let authorizedEndorsers ←
    (← j.getObjValAs? (List String) "authorizedEndorsers").mapM hexBytesFromJson
  return {
    labelKey := Reference.Tree.utf8 (← j.getObjValAs? String "labelKey")
    labelValue := Reference.Tree.utf8 (← j.getObjValAs? String "labelValue")
    authorizedEndorsers
    threshold := ← j.getObjValAs? Nat "threshold"
  }

/-- Reads one prefix-scoped object-store route from `[catalog].routes`. -/
def routeFromJson (j : Json) : Except String (Store.Route Cli.Text Cli.Text) := do
  checkKnownKeys routeAllowedKeys j
  let mode ← match ← j.getObjValAs? String "mode" with
    | "readWrite" => pure Store.Mode.readWrite
    | "createSwap" => pure .createSwap
    | "createOnly" => pure .createOnly
    | "readOnly" => pure .readOnly
    | other => throw s!"unknown route mode {other}"
  return {
    prefix_ := Reference.Tree.utf8 (← j.getObjValAs? String "prefix")
    cred := (← j.getObjValAs? String "cred").toList
    bucket := (← j.getObjValAs? String "bucket").toList
    mode
  }

/-- Reads the optional `[catalog]` block. -/
def catalogFromJson (j : Json) : Except String Config.CatalogConfig := do
  checkKnownKeys catalogAllowedKeys j
  let catalogId ← hexBytesFromJson (← j.getObjValAs? String "catalogId")
  let snapshotKeys ← (← j.getObjValAs? (List String) "snapshotKeys").mapM hexBytesFromJson
  let tsKeys ← (← j.getObjValAs? (List String) "tsKeys").mapM hexBytesFromJson
  let compactLeaseTerm ← j.getObjValAs? Nat "compactLeaseTerm"
  let compactLeaseMargin ← j.getObjValAs? Nat "compactLeaseMargin"
  let minFreshness ← match j.getObjVal? "minFreshness" with
    | .error _ | .ok .null => pure none
    | .ok v => some <$> v.getNat?
  let quorumRules ← match j.getObjVal? "quorumRules" with
    | .error _ | .ok .null => pure []
    | .ok arr => (← arr.getArr?).toList.mapM quorumRuleFromJson
  let routes ← match j.getObjVal? "routes" with
    | .error _ | .ok .null => pure []
    | .ok arr => (← arr.getArr?).toList.mapM routeFromJson
  return {
    catalogId
    snapshotKeys
    tsKeys
    compactLeaseTerm
    compactLeaseMargin
    minFreshness
    quorumRules
    routes
  }

/-- Reads a configuration, rejecting any unknown key at any object level. -/
def configFromJson (j : Json) : Except String Terrane.Config := do
  checkKnownKeys configAllowedKeys j
  let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM tierFromJson
  let issuers ← (← j.getObjValAs? (List String) "issuers").mapM hexBytesFromJson
  let cache ← match ← j.getObjVal? "cache" with
    | .null => pure none
    | cache => do
      checkKnownKeys cacheAllowedKeys cache
      let tokenFile ← match cache.getObjVal? "tokenFile" with
        | .ok .null | .error _ => pure none
        | .ok v => pure (some (← v.getStr?).toList)
      pure (some {
        directory := (← cache.getObjValAs? String "directory").toList
        limit := ← cache.getObjValAs? Nat "limit"
        grace := ← cache.getObjValAs? Nat "grace"
        tokenFile
      })
  let caches ← match j.getObjVal? "caches" with
    | .error _ | .ok .null => pure []
    | .ok arr => (← arr.getArr?).toList.mapM domainCacheFromJson
  let exposures ← (← j.getObjValAs? (List Json) "exposures").mapM exposureFromJson
  let timing ← match j.getObjVal? "timing" with
    | .error _ | .ok .null => pure Collect.Catalog.CatalogTiming.standard
    | .ok timing => do
      checkKnownKeys timingAllowedKeys timing
      let variantTtl ← match timing.getObjVal? "variantTtl" with
        | .error _ | .ok .null => pure Collect.Catalog.CatalogTiming.standard.variantTtl
        | .ok v => v.getNat?
      pure {
        writerTtl := ← timing.getObjValAs? Nat "writerTtl"
        readerTtl := ← timing.getObjValAs? Nat "readerTtl"
        listLag := ← timing.getObjValAs? Nat "listLag"
        grace := ← timing.getObjValAs? Nat "grace"
        variantTtl
      }
  let gateway ← match j.getObjVal? "gateway" with
    | .error _ | .ok .null => pure none
    | .ok gw => some <$> gatewayFromJson gw
  let ipcDir ← match j.getObjVal? "ipcDir" with
    | .error _ | .ok .null => pure none
    | .ok dir => pure (some (← dir.getStr?).toList)
  let catalog ← match j.getObjVal? "catalog" with
    | .error _ | .ok .null => pure none
    | .ok cat => some <$> catalogFromJson cat
  let compactor ← match j.getObjVal? "compactor" with
    | .error _ | .ok .null => pure none
    | .ok comp => some <$> compactorFromJson comp
  let gc ← match j.getObjVal? "gc" with
    | .error _ | .ok .null => pure none
    | .ok g => some <$> gcFromJson g
  let base : Terrane.Config :=
    { tiers, issuers, cache, exposures, timing, caches, gateway, ipcDir, catalog, compactor, gc }
  match j.getObjVal? "stagingAge" with
  | .error _ | .ok .null => return base
  | .ok age => return { base with stagingAge := ← age.getNat? }

/-- The `config` command. -/
def config (j : Json) : Except String Json := do
  if let some key ← unknownConfigKey j then
    return Json.mkObj [("error", "unknownKey"), ("key", key)]
  let config ← configFromJson j
  return Json.mkObj [("problems", Json.arr ((Config.problems config).map fun problem =>
    Json.mkObj [("problem", textToJson problem.code.1),
      ("about", Json.arr (problem.code.2.map textToJson).toArray)]).toArray)]

/-! ## `procedure`

```text
input:  {"command": COMMAND,
         "refs": [{"name": REF, "head": O}, ...],
         "present": [O, ...],
         "remoteRefs": [{"name": REF, "head": O}, ...],
         "remotePresent": [O, ...],
         "graph": [{"object": O, "refs": [O, ...], "data": BOOL}, ...]}
output: {"effects": [EFFECT, ...]}
     or {"refused": "wrongSpace" | "notFound" | "exists" | "tagFixed"
                  | "diverged", "status": N}

COMMAND: {"op": "init"}
       | {"op": "commit", "ref": REF, "new": O, "objects": [O, ...]}
       | {"op": "fork", "new": REF, "source": REF}
       | {"op": "merge", "ref": REF, "theirs": O, "merged": O,
          "objects": [O, ...]}
       | {"op": "fold", "source": REF, "target": REF, "merged": O,
          "objects": [O, ...]}
       | {"op": "tag", "name": REF, "commit": O}
       | {"op": "delete", "ref": REF}
       | {"op": "push", "ref": REF} | {"op": "pull", "ref": REF}
EFFECT:  {"do": "probe" | "createStore", "site": SITE}
       | {"do": "prepare", "objects": [O, ...]}
       | {"do": "readRef", "site": SITE, "ref": REF}
       | {"do": "fetch" | "has", "site": SITE, "objects": [O, ...]}
       | {"do": "sign", "commit": O}
       | {"do": "putDeltaPack" | "putDeltaIndex", "site": SITE, "members": [O, ...]}
       | {"do": "appendWal", "site": SITE, "ref": REF, "expect": O | null,
          "new": O | null, "descends": BOOL}
SITE:    "home" | "remote"
```

`O` is any string naming an object; `REF` is a ref name's text. `refs` and
`present` describe the home store, `remoteRefs` and `remotePresent` the
other store of a push or pull; all four and `graph` may be omitted when
empty. `graph` lists each object's direct references and whether it is a
chunk. The world is `Terrane.Procedure.World.ofGraph` and the answer is
`Terrane.Procedure.procedure`; `status` is the exit status of
`Refusal.failure`.

```text
input:  {"command": {"op": "cycle", "epoch": N, "first": [O, ...],
                     "candidates": [P, ...], "second": [O, ...],
                     "doomed": [P, ...]}}
output: {"steps": [{"do": "mark", "epoch": N, "live": [O, ...]}
                 | {"do": "tombstone" | "delete" | "restore", "epoch": N,
                    "pack": P}
                 | {"do": "wait", "seconds": N}, ...]}
```

The collector's cycle, `Terrane.Procedure.cycle`, with the constants of
`Collect.Catalog.CatalogTiming.standard`. `P` is any string naming a pack.

```text
input:  {"command": {"op": "restore", "uuid": HEX, "tag": N,
                     "tombstones": [{"domain": STRING, "pack": D,
                                     "nonce": HEX}, ...]}}
output: {"requests": [{"request": "swap", "key": NAME, "tag": N,
                       "value": HEX}
                    | {"request": "delete", "key": NAME}, ...]}
```

The requests of `terrane restore`, `Terrane.Procedure.restore`: `uuid` is
the fresh store UUID, `tag` the entity tag of `STORE` as read, and
`tombstones` every tombstone listed (with its 16-byte upload `nonce`). A
domain is `public` or a private domain's name. Each key is written by
`Format.Keys.render`. -/

/-- An optional object as JSON. -/
def optionToJson : Option String → Json
  | some object => Json.str object
  | none => Json.null

/-- A site as JSON. -/
def siteToJson : Procedure.Site → Json
  | .home => "home"
  | .remote => "remote"

/-- A `WalOp` as JSON. -/
def walOpToJson : Procedure.WalOp String → Json
  | .advance commitId parents =>
    Json.mkObj [("advance", commitId), ("parents", toJson parents)]
  | .delete supersedes =>
    Json.mkObj [("delete", toJson supersedes)]

/-- An effect as JSON. -/
def effectToJson : Procedure.Effect String → Json
  | .probe site => Json.mkObj [("do", "probe"), ("site", siteToJson site)]
  | .createStore site => Json.mkObj [("do", "createStore"), ("site", siteToJson site)]
  | .prepare objects => Json.mkObj [("do", "prepare"), ("objects", toJson objects)]
  | .readRef site ref =>
    Json.mkObj [("do", "readRef"), ("site", siteToJson site), ("ref", refToJson ref)]
  | .fetch site objects =>
    Json.mkObj [("do", "fetch"), ("site", siteToJson site), ("objects", toJson objects)]
  | .sign commit => Json.mkObj [("do", "sign"), ("commit", commit)]
  | .has site objects =>
    Json.mkObj [("do", "has"), ("site", siteToJson site), ("objects", toJson objects)]
  | .putDeltaPack site members =>
    Json.mkObj [("do", "putDeltaPack"), ("site", siteToJson site), ("members", toJson members)]
  | .putDeltaIndex site members =>
    Json.mkObj [("do", "putDeltaIndex"), ("site", siteToJson site), ("members", toJson members)]
  | .appendWal site ref op =>
    Json.mkObj [("do", "appendWal"), ("site", siteToJson site), ("ref", refToJson ref),
      ("op", walOpToJson op)]
  | .appendCatalogWal site ns key target =>
    Json.mkObj [("do", "appendCatalogWal"), ("site", siteToJson site),
      ("ns", nameToJson ns), ("key", nameToJson key), ("target", target)]
  | .putEndorsement site target labelKey labelValue =>
    Json.mkObj [("do", "putEndorsement"), ("site", siteToJson site), ("target", target),
      ("labelKey", nameToJson labelKey), ("labelValue", nameToJson labelValue)]
  | .putRecall site target global =>
    Json.mkObj [("do", "putRecall"), ("site", siteToJson site), ("target", target),
      ("global", global)]
  | .putShard site members =>
    Json.mkObj [("do", "putShard"), ("site", siteToJson site), ("members", toJson members)]
  | .putManifest site manifestSeq =>
    Json.mkObj [("do", "putManifest"), ("site", siteToJson site), ("manifestSeq", manifestSeq)]
  | .putSnapshot site epoch seq =>
    Json.mkObj [("do", "putSnapshot"), ("site", siteToJson site), ("epoch", epoch), ("seq", seq)]
  | .putTimestamp site seq =>
    Json.mkObj [("do", "putTimestamp"), ("site", siteToJson site), ("seq", seq)]

/-- Reads a field that may be omitted when empty. -/
def listField (j : Json) (field : String) : Except String (List Json) :=
  match j.getObjVal? field with
  | .ok value => do return (← value.getArr?).toList
  | .error _ => pure []

/-- Reads the active heads of a store's refs (supporting both `"head": O` and
multi-head `"heads": [O, ...]`). -/
def headsFromJson (j : Json) (field : String) : Except String (Refs.Name → List String) := do
  let heads ← (← listField j field).mapM fun item => do
    let name ← refFromJson (← item.getObjVal? "name")
    let hs ← match item.getObjVal? "heads" with
      | .ok v => v.getArr? >>= fun a => a.toList.mapM (·.getStr?)
      | .error _ => do pure [← item.getObjValAs? String "head"]
    return (name, hs)
  return fun name => (heads.lookup name).getD []

/-- Reads a mutating command. -/
def commandFromJson (j : Json) : Except String (Procedure.Command String) := do
  let ref (field : String) : Except String Refs.Name := do refFromJson (← j.getObjVal? field)
  let object (field : String) : Except String String := j.getObjValAs? String field
  let objects : Except String (List String) := j.getObjValAs? (List String) "objects"
  match ← j.getObjValAs? String "op" with
  | "init" => return .init
  | "commit" => return .commit (← ref "ref") (← object "new") (← objects)
  | "fork" => return .fork (← ref "new") (← ref "source")
  | "merge" => return .merge (← ref "ref") (← object "theirs") (← object "merged") (← objects)
  | "fold" => return .fold (← ref "source") (← ref "target") (← object "merged") (← objects)
  | "tag" => return .tag (← ref "name") (← object "commit")
  | "delete" => return .delete (← ref "ref")
  | "push" => return .push (← ref "ref")
  | "pull" => return .pull (← ref "ref")
  | "promote" =>
    return .promote (Reference.Tree.utf8 (← j.getObjValAs? String "ns"))
      (Reference.Tree.utf8 (← j.getObjValAs? String "key")) (← object "target")
  | "endorse" =>
    return .endorse (← object "target")
      (Reference.Tree.utf8 (← j.getObjValAs? String "labelKey"))
      (Reference.Tree.utf8 (← j.getObjValAs? String "labelValue"))
  | "recall" =>
    let global := (j.getObjValAs? Bool "global").toOption.getD false
    return .recall (← object "target") global
  | "compact" =>
    let epoch := (j.getObjValAs? Nat "epoch").toOption.getD 1
    return .compact (← j.getObjValAs? (List (List String)) "shards")
      epoch (← j.getObjValAs? Nat "manifestSeq")
  | other => throw s!"unknown command {other}"

/-- A refusal's name. -/
def refusalName : Procedure.Refusal → String
  | .wrongSpace => "wrongSpace"
  | .notFound => "notFound"
  | .exists => "exists"
  | .tagFixed => "tagFixed"
  | .diverged => "diverged"

/-- A collector step as JSON, or nothing for a step the cycle never has. -/
def stepToJson : Collect.Catalog.CatalogEvent String String → Option Json
  | .mark epoch mk => some (Json.mkObj [("do", "mark"), ("epoch", epoch), ("live", toJson mk.live)])
  | .tombstonePack epoch pack =>
    some (Json.mkObj [("do", "tombstone"), ("epoch", epoch), ("pack", pack)])
  | .deletePack epoch pack => some (Json.mkObj [("do", "delete"), ("epoch", epoch), ("pack", pack)])
  | .restorePack epoch pack => some (Json.mkObj [("do", "restore"), ("epoch", epoch), ("pack", pack)])
  | .tick elapsed => some (Json.mkObj [("do", "wait"), ("seconds", elapsed)])
  | _ => none

/-- The `procedure` command. -/
def procedure (j : Json) : Except String Json := do
  let command ← j.getObjVal? "command"
  if (← command.getObjValAs? String "op") = "cycle" then
    let doomed ← command.getObjValAs? (List String) "doomed"
    let firstMark : Collect.Catalog.CatalogMark String String :=
      { taken := 0, live := ← command.getObjValAs? (List String) "first",
        liveDeltaPacks := [], liveEpochs := [] }
    let secondMark : Collect.Catalog.CatalogMark String String :=
      { taken := Collect.Catalog.CatalogTiming.standard.grace,
        live := ← command.getObjValAs? (List String) "second",
        liveDeltaPacks := [], liveEpochs := [] }
    let steps := Procedure.cycle Collect.Catalog.CatalogTiming.standard
      (← command.getObjValAs? Nat "epoch") firstMark
      (← command.getObjValAs? (List String) "candidates")
      secondMark (fun pack => doomed.contains pack)
    return Json.mkObj [("steps", Json.arr (steps.filterMap stepToJson).toArray)]
  if (← command.getObjValAs? String "op") = "restore" then
    let digits ← command.getObjValAs? String "uuid"
    let uuid ← match Ident.hexDecode (Reference.Tree.utf8 digits) with
      | some bytes => pure bytes
      | none => throw "uuid is not lowercase hexadecimal"
    let tombstones ← (← command.getObjValAs? (List Json) "tombstones").mapM fun item => do
      let name ← item.getObjValAs? String "domain"
      let nonceDigits ← item.getObjValAs? String "nonce"
      let nonce ← match Ident.hexDecode (Reference.Tree.utf8 nonceDigits) with
        | some bytes => pure bytes
        | none => throw s!"nonce is not lowercase hexadecimal: {nonceDigits}"
      match Cli.domain? name.toList with
      | some domain =>
        pure (domain, ← Reference.Tree.digestFromJson (← item.getObjVal? "pack"), nonce)
      | none => throw s!"not a domain: {name}"
    let catalogId? ← match command.getObjVal? "catalogId" with
      | .error _ | .ok .null => pure none
      | .ok val =>
        let hex ← val.getStr?
        match Ident.hexDecode (Reference.Tree.utf8 hex) with
        | some bytes => pure (some bytes)
        | none => throw "catalogId is not lowercase hexadecimal"
    let requests := Procedure.restore ⟨uuid, catalogId?⟩ (← command.getObjValAs? Nat "tag") tombstones
    return Json.mkObj [("requests", Json.arr (requests.filterMap fun
      | .swap key tag value =>
        some (Json.mkObj [("request", "swap"), ("key", nameToJson (Format.Keys.render key)),
          ("tag", tag), ("value", Reference.Tree.hex value)])
      | .delete key =>
        some (Json.mkObj [("request", "delete"), ("key", nameToJson (Format.Keys.render key))])
      | _ => none).toArray)]
  let transport ← match j.getObjVal? "transport" with
    | .error _ | .ok .null => pure Procedure.Transport.direct
    | .ok (.str "direct") => pure .direct
    | .ok (.str "gateway") => pure .gateway
    | .ok other => throw s!"unknown transport {other}"
  let graph ← (← listField j "graph").mapM fun item => do
    return (← item.getObjValAs? String "object",
      ← item.getObjValAs? (List String) "refs", ← item.getObjValAs? Bool "data")
  let present ← (← listField j "present").mapM (·.getStr?)
  let remotePresent ← (← listField j "remotePresent").mapM (·.getStr?)
  let world := Procedure.World.ofGraph
    ⟨fun object => ((graph.lookup object).map (·.1)).getD []⟩ (graph.length + 2)
    (← headsFromJson j "refs") (← headsFromJson j "remoteRefs")
    (fun object => present.contains object) (fun object => remotePresent.contains object)
    (fun object => ((graph.lookup object).map (·.2)).getD false)
  match Procedure.procedure world (← commandFromJson command) with
  | .ok effects =>
    let adapted := Procedure.forTransport transport effects
    return Json.mkObj [("effects", Json.arr (adapted.map effectToJson).toArray)]
  | .error refusal =>
    return Json.mkObj [("refused", refusalName refusal), ("status", refusal.failure.status)]

/-! ## `checkout`

```text
input:  {"tree": NODE, "target": "absent" | "empty" | "occupied"}
output: {"ops": [{"op": "mkdir", "path": PATH}
               | {"op": "write", "path": PATH, "mode": MODE, "size": N,
                  "content": {"inline": D} | {"chunked": D}}
               | {"op": "symlink", "path": PATH, "target": NAME}, ...]}
     or {"refused": "targetNotEmpty" | "notDirectory"}
     or {"error": "notCanonical", "input": "tree"}

input:  {"found": FOUND}
output: {"tree": NODE} or {"refused": PATH}

FOUND: {"type": "file", "mode": MODE, "size": N,
        "content": {"inline": D} | {"chunked": D}}
     | {"type": "symlink", "target": NAME}
     | {"type": "dir", "entries": [{"name": NAME, "node": FOUND}, ...]}
     | {"type": "other"}
MODE:  a string of octal digits, such as "0644"
```

The first form is `Terrane.Checkout.checkout`: the operations in order,
paths relative to the target directory. The second is
`Terrane.Checkout.ingestRoot` of a directory as `lstat` shows it: the tree, or
the path of the first entry that cannot be stored (and `[]` if the root is
not a directory). -/

/-- A mode as a string of four octal digits. -/
def modeToJson (mode : Nat) : Json :=
  let digits := (Nat.toDigits 8 mode)
  Json.str (String.ofList (List.replicate (4 - digits.length) '0' ++ digits))

/-- Reads a mode from a string of octal digits. -/
def modeFromJson (j : Json) : Except String Nat := do
  let text ← j.getStr?
  if text.isEmpty || !text.toList.all (fun c => '0' ≤ c && c ≤ '7') then
    throw s!"not an octal mode: {text}"
  return text.toList.foldl (fun acc c => acc * 8 + (c.toNat - '0'.toNat)) 0

/-- An operation as JSON. -/
def opToJson : Checkout.Op → Json
  | .mkdir path => Json.mkObj [("op", "mkdir"), ("path", pathToJson path)]
  | .write path mode size content =>
    Json.mkObj [("op", "write"), ("path", pathToJson path), ("mode", modeToJson mode),
      ("size", size), ("content", contentToJson content)]
  | .symlink path target =>
    Json.mkObj [("op", "symlink"), ("path", pathToJson path), ("target", nameToJson target)]

/-- Reads a directory node as `lstat` shows it. -/
partial def foundFromJson (j : Json) : Except String Checkout.Found := do
  match ← j.getObjValAs? String "type" with
  | "file" =>
    return .file (← modeFromJson (← j.getObjVal? "mode")) (← j.getObjValAs? Nat "size")
      (← contentFromJson (← j.getObjVal? "content"))
  | "symlink" => return .symlink (← nameFromJson (← j.getObjVal? "target"))
  | "dir" =>
    let entries ← (← j.getObjValAs? (Array Json) "entries").toList.mapM fun entry => do
      return (← nameFromJson (← entry.getObjVal? "name"),
        ← foundFromJson (← entry.getObjVal? "node"))
    return .dir entries
  | "other" => return .other
  | other => throw s!"unknown node type {other}"

/-- The `checkout` command. -/
def checkout (j : Json) : Except String Json := do
  if let .ok found := j.getObjVal? "found" then
    match Checkout.ingestRoot (← foundFromJson found) with
    | .ok tree => return Json.mkObj [("tree", nodeToJson tree)]
    | .error path => return Json.mkObj [("refused", pathToJson path)]
  let tree ← nodeFromJson (← j.getObjVal? "tree")
  if !Tree.canonical tree then return notCanonical "tree"
  let target ← match ← j.getObjValAs? String "target" with
    | "absent" => pure Checkout.Target.absent
    | "empty" => pure .empty
    | "occupied" => pure .occupied
    | other => throw s!"unknown target {other}"
  match Checkout.checkout target tree with
  | .ok ops => return Json.mkObj [("ops", Json.arr (ops.map opToJson).toArray)]
  | .error .targetNotEmpty => return Json.mkObj [("refused", "targetNotEmpty")]
  | .error .notDirectory => return Json.mkObj [("refused", "notDirectory")]

/-! ## `programs`

```text
input:  {}
output: {"shared": [MODULE, ...],
         "modules": [MODULE, ...],
         "commands": [COMMAND, ...],
         "programs": [{"name": STRING, "role": STRING,
                       "user": STRING | "caller" | "worker",
                       "modules": [MODULE, ...], "vectors": [COMMAND, ...],
                       "denied": [CAPABILITY, ...]}, ...]}
```

The table of `Terrane.Programs`. `shared` are the modules every program
builds on. `modules` is `allModules` sorted: it must equal the module names
of the files under `Terrane/`. `commands` is `allCommands` sorted: it must
equal the directory names under `vectors/`. A program's `user` is its own
system user, or `caller` for the user who started it, or `worker` for none.
`denied` is what it must never hold. -/

/-- A capability's name. -/
def capabilityName : Programs.Capability → String
  | .network => "network"
  | .token => "token"
  | .clientKey => "clientKey"
  | .issuerKey => "issuerKey"
  | .snapshotKey => "snapshotKey"
  | .timestampKey => "timestampKey"
  | .storeWrite => "storeWrite"
  | .walWrite => "walWrite"
  | .storeDelete => "storeDelete"
  | .cacheWrite => "cacheWrite"
  | .sealedWrite => "sealedWrite"

/-- Names in ascending order. -/
def sorted (names : List String) : List String :=
  (names.toArray.qsort (· < ·)).toList

/-- The `programs` command. -/
def programs (_ : Json) : Except String Json :=
  return Json.mkObj
    [("shared", toJson Programs.shared),
     ("modules", toJson (sorted Programs.allModules)),
     ("commands", toJson (sorted Programs.allCommands)),
     ("programs", Json.arr (Programs.programs.map fun program =>
        Json.mkObj
          [("name", program.name), ("role", program.role),
           ("user", match program.identity with
             | .caller => "caller"
             | .system user => user
             | .worker => "worker"),
           ("modules", toJson program.modules), ("vectors", toJson program.vectors),
           ("denied", toJson (program.denied.map capabilityName))]).toArray)]

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("cli", cli), ("config", config), ("procedure", procedure), ("checkout", checkout),
   ("programs", programs)]

end Reference.Cli
