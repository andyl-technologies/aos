import Lean.Data.Json
import Terrane.History
import Terrane.Refs
import Terrane.Jobs

/-!
# Reference commands: History

`mergebase` and `blame` answer from `Terrane.History`, `refs` from
`Terrane.Refs`, and `shards` from `Terrane.Jobs`. This file only translates
JSON; it decides nothing itself.

A digest `D` is the text `blake3:` followed by 64 lowercase hex digits. A ref
name `N` is its text form, for example `heads/main`. A commit graph lists its
commits parents first, the order in which a store accepts them.
-/

open Lean Terrane

namespace Reference.History

/-! ## Shared translation -/

def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

def hexBytes : List Char → Option Bytes
  | [] => some []
  | high :: low :: rest => do
    let h ← hexDigit high
    let l ← hexDigit low
    let tail ← hexBytes rest
    pure (UInt8.ofNat (h * 16 + l) :: tail)
  | [_] => none

def digestPrefix : List Char := "blake3:".toList

def parseDigest (text : String) : Except String Digest :=
  let chars := text.toList
  match hexBytes (chars.drop digestPrefix.length) with
  | some bytes =>
    if chars.take digestPrefix.length = digestPrefix ∧ bytes.length = 32 then pure ⟨bytes⟩
    else throw s!"not a digest: {text}"
  | none => throw s!"not a digest: {text}"

def hexChar (n : Nat) : Char := "0123456789abcdef".toList.getD n '0'

def digestJson (digest : Digest) : Json :=
  Json.str (String.ofList (digestPrefix ++
    digest.bytes.flatMap fun b => [hexChar (b.toNat / 16), hexChar (b.toNat % 16)]))

def digestsJson (digests : List Digest) : Json :=
  Json.arr (digests.map digestJson).toArray

def digestField (j : Json) (key : String) : Except String Digest := do
  parseDigest (← j.getObjValAs? String key)

def bytes (text : String) : Bytes := text.toUTF8.toList

def bytesJson (b : Bytes) : Except String Json :=
  match String.fromUTF8? ⟨b.toArray⟩ with
  | some s => .ok (Json.str s)
  | none => .error "invalid UTF-8 bytes"

/-- The commits of a graph, in the order given. `tree` reads a commit's tree
from its JSON object. Fields the commands do not use are left empty. -/
def parseCommits {τ : Type} (j : Json) (tree : Json → Except String τ) :
    Except String (List (Digest × History.Commit τ)) := do
  let items ← j.getObjValAs? (List Json) "commits"
  items.mapM fun item => do
    let id ← digestField item "id"
    let parents ← (← item.getObjValAs? (List String) "parents").mapM parseDigest
    let tree ← tree item
    pure (id, { tree, parents, author := "", time := 0, message := "", token := ⟨[]⟩,
                signer := [], signature := [] })

def refusedCommit (id : Digest) : Json :=
  Json.mkObj [("error", "commit"), ("id", digestJson id)]

/-! ## `mergebase`

```text
input:  {"commits": [{"id": D, "parents": [D, ...]}, ...], "ours": D, "theirs": D}
output: {"result": "base", "base": D, "fastForward": B}
     or {"result": "none", "fastForward": false}
     or {"result": "ambiguous", "bases": [D, ...], "fastForward": false}
     or {"error": "commit", "id": D}
```

`ours` is the target's head and `theirs` the fork's. `fastForward` says that
`ours` is `theirs` or an ancestor of it. The error names the first commit
that repeats an id or names a parent not listed before it. -/

def mergebase (j : Json) : Except String Json := do
  let commits ← parseCommits j fun _ => pure ()
  let ours ← digestField j "ours"
  let theirs ← digestField j "theirs"
  match History.build .empty commits with
  | .error id => pure (refusedCommit id)
  | .ok h =>
    unless (h.store ours).isSome && (h.store theirs).isSome do
      throw "ours and theirs must be commits of the graph"
    let forward := ("fastForward", toJson (History.fastForward h ours theirs))
    match History.mergeBase? h ours theirs, History.mergeBases h ours theirs with
    | some base, _ => pure (Json.mkObj [("result", "base"), ("base", digestJson base), forward])
    | none, [] => pure (Json.mkObj [("result", "none"), forward])
    | none, bases =>
      pure (Json.mkObj [("result", "ambiguous"), ("bases", digestsJson bases), forward])

/-! ## `blame`

```text
input:  {"commits": [{"id": D, "parents": [D, ...],
                      "tree": [{"path": "a/b", "value": S}, ...]}, ...],
         "head": D, "path": "a/b"}
output: {"introduced": D, "carriedBy": [D, ...]}
     or {"absent": true}
     or {"error": "commit", "id": D}
```

A tree is given as the value at each path it holds; a path is its components
joined by `/`. `carriedBy` lists the carrying merges newest first. `absent`
means the head has nothing at the path. -/

def parsePath (text : String) : Path := SlashPath.split (bytes text)

def parseTree (item : Json) : Except String (List (Path × String)) := do
  let entries ← item.getObjValAs? (List Json) "tree"
  entries.mapM fun entry => do
    pure (parsePath (← entry.getObjValAs? String "path"), ← entry.getObjValAs? String "value")

def blame (j : Json) : Except String Json := do
  let commits ← parseCommits j parseTree
  let head ← digestField j "head"
  let path := parsePath (← j.getObjValAs? String "path")
  match History.build .empty commits with
  | .error id => pure (refusedCommit id)
  | .ok h =>
    match Terrane.History.blame h (fun tree path => tree.lookup path) head path with
    | none => pure (Json.mkObj [("absent", true)])
    | some found =>
      pure (Json.mkObj [("introduced", digestJson found.introduced),
        ("carriedBy", digestsJson found.carriedBy)])

/-! ## `refs`: CRDT `ns = "refs"` resolution and `RefOp` codec

```text
Mode 1 (CRDT head resolution):
input:  {"name": S,
         "ops": [{"kind": "advance", "target": D, "supersedes": [D, ...],
                  "attestedAt": N, "variantId": D}
               | {"kind": "delete", "supersedes": [D, ...],
                  "attestedAt": N, "variantId": D}, ...]}
output: {"valid": BOOL, "space": "heads" | "tags" | "jobs" | null,
         "key": S | null, "activeHeads": [D, ...],
         "resolved": D | null, "ambiguous": BOOL}

Mode 2 (RefOp CBOR roundtrip):
input:  {"encodeOp": OP} | {"decodeOp": HEX}
output: {"hex": HEX | null} | {"op": OP | null}
```
-/

def parseRefOp (j : Json) : Except String Refs.RefOp := do
  let supersedes ← match j.getObjValAs? (List String) "supersedes" with
    | .ok xs => xs.mapM parseDigest
    | .error _ => pure []
  match ← j.getObjValAs? String "kind" with
  | "advance" =>
    let target ← digestField j "target"
    pure (.advance target supersedes)
  | "delete" => pure (.delete supersedes)
  | other => throw s!"unknown RefOp kind: {other}"

def refOpJson : Refs.RefOp → Json
  | .advance target sup =>
    Json.mkObj [("kind", "advance"), ("target", digestJson target),
      ("supersedes", digestsJson sup)]
  | .delete sup =>
    Json.mkObj [("kind", "delete"), ("supersedes", digestsJson sup)]

def spaceName : Refs.Space → String
  | .heads => "heads"
  | .tags => "tags"
  | .jobs => "jobs"

def hexOfBytes (bs : Bytes) : String :=
  String.ofList <| bs.flatMap fun b =>
    let hexDigit (n : Nat) : Char :=
      if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)
    [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)]

def unhexOfBytes (s : String) : Except String Bytes := do
  let cs := s.toList
  if cs.length % 2 ≠ 0 then throw "odd hex length"
  let nibble (c : Char) : Except String Nat :=
    if '0' ≤ c ∧ c ≤ '9' then pure (c.toNat - 48)
    else if 'a' ≤ c ∧ c ≤ 'f' then pure (c.toNat - 87)
    else throw s!"bad hex char: {c}"
  let rec go : List Char → Except String Bytes
    | [] => pure []
    | a :: b :: rest => do
      let hi ← nibble a
      let lo ← nibble b
      let tl ← go rest
      pure (UInt8.ofNat (hi * 16 + lo) :: tl)
    | _ => throw "odd hex length"
  go cs

def refOpTarget : Refs.RefOp → Option Digest
  | .advance cid _ => some cid
  | .delete _ => none

def refs (j : Json) : Except String Json := do
  if let .ok opJson := j.getObjVal? "encodeOp" then
    let op ← parseRefOp opJson
    let encoded := Refs.encodeRefOp op
    let hexOut :=
      if Refs.decodeRefOp encoded == some op then Json.str (hexOfBytes encoded)
      else Json.null
    return Json.mkObj [("hex", hexOut)]
  if let .ok hexStr := j.getObjValAs? String "decodeOp" then
    let bs ← unhexOfBytes hexStr
    return Json.mkObj [("op", match Refs.decodeRefOp bs with
      | some op => refOpJson op
      | none => Json.null)]
  let nameStr ← j.getObjValAs? String "name"
  let opsJson ← j.getObjValAs? (List Json) "ops"
  let ancJson := (j.getObjValAs? (List Json) "ancestors").toOption.getD []
  let ancTable ← ancJson.mapM fun item => do
    let id ← digestField item "commit"
    let ancs ← (← item.getObjValAs? (List String) "ancestors").mapM parseDigest
    pure (id, ancs)
  let ancestorsOf (d : Digest) : List Digest := (ancTable.lookup d).getD []
  let recalledJson := (j.getObjValAs? (List String) "recalled").toOption.getD []
  let recalledDigests ← recalledJson.mapM parseDigest
  let recalls : Provenance.RecallSet :=
    ⟨Provenance.canonicalizeRecalls (recalledDigests.map fun d => ⟨.contentDigest d, [], 0⟩)⟩
  let parsedName := Refs.Name.parse (bytes nameStr)
  let dummyName : Refs.Name := parsedName.getD ⟨.heads, [bytes "invalid"]⟩
  let bindings ← opsJson.mapM fun item => do
    let op ← parseRefOp item
    let attestedAt := (item.getObjValAs? Nat "attestedAt").toOption.getD 0
    let variantId ← match item.getObjValAs? String "variantId" with
      | .ok v => parseDigest v
      | .error _ => pure ⟨List.replicate 32 0⟩
    let contentId := (refOpTarget op).getD ⟨List.replicate 32 0⟩
    let labelsJson := (item.getObjValAs? (List Json) "labels").toOption.getD []
    let labels ← labelsJson.mapM fun lj => do
      let k ← lj.getObjValAs? String "key"
      let v ← lj.getObjValAs? String "value"
      pure (⟨.origin, bytes k, bytes v⟩ : Provenance.ScopedLabel)
    let variant : Provenance.Variant := {
      ns := Refs.refsNamespace
      key := dummyName.render
      variantId := variantId
      contentId := contentId
      unsignedPayloadHash := variantId
      metadata := Refs.encodeRefOp op
      attestedAt := attestedAt
      writerTokenId := ⟨List.replicate 32 0⟩
      rawSignature := []
      labels := labels
    }
    pure (⟨dummyName, op, variant⟩ : Refs.RefBinding)
  if let .ok tiersJson := j.getObjValAs? (List Json) "tiers" then
    let tiers ← tiersJson.mapM fun tj => do
      let tname := bytes (← tj.getObjValAs? String "name")
      let prio ← tj.getObjValAs? Nat "priority"
      let reqLabsJson := (tj.getObjValAs? (List Json) "requiredLabels").toOption.getD []
      let reqLabs ← reqLabsJson.mapM fun lj => do
        let k ← lj.getObjValAs? String "key"
        let v ← lj.getObjValAs? String "value"
        pure (⟨.origin, bytes k, bytes v⟩ : Provenance.ScopedLabel)
      let fbMiss := (tj.getObjValAs? Bool "allowFallbackOnMiss").toOption.getD false
      let fbRec := (tj.getObjValAs? Bool "allowFallbackOnRecall").toOption.getD false
      pure (⟨tname, reqLabs, prio, fbMiss, fbRec⟩ : Provenance.Tier)
    let rawTombsJson := (j.getObjValAs? (List Json) "rawTombstones").toOption.getD []
    let rawTombs ← rawTombsJson.mapM fun item => do
      let attestedAt := (item.getObjValAs? Nat "attestedAt").toOption.getD 0
      let variantId ← match item.getObjValAs? String "variantId" with
        | .ok v => parseDigest v
        | .error _ => pure ⟨List.replicate 32 0⟩
      let labelsJson := (item.getObjValAs? (List Json) "labels").toOption.getD []
      let labels ← labelsJson.mapM fun lj => do
        let k ← lj.getObjValAs? String "key"
        let v ← lj.getObjValAs? String "value"
        pure (⟨.origin, bytes k, bytes v⟩ : Provenance.ScopedLabel)
      pure ({
        ns := Refs.refsNamespace
        key := dummyName.render
        variantId := variantId
        contentId := Wal.genesisHash
        unsignedPayloadHash := variantId
        metadata := []
        attestedAt := attestedAt
        writerTokenId := ⟨List.replicate 32 0⟩
        rawSignature := []
        labels := labels
        kind := .tombstone
      } : Provenance.Variant)
    let allVars := bindings.map Refs.RefBinding.variant ++ rawTombs
    let catId : Bytes := List.replicate 16 0x42
    let snapKey : Bytes := List.replicate 32 0x71
    let sigScheme : Format.Commit.Scheme := {
      verify := fun _ _ _ => true
      publicKey := fun _ => snapKey
      sign := fun _ _ => List.replicate 64 0x01
    }
    let authScheme : Authz.Scheme := {
      verify := fun _ _ _ => true
      encode := fun _ => []
    }
    let env : Provenance.RouterEnv := {
      catalogId := catId
      domain := .public
      sigScheme := sigScheme
      authScheme := authScheme
      issuers := []
      snapshotKeys := [snapKey]
      tsKeys := []
      now := 1000
    }
    let snap : Provenance.Snapshot := {
      catalogId := catId
      domain := .public
      manifestSeq := 1
      catalogRoot := ⟨List.replicate 32 0⟩
      recalls := recalls
      recallRoot := recalls.root
      manifestHash := ⟨List.replicate 32 0⟩
      signer := snapKey
      signature := List.replicate 64 0x01
    }
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    match parsedName with
    | none =>
      return Json.mkObj [("valid", false), ("space", Json.null), ("key", Json.null), ("resolved", Json.null)]
    | some name =>
      let keyStr ← bytesJson name.render
      let picked := match name.space with
        | .tags => Refs.resolveTagWithVariants env snap none allVars bindings sel name
        | .heads => Refs.resolveBranchWithVariants env snap none ancestorsOf allVars bindings sel name
        | .jobs => none
      return Json.mkObj [
        ("valid", true),
        ("space", Json.str (spaceName name.space)),
        ("key", keyStr),
        ("resolved", match picked.map (·.contentId) with
          | some d => digestJson d
          | none => Json.null)
      ]
  let tierBindings ← match j.getObjVal? "requiredOrigin" with
    | .ok reqJ => do
      let rk ← reqJ.getObjValAs? String "key"
      let rv ← reqJ.getObjValAs? String "value"
      let reqLab : Provenance.ScopedLabel := ⟨.origin, bytes rk, bytes rv⟩
      let tier : Provenance.Tier := {
        name := bytes "trusted"
        priority := 10
        requiredLabels := [reqLab]
        allowFallbackOnMiss := false
        allowFallbackOnRecall := false
      }
      pure (bindings.filter fun b => b.variant.satisfiesTier [] tier)
    | .error _ => pure bindings
  let heads := Refs.activeHeads ancestorsOf recalls tierBindings
  let headDigests := heads.filterMap fun b => refOpTarget b.op
  match parsedName with
  | none =>
    pure (Json.mkObj [
      ("valid", false),
      ("space", Json.null),
      ("key", Json.null),
      ("activeHeads", digestsJson headDigests),
      ("resolved", Json.null),
      ("ambiguous", decide (headDigests.length > 1))
    ])
  | some name =>
    let keyStr ← bytesJson name.render
    let best := Provenance.pickBestVariant (heads.map (·.variant))
    let (resolved, ambiguous) :=
      match name.space with
      | .tags =>
        -- Tag resolves to earliest attested non-recalled advance (first-wins immutability)
        let nonRec := tierBindings.filter fun b =>
          !Provenance.isRecalled recalls b.variant && (refOpTarget b.op).isSome
        let picked := Refs.pickEarliestVariant (nonRec.map (·.variant))
        (picked.map (·.contentId), false)
      | .heads | .jobs =>
        if headDigests.length == 1 then (headDigests.head?, false)
        else (best.map (·.contentId), decide (headDigests.length > 1))
    pure (Json.mkObj [
      ("valid", true),
      ("space", Json.str (spaceName name.space)),
      ("key", keyStr),
      ("activeHeads", digestsJson headDigests),
      ("resolved", match resolved with | some d => digestJson d | none => Json.null),
      ("ambiguous", ambiguous)
    ])

/-! ## `shards`

```text
input:  {"keys": [S, ...], "shards": n}
output: {"shards": [{"count": c, "first": S, "last": S} | {"count": 0}, ...]}
     or {"error": "refused"}
```

The keys must be strictly ascending in unsigned byte order of their UTF-8
form and `n` must be positive; otherwise the plan is refused. Each shard is
given by how many keys it holds and its first and last key. -/

def shards (j : Json) : Except String Json := do
  let keys := (← j.getObjValAs? (List String) "keys").map bytes
  let count ← j.getObjValAs? Nat "shards"
  match Jobs.plan count keys with
  | none => pure (Json.mkObj [("error", "refused")])
  | some parts => do
    let shards ← parts.mapM fun shard => do
      let bounds ← match Jobs.bounds shard with
        | some (first, last) => do
          pure [("first", ← bytesJson first), ("last", ← bytesJson last)]
        | none => pure []
      pure (Json.mkObj (("count", toJson shard.length) :: bounds))
    pure (Json.mkObj [("shards", Json.arr shards.toArray)])

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("refs", refs), ("mergebase", mergebase), ("blame", blame), ("shards", shards)]

end Reference.History
