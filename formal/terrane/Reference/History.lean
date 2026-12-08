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

def parsePath (text : String) : Path := Refs.split (bytes text)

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

/-! ## `refs`

```text
input:  {"delay": n,
         "refs": [{"name": N, "record": R}, ...],
         "writes": [{"name": N, "expected": R | null, "new": R, "fence": n,
                     "descends": B, "now": n}, ...]}
R:      {"target": D | null, "seq": n, "epoch": n,
         "retired": [{"commit": D, "time": n}, ...]}
output: {"outcomes": ["written" | "badName" | "fenced" | "conflict" | "invalid", ...],
         "refs": [{"name": N, "record": R}, ...]}
```

`refs` is the store before the writes; the writes are attempted in order.
A `null` target is a deleted branch. `expected` is `null` or absent when the
writer read that the ref does not exist. `fence` is optional: the epoch the
writer's token names. `descends` (default false) is the claim that the new
commit descends from the replaced one, `now` (default 0) the store's time of
the write, and `delay` (default 28800) how long a replaced commit is
retained. `retired` may be left out of an input record when empty. The output lists one outcome per write, then the
record of every valid name mentioned, in order of first mention; names with
no record are left out. -/

def parseRecord (j : Json) : Except String Refs.Record := do
  let target ← match j.getObjVal? "target" with
    | .ok (.str text) => Refs.Target.commit <$> parseDigest text
    | .ok .null => pure Refs.Target.deleted
    | _ => throw "target must be a digest or null"
  let retired ← match j.getObjValAs? (List Json) "retired" with
    | .ok entries => entries.mapM fun entry => do
        pure (← digestField entry "commit", ← entry.getObjValAs? Nat "time")
    | .error _ => pure []
  pure ⟨target, ← j.getObjValAs? Nat "seq", ← j.getObjValAs? Nat "epoch", retired⟩

def parseRecordOpt (j : Json) (key : String) : Except String (Option Refs.Record) :=
  match j.getObjVal? key with
  | .ok .null | .error _ => pure none
  | .ok record => some <$> parseRecord record

def recordJson (record : Refs.Record) : Json :=
  Json.mkObj [
    ("target", match record.target with
      | .commit id => digestJson id
      | .deleted => Json.null),
    ("seq", toJson record.seq),
    ("epoch", toJson record.epoch),
    ("retired", Json.arr (record.retired.map fun (commit, time) =>
      Json.mkObj [("commit", digestJson commit), ("time", toJson time)]).toArray)]

def outcomeName : Refs.Outcome → String
  | .written => "written"
  | .badName => "badName"
  | .fenced => "fenced"
  | .conflict => "conflict"
  | .invalid => "invalid"

def refs (j : Json) : Except String Json := do
  let delay := (j.getObjValAs? Nat "delay").toOption.getD 28800
  let initial ← (← j.getObjValAs? (List Json) "refs").mapM fun item => do
    let text ← item.getObjValAs? String "name"
    match Refs.Name.parse (bytes text) with
    | some name => pure (name, ← parseRecord (← item.getObjVal? "record"))
    | none => throw s!"not a ref name: {text}"
  let writes ← (← j.getObjValAs? (List Json) "writes").mapM fun item => do
    let fence := (item.getObjValAs? Nat "fence").toOption
    let descends := (item.getObjValAs? Bool "descends").toOption.getD false
    let now := (item.getObjValAs? Nat "now").toOption.getD 0
    pure (bytes (← item.getObjValAs? String "name"), ← parseRecordOpt item "expected",
      ← parseRecord (← item.getObjVal? "new"), fence, descends, now)
  let start : Refs.State := ⟨fun name => initial.lookup name, []⟩
  let (outcomes, final) := writes.foldl (init := (#[], start)) fun (outcomes, state) write =>
    let (name, expected, new, fence, descends, now) := write
    let (outcome, next) := Refs.attemptText delay state name expected new fence descends now
    (outcomes.push (Json.str (outcomeName outcome)), next)
  let names := (initial.map (·.1) ++ writes.filterMap fun write => Refs.Name.parse write.1).eraseDups
  let records ← names.filterMapM fun name =>
    match final.refs name with
    | none => pure none
    | some record => do
      let rendered ← bytesJson name.render
      pure (some (Json.mkObj [("name", rendered), ("record", recordJson record)]))
  pure (Json.mkObj [("outcomes", Json.arr outcomes), ("refs", Json.arr records.toArray)])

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
