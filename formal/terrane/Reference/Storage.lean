import Lean.Data.Json
import Terrane.Store
import Terrane.Publish
import Terrane.Collect.Check
import Terrane.Tiers

/-!
# Reference commands: Storage

`publish`, `collect`, and `tiers`: the publication procedure, the collector
protocol, and reads and writes through tiers. Objects, packs, refs, and
writers are named by strings. The object graph is given as a list of
`{"id": S, "refs": [S, ...]}`; an object missing from the list references
nothing.
-/

open Lean Terrane Terrane.Store

namespace Reference.Storage

/-! ## Shared readers -/

/-- A field that may be absent or `null`. -/
def optional (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

/-- A list field; absent means empty. -/
def listed (τ : Type) [FromJson τ] (j : Json) (key : String) : List τ :=
  (optional (List τ) j key).getD []

def optionJson : Option String → Json
  | some s => Json.str s
  | none => Json.null

def stringsJson (items : List String) : Json :=
  Json.arr (items.map Json.str).toArray

/-- The graph a list of `{"id", "refs"}` describes, and enough fuel to walk
it: one round more than the identifiers it names. -/
def parseGraph (entries : List Json) : Except String (Graph String × Nat) := do
  let pairs ← entries.mapM fun entry => do
    return (← entry.getObjValAs? String "id", listed String entry "refs")
  let fuel := pairs.foldl (fun n pair => n + 1 + pair.2.length) 2
  return ({ refs := fun o => (pairs.lookup o).getD [] }, fuel)

/-! ## `publish`

```text
input:  {"objects": [{"id": S, "refs": [S, ...], "data": B}, ...],
         "present": [S, ...],
         "ref": S, "expect": S | null, "commit": S,
         "crash": N | null}
output: {"effects": [{"op": "putPack" | "putIndex", "members": [S, ...]}
                     | {"op": "swapRef", "ref": S, "expect": S | null, "commit": S}, ...],
         "performed": N,
         "packs": [[S, ...], ...], "indexes": [[S, ...], ...],
         "head": S | null,
         "residue": [[S, ...], ...]}
```

`objects` are the objects of the commit being published; `data` marks
chunks. `present` are the objects `has` answers yes for; before the
procedure they sit in one indexed pack, and `ref` holds `expect`. `crash` is
the number of effects that reach the store before the writer dies; `null`
runs them all. The output is the procedure's effects in order, how many were
performed, the store afterwards, and `residue`: the packs holding nothing
the ref reaches. -/

namespace Publish

open Terrane.Publish

def effectJson : Effect String String → Json
  | .putPack members => Json.mkObj [("op", "putPack"), ("members", stringsJson members)]
  | .putIndex members => Json.mkObj [("op", "putIndex"), ("members", stringsJson members)]
  | .swapRef ref expect commit =>
    Json.mkObj [("op", "swapRef"), ("ref", ref), ("expect", optionJson expect), ("commit", commit)]

def run (j : Json) : Except String Json := do
  let entries ← j.getObjValAs? (List Json) "objects"
  let (g, fuel) ← parseGraph entries
  let objects ← entries.mapM fun entry => entry.getObjValAs? String "id"
  let data := (entries.filter fun entry => (optional Bool entry "data").getD false).filterMap
    fun entry => optional String entry "id"
  let present := listed String j "present"
  let ref ← j.getObjValAs? String "ref"
  let expect := optional String j "expect"
  let commit ← j.getObjValAs? String "commit"
  let effects := procedure (fun o => data.contains o) (fun o => present.contains o) objects ref
    expect commit
  let performed := (optional Nat j "crash").getD effects.length
  let stored := if present.isEmpty then [] else [present]
  let initial : State String String :=
    { packs := stored, indexes := stored, refs := fun r => if r = ref then expect else none }
  let final := Terrane.Publish.run g fuel initial (effects.take performed)
  let head := final.refs ref
  let reached := (closure? g fuel head.toList).getD []
  return Json.mkObj
    [("effects", Json.arr (effects.map effectJson).toArray),
     ("performed", toJson (min performed effects.length)),
     ("packs", Json.arr (final.packs.map stringsJson).toArray),
     ("indexes", Json.arr (final.indexes.map stringsJson).toArray),
     ("head", optionJson head),
     ("residue", Json.arr ((residue final reached).map stringsJson).toArray)]

end Publish

/-! ## `collect`

```text
input:  {"graph": [{"id": S, "refs": [S, ...]}, ...],
         "timing": {"window": N, "grace": N, "delay": N, "skew": N, "listLag": N},
         "state": {"now": N, "lease": N,
                   "packs": [{"id": S, "members": [S, ...], "born": N, "tombstone": N | null}, ...],
                   "refs": [REF, ...],
                   "writers": [{"id": S, "first": N, "known": [S, ...], "seen": [S, ...]}, ...],
                   "mark": {"taken": N, "live": [S, ...]} | null},
         "steps": [STEP, ...]}
REF:    {"name": S, "created": N, "head": S | null,
         "retired": [{"commit": S, "at": N}, ...]}
STEP:   {"op": "has", "writer": S, "object": S}
      | {"op": "read", "writer": S, "ref": S}
      | {"op": "upload", "writer": S, "pack": S, "members": [S, ...]}
      | {"op": "commit", "writer": S, "ref": S, "expect": S | null, "commit": S,
         "descends": B}
      | {"op": "abandon", "writer": S}
      | {"op": "unref", "ref": S}
      | {"op": "mark", "epoch": N, "live": [S, ...]}
      | {"op": "mark", "epoch": N}
      | {"op": "tombstone" | "restore" | "delete", "epoch": N, "pack": S}
      | {"op": "compact", "epoch": N, "pack": S, "members": [S, ...]}
      | {"op": "takeover"}
      | {"op": "tick", "elapsed": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "now": N, "lease": N,
         "packs": [{"id": S, "members": [S, ...], "born": N, "tombstone": N | null}, ...],
         "refs": [REF, ...],
         "resolvable": [S, ...], "readable": [S, ...]}
```

`timing` may be omitted; the deployed constants apply. Fields of `state`
other than `now` may be omitted and are then empty. A `read` step reads
whatever the ref holds. `descends` may be omitted and is then false. A `mark` step without `live` takes the model's own
mark of every ref, retained values included. A refused step changes
nothing and the steps after it still run. `R` is the name of a
`Terrane.Collect.Refusal`. `resolvable` lists the objects `has` answers yes
for at the end, and `readable` the objects some pack holds. -/

namespace Collect

open Terrane.Collect

abbrev St := State String String String String

def parseTiming (j : Json) : Except String Timing := do
  match j.getObjVal? "timing" with
  | .error _ => return Timing.standard
  | .ok t =>
    return { window := ← t.getObjValAs? Nat "window", grace := ← t.getObjValAs? Nat "grace",
             delay := ← t.getObjValAs? Nat "delay", skew := ← t.getObjValAs? Nat "skew",
             listLag := ← t.getObjValAs? Nat "listLag" }

def parsePack (j : Json) : Except String (Pack String String) := do
  return { id := ← j.getObjValAs? String "id", members := listed String j "members",
           born := ← j.getObjValAs? Nat "born", tombstone := optional Nat j "tombstone" }

def parseRef (j : Json) : Except String (Ref String String) := do
  let retired ← (listed Json j "retired").mapM fun entry => do
    return (← entry.getObjValAs? String "commit", ← entry.getObjValAs? Nat "at")
  return { name := ← j.getObjValAs? String "name", created := ← j.getObjValAs? Nat "created",
           head := optional String j "head", retired := retired }

def parseState (j : Json) : Except String St := do
  let writers ← (listed Json j "writers").mapM fun w => do
    return (← w.getObjValAs? String "id",
      ({ first := ← w.getObjValAs? Nat "first", known := listed String w "known",
         seen := listed String w "seen" } : Writer String))
  let mark ← match j.getObjVal? "mark" with
    | .ok (.obj m) =>
      pure (some ({ taken := ← (Json.obj m).getObjValAs? Nat "taken",
                    live := listed String (Json.obj m) "live" } : Mark String))
    | _ => pure none
  return { packs := ← (listed Json j "packs").mapM parsePack
           refs := ← (listed Json j "refs").mapM parseRef
           writers := fun w => writers.lookup w
           lease := (optional Nat j "lease").getD 0
           mark := mark
           now := ← j.getObjValAs? Nat "now" }

def parseStep (j : Json) : Except String (Input String String String String) := do
  let op ← j.getObjValAs? String "op"
  let text := fun key => j.getObjValAs? String key
  let number := fun key => j.getObjValAs? Nat key
  match op with
  | "has" => return .event (.has (← text "writer") (← text "object"))
  | "read" => return .readRef (← text "writer") (← text "ref")
  | "upload" => return .event (.upload (← text "writer") (← text "pack") (listed String j "members"))
  | "commit" =>
    return .event (.commit (← text "writer") (← text "ref") (optional String j "expect")
      (← text "commit") ((optional Bool j "descends").getD false))
  | "abandon" => return .event (.abandon (← text "writer"))
  | "unref" => return .event (.unref (← text "ref"))
  | "mark" =>
    match optional (List String) j "live" with
    | some live => return .event (.mark (← number "epoch") live)
    | none => return .markAll (← number "epoch")
  | "markStart" => return .event (.markStart (← number "epoch"))
  | "markEnd" => return .event (.markEnd (← number "epoch") (listed String j "live"))
  | "tombstone" => return .event (.tombstone (← number "epoch") (← text "pack"))
  | "restore" => return .event (.restore (← number "epoch") (← text "pack"))
  | "delete" => return .event (.delete (← number "epoch") (← text "pack"))
  | "compact" => return .event (.compact (← number "epoch") (← text "pack") (listed String j "members"))
  | "takeover" => return .event .takeover
  | "tick" => return .event (.tick (← number "elapsed"))
  | other => throw s!"unknown step {other}"

def refusalName : Refusal → String
  | .notResolvable => "notResolvable"
  | .noSuchRef => "noSuchRef"
  | .noSession => "noSession"
  | .windowExpired => "windowExpired"
  | .refMoved => "refMoved"
  | .notDescendant => "notDescendant"
  | .closureMissing => "closureMissing"
  | .outOfFuel => "outOfFuel"
  | .staleLease => "staleLease"
  | .incompleteMark => "incompleteMark"
  | .noMark => "noMark"
  | .noMarkStarted => "noMarkStarted"
  | .markBudgetExceeded => "markBudgetExceeded"
  | .staleMark => "staleMark"
  | .noSuchPack => "noSuchPack"
  | .alreadyTombstoned => "alreadyTombstoned"
  | .tooYoung => "tooYoung"
  | .memberNeeded => "memberNeeded"
  | .notTombstoned => "notTombstoned"
  | .waitNotOver => "waitNotOver"
  | .packExists => "packExists"
  | .sourceMissing => "sourceMissing"

def verdictJson : Option Refusal → Json
  | none => Json.mkObj [("accepted", true)]
  | some why => Json.mkObj [("accepted", false), ("reason", refusalName why)]

def packJson (p : Pack String String) : Json :=
  Json.mkObj [("id", p.id), ("members", stringsJson p.members), ("born", toJson p.born),
    ("tombstone", match p.tombstone with | some t => toJson t | none => Json.null)]

def refJson (r : Ref String String) : Json :=
  Json.mkObj [("name", r.name), ("created", toJson r.created), ("head", optionJson r.head),
    ("retired", Json.arr (r.retired.map fun entry =>
      Json.mkObj [("commit", entry.1), ("at", toJson entry.2)]).toArray)]

def run (j : Json) : Except String Json := do
  let (g, fuel) ← parseGraph (listed Json j "graph")
  let timing ← parseTiming j
  let initial ← parseState (← j.getObjVal? "state")
  let steps ← (listed Json j "steps").mapM parseStep
  let (verdicts, final) := replay timing g fuel initial steps
  return Json.mkObj
    [("steps", Json.arr (verdicts.map verdictJson).toArray),
     ("now", toJson final.now), ("lease", toJson final.lease),
     ("packs", Json.arr (final.packs.map packJson).toArray),
     ("refs", Json.arr (final.refs.map refJson).toArray),
     ("resolvable", stringsJson (resolvableSet final.packs).eraseDups),
     ("readable", stringsJson (final.packs.flatMap Pack.members).eraseDups)]

end Collect

/-! ## `tiers`

```text
input:  {"caches": [{"writable": B, "blobs": [{"id": HEX, "bytes": HEX}, ...]}, ...],
         "home": [{"id": HEX, "bytes": HEX}, ...],
         "op": {"read": {"kind": KIND, "id": HEX}}
             | {"write": {"kind": KIND, "bytes": HEX, "homeAccepts": B}}}
output: {"result": HEX | null,                      for a read
         "acknowledged": B, "id": HEX,              for a write
         "caches": [{"writable": B, "blobs": [{"id": HEX, "bytes": HEX}, ...]}, ...],
         "home": [{"id": HEX, "bytes": HEX}, ...]}
KIND:   "chunk" | "manifest" | "node" | "commit" | "pack" | "token"
```

Bytes and identifiers are lowercase hex. Identifiers use the transparent
digest `Terrane.Store.plain`: one byte for the kind (`00` chunk, `01`
manifest, `02` node, `03` commit, `04` pack, `05` token), then the bytes
themselves. A blob whose `bytes` do not match its `id` is a tier holding
wrong bytes. The output shows every tier and the home store after the
operation, listing the identifiers the input mentions. -/

namespace Tiers

open Terrane.Tiers

def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

def unhexChars : List Char → Option Bytes
  | [] => some []
  | high :: low :: rest => do
    let h ← hexDigit high
    let l ← hexDigit low
    let tail ← unhexChars rest
    return UInt8.ofNat (h * 16 + l) :: tail
  | [_] => none

def unhex (s : String) : Except String Bytes :=
  match unhexChars s.toList with
  | some bytes => .ok bytes
  | none => .error s!"not hex: {s}"

def hex (bytes : Bytes) : String :=
  let digit := fun (n : Nat) => "0123456789abcdef".toList.getD n '0'
  String.ofList (bytes.flatMap fun b => [digit (b.toNat / 16), digit (b.toNat % 16)])

def parseKind : String → Except String Kind
  | "chunk" => .ok .chunk
  | "manifest" => .ok .manifest
  | "node" => .ok .node
  | "commit" => .ok .commit
  | "pack" => .ok .pack
  | "token" => .ok .token
  | other => .error s!"unknown kind {other}"

def parseBlobs (j : Json) (key : String) : Except String (List (Digest × Bytes)) :=
  (listed Json j key).mapM fun blob => do
    return (⟨← unhex (← blob.getObjValAs? String "id")⟩, ← unhex (← blob.getObjValAs? String "bytes"))

def blobsJson (ids : List Digest) (blobs : Digest → Option Bytes) : Json :=
  Json.arr (ids.filterMap fun id =>
    (blobs id).map fun bytes => Json.mkObj [("id", hex id.bytes), ("bytes", hex bytes)]).toArray

def run (j : Json) : Except String Json := do
  let caches ← (listed Json j "caches").mapM fun tier => do
    return ((optional Bool tier "writable").getD true, ← parseBlobs tier "blobs")
  let home ← parseBlobs j "home"
  let initial : State Unit Unit :=
    { caches := caches.map fun tier => { blobs := fun id => tier.2.lookup id, writable := tier.1 }
      home := fun id => home.lookup id
      refs := fun _ => none
      acked := [] }
  let op ← j.getObjVal? "op"
  let mentioned := (caches.flatMap fun tier => tier.2.map Prod.fst) ++ home.map Prod.fst
  let show_ := fun (ids : List Digest) (final : State Unit Unit) =>
    [("caches", Json.arr (final.caches.map fun tier =>
        Json.mkObj [("writable", tier.writable), ("blobs", blobsJson ids tier.blobs)]).toArray),
     ("home", blobsJson ids final.home)]
  match op.getObjVal? "read", op.getObjVal? "write" with
  | .ok request, _ =>
    let kind ← parseKind (← request.getObjValAs? String "kind")
    let id : Digest := ⟨← unhex (← request.getObjValAs? String "id")⟩
    let result := read plain initial kind id
    let final := readFill plain initial kind id
    return Json.mkObj
      (("result", match result with | some bytes => Json.str (hex bytes) | none => Json.null) ::
        show_ (mentioned ++ [id]).eraseDups final)
  | _, .ok request =>
    let kind ← parseKind (← request.getObjValAs? String "kind")
    let bytes ← unhex (← request.getObjValAs? String "bytes")
    let (acknowledged, final) :=
      write plain initial kind bytes ((optional Bool request "homeAccepts").getD true)
    return Json.mkObj
      (("acknowledged", acknowledged) :: ("id", hex (plain kind bytes).bytes) ::
        show_ (mentioned ++ [plain kind bytes]).eraseDups final)
  | _, _ => throw "op must be a read or a write"

end Tiers

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("publish", Publish.run), ("collect", Collect.run), ("tiers", Tiers.run)]

end Reference.Storage
