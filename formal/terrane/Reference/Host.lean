import Lean.Data.Json
import Terrane.Host.Seal
import Terrane.Host.Cache
import Terrane.Host.Evict
import Terrane.Host.Recover
import Terrane.Ident

/-!
# Reference commands: Host

`seal` answers from `Terrane.Host.Seal`, `cache` from `Terrane.Host.Cache`,
`evict` and `reclaim` from `Terrane.Host.Evict`, and `recover` from
`Terrane.Host.Recover`. This file only translates JSON; it decides nothing
itself.

The host cache model is parametric in the function that computes a content
id from bytes. The vectors use the simplest one: the id of a body is the
body's own text, so the body `"abc"` has the id `"abc"` and a claim of any
other id for it is false. Every outcome depends only on which ids are equal,
so an implementation replays a vector by substituting its real id for each
body. A body `TEXT` is a JSON string taken as UTF-8 bytes; an id or key `ID`
is a JSON string. A file mode is a string of octal digits, for example
`"400"`.

`seal` can also run with real ids (`"ids": "blake3"`): the id of a body is
then the text form of `Terrane.Ident.id .chunk`, which is the content id of
a file no larger than the chunker's minimum.
-/

open Lean Terrane Terrane.Host

namespace Reference.Host

/-! ## Shared translation -/

def bytes (text : String) : Bytes := text.toUTF8.toList

def text (b : Bytes) : String := (String.fromUTF8? ⟨b.toArray⟩).getD ""

/-- The content id function of the vectors: a body's id is its text. -/
def measure (b : Bytes) : String := text b

/-- The real content id of a small file, in its text form. -/
def measureBlake3 (b : Bytes) : String := text (Ident.text (Ident.id .chunk b))

def field (τ : Type) [FromJson τ] (j : Json) (key : String) : Except String τ :=
  j.getObjValAs? τ key

def fieldOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (j.getObjValAs? τ key).toOption.getD default

def parseMode (digits : String) : Except String Nat :=
  digits.toList.foldlM (init := 0) fun mode c =>
    if '0' ≤ c ∧ c ≤ '7' then pure (mode * 8 + (c.toNat - '0'.toNat))
    else throw s!"not an octal mode: {digits}"

def modeJson (mode : Nat) : Json :=
  Json.str (String.ofList (Nat.toDigits 8 mode))

def accepted (ok : Bool) : Json := if ok then "accepted" else "refused"

/-! ## `seal`: the sealer's steps

```text
input:  {"steps": [STEP, ...], "ids": "text" | "blake3"}    ("ids" optional: "text")
STEP:   {"do": "create", "name": N, "inode": I}
      | {"do": "write", "name": N, "bytes": TEXT}
      | {"do": "close" | "verity" | "chmod" | "fsync" | "unlink", "name": N}
      | {"do": "link", "name": N, "id": ID, "length": L}
      | {"do": "fsyncDir"}
      | {"do": "crash", "keep": [ID, ...]}
      | {"do": "seal", "name": N, "inode": I, "source": TEXT, "id": ID, "length": L}
output: {"results": ["accepted" | "refused", ...],
         "sealed": [{"id": ID, "inode": I, "durable": B, "content": TEXT,
                     "verity": B, "mode": MODE}, ...],
         "staging": [{"name": N, "inode": I}, ...]}
```

Steps run from an empty directory; a refused step changes nothing. `seal` is
the sealer's whole procedure for one request and contributes nine results.
A crash empties every file that was not fsynced and removes every sealed name
that was neither made durable by `fsyncDir` nor listed in `keep`. `sealed`
and `staging` list the names the steps mention that exist at the end. -/

namespace SealCommand

open Seal

def parseStep (j : Json) : Except String (List (Op String)) := do
  let name := fieldOr Nat j "name" 0
  match ← field String j "do" with
  | "create" => return [.create name (← field Nat j "inode")]
  | "write" => return [.write name (bytes (← field String j "bytes"))]
  | "close" => return [.close name]
  | "verity" => return [.enableVerity name]
  | "chmod" => return [.chmod name]
  | "fsync" => return [.fsync name]
  | "link" => return [.link name ⟨← field String j "id", ← field Nat j "length"⟩]
  | "fsyncDir" => return [.fsyncDir]
  | "unlink" => return [.unlink name]
  | "crash" =>
    let keep ← field (List String) j "keep"
    return [.crash (fun _ => []) keep.contains]
  | "seal" =>
    return procedure name (← field Nat j "inode") (bytes (← field String j "source"))
      ⟨← field String j "id", ← field Nat j "length"⟩
  | other => throw s!"unknown step {other}"

/-- The sealed ids and staging names an operation mentions. -/
def mentions : Op String → List String × List Nat
  | .link name claim => ([claim.id], [name])
  | .create name _ => ([], [name])
  | _ => ([], [])

def sealedJson (s : Fs String) (id : String) : Option Json := do
  let inode ← s.sealed id
  let file ← s.inode inode
  pure (Json.mkObj [("id", id), ("inode", inode), ("durable", s.durable id),
    ("content", text file.content), ("verity", file.verity), ("mode", modeJson file.mode)])

def run (j : Json) : Except String Json := do
  let ops := (← (← field (List Json) j "steps").mapM parseStep).flatten
  let measure ← match fieldOr String j "ids" "text" with
    | "text" => pure measure
    | "blake3" => pure measureBlake3
    | other => throw s!"unknown ids {other}"
  let (final, results) := Seal.run measure Fs.empty ops
  let ids := (ops.flatMap fun op => (mentions op).1).eraseDups
  let names := (ops.flatMap fun op => (mentions op).2).eraseDups
  return Json.mkObj
    [("results", Json.arr (results.map accepted).toArray),
     ("sealed", Json.arr (ids.filterMap (sealedJson final)).toArray),
     ("staging", Json.arr (names.filterMap fun name =>
        (final.staging name).map fun inode =>
          Json.mkObj [("name", name), ("inode", inode)]).toArray)]

end SealCommand

/-! ## `cache`: reservations, admissions, leases, deletes

```text
input:  {"limit": L, "grace": G, "ops": [OP, ...]}
OP:     {"do": "reserve", "id": R, "amount": A}
      | {"do": "cancel", "id": R}
      | {"do": "admit", "id": R, "key": ID, "body": TEXT}
      | {"do": "lease", "id": N, "keys": [ID, ...], "expiry": T}
      | {"do": "release", "id": N}
      | {"do": "reap"}
      | {"do": "tick", "now": T}
      | {"do": "read", "lease": N, "key": ID}
      | {"do": "retire" | "restore" | "unlink" | "purge", "key": ID}
      | {"do": "rot", "key": ID, "body": TEXT}
output: {"results": ["accepted" | "refused" | "served" | "quarantined", ...],
         "ledger": {"resident": N, "reserved": N, "pending": N},
         "entries": [{"key": ID, "size": N, "place": PLACE}, ...],
         "reservations": [{"id": R, "amount": A}, ...],
         "leases": [{"id": N, "keys": [ID, ...], "expiry": T, "released": B}, ...],
         "now": T}
PLACE:  "resident" | "pending" | "quarantined"
```

Operations run from an empty cache; a refused operation changes nothing. An
accepted `read` answers `served` when the reader got the bytes and
`quarantined` when verification failed and the entry was moved. -/

namespace CacheCommand

open Cache

def parseOp (j : Json) : Except String (Op String) := do
  match ← field String j "do" with
  | "reserve" => return .reserve (← field Nat j "id") (← field Nat j "amount")
  | "cancel" => return .cancel (← field Nat j "id")
  | "admit" =>
    return .admit (← field Nat j "id") (← field String j "key") (bytes (← field String j "body"))
  | "lease" =>
    return .lease (← field Nat j "id") (← field (List String) j "keys") (← field Nat j "expiry")
  | "release" => return .release (← field Nat j "id")
  | "reap" => return .reap
  | "tick" => return .tick (← field Nat j "now")
  | "read" => return .read (← field Nat j "lease") (← field String j "key")
  | "retire" => return .retire (← field String j "key")
  | "restore" => return .restore (← field String j "key")
  | "unlink" => return .unlink (← field String j "key")
  | "purge" => return .purge (← field String j "key")
  | "rot" => return .rot (← field String j "key") (bytes (← field String j "body"))
  | other => throw s!"unknown operation {other}"

def placeName : Place → String
  | .resident => "resident"
  | .pending => "pending"
  | .quarantined => "quarantined"

def parsePlace : String → Except String Place
  | "resident" => pure .resident
  | "pending" => pure .pending
  | "quarantined" => pure .quarantined
  | other => throw s!"unknown place {other}"

def entryJson (e : Entry String) : Json :=
  Json.mkObj [("key", e.key), ("size", e.size), ("place", placeName e.place)]

def leaseJson (l : Lease String) : Json :=
  Json.mkObj [("id", l.id), ("keys", toJson l.keys), ("expiry", l.expiry),
    ("released", l.released)]

def parseLease (j : Json) : Except String (Lease String) := do
  return ⟨← field Nat j "id", ← field (List String) j "keys", ← field Nat j "expiry",
    fieldOr Bool j "released" false⟩

def ledgerJson (l : Ledger) : Json :=
  Json.mkObj [("resident", l.resident), ("reserved", l.reserved), ("pending", l.pending)]

/-- The fields of a state every command that prints one shares. -/
def stateFields (s : State String) : List (String × Json) :=
  [("ledger", ledgerJson s.ledger),
   ("entries", Json.arr (s.entries.map entryJson).toArray),
   ("leases", Json.arr (s.leases.map leaseJson).toArray),
   ("now", s.now)]

/-- Applies one operation and names what happened. -/
def step (s : State String) (op : Op String) : State String × String :=
  match apply measure s op with
  | none => (s, "refused")
  | some t =>
    match op with
    | .read lease key => (t, if serves measure s lease key then "served" else "quarantined")
    | _ => (t, "accepted")

def run (j : Json) : Except String Json := do
  let ops ← (← field (List Json) j "ops").mapM parseOp
  let start : State String := State.empty (← field Nat j "limit") (← field Nat j "grace")
  let (final, results) := ops.foldl (init := (start, #[])) fun (s, results) op =>
    let (t, result) := step s op
    (t, results.push (Json.str result))
  return Json.mkObj (("results", Json.arr results) :: stateFields final ++
    [("reservations", Json.arr (final.reservations.map fun r =>
      Json.mkObj [("id", r.1), ("amount", r.2)]).toArray)])

end CacheCommand

/-! ## `evict`: the eviction plan

```text
input:  {"capacity": C, "probation": [ITEM, ...], "main": [ITEM, ...],
         "events": [EVENT, ...], "pinned": [ID, ...], "need": N, "limit": K,
         "covered": [ID, ...]}                                    optional
ITEM:   {"key": ID, "size": N, "accessed": B}
EVENT:  {"do": "insert", "key": ID, "size": N} | {"do": "access", "key": ID}
      | {"do": "forget", "key": ID}
output: {"victims": [{"key": ID, "size": N}, ...], "freed": N, "examined": N,
         "satisfied": B, "probation": [ITEM, ...], "main": [ITEM, ...]}
```

Each queue lists its head first. The events, which may be omitted, are
applied to the queues in order; then a plan is made to free `need` bytes
examining at most `limit` queue heads, with the keys in `pinned` pinned or in
grace. The output queues are those after the plan. With `covered`, the plan
is `planPreferring`: covered, unpinned entries are taken first. -/

namespace EvictCommand

open Evict

def parseItem (j : Json) : Except String (Item String) := do
  return ⟨← field String j "key", ← field Nat j "size", fieldOr Bool j "accessed" false⟩

def itemJson (i : Item String) : Json :=
  Json.mkObj [("key", i.key), ("size", i.size), ("accessed", i.accessed)]

def event (q : Queues String) (j : Json) : Except String (Queues String) := do
  match ← field String j "do" with
  | "insert" => return insert q (← field String j "key") (← field Nat j "size")
  | "access" => return access q (← field String j "key")
  | "forget" => return forget q (← field String j "key")
  | other => throw s!"unknown event {other}"

def run (j : Json) : Except String Json := do
  let start : Queues String :=
    { capacity := ← field Nat j "capacity"
      probation := ← (fieldOr (List Json) j "probation" []).mapM parseItem
      main := ← (fieldOr (List Json) j "main" []).mapM parseItem }
  let queues ← (fieldOr (List Json) j "events" []).foldlM event start
  let pinned ← field (List String) j "pinned"
  let limit ← field Nat j "limit"
  let need ← field Nat j "need"
  let result := match (j.getObjValAs? (List String) "covered").toOption with
    | some covered => planPreferring pinned.contains covered.contains limit queues need
    | none => plan pinned.contains limit queues need
  return Json.mkObj
    [("victims", Json.arr (result.victims.map fun v =>
        Json.mkObj [("key", v.key), ("size", v.size)]).toArray),
     ("freed", Evict.bytes result.victims),
     ("examined", result.examined),
     ("satisfied", result.satisfied),
     ("probation", Json.arr (result.queues.probation.map itemJson).toArray),
     ("main", Json.arr (result.queues.main.map itemJson).toArray)]

end EvictCommand

/-! ## `recover`: startup recovery

```text
input:  {"limit": L, "grace": G, "now": T,
         "staging": [N, ...],
         "sealed": [{"id": ID, "content": TEXT, "verity": B, "mode": MODE}, ...],
         "entries": [{"key": ID, "body": TEXT, "place": PLACE}, ...],
         "leases": [{"id": N, "keys": [ID, ...], "expiry": T, "released": B}, ...]}
output: {"sealed": [ID, ...], "staging": [N, ...],
         "ledger": {"resident": N, "reserved": N, "pending": N},
         "entries": [{"key": ID, "size": N, "place": PLACE}, ...],
         "leases": [...], "now": T,
         "removed": [{"from": "staging" | "sealed" | "cache", "name": N | ID,
                      "reason": REASON}, ...],
         "missing": [ID, ...]}
REASON: "stagingResidue" | "unreadable" | "verityMissing" | "wrongMode"
      | "measurementMismatch" | "pendingDelete" | "digestMismatch"
```

The input is any directory state: `staging` lists the names in `staging/`,
`sealed` the files under `sealed/` by name, `entries` the cache's entries
wherever they are, and `leases` the lease table. The output is the recovered
state, everything recovery removed with the reason, and the pinned keys left
without a resident entry, which are fetched again on demand. -/

namespace RecoverCommand

open Recover

def reasonName : Reason → String
  | .stagingResidue => "stagingResidue"
  | .unreadable => "unreadable"
  | .verityMissing => "verityMissing"
  | .wrongMode => "wrongMode"
  | .measurementMismatch => "measurementMismatch"
  | .pendingDelete => "pendingDelete"
  | .digestMismatch => "digestMismatch"

/-- One file under `sealed/` as the input gives it. -/
structure Sealed where
  id : String
  file : Seal.File

def parseSealed (j : Json) : Except String Sealed := do
  return ⟨← field String j "id",
    ⟨bytes (← field String j "content"), 0, ← field Bool j "verity",
      ← parseMode (← field String j "mode"), false⟩⟩

def parseEntry (j : Json) : Except String (Cache.Entry String) := do
  return ⟨← field String j "key", bytes (← field String j "body"),
    ← CacheCommand.parsePlace (← field String j "place")⟩

/-- The filesystem the input describes. The sealed files take the inode
numbers from zero in the order given; each staging name is a file of its
own after them. -/
def toFs (sealed : List Sealed) (staging : List Nat) : Seal.Fs String :=
  { inode := fun i =>
      if i < sealed.length then sealed[i]?.map (·.file)
      else if i < sealed.length + staging.length then some ⟨[], 0, false, stagingMode, false⟩
      else none
    staging := fun name => (staging.idxOf? name).map (sealed.length + ·)
    sealed := fun id => (sealed.map (·.id)).idxOf? id
    durable := fun _ => false }

def removed (source : String) (name : Json) (reason : Reason) : Json :=
  Json.mkObj [("from", source), ("name", name), ("reason", reasonName reason)]

def run (j : Json) : Except String Json := do
  let sealed ← (fieldOr (List Json) j "sealed" []).mapM parseSealed
  let staging := fieldOr (List Nat) j "staging" []
  let fs := toFs sealed staging
  let fs' := recoverFs measure fs
  let ids := (sealed.map (·.id)).eraseDups
  let state : Cache.State String :=
    { limit := ← field Nat j "limit"
      grace := ← field Nat j "grace"
      now := ← field Nat j "now"
      entries := ← (fieldOr (List Json) j "entries" []).mapM parseEntry
      reservations := []
      leases := ← (fieldOr (List Json) j "leases" []).mapM CacheCommand.parseLease
      ledger := ⟨0, 0, 0⟩ }
  let state' := recover measure state
  let removedStaging := staging.filterMap fun name =>
    if (fs'.staging name).isNone then some (removed "staging" name .stagingResidue) else none
  let removedSealed := ids.filterMap fun id => do
    let inode ← fs.sealed id
    let reason ← sealedVerdict measure fs id inode
    pure (removed "sealed" id reason)
  let removedCache := (removals measure state).map fun (key, reason) => removed "cache" key reason
  return Json.mkObj
    ([("sealed", toJson (ids.filter fun id => (fs'.sealed id).isSome)),
      ("staging", toJson (staging.filter fun name => (fs'.staging name).isSome))] ++
     CacheCommand.stateFields state' ++
     [("removed", Json.arr (removedStaging ++ removedSealed ++ removedCache).toArray),
      ("missing", toJson (missing measure state).eraseDups)])

end RecoverCommand

/-! ## `reclaim`: reserve, evicting if needed

```text
input:  {"limit": L, "grace": G, "ops": [OP, ...],
         "capacity": C, "probation": [ITEM, ...], "main": [ITEM, ...],
         "scan": K, "reserve": {"id": R, "amount": A}}
output: {"outcome": "reserved" | "refused",
         "ledger": ..., "entries": [...], "leases": [...], "now": T,
         "probation": [ITEM, ...], "main": [ITEM, ...]}
```

`ops` are `cache` operations that build the state, as in `cache`. The queues
are the eviction queues over that state's resident entries. The reservation
is then attempted with `reserveEvicting`, examining at most `scan` queue
heads. When it is refused the output state and queues are the input ones. -/

namespace ReclaimCommand

open Cache Evict

def run (j : Json) : Except String Json := do
  let ops ← (← field (List Json) j "ops").mapM CacheCommand.parseOp
  let start : State String := State.empty (← field Nat j "limit") (← field Nat j "grace")
  let state := ops.foldl (fun s op => (CacheCommand.step s op).1) start
  let queues : Queues String :=
    { capacity := ← field Nat j "capacity"
      probation := ← (fieldOr (List Json) j "probation" []).mapM EvictCommand.parseItem
      main := ← (fieldOr (List Json) j "main" []).mapM EvictCommand.parseItem }
  let request ← field Json j "reserve"
  let result := reserveEvicting measure (← field Nat j "scan") state queues
    (← field Nat request "id") (← field Nat request "amount")
  let (outcome, state', queues') := match result with
    | some (state', queues') => ("reserved", state', queues')
    | none => ("refused", state, queues)
  return Json.mkObj (("outcome", Json.str outcome) :: CacheCommand.stateFields state' ++
    [("probation", Json.arr (queues'.probation.map EvictCommand.itemJson).toArray),
     ("main", Json.arr (queues'.main.map EvictCommand.itemJson).toArray)])

end ReclaimCommand

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("seal", SealCommand.run), ("cache", CacheCommand.run), ("evict", EvictCommand.run),
   ("reclaim", ReclaimCommand.run), ("recover", RecoverCommand.run)]

end Reference.Host
