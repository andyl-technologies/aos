import Hub.Store
import Hub.Effect
import Reference.Json
import Reference.Run

/-!
# Reference commands: Storage

`store` replays requests against one object-store placement, and `key-guard`
replays the events of per-key mutation guards. `guard-transit` replays one
guard together with the caller requests in transit to it
(`Hub.Effect.Transit`), and `effect-ledger` applies recorded outcomes to the
upstream ledger (`Hub.Effect.Accounting`). Keys are strings. Digests,
sizes, tags, upload versions, attempt numbers, operation identifiers, and
times are numbers. Both commands call the model's own definitions
(`Hub.Store.apply`, `Hub.Store.probe`, `Hub.Effect.checkIn`,
`Hub.Effect.applyIn`) and print what they return.
-/

open Lean Hub Hub.Store Hub.Effect

namespace Reference.Storage

/-- Appends the values not already present, keeping first-seen order. -/
def addNew {τ : Type} [BEq τ] (seen : List τ) (more : List τ) : List τ :=
  more.foldl (fun acc value => if acc.contains value then acc else acc ++ [value]) seen

/-! ## `store`

```text
input:  {"class": "conditional" | "unsupported" | "ignored",
         "listLag": N,
         "steps": [STEP, ...]}
STEP:   REQUEST
      | {"op": "splitDelete", "key": S, "upload": N, "etag": N, "between": [REQUEST, ...]}
      | {"op": "probe", "key": S, "a": BODY, "b": BODY, "stamp": N}
      | {"op": "positiveProbe", "key": S, "a": BODY, "stamp": N}
      | {"op": "advance", "elapsed": N}
      | {"op": "list"}
REQUEST: {"op": "put", "key": S, "digest": N, "size": N, "stamp": N}
      | {"op": "head", "key": S}
      | {"op": "getIfMatch", "key": S, "etag": N}
      | {"op": "delete", "key": S}
      | {"op": "deleteIfMatch", "key": S, "upload": N, "etag": N}
BODY:   {"digest": N, "size": N}
output: {"answers": [ANSWER, ...],
         "objects": [{"key": S, "object": OBJECT | null}, ...],
         "nextUpload": N, "now": N}
ANSWER: {"answer": "stored", "upload": N, "etag": N}
      | {"answer": "found", "object": OBJECT}
      | {"answer": "absent" | "deleted" | "preconditionFailed" | "unsupported"}
      | {"passed": B}
      | {"advanced": N}
      | {"must": [S, ...], "may": [S, ...]}
OBJECT: {"digest": N, "size": N, "etag": N, "upload": N, "stamp": N, "written": N}
```

`class` is the provider's conditional-delete behavior and defaults to
`conditional`. The placement starts empty at time 0. `splitDelete` is read,
compare, unconditional delete with the `between` requests reaching the
placement after the read. `probe` and `positiveProbe` answer whether the
provider passed. `list` answers, among the keys the input names, those a
listing with lag `listLag` must show and those it may show or omit.
`objects` lists every key the input names, in order of first mention. -/

namespace Store

/-- A placement keyed by strings. -/
abbrev Bucket := Placement String

/-- The provider class named by `class`. -/
def parseClass (j : Json) : Except String DeleteClass :=
  match fieldOr String j "class" "conditional" with
  | "conditional" => pure .conditional
  | "unsupported" => pure .unsupported
  | "ignored" => pure .ignored
  | other => throw s!"unknown class {other}"

/-- A body from its `digest` and `size`. -/
def parseBody (j : Json) : Body :=
  { digest := nat j "digest", size := nat j "size" }

/-- One provider request. -/
def parseRequest (j : Json) : Except String (Request String) := do
  let key ← field String j "key"
  match ← field String j "op" with
  | "put" => return .put key (parseBody j) (nat j "stamp")
  | "head" => return .head key
  | "getIfMatch" => return .getIfMatch key (nat j "etag")
  | "delete" => return .delete key
  | "deleteIfMatch" => return .deleteIfMatch key ⟨nat j "upload", nat j "etag"⟩
  | other => throw s!"unknown request {other}"

/-- An object as HEAD reports it. -/
def objectJson (o : Object) : Json :=
  Json.mkObj
    [("digest", toJson o.digest), ("size", toJson o.size), ("etag", toJson o.etag),
     ("upload", toJson o.upload), ("stamp", toJson o.stamp), ("written", toJson o.written)]

/-- A provider answer. -/
def answerJson : Answer → Json
  | .stored upload etag =>
    Json.mkObj [("answer", "stored"), ("upload", toJson upload), ("etag", toJson etag)]
  | .found o => Json.mkObj [("answer", "found"), ("object", objectJson o)]
  | .absent => Json.mkObj [("answer", "absent")]
  | .deleted => Json.mkObj [("answer", "deleted")]
  | .preconditionFailed => Json.mkObj [("answer", "preconditionFailed")]
  | .unsupported => Json.mkObj [("answer", "unsupported")]

/-- The keys a step names. -/
def stepKeys (j : Json) : List String :=
  (fieldOpt String j "key").toList ++ (items j "between").filterMap (fieldOpt String · "key")

/-- Runs one step and returns its answer with the placement afterwards. -/
def runStep (cls : DeleteClass) (lag : Nat) (keys : List String) (p : Bucket) (j : Json) :
    Except String (Json × Bucket) := do
  match ← field String j "op" with
  | "splitDelete" =>
    let key ← field String j "key"
    let between ← (items j "between").mapM parseRequest
    let (answer, p') := splitDelete cls p key ⟨nat j "upload", nat j "etag"⟩ between
    return (answerJson answer, p')
  | "probe" =>
    let key ← field String j "key"
    let a := parseBody (← field Json j "a")
    let b := parseBody (← field Json j "b")
    let (passed, p') := probe (Hub.Store.apply cls) p key a b (nat j "stamp")
    return (Json.mkObj [("passed", toJson passed)], p')
  | "positiveProbe" =>
    let key ← field String j "key"
    let a := parseBody (← field Json j "a")
    let (passed, p') := positiveProbe (Hub.Store.apply cls) p key a (nat j "stamp")
    return (Json.mkObj [("passed", toJson passed)], p')
  | "advance" =>
    let elapsed := nat j "elapsed"
    return (Json.mkObj [("advanced", toJson elapsed)], p.advance elapsed)
  | "list" =>
    let must := keys.filter fun k => mustList p lag k
    let may := keys.filter fun k => (p.objects k).isSome && !mustList p lag k
    return (Json.mkObj [("must", toJson must), ("may", toJson may)], p)
  | _ =>
    let (answer, p') := Hub.Store.apply cls p (← parseRequest j)
    return (answerJson answer, p')

/-- The `store` command. -/
def run (j : Json) : Except String Json := do
  let cls ← parseClass j
  let lag := nat j "listLag"
  let steps := items j "steps"
  let keys := steps.foldl (fun acc step => addNew acc (stepKeys step)) []
  let mut p : Bucket := { objects := Map.empty, nextUpload := 0, now := 0 }
  let mut answers : List Json := []
  for step in steps do
    let (answer, p') ← runStep cls lag keys p step
    answers := answers ++ [answer]
    p := p'
  let objects := keys.map fun k =>
    Json.mkObj [("key", toJson k), ("object", optJson objectJson (p.objects k))]
  return Json.mkObj
    [("answers", Json.arr answers.toArray), ("objects", Json.arr objects.toArray),
     ("nextUpload", toJson p.nextUpload), ("now", toJson p.now)]

end Store

/-! ## `key-guard`

```text
input:  {"rules": "sound" | "unboundedLatency" | "settleEarly" | "fenceExpires" | "retireEarly",
         "timing": {"providerTimeout": N, "continuation": N, "dispatchLag": N, "callLag": N},
         "steps": [STEP, ...]}
STEP:   {"key": S, "op": "begin", "id": N, "kind": "put", "digest": N, "size": N}
      | {"key": S, "op": "begin", "id": N, "kind": "delete", "reviewed": N}
      | {"key": S, "op": "replay", "id": N, "kind": ..., ...}
      | {"key": S, "op": "dispatch" | "acknowledge" | "crash" | "settle"}
      | {"key": S, "op": "land" | "drop", "attempt": N}
      | {"key": S, "op": "advance", "elapsed": N}
      | {"key": S, "op": "finish" | "release" | "retire", "id": N}
      | {"key": S, "op": "restoreSql", "done": [N, ...]}
output: {"steps": [{"accepted": true} | {"accepted": true, "receipt": RECEIPT}
                   | {"accepted": false, "reason": R}, ...],
         "keys": [{"key": S, "now": N,
                   "object": OBJECT | null, "nextUpload": N,
                   "flights": [{"attempt": N, "sent": N, "kind": KIND}, ...],
                   "incarnation": N, "live": B, "attempts": N,
                   "pending": {"id": N, "kind": KIND, "attempt": N, "dispatched": N | null} | null,
                   "receipts": [{"id": N, "receipt": RECEIPT}, ...],
                   "running": B, "landed": OUTCOME | null,
                   "done": [N, ...], "landings": N,
                   "runs": [{"id": N, "count": N}, ...]}, ...]}
KIND:    {"kind": "put", "digest": N, "size": N} | {"kind": "delete", "reviewed": N}
RECEIPT: {"kind": KIND, "result": RESULT, "released": N | null}
RESULT:  {"result": "stored", "incarnation": N, "upload": N}
       | {"result": "deleted", "incarnation": N}
       | {"result": "notPerformed"}
OUTCOME: {"outcome": "stored", "upload": N} | {"outcome": "deleted"}
```

`rules` defaults to `sound`, the protocol; the other values drop one rule and
exist to replay the counterexamples. `timing` defaults to the proposed
constants. `key` defaults to `"k"`; every key starts unwritten with its own
clock at 0. A refused step changes nothing and the steps after it still run.
`R` is the name of a `Hub.Effect.Refusal`. An accepted `replay` prints the
receipt it answers with. `receipts`, `done`, and `runs` list the operation
identifiers the input names; `keys` lists the keys in order of first
mention. `OBJECT` is as for `store`. -/

namespace Guard

/-- The rule set named by `rules`. -/
def parseRules (j : Json) : Except String Rules :=
  match fieldOr String j "rules" "sound" with
  | "sound" => pure .sound
  | "unboundedLatency" => pure .unboundedLatency
  | "settleEarly" => pure .settleEarly
  | "fenceExpires" => pure .fenceExpires
  | "retireEarly" => pure .retireEarly
  | other => throw s!"unknown rules {other}"

/-- The timing constants, or the proposed ones when absent. -/
def parseTiming (j : Json) : Except String Timing :=
  match j.getObjVal? "timing" with
  | .error _ => pure Timing.standard
  | .ok t => do
    return { providerTimeout := ← field Nat t "providerTimeout"
             continuation := ← field Nat t "continuation"
             dispatchLag := ← field Nat t "dispatchLag"
             callLag := ← field Nat t "callLag" }

/-- What an operation does, from the step's own fields. -/
def parseKind (j : Json) : Except String Kind := do
  match ← field String j "kind" with
  | "put" => return .put { digest := nat j "digest", size := nat j "size" }
  | "delete" => return .delete (← field Nat j "reviewed")
  | other => throw s!"unknown kind {other}"

/-- One guard event. -/
def parseEvent (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "begin" => return .begin (← field Nat j "id") (← parseKind j)
  | "replay" => return .replay (← field Nat j "id") (← parseKind j)
  | "dispatch" => return .dispatch
  | "acknowledge" => return .acknowledge
  | "crash" => return .crash
  | "settle" => return .settle
  | "land" => return .land (← field Nat j "attempt")
  | "drop" => return .drop (← field Nat j "attempt")
  | "advance" => return .advance (nat j "elapsed")
  | "finish" => return .finish (← field Nat j "id")
  | "release" => return .release (← field Nat j "id")
  | "retire" => return .retire (← field Nat j "id")
  | "restoreSql" =>
    let done := fieldOr (List Nat) j "done" []
    return .restoreSql fun id => done.contains id
  | other => throw s!"unknown op {other}"

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .busy => "busy"
  | .terminal => "terminal"
  | .finished => "finished"
  | .stale => "stale"
  | .noIntent => "noIntent"
  | .alreadyDispatched => "alreadyDispatched"
  | .notRunning => "notRunning"
  | .noFlight => "noFlight"
  | .tooLate => "tooLate"
  | .noReply => "noReply"
  | .noReceipt => "noReceipt"
  | .changed => "changed"
  | .tooEarly => "tooEarly"
  | .notFinished => "notFinished"
  | .alreadyReleased => "alreadyReleased"
  | .notReleased => "notReleased"

/-- What an operation does. -/
def kindJson : Kind → Json
  | .put body =>
    Json.mkObj [("kind", "put"), ("digest", toJson body.digest), ("size", toJson body.size)]
  | .delete reviewed => Json.mkObj [("kind", "delete"), ("reviewed", toJson reviewed)]

/-- The recorded end of an operation. -/
def resultJson : Result → Json
  | .stored incarnation upload =>
    Json.mkObj
      [("result", "stored"), ("incarnation", toJson incarnation), ("upload", toJson upload)]
  | .deleted incarnation => Json.mkObj [("result", "deleted"), ("incarnation", toJson incarnation)]
  | .notPerformed => Json.mkObj [("result", "notPerformed")]

/-- A terminal receipt. -/
def receiptJson (r : Receipt) : Json :=
  Json.mkObj
    [("kind", kindJson r.kind), ("result", resultJson r.result),
     ("released", optJson (toJson ·) r.released)]

/-- A provider reply. -/
def outcomeJson : Outcome → Json
  | .stored upload => Json.mkObj [("outcome", "stored"), ("upload", toJson upload)]
  | .deleted => Json.mkObj [("outcome", "deleted")]

/-- A pending intent. -/
def intentJson (i : Intent) : Json :=
  Json.mkObj
    [("id", toJson i.id), ("kind", kindJson i.kind), ("attempt", toJson i.attempt),
     ("dispatched", optJson (toJson ·) i.dispatched)]

/-- One key's state, with the per-operation maps shown for `ids`. -/
def stateJson (key : String) (ids : List Nat) (s : State) : Json :=
  let flights := (List.range s.attempts).filterMap fun attempt =>
    (s.flights attempt).map fun f =>
      Json.mkObj [("attempt", toJson attempt), ("sent", toJson f.sent), ("kind", kindJson f.kind)]
  let receipts := ids.filterMap fun id =>
    (s.receipts id).map fun r => Json.mkObj [("id", toJson id), ("receipt", receiptJson r)]
  let runs := (ids.filter fun id => s.runs id != 0).map fun id =>
    Json.mkObj [("id", toJson id), ("count", toJson (s.runs id))]
  Json.mkObj
    [("key", toJson key), ("now", toJson s.now),
     ("object", optJson Store.objectJson s.object), ("nextUpload", toJson s.nextUpload),
     ("flights", Json.arr flights.toArray),
     ("incarnation", toJson s.incarnation), ("live", toJson s.live),
     ("attempts", toJson s.attempts), ("pending", optJson intentJson s.pending),
     ("receipts", Json.arr receipts.toArray),
     ("running", toJson s.running), ("landed", optJson outcomeJson s.landed),
     ("done", toJson (ids.filter fun id => s.done id)), ("landings", toJson s.landings),
     ("runs", Json.arr runs.toArray)]

/-- The operation identifiers a step names. -/
def stepIds (j : Json) : List Nat :=
  (fieldOpt Nat j "id").toList ++ fieldOr (List Nat) j "done" []

/-- The `key-guard` command. -/
def run (j : Json) : Except String Json := do
  let rules ← parseRules j
  let cfg ← parseTiming j
  let steps := items j "steps"
  let keyOf := fun (step : Json) => fieldOr String step "key" "k"
  let keys := steps.foldl (fun acc step => addNew acc [keyOf step]) []
  let ids := steps.foldl (fun acc step => addNew acc (stepIds step)) []
  let mut world : System String := System.init
  let mut answers : List Json := []
  for step in steps do
    let key := keyOf step
    let e ← parseEvent step
    let s := world key
    match checkIn rules cfg s e with
    | .ok () =>
      let answer :=
        match e with
        | .replay id _ =>
          Json.mkObj [("accepted", true), ("receipt", optJson receiptJson (s.receipts id))]
        | _ => Json.mkObj [("accepted", true)]
      answers := answers ++ [answer]
      world := world.put key (applyIn rules s e)
    | .error reason =>
      answers := answers ++ [Json.mkObj [("accepted", false), ("reason", refusalName reason)]]
  return Json.mkObj
    [("steps", Json.arr answers.toArray),
     ("keys", Json.arr (keys.map fun key => stateJson key ids (world key)).toArray)]

end Guard

/-! ## `guard-transit`

```text
input:  {"rules": "sound" | "retireUnwaited",
         "timing": {"providerTimeout": N, "continuation": N, "dispatchLag": N, "callLag": N,
                    "callLatency": N},
         "steps": [STEP, ...]}
STEP:   {"op": "send", "id": N, "kind": "put", "digest": N, "size": N}
      | {"op": "send", "id": N, "kind": "delete", "reviewed": N}
      | {"op": "deliver" | "lose", "id": N, "kind": ..., ..., "sent": N}
      | any `key-guard` STEP (its "key" is ignored)
output: {"steps": [{"accepted": true}
                   | {"accepted": true, "arrival": "began"}
                   | {"accepted": true, "arrival": "replayed", "receipt": RECEIPT}
                   | {"accepted": true, "arrival": "refused", "reason": R}
                   | {"accepted": false, "reason": R}, ...],
         "transit": [{"id": N, "kind": KIND, "sent": N}, ...],
         "guard": the `key-guard` state of the key}
```

One key, with the caller requests in transit to its guard. `rules` defaults to
`sound`; `retireUnwaited` drops the wait before a released receipt is retired
and exists to replay the counterexample. `timing` defaults to the proposed
constants, with `callLatency` 300. A request in transit is named by its
operation, what it does, and the guard time at which it was sent. An accepted
`deliver` prints what the guard did with the request. A refused step changes
nothing and the steps after it still run. `R` is `finished`, `notInTransit`,
`expired`, `viaDelivery` (a `begin` step: operations begin only by delivery),
or the name of a `Hub.Effect.Refusal`. `KIND` and `RECEIPT` are as for
`key-guard`. -/

namespace InTransit

/-- The rule set named by `rules`. -/
def parseRules (j : Json) : Except String Transit.Rules :=
  match fieldOr String j "rules" "sound" with
  | "sound" => pure .sound
  | "retireUnwaited" => pure .retireUnwaited
  | other => throw s!"unknown rules {other}"

/-- The timing constants, or the proposed ones when absent. -/
def parseTiming (j : Json) : Except String Transit.Timing := do
  let guard ← Guard.parseTiming j
  let callLatency :=
    match j.getObjVal? "timing" with
    | .error _ => Transit.Timing.standard.callLatency
    | .ok t => fieldOr Nat t "callLatency" Transit.Timing.standard.callLatency
  return { guard := guard, callLatency := callLatency }

/-- A request in transit, from the step's own fields. -/
def parseRequest (j : Json) : Except String Transit.Request := do
  return { id := ← field Nat j "id", kind := ← Guard.parseKind j, sent := nat j "sent" }

/-- One step. -/
def parseEvent (j : Json) : Except String Transit.Event := do
  match ← field String j "op" with
  | "send" => return .send (← field Nat j "id") (← Guard.parseKind j)
  | "deliver" => return .deliver (← parseRequest j)
  | "lose" => return .lose (← parseRequest j)
  | _ => return .guard (← Guard.parseEvent j)

/-- The name of a refusal. -/
def refusedName : Transit.Refused → String
  | .finished => "finished"
  | .notInTransit => "notInTransit"
  | .expired => "expired"
  | .viaDelivery => "viaDelivery"
  | .guard reason => Guard.refusalName reason

/-- What the guard did with a delivered request. -/
def arrivalJson : Transit.Arrival → Json
  | .began => Json.mkObj [("accepted", true), ("arrival", "began")]
  | .replayed receipt =>
    Json.mkObj
      [("accepted", true), ("arrival", "replayed"), ("receipt", Guard.receiptJson receipt)]
  | .refused reason =>
    Json.mkObj
      [("accepted", true), ("arrival", "refused"), ("reason", Guard.refusalName reason)]

/-- A request in transit. -/
def requestJson (r : Transit.Request) : Json :=
  Json.mkObj [("id", toJson r.id), ("kind", Guard.kindJson r.kind), ("sent", toJson r.sent)]

/-- The `guard-transit` command. -/
def run (j : Json) : Except String Json := do
  let rules ← parseRules j
  let tm ← parseTiming j
  let steps := items j "steps"
  let ids := steps.foldl (fun acc step => addNew acc (Guard.stepIds step)) []
  let mut world : Transit.World := .init
  let mut answers : List Json := []
  for step in steps do
    let e ← parseEvent step
    match Transit.checkIn rules tm world e with
    | .ok () =>
      let answer :=
        match e with
        | .deliver r => arrivalJson (Transit.arrive world.guard r)
        | _ => Json.mkObj [("accepted", true)]
      answers := answers ++ [answer]
      world := Transit.apply world e
    | .error reason =>
      answers := answers ++ [Json.mkObj [("accepted", false), ("reason", refusedName reason)]]
  return Json.mkObj
    [("steps", Json.arr answers.toArray),
     ("transit", listJson requestJson world.transit),
     ("guard", Guard.stateJson "k" ids world.guard)]

end InTransit

/-! ## `effect-ledger`

```text
input:  {"mode": "attempt" | "additive" | "byOperation",
         "ledger": [POSTING, ...],
         "postings": [POSTING, ...]}
POSTING: {"op": N, "attempt": N, "amount": N}
output: {"steps": [{"verdict": "charged" | "superseded" | "duplicate" | "stale",
                    "charge": N}, ...],
         "charges": [{"op": N, "attempt": N, "amount": N}, ...],
         "total": N,
         "effects": N}
```

Applies recorded outcomes to the upstream ledger. `ledger` is the rows the
database holds before (for example after a restore), applied by the sound
rule to an empty ledger. `mode` defaults to `attempt`, the rule of
`Hub.Effect.Accounting.post` and `note`; `additive` adds every posting it is
handed and `byOperation` ignores a posting for an operation that has a row,
and both exist to replay the counterexamples. Each step prints how the sound
rule classifies the posting against the ledger so far and the operation's
charge after the step. `charges` lists the rows of the operations the input
names, `total` is their sum, and `effects` is the number of provider effects
counted: distinct attempts, or distinct operations in `byOperation` mode. -/

namespace Books

/-- How postings are applied. -/
inductive Mode where
  /-- The rule of `Hub.Effect.Accounting`. -/
  | attempt
  /-- Add every posting. -/
  | additive
  /-- Ignore a posting for an operation that has a row. -/
  | byOperation

/-- The mode named by `mode`. -/
def parseMode (j : Json) : Except String Mode :=
  match fieldOr String j "mode" "attempt" with
  | "attempt" => pure .attempt
  | "additive" => pure .additive
  | "byOperation" => pure .byOperation
  | other => throw s!"unknown mode {other}"

/-- One posting. -/
def parsePosting (j : Json) : Except String Accounting.Posting := do
  return { op := ← field Nat j "op", attempt := ← field Nat j "attempt",
           amount := ← field Nat j "amount" }

/-- The name of a verdict. -/
def verdictName : Accounting.Verdict → String
  | .charged => "charged"
  | .superseded => "superseded"
  | .duplicate => "duplicate"
  | .stale => "stale"

/-- The ledger after a posting, in a mode. -/
def postIn : Mode → Accounting.Ledger → Accounting.Posting → Accounting.Ledger
  | .attempt => Accounting.post
  | .additive => Accounting.postAdditive
  | .byOperation => Accounting.postByOperation

/-- The `effect-ledger` command. -/
def run (j : Json) : Except String Json := do
  let mode ← parseMode j
  let before ← (items j "ledger").mapM parsePosting
  let postings ← (items j "postings").mapM parsePosting
  let ops := addNew [] ((before ++ postings).map Accounting.Posting.op)
  let mut ledger : Accounting.Ledger := before.foldl Accounting.post Map.empty
  let mut answers : List Json := []
  for p in postings do
    let verdict := Accounting.verdict ledger p
    ledger := postIn mode ledger p
    answers := answers ++
      [Json.mkObj
        [("verdict", verdictName verdict), ("charge", toJson (Accounting.charge ledger p.op))]]
  let charges := ops.filterMap fun op =>
    (ledger op).map fun e =>
      Json.mkObj [("op", toJson op), ("attempt", toJson e.attempt), ("amount", toJson e.amount)]
  let effects :=
    match mode with
    | .byOperation =>
      (postings.foldl Accounting.noteByOperation
        (before.foldl Accounting.noteByOperation [])).length
    | _ => (postings.foldl Accounting.note (before.foldl Accounting.note [])).length
  return Json.mkObj
    [("steps", Json.arr answers.toArray), ("charges", Json.arr charges.toArray),
     ("total", toJson (Accounting.total ledger ops)), ("effects", toJson effects)]

end Books

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("store", Store.run), ("key-guard", Guard.run), ("guard-transit", InTransit.run),
   ("effect-ledger", Books.run)]

end Reference.Storage
