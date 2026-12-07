import Hub.Control.PlanInvariant
import Hub.Control.Canonical
import Reference.Control.Common

/-!
# Reference command `plan-apply`: plan and apply

```text
input:  {"timing": {"ttl": N, "retention": N},
         "permitted": [ACTOR, ...],
         "steps": [STEP, ...]}
STEP:   {"op": "plan",    "key": S, "actor": S, "change": CHANGE | "changes": [CHANGE, ...],
                           "now": N}
      | {"op": "reserve", "plan": N, "key": S, "actor": S, "now": N, "confirm": HEX?}
      | {"op": "commit",  "plan": N, "key": S, "actor": S, "now": N, "confirm": HEX?}
      | {"op": "expire",  "plan": N, "now": N}
      | {"op": "prune",   "plan": N, "now": N}
      | {"op": "retire",  "actor": S}
      | {"op": "permit",  "actor": S, "allowed": B}
      | {"op": "crash"}
CHANGE: {"create": KEY, "id": N, "value": S}
      | {"update": KEY, "expected": TOKEN, "value": S}
      | {"delete": KEY, "expected": TOKEN}
TOKEN:  {"incarnation": N, "revision": N}
RESULT: "results": [TOKEN | null, ...], and "result": TOKEN | null when the plan has one write
output: {"steps": [{"accepted": true, "plan_id": N?, RESULT?}
                   | {"accepted": false, "reason": S}, ...],
         "topology_plans": [{"plan_id": N, "request_idempotency_key": S, "actor_id": S,
                             "actor_incarnation": N, "expires_at": N, "writes": N,
                             "confirmation_bytes": HEX,
                             "state": "planned" | "reserved" | "applied" | "expired",
                             "apply_idempotency_key": S | null, RESULT (null if unapplied),
                             "finished_at": N | null}, ...],
         "resources": [{"key": S, "resource_version": TOKEN | null, "value": S | null}, ...],
         "effects": [{"plan_id": N, "apply_idempotency_key": S, RESULT}, ...]}
```

A plan names one write (`change`) or a set of writes on distinct resources
(`changes`), applied to all of them or to none. `results` has one entry per
write, in the plan's order.

`confirmation_bytes` is the canonical encoding of the plan
(`Hub.Control.Canonical.encodePlan`, strings as UTF-8) in hexadecimal: the
exact bytes an implementation computes the confirmation hash over. The
command computes no hash. A request confirms a plan by presenting those
bytes, and the model compares them; an implementation presents and compares
the SHA-256 of the same bytes.

`timing` defaults to the deployed plan constants. `permitted` lists the
actors that hold the permission at the start; every actor starts at
incarnation zero. `confirm` is what the request presents as confirmation,
as hexadecimal bytes; when absent it is the bytes the client was shown for
that plan, and other bytes are given to present a wrong confirmation. An accepted `plan` step reports `plan_id`,
the plan created or the stored plan the request repeated. An accepted
`commit` reports `result`, the recorded result. `resources` lists every key
named by a change, and `effects` every applied change, oldest first; each is
the mutation's audit record and outbox event.

Reasons are `keyReused`, `notPermitted`, `noSuchPlan`, `hashMismatch`,
`wrongActor`, `actorReplaced`, `permissionLost`, `planExpired`,
`reservedByOther`, `alreadyApplied`, `notReserved`, `alreadyTerminal`,
`notExpired`, `notTerminal`, `retained`, `overlapping` (a change set that
names one resource or allocates one identity twice), and, for the first write
that is not valid against its resource's current version, `keyExists`, `identityReserved`,
`noSuchResource`, or `staleVersion`. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

namespace PlanApply

open Hub.Control
open Hub.Control.Plan

/-- The name of a version refusal. -/
def versionRefusalName : Version.Refusal → String
  | .keyExists => "keyExists"
  | .identityReserved => "identityReserved"
  | .noSuchResource => "noSuchResource"
  | .staleVersion => "staleVersion"

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .keyReused => "keyReused"
  | .notPermitted => "notPermitted"
  | .overlapping => "overlapping"
  | .stale why => versionRefusalName why
  | .noSuchPlan => "noSuchPlan"
  | .hashMismatch => "hashMismatch"
  | .wrongActor => "wrongActor"
  | .actorReplaced => "actorReplaced"
  | .permissionLost => "permissionLost"
  | .planExpired => "planExpired"
  | .reservedByOther => "reservedByOther"
  | .alreadyApplied => "alreadyApplied"
  | .notReserved => "notReserved"
  | .alreadyTerminal => "alreadyTerminal"
  | .notExpired => "notExpired"
  | .notTerminal => "notTerminal"
  | .retained => "retained"

/-- A token as JSON. -/
def tokenJson (t : Version.Token) : Json :=
  Json.mkObj [("incarnation", t.incarnation), ("revision", t.revision)]

/-- A token from JSON. -/
def parseToken (j : Json) : Version.Token :=
  ⟨nat j "incarnation", nat j "revision"⟩

/-- A change from JSON. -/
def parseChange (j : Json) : Except String (Version.Event String String) :=
  match fieldOpt String j "create", fieldOpt String j "update", fieldOpt String j "delete" with
  | some key, _, _ => return .create key (nat j "id") (fieldOr String j "value" "")
  | _, some key, _ =>
    return .update key (parseToken (fieldOr Json j "expected" Json.null))
      (fieldOr String j "value" "")
  | _, _, some key => return .delete key (parseToken (fieldOr Json j "expected" Json.null))
  | _, _, _ => throw "a change needs create, update, or delete"

/-- The writes a plan step names: `changes`, or the one `change`. -/
def parseChanges (j : Json) : Except String (List (Version.Event String String)) :=
  match fieldOpt (List Json) j "changes" with
  | some many => many.mapM parseChange
  | none => do return [← parseChange (fieldOr Json j "change" Json.null)]

/-- Strings become their UTF-8 bytes in the canonical encoding. -/
def fields : Canonical.Fields String String String :=
  { key := bytesOf, value := bytesOf, actor := bytesOf }

/-- The canonical bytes of a plan: what the confirmation hash covers. -/
def planBytes (b : Body String String String) : List Nat :=
  Canonical.encodePlan fields b

/-- The digest the commands give the model: the canonical bytes themselves,
as a number. The model is parametric in the digest; an implementation uses
SHA-256 of the same bytes. -/
def digest (b : Body String String String) : Nat :=
  bytesNat (planBytes b)

/-- The timing an input names, defaulting to the deployed constants. -/
def parseTiming (j : Json) : Timing :=
  let t := fieldOr Json j "timing" Json.null
  { ttl := fieldOr Nat t "ttl" Timing.standard.ttl
    retention := fieldOr Nat t "retention" Timing.standard.retention
    retryWindow := fieldOr Nat t "retryWindow" Timing.standard.retryWindow }

/-- A step as the input gives it: an event, or a reserve or commit whose
confirmation hash is the one the client was shown. -/
inductive Step where
  /-- A step with every field given. -/
  | event (e : Event String String String String)
  /-- A reserve presenting the hash shown for the plan. -/
  | reserve (plan : Nat) (key actor : String) (now : Nat)
  /-- A commit presenting the hash shown for the plan. -/
  | commit (plan : Nat) (key actor : String) (now : Nat)

/-- One step of the input. -/
def parseStep (j : Json) : Except String Step := do
  let op ← field String j "op"
  let shown ← (fieldOpt String j "confirm").mapM fun presented => do
    return bytesNat (← unhex presented)
  match op with
  | "plan" =>
    let changes ← parseChanges j
    return .event (.plan (← field String j "key") (← field String j "actor") changes (nat j "now"))
  | "reserve" =>
    let key ← field String j "key"
    let actor ← field String j "actor"
    match shown with
    | some confirm => return .event (.reserve (nat j "plan") key confirm actor (nat j "now"))
    | none => return .reserve (nat j "plan") key actor (nat j "now")
  | "commit" =>
    let key ← field String j "key"
    let actor ← field String j "actor"
    match shown with
    | some confirm => return .event (.commit (nat j "plan") key confirm actor (nat j "now"))
    | none => return .commit (nat j "plan") key actor (nat j "now")
  | "expire" => return .event (.expire (nat j "plan") (nat j "now"))
  | "prune" => return .event (.prune (nat j "plan") (nat j "now"))
  | "retire" => return .event (.retire (← field String j "actor"))
  | "permit" => return .event (.permit (← field String j "actor") (flag j "allowed"))
  | "crash" => return .event .crash
  | other => throw s!"unknown plan-apply step: {other}"

/-- What a client was shown for a plan: the digest of the body the plan was
issued with. Zero if no such plan was ever issued. -/
def shownHash (s : State String String String String) (plan : Nat) : Nat :=
  ((s.issued plan).map digest).getD 0

/-- The event a step stands for in a state. -/
def resolve (s : State String String String String) : Step → Event String String String String
  | .event e => e
  | .reserve plan key actor now => .reserve plan key (shownHash s plan) actor now
  | .commit plan key actor now => .commit plan key (shownHash s plan) actor now

/-- Replays steps one at a time through the model's `transcript`, resolving
each step's shown hash in the state it is taken from. -/
def replay (tm : Timing) (s : State String String String String) :
    List Step → List (Except Refusal Answer) × State String String String String
  | [] => ([], s)
  | step :: rest =>
    let (outcome, next) := transcript tm digest s [resolve s step]
    let (outcomes, final) := replay tm next rest
    (outcome ++ outcomes, final)

/-- A recorded result: one version per write, and the single version when
the plan has one write. -/
def resultFields (versions : List (Option Version.Token)) : List (String × Json) :=
  let all : String × Json := ("results", listJson (optJson tokenJson) versions)
  match versions with
  | [one] => [("result", optJson tokenJson one), all]
  | _ => [all]

/-- The result fields of a plan that has not been applied. -/
def noResult (writes : Nat) : List (String × Json) :=
  if writes = 1 then [("result", Json.null), ("results", Json.null)] else [("results", Json.null)]

/-- A step's outcome with its answer. -/
def answerJson : Except Refusal Answer → Json
  | .ok .done => Json.mkObj [("accepted", Json.bool true)]
  | .ok (.plan id) => Json.mkObj [("accepted", Json.bool true), ("plan_id", id)]
  | .ok (.result versions) =>
    Json.mkObj (("accepted", Json.bool true) :: resultFields versions)
  | .error why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName why))]

/-- A plan row as JSON. -/
def planJson (id : Nat) (p : Plan String String String String) : Json :=
  let writes := p.body.changes.length
  let (state, key, result) : String × Json × List (String × Json) :=
    match p.status with
    | .planned => ("planned", Json.null, noResult writes)
    | .reserved key => ("reserved", Json.str key, noResult writes)
    | .applied key versions => ("applied", Json.str key, resultFields versions)
    | .expired => ("expired", Json.null, noResult writes)
  let identity : List (String × Json) :=
    [("plan_id", id), ("request_idempotency_key", p.requestKey), ("actor_id", p.body.actor),
     ("actor_incarnation", p.body.incarnation), ("expires_at", p.body.expires),
     ("writes", writes), ("confirmation_bytes", hex (planBytes p.body)), ("state", state),
     ("apply_idempotency_key", key)]
  let finished : List (String × Json) :=
    [("finished_at", optJson (fun (n : Nat) => n) p.finished)]
  Json.mkObj (identity ++ result ++ finished)

/-- The keys the steps' changes name. -/
def keysOf (steps : List Step) : List String :=
  (steps.flatMap fun
    | .event (.plan _ _ changes _) => changes.map (·.key)
    | _ => []).eraseDups

/-- Replays plan and apply steps. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let permitted := strings j "permitted"
  let steps ← (items j "steps").mapM parseStep
  let (outcomes, final) := replay tm (State.initial fun a => permitted.contains a) steps
  let plans := (List.range final.next).filterMap fun id => (final.plans id).map (planJson id)
  let resources := (keysOf steps).map fun (key : String) =>
    Json.mkObj
      [("key", key), ("resource_version", optJson tokenJson (final.store.current key)),
       ("value", optJson Json.str ((final.store.live key).map (·.value)))]
  let effects := final.effects.reverse.map fun e =>
    let applied : List (String × Json) := [("plan_id", e.plan), ("apply_idempotency_key", e.key)]
    Json.mkObj (applied ++ resultFields e.result)
  return Json.mkObj
    [("steps", listJson answerJson outcomes), ("topology_plans", Json.arr plans.toArray),
     ("resources", Json.arr resources.toArray), ("effects", Json.arr effects.toArray)]

/-- The command this module adds to `hub-model`. -/
def commands : List Reference.Command := [("plan-apply", run)]

end PlanApply

end Reference.Control
