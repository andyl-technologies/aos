import Hub.Control.PlanInvariant
import Hub.Control.Operation
import Hub.Control.RevisionInvariant
import Hub.Control.OutboxInvariant
import Hub.Control.Webhook
import Hub.Control.Quota
import Reference.Coordination
import Reference.Json
import Reference.Run

/-!
# Reference commands: the control plane

`plan-apply`, `topology-operation`, `revision`, `outbox`, `webhook`, and
`quota`. Each replays a list of steps from the model's initial state through
the model's own `trace` and prints, for every step, whether the model
accepted it and the reason if not, followed by a projection of the final
state named after the tables and columns the implementation stores. A
refused step changes nothing and the replay continues, so one vector can
show a stale or superseded actor being refused and the work carrying on.

Keys, actors, workers, resources, webhooks, and values are strings. Plan,
operation, event, and charge identities are numbers. Every clock reading is
the reading of the actor taking the step, given in the step as `now`; the
commands keep no clock.

State that the model keeps as a function is printed for the keys the input
names. Nothing here decides anything: every verdict, reason, and answer is
computed by a definition in `Hub.Control`.
-/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

/-- A list-of-numbers field; absent means empty. -/
def nats (j : Json) (key : String) : List Nat :=
  fieldOr (List Nat) j key []

/-- A list of numbers as a JSON array. -/
def natsJson (values : List Nat) : Json :=
  listJson (fun (n : Nat) => (n : Json)) values

/-! ## `plan-apply`

```text
input:  {"timing": {"ttl": N, "retention": N},
         "permitted": [ACTOR, ...],
         "steps": [STEP, ...]}
STEP:   {"op": "plan",    "key": S, "actor": S, "change": CHANGE, "now": N}
      | {"op": "reserve", "plan": N, "key": S, "actor": S, "now": N, "confirm": N?}
      | {"op": "commit",  "plan": N, "key": S, "actor": S, "now": N, "confirm": N?}
      | {"op": "expire",  "plan": N, "now": N}
      | {"op": "prune",   "plan": N, "now": N}
      | {"op": "retire",  "actor": S}
      | {"op": "permit",  "actor": S, "allowed": B}
      | {"op": "crash"}
CHANGE: {"create": KEY, "id": N, "value": S}
      | {"update": KEY, "expected": TOKEN, "value": S}
      | {"delete": KEY, "expected": TOKEN}
TOKEN:  {"incarnation": N, "revision": N}
output: {"steps": [{"accepted": true, "plan_id": N?, "result": TOKEN | null ?}
                   | {"accepted": false, "reason": S}, ...],
         "topology_plans": [{"plan_id": N, "request_idempotency_key": S, "actor_id": S,
                             "actor_incarnation": N, "expires_at": N, "confirmation_hash": N,
                             "state": "planned" | "reserved" | "applied" | "expired",
                             "apply_idempotency_key": S | null, "result": TOKEN | null,
                             "finished_at": N | null}, ...],
         "resources": [{"key": S, "resource_version": TOKEN | null, "value": S | null}, ...],
         "effects": [{"plan_id": N, "apply_idempotency_key": S, "result": TOKEN | null}, ...]}
```

`timing` defaults to the deployed plan constants. `permitted` lists the
actors that hold the permission at the start; every actor starts at
incarnation zero. `confirm` is the confirmation hash the request presents;
when absent it is the hash the client was shown for that plan, and a number
is given to present a wrong one. An accepted `plan` step reports `plan_id`,
the plan created or the stored plan the request repeated. An accepted
`commit` reports `result`, the recorded result. `resources` lists every key
named by a change, and `effects` every applied change, oldest first; each is
the mutation's audit record and outbox event.

Reasons are `keyReused`, `notPermitted`, `noSuchPlan`, `hashMismatch`,
`wrongActor`, `actorReplaced`, `permissionLost`, `planExpired`,
`reservedByOther`, `alreadyApplied`, `notReserved`, `alreadyTerminal`,
`notExpired`, `notTerminal`, `retained`, and, for a change that is not valid
against the resource's current version, `keyExists`, `identityReserved`,
`noSuchResource`, or `staleVersion`. -/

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

/-- The canonical text of a change. -/
def changeText : Version.Event String String → String
  | .create key id value => s!"create/{key}/{id}/{value}"
  | .update key expected value =>
    s!"update/{key}/{expected.incarnation}.{expected.revision}/{value}"
  | .delete key expected => s!"delete/{key}/{expected.incarnation}.{expected.revision}"

/-- The confirmation hash the reference uses: a hash of the plan's canonical
text. The model is parametric in the digest; an implementation uses
SHA-256. -/
def digest (b : Body String String String) : Nat :=
  (hash s!"{b.actor}/{b.incarnation}/{changeText b.change}/{b.expires}").toNat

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
  let shown := fieldOpt Nat j "confirm"
  match op with
  | "plan" =>
    let change ← parseChange (fieldOr Json j "change" Json.null)
    return .event (.plan (← field String j "key") (← field String j "actor") change (nat j "now"))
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

/-- The hash a client was shown for a plan: the digest of the body the plan
was issued with. Zero if no such plan was ever issued. -/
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

/-- A step's outcome with its answer. -/
def answerJson : Except Refusal Answer → Json
  | .ok .done => Json.mkObj [("accepted", Json.bool true)]
  | .ok (.plan id) => Json.mkObj [("accepted", Json.bool true), ("plan_id", id)]
  | .ok (.result version) =>
    Json.mkObj [("accepted", Json.bool true), ("result", optJson tokenJson version)]
  | .error why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName why))]

/-- A plan row as JSON. -/
def planJson (id : Nat) (p : Plan String String String String) : Json :=
  let (state, key, result) : String × Json × Json :=
    match p.status with
    | .planned => ("planned", Json.null, Json.null)
    | .reserved key => ("reserved", Json.str key, Json.null)
    | .applied key result => ("applied", Json.str key, optJson tokenJson result)
    | .expired => ("expired", Json.null, Json.null)
  Json.mkObj
    [("plan_id", id), ("request_idempotency_key", p.requestKey), ("actor_id", p.body.actor),
     ("actor_incarnation", p.body.incarnation), ("expires_at", p.body.expires),
     ("confirmation_hash", digest p.body), ("state", state), ("apply_idempotency_key", key),
     ("result", result), ("finished_at", optJson (fun (n : Nat) => n) p.finished)]

/-- The keys the steps' changes name. -/
def keysOf (steps : List Step) : List String :=
  (steps.filterMap fun
    | .event (.plan _ _ change _) => some change.key
    | _ => none).eraseDups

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
    Json.mkObj
      [("plan_id", e.plan), ("apply_idempotency_key", e.key),
       ("result", optJson tokenJson e.result)]
  return Json.mkObj
    [("steps", listJson answerJson outcomes), ("topology_plans", Json.arr plans.toArray),
     ("resources", Json.arr resources.toArray), ("effects", Json.arr effects.toArray)]

end PlanApply

/-! ## `topology-operation`

```text
input:  {"timing": {"lease": N, "backoffBase": N, "backoffCap": N, "maxAttempts": N,
                    "maxClaims": N, "retention": N},
         "steps": [STEP, ...]}
STEP:   {"op": "submit",    "kind": "reconcile" | "pin" | "activate", "target": S, "needs": [N]}
      | {"op": "release",   "id": N}
      | {"op": "claim",     "id": N, "worker": S, "now": N}
      | {"op": "heartbeat", "id": N, "claim": N, "now": N}
      | {"op": "complete",  "id": N, "claim": N, "result": "done" | "moved" | "released", "now": N}
      | {"op": "fail",      "id": N, "claim": N, "now": N}
      | {"op": "lapse",     "id": N, "now": N}
      | {"op": "cascade",   "id": N, "now": N}
      | {"op": "prune",     "id": N, "now": N}
      | {"op": "crash",     "worker": S}
      | {"op": "child",     "id": N, "claim": N}
      | {"op": "advance",   "target": S}
      | {"op": "cancel",    "id": N, "key": S, "now": N}
      | {"op": "retry",     "id": N, "key": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "topology_operations": [{"id": N, "kind": S, "target": S, "target_generation": N,
                                  "needs": [N], "state": "pending" | "running" | "succeeded"
                                    | "failed" | "cancelled",
                                  "owner": S | null, "lease_expires_at": N | null,
                                  "retry_after": N | null, "result": S | null,
                                  "attempts": N, "claims": N, "finished_at": N | null,
                                  "retried_by": N | null}, ...],
         "child_actions": [{"operation_id": N, "claim": N, "target": S, "generation": N}, ...],
         "desired_generation": [{"target": S, "generation": N}, ...],
         "topology_operation_mutations": [{"operation_id": N, "idempotency_key": S,
                                           "outcome": "cancelled" | "retried",
                                           "successor": N | null}, ...]}
```

`timing` defaults field by field to the operation constants. Operation ids
are assigned from zero in order of creation, by `submit` and by `retry`.
`child_actions` is every accepted child action, oldest first.
`topology_operation_mutations` lists the (operation, key) pairs the steps
name that are recorded. Reasons are the job protocol's (see the `job`
command) and `notWorkerStep`, `noSuchOperation`, `claimLost`,
`staleGeneration`, `keyReplayed`, `alreadyTerminal`, `notFailed`,
`alreadyRetried`. -/

namespace TopologyOperation

open Hub.Control.Operation

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .job why => Reference.Coordination.Job.refusalName why
  | .notWorkerStep => "notWorkerStep"
  | .noSuchOperation => "noSuchOperation"
  | .claimLost => "claimLost"
  | .staleGeneration => "staleGeneration"
  | .keyReplayed => "keyReplayed"
  | .alreadyTerminal => "alreadyTerminal"
  | .notFailed => "notFailed"
  | .alreadyRetried => "alreadyRetried"

/-- The timing an input names, defaulting to the operation constants. -/
def parseTiming (j : Json) : Hub.Job.Timing :=
  let t := fieldOr Json j "timing" Json.null
  { lease := fieldOr Nat t "lease" Timing.operation.lease
    backoffBase := fieldOr Nat t "backoffBase" Timing.operation.backoffBase
    backoffCap := fieldOr Nat t "backoffCap" Timing.operation.backoffCap
    maxAttempts := fieldOr Nat t "maxAttempts" Timing.operation.maxAttempts
    maxClaims := fieldOr Nat t "maxClaims" Timing.operation.maxClaims
    retention := fieldOr Nat t "retention" Timing.operation.retention }

/-- A kind from its name. -/
def parseKind : String → Except String Kind
  | "reconcile" => return .reconcile
  | "pin" => return .pin
  | "activate" => return .activate
  | other => throw s!"unknown operation kind: {other}"

/-- The name of a kind. -/
def kindName : Kind → String
  | .reconcile => "reconcile"
  | .pin => "pin"
  | .activate => "activate"

/-- A result from its name. -/
def parseResult : String → Except String Result
  | "done" => return .done
  | "moved" => return .moved
  | "released" => return .released
  | other => throw s!"unknown operation result: {other}"

/-- The name of a result. -/
def resultName : Result → String
  | .done => "done"
  | .moved => "moved"
  | .released => "released"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  let id := nat j "id"
  match op with
  | "submit" =>
    return .submit (← parseKind (← field String j "kind")) (← field String j "target")
      (nats j "needs")
  | "release" => return .work (.release id)
  | "claim" => return .work (.claim id (← field String j "worker") (nat j "now"))
  | "heartbeat" => return .work (.heartbeat id (nat j "claim") (nat j "now"))
  | "complete" =>
    return .work (.complete id (nat j "claim") (← parseResult (fieldOr String j "result" "done"))
      (nat j "now"))
  | "fail" => return .work (.fail id (nat j "claim") (nat j "now"))
  | "lapse" => return .work (.lapse id (nat j "now"))
  | "cascade" => return .work (.cascade id (nat j "now"))
  | "prune" => return .work (.prune id (nat j "now"))
  | "crash" => return .work (.crash (← field String j "worker"))
  | "child" => return .child id (nat j "claim")
  | "advance" => return .advance (← field String j "target")
  | "cancel" => return .cancel id (← field String j "key") (nat j "now")
  | "retry" => return .retry id (← field String j "key")
  | other => throw s!"unknown topology-operation step: {other}"

/-- The operation state a job phase is stored as, with the phase's own
fields. -/
def phaseFields : Hub.Job.Phase String Result → List (String × Json)
  | .blocked => [("state", "pending")]
  | .pending => [("state", "pending")]
  | .claimed owner expires =>
    [("state", "running"), ("owner", owner), ("lease_expires_at", expires)]
  | .retry after => [("state", "pending"), ("retry_after", after)]
  | .succeeded result => [("state", "succeeded"), ("result", resultName result)]
  | .dead .abandoned => [("state", "cancelled")]
  | .dead _ => [("state", "failed")]

/-- An operation row as JSON. -/
def rowJson (s : State String String String)
    (j : Hub.Job.Job Nat String Result (Payload String)) : Json :=
  let described := phaseFields j.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj
    [("id", j.id), ("kind", kindName j.payload.kind), ("target", j.payload.target),
     ("target_generation", j.payload.generation), ("needs", natsJson j.needs),
     slot "state", slot "owner", slot "lease_expires_at", slot "retry_after", slot "result",
     ("attempts", j.attempt), ("claims", j.claims),
     ("finished_at", optJson (fun (n : Nat) => n) j.finished),
     ("retried_by", optJson (fun (n : Nat) => n) (s.successor j.id))]

/-- The targets the steps name. -/
def targetsOf (events : List (Event String String String)) : List String :=
  (events.filterMap fun
    | .submit _ target _ => some target
    | .advance target => some target
    | _ => none).eraseDups

/-- The (operation, key) pairs the steps name. -/
def keysOf (events : List (Event String String String)) : List (Nat × String) :=
  (events.filterMap fun
    | .cancel op key _ => some (op, key)
    | .retry op key => some (op, key)
    | _ => none).eraseDups

/-- Replays operation steps from an empty table. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  let children := final.children.reverse.map fun c =>
    Json.mkObj
      [("operation_id", c.op), ("claim", c.claim), ("target", c.target),
       ("generation", c.generation)]
  let desired := (targetsOf events).map fun (target : String) =>
    Json.mkObj [("target", target), ("generation", final.desired target)]
  let mutations := (keysOf events).filterMap fun (op, key) =>
    (final.mutations (op, key)).map fun
      | .cancelled =>
        Json.mkObj
          [("operation_id", op), ("idempotency_key", key), ("outcome", "cancelled"),
           ("successor", Json.null)]
      | .retried successor =>
        Json.mkObj
          [("operation_id", op), ("idempotency_key", key), ("outcome", "retried"),
           ("successor", successor)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("topology_operations", listJson (rowJson final) final.jobs.jobs),
     ("child_actions", Json.arr children.toArray),
     ("desired_generation", Json.arr desired.toArray),
     ("topology_operation_mutations", Json.arr mutations.toArray)]

end TopologyOperation

/-! ## `revision`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "define",  "resource": S, "needsPin": B}
      | {"op": "stage",   "resource": S, "content": S}
      | {"op": "fail",    "resource": S, "revision": N}
      | {"op": "publish", "resource": S, "revision": N, "expected": N}
      | {"op": "observe", "resource": S, "revision": N, "ready": B}
      | {"op": "enable",  "resource": S, "pin": {"target": S, "revision": N} ?}
      | {"op": "disable", "resource": S}
      | {"op": "attach",  "holder": S, "target": S, "revision": N}
      | {"op": "detach",  "holder": S, "target": S, "revision": N}
      | {"op": "revoke",  "resource": S, "revision": N}
      | {"op": "prune",   "resource": S, "revision": N}
      | {"op": "reserveUrl", "url": S, "resource": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "resources": [{"resource": S, "head_revision": N | null, "resource_version": N,
                        "next_revision": N,
                        "observed": {"revision": N, "ready": B} | null,
                        "enabled": B, "needs_pin": B, "effective": B,
                        "revisions": [{"revision": N,
                                       "state": "building" | "published" | "failed" | "revoked",
                                       "content": S | null}, ...]} | {"resource": S,
                                       "defined": false}, ...],
         "dependents": [{"holder": S, "target": S, "revision": N, "route_pin": B}, ...],
         "route_url_reservations": [{"url": S, "resource": S}, ...]}
```

`resources` lists every resource a step names, with the revisions that still
exist. `dependents` is oldest first. `route_url_reservations` lists the URLs
the steps name that are reserved. Reasons are `resourceExists`,
`noSuchResource`, `noSuchRevision`, `notBuilding`, `staleHead`,
`supersededBuild`, `notHead`, `alreadyEnabled`, `notReady`, `pinRequired`,
`notEnabled`, `notPublished`, `noSuchDependent`, `isHead`, `stillReferenced`,
`stillBuilding`, `urlReserved`. -/

namespace Revision

open Hub.Control.Revision

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .resourceExists => "resourceExists"
  | .noSuchResource => "noSuchResource"
  | .noSuchRevision => "noSuchRevision"
  | .notBuilding => "notBuilding"
  | .staleHead => "staleHead"
  | .supersededBuild => "supersededBuild"
  | .notHead => "notHead"
  | .alreadyEnabled => "alreadyEnabled"
  | .notReady => "notReady"
  | .pinRequired => "pinRequired"
  | .notEnabled => "notEnabled"
  | .notPublished => "notPublished"
  | .noSuchDependent => "noSuchDependent"
  | .isHead => "isHead"
  | .stillReferenced => "stillReferenced"
  | .stillBuilding => "stillBuilding"
  | .urlReserved => "urlReserved"

/-- The name of a revision state. -/
def stateName : RevState → String
  | .building => "building"
  | .published => "published"
  | .failed => "failed"
  | .revoked => "revoked"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  let revision := nat j "revision"
  match op with
  | "define" => return .define (← field String j "resource") (flag j "needsPin")
  | "stage" => return .stage (← field String j "resource") (fieldOr String j "content" "")
  | "fail" => return .fail (← field String j "resource") revision
  | "publish" => return .publish (← field String j "resource") revision (nat j "expected")
  | "observe" => return .observe (← field String j "resource") revision (flag j "ready")
  | "enable" =>
    let pin := (fieldOpt Json j "pin").bind fun p =>
      (fieldOpt String p "target").map fun target => (target, nat p "revision")
    return .enable (← field String j "resource") pin
  | "disable" => return .disable (← field String j "resource")
  | "attach" => return .attach (← field String j "holder") (← field String j "target") revision
  | "detach" => return .detach (← field String j "holder") (← field String j "target") revision
  | "revoke" => return .revoke (← field String j "resource") revision
  | "prune" => return .prune (← field String j "resource") revision
  | "reserveUrl" => return .reserveUrl (← field String j "url") (← field String j "resource")
  | other => throw s!"unknown revision step: {other}"

/-- The resources a step names. -/
def resourcesOf : Event String String String → List String
  | .define r _ => [r]
  | .stage r _ => [r]
  | .fail r _ => [r]
  | .publish r _ _ => [r]
  | .observe r _ _ => [r]
  | .enable r pin => r :: (pin.map (·.1)).toList
  | .disable r => [r]
  | .attach _ target _ => [target]
  | .detach _ target _ => [target]
  | .revoke r _ => [r]
  | .prune r _ => [r]
  | .reserveUrl _ r => [r]

/-- A resource as JSON. -/
def resourceJson (s : State String String String) (resource : String) : Json :=
  match s.heads resource with
  | none => Json.mkObj [("resource", resource), ("defined", Json.bool false)]
  | some h =>
    let revisions := (List.range h.next).filterMap fun n =>
      (s.revs (resource, n)).map fun state =>
        Json.mkObj
          [("revision", n), ("state", stateName state),
           ("content", optJson Json.str (s.contents (resource, n)))]
    let observed := optJson
      (fun (o : Observation) =>
        Json.mkObj [("revision", o.revision), ("ready", Json.bool o.ready)])
      h.observed
    Json.mkObj
      [("resource", resource), ("head_revision", optJson (fun (n : Nat) => n) h.revision),
       ("resource_version", h.version), ("next_revision", h.next), ("observed", observed),
       ("enabled", Json.bool h.enabled), ("needs_pin", Json.bool h.needsPin),
       ("effective", Json.bool (s.effective resource)), ("revisions", Json.arr revisions.toArray)]

/-- Replays revision steps from nothing. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace State.initial events
  let resources := (events.flatMap resourcesOf).eraseDups
  let urls := (events.filterMap fun
    | .reserveUrl url _ => some url
    | _ => none).eraseDups
  let dependents := final.deps.reverse.map fun d =>
    Json.mkObj
      [("holder", d.holder), ("target", d.target), ("revision", d.revision),
       ("route_pin", Json.bool d.route)]
  let reservations := urls.filterMap fun url =>
    (final.urls url).map fun resource => Json.mkObj [("url", url), ("resource", resource)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("resources", listJson (resourceJson final) resources),
     ("dependents", Json.arr dependents.toArray),
     ("route_url_reservations", Json.arr reservations.toArray)]

end Revision

/-! ## `outbox`

```text
input:  {"timing": {"maxAttempts": N}, "steps": [STEP, ...]}
STEP:   {"op": "commit", "discipline": "inline" | "derived", "wellFormed": B}
      | {"op": "drain",   "id": N}
      | {"op": "stumble", "id": N}
      | {"op": "poison",  "id": N}
      | {"op": "subscribe",   "webhook": S}
      | {"op": "unsubscribe", "webhook": S}
      | {"op": "read"}
      | {"op": "crash"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "topology_event_outbox": [{"event_id": N, "audit_discipline": S, "well_formed": B,
                                    "state": "pending" | "materialized" | "dead",
                                    "dead_reason": "malformed" | "exhausted" | null,
                                    "attempts": N}, ...],
         "audit_log": [{"mutation": N, "source": "inline" | "derived" | "deadLetter"}, ...],
         "webhook_deliveries": [{"webhook": S, "outbox_event_id": N}, ...],
         "webhooks": [S, ...]}
```

`wellFormed` defaults to true. Mutations, and so events, are numbered from
zero in commit order. `audit_log` and `webhook_deliveries` are oldest first.
Reasons are `noSuchEvent`, `alreadySettled`, `malformed`,
`attemptsExhausted`, `stillDeliverable`, `alreadySubscribed`,
`notSubscribed`. -/

namespace Outbox

open Hub.Control.Outbox

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .noSuchEvent => "noSuchEvent"
  | .alreadySettled => "alreadySettled"
  | .malformed => "malformed"
  | .attemptsExhausted => "attemptsExhausted"
  | .stillDeliverable => "stillDeliverable"
  | .alreadySubscribed => "alreadySubscribed"
  | .notSubscribed => "notSubscribed"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String) := do
  let op ← field String j "op"
  match op with
  | "commit" =>
    let discipline ←
      match fieldOr String j "discipline" "derived" with
      | "inline" => pure Discipline.inline
      | "derived" => pure Discipline.derived
      | other => throw s!"unknown audit discipline: {other}"
    return .commit discipline (fieldOr Bool j "wellFormed" true)
  | "drain" => return .drain (nat j "id")
  | "stumble" => return .stumble (nat j "id")
  | "poison" => return .poison (nat j "id")
  | "subscribe" => return .subscribe (← field String j "webhook")
  | "unsubscribe" => return .unsubscribe (← field String j "webhook")
  | "read" => return .read
  | "crash" => return .crash
  | other => throw s!"unknown outbox step: {other}"

/-- An outbox row as JSON. -/
def entryJson (e : Entry) : Json :=
  let (state, reason) : String × Json :=
    match e.status with
    | .pending => ("pending", Json.null)
    | .materialized => ("materialized", Json.null)
    | .dead .malformed => ("dead", "malformed")
    | .dead .exhausted => ("dead", "exhausted")
  let discipline : String :=
    match e.discipline with
    | .inline => "inline"
    | .derived => "derived"
  Json.mkObj
    [("event_id", e.id), ("audit_discipline", discipline),
     ("well_formed", Json.bool e.wellFormed), ("state", state), ("dead_reason", reason),
     ("attempts", e.attempts)]

/-- An audit record as JSON. -/
def auditJson (r : AuditRow) : Json :=
  let source : String :=
    match r.source with
    | .inline => "inline"
    | .derived => "derived"
    | .deadLetter => "deadLetter"
  Json.mkObj [("mutation", r.mutation), ("source", source)]

/-- Replays outbox steps from nothing. -/
def run (j : Json) : Except String Json := do
  let tm : Timing :=
    ⟨fieldOr Nat (fieldOr Json j "timing" Json.null) "maxAttempts" Timing.standard.maxAttempts⟩
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  let deliveries := final.deliveries.reverse.map fun d =>
    Json.mkObj [("webhook", d.webhook), ("outbox_event_id", d.event)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("topology_event_outbox", listJson entryJson final.outbox),
     ("audit_log", listJson auditJson final.audit.reverse),
     ("webhook_deliveries", Json.arr deliveries.toArray),
     ("webhooks", stringsJson final.hooks.reverse)]

end Outbox

/-! ## `webhook`

```text
input:  {"backoff": [N, ...],
         "posting": {"lease": N, "postTimeout": N, "batch": N, "margin": N, "skew": N,
                     "ask": [{"claimed": N, "now": N}, ...]},
         "verify": [{"secret": S, "tolerance": N, "now": N,
                     "captured":  {"deliveryId": N, "timestamp": N, "body": S},
                     "presented": {"deliveryId": N, "timestamp": N, "body": S}}, ...],
         "timing": {"lease": N, "backoffBase": N, "backoffCap": N, "maxAttempts": N,
                    "maxClaims": N, "retention": N},
         "steps": [STEP, ...]}
STEP:   {"op": "enqueue",   "webhook": S, "event": N}
      | {"op": "claim",     "webhook": S, "event": N, "worker": S, "now": N}
      | {"op": "heartbeat", "webhook": S, "event": N, "claim": N, "now": N}
      | {"op": "fail",      "webhook": S, "event": N, "claim": N, "now": N}
      | {"op": "lapse",     "webhook": S, "event": N, "now": N}
      | {"op": "prune",     "webhook": S, "event": N, "now": N}
      | {"op": "crash",     "worker": S}
      | {"op": "post",      "webhook": S, "event": N, "claim": N}
      | {"op": "ack",       "webhook": S, "event": N, "claim": N, "now": N}
      | {"op": "delete",    "webhook": S}
      | {"op": "terminate", "webhook": S, "event": N, "now": N}
output: {"backoff_secs": [N, ...],
         "posting": {"valid": B, "may_post": [B, ...]},
         "verify": [{"timestamped": B, "body_only": B}, ...],
         "steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "webhook_deliveries": [{"webhook_id": S, "outbox_event_id": N,
                                 "state": "pending" | "delivered" | "failed",
                                 "claim_owner": S | null, "claim_expires_at": N | null,
                                 "next_attempt_at": N | null, "failure": S | null,
                                 "attempts": N, "claims": N, "finished_at": N | null}, ...],
         "posts": [{"delivery_id": {"webhook": S, "event": N}, "claim": N}, ...],
         "deleted_webhooks": [S, ...]}
```

Every part of the input is optional. `backoff_secs` is the retry delay after
each given number of failed attempts. `posting` defaults field by field to
the deployed constants; `valid` says whether they satisfy the inequalities
and each `ask` whether a worker that claimed at `claimed` may start a POST at
its reading `now`. Each `verify` entry signs `captured` with a toy keyed hash
and presents the captured tag with the `presented` message at the
subscriber's reading `now`: `timestamped` is the specification's check,
`body_only` the check of a signature over the body alone. `timing` defaults
to the webhook delivery constants. `posts` is oldest first. Reasons are the
job protocol's (see the `job` command) and `notWorkerStep`, `webhookDeleted`,
`notGranted`, `notPosted`, `alreadyDeleted`, `webhookActive`. -/

namespace Webhook

open Hub.Control.Webhook

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .job why => Reference.Coordination.Job.refusalName why
  | .notWorkerStep => "notWorkerStep"
  | .webhookDeleted => "webhookDeleted"
  | .notGranted => "notGranted"
  | .notPosted => "notPosted"
  | .alreadyDeleted => "alreadyDeleted"
  | .webhookActive => "webhookActive"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String) := do
  let op ← field String j "op"
  let delivery : Except String (String × Nat) := do
    return (← field String j "webhook", nat j "event")
  match op with
  | "enqueue" => return .enqueue (← field String j "webhook") (nat j "event")
  | "claim" => return .work (.claim (← delivery) (← field String j "worker") (nat j "now"))
  | "heartbeat" => return .work (.heartbeat (← delivery) (nat j "claim") (nat j "now"))
  | "fail" => return .work (.fail (← delivery) (nat j "claim") (nat j "now"))
  | "lapse" => return .work (.lapse (← delivery) (nat j "now"))
  | "prune" => return .work (.prune (← delivery) (nat j "now"))
  | "crash" => return .work (.crash (← field String j "worker"))
  | "post" => return .post (← delivery) (nat j "claim")
  | "ack" => return .ack (← delivery) (nat j "claim") (nat j "now")
  | "delete" => return .delete (← field String j "webhook")
  | "terminate" => return .terminate (← delivery) (nat j "now")
  | other => throw s!"unknown webhook step: {other}"

/-- The delivery state a job phase is stored as, with the phase's own
fields. -/
def phaseFields : Hub.Job.Phase String Unit → List (String × Json)
  | .blocked => [("state", "pending")]
  | .pending => [("state", "pending")]
  | .claimed owner expires =>
    [("state", "pending"), ("claim_owner", owner), ("claim_expires_at", expires)]
  | .retry after => [("state", "pending"), ("next_attempt_at", after)]
  | .succeeded _ => [("state", "delivered")]
  | .dead reason =>
    [("state", "failed"), ("failure", Reference.Coordination.Job.deathName reason)]

/-- A delivery row as JSON. -/
def rowJson (j : Row String String) : Json :=
  let described := phaseFields j.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj
    [("webhook_id", j.id.1), ("outbox_event_id", j.id.2), slot "state", slot "claim_owner",
     slot "claim_expires_at", slot "next_attempt_at", slot "failure", ("attempts", j.attempt),
     ("claims", j.claims), ("finished_at", optJson (fun (n : Nat) => n) j.finished)]

/-- The posting constants an input names, defaulting to the deployed ones. -/
def parsePosting (t : Json) : Posting :=
  { lease := fieldOr Nat t "lease" Posting.standard.lease
    postTimeout := fieldOr Nat t "postTimeout" Posting.standard.postTimeout
    batch := fieldOr Nat t "batch" Posting.standard.batch
    margin := fieldOr Nat t "margin" Posting.standard.margin
    skew := fieldOr Nat t "skew" Posting.standard.skew }

/-- Whether posting constants satisfy the inequalities, by evaluating
them. -/
def postingValid (tm : Posting) : Bool :=
  decide (0 < tm.batch) && decide (tm.batch * tm.postTimeout + tm.margin ≤ tm.lease) &&
    decide (tm.skew ≤ tm.margin)

/-- A message from JSON. -/
def parseMessage (j : Json) : Message String :=
  ⟨nat j "deliveryId", nat j "timestamp", fieldOr String j "body" ""⟩

/-- A toy keyed hash over the signed fields, standing in for HMAC-SHA256. -/
def toyMac (secret : String) (m : Message String) : Nat :=
  (hash s!"{secret}/{m.deliveryId}/{m.timestamp}/{m.body}").toNat

/-- A toy keyed hash over the body alone. -/
def toyBodyMac (secret body : String) : Nat :=
  (hash s!"{secret}/{body}").toNat

/-- One signature question answered by the model's two checks. -/
def verifyJson (j : Json) : Json :=
  let secret := fieldOr String j "secret" ""
  let captured := parseMessage (fieldOr Json j "captured" Json.null)
  let presented := parseMessage (fieldOr Json j "presented" Json.null)
  Json.mkObj
    [("timestamped",
      Json.bool (verify (toyMac secret) (nat j "tolerance") (nat j "now")
        ⟨presented, toyMac secret captured⟩)),
     ("body_only",
      Json.bool (verifyBodyOnly (toyBodyMac secret) ⟨presented, toyBodyMac secret captured.body⟩))]

/-- Answers the pure questions and replays delivery steps. -/
def run (j : Json) : Except String Json := do
  let posting := fieldOr Json j "posting" Json.null
  let tmPost := parsePosting posting
  let mayPosts := (items posting "ask").map fun ask =>
    Json.bool (mayPost tmPost (nat ask "now") (nat ask "claimed" + tmPost.lease))
  let tm := Reference.Coordination.Job.parseTiming j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  let posts := final.posts.reverse.map fun p =>
    Json.mkObj
      [("delivery_id", Json.mkObj [("webhook", p.delivery.1), ("event", p.delivery.2)]),
       ("claim", p.claim)]
  return Json.mkObj
    [("backoff_secs", natsJson ((nats j "backoff").map backoffSecs)),
     ("posting",
      Json.mkObj
        [("valid", Json.bool (postingValid tmPost)), ("may_post", Json.arr mayPosts.toArray)]),
     ("verify", listJson verifyJson (items j "verify")),
     ("steps", listJson (outcomeJson refusalName) outcomes),
     ("webhook_deliveries", listJson rowJson final.jobs.jobs),
     ("posts", Json.arr posts.toArray),
     ("deleted_webhooks", stringsJson final.deleted.reverse)]

end Webhook

/-! ## `quota`

```text
input:  {"caps": [{"meter": S, "cap": N}, ...], "steps": [STEP, ...]}
STEP:   {"op": "charge",  "meter": S, "id": N, "amount": N}
      | {"op": "reserve", "meter": S, "id": N, "amount": N, "expires": N}
      | {"op": "commit",  "id": N}
      | {"op": "release", "id": N}
      | {"op": "reap",    "id": N, "now": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "org_usage": [{"meter": S, "used": N, "cap": N | null, "owed": N}, ...],
         "charges": [{"id": N, "meter": S, "amount": N, "reserved_until": N | null}, ...]}
```

A meter not listed in `caps` is unlimited. `amount` defaults to one, which is
a counted row. `org_usage` lists every meter the input names: `used` is the
usage counter row and `owed` the sum of the live charges, which the model
proves equal. `charges` is oldest first. Reasons are `duplicateCharge`,
`overCap`, `noSuchCharge`, `notReserved`, `notExpired`. -/

namespace Quota

open Hub.Control.Quota

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .duplicateCharge => "duplicateCharge"
  | .overCap => "overCap"
  | .noSuchCharge => "noSuchCharge"
  | .notReserved => "notReserved"
  | .notExpired => "notExpired"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String) := do
  let op ← field String j "op"
  let amount := fieldOr Nat j "amount" 1
  match op with
  | "charge" => return .charge (← field String j "meter") (nat j "id") amount
  | "reserve" => return .reserve (← field String j "meter") (nat j "id") amount (nat j "expires")
  | "commit" => return .commit (nat j "id")
  | "release" => return .release (nat j "id")
  | "reap" => return .reap (nat j "id") (nat j "now")
  | other => throw s!"unknown quota step: {other}"

/-- Replays quota steps from nothing charged. -/
def run (j : Json) : Except String Json := do
  let capList ← (items j "caps").mapM fun c => do
    return ((← field String c "meter"), nat c "cap")
  let caps : String → Option Nat := fun meter => capList.lookup meter
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace caps State.initial events
  let meters := (capList.map (·.1) ++ events.filterMap fun
    | .charge meter _ _ => some meter
    | .reserve meter _ _ _ => some meter
    | _ => none).eraseDups
  let usage := meters.map fun (meter : String) =>
    Json.mkObj
      [("meter", meter), ("used", final.usage meter),
       ("cap", optJson (fun (n : Nat) => n) (caps meter)), ("owed", owed final.charges meter)]
  let charges := final.charges.reverse.map fun c =>
    Json.mkObj
      [("id", c.id), ("meter", c.meter), ("amount", c.amount),
       ("reserved_until", optJson (fun (n : Nat) => n) c.reservedUntil)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("org_usage", Json.arr usage.toArray), ("charges", Json.arr charges.toArray)]

end Quota

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("plan-apply", PlanApply.run), ("topology-operation", TopologyOperation.run),
   ("revision", Revision.run), ("outbox", Outbox.run), ("webhook", Webhook.run),
   ("quota", Quota.run)]

end Reference.Control
