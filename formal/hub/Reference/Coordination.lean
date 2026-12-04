import Hub.Clock
import Hub.Lease
import Hub.Epoch
import Hub.Job
import Reference.Json
import Reference.Run

/-!
# Reference commands: coordination

`lease`, `epoch`, and `job`: the three coordination patterns every Hub
controller instantiates. Each command replays a list of steps from an initial
state through the model's own `trace`, and prints for every step whether the
model accepted it (and the reason if not), then the final state. A refused
step changes nothing and the replay continues, so one vector can show a stale
actor being refused and the work carrying on.

Actors, tokens, objects, jobs, workers, and values are strings. Every clock
reading is the reading of the actor taking the step, given in the step as
`now`; the commands keep no clock of their own.
-/

open Lean

namespace Reference.Coordination

/-- A step's outcome: accepted, or refused with the model's reason. -/
def outcomeJson {ε : Type} (name : ε → String) : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (name why))]

/-- A list of strings as a JSON array. -/
def stringsJson (values : List String) : Json :=
  listJson Json.str values

/-- A list-of-strings field; absent means empty. -/
def strings (j : Json) (key : String) : List String :=
  fieldOr (List String) j key []

/-! ## `lease`

```text
input:  {"timing": {"ttl": N, "heartbeat": N, "margin": N, "skew": N},
         "resource": S,
         "steps": [STEP, ...],
         "ask": [{"actor": S, "now": N, "budget": N}, ...]}
STEP:   {"op": "acquire", "actor": S, "now": N, "token": S}
      | {"op": "renew",   "actor": S, "now": N}
      | {"op": "write",   "actor": S, "now": N, "value": S}
      | {"op": "release", "actor": S}
      | {"op": "crash",   "actor": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "holder": {"token": S, "expires": N} | null,
         "generation": N,
         "resource": S,
         "memory": [{"actor": S, "token": S, "expires": N}, ...],
         "log": [{"actor": S, "token": S, "generation": N, "value": S}, ...],
         "answers": [{"actor": S, "holds": B, "mayAct": B, "mayStart": B, "mustRenew": B}, ...]}
```

`timing` defaults field by field to the controller lease; `resource` is the
protected value before any write and defaults to the empty string. The replay
starts from a lease nobody has held. `memory` lists, for each actor named in
a step, the claim it remembers, if any. `log` is every committed write,
oldest first. Each entry of `ask` is answered from the final state: whether
the actor's token is current, and what the acting rule says at the reading
`now` for an effect of `budget` seconds (`mayAct`, `mayStart`, `mustRenew`
are false for an actor that remembers no claim). Reasons are `held`,
`tokenReused`, `notHolding`, and `superseded`. -/

namespace Lease

open Hub.Lease

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .held => "held"
  | .tokenReused => "tokenReused"
  | .notHolding => "notHolding"
  | .superseded => "superseded"

/-- The timing an input names, defaulting to the controller lease. -/
def parseTiming (j : Json) : Timing :=
  let t := fieldOr Json j "timing" Json.null
  { ttl := fieldOr Nat t "ttl" Timing.controller.ttl
    heartbeat := fieldOr Nat t "heartbeat" Timing.controller.heartbeat
    margin := fieldOr Nat t "margin" Timing.controller.margin
    skew := fieldOr Nat t "skew" Timing.controller.skew }

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  match op with
  | "acquire" => return .acquire (← field String j "actor") (nat j "now") (← field String j "token")
  | "renew" => return .renew (← field String j "actor") (nat j "now")
  | "write" => return .write (← field String j "actor") (nat j "now") (← field String j "value")
  | "release" => return .release (← field String j "actor")
  | "crash" => return .crash (← field String j "actor")
  | other => throw s!"unknown lease step: {other}"

/-- The actor taking a step. -/
def actorOf : Event String String String → String
  | .acquire a _ _ => a
  | .renew a _ => a
  | .write a _ _ => a
  | .release a => a
  | .crash a => a

/-- A claim as JSON. -/
def claimJson (c : Claim String) : Json :=
  Json.mkObj [("token", c.token), ("expires", c.expires)]

/-- A committed write as JSON. -/
def commitJson (c : Commit String String String) : Json :=
  Json.mkObj [("actor", c.actor), ("token", c.token), ("generation", c.generation),
    ("value", c.value)]

/-- The acting rule's answers for one actor at one reading. -/
def answerJson (tm : Timing) (s : State String String String) (ask : Json) :
    Except String Json := do
  let actor ← field String ask "actor"
  let now := nat ask "now"
  let budget := nat ask "budget"
  let remembered := s.memory actor
  let rule (test : Nat → Bool) : Bool := (remembered.map fun c => test c.expires).getD false
  return Json.mkObj
    [("actor", actor),
     ("holds", Json.bool (holds s actor)),
     ("mayAct", Json.bool (rule (mayAct tm now))),
     ("mayStart", Json.bool (rule (mayStart tm now budget))),
     ("mustRenew", Json.bool (rule (mustRenew tm now)))]

/-- Replays lease steps and answers the acting-rule questions. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let events ← (items j "steps").mapM parseStep
  let start : State String String String := State.initial (fieldOr String j "resource" "")
  let (outcomes, final) := trace tm start events
  let actors := (events.map actorOf).eraseDups
  let memory := actors.filterMap fun a =>
    (final.memory a).map fun c =>
      Json.mkObj [("actor", a), ("token", c.token), ("expires", c.expires)]
  let answers ← (items j "ask").mapM (answerJson tm final)
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("holder", optJson claimJson final.holder),
     ("generation", final.generation),
     ("resource", final.resource),
     ("memory", Json.arr memory.toArray),
     ("log", listJson commitJson final.log.reverse),
     ("answers", Json.arr answers.toArray)]

end Lease

/-! ## `epoch`

```text
input:  {"state": {"epoch": N, "stored": [S, ...], "referenced": [S, ...]},
         "steps": [STEP, ...]}
STEP:   {"op": "mutate",  "change": CHANGE, "expect": N | null}
      | {"op": "quiet",   "change": CHANGE}
      | {"op": "capture", "collector": S}
      | {"op": "plan",    "collector": S, "delete": [S, ...]}
      | {"op": "apply",   "collector": S}
      | {"op": "crash",   "collector": S}
CHANGE: {"kind": "put" | "ref" | "unref", "object": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "epoch": N,
         "stored": [S, ...],
         "referenced": [S, ...],
         "captures": [{"collector": S, "epoch": N, "plan": [S, ...] | null}, ...],
         "applied": [{"collector": S, "epoch": N, "plan": [S, ...], "valid": B}, ...]}
```

The resource is the sweep of `Hub.Epoch.Sweep`: objects that exist, objects
something refers to, and plans that delete objects. `state` gives the store
and epoch the replay starts from; absent fields are empty or zero. `mutate`
bumps the epoch, and with `expect` also compares it. `quiet` leaves the epoch
alone and is accepted only for `unref`. `plan` is accepted only if the plan
deletes nothing referenced at that moment. `captures` lists, for each
collector named in a step, the capture it still holds. `applied` is every
applied plan, oldest first. Reasons are `staleEpoch`, `mustBump`,
`noCapture`, `noPlan`, and `planInvalid`. -/

namespace Epoch

open Hub.Epoch

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .staleEpoch => "staleEpoch"
  | .mustBump => "mustBump"
  | .noCapture => "noCapture"
  | .noPlan => "noPlan"
  | .planInvalid => "planInvalid"

/-- A writer's mutation. -/
def parseChange (j : Json) : Except String (Sweep.Change String) := do
  let kind ← field String j "kind"
  let object ← field String j "object"
  match kind with
  | "put" => return .put object
  | "ref" => return .ref object
  | "unref" => return .unref object
  | other => throw s!"unknown change: {other}"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event (Sweep.Change String) (List String) String) := do
  let op ← field String j "op"
  match op with
  | "mutate" => return .mutate (← parseChange (← field Json j "change")) (fieldOpt Nat j "expect")
  | "quiet" => return .quiet (← parseChange (← field Json j "change"))
  | "capture" => return .capture (← field String j "collector")
  | "plan" => return .plan (← field String j "collector") (strings j "delete")
  | "apply" => return .apply (← field String j "collector")
  | "crash" => return .crash (← field String j "collector")
  | other => throw s!"unknown epoch step: {other}"

/-- The collector taking a step, if it is a collector's step. -/
def collectorOf : Event (Sweep.Change String) (List String) String → Option String
  | .capture c => some c
  | .plan c _ => some c
  | .apply c => some c
  | .crash c => some c
  | _ => none

/-- An applied plan as JSON. -/
def appliedJson (a : Applied String (List String)) : Json :=
  Json.mkObj [("collector", a.collector), ("epoch", a.epoch), ("plan", stringsJson a.plan),
    ("valid", Json.bool a.valid)]

/-- Replays writer and collector steps over the sweep. -/
def run (j : Json) : Except String Json := do
  let given := fieldOr Json j "state" Json.null
  let events ← (items j "steps").mapM parseStep
  let start : State (Sweep.Store String) (List String) String :=
    { State.initial ⟨strings given "stored", strings given "referenced"⟩ with
      epoch := nat given "epoch" }
  let (outcomes, final) := trace Sweep.system Sweep.quiet start events
  let collectors := (events.filterMap collectorOf).eraseDups
  let captures := collectors.filterMap fun c =>
    (final.captures c).map fun cap =>
      Json.mkObj [("collector", c), ("epoch", cap.epoch), ("plan", optJson stringsJson cap.plan)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("epoch", final.epoch),
     ("stored", stringsJson final.resource.stored),
     ("referenced", stringsJson final.resource.referenced),
     ("captures", Json.arr captures.toArray),
     ("applied", listJson appliedJson final.applied.reverse)]

end Epoch

/-! ## `job`

```text
input:  {"timing": {"lease": N, "backoffBase": N, "backoffCap": N, "maxAttempts": N,
                    "maxClaims": N, "retention": N},
         "steps": [STEP, ...]}
STEP:   {"op": "submit",    "id": S, "payload": S, "needs": [S, ...]}
      | {"op": "release",   "id": S}
      | {"op": "claim",     "id": S, "worker": S, "now": N}
      | {"op": "heartbeat", "id": S, "claim": N, "now": N}
      | {"op": "complete",  "id": S, "claim": N, "result": S, "now": N}
      | {"op": "fail",      "id": S, "claim": N, "now": N}
      | {"op": "lapse",     "id": S, "now": N}
      | {"op": "cascade",   "id": S, "now": N}
      | {"op": "abandon",   "id": S, "now": N}
      | {"op": "prune",     "id": S, "now": N}
      | {"op": "crash",     "worker": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "jobs": [JOB, ...]}
JOB:    {"id": S, "payload": S, "needs": [S, ...],
         "phase": "blocked" | "pending" | "claimed" | "retry" | "succeeded" | "dead",
         "owner": S | null, "expires": N | null,
         "after": N | null,
         "result": S | null,
         "reason": "exhausted" | "abandoned" | "upstream" | null,
         "attempt": N, "claims": N, "finished": N | null,
         "request": {"job": S, "attempt": N}}
```

`timing` defaults field by field to the webhook delivery constants. The
replay starts from an empty table. `claim` in an owner step is the claim
number the worker was given, which is the job's `claims` value after its
claim was accepted. `owner` and `expires` are set while claimed, `after`
while waiting to retry, `result` when succeeded, `reason` when dead.
`request` is the identity the current attempt presents to its receiver.
Reasons are `duplicateJob`, `unknownPrerequisite`, `noSuchJob`, `notBlocked`,
`prerequisitePending`, `prerequisiteDead`, `prerequisitesAlive`,
`notClaimable`, `notDue`, `stillClaimed`, `claimsExhausted`, `superseded`,
`notClaimed`, `reclaimable`, `alreadyTerminal`, `notTerminal`, `retained`,
and `stillReferenced`. -/

namespace Job

open Hub.Job

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .duplicateJob => "duplicateJob"
  | .unknownPrerequisite => "unknownPrerequisite"
  | .noSuchJob => "noSuchJob"
  | .notBlocked => "notBlocked"
  | .prerequisitePending => "prerequisitePending"
  | .prerequisiteDead => "prerequisiteDead"
  | .prerequisitesAlive => "prerequisitesAlive"
  | .notClaimable => "notClaimable"
  | .notDue => "notDue"
  | .stillClaimed => "stillClaimed"
  | .claimsExhausted => "claimsExhausted"
  | .superseded => "superseded"
  | .notClaimed => "notClaimed"
  | .reclaimable => "reclaimable"
  | .alreadyTerminal => "alreadyTerminal"
  | .notTerminal => "notTerminal"
  | .retained => "retained"
  | .stillReferenced => "stillReferenced"

/-- The timing an input names, defaulting to webhook deliveries. -/
def parseTiming (j : Json) : Timing :=
  let t := fieldOr Json j "timing" Json.null
  { lease := fieldOr Nat t "lease" Timing.webhook.lease
    backoffBase := fieldOr Nat t "backoffBase" Timing.webhook.backoffBase
    backoffCap := fieldOr Nat t "backoffCap" Timing.webhook.backoffCap
    maxAttempts := fieldOr Nat t "maxAttempts" Timing.webhook.maxAttempts
    maxClaims := fieldOr Nat t "maxClaims" Timing.webhook.maxClaims
    retention := fieldOr Nat t "retention" Timing.webhook.retention }

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String String) := do
  let op ← field String j "op"
  match op with
  | "submit" =>
    return .submit (← field String j "id") (fieldOr String j "payload" "") (strings j "needs")
  | "release" => return .release (← field String j "id")
  | "claim" => return .claim (← field String j "id") (← field String j "worker") (nat j "now")
  | "heartbeat" => return .heartbeat (← field String j "id") (nat j "claim") (nat j "now")
  | "complete" =>
    return .complete (← field String j "id") (nat j "claim") (← field String j "result")
      (nat j "now")
  | "fail" => return .fail (← field String j "id") (nat j "claim") (nat j "now")
  | "lapse" => return .lapse (← field String j "id") (nat j "now")
  | "cascade" => return .cascade (← field String j "id") (nat j "now")
  | "abandon" => return .abandon (← field String j "id") (nat j "now")
  | "prune" => return .prune (← field String j "id") (nat j "now")
  | "crash" => return .crash (← field String j "worker")
  | other => throw s!"unknown job step: {other}"

/-- The name of a reason for being dead. -/
def deathName : Death → String
  | .exhausted => "exhausted"
  | .abandoned => "abandoned"
  | .upstream => "upstream"

/-- A phase as the fields that describe it; the rest are `null`. -/
def phaseFields : Phase String String → List (String × Json)
  | .blocked => [("phase", "blocked")]
  | .pending => [("phase", "pending")]
  | .claimed owner expires => [("phase", "claimed"), ("owner", owner), ("expires", expires)]
  | .retry after => [("phase", "retry"), ("after", after)]
  | .succeeded result => [("phase", "succeeded"), ("result", result)]
  | .dead reason => [("phase", "dead"), ("reason", deathName reason)]

/-- A job row as JSON, with every phase-specific field present. -/
def jobJson (j : Hub.Job.Job String String String String) : Json :=
  let described := phaseFields j.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj
    [("id", j.id), ("payload", j.payload), ("needs", stringsJson j.needs),
     slot "phase", slot "owner", slot "expires", slot "after", slot "result", slot "reason",
     ("attempt", j.attempt), ("claims", j.claims),
     ("finished", optJson (fun (n : Nat) => n) j.finished),
     ("request", Json.mkObj [("job", j.request.1), ("attempt", j.request.2)])]

/-- Replays job steps from an empty table. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("jobs", listJson jobJson final.jobs)]

end Job

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("lease", Lease.run), ("epoch", Epoch.run), ("job", Job.run)]

end Reference.Coordination
