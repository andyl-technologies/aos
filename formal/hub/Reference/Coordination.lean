import Hub.Clock
import Hub.Lease
import Hub.Epoch
import Hub.Job
import Hub.Lease.Timed
import Hub.Job.Scheduled
import Hub.Clock.Deployment
import Reference.Json
import Reference.Run

/-!
# Reference commands: coordination

`lease`, `epoch`, and `job`: the three coordination patterns every Hub
controller instantiates. `lease-timed` and `job-timed` run the lease and the
job table beside the actors' clocks, so a vector can state when a takeover or
a retry becomes possible; `clock-skew` checks a deployment's skew bound. Each
command replays a list of steps from an initial
state through the model's own `trace`, and prints for every step whether the
model accepted it (and the reason if not), then the final state. A refused
step changes nothing and the replay continues, so one vector can show a stale
actor being refused and the work carrying on.

Actors, tokens, objects, jobs, workers, and values are strings. Every clock
reading is the reading of the actor taking the step, given in the step as
`now`; the first three commands keep no clock of their own, and the timed
commands keep one clock per actor and take no readings from the input.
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

/-! ## Clocks for the timed commands -/

/-- The clocks an input names: each listed actor's reading, and zero for
every other actor. -/
def parseClocks (j : Json) : Hub.Clock.Clocks String :=
  let listed := (items j "clocks").filterMap fun entry =>
    (fieldOpt String entry "actor").map fun actor => (actor, nat entry "reading")
  fun actor => (listed.lookup actor).getD 0

/-- The actors an input's `clocks` field names. -/
def clockActors (j : Json) : List String :=
  (items j "clocks").filterMap fun entry => fieldOpt String entry "actor"

/-- The readings of the named actors as JSON. -/
def clocksJson (clocks : Hub.Clock.Clocks String) (actors : List String) : Json :=
  listJson (fun actor => Json.mkObj [("actor", Json.str actor), ("reading", clocks actor)]) actors

/-! ## `lease-timed`

```text
input:  {"timing": {"ttl": N, "heartbeat": N, "margin": N, "skew": N},
         "resource": S,
         "clocks": [{"actor": S, "reading": N}, ...],
         "steps": [STEP, ...],
         "ask": [{"actor": S}, ...]}
STEP:   {"op": "elapse", "seconds": N}
      | any step of `lease`, without `now`
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "holder": {"token": S, "expires": N} | null,
         "generation": N,
         "resource": S,
         "clocks": [{"actor": S, "reading": N}, ...],
         "answers": [{"actor": S, "reading": N, "holds": B, "mayAcquire": B,
                      "remaining": N, "turn": "time" | "acquirer"}, ...]}
```

The lease of `Hub.Lease` run beside one clock per actor
(`Hub.Lease.Timed`). `clocks` gives each actor's reading at the start; an
actor not listed starts at zero, and readings that differ model skew. A lease
step carries no reading: the model stamps it with its actor's clock.
`elapse` advances every clock. Each entry of `ask` is answered from the final
state for one actor: its reading, whether its token is current, whether the
lease is expired by its clock (`mayAcquire`), the seconds until it is
(`remaining`), and whose turn the takeover argument says it is. Reasons are
those of `lease`. -/
namespace LeaseTimed

open Hub.Lease

/-- One move of the input. -/
def parseMove (j : Json) : Except String (Timed.Move String String String) := do
  match fieldOr String j "op" "" with
  | "elapse" => return .elapse (nat j "seconds")
  | _ => return .act (← Lease.parseStep j)

/-- The actor of a move, if it has one. -/
def actorOf : Timed.Move String String String → Option String
  | .act e => some (Lease.actorOf e)
  | .elapse _ => none

/-- The name of a fair actor. -/
def actorName : Timed.Actor → String
  | .time => "time"
  | .acquirer => "acquirer"

/-- The takeover questions for one actor. -/
def answerJson (s : Timed.Sys String String String) (ask : Json) : Except String Json := do
  let actor ← field String ask "actor"
  return Json.mkObj
    [("actor", actor),
     ("reading", s.clocks actor),
     ("holds", Json.bool (holds s.lease actor)),
     ("mayAcquire", Json.bool (lapsed (s.clocks actor) s.lease.holder)),
     ("remaining", Timed.remaining actor s),
     ("turn", actorName (Timed.turn actor s))]

/-- Replays lease steps and the passage of time beside the actors' clocks. -/
def run (j : Json) : Except String Json := do
  let tm := Lease.parseTiming j
  let moves ← (items j "steps").mapM parseMove
  let start : Timed.Sys String String String :=
    ⟨State.initial (fieldOr String j "resource" ""), parseClocks j⟩
  let (outcomes, final) := Timed.trace tm start moves
  let actors := (clockActors j ++ moves.filterMap actorOf).eraseDups
  let answers ← (items j "ask").mapM (answerJson final)
  return Json.mkObj
    [("steps", listJson (outcomeJson Lease.refusalName) outcomes),
     ("holder", optJson Lease.claimJson final.lease.holder),
     ("generation", final.lease.generation),
     ("resource", final.lease.resource),
     ("clocks", clocksJson final.clocks actors),
     ("answers", Json.arr answers.toArray)]

end LeaseTimed

/-! ## `job-timed`

```text
input:  {"timing": {...as for `job`...},
         "clocks": [{"actor": S, "reading": N}, ...],
         "steps": [STEP, ...],
         "ask": [{"id": S, "worker": S}, ...]}
STEP:   {"op": "elapse", "seconds": N}
      | any step of `job`, without `now`, with an optional "by": S
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "jobs": [JOB, ...],
         "clocks": [{"actor": S, "reading": N}, ...],
         "answers": [{"id": S, "worker": S, "reading": N, "claimable": B,
                      "rank": [N, N], "turn": "time" | "claimer" | "resolver" | null}, ...]}
```

The job table of `Hub.Job` run beside one clock per worker
(`Hub.Job.Timed`). A step carries no reading: a claim is stamped with the
claiming worker's clock and every other step with the clock of the process
named by `by` (default `"scheduler"`). `elapse` advances every clock. `JOB`
is as for `job`. Each entry of `ask` is answered from the final state for one
job and one worker: the worker's reading, whether the job is claimable by
that reading, the job's measure on that clock, and whose turn the completion
argument says it is (`null` when the job is absent, blocked, or finished).
Reasons are those of `job`. -/
namespace JobTimed

open Hub.Job

/-- One move of the input. -/
def parseMove (j : Json) : Except String (Timed.Move String String String String) := do
  match fieldOr String j "op" "" with
  | "elapse" => return .elapse (nat j "seconds")
  | _ => return .act (fieldOr String j "by" "scheduler") (← Job.parseStep j)

/-- The processes a move names. -/
def actorsOf : Timed.Move String String String String → List String
  | .act actor (.claim _ worker _) => [worker, actor]
  | .act actor _ => [actor]
  | .elapse _ => []

/-- The name of a fair actor. -/
def actorName : Timed.Actor → String
  | .time => "time"
  | .claimer => "claimer"
  | .resolver => "resolver"

/-- The completion questions for one job and one worker. -/
def answerJson (tm : Timing) (s : Timed.Sys String String String String) (ask : Json) :
    Except String Json := do
  let id ← field String ask "id"
  let worker ← field String ask "worker"
  let measure := Timed.rank tm id worker s
  return Json.mkObj
    [("id", id),
     ("worker", worker),
     ("reading", s.clocks worker),
     ("claimable",
       Json.bool (((s.table.find id).map (claimable tm (s.clocks worker))).getD false)),
     ("rank", Json.arr #[measure.1, measure.2]),
     ("turn", optJson (fun actor => Json.str (actorName actor)) (Timed.next tm id worker s))]

/-- Replays job steps and the passage of time beside the workers' clocks. -/
def run (j : Json) : Except String Json := do
  let tm := Job.parseTiming j
  let moves ← (items j "steps").mapM parseMove
  let start : Timed.Sys String String String String := ⟨State.initial, parseClocks j⟩
  let (outcomes, final) := Timed.trace tm start moves
  let actors := (clockActors j ++ (moves.map actorsOf).flatten).eraseDups
  let answers ← (items j "ask").mapM (answerJson tm final)
  return Json.mkObj
    [("steps", listJson (outcomeJson Job.refusalName) outcomes),
     ("jobs", listJson Job.jobJson final.table.jobs),
     ("clocks", clocksJson final.clocks actors),
     ("answers", Json.arr answers.toArray)]

end JobTimed

/-! ## `clock-skew`

```text
input:  {"bound": N,
         "lease": {"ttl": N, "heartbeat": N, "margin": N, "skew": N},
         "job": {...as the `timing` of `job`...},
         "effect": {"providerTimeout": N, "continuation": N, "dispatchLag": N, "callLag": N},
         "areas": [{"name": S, "constant": N, "kind": "assumes" | "establishes"}, ...]}
output: {"bound": N,
         "valid": B,
         "violations": [S, ...],
         "areas": [{"name": S, "kind": S, "constant": N, "consistent": B}, ...]}
```

Checks a deployment's skew bound against its lease, job, and settlement
timings (`Hub.Clock.Skew.violations`), and each area's own skew constant
against the bound. Every field defaults to the deployed value: `bound` to
`Hub.Clock.Skew.standard`, `lease` to the controller lease, `job` to webhook
deliveries, `effect` to the standard settlement timing. An area that
`assumes` its constant is consistent when the constant is at least the bound;
one that `establishes` it, when it is at most the bound. Violations are
`leaseSkewDiffers`, `marginTooSmall`, `scheduleTooTight`, `claimTooShort`,
`backoffTooShort`, `settlementTooSoon`, and `receiptTooSoon`. -/
namespace ClockSkew

open Hub.Clock

/-- The name of a violation. -/
def violationName : Violation → String
  | .leaseSkewDiffers => "leaseSkewDiffers"
  | .marginTooSmall => "marginTooSmall"
  | .scheduleTooTight => "scheduleTooTight"
  | .claimTooShort => "claimTooShort"
  | .backoffTooShort => "backoffTooShort"
  | .settlementTooSoon => "settlementTooSoon"
  | .receiptTooSoon => "receiptTooSoon"

/-- The settlement timing an input names, defaulting to the standard one. -/
def parseEffect (j : Json) : Hub.Effect.Timing :=
  let t := fieldOr Json j "effect" Json.null
  { providerTimeout := fieldOr Nat t "providerTimeout" Hub.Effect.Timing.standard.providerTimeout
    continuation := fieldOr Nat t "continuation" Hub.Effect.Timing.standard.continuation
    dispatchLag := fieldOr Nat t "dispatchLag" Hub.Effect.Timing.standard.dispatchLag
    callLag := fieldOr Nat t "callLag" Hub.Effect.Timing.standard.callLag }

/-- One area's constant checked against the bound. -/
def areaJson (k : Skew) (area : Json) : Except String Json := do
  let name ← field String area "name"
  let kind ← field String area "kind"
  let constant := nat area "constant"
  let consistent ← match kind with
    | "assumes" => pure (decide (k.Assumes constant))
    | "establishes" => pure (decide (k.Establishes constant))
    | other => throw s!"unknown area kind: {other}"
  return Json.mkObj
    [("name", name), ("kind", kind), ("constant", constant), ("consistent", Json.bool consistent)]

/-- Checks a skew bound against the shared timings and the areas' constants. -/
def run (j : Json) : Except String Json := do
  let k : Skew := ⟨fieldOr Nat j "bound" Skew.standard.bound⟩
  let lease := Lease.parseTiming (Json.mkObj [("timing", fieldOr Json j "lease" Json.null)])
  let job := Job.parseTiming (Json.mkObj [("timing", fieldOr Json j "job" Json.null)])
  let violations := k.violations lease job (parseEffect j)
  let areas ← (items j "areas").mapM (areaJson k)
  return Json.mkObj
    [("bound", k.bound),
     ("valid", Json.bool (decide (violations = []))),
     ("violations", listJson (fun v => Json.str (violationName v)) violations),
     ("areas", Json.arr areas.toArray)]

end ClockSkew

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("lease", Lease.run), ("epoch", Epoch.run), ("job", Job.run),
   ("lease-timed", LeaseTimed.run), ("job-timed", JobTimed.run), ("clock-skew", ClockSkew.run)]

end Reference.Coordination
