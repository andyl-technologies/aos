import Hub.Lifecycle.Fleet
import Hub.Lifecycle.RestoreSystem
import Reference.LifecycleDurable

/-!
# Reference commands: Lifecycle, the composed machines

`restore-system` and `schema-fleet`: the restore that installs data, lease,
epoch, and job table in one step, and the schema machine joined with the
registration machine.

Both replay their steps through the model's `trace`: a refused step changes
nothing and the run goes on. A refusal names the part that refused.
-/

open Lean Hub.Lifecycle

namespace Reference.Lifecycle

/-- The verdict of one replayed step, naming the part that refused. -/
def partVerdictJson : Option (String × String) → Json
  | none => Json.mkObj [("accepted", toJson true)]
  | some (part, why) =>
    Json.mkObj [("accepted", toJson false), ("part", part), ("reason", why)]

/-! ## `restore-system`

```text
input:  {"release": {"oldest": N, "newest": N}, "resource": [N, ...],
         "rules": "strict" | "leaseUnfloored" | "epochUnfloored" | "jobsUnstamped",
         "steps": [STEP, ...]}
STEP:   {"part": "data", ...}   a step of `restore-reconcile`, except capture and restore
      | {"part": "lease", ...}  a lease step of `restore-coordination`, except restore
      | {"part": "epoch", ...}  an epoch step of `restore-coordination`, except restore
      | {"part": "job", ...}    a job step of `restore-coordination`, except capture and restore
      | {"op": "capture", "deployment": N}
      | {"op": "restore", "snapshot": N, "leaseFloor": N, "epochFloor": N}
output: {"steps": [{"accepted": true}
                   | {"accepted": false, "part": "data" | "whole" | "lease" | "epoch" | "job",
                      "reason": R}, ...],
         "backups": N,
         "data": {"current": N, "store": [N, ...], "published": [N, ...], "pointer": N | null,
                  "writes": [N, ...], "executions": [{"job": N, "object": N}, ...],
                  "deployments": [DEPLOYMENT, ...]},
         "lease": {"holder": null | {"token": N, "expires": N}, "generation": N, "resource": N,
                   "log": [{"actor": N, "token": N, "generation": N, "value": N}, ...]},
         "epoch": {"resource": [N, ...], "epoch": N,
                   "applied": [{"collector": N, "epoch": N, "plan": N, "valid": B}, ...]},
         "jobs": {"incarnation": N,
                  "jobs": [{"id": N, "phase": S, "owner": N | null, "claims": N,
                            "recorded": [N, ...]}, ...]}}
```

The replay starts from one deployment at the release's newest generation,
with a free lease, the resource referencing `resource`, and an empty job
table. `release` defaults to generation zero only. `DEPLOYMENT` is as in
`restore-reconcile`. A `restore` installs backup `snapshot` whole: the data
under a new incarnation and reconciling, the lease vacated with its
generation raised to `leaseFloor`, the epoch above `epochFloor`, the job
table under the new incarnation. Under `leaseUnfloored`, `epochUnfloored`,
or `jobsUnstamped` the restore treats the other rows and installs the named
one as the backup has it. Logs are newest first. -/

namespace SystemReplay

open Hub.Lifecycle.RestoreSystem

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  match fieldOr String j "part" "whole" with
  | "data" => return .data (← ReconcileReplay.eventOf j)
  | "lease" =>
    match ← Coordination.leaseEventOf j with
    | .lease e => return .lease e
    | .restore _ _ => throw "a lease is restored by the whole restore"
  | "epoch" =>
    match ← Coordination.epochEventOf j with
    | .epoch e => return .epoch e
    | .restore _ _ => throw "an epoch is restored by the whole restore"
  | "job" =>
    match ← Coordination.jobEventOf j with
    | .job stamp e => return .job stamp e
    | _ => throw "a job table is captured and restored by the whole steps"
  | "whole" =>
    match ← field String j "op" with
    | "capture" => return .capture (nat j "deployment")
    | "restore" => return .restore (nat j "snapshot") (nat j "leaseFloor") (nat j "epochFloor")
    | other => throw s!"unknown op {other}"
  | other => throw s!"unknown part {other}"

/-- The part and the name of a refusal. -/
def reasonOf : Refusal → String × String
  | .data why => ("data", reasonName why)
  | .notSeparate => ("whole", "notSeparate")
  | .noSuchBackup => ("whole", "noSuchBackup")
  | .lease why => ("lease", Coordination.leaseReason why)
  | .epoch why => ("epoch", Coordination.epochReason why)
  | .job why => ("job", Coordination.jobReason why)

/-- The verdict when the restore treats only some rows: the specified reason
where there is one. -/
def partialCheck (f : Floors) (cfg : Config) (s : State) (e : Event) : Option (String × String) :=
  if permitWith f cfg s e then none
  else
    match check cfg s e with
    | some why => some (reasonOf why)
    | none => some ("whole", "refused")

/-- The rows a restore treats under the named rules. -/
def floorsOf : String → Floors
  | "leaseUnfloored" => ⟨false, true, true⟩
  | "epochUnfloored" => ⟨true, false, true⟩
  | "jobsUnstamped" => ⟨true, true, false⟩
  | _ => ⟨true, true, true⟩

/-- The `restore-system` command. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM eventOf
  let cfg : Config :=
    { Config.standard with release := ReconcileReplay.releaseOf (sub j "release") }
  let start := State.initial cfg.release (nats j "resource")
  let rules := rulesOf j
  let (verdicts, final) :=
    if rules = "strict" then
      trace (fun s e => (check cfg s e).map reasonOf) (apply cfg) start events
    else trace (partialCheck (floorsOf rules) cfg) (applyWith (floorsOf rules) cfg) start events
  let data := final.data
  let deployments := (List.range (data.authority.minted + 1)).filterMap fun d =>
    (data.dbs d).map (ReconcileReplay.dbJson d)
  return Json.mkObj
    [("steps", listJson partVerdictJson verdicts),
     ("backups", toJson final.images.length),
     ("data",
       Json.mkObj
         [("current", toJson data.authority.current), ("store", natsJson data.store),
          ("published", natsJson data.authority.published),
          ("pointer", natOptJson data.authority.head), ("writes", natsJson data.writes),
          ("executions", pairsJson "job" "object" data.executions),
          ("deployments", Json.arr deployments.toArray)]),
     ("lease",
       Json.mkObj
         [("holder", optJson Coordination.claimJson final.lease.holder),
          ("generation", toJson final.lease.generation),
          ("resource", toJson final.lease.resource),
          ("log",
            listJson
              (fun c : Hub.Lease.Commit Nat Nat Nat =>
                Json.mkObj
                  [("actor", toJson c.actor), ("token", toJson c.token),
                   ("generation", toJson c.generation), ("value", toJson c.value)])
              final.lease.log)]),
     ("epoch",
       Json.mkObj
         [("resource", natsJson final.epoch.resource), ("epoch", toJson final.epoch.epoch),
          ("applied",
            listJson
              (fun a : Hub.Epoch.Applied Nat Nat =>
                Json.mkObj
                  [("collector", toJson a.collector), ("epoch", toJson a.epoch),
                   ("plan", toJson a.plan), ("valid", toJson a.valid)])
              final.epoch.applied)]),
     ("jobs",
       Json.mkObj
         [("incarnation", toJson final.jobs.incarnation),
          ("jobs",
            listJson
              (fun row : Hub.Job.Job Nat Nat Nat Unit =>
                Json.mkObj
                  [("id", toJson row.id), ("phase", toJson (Coordination.phaseOf row.phase).1),
                   ("owner", natOptJson (Coordination.phaseOf row.phase).2),
                   ("claims", toJson row.claims), ("recorded", natsJson row.recorded)])
              final.jobs.table.jobs)])]

end SystemReplay

/-! ## `schema-fleet`

```text
input:  {"catalogue": {"needs": [{"generation": N, "needs": N}, ...],
                       "lengths": [{"generation": N, "length": N}, ...]},
         "interval": N,
         "timing": {"ttl": N, "interval": N, "margin": N, "deadline": N, "wait": N, "skew": N},
         "steps": [STEP, ...]}
STEP:   {"op": "boot", "replica": N, "binary": {"lineage": N, "oldest": N, "newest": N}}
      | {"op": "acquire" | "release" | "create" | "start" | "statement" | "finish" | "abort"
               | "evict" | "lapse" | "crash", "replica": N}
      | {"op": "register" | "recheck" | "begin" | "commit", "replica": N, "now": N}
      | {"op": "heartbeat", "replica": N, "sent": N, "now": N, "ack": B}
      | {"op": "elapse", "seconds": N}
output: {"steps": [{"accepted": true}
                   | {"accepted": false, "part": "schema" | "registration" | "fleet",
                      "reason": R}, ...],
         "row": {"lineage": N, "generation": N, "requires": N, "migrating": B} | null,
         "lock": N | null, "registered": [{"replica": N, "newest": N}, ...],
         "clock": N, "floor": N, "quiet": N,
         "rows": [{"replica": N, "generation": N, "expires": N, "evicted": B}, ...],
         "commits": [{"newest": N, "generation": N, "requires": N, "servable": B}, ...],
         "replicas": [{"replica": N, "phase": S, "newest": N, "work": N | null,
                       "granted": N | null, "registeredAs": N, "deadlineWork": N | null}, ...]}
```

The replay starts from an empty database with no process and no
registration. `catalogue` gives each script's `needs` and statement count; a
generation not listed has zero for both. `interval` is the schema re-check
interval and defaults to the deployed 30 seconds; `timing` holds the
registration constants and defaults to the deployed ones. `registered` is
the registration rows the migrator reads; `rows` is the same registrations
with their expiry and eviction mark; `clock` is the registry's clock.
`commits` is newest first; `servable` says whether the committing binary
serves the schema row its commit saw. `replicas` lists every replica a step
names: `work` is its open transaction as the schema check sees it,
`deadlineWork` as its deadline sees it, `registeredAs` the generation it
registers under. -/

namespace FleetReplay

open Hub.Lifecycle.Fleet

/-- Reads a binary's lineage and generation range. -/
def binaryOf (j : Json) : Schema.Binary :=
  { lineage := nat j "lineage", oldest := nat j "oldest", newest := nat j "newest" }

/-- Reads the script catalogue; a generation not listed needs nothing and
has no statement. -/
def catalogueOf (j : Json) : Schema.Catalogue :=
  let needs := (items j "needs").map fun e => (nat e "generation", nat e "needs")
  let lengths := (items j "lengths").map fun e => (nat e "generation", nat e "length")
  { needs := fun g => (needs.lookup g).getD 0, length := fun g => (lengths.lookup g).getD 0 }

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  let r := nat j "replica"
  let now := nat j "now"
  match op with
  | "boot" => return .boot r (binaryOf (sub j "binary"))
  | "acquire" => return .acquire r
  | "release" => return .release r
  | "create" => return .create r
  | "start" => return .start r
  | "statement" => return .statement r
  | "finish" => return .finish r
  | "register" => return .register r now
  | "heartbeat" => return .heartbeat r (nat j "sent") now (flag j "ack")
  | "recheck" => return .recheck r now
  | "begin" => return .begin r now
  | "commit" => return .commit r now
  | "abort" => return .abort r
  | "evict" => return .evict r
  | "lapse" => return .lapse r
  | "crash" => return .crash r
  | "elapse" => return .elapse (nat j "seconds")
  | other => throw s!"unknown op {other}"

/-- The part and the name of a refusal. -/
def reasonOf : Refusal → String × String
  | .schema why => ("schema", reasonName why)
  | .registration why => ("registration", reasonName why)
  | .checkFailed => ("fleet", "checkFailed")

/-- A committed transaction as JSON, with whether its binary served the row
it saw. -/
def commitJson (c : Schema.Commit) : Json :=
  Json.mkObj
    [("newest", toJson c.binary.newest), ("generation", toJson c.generation),
     ("requires", toJson c.requires),
     ("servable",
       toJson
         (decide (Schema.Servable c.binary ⟨c.lineage, c.generation, c.requires, false, 0⟩)))]

/-- The `schema-fleet` command. -/
def run (j : Json) : Except String Json := do
  let steps := items j "steps"
  let events ← steps.mapM eventOf
  let cat := catalogueOf (sub j "catalogue")
  let stm : Schema.Timing :=
    { interval := fieldOr Nat j "interval" Schema.Timing.standard.interval }
  let rtm := RegistrationReplay.timingOf j
  let (verdicts, final) :=
    trace (fun s e => (check cat stm rtm s e).map reasonOf) (apply cat rtm) State.initial events
  let schema := final.schema
  let registration := final.registration
  return Json.mkObj
    [("steps", listJson partVerdictJson verdicts),
     ("row",
       optJson
         (fun w : Schema.Row =>
           Json.mkObj
             [("lineage", toJson w.lineage), ("generation", toJson w.generation),
              ("requires", toJson w.requires), ("migrating", toJson w.migrating)])
         schema.row),
     ("lock", natOptJson schema.lock),
     ("registered", pairsJson "replica" "newest" schema.registry),
     ("clock", toJson registration.registry),
     ("floor", toJson registration.floor),
     ("quiet", toJson registration.quiet),
     ("rows",
       listJson
         (fun row : Registration.Row =>
           Json.mkObj
             [("replica", toJson row.replica), ("generation", toJson row.generation),
              ("expires", toJson row.expires), ("evicted", toJson row.evicted)])
         registration.rows),
     ("commits", listJson commitJson schema.commits),
     ("replicas",
       listJson
         (fun r : Nat =>
           let x := schema.replicas r
           let y := registration.replicas r
           Json.mkObj
             [("replica", toJson r), ("phase", reasonName x.phase),
              ("newest", toJson x.binary.newest), ("work", natOptJson x.work),
              ("granted", natOptJson y.granted), ("registeredAs", toJson y.generation),
              ("deadlineWork", natOptJson y.work)])
         (named steps "replica"))]

end FleetReplay

/-- The commands this module adds to `hub-model`. -/
def systemCommands : List Reference.Command :=
  [("restore-system", SystemReplay.run), ("schema-fleet", FleetReplay.run)]

end Reference.Lifecycle
