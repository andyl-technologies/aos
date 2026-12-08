import Hub.Lifecycle.Floor
import Hub.Lifecycle.RestoreLease
import Hub.Lifecycle.RestoreJob
import Hub.Lifecycle.RestoreEpoch
import Hub.Lifecycle.ReconcileInvariant
import Hub.Lifecycle.Prune
import Hub.Lifecycle.RegistrationInvariant
import Hub.Lifecycle.Backup
import Hub.Lifecycle.Ledger
import Reference.Json
import Reference.Run

/-!
# Reference commands: Lifecycle, durable rows

`restore-coordination`, `restore-reconcile`, `lifecycle-prune`,
`registration-expiry`, `backup-verify`, and `schema-ledger`: what a restore
does to lease, job, and epoch rows; reconciliation over every class of
durable reference; pruning of the revocation log and of superseded keys;
registration expiry and the transaction deadline; verification and retention
of backup archives; and the per-statement migration ledger.

This module also holds the writers shared with `Reference.Lifecycle`, which
appends these commands to its own table.

Each replay command runs its steps through the model's `trace`: a refused
step changes nothing and the run goes on. A command that takes `rules` can
replay the same steps under one of the weakened rules the model defines for
its counterexample theorems.
-/

open Lean Hub.Lifecycle

namespace Reference.Lifecycle

/-! ## Shared writers -/

/-- The name of a constructor without arguments, without its namespace. -/
def reasonName {α : Type} [Repr α] (value : α) : String :=
  ((toString (repr value)).splitOn ".").getLastD ""

/-- The verdict of one replayed step. -/
def verdictJson {ρ : Type} [Repr ρ] : Option ρ → Json
  | none => Json.mkObj [("accepted", toJson true)]
  | some why => Json.mkObj [("accepted", toJson false), ("reason", reasonName why)]

/-- The verdict of one replayed step whose reason is already a name. -/
def namedVerdictJson : Option String → Json
  | none => Json.mkObj [("accepted", toJson true)]
  | some why => Json.mkObj [("accepted", toJson false), ("reason", why)]

/-- A list of numbers as a JSON array. -/
def natsJson (values : List Nat) : Json :=
  listJson (fun n : Nat => toJson n) values

/-- An optional number as JSON. -/
def natOptJson (value : Option Nat) : Json :=
  optJson (fun n : Nat => toJson n) value

/-- A list of pairs of numbers as a JSON array of objects. -/
def pairsJson (first second : String) (values : List (Nat × Nat)) : Json :=
  listJson (fun p : Nat × Nat => Json.mkObj [(first, toJson p.1), (second, toJson p.2)]) values

/-- A list of numbers; absent means empty. -/
def nats (j : Json) (key : String) : List Nat :=
  fieldOr (List Nat) j key []

/-- A list of strings; absent means empty. -/
def strings (j : Json) (key : String) : List String :=
  fieldOr (List String) j key []

/-- The replay rules named by the input; absent means the specified ones. -/
def rulesOf (j : Json) : String :=
  fieldOr String j "rules" "strict"

/-- The object at a key, or an empty object. -/
def sub (j : Json) (key : String) : Json :=
  (j.getObjVal? key).toOption.getD (Json.mkObj [])

/-- Whether a key is present and not `null`. -/
def has (j : Json) (key : String) : Bool :=
  match j.getObjVal? key with
  | .ok Json.null => false
  | .ok _ => true
  | .error _ => false

/-- The numbers named by one key across a list of steps, without repeats. -/
def named (steps : List Json) (key : String) : List Nat :=
  ((steps.filter fun step => has step key).map fun step => nat step key).eraseDups

/-! ## `restore-coordination`

```text
input:  {"pattern": "lease" | "job" | "epoch" | "counter",
         "rules": "strict" | "unfloored", "resource": [N, ...], "steps": [STEP, ...]}
lease STEP:   {"op": "acquire", "actor": N, "now": N, "token": N}
            | {"op": "renew", "actor": N, "now": N}
            | {"op": "write", "actor": N, "now": N, "value": N}
            | {"op": "release" | "crash", "actor": N}
            | {"op": "restore", "holder": null | {"token": N, "expires": N},
               "generation": N, "resource": N, "floor": N}
job STEP:     {"op": "submit", "id": N, "needs": [N, ...]}
            | {"op": "release", "id": N}
            | {"op": "claim", "id": N, "worker": N, "now": N}
            | {"op": "heartbeat" | "fail", "id": N, "claim": N, "now": N, "incarnation": N}
            | {"op": "complete", "id": N, "claim": N, "result": N, "now": N, "incarnation": N}
            | {"op": "lapse" | "cascade" | "abandon" | "prune", "id": N, "now": N}
            | {"op": "crash", "worker": N} | {"op": "capture"}
            | {"op": "restore", "snapshot": N, "minted": N}
epoch STEP:   {"op": "mutate", "add": B, "object": N, "expect": N | null}
            | {"op": "capture" | "apply" | "crash", "collector": N}
            | {"op": "plan", "collector": N, "object": N}
            | {"op": "restore", "resource": [N, ...], "epoch": N, "floor": N}
counter STEP: {"op": "reserve", "block": N} | {"op": "bump"} | {"op": "restore", "image": N}
output (every pattern): {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...], ...}
lease:   "holder": null | {"token": N, "expires": N}, "generation": N, "resource": N,
         "grants": [{"actor": N, "token": N, "generation": N}, ...],
         "log": [{"actor": N, "token": N, "generation": N, "value": N}, ...]
job:     "incarnation": N, "snapshots": N,
         "jobs": [{"id": N, "phase": S, "owner": N | null, "attempt": N, "claims": N,
                   "recorded": [N, ...]}, ...]
epoch:   "resource": [N, ...], "epoch": N,
         "applied": [{"collector": N, "epoch": N, "plan": N, "valid": B}, ...]
counter: "counter": N, "ceiling": N, "used": [N, ...]
```

The lease uses the controller lease's constants and numbered tokens, and
starts free with resource zero. The job table uses the webhook constants and
starts empty under incarnation zero; `incarnation` on an owner step is the
ticket's. The epoch pattern runs over a list of referenced objects, given as
`resource`: a mutation adds or removes a reference, and a plan deletes one
object and is valid while nothing references it. `grants`, `log`, `applied`,
and `used` are newest first. Under `unfloored` a restore installs the
backup's row as it is: no floor on the lease generation or the epoch, no new
incarnation on the job table, no ceiling on the counter. -/

namespace Coordination

/-- A lease claim as JSON. -/
def claimJson (c : Hub.Lease.Claim Nat) : Json :=
  Json.mkObj [("token", toJson c.token), ("expires", toJson c.expires)]

/-- Reads one lease step. -/
def leaseEventOf (j : Json) : Except String (RestoreLease.Event Nat Nat) := do
  let op ← field String j "op"
  let a := nat j "actor"
  let now := nat j "now"
  match op with
  | "acquire" => return .lease (.acquire a now (nat j "token"))
  | "renew" => return .lease (.renew a now)
  | "write" => return .lease (.write a now (nat j "value"))
  | "release" => return .lease (.release a)
  | "crash" => return .lease (.crash a)
  | "restore" =>
    let holder : Option (Hub.Lease.Claim Nat) :=
      if has j "holder" then some ⟨nat (sub j "holder") "token", nat (sub j "holder") "expires"⟩
      else none
    return .restore ⟨holder, nat j "generation", nat j "resource"⟩ (nat j "floor")
  | other => throw s!"unknown op {other}"

/-- The reason a lease step is refused under the specified rule. -/
def leaseReason : RestoreLease.Refusal → String
  | .lease why => reasonName why
  | .tokenNotNext => "tokenNotNext"
  | .floorBelowUsed => "floorBelowUsed"

/-- The verdict of a lease step under the restore that installs the row. -/
def leaseRawCheck (s : Hub.Lease.State Nat Nat Nat) (e : RestoreLease.Event Nat Nat) :
    Option String :=
  if RestoreLease.RawAllowed s e then none
  else
    match e with
    | .lease inner => some (reasonName (Hub.Lease.reason s inner))
    | .restore _ _ => some "refused"

/-- Replays lease steps. -/
def leaseRun (j : Json) (unfloored : Bool) : Except String Json := do
  let events ← (items j "steps").mapM leaseEventOf
  let tm := Hub.Lease.Timing.controller
  let start : Hub.Lease.State Nat Nat Nat := Hub.Lease.State.initial 0
  let (verdicts, final) :=
    if unfloored then trace leaseRawCheck (RestoreLease.rawApply tm) start events
    else
      trace (fun s e => (RestoreLease.check s e).map leaseReason) (RestoreLease.apply tm) start
        events
  return Json.mkObj
    [("steps", listJson namedVerdictJson verdicts),
     ("holder", optJson claimJson final.holder),
     ("generation", toJson final.generation),
     ("resource", toJson final.resource),
     ("grants",
       listJson
         (fun g : Hub.Lease.Grant Nat Nat =>
           Json.mkObj
             [("actor", toJson g.actor), ("token", toJson g.token),
              ("generation", toJson g.generation)])
         final.grants),
     ("log",
       listJson
         (fun c : Hub.Lease.Commit Nat Nat Nat =>
           Json.mkObj
             [("actor", toJson c.actor), ("token", toJson c.token),
              ("generation", toJson c.generation), ("value", toJson c.value)])
         final.log)]

/-- Reads one job step. -/
def jobEventOf (j : Json) : Except String (RestoreJob.Event Nat Nat Nat Unit) := do
  let op ← field String j "op"
  let id := nat j "id"
  let now := nat j "now"
  let stamp := nat j "incarnation"
  match op with
  | "submit" => return .job stamp (.submit id () (nats j "needs"))
  | "release" => return .job stamp (.release id)
  | "claim" => return .job stamp (.claim id (nat j "worker") now)
  | "heartbeat" => return .job stamp (.heartbeat id (nat j "claim") now)
  | "complete" => return .job stamp (.complete id (nat j "claim") (nat j "result") now)
  | "fail" => return .job stamp (.fail id (nat j "claim") now)
  | "lapse" => return .job stamp (.lapse id now)
  | "cascade" => return .job stamp (.cascade id now)
  | "abandon" => return .job stamp (.abandon id now)
  | "prune" => return .job stamp (.prune id now)
  | "crash" => return .job stamp (.crash (nat j "worker"))
  | "capture" => return .capture
  | "restore" => return .restore (nat j "snapshot") (nat j "minted")
  | other => throw s!"unknown op {other}"

/-- The reason a job step is refused under the specified rule. -/
def jobReason : RestoreJob.Refusal → String
  | .staleIncarnation => "staleIncarnation"
  | .job why => reasonName why
  | .noSuchSnapshot => "noSuchSnapshot"
  | .incarnationNotNew => "incarnationNotNew"

/-- The verdict of a job step under the restore that keeps the incarnation. -/
def jobRawCheck (tm : Hub.Job.Timing) (s : RestoreJob.State Nat Nat Nat Unit)
    (e : RestoreJob.Event Nat Nat Nat Unit) : Option String :=
  if RestoreJob.RawAllowed tm s e then none
  else
    match e with
    | .job _ inner => some (reasonName (Hub.Job.reason tm s.table inner))
    | _ => some "noSuchSnapshot"

/-- The name of a job's phase and its owner, if it is claimed. -/
def phaseOf : Hub.Job.Phase Nat Nat → String × Option Nat
  | .blocked => ("blocked", none)
  | .pending => ("pending", none)
  | .claimed owner _ => ("claimed", some owner)
  | .retry _ => ("retry", none)
  | .succeeded _ => ("succeeded", none)
  | .dead _ => ("dead", none)

/-- Replays job steps. -/
def jobRun (j : Json) (unfloored : Bool) : Except String Json := do
  let events ← (items j "steps").mapM jobEventOf
  let tm := Hub.Job.Timing.webhook
  let start : RestoreJob.State Nat Nat Nat Unit := RestoreJob.State.initial
  let (verdicts, final) :=
    if unfloored then trace (jobRawCheck tm) (RestoreJob.rawApply tm) start events
    else
      trace (fun s e => (RestoreJob.check tm s e).map jobReason) (RestoreJob.apply tm) start
        events
  return Json.mkObj
    [("steps", listJson namedVerdictJson verdicts),
     ("incarnation", toJson final.incarnation),
     ("snapshots", toJson final.snapshots.length),
     ("jobs",
       listJson
         (fun row : Hub.Job.Job Nat Nat Nat Unit =>
           Json.mkObj
             [("id", toJson row.id), ("phase", toJson (phaseOf row.phase).1),
              ("owner", natOptJson (phaseOf row.phase).2), ("attempt", toJson row.attempt),
              ("claims", toJson row.claims), ("recorded", natsJson row.recorded)])
         final.table.jobs)]

/-- Reads one epoch step. -/
def epochEventOf (j : Json) :
    Except String (RestoreEpoch.Event (List Nat) (Bool × Nat) Nat Nat) := do
  let op ← field String j "op"
  let c := nat j "collector"
  match op with
  | "mutate" => return .epoch (.mutate (flag j "add", nat j "object") (fieldOpt Nat j "expect"))
  | "capture" => return .epoch (.capture c)
  | "plan" => return .epoch (.plan c (nat j "object"))
  | "apply" => return .epoch (.apply c)
  | "crash" => return .epoch (.crash c)
  | "restore" => return .restore ⟨nats j "resource", nat j "epoch"⟩ (nat j "floor")
  | other => throw s!"unknown op {other}"

/-- The reason an epoch step is refused under the specified rule. -/
def epochReason : RestoreEpoch.Refusal → String
  | .epoch why => reasonName why
  | .floorBelowUsed => "floorBelowUsed"

/-- The verdict of an epoch step under the restore that installs the row. -/
def epochRawCheck (s : Hub.Epoch.State (List Nat) Nat Nat)
    (e : RestoreEpoch.Event (List Nat) (Bool × Nat) Nat Nat) : Option String :=
  if RestoreEpoch.RawAllowed RestoreEpoch.references (fun _ => false) s e then none
  else
    match e with
    | .epoch inner => some (reasonName (Hub.Epoch.reason s inner))
    | .restore _ _ => some "refused"

/-- Replays epoch steps. -/
def epochRun (j : Json) (unfloored : Bool) : Except String Json := do
  let events ← (items j "steps").mapM epochEventOf
  let sys := RestoreEpoch.references
  let start : Hub.Epoch.State (List Nat) Nat Nat := Hub.Epoch.State.initial (nats j "resource")
  let (verdicts, final) :=
    if unfloored then trace epochRawCheck (RestoreEpoch.rawApply sys) start events
    else
      trace (fun s e => (RestoreEpoch.check sys (fun _ => false) s e).map epochReason)
        (RestoreEpoch.apply sys) start events
  return Json.mkObj
    [("steps", listJson namedVerdictJson verdicts),
     ("resource", natsJson final.resource),
     ("epoch", toJson final.epoch),
     ("applied",
       listJson
         (fun a : Hub.Epoch.Applied Nat Nat =>
           Json.mkObj
             [("collector", toJson a.collector), ("epoch", toJson a.epoch),
              ("plan", toJson a.plan), ("valid", toJson a.valid)])
         final.applied)]

/-- Reads one counter step. -/
def counterEventOf (j : Json) : Except String Floor.Event := do
  let op ← field String j "op"
  match op with
  | "reserve" => return .reserve (nat j "block")
  | "bump" => return .bump
  | "restore" => return .restore (nat j "image")
  | other => throw s!"unknown op {other}"

/-- Replays counter steps. -/
def counterRun (j : Json) (unfloored : Bool) : Except String Json := do
  let events ← (items j "steps").mapM counterEventOf
  let applier : Floor.State → Floor.Event → Floor.State :=
    if unfloored then Floor.unflooredApply else Floor.apply
  let (verdicts, final) := trace Floor.check applier Floor.State.initial events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("counter", toJson final.counter),
     ("ceiling", toJson final.ceiling),
     ("used", natsJson final.used)]

/-- The `restore-coordination` command. -/
def run (j : Json) : Except String Json := do
  let unfloored := rulesOf j = "unfloored"
  match fieldOr String j "pattern" "lease" with
  | "lease" => leaseRun j unfloored
  | "job" => jobRun j unfloored
  | "epoch" => epochRun j unfloored
  | "counter" => counterRun j unfloored
  | other => throw s!"unknown pattern {other}"

end Coordination

/-! ## `restore-reconcile`

```text
input:  {"release": {"oldest": N, "newest": N}, "rules": "strict" | "unreconciled",
         "backups": [IMAGE, ...], "steps": [STEP, ...]}
IMAGE:  {"generation": N, "live": [N, ...], "garbage": [N, ...], "untracked": [N, ...],
         "head": N | null, "uploads": [N, ...], "jobs": [{"job": N, "object": N}, ...],
         "charges": [N, ...]}
STEP:   {"op": "openUpload" | "abortUpload", "deployment": N, "session": N}
      | {"op": "promote", "deployment": N, "session": N, "object": N}
      | {"op": "publish" | "point" | "unpublish" | "adopt" | "condemn",
         "deployment": N, "object": N}
      | {"op": "plan" | "execute" | "settle", "deployment": N, "job": N, "object": N}
      | {"op": "capture" | "migrate" | "reconcile", "deployment": N}
      | {"op": "restore", "snapshot": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "current": N, "store": [N, ...], "published": [N, ...], "pointer": N | null,
         "guards": [N, ...], "receipts": [{"job": N, "object": N}, ...],
         "writes": [N, ...], "executions": [{"job": N, "object": N}, ...],
         "deployments": [{"incarnation": N, "mode": "normal" | "reconciling", "generation": N,
                          "live": [N, ...], "garbage": [N, ...], "untracked": [N, ...],
                          "head": N | null, "uploads": [N, ...],
                          "jobs": [{"job": N, "object": N}, ...], "charges": [N, ...]}, ...]}
```

The replay starts from one deployment, incarnation zero, at the release's
newest generation, with an empty store. `release` defaults to generation
zero only. `backups` are images taken before the replay starts, by an
earlier release or another deployment; they are snapshots zero onward, and a
`capture` adds after them. `published` is the keys whose guard records a publication,
`pointer` the pointer's value, `guards` the open upload guards. `writes` and
`executions` are newest first. Under `unreconciled` a restore fences the old
deployment and installs the backup in ordinary serving with nothing
reconciled. -/

namespace ReconcileReplay

open Hub.Lifecycle.Reconcile

/-- Reads a release's schema range. -/
def releaseOf (j : Json) : Release :=
  { oldest := nat j "oldest", newest := nat j "newest" }

/-- Reads a backup's SQL image. Its mode is not part of a backup: a restore
installs it reconciling. -/
def imageOf (j : Json) : Db :=
  { mode := .normal, generation := nat j "generation", live := nats j "live",
    garbage := nats j "garbage", untracked := nats j "untracked", head := fieldOpt Nat j "head",
    uploads := nats j "uploads",
    jobs := (items j "jobs").map fun p => (nat p "job", nat p "object"),
    charges := nats j "charges" }

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  let d := nat j "deployment"
  let o := nat j "object"
  match op with
  | "openUpload" => return .openUpload d (nat j "session")
  | "abortUpload" => return .abortUpload d (nat j "session")
  | "promote" => return .promote d (nat j "session") o
  | "publish" => return .publish d o
  | "point" => return .point d o
  | "unpublish" => return .unpublish d o
  | "plan" => return .plan d (nat j "job") o
  | "execute" => return .execute d (nat j "job") o
  | "settle" => return .settle d (nat j "job") o
  | "capture" => return .capture d
  | "restore" => return .restore (nat j "snapshot")
  | "migrate" => return .migrate d
  | "reconcile" => return .reconcile d
  | "adopt" => return .adopt d o
  | "condemn" => return .condemn d o
  | other => throw s!"unknown op {other}"

/-- One incarnation's SQL image as JSON. -/
def dbJson (incarnation : Nat) (db : Db) : Json :=
  Json.mkObj
    [("incarnation", toJson incarnation), ("mode", reasonName db.mode),
     ("generation", toJson db.generation), ("live", natsJson db.live),
     ("garbage", natsJson db.garbage), ("untracked", natsJson db.untracked),
     ("head", natOptJson db.head), ("uploads", natsJson db.uploads),
     ("jobs", pairsJson "job" "object" db.jobs), ("charges", natsJson db.charges)]

/-- The `restore-reconcile` command. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM eventOf
  let rel := releaseOf (sub j "release")
  let applier : State → Event → State :=
    if rulesOf j = "unreconciled" then unreconciledApply else apply
  let start := { State.initial rel with snapshots := (items j "backups").map imageOf }
  let (verdicts, final) := trace (check rel) applier start events
  let deployments := (List.range (final.authority.minted + 1)).filterMap fun d =>
    (final.dbs d).map (dbJson d)
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("current", toJson final.authority.current),
     ("store", natsJson final.store),
     ("published", natsJson final.authority.published),
     ("pointer", natOptJson final.authority.head),
     ("guards", natsJson final.authority.uploads),
     ("receipts", pairsJson "job" "object" final.authority.receipts),
     ("writes", natsJson final.writes),
     ("executions", pairsJson "job" "object" final.executions),
     ("deployments", Json.arr deployments.toArray)]

end ReconcileReplay

/-! ## `lifecycle-prune`

```text
input:  {"revocation": {"skew": N, "rules": "strict" | "noHorizon", "steps": [RSTEP, ...]},
         "keys": {"active": N, "rules": "strict" | "dropLiveOnly", "steps": [KSTEP, ...]}}
RSTEP:  {"op": "issue" | "revoke", "image": N, "id": N, "expires": N}
      | {"op": "sync", "image": N}
      | {"op": "prune", "id": N, "expires": N, "now": N}
      | {"op": "copy", "source": N, "target": N}
      | {"op": "present", "image": N, "id": N, "expires": N, "now": N}
KSTEP:  {"op": "rotate" | "dropKey" | "forget", "key": N}
      | {"op": "seal" | "reseal" | "capture" | "expire"}
      | {"op": "restore", "archive": N}
output: {"revocation": {"steps": [VERDICT, ...], "log": [{"id": N, "expires": N}, ...],
                        "epoch": N, "horizon": N, "pruned": [{"id": N, "expires": N}, ...],
                        "images": [{"image": N, "applied": N,
                                    "credentials": [{"id": N, "expires": N}, ...]}, ...]},
         "keys": {"steps": [VERDICT, ...], "active": N, "keyring": [N, ...],
                  "retired": [N, ...], "rows": [N, ...], "archives": [[N, ...], ...],
                  "undecryptable": [N, ...]}}
VERDICT: {"accepted": true} | {"accepted": false, "reason": R}
```

Each part is present when given. A credential is its identifier and its
expiry. `image` names a database or a backup; `copy` is a backup or a
restore. `skew` defaults to the deployed five seconds. `images` lists every
image a step names. Under `noHorizon`, `sync` removes only what the log
lists. A sealed row is the key it is sealed under; `undecryptable` is the
rows whose key is not on the keyring. Under `dropLiveOnly` a key may be
dropped when no row of the database uses it, whatever the backups hold. -/

namespace PruneReplay

open Hub.Lifecycle.Prune

/-- Reads a credential. -/
def credentialOf (j : Json) : Revocation.Credential := (nat j "id", nat j "expires")

/-- Reads one step of the revocation log. -/
def revocationEventOf (j : Json) : Except String Revocation.Event := do
  let op ← field String j "op"
  let i := nat j "image"
  match op with
  | "issue" => return .issue i (credentialOf j)
  | "revoke" => return .revoke i (credentialOf j)
  | "sync" => return .sync i
  | "prune" => return .prune (credentialOf j) (nat j "now")
  | "copy" => return .copy (nat j "source") (nat j "target")
  | "present" => return .present i (credentialOf j) (nat j "now")
  | other => throw s!"unknown op {other}"

/-- Replays the revocation log. -/
def revocationRun (j : Json) : Except String Json := do
  let steps := items j "steps"
  let events ← steps.mapM revocationEventOf
  let k : Hub.Clock.Skew := ⟨fieldOr Nat j "skew" Hub.Clock.Skew.standard.bound⟩
  let applier : Revocation.State → Revocation.Event → Revocation.State :=
    if rulesOf j = "noHorizon" then Revocation.lenientApply else Revocation.apply
  let (verdicts, final) := trace (Revocation.check k) applier Revocation.State.initial events
  let images := (named steps "image" ++ named steps "source" ++ named steps "target").eraseDups
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("log", pairsJson "id" "expires" final.entries),
     ("epoch", toJson final.epoch),
     ("horizon", toJson final.horizon),
     ("pruned", pairsJson "id" "expires" final.pruned),
     ("images",
       listJson
         (fun i : Nat =>
           Json.mkObj
             [("image", toJson i), ("applied", toJson (final.images i).applied),
              ("credentials", pairsJson "id" "expires" (final.images i).credentials)])
         images)]

/-- Reads one step of the keyring. -/
def keysEventOf (j : Json) : Except String Keys.Event := do
  let op ← field String j "op"
  match op with
  | "rotate" => return .rotate (nat j "key")
  | "seal" => return .sealRow
  | "reseal" => return .resealRows
  | "capture" => return .capture
  | "expire" => return .expire
  | "restore" => return .restore (nat j "archive")
  | "dropKey" => return .dropKey (nat j "key")
  | "forget" => return .forget (nat j "key")
  | other => throw s!"unknown op {other}"

/-- The verdict of a keyring step when a drop looks only at the database. -/
def earlyCheck (s : Keys.State) (e : Keys.Event) : Option Keys.Refusal :=
  if Keys.EarlyAllowed s e then none else Keys.check s e

/-- Replays the keyring. -/
def keysRun (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM keysEventOf
  let checker : Keys.State → Keys.Event → Option Keys.Refusal :=
    if rulesOf j = "dropLiveOnly" then earlyCheck else Keys.check
  let (verdicts, final) := trace checker Keys.apply (Keys.State.initial (nat j "active")) events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("active", toJson final.active),
     ("keyring", natsJson final.keyring),
     ("retired", natsJson final.retired),
     ("rows", natsJson final.rows),
     ("archives", listJson natsJson final.archives),
     ("undecryptable", natsJson (final.rows.filter (· ∉ final.keyring)))]

/-- The `lifecycle-prune` command. -/
def run (j : Json) : Except String Json := do
  let revocation ← if has j "revocation" then revocationRun (sub j "revocation") else pure Json.null
  let keys ← if has j "keys" then keysRun (sub j "keys") else pure Json.null
  return Json.mkObj [("revocation", revocation), ("keys", keys)]

end PruneReplay

/-! ## `registration-expiry`

```text
input:  {"timing": {"ttl": N, "interval": N, "margin": N, "deadline": N, "wait": N, "skew": N},
         "rules": "strict" | "evictDeletes" | "noWait", "steps": [STEP, ...]}
STEP:   {"op": "boot", "replica": N, "generation": N}
      | {"op": "heartbeat", "replica": N, "sent": N, "now": N, "ack": B}
      | {"op": "evict" | "lapse" | "abort" | "crash", "replica": N}
      | {"op": "raise", "floor": N}
      | {"op": "begin" | "commit", "replica": N, "now": N}
      | {"op": "elapse", "seconds": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "registry": N, "floor": N, "quiet": N,
         "rows": [{"replica": N, "generation": N, "expires": N, "evicted": B}, ...],
         "commits": [{"generation": N, "floor": N}, ...],
         "replicas": [{"replica": N, "up": B, "generation": N, "granted": N | null,
                       "work": N | null, "lapsedAt": N}, ...]}
```

`timing` defaults to the deployed constants. `registry` is the registry's
clock; `now` and `sent` are readings of the replica's own clock and must be
within `skew` of the registry's. `quiet` is the registry's clock at the most
recent lapse. `commits` is newest first, each with the committing binary's
generation and the floor it compared. `replicas` lists every replica a step
names. Under `evictDeletes` an eviction deletes the row at once; under
`noWait` the floor may be raised without waiting after a lapse. -/

namespace RegistrationReplay

open Hub.Lifecycle.Registration

/-- Reads the timing constants; absent means the deployed ones. -/
def timingOf (j : Json) : Timing :=
  if has j "timing" then
    let t := sub j "timing"
    { ttl := nat t "ttl", interval := nat t "interval", margin := nat t "margin",
      deadline := nat t "deadline", wait := nat t "wait", skew := nat t "skew" }
  else Timing.standard

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  let r := nat j "replica"
  match op with
  | "boot" => return .boot r (nat j "generation")
  | "heartbeat" => return .heartbeat r (nat j "sent") (nat j "now") (flag j "ack")
  | "evict" => return .evict r
  | "lapse" => return .lapse r
  | "raise" => return .raise (nat j "floor")
  | "begin" => return .begin r (nat j "now")
  | "commit" => return .commit r (nat j "now")
  | "abort" => return .abort r
  | "crash" => return .crash r
  | "elapse" => return .elapse (nat j "seconds")
  | other => throw s!"unknown op {other}"

/-- The verdict of a step when the floor may be raised without the wait. -/
def hastyCheck (tm : Timing) (s : State) (e : Event) : Option Refusal :=
  if HastyAllowed tm s e then none else check tm s e

/-- The `registration-expiry` command. -/
def run (j : Json) : Except String Json := do
  let steps := items j "steps"
  let events ← steps.mapM eventOf
  let tm := timingOf j
  let rules := rulesOf j
  let checker : State → Event → Option Refusal :=
    if rules = "noWait" then hastyCheck tm else check tm
  let applier : State → Event → State :=
    if rules = "evictDeletes" then evictDeletesApply tm else apply tm
  let (verdicts, final) := trace checker applier State.initial events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("registry", toJson final.registry),
     ("floor", toJson final.floor),
     ("quiet", toJson final.quiet),
     ("rows",
       listJson
         (fun row : Row =>
           Json.mkObj
             [("replica", toJson row.replica), ("generation", toJson row.generation),
              ("expires", toJson row.expires), ("evicted", toJson row.evicted)])
         final.rows),
     ("commits", pairsJson "generation" "floor" final.commits),
     ("replicas",
       listJson
         (fun r : Nat =>
           let x := final.replicas r
           Json.mkObj
             [("replica", toJson r), ("up", toJson x.up), ("generation", toJson x.generation),
              ("granted", natOptJson x.granted), ("work", natOptJson x.work),
              ("lapsedAt", toJson x.lapsedAt)])
         (named steps "replica"))]

end RegistrationReplay

/-! ## `backup-verify`

```text
input:  {"verifier": {"trusted": [N, ...], "lineage": N,
                      "release": {"oldest": N, "newest": N}, "keyring": [N, ...]},
         "archives": [{"manifest": {"signed": B, "signer": N, "lineage": N, "generation": N,
                                    "rows": N, "digest": N, "keys": [N, ...]},
                       "image": IMAGE,
                       "digest": N}, ...],
         "catalogue": {"release": {"oldest": N, "newest": N}, "retention": N,
                       "rules": "strict" | "ageOnly", "steps": [STEP, ...]}}
STEP:   {"op": "take" | "prune", "id": N, "now": N} | {"op": "drill", "id": N}
      | {"op": "migrate"} | {"op": "adopt", "release": {"oldest": N, "newest": N}}
output: {"archives": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "catalogue": {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
                       "release": {"oldest": N, "newest": N}, "generation": N, "covered": B,
                       "archives": [{"id": N, "generation": N, "takenAt": N, "verified": B,
                                     "restorable": B}, ...]}}
```

`IMAGE` is as in `restore-reconcile`. `archives` holds the verdict of the
verifier on each archive, in order.
`digest` beside the manifest is the digest of the content as read. The
catalogue replay is present when `catalogue` is given: it starts at the
release's newest generation with no archive; `retention` is in seconds on
the catalogue keeper's clock. `covered` says whether some archive is
restorable by the current release. Under `ageOnly` the sweep prunes any
archive past its retention. -/

namespace BackupReplay

open Hub.Lifecycle.Backup

/-- Reads an archive. -/
def archiveOf (j : Json) : Archive :=
  let m := sub j "manifest"
  { manifest :=
      { signed := flag m "signed", signer := nat m "signer", lineage := nat m "lineage",
        generation := nat m "generation", rows := nat m "rows", digest := nat m "digest",
        keys := nats m "keys" },
    image := ReconcileReplay.imageOf (sub j "image"), digest := nat j "digest" }

/-- Reads the verifier. -/
def verifierOf (j : Json) : Verifier :=
  { trusted := nats j "trusted", lineage := nat j "lineage",
    release := ReconcileReplay.releaseOf (sub j "release"), keyring := nats j "keyring" }

/-- Reads one catalogue step. -/
def eventOf (j : Json) : Except String Catalogue.Event := do
  let op ← field String j "op"
  match op with
  | "take" => return .take (nat j "id") (nat j "now")
  | "drill" => return .drill (nat j "id")
  | "prune" => return .prune (nat j "id") (nat j "now")
  | "migrate" => return .migrate
  | "adopt" => return .adopt (ReconcileReplay.releaseOf (sub j "release"))
  | other => throw s!"unknown op {other}"

/-- The verdict of a catalogue step when the sweep looks only at age. -/
def ageOnlyCheck (retention : Nat) (s : Catalogue.State) (e : Catalogue.Event) :
    Option Catalogue.Refusal :=
  if Catalogue.AgeOnlyAllowed retention s e then none else Catalogue.check retention s e

/-- A release's range as JSON. -/
def releaseJson (rel : Reconcile.Release) : Json :=
  Json.mkObj [("oldest", toJson rel.oldest), ("newest", toJson rel.newest)]

/-- Replays the catalogue. -/
def catalogueRun (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM eventOf
  let retention := nat j "retention"
  let checker : Catalogue.State → Catalogue.Event → Option Catalogue.Refusal :=
    if rulesOf j = "ageOnly" then ageOnlyCheck retention else Catalogue.check retention
  let start := Catalogue.State.initial (ReconcileReplay.releaseOf (sub j "release"))
  let (verdicts, final) := trace checker Catalogue.apply start events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("release", releaseJson final.release),
     ("generation", toJson final.generation),
     ("covered", toJson (decide (Catalogue.Covered final))),
     ("archives",
       listJson
         (fun e : Catalogue.Entry =>
           Json.mkObj
             [("id", toJson e.id), ("generation", toJson e.generation),
              ("takenAt", toJson e.takenAt), ("verified", toJson e.verified),
              ("restorable", toJson (decide (Catalogue.Restorable final.release e)))])
         final.archives)]

/-- The `backup-verify` command. -/
def run (j : Json) : Except String Json := do
  let v := verifierOf (sub j "verifier")
  let verdicts := (items j "archives").map fun a => verify v (archiveOf a)
  let catalogue ← if has j "catalogue" then catalogueRun (sub j "catalogue") else pure Json.null
  return Json.mkObj [("archives", listJson verdictJson verdicts), ("catalogue", catalogue)]

end BackupReplay

/-! ## `schema-ledger`

```text
input:  {"plan": {"baseline": N, "target": N,
                  "lengths": [{"generation": N, "length": N}, ...]},
         "rules": "strict" | "unprobed", "steps": [STEP, ...],
         "legacy": {"total": N, "steps": ["connect" | "statement" | "stamp" | "crash", ...]}}
STEP:   {"op": "acquire" | "release" | "crash" | "createLedger" | "insertRow" | "start"
               | "execute" | "record" | "finish", "session": N}
      | {"op": "pruneRecord", "generation": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "ledger": B, "row": {"generation": N, "started": B, "done": N} | null,
         "effects": [{"script": N, "statement": N}, ...], "records": [N, ...],
         "lock": N | null, "applications": [{"script": N, "statement": N}, ...],
         "legacy": {"steps": [B, ...], "tables": N, "version": N | null,
                    "admissible": B} | null}
```

The replay starts from an empty database with the lock free. A script not
listed in `lengths` has no statement. `effects` is the statement effects
present in the schema; `applications` is every statement execution, newest
first, so a repeated entry is a statement executed twice. Under `unprobed` a
migrator executes the next unrecorded statement without testing whether its
effect is present. `legacy`, when given, replays initialization that writes
the version row only after all `total` statements: each step's entry says
whether it was possible, and `admissible` whether a new migrator would be
admitted to the final state. -/

namespace LedgerReplay

open Hub.Lifecycle.Ledger

/-- Reads the plan; a script not listed has no statement. -/
def planOf (j : Json) : Plan :=
  let lengths := (items j "lengths").map fun e => (nat e "generation", nat e "length")
  { baseline := nat j "baseline", target := nat j "target",
    length := fun g => (lengths.lookup g).getD 0 }

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  let r := nat j "session"
  match op with
  | "acquire" => return .acquire r
  | "release" => return .release r
  | "crash" => return .crash r
  | "createLedger" => return .createLedger r
  | "insertRow" => return .insertRow r
  | "start" => return .start r
  | "execute" => return .execute r
  | "record" => return .record r
  | "finish" => return .finish r
  | "pruneRecord" => return .pruneRecord (nat j "generation")
  | other => throw s!"unknown op {other}"

/-- Reads one step of the initialization that stamps the version last. -/
def legacyEventOf : String → Except String Legacy.Event
  | "connect" => return .connect
  | "statement" => return .statement
  | "stamp" => return .stamp
  | "crash" => return .crash
  | other => throw s!"unknown step {other}"

/-- Runs the legacy steps, skipping each one that is not possible. -/
def legacyTrace (total : Nat) : Legacy.State → List Legacy.Event → List Bool × Legacy.State
  | s, [] => ([], s)
  | s, e :: rest =>
    if Legacy.Allowed total s e then
      (true :: (legacyTrace total (Legacy.apply total s e) rest).1,
        (legacyTrace total (Legacy.apply total s e) rest).2)
    else (false :: (legacyTrace total s rest).1, (legacyTrace total s rest).2)

/-- Replays the initialization that stamps the version last. -/
def legacyRun (j : Json) : Except String Json := do
  let events ← (fieldOr (List String) j "steps" []).mapM legacyEventOf
  let total := nat j "total"
  let (verdicts, final) := legacyTrace total Legacy.State.initial events
  return Json.mkObj
    [("steps", listJson (fun b : Bool => toJson b) verdicts),
     ("tables", toJson final.tables),
     ("version", natOptJson final.version),
     ("admissible",
       toJson (decide (Legacy.Allowed total { final with session := false } .connect)))]

/-- The `schema-ledger` command. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM eventOf
  let plan := planOf (sub j "plan")
  let checker : State → Event → Option Refusal :=
    if rulesOf j = "unprobed" then unprobedCheck plan else check plan
  let (verdicts, final) := trace checker (apply plan) State.initial events
  let legacy ← if has j "legacy" then legacyRun (sub j "legacy") else pure Json.null
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("ledger", toJson final.ledger),
     ("row",
       optJson
         (fun w : Row =>
           Json.mkObj
             [("generation", toJson w.generation), ("started", toJson w.started),
              ("done", toJson w.done)])
         final.row),
     ("effects", pairsJson "script" "statement" final.effects),
     ("records", natsJson final.records),
     ("lock", natOptJson final.lock),
     ("applications", pairsJson "script" "statement" final.applications),
     ("legacy", legacy)]

end LedgerReplay

/-- The commands this module adds to `hub-model`. -/
def durableCommands : List Reference.Command :=
  [("restore-coordination", Coordination.run), ("restore-reconcile", ReconcileReplay.run),
   ("lifecycle-prune", PruneReplay.run), ("registration-expiry", RegistrationReplay.run),
   ("backup-verify", BackupReplay.run), ("schema-ledger", LedgerReplay.run)]

end Reference.Lifecycle
