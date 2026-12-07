import Hub.Cache.Check
import Reference.Coordination
import Reference.Json
import Reference.Run

/-!
# Reference commands: the binary cache pipeline

`cache-roots`, `cache-tickets`, `cache-inventory`, `cache-gc`, and
`cache-deletion`. Each replays a list of steps through the model's own
`trace` and prints, for every step, whether the model accepted it (and the
reason if not), then a projection of the final state. A refused step changes
nothing and the replay continues, so one vector can show a stale actor being
refused and the work carrying on.

`cache-roots` replays `Hub.Cache.Roots` on its own, over the root tables and
the epoch that fences them. The other four replay the whole pipeline of
`Hub.Cache.Protocol` from an empty cache; they take the same input and differ
only in which tables of the final state they print.

## Shared shapes

```text
PLACEMENT: one of the names in "world"."placements" (default: "primary", "replica")
KEY:       {"kind": "narinfo", "hash": N} | {"kind": "nar", "nar": N}
IDENTITY:  {"etag": N, "size": N, "upload": N}
JOBID:     {"placement": PLACEMENT, "key": KEY, "epoch": N}
LEASE:     {"id": N, "begins": N, "expires": N}
OUTCOME:   {"accepted": true} | {"accepted": false, "reason": S}
```

Hashes, archive names, tickets, tokens, workers, and every other identity are
natural numbers. Every clock reading is the reading of the actor taking the
step, given in the step as `now`; the commands keep no clock of their own.
Table and column names in the output follow the SQL schema.
-/

open Lean

namespace Reference.Cache

open Hub.Cache
open Reference.Coordination (outcomeJson)

/-! ## Readers and writers shared by every command -/

/-- A list-of-numbers field; absent means empty. -/
def nats (j : Json) (key : String) : List Nat :=
  fieldOr (List Nat) j key []

/-- A list of numbers as a JSON array. -/
def natsJson (values : List Nat) : Json :=
  listJson (fun (n : Nat) => (n : Json)) values

/-- An optional number as JSON. -/
def optNat (value : Option Nat) : Json :=
  optJson (fun (n : Nat) => (n : Json)) value

/-- The names of the deployment's placements, in order. An input gives them
as `world.placements`; a placement is written by its name and is, in the
model, its position in this list. -/
class Names where
  /-- The placement names. -/
  names : List String

/-- The deployment an input describes has one placement per name. -/
instance [Names] : Placements := ⟨Names.names.length⟩

/-- The placement names an input gives; `primary` and `replica` when it
gives none. -/
def parseNames (j : Json) : List String :=
  fieldOr (List String) (fieldOr Json j "world" Json.null) "placements" ["primary", "replica"]

section

variable [Names]

/-- A placement field: one of the deployment's placement names. -/
def parsePlacement (j : Json) : Except String Placement := do
  let name ← field String j "placement"
  let index := Names.names.idxOf name
  if known : index < Placements.count then return ⟨index, known⟩
  else throw s!"unknown placement: {name}"

/-- A placement's name. -/
def placementName (p : Placement) : String :=
  Names.names.getD p.val "?"

/-- A surface object key. -/
def parseKey (j : Json) : Except String Key := do
  match (← field String j "kind") with
  | "narinfo" => return .narinfo (← field Nat j "hash")
  | "nar" => return .nar (← field Nat j "nar")
  | other => throw s!"unknown key kind: {other}"

/-- A key as JSON. -/
def keyJson : Key → Json
  | .narinfo h => Json.mkObj [("kind", "narinfo"), ("hash", h)]
  | .nar n => Json.mkObj [("kind", "nar"), ("nar", n)]

/-- A stored object's identity as JSON. -/
def identityJson (i : Identity) : Json :=
  Json.mkObj [("etag", i.etag), ("size", i.size), ("upload", i.upload)]

/-- A stored object's identity. -/
def parseIdentity (j : Json) : Identity :=
  { etag := nat j "etag", size := nat j "size", upload := nat j "upload" }

/-- A deletion job's identity. -/
def parseJobId (j : Json) : Except String JobId := do
  return ⟨⟨← parsePlacement j, ← parseKey (← field Json j "key")⟩, nat j "epoch"⟩

/-- A deletion job's identity as JSON. -/
def jobIdJson (id : JobId) : Json :=
  Json.mkObj [("placement", placementName id.loc.placement), ("key", keyJson id.loc.key),
    ("epoch", id.epoch)]

/-- A placement's answer to a conditional delete. -/
def parseOutcome : String → Except String Outcome
  | "deleted" => return .deleted
  | "notFound" => return .notFound
  | "preconditionFailed" => return .preconditionFailed
  | "backendError" => return .backendError
  | other => throw s!"unknown answer: {other}"

/-- The name of a placement's answer. -/
def outcomeName : Outcome → String
  | .deleted => "deleted"
  | .notFound => "notFound"
  | .preconditionFailed => "preconditionFailed"
  | .backendError => "backendError"

/-- The constants an input names: `Timing.standard`, overridden field by
field, with the deletion job constants under `job`. -/
def parseTiming (j : Json) : Timing :=
  let t := fieldOr Json j "timing" Json.null
  let jobs := fieldOr Json t "job" Json.null
  let std := Timing.standard
  { inventoryLease := fieldOr Nat t "inventoryLease" std.inventoryLease
    inventoryHeartbeat := fieldOr Nat t "inventoryHeartbeat" std.inventoryHeartbeat
    refreshLease := fieldOr Nat t "refreshLease" std.refreshLease
    capabilityLifetime := fieldOr Nat t "capabilityLifetime" std.capabilityLifetime
    skewGrace := fieldOr Nat t "skewGrace" std.skewGrace
    ticketLifetime := fieldOr Nat t "ticketLifetime" std.ticketLifetime
    skew := fieldOr Nat t "skew" std.skew
    unreferencedGrace := fieldOr Nat t "unreferencedGrace" std.unreferencedGrace
    orphanGrace := fieldOr Nat t "orphanGrace" std.orphanGrace
    removalGrace := fieldOr Nat t "removalGrace" std.removalGrace
    planTtl := fieldOr Nat t "planTtl" std.planTtl
    tombstoneRetention := fieldOr Nat t "tombstoneRetention" std.tombstoneRetention
    ticketRetention := fieldOr Nat t "ticketRetention" std.ticketRetention
    planRetention := fieldOr Nat t "planRetention" std.planRetention
    cleanupPage := fieldOr Nat t "cleanupPage" std.cleanupPage
    job :=
      { lease := fieldOr Nat jobs "lease" std.job.lease
        backoffBase := fieldOr Nat jobs "backoffBase" std.job.backoffBase
        backoffCap := fieldOr Nat jobs "backoffCap" std.job.backoffCap
        maxAttempts := fieldOr Nat jobs "maxAttempts" std.job.maxAttempts
        maxClaims := fieldOr Nat jobs "maxClaims" std.job.maxClaims
        retention := fieldOr Nat jobs "retention" std.job.retention } }

/-! ## `cache-roots`

```text
input:  {"epoch": N,
         "timing": {"refreshLease": N, "removalGrace": N, ...},
         "steps": [ROOTSTEP, ...],
         "ask": [N, ...]}
ROOTSTEP:
        {"op": "subscribe",      "sub": N, "index": N}
      | {"op": "subSet",         "sub": N, "expectVersion": N}
      | {"op": "subRetire",      "sub": N, "expectVersion": N, "now": N}
      | {"op": "index",          "sub": N, "rev": N}
      | {"op": "indexFail",      "sub": N}
      | {"op": "refreshBegin",   "id": N, "sub": N, "owner": N, "now": N}
      | {"op": "refreshStage",   "id": N, "owner": N, "hash": N}
      | {"op": "refreshPublish", "id": N, "owner": N, "now": N}
      | {"op": "refreshFail",    "id": N, "owner": N}
      | {"op": "refreshReap",    "id": N, "now": N}
      | {"op": "refreshPrune",   "id": N, "now": N}
      | {"op": "rootCreate",     "id": N, "hash": N, "lease": LEASE | null}
      | {"op": "leaseRenew",     "root": N, "expectLease": N, "next": LEASE}
      | {"op": "leaseRevoke",    "root": N, "expectLease": N}
      | {"op": "rootDelete",     "root": N}
output: {"steps": [OUTCOME, ...],
         "epoch": N,
         "cache_retention_subscriptions":
           [{"id": N, "version": N, "index": N, "current": N | null,
             "refreshed": N | null, "retired": N | null}, ...],
         "cache_retention_refreshes":
           [{"id": N, "sub": N, "state": "building" | "complete" | "failed",
             "owner": N | null, "expires": N | null,
             "expect_version": N, "expect_index": N, "expect_epoch": N,
             "expect_parent": N | null, "hashes": [N, ...],
             "retires_at": N | null}, ...],
         "manual_retention_roots":
           [{"id": N, "hash": N, "protection": "indefinite" | "leased",
             "lease": LEASE | null, "version": N, "deleted": B}, ...],
         "all_fresh": B,
         "answers": [{"cutoff": N, "active": [N, ...]}, ...]}
```

The replay starts from empty root tables at the given `epoch` (default 0).
`timing` overrides `Hub.Cache.Timing.standard` field by field; only
`refreshLease` and `removalGrace` matter here. `hashes` lists a refresh's
staged reasons, newest first. `owner` and `expires` are set while a refresh
is building. A leased root whose `lease` is `null` was revoked. `all_fresh`
says whether every live subscription's current refresh was built from its
registry's current index. Each cutoff in `ask` is answered with the hashes
the root query returns at that cutoff in the final state. Reasons are
`duplicate`, `noSuchSubscription`, `staleVersion`, `retired`,
`refreshInProgress`, `noSuchRefresh`, `notOwner`, `leaseExpired`,
`staleIndex`, `staleEpoch`, `staleParent`, `leaseLive`, `notPrunable`,
`noSuchRoot`, `staleLease`, and `leaseGap`. -/

namespace Roots

open Hub.Cache.Roots (Sub Refresh Manual Lease Phase Cell activeAt allFresh)

/-- The name of a refusal. -/
def refusalName : Hub.Cache.Roots.Refusal → String
  | .duplicate => "duplicate"
  | .noSuchSubscription => "noSuchSubscription"
  | .staleVersion => "staleVersion"
  | .retired => "retired"
  | .refreshInProgress => "refreshInProgress"
  | .noSuchRefresh => "noSuchRefresh"
  | .notOwner => "notOwner"
  | .leaseExpired => "leaseExpired"
  | .staleIndex => "staleIndex"
  | .staleEpoch => "staleEpoch"
  | .staleParent => "staleParent"
  | .leaseLive => "leaseLive"
  | .notPrunable => "notPrunable"
  | .noSuchRoot => "noSuchRoot"
  | .staleLease => "staleLease"
  | .leaseGap => "leaseGap"

/-- A retention lease. -/
def parseLease (j : Json) : Lease :=
  { id := nat j "id", begins := nat j "begins", expires := nat j "expires" }

/-- One root step of the input. -/
def parseStep (j : Json) : Except String Hub.Cache.Roots.Event := do
  let op ← field String j "op"
  match op with
  | "subscribe" => return .subscribe (nat j "sub") (nat j "index")
  | "subSet" => return .subSet (nat j "sub") (nat j "expectVersion")
  | "subRetire" => return .subRetire (nat j "sub") (nat j "expectVersion") (nat j "now")
  | "index" => return .index (nat j "sub") (nat j "rev")
  | "indexFail" => return .indexFail (nat j "sub")
  | "refreshBegin" => return .refreshBegin (nat j "id") (nat j "sub") (nat j "owner") (nat j "now")
  | "refreshStage" => return .refreshStage (nat j "id") (nat j "owner") (nat j "hash")
  | "refreshPublish" => return .refreshPublish (nat j "id") (nat j "owner") (nat j "now")
  | "refreshFail" => return .refreshFail (nat j "id") (nat j "owner")
  | "refreshReap" => return .refreshReap (nat j "id") (nat j "now")
  | "refreshPrune" => return .refreshPrune (nat j "id") (nat j "now")
  | "rootCreate" =>
    return .rootCreate (nat j "id") (nat j "hash") ((fieldOpt Json j "lease").bind fun l =>
      if l.isNull then none else some (parseLease l))
  | "leaseRenew" =>
    return .leaseRenew (nat j "root") (nat j "expectLease") (parseLease (← field Json j "next"))
  | "leaseRevoke" => return .leaseRevoke (nat j "root") (nat j "expectLease")
  | "rootDelete" => return .rootDelete (nat j "root")
  | other => throw s!"unknown root step: {other}"

/-- A subscription row as JSON. -/
def subJson (sb : Sub) : Json :=
  Json.mkObj [("id", sb.id), ("version", sb.version), ("index", sb.index),
    ("current", optNat sb.current), ("refreshed", optNat sb.refreshed),
    ("retired", optNat sb.retired)]

/-- A refresh phase as the fields that describe it; the rest are `null`. -/
def phaseFields : Phase → List (String × Json)
  | .building owner expires => [("state", "building"), ("owner", owner), ("expires", expires)]
  | .complete => [("state", "complete")]
  | .failed => [("state", "failed")]

/-- A refresh row as JSON. -/
def refreshJson (r : Refresh) : Json :=
  let described := phaseFields r.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj [("id", r.id), ("sub", r.sub), slot "state", slot "owner", slot "expires",
    ("expect_version", r.expectVersion), ("expect_index", r.expectIndex),
    ("expect_epoch", r.expectEpoch), ("expect_parent", optNat r.expectParent),
    ("hashes", natsJson r.hashes), ("retires_at", optNat r.retiresAt)]

/-- A lease as JSON. -/
def leaseJson (l : Lease) : Json :=
  Json.mkObj [("id", l.id), ("begins", l.begins), ("expires", l.expires)]

/-- A manual root row as JSON, with its head lease. -/
def manualJson (m : Manual) : Json :=
  let (kind, head) : String × Option Lease :=
    match m.protection with
    | .indefinite => ("indefinite", none)
    | .leased head => ("leased", head)
  Json.mkObj [("id", m.id), ("hash", m.hash), ("protection", kind),
    ("lease", optJson leaseJson head), ("version", m.version), ("deleted", Json.bool m.deleted)]

/-- The root tables as output fields. -/
def tables (st : Hub.Cache.Roots.State) : List (String × Json) :=
  [("cache_retention_subscriptions", listJson subJson st.subs),
   ("cache_retention_refreshes", listJson refreshJson st.refreshes),
   ("manual_retention_roots", listJson manualJson st.manuals),
   ("all_fresh", Json.bool (allFresh st))]

/-- Replays root steps and answers the root query at each cutoff asked. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let start : Cell := { epoch := nat j "epoch", roots := Hub.Cache.Roots.State.initial }
  let (outcomes, final) := Hub.Cache.Roots.trace (parseTiming j) start events
  let answers := (nats j "ask").map fun (cutoff : Nat) =>
    Json.mkObj [("cutoff", cutoff), ("active", natsJson (activeAt final.roots cutoff))]
  return Json.mkObj
    ([("steps", listJson (outcomeJson refusalName) outcomes), ("epoch", final.epoch)] ++
      tables final.roots ++ [("answers", Json.arr answers.toArray)])

end Roots

/-! ## The pipeline commands: shared input

```text
input:  {"world": {"narOf": [[HASH, NAR], ...], "refsOf": [[HASH, [HASH, ...]], ...],
                   "quota": N, "placements": [NAME, ...]},
         "timing": {"ticketLifetime": N, "unreferencedGrace": N, ...,
                    "job": {"lease": N, "backoffBase": N, "backoffCap": N,
                            "maxAttempts": N, "maxClaims": N, "retention": N}},
         "policy": {"applyFencesTickets": B, "exactIdentity": B, "markFenced": B,
                    "pruneCoveredOnly": B, "scanExcludesDeletion": B,
                    "strictDependency": B},
         "hashes": [HASH, ...],
         "steps": [STEP, ...]}
STEP:   {"op": "ticketBegin", "id": N, "key": KEY, "placement": PLACEMENT, "size": N, "now": N}
      | {"op": "upload", "id": N, "etag": N}
      | {"op": "ticketComplete" | "ticketRecover" | "ticketAbort" | "ticketPrune",
         "id": N, "now": N}
      | {"op": "inventoryBegin", "now": N}
      | {"op": "inventoryHeartbeat", "token": N, "now": N}
      | {"op": "inventoryScan", "token": N, "placement": PLACEMENT}
      | {"op": "inventoryPublish", "token": N, "now": N}
      | {"op": "inventoryFail", "token": N}
      | {"op": "inventoryReap", "now": N}
      | {"op": "root", "event": ROOTSTEP}
      | {"op": "markBegin", "id": N, "now": N}
      | {"op": "markComplete", "id": N, "marks": [HASH, ...], "errors": [HASH, ...]}
      | {"op": "markFail", "id": N}
      | {"op": "planCreate", "id": N, "now": N,
         "candidates": [{"hash": N, "version": N, "since": N}, ...],
         "orphans": [NAR, ...]}
      | {"op": "acknowledge" | "gcApply", "plan": N, "now": N}
      | {"op": "planPrune", "id": N, "now": N}
      | {"op": "claimPrune", "epoch": N}
      | {"op": "job", "event": JOBSTEP}
      | {"op": "land" | "close" | "receiptPrune", "id": JOBID, "attempt": N}
      | {"op": "respond", "id": JOBID, "claim": N,
         "answer": "deleted" | "notFound" | "preconditionFailed" | "backendError"}
      | {"op": "reap", "hash": N, "now": N}
      | {"op": "writeOff", "placement": PLACEMENT, "key": KEY}
      | {"op": "hold" | "unhold", "bytes": N}
JOBSTEP:
        {"op": "submit",    "id": JOBID, "payload": IDENTITY, "needs": [JOBID, ...]}
      | {"op": "release",   "id": JOBID}
      | {"op": "claim",     "id": JOBID, "worker": N, "now": N}
      | {"op": "heartbeat", "id": JOBID, "claim": N, "now": N}
      | {"op": "complete",  "id": JOBID, "claim": N, "result": ANSWER, "now": N}
      | {"op": "fail",      "id": JOBID, "claim": N, "now": N}
      | {"op": "lapse" | "cascade" | "abandon" | "prune", "id": JOBID, "now": N}
      | {"op": "crash",     "worker": N}
```

The replay starts from an empty cache. `world` fixes what never changes
about a store path: the archive its narinfo names (default: the archive with
the same number as the hash), the store paths it refers to (default: none),
the byte quota (default 1000000), and the deployment's placements, by name
and in order (default `primary` and `replica`; any number may be given). `timing` overrides
`Hub.Cache.Timing.standard` field by field. `policy` switches individual
rules off; every field defaults to true, which is the specification, so a
vector that sets one to false replays a weakened design. `hashes` names the
store paths whose locations are printed: the narinfo of each and the archive
each names, on every placement.

In an owner step on a job, `claim` is the claim number the worker was given:
the job's `claims` value after its claim was accepted. The epoch in a JOBID
is the cache epoch at the apply that created the job.

Reasons are the names of the model's refusals: `duplicate`, `keyBusy`,
`quotaExceeded`, `notHeld`, `deletionActive`, `narMissing`, `noSuchTicket`,
`ticketNotActive`, `notWritten`, `notExpired`, `alreadyWritten`,
`ticketRetained`, `inventoryBusy`, `deletionDraining`, `noInventory`,
`staleToken`, `leaseExpired`, `scanIncomplete`, `leaseLive`,
`ticketsHold`, `neverInventoried`, `noSuchMark`, `staleEpoch`, `markInvalid`,
`noMark`, `markUnclean`, `candidateIneligible`, `graceNotElapsed`, `referrerLive`,
`noSuchPlan`, `planApplied`, `planExpired`, `markSuperseded`,
`alreadyEnabled`, `destructionDisabled`, `epochClaimed`, `inventoryBuilding`,
`rootsStale`, `planRetained`, `planClaimed`, `noSuchClaim`, `claimHasJobs`,
`notSubmittable`, `narinfoPresent`, `noResponse`, `responseNotSuccess`,
`responseNotFailure`, `receiptsRemain`, `noSuchReceipt`, `notFlying`,
`noSuchJob`, `notOwner`, `alreadyAnswered`, `untruthful`, `stillClaimed`,
`stillFlying`, `jobActive`, `notCatalogued`, `notReapable`, `stillPresent`,
`liveReference`, `referenceMissing`, `notLeaked`, `stillStored`,
`candidateOrder`, and `orphanIneligible`. A refusal of the root
tables is printed as `roots.` and a `cache-roots` reason; a refusal of the
job table as `job.` and a `job` reason. -/

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .duplicate => "duplicate"
  | .keyBusy => "keyBusy"
  | .quotaExceeded => "quotaExceeded"
  | .notHeld => "notHeld"
  | .deletionActive => "deletionActive"
  | .narMissing => "narMissing"
  | .noSuchTicket => "noSuchTicket"
  | .ticketNotActive => "ticketNotActive"
  | .notWritten => "notWritten"
  | .notExpired => "notExpired"
  | .alreadyWritten => "alreadyWritten"
  | .ticketRetained => "ticketRetained"
  | .inventoryBusy => "inventoryBusy"
  | .deletionDraining => "deletionDraining"
  | .noInventory => "noInventory"
  | .staleToken => "staleToken"
  | .leaseExpired => "leaseExpired"
  | .scanIncomplete => "scanIncomplete"
  | .leaseLive => "leaseLive"
  | .roots why => s!"roots.{Roots.refusalName why}"
  | .ticketsHold => "ticketsHold"
  | .neverInventoried => "neverInventoried"
  | .noSuchMark => "noSuchMark"
  | .staleEpoch => "staleEpoch"
  | .markInvalid => "markInvalid"
  | .noMark => "noMark"
  | .markUnclean => "markUnclean"
  | .candidateIneligible => "candidateIneligible"
  | .graceNotElapsed => "graceNotElapsed"
  | .referrerLive => "referrerLive"
  | .noSuchPlan => "noSuchPlan"
  | .planApplied => "planApplied"
  | .planExpired => "planExpired"
  | .markSuperseded => "markSuperseded"
  | .alreadyEnabled => "alreadyEnabled"
  | .destructionDisabled => "destructionDisabled"
  | .epochClaimed => "epochClaimed"
  | .inventoryBuilding => "inventoryBuilding"
  | .rootsStale => "rootsStale"
  | .planRetained => "planRetained"
  | .planClaimed => "planClaimed"
  | .noSuchClaim => "noSuchClaim"
  | .claimHasJobs => "claimHasJobs"
  | .job why => s!"job.{Reference.Coordination.Job.refusalName why}"
  | .notSubmittable => "notSubmittable"
  | .narinfoPresent => "narinfoPresent"
  | .noResponse => "noResponse"
  | .responseNotSuccess => "responseNotSuccess"
  | .responseNotFailure => "responseNotFailure"
  | .receiptsRemain => "receiptsRemain"
  | .noSuchReceipt => "noSuchReceipt"
  | .notFlying => "notFlying"
  | .noSuchJob => "noSuchJob"
  | .notOwner => "notOwner"
  | .alreadyAnswered => "alreadyAnswered"
  | .untruthful => "untruthful"
  | .stillClaimed => "stillClaimed"
  | .stillFlying => "stillFlying"
  | .jobActive => "jobActive"
  | .notCatalogued => "notCatalogued"
  | .notReapable => "notReapable"
  | .stillPresent => "stillPresent"
  | .liveReference => "liveReference"
  | .referenceMissing => "referenceMissing"
  | .notLeaked => "notLeaked"
  | .stillStored => "stillStored"
  | .candidateOrder => "candidateOrder"
  | .orphanIneligible => "orphanIneligible"

/-- The fixed content of the store paths an input names. -/
def parseWorld (j : Json) : World :=
  let given := fieldOr Json j "world" Json.null
  let narOf := fieldOr (List (Nat × Nat)) given "narOf" []
  let refsOf := fieldOr (List (Nat × List Nat)) given "refsOf" []
  { narOf := fun h => (narOf.lookup h).getD h
    refsOf := fun h => (refsOf.lookup h).getD []
    quota := fieldOr Nat given "quota" 1000000 }

/-- The rules an input leaves in force; each defaults to on. -/
def parsePolicy (j : Json) : Policy :=
  let given := fieldOr Json j "policy" Json.null
  { applyFencesTickets := fieldOr Bool given "applyFencesTickets" true
    exactIdentity := fieldOr Bool given "exactIdentity" true
    markFenced := fieldOr Bool given "markFenced" true
    pruneCoveredOnly := fieldOr Bool given "pruneCoveredOnly" true
    scanExcludesDeletion := fieldOr Bool given "scanExcludesDeletion" true
    strictDependency := fieldOr Bool given "strictDependency" true }

/-- One step on the deletion job table. -/
def parseJobStep (j : Json) : Except String JobEvent := do
  let op ← field String j "op"
  if op == "crash" then return .crash (nat j "worker")
  let id ← parseJobId (← field Json j "id")
  match op with
  | "submit" =>
    return .submit id (parseIdentity (fieldOr Json j "payload" Json.null))
      (← (items j "needs").mapM parseJobId)
  | "release" => return .release id
  | "claim" => return .claim id (nat j "worker") (nat j "now")
  | "heartbeat" => return .heartbeat id (nat j "claim") (nat j "now")
  | "complete" =>
    return .complete id (nat j "claim") (← parseOutcome (← field String j "result")) (nat j "now")
  | "fail" => return .fail id (nat j "claim") (nat j "now")
  | "lapse" => return .lapse id (nat j "now")
  | "cascade" => return .cascade id (nat j "now")
  | "abandon" => return .abandon id (nat j "now")
  | "prune" => return .prune id (nat j "now")
  | other => throw s!"unknown job step: {other}"

/-- One planned candidate. -/
def parseCandidate (j : Json) : Candidate :=
  { hash := nat j "hash", version := nat j "version", since := nat j "since" }

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let request : Except String (JobId × Nat) := do
    return (← parseJobId (← field Json j "id"), nat j "attempt")
  match op with
  | "ticketBegin" =>
    return .ticketBegin (nat j "id") (← parseKey (← field Json j "key")) (← parsePlacement j)
      (nat j "size") (nat j "now")
  | "upload" => return .upload (nat j "id") (nat j "etag")
  | "ticketComplete" => return .ticketComplete (nat j "id") (nat j "now")
  | "ticketRecover" => return .ticketRecover (nat j "id") (nat j "now")
  | "ticketAbort" => return .ticketAbort (nat j "id") (nat j "now")
  | "ticketPrune" => return .ticketPrune (nat j "id") (nat j "now")
  | "inventoryBegin" => return .inventoryBegin (nat j "now")
  | "inventoryHeartbeat" => return .inventoryHeartbeat (nat j "token") (nat j "now")
  | "inventoryScan" => return .inventoryScan (nat j "token") (← parsePlacement j)
  | "inventoryPublish" => return .inventoryPublish (nat j "token") (nat j "now")
  | "inventoryFail" => return .inventoryFail (nat j "token")
  | "inventoryReap" => return .inventoryReap (nat j "now")
  | "root" => return .root (← Roots.parseStep (← field Json j "event"))
  | "markBegin" => return .markBegin (nat j "id") (nat j "now")
  | "markComplete" => return .markComplete (nat j "id") (nats j "marks") (nats j "errors")
  | "markFail" => return .markFail (nat j "id")
  | "planCreate" =>
    return .planCreate (nat j "id") ((items j "candidates").map parseCandidate) (nats j "orphans")
      (nat j "now")
  | "acknowledge" => return .acknowledge (nat j "plan") (nat j "now")
  | "gcApply" => return .gcApply (nat j "plan") (nat j "now")
  | "planPrune" => return .planPrune (nat j "id") (nat j "now")
  | "claimPrune" => return .claimPrune (nat j "epoch")
  | "job" => return .job (← parseJobStep (← field Json j "event"))
  | "land" => let (id, attempt) ← request; return .land id attempt
  | "respond" =>
    return .respond (← parseJobId (← field Json j "id")) (nat j "claim")
      (← parseOutcome (← field String j "answer"))
  | "close" => let (id, attempt) ← request; return .close id attempt
  | "receiptPrune" => let (id, attempt) ← request; return .receiptPrune id attempt
  | "reap" => return .reap (nat j "hash") (nat j "now")
  | "writeOff" => return .writeOff ⟨← parsePlacement j, ← parseKey (← field Json j "key")⟩
  | "hold" => return .hold (nat j "bytes")
  | "unhold" => return .unhold (nat j "bytes")
  | other => throw s!"unknown cache step: {other}"

/-! ## The pipeline commands: printing the final state -/

/-- What a replay leaves to print: the world, the locations and keys the
input asked about, and the final state. -/
structure View where
  /-- The fixed content of the store paths. -/
  world : World
  /-- The store paths the input asked about. -/
  hashes : List Hash
  /-- The final state. -/
  state : State

/-- The keys printed: each store path's narinfo and the archive it names. -/
def View.keys (v : View) : List Key :=
  (v.hashes.flatMap fun h => [Key.narinfo h, Key.nar (v.world.narOf h)]).eraseDups

/-- The locations printed: every printed key on every placement. -/
def View.locs (v : View) : List Loc :=
  Placement.all.flatMap fun p => v.keys.map fun k => ⟨p, k⟩

/-- A section of the output: some fields read off the final state. -/
abbrev Section := View → List (String × Json)

/-- What is stored, or was observed, at each printed location. -/
def storeJson (v : View) (store : Store) : Json :=
  listJson (fun (l : Loc) =>
    Json.mkObj [("placement", placementName l.placement), ("key", keyJson l.key),
      ("object", optJson identityJson (store l))]) v.locs

/-- A presence row's state and identity. -/
def presFields : Pres → List (String × Json)
  | .missing => [("state", "missing"), ("identity", Json.null)]
  | .present i => [("state", "present"), ("identity", identityJson i)]
  | .deleting i => [("state", "deleting"), ("identity", identityJson i)]

/-- A ticket phase as the fields that describe it; the rest are `null`. -/
def ticketFields : TicketPhase → List (String × Json)
  | .active => [("state", "active")]
  | .completed uncertain attempt =>
    [("state", "completed"), ("uncertain", Json.bool uncertain), ("completed_under", attempt)]
  | .covered generation => [("state", "covered"), ("covered_generation", generation)]
  | .aborted => [("state", "aborted")]

/-- A ticket row as JSON. -/
def ticketJson (t : Ticket) : Json :=
  let described := ticketFields t.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj [("id", t.id), ("key", keyJson t.key), ("placement", placementName t.placement),
    ("size", t.size), ("expires", t.expires), slot "state", slot "uncertain",
    slot "completed_under", slot "covered_generation", ("written", Json.bool t.written),
    ("finished", optNat t.finished)]

/-- A catalog row as JSON. -/
def objJson (o : Obj) : Json :=
  Json.mkObj [("hash", o.hash), ("version", o.version),
    ("lifecycle_state", if o.active then "active" else "tombstoned"),
    ("tombstoned_at", optNat o.tombstoned), ("unreferenced_since", optNat o.unreferencedSince)]

/-- A job phase as the fields that describe it; the rest are `null`. -/
def jobFields : Hub.Job.Phase Nat Outcome → List (String × Json)
  | .blocked => [("phase", "blocked")]
  | .pending => [("phase", "pending")]
  | .claimed owner expires => [("phase", "claimed"), ("owner", owner), ("expires", expires)]
  | .retry after => [("phase", "retry"), ("after", after)]
  | .succeeded result => [("phase", "succeeded"), ("result", outcomeName result)]
  | .dead reason => [("phase", "dead"), ("reason", Reference.Coordination.Job.deathName reason)]

/-- A deletion job row as JSON, with every phase-specific field present. -/
def jobJson (j : DelJob) : Json :=
  let described := jobFields j.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj [("id", jobIdJson j.id), ("payload", identityJson j.payload),
    ("needs", listJson jobIdJson j.needs), slot "phase", slot "owner", slot "expires",
    slot "after", slot "result", slot "reason", ("attempt", j.attempt), ("claims", j.claims),
    ("finished", optNat j.finished)]

/-- A delete request receipt as JSON. -/
def receiptJson (r : Receipt) : Json :=
  Json.mkObj [("job", jobIdJson r.job), ("attempt", r.attempt), ("expect", identityJson r.expect),
    ("flying", Json.bool r.flying),
    ("response", optJson (fun (o : Outcome) => (outcomeName o : Json)) r.response)]

/-- A building mark generation as JSON. -/
def markGenJson (g : MarkGen) : Json :=
  Json.mkObj [("id", g.id), ("epoch", g.epoch), ("cutoff", g.cutoff), ("roots", natsJson g.roots)]

/-- The head mark generation as JSON. -/
def markJson (m : Mark) : Json :=
  Json.mkObj [("id", m.id), ("epoch", m.epoch), ("cutoff", m.cutoff), ("marks", natsJson m.marks),
    ("coverage_errors", natsJson m.errors), ("clean", Json.bool m.clean)]

/-- A plan row as JSON. -/
def planJson (p : Plan) : Json :=
  let candidate (c : Candidate) : Json :=
    Json.mkObj [("hash", c.hash), ("version", c.version), ("since", c.since)]
  Json.mkObj [("id", p.id), ("epoch", p.epoch), ("mark", p.mark),
    ("candidates", listJson candidate p.candidates), ("orphans", natsJson p.orphans),
    ("expires", p.expires), ("applied", Json.bool p.applied), ("skipped", natsJson p.skipped)]

/-- The write tickets. -/
def ticketsSection : Section := fun v =>
  [("cache_write_tickets", listJson ticketJson v.state.tickets)]

/-- The quota counters and the ledger of charges behind `used`. -/
def quotaSection : Section := fun v =>
  let charge (c : Charge) : Json :=
    Json.mkObj [("placement", placementName c.loc.placement), ("key", keyJson c.loc.key),
      ("size", c.size)]
  [("reserved", v.state.reserved), ("used", v.state.used), ("held", v.state.held),
   ("quota_ledger", listJson charge v.state.ledger)]

/-- For each printed key, whether a ticket still fences it and whether one
may have changed what is stored under it. -/
def fencesSection : Section := fun v =>
  [("ticket_fences", listJson (fun (k : Key) =>
      Json.mkObj [("key", keyJson k), ("holds", Json.bool (holdsOn v.world v.state.tickets k)),
        ("dirty", Json.bool (dirtyOn v.state.tickets k))]) v.keys)]

/-- What is stored at the printed locations. -/
def storeSection : Section := fun v => [("store", storeJson v v.state.store)]

/-- The presence rows of the printed locations. -/
def presenceSection : Section := fun v =>
  [("object_placements", listJson (fun (l : Loc) =>
      Json.mkObj ([("placement", (placementName l.placement : Json)), ("key", keyJson l.key)] ++
        presFields (v.state.presence l))) v.locs)]

/-- The catalog. -/
def objectsSection : Section := fun v => [("cache_objects", listJson objJson v.state.objects)]

/-- The inventory row and the attempt being staged. -/
def inventorySection : Section := fun v =>
  let building (b : Build) : Json :=
    Json.mkObj [("owner_token", b.attempt), ("expires", b.expires),
      ("scanned", listJson (fun (p : Placement) => (placementName p : Json)) b.scanned),
      ("staged", storeJson v b.staged)]
  [("inventory", Json.mkObj
      [("inventory_generation", v.state.inventory.generation),
       ("attempts_begun", v.state.inventory.begun),
       ("building", optJson building v.state.inventory.building)])]

/-- The collection-state row. -/
def gcStateSection : Section := fun v =>
  [("cache_gc_state", Json.mkObj
      [("epoch", v.state.epoch), ("destructive_enabled", Json.bool v.state.destructive)])]

/-- The mark generations, plans, and apply claims. -/
def collectionSection : Section := fun v =>
  let claim (c : Claim) : Json := Json.mkObj [("epoch", c.epoch), ("plan", c.plan)]
  [("cache_gc_generations", Json.mkObj
      [("building", listJson markGenJson v.state.marking),
       ("head", optJson markJson v.state.mark)]),
   ("cache_gc_plans", listJson planJson v.state.plans),
   ("cache_gc_apply_claims", listJson claim v.state.claims)]

/-- The roots as collection sees them: what is rooted at the head mark's
cutoff, and whether every live subscription is fresh. -/
def rootsSection : Section := fun v =>
  let active := v.state.mark.map fun m => Hub.Cache.Roots.activeAt v.state.roots m.cutoff
  [("roots", Json.mkObj
      [("active_at_head_cutoff", optJson natsJson active),
       ("all_fresh", Json.bool (Hub.Cache.Roots.allFresh v.state.roots))])]

/-- The deletion jobs. -/
def jobsSection : Section := fun v =>
  [("object_deletion_jobs", listJson jobJson v.state.jobs.jobs)]

/-- The delete request receipts. -/
def receiptsSection : Section := fun v =>
  [("object_deletion_attempts", listJson receiptJson v.state.receipts)]

/-- The name of a reason a job is dead. -/
def deathName : Hub.Job.Death → String := Reference.Coordination.Job.deathName

/-- The leak records: the deletions given up and not yet settled. -/
def leaksSection : Section := fun v =>
  let leak (x : Leak) : Json :=
    Json.mkObj [("job", jobIdJson x.job), ("bytes", x.bytes), ("reason", deathName x.reason)]
  [("object_deletion_leaks", listJson leak v.state.leaks)]

/-- The orphan table: stored archives no catalogued narinfo names. -/
def orphansSection : Section := fun v =>
  let orphan (x : Orphan) : Json := Json.mkObj [("nar", x.nar), ("since", x.since)]
  [("cache_orphans", listJson orphan v.state.orphans)]

/-- The bytes confirmed removed, the bytes of dead job rows still in the
table, and the bytes of the unsettled leak records. -/
def accountingSection : Section := fun v =>
  [("reclaimed_bytes", reclaimed v.state.jobs.jobs), ("leaked_bytes", leaked v.state.jobs.jobs),
   ("unsettled_leak_bytes", leakedBytes v.state.leaks)]

/-- Replays the input's steps from an empty cache through the model's trace
and prints the per-step outcomes, the epoch, and the given sections of the
final state. -/
def replayWith (sections : List Section) (j : Json) : Except String Json := do
  let world := parseWorld j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace (parsePolicy j) world (parseTiming j) State.initial events
  let view : View := { world := world, hashes := nats j "hashes", state := final }
  return Json.mkObj
    ([("steps", listJson (outcomeJson refusalName) outcomes), ("epoch", final.epoch)] ++
      sections.flatMap fun part => part view)

end

/-- Reads the deployment's placement names from the input, then replays the
input in that deployment and prints the given sections. -/
def runWith (sections : (names : Names) → List (@Section names)) (j : Json) :
    Except String Json :=
  let names : Names := ⟨parseNames j⟩
  @replayWith names (sections names) j

/-! ## `cache-tickets`

```text
output: {"steps": [OUTCOME, ...],
         "epoch": N,
         "cache_write_tickets": [TICKET, ...],
         "reserved": N, "used": N, "held": N,
         "quota_ledger": [{"placement": PLACEMENT, "key": KEY, "size": N}, ...],
         "ticket_fences": [{"key": KEY, "holds": B, "dirty": B}, ...],
         "store": [{"placement": PLACEMENT, "key": KEY, "object": IDENTITY | null}, ...],
         "object_placements":
           [{"placement": PLACEMENT, "key": KEY,
             "state": "missing" | "present" | "deleting", "identity": IDENTITY | null}, ...],
         "object_deletion_jobs": [JOB, ...],
         "object_deletion_attempts": [RECEIPT, ...]}
TICKET: {"id": N, "key": KEY, "placement": PLACEMENT, "size": N, "expires": N,
         "state": "active" | "completed" | "covered" | "aborted",
         "uncertain": B | null, "completed_under": N | null,
         "covered_generation": N | null, "written": B, "finished": N | null}
```

The upload half: tickets, quota, and what reached the placements.
`uncertain` and `completed_under` are set while a ticket is completed and
uncovered: whether recovery completed it without observing the object, and
the newest inventory attempt begun at that moment. `reserved` is the quota
bytes held by active tickets. `used` is the bytes charged for what was
written, and `quota_ledger` lists the charge of each location, in the order
the charges were last written; `used` is its total. `held` is the bytes
counted for provider uploads whose abort could not be confirmed (`hold`,
`unhold`); an admission is refused `quotaExceeded` when the three counters
and its size exceed the quota.
`ticket_fences` says, for each printed key, whether some active or uncovered
ticket still protects it (`holds`, which for an archive includes the ticket
of a narinfo naming it) and whether some ticket may have changed what is
stored under it since the last covering inventory (`dirty`). The deletion
jobs and receipts are printed because an unfinished job or a request that
may still land refuses a ticket on its key; `JOB` and `RECEIPT` are as in
`cache-deletion`. -/

namespace Tickets

/-- Replays pipeline steps and prints the upload tables. -/
def run : Json → Except String Json :=
  runWith fun _ => [ticketsSection, quotaSection, fencesSection, storeSection, presenceSection, jobsSection,
    receiptsSection]

end Tickets

/-! ## `cache-inventory`

```text
output: {"steps": [OUTCOME, ...],
         "epoch": N,
         "inventory":
           {"inventory_generation": N, "attempts_begun": N,
            "building": {"owner_token": N, "expires": N, "scanned": [PLACEMENT, ...],
                         "staged": [{"placement": PLACEMENT, "key": KEY,
                                     "object": IDENTITY | null}, ...]} | null},
         "cache_objects":
           [{"hash": N, "version": N, "lifecycle_state": "active" | "tombstoned",
             "tombstoned_at": N | null, "unreferenced_since": N | null}, ...],
         "object_placements": [...],
         "cache_write_tickets": [TICKET, ...],
         "store": [...],
         "cache_orphans": [{"nar": N, "since": N}, ...],
         "object_deletion_leaks": [LEAK, ...],
         "reserved": N, "used": N, "held": N, "quota_ledger": [...]}
```

The inventory half: the attempt being staged, and the catalog, presence
rows, and ticket coverage a publication wrote. `owner_token` is the attempt
number, which every scanner step must present. `staged` is what the scans
have observed so far at the printed locations; `store` is what is there
now, so a stale observation shows as a difference between the two.
`cache_orphans` is the orphan table the last publication wrote: each archive
that is stored and that no catalogued narinfo names, with the publisher's
clock reading when it was first recorded. A publication also settles leak
records by what it observed, returning the charge of a location it found
empty, so the leak records and the quota counters are printed; `LEAK` is as
in `cache-deletion`. `object_placements`, `store`, and `TICKET` are as in
`cache-tickets`. -/

namespace Inventory

/-- Replays pipeline steps and prints the inventory tables. -/
def run : Json → Except String Json :=
  runWith fun _ => [inventorySection, objectsSection, presenceSection, ticketsSection, storeSection,
    orphansSection, leaksSection, quotaSection]

end Inventory

/-! ## `cache-gc`

```text
output: {"steps": [OUTCOME, ...],
         "epoch": N,
         "cache_gc_state": {"epoch": N, "destructive_enabled": B},
         "cache_objects": [...],
         "cache_gc_generations":
           {"building": [{"id": N, "epoch": N, "cutoff": N, "roots": [N, ...]}, ...],
            "head": {"id": N, "epoch": N, "cutoff": N, "marks": [N, ...],
                     "coverage_errors": [N, ...], "clean": B} | null},
         "cache_gc_plans":
           [{"id": N, "epoch": N, "mark": N, "expires": N, "applied": B,
             "candidates": [{"hash": N, "version": N, "since": N}, ...],
             "orphans": [NAR, ...], "skipped": [HASH, ...]}, ...],
         "cache_gc_apply_claims": [{"epoch": N, "plan": N}, ...],
         "roots": {"active_at_head_cutoff": [N, ...] | null, "all_fresh": B},
         "object_deletion_jobs": [JOB, ...],
         "object_placements": [...],
         "cache_write_tickets": [TICKET, ...],
         "cache_orphans": [...]}
```

The logical half of collection: mark, plan, acknowledge, apply. A plan's
`orphans` are the orphan archives it deletes, and `skipped` the candidates
its apply left alone because an upload was in progress on them or on a store
path referring to them (empty until applied); `cache_orphans` is as in
`cache-inventory`. A building
generation shows the epoch and the roots its begin recorded; the head shows
the epoch it was completed at. `roots.active_at_head_cutoff` is the root
query evaluated now at the head generation's cutoff (`null` without a head),
so a root added after the mark shows as a hash that is rooted and not
marked. `cache_objects`, `object_placements`, and `TICKET` are as in
`cache-inventory` and `cache-tickets`; `JOB` is as in `cache-deletion`. -/

namespace Gc

/-- Replays pipeline steps and prints the collection tables. -/
def run : Json → Except String Json :=
  runWith fun _ => [gcStateSection, objectsSection, collectionSection, rootsSection, jobsSection,
    presenceSection, ticketsSection, orphansSection]

end Gc

/-! ## `cache-deletion`

```text
output: {"steps": [OUTCOME, ...],
         "epoch": N,
         "object_deletion_jobs": [JOB, ...],
         "object_deletion_attempts": [RECEIPT, ...],
         "object_placements": [...],
         "store": [...],
         "cache_objects": [...],
         "cache_gc_plans": [...], "cache_gc_apply_claims": [...],
         "cache_gc_generations": {...},
         "reserved": N, "used": N, "held": N, "quota_ledger": [...],
         "cache_orphans": [...],
         "object_deletion_leaks": [LEAK, ...],
         "reclaimed_bytes": N, "leaked_bytes": N, "unsettled_leak_bytes": N}
LEAK:    {"job": JOBID, "bytes": N, "reason": "exhausted" | "abandoned" | "upstream"}
JOB:     {"id": JOBID, "payload": IDENTITY, "needs": [JOBID, ...],
          "phase": "blocked" | "pending" | "claimed" | "retry" | "succeeded" | "dead",
          "owner": N | null, "expires": N | null, "after": N | null,
          "result": "deleted" | "notFound" | null,
          "reason": "exhausted" | "abandoned" | "upstream" | null,
          "attempt": N, "claims": N, "finished": N | null}
RECEIPT: {"job": JOBID, "attempt": N, "expect": IDENTITY, "flying": B,
          "response": "deleted" | "notFound" | "preconditionFailed" | "backendError" | null}
```

The physical half of collection. A job's `payload` is the identity it may
remove; `owner` and `expires` are set while claimed, `after` while waiting
to retry, `result` when succeeded, `reason` when dead. A receipt is the
durable record of one delete request, the job's attempt `attempt`: `expect`
is the identity the request names, `flying` whether a copy of it may still
land, `response` the placement's recorded answer. `reclaimed_bytes` sums the
payload sizes of succeeded jobs and `leaked_bytes` those of dead ones. A
leak record is written by the step that makes a job dead and outlives the
job row; it is consumed when the location is settled, by an inventory or by
a write-off that found the location empty, and `unsettled_leak_bytes` sums
the records that remain. `cache_orphans` is as in `cache-inventory`: a plan
may list orphan archives, and their deletion runs through the same jobs. The
plans, claims, and mark generations are printed because pruning removes
them children first. The quota counters and ledger are printed because a
confirmed deletion, or the settlement of a leak record at a location found
empty, returns the location's charge; they are as in `cache-tickets`.
`object_placements`, `store`, and `cache_objects` are as in `cache-tickets`
and `cache-inventory`. -/

namespace Deletion

/-- Replays pipeline steps and prints the deletion tables. -/
def run : Json → Except String Json :=
  runWith fun _ => [jobsSection, receiptsSection, presenceSection, storeSection, objectsSection,
    collectionSection, quotaSection, orphansSection, leaksSection, accountingSection]

end Deletion

/-- The commands of the pipeline: roots, tickets, inventory, collection, and
deletion. -/
def pipelineCommands : List Reference.Command :=
  [("cache-roots", Roots.run), ("cache-tickets", Tickets.run), ("cache-inventory", Inventory.run),
   ("cache-gc", Gc.run), ("cache-deletion", Deletion.run)]

end Reference.Cache
