import Hub.Oci.RunRules
import Reference.Oci.Mechanisms

/-!
# Reference command: the composite OCI registry

`registry-oci` replays transactions of the composite registry
(`Hub.Oci.Registry.exec`) from the empty registry of an organization: one
registry state and one mutation epoch, with the upload sessions, the tag
tables, the quota ledger, the deletion operation, the inventory builds, the
repair plans, and the delete-action jobs all on it.

## Input

```text
{ "placements": [0], "limit": 100,
  "timing": {"claimTtl": 900, "heartbeat": 60},     optional
  "rules": "strict",                                 optional
  "steps": [ ... ] }
```

Each step is one transaction:

| `op` | Fields | Transaction |
| --- | --- | --- |
| `open` | `id`, `digest`, `placement`, `children`, `expires` | open a session and its reservation |
| `session` | `session`, `now`, `step` (a step of `oci-upload`) | a session's own step, with the ledger's part |
| `send` | `session` | the session sends its canonical write |
| `tag` | `now`, `step` (a step of `oci-manifest`) | a tag writer |
| `purge` | `step` (`fence`, `inventory` with `placement`, `commit`, `fail`, `cancel`, `retry`) | the deletion operation |
| `build` | `build`, `step` (`begin`, `append`, `complete`), `replica` | an inventory builder |
| `planRepair` | `expires`, `targets` | create a repair plan |
| `repair` | `plan`, `step` (a step of `oci-repair`) | a repair plan's step |
| `enqueue` | `run`, `index`, `placement`, `digest`, `version` | create the job of a delete action of the run that holds the lock |
| `job` | `job`, `step` (`claim`, `heartbeat`, `complete`, `fail`, `lapse`, `abandon`, `crash`) with `worker`, `claim`, `now` | a job step |
| `finalize` | `run` | finalize a run and uncharge what it removes |
| `registry` | `step` (a step of `oci-gc`) | a registry statement no mechanism owns |
| `land`, `lapse` | | the oldest write request lands, or passes its deadline |

Sessions, builds, plans, and jobs are named by position, in the order they
were created (builds: the order of `placements`).

`rules` is `"strict"` (or absent) for the specification, or the name of one
joining rule to drop (`Hub.Oci.Registry.Rules`): `linkWithoutRow`,
`fenceIgnoresLock`, `landingWithoutSend`, `tableStamp`, `deletesUnmirrored`,
`unsettledBegin`, `enqueueBeforeApply`, `fenceWithoutQuiet`.

## Output

For each step `accepted`, and for a refused one a `reason`: `noSuchRow` (the
position names nothing), `sessionExists`, `notUntracked`, `notEnqueueable`
(a creation guard), `deletionInProgress` (a repair planned while the
deletion operation is fenced or committed), `notQuiet` (the fence asked
for while a collection run is planned or a repair plan is unfinished),
`registry:<reason>` (the registry refused a statement
the transaction carries, with the registry's own reason), or `mechanism`
(the owner's guard, the ledger, or an observer whose row the statement
would write). Then the final state, by table and column.
-/

open Lean

namespace Reference.Oci.Registry

open Hub.Oci
open Hub.Oci.Registry

/-! ## Input -/

/-- The deletion operation's step. -/
def parsePurge (j : Json) : Except String Refine.Purge.Own := do
  match ← field String j "op" with
  | "fence" => return .fence
  | "inventory" => return .inventory (← field Nat j "placement")
  | "commit" => return .commit
  | "fail" => return .fail
  | "cancel" => return .cancel
  | "retry" => return .retry
  | other => throw s!"unknown purge step: {other}"

/-- An inventory builder's step. -/
def parseBuild (j : Json) : Except String Refine.Inventory.Own := do
  let replica ← field Nat j "replica"
  match ← field String j "op" with
  | "begin" => return .begin_ replica
  | "append" => return .append replica
  | "complete" => return .complete replica
  | other => throw s!"unknown build step: {other}"

/-- A job step. -/
def parseWork (j : Json) : Except String Refine.Actions.Work := do
  match ← field String j "op" with
  | "claim" => return .claim (← field Nat j "worker") (← field Nat j "now")
  | "heartbeat" => return .heartbeat (← field Nat j "claim") (← field Nat j "now")
  | "complete" => return .complete (← field Nat j "claim") (← field Nat j "now")
  | "fail" => return .fail (← field Nat j "claim") (← field Nat j "now")
  | "lapse" => return .lapse (← field Nat j "now")
  | "abandon" => return .abandon (← field Nat j "now")
  | "crash" => return .crash (← field Nat j "worker")
  | other => throw s!"unknown job step: {other}"

/-- One transaction of the input. -/
def parseLabel (j : Json) : Except String Label := do
  let inner := fieldOr Json j "step" Json.null
  match ← field String j "op" with
  | "open" =>
    return .open_ (← field Nat j "id") (← field Nat j "digest") (← field Nat j "placement")
      (nats j "children") (← field Nat j "expires")
  | "session" =>
    return .session (← field Nat j "session") (← Upload.parseStep inner) (← field Nat j "now")
  | "send" => return .send (← field Nat j "session")
  | "tag" => return .tag (← Manifest.parseStep inner) (← field Nat j "now")
  | "purge" => return .purge (← parsePurge inner)
  | "build" => return .build (← field Nat j "build") (← parseBuild inner)
  | "planRepair" =>
    return .planRepair (← field Nat j "expires") (← (items j "targets").mapM Repair.parseTarget)
  | "repair" => return .repair (← field Nat j "plan") (← Repair.parseStep inner)
  | "enqueue" =>
    return .enqueue (← field Nat j "run") (← field Nat j "index")
      ⟨← field Nat j "placement", ← field Nat j "digest", ← field Nat j "version"⟩
  | "job" => return .job (← field Nat j "job") (← parseWork inner)
  | "finalize" => return .finalize (← field Nat j "run")
  | "registry" => return .registry (.gc (← Gc.parseStep inner))
  | "land" => return .registry .land
  | "lapse" => return .registry .lapse
  | other => throw s!"unknown registry-oci step: {other}"

/-- The joining rules an input asks for. -/
def parseRules (j : Json) : Except String Hub.Oci.Registry.Rules :=
  match rulesOf j with
  | "strict" => .ok Hub.Oci.Registry.Rules.strict
  | "linkWithoutRow" => .ok { linkNeedsRow := false }
  | "fenceIgnoresLock" => .ok { fenceChecksLock := false }
  | "landingWithoutSend" => .ok { landingNeedsSend := false }
  | "tableStamp" => .ok { registryStamp := false }
  | "deletesUnmirrored" => .ok { deletesMirrored := false }
  | "unsettledBegin" => .ok { settledBegin := false }
  | "enqueueBeforeApply" => .ok { enqueueNeedsLock := false }
  | "fenceWithoutQuiet" => .ok { fenceNeedsQuiet := false }
  | other => .error s!"unknown registry-oci rules: {other}"

/-- The clocks: the session's from `timing`, the jobs' the action
constants. -/
def parseTiming (j : Json) : Timing :=
  { upload := Upload.parseTiming j, job := Hub.Oci.Actions.Timing.action }

/-! ## Why a transaction was refused -/

/-- The registry statements a transaction carries, or nothing when it names
a row that does not exist. -/
def statementsOf (tm : Timing) (w : World) : Label → Option (List Wire.Event)
  | .open_ id digest _ _ _ => some [.gc (.addRoot .upload id digest)]
  | .session k e now => w.core.sessions[k]?.map fun a => Refine.Upload.statements a (.step e now)
  | .send k => w.core.sessions[k]?.map fun a => Refine.Upload.statements a .send
  | .tag e now => some (Refine.Manifest.emit w.core.tags.tables now e)
  | .purge e => some (Refine.Purge.emit e)
  | .build k _ => w.core.builds[k]?.map fun _ => []
  | .planRepair _ _ => some []
  | .repair k e => w.core.repairs[k]?.map fun a => Refine.Repair.emit a e
  | .enqueue _ _ _ => some []
  | .job k wk => w.core.jobs[k]?.map fun a => Refine.Actions.emit tm.job a wk
  | .finalize r => some [.gc (.finalize r)]
  | .registry x => some [x]

/-- The first statement of a list the registry refuses, with its reason. -/
def firstRefused : Wire.State → List Wire.Event → Option String
  | _, [] => none
  | wire, x :: rest =>
    if Wire.guard wire x then firstRefused (Wire.apply wire x) rest
    else
      match x with
      | .gc e =>
        match Hub.Oci.check wire.reg e with
        | .error why => some s!"registry:{name why}"
        | .ok () => some "registry:notDirect"
      | .send _ _ => some "registry:noClaimOrFenced"
      | .land | .lapse => some "registry:nothingInFlight"

/-- Why the specification refuses a transaction. -/
def whyRefused (tm : Timing) (w : World) (l : Label) : String :=
  match statementsOf tm w l with
  | none => "noSuchRow"
  | some xs =>
    match l with
    | .open_ id _ _ _ _ =>
      if w.core.sessions.all (fun a => a.id != id) then
        (firstRefused w.core.wire xs).getD "mechanism"
      else "sessionExists"
    | .planRepair _ actions =>
      if untracked w.core.wire.reg actions then "deletionInProgress" else "notUntracked"
    | .purge e =>
      if settled w.core e && !quiesced w e then "notQuiet"
      else (firstRefused w.core.wire xs).getD "mechanism"
    | .enqueue _ _ _ => "notEnqueueable"
    | _ => (firstRefused w.core.wire xs).getD "mechanism"

/-- Replays a schedule under the given rules: each transaction's outcome,
and the final state. A refused transaction changes nothing. -/
def replay (rules : Hub.Oci.Registry.Rules) (tm : Timing) : World → List Label → List Json × World
  | w, [] => ([], w)
  | w, l :: rest =>
    match execWith rules tm w l with
    | some w' =>
      let (outcomes, final) := replay rules tm w' rest
      (Json.mkObj [("accepted", Json.bool true)] :: outcomes, final)
    | none =>
      let (outcomes, final) := replay rules tm w rest
      (Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (whyRefused tm w l))]
        :: outcomes, final)

/-! ## Output -/

/-- The digests a transaction mentions. -/
def digestsOf : Label → List Nat
  | .open_ _ digest _ children _ => digest :: children
  | .tag (.link _ d) _ | .tag (.setTag _ _ d) _ | .tag (.publishTag _ _ d) _
  | .tag (.deleteManifest _ d) _ => [d]
  | .planRepair _ actions => actions.map (·.digest)
  | .enqueue _ _ payload => [payload.digest]
  | .registry (.gc e) => Gc.digestsOf e
  | _ => []

/-- The runs a transaction mentions. -/
def runsOf : Label → List Nat
  | .finalize r | .enqueue r _ _ => [r]
  | .registry (.gc e) => (Gc.runOf e).toList
  | _ => []

/-- The placements a transaction mentions. -/
def placementsOf : Label → List Nat
  | .open_ _ _ placement _ _ => [placement]
  | .planRepair _ actions => actions.map (·.placement)
  | .registry (.gc e) => Gc.placementsOf e
  | _ => []

/-- A placement and digest as JSON. -/
def placedJson (pair : Nat × Nat) : Json :=
  Json.mkObj [("placement", pair.1), ("digest", pair.2)]

/-- The upload sessions as JSON, with the reservation each holds. -/
def sessionsJson : List Refine.Upload.State → List Nat → List Json
  | a :: rest, held =>
    Json.mkObj
      [("id", a.id), ("digest", a.digest), ("placement", a.placement),
       ("state", name a.up.phase), ("uploaded_size", a.up.uploaded),
       ("completion_claim", a.up.claim), ("expires_at", a.up.expires),
       ("holds_blob_claim", Json.bool a.owns),
       ("reservation", Gc.optNat held.head?)] :: sessionsJson rest held.tail
  | [], _ => []

/-- An inventory build as JSON. -/
def buildJson (a : Refine.Inventory.State) : Json :=
  Json.mkObj
    [("placement", a.placement), ("mutation_epoch", a.loc.epoch),
     ("listing", natsJson a.loc.objects),
     ("start_epoch", a.loc.generation.epoch),
     ("state", if a.loc.generation.sealed then "complete" else "building"),
     ("objects", natsJson a.loc.generation.pages)]

/-- A repair plan as JSON. -/
def repairJson (a : Refine.Repair.State) : Json :=
  Json.mkObj
    [("state", name a.plan.phase), ("captured_epoch", a.plan.captured),
     ("expires_at", a.plan.expires), ("actions", listJson Gc.actionJson a.plan.actions)]

/-- A delete-action job as JSON. -/
def jobJson (a : Refine.Actions.State) : Json :=
  Json.mkObj
    [("run", a.run), ("index", a.index), ("state", toString (repr a.job.phase)),
     ("attempt", a.job.attempt), ("claims", a.job.claims)]

/-- Replays composite transactions from the empty registry. -/
def run (j : Json) : Except String Json := do
  let labels ← (items j "steps").mapM parseLabel
  let rules ← parseRules j
  let placements := nats j "placements"
  let (outcomes, final) :=
    replay rules (parseTiming j) (World.initial placements (nat j "limit")) labels
  let core := final.core
  let reg := core.wire.reg
  let digests := (labels.flatMap digestsOf).eraseDups
  let places := (placements ++ labels.flatMap placementsOf).eraseDups
  let runs := (labels.flatMap runsOf).eraseDups
  let blobs := digests.filterMap fun d => (reg.blobs d).map (Gc.blobJson d)
  let claims := digests.filterMap fun d =>
    (reg.claims d).map fun wrote =>
      Json.mkObj [("digest", d), ("wrote", listJson
        (fun (v : Nat × Nat) => Json.mkObj [("placement", v.1), ("version", v.2)]) wrote)]
  let objects := places.flatMap fun p =>
    digests.filterMap fun d =>
      (reg.store p d).map fun v => Json.mkObj [("placement", p), ("digest", d), ("version", v)]
  let rootJson := fun (root : Root) =>
    Json.mkObj [("kind", name root.kind), ("source", root.source), ("digest", root.digest)]
  let tables := core.tags.tables
  let tagJson := fun (t : Hub.Oci.Manifest.Tag) =>
    Json.mkObj
      [("repository", t.repo), ("tag", t.name), ("digest", t.digest), ("kind", name t.kind)]
  let changeJson := fun (c : Hub.Oci.Manifest.Change) =>
    Json.mkObj [("repository", c.repo), ("tag", c.name), ("before", Manifest.digestJson c.before),
      ("after", Manifest.digestJson c.after)]
  let ledger := core.quota.ledger
  let purge := core.purge.loc
  return Json.mkObj
    [("steps", Json.arr outcomes.toArray),
     ("oci_registry_state", Json.mkObj
       [("mutation_epoch", reg.epoch), ("gc_run_id", Gc.optNat reg.lock),
        ("purge_operation_id", Gc.optNat reg.fence), ("grace_seconds", reg.grace),
        ("route_enabled", Json.bool reg.routeEnabled)]),
     ("oci_blobs", Json.arr blobs.toArray),
     ("roots", listJson rootJson reg.roots),
     ("oci_blob_claims", Json.arr claims.toArray),
     ("objects", Json.arr objects.toArray),
     ("write_requests", listJson placedJson core.wire.flight),
     ("oci_gc_runs", Json.arr (runs.filterMap fun r => (reg.runs r).map (Gc.runJson r)).toArray),
     ("oci_upload_sessions", Json.arr (sessionsJson core.sessions final.held).toArray),
     ("oci_repository_objects", listJson Manifest.pairJson tables.links.reverse),
     ("oci_tags", listJson tagJson tables.tags.reverse),
     ("oci_tag_history", listJson changeJson tables.history.reverse),
     ("oci_release_roots", listJson Manifest.pairJson tables.releaseRoots.reverse),
     ("org_usage", Json.mkObj [("max_bytes", ledger.limit), ("used_bytes", ledger.used)]),
     ("oci_quota_reservations", Json.arr (Quota.rowsJson 0 ledger.rows).toArray),
     ("oci_registry_delete_operations", Json.mkObj
       [("state", name purge.phase), ("purge_fence", Json.bool purge.fence),
        ("retired", Json.bool purge.retired), ("objects", listJson placedJson purge.objects),
        ("listed_empty", natsJson purge.listedEmpty.reverse)]),
     ("oci_provider_inventory_generations", listJson buildJson core.builds),
     ("oci_untracked_repair_plans", listJson repairJson core.repairs),
     ("oci_gc_action_jobs", listJson jobJson core.jobs)]

end Reference.Oci.Registry
